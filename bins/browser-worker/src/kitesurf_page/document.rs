use super::*;
use browserd_backend_kitesurf::{ObservationError, SessionDomCommand};
use browserd_core::SnapshotLimits;
use browserd_policy::{ApprovalNodeBinding, NodeReference};
use browserd_targets::{
    BackendNodeId, DocumentEpoch, FlattenedSessionId, FrameId, NodeBinding, NodeFrameScope,
    NodeHandle, NodeHandleStore, NodeOwnerBinding, NodeResolutionContext, SessionIncarnation,
    SnapshotId, TargetIncarnation, TargetTime, UrlRevision,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::time::Duration;

pub(super) struct DocumentNodes {
    handles: NodeHandleStore,
    snapshot: u64,
    started: Instant,
}

impl DocumentNodes {
    pub(super) fn new() -> Self {
        Self {
            handles: NodeHandleStore::new(16_384, Duration::from_secs(300)),
            snapshot: 0,
            started: Instant::now(),
        }
    }

    fn now(&self) -> TargetTime {
        TargetTime::new(u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX))
    }

    fn resolve(
        &mut self,
        handle: &str,
        scope: &NodeFrameScope,
        guard: &FixtureReadGuard,
        read_only: bool,
    ) -> Result<u64, ApprovedActionError> {
        let now = self.now();
        let handle = NodeHandle::from_token(handle);
        let binding = self
            .handles
            .lookup_binding(&handle, now)
            .map_err(|_| ApprovedActionError::DispatchRevoked)?;
        // A same-document history event changes the URL and approval pin,
        // but ordinary reads still bind to the original document generation.
        if !read_only && binding.url_revision != UrlRevision::new(guard.revision) {
            return Err(ApprovedActionError::DispatchRevoked);
        }
        // Presence and actionability are checked against the pinned DOM by the host.
        let context = NodeResolutionContext {
            frame_scope: scope.clone(),
            session_incarnation: SessionIncarnation::new(
                scope.owner.placement_fence.session_incarnation,
            ),
            target_incarnation: TargetIncarnation::new(
                guard
                    .generation
                    .parse()
                    .map_err(|_| ApprovedActionError::DispatchRevoked)?,
            ),
            frame_document_epoch: DocumentEpoch::new(guard.epoch),
            required_snapshot_id: None,
            current_url_revision: UrlRevision::new(guard.revision),
            attached: true,
            visible: true,
            obscured: false,
            disabled: false,
        };
        self.handles
            .resolve(&handle, &context, now)
            .map(|node| node.backend_node_id().get())
            .map_err(|_| ApprovedActionError::DispatchRevoked)
    }

    pub(super) fn snapshot(
        &mut self,
        raw: Value,
        scope: &NodeFrameScope,
        guard: &FixtureReadGuard,
    ) -> Result<Value, ObservationError> {
        let limits = SnapshotLimits::default();
        let raw: Snapshot =
            serde_json::from_value(raw).map_err(|_| ObservationError::InvalidResult)?;
        if raw.nodes.len() > limits.max_nodes as usize || raw.total < raw.nodes.len() as u64 {
            return Err(ObservationError::InvalidResult);
        }
        let mut ids = BTreeSet::new();
        if raw.nodes.iter().any(|node| {
            node.node_id == 0
                || !ids.insert(node.node_id)
                || node.role.is_empty()
                || node.role.len() > 4096
                || node.name.len() > 4096
                || node.states.len() > 128
                || node.states.iter().any(|state| state.len() > 4096)
                || node.bounds.is_some_and(|b| b.width < 0. || b.height < 0.)
        }) {
            return Err(ObservationError::InvalidResult);
        }
        let (Some(width), Some(height)) = (guard.viewport_width, guard.viewport_height) else {
            return Err(ObservationError::InvalidResult);
        };
        let target = guard
            .generation
            .parse()
            .map_err(|_| ObservationError::InvalidResult)?;
        self.snapshot = self
            .snapshot
            .checked_add(1)
            .ok_or(ObservationError::InvalidResult)?;
        let now = self.now();
        let session = scope.owner.placement_fence.session_incarnation;
        let bindings = raw
            .nodes
            .iter()
            .map(|node| NodeBinding {
                frame_scope: scope.clone(),
                session_incarnation: SessionIncarnation::new(session),
                target_incarnation: TargetIncarnation::new(target),
                frame_document_epoch: DocumentEpoch::new(guard.epoch),
                backend_node_id: BackendNodeId::new(node.node_id),
                snapshot_id: SnapshotId::new(self.snapshot),
                url_revision: UrlRevision::new(guard.revision),
            })
            .collect();
        self.handles.try_insert_batch(bindings,now,|handles|{
            let nodes: Vec<_> = raw.nodes.into_iter().zip(handles).map(|(node,handle)| {
                let mut value = json!({"node_ref":handle.as_token(),"role":node.role,"name":node.name,"states":node.states});
                if let Some(bounds) = node.bounds { value["bounds"] = json!(bounds); }
                value
            }).collect();
            let result=json!({"snapshot_id":format!("snap_{}",self.snapshot),"page_id":scope.page_id,
            "session_incarnation":session,"target_incarnation":target,"document_epoch":guard.epoch,"url_revision":guard.revision,
            "consistency":"near_consistent","viewport":{"width":width,"height":height,"device_scale_factor":1},
            "node_limit":limits.max_nodes,"total_nodes":raw.total,"returned_nodes":nodes.len(),"truncated":raw.total > nodes.len() as u64,"nodes":nodes});
            if serde_json::to_vec(&result).map_err(|_|ObservationError::InvalidResult)?.len()>limits.max_result_bytes as usize {
                return Err(ObservationError::SnapshotTooLarge);
            }
            Ok(result)
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    nodes: Vec<SnapshotNode>,
    total: u64,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SnapshotNode {
    node_id: u64,
    role: String,
    name: String,
    states: Vec<String>,
    bounds: Option<Bounds>,
}
#[derive(Deserialize, serde::Serialize, Clone, Copy)]
#[serde(deny_unknown_fields)]
struct Bounds {
    x: f64,
    y: f64,
    width: f64,
    height: f64,
}

#[derive(Clone)]
pub(super) struct DocumentOperation {
    command: SessionDomCommand,
    node_ref: Option<String>,
    params: Value,
    result_key: &'static str,
}

impl DocumentOperation {
    pub(super) fn from_action(action: &WorkerActionCommand) -> Option<Self> {
        use SessionDomCommand::{Act, Read, Snapshot};
        use WorkerActionCommand as A;
        let (command, node_ref, params, result_key) = match action {
            A::Snapshot => (Snapshot, None, json!({}), ""),
            A::GetText { node_ref } => (Read, Some(node_ref), json!({"field":"text"}), "text"),
            A::GetHtml {
                node_ref: Some(node_ref),
            } => (Read, Some(node_ref), json!({"field":"html"}), "html"),
            A::GetAttribute { node_ref, name } => (
                Read,
                Some(node_ref),
                json!({"field":"attribute","name":name}),
                "value",
            ),
            A::Click { node_ref } => (Act, Some(node_ref), json!({"action":"click"}), "ok"),
            A::Fill { node_ref, value } => (
                Act,
                Some(node_ref),
                json!({"action":"fill","value":value}),
                "ok",
            ),
            A::Scroll { delta_x, delta_y } => (
                Act,
                None,
                json!({"action":"scroll","deltaX":delta_x,"deltaY":delta_y}),
                "ok",
            ),
            _ => return None,
        };
        Some(Self {
            command,
            node_ref: node_ref.cloned(),
            params,
            result_key,
        })
    }

    pub(super) fn is_read(&self) -> bool {
        matches!(self.command, SessionDomCommand::Read)
    }

    pub(super) fn is_snapshot(&self) -> bool {
        matches!(self.command, SessionDomCommand::Snapshot)
    }

    pub(super) async fn execute(
        mut self,
        page: &mut KitesurfPage,
        guard: &FixtureReadGuard,
        node_id: Option<u64>,
        scope: &NodeFrameScope,
        nodes: &Mutex<DocumentNodes>,
    ) -> Result<Value, ObservationError> {
        if self.node_ref.is_some() != node_id.is_some() {
            return Err(ObservationError::InvalidResult);
        }
        if let Some(id) = node_id {
            self.params["nodeId"] = json!(id);
        }
        let value = page
            .document_command(guard, self.command, self.params)
            .await?;
        if matches!(self.command, SessionDomCommand::Snapshot) {
            return nodes
                .lock()
                .map_err(|_| ObservationError::InvalidResult)?
                .snapshot(value, scope, guard);
        }
        let result = value
            .get(self.result_key)
            .ok_or(ObservationError::InvalidResult)?;
        let valid = match self.result_key {
            "ok" => result.as_bool() == Some(true),
            "value" if result.is_null() => true,
            _ => result.is_string(),
        };
        let field_count = if self.result_key == "text"
            && value["truncated"] == true
            && value["original_bytes"].is_u64()
        {
            3
        } else {
            1
        };
        if !valid
            || value
                .as_object()
                .is_none_or(|object| object.len() != field_count)
        {
            return Err(ObservationError::InvalidResult);
        }
        Ok(value)
    }
}

impl KitesurfDriver {
    pub(super) fn frame_scope(
        &self,
        guard: &FixtureReadGuard,
    ) -> Result<NodeFrameScope, ApprovedActionError> {
        let frame = guard
            .frame_id
            .as_ref()
            .filter(|id| !id.is_empty() && id.len() <= 256)
            .ok_or(ApprovedActionError::DispatchRevoked)?;
        Ok(NodeFrameScope {
            engine_instance: Arc::new(EngineInstance::Kitesurf {
                instance_id: self.instance_id,
                connection_generation: self.connection_generation,
            }),
            owner: NodeOwnerBinding {
                tenant_id: self.tenant.clone(),
                session_id: self.session.clone(),
                worker_id: self.fence.worker_id().clone(),
                placement_fence: self.fence.as_placement_fence(),
            },
            page_id: self.page.clone(),
            frame_id: FrameId::new(frame.clone()),
            cdp_session_id: FlattenedSessionId::new(self.cdp_session.clone()),
            ancestors: Vec::new(),
        })
    }

    pub(super) fn inspect_document_action(
        &self,
        operation: &Operation,
        guard: &FixtureReadGuard,
        observation: &mut TypedApprovalObservation,
        deadline: Instant,
    ) -> Result<Option<u64>, ApprovedActionError> {
        let Operation::Document(op) = operation else {
            return Ok(None);
        };
        let Some(handle) = &op.node_ref else {
            return Ok(None);
        };
        let node_id = self
            .nodes
            .lock()
            .map_err(|_| ApprovedActionError::Unavailable)?
            .resolve(handle, &self.frame_scope(guard)?, guard, op.is_read())?;
        let reader = Arc::clone(&self.reader);
        let pin = guard.clone();
        let hints = self.wait(deadline, async move {
            reader
                .lock()
                .await
                .document_command(&pin, SessionDomCommand::Inspect, json!({"nodeId":node_id}))
                .await
                .map_err(|_| ApprovedActionError::DispatchRevoked)
        })?;
        let hint = |key: &str| {
            hints
                .get(key)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control))
                .map(str::to_owned)
        };
        if !hints.is_object() {
            return Err(ApprovedActionError::DispatchRevoked);
        }
        let mut digest = Sha256::new();
        digest.update(observation.target_binding_sha256);
        digest.update(node_id.to_be_bytes());
        digest.update(handle.as_bytes());
        observation.node_binding = Some(ApprovalNodeBinding {
            node_ref: handle.clone(),
            binding_sha256: digest.finalize().into(),
            role: hint("role"),
            name: hint("name"),
        });
        observation.live.node_ref =
            Some(NodeReference::new(handle).map_err(|_| ApprovedActionError::DispatchRevoked)?);
        Ok(Some(node_id))
    }
}
