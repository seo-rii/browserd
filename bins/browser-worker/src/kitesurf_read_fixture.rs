//! Typed driver for an owned Kitesurf connection, shared with the fixed-document fixture.

mod capture;
mod document;
use document::{DocumentNodes, DocumentOperation};

use std::future::Future;
use std::net::SocketAddr;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Instant;

use browserd_backend_kitesurf::{
    ENGINE_REVISION, FixtureField, FixtureReadGuard, KitesurfPage, ObservationError,
    READER_FIXTURE, SESSION_PROFILE,
};
use browserd_core::{
    ActionId, EngineInstance, IsolationProfile, PageId, SessionId, TenantId, WorkerId,
};
use browserd_policy::{ApprovalContextScope, CanonicalActionProposal, Origin};
use browserd_session::OwnershipFence;
use browserd_worker::{
    ActionExecutionResult, ApprovedActionError, BrowserDriver, DependencyError,
    LiveApprovalContext, TypedApprovalObservation, WorkerActionCommand, WorkerIsolationProfile,
};
use sha2::{Digest, Sha256};
use tokio::runtime::Handle;
use url::Url;

use crate::{ProvisionedSessionShard, SessionShardFactory, SessionShardLifecycle};

/// Qualification-only, single-use factory for a known local host and its preassigned lease.
pub struct KitesurfReadFixtureFactory {
    tenant: TenantId,
    session: SessionId,
    fence: OwnershipFence,
    lifecycle: Arc<dyn SessionShardLifecycle>,
    prepared: Mutex<Option<ProvisionedSessionShard>>,
}

impl KitesurfReadFixtureFactory {
    /// Opens the fixed document on an already leased fixture. The caller owns the workerd
    /// process and its reclamation throughout preparation, including a failed handshake.
    pub async fn prepare(
        tenant: TenantId,
        session: SessionId,
        fence: OwnershipFence,
        lifecycle: Arc<dyn SessionShardLifecycle>,
        endpoint: SocketAddr,
        ticket: &str,
    ) -> Result<Self, DependencyError> {
        let Some(EngineInstance::Kitesurf {
            connection_generation,
            instance_id,
        }) = lifecycle.engine_instance()
        else {
            return Err(DependencyError::Rejected);
        };
        let expected_lease = lifecycle
            .kitesurf_lease_id()
            .ok_or(DependencyError::Rejected)?;
        let url = Url::parse(READER_FIXTURE).map_err(|_| DependencyError::Rejected)?;
        let mut page = KitesurfPage::open_fixture(endpoint, Some(ticket), &url)
            .await
            .map_err(|_| DependencyError::Unavailable)?;
        let guard = page
            .inspect_fixture()
            .await
            .map_err(|_| DependencyError::Rejected)?;
        if guard.instance != instance_id.to_string()
            || guard.lease_id != expected_lease
            || guard.generation != connection_generation.to_string()
        {
            return Err(DependencyError::Rejected);
        }
        let prepared = page_driver(
            tenant.clone(),
            session.clone(),
            fence.clone(),
            lifecycle.clone(),
            page,
            WorkerIsolationProfile::SharedContext,
        )?;
        Ok(Self {
            tenant,
            session,
            fence,
            lifecycle,
            prepared: Mutex::new(Some(prepared)),
        })
    }
}

impl SessionShardFactory for KitesurfReadFixtureFactory {
    fn supports_requested_isolation(&self, requested: WorkerIsolationProfile) -> bool {
        requested == WorkerIsolationProfile::SharedContext
    }

    fn qualify_daemon(&self) -> Result<(), DependencyError> {
        self.lifecycle.qualify()
    }

    fn heartbeat_daemon(&self, worker: &WorkerId, epoch: u64) -> Result<(), DependencyError> {
        if self.fence.worker_id() != worker || self.fence.worker_epoch() != epoch {
            return Err(DependencyError::Rejected);
        }
        self.lifecycle.heartbeat()
    }

    fn create(
        &self,
        tenant: &TenantId,
        session: &SessionId,
        fence: &OwnershipFence,
    ) -> Result<ProvisionedSessionShard, DependencyError> {
        if tenant != &self.tenant || session != &self.session || fence != &self.fence {
            return Err(DependencyError::Rejected);
        }
        self.prepared
            .lock()
            .map_err(|_| DependencyError::Unavailable)?
            .take()
            .ok_or(DependencyError::Rejected)
    }

    fn create_with_placement(
        &self,
        tenant: &TenantId,
        session: &SessionId,
        fence: &OwnershipFence,
        options: Option<&browserd_worker::WorkerSessionOptionsV1>,
        requested: WorkerIsolationProfile,
    ) -> Result<ProvisionedSessionShard, DependencyError> {
        if options.is_some() || !self.supports_requested_isolation(requested) {
            return Err(DependencyError::Rejected);
        }
        self.create(tenant, session, fence)
    }
}

pub(crate) fn page_driver(
    tenant: TenantId,
    session: SessionId,
    fence: OwnershipFence,
    lifecycle: Arc<dyn SessionShardLifecycle>,
    page: KitesurfPage,
    isolation: WorkerIsolationProfile,
) -> Result<ProvisionedSessionShard, DependencyError> {
    let Some(EngineInstance::Kitesurf {
        instance_id,
        connection_generation,
    }) = lifecycle.engine_instance()
    else {
        return Err(DependencyError::Rejected);
    };
    let lease = lifecycle
        .kitesurf_lease_id()
        .ok_or(DependencyError::Rejected)?;
    let page_id = PageId::new();
    let driver = KitesurfDriver {
        tenant,
        session,
        fence,
        page: page_id.clone(),
        lease,
        instance_id,
        connection_generation,
        cdp_session: page.attached_session_id().to_owned(),
        nodes: Arc::new(Mutex::new(DocumentNodes::new())),
        reader: Arc::new(tokio::sync::Mutex::new(page)),
        runtime: Handle::current(),
        isolation,
    };
    Ok(ProvisionedSessionShard::with_isolation(
        page_id,
        Arc::new(driver),
        lifecycle,
        isolation,
    ))
}

#[derive(Clone)]
enum Operation {
    Read(FixtureField),
    Document(DocumentOperation),
    Navigate(String, &'static str),
    Reload,
}

struct KitesurfDriver {
    tenant: TenantId,
    session: SessionId,
    fence: OwnershipFence,
    page: PageId,
    lease: String,
    instance_id: uuid::Uuid,
    connection_generation: NonZeroU64,
    cdp_session: String,
    nodes: Arc<Mutex<DocumentNodes>>,
    reader: Arc<tokio::sync::Mutex<KitesurfPage>>,
    runtime: Handle,
    isolation: WorkerIsolationProfile,
}

impl KitesurfDriver {
    fn operation(&self, action: &WorkerActionCommand) -> Result<Operation, ApprovedActionError> {
        match action {
            WorkerActionCommand::GetUrl => Ok(Operation::Read(FixtureField::Url)),
            WorkerActionCommand::GetTitle => Ok(Operation::Read(FixtureField::Title)),
            WorkerActionCommand::GetHtml { node_ref: None } => {
                Ok(Operation::Read(FixtureField::Html))
            }
            WorkerActionCommand::Navigate { url, wait_until }
                if self.isolation == WorkerIsolationProfile::DedicatedProcess =>
            {
                let url_value =
                    Url::parse(url).map_err(|_| ApprovedActionError::DispatchRevoked)?;
                if !matches!(url_value.scheme(), "https" | "http")
                    || url_value.host().is_none()
                    || !url_value.username().is_empty()
                    || url_value.password().is_some()
                {
                    return Err(ApprovedActionError::DispatchRevoked);
                }
                let wait = match wait_until {
                    browserd_worker::WorkerNavigateWaitUntil::Load => "load",
                    browserd_worker::WorkerNavigateWaitUntil::Domcontentloaded => {
                        "domcontentloaded"
                    }
                };
                Ok(Operation::Navigate(url.clone(), wait))
            }
            WorkerActionCommand::Reload
                if self.isolation == WorkerIsolationProfile::DedicatedProcess =>
            {
                Ok(Operation::Reload)
            }
            action if self.isolation == WorkerIsolationProfile::DedicatedProcess => {
                DocumentOperation::from_action(action)
                    .map(Operation::Document)
                    .ok_or(ApprovedActionError::DispatchRevoked)
            }
            _ => Err(ApprovedActionError::DispatchRevoked),
        }
    }

    // The worker entry point is synchronous, the CDP owner runs on an independent runtime.
    // The operation itself has the same deadline so queueing cannot cause late dispatch.
    fn wait<T: Send + 'static>(
        &self,
        deadline: Instant,
        op: impl Future<Output = Result<T, ApprovedActionError>> + Send + 'static,
    ) -> Result<T, ApprovedActionError> {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(ApprovedActionError::DeadlineBeforeDispatch)?;
        let (tx, rx) = mpsc::sync_channel(1);
        let task = self.runtime.spawn(async move {
            if Instant::now() >= deadline {
                return;
            }
            let outcome = tokio::time::timeout_at(deadline.into(), op)
                .await
                .unwrap_or(Err(ApprovedActionError::Unavailable));
            let _ = tx.send(outcome);
        });
        rx.recv_timeout(remaining).map_err(|_| {
            task.abort();
            ApprovedActionError::Unavailable
        })?
    }

    fn inspect(
        &self,
        deadline: Instant,
    ) -> Result<(FixtureReadGuard, TypedApprovalObservation), ApprovedActionError> {
        let reader = Arc::clone(&self.reader);
        let production = self.isolation == WorkerIsolationProfile::DedicatedProcess;
        let guard = self.wait(deadline, async move {
            let mut owner = reader.lock().await;
            if Instant::now() >= deadline {
                return Err(ApprovedActionError::DeadlineBeforeDispatch);
            }
            (if production {
                owner.inspect_session().await
            } else {
                owner.inspect_fixture().await
            })
            .map_err(|_| ApprovedActionError::DispatchRevoked)
        })?;
        if guard.instance != self.instance_id.to_string()
            || guard.lease_id != self.lease
            || guard.generation != self.connection_generation.to_string()
        {
            return Err(ApprovedActionError::DispatchRevoked);
        }
        let build = format!("{ENGINE_REVISION}/{}", guard.profile);
        let mut digest = Sha256::new();
        digest.update(self.instance_id.as_bytes());
        digest.update(self.connection_generation.get().to_be_bytes());
        digest.update(guard.token.as_bytes());
        let href = if guard.profile == SESSION_PROFILE {
            guard
                .url
                .as_deref()
                .ok_or(ApprovedActionError::Unavailable)?
        } else {
            READER_FIXTURE
        };
        let (origin, context_scope) = if href == "about:blank" {
            (
                Origin::opaque_document_scope(),
                ApprovalContextScope::OpaqueDocument,
            )
        } else {
            let origin = Origin::parse(href).map_err(|_| ApprovedActionError::Unavailable)?;
            let scope = ApprovalContextScope::HttpOrigin {
                origin: origin.as_str().to_owned(),
            };
            (origin, scope)
        };
        let observation = TypedApprovalObservation {
            tenant_id: self.tenant.clone(),
            session_id: self.session.clone(),
            page_id: Some(self.page.clone()),
            fence: self.fence.clone(),
            context_scope,
            target_binding_sha256: digest.finalize().into(),
            node_binding: None,
            build_identity_sha256: Sha256::digest(build.as_bytes()).into(),
            live: LiveApprovalContext {
                target_incarnation: self.connection_generation.get(),
                frame_document_epoch: guard.epoch,
                current_origin: origin,
                url_revision: guard.revision,
                node_ref: None,
                node_valid: true,
                resolved_ips: Vec::new(),
                credential_refs: Vec::new(),
                chromium_build: build,
                effective_isolation: if production {
                    IsolationProfile::DedicatedProcess
                } else {
                    IsolationProfile::SharedContext
                },
            },
        };
        Ok((guard, observation))
    }
}

impl BrowserDriver for KitesurfDriver {
    fn inspect_typed_approval_until(
        &self,
        tenant: &TenantId,
        session: &SessionId,
        page: Option<&PageId>,
        fence: &OwnershipFence,
        action: &WorkerActionCommand,
        deadline: Instant,
    ) -> Result<TypedApprovalObservation, ApprovedActionError> {
        if tenant != &self.tenant
            || session != &self.session
            || page != Some(&self.page)
            || fence != &self.fence
        {
            return Err(ApprovedActionError::DispatchRevoked);
        }
        if let WorkerActionCommand::Screenshot { options } = action {
            let (guard, observation) = self.inspect(deadline)?;
            self.screenshot_geometry(&guard, options, deadline)?;
            return Ok(observation);
        }
        let operation = self.operation(action)?;
        let (guard, mut observation) = self.inspect(deadline)?;
        self.inspect_document_action(&operation, &guard, &mut observation, deadline)?;
        Ok(observation)
    }

    fn execute_typed_capture_until(
        &self,
        expected: &TypedApprovalObservation,
        command: browserd_features::CaptureCommand,
        request: browserd_worker::GeneratedArtifactRequest,
        store: Arc<dyn browserd_worker::SandboxClient>,
        deadline: Instant,
        authorize_and_commit: &mut dyn FnMut(
            &TypedApprovalObservation,
        ) -> Result<(), ApprovedActionError>,
    ) -> Result<browserd_worker::GeneratedCaptureResult, ApprovedActionError> {
        self.capture_screenshot(
            expected,
            command,
            request,
            store,
            deadline,
            authorize_and_commit,
        )
    }

    fn execute_typed_browser_until(
        &self,
        expected: &TypedApprovalObservation,
        payload: &[u8],
        deadline: Instant,
        authorize_and_commit: &mut dyn FnMut(
            &TypedApprovalObservation,
        ) -> Result<(), ApprovedActionError>,
    ) -> Result<ActionExecutionResult, ApprovedActionError> {
        if expected.tenant_id != self.tenant
            || expected.session_id != self.session
            || expected.page_id.as_ref() != Some(&self.page)
            || expected.fence != self.fence
            || payload.len() > 65536
        {
            return Err(ApprovedActionError::DispatchRevoked);
        }
        let command =
            serde_json::from_slice(payload).map_err(|_| ApprovedActionError::DispatchRevoked)?;
        let operation = self.operation(&command)?;
        let (guard, mut now) = self.inspect(deadline)?;
        let node_id = self.inspect_document_action(&operation, &guard, &mut now, deadline)?;
        let frame = if matches!(&operation, Operation::Document(_)) {
            Some(self.frame_scope(&guard)?)
        } else {
            None
        };
        if let Some(reason) = expected.live.stale_reason(&now.live) {
            return Err(ApprovedActionError::ApprovalStale(reason));
        }
        if expected != &now {
            return Err(ApprovedActionError::ApprovalStale(
                browserd_policy::StaleApprovalReason::ActionBinding,
            ));
        }
        if Instant::now() >= deadline {
            return Err(ApprovedActionError::DeadlineBeforeDispatch);
        }
        let read = matches!(&operation, Operation::Read(_))
            || matches!(&operation,Operation::Document(op) if op.is_read());
        let snapshot = matches!(&operation, Operation::Document(op) if op.is_snapshot());
        let nodes = Arc::clone(&self.nodes);
        authorize_and_commit(&now)?;
        let reader = Arc::clone(&self.reader);
        let result = self.wait(deadline, async move {
            let mut owner = reader.lock().await;
            if Instant::now() >= deadline {
                return Err(ApprovedActionError::DeadlineBeforeDispatch);
            }
            Ok(match operation {
                Operation::Document(op) => {
                    op.execute(
                        &mut owner,
                        &guard,
                        node_id,
                        frame.as_ref().ok_or(ApprovedActionError::DispatchRevoked)?,
                        &nodes,
                    )
                    .await
                }
                Operation::Read(field) => owner.read_fixture_field(&guard, field).await,
                Operation::Navigate(url, wait) => {
                    owner
                        .navigate_session_until(&guard, Some((&url, wait)), deadline)
                        .await
                }
                Operation::Reload => owner.navigate_session_until(&guard, None, deadline).await,
            })
        });
        let value = match result {
            Ok(Ok(value)) => value,
            Ok(Err(ObservationError::ReadTooLarge)) if read => {
                return Ok(ActionExecutionResult::FailedKnown(
                    "result_too_large".into(),
                ));
            }
            Ok(Err(ObservationError::SnapshotTooLarge)) if snapshot => {
                return Ok(ActionExecutionResult::FailedKnown(
                    "snapshot_too_large".into(),
                ));
            }
            _ => return Ok(ActionExecutionResult::OutcomeUnknown),
        };
        let limit = if snapshot {
            browserd_core::SnapshotLimits::default().max_result_bytes as usize
        } else {
            65536
        };
        Ok(match serde_json::to_vec(&value) {
            Ok(bytes) if bytes.len() <= limit => ActionExecutionResult::Succeeded(bytes),
            Ok(_) if snapshot => ActionExecutionResult::FailedKnown("snapshot_too_large".into()),
            Ok(_) if read => ActionExecutionResult::FailedKnown("result_too_large".into()),
            _ => ActionExecutionResult::OutcomeUnknown,
        })
    }

    fn qualify(&self) -> Result<(), DependencyError> {
        self.inspect(Instant::now() + std::time::Duration::from_secs(10))
            .map(|_| ())
            .map_err(|_| DependencyError::Unavailable)
    }
    fn create_context(&self, _: &SessionId) -> Result<PageId, DependencyError> {
        Err(DependencyError::Rejected)
    }
    fn close_context(&self, _: &SessionId) -> Result<(), DependencyError> {
        Err(DependencyError::Rejected)
    }
    fn create_page(&self, _: &SessionId) -> Result<PageId, DependencyError> {
        Err(DependencyError::Rejected)
    }
    fn close_page(&self, _: &SessionId, _: &PageId) -> Result<(), DependencyError> {
        Err(DependencyError::Rejected)
    }
    fn activate_page(&self, _: &SessionId, _: &PageId) -> Result<(), DependencyError> {
        Err(DependencyError::Rejected)
    }
    fn execute_action(&self, _: &SessionId, _: Option<&PageId>, _: &[u8]) -> ActionExecutionResult {
        ActionExecutionResult::FailedKnown("typed_browser_action_required".into())
    }
    fn inspect_approval_context(
        &self,
        _: &SessionId,
        _: &PageId,
        _: &CanonicalActionProposal,
    ) -> Result<LiveApprovalContext, DependencyError> {
        Err(DependencyError::Rejected)
    }
    fn execute_approved_action(
        &self,
        _: &SessionId,
        _: &PageId,
        _: &[u8],
        _: &CanonicalActionProposal,
        _: &LiveApprovalContext,
        _: &mut dyn FnMut(&LiveApprovalContext) -> Result<(), ApprovedActionError>,
    ) -> Result<ActionExecutionResult, ApprovedActionError> {
        Err(ApprovedActionError::DispatchRevoked)
    }
    fn cancel_action(&self, _: &SessionId, _: &ActionId) -> Result<bool, DependencyError> {
        Ok(false)
    }
}
