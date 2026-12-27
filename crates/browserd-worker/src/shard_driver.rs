use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use async_trait::async_trait;
use browserd_core::{ActionId, PageId, SessionId, ShardFence, TenantId};
use browserd_policy::CanonicalActionProposal;
use browserd_sandbox::LaunchSpec;
use browserd_session::OwnershipFence;
use tokio::runtime::{Handle, RuntimeFlavor};
use tokio_util::sync::CancellationToken;

use crate::{
    ActionExecutionResult, ApprovedActionError, BrowserShardActor, BrowserShardRuntime,
    ChromiumDriver, DependencyError, LiveApprovalContext, ShardActorError, ShardRuntimeError,
    WorkerSessionOptionsV1,
};

/// Adapts the synchronous Chromium control-plane contract to a shard runtime while retaining the
/// exact session fence and primary page created by the runtime.
pub struct ChromiumDriverShardRuntime<D> {
    driver: Arc<D>,
    forced_termination_spec: Option<LaunchSpec>,
    contexts: Mutex<HashMap<SessionId, OwnedContext>>,
}

struct OwnedContext {
    tenant_id: Option<TenantId>,
    fence: OwnershipFence,
    options: Option<WorkerSessionOptionsV1>,
    primary_page: PageId,
}

// Synchronous CDP waits can depend on other tasks on the actor's runtime.
// Let Tokio hand off the scheduler worker and keep the call in the actor's
// poll so that a detached context creation cannot race shutdown.
fn blocking_driver_call<T>(call: impl FnOnce() -> T) -> T {
    if Handle::try_current()
        .is_ok_and(|handle| handle.runtime_flavor() == RuntimeFlavor::MultiThread)
    {
        tokio::task::block_in_place(call)
    } else {
        // The production factory requires a multithread runtime. Direct callers
        // can also use the adapter outside Tokio or on a current-thread runtime.
        call()
    }
}

impl<D> ChromiumDriverShardRuntime<D> {
    #[must_use]
    pub fn new(driver: Arc<D>) -> Self {
        Self {
            driver,
            forced_termination_spec: None,
            contexts: Mutex::new(HashMap::new()),
        }
    }

    #[must_use]
    pub fn new_for_launch(driver: Arc<D>, launch_spec: LaunchSpec) -> Self {
        Self {
            driver,
            forced_termination_spec: Some(launch_spec),
            contexts: Mutex::new(HashMap::new()),
        }
    }

    fn primary_page(
        &self,
        session_id: &SessionId,
        fence: &OwnershipFence,
    ) -> Result<PageId, DependencyError> {
        let contexts = self
            .contexts
            .lock()
            .map_err(|_| DependencyError::Unavailable)?;
        match contexts.get(session_id) {
            Some(context) if &context.fence == fence => Ok(context.primary_page.clone()),
            Some(_) => Err(DependencyError::Rejected),
            None => Err(DependencyError::Unavailable),
        }
    }

    fn validate_typed_owner(
        &self,
        tenant: &TenantId,
        session: &SessionId,
        fence: &OwnershipFence,
    ) -> Result<(), ApprovedActionError> {
        let contexts = self
            .contexts
            .lock()
            .map_err(|_| ApprovedActionError::Unavailable)?;
        match contexts.get(session) {
            Some(context)
                if context.tenant_id.as_ref() == Some(tenant) && context.fence == *fence =>
            {
                Ok(())
            }
            _ => Err(ApprovedActionError::DispatchRevoked),
        }
    }

    fn create_context_for(
        &self,
        tenant_id: Option<&TenantId>,
        session_id: &SessionId,
        fence: &OwnershipFence,
        options: Option<&WorkerSessionOptionsV1>,
        cancellation: CancellationToken,
    ) -> Result<(), ShardRuntimeError>
    where
        D: ChromiumDriver,
    {
        if cancellation.is_cancelled() {
            return Err(ShardRuntimeError::Cancelled);
        }
        let tenant_id = tenant_id.cloned();
        let mut contexts = self
            .contexts
            .lock()
            .map_err(|_| ShardRuntimeError::Unavailable)?;
        if let Some(context) = contexts.get(session_id) {
            return if context.tenant_id == tenant_id
                && &context.fence == fence
                && context.options.as_ref() == options
            {
                Ok(())
            } else {
                Err(ShardRuntimeError::Rejected)
            };
        }
        let page = match (tenant_id.as_ref(), options) {
            (Some(tenant_id), Some(options)) => self
                .driver
                .create_context_owned_with_options(tenant_id, session_id, fence, options),
            (Some(tenant_id), None) => self
                .driver
                .create_context_owned(tenant_id, session_id, fence),
            (None, None) => self.driver.create_context(session_id),
            (None, Some(_)) => return Err(ShardRuntimeError::Rejected),
        }
        .map_err(map_dependency_error)?;
        if cancellation.is_cancelled() {
            let _ = self.driver.close_context_fenced(session_id, fence);
            return Err(ShardRuntimeError::Cancelled);
        }
        contexts.insert(
            session_id.clone(),
            OwnedContext {
                tenant_id,
                fence: fence.clone(),
                options: options.cloned(),
                primary_page: page,
            },
        );
        Ok(())
    }
}

#[async_trait]
impl<D: ChromiumDriver> BrowserShardRuntime for ChromiumDriverShardRuntime<D> {
    async fn readiness_check(
        &self,
        _fence: &ShardFence,
        cancellation: CancellationToken,
    ) -> Result<(), ShardRuntimeError> {
        if cancellation.is_cancelled() {
            return Err(ShardRuntimeError::Cancelled);
        }
        blocking_driver_call(|| self.driver.qualify()).map_err(map_dependency_error)
    }

    async fn create_context(
        &self,
        session_id: &SessionId,
        fence: &OwnershipFence,
        cancellation: CancellationToken,
    ) -> Result<(), ShardRuntimeError> {
        blocking_driver_call(|| {
            self.create_context_for(None, session_id, fence, None, cancellation)
        })
    }

    async fn create_context_owned(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        fence: &OwnershipFence,
        cancellation: CancellationToken,
    ) -> Result<(), ShardRuntimeError> {
        blocking_driver_call(|| {
            self.create_context_for(Some(tenant_id), session_id, fence, None, cancellation)
        })
    }

    async fn create_context_owned_with_options(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        fence: &OwnershipFence,
        options: &WorkerSessionOptionsV1,
        cancellation: CancellationToken,
    ) -> Result<(), ShardRuntimeError> {
        blocking_driver_call(|| {
            self.create_context_for(
                Some(tenant_id),
                session_id,
                fence,
                Some(options),
                cancellation,
            )
        })
    }

    async fn dispose_context(
        &self,
        session_id: &SessionId,
        fence: &OwnershipFence,
        cancellation: CancellationToken,
    ) -> Result<(), ShardRuntimeError> {
        if cancellation.is_cancelled() {
            return Err(ShardRuntimeError::Cancelled);
        }
        blocking_driver_call(|| {
            let mut contexts = self
                .contexts
                .lock()
                .map_err(|_| ShardRuntimeError::Unavailable)?;
            match contexts.get(session_id) {
                Some(context) if &context.fence == fence => {}
                Some(_) => return Err(ShardRuntimeError::Rejected),
                None => return Ok(()),
            }
            self.driver
                .close_context_fenced(session_id, fence)
                .map_err(map_dependency_error)?;
            contexts.remove(session_id);
            Ok(())
        })
    }

    async fn terminate(&self, _fence: &ShardFence) -> Result<(), ShardRuntimeError> {
        blocking_driver_call(|| {
            let mut contexts = self
                .contexts
                .lock()
                .map_err(|_| ShardRuntimeError::Unavailable)?;
            let sessions = contexts
                .iter()
                .map(|(session_id, context)| (session_id.clone(), context.fence.clone()))
                .collect::<Vec<_>>();
            for (session_id, fence) in sessions {
                self.driver
                    .close_context_fenced(&session_id, &fence)
                    .map_err(map_dependency_error)?;
                contexts.remove(&session_id);
            }
            Ok(())
        })
    }

    async fn force_terminate(
        &self,
        fence: &ShardFence,
        proof: &crate::SandboxTerminationProof,
    ) -> Result<(), ShardRuntimeError> {
        if !proof.matches_fence(fence) {
            return Err(ShardRuntimeError::Rejected);
        }
        match self.forced_termination_spec.as_ref() {
            Some(spec) if proof.matches_launch_spec(spec) => {}
            Some(_) => return Err(ShardRuntimeError::Rejected),
            None => return self.terminate(fence).await,
        }
        blocking_driver_call(|| {
            self.contexts
                .lock()
                .map_err(|_| ShardRuntimeError::Unavailable)?
                .clear();
            Ok(())
        })
    }
}

/// Routes session context ownership through the serial shard actor and delegates all page/action
/// operations to the underlying Chromium driver.
pub struct ActorChromiumDriver<D> {
    runtime: Arc<ChromiumDriverShardRuntime<D>>,
    actor: BrowserShardActor,
    shard_fence: ShardFence,
}

impl<D> ActorChromiumDriver<D> {
    #[must_use]
    pub fn new(
        runtime: Arc<ChromiumDriverShardRuntime<D>>,
        actor: BrowserShardActor,
        shard_fence: ShardFence,
    ) -> Self {
        Self {
            runtime,
            actor,
            shard_fence,
        }
    }
}

impl<D: ChromiumDriver> ActorChromiumDriver<D> {
    pub async fn create_context_owned_async(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        fence: &OwnershipFence,
    ) -> Result<PageId, DependencyError> {
        self.actor
            .attach_session_owned(
                &self.shard_fence,
                tenant_id.clone(),
                session_id.clone(),
                fence.clone(),
            )
            .await
            .map_err(map_actor_error)?;
        self.runtime.primary_page(session_id, fence)
    }

    pub async fn create_context_owned_with_options_async(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        fence: &OwnershipFence,
        options: &WorkerSessionOptionsV1,
    ) -> Result<PageId, DependencyError> {
        self.actor
            .attach_session_owned_with_options(
                &self.shard_fence,
                tenant_id.clone(),
                session_id.clone(),
                fence.clone(),
                options.clone(),
            )
            .await
            .map_err(map_actor_error)?;
        self.runtime.primary_page(session_id, fence)
    }

    pub async fn close_context_fenced_async(
        &self,
        session_id: &SessionId,
        fence: &OwnershipFence,
    ) -> Result<(), DependencyError> {
        self.actor
            .detach_session(&self.shard_fence, session_id.clone(), fence.clone())
            .await
            .map_err(map_actor_error)?;
        Ok(())
    }
}

impl<D: ChromiumDriver> ChromiumDriver for ActorChromiumDriver<D> {
    fn effective_isolation(&self) -> crate::WorkerIsolationProfile {
        self.runtime.driver.effective_isolation()
    }

    #[allow(clippy::too_many_arguments)]
    fn inspect_typed_approval_until(
        &self,
        tenant: &TenantId,
        session: &SessionId,
        page: Option<&PageId>,
        fence: &OwnershipFence,
        action: &crate::WorkerActionCommand,
        deadline: Instant,
    ) -> Result<crate::TypedApprovalObservation, ApprovedActionError> {
        self.runtime.validate_typed_owner(tenant, session, fence)?;
        let driver = &self.runtime.driver;
        // The pinned route forwards the original deadline; its owner validates the optional page.
        driver.inspect_typed_approval_until(tenant, session, page, fence, action, deadline)
    }

    fn execute_typed_browser_until(
        &self,
        expected: &crate::TypedApprovalObservation,
        payload: &[u8],
        deadline: Instant,
        authorize_and_commit: &mut dyn FnMut(
            &crate::TypedApprovalObservation,
        ) -> Result<(), ApprovedActionError>,
    ) -> Result<ActionExecutionResult, ApprovedActionError> {
        self.runtime.validate_typed_owner(
            &expected.tenant_id,
            &expected.session_id,
            &expected.fence,
        )?;
        let driver = &self.runtime.driver;
        driver.execute_typed_browser_until(expected, payload, deadline, authorize_and_commit)
    }

    fn execute_typed_secret_until(
        &self,
        expected: &crate::TypedApprovalObservation,
        secret: crate::ResolvedSecret,
        deadline: Instant,
        authorize_and_commit: &mut dyn FnMut(
            &crate::TypedApprovalObservation,
        ) -> Result<(), ApprovedActionError>,
    ) -> Result<ActionExecutionResult, ApprovedActionError> {
        self.runtime.validate_typed_owner(
            &expected.tenant_id,
            &expected.session_id,
            &expected.fence,
        )?;
        let driver = &self.runtime.driver;
        driver.execute_typed_secret_until(expected, secret, deadline, authorize_and_commit)
    }

    fn execute_typed_files_until(
        &self,
        expected: &crate::TypedApprovalObservation,
        files: Vec<crate::BrowserFileAttachment>,
        deadline: Instant,
        authorize_and_commit: &mut dyn FnMut(
            &crate::TypedApprovalObservation,
        ) -> Result<(), ApprovedActionError>,
    ) -> Result<ActionExecutionResult, ApprovedActionError> {
        self.runtime.validate_typed_owner(
            &expected.tenant_id,
            &expected.session_id,
            &expected.fence,
        )?;
        let driver = &self.runtime.driver;
        driver.execute_typed_files_until(expected, files, deadline, authorize_and_commit)
    }

    fn capture_typed_checkpoint_until(
        &self,
        expected: &crate::TypedApprovalObservation,
        origins: &[String],
        deadline: Instant,
        authorize_and_commit: &mut dyn FnMut(
            &crate::TypedApprovalObservation,
        ) -> Result<(), ApprovedActionError>,
    ) -> Result<crate::CheckpointSnapshot, ApprovedActionError> {
        self.runtime.validate_typed_owner(
            &expected.tenant_id,
            &expected.session_id,
            &expected.fence,
        )?;
        let driver = &self.runtime.driver;
        driver.capture_typed_checkpoint_until(expected, origins, deadline, authorize_and_commit)
    }

    fn execute_typed_capture_until(
        &self,
        expected: &crate::TypedApprovalObservation,
        command: browserd_features::CaptureCommand,
        request: crate::GeneratedArtifactRequest,
        store: Arc<dyn crate::SandboxClient>,
        deadline: Instant,
        authorize_and_commit: &mut dyn FnMut(
            &crate::TypedApprovalObservation,
        ) -> Result<(), ApprovedActionError>,
    ) -> Result<crate::GeneratedCaptureResult, ApprovedActionError> {
        self.runtime.validate_typed_owner(
            &expected.tenant_id,
            &expected.session_id,
            &expected.fence,
        )?;
        let driver = &self.runtime.driver;
        driver.execute_typed_capture_until(
            expected,
            command,
            request,
            store,
            deadline,
            authorize_and_commit,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_privileged_evaluate_until(
        &self,
        tenant_id: &browserd_core::TenantId,
        session_id: &SessionId,
        page_id: &PageId,
        fence: &OwnershipFence,
        payload: &[u8],
        deadline: Instant,
        authorize_and_commit: &mut dyn FnMut(
            &LiveApprovalContext,
        ) -> Result<(), ApprovedActionError>,
    ) -> Result<ActionExecutionResult, ApprovedActionError> {
        self.runtime
            .primary_page(session_id, fence)
            .map_err(|_| ApprovedActionError::DispatchRevoked)?;
        self.runtime.driver.execute_privileged_evaluate_until(
            tenant_id,
            session_id,
            page_id,
            fence,
            payload,
            deadline,
            authorize_and_commit,
        )
    }

    fn capture_checkpoint_until(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        fence: &OwnershipFence,
        origins: &[String],
        deadline: Instant,
    ) -> Result<crate::CheckpointSnapshot, crate::CheckpointError> {
        self.runtime
            .primary_page(session_id, fence)
            .map_err(|_| crate::CheckpointError::Rejected)?;
        self.runtime
            .driver
            .capture_checkpoint_until(tenant_id, session_id, fence, origins, deadline)
    }

    fn restore_checkpoint_until(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        primary_page: &PageId,
        fence: &OwnershipFence,
        snapshot: crate::CheckpointSnapshot,
        deadline: Instant,
    ) -> Result<(), crate::CheckpointError> {
        let expected = self
            .runtime
            .primary_page(session_id, fence)
            .map_err(|_| crate::CheckpointError::Rejected)?;
        if &expected != primary_page {
            return Err(crate::CheckpointError::Rejected);
        }
        self.runtime.driver.restore_checkpoint_until(
            tenant_id,
            session_id,
            primary_page,
            fence,
            snapshot,
            deadline,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn inspect_secret_fill_target_until(
        &self,
        tenant_id: &browserd_core::TenantId,
        session_id: &SessionId,
        page_id: &PageId,
        fence: &OwnershipFence,
        node_ref: &str,
        deadline: Instant,
    ) -> Result<crate::SecretFillTarget, crate::SecretFillError> {
        self.runtime
            .primary_page(session_id, fence)
            .map_err(|_| crate::SecretFillError::Rejected)?;
        self.runtime.driver.inspect_secret_fill_target_until(
            tenant_id, session_id, page_id, fence, node_ref, deadline,
        )
    }

    fn execute_secret_fill_until(
        &self,
        target: &crate::SecretFillTarget,
        secret: crate::ResolvedSecret,
        deadline: Instant,
        authorize_and_commit: &mut dyn FnMut(
            &crate::SecretFillTarget,
        ) -> Result<(), crate::SecretFillError>,
    ) -> Result<ActionExecutionResult, crate::SecretFillError> {
        self.runtime
            .primary_page(&target.session_id, &target.fence)
            .map_err(|_| crate::SecretFillError::Rejected)?;
        self.runtime.driver.execute_secret_fill_until(
            target,
            secret,
            deadline,
            authorize_and_commit,
        )
    }

    fn execute_file_attachment_until(
        &self,
        session_id: &SessionId,
        page_id: &PageId,
        fence: &OwnershipFence,
        node_ref: &str,
        files: Vec<crate::BrowserFileAttachment>,
        deadline: Instant,
    ) -> ActionExecutionResult {
        if self.runtime.primary_page(session_id, fence).is_err() {
            return ActionExecutionResult::FailedKnown("files_rejected".to_owned());
        }
        self.runtime
            .driver
            .execute_file_attachment_until(session_id, page_id, fence, node_ref, files, deadline)
    }

    fn pending_browser_downloads(
        &self,
        session_id: &SessionId,
        fence: &OwnershipFence,
        limit: usize,
    ) -> Result<Vec<crate::BrowserDownloadCompletion>, DependencyError> {
        self.runtime.primary_page(session_id, fence)?;
        self.runtime
            .driver
            .pending_browser_downloads(session_id, fence, limit)
    }

    fn open_browser_download(
        &self,
        completion: &crate::BrowserDownloadCompletion,
    ) -> Result<crate::BrowserDownloadFile, DependencyError> {
        self.runtime
            .primary_page(&completion.session_id, &completion.fence)?;
        self.runtime.driver.open_browser_download(completion)
    }

    fn ack_browser_download(
        &self,
        completion: &crate::BrowserDownloadCompletion,
    ) -> Result<(), DependencyError> {
        self.runtime
            .primary_page(&completion.session_id, &completion.fence)?;
        self.runtime.driver.ack_browser_download(completion)
    }

    fn reject_browser_download(
        &self,
        completion: &crate::BrowserDownloadCompletion,
    ) -> Result<(), DependencyError> {
        self.runtime
            .primary_page(&completion.session_id, &completion.fence)?;
        self.runtime.driver.reject_browser_download(completion)
    }

    fn viewer_rebind(
        &self,
        session_id: &SessionId,
        page_id: &PageId,
        fence: &OwnershipFence,
    ) -> Result<u64, DependencyError> {
        self.runtime
            .driver
            .viewer_rebind(session_id, page_id, fence)
    }
    fn viewer_start(
        &self,
        session_id: &SessionId,
        page_id: &PageId,
        fence: &OwnershipFence,
    ) -> Result<(), DependencyError> {
        self.runtime.driver.viewer_start(session_id, page_id, fence)
    }
    fn viewer_stop(
        &self,
        session_id: &SessionId,
        page_id: &PageId,
        fence: &OwnershipFence,
    ) -> Result<(), DependencyError> {
        self.runtime.driver.viewer_stop(session_id, page_id, fence)
    }
    fn viewer_frame(
        &self,
        session_id: &SessionId,
        page_id: &PageId,
        fence: &OwnershipFence,
    ) -> Result<Option<crate::WorkerViewerFrame>, DependencyError> {
        self.viewer_frame_after(session_id, page_id, fence, 0)
    }
    fn viewer_frame_after(
        &self,
        session_id: &SessionId,
        page_id: &PageId,
        fence: &OwnershipFence,
        after_frame_id: u64,
    ) -> Result<Option<crate::WorkerViewerFrame>, DependencyError> {
        self.runtime
            .driver
            .viewer_frame_after(session_id, page_id, fence, after_frame_id)
    }
    fn viewer_input(
        &self,
        session_id: &SessionId,
        page_id: &PageId,
        fence: &OwnershipFence,
        transform_epoch: u64,
        message: &crate::ViewerClientMessage,
    ) -> Result<(), DependencyError> {
        self.runtime
            .driver
            .viewer_input(session_id, page_id, fence, transform_epoch, message)
    }
    fn viewer_cleanup(
        &self,
        session_id: &SessionId,
        page_id: &PageId,
        fence: &OwnershipFence,
        cleanup: &browserd_viewer::InputCleanup,
    ) -> Result<(), DependencyError> {
        self.runtime
            .driver
            .viewer_cleanup(session_id, page_id, fence, cleanup)
    }
    fn execute_capture_until(
        &self,
        session_id: &SessionId,
        page_id: &PageId,
        command: browserd_features::CaptureCommand,
        request: crate::GeneratedArtifactRequest,
        store: Arc<dyn crate::SandboxClient>,
        deadline: Instant,
    ) -> Result<crate::GeneratedCaptureResult, DependencyError> {
        self.runtime
            .driver
            .execute_capture_until(session_id, page_id, command, request, store, deadline)
    }
    fn qualify(&self) -> Result<(), DependencyError> {
        self.runtime.driver.qualify()
    }

    fn shard_managed_contexts(&self) -> bool {
        true
    }

    fn create_context(&self, _session_id: &SessionId) -> Result<PageId, DependencyError> {
        Err(DependencyError::Rejected)
    }

    fn create_context_fenced(
        &self,
        session_id: &SessionId,
        fence: &OwnershipFence,
    ) -> Result<PageId, DependencyError> {
        futures::executor::block_on(self.actor.attach_session(
            &self.shard_fence,
            session_id.clone(),
            fence.clone(),
        ))
        .map_err(map_actor_error)?;
        self.runtime.primary_page(session_id, fence)
    }

    fn create_context_owned(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        fence: &OwnershipFence,
    ) -> Result<PageId, DependencyError> {
        futures::executor::block_on(self.create_context_owned_async(tenant_id, session_id, fence))
    }

    fn create_context_owned_with_options(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        fence: &OwnershipFence,
        options: &WorkerSessionOptionsV1,
    ) -> Result<PageId, DependencyError> {
        futures::executor::block_on(
            self.create_context_owned_with_options_async(tenant_id, session_id, fence, options),
        )
    }

    fn close_context(&self, session_id: &SessionId) -> Result<(), DependencyError> {
        let fence = {
            let contexts = self
                .runtime
                .contexts
                .lock()
                .map_err(|_| DependencyError::Unavailable)?;
            contexts
                .get(session_id)
                .map(|context| context.fence.clone())
        };
        match fence {
            Some(fence) => self.close_context_fenced(session_id, &fence),
            None => Ok(()),
        }
    }

    fn close_context_fenced(
        &self,
        session_id: &SessionId,
        fence: &OwnershipFence,
    ) -> Result<(), DependencyError> {
        futures::executor::block_on(self.close_context_fenced_async(session_id, fence))
    }

    fn create_page(&self, session_id: &SessionId) -> Result<PageId, DependencyError> {
        self.runtime.driver.create_page(session_id)
    }

    fn close_page(&self, session_id: &SessionId, page_id: &PageId) -> Result<(), DependencyError> {
        self.runtime.driver.close_page(session_id, page_id)
    }

    fn activate_page(
        &self,
        session_id: &SessionId,
        page_id: &PageId,
    ) -> Result<(), DependencyError> {
        self.runtime.driver.activate_page(session_id, page_id)
    }

    fn execute_action(
        &self,
        session_id: &SessionId,
        page_id: Option<&PageId>,
        payload: &[u8],
    ) -> ActionExecutionResult {
        self.runtime
            .driver
            .execute_action(session_id, page_id, payload)
    }

    fn execute_action_until(
        &self,
        session_id: &SessionId,
        page_id: Option<&PageId>,
        payload: &[u8],
        deadline: Instant,
    ) -> ActionExecutionResult {
        self.runtime
            .driver
            .execute_action_until(session_id, page_id, payload, deadline)
    }

    fn inspect_approval_context(
        &self,
        session_id: &SessionId,
        page_id: &PageId,
        proposal: &CanonicalActionProposal,
    ) -> Result<LiveApprovalContext, DependencyError> {
        self.runtime
            .driver
            .inspect_approval_context(session_id, page_id, proposal)
    }

    fn execute_approved_action(
        &self,
        session_id: &SessionId,
        page_id: &PageId,
        payload: &[u8],
        proposal: &CanonicalActionProposal,
        inspected: &LiveApprovalContext,
        authorize_and_commit: &mut dyn FnMut(
            &LiveApprovalContext,
        ) -> Result<(), ApprovedActionError>,
    ) -> Result<ActionExecutionResult, ApprovedActionError> {
        self.runtime.driver.execute_approved_action(
            session_id,
            page_id,
            payload,
            proposal,
            inspected,
            authorize_and_commit,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_approved_action_until(
        &self,
        session_id: &SessionId,
        page_id: &PageId,
        payload: &[u8],
        proposal: &CanonicalActionProposal,
        inspected: &LiveApprovalContext,
        deadline: Instant,
        authorize_and_commit: &mut dyn FnMut(
            &LiveApprovalContext,
        ) -> Result<(), ApprovedActionError>,
    ) -> Result<ActionExecutionResult, ApprovedActionError> {
        self.runtime.driver.execute_approved_action_until(
            session_id,
            page_id,
            payload,
            proposal,
            inspected,
            deadline,
            authorize_and_commit,
        )
    }

    fn cancel_action(
        &self,
        session_id: &SessionId,
        action_id: &ActionId,
    ) -> Result<bool, DependencyError> {
        self.runtime.driver.cancel_action(session_id, action_id)
    }
}

fn map_dependency_error(error: DependencyError) -> ShardRuntimeError {
    match error {
        DependencyError::Unavailable => ShardRuntimeError::Unavailable,
        DependencyError::Rejected => ShardRuntimeError::Rejected,
        DependencyError::OutcomeUncertain => ShardRuntimeError::OutcomeUncertain,
    }
}

fn map_actor_error(error: ShardActorError) -> DependencyError {
    match error {
        ShardActorError::Runtime(ShardRuntimeError::OutcomeUncertain) => {
            DependencyError::OutcomeUncertain
        }
        ShardActorError::Runtime(ShardRuntimeError::Unavailable)
        | ShardActorError::ActorStopped
        | ShardActorError::MailboxFull => DependencyError::Unavailable,
        _ => DependencyError::Rejected,
    }
}
