use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::time::{Duration, Instant};

use browser_worker::{
    ProvisionedSessionShard, RoutedArtifactStore, SessionShardFactory, SessionShardLifecycle,
    SessionShardRouter,
};
use browserd_core::{ActionId, ArtifactId, PageId, SessionId, TenantId, WorkerId};
use browserd_policy::CanonicalActionProposal;
use browserd_session::OwnershipFence;
use browserd_worker::{
    ActionExecutionResult, ApprovedActionError, ArtifactStoreReceipt, ArtifactStoreRequest,
    ChromiumDriver, DependencyError, LiveApprovalContext, SandboxClient, UnavailableChromiumDriver,
    WorkerSessionOptionsV1, WorkerViewport,
};

const TEST_TIMEOUT: Duration = Duration::from_secs(2);

struct CallGate {
    entered: mpsc::Sender<()>,
    released: Mutex<bool>,
    wake: Condvar,
}

impl CallGate {
    fn new() -> (Arc<Self>, mpsc::Receiver<()>) {
        let (entered, receiver) = mpsc::channel();
        (
            Arc::new(Self {
                entered,
                released: Mutex::new(false),
                wake: Condvar::new(),
            }),
            receiver,
        )
    }

    fn block(&self) -> Result<(), DependencyError> {
        self.entered
            .send(())
            .map_err(|_| DependencyError::Unavailable)?;
        let mut released = self
            .released
            .lock()
            .map_err(|_| DependencyError::Unavailable)?;
        while !*released {
            released = self
                .wake
                .wait(released)
                .map_err(|_| DependencyError::Unavailable)?;
        }
        Ok(())
    }

    fn release(&self) {
        if let Ok(mut released) = self.released.lock() {
            *released = true;
            self.wake.notify_all();
        }
    }
}

#[derive(Default)]
struct Lifecycle {
    qualifications: AtomicUsize,
    heartbeats: AtomicUsize,
    terminations: AtomicUsize,
}

impl SessionShardLifecycle for Lifecycle {
    fn qualify(&self) -> Result<(), DependencyError> {
        self.qualifications.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn heartbeat(&self) -> Result<(), DependencyError> {
        self.heartbeats.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn terminate(&self, _fence: &OwnershipFence) -> Result<(), DependencyError> {
        self.terminations.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[derive(Default)]
struct Factory {
    creations: AtomicUsize,
    daemon_qualifications: AtomicUsize,
    daemon_heartbeats: AtomicUsize,
    lifecycles: Mutex<Vec<Arc<Lifecycle>>>,
}

impl Factory {
    fn lifecycles(&self) -> Option<Vec<Arc<Lifecycle>>> {
        self.lifecycles.lock().ok().map(|items| items.clone())
    }
}

impl SessionShardFactory for Factory {
    fn qualify_daemon(&self) -> Result<(), DependencyError> {
        self.daemon_qualifications.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn heartbeat_daemon(
        &self,
        _worker_id: &WorkerId,
        _worker_epoch: u64,
    ) -> Result<(), DependencyError> {
        self.daemon_heartbeats.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn create(
        &self,
        _tenant_id: &TenantId,
        _session_id: &SessionId,
        _fence: &OwnershipFence,
    ) -> Result<ProvisionedSessionShard, DependencyError> {
        self.creations.fetch_add(1, Ordering::SeqCst);
        let lifecycle = Arc::new(Lifecycle::default());
        self.lifecycles
            .lock()
            .map_err(|_| DependencyError::Unavailable)?
            .push(Arc::clone(&lifecycle));
        Ok(ProvisionedSessionShard::new(
            PageId::new(),
            Arc::new(UnavailableChromiumDriver),
            lifecycle,
        ))
    }
}

struct BlockingFactory {
    creations: AtomicUsize,
    gate: Arc<CallGate>,
    lifecycle: Arc<Lifecycle>,
}

impl BlockingFactory {
    fn new(gate: Arc<CallGate>) -> Self {
        Self {
            creations: AtomicUsize::new(0),
            gate,
            lifecycle: Arc::new(Lifecycle::default()),
        }
    }
}

impl SessionShardFactory for BlockingFactory {
    fn qualify_daemon(&self) -> Result<(), DependencyError> {
        Ok(())
    }

    fn heartbeat_daemon(
        &self,
        _worker_id: &WorkerId,
        _worker_epoch: u64,
    ) -> Result<(), DependencyError> {
        Ok(())
    }

    fn create(
        &self,
        _tenant_id: &TenantId,
        _session_id: &SessionId,
        _fence: &OwnershipFence,
    ) -> Result<ProvisionedSessionShard, DependencyError> {
        self.creations.fetch_add(1, Ordering::SeqCst);
        self.gate.block()?;
        Ok(ProvisionedSessionShard::new(
            PageId::new(),
            Arc::new(UnavailableChromiumDriver),
            self.lifecycle.clone(),
        ))
    }
}

struct OptionsFactory {
    creations: AtomicUsize,
    gate: Option<Arc<CallGate>>,
    observed: Mutex<Vec<WorkerSessionOptionsV1>>,
    page_id: PageId,
}

impl OptionsFactory {
    fn new(gate: Option<Arc<CallGate>>) -> Self {
        Self {
            creations: AtomicUsize::new(0),
            gate,
            observed: Mutex::new(Vec::new()),
            page_id: PageId::new(),
        }
    }
}

impl SessionShardFactory for OptionsFactory {
    fn qualify_daemon(&self) -> Result<(), DependencyError> {
        Ok(())
    }

    fn heartbeat_daemon(
        &self,
        _worker_id: &WorkerId,
        _worker_epoch: u64,
    ) -> Result<(), DependencyError> {
        Ok(())
    }

    fn create(
        &self,
        _tenant_id: &TenantId,
        _session_id: &SessionId,
        _fence: &OwnershipFence,
    ) -> Result<ProvisionedSessionShard, DependencyError> {
        Err(DependencyError::Rejected)
    }

    fn create_with_options(
        &self,
        _tenant_id: &TenantId,
        _session_id: &SessionId,
        _fence: &OwnershipFence,
        options: &WorkerSessionOptionsV1,
    ) -> Result<ProvisionedSessionShard, DependencyError> {
        self.creations.fetch_add(1, Ordering::SeqCst);
        self.observed
            .lock()
            .map_err(|_| DependencyError::Unavailable)?
            .push(options.clone());
        if let Some(gate) = self.gate.as_ref() {
            gate.block()?;
        }
        Ok(ProvisionedSessionShard::new(
            self.page_id.clone(),
            Arc::new(UnavailableChromiumDriver),
            Arc::new(Lifecycle::default()),
        ))
    }
}

struct BlockingLifecycle {
    qualification_gate: Arc<CallGate>,
    heartbeat_gate: Arc<CallGate>,
    terminations: AtomicUsize,
}

struct SignalingLifecycle {
    terminated: mpsc::SyncSender<()>,
}

impl SessionShardLifecycle for SignalingLifecycle {
    fn qualify(&self) -> Result<(), DependencyError> {
        Ok(())
    }

    fn heartbeat(&self) -> Result<(), DependencyError> {
        Ok(())
    }

    fn terminate(&self, _fence: &OwnershipFence) -> Result<(), DependencyError> {
        let _ = self.terminated.send(());
        Ok(())
    }
}

struct FixedProvisionFactory {
    shard: ProvisionedSessionShard,
}

impl SessionShardFactory for FixedProvisionFactory {
    fn qualify_daemon(&self) -> Result<(), DependencyError> {
        Ok(())
    }

    fn heartbeat_daemon(
        &self,
        _worker_id: &WorkerId,
        _worker_epoch: u64,
    ) -> Result<(), DependencyError> {
        Ok(())
    }

    fn create(
        &self,
        _tenant_id: &TenantId,
        _session_id: &SessionId,
        _fence: &OwnershipFence,
    ) -> Result<ProvisionedSessionShard, DependencyError> {
        Ok(self.shard.clone())
    }
}

impl SessionShardLifecycle for BlockingLifecycle {
    fn qualify(&self) -> Result<(), DependencyError> {
        self.qualification_gate.block()
    }

    fn heartbeat(&self) -> Result<(), DependencyError> {
        self.heartbeat_gate.block()
    }

    fn terminate(&self, _fence: &OwnershipFence) -> Result<(), DependencyError> {
        self.terminations.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

struct LockProbeFactory {
    creations: AtomicUsize,
    blocking_lifecycle: Arc<BlockingLifecycle>,
}

impl SessionShardFactory for LockProbeFactory {
    fn qualify_daemon(&self) -> Result<(), DependencyError> {
        Ok(())
    }

    fn heartbeat_daemon(
        &self,
        _worker_id: &WorkerId,
        _worker_epoch: u64,
    ) -> Result<(), DependencyError> {
        Ok(())
    }

    fn create(
        &self,
        _tenant_id: &TenantId,
        _session_id: &SessionId,
        _fence: &OwnershipFence,
    ) -> Result<ProvisionedSessionShard, DependencyError> {
        let creation = self.creations.fetch_add(1, Ordering::SeqCst);
        let lifecycle: Arc<dyn SessionShardLifecycle> = if creation == 0 {
            self.blocking_lifecycle.clone()
        } else {
            Arc::new(Lifecycle::default())
        };
        Ok(ProvisionedSessionShard::new(
            PageId::new(),
            Arc::new(UnavailableChromiumDriver),
            lifecycle,
        ))
    }
}

struct RejectArtifacts;

struct DeadlineDriver {
    observed_deadline: Mutex<Option<Instant>>,
    close_gate: Option<Arc<CallGate>>,
}

impl Default for DeadlineDriver {
    fn default() -> Self {
        Self {
            observed_deadline: Mutex::new(None),
            close_gate: None,
        }
    }
}

impl ChromiumDriver for DeadlineDriver {
    fn qualify(&self) -> Result<(), DependencyError> {
        Ok(())
    }

    fn create_context(&self, _session_id: &SessionId) -> Result<PageId, DependencyError> {
        Err(DependencyError::Rejected)
    }

    fn close_context(&self, _session_id: &SessionId) -> Result<(), DependencyError> {
        match self.close_gate.as_ref() {
            Some(gate) => gate.block(),
            None => Err(DependencyError::Rejected),
        }
    }

    fn create_page(&self, _session_id: &SessionId) -> Result<PageId, DependencyError> {
        Err(DependencyError::Rejected)
    }

    fn close_page(
        &self,
        _session_id: &SessionId,
        _page_id: &PageId,
    ) -> Result<(), DependencyError> {
        Err(DependencyError::Rejected)
    }

    fn activate_page(
        &self,
        _session_id: &SessionId,
        _page_id: &PageId,
    ) -> Result<(), DependencyError> {
        Err(DependencyError::Rejected)
    }

    fn execute_action(
        &self,
        _session_id: &SessionId,
        _page_id: Option<&PageId>,
        _payload: &[u8],
    ) -> ActionExecutionResult {
        ActionExecutionResult::FailedKnown("legacy_execution".to_owned())
    }

    fn execute_action_until(
        &self,
        _session_id: &SessionId,
        _page_id: Option<&PageId>,
        _payload: &[u8],
        deadline: Instant,
    ) -> ActionExecutionResult {
        if let Ok(mut observed) = self.observed_deadline.lock() {
            *observed = Some(deadline);
        }
        ActionExecutionResult::Succeeded(vec![9])
    }

    fn inspect_approval_context(
        &self,
        _session_id: &SessionId,
        _page_id: &PageId,
        _proposal: &CanonicalActionProposal,
    ) -> Result<LiveApprovalContext, DependencyError> {
        Err(DependencyError::Rejected)
    }

    fn execute_approved_action(
        &self,
        _session_id: &SessionId,
        _page_id: &PageId,
        _payload: &[u8],
        _proposal: &CanonicalActionProposal,
        _inspected: &LiveApprovalContext,
        _authorize_and_commit: &mut dyn FnMut(
            &LiveApprovalContext,
        ) -> Result<(), ApprovedActionError>,
    ) -> Result<ActionExecutionResult, ApprovedActionError> {
        Err(ApprovedActionError::Unavailable)
    }

    fn cancel_action(
        &self,
        _session_id: &SessionId,
        _action_id: &ActionId,
    ) -> Result<bool, DependencyError> {
        Err(DependencyError::Rejected)
    }
}

struct DeadlineFactory {
    driver: Arc<DeadlineDriver>,
    lifecycle: Arc<Lifecycle>,
}

impl SessionShardFactory for DeadlineFactory {
    fn qualify_daemon(&self) -> Result<(), DependencyError> {
        Ok(())
    }

    fn heartbeat_daemon(
        &self,
        _worker_id: &WorkerId,
        _worker_epoch: u64,
    ) -> Result<(), DependencyError> {
        Ok(())
    }

    fn create(
        &self,
        _tenant_id: &TenantId,
        _session_id: &SessionId,
        _fence: &OwnershipFence,
    ) -> Result<ProvisionedSessionShard, DependencyError> {
        Ok(ProvisionedSessionShard::new(
            PageId::new(),
            self.driver.clone(),
            self.lifecycle.clone(),
        ))
    }
}

impl RoutedArtifactStore for RejectArtifacts {
    fn store(
        &self,
        _request: &ArtifactStoreRequest,
    ) -> Result<ArtifactStoreReceipt, DependencyError> {
        Err(DependencyError::Rejected)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ArtifactEffect {
    tenant_id: TenantId,
    session_id: SessionId,
    artifact_id: ArtifactId,
    fence: OwnershipFence,
}

#[derive(Default)]
struct RecordingArtifacts {
    calls: AtomicUsize,
    effects: Mutex<Vec<ArtifactEffect>>,
}

impl RecordingArtifacts {
    fn effects(&self) -> Option<Vec<ArtifactEffect>> {
        self.effects.lock().ok().map(|effects| effects.clone())
    }
}

impl RoutedArtifactStore for RecordingArtifacts {
    fn store(
        &self,
        request: &ArtifactStoreRequest,
    ) -> Result<ArtifactStoreReceipt, DependencyError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.effects
            .lock()
            .map_err(|_| DependencyError::Unavailable)?
            .push(ArtifactEffect {
                tenant_id: request.key().tenant_id().clone(),
                session_id: request.key().session_id().clone(),
                artifact_id: request.key().artifact_id().clone(),
                fence: request.fence().clone(),
            });
        Err(DependencyError::Rejected)
    }
}

fn worker() -> Option<WorkerId> {
    let worker = WorkerId::new("router-worker");
    assert!(worker.is_ok());
    worker.ok()
}

fn fence(worker: &WorkerId, placement_version: u64) -> OwnershipFence {
    OwnershipFence::new(worker.clone(), 7, placement_version, 1)
}

fn session_options(profile: &str) -> WorkerSessionOptionsV1 {
    WorkerSessionOptionsV1 {
        backend: None,
        workload_class_hint: "interactive".to_owned(),
        viewport: WorkerViewport {
            width: 1280,
            height: 720,
            device_scale_factor: 1,
        },
        locale: "ko-KR".to_owned(),
        timezone: "Asia/Seoul".to_owned(),
        user_agent: Some("browserd-test-agent".to_owned()),
        network_policy_id: "public-web-default".to_owned(),
        network_class: "public".to_owned(),
        checkpoint_ref: None,
        dialog_policy: "auto_dismiss".to_owned(),
        feature_profile: profile.to_owned(),
        ttl_seconds: 1_800,
        idle_timeout_seconds: 600,
        metadata: BTreeMap::from([("agent_run_id".to_owned(), "router-options".to_owned())]),
    }
}

fn router<F, A>(
    factory: Arc<F>,
    artifacts: Arc<A>,
    max_sessions: usize,
) -> Option<SessionShardRouter<F, A>>
where
    F: SessionShardFactory,
    A: RoutedArtifactStore,
{
    let worker = worker()?;
    let router = SessionShardRouter::new(worker, 7, factory, artifacts, max_sessions);
    assert!(router.is_ok());
    router.ok()
}

fn artifact_request(
    tenant_id: &TenantId,
    session_id: &SessionId,
    fence: &OwnershipFence,
) -> Option<ArtifactStoreRequest> {
    let request = ArtifactStoreRequest::new(
        tenant_id.clone(),
        session_id.clone(),
        ArtifactId::new(),
        fence.clone(),
        b"routed artifact".to_vec(),
        "application/octet-stream",
        64,
    );
    assert!(request.is_ok());
    request.ok()
}

#[test]
fn exact_create_retry_publishes_one_session_shard() {
    let factory = Arc::new(Factory::default());
    let Some(router) = router(Arc::clone(&factory), Arc::new(RejectArtifacts), 8) else {
        return;
    };
    let Some(worker) = worker() else {
        return;
    };
    let tenant = TenantId::new();
    let session = SessionId::new();
    let ownership = fence(&worker, 11);

    let first = router.create_context_owned(&tenant, &session, &ownership);
    let second = router.create_context_owned(&tenant, &session, &ownership);

    assert!(first.is_ok());
    assert_eq!(second, first);
    assert_eq!(factory.creations.load(Ordering::SeqCst), 1);
    assert!(router.shard_managed_contexts());
}

#[test]
fn create_with_options_forwards_the_exact_v1_options_to_the_factory() {
    let factory = Arc::new(OptionsFactory::new(None));
    let Some(router) = router(Arc::clone(&factory), Arc::new(RejectArtifacts), 8) else {
        return;
    };
    let Some(worker) = worker() else {
        return;
    };
    let options = session_options("standard");
    let result = router.create_context_owned_with_options(
        &TenantId::new(),
        &SessionId::new(),
        &fence(&worker, 41),
        &options,
    );

    assert!(result.is_ok());
    assert_eq!(factory.creations.load(Ordering::SeqCst), 1);
    assert!(
        factory
            .observed
            .lock()
            .ok()
            .is_some_and(|observed| observed.as_slice() == [options])
    );
}

#[test]
fn concurrent_exact_options_retry_shares_one_factory_flight_and_page() {
    let (gate, entered) = CallGate::new();
    let factory = Arc::new(OptionsFactory::new(Some(Arc::clone(&gate))));
    let Some(router) = router(Arc::clone(&factory), Arc::new(RejectArtifacts), 8).map(Arc::new)
    else {
        return;
    };
    let Some(worker) = worker() else {
        return;
    };
    let tenant = TenantId::new();
    let session = SessionId::new();
    let ownership = fence(&worker, 42);
    let options = session_options("standard");
    let first_router = Arc::clone(&router);
    let first_tenant = tenant.clone();
    let first_session = session.clone();
    let first_ownership = ownership.clone();
    let first_options = options.clone();
    let first = std::thread::spawn(move || {
        first_router.create_context_owned_with_options(
            &first_tenant,
            &first_session,
            &first_ownership,
            &first_options,
        )
    });
    assert!(entered.recv_timeout(TEST_TIMEOUT).is_ok());

    let second_router = Arc::clone(&router);
    let (second_sender, second_receiver) = mpsc::channel();
    let second = std::thread::spawn(move || {
        let result = second_router
            .create_context_owned_with_options(&tenant, &session, &ownership, &options);
        let _ = second_sender.send(result.clone());
        result
    });
    assert!(
        second_receiver
            .recv_timeout(Duration::from_millis(100))
            .is_err()
    );
    assert_eq!(factory.creations.load(Ordering::SeqCst), 1);

    gate.release();
    let first = first.join();
    let second = second.join();
    assert!(first.is_ok());
    assert!(second.is_ok());
    assert_eq!(second.ok(), first.ok());
    assert_eq!(factory.creations.load(Ordering::SeqCst), 1);
}

#[test]
fn concurrent_retry_with_different_options_is_rejected_without_a_second_factory_effect() {
    let (gate, entered) = CallGate::new();
    let factory = Arc::new(OptionsFactory::new(Some(Arc::clone(&gate))));
    let Some(router) = router(Arc::clone(&factory), Arc::new(RejectArtifacts), 8).map(Arc::new)
    else {
        return;
    };
    let Some(worker) = worker() else {
        return;
    };
    let tenant = TenantId::new();
    let session = SessionId::new();
    let ownership = fence(&worker, 43);
    let first_router = Arc::clone(&router);
    let first_tenant = tenant.clone();
    let first_session = session.clone();
    let first_ownership = ownership.clone();
    let first = std::thread::spawn(move || {
        first_router.create_context_owned_with_options(
            &first_tenant,
            &first_session,
            &first_ownership,
            &session_options("standard"),
        )
    });
    assert!(entered.recv_timeout(TEST_TIMEOUT).is_ok());

    assert_eq!(
        router.create_context_owned_with_options(
            &tenant,
            &session,
            &ownership,
            &session_options("privileged"),
        ),
        Err(DependencyError::Rejected)
    );
    assert_eq!(factory.creations.load(Ordering::SeqCst), 1);

    gate.release();
    assert!(first.join().is_ok_and(|result| result.is_ok()));
    assert_eq!(factory.creations.load(Ordering::SeqCst), 1);
}

#[test]
fn action_deadline_is_delegated_to_the_routed_driver() {
    let driver = Arc::new(DeadlineDriver::default());
    let factory = Arc::new(DeadlineFactory {
        driver: Arc::clone(&driver),
        lifecycle: Arc::new(Lifecycle::default()),
    });
    let Some(router) = router(factory, Arc::new(RejectArtifacts), 8) else {
        return;
    };
    let Some(worker) = worker() else {
        return;
    };
    let tenant_id = TenantId::new();
    let session_id = SessionId::new();
    let ownership = fence(&worker, 11);
    assert!(
        router
            .create_context_owned(&tenant_id, &session_id, &ownership)
            .is_ok()
    );
    let deadline = Instant::now() + Duration::from_secs(1);
    assert_eq!(
        router.execute_action_until(&session_id, None, b"deadline", deadline),
        ActionExecutionResult::Succeeded(vec![9])
    );
    assert_eq!(
        driver
            .observed_deadline
            .lock()
            .ok()
            .and_then(|observed| *observed),
        Some(deadline)
    );
}

#[test]
fn concurrent_exact_create_is_linearized_to_one_factory_effect() {
    let factory = Arc::new(Factory::default());
    let Some(router) = router(Arc::clone(&factory), Arc::new(RejectArtifacts), 8).map(Arc::new)
    else {
        return;
    };
    let Some(worker) = worker() else {
        return;
    };
    let tenant = TenantId::new();
    let session = SessionId::new();
    let ownership = fence(&worker, 12);
    let other_router = Arc::clone(&router);
    let other_tenant = tenant.clone();
    let other_session = session.clone();
    let other_ownership = ownership.clone();
    let other = std::thread::spawn(move || {
        other_router.create_context_owned(&other_tenant, &other_session, &other_ownership)
    });

    let first = router.create_context_owned(&tenant, &session, &ownership);
    let second = other.join();

    assert!(first.is_ok());
    assert!(second.is_ok());
    assert_eq!(second.ok(), Some(first));
    assert_eq!(factory.creations.load(Ordering::SeqCst), 1);
}

#[test]
fn provisioning_reserves_capacity_before_the_factory_create_completes() {
    let (gate, entered) = CallGate::new();
    let factory = Arc::new(BlockingFactory::new(Arc::clone(&gate)));
    let Some(router) = router(Arc::clone(&factory), Arc::new(RejectArtifacts), 1).map(Arc::new)
    else {
        return;
    };
    let Some(worker) = worker() else {
        return;
    };
    let first_tenant = TenantId::new();
    let first_session = SessionId::new();
    let first_fence = fence(&worker, 30);
    let first_router = Arc::clone(&router);
    let first = std::thread::spawn(move || {
        first_router.create_context_owned(&first_tenant, &first_session, &first_fence)
    });
    let first_entered = entered.recv_timeout(TEST_TIMEOUT);

    let second_tenant = TenantId::new();
    let second_session = SessionId::new();
    let second_fence = fence(&worker, 31);
    let second_router = Arc::clone(&router);
    let (second_sender, second_receiver) = mpsc::channel();
    let second = std::thread::spawn(move || {
        let result =
            second_router.create_context_owned(&second_tenant, &second_session, &second_fence);
        let _ = second_sender.send(result);
    });
    let second_before_release = second_receiver.recv_timeout(TEST_TIMEOUT);
    let factory_effects_before_release = factory.creations.load(Ordering::SeqCst);

    gate.release();
    let first_result = first.join();
    let second_join = second.join();

    assert!(first_entered.is_ok());
    assert!(matches!(second_before_release, Ok(Err(_))));
    assert_eq!(factory_effects_before_release, 1);
    assert!(matches!(first_result, Ok(Ok(_))));
    assert!(second_join.is_ok());
    assert_eq!(factory.creations.load(Ordering::SeqCst), 1);
}

#[test]
fn close_waits_for_same_session_create_publish_then_terminalizes_exactly_once() {
    let (gate, entered) = CallGate::new();
    let factory = Arc::new(BlockingFactory::new(Arc::clone(&gate)));
    let Some(router) = router(Arc::clone(&factory), Arc::new(RejectArtifacts), 8).map(Arc::new)
    else {
        return;
    };
    let Some(worker) = worker() else {
        return;
    };
    let tenant = TenantId::new();
    let session = SessionId::new();
    let ownership = fence(&worker, 32);
    let create_router = Arc::clone(&router);
    let create_tenant = tenant.clone();
    let create_session = session.clone();
    let create_fence = ownership.clone();
    let create = std::thread::spawn(move || {
        create_router.create_context_owned(&create_tenant, &create_session, &create_fence)
    });
    let create_entered = entered.recv_timeout(TEST_TIMEOUT);

    let close_router = Arc::clone(&router);
    let close_session = session.clone();
    let close_fence = ownership.clone();
    let (close_started_sender, close_started_receiver) = mpsc::channel();
    let (close_result_sender, close_result_receiver) = mpsc::channel();
    let close = std::thread::spawn(move || {
        let _ = close_started_sender.send(());
        let result = close_router.close_context_fenced(&close_session, &close_fence);
        let _ = close_result_sender.send(result);
    });
    let close_started = close_started_receiver.recv_timeout(TEST_TIMEOUT);
    let close_before_publish = close_result_receiver.recv_timeout(TEST_TIMEOUT);

    gate.release();
    let create_result = create.join();
    let close_result = close.join();
    let published_close_result = close_result_receiver.recv_timeout(TEST_TIMEOUT);

    assert!(create_entered.is_ok());
    assert!(close_started.is_ok());
    assert!(matches!(
        close_before_publish,
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    assert!(matches!(create_result, Ok(Ok(_))));
    assert!(close_result.is_ok());
    assert_eq!(published_close_result, Ok(Ok(())));
    assert_eq!(factory.lifecycle.terminations.load(Ordering::SeqCst), 1);
    assert_eq!(router.close_context_fenced(&session, &ownership), Ok(()));
    assert_eq!(factory.lifecycle.terminations.load(Ordering::SeqCst), 1);
    assert_eq!(
        router.create_context_owned(&tenant, &session, &ownership),
        Err(DependencyError::Rejected)
    );
    assert_eq!(factory.creations.load(Ordering::SeqCst), 1);
}

#[test]
fn cross_tenant_or_stale_fence_is_rejected_before_factory_effect() {
    let factory = Arc::new(Factory::default());
    let Some(router) = router(Arc::clone(&factory), Arc::new(RejectArtifacts), 8) else {
        return;
    };
    let Some(worker) = worker() else {
        return;
    };
    let tenant = TenantId::new();
    let other_tenant = TenantId::new();
    let session = SessionId::new();
    let ownership = fence(&worker, 13);
    assert!(
        router
            .create_context_owned(&tenant, &session, &ownership)
            .is_ok()
    );

    assert_eq!(
        router.create_context_owned(&other_tenant, &session, &ownership),
        Err(DependencyError::Rejected)
    );
    assert_eq!(
        router.create_context_owned(&tenant, &session, &fence(&worker, 14)),
        Err(DependencyError::Rejected)
    );
    assert_eq!(factory.creations.load(Ordering::SeqCst), 1);
}

#[test]
fn artifact_route_validates_active_namespace_and_full_fence_before_store_effect() {
    let factory = Arc::new(Factory::default());
    let artifacts = Arc::new(RecordingArtifacts::default());
    let Some(router) = router(Arc::clone(&factory), Arc::clone(&artifacts), 8) else {
        return;
    };
    let Some(worker) = worker() else {
        return;
    };
    let tenant = TenantId::new();
    let session = SessionId::new();
    let ownership = fence(&worker, 33);
    assert!(
        router
            .create_context_owned(&tenant, &session, &ownership)
            .is_ok()
    );

    let Some(valid) = artifact_request(&tenant, &session, &ownership) else {
        return;
    };
    let expected_effect = ArtifactEffect {
        tenant_id: tenant.clone(),
        session_id: session.clone(),
        artifact_id: valid.key().artifact_id().clone(),
        fence: ownership.clone(),
    };
    assert_eq!(
        SandboxClient::store_artifact(&router, &valid),
        Err(DependencyError::Rejected),
        "the active exact route must forward the underlying store result"
    );
    assert_eq!(artifacts.effects(), Some(vec![expected_effect]));

    let Some(cross_tenant) = artifact_request(&TenantId::new(), &session, &ownership) else {
        return;
    };
    assert_eq!(
        SandboxClient::store_artifact(&router, &cross_tenant),
        Err(DependencyError::Rejected)
    );

    let Some(unknown_session) = artifact_request(&tenant, &SessionId::new(), &ownership) else {
        return;
    };
    assert_eq!(
        SandboxClient::store_artifact(&router, &unknown_session),
        Err(DependencyError::Rejected)
    );

    let other_worker = WorkerId::new("other-router-worker");
    assert!(other_worker.is_ok());
    let Some(other_worker) = other_worker.ok() else {
        return;
    };
    let stale_fences = [
        OwnershipFence::new(other_worker, 7, 33, 1),
        OwnershipFence::new(worker.clone(), 8, 33, 1),
        OwnershipFence::new(worker.clone(), 7, 34, 1),
        OwnershipFence::new(worker, 7, 33, 2),
    ];
    for stale_fence in stale_fences {
        let Some(stale) = artifact_request(&tenant, &session, &stale_fence) else {
            return;
        };
        assert_eq!(
            SandboxClient::store_artifact(&router, &stale),
            Err(DependencyError::Rejected)
        );
    }
    assert_eq!(artifacts.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn exact_close_terminalizes_once_and_tombstones_the_session_identity() {
    let factory = Arc::new(Factory::default());
    let Some(router) = router(Arc::clone(&factory), Arc::new(RejectArtifacts), 8) else {
        return;
    };
    let Some(worker) = worker() else {
        return;
    };
    let tenant = TenantId::new();
    let session = SessionId::new();
    let ownership = fence(&worker, 15);
    assert!(
        router
            .create_context_owned(&tenant, &session, &ownership)
            .is_ok()
    );
    let Some(lifecycles) = factory.lifecycles() else {
        return;
    };
    let Some(lifecycle) = lifecycles.first() else {
        return;
    };

    assert_eq!(
        router.close_context_fenced(&session, &fence(&worker, 16)),
        Err(DependencyError::Rejected)
    );
    assert_eq!(lifecycle.terminations.load(Ordering::SeqCst), 0);
    assert_eq!(router.close_context_fenced(&session, &ownership), Ok(()));
    assert_eq!(router.close_context_fenced(&session, &ownership), Ok(()));
    assert_eq!(lifecycle.terminations.load(Ordering::SeqCst), 1);
    assert_eq!(
        router.create_context_owned(&tenant, &session, &ownership),
        Err(DependencyError::Rejected)
    );
    assert_eq!(factory.creations.load(Ordering::SeqCst), 1);
}

#[test]
fn blocked_context_cleanup_cannot_delay_terminal_shard_cleanup() {
    let (close_gate, _close_entered) = CallGate::new();
    let (terminated, termination_observed) = mpsc::sync_channel(1);
    let shard = ProvisionedSessionShard::new(
        PageId::new(),
        Arc::new(DeadlineDriver {
            observed_deadline: Mutex::new(None),
            close_gate: Some(Arc::clone(&close_gate)),
        }),
        Arc::new(SignalingLifecycle { terminated }),
    );
    let factory = Arc::new(FixedProvisionFactory { shard });
    let Some(router) = router(factory, Arc::new(RejectArtifacts), 1).map(Arc::new) else {
        return;
    };
    let Some(worker) = worker() else {
        return;
    };
    let tenant = TenantId::new();
    let session = SessionId::new();
    let ownership = fence(&worker, 44);
    assert!(
        router
            .create_context_owned(&tenant, &session, &ownership)
            .is_ok()
    );

    let close_router = Arc::clone(&router);
    let close_session = session.clone();
    let close_fence = ownership.clone();
    let close =
        std::thread::spawn(move || close_router.close_context_fenced(&close_session, &close_fence));
    let terminal_cleanup_before_driver_release =
        termination_observed.recv_timeout(Duration::from_millis(250));

    close_gate.release();
    let close_result = close.join();

    assert_eq!(terminal_cleanup_before_driver_release, Ok(()));
    assert!(matches!(close_result, Ok(Ok(()))));
}

#[test]
fn one_slow_renewal_does_not_hold_healthy_shards_behind_a_batch() {
    struct RenewalLifecycle {
        calls: AtomicUsize,
        active: AtomicUsize,
        peak: AtomicUsize,
        slow: Arc<CallGate>,
        completed: mpsc::Sender<()>,
    }
    impl SessionShardLifecycle for RenewalLifecycle {
        fn qualify(&self) -> Result<(), DependencyError> {
            Ok(())
        }
        fn heartbeat(&self) -> Result<(), DependencyError> {
            let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(active, Ordering::SeqCst);
            let result = if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                self.slow.block()
            } else {
                self.completed
                    .send(())
                    .map_err(|_| DependencyError::Unavailable)
            };
            self.active.fetch_sub(1, Ordering::SeqCst);
            result
        }
        fn terminate(&self, _: &OwnershipFence) -> Result<(), DependencyError> {
            Ok(())
        }
    }
    let (slow, entered) = CallGate::new();
    let (completed, observed) = mpsc::channel();
    let lifecycle = Arc::new(RenewalLifecycle {
        calls: AtomicUsize::new(0),
        active: AtomicUsize::new(0),
        peak: AtomicUsize::new(0),
        slow: slow.clone(),
        completed,
    });
    let factory = Arc::new(FixedProvisionFactory {
        shard: ProvisionedSessionShard::new(
            PageId::new(),
            Arc::new(UnavailableChromiumDriver),
            lifecycle.clone(),
        ),
    });
    let router = router(factory, Arc::new(RejectArtifacts), 32);
    assert!(router.is_some());
    let Some(router) = router.map(Arc::new) else {
        return;
    };
    let Some(worker) = worker() else {
        return;
    };
    for placement in 1..=32 {
        assert!(
            router
                .create_context_owned(
                    &TenantId::new(),
                    &SessionId::new(),
                    &fence(&worker, placement)
                )
                .is_ok()
        );
    }
    let heartbeat = std::thread::spawn({
        let router = router.clone();
        move || SandboxClient::heartbeat(router.as_ref(), &worker, 7)
    });
    let started = entered.recv_timeout(TEST_TIMEOUT);
    let deadline = Instant::now() + TEST_TIMEOUT;
    let mut healthy = 0;
    while healthy < 31 {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if observed.recv_timeout(remaining).is_err() {
            break;
        }
        healthy += 1;
    }
    slow.release();
    let result = heartbeat.join();
    assert!(started.is_ok());
    assert_eq!(
        healthy, 31,
        "one occupied lane cannot prevent all other queued shards from renewing"
    );
    assert!(matches!(result, Ok(Ok(()))));
    assert_eq!(lifecycle.calls.load(Ordering::SeqCst), 32);
    assert!(
        (2..=8).contains(&lifecycle.peak.load(Ordering::SeqCst)),
        "renewal concurrency stays finite"
    );
    assert_eq!(
        lifecycle.active.load(Ordering::SeqCst),
        0,
        "all workers are joined"
    );
}

#[test]
#[allow(clippy::expect_used)]
fn renewal_deduplicates_the_full_fence_and_observes_every_failure() {
    use browserd_core::{LaunchGeneration, OwnerFence, ShardFence, ShardId, WorkerEpoch};
    use browserd_worker::EngineInstance;

    struct FencedLifecycle {
        instance: EngineInstance,
        qualifications: AtomicUsize,
        calls: AtomicUsize,
        fail: bool,
    }
    impl SessionShardLifecycle for FencedLifecycle {
        fn kitesurf_lease_id(&self) -> Option<String> {
            Some("renewal-fixture".into())
        }
        fn engine_instance(&self) -> Option<EngineInstance> {
            Some(self.instance.clone())
        }
        fn qualify(&self) -> Result<(), DependencyError> {
            self.qualifications.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn heartbeat(&self) -> Result<(), DependencyError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                Err(DependencyError::OutcomeUncertain)
            } else {
                Ok(())
            }
        }
        fn terminate(&self, _: &OwnershipFence) -> Result<(), DependencyError> {
            Ok(())
        }
    }
    struct FenceFactory(Mutex<std::collections::VecDeque<Arc<FencedLifecycle>>>);
    impl SessionShardFactory for FenceFactory {
        fn qualify_daemon(&self) -> Result<(), DependencyError> {
            Ok(())
        }
        fn heartbeat_daemon(&self, _: &WorkerId, _: u64) -> Result<(), DependencyError> {
            Ok(())
        }
        fn create(
            &self,
            _: &TenantId,
            _: &SessionId,
            _: &OwnershipFence,
        ) -> Result<ProvisionedSessionShard, DependencyError> {
            let lifecycle = self
                .0
                .lock()
                .map_err(|_| DependencyError::Unavailable)?
                .pop_front()
                .ok_or(DependencyError::Rejected)?;
            Ok(ProvisionedSessionShard::new(
                PageId::new(),
                Arc::new(UnavailableChromiumDriver),
                lifecycle,
            ))
        }
    }
    let Some(worker) = worker() else {
        return;
    };
    let owner = OwnerFence::new(worker.clone(), WorkerEpoch::new(7).expect("nonzero epoch"));
    let shard = ShardId::new();
    let lifecycle = |instance, fail| {
        Arc::new(FencedLifecycle {
            instance,
            qualifications: AtomicUsize::new(0),
            calls: AtomicUsize::new(0),
            fail,
        })
    };
    let first = lifecycle(
        EngineInstance::Chromium(ShardFence::new(
            owner.clone(),
            shard.clone(),
            LaunchGeneration::new(1).expect("first generation"),
        )),
        true,
    );
    let next = lifecycle(
        EngineInstance::Chromium(ShardFence::new(
            owner,
            shard,
            LaunchGeneration::new(2).expect("next generation"),
        )),
        false,
    );
    let instance_id = uuid::Uuid::new_v4();
    let remote = |generation| {
        lifecycle(
            EngineInstance::Kitesurf {
                instance_id,
                connection_generation: std::num::NonZeroU64::new(generation)
                    .expect("nonzero generation"),
            },
            generation == 1,
        )
    };
    let remote_first = remote(1);
    let remote_next = remote(2);
    let factory = Arc::new(FenceFactory(Mutex::new(std::collections::VecDeque::from(
        [
            first.clone(),
            first.clone(),
            next.clone(),
            remote_first.clone(),
            remote_first.clone(),
            remote_next.clone(),
        ],
    ))));
    let router = router(factory, Arc::new(RejectArtifacts), 6);
    assert!(router.is_some());
    let Some(router) = router else {
        return;
    };
    let mut routes = Vec::new();
    for placement in 1..=6 {
        let id = SessionId::new();
        routes.push((id.clone(), fence(&worker, placement)));
        assert!(
            router
                .create_context_owned(&TenantId::new(), &id, &fence(&worker, placement))
                .is_ok()
        );
    }
    assert_eq!(ChromiumDriver::qualify(&router), Ok(()));
    assert_eq!(
        SandboxClient::heartbeat(&router, &worker, 7),
        Err(DependencyError::OutcomeUncertain)
    );
    assert_eq!(
        first.calls.load(Ordering::SeqCst),
        1,
        "shared physical owner renews once"
    );
    assert_eq!(
        next.calls.load(Ordering::SeqCst),
        1,
        "a different launch generation is not hidden by deduplication or another failure"
    );
    assert_eq!(remote_first.calls.load(Ordering::SeqCst), 1);
    for (index, (id, owner)) in routes.iter().enumerate() {
        assert_eq!(
            router.context_retirement_requested(id, owner),
            matches!(index, 3 | 4)
        );
    }
    assert_eq!(remote_next.calls.load(Ordering::SeqCst), 1);
    for lifecycle in [first, next, remote_first, remote_next] {
        assert_eq!(lifecycle.qualifications.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn heartbeat_and_qualification_cover_daemon_and_every_active_shard() {
    let factory = Arc::new(Factory::default());
    let Some(router) = router(Arc::clone(&factory), Arc::new(RejectArtifacts), 8) else {
        return;
    };
    let Some(worker) = worker() else {
        return;
    };
    for placement in [20, 21] {
        assert!(
            router
                .create_context_owned(
                    &TenantId::new(),
                    &SessionId::new(),
                    &fence(&worker, placement),
                )
                .is_ok()
        );
    }

    assert_eq!(ChromiumDriver::qualify(&router), Ok(()));
    assert_eq!(SandboxClient::heartbeat(&router, &worker, 7), Ok(()));
    assert_eq!(factory.daemon_qualifications.load(Ordering::SeqCst), 1);
    assert_eq!(factory.daemon_heartbeats.load(Ordering::SeqCst), 1);
    let Some(lifecycles) = factory.lifecycles() else {
        return;
    };
    assert_eq!(lifecycles.len(), 2);
    assert!(lifecycles.iter().all(|lifecycle| {
        lifecycle.qualifications.load(Ordering::SeqCst) == 1
            && lifecycle.heartbeats.load(Ordering::SeqCst) == 1
    }));
}

#[test]
fn blocking_external_health_calls_do_not_hold_the_global_router_lock() {
    let (qualification_gate, qualification_entered) = CallGate::new();
    let (heartbeat_gate, heartbeat_entered) = CallGate::new();
    let blocking_lifecycle = Arc::new(BlockingLifecycle {
        qualification_gate: Arc::clone(&qualification_gate),
        heartbeat_gate: Arc::clone(&heartbeat_gate),
        terminations: AtomicUsize::new(0),
    });
    let factory = Arc::new(LockProbeFactory {
        creations: AtomicUsize::new(0),
        blocking_lifecycle,
    });
    let Some(router) = router(Arc::clone(&factory), Arc::new(RejectArtifacts), 8).map(Arc::new)
    else {
        return;
    };
    let Some(worker) = worker() else {
        return;
    };
    let first_tenant = TenantId::new();
    let first_session = SessionId::new();
    let first_fence = fence(&worker, 40);
    let second_tenant = TenantId::new();
    let second_session = SessionId::new();
    let second_fence = fence(&worker, 41);
    assert!(
        router
            .create_context_owned(&first_tenant, &first_session, &first_fence)
            .is_ok()
    );
    assert!(
        router
            .create_context_owned(&second_tenant, &second_session, &second_fence)
            .is_ok()
    );

    let qualification_router = Arc::clone(&router);
    let qualification =
        std::thread::spawn(move || ChromiumDriver::qualify(qualification_router.as_ref()));
    let qualification_was_entered = qualification_entered.recv_timeout(TEST_TIMEOUT);

    let close_router = Arc::clone(&router);
    let close_session = second_session.clone();
    let close_fence = second_fence.clone();
    let (close_sender, close_receiver) = mpsc::channel();
    let close = std::thread::spawn(move || {
        let result = close_router.close_context_fenced(&close_session, &close_fence);
        let _ = close_sender.send(result);
    });
    let third_tenant = TenantId::new();
    let third_session = SessionId::new();
    let third_fence = fence(&worker, 42);
    let create_router = Arc::clone(&router);
    let create_tenant = third_tenant.clone();
    let create_session = third_session.clone();
    let create_fence = third_fence.clone();
    let (create_sender, create_receiver) = mpsc::channel();
    let create = std::thread::spawn(move || {
        let result =
            create_router.create_context_owned(&create_tenant, &create_session, &create_fence);
        let _ = create_sender.send(result);
    });
    let close_during_qualification = close_receiver.recv_timeout(TEST_TIMEOUT);
    let create_during_qualification = create_receiver.recv_timeout(TEST_TIMEOUT);

    qualification_gate.release();
    let qualification_result = qualification.join();
    let close_join = close.join();
    let create_join = create.join();

    assert!(qualification_was_entered.is_ok());
    assert_eq!(close_during_qualification, Ok(Ok(())));
    assert!(matches!(create_during_qualification, Ok(Ok(_))));
    assert!(matches!(qualification_result, Ok(Ok(()))));
    assert!(close_join.is_ok());
    assert!(create_join.is_ok());

    let heartbeat_router = Arc::clone(&router);
    let heartbeat_worker = worker.clone();
    let heartbeat = std::thread::spawn(move || {
        SandboxClient::heartbeat(heartbeat_router.as_ref(), &heartbeat_worker, 7)
    });
    let heartbeat_was_entered = heartbeat_entered.recv_timeout(TEST_TIMEOUT);

    let close_router = Arc::clone(&router);
    let close_session = third_session;
    let close_fence = third_fence;
    let (close_sender, close_receiver) = mpsc::channel();
    let close = std::thread::spawn(move || {
        let result = close_router.close_context_fenced(&close_session, &close_fence);
        let _ = close_sender.send(result);
    });
    let fourth_tenant = TenantId::new();
    let fourth_session = SessionId::new();
    let fourth_fence = fence(&worker, 43);
    let create_router = Arc::clone(&router);
    let (create_sender, create_receiver) = mpsc::channel();
    let create = std::thread::spawn(move || {
        let result =
            create_router.create_context_owned(&fourth_tenant, &fourth_session, &fourth_fence);
        let _ = create_sender.send(result);
    });
    let close_during_heartbeat = close_receiver.recv_timeout(TEST_TIMEOUT);
    let create_during_heartbeat = create_receiver.recv_timeout(TEST_TIMEOUT);

    heartbeat_gate.release();
    let heartbeat_result = heartbeat.join();
    let close_join = close.join();
    let create_join = create.join();

    assert!(heartbeat_was_entered.is_ok());
    assert_eq!(close_during_heartbeat, Ok(Ok(())));
    assert!(matches!(create_during_heartbeat, Ok(Ok(_))));
    assert!(matches!(heartbeat_result, Ok(Ok(()))));
    assert!(close_join.is_ok());
    assert!(create_join.is_ok());
}

#[path = "support/shared_placement_router.rs"]
mod shared_placement_router;

#[allow(clippy::expect_used)]
mod kitesurf_reclamation {
    use super::*;
    use browser_worker::KitesurfReclamationReceipt;
    use browserd_worker::{EngineInstance, WorkerIsolationProfile};
    use std::num::NonZeroU64;

    struct Lease {
        admitted: KitesurfReclamationReceipt,
        close_result: Result<(), DependencyError>,
        closes: AtomicUsize,
        observations: AtomicUsize,
        receipt: Mutex<Option<KitesurfReclamationReceipt>>,
        observe_gate: Option<Arc<CallGate>>,
    }

    impl SessionShardLifecycle for Lease {
        fn engine_instance(&self) -> Option<EngineInstance> {
            Some(EngineInstance::Kitesurf {
                instance_id: self.admitted.instance_id,
                connection_generation: self.admitted.connection_generation,
            })
        }

        fn kitesurf_lease_id(&self) -> Option<String> {
            Some(self.admitted.lease_id.clone())
        }

        fn qualify(&self) -> Result<(), DependencyError> {
            Ok(())
        }
        fn heartbeat(&self) -> Result<(), DependencyError> {
            if self.admitted.lease_id == "lost" {
                return Err(DependencyError::Unavailable);
            }
            Ok(())
        }
        fn terminate(&self, _: &OwnershipFence) -> Result<(), DependencyError> {
            self.closes.fetch_add(1, Ordering::SeqCst);
            self.close_result
        }

        fn observe_kitesurf_reclamation(
            &self,
        ) -> Result<Option<KitesurfReclamationReceipt>, DependencyError> {
            self.observations.fetch_add(1, Ordering::SeqCst);
            if let Some(gate) = &self.observe_gate {
                gate.block()?;
            }
            Ok(self.receipt.lock().expect("receipt").clone())
        }
    }

    fn fixture(
        lease_id: &str,
        close_result: Result<(), DependencyError>,
        observe_gate: Option<Arc<CallGate>>,
    ) -> (
        Arc<Lease>,
        Arc<SessionShardRouter<FixedProvisionFactory, RejectArtifacts>>,
    ) {
        let lease = Arc::new(Lease {
            admitted: KitesurfReclamationReceipt {
                tenant_id: TenantId::new(),
                session_id: SessionId::new(),
                fence: fence(&worker().expect("worker"), 1),
                instance_id: uuid::Uuid::new_v4(),
                connection_generation: NonZeroU64::MIN,
                lease_id: lease_id.into(),
            },
            close_result,
            observe_gate,
            closes: AtomicUsize::new(0),
            observations: AtomicUsize::new(0),
            receipt: Mutex::new(None),
        });
        let factory = Arc::new(FixedProvisionFactory {
            shard: ProvisionedSessionShard::with_isolation(
                PageId::new(),
                Arc::new(UnavailableChromiumDriver),
                lease.clone(),
                WorkerIsolationProfile::SharedContext,
            ),
        });
        let router = router(factory, Arc::new(RejectArtifacts), 1).expect("router");
        (lease, Arc::new(router))
    }

    #[test]
    fn lost_lease_fences_its_route_without_failing_daemon_renewal() {
        let (lease, router) = fixture("lost", Ok(()), None);
        let scope = &lease.admitted;
        router
            .create_context_owned(&scope.tenant_id, &scope.session_id, &scope.fence)
            .expect("create");
        SandboxClient::heartbeat(
            &*router,
            scope.fence.worker_id(),
            scope.fence.worker_epoch(),
        )
        .expect("daemon renewed");
        assert!(router.context_retirement_requested(&scope.session_id, &scope.fence));
        assert_eq!(
            router.create_page(&scope.session_id),
            Err(DependencyError::Rejected)
        );
        assert_eq!(
            router.close_context_fenced(&scope.session_id, &scope.fence),
            Err(DependencyError::OutcomeUncertain)
        );
        assert!(router.context_reclamation_pending(&scope.session_id, &scope.fence));
        *lease.receipt.lock().expect("receipt") = Some(scope.clone());
        router
            .close_context_fenced(&scope.session_id, &scope.fence)
            .expect("retired");
        assert_eq!(lease.closes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn ack_and_lost_ack_both_hold_capacity_until_the_exact_receipt() {
        for reply in [Ok(()), Err(DependencyError::OutcomeUncertain)] {
            let (lease, router) = fixture("lease-a", reply, None);
            let scope = &lease.admitted;
            let other = SessionId::new();
            router
                .create_context_owned(&scope.tenant_id, &scope.session_id, &scope.fence)
                .expect("admitted");
            assert_eq!(
                router.close_context_fenced(&scope.session_id, &scope.fence),
                Err(DependencyError::OutcomeUncertain)
            );
            assert_eq!(
                router.create_page(&scope.session_id),
                Err(DependencyError::Rejected)
            );

            for foreign in [
                KitesurfReclamationReceipt {
                    lease_id: "lease-b".into(),
                    ..scope.clone()
                },
                KitesurfReclamationReceipt {
                    tenant_id: TenantId::new(),
                    ..scope.clone()
                },
                KitesurfReclamationReceipt {
                    session_id: SessionId::new(),
                    ..scope.clone()
                },
                KitesurfReclamationReceipt {
                    fence: fence(&worker().expect("worker"), 2),
                    ..scope.clone()
                },
                KitesurfReclamationReceipt {
                    instance_id: uuid::Uuid::new_v4(),
                    ..scope.clone()
                },
                KitesurfReclamationReceipt {
                    connection_generation: NonZeroU64::new(2).expect("generation"),
                    ..scope.clone()
                },
            ] {
                *lease.receipt.lock().expect("receipt") = Some(foreign);
                assert_eq!(
                    router.close_context_fenced(&scope.session_id, &scope.fence),
                    Err(DependencyError::OutcomeUncertain)
                );
                assert_eq!(
                    router.create_context_owned(&scope.tenant_id, &other, &scope.fence),
                    Err(DependencyError::Unavailable)
                );
            }
            *lease.receipt.lock().expect("receipt") = Some(scope.clone());
            assert_eq!(
                router
                    .close_context_fenced(&scope.session_id, &fence(&worker().expect("worker"), 2)),
                Err(DependencyError::Rejected)
            );
            assert_eq!(
                router.create_context_owned(&scope.tenant_id, &other, &scope.fence),
                Err(DependencyError::Unavailable)
            );
            SandboxClient::heartbeat(
                &*router,
                scope.fence.worker_id(),
                scope.fence.worker_epoch(),
            )
            .expect("maintenance reconciles");
            router
                .create_context_owned(&scope.tenant_id, &other, &scope.fence)
                .expect("one available slot");
            let observations = lease.observations.load(Ordering::SeqCst);
            router
                .close_context_fenced(&scope.session_id, &scope.fence)
                .expect("replay reads tombstone");
            assert_eq!(lease.observations.load(Ordering::SeqCst), observations);
            assert_eq!(lease.closes.load(Ordering::SeqCst), 1);
            assert_eq!(
                router.create_context_owned(&scope.tenant_id, &SessionId::new(), &scope.fence),
                Err(DependencyError::Unavailable)
            );
        }
    }

    #[test]
    fn concurrent_close_and_maintenance_do_not_duplicate_dispatch_or_release() {
        let (gate, entered) = CallGate::new();
        let (lease, router) = fixture("lease-a", Ok(()), Some(gate.clone()));
        let scope = &lease.admitted;
        router
            .create_context_owned(&scope.tenant_id, &scope.session_id, &scope.fence)
            .expect("admitted");
        let close = || {
            let scope = scope.clone();
            let router = router.clone();
            std::thread::spawn(move || router.close_context_fenced(&scope.session_id, &scope.fence))
        };
        let first = close();
        let started = entered.recv_timeout(TEST_TIMEOUT);
        let second = close();
        let occupied =
            router.create_context_owned(&scope.tenant_id, &SessionId::new(), &scope.fence);
        let maintenance = SandboxClient::heartbeat(
            &*router,
            scope.fence.worker_id(),
            scope.fence.worker_epoch(),
        );
        *lease.receipt.lock().expect("receipt") = Some(scope.clone());
        gate.release();
        assert_eq!(started, Ok(()));
        assert_eq!(occupied, Err(DependencyError::Unavailable));
        assert_eq!(maintenance, Ok(()));
        assert_eq!(first.join().expect("first caller"), Ok(()));
        assert_eq!(second.join().expect("second caller"), Ok(()));
        assert_eq!(lease.closes.load(Ordering::SeqCst), 1);
        assert_eq!(lease.observations.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn placement_mismatch_cannot_release_without_reclamation() {
        let (lease, router) = fixture("lease-a", Ok(()), None);
        let scope = &lease.admitted;
        let other = SessionId::new();
        assert!(matches!(
            router.create_context_owned_with_placement(
                &scope.tenant_id,
                &scope.session_id,
                &scope.fence,
                None,
                WorkerIsolationProfile::DedicatedProcess,
            ),
            Err(DependencyError::OutcomeUncertain)
        ));
        assert_eq!(
            router.create_context_owned(&scope.tenant_id, &other, &scope.fence),
            Err(DependencyError::Unavailable)
        );
        *lease.receipt.lock().expect("receipt") = Some(scope.clone());
        router
            .close_context_fenced(&scope.session_id, &scope.fence)
            .expect("proof recovered");
        router
            .create_context_owned(&scope.tenant_id, &other, &scope.fence)
            .expect("slot reclaimed");
        assert_eq!(lease.closes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn missing_admitted_lease_never_becomes_routable_or_reclaimable() {
        let (lease, router) = fixture("", Ok(()), None);
        let scope = &lease.admitted;
        *lease.receipt.lock().expect("receipt") = Some(scope.clone());
        assert_eq!(
            router.create_context_owned(&scope.tenant_id, &scope.session_id, &scope.fence),
            Err(DependencyError::OutcomeUncertain)
        );
        assert_eq!(
            router.close_context_fenced(&scope.session_id, &scope.fence),
            Err(DependencyError::OutcomeUncertain)
        );
        assert_eq!(
            router.create_context_owned(&scope.tenant_id, &SessionId::new(), &scope.fence),
            Err(DependencyError::Unavailable)
        );
        assert_eq!(lease.closes.load(Ordering::SeqCst), 1);
        assert_eq!(lease.observations.load(Ordering::SeqCst), 0);
    }
}
