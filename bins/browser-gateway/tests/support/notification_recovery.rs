//! Real worker RPC, file-backed action journals and PostgreSQL. Inject faults
//! at the outbox boundary without requiring a live browser session.
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use browser_gateway::{GatewayWorkerPlacement, GatewayWorkerRuntime};
use browserd_actions::{
    ActionJournalLimits, ActionJournalPool, ActionJournalPoolConfig, ActionKind, ActionLedger,
    ActionRequest, CanonicalRequestHash, IdempotencyKey, JournalSessionScope,
    ReplayableActionJournal,
};
use browserd_api::ApiError;
use browserd_coordination::{
    EventCursor, EventOutbox, EventOutboxBlockingClient, OutboxEvent, StoreConfig,
};
use browserd_core::{
    ApprovalId, NotificationCommit, NotificationDescriptor, PageId, PlacementFence, SessionId,
    TenantId, WorkerId,
};
use browserd_session::{LeasePolicy, SessionTimeoutPolicy};
use browserd_worker::{
    ActionJournalConfig, AuthenticatedPeer, ControlEventJournal, InternalEndpoint,
    UnavailableChromiumDriver, UnavailableSandboxClient, WorkerConfig, WorkerControlPlane,
    WorkerControlPlaneRpcHandler, WorkerRpcBlockingClient, WorkerRpcClient, WorkerRpcConfig,
    WorkerRpcError, WorkerRpcRequest, WorkerRpcResponse, WorkerRpcServer, WorkerSessionFence,
};
use chrono::{DateTime, Utc};
use tempfile::TempDir;
use tokio::runtime::Runtime;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::{HEALTHY, LOSE_SINK_REPLY, Sink, UNAVAILABLE, postgres_sink};

const TIMEOUT: Duration = Duration::from_secs(5);

fn worker_id() -> WorkerId {
    WorkerId::new("notification-recovery").expect("worker")
}

fn gateway(
    client: Arc<WorkerRpcBlockingClient>,
    epoch: u64,
    sink: Arc<Sink>,
) -> GatewayWorkerRuntime<WorkerRpcBlockingClient> {
    GatewayWorkerRuntime::new(
        client,
        GatewayWorkerPlacement::new(worker_id(), epoch, 1, 1).expect("placement"),
    )
    .expect("gateway")
    .with_terminal_event_outbox(EventOutboxBlockingClient::spawn(sink, 2).expect("outbox client"))
}

struct Fixture {
    runtime: Runtime,
    socket_dir: TempDir,
    journals: TempDir,
    url: String,
}

impl Fixture {
    fn new() -> Option<Self> {
        let url = std::env::var("BROWSERD_COORDINATION_TEST_DATABASE_URL").ok()?;
        let private_dir = || {
            tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
                .expect("private directory")
        };
        Some(Self {
            runtime: tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("runtime"),
            socket_dir: private_dir(),
            journals: private_dir(),
            url,
        })
    }

    fn start(&self, epoch: u64) -> Relay<'_> {
        let peer = AuthenticatedPeer::new("notification-gateway").expect("peer");
        let path = self.journals.path().to_path_buf();
        let pool = ActionJournalPool::open(
            ActionJournalPoolConfig::new(path.clone(), ActionJournalLimits::default())
                .expect("pool config"),
            worker_id(),
        )
        .expect("exclusive journal writer");
        let config = WorkerConfig::new(
            worker_id(),
            epoch,
            InternalEndpoint::loopback("127.0.0.1:9022".parse().expect("addr")).expect("local"),
            peer.clone(),
            2,
            8,
            LeasePolicy::new(Duration::from_secs(30), Duration::from_secs(1)).expect("lease"),
            SessionTimeoutPolicy::new(Duration::from_secs(60), Duration::from_secs(30))
                .expect("session timeouts"),
            TIMEOUT,
            ActionJournalConfig::new(path, ActionJournalLimits::default()).expect("journal"),
        )
        .expect("worker config");
        let control = Arc::new(
            ControlEventJournal::open(&self.socket_dir.path().join("control.json"), 8, 8, 65_536)
                .expect("control journal"),
        );
        control
            .enable_notifications(&worker_id())
            .expect("control notifications");
        let worker = WorkerControlPlane::new(
            config,
            Arc::new(UnavailableChromiumDriver),
            Arc::new(UnavailableSandboxClient),
        )
        .with_action_journal_pool(pool.clone())
        .with_control_event_journal(control.clone());
        let handler = WorkerControlPlaneRpcHandler::new(Arc::new(worker), peer);
        let socket = self.socket_dir.path().join("worker.sock");
        let uid = Some(nix::unistd::Uid::effective().as_raw());
        let rpc = WorkerRpcConfig::new(&socket, 1 << 20, 4, TIMEOUT, uid).expect("RPC config");
        let server = self
            .runtime
            .block_on(WorkerRpcServer::bind(rpc, Arc::new(handler)))
            .expect("worker socket");
        let shutdown = CancellationToken::new();
        let task = self.runtime.spawn(server.serve(shutdown.clone()));
        let client = Arc::new(
            WorkerRpcClient::new(socket, 1 << 20, TIMEOUT, uid)
                .expect("client")
                .blocking(4)
                .expect("blocking client"),
        );
        let sink = postgres_sink(&self.runtime, &self.url);
        let gateway = gateway(client.clone(), epoch, sink.clone());
        Relay {
            runtime: &self.runtime,
            shutdown,
            task,
            pool,
            control,
            client,
            sink,
            gateway,
        }
    }
}

struct Relay<'a> {
    runtime: &'a Runtime,
    shutdown: CancellationToken,
    task: JoinHandle<Result<(), WorkerRpcError>>,
    pool: Arc<ActionJournalPool>,
    control: Arc<ControlEventJournal>,
    client: Arc<WorkerRpcBlockingClient>,
    sink: Arc<Sink>,
    gateway: GatewayWorkerRuntime<WorkerRpcBlockingClient>,
}

impl Relay<'_> {
    fn stop(self) {
        self.shutdown.cancel();
        self.runtime
            .block_on(self.task)
            .expect("join")
            .expect("stop");
    }

    /// Preserve the real family rotation even on a failed journal pass.
    fn pass(&self, limit: usize) -> Result<usize, ApiError> {
        let result = self.gateway.reconcile_worker_notifications(limit);
        for _ in 0..3 {
            assert_eq!(
                self.gateway
                    .reconcile_worker_notifications(limit)
                    .expect("other family"),
                0
            );
        }
        result
    }

    fn seed(
        &self,
        tenant: &TenantId,
        session: SessionId,
        approval: bool,
    ) -> Vec<NotificationCommit> {
        let scope = JournalSessionScope::new(
            tenant.clone(),
            session,
            worker_id(),
            PlacementFence::new(3, 4, 5),
        )
        .expect("original scope");
        let journal = self.pool.create_notifying_session(&scope).expect("journal");
        let ledger = ActionLedger::new(scope.ledger_session(), journal.clone());
        let action = ledger
            .accept(
                scope.fence(),
                ActionRequest::new(
                    IdempotencyKey::new("action"),
                    CanonicalRequestHash::new([17; 32]),
                    ActionKind::Mutating,
                ),
            )
            .expect("accept")
            .snapshot()
            .action_id()
            .clone();
        if approval {
            ledger.enqueue(scope.fence(), &action).expect("enqueue");
            ledger
                .require_approval_with_identity(scope.fence(), &action, ApprovalId::new())
                .expect("require approval");
        }
        journal
            .replay()
            .expect("WAL")
            .iter()
            .map(|entry| entry.notifications().expect("durable commit").clone())
            .collect()
    }

    fn heads(&self) -> Vec<NotificationCommit> {
        self.pool
            .pending_notifications_all(None, 32, Instant::now() + TIMEOUT)
            .expect("durable source heads")
            .commits
    }

    fn read(&self, tenant: &TenantId, now: DateTime<Utc>) -> Vec<OutboxEvent> {
        self.runtime
            .block_on(self.sink.read_from(tenant, EventCursor::start(), 100, now))
            .expect("outbox")
            .events()
            .to_vec()
    }

    fn ids(&self, tenant: &TenantId) -> Vec<Uuid> {
        self.read(tenant, Utc::now())
            .iter()
            .map(OutboxEvent::event_id)
            .collect()
    }
}

fn ids(commits: &[NotificationCommit]) -> Vec<Uuid> {
    commits
        .iter()
        .flat_map(NotificationCommit::descriptors)
        .map(NotificationDescriptor::event_id)
        .collect()
}

fn sessions<const N: usize>() -> [SessionId; N] {
    let mut sessions = std::array::from_fn(|_| SessionId::new());
    sessions.sort();
    sessions
}

#[test]
fn postgres_partial_page_and_lost_reply_survive_worker_gateway_and_pool_restart() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let relay = fixture.start(7);
    let tenant = TenantId::new();
    let commits = sessions::<3>()
        .into_iter()
        .flat_map(|session| relay.seed(&tenant, session, false))
        .collect::<Vec<_>>();
    relay.sink.mode.store(LOSE_SINK_REPLY, Ordering::SeqCst);
    assert!(relay.pass(2).is_err());
    assert_eq!(relay.ids(&tenant), ids(&commits[..2]));
    assert_eq!(relay.heads(), [commits[0].clone(), commits[2].clone()]);
    assert_eq!(relay.pass(2).expect("next page"), 1);
    assert_eq!(relay.heads(), commits[..1]);
    assert_eq!(relay.ids(&tenant), ids(&commits));
    relay.stop();

    let reopened = fixture.start(8);
    assert_eq!(reopened.heads(), commits[..1]);
    assert_eq!(reopened.pass(2).expect("exact retry"), 1);
    assert_eq!(reopened.ids(&tenant), ids(&commits));
    reopened.stop();

    let recovered = fixture.start(9);
    assert!(recovered.heads().is_empty());
    assert_eq!(recovered.pass(2).expect("empty page"), 0);
    assert_eq!(recovered.sink.imports.load(Ordering::SeqCst), 0);
    recovered.stop();
}

#[test]
fn postgres_deferred_two_event_approval_precedes_retry_of_seven_failed_heads() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let relay = fixture.start(7);
    let mut sessions = sessions::<8>().into_iter();
    let tenant = TenantId::new();
    let approval = relay.seed(&tenant, sessions.next_back().expect("last session"), true);
    assert_eq!(approval[2].descriptors().len(), 2);
    for _ in 0..2 {
        assert_eq!(relay.pass(32).expect("advance to approval"), 1);
    }
    let other = TenantId::new();
    let earlier = sessions
        .flat_map(|session| relay.seed(&other, session, false))
        .collect::<Vec<_>>();
    relay.sink.mode.store(UNAVAILABLE, Ordering::SeqCst);
    assert!(relay.pass(32).is_err());
    assert_eq!(relay.sink.imports.load(Ordering::SeqCst), 2 + 7);
    assert_eq!(relay.heads(), earlier);
    assert_eq!(relay.ids(&tenant), ids(&approval[..2]));

    relay.sink.mode.store(HEALTHY, Ordering::SeqCst);
    assert_eq!(relay.pass(32).expect("deferred whole commit"), 1);
    assert_eq!(relay.ids(&tenant), ids(&approval));
    assert!(relay.ids(&other).is_empty());
    assert_eq!(relay.pass(32).expect("wrap around"), 7);
    assert_eq!(relay.ids(&other), ids(&earlier));
    assert!(relay.heads().is_empty());
    relay.stop();
}

#[test]
fn postgres_conflicting_digest_keeps_only_its_own_journal_pending() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let relay = fixture.start(7);
    let [first, second] = sessions();
    let tenant = TenantId::new();
    let other = TenantId::new();
    let blocked = relay.seed(&tenant, first, false);
    let healthy = relay.seed(&other, second, false);
    let source = &blocked[0];
    let original = &source.descriptors()[0];
    let conflict = NotificationCommit::new(
        source.scope().clone(),
        source.source_sequence(),
        Utc::now().timestamp_millis().try_into().expect("clock"),
        vec![
            NotificationDescriptor::fresh(
                original.session_scope().clone(),
                original.event().clone(),
            )
            .expect("different event ID"),
        ],
    )
    .expect("conflicting commit");
    relay
        .runtime
        .block_on(
            relay
                .sink
                .append_notification_commit(conflict.clone(), Utc::now()),
        )
        .expect("existing outbox receipt");
    assert!(relay.pass(2).is_err());
    assert_eq!(relay.heads(), blocked);
    assert_eq!(relay.ids(&other), ids(&healthy));
    relay.stop();

    let reopened = fixture.start(8);
    assert!(reopened.pass(2).is_err());
    assert_eq!(reopened.heads(), blocked);
    assert_eq!(reopened.ids(&tenant), ids(&[conflict]));
    assert_eq!(reopened.ids(&other), ids(&healthy));
    reopened.stop();
}

#[test]
fn postgres_pruned_lost_reply_advances_journal_without_republishing() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let relay = fixture.start(7);
    let tenant = TenantId::new();
    let commits = relay.seed(&tenant, SessionId::new(), true);
    relay.sink.mode.store(LOSE_SINK_REPLY, Ordering::SeqCst);
    assert!(relay.pass(1).is_err());
    assert_eq!(relay.ids(&tenant), ids(&commits[..1]));
    // Set the durable expiry cutoff to now so subsequent imports stay visible.
    let retention =
        chrono::Duration::from_std(StoreConfig::default().retention()).expect("retention");
    assert!(relay.read(&tenant, Utc::now() + retention).is_empty());
    relay.stop();

    let reopened = fixture.start(8);
    assert_eq!(reopened.pass(1).expect("ACK from durable receipt"), 1);
    assert_eq!(reopened.heads(), commits[1..2]);
    assert!(reopened.ids(&tenant).is_empty());
    assert_eq!(reopened.pass(1).expect("next sequence"), 1);
    let queued = reopened.read(&tenant, Utc::now());
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].cursor().position(), 2);
    assert_eq!(queued[0].event_id(), commits[1].descriptors()[0].event_id());
    reopened.stop();
}

#[test]
fn postgres_competing_gateways_import_one_head_twice_without_skipping_its_successor() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let relay = fixture.start(7);
    let tenant = TenantId::new();
    let commits = relay.seed(&tenant, SessionId::new(), true);
    let peer = gateway(relay.client.clone(), 7, relay.sink.clone());
    // Neither gateway may write until both have read the very same WAL head.
    relay
        .sink
        .before_import
        .get_or_init(|| tokio::sync::Barrier::new(2));
    std::thread::scope(|scope| {
        let other = scope.spawn(|| peer.reconcile_worker_notifications(1));
        let first = relay.gateway.reconcile_worker_notifications(1);
        assert_eq!(other.join().expect("peer").expect("peer receipt"), 1);
        assert_eq!(first.expect("first receipt"), 1);
    });
    assert_eq!(relay.sink.imports.load(Ordering::SeqCst), 2);
    assert_eq!(relay.ids(&tenant), ids(&commits[..1]));
    assert_eq!(relay.heads(), commits[1..2]);
    drop(peer);
    relay.stop();

    let reopened = fixture.start(8);
    assert_eq!(reopened.pass(1).expect("second sequence"), 1);
    assert_eq!(reopened.ids(&tenant), ids(&commits[..2]));
    assert_eq!(reopened.heads(), commits[2..]);
    reopened.stop();
}

#[test]
fn postgres_control_ack_cannot_advance_action_source_for_the_same_session() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let relay = fixture.start(7);
    let tenant = TenantId::new();
    let session = SessionId::new();
    let action = relay.seed(&tenant, session.clone(), false);
    let fence = WorkerSessionFence {
        tenant_id: tenant.clone(),
        session_id: session,
        worker_epoch: 3,
        placement_version: 4,
        session_incarnation: 5,
    };
    relay
        .control
        .record(fence, 1, true, Some(PageId::new()))
        .expect("grant control");
    let control = relay
        .control
        .pending_notifications(None, 1)
        .expect("control head")
        .commits;
    assert_eq!(
        action[0].scope().source_id(),
        control[0].scope().source_id()
    );
    assert_eq!(action[0].source_sequence(), control[0].source_sequence());
    relay.sink.mode.store(LOSE_SINK_REPLY, Ordering::SeqCst);
    let next = || relay.gateway.reconcile_worker_notifications(1);
    assert!(next().is_err());
    assert_eq!(next().expect("session"), 0);
    assert_eq!(next().expect("artifact"), 0);
    assert_eq!(next().expect("independent control source"), 1);
    assert_eq!(relay.heads(), action);
    let both = [ids(&action), ids(&control)].concat();
    assert_eq!(relay.ids(&tenant), both);
    relay.stop();

    let reopened = fixture.start(8);
    assert_eq!(reopened.heads(), action);
    assert!(
        reopened
            .control
            .pending_notifications(None, 1)
            .expect("control ACK persisted")
            .commits
            .is_empty()
    );
    assert_eq!(reopened.pass(1).expect("replay action only"), 1);
    assert_eq!(reopened.ids(&tenant), both);
    assert!(reopened.heads().is_empty());
    reopened.stop();
}

#[test]
fn postgres_only_current_serving_epoch_can_ack_a_historical_commit() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let relay = fixture.start(7);
    let tenant = TenantId::new();
    let commits = relay.seed(&tenant, SessionId::new(), false);
    relay.sink.mode.store(LOSE_SINK_REPLY, Ordering::SeqCst);
    assert!(relay.pass(1).is_err());
    relay.stop();

    let reopened = fixture.start(8);
    let ack = |epoch| {
        reopened
            .client
            .request_blocking(WorkerRpcRequest::AckNotification {
                expected_worker_id: worker_id(),
                expected_worker_epoch: epoch,
                ack: Box::new(commits[0].ack()),
            })
            .expect("ACK exchange")
    };
    assert!(matches!(ack(7), WorkerRpcResponse::Failure(_)));
    assert_eq!(reopened.heads(), commits);
    assert_eq!(reopened.pass(1).expect("original worker fence"), 1);
    assert!(
        matches!(ack(8), WorkerRpcResponse::NotificationAck { ack, .. } if *ack == commits[0].ack())
    );
    assert!(reopened.heads().is_empty());
    assert_eq!(reopened.ids(&tenant), ids(&commits));
    reopened.stop();
}
