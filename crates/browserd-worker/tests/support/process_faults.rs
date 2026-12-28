//! Kill only our child process, at a known point in an actual worker RPC.
use super::*;
use async_trait::async_trait;
use browserd_actions::TerminalDetail;
use browserd_core::PlacementFence;
use browserd_worker::{
    DurableWorkerEpoch, WorkerRpcClient, WorkerRpcConfig, WorkerRpcError, WorkerRpcServer,
};
use std::io::{self, Write};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::UnixStream as SignalStream;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use tokio::io::AsyncReadExt;
use tokio::net::{UnixListener, UnixStream};
use tokio::process::{Child, Command};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

const CHILD_ROOT: &str = "BROWSERD_RPC_FAULT_CHILD_ROOT";
const WORKER: &str = "worker-process-faults";
const BOUND: Duration = Duration::from_secs(20);
const MAX_FRAME: usize = 64 * 1024;

// Only the response boundary is instrumented. Admission, dispatch, durable
// custody and fencing all run through the regular control plane and its WAL.
struct HoldFirstReply {
    inner: WorkerControlPlaneRpcHandler<BlockingActionDriver, ReadySandbox>,
    driver: Arc<BlockingActionDriver>,
    signal: SignalStream,
    hold: AtomicBool,
}

#[async_trait]
impl WorkerRpcHandler for HoldFirstReply {
    async fn handle(&self, request: WorkerRpcRequest) -> WorkerRpcResponse {
        let submitted = matches!(request, WorkerRpcRequest::SubmitAction { .. });
        let response = self.inner.handle(request).await;
        if submitted {
            // Report the actual number of browser dispatches even on retries.
            let calls = self.driver.execution_count.load(Ordering::Acquire) as u64;
            if self.hold.swap(false, Ordering::AcqRel) {
                assert!(matches!(&response, WorkerRpcResponse::Action(receipt)
                    if receipt.status == WorkerActionStatus::Succeeded && receipt.custody.is_some()));
                assert!((&self.signal).write_all(&calls.to_be_bytes()).is_ok());
                return std::future::pending().await;
            }
            assert!((&self.signal).write_all(&calls.to_be_bytes()).is_ok());
        }
        response
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "isolated RPC child, started and reaped by the parent tests"]
async fn worker_child() -> Result<(), Box<dyn Error>> {
    let root = std::env::var(CHILD_ROOT)?;
    let root = Path::new(&root);
    let epoch = DurableWorkerEpoch::increment(root.join("worker.epoch"))
        .map_err(|e| io::Error::other(format!("worker epoch: {e:?}")))?;
    let worker_id = WorkerId::new(WORKER)?;
    let peer = AuthenticatedPeer::new("gateway-process-faults")
        .map_err(|e| io::Error::other(format!("RPC peer: {e:?}")))?;
    let journals = root.join("actions");
    let pool = ActionJournalPool::open(
        ActionJournalPoolConfig::new(journals.clone(), ActionJournalLimits::default())?,
        worker_id.clone(),
    )?;
    let interrupt = std::env::var("BROWSERD_FAULT_PHASE")? == "dispatch";
    let parties = if interrupt { 2 } else { 1 };
    let driver = Arc::new(BlockingActionDriver::new(
        Arc::new(Barrier::new(parties)),
        Arc::new(Barrier::new(parties)),
    ));
    let worker = WorkerControlPlane::new_with_clock(
        action_rpc_config(&journals, &worker_id, epoch, &peer, 19131)?,
        driver.clone(),
        Arc::new(ReadySandbox),
        Arc::new(FrozenClock),
    )
    .with_action_journal_pool(pool);
    let mut signal = SignalStream::connect(root.join("control.sock"))?;
    let handler = Arc::new(HoldFirstReply {
        inner: WorkerControlPlaneRpcHandler::new(Arc::new(worker), peer),
        driver: driver.clone(),
        signal: signal.try_clone()?,
        hold: AtomicBool::new(epoch == 1),
    });
    let config = WorkerRpcConfig::new(
        root.join("worker.sock"),
        MAX_FRAME,
        4,
        BOUND,
        Some(nix::unistd::geteuid().as_raw()),
    )?;
    let server = WorkerRpcServer::bind(config, handler).await?;
    signal.write_all(&epoch.to_be_bytes())?;
    if interrupt {
        // The driver cannot return until its second barrier opens. The parent
        // instead sends SIGKILL after observing this first barrier.
        std::thread::spawn(move || {
            driver.execution_started.wait();
            let calls = driver.execution_count.load(Ordering::Acquire) as u64;
            assert!(signal.write_all(&calls.to_be_bytes()).is_ok());
        });
    }
    server.serve(CancellationToken::new()).await?;
    Ok(())
}

async fn launch(
    root: &Path,
    control: &UnixListener,
    epoch: u64,
    interrupt: bool,
) -> Result<(Child, UnixStream), Box<dyn Error>> {
    let mut child = Command::new(std::env::current_exe()?)
        .args(["--ignored", "--exact", "process_faults::worker_child"])
        .env(CHILD_ROOT, root)
        .env(
            "BROWSERD_FAULT_PHASE",
            if interrupt { "dispatch" } else { "reply" },
        )
        .kill_on_drop(true)
        .spawn()?;
    let mut signal = tokio::select! {
        connection = timeout(BOUND, control.accept()) => connection??.0,
        status = child.wait() => return Err(io::Error::other(format!("worker exited: {:?}", status?)).into()),
    };
    assert_eq!(signal.peer_cred()?.pid(), child.id().map(|id| id as i32));
    assert_eq!(timeout(BOUND, signal.read_u64()).await??, epoch);
    Ok((child, signal))
}

async fn kill(mut child: Child) -> Result<(), Box<dyn Error>> {
    child.start_kill()?;
    let status = timeout(BOUND, child.wait()).await??;
    assert_eq!(status.signal(), Some(nix::libc::SIGKILL));
    Ok(())
}

#[derive(Clone, Copy, PartialEq)]
enum Fault {
    KillDuringDispatch,
    KillBeforeReply,
    DisconnectCaller,
}

async fn inject(fault: Fault) -> Result<(), Box<dyn Error>> {
    let directory = private_journal_directory()?;
    let root = directory.path();
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(root.join("actions"))?;
    let control = UnixListener::bind(root.join("control.sock"))?;
    let (child, mut signal) = launch(root, &control, 1, fault == Fault::KillDuringDispatch).await?;
    let client = WorkerRpcClient::new(
        root.join("worker.sock"),
        MAX_FRAME,
        BOUND,
        Some(nix::unistd::geteuid().as_raw()),
    )?;
    let options = session_options();
    let created = client
        .create_session(WorkerCreateSessionRequest {
            operation_id: OperationId::new(),
            tenant_id: TenantId::new(),
            idempotency_key: "create-before-crash".to_owned(),
            canonical_request_hash: options
                .canonical_request_hash(WorkerIsolationProfile::SharedContext),
            expected_worker_epoch: 1,
            placement_version: 1,
            session_incarnation: 1,
            requested_isolation: WorkerIsolationProfile::SharedContext,
            options_version: WORKER_SESSION_OPTIONS_VERSION,
            options,
            now_unix_millis: 1,
        })
        .await?;
    let fence = WorkerSessionFence {
        tenant_id: created.tenant_id,
        session_id: created.session_id,
        worker_epoch: created.worker_epoch,
        placement_version: created.placement_version,
        session_incarnation: created.session_incarnation,
    };
    let action = ActionId::new();
    let request = submit_action_request(
        &fence,
        &created.primary_page_id,
        &action,
        1,
        "type-once",
        46,
    );
    let pending = tokio::spawn({
        let client = client.clone();
        let request = request.clone();
        async move { client.exchange(request).await }
    });
    assert_eq!(timeout(BOUND, signal.read_u64()).await??, 1);
    if fault == Fault::DisconnectCaller {
        pending.abort();
        assert!(pending.await.is_err_and(|e| e.is_cancelled()));
        let known = client.get_action(fence, action).await?;
        assert_eq!(known.status, WorkerActionStatus::Succeeded);
        assert_eq!(
            client.exchange(request).await?,
            WorkerRpcResponse::Action(known)
        );
        assert_eq!(timeout(BOUND, signal.read_u64()).await??, 1);
        return kill(child).await;
    }
    kill(child).await?;
    assert!(matches!(pending.await?, Err(WorkerRpcError::Io(_))));
    // Rebind the same Unix socket and open the same WAL under the next durable epoch.
    let (restarted, mut signal) = launch(root, &control, 2, false).await?;
    assert!(
        matches!(client.exchange(request).await?, WorkerRpcResponse::Failure(f)
        if f.code == WorkerRpcFailureCode::FenceMismatch)
    );
    assert_eq!(timeout(BOUND, signal.read_u64()).await??, 0);
    let id = WorkerId::new(WORKER)?;
    let scope = JournalSessionScope::new(
        fence.tenant_id,
        fence.session_id,
        id.clone(),
        PlacementFence::new(
            fence.worker_epoch,
            fence.placement_version,
            fence.session_incarnation,
        ),
    )?;
    let query = |epoch| {
        client.get_terminal_custody(
            id.clone(),
            epoch,
            scope.clone(),
            action.clone(),
            ActionSequence::new(1),
            ActionKind::Mutating,
        )
    };
    assert!(matches!(query(1).await, Err(WorkerRpcError::Remote(f))
        if f.code == WorkerRpcFailureCode::FenceMismatch));
    if fault == Fault::KillDuringDispatch {
        // A durable dispatch intent alone cannot prove a terminal outcome.
        assert!(matches!(query(2).await, Err(WorkerRpcError::Remote(f))
            if f.code == WorkerRpcFailureCode::NotFound));
    } else {
        let proof = query(2).await?;
        assert_eq!(proof.receipt.fence().worker_epoch, 1);
        assert!(proof.receipt.dispatch_id().is_some());
        assert!(matches!(
            proof.receipt.terminal(),
            TerminalDetail::Succeeded(_)
        ));
        assert_eq!(query(2).await?, proof);
    }
    kill(restarted).await
}

#[tokio::test]
async fn sigkill_during_dispatch_cannot_fabricate_terminal_custody() -> Result<(), Box<dyn Error>> {
    inject(Fault::KillDuringDispatch).await
}

#[tokio::test]
async fn sigkill_after_commit_recovers_original_custody_and_fences_replay()
-> Result<(), Box<dyn Error>> {
    inject(Fault::KillBeforeReply).await
}

#[tokio::test]
async fn disconnected_action_caller_retries_without_a_second_effect() -> Result<(), Box<dyn Error>>
{
    inject(Fault::DisconnectCaller).await
}
