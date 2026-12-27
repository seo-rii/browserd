#![allow(clippy::expect_used, clippy::panic)]

use std::collections::VecDeque;
use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex, mpsc};
use std::thread::ThreadId;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use browser_worker::{
    ProductionQualificationBounds, ProductionSandboxControl, ProductionSessionShardConfig,
    ProductionSessionShardFactory, ProvisionedSessionShard, RoutedArtifactStore,
    SessionShardFactory, SessionShardRouter,
};
use browserd_cdp::CdpTransportConfig;
use browserd_chromium::{
    ArtifactFile, ChromiumArtifactIdentity, ChromiumConnectionConfig, CompatibilityArtifact,
    Sha256Digest, VerifiedNativeProfileCatalog,
};
use browserd_core::{LaunchGeneration, SessionId, ShardId, TenantId, WorkerId};
use browserd_sandbox::{
    ChromiumBinaryDigest, ChromiumCdpPipes, ChromiumProcessProfile, CleanupReason, CleanupResult,
    CreateShardOutcome, DedicatedEgressProxyBinding, EgressPolicyBinding, KillShardOutcome,
    LaunchSpec, PinnedNetworkNamespace, ShardEgressReservation, ShardIngressLease,
    ShardIngressReceipt,
};
use browserd_session::OwnershipFence;
use browserd_worker::{
    ArtifactStoreReceipt, ArtifactStoreRequest, ChromiumDriver, DependencyError, SandboxClient,
    SandboxShardRpc, ShardRuntimeError, WorkerSessionOptionsV1, WorkerViewport,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::{TempDir, tempdir};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::unix::pipe::{Receiver, Sender};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

#[path = "support/privileged_evaluate.rs"]
mod privileged_evaluate;

struct FailingSandbox {
    daemon_epoch: u64,
    launches: Mutex<Vec<LaunchSpec>>,
    cancelled_specs: Mutex<Vec<LaunchSpec>>,
    claims: AtomicUsize,
    kills: AtomicUsize,
}

#[async_trait]
impl SandboxShardRpc for FailingSandbox {
    async fn create_shard(
        &self,
        spec: LaunchSpec,
        _lease_ttl: Duration,
    ) -> Result<CreateShardOutcome, ShardRuntimeError> {
        self.launches
            .lock()
            .expect("launch log should remain available")
            .push(spec);
        Ok(CreateShardOutcome::Created)
    }

    async fn cancel_or_kill_shard(
        &self,
        spec: &LaunchSpec,
        _reason: CleanupReason,
    ) -> Result<KillShardOutcome, ShardRuntimeError> {
        self.cancelled_specs
            .lock()
            .expect("cancel log should remain available")
            .push(spec.clone());
        self.kills.fetch_add(1, Ordering::SeqCst);
        Ok(KillShardOutcome::Terminated(CleanupResult {
            route_revoked: true,
            cgroup_killed: true,
            namespaces_cleaned: true,
        }))
    }

    async fn claim_cdp_pipes(
        &self,
        _shard_id: &ShardId,
        _worker_id: &WorkerId,
        _worker_epoch: u64,
        _launch_generation: LaunchGeneration,
    ) -> Result<ChromiumCdpPipes, ShardRuntimeError> {
        self.claims.fetch_add(1, Ordering::SeqCst);
        Err(ShardRuntimeError::Unavailable)
    }

    async fn renew_owner_lease(
        &self,
        _shard_id: &ShardId,
        _worker_epoch: u64,
        _launch_generation: LaunchGeneration,
        _lease_ttl: Duration,
    ) -> Result<(), ShardRuntimeError> {
        Ok(())
    }

    async fn kill_shard(
        &self,
        _shard_id: &ShardId,
        _worker_epoch: u64,
        _launch_generation: LaunchGeneration,
        _reason: CleanupReason,
    ) -> Result<KillShardOutcome, ShardRuntimeError> {
        self.kills.fetch_add(1, Ordering::SeqCst);
        Ok(KillShardOutcome::Terminated(CleanupResult {
            route_revoked: true,
            cgroup_killed: true,
            namespaces_cleaned: true,
        }))
    }
}

#[async_trait]
impl ProductionSandboxControl for FailingSandbox {
    async fn probe_daemon_epoch(
        &self,
        _worker_id: &WorkerId,
        _worker_epoch: u64,
    ) -> Result<u64, ShardRuntimeError> {
        Ok(self.daemon_epoch)
    }
}

struct DelayedCreateSandbox {
    daemon_epoch: u64,
    daemon_delay: Duration,
    create_delay: Duration,
    block_create: bool,
    probe_threads: Mutex<Vec<ThreadId>>,
    launches: Mutex<Vec<LaunchSpec>>,
    cancelled_specs: Mutex<Vec<LaunchSpec>>,
    claims: AtomicUsize,
    kills: AtomicUsize,
}

#[async_trait]
impl SandboxShardRpc for DelayedCreateSandbox {
    async fn create_shard(
        &self,
        spec: LaunchSpec,
        _lease_ttl: Duration,
    ) -> Result<CreateShardOutcome, ShardRuntimeError> {
        self.launches
            .lock()
            .map_err(|_| ShardRuntimeError::Unavailable)?
            .push(spec);
        if self.block_create {
            std::future::pending::<()>().await;
        }
        tokio::time::sleep(self.create_delay).await;
        Ok(CreateShardOutcome::Created)
    }

    async fn cancel_or_kill_shard(
        &self,
        spec: &LaunchSpec,
        _reason: CleanupReason,
    ) -> Result<KillShardOutcome, ShardRuntimeError> {
        self.cancelled_specs
            .lock()
            .map_err(|_| ShardRuntimeError::Unavailable)?
            .push(spec.clone());
        self.kills.fetch_add(1, Ordering::SeqCst);
        Ok(KillShardOutcome::Terminated(CleanupResult {
            route_revoked: true,
            cgroup_killed: true,
            namespaces_cleaned: true,
        }))
    }

    async fn claim_cdp_pipes(
        &self,
        _shard_id: &ShardId,
        _worker_id: &WorkerId,
        _worker_epoch: u64,
        _launch_generation: LaunchGeneration,
    ) -> Result<ChromiumCdpPipes, ShardRuntimeError> {
        self.claims.fetch_add(1, Ordering::SeqCst);
        Err(ShardRuntimeError::Unavailable)
    }

    async fn renew_owner_lease(
        &self,
        _shard_id: &ShardId,
        _worker_epoch: u64,
        _launch_generation: LaunchGeneration,
        _lease_ttl: Duration,
    ) -> Result<(), ShardRuntimeError> {
        Ok(())
    }

    async fn kill_shard(
        &self,
        _shard_id: &ShardId,
        _worker_epoch: u64,
        _launch_generation: LaunchGeneration,
        _reason: CleanupReason,
    ) -> Result<KillShardOutcome, ShardRuntimeError> {
        self.kills.fetch_add(1, Ordering::SeqCst);
        Ok(KillShardOutcome::Terminated(CleanupResult {
            route_revoked: true,
            cgroup_killed: true,
            namespaces_cleaned: true,
        }))
    }
}

#[async_trait]
impl ProductionSandboxControl for DelayedCreateSandbox {
    async fn probe_daemon_epoch(
        &self,
        _worker_id: &WorkerId,
        _worker_epoch: u64,
    ) -> Result<u64, ShardRuntimeError> {
        self.probe_threads
            .lock()
            .map_err(|_| ShardRuntimeError::Unavailable)?
            .push(std::thread::current().id());
        tokio::time::sleep(self.daemon_delay).await;
        Ok(self.daemon_epoch)
    }
}

struct ScriptedSandbox {
    daemon_epoch: u64,
    cancel_delay: Mutex<Duration>,
    peer_termination: Option<PeerTermination>,
    panic_next_cancel: AtomicBool,
    missing_binding: bool,
    created_specs: Mutex<Vec<LaunchSpec>>,
    pinned_namespaces: Mutex<Vec<PinnedNetworkNamespace>>,
    peers: Mutex<VecDeque<oneshot::Sender<(Receiver, Sender)>>>,
    launches: AtomicUsize,
    claims: AtomicUsize,
    renewals: AtomicUsize,
    kills: AtomicUsize,
    cancelled_specs: Mutex<Vec<LaunchSpec>>,
}

#[derive(Clone)]
struct PeerTermination {
    kill: CancellationToken,
    closed: CancellationToken,
}

#[async_trait]
impl SandboxShardRpc for ScriptedSandbox {
    async fn create_shard(
        &self,
        spec: LaunchSpec,
        _lease_ttl: Duration,
    ) -> Result<CreateShardOutcome, ShardRuntimeError> {
        self.created_specs
            .lock()
            .map_err(|_| ShardRuntimeError::Unavailable)?
            .push(spec);
        self.launches.fetch_add(1, Ordering::SeqCst);
        Ok(CreateShardOutcome::Created)
    }

    async fn cancel_or_kill_shard(
        &self,
        spec: &LaunchSpec,
        _reason: CleanupReason,
    ) -> Result<KillShardOutcome, ShardRuntimeError> {
        if self.panic_next_cancel.swap(false, Ordering::AcqRel) {
            panic!("scripted exact cleanup panic");
        }
        self.cancelled_specs
            .lock()
            .map_err(|_| ShardRuntimeError::Unavailable)?
            .push(spec.clone());
        if let Some(termination) = self.peer_termination.as_ref() {
            termination.kill.cancel();
            termination.closed.cancelled().await;
        }
        let cancel_delay = *self
            .cancel_delay
            .lock()
            .map_err(|_| ShardRuntimeError::Unavailable)?;
        if !cancel_delay.is_zero() {
            tokio::time::sleep(cancel_delay).await;
        }
        self.kills.fetch_add(1, Ordering::SeqCst);
        Ok(KillShardOutcome::Terminated(CleanupResult {
            route_revoked: true,
            cgroup_killed: true,
            namespaces_cleaned: true,
        }))
    }

    async fn claim_cdp_pipes(
        &self,
        shard_id: &ShardId,
        worker_id: &WorkerId,
        worker_epoch: u64,
        launch_generation: LaunchGeneration,
    ) -> Result<ChromiumCdpPipes, ShardRuntimeError> {
        self.claims.fetch_add(1, Ordering::SeqCst);
        let (command_reader, command_writer) = nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC)
            .map_err(|_| ShardRuntimeError::Unavailable)?;
        let (event_reader, event_writer) = nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC)
            .map_err(|_| ShardRuntimeError::Unavailable)?;
        let pipes = ChromiumCdpPipes::from_owned_fds(command_writer, event_reader)
            .map_err(|_| ShardRuntimeError::Unavailable)?;
        let pipes = if self.missing_binding {
            pipes
        } else {
            let spec = self
                .created_specs
                .lock()
                .map_err(|_| ShardRuntimeError::Unavailable)?
                .iter()
                .find(|spec| {
                    spec.shard_id() == shard_id
                        && spec.worker_id() == worker_id
                        && spec.worker_epoch() == worker_epoch
                        && spec.launch_generation() == launch_generation
                })
                .cloned()
                .ok_or(ShardRuntimeError::Rejected)?;
            let namespace = PinnedNetworkNamespace::from_owned_fd(
                fs::File::open("/proc/thread-self/ns/net")
                    .map_err(|_| ShardRuntimeError::Unavailable)?
                    .into(),
            )
            .map_err(|_| ShardRuntimeError::Unavailable)?;
            let lease = ShardIngressLease::from_attachment(
                ShardEgressReservation::from_launch_spec(&spec),
                namespace.identity(),
                ShardIngressReceipt::with_proxy_address(
                    "127.0.0.1:32100"
                        .parse()
                        .expect("test proxy endpoint should be valid"),
                )
                .map_err(|_| ShardRuntimeError::Rejected)?,
            );
            let binding = DedicatedEgressProxyBinding::from_lease(&lease)
                .map_err(|_| ShardRuntimeError::Rejected)?;
            self.pinned_namespaces
                .lock()
                .map_err(|_| ShardRuntimeError::Unavailable)?
                .push(namespace);
            pipes
                .with_egress_proxy_binding(binding)
                .map_err(|_| ShardRuntimeError::Rejected)?
        };
        let reader =
            Receiver::from_owned_fd(command_reader).map_err(|_| ShardRuntimeError::Unavailable)?;
        let writer =
            Sender::from_owned_fd(event_writer).map_err(|_| ShardRuntimeError::Unavailable)?;
        self.peers
            .lock()
            .map_err(|_| ShardRuntimeError::Unavailable)?
            .pop_front()
            .ok_or(ShardRuntimeError::Rejected)?
            .send((reader, writer))
            .map_err(|_| ShardRuntimeError::Cancelled)?;
        Ok(pipes)
    }

    async fn renew_owner_lease(
        &self,
        _shard_id: &ShardId,
        _worker_epoch: u64,
        _launch_generation: LaunchGeneration,
        _lease_ttl: Duration,
    ) -> Result<(), ShardRuntimeError> {
        self.renewals.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn kill_shard(
        &self,
        _shard_id: &ShardId,
        _worker_epoch: u64,
        _launch_generation: LaunchGeneration,
        _reason: CleanupReason,
    ) -> Result<KillShardOutcome, ShardRuntimeError> {
        self.kills.fetch_add(1, Ordering::SeqCst);
        Ok(KillShardOutcome::Terminated(CleanupResult {
            route_revoked: true,
            cgroup_killed: true,
            namespaces_cleaned: true,
        }))
    }
}

#[async_trait]
impl ProductionSandboxControl for ScriptedSandbox {
    async fn probe_daemon_epoch(
        &self,
        _worker_id: &WorkerId,
        _worker_epoch: u64,
    ) -> Result<u64, ShardRuntimeError> {
        Ok(self.daemon_epoch)
    }
}

struct GatedRenewSandbox {
    inner: ScriptedSandbox,
    renewal_entered: Mutex<Option<mpsc::SyncSender<()>>>,
    renewal_release: CancellationToken,
}

#[async_trait]
impl SandboxShardRpc for GatedRenewSandbox {
    async fn create_shard(
        &self,
        spec: LaunchSpec,
        lease_ttl: Duration,
    ) -> Result<CreateShardOutcome, ShardRuntimeError> {
        self.inner.create_shard(spec, lease_ttl).await
    }

    async fn cancel_or_kill_shard(
        &self,
        spec: &LaunchSpec,
        reason: CleanupReason,
    ) -> Result<KillShardOutcome, ShardRuntimeError> {
        self.inner.cancel_or_kill_shard(spec, reason).await
    }

    async fn claim_cdp_pipes(
        &self,
        shard_id: &ShardId,
        worker_id: &WorkerId,
        worker_epoch: u64,
        launch_generation: LaunchGeneration,
    ) -> Result<ChromiumCdpPipes, ShardRuntimeError> {
        self.inner
            .claim_cdp_pipes(shard_id, worker_id, worker_epoch, launch_generation)
            .await
    }

    async fn renew_owner_lease(
        &self,
        shard_id: &ShardId,
        worker_epoch: u64,
        launch_generation: LaunchGeneration,
        lease_ttl: Duration,
    ) -> Result<(), ShardRuntimeError> {
        let entered = self
            .renewal_entered
            .lock()
            .map_err(|_| ShardRuntimeError::Unavailable)?
            .take();
        if let Some(entered) = entered {
            entered.send(()).map_err(|_| ShardRuntimeError::Cancelled)?;
            self.renewal_release.cancelled().await;
        }
        self.inner
            .renew_owner_lease(shard_id, worker_epoch, launch_generation, lease_ttl)
            .await
    }

    async fn kill_shard(
        &self,
        shard_id: &ShardId,
        worker_epoch: u64,
        launch_generation: LaunchGeneration,
        reason: CleanupReason,
    ) -> Result<KillShardOutcome, ShardRuntimeError> {
        self.inner
            .kill_shard(shard_id, worker_epoch, launch_generation, reason)
            .await
    }
}

#[async_trait]
impl ProductionSandboxControl for GatedRenewSandbox {
    async fn probe_daemon_epoch(
        &self,
        _worker_id: &WorkerId,
        _worker_epoch: u64,
    ) -> Result<u64, ShardRuntimeError> {
        Ok(self.inner.daemon_epoch)
    }
}

struct RejectArtifacts;

struct FixedShardFactory {
    shard: ProvisionedSessionShard,
}

impl SessionShardFactory for FixedShardFactory {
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

impl RoutedArtifactStore for RejectArtifacts {
    fn store(
        &self,
        _request: &ArtifactStoreRequest,
    ) -> Result<ArtifactStoreReceipt, DependencyError> {
        Err(DependencyError::Rejected)
    }
}

async fn read_command(reader: &mut Receiver) -> Value {
    let mut bytes = Vec::new();
    loop {
        let mut byte = [0_u8; 1];
        let read = reader
            .read(&mut byte)
            .await
            .expect("CDP command should be readable");
        assert_ne!(read, 0, "CDP owner closed before the expected command");
        if byte[0] == 0 {
            break;
        }
        bytes.push(byte[0]);
    }
    serde_json::from_slice(&bytes).expect("CDP command should be valid JSON")
}

async fn respond(writer: &mut Sender, command: &Value, result: Value) {
    let method = command["method"].as_str().unwrap_or("unknown");
    let response = serde_json::to_vec(&json!({
        "id": command["id"]
            .as_u64()
            .expect("CDP command ID should be present"),
        "result": result,
    }))
    .expect("CDP response should encode");
    writer
        .write_all(&response)
        .await
        .unwrap_or_else(|error| panic!("CDP {method} response should be writable: {error}"));
    writer.write_all(&[0]).await.unwrap_or_else(|error| {
        panic!("CDP {method} response terminator should be writable: {error}")
    });
}

async fn qualify_protocol(reader: &mut Receiver, writer: &mut Sender) {
    let version = read_command(reader).await;
    assert_eq!(version["method"], "Browser.getVersion");
    assert_eq!(version["params"], json!({}));
    assert!(version.get("sessionId").is_none());
    respond_healthy_version(writer, &version).await;
}

async fn respond_healthy_version(writer: &mut Sender, version: &Value) {
    respond(
        writer,
        version,
        json!({
            "protocolVersion": "1.3",
            "product": "HeadlessChrome/149.0.7827.55",
            "revision": "r1234567",
            "userAgent": "browserd-production-factory-test",
            "jsVersion": "14.9",
        }),
    )
    .await;
}

#[derive(Clone, Copy)]
enum CleanupProbe {
    ForcedClose,
    HealthyThenDriftedHealth,
    DisposeOnly,
    Clean,
    OrphanTarget,
    DelayedDispose(Duration),
    DelayedVerify(Duration),
}

async fn run_scripted_protocol(
    peer_rx: oneshot::Receiver<(Receiver, Sender)>,
    cleanup_probe: CleanupProbe,
) {
    let (reader, writer) = peer_rx.await.expect("CDP peer should be transferred");
    run_scripted_protocol_with_pipes(reader, writer, cleanup_probe, None).await;
}

async fn run_killable_scripted_protocol(
    peer_rx: oneshot::Receiver<(Receiver, Sender)>,
    cleanup_probe: CleanupProbe,
    termination: PeerTermination,
) {
    let (reader, writer) = peer_rx.await.expect("CDP peer should be transferred");
    {
        let protocol = run_scripted_protocol_with_pipes(reader, writer, cleanup_probe, None);
        tokio::pin!(protocol);
        tokio::select! {
            biased;
            () = termination.kill.cancelled() => {}
            () = &mut protocol => {}
        }
    }
    termination.closed.cancel();
}

async fn run_scripted_protocol_with_pipes(
    mut reader: Receiver,
    mut writer: Sender,
    cleanup_probe: CleanupProbe,
    health_gate: Option<(mpsc::SyncSender<()>, CancellationToken)>,
) {
    qualify_protocol(&mut reader, &mut writer).await;
    qualify_protocol(&mut reader, &mut writer).await;

    for method in [
        "Target.setAutoAttach",
        "Target.setDiscoverTargets",
        "Target.getTargets",
    ] {
        let command = read_command(&mut reader).await;
        assert_eq!(command["method"], method);
        let result = if method == "Target.getTargets" {
            json!({"targetInfos": []})
        } else {
            json!({})
        };
        respond(&mut writer, &command, result).await;
    }

    let context = read_command(&mut reader).await;
    assert_eq!(context["method"], "Target.createBrowserContext");
    assert_eq!(
        context["params"],
        json!({
            "disposeOnDetach": true,
            "proxyServer": "http://127.0.0.1:32100",
            "proxyBypassList": "<-loopback>",
        })
    );
    assert!(context.get("sessionId").is_none());
    respond(
        &mut writer,
        &context,
        json!({"browserContextId": "context-production"}),
    )
    .await;
    let downloads = read_command(&mut reader).await;
    assert_eq!(downloads["method"], "Browser.setDownloadBehavior");
    assert_eq!(
        downloads["params"],
        json!({
            "behavior": "deny",
            "browserContextId": "context-production",
            "eventsEnabled": true,
        })
    );
    assert!(downloads.get("sessionId").is_none());
    respond(&mut writer, &downloads, json!({})).await;
    let target = read_command(&mut reader).await;
    assert_eq!(target["method"], "Target.createTarget");
    let attached = serde_json::to_vec(&json!({
        "method": "Target.attachedToTarget",
        "params": {
            "sessionId": "flat-production",
            "waitingForDebugger": true,
            "targetInfo": {
                "targetId": "target-production",
                "browserContextId": "context-production",
                "type": "page",
            }
        }
    }))
    .expect("CDP attached event should encode");
    writer
        .write_all(&attached)
        .await
        .expect("CDP attached event should be writable");
    writer
        .write_all(&[0])
        .await
        .expect("CDP attached event terminator should be writable");
    respond(
        &mut writer,
        &target,
        json!({"targetId": "target-production"}),
    )
    .await;
    for method in [
        "Target.setAutoAttach",
        "Network.enable",
        "Runtime.enable",
        "Page.enable",
        "Page.getFrameTree",
        "Page.setInterceptFileChooserDialog",
        "Runtime.runIfWaitingForDebugger",
    ] {
        let command = read_command(&mut reader).await;
        assert_eq!(command["method"], method);
        assert_eq!(command["sessionId"], "flat-production");
        if method == "Runtime.enable" {
            let context_created = serde_json::to_vec(&json!({
                "method": "Runtime.executionContextCreated",
                "sessionId": "flat-production",
                "params": {
                    "context": {
                        "id": 1,
                        "uniqueId": "realm-production",
                        "origin": "about:blank",
                        "name": "",
                        "auxData": {
                            "isDefault": true,
                            "type": "default",
                            "frameId": "frame-production",
                        },
                    },
                },
            }))
            .expect("CDP default-context event should encode");
            writer
                .write_all(&context_created)
                .await
                .expect("CDP default-context event should be writable");
            writer
                .write_all(&[0])
                .await
                .expect("CDP default-context terminator should be writable");
        }
        let result = if method == "Page.getFrameTree" {
            // Frame ownership comes from the protocol tree, not target ID equality.
            json!({"frameTree": {"frame": {"id": "frame-production", "url": "about:blank"}}})
        } else {
            json!({})
        };
        respond(&mut writer, &command, result).await;
    }

    if matches!(cleanup_probe, CleanupProbe::HealthyThenDriftedHealth) {
        let healthy = read_command(&mut reader).await;
        assert_eq!(healthy["method"], "Browser.getVersion");
        if let Some((entered, release)) = health_gate {
            entered
                .send(())
                .expect("explicit renderer qualifier started");
            release.cancelled().await;
        }
        respond_healthy_version(&mut writer, &healthy).await;
        let drift = read_command(&mut reader).await;
        assert_eq!(drift["method"], "Browser.getVersion");
        respond(
            &mut writer,
            &drift,
            json!({
                "protocolVersion": "1.3",
                "product": "HeadlessChrome/149.0.7827.55",
                "revision": "r1234567",
                "userAgent": "drifted-runtime-identity",
                "jsVersion": "14.9",
            }),
        )
        .await;
    }

    if !matches!(
        cleanup_probe,
        CleanupProbe::ForcedClose | CleanupProbe::HealthyThenDriftedHealth
    ) {
        let dispose = read_command(&mut reader).await;
        assert_eq!(dispose["method"], "Target.disposeBrowserContext");
        if matches!(
            cleanup_probe,
            CleanupProbe::DisposeOnly
                | CleanupProbe::Clean
                | CleanupProbe::DelayedDispose(_)
                | CleanupProbe::DelayedVerify(_)
        ) {
            let destroyed = serde_json::to_vec(&json!({
                "method": "Target.targetDestroyed",
                "params": {"targetId": "target-production"}
            }))
            .expect("CDP target-destroyed event should encode");
            writer
                .write_all(&destroyed)
                .await
                .expect("CDP target-destroyed event should be writable");
            writer
                .write_all(&[0])
                .await
                .expect("CDP target-destroyed terminator should be writable");
        }
        if let CleanupProbe::DelayedDispose(delay) = cleanup_probe {
            tokio::time::sleep(delay).await;
        }
        respond(&mut writer, &dispose, json!({})).await;
        if matches!(cleanup_probe, CleanupProbe::DisposeOnly) {
            let mut byte = [0_u8; 1];
            let closed = tokio::time::timeout(Duration::from_secs(1), reader.read(&mut byte))
                .await
                .expect("CDP writer should close during bounded shutdown")
                .expect("CDP EOF read should succeed");
            assert_eq!(closed, 0);
            return;
        }
        let targets = read_command(&mut reader).await;
        assert_eq!(targets["method"], "Target.getTargets");
        if let CleanupProbe::DelayedVerify(delay) = cleanup_probe {
            tokio::time::sleep(delay).await;
        }
        let target_infos = match cleanup_probe {
            CleanupProbe::OrphanTarget => json!([{
                "targetId": "target-production",
                "browserContextId": "context-production",
                "type": "page",
            }]),
            CleanupProbe::Clean
            | CleanupProbe::DelayedDispose(_)
            | CleanupProbe::DelayedVerify(_) => json!([]),
            CleanupProbe::ForcedClose
            | CleanupProbe::HealthyThenDriftedHealth
            | CleanupProbe::DisposeOnly => {
                unreachable!("this cleanup mode skips context verification")
            }
        };
        respond(&mut writer, &targets, json!({"targetInfos": target_infos})).await;
        if matches!(cleanup_probe, CleanupProbe::OrphanTarget) {
            // A pinned, owned target may be observed during bounded asynchronous disposal.
            // Keep it present on every retry; cleanup must still become uncertain and close
            // the transport instead of treating the successful dispose response as proof.
            let probes = tokio::time::timeout(Duration::from_secs(5), async {
                let mut probes = 1;
                loop {
                    let mut bytes = Vec::new();
                    loop {
                        let mut byte = [0_u8; 1];
                        let read = reader
                            .read(&mut byte)
                            .await
                            .expect("orphan cleanup command should be readable");
                        if read == 0 {
                            assert!(bytes.is_empty(), "cleanup must close at a frame boundary");
                            return probes;
                        }
                        if byte[0] == 0 {
                            break;
                        }
                        assert!(bytes.len() < 64 * 1024, "bounded cleanup command");
                        bytes.push(byte[0]);
                    }
                    let command: Value =
                        serde_json::from_slice(&bytes).expect("valid cleanup command");
                    assert_eq!(command["method"], "Target.getTargets");
                    assert_eq!(command["params"], json!({}));
                    assert!(command.get("sessionId").is_none());
                    probes += 1;
                    assert!(probes <= 256, "bounded orphan cleanup probes");
                    respond(&mut writer, &command, json!({"targetInfos": target_infos})).await;
                }
            })
            .await
            .expect("orphan cleanup must stop within its absolute deadline");
            assert!(
                probes > 1,
                "owned orphan must remain present across retries"
            );
            return;
        }
        if matches!(
            cleanup_probe,
            CleanupProbe::Clean | CleanupProbe::DelayedDispose(_) | CleanupProbe::DelayedVerify(_)
        ) {
            let contexts = read_command(&mut reader).await;
            assert_eq!(contexts["method"], "Target.getBrowserContexts");
            respond(&mut writer, &contexts, json!({"browserContextIds": []})).await;
        }
    }
    let mut byte = [0_u8; 1];
    let closed = tokio::time::timeout(Duration::from_secs(1), reader.read(&mut byte))
        .await
        .expect("CDP writer should close during bounded shutdown")
        .expect("CDP EOF read should succeed");
    assert_eq!(closed, 0);
}

fn identity() -> ChromiumArtifactIdentity {
    let digest =
        Sha256Digest::from_hex(&"11".repeat(32)).expect("test Chromium digest should be valid");
    ChromiumArtifactIdentity {
        binary_digest: digest,
        product_version: "149.0.7827.55".to_owned(),
        chromium_revision: "r1234567".to_owned(),
        browser_protocol_schema_digest: digest,
        js_protocol_schema_digest: digest,
        launch_profile_digest: digest,
        extension_bundle_digest: digest,
        font_bundle_digest: digest,
        certificate_runtime_bundle_digest: digest,
    }
}

fn wait_protocol(
    runtime: &tokio::runtime::Runtime,
    protocol: tokio::task::JoinHandle<()>,
) -> Result<(), tokio::task::JoinError> {
    runtime
        .block_on(async { tokio::time::timeout(Duration::from_secs(2), protocol).await })
        .expect("scripted CDP protocol must finish within the test bound")
}

#[test]
fn production_qualification_bounds_reject_unbounded_phases() {
    assert_eq!(
        ProductionQualificationBounds::new(Duration::ZERO, Duration::from_secs(1)),
        Err(DependencyError::Rejected),
    );
    assert_eq!(
        ProductionQualificationBounds::new(Duration::from_secs(1), Duration::ZERO),
        Err(DependencyError::Rejected),
    );
    assert_eq!(
        ProductionQualificationBounds::new(Duration::from_secs(301), Duration::from_secs(1),),
        Err(DependencyError::Rejected),
    );
    assert_eq!(
        ProductionQualificationBounds::new(Duration::from_secs(1), Duration::from_secs(301),),
        Err(DependencyError::Rejected),
    );
    assert!(
        ProductionQualificationBounds::new(Duration::from_secs(300), Duration::from_secs(300),)
            .is_ok()
    );
}

#[test]
fn readiness_uses_one_absolute_deadline_across_daemon_and_shard_stages() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("test runtime should build");
    let worker_id = WorkerId::new("production-absolute-readiness-deadline")
        .expect("worker identity should be valid");
    let worker_epoch = 43;
    let daemon_epoch = 29;
    let sandbox = Arc::new(DelayedCreateSandbox {
        daemon_epoch,
        daemon_delay: Duration::from_millis(80),
        create_delay: Duration::from_millis(80),
        block_create: false,
        probe_threads: Mutex::new(Vec::new()),
        launches: Mutex::new(Vec::new()),
        cancelled_specs: Mutex::new(Vec::new()),
        claims: AtomicUsize::new(0),
        kills: AtomicUsize::new(0),
    });
    let bounds =
        ProductionQualificationBounds::new(Duration::from_millis(120), Duration::from_millis(200))
            .expect("qualification bounds should be valid");
    let config = ProductionSessionShardConfig::new(
        worker_id,
        worker_epoch,
        daemon_epoch,
        identity(),
        ChromiumConnectionConfig::default(),
        EgressPolicyBinding::new("strict", [12; 32]).expect("egress policy should be valid"),
        Duration::from_secs(30),
    )
    .expect("production shard configuration should be valid")
    .with_qualification_bounds(bounds);
    let factory =
        ProductionSessionShardFactory::new(config, Arc::clone(&sandbox), runtime.handle().clone())
            .expect("multi-thread runtime should be supported");

    let started = Instant::now();
    assert_eq!(factory.qualify_daemon(), Err(DependencyError::Unavailable));
    assert!(
        started.elapsed() < Duration::from_millis(300),
        "the absolute qualification and cleanup bounds must cap the call"
    );
    assert_eq!(sandbox.claims.load(Ordering::SeqCst), 0);
    let launches = sandbox
        .launches
        .lock()
        .expect("launch log should remain available");
    assert_eq!(launches.len(), 1);
    let cancelled_specs = sandbox
        .cancelled_specs
        .lock()
        .expect("cancel log should remain available");
    assert!(!cancelled_specs.is_empty());
    assert!(cancelled_specs.iter().all(|spec| spec == &launches[0]));
}

#[test]
fn readiness_probe_is_owned_outside_the_calling_thread() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("test runtime should build");
    let worker_id = WorkerId::new("production-owned-readiness-flight")
        .expect("worker identity should be valid");
    let worker_epoch = 53;
    let daemon_epoch = 37;
    let sandbox = Arc::new(DelayedCreateSandbox {
        daemon_epoch,
        daemon_delay: Duration::ZERO,
        create_delay: Duration::ZERO,
        block_create: false,
        probe_threads: Mutex::new(Vec::new()),
        launches: Mutex::new(Vec::new()),
        cancelled_specs: Mutex::new(Vec::new()),
        claims: AtomicUsize::new(0),
        kills: AtomicUsize::new(0),
    });
    let config = ProductionSessionShardConfig::new(
        worker_id,
        worker_epoch,
        daemon_epoch,
        identity(),
        ChromiumConnectionConfig::default(),
        EgressPolicyBinding::new("strict", [14; 32]).expect("egress policy should be valid"),
        Duration::from_secs(30),
    )
    .expect("production shard configuration should be valid");
    let factory =
        ProductionSessionShardFactory::new(config, Arc::clone(&sandbox), runtime.handle().clone())
            .expect("multi-thread runtime should be supported");
    let caller_thread = std::thread::current().id();

    assert_eq!(factory.qualify_daemon(), Err(DependencyError::Unavailable));
    let probe_threads = sandbox
        .probe_threads
        .lock()
        .expect("probe thread log should remain available");
    assert_eq!(probe_threads.len(), 1);
    assert_ne!(probe_threads[0], caller_thread);
}

#[test]
fn readiness_timeout_tombstones_a_create_that_never_acknowledges_cancellation() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("test runtime should build");
    let worker_id = WorkerId::new("production-readiness-create-tombstone")
        .expect("worker identity should be valid");
    let worker_epoch = 61;
    let daemon_epoch = 43;
    let sandbox = Arc::new(DelayedCreateSandbox {
        daemon_epoch,
        daemon_delay: Duration::ZERO,
        create_delay: Duration::ZERO,
        block_create: true,
        probe_threads: Mutex::new(Vec::new()),
        launches: Mutex::new(Vec::new()),
        cancelled_specs: Mutex::new(Vec::new()),
        claims: AtomicUsize::new(0),
        kills: AtomicUsize::new(0),
    });
    let bounds =
        ProductionQualificationBounds::new(Duration::from_millis(50), Duration::from_millis(80))
            .expect("qualification bounds should be valid");
    let config = ProductionSessionShardConfig::new(
        worker_id,
        worker_epoch,
        daemon_epoch,
        identity(),
        ChromiumConnectionConfig::default(),
        EgressPolicyBinding::new("strict", [16; 32]).expect("egress policy should be valid"),
        Duration::from_secs(30),
    )
    .expect("production shard configuration should be valid")
    .with_qualification_bounds(bounds);
    let factory =
        ProductionSessionShardFactory::new(config, Arc::clone(&sandbox), runtime.handle().clone())
            .expect("multi-thread runtime should be supported");

    assert_eq!(factory.qualify_daemon(), Err(DependencyError::Unavailable));
    assert_eq!(sandbox.claims.load(Ordering::SeqCst), 0);
    let launches = sandbox
        .launches
        .lock()
        .expect("launch log should remain available");
    assert_eq!(launches.len(), 1);
    let cancelled_specs = sandbox
        .cancelled_specs
        .lock()
        .expect("cancel log should remain available");
    assert!(!cancelled_specs.is_empty());
    assert!(cancelled_specs.iter().all(|spec| spec == &launches[0]));
}

#[test]
fn readiness_deadline_also_bounds_context_disposal() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("test runtime should build");
    let worker_id = WorkerId::new("production-readiness-dispose-deadline")
        .expect("worker identity should be valid");
    let worker_epoch = 47;
    let daemon_epoch = 31;
    let (peer_tx, peer_rx) = oneshot::channel();
    let sandbox = Arc::new(ScriptedSandbox {
        daemon_epoch,
        cancel_delay: Mutex::new(Duration::ZERO),
        peer_termination: None,
        panic_next_cancel: AtomicBool::new(false),
        missing_binding: false,
        created_specs: Mutex::new(Vec::new()),
        pinned_namespaces: Mutex::new(Vec::new()),
        peers: Mutex::new(VecDeque::from([peer_tx])),
        launches: AtomicUsize::new(0),
        claims: AtomicUsize::new(0),
        renewals: AtomicUsize::new(0),
        kills: AtomicUsize::new(0),
        cancelled_specs: Mutex::new(Vec::new()),
    });
    let bounds =
        ProductionQualificationBounds::new(Duration::from_millis(150), Duration::from_millis(200))
            .expect("qualification bounds should be valid");
    let config = ProductionSessionShardConfig::new(
        worker_id,
        worker_epoch,
        daemon_epoch,
        identity(),
        ChromiumConnectionConfig::default(),
        EgressPolicyBinding::new("strict", [13; 32]).expect("egress policy should be valid"),
        Duration::from_secs(30),
    )
    .expect("production shard configuration should be valid")
    .with_qualification_bounds(bounds);
    let factory =
        ProductionSessionShardFactory::new(config, Arc::clone(&sandbox), runtime.handle().clone())
            .expect("multi-thread runtime should be supported");
    let protocol = runtime.spawn(run_scripted_protocol(
        peer_rx,
        CleanupProbe::DelayedDispose(Duration::from_millis(500)),
    ));

    let started = Instant::now();
    assert_eq!(
        factory.qualify_daemon(),
        Err(DependencyError::OutcomeUncertain)
    );
    assert!(
        started.elapsed() < Duration::from_millis(400),
        "context disposal must share the original qualification deadline"
    );
    assert_eq!(sandbox.launches.load(Ordering::SeqCst), 1);
    assert_eq!(sandbox.claims.load(Ordering::SeqCst), 1);
    assert!(sandbox.kills.load(Ordering::SeqCst) >= 1);
    protocol.abort();
    let _ = wait_protocol(&runtime, protocol);
}

#[test]
fn readiness_deadline_also_bounds_orphan_verification() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("test runtime should build");
    let worker_id = WorkerId::new("production-readiness-verification-deadline")
        .expect("worker identity should be valid");
    let worker_epoch = 59;
    let daemon_epoch = 41;
    let (peer_tx, peer_rx) = oneshot::channel();
    let sandbox = Arc::new(ScriptedSandbox {
        daemon_epoch,
        cancel_delay: Mutex::new(Duration::ZERO),
        peer_termination: None,
        panic_next_cancel: AtomicBool::new(false),
        missing_binding: false,
        created_specs: Mutex::new(Vec::new()),
        pinned_namespaces: Mutex::new(Vec::new()),
        peers: Mutex::new(VecDeque::from([peer_tx])),
        launches: AtomicUsize::new(0),
        claims: AtomicUsize::new(0),
        renewals: AtomicUsize::new(0),
        kills: AtomicUsize::new(0),
        cancelled_specs: Mutex::new(Vec::new()),
    });
    let bounds =
        ProductionQualificationBounds::new(Duration::from_millis(150), Duration::from_millis(200))
            .expect("qualification bounds should be valid");
    let config = ProductionSessionShardConfig::new(
        worker_id,
        worker_epoch,
        daemon_epoch,
        identity(),
        ChromiumConnectionConfig::default(),
        EgressPolicyBinding::new("strict", [15; 32]).expect("egress policy should be valid"),
        Duration::from_secs(30),
    )
    .expect("production shard configuration should be valid")
    .with_qualification_bounds(bounds);
    let factory =
        ProductionSessionShardFactory::new(config, Arc::clone(&sandbox), runtime.handle().clone())
            .expect("multi-thread runtime should be supported");
    let protocol = runtime.spawn(run_scripted_protocol(
        peer_rx,
        CleanupProbe::DelayedVerify(Duration::from_millis(500)),
    ));

    let started = Instant::now();
    assert_eq!(
        factory.qualify_daemon(),
        Err(DependencyError::OutcomeUncertain)
    );
    assert!(
        started.elapsed() < Duration::from_millis(400),
        "orphan verification must share the original qualification deadline"
    );
    assert_eq!(sandbox.launches.load(Ordering::SeqCst), 1);
    assert_eq!(sandbox.claims.load(Ordering::SeqCst), 1);
    assert!(sandbox.kills.load(Ordering::SeqCst) >= 1);
    protocol.abort();
    let _ = wait_protocol(&runtime, protocol);
}

#[test]
fn failed_readiness_connection_claim_cleans_the_exact_probe_shard() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("test runtime should build");
    let worker_id =
        WorkerId::new("production-shard-factory-worker").expect("worker identity should be valid");
    let worker_epoch = 19;
    let daemon_epoch = 7;
    let sandbox = Arc::new(FailingSandbox {
        daemon_epoch,
        launches: Mutex::new(Vec::new()),
        cancelled_specs: Mutex::new(Vec::new()),
        claims: AtomicUsize::new(0),
        kills: AtomicUsize::new(0),
    });
    let config = ProductionSessionShardConfig::new(
        worker_id.clone(),
        worker_epoch,
        daemon_epoch,
        identity(),
        ChromiumConnectionConfig::default(),
        EgressPolicyBinding::new("strict", [9; 32]).expect("egress policy should be valid"),
        Duration::from_secs(30),
    )
    .expect("production shard configuration should be valid");
    let factory =
        ProductionSessionShardFactory::new(config, Arc::clone(&sandbox), runtime.handle().clone())
            .expect("multi-thread runtime should be supported");
    assert_eq!(factory.qualify_daemon(), Err(DependencyError::Unavailable));

    let launches = sandbox
        .launches
        .lock()
        .expect("launch log should remain available");
    assert_eq!(launches.len(), 1);
    let launch = launches[0].clone();
    assert_eq!(launch.worker_id(), &worker_id);
    assert_eq!(launch.worker_epoch(), worker_epoch);
    assert_eq!(
        launch.chromium_binary_digest(),
        ChromiumBinaryDigest::new([0x11; 32]),
    );
    assert_eq!(
        launch
            .dedicated_egress()
            .egress_fence()
            .session_incarnation()
            .get(),
        1
    );
    drop(launches);
    assert_eq!(
        sandbox
            .cancelled_specs
            .lock()
            .expect("cancel log should remain available")
            .as_slice(),
        [launch],
        "all cleanup owners must share the exact qualified launch proof"
    );
    assert_eq!(sandbox.claims.load(Ordering::SeqCst), 1);
    assert_eq!(
        sandbox.kills.load(Ordering::SeqCst),
        1,
        "failed activation cleanup and actor shutdown must share one exact cleanup flight"
    );
}

#[test]
fn production_admission_stays_closed_until_real_readiness_qualification_succeeds() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("test runtime should build");
    let worker_id =
        WorkerId::new("production-unqualified-factory").expect("worker identity should be valid");
    let worker_epoch = 29;
    let daemon_epoch = 13;
    let sandbox = Arc::new(FailingSandbox {
        daemon_epoch,
        launches: Mutex::new(Vec::new()),
        cancelled_specs: Mutex::new(Vec::new()),
        claims: AtomicUsize::new(0),
        kills: AtomicUsize::new(0),
    });
    let config = ProductionSessionShardConfig::new(
        worker_id.clone(),
        worker_epoch,
        daemon_epoch,
        identity(),
        ChromiumConnectionConfig::default(),
        EgressPolicyBinding::new("strict", [5; 32]).expect("egress policy should be valid"),
        Duration::from_secs(30),
    )
    .expect("production shard configuration should be valid");
    let factory =
        ProductionSessionShardFactory::new(config, Arc::clone(&sandbox), runtime.handle().clone())
            .expect("multi-thread runtime should be supported");
    let fence = OwnershipFence::new(worker_id, worker_epoch, 1, 1);

    assert!(matches!(
        factory.create(&TenantId::new(), &SessionId::new(), &fence),
        Err(DependencyError::Rejected)
    ));
    assert!(
        sandbox
            .launches
            .lock()
            .expect("launch log should remain available")
            .is_empty()
    );
    assert_eq!(sandbox.claims.load(Ordering::SeqCst), 0);
    assert_eq!(sandbox.kills.load(Ordering::SeqCst), 0);
}

#[test]
fn production_readiness_rejects_missing_routed_binding_and_cleans_exact_created_launch() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("test runtime should build");
    let worker_id = WorkerId::new("production-missing-routed-binding")
        .expect("worker identity should be valid");
    let worker_epoch = 31;
    let daemon_epoch = 17;
    let (peer_tx, peer_rx) = oneshot::channel();
    let sandbox = Arc::new(ScriptedSandbox {
        daemon_epoch,
        cancel_delay: Mutex::new(Duration::ZERO),
        peer_termination: None,
        panic_next_cancel: AtomicBool::new(false),
        missing_binding: true,
        created_specs: Mutex::new(Vec::new()),
        pinned_namespaces: Mutex::new(Vec::new()),
        peers: Mutex::new(VecDeque::from([peer_tx])),
        launches: AtomicUsize::new(0),
        claims: AtomicUsize::new(0),
        renewals: AtomicUsize::new(0),
        kills: AtomicUsize::new(0),
        cancelled_specs: Mutex::new(Vec::new()),
    });
    let config = ProductionSessionShardConfig::new(
        worker_id,
        worker_epoch,
        daemon_epoch,
        identity(),
        ChromiumConnectionConfig::default(),
        EgressPolicyBinding::new("strict", [31; 32]).expect("egress policy should be valid"),
        Duration::from_secs(30),
    )
    .expect("production shard configuration should be valid");
    let factory =
        ProductionSessionShardFactory::new(config, Arc::clone(&sandbox), runtime.handle().clone())
            .expect("multi-thread runtime should be supported");
    let protocol = runtime.spawn(async move {
        let (mut reader, _writer) = peer_rx.await.expect("CDP peer should be transferred");
        let mut byte = [0_u8; 1];
        let closed = tokio::time::timeout(Duration::from_secs(1), reader.read(&mut byte))
            .await
            .expect("unbound CDP pipes should close within the readiness bound")
            .expect("CDP EOF read should succeed");
        assert_eq!(
            closed, 0,
            "missing binding must reject before any CDP command"
        );
    });

    assert!(
        sandbox.missing_binding,
        "this fixture supplies unbound CDP pipes"
    );
    let qualification = factory.qualify_daemon();
    wait_protocol(&runtime, protocol).expect("unbound CDP pipes should close without a command");
    assert_eq!(qualification, Err(DependencyError::Rejected));
    assert_eq!(sandbox.launches.load(Ordering::SeqCst), 1);
    assert_eq!(sandbox.claims.load(Ordering::SeqCst), 1);
    let created = sandbox
        .created_specs
        .lock()
        .expect("created launch log should remain available");
    assert_eq!(created.len(), 1);
    let cancelled = sandbox
        .cancelled_specs
        .lock()
        .expect("exact cancellation log should remain available");
    assert!(
        !cancelled.is_empty(),
        "unbound pipes must clean their created launch"
    );
    assert!(cancelled.iter().all(|spec| spec == &created[0]));
}

#[test]
fn unsupported_session_options_are_rejected_before_sandbox_effect() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("test runtime should build");
    let worker_id = WorkerId::new("production-network-policy-binding")
        .expect("worker identity should be valid");
    let worker_epoch = 31;
    let daemon_epoch = 17;
    let (readiness_peer_tx, readiness_peer_rx) = oneshot::channel();
    let sandbox = Arc::new(ScriptedSandbox {
        daemon_epoch,
        cancel_delay: Mutex::new(Duration::ZERO),
        peer_termination: None,
        panic_next_cancel: AtomicBool::new(false),
        missing_binding: false,
        created_specs: Mutex::new(Vec::new()),
        pinned_namespaces: Mutex::new(Vec::new()),
        peers: Mutex::new(VecDeque::from([readiness_peer_tx])),
        launches: AtomicUsize::new(0),
        claims: AtomicUsize::new(0),
        renewals: AtomicUsize::new(0),
        kills: AtomicUsize::new(0),
        cancelled_specs: Mutex::new(Vec::new()),
    });
    let config = ProductionSessionShardConfig::new(
        worker_id.clone(),
        worker_epoch,
        daemon_epoch,
        identity(),
        ChromiumConnectionConfig::default(),
        EgressPolicyBinding::new("strict", [25; 32]).expect("egress policy should be valid"),
        Duration::from_secs(30),
    )
    .expect("production shard configuration should be valid");
    let factory =
        ProductionSessionShardFactory::new(config, Arc::clone(&sandbox), runtime.handle().clone())
            .expect("multi-thread runtime should be supported");
    let readiness_protocol = runtime.spawn(run_scripted_protocol(
        readiness_peer_rx,
        CleanupProbe::Clean,
    ));
    assert_eq!(factory.qualify_daemon(), Ok(()));
    wait_protocol(&runtime, readiness_protocol).expect("readiness peer should not panic");
    let effects_before = (
        sandbox.launches.load(Ordering::SeqCst),
        sandbox.claims.load(Ordering::SeqCst),
        sandbox.kills.load(Ordering::SeqCst),
    );
    let options = native_session_options();
    let mut policy_mismatch = options.clone();
    policy_mismatch.network_policy_id = "different-policy".to_owned();
    let mut unsupported_network_class = options.clone();
    unsupported_network_class.network_class = "private".to_owned();
    let mut unsupported_checkpoint = options.clone();
    unsupported_checkpoint.checkpoint_ref = Some("checkpoint-1".to_owned());
    let mut unsupported_dialog = options.clone();
    unsupported_dialog.dialog_policy = "hold".to_owned();
    let mut unsupported_feature = options.clone();
    unsupported_feature.feature_profile = "privileged".to_owned();
    let native_catalog_missing = options.clone();
    let mut invalid = options;
    invalid.locale.clear();
    let fence = OwnershipFence::new(worker_id, worker_epoch, 3, 1);

    for (case, options) in [
        ("native profile catalog missing", native_catalog_missing),
        ("network policy mismatch", policy_mismatch),
        ("unsupported network class", unsupported_network_class),
        ("unsupported checkpoint", unsupported_checkpoint),
        ("unsupported dialog policy", unsupported_dialog),
        ("unsupported feature profile", unsupported_feature),
        ("invalid options", invalid),
    ] {
        assert!(
            matches!(
                factory.create_with_options(&TenantId::new(), &SessionId::new(), &fence, &options,),
                Err(DependencyError::Rejected)
            ),
            "{case} must be rejected"
        );
        assert_eq!(
            (
                sandbox.launches.load(Ordering::SeqCst),
                sandbox.claims.load(Ordering::SeqCst),
                sandbox.kills.load(Ordering::SeqCst),
            ),
            effects_before,
            "{case} must not launch, claim, or clean a sandbox"
        );
    }
}

#[test]
fn production_factory_rejects_a_current_thread_runtime_before_sandbox_effects() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current-thread runtime should build");
    let worker_id =
        WorkerId::new("unsupported-current-thread").expect("worker identity should be valid");
    let sandbox = Arc::new(FailingSandbox {
        daemon_epoch: 5,
        launches: Mutex::new(Vec::new()),
        cancelled_specs: Mutex::new(Vec::new()),
        claims: AtomicUsize::new(0),
        kills: AtomicUsize::new(0),
    });
    let config = ProductionSessionShardConfig::new(
        worker_id,
        7,
        5,
        identity(),
        ChromiumConnectionConfig::default(),
        EgressPolicyBinding::new("strict", [31; 32]).expect("egress policy should be valid"),
        Duration::from_secs(30),
    )
    .expect("production shard configuration should be valid");

    let factory =
        ProductionSessionShardFactory::new(config, Arc::clone(&sandbox), runtime.handle().clone());

    assert!(matches!(factory, Err(DependencyError::Rejected)));
    assert!(
        sandbox
            .launches
            .lock()
            .expect("launch log should remain available")
            .is_empty()
    );
}

#[test]
fn readiness_qualification_runs_a_real_shard_and_caches_failure() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("test runtime should build");
    let worker_id =
        WorkerId::new("production-readiness-failure").expect("worker identity should be valid");
    let worker_epoch = 31;
    let daemon_epoch = 17;
    let sandbox = Arc::new(FailingSandbox {
        daemon_epoch,
        launches: Mutex::new(Vec::new()),
        cancelled_specs: Mutex::new(Vec::new()),
        claims: AtomicUsize::new(0),
        kills: AtomicUsize::new(0),
    });
    let config = ProductionSessionShardConfig::new(
        worker_id,
        worker_epoch,
        daemon_epoch,
        identity(),
        ChromiumConnectionConfig::default(),
        EgressPolicyBinding::new("strict", [6; 32]).expect("egress policy should be valid"),
        Duration::from_secs(30),
    )
    .expect("production shard configuration should be valid");
    let factory =
        ProductionSessionShardFactory::new(config, Arc::clone(&sandbox), runtime.handle().clone())
            .expect("multi-thread runtime should be supported");

    assert_eq!(factory.qualify_daemon(), Err(DependencyError::Unavailable));
    assert_eq!(factory.qualify_daemon(), Err(DependencyError::Unavailable));
    assert_eq!(
        sandbox
            .launches
            .lock()
            .expect("launch log should remain available")
            .len(),
        1,
    );
    assert_eq!(sandbox.claims.load(Ordering::SeqCst), 1);
    assert_eq!(sandbox.kills.load(Ordering::SeqCst), 1);
}

#[test]
fn concurrent_readiness_callers_share_one_probe_and_one_cleanup() {
    check_concurrent_readiness(4);
}

#[test]
fn readiness_and_context_disposal_progress_with_one_runtime_worker() {
    // The shard actor and the scripted browser share this worker. Every
    // synchronous wait must leave the runtime able to process the next CDP reply.
    check_concurrent_readiness(1);
}

fn check_concurrent_readiness(workers: usize) {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
        .expect("test runtime should build");
    let worker_id =
        WorkerId::new("production-concurrent-readiness").expect("worker identity should be valid");
    let worker_epoch = 37;
    let daemon_epoch = 19;
    let (peer_tx, peer_rx) = oneshot::channel();
    let sandbox = Arc::new(ScriptedSandbox {
        daemon_epoch,
        cancel_delay: Mutex::new(Duration::ZERO),
        peer_termination: None,
        panic_next_cancel: AtomicBool::new(false),
        missing_binding: false,
        created_specs: Mutex::new(Vec::new()),
        pinned_namespaces: Mutex::new(Vec::new()),
        peers: Mutex::new(VecDeque::from([peer_tx])),
        launches: AtomicUsize::new(0),
        claims: AtomicUsize::new(0),
        renewals: AtomicUsize::new(0),
        kills: AtomicUsize::new(0),
        cancelled_specs: Mutex::new(Vec::new()),
    });
    let config = ProductionSessionShardConfig::new(
        worker_id,
        worker_epoch,
        daemon_epoch,
        identity(),
        ChromiumConnectionConfig::default(),
        EgressPolicyBinding::new("strict", [8; 32]).expect("egress policy should be valid"),
        Duration::from_secs(30),
    )
    .expect("production shard configuration should be valid");
    let factory = Arc::new(
        ProductionSessionShardFactory::new(config, Arc::clone(&sandbox), runtime.handle().clone())
            .expect("multi-thread runtime should be supported"),
    );
    let protocol = runtime.spawn(run_scripted_protocol(peer_rx, CleanupProbe::Clean));
    let barrier = Arc::new(Barrier::new(3));
    let callers = (0..2)
        .map(|_| {
            let factory = Arc::clone(&factory);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                factory.qualify_daemon()
            })
        })
        .collect::<Vec<_>>();
    barrier.wait();

    for caller in callers {
        assert_eq!(
            caller.join().expect("readiness caller should not panic"),
            Ok(())
        );
    }
    wait_protocol(&runtime, protocol).expect("readiness CDP peer should not panic");
    assert_eq!(sandbox.launches.load(Ordering::SeqCst), 1);
    assert_eq!(sandbox.claims.load(Ordering::SeqCst), 1);
    assert_eq!(
        sandbox.kills.load(Ordering::SeqCst),
        1,
        "lifecycle and runtime cleanup owners must share the probe shard terminal proof"
    );
}

#[test]
fn readiness_rejects_and_caches_an_orphaned_context_target() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("test runtime should build");
    let worker_id =
        WorkerId::new("production-orphan-readiness").expect("worker identity should be valid");
    let worker_epoch = 41;
    let daemon_epoch = 23;
    let (peer_tx, peer_rx) = oneshot::channel();
    let sandbox = Arc::new(ScriptedSandbox {
        daemon_epoch,
        cancel_delay: Mutex::new(Duration::ZERO),
        peer_termination: None,
        panic_next_cancel: AtomicBool::new(false),
        missing_binding: false,
        created_specs: Mutex::new(Vec::new()),
        pinned_namespaces: Mutex::new(Vec::new()),
        peers: Mutex::new(VecDeque::from([peer_tx])),
        launches: AtomicUsize::new(0),
        claims: AtomicUsize::new(0),
        renewals: AtomicUsize::new(0),
        kills: AtomicUsize::new(0),
        cancelled_specs: Mutex::new(Vec::new()),
    });
    let config = ProductionSessionShardConfig::new(
        worker_id,
        worker_epoch,
        daemon_epoch,
        identity(),
        ChromiumConnectionConfig::default(),
        EgressPolicyBinding::new("strict", [10; 32]).expect("egress policy should be valid"),
        Duration::from_secs(30),
    )
    .expect("production shard configuration should be valid");
    let factory =
        ProductionSessionShardFactory::new(config, Arc::clone(&sandbox), runtime.handle().clone())
            .expect("multi-thread runtime should be supported");
    let protocol = runtime.spawn(run_scripted_protocol(peer_rx, CleanupProbe::OrphanTarget));

    assert_eq!(
        factory.qualify_daemon(),
        Err(DependencyError::OutcomeUncertain)
    );
    assert_eq!(
        factory.qualify_daemon(),
        Err(DependencyError::OutcomeUncertain)
    );
    wait_protocol(&runtime, protocol).expect("orphaned cleanup CDP peer should not panic");
    assert_eq!(sandbox.launches.load(Ordering::SeqCst), 1);
    assert_eq!(sandbox.claims.load(Ordering::SeqCst), 1);
    assert_eq!(
        sandbox.kills.load(Ordering::SeqCst),
        1,
        "lifecycle and runtime cleanup owners must share the probe shard terminal proof"
    );
}

#[test]
fn cleanup_deadline_caches_uncertainty_without_aborting_owned_cleanup() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("test runtime should build");
    let worker_id = WorkerId::new("production-readiness-cleanup-deadline")
        .expect("worker identity should be valid");
    let worker_epoch = 67;
    let daemon_epoch = 47;
    let (peer_tx, peer_rx) = oneshot::channel();
    let sandbox = Arc::new(ScriptedSandbox {
        daemon_epoch,
        cancel_delay: Mutex::new(Duration::from_millis(250)),
        peer_termination: None,
        panic_next_cancel: AtomicBool::new(false),
        missing_binding: false,
        created_specs: Mutex::new(Vec::new()),
        pinned_namespaces: Mutex::new(Vec::new()),
        peers: Mutex::new(VecDeque::from([peer_tx])),
        launches: AtomicUsize::new(0),
        claims: AtomicUsize::new(0),
        renewals: AtomicUsize::new(0),
        kills: AtomicUsize::new(0),
        cancelled_specs: Mutex::new(Vec::new()),
    });
    let bounds =
        ProductionQualificationBounds::new(Duration::from_secs(1), Duration::from_millis(80))
            .expect("qualification bounds should be valid");
    let config = ProductionSessionShardConfig::new(
        worker_id,
        worker_epoch,
        daemon_epoch,
        identity(),
        ChromiumConnectionConfig::default(),
        EgressPolicyBinding::new("strict", [17; 32]).expect("egress policy should be valid"),
        Duration::from_secs(30),
    )
    .expect("production shard configuration should be valid")
    .with_qualification_bounds(bounds);
    let factory =
        ProductionSessionShardFactory::new(config, Arc::clone(&sandbox), runtime.handle().clone())
            .expect("multi-thread runtime should be supported");
    let protocol = runtime.spawn(run_scripted_protocol(peer_rx, CleanupProbe::Clean));

    assert_eq!(
        factory.qualify_daemon(),
        Err(DependencyError::OutcomeUncertain)
    );
    assert_eq!(
        sandbox.kills.load(Ordering::SeqCst),
        0,
        "the cleanup wait deadline must publish before the owned exact cleanup finishes",
    );
    assert_eq!(sandbox.launches.load(Ordering::SeqCst), 1);
    assert!(
        !sandbox
            .cancelled_specs
            .lock()
            .expect("cancel log should remain available")
            .is_empty(),
        "exact cleanup must start before the cleanup wait deadline"
    );
    assert_eq!(
        factory.qualify_daemon(),
        Err(DependencyError::OutcomeUncertain)
    );
    assert_eq!(sandbox.kills.load(Ordering::SeqCst), 0);
    assert_eq!(sandbox.launches.load(Ordering::SeqCst), 1);

    wait_protocol(&runtime, protocol)
        .expect("owned cleanup must eventually close the readiness CDP peer");
    assert_eq!(sandbox.kills.load(Ordering::SeqCst), 1);
    assert_eq!(
        factory.qualify_daemon(),
        Err(DependencyError::OutcomeUncertain),
        "late cleanup success must not upgrade the published terminal result"
    );
}

#[test]
fn readiness_cleanup_accepts_eof_after_exact_kill_closes_the_cdp_peer() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("test runtime should build");
    let worker_id = WorkerId::new("production-readiness-exact-kill-eof")
        .expect("worker identity should be valid");
    let worker_epoch = 71;
    let daemon_epoch = 53;
    let (peer_tx, peer_rx) = oneshot::channel();
    let peer_termination = PeerTermination {
        kill: CancellationToken::new(),
        closed: CancellationToken::new(),
    };
    let sandbox = Arc::new(ScriptedSandbox {
        daemon_epoch,
        cancel_delay: Mutex::new(Duration::from_millis(100)),
        peer_termination: Some(peer_termination.clone()),
        panic_next_cancel: AtomicBool::new(false),
        missing_binding: false,
        created_specs: Mutex::new(Vec::new()),
        pinned_namespaces: Mutex::new(Vec::new()),
        peers: Mutex::new(VecDeque::from([peer_tx])),
        launches: AtomicUsize::new(0),
        claims: AtomicUsize::new(0),
        renewals: AtomicUsize::new(0),
        kills: AtomicUsize::new(0),
        cancelled_specs: Mutex::new(Vec::new()),
    });
    let bounds = ProductionQualificationBounds::new(Duration::from_secs(1), Duration::from_secs(1))
        .expect("qualification bounds should be valid");
    let config = ProductionSessionShardConfig::new(
        worker_id,
        worker_epoch,
        daemon_epoch,
        identity(),
        ChromiumConnectionConfig::default(),
        EgressPolicyBinding::new("strict", [18; 32]).expect("egress policy should be valid"),
        Duration::from_secs(30),
    )
    .expect("production shard configuration should be valid")
    .with_qualification_bounds(bounds);
    let factory =
        ProductionSessionShardFactory::new(config, Arc::clone(&sandbox), runtime.handle().clone())
            .expect("multi-thread runtime should be supported");
    let protocol = runtime.spawn(run_killable_scripted_protocol(
        peer_rx,
        CleanupProbe::Clean,
        peer_termination,
    ));

    let started = Instant::now();
    assert_eq!(factory.qualify_daemon(), Ok(()));
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "exact shard termination must not wait for a dead CDP transport timeout"
    );
    wait_protocol(&runtime, protocol)
        .expect("the exact kill must close and join the scripted CDP peer");
    assert_eq!(sandbox.kills.load(Ordering::SeqCst), 1);
}

#[test]
fn owned_exact_cleanup_panic_releases_waiters_with_one_terminal_result() {
    struct ObservedSessionTermination {
        inner: Arc<ScriptedSandbox>,
        session_id: SessionId,
        peer: PeerTermination,
        terminal_replies: AtomicUsize,
    }
    #[async_trait]
    impl SandboxShardRpc for ObservedSessionTermination {
        async fn create_shard(
            &self,
            spec: LaunchSpec,
            ttl: Duration,
        ) -> Result<CreateShardOutcome, ShardRuntimeError> {
            self.inner.create_shard(spec, ttl).await
        }
        async fn cancel_or_kill_shard(
            &self,
            spec: &LaunchSpec,
            reason: CleanupReason,
        ) -> Result<KillShardOutcome, ShardRuntimeError> {
            // The one-shot scripted panic remains observable to the production exact owner.
            let outcome = self.inner.cancel_or_kill_shard(spec, reason).await?;
            let exact_session = spec.dedicated_egress().egress_fence().session_id()
                == &self.session_id
                && self
                    .inner
                    .created_specs
                    .lock()
                    .map_err(|_| ShardRuntimeError::Unavailable)?
                    .iter()
                    .any(|expected| expected == spec);
            if exact_session
                && matches!(
                    outcome,
                    KillShardOutcome::Terminated(_) | KillShardOutcome::AlreadyTerminated
                )
            {
                // Only this session's successful exact kill authorizes a forced peer close.
                // Its terminal reply cannot escape before that actual close is observed.
                self.peer.kill.cancel();
                self.peer.closed.cancelled().await;
                self.terminal_replies.fetch_add(1, Ordering::SeqCst);
            }
            Ok(outcome)
        }
        async fn claim_cdp_pipes(
            &self,
            id: &ShardId,
            worker: &WorkerId,
            epoch: u64,
            generation: LaunchGeneration,
        ) -> Result<ChromiumCdpPipes, ShardRuntimeError> {
            self.inner
                .claim_cdp_pipes(id, worker, epoch, generation)
                .await
        }
        async fn renew_owner_lease(
            &self,
            id: &ShardId,
            epoch: u64,
            generation: LaunchGeneration,
            ttl: Duration,
        ) -> Result<(), ShardRuntimeError> {
            self.inner
                .renew_owner_lease(id, epoch, generation, ttl)
                .await
        }
        async fn kill_shard(
            &self,
            id: &ShardId,
            epoch: u64,
            generation: LaunchGeneration,
            reason: CleanupReason,
        ) -> Result<KillShardOutcome, ShardRuntimeError> {
            self.inner.kill_shard(id, epoch, generation, reason).await
        }
    }
    #[async_trait]
    impl ProductionSandboxControl for ObservedSessionTermination {
        async fn probe_daemon_epoch(
            &self,
            worker: &WorkerId,
            epoch: u64,
        ) -> Result<u64, ShardRuntimeError> {
            self.inner.probe_daemon_epoch(worker, epoch).await
        }
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("test runtime should build");
    let worker_id =
        WorkerId::new("production-lifecycle-panic").expect("worker identity should be valid");
    let worker_epoch = 73;
    let daemon_epoch = 59;
    let (readiness_peer_tx, readiness_peer_rx) = oneshot::channel();
    let (session_peer_tx, session_peer_rx) = oneshot::channel();
    let sandbox = Arc::new(ScriptedSandbox {
        daemon_epoch,
        cancel_delay: Mutex::new(Duration::ZERO),
        peer_termination: None,
        panic_next_cancel: AtomicBool::new(false),
        missing_binding: false,
        created_specs: Mutex::new(Vec::new()),
        pinned_namespaces: Mutex::new(Vec::new()),
        peers: Mutex::new(VecDeque::from([readiness_peer_tx, session_peer_tx])),
        launches: AtomicUsize::new(0),
        claims: AtomicUsize::new(0),
        renewals: AtomicUsize::new(0),
        kills: AtomicUsize::new(0),
        cancelled_specs: Mutex::new(Vec::new()),
    });
    let session_id = SessionId::new();
    let session_termination = PeerTermination {
        kill: CancellationToken::new(),
        closed: CancellationToken::new(),
    };
    let observed_sandbox = Arc::new(ObservedSessionTermination {
        inner: Arc::clone(&sandbox),
        session_id: session_id.clone(),
        peer: session_termination.clone(),
        terminal_replies: AtomicUsize::new(0),
    });
    let config = ProductionSessionShardConfig::new(
        worker_id.clone(),
        worker_epoch,
        daemon_epoch,
        identity(),
        ChromiumConnectionConfig::default(),
        EgressPolicyBinding::new("strict", [19; 32]).expect("egress policy should be valid"),
        Duration::from_secs(30),
    )
    .expect("production shard configuration should be valid");
    let production_factory = Arc::new(
        ProductionSessionShardFactory::new(
            config,
            Arc::clone(&observed_sandbox),
            runtime.handle().clone(),
        )
        .expect("multi-thread runtime should be supported"),
    );
    let readiness_protocol = runtime.spawn(run_scripted_protocol(
        readiness_peer_rx,
        CleanupProbe::Clean,
    ));
    assert_eq!(production_factory.qualify_daemon(), Ok(()));
    wait_protocol(&runtime, readiness_protocol).expect("readiness CDP peer should not panic");

    let tenant_id = TenantId::new();
    let fence = OwnershipFence::new(worker_id.clone(), worker_epoch, 5, 7);
    let session_protocol = runtime.spawn(run_killable_scripted_protocol(
        session_peer_rx,
        CleanupProbe::DisposeOnly,
        session_termination.clone(),
    ));
    let shard = production_factory
        .create(&tenant_id, &session_id, &fence)
        .expect("production session shard should provision");
    let fixed_factory = Arc::new(FixedShardFactory { shard });
    let router_a = SessionShardRouter::new(
        worker_id.clone(),
        worker_epoch,
        Arc::clone(&fixed_factory),
        Arc::new(RejectArtifacts),
        1,
    )
    .expect("first router should be valid");
    let router_b = Arc::new(
        SessionShardRouter::new(
            worker_id.clone(),
            worker_epoch,
            fixed_factory,
            Arc::new(RejectArtifacts),
            1,
        )
        .expect("second router should be valid"),
    );
    assert!(
        router_a
            .create_context_owned(&tenant_id, &session_id, &fence)
            .is_ok()
    );
    assert!(
        router_b
            .create_context_owned(&tenant_id, &session_id, &fence)
            .is_ok()
    );
    sandbox.panic_next_cancel.store(true, Ordering::Release);

    let first = catch_unwind(AssertUnwindSafe(|| {
        router_a.close_context_fenced(&session_id, &fence)
    }));
    let (second_sender, second_receiver) = mpsc::sync_channel(1);
    let second_session = session_id.clone();
    let second_fence = fence.clone();
    let second = std::thread::spawn(move || {
        let result = router_b.close_context_fenced(&second_session, &second_fence);
        let _ = second_sender.send(result);
    });
    let second_result = second_receiver.recv_timeout(Duration::from_millis(500));
    if second_result.is_ok() {
        second.join().expect("late lifecycle waiter should join");
    }
    wait_protocol(&runtime, session_protocol).expect("session CDP peer should not panic");

    let first_result = first.expect("owned exact cleanup panic must not escape the lifecycle");
    assert!(matches!(
        first_result,
        Ok(()) | Err(DependencyError::OutcomeUncertain)
    ));
    assert_eq!(
        second_result,
        Ok(first_result),
        "a cleanup panic must publish one shared terminal result"
    );
    assert!(
        session_termination.closed.is_cancelled(),
        "the exact session peer must be joined"
    );
    let terminal_replies = observed_sandbox.terminal_replies.load(Ordering::SeqCst);
    if terminal_replies > 0 {
        assert!(
            session_termination.kill.is_cancelled(),
            "terminal replies require an observed exact peer kill"
        );
    }
    if first_result.is_ok() {
        assert!(
            terminal_replies > 0,
            "successful forced cleanup requires an observed terminal reply"
        );
    }
}

#[test]
fn session_cleanup_deadline_publishes_before_an_owned_exact_rpc_finishes() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("test runtime should build");
    let worker_id = WorkerId::new("production-session-cleanup-deadline")
        .expect("worker identity should be valid");
    let worker_epoch = 79;
    let daemon_epoch = 61;
    let (readiness_peer_tx, readiness_peer_rx) = oneshot::channel();
    let (session_peer_tx, session_peer_rx) = oneshot::channel();
    let sandbox = Arc::new(ScriptedSandbox {
        daemon_epoch,
        cancel_delay: Mutex::new(Duration::ZERO),
        peer_termination: None,
        panic_next_cancel: AtomicBool::new(false),
        missing_binding: false,
        created_specs: Mutex::new(Vec::new()),
        pinned_namespaces: Mutex::new(Vec::new()),
        peers: Mutex::new(VecDeque::from([readiness_peer_tx, session_peer_tx])),
        launches: AtomicUsize::new(0),
        claims: AtomicUsize::new(0),
        renewals: AtomicUsize::new(0),
        kills: AtomicUsize::new(0),
        cancelled_specs: Mutex::new(Vec::new()),
    });
    let bounds =
        ProductionQualificationBounds::new(Duration::from_secs(1), Duration::from_millis(80))
            .expect("qualification bounds should be valid");
    let config = ProductionSessionShardConfig::new(
        worker_id.clone(),
        worker_epoch,
        daemon_epoch,
        identity(),
        ChromiumConnectionConfig::default(),
        EgressPolicyBinding::new("strict", [23; 32]).expect("egress policy should be valid"),
        Duration::from_secs(30),
    )
    .expect("production shard configuration should be valid")
    .with_qualification_bounds(bounds);
    let factory = Arc::new(
        ProductionSessionShardFactory::new(config, Arc::clone(&sandbox), runtime.handle().clone())
            .expect("multi-thread runtime should be supported"),
    );
    let readiness_protocol = runtime.spawn(run_scripted_protocol(
        readiness_peer_rx,
        CleanupProbe::Clean,
    ));
    assert_eq!(factory.qualify_daemon(), Ok(()));
    wait_protocol(&runtime, readiness_protocol).expect("readiness peer should not panic");
    assert_eq!(sandbox.kills.load(Ordering::SeqCst), 1);
    *sandbox
        .cancel_delay
        .lock()
        .expect("cancel delay should remain available") = Duration::from_millis(250);

    let router = Arc::new(
        SessionShardRouter::new(
            worker_id.clone(),
            worker_epoch,
            factory,
            Arc::new(RejectArtifacts),
            1,
        )
        .expect("session shard router should be valid"),
    );
    let session_protocol = runtime.spawn(run_scripted_protocol(
        session_peer_rx,
        CleanupProbe::ForcedClose,
    ));
    let tenant_id = TenantId::new();
    let session_id = SessionId::new();
    let fence = OwnershipFence::new(worker_id, worker_epoch, 8, 9);
    assert!(
        router
            .create_context_owned(&tenant_id, &session_id, &fence)
            .is_ok()
    );

    assert_eq!(
        router.close_context_fenced(&session_id, &fence),
        Err(DependencyError::OutcomeUncertain),
    );
    assert_eq!(
        sandbox.kills.load(Ordering::SeqCst),
        1,
        "the close deadline must publish while exact cleanup remains owned in the background",
    );
    assert_eq!(
        router.close_context_fenced(&session_id, &fence),
        Err(DependencyError::OutcomeUncertain),
    );
    wait_protocol(&runtime, session_protocol).expect("session peer should not panic");
    assert_eq!(sandbox.kills.load(Ordering::SeqCst), 2);
}

#[test]
fn runtime_owned_concurrent_closes_do_not_starve_cleanup() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("test runtime should build");
    let worker_id =
        WorkerId::new("production-runtime-close").expect("worker identity should be valid");
    let worker_epoch = 83;
    let daemon_epoch = 67;
    let (readiness_peer_tx, readiness_peer_rx) = oneshot::channel();
    let (first_peer_tx, first_peer_rx) = oneshot::channel();
    let (second_peer_tx, second_peer_rx) = oneshot::channel();
    let sandbox = Arc::new(ScriptedSandbox {
        daemon_epoch,
        cancel_delay: Mutex::new(Duration::ZERO),
        peer_termination: None,
        panic_next_cancel: AtomicBool::new(false),
        missing_binding: false,
        created_specs: Mutex::new(Vec::new()),
        pinned_namespaces: Mutex::new(Vec::new()),
        peers: Mutex::new(VecDeque::from([
            readiness_peer_tx,
            first_peer_tx,
            second_peer_tx,
        ])),
        launches: AtomicUsize::new(0),
        claims: AtomicUsize::new(0),
        renewals: AtomicUsize::new(0),
        kills: AtomicUsize::new(0),
        cancelled_specs: Mutex::new(Vec::new()),
    });
    let bounds = ProductionQualificationBounds::new(Duration::from_secs(1), Duration::from_secs(1))
        .expect("qualification bounds should be valid");
    let config = ProductionSessionShardConfig::new(
        worker_id.clone(),
        worker_epoch,
        daemon_epoch,
        identity(),
        ChromiumConnectionConfig::default(),
        EgressPolicyBinding::new("strict", [29; 32]).expect("egress policy should be valid"),
        Duration::from_secs(30),
    )
    .expect("production shard configuration should be valid")
    .with_qualification_bounds(bounds);
    let factory = Arc::new(
        ProductionSessionShardFactory::new(config, Arc::clone(&sandbox), runtime.handle().clone())
            .expect("multi-thread runtime should be supported"),
    );
    let readiness_protocol = runtime.spawn(run_scripted_protocol(
        readiness_peer_rx,
        CleanupProbe::Clean,
    ));
    assert_eq!(factory.qualify_daemon(), Ok(()));
    wait_protocol(&runtime, readiness_protocol).expect("readiness peer should not panic");
    *sandbox
        .cancel_delay
        .lock()
        .expect("cancel delay should remain available") = Duration::from_millis(100);

    let router = Arc::new(
        SessionShardRouter::new(
            worker_id.clone(),
            worker_epoch,
            factory,
            Arc::new(RejectArtifacts),
            2,
        )
        .expect("session shard router should be valid"),
    );
    let first_protocol = runtime.spawn(run_scripted_protocol(
        first_peer_rx,
        CleanupProbe::ForcedClose,
    ));
    let second_protocol = runtime.spawn(run_scripted_protocol(
        second_peer_rx,
        CleanupProbe::ForcedClose,
    ));
    let tenant_id = TenantId::new();
    let first_session = SessionId::new();
    let second_session = SessionId::new();
    let first_fence = OwnershipFence::new(worker_id.clone(), worker_epoch, 10, 11);
    let second_fence = OwnershipFence::new(worker_id, worker_epoch, 12, 13);
    assert!(
        router
            .create_context_owned(&tenant_id, &first_session, &first_fence)
            .is_ok()
    );
    assert!(
        router
            .create_context_owned(&tenant_id, &second_session, &second_fence)
            .is_ok()
    );

    let (close_sender, close_receiver) = mpsc::sync_channel(2);
    let first_router = Arc::clone(&router);
    let first_sender = close_sender.clone();
    let first_close = runtime.spawn(async move {
        let result = first_router.close_context_fenced(&first_session, &first_fence);
        let _ = first_sender.send(result);
    });
    let second_router = Arc::clone(&router);
    let second_close = runtime.spawn(async move {
        let result = second_router.close_context_fenced(&second_session, &second_fence);
        let _ = close_sender.send(result);
    });
    let first_result = match close_receiver.recv_timeout(Duration::from_secs(1)) {
        Ok(result) => result,
        Err(error) => {
            drop(first_close);
            drop(second_close);
            runtime.shutdown_background();
            panic!("runtime-owned closes must not starve cleanup: {error}");
        }
    };
    let second_result = match close_receiver.recv_timeout(Duration::from_secs(1)) {
        Ok(result) => result,
        Err(error) => {
            drop(first_close);
            drop(second_close);
            runtime.shutdown_background();
            panic!("runtime-owned closes must all finish cleanup: {error}");
        }
    };
    assert_eq!(first_result, Ok(()));
    assert_eq!(second_result, Ok(()));
    runtime
        .block_on(first_close)
        .expect("first runtime-owned close caller should not panic");
    runtime
        .block_on(second_close)
        .expect("second runtime-owned close caller should not panic");
    wait_protocol(&runtime, first_protocol).expect("first session peer should not panic");
    wait_protocol(&runtime, second_protocol).expect("second session peer should not panic");
    assert_eq!(sandbox.kills.load(Ordering::SeqCst), 3);
}

#[test]
fn lease_renewal_is_renderer_independent_and_explicit_qualification_still_fences_drift() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("test runtime should build");
    let worker_id =
        WorkerId::new("production-shard-success").expect("worker identity should be valid");
    let worker_epoch = 23;
    let daemon_epoch = 11;
    let (readiness_peer_tx, readiness_peer_rx) = oneshot::channel();
    let (session_peer_tx, session_peer_rx) = oneshot::channel();
    let (renewal_entered, renewal_observed) = mpsc::sync_channel(1);
    let renewal_release = CancellationToken::new();
    let (health_entered, health_observed) = mpsc::sync_channel(1);
    let health_release = CancellationToken::new();
    let sandbox = Arc::new(GatedRenewSandbox {
        inner: ScriptedSandbox {
            daemon_epoch,
            cancel_delay: Mutex::new(Duration::ZERO),
            peer_termination: None,
            panic_next_cancel: AtomicBool::new(false),
            missing_binding: false,
            created_specs: Mutex::new(Vec::new()),
            pinned_namespaces: Mutex::new(Vec::new()),
            peers: Mutex::new(VecDeque::from([readiness_peer_tx, session_peer_tx])),
            launches: AtomicUsize::new(0),
            claims: AtomicUsize::new(0),
            renewals: AtomicUsize::new(0),
            kills: AtomicUsize::new(0),
            cancelled_specs: Mutex::new(Vec::new()),
        },
        renewal_entered: Mutex::new(Some(renewal_entered)),
        renewal_release: renewal_release.clone(),
    });
    let connection = ChromiumConnectionConfig {
        transport: CdpTransportConfig {
            max_frame_bytes: 64 * 1024,
            max_pending_commands: 16,
            command_queue_capacity: 16,
            event_queue_capacity: 16,
            write_timeout: Duration::from_millis(500),
            default_command_timeout: Duration::from_millis(500),
        },
        version_probe_timeout: Duration::from_millis(500),
        max_version_field_bytes: 1_024,
    };
    let config = ProductionSessionShardConfig::new(
        worker_id.clone(),
        worker_epoch,
        daemon_epoch,
        identity(),
        connection,
        EgressPolicyBinding::new("strict", [7; 32]).expect("egress policy should be valid"),
        Duration::from_secs(30),
    )
    .expect("production shard configuration should be valid");
    let factory = Arc::new(
        ProductionSessionShardFactory::new(config, Arc::clone(&sandbox), runtime.handle().clone())
            .expect("multi-thread runtime should be supported"),
    );
    let readiness_protocol = runtime.spawn(run_scripted_protocol(
        readiness_peer_rx,
        CleanupProbe::Clean,
    ));
    assert_eq!(factory.qualify_daemon(), Ok(()));
    assert_eq!(factory.qualify_daemon(), Ok(()));
    wait_protocol(&runtime, readiness_protocol).expect("readiness CDP peer should not panic");
    assert_eq!(sandbox.inner.launches.load(Ordering::SeqCst), 1);
    assert_eq!(sandbox.inner.claims.load(Ordering::SeqCst), 1);
    assert_eq!(
        sandbox.inner.kills.load(Ordering::SeqCst),
        1,
        "lifecycle and runtime cleanup owners must share the probe shard terminal proof"
    );
    let router = Arc::new(
        SessionShardRouter::new(
            worker_id.clone(),
            worker_epoch,
            factory,
            Arc::new(RejectArtifacts),
            1,
        )
        .expect("session shard router should be valid"),
    );
    let protocol = runtime.spawn({
        let health_release = health_release.clone();
        async move {
            let (reader, writer) = session_peer_rx.await.expect("session CDP peer");
            run_scripted_protocol_with_pipes(
                reader,
                writer,
                CleanupProbe::HealthyThenDriftedHealth,
                Some((health_entered, health_release)),
            )
            .await;
        }
    });

    let tenant_id = TenantId::new();
    let session_id = SessionId::new();
    let fence = OwnershipFence::new(worker_id.clone(), worker_epoch, 4, 6);
    let primary = router
        .create_context_owned(&tenant_id, &session_id, &fence)
        .expect("production factory should create a bootstrapped primary page");
    assert!(!primary.to_string().is_empty());
    let first_heartbeat = std::thread::spawn({
        let router = Arc::clone(&router);
        let worker_id = worker_id.clone();
        move || router.heartbeat(&worker_id, worker_epoch)
    });
    assert_eq!(
        renewal_observed.recv_timeout(Duration::from_millis(500)),
        Ok(()),
        "heartbeat reaches native renewal without a renderer probe",
    );
    let (second_result_sender, second_result) = mpsc::sync_channel(1);
    let second_heartbeat = std::thread::spawn({
        let router = Arc::clone(&router);
        let worker_id = worker_id.clone();
        move || {
            let _ = second_result_sender.send(router.heartbeat(&worker_id, worker_epoch));
        }
    });
    let second_before_release = second_result.recv_timeout(Duration::from_millis(200));
    let heartbeats_were_serialized = second_before_release.is_err();
    renewal_release.cancel();
    let first_result = first_heartbeat.join();
    let second_after_release = match second_before_release {
        Ok(result) => result,
        Err(_) => second_result
            .recv_timeout(Duration::from_millis(500))
            .expect("the second heartbeat finishes after renewal is released"),
    };
    let second_join = second_heartbeat.join();

    assert!(matches!(first_result, Ok(Ok(()))));
    assert!(second_join.is_ok());
    assert_eq!(second_after_release, Ok(()));
    assert_eq!(
        sandbox.inner.renewals.load(Ordering::SeqCst),
        2,
        "both exact native lease renewals complete without renderer round trips",
    );
    let qualification = std::thread::spawn({
        let router = router.clone();
        move || ChromiumDriver::qualify(router.as_ref())
    });
    let entered = health_observed.recv_timeout(Duration::from_millis(500));
    let (completed, observed) = mpsc::channel();
    let renewal = std::thread::spawn({
        let router = router.clone();
        let worker_id = worker_id.clone();
        move || {
            let result = router.heartbeat(&worker_id, worker_epoch);
            let _ = completed.send(result);
            result
        }
    });
    let while_renderer_waits = observed.recv_timeout(Duration::from_millis(100));
    health_release.cancel();
    let qualification_result = qualification.join();
    let renewal_result = renewal.join();
    assert!(entered.is_ok());
    assert_eq!(
        while_renderer_waits,
        Ok(Ok(())),
        "a pending explicit renderer probe cannot block native renewal"
    );
    assert!(matches!(renewal_result, Ok(Ok(()))));
    assert!(matches!(qualification_result, Ok(Ok(()))));
    assert_eq!(
        ChromiumDriver::qualify(router.as_ref()),
        Err(DependencyError::OutcomeUncertain)
    );
    assert_eq!(
        router.heartbeat(&worker_id, worker_epoch),
        Err(DependencyError::OutcomeUncertain)
    );
    assert_eq!(
        sandbox.inner.renewals.load(Ordering::SeqCst),
        3,
        "observed renderer/owner drain still prevents any subsequent native renewal"
    );
    assert_eq!(router.close_context_fenced(&session_id, &fence), Ok(()));
    assert_eq!(router.close_context_fenced(&session_id, &fence), Ok(()));
    wait_protocol(&runtime, protocol).expect("scripted CDP peer should not panic");
    assert!(
        heartbeats_were_serialized,
        "a second liveness result must not overtake an admitted lease renewal",
    );
    assert_eq!(sandbox.inner.launches.load(Ordering::SeqCst), 2);
    assert_eq!(sandbox.inner.claims.load(Ordering::SeqCst), 2);
    assert_eq!(
        sandbox.inner.kills.load(Ordering::SeqCst),
        2,
        "readiness and session shards must each use one exact cleanup flight"
    );
}

fn native_session_options() -> WorkerSessionOptionsV1 {
    WorkerSessionOptionsV1 {
        backend: None,
        workload_class_hint: "interactive".to_owned(),
        viewport: WorkerViewport {
            width: 1_280,
            height: 720,
            device_scale_factor: 1,
        },
        locale: "ko-KR".to_owned(),
        timezone: "Asia/Seoul".to_owned(),
        user_agent: None,
        network_policy_id: "strict".to_owned(),
        network_class: "public".to_owned(),
        checkpoint_ref: None,
        dialog_policy: "auto_dismiss".to_owned(),
        feature_profile: "standard".to_owned(),
        ttl_seconds: 1_800,
        idle_timeout_seconds: 600,
        metadata: Default::default(),
    }
}

struct NativeCatalogFixture {
    root: TempDir,
    artifact: CompatibilityArtifact,
}

impl NativeCatalogFixture {
    fn new() -> Self {
        let root = tempdir().expect("native catalog artifact directory");
        let digest = |bytes: &[u8]| {
            Sha256Digest::from_hex(&hex::encode(Sha256::digest(bytes)))
                .expect("native resource digest")
        };
        let catalog = serde_json::to_vec(&json!({
            "schema_version": 1,
            "icu_data": "icudtl.dat",
            "locales": [{"locale": "ko-KR", "pak": "ko.pak"}],
            "time_zones": ["Asia/Seoul"]
        }))
        .expect("encode native catalog");
        let mut files = Vec::new();
        for (relative, bytes) in [
            ("chrome", b"approved test Chromium".as_slice()),
            ("icudtl.dat", b"approved test ICU".as_slice()),
            ("ko.pak", b"approved Korean locale pack".as_slice()),
            ("native-process-profiles.json", catalog.as_slice()),
        ] {
            fs::write(root.path().join(relative), bytes).expect("write native artifact resource");
            files.push(ArtifactFile::new(relative, digest(bytes)));
        }
        let mut chromium_identity = identity();
        chromium_identity.binary_digest = digest(b"approved test Chromium");
        chromium_identity.launch_profile_digest = digest(&catalog);
        Self {
            root,
            artifact: CompatibilityArtifact {
                identity: chromium_identity,
                files,
            },
        }
    }

    fn catalog(&self) -> VerifiedNativeProfileCatalog {
        VerifiedNativeProfileCatalog::load(self.root.path(), &self.artifact)
            .expect("verify native profile catalog")
    }

    fn config(&self, identity: ChromiumArtifactIdentity) -> ProductionSessionShardConfig {
        ProductionSessionShardConfig::new(
            WorkerId::new("native-profile-factory").expect("native factory worker"),
            31,
            17,
            identity,
            ChromiumConnectionConfig::default(),
            EgressPolicyBinding::new("strict", [25; 32]).expect("native factory egress policy"),
            Duration::from_secs(30),
        )
        .expect("native factory config")
    }
}

#[test]
fn native_profile_config_requires_the_verified_binary_and_launch_catalog_identity() {
    let fixture = NativeCatalogFixture::new();
    for change_binary in [true, false] {
        let mut identity = fixture.artifact.identity.clone();
        let other_digest = Sha256Digest::from_hex(&"22".repeat(32)).expect("other digest");
        if change_binary {
            identity.binary_digest = other_digest;
        } else {
            identity.launch_profile_digest = other_digest;
        }
        assert!(
            matches!(
                fixture
                    .config(identity)
                    .with_native_profiles(fixture.catalog()),
                Err(DependencyError::Rejected)
            ),
            "catalog must match both artifact identity bindings"
        );
    }
    assert!(
        fixture
            .config(fixture.artifact.identity.clone())
            .with_native_profiles(fixture.catalog())
            .is_ok()
    );
}

#[test]
fn unqualified_native_profile_factory_rejects_options_without_sandbox_effects() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("native factory test runtime");
    let fixture = NativeCatalogFixture::new();
    let config = fixture
        .config(fixture.artifact.identity.clone())
        .with_native_profiles(fixture.catalog())
        .expect("bound native catalog");
    let sandbox = Arc::new(FailingSandbox {
        daemon_epoch: 17,
        launches: Mutex::new(Vec::new()),
        cancelled_specs: Mutex::new(Vec::new()),
        claims: AtomicUsize::new(0),
        kills: AtomicUsize::new(0),
    });
    let factory =
        ProductionSessionShardFactory::new(config, Arc::clone(&sandbox), runtime.handle().clone())
            .expect("native factory");
    let fence = OwnershipFence::new(
        WorkerId::new("native-profile-factory").expect("worker"),
        31,
        3,
        1,
    );
    let options = native_session_options();
    let mut unsupported_locale = options.clone();
    unsupported_locale.locale = "ko".to_owned();
    let mut unsupported_timezone = options.clone();
    unsupported_timezone.timezone = "Asia/Tokyo".to_owned();
    for options in [options, unsupported_locale, unsupported_timezone] {
        assert!(matches!(
            factory.create_with_options(&TenantId::new(), &SessionId::new(), &fence, &options),
            Err(DependencyError::Rejected)
        ));
    }
    assert!(sandbox.launches.lock().expect("launch log").is_empty());
    assert!(
        sandbox
            .cancelled_specs
            .lock()
            .expect("cancel log")
            .is_empty()
    );
    assert_eq!(sandbox.claims.load(Ordering::SeqCst), 0);
    assert_eq!(sandbox.kills.load(Ordering::SeqCst), 0);
}

#[test]
fn qualified_native_profile_factory_rejects_unlisted_exact_profiles_before_launch() {
    native_profile_admission_case(false);
}

#[test]
fn operator_enabled_privileged_profile_preserves_native_launch_identity() {
    native_profile_admission_case(true);
}

fn native_profile_admission_case(privileged_enabled: bool) {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("native factory test runtime");
    let fixture = NativeCatalogFixture::new();
    let expected_profile = fixture
        .catalog()
        .process_profile("ko-KR", "Asia/Seoul")
        .expect("listed native profile");
    let config = fixture
        .config(fixture.artifact.identity.clone())
        .with_native_profiles(fixture.catalog())
        .expect("bound native catalog")
        .with_privileged_evaluate(privileged_enabled);
    let (peer_tx, peer_rx) = oneshot::channel();
    let sandbox = Arc::new(ScriptedSandbox {
        daemon_epoch: 17,
        cancel_delay: Mutex::new(Duration::ZERO),
        peer_termination: None,
        panic_next_cancel: AtomicBool::new(false),
        missing_binding: false,
        created_specs: Mutex::new(Vec::new()),
        pinned_namespaces: Mutex::new(Vec::new()),
        peers: Mutex::new(VecDeque::from([peer_tx])),
        launches: AtomicUsize::new(0),
        claims: AtomicUsize::new(0),
        renewals: AtomicUsize::new(0),
        kills: AtomicUsize::new(0),
        cancelled_specs: Mutex::new(Vec::new()),
    });
    let factory =
        ProductionSessionShardFactory::new(config, Arc::clone(&sandbox), runtime.handle().clone())
            .expect("native factory");
    let readiness = runtime.spawn(run_scripted_protocol(peer_rx, CleanupProbe::Clean));
    assert_eq!(factory.qualify_daemon(), Ok(()));
    wait_protocol(&runtime, readiness).expect("native catalog baseline qualification");
    let effects_before = (
        sandbox.launches.load(Ordering::SeqCst),
        sandbox.claims.load(Ordering::SeqCst),
        sandbox.kills.load(Ordering::SeqCst),
    );
    assert_eq!(effects_before, (1, 1, 1));
    assert_eq!(
        sandbox
            .cancelled_specs
            .lock()
            .expect("qualification launch cleanup")[0]
            .process_profile(),
        &ChromiumProcessProfile::BaselineV1
    );
    let fence = OwnershipFence::new(
        WorkerId::new("native-profile-factory").expect("worker"),
        31,
        3,
        1,
    );
    let mut privileged_options = native_session_options();
    privileged_options.feature_profile = "privileged".to_owned();
    if !privileged_enabled {
        assert!(matches!(
            factory.create_with_options(
                &TenantId::new(),
                &SessionId::new(),
                &fence,
                &privileged_options
            ),
            Err(DependencyError::Rejected)
        ));
        assert_eq!(sandbox.launches.load(Ordering::SeqCst), effects_before.0);
        assert_eq!(sandbox.claims.load(Ordering::SeqCst), effects_before.1);
        assert_eq!(sandbox.kills.load(Ordering::SeqCst), effects_before.2);
    }
    for (locale, timezone) in [
        ("ko", "Asia/Seoul"),
        ("ko-kr", "Asia/Seoul"),
        ("ko-KR", "Asia/Tokyo"),
    ] {
        let mut options = native_session_options();
        options.locale = locale.to_owned();
        options.timezone = timezone.to_owned();
        assert!(matches!(
            factory.create_with_options(&TenantId::new(), &SessionId::new(), &fence, &options),
            Err(DependencyError::Rejected)
        ));
        assert_eq!(
            (
                sandbox.launches.load(Ordering::SeqCst),
                sandbox.claims.load(Ordering::SeqCst),
                sandbox.kills.load(Ordering::SeqCst)
            ),
            effects_before
        );
    }
    // The listed profile reaches shard admission. The empty peer queue makes
    // CDP handoff fail, so its exact cleanup spec reveals the bound launch profile.
    assert!(matches!(
        factory.create_with_options(
            &TenantId::new(),
            &SessionId::new(),
            &fence,
            &native_session_options()
        ),
        Err(DependencyError::Rejected)
    ));
    assert_eq!(
        sandbox.launches.load(Ordering::SeqCst),
        effects_before.0 + 1
    );
    assert_eq!(sandbox.claims.load(Ordering::SeqCst), effects_before.1 + 1);
    let cancelled = sandbox
        .cancelled_specs
        .lock()
        .expect("native launch cleanup");
    let launch = cancelled.last().expect("native launch must be cleaned");
    assert_eq!(launch.process_profile(), &expected_profile);
    assert_eq!(
        launch.chromium_binary_digest(),
        fixture.artifact.identity.binary_digest.into()
    );
    drop(cancelled);
    let mut custom_options = native_session_options();
    custom_options.user_agent = Some("browserd-native-factory/1.0".to_owned());
    assert!(matches!(
        factory.create_with_options(&TenantId::new(), &SessionId::new(), &fence, &custom_options),
        Err(DependencyError::Rejected)
    ));
    let cancelled = sandbox.cancelled_specs.lock().expect("custom UA cleanup");
    assert_eq!(
        cancelled
            .last()
            .expect("custom launch cleanup")
            .process_profile(),
        &expected_profile
            .with_user_agent(custom_options.user_agent)
            .expect("custom immutable UA")
    );
    drop(cancelled);
    if privileged_enabled {
        let before = sandbox.launches.load(Ordering::SeqCst);
        assert!(matches!(
            factory.create_with_options(
                &TenantId::new(),
                &SessionId::new(),
                &fence,
                &privileged_options
            ),
            Err(DependencyError::Rejected)
        ));
        assert_eq!(
            sandbox.launches.load(Ordering::SeqCst),
            before + 1,
            "operator-enabled privileged profile must reach native launch admission"
        );
        let cancelled = sandbox.cancelled_specs.lock().expect("privileged cleanup");
        let launch = cancelled.last().expect("privileged launch proof");
        assert_eq!(
            launch.dedicated_egress().policy_binding(),
            &EgressPolicyBinding::new("strict", [25; 32]).expect("fixture egress policy"),
            "JavaScript privilege preserves the exact configured egress policy"
        );
        assert_eq!(
            launch.process_profile(),
            &fixture
                .catalog()
                .process_profile("ko-KR", "Asia/Seoul")
                .expect("native process profile")
        );
        assert_eq!(
            launch.chromium_binary_digest(),
            fixture.artifact.identity.binary_digest.into()
        );
    }
}

#[path = "support/shared_context_pool.rs"]
mod shared_context_pool;

// This smoke fixture only accepts inline screenshots. A fallback to a persistent
// object is a failed check, never a write into an operator's artifact store.
struct InlineOnly;

impl RoutedArtifactStore for InlineOnly {
    fn store(&self, _: &ArtifactStoreRequest) -> Result<ArtifactStoreReceipt, DependencyError> {
        Err(DependencyError::Rejected)
    }
    fn begin_generated(
        &self,
        _: &browserd_worker::GeneratedArtifactRequest,
    ) -> Result<Box<dyn browserd_worker::GeneratedArtifactSink>, DependencyError> {
        Ok(Box::new(Self))
    }
}

#[async_trait]
impl browserd_worker::GeneratedArtifactSink for InlineOnly {
    async fn write_chunk(&mut self, _: &[u8]) -> Result<(), DependencyError> {
        Err(DependencyError::Rejected)
    }
    async fn finish(&mut self) -> Result<ArtifactStoreReceipt, DependencyError> {
        Err(DependencyError::Rejected)
    }
    async fn abort(&mut self) -> Result<(), DependencyError> {
        Ok(())
    }
}

#[test]
#[ignore = "requires a packaged Kitesurf runtime, native broker and controlled HTTP origin"]
fn dedicated_kitesurf_session_navigates_reads_and_reaps() {
    run_dedicated_kitesurf_session("en-US", "UTC");
}

#[test]
#[ignore = "requires a packaged Kitesurf runtime, native broker and controlled HTTP origin"]
fn korean_kitesurf_session_navigates_reads_and_reaps() {
    run_dedicated_kitesurf_session("ko-KR", "Asia/Seoul");
}

fn run_dedicated_kitesurf_session(locale: &str, timezone: &str) {
    use browserd_core::SessionBackend;
    use browserd_worker::{
        ActionExecutionResult, WorkerActionCommand, WorkerIsolationProfile, WorkerNavigateWaitUntil,
    };
    use std::{env, path::Path};

    let setting =
        |name: &str| env::var(name).unwrap_or_else(|_| panic!("missing test setting {name}"));
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    let worker = WorkerId::new(setting("BROWSERD_WORKER_ID")).expect("worker");
    let epoch = setting("BROWSERD_KITESURF_TEST_WORKER_EPOCH")
        .parse()
        .expect("epoch");
    let digest: [u8; 32] = hex::decode(setting("BROWSERD_EGRESS_POLICY_DIGEST"))
        .expect("hex")
        .try_into()
        .expect("digest");
    let config = ProductionSessionShardConfig::new(
        worker.clone(),
        epoch,
        17,
        identity(),
        ChromiumConnectionConfig::default(),
        EgressPolicyBinding::new("public-web-default", digest).expect("policy"),
        Duration::from_secs(30),
    )
    .expect("shard config");
    let chromium = Arc::new(FailingSandbox {
        daemon_epoch: 17,
        launches: Mutex::new(Vec::new()),
        cancelled_specs: Mutex::new(Vec::new()),
        claims: AtomicUsize::new(0),
        kills: AtomicUsize::new(0),
    });
    let engine = browser_worker::KitesurfRuntime::new(
        Path::new(&setting("BROWSERD_KITESURF_WORKERD")),
        Path::new(&setting("BROWSERD_KITESURF_CONFIG")),
        setting("BROWSERD_KITESURF_BROKER").parse().expect("broker"),
        browser_worker::KitesurfCredential::File(Path::new(&setting(
            "BROWSERD_KITESURF_TOKEN_FILE",
        ))),
    )
    .expect("runtime config");
    let factory: Arc<dyn SessionShardFactory> = if env::var("BROWSERD_WORKER_BACKENDS").as_deref()
        == Ok("kitesurf")
    {
        Arc::new(browser_worker::KitesurfSessionShardFactory::new(
            worker.clone(),
            epoch,
            EgressPolicyBinding::new("public-web-default", digest).expect("policy"),
            Duration::from_secs(30),
            runtime.handle().clone(),
            engine,
        ))
    } else {
        Arc::new(
            ProductionSessionShardFactory::new(config, chromium.clone(), runtime.handle().clone())
                .expect("factory")
                .with_kitesurf(engine),
        )
    };
    let tenant = TenantId::new();
    let session = SessionId::new();
    let fence = OwnershipFence::new(worker.clone(), epoch, 1, 1);
    let router = Arc::new(
        SessionShardRouter::new(worker, epoch, factory, Arc::new(InlineOnly), 1).expect("router"),
    );
    let mut options = native_session_options();
    options.backend = Some(SessionBackend::Kitesurf);
    options.locale = locale.into();
    options.timezone = timezone.into();
    options.network_policy_id = "public-web-default".into();
    let context = router
        .create_context_owned_with_placement(
            &tenant,
            &session,
            &fence,
            Some(&options),
            WorkerIsolationProfile::SharedContext,
        )
        .expect("create Kitesurf session");
    assert_eq!(context.backend, SessionBackend::Kitesurf);
    assert_eq!(
        context.effective_isolation,
        WorkerIsolationProfile::DedicatedProcess
    );
    let url = setting("BROWSERD_KITESURF_TEST_URL");
    let title = setting("BROWSERD_KITESURF_TEST_EXPECTED_TITLE");
    let run = |command: WorkerActionCommand| -> Value {
        let deadline = Instant::now() + Duration::from_secs(15);
        let binding = router
            .inspect_typed_approval_until(
                &tenant,
                &session,
                Some(&context.primary_page_id),
                &fence,
                &command,
                deadline,
            )
            .expect("inspect");
        let payload = serde_json::to_vec(&command).expect("action");
        let mut approved = false;
        let result = router
            .execute_typed_browser_until(&binding, &payload, deadline, &mut |current| {
                assert_eq!(&binding, current);
                approved = true;
                Ok(())
            })
            .expect("dispatch");
        assert!(approved);
        let ActionExecutionResult::Succeeded(bytes) = result else {
            panic!("Kitesurf did not confirm {command:?}")
        };
        serde_json::from_slice(&bytes).expect("result")
    };
    for (command, expected) in [
        (WorkerActionCommand::GetUrl, json!({"url":"about:blank"})),
        (
            WorkerActionCommand::Navigate {
                url: url.clone(),
                wait_until: WorkerNavigateWaitUntil::Load,
            },
            json!({"ok":true}),
        ),
        (WorkerActionCommand::Reload, json!({"ok":true})),
        (WorkerActionCommand::GetUrl, json!({"url":url})),
        (WorkerActionCommand::GetTitle, json!({"title":title})),
    ] {
        assert_eq!(run(command), expected);
    }

    let options = browserd_features::ScreenshotOptions {
        clip: Some(browserd_features::ScreenshotClip {
            x: 0,
            y: 0,
            width: 32,
            height: 32,
        }),
        delivery: browserd_features::CaptureDelivery::Inline,
        ..Default::default()
    };
    let deadline = Instant::now() + Duration::from_secs(15);
    let observation = router
        .inspect_typed_approval_until(
            &tenant,
            &session,
            Some(&context.primary_page_id),
            &fence,
            &WorkerActionCommand::Screenshot {
                options: options.clone(),
            },
            deadline,
        )
        .expect("inspect screenshot");
    let request = browserd_worker::GeneratedArtifactRequest::new(
        browserd_artifacts::ArtifactKey::new(
            tenant.clone(),
            session.clone(),
            browserd_core::ArtifactId::new(),
        ),
        fence.clone(),
        "image/png",
        "browserd-screenshot",
        65536,
    )
    .expect("inline capture request");
    let screenshot = router
        .execute_typed_capture_until(
            &observation,
            browserd_features::CaptureCommand::Screenshot { options },
            request,
            router.clone(),
            deadline,
            &mut |current| {
                assert_eq!(&observation, current);
                Ok(())
            },
        )
        .expect("capture screenshot");
    let image: Value = serde_json::from_slice(&screenshot.result).expect("screenshot reply");
    assert!(
        image["screenshot_inline"]
            .as_str()
            .is_some_and(|png| png.starts_with("iVBORw0KGgo"))
    );
    assert_eq!(image["capture"]["width"], 32);
    assert_eq!(image["capture"]["height"], 32);
    let snapshot = run(WorkerActionCommand::Snapshot);
    let handle = |role: &str, name: &str| {
        snapshot["nodes"]
            .as_array()
            .expect("snapshot nodes")
            .iter()
            .find(|n| n["role"] == role && n["name"] == name)
            .and_then(|n| n["node_ref"].as_str())
            .expect("named snapshot node")
            .to_owned()
    };
    let input = handle("textbox", "Query");
    let button = handle("button", "Submit fixture");
    assert_eq!(
        run(WorkerActionCommand::GetAttribute {
            node_ref: input.clone(),
            name: "id".into()
        }),
        json!({"value":"query"})
    );
    assert_eq!(
        run(WorkerActionCommand::GetText {
            node_ref: button.clone()
        }),
        json!({"text":"Submit fixture"})
    );
    assert_eq!(
        run(WorkerActionCommand::Fill {
            node_ref: input.clone(),
            value: "browserd".into()
        }),
        json!({"ok":true})
    );
    assert_eq!(
        run(WorkerActionCommand::Click { node_ref: button }),
        json!({"ok":true})
    );
    assert_eq!(
        run(WorkerActionCommand::GetTitle),
        json!({"title":"Submitted browserd"})
    );
    assert_eq!(run(WorkerActionCommand::Reload), json!({"ok":true}));
    assert!(
        router
            .inspect_typed_approval_until(
                &tenant,
                &session,
                Some(&context.primary_page_id),
                &fence,
                &WorkerActionCommand::GetText { node_ref: input },
                Instant::now() + Duration::from_secs(5)
            )
            .is_err()
    );
    router
        .close_context_fenced(&session, &fence)
        .expect("dedicated process reaped and native route revoked");
    assert!(chromium.launches.lock().expect("launches").is_empty());
}
