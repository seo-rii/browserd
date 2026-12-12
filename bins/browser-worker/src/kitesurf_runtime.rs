//! One workerd process, one private CDP socket and one native egress route per session.

use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Read};
use std::net::SocketAddr;
use std::num::NonZeroU64;
use std::os::fd::OwnedFd;
use std::os::unix::{
    fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    net::UnixStream as StdUnixStream,
};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

mod cgroup;
use cgroup::{Cgroups, Group};

use browserd_backend_kitesurf::KitesurfPage;
use browserd_core::{
    EgressFence, EngineInstance, LaunchGeneration, OwnerFence, RouteGeneration, SessionId,
    SessionIncarnation, ShardFence, ShardId, TenantId, WorkerEpoch,
};
use browserd_sandbox::EgressPolicyBinding;
use browserd_session::OwnershipFence;
use browserd_worker::{DependencyError, WorkerIsolationProfile, WorkerSessionOptionsV1};
use reqwest::StatusCode;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::net::{TcpStream, UnixListener};
use tokio::runtime::Handle;
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::task::TaskTracker;
use uuid::Uuid;

use crate::{KitesurfReclamationReceipt, ProvisionedSessionShard, SessionShardLifecycle};

/// The worker credential stays outside the isolated engine process.
pub enum KitesurfCredential<'a> {
    File(&'a Path),
    Bearer(&'a str),
}

#[derive(Clone)]
pub struct KitesurfRuntime {
    launcher: mpsc::SyncSender<Launch>,
    cgroups: Option<Arc<Cgroups>>,
    broker: SocketAddr,
    client: reqwest::Client,
    bearer: String,
}

impl KitesurfRuntime {
    pub fn new(
        executable: &Path,
        config: &Path,
        broker: SocketAddr,
        credential: KitesurfCredential,
    ) -> io::Result<Self> {
        if !broker.ip().is_loopback()
            || broker.port() == 0
            || !executable.is_absolute()
            || !config.is_absolute()
        {
            return Err(io::Error::other("invalid Kitesurf runtime address or path"));
        }
        let config = config.canonicalize()?;
        let bundle = config
            .parent()
            .ok_or_else(|| io::Error::other("missing Kitesurf bundle"))?;
        let bearer = match credential {
            KitesurfCredential::File(token) => {
                if !token.is_absolute() || token.canonicalize()?.starts_with(bundle) {
                    return Err(io::Error::other(
                        "keep the worker credential outside the engine bundle",
                    ));
                }
                let token = OpenOptions::new()
                    .read(true)
                    .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
                    .open(token)?;
                let meta = token.metadata()?;
                if !meta.is_file()
                    || meta.mode() & 0o077 != 0
                    || (meta.uid() != 0 && meta.uid() != nix::unistd::Uid::effective().as_raw())
                    || meta.len() > 1024
                {
                    return Err(io::Error::other(
                        "Kitesurf broker credential must be a private regular file",
                    ));
                }
                let mut value = String::new();
                token.take(1025).read_to_string(&mut value)?;
                value.trim_end_matches(['\r', '\n']).to_owned()
            }
            KitesurfCredential::Bearer(value) => value.to_owned(),
        };
        if !(32..=512).contains(&bearer.len()) || !bearer.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(io::Error::other("invalid Kitesurf broker credential"));
        }
        let executable = executable.canonicalize()?;
        if !executable.is_file()
            || !config.is_file()
            || !Path::new("/usr/bin/bwrap").is_file()
            || config.parent() == Some(Path::new("/"))
        {
            return Err(io::Error::other("Kitesurf runtime files are unavailable"));
        }
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(3))
            .build()
            .map_err(io::Error::other)?;
        // Linux ties parent-death signals to the spawning thread. RPC pool threads
        // may retire while their sessions are still open, so launch on a permanent owner.
        let (launcher, requests) = mpsc::sync_channel::<Launch>(256);
        std::thread::Builder::new()
            .name("kitesurf-launch".into())
            .spawn(move || {
                for request in requests {
                    if !request.can_start(Instant::now()) {
                        continue;
                    }
                    let result = EngineProcess::spawn(
                        &executable,
                        &config,
                        request.directory,
                        request.relay,
                        request.group,
                        request.korean,
                    );
                    // A timed-out receiver has dropped its half. In that case
                    // the returned EngineProcess drops here and stops the child.
                    let _ = request.reply.send(result);
                }
            })?;
        Ok(Self {
            launcher,
            cgroups: None,
            broker,
            client,
            bearer,
        })
    }

    pub fn with_resource_limits(
        mut self,
        root: &Path,
        limits: browserd_sandbox::CgroupLimits,
    ) -> io::Result<Self> {
        self.cgroups = Some(Cgroups::open(root, limits)?);
        Ok(self)
    }

    pub(crate) fn probe_broker(&self, runtime: &Handle) -> Result<(), DependencyError> {
        // Metadata RPC must also be available to initialize the safety authority.
        let response = runtime
            .block_on(
                self.client
                    .get(format!("http://{}/healthz", self.broker))
                    .timeout(Duration::from_secs(1))
                    .send(),
            )
            .map_err(|_| DependencyError::Unavailable)?;
        if response.status() == StatusCode::NO_CONTENT {
            Ok(())
        } else {
            Err(DependencyError::Unavailable)
        }
    }

    async fn post(
        &self,
        suffix: &str,
        body: &Value,
        expected: StatusCode,
    ) -> Result<reqwest::Response, DependencyError> {
        let response = self
            .client
            .post(format!(
                "http://{}/v1/kitesurf/sessions{suffix}",
                self.broker
            ))
            .bearer_auth(&self.bearer)
            .json(body)
            .send()
            .await
            .map_err(|_| DependencyError::Unavailable)?;
        if response.status() == expected {
            Ok(response)
        } else {
            Err(DependencyError::Unavailable)
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn create(
        &self,
        tenant: &TenantId,
        session: &SessionId,
        fence: &OwnershipFence,
        policy: &EgressPolicyBinding,
        ttl: Duration,
        options: &WorkerSessionOptionsV1,
        runtime: &Handle,
    ) -> Result<ProvisionedSessionShard, DependencyError> {
        if !options.supports_kitesurf() || options.network_policy_id != policy.profile() {
            return Err(DependencyError::Rejected);
        }
        let egress = EgressFence::new(
            ShardFence::new(
                OwnerFence::new(
                    fence.worker_id().clone(),
                    WorkerEpoch::new(fence.worker_epoch()).ok_or(DependencyError::Rejected)?,
                ),
                ShardId::new(),
                LaunchGeneration::new(1).ok_or(DependencyError::Rejected)?,
            ),
            RouteGeneration::new(1).ok_or(DependencyError::Rejected)?,
            session.clone(),
            SessionIncarnation::new(fence.session_incarnation())
                .ok_or(DependencyError::Rejected)?,
        );
        let scope = KitesurfReclamationReceipt {
            tenant_id: tenant.clone(),
            session_id: session.clone(),
            fence: fence.clone(),
            instance_id: Uuid::new_v4(),
            connection_generation: NonZeroU64::MIN,
            lease_id: Uuid::new_v4().to_string(),
        };
        let mut lease = SessionLease {
            runtime: runtime.clone(),
            broker: self.clone(),
            route: json!({"egress_fence":egress,"instance_id":scope.instance_id,"connection_generation":scope.connection_generation.get()}),
            ttl_millis: u64::try_from(ttl.as_millis()).map_err(|_| DependencyError::Rejected)?,
            scope,
            process: Mutex::new(None),
            revoked: Mutex::new(false),
        };
        let mut admission = lease.route.clone();
        admission["tenant_id"] = json!(tenant);
        admission["lease_id"] = json!(lease.scope.lease_id);
        admission["profile"] = json!(policy.profile());
        admission["binding_digest_hex"] = json!(hex::encode(policy.snapshot_digest()));
        admission["ttl_millis"] = json!(lease.ttl_millis);
        // The lease owns the fresh route identity before the first network operation. On any
        // later preparation failure, revoke the route and reap this exact process.
        let issued: Ticket = runtime.block_on(async {
            let response = self.post("", &admission, StatusCode::OK).await?;
            bounded_ticket(response).await
        })?;
        if issued.generation != "1" {
            return Err(DependencyError::Rejected);
        }
        let directory = tempfile::Builder::new()
            .prefix("browserd-ks-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .map_err(|_| DependencyError::Unavailable)?;
        let socket = directory.path().join("engine.sock");
        let group = self
            .cgroups
            .as_ref()
            .map(|root| root.create(lease.scope.instance_id))
            .transpose()
            .map_err(|_| DependencyError::Unavailable)?;
        let relay = runtime
            .block_on(start_relay(&directory, self.broker))
            .map_err(|_| DependencyError::Unavailable)?;
        let deadline = Instant::now() + Duration::from_secs(10);
        let (reply, result) = tokio::sync::oneshot::channel();
        self.launcher
            .try_send(Launch {
                deadline,
                korean: options.locale == "ko-KR",
                directory,
                relay,
                reply,
                group,
            })
            .map_err(|_| DependencyError::Unavailable)?;
        *lease
            .process
            .get_mut()
            .map_err(|_| DependencyError::Unavailable)? = Some(
            runtime
                .block_on(async { tokio::time::timeout_at(deadline.into(), result).await })
                .map_err(|_| DependencyError::Unavailable)?
                .map_err(|_| DependencyError::Unavailable)?
                .map_err(|_| DependencyError::Unavailable)?,
        );
        let lease = Arc::new(lease);
        runtime.block_on(async {
            while !socket.exists() {
                if !lease.running()? || Instant::now() >= deadline {
                    return Err(DependencyError::Unavailable);
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            // Opening the connection can consume the single-use ticket; never replay it.
            let mut page = tokio::time::timeout(
                Duration::from_secs(15),
                KitesurfPage::open_session(&socket, &issued.ticket),
            )
            .await
            .map_err(|_| DependencyError::Unavailable)?
            .map_err(|_| DependencyError::Unavailable)?;
            page.set_viewport(options.viewport.width, options.viewport.height)
                .await
                .map_err(|_| DependencyError::Unavailable)?;
            let guard = page
                .inspect_session()
                .await
                .map_err(|_| DependencyError::Unavailable)?;
            if guard.instance != lease.scope.instance_id.to_string()
                || guard.generation != "1"
                || guard.lease_id != lease.scope.lease_id
                || guard.url.as_deref() != Some("about:blank")
                || guard.locale.as_deref().unwrap_or("en-US") != options.locale
                || guard.timezone.as_deref().unwrap_or("UTC") != options.timezone
                || guard.viewport_width != Some(options.viewport.width)
                || guard.viewport_height != Some(options.viewport.height)
            {
                return Err(DependencyError::Rejected);
            }
            crate::kitesurf_read_fixture::page_driver(
                tenant.clone(),
                session.clone(),
                fence.clone(),
                lease.clone(),
                page,
                WorkerIsolationProfile::DedicatedProcess,
            )
        })
    }
}

#[derive(Deserialize)]
struct Ticket {
    ticket: String,
    generation: String,
}

async fn bounded_ticket(mut response: reqwest::Response) -> Result<Ticket, DependencyError> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| DependencyError::Unavailable)?
    {
        if bytes.len() + chunk.len() > 2048 {
            return Err(DependencyError::Rejected);
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| DependencyError::Rejected)
}

struct BrokerRelay {
    listener: JoinHandle<()>,
    tasks: TaskTracker,
}

impl Drop for BrokerRelay {
    fn drop(&mut self) {
        self.listener.abort();
    }
}

// The listener's JoinSet bounds concurrent connections. Track both the listener and each
// copy until their futures have been dropped, including the sockets that they own.
async fn start_relay(directory: &tempfile::TempDir, broker: SocketAddr) -> io::Result<BrokerRelay> {
    let listener = UnixListener::bind(directory.path().join("broker.sock"))?;
    let tasks = TaskTracker::new();
    let connections = tasks.clone();
    let listener = tasks.spawn(async move {
        let mut copies = JoinSet::new();
        loop {
            tokio::select! {
                _ = copies.join_next(), if !copies.is_empty() => {}
                connection = listener.accept(), if copies.len() < 32 => {
                    let Ok((mut local, _)) = connection else { break };
                    copies.spawn(connections.track_future(async move {
                        if let Ok(mut remote) = TcpStream::connect(broker).await {
                            let _ = tokio::io::copy_bidirectional(&mut local, &mut remote).await;
                        }
                    }));
                }
            }
        }
    });
    Ok(BrokerRelay { listener, tasks })
}

struct Launch {
    deadline: Instant,
    korean: bool,
    group: Option<Group>,
    directory: tempfile::TempDir,
    relay: BrokerRelay,
    reply: tokio::sync::oneshot::Sender<io::Result<EngineProcess>>,
}

impl Launch {
    fn can_start(&self, now: Instant) -> bool {
        now < self.deadline && !self.reply.is_closed()
    }
}

struct EngineProcess {
    group: Option<Group>,
    launcher: Child,
    engine: OwnedFd,
    relay: BrokerRelay,
    _directory: tempfile::TempDir,
}

impl EngineProcess {
    fn spawn(
        executable: &Path,
        config: &Path,
        directory: tempfile::TempDir,
        relay: BrokerRelay,
        group: Option<Group>,
        korean: bool,
    ) -> io::Result<Self> {
        let (launcher, engine) =
            Self::launch(executable, config, &directory, group.as_ref(), korean)?;
        Ok(Self {
            group,
            launcher,
            engine,
            relay,
            _directory: directory,
        })
    }

    fn launch(
        executable: &Path,
        config: &Path,
        directory: &tempfile::TempDir,
        group: Option<&Group>,
        korean: bool,
    ) -> io::Result<(Child, OwnedFd)> {
        let (info, writer) = StdUnixStream::pair()?;
        info.set_read_timeout(Some(Duration::from_secs(5)))?;
        let bundle = config
            .parent()
            .ok_or_else(|| io::Error::other("missing bundle directory"))?;
        let file = config
            .file_name()
            .ok_or_else(|| io::Error::other("missing bundle config"))?;
        // The trusted child moves *itself* while alive, before it forks or runs workerd.
        // This avoids assigning a recycled numeric PID or charging the worker's cgroup.
        let mut command = if let Some(group) = group {
            let mut cmd = Command::new("/bin/sh");
            cmd.args([
                "-ec",
                r#"printf '%s\n' "$$" > "$1/cgroup.procs"; shift; exec /usr/bin/bwrap "$@""#,
                "browserd-kitesurf",
            ])
            .arg(group.path());
            cmd
        } else {
            Command::new("/usr/bin/bwrap")
        };
        command.env_clear().args([
            "--unshare-all",
            "--unshare-user",
            "--die-with-parent",
            "--new-session",
            "--as-pid-1",
            "--disable-userns",
            "--cap-drop",
            "ALL",
            "--info-fd",
            "1",
        ]);
        for libs in ["/lib", "/lib64"] {
            if Path::new(libs).is_dir() {
                command.args(["--ro-bind", libs, libs]);
            }
        }
        if korean {
            // libc uses the IANA zone file for local time; workerd uses ICU for Intl.
            let zone = "/usr/share/zoneinfo/Asia/Seoul";
            command.args(["--ro-bind", zone, zone]);
        }
        command
            .args([
                "--proc",
                "/proc",
                "--dev",
                "/dev",
                "--tmpfs",
                "/tmp",
                "--ro-bind",
            ])
            .arg(executable)
            .arg("/workerd")
            .arg("--ro-bind")
            .arg(bundle)
            .arg("/bundle")
            .arg("--bind")
            .arg(directory.path())
            .arg("/session")
            .args([
                "--chdir",
                "/bundle",
                "--setenv",
                "TZ",
                if korean { "Asia/Seoul" } else { "UTC" },
                "--setenv",
                "LC_ALL",
                if korean { "ko_KR.UTF-8" } else { "en_US.UTF-8" },
                "/workerd",
                "serve",
                "--experimental",
                "--socket-addr",
                "engine=unix:/session/engine.sock",
                "--external-addr",
                "broker=unix:/session/broker.sock",
            ])
            .arg(Path::new("/bundle").join(file))
            .stdin(Stdio::null())
            .stdout(Stdio::from(OwnedFd::from(writer)))
            .stderr(Stdio::null());
        let mut launcher = command.spawn()?;
        let result = (|| {
            let mut input = BufReader::new(info.take(4096));
            let mut json = String::new();
            while !json.ends_with("}\n") {
                if input.read_line(&mut json)? == 0 {
                    return Err(io::Error::other("Kitesurf sandbox did not start"));
                }
            }
            let status: Value = serde_json::from_str(&json)?;
            let pid = status["child-pid"]
                .as_i64()
                .and_then(|p| i32::try_from(p).ok())
                .and_then(Pid::from_raw)
                .ok_or_else(|| io::Error::other("invalid sandbox owner"))?;
            let fd = pidfd_open(pid, PidfdFlags::empty())?;
            let stat = fs::read_to_string(format!("/proc/{}/status", pid.as_raw_nonzero()))?;
            let parent = stat
                .lines()
                .find_map(|l| l.strip_prefix("PPid:"))
                .and_then(|v| v.trim().parse::<u32>().ok());
            if parent != Some(launcher.id()) || launcher.try_wait()?.is_some() {
                return Err(io::Error::other("Kitesurf sandbox owner lost"));
            }
            Ok(fd)
        })();
        match result {
            Ok(fd) => Ok((launcher, fd)),
            Err(err) => {
                let _ = launcher.kill();
                let _ = launcher.wait();
                Err(err)
            }
        }
    }

    fn exited(&self) -> io::Result<bool> {
        let mut fds = [PollFd::new(&self.engine, PollFlags::IN)];
        poll(
            &mut fds,
            Some(&Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            }),
        )?;
        Ok(fds[0].revents().intersects(PollFlags::IN | PollFlags::HUP))
    }

    fn stop(&mut self) -> io::Result<()> {
        self.relay.listener.abort();
        let signal = match pidfd_send_signal(&self.engine, Signal::KILL) {
            Ok(()) | Err(rustix::io::Errno::SRCH) => Ok(()),
            Err(err) => Err(io::Error::from(err)),
        };
        // Both controls refer to this resource. Losing either authority must
        // not suppress termination through the other.
        let group = self.group.as_ref().map_or(Ok(()), Group::retire);
        signal.and(group)?;
        // The launcher may have died first. Its exit by itself does not prove
        // that Linux has completed termination of the isolated namespace init.
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if self.launcher.try_wait()?.is_some() && self.exited()? {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Kitesurf termination pending",
                ));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for EngineProcess {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

struct SessionLease {
    runtime: Handle,
    broker: KitesurfRuntime,
    scope: KitesurfReclamationReceipt,
    route: Value,
    ttl_millis: u64,
    process: Mutex<Option<EngineProcess>>,
    revoked: Mutex<bool>,
}
impl SessionLease {
    fn running(&self) -> Result<bool, DependencyError> {
        let mut p = self
            .process
            .lock()
            .map_err(|_| DependencyError::Unavailable)?;
        let Some(p) = p.as_mut() else {
            return Ok(false);
        };
        Ok(p.launcher
            .try_wait()
            .map_err(|_| DependencyError::Unavailable)?
            .is_none()
            && !p.exited().map_err(|_| DependencyError::Unavailable)?)
    }
    fn reaped(&self) -> Result<bool, DependencyError> {
        let mut process = self
            .process
            .lock()
            .map_err(|_| DependencyError::Unavailable)?;
        let Some(process) = process.as_mut() else {
            return Ok(true);
        };
        Ok(process
            .launcher
            .try_wait()
            .map_err(|_| DependencyError::Unavailable)?
            .is_some()
            && process.exited().map_err(|_| DependencyError::Unavailable)?)
    }
    fn revoke(&self) -> Result<(), DependencyError> {
        let mut done = self
            .revoked
            .lock()
            .map_err(|_| DependencyError::Unavailable)?;
        if !*done {
            self.runtime.block_on(
                self.broker
                    .post("/end", &self.route, StatusCode::NO_CONTENT),
            )?;
            *done = true;
        }
        Ok(())
    }
}

impl Drop for SessionLease {
    fn drop(&mut self) {
        // Drop may run on the async shutdown task. Normal close waits for both receipts.
        // On abandoned preparation or shutdown, revoke best effort; the broker's finite
        // lease remains authoritative even if this runtime is already stopping.
        if self.revoked.get_mut().is_ok_and(|revoked| *revoked) {
            return;
        }
        let broker = self.broker.clone();
        let route = self.route.clone();
        self.runtime.spawn(async move {
            let _ = broker.post("/end", &route, StatusCode::NO_CONTENT).await;
        });
    }
}

impl SessionShardLifecycle for SessionLease {
    fn engine_instance(&self) -> Option<EngineInstance> {
        Some(EngineInstance::Kitesurf {
            instance_id: self.scope.instance_id,
            connection_generation: self.scope.connection_generation,
        })
    }
    fn kitesurf_lease_id(&self) -> Option<String> {
        Some(self.scope.lease_id.clone())
    }
    fn qualify(&self) -> Result<(), DependencyError> {
        self.running()?
            .then_some(())
            .ok_or(DependencyError::Unavailable)
    }
    fn heartbeat(&self) -> Result<(), DependencyError> {
        self.qualify()?;
        let mut body = self.route.clone();
        body["ttl_millis"] = json!(self.ttl_millis);
        self.runtime
            .block_on(self.broker.post("/renew", &body, StatusCode::NO_CONTENT))
            .map(|_| ())
    }
    fn terminate(&self, fence: &OwnershipFence) -> Result<(), DependencyError> {
        if fence != &self.scope.fence {
            return Err(DependencyError::Rejected);
        }
        let stopped = self
            .process
            .lock()
            .map_err(|_| DependencyError::Unavailable)
            .and_then(|mut process| {
                process
                    .as_mut()
                    .map_or(Ok(()), EngineProcess::stop)
                    .map_err(|_| DependencyError::Unavailable)
            });
        // Always attempt native route revocation, including a failed cgroup cleanup.
        stopped.and(self.revoke())
    }
    fn observe_kitesurf_reclamation(
        &self,
    ) -> Result<Option<KitesurfReclamationReceipt>, DependencyError> {
        if !self.reaped()? {
            return Ok(None);
        }
        let relay_drained = if let Some(process) = self
            .process
            .lock()
            .map_err(|_| DependencyError::Unavailable)?
            .as_ref()
        {
            // A reaped child can still have a listener or copy task waiting to drop
            // its sockets after termination requested cancellation.
            if let Some(group) = &process.group {
                group.retire().map_err(|_| DependencyError::Unavailable)?;
            }
            process.relay.tasks.is_empty()
        } else {
            true
        };
        self.revoke()?;
        Ok(relay_drained.then(|| self.scope.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;

    #[tokio::test]
    async fn queued_launch_expires_or_cancels_before_spawn() -> io::Result<()> {
        let (reply, waiter) = tokio::sync::oneshot::channel();
        let directory = tempfile::tempdir()?;
        let relay = start_relay(&directory, SocketAddr::from(([127, 0, 0, 1], 9))).await?;
        let now = Instant::now();
        let job = Launch {
            deadline: now + Duration::from_secs(10),
            korean: false,
            group: None,
            directory,
            relay,
            reply,
        };
        assert!(job.can_start(now));
        assert!(!job.can_start(job.deadline));
        drop(waiter);
        assert!(!job.can_start(now));
        Ok(())
    }

    fn test_lease(
        runtime: &tokio::runtime::Runtime,
        endpoint: SocketAddr,
        process: Option<EngineProcess>,
        revoked: bool,
    ) -> Result<SessionLease, Box<dyn std::error::Error>> {
        let (launcher, _requests) = mpsc::sync_channel(1);
        let broker = KitesurfRuntime {
            launcher,
            cgroups: None,
            broker: endpoint,
            client: reqwest::Client::builder().no_proxy().build()?,
            bearer: "test-worker".into(),
        };
        Ok(SessionLease {
            runtime: runtime.handle().clone(),
            broker,
            scope: KitesurfReclamationReceipt {
                tenant_id: TenantId::new(),
                session_id: SessionId::new(),
                fence: OwnershipFence::new(browserd_core::WorkerId::new("lease-test")?, 1, 1, 1),
                instance_id: Uuid::new_v4(),
                connection_generation: NonZeroU64::MIN,
                lease_id: "lease-test".into(),
            },
            route: json!({}),
            ttl_millis: 30_000,
            process: Mutex::new(process),
            revoked: Mutex::new(revoked),
        })
    }

    #[test]
    fn reaped_process_keeps_its_slot_until_its_relay_exits()
    -> Result<(), Box<dyn std::error::Error>> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let directory = tempfile::tempdir()?;
        let (endpoint, relay, _client, mut upstream) = runtime.block_on(async {
            let broker = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
            let endpoint = broker.local_addr()?;
            let relay = start_relay(&directory, endpoint).await?;
            let client =
                tokio::net::UnixStream::connect(directory.path().join("broker.sock")).await?;
            let (upstream, _) =
                tokio::time::timeout(Duration::from_secs(5), broker.accept()).await??;
            Ok::<_, io::Error>((endpoint, relay, client, upstream))
        })?;
        assert_eq!(relay.tasks.len(), 2, "listener and established connection");
        let launcher = Command::new("/bin/sleep").arg("30").spawn()?;
        let pid = Pid::from_raw(i32::try_from(launcher.id())?).ok_or("missing child")?;
        let process = EngineProcess {
            group: None,
            engine: pidfd_open(pid, PidfdFlags::empty())?,
            launcher,
            relay,
            _directory: directory,
        };
        let lease = test_lease(&runtime, endpoint, Some(process), true)?;
        // Termination reaps the child while the relay's executor is paused.
        assert_eq!(lease.terminate(&lease.scope.fence), Ok(()));
        assert!(
            matches!(upstream.try_read(&mut [0]), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
        );
        assert!(matches!(lease.observe_kitesurf_reclamation(), Ok(None)));

        runtime.block_on(async {
            use tokio::io::AsyncReadExt;
            let count =
                tokio::time::timeout(Duration::from_secs(5), upstream.read(&mut [0])).await??;
            assert_eq!(count, 0);
            Ok::<_, io::Error>(())
        })?;
        assert!(
            matches!(lease.observe_kitesurf_reclamation(), Ok(Some(receipt)) if receipt == lease.scope)
        );
        Ok(())
    }

    #[test]
    fn pending_end_does_not_confirm_reclamation() -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let endpoint = listener.local_addr()?;
        let server = std::thread::spawn(move || -> io::Result<()> {
            for status in ["202 Accepted", "204 No Content"] {
                let (mut socket, _) = listener.accept()?;
                let mut reader = BufReader::new(&socket);
                let mut request_line = String::new();
                reader.read_line(&mut request_line)?;
                assert!(request_line.starts_with("POST /v1/kitesurf/sessions/end "));
                let mut header = String::new();
                loop {
                    header.clear();
                    if reader.read_line(&mut header)? == 0 || header == "\r\n" {
                        break;
                    }
                }
                // The fixture sends the empty JSON object as its route.
                reader.read_exact(&mut [0; 2])?;
                write!(
                    socket,
                    "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )?;
            }
            Ok(())
        });
        let runtime = tokio::runtime::Runtime::new()?;
        let lease = test_lease(&runtime, endpoint, None, false)?;
        assert!(matches!(
            lease.observe_kitesurf_reclamation(),
            Err(DependencyError::Unavailable)
        ));
        assert!(matches!(
            lease.observe_kitesurf_reclamation(),
            Ok(Some(receipt)) if receipt == lease.scope
        ));
        server.join().map_err(|_| "test broker thread panicked")??;
        Ok(())
    }
}
