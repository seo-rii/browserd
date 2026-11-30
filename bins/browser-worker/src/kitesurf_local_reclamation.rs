//! Local qualification for a single, dedicated workerd OS process per lease.
//!
//! The sealed executable and embedded configuration are fixed. The readiness worker loads a
//! dynamic isolate inside workerd; it has no subprocess, container or external sidecar binding.
//! Reaping the owned process covers this profile. Hosted Workers require their own evidence.
//! Losing this supervisor loses its child handle; the caller must keep unresolved capacity charged.

use crate::{KitesurfReclamationReceipt, SessionShardLifecycle};
use browserd_core::{EngineInstance, SessionId, TenantId};
use browserd_session::OwnershipFence;
use browserd_worker::DependencyError;
use nix::fcntl::{FcntlArg, SealFlag, fcntl};
use nix::sys::memfd::{MFdFlags, memfd_create};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::num::NonZeroU64;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use uuid::Uuid;

const RUNTIME: &str = include_str!("../../../scripts/kitesurf/runtime.json");

/// A verified, immutable copy of the executable from the pinned Linux x86-64 npm package.
pub struct QualificationWorkerd(File);

impl QualificationWorkerd {
    pub fn open(executable: &Path) -> io::Result<Self> {
        let source = File::open(executable)?;
        if !source.metadata()?.is_file() {
            return Err(io::Error::other("expected a regular workerd executable"));
        }
        let fd = memfd_create(
            "browserd-workerd-fixture",
            MFdFlags::MFD_CLOEXEC | MFdFlags::MFD_ALLOW_SEALING,
        )?;
        let mut image = File::from(fd);
        // Bound the local copy even if the supplied file grows while it is read.
        const MAX: u64 = 200 * 1024 * 1024;
        if io::copy(&mut source.take(MAX + 1), &mut image)? > MAX {
            return Err(io::Error::other(
                "workerd executable exceeds the qualification limit",
            ));
        }
        fcntl(
            &image,
            FcntlArg::F_ADD_SEALS(
                SealFlag::F_SEAL_WRITE
                    | SealFlag::F_SEAL_SHRINK
                    | SealFlag::F_SEAL_GROW
                    | SealFlag::F_SEAL_SEAL,
            ),
        )?;
        image.rewind()?;
        let mut digest = Sha256::new();
        io::copy(&mut image, &mut digest)?;
        let manifest: serde_json::Value = serde_json::from_str(RUNTIME)?;
        if manifest["source_build"]["linux_x86_64_workerd_sha256"].as_str()
            != Some(hex::encode(digest.finalize()).as_str())
        {
            return Err(io::Error::other(
                "workerd executable does not match the qualification pin",
            ));
        }
        Ok(Self(image))
    }

    /// Create an independent lease and instance for the built-in local test worker.
    pub fn spawn(
        &self,
        tenant_id: TenantId,
        session_id: SessionId,
        fence: OwnershipFence,
    ) -> io::Result<DedicatedWorkerdLifecycle> {
        let dir = tempfile::Builder::new()
            .prefix("browserd-workerd-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()?;
        fs::write(
            dir.path().join("config.capnp"),
            include_bytes!("kitesurf_local_reclamation/qualification.capnp"),
        )?;
        fs::write(
            dir.path().join("fixture.mjs"),
            include_bytes!("kitesurf_local_reclamation/fixture.mjs"),
        )?;
        // Resolve the sealed ELF directly. The supplied path is never reopened for execution.
        let child = Command::new(format!("/proc/self/fd/{}", self.0.as_raw_fd()))
            .current_dir(dir.path())
            .env_clear()
            .args([
                "serve",
                "--experimental",
                "--socket-addr",
                "fixture=unix:fixture.sock",
                "config.capnp",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let lifecycle = DedicatedWorkerdLifecycle {
            child: Mutex::new(child),
            directory: dir,
            scope: KitesurfReclamationReceipt {
                tenant_id,
                session_id,
                fence,
                instance_id: Uuid::new_v4(),
                connection_generation: NonZeroU64::MIN,
                lease_id: Uuid::new_v4().to_string(),
            },
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if lifecycle.heartbeat().is_err() {
                return Err(io::Error::other("workerd exited during fixture startup"));
            }
            match lifecycle.ready() {
                Ok(()) => return Ok(lifecycle),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                    ) =>
                {
                    std::thread::sleep(Duration::from_millis(15));
                }
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "workerd fixture did not start",
        ))
    }
}

pub struct DedicatedWorkerdLifecycle {
    child: Mutex<Child>,
    directory: TempDir,
    scope: KitesurfReclamationReceipt,
}

impl DedicatedWorkerdLifecycle {
    fn fixture_socket(&self) -> PathBuf {
        self.directory.path().join("fixture.sock")
    }

    fn ready(&self) -> io::Result<()> {
        let mut socket = UnixStream::connect(self.fixture_socket())?;
        let timeout = Some(Duration::from_secs(2));
        socket.set_read_timeout(timeout)?;
        socket.set_write_timeout(timeout)?;
        socket.write_all(
            b"GET /ready HTTP/1.1\r\nHost: fixture.invalid\r\nConnection: close\r\n\r\n",
        )?;
        let mut response = String::new();
        socket.take(4096).read_to_string(&mut response)?;
        if response.starts_with("HTTP/1.1 200 ")
            && response.ends_with("\r\n\r\nfixture isolate ready")
        {
            Ok(())
        } else {
            Err(io::Error::other(
                "workerd readiness worker did not invoke its fixture isolate",
            ))
        }
    }
}

impl SessionShardLifecycle for DedicatedWorkerdLifecycle {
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
        self.heartbeat()
    }

    fn heartbeat(&self) -> Result<(), DependencyError> {
        match self.observe_kitesurf_reclamation()? {
            None => Ok(()),
            Some(_) => Err(DependencyError::Unavailable),
        }
    }

    fn terminate(&self, fence: &OwnershipFence) -> Result<(), DependencyError> {
        if fence != &self.scope.fence {
            return Err(DependencyError::Rejected);
        }
        let mut child = self
            .child
            .lock()
            .map_err(|_| DependencyError::OutcomeUncertain)?;
        if child
            .try_wait()
            .map_err(|_| DependencyError::OutcomeUncertain)?
            .is_none()
        {
            child
                .kill()
                .map_err(|_| DependencyError::OutcomeUncertain)?;
        }
        Ok(())
    }

    fn observe_kitesurf_reclamation(
        &self,
    ) -> Result<Option<KitesurfReclamationReceipt>, DependencyError> {
        // try_wait reaps this specific child and caches the result for idempotent reads.
        let mut child = self
            .child
            .lock()
            .map_err(|_| DependencyError::OutcomeUncertain)?;
        Ok(child
            .try_wait()
            .map_err(|_| DependencyError::OutcomeUncertain)?
            .map(|_| self.scope.clone()))
    }
}

impl Drop for DedicatedWorkerdLifecycle {
    fn drop(&mut self) {
        // Last resort for an abandoned qualification run. No receipt is issued by Drop.
        let child = self.child.get_mut().unwrap_or_else(|p| p.into_inner());
        let _ = child.kill();
        let _ = child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use browserd_core::WorkerId;
    use std::io::Write;

    #[test]
    fn unexpected_executable_cannot_issue_receipts() -> io::Result<()> {
        let mut file = tempfile::NamedTempFile::new()?;
        file.write_all(b"unqualified executable")?;
        assert!(QualificationWorkerd::open(file.path()).is_err());
        Ok(())
    }

    #[test]
    #[ignore = "requires the pinned BROWSERD_KITESURF_WORKERD executable"]
    fn reaping_a_dedicated_workerd_confirms_only_its_own_lease()
    -> Result<(), Box<dyn std::error::Error>> {
        let path = std::env::var_os("BROWSERD_KITESURF_WORKERD")
            .ok_or("missing BROWSERD_KITESURF_WORKERD")?;
        let workerd = QualificationWorkerd::open(Path::new(&path))?;
        let worker = WorkerId::new("workerd-fixture")?;
        let tenant = TenantId::new();
        let session = SessionId::new();
        let fence = OwnershipFence::new(worker.clone(), 1, 1, 1);
        let sibling_fence = OwnershipFence::new(worker, 1, 2, 1);
        let first = workerd.spawn(tenant.clone(), session.clone(), fence.clone())?;
        let sibling = workerd.spawn(tenant.clone(), SessionId::new(), sibling_fence.clone())?;
        assert_ne!(first.engine_instance(), sibling.engine_instance());
        assert_ne!(first.kitesurf_lease_id(), sibling.kitesurf_lease_id());
        assert!(matches!(first.observe_kitesurf_reclamation(), Ok(None)));
        assert_eq!(
            first.terminate(&sibling_fence),
            Err(DependencyError::Rejected)
        );
        assert_eq!(first.heartbeat(), Ok(()));
        assert_eq!(first.terminate(&fence), Ok(()));
        let deadline = Instant::now() + Duration::from_secs(5);
        let receipt = loop {
            match first.observe_kitesurf_reclamation() {
                Ok(Some(receipt)) => break receipt,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                _ => return Err("owned workerd was not reaped".into()),
            }
        };
        assert_eq!(receipt.tenant_id, tenant);
        assert_eq!(receipt.session_id, session);
        assert_eq!(receipt.fence, fence);
        assert_eq!(Some(receipt.lease_id.clone()), first.kitesurf_lease_id());
        assert_eq!(
            first.engine_instance(),
            Some(EngineInstance::Kitesurf {
                instance_id: receipt.instance_id,
                connection_generation: receipt.connection_generation
            })
        );
        assert!(first.observe_kitesurf_reclamation() == Ok(Some(receipt)));
        assert!(matches!(sibling.observe_kitesurf_reclamation(), Ok(None)));
        sibling.ready()?;
        Ok(())
    }
}
