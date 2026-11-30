//! Production factory for workers with only the isolated Kitesurf runtime installed.
use browserd_core::{SessionBackend, SessionId, TenantId, WorkerId};
use browserd_sandbox::EgressPolicyBinding;
use browserd_session::OwnershipFence;
use browserd_worker::{DependencyError, WorkerSessionOptionsV1};
use std::time::Duration;
use tokio::runtime::Handle;

use crate::{KitesurfRuntime, ProvisionedSessionShard, SessionShardFactory};

pub struct KitesurfSessionShardFactory {
    worker: WorkerId,
    epoch: u64,
    policy: EgressPolicyBinding,
    ttl: Duration,
    handle: Handle,
    engine: KitesurfRuntime,
}

impl KitesurfSessionShardFactory {
    pub fn new(
        worker: WorkerId,
        epoch: u64,
        policy: EgressPolicyBinding,
        ttl: Duration,
        handle: Handle,
        engine: KitesurfRuntime,
    ) -> Self {
        Self {
            worker,
            epoch,
            policy,
            ttl,
            handle,
            engine,
        }
    }
}

impl SessionShardFactory for KitesurfSessionShardFactory {
    fn qualify_daemon(&self) -> Result<(), DependencyError> {
        self.engine.probe_broker(&self.handle)
    }

    fn heartbeat_daemon(&self, worker: &WorkerId, epoch: u64) -> Result<(), DependencyError> {
        if worker != &self.worker || epoch != self.epoch {
            return Err(DependencyError::Rejected);
        }
        self.qualify_daemon()
    }

    fn create(
        &self,
        _: &TenantId,
        _: &SessionId,
        _: &OwnershipFence,
    ) -> Result<ProvisionedSessionShard, DependencyError> {
        // A legacy request is bound to Chromium.
        Err(DependencyError::Rejected)
    }

    fn create_with_options(
        &self,
        tenant: &TenantId,
        session: &SessionId,
        fence: &OwnershipFence,
        options: &WorkerSessionOptionsV1,
    ) -> Result<ProvisionedSessionShard, DependencyError> {
        if fence.worker_id() != &self.worker
            || fence.worker_epoch() != self.epoch
            || options.backend != Some(SessionBackend::Kitesurf)
            || !options.is_valid()
        {
            return Err(DependencyError::Rejected);
        }
        self.engine.create(
            tenant,
            session,
            fence,
            &self.policy,
            self.ttl,
            options,
            &self.handle,
        )
    }
}
