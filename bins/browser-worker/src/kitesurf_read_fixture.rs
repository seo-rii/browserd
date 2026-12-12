//! Fixed-document qualification factory. Production uses the owned page driver directly.
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use crate::{
    ProvisionedSessionShard, SessionShardFactory, SessionShardLifecycle, kitesurf_page::page_driver,
};
use browserd_backend_kitesurf::{KitesurfPage, READER_FIXTURE};
use browserd_core::{EngineInstance, SessionId, TenantId, WorkerId};
use browserd_session::OwnershipFence;
use browserd_worker::{DependencyError, WorkerIsolationProfile};
use url::Url;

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
