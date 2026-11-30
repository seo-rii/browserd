use std::{
    net::SocketAddr,
    num::NonZeroU64,
    sync::Arc,
    time::{Duration, Instant},
};

use browser_worker::{
    KitesurfReadFixtureFactory, RoutedArtifactStore, SessionShardLifecycle, SessionShardRouter,
};
use browserd_core::{EngineInstance, PageId, SessionBackend, SessionId, TenantId, WorkerId};
use browserd_session::OwnershipFence;
use browserd_worker::{
    ActionExecutionResult, ApprovedActionError, ArtifactStoreReceipt, ArtifactStoreRequest,
    BrowserDriver, DependencyError, WorkerActionCommand, WorkerIsolationProfile,
};

pub(super) type TestResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
pub(super) fn driver_error(e: impl std::fmt::Debug) -> std::io::Error {
    std::io::Error::other(format!("{e:?}"))
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct FixtureConfig {
    pub(super) endpoint: SocketAddr,
    pub(super) ticket: String,
    pub(super) lease_id: String,
    pub(super) instance_id: uuid::Uuid,
    pub(super) generation: NonZeroU64,
    pub(super) tenant_id: TenantId,
    pub(super) session_id: SessionId,
    pub(super) worker_id: WorkerId,
    pub(super) worker_epoch: NonZeroU64,
    pub(super) placement_version: NonZeroU64,
    pub(super) session_incarnation: NonZeroU64,
    pub(super) title: String,
    pub(super) main_text: String,
}

struct LocalLease {
    lease_id: String,
    instance_id: uuid::Uuid,
    generation: NonZeroU64,
}
impl SessionShardLifecycle for LocalLease {
    fn engine_instance(&self) -> Option<EngineInstance> {
        Some(EngineInstance::Kitesurf {
            instance_id: self.instance_id,
            connection_generation: self.generation,
        })
    }
    fn kitesurf_lease_id(&self) -> Option<String> {
        Some(self.lease_id.clone())
    }
    fn qualify(&self) -> Result<(), DependencyError> {
        Ok(())
    }
    fn heartbeat(&self) -> Result<(), DependencyError> {
        Ok(())
    }
    fn terminate(&self, _: &OwnershipFence) -> Result<(), DependencyError> {
        Ok(())
    }
}

pub(super) struct NoArtifacts;
impl RoutedArtifactStore for NoArtifacts {
    fn store(&self, _: &ArtifactStoreRequest) -> Result<ArtifactStoreReceipt, DependencyError> {
        Err(DependencyError::Rejected)
    }
}

pub(super) struct Fixture {
    pub(super) router: SessionShardRouter<KitesurfReadFixtureFactory, NoArtifacts>,
    pub(super) tenant: TenantId,
    pub(super) session: SessionId,
    pub(super) page: PageId,
    pub(super) fence: OwnershipFence,
}

pub(super) fn fixture(
    config: &FixtureConfig,
    runtime: &tokio::runtime::Runtime,
) -> TestResult<Fixture> {
    let tenant = config.tenant_id.clone();
    let session = config.session_id.clone();
    let fence = OwnershipFence::new(
        config.worker_id.clone(),
        config.worker_epoch.get(),
        config.placement_version.get(),
        config.session_incarnation.get(),
    );
    let factory = runtime
        .block_on(KitesurfReadFixtureFactory::prepare(
            tenant.clone(),
            session.clone(),
            fence.clone(),
            Arc::new(LocalLease {
                lease_id: config.lease_id.clone(),
                instance_id: config.instance_id,
                generation: config.generation,
            }),
            config.endpoint,
            &config.ticket,
        ))
        .map_err(driver_error)?;
    let router = SessionShardRouter::new(
        config.worker_id.clone(),
        config.worker_epoch.get(),
        Arc::new(factory),
        Arc::new(NoArtifacts),
        1,
    )
    .map_err(driver_error)?;
    assert!(
        router
            .create_context_owned_with_placement(
                &TenantId::new(),
                &session,
                &fence,
                None,
                WorkerIsolationProfile::SharedContext
            )
            .is_err()
    );
    let context = router
        .create_context_owned_with_placement(
            &tenant,
            &session,
            &fence,
            None,
            WorkerIsolationProfile::SharedContext,
        )
        .map_err(driver_error)?;
    assert_eq!(context.backend, SessionBackend::Kitesurf);
    assert_eq!(
        context.effective_isolation,
        WorkerIsolationProfile::SharedContext
    );
    Ok(Fixture {
        router,
        tenant,
        session,
        page: context.primary_page_id,
        fence,
    })
}

pub(super) fn assert_fixture_reads(
    config: &FixtureConfig,
    runtime: &tokio::runtime::Runtime,
) -> TestResult<()> {
    let f = fixture(config, runtime)?;
    for (command, expected) in [
        (
            WorkerActionCommand::GetUrl,
            ("url", "https://fixture.browserd.test/worker-read"),
        ),
        (
            WorkerActionCommand::GetTitle,
            ("title", config.title.as_str()),
        ),
        (
            WorkerActionCommand::GetHtml { node_ref: None },
            ("html", config.main_text.as_str()),
        ),
    ] {
        let deadline = Instant::now() + Duration::from_secs(25);
        let bound = f
            .router
            .inspect_typed_approval_until(
                &f.tenant,
                &f.session,
                Some(&f.page),
                &f.fence,
                &command,
                deadline,
            )
            .map_err(driver_error)?;
        let bytes = serde_json::to_vec(&command)?;
        let rejected = f
            .router
            .execute_typed_browser_until(&bound, &bytes, deadline, &mut |_| {
                Err(ApprovedActionError::DispatchRevoked)
            });
        assert!(matches!(
            rejected,
            Err(ApprovedActionError::DispatchRevoked)
        ));
        let mut called = 0;
        let outcome = f
            .router
            .execute_typed_browser_until(&bound, &bytes, deadline, &mut |current| {
                assert_eq!(current, &bound);
                called += 1;
                Ok(())
            })
            .map_err(driver_error)?;
        let ActionExecutionResult::Succeeded(data) = outcome else {
            return Err(format!("fixture read failed for {}", expected.0).into());
        };
        let json: serde_json::Value = serde_json::from_slice(&data)?;
        assert_eq!(called, 1);
        let value = json
            .get(expected.0)
            .and_then(|v| v.as_str())
            .ok_or("missing result")?;
        if expected.0 == "html" {
            assert!(value.starts_with("<html") && value.contains(expected.1));
        } else {
            assert!(
                value == expected.1,
                "unexpected fixture field {}",
                expected.0
            );
        }
    }
    assert!(
        f.router.close_context_fenced(&f.session, &f.fence).is_err(),
        "no reclamation receipt was provided"
    );
    Ok(())
}
