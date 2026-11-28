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

type TestResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
fn driver_error(e: impl std::fmt::Debug) -> std::io::Error {
    std::io::Error::other(format!("{e:?}"))
}

struct LocalLease(uuid::Uuid);
impl SessionShardLifecycle for LocalLease {
    fn engine_instance(&self) -> Option<EngineInstance> {
        Some(EngineInstance::Kitesurf {
            instance_id: self.0,
            connection_generation: NonZeroU64::MIN,
        })
    }
    fn kitesurf_lease_id(&self) -> Option<String> {
        Some("worker-reader-lease".into())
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

struct NoArtifacts;
impl RoutedArtifactStore for NoArtifacts {
    fn store(&self, _: &ArtifactStoreRequest) -> Result<ArtifactStoreReceipt, DependencyError> {
        Err(DependencyError::Rejected)
    }
}

struct Fixture {
    router: SessionShardRouter<KitesurfReadFixtureFactory, NoArtifacts>,
    tenant: TenantId,
    session: SessionId,
    page: PageId,
    fence: OwnershipFence,
}

fn fixture(endpoint: SocketAddr, runtime: &tokio::runtime::Runtime) -> TestResult<Fixture> {
    let worker = WorkerId::new("worker-fixture")?;
    let tenant = TenantId::new();
    let session = SessionId::new();
    let fence = OwnershipFence::new(worker.clone(), 1, 1, 1);
    let factory = runtime
        .block_on(KitesurfReadFixtureFactory::prepare(
            tenant.clone(),
            session.clone(),
            fence.clone(),
            Arc::new(LocalLease("70b082bb-5f1a-4f38-a6e9-93829343a730".parse()?)),
            endpoint,
            "reader",
        ))
        .map_err(driver_error)?;
    let router = SessionShardRouter::new(
        worker.clone(),
        1,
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

// A strict CDP peer records actual read dispatches; the opt-in case below runs the real engine.
async fn mock_host() -> TestResult<(
    SocketAddr,
    Arc<std::sync::atomic::AtomicUsize>,
    tokio::task::JoinHandle<TestResult<()>>,
)> {
    use futures::{SinkExt, StreamExt};
    use serde_json::{Value, json};
    use tokio_tungstenite::tungstenite::Message;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let endpoint = listener.local_addr()?;
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let recorded = Arc::clone(&calls);
    let server = tokio::spawn(async move {
        let titles = ["Owned worker fixture", "Fixture\u{0085}title"];
        let (stream, _) = listener.accept().await?;
        let mut socket = tokio_tungstenite::accept_async(stream).await?;
        while let Some(Ok(Message::Text(raw))) = socket.next().await {
            let request: Value = serde_json::from_str(&raw)?;
            let result = match request["method"].as_str().ok_or("missing CDP method")? {
                "Browser.getVersion" => json!({"revision":"@kitesurf"}),
                "Target.createTarget" => json!({"targetId":"target"}),
                "Target.attachToTarget" => json!({"sessionId":"attached"}),
                "Page.navigate" => {
                    assert_eq!(
                        request["params"]["url"],
                        browserd_backend_kitesurf::READER_FIXTURE
                    );
                    json!({"frameId":"main","loaderId":"first"})
                }
                "Kitesurf.inspectBrowserdFixture" => {
                    assert_eq!(request["params"]["loaderId"], "first");
                    json!({"token":"3acd9362-9b71-41cc-b474-b0fabec92339", "leaseId":"worker-reader-lease","instance":"70b082bb-5f1a-4f38-a6e9-93829343a730","generation":"1","engine":browserd_backend_kitesurf::ENGINE_REVISION,
                        "profile":browserd_backend_kitesurf::READER_PROFILE, "epoch":3,"revision":4})
                }
                "Kitesurf.readBrowserdFixture" => {
                    let index = recorded.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let title = titles.get(index).ok_or("unexpected title read")?;
                    assert_eq!(request["params"]["field"], "title");
                    json!({"title":title})
                }
                other => return Err(format!("unexpected fixture method {other}").into()),
            };
            let mut reply = json!({"id":request["id"], "result":result});
            if let Some(sid) = request.get("sessionId") {
                reply["sessionId"] = sid.clone();
            }
            socket.send(Message::text(reply.to_string())).await?;
        }
        Ok(())
    });
    Ok((endpoint, calls, server))
}

#[test]
fn typed_reads_enforce_approval_and_validate_dispatched_titles() -> TestResult<()> {
    let runtime = tokio::runtime::Runtime::new()?;
    let (endpoint, calls, server) = runtime.block_on(mock_host())?;
    let f = fixture(endpoint, &runtime)?;
    let until = Instant::now() + Duration::from_secs(5);
    for action in [
        WorkerActionCommand::Snapshot,
        WorkerActionCommand::GetText {
            node_ref: "unowned".into(),
        },
        WorkerActionCommand::GetHtml {
            node_ref: Some("1".into()),
        },
        WorkerActionCommand::Click {
            node_ref: "unowned".into(),
        },
        WorkerActionCommand::Evaluate {
            expression: "1".into(),
        },
        WorkerActionCommand::FillSecret {
            node_ref: "unowned".into(),
            secret_ref: "secret".into(),
        },
        WorkerActionCommand::Screenshot {
            options: Default::default(),
        },
    ] {
        assert_eq!(
            f.router.inspect_typed_approval_until(
                &f.tenant,
                &f.session,
                Some(&f.page),
                &f.fence,
                &action,
                until
            ),
            Err(ApprovedActionError::DispatchRevoked)
        );
    }
    assert!(
        f.router
            .inspect_typed_approval_until(
                &f.tenant,
                &f.session,
                Some(&PageId::new()),
                &f.fence,
                &WorkerActionCommand::GetUrl,
                until
            )
            .is_err()
    );
    assert!(
        f.router
            .inspect_typed_approval_until(
                &TenantId::new(),
                &f.session,
                Some(&f.page),
                &f.fence,
                &WorkerActionCommand::GetUrl,
                until
            )
            .is_err()
    );
    assert!(matches!(
        f.router
            .execute_action(&f.session, Some(&f.page), br#"{"type":"get_title"}"#),
        ActionExecutionResult::FailedKnown(_)
    ));
    let title = f
        .router
        .inspect_typed_approval_until(
            &f.tenant,
            &f.session,
            Some(&f.page),
            &f.fence,
            &WorkerActionCommand::GetTitle,
            until,
        )
        .map_err(driver_error)?;
    let payload = br#"{"type":"get_title"}"#;
    assert!(
        f.router
            .execute_typed_browser_until(&title, payload, until, &mut |_| Err(
                ApprovedActionError::DispatchRevoked
            ))
            .is_err()
    );
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert!(matches!(
        f.router
            .execute_typed_browser_until(&title, payload, until, &mut |_| Ok(()))
            .map_err(driver_error)?,
        ActionExecutionResult::Succeeded(_)
    ));
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    // An invalid result after dispatch keeps the approved read's outcome uncertain.
    assert!(matches!(
        f.router
            .execute_typed_browser_until(&title, payload, until, &mut |_| Ok(()))
            .map_err(driver_error)?,
        ActionExecutionResult::OutcomeUnknown
    ));
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    drop(f);
    runtime.block_on(server)??;
    Ok(())
}

#[test]
#[ignore = "requires the source-pinned local browserd Kitesurf host with a fresh qualification ticket"]
fn authenticated_router_reads_the_owned_document_after_admission() -> TestResult<()> {
    let runtime = tokio::runtime::Runtime::new()?;
    let endpoint = std::env::var("BROWSERD_KITESURF_READ_ENDPOINT")?.parse()?;
    let f = fixture(endpoint, &runtime)?;
    for (command, expected) in [
        (
            WorkerActionCommand::GetUrl,
            ("url", "https://fixture.browserd.test/worker-read"),
        ),
        (
            WorkerActionCommand::GetTitle,
            ("title", "Owned worker fixture"),
        ),
        (
            WorkerActionCommand::GetHtml { node_ref: None },
            ("html", "<main>Fenced fixture text</main>"),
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
            assert_eq!(value, expected.1);
        }
    }
    assert!(
        f.router.close_context_fenced(&f.session, &f.fence).is_err(),
        "no reclamation receipt was provided"
    );
    Ok(())
}
