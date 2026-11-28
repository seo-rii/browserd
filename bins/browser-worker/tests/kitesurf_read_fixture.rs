#[path = "support/kitesurf_read.rs"]
mod read;
use browserd_core::{PageId, SessionId, TenantId, WorkerId};
use browserd_worker::{
    ActionExecutionResult, ApprovedActionError, BrowserDriver, WorkerActionCommand,
};
use read::{FixtureConfig, TestResult, assert_fixture_reads, driver_error, fixture};
use std::{
    net::SocketAddr,
    num::NonZeroU64,
    sync::Arc,
    time::{Duration, Instant},
};

impl FixtureConfig {
    fn local(endpoint: SocketAddr) -> TestResult<Self> {
        Ok(Self {
            endpoint,
            ticket: "reader".into(),
            lease_id: "worker-reader-lease".into(),
            instance_id: "70b082bb-5f1a-4f38-a6e9-93829343a730".parse()?,
            generation: NonZeroU64::MIN,
            tenant_id: TenantId::new(),
            session_id: SessionId::new(),
            worker_id: WorkerId::new("worker-fixture")?,
            worker_epoch: NonZeroU64::MIN,
            placement_version: NonZeroU64::MIN,
            session_incarnation: NonZeroU64::MIN,
            title: "Owned worker fixture".into(),
            main_text: "<main>Fenced fixture text</main>".into(),
        })
    }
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
    let f = fixture(&FixtureConfig::local(endpoint)?, &runtime)?;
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
    assert_fixture_reads(&FixtureConfig::local(endpoint)?, &runtime)
}
