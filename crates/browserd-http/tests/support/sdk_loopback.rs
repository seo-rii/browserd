//! Real public SDKs, network stacks and HTTP routing. Run from the workspace root:
//! cargo test --locked -p browserd-http --test transport sdk_loopback:: -- --ignored
//! The gateway uses fixture authentication and in-memory services. No browser required.

use super::*;
use std::path::Path;

use axum::middleware::{Next, from_fn};
use browserd_api::{
    ApprovalCatalog, EventKind, EventResource, EventStore, SessionCatalog, SessionResource,
};
use browserd_core::{ArtifactId, IsolationProfile, OperationId, SessionBackend, SessionLifecycle};
use serde_json::{Value, json};

const CLIENTS: [&str; 2] = ["python3", "node"];
type TestResult<T = ()> = Result<T, Box<dyn Error>>;

#[derive(Debug, Eq, PartialEq)]
struct Sent {
    request_id: String,
    uri: http::Uri,
}

async fn exercise(
    runtime: &str,
    scenario: &str,
    application: axum::Router,
    args: &[String],
) -> TestResult<(Value, Vec<Sent>)> {
    // Observe actual wire requests before the request-ID middleware can supply a default.
    let requests = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&requests);
    let application = application.layer(from_fn(move |request: Request<Body>, next: Next| {
        let log = Arc::clone(&log);
        async move {
            log.lock().unwrap().push(Sent {
                request_id: request.headers()["x-request-id"]
                    .to_str()
                    .unwrap()
                    .to_owned(),
                uri: request.uri().clone(),
            });
            next.run(request).await
        }
    }));

    let sdk = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sdk");
    let mut command = tokio::process::Command::new(runtime);
    if runtime == "python3" {
        let python = sdk.join("python");
        command
            .current_dir(&python)
            .env("PYTHONPATH", &python)
            .args(["-B", "tests/loopback.py"]);
    } else {
        command
            .current_dir(sdk.join("typescript"))
            .arg("tests/loopback.ts");
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server = tokio::spawn(async move { axum::serve(listener, application).await });
    let result = tokio::time::timeout(
        Duration::from_secs(20),
        command
            .kill_on_drop(true)
            .env("NO_PROXY", "127.0.0.1")
            .env("no_proxy", "127.0.0.1")
            .arg(format!("http://{address}"))
            .arg(scenario)
            .args(args)
            .output(),
    )
    .await;
    server.abort();
    let _ = server.await;
    let output = result??;
    assert!(
        output.status.success(),
        "{runtime} {scenario} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let sent = std::mem::take(&mut *requests.lock().unwrap());
    Ok((serde_json::from_slice(&output.stdout)?, sent))
}

fn kitesurf_request() -> TestResult<Value> {
    let mut body: Value = serde_json::from_str(include_str!(
        "../../../browserd-api/tests/session_create_fixture.json"
    ))?;
    body["backend"] = json!("kitesurf");
    body["required_features"] = json!(["navigate", "screenshot"]);
    Ok(body)
}

#[tokio::test]
#[ignore = "requires Python 3.11+ and Node 22.18+ in the fast validation tier"]
async fn cancelled_create_replays_the_same_operation_across_languages() -> TestResult {
    let store = Arc::new(InMemoryApiService::default());
    let application = app(
        store.clone(),
        principal(&["session:create", "session:read"])?,
    );
    let args = [kitesurf_request()?.to_string(), Uuid::new_v4().to_string()];
    let mut operation_id = None;
    // The second SDK replays the first SDK's key after cancellation on the same service.
    for sdk in CLIENTS {
        let (history, sent) = exercise(sdk, "create-cancel", application.clone(), &args).await?;
        assert_eq!(sent.len(), 3, "{sdk}: {sent:?}");
        let created = &history[0];
        let expected = if operation_id.is_none() {
            "queued"
        } else {
            "cancelled"
        };
        assert_eq!(created["state"], expected, "{sdk}: {history}");
        let id = operation_id.get_or_insert_with(|| created["id"].as_str().unwrap().to_owned());
        assert_eq!(created["id"], id.as_str());
        for response in [&history[1], &history[2]] {
            assert_eq!(response["id"], id.as_str());
            assert_eq!(response["state"], "cancelled");
            assert!(response["session"].is_null());
        }
    }
    assert_eq!(store.operation_count()?, 1);
    Ok(())
}

#[tokio::test]
#[ignore = "requires Python 3.11+ and Node 22.18+ in the fast validation tier"]
async fn unsupported_kitesurf_feature_fails_and_reusing_the_key_for_chromium_conflicts()
-> TestResult {
    let store = Arc::new(InMemoryApiService::default());
    let application = app(store.clone(), principal(&["session:create"])?);
    let mut body = kitesurf_request()?;
    body["required_features"] = json!(["viewer"]);
    let key = Uuid::new_v4().to_string();
    let (rejected, sent) = exercise(
        "node",
        "create",
        application.clone(),
        &[body.to_string(), key.clone()],
    )
    .await?;
    assert_eq!(sent.len(), 1);
    assert_eq!(rejected["state"], "failed");
    assert!(rejected["session"].is_null());

    body["backend"] = json!("chromium");
    let (conflict, sent) =
        exercise("python3", "create", application, &[body.to_string(), key]).await?;
    assert_eq!(sent.len(), 1);
    assert_eq!(conflict["status"], 409);
    assert_eq!(conflict["code"], "idempotency_conflict");
    assert_eq!(conflict["retryable"], false);
    assert_eq!(store.operation_count()?, 1);
    Ok(())
}

#[derive(Default)]
struct Directory {
    sessions: SessionCatalog,
    approvals: ApprovalCatalog,
    events: EventStore,
    fail_next_continuation: AtomicBool,
    actions: Vec<ActionSnapshot>,
}

impl ApiService for Directory {
    fn execute(
        &self,
        principal: &AuthenticatedPrincipal,
        request: ApiRequest,
    ) -> Result<ApiResponse, ApiError> {
        request.authorize(principal)?;
        request.validate()?;
        let tenant = principal.tenant_id();
        match request {
            ApiRequest::ListSessions(query) => {
                if query.page_token.is_some()
                    && self.fail_next_continuation.swap(false, Ordering::SeqCst)
                {
                    return Err(ApiError::new(
                        ErrorCode::WorkerUnavailable,
                        "transient error",
                    ));
                }
                self.sessions
                    .list(tenant, &query)
                    .map(ApiEnvelope::new)
                    .map(ApiResponse::Sessions)
            }
            ApiRequest::ListApprovals(query) => self
                .approvals
                .list(tenant, &query)
                .map(ApiEnvelope::new)
                .map(ApiResponse::Approvals),
            ApiRequest::ResumeEvents {
                last_event_id,
                limit,
                now,
            } => self
                .events
                .resume(tenant, last_event_id, limit, now)
                .map(ApiEnvelope::new)
                .map(ApiResponse::Events),
            ApiRequest::GetAction(query) => self
                .actions
                .iter()
                .find(|action| action.action_id() == &query.action_id)
                .cloned()
                .map(ApiEnvelope::new)
                .map(ApiResponse::Action)
                .ok_or_else(|| ApiError::invalid_request("unexpected action ID")),
            _ => Err(ApiError::invalid_request("unexpected loopback request")),
        }
    }
}

#[tokio::test]
#[ignore = "requires Python 3.11+ and Node 22.18+ in the fast validation tier"]
async fn sessions_cross_an_empty_filtered_page_and_retry_only_the_failed_cursor() -> TestResult {
    let tenant = TenantId::new();
    let store = Arc::new(Directory::default());
    // The directory scans at most 256 rows per page, independent of the requested limit.
    let mut ids: Vec<_> = (0..258).map(|_| SessionId::new()).collect();
    ids.sort();
    for (index, id) in ids.iter().enumerate() {
        let mut row = SessionResource {
            id: id.clone(),
            lifecycle: SessionLifecycle::Ready,
            incarnation: 3,
            backend: SessionBackend::Chromium,
            requested_isolation: IsolationProfile::SharedContext,
            effective_isolation: IsolationProfile::DedicatedProcess,
            reconciliation_action_id: None,
            metadata: [("run+tag".to_owned(), "contract".to_owned())].into(),
        };
        if index < 256 {
            match index % 3 {
                0 => row.lifecycle = SessionLifecycle::Closed,
                1 => row.effective_isolation = IsolationProfile::SharedContext,
                _ => row.metadata.clear(),
            }
        }
        store.sessions.upsert(tenant.clone(), row, Utc::now())?;
    }
    for sdk in CLIENTS {
        store.fail_next_continuation.store(true, Ordering::SeqCst);
        let application = app(
            store.clone(),
            principal_for_tenant(tenant.clone(), &["session:read"])?,
        );
        let (items, sent) = exercise(sdk, "sessions", application, &[]).await?;
        assert_eq!(items.as_array().unwrap().len(), 2, "{sdk}: {items}");
        for (index, id) in ids[256..].iter().enumerate() {
            assert_eq!(items[index]["id"], id.to_string());
            assert_eq!(items[index]["metadata"]["run+tag"], "contract");
        }
        assert_eq!(sent.len(), 4, "{sdk}: {sent:?}");
        assert_eq!(
            sent[1], sent[2],
            "retry must reuse the query and request ID"
        );
        assert_ne!(sent[1].uri, sent[3].uri);
        assert_eq!(
            sent.iter()
                .map(|r| &r.request_id)
                .collect::<BTreeSet<_>>()
                .len(),
            3
        );
    }
    Ok(())
}

fn approval_directory() -> TestResult<(axum::Router, String, Vec<Uuid>)> {
    let tenant = TenantId::new();
    let session = SessionId::new();
    let store = Arc::new(Directory::default());
    let mut ids = Vec::new();
    for _ in 0..2 {
        let approval = pending_approval(tenant.clone(), session.clone())?;
        ids.push(approval.approval_id);
        store.approvals.upsert(approval)?;
    }
    ids.sort();
    let mut expired = pending_approval(tenant.clone(), session.clone())?;
    expired.state = browserd_policy::ApprovalState::Expired;
    store.approvals.upsert(expired)?;
    store
        .approvals
        .upsert(pending_approval(tenant.clone(), SessionId::new())?)?;
    store
        .approvals
        .upsert(pending_approval(TenantId::new(), session.clone())?)?;
    let application = app(store, principal_for_tenant(tenant, &["approval:read"])?);
    Ok((application, session.to_string(), ids))
}

#[tokio::test]
#[ignore = "requires Python 3.11+ and Node 22.18+ in the fast validation tier"]
async fn approval_pages_keep_session_state_and_tenant_boundaries() -> TestResult {
    let (application, session, ids) = approval_directory()?;
    for sdk in CLIENTS {
        let (items, sent) = exercise(
            sdk,
            "approvals",
            application.clone(),
            std::slice::from_ref(&session),
        )
        .await?;
        assert_eq!(sent.len(), 2, "{sdk}: {sent:?}");
        assert_eq!(items.as_array().unwrap().len(), ids.len());
        for (index, id) in ids.iter().enumerate() {
            let item = &items[index];
            assert_eq!(item["id"], id.to_string());
            assert_eq!(item["session_id"], session);
            assert_eq!(item["state"], "pending");
            assert_eq!(item["summary"]["action_kind"], "fill_secret");
            assert!(item["summary"].get("payload").is_none());
        }
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires Python 3.11+ and Node 22.18+ in the fast validation tier"]
async fn changed_approval_filter_surfaces_the_server_error_without_retry() -> TestResult {
    let (application, session, _) = approval_directory()?;
    for sdk in CLIENTS {
        let (error, sent) = exercise(
            sdk,
            "changed-filter",
            application.clone(),
            std::slice::from_ref(&session),
        )
        .await?;
        assert_eq!(sent.len(), 2, "{sdk}: {sent:?}");
        assert_eq!(error["status"], 400);
        assert_eq!(error["code"], "invalid_request");
        assert_eq!(error["retryable"], false);
        assert_eq!(error["request_id"], sent[1].request_id);
        Uuid::parse_str(error["trace_id"].as_str().unwrap())?;
    }
    Ok(())
}

fn repeated_artifact() -> Arc<ArtifactListService> {
    Arc::new(ArtifactListService {
        requests: Mutex::new(Vec::new()),
        artifact: ArtifactId::new(),
        display_filename: Some("첨부 문서.txt".to_owned()),
    })
}

#[tokio::test]
#[ignore = "requires Python 3.11+ and Node 22.18+ in the fast validation tier"]
async fn repeated_artifact_cursor_does_not_yield_a_duplicate() -> TestResult {
    for sdk in CLIENTS {
        let service = repeated_artifact();
        let session = SessionId::new();
        let application = app(service.clone(), principal(&["artifact:read"])?);
        let (items, sent) =
            exercise(sdk, "artifacts-cycle", application, &[session.to_string()]).await?;
        assert_eq!(sent.len(), 2, "{sdk}: {sent:?}");
        assert_eq!(items[0]["id"], service.artifact.to_string());
        assert_eq!(items[0]["display_filename"], "첨부 문서.txt");
        assert!(items[0].get("source_origin").is_none());
        assert_eq!(items[1], "repeated pagination cursor");
        assert_eq!(items[2], sent[1].request_id);
        let requests = service.requests.lock().unwrap();
        assert_eq!(requests[0].after, None);
        assert_eq!(requests[1].after.as_ref(), Some(&service.artifact));
        assert!(
            requests
                .iter()
                .all(|r| r.limit == 1 && r.session_id == session)
        );
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires Python 3.11+ and Node 22.18+ in the fast validation tier"]
async fn dropping_or_aborting_an_iterator_does_not_prefetch() -> TestResult {
    for sdk in CLIENTS {
        let service = repeated_artifact();
        let application = app(service.clone(), principal(&["artifact:read"])?);
        let (item, sent) = exercise(
            sdk,
            "artifacts-stop",
            application,
            &[SessionId::new().to_string()],
        )
        .await?;
        assert_eq!(sent.len(), 1, "{sdk}: {sent:?}");
        assert_eq!(item["id"], service.artifact.to_string());
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires Python 3.11+ and Node 22.18+ in the fast validation tier"]
async fn download_preserves_binary_chunks_and_surfaces_consumed_token() -> TestResult {
    for sdk in CLIENTS {
        let application = browserd_http::router_with_artifacts(
            HttpConfig::default(),
            Arc::new(InMemoryApiService::default()),
            Arc::new(StaticAuth {
                principal: principal(&["artifact:read"])?,
            }),
            Arc::new(RejectViewer),
            Arc::new(StaticReadiness(true)),
            Some(Arc::new(DownloadFixture {
                size_bytes: 4,
                chunks: vec![vec![0, 255], vec![128, 1]],
                read_error: false,
                consumed: AtomicBool::new(false),
                aborted: Arc::new(AtomicBool::new(false)),
            })),
        );
        let args = [SessionId::new().to_string(), ArtifactId::new().to_string()];
        let (result, sent) = exercise(sdk, "download", application, &args).await?;
        assert_eq!(sent.len(), 2, "{sdk}: {sent:?}");
        assert_eq!(result, json!([[0, 255, 128, 1], 404, false]));
        assert!(sent.iter().all(|r| r.uri.query().is_none()));
    }
    Ok(())
}

fn event_directory() -> TestResult<(axum::Router, [Uuid; 3])> {
    let tenant = TenantId::new();
    let store = Arc::new(Directory::default());
    let publish = |owner| {
        store
            .events
            .publish(
                owner,
                EventKind::OperationStateChanged,
                EventResource::Operation(OperationId::new()),
                Utc::now(),
            )
            .map(|e| e.event_id())
    };
    let ids = [
        publish(tenant.clone())?,
        publish(TenantId::new())?,
        publish(tenant.clone())?,
    ];
    let application = app(store, principal_for_tenant(tenant, &["events:read"])?);
    Ok((application, ids))
}

#[tokio::test]
#[ignore = "requires Python 3.11+ and Node 22.18+ in the fast validation tier"]
async fn event_polls_advance_the_last_event_id_across_tenant_scoped_pages() -> TestResult {
    let (application, [first, _, last]) = event_directory()?;
    for sdk in CLIENTS {
        let (items, sent) = exercise(sdk, "events", application.clone(), &[]).await?;
        assert_eq!(sent.len(), 3, "{sdk}: {sent:?}");
        assert_eq!(items.as_array().unwrap().len(), 2);
        assert_eq!(items[0]["event_id"], first.to_string());
        assert_eq!(items[1]["event_id"], last.to_string());
        assert_eq!(items[0]["kind"], "operation.state_changed");
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires Python 3.11+ and Node 22.18+ in the fast validation tier"]
async fn foreign_event_cursor_reports_a_gap_and_our_latest_cursor() -> TestResult {
    let (application, [_, foreign, last]) = event_directory()?;
    for sdk in CLIENTS {
        let (cursor, sent) = exercise(
            sdk,
            "event-gap",
            application.clone(),
            &[foreign.to_string()],
        )
        .await?;
        assert_eq!(sent.len(), 1, "{sdk}: {sent:?}");
        assert_eq!(cursor, last.to_string());
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires Python 3.11+ and Node 22.18+ in the fast validation tier"]
async fn action_reads_distinguish_live_json_null_missing_results_and_failure_reasons() -> TestResult
{
    let success = |bytes| {
        action_snapshot_with_result(
            ActionId::new(),
            TerminalDetail::Succeeded(ResultDigest::new([9; 32])),
            bytes,
        )
    };
    let actions = vec![
        success(Some(br#"{"value":[true,0,"complete"]}"#.to_vec()))?,
        success(Some(b"null".to_vec()))?,
        success(None)?,
        terminal_action_snapshot(
            ActionId::new(),
            TerminalDetail::FailedKnown(KnownFailureReason::ResultTooLarge),
        )?,
        terminal_action_snapshot(
            ActionId::new(),
            TerminalDetail::OutcomeUnknown(OutcomeUnknownReason::WorkerLost),
        )?,
    ];
    let mut args = vec![SessionId::new().to_string()];
    args.extend(actions.iter().map(|a| a.action_id().to_string()));
    let service = Arc::new(Directory {
        actions,
        ..Directory::default()
    });
    for sdk in CLIENTS {
        let application = app(service.clone(), principal(&["session:read"])?);
        let (items, sent) = exercise(sdk, "actions", application, &args).await?;
        assert_eq!(sent.len(), 5, "{sdk}: {sent:?}");
        for (index, id) in args[1..].iter().enumerate() {
            assert_eq!(items[index]["action_id"], id.as_str());
            assert_eq!(items[index]["session_sequence"], 42);
        }
        assert_eq!(items[0]["status"], "succeeded");
        assert_eq!(items[0]["result"], json!({"value": [true, 0, "complete"]}));
        assert_eq!(items[1].get("result"), Some(&Value::Null));
        assert!(items[2].get("result").is_none());
        assert_eq!(items[3]["status"], "failed_known");
        assert_eq!(items[3]["reason"], "result_too_large");
        assert_eq!(items[4]["status"], "outcome_unknown");
        assert_eq!(items[4]["reason"], "worker_lost");
        assert_eq!(items[4]["retryable"], false);
    }
    Ok(())
}
