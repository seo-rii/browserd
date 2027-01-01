#![allow(clippy::expect_used, clippy::unwrap_used)]

#[path = "support/action_wait.rs"]
mod action_wait;
#[path = "support/safety.rs"]
mod safety;
#[path = "support/sdk_loopback.rs"]
mod sdk_loopback;
#[path = "support/webhooks.rs"]
mod webhooks;

use std::collections::BTreeSet;
use std::error::Error;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use browserd_actions::{
    ActionKind, ActionSequence, ActionSnapshot, ActionSnapshotFacts, CanonicalRequestHash,
    IdempotencyKey, KnownFailureReason, OutcomeUnknownReason, ResultDigest, TerminalDetail,
};
use browserd_api::{
    ApiEnvelope, ApiError, ApiRequest, ApiResponse, ApiService, InMemoryApiService,
};
use browserd_artifacts::{ArtifactKey, DownloadToken, OneTimeDownloadTokenRegistry};
use browserd_auth::{
    AuthConfig, AuthenticatedPrincipal, RevocationRegistry, ServiceClaims, ServiceTokenSigner,
    ServiceTokenVerifier, VerificationKeySet,
};
use browserd_core::{
    ActionId, ActionState, ErrorCode, PlacementFence, PrincipalId, SessionId, TenantId,
};
use browserd_http::{
    AuthenticationError, Authenticator, ConsumedViewerGrant, HttpConfig, Readiness,
    ViewerAttachError, ViewerGateError, ViewerTransport, router,
};
use browserd_viewer::{TicketPolicy, TicketRegistry, ViewerScopes, ViewerTicket};
use chrono::{Duration as ChronoDuration, Utc};
use http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use jsonwebtoken::Algorithm;
use tower::ServiceExt;
use uuid::Uuid;

#[derive(Clone)]
struct StaticAuth {
    principal: AuthenticatedPrincipal,
}

struct DownloadFixture {
    size_bytes: u64,
    chunks: Vec<Vec<u8>>,
    read_error: bool,
    consumed: AtomicBool,
    aborted: Arc<AtomicBool>,
}

struct DownloadChunks {
    read_error: bool,
    chunks: std::collections::VecDeque<Vec<u8>>,
    aborted: Arc<AtomicBool>,
}

#[async_trait]
impl browserd_http::ArtifactBody for DownloadChunks {
    async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, ApiError> {
        if self.read_error {
            return Err(ApiError::invalid_request("read failed"));
        }
        Ok(self.chunks.pop_front())
    }
    fn abort(&mut self) {
        self.aborted.store(true, Ordering::SeqCst);
    }
}

#[async_trait]
impl browserd_http::ArtifactTransport for DownloadFixture {
    fn present_token(&self, _token: &DownloadToken) -> Option<String> {
        None
    }
    async fn consume(
        &self,
        _principal: &AuthenticatedPrincipal,
        _session: &SessionId,
        _artifact: &browserd_core::ArtifactId,
        _secret: &str,
    ) -> Result<browserd_http::ArtifactDownloadBody, ApiError> {
        if self.consumed.swap(true, Ordering::SeqCst) {
            return Err(ApiError::invalid_request("consumed"));
        }
        Ok(browserd_http::ArtifactDownloadBody {
            size_bytes: self.size_bytes,
            stream: Box::new(DownloadChunks {
                chunks: self.chunks.clone().into(),
                read_error: self.read_error,
                aborted: Arc::clone(&self.aborted),
            }),
        })
    }
}

#[tokio::test]
async fn artifact_content_stream_keeps_admission_and_uses_fixed_safe_headers()
-> Result<(), Box<dyn Error>> {
    let fixture = Arc::new(DownloadFixture {
        size_bytes: 5,
        chunks: vec![b"he".to_vec(), b"llo".to_vec()],
        read_error: false,
        consumed: AtomicBool::new(false),
        aborted: Arc::new(AtomicBool::new(false)),
    });
    let app = browserd_http::router_with_artifacts(
        HttpConfig::default().with_admission_limits(1, 1, 1)?,
        Arc::new(InMemoryApiService::default()),
        Arc::new(StaticAuth {
            principal: principal(&["artifact:read"])?,
        }),
        Arc::new(RejectViewer),
        Arc::new(StaticReadiness(true)),
        Some(fixture.clone()),
    );
    let path = format!(
        "/v1/sessions/{}/artifacts/{}/content",
        SessionId::new(),
        browserd_core::ArtifactId::new()
    );
    let request = || {
        Request::builder()
            .uri(&path)
            .header("authorization", "Bearer valid")
            .header("x-browserd-download-token", "a".repeat(64))
            .body(Body::empty())
    };
    let response = app.clone().oneshot(request()?).await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()["content-type"],
        "application/octet-stream"
    );
    assert_eq!(
        response.headers()["content-disposition"],
        "attachment; filename=\"artifact.bin\""
    );
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_eq!(response.headers()["x-content-type-options"], "nosniff");
    assert_eq!(
        app.clone().oneshot(request()?).await?.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        response.into_body().collect().await?.to_bytes().as_ref(),
        b"hello"
    );
    assert!(fixture.aborted.load(Ordering::SeqCst));
    assert_eq!(
        app.oneshot(request()?).await?.status(),
        StatusCode::NOT_FOUND
    );
    Ok(())
}

#[tokio::test]
async fn zero_length_download_verifies_eof_before_committing_http_success()
-> Result<(), Box<dyn Error>> {
    let path = format!(
        "/v1/sessions/{}/artifacts/{}/content",
        SessionId::new(),
        browserd_core::ArtifactId::new()
    );
    for (chunks, read_error, status) in [
        (vec![vec![1]], false, StatusCode::NOT_FOUND),
        (vec![], true, StatusCode::NOT_FOUND),
        (vec![], false, StatusCode::OK),
    ] {
        let fixture = Arc::new(DownloadFixture {
            size_bytes: 0,
            chunks,
            read_error,
            consumed: AtomicBool::new(false),
            aborted: Arc::new(AtomicBool::new(false)),
        });
        let app = browserd_http::router_with_artifacts(
            HttpConfig::default(),
            Arc::new(InMemoryApiService::default()),
            Arc::new(StaticAuth {
                principal: principal(&["artifact:read"])?,
            }),
            Arc::new(RejectViewer),
            Arc::new(StaticReadiness(true)),
            Some(fixture.clone()),
        );
        let request = Request::builder()
            .uri(&path)
            .header("authorization", "Bearer valid")
            .header("x-browserd-download-token", "a".repeat(64))
            .body(Body::empty())?;
        let response = app.oneshot(request).await?;
        assert_eq!(response.status(), status);
        if status == StatusCode::OK {
            assert_eq!(response.headers()["content-length"], "0");
        }
        assert!(fixture.aborted.load(Ordering::SeqCst));
    }
    Ok(())
}

#[tokio::test]
async fn artifact_scope_and_duplicate_token_reject_before_consuming_and_drop_aborts()
-> Result<(), Box<dyn Error>> {
    let fixture = Arc::new(DownloadFixture {
        size_bytes: 5,
        chunks: vec![b"he".to_vec(), b"llo".to_vec()],
        read_error: false,
        consumed: AtomicBool::new(false),
        aborted: Arc::new(AtomicBool::new(false)),
    });
    let path = format!(
        "/v1/sessions/{}/artifacts/{}/content",
        SessionId::new(),
        browserd_core::ArtifactId::new()
    );
    for (scopes, duplicate, expected) in [
        (&[][..], false, StatusCode::FORBIDDEN),
        (&["artifact:read"][..], true, StatusCode::BAD_REQUEST),
    ] {
        let app = browserd_http::router_with_artifacts(
            HttpConfig::default(),
            Arc::new(InMemoryApiService::default()),
            Arc::new(StaticAuth {
                principal: principal(scopes)?,
            }),
            Arc::new(RejectViewer),
            Arc::new(StaticReadiness(true)),
            Some(fixture.clone()),
        );
        let mut request = Request::builder()
            .uri(&path)
            .header("authorization", "Bearer valid")
            .header("x-browserd-download-token", "a".repeat(64));
        if duplicate {
            request = request.header("x-browserd-download-token", "b".repeat(64));
        }
        assert_eq!(
            app.oneshot(request.body(Body::empty())?).await?.status(),
            expected
        );
        assert!(!fixture.consumed.load(Ordering::SeqCst));
    }
    let app = browserd_http::router_with_artifacts(
        HttpConfig::default(),
        Arc::new(InMemoryApiService::default()),
        Arc::new(StaticAuth {
            principal: principal(&["artifact:read"])?,
        }),
        Arc::new(RejectViewer),
        Arc::new(StaticReadiness(true)),
        Some(fixture.clone()),
    );
    let response = app
        .oneshot(
            Request::builder()
                .uri(&path)
                .header("authorization", "Bearer valid")
                .header("x-browserd-download-token", "a".repeat(64))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::OK);
    drop(response);
    assert!(fixture.aborted.load(Ordering::SeqCst));
    Ok(())
}

impl Authenticator for StaticAuth {
    fn authenticate(&self, bearer: &str) -> Result<AuthenticatedPrincipal, AuthenticationError> {
        if bearer == "valid" {
            Ok(self.principal.clone())
        } else {
            Err(AuthenticationError)
        }
    }
}

#[derive(Default)]
struct RejectViewer;

fn viewer_grant(
    session_id: &SessionId,
    origin: &str,
) -> Result<ConsumedViewerGrant, ViewerGateError> {
    let tenant_id = TenantId::new();
    let registry = TicketRegistry::new(
        TicketPolicy::new(Duration::from_secs(30), [origin])
            .map_err(|_| ViewerGateError::TicketDenied)?,
    );
    let ticket = registry
        .issue(
            tenant_id.clone(),
            session_id.clone(),
            1,
            ViewerScopes::new(true, false, false),
            1_000,
            Duration::from_secs(10),
        )
        .map_err(|_| ViewerGateError::TicketDenied)?;
    let connection = registry
        .consume(&ticket, &tenant_id, session_id, 1, origin, 1_001)
        .map_err(|_| ViewerGateError::TicketDenied)?;
    ConsumedViewerGrant::new(connection, PlacementFence::new(1, 1, 1))
}

#[async_trait]
impl ViewerTransport for RejectViewer {
    async fn consume_ticket(
        &self,
        session_id: &SessionId,
        origin: &str,
        ticket: &str,
    ) -> Result<ConsumedViewerGrant, ViewerGateError> {
        if origin != "https://console.example" {
            return Err(ViewerGateError::OriginDenied);
        }
        if ticket != "valid-ticket" {
            return Err(ViewerGateError::TicketDenied);
        }
        viewer_grant(session_id, origin)
    }

    async fn attach(
        &self,
        _grant: ConsumedViewerGrant,
    ) -> Result<Box<dyn browserd_http::AttachedViewer>, ViewerAttachError> {
        Err(ViewerAttachError::BackendUnavailable)
    }
}

struct StaticReadiness(bool);

impl Readiness for StaticReadiness {
    fn ready(&self) -> bool {
        self.0
    }
}

struct CountingViewer {
    consumed: Arc<AtomicBool>,
}

#[async_trait]
impl ViewerTransport for CountingViewer {
    async fn consume_ticket(
        &self,
        session_id: &SessionId,
        origin: &str,
        _ticket: &str,
    ) -> Result<ConsumedViewerGrant, ViewerGateError> {
        self.consumed.store(true, Ordering::SeqCst);
        viewer_grant(session_id, origin)
    }

    async fn attach(
        &self,
        _grant: ConsumedViewerGrant,
    ) -> Result<Box<dyn browserd_http::AttachedViewer>, ViewerAttachError> {
        Err(ViewerAttachError::BackendUnavailable)
    }
}

struct ErrorService(ErrorCode);

#[tokio::test]
async fn query_all_http_preserves_frame_paths_and_rejects_invalid_routes_before_service()
-> Result<(), Box<dyn Error>> {
    #[derive(Default)]
    struct QueryService(Mutex<Vec<Vec<String>>>);
    impl ApiService for QueryService {
        fn execute(
            &self,
            principal: &AuthenticatedPrincipal,
            request: ApiRequest,
        ) -> Result<ApiResponse, ApiError> {
            request.authorize(principal)?;
            request.validate()?;
            if let ApiRequest::SubmitAction(command) = request
                && let browserd_api::ActionPayload::QueryAll { frame_path, .. } =
                    command.body.action
            {
                self.0.lock().expect("paths").push(frame_path);
            }
            Err(ApiError::new(ErrorCode::Internal, "query reached fixture"))
        }
    }
    let service = Arc::new(QueryService::default());
    let uri = format!("/v1/sessions/{}/actions", SessionId::new());
    let body = |path: Option<serde_json::Value>| {
        let mut body = serde_json::json!({
            "page_id":browserd_core::PageId::new(),"if_session_incarnation":1,"execution_timeout_ms":30000,
            "action":{"type":"query_all","selector":"input"},
        });
        if let Some(path) = path {
            body["action"]["frame_path"] = path;
        }
        body
    };
    for (scopes, path, expected) in [
        (vec!["browser:act"], None, StatusCode::INTERNAL_SERVER_ERROR),
        (
            vec!["browser:act"],
            Some(serde_json::json!([])),
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
        (
            vec!["browser:act"],
            Some(serde_json::json!(["iframe#outer", "iframe#inner"])),
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
        (
            vec!["session:read"],
            Some(serde_json::json!(["iframe"])),
            StatusCode::FORBIDDEN,
        ),
        (
            vec!["browser:act"],
            Some(serde_json::json!(vec!["iframe"; 9])),
            StatusCode::BAD_REQUEST,
        ),
        (
            vec!["browser:act"],
            Some(serde_json::json!(vec!["a".repeat(8192); 5])),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let response = app(service.clone(), principal(&scopes)?)
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(&uri)
                    .header("authorization", "Bearer valid")
                    .header("content-type", "application/json")
                    .header("idempotency-key", Uuid::new_v4().to_string())
                    .body(Body::from(body(path).to_string()))?,
            )
            .await?;
        assert_eq!(response.status(), expected);
    }
    assert_eq!(
        *service.0.lock().expect("paths"),
        vec![
            Vec::<String>::new(),
            vec![],
            vec!["iframe#outer".to_owned(), "iframe#inner".to_owned()],
        ]
    );
    Ok(())
}

#[tokio::test]
async fn fill_secret_http_requires_both_scopes_and_a_reference_only_body()
-> Result<(), Box<dyn Error>> {
    let body = serde_json::json!({
        "page_id":browserd_core::PageId::new(), "if_session_incarnation":1, "execution_timeout_ms":30000,
        "action":{"type":"fill_secret", "node_ref":"0000000000000001", "secret_ref":"credential.login"}
    });
    let uri = format!("/v1/sessions/{}/actions", SessionId::new());
    for (scopes, expected) in [
        (vec!["browser:act"], StatusCode::FORBIDDEN),
        (vec!["secret:use"], StatusCode::FORBIDDEN),
        (
            vec!["browser:act", "secret:use"],
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
    ] {
        let response = app(
            Arc::new(ErrorService(ErrorCode::Internal)),
            principal(&scopes)?,
        )
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(&uri)
                .header("authorization", "Bearer valid")
                .header("content-type", "application/json")
                .header("idempotency-key", Uuid::new_v4().to_string())
                .body(Body::from(body.to_string()))?,
        )
        .await?;
        assert_eq!(response.status(), expected);
    }
    let mut plaintext = body.clone();
    plaintext["action"]["value"] = serde_json::json!("synthetic-plaintext-not-a-secret");
    let mut invalid_ref = body.clone();
    invalid_ref["action"]["secret_ref"] = serde_json::json!(" invalid ");
    let mut missing_ref = body;
    missing_ref["action"]
        .as_object_mut()
        .ok_or("action object")?
        .remove("secret_ref");
    for invalid in [plaintext, invalid_ref, missing_ref] {
        let response = app(
            Arc::new(ErrorService(ErrorCode::Internal)),
            principal(&["browser:act", "secret:use"])?,
        )
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(&uri)
                .header("authorization", "Bearer valid")
                .header("content-type", "application/json")
                .header("idempotency-key", Uuid::new_v4().to_string())
                .body(Body::from(invalid.to_string()))?,
        )
        .await?;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    Ok(())
}

#[tokio::test]
async fn set_files_http_keeps_artifact_scope_and_rejects_duplicate_ids_or_paths()
-> Result<(), Box<dyn Error>> {
    let body = serde_json::json!({
        "page_id":browserd_core::PageId::new(), "if_session_incarnation":1, "execution_timeout_ms":30000,
        "action":{"type":"set_files", "node_ref":"0000000000000001", "artifact_ids":[browserd_core::ArtifactId::new()]}
    });
    let uri = format!("/v1/sessions/{}/actions", SessionId::new());
    for (scopes, expected) in [
        (vec!["browser:act"], StatusCode::FORBIDDEN),
        (vec!["artifact:read"], StatusCode::FORBIDDEN),
        (
            vec!["browser:act", "artifact:read"],
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
    ] {
        let response = app(
            Arc::new(ErrorService(ErrorCode::Internal)),
            principal(&scopes)?,
        )
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(&uri)
                .header("authorization", "Bearer valid")
                .header("content-type", "application/json")
                .header("idempotency-key", Uuid::new_v4().to_string())
                .body(Body::from(body.to_string()))?,
        )
        .await?;
        assert_eq!(response.status(), expected);
    }
    let mut duplicate = body.clone();
    let id = duplicate["action"]["artifact_ids"][0].clone();
    duplicate["action"]["artifact_ids"] = serde_json::json!([id.clone(), id]);
    let mut path = body.clone();
    path["action"]["paths"] = serde_json::json!(["/tmp/file"]);
    let mut invalid_id = body;
    invalid_id["action"]["artifact_ids"] = serde_json::json!(["/tmp/file"]);
    for invalid in [duplicate, path, invalid_id] {
        let response = app(
            Arc::new(ErrorService(ErrorCode::Internal)),
            principal(&["browser:act", "artifact:read"])?,
        )
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(&uri)
                .header("authorization", "Bearer valid")
                .header("content-type", "application/json")
                .header("idempotency-key", Uuid::new_v4().to_string())
                .body(Body::from(invalid.to_string()))?,
        )
        .await?;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    Ok(())
}

#[tokio::test]
async fn artifact_upload_http_validates_filename_before_service_dispatch()
-> Result<(), Box<dyn Error>> {
    for (name, expected) in [
        ("첨부 문서.txt", StatusCode::INTERNAL_SERVER_ERROR),
        ("../file", StatusCode::BAD_REQUEST),
        ("a\\b", StatusCode::BAD_REQUEST),
        (".", StatusCode::BAD_REQUEST),
        ("..", StatusCode::BAD_REQUEST),
    ] {
        let response = app(Arc::new(ErrorService(ErrorCode::Internal)), principal(&["artifact:upload"])?)
            .oneshot(Request::builder().method(Method::POST).uri(format!("/v1/sessions/{}/artifacts/uploads", SessionId::new()))
                .header("authorization", "Bearer valid").header("content-type", "application/json")
                .body(Body::from(serde_json::json!({"display_filename":name,"declared_content_type":"text/plain","expected_size_bytes":1,"data_base64":"YQ=="}).to_string()))?).await?;
        assert_eq!(response.status(), expected);
    }
    Ok(())
}

impl ApiService for ErrorService {
    fn execute(
        &self,
        principal: &AuthenticatedPrincipal,
        request: ApiRequest,
    ) -> Result<ApiResponse, ApiError> {
        request.authorize(principal)?;
        request.validate()?;
        Err(ApiError::new(self.0, "sensitive backend detail"))
    }
}

struct ActionSnapshotService(ActionSnapshot);

impl ApiService for ActionSnapshotService {
    fn execute(
        &self,
        principal: &AuthenticatedPrincipal,
        request: ApiRequest,
    ) -> Result<ApiResponse, ApiError> {
        request.authorize(principal)?;
        request.validate()?;
        Ok(ApiResponse::Action(ApiEnvelope::new(self.0.clone())))
    }
}

fn terminal_action_snapshot(
    action_id: ActionId,
    terminal_detail: TerminalDetail,
) -> Result<ActionSnapshot, Box<dyn Error>> {
    action_snapshot_with_result(action_id, terminal_detail, None)
}

fn action_snapshot_with_result(
    action_id: ActionId,
    terminal_detail: TerminalDetail,
    result_content: Option<Vec<u8>>,
) -> Result<ActionSnapshot, Box<dyn Error>> {
    Ok(ActionSnapshot::from_facts(ActionSnapshotFacts {
        action_id,
        action_sequence: ActionSequence::new(42),
        idempotency_key: IdempotencyKey::new(Uuid::new_v4().to_string()),
        canonical_request_hash: CanonicalRequestHash::new([7; 32]),
        kind: ActionKind::Mutating,
        state: terminal_detail.state(),
        dispatch_acknowledged: false,
        approval_decision: None,
        terminal_detail: Some(terminal_detail),
        resolution: None,
        result_content,
    })?)
}

struct CapabilityService {
    viewer_ticket: ViewerTicket,
    download_token: DownloadToken,
}

impl ApiService for CapabilityService {
    fn execute(
        &self,
        principal: &AuthenticatedPrincipal,
        request: ApiRequest,
    ) -> Result<ApiResponse, ApiError> {
        request.authorize(principal)?;
        request.validate()?;
        match request {
            ApiRequest::IssueViewerTicket(_) => Ok(ApiResponse::ViewerTicket(ApiEnvelope::new(
                self.viewer_ticket.clone(),
            ))),
            ApiRequest::DownloadArtifact(_) => Ok(ApiResponse::ArtifactDownload(ApiEnvelope::new(
                self.download_token.clone(),
            ))),
            _ => Err(ApiError::new(ErrorCode::Internal, "unexpected request")),
        }
    }
}

struct CapabilityViewer {
    viewer_ticket: ViewerTicket,
    download_token: DownloadToken,
}

#[async_trait]
impl ViewerTransport for CapabilityViewer {
    async fn consume_ticket(
        &self,
        session_id: &SessionId,
        origin: &str,
        _ticket: &str,
    ) -> Result<ConsumedViewerGrant, ViewerGateError> {
        viewer_grant(session_id, origin)
    }

    async fn attach(
        &self,
        _grant: ConsumedViewerGrant,
    ) -> Result<Box<dyn browserd_http::AttachedViewer>, ViewerAttachError> {
        Err(ViewerAttachError::BackendUnavailable)
    }

    fn present_viewer_ticket(&self, ticket: &ViewerTicket) -> Option<String> {
        (ticket == &self.viewer_ticket).then(|| "viewer-capability".to_owned())
    }

    fn present_download_token(&self, token: &DownloadToken) -> Option<String> {
        (token == &self.download_token).then(|| "download-capability".to_owned())
    }
}

fn principal_for_tenant(
    tenant_id: TenantId,
    scopes: &[&str],
) -> Result<AuthenticatedPrincipal, Box<dyn Error>> {
    let secret = b"browserd-http-test-secret";
    let mut keys = VerificationKeySet::new();
    keys.insert_hmac("test", Algorithm::HS256, secret)?;
    let verifier = ServiceTokenVerifier::new(
        AuthConfig::new("issuer", "audience", [Algorithm::HS256], 0, false),
        keys,
        RevocationRegistry::new(),
    );
    let claims = ServiceClaims::new(
        "issuer",
        "audience",
        PrincipalId::new(),
        tenant_id,
        scopes
            .iter()
            .map(|scope| (*scope).to_owned())
            .collect::<BTreeSet<_>>(),
        Uuid::new_v4().to_string(),
        1,
        100,
        None,
    );
    let token = ServiceTokenSigner::new("test", Algorithm::HS256, secret).sign(&claims)?;
    Ok(verifier.verify_at(&token, None, 10)?)
}

fn principal(scopes: &[&str]) -> Result<AuthenticatedPrincipal, Box<dyn Error>> {
    principal_for_tenant(TenantId::new(), scopes)
}

fn app(service: Arc<dyn ApiService>, principal: AuthenticatedPrincipal) -> axum::Router {
    router(
        HttpConfig::default(),
        service,
        Arc::new(StaticAuth { principal }),
        Arc::new(RejectViewer),
        Arc::new(StaticReadiness(false)),
    )
}

async fn body_json(response: axum::response::Response) -> serde_json::Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

struct ArtifactListService {
    requests: Mutex<Vec<browserd_api::ArtifactListRequest>>,
    artifact: browserd_core::ArtifactId,
    display_filename: Option<String>,
}

impl ApiService for ArtifactListService {
    fn execute(
        &self,
        principal: &AuthenticatedPrincipal,
        request: ApiRequest,
    ) -> Result<ApiResponse, ApiError> {
        request.authorize(principal)?;
        request.validate()?;
        let session = match &request {
            ApiRequest::ListArtifacts(request) => &request.session_id,
            ApiRequest::GetArtifact(request) => &request.session_id,
            ApiRequest::UploadArtifact(request) => &request.session_id,
            _ => return Err(ApiError::invalid_request("unexpected artifact request")),
        };
        let artifact = browserd_api::ArtifactMetadata {
            key: ArtifactKey::new(
                principal.tenant_id().clone(),
                session.clone(),
                self.artifact.clone(),
            ),
            state: browserd_artifacts::ArtifactState::Available,
            checksum_sha256: Some([7; 32]),
            size_bytes: Some(4),
            content_type: Some("application/octet-stream".to_owned()),
            source_origin: Some("/profile/private/download-path".to_owned()),
            display_filename: self.display_filename.clone(),
        };
        match request {
            ApiRequest::ListArtifacts(request) => {
                self.requests.lock().unwrap().push(request);
                Ok(ApiResponse::Artifacts(ApiEnvelope::new(
                    browserd_api::ArtifactListPage {
                        items: vec![artifact],
                        next_cursor: Some(self.artifact.clone()),
                    },
                )))
            }
            ApiRequest::GetArtifact(_) => Ok(ApiResponse::Artifact(ApiEnvelope::new(artifact))),
            ApiRequest::UploadArtifact(_) => {
                Ok(ApiResponse::ArtifactUpload(ApiEnvelope::new(artifact)))
            }
            _ => Err(ApiError::invalid_request("unexpected artifact request")),
        }
    }
}

#[tokio::test]
async fn artifact_discovery_route_preserves_defaults_cursor_and_safe_metadata()
-> Result<(), Box<dyn Error>> {
    let service = Arc::new(ArtifactListService {
        requests: Mutex::new(Vec::new()),
        artifact: browserd_core::ArtifactId::new(),
        display_filename: Some("첨부 문서.txt".to_owned()),
    });
    let session = SessionId::new();
    let cursor = browserd_core::ArtifactId::new();
    let app = app(service.clone(), principal(&["artifact:read"])?);
    for suffix in [String::new(), format!("?after={cursor}&limit=2")] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/sessions/{session}/artifacts{suffix}"))
                    .header("authorization", "Bearer valid")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(
            body["data"]["artifacts"][0],
            serde_json::json!({
                "id":service.artifact.to_string(), "state":"available", "size_bytes":4,
                "content_type":"application/octet-stream", "display_filename":"첨부 문서.txt"
            })
        );
        assert_eq!(body["data"]["next_cursor"], service.artifact.to_string());
        assert!(!body.to_string().contains("/profile/private"));
    }
    let requests = service.requests.lock().unwrap();
    assert_eq!(requests[0].session_id, session);
    assert_eq!(requests[0].after, None);
    assert_eq!(requests[0].limit, 50);
    assert_eq!(requests[1].after.as_ref(), Some(&cursor));
    assert_eq!(requests[1].limit, 2);
    Ok(())
}

#[tokio::test]
async fn artifact_responses_expose_only_optional_bounded_display_basenames()
-> Result<(), Box<dyn Error>> {
    let cases = [
        (None, true),
        (Some("첨부 문서.txt".to_owned()), true),
        (Some("한".repeat(85)), true),
        (Some("a".repeat(255)), true),
        (Some(format!("{}a", "한".repeat(85))), false),
        (Some("a".repeat(256)), false),
        (Some(String::new()), false),
        (Some(".".to_owned()), false),
        (Some("..".to_owned()), false),
        (Some("../private/file".to_owned()), false),
        (Some("private\\file".to_owned()), false),
        (Some("name\r\nheader".to_owned()), false),
        (Some("name\u{7f}".to_owned()), false),
    ];
    for (name, valid) in cases {
        let artifact = browserd_core::ArtifactId::new();
        let service = Arc::new(ArtifactListService {
            requests: Mutex::new(Vec::new()),
            artifact: artifact.clone(),
            display_filename: name.clone(),
        });
        let session = SessionId::new();
        let app = app(service, principal(&["artifact:read", "artifact:upload"])?);
        for (method, suffix) in [
            (Method::GET, String::new()),
            (Method::GET, format!("/{artifact}")),
            (Method::POST, "/uploads".to_owned()),
        ] {
            let upload = method == Method::POST;
            let request_body = if upload {
                Body::from(
                    serde_json::json!({"display_filename":"input.txt","expected_size_bytes":1,"data_base64":"YQ=="})
                        .to_string(),
                )
            } else {
                Body::empty()
            };
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(format!("/v1/sessions/{session}/artifacts{suffix}"))
                        .header("authorization", "Bearer valid")
                        .header("content-type", "application/json")
                        .body(request_body)?,
                )
                .await?;
            let expected_status = if !valid {
                StatusCode::INTERNAL_SERVER_ERROR
            } else if upload {
                StatusCode::CREATED
            } else {
                StatusCode::OK
            };
            assert_eq!(response.status(), expected_status, "{suffix}, {name:?}");
            let body = body_json(response).await;
            assert!(!body.to_string().contains("/profile/private"));
            if valid {
                let metadata = if suffix.is_empty() {
                    &body["data"]["artifacts"][0]
                } else {
                    &body["data"]["artifact"]
                };
                assert_eq!(metadata["display_filename"], serde_json::json!(name));
                assert_eq!(metadata["id"], artifact.to_string());
            } else {
                assert!(body.get("data").is_none());
                assert!(!body.to_string().contains("display_filename"));
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn artifact_discovery_rejects_unknown_duplicate_malformed_and_out_of_bounds_queries()
-> Result<(), Box<dyn Error>> {
    let service = Arc::new(ArtifactListService {
        requests: Mutex::new(Vec::new()),
        artifact: browserd_core::ArtifactId::new(),
        display_filename: None,
    });
    let session = SessionId::new();
    let cursor = browserd_core::ArtifactId::new();
    let app = app(service.clone(), principal(&["artifact:read"])?);
    for query in [
        "unknown=1".to_owned(),
        "limit=1&limit=2".to_owned(),
        "limit=2&%6cimit=3".to_owned(),
        format!("after={cursor}&after={cursor}"),
        "after=not-an-artifact".to_owned(),
        "after=".to_owned(),
        "limit=0".to_owned(),
        "limit=101".to_owned(),
        "limit=-1".to_owned(),
        "limit=invalid".to_owned(),
        "after=%zz".to_owned(),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/sessions/{session}/artifacts?{query}"))
                    .header("authorization", "Bearer valid")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "query {query}");
    }
    assert!(service.requests.lock().unwrap().is_empty());
    Ok(())
}

#[tokio::test]
async fn artifact_discovery_requires_artifact_read_scope() -> Result<(), Box<dyn Error>> {
    let service = Arc::new(ArtifactListService {
        requests: Mutex::new(Vec::new()),
        artifact: browserd_core::ArtifactId::new(),
        display_filename: None,
    });
    let response = app(service.clone(), principal(&["session:read"])?)
        .oneshot(
            Request::builder()
                .uri(format!("/v1/sessions/{}/artifacts", SessionId::new()))
                .header("authorization", "Bearer valid")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(service.requests.lock().unwrap().is_empty());
    Ok(())
}

#[tokio::test]
async fn health_request_ids_and_fail_closed_readiness_are_exposed() -> Result<(), Box<dyn Error>> {
    let app = app(Arc::new(InMemoryApiService::default()), principal(&[])?);
    let live = app
        .clone()
        .oneshot(Request::builder().uri("/health/live").body(Body::empty())?)
        .await?;
    assert_eq!(live.status(), StatusCode::OK);
    assert!(live.headers().contains_key("x-request-id"));

    let ready = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health/ready")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(ready.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(body_json(ready).await.get("trace_id").is_some());

    let response = app
        .oneshot(
            Request::builder()
                .uri("/v1/sessions")
                .header("authorization", "Bearer invalid")
                .header("x-request-id", "caller-request-7")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(response.headers()["x-request-id"], "caller-request-7");
    let json = body_json(response).await;
    assert_eq!(json["error"]["message"], "request failed");
    assert!(json.get("trace_id").is_some());
    assert_eq!(json["error"]["trace_id"], json["trace_id"]);
    assert!(json["error"]["retryable"].is_boolean());
    assert!(json["error"]["details"].is_object());
    Ok(())
}

#[tokio::test]
async fn create_session_is_strict_bounded_and_returns_202() -> Result<(), Box<dyn Error>> {
    let app = app(
        Arc::new(InMemoryApiService::default()),
        principal(&["session:create"])?,
    );
    let valid = include_str!("../../browserd-api/tests/session_create_fixture.json");
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/sessions")
                .header("authorization", "Bearer valid")
                .header("content-type", "application/json")
                .header("idempotency-key", Uuid::new_v4().to_string())
                .body(Body::from(valid))?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert!(body_json(response).await.get("trace_id").is_some());

    let malformed = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/sessions")
                .header("authorization", "Bearer valid")
                .header("content-type", "application/json")
                .header("idempotency-key", Uuid::new_v4().to_string())
                .body(Body::from(r#"{"unknown":true}"#))?,
        )
        .await?;
    assert_eq!(malformed.status(), StatusCode::BAD_REQUEST);

    let oversized = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/sessions")
                .header("authorization", "Bearer valid")
                .header("content-type", "application/json")
                .header("idempotency-key", Uuid::new_v4().to_string())
                .body(Body::from(vec![b'x'; 70_000]))?,
        )
        .await?;
    assert_eq!(oversized.status(), StatusCode::PAYLOAD_TOO_LARGE);
    Ok(())
}

#[tokio::test]
async fn checkpoint_restore_requires_both_scopes_without_claiming_a_denied_idempotency_key()
-> Result<(), Box<dyn Error>> {
    let service = Arc::new(InMemoryApiService::default());
    let tenant = TenantId::new();
    let mut body: serde_json::Value = serde_json::from_str(include_str!(
        "../../browserd-api/tests/session_create_fixture.json"
    ))?;
    body["checkpoint_ref"] = serde_json::json!("opaque-checkpoint");
    let key = Uuid::new_v4().to_string();
    for (scopes, expected) in [
        (vec!["session:create"], StatusCode::FORBIDDEN),
        (vec!["checkpoint:read"], StatusCode::FORBIDDEN),
        (
            vec!["session:create", "checkpoint:create"],
            StatusCode::FORBIDDEN,
        ),
        (
            vec!["session:create", "checkpoint:read"],
            StatusCode::ACCEPTED,
        ),
    ] {
        let response = app(
            service.clone(),
            principal_for_tenant(tenant.clone(), &scopes)?,
        )
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/sessions")
                .header("authorization", "Bearer valid")
                .header("content-type", "application/json")
                .header("idempotency-key", &key)
                .body(Body::from(body.to_string()))?,
        )
        .await?;
        assert_eq!(response.status(), expected);
    }
    Ok(())
}

#[tokio::test]
async fn scope_errors_are_non_leaking() -> Result<(), Box<dyn Error>> {
    let session_id = SessionId::new();
    let action_body = format!(
        r#"{{"page_id":"{}","if_session_incarnation":1,"execution_timeout_ms":30000,"action":{{"type":"evaluate","expression":"1+1"}}}}"#,
        browserd_core::PageId::new()
    );
    let denied = app(
        Arc::new(ErrorService(ErrorCode::Internal)),
        principal(&["browser:act"])?,
    )
    .oneshot(
        Request::builder()
            .method(Method::POST)
            .uri(format!("/v1/sessions/{session_id}/actions"))
            .header("authorization", "Bearer valid")
            .header("content-type", "application/json")
            .header("idempotency-key", Uuid::new_v4().to_string())
            .header("prefer", "wait=100")
            .body(Body::from(action_body))?,
    )
    .await?;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    Ok(())
}

#[tokio::test]
async fn outcome_unknown_is_http_200_with_non_retryable_public_reason() -> Result<(), Box<dyn Error>>
{
    let session_id = SessionId::new();
    let unknown_id = ActionId::new();
    let unknown = app(
        Arc::new(ActionSnapshotService(terminal_action_snapshot(
            unknown_id.clone(),
            TerminalDetail::OutcomeUnknown(OutcomeUnknownReason::WorkerLost),
        )?)),
        principal(&["session:read"])?,
    )
    .oneshot(
        Request::builder()
            .uri(format!("/v1/sessions/{session_id}/actions/{unknown_id}"))
            .header("authorization", "Bearer valid")
            .body(Body::empty())?,
    )
    .await?;
    assert_eq!(unknown.status(), StatusCode::OK);
    let json = body_json(unknown).await;
    assert_eq!(json["data"]["action_id"], unknown_id.to_string());
    assert_eq!(json["data"]["status"], "outcome_unknown");
    assert_eq!(json["data"]["reason"], "worker_lost");
    assert_eq!(json["data"]["retryable"], false);
    Ok(())
}

#[tokio::test]
async fn succeeded_action_surfaces_parsed_result_content() -> Result<(), Box<dyn Error>> {
    let session_id = SessionId::new();
    let action_id = ActionId::new();
    let snapshot = ActionSnapshot::from_facts(ActionSnapshotFacts {
        action_id: action_id.clone(),
        action_sequence: ActionSequence::new(9),
        idempotency_key: IdempotencyKey::new(Uuid::new_v4().to_string()),
        canonical_request_hash: CanonicalRequestHash::new([7; 32]),
        kind: ActionKind::ReadOnly,
        state: ActionState::Succeeded,
        dispatch_acknowledged: true,
        approval_decision: None,
        terminal_detail: Some(TerminalDetail::Succeeded(ResultDigest::new([9; 32]))),
        resolution: None,
        result_content: Some(br#"{"url":"https://example.test/here"}"#.to_vec()),
    })?;
    let response = app(
        Arc::new(ActionSnapshotService(snapshot)),
        principal(&["session:read"])?,
    )
    .oneshot(
        Request::builder()
            .uri(format!("/v1/sessions/{session_id}/actions/{action_id}"))
            .header("authorization", "Bearer valid")
            .body(Body::empty())?,
    )
    .await?;
    assert_eq!(response.status(), StatusCode::OK);
    let json = body_json(response).await;
    assert_eq!(json["data"]["status"], "succeeded");
    assert_eq!(json["data"]["result"]["url"], "https://example.test/here");
    Ok(())
}

#[tokio::test]
async fn failed_known_exposes_not_dispatched_reason() -> Result<(), Box<dyn Error>> {
    let session_id = SessionId::new();
    let not_dispatched_id = ActionId::new();
    let not_dispatched = app(
        Arc::new(ActionSnapshotService(terminal_action_snapshot(
            not_dispatched_id.clone(),
            TerminalDetail::FailedKnown(KnownFailureReason::NotDispatched),
        )?)),
        principal(&["session:read"])?,
    )
    .oneshot(
        Request::builder()
            .uri(format!(
                "/v1/sessions/{session_id}/actions/{not_dispatched_id}"
            ))
            .header("authorization", "Bearer valid")
            .body(Body::empty())?,
    )
    .await?;
    assert_eq!(not_dispatched.status(), StatusCode::OK);
    let json = body_json(not_dispatched).await;
    assert_eq!(json["data"]["action_id"], not_dispatched_id.to_string());
    assert_eq!(json["data"]["status"], "failed_known");
    assert_eq!(json["data"]["reason"], "not_dispatched");
    Ok(())
}

#[tokio::test]
async fn failed_known_exposes_execution_timeout_reason() -> Result<(), Box<dyn Error>> {
    let session_id = SessionId::new();
    let action_id = ActionId::new();
    let response = app(
        Arc::new(ActionSnapshotService(terminal_action_snapshot(
            action_id.clone(),
            TerminalDetail::FailedKnown(KnownFailureReason::ExecutionTimedOut),
        )?)),
        principal(&["session:read"])?,
    )
    .oneshot(
        Request::builder()
            .uri(format!("/v1/sessions/{session_id}/actions/{action_id}"))
            .header("authorization", "Bearer valid")
            .body(Body::empty())?,
    )
    .await?;
    assert_eq!(response.status(), StatusCode::OK);
    let json = body_json(response).await;
    assert_eq!(json["data"]["action_id"], action_id.to_string());
    assert_eq!(json["data"]["status"], "failed_known");
    assert_eq!(json["data"]["reason"], "execution_timed_out");
    Ok(())
}

#[tokio::test]
async fn viewer_websocket_rejects_origin_protocol_and_ticket_before_upgrade()
-> Result<(), Box<dyn Error>> {
    let session_id = SessionId::new();
    let base = format!("/v1/sessions/{session_id}/viewer");
    let missing_origin = app(Arc::new(InMemoryApiService::default()), principal(&[])?)
        .oneshot(
            Request::builder()
                .uri(&base)
                .header("connection", "upgrade")
                .header("upgrade", "websocket")
                .header("sec-websocket-version", "13")
                .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
                .header("sec-websocket-protocol", "browser-viewer.v1")
                .header("cookie", "browserd_viewer_ticket=valid-ticket")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(missing_origin.status(), StatusCode::FORBIDDEN);

    let bad_ticket = app(Arc::new(InMemoryApiService::default()), principal(&[])?)
        .oneshot(
            Request::builder()
                .uri(base)
                .header("origin", "https://console.example")
                .header("connection", "upgrade")
                .header("upgrade", "websocket")
                .header("sec-websocket-version", "13")
                .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
                .header("sec-websocket-protocol", "browser-viewer.v1")
                .header("cookie", "browserd_viewer_ticket=bad")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(bad_ticket.status(), StatusCode::BAD_REQUEST);

    let wrong_protocol = app(Arc::new(InMemoryApiService::default()), principal(&[])?)
        .oneshot(
            Request::builder()
                .uri(format!("/v1/sessions/{}/viewer", SessionId::new()))
                .header("origin", "https://console.example")
                .header("connection", "upgrade")
                .header("upgrade", "websocket")
                .header("sec-websocket-version", "13")
                .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
                .header("sec-websocket-protocol", "raw-cdp")
                .header("cookie", "browserd_viewer_ticket=valid-ticket")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(wrong_protocol.status(), StatusCode::BAD_REQUEST);

    let query_ticket = app(Arc::new(InMemoryApiService::default()), principal(&[])?)
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/v1/sessions/{}/viewer?ticket=valid-ticket",
                    SessionId::new()
                ))
                .header("origin", "https://console.example")
                .header("connection", "upgrade")
                .header("upgrade", "websocket")
                .header("sec-websocket-version", "13")
                .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
                .header("sec-websocket-protocol", "browser-viewer.v1")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(query_ticket.status(), StatusCode::BAD_REQUEST);

    Ok(())
}

#[tokio::test]
async fn malformed_websocket_handshake_cannot_consume_a_one_time_ticket()
-> Result<(), Box<dyn Error>> {
    let consumed = Arc::new(AtomicBool::new(false));
    let app = router(
        HttpConfig::default(),
        Arc::new(InMemoryApiService::default()),
        Arc::new(StaticAuth {
            principal: principal(&[])?,
        }),
        Arc::new(CountingViewer {
            consumed: Arc::clone(&consumed),
        }),
        Arc::new(StaticReadiness(true)),
    );
    let response = app
        .oneshot(
            Request::builder()
                .uri(format!("/v1/sessions/{}/viewer", SessionId::new()))
                .header("origin", "https://console.example")
                .header("sec-websocket-protocol", "browser-viewer.v1")
                .header("cookie", "browserd_viewer_ticket=one-time")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(!consumed.load(Ordering::SeqCst));
    Ok(())
}

#[tokio::test]
async fn unavailable_websocket_upgrade_cannot_consume_a_one_time_ticket()
-> Result<(), Box<dyn Error>> {
    let consumed = Arc::new(AtomicBool::new(false));
    let app = router(
        HttpConfig::default(),
        Arc::new(InMemoryApiService::default()),
        Arc::new(StaticAuth {
            principal: principal(&[])?,
        }),
        Arc::new(CountingViewer {
            consumed: Arc::clone(&consumed),
        }),
        Arc::new(StaticReadiness(true)),
    );
    let response = app
        .oneshot(
            Request::builder()
                .uri(format!("/v1/sessions/{}/viewer", SessionId::new()))
                .header("origin", "https://console.example")
                .header("connection", "upgrade")
                .header("upgrade", "websocket")
                .header("sec-websocket-version", "13")
                .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
                .header("sec-websocket-protocol", "browser-viewer.v1")
                .header("cookie", "browserd_viewer_ticket=one-time")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(!consumed.load(Ordering::SeqCst));
    Ok(())
}

#[tokio::test]
async fn operation_lookup_is_tenant_isolated() -> Result<(), Box<dyn Error>> {
    let service = Arc::new(InMemoryApiService::default());
    let tenant_a = TenantId::new();
    let tenant_b = TenantId::new();
    let valid = include_str!("../../browserd-api/tests/session_create_fixture.json");
    let created = app(
        service.clone(),
        principal_for_tenant(tenant_a, &["session:create"])?,
    )
    .oneshot(
        Request::builder()
            .method(Method::POST)
            .uri("/v1/sessions")
            .header("authorization", "Bearer valid")
            .header("content-type", "application/json")
            .header("idempotency-key", Uuid::new_v4().to_string())
            .body(Body::from(valid))?,
    )
    .await?;
    let operation_id = body_json(created).await["data"]["operation"]["id"]
        .as_str()
        .ok_or("operation id missing")?
        .to_owned();

    let hidden = app(service, principal_for_tenant(tenant_b, &["session:read"])?)
        .oneshot(
            Request::builder()
                .uri(format!("/v1/operations/{operation_id}"))
                .header("authorization", "Bearer valid")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(hidden.status(), StatusCode::NOT_FOUND);
    Ok(())
}

struct SlowService {
    completed: Arc<AtomicBool>,
}

impl ApiService for SlowService {
    fn execute(
        &self,
        principal: &AuthenticatedPrincipal,
        request: ApiRequest,
    ) -> Result<ApiResponse, ApiError> {
        request.authorize(principal)?;
        request.validate()?;
        std::thread::sleep(Duration::from_millis(50));
        self.completed.store(true, Ordering::SeqCst);
        Err(ApiError::new(
            ErrorCode::WorkerUnavailable,
            "backend unavailable",
        ))
    }
}

#[tokio::test]
async fn dropping_prefer_wait_request_does_not_cancel_admitted_action() -> Result<(), Box<dyn Error>>
{
    let completed = Arc::new(AtomicBool::new(false));
    let service = Arc::new(SlowService {
        completed: Arc::clone(&completed),
    });
    let session_id = SessionId::new();
    let request = Request::builder()
        .method(Method::POST)
        .uri(format!("/v1/sessions/{session_id}/actions"))
        .header("authorization", "Bearer valid")
        .header("content-type", "application/json")
        .header("idempotency-key", Uuid::new_v4().to_string())
        .header("prefer", "wait=1")
        .body(Body::from(format!(
            r#"{{"page_id":"{}","if_session_incarnation":1,"execution_timeout_ms":30000,"action":{{"type":"get_url"}}}}"#,
            browserd_core::PageId::new()
        )))?;
    let task = tokio::spawn(app(service, principal(&["browser:act"])?).oneshot(request));
    tokio::time::sleep(Duration::from_millis(10)).await;
    task.abort();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(completed.load(Ordering::SeqCst));
    Ok(())
}

#[tokio::test]
async fn metrics_have_only_fixed_low_cardinality_series() -> Result<(), Box<dyn Error>> {
    let response = app(Arc::new(InMemoryApiService::default()), principal(&[])?)
        .oneshot(Request::builder().uri("/metrics").body(Body::empty())?)
        .await?;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await?.to_bytes();
    let body = std::str::from_utf8(&bytes)?;
    assert!(body.contains("browserd_gateway_up 1"));
    assert!(!body.contains('{'));
    Ok(())
}

#[tokio::test]
async fn every_public_v1_route_is_registered_and_unknown_queries_fail_strictly()
-> Result<(), Box<dyn Error>> {
    let scopes = [
        "session:create",
        "session:read",
        "session:close",
        "admin:force-close",
        "browser:act",
        "browser:evaluate",
        "secret:use",
        "checkpoint:create",
        "viewer:read",
        "viewer:control",
        "admin:force-control",
        "artifact:upload",
        "artifact:read",
        "approval:read",
        "approval:decide",
        "events:read",
    ];
    let app = app(
        Arc::new(ErrorService(ErrorCode::Internal)),
        principal(&scopes)?,
    );
    let session_id = SessionId::new().to_string();
    let operation_id = browserd_core::OperationId::new().to_string();
    let page_id = browserd_core::PageId::new().to_string();
    let action_id = browserd_core::ActionId::new().to_string();
    let artifact_id = browserd_core::ArtifactId::new().to_string();
    let approval_id = Uuid::now_v7().to_string();
    for route in browserd_api::PUBLIC_V1_ROUTES {
        let (method, template) = route.split_once(' ').ok_or("invalid route manifest")?;
        let uri = template
            .replace("{session_id}", &session_id)
            .replace("{operation_id}", &operation_id)
            .replace("{page_id}", &page_id)
            .replace("{action_id}", &action_id)
            .replace("{artifact_id}", &artifact_id)
            .replace("{approval_id}", &approval_id);
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::from_bytes(method.as_bytes())?)
                    .uri(uri)
                    .header("authorization", "Bearer valid")
                    .header("content-type", "application/json")
                    .header("idempotency-key", Uuid::new_v4().to_string())
                    .body(Body::empty())?,
            )
            .await?;
        assert_ne!(response.status(), StatusCode::NOT_FOUND, "{route}");
        assert!(response.headers().contains_key("x-request-id"), "{route}");
    }

    let strict_query = app
        .oneshot(
            Request::builder()
                .uri(format!("/v1/sessions/{session_id}?unknown=true"))
                .header("authorization", "Bearer valid")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(strict_query.status(), StatusCode::BAD_REQUEST);
    Ok(())
}

#[tokio::test]
async fn global_body_limit_and_prefer_are_strict_and_return_trace_ids() -> Result<(), Box<dyn Error>>
{
    let app = app(
        Arc::new(ErrorService(ErrorCode::Internal)),
        principal(&["session:create", "browser:act"])?,
    );
    let oversized = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/sessions")
                .header("authorization", "Bearer valid")
                .header("content-type", "application/json")
                .header("idempotency-key", Uuid::new_v4().to_string())
                .body(Body::from(vec![b'x'; 300_000]))?,
        )
        .await?;
    assert_eq!(oversized.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(body_json(oversized).await.get("trace_id").is_some());

    let invalid_prefer = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/v1/sessions/{}/actions", SessionId::new()))
                .header("authorization", "Bearer valid")
                .header("content-type", "application/json")
                .header("idempotency-key", Uuid::new_v4().to_string())
                .header("prefer", "wait=30001")
                .body(Body::from("{}"))?,
        )
        .await?;
    assert_eq!(invalid_prefer.status(), StatusCode::BAD_REQUEST);
    Ok(())
}

#[tokio::test]
async fn opaque_capabilities_are_presented_only_through_the_injected_adapter()
-> Result<(), Box<dyn Error>> {
    let tenant_id = TenantId::new();
    let session_id = SessionId::new();
    let ticket_registry = TicketRegistry::new(TicketPolicy::new(
        Duration::from_secs(30),
        ["https://console.example"],
    )?);
    let viewer_ticket = ticket_registry.issue(
        tenant_id.clone(),
        session_id.clone(),
        1,
        ViewerScopes::new(true, false, false),
        1,
        Duration::from_secs(30),
    )?;
    let artifact_id = browserd_core::ArtifactId::new();
    let key = ArtifactKey::new(tenant_id.clone(), session_id.clone(), artifact_id.clone());
    let download_token = OneTimeDownloadTokenRegistry::new()
        .issue(&key, Utc::now() + ChronoDuration::minutes(1))
        .await;
    let service = Arc::new(CapabilityService {
        viewer_ticket: viewer_ticket.clone(),
        download_token: download_token.clone(),
    });
    let viewer = Arc::new(CapabilityViewer {
        viewer_ticket,
        download_token,
    });
    let app = router(
        HttpConfig::default(),
        service,
        Arc::new(StaticAuth {
            principal: principal_for_tenant(tenant_id, &["viewer:read", "artifact:read"])?,
        }),
        viewer,
        Arc::new(StaticReadiness(true)),
    );
    let issued = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/v1/sessions/{session_id}/viewer-ticket"))
                .header("authorization", "Bearer valid")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"session_incarnation":1,"scopes":{"read":true,"control":false,"admin":false},"ttl_seconds":30}"#,
                ))?,
        )
        .await?;
    assert_eq!(issued.status(), StatusCode::CREATED);
    let cookie = issued.headers()["set-cookie"].to_str()?;
    assert!(cookie.contains("viewer-capability"));
    assert!(cookie.contains(&format!("Path=/v1/sessions/{session_id}/viewer")));
    assert!(cookie.contains("Secure; HttpOnly; SameSite=Strict"));
    assert_eq!(issued.headers()["cache-control"], "no-store");
    let issued_body = body_json(issued).await;
    assert_eq!(issued_body["data"]["ticket_issued"], true);
    assert!(issued_body.get("ticket").is_none());
    assert!(issued_body["data"].get("ticket").is_none());

    let download = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/v1/sessions/{session_id}/artifacts/{artifact_id}/download"
                ))
                .header("authorization", "Bearer valid")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(download.status(), StatusCode::OK);
    assert_eq!(
        body_json(download).await["data"]["download_token"],
        "download-capability"
    );
    Ok(())
}

#[derive(Default)]
struct AdmissionGate {
    state: Mutex<AdmissionGateState>,
    changed: Condvar,
}

#[derive(Default)]
struct AdmissionGateState {
    create_entered: bool,
    released: bool,
}

/// Blocks inside `CreateSession` until released, so a test can hold a mutation admission slot and
/// observe how the ingress admits or rejects concurrent requests. `GetAction` returns immediately
/// so the read lane can be exercised while the mutation lane is saturated.
struct BlockingCreateService {
    gate: Arc<AdmissionGate>,
    snapshot: ActionSnapshot,
}

impl ApiService for BlockingCreateService {
    fn execute(
        &self,
        principal: &AuthenticatedPrincipal,
        request: ApiRequest,
    ) -> Result<ApiResponse, ApiError> {
        request.authorize(principal)?;
        request.validate()?;
        match request {
            ApiRequest::CreateSession { .. } => {
                let mut state = self.gate.state.lock().expect("gate lock");
                state.create_entered = true;
                self.gate.changed.notify_all();
                while !state.released {
                    state = self.gate.changed.wait(state).expect("gate wait");
                }
                Err(ApiError::new(ErrorCode::Internal, "released"))
            }
            ApiRequest::GetAction(_) => {
                Ok(ApiResponse::Action(ApiEnvelope::new(self.snapshot.clone())))
            }
            _ => Err(ApiError::new(ErrorCode::Internal, "unexpected request")),
        }
    }
}

fn admission_app(
    service: Arc<dyn ApiService>,
    principal: AuthenticatedPrincipal,
) -> Result<axum::Router, Box<dyn Error>> {
    Ok(router(
        HttpConfig::default().with_admission_limits(4, 1, 1)?,
        service,
        Arc::new(StaticAuth { principal }),
        Arc::new(RejectViewer),
        Arc::new(StaticReadiness(true)),
    ))
}

#[tokio::test]
async fn ingress_admission_rejects_overflow_mutations_but_keeps_the_read_lane_open()
-> Result<(), Box<dyn Error>> {
    // A single mutation slot is held by an in-flight create, so a concurrent create overflows and
    // is rejected with 503 before reaching the service, while a read stays admitted on its own
    // reserved lane (BRD-019).
    let gate = Arc::new(AdmissionGate::default());
    let snapshot = terminal_action_snapshot(
        ActionId::new(),
        TerminalDetail::OutcomeUnknown(OutcomeUnknownReason::WorkerLost),
    )?;
    let service = Arc::new(BlockingCreateService {
        gate: Arc::clone(&gate),
        snapshot,
    });
    let principal = principal(&["session:create", "session:read"])?;
    let app = admission_app(service, principal)?;

    let create_body = include_str!("../../browserd-api/tests/session_create_fixture.json");
    let held_app = app.clone();
    let held_body = create_body.to_owned();
    let held = tokio::spawn(async move {
        held_app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/sessions")
                    .header("authorization", "Bearer valid")
                    .header("content-type", "application/json")
                    .header("idempotency-key", Uuid::new_v4().to_string())
                    .body(Body::from(held_body))
                    .expect("request builds"),
            )
            .await
    });

    // Wait until the held create is inside the service, holding the only mutation slot.
    loop {
        if gate.state.lock().expect("gate lock").create_entered {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // A second create cannot be admitted while the mutation lane is saturated.
    let overflow = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/sessions")
                .header("authorization", "Bearer valid")
                .header("content-type", "application/json")
                .header("idempotency-key", Uuid::new_v4().to_string())
                .body(Body::from(create_body))?,
        )
        .await?;
    assert_eq!(overflow.status(), StatusCode::SERVICE_UNAVAILABLE);

    // A read is still admitted on its reserved lane even though mutations are saturated.
    let read = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/v1/sessions/{}/actions/{}",
                    SessionId::new(),
                    ActionId::new()
                ))
                .header("authorization", "Bearer valid")
                .body(Body::empty())?,
        )
        .await?;
    assert_ne!(read.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Release the held create; its slot frees and the ingress accepts a fresh mutation again.
    {
        let mut state = gate.state.lock().expect("gate lock");
        state.released = true;
        gate.changed.notify_all();
    }
    let _held = held.await.expect("held create task joins");

    let after = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/sessions")
                .header("authorization", "Bearer valid")
                .header("content-type", "application/json")
                .header("idempotency-key", Uuid::new_v4().to_string())
                .body(Body::from(create_body))?,
        )
        .await?;
    assert_ne!(after.status(), StatusCode::SERVICE_UNAVAILABLE);
    Ok(())
}

fn pending_approval(
    tenant: TenantId,
    session: SessionId,
) -> Result<browserd_api::ApprovalResource, Box<dyn Error>> {
    use browserd_policy::{
        ActionArgumentsHash, ApprovalContextScope, ApprovalNodeBinding, ApprovalState,
        ApprovalWorkerFence, CanonicalActionProposal, CredentialRefsHash, NodeReference, Origin,
        TypedActionPayload, TypedActionProposalBinding,
    };
    let action = ActionId::new();
    let id = Uuid::now_v7();
    let payload = TypedActionPayload::FillSecret {
        node: ApprovalNodeBinding {
            node_ref: "opaque-node".to_owned(),
            binding_sha256: [2; 32],
            role: Some("textbox".to_owned()),
            name: Some("Account login".to_owned()),
        },
        secret_ref: "credentials/login".to_owned(),
        grant_metadata_sha256: [3; 32],
    };
    let proposal = CanonicalActionProposal::new(
        tenant.clone(),
        PrincipalId::new(),
        session.clone(),
        1,
        browserd_core::PageId::new(),
        2,
        3,
        Origin::parse("https://login.test")?,
        4,
        payload.action_kind().legacy_action_type(),
        ActionArgumentsHash::digest(b"reference only"),
        Some(NodeReference::new("opaque-node")?),
        CredentialRefsHash::digest(["credentials/login"]),
        9000,
    )
    .with_typed_binding(TypedActionProposalBinding {
        schema_version: 2,
        action_id: action.clone(),
        sequence: 1,
        fence: ApprovalWorkerFence {
            worker_id: browserd_core::WorkerId::new("review-worker")?,
            worker_epoch: 5,
            placement_version: 6,
            session_incarnation: 1,
        },
        policy_digest: [7; 32],
        target_binding_sha256: [8; 32],
        context_scope: ApprovalContextScope::HttpOrigin {
            origin: "https://login.test".to_owned(),
        },
        payload,
    })?;
    Ok(browserd_api::ApprovalResource {
        approval_id: id,
        tenant_id: tenant,
        session_id: session,
        action_id: action,
        state: ApprovalState::Pending,
        proposal,
    })
}

#[tokio::test]
async fn approval_get_and_list_share_safe_review_summary_and_require_read_scope()
-> Result<(), Box<dyn Error>> {
    use browserd_api::{ApprovalCatalog, ApprovalListQuery};
    struct ReviewService {
        catalog: ApprovalCatalog,
        calls: std::sync::atomic::AtomicUsize,
    }
    impl ApiService for ReviewService {
        fn execute(
            &self,
            principal: &AuthenticatedPrincipal,
            request: ApiRequest,
        ) -> Result<ApiResponse, ApiError> {
            request.authorize(principal)?;
            request.validate()?;
            self.calls.fetch_add(1, Ordering::SeqCst);
            match request {
                ApiRequest::GetApproval(id) => self
                    .catalog
                    .get(principal.tenant_id(), id)
                    .map(ApiEnvelope::new)
                    .map(ApiResponse::Approval),
                ApiRequest::ListApprovals(query) => self
                    .catalog
                    .list(principal.tenant_id(), &query)
                    .map(ApiEnvelope::new)
                    .map(ApiResponse::Approvals),
                _ => Err(ApiError::invalid_request("unexpected approval request")),
            }
        }
    }
    let tenant = TenantId::new();
    let session = SessionId::new();
    let approval = pending_approval(tenant.clone(), session)?;
    let id = approval.approval_id;
    let service = Arc::new(ReviewService {
        catalog: ApprovalCatalog::default(),
        calls: std::sync::atomic::AtomicUsize::new(0),
    });
    service.catalog.upsert(approval)?;
    // A decider does not gain read permission implicitly.
    let paths = [format!("/v1/approvals/{id}"), "/v1/approvals".to_owned()];
    for path in &paths {
        let response = app(
            service.clone(),
            principal_for_tenant(tenant.clone(), &["approval:decide"])?,
        )
        .oneshot(
            Request::builder()
                .uri(path)
                .header("authorization", "Bearer valid")
                .body(Body::empty())?,
        )
        .await?;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    assert_eq!(service.calls.load(Ordering::SeqCst), 0);
    let mut responses = Vec::new();
    for path in paths {
        let response = app(
            service.clone(),
            principal_for_tenant(tenant.clone(), &["approval:read"])?,
        )
        .oneshot(
            Request::builder()
                .uri(path)
                .header("authorization", "Bearer valid")
                .body(Body::empty())?,
        )
        .await?;
        assert_eq!(response.status(), StatusCode::OK);
        responses.push(body_json(response).await);
    }
    let get = &responses[0]["data"]["approval"];
    assert_eq!(get, &responses[1]["data"]["approvals"][0]);
    assert_eq!(get["summary"]["action_kind"], "fill_secret");
    assert_eq!(get["summary"]["secret_ref"], "credentials/login");
    assert_eq!(get["summary"]["node_role"], "textbox");
    assert_eq!(get["summary"]["node_name"], "Account login");
    assert_eq!(get["summary"]["context"]["origin"], "https://login.test");
    assert_eq!(get["summary"]["expires_at_unix_millis"], 9000);
    assert_eq!(get["summary"]["policy_digest"], "07".repeat(32));
    for private_field in [
        "payload",
        "grant_metadata_sha256",
        "binding_sha256",
        "credential_refs_hash",
    ] {
        assert!(!responses[0].to_string().contains(private_field));
    }
    assert_eq!(
        service
            .catalog
            .list(&tenant, &ApprovalListQuery::default())?
            .items()
            .len(),
        1
    );
    Ok(())
}

#[tokio::test]
async fn invalid_and_ambiguous_resume_headers_do_not_reset_the_cursor() -> Result<(), Box<dyn Error>>
{
    let application = app(
        Arc::new(ErrorService(ErrorCode::WorkerUnavailable)),
        principal(&["session:read"])?,
    );
    let cursor = Uuid::now_v7().to_string();
    for request in [
        Request::builder()
            .uri("/v1/events")
            .header("last-event-id", http::HeaderValue::from_bytes(&[0xff])?),
        Request::builder()
            .uri("/v1/events")
            .header("last-event-id", &cursor)
            .header("last-event-id", &cursor),
        Request::builder()
            .uri(format!("/v1/events?cursor={cursor}"))
            .header("last-event-id", &cursor),
    ] {
        let response = application
            .clone()
            .oneshot(
                request
                    .header("authorization", "Bearer valid")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    Ok(())
}

#[tokio::test]
async fn body_reads_are_bounded_before_dispatch() -> Result<(), Box<dyn Error>> {
    let application = router(
        HttpConfig::default()
            .with_ingress_timeouts(Duration::from_millis(20), Duration::from_secs(1))?,
        Arc::new(ErrorService(ErrorCode::WorkerUnavailable)),
        Arc::new(StaticAuth {
            principal: principal(&["session:create"])?,
        }),
        Arc::new(RejectViewer),
        Arc::new(StaticReadiness(false)),
    );
    let pending = Body::from_stream(futures::stream::pending::<Result<Vec<u8>, std::io::Error>>());
    for (body, expected) in [
        (pending, StatusCode::REQUEST_TIMEOUT),
        (
            Body::from(vec![0; 128 * 1024]),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
    ] {
        let request = Request::builder()
            .method(Method::POST)
            .uri("/v1/sessions")
            .header("authorization", "Bearer valid")
            .body(body)?;
        let response = application.clone().oneshot(request).await?;
        assert_eq!(response.status(), expected);
    }
    Ok(())
}
