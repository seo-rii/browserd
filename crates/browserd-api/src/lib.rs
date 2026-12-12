//! Transport-neutral v1 API contracts and an in-memory coordination surface.

#![forbid(unsafe_code)]

mod safety;
pub use safety::{SafetyApi, SafetyInitializeBody, SafetyMutationBody, SafetyRequest};

mod webhooks;
pub use webhooks::{
    WebhookApi, WebhookDeleteBody, WebhookEndpointResponse, WebhookKeyError, WebhookPutBody,
    WebhookRequest, WebhookResumeBody, WebhookResumeMode, WebhookSigningKeyProvider,
    WebhookSigningSecret,
};

pub use browserd_features::{
    CaptureDelivery, PdfOptions, ScrapeOptions, ScreenshotClip, ScreenshotFormat, ScreenshotOptions,
};

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration as StdDuration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use browserd_actions::{
    AcceptDecision, ActionKind, ActionLedger, ActionLedgerError, ActionRequest, ActionSnapshot,
    CanonicalRequestHash as ActionCanonicalRequestHash, DurableActionJournal,
    IdempotencyKey as ActionIdempotencyKey, ResolutionAnnotation, ResolutionKind,
};
use browserd_artifacts::{ArtifactKey, ArtifactState, DownloadToken};
use browserd_auth::AuthenticatedPrincipal;
use browserd_coordination::{
    CanonicalRequestHash as DurableRequestHash, ClaimCreateOperation, ClaimOutcome,
    CoordinationBlockingClient, CoordinationError, CreateOperationError, CreateOperationResult,
    CreateOperationSnapshot as DurableOperationSnapshot, DispatchLeaseToken, DownstreamDedupeKey,
    EventOutboxBlockingClient, OperationMutation, OutboxEvent, RecoverableCreateIntent,
};
use browserd_core::{
    ActionId, ApprovalId, ArtifactId, CreateOperationState, ErrorCode, IsolationProfile,
    OperationId, PageId, SessionId, SessionLifecycle, TenantId, WorkerId,
};
use browserd_operations::{
    CanonicalRequestHash, CreateSessionOperation, IdempotencyClaim, IdempotencyKey,
    IdempotencyRegistry,
};
use browserd_policy::{
    ActionType, ApprovalContextScope, ApprovalDecision, ApprovalState, CanonicalActionProposal,
    Origin, TypedActionPayload,
};
use browserd_session::{ClientBinding, OwnershipFence, ReconnectToken, SessionTime};
use browserd_viewer::{ViewerScopes, ViewerTicket};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;
use uuid::{Uuid, Version};

pub use browserd_core::{ResponseRepresentation, RetryClass};

pub const PUBLIC_ROUTES: &[&str] = &[
    "POST /v1/sessions",
    "GET /v1/sessions",
    "GET /v1/operations/{operation_id}",
    "DELETE /v1/operations/{operation_id}",
    "GET /v1/sessions/{session_id}",
    "DELETE /v1/sessions/{session_id}",
    "POST /v1/sessions/{session_id}/reconnect",
    "POST /v1/sessions/{session_id}/transfer",
    "GET /v1/sessions/{session_id}/pages",
    "POST /v1/sessions/{session_id}/pages",
    "DELETE /v1/sessions/{session_id}/pages/{page_id}",
    "POST /v1/sessions/{session_id}/pages/{page_id}/activate",
    "POST /v1/sessions/{session_id}/actions",
    "GET /v1/sessions/{session_id}/actions/{action_id}",
    "DELETE /v1/sessions/{session_id}/actions/{action_id}",
    "POST /v1/sessions/{session_id}/actions/{action_id}/resolve",
    "GET /v1/events",
    "GET /v1/webhook-endpoint",
    "PUT /v1/webhook-endpoint",
    "DELETE /v1/webhook-endpoint",
    "POST /v1/webhook-endpoint/resume",
    "GET /v1/admin/safety-switches",
    "POST /v1/admin/safety-switches/initialize",
    "PATCH /v1/admin/safety-switches",
    "GET /v1/admin/safety-switches/audits",
    "POST /v1/admin/safety-switches/audit-ack",
    "POST /v1/sessions/{session_id}/viewer-ticket",
    "POST /v1/sessions/{session_id}/artifacts/uploads",
    "GET /v1/sessions/{session_id}/artifacts",
    "GET /v1/sessions/{session_id}/artifacts/{artifact_id}/content",
    "GET /v1/sessions/{session_id}/artifacts/{artifact_id}",
    "POST /v1/sessions/{session_id}/artifacts/{artifact_id}/download",
    "GET /v1/approvals",
    "GET /v1/approvals/{approval_id}",
    "POST /v1/approvals/{approval_id}/decision",
];
pub const PUBLIC_V1_ROUTES: &[&str] = PUBLIC_ROUTES;

pub const MAX_SESSION_METADATA_ENTRIES: usize = 32;
pub const MAX_SESSION_METADATA_KEY_BYTES: usize = 64;
pub const MAX_SESSION_METADATA_VALUE_BYTES: usize = 256;
pub const MAX_SESSION_METADATA_BYTES: usize = 4_096;
pub const MAX_SESSION_VIEWPORT_PIXELS: u64 = 16_777_216;
pub const MAX_ACTION_BODY_BYTES: usize = 131_072;
pub const MAX_ACTION_SELECTOR_BYTES: usize = 8_192;
pub const MAX_ACTION_FRAME_PATH_DEPTH: usize = 8;
pub const MAX_ACTION_FRAME_PATH_BYTES: usize = 32_768;
pub const MAX_EVALUATE_SOURCE_BYTES: usize = 65_536;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApiVersion {
    V1,
}

impl ApiVersion {
    pub fn parse(value: &str) -> Result<Self, ApiError> {
        match value {
            "/v1" => Ok(Self::V1),
            _ => Err(ApiError::invalid_request("unsupported API version")),
        }
    }
}

pub fn validate_idempotency_key(value: &str) -> Result<Uuid, ApiError> {
    let key = Uuid::parse_str(value)
        .map_err(|_| ApiError::invalid_request("Idempotency-Key must be a UUID"))?;
    if key.is_nil() || value != key.hyphenated().to_string() {
        return Err(ApiError::invalid_request(
            "Idempotency-Key must be a canonical non-nil UUID",
        ));
    }
    Ok(key)
}

pub fn validate_last_event_id(value: &str) -> Result<Uuid, ApiError> {
    let event_id = Uuid::parse_str(value)
        .map_err(|_| ApiError::invalid_request("Last-Event-ID must be a UUIDv7"))?;
    if event_id.get_version() != Some(Version::SortRand)
        || value != event_id.hyphenated().to_string()
    {
        return Err(ApiError::invalid_request("Last-Event-ID must be a UUIDv7"));
    }
    Ok(event_id)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewportRequest {
    pub width: u32,
    pub height: u32,
    pub device_scale_factor: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationRequest {
    SharedContext,
    TenantDedicatedShard,
    DedicatedProcess,
    DedicatedWorker,
}

impl From<IsolationRequest> for IsolationProfile {
    fn from(value: IsolationRequest) -> Self {
        match value {
            IsolationRequest::SharedContext => Self::SharedContext,
            IsolationRequest::TenantDedicatedShard => Self::TenantDedicatedShard,
            IsolationRequest::DedicatedProcess => Self::DedicatedProcess,
            IsolationRequest::DedicatedWorker => Self::DedicatedWorker,
        }
    }
}

/// Admission-time workflow requirements listed in docs/backend-capabilities.v1.json.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionFeature {
    Navigate,
    Screenshot,
    MultiplePages,
    FileTransfer,
    FillSecret,
    Checkpoint,
    Viewer,
}

impl SessionFeature {
    const ALL: [Self; 7] = [
        Self::Navigate,
        Self::Screenshot,
        Self::MultiplePages,
        Self::FileTransfer,
        Self::FillSecret,
        Self::Checkpoint,
        Self::Viewer,
    ];

    #[must_use]
    pub const fn supported_by(self, backend: browserd_core::SessionBackend) -> bool {
        match self {
            Self::Navigate | Self::Screenshot => true,
            Self::MultiplePages
            | Self::FileTransfer
            | Self::FillSecret
            | Self::Checkpoint
            | Self::Viewer => {
                matches!(backend, browserd_core::SessionBackend::Chromium)
            }
        }
    }
}

/// Keep the small, closed feature catalog inline. Only the ordered list of
/// feature names is serialized or included in the idempotency hash.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(from = "BTreeSet<SessionFeature>", into = "Vec<SessionFeature>")]
pub struct SessionFeatures(u8);

impl SessionFeatures {
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0 == 0
    }

    pub fn iter(&self) -> impl Iterator<Item = SessionFeature> {
        SessionFeature::ALL
            .into_iter()
            .filter(|feature| self.0 & (1 << *feature as u8) != 0)
    }
}

impl FromIterator<SessionFeature> for SessionFeatures {
    fn from_iter<T: IntoIterator<Item = SessionFeature>>(features: T) -> Self {
        Self(
            features
                .into_iter()
                .fold(0, |bits, feature| bits | (1 << feature as u8)),
        )
    }
}

impl From<BTreeSet<SessionFeature>> for SessionFeatures {
    fn from(features: BTreeSet<SessionFeature>) -> Self {
        features.into_iter().collect()
    }
}

impl From<SessionFeatures> for Vec<SessionFeature> {
    fn from(features: SessionFeatures) -> Self {
        features.iter().collect()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionCreateRequest {
    pub isolation: IsolationRequest,
    #[serde(
        default,
        deserialize_with = "browserd_core::SessionBackend::deserialize_request",
        skip_serializing_if = "Option::is_none"
    )]
    pub backend: Option<browserd_core::SessionBackend>,
    /// The workflow needs browser file inputs or browser-initiated downloads.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub requires_file_transfer: bool,
    #[serde(default, skip_serializing_if = "SessionFeatures::is_empty")]
    pub required_features: SessionFeatures,
    pub workload_class_hint: String,
    pub viewport: ViewportRequest,
    pub locale: String,
    pub timezone: String,
    pub user_agent: Option<String>,
    pub network_policy_id: String,
    pub network_class: String,
    pub checkpoint_ref: Option<String>,
    pub dialog_policy: String,
    pub feature_profile: String,
    pub ttl_seconds: u64,
    pub idle_timeout_seconds: u64,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
pub struct SessionCreateDispatch {
    operation_id: OperationId,
    downstream_dedupe_key: DownstreamDedupeKey,
    canonical_request_hash: [u8; 32],
    accepted_at: DateTime<Utc>,
    admission_deadline: DateTime<Utc>,
    dispatch_generation: u64,
    runtime_timeout: StdDuration,
    dispatch_token: Option<DispatchLeaseToken>,
}

impl SessionCreateDispatch {
    #[must_use]
    pub const fn dispatch_token(&self) -> Option<&DispatchLeaseToken> {
        self.dispatch_token.as_ref()
    }
    #[must_use]
    pub const fn operation_id(&self) -> &OperationId {
        &self.operation_id
    }

    #[must_use]
    pub const fn downstream_dedupe_key(&self) -> DownstreamDedupeKey {
        self.downstream_dedupe_key
    }

    #[must_use]
    pub const fn canonical_request_hash(&self) -> &[u8; 32] {
        &self.canonical_request_hash
    }

    #[must_use]
    pub const fn accepted_at(&self) -> DateTime<Utc> {
        self.accepted_at
    }

    #[must_use]
    pub const fn admission_deadline(&self) -> DateTime<Utc> {
        self.admission_deadline
    }

    #[must_use]
    pub const fn dispatch_generation(&self) -> u64 {
        self.dispatch_generation
    }
    #[must_use]
    pub const fn runtime_timeout(&self) -> StdDuration {
        self.runtime_timeout
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreateAuthority {
    tenant_id: TenantId,
    principal_id: browserd_core::PrincipalId,
}

impl CreateAuthority {
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }
    #[must_use]
    pub const fn principal_id(&self) -> &browserd_core::PrincipalId {
        &self.principal_id
    }
}

impl SessionCreateRequest {
    /// Select once, before allocating a browser. Explicit engine requests never fall back.
    fn backend_for_new_session(&self) -> Option<browserd_core::SessionBackend> {
        use browserd_core::SessionBackend::{Chromium, Kitesurf};

        let supports_options = browserd_core::KitesurfSessionOptions {
            width: self.viewport.width,
            height: self.viewport.height,
            device_scale_factor: self.viewport.device_scale_factor,
            locale: &self.locale,
            timezone: &self.timezone,
            user_agent: self.user_agent.as_deref(),
            checkpoint_ref: self.checkpoint_ref.as_deref(),
            feature_profile: &self.feature_profile,
            dialog_policy: &self.dialog_policy,
            network_class: &self.network_class,
            network_policy_id: &self.network_policy_id,
        }
        .supported()
            && self.isolation != IsolationRequest::DedicatedWorker
            && !self.requires_file_transfer
            && self
                .required_features
                .iter()
                .all(|feature| feature.supported_by(Kitesurf));
        match self.backend {
            Some(Kitesurf) if !supports_options => None,
            Some(backend) => Some(backend),
            None if supports_options => Some(Kitesurf),
            None => Some(Chromium),
        }
    }

    /// Recover the original election for operation dispatch and fleet reservation replay.
    pub fn from_admitted_intent(intent: &RecoverableCreateIntent) -> Result<Self, ApiError> {
        let mut body: Self = serde_json::from_value(intent.canonical_request().clone())
            .map_err(|_| ApiError::new(ErrorCode::Internal, "stored create intent is invalid"))?;
        if let Some(requirement) = intent.policy_context().get("requires_file_transfer") {
            body.requires_file_transfer = requirement.as_bool().ok_or_else(|| {
                ApiError::new(
                    ErrorCode::Internal,
                    "invalid stored file transfer requirement",
                )
            })?;
        }
        if let Some(features) = intent.policy_context().get("required_features") {
            body.required_features = serde_json::from_value(features.clone()).map_err(|_| {
                ApiError::new(ErrorCode::Internal, "invalid stored session requirements")
            })?;
        }
        // Records written before backend selection always refer to Chromium. A stored explicit
        // selection requires a matching admission result, including after a gateway restart.
        let selected_backend: browserd_core::SessionBackend =
            match intent.policy_context().get("backend") {
                Some(value) => serde_json::from_value(value.clone()).map_err(|_| {
                    ApiError::new(ErrorCode::Internal, "invalid stored session backend")
                })?,
                None if body.backend.is_none()
                    && !body.requires_file_transfer
                    && body.required_features.is_empty() =>
                {
                    browserd_core::SessionBackend::Chromium
                }
                None => {
                    return Err(ApiError::new(
                        ErrorCode::Internal,
                        "missing stored session backend",
                    ));
                }
            };
        if body
            .backend
            .is_some_and(|requested| requested != selected_backend)
            || body
                .required_features
                .iter()
                .any(|feature| !feature.supported_by(selected_backend))
            || (body.requires_file_transfer
                && selected_backend != browserd_core::SessionBackend::Chromium)
        {
            return Err(ApiError::new(
                ErrorCode::Internal,
                "stored session backend is unavailable",
            ));
        }
        // Old implicit Chromium admissions must replay the original v1 worker request and hash.
        if selected_backend == browserd_core::SessionBackend::Kitesurf {
            body.backend = Some(selected_backend);
        }
        Ok(body)
    }

    pub fn validate(&self) -> Result<(), ApiError> {
        let metadata_bytes = self
            .metadata
            .iter()
            .try_fold(0_usize, |total, (key, value)| {
                total.checked_add(key.len())?.checked_add(value.len())
            });
        let viewport_pixels =
            u64::from(self.viewport.width).checked_mul(u64::from(self.viewport.height));
        if self.viewport.width == 0
            || self.viewport.height == 0
            || self.viewport.width > 16_384
            || self.viewport.height > 16_384
            || viewport_pixels.is_none_or(|pixels| pixels > MAX_SESSION_VIEWPORT_PIXELS)
            || !(1..=8).contains(&self.viewport.device_scale_factor)
            || self.ttl_seconds == 0
            || self.idle_timeout_seconds == 0
            || self.idle_timeout_seconds > self.ttl_seconds
            || self.workload_class_hint.trim().is_empty()
            || self.workload_class_hint.len() > 128
            || self.workload_class_hint.chars().any(char::is_control)
            || self.locale.trim().is_empty()
            || self.locale.len() > 64
            || self.locale.chars().any(char::is_control)
            || self.timezone.trim().is_empty()
            || self.timezone.len() > 128
            || self.timezone.chars().any(char::is_control)
            || self.network_policy_id.trim().is_empty()
            || self.network_policy_id.len() > 256
            || self.network_policy_id.chars().any(char::is_control)
            || self.network_class.trim().is_empty()
            || self.network_class.len() > 64
            || self.network_class.chars().any(char::is_control)
            || self.feature_profile.trim().is_empty()
            || self.feature_profile.len() > 128
            || self.feature_profile.chars().any(char::is_control)
            || self.user_agent.as_ref().is_some_and(|value| {
                value.trim().is_empty()
                    || value.len() > 4_096
                    || value.chars().any(char::is_control)
            })
            || self.checkpoint_ref.as_ref().is_some_and(|value| {
                value.trim().is_empty()
                    || value.len() > 1_024
                    || value.chars().any(char::is_control)
            })
            || !matches!(self.dialog_policy.as_str(), "auto_dismiss" | "hold")
            || self.metadata.len() > MAX_SESSION_METADATA_ENTRIES
            || self.metadata.keys().any(|key| {
                key.is_empty()
                    || key.len() > MAX_SESSION_METADATA_KEY_BYTES
                    || key.trim() != key
                    || key.chars().any(char::is_control)
            })
            || self.metadata.values().any(|value| {
                value.len() > MAX_SESSION_METADATA_VALUE_BYTES
                    || value.chars().any(char::is_control)
            })
            || metadata_bytes.is_none_or(|bytes| bytes > MAX_SESSION_METADATA_BYTES)
        {
            return Err(ApiError::invalid_request(
                "session create request violates v1 bounds",
            ));
        }
        Ok(())
    }
}

pub fn decode_session_create(json: &str) -> Result<SessionCreateRequest, ApiError> {
    let request: SessionCreateRequest = serde_json::from_str(json)
        .map_err(|_| ApiError::invalid_request("invalid session create body"))?;
    request.validate()?;
    Ok(request)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ActionPayload {
    Navigate {
        url: String,
        wait_until: WaitUntil,
    },
    Reload,
    GoBack,
    GoForward,
    Click {
        node_ref: String,
    },
    DoubleClick {
        node_ref: String,
    },
    Hover {
        node_ref: String,
    },
    Fill {
        node_ref: String,
        value: String,
    },
    FillSecret {
        node_ref: String,
        secret_ref: String,
    },
    TypeText {
        text: String,
    },
    PressKey {
        key: String,
    },
    Scroll {
        delta_x: i64,
        delta_y: i64,
    },
    SelectOption {
        node_ref: String,
        values: Vec<String>,
    },
    SetFiles {
        node_ref: String,
        artifact_ids: Vec<ArtifactId>,
    },
    Focus {
        node_ref: String,
    },
    Blur {
        node_ref: String,
    },
    Check {
        node_ref: String,
    },
    Uncheck {
        node_ref: String,
    },
    HandleDialog {
        accept: bool,
        prompt_text: Option<String>,
    },
    Snapshot,
    GetText {
        node_ref: String,
    },
    GetHtml {
        node_ref: Option<String>,
    },
    GetUrl,
    GetTitle,
    GetAttribute {
        node_ref: String,
        name: String,
    },
    GetProperties {
        node_ref: String,
    },
    GetComputedStyle {
        node_ref: String,
    },
    QueryAll {
        selector: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        frame_path: Vec<String>,
    },
    ExtractTable {
        node_ref: String,
    },
    NewPage {
        url: Option<String>,
    },
    ClosePage,
    ActivatePage,
    WaitFor {
        condition: WaitCondition,
    },
    Evaluate {
        expression: String,
    },
    Screenshot {
        #[serde(default)]
        options: ScreenshotOptions,
    },
    Pdf {
        #[serde(default)]
        options: PdfOptions,
    },
    Scrape {
        #[serde(default)]
        options: ScrapeOptions,
    },
    Checkpoint {
        #[serde(default)]
        origins: Vec<String>,
    },
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaitUntil {
    Domcontentloaded,
    Load,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum WaitCondition {
    SelectorAttached { selector: String },
    SelectorVisible { selector: String },
    SelectorHidden { selector: String },
    UrlMatches { pattern: String },
    LoadState { state: WaitUntil },
    NetworkQuiet { quiet_ms: u64 },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionSubmitRequest {
    pub page_id: PageId,
    pub if_session_incarnation: u64,
    pub execution_timeout_ms: u64,
    pub action: ActionPayload,
}

impl ActionSubmitRequest {
    pub fn validate(&self) -> Result<(), ApiError> {
        let canonical_size = serde_json::to_vec(self)
            .map_err(|_| ApiError::invalid_request("action request violates v1 bounds"))?
            .len();
        if self.if_session_incarnation == 0
            || self.execution_timeout_ms == 0
            || self.execution_timeout_ms > 300_000
            || canonical_size > MAX_ACTION_BODY_BYTES
        {
            return Err(ApiError::invalid_request(
                "action request violates v1 bounds",
            ));
        }
        let valid_node_ref = |value: &str| {
            !value.is_empty()
                && value.trim() == value
                && value.len() <= 1_024
                && !value.chars().any(char::is_control)
        };
        let valid_selector = |value: &str| {
            !value.is_empty()
                && value.len() <= MAX_ACTION_SELECTOR_BYTES
                && !value.chars().any(char::is_control)
        };
        let valid_url = |value: &str| {
            value.len() <= MAX_ACTION_SELECTOR_BYTES
                && (value == "about:blank"
                    || Url::parse(value)
                        .map(|url| matches!(url.scheme(), "http" | "https"))
                        .unwrap_or(false))
        };
        let invalid = match &self.action {
            ActionPayload::Navigate { url, .. } => !valid_url(url),
            ActionPayload::Click { node_ref }
            | ActionPayload::DoubleClick { node_ref }
            | ActionPayload::Hover { node_ref }
            | ActionPayload::Focus { node_ref }
            | ActionPayload::Blur { node_ref }
            | ActionPayload::Check { node_ref }
            | ActionPayload::Uncheck { node_ref }
            | ActionPayload::GetText { node_ref }
            | ActionPayload::GetProperties { node_ref }
            | ActionPayload::GetComputedStyle { node_ref }
            | ActionPayload::ExtractTable { node_ref } => !valid_node_ref(node_ref),
            ActionPayload::Fill { node_ref, value } => {
                !valid_node_ref(node_ref) || value.len() > 65_536
            }
            ActionPayload::FillSecret {
                node_ref,
                secret_ref,
            } => {
                !valid_node_ref(node_ref)
                    || secret_ref.is_empty()
                    || secret_ref.trim() != secret_ref
                    || secret_ref.len() > 1_024
                    || secret_ref.chars().any(char::is_control)
            }
            ActionPayload::TypeText { text } => text.is_empty() || text.len() > 65_536,
            ActionPayload::PressKey { key } => {
                browserd_core::input::resolve_key_stroke(key).is_none()
            }
            ActionPayload::Scroll { delta_x, delta_y } => {
                delta_x.unsigned_abs() > 1_000_000 || delta_y.unsigned_abs() > 1_000_000
            }
            ActionPayload::SelectOption { node_ref, values } => {
                !valid_node_ref(node_ref)
                    || values.is_empty()
                    || values.len() > 128
                    || values.iter().any(|value| value.len() > 4_096)
            }
            ActionPayload::SetFiles {
                node_ref,
                artifact_ids,
            } => {
                !valid_node_ref(node_ref)
                    || artifact_ids.is_empty()
                    || artifact_ids.len() > 128
                    || artifact_ids
                        .iter()
                        .enumerate()
                        .any(|(index, id)| artifact_ids[..index].contains(id))
            }
            ActionPayload::HandleDialog { prompt_text, .. } => prompt_text
                .as_ref()
                .is_some_and(|prompt| prompt.len() > 65_536),
            ActionPayload::GetHtml { node_ref } => node_ref
                .as_ref()
                .is_some_and(|node_ref| !valid_node_ref(node_ref)),
            ActionPayload::GetAttribute { node_ref, name } => {
                !valid_node_ref(node_ref)
                    || name.is_empty()
                    || name.len() > 256
                    || name.chars().any(char::is_control)
            }
            ActionPayload::QueryAll {
                selector,
                frame_path,
            } => {
                !valid_selector(selector)
                    || frame_path.len() > MAX_ACTION_FRAME_PATH_DEPTH
                    || frame_path.iter().any(|selector| !valid_selector(selector))
                    || frame_path.iter().map(String::len).sum::<usize>()
                        > MAX_ACTION_FRAME_PATH_BYTES
            }
            ActionPayload::NewPage { url } => url.as_ref().is_some_and(|url| !valid_url(url)),
            ActionPayload::WaitFor { condition } => {
                !browserd_core::input::wait_fits(self.execution_timeout_ms, None)
                    || match condition {
                        WaitCondition::SelectorAttached { selector }
                        | WaitCondition::SelectorVisible { selector }
                        | WaitCondition::SelectorHidden { selector } => !valid_selector(selector),
                        WaitCondition::UrlMatches { pattern } => !valid_selector(pattern),
                        WaitCondition::LoadState { .. } => false,
                        WaitCondition::NetworkQuiet { quiet_ms } => {
                            !browserd_core::input::wait_fits(
                                self.execution_timeout_ms,
                                Some(*quiet_ms),
                            )
                        }
                    }
            }
            ActionPayload::Evaluate { expression } => {
                expression.trim().is_empty() || expression.len() > MAX_EVALUATE_SOURCE_BYTES
            }
            ActionPayload::Reload
            | ActionPayload::GoBack
            | ActionPayload::GoForward
            | ActionPayload::Snapshot
            | ActionPayload::GetUrl
            | ActionPayload::GetTitle
            | ActionPayload::ClosePage
            | ActionPayload::ActivatePage => false,
            ActionPayload::Checkpoint { origins } => !valid_checkpoint_origins(origins),
            ActionPayload::Screenshot { options } => !options.validate(),
            ActionPayload::Pdf { options } => !options.validate(),
            ActionPayload::Scrape { options } => !options.validate(),
        };
        if invalid {
            return Err(ApiError::invalid_request(
                "action request violates v1 bounds",
            ));
        }
        Ok(())
    }
}

fn valid_checkpoint_origins(origins: &[String]) -> bool {
    origins.len() <= 16
        && origins.iter().enumerate().all(|(index, value)| {
            value.len() <= 2048
                && Origin::parse(value).is_ok_and(|origin| origin.as_str() == value)
                && !origins[..index].contains(value)
        })
}

pub fn decode_action_submit(json: &str) -> Result<ActionSubmitRequest, ApiError> {
    if json.len() > MAX_ACTION_BODY_BYTES {
        return Err(ApiError::invalid_request("invalid action submit body"));
    }
    let request: ActionSubmitRequest = serde_json::from_str(json)
        .map_err(|_| ApiError::invalid_request("invalid action submit body"))?;
    request.validate()?;
    Ok(request)
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolutionRequestKind {
    ConfirmedExecuted,
    ConfirmedNotExecuted,
    Abandoned,
}

impl From<ResolutionRequestKind> for ResolutionKind {
    fn from(value: ResolutionRequestKind) -> Self {
        match value {
            ResolutionRequestKind::ConfirmedExecuted => Self::ConfirmedExecuted,
            ResolutionRequestKind::ConfirmedNotExecuted => Self::ConfirmedNotExecuted,
            ResolutionRequestKind::Abandoned => Self::Abandoned,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActionResolveBody {
    pub resolution: ResolutionRequestKind,
    pub basis: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl ActionResolveBody {
    fn validate(&self) -> Result<(), ApiError> {
        if self.note.is_some() {
            return Err(ApiError::invalid_request("resolution note is unsupported"));
        }
        if !ResolutionAnnotation::is_valid_basis(&self.basis) {
            return Err(ApiError::invalid_request("resolution basis is invalid"));
        }
        Ok(())
    }
}

pub fn decode_action_resolve(json: &str) -> Result<ActionResolveBody, ApiError> {
    let request: ActionResolveBody = serde_json::from_str(json)
        .map_err(|_| ApiError::invalid_request("invalid action resolution body"))?;
    request.validate()?;
    Ok(request)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GrpcCode {
    Ok,
    InvalidArgument,
    Unauthenticated,
    PermissionDenied,
    NotFound,
    AlreadyExists,
    FailedPrecondition,
    ResourceExhausted,
    Unavailable,
    DeadlineExceeded,
    Internal,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApiErrorCode(ErrorCode);

impl From<ErrorCode> for ApiErrorCode {
    fn from(value: ErrorCode) -> Self {
        Self(value)
    }
}

impl ApiErrorCode {
    #[must_use]
    pub const fn core(self) -> ErrorCode {
        self.0
    }

    #[must_use]
    pub fn mapping(self) -> ErrorMapping {
        let semantics = self.0.semantics();
        let grpc_code = match self.0 {
            ErrorCode::InvalidRequest => GrpcCode::InvalidArgument,
            ErrorCode::Unauthenticated => GrpcCode::Unauthenticated,
            ErrorCode::PermissionDenied | ErrorCode::NetworkPolicyDenied => {
                GrpcCode::PermissionDenied
            }
            ErrorCode::SessionNotFound | ErrorCode::OperationNotFound | ErrorCode::PageNotFound => {
                GrpcCode::NotFound
            }
            ErrorCode::IdempotencyConflict => GrpcCode::AlreadyExists,
            ErrorCode::ActionTimeout => GrpcCode::DeadlineExceeded,
            ErrorCode::TenantQuotaExceeded
            | ErrorCode::RateLimited
            | ErrorCode::NetworkBudgetExceeded
            | ErrorCode::ArtifactTooLarge
            | ErrorCode::SnapshotTooLarge
            | ErrorCode::TargetLimitExceeded => GrpcCode::ResourceExhausted,
            ErrorCode::ActionOutcomeUnknown => GrpcCode::Ok,
            ErrorCode::Internal => GrpcCode::Internal,
            ErrorCode::QueueTimeout
            | ErrorCode::GlobalCapacityExceeded
            | ErrorCode::BrowserStartFailed
            | ErrorCode::ContextCreateFailed
            | ErrorCode::TargetBootstrapFailed
            | ErrorCode::BrowserCrashed
            | ErrorCode::WorkerLost
            | ErrorCode::WorkerUnavailable
            | ErrorCode::AuditUnavailable
            | ErrorCode::ActionAdmissionTimeout => GrpcCode::Unavailable,
            ErrorCode::StaleNodeRef
            | ErrorCode::StaleDocumentRef
            | ErrorCode::SnapshotStale
            | ErrorCode::GenerationMismatch
            | ErrorCode::PlacementMismatch
            | ErrorCode::ApprovalStale
            | ErrorCode::SessionControlledByHuman
            | ErrorCode::ReconciliationRequired
            | ErrorCode::ActionResolutionInvalid
            | ErrorCode::SessionExpired => GrpcCode::FailedPrecondition,
        };
        ErrorMapping {
            http_status: semantics.http_statuses()[0],
            grpc_code,
            retry_class: semantics.retry_class(),
            representation: semantics.response_representation(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ErrorMapping {
    http_status: u16,
    grpc_code: GrpcCode,
    retry_class: RetryClass,
    representation: ResponseRepresentation,
}

impl ErrorMapping {
    #[must_use]
    pub const fn http_status(self) -> u16 {
        self.http_status
    }

    #[must_use]
    pub const fn grpc_code(self) -> GrpcCode {
        self.grpc_code
    }

    #[must_use]
    pub const fn retry_class(self) -> RetryClass {
        self.retry_class
    }

    #[must_use]
    pub const fn representation(self) -> ResponseRepresentation {
        self.representation
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApiError {
    code: ErrorCode,
    message: String,
    details: BTreeMap<String, String>,
    retryable: bool,
    trace_id: Uuid,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OperationFailure {
    pub code: String,
    pub message: String,
    pub retryable: bool,
    pub details: BTreeMap<String, String>,
}

impl ApiError {
    #[must_use]
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        let retryable = code.semantics().retry_class() != RetryClass::Never;
        Self {
            code,
            message: message.into(),
            details: BTreeMap::new(),
            retryable,
            trace_id: Uuid::now_v7(),
        }
    }

    #[must_use]
    pub fn invalid_request(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidRequest, message)
    }

    #[must_use]
    pub const fn code(&self) -> ErrorCode {
        self.code
    }

    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    #[must_use]
    pub const fn details(&self) -> &BTreeMap<String, String> {
        &self.details
    }

    #[must_use]
    pub fn with_failure_metadata(
        mut self,
        retryable: bool,
        details: BTreeMap<String, String>,
    ) -> Self {
        self.retryable = retryable;
        self.details = details;
        self
    }

    #[must_use]
    pub const fn retryable(&self) -> bool {
        self.retryable
    }

    #[must_use]
    pub const fn trace_id(&self) -> Uuid {
        self.trace_id
    }

    #[must_use]
    pub fn mapping(&self) -> ErrorMapping {
        ApiErrorCode::from(self.code).mapping()
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ApiError {}

#[derive(Clone, Debug)]
pub struct ApiEnvelope<T> {
    data: T,
    trace_id: Uuid,
}

impl<T> ApiEnvelope<T> {
    #[must_use]
    pub fn new(data: T) -> Self {
        Self {
            data,
            trace_id: Uuid::now_v7(),
        }
    }

    #[must_use]
    pub const fn data(&self) -> &T {
        &self.data
    }

    #[must_use]
    pub const fn trace_id(&self) -> Uuid {
        self.trace_id
    }
}

#[derive(Clone, Debug)]
pub struct OperationEnvelope {
    id: OperationId,
    state: CreateOperationState,
    poll_url: String,
    session: Option<SessionResource>,
    failure: Option<OperationFailure>,
}

impl OperationEnvelope {
    #[must_use]
    pub const fn id(&self) -> &OperationId {
        &self.id
    }

    #[must_use]
    pub const fn state(&self) -> CreateOperationState {
        self.state
    }

    #[must_use]
    pub fn poll_url(&self) -> &str {
        &self.poll_url
    }

    #[must_use]
    pub const fn session(&self) -> Option<&SessionResource> {
        self.session.as_ref()
    }

    #[must_use]
    pub const fn failure(&self) -> Option<&OperationFailure> {
        self.failure.as_ref()
    }

    #[must_use]
    pub fn public_value(&self) -> serde_json::Value {
        let state = match self.state {
            CreateOperationState::Accepted => "accepted",
            CreateOperationState::Queued => "queued",
            CreateOperationState::Reserving => "reserving",
            CreateOperationState::Creating => "creating",
            CreateOperationState::Succeeded => "succeeded",
            CreateOperationState::TimedOut => "timed_out",
            CreateOperationState::Cancelled => "cancelled",
            CreateOperationState::Failed => "failed",
        };
        let session = self.session.as_ref().map(SessionResource::public_value);
        serde_json::json!({ "id": self.id, "state": state, "poll_url": self.poll_url, "session": session, "failure": self.failure })
    }
}

#[derive(Clone, Debug)]
pub struct SessionCreateResponse {
    operation: OperationEnvelope,
}

impl SessionCreateResponse {
    #[must_use]
    pub const fn operation(&self) -> &OperationEnvelope {
        &self.operation
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionResource {
    /// Populated on individual session reads when a mutation blocks further writes.
    pub reconciliation_action_id: Option<ActionId>,
    pub backend: browserd_core::SessionBackend,
    pub id: SessionId,
    pub lifecycle: SessionLifecycle,
    pub incarnation: u64,
    pub requested_isolation: IsolationProfile,
    pub effective_isolation: IsolationProfile,
    pub metadata: BTreeMap<String, String>,
}

impl SessionResource {
    /// The public resource keeps both historical state field names equal. Durable storage
    /// continues to use `lifecycle`; single-session HTTP readers retain `state`.
    #[must_use]
    pub fn public_value(&self) -> serde_json::Value {
        let lifecycle = match self.lifecycle {
            SessionLifecycle::Creating => "creating",
            SessionLifecycle::Ready => "ready",
            SessionLifecycle::Closing => "closing",
            SessionLifecycle::Closed => "closed",
            SessionLifecycle::Failed => "failed",
        };
        let isolation_name = |profile| match profile {
            IsolationProfile::SharedContext => "shared_context",
            IsolationProfile::TenantDedicatedShard => "tenant_dedicated_shard",
            IsolationProfile::DedicatedProcess => "dedicated_process",
            IsolationProfile::DedicatedWorker => "dedicated_worker",
        };
        let mut value = serde_json::json!({
            "id": self.id,
            "backend": self.backend,
            "state": lifecycle,
            "lifecycle": lifecycle,
            "incarnation": self.incarnation,
            "requested_isolation": isolation_name(self.requested_isolation),
            "effective_isolation": isolation_name(self.effective_isolation),
            "metadata": self.metadata,
        });
        if let Some(id) = &self.reconciliation_action_id {
            value["reconciliation_action_id"] = serde_json::json!(id);
        }
        value
    }
}

#[derive(Clone, Debug)]
pub struct SessionListQuery {
    pub lifecycle: Option<SessionLifecycle>,
    pub isolation: Option<IsolationProfile>,
    pub metadata_key: Option<String>,
    pub limit: usize,
    pub page_token: Option<String>,
}

impl Default for SessionListQuery {
    fn default() -> Self {
        Self {
            lifecycle: None,
            isolation: None,
            metadata_key: None,
            limit: 50,
            page_token: None,
        }
    }
}

impl SessionListQuery {
    pub fn validate(&self) -> Result<(), ApiError> {
        if !(1..=100).contains(&self.limit)
            || self.metadata_key.as_ref().is_some_and(|key| {
                key.is_empty()
                    || key.len() > MAX_SESSION_METADATA_KEY_BYTES
                    || key.trim() != key
                    || key.chars().any(char::is_control)
            })
            || self
                .page_token
                .as_ref()
                .is_some_and(|token| token.is_empty() || token.len() > 256)
        {
            return Err(ApiError::invalid_request("invalid session list query"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct SessionListPage {
    items: Vec<SessionResource>,
    next_page_token: Option<String>,
}

/// Tenant/filter-bound pagination position shared by local and durable directory projections.
pub struct SessionListCursor {
    after: Option<SessionId>,
    ceiling: Option<SessionId>,
    filter_hash: [u8; 32],
}
impl SessionListCursor {
    pub const fn after(&self) -> Option<&SessionId> {
        self.after.as_ref()
    }
    pub const fn ceiling(&self) -> Option<&SessionId> {
        self.ceiling.as_ref()
    }
}
impl SessionListQuery {
    pub fn cursor_for(&self, tenant: &TenantId) -> Result<SessionListCursor, ApiError> {
        self.validate()?;
        let mut hash = Sha256::new();
        hash.update(b"browserd-session-list-v1\0");
        hash.update(tenant.as_bytes());
        hash.update([match self.lifecycle {
            None => 0,
            Some(SessionLifecycle::Creating) => 1,
            Some(SessionLifecycle::Ready) => 2,
            Some(SessionLifecycle::Closing) => 3,
            Some(SessionLifecycle::Closed) => 4,
            Some(SessionLifecycle::Failed) => 5,
        }]);
        hash.update([match self.isolation {
            None => 0,
            Some(IsolationProfile::SharedContext) => 1,
            Some(IsolationProfile::TenantDedicatedShard) => 2,
            Some(IsolationProfile::DedicatedProcess) => 3,
            Some(IsolationProfile::DedicatedWorker) => 4,
        }]);
        if let Some(key) = &self.metadata_key {
            hash.update((key.len() as u64).to_be_bytes());
            hash.update(key.as_bytes());
        }
        let filter_hash = hash.finalize().into();
        let (after, ceiling) = if let Some(token) = &self.page_token {
            let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(token)
                .map_err(|_| ApiError::invalid_request("invalid session page token"))?;
            if raw.len() != 65 || raw[0] != 1 || raw[33..] != filter_hash {
                return Err(ApiError::invalid_request("invalid session page token"));
            }
            let after = SessionId::from_uuid(Uuid::from_bytes(
                raw[1..17]
                    .try_into()
                    .map_err(|_| ApiError::invalid_request("invalid session page token"))?,
            ))
            .map_err(|_| ApiError::invalid_request("invalid session page token"))?;
            let ceiling = SessionId::from_uuid(Uuid::from_bytes(
                raw[17..33]
                    .try_into()
                    .map_err(|_| ApiError::invalid_request("invalid session page token"))?,
            ))
            .map_err(|_| ApiError::invalid_request("invalid session page token"))?;
            (Some(after), Some(ceiling))
        } else {
            (None, None)
        };
        Ok(SessionListCursor {
            after,
            ceiling,
            filter_hash,
        })
    }
}

impl SessionListPage {
    /// Build one filtered page from at most 256 already tenant-scoped, ordered directory rows.
    /// Lifecycle is the directory's last confirmed observation, not a fresh worker liveness claim.
    pub fn from_bounded_resources(
        tenant: &TenantId,
        query: &SessionListQuery,
        rows: Vec<SessionResource>,
        ceiling: Option<SessionId>,
        source_has_more: bool,
    ) -> Result<Self, ApiError> {
        let cursor = query.cursor_for(tenant)?;
        if rows.len() > 256
            || rows.windows(2).any(|pair| pair[0].id >= pair[1].id)
            || cursor
                .ceiling
                .as_ref()
                .zip(ceiling.as_ref())
                .is_some_and(|(expected, actual)| expected != actual)
            || rows.iter().any(|row| {
                cursor.after.as_ref().is_some_and(|after| row.id <= *after)
                    || ceiling.as_ref().is_none_or(|end| row.id > *end)
            })
        {
            return Err(ApiError::new(
                ErrorCode::Internal,
                "invalid session directory page",
            ));
        }
        let mut eligible = Vec::with_capacity(query.limit);
        let mut last_examined = None;
        let mut has_more = source_has_more;
        for row in rows {
            let matches = query.lifecycle.is_none_or(|phase| row.lifecycle == phase)
                && query
                    .isolation
                    .is_none_or(|isolation| row.effective_isolation == isolation)
                && query
                    .metadata_key
                    .as_ref()
                    .is_none_or(|key| row.metadata.contains_key(key));
            if matches && eligible.len() == query.limit {
                has_more = true;
                break;
            }
            last_examined = Some(row.id.clone());
            if matches {
                eligible.push(row);
            }
        }
        let next_page_token = if has_more {
            let after = last_examined
                .as_ref()
                .ok_or_else(|| ApiError::new(ErrorCode::Internal, "pagination invariant failed"))?;
            let ceiling = ceiling
                .as_ref()
                .ok_or_else(|| ApiError::new(ErrorCode::Internal, "pagination invariant failed"))?;
            let mut raw = Vec::with_capacity(65);
            raw.push(1);
            raw.extend_from_slice(after.as_bytes());
            raw.extend_from_slice(ceiling.as_bytes());
            raw.extend_from_slice(&cursor.filter_hash);
            Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw))
        } else {
            None
        };
        Ok(Self {
            items: eligible,
            next_page_token,
        })
    }
    #[must_use]
    pub fn items(&self) -> &[SessionResource] {
        &self.items
    }

    #[must_use]
    pub fn next_page_token(&self) -> Option<&str> {
        self.next_page_token.as_deref()
    }
}

struct CatalogEntry {
    session: SessionResource,
    /// Last time this entry was written; drives terminal-session reclamation (BRD-018).
    updated_at: DateTime<Utc>,
}

#[derive(Default)]
pub struct SessionCatalog {
    state: Mutex<SessionCatalogState>,
}

#[derive(Default)]
struct SessionCatalogState {
    tenants: BTreeMap<TenantId, BTreeMap<SessionId, CatalogEntry>>,
    entries: usize,
    gc_after: Option<(TenantId, SessionId)>,
}
impl SessionCatalogState {
    fn gc_scan(
        &self,
        after: Option<&(TenantId, SessionId)>,
        now: DateTime<Utc>,
        retention: ChronoDuration,
    ) -> Vec<(TenantId, SessionId, bool)> {
        let mut selected = Vec::with_capacity(32);
        for (tenant, rows) in self.tenants.range((
            after.map_or(std::ops::Bound::Unbounded, |(tenant, _)| {
                std::ops::Bound::Included(tenant)
            }),
            std::ops::Bound::Unbounded,
        )) {
            let lower = after
                .filter(|(previous, _)| previous == tenant)
                .map_or(std::ops::Bound::Unbounded, |(_, session)| {
                    std::ops::Bound::Excluded(session)
                });
            for (session, row) in rows.range((lower, std::ops::Bound::Unbounded)) {
                let eligible = matches!(
                    row.session.lifecycle,
                    SessionLifecycle::Closed | SessionLifecycle::Failed
                ) && now.signed_duration_since(row.updated_at) >= retention;
                selected.push((tenant.clone(), session.clone(), eligible));
                if selected.len() == 32 {
                    break;
                }
            }
            if selected.len() == 32 {
                break;
            }
        }
        selected
    }
}

impl SessionCatalog {
    pub fn upsert(
        &self,
        tenant_id: TenantId,
        session: SessionResource,
        now: DateTime<Utc>,
    ) -> Result<(), ApiError> {
        let mut state = self.state.lock().map_err(|_| {
            ApiError::new(ErrorCode::WorkerUnavailable, "session catalog unavailable")
        })?;
        let previous = state
            .tenants
            .get(&tenant_id)
            .and_then(|rows| rows.get(&session.id));
        if previous.is_none() && state.entries >= 16_384 {
            return Err(ApiError::new(
                ErrorCode::GlobalCapacityExceeded,
                "session catalog is full",
            ));
        }
        // Polling the same terminal resource does not extend its retention horizon.
        let updated_at = previous
            .filter(|row| {
                matches!(
                    row.session.lifecycle,
                    SessionLifecycle::Closed | SessionLifecycle::Failed
                ) && row.session.lifecycle == session.lifecycle
            })
            .map_or(now, |row| row.updated_at);
        let inserted = state
            .tenants
            .entry(tenant_id)
            .or_default()
            .insert(
                session.id.clone(),
                CatalogEntry {
                    session,
                    updated_at,
                },
            )
            .is_none();
        state.entries += usize::from(inserted);
        Ok(())
    }

    /// Drop terminal (`Closed`/`Failed`) catalog entries whose last write is older than `retention`,
    /// so the listing store stays bounded under session churn while a recently-closed session stays
    /// listable for the retention window (BRD-018). Active sessions are never dropped, regardless of
    /// age. Returns the number of entries reclaimed.
    pub fn reclaim(
        &self,
        now: DateTime<Utc>,
        retention: ChronoDuration,
    ) -> Result<usize, ApiError> {
        let mut state = self.state.lock().map_err(|_| {
            ApiError::new(ErrorCode::WorkerUnavailable, "session catalog unavailable")
        })?;
        let after = state.gc_after.clone();
        let mut selected = state.gc_scan(after.as_ref(), now, retention);
        if selected.is_empty() && after.is_some() {
            selected = state.gc_scan(None, now, retention);
        }
        state.gc_after = selected
            .last()
            .map(|(tenant, session, _)| (tenant.clone(), session.clone()));
        let mut removed = 0;
        for (tenant, session, eligible) in selected {
            if eligible {
                if let Some(rows) = state.tenants.get_mut(&tenant) {
                    removed += usize::from(rows.remove(&session).is_some());
                }
                if state.tenants.get(&tenant).is_some_and(BTreeMap::is_empty) {
                    state.tenants.remove(&tenant);
                }
            }
        }
        state.entries -= removed;
        Ok(removed)
    }

    pub fn list(
        &self,
        tenant_id: &TenantId,
        query: &SessionListQuery,
    ) -> Result<SessionListPage, ApiError> {
        let cursor = query.cursor_for(tenant_id)?;
        let after = cursor.after;
        let ceiling = cursor.ceiling;

        let state = self.state.lock().map_err(|_| {
            ApiError::new(ErrorCode::WorkerUnavailable, "session catalog unavailable")
        })?;
        let Some(rows) = state.tenants.get(tenant_id) else {
            return Ok(SessionListPage {
                items: Vec::new(),
                next_page_token: None,
            });
        };
        let ceiling = ceiling.or_else(|| rows.last_key_value().map(|(session, _)| session.clone()));
        if after
            .as_ref()
            .zip(ceiling.as_ref())
            .is_some_and(|(after, ceiling)| after >= ceiling)
        {
            return Ok(SessionListPage {
                items: Vec::new(),
                next_page_token: None,
            });
        }
        let lower = after
            .as_ref()
            .map_or(std::ops::Bound::Unbounded, std::ops::Bound::Excluded);
        let upper = ceiling
            .as_ref()
            .map_or(std::ops::Bound::Unbounded, std::ops::Bound::Included);
        let mut candidates = rows.range((lower, upper)).peekable();
        let mut resources = Vec::with_capacity(256);
        for _ in 0..256 {
            let Some((_, entry)) = candidates.next() else {
                break;
            };
            resources.push(entry.session.clone());
        }
        SessionListPage::from_bounded_resources(
            tenant_id,
            query,
            resources,
            ceiling,
            candidates.peek().is_some(),
        )
    }
}

#[derive(Clone, Debug)]
pub struct PageListRequest {
    pub session_id: SessionId,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageCreateBody {
    pub url: Option<String>,
}

impl PageCreateBody {
    pub fn validate(&self) -> Result<(), ApiError> {
        if let Some(value) = &self.url
            && (value.len() > 2_048
                || (value != "about:blank"
                    && Url::parse(value)
                        .map(|url| !matches!(url.scheme(), "http" | "https"))
                        .unwrap_or(true)))
        {
            return Err(ApiError::invalid_request("invalid initial page URL"));
        }
        Ok(())
    }
}

pub fn decode_page_create(json: &str) -> Result<PageCreateBody, ApiError> {
    let body: PageCreateBody = serde_json::from_str(json)
        .map_err(|_| ApiError::invalid_request("invalid page create body"))?;
    body.validate()?;
    Ok(body)
}

#[derive(Clone, Debug)]
pub struct PageCreateRequest {
    pub session_id: SessionId,
    pub body: PageCreateBody,
}

#[derive(Clone, Debug)]
pub struct PageDeleteRequest {
    pub session_id: SessionId,
    pub page_id: PageId,
}

#[derive(Clone, Debug)]
pub struct PageActivateRequest {
    pub session_id: SessionId,
    pub page_id: PageId,
}

#[derive(Clone, Debug)]
pub struct PageResource {
    pub session_id: SessionId,
    pub page_id: PageId,
    pub active: bool,
    pub target_incarnation: u64,
    pub document_epoch: u64,
    pub url_revision: u64,
}

impl PageResource {
    #[must_use]
    pub fn public_value(&self) -> serde_json::Value {
        serde_json::json!({
            "id": self.page_id,
            "session_id": self.session_id,
            "active": self.active,
            "target_incarnation": self.target_incarnation,
            "document_epoch": self.document_epoch,
            "url_revision": self.url_revision,
        })
    }
}

#[derive(Clone, Debug)]
pub struct SessionReconnectRequest {
    pub session_id: SessionId,
    pub token: ReconnectToken,
    pub binding: ClientBinding,
    pub now: SessionTime,
}

#[derive(Clone, Debug)]
pub struct SessionTransferRequest {
    pub session_id: SessionId,
    pub current_fence: OwnershipFence,
    pub new_worker_id: WorkerId,
    pub new_worker_epoch: u64,
    pub now: SessionTime,
}

#[derive(Clone, Debug)]
pub struct ActionSubmitCommand {
    pub session_id: SessionId,
    pub idempotency_key: Uuid,
    pub body: ActionSubmitRequest,
}

pub struct ActionSubmissionAdapter<J> {
    ledger: Arc<ActionLedger<J>>,
}

impl<J> ActionSubmissionAdapter<J>
where
    J: DurableActionJournal,
{
    #[must_use]
    pub const fn new(ledger: Arc<ActionLedger<J>>) -> Self {
        Self { ledger }
    }

    pub fn submit(
        &self,
        fence: browserd_core::PlacementFence,
        command: ActionSubmitCommand,
    ) -> Result<AcceptDecision, ApiError> {
        command.body.validate()?;
        if command.idempotency_key.is_nil() {
            return Err(ApiError::invalid_request(
                "Idempotency-Key must not be the nil UUID",
            ));
        }
        if self.ledger.session().session_id() != &command.session_id {
            return Err(ApiError::new(
                ErrorCode::SessionNotFound,
                "session does not own this action ledger",
            ));
        }
        if fence.session_incarnation != command.body.if_session_incarnation {
            return Err(ApiError::new(
                ErrorCode::GenerationMismatch,
                "session incarnation precondition failed",
            ));
        }
        let canonical = serde_json::to_value(&command.body)
            .map_err(|_| ApiError::new(ErrorCode::Internal, "request canonicalization failed"))?;
        let canonical = CanonicalRequestHash::from_json(&canonical);
        let kind = if matches!(
            command.body.action,
            ActionPayload::Snapshot
                | ActionPayload::GetText { .. }
                | ActionPayload::GetHtml { .. }
                | ActionPayload::GetUrl
                | ActionPayload::GetTitle
                | ActionPayload::GetAttribute { .. }
                | ActionPayload::GetProperties { .. }
                | ActionPayload::GetComputedStyle { .. }
                | ActionPayload::QueryAll { .. }
                | ActionPayload::ExtractTable { .. }
                | ActionPayload::Screenshot { .. }
                | ActionPayload::Pdf { .. }
                | ActionPayload::Scrape { .. }
                | ActionPayload::Checkpoint { .. }
        ) {
            ActionKind::ReadOnly
        } else {
            ActionKind::Mutating
        };
        self.ledger
            .accept(
                fence,
                ActionRequest::new(
                    ActionIdempotencyKey::new(command.idempotency_key.to_string()),
                    ActionCanonicalRequestHash::new(*canonical.as_bytes()),
                    kind,
                )
                .with_result_budget(
                    if matches!(command.body.action, ActionPayload::Snapshot) {
                        browserd_actions::ActionResultBudget::Snapshot
                    } else {
                        browserd_actions::ActionResultBudget::Standard
                    },
                ),
            )
            .map_err(|error| match error {
                ActionLedgerError::IdempotencyConflict { .. } => {
                    ApiError::new(ErrorCode::IdempotencyConflict, "idempotency body conflict")
                }
                ActionLedgerError::StaleFence { .. } => {
                    ApiError::new(ErrorCode::PlacementMismatch, "stale placement fence")
                }
                ActionLedgerError::ActionNotFound => {
                    ApiError::new(ErrorCode::SessionNotFound, "action ledger not found")
                }
                ActionLedgerError::JournalUnavailable(_) | ActionLedgerError::StateUnavailable => {
                    ApiError::new(ErrorCode::WorkerUnavailable, "action state unavailable")
                }
                _ => ApiError::new(ErrorCode::Internal, "action submission failed"),
            })
    }
}

#[derive(Clone, Debug)]
pub struct ActionGetRequest {
    pub session_id: SessionId,
    pub action_id: ActionId,
}

#[derive(Clone, Debug)]
pub struct ActionResolveRequest {
    pub session_id: SessionId,
    pub action_id: ActionId,
    pub body: ActionResolveBody,
}

#[derive(Clone, Debug)]
pub struct ViewerTicketRequest {
    pub session_id: SessionId,
    pub session_incarnation: u64,
    pub scopes: ViewerScopes,
    pub ttl: StdDuration,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ViewerScopeRequest {
    pub read: bool,
    pub control: bool,
    pub admin: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ViewerTicketBody {
    pub scopes: ViewerScopeRequest,
    pub ttl_seconds: u64,
}

impl ViewerTicketBody {
    pub fn into_request(
        self,
        session_id: SessionId,
        session_incarnation: u64,
    ) -> Result<ViewerTicketRequest, ApiError> {
        if session_incarnation == 0
            || self.ttl_seconds == 0
            || !self.scopes.read
            || (self.scopes.admin && !self.scopes.control)
        {
            return Err(ApiError::invalid_request(
                "viewer ticket requires incarnation, TTL, and read scope",
            ));
        }
        Ok(ViewerTicketRequest {
            session_id,
            session_incarnation,
            scopes: ViewerScopes::new(self.scopes.read, self.scopes.control, self.scopes.admin),
            ttl: StdDuration::from_secs(self.ttl_seconds),
        })
    }
}

pub fn decode_viewer_ticket(json: &str) -> Result<ViewerTicketBody, ApiError> {
    serde_json::from_str(json).map_err(|_| ApiError::invalid_request("invalid viewer ticket body"))
}

#[derive(Clone, Debug)]
pub struct ArtifactMetadata {
    pub key: ArtifactKey,
    pub state: ArtifactState,
    pub checksum_sha256: Option<[u8; 32]>,
    pub size_bytes: Option<u64>,
    pub content_type: Option<String>,
    pub source_origin: Option<String>,
    /// Original upload basename for display; never a filesystem path or download header.
    pub display_filename: Option<String>,
}

impl ArtifactMetadata {
    pub fn validate_display_filename(&self) -> Result<(), ApiError> {
        if self
            .display_filename
            .as_deref()
            .is_some_and(|name| !valid_artifact_display_filename(name))
        {
            return Err(ApiError::invalid_request(
                "invalid artifact display filename",
            ));
        }
        Ok(())
    }
}

fn valid_artifact_display_filename(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && !matches!(value, "." | "..")
        && !value.contains(['/', '\\'])
        && !value.chars().any(char::is_control)
}

#[derive(Clone, Debug)]
pub struct ArtifactRequest {
    pub session_id: SessionId,
    pub artifact_id: ArtifactId,
}

#[derive(Clone, Debug)]
pub struct ArtifactListRequest {
    pub session_id: SessionId,
    pub after: Option<ArtifactId>,
    pub limit: usize,
}

impl ArtifactListRequest {
    pub fn validate(&self) -> Result<(), ApiError> {
        if !(1..=100).contains(&self.limit) {
            return Err(ApiError::invalid_request("artifact limit must be 1..=100"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct ArtifactListPage {
    pub items: Vec<ArtifactMetadata>,
    pub next_cursor: Option<ArtifactId>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactUploadBody {
    pub display_filename: String,
    pub declared_content_type: Option<String>,
    pub expected_size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_base64: Option<String>,
}

impl ArtifactUploadBody {
    /// The JSON ingress is deliberately bounded; larger generated files use streaming reads.
    pub fn decode_bytes(&self) -> Result<Vec<u8>, ApiError> {
        let data = self
            .data_base64
            .as_deref()
            .ok_or_else(|| ApiError::invalid_request("artifact data_base64 is required"))?;
        if data.len() > 699_052 || self.expected_size_bytes > 524_288 {
            return Err(ApiError::invalid_request(
                "artifact upload exceeds byte limit",
            ));
        }
        let bytes = BASE64_STANDARD
            .decode(data)
            .map_err(|_| ApiError::invalid_request("invalid artifact base64"))?;
        if bytes.len() as u64 != self.expected_size_bytes || bytes.is_empty() {
            return Err(ApiError::invalid_request("artifact size mismatch"));
        }
        Ok(bytes)
    }

    pub fn validate(&self) -> Result<(), ApiError> {
        if !valid_artifact_display_filename(&self.display_filename)
            || self.expected_size_bytes == 0
            || self.expected_size_bytes > 524_288
            || self.declared_content_type.as_ref().is_some_and(|value| {
                value.is_empty() || value.len() > 255 || value.chars().any(char::is_control)
            })
        {
            return Err(ApiError::invalid_request("invalid artifact upload body"));
        }
        if self.data_base64.is_some() {
            self.decode_bytes()?;
        }
        Ok(())
    }
}

pub fn decode_artifact_upload(json: &str) -> Result<ArtifactUploadBody, ApiError> {
    let body: ArtifactUploadBody = serde_json::from_str(json)
        .map_err(|_| ApiError::invalid_request("invalid artifact upload body"))?;
    body.validate()?;
    Ok(body)
}

#[derive(Clone, Debug)]
pub struct ArtifactUploadRequest {
    pub session_id: SessionId,
    pub body: ArtifactUploadBody,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStateFilter {
    Pending,
    Approved,
    Denied,
    Expired,
}

#[derive(Clone, Debug)]
pub struct ApprovalListQuery {
    pub state: Option<ApprovalStateFilter>,
    pub session_id: Option<SessionId>,
    pub limit: usize,
    pub page_token: Option<String>,
}

impl Default for ApprovalListQuery {
    fn default() -> Self {
        Self {
            state: None,
            session_id: None,
            limit: 50,
            page_token: None,
        }
    }
}

impl ApprovalListQuery {
    pub fn validate(&self) -> Result<(), ApiError> {
        if !(1..=100).contains(&self.limit)
            || self
                .page_token
                .as_ref()
                .is_some_and(|token| token.is_empty() || token.len() > 256)
        {
            return Err(ApiError::invalid_request("invalid approval list query"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecisionRequest {
    Approve,
    Deny,
}

impl From<ApprovalDecisionRequest> for ApprovalDecision {
    fn from(value: ApprovalDecisionRequest) -> Self {
        match value {
            ApprovalDecisionRequest::Approve => Self::Approve,
            ApprovalDecisionRequest::Deny => Self::Deny,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalDecisionBody {
    pub decision: ApprovalDecisionRequest,
    pub reason: String,
}

impl ApprovalDecisionBody {
    pub fn validate(&self) -> Result<(), ApiError> {
        if self.reason.trim().is_empty()
            || self.reason.len() > 1_024
            || self.reason.chars().any(char::is_control)
        {
            return Err(ApiError::invalid_request(
                "invalid approval decision reason",
            ));
        }
        Ok(())
    }
}

pub fn decode_approval_decision(json: &str) -> Result<ApprovalDecisionBody, ApiError> {
    let body: ApprovalDecisionBody = serde_json::from_str(json)
        .map_err(|_| ApiError::invalid_request("invalid approval decision body"))?;
    body.validate()?;
    Ok(body)
}

pub fn public_approval_id(value: Uuid) -> Result<ApprovalId, ApiError> {
    ApprovalId::from_uuid(value)
        .map_err(|_| ApiError::invalid_request("approval ID must be a UUIDv7"))
}

#[derive(Clone, Debug)]
pub struct ApprovalDecisionCommand {
    pub approval_id: Uuid,
    pub body: ApprovalDecisionBody,
}

pub type ApprovalDecisionRequestCommand = ApprovalDecisionCommand;

#[derive(Clone, Debug)]
pub struct ApprovalResource {
    pub approval_id: Uuid,
    pub tenant_id: TenantId,
    pub session_id: SessionId,
    pub action_id: ActionId,
    pub state: ApprovalState,
    pub proposal: CanonicalActionProposal,
}

/// A deliberate allowlist for human approval review. Browser arguments, script source,
/// plain fill values, credential values, and artifact bytes never enter this response.
#[derive(Debug, Serialize)]
pub struct ApprovalSummary<'a> {
    pub schema_version: u8,
    pub requester_principal_id: &'a browserd_core::PrincipalId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_id: Option<&'a PageId>,
    pub context: ApprovalContextScope,
    pub action_kind: &'static str,
    pub expires_at_unix_millis: u64,
    pub proposal_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_ref: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_role: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub navigation_destination: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<&'a str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<ApprovalFileSummary<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checkpoint_origins: Option<&'a [String]>,
}

#[derive(Debug, Serialize)]
pub struct ApprovalFileSummary<'a> {
    pub artifact_id: &'a ArtifactId,
    pub object_generation: String,
    pub size_bytes: u64,
    pub checksum_sha256: String,
    pub display_filename: &'a str,
}

fn approval_digest_hex(digest: &[u8; 32]) -> String {
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

impl ApprovalResource {
    #[must_use]
    pub fn summary(&self) -> ApprovalSummary<'_> {
        let binding = self.proposal.typed_binding();
        let mut summary = ApprovalSummary {
            schema_version: self.proposal.schema_version(),
            requester_principal_id: self.proposal.requester_principal_id(),
            page_id: (!binding.is_some_and(|binding| {
                matches!(binding.context_scope, ApprovalContextScope::BrowserContext)
            }))
            .then_some(self.proposal.page_id()),
            context: binding.map_or_else(
                || ApprovalContextScope::HttpOrigin {
                    origin: self.proposal.current_origin().as_str().to_owned(),
                },
                |binding| binding.context_scope.clone(),
            ),
            action_kind: binding.map_or_else(
                || match self.proposal.action_type() {
                    ActionType::Click => "click",
                    ActionType::Fill => "fill",
                    ActionType::Navigate => "navigate",
                    ActionType::Evaluate => "evaluate",
                    ActionType::Upload => "upload",
                    ActionType::Download => "download",
                    ActionType::Custom(_) => "custom",
                },
                |binding| binding.payload.action_kind().as_str(),
            ),
            expires_at_unix_millis: self.proposal.expires_at_unix_ms(),
            proposal_hash: approval_digest_hex(self.proposal.hash().as_bytes()),
            policy_digest: binding.map(|binding| approval_digest_hex(&binding.policy_digest)),
            node_ref: self
                .proposal
                .node_ref()
                .map(browserd_policy::NodeReference::as_str),
            node_role: binding
                .and_then(|binding| binding.payload.node())
                .and_then(|node| node.role.as_deref()),
            node_name: binding
                .and_then(|binding| binding.payload.node())
                .and_then(|node| node.name.as_deref()),
            navigation_destination: None,
            secret_ref: None,
            files: Vec::new(),
            checkpoint_origins: None,
        };
        if let Some(binding) = binding {
            match &binding.payload {
                TypedActionPayload::Browser {
                    navigation_destination,
                    ..
                } => {
                    summary.navigation_destination = navigation_destination.as_deref();
                }
                TypedActionPayload::FillSecret { secret_ref, .. } => {
                    summary.secret_ref = Some(secret_ref);
                }
                TypedActionPayload::SetFiles { files, .. } => {
                    summary.files = files
                        .iter()
                        .map(|file| ApprovalFileSummary {
                            artifact_id: &file.artifact_id,
                            object_generation: approval_digest_hex(&file.object_generation),
                            size_bytes: file.size_bytes,
                            checksum_sha256: approval_digest_hex(&file.checksum_sha256),
                            display_filename: &file.effective_filename,
                        })
                        .collect();
                }
                TypedActionPayload::Checkpoint { origins, .. } => {
                    summary.checkpoint_origins = Some(origins);
                }
            }
        }
        summary
    }
}

#[derive(Clone, Debug)]
pub struct ApprovalListPage {
    items: Vec<ApprovalResource>,
    next_page_token: Option<String>,
}

impl ApprovalListPage {
    #[must_use]
    pub fn items(&self) -> &[ApprovalResource] {
        &self.items
    }

    #[must_use]
    pub fn next_page_token(&self) -> Option<&str> {
        self.next_page_token.as_deref()
    }
}

#[derive(Default)]
pub struct ApprovalCatalog {
    approvals: Mutex<HashMap<(TenantId, Uuid), ApprovalResource>>,
}

impl ApprovalCatalog {
    pub fn upsert(&self, approval: ApprovalResource) -> Result<(), ApiError> {
        if public_approval_id(approval.approval_id).is_err()
            || approval.proposal.tenant_id() != &approval.tenant_id
            || approval.proposal.session_id() != &approval.session_id
            || approval.proposal.typed_binding().is_some_and(|binding| {
                binding.action_id != approval.action_id
                    || binding.validate_for(&approval.proposal).is_err()
            })
        {
            return Err(ApiError::invalid_request(
                "approval identity does not match its proposal",
            ));
        }
        self.approvals
            .lock()
            .map_err(|_| {
                ApiError::new(ErrorCode::WorkerUnavailable, "approval catalog unavailable")
            })?
            .insert((approval.tenant_id.clone(), approval.approval_id), approval);
        Ok(())
    }

    pub fn get(
        &self,
        tenant_id: &TenantId,
        approval_id: Uuid,
    ) -> Result<ApprovalResource, ApiError> {
        self.approvals
            .lock()
            .map_err(|_| {
                ApiError::new(ErrorCode::WorkerUnavailable, "approval catalog unavailable")
            })?
            .get(&(tenant_id.clone(), approval_id))
            .cloned()
            .ok_or_else(|| ApiError::new(ErrorCode::OperationNotFound, "approval not found"))
    }

    pub fn list(
        &self,
        tenant_id: &TenantId,
        query: &ApprovalListQuery,
    ) -> Result<ApprovalListPage, ApiError> {
        query.validate()?;
        let mut hash = Sha256::new();
        hash.update(b"browserd-approval-list-v1\0");
        hash.update(tenant_id.as_bytes());
        hash.update([match query.state {
            None => 0,
            Some(ApprovalStateFilter::Pending) => 1,
            Some(ApprovalStateFilter::Approved) => 2,
            Some(ApprovalStateFilter::Denied) => 3,
            Some(ApprovalStateFilter::Expired) => 4,
        }]);
        if let Some(session_id) = &query.session_id {
            hash.update([1]);
            hash.update(session_id.as_bytes());
        } else {
            hash.update([0]);
        }
        let filter_hash: [u8; 32] = hash.finalize().into();

        let (after, ceiling) = if let Some(token) = &query.page_token {
            let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(token)
                .map_err(|_| ApiError::invalid_request("invalid approval page token"))?;
            if raw.len() != 65 || raw[0] != 1 || raw[33..] != filter_hash {
                return Err(ApiError::invalid_request("invalid approval page token"));
            }
            let after = Uuid::from_bytes(
                raw[1..17]
                    .try_into()
                    .map_err(|_| ApiError::invalid_request("invalid approval page token"))?,
            );
            let ceiling = Uuid::from_bytes(
                raw[17..33]
                    .try_into()
                    .map_err(|_| ApiError::invalid_request("invalid approval page token"))?,
            );
            if after.get_version() != Some(Version::SortRand)
                || ceiling.get_version() != Some(Version::SortRand)
            {
                return Err(ApiError::invalid_request("invalid approval page token"));
            }
            (Some(after), Some(ceiling))
        } else {
            (None, None)
        };

        let approvals = self.approvals.lock().map_err(|_| {
            ApiError::new(ErrorCode::WorkerUnavailable, "approval catalog unavailable")
        })?;
        let mut matching = approvals
            .iter()
            .filter(|((stored_tenant, _), approval)| {
                stored_tenant == tenant_id
                    && query
                        .session_id
                        .as_ref()
                        .is_none_or(|session_id| &approval.session_id == session_id)
                    && query.state.is_none_or(|state| match state {
                        ApprovalStateFilter::Pending => {
                            matches!(approval.state, ApprovalState::Pending)
                        }
                        ApprovalStateFilter::Approved => {
                            matches!(approval.state, ApprovalState::Approved { .. })
                        }
                        ApprovalStateFilter::Denied => {
                            matches!(approval.state, ApprovalState::Denied { .. })
                        }
                        ApprovalStateFilter::Expired => {
                            matches!(approval.state, ApprovalState::Expired)
                        }
                    })
            })
            .map(|(_, approval)| approval.clone())
            .collect::<Vec<_>>();
        matching.sort_by_key(|approval| approval.approval_id);
        let ceiling = ceiling.or_else(|| matching.last().map(|approval| approval.approval_id));
        let mut eligible = matching
            .into_iter()
            .filter(|approval| {
                after.is_none_or(|cursor| approval.approval_id > cursor)
                    && ceiling.is_none_or(|last| approval.approval_id <= last)
            })
            .collect::<Vec<_>>();
        let has_more = eligible.len() > query.limit;
        eligible.truncate(query.limit);
        let next_page_token = if has_more {
            let last = eligible
                .last()
                .ok_or_else(|| ApiError::new(ErrorCode::Internal, "pagination invariant failed"))?;
            let ceiling = ceiling
                .ok_or_else(|| ApiError::new(ErrorCode::Internal, "pagination invariant failed"))?;
            let mut raw = Vec::with_capacity(65);
            raw.push(1);
            raw.extend_from_slice(last.approval_id.as_bytes());
            raw.extend_from_slice(ceiling.as_bytes());
            raw.extend_from_slice(&filter_hash);
            Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw))
        } else {
            None
        };
        Ok(ApprovalListPage {
            items: eligible,
            next_page_token,
        })
    }
}

#[derive(Debug)]
pub enum ApiRequest {
    Safety(SafetyRequest),
    Webhook(WebhookRequest),
    CreateSession {
        body: SessionCreateRequest,
        idempotency_key: String,
        received_at: Instant,
    },
    GetOperation(OperationId),
    CancelOperation(OperationId),
    ListSessions(SessionListQuery),
    GetSession(SessionId),
    DeleteSession(SessionId),
    ReconnectSession(SessionReconnectRequest),
    TransferSession(SessionTransferRequest),
    ListPages(PageListRequest),
    CreatePage(PageCreateRequest),
    DeletePage(PageDeleteRequest),
    ActivatePage(PageActivateRequest),
    SubmitAction(ActionSubmitCommand),
    GetAction(ActionGetRequest),
    CancelAction(ActionGetRequest),
    ResolveAction(ActionResolveRequest),
    ResumeEvents {
        last_event_id: Option<Uuid>,
        limit: usize,
        now: DateTime<Utc>,
    },
    IssueViewerTicket(ViewerTicketRequest),
    UploadArtifact(ArtifactUploadRequest),
    ListArtifacts(ArtifactListRequest),
    GetArtifact(ArtifactRequest),
    DownloadArtifact(ArtifactRequest),
    ListApprovals(ApprovalListQuery),
    GetApproval(Uuid),
    DecideApproval {
        approval_id: Uuid,
        body: ApprovalDecisionBody,
    },
}

impl ApiRequest {
    pub fn authorize(&self, principal: &AuthenticatedPrincipal) -> Result<(), ApiError> {
        let required_scope = match self {
            Self::Safety(request) => request.scope(),
            Self::Webhook(request) => request.scope(),
            Self::CreateSession { .. } | Self::CancelOperation(_) => "session:create",
            Self::GetOperation(_)
            | Self::ListSessions(_)
            | Self::GetSession(_)
            | Self::ReconnectSession(_)
            | Self::GetAction(_)
            | Self::ListPages(_) => "session:read",
            Self::DeleteSession(_) => "session:close",
            Self::TransferSession(_) => "admin:force-close",
            Self::SubmitAction(_)
            | Self::CancelAction(_)
            | Self::ResolveAction(_)
            | Self::CreatePage(_)
            | Self::DeletePage(_)
            | Self::ActivatePage(_) => "browser:act",
            Self::ResumeEvents { .. } => "events:read",
            Self::IssueViewerTicket(_) => "viewer:read",
            Self::UploadArtifact(_) => "artifact:upload",
            Self::ListArtifacts(_) | Self::GetArtifact(_) | Self::DownloadArtifact(_) => {
                "artifact:read"
            }
            Self::ListApprovals(_) | Self::GetApproval(_) => "approval:read",
            Self::DecideApproval { .. } => "approval:decide",
        };
        principal.require_scope(required_scope).map_err(|_| {
            ApiError::new(
                ErrorCode::PermissionDenied,
                "request scope is not granted to this principal",
            )
        })?;
        if let Self::CreateSession { body, .. } = self
            && body.checkpoint_ref.is_some()
        {
            principal.require_scope("checkpoint:read").map_err(|_| {
                ApiError::new(
                    ErrorCode::PermissionDenied,
                    "request scope is not granted to this principal",
                )
            })?;
        }
        if let Self::CreateSession { body, .. } = self
            && body.feature_profile == "privileged"
        {
            principal.require_scope("browser:evaluate").map_err(|_| {
                ApiError::new(
                    ErrorCode::PermissionDenied,
                    "request scope is not granted to this principal",
                )
            })?;
        }
        if let Self::SubmitAction(command) = self {
            let conditional_scope = match &command.body.action {
                ActionPayload::Evaluate { .. } => Some("browser:evaluate"),
                ActionPayload::FillSecret { .. } => Some("secret:use"),
                ActionPayload::Checkpoint { .. } => Some("checkpoint:create"),
                ActionPayload::SetFiles { .. } => Some("artifact:read"),
                _ => None,
            };
            if let Some(scope) = conditional_scope {
                principal.require_scope(scope).map_err(|_| {
                    ApiError::new(
                        ErrorCode::PermissionDenied,
                        "request scope is not granted to this principal",
                    )
                })?;
            }
        }
        if let Self::IssueViewerTicket(command) = self {
            if command.scopes.can_control() {
                principal.require_scope("viewer:control").map_err(|_| {
                    ApiError::new(
                        ErrorCode::PermissionDenied,
                        "request scope is not granted to this principal",
                    )
                })?;
            }
            if command.scopes.can_admin() {
                principal
                    .require_scope("admin:force-control")
                    .map_err(|_| {
                        ApiError::new(
                            ErrorCode::PermissionDenied,
                            "request scope is not granted to this principal",
                        )
                    })?;
            }
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), ApiError> {
        match self {
            Self::Safety(request) => request.validate()?,
            Self::Webhook(request) => request.validate()?,
            Self::CreateSession {
                body,
                idempotency_key,
                ..
            } => {
                body.validate()?;
                validate_idempotency_key(idempotency_key)?;
            }
            Self::SubmitAction(command) => {
                if command.idempotency_key.is_nil() {
                    return Err(ApiError::invalid_request(
                        "Idempotency-Key must not be the nil UUID",
                    ));
                }
                command.body.validate()?;
            }
            Self::ListSessions(query) => query.validate()?,
            Self::CreatePage(command) => command.body.validate()?,
            Self::UploadArtifact(command) => command.body.validate()?,
            Self::ListArtifacts(command) => command.validate()?,
            Self::ListApprovals(query) => query.validate()?,
            Self::GetApproval(approval_id) if public_approval_id(*approval_id).is_err() => {
                return Err(ApiError::invalid_request("approval ID must be a UUIDv7"));
            }
            Self::DecideApproval { approval_id, body } => {
                public_approval_id(*approval_id)?;
                body.validate()?;
            }
            Self::ResolveAction(command) => command.body.validate()?,
            Self::ResumeEvents {
                last_event_id,
                limit,
                ..
            } => {
                if !(1..=100).contains(limit) {
                    return Err(ApiError::invalid_request("event limit must be 1..=100"));
                }
                if last_event_id
                    .is_some_and(|event_id| event_id.get_version() != Some(Version::SortRand))
                {
                    return Err(ApiError::invalid_request("Last-Event-ID must be a UUIDv7"));
                }
            }
            Self::TransferSession(command) if command.new_worker_epoch == 0 => {
                return Err(ApiError::invalid_request(
                    "new worker epoch must be non-zero",
                ));
            }
            Self::IssueViewerTicket(command)
                if command.session_incarnation == 0
                    || command.ttl.is_zero()
                    || !command.scopes.can_read()
                    || (command.scopes.can_admin() && !command.scopes.can_control()) =>
            {
                return Err(ApiError::invalid_request(
                    "viewer ticket requires incarnation, TTL, and read scope",
                ));
            }
            Self::GetOperation(_)
            | Self::CancelOperation(_)
            | Self::GetSession(_)
            | Self::DeleteSession(_)
            | Self::ReconnectSession(_)
            | Self::TransferSession(_)
            | Self::ListPages(_)
            | Self::DeletePage(_)
            | Self::ActivatePage(_)
            | Self::GetAction(_)
            | Self::CancelAction(_)
            | Self::GetArtifact(_)
            | Self::DownloadArtifact(_)
            | Self::GetApproval(_)
            | Self::IssueViewerTicket(_) => {}
        }
        Ok(())
    }
}

#[derive(Debug)]
pub enum ApiResponse {
    Safety(ApiEnvelope<serde_json::Value>),
    WebhookEndpoint(ApiEnvelope<WebhookEndpointResponse>),
    SessionCreate(ApiEnvelope<SessionCreateResponse>),
    Operation(ApiEnvelope<OperationEnvelope>),
    Sessions(ApiEnvelope<SessionListPage>),
    Session(ApiEnvelope<SessionResource>),
    SessionClosed(ApiEnvelope<SessionResource>),
    Reconnected(ApiEnvelope<OwnershipFence>),
    Transferred(ApiEnvelope<OwnershipFence>),
    Pages(ApiEnvelope<Vec<PageResource>>),
    Page(ApiEnvelope<PageResource>),
    PageDeleted(ApiEnvelope<PageResource>),
    Action(ApiEnvelope<ActionSnapshot>),
    Events(ApiEnvelope<EventPage>),
    ViewerTicket(ApiEnvelope<ViewerTicket>),
    ArtifactUpload(ApiEnvelope<ArtifactMetadata>),
    Artifacts(ApiEnvelope<ArtifactListPage>),
    Artifact(ApiEnvelope<ArtifactMetadata>),
    ArtifactDownload(ApiEnvelope<DownloadToken>),
    Approvals(ApiEnvelope<ApprovalListPage>),
    Approval(ApiEnvelope<ApprovalResource>),
}

pub trait ApiService: Send + Sync {
    fn execute(
        &self,
        principal: &AuthenticatedPrincipal,
        request: ApiRequest,
    ) -> Result<ApiResponse, ApiError>;

    /// Optionally reports a durably accepted action before waiting for worker completion.
    /// The observer must be non-blocking and must not re-enter this service; implementations
    /// may invoke it while holding session admission. It cannot reject or cancel dispatch.
    /// Existing backends may return their ordinary response without emitting an observation.
    fn execute_with_action_acceptance(
        &self,
        principal: &AuthenticatedPrincipal,
        request: ApiRequest,
        _accepted: &mut (dyn FnMut(ApiEnvelope<ActionSnapshot>) + Send),
    ) -> Result<ApiResponse, ApiError> {
        self.execute(principal, request)
    }
}

/// Runtime-dependent endpoint adapter. A gateway binary can connect its
/// session/action/viewer/artifact implementation without coupling it to HTTP.
pub trait RuntimeApiBackend: Send + Sync {
    /// Managed admission classifies deadlines using durable exposure evidence.
    fn manages_create_admission(&self) -> bool {
        false
    }

    /// Read an existing worker receipt after the admission deadline. Implementations must
    /// never allocate a new session here. Missing evidence leaves the outcome uncertain.
    fn inspect_create_session(
        &self,
        _authority: &CreateAuthority,
        _dispatch: &SessionCreateDispatch,
        _request: &SessionCreateRequest,
    ) -> RuntimeCreateResult {
        RuntimeCreateResult::OutcomeUnknown(ApiError::new(
            ErrorCode::WorkerUnavailable,
            "create receipt lookup unavailable",
        ))
    }

    /// Invoked only after the exact durable create operation positively records success.
    fn create_projection_committed(
        &self,
        _authority: &CreateAuthority,
        _dispatch: &SessionCreateDispatch,
        _session: &SessionResource,
    ) -> Result<(), ApiError> {
        Ok(())
    }

    fn create_session(
        &self,
        authority: &CreateAuthority,
        dispatch: &SessionCreateDispatch,
        request: &SessionCreateRequest,
    ) -> RuntimeCreateResult;

    fn execute_runtime(
        &self,
        principal: &AuthenticatedPrincipal,
        request: ApiRequest,
    ) -> Result<ApiResponse, ApiError>;

    /// Reports durable action acceptance at most once, before a newly armed action is
    /// enqueued to a worker. The observer must be non-blocking and non-reentrant. Immediate
    /// results, including idempotent replay, may return without emitting an observation.
    fn execute_runtime_with_action_acceptance(
        &self,
        principal: &AuthenticatedPrincipal,
        request: ApiRequest,
        _accepted: &mut (dyn FnMut(ApiEnvelope<ActionSnapshot>) + Send),
    ) -> Result<ApiResponse, ApiError> {
        self.execute_runtime(principal, request)
    }
}

#[derive(Clone, Debug)]
pub enum RuntimeCreateResult {
    Succeeded(SessionResource),
    /// The provider positively confirms no worker creation has been armed or exposed.
    Deferred,
    ConfirmedFailure(ApiError),
    OutcomeUnknown(ApiError),
}

pub struct ApiRouter<B> {
    coordination: InMemoryApiService,
    runtime: Arc<B>,
    webhooks: Option<WebhookApi>,
    safety: Option<SafetyApi>,
}

impl<B> ApiRouter<B> {
    #[must_use]
    pub fn new(runtime: Arc<B>) -> Self {
        Self::with_coordination(runtime, InMemoryApiService::default())
    }

    #[must_use]
    pub const fn with_coordination(runtime: Arc<B>, coordination: InMemoryApiService) -> Self {
        Self {
            coordination,
            runtime,
            webhooks: None,
            safety: None,
        }
    }

    #[must_use]
    pub fn with_webhooks(mut self, webhooks: WebhookApi) -> Self {
        self.webhooks = Some(webhooks);
        self
    }

    #[must_use]
    pub fn with_safety(mut self, safety: SafetyApi) -> Self {
        self.safety = Some(safety);
        self
    }

    #[must_use]
    pub const fn coordination(&self) -> &InMemoryApiService {
        &self.coordination
    }
}

impl<B> ApiService for ApiRouter<B>
where
    B: RuntimeApiBackend,
{
    fn execute_with_action_acceptance(
        &self,
        principal: &AuthenticatedPrincipal,
        request: ApiRequest,
        accepted: &mut (dyn FnMut(ApiEnvelope<ActionSnapshot>) + Send),
    ) -> Result<ApiResponse, ApiError> {
        if matches!(&request, ApiRequest::SubmitAction(_)) {
            request.authorize(principal)?;
            request.validate()?;
            self.runtime
                .execute_runtime_with_action_acceptance(principal, request, accepted)
        } else {
            self.execute(principal, request)
        }
    }

    fn execute(
        &self,
        principal: &AuthenticatedPrincipal,
        request: ApiRequest,
    ) -> Result<ApiResponse, ApiError> {
        request.authorize(principal)?;
        request.validate()?;
        match request {
            ApiRequest::Safety(request) => self
                .safety
                .as_ref()
                .ok_or_else(safety::unavailable)?
                .execute(principal, request),
            ApiRequest::Webhook(request) => self
                .webhooks
                .as_ref()
                .ok_or_else(webhooks::unavailable)?
                .execute(principal, request),
            ApiRequest::CreateSession {
                body,
                idempotency_key,
                received_at,
            } => self
                .coordination
                .create_session_for_tenant_with_runtime(
                    principal.tenant_id().clone(),
                    body,
                    &idempotency_key,
                    received_at,
                    |dispatch, request| match self.runtime.create_session(
                        &CreateAuthority {
                            tenant_id: principal.tenant_id().clone(),
                            principal_id: principal.principal_id().clone(),
                        },
                        dispatch,
                        request,
                    ) {
                        RuntimeCreateResult::Succeeded(session) => Ok(session),
                        RuntimeCreateResult::Deferred => Err(ApiError::new(
                            ErrorCode::WorkerUnavailable,
                            "managed admission requires durable create coordination",
                        )),
                        RuntimeCreateResult::ConfirmedFailure(error)
                        | RuntimeCreateResult::OutcomeUnknown(error) => Err(error),
                    },
                )
                .map(ApiResponse::SessionCreate),
            coordination_request @ (ApiRequest::GetOperation(_)
            | ApiRequest::CancelOperation(_)
            | ApiRequest::ResumeEvents { .. }) => {
                self.coordination.execute(principal, coordination_request)
            }
            runtime_request => self.runtime.execute_runtime(principal, runtime_request),
        }
    }
}

pub struct DurableApiRouter<B> {
    coordination: CoordinationBlockingClient,
    runtime: Arc<B>,
    auxiliary: InMemoryApiService,
    /// Durable event outbox (BRD-017). When present, `ResumeEvents` is served from it — the source
    /// connected to durable terminal transitions — instead of the in-memory auxiliary store.
    event_outbox: Option<EventOutboxBlockingClient>,
    webhooks: Option<WebhookApi>,
    safety: Option<SafetyApi>,
    dispatch_lease_duration: StdDuration,
    runtime_create_timeout: StdDuration,
    dispatch_slots: Arc<AtomicUsize>,
}

struct DispatchSlotGuard(Arc<AtomicUsize>);

impl DispatchSlotGuard {
    fn try_acquire(slots: &Arc<AtomicUsize>) -> Option<Self> {
        slots
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                (current < 64).then_some(current + 1)
            })
            .ok()?;
        Some(Self(Arc::clone(slots)))
    }
}

#[test]
fn exhausted_dispatch_capacity_does_not_consume_another_slot() {
    let slots = Arc::new(AtomicUsize::new(63));
    let last = DispatchSlotGuard::try_acquire(&slots);
    assert!(last.is_some());
    assert!(DispatchSlotGuard::try_acquire(&slots).is_none());
    drop(last);
    assert_eq!(slots.load(Ordering::Acquire), 63);
}

impl Drop for DispatchSlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl<B> DurableApiRouter<B>
where
    B: RuntimeApiBackend + 'static,
{
    #[must_use]
    pub fn new(runtime: Arc<B>, coordination: CoordinationBlockingClient) -> Self {
        Self {
            coordination,
            runtime,
            auxiliary: InMemoryApiService::default(),
            event_outbox: None,
            webhooks: None,
            safety: None,
            dispatch_lease_duration: StdDuration::from_secs(30),
            runtime_create_timeout: StdDuration::from_secs(25),
            dispatch_slots: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Serve `ResumeEvents` from the durable event outbox (BRD-017) rather than the in-memory
    /// auxiliary store, so a consumer resumes over the events connected to durable terminal
    /// transitions. Pass the same outbox the runtime records into.
    #[must_use]
    pub fn with_event_outbox(mut self, outbox: EventOutboxBlockingClient) -> Self {
        self.event_outbox = Some(outbox);
        self
    }

    #[must_use]
    pub fn with_webhooks(mut self, webhooks: WebhookApi) -> Self {
        self.webhooks = Some(webhooks);
        self
    }

    #[must_use]
    pub fn with_safety(mut self, safety: SafetyApi) -> Self {
        self.safety = Some(safety);
        self
    }

    pub fn with_dispatch_lease_duration(
        runtime: Arc<B>,
        coordination: CoordinationBlockingClient,
        duration: StdDuration,
    ) -> Result<Self, ApiError> {
        if duration < StdDuration::from_millis(1) || duration > StdDuration::from_secs(5 * 60) {
            return Err(ApiError::invalid_request(
                "dispatch lease duration must be 1ms..=5m",
            ));
        }
        let runtime_create_timeout = duration
            .checked_sub(StdDuration::from_millis(1))
            .ok_or_else(|| {
                ApiError::invalid_request("dispatch lease must exceed runtime deadline")
            })?;
        Ok(Self {
            coordination,
            runtime,
            auxiliary: InMemoryApiService::default(),
            event_outbox: None,
            webhooks: None,
            safety: None,
            dispatch_lease_duration: duration,
            runtime_create_timeout,
            dispatch_slots: Arc::new(AtomicUsize::new(0)),
        })
    }

    pub fn create_session_for_principal(
        &self,
        principal: &AuthenticatedPrincipal,
        body: SessionCreateRequest,
        idempotency_key: &str,
        _received_at: Instant,
    ) -> Result<ApiEnvelope<SessionCreateResponse>, ApiError> {
        body.validate()?;
        let parsed_key = validate_idempotency_key(idempotency_key)?;
        let mut request_json = serde_json::to_value(&body)
            .map_err(|_| ApiError::new(ErrorCode::Internal, "request canonicalization failed"))?;
        let request_hash = CanonicalRequestHash::from_session_create(&request_json);
        let now = Utc::now();
        let deadline = now
            .checked_add_signed(ChronoDuration::seconds(30))
            .ok_or_else(|| ApiError::new(ErrorCode::Internal, "admission deadline overflow"))?;
        let operation_id = OperationId::new();
        let mut policy_context = if let Some(selected) = body.backend_for_new_session() {
            serde_json::json!({"backend": selected})
        } else {
            serde_json::json!({"backend_admitted": false})
        };
        // Bind admission requirements to the request hash but keep the dispatch body
        // readable by older gateways. Replays use the persisted election.
        for field in ["requires_file_transfer", "required_features"] {
            if let Some(requirement) = request_json
                .as_object_mut()
                .and_then(|fields| fields.remove(field))
            {
                policy_context[field] = requirement;
            }
        }
        let intent = RecoverableCreateIntent::new(
            &operation_id,
            request_json,
            now,
            deadline,
            policy_context,
        )
        .map_err(Self::map_coordination_error)?;
        let claim = ClaimCreateOperation::new(
            principal.tenant_id().clone(),
            principal.principal_id().clone(),
            operation_id.clone(),
            parsed_key.to_string(),
            DurableRequestHash::new(*request_hash.as_bytes()),
            intent,
        )
        .map_err(Self::map_coordination_error)?;
        let claimed = match self.coordination.claim_create(claim, now) {
            Ok(outcome) => outcome,
            Err(CoordinationError::ActorMutationTimeout | CoordinationError::ActorTimeout) => {
                let snapshot = self
                    .coordination
                    .get(principal.tenant_id(), &operation_id)
                    .map_err(Self::map_coordination_error)?
                    .ok_or_else(|| {
                        ApiError::new(
                            ErrorCode::WorkerUnavailable,
                            "create admission outcome unknown",
                        )
                    })?;
                ClaimOutcome::Existing(snapshot)
            }
            Err(error) => return Err(Self::map_coordination_error(error)),
        };
        let mut snapshot = match claimed {
            ClaimOutcome::Created(snapshot) | ClaimOutcome::Existing(snapshot) => snapshot,
        };
        snapshot = self.drive_pending(snapshot)?;
        let operation = self.operation_envelope(snapshot)?;
        Ok(ApiEnvelope::new(SessionCreateResponse { operation }))
    }

    fn drive_pending(
        &self,
        mut snapshot: DurableOperationSnapshot,
    ) -> Result<DurableOperationSnapshot, ApiError> {
        loop {
            let transition_now = Utc::now();
            if !self.runtime.manages_create_admission()
                && transition_now >= snapshot.intent().admission_deadline()
                && matches!(
                    snapshot.state(),
                    CreateOperationState::Accepted
                        | CreateOperationState::Queued
                        | CreateOperationState::Reserving
                )
            {
                let error = CreateOperationError::new(
                    "admission_timeout",
                    "create admission deadline elapsed",
                    false,
                    serde_json::json!({}),
                );
                match self.coordination.compare_and_set(
                    snapshot.tenant_id(),
                    snapshot.operation_id(),
                    snapshot.revision(),
                    snapshot.state(),
                    OperationMutation::timeout(error),
                    transition_now,
                ) {
                    Ok(updated) => return Ok(updated),
                    Err(CoordinationError::StaleWrite(current)) => {
                        snapshot = *current;
                        continue;
                    }
                    Err(error) => return Err(Self::map_coordination_error(error)),
                }
            }
            let mutation = match snapshot.state() {
                CreateOperationState::Accepted
                    if snapshot.intent().policy_context().get("backend_admitted")
                        == Some(&serde_json::Value::Bool(false)) =>
                {
                    OperationMutation::fail(CreateOperationError::new(
                        "invalid_request",
                        "requested session backend cannot provide the session options",
                        false,
                        serde_json::json!({}),
                    ))
                }
                CreateOperationState::Accepted => {
                    OperationMutation::transition(CreateOperationState::Queued)
                }
                CreateOperationState::Queued => {
                    OperationMutation::transition(CreateOperationState::Reserving)
                }
                CreateOperationState::Reserving | CreateOperationState::Creating => {
                    // A saturated gateway leaves the durable operation immediately available
                    // for another dispatcher. Keep the local permit through lease recovery.
                    let Some(_slot) = DispatchSlotGuard::try_acquire(&self.dispatch_slots) else {
                        return Ok(snapshot);
                    };
                    let token = DispatchLeaseToken::new();
                    match self.coordination.acquire_dispatch_lease(
                        snapshot.tenant_id(),
                        snapshot.operation_id(),
                        snapshot.revision(),
                        token.clone(),
                        self.dispatch_lease_duration,
                        transition_now,
                    ) {
                        Ok(leased) => return self.dispatch_owned(leased, token),
                        Err(CoordinationError::DispatchLeaseActive(current)) => {
                            return Ok(*current);
                        }
                        Err(CoordinationError::StaleWrite(current)) => {
                            snapshot = *current;
                            continue;
                        }
                        Err(CoordinationError::ActorMutationTimeout) => {
                            snapshot = self
                                .coordination
                                .get(snapshot.tenant_id(), snapshot.operation_id())
                                .map_err(Self::map_coordination_error)?
                                .ok_or_else(|| {
                                    ApiError::new(
                                        ErrorCode::WorkerUnavailable,
                                        "lease acquisition outcome unknown",
                                    )
                                })?;
                            if snapshot
                                .dispatch_lease()
                                .is_some_and(|lease| lease.token() == &token)
                            {
                                return self.dispatch_owned(snapshot, token);
                            }
                            return Ok(snapshot);
                        }
                        Err(error) => return Err(Self::map_coordination_error(error)),
                    }
                }
                CreateOperationState::Succeeded
                | CreateOperationState::TimedOut
                | CreateOperationState::Cancelled
                | CreateOperationState::Failed => break,
            };
            match self.coordination.compare_and_set(
                snapshot.tenant_id(),
                snapshot.operation_id(),
                snapshot.revision(),
                snapshot.state(),
                mutation,
                transition_now,
            ) {
                Ok(updated) => {
                    snapshot = updated;
                }
                Err(CoordinationError::StaleWrite(current)) => snapshot = *current,
                Err(error) => return Err(Self::map_coordination_error(error)),
            }
        }
        Ok(snapshot)
    }

    fn dispatch_owned(
        &self,
        snapshot: DurableOperationSnapshot,
        dispatch_token: DispatchLeaseToken,
    ) -> Result<DurableOperationSnapshot, ApiError> {
        let expired = !self.runtime.manages_create_admission()
            && Utc::now() >= snapshot.intent().admission_deadline();
        // Generation one cannot have reached the worker yet. A later owner has no such
        // proof, even when the original lease lasted longer than the admission window.
        if expired && snapshot.dispatch_generation() == 1 {
            return self
                .coordination
                .compare_and_set(
                    snapshot.tenant_id(),
                    snapshot.operation_id(),
                    snapshot.revision(),
                    CreateOperationState::Creating,
                    OperationMutation::timeout_with_lease(
                        dispatch_token,
                        CreateOperationError::new(
                            "admission_timeout",
                            "create admission deadline elapsed",
                            false,
                            serde_json::json!({}),
                        ),
                    ),
                    Utc::now(),
                )
                .map_err(Self::map_coordination_error);
        }
        let body = SessionCreateRequest::from_admitted_intent(snapshot.intent())?;
        let authority = CreateAuthority {
            tenant_id: snapshot.tenant_id().clone(),
            principal_id: snapshot.principal_id().clone(),
        };
        let dispatch = SessionCreateDispatch {
            operation_id: snapshot.operation_id().clone(),
            downstream_dedupe_key: snapshot.intent().downstream_dedupe_key(),
            canonical_request_hash: snapshot.request_hash().as_bytes(),
            accepted_at: snapshot.intent().accepted_at(),
            admission_deadline: snapshot.intent().admission_deadline(),
            dispatch_generation: snapshot.dispatch_generation(),
            runtime_timeout: self.runtime_create_timeout,
            dispatch_token: Some(dispatch_token.clone()),
        };
        let coordination = self.coordination.clone();
        let tenant_id = snapshot.tenant_id().clone();
        let operation_id = snapshot.operation_id().clone();
        let renewal_token = dispatch_token.clone();
        let lease_ttl = self.dispatch_lease_duration;
        let renewal_interval = std::cmp::max(StdDuration::from_millis(1), lease_ttl / 3);
        let initial_revision = snapshot.revision();
        let (stop_sender, stop_receiver) = std::sync::mpsc::sync_channel(1);
        let renewer = std::thread::Builder::new()
            .name("browserd-dispatch-lease".to_owned())
            .spawn(move || {
                let mut revision = initial_revision;
                while matches!(
                    stop_receiver.recv_timeout(renewal_interval),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                ) {
                    match coordination.renew_dispatch_lease(
                        &tenant_id,
                        &operation_id,
                        revision,
                        renewal_token.clone(),
                        lease_ttl,
                        Utc::now(),
                    ) {
                        Ok(updated) => revision = updated.revision(),
                        Err(CoordinationError::ActorMutationTimeout) => {
                            match coordination.get(&tenant_id, &operation_id) {
                                Ok(Some(current))
                                    if current
                                        .dispatch_lease()
                                        .is_some_and(|lease| lease.token() == &renewal_token) =>
                                {
                                    revision = current.revision()
                                }
                                _ => break,
                            }
                        }
                        Err(_) => break,
                    }
                }
            })
            .map_err(|_| {
                ApiError::new(
                    ErrorCode::WorkerUnavailable,
                    "dispatch lease renewer unavailable",
                )
            })?;
        let result = if expired {
            self.runtime
                .inspect_create_session(&authority, &dispatch, &body)
        } else {
            self.runtime.create_session(&authority, &dispatch, &body)
        };
        let runtime_result = match result {
            RuntimeCreateResult::Succeeded(session)
                if session.backend != body.backend.unwrap_or_default() =>
            {
                RuntimeCreateResult::OutcomeUnknown(ApiError::new(
                    ErrorCode::PlacementMismatch,
                    "session backend differs from its create intent",
                ))
            }
            result => result,
        };
        let _ = stop_sender.send(());
        let _ = renewer.join();
        let snapshot = self
            .coordination
            .get(snapshot.tenant_id(), snapshot.operation_id())
            .map_err(Self::map_coordination_error)?
            .ok_or_else(|| {
                ApiError::new(
                    ErrorCode::WorkerUnavailable,
                    "operation disappeared during dispatch",
                )
            })?;
        if snapshot
            .dispatch_lease()
            .is_none_or(|lease| lease.token() != &dispatch_token)
        {
            return Err(ApiError::new(
                ErrorCode::WorkerUnavailable,
                "dispatch ownership changed before completion",
            ));
        }
        match runtime_result {
            RuntimeCreateResult::Deferred => self
                .coordination
                .compare_and_set(
                    snapshot.tenant_id(),
                    snapshot.operation_id(),
                    snapshot.revision(),
                    CreateOperationState::Creating,
                    OperationMutation::defer_with_lease(dispatch_token),
                    Utc::now(),
                )
                .map_err(Self::map_coordination_error),
            RuntimeCreateResult::Succeeded(session) => {
                let lifecycle = match session.lifecycle {
                    SessionLifecycle::Creating => "creating",
                    SessionLifecycle::Ready => "ready",
                    SessionLifecycle::Closing => "closing",
                    SessionLifecycle::Closed => "closed",
                    SessionLifecycle::Failed => "failed",
                };
                let requested_isolation = match session.requested_isolation {
                    IsolationProfile::SharedContext => "shared_context",
                    IsolationProfile::TenantDedicatedShard => "tenant_dedicated_shard",
                    IsolationProfile::DedicatedProcess => "dedicated_process",
                    IsolationProfile::DedicatedWorker => "dedicated_worker",
                };
                let effective_isolation = match session.effective_isolation {
                    IsolationProfile::SharedContext => "shared_context",
                    IsolationProfile::TenantDedicatedShard => "tenant_dedicated_shard",
                    IsolationProfile::DedicatedProcess => "dedicated_process",
                    IsolationProfile::DedicatedWorker => "dedicated_worker",
                };
                let value = serde_json::json!({
                    "id": session.id,
                    "lifecycle": lifecycle,
                    "incarnation": session.incarnation,
                    "backend": session.backend,
                    "requested_isolation": requested_isolation,
                    "effective_isolation": effective_isolation,
                    "metadata": session.metadata,
                });
                let completed = self
                    .coordination
                    .compare_and_set(
                        snapshot.tenant_id(),
                        snapshot.operation_id(),
                        snapshot.revision(),
                        CreateOperationState::Creating,
                        OperationMutation::succeed_with_lease(
                            dispatch_token,
                            CreateOperationResult::new(session.id.clone(), value),
                        ),
                        Utc::now(),
                    )
                    .or_else(|error| {
                        self.reconcile_completion(
                            snapshot.tenant_id(),
                            snapshot.operation_id(),
                            error,
                        )
                    })
                    .map_err(Self::map_coordination_error)?;
                if completed.state() == CreateOperationState::Succeeded
                    && completed
                        .result()
                        .is_some_and(|result| result.session_id() == &session.id)
                {
                    // Failure preserves the Redis projection obligation; it cannot undo the
                    // already committed PG result or cause another browser creation.
                    let _ = self
                        .runtime
                        .create_projection_committed(&authority, &dispatch, &session);
                }
                Ok(completed)
            }
            RuntimeCreateResult::OutcomeUnknown(_) if self.runtime.manages_create_admission() => {
                // Acceptance is already durable. A managed backend retains its exact reservation
                // and can inspect it after this dispatch lease expires; no unknown result may
                // release the lease or be reclassified as a fresh creation.
                Ok(snapshot)
            }
            RuntimeCreateResult::OutcomeUnknown(error) => Err(error),
            RuntimeCreateResult::ConfirmedFailure(error) => self
                .coordination
                .compare_and_set(
                    snapshot.tenant_id(),
                    snapshot.operation_id(),
                    snapshot.revision(),
                    CreateOperationState::Creating,
                    OperationMutation::fail_with_lease(
                        dispatch_token,
                        CreateOperationError::new(
                            error.code().to_string(),
                            error.message(),
                            error.retryable(),
                            serde_json::to_value(error.details())
                                .unwrap_or_else(|_| serde_json::json!({})),
                        ),
                    ),
                    Utc::now(),
                )
                .or_else(|store_error| {
                    self.reconcile_completion(
                        snapshot.tenant_id(),
                        snapshot.operation_id(),
                        store_error,
                    )
                })
                .map_err(Self::map_coordination_error),
        }
    }

    fn reconcile_completion(
        &self,
        tenant: &TenantId,
        operation: &OperationId,
        error: CoordinationError,
    ) -> Result<DurableOperationSnapshot, CoordinationError> {
        if matches!(
            error,
            CoordinationError::ActorMutationTimeout | CoordinationError::StaleWrite(_)
        ) {
            self.coordination
                .get(tenant, operation)?
                .ok_or(CoordinationError::NotFound)
        } else {
            Err(error)
        }
    }

    pub fn get_operation_for_tenant(
        &self,
        tenant_id: &TenantId,
        operation_id: &OperationId,
    ) -> Result<ApiEnvelope<OperationEnvelope>, ApiError> {
        let snapshot = self
            .coordination
            .get(tenant_id, operation_id)
            .map_err(Self::map_coordination_error)?
            .ok_or_else(|| ApiError::new(ErrorCode::OperationNotFound, "operation not found"))?;
        self.drive_pending(snapshot)
            .and_then(|snapshot| self.operation_envelope(snapshot))
            .map(ApiEnvelope::new)
    }

    pub fn reconcile_pending(&self, limit: usize) -> Result<Vec<OperationEnvelope>, ApiError> {
        let pending = self
            .coordination
            .scan_reconcilable(limit, Utc::now())
            .map_err(Self::map_coordination_error)?;
        let mut operations = Vec::with_capacity(pending.len());
        let mut first_failure = None;
        for snapshot in pending {
            match self
                .drive_pending(snapshot)
                .and_then(|snapshot| self.operation_envelope(snapshot))
            {
                Ok(operation) => operations.push(operation),
                Err(error) => {
                    first_failure.get_or_insert(error);
                }
            }
        }
        match first_failure {
            Some(error) => Err(error),
            None => Ok(operations),
        }
    }

    pub fn cancel_operation_for_tenant(
        &self,
        tenant_id: &TenantId,
        operation_id: &OperationId,
    ) -> Result<ApiEnvelope<OperationEnvelope>, ApiError> {
        let mut snapshot = self
            .coordination
            .get(tenant_id, operation_id)
            .map_err(Self::map_coordination_error)?
            .ok_or_else(|| ApiError::new(ErrorCode::OperationNotFound, "operation not found"))?;
        while let CreateOperationState::Accepted
        | CreateOperationState::Queued
        | CreateOperationState::Reserving = snapshot.state()
        {
            match self.coordination.compare_and_set(
                tenant_id,
                operation_id,
                snapshot.revision(),
                snapshot.state(),
                OperationMutation::transition(CreateOperationState::Cancelled),
                Utc::now(),
            ) {
                Ok(updated) => {
                    snapshot = updated;
                    break;
                }
                Err(CoordinationError::StaleWrite(current)) => snapshot = *current,
                Err(error) => return Err(Self::map_coordination_error(error)),
            }
        }
        self.operation_envelope(snapshot).map(ApiEnvelope::new)
    }

    fn operation_envelope(
        &self,
        snapshot: DurableOperationSnapshot,
    ) -> Result<OperationEnvelope, ApiError> {
        let session = if snapshot.state() == CreateOperationState::Succeeded {
            let result = snapshot.result().ok_or_else(|| {
                ApiError::new(ErrorCode::Internal, "completed operation has no result")
            })?;
            let value = result.value();
            let object = value
                .as_object()
                .ok_or_else(|| ApiError::new(ErrorCode::Internal, "operation result is invalid"))?;
            let stored_id = object
                .get("id")
                .cloned()
                .ok_or_else(|| ApiError::new(ErrorCode::Internal, "session ID is missing"))
                .and_then(|value| {
                    serde_json::from_value::<SessionId>(value).map_err(|_| {
                        ApiError::new(ErrorCode::Internal, "stored session ID is invalid")
                    })
                })?;
            if &stored_id != result.session_id() {
                return Err(ApiError::new(
                    ErrorCode::Internal,
                    "stored session ID does not match operation result",
                ));
            }
            let lifecycle = match object.get("lifecycle").and_then(serde_json::Value::as_str) {
                Some("creating") => SessionLifecycle::Creating,
                Some("ready") => SessionLifecycle::Ready,
                Some("closing") => SessionLifecycle::Closing,
                Some("closed") => SessionLifecycle::Closed,
                Some("failed") => SessionLifecycle::Failed,
                _ => {
                    return Err(ApiError::new(
                        ErrorCode::Internal,
                        "stored session lifecycle is invalid",
                    ));
                }
            };
            let backend = object
                .get("backend")
                .map(|value| serde_json::from_value(value.clone()))
                .transpose()
                .map_err(|_| ApiError::new(ErrorCode::Internal, "stored backend is invalid"))?
                .unwrap_or(browserd_core::SessionBackend::Chromium);
            let admitted = SessionCreateRequest::from_admitted_intent(snapshot.intent())?;
            if backend != admitted.backend.unwrap_or_default() {
                return Err(ApiError::new(
                    ErrorCode::Internal,
                    "stored session result contradicts backend admission",
                ));
            }
            let requested_isolation = match object
                .get("requested_isolation")
                .and_then(serde_json::Value::as_str)
            {
                Some("shared_context") => IsolationProfile::SharedContext,
                Some("tenant_dedicated_shard") => IsolationProfile::TenantDedicatedShard,
                Some("dedicated_process") => IsolationProfile::DedicatedProcess,
                Some("dedicated_worker") => IsolationProfile::DedicatedWorker,
                _ => {
                    return Err(ApiError::new(
                        ErrorCode::Internal,
                        "stored requested isolation is invalid",
                    ));
                }
            };
            let effective_isolation = match object
                .get("effective_isolation")
                .and_then(serde_json::Value::as_str)
            {
                Some("shared_context") => IsolationProfile::SharedContext,
                Some("tenant_dedicated_shard") => IsolationProfile::TenantDedicatedShard,
                Some("dedicated_process") => IsolationProfile::DedicatedProcess,
                Some("dedicated_worker") => IsolationProfile::DedicatedWorker,
                _ => {
                    return Err(ApiError::new(
                        ErrorCode::Internal,
                        "stored effective isolation is invalid",
                    ));
                }
            };
            let incarnation = object
                .get("incarnation")
                .and_then(serde_json::Value::as_u64)
                .filter(|incarnation| *incarnation > 0)
                .ok_or_else(|| {
                    ApiError::new(ErrorCode::Internal, "stored incarnation is invalid")
                })?;
            let metadata = object
                .get("metadata")
                .cloned()
                .ok_or_else(|| ApiError::new(ErrorCode::Internal, "metadata is missing"))
                .and_then(|value| {
                    serde_json::from_value::<BTreeMap<String, String>>(value).map_err(|_| {
                        ApiError::new(ErrorCode::Internal, "stored metadata is invalid")
                    })
                })?;
            Some(SessionResource {
                reconciliation_action_id: None,
                backend,
                id: stored_id,
                lifecycle,
                incarnation,
                requested_isolation,
                effective_isolation,
                metadata,
            })
        } else {
            None
        };
        let failure = snapshot.error().map(|error| OperationFailure {
            code: error.code().to_owned(),
            message: error.message().to_owned(),
            retryable: error.retryable(),
            details: serde_json::from_value(error.details().clone()).unwrap_or_default(),
        });
        Ok(OperationEnvelope {
            id: snapshot.operation_id().clone(),
            state: snapshot.state(),
            poll_url: format!("/v1/operations/{}", snapshot.operation_id()),
            session,
            failure,
        })
    }

    fn resume_events(
        &self,
        principal: &AuthenticatedPrincipal,
        last_event_id: Option<Uuid>,
        limit: usize,
        now: DateTime<Utc>,
    ) -> Result<ApiResponse, ApiError> {
        let Some(outbox) = &self.event_outbox else {
            // No durable outbox configured: preserve prior behavior via the in-memory store.
            return self.auxiliary.execute(
                principal,
                ApiRequest::ResumeEvents {
                    last_event_id,
                    limit,
                    now,
                },
            );
        };
        if !(1..=100).contains(&limit) {
            return Err(ApiError::invalid_request("event limit must be 1..=100"));
        }
        let page = outbox
            .read_after_event_id(principal.tenant_id(), last_event_id, limit, now)
            .map_err(|_| ApiError::new(ErrorCode::WorkerUnavailable, "event outbox unavailable"))?;
        let events: Vec<EventRecord> = page.events().iter().map(map_outbox_event).collect();
        // The public cursor is the opaque event id; the store keeps the ordered sequence internally.
        let next_cursor = events.last().map(EventRecord::event_id).or(last_event_id);
        Ok(ApiResponse::Events(ApiEnvelope::new(EventPage {
            events,
            gap: page.cursor_expired(),
            next_cursor,
        })))
    }

    fn map_coordination_error(error: CoordinationError) -> ApiError {
        match error {
            CoordinationError::IdempotencyConflict { .. } => {
                ApiError::new(ErrorCode::IdempotencyConflict, "idempotency body conflict")
            }
            CoordinationError::NotFound => {
                ApiError::new(ErrorCode::OperationNotFound, "operation not found")
            }
            _ => ApiError::new(
                ErrorCode::WorkerUnavailable,
                "durable coordination unavailable",
            ),
        }
    }
}

/// Map a coordination-layer durable outbox event to the public event record. A terminal action
/// transition surfaces as an action state change; a session-lost fence as a session lifecycle
/// change. The stable event id is carried through as the public resume cursor.
fn map_outbox_event(event: &OutboxEvent) -> EventRecord {
    let wire = event.public_wire();
    EventRecord {
        event_id: wire.event_id,
        tenant_id: event.tenant_id().clone(),
        kind: wire.kind,
        resource: wire.resource,
        created_at: wire.created_at,
        aggregate_revision: wire.aggregate_revision,
        summary: wire.summary,
        session_id: wire.session_id,
    }
}

impl<B> ApiService for DurableApiRouter<B>
where
    B: RuntimeApiBackend + 'static,
{
    fn execute_with_action_acceptance(
        &self,
        principal: &AuthenticatedPrincipal,
        request: ApiRequest,
        accepted: &mut (dyn FnMut(ApiEnvelope<ActionSnapshot>) + Send),
    ) -> Result<ApiResponse, ApiError> {
        if matches!(&request, ApiRequest::SubmitAction(_)) {
            request.authorize(principal)?;
            request.validate()?;
            self.runtime
                .execute_runtime_with_action_acceptance(principal, request, accepted)
        } else {
            self.execute(principal, request)
        }
    }

    fn execute(
        &self,
        principal: &AuthenticatedPrincipal,
        request: ApiRequest,
    ) -> Result<ApiResponse, ApiError> {
        request.authorize(principal)?;
        request.validate()?;
        match request {
            ApiRequest::Safety(request) => self
                .safety
                .as_ref()
                .ok_or_else(safety::unavailable)?
                .execute(principal, request),
            ApiRequest::Webhook(request) => self
                .webhooks
                .as_ref()
                .ok_or_else(webhooks::unavailable)?
                .execute(principal, request),
            ApiRequest::CreateSession {
                body,
                idempotency_key,
                received_at,
            } => self
                .create_session_for_principal(principal, body, &idempotency_key, received_at)
                .map(ApiResponse::SessionCreate),
            ApiRequest::GetOperation(operation_id) => self
                .get_operation_for_tenant(principal.tenant_id(), &operation_id)
                .map(ApiResponse::Operation),
            ApiRequest::CancelOperation(operation_id) => self
                .cancel_operation_for_tenant(principal.tenant_id(), &operation_id)
                .map(ApiResponse::Operation),
            ApiRequest::ResumeEvents {
                last_event_id,
                limit,
                now,
            } => self.resume_events(principal, last_event_id, limit, now),
            runtime_request => self.runtime.execute_runtime(principal, runtime_request),
        }
    }
}

pub use browserd_coordination::{
    EventNotificationKind as EventKind, EventNotificationResource as EventResource,
};

#[derive(Clone, Debug)]
pub struct EventRecord {
    event_id: Uuid,
    tenant_id: TenantId,
    kind: EventKind,
    resource: EventResource,
    created_at: DateTime<Utc>,
    aggregate_revision: u64,
    summary: Option<browserd_coordination::EventStateSummary>,
    session_id: Option<SessionId>,
}

impl EventRecord {
    #[must_use]
    pub fn public_wire(&self) -> browserd_coordination::OutboxEventWire {
        browserd_coordination::OutboxEventWire {
            event_id: self.event_id,
            kind: self.kind,
            created_at: self.created_at,
            resource: self.resource.clone(),
            aggregate_revision: self.aggregate_revision,
            summary: self.summary.clone(),
            session_id: self.session_id.clone(),
        }
    }

    #[must_use]
    pub const fn event_id(&self) -> Uuid {
        self.event_id
    }

    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    #[must_use]
    pub const fn kind(&self) -> EventKind {
        self.kind
    }

    #[must_use]
    pub const fn resource(&self) -> &EventResource {
        &self.resource
    }

    #[must_use]
    pub const fn created_at(&self) -> DateTime<Utc> {
        self.created_at
    }
}

#[derive(Clone, Debug)]
pub struct EventPage {
    events: Vec<EventRecord>,
    gap: bool,
    next_cursor: Option<Uuid>,
}

impl EventPage {
    #[must_use]
    pub fn events(&self) -> &[EventRecord] {
        &self.events
    }

    #[must_use]
    pub const fn gap(&self) -> bool {
        self.gap
    }

    #[must_use]
    pub const fn next_cursor(&self) -> Option<Uuid> {
        self.next_cursor
    }
}

struct EventStoreState {
    by_tenant: HashMap<TenantId, VecDeque<EventRecord>>,
}

pub struct EventStore {
    retention: ChronoDuration,
    state: Mutex<EventStoreState>,
}

impl EventStore {
    pub fn new(retention: ChronoDuration) -> Result<Self, ApiError> {
        if retention < ChronoDuration::hours(24) {
            return Err(ApiError::invalid_request(
                "event retention must be at least 24 hours",
            ));
        }
        Ok(Self {
            retention,
            state: Mutex::new(EventStoreState {
                by_tenant: HashMap::new(),
            }),
        })
    }

    pub fn publish(
        &self,
        tenant_id: TenantId,
        kind: EventKind,
        resource: EventResource,
        now: DateTime<Utc>,
    ) -> Result<EventRecord, ApiError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| ApiError::new(ErrorCode::Internal, "event store unavailable"))?;
        let events = state.by_tenant.entry(tenant_id.clone()).or_default();
        events.retain(|event| {
            now.signed_duration_since(event.created_at)
                .to_std()
                .map_or(true, |age| {
                    age < self.retention.to_std().unwrap_or(StdDuration::MAX)
                })
        });
        let record = EventRecord {
            event_id: Uuid::now_v7(),
            tenant_id,
            kind,
            resource,
            created_at: now,
            aggregate_revision: 0,
            summary: None,
            session_id: None,
        };
        events.push_back(record.clone());
        Ok(record)
    }

    pub fn resume(
        &self,
        tenant_id: &TenantId,
        last_event_id: Option<Uuid>,
        limit: usize,
        now: DateTime<Utc>,
    ) -> Result<EventPage, ApiError> {
        if !(1..=100).contains(&limit) {
            return Err(ApiError::invalid_request("event limit must be 1..=100"));
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| ApiError::new(ErrorCode::Internal, "event store unavailable"))?;
        let events = state.by_tenant.entry(tenant_id.clone()).or_default();
        events.retain(|event| {
            now.signed_duration_since(event.created_at)
                .to_std()
                .map_or(true, |age| {
                    age < self.retention.to_std().unwrap_or(StdDuration::MAX)
                })
        });

        let (start, gap) = match last_event_id {
            None => (0, false),
            Some(cursor) => match events.iter().position(|event| event.event_id == cursor) {
                Some(index) => (index + 1, false),
                None => (events.len(), true),
            },
        };
        let page_events = events
            .iter()
            .skip(start)
            .take(limit)
            .cloned()
            .collect::<Vec<_>>();
        let next_cursor = page_events
            .last()
            .map(EventRecord::event_id)
            .or_else(|| {
                gap.then(|| events.back().map(EventRecord::event_id))
                    .flatten()
            })
            .or(last_event_id);
        Ok(EventPage {
            events: page_events,
            gap,
            next_cursor,
        })
    }
}

impl Default for EventStore {
    fn default() -> Self {
        Self::new(ChronoDuration::hours(24)).unwrap_or_else(|_| Self {
            retention: ChronoDuration::hours(24),
            state: Mutex::new(EventStoreState {
                by_tenant: HashMap::new(),
            }),
        })
    }
}

pub struct InMemoryApiService {
    create_coordination: Mutex<()>,
    idempotency: IdempotencyRegistry,
    operations: Mutex<HashMap<OperationId, Arc<CreateSessionOperation>>>,
    operation_sessions: Mutex<HashMap<OperationId, SessionResource>>,
    events: EventStore,
}

impl Default for InMemoryApiService {
    fn default() -> Self {
        Self {
            create_coordination: Mutex::new(()),
            idempotency: IdempotencyRegistry::default(),
            operations: Mutex::new(HashMap::new()),
            operation_sessions: Mutex::new(HashMap::new()),
            events: EventStore::default(),
        }
    }
}

impl InMemoryApiService {
    pub fn create_session_for_tenant(
        &self,
        tenant_id: TenantId,
        request: SessionCreateRequest,
        idempotency_key: &str,
        now: Instant,
    ) -> Result<ApiEnvelope<SessionCreateResponse>, ApiError> {
        request.validate()?;
        let (operation, dispatch, _) =
            self.claim_session_creation(tenant_id, &request, idempotency_key, now)?;
        let operation = self.operation_envelope(dispatch.operation_id(), &operation)?;
        Ok(ApiEnvelope::new(SessionCreateResponse { operation }))
    }

    pub fn create_session_for_tenant_with_runtime<F>(
        &self,
        tenant_id: TenantId,
        request: SessionCreateRequest,
        idempotency_key: &str,
        now: Instant,
        create: F,
    ) -> Result<ApiEnvelope<SessionCreateResponse>, ApiError>
    where
        F: FnOnce(
            &SessionCreateDispatch,
            &SessionCreateRequest,
        ) -> Result<SessionResource, ApiError>,
    {
        request.validate()?;
        let (operation, dispatch, created) =
            self.claim_session_creation(tenant_id, &request, idempotency_key, now)?;
        if created {
            let mut request = request;
            if request.backend_for_new_session() == Some(browserd_core::SessionBackend::Kitesurf) {
                request.backend = Some(browserd_core::SessionBackend::Kitesurf);
            }
            operation
                .begin_reservation()
                .map_err(|_| ApiError::new(ErrorCode::Internal, "operation reservation failed"))?;
            operation
                .commit_creation()
                .map_err(|_| ApiError::new(ErrorCode::Internal, "operation commit failed"))?;
            match create(&dispatch, &request) {
                Ok(session) if session.backend == request.backend.unwrap_or_default() => {
                    self.operation_sessions
                        .lock()
                        .map_err(|_| {
                            ApiError::new(
                                ErrorCode::WorkerUnavailable,
                                "operation result store unavailable",
                            )
                        })?
                        .insert(dispatch.operation_id().clone(), session);
                    operation.succeed().map_err(|_| {
                        ApiError::new(ErrorCode::Internal, "operation completion failed")
                    })?;
                }
                Ok(_) => {
                    return Err(ApiError::new(
                        ErrorCode::PlacementMismatch,
                        "created session backend differs from its admission; outcome uncertain",
                    ));
                }
                Err(_) => {
                    operation.fail().map_err(|_| {
                        ApiError::new(ErrorCode::Internal, "operation failure recording failed")
                    })?;
                }
            }
        }
        let operation = self.operation_envelope(dispatch.operation_id(), &operation)?;
        Ok(ApiEnvelope::new(SessionCreateResponse { operation }))
    }

    fn claim_session_creation(
        &self,
        tenant_id: TenantId,
        request: &SessionCreateRequest,
        idempotency_key: &str,
        now: Instant,
    ) -> Result<(Arc<CreateSessionOperation>, SessionCreateDispatch, bool), ApiError> {
        let parsed_key = validate_idempotency_key(idempotency_key)?;
        let request_json = serde_json::to_value(request)
            .map_err(|_| ApiError::new(ErrorCode::Internal, "request canonicalization failed"))?;
        let request_hash = CanonicalRequestHash::from_session_create(&request_json);
        let _coordination = self
            .create_coordination
            .lock()
            .map_err(|_| ApiError::new(ErrorCode::WorkerUnavailable, "coordination unavailable"))?;
        let claim = self
            .idempotency
            .claim(
                tenant_id.clone(),
                IdempotencyKey::new(parsed_key.to_string())
                    .map_err(|_| ApiError::invalid_request("invalid Idempotency-Key"))?,
                request_hash,
                now,
            )
            .map_err(|error| match error {
                browserd_operations::IdempotencyError::Conflict { .. } => {
                    ApiError::new(ErrorCode::IdempotencyConflict, "idempotency body conflict")
                }
                browserd_operations::IdempotencyError::CoordinationUnavailable => {
                    ApiError::new(ErrorCode::WorkerUnavailable, "coordination unavailable")
                }
            })?;
        let operation_id = claim.operation_id().clone();
        let created = matches!(&claim, IdempotencyClaim::Created(_))
            && request.backend_for_new_session().is_some();
        let operation = match claim {
            IdempotencyClaim::Created(_) => {
                let operation = Arc::new(CreateSessionOperation::new(
                    operation_id.clone(),
                    tenant_id,
                    request_hash,
                ));
                operation
                    .enqueue()
                    .map_err(|_| ApiError::new(ErrorCode::Internal, "operation enqueue failed"))?;
                if !created {
                    operation.fail().map_err(|_| {
                        ApiError::new(ErrorCode::Internal, "backend rejection recording failed")
                    })?;
                }
                self.operations
                    .lock()
                    .map_err(|_| {
                        ApiError::new(ErrorCode::WorkerUnavailable, "operation store unavailable")
                    })?
                    .insert(operation_id.clone(), Arc::clone(&operation));
                operation
            }
            IdempotencyClaim::Existing(_) => self
                .operations
                .lock()
                .map_err(|_| {
                    ApiError::new(ErrorCode::WorkerUnavailable, "operation store unavailable")
                })?
                .get(&operation_id)
                .cloned()
                .ok_or_else(|| {
                    ApiError::new(ErrorCode::Internal, "idempotency mapping has no operation")
                })?,
        };
        Ok((
            operation,
            SessionCreateDispatch {
                downstream_dedupe_key: DownstreamDedupeKey::for_operation(&operation_id),
                operation_id,
                canonical_request_hash: *request_hash.as_bytes(),
                accepted_at: Utc::now(),
                admission_deadline: Utc::now() + ChronoDuration::seconds(30),
                dispatch_generation: 1,
                runtime_timeout: StdDuration::from_secs(25),
                dispatch_token: None,
            },
            created,
        ))
    }

    fn operation_envelope(
        &self,
        operation_id: &OperationId,
        operation: &CreateSessionOperation,
    ) -> Result<OperationEnvelope, ApiError> {
        let state = operation.state().map_err(|_| {
            ApiError::new(ErrorCode::WorkerUnavailable, "operation state unavailable")
        })?;
        let session = if state == CreateOperationState::Succeeded {
            Some(
                self.operation_sessions
                    .lock()
                    .map_err(|_| {
                        ApiError::new(
                            ErrorCode::WorkerUnavailable,
                            "operation result store unavailable",
                        )
                    })?
                    .get(operation_id)
                    .cloned()
                    .ok_or_else(|| {
                        ApiError::new(ErrorCode::Internal, "completed operation has no session")
                    })?,
            )
        } else {
            None
        };
        Ok(OperationEnvelope {
            id: operation_id.clone(),
            state,
            poll_url: format!("/v1/operations/{operation_id}"),
            session,
            failure: None,
        })
    }

    pub fn operation_count(&self) -> Result<usize, ApiError> {
        Ok(self
            .operations
            .lock()
            .map_err(|_| {
                ApiError::new(ErrorCode::WorkerUnavailable, "operation store unavailable")
            })?
            .len())
    }

    pub fn get_operation_for_tenant(
        &self,
        tenant_id: &TenantId,
        operation_id: &OperationId,
    ) -> Result<ApiEnvelope<OperationEnvelope>, ApiError> {
        let operation = self
            .operations
            .lock()
            .map_err(|_| {
                ApiError::new(ErrorCode::WorkerUnavailable, "operation store unavailable")
            })?
            .get(operation_id)
            .filter(|operation| operation.tenant_id() == tenant_id)
            .cloned()
            .ok_or_else(|| ApiError::new(ErrorCode::OperationNotFound, "operation not found"))?;
        self.operation_envelope(operation_id, &operation)
            .map(ApiEnvelope::new)
    }

    pub fn cancel_operation_for_tenant(
        &self,
        tenant_id: &TenantId,
        operation_id: &OperationId,
    ) -> Result<ApiEnvelope<OperationEnvelope>, ApiError> {
        let operation = self
            .operations
            .lock()
            .map_err(|_| {
                ApiError::new(ErrorCode::WorkerUnavailable, "operation store unavailable")
            })?
            .get(operation_id)
            .filter(|operation| operation.tenant_id() == tenant_id)
            .cloned()
            .ok_or_else(|| ApiError::new(ErrorCode::OperationNotFound, "operation not found"))?;
        operation.request_cancel().map_err(|_| {
            ApiError::new(ErrorCode::WorkerUnavailable, "operation state unavailable")
        })?;
        self.operation_envelope(operation_id, &operation)
            .map(ApiEnvelope::new)
    }

    pub fn publish_event(
        &self,
        tenant_id: TenantId,
        kind: EventKind,
        resource: EventResource,
        now: DateTime<Utc>,
    ) -> Result<EventRecord, ApiError> {
        self.events.publish(tenant_id, kind, resource, now)
    }
}

impl ApiService for InMemoryApiService {
    fn execute(
        &self,
        principal: &AuthenticatedPrincipal,
        request: ApiRequest,
    ) -> Result<ApiResponse, ApiError> {
        request.authorize(principal)?;
        request.validate()?;
        match request {
            ApiRequest::Safety(_) => Err(safety::unavailable()),
            ApiRequest::Webhook(_) => Err(webhooks::unavailable()),
            ApiRequest::CreateSession {
                body,
                idempotency_key,
                received_at,
            } => self
                .create_session_for_tenant(
                    principal.tenant_id().clone(),
                    body,
                    &idempotency_key,
                    received_at,
                )
                .map(ApiResponse::SessionCreate),
            ApiRequest::GetOperation(operation_id) => self
                .get_operation_for_tenant(principal.tenant_id(), &operation_id)
                .map(ApiResponse::Operation),
            ApiRequest::CancelOperation(operation_id) => self
                .cancel_operation_for_tenant(principal.tenant_id(), &operation_id)
                .map(ApiResponse::Operation),
            ApiRequest::ResumeEvents {
                last_event_id,
                limit,
                now,
            } => self
                .events
                .resume(principal.tenant_id(), last_event_id, limit, now)
                .map(ApiEnvelope::new)
                .map(ApiResponse::Events),
            ApiRequest::GetSession(_)
            | ApiRequest::ListSessions(_)
            | ApiRequest::DeleteSession(_)
            | ApiRequest::ReconnectSession(_)
            | ApiRequest::TransferSession(_)
            | ApiRequest::ListPages(_)
            | ApiRequest::CreatePage(_)
            | ApiRequest::DeletePage(_)
            | ApiRequest::ActivatePage(_)
            | ApiRequest::SubmitAction(_)
            | ApiRequest::GetAction(_)
            | ApiRequest::CancelAction(_)
            | ApiRequest::ResolveAction(_)
            | ApiRequest::IssueViewerTicket(_)
            | ApiRequest::UploadArtifact(_)
            | ApiRequest::ListArtifacts(_)
            | ApiRequest::GetArtifact(_)
            | ApiRequest::DownloadArtifact(_)
            | ApiRequest::ListApprovals(_)
            | ApiRequest::GetApproval(_)
            | ApiRequest::DecideApproval { .. } => Err(ApiError::new(
                ErrorCode::WorkerUnavailable,
                "endpoint requires a connected runtime backend",
            )),
        }
    }
}
