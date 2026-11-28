//! Private read-only transport on the daemon's existing loopback control listener.
//! Only a fenced worker can issue a ticket. Origin requests never carry broker credentials.
use std::collections::HashMap;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header::AUTHORIZATION};
use axum::routing::post;
use axum::{Json, Router};
use base64::{Engine, engine::general_purpose::STANDARD};
use browserd_core::TenantId;
use browserd_egress::{CanonicalUrl, KitesurfReadGrant};
use browserd_egress_control::ActiveInstallResponse;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use uuid::Uuid;

use super::AppState;

const ENGINE: &str = "615b974a367b8a1751893c2e569330a447c84f97";
const PROFILE: &str = "browserd-fixture-read-v1";
const MAX_HOP: Duration = Duration::from_secs(10);

pub(super) fn configured_routes(app: &AppState) -> anyhow::Result<Router> {
    let capacity = match std::env::var("BROWSER_EGRESS_KITESURF_MAX_GRANTS") {
        Err(std::env::VarError::NotPresent) => return Ok(Router::new()),
        value => value?.parse::<usize>()?,
    };
    anyhow::ensure!(
        (1..=1024).contains(&capacity),
        "Kitesurf grant capacity must be 1..=1024"
    );
    Ok(routes(app.clone(), capacity))
}

fn routes(app: AppState, capacity: usize) -> Router {
    Router::new()
        .route("/v1/kitesurf/issue", post(issue))
        .route("/v1/kitesurf/claim", post(claim))
        .route("/v1/kitesurf/read-active", post(read_active))
        .route("/v1/kitesurf/forward", post(forward))
        .route("/v1/kitesurf/end", post(end))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .with_state(Broker {
            app,
            slots: Arc::new(Semaphore::new(capacity)),
            entries: Arc::default(),
        })
}

#[derive(Clone)]
struct Broker {
    app: AppState,
    slots: Arc<Semaphore>,
    entries: Arc<Mutex<HashMap<[u8; 32], Entry>>>,
}

struct Entry {
    _slot: OwnedSemaphorePermit,
    grant: KitesurfReadGrant,
    scope: LeaseScope,
    deadline: Instant,
    // Before claim this entry is keyed by the ticket digest. On claim it moves
    // atomically to the lease digest and discards the plaintext lease secret.
    unclaimed_lease: Option<String>,
}

impl Entry {
    fn remaining(&self, now: Instant) -> Duration {
        self.deadline
            .saturating_duration_since(now)
            .min(self.grant.remaining_lifetime())
    }
}

impl Broker {
    fn entries(&self) -> Result<MutexGuard<'_, HashMap<[u8; 32], Entry>>, StatusCode> {
        self.entries
            .lock()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    }
}

fn secret() -> String {
    hex::encode(rand::random::<[u8; 32]>())
}
fn digest(value: &str) -> [u8; 32] {
    Sha256::digest(value.as_bytes()).into()
}
fn credential(headers: &HeaderMap) -> Result<[u8; 32], StatusCode> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let token = values
        .next()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or(StatusCode::FORBIDDEN)?;
    if values.next().is_some() {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(digest(token))
}

fn now_millis() -> Result<u64, StatusCode> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssueRequest {
    tenant_id: TenantId,
    active: ActiveInstallResponse,
    lease_id: String,
    instance_id: Uuid,
    connection_generation: NonZeroU64,
    approved_origin: String,
    ttl_millis: u64,
}
#[derive(Serialize)]
struct Issued {
    ticket: String,
    generation: String,
}

async fn issue(
    State(broker): State<Broker>,
    headers: HeaderMap,
    Json(input): Json<IssueRequest>,
) -> Result<Json<Issued>, StatusCode> {
    if headers.get_all(AUTHORIZATION).iter().count() != 1 {
        return Err(StatusCode::FORBIDDEN);
    }
    let fence = input.active.egress_fence();
    broker
        .app
        .credentials
        .authorize_worker(&headers, fence)
        .map_err(|_| StatusCode::FORBIDDEN)?;
    let origin =
        CanonicalUrl::parse(&input.approved_origin).map_err(|_| StatusCode::BAD_REQUEST)?;
    if input.ttl_millis == 0
        || input.ttl_millis > 300_000
        || input.instance_id.is_nil()
        || input.lease_id.is_empty()
        || input.lease_id.len() > 128
        || !input
            .lease_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        || input.approved_origin.contains('#')
        || !matches!(origin.wire_path_and_query(), "" | "/")
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let now = Instant::now();
    broker.entries()?.retain(|_, entry| {
        if entry.remaining(now).is_zero() {
            entry.grant.revoke();
            return false;
        }
        true
    });
    let slot = broker
        .slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
    // HTTPS may load platform trust roots. Reserve capacity before this work,
    // leaving the control listener free to process revocation and other grants.
    let daemon = broker.app.daemon.clone();
    let (grant, slot) = tokio::task::spawn_blocking(move || {
        (
            daemon.kitesurf_read_grant(&input.active, &input.tenant_id, origin),
            slot,
        )
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let grant = grant.map_err(|_| StatusCode::CONFLICT)?;
    let ticket = secret();
    let id = secret();
    let ticket_key = digest(&ticket);
    let mut entries = broker.entries()?;
    if entries.contains_key(&ticket_key) || entries.contains_key(&digest(&id)) || id == ticket {
        grant.revoke();
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let publish_time = Instant::now();
    let deadline = (now + Duration::from_millis(input.ttl_millis))
        .min(publish_time + grant.remaining_lifetime());
    if deadline.saturating_duration_since(publish_time).as_millis() == 0 {
        grant.revoke();
        return Err(StatusCode::CONFLICT);
    }
    let generation = input.connection_generation.to_string();
    entries.insert(
        ticket_key,
        Entry {
            _slot: slot,
            grant,
            scope: LeaseScope {
                lease_id: input.lease_id,
                instance_id: input.instance_id,
                generation: generation.clone(),
            },
            deadline,
            unclaimed_lease: Some(id),
        },
    );
    Ok(Json(Issued { ticket, generation }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimRequest {
    engine: String,
    profile: String,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Claimed {
    // Private network bearer, used only on the private binding.
    id: String,
    #[serde(flatten)]
    scope: LeaseScope,
    expires_at: u64,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct LeaseScope {
    // Stable provider identity may be exposed as part of the worker's target binding.
    lease_id: String,
    instance_id: Uuid,
    generation: String,
}

async fn claim(
    State(broker): State<Broker>,
    headers: HeaderMap,
    Json(input): Json<ClaimRequest>,
) -> Result<Json<Claimed>, StatusCode> {
    if input.engine != ENGINE || input.profile != PROFILE {
        return Err(StatusCode::FORBIDDEN);
    }
    broker
        .app
        .safety_cache
        .with_fresh_snapshot(|_| ())
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let ticket_key = credential(&headers)?;
    let mut entries = broker.entries()?;
    if entries
        .get(&ticket_key)
        .is_none_or(|entry| entry.unclaimed_lease.is_none())
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let now = now_millis()?;
    let mut entry = entries.remove(&ticket_key).ok_or(StatusCode::FORBIDDEN)?;
    let remaining = u64::try_from(entry.remaining(Instant::now()).as_millis())
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    if remaining == 0 {
        entry.grant.revoke();
        return Err(StatusCode::FORBIDDEN);
    }
    let expires_at = now
        .checked_add(remaining)
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let id = entry.unclaimed_lease.take().ok_or(StatusCode::FORBIDDEN)?;
    let key = digest(&id);
    if entries.contains_key(&key) {
        entry.grant.revoke();
        return Err(StatusCode::CONFLICT);
    }
    let scope = entry.scope.clone();
    entries.insert(key, entry);
    Ok(Json(Claimed {
        id,
        scope,
        expires_at,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ReadStatus {
    instance_id: Uuid,
    generation: String,
}

async fn read_active(
    State(broker): State<Broker>,
    headers: HeaderMap,
    Json(input): Json<ReadStatus>,
) -> Result<StatusCode, StatusCode> {
    let key = credential(&headers)?;
    broker
        .app
        .safety_cache
        .with_fresh_snapshot(|_| ())
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let entries = broker.entries()?;
    let entry = entries.get(&key).ok_or(StatusCode::FORBIDDEN)?;
    if entry.unclaimed_lease.is_some()
        || entry.scope.instance_id != input.instance_id
        || entry.scope.generation != input.generation
        || entry.remaining(Instant::now()).is_zero()
    {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Hop {
    generation: String,
    deadline: u64,
    method: String,
    url: String,
    headers: Vec<(String, String)>,
}
#[derive(Serialize)]
struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

async fn forward(
    State(broker): State<Broker>,
    headers: HeaderMap,
    Json(input): Json<Hop>,
) -> Result<Json<Reply>, StatusCode> {
    let key = credential(&headers)?;
    let (grant, expires) = {
        let entries = broker.entries()?;
        let entry = entries
            .get(&key)
            .filter(|e| e.unclaimed_lease.is_none() && e.scope.generation == input.generation)
            .ok_or(StatusCode::FORBIDDEN)?;
        (entry.grant.clone(), entry.deadline)
    };
    let now = Instant::now();
    let remaining =
        Duration::from_millis(input.deadline.saturating_sub(now_millis()?)).min(MAX_HOP);
    let deadline = expires.min(now + remaining);
    if deadline <= now {
        return Err(StatusCode::FORBIDDEN);
    }
    let method = match input.method.as_str() {
        "GET" => Method::GET,
        "HEAD" => Method::HEAD,
        _ => return Err(StatusCode::METHOD_NOT_ALLOWED),
    };
    if input.headers.len() > 96 || input.url.len() > 8192 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut origin_headers = HeaderMap::new();
    for (k, v) in &input.headers {
        let name = HeaderName::from_bytes(k.as_bytes()).map_err(|_| StatusCode::BAD_REQUEST)?;
        let value = HeaderValue::from_str(v).map_err(|_| StatusCode::BAD_REQUEST)?;
        origin_headers.append(name, value);
    }
    let response = grant
        .forward(method, &input.url, origin_headers, deadline)
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let headers = response
        .headers()
        .iter()
        .map(|(k, v)| {
            Ok((
                k.to_string(),
                v.to_str().map_err(|_| StatusCode::BAD_GATEWAY)?.to_owned(),
            ))
        })
        .collect::<Result<_, StatusCode>>()?;
    Ok(Json(Reply {
        status: response.status().as_u16(),
        headers,
        body: STANDARD.encode(response.body()),
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct End {
    generation: String,
    connection_id: String,
}

async fn end(
    State(broker): State<Broker>,
    headers: HeaderMap,
    Json(input): Json<End>,
) -> Result<StatusCode, StatusCode> {
    if input.connection_id.is_empty() || input.connection_id.len() > 128 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let key = credential(&headers)?;
    let mut entries = broker.entries()?;
    if let Some(entry) = entries.get(&key) {
        if entry.unclaimed_lease.is_some() || entry.scope.generation != input.generation {
            return Err(StatusCode::FORBIDDEN);
        }
        // Revocation cancels in-flight transport. It never credits a browser slot.
        entry.grant.revoke();
        entries.remove(&key);
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
#[path = "kitesurf_broker_tests.rs"]
mod tests;
