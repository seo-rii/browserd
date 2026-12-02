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
use browserd_core::{EgressFence, TenantId};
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
const SESSION_PROFILE: &str = "browserd-session-read-v1";
const MAX_HOP: Duration = Duration::from_secs(10);

pub(super) fn configured_routes(app: &AppState) -> anyhow::Result<Router> {
    let capacity = match std::env::var("BROWSER_EGRESS_KITESURF_MAX_GRANTS") {
        Err(std::env::VarError::NotPresent) => 128,
        value => value?.parse::<usize>()?,
    };
    anyhow::ensure!(
        (1..=1024).contains(&capacity),
        "Kitesurf grant capacity must be 1..=1024"
    );
    let expected_digest = std::env::var("BROWSERD_EGRESS_POLICY_DIGEST")
        .ok()
        .map(|hex| {
            super::parse_digest(&hex)
                .map_err(|_| anyhow::anyhow!("invalid Kitesurf public-web policy digest"))
        })
        .transpose()?;
    Ok(broker_routes(Broker::new(
        app.clone(),
        capacity,
        expected_digest,
    )))
}

fn broker_routes(broker: Broker) -> Router {
    let weak = Arc::downgrade(&broker.grants);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let Some(grants) = weak.upgrade() else {
                break;
            };
            if let Ok(mut grants) = grants.lock() {
                reap(&mut grants.issued);
            }
        }
    });
    Router::new()
        .route("/v1/kitesurf/sessions", post(open_session))
        .route("/v1/kitesurf/sessions/end", post(end_session))
        .route("/v1/kitesurf/sessions/renew", post(renew_session))
        .route("/v1/kitesurf/issue", post(issue))
        .route("/v1/kitesurf/claim", post(claim))
        .route("/v1/kitesurf/read-active", post(read_active))
        .route("/v1/kitesurf/end", post(end))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .route(
            "/v1/kitesurf/forward",
            post(forward).layer(DefaultBodyLimit::max(1_600_000)),
        )
        .with_state(broker)
}

#[derive(Clone)]
struct Broker {
    app: AppState,
    slots: Arc<Semaphore>,
    expected_digest: Option<[u8; 32]>,
    grants: Arc<Mutex<Grants>>,
}

#[derive(Default)]
struct Grants {
    issued: HashMap<[u8; 32], Entry>,
    opening: HashMap<EgressFence, OpeningSession>,
}

impl Grants {
    fn finish(&mut self, key: &[u8; 32]) -> bool {
        if self.issued.get(key).is_some_and(|entry| !entry.finish()) {
            return false;
        }
        self.issued.remove(key);
        true
    }
}

struct OpeningSession {
    instance_id: Uuid,
    generation: NonZeroU64,
    ended: bool,
}

struct Entry {
    _slot: OwnedSemaphorePermit,
    session: Option<EgressFence>,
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

    fn finish(&self) -> bool {
        if self.session.is_some() {
            self.grant.finish_session()
        } else {
            self.grant.revoke();
            true
        }
    }
}

fn reap(entries: &mut HashMap<[u8; 32], Entry>) {
    let now = Instant::now();
    entries.retain(|_, e| !e.remaining(now).is_zero() || !e.finish());
}

impl Broker {
    fn new(app: AppState, capacity: usize, expected_digest: Option<[u8; 32]>) -> Self {
        Self {
            app,
            slots: Arc::new(Semaphore::new(capacity)),
            grants: Arc::default(),
            expected_digest,
        }
    }

    fn grants(&self) -> Result<MutexGuard<'_, Grants>, StatusCode> {
        self.grants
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
    reap(&mut broker.grants()?.issued);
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
    publish(
        &mut broker.grants()?.issued,
        grant,
        slot,
        None,
        LeaseScope {
            lease_id: input.lease_id,
            instance_id: input.instance_id,
            generation: input.connection_generation.to_string(),
        },
        now + Duration::from_millis(input.ttl_millis),
    )
}

fn publish(
    entries: &mut HashMap<[u8; 32], Entry>,
    grant: KitesurfReadGrant,
    slot: OwnedSemaphorePermit,
    session: Option<EgressFence>,
    scope: LeaseScope,
    deadline: Instant,
) -> Result<Json<Issued>, StatusCode> {
    let ticket = secret();
    let id = secret();
    let ticket_key = digest(&ticket);
    let now = Instant::now();
    let deadline = deadline.min(now + grant.remaining_lifetime());
    let generation = scope.generation.clone();
    let entry = Entry {
        _slot: slot,
        grant,
        scope,
        session,
        deadline,
        unclaimed_lease: Some(id.clone()),
    };
    if deadline <= now
        || entries.contains_key(&ticket_key)
        || entries.contains_key(&digest(&id))
        || ticket == id
    {
        entry.finish();
        return Err(StatusCode::CONFLICT);
    }
    entries.insert(ticket_key, entry);
    Ok(Json(Issued { ticket, generation }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionRequest {
    tenant_id: TenantId,
    egress_fence: EgressFence,
    instance_id: Uuid,
    lease_id: String,
    connection_generation: NonZeroU64,
    profile: String,
    binding_digest_hex: String,
    ttl_millis: u64,
}

async fn open_session(
    State(broker): State<Broker>,
    headers: HeaderMap,
    Json(input): Json<SessionRequest>,
) -> Result<Json<Issued>, StatusCode> {
    authorize_session(&broker, &headers, &input.egress_fence)?;
    broker
        .app
        .safety_cache
        .with_fresh_snapshot(|_| ())
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let binding_digest =
        super::parse_digest(&input.binding_digest_hex).map_err(|_| StatusCode::BAD_REQUEST)?;
    if input.profile != "public-web-default"
        || binding_digest == [0; 32]
        || broker
            .expected_digest
            .is_some_and(|expected| expected != binding_digest)
        || input.instance_id.is_nil()
        || input.lease_id.is_empty()
        || input.lease_id.len() > 128
        || !input
            .lease_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        || !(1..=300_000).contains(&input.ttl_millis)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let ttl = Duration::from_millis(input.ttl_millis);
    // End can arrive while platform TLS setup is queued or running.
    let slot = {
        let mut grants = broker.grants()?;
        reap(&mut grants.issued);
        if grants.opening.contains_key(&input.egress_fence)
            || grants
                .issued
                .values()
                .any(|entry| entry.session.as_ref() == Some(&input.egress_fence))
        {
            return Err(StatusCode::CONFLICT);
        }
        let slot = broker
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
        grants.opening.insert(
            input.egress_fence.clone(),
            OpeningSession {
                instance_id: input.instance_id,
                generation: input.connection_generation,
                ended: false,
            },
        );
        slot
    };
    tokio::task::spawn_blocking(move || {
        let result = broker.app.daemon.kitesurf_session_grant(
            input.tenant_id,
            input.egress_fence.clone(),
            ttl,
        );
        // A matching end and publication use the same lock, including route cleanup.
        let mut grants = broker.grants()?;
        let opening = grants
            .opening
            .remove(&input.egress_fence)
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let grant = result.map_err(|_| StatusCode::CONFLICT)?;
        let scope = LeaseScope {
            lease_id: input.lease_id,
            instance_id: input.instance_id,
            generation: input.connection_generation.to_string(),
        };
        let issued = publish(
            &mut grants.issued,
            grant,
            slot,
            Some(input.egress_fence),
            scope,
            Instant::now() + ttl,
        )?;
        if opening.ended {
            // The ticket is still private. The reaper retains any undrained route.
            grants.finish(&digest(&issued.ticket));
            return Err(StatusCode::CONFLICT);
        }
        Ok(issued)
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
}

fn authorize_session(
    broker: &Broker,
    headers: &HeaderMap,
    fence: &EgressFence,
) -> Result<(), StatusCode> {
    if headers.get_all(AUTHORIZATION).iter().count() != 1 {
        return Err(StatusCode::FORBIDDEN);
    }
    broker
        .app
        .credentials
        .authorize_worker(headers, fence)
        .map_err(|_| StatusCode::FORBIDDEN)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionIdRequest {
    egress_fence: EgressFence,
    instance_id: Uuid,
    connection_generation: NonZeroU64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Renew {
    egress_fence: EgressFence,
    instance_id: Uuid,
    connection_generation: NonZeroU64,
    ttl_millis: u64,
}

fn session_key(
    entries: &HashMap<[u8; 32], Entry>,
    fence: &EgressFence,
    instance: Uuid,
    generation: NonZeroU64,
) -> Result<Option<[u8; 32]>, StatusCode> {
    let Some((key, entry)) = entries
        .iter()
        .find(|(_, entry)| entry.session.as_ref() == Some(fence))
    else {
        return Ok(None);
    };
    if entry.scope.instance_id != instance || entry.scope.generation != generation.to_string() {
        return Err(StatusCode::CONFLICT);
    }
    Ok(Some(*key))
}

async fn end_session(
    State(broker): State<Broker>,
    headers: HeaderMap,
    Json(input): Json<SessionIdRequest>,
) -> Result<StatusCode, StatusCode> {
    authorize_session(&broker, &headers, &input.egress_fence)?;
    let mut grants = broker.grants()?;
    if let Some(opening) = grants.opening.get_mut(&input.egress_fence) {
        if opening.instance_id != input.instance_id
            || opening.generation != input.connection_generation
        {
            return Err(StatusCode::CONFLICT);
        }
        opening.ended = true;
        return Ok(StatusCode::ACCEPTED);
    }
    if let Some(key) = session_key(
        &grants.issued,
        &input.egress_fence,
        input.instance_id,
        input.connection_generation,
    )? && !grants.finish(&key)
    {
        return Ok(StatusCode::ACCEPTED);
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn renew_session(
    State(broker): State<Broker>,
    headers: HeaderMap,
    Json(input): Json<Renew>,
) -> Result<StatusCode, StatusCode> {
    authorize_session(&broker, &headers, &input.egress_fence)?;
    broker
        .app
        .safety_cache
        .with_fresh_snapshot(|_| ())
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    if !(1..=300_000).contains(&input.ttl_millis) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut grants = broker.grants()?;
    let entries = &mut grants.issued;
    let key = session_key(
        entries,
        &input.egress_fence,
        input.instance_id,
        input.connection_generation,
    )?
    .ok_or(StatusCode::NOT_FOUND)?;
    let entry = entries.get_mut(&key).ok_or(StatusCode::NOT_FOUND)?;
    if entry.remaining(Instant::now()).is_zero() {
        return Err(StatusCode::CONFLICT);
    }
    let ttl = Duration::from_millis(input.ttl_millis);
    entry
        .grant
        .renew_session(ttl)
        .map_err(|_| StatusCode::CONFLICT)?;
    entry.deadline = Instant::now() + entry.grant.remaining_lifetime();
    Ok(StatusCode::NO_CONTENT)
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
    if input.engine != ENGINE {
        return Err(StatusCode::FORBIDDEN);
    }
    broker
        .app
        .safety_cache
        .with_fresh_snapshot(|_| ())
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let ticket_key = credential(&headers)?;
    let mut grants = broker.grants()?;
    let entries = &mut grants.issued;
    if entries.get(&ticket_key).is_none_or(|entry| {
        entry.unclaimed_lease.is_none()
            || input.profile
                != if entry.session.is_some() {
                    SESSION_PROFILE
                } else {
                    PROFILE
                }
    }) {
        return Err(StatusCode::FORBIDDEN);
    }
    let now = now_millis()?;
    let mut entry = entries.remove(&ticket_key).ok_or(StatusCode::FORBIDDEN)?;
    let remaining = u64::try_from(entry.remaining(Instant::now()).as_millis())
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    if remaining == 0 {
        entry.finish();
        return Err(StatusCode::FORBIDDEN);
    }
    let expires_at = now
        .checked_add(remaining)
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let id = entry.unclaimed_lease.take().ok_or(StatusCode::FORBIDDEN)?;
    let key = digest(&id);
    if entries.contains_key(&key) {
        entry.finish();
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
    let grants = broker.grants()?;
    let entry = grants.issued.get(&key).ok_or(StatusCode::FORBIDDEN)?;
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
    #[serde(default)]
    body: String,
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
    let (grant, expires, session) = {
        let grants = broker.grants()?;
        let entry = grants
            .issued
            .get(&key)
            .filter(|e| e.unclaimed_lease.is_none() && e.scope.generation == input.generation)
            .ok_or(StatusCode::FORBIDDEN)?;
        (entry.grant.clone(), entry.deadline, entry.session.is_some())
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
        "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS" if session => {
            Method::from_bytes(input.method.as_bytes())
                .map_err(|_| StatusCode::METHOD_NOT_ALLOWED)?
        }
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
    let max_body: usize = 1024 * 1024;
    if input.body.len() > 4 * max_body.div_ceil(3usize) {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let body = STANDARD
        .decode(input.body)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    if body.len() > max_body {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let response = grant
        .forward_with_body(method, &input.url, origin_headers, body.into(), deadline)
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let headers = response
        .headers()
        .iter()
        // Match the pinned workerd's decoding of origin headers into JS strings.
        // HeaderValue::to_str only accepts visible ASCII and would drop the whole reply.
        .map(|(name, value)| {
            (
                name.to_string(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            )
        })
        .collect();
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
    let mut grants = broker.grants()?;
    if let Some(entry) = grants.issued.get(&key) {
        if entry.unclaimed_lease.is_some() || entry.scope.generation != input.generation {
            return Err(StatusCode::FORBIDDEN);
        }
        // Revocation cancels in-flight transport. It never credits a browser slot.
        grants.finish(&key);
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
#[path = "kitesurf_broker_tests.rs"]
mod tests;
