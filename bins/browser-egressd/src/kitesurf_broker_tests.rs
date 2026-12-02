#![allow(clippy::expect_used)]

use super::{Broker, ENGINE, PROFILE, broker_routes, now_millis};
use crate::tests::{runtime_fence, runtime_state};
use crate::{AppState, PreparedRouteRequest};
use axum::http::StatusCode;
use browserd_core::{LeaseId, RuntimeSafetyCache, SafetySwitchSnapshot, SessionId, TenantId};
use browserd_egress_control::{ActiveInstallResponse, InstallRequest, send_listener};
use nix::unistd::Uid;
use reqwest::{Client, Response};
use serde_json::{Value, json};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, UnixStream};
use tokio::task::JoinHandle;

const INSTANCE: &str = "70b082bb-5f1a-4f38-a6e9-93829343a730";
const OWNER_LEASE: &str = "owned-test-lease";

#[derive(Default)]
struct ForwardReceipts {
    delivered: std::sync::atomic::AtomicUsize,
    refused: std::sync::atomic::AtomicUsize,
}

struct BrokerFixture {
    broker: Broker,
    forward_receipts: Arc<ForwardReceipts>,
    app: AppState,
    server: JoinHandle<()>,
    address: SocketAddr,
    client: Client,
    tenant: TenantId,
    active: ActiveInstallResponse,
}

impl BrokerFixture {
    async fn start() -> anyhow::Result<Self> {
        let cache = Arc::new(RuntimeSafetyCache::new());
        cache.install(
            *SessionId::new().as_uuid(),
            SafetySwitchSnapshot::default(),
            Duration::from_secs(30),
        )?;
        let app = runtime_state(cache);
        let tenant = TenantId::new();
        let prepared = app.daemon.prepare(PreparedRouteRequest::new(
            41,
            tenant.clone(),
            runtime_fence(),
            [7; 32],
            "public-web",
            Duration::from_secs(30),
        )?)?;
        let install = InstallRequest::new(
            LeaseId::new(),
            prepared.daemon_epoch(),
            prepared.egress_fence().clone(),
            *prepared.binding_digest(),
            prepared.prepare_revision(),
        )?;
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let (client, server) = UnixStream::pair()?;
        let daemon = app.daemon.clone();
        let control = tokio::spawn(async move {
            daemon
                .handle_control_stream(server, Uid::current().as_raw())
                .await
        });
        let active = send_listener(client, install, listener.into()).await?;
        assert_eq!(control.await??, Some(active.clone()));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let forward_receipts = Arc::new(ForwardReceipts::default());
        let observed = Arc::clone(&forward_receipts);
        let broker = Broker::new(app.clone(), 4, None);
        let router = broker_routes(broker.clone()).layer(axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let observed = Arc::clone(&observed);
                async move {
                    let forward = request.uri().path() == "/v1/kitesurf/forward";
                    let response = next.run(request).await;
                    if forward {
                        let count = if response.status().is_success() {
                            &observed.delivered
                        } else {
                            &observed.refused
                        };
                        count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    response
                }
            },
        ));
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.expect("fixture server");
        });
        let client = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()?;
        Ok(Self {
            broker,
            forward_receipts,
            app,
            server,
            address,
            client,
            tenant,
            active,
        })
    }

    fn issue_body(&self, origin: &str, ttl_millis: u64) -> Value {
        json!({"active":self.active,"tenant_id":self.tenant,"approved_origin":origin,
            "ttl_millis":ttl_millis,"lease_id":OWNER_LEASE,"instance_id":INSTANCE,"connection_generation":17})
    }

    async fn post(&self, endpoint: &str, token: &str, body: &Value) -> reqwest::Result<Response> {
        self.client
            .post(format!("http://{}/v1/kitesurf/{endpoint}", self.address))
            .bearer_auth(token)
            .json(body)
            .send()
            .await
    }

    async fn issue(&self, origin: &str, ttl_millis: u64) -> anyhow::Result<String> {
        let response = self
            .post(
                "issue",
                &"w".repeat(32),
                &self.issue_body(origin, ttl_millis),
            )
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        let issued = response.json::<Value>().await?;
        assert!(issued.get("id").is_none());
        assert_eq!(issued["generation"], "17");
        Ok(issued["ticket"].as_str().expect("ticket").to_owned())
    }
}

impl Drop for BrokerFixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn profile() -> Value {
    json!({"engine": ENGINE, "profile": PROFILE})
}

fn hop(generation: &str, url: &str) -> Value {
    json!({"method":"GET","generation":generation,"deadline":now_millis().expect("clock") + 5000,"headers":[],"url":url})
}

async fn no_connections(listener: &TcpListener) {
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn fenced_issue_has_one_concurrent_claim_and_revocation_blocks_origin_delivery()
-> anyhow::Result<()> {
    let fixture = BrokerFixture::start().await?;
    let denied = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let denied_url = format!("http://{}/", denied.local_addr()?);
    let origin = "http://fixture.invalid";
    let worker = "w".repeat(32);
    let body = fixture.issue_body(origin, 10_000);
    assert_eq!(
        fixture
            .post("issue", &"s".repeat(32), &body)
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    let mut wrong_owner = body.clone();
    wrong_owner["active"]["egress_fence"]["shard"]["owner"]["worker_epoch"] = json!(9);
    assert_eq!(
        fixture.post("issue", &worker, &wrong_owner).await?.status(),
        StatusCode::FORBIDDEN
    );
    let mut wrong_tenant = body.clone();
    wrong_tenant["tenant_id"] = json!(TenantId::new());
    assert_eq!(
        fixture
            .post("issue", &worker, &wrong_tenant)
            .await?
            .status(),
        StatusCode::CONFLICT
    );
    let ticket = fixture.issue(origin, 10_000).await?;
    assert_eq!(
        fixture.post("issue", &worker, &body).await?.status(),
        StatusCode::CONFLICT
    );
    let mut wrong_profile = profile();
    wrong_profile["profile"] = json!("unknown");
    assert_eq!(
        fixture
            .post("claim", &ticket, &wrong_profile)
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    let claim_body = profile();
    let (a, b) = tokio::try_join!(
        fixture.post("claim", &ticket, &claim_body),
        fixture.post("claim", &ticket, &claim_body)
    )?;
    let (winner, loser) = if a.status() == StatusCode::OK {
        (a, b)
    } else {
        (b, a)
    };
    assert_eq!(winner.status(), StatusCode::OK);
    assert_eq!(loser.status(), StatusCode::FORBIDDEN);
    let lease = winner.json::<Value>().await?;
    let id = lease["id"].as_str().expect("lease");
    assert_ne!(id, OWNER_LEASE);
    assert_eq!(lease["leaseId"], OWNER_LEASE);
    assert_eq!(lease["instanceId"], INSTANCE);
    let live = json!({"generation":"17", "instanceId":INSTANCE});
    let stale = json!({"generation":"1", "instanceId":INSTANCE});
    assert_eq!(
        fixture.post("read-active", id, &live).await?.status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        fixture.post("read-active", id, &stale).await?.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        fixture
            .post("read-active", OWNER_LEASE, &live)
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    assert!(id != ticket);
    assert_eq!(lease["generation"], "17");
    assert_eq!(
        fixture.post("claim", &ticket, &profile()).await?.status(),
        StatusCode::FORBIDDEN
    );
    for (token, generation, expected) in [
        (ticket.as_str(), "17", StatusCode::FORBIDDEN),
        (id, "1", StatusCode::FORBIDDEN), // The route generation is 1; the connection generation is 17.
        (id, "17", StatusCode::BAD_GATEWAY),
    ] {
        assert_eq!(
            fixture
                .post("forward", token, &hop(generation, &denied_url))
                .await?
                .status(),
            expected
        );
    }
    let stale_end = json!({"generation":"1","connectionId":"first"});
    assert_eq!(
        fixture.post("end", id, &stale_end).await?.status(),
        StatusCode::FORBIDDEN
    );
    let end = json!({"generation":"17","connectionId":"first"});
    for _ in 0..2 {
        assert_eq!(
            fixture.post("end", id, &end).await?.status(),
            StatusCode::NO_CONTENT
        );
    }
    assert_eq!(
        fixture.post("read-active", id, &live).await?.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        fixture
            .post("forward", id, &hop("17", &denied_url))
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        fixture.post("issue", &worker, &body).await?.status(),
        StatusCode::CONFLICT
    );
    no_connections(&denied).await;
    fixture.app.daemon.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn expired_lease_cannot_send_to_its_approved_destination_or_be_reissued() -> anyhow::Result<()>
{
    let fixture = BrokerFixture::start().await?;
    let destination = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let url = format!("http://{}/", destination.local_addr()?);
    let ticket = fixture.issue(&url, 750).await?;
    let response = fixture.post("claim", &ticket, &profile()).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let lease = response.json::<Value>().await?;
    let expires = lease["expiresAt"].as_u64().expect("lease expiry");
    let id = lease["id"].as_str().expect("lease id");
    let now = now_millis().expect("clock");
    tokio::time::sleep(Duration::from_millis(expires.saturating_sub(now) + 10)).await;
    assert_eq!(
        fixture
            .post("forward", id, &hop("17", &url))
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        fixture
            .post("issue", &"w".repeat(32), &fixture.issue_body(&url, 10_000))
            .await?
            .status(),
        StatusCode::CONFLICT
    );
    no_connections(&destination).await;
    fixture.app.daemon.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn revoking_the_installed_route_before_claim_rejects_the_unconsumed_ticket()
-> anyhow::Result<()> {
    let fixture = BrokerFixture::start().await?;
    let denied = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let url = format!("http://{}/", denied.local_addr()?);
    let ticket = fixture.issue(&url, 10_000).await?;
    fixture
        .app
        .daemon
        .revoke(fixture.active.daemon_epoch(), fixture.active.egress_fence())
        .await?;
    for _ in 0..2 {
        assert_eq!(
            fixture.post("claim", &ticket, &profile()).await?.status(),
            StatusCode::FORBIDDEN
        );
    }
    no_connections(&denied).await;
    fixture.app.daemon.shutdown().await?;
    Ok(())
}

const LIVE_CONFIG: &str = r#"
using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (
  services = [
    (name = "test", worker = (
      compatibilityDate = "2026-09-11",
      modules = [(name = "live.mjs", esModule = embed "live.mjs")],
      bindings = [
        (name = "POLICY", service = (name = "policy", entrypoint = "Policy")),
        (name = "SCENARIO", text = embed "scenario.json"),
      ],
    )),
    (name = "policy", worker = (
      compatibilityDate = "2026-09-11",
      modules = [(name = "policy.mjs", esModule = embed "policy.mjs")],
      bindings = [(name = "BROWSERD_EGRESS", service = "broker")],
    )),
    (name = "broker", external = (http = ())),
  ],
);
"#;
const LIVE_MODULE: &str = r#"
export default {
  async test(_, env) {
    const {ticket, engine, profile, approved, denied} = JSON.parse(env.SCENARIO);
    const grant = await env.POLICY.claim(ticket, engine, profile);
    if (!grant || grant.generation !== "17" || grant.id === grant.leaseId ||
        !await env.POLICY.fixtureReadActive(grant.id, grant.instanceId, grant.generation)) throw new Error("claim failed");
    const read = url => env.POLICY.forward(grant.id, grant.generation,
      new Request(url, {redirect: "manual"}), Date.now() + 5000);
    const reject = async url => {
      try { await read(url); } catch { return; }
      throw new Error("denied request succeeded");
    };
    const response = await read(approved);
    if (response.status !== 200 || response.headers.get("x-origin-label") !== "서울 café" ||
        response.headers.get("x-legacy-label") !== "caf\uFFFD" ||
        await response.text() !== "received approved read") {
      throw new Error("approved read failed");
    }
    await reject(denied);
    await env.POLICY.endConnection(grant.id, grant.generation, "live-socket");
    if (await env.POLICY.fixtureReadActive(grant.id, grant.instanceId, grant.generation)) throw new Error("lease still live");
    await reject(approved);
  },
};
"#;

#[tokio::test]
#[ignore = "requires pinned BROWSERD_KITESURF_WORKERD and isolated netns with 93.184.216.34/32 on lo"]
async fn workerd_policy_binding_forwards_only_the_live_approved_read() -> anyhow::Result<()> {
    use axum::{Router, http::HeaderMap, routing::get};
    use sha2::{Digest, Sha256};
    use std::{
        fs, io,
        path::PathBuf,
        sync::atomic::{AtomicUsize, Ordering},
    };

    // A public-classified fixture address is reachable only inside this disconnected namespace.
    // Running this command in a conventional host network must fail before any outbound hop.
    let interfaces = fs::read_to_string("/proc/net/dev")?;
    assert_eq!(
        interfaces
            .lines()
            .filter_map(|l| l.split_once(':').map(|(name, _)| name.trim()))
            .collect::<Vec<_>>(),
        ["lo"]
    );
    let allowed = TcpListener::bind(("93.184.216.34", 0)).await?;
    let approved = format!("http://{}", allowed.local_addr()?);
    let denied = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let binary = std::path::absolute(PathBuf::from(
        std::env::var_os("BROWSERD_KITESURF_WORKERD")
            .ok_or_else(|| anyhow::anyhow!("missing BROWSERD_KITESURF_WORKERD"))?,
    ))?;
    let mut digest = Sha256::new();
    io::copy(&mut fs::File::open(&binary)?, &mut digest)?;
    // ELF from the integrity-pinned @cloudflare/workerd-linux-64@1.20261123.1 tarball.
    assert_eq!(
        hex::encode(digest.finalize()),
        "422db7e0d34d68b4adbbf1c25bdfb06a378590debe07e3e9417e05273843d5ef"
    );
    let hits = Arc::new(AtomicUsize::new(0));
    let observed = hits.clone();
    let handler = get(move |headers: HeaderMap| async move {
        observed.fetch_add(1, Ordering::SeqCst);
        assert!(headers.get("authorization").is_none());
        let headers = [
            (
                "x-origin-label",
                axum::http::HeaderValue::from_str("서울 café").expect("UTF-8"),
            ),
            (
                "x-legacy-label",
                axum::http::HeaderValue::from_bytes(b"caf\xe9").expect("field bytes"),
            ),
        ];
        (headers, "received approved read")
    });
    let origin = tokio::spawn(async move {
        axum::serve(allowed, Router::new().route("/approved", handler))
            .await
            .expect("serve origin");
    });
    let fixture = BrokerFixture::start().await?;
    let ticket = fixture.issue(&approved, 20_000).await?;
    let dir = crate::tests::PrivateDirectory::new();
    fs::write(dir.0.join("config.capnp"), LIVE_CONFIG)?;
    fs::write(dir.0.join("live.mjs"), LIVE_MODULE)?;
    fs::write(
        dir.0.join("policy.mjs"),
        include_bytes!("../../../services/kitesurf-host/policy-service.mjs"),
    )?;
    fs::write(
        dir.0.join("scenario.json"),
        serde_json::to_vec(&json!({"ticket":ticket, "engine":ENGINE,
        "profile":PROFILE, "approved":format!("{approved}/approved"),"denied":format!("http://{}/",denied.local_addr()?)}))?,
    )?;
    let mut command = tokio::process::Command::new(binary);
    command
        .current_dir(&dir.0)
        .env_clear()
        .kill_on_drop(true)
        .args([
            "test",
            "--no-verbose",
            "--external-addr",
            &format!("broker={}", fixture.address),
            "config.capnp",
        ]);
    let status = tokio::time::timeout(Duration::from_secs(12), command.status()).await??;
    assert!(status.success(), "workerd contract exited with {status}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    no_connections(&denied).await;
    origin.abort();
    fixture.app.daemon.shutdown().await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires qualify-native-engine.sh with the pinned engine, typed reader, and isolated TLS origin"]
async fn pinned_engine_and_typed_worker_read_through_the_installed_route() -> anyhow::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::process::Stdio;

    let work = std::path::PathBuf::from(std::env::var("BROWSERD_ENGINE_CHAIN_DIR")?);
    let fixture = BrokerFixture::start().await?;
    let mut engine = tokio::process::Command::new("node")
        .arg(std::env::var("BROWSERD_ENGINE_CHAIN_SCRIPT")?)
        .arg(fixture.address.to_string())
        .current_dir(&work)
        // Only the native TLS connector trusts the fixture CA.
        .env_remove("SSL_CERT_FILE")
        .env_remove("SSL_CERT_DIR")
        .env_remove("NODE_EXTRA_CA_CERTS")
        .stdin(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let endpoint = tokio::time::timeout(Duration::from_secs(12), async {
        loop {
            if let Some(status) = engine.try_wait()? {
                anyhow::bail!("fixture engine exited during startup: {status}");
            }
            match std::fs::read_to_string(work.join("endpoint")) {
                Ok(endpoint) => return Ok(endpoint),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(anyhow::Error::from(error)),
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    })
    .await??;

    let ticket = fixture
        .issue("https://fixture.browserd.test", 15_000)
        .await?;
    let fence = fixture.active.egress_fence();
    let owner = fence.shard().owner();
    let marker = std::fs::read_to_string(work.join("marker"))?;
    let config = work.join("typed-read.json");
    let mut private = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&config)?;
    serde_json::to_writer(
        &mut private,
        &json!({
            "endpoint": endpoint, "ticket": ticket, "leaseId": OWNER_LEASE,
            "instanceId": INSTANCE, "generation": 17, "tenantId": fixture.tenant,
            "sessionId": fence.session_id(), "workerId": owner.worker_id(),
            "workerEpoch": owner.worker_epoch().get(), "sessionIncarnation": fence.session_incarnation().get(),
            // The worker allocates its first placement for this fixture session.
            "placementVersion": 1, "title": format!("Title {marker}"), "mainText": format!("Body {marker}"),
        }),
    )?;
    private.flush()?;
    drop(private);

    let result = tokio::time::timeout(
        Duration::from_secs(20),
        tokio::process::Command::new(std::env::var("BROWSERD_ENGINE_CHAIN_READER")?)
            .env("BROWSERD_NATIVE_FIXTURE_CONFIG", config)
            .args([
                "--ignored",
                "--exact",
                "authenticated_router_reads_native_policy_fixture",
                "--format",
                "terse",
            ])
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .output(),
    )
    .await??;
    // libtest also exits successfully when no test matches.
    anyhow::ensure!(
        result.status.success()
            && String::from_utf8_lossy(&result.stdout).contains("1 passed; 0 failed"),
        "the typed worker qualification did not complete exactly one passing test"
    );
    drop(engine.stdin.take());
    anyhow::ensure!(
        tokio::time::timeout(Duration::from_secs(5), engine.wait())
            .await??
            .success(),
        "fixture engine did not shut down normally"
    );
    use std::sync::atomic::Ordering;
    assert_eq!(
        fixture.forward_receipts.delivered.load(Ordering::Relaxed),
        2
    );
    assert_eq!(fixture.forward_receipts.refused.load(Ordering::Relaxed), 1);
    fixture.app.daemon.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn session_route_binds_worker_renewal_and_checks_native_destinations() -> anyhow::Result<()> {
    let fixture = BrokerFixture::start().await?;
    let fence = runtime_fence();
    let worker = "w".repeat(32);
    let request = json!({"tenant_id":fixture.tenant, "egress_fence":fence, "instance_id":INSTANCE, "lease_id":OWNER_LEASE,
        "connection_generation":17,"binding_digest_hex":"ab".repeat(32),"profile":"public-web-default","ttl_millis":4000});
    assert_eq!(
        fixture
            .post("sessions", &"s".repeat(32), &request)
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    let issued = fixture.post("sessions", &worker, &request).await?;
    assert_eq!(issued.status(), StatusCode::OK);
    let issued: Value = issued.json().await?;
    let ticket = issued["ticket"].as_str().expect("issued ticket");
    assert_eq!(
        fixture.post("sessions", &worker, &request).await?.status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        fixture.post("claim", ticket, &profile()).await?.status(),
        StatusCode::FORBIDDEN
    );
    let claim = fixture
        .post(
            "claim",
            ticket,
            &json!({"engine":ENGINE,"profile":super::SESSION_PROFILE}),
        )
        .await?;
    assert_eq!(claim.status(), StatusCode::OK);
    let claim: Value = claim.json().await?;
    let id = claim["id"].as_str().expect("lease capability");
    let status = json!({"instanceId":INSTANCE,"generation":"17"});
    assert_eq!(
        fixture.post("read-active", id, &status).await?.status(),
        StatusCode::NO_CONTENT
    );
    let scope = json!({"egress_fence":fence,"instance_id":INSTANCE,"connection_generation":17});
    let mut renew = scope.clone();
    renew["ttl_millis"] = json!(10000);
    assert_eq!(
        fixture
            .post("sessions/renew", &worker, &renew)
            .await?
            .status(),
        StatusCode::NO_CONTENT
    );
    renew["connection_generation"] = json!(18);
    assert_eq!(
        fixture
            .post("sessions/renew", &worker, &renew)
            .await?
            .status(),
        StatusCode::CONFLICT
    );
    let blocked = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let url = format!("http://{}/", blocked.local_addr()?);
    let response = fixture.post("forward", id, &hop("17", &url)).await?;
    // The native proxy may expose the refusal as a synthetic HTTP response.
    if response.status().is_success() {
        assert!(
            response.json::<Value>().await?["status"]
                .as_u64()
                .is_some_and(|s| s >= 400)
        );
    }
    no_connections(&blocked).await;
    // Hold a real forward at its first I/O wait. The native route guard is still
    // owned while the worker asks if this session can release its reservation.
    let grant = fixture.broker.grants().expect("grants").issued[&super::digest(id)]
        .grant
        .clone();
    let mut pending = Box::pin(grant.forward(
        axum::http::Method::GET,
        &url,
        axum::http::HeaderMap::new(),
        tokio::time::Instant::now() + Duration::from_secs(5),
    ));
    tokio::select! {
        biased;
        _ = &mut pending => anyhow::bail!("forward completed before I/O wait"),
        () = std::future::ready(()) => {}
    }
    for _ in 0..2 {
        assert_eq!(
            fixture
                .post("sessions/end", &worker, &scope)
                .await?
                .status(),
            StatusCode::ACCEPTED
        );
    }
    assert_eq!(
        fixture.post("read-active", id, &status).await?.status(),
        StatusCode::FORBIDDEN
    );
    drop(pending);
    assert_eq!(
        fixture
            .post("sessions/end", &worker, &scope)
            .await?
            .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        fixture.post("read-active", id, &status).await?.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        fixture
            .post("sessions/end", &worker, &scope)
            .await?
            .status(),
        StatusCode::NO_CONTENT
    );
    Ok(())
}

#[test]
fn ending_a_session_during_admission_cancels_its_pending_grant() -> anyhow::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()?;
    runtime.block_on(async {
            let fixture = BrokerFixture::start().await?;
            let worker = "w".repeat(32);
            let fence = runtime_fence();
            let open = json!({"tenant_id":fixture.tenant,"egress_fence":fence,"instance_id":INSTANCE,
                "lease_id":OWNER_LEASE,"connection_generation":17,"binding_digest_hex":"ab".repeat(32),
                "profile":"public-web-default","ttl_millis":30_000});
            let scope = json!({"egress_fence":fence,"instance_id":INSTANCE,"connection_generation":17});
            let (unblock, gate) = tokio::sync::oneshot::channel::<()>();
            let held = tokio::task::spawn_blocking(move || gate.blocking_recv());
            let opening = fixture.post("sessions", &worker, &open);
            tokio::pin!(opening);
            // Reserve the broker slot while platform setup is queued on the blocking pool.
            let slots = fixture.broker.slots.available_permits();
            tokio::select! {
                _ = &mut opening => anyhow::bail!("admission finished before setup"),
                wait = tokio::time::timeout(Duration::from_secs(3), async {
                    while fixture.broker.slots.available_permits() == slots {
                        tokio::task::yield_now().await;
                    }
                }) => wait?,
            }
            assert_eq!(fixture.post("sessions", &worker, &open).await?.status(), StatusCode::CONFLICT);
            let mut other = scope.clone();
            other["connection_generation"] = json!(18);
            let other_status = fixture.post("sessions/end", &worker, &other).await?.status();
            let ending = fixture.post("sessions/end", &worker, &scope).await?.status();
            assert_eq!(fixture.broker.slots.available_permits(), slots - 1);
            unblock.send(()).expect("release platform setup");
            held.await??;
            let result = opening.await?.status();
            assert_eq!(ending, StatusCode::ACCEPTED);
            assert_eq!(other_status, StatusCode::CONFLICT);
            assert_eq!(result, StatusCode::CONFLICT);
            assert_eq!(fixture.broker.slots.available_permits(), slots);
            assert_eq!(fixture.post("sessions/end", &worker, &scope).await?.status(), StatusCode::NO_CONTENT);
            let prepare = PreparedRouteRequest::new(
                fixture.active.daemon_epoch(), fixture.tenant.clone(), fence, [7; 32],
                "public-web", Duration::from_secs(5),
            )?;
            // Query the native shard lifecycle through a repeat prepare on the same fence.
            assert!(matches!(fixture.app.daemon.prepare(prepare),
                Err(browser_egressd::DaemonControlError::Manager(
                    browserd_egress::AttachmentManagerError::Route(browserd_egress::RouteError::ShardReleased)
                ))
            ));
            Ok(())
        })
}
