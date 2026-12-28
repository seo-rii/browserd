use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use browser_gateway::config::GatewayProcessConfig;
use browser_gateway::{
    DependencyHealthGate, GatewayAuthenticator, GatewayFleetConfig, GatewayReadiness,
    GatewayViewer, GatewayWebhookDelivery, GatewayWorkerPlacement, GatewayWorkerRuntime,
    ReqwestWebhookTransport, action_retention_limits_from_lookup, load_webhook_signing_keys,
};
use browserd_api::{
    ApiError, ApiService, DurableApiRouter, SafetyApi, WebhookApi, WebhookSigningKeyProvider,
};
use browserd_coordination::{
    CoordinationActorConfig, CoordinationBlockingClient, EventOutbox, EventOutboxBlockingClient,
    PostgresCreateSessionStore, PostgresEventOutbox, PostgresWebhookStore,
    RedisGatewayActionConfig, RedisGatewayActionStore, StoreConfig, WebhookBlockingClient,
    WebhookStoreConfig,
};
use browserd_http::{HttpConfig, router_with_artifacts};
use browserd_worker::WorkerRpcClient;
use chrono::{Duration as ChronoDuration, Utc};
use tokio_util::sync::CancellationToken;

const WORKER_RPC_MAX_FRAME_BYTES: usize = browserd_worker::MAX_WORKER_ACTION_RPC_FRAME_BYTES;
const VIEWER_MAX_TTL: Duration = Duration::from_secs(5 * 60);
const VIEWER_MAX_OUTSTANDING_TICKETS: usize = 16_384;
/// How often the gateway probes its dependencies (worker liveness, coordination) and drives an
/// autonomous reconcile pass over pending create operations no client is polling (BRD-014,
/// BRD-016).
const MONITOR_INTERVAL: Duration = Duration::from_secs(15);
/// Maximum create operations reconciled per pass, bounding each pass's work.
const RECONCILE_SCAN_LIMIT: usize = 64;
/// Retention for terminal session-listing entries before the catalog reclaims them (BRD-018),
/// matching the durable retention floor so a recently-closed session stays listable that long.
const SESSION_CATALOG_RETENTION_HOURS: i64 = 24;
/// Consecutive healthy probes required to advertise a dependency ready again after an outage.
const HEALTHY_THRESHOLD: u32 = 2;
/// Consecutive failed probes required to fail a dependency closed, absorbing transient blips.
const UNHEALTHY_THRESHOLD: u32 = 2;
const REDIS_COMMAND_TIMEOUT: Duration = Duration::from_secs(5);

// Each monitor awaits its own blocking pass to prevent overlap. A stalled RPC or
// a failed journal write must not suspend unrelated recovery or reclamation.
fn spawn_recovery_monitor<T: Send + Sync + 'static>(
    runtime: &Arc<T>,
    shutdown: &CancellationToken,
    name: &'static str,
    recover: fn(&T) -> Result<usize, ApiError>,
) -> tokio::task::JoinHandle<()> {
    let runtime = Arc::clone(runtime);
    let shutdown = shutdown.clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(MONITOR_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                _ = ticker.tick() => {}
            }
            let runtime = Arc::clone(&runtime);
            match tokio::task::spawn_blocking(move || recover(&runtime)).await {
                Ok(Ok(_)) => {}
                Ok(Err(error)) => eprintln!("browser gateway {name} failed: {error:?}"),
                Err(_) => eprintln!("browser gateway {name} task panicked"),
            }
        }
    })
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let webhook_key_path =
        std::env::var_os("BROWSERD_WEBHOOK_SIGNING_KEY_FILE").map(std::path::PathBuf::from);
    let webhook_keys = load_webhook_signing_keys(webhook_key_path.as_deref())?;
    let fleet_config = std::env::var_os("BROWSERD_FLEET_GATEWAY_CONFIG_FILE")
        .map(std::path::PathBuf::from)
        .map(|path| GatewayFleetConfig::load(&path))
        .transpose()?;
    let config = GatewayProcessConfig::from_lookup(|name| {
        std::env::var(name).ok().or_else(|| {
            let peer = fleet_config.as_ref()?.peers().first()?;
            match name {
                "BROWSERD_WORKER_SOCKET" => peer.socket_path().to_str().map(str::to_owned),
                "BROWSERD_WORKER_UID" => Some(peer.peer_uid().to_string()),
                "BROWSERD_WORKER_EPOCH" => Some(peer.expected_worker_epoch().to_string()),
                "BROWSERD_PLACEMENT_VERSION" => Some("1".to_owned()),
                "BROWSERD_WORKER_RPC_TIMEOUT_MS" => Some("30000".to_owned()),
                "BROWSERD_CREATE_LEASE_MS" => Some("60000".to_owned()),
                _ => None,
            }
        })
    })?;
    let action_retention_limits =
        action_retention_limits_from_lookup(|name| std::env::var(name).ok())?;

    let authenticator = GatewayAuthenticator::from_hmac_parts(
        config.auth_issuer(),
        config.auth_audience(),
        config.auth_key_id(),
        config.auth_hmac_secret(),
        30,
    )?;

    let worker_rpc = WorkerRpcClient::new(
        config.worker_socket(),
        WORKER_RPC_MAX_FRAME_BYTES,
        config.worker_rpc_timeout(),
        Some(config.worker_uid()),
    )?;
    let (initial_worker_id, initially_worker_ready) = if let Some(fleet) = &fleet_config {
        let peer = fleet.peers().first().context("empty fleet inventory")?;
        (peer.worker_id().clone(), false)
    } else {
        let response = worker_rpc
            .exchange(browserd_worker::WorkerRpcRequest::Probe {
                expected_worker_epoch: config.worker_epoch(),
            })
            .await
            .context("worker metadata probe failed")?;
        let browserd_worker::WorkerRpcResponse::Probe(receipt) = response else {
            anyhow::bail!("worker metadata probe returned an unexpected response");
        };
        if receipt.worker_epoch != config.worker_epoch() {
            anyhow::bail!("worker metadata probe returned a mismatched epoch");
        }
        (receipt.worker_id, receipt.ready)
    };
    let worker_client = Arc::new(
        worker_rpc
            .blocking_with_limits(config.worker_rpc_queue(), config.worker_rpc_in_flight())?,
    );

    let store_config = StoreConfig::default();
    let create_store = Arc::new(
        PostgresCreateSessionStore::connect(
            config.postgres_url(),
            config.postgres_max_connections(),
            store_config,
        )
        .await
        .context("PostgreSQL coordination connection failed")?,
    );
    create_store
        .migrate()
        .await
        .context("PostgreSQL coordination migration failed")?;
    let actor_config = CoordinationActorConfig::new(
        config.coordination_queue(),
        config.coordination_in_flight(),
        config.coordination_query_timeout(),
        config.coordination_mutation_timeout(),
    )?;
    let safety_config = browserd_coordination::RedisSafetyAuthorityConfig::new(
        config.redis_url(),
        config.redis_prefix(),
        browserd_coordination::SafetyAuthorityConfig::default(),
        config.coordination_in_flight(),
        REDIS_COMMAND_TIMEOUT,
    )?;
    let safety_authority = Arc::new(
        browserd_coordination::RedisSafetyAuthority::connect(safety_config)
            .await
            .context("Redis runtime safety authority connection failed")?,
    );
    let safety = browserd_coordination::SafetyAuthorityBlockingClient::spawn(
        safety_authority,
        actor_config,
    )?;
    let coordination = CoordinationBlockingClient::spawn(create_store, actor_config)?;

    let mut action_config = RedisGatewayActionConfig::new(
        config.redis_url(),
        config.redis_prefix(),
        store_config,
        config.coordination_in_flight(),
        REDIS_COMMAND_TIMEOUT,
    )?
    .with_retention_limits(action_retention_limits);
    if let Some(fleet) = &fleet_config {
        action_config = action_config.with_fleet_admission(fleet.admission().clone());
    }
    let action_store = Arc::new(
        RedisGatewayActionStore::connect(action_config)
            .await
            .context("Redis action coordination connection failed")?,
    );

    // Durable event outbox (BRD-017, BRD-003): the same Postgres-backed store feeds both the
    // runtime (which records each terminal transition) and the router (which serves ResumeEvents
    // from it), so the at-least-once notification stream is connected to durable transitions and
    // inherits Postgres's commit and failover durability — the durable authority, not a cache.
    let event_outbox = PostgresEventOutbox::connect(
        config.postgres_url(),
        config.postgres_max_connections(),
        store_config,
    )
    .await
    .context("PostgreSQL event outbox connection failed")?;
    event_outbox
        .migrate()
        .await
        .context("PostgreSQL event outbox migration failed")?;
    let webhooks = if let Some(keys) = webhook_keys {
        let store = PostgresWebhookStore::new(event_outbox.clone(), WebhookStoreConfig::default())?;
        store
            .migrate()
            .await
            .context("PostgreSQL webhook migration failed")?;
        let client = WebhookBlockingClient::spawn(Arc::new(store), actor_config)?;
        let keys: Arc<dyn WebhookSigningKeyProvider> = keys;
        Some((
            WebhookApi::new(client.clone(), Arc::clone(&keys)),
            GatewayWebhookDelivery::new(client, keys, Arc::new(ReqwestWebhookTransport::new())),
        ))
    } else {
        None
    };
    let event_outbox: Arc<dyn EventOutbox> = Arc::new(event_outbox);
    let outbox_client =
        EventOutboxBlockingClient::spawn(event_outbox, config.coordination_in_flight().max(1))
            .context("event outbox blocking client failed to start")?;

    let placement = GatewayWorkerPlacement::new(
        initial_worker_id,
        config.worker_epoch(),
        config.placement_version(),
        config.placement_version(),
    )?;
    let viewer = GatewayViewer::new(
        VIEWER_MAX_TTL,
        config.viewer_origins().iter().cloned(),
        VIEWER_MAX_OUTSTANDING_TICKETS,
    )?;
    let viewer = Arc::new(if fleet_config.is_none() {
        viewer.with_worker_client(Arc::clone(&worker_client))
    } else {
        viewer
    });
    let action_probe = Arc::clone(&action_store);
    let mut runtime = GatewayWorkerRuntime::with_action_coordination(
        worker_client,
        placement,
        action_store,
        actor_config,
    )?
    .with_durable_session_directory()
    .with_runtime_safety(safety.clone())
    .with_terminal_event_outbox(outbox_client.clone())
    .with_viewer(Arc::clone(&viewer));
    if let Some(fleet) = &fleet_config {
        let mut clients = Vec::with_capacity(fleet.peers().len());
        for peer in fleet.peers() {
            clients.push(Arc::new(
                WorkerRpcClient::new(
                    peer.socket_path(),
                    WORKER_RPC_MAX_FRAME_BYTES,
                    config.worker_rpc_timeout(),
                    Some(peer.peer_uid()),
                )?
                .blocking_with_limits(config.worker_rpc_queue(), config.worker_rpc_in_flight())?,
            ));
        }
        runtime = runtime.with_fleet(fleet.inventory(clients)?, coordination.clone());
    }
    let readiness = Arc::new(GatewayReadiness::new());
    let runtime = Arc::new(runtime.with_progress(Arc::clone(&readiness)));
    let recovery_runtime = Arc::clone(&runtime);
    let managed_fleet = fleet_config.is_some();
    tokio::task::spawn_blocking(move || {
        recovery_runtime.reconcile_pending_actions(RECONCILE_SCAN_LIMIT)?;
        recovery_runtime.reconcile_terminal_events(RECONCILE_SCAN_LIMIT)?;
        let controls =
            recovery_runtime.reconcile_viewer_control_events(RECONCILE_SCAN_LIMIT.min(128));
        if managed_fleet { Ok(0usize) } else { controls }
    })
    .await
    .context("initial event recovery task failed")?
    .context("initial durable event recovery failed")?;
    let mut api = DurableApiRouter::with_dispatch_lease_duration(
        Arc::clone(&runtime),
        coordination.clone(),
        config.create_lease_duration(),
    )?
    .with_event_outbox(outbox_client)
    .with_safety(SafetyApi::new(safety));
    if let Some((webhook_api, _)) = &webhooks {
        api = api.with_webhooks(webhook_api.clone());
    }
    let api = Arc::new(api);
    readiness.set_worker_ready(initially_worker_ready);
    readiness.set_coordination_ready(true);

    // Keep readiness probes independent from recovery of individual operations.
    let shutdown_token = CancellationToken::new();
    let webhook_monitor = webhooks.map(|(_, sender)| {
        let health = Arc::clone(&readiness);
        tokio::spawn(sender.run_observed(shutdown_token.clone(), move |report| {
            health.record_webhooks(report)
        }))
    });
    let notification_monitor = {
        let runtime = Arc::clone(&runtime);
        let shutdown = shutdown_token.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {biased;()=shutdown.cancelled()=>break,_=ticker.tick()=>{}}
                let runtime = Arc::clone(&runtime);
                let pass =
                    tokio::task::spawn_blocking(move || runtime.reconcile_worker_notifications(16));
                tokio::select! {biased;()=shutdown.cancelled()=>break,result=pass=>{
                    if !matches!(result,Ok(Ok(_))) {eprintln!("browser gateway worker notification recovery remains pending");}
                }}
            }
        })
    };
    // Lease maintenance is separate from slow worker discovery/outbox work. A started pass
    // retains its runtime through cancellation; Skip plus awaiting the pass prevents overlap.
    let fleet_monitor = {
        let runtime = Arc::clone(&runtime);
        let shutdown = shutdown_token.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(3));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {biased;()=shutdown.cancelled()=>break,_=ticker.tick()=>{}}
                let runtime = Arc::clone(&runtime);
                let pass = tokio::task::spawn_blocking(move || runtime.maintain_fleet_leases(64));
                tokio::select! {biased;()=shutdown.cancelled()=>break,result=pass=>{
                    match result {
                        Ok(Ok(report)) if report.leases_failed>0 || report.closes_failed>0 || report.leases_expiring>0 => {
                            eprintln!("browser gateway fleet lease maintenance degraded {report:?}");
                        },
                        Ok(Ok(_))=>{},
                        _=>eprintln!("browser gateway fleet lease maintenance remains pending"),
                    }
                }}
            }
        })
    };
    let fleet_cleanup = {
        let runtime = Arc::clone(&runtime);
        let shutdown = shutdown_token.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(MONITOR_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {biased; ()=shutdown.cancelled()=>break, _=ticker.tick()=>{}}
                let runtime = Arc::clone(&runtime);
                let pass = tokio::task::spawn_blocking(move || runtime.maintain_fleet_cleanup(16));
                tokio::select! {biased; ()=shutdown.cancelled()=>break, result=pass=>{
                    if !matches!(result, Ok(Ok(0))) {eprintln!("browser gateway fleet cleanup remains pending");}
                }}
            }
        })
    };
    let fleet_observer = {
        let runtime = Arc::clone(&runtime);
        let shutdown = shutdown_token.clone();
        let readiness = Arc::clone(&readiness);
        let workers = fleet_config.as_ref().map_or(0, |fleet| fleet.peers().len());
        tokio::spawn(async move {
            if workers == 0 {
                return;
            }
            // At most 32 peers per half second covers the entire 256-worker inventory
            // in four seconds. Slow probes occupy only their own slot and never overlap.
            let mut ticker = tokio::time::interval(Duration::from_millis(500));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut probes = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    ()=shutdown.cancelled()=>break,
                    _=probes.join_next(), if !probes.is_empty()=>{},
                    _=ticker.tick()=>{
                        let available = 64usize.saturating_sub(probes.len());
                        for _ in 0..workers.min(32).min(available) {
                            let runtime = Arc::clone(&runtime);
                            probes.spawn_blocking(move || runtime.refresh_fleet_workers(1));
                        }
                    }
                }
                readiness
                    .set_worker_ready(runtime.fleet_ready_workers().is_ok_and(|count| count > 0));
            }
        })
    };
    // Run immediately at startup and independently of readiness/outbox delivery thereafter.
    // A started blocking RPC retains the runtime if shutdown detaches it; no overlapping
    // pass is started, and the durable obligation survives any unsuccessful response.
    let custody_catchup_monitor = {
        let runtime = Arc::clone(&runtime);
        let shutdown = shutdown_token.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(MONITOR_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    () = shutdown.cancelled() => break,
                    _ = ticker.tick() => {}
                }
                let runtime = Arc::clone(&runtime);
                let pass = tokio::task::spawn_blocking(move || {
                    runtime.reconcile_terminal_custody_catchup(16)
                });
                tokio::select! {
                    biased;
                    () = shutdown.cancelled() => break,
                    result = pass => match result {
                        Ok(Ok(_)) => {},
                        Ok(Err(_)) => eprintln!("browser gateway terminal custody catch-up remains pending"),
                        Err(_) => eprintln!("browser gateway terminal custody catch-up task panicked"),
                    }
                }
            }
        })
    };
    let custody_monitor = {
        let runtime = Arc::clone(&runtime);
        let shutdown = shutdown_token.clone();
        let health = Arc::clone(&readiness);
        tokio::spawn(async move {
            let mut delay = Duration::ZERO;
            loop {
                tokio::select! {
                    biased;
                    () = shutdown.cancelled() => break,
                    () = tokio::time::sleep(delay) => {}
                }
                let runtime = Arc::clone(&runtime);
                let pass =
                    tokio::task::spawn_blocking(move || runtime.advance_terminal_custody(16));
                let page = tokio::select! {
                    biased;
                    () = shutdown.cancelled() => break,
                    result = pass => result.ok().and_then(Result::ok),
                };
                health.record_custody(page);
                delay = page.map_or(Duration::from_secs(3), |page| page.delay());
            }
        })
    };
    // Reclaim durable action records independently of worker health and source delivery.
    // A started store call owns its runtime through cancellation; future ticks cannot overlap.
    let retention_monitor = {
        let runtime = Arc::clone(&runtime);
        let shutdown = shutdown_token.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(MONITOR_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    () = shutdown.cancelled() => break,
                    _ = ticker.tick() => {}
                }
                let runtime = Arc::clone(&runtime);
                let pass =
                    tokio::task::spawn_blocking(move || runtime.maintain_action_retention(32));
                tokio::select! {
                    biased;
                    () = shutdown.cancelled() => break,
                    result = pass => match result {
                        Ok(Ok(_)) => {},
                        Ok(Err(_)) => eprintln!("browser gateway action retention remains pending"),
                        Err(_) => eprintln!("browser gateway action retention task panicked"),
                    }
                }
            }
        })
    };
    // Expired terminal creates have their own indexed, 32-candidate store pass. Pending creates
    // and their outbox recovery run independently; the store retains ownership through timeouts.
    let create_retention_monitor = {
        let coordination = coordination.clone();
        let shutdown = shutdown_token.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(MONITOR_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! { biased; ()=shutdown.cancelled()=>break, _=ticker.tick()=>{} }
                let coordination = coordination.clone();
                let pass =
                    tokio::task::spawn_blocking(move || coordination.purge_expired(Utc::now()));
                tokio::select! { biased; ()=shutdown.cancelled()=>break, result=pass=>match result {
                    Ok(Ok(_))=>{},
                    Ok(Err(_))=>eprintln!("browser gateway create-operation retention remains pending"),
                    Err(_)=>eprintln!("browser gateway create-operation retention task panicked"),
                } }
            }
        })
    };
    let fleet_scheduler = {
        let api = Arc::clone(&api);
        let runtime = Arc::clone(&runtime);
        let shutdown = shutdown_token.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(500));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {biased; ()=shutdown.cancelled()=>break, _=ticker.tick()=>{}}
                if !runtime.fleet_schedule_requested() {
                    continue;
                }
                let api = Arc::clone(&api);
                let runtime = Arc::clone(&runtime);
                let pass = tokio::task::spawn_blocking(move || {
                    runtime.schedule_fleet_creates(8).and_then(|count| {
                        if count > 0 {
                            api.reconcile_pending(RECONCILE_SCAN_LIMIT)?;
                        }
                        Ok(count)
                    })
                });
                tokio::select! {biased; ()=shutdown.cancelled()=>break, result=pass=>{
                    if !matches!(result, Ok(Ok(_))) {eprintln!("browser gateway fleet schedule remains pending");}
                }}
            }
        })
    };
    let create_monitor = {
        let api = Arc::clone(&api);
        let shutdown = shutdown_token.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(MONITOR_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {biased; ()=shutdown.cancelled()=>break, _=ticker.tick()=>{}}
                let api = Arc::clone(&api);
                let pass = tokio::task::spawn_blocking(move || {
                    api.reconcile_pending(RECONCILE_SCAN_LIMIT)
                });
                tokio::select! {biased; ()=shutdown.cancelled()=>break, result=pass=>{
                    if !matches!(result, Ok(Ok(_))) {
                        eprintln!("browser gateway create recovery remains pending");
                    }
                }}
            }
        })
    };
    let monitor = {
        let readiness = Arc::clone(&readiness);
        let shutdown = shutdown_token.clone();
        let worker_probe = worker_rpc.clone();
        let worker_epoch = config.worker_epoch();
        let fleet_enabled = fleet_config.is_some();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(MONITOR_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // The first tick fires immediately; skip it so startup isn't perturbed.
            ticker.tick().await;
            let mut worker_gate =
                DependencyHealthGate::new(HEALTHY_THRESHOLD, UNHEALTHY_THRESHOLD, true);
            let mut coordination_gate =
                DependencyHealthGate::new(HEALTHY_THRESHOLD, UNHEALTHY_THRESHOLD, true);
            loop {
                tokio::select! {
                    () = shutdown.cancelled() => break,
                    _ = ticker.tick() => {
                        if !fleet_enabled {
                            let worker_healthy = worker_probe.probe(worker_epoch).await.is_ok();
                            readiness.set_worker_ready(worker_gate.record(worker_healthy));
                        }

                        let coordination = coordination.clone();
                        let pg = tokio::task::spawn_blocking(move || coordination.get(&browserd_core::TenantId::new(), &browserd_core::OperationId::new()));
                        let (pg, redis) = tokio::join!(pg,action_probe.probe_coordination());
                        readiness.set_coordination_ready(coordination_gate.record(matches!(pg,Ok(Ok(_))) && redis.is_ok()));
                    }
                }
            }
        })
    };
    let recovery_monitors = [
        spawn_recovery_monitor(&runtime, &shutdown_token, "action recovery", |runtime| {
            runtime.reconcile_pending_actions(RECONCILE_SCAN_LIMIT)
        }),
        spawn_recovery_monitor(&runtime, &shutdown_token, "event recovery", |runtime| {
            runtime.reconcile_terminal_events(RECONCILE_SCAN_LIMIT)
        }),
        spawn_recovery_monitor(&runtime, &shutdown_token, "control recovery", |runtime| {
            runtime.reconcile_viewer_control_events(RECONCILE_SCAN_LIMIT.min(128))
        }),
        spawn_recovery_monitor(
            &runtime,
            &shutdown_token,
            "session reclamation",
            |runtime| {
                Ok(runtime.reclaim_retired_sessions(
                    Utc::now(),
                    ChronoDuration::hours(SESSION_CATALOG_RETENTION_HOURS),
                ))
            },
        ),
    ];

    let service: Arc<dyn ApiService> = api.clone();
    let app = router_with_artifacts(
        HttpConfig::new(1_048_576)?,
        service,
        Arc::new(authenticator),
        viewer,
        readiness,
        Some(runtime.clone()),
    );
    let listener = tokio::net::TcpListener::bind(config.bind_address())
        .await
        .context("failed to bind browser gateway")?;
    // Drain gracefully on either an interactive interrupt (SIGINT) or a service manager's SIGTERM
    // (BRD-015); the worker already handles both. On any signal-registration error, wait forever
    // rather than triggering a spurious shutdown. On a real signal, also stop the reconcile loop.
    let shutdown = {
        let shutdown_token = shutdown_token.clone();
        async move {
            let mut sigterm =
                match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                    Ok(sigterm) => sigterm,
                    Err(_) => {
                        std::future::pending::<()>().await;
                        return;
                    }
                };
            tokio::select! {
                result = tokio::signal::ctrl_c() => {
                    if result.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
                signal = sigterm.recv() => {
                    if signal.is_none() {
                        std::future::pending::<()>().await;
                    }
                }
            }
            shutdown_token.cancel();
        }
    };
    let served = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await
        .context("browser gateway server failed");
    // Stop and drain the monitor loop before returning, so a failed serve does not leak it.
    shutdown_token.cancel();
    let _ = monitor.await;
    let _ = fleet_scheduler.await;
    let _ = create_monitor.await;
    for monitor in recovery_monitors {
        let _ = monitor.await;
    }
    let _ = notification_monitor.await;
    let _ = custody_catchup_monitor.await;
    let _ = custody_monitor.await;
    let _ = retention_monitor.await;
    let _ = create_retention_monitor.await;
    let _ = fleet_monitor.await;
    let _ = fleet_cleanup.await;
    let _ = fleet_observer.await;
    if let Some(monitor) = webhook_monitor {
        let _ = monitor.await;
    }
    served
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, mpsc};
    use tokio::sync::Notify;
    use tokio::time::timeout;

    #[tokio::test]
    #[allow(clippy::expect_used)]
    async fn stalled_recovery_does_not_hold_up_another_monitor() {
        struct Jobs {
            entered: Notify,
            release: Mutex<mpsc::Receiver<()>>,
            progressed: Notify,
        }
        let (release, wait) = mpsc::channel();
        let jobs = Arc::new(Jobs {
            entered: Notify::new(),
            release: Mutex::new(wait),
            progressed: Notify::new(),
        });
        let shutdown = CancellationToken::new();
        let slow = spawn_recovery_monitor(&jobs, &shutdown, "action recovery", |jobs| {
            jobs.entered.notify_one();
            jobs.release
                .lock()
                .expect("release receiver")
                .recv_timeout(Duration::from_secs(10))
                .expect("release stalled pass");
            Ok(0)
        });
        timeout(Duration::from_secs(5), jobs.entered.notified())
            .await
            .expect("action recovery started");
        let other = spawn_recovery_monitor(&jobs, &shutdown, "control recovery", |jobs| {
            jobs.progressed.notify_one();
            Ok(1)
        });
        timeout(Duration::from_secs(5), jobs.progressed.notified())
            .await
            .expect("control recovery progressed before action recovery completed");
        shutdown.cancel();
        release.send(()).expect("release action recovery");
        slow.await.expect("drain action monitor");
        other.await.expect("drain control monitor");
    }
}
