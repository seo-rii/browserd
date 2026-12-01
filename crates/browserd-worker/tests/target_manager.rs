#![allow(clippy::unwrap_used)]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use browserd_core::{
    LaunchGeneration, OwnerFence, SessionId, ShardFence, ShardId, TenantId, WorkerEpoch, WorkerId,
};
use browserd_session::OwnershipFence;
use browserd_targets::{
    BootstrapBackend, BootstrapStage, BootstrapStageFailure, PausedTarget, ShardTaintReason,
    TargetKind,
};
use browserd_worker::{
    BrowserShardRuntime, ProductionTargetManager, ShardRuntimeError, TargetBootstrapSnapshot,
    TargetManagedShardRuntime, TargetManagerBackend, TargetManagerDrain, TargetManagerEvent,
    TargetManagerIngressError, WorkerSessionOptionsV1, WorkerViewport,
};
use tokio::sync::{Notify, mpsc};
use tokio_util::sync::CancellationToken;

struct Backend {
    snapshot: Mutex<Option<TargetBootstrapSnapshot>>,
    stages: Mutex<Vec<(String, BootstrapStage)>>,
    fail_resume: bool,
}

#[test]
fn full_manager_owned_ingress_taints_and_drains_without_enqueuing_overflow() {
    let snapshot = TargetBootstrapSnapshot::new(vec![], vec![]).unwrap();
    let backend = Backend {
        snapshot: Mutex::new(Some(snapshot)),
        stages: Mutex::new(Vec::new()),
        fail_resume: false,
    };
    let drain = Arc::new(Drain(AtomicBool::new(false)));
    let (manager, ingress) =
        ProductionTargetManager::new_bounded(fence(), backend, 1, drain.clone()).unwrap();
    assert_eq!(
        ingress.try_send(TargetManagerEvent::Attached(PausedTarget::new(
            "first",
            TargetKind::Page,
        ))),
        Ok(())
    );
    assert_eq!(
        ingress.try_send(TargetManagerEvent::Attached(PausedTarget::new(
            "overflow",
            TargetKind::Page,
        ))),
        Err(TargetManagerIngressError::Overflow)
    );
    assert!(manager.is_tainted());
    assert!(drain.0.load(Ordering::SeqCst));
}

impl BootstrapBackend for Backend {
    fn run_stage(
        &mut self,
        target: &PausedTarget,
        stage: BootstrapStage,
    ) -> Result<(), BootstrapStageFailure> {
        self.stages
            .lock()
            .unwrap()
            .push((target.target_id().to_owned(), stage));
        if self.fail_resume && stage == BootstrapStage::Resume {
            Err(BootstrapStageFailure::StateOverflow)
        } else {
            Ok(())
        }
    }
    fn close_paused_target(&mut self, _target: &PausedTarget) {}
    fn taint_shard(&mut self, _reason: ShardTaintReason) {}
}

impl TargetManagerBackend for Backend {
    fn enable_auto_attach_and_snapshot(
        &mut self,
    ) -> Result<TargetBootstrapSnapshot, browserd_worker::ShardRuntimeError> {
        self.snapshot
            .lock()
            .unwrap()
            .take()
            .ok_or(browserd_worker::ShardRuntimeError::OutcomeUncertain)
    }
}

struct Drain(AtomicBool);
impl TargetManagerDrain for Drain {
    fn begin_drain(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[derive(Default)]
struct OwnershipForwardingRuntime {
    owned_creates: Mutex<Vec<(TenantId, SessionId, OwnershipFence)>>,
    owned_options: Mutex<Vec<(TenantId, SessionId, OwnershipFence, WorkerSessionOptionsV1)>>,
    unfenced_creates: AtomicUsize,
    termination: Option<(Notify, Notify)>,
}

#[async_trait::async_trait]
impl BrowserShardRuntime for OwnershipForwardingRuntime {
    async fn readiness_check(
        &self,
        _fence: &ShardFence,
        _cancellation: CancellationToken,
    ) -> Result<(), ShardRuntimeError> {
        Ok(())
    }

    async fn create_context(
        &self,
        _session_id: &SessionId,
        _fence: &OwnershipFence,
        _cancellation: CancellationToken,
    ) -> Result<(), ShardRuntimeError> {
        self.unfenced_creates.fetch_add(1, Ordering::SeqCst);
        Err(ShardRuntimeError::Rejected)
    }

    async fn create_context_owned(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        fence: &OwnershipFence,
        _cancellation: CancellationToken,
    ) -> Result<(), ShardRuntimeError> {
        self.owned_creates
            .lock()
            .map_err(|_| ShardRuntimeError::Unavailable)?
            .push((tenant_id.clone(), session_id.clone(), fence.clone()));
        Ok(())
    }

    async fn create_context_owned_with_options(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        fence: &OwnershipFence,
        options: &WorkerSessionOptionsV1,
        _cancellation: CancellationToken,
    ) -> Result<(), ShardRuntimeError> {
        self.owned_options
            .lock()
            .map_err(|_| ShardRuntimeError::Unavailable)?
            .push((
                tenant_id.clone(),
                session_id.clone(),
                fence.clone(),
                options.clone(),
            ));
        Ok(())
    }

    async fn dispose_context(
        &self,
        _session_id: &SessionId,
        _fence: &OwnershipFence,
        _cancellation: CancellationToken,
    ) -> Result<(), ShardRuntimeError> {
        Ok(())
    }

    async fn terminate(&self, _fence: &ShardFence) -> Result<(), ShardRuntimeError> {
        if let Some((entered, release)) = &self.termination {
            entered.notify_one();
            release.notified().await;
        }
        Ok(())
    }
}

fn fence() -> ShardFence {
    ShardFence::new(
        OwnerFence::new(
            WorkerId::new("target-worker").unwrap(),
            WorkerEpoch::new(9).unwrap(),
        ),
        ShardId::new(),
        LaunchGeneration::new(1).unwrap(),
    )
}

#[tokio::test]
async fn graceful_termination_processes_detaches_until_context_disposal_finishes() {
    let snapshot =
        TargetBootstrapSnapshot::new(vec![PausedTarget::new("live", TargetKind::Page)], vec![])
            .unwrap();
    let backend = Backend {
        snapshot: Mutex::new(Some(snapshot)),
        stages: Mutex::new(Vec::new()),
        fail_resume: false,
    };
    let drain = Arc::new(Drain(AtomicBool::new(false)));
    let shard = fence();
    let (manager, ingress) =
        ProductionTargetManager::new_bounded(shard.clone(), backend, 4, drain.clone()).unwrap();
    let manager = Arc::new(manager);
    manager.bootstrap().await.unwrap();
    let inner = Arc::new(OwnershipForwardingRuntime {
        termination: Some((Notify::new(), Notify::new())),
        ..Default::default()
    });
    let runtime = TargetManagedShardRuntime::new(inner.clone(), manager.clone());
    let (entered, release) = inner.termination.as_ref().unwrap();

    let (_, result) = tokio::join!(
        async {
            entered.notified().await;
            assert!(drain.0.load(Ordering::SeqCst));
            assert!(!manager.is_ready());
            ingress
                .try_send(TargetManagerEvent::Attached(PausedTarget::new(
                    "late",
                    TargetKind::Page,
                )))
                .unwrap();
            ingress
                .try_send(TargetManagerEvent::Detached {
                    target_id: "live".into(),
                })
                .unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                while manager.has_ready_target("live") {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert!(!manager.has_ready_target("late"));
            assert!(!manager.is_tainted());
            release.notify_one();
        },
        runtime.terminate(&shard)
    );
    assert_eq!(result, Ok(()));
    assert_eq!(
        ingress.try_send(TargetManagerEvent::Detached {
            target_id: "late".into()
        }),
        Err(TargetManagerIngressError::Closed)
    );
}

#[tokio::test]
async fn target_managed_runtime_preserves_owned_context_options_and_full_identity() {
    let snapshot = TargetBootstrapSnapshot::new(vec![], vec![]).unwrap();
    let backend = Backend {
        snapshot: Mutex::new(Some(snapshot)),
        stages: Mutex::new(Vec::new()),
        fail_resume: false,
    };
    let drain = Arc::new(Drain(AtomicBool::new(false)));
    let (manager, _ingress) =
        ProductionTargetManager::new_bounded(fence(), backend, 2, drain).unwrap();
    assert_eq!(manager.bootstrap().await, Ok(()));
    let inner = Arc::new(OwnershipForwardingRuntime::default());
    let runtime = TargetManagedShardRuntime::new(Arc::clone(&inner), Arc::new(manager));
    let tenant_id = TenantId::new();
    let session_id = SessionId::new();
    let ownership = OwnershipFence::new(WorkerId::new("target-worker").unwrap(), 9, 41, 7);
    let options = WorkerSessionOptionsV1 {
        backend: None,
        workload_class_hint: "interactive".to_owned(),
        viewport: WorkerViewport {
            width: 1_280,
            height: 720,
            device_scale_factor: 1,
        },
        locale: "ko-KR".to_owned(),
        timezone: "Asia/Seoul".to_owned(),
        user_agent: Some("browserd-target-manager-test".to_owned()),
        network_policy_id: "public-web-default".to_owned(),
        network_class: "public".to_owned(),
        checkpoint_ref: None,
        dialog_policy: "auto_dismiss".to_owned(),
        feature_profile: "standard".to_owned(),
        ttl_seconds: 60,
        idle_timeout_seconds: 30,
        metadata: Default::default(),
    };

    let result = runtime
        .create_context_owned_with_options(
            &tenant_id,
            &session_id,
            &ownership,
            &options,
            CancellationToken::new(),
        )
        .await;

    assert_eq!(result, Ok(()));
    assert_eq!(inner.unfenced_creates.load(Ordering::SeqCst), 0);
    assert!(inner.owned_creates.lock().unwrap().is_empty());
    assert_eq!(
        inner.owned_options.lock().ok().map(|calls| calls.clone()),
        Some(vec![(tenant_id, session_id, ownership, options)])
    );
}

#[tokio::test]
async fn snapshot_and_catch_up_targets_are_bootstrapped_before_ready() {
    let snapshot = TargetBootstrapSnapshot::new(
        vec![PausedTarget::new("initial", TargetKind::Page)],
        vec![PausedTarget::new("catch-up", TargetKind::DedicatedWorker)],
    )
    .unwrap();
    let backend = Backend {
        snapshot: Mutex::new(Some(snapshot)),
        stages: Mutex::new(Vec::new()),
        fail_resume: false,
    };
    let (_tx, rx) = mpsc::channel(2);
    let drain = Arc::new(Drain(AtomicBool::new(false)));
    let manager = ProductionTargetManager::new(fence(), backend, rx, drain.clone()).unwrap();
    assert_eq!(manager.bootstrap().await, Ok(()));
    assert!(manager.is_ready());
    assert_eq!(manager.ready_target_count(), 2);
    assert!(!drain.0.load(Ordering::SeqCst));
}

#[tokio::test]
async fn event_overflow_taints_and_drains_a_ready_shard() {
    let snapshot = TargetBootstrapSnapshot::new(vec![], vec![]).unwrap();
    let backend = Backend {
        snapshot: Mutex::new(Some(snapshot)),
        stages: Mutex::new(Vec::new()),
        fail_resume: false,
    };
    let (tx, rx) = mpsc::channel(1);
    let drain = Arc::new(Drain(AtomicBool::new(false)));
    let manager = ProductionTargetManager::new(fence(), backend, rx, drain.clone()).unwrap();
    assert_eq!(manager.bootstrap().await, Ok(()));
    tx.send(TargetManagerEvent::Overflow).await.unwrap();
    tokio::task::yield_now().await;
    assert!(manager.is_tainted());
    assert!(drain.0.load(Ordering::SeqCst));
}

#[tokio::test]
async fn bootstrap_response_loss_never_becomes_ready() {
    let snapshot =
        TargetBootstrapSnapshot::new(vec![PausedTarget::new("lost", TargetKind::Page)], vec![])
            .unwrap();
    let backend = Backend {
        snapshot: Mutex::new(Some(snapshot)),
        stages: Mutex::new(Vec::new()),
        fail_resume: true,
    };
    let (_tx, rx) = mpsc::channel(1);
    let drain = Arc::new(Drain(AtomicBool::new(false)));
    let manager = ProductionTargetManager::new(fence(), backend, rx, drain.clone()).unwrap();
    assert_eq!(
        manager.bootstrap().await,
        Err(browserd_worker::ShardRuntimeError::OutcomeUncertain)
    );
    assert!(!manager.is_ready());
    assert!(manager.is_tainted());
    assert!(drain.0.load(Ordering::SeqCst));
}

#[tokio::test]
async fn exact_detach_removes_the_registered_target_without_draining() {
    let snapshot =
        TargetBootstrapSnapshot::new(vec![PausedTarget::new("live", TargetKind::Page)], vec![])
            .unwrap();
    let backend = Backend {
        snapshot: Mutex::new(Some(snapshot)),
        stages: Mutex::new(Vec::new()),
        fail_resume: false,
    };
    let drain = Arc::new(Drain(AtomicBool::new(false)));
    let (manager, ingress) =
        ProductionTargetManager::new_bounded(fence(), backend, 2, drain.clone()).unwrap();
    assert_eq!(manager.bootstrap().await, Ok(()));
    assert!(manager.has_ready_target("live"));

    ingress
        .try_send(TargetManagerEvent::Detached {
            target_id: "live".to_owned(),
        })
        .unwrap();
    let detached = tokio::time::timeout(std::time::Duration::from_millis(200), async {
        while manager.ready_target_count() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(
        detached.is_ok(),
        "the exact target must leave the ready registry"
    );

    assert!(!manager.has_ready_target("live"));
    assert!(manager.is_ready());
    assert!(!manager.is_tainted());
    assert!(!drain.0.load(Ordering::SeqCst));
}

#[tokio::test]
async fn duplicate_or_unknown_detach_is_fail_closed() {
    let snapshot =
        TargetBootstrapSnapshot::new(vec![PausedTarget::new("live", TargetKind::Page)], vec![])
            .unwrap();
    let backend = Backend {
        snapshot: Mutex::new(Some(snapshot)),
        stages: Mutex::new(Vec::new()),
        fail_resume: false,
    };
    let drain = Arc::new(Drain(AtomicBool::new(false)));
    let (manager, ingress) =
        ProductionTargetManager::new_bounded(fence(), backend, 2, drain.clone()).unwrap();
    assert_eq!(manager.bootstrap().await, Ok(()));

    ingress
        .try_send(TargetManagerEvent::Detached {
            target_id: "live".to_owned(),
        })
        .unwrap();
    ingress
        .try_send(TargetManagerEvent::Detached {
            target_id: "live".to_owned(),
        })
        .unwrap();
    let tainted = tokio::time::timeout(std::time::Duration::from_millis(200), async {
        while !manager.is_tainted() {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(
        tainted.is_ok(),
        "a stale duplicate detach must taint the shard"
    );

    assert!(drain.0.load(Ordering::SeqCst));
}

#[tokio::test]
async fn attached_target_identity_cannot_replace_an_existing_registry_entry() {
    let snapshot =
        TargetBootstrapSnapshot::new(vec![PausedTarget::new("same", TargetKind::Page)], vec![])
            .unwrap();
    let backend = Backend {
        snapshot: Mutex::new(Some(snapshot)),
        stages: Mutex::new(Vec::new()),
        fail_resume: false,
    };
    let drain = Arc::new(Drain(AtomicBool::new(false)));
    let (manager, ingress) =
        ProductionTargetManager::new_bounded(fence(), backend, 2, drain.clone()).unwrap();
    assert_eq!(manager.bootstrap().await, Ok(()));

    ingress
        .try_send(TargetManagerEvent::Attached(PausedTarget::new(
            "same",
            TargetKind::Page,
        )))
        .unwrap();
    let tainted = tokio::time::timeout(std::time::Duration::from_millis(200), async {
        while !manager.is_tainted() {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(
        tainted.is_ok(),
        "a duplicate attached identity must taint the shard"
    );

    assert!(drain.0.load(Ordering::SeqCst));
}
