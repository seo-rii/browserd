//! Bootstrap paused Chromium targets through the owner mailbox. Admission and
//! ownership checks run on the actor before it resumes a target.
use browserd_targets::{BootstrapBackend, BootstrapStageFailure, ShardTaintReason};

use super::*;
use crate::TargetManagerBackend;

impl BootstrapBackend for ChromiumTargetManagerBackend {
    fn run_stage(
        &mut self,
        target: &PausedTarget,
        stage: BootstrapStage,
    ) -> Result<(), BootstrapStageFailure> {
        self.run_stage_with_disposition(target, stage)
            .and_then(|disposition| {
                if disposition == BootstrapDisposition::Completed {
                    Ok(())
                } else {
                    Err(BootstrapStageFailure::Rejected)
                }
            })
    }

    fn run_stage_with_disposition(
        &mut self,
        target: &PausedTarget,
        stage: BootstrapStage,
    ) -> Result<BootstrapDisposition, BootstrapStageFailure> {
        self.mailbox
            .request(|response| OwnerRequest::RunStage {
                target: target.clone(),
                stage,
                response,
            })
            .map_err(map_actor_stage_error)
    }

    fn close_paused_target(&mut self, target: &PausedTarget) {
        let result = self.mailbox.request(|response| OwnerRequest::CloseTarget {
            target_id: target.target_id().to_owned(),
            response,
        });
        if result.is_err() {
            self.mailbox.fail_closed();
        }
    }

    fn taint_shard(&mut self, _reason: ShardTaintReason) {
        self.mailbox.fail_closed();
    }
}

impl TargetManagerBackend for ChromiumTargetManagerBackend {
    fn enable_auto_attach_and_snapshot(
        &mut self,
    ) -> Result<TargetBootstrapSnapshot, ShardRuntimeError> {
        self.mailbox
            .request(|response| OwnerRequest::EnableAutoAttachAndSnapshot { response })
            .map_err(map_actor_runtime_error)
    }
}

impl<D: TargetManagerDrain> ChromiumOwnerActor<D> {
    pub(super) async fn enable_auto_attach_and_snapshot(
        &mut self,
    ) -> Result<TargetBootstrapSnapshot, OwnerActorError> {
        let mut catch_up = Vec::new();
        self.command_event_first(
            "Target.setAutoAttach",
            json!({
                "autoAttach": true,
                "waitForDebuggerOnStart": true,
                "flatten": true,
            }),
            None,
            Some(&mut catch_up),
            None,
            None,
        )
        .await?;
        self.command_event_first(
            "Target.setDiscoverTargets",
            json!({"discover": true}),
            None,
            Some(&mut catch_up),
            None,
            None,
        )
        .await?;
        let response = self
            .command_event_first(
                "Target.getTargets",
                json!({}),
                None,
                Some(&mut catch_up),
                None,
                None,
            )
            .await?;
        let target_infos = response
            .as_object()
            .and_then(|response| response.get("targetInfos"))
            .and_then(Value::as_array)
            .ok_or(OwnerActorError::OutcomeUncertain)?;
        let mut initial_targets = Vec::with_capacity(target_infos.len());
        let mut initial_ids = BTreeSet::new();
        for target_info in target_infos {
            let (target, context_id) = parse_target_info(target_info)?;
            let context = self
                .contexts
                .get(&context_id)
                .ok_or(OwnerActorError::UnknownOwnership)?;
            if context.lifecycle != ContextLifecycle::Active {
                return Err(OwnerActorError::UnknownOwnership);
            }
            let route = self
                .routes
                .get(target.target_id())
                .ok_or(OwnerActorError::UnknownOwnership)?;
            if route.route.browser_context_id != context_id
                || route.route.owner_session_id != context.ownership.session_id
                || route.kind != *target.kind()
            {
                return Err(OwnerActorError::OutcomeUncertain);
            }
            if initial_ids.insert(target.target_id().to_owned()) {
                initial_targets.push(target);
            }
        }
        let mut catch_up_ids = BTreeSet::new();
        catch_up.retain(|target| {
            !initial_ids.contains(target.target_id())
                && catch_up_ids.insert(target.target_id().to_owned())
        });
        TargetBootstrapSnapshot::new(initial_targets, catch_up)
            .map_err(|_| OwnerActorError::StateOverflow)
    }

    pub(super) async fn handle_bootstrap_request(
        &mut self,
        request: OwnerRequest,
        deadline: Option<Instant>,
    ) -> Result<(), OwnerActorError> {
        // Never recurse into another bootstrap stage while its CDP command is in
        // flight. The TargetManager barrier sends the next stage after this reply.
        self.bootstrap_in_progress = true;
        let result = match request {
            OwnerRequest::RunStage {
                target,
                stage,
                response,
            } => {
                let result = match self.bootstrap_disposition(&target) {
                    Ok(BootstrapDisposition::Completed) => {
                        Box::pin(self.run_stage(&target, stage, deadline))
                            .await
                            .map(|()| BootstrapDisposition::Completed)
                    }
                    other => other,
                };
                let failed = matches!(
                    result,
                    Err(OwnerActorError::StateOverflow
                        | OwnerActorError::Unavailable
                        | OwnerActorError::OutcomeUncertain)
                );
                self.reply_and_drain_if_fatal(response, result, failed)
            }
            OwnerRequest::CloseTarget {
                target_id,
                response,
            } => {
                let result = Box::pin(self.close_target(&target_id, deadline)).await;
                let failed = result.is_err();
                self.reply_and_drain_if_fatal(response, result, failed)
            }
            _ => Err(OwnerActorError::OutcomeUncertain),
        };
        self.bootstrap_in_progress = false;
        if self.event_failed_closed {
            return Err(OwnerActorError::UnknownOwnership);
        }
        result
    }

    fn bootstrap_disposition(
        &self,
        target: &PausedTarget,
    ) -> Result<BootstrapDisposition, OwnerActorError> {
        let route = self.routes.get(target.target_id());
        let context = route.and_then(|route| self.contexts.get(route.route.browser_context_id()));
        let snapshot =
            route.and_then(|route| self.worker_disposals.get(route.route.browser_context_id()));
        context_egress::classify_bootstrap(
            target,
            route,
            context,
            snapshot,
            self.retired_owned_targets.get(target.target_id()),
            self.retired_targets.get(target.target_id()),
            &self.shard_fence,
        )
    }

    async fn run_stage(
        &mut self,
        target: &PausedTarget,
        stage: BootstrapStage,
        deadline: Option<Instant>,
    ) -> Result<(), OwnerActorError> {
        let route = self
            .routes
            .get(target.target_id())
            .cloned()
            .ok_or(OwnerActorError::UnknownOwnership)?;
        let validate_route = |actor: &Self| {
            let current = actor
                .routes
                .get(target.target_id())
                .ok_or(OwnerActorError::UnknownOwnership)?;
            if current.route != route.route
                || current.kind != route.kind
                || current.page_id != route.page_id
                || current.kind != *target.kind()
            {
                return Err(OwnerActorError::OutcomeUncertain);
            }
            let context = actor
                .contexts
                .get(current.route.browser_context_id())
                .ok_or(OwnerActorError::UnknownOwnership)?;
            if context.lifecycle != ContextLifecycle::Active
                || &context.ownership.tenant_id != current.route.tenant_id()
                || &context.ownership.session_id != current.route.owner_session_id()
                || &context.ownership.fence != current.route.ownership_fence()
            {
                return Err(OwnerActorError::UnknownOwnership);
            }
            actor
                .context_egress
                .check_active(&context.ownership, Instant::now())?;
            Ok((
                context.options.clone(),
                context.emulation_owner_target_id.clone(),
            ))
        };
        let (options, emulation_owner_target_id) = validate_route(self)?;
        if let Some(rejected) = self.pending_policy_rejections.get(target.target_id()) {
            if !rejected.matches(
                &route.admission_target(target.target_id()),
                &route.ownership(),
            ) {
                return Err(OwnerActorError::OutcomeUncertain);
            }
            // This route grants only exact cleanup authority. Even a direct stage request
            // cannot skip type rejection and bootstrap or resume an unadmitted target.
            return if stage == BootstrapStage::AttributeOwnership {
                Ok(())
            } else {
                Err(OwnerActorError::Rejected)
            };
        }
        // Worker globals inherit only the immutable, verified process defaults. Their
        // inspector sessions must not acquire page emulation leases or device metrics.
        let native_worker = options.is_some()
            && matches!(
                self.process_profile,
                Some(ChromiumProcessProfile::NativeLocaleV1 { .. })
            )
            && matches!(
                target.kind(),
                TargetKind::DedicatedWorker | TargetKind::SharedWorker | TargetKind::ServiceWorker
            );
        if matches!(
            stage,
            BootstrapStage::ValidateQuotas | BootstrapStage::ValidateCreationRate
        ) {
            self.target_admissions
                .validate_reserved(
                    &route.admission_target(target.target_id()),
                    &route.ownership(),
                )
                .map_err(map_admission_error)?;
        }
        if stage == BootstrapStage::ValidateTargetType
            && (!allowed_target_kind(target.kind())
                || (options.is_some()
                    && match emulation_owner_target_id.as_deref() {
                        Some(owner_target_id) => {
                            owner_target_id != target.target_id()
                                && !matches!(target.kind(), TargetKind::Iframe)
                                && !native_worker
                        }
                        None => !matches!(target.kind(), TargetKind::Page) && !native_worker,
                    }))
        {
            return Err(OwnerActorError::Rejected);
        }
        if stage == BootstrapStage::ApplyEmulation {
            if native_worker {
                return Ok(());
            }
            let Some(options) = options else {
                return Ok(());
            };
            let mut commands = if matches!(target.kind(), TargetKind::Iframe) {
                // Native locale/timezone defaults outlive frame handlers. The
                // legacy CDP fixture path cannot claim child Intl inheritance.
                Vec::new()
            } else {
                let mut commands = vec![(
                    "Emulation.setDeviceMetricsOverride",
                    json!({
                        "width": options.viewport.width,
                        "height": options.viewport.height,
                        "deviceScaleFactor": options.viewport.device_scale_factor,
                        "mobile": false,
                    }),
                )];
                if self.process_profile.is_none() {
                    // Only unqualified fixtures acquire inspector leases. A
                    // bound native process must never let a detaching handler
                    // reset locale/timezone for its surviving renderer peers.
                    commands.extend([
                        (
                            "Emulation.setLocaleOverride",
                            json!({"locale": options.locale}),
                        ),
                        (
                            "Emulation.setTimezoneOverride",
                            json!({"timezoneId": options.timezone}),
                        ),
                    ]);
                }
                commands
            };
            // ICU locale and HTTP/navigator language are separate Chromium
            // settings. An empty UA keeps Chromium's native UA and client hints;
            // copying its UA string would suppress default metadata. Apply
            // language on every owned frame target even without a custom UA.
            let user_agent = options.user_agent.as_deref().unwrap_or("");
            commands.push((
                "Network.setUserAgentOverride",
                json!({"userAgent": user_agent, "acceptLanguage": options.locale}),
            ));
            for (method, params) in commands {
                validate_route(self)?;
                self.command_event_first(
                    method,
                    params,
                    Some(route.route.session_id.clone()),
                    None,
                    None,
                    deadline,
                )
                .await?;
            }
            validate_route(self)?;
            if matches!(target.kind(), TargetKind::Iframe) {
                return Ok(());
            }
            let context = self
                .contexts
                .get_mut(route.route.browser_context_id())
                .ok_or(OwnerActorError::UnknownOwnership)?;
            match context.emulation_owner_target_id.as_deref() {
                Some(owner_target_id) if owner_target_id != target.target_id() => {
                    return Err(OwnerActorError::OutcomeUncertain);
                }
                Some(_) => {}
                None => {
                    context.emulation_owner_target_id = Some(target.target_id().to_owned());
                }
            }
            return Ok(());
        }
        let command = if native_worker && stage == BootstrapStage::RunFeatureHooks {
            // No worker Runtime observer is needed: recursive attach and Network.enable
            // are acknowledged before script execution is resumed.
            None
        } else {
            stage_command(stage, target.kind())
        };
        let Some((method, mut params)) = command else {
            return Ok(());
        };
        if stage == BootstrapStage::InstallRecursiveAutoAttach
            && matches!(
                self.process_profile,
                Some(ChromiumProcessProfile::NativeLocaleV1 { .. })
            )
        {
            // Shared and service workers attach at the browser level. A second paused attachment
            // through a page would give one target two independently gated sessions.
            params["filter"] = json!([{"type":"service_worker", "exclude":true}, {"type":"shared_worker", "exclude":true}, {}]);
        }
        let result = self
            .command_event_first(
                method,
                params,
                Some(route.route.session_id.clone()),
                None,
                None,
                deadline,
            )
            .await
            .map(|_| ());
        if result.is_ok() {
            validate_route(self)?;
            if method == "Runtime.runIfWaitingForDebugger"
                && matches!(target.kind(), TargetKind::Page | TargetKind::Iframe)
            {
                self.frames.mark_ready(target.target_id());
            }
            if stage == BootstrapStage::InstallLifecycleHandlers
                && matches!(target.kind(), TargetKind::Page | TargetKind::Iframe)
            {
                Box::pin(self.seed_frames(target.target_id(), deadline)).await?;
                Box::pin(self.seed_download_frames(target.target_id(), deadline)).await?;
                validate_route(self)?;
            }
        }
        result
    }

    async fn close_target(
        &mut self,
        target_id: &str,
        deadline: Option<Instant>,
    ) -> Result<(), OwnerActorError> {
        if !valid_identifier(target_id) {
            return Err(OwnerActorError::Rejected);
        }
        let route = self
            .routes
            .get(target_id)
            .ok_or(OwnerActorError::UnknownOwnership)?;
        let admission_target = route.admission_target(target_id);
        let ownership = route.ownership();
        if let Some(rejected) = self.pending_policy_rejections.get(target_id) {
            if !rejected.matches(&admission_target, &ownership) {
                return Err(OwnerActorError::OutcomeUncertain);
            }
        } else {
            self.target_admissions
                .mark_closing(&admission_target, &ownership)
                .map_err(map_admission_error)?;
        }
        let response = self
            .command_event_first(
                "Target.closeTarget",
                json!({"targetId": target_id}),
                None,
                None,
                None,
                deadline,
            )
            .await?;
        if response.get("success").and_then(Value::as_bool) != Some(true) {
            return Err(OwnerActorError::OutcomeUncertain);
        }
        Ok(())
    }
}

fn allowed_target_kind(kind: &TargetKind) -> bool {
    matches!(
        kind,
        TargetKind::Page
            | TargetKind::Iframe
            | TargetKind::DedicatedWorker
            | TargetKind::SharedWorker
            | TargetKind::ServiceWorker
    )
}

fn stage_command(stage: BootstrapStage, kind: &TargetKind) -> Option<(&'static str, Value)> {
    match stage {
        BootstrapStage::InstallRecursiveAutoAttach => Some((
            "Target.setAutoAttach",
            json!({
                "autoAttach": true,
                "waitForDebuggerOnStart": true,
                "flatten": true,
            }),
        )),
        BootstrapStage::InstallNetworkHooks => Some(("Network.enable", json!({}))),
        BootstrapStage::RunFeatureHooks => Some(("Runtime.enable", json!({}))),
        BootstrapStage::InstallLifecycleHandlers
            if matches!(kind, TargetKind::Page | TargetKind::Iframe) =>
        {
            Some(("Page.enable", json!({})))
        }
        BootstrapStage::InstallFileChooserHandlers
            if matches!(kind, TargetKind::Page | TargetKind::Iframe) =>
        {
            Some((
                "Page.setInterceptFileChooserDialog",
                json!({"enabled": true}),
            ))
        }
        BootstrapStage::Resume => Some(("Runtime.runIfWaitingForDebugger", json!({}))),
        _ => None,
    }
}

fn map_actor_stage_error(error: OwnerActorError) -> BootstrapStageFailure {
    match error {
        OwnerActorError::UnknownOwnership => BootstrapStageFailure::UnknownOwnership,
        OwnerActorError::Rejected
        | OwnerActorError::DocumentChanged
        | OwnerActorError::NavigationInterrupted
        | OwnerActorError::NavigationTimeout => BootstrapStageFailure::Rejected,
        OwnerActorError::DeadlineBeforeDispatch
        | OwnerActorError::ScriptException
        | OwnerActorError::StateOverflow
        | OwnerActorError::Unavailable
        | OwnerActorError::OutcomeUncertain => BootstrapStageFailure::StateOverflow,
    }
}
