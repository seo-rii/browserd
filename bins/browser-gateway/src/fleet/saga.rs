use super::*;
use browserd_coordination::{
    DirectoryEntry, GatewayFleetExclusiveTenant, GatewayFleetWorkerObservation,
    GatewaySessionAdmissionKey, GatewaySessionAdmissionRequest, GatewaySessionAdmissionSnapshot,
    GatewaySessionAdmissionState, GatewaySessionCleanupProof, GatewaySessionIsolation,
    GatewaySessionReservation, GatewaySessionWorkerReadyProof, GatewaySessionWorkerRenewalProof,
    GatewaySessionWorkerReservationProof, GatewaySessionWorkload, WorkerCapacity, WorkerReadiness,
};
use browserd_core::LeaseId;
use browserd_worker::{
    FleetResourceVector, WorkerCapacityReceipt, WorkerReservationPhase, WorkerReservationReceipt,
    WorkerReservationRequest, WorkerReservationToken,
};

const RESERVATION_TTL: Duration = Duration::from_secs(30);
const PLACEMENT_TTL: Duration = Duration::from_secs(30);
const OBSERVATION_TTL: Duration = Duration::from_secs(6);

fn resources(value: WorkerCapacity) -> FleetResourceVector {
    let [
        memory_bytes,
        cpu_millis,
        pids,
        disk_bytes,
        contexts,
        targets,
    ] = value.components();
    FleetResourceVector {
        memory_bytes,
        cpu_millis,
        pids,
        disk_bytes,
        contexts,
        targets,
    }
}
fn capacity(value: FleetResourceVector) -> WorkerCapacity {
    WorkerCapacity::new(
        value.memory_bytes,
        value.cpu_millis,
        value.pids,
        value.disk_bytes,
        value.contexts,
        value.targets,
    )
}
fn isolation(value: WorkerIsolationProfile) -> GatewaySessionIsolation {
    match value {
        WorkerIsolationProfile::SharedContext => GatewaySessionIsolation::SharedContext,
        WorkerIsolationProfile::TenantDedicatedShard => {
            GatewaySessionIsolation::TenantDedicatedShard
        }
        WorkerIsolationProfile::DedicatedProcess => GatewaySessionIsolation::DedicatedProcess,
        WorkerIsolationProfile::DedicatedWorker => GatewaySessionIsolation::DedicatedWorker,
    }
}
fn public_isolation(value: GatewaySessionIsolation) -> IsolationProfile {
    match value {
        GatewaySessionIsolation::SharedContext => IsolationProfile::SharedContext,
        GatewaySessionIsolation::TenantDedicatedShard => IsolationProfile::TenantDedicatedShard,
        GatewaySessionIsolation::DedicatedProcess => IsolationProfile::DedicatedProcess,
        GatewaySessionIsolation::DedicatedWorker => IsolationProfile::DedicatedWorker,
    }
}

impl<C: GatewayWorkerClient> GatewayWorkerRuntime<C> {
    pub(super) fn capacity_status(
        &self,
        peer: &GatewayFleetPeer<C>,
    ) -> Result<WorkerCapacityReceipt, ApiError> {
        let response = peer
            .client
            .request(WorkerRpcRequest::CapacityStatus {
                expected_worker_epoch: 0,
            })
            .map_err(worker_api_error)?;
        let WorkerRpcResponse::Capacity(receipt) = response else {
            return Err(unavailable());
        };
        self.validate_capacity(peer, &receipt)?;
        Ok(receipt)
    }

    fn validate_capacity(
        &self,
        peer: &GatewayFleetPeer<C>,
        receipt: &WorkerCapacityReceipt,
    ) -> Result<(), ApiError> {
        let fleet = self.fleet.as_ref().ok_or_else(unavailable)?;
        let configured = fleet
            .inventory
            .config
            .workers()
            .iter()
            .find(|worker| worker.worker_id() == &peer.worker_id)
            .ok_or_else(unavailable)?;
        let exclusive = receipt
            .exclusive_assignment
            .as_ref()
            .map(|assignment| {
                GatewayFleetExclusiveTenant::new(
                    assignment.tenant_id().clone(),
                    *assignment.assignment_digest(),
                )
            })
            .transpose()
            .map_err(action_coordination_api_error)?;
        if receipt.worker_id != peer.worker_id
            || receipt.worker_epoch < peer.expected_worker_epoch
            || receipt.capacity_revision == 0
            || !configured
                .compatibility_digests()
                .contains(&receipt.compatibility_digest)
            || !capacity(receipt.capacity).fits_within(configured.capacity_ceiling())
            || !capacity(receipt.raw_free).fits_within(capacity(receipt.capacity))
            || exclusive.as_ref() != configured.exclusive_tenant()
            || receipt
                .exclusive_assignment
                .as_ref()
                .is_some_and(|a| a.worker_id() != &peer.worker_id)
        {
            return Err(mismatched());
        }
        Ok(())
    }

    fn observe_capacity(
        &self,
        peer: &GatewayFleetPeer<C>,
        receipt: &WorkerCapacityReceipt,
    ) -> Result<(), ApiError> {
        self.validate_capacity(peer, receipt)?;
        let observation = GatewayFleetWorkerObservation::new(
            GatewayFleetWorkerIdentity::new(
                receipt.worker_id.clone(),
                receipt.worker_epoch,
                receipt.worker_boot_nonce.clone(),
            )
            .map_err(action_coordination_api_error)?,
            receipt.capacity_revision,
            receipt.acknowledged_debit_sequence,
            capacity(receipt.capacity),
            capacity(receipt.raw_free),
            if receipt.draining {
                WorkerReadiness::Draining
            } else if receipt.ready {
                WorkerReadiness::Ready
            } else {
                WorkerReadiness::Unready
            },
            receipt.compatibility_digest,
            receipt
                .exclusive_assignment
                .as_ref()
                .map(|a| {
                    GatewayFleetExclusiveTenant::new(a.tenant_id().clone(), *a.assignment_digest())
                })
                .transpose()
                .map_err(action_coordination_api_error)?,
        )
        .map_err(action_coordination_api_error)?
        .with_only_backend(receipt.only_backend);
        self.actions
            .observe_fleet_worker(observation, OBSERVATION_TTL)
            .map_err(action_coordination_api_error)
    }

    fn reservation_request(
        &self,
        reservation: &GatewaySessionReservation,
    ) -> Result<WorkerReservationRequest, ApiError> {
        let fleet = self.fleet.as_ref().ok_or_else(unavailable)?;
        let operation = fleet
            .creates
            .get(
                reservation.key().tenant_id(),
                reservation.key().operation_id(),
            )
            .map_err(|_| unavailable())?
            .ok_or_else(unavailable)?;
        if operation.request_hash().as_bytes() != reservation.canonical_request_hash() {
            return Err(mismatched());
        }
        let body: SessionCreateRequest =
            SessionCreateRequest::from_admitted_intent(operation.intent())?;
        let request = worker_create_request(
            reservation.key().operation_id().clone(),
            reservation.key().tenant_id().clone(),
            hex::encode(operation.intent().downstream_dedupe_key().as_bytes()),
            reservation.worker().worker_epoch(),
            reservation.directory_fence().placement_version(),
            u64::try_from(operation.intent().accepted_at().timestamp_millis())
                .map_err(|_| unavailable())?,
            &body,
        );
        // Original isolation remains part of the canonical create hash. The immutable
        // reserved profile and resources independently select the actual worker placement.
        if !fleet.inventory.config.profiles().iter().any(|profile| {
            profile.profile_digest() == reservation.profile_digest()
                && profile.compatibility_digest() == reservation.compatibility_digest()
                && profile.resources() == reservation.resources()
        }) {
            return Err(mismatched());
        }
        Ok(WorkerReservationRequest {
            request,
            reservation_id: reservation.reservation_id().clone(),
            expected_worker_boot_nonce: reservation.worker().boot_id().clone(),
            compatibility_digest: reservation.compatibility_digest(),
            profile_digest: reservation.profile_digest(),
            resources: resources(reservation.resources()),
            ttl_millis: reservation.requested_ttl_millis(),
        })
    }

    fn reservation_token(
        &self,
        reservation: &GatewaySessionReservation,
    ) -> Result<WorkerReservationToken, ApiError> {
        Ok(WorkerReservationToken {
            request: self.reservation_request(reservation)?,
            worker_id: reservation.worker().worker_id().clone(),
            worker_reservation_nonce: reservation
                .worker_reservation_nonce()
                .ok_or_else(unavailable)?
                .clone(),
            debit_sequence: reservation
                .worker_debit_sequence()
                .ok_or_else(unavailable)?,
        })
    }

    fn validate_reservation(
        &self,
        expected: &GatewaySessionReservation,
        receipt: &WorkerReservationReceipt,
    ) -> Result<(), ApiError> {
        let fleet = self.fleet.as_ref().ok_or_else(unavailable)?;
        let peer = fleet
            .inventory
            .peers
            .get(expected.worker().worker_id())
            .ok_or_else(unavailable)?;
        self.validate_capacity(peer, &receipt.capacity)?;
        if receipt.token.request != self.reservation_request(expected)?
            || receipt.token.worker_id != *expected.worker().worker_id()
            || receipt.capacity.worker_epoch != expected.worker().worker_epoch()
            || receipt.capacity.worker_boot_nonce != *expected.worker().boot_id()
            || receipt.token.debit_sequence == 0
            || expected
                .worker_reservation_nonce()
                .is_some_and(|nonce| nonce != &receipt.token.worker_reservation_nonce)
            || expected
                .worker_debit_sequence()
                .is_some_and(|sequence| sequence != receipt.token.debit_sequence)
            || receipt.capacity.acknowledged_debit_sequence < receipt.token.debit_sequence
        {
            return Err(mismatched());
        }
        Ok(())
    }

    pub(crate) fn create_fleet_session(
        &self,
        authority: &CreateAuthority,
        dispatch: &SessionCreateDispatch,
        body: &SessionCreateRequest,
    ) -> RuntimeCreateResult {
        let result = self.drive_fleet_create(authority, dispatch, body);
        match result {
            Ok(Some(session)) => RuntimeCreateResult::Succeeded(session),
            Ok(None) => RuntimeCreateResult::Deferred,
            Err(error)
                if matches!(
                    error.code(),
                    ErrorCode::InvalidRequest
                        | ErrorCode::NetworkPolicyDenied
                        | ErrorCode::QueueTimeout
                ) =>
            {
                RuntimeCreateResult::ConfirmedFailure(error)
            }
            Err(error) => RuntimeCreateResult::OutcomeUnknown(error),
        }
    }

    fn drive_fleet_create(
        &self,
        authority: &CreateAuthority,
        dispatch: &SessionCreateDispatch,
        body: &SessionCreateRequest,
    ) -> Result<Option<SessionResource>, ApiError> {
        let fleet = self.fleet.as_ref().ok_or_else(unavailable)?;
        let token = dispatch.dispatch_token().ok_or_else(unavailable)?;
        let key = GatewaySessionAdmissionKey::new(
            authority.tenant_id().clone(),
            dispatch.operation_id().clone(),
        );
        let mut admission = if let Some(existing) = self
            .actions
            .get_session_admission(&key)
            .map_err(action_coordination_api_error)?
        {
            if existing.request().principal_id() != authority.principal_id()
                || existing.request().canonical_request_hash() != *dispatch.canonical_request_hash()
            {
                return Err(mismatched());
            }
            existing
        } else {
            let requested = match self.safety_create_isolation(body)? {
                IsolationRequest::SharedContext => GatewaySessionIsolation::SharedContext,
                IsolationRequest::TenantDedicatedShard => {
                    GatewaySessionIsolation::TenantDedicatedShard
                }
                IsolationRequest::DedicatedProcess => GatewaySessionIsolation::DedicatedProcess,
                IsolationRequest::DedicatedWorker => GatewaySessionIsolation::DedicatedWorker,
            };
            let workload = match body.workload_class_hint.as_str() {
                "light" => GatewaySessionWorkload::Light,
                "interactive" => GatewaySessionWorkload::Interactive,
                "heavy" => GatewaySessionWorkload::Heavy,
                _ => return Err(ApiError::invalid_request("unsupported fleet workload")),
            };
            let backend = body.backend.unwrap_or_default();
            // Kitesurf provisions a dedicated process for any supported isolation minimum.
            let process = GatewaySessionIsolation::DedicatedProcess;
            let dedicated_kitesurf = backend == browserd_core::SessionBackend::Kitesurf
                && requested.satisfied_by(process);
            let matching = fleet.inventory.config.profiles().iter().filter(|profile| {
                profile.workload() == workload
                    && (profile.isolation() == requested
                        || (dedicated_kitesurf && profile.isolation() == process))
            });
            // An engine-specific budget takes precedence over the shared budget.
            let has_specific = matching
                .clone()
                .any(|profile| profile.backend() == Some(backend));
            let scoped =
                matching.filter(|profile| profile.backend() == has_specific.then_some(backend));
            let placement =
                if dedicated_kitesurf && scoped.clone().any(|p| p.isolation() == process) {
                    process
                } else {
                    requested
                };
            let mut profiles = scoped.filter(|profile| profile.isolation() == placement);
            let profile = profiles
                .next()
                .ok_or_else(|| ApiError::invalid_request("fleet profile is not configured"))?;
            if profiles.next().is_some() {
                return Err(ApiError::invalid_request("fleet profile is ambiguous"));
            }
            let request = GatewaySessionAdmissionRequest::new(
                key,
                authority.principal_id().clone(),
                *dispatch.canonical_request_hash(),
                profile.profile_digest(),
                profile.compatibility_digest(),
                profile.isolation(),
                profile.resources(),
                dispatch.accepted_at(),
                dispatch.admission_deadline(),
            )
            .map_err(action_coordination_api_error)?
            .with_backend(backend)
            .with_directory(
                crate::session_directory::isolation(body.isolation.into()),
                body.metadata.clone(),
            )
            .map_err(action_coordination_api_error)?;
            self.actions
                .enqueue_session_admission(request)
                .map_err(action_coordination_api_error)?
        };
        if admission.state() == GatewaySessionAdmissionState::Queued {
            // The HTTP caller only records demand. Background scheduling owns worker
            // discovery and DRR turns. A restart rediscovers demand via create recovery.
            fleet.scheduler_rounds.store(64, Ordering::Release);
            return Ok(None);
        }
        if matches!(
            admission.state(),
            GatewaySessionAdmissionState::Expired | GatewaySessionAdmissionState::Released
        ) {
            return Err(ApiError::invalid_request(
                "fleet admission expired before exposure",
            ));
        }
        if admission.state() == GatewaySessionAdmissionState::Active {
            return self.publish_fleet_session(&admission, body).map(Some);
        }
        if !matches!(
            admission.state(),
            GatewaySessionAdmissionState::Reserved | GatewaySessionAdmissionState::CommitArmed
        ) {
            return Err(unavailable());
        }
        if admission.state() == GatewaySessionAdmissionState::Reserved {
            let reservation = admission.reservation().ok_or_else(unavailable)?;
            let peer = fleet
                .inventory
                .peers
                .get(reservation.worker().worker_id())
                .ok_or_else(unavailable)?;
            let response = peer
                .client
                .request(WorkerRpcRequest::ReserveSession(
                    self.reservation_request(reservation)?,
                ))
                .map_err(worker_api_error)?;
            let WorkerRpcResponse::SessionReservation(receipt) = response else {
                return Err(unavailable());
            };
            self.validate_reservation(reservation, &receipt)?;
            self.observe_capacity(peer, &receipt.capacity)?;
            if self.release_terminal_reservation(&admission, &receipt)? {
                return Ok(None);
            }
            if receipt.phase != WorkerReservationPhase::Reserved {
                return Err(unavailable());
            }
            let proof = GatewaySessionWorkerReservationProof {
                reservation: reservation.clone(),
                worker_reservation_nonce: receipt.token.worker_reservation_nonce,
                remaining_ttl_millis: receipt.remaining_ttl_millis,
                capacity_revision: receipt.capacity.capacity_revision,
                debit_sequence: receipt.token.debit_sequence,
            };
            admission = self
                .actions
                .record_session_reservation(&admission, proof)
                .map_err(action_coordination_api_error)?;
            admission = self
                .actions
                .arm_session_create(&admission, token, PLACEMENT_TTL)
                .map_err(action_coordination_api_error)?;
        }
        let reservation = admission.reservation().ok_or_else(unavailable)?;
        let peer = fleet
            .inventory
            .peers
            .get(reservation.worker().worker_id())
            .ok_or_else(unavailable)?;
        let worker_token = self.reservation_token(reservation)?;
        // Commit is idempotent on this exact token. It never selects a second worker after arm;
        // the worker records ExposurePossible before browser creation and refuses re-execution.
        let receipt = match peer
            .client
            .request(WorkerRpcRequest::InspectSessionReservation(
                worker_token.clone(),
            )) {
            Ok(WorkerRpcResponse::SessionReservation(receipt)) => {
                self.validate_reservation(reservation, &receipt)?;
                if receipt.phase == WorkerReservationPhase::Reserved {
                    match peer
                        .client
                        .request(WorkerRpcRequest::CommitReservedSession(worker_token))
                    {
                        Ok(WorkerRpcResponse::SessionReservation(receipt)) => receipt,
                        _ => return Err(unavailable()),
                    }
                } else {
                    receipt
                }
            }
            _ => return Err(unavailable()),
        };
        if self.release_terminal_reservation(&admission, &receipt)? {
            return Ok(None);
        }
        self.commit_fleet_ready(&admission, &receipt)?;
        let current = self
            .actions
            .get_session_admission(admission.request().key())
            .map_err(action_coordination_api_error)?
            .ok_or_else(unavailable)?;
        self.publish_fleet_session(&current, body).map(Some)
    }

    fn commit_fleet_ready(
        &self,
        admission: &GatewaySessionAdmissionSnapshot,
        receipt: &WorkerReservationReceipt,
    ) -> Result<(), ApiError> {
        let reservation = admission.reservation().ok_or_else(unavailable)?;
        self.validate_reservation(reservation, receipt)?;
        if receipt.phase != WorkerReservationPhase::Active {
            return Err(unavailable());
        }
        let created = receipt.session.as_ref().ok_or_else(unavailable)?;
        let worker_request = &receipt.token.request.request;
        let fence = reservation.directory_fence();
        if created.backend != worker_request.options.backend.unwrap_or_default()
            || created.operation_id != *admission.request().key().operation_id()
            || created.tenant_id != *admission.request().key().tenant_id()
            || created.worker_epoch != fence.worker_epoch()
            || created.placement_version != fence.placement_version()
            || created.session_incarnation != fence.session_incarnation()
            || !worker_request
                .requested_isolation
                .satisfied_by(created.effective_isolation)
            || match (
                &worker_request.options.checkpoint_ref,
                &created.restored_checkpoint,
            ) {
                (None, None) => false,
                (Some(expected), Some(actual)) => {
                    expected != &actual.checkpoint_ref
                        || actual.source_session_id == created.session_id
                }
                _ => true,
            }
        {
            return Err(mismatched());
        }
        let fleet = self.fleet.as_ref().ok_or_else(unavailable)?;
        let peer = fleet
            .inventory
            .peers
            .get(fence.worker_id())
            .ok_or_else(unavailable)?;
        self.observe_capacity(peer, &receipt.capacity)?;
        let proof = GatewaySessionWorkerReadyProof {
            backend: created.backend,
            reservation: reservation.clone(),
            entry: DirectoryEntry::new(
                DirectoryKey::new(created.tenant_id.clone(), created.session_id.clone()),
                fence.clone(),
                peer.endpoint.clone(),
            )
            .map_err(|_| mismatched())?,
            primary_page_id: created.primary_page_id.clone(),
            effective_isolation: isolation(created.effective_isolation),
            remaining_ownership_ttl_millis: receipt
                .session_lease_remaining_millis
                .ok_or_else(unavailable)?,
            capacity_revision: receipt.capacity.capacity_revision,
            debit_sequence: receipt.token.debit_sequence,
            restored_checkpoint: created
                .restored_checkpoint
                .as_ref()
                .map(|restored| {
                    browserd_coordination::GatewaySessionRestoredCheckpoint::new(
                        restored.checkpoint_ref.clone(),
                        restored.source_session_id.clone(),
                    )
                })
                .transpose()
                .map_err(action_coordination_api_error)?,
        };
        match self.actions.commit_session_placement(admission, proof) {
            Ok(_) => {}
            Err(GatewayActionCoordinationError::SessionActivationExpired) => {
                // This exact provider decision is irreversible: its original activation deadline
                // has elapsed. Close only the positively created session on its original worker.
                let current = self
                    .actions
                    .get_session_admission(admission.request().key())
                    .map_err(action_coordination_api_error)?
                    .ok_or_else(unavailable)?;
                if current.state() != GatewaySessionAdmissionState::CommitArmed
                    || current.reservation() != Some(reservation)
                {
                    return Err(unavailable());
                }
                let fence = WorkerSessionFence {
                    tenant_id: created.tenant_id.clone(),
                    session_id: created.session_id.clone(),
                    worker_epoch: created.worker_epoch,
                    placement_version: created.placement_version,
                    session_incarnation: created.session_incarnation,
                };
                let closed = peer
                    .client
                    .request(WorkerRpcRequest::CloseSession {
                        fence: fence.clone(),
                        now_unix_millis: current_unix_millis()?,
                    })
                    .map_err(worker_api_error)?;
                if !matches!(closed, WorkerRpcResponse::SessionClosed(ref c) if c.fence == fence && matches!(c.lifecycle, WorkerSessionLifecycle::Closed | WorkerSessionLifecycle::Failed))
                {
                    return Err(unavailable());
                }
                let inspected = peer
                    .client
                    .request(WorkerRpcRequest::InspectSessionReservation(
                        receipt.token.clone(),
                    ))
                    .map_err(worker_api_error)?;
                let WorkerRpcResponse::SessionReservation(cleaned) = inspected else {
                    return Err(unavailable());
                };
                if !self.release_terminal_reservation(&current, &cleaned)? {
                    return Err(unavailable());
                }
                return Err(ApiError::invalid_request(
                    "fleet activation expired and exact session was disposed",
                ));
            }
            Err(error) => return Err(action_coordination_api_error(error)),
        }
        Ok(())
    }

    fn release_terminal_reservation(
        &self,
        admission: &GatewaySessionAdmissionSnapshot,
        receipt: &WorkerReservationReceipt,
    ) -> Result<bool, ApiError> {
        if !matches!(
            receipt.phase,
            WorkerReservationPhase::Cancelled
                | WorkerReservationPhase::Expired
                | WorkerReservationPhase::Released
        ) {
            return Ok(false);
        }
        let reservation = admission.reservation().ok_or_else(unavailable)?;
        self.validate_reservation(reservation, receipt)?;
        let reservation = reservation
            .with_cleanup_identity(
                receipt.token.worker_reservation_nonce.clone(),
                receipt.token.debit_sequence,
                receipt.capacity.capacity_revision,
            )
            .map_err(action_coordination_api_error)?;
        let proof = if matches!(
            receipt.phase,
            WorkerReservationPhase::Cancelled | WorkerReservationPhase::Expired
        ) {
            if receipt.session.is_some() || receipt.disposed_session.is_some() {
                return Err(mismatched());
            }
            GatewaySessionCleanupProof::NoEffectCancelled {
                reservation: reservation.clone(),
                capacity_revision: receipt.capacity.capacity_revision,
            }
        } else {
            let fence = match (&receipt.session, &receipt.disposed_session) {
                (Some(c), None) => WorkerSessionFence {
                    tenant_id: c.tenant_id.clone(),
                    session_id: c.session_id.clone(),
                    worker_epoch: c.worker_epoch,
                    placement_version: c.placement_version,
                    session_incarnation: c.session_incarnation,
                },
                (None, Some(fence)) => fence.clone(),
                _ => return Err(mismatched()),
            };
            let expected = reservation.directory_fence();
            if fence.tenant_id != *admission.request().key().tenant_id()
                || fence.worker_epoch != expected.worker_epoch()
                || fence.placement_version != expected.placement_version()
                || fence.session_incarnation != expected.session_incarnation()
            {
                return Err(mismatched());
            }
            let peer = self
                .fleet
                .as_ref()
                .ok_or_else(unavailable)?
                .inventory
                .peers
                .get(expected.worker_id())
                .ok_or_else(unavailable)?;
            GatewaySessionCleanupProof::ContextDisposed {
                reservation: reservation.clone(),
                entry: DirectoryEntry::new(
                    DirectoryKey::new(fence.tenant_id, fence.session_id),
                    expected.clone(),
                    peer.endpoint.clone(),
                )
                .map_err(|_| mismatched())?,
                capacity_revision: receipt.capacity.capacity_revision,
            }
        };
        self.actions
            .release_session_reservation(admission, proof)
            .map_err(action_coordination_api_error)?;
        // Only an exact, positive worker reply retires the durable cleanup obligation.
        // The independent maintenance pass retries after a lost reply or gateway restart.
        let _ = self.deliver_cleanup_ack(&reservation);
        Ok(true)
    }

    fn deliver_cleanup_ack(&self, reservation: &GatewaySessionReservation) -> Result<(), ApiError> {
        let peer = self
            .fleet
            .as_ref()
            .and_then(|fleet| fleet.inventory.peers.get(reservation.worker().worker_id()))
            .ok_or_else(unavailable)?;
        let identity = browserd_worker::WorkerReservationCleanupIdentity {
            tenant_id: reservation.key().tenant_id().clone(),
            operation_id: reservation.key().operation_id().clone(),
            worker_id: reservation.worker().worker_id().clone(),
            worker_epoch: reservation.worker().worker_epoch(),
            boot_nonce: reservation.worker().boot_id().clone(),
            reservation_id: reservation.reservation_id().clone(),
            worker_reservation_nonce: reservation
                .worker_reservation_nonce()
                .ok_or_else(unavailable)?
                .clone(),
            debit_sequence: reservation
                .worker_debit_sequence()
                .ok_or_else(unavailable)?,
        };
        let reply = peer
            .client
            .request(WorkerRpcRequest::AckSessionCleanup(identity.clone()))
            .map_err(worker_api_error)?;
        if !matches!(reply,WorkerRpcResponse::SessionCleanupAcknowledged(observed) if observed==identity)
        {
            return Err(mismatched());
        }
        self.actions
            .ack_session_cleanup(reservation)
            .map_err(action_coordination_api_error)
    }

    fn create_projection_confirmed(
        fleet: &GatewayFleet<C>,
        admission: &GatewaySessionAdmissionSnapshot,
    ) -> bool {
        let Some(placement) = admission.placement() else {
            return false;
        };
        let key = admission.request().key();
        fleet
            .creates
            .get(key.tenant_id(), key.operation_id())
            .is_ok_and(|op| {
                op.is_some_and(|op| {
                    op.state() == browserd_core::CreateOperationState::Succeeded
                        && op.request_hash().as_bytes()
                            == admission.request().canonical_request_hash()
                        && op.result().is_some_and(|result| {
                            result.session_id() == placement.entry().key().session_id()
                        })
                })
            })
    }

    /// Cleanup RPCs have a separate cursor and timer so unavailable historical workers
    /// cannot hold up renewal of active leases.
    pub fn maintain_fleet_cleanup(&self, limit: usize) -> Result<usize, ApiError> {
        let Some(fleet) = &self.fleet else {
            return Ok(0);
        };
        let page = {
            let mut cursor = fleet.cleanup_cursor.lock().map_err(|_| unavailable())?;
            let page = self
                .actions
                .scan_session_admissions(cursor.clone(), limit)
                .map_err(action_coordination_api_error)?;
            *cursor = page.next_cursor().clone();
            page
        };
        let mut failed = 0;
        for admission in page.admissions() {
            if admission.pending_create_projection()
                && Self::create_projection_confirmed(fleet, admission)
                && self
                    .actions
                    .ack_session_create_projection(admission)
                    .is_err()
            {
                failed += 1;
            }
            for reservation in admission.pending_cleanup() {
                if self.deliver_cleanup_ack(reservation).is_err() {
                    failed += 1;
                }
            }
        }
        Ok(failed)
    }

    pub(crate) fn list_fleet_sessions(
        &self,
        tenant: &TenantId,
        query: &browserd_api::SessionListQuery,
    ) -> Result<browserd_api::SessionListPage, ApiError> {
        let fleet = self.fleet.as_ref().ok_or_else(unavailable)?;
        let cursor = query.cursor_for(tenant)?;
        let page = self
            .actions
            .scan_session_admissions(
                GatewaySessionAdmissionCursor::directory(
                    tenant.clone(),
                    cursor.after().cloned(),
                    cursor.ceiling().cloned(),
                ),
                64,
            )
            .map_err(action_coordination_api_error)?;
        let mut resources = Vec::with_capacity(page.admissions().len());
        for admission in page.admissions() {
            let key = admission.request().key();
            if key.tenant_id() != tenant {
                return Err(mismatched());
            }
            let mut resource = if let Some((backend, requested, metadata)) =
                admission.request().directory()
            {
                Self::fleet_session_resource(
                    admission,
                    backend,
                    public_isolation(requested),
                    metadata.clone(),
                )?
            } else {
                // Legacy admissions predate the listing projection.
                let op = fleet
                    .creates
                    .get(tenant, key.operation_id())
                    .map_err(|_| unavailable())?
                    .ok_or_else(unavailable)?;
                if op.request_hash().as_bytes() != admission.request().canonical_request_hash() {
                    return Err(mismatched());
                }
                let body = SessionCreateRequest::from_admitted_intent(op.intent())?;
                Self::fleet_session_resource(
                    admission,
                    body.backend.unwrap_or_default(),
                    body.isolation.into(),
                    body.metadata,
                )?
            };
            resource.lifecycle = match admission.state() {
                GatewaySessionAdmissionState::Active => SessionLifecycle::Ready,
                GatewaySessionAdmissionState::Closing => SessionLifecycle::Closing,
                GatewaySessionAdmissionState::Released => SessionLifecycle::Closed,
                _ => return Err(mismatched()),
            };
            resources.push(resource);
        }
        browserd_api::SessionListPage::from_bounded_resources(
            tenant,
            query,
            resources,
            page.next_cursor().directory_ceiling().cloned(),
            !page.is_complete(),
        )
    }

    fn fleet_session_resource(
        admission: &GatewaySessionAdmissionSnapshot,
        backend: browserd_core::SessionBackend,
        requested_isolation: IsolationProfile,
        mut metadata: BTreeMap<String, String>,
    ) -> Result<SessionResource, ApiError> {
        let placement = admission.placement().ok_or_else(unavailable)?;
        let proof = admission.ready_proof().ok_or_else(unavailable)?;
        if proof.backend != backend {
            return Err(mismatched());
        }
        metadata.remove("restored_from_checkpoint");
        metadata.remove("recovered_from_session");
        if let Some(restored) = &proof.restored_checkpoint {
            metadata.insert(
                "restored_from_checkpoint".to_owned(),
                restored.checkpoint_ref().to_owned(),
            );
            metadata.insert(
                "recovered_from_session".to_owned(),
                restored.source_session_id().to_string(),
            );
        }
        let resource = SessionResource {
            reconciliation_action_id: None,
            backend: proof.backend,
            id: placement.entry().key().session_id().clone(),
            lifecycle: SessionLifecycle::Ready,
            incarnation: placement.entry().fence().session_incarnation(),
            requested_isolation,
            effective_isolation: public_isolation(proof.effective_isolation),
            metadata,
        };
        Ok(resource)
    }

    fn publish_fleet_session(
        &self,
        admission: &GatewaySessionAdmissionSnapshot,
        body: &SessionCreateRequest,
    ) -> Result<SessionResource, ApiError> {
        let placement = admission.placement().ok_or_else(unavailable)?;
        let resource = Self::fleet_session_resource(
            admission,
            body.backend.unwrap_or_default(),
            body.isolation.into(),
            body.metadata.clone(),
        )?;
        let directory = placement.entry().fence();
        let fence = WorkerSessionFence {
            tenant_id: admission.request().key().tenant_id().clone(),
            session_id: resource.id.clone(),
            worker_epoch: directory.worker_epoch(),
            placement_version: directory.placement_version(),
            session_incarnation: directory.session_incarnation(),
        };
        let action_placement = placement
            .authority()
            .action_placement()
            .map_err(action_coordination_api_error)?;
        let key = (fence.tenant_id.clone(), fence.session_id.clone());
        let mut sessions = self.sessions.lock().map_err(|_| unavailable())?;
        if let Some(existing) = sessions.get(&key) {
            if existing.fence != fence
                || existing.action_placement != action_placement
                || existing.resource.backend != resource.backend
            {
                return Err(mismatched());
            }
        } else {
            if sessions.len() >= 16_384 {
                return Err(ApiError::new(
                    ErrorCode::GlobalCapacityExceeded,
                    "session cache is full",
                ));
            }
            sessions.insert(
                key,
                GatewaySessionRecord {
                    fence,
                    action_placement,
                    resource: resource.clone(),
                    admission_lane: Arc::new(SessionAdmissionLane::default()),
                    retired_at: None,
                },
            );
        }
        let catalog_resource = sessions
            .get(&(
                admission.request().key().tenant_id().clone(),
                resource.id.clone(),
            ))
            .ok_or_else(unavailable)?
            .resource
            .clone();
        drop(sessions);
        self.catalog.upsert(
            admission.request().key().tenant_id().clone(),
            catalog_resource,
            Utc::now(),
        )?;
        Ok(resource)
    }

    pub(crate) fn fleet_session_record(
        &self,
        tenant: &TenantId,
        session: &SessionId,
    ) -> Result<GatewaySessionRecord, ApiError> {
        let authority = self
            .placement_authority(tenant, session)?
            .ok_or_else(unavailable)?;
        if let Some(record) = self
            .sessions
            .lock()
            .map_err(|_| unavailable())?
            .get(&(tenant.clone(), session.clone()))
            .cloned()
        {
            if record.action_placement
                != authority
                    .authority()
                    .action_placement()
                    .map_err(action_coordination_api_error)?
            {
                return Err(mismatched());
            }
            return Ok(record);
        }
        let admission = self
            .actions
            .get_session_admission(authority.admission_key())
            .map_err(action_coordination_api_error)?
            .ok_or_else(unavailable)?;
        let fleet = self.fleet.as_ref().ok_or_else(unavailable)?;
        let operation = fleet
            .creates
            .get(tenant, authority.admission_key().operation_id())
            .map_err(|_| unavailable())?
            .ok_or_else(unavailable)?;
        let body: SessionCreateRequest =
            SessionCreateRequest::from_admitted_intent(operation.intent())?;
        let d = authority.entry().fence();
        let fence = WorkerSessionFence {
            tenant_id: tenant.clone(),
            session_id: session.clone(),
            worker_epoch: d.worker_epoch(),
            placement_version: d.placement_version(),
            session_incarnation: d.session_incarnation(),
        };
        let response = self
            .client_for_fence(&fence)?
            .request(WorkerRpcRequest::GetSession {
                fence: fence.clone(),
            })
            .map_err(worker_api_error)?;
        let WorkerRpcResponse::Session(receipt) = response else {
            return Err(unavailable());
        };
        if receipt.fence != fence || receipt.backend != body.backend.unwrap_or_default() {
            return Err(mismatched());
        }
        if receipt.lifecycle == WorkerSessionLifecycle::Ready {
            self.actions
                .validate_session_authority(authority.authority())
                .map_err(action_coordination_api_error)?;
        }
        self.publish_fleet_session(&admission, &body)?;
        let mut sessions = self.sessions.lock().map_err(|_| unavailable())?;
        let record = sessions
            .get_mut(&(tenant.clone(), session.clone()))
            .ok_or_else(unavailable)?;
        record.resource.lifecycle = match receipt.lifecycle {
            WorkerSessionLifecycle::Creating => SessionLifecycle::Creating,
            WorkerSessionLifecycle::Ready => SessionLifecycle::Ready,
            WorkerSessionLifecycle::Closing => SessionLifecycle::Closing,
            WorkerSessionLifecycle::Closed => SessionLifecycle::Closed,
            WorkerSessionLifecycle::Failed => SessionLifecycle::Failed,
        };
        let record = record.clone();
        drop(sessions);
        self.catalog
            .upsert(tenant.clone(), record.resource.clone(), Utc::now())?;
        Ok(record)
    }

    pub(crate) fn ack_fleet_projection(
        &self,
        tenant: &TenantId,
        operation: &browserd_core::OperationId,
        session: &SessionId,
    ) -> Result<(), ApiError> {
        let admission = self
            .actions
            .get_session_admission(&GatewaySessionAdmissionKey::new(
                tenant.clone(),
                operation.clone(),
            ))
            .map_err(action_coordination_api_error)?
            .ok_or_else(unavailable)?;
        if admission
            .placement()
            .is_none_or(|placement| placement.entry().key().session_id() != session)
        {
            return Err(mismatched());
        }
        self.actions
            .ack_session_create_projection(&admission)
            .map_err(action_coordination_api_error)?;
        Ok(())
    }

    pub(super) fn renew_fleet_authority(
        &self,
        authority: &GatewaySessionPlacementAuthority,
    ) -> Result<(GatewaySessionPlacementAuthority, bool), ApiError> {
        if authority.status() != GatewaySessionPlacementStatus::Ready {
            return Err(unavailable());
        }
        let fleet = self.fleet.as_ref().ok_or_else(unavailable)?;
        let key = (
            authority.entry().key().tenant_id().clone(),
            authority.entry().key().session_id().clone(),
        );
        let started = std::time::Instant::now();
        // Only reuse a locally timed, committed renewal for this exact revision. This
        // window starts before the provider anchors its TTL and never trusts wall clocks.
        let recent = authority.renewal().is_none()
            && fleet
                .recent_renewals
                .lock()
                .map_err(|_| unavailable())?
                .get(&key)
                .is_some_and(|last| {
                    last.revision == authority.lease_revision()
                        && last.started.elapsed() < PLACEMENT_TTL / 2
                });
        if recent {
            self.actions
                .validate_session_authority(authority.authority())
                .map_err(action_coordination_api_error)?;
            return Ok((authority.clone(), false));
        }
        let admission = self
            .actions
            .get_session_admission(authority.admission_key())
            .map_err(action_coordination_api_error)?
            .ok_or_else(unavailable)?;
        let reservation = admission.reservation().ok_or_else(unavailable)?;
        let token = self.reservation_token(reservation)?;
        let intent = match authority.renewal() {
            Some(intent) => intent.clone(),
            None => self
                .actions
                .begin_session_renewal(authority, LeaseId::new(), PLACEMENT_TTL)
                .map_err(action_coordination_api_error)?,
        };
        let peer = fleet
            .inventory
            .peers
            .get(reservation.worker().worker_id())
            .ok_or_else(unavailable)?;
        let response = peer
            .client
            .request(WorkerRpcRequest::RenewReservedSession {
                token: token.clone(),
                renewal_nonce: intent.renewal_nonce().clone(),
                expected_lease_revision: intent.expected_lease_revision(),
                requested_ttl_millis: intent.requested_ttl_millis(),
            })
            .map_err(worker_api_error)?;
        let WorkerRpcResponse::ReservedSessionRenewed(receipt) = response else {
            return Err(unavailable());
        };
        let receipt = *receipt;
        let fence = authority.entry().fence();
        if receipt.token != token
            || receipt.renewal_nonce != *intent.renewal_nonce()
            || receipt.expected_lease_revision != intent.expected_lease_revision()
            || receipt.session.fence.tenant_id != *authority.entry().key().tenant_id()
            || receipt.session.fence.session_id != *authority.entry().key().session_id()
            || receipt.session.fence.worker_epoch != fence.worker_epoch()
            || receipt.session.fence.placement_version != fence.placement_version()
            || receipt.session.fence.session_incarnation != fence.session_incarnation()
            || receipt.session.lifecycle != WorkerSessionLifecycle::Ready
        {
            return Err(mismatched());
        }
        let renewed = self
            .actions
            .finish_session_renewal(
                &intent,
                GatewaySessionWorkerRenewalProof {
                    authority: authority.authority().clone(),
                    worker: reservation.worker().clone(),
                    renewal_nonce: receipt.renewal_nonce,
                    granted_ttl_millis: receipt.granted_ttl_millis,
                },
            )
            .map_err(action_coordination_api_error)?;
        if authority.renewal().is_none() {
            let mut recent = fleet.recent_renewals.lock().map_err(|_| unavailable())?;
            if recent.len() >= fleet.inventory.config.limits().namespace_live() {
                recent.retain(|_, value| value.started.elapsed() < PLACEMENT_TTL / 2);
            }
            if recent.len() < fleet.inventory.config.limits().namespace_live()
                || recent.contains_key(&key)
            {
                recent.insert(
                    key,
                    RecentRenewal {
                        revision: renewed.lease_revision(),
                        started,
                    },
                );
            }
        }
        Ok((renewed, true))
    }

    pub(crate) fn begin_fleet_close(
        &self,
        tenant: &TenantId,
        session: &SessionId,
    ) -> Result<(), ApiError> {
        let authority = self
            .placement_authority(tenant, session)?
            .ok_or_else(unavailable)?;
        if authority.status() == GatewaySessionPlacementStatus::Ready {
            // A second gateway can list a placement before the creator commits its
            // result. Closing it now could strand a failed create and its projection.
            let admission = self
                .actions
                .get_session_admission(authority.admission_key())
                .map_err(action_coordination_api_error)?
                .ok_or_else(unavailable)?;
            if admission.pending_create_projection() {
                let fleet = self.fleet.as_ref().ok_or_else(unavailable)?;
                if !Self::create_projection_confirmed(fleet, &admission) {
                    return Err(unavailable());
                }
                self.actions
                    .ack_session_create_projection(&admission)
                    .map_err(action_coordination_api_error)?;
            }
            self.actions
                .begin_session_close(&authority)
                .map_err(action_coordination_api_error)?;
        }
        Ok(())
    }

    pub(crate) fn finish_fleet_close(
        &self,
        tenant: &TenantId,
        session: &SessionId,
    ) -> Result<(), ApiError> {
        let authority = self
            .placement_authority(tenant, session)?
            .ok_or_else(unavailable)?;
        let admission = self
            .actions
            .get_session_admission(authority.admission_key())
            .map_err(action_coordination_api_error)?
            .ok_or_else(unavailable)?;
        if admission.state() == GatewaySessionAdmissionState::Released {
            for reservation in admission.pending_cleanup() {
                self.deliver_cleanup_ack(reservation)?;
            }
            return Ok(());
        }
        let reservation = admission.reservation().ok_or_else(unavailable)?;
        let token = self.reservation_token(reservation)?;
        let response = self
            .client_for_placement(
                &authority
                    .authority()
                    .action_placement()
                    .map_err(action_coordination_api_error)?,
            )?
            .request(WorkerRpcRequest::InspectSessionReservation(token))
            .map_err(worker_api_error)?;
        let WorkerRpcResponse::SessionReservation(receipt) = response else {
            return Err(unavailable());
        };
        self.validate_reservation(reservation, &receipt)?;
        if receipt.phase != WorkerReservationPhase::Released
            || receipt.session.as_ref().is_none_or(|created| {
                created.session_id != *session
                    || created.tenant_id != *tenant
                    || created.worker_epoch != authority.entry().fence().worker_epoch()
                    || created.placement_version != authority.entry().fence().placement_version()
                    || created.session_incarnation
                        != authority.entry().fence().session_incarnation()
            })
        {
            return Err(unavailable());
        }
        if !self.release_terminal_reservation(&admission, &receipt)? {
            return Err(unavailable());
        }
        Ok(())
    }

    pub fn fleet_schedule_requested(&self) -> bool {
        self.fleet
            .as_ref()
            .is_some_and(|fleet| fleet.scheduler_rounds.load(Ordering::Acquire) > 0)
    }

    /// One bounded scheduling pass. Only the provider selects and charges a reservation.
    pub fn schedule_fleet_creates(&self, limit: usize) -> Result<usize, ApiError> {
        if !(1..=64).contains(&limit) {
            return Err(ApiError::invalid_request("invalid fleet scheduling limit"));
        }
        let Some(fleet) = &self.fleet else {
            return Ok(0);
        };
        if self.fleet_ready_workers()? == 0 {
            return Ok(0);
        }
        let mut assigned = 0;
        for _ in 0..limit {
            let _ = fleet
                .scheduler_rounds
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1));
            if self
                .actions
                .reserve_next_session(RESERVATION_TTL)
                .map_err(action_coordination_api_error)?
                .is_some()
            {
                assigned += 1;
            } else if assigned != 0 {
                break;
            }
        }
        Ok(assigned)
    }

    pub fn fleet_ready_workers(&self) -> Result<usize, ApiError> {
        let Some(fleet) = &self.fleet else {
            return Ok(0);
        };
        let mut observations = fleet.observations.lock().map_err(|_| unavailable())?;
        observations
            .ready
            .retain(|_, at| at.elapsed() < OBSERVATION_TTL);
        Ok(observations.ready.len())
    }

    fn observe_fleet_workers(&self, limit: usize) -> Result<usize, ApiError> {
        let fleet = self.fleet.as_ref().ok_or_else(unavailable)?;
        let peers: Vec<_> = fleet.inventory.peers.values().collect();
        let selected = {
            let mut observations = fleet.observations.lock().map_err(|_| unavailable())?;
            let mut selected = Vec::new();
            for _ in 0..limit.min(peers.len()).min(32) {
                let peer = peers[observations.cursor];
                observations.cursor = (observations.cursor + 1) % peers.len();
                if observations.in_flight.insert(peer.worker_id.clone()) {
                    selected.push(peer);
                }
            }
            selected
        };
        for peer in selected {
            let started = std::time::Instant::now();
            let ready = self.capacity_status(peer).is_ok_and(|receipt| {
                started.elapsed() < OBSERVATION_TTL
                    && self.observe_capacity(peer, &receipt).is_ok()
                    && receipt.ready
                    && !receipt.draining
            });
            let mut observations = fleet.observations.lock().map_err(|_| unavailable())?;
            observations.in_flight.remove(&peer.worker_id);
            if ready {
                observations.ready.insert(peer.worker_id.clone(), started);
            } else {
                observations.ready.remove(&peer.worker_id);
            }
        }
        self.fleet_ready_workers()
    }

    /// A bounded lease pass runs independently of create scheduling and worker readiness.
    /// Provider cursors move over every examined record, including unavailable or closing rows.
    pub fn maintain_fleet_leases(&self, limit: usize) -> Result<GatewayFleetPass, ApiError> {
        let result = self.fleet_lease_pass(limit);
        if let Some(health) = &self.progress {
            health.record_fleet(result.as_ref().ok().copied());
        }
        result
    }

    fn fleet_lease_pass(&self, limit: usize) -> Result<GatewayFleetPass, ApiError> {
        if !(1..=64).contains(&limit) {
            return Err(ApiError::invalid_request("invalid fleet pass limit"));
        }
        let Some(fleet) = &self.fleet else {
            return Ok(GatewayFleetPass::default());
        };
        if fleet
            .running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Ok(GatewayFleetPass::default());
        }
        struct Reset<'a>(&'a AtomicBool);
        impl Drop for Reset<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _running = Reset(&fleet.running);
        let mut cursor = fleet.cursor.lock().map_err(|_| unavailable())?;
        let page = self
            .actions
            .scan_session_admissions(cursor.clone(), limit)
            .map_err(action_coordination_api_error)?;
        let mut report = GatewayFleetPass {
            admissions_examined: page.examined(),
            ..GatewayFleetPass::default()
        };
        for admission in page.admissions() {
            if let Some(placement) = admission.placement() {
                if admission.state() == GatewaySessionAdmissionState::Active
                    && placement.status() == GatewaySessionPlacementStatus::Ready
                {
                    report.leases_checked += 1;
                    if placement
                        .expires_at_millis()
                        .saturating_sub(current_unix_millis()?)
                        <= 6_000
                    {
                        report.leases_expiring += 1;
                    }
                    match self.renew_fleet_authority(placement) {
                        Ok((_, true)) => report.leases_renewed += 1,
                        Ok((_, false)) => report.leases_coalesced += 1,
                        Err(_) => report.leases_failed += 1,
                    }
                }
                if admission.state() == GatewaySessionAdmissionState::Closing {
                    report.closes_attempted += 1;
                    let d = placement.entry().fence();
                    let fence = WorkerSessionFence {
                        tenant_id: placement.entry().key().tenant_id().clone(),
                        session_id: placement.entry().key().session_id().clone(),
                        worker_epoch: d.worker_epoch(),
                        placement_version: d.placement_version(),
                        session_incarnation: d.session_incarnation(),
                    };
                    // Close is an exact, idempotent cleanup command; no create/action is replayed.
                    let reply = self.request_worker(WorkerRpcRequest::CloseSession {
                        fence,
                        now_unix_millis: current_unix_millis()?,
                    });
                    let closed = self.finish_fleet_close(
                        placement.entry().key().tenant_id(),
                        placement.entry().key().session_id(),
                    );
                    if closed.is_err() || !matches!(reply, Ok(WorkerRpcResponse::SessionClosed(_)))
                    {
                        report.closes_failed += 1;
                    }
                }
            }
        }
        *cursor = page.next_cursor().clone();
        Ok(report)
    }

    pub fn refresh_fleet_workers(&self, limit: usize) -> Result<usize, ApiError> {
        if self.fleet.is_none() {
            return Ok(0);
        }
        self.observe_fleet_workers(limit)
    }
}

pub(crate) fn worker_create_request(
    operation_id: browserd_core::OperationId,
    tenant_id: TenantId,
    idempotency_key: String,
    expected_worker_epoch: u64,
    placement_version: u64,
    now_unix_millis: u64,
    request: &SessionCreateRequest,
) -> WorkerCreateSessionRequest {
    let requested_isolation = match request.isolation {
        IsolationRequest::SharedContext => WorkerIsolationProfile::SharedContext,
        IsolationRequest::TenantDedicatedShard => WorkerIsolationProfile::TenantDedicatedShard,
        IsolationRequest::DedicatedProcess => WorkerIsolationProfile::DedicatedProcess,
        IsolationRequest::DedicatedWorker => WorkerIsolationProfile::DedicatedWorker,
    };
    let options = WorkerSessionOptionsV1 {
        backend: request.backend,
        workload_class_hint: request.workload_class_hint.clone(),
        viewport: WorkerViewport {
            width: request.viewport.width,
            height: request.viewport.height,
            device_scale_factor: request.viewport.device_scale_factor,
        },
        locale: request.locale.clone(),
        timezone: request.timezone.clone(),
        user_agent: request.user_agent.clone(),
        network_policy_id: request.network_policy_id.clone(),
        network_class: request.network_class.clone(),
        checkpoint_ref: request.checkpoint_ref.clone(),
        dialog_policy: request.dialog_policy.clone(),
        feature_profile: request.feature_profile.clone(),
        ttl_seconds: request.ttl_seconds,
        idle_timeout_seconds: request.idle_timeout_seconds,
        metadata: request.metadata.clone(),
    };
    // Caller idempotency commits the submitted body. The worker commits the options
    // actually dispatched, including a backend elected from an omitted client field.
    WorkerCreateSessionRequest {
        operation_id,
        tenant_id,
        idempotency_key,
        canonical_request_hash: options.canonical_request_hash(requested_isolation),
        expected_worker_epoch,
        placement_version,
        session_incarnation: 1,
        requested_isolation,
        options_version: WorkerSessionOptionsV1::wire_version(options.backend),
        options,
        now_unix_millis,
    }
}
