//! Immutable, private worker admission policy tied to the executed artifact and egress policy.
use browserd_chromium::ChromiumArtifactIdentity;
use browserd_core::WorkerId;
use browserd_sandbox::EgressPolicyBinding;
use browserd_worker::{
    ResourceVector, WorkerAdmissionBudget, WorkerAdmissionPolicy, WorkerTenantAssignment,
};
use serde::Deserialize;
use std::path::Path;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FilePolicy<A> {
    version: u16,
    artifact_identity: A,
    egress_policy_profile: String,
    egress_policy_digest: [u8; 32],
    compatibility_digest: [u8; 32],
    capacity: ResourceVector,
    budgets: Vec<WorkerAdmissionBudget>,
    max_retained_tokens: usize,
    exclusive_assignment: Option<WorkerTenantAssignment>,
}

pub fn load_worker_admission_policy(
    path: &Path,
    worker_id: &WorkerId,
    artifact: &ChromiumArtifactIdentity,
    egress: &EgressPolicyBinding,
) -> Result<WorkerAdmissionPolicy, String> {
    let policy: FilePolicy<ChromiumArtifactIdentity> = read_policy(path)?;
    if policy.version != 1 || &policy.artifact_identity != artifact {
        return Err("worker admission policy does not match this Chromium artifact".into());
    }
    policy.admission(worker_id, egress)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KitesurfIdentity {
    backend: browserd_core::SessionBackend,
    engine_revision: String,
}

pub fn load_kitesurf_admission_policy(
    path: &Path,
    worker_id: &WorkerId,
    egress: &EgressPolicyBinding,
) -> Result<WorkerAdmissionPolicy, String> {
    let policy: FilePolicy<KitesurfIdentity> = read_policy(path)?;
    if policy.version != 2
        || policy.artifact_identity.backend != browserd_core::SessionBackend::Kitesurf
        || policy.artifact_identity.engine_revision != browserd_backend_kitesurf::ENGINE_REVISION
        || policy.exclusive_assignment.is_some()
        || policy.budgets.iter().any(|b| {
            !b.isolation
                .satisfied_by(browserd_worker::WorkerIsolationProfile::DedicatedProcess)
        })
    {
        return Err("worker admission policy does not match this Kitesurf worker".into());
    }
    Ok(policy
        .admission(worker_id, egress)?
        .with_only_backend(browserd_core::SessionBackend::Kitesurf))
}

fn read_policy<A: serde::de::DeserializeOwned>(path: &Path) -> Result<FilePolicy<A>, String> {
    let bytes = crate::shared_context_qualification::read_private_policy(path)
        .map_err(|_| "worker admission policy could not be opened".to_owned())?;
    serde_json::from_slice(&bytes).map_err(|_| "invalid worker admission policy".to_owned())
}
impl<A> FilePolicy<A> {
    fn admission(
        self,
        worker_id: &WorkerId,
        egress: &EgressPolicyBinding,
    ) -> Result<WorkerAdmissionPolicy, String> {
        if self.egress_policy_profile != egress.profile()
            || self.egress_policy_digest != *egress.snapshot_digest()
            || self
                .exclusive_assignment
                .as_ref()
                .is_some_and(|a| a.worker_id() != worker_id)
        {
            return Err("worker admission policy does not match this worker".to_owned());
        }
        WorkerAdmissionPolicy::new(
            self.compatibility_digest,
            self.capacity,
            self.budgets,
            self.max_retained_tokens,
            self.exclusive_assignment,
        )
        .map_err(|_| "invalid worker admission capacity or profiles".to_owned())
    }
}
