//! Domain types, state machines, policy primitives, and invariants for browserd.

/// Engine requested by a client or pinned to an admitted session.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionBackend {
    #[default]
    Chromium,
    Kitesurf,
}

impl SessionBackend {
    pub fn deserialize_request<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Self>, D::Error> {
        // An absent field uses the historical request format. A present field must name an engine.
        <Self as serde::Deserialize>::deserialize(deserializer).map(Some)
    }

    pub const fn is_chromium(&self) -> bool {
        matches!(self, Self::Chromium)
    }

    /// Qualification for production session creation. Kitesurf is probe-only at this revision.
    #[must_use]
    pub const fn admits_new_sessions(self) -> bool {
        matches!(self, Self::Chromium)
    }
}

mod error;
mod identifiers;
mod isolation;
mod notifications;
mod placement;
mod prepared;
mod resources;
mod runtime_safety;
mod safety;
mod state;

pub use error::{ErrorCode, ErrorSemantics, ResponseRepresentation, RetryClass};
pub use identifiers::{
    ActionId, ApprovalId, ArtifactId, IdParseError, InvalidWorkerId, LeaseId, OperationId, PageId,
    PrincipalId, SessionId, ShardId, SnapshotId, TenantId, WorkerId,
};
pub use isolation::{IsolationDecision, IsolationEscalation, IsolationPolicy, IsolationProfile};
pub use notifications::{
    MAX_NOTIFICATION_COMMIT_BYTES, MAX_NOTIFICATION_DESCRIPTORS, NotificationAck,
    NotificationActionResolution, NotificationActionState, NotificationApprovalDecision,
    NotificationArtifactState, NotificationCommit, NotificationControlState,
    NotificationDescriptor, NotificationError, NotificationSessionExecutionState,
    NotificationSessionLifecycleState, NotificationSessionScope, NotificationSourceFamily,
    NotificationSourceScope, WorkerNotificationEvent,
};
pub use placement::{
    LeaseConfig, LeaseConfigError, Placement, PlacementFence, PlacementFenceError,
};
pub use prepared::{
    EgressFence, EngineInstance, LaunchGeneration, OwnerFence, PreparedShardLifecycle,
    PreparedShardState, PreparedShardTransition, PreparedShardTransitionError, RouteGeneration,
    SessionIncarnation, ShardFence, TransitionOutcome, WorkerEpoch,
};
pub use resources::{
    ActionLimits, ActionResourceClass, ArtifactLimits, MemoryLimits, MemoryThreshold,
    ResourceRequest, ResourceValidationError, RuntimeLimits, SessionLimits, SnapshotLimits,
    ViewerLimits,
};
pub use runtime_safety::{
    MAX_RUNTIME_SAFETY_FRESHNESS, RuntimeSafetyCache, RuntimeSafetyError, RuntimeSafetyGeneration,
};
pub use safety::{
    MAX_SAFETY_RULES_PER_SET, MAX_SAFETY_SNAPSHOT_BYTES, SafetySwitchError, SafetySwitchMutation,
    SafetySwitchRegistry, SafetySwitchSnapshot, SafetySwitchUpdate, normalize_safety_ip,
};
pub use state::{
    ActionEvent, ActionState, CreateOperationEvent, CreateOperationState, PlacementEvent,
    PlacementState, SessionCommand, SessionExecution, SessionExecutionEvent, SessionLifecycle,
    SessionLifecycleEvent, ShardAdmission, ShardEvent, ShardHealth, ShardLifecycle, ShardState,
    TransitionError,
};
