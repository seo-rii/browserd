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
}

/// Session settings the pinned Kitesurf engine can apply during creation.
pub struct KitesurfSessionOptions<'a> {
    pub width: u32,
    pub height: u32,
    pub device_scale_factor: u32,
    pub locale: &'a str,
    pub timezone: &'a str,
    pub user_agent: Option<&'a str>,
    pub checkpoint_ref: Option<&'a str>,
    pub feature_profile: &'a str,
    pub dialog_policy: &'a str,
    pub network_class: &'a str,
    pub network_policy_id: &'a str,
}

impl KitesurfSessionOptions<'_> {
    #[must_use]
    pub fn supported(&self) -> bool {
        // Kitesurf clamps oversized viewports and its DOM devicePixelRatio is fixed at one.
        (16..=2560).contains(&self.width)
            && (16..=2560).contains(&self.height)
            && u64::from(self.width) * u64::from(self.height) <= 2560 * 1440
            && self.device_scale_factor == 1
            && matches!(
                (self.locale, self.timezone),
                ("en-US", "UTC") | ("ko-KR", "Asia/Seoul")
            )
            && self.user_agent.is_none()
            && self.checkpoint_ref.is_none()
            && self.feature_profile == "standard"
            && self.dialog_policy == "auto_dismiss"
            && self.network_class == "public"
            && self.network_policy_id == "public-web-default"
    }
}

mod error;
mod identifiers;
pub mod input;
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
