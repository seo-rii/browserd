use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak, mpsc as std_mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use browserd_cdp::{CdpClient, CdpCommandError, CdpIncoming};
use browserd_chromium::{
    ChromiumArtifactIdentity, ChromiumConnection, ChromiumConnectionConfig,
    ChromiumConnectionError, VerifiedChromiumDriverOwner,
};
use browserd_core::{IsolationProfile, PageId, SessionId, ShardFence, TenantId};
use browserd_sandbox::{
    ChromiumCdpPipes, ChromiumProcessProfile, ContextEgressBinding, ContextEgressReleaseReceipt,
    DedicatedEgressProxyBinding, LaunchSpec, SandboxScratch,
};
use browserd_session::OwnershipFence;
use browserd_targets::{
    BackendNodeId, BootstrapBackend, BootstrapDisposition, BootstrapStage, BootstrapStageFailure,
    DocumentEpoch, NodeBinding, NodeHandle, NodeHandleStore, NodeResolutionContext, PausedTarget,
    SessionIncarnation, ShardTaintReason, SnapshotId, TargetIncarnation, TargetKind, TargetTime,
    UrlRevision,
};
use futures::{StreamExt, stream::FuturesUnordered};
use serde_json::{Map, Value, json};
use tokio::sync::{mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;

use crate::cdp_driver::CdpChromiumDriver;
pub(crate) mod approvals;
pub(crate) use approvals::{ApprovalQuery, ApprovedEffect, ApprovedResult};
mod capture;
mod checkpoints;
mod context_egress;
mod control;
use context_egress::ContextEgressRegistry;
pub use context_egress::OwnerContextPolicy;
mod downloads;
mod frames;
#[cfg(test)]
#[path = "../tests/common/live_chromium.rs"]
mod live_chromium;
mod secrets;
mod uploads;
mod worker_admission;
pub use downloads::{BrowserDownloadCompletion, BrowserDownloadFile};
use worker_admission::{OwnerAdmissionError, OwnerAdmissionTarget, OwnerTargetAdmissions};
pub(crate) mod viewer;
use crate::{
    CdpPipeAcceptor, ProductionTargetManager, SandboxTerminationProof, ShardRuntimeError,
    TargetBootstrapSnapshot, TargetManagerBackend, TargetManagerDrain, TargetManagerEvent,
    TargetManagerIngress, WorkerNavigateWaitUntil, WorkerSessionOptionsV1,
    target_manager::TargetReadiness,
};

const MAX_CDP_IDENTIFIER_BYTES: usize = 1_024;
const MAX_OWNER_COMMAND_CAPACITY: usize = 1_024;
const MAX_CONTEXTS_PER_SHARD: usize = 1_024;
const MAX_PAGES_PER_CONTEXT: usize = 256;
const MAX_CLOSED_PAGE_TOMBSTONES: usize = 4_096;
const MAX_RETIRED_TARGETS: usize = 4_096;
const MAX_NETWORK_REQUESTS: usize = 4_096;
/// Lifecycle waits answer this far ahead of the action deadline so the reply reaches the
/// mailbox before its own deadline expires; a mailbox timeout fails the whole owner closed.
const LIFECYCLE_DEADLINE_RESPONSE_MARGIN: Duration = Duration::from_millis(50);
/// Capacity and lifetime of the per-owner opaque node-handle store.
const NODE_STORE_CAPACITY: usize = 4096;
const NODE_STORE_TTL: Duration = Duration::from_secs(300);
/// Maximum normalized nodes a single snapshot returns before it reports truncation (SPEC §16.5).
const MAX_SNAPSHOT_NODES: usize = 3_000;
/// Per-node string byte cap for snapshot `role`/`name` values (SPEC §16.5).
const MAX_SNAPSHOT_NODE_STRING_BYTES: usize = 4_096;
/// Upper bound on the matches a single `query_all` mints, to bound resolution work.
const MAX_QUERY_ALL_MATCHES: usize = 256;
/// Extracts a bounded, rendered-text view of a resolved node for `get_text`.
const NODE_TEXT_FUNCTION: &str = "function () { const value = this.innerText != null ? this.innerText : (this.textContent || ''); return String(value).slice(0, 60000); }";
/// Collects a curated set of scalar element properties for `get_properties`.
const NODE_PROPERTIES_FUNCTION: &str = "function () { const el = this; const out = {}; for (const key of ['tagName','id','className','name','type','value','checked','disabled','selected','readOnly','multiple','href','src','alt','title','placeholder','ariaLabel','role']) { const v = el[key]; if (v !== undefined && v !== null && typeof v !== 'object' && typeof v !== 'function') out[key] = v; } return out; }";
/// Serializes the full computed style of a resolved node for `get_computed_style`.
const NODE_COMPUTED_STYLE_FUNCTION: &str = "function () { const s = getComputedStyle(this); const out = {}; for (let i = 0; i < s.length; i++) { const p = s[i]; out[p] = s.getPropertyValue(p); } return out; }";
/// Extracts a table's cells into rows of trimmed text for `extract_table`.
const NODE_TABLE_FUNCTION: &str = "function () { const rows = this.rows ? Array.from(this.rows) : Array.from(this.querySelectorAll('tr')); return rows.map(r => Array.from(r.cells && r.cells.length ? r.cells : r.querySelectorAll('td,th')).map(c => (c.innerText != null ? c.innerText : (c.textContent || '')).trim())); }";
/// Focus is restricted to a connected node in the selected frame document.
const NODE_FOCUS_FUNCTION: &str = "function () { const el = this; const doc = el.ownerDocument; if (!el.isConnected || doc !== document || !doc || !doc.defaultView || doc.defaultView !== globalThis || typeof el.focus !== 'function' || el.matches(':disabled')) { return false; } el.focus(); return el.matches(':focus'); }";
/// Blurs a resolved node for `blur`.
const NODE_BLUR_FUNCTION: &str = "function () { const el = this; const doc = el.ownerDocument; if (!el.isConnected || doc !== document || !doc || !doc.defaultView || doc.defaultView !== globalThis) { return false; } el.blur(); return true; }";
/// Sets a checkbox/radio input's checked state for `check`/`uncheck`, firing input/change only on
/// a real change. Applies only to an enabled checkbox or radio input; any other element (or a
/// disabled one) makes no DOM change and returns `false`, which the caller turns into a rejection
/// so a `checked` property is never fabricated on an arbitrary node (BRD-013).
const NODE_SET_CHECKED_FUNCTION: &str = "function (desired) { const el = this; const doc = el.ownerDocument; if (!el.isConnected || doc !== document || !doc || !doc.defaultView || doc.defaultView !== globalThis) { return false; } const type = (el.type || '').toLowerCase(); if ((el.tagName || '').toUpperCase() !== 'INPUT' || (type !== 'checkbox' && type !== 'radio')) { return false; } if (el.disabled || el.matches(':disabled')) { return false; } if (!!el.checked !== desired) { const desc = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'checked'); if (desc && desc.set) { desc.set.call(el, desired); } else { el.checked = desired; } el.dispatchEvent(new Event('input', { bubbles: true })); el.dispatchEvent(new Event('change', { bubbles: true })); } return true; }";
/// Fills a resolved node's value for `fill`. A text-bearing `<input>` or `<textarea>` is set
/// through the native value setter so controlled (React-style) inputs observe the change; a
/// `contenteditable` host has its text replaced. A disabled/readonly target or any other element
/// (e.g. a plain `<div>`) makes no DOM change and returns `false`, so a mis-targeted fill never
/// clobbers unrelated content (BRD-013). The value is never echoed back in the result.
const NODE_FILL_FUNCTION: &str = r#"function (value) {
  const el = this, doc = el.ownerDocument;
  const live = () => el.isConnected && doc === document && doc.defaultView === globalThis;
  if (!live()) return false;
  const tag = (el.tagName || '').toUpperCase();
  if (tag === 'INPUT' || tag === 'TEXTAREA') {
    const blocked = ['checkbox','radio','button','submit','reset','image','file','range','color','hidden'];
    const writable = () => !el.disabled && !el.matches(':disabled') && !el.readOnly &&
      (tag !== 'INPUT' || !blocked.includes((el.type || '').toLowerCase()));
    if (!writable()) return false;
    el.focus();
    if (!live() || !writable()) return false;
    const proto = tag === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    const desc = Object.getOwnPropertyDescriptor(proto, 'value');
    if (desc && desc.set) desc.set.call(el, value); else el.value = value;
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
    return true;
  }
  if (el.isContentEditable) {
    el.focus();
    if (!live() || !el.isContentEditable) return false;
    el.textContent = value;
    el.dispatchEvent(new Event('input', { bubbles: true }));
    return true;
  }
  return false;
}"#;
/// Selects the requested option values in a resolved `<select>` for `select_option`. Applies only
/// to an enabled `<select>`; any other element makes no DOM change and returns `false` (BRD-013).
const NODE_SELECT_FUNCTION: &str = "function (values) { const el = this; const doc = el.ownerDocument; if (!el.isConnected || doc !== document || !doc || !doc.defaultView || doc.defaultView !== globalThis) { return false; } if ((el.tagName || '').toUpperCase() !== 'SELECT') { return false; } if (el.disabled || el.matches(':disabled')) { return false; } const wanted = new Set(values); for (const option of Array.from(el.options || [])) { option.selected = wanted.has(option.value); } el.dispatchEvent(new Event('input', { bubbles: true })); el.dispatchEvent(new Event('change', { bubbles: true })); return true; }";
/// Scrolls a connected frame-document node and requires stable geometry across three animation
/// frames, within a 250 ms ceiling (also bounded by the action deadline). The final viewport
/// point must hit the enabled element or its descendant. The owner maps frame-local coordinates through validated ancestor content quads before input.
const NODE_ACTIONABLE_POINT_FUNCTION: &str = "async function (timeoutMs) { const el = this; const doc = el.ownerDocument; const view = doc && doc.defaultView; const valid = () => el.isConnected && el.ownerDocument === doc && doc === document && view && view === globalThis && typeof el.getBoundingClientRect === 'function' && !el.matches(':disabled'); if (!valid()) { return { ok: false }; } if (el.scrollIntoViewIfNeeded) { el.scrollIntoViewIfNeeded(true); } else if (el.scrollIntoView) { el.scrollIntoView({ block: 'center', inline: 'center' }); } const sample = () => { const r = el.getBoundingClientRect(); return [r.left, r.top, r.width, r.height]; }; const initial = sample(); if (!(initial[2] > 0 && initial[3] > 0)) { return { ok: false }; } const until = performance.now() + Math.min(250, Math.max(1, Number(timeoutMs) || 250)); for (let frame = 0; frame < 3; frame++) { const ready = await new Promise(resolve => { const remaining = until - performance.now(); if (remaining <= 0) { resolve(false); return; } let request; const timer = view.setTimeout(() => { view.cancelAnimationFrame(request); resolve(false); }, remaining); request = view.requestAnimationFrame(() => { view.clearTimeout(timer); resolve(true); }); }); if (!ready || !valid()) { return { ok: false }; } const current = sample(); if (current.some((value, index) => Math.abs(value - initial[index]) > 0.25)) { return { ok: false }; } } const rect = el.getBoundingClientRect(); const x = rect.left + rect.width / 2; const y = rect.top + rect.height / 2; if (!(rect.width > 0 && rect.height > 0) || x < 0 || y < 0 || x >= view.innerWidth || y >= view.innerHeight) { return { ok: false }; } const hit = doc.elementFromPoint(x, y); if (!hit || !(hit === el || el.contains(hit))) { return { ok: false }; } return { ok: true, x: x, y: y }; }";

/// The immutable flattened CDP route for one attached target.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChromiumTargetRoute {
    session_id: String,
    browser_context_id: String,
    tenant_id: TenantId,
    owner_session_id: SessionId,
    ownership_fence: OwnershipFence,
}

impl ChromiumTargetRoute {
    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    #[must_use]
    pub fn browser_context_id(&self) -> &str {
        &self.browser_context_id
    }

    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    #[must_use]
    pub const fn owner_session_id(&self) -> &SessionId {
        &self.owner_session_id
    }

    #[must_use]
    pub const fn ownership_fence(&self) -> &OwnershipFence {
        &self.ownership_fence
    }
}

/// Synchronous TargetManager facade backed by the one Chromium owner actor.
#[derive(Clone)]
pub struct ChromiumTargetManagerBackend {
    mailbox: Arc<OwnerMailbox>,
    readiness: Arc<OnceLock<TargetReadiness>>,
    target_ready_timeout: Duration,
    context_policy: Option<OwnerContextPolicy>,
}

pub type ChromiumTargetManager<D> = ProductionTargetManager<ChromiumTargetManagerBackend, D>;

impl ChromiumTargetManagerBackend {
    #[must_use]
    pub fn effective_context_isolation(&self) -> Option<IsolationProfile> {
        self.context_policy
            .as_ref()
            .map(OwnerContextPolicy::isolation)
    }

    pub fn register_context_egress(
        &self,
        tenant_id: TenantId,
        session_id: SessionId,
        fence: OwnershipFence,
        binding: ContextEgressBinding,
        valid_until: Instant,
    ) -> Result<(), ShardRuntimeError> {
        self.mailbox
            .request(|response| OwnerRequest::RegisterContextEgress {
                ownership: ContextOwnership {
                    tenant_id,
                    session_id,
                    fence,
                },
                binding: Box::new(binding),
                valid_until,
                response,
            })
            .map_err(map_actor_runtime_error)
    }

    pub fn renew_context_egress(
        &self,
        binding: ContextEgressBinding,
        valid_until: Instant,
    ) -> Result<(), ShardRuntimeError> {
        self.mailbox
            .request(|response| OwnerRequest::RenewContextEgress {
                binding: Box::new(binding),
                valid_until,
                response,
            })
            .map_err(map_actor_runtime_error)
    }

    pub fn confirm_context_egress_released(
        &self,
        receipt: ContextEgressReleaseReceipt,
    ) -> Result<(), ShardRuntimeError> {
        self.mailbox
            .request(|response| OwnerRequest::ConfirmContextEgressReleased {
                receipt: Box::new(receipt),
                response,
            })
            .map_err(map_actor_runtime_error)
    }

    pub(crate) fn dispose_context_verified_until(
        &self,
        session_id: SessionId,
        fence: OwnershipFence,
        deadline: Instant,
    ) -> Result<(), OwnerActorError> {
        let retired = self.mailbox.request_until(
            |response| OwnerRequest::DisposeContextVerified {
                session_id,
                fence,
                deadline,
                response,
            },
            deadline,
        )?;
        self.wait_until_retired(&retired, Some(deadline))
            .map_err(|_| OwnerActorError::OutcomeUncertain)
    }
    pub(crate) fn pending_downloads(
        &self,
        session_id: SessionId,
        fence: OwnershipFence,
        limit: usize,
    ) -> Result<Vec<BrowserDownloadCompletion>, OwnerActorError> {
        self.mailbox
            .request(|response| OwnerRequest::PendingDownloads {
                session_id,
                fence,
                limit,
                response,
            })
    }
    pub(crate) fn open_download(
        &self,
        completion: BrowserDownloadCompletion,
    ) -> Result<BrowserDownloadFile, OwnerActorError> {
        self.mailbox.request(|response| OwnerRequest::OpenDownload {
            completion,
            response,
        })
    }
    pub(crate) fn ack_download(
        &self,
        completion: BrowserDownloadCompletion,
    ) -> Result<(), OwnerActorError> {
        self.mailbox
            .request(|response| OwnerRequest::AcknowledgeDownload {
                completion,
                response,
            })
    }
    pub(crate) fn reject_download(
        &self,
        completion: BrowserDownloadCompletion,
    ) -> Result<(), OwnerActorError> {
        self.mailbox
            .request(|response| OwnerRequest::AcknowledgeDownload {
                completion,
                response,
            })
    }
    pub(crate) fn viewer_rebind(
        &self,
        session_id: SessionId,
        page_id: PageId,
        fence: OwnershipFence,
    ) -> Result<u64, OwnerActorError> {
        self.mailbox.request(|response| OwnerRequest::ViewerRebind {
            session_id,
            page_id,
            fence,
            response,
        })
    }
    pub(crate) fn viewer(
        &self,
        session_id: SessionId,
        page_id: PageId,
        fence: OwnershipFence,
        operation: viewer::ViewerOperation,
    ) -> Result<Option<crate::WorkerViewerFrame>, OwnerActorError> {
        self.mailbox.request(|response| OwnerRequest::Viewer {
            session_id,
            page_id,
            fence,
            operation,
            response,
        })
    }
    pub(crate) fn execute_capture_until(
        &self,
        session_id: SessionId,
        page_id: PageId,
        command: browserd_features::CaptureCommand,
        request: crate::GeneratedArtifactRequest,
        store: Arc<dyn crate::SandboxClient>,
        deadline: Instant,
    ) -> Result<crate::GeneratedCaptureResult, OwnerActorError> {
        self.mailbox.request_until(
            |response| OwnerRequest::CapturePage {
                session_id,
                page_id,
                command,
                request,
                store,
                deadline,
                response,
            },
            deadline,
        )
    }
    pub(crate) fn qualify(&self) -> Result<(), OwnerActorError> {
        self.mailbox
            .request(|response| OwnerRequest::Health { response })
    }

    pub fn target_route(
        &self,
        target_id: &str,
    ) -> Result<Option<ChromiumTargetRoute>, ShardRuntimeError> {
        if !valid_identifier(target_id) {
            return Err(ShardRuntimeError::Rejected);
        }
        self.mailbox
            .request(|response| OwnerRequest::TargetRoute {
                target_id: target_id.to_owned(),
                response,
            })
            .map_err(map_actor_runtime_error)
    }

    pub(crate) fn create_context_owned(
        &self,
        tenant_id: TenantId,
        session_id: SessionId,
        fence: OwnershipFence,
    ) -> Result<PageId, OwnerActorError> {
        let created = self
            .mailbox
            .request(|response| OwnerRequest::CreateContext {
                tenant_id,
                session_id,
                fence,
                options: None,
                response,
            })?;
        self.wait_until_target_ready(&created.target_id)?;
        Ok(created.page_id)
    }

    pub(crate) fn create_context_owned_with_options(
        &self,
        tenant_id: TenantId,
        session_id: SessionId,
        fence: OwnershipFence,
        options: WorkerSessionOptionsV1,
    ) -> Result<PageId, OwnerActorError> {
        let created = self
            .mailbox
            .request(|response| OwnerRequest::CreateContext {
                tenant_id,
                session_id,
                fence,
                options: Some(Box::new(options)),
                response,
            })?;
        self.wait_until_target_ready(&created.target_id)?;
        Ok(created.page_id)
    }

    pub(crate) fn dispose_context(
        &self,
        session_id: SessionId,
        fence: OwnershipFence,
    ) -> Result<(), OwnerActorError> {
        self.mailbox
            .request(|response| OwnerRequest::DisposeContext {
                session_id,
                fence,
                response,
            })
    }

    pub fn verify_context_disposed(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        fence: &OwnershipFence,
    ) -> Result<(), ShardRuntimeError> {
        self.verify_context_disposed_with_deadline(tenant_id, session_id, fence, None)
    }

    pub fn verify_context_disposed_until(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        fence: &OwnershipFence,
        deadline: Instant,
    ) -> Result<(), ShardRuntimeError> {
        self.verify_context_disposed_with_deadline(tenant_id, session_id, fence, Some(deadline))
    }

    fn verify_context_disposed_with_deadline(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        fence: &OwnershipFence,
        deadline: Option<Instant>,
    ) -> Result<(), ShardRuntimeError> {
        let request = |response| OwnerRequest::VerifyContextDisposed {
            tenant_id: tenant_id.clone(),
            session_id: session_id.clone(),
            fence: fence.clone(),
            deadline,
            response,
        };
        let retired = match deadline {
            Some(deadline) => self.mailbox.request_until(request, deadline),
            None => self.mailbox.request(request),
        }
        .map_err(map_actor_runtime_error)?;
        self.wait_until_retired(&retired, deadline)
    }

    fn wait_until_retired(
        &self,
        targets: &[String],
        deadline: Option<Instant>,
    ) -> Result<(), ShardRuntimeError> {
        let wait_timeout = deadline
            .map(|deadline| deadline.saturating_duration_since(Instant::now()))
            .unwrap_or(self.target_ready_timeout)
            .min(self.target_ready_timeout);
        let readiness = self.readiness.get().ok_or(ShardRuntimeError::Unavailable)?;
        if self.context_policy.is_some() {
            readiness.wait_until_targets_absent(targets, wait_timeout)
        } else {
            readiness.wait_until_empty(wait_timeout)
        }
    }

    pub(crate) fn create_page(&self, session_id: SessionId) -> Result<PageId, OwnerActorError> {
        let created = self.mailbox.request(|response| OwnerRequest::CreatePage {
            session_id,
            response,
        })?;
        self.wait_until_target_ready(&created.target_id)?;
        Ok(created.page_id)
    }

    pub(crate) fn list_pages_owned(
        &self,
        tenant_id: TenantId,
        session_id: SessionId,
        fence: OwnershipFence,
    ) -> Result<Vec<PageId>, OwnerActorError> {
        self.mailbox.request(|response| OwnerRequest::ListPages {
            tenant_id,
            session_id,
            fence,
            response,
        })
    }

    pub(crate) fn close_page(
        &self,
        session_id: SessionId,
        page_id: PageId,
    ) -> Result<(), OwnerActorError> {
        self.mailbox.request(|response| OwnerRequest::ClosePage {
            session_id,
            page_id,
            response,
        })
    }

    pub(crate) fn activate_page(
        &self,
        session_id: SessionId,
        page_id: PageId,
    ) -> Result<(), OwnerActorError> {
        self.mailbox.request(|response| OwnerRequest::ActivatePage {
            session_id,
            page_id,
            response,
        })
    }

    pub(crate) fn execute_page_command(
        &self,
        session_id: SessionId,
        page_id: PageId,
        command: PageCommand,
        execution_fence: Option<PageExecutionFence>,
    ) -> Result<Value, OwnerActorError> {
        self.execute_page_command_with_deadline(session_id, page_id, command, execution_fence, None)
    }

    pub(crate) fn execute_page_command_until(
        &self,
        session_id: SessionId,
        page_id: PageId,
        command: PageCommand,
        execution_fence: Option<PageExecutionFence>,
        deadline: Instant,
    ) -> Result<Value, OwnerActorError> {
        self.execute_page_command_with_deadline(
            session_id,
            page_id,
            command,
            execution_fence,
            Some(deadline),
        )
    }

    fn execute_page_command_with_deadline(
        &self,
        session_id: SessionId,
        page_id: PageId,
        command: PageCommand,
        execution_fence: Option<PageExecutionFence>,
        deadline: Option<Instant>,
    ) -> Result<Value, OwnerActorError> {
        let build = |response| OwnerRequest::ExecutePageCommand {
            session_id,
            page_id,
            command,
            execution_fence,
            deadline,
            response,
        };
        match deadline {
            Some(deadline) => self.mailbox.request_until(build, deadline),
            None => self.mailbox.request(build),
        }
    }

    pub(crate) fn observe_page(
        &self,
        tenant_id: TenantId,
        session_id: SessionId,
        session_incarnation: u64,
        page_id: PageId,
        node_ref: Option<String>,
    ) -> Result<ObservedPage, OwnerActorError> {
        self.observe_page_with_deadline(
            tenant_id,
            session_id,
            session_incarnation,
            page_id,
            node_ref,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn observe_evaluate_page(
        &self,
        tenant_id: TenantId,
        session_id: SessionId,
        session_incarnation: u64,
        page_id: PageId,
        expected_fence: Option<OwnershipFence>,
        deadline: Option<Instant>,
    ) -> Result<ObservedEvaluatePage, OwnerActorError> {
        let build = |response| OwnerRequest::ObserveEvaluatePage {
            tenant_id,
            session_id,
            session_incarnation,
            page_id,
            expected_fence,
            deadline,
            response,
        };
        match deadline {
            Some(deadline) => self.mailbox.request_until(build, deadline),
            None => self.mailbox.request(build),
        }
    }

    pub(crate) fn observe_page_until(
        &self,
        tenant_id: TenantId,
        session_id: SessionId,
        session_incarnation: u64,
        page_id: PageId,
        node_ref: Option<String>,
        deadline: Instant,
    ) -> Result<ObservedPage, OwnerActorError> {
        self.observe_page_with_deadline(
            tenant_id,
            session_id,
            session_incarnation,
            page_id,
            node_ref,
            Some(deadline),
        )
    }

    fn observe_page_with_deadline(
        &self,
        tenant_id: TenantId,
        session_id: SessionId,
        session_incarnation: u64,
        page_id: PageId,
        node_ref: Option<String>,
        deadline: Option<Instant>,
    ) -> Result<ObservedPage, OwnerActorError> {
        let build = |response| OwnerRequest::ObservePage {
            tenant_id,
            session_id,
            session_incarnation,
            page_id,
            node_ref,
            deadline,
            response,
        };
        match deadline {
            Some(deadline) => self.mailbox.request_until(build, deadline),
            None => self.mailbox.request(build),
        }
    }

    pub(crate) fn validate_session(&self, session_id: SessionId) -> Result<(), OwnerActorError> {
        self.mailbox
            .request(|response| OwnerRequest::ValidateSession {
                session_id,
                response,
            })
    }

    fn wait_until_target_ready(&self, target_id: &str) -> Result<(), OwnerActorError> {
        self.readiness
            .get()
            .ok_or(OwnerActorError::Unavailable)?
            .wait_until_ready(target_id, self.target_ready_timeout)
            .map_err(|_| {
                self.mailbox.mark_terminal();
                self.mailbox.fail_closed();
                OwnerActorError::OutcomeUncertain
            })
    }
}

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

/// Exactly-once owner of the verified CDP reader/writer and its bounded command/event actor.
pub struct ChromiumConnectionOwner<D> {
    expected: ChromiumArtifactIdentity,
    config: ChromiumConnectionConfig,
    ingress: Arc<TargetManagerIngress<D>>,
    mailbox: Arc<OwnerMailbox>,
    readiness: Arc<OnceLock<TargetReadiness>>,
    target_ready_timeout: Duration,
    shard_fence: ShardFence,
    driver_effect_gate: Arc<Mutex<()>>,
    accepted: AtomicBool,
    shutdown_started: AtomicBool,
    forced_termination_spec: Option<LaunchSpec>,
    require_egress_proxy: bool,
    context_policy: Option<OwnerContextPolicy>,
    downloads_enabled: AtomicBool,
    runtime_safety: Mutex<Option<Arc<browserd_core::RuntimeSafetyCache>>>,
    sandbox_termination_confirmed: AtomicBool,
    thread: Arc<OwnerThreadControl>,
}

struct OwnerThreadControl {
    completion: watch::Sender<Option<Result<(), ShardRuntimeError>>>,
    join: Mutex<OwnerJoinState>,
    shutdown: CancellationToken,
}

struct OwnerJoinState {
    handle: Option<std::thread::JoinHandle<()>>,
    result: Option<Result<(), ShardRuntimeError>>,
    structurally_terminal: bool,
}

impl<D: TargetManagerDrain> ChromiumConnectionOwner<D> {
    /// Constructs an unqualified owner for direct-browser fixtures around one bounded ingress.
    /// Production admission uses `new_bounded_for_routed_launch`.
    pub fn new_bounded(
        expected: ChromiumArtifactIdentity,
        config: ChromiumConnectionConfig,
        fence: ShardFence,
        event_capacity: usize,
        drain: Arc<D>,
    ) -> Result<(Arc<Self>, Arc<ChromiumTargetManager<D>>), ShardRuntimeError> {
        Self::new_bounded_with_launch_spec(
            expected,
            config,
            fence,
            event_capacity,
            drain,
            None,
            None,
        )
    }

    /// Binds a direct-browser functional fixture to its launch identity and profile.
    /// This constructor does not require production egress attachment evidence.
    pub fn new_bounded_for_launch(
        expected: ChromiumArtifactIdentity,
        config: ChromiumConnectionConfig,
        fence: ShardFence,
        event_capacity: usize,
        drain: Arc<D>,
        launch_spec: LaunchSpec,
    ) -> Result<(Arc<Self>, Arc<ChromiumTargetManager<D>>), ShardRuntimeError> {
        Self::new_bounded_with_launch_spec(
            expected,
            config,
            fence,
            event_capacity,
            drain,
            Some((launch_spec, false)),
            None,
        )
    }

    /// Requires the exact attached ingress capability before any CDP command.
    pub fn new_bounded_for_routed_launch(
        expected: ChromiumArtifactIdentity,
        config: ChromiumConnectionConfig,
        fence: ShardFence,
        event_capacity: usize,
        drain: Arc<D>,
        launch_spec: LaunchSpec,
    ) -> Result<(Arc<Self>, Arc<ChromiumTargetManager<D>>), ShardRuntimeError> {
        Self::new_bounded_with_launch_spec(
            expected,
            config,
            fence,
            event_capacity,
            drain,
            Some((launch_spec, true)),
            None,
        )
    }

    /// Explicitly opts one verified launch into bounded context reuse. This does not supply
    /// security qualification; the production factory must qualify the exact launch separately.
    #[allow(clippy::too_many_arguments)]
    pub fn new_bounded_for_pooled_launch(
        expected: ChromiumArtifactIdentity,
        config: ChromiumConnectionConfig,
        fence: ShardFence,
        event_capacity: usize,
        drain: Arc<D>,
        launch_spec: LaunchSpec,
        policy: OwnerContextPolicy,
    ) -> Result<(Arc<Self>, Arc<ChromiumTargetManager<D>>), ShardRuntimeError> {
        let route_policy = launch_spec
            .context_route_policy()
            .ok_or(ShardRuntimeError::Rejected)?;
        if (route_policy.max_live_routes() as usize) < policy.max_live_contexts()
            || u64::from(route_policy.max_lifetime_routes()) < policy.max_lifetime_contexts()
            || route_policy.tenant_dedicated()
                != (policy.isolation() == IsolationProfile::TenantDedicatedShard)
            || !policy.allows_tenant(launch_spec.tenant_id())
        {
            return Err(ShardRuntimeError::Rejected);
        }
        Self::new_bounded_with_launch_spec(
            expected,
            config,
            fence,
            event_capacity,
            drain,
            Some((launch_spec, true)),
            Some(policy),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_bounded_with_launch_spec(
        expected: ChromiumArtifactIdentity,
        config: ChromiumConnectionConfig,
        fence: ShardFence,
        event_capacity: usize,
        drain: Arc<D>,
        launch: Option<(LaunchSpec, bool)>,
        context_policy: Option<OwnerContextPolicy>,
    ) -> Result<(Arc<Self>, Arc<ChromiumTargetManager<D>>), ShardRuntimeError> {
        let (forced_termination_spec, require_egress_proxy) = match launch {
            Some((spec, required)) => (Some(spec), required),
            None => (None, false),
        };
        if !config.is_valid() {
            return Err(ShardRuntimeError::Rejected);
        }
        if forced_termination_spec.as_ref().is_some_and(|launch_spec| {
            launch_spec.dedicated_egress().egress_fence().shard() != &fence
                || launch_spec.chromium_binary_digest() != expected.binary_digest.into()
                || launch_spec.process_profile().validate().is_err()
                || matches!(
                    launch_spec.process_profile(),
                    ChromiumProcessProfile::NativeLocaleV1 { catalog_digest, .. }
                        if *catalog_digest != expected.launch_profile_digest.into()
                )
        }) {
            return Err(ShardRuntimeError::Rejected);
        }
        let command_capacity = config.transport.command_queue_capacity;
        if command_capacity == 0 || command_capacity > MAX_OWNER_COMMAND_CAPACITY {
            return Err(ShardRuntimeError::Rejected);
        }
        let request_timeout = config
            .transport
            .default_command_timeout
            .checked_mul(4)
            .unwrap_or(Duration::MAX)
            .saturating_add(Duration::from_millis(100));
        let target_ready_timeout = config
            .transport
            .default_command_timeout
            .checked_mul(8)
            .unwrap_or(Duration::MAX)
            .saturating_add(Duration::from_millis(100));
        let mailbox = Arc::new(OwnerMailbox::new(request_timeout));
        let readiness = Arc::new(OnceLock::new());
        let backend = ChromiumTargetManagerBackend {
            mailbox: mailbox.clone(),
            readiness: readiness.clone(),
            target_ready_timeout,
            context_policy: context_policy.clone(),
        };
        let (manager, ingress) =
            ProductionTargetManager::new_bounded(fence.clone(), backend, event_capacity, drain)?;
        readiness
            .set(manager.readiness())
            .map_err(|_| ShardRuntimeError::Unavailable)?;
        let ingress = Arc::new(ingress);
        mailbox.bind_failure_sink(Arc::new(IngressFailure {
            ingress: ingress.clone(),
        }))?;
        let (completion, _completion_receiver) = watch::channel(None);
        let owner = Arc::new(Self {
            expected,
            config,
            ingress,
            mailbox,
            readiness,
            target_ready_timeout,
            shard_fence: fence,
            driver_effect_gate: Arc::new(Mutex::new(())),
            accepted: AtomicBool::new(false),
            shutdown_started: AtomicBool::new(false),
            forced_termination_spec,
            require_egress_proxy,
            context_policy,
            downloads_enabled: AtomicBool::new(false),
            runtime_safety: Mutex::new(None),
            sandbox_termination_confirmed: AtomicBool::new(false),
            thread: Arc::new(OwnerThreadControl {
                completion,
                join: Mutex::new(OwnerJoinState {
                    handle: None,
                    result: None,
                    structurally_terminal: false,
                }),
                shutdown: CancellationToken::new(),
            }),
        });
        Ok((owner, Arc::new(manager)))
    }

    #[must_use]
    pub fn target_manager_backend(&self) -> ChromiumTargetManagerBackend {
        ChromiumTargetManagerBackend {
            mailbox: self.mailbox.clone(),
            readiness: self.readiness.clone(),
            target_ready_timeout: self.target_ready_timeout,
            context_policy: self.context_policy.clone(),
        }
    }

    /// Opts a routed production owner into downloads before accepting its receipted pipes.
    /// Acceptance then requires the exact bounded sandbox scratch capability.
    pub fn enable_downloads(&self) -> Result<(), ShardRuntimeError> {
        let _join = self
            .thread
            .join
            .lock()
            .map_err(|_| ShardRuntimeError::Unavailable)?;
        if !self.require_egress_proxy
            || self.forced_termination_spec.is_none()
            || self.accepted.load(Ordering::Acquire)
            || self.shutdown_started.load(Ordering::Acquire)
        {
            return Err(ShardRuntimeError::Rejected);
        }
        self.downloads_enabled.store(true, Ordering::Release);
        Ok(())
    }

    /// Binds the mutable safety authority before accepting any production pipes.
    pub fn configure_runtime_safety(
        &self,
        cache: Arc<browserd_core::RuntimeSafetyCache>,
    ) -> Result<(), ShardRuntimeError> {
        let _join = self
            .thread
            .join
            .lock()
            .map_err(|_| ShardRuntimeError::Unavailable)?;
        let mut bound = self
            .runtime_safety
            .lock()
            .map_err(|_| ShardRuntimeError::Unavailable)?;
        if self.accepted.load(Ordering::Acquire)
            || self.shutdown_started.load(Ordering::Acquire)
            || bound.is_some()
        {
            return Err(ShardRuntimeError::Rejected);
        }
        *bound = Some(cache);
        Ok(())
    }

    #[must_use]
    pub fn chromium_driver(&self, isolation: IsolationProfile) -> CdpChromiumDriver {
        CdpChromiumDriver::new(
            self.target_manager_backend(),
            self.driver_effect_gate.clone(),
            self.expected.product_version.clone(),
            isolation,
        )
    }

    pub async fn shutdown_and_join(&self, timeout: Duration) -> Result<(), ShardRuntimeError> {
        if timeout.is_zero() {
            return Err(ShardRuntimeError::Rejected);
        }
        {
            let mut join = self
                .thread
                .join
                .lock()
                .map_err(|_| ShardRuntimeError::Unavailable)?;
            if let Some(result) = join.result {
                return if self.sandbox_termination_confirmed.load(Ordering::Acquire)
                    && join.structurally_terminal
                {
                    Ok(())
                } else {
                    result
                };
            }
            self.thread.shutdown.cancel();
            if self
                .shutdown_started
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let _ = self.mailbox.begin_shutdown();
            }
            if !self.accepted.load(Ordering::Acquire) && join.handle.is_none() {
                join.result = Some(Ok(()));
                join.structurally_terminal = true;
                self.thread.completion.send_replace(Some(Ok(())));
                return Ok(());
            }
        }
        let mut completion = self.thread.completion.subscribe();
        let thread_result = tokio::time::timeout(timeout, async {
            loop {
                if let Some(result) = *completion.borrow() {
                    break result;
                }
                completion
                    .changed()
                    .await
                    .map_err(|_| ShardRuntimeError::OutcomeUncertain)?;
            }
        })
        .await
        .map_err(|_| ShardRuntimeError::OutcomeUncertain)?;
        let mut join = self
            .thread
            .join
            .lock()
            .map_err(|_| ShardRuntimeError::Unavailable)?;
        if let Some(result) = join.result {
            return if self.sandbox_termination_confirmed.load(Ordering::Acquire)
                && join.structurally_terminal
            {
                Ok(())
            } else {
                result
            };
        }
        let handle = join
            .handle
            .take()
            .ok_or(ShardRuntimeError::OutcomeUncertain)?;
        let join_result = handle
            .join()
            .map_err(|_| ShardRuntimeError::OutcomeUncertain);
        let structurally_terminal = join_result.is_ok();
        let result = thread_result.and(join_result);
        join.result = Some(result);
        join.structurally_terminal = structurally_terminal;
        if self.sandbox_termination_confirmed.load(Ordering::Acquire) && structurally_terminal {
            Ok(())
        } else {
            result
        }
    }

    pub fn confirm_forced_termination(&self, proof: &SandboxTerminationProof) -> bool {
        if !proof.matches_fence(&self.shard_fence)
            || !self
                .forced_termination_spec
                .as_ref()
                .is_some_and(|spec| proof.matches_launch_spec(spec))
        {
            return false;
        }
        self.sandbox_termination_confirmed
            .store(true, Ordering::Release);
        true
    }

    pub fn is_terminally_joined_after(&self, proof: &SandboxTerminationProof) -> bool {
        if !proof.matches_fence(&self.shard_fence)
            || !self
                .forced_termination_spec
                .as_ref()
                .is_some_and(|spec| proof.matches_launch_spec(spec))
            || !self.sandbox_termination_confirmed.load(Ordering::Acquire)
        {
            return false;
        }
        self.thread
            .join
            .lock()
            .is_ok_and(|join| join.structurally_terminal)
    }
}

#[async_trait]
impl<D: TargetManagerDrain> CdpPipeAcceptor for ChromiumConnectionOwner<D> {
    async fn accept_cdp_pipes(&self, mut pipes: ChromiumCdpPipes) -> Result<(), ShardRuntimeError> {
        let ready_rx = {
            let mut join = self
                .thread
                .join
                .lock()
                .map_err(|_| ShardRuntimeError::Unavailable)?;
            if self.shutdown_started.load(Ordering::Acquire) {
                return Err(ShardRuntimeError::Rejected);
            }
            if self.accepted.load(Ordering::Acquire) {
                return Err(ShardRuntimeError::Rejected);
            }
            let egress_proxy_binding = pipes.egress_proxy_binding().cloned();
            let binding_matches = match egress_proxy_binding.as_ref() {
                Some(binding) => self
                    .forced_termination_spec
                    .as_ref()
                    .is_some_and(|spec| binding.matches_launch(spec)),
                None => !self.require_egress_proxy,
            };
            if !binding_matches {
                self.mailbox.mark_terminal();
                self.ingress.fail_closed(TargetManagerEvent::TransportLost);
                return Err(ShardRuntimeError::Rejected);
            }
            let downloads_enabled = self.downloads_enabled.load(Ordering::Acquire);
            let scratch = pipes.take_scratch();
            if (downloads_enabled && scratch.is_none())
                || scratch.as_ref().is_some_and(|scratch| {
                    !self
                        .forced_termination_spec
                        .as_ref()
                        .is_some_and(|spec| scratch.metadata().matches_launch(spec))
                })
            {
                self.mailbox.mark_terminal();
                self.ingress.fail_closed(TargetManagerEvent::TransportLost);
                return Err(ShardRuntimeError::Rejected);
            }
            if self
                .accepted
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return Err(ShardRuntimeError::Rejected);
            }

            let expected = self.expected.clone();
            let config = self.config.clone();
            let command_capacity = config.transport.command_queue_capacity;
            let ingress = self.ingress.clone();
            let mailbox = Arc::downgrade(&self.mailbox);
            let shard_fence = self.shard_fence.clone();
            let process_profile = self
                .forced_termination_spec
                .as_ref()
                .map(|spec| spec.process_profile().clone());
            let launch_spec = self.forced_termination_spec.clone();
            let context_policy = self.context_policy.clone();
            let runtime_safety = self
                .runtime_safety
                .lock()
                .map_err(|_| ShardRuntimeError::Unavailable)?
                .clone();
            let shutdown = self.thread.shutdown.clone();
            let (ready_tx, ready_rx) = oneshot::channel();
            let completion = self.thread.completion.clone();
            let failed_completion = completion.clone();
            let failure_mailbox = mailbox.clone();
            let thread = std::thread::Builder::new()
                .name("browserd-chromium-owner".to_owned())
                .spawn(move || {
                    let input = OwnerThreadInput {
                        pipes,
                        expected,
                        config,
                        command_capacity,
                        ingress,
                        mailbox,
                        shard_fence,
                        process_profile,
                        launch_spec,
                        context_policy,
                        egress_proxy_binding,
                        scratch,
                        downloads_enabled,
                        runtime_safety,
                        ready: ready_tx,
                        shutdown,
                    };
                    let result = catch_unwind(AssertUnwindSafe(|| run_owner_thread(input)))
                        .unwrap_or(Err(ShardRuntimeError::OutcomeUncertain));
                    publish_owner_thread_result(&failure_mailbox, &completion, result);
                });
            let thread = match thread {
                Ok(thread) => thread,
                Err(_) => {
                    self.mailbox.mark_terminal();
                    self.ingress.fail_closed(TargetManagerEvent::TransportLost);
                    join.result = Some(Err(ShardRuntimeError::Unavailable));
                    join.structurally_terminal = true;
                    failed_completion.send_replace(Some(Err(ShardRuntimeError::Unavailable)));
                    return Err(ShardRuntimeError::Unavailable);
                }
            };
            join.handle = Some(thread);
            ready_rx
        };
        match ready_rx.await {
            Ok(result) => result,
            Err(_) => {
                self.mailbox.mark_terminal();
                self.ingress.fail_closed(TargetManagerEvent::TransportLost);
                Err(ShardRuntimeError::OutcomeUncertain)
            }
        }
    }

    async fn shutdown_cdp(&self) -> Result<(), ShardRuntimeError> {
        let timeout = self
            .config
            .transport
            .default_command_timeout
            .checked_mul(4)
            .unwrap_or(Duration::MAX)
            .saturating_add(Duration::from_millis(100));
        self.shutdown_and_join(timeout).await
    }

    fn confirm_forced_termination(&self, proof: &SandboxTerminationProof) -> bool {
        ChromiumConnectionOwner::confirm_forced_termination(self, proof)
    }

    fn is_terminally_joined_after(&self, proof: &SandboxTerminationProof) -> bool {
        ChromiumConnectionOwner::is_terminally_joined_after(self, proof)
    }
}

struct OwnerThreadInput<D> {
    pipes: ChromiumCdpPipes,
    expected: ChromiumArtifactIdentity,
    config: ChromiumConnectionConfig,
    command_capacity: usize,
    ingress: Arc<TargetManagerIngress<D>>,
    mailbox: Weak<OwnerMailbox>,
    shard_fence: ShardFence,
    process_profile: Option<ChromiumProcessProfile>,
    launch_spec: Option<LaunchSpec>,
    context_policy: Option<OwnerContextPolicy>,
    egress_proxy_binding: Option<DedicatedEgressProxyBinding>,
    scratch: Option<SandboxScratch>,
    downloads_enabled: bool,
    runtime_safety: Option<Arc<browserd_core::RuntimeSafetyCache>>,
    ready: oneshot::Sender<Result<(), ShardRuntimeError>>,
    shutdown: CancellationToken,
}

fn run_owner_thread<D: TargetManagerDrain>(
    input: OwnerThreadInput<D>,
) -> Result<(), ShardRuntimeError> {
    let OwnerThreadInput {
        pipes,
        expected,
        config,
        command_capacity,
        ingress,
        mailbox,
        shard_fence,
        process_profile,
        launch_spec,
        context_policy,
        egress_proxy_binding,
        scratch,
        downloads_enabled,
        runtime_safety,
        ready,
        shutdown,
    } = input;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    let Ok(runtime) = runtime else {
        if let Some(mailbox) = mailbox.upgrade() {
            mailbox.mark_terminal();
            mailbox.fail_closed();
        }
        let _ignored = ready.send(Err(ShardRuntimeError::Unavailable));
        return Err(ShardRuntimeError::Unavailable);
    };
    runtime.block_on(async move {
        let uploads = match uploads::UploadState::new(scratch.as_ref()) {
            Ok(uploads) => uploads,
            Err(_) => {
                if let Some(mailbox) = mailbox.upgrade() {
                    mailbox.mark_terminal();
                    mailbox.fail_closed();
                }
                let _ignored = ready.send(Err(ShardRuntimeError::Rejected));
                return Err(ShardRuntimeError::Rejected);
            }
        };
        let downloads = if !downloads_enabled {
            downloads::DownloadState::disabled(scratch)
        } else {
            match scratch.map(downloads::DownloadDirectory::new).transpose() {
                Ok(directory) => downloads::DownloadState::new(directory),
                Err(_) => {
                    if let Some(mailbox) = mailbox.upgrade() {
                        mailbox.mark_terminal();
                        mailbox.fail_closed();
                    }
                    let _ignored = ready.send(Err(ShardRuntimeError::Rejected));
                    return Err(ShardRuntimeError::Rejected);
                }
            }
        };
        let connection = ChromiumConnection::connect(pipes, &expected, config.clone()).await;
        let connection = match connection {
            Ok(connection) => connection,
            Err(error) => {
                if let Some(mailbox) = mailbox.upgrade() {
                    mailbox.mark_terminal();
                    mailbox.fail_closed();
                }
                let error = map_connection_error(error);
                let _ignored = ready.send(Err(error));
                return Err(error);
            }
        };
        let (client, events, driver) = connection.into_verified_parts();
        let (commands, receiver) = mpsc::channel(command_capacity);
        let (bootstrap_commands, bootstrap_receiver) = mpsc::channel(command_capacity);
        let (control_commands, control_receiver) = mpsc::channel(control::MAX_PENDING_CONTROL);
        let Some(mailbox_handle) = mailbox.upgrade() else {
            let _ignored = ready.send(Err(ShardRuntimeError::Cancelled));
            driver.shutdown().await;
            return Err(ShardRuntimeError::Cancelled);
        };
        if mailbox_handle
            .install(commands, bootstrap_commands, control_commands)
            .is_err()
        {
            mailbox_handle.mark_terminal();
            mailbox_handle.fail_closed();
            let _ignored = ready.send(Err(ShardRuntimeError::Rejected));
            driver.shutdown().await;
            return Err(ShardRuntimeError::Rejected);
        }
        drop(mailbox_handle);
        if ready.send(Ok(())).is_err() {
            if let Some(mailbox) = mailbox.upgrade() {
                mailbox.mark_terminal();
                mailbox.fail_closed();
            }
            driver.shutdown().await;
            return Err(ShardRuntimeError::Cancelled);
        }
        let mut actor = ChromiumOwnerActor::new(
            client,
            events,
            driver,
            OwnerActorContext {
                artifact_identity: expected,
                ingress,
                mailbox,
                shard_fence,
                process_profile,
                launch_spec,
                context_policy,
                egress_proxy_binding,
                downloads,
                uploads,
                bootstrap_receiver,
                control_receiver,
                shutdown: shutdown.clone(),
            },
            config.transport.default_command_timeout,
        );
        actor.runtime_safety = runtime_safety;
        actor.run(receiver, shutdown).await
    })
}

fn publish_owner_thread_result(
    mailbox: &Weak<OwnerMailbox>,
    completion: &watch::Sender<Option<Result<(), ShardRuntimeError>>>,
    result: Result<(), ShardRuntimeError>,
) {
    let result = if result.is_err()
        && catch_unwind(AssertUnwindSafe(|| {
            if let Some(mailbox) = mailbox.upgrade() {
                mailbox.mark_terminal();
                mailbox.fail_closed();
            }
        }))
        .is_err()
    {
        Err(ShardRuntimeError::OutcomeUncertain)
    } else {
        result
    };
    completion.send_replace(Some(result));
}

trait FailureSink: Send + Sync {
    fn fail_closed(&self);
}

struct IngressFailure<D> {
    ingress: Arc<TargetManagerIngress<D>>,
}

impl<D: TargetManagerDrain> FailureSink for IngressFailure<D> {
    fn fail_closed(&self) {
        self.ingress.fail_closed(TargetManagerEvent::TransportLost);
    }
}

enum OwnerEndpoint {
    Pending,
    Ready {
        requests: mpsc::Sender<OwnerRequest>,
        bootstrap: mpsc::Sender<OwnerRequest>,
        control: mpsc::Sender<OwnerRequest>,
    },
    Terminal,
}

struct OwnerMailbox {
    endpoint: Mutex<OwnerEndpoint>,
    failure: Mutex<Option<Arc<dyn FailureSink>>>,
    request_timeout: Duration,
}

impl OwnerMailbox {
    fn new(request_timeout: Duration) -> Self {
        Self {
            endpoint: Mutex::new(OwnerEndpoint::Pending),
            failure: Mutex::new(None),
            request_timeout,
        }
    }

    fn bind_failure_sink(&self, sink: Arc<dyn FailureSink>) -> Result<(), ShardRuntimeError> {
        let mut failure = self
            .failure
            .lock()
            .map_err(|_| ShardRuntimeError::Unavailable)?;
        if failure.is_some() {
            return Err(ShardRuntimeError::Rejected);
        }
        *failure = Some(sink);
        Ok(())
    }

    fn install(
        &self,
        requests: mpsc::Sender<OwnerRequest>,
        bootstrap: mpsc::Sender<OwnerRequest>,
        control: mpsc::Sender<OwnerRequest>,
    ) -> Result<(), OwnerActorError> {
        let mut endpoint = self
            .endpoint
            .lock()
            .map_err(|_| OwnerActorError::Unavailable)?;
        if !matches!(*endpoint, OwnerEndpoint::Pending) {
            return Err(OwnerActorError::Rejected);
        }
        *endpoint = OwnerEndpoint::Ready {
            requests,
            bootstrap,
            control,
        };
        Ok(())
    }

    fn mark_terminal(&self) {
        if let Ok(mut endpoint) = self.endpoint.lock() {
            *endpoint = OwnerEndpoint::Terminal;
        }
    }

    fn begin_shutdown(&self) -> Result<(), ShardRuntimeError> {
        let mut endpoint = self
            .endpoint
            .lock()
            .map_err(|_| ShardRuntimeError::Unavailable)?;
        let sender = match &*endpoint {
            OwnerEndpoint::Ready { requests, .. } => requests.clone(),
            OwnerEndpoint::Pending => return Err(ShardRuntimeError::Unavailable),
            OwnerEndpoint::Terminal => return Ok(()),
        };
        let result = sender
            .try_send(OwnerRequest::Shutdown)
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => ShardRuntimeError::OutcomeUncertain,
                mpsc::error::TrySendError::Closed(_) => ShardRuntimeError::OutcomeUncertain,
            });
        *endpoint = OwnerEndpoint::Terminal;
        drop(endpoint);
        if result.is_err() {
            self.fail_closed();
        }
        result
    }

    fn fail_closed(&self) {
        if let Ok(failure) = self.failure.lock()
            && let Some(failure) = failure.as_ref()
        {
            failure.fail_closed();
        }
    }

    fn request<T>(
        &self,
        build: impl FnOnce(std_mpsc::SyncSender<Result<T, OwnerActorError>>) -> OwnerRequest,
    ) -> Result<T, OwnerActorError> {
        self.request_with_deadline(build, None)
    }

    fn request_until<T>(
        &self,
        build: impl FnOnce(std_mpsc::SyncSender<Result<T, OwnerActorError>>) -> OwnerRequest,
        deadline: Instant,
    ) -> Result<T, OwnerActorError> {
        self.request_with_deadline(build, Some(deadline))
    }

    fn request_with_deadline<T>(
        &self,
        build: impl FnOnce(std_mpsc::SyncSender<Result<T, OwnerActorError>>) -> OwnerRequest,
        deadline: Option<Instant>,
    ) -> Result<T, OwnerActorError> {
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Err(OwnerActorError::DeadlineBeforeDispatch);
        }
        let (response, receiver) = std_mpsc::sync_channel(1);
        let request = build(response);
        let sender = {
            let endpoint = self
                .endpoint
                .lock()
                .map_err(|_| OwnerActorError::Unavailable)?;
            match &*endpoint {
                OwnerEndpoint::Ready {
                    requests,
                    bootstrap,
                    control,
                } => {
                    if matches!(request, OwnerRequest::Health { .. }) {
                        control.clone()
                    } else if matches!(
                        request,
                        OwnerRequest::RunStage { .. } | OwnerRequest::CloseTarget { .. }
                    ) {
                        bootstrap.clone()
                    } else {
                        requests.clone()
                    }
                }
                OwnerEndpoint::Pending => return Err(OwnerActorError::Unavailable),
                OwnerEndpoint::Terminal => return Err(OwnerActorError::OutcomeUncertain),
            }
        };
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Err(OwnerActorError::DeadlineBeforeDispatch);
        }
        match sender.try_send(request) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.mark_terminal();
                self.fail_closed();
                return Err(OwnerActorError::StateOverflow);
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.mark_terminal();
                self.fail_closed();
                return Err(OwnerActorError::OutcomeUncertain);
            }
        }
        let response_timeout = deadline
            .map(|deadline| deadline.saturating_duration_since(Instant::now()))
            .unwrap_or(self.request_timeout)
            .min(self.request_timeout);
        receiver.recv_timeout(response_timeout).map_err(|_| {
            self.mark_terminal();
            self.fail_closed();
            OwnerActorError::OutcomeUncertain
        })?
    }
}

enum OwnerRequest {
    PrepareLegacyApproval {
        query: approvals::LegacyApprovalQuery,
        deadline: Instant,
        response: std_mpsc::SyncSender<Result<Box<approvals::PreparedApproval>, OwnerActorError>>,
    },
    PrepareApproval {
        query: approvals::ApprovalQuery,
        files: Option<Vec<crate::BrowserFileAttachment>>,
        deadline: Instant,
        response: std_mpsc::SyncSender<Result<Box<approvals::PreparedApproval>, OwnerActorError>>,
    },
    ExecutePreparedApproval {
        prepared: Box<approvals::PreparedApproval>,
        effect: approvals::ApprovedEffect,
        deadline: Instant,
        response: std_mpsc::SyncSender<Result<approvals::ApprovedResult, OwnerActorError>>,
    },
    CaptureCheckpoint {
        query: checkpoints::CheckpointQuery,
        origins: Vec<String>,
        deadline: Instant,
        response: std_mpsc::SyncSender<Result<crate::CheckpointSnapshot, OwnerActorError>>,
    },
    RestoreCheckpoint {
        query: checkpoints::CheckpointQuery,
        primary_page: PageId,
        snapshot: crate::CheckpointSnapshot,
        deadline: Instant,
        response: std_mpsc::SyncSender<Result<(), OwnerActorError>>,
    },
    InspectSecretTarget {
        query: secrets::SecretTargetQuery,
        deadline: Instant,
        response: std_mpsc::SyncSender<Result<crate::SecretFillTarget, OwnerActorError>>,
    },
    FillSecret {
        target: crate::SecretFillTarget,
        secret: crate::ResolvedSecret,
        deadline: Instant,
        response: std_mpsc::SyncSender<Result<Value, OwnerActorError>>,
    },
    PendingDownloads {
        session_id: SessionId,
        fence: OwnershipFence,
        limit: usize,
        response: std_mpsc::SyncSender<Result<Vec<BrowserDownloadCompletion>, OwnerActorError>>,
    },
    OpenDownload {
        completion: BrowserDownloadCompletion,
        response: std_mpsc::SyncSender<Result<BrowserDownloadFile, OwnerActorError>>,
    },
    AcknowledgeDownload {
        completion: BrowserDownloadCompletion,
        response: std_mpsc::SyncSender<Result<(), OwnerActorError>>,
    },
    ViewerRebind {
        session_id: SessionId,
        page_id: PageId,
        fence: OwnershipFence,
        response: std_mpsc::SyncSender<Result<u64, OwnerActorError>>,
    },
    Viewer {
        session_id: SessionId,
        page_id: PageId,
        fence: OwnershipFence,
        operation: viewer::ViewerOperation,
        response: std_mpsc::SyncSender<Result<Option<crate::WorkerViewerFrame>, OwnerActorError>>,
    },
    CapturePage {
        session_id: SessionId,
        page_id: PageId,
        command: browserd_features::CaptureCommand,
        request: crate::GeneratedArtifactRequest,
        store: Arc<dyn crate::SandboxClient>,
        deadline: Instant,
        response: std_mpsc::SyncSender<Result<crate::GeneratedCaptureResult, OwnerActorError>>,
    },
    Shutdown,
    Health {
        response: std_mpsc::SyncSender<Result<(), OwnerActorError>>,
    },
    EnableAutoAttachAndSnapshot {
        response: std_mpsc::SyncSender<Result<TargetBootstrapSnapshot, OwnerActorError>>,
    },
    RunStage {
        target: PausedTarget,
        stage: BootstrapStage,
        response: std_mpsc::SyncSender<Result<BootstrapDisposition, OwnerActorError>>,
    },
    CloseTarget {
        target_id: String,
        response: std_mpsc::SyncSender<Result<(), OwnerActorError>>,
    },
    TargetRoute {
        target_id: String,
        response: std_mpsc::SyncSender<Result<Option<ChromiumTargetRoute>, OwnerActorError>>,
    },
    RegisterContextEgress {
        ownership: ContextOwnership,
        binding: Box<ContextEgressBinding>,
        valid_until: Instant,
        response: std_mpsc::SyncSender<Result<(), OwnerActorError>>,
    },
    RenewContextEgress {
        binding: Box<ContextEgressBinding>,
        valid_until: Instant,
        response: std_mpsc::SyncSender<Result<(), OwnerActorError>>,
    },
    ConfirmContextEgressReleased {
        receipt: Box<ContextEgressReleaseReceipt>,
        response: std_mpsc::SyncSender<Result<(), OwnerActorError>>,
    },
    CreateContext {
        tenant_id: TenantId,
        session_id: SessionId,
        fence: OwnershipFence,
        options: Option<Box<WorkerSessionOptionsV1>>,
        response: std_mpsc::SyncSender<Result<CreatedPage, OwnerActorError>>,
    },
    DisposeContext {
        session_id: SessionId,
        fence: OwnershipFence,
        response: std_mpsc::SyncSender<Result<(), OwnerActorError>>,
    },
    DisposeContextVerified {
        session_id: SessionId,
        fence: OwnershipFence,
        deadline: Instant,
        response: std_mpsc::SyncSender<Result<Vec<String>, OwnerActorError>>,
    },
    VerifyContextDisposed {
        tenant_id: TenantId,
        session_id: SessionId,
        fence: OwnershipFence,
        deadline: Option<Instant>,
        response: std_mpsc::SyncSender<Result<Vec<String>, OwnerActorError>>,
    },
    CreatePage {
        session_id: SessionId,
        response: std_mpsc::SyncSender<Result<CreatedPage, OwnerActorError>>,
    },
    ListPages {
        tenant_id: TenantId,
        session_id: SessionId,
        fence: OwnershipFence,
        response: std_mpsc::SyncSender<Result<Vec<PageId>, OwnerActorError>>,
    },
    ClosePage {
        session_id: SessionId,
        page_id: PageId,
        response: std_mpsc::SyncSender<Result<(), OwnerActorError>>,
    },
    ActivatePage {
        session_id: SessionId,
        page_id: PageId,
        response: std_mpsc::SyncSender<Result<(), OwnerActorError>>,
    },
    ExecutePageCommand {
        session_id: SessionId,
        page_id: PageId,
        command: PageCommand,
        execution_fence: Option<PageExecutionFence>,
        deadline: Option<Instant>,
        response: std_mpsc::SyncSender<Result<Value, OwnerActorError>>,
    },
    ObservePage {
        tenant_id: TenantId,
        session_id: SessionId,
        session_incarnation: u64,
        page_id: PageId,
        node_ref: Option<String>,
        deadline: Option<Instant>,
        response: std_mpsc::SyncSender<Result<ObservedPage, OwnerActorError>>,
    },
    ObserveEvaluatePage {
        tenant_id: TenantId,
        session_id: SessionId,
        session_incarnation: u64,
        page_id: PageId,
        expected_fence: Option<OwnershipFence>,
        deadline: Option<Instant>,
        response: std_mpsc::SyncSender<Result<ObservedEvaluatePage, OwnerActorError>>,
    },
    ValidateSession {
        session_id: SessionId,
        response: std_mpsc::SyncSender<Result<(), OwnerActorError>>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OwnerActorError {
    Rejected,
    UnknownOwnership,
    DeadlineBeforeDispatch,
    StateOverflow,
    Unavailable,
    OutcomeUncertain,
    /// JavaScript threw after dispatch; effects are unknown but the owned transport is intact.
    ScriptException,
    /// The navigated document committed and was then replaced before the requested lifecycle.
    NavigationInterrupted,
    /// The navigate command was acknowledged but the requested lifecycle did not arrive in time.
    NavigationTimeout,
    /// An owned document changed before a read-only document query completed.
    DocumentChanged,
}

#[derive(Clone, Debug)]
struct CreatedPage {
    page_id: PageId,
    target_id: String,
}

#[derive(Clone, Debug)]
pub(crate) enum PageCommand {
    Navigate {
        url: String,
        wait_until: WorkerNavigateWaitUntil,
    },
    Reload,
    GoBack,
    GoForward,
    Click {
        node_ref: String,
    },
    DoubleClick {
        node_ref: String,
    },
    Hover {
        node_ref: String,
    },
    Focus {
        node_ref: String,
    },
    Blur {
        node_ref: String,
    },
    Check {
        node_ref: String,
    },
    Uncheck {
        node_ref: String,
    },
    Fill {
        node_ref: String,
        value: String,
    },
    SelectOption {
        node_ref: String,
        values: Vec<String>,
    },
    SetFiles {
        node_ref: String,
        files: Vec<crate::BrowserFileAttachment>,
    },
    Evaluate {
        expression: String,
        guard: Option<Box<EvaluateExecutionGuard>>,
    },
    WaitFor {
        predicate: String,
    },
    WaitForNetworkQuiet {
        quiet_ms: u64,
    },
    HandleDialog {
        accept: bool,
        prompt_text: Option<String>,
    },
    Snapshot,
    InsertText {
        text: String,
    },
    PressKey {
        key: String,
    },
    Scroll {
        delta_x: i64,
        delta_y: i64,
    },
    QueryAll {
        selector: String,
        frame_path: Vec<String>,
    },
    GetText {
        node_ref: String,
    },
    GetHtml {
        node_ref: Option<String>,
    },
    GetAttribute {
        node_ref: String,
        name: String,
    },
    GetProperties {
        node_ref: String,
    },
    GetComputedStyle {
        node_ref: String,
    },
    ExtractTable {
        node_ref: String,
    },
    ReadUrl,
    ReadTitle,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ObservedPage {
    pub(crate) tenant_id: TenantId,
    pub(crate) session_id: SessionId,
    pub(crate) session_incarnation: u64,
    pub(crate) target_incarnation: u64,
    pub(crate) frame_document_epoch: u64,
    pub(crate) url_revision: u64,
    pub(crate) origin: String,
    /// Whether the proposal's node reference still resolves in the observed document.
    pub(crate) node_valid: bool,
}

pub(crate) struct ObservedEvaluatePage {
    pub(crate) page: ObservedPage,
    pub(crate) guard: EvaluateExecutionGuard,
}

/// Opaque, actor-minted authority for one observed main-document execution realm.
#[derive(Clone)]
pub(crate) struct EvaluateExecutionGuard {
    frame: frames::FrameGuard,
    page: PageExecutionFence,
}

impl EvaluateExecutionGuard {
    pub(crate) fn page_fence(&self) -> PageExecutionFence {
        self.page
    }
}

impl std::fmt::Debug for EvaluateExecutionGuard {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EvaluateExecutionGuard")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PageExecutionFence {
    pub(crate) target_incarnation: u64,
    pub(crate) frame_document_epoch: u64,
    pub(crate) url_revision: u64,
}

#[derive(Clone)]
struct GuardedPageExecution {
    viewer_transform: Option<(PageId, u64)>,
    target_id: String,
    fence: PageExecutionFence,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ContextOwnership {
    tenant_id: TenantId,
    session_id: SessionId,
    fence: OwnershipFence,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ContextLifecycle {
    Active,
    DisposeRequested,
    Disposing,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ContextEntry {
    checkpoint_restore_available: bool,
    ownership: ContextOwnership,
    options: Option<WorkerSessionOptionsV1>,
    emulation_owner_target_id: Option<String>,
    lifecycle: ContextLifecycle,
    pages: BTreeMap<PageId, String>,
    closing_pages: BTreeSet<PageId>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct WorkerDisposalSnapshot {
    ownership: ContextOwnership,
    targets: BTreeMap<String, OwnerAdmissionTarget>,
    pending_pages: BTreeMap<String, PageId>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RetiredOwnerTarget {
    target: OwnerAdmissionTarget,
    ownership: ContextOwnership,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct PendingPolicyRejection {
    target: OwnerAdmissionTarget,
    ownership: ContextOwnership,
}

impl PendingPolicyRejection {
    fn matches(&self, target: &OwnerAdmissionTarget, ownership: &ContextOwnership) -> bool {
        self.target == *target
            && self.ownership == *ownership
            && matches!(
                target.kind,
                TargetKind::Prerender | TargetKind::Extension | TargetKind::Devtools
            )
    }
}

#[derive(Clone)]
struct PendingPage {
    context_id: String,
    page_id: PageId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct TargetRouteEntry {
    route: ChromiumTargetRoute,
    kind: TargetKind,
    page_id: Option<PageId>,
    target_incarnation: u64,
    frame_document_epoch: u64,
    url_revision: u64,
    document: DocumentLoadState,
    network: NetworkActivity,
}

impl TargetRouteEntry {
    fn admission_target(&self, target_id: &str) -> OwnerAdmissionTarget {
        OwnerAdmissionTarget {
            context_id: self.route.browser_context_id.clone(),
            target_id: target_id.to_owned(),
            flattened_session_id: self.route.session_id.clone(),
            kind: self.kind.clone(),
            target_incarnation: self.target_incarnation,
        }
    }

    fn ownership(&self) -> ContextOwnership {
        ContextOwnership {
            tenant_id: self.route.tenant_id.clone(),
            session_id: self.route.owner_session_id.clone(),
            fence: self.route.ownership_fence.clone(),
        }
    }
}

/// Lifecycle of the main-frame document most recently committed on a target.
///
/// `loader_id` correlates `Page.frameNavigated` with the `loaderId` a `Page.navigate`
/// response returned, so a navigate action only completes on its own document.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct DocumentLoadState {
    loader_id: Option<String>,
    dom_content_loaded: bool,
    loaded: bool,
}

/// Bounded in-flight ledger behind `wait_for(network_quiet)`.
/// Requests, including long streams, remain busy until a terminal event. Commit prunes only
/// requests proved to belong to a previous loader of that frame; current-loader and unidentified
/// requests survive so navigation cannot manufacture a quiet interval. Redirects update the same ID.
#[derive(Clone, Debug, Eq, PartialEq)]
struct NetworkActivity {
    in_flight: BTreeMap<String, NetworkRequest>,
    quiet_since: Option<Instant>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct NetworkRequest {
    loader_id: Option<String>,
    frame_id: Option<String>,
}

impl NetworkActivity {
    /// A ledger with no in-flight requests, quiet since `now`.
    fn quiet_at(now: Instant) -> Self {
        Self {
            in_flight: BTreeMap::new(),
            quiet_since: Some(now),
        }
    }

    /// Records a newly started request, which makes the ledger non-quiet.
    fn record_request(
        &mut self,
        request_id: String,
        loader_id: Option<String>,
        frame_id: Option<String>,
    ) -> Result<(), OwnerActorError> {
        if !self.in_flight.contains_key(&request_id) && self.in_flight.len() >= MAX_NETWORK_REQUESTS
        {
            return Err(OwnerActorError::StateOverflow);
        }
        self.in_flight.insert(
            request_id,
            NetworkRequest {
                loader_id,
                frame_id,
            },
        );
        self.quiet_since = None;
        Ok(())
    }

    fn document_committed(&mut self, frame_id: &str, loader_id: Option<&str>, now: Instant) {
        if let Some(loader_id) = loader_id {
            self.in_flight.retain(|_, request| {
                request.frame_id.as_deref() != Some(frame_id)
                    || request
                        .loader_id
                        .as_deref()
                        .is_none_or(|old| old == loader_id)
            });
        }
        self.quiet_since = self.in_flight.is_empty().then_some(now);
    }

    /// Settles a request; when it drains the last in-flight request the quiet clock starts at `now`.
    fn settle_request(&mut self, request_id: &str, now: Instant) {
        if self.in_flight.remove(request_id).is_some() && self.in_flight.is_empty() {
            self.quiet_since = Some(now);
        }
    }

    /// Whether the ledger has held zero in-flight requests for at least `quiet` as of `now`,
    /// counting the quiet window no earlier than `floor` (the instant the wait began). The floor
    /// gives requests a chance to appear rather than reporting a long-idle page quiet the moment a
    /// caller starts waiting — the "networkidle" semantics the resource-timing predicate lacked.
    fn quiet_for(&self, quiet: Duration, now: Instant, floor: Instant) -> bool {
        self.in_flight.is_empty()
            && self
                .quiet_since
                .is_some_and(|since| now.saturating_duration_since(since.max(floor)) >= quiet)
    }

    /// The instant quiescence would be reached if no further request arrives, for scheduling the
    /// next re-check. `None` while requests are in flight, since only an event can make progress.
    fn quiet_deadline(&self, quiet: Duration, floor: Instant) -> Option<Instant> {
        if self.in_flight.is_empty() {
            self.quiet_since.map(|since| since.max(floor) + quiet)
        } else {
            None
        }
    }
}

struct ChromiumOwnerActor<D> {
    artifact_identity: ChromiumArtifactIdentity,
    checkpoint_interception: Option<checkpoints::RestoreInterception>,
    deferred_checkpoint_events: VecDeque<CdpIncoming>,
    client: CdpClient,
    events: mpsc::Receiver<CdpIncoming>,
    driver: VerifiedChromiumDriverOwner,
    ingress: Arc<TargetManagerIngress<D>>,
    mailbox: Weak<OwnerMailbox>,
    shard_fence: ShardFence,
    /// Immutable defaults selected and verified by the production sandbox launch.
    /// None is the unqualified, legacy CDP fixture constructor.
    process_profile: Option<ChromiumProcessProfile>,
    egress_proxy_binding: Option<DedicatedEgressProxyBinding>,
    context_egress: ContextEgressRegistry,
    downloads: downloads::DownloadState,
    runtime_safety: Option<Arc<browserd_core::RuntimeSafetyCache>>,
    uploads: uploads::UploadState,
    command_timeout: Duration,
    /// TargetManager is the only producer of this bounded lane. Only its bootstrap
    /// stages and rejection cleanup can progress inside an existing page action.
    bootstrap_requests: mpsc::Receiver<OwnerRequest>,
    control_requests: mpsc::Receiver<OwnerRequest>,
    control_tasks: FuturesUnordered<control::ControlFuture>,
    bootstrap_in_progress: bool,
    /// An attached target with no owned context is a terminal transport violation,
    /// even when the active request reports the existing known rejection result.
    event_failed_closed: bool,
    shutdown: CancellationToken,
    routes: BTreeMap<String, TargetRouteEntry>,
    contexts: BTreeMap<String, ContextEntry>,
    context_by_session: BTreeMap<SessionId, String>,
    pending_pages: BTreeMap<String, PendingPage>,
    closed_page_tombstones: BTreeMap<PageId, SessionId>,
    retired_targets: BTreeMap<String, String>,
    retired_owned_targets: BTreeMap<String, RetiredOwnerTarget>,
    target_admissions: OwnerTargetAdmissions,
    /// Known forbidden kinds remain paused until the bootstrap barrier closes them.
    /// These exact routes never hold an accepted quota reservation or reach Resume.
    pending_policy_rejections: BTreeMap<String, PendingPolicyRejection>,
    /// Pinned before the disposal effect; late browser snapshots may outlive detach events.
    worker_disposals: BTreeMap<String, WorkerDisposalSnapshot>,
    admission_clock: Instant,
    next_target_incarnation: u64,
    next_snapshot_id: u64,
    node_engine: Arc<browserd_core::EngineInstance>,
    node_store: NodeHandleStore,
    frames: frames::FrameRegistry,
    active_frame_guard: Option<frames::FrameGuard>,
    active_approval: Option<approvals::ActiveApproval>,
    frame_action_active: bool,
    viewer: viewer::ViewerState,
}

struct OwnerActorContext<D> {
    artifact_identity: ChromiumArtifactIdentity,
    ingress: Arc<TargetManagerIngress<D>>,
    mailbox: Weak<OwnerMailbox>,
    shard_fence: ShardFence,
    process_profile: Option<ChromiumProcessProfile>,
    launch_spec: Option<LaunchSpec>,
    context_policy: Option<OwnerContextPolicy>,
    egress_proxy_binding: Option<DedicatedEgressProxyBinding>,
    downloads: downloads::DownloadState,
    uploads: uploads::UploadState,
    bootstrap_receiver: mpsc::Receiver<OwnerRequest>,
    control_receiver: mpsc::Receiver<OwnerRequest>,
    shutdown: CancellationToken,
}

impl<D: TargetManagerDrain> ChromiumOwnerActor<D> {
    fn new(
        client: CdpClient,
        events: mpsc::Receiver<CdpIncoming>,
        driver: VerifiedChromiumDriverOwner,
        context: OwnerActorContext<D>,
        command_timeout: Duration,
    ) -> Self {
        let context_egress = ContextEgressRegistry::new(
            context.context_policy,
            context.launch_spec,
            context.egress_proxy_binding.clone(),
        );
        Self {
            artifact_identity: context.artifact_identity,
            checkpoint_interception: None,
            deferred_checkpoint_events: VecDeque::new(),
            client,
            events,
            driver,
            ingress: context.ingress,
            mailbox: context.mailbox,
            node_engine: Arc::new(browserd_core::EngineInstance::Chromium(
                context.shard_fence.clone(),
            )),
            shard_fence: context.shard_fence,
            process_profile: context.process_profile,
            egress_proxy_binding: context.egress_proxy_binding,
            context_egress,
            downloads: context.downloads,
            runtime_safety: None,
            uploads: context.uploads,
            command_timeout,
            bootstrap_requests: context.bootstrap_receiver,
            control_requests: context.control_receiver,
            control_tasks: FuturesUnordered::new(),
            bootstrap_in_progress: false,
            event_failed_closed: false,
            shutdown: context.shutdown,
            routes: BTreeMap::new(),
            contexts: BTreeMap::new(),
            context_by_session: BTreeMap::new(),
            pending_pages: BTreeMap::new(),
            closed_page_tombstones: BTreeMap::new(),
            retired_targets: BTreeMap::new(),
            retired_owned_targets: BTreeMap::new(),
            target_admissions: OwnerTargetAdmissions::default(),
            pending_policy_rejections: BTreeMap::new(),
            worker_disposals: BTreeMap::new(),
            admission_clock: Instant::now(),
            next_target_incarnation: 1,
            // Starts at 1 so a minted snapshot id is never the 0 sentinel the node store treats as
            // "not from a snapshot" (as `query_all` handles are bound).
            next_snapshot_id: 1,
            frames: frames::FrameRegistry::default(),
            active_frame_guard: None,
            active_approval: None,
            frame_action_active: false,
            node_store: NodeHandleStore::new(NODE_STORE_CAPACITY, NODE_STORE_TTL),
            viewer: viewer::ViewerState::default(),
        }
    }

    async fn run(
        mut self,
        mut requests: mpsc::Receiver<OwnerRequest>,
        shutdown: CancellationToken,
    ) -> Result<(), ShardRuntimeError> {
        let mut failed = false;
        loop {
            let egress_expiry = self.context_egress.next_expiry();
            if egress_expiry.is_some_and(|deadline| Instant::now() >= deadline) {
                failed = true;
                break;
            }
            if self.service_downloads().await.is_err() {
                failed = true;
                break;
            }
            tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                control = self.control_requests.recv() => {
                    if control.ok_or(OwnerActorError::OutcomeUncertain).and_then(|control| self.start_control(control)).is_err() {
                        failed = true;
                        break;
                    }
                }
                completed = self.control_tasks.next(), if !self.control_tasks.is_empty() => {
                    if completed.ok_or(OwnerActorError::OutcomeUncertain).and_then(|completed| self.finish_control(completed)).is_err() {
                        failed = true;
                        break;
                    }
                }
                () = tokio::time::sleep_until(egress_expiry.unwrap_or_else(|| Instant::now() + Duration::from_secs(86_400)).into()), if egress_expiry.is_some() => {
                    failed = true;
                    break;
                }
                () = tokio::time::sleep(downloads::DOWNLOAD_TICK), if self.downloads.enabled() => {}
                incoming = self.events.recv() => {
                    match incoming {
                        Some(incoming) => {
                            if self.handle_incoming(incoming, None).is_err() {
                                failed = true;
                                break;
                            }
                        }
                        None => {
                            failed = true;
                            break;
                        }
                    }
                }
                bootstrap = self.bootstrap_requests.recv() => {
                    let Some(bootstrap) = bootstrap else {
                        failed = true;
                        break;
                    };
                    if self.handle_bootstrap_request(bootstrap, None).await.is_err() {
                        failed = true;
                        break;
                    }
                }
                request = requests.recv() => {
                    let Some(request) = request else {
                        break;
                    };
                    match request {
                        OwnerRequest::Shutdown => break,
                        request => {
                            if self.handle_request(request).await.is_err() {
                                failed = true;
                                break;
                            }
                        }
                    }
                }
            }
        }
        if let Some(mailbox) = self.mailbox.upgrade() {
            mailbox.mark_terminal();
            if failed {
                mailbox.fail_closed();
            }
        }
        if failed {
            self.ingress.fail_closed(TargetManagerEvent::TransportLost);
        }
        self.control_tasks.clear();
        self.driver.shutdown().await;
        if failed {
            Err(ShardRuntimeError::OutcomeUncertain)
        } else {
            Ok(())
        }
    }

    async fn handle_request(&mut self, request: OwnerRequest) -> Result<(), ()> {
        match request {
            OwnerRequest::Shutdown => return Ok(()),
            OwnerRequest::PendingDownloads {
                session_id,
                fence,
                limit,
                response,
            } => {
                let result =
                    self.active_context_for_session(&session_id)
                        .and_then(|(_, context)| {
                            if context.ownership.fence != fence {
                                return Err(OwnerActorError::UnknownOwnership);
                            }
                            self.downloads.pending(&session_id, &fence, limit)
                        });
                if response.send(result).is_err() {
                    return Err(());
                }
            }
            OwnerRequest::OpenDownload {
                completion,
                response,
            } => {
                let result = self
                    .active_context_for_session(&completion.session_id)
                    .and_then(|(_, context)| {
                        if context.ownership.fence != completion.fence
                            || context.ownership.tenant_id != completion.tenant_id
                        {
                            return Err(OwnerActorError::UnknownOwnership);
                        }
                        Ok(())
                    })
                    .and_then(|()| self.downloads.open(&completion));
                let failed = matches!(result, Err(OwnerActorError::OutcomeUncertain));
                if response.send(result).is_err() || failed {
                    return Err(());
                }
            }
            OwnerRequest::AcknowledgeDownload {
                completion,
                response,
            } => {
                let result = self
                    .active_context_for_session(&completion.session_id)
                    .and_then(|(_, context)| {
                        if context.ownership.fence != completion.fence
                            || context.ownership.tenant_id != completion.tenant_id
                        {
                            return Err(OwnerActorError::UnknownOwnership);
                        }
                        Ok(())
                    })
                    .and_then(|()| self.downloads.acknowledge(&completion));
                let failed = matches!(
                    result,
                    Err(OwnerActorError::OutcomeUncertain | OwnerActorError::StateOverflow)
                );
                if response.send(result).is_err() || failed {
                    return Err(());
                }
            }
            request @ OwnerRequest::Health { .. } => {
                self.start_control(request).map_err(|_| ())?;
            }
            OwnerRequest::EnableAutoAttachAndSnapshot { response } => {
                let result = self.enable_auto_attach_and_snapshot().await;
                let failed = result.is_err();
                if response.send(result).is_err() || failed {
                    return Err(());
                }
            }
            bootstrap @ (OwnerRequest::RunStage { .. } | OwnerRequest::CloseTarget { .. }) => {
                self.handle_bootstrap_request(bootstrap, None)
                    .await
                    .map_err(|_| ())?;
            }
            OwnerRequest::TargetRoute {
                target_id,
                response,
            } => {
                let result = Ok(self.routes.get(&target_id).map(|entry| entry.route.clone()));
                if response.send(result).is_err() {
                    return Err(());
                }
            }
            OwnerRequest::RegisterContextEgress {
                ownership,
                binding,
                valid_until,
                response,
            } => {
                let result =
                    self.context_egress
                        .register(ownership, *binding, valid_until, Instant::now());
                let failed = matches!(result, Err(OwnerActorError::StateOverflow));
                if response.send(result).is_err() || failed {
                    return Err(());
                }
            }
            OwnerRequest::RenewContextEgress {
                binding,
                valid_until,
                response,
            } => {
                let result = self
                    .context_egress
                    .renew(*binding, valid_until, Instant::now());
                let failed = result.is_err();
                if response.send(result).is_err() || failed {
                    return Err(());
                }
            }
            OwnerRequest::ConfirmContextEgressReleased { receipt, response } => {
                let result = self.context_egress.confirm_released(*receipt);
                if response.send(result).is_err() {
                    return Err(());
                }
            }
            OwnerRequest::CreateContext {
                tenant_id,
                session_id,
                fence,
                options,
                response,
            } => {
                let result = self
                    .create_context(
                        tenant_id,
                        session_id,
                        fence,
                        options.map(|options| *options),
                    )
                    .await;
                let failed = matches!(
                    result,
                    Err(OwnerActorError::StateOverflow
                        | OwnerActorError::Unavailable
                        | OwnerActorError::OutcomeUncertain)
                );
                if response.send(result).is_err() || failed {
                    return Err(());
                }
            }
            OwnerRequest::DisposeContext {
                session_id,
                fence,
                response,
            } => {
                let result = self.dispose_context(&session_id, &fence).await;
                let failed = matches!(
                    result,
                    Err(OwnerActorError::StateOverflow
                        | OwnerActorError::Unavailable
                        | OwnerActorError::OutcomeUncertain)
                );
                if response.send(result).is_err() || failed {
                    return Err(());
                }
            }
            OwnerRequest::DisposeContextVerified {
                session_id,
                fence,
                deadline,
                response,
            } => {
                let result = self
                    .dispose_context_verified(&session_id, &fence, deadline)
                    .await;
                let failed = matches!(
                    result,
                    Err(OwnerActorError::StateOverflow
                        | OwnerActorError::Unavailable
                        | OwnerActorError::OutcomeUncertain)
                );
                if response.send(result).is_err() || failed {
                    return Err(());
                }
            }
            OwnerRequest::VerifyContextDisposed {
                tenant_id,
                session_id,
                fence,
                deadline,
                response,
            } => {
                let result = self
                    .verify_context_disposed(&tenant_id, &session_id, &fence, deadline)
                    .await;
                let failed = result.is_err();
                if response.send(result).is_err() || failed {
                    return Err(());
                }
            }
            OwnerRequest::CreatePage {
                session_id,
                response,
            } => {
                let result = self.create_page(&session_id).await;
                let failed = matches!(
                    result,
                    Err(OwnerActorError::StateOverflow
                        | OwnerActorError::Unavailable
                        | OwnerActorError::OutcomeUncertain)
                );
                if response.send(result).is_err() || failed {
                    return Err(());
                }
            }
            OwnerRequest::ListPages {
                tenant_id,
                session_id,
                fence,
                response,
            } => {
                let result = self.list_pages(&tenant_id, &session_id, &fence);
                if response.send(result).is_err() {
                    return Err(());
                }
            }
            OwnerRequest::ClosePage {
                session_id,
                page_id,
                response,
            } => {
                let result = self.close_page(&session_id, &page_id).await;
                let failed = matches!(
                    result,
                    Err(OwnerActorError::StateOverflow
                        | OwnerActorError::Unavailable
                        | OwnerActorError::OutcomeUncertain)
                );
                if response.send(result).is_err() || failed {
                    return Err(());
                }
            }
            OwnerRequest::ActivatePage {
                session_id,
                page_id,
                response,
            } => {
                let result = self.activate_page(&session_id, &page_id).await;
                let failed = matches!(
                    result,
                    Err(OwnerActorError::StateOverflow
                        | OwnerActorError::Unavailable
                        | OwnerActorError::OutcomeUncertain)
                );
                if response.send(result).is_err() || failed {
                    return Err(());
                }
            }
            OwnerRequest::ViewerRebind {
                session_id,
                page_id,
                fence,
                response,
            } => {
                let result = self.viewer_rebind(&session_id, &page_id, &fence);
                let failed = matches!(
                    result,
                    Err(OwnerActorError::StateOverflow
                        | OwnerActorError::Unavailable
                        | OwnerActorError::OutcomeUncertain)
                );
                if response.send(result).is_err() || failed {
                    return Err(());
                }
            }
            OwnerRequest::Viewer {
                session_id,
                page_id,
                fence,
                operation,
                response,
            } => {
                let result = self
                    .viewer_command(&session_id, &page_id, &fence, operation)
                    .await;
                let failed = matches!(
                    result,
                    Err(OwnerActorError::StateOverflow
                        | OwnerActorError::Unavailable
                        | OwnerActorError::OutcomeUncertain)
                );
                if response.send(result).is_err() || failed {
                    return Err(());
                }
            }
            OwnerRequest::CapturePage {
                session_id,
                page_id,
                command,
                request,
                store,
                deadline,
                response,
            } => {
                let result = self
                    .capture_page(&session_id, &page_id, command, request, store, deadline)
                    .await;
                let failed = matches!(
                    result,
                    Err(OwnerActorError::StateOverflow
                        | OwnerActorError::Unavailable
                        | OwnerActorError::OutcomeUncertain)
                );
                if let Err(undelivered) = response.send(result) {
                    if let Ok(mut capture) = undelivered.0
                        && let Some(mut sink) = capture.cleanup.take()
                    {
                        let _ = tokio::time::timeout(Duration::from_secs(2), sink.abort()).await;
                    }
                    return Err(());
                }
                if failed {
                    return Err(());
                }
            }
            OwnerRequest::PrepareLegacyApproval {
                query,
                deadline,
                response,
            } => {
                let result = self.prepare_legacy_node_approval(query, deadline).await;
                let failed = matches!(
                    result,
                    Err(OwnerActorError::OutcomeUncertain
                        | OwnerActorError::Unavailable
                        | OwnerActorError::StateOverflow)
                );
                if response.send(result).is_err() || failed {
                    return Err(());
                }
            }
            OwnerRequest::PrepareApproval {
                query,
                files,
                deadline,
                response,
            } => {
                let result = self.prepare_typed_approval(query, files, deadline).await;
                let failed = matches!(
                    result,
                    Err(OwnerActorError::OutcomeUncertain
                        | OwnerActorError::Unavailable
                        | OwnerActorError::StateOverflow)
                );
                if response.send(result).is_err() || failed {
                    return Err(());
                }
            }
            OwnerRequest::ExecutePreparedApproval {
                prepared,
                effect,
                deadline,
                response,
            } => {
                let result = self
                    .execute_typed_approval(prepared, effect, deadline)
                    .await;
                let failed = matches!(
                    result,
                    Err(OwnerActorError::OutcomeUncertain
                        | OwnerActorError::Unavailable
                        | OwnerActorError::StateOverflow)
                );
                if let Err(undelivered) = response.send(result) {
                    if let Ok(approvals::ApprovedResult::Capture(mut capture)) = undelivered.0
                        && let Some(mut cleanup) = capture.cleanup.take()
                    {
                        let _ = tokio::time::timeout(Duration::from_secs(2), cleanup.abort()).await;
                    }
                    return Err(());
                }
                if failed {
                    return Err(());
                }
            }
            OwnerRequest::CaptureCheckpoint {
                query,
                origins,
                deadline,
                response,
            } => {
                let result = self.capture_checkpoint(&query, &origins, deadline).await;
                let failed = matches!(
                    result,
                    Err(OwnerActorError::OutcomeUncertain
                        | OwnerActorError::Unavailable
                        | OwnerActorError::StateOverflow)
                );
                if response.send(result).is_err() || failed {
                    return Err(());
                }
            }
            OwnerRequest::RestoreCheckpoint {
                query,
                primary_page,
                snapshot,
                deadline,
                response,
            } => {
                let result = self
                    .restore_checkpoint(&query, &primary_page, snapshot, deadline)
                    .await;
                let failed = matches!(
                    result,
                    Err(OwnerActorError::OutcomeUncertain
                        | OwnerActorError::Unavailable
                        | OwnerActorError::StateOverflow)
                );
                if response.send(result).is_err() || failed {
                    return Err(());
                }
            }
            OwnerRequest::InspectSecretTarget {
                query,
                deadline,
                response,
            } => {
                let result = self.inspect_secret_target(&query, deadline).await;
                let failed = matches!(
                    result,
                    Err(OwnerActorError::StateOverflow
                        | OwnerActorError::Unavailable
                        | OwnerActorError::OutcomeUncertain)
                );
                if response.send(result).is_err() || failed {
                    return Err(());
                }
            }
            OwnerRequest::FillSecret {
                target,
                secret,
                deadline,
                response,
            } => {
                // The caller committed authorization before sending this private request. Only a
                // refusal before the credential was submitted is known; it leaves the shard intact.
                let result = self
                    .fill_secret(&target, secret, deadline)
                    .await
                    .map_err(|error| match error {
                        OwnerActorError::Rejected => OwnerActorError::Rejected,
                        _ => OwnerActorError::OutcomeUncertain,
                    });
                let failed = matches!(result, Err(OwnerActorError::OutcomeUncertain));
                if response.send(result).is_err() || failed {
                    return Err(());
                }
            }
            OwnerRequest::ExecutePageCommand {
                session_id,
                page_id,
                command,
                execution_fence,
                deadline,
                response,
            } => {
                let result = self
                    .execute_page_command(&session_id, &page_id, command, execution_fence, deadline)
                    .await;
                let failed = matches!(
                    result,
                    Err(OwnerActorError::StateOverflow
                        | OwnerActorError::Unavailable
                        | OwnerActorError::OutcomeUncertain)
                );
                if response.send(result).is_err() || failed {
                    return Err(());
                }
            }
            OwnerRequest::ObservePage {
                tenant_id,
                session_id,
                session_incarnation,
                page_id,
                node_ref,
                deadline,
                response,
            } => {
                let result = self
                    .observe_page(
                        &tenant_id,
                        &session_id,
                        session_incarnation,
                        &page_id,
                        node_ref.as_deref(),
                        deadline,
                    )
                    .await;
                let failed = matches!(
                    result,
                    Err(OwnerActorError::StateOverflow
                        | OwnerActorError::Unavailable
                        | OwnerActorError::OutcomeUncertain)
                );
                if response.send(result).is_err() || failed {
                    return Err(());
                }
            }
            OwnerRequest::ObserveEvaluatePage {
                tenant_id,
                session_id,
                session_incarnation,
                page_id,
                expected_fence,
                deadline,
                response,
            } => {
                let result = self
                    .observe_evaluate_page(
                        &tenant_id,
                        &session_id,
                        session_incarnation,
                        &page_id,
                        expected_fence.as_ref(),
                        deadline,
                    )
                    .await;
                let failed = matches!(
                    result,
                    Err(OwnerActorError::StateOverflow
                        | OwnerActorError::Unavailable
                        | OwnerActorError::OutcomeUncertain)
                );
                if response.send(result).is_err() || failed {
                    return Err(());
                }
            }
            OwnerRequest::ValidateSession {
                session_id,
                response,
            } => {
                let result = self.active_context_for_session(&session_id).map(|_| ());
                if response.send(result).is_err() {
                    return Err(());
                }
            }
        }
        if self.event_failed_closed {
            return Err(());
        }
        Ok(())
    }

    async fn enable_auto_attach_and_snapshot(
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

    async fn handle_bootstrap_request(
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
                self.reply_to_bootstrap(response, result, failed)
            }
            OwnerRequest::CloseTarget {
                target_id,
                response,
            } => {
                let result = Box::pin(self.close_target(&target_id, deadline)).await;
                let failed = result.is_err();
                self.reply_to_bootstrap(response, result, failed)
            }
            _ => Err(OwnerActorError::OutcomeUncertain),
        };
        self.bootstrap_in_progress = false;
        if self.event_failed_closed {
            return Err(OwnerActorError::UnknownOwnership);
        }
        result
    }

    fn reply_to_bootstrap<T>(
        &self,
        response: std_mpsc::SyncSender<Result<T, OwnerActorError>>,
        result: Result<T, OwnerActorError>,
        fatal: bool,
    ) -> Result<(), OwnerActorError> {
        if fatal {
            // A caller can immediately try to reuse the shard after receiving the error.
            // Close the mailbox before signaling drain so reentrant requests fail immediately.
            if let Some(mailbox) = self.mailbox.upgrade() {
                mailbox.mark_terminal();
            }
            self.ingress.taint_and_drain();
        }
        if response.send(result).is_err() || fatal {
            return Err(OwnerActorError::OutcomeUncertain);
        }
        Ok(())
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

    fn remember_retired_owner(
        &mut self,
        target: OwnerAdmissionTarget,
        ownership: ContextOwnership,
    ) -> Result<(), OwnerActorError> {
        if self.retired_owned_targets.len() >= MAX_RETIRED_TARGETS
            || self
                .retired_owned_targets
                .insert(
                    target.target_id.clone(),
                    RetiredOwnerTarget { target, ownership },
                )
                .is_some()
        {
            return Err(OwnerActorError::StateOverflow);
        }
        Ok(())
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

    async fn create_context(
        &mut self,
        tenant_id: TenantId,
        session_id: SessionId,
        fence: OwnershipFence,
        options: Option<WorkerSessionOptionsV1>,
    ) -> Result<CreatedPage, OwnerActorError> {
        let process_profile_matches = match self.process_profile.as_ref() {
            None => true,
            Some(ChromiumProcessProfile::BaselineV1) => options.is_none(),
            Some(ChromiumProcessProfile::NativeLocaleV1 {
                locale, time_zone, ..
            }) => options.as_ref().is_some_and(|options| {
                &options.locale == locale
                    && &options.timezone == time_zone
                    && options.user_agent.as_deref()
                        == self
                            .process_profile
                            .as_ref()
                            .and_then(ChromiumProcessProfile::user_agent)
            }),
        };
        let pooled = self
            .context_egress
            .policy()
            .is_some_and(OwnerContextPolicy::is_pooled);
        let options_context_conflict = if pooled {
            false
        } else if options.is_some() {
            !self.contexts.is_empty()
        } else {
            self.contexts
                .values()
                .any(|context| context.options.is_some())
        };
        if self.contexts.len() >= MAX_CONTEXTS_PER_SHARD
            || self.context_by_session.contains_key(&session_id)
            || fence.worker_id() != self.shard_fence.owner().worker_id()
            || fence.worker_epoch() != self.shard_fence.owner().worker_epoch().get()
            || fence.placement_version() == 0
            || fence.session_incarnation() == 0
            || options.as_ref().is_some_and(|options| !options.is_valid())
            || !process_profile_matches
            || options_context_conflict
            || (self.context_egress.policy().is_none()
                && self.egress_proxy_binding.as_ref().is_some_and(|binding| {
                    binding.tenant_id() != &tenant_id
                        || binding.egress_fence().session_id() != &session_id
                        || binding.egress_fence().session_incarnation().get()
                            != fence.session_incarnation()
                }))
        {
            return Err(OwnerActorError::Rejected);
        }
        let ownership = ContextOwnership {
            tenant_id: tenant_id.clone(),
            session_id: session_id.clone(),
            fence: fence.clone(),
        };
        if let Some(cache) = &self.runtime_safety {
            cache
                .with_fresh_snapshot(|snapshot| {
                    let live = self.contexts.len();
                    if snapshot
                        .chromium_build_disabled(&self.artifact_identity.binary_digest.to_string())
                        || snapshot.network_class_stopped(
                            options
                                .as_ref()
                                .map_or("public", |options| &options.network_class),
                        )
                        || (pooled && snapshot.force_dedicated_process())
                        || live >= usize::from(snapshot.max_contexts_per_shard())
                    {
                        Err(OwnerActorError::Rejected)
                    } else {
                        Ok(())
                    }
                })
                .map_err(|_| OwnerActorError::Rejected)??;
        }
        let egress_proxy = if self.context_egress.policy().is_some() {
            Some(self.context_egress.for_create(&ownership, Instant::now())?)
        } else {
            self.egress_proxy_binding.clone()
        };
        let mut context_parameters = json!({"disposeOnDetach": true});
        if let Some(binding) = egress_proxy.as_ref() {
            context_parameters["proxyServer"] =
                Value::String(format!("http://{}", binding.proxy_address()));
            context_parameters["proxyBypassList"] = Value::String("<-loopback>".to_owned());
        }
        let response = self
            .command_event_first(
                "Target.createBrowserContext",
                context_parameters,
                None,
                None,
                None,
                None,
            )
            .await?;
        let context_id = response
            .as_object()
            .ok_or(OwnerActorError::OutcomeUncertain)
            .and_then(|response| required_string(response, "browserContextId"))?;
        if self.contexts.contains_key(&context_id) {
            return Err(OwnerActorError::OutcomeUncertain);
        }
        if self
            .contexts
            .insert(
                context_id.clone(),
                ContextEntry {
                    checkpoint_restore_available: true,
                    ownership: ContextOwnership {
                        tenant_id,
                        session_id: session_id.clone(),
                        fence,
                    },
                    options,
                    emulation_owner_target_id: None,
                    lifecycle: ContextLifecycle::Active,
                    pages: BTreeMap::new(),
                    closing_pages: BTreeSet::new(),
                },
            )
            .is_some()
        {
            return Err(OwnerActorError::OutcomeUncertain);
        }
        if self
            .context_by_session
            .insert(session_id.clone(), context_id.clone())
            .is_some()
        {
            return Err(OwnerActorError::OutcomeUncertain);
        }
        if self.context_egress.policy().is_some() {
            self.context_egress.activated(&ownership)?;
        }
        self.target_admissions
            .register_context(
                &context_id,
                &self
                    .contexts
                    .get(&context_id)
                    .ok_or(OwnerActorError::OutcomeUncertain)?
                    .ownership,
            )
            .map_err(map_admission_error)?;
        if egress_proxy.is_some() {
            let allow_downloads = self.runtime_download_admission();
            // Record ownership before this effect, and never expose a target unless
            // the context-scoped deny policy is acknowledged by Chromium.
            self.command_event_first(
                "Browser.setDownloadBehavior",
                if allow_downloads {
                    json!({"behavior":"allowAndName", "browserContextId":context_id, "downloadPath":self.downloads.sandbox_path(), "eventsEnabled":true})
                } else {
                    json!({"behavior":"deny", "browserContextId":context_id, "eventsEnabled":true})
                },
                None,
                None,
                None,
                None,
            )
            .await
            .map_err(|_| OwnerActorError::OutcomeUncertain)?;
            self.downloads
                .runtime_modes
                .insert(context_id.clone(), allow_downloads);
        }
        self.create_page(&session_id).await
    }

    async fn dispose_context(
        &mut self,
        session_id: &SessionId,
        fence: &OwnershipFence,
    ) -> Result<(), OwnerActorError> {
        let context_id = self
            .context_by_session
            .get(session_id)
            .cloned()
            .ok_or(OwnerActorError::UnknownOwnership)?;
        let context = self
            .contexts
            .get(&context_id)
            .ok_or(OwnerActorError::OutcomeUncertain)?;
        if &context.ownership.fence != fence {
            return Err(OwnerActorError::UnknownOwnership);
        }
        match context.lifecycle {
            ContextLifecycle::Disposing => return Ok(()),
            ContextLifecycle::DisposeRequested => {
                return Err(OwnerActorError::OutcomeUncertain);
            }
            ContextLifecycle::Active => {}
        }
        let original_context = context.clone();
        let context_routes = |routes: &BTreeMap<String, TargetRouteEntry>| {
            routes
                .iter()
                .filter(|(_, route)| route.route.browser_context_id() == context_id)
                .map(|(target_id, route)| (target_id.clone(), route.clone()))
                .collect::<BTreeMap<_, _>>()
        };
        let original_routes = context_routes(&self.routes);
        if self.worker_disposals.contains_key(&context_id)
            || self.worker_disposals.len() >= MAX_CONTEXTS_PER_SHARD
        {
            return Err(OwnerActorError::OutcomeUncertain);
        }
        self.worker_disposals.insert(
            context_id.clone(),
            WorkerDisposalSnapshot {
                ownership: original_context.ownership.clone(),
                targets: original_routes
                    .iter()
                    .map(|(target, route)| (target.clone(), route.admission_target(target)))
                    .collect(),
                pending_pages: self
                    .pending_pages
                    .iter()
                    .filter(|(_, pending)| pending.context_id == context_id)
                    .map(|(target, pending)| (target.clone(), pending.page_id.clone()))
                    .collect(),
            },
        );
        self.target_admissions
            .mark_context_closing(&context_id, &original_context.ownership)
            .map_err(map_admission_error)?;
        self.contexts
            .get_mut(&context_id)
            .ok_or(OwnerActorError::OutcomeUncertain)?
            .lifecycle = ContextLifecycle::DisposeRequested;
        self.close_downloads(&context_id, None).await?;
        let result = self
            .command_event_first(
                "Target.disposeBrowserContext",
                json!({"browserContextId": context_id.clone()}),
                None,
                None,
                None,
                None,
            )
            .await;
        match result {
            Ok(_) => {
                self.contexts
                    .get_mut(&context_id)
                    .ok_or(OwnerActorError::OutcomeUncertain)?
                    .lifecycle = ContextLifecycle::Disposing;
                Ok(())
            }
            Err(OwnerActorError::Rejected) => {
                let mut requested_context = original_context;
                requested_context.lifecycle = ContextLifecycle::DisposeRequested;
                if self.contexts.get(&context_id) != Some(&requested_context)
                    || context_routes(&self.routes) != original_routes
                {
                    return Err(OwnerActorError::OutcomeUncertain);
                }
                self.contexts
                    .get_mut(&context_id)
                    .ok_or(OwnerActorError::OutcomeUncertain)?
                    .lifecycle = ContextLifecycle::Active;
                self.target_admissions
                    .restore_context_active(&context_id, &requested_context.ownership)
                    .map_err(map_admission_error)?;
                self.worker_disposals.remove(&context_id);
                Err(OwnerActorError::Rejected)
            }
            Err(error) => Err(error),
        }
    }

    async fn dispose_context_verified(
        &mut self,
        session_id: &SessionId,
        fence: &OwnershipFence,
        deadline: Instant,
    ) -> Result<Vec<String>, OwnerActorError> {
        if Instant::now() >= deadline {
            return Err(OwnerActorError::DeadlineBeforeDispatch);
        }
        let (_, context) = self.context_for_disposal(session_id, fence)?;
        let tenant_id = context.ownership.tenant_id.clone();
        self.dispose_context(session_id, fence).await?;
        self.verify_context_disposed(&tenant_id, session_id, fence, Some(deadline))
            .await
            .map_err(|_| OwnerActorError::OutcomeUncertain)
    }

    fn context_for_disposal(
        &self,
        session_id: &SessionId,
        fence: &OwnershipFence,
    ) -> Result<(&str, &ContextEntry), OwnerActorError> {
        let context_id = self
            .context_by_session
            .get(session_id)
            .ok_or(OwnerActorError::UnknownOwnership)?;
        let context = self
            .contexts
            .get(context_id)
            .ok_or(OwnerActorError::OutcomeUncertain)?;
        if context.ownership.session_id != *session_id || &context.ownership.fence != fence {
            return Err(OwnerActorError::UnknownOwnership);
        }
        Ok((context_id, context))
    }

    fn validate_disposal_snapshot(
        &self,
        context_id: &str,
        snapshot: &WorkerDisposalSnapshot,
    ) -> Result<(), OwnerActorError> {
        let context = self
            .contexts
            .get(context_id)
            .ok_or(OwnerActorError::OutcomeUncertain)?;
        if context.ownership != snapshot.ownership
            || context.lifecycle != ContextLifecycle::Disposing
            || self
                .context_by_session
                .get(&snapshot.ownership.session_id)
                .map(String::as_str)
                != Some(context_id)
            || self.worker_disposals.get(context_id) != Some(snapshot)
        {
            return Err(OwnerActorError::OutcomeUncertain);
        }
        for (target, saved) in &snapshot.targets {
            if let Some(current) = self.routes.get(target) {
                if current.admission_target(target) != *saved
                    || current.ownership() != snapshot.ownership
                {
                    return Err(OwnerActorError::OutcomeUncertain);
                }
            } else if self.retired_targets.get(target) != Some(&saved.flattened_session_id)
                || self.retired_owned_targets.get(target)
                    != Some(&RetiredOwnerTarget {
                        target: saved.clone(),
                        ownership: snapshot.ownership.clone(),
                    })
            {
                return Err(OwnerActorError::OutcomeUncertain);
            }
        }
        for (target, page) in &snapshot.pending_pages {
            if let Some(current) = self.pending_pages.get(target) {
                if current.context_id != context_id || &current.page_id != page {
                    return Err(OwnerActorError::OutcomeUncertain);
                }
            } else if self.closed_page_tombstones.get(page) != Some(&snapshot.ownership.session_id)
            {
                return Err(OwnerActorError::OutcomeUncertain);
            }
        }
        Ok(())
    }

    /// Classifies only exact, locally owned routes. A context-less worker is acceptable solely
    /// when its target ID/kind and pinned flattened route already establish its ownership.
    fn disposal_targets_present(
        &self,
        context_id: &str,
        snapshot: &WorkerDisposalSnapshot,
        infos: &[Value],
    ) -> Result<bool, OwnerActorError> {
        if infos.len() > 4_096 {
            return Err(OwnerActorError::StateOverflow);
        }
        let mut observed = BTreeSet::new();
        let mut closing_present = false;
        for info in infos {
            let info = info.as_object().ok_or(OwnerActorError::OutcomeUncertain)?;
            let id = required_string(info, "targetId")?;
            let kind = info
                .get("type")
                .and_then(Value::as_str)
                .map(target_kind)
                .ok_or(OwnerActorError::OutcomeUncertain)?;
            if !observed.insert(id.clone()) {
                return Err(OwnerActorError::OutcomeUncertain);
            }
            if let Some(saved) = snapshot.targets.get(&id) {
                if saved.kind != kind || !snapshot_context_matches(info, context_id, &kind) {
                    return Err(OwnerActorError::OutcomeUncertain);
                }
                closing_present = true;
            } else if snapshot.pending_pages.contains_key(&id) {
                if kind != TargetKind::Page
                    || info.get("browserContextId").and_then(Value::as_str) != Some(context_id)
                {
                    return Err(OwnerActorError::OutcomeUncertain);
                }
                closing_present = true;
            } else {
                let route = self
                    .routes
                    .get(&id)
                    .ok_or(OwnerActorError::UnknownOwnership)?;
                let sibling = self
                    .contexts
                    .get(route.route.browser_context_id())
                    .ok_or(OwnerActorError::UnknownOwnership)?;
                if route.route.browser_context_id() == context_id
                    || route.kind != kind
                    || sibling.ownership != route.ownership()
                    || self
                        .context_by_session
                        .get(&sibling.ownership.session_id)
                        .map(String::as_str)
                        != Some(route.route.browser_context_id())
                    || !snapshot_context_matches(info, route.route.browser_context_id(), &kind)
                {
                    return Err(OwnerActorError::OutcomeUncertain);
                }
                self.context_egress
                    .check_active(&sibling.ownership, Instant::now())?;
            }
        }
        Ok(closing_present)
    }

    fn validate_sibling_contexts(
        &self,
        closing: &str,
        ids: &[Value],
    ) -> Result<(), OwnerActorError> {
        if ids.len() > MAX_CONTEXTS_PER_SHARD {
            return Err(OwnerActorError::StateOverflow);
        }
        let mut observed = BTreeSet::new();
        for id in ids {
            let id = id
                .as_str()
                .filter(|id| valid_identifier(id))
                .ok_or(OwnerActorError::OutcomeUncertain)?;
            if id == closing || !observed.insert(id) {
                return Err(OwnerActorError::OutcomeUncertain);
            }
            let context = self
                .contexts
                .get(id)
                .ok_or(OwnerActorError::UnknownOwnership)?;
            if self
                .context_by_session
                .get(&context.ownership.session_id)
                .map(String::as_str)
                != Some(id)
                || context.ownership.fence.worker_id() != self.shard_fence.owner().worker_id()
                || context.ownership.fence.worker_epoch()
                    != self.shard_fence.owner().worker_epoch().get()
            {
                return Err(OwnerActorError::UnknownOwnership);
            }
            self.context_egress
                .check_active(&context.ownership, Instant::now())?;
        }
        for (id, context) in &self.contexts {
            if id != closing
                && context.lifecycle == ContextLifecycle::Active
                && !observed.contains(id.as_str())
            {
                return Err(OwnerActorError::OutcomeUncertain);
            }
        }
        Ok(())
    }

    async fn verify_context_disposed(
        &mut self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        fence: &OwnershipFence,
        requested_deadline: Option<Instant>,
    ) -> Result<Vec<String>, OwnerActorError> {
        let (context_id, context) = self.context_for_disposal(session_id, fence)?;
        if &context.ownership.tenant_id != tenant_id
            || context.lifecycle != ContextLifecycle::Disposing
        {
            return Err(OwnerActorError::UnknownOwnership);
        }
        let context_id = context_id.to_owned();
        // Request authorization above is a known rejection. Once an exact owned context is
        // Disposing, any failed absence proof leaves its resources and effect uncertain.
        async {
        let snapshot = self
            .worker_disposals
            .get(&context_id)
            .cloned()
            .ok_or(OwnerActorError::OutcomeUncertain)?;
        let deadline = self
            .lifecycle_deadline(requested_deadline)
            .min(Instant::now() + Duration::from_secs(3));
        loop {
            self.validate_disposal_snapshot(&context_id, &snapshot)?;
            let targets = self
                .command_event_first(
                    "Target.getTargets",
                    json!({}),
                    None,
                    None,
                    None,
                    Some(deadline),
                )
                .await?;
            self.validate_disposal_snapshot(&context_id, &snapshot)?;
            let infos = targets
                .get("targetInfos")
                .and_then(Value::as_array)
                .ok_or(OwnerActorError::OutcomeUncertain)?;
            if !self.disposal_targets_present(&context_id, &snapshot, infos)? {
                break;
            }
            let wake = (Instant::now() + Duration::from_millis(25)).min(deadline);
            tokio::select! {
                biased;
                () = self.shutdown.cancelled() => return Err(OwnerActorError::OutcomeUncertain),
                control = self.control_requests.recv() => {
                    self.start_control(control.ok_or(OwnerActorError::OutcomeUncertain)?)?;
                }
                completed = self.control_tasks.next(), if !self.control_tasks.is_empty() => {
                    self.finish_control(completed.ok_or(OwnerActorError::OutcomeUncertain)?)?;
                }
                incoming = self.events.recv() => {
                    self.handle_incoming(incoming.ok_or(OwnerActorError::OutcomeUncertain)?, None)?;
                }
                () = tokio::time::sleep_until(wake.into()) => {}
            }
            if Instant::now() >= deadline {
                return Err(OwnerActorError::OutcomeUncertain);
            }
        }
        let contexts = self
            .command_event_first(
                "Target.getBrowserContexts",
                json!({}),
                None,
                None,
                None,
                Some(deadline),
            )
            .await?;
        self.validate_disposal_snapshot(&context_id, &snapshot)?;
        let ids = contexts
            .get("browserContextIds")
            .and_then(Value::as_array)
            .ok_or(OwnerActorError::OutcomeUncertain)?;
        self.validate_sibling_contexts(&context_id, ids)?;
        for (target, saved) in &snapshot.targets {
            if let Some(route) = self.routes.get(target).cloned() {
                self.frames.retire_target(target)?;
                self.downloads.retire_target(target);
                confirm_target_retirement(
                    &mut self.target_admissions,
                    &mut self.pending_policy_rejections,
                    saved,
                    &snapshot.ownership,
                )?;
                if self.retired_targets.len() >= MAX_RETIRED_TARGETS
                    || self
                        .retired_targets
                        .insert(target.clone(), saved.flattened_session_id.clone())
                        .is_some()
                {
                    return Err(OwnerActorError::StateOverflow);
                }
                self.routes.remove(target);
                self.remember_retired_owner(saved.clone(), snapshot.ownership.clone())?;
                if let Some(page) = route.page_id {
                    self.downloads.retire_page(&page);
                    let context = self
                        .contexts
                        .get_mut(&context_id)
                        .ok_or(OwnerActorError::OutcomeUncertain)?;
                    if context.pages.remove(&page).as_deref() != Some(target.as_str())
                        || self.closed_page_tombstones.len() >= MAX_CLOSED_PAGE_TOMBSTONES
                        || self
                            .closed_page_tombstones
                            .insert(page.clone(), session_id.clone())
                            .is_some()
                    {
                        return Err(OwnerActorError::OutcomeUncertain);
                    }
                    context.closing_pages.remove(&page);
                }
                self.ingress
                    .try_send(TargetManagerEvent::Detached {
                        target_id: target.clone(),
                    })
                    .map_err(|_| OwnerActorError::StateOverflow)?;
            }
        }
        for (target, page) in &snapshot.pending_pages {
            if self.pending_pages.remove(target).is_some()
                && (self.closed_page_tombstones.len() >= MAX_CLOSED_PAGE_TOMBSTONES
                    || self
                        .closed_page_tombstones
                        .insert(page.clone(), session_id.clone())
                        .is_some())
            {
                return Err(OwnerActorError::StateOverflow);
            }
        }
        let context = self
            .contexts
            .get(&context_id)
            .ok_or(OwnerActorError::OutcomeUncertain)?;
        if !context.pages.is_empty()
            || !context.closing_pages.is_empty()
            || self
                .routes
                .values()
                .any(|route| route.route.browser_context_id() == context_id)
            || self
                .pending_pages
                .values()
                .any(|pending| pending.context_id == context_id)
        {
            return Err(OwnerActorError::OutcomeUncertain);
        }
        self.downloads.forget_context(&context_id)?;
        self.uploads.forget_context(&context_id)?;
        self.frames.retire_context(&context_id);
        self.target_admissions
            .confirmed_context_disposal(&context_id, &snapshot.ownership)
            .map_err(map_admission_error)?;
        self.context_egress.disposed(&snapshot.ownership)?;
        self.worker_disposals.remove(&context_id);
        self.contexts.remove(&context_id);
        self.context_by_session.remove(session_id);
        Ok(snapshot
            .targets
            .into_keys()
            .chain(snapshot.pending_pages.into_keys())
            .collect())
        }
        .await
        .map_err(|_: OwnerActorError| OwnerActorError::OutcomeUncertain)
    }

    async fn create_page(
        &mut self,
        session_id: &SessionId,
    ) -> Result<CreatedPage, OwnerActorError> {
        let (context_id, page_count, has_options) = {
            let (context_id, context) = self.active_context_for_session(session_id)?;
            (
                context_id.to_owned(),
                context.pages.len(),
                context.options.is_some(),
            )
        };
        if has_options && page_count != 0 {
            return Err(OwnerActorError::Rejected);
        }
        if page_count >= MAX_PAGES_PER_CONTEXT {
            return Err(OwnerActorError::StateOverflow);
        }
        if page_count != 0
            && let Some(context) = self.contexts.get_mut(&context_id)
        {
            context.checkpoint_restore_available = false;
        }
        let response = self
            .command_event_first(
                "Target.createTarget",
                json!({
                    "url": "about:blank",
                    "browserContextId": context_id,
                    "background": false,
                }),
                None,
                None,
                None,
                None,
            )
            .await?;
        let target_id = response
            .as_object()
            .ok_or(OwnerActorError::OutcomeUncertain)
            .and_then(|response| required_string(response, "targetId"))?;
        if self.retired_targets.contains_key(&target_id) {
            return Err(OwnerActorError::OutcomeUncertain);
        }
        if let Some(route) = self.routes.get(&target_id) {
            if route.route.browser_context_id != context_id
                || route.route.owner_session_id != *session_id
                || route.kind != TargetKind::Page
            {
                return Err(OwnerActorError::OutcomeUncertain);
            }
            let page_id = route
                .page_id
                .clone()
                .ok_or(OwnerActorError::OutcomeUncertain)?;
            return Ok(CreatedPage { page_id, target_id });
        }
        if self.pending_pages.contains_key(&target_id) {
            return Err(OwnerActorError::OutcomeUncertain);
        }
        let page_id = PageId::new();
        if self
            .pending_pages
            .insert(
                target_id.clone(),
                PendingPage {
                    context_id,
                    page_id: page_id.clone(),
                },
            )
            .is_some()
        {
            return Err(OwnerActorError::OutcomeUncertain);
        }
        Ok(CreatedPage { page_id, target_id })
    }

    fn list_pages(
        &self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        fence: &OwnershipFence,
    ) -> Result<Vec<PageId>, OwnerActorError> {
        let (_, context) = self.active_context_for_session(session_id)?;
        if &context.ownership.tenant_id != tenant_id || &context.ownership.fence != fence {
            return Err(OwnerActorError::UnknownOwnership);
        }
        if context.options.is_some() {
            let owner_target_id = context
                .emulation_owner_target_id
                .as_deref()
                .ok_or(OwnerActorError::Rejected)?;
            let page_id = context
                .pages
                .iter()
                .find_map(|(page_id, target_id)| {
                    (target_id == owner_target_id).then(|| page_id.clone())
                })
                .ok_or(OwnerActorError::OutcomeUncertain)?;
            return Ok(vec![page_id]);
        }
        Ok(context.pages.keys().cloned().collect())
    }

    async fn close_page(
        &mut self,
        session_id: &SessionId,
        page_id: &PageId,
    ) -> Result<(), OwnerActorError> {
        if self
            .closed_page_tombstones
            .get(page_id)
            .is_some_and(|owner| owner == session_id)
        {
            return Ok(());
        }
        if self
            .active_context_for_session(session_id)?
            .1
            .closing_pages
            .contains(page_id)
        {
            return Ok(());
        }
        let (context_id, target_id, _) = self.owned_page_route(session_id, page_id)?;
        let context = self
            .contexts
            .get(&context_id)
            .ok_or(OwnerActorError::OutcomeUncertain)?;
        if context.lifecycle != ContextLifecycle::Active
            || context.emulation_owner_target_id.as_deref() == Some(target_id.as_str())
        {
            return Err(OwnerActorError::Rejected);
        }
        if self.downloads.enabled() {
            self.contexts
                .get_mut(&context_id)
                .ok_or(OwnerActorError::OutcomeUncertain)?
                .closing_pages
                .insert(page_id.clone());
            self.close_downloads(&context_id, Some(page_id)).await?;
        }
        let response = self
            .command_event_first(
                "Target.closeTarget",
                json!({"targetId": target_id}),
                None,
                None,
                None,
                None,
            )
            .await?;
        if response.get("success").and_then(Value::as_bool) != Some(true) {
            return Err(OwnerActorError::OutcomeUncertain);
        }
        if !self
            .contexts
            .get_mut(&context_id)
            .ok_or(OwnerActorError::OutcomeUncertain)?
            .closing_pages
            .insert(page_id.clone())
            && !self.downloads.enabled()
        {
            return Err(OwnerActorError::OutcomeUncertain);
        }
        Ok(())
    }

    async fn activate_page(
        &mut self,
        session_id: &SessionId,
        page_id: &PageId,
    ) -> Result<(), OwnerActorError> {
        let (_, target_id, _) = self.owned_page_route(session_id, page_id)?;
        self.command_event_first(
            "Target.activateTarget",
            json!({"targetId": target_id}),
            None,
            None,
            None,
            None,
        )
        .await
        .map(|_| ())
    }

    async fn execute_page_command(
        &mut self,
        session_id: &SessionId,
        page_id: &PageId,
        command: PageCommand,
        execution_fence: Option<PageExecutionFence>,
        deadline: Option<Instant>,
    ) -> Result<Value, OwnerActorError> {
        self.active_frame_guard = None;
        self.frame_action_active = true;
        let read_only_document_query = matches!(
            &command,
            PageCommand::QueryAll { .. }
                | PageCommand::GetText { .. }
                | PageCommand::GetHtml { .. }
                | PageCommand::GetAttribute { .. }
                | PageCommand::GetProperties { .. }
                | PageCommand::GetComputedStyle { .. }
                | PageCommand::ExtractTable { .. }
        );
        let mut result = self
            .execute_page_command_inner(session_id, page_id, command, execution_fence, deadline)
            .await;
        if read_only_document_query
            && matches!(
                result,
                Err(OwnerActorError::OutcomeUncertain | OwnerActorError::Rejected)
            )
            && self
                .active_frame_guard
                .as_ref()
                .is_some_and(|guard| self.observed_document_change(guard))
        {
            // These commands return no usable observation for the old epoch.
            // Mutations, arbitrary scripts and uncertain ownership never enter this branch.
            result = Err(OwnerActorError::DocumentChanged);
        }
        self.active_frame_guard = None;
        self.frame_action_active = false;
        result
    }

    async fn execute_page_command_inner(
        &mut self,
        session_id: &SessionId,
        page_id: &PageId,
        command: PageCommand,
        execution_fence: Option<PageExecutionFence>,
        deadline: Option<Instant>,
    ) -> Result<Value, OwnerActorError> {
        let (context_id, target_id, route) = self.owned_page_route(session_id, page_id)?;
        if let Some(context) = self.contexts.get_mut(&context_id) {
            context.checkpoint_restore_available = false;
        }
        let cdp_session_id = route.session_id().to_owned();
        let guarded = execution_fence.map(|fence| GuardedPageExecution {
            viewer_transform: None,
            target_id: target_id.clone(),
            fence,
        });
        match command {
            PageCommand::SetFiles { node_ref, files } => {
                self.execute_set_files(&target_id, cdp_session_id, &node_ref, files, deadline).await
            }
            PageCommand::Navigate { url, wait_until } => {
                let result = self
                    .command_event_first(
                        "Page.navigate",
                        json!({"url": url}),
                        Some(cdp_session_id),
                        None,
                        guarded,
                        deadline,
                    )
                    .await?;
                if result
                    .get("errorText")
                    .and_then(Value::as_str)
                    .is_some_and(|error| !error.is_empty())
                {
                    return Err(OwnerActorError::Rejected);
                }
                match result.get("loaderId") {
                    // Same-document navigations commit no new loader and fire no lifecycle.
                    None | Some(Value::Null) => {}
                    Some(Value::String(loader_id)) if valid_identifier(loader_id) => {
                        let loader_id = loader_id.clone();
                        self.await_document_lifecycle(&target_id, &loader_id, wait_until, deadline)
                            .await?;
                    }
                    Some(_) => return Err(OwnerActorError::OutcomeUncertain),
                }
                Ok(result)
            }
            PageCommand::Reload => {
                // The document live before the reload; the reload's own document arrives as
                // a later frameNavigated bearing a distinct loader.
                let prior_loader = self
                    .routes
                    .get(&target_id)
                    .and_then(|route| route.document.loader_id.clone());
                let result = self
                    .command_event_first(
                        "Page.reload",
                        json!({}),
                        Some(cdp_session_id),
                        None,
                        guarded,
                        deadline,
                    )
                    .await?;
                self.await_reload_lifecycle(
                    &target_id,
                    prior_loader.as_deref(),
                    WorkerNavigateWaitUntil::Load,
                    deadline,
                )
                .await?;
                Ok(result)
            }
            PageCommand::QueryAll { selector, frame_path } => {
                self.execute_frame_query(&target_id, guarded, &selector, &frame_path, deadline)
                    .await
            }
            PageCommand::GetText { node_ref } => {
                self.execute_get_text(&target_id, cdp_session_id, guarded, &node_ref, deadline)
                    .await
            }
            PageCommand::GetHtml { node_ref } => {
                self.execute_get_html(
                    &target_id,
                    cdp_session_id,
                    guarded,
                    node_ref.as_deref(),
                    deadline,
                )
                .await
            }
            PageCommand::GetAttribute { node_ref, name } => {
                self.execute_get_attribute(
                    &target_id,
                    cdp_session_id,
                    guarded,
                    &node_ref,
                    &name,
                    deadline,
                )
                .await
            }
            PageCommand::GetProperties { node_ref } => {
                let value = self
                    .call_function_on_node(
                        &target_id,
                        cdp_session_id,
                        guarded,
                        &node_ref,
                        NodeFunctionCall {
                            declaration: NODE_PROPERTIES_FUNCTION,
                            arguments: json!([]),
                        },
                        deadline,
                    )
                    .await?;
                Ok(json!({ "properties": value }))
            }
            PageCommand::GetComputedStyle { node_ref } => {
                let value = self
                    .call_function_on_node(
                        &target_id,
                        cdp_session_id,
                        guarded,
                        &node_ref,
                        NodeFunctionCall {
                            declaration: NODE_COMPUTED_STYLE_FUNCTION,
                            arguments: json!([]),
                        },
                        deadline,
                    )
                    .await?;
                Ok(json!({ "styles": value }))
            }
            PageCommand::ExtractTable { node_ref } => {
                let value = self
                    .call_function_on_node(
                        &target_id,
                        cdp_session_id,
                        guarded,
                        &node_ref,
                        NodeFunctionCall {
                            declaration: NODE_TABLE_FUNCTION,
                            arguments: json!([]),
                        },
                        deadline,
                    )
                    .await?;
                Ok(json!({ "rows": value }))
            }
            PageCommand::GoBack => {
                self.navigate_history(&target_id, cdp_session_id, guarded, -1, deadline)
                    .await
            }
            PageCommand::GoForward => {
                self.navigate_history(&target_id, cdp_session_id, guarded, 1, deadline)
                    .await
            }
            PageCommand::Click { node_ref } => {
                let point = self
                    .node_pointer_target(
                        &target_id,
                        &cdp_session_id,
                        guarded.clone(),
                        &node_ref,
                        deadline,
                    )
                    .await?;
                self.dispatch_mouse_click(&cdp_session_id, guarded, point, 1, deadline)
                    .await
                    .map_err(|_| OwnerActorError::OutcomeUncertain)
            }
            PageCommand::DoubleClick { node_ref } => {
                let point = self
                    .node_pointer_target(
                        &target_id,
                        &cdp_session_id,
                        guarded.clone(),
                        &node_ref,
                        deadline,
                    )
                    .await?;
                self.dispatch_mouse_click(&cdp_session_id, guarded.clone(), point, 1, deadline)
                    .await?;
                self.dispatch_mouse_click(&cdp_session_id, guarded, point, 2, deadline)
                    .await
                    .map_err(|_| OwnerActorError::OutcomeUncertain)
            }
            PageCommand::Hover { node_ref } => {
                let (x, y) = self
                    .node_pointer_target(
                        &target_id,
                        &cdp_session_id,
                        guarded.clone(),
                        &node_ref,
                        deadline,
                    )
                    .await?;
                self.command_event_first(
                    "Input.dispatchMouseEvent",
                    json!({"type": "mouseMoved", "x": x, "y": y}),
                    Some(cdp_session_id),
                    None,
                    guarded,
                    deadline,
                )
                .await.map_err(|error| if error == OwnerActorError::DeadlineBeforeDispatch { error } else { OwnerActorError::OutcomeUncertain })
            }
            PageCommand::Focus { node_ref } => {
                self.apply_node_mutation(
                    &target_id,
                    cdp_session_id,
                    guarded,
                    &node_ref,
                    NodeFunctionCall {
                        declaration: NODE_FOCUS_FUNCTION,
                        arguments: json!([]),
                    },
                    deadline,
                )
                .await
            }
            PageCommand::Blur { node_ref } => {
                self.apply_node_mutation(
                    &target_id,
                    cdp_session_id,
                    guarded,
                    &node_ref,
                    NodeFunctionCall {
                        declaration: NODE_BLUR_FUNCTION,
                        arguments: json!([]),
                    },
                    deadline,
                )
                .await
            }
            PageCommand::Check { node_ref } => {
                self.apply_node_mutation(
                    &target_id,
                    cdp_session_id,
                    guarded,
                    &node_ref,
                    NodeFunctionCall {
                        declaration: NODE_SET_CHECKED_FUNCTION,
                        arguments: json!([{ "value": true }]),
                    },
                    deadline,
                )
                .await
            }
            PageCommand::Uncheck { node_ref } => {
                self.apply_node_mutation(
                    &target_id,
                    cdp_session_id,
                    guarded,
                    &node_ref,
                    NodeFunctionCall {
                        declaration: NODE_SET_CHECKED_FUNCTION,
                        arguments: json!([{ "value": false }]),
                    },
                    deadline,
                )
                .await
            }
            PageCommand::Fill { node_ref, value } => {
                self.apply_node_mutation(
                    &target_id,
                    cdp_session_id,
                    guarded,
                    &node_ref,
                    NodeFunctionCall {
                        declaration: NODE_FILL_FUNCTION,
                        arguments: json!([{ "value": value }]),
                    },
                    deadline,
                )
                .await
            }
            PageCommand::SelectOption { node_ref, values } => {
                self.apply_node_mutation(
                    &target_id,
                    cdp_session_id,
                    guarded,
                    &node_ref,
                    NodeFunctionCall {
                        declaration: NODE_SELECT_FUNCTION,
                        arguments: json!([{ "value": values }]),
                    },
                    deadline,
                )
                .await
            }
            PageCommand::Evaluate { expression, guard } => {
                let mut params = json!({
                    "expression": expression,
                    "returnByValue": true,
                    "awaitPromise": true,
                });
                if let Some(guard) = guard {
                    if guard.frame.scope.page_id != *page_id
                        || guard.frame.scope.owner.session_id != *session_id
                    {
                        return Err(OwnerActorError::OutcomeUncertain);
                    }
                    self.validate_frame_guard(&guard.frame)
                        .map_err(|_| OwnerActorError::OutcomeUncertain)?;
                    params["uniqueContextId"] = json!(guard.frame.realm.unique_id);
                    self.active_frame_guard = Some(guard.frame);
                }
                let response = self
                    .command_event_first(
                        "Runtime.evaluate",
                        params,
                        Some(cdp_session_id),
                        None,
                        guarded,
                        deadline,
                    )
                    .await
                    .map_err(|error| match error {
                        OwnerActorError::DeadlineBeforeDispatch => error,
                        _ => OwnerActorError::OutcomeUncertain,
                    })?;
                // JavaScript may have changed the page before throwing. Preserve observation
                // capability without claiming known failure or exposing exception contents.
                if response.get("exceptionDetails").is_some() {
                    return Err(OwnerActorError::ScriptException);
                }
                let value = response
                    .get("result")
                    .and_then(|result| result.get("value"))
                    .cloned()
                    .unwrap_or(Value::Null);
                Ok(json!({ "value": value }))
            }
            PageCommand::WaitFor { predicate } => {
                self.await_condition(&cdp_session_id, guarded, &predicate, deadline)
                    .await
            }
            PageCommand::WaitForNetworkQuiet { quiet_ms } => {
                self.await_network_quiet(&target_id, guarded, quiet_ms, deadline)
                    .await
            }
            PageCommand::HandleDialog {
                accept,
                prompt_text,
            } => {
                let mut params = json!({ "accept": accept });
                if let Some(prompt_text) = prompt_text {
                    params["promptText"] = json!(prompt_text);
                }
                // Fails closed if no dialog is showing (CDP reports the error).
                self.command_event_first(
                    "Page.handleJavaScriptDialog",
                    params,
                    Some(cdp_session_id),
                    None,
                    guarded,
                    deadline,
                )
                .await
            }
            PageCommand::Snapshot => {
                self.capture_snapshot(page_id, &target_id, cdp_session_id, guarded, deadline)
                    .await
            }
            PageCommand::InsertText { text } => {
                self.command_event_first(
                    "Input.insertText",
                    json!({"text": text}),
                    Some(cdp_session_id),
                    None,
                    guarded,
                    deadline,
                )
                .await
            }
            PageCommand::PressKey { key } => {
                let stroke = resolve_key_stroke(&key).ok_or(OwnerActorError::Rejected)?;
                let mut down = json!({
                    "type": "keyDown",
                    "key": stroke.key,
                    "code": stroke.code,
                    "windowsVirtualKeyCode": stroke.virtual_key_code,
                    "nativeVirtualKeyCode": stroke.virtual_key_code,
                });
                if let Some(text) = &stroke.text {
                    down["text"] = json!(text);
                }
                self.command_event_first(
                    "Input.dispatchKeyEvent",
                    down,
                    Some(cdp_session_id.clone()),
                    None,
                    guarded.clone(),
                    deadline,
                )
                .await?;
                self.command_event_first(
                    "Input.dispatchKeyEvent",
                    json!({
                        "type": "keyUp",
                        "key": stroke.key,
                        "code": stroke.code,
                        "windowsVirtualKeyCode": stroke.virtual_key_code,
                        "nativeVirtualKeyCode": stroke.virtual_key_code,
                    }),
                    Some(cdp_session_id),
                    None,
                    guarded,
                    deadline,
                )
                .await
                .map_err(|_| OwnerActorError::OutcomeUncertain)
            }
            PageCommand::Scroll { delta_x, delta_y } => {
                self.command_event_first(
                    "Input.dispatchMouseEvent",
                    json!({
                        "type": "mouseWheel",
                        "x": 0,
                        "y": 0,
                        "deltaX": delta_x,
                        "deltaY": delta_y,
                    }),
                    Some(cdp_session_id),
                    None,
                    guarded,
                    deadline,
                )
                .await
            }
            PageCommand::ReadUrl => {
                self.command_event_first(
                    "Runtime.evaluate",
                    json!({"expression": "globalThis.location.href", "returnByValue": true, "awaitPromise": false}),
                    Some(cdp_session_id),
                    None,
                    guarded,
                    deadline,
                )
                .await
            }
            PageCommand::ReadTitle => {
                self.command_event_first(
                    "Runtime.evaluate",
                    json!({"expression": "globalThis.document.title", "returnByValue": true, "awaitPromise": false}),
                    Some(cdp_session_id),
                    None,
                    guarded,
                    deadline,
                )
                .await
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn observe_evaluate_page(
        &mut self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        session_incarnation: u64,
        page_id: &PageId,
        expected_fence: Option<&OwnershipFence>,
        deadline: Option<Instant>,
    ) -> Result<ObservedEvaluatePage, OwnerActorError> {
        let (context_id, target_id, route) = self.owned_page_route(session_id, page_id)?;
        if route.tenant_id() != tenant_id
            || route.ownership_fence().session_incarnation() != session_incarnation
            || expected_fence.is_some_and(|expected| route.ownership_fence() != expected)
        {
            return Err(OwnerActorError::UnknownOwnership);
        }
        if expected_fence.is_some()
            && self
                .contexts
                .get(&context_id)
                .and_then(|context| context.options.as_ref())
                .is_none_or(|options| options.feature_profile != "privileged")
        {
            return Err(OwnerActorError::Rejected);
        }
        let before = self
            .routes
            .get(&target_id)
            .cloned()
            .ok_or(OwnerActorError::OutcomeUncertain)?;
        let main = self.main_frame_guard(&target_id)?;
        let response = self
            .command_event_first(
                "Page.getFrameTree",
                json!({}),
                Some(route.session_id().to_owned()),
                None,
                Some(GuardedPageExecution {
                    viewer_transform: None,
                    target_id: target_id.clone(),
                    fence: PageExecutionFence {
                        target_incarnation: before.target_incarnation,
                        frame_document_epoch: before.frame_document_epoch,
                        url_revision: before.url_revision,
                    },
                }),
                deadline,
            )
            .await?;
        self.validate_frame_guard(&main)
            .map_err(|_| OwnerActorError::Rejected)?;
        let (_, current_target, current_route) = self.owned_page_route(session_id, page_id)?;
        let current = self
            .routes
            .get(&target_id)
            .ok_or(OwnerActorError::OutcomeUncertain)?;
        if current_target != target_id
            || current_route != route
            || current.target_incarnation != before.target_incarnation
            || current.frame_document_epoch != before.frame_document_epoch
            || current.url_revision != before.url_revision
        {
            return Err(OwnerActorError::Rejected);
        }
        let frame = response
            .get("frameTree")
            .and_then(|tree| tree.get("frame"))
            .ok_or(OwnerActorError::Rejected)?;
        if frame.get("id").and_then(Value::as_str) != Some(main.scope.frame_id.as_str())
            || frame.get("parentId").is_some()
        {
            return Err(OwnerActorError::Rejected);
        }
        let raw_origin = frame
            .get("securityOrigin")
            .and_then(Value::as_str)
            .filter(|origin| origin.len() <= 8_192)
            .ok_or(OwnerActorError::Rejected)?;
        let origin =
            browserd_policy::Origin::parse(raw_origin).map_err(|_| OwnerActorError::Rejected)?;
        if origin.as_str() != raw_origin {
            return Err(OwnerActorError::Rejected);
        }
        let page = ObservedPage {
            tenant_id: route.tenant_id().clone(),
            session_id: session_id.clone(),
            session_incarnation,
            target_incarnation: before.target_incarnation,
            frame_document_epoch: main.epoch,
            url_revision: before.url_revision,
            origin: raw_origin.to_owned(),
            node_valid: true,
        };
        Ok(ObservedEvaluatePage {
            page,
            guard: EvaluateExecutionGuard {
                frame: main,
                page: PageExecutionFence {
                    target_incarnation: before.target_incarnation,
                    frame_document_epoch: before.frame_document_epoch,
                    url_revision: before.url_revision,
                },
            },
        })
    }

    async fn observe_page(
        &mut self,
        tenant_id: &TenantId,
        session_id: &SessionId,
        session_incarnation: u64,
        page_id: &PageId,
        node_ref: Option<&str>,
        deadline: Option<Instant>,
    ) -> Result<ObservedPage, OwnerActorError> {
        let (_, target_id, route) = self.owned_page_route(session_id, page_id)?;
        if route.tenant_id() != tenant_id
            || route.ownership_fence().session_incarnation() != session_incarnation
        {
            return Err(OwnerActorError::UnknownOwnership);
        }
        // Pin the document before asking for its origin, so the origin and the epochs returned
        // below are known to describe the same document.
        let fence = {
            let entry = self
                .routes
                .get(&target_id)
                .ok_or(OwnerActorError::OutcomeUncertain)?;
            PageExecutionFence {
                target_incarnation: entry.target_incarnation,
                frame_document_epoch: entry.frame_document_epoch,
                url_revision: entry.url_revision,
            }
        };
        let main = self.main_frame_guard(&target_id)?;
        // The origin comes from the browser's frame tree, never from page script: `globalThis`
        // and everything reachable from it are page-writable, so a script-read origin could be
        // spoofed into the approval binding.
        let response = self
            .command_event_first(
                "Page.getFrameTree",
                json!({}),
                Some(route.session_id().to_owned()),
                None,
                None,
                deadline,
            )
            .await?;
        // Events that precede the response are applied before it is returned, so a commit the
        // frame tree could reflect has already moved the route. A moved document is a known,
        // effect-free refusal rather than an uncertain outcome: the observation is read-only, and
        // failing the shard closed would let any page tear down every session on it by navigating.
        self.validate_frame_guard(&main)?;
        let entry = self
            .routes
            .get(&target_id)
            .ok_or(OwnerActorError::OutcomeUncertain)?;
        if entry.target_incarnation != fence.target_incarnation
            || entry.frame_document_epoch != fence.frame_document_epoch
            || entry.url_revision != fence.url_revision
        {
            return Err(OwnerActorError::Rejected);
        }
        let frame = response
            .pointer("/frameTree/frame")
            .ok_or(OwnerActorError::Rejected)?;
        if frame.get("id").and_then(Value::as_str) != Some(main.scope.frame_id.as_str())
            || frame.get("parentId").is_some()
        {
            return Err(OwnerActorError::Rejected);
        }
        // Approvals bind only to a canonical tuple HTTP(S) origin. An opaque document (a fresh
        // `about:blank`, `data:`, a CSP-sandboxed page) reports no tuple origin and is refused
        // rather than coerced into one.
        let origin = frame
            .get("securityOrigin")
            .and_then(Value::as_str)
            .filter(|origin| origin.len() <= 8_192)
            .filter(|origin| {
                browserd_policy::Origin::parse(origin)
                    .is_ok_and(|parsed| parsed.as_str() == *origin)
            })
            .ok_or(OwnerActorError::Rejected)?
            .to_owned();
        // A node-bearing proposal is valid only if its handle still resolves in this document;
        // the store enforces the session/target/epoch staleness bound.
        let node_valid = match node_ref {
            None => true,
            Some(node_ref) => self.resolve_node_backend_id(&target_id, node_ref).is_ok(),
        };
        let route = self
            .routes
            .get(&target_id)
            .ok_or(OwnerActorError::OutcomeUncertain)?;
        if route.route.owner_session_id != *session_id {
            return Err(OwnerActorError::OutcomeUncertain);
        }
        Ok(ObservedPage {
            tenant_id: route.route.tenant_id.clone(),
            session_id: route.route.owner_session_id.clone(),
            session_incarnation: route.route.ownership_fence.session_incarnation(),
            target_incarnation: route.target_incarnation,
            frame_document_epoch: route.frame_document_epoch,
            url_revision: route.url_revision,
            origin,
            node_valid,
        })
    }

    fn active_context_for_session(
        &self,
        session_id: &SessionId,
    ) -> Result<(&str, &ContextEntry), OwnerActorError> {
        let context_id = self
            .context_by_session
            .get(session_id)
            .ok_or(OwnerActorError::UnknownOwnership)?;
        let context = self
            .contexts
            .get(context_id)
            .ok_or(OwnerActorError::OutcomeUncertain)?;
        if context.lifecycle != ContextLifecycle::Active
            || context.ownership.session_id != *session_id
        {
            return Err(OwnerActorError::UnknownOwnership);
        }
        self.context_egress
            .check_active(&context.ownership, Instant::now())?;
        Ok((context_id, context))
    }

    fn owned_page_route(
        &self,
        session_id: &SessionId,
        page_id: &PageId,
    ) -> Result<(String, String, ChromiumTargetRoute), OwnerActorError> {
        let (context_id, context) = self.active_context_for_session(session_id)?;
        let target_id = context
            .pages
            .get(page_id)
            .ok_or(OwnerActorError::UnknownOwnership)?;
        if context.options.is_some()
            && context.emulation_owner_target_id.as_deref() != Some(target_id.as_str())
        {
            return Err(OwnerActorError::Rejected);
        }
        if context.closing_pages.contains(page_id) {
            return Err(OwnerActorError::Rejected);
        }
        let route = self
            .routes
            .get(target_id)
            .ok_or(OwnerActorError::OutcomeUncertain)?;
        if route.page_id.as_ref() != Some(page_id)
            || route.route.browser_context_id != context_id
            || route.route.owner_session_id != *session_id
        {
            return Err(OwnerActorError::OutcomeUncertain);
        }
        Ok((
            context_id.to_owned(),
            target_id.to_owned(),
            route.route.clone(),
        ))
    }

    /// Latest instant a lifecycle wait may sleep to.
    ///
    /// Bounded by the actor command timeout and, when the action carries a deadline, by a
    /// margin before that deadline so the mailbox reply is delivered ahead of its own
    /// expiry rather than racing it.
    fn lifecycle_deadline(&self, deadline: Option<Instant>) -> Instant {
        let capped = Instant::now() + self.command_timeout;
        let bounded = deadline.map_or(capped, |deadline| {
            deadline
                .checked_sub(LIFECYCLE_DEADLINE_RESPONSE_MARGIN)
                .unwrap_or(deadline)
                .min(capped)
        });
        self.context_command_deadline(bounded)
    }

    fn context_command_deadline(&self, deadline: Instant) -> Instant {
        self.context_egress
            .next_expiry()
            .map_or(deadline, |lease| deadline.min(lease))
    }

    fn ensure_context_wait_lease(&self) -> Result<(), OwnerActorError> {
        if self
            .context_egress
            .next_expiry()
            .is_some_and(|lease| lease <= Instant::now())
        {
            Err(OwnerActorError::OutcomeUncertain)
        } else {
            Ok(())
        }
    }

    fn context_wait_timeout(&self) -> OwnerActorError {
        self.ensure_context_wait_lease()
            .err()
            .unwrap_or(OwnerActorError::NavigationTimeout)
    }

    /// Waits until the main-frame document committed for `loader_id` reaches `wait_until`.
    ///
    /// Lifecycle events are recorded by `handle_incoming` regardless of whether they arrive
    /// before or after the `Page.navigate` response, so this only observes route state and
    /// keeps draining the event stream. The wait is bounded by the action deadline (less the
    /// mailbox response margin) and the per-command timeout cap; an expired bound is a known
    /// timeout because the navigate itself was acknowledged and the browser state stays
    /// observable.
    async fn await_document_lifecycle(
        &mut self,
        target_id: &str,
        loader_id: &str,
        wait_until: WorkerNavigateWaitUntil,
        deadline: Option<Instant>,
    ) -> Result<(), OwnerActorError> {
        let expires_at = self.lifecycle_deadline(deadline);
        let expires = tokio::time::sleep_until(expires_at.into());
        tokio::pin!(expires);
        let mut committed = false;
        loop {
            self.ensure_context_wait_lease()?;
            self.service_downloads().await?;
            let route = self
                .routes
                .get(target_id)
                .ok_or(OwnerActorError::OutcomeUncertain)?;
            match route.document.loader_id.as_deref() {
                Some(current) if current == loader_id => {
                    committed = true;
                    let satisfied = match wait_until {
                        WorkerNavigateWaitUntil::Domcontentloaded => {
                            route.document.dom_content_loaded || route.document.loaded
                        }
                        WorkerNavigateWaitUntil::Load => route.document.loaded,
                    };
                    if satisfied {
                        return Ok(());
                    }
                }
                _ if committed => return Err(OwnerActorError::NavigationInterrupted),
                _ => {}
            }
            tokio::select! {
                biased;
                () = self.shutdown.cancelled() => return Err(OwnerActorError::OutcomeUncertain),
                control = self.control_requests.recv() => {
                    self.start_control(control.ok_or(OwnerActorError::OutcomeUncertain)?)?;
                }
                completed = self.control_tasks.next(), if !self.control_tasks.is_empty() => {
                    self.finish_control(completed.ok_or(OwnerActorError::OutcomeUncertain)?)?;
                }
                () = tokio::time::sleep(downloads::DOWNLOAD_TICK), if self.downloads.enabled() => {}
                () = &mut expires => return Err(self.context_wait_timeout()),
                bootstrap = self.bootstrap_requests.recv(), if !self.bootstrap_in_progress => {
                    let bootstrap = bootstrap.ok_or(OwnerActorError::OutcomeUncertain)?;
                    self.handle_bootstrap_request(bootstrap, Some(expires_at)).await?;
                }
                incoming = self.events.recv() => {
                    let incoming = incoming.ok_or(OwnerActorError::OutcomeUncertain)?;
                    self.handle_incoming(incoming, None)?;
                }
            }
        }
    }

    /// Awaits the fresh main-frame document a `Page.reload` commits.
    ///
    /// Unlike `Page.navigate`, `Page.reload` returns no `loaderId`, so the reload cannot
    /// name its own document up front. Instead it waits for the next `Page.frameNavigated`
    /// to commit a loader distinct from `prior_loader` — the document that was live when the
    /// reload was issued — then defers to the shared lifecycle wait on that fresh loader.
    async fn await_reload_lifecycle(
        &mut self,
        target_id: &str,
        prior_loader: Option<&str>,
        wait_until: WorkerNavigateWaitUntil,
        deadline: Option<Instant>,
    ) -> Result<(), OwnerActorError> {
        let expires_at = self.lifecycle_deadline(deadline);
        let expires = tokio::time::sleep_until(expires_at.into());
        tokio::pin!(expires);
        loop {
            self.ensure_context_wait_lease()?;
            self.service_downloads().await?;
            let route = self
                .routes
                .get(target_id)
                .ok_or(OwnerActorError::OutcomeUncertain)?;
            match route.document.loader_id.as_deref() {
                Some(fresh) if Some(fresh) != prior_loader => {
                    let fresh = fresh.to_owned();
                    return self
                        .await_document_lifecycle(target_id, &fresh, wait_until, deadline)
                        .await;
                }
                _ => {}
            }
            tokio::select! {
                biased;
                () = self.shutdown.cancelled() => return Err(OwnerActorError::OutcomeUncertain),
                control = self.control_requests.recv() => {
                    self.start_control(control.ok_or(OwnerActorError::OutcomeUncertain)?)?;
                }
                completed = self.control_tasks.next(), if !self.control_tasks.is_empty() => {
                    self.finish_control(completed.ok_or(OwnerActorError::OutcomeUncertain)?)?;
                }
                () = tokio::time::sleep(downloads::DOWNLOAD_TICK), if self.downloads.enabled() => {}
                () = &mut expires => return Err(self.context_wait_timeout()),
                bootstrap = self.bootstrap_requests.recv(), if !self.bootstrap_in_progress => {
                    let bootstrap = bootstrap.ok_or(OwnerActorError::OutcomeUncertain)?;
                    self.handle_bootstrap_request(bootstrap, Some(expires_at)).await?;
                }
                incoming = self.events.recv() => {
                    let incoming = incoming.ok_or(OwnerActorError::OutcomeUncertain)?;
                    self.handle_incoming(incoming, None)?;
                }
            }
        }
    }

    /// Resolves the document state a node handle binds to, read from the owned route.
    fn node_document_state(&self, target_id: &str) -> Result<NodeDocumentState, OwnerActorError> {
        let entry = self
            .routes
            .get(target_id)
            .ok_or(OwnerActorError::OutcomeUncertain)?;
        Ok(NodeDocumentState {
            session_incarnation: SessionIncarnation::new(
                entry.route.ownership_fence.session_incarnation(),
            ),
            target_incarnation: TargetIncarnation::new(entry.target_incarnation),
            frame_document_epoch: DocumentEpoch::new(entry.frame_document_epoch),
            url_revision: entry.url_revision,
        })
    }

    /// Captures a normalized snapshot: accessibility semantics joined with layout bounds, each
    /// node addressed by an opaque handle bound to the current document (SPEC §16). Raw CDP
    /// identifiers never reach the response — only the opaque `node_ref` does. Screenshot capture
    /// and device-pixel-ratio are deferred to the artifact work (BRD-006).
    async fn capture_snapshot(
        &mut self,
        page_id: &PageId,
        target_id: &str,
        cdp_session_id: String,
        guarded: Option<GuardedPageExecution>,
        deadline: Option<Instant>,
    ) -> Result<Value, OwnerActorError> {
        let main_frame = self.main_frame_guard(target_id)?;
        self.active_frame_guard = Some(main_frame.clone());
        let before = self.node_document_state(target_id)?;
        let mut ax_tree = self
            .command_event_first(
                "Accessibility.getFullAXTree",
                json!({"frameId": main_frame.scope.frame_id.as_str()}),
                Some(cdp_session_id.clone()),
                None,
                guarded.clone(),
                deadline,
            )
            .await?;
        let dom_snapshot = self
            .command_event_first(
                "DOMSnapshot.captureSnapshot",
                json!({ "computedStyles": [] }),
                Some(cdp_session_id.clone()),
                None,
                guarded.clone(),
                deadline,
            )
            .await?;
        let layout_metrics = self
            .command_event_first(
                "Page.getLayoutMetrics",
                json!({}),
                Some(cdp_session_id),
                None,
                guarded,
                deadline,
            )
            .await?;
        // Each guarded command aborts on a document change, so reaching here means the three
        // captures observed one document; compare its state before and after to label consistency.
        let after = self.node_document_state(target_id)?;
        let consistency = if before.frame_document_epoch == after.frame_document_epoch
            && before.url_revision == after.url_revision
        {
            "near_consistent"
        } else {
            "changed_during_capture"
        };

        self.validate_frame_guard(&main_frame)?;
        let strings = dom_snapshot
            .get("strings")
            .and_then(Value::as_array)
            .ok_or(OwnerActorError::OutcomeUncertain)?;
        let documents = dom_snapshot
            .get("documents")
            .and_then(Value::as_array)
            .ok_or(OwnerActorError::OutcomeUncertain)?;
        let mut main_backends = BTreeSet::new();
        for document in documents {
            let frame_id = document
                .get("frameId")
                .and_then(Value::as_u64)
                .and_then(|index| usize::try_from(index).ok())
                .and_then(|index| strings.get(index))
                .and_then(Value::as_str);
            if frame_id == Some(main_frame.scope.frame_id.as_str()) {
                for backend in document
                    .pointer("/nodes/backendNodeId")
                    .and_then(Value::as_array)
                    .ok_or(OwnerActorError::OutcomeUncertain)?
                {
                    main_backends
                        .insert(backend.as_u64().ok_or(OwnerActorError::OutcomeUncertain)?);
                }
            }
        }
        if let Some(nodes) = ax_tree.get_mut("nodes").and_then(Value::as_array_mut) {
            nodes.retain(|node| {
                node.get("backendDOMNodeId")
                    .and_then(Value::as_u64)
                    .is_some_and(|backend| main_backends.contains(&backend))
            });
        }
        let bounds_by_id = snapshot_bounds_by_backend_id(&dom_snapshot);
        let (snapshot_nodes, total_nodes) = normalize_snapshot_nodes(&ax_tree, &bounds_by_id);

        let snapshot_counter = self.next_snapshot_id;
        self.next_snapshot_id = self
            .next_snapshot_id
            .checked_add(1)
            .ok_or(OwnerActorError::StateOverflow)?;
        let snapshot_id = SnapshotId::new(snapshot_counter);

        let now = node_store_now();
        let mut nodes = Vec::with_capacity(snapshot_nodes.len());
        for node in &snapshot_nodes {
            let binding = NodeBinding {
                frame_scope: main_frame.scope.clone(),
                session_incarnation: after.session_incarnation,
                target_incarnation: after.target_incarnation,
                frame_document_epoch: DocumentEpoch::new(main_frame.epoch),
                backend_node_id: BackendNodeId::new(node.backend_node_id),
                snapshot_id,
                url_revision: UrlRevision::new(after.url_revision),
            };
            let handle = self.node_store.insert(binding, now);
            nodes.push(snapshot_node_value(node, handle.as_token()));
        }
        let returned_nodes = nodes.len();

        // Truncation is surfaced explicitly rather than silently returning a partial tree (§16.5).
        Ok(json!({
            "snapshot_id": format!("snap_{snapshot_counter}"),
            "page_id": page_id,
            "session_incarnation": after.session_incarnation.get(),
            "target_incarnation": after.target_incarnation.get(),
            "document_epoch": main_frame.epoch,
            "url_revision": after.url_revision,
            "consistency": consistency,
            "viewport": snapshot_viewport(&layout_metrics),
            "node_limit": MAX_SNAPSHOT_NODES,
            "total_nodes": total_nodes,
            "returned_nodes": returned_nodes,
            "truncated": total_nodes > returned_nodes,
            "nodes": nodes,
        }))
    }

    /// Resolves a caller-presented node handle to its stable backend node id.
    ///
    /// Staleness (session/target incarnation, document epoch) is enforced by the store; a
    /// missing or stale handle is a caller rejection. Actionability is read-appropriate here
    /// (a hidden element is still readable), so the visibility gates are left permissive.
    fn resolve_node_backend_id(
        &mut self,
        target_id: &str,
        node_ref: &str,
    ) -> Result<u64, OwnerActorError> {
        self.node_frame_guard(target_id, node_ref, true)
            .map(|(_, backend)| backend)
    }

    /// Runs a node-mutating helper (`fill`/`check`/`select`) that applies only to a supported,
    /// enabled, editable element and reports `true`; any other element makes no DOM change and
    /// reports `false`, which becomes a clean caller rejection so a mis-targeted mutation never
    /// silently changes the wrong node (BRD-013).
    async fn apply_node_mutation(
        &mut self,
        target_id: &str,
        cdp_session_id: String,
        guarded: Option<GuardedPageExecution>,
        node_ref: &str,
        call: NodeFunctionCall<'_>,
        deadline: Option<Instant>,
    ) -> Result<Value, OwnerActorError> {
        let applied = self
            .call_function_on_node(target_id, cdp_session_id, guarded, node_ref, call, deadline)
            .await?;
        if applied == Value::Bool(true) {
            Ok(json!({ "ok": true }))
        } else {
            Err(OwnerActorError::Rejected)
        }
    }

    /// Resolves a node handle and calls a JS function on the live element by value.
    ///
    /// The shared spine of every node read: resolve the handle to its backend node, obtain a
    /// remote object, then `Runtime.callFunctionOn` returning the value by value. `arguments`
    /// is a CDP call-argument array (empty for a nullary function).
    async fn call_function_on_node(
        &mut self,
        target_id: &str,
        _cdp_session_id: String,
        guarded: Option<GuardedPageExecution>,
        node_ref: &str,
        call: NodeFunctionCall<'_>,
        deadline: Option<Instant>,
    ) -> Result<Value, OwnerActorError> {
        let mutates = call.mutates();
        let (frame, backend_node_id) = self.node_frame_guard(target_id, node_ref, false)?;
        if self.frame_action_active {
            self.active_frame_guard = Some(frame.clone());
        }
        let cdp_session_id = frame.scope.cdp_session_id.as_str().to_owned();
        let resolved = self
            .command_event_first(
                "DOM.resolveNode",
                json!({ "backendNodeId": backend_node_id, "executionContextId": frame.realm.id }),
                Some(cdp_session_id.clone()),
                None,
                guarded.clone(),
                deadline,
            )
            .await?;
        let object_id = resolved
            .get("object")
            .and_then(|object| object.get("objectId"))
            .and_then(Value::as_str)
            .ok_or(OwnerActorError::OutcomeUncertain)?
            .to_owned();
        if mutates {
            // A backend node can survive adoption into another document without a frame
            // navigation. Reject that stale binding before submitting any mutating helper;
            // the helper repeats this guard to cover changes after this observation.
            let preflight = self
                .command_event_first(
                    "Runtime.callFunctionOn",
                    json!({
                        "uniqueContextId": frame.realm.unique_id,
                        "functionDeclaration": "function (node) { return node.isConnected && node.ownerDocument === document; }",
                        "arguments": [{"objectId": object_id}],
                        "returnByValue": true,
                        "awaitPromise": false,
                        "throwOnSideEffect": true,
                    }),
                    Some(cdp_session_id.clone()),
                    None,
                    guarded.clone(),
                    deadline,
                )
                .await?;
            if preflight.get("exceptionDetails").is_some()
                || preflight
                    .get("result")
                    .and_then(|result| result.get("value"))
                    != Some(&Value::Bool(true))
            {
                let _ = self
                    .command_event_first(
                        "Runtime.releaseObject",
                        json!({ "objectId": object_id }),
                        Some(cdp_session_id),
                        None,
                        guarded,
                        deadline,
                    )
                    .await;
                return Err(OwnerActorError::Rejected);
            }
        }
        let mut params = json!({
            "uniqueContextId": frame.realm.unique_id,
            "functionDeclaration": format!("function (node, ...args) {{ if (!node.isConnected || node.ownerDocument !== document) {{ throw new Error('stale node'); }} return ({}).apply(node, args); }}", call.declaration),
            "returnByValue": true,
            "awaitPromise": call.declaration == NODE_ACTIONABLE_POINT_FUNCTION,
        });
        let mut arguments = vec![json!({"objectId": object_id})];
        arguments.extend(
            call.arguments
                .as_array()
                .ok_or(OwnerActorError::Rejected)?
                .iter()
                .cloned(),
        );
        params["arguments"] = json!(arguments);
        self.validate_frame_guard(&frame)?;
        let evaluated = self
            .command_event_first(
                "Runtime.callFunctionOn",
                params,
                Some(cdp_session_id.clone()),
                None,
                guarded.clone(),
                deadline,
            )
            .await;
        // Release the remote object wrapper the resolve minted so repeated node reads on a live
        // document do not accumulate CDP remote objects until the context is destroyed (BRD-010).
        // Only released after a successful call (a healthy context); a failed release is ignored
        // and never changes the action outcome. A failing call taints the context, which recycles
        // its objects. A deferred cleanup queue could remove this per-read round-trip later.
        if evaluated.is_ok() {
            let _ = self
                .command_event_first(
                    "Runtime.releaseObject",
                    json!({ "objectId": object_id }),
                    Some(cdp_session_id),
                    None,
                    guarded,
                    deadline,
                )
                .await;
        }
        self.validate_frame_guard(&frame).map_err(|error| {
            if mutates {
                OwnerActorError::OutcomeUncertain
            } else {
                error
            }
        })?;
        let evaluated = evaluated.map_err(|error| {
            if mutates && error != OwnerActorError::DeadlineBeforeDispatch {
                OwnerActorError::OutcomeUncertain
            } else {
                error
            }
        })?;
        if evaluated.get("exceptionDetails").is_some() {
            return Err(if mutates {
                OwnerActorError::OutcomeUncertain
            } else {
                OwnerActorError::Rejected
            });
        }
        evaluated
            .get("result")
            .and_then(|result| result.get("value"))
            .cloned()
            .ok_or(OwnerActorError::OutcomeUncertain)
    }

    /// Resolves a node handle to an actionable viewport pointer coordinate.
    ///
    /// The helper checks current document binding, bounded animation stability, and a final
    /// hit-test in addition to the handle's epoch checks. Actual Chromium owner tests cover the
    /// dispatch path; child coordinates are transformed through owned ancestor content quads.
    async fn node_pointer_target(
        &mut self,
        target_id: &str,
        cdp_session_id: &str,
        guarded: Option<GuardedPageExecution>,
        node_ref: &str,
        deadline: Option<Instant>,
    ) -> Result<(f64, f64), OwnerActorError> {
        self.scroll_frame_ancestors(target_id, node_ref, guarded.clone(), deadline)
            .await?;
        let stability_budget_ms = deadline.map_or(250, |deadline| {
            deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .min(250)
        });
        if stability_budget_ms == 0 {
            return Err(OwnerActorError::DeadlineBeforeDispatch);
        }
        let actionable = self
            .call_function_on_node(
                target_id,
                cdp_session_id.to_owned(),
                guarded.clone(),
                node_ref,
                NodeFunctionCall {
                    declaration: NODE_ACTIONABLE_POINT_FUNCTION,
                    arguments: json!([{ "value": stability_budget_ms as u64 }]),
                },
                deadline,
            )
            .await?;
        // A non-actionable element (no box, off-screen, or occluded) is rejected before any pointer
        // input, so a click/hover never lands on the wrong element (BRD-012).
        if actionable.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err(OwnerActorError::Rejected);
        }
        let x = actionable
            .get("x")
            .and_then(Value::as_f64)
            .ok_or(OwnerActorError::OutcomeUncertain)?;
        let y = actionable
            .get("y")
            .and_then(Value::as_f64)
            .ok_or(OwnerActorError::OutcomeUncertain)?;
        self.frame_pointer_to_root(target_id, node_ref, (x, y), guarded, deadline)
            .await
    }

    /// Dispatches a left mouse press/release pair at a point with the given click count.
    ///
    /// Once the press lands, a mouse-down effect is already exposed on the page. From that point
    /// on any failure of the release is effect-uncertain, so it is mapped to
    /// [`OwnerActorError::OutcomeUncertain`] and never surfaced as a deterministic
    /// not-dispatched/rejected failure. This keeps a compound sequence (double click) from being
    /// recorded as a clean known failure while a button-down effect may persist (BRD-005). The
    /// press itself still reports `DeadlineBeforeDispatch` when it was never submitted, because no
    /// effect can have occurred yet.
    async fn dispatch_mouse_click(
        &mut self,
        cdp_session_id: &str,
        guarded: Option<GuardedPageExecution>,
        point: (f64, f64),
        click_count: i64,
        deadline: Option<Instant>,
    ) -> Result<Value, OwnerActorError> {
        let (x, y) = point;
        self.command_event_first(
            "Input.dispatchMouseEvent",
            json!({"type": "mousePressed", "x": x, "y": y, "button": "left", "clickCount": click_count}),
            Some(cdp_session_id.to_owned()),
            None,
            guarded.clone(),
            deadline,
        )
        .await.map_err(|error| if error == OwnerActorError::DeadlineBeforeDispatch { error } else { OwnerActorError::OutcomeUncertain })?;
        self.command_event_first(
            "Input.dispatchMouseEvent",
            json!({"type": "mouseReleased", "x": x, "y": y, "button": "left", "clickCount": click_count}),
            Some(cdp_session_id.to_owned()),
            None,
            guarded,
            deadline,
        )
        .await
        .map_err(|_| OwnerActorError::OutcomeUncertain)
    }

    /// Reads the rendered text of a resolved node handle.
    async fn execute_get_text(
        &mut self,
        target_id: &str,
        cdp_session_id: String,
        guarded: Option<GuardedPageExecution>,
        node_ref: &str,
        deadline: Option<Instant>,
    ) -> Result<Value, OwnerActorError> {
        let text = self
            .call_function_on_node(
                target_id,
                cdp_session_id,
                guarded,
                node_ref,
                NodeFunctionCall {
                    declaration: NODE_TEXT_FUNCTION,
                    arguments: json!([]),
                },
                deadline,
            )
            .await?;
        Ok(json!({ "text": text }))
    }

    /// Reads the `outerHTML` of a resolved node, or the whole document when no node is given.
    async fn execute_get_html(
        &mut self,
        target_id: &str,
        cdp_session_id: String,
        guarded: Option<GuardedPageExecution>,
        node_ref: Option<&str>,
        deadline: Option<Instant>,
    ) -> Result<Value, OwnerActorError> {
        let html = match node_ref {
            Some(node_ref) => {
                self.call_function_on_node(
                    target_id,
                    cdp_session_id,
                    guarded,
                    node_ref,
                    NodeFunctionCall {
                        declaration: "function () { return this.outerHTML || ''; }",
                        arguments: json!([]),
                    },
                    deadline,
                )
                .await?
            }
            None => {
                let response = self
                    .command_event_first(
                        "Runtime.evaluate",
                        json!({
                            "expression": "document.documentElement.outerHTML",
                            "returnByValue": true,
                            "awaitPromise": false,
                        }),
                        Some(cdp_session_id),
                        None,
                        guarded,
                        deadline,
                    )
                    .await?;
                response
                    .get("result")
                    .and_then(|result| result.get("value"))
                    .cloned()
                    .ok_or(OwnerActorError::OutcomeUncertain)?
            }
        };
        Ok(json!({ "html": html }))
    }

    /// Reads a single attribute of a resolved node (`null` when the attribute is absent).
    async fn execute_get_attribute(
        &mut self,
        target_id: &str,
        cdp_session_id: String,
        guarded: Option<GuardedPageExecution>,
        node_ref: &str,
        name: &str,
        deadline: Option<Instant>,
    ) -> Result<Value, OwnerActorError> {
        let value = self
            .call_function_on_node(
                target_id,
                cdp_session_id,
                guarded,
                node_ref,
                NodeFunctionCall {
                    declaration: "function (name) { const value = this.getAttribute(name); return value === null ? null : String(value); }",
                    arguments: json!([{ "value": name }]),
                },
                deadline,
            )
            .await?;
        Ok(json!({ "value": value }))
    }

    /// Traverses the target's session history by `delta` (`-1` back, `+1` forward).
    ///
    /// The current history is read first so the destination entry can be named; a `delta`
    /// that falls outside the recorded entries is a rejection because no such entry exists.
    /// The read is unguarded, but the mutating `Page.navigateToHistoryEntry` carries the
    /// execution fence, so a page that navigated between the read and the traversal trips the
    /// fence rather than acting on a stale entry.
    async fn navigate_history(
        &mut self,
        target_id: &str,
        cdp_session_id: String,
        guarded: Option<GuardedPageExecution>,
        delta: i64,
        deadline: Option<Instant>,
    ) -> Result<Value, OwnerActorError> {
        let history = self
            .command_event_first(
                "Page.getNavigationHistory",
                json!({}),
                Some(cdp_session_id.clone()),
                None,
                None,
                deadline,
            )
            .await?;
        let entry_id = select_history_entry(&history, delta)?;
        let (prior_loader, prior_url_revision) = {
            let route = self
                .routes
                .get(target_id)
                .ok_or(OwnerActorError::OutcomeUncertain)?;
            (route.document.loader_id.clone(), route.url_revision)
        };
        let result = self
            .command_event_first(
                "Page.navigateToHistoryEntry",
                json!({ "entryId": entry_id }),
                Some(cdp_session_id),
                None,
                guarded,
                deadline,
            )
            .await?;
        self.await_history_lifecycle(
            target_id,
            prior_loader.as_deref(),
            prior_url_revision,
            WorkerNavigateWaitUntil::Load,
            deadline,
        )
        .await?;
        Ok(result)
    }

    /// Awaits the document a `Page.navigateToHistoryEntry` produces.
    ///
    /// Like reload, the traversal returns no `loaderId`. A cross-document entry commits a
    /// fresh loader and is awaited through the shared lifecycle wait; a same-document entry
    /// fires `Page.navigatedWithinDocument`, which advances `url_revision` without a new
    /// document and completes with no lifecycle to observe. The browser itself signals which
    /// occurred, so no URL heuristic is needed.
    async fn await_history_lifecycle(
        &mut self,
        target_id: &str,
        prior_loader: Option<&str>,
        prior_url_revision: u64,
        wait_until: WorkerNavigateWaitUntil,
        deadline: Option<Instant>,
    ) -> Result<(), OwnerActorError> {
        let expires_at = self.lifecycle_deadline(deadline);
        let expires = tokio::time::sleep_until(expires_at.into());
        tokio::pin!(expires);
        loop {
            self.ensure_context_wait_lease()?;
            self.service_downloads().await?;
            let route = self
                .routes
                .get(target_id)
                .ok_or(OwnerActorError::OutcomeUncertain)?;
            match route.document.loader_id.as_deref() {
                Some(fresh) if Some(fresh) != prior_loader => {
                    let fresh = fresh.to_owned();
                    return self
                        .await_document_lifecycle(target_id, &fresh, wait_until, deadline)
                        .await;
                }
                _ if route.url_revision != prior_url_revision => return Ok(()),
                _ => {}
            }
            tokio::select! {
                biased;
                () = self.shutdown.cancelled() => return Err(OwnerActorError::OutcomeUncertain),
                control = self.control_requests.recv() => {
                    self.start_control(control.ok_or(OwnerActorError::OutcomeUncertain)?)?;
                }
                completed = self.control_tasks.next(), if !self.control_tasks.is_empty() => {
                    self.finish_control(completed.ok_or(OwnerActorError::OutcomeUncertain)?)?;
                }
                () = tokio::time::sleep(downloads::DOWNLOAD_TICK), if self.downloads.enabled() => {}
                () = &mut expires => return Err(self.context_wait_timeout()),
                bootstrap = self.bootstrap_requests.recv(), if !self.bootstrap_in_progress => {
                    let bootstrap = bootstrap.ok_or(OwnerActorError::OutcomeUncertain)?;
                    self.handle_bootstrap_request(bootstrap, Some(expires_at)).await?;
                }
                incoming = self.events.recv() => {
                    let incoming = incoming.ok_or(OwnerActorError::OutcomeUncertain)?;
                    self.handle_incoming(incoming, None)?;
                }
            }
        }
    }

    /// Polls a boolean JS predicate until it holds or the action deadline elapses.
    async fn await_condition(
        &mut self,
        cdp_session_id: &str,
        guarded: Option<GuardedPageExecution>,
        predicate: &str,
        deadline: Option<Instant>,
    ) -> Result<Value, OwnerActorError> {
        let poll_interval = Duration::from_millis(100);
        let expires_at = self.context_command_deadline(match deadline {
            Some(deadline) => deadline
                .checked_sub(LIFECYCLE_DEADLINE_RESPONSE_MARGIN)
                .unwrap_or(deadline),
            None => Instant::now() + self.command_timeout,
        });
        loop {
            self.ensure_context_wait_lease()?;
            let response = self
                .command_event_first(
                    "Runtime.evaluate",
                    json!({
                        "expression": predicate,
                        "returnByValue": true,
                        "awaitPromise": false,
                    }),
                    Some(cdp_session_id.to_owned()),
                    None,
                    guarded.clone(),
                    deadline,
                )
                .await?;
            let satisfied = response
                .get("result")
                .and_then(|result| result.get("value"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if satisfied {
                return Ok(json!({ "ok": true }));
            }
            if Instant::now() + poll_interval >= expires_at {
                return Err(self.context_wait_timeout());
            }
            self.control_interval((Instant::now() + poll_interval).min(expires_at))
                .await?;
        }
    }

    /// Waits until the target's in-flight network ledger has held zero requests for `quiet_ms`.
    ///
    /// Unlike the JS predicate conditions, quiescence is decided from owner-side state fed by the
    /// `Network.*` events the event pump already observes, so a request that has started but not
    /// finished keeps the page non-quiet — the resource-timing predicate it replaces could only see
    /// completed entries (BRD-011). Events are drained directly here (no command is in flight), and
    /// the same fence guard as `command_event_first` aborts the wait if the document moves under it.
    async fn await_network_quiet(
        &mut self,
        target_id: &str,
        guarded: Option<GuardedPageExecution>,
        quiet_ms: u64,
        deadline: Option<Instant>,
    ) -> Result<Value, OwnerActorError> {
        let quiet = Duration::from_millis(quiet_ms);
        let started = Instant::now();
        let expires_at = self.context_command_deadline(match deadline {
            Some(deadline) => deadline
                .checked_sub(LIFECYCLE_DEADLINE_RESPONSE_MARGIN)
                .unwrap_or(deadline),
            None => started + self.command_timeout,
        });
        loop {
            self.ensure_context_wait_lease()?;
            self.service_downloads().await?;
            let route = self
                .routes
                .get(target_id)
                .ok_or(OwnerActorError::OutcomeUncertain)?;
            if let Some(guarded) = guarded.as_ref()
                && (route.target_incarnation != guarded.fence.target_incarnation
                    || route.frame_document_epoch != guarded.fence.frame_document_epoch
                    || route.url_revision != guarded.fence.url_revision)
            {
                return Err(OwnerActorError::OutcomeUncertain);
            }
            let now = Instant::now();
            if route.network.quiet_for(quiet, now, started) {
                return Ok(json!({ "ok": true }));
            }
            if now >= expires_at {
                return Err(self.context_wait_timeout());
            }
            // Wake when the quiet window would elapse (if currently idle) or at the deadline,
            // whichever is sooner; an incoming event wakes us earlier to re-evaluate the ledger.
            let wake = route
                .network
                .quiet_deadline(quiet, started)
                .map_or(expires_at, |ready| ready.min(expires_at));
            tokio::select! {
                biased;
                () = self.shutdown.cancelled() => return Err(OwnerActorError::OutcomeUncertain),
                control = self.control_requests.recv() => {
                    self.start_control(control.ok_or(OwnerActorError::OutcomeUncertain)?)?;
                }
                completed = self.control_tasks.next(), if !self.control_tasks.is_empty() => {
                    self.finish_control(completed.ok_or(OwnerActorError::OutcomeUncertain)?)?;
                }
                () = tokio::time::sleep(downloads::DOWNLOAD_TICK), if self.downloads.enabled() => {}
                () = tokio::time::sleep_until(wake.into()) => {}
                bootstrap = self.bootstrap_requests.recv(), if !self.bootstrap_in_progress => {
                    let bootstrap = bootstrap.ok_or(OwnerActorError::OutcomeUncertain)?;
                    self.handle_bootstrap_request(bootstrap, Some(expires_at)).await?;
                }
                incoming = self.events.recv() => {
                    let incoming = incoming.ok_or(OwnerActorError::OutcomeUncertain)?;
                    self.handle_incoming(incoming, None)?;
                }
            }
        }
    }

    async fn command_event_first(
        &mut self,
        method: &'static str,
        params: Value,
        session_id: Option<String>,
        mut catch_up: Option<&mut Vec<PausedTarget>>,
        guarded: Option<GuardedPageExecution>,
        deadline: Option<Instant>,
    ) -> Result<Value, OwnerActorError> {
        if self.event_failed_closed {
            return Err(OwnerActorError::UnknownOwnership);
        }
        let deadline = match (deadline, self.context_egress.next_expiry()) {
            (Some(action), Some(lease)) => Some(action.min(lease)),
            (None, lease) => lease,
            (action, None) => action,
        };
        let client = self.client.clone();
        let command_timeout_cap = self.command_timeout;
        let command_deadline = deadline;
        let submitted = Arc::new(AtomicBool::new(false));
        let submitted_by_command = Arc::clone(&submitted);
        let command = async move {
            let command_timeout = match command_deadline {
                Some(deadline) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(OwnerActorError::DeadlineBeforeDispatch);
                    }
                    deadline.duration_since(now).min(command_timeout_cap)
                }
                None => command_timeout_cap,
            };
            submitted_by_command.store(true, Ordering::Release);
            client
                .command(method, params, session_id, Some(command_timeout))
                .await
                .map_err(map_command_error)
        };
        let expires = async move {
            match deadline {
                Some(deadline) => tokio::time::sleep_until(deadline.into()).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::pin!(command);
        tokio::pin!(expires);
        loop {
            self.service_downloads().await?;
            if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                return Err(if submitted.load(Ordering::Acquire) {
                    OwnerActorError::OutcomeUncertain
                } else {
                    OwnerActorError::DeadlineBeforeDispatch
                });
            }
            if submitted.load(Ordering::Acquire)
                && matches!(
                    method,
                    "Page.navigate" | "Page.reload" | "Page.navigateToHistoryEntry"
                )
                && let Some(active) = self.active_approval.as_mut()
            {
                active.document_change_started = true;
                self.active_frame_guard = None;
            }
            self.validate_active_approval().map_err(|_| {
                if submitted.load(Ordering::Acquire) {
                    OwnerActorError::OutcomeUncertain
                } else {
                    OwnerActorError::Rejected
                }
            })?;
            if let Some(frame) = self.active_frame_guard.as_ref()
                && self.validate_frame_guard(frame).is_err()
            {
                return Err(if submitted.load(Ordering::Acquire) {
                    OwnerActorError::OutcomeUncertain
                } else {
                    OwnerActorError::Rejected
                });
            }
            if let Some(guarded) = guarded.as_ref() {
                if let Some((page, epoch)) = &guarded.viewer_transform
                    && self
                        .viewer
                        .streams
                        .get(page)
                        .and_then(|stream| stream.latest.as_ref())
                        .is_none_or(|frame| frame.frame_transform_id != *epoch)
                {
                    return Err(if submitted.load(Ordering::Acquire) {
                        OwnerActorError::OutcomeUncertain
                    } else {
                        OwnerActorError::Rejected
                    });
                }
                let route = self
                    .routes
                    .get(&guarded.target_id)
                    .ok_or(OwnerActorError::OutcomeUncertain)?;
                if route.target_incarnation != guarded.fence.target_incarnation
                    || route.frame_document_epoch != guarded.fence.frame_document_epoch
                    || route.url_revision != guarded.fence.url_revision
                {
                    return Err(OwnerActorError::OutcomeUncertain);
                }
            }
            tokio::select! {
                biased;
                () = self.shutdown.cancelled() => return Err(OwnerActorError::OutcomeUncertain),
                control = self.control_requests.recv() => {
                    self.start_control(control.ok_or(OwnerActorError::OutcomeUncertain)?)?;
                }
                completed = self.control_tasks.next(), if !self.control_tasks.is_empty() => {
                    self.finish_control(completed.ok_or(OwnerActorError::OutcomeUncertain)?)?;
                }
                () = tokio::time::sleep(downloads::DOWNLOAD_TICK), if self.downloads.enabled() => {}
                () = &mut expires => {
                    return Err(if submitted.load(Ordering::Acquire) {
                        OwnerActorError::OutcomeUncertain
                    } else {
                        OwnerActorError::DeadlineBeforeDispatch
                    });
                }
                incoming = self.events.recv() => {
                    let incoming = incoming.ok_or(OwnerActorError::OutcomeUncertain)?;
                    self.handle_incoming(incoming, catch_up.as_deref_mut())?;
                }
                bootstrap = self.bootstrap_requests.recv(), if !self.bootstrap_in_progress => {
                    let bootstrap = bootstrap.ok_or(OwnerActorError::OutcomeUncertain)?;
                    self.handle_bootstrap_request(bootstrap, deadline).await?;
                }
                response = &mut command => {
                    if matches!(method, "Page.navigate" | "Page.reload" | "Page.navigateToHistoryEntry")
                        && let Some(active) = self.active_approval.as_mut()
                    {
                        active.document_change_started = true;
                        self.active_frame_guard = None;
                    }
                    let response = response?;
                    self.validate_active_approval()?;
                    if !response.is_object() {
                        return Err(OwnerActorError::OutcomeUncertain);
                    }
                    return Ok(response);
                }
            }
        }
    }

    fn handle_incoming(
        &mut self,
        incoming: CdpIncoming,
        catch_up: Option<&mut Vec<PausedTarget>>,
    ) -> Result<(), OwnerActorError> {
        let CdpIncoming::Event {
            method,
            params,
            session_id: event_session_id,
        } = incoming
        else {
            return Err(OwnerActorError::OutcomeUncertain);
        };
        match method.as_str() {
            "Page.javascriptDialogOpening" => {
                self.dialog_opened(event_session_id.as_deref(), &params)?
            }
            // Only the bounded checkpoint command loop may acknowledge these events.
            // A late or unrelated interception must never be continued upstream.
            "Fetch.requestPaused" | "Fetch.authRequired" => {
                return Err(OwnerActorError::OutcomeUncertain);
            }
            "Browser.downloadWillBegin" | "Browser.downloadProgress"
                if self.egress_proxy_binding.is_some() =>
            {
                if let Err(error) = self.download_event(&method, &params) {
                    self.event_failed_closed = true;
                    if let Some(mailbox) = self.mailbox.upgrade() {
                        mailbox.mark_terminal();
                        mailbox.fail_closed();
                    }
                    self.ingress.fail_closed(TargetManagerEvent::TransportLost);
                    return Err(error);
                }
            }
            "Runtime.executionContextCreated"
            | "Runtime.executionContextDestroyed"
            | "Runtime.executionContextsCleared" => {
                self.frame_event(&method, event_session_id.as_deref(), &params)?;
            }
            "Page.frameAttached" | "Page.frameDetached" => {
                self.frame_event(&method, event_session_id.as_deref(), &params)?;
                self.download_frame_event(&method, event_session_id.as_deref(), &params)?
            }
            "Page.screencastFrame" => {
                self.viewer_frame_event(event_session_id.as_deref(), &params)?;
            }

            "Target.attachedToTarget" => {
                let params = params
                    .as_object()
                    .ok_or(OwnerActorError::OutcomeUncertain)?;
                let session_id = required_string(params, "sessionId")?;
                if params.get("waitingForDebugger").and_then(Value::as_bool) != Some(true) {
                    return Err(OwnerActorError::OutcomeUncertain);
                }
                let target_info = params
                    .get("targetInfo")
                    .ok_or(OwnerActorError::OutcomeUncertain)?;
                let (target, browser_context_id) = parse_target_info(target_info)?;
                if self.retired_targets.contains_key(target.target_id()) {
                    return Err(OwnerActorError::OutcomeUncertain);
                }
                let Some(context) = self.contexts.get(&browser_context_id) else {
                    // Close admission before replying to an active action. UnknownOwnership
                    // remains its known rejection, but no queued owner request or bootstrap
                    // stage may continue on this compromised connection afterward.
                    self.event_failed_closed = true;
                    if let Some(mailbox) = self.mailbox.upgrade() {
                        mailbox.mark_terminal();
                        mailbox.fail_closed();
                    }
                    self.ingress.fail_closed(TargetManagerEvent::TransportLost);
                    return Err(OwnerActorError::UnknownOwnership);
                };
                match context.lifecycle {
                    ContextLifecycle::Active => {}
                    ContextLifecycle::DisposeRequested | ContextLifecycle::Disposing => {
                        return Err(OwnerActorError::OutcomeUncertain);
                    }
                }
                let ownership = context.ownership.clone();
                self.context_egress
                    .check_active(&ownership, Instant::now())?;
                // A recursively attached worker may outlive the page which created it, but
                // an event delivered through a parent route must still name this exact context.
                if matches!(
                    target.kind(),
                    TargetKind::DedicatedWorker
                        | TargetKind::SharedWorker
                        | TargetKind::ServiceWorker
                ) && let Some(parent_session) = event_session_id.as_deref()
                {
                    let parent_matches = self
                        .routes
                        .values()
                        .find(|route| route.route.session_id == parent_session)
                        .is_some_and(|parent| {
                            parent.route.browser_context_id == browser_context_id
                                && parent.ownership() == ownership
                        });
                    if !parent_matches {
                        // An event may interrupt an ordinary command whose known rejection
                        // does not terminate the actor. Revoke admission before replying.
                        self.event_failed_closed = true;
                        if let Some(mailbox) = self.mailbox.upgrade() {
                            mailbox.mark_terminal();
                            mailbox.fail_closed();
                        }
                        self.ingress.fail_closed(TargetManagerEvent::TransportLost);
                        return Err(OwnerActorError::UnknownOwnership);
                    }
                }
                let existing = self.routes.get(target.target_id());
                let target_incarnation = existing.map_or(self.next_target_incarnation, |route| {
                    route.target_incarnation
                });
                if let Some(existing) = existing {
                    if existing.route.session_id != session_id
                        || existing.route.browser_context_id != browser_context_id
                        || existing.ownership() != ownership
                        || existing.kind != *target.kind()
                    {
                        return Err(OwnerActorError::OutcomeUncertain);
                    }
                } else if self.routes.len() >= 4_096
                    || self
                        .routes
                        .values()
                        .any(|route| route.route.session_id == session_id)
                {
                    return Err(OwnerActorError::StateOverflow);
                }
                let admission_target = OwnerAdmissionTarget {
                    context_id: browser_context_id.clone(),
                    target_id: target.target_id().to_owned(),
                    flattened_session_id: session_id.clone(),
                    kind: target.kind().clone(),
                    target_incarnation,
                };
                let now = TargetTime::new(
                    u64::try_from(self.admission_clock.elapsed().as_millis())
                        .map_err(|_| OwnerActorError::StateOverflow)?,
                );
                if let Some(rejected) = self.pending_policy_rejections.get(target.target_id()) {
                    return if rejected.matches(&admission_target, &ownership) {
                        Ok(())
                    } else {
                        Err(OwnerActorError::OutcomeUncertain)
                    };
                }
                let admission = match &self.runtime_safety {
                    Some(cache) => cache
                        .with_fresh_snapshot(|snapshot| {
                            if snapshot.chromium_build_disabled(
                                &self.artifact_identity.binary_digest.to_string(),
                            ) {
                                return Err(OwnerActorError::Rejected);
                            }
                            Ok(self.target_admissions.admit_with_ceiling(
                                &admission_target,
                                &ownership,
                                now,
                                u32::from(snapshot.max_targets_per_session()),
                            ))
                        })
                        .map_err(|_| OwnerActorError::Rejected)??,
                    None => self
                        .target_admissions
                        .admit(&admission_target, &ownership, now),
                };
                let admitted = match admission {
                    Ok(receipt) => Some(receipt),
                    Err(error) if known_policy_rejection(target.kind(), &error) => {
                        if self.pending_policy_rejections.len() >= 4_096
                            || self
                                .routes
                                .values()
                                .filter(|route| {
                                    route.route.browser_context_id == browser_context_id
                                })
                                .count()
                                >= browserd_core::SessionLimits::default().max_targets_per_session
                                    as usize
                        {
                            return Err(OwnerActorError::StateOverflow);
                        }
                        self.pending_policy_rejections.insert(
                            target.target_id().to_owned(),
                            PendingPolicyRejection {
                                target: admission_target,
                                ownership: ownership.clone(),
                            },
                        );
                        None
                    }
                    Err(error) => {
                        // The target is still paused. Closing the owner and draining the exact
                        // shard is the fallback when admission cannot register a cleanup route.
                        self.event_failed_closed = true;
                        if let Some(mailbox) = self.mailbox.upgrade() {
                            mailbox.mark_terminal();
                            mailbox.fail_closed();
                        }
                        self.ingress.fail_closed(TargetManagerEvent::TransportLost);
                        return Err(map_admission_error(error));
                    }
                };
                if let Some(admitted) = admitted {
                    if admitted.target_incarnation != target_incarnation
                        || admitted.creation_sequence == 0
                    {
                        return Err(OwnerActorError::OutcomeUncertain);
                    }
                    if !admitted.newly_admitted {
                        return Ok(());
                    }
                }
                self.next_target_incarnation = self
                    .next_target_incarnation
                    .checked_add(1)
                    .ok_or(OwnerActorError::StateOverflow)?;
                let page_id = if matches!(target.kind(), TargetKind::Page) {
                    let page_id = match self.pending_pages.remove(target.target_id()) {
                        Some(pending) if pending.context_id == browser_context_id => {
                            pending.page_id
                        }
                        Some(_) => return Err(OwnerActorError::OutcomeUncertain),
                        None => PageId::new(),
                    };
                    let context = self
                        .contexts
                        .get_mut(&browser_context_id)
                        .ok_or(OwnerActorError::OutcomeUncertain)?;
                    if context.pages.len() >= MAX_PAGES_PER_CONTEXT
                        || context
                            .pages
                            .insert(page_id.clone(), target.target_id().to_owned())
                            .is_some()
                    {
                        return Err(OwnerActorError::StateOverflow);
                    }
                    Some(page_id)
                } else {
                    None
                };
                let entry = TargetRouteEntry {
                    route: ChromiumTargetRoute {
                        session_id,
                        browser_context_id,
                        tenant_id: ownership.tenant_id,
                        owner_session_id: ownership.session_id,
                        ownership_fence: ownership.fence,
                    },
                    kind: target.kind().clone(),
                    page_id,
                    target_incarnation,
                    frame_document_epoch: 1,
                    url_revision: 1,
                    document: DocumentLoadState::default(),
                    network: NetworkActivity::quiet_at(Instant::now()),
                };
                if self
                    .routes
                    .insert(target.target_id().to_owned(), entry)
                    .is_some()
                {
                    return Err(OwnerActorError::OutcomeUncertain);
                }
                if let Some(catch_up) = catch_up {
                    catch_up.push(target);
                } else {
                    self.ingress
                        .try_send(TargetManagerEvent::Attached(target))
                        .map_err(|_| OwnerActorError::StateOverflow)?;
                }
            }
            "Target.detachedFromTarget" => {
                let params = params
                    .as_object()
                    .ok_or(OwnerActorError::OutcomeUncertain)?;
                let session_id = required_string(params, "sessionId")?;
                let target_id = optional_string(params, "targetId")?;
                if let Some(target_id) = target_id {
                    if let Some(retired_session_id) = self.retired_targets.get(&target_id) {
                        return if retired_session_id == &session_id {
                            Ok(())
                        } else {
                            Err(OwnerActorError::OutcomeUncertain)
                        };
                    }
                    let route = self
                        .routes
                        .get(&target_id)
                        .ok_or(OwnerActorError::OutcomeUncertain)?;
                    if route.route.session_id != session_id {
                        return Err(OwnerActorError::OutcomeUncertain);
                    }
                    let context = self
                        .contexts
                        .get(route.route.browser_context_id())
                        .ok_or(OwnerActorError::OutcomeUncertain)?;
                    if context.lifecycle == ContextLifecycle::Active
                        && context.emulation_owner_target_id.as_deref() == Some(target_id.as_str())
                    {
                        return Err(OwnerActorError::OutcomeUncertain);
                    }
                    self.frames.retire_target(&target_id)?;
                    self.downloads.retire_target(&target_id);
                    confirm_target_retirement(
                        &mut self.target_admissions,
                        &mut self.pending_policy_rejections,
                        &route.admission_target(&target_id),
                        &route.ownership(),
                    )?;
                    let route = self
                        .routes
                        .remove(&target_id)
                        .ok_or(OwnerActorError::OutcomeUncertain)?;
                    self.remember_retired_owner(
                        route.admission_target(&target_id),
                        route.ownership(),
                    )?;
                    if self.retired_targets.len() >= MAX_RETIRED_TARGETS
                        || self
                            .retired_targets
                            .insert(target_id.clone(), route.route.session_id.clone())
                            .is_some()
                    {
                        return Err(OwnerActorError::OutcomeUncertain);
                    }
                    if let Some(page_id) = route.page_id {
                        self.downloads.retire_page(&page_id);
                        let context = self
                            .contexts
                            .get_mut(&route.route.browser_context_id)
                            .ok_or(OwnerActorError::OutcomeUncertain)?;
                        let page_was_exact =
                            context.pages.remove(&page_id).as_deref() == Some(target_id.as_str());
                        let _was_closing = context.closing_pages.remove(&page_id);
                        if !page_was_exact
                            || self.closed_page_tombstones.len() >= MAX_CLOSED_PAGE_TOMBSTONES
                            || self
                                .closed_page_tombstones
                                .insert(page_id, route.route.owner_session_id)
                                .is_some()
                        {
                            return Err(OwnerActorError::OutcomeUncertain);
                        }
                    }
                    self.ingress
                        .try_send(TargetManagerEvent::Detached { target_id })
                        .map_err(|_| OwnerActorError::StateOverflow)?;
                } else {
                    let target_id = match self.routes.iter().find_map(|(target_id, entry)| {
                        (entry.route.session_id == session_id).then(|| target_id.clone())
                    }) {
                        Some(target_id) => target_id,
                        None if self
                            .retired_targets
                            .values()
                            .any(|retired_session_id| retired_session_id == &session_id) =>
                        {
                            return Ok(());
                        }
                        None => return Err(OwnerActorError::OutcomeUncertain),
                    };
                    let route = self
                        .routes
                        .get(&target_id)
                        .ok_or(OwnerActorError::OutcomeUncertain)?;
                    let context = self
                        .contexts
                        .get(route.route.browser_context_id())
                        .ok_or(OwnerActorError::OutcomeUncertain)?;
                    if context.lifecycle == ContextLifecycle::Active
                        && context.emulation_owner_target_id.as_deref() == Some(target_id.as_str())
                    {
                        return Err(OwnerActorError::OutcomeUncertain);
                    }
                    self.frames.retire_target(&target_id)?;
                    self.downloads.retire_target(&target_id);
                    confirm_target_retirement(
                        &mut self.target_admissions,
                        &mut self.pending_policy_rejections,
                        &route.admission_target(&target_id),
                        &route.ownership(),
                    )?;
                    let route = self
                        .routes
                        .remove(&target_id)
                        .ok_or(OwnerActorError::OutcomeUncertain)?;
                    self.remember_retired_owner(
                        route.admission_target(&target_id),
                        route.ownership(),
                    )?;
                    if self.retired_targets.len() >= MAX_RETIRED_TARGETS
                        || self
                            .retired_targets
                            .insert(target_id.clone(), route.route.session_id.clone())
                            .is_some()
                    {
                        return Err(OwnerActorError::OutcomeUncertain);
                    }
                    if let Some(page_id) = route.page_id {
                        self.downloads.retire_page(&page_id);
                        let context = self
                            .contexts
                            .get_mut(&route.route.browser_context_id)
                            .ok_or(OwnerActorError::OutcomeUncertain)?;
                        let page_was_exact =
                            context.pages.remove(&page_id).as_deref() == Some(target_id.as_str());
                        let _was_closing = context.closing_pages.remove(&page_id);
                        if !page_was_exact
                            || self.closed_page_tombstones.len() >= MAX_CLOSED_PAGE_TOMBSTONES
                            || self
                                .closed_page_tombstones
                                .insert(page_id, route.route.owner_session_id)
                                .is_some()
                        {
                            return Err(OwnerActorError::OutcomeUncertain);
                        }
                    }
                    self.ingress
                        .try_send(TargetManagerEvent::Detached { target_id })
                        .map_err(|_| OwnerActorError::StateOverflow)?;
                }
            }
            "Target.targetDestroyed" => {
                let params = params
                    .as_object()
                    .ok_or(OwnerActorError::OutcomeUncertain)?;
                let target_id = required_string(params, "targetId")?;
                if self.retired_targets.contains_key(&target_id) {
                    return Ok(());
                }
                let route = self
                    .routes
                    .get(&target_id)
                    .ok_or(OwnerActorError::OutcomeUncertain)?;
                let context = self
                    .contexts
                    .get(route.route.browser_context_id())
                    .ok_or(OwnerActorError::OutcomeUncertain)?;
                if context.lifecycle == ContextLifecycle::Active
                    && context.emulation_owner_target_id.as_deref() == Some(target_id.as_str())
                {
                    return Err(OwnerActorError::OutcomeUncertain);
                }
                self.frames.retire_target(&target_id)?;
                self.downloads.retire_target(&target_id);
                confirm_target_retirement(
                    &mut self.target_admissions,
                    &mut self.pending_policy_rejections,
                    &route.admission_target(&target_id),
                    &route.ownership(),
                )?;
                let route = self
                    .routes
                    .remove(&target_id)
                    .ok_or(OwnerActorError::OutcomeUncertain)?;
                self.remember_retired_owner(route.admission_target(&target_id), route.ownership())?;
                if self.retired_targets.len() >= MAX_RETIRED_TARGETS
                    || self
                        .retired_targets
                        .insert(target_id.clone(), route.route.session_id.clone())
                        .is_some()
                {
                    return Err(OwnerActorError::OutcomeUncertain);
                }
                if let Some(page_id) = route.page_id {
                    self.downloads.retire_page(&page_id);
                    let context = self
                        .contexts
                        .get_mut(&route.route.browser_context_id)
                        .ok_or(OwnerActorError::OutcomeUncertain)?;
                    let page_was_exact =
                        context.pages.remove(&page_id).as_deref() == Some(target_id.as_str());
                    let _was_closing = context.closing_pages.remove(&page_id);
                    if !page_was_exact
                        || self.closed_page_tombstones.len() >= MAX_CLOSED_PAGE_TOMBSTONES
                        || self
                            .closed_page_tombstones
                            .insert(page_id, route.route.owner_session_id)
                            .is_some()
                    {
                        return Err(OwnerActorError::OutcomeUncertain);
                    }
                }
                self.ingress
                    .try_send(TargetManagerEvent::Detached { target_id })
                    .map_err(|_| OwnerActorError::StateOverflow)?;
            }
            "Page.frameNavigated" => {
                self.frame_event(&method, event_session_id.as_deref(), &params)?;
                self.download_frame_event(&method, event_session_id.as_deref(), &params)?;
                let session_id = event_session_id
                    .as_deref()
                    .filter(|session_id| valid_identifier(session_id))
                    .ok_or(OwnerActorError::OutcomeUncertain)?;
                let frame = params
                    .as_object()
                    .and_then(|params| params.get("frame"))
                    .and_then(Value::as_object)
                    .ok_or(OwnerActorError::OutcomeUncertain)?;
                if !frame.contains_key("parentId") {
                    let loader_id = frame
                        .get("loaderId")
                        .and_then(Value::as_str)
                        .filter(|loader_id| valid_identifier(loader_id))
                        .map(str::to_owned);
                    let route = self
                        .routes
                        .values_mut()
                        .find(|route| route.route.session_id == session_id)
                        .ok_or(OwnerActorError::UnknownOwnership)?;
                    if frame.get("url").and_then(Value::as_str) != Some("about:blank")
                        && let Some(context) =
                            self.contexts.get_mut(route.route.browser_context_id())
                    {
                        context.checkpoint_restore_available = false;
                    }
                    route.frame_document_epoch = route
                        .frame_document_epoch
                        .checked_add(1)
                        .ok_or(OwnerActorError::StateOverflow)?;
                    route.url_revision = route
                        .url_revision
                        .checked_add(1)
                        .ok_or(OwnerActorError::StateOverflow)?;
                    let frame_id = frame
                        .get("id")
                        .and_then(Value::as_str)
                        .filter(|id| valid_identifier(id))
                        .ok_or(OwnerActorError::OutcomeUncertain)?;
                    route.network.document_committed(
                        frame_id,
                        loader_id.as_deref(),
                        Instant::now(),
                    );
                    route.document = DocumentLoadState {
                        loader_id,
                        dom_content_loaded: false,
                        loaded: false,
                    };
                }
            }
            "Page.domContentEventFired" | "Page.loadEventFired" => {
                // Both events describe the target's main frame only. Events for retired
                // targets carry no ownership consequence, so they are ignored rather than
                // treated as a protocol fault.
                let Some(session_id) = event_session_id
                    .as_deref()
                    .filter(|session_id| valid_identifier(session_id))
                else {
                    return Ok(());
                };
                if let Some(route) = self
                    .routes
                    .values_mut()
                    .find(|route| route.route.session_id == session_id)
                {
                    route.document.dom_content_loaded = true;
                    if method == "Page.loadEventFired" {
                        route.document.loaded = true;
                    }
                }
            }
            "Page.navigatedWithinDocument" => {
                let session_id = event_session_id
                    .as_deref()
                    .filter(|session_id| valid_identifier(session_id))
                    .ok_or(OwnerActorError::OutcomeUncertain)?;
                let route = self
                    .routes
                    .values_mut()
                    .find(|route| route.route.session_id == session_id)
                    .ok_or(OwnerActorError::UnknownOwnership)?;
                route.url_revision = route
                    .url_revision
                    .checked_add(1)
                    .ok_or(OwnerActorError::StateOverflow)?;
            }
            "Network.requestWillBeSent" | "Network.loadingFinished" | "Network.loadingFailed" => {
                // Maintain the per-target in-flight request ledger that `wait_for(network_quiet)`
                // observes. Events for an unknown or retired session carry no consequence and are
                // ignored rather than treated as a protocol fault (BRD-011).
                let Some(session_id) = event_session_id
                    .as_deref()
                    .filter(|session_id| valid_identifier(session_id))
                else {
                    return Ok(());
                };
                let Some(request_id) = params
                    .as_object()
                    .and_then(|params| params.get("requestId"))
                    .and_then(Value::as_str)
                    .filter(|request_id| valid_identifier(request_id))
                else {
                    return Ok(());
                };
                if let Some(route) = self
                    .routes
                    .values_mut()
                    .find(|route| route.route.session_id == session_id)
                {
                    if method == "Network.requestWillBeSent" {
                        let identifier = |field| {
                            params
                                .get(field)
                                .and_then(Value::as_str)
                                .filter(|value| valid_identifier(value))
                                .map(str::to_owned)
                        };
                        route.network.record_request(
                            request_id.to_owned(),
                            identifier("loaderId"),
                            identifier("frameId"),
                        )?;
                    } else {
                        route.network.settle_request(request_id, Instant::now());
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
}

/// A JS function and its CDP call arguments to run on a resolved node.
struct NodeFunctionCall<'a> {
    declaration: &'a str,
    arguments: Value,
}

impl NodeFunctionCall<'_> {
    fn mutates(&self) -> bool {
        [
            NODE_FILL_FUNCTION,
            NODE_SET_CHECKED_FUNCTION,
            NODE_SELECT_FUNCTION,
            NODE_FOCUS_FUNCTION,
            NODE_BLUR_FUNCTION,
        ]
        .contains(&self.declaration)
    }
}

/// The document identity a node handle is bound to and resolved against.
struct NodeDocumentState {
    session_incarnation: SessionIncarnation,
    target_incarnation: TargetIncarnation,
    frame_document_epoch: DocumentEpoch,
    url_revision: u64,
}

/// The content-box bounds of a snapshot node, in CSS pixels (SPEC §16.3).
#[derive(Clone, Copy, Debug, PartialEq)]
struct SnapshotBounds {
    x: f64,
    y: f64,
    width: f64,
    height: f64,
}

/// A normalized snapshot node before an opaque handle is minted for it.
#[derive(Clone, Debug, PartialEq)]
struct SnapshotNode {
    backend_node_id: u64,
    role: String,
    name: String,
    states: Vec<String>,
    bounds: Option<SnapshotBounds>,
}

/// Bounds a snapshot string to the per-node byte cap (SPEC §16.5), truncating at a char boundary.
fn truncate_snapshot_string(value: &str) -> String {
    if value.len() <= MAX_SNAPSHOT_NODE_STRING_BYTES {
        return value.to_owned();
    }
    let mut end = MAX_SNAPSHOT_NODE_STRING_BYTES;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_owned()
}

/// Enabled AX properties. CDP encodes active tristates such as `checked` as the string "true".
fn ax_node_states(ax_node: &Value) -> Vec<String> {
    let Some(properties) = ax_node.get("properties").and_then(Value::as_array) else {
        return Vec::new();
    };
    properties
        .iter()
        .filter_map(|property| {
            let name = property.get("name").and_then(Value::as_str)?;
            let ax_value = property.get("value")?;
            let value = ax_value.get("value")?;
            let active = value.as_bool() == Some(true)
                || (ax_value["type"] == "tristate" && value.as_str() == Some("true"));
            active.then(|| name.to_owned())
        })
        .collect()
}

/// Builds a `backendNodeId -> content-box bounds` map from a `DOMSnapshot.captureSnapshot`
/// response. Each layout object's `nodeIndex` points into the document's parallel node arrays,
/// whose `backendNodeId` keys the map; `bounds` is `[x, y, width, height]` in CSS pixels. Missing
/// or malformed entries are skipped rather than failing the capture, and the first bounds seen for
/// a backend node wins (its primary layout box).
fn snapshot_bounds_by_backend_id(dom_snapshot: &Value) -> BTreeMap<u64, SnapshotBounds> {
    let mut bounds_by_id = BTreeMap::new();
    let Some(documents) = dom_snapshot.get("documents").and_then(Value::as_array) else {
        return bounds_by_id;
    };
    for document in documents {
        let backend_ids = document
            .get("nodes")
            .and_then(|nodes| nodes.get("backendNodeId"))
            .and_then(Value::as_array);
        let layout = document.get("layout");
        let node_index = layout
            .and_then(|layout| layout.get("nodeIndex"))
            .and_then(Value::as_array);
        let bounds = layout
            .and_then(|layout| layout.get("bounds"))
            .and_then(Value::as_array);
        let (Some(backend_ids), Some(node_index), Some(bounds)) = (backend_ids, node_index, bounds)
        else {
            continue;
        };
        for (position, index) in node_index.iter().enumerate() {
            let Some(index) = index.as_u64().and_then(|index| usize::try_from(index).ok()) else {
                continue;
            };
            let Some(rect) = bounds.get(position).and_then(Value::as_array) else {
                continue;
            };
            let (Some(x), Some(y), Some(width), Some(height)) = (
                rect.first().and_then(Value::as_f64),
                rect.get(1).and_then(Value::as_f64),
                rect.get(2).and_then(Value::as_f64),
                rect.get(3).and_then(Value::as_f64),
            ) else {
                continue;
            };
            let Some(backend_node_id) = backend_ids.get(index).and_then(Value::as_u64) else {
                continue;
            };
            bounds_by_id
                .entry(backend_node_id)
                .or_insert(SnapshotBounds {
                    x,
                    y,
                    width,
                    height,
                });
        }
    }
    bounds_by_id
}

/// Normalizes a raw `Accessibility.getFullAXTree` response into curated semantic nodes paired with
/// their content-box bounds (SPEC §16.1). Ignored nodes, nodes without a backing DOM node, and
/// nodes with no role are dropped. Returns the retained nodes (capped at `MAX_SNAPSHOT_NODES`) and
/// the total number of semantic nodes seen, so the caller can report truncation (SPEC §16.5).
fn normalize_snapshot_nodes(
    ax_tree: &Value,
    bounds_by_id: &BTreeMap<u64, SnapshotBounds>,
) -> (Vec<SnapshotNode>, usize) {
    let mut nodes = Vec::new();
    let mut total = 0usize;
    let Some(ax_nodes) = ax_tree.get("nodes").and_then(Value::as_array) else {
        return (nodes, total);
    };
    for ax_node in ax_nodes {
        if ax_node.get("ignored").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        let Some(backend_node_id) = ax_node.get("backendDOMNodeId").and_then(Value::as_u64) else {
            continue;
        };
        let role = ax_node
            .get("role")
            .and_then(|role| role.get("value"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        if role.is_empty() {
            continue;
        }
        total = total.saturating_add(1);
        // Keep counting past the cap so the caller can report the true total, but stop collecting.
        if nodes.len() >= MAX_SNAPSHOT_NODES {
            continue;
        }
        let name = ax_node
            .get("name")
            .and_then(|name| name.get("value"))
            .and_then(Value::as_str)
            .map(truncate_snapshot_string)
            .unwrap_or_default();
        nodes.push(SnapshotNode {
            backend_node_id,
            role: truncate_snapshot_string(role),
            name,
            states: ax_node_states(ax_node),
            bounds: bounds_by_id.get(&backend_node_id).copied(),
        });
    }
    (nodes, total)
}

/// Extracts the CSS layout viewport from a `Page.getLayoutMetrics` response, defaulting defensively
/// when a field is absent (SPEC §16.1/§16.3). Device scale factor is reported as 1 until explicit
/// device-pixel-ratio plumbing lands alongside the screenshot capture (BRD-006).
fn snapshot_viewport(layout_metrics: &Value) -> Value {
    let css_viewport = layout_metrics.get("cssLayoutViewport");
    let width = css_viewport
        .and_then(|viewport| viewport.get("clientWidth"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let height = css_viewport
        .and_then(|viewport| viewport.get("clientHeight"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    json!({
        "width": width,
        "height": height,
        "device_scale_factor": 1,
    })
}

/// Serializes a normalized snapshot node to the public schema, attaching the opaque handle minted
/// for it. Raw CDP identifiers (the backend node id) never appear; only the opaque `node_ref` does.
fn snapshot_node_value(node: &SnapshotNode, node_ref: &str) -> Value {
    let mut value = json!({
        "node_ref": node_ref,
        "role": node.role,
        "name": node.name,
        "states": node.states,
    });
    if let Some(bounds) = node.bounds {
        value["bounds"] = json!({
            "x": bounds.x,
            "y": bounds.y,
            "width": bounds.width,
            "height": bounds.height,
        });
    }
    value
}

/// Wall-clock milliseconds for the node-handle store's coarse TTL and LRU accounting.
fn node_store_now() -> TargetTime {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    TargetTime::new(millis)
}

/// A resolved keyboard key ready for `Input.dispatchKeyEvent`.
struct KeyStroke {
    key: String,
    code: String,
    virtual_key_code: i64,
    text: Option<String>,
}

/// Resolves a `press_key` key name into the CDP fields a key event needs.
///
/// Named keys (Enter, Tab, arrows, editing and navigation keys) carry the virtual key code
/// Chromium requires to trigger their default action; a single printable character is sent
/// as inserted text with a best-effort code. Anything else is unresolvable and rejected.
fn resolve_key_stroke(key: &str) -> Option<KeyStroke> {
    let named = |code: &str, virtual_key_code: i64, text: Option<&str>| KeyStroke {
        key: key.to_owned(),
        code: code.to_owned(),
        virtual_key_code,
        text: text.map(str::to_owned),
    };
    let stroke = match key {
        "Enter" => named("Enter", 13, Some("\r")),
        "Tab" => named("Tab", 9, Some("\t")),
        "Backspace" => named("Backspace", 8, None),
        "Delete" => named("Delete", 46, None),
        "Escape" => named("Escape", 27, None),
        "ArrowUp" => named("ArrowUp", 38, None),
        "ArrowDown" => named("ArrowDown", 40, None),
        "ArrowLeft" => named("ArrowLeft", 37, None),
        "ArrowRight" => named("ArrowRight", 39, None),
        "Home" => named("Home", 36, None),
        "End" => named("End", 35, None),
        "PageUp" => named("PageUp", 33, None),
        "PageDown" => named("PageDown", 34, None),
        " " => named("Space", 32, Some(" ")),
        other => {
            let mut chars = other.chars();
            match (chars.next(), chars.next()) {
                (Some(character), None) => {
                    let (code, virtual_key_code) = if character.is_ascii_alphabetic() {
                        let upper = character.to_ascii_uppercase();
                        (format!("Key{upper}"), i64::from(u32::from(upper)))
                    } else if character.is_ascii_digit() {
                        (format!("Digit{character}"), i64::from(u32::from(character)))
                    } else {
                        (String::new(), 0)
                    };
                    KeyStroke {
                        key: other.to_owned(),
                        code,
                        virtual_key_code,
                        text: Some(other.to_owned()),
                    }
                }
                _ => return None,
            }
        }
    };
    Some(stroke)
}

/// Resolves the history entry `delta` positions from the current one into its CDP entry id.
///
/// Returns `Rejected` when no entry exists in that direction (the caller asked to go back
/// from the first entry or forward from the last), and `OutcomeUncertain` when the history
/// payload is malformed.
fn select_history_entry(history: &Value, delta: i64) -> Result<i64, OwnerActorError> {
    let object = history
        .as_object()
        .ok_or(OwnerActorError::OutcomeUncertain)?;
    let current_index = object
        .get("currentIndex")
        .and_then(Value::as_i64)
        .ok_or(OwnerActorError::OutcomeUncertain)?;
    let entries = object
        .get("entries")
        .and_then(Value::as_array)
        .ok_or(OwnerActorError::OutcomeUncertain)?;
    let len = i64::try_from(entries.len()).map_err(|_| OwnerActorError::OutcomeUncertain)?;
    if current_index < 0 || current_index >= len {
        return Err(OwnerActorError::OutcomeUncertain);
    }
    let target_index = current_index
        .checked_add(delta)
        .ok_or(OwnerActorError::OutcomeUncertain)?;
    if target_index < 0 || target_index >= len {
        return Err(OwnerActorError::Rejected);
    }
    let index = usize::try_from(target_index).map_err(|_| OwnerActorError::OutcomeUncertain)?;
    entries
        .get(index)
        .and_then(|entry| entry.get("id"))
        .and_then(Value::as_i64)
        .ok_or(OwnerActorError::OutcomeUncertain)
}

fn parse_target_info(value: &Value) -> Result<(PausedTarget, String), OwnerActorError> {
    let target_info = value.as_object().ok_or(OwnerActorError::OutcomeUncertain)?;
    let target_id = required_string(target_info, "targetId")?;
    let kind = target_kind(&required_string(target_info, "type")?);
    let browser_context_id = required_string(target_info, "browserContextId")?;
    Ok((PausedTarget::new(target_id, kind), browser_context_id))
}

fn required_string(
    object: &Map<String, Value>,
    field: &'static str,
) -> Result<String, OwnerActorError> {
    let value = object
        .get(field)
        .and_then(Value::as_str)
        .ok_or(OwnerActorError::OutcomeUncertain)?;
    if !valid_identifier(value) {
        return Err(OwnerActorError::OutcomeUncertain);
    }
    Ok(value.to_owned())
}

fn optional_string(
    object: &Map<String, Value>,
    field: &'static str,
) -> Result<Option<String>, OwnerActorError> {
    match object.get(field) {
        None => Ok(None),
        Some(value) => {
            let value = value.as_str().ok_or(OwnerActorError::OutcomeUncertain)?;
            if !valid_identifier(value) {
                return Err(OwnerActorError::OutcomeUncertain);
            }
            Ok(Some(value.to_owned()))
        }
    }
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_CDP_IDENTIFIER_BYTES
        && !value.chars().any(char::is_control)
}

fn snapshot_context_matches(info: &Map<String, Value>, context: &str, kind: &TargetKind) -> bool {
    match info.get("browserContextId") {
        Some(value) => value.as_str() == Some(context),
        None => matches!(
            kind,
            TargetKind::DedicatedWorker | TargetKind::SharedWorker | TargetKind::ServiceWorker
        ),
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

fn target_kind(kind: &str) -> TargetKind {
    match kind {
        "page" => TargetKind::Page,
        "iframe" => TargetKind::Iframe,
        "worker" => TargetKind::DedicatedWorker,
        "shared_worker" => TargetKind::SharedWorker,
        "service_worker" => TargetKind::ServiceWorker,
        "prerender" => TargetKind::Prerender,
        "background_page" => TargetKind::Extension,
        "other" => TargetKind::Devtools,
        value => TargetKind::Unknown(value.to_owned()),
    }
}

fn map_command_error(error: CdpCommandError) -> OwnerActorError {
    match error {
        CdpCommandError::Protocol(_)
        | CdpCommandError::SensitivePayloadRejected
        | CdpCommandError::SensitiveProtocol { .. } => OwnerActorError::Rejected,
        CdpCommandError::CommandQueueFull | CdpCommandError::PendingLimitExceeded => {
            OwnerActorError::StateOverflow
        }
        CdpCommandError::SequenceExhausted
        | CdpCommandError::TimedOut
        | CdpCommandError::WriteUncertain
        | CdpCommandError::TransportClosed => OwnerActorError::OutcomeUncertain,
    }
}

fn known_policy_rejection(kind: &TargetKind, error: &OwnerAdmissionError) -> bool {
    matches!(
        (kind, error),
        (
            TargetKind::Prerender,
            OwnerAdmissionError::Admission(
                browserd_targets::TargetAdmissionError::PrerenderDisabled
            )
        ) | (
            TargetKind::Extension,
            OwnerAdmissionError::Admission(
                browserd_targets::TargetAdmissionError::ExtensionForbiddenInSharedContext
            )
        ) | (
            TargetKind::Devtools,
            OwnerAdmissionError::Admission(
                browserd_targets::TargetAdmissionError::DevtoolsForbidden
            )
        )
    )
}

fn confirm_target_retirement(
    admissions: &mut OwnerTargetAdmissions,
    pending: &mut BTreeMap<String, PendingPolicyRejection>,
    target: &OwnerAdmissionTarget,
    ownership: &ContextOwnership,
) -> Result<(), OwnerActorError> {
    if let Some(rejected) = pending.get(&target.target_id) {
        if !rejected.matches(target, ownership) {
            return Err(OwnerActorError::OutcomeUncertain);
        }
        // This exact known-policy target never consumed an admission permit.
        pending.remove(&target.target_id);
        Ok(())
    } else if admissions
        .confirmed_retirement(target, ownership)
        .map_err(map_admission_error)?
    {
        Ok(())
    } else {
        Err(OwnerActorError::OutcomeUncertain)
    }
}

fn map_admission_error(error: OwnerAdmissionError) -> OwnerActorError {
    match error {
        OwnerAdmissionError::UnknownContext | OwnerAdmissionError::OwnershipMismatch => {
            OwnerActorError::UnknownOwnership
        }
        OwnerAdmissionError::StateOverflow
        | OwnerAdmissionError::Admission(
            browserd_targets::TargetAdmissionError::ClockMovedBackwards
            | browserd_targets::TargetAdmissionError::CounterOverflow
            | browserd_targets::TargetAdmissionError::InvalidLimits,
        ) => OwnerActorError::StateOverflow,
        OwnerAdmissionError::Admission(_) => OwnerActorError::Rejected,
        OwnerAdmissionError::InvalidIdentity
        | OwnerAdmissionError::BindingMismatch
        | OwnerAdmissionError::ContextClosing
        | OwnerAdmissionError::TargetClosing => OwnerActorError::OutcomeUncertain,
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

fn map_actor_runtime_error(error: OwnerActorError) -> ShardRuntimeError {
    match error {
        OwnerActorError::Rejected
        | OwnerActorError::DocumentChanged
        | OwnerActorError::UnknownOwnership
        | OwnerActorError::NavigationInterrupted
        | OwnerActorError::NavigationTimeout => ShardRuntimeError::Rejected,
        OwnerActorError::StateOverflow | OwnerActorError::Unavailable => {
            ShardRuntimeError::Unavailable
        }
        OwnerActorError::DeadlineBeforeDispatch
        | OwnerActorError::OutcomeUncertain
        | OwnerActorError::ScriptException => ShardRuntimeError::OutcomeUncertain,
    }
}

fn map_connection_error(error: ChromiumConnectionError) -> ShardRuntimeError {
    match error {
        ChromiumConnectionError::InvalidTransportConfig
        | ChromiumConnectionError::InvalidExpectedIdentity { .. }
        | ChromiumConnectionError::ProductVersionMismatch { .. }
        | ChromiumConnectionError::RevisionMismatch { .. }
        | ChromiumConnectionError::InvalidVersionField { .. } => ShardRuntimeError::Rejected,
        _ => ShardRuntimeError::OutcomeUncertain,
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use browserd_chromium::Sha256Digest;
    use browserd_core::{
        EgressFence, LaunchGeneration, OwnerFence, RouteGeneration, SessionIncarnation, ShardId,
        WorkerEpoch, WorkerId,
    };
    use browserd_sandbox::{ChromiumBinaryDigest, DedicatedEgressSpec, EgressPolicyBinding};

    struct PublicationOrderProbe {
        completion: Mutex<watch::Receiver<Option<Result<(), ShardRuntimeError>>>>,
        failed_before_completion: AtomicBool,
    }

    impl FailureSink for PublicationOrderProbe {
        fn fail_closed(&self) {
            let completion_is_pending = self
                .completion
                .lock()
                .is_ok_and(|completion| completion.borrow().is_none());
            self.failed_before_completion
                .store(completion_is_pending, Ordering::Release);
        }
    }

    struct NoopDrain;

    impl TargetManagerDrain for NoopDrain {
        fn begin_drain(&self) {}
    }

    fn test_identity() -> ChromiumArtifactIdentity {
        let digest = Sha256Digest::from_hex(&"07".repeat(32)).expect("digest should be valid");
        ChromiumArtifactIdentity {
            binary_digest: digest,
            product_version: "149.0.7827.55".to_owned(),
            chromium_revision: "r1234567".to_owned(),
            browser_protocol_schema_digest: digest,
            js_protocol_schema_digest: digest,
            launch_profile_digest: digest,
            extension_bundle_digest: digest,
            font_bundle_digest: digest,
            certificate_runtime_bundle_digest: digest,
        }
    }

    fn test_fence() -> ShardFence {
        ShardFence::new(
            OwnerFence::new(
                WorkerId::new("owner-result-convergence").expect("worker ID should be valid"),
                WorkerEpoch::new(9).expect("worker epoch should be valid"),
            ),
            ShardId::new(),
            LaunchGeneration::new(3).expect("launch generation should be valid"),
        )
    }

    fn test_launch_spec(fence: &ShardFence) -> LaunchSpec {
        let egress = EgressFence::new(
            fence.clone(),
            RouteGeneration::new(1).expect("route generation should be valid"),
            SessionId::new(),
            SessionIncarnation::new(1).expect("session incarnation should be valid"),
        );
        let dedicated = DedicatedEgressSpec::new(
            egress,
            EgressPolicyBinding::new("strict", [7; 32]).expect("policy should be valid"),
            Duration::from_secs(30),
        )
        .expect("dedicated egress should be valid");
        LaunchSpec::production(
            TenantId::new(),
            dedicated,
            ChromiumBinaryDigest::new([7; 32]),
        )
    }

    #[test]
    fn owner_error_fails_closed_before_completion_publication() {
        let mailbox = Arc::new(OwnerMailbox::new(Duration::from_secs(1)));
        let (completion, receiver) = watch::channel(None);
        let probe = Arc::new(PublicationOrderProbe {
            completion: Mutex::new(receiver.clone()),
            failed_before_completion: AtomicBool::new(false),
        });
        let sink: Arc<dyn FailureSink> = probe.clone();
        assert!(mailbox.bind_failure_sink(sink).is_ok());

        publish_owner_thread_result(
            &Arc::downgrade(&mailbox),
            &completion,
            Err(ShardRuntimeError::OutcomeUncertain),
        );

        assert!(probe.failed_before_completion.load(Ordering::Acquire));
        assert_eq!(
            *receiver.borrow(),
            Some(Err(ShardRuntimeError::OutcomeUncertain))
        );
        assert!(
            mailbox
                .endpoint
                .lock()
                .is_ok_and(|endpoint| matches!(*endpoint, OwnerEndpoint::Terminal))
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_join_waiters_converge_after_exact_termination_is_confirmed() {
        let fence = test_fence();
        let launch_spec = test_launch_spec(&fence);
        let proof = SandboxTerminationProof::from_test_launch_spec(launch_spec.clone());
        let owner = ChromiumConnectionOwner::new_bounded_for_launch(
            test_identity(),
            ChromiumConnectionConfig::default(),
            fence,
            8,
            Arc::new(NoopDrain),
            launch_spec,
        )
        .expect("owner should be valid")
        .0;
        owner.accepted.store(true, Ordering::Release);
        assert!(owner.confirm_forced_termination(&proof));

        let first = tokio::spawn({
            let owner = Arc::clone(&owner);
            async move { owner.shutdown_and_join(Duration::from_secs(1)).await }
        });
        let second = tokio::spawn({
            let owner = Arc::clone(&owner);
            async move { owner.shutdown_and_join(Duration::from_secs(1)).await }
        });
        tokio::time::timeout(Duration::from_secs(1), async {
            while owner.thread.completion.receiver_count() < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("both cleanup waiters should subscribe");
        {
            let mut join = owner
                .thread
                .join
                .lock()
                .expect("join state should remain available");
            join.result = Some(Err(ShardRuntimeError::OutcomeUncertain));
            join.structurally_terminal = true;
        }
        owner
            .thread
            .completion
            .send_replace(Some(Err(ShardRuntimeError::OutcomeUncertain)));

        assert_eq!(first.await.expect("first waiter should join"), Ok(()));
        assert_eq!(second.await.expect("second waiter should join"), Ok(()));
    }

    #[test]
    fn exact_proof_cannot_confirm_a_different_launch_with_the_same_shard_fence() {
        let fence = test_fence();
        let terminated_spec = test_launch_spec(&fence);
        let different_spec = test_launch_spec(&fence);
        assert_ne!(terminated_spec, different_spec);
        let proof = SandboxTerminationProof::from_test_launch_spec(terminated_spec);
        let owner = ChromiumConnectionOwner::new_bounded_for_launch(
            test_identity(),
            ChromiumConnectionConfig::default(),
            fence,
            8,
            Arc::new(NoopDrain),
            different_spec,
        )
        .expect("owner should be valid")
        .0;

        assert!(!owner.confirm_forced_termination(&proof));
        assert!(!owner.is_terminally_joined_after(&proof));
    }

    #[test]
    fn network_activity_ledger_tracks_in_flight_and_quiescence() {
        let start = Instant::now();
        let quiet = Duration::from_millis(100);
        let mut ledger = NetworkActivity::quiet_at(start);

        // A fresh ledger is idle, but quiescence is measured no earlier than the wait floor so a
        // long-idle page does not report quiet the instant a caller begins waiting.
        let floor = start + Duration::from_millis(10);
        assert!(!ledger.quiet_for(quiet, floor, floor));
        assert_eq!(ledger.quiet_deadline(quiet, floor), Some(floor + quiet));
        assert!(ledger.quiet_for(quiet, floor + quiet, floor));

        // An in-flight request suspends quiescence and leaves no idle deadline to schedule.
        ledger
            .record_request("req-1".to_owned(), None, None)
            .expect("request admitted");
        assert!(!ledger.quiet_for(quiet, floor + quiet * 10, floor));
        assert_eq!(ledger.quiet_deadline(quiet, floor), None);

        // A redirect re-uses the request id without double-counting it, so one terminal event
        // settles it and restarts the quiet clock at that instant.
        ledger
            .record_request("req-1".to_owned(), None, None)
            .expect("request admitted");
        let settled = floor + Duration::from_millis(50);
        ledger.settle_request("req-1", settled);
        assert!(!ledger.quiet_for(quiet, settled, floor));
        assert_eq!(ledger.quiet_deadline(quiet, floor), Some(settled + quiet));
        assert!(ledger.quiet_for(quiet, settled + quiet, floor));

        // Settling an unknown request is a no-op; it never underflows or disturbs quiescence.
        ledger.settle_request("absent", settled + quiet * 2);
        assert!(ledger.quiet_for(quiet, settled + quiet, floor));

        // A new document resets the ledger, discarding a request the prior document left pending.
        ledger
            .record_request("req-2".to_owned(), None, None)
            .expect("request admitted");
        assert!(!ledger.quiet_for(quiet, settled + quiet * 3, floor));
        ledger = NetworkActivity::quiet_at(settled + quiet * 3);
        assert!(ledger.quiet_for(quiet, settled + quiet * 4, floor));
    }

    #[test]
    fn snapshot_includes_only_active_tristate_ax_properties() {
        for (name, value, active) in [
            ("checked", "true", true),
            ("checked", "false", false),
            ("pressed", "true", true),
            ("pressed", "mixed", false),
        ] {
            let node = json!({"properties": [
                {"name": "focusable", "value": {"type": "booleanOrUndefined", "value": true}},
                {"name": name, "value": {"type": "tristate", "value": value}},
                {"name": "autocomplete", "value": {"type": "token", "value": "true"}}
            ]});
            let mut expected = vec!["focusable"];
            if active {
                expected.push(name);
            }
            assert_eq!(ax_node_states(&node), expected);
        }
    }

    #[test]
    fn snapshot_normalization_curates_semantic_nodes_joined_with_bounds() {
        let dom_snapshot = json!({
            "documents": [{
                "nodes": { "backendNodeId": [100, 200, 300] },
                "layout": {
                    "nodeIndex": [0, 1, 2],
                    "bounds": [[10.0, 20.0, 30.0, 40.0], [50.0, 60.0, 70.0, 80.0], [1.0, 2.0, 3.0, 4.0]]
                }
            }],
            "strings": []
        });
        let bounds = snapshot_bounds_by_backend_id(&dom_snapshot);
        assert_eq!(
            bounds.get(&100).copied(),
            Some(SnapshotBounds {
                x: 10.0,
                y: 20.0,
                width: 30.0,
                height: 40.0
            })
        );

        let ax_tree = json!({
            "nodes": [
                {
                    "ignored": false,
                    "backendDOMNodeId": 100,
                    "role": {"value": "button"},
                    "name": {"value": "Login"},
                    "properties": [
                        {"name": "focusable", "value": {"value": true}},
                        {"name": "disabled", "value": {"value": false}}
                    ]
                },
                {"ignored": true, "backendDOMNodeId": 200, "role": {"value": "generic"}},
                {"ignored": false, "role": {"value": "link"}},
                {"ignored": false, "backendDOMNodeId": 300, "role": {"value": ""}},
                {
                    "ignored": false,
                    "backendDOMNodeId": 300,
                    "role": {"value": "textbox"},
                    "name": {"value": "Search"},
                    "properties": [{"name": "focusable", "value": {"value": true}}]
                }
            ]
        });
        let (nodes, total) = normalize_snapshot_nodes(&ax_tree, &bounds);
        // The ignored node, the node with no backing DOM node, and the empty-role node are dropped.
        assert_eq!(total, 2);
        assert_eq!(
            nodes,
            vec![
                SnapshotNode {
                    backend_node_id: 100,
                    role: "button".to_owned(),
                    name: "Login".to_owned(),
                    states: vec!["focusable".to_owned()],
                    bounds: Some(SnapshotBounds {
                        x: 10.0,
                        y: 20.0,
                        width: 30.0,
                        height: 40.0
                    }),
                },
                SnapshotNode {
                    backend_node_id: 300,
                    role: "textbox".to_owned(),
                    name: "Search".to_owned(),
                    states: vec!["focusable".to_owned()],
                    bounds: Some(SnapshotBounds {
                        x: 1.0,
                        y: 2.0,
                        width: 3.0,
                        height: 4.0
                    }),
                },
            ]
        );

        // The public node value exposes the opaque handle and never the raw backend node id.
        let value = snapshot_node_value(&nodes[0], "node_opaque");
        assert_eq!(value["node_ref"], "node_opaque");
        assert_eq!(value["bounds"]["width"], 30.0);
        assert!(value.get("backend_node_id").is_none());
        assert!(value.get("backendDOMNodeId").is_none());
    }

    #[test]
    fn snapshot_normalization_caps_nodes_and_reports_the_true_total() {
        let ax_nodes: Vec<Value> = (0..MAX_SNAPSHOT_NODES + 5)
            .map(|index| {
                json!({
                    "ignored": false,
                    "backendDOMNodeId": index + 1,
                    "role": {"value": "listitem"}
                })
            })
            .collect();
        let ax_tree = json!({ "nodes": ax_nodes });
        let (nodes, total) = normalize_snapshot_nodes(&ax_tree, &BTreeMap::new());
        assert_eq!(nodes.len(), MAX_SNAPSHOT_NODES);
        assert_eq!(total, MAX_SNAPSHOT_NODES + 5);
        assert!(
            total > nodes.len(),
            "the cap must be reported as truncation"
        );
    }

    #[test]
    fn snapshot_strings_are_bounded_at_a_char_boundary() {
        let short = "a short label";
        assert_eq!(truncate_snapshot_string(short), short);

        let oversized = "x".repeat(MAX_SNAPSHOT_NODE_STRING_BYTES - 1) + "\u{20AC}";
        let truncated = truncate_snapshot_string(&oversized);
        assert!(truncated.len() <= MAX_SNAPSHOT_NODE_STRING_BYTES);
        // The 3-byte euro sign would straddle the cap, so it is dropped whole rather than split.
        assert_eq!(truncated.len(), MAX_SNAPSHOT_NODE_STRING_BYTES - 1);
        assert!(!truncated.contains('\u{20AC}'));
    }

    #[test]
    fn node_mutation_helpers_gate_on_element_semantics() {
        // `fill` must gate on element kind and editability rather than blindly writing a value or
        // overwriting `textContent` on an arbitrary node (BRD-013).
        assert!(NODE_FILL_FUNCTION.contains("TEXTAREA"));
        assert!(NODE_FILL_FUNCTION.contains("isContentEditable"));
        assert!(NODE_FILL_FUNCTION.contains("readOnly"));
        assert!(NODE_FILL_FUNCTION.contains("disabled"));
        // The native value setter keeps controlled inputs in sync.
        assert!(NODE_FILL_FUNCTION.contains("getOwnPropertyDescriptor"));
        // `check`/`uncheck` apply only to checkbox/radio inputs, never an arbitrary node.
        assert!(NODE_SET_CHECKED_FUNCTION.contains("checkbox"));
        assert!(NODE_SET_CHECKED_FUNCTION.contains("radio"));
        assert!(NODE_SET_CHECKED_FUNCTION.contains("disabled"));
        // `select_option` applies only to a `<select>`.
        assert!(NODE_SELECT_FUNCTION.contains("'SELECT'"));
        // Every mutating helper reports `false` (no DOM change) on an unsupported element.
        for helper in [
            NODE_FILL_FUNCTION,
            NODE_SET_CHECKED_FUNCTION,
            NODE_SELECT_FUNCTION,
        ] {
            assert!(helper.contains("return false"));
        }
    }

    #[test]
    fn actionable_point_helper_scrolls_into_view_and_hit_tests() {
        // The pointer target must bring the element into view, gate on a visible box, and reject an
        // occluded element rather than clicking a stale coordinate (BRD-012).
        assert!(NODE_ACTIONABLE_POINT_FUNCTION.contains("scrollIntoView"));
        assert!(NODE_ACTIONABLE_POINT_FUNCTION.contains("getBoundingClientRect"));
        assert!(NODE_ACTIONABLE_POINT_FUNCTION.contains("elementFromPoint"));
        assert!(NODE_ACTIONABLE_POINT_FUNCTION.contains("contains"));
        // A non-actionable element yields no point.
        assert!(NODE_ACTIONABLE_POINT_FUNCTION.contains("ok: false"));
    }

    #[test]
    fn snapshot_viewport_reads_the_css_layout_viewport() {
        let metrics = json!({
            "cssLayoutViewport": {"clientWidth": 1280, "clientHeight": 720}
        });
        assert_eq!(
            snapshot_viewport(&metrics),
            json!({"width": 1280, "height": 720, "device_scale_factor": 1})
        );
        // A missing viewport degrades to zeros rather than failing the capture.
        assert_eq!(
            snapshot_viewport(&json!({})),
            json!({"width": 0, "height": 0, "device_scale_factor": 1})
        );
    }
}
