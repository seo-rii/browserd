"""Dependency-free browserd v1 public API client."""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass
from functools import partial
from http.cookiejar import CookieJar
from typing import (
    Any, Callable, Iterator, Literal, Mapping, NotRequired, Protocol, TypeAlias, TypedDict, TypeVar, cast,
)
from urllib.error import HTTPError
from urllib.parse import quote, urlencode, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen

from ._wire import decode_success

JsonObject = dict[str, Any]
JsonValue: TypeAlias = str | int | float | bool | None | list["JsonValue"] | dict[str, "JsonValue"]
ActionType = Literal[
    "navigate", "reload", "go_back", "go_forward", "click", "double_click", "hover",
    "fill", "fill_secret", "type_text", "press_key", "scroll", "select_option",
    "set_files", "focus", "blur", "check", "uncheck", "handle_dialog", "snapshot",
    "get_text", "get_html", "get_url", "get_title", "get_attribute", "get_properties",
    "get_computed_style", "query_all", "extract_table", "new_page", "close_page",
    "activate_page", "wait_for", "evaluate", "screenshot", "pdf", "scrape", "checkpoint",
]
ActionStatus = Literal[
    "accepted",
    "queued",
    "pending_approval",
    "ready_to_dispatch",
    "may_have_executed",
    "succeeded",
    "failed_known",
    "cancelled_before_dispatch",
    "cancelled_confirmed",
    "outcome_unknown",
]


class _ActionFields(TypedDict, total=False):
    url: str | None
    wait_until: Literal["domcontentloaded", "load"]
    node_ref: str | None
    value: str
    secret_ref: str
    text: str
    key: str
    delta_x: int
    delta_y: int
    values: list[str]
    artifact_ids: list[str]
    accept: bool
    prompt_text: str | None
    name: str
    selector: str
    frame_path: list[str]
    condition: JsonObject
    expression: str
    options: JsonObject
    origins: list[str]


class Action(_ActionFields):
    type: ActionType


class ActionRequest(TypedDict):
    action: Action
    page_id: str
    if_session_incarnation: int
    execution_timeout_ms: int


class _ActionResponseFields(TypedDict, total=False):
    result: JsonValue
    reason: str
    resolution: Literal["confirmed_executed", "confirmed_not_executed", "abandoned"]
    resolved_at_millis: int
    trace_id: str
    retryable: Literal[False]


class ActionResponse(_ActionResponseFields):
    action_id: str
    status: ActionStatus
    session_sequence: int


SessionBackend = Literal["chromium", "kitesurf"]
Isolation = Literal["shared_context", "tenant_dedicated_shard", "dedicated_process", "dedicated_worker"]
SessionState = Literal["creating", "ready", "closing", "closed", "failed"]
OperationState = Literal["accepted", "queued", "reserving", "creating", "succeeded", "failed", "timed_out", "cancelled"]


class SessionResource(TypedDict):
    reconciliation_action_id: NotRequired[str]
    backend: NotRequired[SessionBackend]
    trace_id: NotRequired[str]
    id: str
    state: SessionState
    lifecycle: SessionState
    incarnation: int
    requested_isolation: Isolation
    effective_isolation: Isolation
    metadata: dict[str, str]


class SessionListPage(TypedDict):
    trace_id: NotRequired[str]
    sessions: list[SessionResource]
    next_page_token: str | None


class PageResource(TypedDict):
    trace_id: NotRequired[str]
    id: str
    session_id: str
    active: bool
    target_incarnation: int
    document_epoch: int
    url_revision: int


class PageList(TypedDict):
    trace_id: NotRequired[str]
    pages: list[PageResource]


class DeletedPage(TypedDict):
    trace_id: NotRequired[str]
    id: str
    deleted: Literal[True]


class Ownership(TypedDict):
    trace_id: NotRequired[str]
    worker_id: str
    worker_epoch: int
    placement_version: int
    session_incarnation: int


class OperationFailure(TypedDict):
    trace_id: NotRequired[str]
    code: str
    message: str
    retryable: bool
    details: dict[str, str]


class Operation(TypedDict):
    trace_id: NotRequired[str]
    id: str
    state: OperationState
    poll_url: str
    session: SessionResource | None
    failure: OperationFailure | None


EventKind = Literal["operation.state_changed", "session.lifecycle_changed", "session.execution_changed", "action.state_changed", "action.approval_required", "approval.decided", "browser.control.changed", "download.completed", "artifact.state_changed"]


class EventResource(TypedDict):
    type: Literal["operation", "session", "action", "approval", "artifact"]
    id: str


class Event(TypedDict):
    event_id: str
    kind: EventKind
    created_at: str
    resource: EventResource
    aggregate_revision: int
    session_id: NotRequired[str]
    summary: NotRequired[JsonObject]


class EventPage(TypedDict):
    trace_id: NotRequired[str]
    events: list[Event]
    gap: bool
    next_cursor: str | None


ArtifactState = Literal["uploading", "stored", "scanning", "available", "quarantined", "rejected", "generating", "finalizing", "failed", "deleting", "deleted"]


class ArtifactMetadata(TypedDict):
    id: str
    state: ArtifactState
    size_bytes: NotRequired[int | None]
    content_type: NotRequired[str | None]
    display_filename: NotRequired[str | None]
    trace_id: NotRequired[str]


class ArtifactListPage(TypedDict):
    trace_id: NotRequired[str]
    artifacts: list[ArtifactMetadata]
    next_cursor: str | None


class ArtifactDownloadToken(TypedDict):
    download_token: str
    trace_id: NotRequired[str]


class ViewerTicketIssued(TypedDict):
    trace_id: NotRequired[str]
    ticket_issued: Literal[True]


class Approval(TypedDict):
    trace_id: NotRequired[str]
    id: str
    session_id: str
    action_id: str
    state: Literal["pending", "approved", "denied", "expired"]
    summary: JsonObject


class ApprovalListPage(TypedDict):
    trace_id: NotRequired[str]
    approvals: list[Approval]
    next_page_token: str | None


@dataclass(frozen=True)
class Response:
    status: int
    headers: Mapping[str, str]
    body: bytes


class Transport(Protocol):
    def __call__(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: bytes | None,
        timeout: float,
    ) -> Response: ...


class BrowserdError(Exception):
    def __init__(
        self,
        *,
        status: int,
        code: str,
        message: str,
        retryable: bool,
        details: Mapping[str, Any],
        trace_id: str | None,
        request_id: str | None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.retryable = retryable
        self.details = dict(details)
        self.trace_id = trace_id
        self.request_id = request_id


class DispatchUncertainError(Exception):
    def __init__(self, request_id: str, idempotency_key: str | None, cause: BaseException) -> None:
        super().__init__(
            "The mutating request may have been dispatched; it was not automatically replayed."
        )
        self.request_id = request_id
        self.idempotency_key = idempotency_key
        self.__cause__ = cause


class TransportError(Exception):
    def __init__(self, request_id: str, cause: BaseException) -> None:
        super().__init__("browserd transport failed")
        self.request_id = request_id
        self.__cause__ = cause


class EventGapError(Exception):
    def __init__(self, latest_cursor: str | None) -> None:
        super().__init__(
            "The event cursor is outside the retention window; poll resource state before resuming."
        )
        self.latest_cursor = latest_cursor


ReplayMode = Literal["read", "pre-dispatch", "unsafe", "consume"]
Sleep = Callable[[float], None]

_PRE_DISPATCH_CODES = frozenset(
    {
        "action_admission_timeout",
        "queue_timeout",
        "global_capacity_exceeded",
        "tenant_quota_exceeded",
        "rate_limited",
        "audit_unavailable",
        "browser_start_failed",
        "context_create_failed",
    }
)
_TERMINAL_OPERATIONS = frozenset({"succeeded", "failed", "timed_out", "cancelled"})
_TERMINAL_ACTIONS = frozenset(
    {
        "succeeded",
        "failed_known",
        "cancelled_before_dispatch",
        "cancelled_confirmed",
        "outcome_unknown",
    }
)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _urllib_transport(
    method: str,
    url: str,
    headers: Mapping[str, str],
    body: bytes | None,
    timeout: float,
    *,
    viewer_cookie_jar: CookieJar,
) -> Response:
    request = Request(url, data=body, headers=dict(headers), method=method)
    # A redirect can reissue a write or change its method. Token consumption is also single-use.
    try:
        if method != "GET" or "X-Browserd-Download-Token" in headers:
            opened = build_opener(_NoRedirect).open(request, timeout=timeout)
        else:
            opened = urlopen(request, timeout=timeout)
        with opened:
            if method == "POST" and url.endswith("/viewer-ticket") and 200 <= opened.status < 300:
                # The WebSocket client consumes the ticket. Never attach it to API requests.
                viewer_cookie_jar.extract_cookies(opened, request)
            return Response(
                status=opened.status,
                headers=dict(opened.headers.items()),
                body=opened.read(),
            )
    except HTTPError as error:
        with error:
            return Response(
                status=error.code,
                headers=dict(error.headers.items()) if error.headers else {},
                body=error.read(),
            )


def _page_limit(limit: int) -> int:
    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("page limit must be an integer from 1 to 100")
    return limit


_Item = TypeVar("_Item")


def _iter_items(
    cursor: str | None,
    fetch: Callable[[str | None, str], tuple[list[_Item], str | None]],
) -> Iterator[_Item]:
    seen: set[str] = set()
    while True:
        if cursor is not None:
            seen.add(cursor)
        request_id = str(uuid.uuid4())
        items, cursor = fetch(cursor, request_id)
        if cursor is not None and cursor in seen:
            raise TransportError(request_id, ValueError("repeated pagination cursor"))
        yield from items
        # A filtered page can be empty even when the directory scan has more rows.
        if cursor is None:
            return


class WebhookGap(TypedDict):
    pruned_through: int
    tail: int


class WebhookEndpoint(TypedDict):
    id: str
    revision: int
    url: str
    status: Literal["active", "suspended", "deleted"]
    cursor: int
    failure_count: int
    suspension_reason: Literal["operator", "consecutive_failures", "event_gap"] | None
    gap_observation: WebhookGap | None
    signing_key_id: str
    created_at: str
    updated_at: str
    trace_id: str


class RegisteredWebhook(WebhookEndpoint):
    signing_secret: str


class WebhookPutBody(TypedDict):
    url: str
    expected_revision: NotRequired[int]


class WebhookDeleteBody(TypedDict):
    expected_revision: int


class WebhookContinue(TypedDict):
    type: Literal["continue"]


class WebhookAcceptGap(TypedDict):
    type: Literal["accept_gap_to_tail"]
    expected_pruned_through: int
    expected_tail: int


class WebhookResumeBody(TypedDict):
    expected_revision: int
    mode: WebhookContinue | WebhookAcceptGap


class BrowserdClient:
    def __init__(
        self,
        base_url: str,
        *,
        token: str | None = None,
        transport: Transport | None = None,
        timeout: float = 30.0,
        max_retries: int = 2,
        retry_base: float = 0.1,
        sleep: Sleep = time.sleep,
    ) -> None:
        try:
            parsed_base_url = urlsplit(base_url)
            _ = parsed_base_url.port
        except ValueError as cause:
            raise ValueError("base_url must be an absolute HTTP(S) URL") from cause
        if (
            parsed_base_url.scheme not in {"http", "https"}
            or not parsed_base_url.hostname
            or parsed_base_url.username is not None
            or parsed_base_url.password is not None
            or "?" in base_url
            or "#" in base_url
        ):
            raise ValueError(
                "base_url must be HTTP(S) and contain no credentials, query, or fragment"
            )
        self.base_url = urlunsplit(
            (
                parsed_base_url.scheme,
                parsed_base_url.netloc,
                parsed_base_url.path.rstrip("/"),
                "",
                "",
            )
        )
        self.token = token
        self.viewer_cookie_jar = CookieJar()
        self.transport = transport or partial(
            _urllib_transport, viewer_cookie_jar=self.viewer_cookie_jar
        )
        self.timeout = max(0.001, timeout)
        self.max_retries = max(0, max_retries)
        self.retry_base = max(0.0, retry_base)
        self.sleep = sleep

    def get_webhook_endpoint(self, *, request_id: str | None = None) -> WebhookEndpoint:
        return cast(WebhookEndpoint, self._request(
            "GET", "/v1/webhook-endpoint", replay="read", request_id=request_id,
        ))

    def put_webhook_endpoint(
        self,
        body: WebhookPutBody,
        *,
        request_id: str | None = None,
        idempotency_key: str | None = None,
    ) -> RegisteredWebhook:
        return cast(RegisteredWebhook, self._request(
            "PUT", "/v1/webhook-endpoint", body=body, replay="pre-dispatch",
            request_id=request_id, idempotency_key=idempotency_key,
        ))

    def delete_webhook_endpoint(
        self,
        body: WebhookDeleteBody,
        *,
        request_id: str | None = None,
        idempotency_key: str | None = None,
    ) -> WebhookEndpoint:
        return cast(WebhookEndpoint, self._request(
            "DELETE", "/v1/webhook-endpoint", body=body, replay="pre-dispatch",
            request_id=request_id, idempotency_key=idempotency_key,
        ))

    def resume_webhook_endpoint(
        self,
        body: WebhookResumeBody,
        *,
        request_id: str | None = None,
        idempotency_key: str | None = None,
    ) -> WebhookEndpoint:
        return cast(WebhookEndpoint, self._request(
            "POST", "/v1/webhook-endpoint/resume", body=body, replay="pre-dispatch",
            request_id=request_id, idempotency_key=idempotency_key,
        ))

    def create_session(
        self,
        body: Mapping[str, Any],
        *,
        request_id: str | None = None,
        idempotency_key: str | None = None,
    ) -> Operation:
        if body.get("requires_file_transfer") is False:
            body = dict(body)
            del body["requires_file_transfer"]
        return cast(Operation, self._request(
            "POST",
            "/v1/sessions",
            body=body,
            replay="pre-dispatch",
            request_id=request_id,
            idempotency_key=idempotency_key,
        ))

    def get_operation(
        self, operation_id: str, *, request_id: str | None = None
    ) -> Operation:
        return cast(
            Operation,
            self._request(
                "GET",
                f"/v1/operations/{self._segment(operation_id)}",
                replay="read",
                request_id=request_id,
            ),
        )

    def cancel_operation(
        self, operation_id: str, *, request_id: str | None = None
    ) -> Operation:
        return cast(Operation, self._request(
            "DELETE",
            f"/v1/operations/{self._segment(operation_id)}",
            replay="read",
            request_id=request_id,
        ))

    def list_sessions(
        self,
        *,
        lifecycle: str | None = None,
        isolation: str | None = None,
        metadata_key: str | None = None,
        limit: int | None = None,
        page_token: str | None = None,
        request_id: str | None = None,
    ) -> SessionListPage:
        return cast(SessionListPage, self._request(
            "GET",
            self._query(
                "/v1/sessions",
                lifecycle=lifecycle,
                isolation=isolation,
                metadata_key=metadata_key,
                limit=_page_limit(limit) if limit is not None else None,
                page_token=page_token,
            ),
            replay="read",
            request_id=request_id,
        ))

    def iter_sessions(
        self,
        *,
        lifecycle: str | None = None,
        isolation: str | None = None,
        metadata_key: str | None = None,
        limit: int | None = None,
        page_token: str | None = None,
    ) -> Iterator[SessionResource]:
        def fetch(token: str | None, request_id: str) -> tuple[list[SessionResource], str | None]:
            page = self.list_sessions(
                lifecycle=lifecycle, isolation=isolation, metadata_key=metadata_key,
                limit=limit, page_token=token, request_id=request_id,
            )
            return page["sessions"], page["next_page_token"]

        return _iter_items(page_token, fetch)

    def get_session(
        self, session_id: str, *, request_id: str | None = None
    ) -> SessionResource:
        return cast(SessionResource, self._request(
            "GET",
            f"/v1/sessions/{self._segment(session_id)}",
            replay="read",
            request_id=request_id,
        ))

    def close_session(
        self, session_id: str, *, request_id: str | None = None
    ) -> SessionResource:
        return cast(SessionResource, self._request(
            "DELETE",
            f"/v1/sessions/{self._segment(session_id)}",
            replay="read",
            request_id=request_id,
        ))

    def reconnect_session(
        self,
        session_id: str,
        body: Mapping[str, Any],
        *,
        request_id: str | None = None,
    ) -> Ownership:
        return cast(Ownership, self._request(
            "POST",
            f"/v1/sessions/{self._segment(session_id)}/reconnect",
            body=body,
            replay="unsafe",
            request_id=request_id,
        ))

    def transfer_session(
        self,
        session_id: str,
        body: Mapping[str, Any],
        *,
        request_id: str | None = None,
    ) -> Ownership:
        return cast(Ownership, self._request(
            "POST",
            f"/v1/sessions/{self._segment(session_id)}/transfer",
            body=body,
            replay="unsafe",
            request_id=request_id,
        ))

    def list_pages(
        self, session_id: str, *, request_id: str | None = None
    ) -> PageList:
        return cast(PageList, self._request(
            "GET",
            f"/v1/sessions/{self._segment(session_id)}/pages",
            replay="read",
            request_id=request_id,
        ))

    def create_page(
        self,
        session_id: str,
        body: Mapping[str, Any] | None = None,
        *,
        request_id: str | None = None,
    ) -> PageResource:
        return cast(PageResource, self._request(
            "POST",
            f"/v1/sessions/{self._segment(session_id)}/pages",
            body=body or {},
            replay="unsafe",
            request_id=request_id,
        ))

    def close_page(
        self,
        session_id: str,
        page_id: str,
        *,
        request_id: str | None = None,
    ) -> DeletedPage:
        return cast(DeletedPage, self._request(
            "DELETE",
            f"/v1/sessions/{self._segment(session_id)}/pages/"
            f"{self._segment(page_id)}",
            replay="read",
            request_id=request_id,
        ))

    def activate_page(
        self,
        session_id: str,
        page_id: str,
        *,
        request_id: str | None = None,
    ) -> PageResource:
        return cast(PageResource, self._request(
            "POST",
            f"/v1/sessions/{self._segment(session_id)}/pages/"
            f"{self._segment(page_id)}/activate",
            replay="unsafe",
            request_id=request_id,
        ))

    def create_action(
        self,
        session_id: str,
        body: ActionRequest,
        *,
        request_id: str | None = None,
        idempotency_key: str | None = None,
        wait_ms: int | None = None,
    ) -> ActionResponse:
        return cast(
            ActionResponse,
            self._request(
                "POST",
                f"/v1/sessions/{self._segment(session_id)}/actions",
                body=body,
                replay="pre-dispatch",
                request_id=request_id,
                idempotency_key=idempotency_key,
                wait_ms=wait_ms,
            ),
        )

    def get_action(
        self,
        session_id: str,
        action_id: str,
        *,
        request_id: str | None = None,
    ) -> ActionResponse:
        return cast(
            ActionResponse,
            self._request(
                "GET",
                f"/v1/sessions/{self._segment(session_id)}/actions/"
                f"{self._segment(action_id)}",
                replay="read",
                request_id=request_id,
            ),
        )

    def cancel_action(
        self,
        session_id: str,
        action_id: str,
        *,
        request_id: str | None = None,
    ) -> ActionResponse:
        return cast(
            ActionResponse,
            self._request(
                "DELETE",
                f"/v1/sessions/{self._segment(session_id)}/actions/"
                f"{self._segment(action_id)}",
                replay="read",
                request_id=request_id,
            ),
        )

    def resolve_action(
        self,
        session_id: str,
        action_id: str,
        body: Mapping[str, Any],
        *,
        request_id: str | None = None,
    ) -> ActionResponse:
        return cast(ActionResponse, self._request(
            "POST",
            f"/v1/sessions/{self._segment(session_id)}/actions/"
            f"{self._segment(action_id)}/resolve",
            body=body,
            replay="read",
            request_id=request_id,
        ))

    def list_events(
        self,
        *,
        cursor: str | None = None,
        limit: int | None = None,
        request_id: str | None = None,
    ) -> EventPage:
        request_id = request_id or str(uuid.uuid4())
        page = cast(EventPage, self._request(
            "GET",
            self._query("/v1/events", cursor=cursor, limit=_page_limit(limit) if limit is not None else None),
            replay="read",
            request_id=request_id,
        ))
        if not page["gap"] and page["events"] and page["next_cursor"] in (None, cursor):
            raise TransportError(request_id, ValueError("event cursor did not advance"))
        return page

    def create_viewer_ticket(
        self,
        session_id: str,
        body: Mapping[str, Any],
        *,
        request_id: str | None = None,
    ) -> ViewerTicketIssued:
        return cast(ViewerTicketIssued, self._request(
            "POST",
            f"/v1/sessions/{self._segment(session_id)}/viewer-ticket",
            body=body,
            replay="unsafe",
            request_id=request_id,
        ))

    def viewer_websocket_url(self, session_id: str) -> str:
        parts = urlsplit(f"{self.base_url}/v1/sessions/{self._segment(session_id)}/viewer")
        scheme = "wss" if parts.scheme == "https" else "ws"
        return urlunsplit((scheme, parts.netloc, parts.path, parts.query, parts.fragment))

    def create_artifact_upload(
        self,
        session_id: str,
        body: Mapping[str, Any],
        *,
        request_id: str | None = None,
    ) -> ArtifactMetadata:
        return cast(ArtifactMetadata, self._request(
            "POST",
            f"/v1/sessions/{self._segment(session_id)}/artifacts/uploads",
            body=body,
            replay="unsafe",
            request_id=request_id,
        ))

    def get_artifact(
        self,
        session_id: str,
        artifact_id: str,
        *,
        request_id: str | None = None,
    ) -> ArtifactMetadata:
        return cast(ArtifactMetadata, self._request(
            "GET",
            f"/v1/sessions/{self._segment(session_id)}/artifacts/"
            f"{self._segment(artifact_id)}",
            replay="read",
            request_id=request_id,
        ))

    def list_artifacts(
        self,
        session_id: str,
        *,
        after: str | None = None,
        limit: int = 50,
        request_id: str | None = None,
    ) -> ArtifactListPage:
        return cast(ArtifactListPage, self._request(
            "GET",
            self._query(
                f"/v1/sessions/{self._segment(session_id)}/artifacts",
                after=after,
                limit=_page_limit(limit),
            ),
            replay="read",
            request_id=request_id,
        ))

    def iter_artifacts(
        self,
        session_id: str,
        *,
        after: str | None = None,
        limit: int = 50,
    ) -> Iterator[ArtifactMetadata]:
        def fetch(cursor: str | None, request_id: str) -> tuple[list[ArtifactMetadata], str | None]:
            page = self.list_artifacts(session_id, after=cursor, limit=limit, request_id=request_id)
            return page["artifacts"], page["next_cursor"]

        return _iter_items(after, fetch)

    def create_artifact_download_token(
        self,
        session_id: str,
        artifact_id: str,
        *,
        request_id: str | None = None,
    ) -> ArtifactDownloadToken:
        return cast(
            ArtifactDownloadToken,
            self._request(
                "POST",
                f"/v1/sessions/{self._segment(session_id)}/artifacts/"
                f"{self._segment(artifact_id)}/download",
                replay="unsafe",
                request_id=request_id,
            ),
        )

    def get_artifact_content(
        self,
        session_id: str,
        artifact_id: str,
        download_token: str,
        *,
        request_id: str | None = None,
    ) -> bytes:
        """Consume one download token and return the complete artifact in memory."""
        return cast(bytes, self._request(
            "GET",
            f"/v1/sessions/{self._segment(session_id)}/artifacts/{self._segment(artifact_id)}/content",
            replay="consume",
            download_token=download_token,
            request_id=request_id,
        ))

    def list_approvals(
        self,
        *,
        state: str | None = None,
        session_id: str | None = None,
        limit: int | None = None,
        page_token: str | None = None,
        request_id: str | None = None,
    ) -> ApprovalListPage:
        return cast(ApprovalListPage, self._request(
            "GET",
            self._query(
                "/v1/approvals",
                state=state,
                session_id=session_id,
                limit=_page_limit(limit) if limit is not None else None,
                page_token=page_token,
            ),
            replay="read",
            request_id=request_id,
        ))

    def iter_approvals(
        self,
        *,
        state: str | None = None,
        session_id: str | None = None,
        limit: int | None = None,
        page_token: str | None = None,
    ) -> Iterator[Approval]:
        def fetch(token: str | None, request_id: str) -> tuple[list[Approval], str | None]:
            page = self.list_approvals(
                state=state, session_id=session_id, limit=limit,
                page_token=token, request_id=request_id,
            )
            return page["approvals"], page["next_page_token"]

        return _iter_items(page_token, fetch)

    def get_approval(
        self, approval_id: str, *, request_id: str | None = None
    ) -> Approval:
        return cast(Approval, self._request(
            "GET",
            f"/v1/approvals/{self._segment(approval_id)}",
            replay="read",
            request_id=request_id,
        ))

    def decide_approval(
        self,
        approval_id: str,
        body: Mapping[str, Any],
        *,
        request_id: str | None = None,
    ) -> Approval:
        return cast(Approval, self._request(
            "POST",
            f"/v1/approvals/{self._segment(approval_id)}/decision",
            body=body,
            replay="unsafe",
            request_id=request_id,
        ))

    def wait_for_operation(
        self,
        operation_id: str,
        *,
        interval: float = 0.25,
        max_polls: int | None = None,
    ) -> Operation:
        polls = 0
        while max_polls is None or polls < max_polls:
            operation = self.get_operation(operation_id)
            polls += 1
            if operation.get("state") in _TERMINAL_OPERATIONS:
                return operation
            if max_polls is None or polls < max_polls:
                self.sleep(max(0.0, interval))
        raise TimeoutError("operation polling limit reached")

    def wait_for_action(
        self,
        session_id: str,
        action_id: str,
        *,
        interval: float = 0.25,
        max_polls: int | None = None,
    ) -> ActionResponse:
        polls = 0
        while max_polls is None or polls < max_polls:
            action = self.get_action(session_id, action_id)
            polls += 1
            if action.get("status") in _TERMINAL_ACTIONS:
                return action
            if max_polls is None or polls < max_polls:
                self.sleep(max(0.0, interval))
        raise TimeoutError("action polling limit reached")

    def iter_events(
        self,
        *,
        cursor: str | None = None,
        limit: int | None = None,
        interval: float = 0.25,
        max_polls: int | None = None,
    ) -> Iterator[Event]:
        polls = 0
        while max_polls is None or polls < max_polls:
            page = self.list_events(cursor=cursor, limit=limit)
            polls += 1
            if page["gap"]:
                raise EventGapError(
                    cast(
                        str | None,
                        page["next_cursor"],
                    )
                )
            for event in page["events"]:
                yield cast(Event, event)
            cursor = cast(
                str | None,
                page["next_cursor"] or cursor,
            )
            if max_polls is None or polls < max_polls:
                self.sleep(max(0.0, interval))

    @staticmethod
    def is_outcome_unknown(value: Mapping[str, Any]) -> bool:
        return value.get("status") == "outcome_unknown"

    @staticmethod
    def _segment(value: str) -> str:
        if not isinstance(value, str) or value in {"", ".", ".."}:
            raise ValueError("expected a nonempty identifier, not a dot path segment")
        return quote(value, safe="")

    @staticmethod
    def _query(path: str, **values: str | int | None) -> str:
        encoded = urlencode({key: value for key, value in values.items() if value is not None})
        return f"{path}?{encoded}" if encoded else path

    def _request(
        self,
        method: str,
        path: str,
        *,
        replay: ReplayMode,
        body: Mapping[str, Any] | None = None,
        request_id: str | None = None,
        idempotency_key: str | None = None,
        wait_ms: int | None = None,
        download_token: str | None = None,
    ) -> JsonObject | bytes:
        request_id = request_id or str(uuid.uuid4())
        if replay == "pre-dispatch":
            idempotency_key = idempotency_key or str(uuid.uuid4())
        headers: dict[str, str] = {
            "Accept": "application/json",
            "X-Request-Id": request_id,
        }
        if download_token is not None:
            headers["Accept"] = "application/octet-stream"
            headers["Accept-Encoding"] = "identity"
            headers["X-Browserd-Download-Token"] = download_token
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        payload = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            payload = json.dumps(dict(body), separators=(",", ":")).encode()
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        if wait_ms is not None:
            headers["Prefer"] = f"wait={max(0, int(wait_ms))}"

        attempt = 0
        while True:
            try:
                response = self.transport(
                    method,
                    f"{self.base_url}{path}",
                    headers,
                    payload,
                    self.timeout,
                )
            except Exception as cause:
                if replay == "read" and attempt < self.max_retries:
                    self.sleep(self.retry_base * (2**attempt))
                    attempt += 1
                    continue
                if replay in {"unsafe", "pre-dispatch"}:
                    raise DispatchUncertainError(request_id, idempotency_key, cause) from cause
                raise TransportError(request_id, cause) from cause

            try:
                if method != "GET" and 300 <= response.status < 400:
                    raise ValueError("unexpected redirect for a browserd write")
                if replay == "consume" and 200 <= response.status < 300:
                    content_type = self._header(response.headers, "content-type") or ""
                    media_type = content_type.split(";", 1)[0].strip().lower()
                    if response.status != 200 or media_type != "application/octet-stream":
                        raise ValueError("unexpected artifact content response")
                    if (self._header(response.headers, "content-encoding") or "identity").lower() != "identity":
                        raise ValueError("unexpected artifact content encoding")
                    length = self._header(response.headers, "content-length")
                    if length is not None and (
                        not length.isascii() or not length.isdigit() or int(length) != len(response.body)
                    ):
                        raise ValueError("incomplete artifact content")
                    return response.body
                decoded = json.loads(response.body) if response.body else None
                if 200 <= response.status < 300:
                    return decode_success(decoded, method, path)
            except (UnicodeDecodeError, ValueError) as cause:
                if replay in {"unsafe", "pre-dispatch"}:
                    raise DispatchUncertainError(
                        request_id, idempotency_key, cause
                    ) from cause
                raise TransportError(request_id, cause) from cause
            raw = decoded.get("error") if isinstance(decoded, dict) else None
            envelope = raw if isinstance(raw, dict) else {}
            if replay in {"unsafe", "pre-dispatch"} and not (
                isinstance(envelope.get("code"), str) and envelope["code"]
                and isinstance(envelope.get("message"), str)
                and isinstance(envelope.get("retryable"), bool)
                and isinstance(envelope.get("details"), dict)
                and isinstance(envelope.get("trace_id"), str) and envelope["trace_id"]
            ):
                invalid = ValueError(f"HTTP {response.status} without a browserd error envelope")
                raise DispatchUncertainError(request_id, idempotency_key, invalid) from invalid
            details = envelope.get("details")
            error = BrowserdError(
                status=response.status,
                code=str(envelope.get("code", "internal")),
                message=str(
                    envelope.get("message", f"browserd returned HTTP {response.status}")
                ),
                retryable=envelope.get("retryable") is True,
                details=details if isinstance(details, dict) else {},
                trace_id=cast(str | None, envelope.get("trace_id")),
                request_id=self._header(response.headers, "x-request-id") or request_id,
            )
            if replay == "pre-dispatch" and error.details.get("reason") == "action_acceptance_unknown":
                raise DispatchUncertainError(request_id, idempotency_key, error) from error
            replay_safe = replay == "read" or (
                replay == "pre-dispatch" and error.code in _PRE_DISPATCH_CODES
            )
            if error.retryable and replay_safe and attempt < self.max_retries:
                self.sleep(self.retry_base * (2**attempt))
                attempt += 1
                continue
            raise error

    @staticmethod
    def _header(headers: Mapping[str, str], name: str) -> str | None:
        lowered = name.lower()
        for key, value in headers.items():
            if key.lower() == lowered:
                return value
        return None


__all__ = [
    "WebhookEndpoint",
    "RegisteredWebhook",
    "WebhookPutBody",
    "WebhookDeleteBody",
    "WebhookResumeBody",
    "ArtifactState",
    "ViewerTicketIssued",
    "SessionState",
    "SessionResource",
    "SessionListPage",
    "PageResource",
    "PageList",
    "Ownership",
    "OperationState",
    "OperationFailure",
    "Isolation",
    "EventResource",
    "EventKind",
    "EventPage",
    "DeletedPage",
    "ApprovalListPage",
    "Approval",
    "ArtifactDownloadToken",
    "ArtifactListPage",
    "ArtifactMetadata",
    "ActionResponse",
    "ActionStatus",
    "JsonValue",
    "Action",
    "ActionRequest",
    "BrowserdClient",
    "BrowserdError",
    "DispatchUncertainError",
    "EventGapError",
    "Event",
    "Operation",
    "Response",
    "Transport",
    "TransportError",
]
