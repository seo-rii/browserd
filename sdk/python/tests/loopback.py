"""Exercise the public SDK against the Rust transport test's loopback server."""

import json
import sys

from browserd import BrowserdClient, BrowserdError, EventGapError, TransportError


def run(client: BrowserdClient, scenario: str, *args: str) -> object:
    match scenario:
        case "create" | "create-cancel":
            body, key = args
            created = client.create_session(json.loads(body), idempotency_key=key)
            if scenario == "create":
                return created
            cancelled = client.cancel_operation(created["id"])
            final = client.wait_for_operation(created["id"], max_polls=1)
            return [created, cancelled, final]
        case "sessions":
            return list(client.iter_sessions(
                lifecycle="ready", isolation="dedicated_process", metadata_key="run+tag", limit=1,
            ))
        case "approvals":
            return list(client.iter_approvals(state="pending", session_id=args[0], limit=1))
        case "changed-filter":
            page = client.list_approvals(state="pending", session_id=args[0], limit=1)
            token = page["next_page_token"]
            assert token
            return list(client.iter_approvals(
                state="expired", session_id=args[0], page_token=token, limit=1,
            ))
        case "artifacts-cycle" | "artifacts-stop":
            iterator = client.iter_artifacts(args[0], limit=1)
            first = next(iterator)
            if scenario == "artifacts-stop":
                return first
            try:
                next(iterator)
            except TransportError as error:
                return [first, str(error.__cause__), error.request_id]
            raise AssertionError("repeated cursor yielded a duplicate")
        case "download":
            session, artifact = args
            data = client.get_artifact_content(session, artifact, "a" * 64)
            try:
                client.get_artifact_content(session, artifact, "a" * 64)
            except BrowserdError as error:
                return [list(data), error.status, error.retryable]
            raise AssertionError("single-use download token was reused")
        case "events":
            return list(client.iter_events(limit=1, interval=0, max_polls=3))
        case "event-gap":
            try:
                return list(client.iter_events(cursor=args[0], max_polls=1))
            except EventGapError as error:
                return error.latest_cursor
        case "actions":
            return [client.get_action(args[0], action_id) for action_id in args[1:]]
        case _:
            raise ValueError(f"unknown loopback scenario {scenario!r}")


if __name__ == "__main__":
    client = BrowserdClient(sys.argv[1], token="valid", max_retries=1, retry_base=0)
    try:
        result = run(client, *sys.argv[2:])
    except BrowserdError as error:
        result = {
            "status": error.status,
            "code": error.code,
            "retryable": error.retryable,
            "request_id": error.request_id,
            "trace_id": error.trace_id,
        }
    print(json.dumps(result))
