// Invoked by browserd-http's transport test with a freshly bound loopback server.
import { BrowserdClient, BrowserdError, EventGapError, TransportError } from "../src/index.ts";

async function collect<T>(items: AsyncIterable<T>): Promise<T[]> {
  const result: T[] = [];
  for await (const item of items) result.push(item);
  return result;
}

async function run(client: BrowserdClient, scenario: string, args: string[]): Promise<unknown> {
  const [sessionId, artifactId] = args;
  switch (scenario) {
    case "create":
    case "create-cancel": {
      const [body, idempotencyKey] = args;
      const created = await client.createSession(JSON.parse(body), { idempotencyKey });
      if (scenario === "create") return created;
      const cancelled = await client.cancelOperation(created.id);
      const final = await client.waitForOperation(created.id, { maxPolls: 1 });
      return [created, cancelled, final];
    }
    case "sessions":
      return collect(client.iterSessions({
        lifecycle: "ready", isolation: "dedicated_process", metadataKey: "run+tag", limit: 1,
      }));
    case "approvals":
      return collect(client.iterApprovals({ state: "pending", sessionId, limit: 1 }));
    case "changed-filter": {
      const page = await client.listApprovals({ state: "pending", sessionId, limit: 1 });
      const pageToken = page.next_page_token;
      if (!pageToken) throw new Error("missing approval continuation");
      return collect(client.iterApprovals({ state: "expired", sessionId, pageToken, limit: 1 }));
    }
    case "artifacts-cycle":
    case "artifacts-stop": {
      const controller = new AbortController();
      const iterator = client.iterArtifacts(sessionId, { limit: 1, signal: controller.signal });
      const first = await iterator.next();
      if (first.done) throw new Error("missing artifact");
      if (scenario === "artifacts-stop") controller.abort();
      try {
        await iterator.next();
      } catch (error) {
        if (controller.signal.aborted && error === controller.signal.reason) return first.value;
        if (error instanceof TransportError && error.cause instanceof Error) {
          return [first.value, error.cause.message, error.requestId];
        }
        throw error;
      }
      throw new Error("unexpected second artifact");
    }
    case "download": {
      const token = "a".repeat(64);
      const data = await client.getArtifactContent(sessionId, artifactId, token);
      try {
        await client.getArtifactContent(sessionId, artifactId, token);
      } catch (error) {
        if (error instanceof BrowserdError) return [Array.from(data), error.status, error.retryable];
        throw error;
      }
      throw new Error("single-use download token was reused");
    }
    case "events":
      return collect(client.resumeEvents({ limit: 1, intervalMs: 0, maxPolls: 3 }));
    case "event-gap":
      try {
        return await collect(client.resumeEvents({ cursor: args[0], maxPolls: 1 }));
      } catch (error) {
        if (error instanceof EventGapError) return error.latestCursor;
        throw error;
      }
    case "actions": {
      const actions = [];
      for (const id of args.slice(1)) actions.push(await client.getAction(sessionId, id));
      return actions;
    }
    default:
      throw new Error(`unknown loopback scenario ${scenario}`);
  }
}

const [baseUrl, scenario, ...args] = process.argv.slice(2);
const client = new BrowserdClient({ baseUrl, token: "valid", maxRetries: 1, retryBaseMs: 0 });
try {
  console.log(JSON.stringify(await run(client, scenario, args)));
} catch (error) {
  if (!(error instanceof BrowserdError)) throw error;
  console.log(JSON.stringify({
    status: error.status, code: error.code, retryable: error.retryable,
    request_id: error.requestId, trace_id: error.traceId,
  }));
}
