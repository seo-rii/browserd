// Only the single operator-owned document can acquire a read capability on this connection.
import { validGeneration } from "./hooks.mjs";

export const READ_FIXTURE = "https://fixture.browserd.test/worker-read";

export async function documentHtml(page, selectedNode) {
  const nodeId = selectedNode ?? (await page.call.querySelector({ selector: "html" })).nodeId;
  if (!Number.isSafeInteger(nodeId) || nodeId <= 0) throw new Error("missing document element");
  const { byteLength, outerHTMLUtf8 } = await page.call.getOuterHTML({ nodeId });
  const reader = outerHTMLUtf8.getReader();
  try {
    if (Number.isSafeInteger(byteLength) && byteLength > 64 * 1024) return null;
    if (!Number.isSafeInteger(byteLength) || byteLength < 1 || byteLength > 64 * 1024) {
      throw new Error("invalid document size");
    }
    const bytes = new Uint8Array(byteLength);
    let used = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value?.byteLength || used + value.byteLength > byteLength) throw new Error("invalid document chunk");
      bytes.set(value, used);
      used += value.byteLength;
    }
    if (used !== byteLength) throw new Error("incomplete document");
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } finally {
    await reader.cancel();
  }
}

// sessionOf(...).pin() is part of @kitesurf/engine/embed. Keep one pin for the
// entire connection; replacing a document cannot mint a second capability.
export function fixtureReader(sessionOf, lease, revision, profile, active) {
  let binding;
  return async (ctx, req) => {
    const inspect = req.method === "Kitesurf.inspectBrowserdFixture";
    if (!inspect && req.method !== "Kitesurf.readBrowserdFixture") return { handled: false };
    const scope = lease();
    if (!scope || Date.now() >= scope.expiresAt || !validGeneration(scope.generation) ||
        typeof scope.leaseId !== "string" || !/^[A-Za-z0-9_-]{1,128}$/.test(scope.leaseId) ||
        scope.leaseId === scope.id || typeof scope.instanceId !== "string") {
      throw new Error("fixture lease unavailable");
    }
    // The status binding alone receives the network capability. Never relay its errors
    // to the CDP caller; a dependency may include private request context in an error.
    async function requireActive() {
      try {
        if (await active(scope) === true) return;
      } catch {}
      throw new Error("fixture lease revoked or unavailable");
    }
    await requireActive();
    const { targetId, loaderId, token, field } = req.params ?? {};
    const target = ctx.browser.targets.get(targetId);
    const current = () => !ctx.browser.wsClosing && ctx.browser.targets.get(targetId) === target &&
      target?.type === "page" && !target.pendingNavAbort && !target.installingDocument && !target.blankReady &&
      typeof req.sessionId === "string" && target.sessions.has(req.sessionId) &&
      typeof loaderId === "string" && loaderId.length > 0 && target.loaderId === loaderId &&
      target.url === READ_FIXTURE && Date.now() < scope.expiresAt;
    if (!current()) throw new Error("fixture document unavailable");
    if (!binding && inspect) {
      const document = sessionOf(ctx, target);
      if (!document.isLive()) {
        await document.ready();
        await requireActive();
      }
      const page = document.pin();
      if (!current() || !page || !Number.isSafeInteger(target.navigateGeneration) || target.navigateGeneration <= 0 ||
          !Number.isSafeInteger(target.nextNavigationHistoryId) || target.nextNavigationHistoryId <= 0) {
        throw new Error("fixture not ready");
      }
      binding ??= { target, session: req.sessionId, loaderId, page, token: crypto.randomUUID(),
        epoch: target.navigateGeneration, revision: target.nextNavigationHistoryId, index: target.navigationHistoryIndex };
    }
    const valid = () => current() && binding?.target === target && binding.session === req.sessionId &&
      binding.loaderId === loaderId && binding.epoch === target.navigateGeneration &&
      binding.revision === target.nextNavigationHistoryId && binding.index === target.navigationHistoryIndex &&
      binding.page.isLive();
    if (!valid()) throw new Error("fixture document replaced");
    if (inspect) return { handled: true, result: { token: binding.token, leaseId: scope.leaseId,
      generation: scope.generation, instance: scope.instanceId, engine: revision, profile, epoch: binding.epoch, revision: binding.revision } };
    if (token !== binding.token || !["url", "title", "html"].includes(field)) throw new Error("invalid fixture read");
    const state = await binding.page.call.getPageState({});
    if (!valid() || state.href !== READ_FIXTURE) throw new Error("fixture URL changed");
    const value = field === "html" ? await documentHtml(binding.page) : field === "url" ? state.href : state.title;
    await requireActive();
    if (!valid() || typeof value !== "string" || value.length > 65536) throw new Error("invalid fixture result");
    return { handled: true, result: { [field]: value } };
  };
}
