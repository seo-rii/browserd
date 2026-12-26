import { ENGINE_REVISION, SESSION_PROFILE, validGeneration } from "./hooks.mjs";
import { documentCommand, documentMethods } from "./session-dom.mjs";
import { documentHtml } from "./document.mjs";

// A dedicated workerd inherits the session environment before any isolate is created.
const { locale, timeZone } = new Intl.DateTimeFormat().resolvedOptions();
const sessionLocale = locale === "en-US" && timeZone === "UTC" ? {} : { locale, timezone: timeZone };

function allowedPage(raw) {
  if (raw === "about:blank") return true;
  if (typeof raw !== "string" || raw.length > 8192) return false;
  try {
    const url = new URL(raw);
    return ["http:", "https:"].includes(url.protocol) && !url.username && !url.password;
  } catch { return false; }
}

// Each native worker owns one CDP connection and one target. Re-observation of the
// same document must return the same token so the approval callback can recheck it.
export function sessionPage(sessionOf, handlePage, lease, active, buildTree, handleInput) {
  let observed;
  let owner;
  let dispatching = false;
  return async (ctx, req) => {
    if (!documentMethods.has(req.method) && !["Kitesurf.inspectBrowserdPage", "Kitesurf.readBrowserdPage",
      "Kitesurf.navigateBrowserdPage", "Kitesurf.reloadBrowserdPage"].includes(req.method)) {
      return { handled: false };
    }
    const started = Date.now();
    const scope = lease();
    if (!scope || !validGeneration(scope.generation) || typeof scope.instanceId !== "string" ||
        typeof scope.leaseId !== "string" || !/^[A-Za-z0-9_-]{1,128}$/.test(scope.leaseId) ||
        scope.leaseId === scope.id) throw new Error("invalid browserd lease");
    const requireActive = async () => {
      try { if (await active(scope) === true) return; } catch {}
      throw new Error("browserd session unavailable");
    };
    await requireActive();
    const { targetId, token, field } = req.params ?? {};
    const target = ctx.browser.targets.get(targetId);
    const connected = () => !ctx.browser.wsClosing && target?.type === "page" &&
      ctx.browser.targets.get(targetId) === target && typeof req.sessionId === "string" &&
      target.sessions.has(req.sessionId) && (!owner || owner.target === target && owner.sessionId === req.sessionId);
    // A successor can finish fetching while a previous document is still being installed.
    const canObserve = () => connected() && !dispatching && !target.pendingNavAbort &&
      !target.installingDocument && allowedPage(target.url);
    if (!canObserve()) throw new Error("browserd page unavailable");
    const valid = pin => canObserve() && !target.blankReady && pin?.target === target && !pin.consumed && pin.sessionId === req.sessionId &&
      pin.loader === target.loaderId && pin.epoch === target.navigateGeneration + 1 &&
      pin.revision === target.nextNavigationHistoryId && pin.index === target.navigationHistoryIndex &&
      pin.url === target.url && pin.page.isLive();

    if (req.method === "Kitesurf.inspectBrowserdPage") {
      if (!valid(observed)) {
        const view = sessionOf(ctx, target);
        if (!view.isLive() || target.blankReady) await view.ready();
        const page = view.pin();
        if (!page || !canObserve() || target.blankReady) throw new Error("browserd page unavailable");
        const pin = { target, sessionId: req.sessionId, page, loader: target.loaderId, url: target.url,
          epoch: target.navigateGeneration + 1, revision: target.nextNavigationHistoryId,
          index: target.navigationHistoryIndex, token: crypto.randomUUID() };
        if (!Number.isSafeInteger(pin.epoch) || pin.epoch < 1 ||
            !Number.isSafeInteger(pin.revision) || pin.revision < 1) throw new Error("invalid document generation");
        const state = await page.call.getPageState({});
        if (!valid(pin) || state.href !== pin.url) throw new Error("browserd document changed");
        // A concurrent inspection of this document may have minted its token.
        if (!valid(observed)) {
          // Reissue the request token on pushState/hash changes but keep the
          // live document's node registry. A new loader always starts empty.
          if (observed?.target === target && observed.sessionId === pin.sessionId &&
              observed.loader === pin.loader && observed.epoch === pin.epoch && observed.page.isLive()) {
            pin.rootId = observed.rootId;
            pin.issued = observed.issued;
          }
          observed = pin;
        }
        owner ??= { target, sessionId: req.sessionId };
      }
      const bound = observed;
      await requireActive();
      if (bound !== observed || !valid(bound)) throw new Error("browserd document changed");
      return { handled: true, result: { token: observed.token, url: observed.url, leaseId: scope.leaseId,
        generation: scope.generation, instance: scope.instanceId, engine: ENGINE_REVISION,
        profile: SESSION_PROFILE, ...sessionLocale, frameId: target.frameId, viewportWidth: target.viewportWidth, viewportHeight: target.viewportHeight,
        epoch: observed.epoch, revision: observed.revision } };
    }

    const pin = observed;
    if (!valid(pin) || pin.token !== token) throw new Error("stale browserd document");
    if (documentMethods.has(req.method)) {
      const live = () => observed === pin && valid(pin);
      const result = await documentCommand(ctx, req, pin, live, buildTree, handleInput);
      await requireActive();
      if (!live()) throw new Error("browserd document changed during command");
      return { handled: true, result };
    }
    if (req.method === "Kitesurf.readBrowserdPage") {
      if (!["url", "title", "html"].includes(field)) throw new Error("invalid browserd read");
      const state = await pin.page.call.getPageState({});
      if (!valid(pin) || state.href !== pin.url) throw new Error("browserd document changed");
      const value = field === "html" ? await documentHtml(pin.page) : field === "url" ? state.href : state.title;
      await requireActive();
      if (valid(pin) && observed === pin && (field === "html" && value === null ||
          typeof value === "string" && value.length > 65536)) {
        return { handled: true, result: { tooLarge: true } };
      }
      if (!valid(pin) || observed !== pin || typeof value !== "string") {
        throw new Error("invalid browserd read result");
      }
      return { handled: true, result: { [field]: value } };
    }

    const navigate = req.method === "Kitesurf.navigateBrowserdPage";
    const { url, waitUntil = "load", timeoutMs = 10_000 } = req.params;
    const deadline = started + timeoutMs;
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0 || timeoutMs > 300_000 || Date.now() >= deadline ||
        (navigate && !allowedPage(url)) || !["load", "domcontentloaded"].includes(waitUntil)) {
      throw new Error("invalid browserd navigation");
    }
    // Retire the token before dispatch. If navigation fails without replacing the
    // document, a fresh inspection can still carry over its live node registry.
    pin.consumed = true;
    dispatching = true;
    try {
      const response = await handlePage(ctx, { id: req.id, sessionId: req.sessionId,
        method: navigate ? "Page.navigate" : "Page.reload", params: navigate ? { url } : { loaderId: pin.loader } });
      if (!response?.loaderId || response.errorText || target.loaderId !== response.loaderId ||
          target.frameId !== response.frameId) throw new Error("browserd navigation failed");
      const currentFrame = () => connected() && target.loaderId === response.loaderId &&
        target.frameId === response.frameId ? target.frames.get(response.frameId) : undefined;
      for (;;) {
        const remaining = deadline - Date.now();
        if (remaining <= 0) throw new Error("browserd navigation incomplete");
        const frame = currentFrame();
        if (frame?.loaderId !== response.loaderId) throw new Error("browserd navigation replaced");
        if (frame.lifecycle === "load" || waitUntil === "domcontentloaded" && frame.lifecycle === "dcl") break;
        await new Promise(resolve => setTimeout(resolve, Math.min(remaining, 20)));
      }
      await requireActive();
      if (Date.now() >= deadline || currentFrame()?.loaderId !== response.loaderId) throw new Error("browserd navigation replaced");
      return { handled: true, result: { ok: true } };
    } finally { dispatching = false; }
  };
}
