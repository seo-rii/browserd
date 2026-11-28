import { documentHtml } from "./read-fixture.mjs";

export const documentMethods = new Set(["Kitesurf.snapshotBrowserdPage", "Kitesurf.inspectBrowserdNode",
  "Kitesurf.resolveBrowserdNode", "Kitesurf.readBrowserdNode", "Kitesurf.actBrowserdPage"]);

const encoder = new TextEncoder();
const decoder = new TextDecoder();
function bounded(value, max) {
  if (typeof value !== "string") return "";
  if (value.length < max / 4) return value;
  const buffer = new Uint8Array(max);
  const { written } = encoder.encodeInto(value, buffer);
  return decoder.decode(buffer.subarray(0, written));
}
function requireLive(live) {
  if (!live()) throw new Error("browserd document changed");
}
function publicHint(value) {
  return typeof value === "string" && !/[\p{Cc}]/u.test(value) ? bounded(value, 256) : "";
}

async function snapshot(pin, live, buildTree) {
  const tree = await buildTree(pin.page, pin.target, { fallback: false });
  requireLive(live);
  if (!tree?.root || !Array.isArray(tree.nodes)) throw new Error("unavailable browserd accessibility tree");
  const main = new Set();
  const pending = [tree.root];
  while (pending.length) {
    const dom = pending.pop();
    if (dom.nodeType === 1) main.add(dom.backendNodeId ?? dom.nodeId);
    for (const child of dom.children ?? []) pending.push(child);
    for (const shadow of dom.shadowRoots ?? []) pending.push(shadow);
    // A child frame's contentDocument has an independent document generation.
  }
  const nodes = [];
  let total = 0;
  for (const ax of tree.nodes) {
    const id = ax.backendDOMNodeId;
    if (ax.ignored || !Number.isSafeInteger(id) || id <= 0 || !main.has(id) ||
        (ax.frameId && ax.frameId !== pin.target.frameId) || !ax.role?.value) continue;
    total++;
    if (nodes.length === 3000) continue;
    const states = (ax.properties ?? []).filter(p => p.value?.value === true && typeof p.name === "string")
      .map(p => bounded(p.name, 256));
    nodes.push({ nodeId: id, role: bounded(ax.role.value, 4096), name: bounded(ax.name?.value, 4096), states });
  }
  // Rects use the same live renderer geometry as public DOM.getBoxModel.
  for (let start = 0; start < nodes.length; start += 16) {
    await Promise.all(nodes.slice(start, start + 16).map(async node => {
      const result = await pin.page.tryCall.getRect({ nodeId: node.nodeId });
      const r = result?.rect;
      if (r && [r.x, r.y, r.width, r.height].every(Number.isFinite) && r.width >= 0 && r.height >= 0) {
        node.bounds = { x: r.x, y: r.y, width: r.width, height: r.height };
      }
    }));
    requireLive(live);
  }
  pin.rootId = tree.root.nodeId;
  pin.issued ??= new Map();
  for (const node of nodes) {
    pin.issued.set(node.nodeId, node.role);
    if (pin.issued.size > 16_384) pin.issued.delete(pin.issued.keys().next().value);
  }
  return { nodes, total };
}

async function nodeInfo(pin, nodeId, live) {
  if (!Number.isSafeInteger(nodeId) || !pin.issued?.has(nodeId)) throw new Error("unknown browserd node");
  const [{ ancestorIds }, { node }] = await Promise.all([
    pin.page.call.nodeAncestors({ nodeIds: [nodeId] }), pin.page.call.describeNode({ nodeId }),
  ]);
  requireLive(live);
  if (!ancestorIds?.includes(pin.rootId) || node?.backendNodeId !== nodeId || node.nodeType !== 1) {
    throw new Error("browserd node detached");
  }
  return node;
}

function attribute(node, name) {
  const attrs = node.attributes ?? [];
  for (let i = 0; i + 1 < attrs.length; i += 2) if (attrs[i] === name) return attrs[i + 1];
  return null;
}

const namedKeys = new Map(Object.entries({
  Enter: 13, Tab: 9, Backspace: 8, Escape: 27, ArrowUp: 38, ArrowDown: 40, ArrowLeft: 37,
  ArrowRight: 39, Delete: 46, Home: 36, End: 35, PageUp: 33, PageDown: 34,
}));

async function pageInput(ctx, req, pin, live, handleInput) {
  const { action, key, deltaX, deltaY } = req.params;
  const expected = { targetId: pin.target.targetId, generation: pin.epoch - 1 };
  const send = (method, params) => {
    requireLive(live);
    return handleInput(ctx, { id: req.id, sessionId: req.sessionId, method, params }, expected);
  };
  if (action === "press_key") {
    if (!namedKeys.has(key)) throw new Error("unsupported keyboard key");
    const fields = { key, code: key, windowsVirtualKeyCode: namedKeys.get(key) };
    await send("Input.dispatchKeyEvent", { ...fields, type: "keyDown",
      ...(key === "Enter" ? { text: "\r" } : key === "Tab" ? { text: "\t" } : {}) });
    await send("Input.dispatchKeyEvent", { ...fields, type: "keyUp" });
    // The pinned engine returns {} for both a delivered event and an isolate error.
    // It has no acknowledgement for a key with an arbitrary page-defined effect.
    throw new Error("keyboard outcome unconfirmed");
  }
  if (action !== "scroll" || !Number.isSafeInteger(deltaX) || !Number.isSafeInteger(deltaY)) {
    throw new Error("unsupported browserd input");
  }
  const before = await pin.page.call.layoutMetrics({});
  await send("Input.dispatchMouseEvent", { type: "mouseWheel", x: 0, y: 0, deltaX, deltaY });
  const after = await pin.page.call.layoutMetrics({});
  const clipped = (start, delta, max) => Math.min(Math.max(0, max), Math.max(0, start + delta));
  if (!Number.isFinite(before.scrollX) || !Number.isFinite(before.scrollY) ||
      after.scrollX !== clipped(before.scrollX, deltaX, before.contentWidth - before.viewportWidth) ||
      after.scrollY !== clipped(before.scrollY, deltaY, before.contentHeight - before.viewportHeight)) {
    throw new Error("scroll outcome unconfirmed");
  }
  return { ok: true };
}

export async function documentCommand(ctx, req, pin, live, buildTree, handleInput) {
  if (req.method === "Kitesurf.snapshotBrowserdPage") return snapshot(pin, live, buildTree);
  if (req.method === "Kitesurf.actBrowserdPage") return pageInput(ctx, req, pin, live, handleInput);
  const { nodeId, field, name } = req.params;
  const node = await nodeInfo(pin, nodeId, live);
  if (req.method === "Kitesurf.inspectBrowserdNode") {
    return { role: publicHint(attribute(node, "role") || node.localName),
      name: publicHint(attribute(node, "aria-label") || attribute(node, "title")) };
  }
  if (req.method === "Kitesurf.resolveBrowserdNode") {
    const { object } = await pin.page.call.resolveNode({ nodeId });
    if (object?.subtype !== "node" || !/^ps:[^:]{1,128}:[1-9]\d{0,20}$/.test(object.objectId)) {
      throw new Error("browserd element has no live generation handle");
    }
    return { objectId: object.objectId };
  }
  if (field === "html") return { html: await documentHtml(pin.page, nodeId) };
  if (field === "attribute" && typeof name === "string" && name.length > 0 && name.length <= 1024) {
    return { value: attribute(node, name) };
  }
  throw new Error("unsupported browserd node read");
}
