import assert from "node:assert/strict";
import test from "node:test";
import { encodeFrameForTest } from "../src/protocol.mjs";

class Element {
  listeners = {};
  classList = { add() {}, remove() {}, contains: () => true };
  addEventListener(name, listener) { this.listeners[name] = listener; }
  send(name, details) {
    return this.listeners[name]({ type: name, preventDefault() {}, ...details });
  }
  removeAttribute(name) { delete this[name]; }
  focus() {}
  setPointerCapture(id) { this.captured = id; }
  getBoundingClientRect() { return { left: 0, top: 0, width: 200, height: 200 }; }
}

async function mountViewer(t, { denyFirst = false } = {}) {
  const fields = {};
  const sockets = [];
  const scopes = [];
  class Socket {
    sent = [];
    constructor() { sockets.push(this); }
    open() { this.readyState = 1; this.onopen(); }
    send(message) { this.sent.push(JSON.parse(message)); }
    close() { this.readyState = 3; this.onclose(); }
    frame(page, epoch) {
      this.onmessage({ data: encodeFrameForTest({
        frameId: 1n, transformEpoch: BigInt(epoch),
        metadata: { width: 100, height: 60, page_id: page },
        jpeg: new Uint8Array([1]),
      }) });
    }
    grant(page, epoch, lease = 1) {
      this.onmessage({ data: JSON.stringify({
        type: "control_changed", controller: "human", lease_epoch: lease,
        page_id: page, frame_transform_id: epoch,
      }) });
    }
  }
  const origin = "https://viewer.example.test";
  const globals = {
    WebSocket: Socket,
    window: { location: { origin, search: "" }, addEventListener() {} },
    document: { body: { dataset: {} }, querySelector(id) { return (fields[id] ??= new Element()); } },
    setInterval: () => 1,
    clearInterval: () => {},
    fetch: async (url, init) => {
      assert.equal(url, origin + "/v1/sessions/ses_a/viewer-ticket");
      assert.equal(init.credentials, "same-origin");
      assert.equal(init.headers.Authorization, undefined);
      scopes.push(JSON.parse(init.body).scopes.control);
      if (denyFirst && scopes.length === 1) return { ok: false, status: 401 };
      return { ok: true, json: async () => ({ data: { ticket_issued: true }, trace_id: "test" }) };
    },
  };
  for (const [name, value] of Object.entries(globals)) {
    const old = globalThis[name];
    t.after(() => { globalThis[name] = old; });
    globalThis[name] = value;
  }
  // Each test needs fresh module state and listeners on its own fake document.
  await import(`../src/app.mjs?case=${encodeURIComponent(t.name)}`);
  fields["#session-id"].value = "ses_a";
  fields["#session-incarnation"].value = "1";
  const submit = () => fields["#connect-form"].send("submit");
  return { fields, sockets, scopes, submit };
}

test("Cancel stops both connection stages and a rejected control request can be retried", async t => {
  const { fields, sockets, submit } = await mountViewer(t);
  const ticketing = submit();
  assert.equal(fields["#disconnect"].disabled, false);
  assert.equal(fields["#disconnect"].textContent, "Cancel");
  fields["#disconnect"].send("click");
  await ticketing;
  assert.equal(sockets.length, 0);
  assert.equal(fields["#connect"].disabled, false);
  await submit();
  assert.equal(fields["#disconnect"].disabled, false);
  assert.equal(fields["#disconnect"].textContent, "Cancel");
  fields["#disconnect"].send("click");
  assert.equal(fields["#connect"].disabled, false);
  await submit();
  sockets[1].open();
  assert.equal(fields["#disconnect"].textContent, "Disconnect");
  await fields["#control"].send("click");
  const control = sockets[2];
  control.open();
  control.onmessage({ data: '{"type":"error","code":"control_rejected"}' });
  assert.match(fields["#status"].textContent, /rejected/i);
  assert.equal(fields["#control"].disabled, false);
  fields["#control"].send("click");
  assert.deepEqual(control.sent.map(m => m.type), ["request_control", "request_control"]);
  control.grant("pg_a", 1);
  assert.equal(fields["#status"].textContent, "Human control");
  control.close();
});

test("the viewer retries a broker failure, reconnects for control and fences input to decoded frames", async (t) => {
  const { fields, sockets, scopes, submit } = await mountViewer(t, { denyFirst: true });
  await submit();
  assert.equal(fields["#connect"].disabled, false);
  await submit();
  const observer = sockets[0];
  observer.open();
  observer.frame("pg_a", 3);
  const frame = fields["#frame"];
  const late = frame.onload;
  await fields["#control"].send("click");
  assert.deepEqual(scopes, [false, false, true]);
  assert.equal(frame.src, undefined);
  const control = sockets[1];
  control.open();
  assert.deepEqual(control.sent, [{ type: "request_control", force: false }]);
  control.grant("pg_b", 3);
  const viewport = fields["#viewport"];
  const ime = fields["#ime-input"];
  late();
  ime.send("compositionstart");
  viewport.send("keydown", { key: "x", code: "KeyX" });
  assert.equal(control.sent.length, 1);
  control.frame("pg_b", 3);
  frame.onload();
  viewport.send("keydown", { key: "x", code: "KeyX" });
  viewport.send("keyup", { key: "x", code: "KeyX" });
  viewport.send("keydown", { key: "x", code: "KeyX", ctrlKey: true });
  viewport.send("keydown", { key: "Process", isComposing: true });
  ime.send("compositionstart");
  ime.send("compositionupdate", { data: "ㅎ" });
  ime.send("compositionend", { data: "한" });
  ime.send("beforeinput", { data: "한" });
  assert.deepEqual(control.sent.map(m => m.type), [
    "request_control", "ack", "key", "insert_text", "key", "key",
    "composition_start", "composition_update", "composition_commit",
  ]);
  ime.send("compositionstart");
  ime.send("compositionupdate", { data: "ㄱ" });
  control.grant("pg_b", 4);
  assert.equal(control.sent.at(-1).type, "composition_cancel");
  assert.equal(control.sent.at(-1).frame_transform_id, 4);
  const cancelSequence = control.sent.at(-1).input_sequence;
  control.frame("pg_b", 4);
  frame.onload();
  ime.send("compositionend", { data: "가" });
  ime.send("beforeinput", { data: "x", inputType: "insertText" });
  assert.equal(control.sent.at(-1).type, "insert_text");
  assert.equal(control.sent.at(-1).text, "x");
  assert.equal(control.sent.at(-1).input_sequence, cancelSequence + 1);
  assert.equal(control.sent.filter(m => m.type === "composition_commit").length, 1);
  ime.send("compositionstart");
  control.frame("pg_b", 5);
  control.grant("pg_b", 5);
  assert.equal(control.sent.at(-1).type, "composition_cancel");
  assert.equal(control.sent.at(-1).frame_transform_id, 5);
  frame.onload();
  ime.send("compositionstart");
  control.frame("pg_b", 5);
  frame.onerror();
  assert.equal(control.sent.at(-1).type, "composition_cancel");
  assert.equal(ime.disabled, true);
  control.frame("pg_b", 5);
  frame.onload();
  ime.send("beforeinput", { data: "y", inputType: "insertText" });
  assert.equal(control.sent.at(-1).text, "y");
  ime.send("compositionstart");
  control.grant("pg_c", 3);
  assert.equal(control.sent.at(-1).type, "release_control");
  const count = control.sent.length;
  ime.send("compositionstart");
  viewport.send("keydown", { key: "z", code: "KeyZ" });
  assert.equal(control.sent.length, count);
  control.close();
  assert.equal(frame.src, undefined);
  assert.equal(fields["#empty-state"].hidden, false);
});

test("a drag starts on the displayed image and belongs to the current lease", async t => {
  const { fields, sockets, submit } = await mountViewer(t);
  await submit();
  sockets[0].open();
  await fields["#control"].send("click");
  const control = sockets[1];
  control.open();
  control.grant("pg_b", 5);
  control.frame("pg_b", 5);
  const frame = fields["#frame"];
  frame.onload();
  const down = { pointerId: 1, clientX: 80, clientY: 40, button: 0, buttons: 1 };
  const bar = { ...down, clientY: 39 };
  const previous = control.sent.length;
  frame.send("pointerdown", bar);
  frame.send("pointermove", down);
  frame.send("pointerup", { ...down, buttons: 0 });
  frame.send("wheel", { ...bar, deltaX: 0, deltaY: 30 });
  frame.send("pointerdown", { ...down, button: 3, buttons: 8 });
  assert.equal(frame.captured, undefined);
  assert.equal(control.sent.length, previous);
  frame.send("pointerdown", down);
  assert.equal(frame.captured, 1);
  frame.send("pointermove", { ...bar, button: -1 });
  frame.send("pointerup", { ...down, clientY: 180, buttons: 0 });
  frame.send("lostpointercapture", down);
  frame.send("wheel", { ...down, deltaX: 0, deltaY: 30 });
  assert.deepEqual(control.sent.slice(previous).map(m => [m.type, m.phase, m.x, m.y]), [
    ["mouse", "down", 40, 0], ["mouse", "move", 40, 0], ["mouse", "up", 40, 59],
    ["wheel", undefined, 40, 0],
  ]);
  frame.send("pointerdown", down);
  control.grant("pg_b", 5, 2);
  const count = control.sent.length;
  frame.send("pointerup", { ...down, buttons: 0 });
  assert.equal(control.sent.length, count);
  frame.send("pointerdown", down);
  frame.send("pointercancel", down);
  assert.equal(control.sent.at(-1).type, "release_control");
  control.close();
});
