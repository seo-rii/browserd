import assert from "node:assert/strict";
import test from "node:test";
import { encodeFrameForTest } from "../src/protocol.mjs";

class Element {
  listeners = {};
  classList = { add() {}, remove() {}, contains: () => true };
  addEventListener(name, listener) { this.listeners[name] = listener; }
  send(name, details) {
    return this.listeners[name]({ preventDefault() {}, ...details });
  }
  removeAttribute(name) { delete this[name]; }
}

test("the viewer retries a broker failure, reconnects for control and fences input to decoded frames", async (t) => {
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
    grant(page, epoch) {
      this.onmessage({ data: JSON.stringify({
        type: "control_changed", controller: "human", lease_epoch: 1,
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
      if (scopes.length === 1) return { ok: false, status: 401 };
      return { ok: true, json: async () => ({ data: { ticket_issued: true }, trace_id: "test" }) };
    },
  };
  for (const [name, value] of Object.entries(globals)) {
    const old = globalThis[name];
    t.after(() => { globalThis[name] = old; });
    globalThis[name] = value;
  }
  await import("../src/app.mjs");
  fields["#session-id"].value = "ses_a";
  fields["#session-incarnation"].value = "1";
  const submit = () => fields["#connect-form"].send("submit");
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
