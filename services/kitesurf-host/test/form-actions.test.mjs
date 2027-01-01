import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { runInNewContext } from "node:vm";

const chromium = "../../../crates/browserd-worker/src/chromium_owner/form/";
const kitesurf = "../../../crates/browserd-backend-kitesurf/src/on-element.js";

function fields(name) {
  const document = { location: { href: "https://example.test/" } };
  class Input {
    get value() { return this.current; }
    set value(value) { this.current = value; }
    get checked() { return this.on; }
    set checked(checked) { this.on = checked; }
  }
  const events = [];
  const el = Object.assign(new Input(), {
    isConnected: true, tagName: "INPUT", type: "text", ownerDocument: document,
    current: "old", on: false, getAttribute() { return null; }, matches() { return false; },
    focus() { document.activeElement = this; },
    scrollIntoView() {},
    getBoundingClientRect() { return {left:0, top:0, right:80, bottom:20, width:80, height:20}; },
    dispatchEvent(event) { events.push(event.type); this.listener?.(); },
  });
  document.elementFromPoint = () => el;
  const context = {
    document, HTMLInputElement: Input, Event, innerWidth: 400, innerHeight: 300,
    getComputedStyle: () => ({visibility: "visible"}),
  };
  const code = readFileSync(new URL(name === "kite" ? kitesurf : chromium + name + ".js", import.meta.url), "utf8");
  const call = runInNewContext("document.defaultView = globalThis; (" + code + ")", context);
  return { el, events, document,
    readAttribute: name => call.call(el, "attribute", document.location.href, name),
    readText: () => call.call(el, "text", document.location.href),
    apply: arg => name === "kite"
    ? call.call(el, "fill", document.location.href, arg) : call.call(el, arg) };
}

test("select validates the complete set before changing any option", () => {
  const { el, events, apply } = fields("select");
  el.tagName = "SELECT";
  el.options = ["a", "b", "disabled"].map(value => ({
    value, selected: value === "a", disabled: value === "disabled", matches() { return this.disabled; },
  }));
  for (const values of [["b","a"], [], ["missing"], ["disabled"]]) assert.equal(apply(values), false);
  el.multiple = true;
  for (const values of [["b","missing"],["b","b"],["a","disabled"]]) assert.equal(apply(values), false);
  assert.deepEqual(el.options.map(o => o.selected), [true,false,false]);
  assert.deepEqual(events, []);
  assert.equal(apply(["a","b"]), true);
  assert.deepEqual(events, ["input","change"]);
  assert.equal(apply([]), true);
  assert.deepEqual(el.options.map(o => o.selected), [false,false,false]);
  el.listener = () => { el.options[0].selected = false; };
  assert.equal(apply(["a"]), null);
});

test("a synchronous rollback or replacement is an uncertain mutation", () => {
  for (const action of ["fill","check","kite"]) {
    const { el, apply } = fields(action);
    if (action === "check") el.type = "checkbox";
    const next = action === "check" ? true : "new";
    el.listener = () => { el.checked = false; el.value = "old"; };
    assert.equal(apply(next), null);
    el.listener = () => { el.isConnected = false; };
    assert.equal(apply(next), null);
  }
});

for (const action of ["fill","kite"]) {
  test(action + " requires a visible, focused input before dispatch", () => {
    const {el, document, events, apply} = fields(action);
    const original = el.getBoundingClientRect;
    const refused = action === "kite" ? null : false;
    el.getBoundingClientRect = () => ({left:0,top:0,right:0,bottom:0,width:0,height:0});
    assert.equal(apply("new"), refused);
    el.getBoundingClientRect = original;
    document.elementFromPoint = () => null;
    assert.equal(apply("new"), refused);
    document.elementFromPoint = () => el;
    const focus = el.focus;
    el.focus = () => {};
    assert.equal(apply("new"), refused);
    assert.equal(el.value, "old");
    assert.deepEqual(events, []);
    el.focus = focus;
    Object.defineProperty(el, "value", { get: () => "tracked" });
    const result = apply("new");
    assert.equal(action === "kite" ? result?.ok : result, true);
    assert.equal(el.current, "new");
    assert.deepEqual(events, ["input","change"]);
  });
}

test("large mixed-case attributes never cross the renderer connection in full", () => {
  const { el, readAttribute } = fields("kite");
  el.getAttribute = name => name === "viewBox" ? "x".repeat(9 * 1024 * 1024) : null;
  assert.equal(readAttribute("viewBox").tooLarge, true);
  assert.equal(readAttribute("missing").value, null);
});

test("Kitesurf text keeps whole characters and counts the full UTF-8 input", () => {
  const { el, readText } = fields("kite");
  el.innerText = "가".repeat(65_535) + "🦀" + "나";
  const result = readText();
  assert.equal(result.text, "가".repeat(65_535));
  assert.equal(result.original_bytes, Buffer.byteLength(el.innerText));
});
