import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { setTimeout as delay } from "node:timers/promises";

export async function qualifyGuardedInput(cdp, sessionId, signal) {
  const call = (method, params = {}) => cdp(method, params, sessionId);
  const read = async expression => {
    const reply = await call("Runtime.evaluate", { expression, returnByValue: true });
    assert.ok(!reply.exceptionDetails);
    return reply.result.value;
  };
  const load = async () => {
    await call("Page.navigate", { url: "https://fixture.browserd.test/guarded-input" });
    for (let i = 0; i < 40; i++) {
      if (await read("document.querySelector('#field') !== null")) {
        await read("document.querySelector('#field').focus(); true");
        return;
      }
      await delay(100, null, { signal });
    }
    throw new Error("input fixture did not load");
  };
  const state = () => read("({value: document.querySelector('#field').value, events: document.querySelector('#events').textContent})");
  await load();
  const first = await call("Kitesurf.observeInputFixture");
  assert.equal(typeof first.token, "string");
  await call("Kitesurf.applyInputFixture", first);
  assert.deepEqual(await state(), { value: "x", events: "1" });
  await assert.rejects(call("Kitesurf.applyInputFixture", first), /unknown fixture observation/);
  assert.deepEqual(await state(), { value: "x", events: "1" });
  const old = await call("Kitesurf.observeInputFixture");
  await load();
  await assert.rejects(call("Kitesurf.applyInputFixture", old), /observed document retired before input/);
  assert.deepEqual(await state(), { value: "", events: "0" });
  const nodeAction = await readFile(new URL("../../../crates/browserd-backend-kitesurf/src/on-element.js",
    import.meta.url), "utf8");
  const attributes = await read(`(() => {
    const field = document.querySelector('#field');
    field.className = 'active';
    const icon = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    icon.setAttribute('viewBox', '0 0 12 12');
    document.body.appendChild(icon);
    const lookup = (node, name) => (${nodeAction}).call(node, 'attribute', location.href, name).value;
    return [lookup(field, 'CLASS'), lookup(icon, 'viewBox'), lookup(icon, 'VIEWBOX')];
  })()`);
  assert.deepEqual(attributes, ['active', '0 0 12 12', null]);
  const blocked = await read(`(() => {
    const field = document.createElement('input');
    document.body.appendChild(field);
    field.setAttribute('value', 'original');
    field.addEventListener('focus', () => { field.type = 'hidden'; });
    let effects = 0;
    for (const name of ['input', 'change']) field.addEventListener(name, () => { effects++; });
    const result = (${nodeAction}).call(field, 'fill', location.href, 'replacement');
    return { result, type: field.type, value: field.value, effects };
  })()`);
  assert.deepEqual(blocked, { result: null, type: "hidden", value: "original", effects: 0 });
  console.log(JSON.stringify({ guardedFixtureInput: { liveEffects: 1, replayEffects: 0, retiredDocumentEffects: 0 } }));
}
