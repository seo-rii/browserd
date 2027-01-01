// Set BROWSERD_KITESURF_RUNTIME and BROWSERD_TEST_CHROMIUM, then run with node --test.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { named, withPage } from "./live-page.mjs";
import { form, origin } from "./live-runtime.mjs";

const url = origin + "/form";
const marker = '한글 "a&b" <test>';

function chromium() {
  const script = new URL("../../../scripts/kitesurf/chromium_parity.py", import.meta.url);
  return JSON.parse(execFileSync("python3", [fileURLToPath(script)], {
    input: JSON.stringify({ url, html: form, marker }),
    encoding: "utf8", timeout: 90_000, maxBuffer: 64 * 1024,
  }));
}

async function kitesurf({ open, snapshot, action, read, command, inspect, attribute, call, evaluate, requests }) {
  const pin = await open();
  const tree = await snapshot(pin);
  const button = named(tree, "Save");
  const page = {
    url: pin.url, title: (await read(pin, "title")).title,
    button: (await attribute(pin, button)).value,
    absent: (await attribute(pin, button, "data-absent")).value,
  };
  const { data } = await command("Page.captureScreenshot", {
    format: "png", fromSurface: true, captureBeyondViewport: false,
    browserdDocumentGeneration: pin.epoch - 1,
    clip: { x: 0, y: 0, width: 16, height: 12, scale: 1 },
  });
  const png = Buffer.from(data, "base64");
  assert.equal(png.subarray(0, 8).toString("hex"), "89504e470d0a1a0a");
  const clip = [png.readUInt32BE(16), png.readUInt32BE(20)];

  assert.deepEqual(await action(pin, named(tree, "Email"), "fill", marker), { ok: true });
  assert.deepEqual(await action(pin, button, "click"), { ok: true });
  const submitted = {
    button: (await attribute(pin, button)).value,
    output: await evaluate('document.querySelector("#result").textContent'),
  };
  await evaluate('history.pushState({}, "", "/form?step=2")');
  const next = await inspect();
  const history = { url: next.url, button: (await attribute(next, button)).value };
  assert.deepEqual(await call("reloadBrowserdPage", next), { ok: true });
  const fresh = await inspect();
  const reloaded = {
    url: fresh.url, button: (await attribute(fresh, named(await snapshot(fresh), "Save"))).value,
    output: await evaluate('document.querySelector("#result").textContent'),
  };
  const visits = requests.filter(req => new URL(req.url).pathname === "/form").map(req => req.url);
  return { page, clip, submitted, history, reloaded, visits };
}

test("sandboxed Chromium and packaged Kitesurf agree on the same offline form", async t => {
  assert.ok(process.env.BROWSERD_KITESURF_RUNTIME, "set BROWSERD_KITESURF_RUNTIME");
  assert.ok(process.env.BROWSERD_TEST_CHROMIUM, "set BROWSERD_TEST_CHROMIUM");
  // Finish Chromium before opening the short-lived Kitesurf admission ticket.
  const chrome = chromium();
  const kite = await withPage(kitesurf);
  const step = url + "?step=2";
  const expected = {
    page: { url, title: "Session fixture", button: "before", absent: null },
    clip: [16, 12],
    submitted: { button: marker, output: marker },
    history: { url: step, button: marker },
    reloaded: { url: step, button: "before", output: "" },
    visits: [url, step],
  };
  for (const [name, value] of Object.entries(expected)) {
    await t.test(name, () => {
      assert.deepEqual(chrome[name], value, "Chromium " + name);
      assert.deepEqual(kite[name], value, "Kitesurf " + name);
    });
  }
});
