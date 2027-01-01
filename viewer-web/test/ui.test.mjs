import assert from "node:assert/strict";
import test from "node:test";

import { createTicketFetcher, mapPointerToFrame } from "../src/ui.mjs";

test("maps pointer positions into bounded frame coordinates", () => {
  const rect = { left: 100, top: 50, width: 640, height: 360 };
  const frame = { width: 1280, height: 720 };

  assert.deepEqual(mapPointerToFrame({ clientX: 420, clientY: 230 }, rect, frame), {
    x: 640,
    y: 360,
  });
  assert.deepEqual(mapPointerToFrame({ clientX: 0, clientY: 999 }, rect, frame), {
    x: 0,
    y: 719,
  });
});

test("maps the centered JPEG inside the frame box, excluding bars except during a drag", () => {
  const rect = { left: 10, top: 20, width: 800, height: 600 };
  const frame = { width: 1600, height: 900 };
  const map = (clientX, clientY, options = {}) =>
    mapPointerToFrame({ clientX, clientY }, rect, frame, { clamp: false, ...options });

  // 800×450 picture with 75px above and below it.
  assert.deepEqual(map(210, 95), { x: 400, y: 0 });
  assert.equal(map(210, 94), null);
  assert.equal(map(210, 545), null);
  assert.deepEqual(map(210, 545, { clamp: true }), { x: 400, y: 899 });
  // The decoded image controls the aspect ratio, the metadata controls coordinates.
  const square = { imageWidth: 200, imageHeight: 200 };
  assert.deepEqual(map(110, 320, square), { x: 0, y: 450 });
  assert.equal(map(109, 320, square), null);
  assert.equal(map(710, 320, square), null);
  assert.deepEqual(map(900, 320, { ...square, clamp: true }), { x: 1599, y: 450 });
});

test("ticket fetcher uses a same-origin credentialed POST without a bearer URL", async () => {
  const calls = [];
  const fetchTicket = createTicketFetcher({
    endpoint: "https://viewer.example.test/app/",
    locationOrigin: "https://viewer.example.test",
    requestId: () => "018f0000-0000-7000-8000-000000000001",
    fetchImpl: async (...args) => {
      calls.push(args);
      return {
        ok: true,
        json: async () => ({
          data: { ticket_issued: true },
          trace_id: "trace-viewer-ticket",
        }),
      };
    },
  });

  const { signal } = new AbortController();
  assert.deepEqual(await fetchTicket("ses_abc", 7, { signal }), {
    data: { ticket_issued: true },
    trace_id: "trace-viewer-ticket",
  });
  const [url, init] = calls[0];
  assert.equal(init.signal, signal);
  assert.equal(url, "https://viewer.example.test/app/v1/sessions/ses_abc/viewer-ticket");
  assert.equal(init.method, "POST");
  assert.equal(init.credentials, "same-origin");
  assert.equal(init.headers.Authorization, undefined);
  assert.equal(init.headers["X-Request-Id"], "018f0000-0000-7000-8000-000000000001");
  assert.deepEqual(JSON.parse(init.body), {
    session_incarnation: 7,
    scopes: { read: true, control: false, admin: false },
    ttl_seconds: 60,
  });
});

test("ticket fetcher rejects cross-origin endpoints and unsafe session ids", async () => {
  assert.throws(
    () => createTicketFetcher({
      endpoint: "https://attacker.test/",
      locationOrigin: "https://viewer.example.test",
      fetchImpl: async () => ({ ok: true }),
    }),
    /same-origin/,
  );

  const fetchTicket = createTicketFetcher({
    endpoint: "https://viewer.example.test/",
    locationOrigin: "https://viewer.example.test",
    fetchImpl: async () => ({ ok: true }),
  });
  await assert.rejects(() => fetchTicket("../escape"), /invalid session id/);
  await assert.rejects(() => fetchTicket("ses_valid", 0), /session incarnation/);
});
