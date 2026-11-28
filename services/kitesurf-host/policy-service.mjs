import { WorkerEntrypoint } from "cloudflare:workers";

const base = "https://browserd-egress.internal/v1/kitesurf/";
const maxBytes = 4 * 1024 * 1024;
const maxEncoded = 4 * Math.ceil(maxBytes / 3);
const maxHeaders = 32 * 1024;
const credential = /^[a-f0-9]{64}$/;

function submit(env, endpoint, token, body) {
  if (typeof token !== "string" || !credential.test(token)) throw new Error("invalid capability");
  return env.BROWSERD_EGRESS.fetch(new Request(base + endpoint, {
    method: "POST",
    redirect: "manual",
    headers: { authorization: "Bearer " + token, "content-type": "application/json" },
    body: JSON.stringify(body),
  }));
}

async function readReply(response, limit) {
  if (response.status !== 200 || !response.body) throw new Error("private broker unavailable");
  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  const chunks = [];
  let bytes = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.length;
      if (bytes > limit) throw new Error("private reply exceeds limit");
      chunks.push(decoder.decode(value, { stream: true }));
    }
    chunks.push(decoder.decode());
    return JSON.parse(chunks.join(""));
  } finally {
    if (bytes > limit) await reader.cancel();
    reader.releaseLock();
  }
}

async function requestBody(request, deadline) {
  if (!request.body) return undefined;
  const limit = 1024 * 1024;
  if (Number(request.headers.get("content-length")) > limit) throw new Error("request body exceeds limit");
  const reader = request.body.getReader();
  const timer = setTimeout(() => { reader.cancel().catch(() => {}); }, Math.max(0, deadline - Date.now()));
  const chunks = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (Date.now() >= deadline) throw new Error("request body expired");
      if (done) break;
      size += value.byteLength;
      if (size > limit) throw new Error("request body exceeds limit");
      chunks.push(value);
    }
  } finally {
    clearTimeout(timer);
    if (size > limit) await reader.cancel();
    reader.releaseLock();
  }
  const body = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) { body.set(chunk, offset); offset += chunk.byteLength; }
  return body.toBase64();
}

// This entrypoint is private to the engine host. BROWSERD_EGRESS is a fixed
// service binding to the daemon's control listener, never a caller-supplied URL.
export class Policy extends WorkerEntrypoint {
  async claim(ticket, engine, profile) {
    if (typeof ticket !== "string" || !credential.test(ticket)) return null;
    const response = await submit(this.env, "claim", ticket, { engine, profile });
    if (response.status === 403) return null;
    return readReply(response, 1024);
  }

  async fixtureReadActive(id, instanceId, generation) {
    const response = await submit(this.env, "read-active", id, { instanceId, generation });
    if (response.status === 403) return false;
    if (response.status !== 204) throw new Error("read authority unavailable");
    return true;
  }

  async forward(id, generation, request, deadline) {
    if (!["GET", "HEAD"].includes(request.method)) throw new Error("invalid fixture method");
    return this.forwardSession(id, generation, request, deadline);
  }

  async forwardSession(id, generation, request, deadline) {
    if (!["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"].includes(request.method) || request.redirect !== "manual" ||
        !Number.isSafeInteger(deadline) || deadline <= Date.now() || (request.body && ["GET", "HEAD"].includes(request.method))) {
      throw new Error("invalid read hop");
    }
    const response = await submit(this.env, "forward", id, {
      generation, deadline, method: request.method, url: request.url, headers: [...request.headers],
      body: await requestBody(request, deadline),
    });
    const hop = await readReply(response, maxEncoded + 6 * maxHeaders + 2048);
    if (!Number.isInteger(hop.status) || hop.status < 200 || hop.status > 599 ||
        !Array.isArray(hop.headers) || hop.headers.length > 96 ||
        typeof hop.body !== "string" || hop.body.length > maxEncoded) {
      throw new Error("invalid origin response");
    }
    const headers = new Headers();
    let headSize = 0;
    for (const pair of hop.headers) {
      if (!Array.isArray(pair) || pair.length !== 2 || pair.some(v => typeof v !== "string")) {
        throw new Error("invalid origin headers");
      }
      headSize += pair[0].length + pair[1].length + 4;
      if (headSize > maxHeaders) throw new Error("origin headers exceed limit");
      headers.append(pair[0], pair[1]);
    }
    const bytes = Uint8Array.fromBase64(hop.body, { lastChunkHandling: "strict" });
    if (bytes.length > maxBytes) throw new Error("origin body exceeds limit");
    const empty = request.method === "HEAD" || [204, 205, 304].includes(hop.status);
    if (empty && bytes.length) throw new Error("unexpected origin body");
    // Hyper returns the origin bytes unchanged, including content encodings.
    return new Response(empty ? null : bytes, { status: hop.status, headers, encodeBody: "manual" });
  }

  async endConnection(id, generation, connectionId) {
    const response = await submit(this.env, "end", id, { generation, connectionId });
    if (response.status !== 204) throw new Error("network grant revocation unavailable");
  }
}
