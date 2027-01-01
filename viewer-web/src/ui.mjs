export function mapPointerToFrame(event, rect, frame, {
  imageWidth = frame.width,
  imageHeight = frame.height,
  clamp = true,
} = {}) {
  if (
    !Number.isFinite(rect.left) ||
    !Number.isFinite(rect.top) ||
    !Number.isFinite(rect.width) ||
    !Number.isFinite(rect.height) ||
    rect.width <= 0 ||
    rect.height <= 0 ||
    !Number.isSafeInteger(imageWidth) || imageWidth < 1 ||
    !Number.isSafeInteger(imageHeight) || imageHeight < 1 ||
    !Number.isSafeInteger(frame.width) ||
    !Number.isSafeInteger(frame.height) ||
    frame.width < 1 ||
    frame.height < 1
  ) {
    throw new TypeError("frame and rendered dimensions must be positive");
  }
  // Match #frame's centered object-fit: contain. Chromium may scale the JPEG
  // independently of the remote CSS coordinate space in the frame metadata.
  const scale = Math.min(rect.width / imageWidth, rect.height / imageHeight);
  const width = imageWidth * scale;
  const height = imageHeight * scale;
  const x = event.clientX - rect.left - (rect.width - width) / 2;
  const y = event.clientY - rect.top - (rect.height - height) / 2;
  if (!clamp && (x < 0 || x >= width || y < 0 || y >= height)) return null;
  const rawX = Math.floor(x / width * frame.width);
  const rawY = Math.floor(y / height * frame.height);
  return {
    x: Math.max(0, Math.min(frame.width - 1, rawX)),
    y: Math.max(0, Math.min(frame.height - 1, rawY)),
  };
}

export function createTicketFetcher({
  endpoint,
  locationOrigin,
  control = false,
  fetchImpl = globalThis.fetch,
  requestId = () => globalThis.crypto.randomUUID(),
}) {
  const base = new URL(endpoint);
  if (base.origin !== locationOrigin) {
    throw new TypeError("viewer tickets require a same-origin endpoint");
  }
  if (typeof fetchImpl !== "function") {
    throw new TypeError("fetch implementation is unavailable");
  }

  return async (sessionId, sessionIncarnation, { signal } = {}) => {
    if (!/^[A-Za-z0-9_-]+$/.test(sessionId)) {
      throw new TypeError("invalid session id");
    }
    if (!Number.isSafeInteger(sessionIncarnation) || sessionIncarnation < 1) {
      throw new TypeError("session incarnation must be a positive integer");
    }
    const path = base.pathname.endsWith("/") ? base.pathname : `${base.pathname}/`;
    const url = new URL(
      `${path}v1/sessions/${sessionId}/viewer-ticket`,
      base.origin,
    );
    const response = await fetchImpl(url.toString(), {
      method: "POST",
      signal,
      credentials: "same-origin",
      redirect: "error",
      headers: {
        "Content-Type": "application/json",
        "X-Request-Id": requestId(),
      },
      body: JSON.stringify({
        session_incarnation: sessionIncarnation,
        scopes: { read: true, control, admin: false },
        ttl_seconds: 60,
      }),
    });
    if (!response.ok) {
      throw new Error(`viewer ticket request failed (${response.status ?? "unknown"})`);
    }
    const body = await response.json();
    if (
      body?.data?.ticket_issued !== true ||
      typeof body.trace_id !== "string" ||
      body.trace_id === ""
    ) {
      throw new Error("viewer ticket response is invalid");
    }
    return body;
  };
}
