import { createTicketFetcher, mapPointerToFrame } from "./ui.mjs";
import { BrowserViewer } from "./viewer.mjs";

const elements = {
  form: document.querySelector("#connect-form"),
  sessionId: document.querySelector("#session-id"),
  sessionIncarnation: document.querySelector("#session-incarnation"),
  connect: document.querySelector("#connect"),
  disconnect: document.querySelector("#disconnect"),
  control: document.querySelector("#control"),
  release: document.querySelector("#release"),
  status: document.querySelector("#status"),
  statusDot: document.querySelector("#status-dot"),
  viewport: document.querySelector("#viewport"),
  frame: document.querySelector("#frame"),
  empty: document.querySelector("#empty-state"),
  frameDetail: document.querySelector("#frame-detail"),
  ime: document.querySelector("#ime-input"),
};

const apiBase = new URL(document.body.dataset.apiBase || "/", window.location.origin);
let viewer = null;
let objectUrl = null;
let frameDimensions = null;

let controlTicket = false;
let composition = null;
let drag = null;

function inputReady() {
  const state = viewer?.state;
  return state?.phase === "connected" && state.controlling &&
    frameDimensions?.owner === viewer && state.pageId === frameDimensions.pageId &&
    state.frameTransformId === frameDimensions.frameTransformId;
}

function sendInputIfControlling(type, payload) {
  if (inputReady()) viewer.sendInput(type, payload);
}

function clearFrame() {
  frameDimensions = null;
  composition = null;
  elements.ime.disabled = true;
  elements.ime.value = "";
  elements.frame.onload = null;
  elements.frame.onerror = null;
  elements.frame.classList.remove("visible");
  elements.frame.removeAttribute("src");
  elements.empty.hidden = false;
  elements.frameDetail.textContent = "No frame";
  if (objectUrl !== null) URL.revokeObjectURL(objectUrl);
  objectUrl = null;
}

function setStatus(state) {
  const labels = {
    disconnected: "Disconnected",
    ticketing: "Authorizing…",
    connecting: "Connecting…",
    connected: state.controlling ? "Human control" : "Observing",
    error: "Connection error",
  };
  elements.status.textContent = labels[state.phase] ?? state.phase;
  if (state.event?.type === "error" && state.event.code === "control_rejected") {
    elements.status.textContent += state.controlling ? " · Input rejected" : " · Control request rejected";
  }
  elements.statusDot.className = "status-dot";
  if (state.phase === "connected") elements.statusDot.classList.add("online");
  if (state.phase === "error") elements.statusDot.classList.add("error");

  const connected = state.phase === "connected";
  const idle = state.phase === "disconnected" || state.phase === "error";
  if (idle || (state.controlling && frameDimensions && !inputReady())) clearFrame();
  if (!state.controlling) composition = null;
  if (drag && (state.leaseEpoch !== drag.leaseEpoch || state.pageId !== drag.pageId)) drag = null;
  elements.connect.disabled = !idle;
  elements.sessionId.disabled = !idle;
  elements.sessionIncarnation.disabled = !idle;
  elements.disconnect.disabled = idle;
  elements.disconnect.textContent = connected || idle ? "Disconnect" : "Cancel";
  elements.control.disabled = !connected || state.controlling;
  elements.release.disabled = !connected || !state.controlling;
  elements.ime.disabled = !inputReady();
}

function showFrame(frame, owner) {
  const pageId = frame.metadata.page_id;
  const frameTransformId = Number(frame.transformEpoch);
  if (typeof pageId !== "string" || !Number.isSafeInteger(frameTransformId)) {
    clearFrame();
    return;
  }
  const width = Number(frame.metadata.width);
  const height = Number(frame.metadata.height);
  if (!Number.isSafeInteger(width) || !Number.isSafeInteger(height) || width < 1 || height < 1) {
    return;
  }
  // During an ordinary refresh, the currently displayed frame remains valid.
  if (frameDimensions && (pageId !== frameDimensions.pageId ||
      frameTransformId !== frameDimensions.frameTransformId)) clearFrame();
  const nextUrl = URL.createObjectURL(new Blob([frame.jpeg], { type: "image/jpeg" }));
  elements.frame.onload = () => {
    if (viewer !== owner || objectUrl !== nextUrl) return;
    frameDimensions = { owner, width, height, pageId, frameTransformId };
    elements.ime.disabled = !inputReady();
  };
  elements.frame.onerror = () => {
    if (objectUrl !== nextUrl) return;
    if (currentComposition()) viewer.compositionCancel();
    clearFrame();
  };
  elements.frame.src = nextUrl;
  elements.frame.classList.add("visible");
  elements.empty.hidden = true;
  elements.frameDetail.textContent = `${width}×${height} · frame ${frame.frameId} · transform ${frame.transformEpoch}`;
  if (objectUrl !== null) URL.revokeObjectURL(objectUrl);
  objectUrl = nextUrl;
}

async function openViewer(control) {
  const sessionId = elements.sessionId.value.trim();
  const sessionIncarnation = Number(elements.sessionIncarnation.value);
  const previous = viewer;
  viewer = null;
  previous?.disconnect();
  clearFrame();
  controlTicket = control;
  let current = null;
  let requestOnOpen = control;
  try {
    current = new BrowserViewer({
      sessionId,
      sessionIncarnation,
      endpoint: apiBase,
      fetchTicket: createTicketFetcher({
        endpoint: apiBase,
        locationOrigin: window.location.origin,
        control,
      }),
      onFrame: frame => { if (current === viewer) showFrame(frame, current); },
      onState: state => {
        if (current !== viewer) return;
        setStatus(state);
        if (requestOnOpen && state.phase === "connected") {
          requestOnOpen = false;
          current.requestControl();
        }
      },
    });
    viewer = current;
    await current.connect();
  } catch (error) {
    if (viewer !== current) return;
    viewer = null;
    setStatus({ phase: "error", controlling: false });
    elements.status.textContent = error.message;
  }
}

elements.form.addEventListener("submit", event => {
  event.preventDefault();
  if (!elements.connect.disabled) return openViewer(false);
});

elements.disconnect.addEventListener("click", () => viewer?.disconnect());
elements.control.addEventListener("click", () =>
  controlTicket ? viewer?.requestControl() : openViewer(true));
elements.release.addEventListener("click", () => viewer?.releaseControl());

function framePoint(event, clamp = false) {
  if (!inputReady() || !elements.frame.classList.contains("visible")) return null;
  const rect = elements.frame.getBoundingClientRect();
  if (!rect.width || !rect.height) return null;
  return mapPointerToFrame(event, rect, frameDimensions, {
    imageWidth: elements.frame.naturalWidth || frameDimensions.width,
    imageHeight: elements.frame.naturalHeight || frameDimensions.height,
    clamp,
  });
}

elements.frame.addEventListener("pointerdown", (event) => {
  const button = ["left", "middle", "right"][event.button];
  const point = framePoint(event);
  if (!point || !button || drag || event.buttons > 7) return;
  // An editable focus target lets the local IME deliver composition events.
  event.preventDefault();
  elements.ime.focus({ preventScroll: true });
  elements.frame.setPointerCapture(event.pointerId);
  const { leaseEpoch, pageId } = viewer.state;
  drag = { pointerId: event.pointerId, button, leaseEpoch, pageId };
  viewer.sendInput("mouse", { ...point, phase: "down", button, buttons: event.buttons });
});
elements.frame.addEventListener("pointermove", (event) => {
  if (drag?.pointerId !== event.pointerId || !event.buttons) return;
  const point = framePoint(event, true);
  if (point) viewer.sendInput("mouse", { ...point, phase: "move", button: "none", buttons: event.buttons & 7 });
});

function finishDrag(event) {
  if (!drag || drag.pointerId !== event.pointerId) return;
  const { button } = drag;
  drag = null;
  const point = event.type === "pointerup" ? framePoint(event, true) : null;
  if (point) {
    viewer.sendInput("mouse", { ...point, phase: "up", button, buttons: 0 });
  } else if (viewer.state.phase === "connected" && viewer.state.controlling) {
    // With no safe release position, let the worker reset pressed buttons.
    viewer.releaseControl();
  }
}

for (const name of ["pointerup", "pointercancel", "lostpointercapture"]) {
  elements.frame.addEventListener(name, finishDrag);
}
elements.frame.addEventListener("contextmenu", (event) => event.preventDefault());
elements.frame.addEventListener("wheel", (event) => {
  const point = framePoint(event);
  if (!point) return;
  event.preventDefault();
  viewer.sendInput("wheel", { ...point, delta_x: event.deltaX, delta_y: event.deltaY });
}, { passive: false });

function forwardKey(event, phase) {
  if (!inputReady() || event.isComposing || event.key === "Process" || event.key === "Dead") return;
  const printable = Array.from(event.key).length === 1 && !event.ctrlKey && !event.metaKey && !event.altKey;
  // On the editable IME target the browser generates beforeinput. On the
  // viewport, which has no text editor, explicitly insert printable text.
  const nativeText = event.target === elements.ime && printable;
  if (!nativeText) event.preventDefault();
  sendInputIfControlling("key", {
    phase, key: event.key, code: event.code,
    alt: event.altKey, ctrl: event.ctrlKey, meta: event.metaKey, shift: event.shiftKey,
  });
  if (phase === "down" && printable && !nativeText) {
    sendInputIfControlling("insert_text", { text: event.key });
  }
}

for (const target of [elements.viewport, elements.ime]) {
  target.addEventListener("keydown", event => forwardKey(event, "down"));
  target.addEventListener("keyup", event => forwardKey(event, "up"));
}

function currentComposition() {
  return inputReady() && composition?.leaseEpoch === viewer.state.leaseEpoch &&
    composition.pageId === viewer.state.pageId &&
    composition.frameTransformId === viewer.state.frameTransformId;
}

elements.ime.addEventListener("compositionstart", () => {
  if (!inputReady()) return;
  viewer.compositionStart();
  composition = viewer.state;
});
elements.ime.addEventListener("compositionupdate", event => {
  if (currentComposition()) viewer.compositionUpdate(event.data);
});
elements.ime.addEventListener("compositionend", event => {
  if (currentComposition()) {
    if (event.data) viewer.compositionCommit(event.data);
    else viewer.compositionCancel();
  }
  composition = null;
  elements.ime.value = "";
});
elements.ime.addEventListener("beforeinput", event => {
  if (inputReady()) viewer.beforeInput(event);
  if (!event.isComposing && event.cancelable) event.preventDefault();
});

window.addEventListener("beforeunload", () => {
  viewer?.disconnect();
  clearFrame();
});

const initialSession = new URLSearchParams(window.location.search).get("session_id");
if (initialSession && /^[A-Za-z0-9_-]+$/.test(initialSession)) {
  elements.sessionId.value = initialSession;
}
const initialIncarnation = Number(
  new URLSearchParams(window.location.search).get("session_incarnation"),
);
if (Number.isSafeInteger(initialIncarnation) && initialIncarnation > 0) {
  elements.sessionIncarnation.value = String(initialIncarnation);
}
setStatus({ phase: "disconnected", controlling: false });
