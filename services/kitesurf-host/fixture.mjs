// Prepare a clean, pinned upstream checkout with pnpm install and pnpm run build first.
import { createServer } from "node:net";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { qualify } from "./test/qualify.mjs";
import { execFileSync, spawn } from "node:child_process";
import { access, copyFile, mkdtemp, readFile, realpath, rm, writeFile } from "node:fs/promises";
import { basename, join } from "node:path";
import { ENGINE_REVISION } from "./hooks.mjs";

const [source, mode, output] = process.argv.slice(2);
const bundle = mode === "bundle" || mode === "bundle-session";
if (!source || !(["serve", "qualify", "qualify-input"].includes(mode) && !output || bundle && output)) {
  throw new Error("usage: node fixture.mjs <prepared-kitesurf-checkout> serve | qualify | qualify-input | {bundle,bundle-session} <existing-output-directory>");
}

const checkout = await realpath(source);
const git = (...args) => execFileSync("git", ["-C", checkout, ...args], { encoding: "utf8" }).trim();
const diff = git("diff", "--full-index", "--no-color", "--no-ext-diff", "HEAD").replace(/^ $/gm, "");
const repo = new URL("../../", import.meta.url);
const { session_bundle: sessionBundle } = JSON.parse(await readFile(new URL("scripts/kitesurf/runtime.json", repo), "utf8"));
const patches = await Promise.all(sessionBundle.patches.map(path => readFile(new URL(path, repo), "utf8")));
const [localePatch, rasterPatch, wheelPatch, navigationPatch] = patches;
const byFile = patch => patch.trim().split(/(?=^diff --git )/m).map(section => section.trimEnd()).sort().join("\n");
// The raster and navigation patches both edit page.ts. Compare the final blob id and
// file mode for every changed path, including changes on the prepared checkout.
function patchedFiles(patch) {
  const files = new Map();
  for (const section of patch.trim().split(/(?=^diff --git )/m)) {
    const header = /^(diff --git [^\n]+)\nindex [0-9a-f]{40}\.\.([0-9a-f]{40} [0-7]{6})\n/.exec(section);
    if (!header) return null;
    files.set(header[1], header[2]);
  }
  return JSON.stringify([...files].sort());
}
const navigationSource = localePatch + rasterPatch + wheelPatch + navigationPatch;
const actualFiles = patchedFiles(diff);
const sessionSource = actualFiles !== null && actualFiles === patchedFiles(patches.join(""));
const fixtureSource = mode !== "bundle-session" &&
  (diff === "" || diff === localePatch.trim() || byFile(diff) === byFile(localePatch + rasterPatch) ||
   byFile(diff) === byFile(localePatch + rasterPatch + wheelPatch) ||
   (actualFiles !== null && actualFiles === patchedFiles(navigationSource)));
if (git("rev-parse", "HEAD") !== ENGINE_REVISION || !(sessionSource || fixtureSource)) {
  throw new Error("apply the browserd session patches to the pinned Kitesurf source before building the session runtime");
}
const engine = join(checkout, "packages", "engine");
const wrangler = join(engine, "node_modules/.bin/wrangler");
await access(wrangler);
await access(join(engine, "public/rbi/scene_host.wasm"));
const destination = output ? await realpath(output) : undefined;

// Inside the engine package, @kitesurf/engine/embed resolves via its own package.json exports.
const staging = await mkdtemp(join(engine, ".browserd-host-"));
try {
  const session = mode === "bundle-session";
  const files = session ? sessionBundle.modules.map(path => new URL(path, repo)) :
    ["hooks.mjs", "egress.mjs", "document.mjs", "read-fixture.mjs", "index.mjs"].map(name => new URL(name, import.meta.url));
  for (const file of files) await copyFile(file, join(staging, basename(file.pathname)));
  if (!bundle) await copyFile(join(import.meta.dirname, "test/fixture.mjs"), join(staging, "policy.mjs"));
  const inputCheck = mode === "qualify-input";
  if (inputCheck) await copyFile(join(import.meta.dirname, "test/input-host.mjs"), join(staging, "input-host.mjs"));
  const compatibility_date = "2026-09-11";
  const host = {
    name: session ? "browserd-kitesurf" : "browserd-kitesurf-fixture",
    main: session ? "./session.mjs" : inputCheck ? "./input-host.mjs" : "./index.mjs",
    base_dir: engine,
    compatibility_date,
    compatibility_flags: ["global_fetch_strictly_public"],
    workers_dev: false,
    preview_urls: false,
    vars: { KITESURF_ENV: "local", KITESURF_VERSION: ENGINE_REVISION },
    worker_loaders: [{ binding: "LOADER" }],
    rules: [{ type: "Text", globs: ["**/*.glue.js", "**/*.css", "**/*.dat"], fallthrough: true }],
    assets: { directory: join(engine, "public"), binding: "FONT_ASSETS", run_worker_first: true },
    services: [{ binding: "BROWSERD_POLICY", service: session ? "browserd-policy" : "browserd-fixture-policy", entrypoint: "Policy" }],
  };
  await writeFile(join(staging, "host.json"), JSON.stringify(host));
  let args, port, runId;
  if (bundle) {
    args = ["deploy", "--dry-run", ...(session ? ["--minify"] : []), "--outdir", destination, "-c", "host.json"];
  } else {
    runId = randomUUID();
    const policy = {
      name: "browserd-fixture-policy", main: "./policy.mjs", compatibility_date,
      workers_dev: false, preview_urls: false,
      vars: { FIXTURE_RUN_ID: runId },
      services: [{ binding: "CDP", service: host.name }],
    };
    await writeFile(join(staging, "policy.json"), JSON.stringify(policy));
    port = Number(process.env.BROWSERD_KITESURF_FIXTURE_PORT ?? 8787);
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("invalid fixture port");
    if (mode === "qualify" || inputCheck) {
      const listener = createServer();
      listener.listen(0, "127.0.0.1");
      await once(listener, "listening");
      port = listener.address().port;
      await new Promise((resolve) => listener.close(resolve));
    }
    args = ["dev", "--local", "--ip", "127.0.0.1", "--port", String(port), "-c", "policy.json", "-c", "host.json"];
  }
  const child = spawn(wrangler, args, { cwd: staging, stdio: "inherit", env: { ...process.env, WRANGLER_SEND_METRICS: "false" } });
  for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, () => child.kill(signal));
  const exited = new Promise((resolve, reject) => {
    child.once("error", reject);
    child.once("exit", (code, signal) => resolve(code ?? (signal === "SIGINT" ? 130 : 1)));
  });
  if (mode === "qualify" || inputCheck) {
    try {
      await qualify(port, runId, exited, inputCheck ? (await import("./test/input-check.mjs")).qualifyGuardedInput : undefined);
    } finally {
      child.kill("SIGTERM");
      await exited;
    }
  } else {
    process.exitCode = await exited;
  }
} finally {
  await rm(staging, { recursive: true, force: true });
}
