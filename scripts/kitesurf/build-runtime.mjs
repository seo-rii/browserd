// Build a relocatable workerd session host from a prepared source-pinned Kitesurf checkout.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import { chmod, copyFile, cp, lstat, mkdir, mkdtemp, readFile, readdir, realpath, rename, rm, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const [source, output, ...extra] = process.argv.slice(2);
if (!source || !output || extra.length) {
  throw new Error("usage: node build-runtime.mjs PREPARED_KITESURF_CHECKOUT NEW_OUTPUT_DIRECTORY");
}
const checkout = await realpath(source);
const destination = resolve(output);
const host = fileURLToPath(new URL("../../services/kitesurf-host/", import.meta.url));
const manifestFile = new URL("runtime.json", import.meta.url);
const manifest = JSON.parse(await readFile(manifestFile, "utf8"));
const repo = new URL("../../", import.meta.url);

async function sessionInputsDigest(bundle) {
  const digest = createHash("sha256");
  for (const kind of ["recipe", "modules", "patches"]) {
    for (const path of bundle[kind]) {
      const content = await readFile(new URL(path, repo));
      digest.update(`${kind} ${createHash("sha256").update(content).digest("hex")}  ${path}\n`);
    }
  }
  return digest.digest("hex");
}

const exists = await lstat(destination).catch(error => {
  if (error.code !== "ENOENT") throw error;
});
if (exists) throw new Error("output directory already exists");

const stage = await mkdtemp(join(dirname(destination), ".browserd-kitesurf-"));
try {
  const configDir = join(stage, "host");
  const modulesDir = join(configDir, "modules");
  await mkdir(modulesDir, { recursive: true });
  const inputsDigest = await sessionInputsDigest(manifest.session_bundle);
  execFileSync(process.execPath, [join(host, "fixture.mjs"), checkout, "bundle-session", modulesDir], { stdio: "inherit" });

  // The pinned Wrangler build emits a single ES entrypoint and content-addressed module files.
  const entry = "session.js";
  const files = (await readdir(modulesDir)).sort();
  if (!files.includes(entry)) throw new Error("missing bundled session entrypoint");
  const modules = [];
  for (const file of [entry, ...files.filter(file => file !== entry)]) {
    if (file === "README.md" || file === entry + ".map") {
      await rm(join(modulesDir, file));
      continue;
    }
    const kind = file === entry ? "esModule" : file.endsWith(".wasm") ? "wasm" :
      /\.(glue\.js|css|dat)$/.test(file) ? "text" : /\.(woff2|bin)$/.test(file) ? "data" : null;
    if (!kind || !/^[a-zA-Z0-9_.-]+$/.test(file)) throw new Error("unexpected bundled module: " + file);
    modules.push(`  (name = "${file}", ${kind} = embed "modules/${file}")`);
  }
  await writeFile(join(configDir, "engine-modules.capnp"),
    'using Workerd = import "/workerd/workerd.capnp";\n' +
    `const revision :Text = "${manifest.commit}";\nconst browserdInputsSha256 :Text = "${inputsDigest}";\n` +
    `const modules :List(Workerd.Worker.Module) = [\n${modules.join(",\n")}\n];\n`);
  await copyFile(join(checkout, "LICENSE"), join(stage, "LICENSE"));
  await copyFile(join(checkout, "NOTICE"), join(stage, "NOTICE"));
  await copyFile(join(host, "runtime.capnp"), join(configDir, "runtime.capnp"));
  await copyFile(join(host, "policy-service.mjs"), join(configDir, "policy-service.mjs"));
  await cp(join(checkout, "packages/engine/public"), join(configDir, "public"), { recursive: true, dereference: true });

  const requireEngine = createRequire(join(checkout, "packages/engine-server/package.json"));
  const requireMiniflare = createRequire(requireEngine.resolve("miniflare"));
  const requireWorkerd = createRequire(requireMiniflare.resolve("workerd"));
  const sourceBinary = requireWorkerd.resolve("@cloudflare/workerd-linux-64/bin/workerd");
  const binary = join(stage, "workerd");
  await copyFile(sourceBinary, binary);
  const digest = createHash("sha256");
  for await (const chunk of createReadStream(binary)) digest.update(chunk);
  if (digest.digest("hex") !== manifest.source_build.linux_x86_64_workerd_sha256) throw new Error("workerd digest mismatch");
  await chmod(binary, 0o755);
  const current = JSON.parse(await readFile(manifestFile, "utf8"));
  if (await sessionInputsDigest(current.session_bundle) !== inputsDigest) throw new Error("browserd session inputs changed during the build");
  await rename(stage, destination);
  console.log(join(destination, "host/runtime.capnp"));
} finally {
  await rm(stage, { recursive: true, force: true });
}
