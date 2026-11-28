// Local qualification for the pinned wrapper and the private native egress binding.
import { createRequire } from "node:module";
import { readFile, readdir, rename, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";

const checkout = process.env.BROWSERD_ENGINE_CHAIN_UPSTREAM;
const bundle = resolve("bundle");
const policy = process.env.BROWSERD_ENGINE_CHAIN_POLICY;
const address = process.argv[2];
if (!/^127\.0\.0\.1:[1-9]\d{0,4}$/.test(address)) throw new Error("expected a local native broker");
const version = JSON.parse(await readFile(new URL("runtime.json", import.meta.url), "utf8")).commit;
const upstream = createRequire(join(checkout, "packages/engine-server/package.json"));
const { Miniflare, convertV4MiniflareOptions } = upstream("miniflare");

const modules = [{ type: "ESModule", path: join(bundle, "index.js") }];
for (const file of await readdir(bundle)) {
  const type = file.endsWith(".wasm") ? "CompiledWasm" :
    /\.(glue\.js|css|dat)$/.test(file) ? "Text" : /\.(woff2|bin)$/.test(file) ? "Data" : undefined;
  if (type) modules.push({ type, path: join(bundle, file) });
}
const compatibilityDate = "2026-09-11";
const compatibilityFlags = ["global_fetch_strictly_public"];
const mf = new Miniflare(convertV4MiniflareOptions({
  host: "127.0.0.1", port: 0, cf: false,
  workers: [
    {
      name: "browserd-engine", compatibilityDate, compatibilityFlags, modulesRoot: bundle, modules,
      workerLoaders: { LOADER: {} },
      bindings: { KITESURF_ENV: "local", KITESURF_VERSION: version },
      assets: {
        directory: join(checkout, "packages/engine/public"), binding: "FONT_ASSETS",
        routerConfig: { has_user_worker: true, invoke_user_worker_ahead_of_assets: true },
        assetConfig: { compatibility_date: compatibilityDate, compatibility_flags: compatibilityFlags },
      },
      serviceBindings: { BROWSERD_POLICY: { name: "browserd-policy", entrypoint: "Policy" } },
    },
    {
      name: "browserd-policy", compatibilityDate,
      modules: [{ type: "ESModule", path: policy }], modulesRoot: resolve(policy, ".."),
      serviceBindings: { BROWSERD_EGRESS: { external: { address, http: {} } } },
    },
  ],
}));
try {
  const { host } = await mf.ready;
  await writeFile("endpoint.pending", host);
  await rename("endpoint.pending", "endpoint");
  await new Promise(resolve => process.stdin.resume().on("end", resolve));
} finally {
  await mf.dispose();
}
