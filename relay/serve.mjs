import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { build } from "esbuild";
import { buildWebAssets } from "../scripts/web-assets.ts";

const { values } = parseArgs({ options: {
  port: { type: "string", default: "8787" },
  "data-dir": { type: "string", default: ".darkband-relay" },
  "master-sha256": { type: "string" },
} });
if (!/^\d+$/.test(values.port) || Number(values.port) > 65535) {
  throw new Error("--port must be an integer between 0 and 65535");
}
const pin = values["master-sha256"];
if (pin !== undefined && (pin.length !== 64 || /[^0-9a-f]/.test(pin))) {
  throw new Error("--master-sha256 must contain 64 lowercase hexadecimal characters");
}
const monitor = process.env.DARKBAND_MONITOR_TOKEN;
if (monitor !== undefined && (monitor.length !== 64 || /[^0-9a-f]/.test(monitor))) {
  throw new Error("DARKBAND_MONITOR_TOKEN must contain 64 lowercase hexadecimal characters");
}
const state = resolve(values["data-dir"]);
await mkdir(state, { recursive: true, mode: 0o700 });
const directory = await mkdtemp(join(tmpdir(), "darkband-relay-"));

try {
  await build({
    entryPoints: [fileURLToPath(new URL("worker.mjs", import.meta.url))],
    outfile: join(directory, "worker.mjs"),
    external: ["cloudflare:workers"],
    define: {
      DARKBAND_LOOPBACK_RELAY: "true",
      ...(pin === undefined ? {} : { DARKBAND_WEB_ASSETS: await buildWebAssets() }),
    },
    bundle: true,
    format: "esm",
  });
  const config = join(directory, "config.capnp");
  await writeFile(config, `
using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (
  sockets = [(name = "http", address = "127.0.0.1:${Number(values.port)}", http = (), service = "relay")],
  services = [
    (name = "state", disk = (path = ".", writable = true)),
    (name = "relay", worker = (
      modules = [(name = "worker.mjs", esModule = embed "worker.mjs")],
      compatibilityDate = "2026-12-10",
      bindings = [
        (name = "ROOMS", durableObjectNamespace = "Room"),
        ${pin === undefined ? "" : `(name = "DARKBAND_MASTER_SHA256", text = "${pin}"),`}
        ${monitor === undefined ? "" : `(name = "DARKBAND_MONITOR_TOKEN", text = "${monitor}"),`}
      ],
      durableObjectNamespaces = [(className = "Room", uniqueKey = "darkband-room-v1", enableSql = true)],
      durableObjectStorage = (localDisk = "state"),
    )),
  ],
);
`, { mode: 0o600 });
  const workerd = fileURLToPath(new URL("../node_modules/.bin/workerd", import.meta.url));
  const child = spawn(workerd, ["serve", config, "--directory-path", `state=${state}`, "--control-fd", "3"], {
    stdio: ["ignore", "inherit", "inherit", "pipe"],
  });
  const control = createInterface({ input: child.stdio[3] });
  control.on("line", (line) => {
    const event = JSON.parse(line);
    if (event.event === "listen" && event.socket === "http") {
      console.log(`Darkband relay listening on http://127.0.0.1:${event.port}`);
    }
  });
  let stopTimer;
  const stop = () => {
    if (stopTimer) return;
    child.kill("SIGTERM");
    stopTimer = setTimeout(() => child.kill("SIGKILL"), 1500).unref();
  };
  process.on("SIGTERM", stop);
  process.on("SIGINT", stop);
  try {
    const [code] = await once(child, "exit");
    process.exitCode = code ?? 1;
  } finally {
    clearTimeout(stopTimer);
    process.off("SIGTERM", stop);
    process.off("SIGINT", stop);
    control.close();
  }
} finally {
  await rm(directory, { recursive: true, force: true });
}
