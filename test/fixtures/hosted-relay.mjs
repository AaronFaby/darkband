import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";

const launcher = fileURLToPath(new URL("../../relay/serve.mjs", import.meta.url));

export async function start(profile, pin, port = "0", monitor) {
  const child = spawn(process.execPath, [launcher, "--port", port, "--data-dir", profile, "--master-sha256", pin], {
    stdio: ["ignore", "pipe", "pipe"],
    env: { ...process.env, DARKBAND_MONITOR_TOKEN: monitor },
  });
  const exit = once(child, "exit");
  const output = createInterface({ input: child.stdout });
  let diagnostics = "";
  child.stderr.setEncoding("utf8").on("data", (chunk) => { diagnostics += chunk; });
  const stop = async () => {
    if (child.exitCode === null && child.signalCode === null) child.kill("SIGTERM");
    await exit;
  };
  try {
    const line = once(output, "line", { signal: AbortSignal.timeout(10000) }).then(([line]) => line);
    const ready = await Promise.race([line, exit.then(() => { throw new Error(diagnostics); })]);
    const origin = /^Darkband relay listening on (http:\/\/127\.0\.0\.1:\d+)$/.exec(ready)?.[1];
    assert.ok(origin);
    return { origin, stop };
  } catch (error) {
    await stop();
    throw error;
  } finally {
    output.close();
  }
}

export async function post(origin, path, input, headers) {
  const response = await fetch(origin + path, {
    method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify(input),
    signal: AbortSignal.timeout(10000),
  });
  return [response.status, await response.json()];
}
