import { strict as assert } from "node:assert";
import { execFile, execFileSync } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { text } from "node:stream/consumers";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { build } from "esbuild";
import { XWING_SUITE, decapsulate, encapsulate, generateKeyPair } from "../src/crypto/xwing.ts";

function node(operation, input) {
  switch (operation) {
    case "generate": {
      const { publicKey, secretKey } = generateKeyPair(XWING_SUITE);
      return {
        publicKey: Buffer.from(publicKey).toString("hex"),
        secretKey: Buffer.from(secretKey).toString("hex"),
      };
    }
    case "encapsulate": {
      const { ciphertext, sharedSecret } = encapsulate(XWING_SUITE, Buffer.from(input.publicKey, "hex"));
      return {
        ciphertext: Buffer.from(ciphertext).toString("hex"),
        sharedSecret: Buffer.from(sharedSecret).toString("hex"),
      };
    }
    case "decapsulate": {
      const sharedSecret = decapsulate(
        XWING_SUITE, Buffer.from(input.ciphertext, "hex"), Buffer.from(input.secretKey, "hex"),
      );
      return { sharedSecret: Buffer.from(sharedSecret).toString("hex") };
    }
    default:
      throw new Error("Unknown interoperability test operation");
  }
}

function python(operation, input = {}) {
  const script = fileURLToPath(new URL("interop.py", import.meta.url));
  try {
    return JSON.parse(execFileSync("python", [script, operation], {
      encoding: "utf8",
      env: {
        ...process.env,
        PYTHONPATH: fileURLToPath(new URL("../python", import.meta.url)),
        PYTHONDONTWRITEBYTECODE: "1",
      },
      input: JSON.stringify(input),
      stdio: "pipe",
      timeout: 30_000,
    }));
  } catch (error) {
    // Child process and JSON errors can include the captured key material.
    throw new Error(`Python interoperability ${operation} failed (${error.code ?? error.status ?? error.name})`);
  }
}

for (const [sender, recipient] of [[node, python], [python, node]]) {
  test(`${sender.name} → ${recipient.name} X-Wing interoperability`, () => {
    const { publicKey, secretKey } = recipient("generate");
    const { ciphertext, sharedSecret } = sender("encapsulate", { publicKey });
    const received = recipient("decapsulate", { ciphertext, secretKey });
    assert.ok(received.sharedSecret === sharedSecret, "Shared secret mismatch");
  });
}

test("workerd X-Wing vectors and interoperability", async () => {
  const directory = await mkdtemp(join(tmpdir(), "xw-"));
  const socket = join(directory, "sock");
  const secretKeys = new Map();
  const runtimes = new Map([["node", node], ["python", python]]);
  let hostError;
  try {
    await using server = createServer(async (request, response) => {
      try {
        const { runtime, operation, input } = JSON.parse(await text(request));
        const run = runtimes.get(runtime);
        if (operation === "generate") {
          const { publicKey, secretKey } = run(operation);
          secretKeys.set(runtime, secretKey);
          response.end(JSON.stringify({ publicKey }));
        } else {
          response.end(JSON.stringify(run(operation, { ...input, secretKey: secretKeys.get(runtime) })));
        }
      } catch (error) {
        hostError = error;
        response.statusCode = 500;
        response.end();
      }
    });
    server.listen(socket);
    await once(server, "listening");

    await build({
      entryPoints: [fileURLToPath(new URL("interop-worker.mjs", import.meta.url))],
      outfile: join(directory, "worker.mjs"),
      bundle: true,
      format: "esm",
    });
    const config = join(directory, "config.capnp");
    await writeFile(config, `
using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (services = [
  (name = "host", external = (address = ${JSON.stringify(`unix:${socket}`)})),
  (name = "xwing", worker = (
    modules = [(name = "worker.mjs", esModule = embed "worker.mjs")],
    compatibilityDate = "2026-12-10",
    bindings = [(name = "HOST", service = "host")],
  )),
]);
`);
    const workerd = fileURLToPath(new URL("../node_modules/.bin/workerd", import.meta.url));
    for (const entrypoint of ["vectorsTest", "interopTest"]) {
      await promisify(execFile)(workerd, ["test", config, `xwing:${entrypoint}`], { timeout: 60_000 });
    }
  } catch (error) {
    throw hostError ?? error;
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
