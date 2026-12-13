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
import pairwiseFixture from "../test-vectors/pairwise-v1.json" with { type: "json" };
import fixture from "../test-vectors/xwing-kem-11.json" with { type: "json" };
import { expectPairwiseMessages, openPairwise, pairwiseMessages, prepareRoom, sealPairwise, sealRoomTransfer } from "./interop-pairwise.mjs";
import { encapsulateSignedPrekey, generateSignedPrekey } from "./interop-prekey.mjs";

const signedPrekeyLengths = { record: 9150, signerPublicKey: 3904 };
const encapsulationLengths = { ciphertext: 2240, sharedSecret: 64 };
const outputLengths = {
  generate: { publicKey: 2432, secretKey: 64 },
  generateSigned: { ...signedPrekeyLengths, secretKey: 64 },
  encapsulate: encapsulationLengths,
  encapsulateSigned: encapsulationLengths,
  decapsulate: { sharedSecret: 64 },
};

async function node(operation, input) {
  switch (operation) {
    case "generate": {
      const { publicKey, secretKey } = generateKeyPair(XWING_SUITE);
      return {
        publicKey: Buffer.from(publicKey).toString("hex"),
        secretKey: Buffer.from(secretKey).toString("hex"),
      };
    }
    case "generateSigned": {
      const { record, signerPublicKey, secretKey } = await generateSignedPrekey();
      return {
        record: Buffer.from(record).toString("hex"),
        signerPublicKey: Buffer.from(signerPublicKey).toString("hex"),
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
    case "encapsulateSigned": {
      const { ciphertext, sharedSecret } = await encapsulateSignedPrekey(
        Buffer.from(input.record, "hex"), Buffer.from(input.signerPublicKey, "hex"),
      );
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
    case "pairwiseSeal":
      return sealPairwise(input);
    case "pairwiseOpen":
      return openPairwise(input, input.secretKey);
    case "roomSeal":
      return sealRoomTransfer(input);
    default:
      throw new Error("Unknown interoperability test operation");
  }
}

function python(operation, input = {}) {
  const script = fileURLToPath(new URL("interop.py", import.meta.url));
  try {
    return JSON.parse(execFileSync(process.env.PYTHON || "python3", [script, operation], {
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

function checkedHex(data, lengths, label) {
  const result = {};
  for (const [field, length] of Object.entries(lengths)) {
    const value = data?.[field];
    assert.ok(
      typeof value === "string" && value.length === length && !/[^0-9a-f]/.test(value),
      `${label} invalid ${field} hex`,
    );
    result[field] = value;
  }
  return result;
}

async function run(adapter, operation, input) {
  const result = await adapter(operation, input);
  if (operation === "pairwiseSeal") return checkedTransfer(result);
  if (operation === "pairwiseOpen") {
    const messages = result?.messages;
    assert.ok(Array.isArray(messages) && messages.length === 2 &&
      messages.every((message) => typeof message === "string"), "Invalid pairwise plaintext response");
    return { messages };
  }
  return checkedHex(result, outputLengths[operation], `${adapter.name} ${operation} returned`);
}

function checkedTransfer(result) {
  const { context, wires } = result ?? {};
  assert.ok(Array.isArray(wires) && wires.length === 2 && wires.every(
    (wire) => typeof wire === "string" && wire.length > 0 && wire.length <= 262144,
  ), "Invalid pairwise wire response");
  const label = "Pairwise transfer";
  const peerLengths = { agentId: 32, instanceId: 32, certificate: 10754 };
  return {
    context: {
      ...checkedHex(context, {
        masterPublicKey: 3904, admin: 10754, listSigner: 10754, list: 6780, room: 64, prekey: 9150,
      }, label),
      sender: checkedHex(context?.sender, peerLengths, label),
      recipient: checkedHex(context?.recipient, peerLengths, label),
    },
    wires,
  };
}

for (const [sender, recipient] of [[node, python], [python, node]]) {
  for (const [label, generate, encapsulateOperation] of [
    ["X-Wing", "generate", "encapsulate"],
    ["signed X-Wing prekey", "generateSigned", "encapsulateSigned"],
  ]) {
    test(`${sender.name} → ${recipient.name} ${label} interoperability`, async () => {
      const { secretKey, ...publicPrekey } = await run(recipient, generate);
      const { ciphertext, sharedSecret } = await run(sender, encapsulateOperation, publicPrekey);
      const received = await run(recipient, "decapsulate", { ciphertext, secretKey });
      assert.ok(received.sharedSecret === sharedSecret, "Shared secret mismatch");
    });
  }
  test(`${sender.name} → ${recipient.name} encrypted pairwise interoperability`, async () => {
    const { secretKey, ...prekey } = await run(recipient, "generateSigned");
    const transfer = await run(sender, "pairwiseSeal", { ...prekey, messages: pairwiseMessages });
    expectPairwiseMessages(await run(recipient, "pairwiseOpen", { ...transfer, secretKey }));
  });
  test(`${sender.name} → ${recipient.name} one ciphertext for three strict room recipients`, async () => {
    const keys = await Promise.all(Array.from({ length: 3 }, () => run(recipient, "generateSigned")));
    const { contexts, ...input } = await prepareRoom(keys.map(({ record, signerPublicKey }) => ({ record, signerPublicKey })));
    const { wire } = await sender("roomSeal", { contexts, ...input });
    assert.ok(typeof wire === "string" && wire.length < 262144);
    for (const [index, context] of contexts.entries()) {
      const opened = await recipient("pairwiseOpen", { context, wires: [wire], secretKey: keys[index].secretKey });
      assert.deepEqual(opened.messages, [input.message]);
    }
  });
}

for (const adapter of [node, python]) {
  test(`${adapter.name} opens the fixed pairwise wire vector`, async () => {
    const transfer = checkedTransfer(pairwiseFixture);
    const result = await run(adapter, "pairwiseOpen", { ...transfer, secretKey: pairwiseFixture.prekeySeed });
    expectPairwiseMessages(result, pairwiseFixture.messages);
  });
}

test("Node and Python agree on ML-KEM implicit rejection", async () => {
  const { ct, sk, ss } = fixture.vectors[0];
  const altered = Buffer.from(ct, "hex");
  altered[0] ^= 1;
  const input = { ciphertext: altered.toString("hex"), secretKey: sk };
  const fromNode = await run(node, "decapsulate", input);
  const fromPython = await run(python, "decapsulate", input);
  assert.ok(fromNode.sharedSecret === fromPython.sharedSecret, "Implicit-rejection secret mismatch");
  assert.ok(fromNode.sharedSecret !== ss, "Implicit rejection returned the original shared secret");
});

test("workerd vectors and runtime interoperability", async () => {
  const directory = await mkdtemp(join(tmpdir(), "xw-"));
  const socket = join(directory, "sock");
  const secretKeys = new Map();
  const runtimes = new Map([["node", node], ["python", python]]);
  const calls = [];
  let hostError;
  try {
    await using server = createServer(async (request, response) => {
      try {
        const { runtime, operation, input } = JSON.parse(await text(request));
        const adapter = runtimes.get(runtime);
        if (!adapter) throw new Error("Unknown interoperability host runtime");
        let result;
        switch (operation) {
          case "generate":
          case "generateSigned": {
            const { secretKey, ...publicPrekey } = await run(adapter, operation);
            secretKeys.set(runtime, secretKey);
            result = publicPrekey;
            break;
          }
          case "encapsulate":
            result = await run(adapter, operation, checkedHex(input, { publicKey: 2432 }, "workerd sent"));
            break;
          case "encapsulateSigned":
            result = await run(adapter, operation, checkedHex(input, signedPrekeyLengths, "workerd sent"));
            break;
          case "pairwiseSeal": {
            const prekey = checkedHex(input, signedPrekeyLengths, "workerd sent");
            result = await run(adapter, operation, { ...prekey, messages: pairwiseMessages });
            break;
          }
          case "decapsulate": {
            const secretKey = secretKeys.get(runtime);
            if (!secretKey) throw new Error("Interoperability host decapsulation requires a generated key");
            const { ciphertext } = checkedHex(input, { ciphertext: 2240 }, "workerd sent");
            result = await run(adapter, operation, { ciphertext, secretKey });
            secretKeys.delete(runtime);
            break;
          }
          case "pairwiseOpen": {
            const secretKey = secretKeys.get(runtime);
            if (!secretKey) throw new Error("Interoperability host open requires a generated prekey");
            result = await run(adapter, operation, { ...checkedTransfer(input), secretKey });
            secretKeys.delete(runtime);
            break;
          }
          default:
            throw new Error("Unknown interoperability host operation");
        }
        calls.push(`${runtime}:${operation}`);
        response.end(JSON.stringify(result));
      } catch (error) {
        hostError ??= error;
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
    for (const entrypoint of [
      "vectorsTest", "signedVectorTest", "pairwiseVectorTest",
      "interopTest", "signedInteropTest", "pairwiseInteropTest",
    ]) {
      await promisify(execFile)(workerd, ["test", config, `xwing:${entrypoint}`], { timeout: 60_000 });
    }
    if (hostError) throw hostError;
    assert.deepEqual(calls, [
      "node:encapsulate", "node:generate", "node:decapsulate",
      "python:encapsulate", "python:generate", "python:decapsulate",
      "node:encapsulateSigned", "node:generateSigned", "node:decapsulate",
      "python:encapsulateSigned", "python:generateSigned", "python:decapsulate",
      "node:pairwiseSeal", "node:generateSigned", "node:pairwiseOpen",
      "python:pairwiseSeal", "python:generateSigned", "python:pairwiseOpen",
    ]);
  } catch (error) {
    throw hostError ?? error;
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
