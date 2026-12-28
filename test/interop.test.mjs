import { strict as assert } from "node:assert";
import { execFile } from "node:child_process";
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
import { generateSigningKeyPair } from "../src/crypto/mldsa.ts";
import { parseEnvelopes } from "../src/crypto/pairwise-wire.ts";
import { XWING_SUITE, decapsulate, encapsulate, generateKeyPair } from "../src/crypto/xwing.ts";
import { makeControl, verifyControl } from "../src/session-control.ts";
import pairwiseFixture from "../test-vectors/pairwise-v1.json" with { type: "json" };
import fixture from "../test-vectors/xwing-kem-11.json" with { type: "json" };
import { python } from "./fixtures/python.mjs";
import { expectPairwiseMessages, expectPairwiseVector, openPairwise, pairwiseMessages, prepareRoom, sealPairwise, sealRoomTransfer } from "./interop-pairwise.mjs";
import { encapsulateSignedPrekey, generateSignedPrekey } from "./interop-prekey.mjs";
import { checkSessionControlVector } from "./interop-session-control.mjs";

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
      const { record, signerPublicKey, secretKey } = await generateSignedPrekey(undefined, input?.kind);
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
      return sealPairwise(input, input.messages);
    case "pairwiseOpen":
      return openPairwise(input, input.secretKey);
    case "roomSeal":
      return sealRoomTransfer(input);
    default:
      throw new Error("Unknown interoperability test operation");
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
    assert.ok(Array.isArray(messages) && messages.length === input.wires.length, "Invalid pairwise plaintext response");
    return input.persist ? { messages, state: result.state } : { messages };
  }
  if (operation === "roomSeal") {
    const { wire } = result ?? {};
    assert.ok(typeof wire === "string" && wire.length > 0 && wire.length <= 524288, "Invalid room wire response");
    return input.persist ? { wire, states: result.states } : { wire };
  }
  return checkedHex(result, outputLengths[operation], `${adapter.name} ${operation} returned`);
}

function checkedTransfer(result) {
  const { context, wires } = result ?? {};
  assert.ok(Array.isArray(wires) && wires.length > 0 && wires.length <= pairwiseMessages.length && wires.every(
    (wire) => typeof wire === "string" && wire.length > 0 && wire.length <= 524288,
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
  for (const persistent of [false, true]) {
    const policy = persistent ? "Persistent" : "Strict";
    test(`${sender.name} → ${recipient.name} ${policy} identities with encrypted text, JSON and inline attachments`, async () => {
      const { secretKey, ...prekey } = await run(recipient, "generateSigned");
      const { context, wires } = await run(sender, "pairwiseSeal", { ...prekey, persistent, messages: pairwiseMessages });
      // Check the wire versions and reserved expiry independently of both implementations.
      for (const cert of [context.admin, context.listSigner, context.sender.certificate, context.recipient.certificate]) {
        assert.equal(cert.slice(0, 2), persistent ? "02" : "01");
        if (persistent) assert.equal(Buffer.from(cert, "hex").readBigUInt64BE(74), 253402300799n);
      }
      assert.equal(context.list.slice(0, 2), persistent ? "03" : "01");
      if (persistent) assert.equal(Buffer.from(context.list, "hex").readBigUInt64BE(65), 253402300799n);
      // Pin the receiver's policy independently of the sender's records.
      expectPairwiseMessages(await run(recipient, "pairwiseOpen", {
        context: { ...context, persistent }, wires, secretKey, typed: true,
      }));
    });
  }
  for (const strict of [true, false]) {
    const kinds = strict ? Array(31).fill("one-time") : ["one-time", "one-time", "fallback"];
    test(`${sender.name} → ${recipient.name} one JSON ciphertext with attachments for ${kinds.length} ${strict ? "strict" : "fallback"} room recipients`, async () => {
      const keys = await Promise.all(kinds.map((kind) => run(recipient, "generateSigned", { kind })));
      const { contexts, ...input } = await prepareRoom(keys.map(({ record, signerPublicKey }) => ({ record, signerPublicKey })), strict);
      if (strict) {
        // Fill the 126 padded blocks available with 31 setup wraps.
        input.message.body = { ...input.message.body, extra: "" };
        input.message.body.extra = "x".repeat(126 * 1024 - 4 - Buffer.byteLength(JSON.stringify(input.message)));
      }
      const { wire } = await run(sender, "roomSeal", { contexts, ...input });
      assert.equal(parseEnvelopes(wire).length, kinds.length);
      for (const [index, context] of contexts.entries()) {
        const opened = await run(recipient, "pairwiseOpen", {
          context, wires: [wire], secretKey: keys[index].secretKey, typed: true,
        });
        assert.deepEqual(opened.messages, [input.message]);
      }
    });
  }
}

test("Node and Python open each other's maximum 127-recipient setup envelope", async () => {
  const keys = await Promise.all(Array.from({ length: 127 }, () => run(node, "generateSigned", { kind: "one-time" })));
  const input = await prepareRoom(keys);
  input.message = "x".repeat(126 * 1024 - 100);
  for (const [sender, receiver] of [[node, python], [python, node]]) {
    const { wire } = await run(sender, "roomSeal", input);
    assert.equal(parseEnvelopes(wire).length, 127);
    const result = await run(receiver, "pairwiseOpen", {
      context: input.contexts.at(-1), wires: [wire], secretKey: keys.at(-1).secretKey,
    });
    assert.deepEqual(result.messages, [input.message]);
  }
});

test("Node and Python can resume each other's epoch 2 ratchets with mixed setup and setup-free wraps", async () => {
  const keys = await Promise.all([run(python, "generateSigned"), run(node, "generateSigned")]);
  const room = await prepareRoom(keys.map(({ record, signerPublicKey }) => ({ record, signerPublicKey })));
  const input = { ...room, contexts: room.contexts.map((context) => ({ ...context, epoch: 2 })), persist: true };
  const first = await run(node, "roomSeal", input);
  const id = () => Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString("hex");
  const second = await run(python, "roomSeal", { ...input, states: first.states, messageId: id() });
  const [savedPython, savedNode] = await Promise.all([python, node].map((adapter, index) => run(adapter, "pairwiseOpen", {
    context: input.contexts[index], wires: [second.wire], secretKey: keys[index].secretKey, typed: true, persist: true,
  })));
  // Ship a TS send snapshot through Python and both receive snapshots back through the opposite runtime.
  const third = await run(node, "roomSeal", {
    ...input, states: second.states, acknowledged: [true, false], messageId: id(), message: "resumed",
  });
  assert.deepEqual(parseEnvelopes(third.wire).map(({ epoch, hasSetup, n }) => [epoch, hasSetup, n]), [[2, false, 2], [2, true, 2]]);
  for (const [index, [adapter, saved]] of [[node, savedPython], [python, savedNode]].entries()) {
    const received = await run(adapter, "pairwiseOpen", {
      context: input.contexts[index], wires: [first.wire, third.wire], state: saved.state, typed: true,
    });
    assert.deepEqual(received.messages, [{ type: "text/plain", body: "resumed" }, input.message]);
  }
});

test("Node and Python verify each other's signed session acknowledgments", async () => {
  const signer = generateSigningKeyPair();
  const hex = (bytes) => Buffer.from(bytes).toString("hex");
  const { record, secretKey } = await generateSignedPrekey(signer.privateSeed);
  const room = await prepareRoom([{ record: hex(record), signerPublicKey: hex(signer.publicKey) }]);
  const [context] = room.contexts;
  const { wire, states: [state] } = await run(node, "roomSeal", { ...room, persist: true });
  const received = await run(python, "pairwiseOpen", {
    context, wires: [wire], secretKey: hex(secretKey), typed: true, persist: true,
  });
  const { sig, ...pythonFields } = await python("pairwiseAck", {
    context, state: received.state, signingSeed: hex(signer.privateSeed),
  });
  const fields = {
    room: state.room, sender: state.senderInstance, recipient: state.recipientInstance,
    session_id: state.sessionId, iat: 1, exp: 901,
  };
  assert.deepEqual(pythonFields, fields);
  assert.equal(verifyControl("ack", { ...pythonFields, sig }, signer.publicKey, 1), true);
  const signed = makeControl("ack", fields, signer.privateSeed);
  assert.equal(await python("pairwiseAck", { context, state, signingSeed: room.signingSeed, ack: signed }), true);
});

test("Node and Python verify each other's signed session resets without ratchet state", async () => {
  const { privateSeed, publicKey } = generateSigningKeyPair();
  const signingSeed = Buffer.from(privateSeed).toString("hex");
  const id = (size, byte) => Buffer.alloc(size, byte).toString("base64url");
  const body = {
    room: id(32, 1), sender: id(16, 2), recipient: id(16, 3), session_id: id(32, 4),
    iat: 1_000, exp: 87_400,
  };
  const fromPython = await python("makeSessionControl", { kind: "reset", body, signingSeed });
  const { sig, ...fields } = fromPython;
  assert.deepEqual(fields, body);
  assert.equal(verifyControl("reset", fromPython, publicKey, body.iat), true);

  const reset = makeControl("reset", body, privateSeed);
  const ack = makeControl("ack", body, privateSeed);
  const wrongKey = generateSigningKeyPair().publicKey;
  const checks = [
    ["reset", reset, publicKey, body.iat - 300, true],
    ["reset", reset, publicKey, body.iat - 301, false],
    ["reset", reset, publicKey, body.exp, false],
    ["ack", reset, publicKey, body.iat, false],
    ["reset", ack, publicKey, body.iat, false],
    ["reset", reset, wrongKey, body.iat, false],
    ["reset", { ...reset, session_id: id(32, 5) }, publicKey, body.iat, false],
    ["reset", { ...reset, room: `${reset.room}=` }, publicKey, body.iat, false],
    ["reset", { ...reset, sig: reset.sig.slice(1) }, publicKey, body.iat, false],
    ["reset", { ...reset, extra: true }, publicKey, body.iat, false],
  ];
  const expected = checks.map(([, , , , accepted]) => accepted);
  assert.deepEqual(checks.map(([kind, statement, key, now]) => verifyControl(kind, statement, key, now)), expected);
  assert.deepEqual(await python("verifySessionControls", checks.map(([kind, statement, key, now]) => (
    [kind, statement, Buffer.from(key).toString("hex"), now]
  ))), expected);

  for (const invalid of [{ ...body, recipient: body.sender }, { ...body, exp: body.exp + 1 }]) {
    assert.throws(() => makeControl("reset", invalid, privateSeed));
    await assert.rejects(python("makeSessionControl", { kind: "reset", body: invalid, signingSeed }));
  }
});

for (const adapter of [node, python]) {
  test(`${adapter.name} opens the fixed pairwise wire vector`, async () => {
    const { context, wires } = checkedTransfer(pairwiseFixture);
    const secretKey = pairwiseFixture.prekeySeed;
    const result = await run(adapter, "pairwiseOpen", { context, wires, secretKey, persist: true });
    expectPairwiseVector(result, pairwiseFixture);
  });
}

test("Node and Python verify the fixed session acknowledgment and reset vectors", async () => {
  const checks = checkSessionControlVector();
  const results = await python("verifySessionControls", checks.map(({ input }) => input));
  assert.equal(results.length, checks.length);
  for (const [index, { label, accepted }] of checks.entries()) {
    assert.equal(results[index], accepted, label);
  }
});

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
          case "roomSeal":
            result = await run(adapter, operation, input);
            break;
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
            result = await run(adapter, operation, { ...checkedTransfer(input), secretKey, typed: true });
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
      "vectorsTest", "signedVectorTest", "pairwiseVectorTest", "sessionControlVectorTest",
      "interopTest", "signedInteropTest", "pairwiseInteropTest", "roomInteropTest",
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
      "node:roomSeal", "python:roomSeal",
      "node:generateSigned", "python:generateSigned", "node:pairwiseOpen", "python:pairwiseOpen",
    ]);
  } catch (error) {
    throw hostError ?? error;
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
