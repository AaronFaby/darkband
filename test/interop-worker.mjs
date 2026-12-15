import { verifyPrekey } from "../src/crypto/prekey.ts";
import { XWING_SUITE, decapsulate, encapsulate, generateKeyPair } from "../src/crypto/xwing.ts";
import { body, signature, signerPublicKey, publicKey, keyId, kind, validFrom, expiresAt }
  from "../test-vectors/signed-prekey-v1.json";
import pairwiseFixture from "../test-vectors/pairwise-v1.json";
import { vectors } from "../test-vectors/xwing-kem-11.json";
import { expectPairwiseMessages, expectPairwiseVector, openPairwise, prepareRoom, sealPairwise, sealRoomTransfer } from "./interop-pairwise.mjs";
import { encapsulateSignedPrekey, generateSignedPrekey } from "./interop-prekey.mjs";
import { checkSessionControlVector } from "./interop-session-control.mjs";

export const vectorsTest = {
  test() {
    if (vectors.length !== 3) throw new Error("Expected three Appendix C vectors");
    for (const [index, { seed, pk, sk, ct, ss }] of vectors.entries()) {
      const { publicKey, secretKey } = generateKeyPair(XWING_SUITE, Uint8Array.fromHex(seed));
      if (publicKey.toHex() !== pk || secretKey.toHex() !== sk) {
        throw new Error(`Vector ${index + 1} key generation mismatch`);
      }
      const sharedSecret = decapsulate(XWING_SUITE, Uint8Array.fromHex(ct), Uint8Array.fromHex(sk));
      if (sharedSecret.toHex() !== ss) {
        throw new Error(`Vector ${index + 1} decapsulation mismatch`);
      }
    }
  },
};

export const signedVectorTest = {
  async test() {
    const decoded = await verifyPrekey(
      Uint8Array.fromHex(body + signature), Uint8Array.fromHex(signerPublicKey), validFrom,
    );
    if (decoded.publicKey.toHex() !== publicKey || decoded.keyId.toHex() !== keyId ||
        decoded.kind !== kind || decoded.validFrom !== validFrom || decoded.expiresAt !== expiresAt) {
      throw new Error("Signed prekey vector mismatch");
    }
  },
};

export const interopTest = {
  async test(_, { HOST }) {
    for (const runtime of ["node", "python"]) {
      const { publicKey, secretKey } = generateKeyPair(XWING_SUITE);
      const { ciphertext, sharedSecret } = await callHost(HOST, runtime, "encapsulate", {
        publicKey: publicKey.toHex(),
      });
      const received = decapsulate(XWING_SUITE, Uint8Array.fromHex(ciphertext), secretKey);
      if (received.toHex() !== sharedSecret) throw new Error(`${runtime} → workerd mismatch`);

      const peer = await callHost(HOST, runtime, "generate");
      const outbound = encapsulate(XWING_SUITE, Uint8Array.fromHex(peer.publicKey));
      const peerResult = await callHost(HOST, runtime, "decapsulate", {
        ciphertext: outbound.ciphertext.toHex(),
      });
      if (outbound.sharedSecret.toHex() !== peerResult.sharedSecret) {
        throw new Error(`workerd → ${runtime} mismatch`);
      }
    }
  },
};

export const signedInteropTest = {
  async test(_, { HOST }) {
    for (const runtime of ["node", "python"]) {
      const own = await generateSignedPrekey();
      const incoming = await callHost(HOST, runtime, "encapsulateSigned", {
        record: own.record.toHex(),
        signerPublicKey: own.signerPublicKey.toHex(),
      });
      const received = decapsulate(XWING_SUITE, Uint8Array.fromHex(incoming.ciphertext), own.secretKey);
      if (received.toHex() !== incoming.sharedSecret) {
        throw new Error(`${runtime} → workerd signed prekey mismatch`);
      }

      const peer = await callHost(HOST, runtime, "generateSigned");
      const outbound = await encapsulateSignedPrekey(
        Uint8Array.fromHex(peer.record), Uint8Array.fromHex(peer.signerPublicKey),
      );
      const peerResult = await callHost(HOST, runtime, "decapsulate", {
        ciphertext: outbound.ciphertext.toHex(),
      });
      if (outbound.sharedSecret.toHex() !== peerResult.sharedSecret) {
        throw new Error(`workerd → ${runtime} signed prekey mismatch`);
      }
    }
  },
};

export const pairwiseVectorTest = {
  async test() {
    const { context, wires, prekeySeed } = pairwiseFixture;
    expectPairwiseVector(await openPairwise({ context, wires, persist: true }, prekeySeed), pairwiseFixture);
  },
};

export const sessionControlVectorTest = {
  test() {
    checkSessionControlVector();
  },
};

export const pairwiseInteropTest = {
  async test(_, { HOST }) {
    for (const runtime of ["node", "python"]) {
      const own = await generateSignedPrekey();
      const incoming = await callHost(HOST, runtime, "pairwiseSeal", {
        record: own.record.toHex(),
        signerPublicKey: own.signerPublicKey.toHex(),
      });
      expectPairwiseMessages(await openPairwise({ ...incoming, typed: true }, own.secretKey));

      const peer = await callHost(HOST, runtime, "generateSigned");
      const outbound = await sealPairwise(peer);
      expectPairwiseMessages(await callHost(HOST, runtime, "pairwiseOpen", outbound));
    }
  },
};

export const roomInteropTest = {
  async test(_, { HOST }) {
    const runtimes = ["node", "python"];
    for (const runtime of runtimes) {
      const keys = await Promise.all(runtimes.map(() => generateSignedPrekey()));
      const room = await prepareRoom(keys.map(({ record, signerPublicKey }) => ({
        record: record.toHex(), signerPublicKey: signerPublicKey.toHex(),
      })));
      const { wire } = await callHost(HOST, runtime, "roomSeal", room);
      for (const [index, context] of room.contexts.entries()) {
        const opened = await openPairwise({ context, wires: [wire], typed: true }, keys[index].secretKey);
        expectPairwiseMessages(opened, [room.message]);
      }
    }

    const recipients = [];
    for (const runtime of runtimes) recipients.push(await callHost(HOST, runtime, "generateSigned"));
    const room = await prepareRoom(recipients);
    const { wire } = await sealRoomTransfer(room);
    for (const [index, runtime] of runtimes.entries()) {
      const opened = await callHost(HOST, runtime, "pairwiseOpen", { context: room.contexts[index], wires: [wire] });
      expectPairwiseMessages(opened, [room.message]);
    }
  },
};

async function callHost(host, runtime, operation, input) {
  const response = await host.fetch("http://interop/", {
    method: "POST",
    body: JSON.stringify({ runtime, operation, input }),
  });
  if (!response.ok) throw new Error(`${runtime} ${operation} failed`);
  return response.json();
}
