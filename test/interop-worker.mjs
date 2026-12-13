import { verifyPrekey } from "../src/crypto/prekey.ts";
import { XWING_SUITE, decapsulate, encapsulate, generateKeyPair } from "../src/crypto/xwing.ts";
import { body, signature, signerPublicKey, publicKey, keyId, kind, validFrom, expiresAt }
  from "../test-vectors/signed-prekey-v1.json";
import { context, wires, prekeySeed, messages } from "../test-vectors/pairwise-v1.json";
import { vectors } from "../test-vectors/xwing-kem-11.json";
import { expectPairwiseMessages, openPairwise, sealPairwise } from "./interop-pairwise.mjs";
import { encapsulateSignedPrekey, generateSignedPrekey } from "./interop-prekey.mjs";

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
    expectPairwiseMessages(await openPairwise({ context, wires }, prekeySeed), messages);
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
      expectPairwiseMessages(await openPairwise(incoming, own.secretKey));

      const peer = await callHost(HOST, runtime, "generateSigned");
      const outbound = await sealPairwise(peer);
      expectPairwiseMessages(await callHost(HOST, runtime, "pairwiseOpen", outbound));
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
