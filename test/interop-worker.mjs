import { XWING_SUITE, decapsulate, encapsulate, generateKeyPair } from "../src/crypto/xwing.ts";
import { vectors } from "../test-vectors/xwing-kem-11.json";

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

async function callHost(host, runtime, operation, input) {
  const response = await host.fetch("http://interop/", {
    method: "POST",
    body: JSON.stringify({ runtime, operation, input }),
  });
  if (!response.ok) throw new Error(`${runtime} ${operation} failed`);
  return response.json();
}
