import { generateSigningKeyPair } from "../src/crypto/mldsa.ts";
import { encapsulatePrekey, signPrekey } from "../src/crypto/prekey.ts";
import { XWING_SUITE, generateKeyPair } from "../src/crypto/xwing.ts";

export async function generateSignedPrekey(signingSeed, kind = "one-time") {
  const { publicKey, secretKey } = generateKeyPair(XWING_SUITE);
  const { privateSeed, publicKey: signerPublicKey } = generateSigningKeyPair(signingSeed);
  const record = await signPrekey(publicKey, kind, 0, 2, privateSeed);
  return { record, signerPublicKey, secretKey };
}

export async function encapsulateSignedPrekey(record, signerPublicKey) {
  const forged = new Uint8Array(record);
  forged[forged.length - 1] ^= 1;
  const wrongSigner = generateSigningKeyPair().publicKey;
  const attempts = await Promise.allSettled([
    encapsulatePrekey(forged, signerPublicKey, 1),
    encapsulatePrekey(record, wrongSigner, 1),
  ]);
  if (attempts.some(({ status }) => status === "fulfilled")) {
    throw new Error("Signed prekey encapsulation accepted an invalid signature");
  }
  return encapsulatePrekey(record, signerPublicKey, 1);
}
