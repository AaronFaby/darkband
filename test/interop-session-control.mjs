import { verify } from "../src/crypto/mldsa.ts";
import { decodeField } from "../src/crypto/pairwise-wire.ts";
import { verifyControl } from "../src/session-control.ts";
import fixture from "../test-vectors/session-control-v1.json" with { type: "json" };
import { raw } from "./interop-pairwise.mjs";

export function checkSessionControlVector() {
  const { signerPublicKey, signedBytes, body, signatures, cases } = fixture;
  const key = raw(signerPublicKey);
  const bytes = raw(signedBytes);
  const checks = [];
  for (const kind of ["ack", "reset"]) {
    const { context, signature } = signatures[kind];
    if (context !== `asm/v1/session-${kind}` || !verify(context, bytes, decodeField(signature), key)) {
      throw new Error(`Fixed ${kind} signature did not verify over the pinned bytes`);
    }
    const oppositePurpose = kind === "ack" ? "reset" : "ack";
    for (const { label, now, patch, wrongPurpose, accepted } of cases) {
      const purpose = wrongPurpose ? oppositePurpose : kind;
      const statement = { ...body, ...patch, sig: signature };
      if (verifyControl(purpose, statement, key, now) !== accepted) {
        throw new Error(`Fixed session ${kind}: ${label}`);
      }
      checks.push({ label: `${kind}: ${label}`, input: [purpose, statement, signerPublicKey, now], accepted });
    }
  }
  return checks;
}
