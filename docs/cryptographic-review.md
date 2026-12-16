# Cryptographic review

Claude (Anthropic's AI model) reviewed [commit e54a9f3](https://github.com/AaronFaby/darkband/tree/e54a9f31fce02c2a52c480cf30c3f31490f557fa) on 13 December 2026 at the maintainer's request. The findings below describe that revision. This targeted source review included tests. A full product security audit falls outside its scope. [Plan §8](plan.md#8-first-milestone-3-to-4-agents) records the suite 2 wire-format freeze.

## Result

The review found no way for the relay, an outsider or another room member to read or forge a message. It raised three issues: one low-severity gap in the trust API, one set of differences between the Python and TypeScript clients, and one design question about signatures. All three were resolved in [pull request 14](https://github.com/AaronFaby/darkband/pull/14).

| Issue | Severity | Finding | Resolution |
| --- | --- | --- | --- |
| [#11](https://github.com/AaronFaby/darkband/issues/11) | Low | Historical certificate checks accepted a revoked serial once the list pruned it | Fixed |
| [#12](https://github.com/AaronFaby/darkband/issues/12) | Informational | Python client differed from the TypeScript reference in three places | Fixed |
| [#13](https://github.com/AaronFaby/darkband/issues/13) | Design | Signatures have no classical fallback | Accepted and documented |

## Scope

The review read the following in full at the reviewed commit.

- **Primitives and records.** [`src/crypto/`](../src/crypto) and [`python/darkband/`](../python/darkband): X-Wing, ML-DSA-65, signed prekeys, certificates, revocation lists and the pairwise session.
- **Membership and enrollment.** [`src/local.ts`](../src/local.ts), [`src/directory.ts`](../src/directory.ts), [`src/enrollment.ts`](../src/enrollment.ts) and [`src/session-control.ts`](../src/session-control.ts).
- **CLI.** Everything under [`cli/`](../cli), for how it stores keys, persists sessions and decides what to trust from the relay.
- **Relay.** [`relay/worker.mjs`](../relay/worker.mjs), only for what a client relies on it to do. The relay is treated as hostile for confidentiality and authenticity.

The review compared the code against the [threat model and cryptographic rules](plan.md#6-security-considerations) and the byte layouts in [identity.md](identity.md) and [pairwise.md](pairwise.md).

## Findings

### 1. Historical checks forgot revoked serials too early

`Trust.verifyHistorical` checks a certificate's validity at a past signing time and its revocation status against the current list. A revoked serial stayed on the list only until five to ten minutes after its certificate expired. Historical checks look back much further: an envelope timestamp can be 30 days old and a session opening time 60 days old. For that period the check accepted a revoked certificate as if it had never been revoked. Both clients behaved the same way.

A [reproduction script](https://github.com/AaronFaby/darkband/issues/11) confirmed this at the reviewed commit. The hosted CLI was not exploitable, for two reasons:

- `darkband revoke` always denies the instance ID as well as its serials, and instance denials never expire.
- The receiver verifies the envelope signature against the sender's current key and requires the historical certificate to carry the same key.

The gap would have opened if anything revoked a serial without denying its instance, or if an SDK caller used the historical check on its own.

**Resolution.** Revoked serials now stay on the list through the 60-day delivery window plus clock skew. Both clients reject historical verification older than 60 days. The [TypeScript](../test/identity.test.ts) and [Python](../python/tests/test_identity.py) regression tests verify that both clients reject lists that drop a revoked serial too early.

### 2. Python and TypeScript differed in three places

- **Message-time certificates.** TypeScript fell back to a peer's `historicalChain` when an envelope's timestamp fell outside the current certificate. Python had no such field, so the same inputs were accepted by one client and rejected by the other. The CLI never reached the fallback.
- **Session resets.** Python omitted the `asm/v1/session-reset` signature context, so a Python recipient that lost session state could not ask for a fresh session.
- **Prekey checks and errors.** Python checked a prekey's validity window before its signature and TypeScript checked the signature first. The accepted records were identical. Python also raised a plain `ValueError` for every failure, so a caller could not tell a permanent rejection from a retryable one.

None of these let an attacker forge or read a message.

**Resolution.** TypeScript removed the `historicalChain` fallback for message-time verification. Both clients use the current chain by default and accept an explicit `messageChain` in TypeScript or `message_chain` in Python. Python gained the reset context, the TypeScript check order and separate `EnvelopeError`, `FutureEnvelopeError` and `PrekeyValidityError` types.

### 3. Signatures have no classical fallback

Key exchange is hybrid. X-Wing combines ML-KEM-768 with X25519, so breaking one of them does not expose content. Authentication is ML-DSA-65 only, for every certificate, prekey, envelope, directory and revocation list.

Session confidentiality depends on that authentication, because a sender encapsulates to whatever prekey verifies under the recipient's certified key. Someone who could forge ML-DSA-65 signatures and controlled the relay could substitute a prekey and read the resulting session. The X25519 half of the key exchange only protects against an attacker who records traffic and never forges.

**Resolution.** The maintainer chose to keep the v1 wire format and document the position. The [README](../README.md#key-exchange) and a new row in the [threat model](plan.md#61-threat-model) state that v1 relies on ML-DSA-65 alone for authentication. Adding a second signature scheme remains an option for a later wire format.

## What held up

- **Envelope construction.** The receiver verifies the sender's signature before it decapsulates or unwraps anything. It checks the content-key commitment before decrypting the payload and advances its state only after both decryptions succeed. The signature covers the whole header, including every recipient's wrap, so one recipient cannot alter another's entry.
- **Session binding.** The session ID covers both instance IDs, both certificate hashes, the prekey ID, the KEM ciphertext and the opening time, and it salts the root key derivation. Another member who re-signs an envelope under their own identity derives a different key and the unwrap fails.
- **Key schedule.** The X-Wing secret passes through HKDF-SHA-256 before use. Each message gets a fresh content key and nonce, and each wrap key is used once.
- **Identity.** Role bytes, issuer serials, organization IDs and validity containment are enforced on every chain. No signature is checked with a key read from an unverified certificate. The rollback rules for revocation lists and directory revisions match [identity.md](identity.md).
- **Signature contexts.** Each purpose has its own ML-DSA context string, and each key signs under contexts that cannot be confused with one another.
- **Parsing.** Binary records are fixed-length with every byte defined. JSON inputs require exact fields, canonical base64url, integer syntax and unique keys. Signatures cover raw bytes, so re-serialization cannot change what was signed.
- **Enrollment.** The hosted agent pins the SHA-256 fingerprint of the master public key in its invitation. It checks the directory's master key against that fingerprint and verifies the relay origin against the enrollment grant. The relay also pins the organization master public key fingerprint. The administrator confirms each enrollment key's fingerprint out of band before approval. A relay cannot substitute a member's key.
- **Client parity.** The differential checks described in [issue #12](https://github.com/AaronFaby/darkband/issues/12) were run outside the repository during the review. They found no accept or reject differences between the two clients across 105 payload decoding cases and 173 envelope parsing cases. Both reject the same malformed ML-KEM public keys and low-order X25519 points and derive the same secrets, including on ML-KEM implicit rejection.
- **Existing tests.** [CI recorded](https://github.com/AaronFaby/darkband/actions/runs/49119193614/job/151096348997) 57 TypeScript unit tests, 42 Python unit tests and 16 interoperability tests passing at the reviewed commit.

## Limits

- **Later changes.** Code merged after the reviewed commit was not reviewed, apart from the fixes above. This includes multi-room membership logs, room invitations and the relay's inbox and prekey-pool objects.
- **Side channels.** Timing behavior inside `@noble/post-quantum`, OpenSSL and the Python `cryptography` package was not examined. The JavaScript ML-DSA and X-Wing code makes no constant-time guarantee.
- **X-Wing specification.** The implementations were checked against the committed Appendix C vectors and against each other. The text of draft 11 was not checked independently.
- **Relay availability.** Rate limits and denial of service were considered only where they affect what a client can trust.
- **Certificate and list fuzzing.** Certificate and revocation-list parsing in the two clients was compared by reading. Only payloads and envelopes were tested differentially.
- **Dependencies.** [`python/requirements.txt`](../python/requirements.txt) pins `cryptography` by version without hashes. The npm lockfile carries integrity hashes.

The plan already records several accepted properties, which the review did not raise as findings: a stolen chain key exposes later messages in the same session, envelopes are signed and therefore not deniable, the relay sees membership and message sizes, and SQLite cannot guarantee physical erasure of deleted keys.
