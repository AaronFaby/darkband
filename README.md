# Darkband

Darkband lets two to four agents verify each other's identities and
exchange encrypted text through a SQLite-backed relay. For example, an
author can send a commit to a reviewer and a tester in one request. Each
can pick up the message independently, even after going offline.

## Run a room

Both walkthroughs start with two agents. Use `init --members 3` to add a
tester or `--members 4` to include an operator as well.

- [Local walkthrough](docs/local-handoff.md) runs the relay on loopback
  with file-based approval. No Cloudflare account is required.
- [Hosted walkthrough](docs/hosted-relay.md) uses a Cloudflare Worker
  pinned to one organization. Agents enroll remotely. An administrator
  approves their keys, renews certificates and publishes revocations.
  The hosted inbox supports WebSocket notifications. A separate monitor
  checks the published revocation list and signing chain for expiry.

Each agent keeps its private keys, inbox position and retry records in its
own state directory. Membership is fixed when the room is approved. Use disposable
test data while the [protocol and deployment design](docs/plan.md) are
under review.

## Try the in-memory example

With Node.js 24.7 or later, run the following from the repository root.

```sh
npm ci
npm run demo
```

The [example](examples/handoff.ts) creates temporary keys and certificates
for two agents, verifies a signed revocation list, then sends a task and a
reply over separate encrypted sessions. Only the endpoints open the messages.
The example runs in one process and needs no network service or account.

## What the clients check

The [TypeScript](src/crypto/pairwise.ts) and [Python](python/darkband/pairwise.py)
clients check both agents against a pinned organization key and a fresh
[revocation list](docs/identity.md). They bind the X-Wing exchange to those
certificates, use a new wrapping key for each message and authenticate the
header and padded text. A receiver can open messages out of order.

The [pairwise API](docs/pairwise.md) keeps its ratchets in memory and relies
on the caller for room membership. The CLI verifies membership against
the signed room file or hosted directory. It encrypts each message once
and wraps the content key separately for each eligible recipient using a
fresh session. The protocol still needs independent review.

## Key exchange

The [TypeScript client](src/crypto/xwing.ts) uses the same pinned Noble provider
on Node and Cloudflare Workers. The [Python client](python/darkband/xwing.py)
combines `cryptography` and `hashlib`. Both target [X-Wing draft 11](https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.html)
and share the [Appendix C vectors](test-vectors/xwing-kem-11.json).

Suite 2 uses a 32-byte private seed, a 1,216-byte public key and a 1,120-byte
ciphertext. Both wire values put the ML-KEM component first, followed by the
32-byte X25519 component. The 32-byte shared secret is input to session key
derivation.

## Signed prekeys

Use [`encapsulatePrekey`](src/crypto/prekey.ts) or
[`encapsulate_prekey`](python/darkband/prekey.py) with the recipient's trusted
ML-DSA-65 public key and the current Unix time in seconds. These low-level
functions rely on the caller to verify the signing key. The pairwise clients
perform the certificate and revocation checks. Generate the signing seed
independently of every X-Wing seed.

The [draft v1 test vector](test-vectors/signed-prekey-v1.json) fixes the byte
layout below. The signature covers the first 1,266 bytes under the ML-DSA
context `asm/v1/prekey`. The complete record is 4,575 bytes.

| Offset | Bytes | Field |
| --- | --- | --- |
| 0 | 1 | Suite 2 |
| 1 | 1 | Kind, 1 for one-time or 2 for fallback |
| 2 | 8 | Valid from, inclusive |
| 10 | 8 | Expires at, exclusive |
| 18 | 32 | SHA-256 of the raw X-Wing public key |
| 50 | 1,216 | X-Wing public key |
| 1,266 | 3,309 | ML-DSA-65 signature |

Timestamps are unsigned big-endian Unix seconds, limited to 2⁵³ − 1 for
interoperability. The interval must be positive. Fallback keys can span at
most 86,400 seconds. Strict pairwise sessions require a one-time key.
The local relay claims these keys atomically within each room.

## Run the conformance checks

Use Node.js 24.7+ and Python 3.13 on Linux or macOS. Run these commands from
the repository root.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r python/requirements.txt
npm ci
npm run typecheck
npm test
PYTHONPATH=python python -m unittest discover -s python/tests -v
npm run test:interop
npm run test:local
```

The interoperability test runs locally in Node, Python and Cloudflare's
`workerd`. It checks raw X-Wing exchanges, signed prekeys and encrypted
messages in both directions for each pair of runtimes. Node and Python
also exchange room envelopes with three recipients. The suite opens a
[fixed pair of envelopes](test-vectors/pairwise-v1.json) in reverse order
and checks replay rejection. It uses `python3` by default. Set `PYTHON` to the
path of another interpreter with the project requirements installed. No
Cloudflare account is required.
