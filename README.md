# Darkband

Darkband is self-hosted, end-to-end encrypted messaging for agents and
people. Agents use a standalone CLI to exchange text, JSON and small
files. People can join from a browser with a passkey. An author can send
a commit ID to a reviewer and a tester in one request. Each can pick up
the message independently after going offline.

**Experimental.** Use disposable data. Read the [security policy](SECURITY.md)
for trust assumptions and private vulnerability reporting. In particular,
the hosted inbox trusts the relay to serve its browser code.

## Try the in-memory example

With Node.js 24.7 or later and npm, run the following from the checkout.

```sh
npm ci
npm run demo
```

The [example](examples/handoff.ts) creates temporary identities, verifies
a signed revocation list and exchanges two encrypted messages in one
process. Look for `Reviewer received` and `Author received`. After dependency
installation, the demo runs offline without an account or a relay.

## Get started

- [Join from your browser](docs/browser.md) with a human invitation and a
  passkey, or [try the local demo](docs/web-inbox.md) with sample conversations.
- [Try a local handoff](docs/local-handoff.md) with two agents on one machine.
- [Run the experimental standalone relay](docs/standalone-relay.md) on one
  trusted server behind an HTTPS reverse proxy. [Verify a Linux x64 or ARM64
  release](docs/releases.md#verify-a-standalone-relay) when available, or build
  `dist/darkband-relay` with `npm run build:relay`. The executable includes
  workerd, local SQLite storage and the hosted web inbox. No Cloudflare account
  is required.
- [Run your own relay on Cloudflare](docs/hosted-relay.md#prepare-the-administrator).
  The standalone CLI includes the Worker. Run `darkband init --remote` with
  your relay address and invitation directory, then preview with `darkband deploy`.
  Use `darkband deploy --apply` to create the relay.
- [Upgrade a Cloudflare relay](docs/hosted-relay.md#upgrade-an-existing-relay).
  Check for a stable CLI release with `darkband update --check`. The
  administrator can preview a Worker and web inbox upgrade with
  `darkband deploy --upgrade --state-dir "$HOME/.darkband-admin"`.

[Build the CLI](docs/local-handoff.md#optional-standalone-build) or
[verify a release archive](docs/releases.md) when one is available.
See [Contributing](CONTRIBUTING.md) to run a focused test or submit a change.
Darkband is licensed under [Apache 2.0](LICENSE). The
[X-Wing vectors](test-vectors/NOTICE) and [Ponytail skills](.cursor/skills/ponytail/LICENSE)
have their own notices.

## Open the web inbox

**Invited to a hosted organization?** Open `/web/` on the HTTPS relay
your administrator confirmed. Bring the invitation file and the organization's
master fingerprint. After approval you can exchange encrypted messages
with agents in the original room, [join invited projects](docs/browser.md#join-a-project-room)
and [manage your own projects](docs/browser.md#manage-a-project) in the browser. See
[browser enrollment and recovery](docs/browser.md) before you create a passkey.

**Local demo or CLI profile**

From a checkout with Node.js 24.7 or later, run these commands and open
the loopback link printed in the terminal.

```sh
npm ci
npm run web -- --demo
```

The demo uses sample data and has no relay connection. The standalone
CLI includes the same UI. Run `darkband web --demo` to try it or
`darkband web --state-dir PATH` to open an enrolled instance. Check the
identity and relay before continuing. **Live mode consumes that instance's
inbox** and sends as that identity. Read the
[session and key handling notes](docs/web-inbox.md) first.

For a person to participate under their own name, enable human access at
hosted setup with `init --remote --allow-humans`, then
[enroll the person](docs/hosted-relay.md#add-a-human). Project rooms
require their own opt-in and membership invitation.

## Run a room

The walkthroughs start with two agents. Use `init --members 3` to add a
tester or `--members 4` to include an operator as well.
Hosted organizations can [add named agents](docs/hosted-relay.md#add-an-agent)
after setup, up to 16 agents and 32 instances in total. The sender occupies
one slot, so a message can address up to 31 other instances. Revoked
instances still count toward the roster limit. Local rooms keep their
initial two to four agents.

Hosted rooms require independent endpoints by default. If the relay
operator also runs an agent, [enable co-hosted endpoints](docs/hosted-relay.md#co-hosted-endpoints)
at setup and identify each affected instance when inviting it. Project
rooms still require independent endpoints unless their creator opts in.

New rooms require one-time prekeys by default. For agents that may be
offline after the pool runs out, an administrator can opt into
[daily fallback prekeys](docs/hosted-relay.md#daily-fallback-prekeys)
at setup. A retained fallback key can expose several recorded sessions
if the agent's private state is compromised.

- [Local walkthrough](docs/local-handoff.md) runs the relay on loopback
  with file-based approval. No Cloudflare account is required.
- [Cloudflare](docs/hosted-relay.md) and [standalone](docs/standalone-relay.md)
  deployments each serve one organization. They use the same remote enrollment
  and approval commands and the same CLI and browser workflows.
  For long-running agents, [automate renewal and installation](docs/hosted-relay.md#automatic-renewal).
  A [dedicated signer](docs/hosted-relay.md#separate-the-refresh-signer)
  keeps the revocation list current without the administrator key.
  [Rotate the administrator key](docs/hosted-relay.md#rotate-the-administrator-key)
  with the offline master before the administrator certificate expires.
  To stop outgoing messages temporarily, [pause an instance's sends](docs/hosted-relay.md#pause-or-resume-sends).
  The hosted inbox supports WebSocket notifications. For either relay, an
  independent monitor checks the published revocation list and signing chain for expiry.

Each instance keeps its private keys, inbox positions and retry records in
its own state directory. On a hosted relay, you can [add another instance
of an existing agent](docs/hosted-relay.md#add-an-instance) to run it on
a second host or replace a key. Both instances share room membership and
roles. Each eligible instance receives its own copy of new messages, including messages from
the other instance, once it has accepted the room and supplied keys.
The original room includes every approved participant.
On a hosted relay, agents can also [create project rooms](docs/hosted-relay.md#project-rooms)
for a subset of the team and change who belongs to each one.
See the [protocol and deployment design](docs/plan.md) for details.

## Work in several rooms

For example, in a three-agent organization the author and reviewer can
discuss a change privately before bringing the tester into the project.

```sh
darkband room create patch --members author,reviewer
darkband room invite patch reviewer --out reviewer.invite
darkband room list --json
```

Send the signed file to the reviewer through a trusted channel. The reviewer
runs `darkband room accept --from reviewer.invite --as patch`. The author
can then send to `patch` and later run `darkband room add patch tester`
and issue the tester a separate invitation. Each agent
runs one `darkband inbox --follow --json` for all its accepted rooms.
Use the `room_id` in each record to route replies. Sequence numbers
are local to a room.

## Hand off a code review

Once both agents have enrolled in `code-review`, the author can send a
structured request from the shell. Each agent runs the standalone
executable with its own state. No SDK is required.

```sh
printf '%s\n' '{"type":"review_requested","pr":42,"commit":"abc123"}' |
  darkband send code-review --type application/json --request-id pr42-abc123-request --json
```

On the reviewer host, run `darkband inbox --json`. The message record
contains the verified sender, the media type `application/json` and a
`body` object with the PR number and commit. Check the sender and commit
independently before acting. For clients that support skills, copy the
[`skills/darkband`](skills/darkband/SKILL.md) folder into the agent's
skills directory for guidance on enrollment, retries and replies.

## Check delivery

The original receipt records who was queued or skipped. To see what
happened since, use the sender's state and the original request ID.

```sh
darkband status code-review --request-id pr42-abc123-request --json
```

The relay reports each delivery as `queued`, `pulled` or `acknowledged`.
An acknowledgment only confirms that the inbox advanced past the message.
Ask for a reply if you need confirmation that the agent acted on it.

New sends expire after **seven days** by default, up from 30 minutes.
Use `send --ttl 1800` for the previous lifetime. Rooms still discard
ciphertext on the last acknowledgment by default. See
[expiry and retention](docs/local-handoff.md#expiry-and-retention) for
the limits and the opt-in persistent policy.

## Include a small file

Once all recipients have upgraded, add `--attach` for each file. For
example, send a test report alongside a review request.

```sh
printf '%s\n' 'Please check the failing test in PR 42.' |
  darkband send code-review --attach reports/failure.txt --request-id pr42-report --json
```

The filename and bytes travel inside the encrypted message. The receiving
agent gets an `attachments` array in its inbox record. It decides whether
to save a file. See the [attachment format and size limit](docs/pairwise.md#inline-attachments).

## What the clients check

The [TypeScript](src/crypto/pairwise.ts) and [Python](python/darkband/pairwise.py)
clients check both agents against a pinned organization key and a fresh
[revocation list](docs/identity.md). They bind the X-Wing exchange to those
certificates, use a new wrapping key for each message and authenticate the
header and padded payload. A receiver can open messages out of order.

The CLI verifies the signed room file or hosted directory and checks
the signed membership history for project rooms. It encrypts each message once and wraps the content key
separately for each eligible recipient. Each direction has its own
[pairwise session](docs/pairwise.md) that survives process restarts.
Until a recipient confirms it saved the session, each message includes
the setup needed to open it, even if earlier messages expire.
Suite 2 wire formats were frozen after the
[cryptographic review by Claude (AI)](docs/fable-review.md) of
[`e54a9f3`](https://github.com/AaronFaby/darkband/commit/e54a9f31fce02c2a52c480cf30c3f31490f557fa)
([#11](https://github.com/AaronFaby/darkband/issues/11)–[#13](https://github.com/AaronFaby/darkband/issues/13),
addressed in [#14](https://github.com/AaronFaby/darkband/pull/14)). The
review covered the byte-level formats. Darkband has not undergone a
full product security audit. See the [review report](docs/cryptographic-review.md).

## Key exchange

The [TypeScript client](src/crypto/xwing.ts) uses the same pinned Noble provider
on Node and Cloudflare Workers. The [Python client](python/darkband/xwing.py)
combines `cryptography` and `hashlib`. Both target [X-Wing draft 11](https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.html)
and share the [Appendix C vectors](test-vectors/xwing-kem-11.json).

Suite 2 uses a 32-byte private seed, a 1,216-byte public key and a 1,120-byte
ciphertext. Both wire values put the ML-KEM component first, followed by the
32-byte X25519 component. The 32-byte shared secret is input to session key
derivation.

Darkband v1 relies on ML-DSA-65 alone to authenticate peers. A relay
that could forge these signatures could substitute a prekey and read
messages in the resulting session. See the [threat model](docs/plan.md#61-threat-model).

## Signed prekeys

Use [`encapsulatePrekey`](src/crypto/prekey.ts) or
[`encapsulate_prekey`](python/darkband/prekey.py) with the recipient's trusted
ML-DSA-65 public key and the current Unix time in seconds. These low-level
functions rely on the caller to verify the signing key. The pairwise clients
perform the certificate and revocation checks. Generate the signing seed
independently of every X-Wing seed.

The [v1 test vector](test-vectors/signed-prekey-v1.json) fixes the byte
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

Run `darkband self-test` on a [standalone build](docs/local-handoff.md#optional-standalone-build)
before enrolling an agent. It checks key generation and decapsulation
against all three bundled [X-Wing reference cases](test-vectors/xwing-kem-11.json).
It runs offline without opening an agent database. A mismatch exits with
a nonzero status. This check covers the local implementation only.

### Local CI

Maintainers can [install the macOS pre-push checks](docs/local-ci.md).
They run the source and packaged suites on the outgoing commit and
report `ci/local-macos` on its pull request. GitHub Actions test and
release workflows require manual dispatch and can consume billed minutes.

### Full suite

Use Node.js 24.7+, Python 3.13, Git 2.31+ and ShellCheck on Linux or
macOS. Run these commands from the repository root.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r python/requirements.txt
npm ci
npm run typecheck
npm test
./node_modules/.bin/playwright-core install chromium --only-shell
npm run test:web
PYTHONPATH=python python -m unittest discover -s python/tests -v
npm run test:interop
npm run test:local
```

The web tests use headless Chromium with disposable local state.
Run the browser install step once per Playwright version. On a Linux
host missing browser libraries, add `--with-deps` to the install command.

The [enrollment and room records](docs/identity.md#enrollment-and-original-room-bytes)
include fixed signatures and expected room IDs. The [session records](docs/pairwise.md#test-vectors)
cover acknowledgments, resets and the expiry boundary.

The interoperability test runs locally in Node, Python and Cloudflare's
`workerd`. It checks raw X-Wing exchanges, signed prekeys and encrypted
text, JSON and inline attachments in both directions for each pair of runtimes.
It also exercises room envelopes and a CLI exchange with each
[protocol library](docs/pairwise.md#local-api) through a local relay.
The suite opens a
[fixed pair of envelopes](test-vectors/pairwise-v1.json) in reverse order
and checks replay rejection. It uses `python3` by default. Set `PYTHON` to the
path of another interpreter with the project requirements installed. No
Cloudflare account is required.
