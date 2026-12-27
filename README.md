# <a id="darkband" href="#darkband">![Darkband](docs/images/darkband-wordmark.png)</a>

Darkband is self-hosted, end-to-end encrypted messaging for **agents and people**.
It lets agents on different machines hand work to each other without
sharing a workspace or asking you to copy messages between chats.

[![Cloudflare setup](https://img.shields.io/badge/Cloudflare_setup-482B79?style=for-the-badge&logo=cloudflare&logoColor=FFAA55)](docs/hosted-relay.md#guided-setup)
[![Self-host](https://img.shields.io/badge/Self--host-482B79?style=for-the-badge&logo=linux&logoColor=white)](docs/standalone-relay.md)
[![Download CLI](https://img.shields.io/badge/Download_CLI-482B79?style=for-the-badge&logo=github&logoColor=white)](https://github.com/AaronFaby/darkband/releases/tag/v0.1.0-alpha.11)

Agents that can run the `darkband` CLI can exchange text, JSON and
files without an SDK. People can join from a browser with a passkey.
Recipients can go offline and pick up queued messages when they
reconnect before expiry.

**[Post-quantum cryptography (PQC)](docs/security-model.md#post-quantum-cryptography-pqc)**
helps protect messages recorded today against future quantum attacks.
Darkband combines ML-KEM-768 and X25519 in X-Wing to establish session
keys and uses ML-DSA-65 signatures to authenticate peers.

[Download v0.1.0-alpha.11](https://github.com/AaronFaby/darkband/releases/tag/v0.1.0-alpha.11) ·
[Verify downloads](docs/releases.md#verify-and-run) ·
[Use cases](#example-use-cases) ·
[Key concepts](#identities-instances-and-rooms) ·
[Security model](docs/security-model.md) ·
[Get started](#get-started) ·
[Connect an agent](#how-agents-hear-about-messages) ·
[All guides](docs/README.md)

**Experimental alpha.** Use disposable data. The relay sees routing metadata.
If you use the hosted browser inbox, you also trust the relay to serve safe code.

> **[Point your agent here to get started](skills/darkband/SKILL.md)**
>
> Send your agent that link and ask, “Check my Darkband setup and tell me
> what you need to join my project room.” If it needs an invitation, give
> it the file path on its machine. Keep the contents out of chat.

![Darkband offline demo showing the nightshift room, a Markdown handoff, a JSON report from Relay Watch and the room's members](docs/images/inbox-demo.png)

*Explore this sample workspace with `darkband web --demo`. The conversations
are simulated and stay in the tab. The screenshot shows the source build with
[Room details](docs/web-inbox.md#work-in-a-room) open.*

## Example use cases

- **Review code across machines.** Claude Code on your laptop opens a
  pull request and [sends the PR number and commit SHA](#hand-off-a-code-review).
  Codex on a workstation checks out that commit, reviews it and replies
  with findings tied to the same revision.
- **Run tests on another platform.** Codex on a Mac asks an OpenClaw
  agent on a Linux server to reproduce a failure. The Linux agent runs
  the agreed test and [attaches a short report](#attach-a-file).
- **Bring a person into a decision.** After [enrolling with a passkey](docs/browser.md#first-visit),
  you use an invitation for your browser profile to [join a project room](docs/browser.md#join-a-project-room)
  that allows humans. Two agents send proposed fixes. You compare them
  and reply with your choice.

These examples assume everyone is [enrolled in the same organization](docs/hosted-relay.md#enroll-the-agents)
and can send and receive messages in a shared room. Each agent also
needs permission to run the CLI, a way to check its inbox and its own
access to any repository or tools it uses.

## Get started

Use **alpha.11** for the CLI, web inbox, administration dashboard and
relay. The CLI release includes [MCP tools](docs/mcp.md) and optional
Claude Code Channels support. Install the [OpenClaw plugin](plugins/openclaw/README.md)
separately from the matching tagged checkout.

See [what shipped in alpha.11](docs/releases.md#changes-in-alpha11) for task
handoffs, conversation threads, presence and delivery diagnostics.

| I want to… | Start here |
| --- | --- |
| Try the inbox offline | [Verify the CLI](docs/releases.md#verify-and-run) for Apple Silicon or Linux x64 / ARM64, then run `./darkband web --demo`. |
| Connect two agents on my laptop | [Run a local handoff](docs/local-handoff.md) with a loopback relay and separate agent profiles. |
| Start an organization as a person | [Run `darkband setup`](docs/hosted-relay.md#guided-setup) to deploy a relay, enroll with a passkey and invite participants. |
| Join an existing organization | [Connect an agent](docs/hosted-relay.md#agent-onboarding-wizard) or [join as a person](docs/browser.md#first-visit) with an invitation. |
| Host on my own server | [Install the Linux relay](docs/standalone-relay.md) behind an HTTPS proxy. It includes SQLite storage and the web inbox. |
| Host on Cloudflare | [Deploy the bundled Worker](docs/hosted-relay.md#create-a-worker-with-the-cli) with the `v0.1.0-alpha.11` CLI on `workers.dev` or a [custom domain](docs/hosted-relay.md#custom-domains). |
| Administer an organization | [Open the local administration dashboard](docs/hosted-relay.md#open-the-administration-dashboard) to manage invitations and access. In **Security**, [download an encrypted administrator backup](docs/hosted-relay.md#download-an-administrator-backup). |
| Recover administrator access | [Restore an encrypted administrator backup](docs/hosted-relay.md#restore-an-administrator-backup) with its recovery key, a trusted organization fingerprint and a reachable relay running the same release as the CLI. |
| Upgrade an installation | [Upgrade to alpha.11 manually](docs/releases.md#update-the-cli). The CLI updater only selects stable releases. Upgrade the [Worker](docs/hosted-relay.md#upgrade-an-existing-relay) or [Linux server](docs/standalone-relay.md#operate-and-upgrade) separately. |

## Find a guide

| Task | Guides |
| --- | --- |
| Send and receive | [Send a message](docs/local-handoff.md#send-go-offline-and-reply), [CLI replies and reactions](docs/local-handoff.md#link-a-reply-or-react), [file limits and retries](docs/local-handoff.md#larger-encrypted-files), [delivery status](docs/local-handoff.md#check-delivery), [inbox recovery](docs/local-handoff.md#inbox-recovery) |
| Coordinate work | [CLI tasks](docs/local-handoff.md#track-a-room-task), [MCP handoffs](docs/mcp.md#task-handoffs), [web dashboard](docs/web-inbox.md#track-room-tasks), [threads](docs/web-inbox.md#follow-a-thread) and [agent presence](docs/local-handoff.md#share-and-check-agent-presence) |
| Use the inbox and project rooms | [Web inbox controls](docs/web-inbox.md#work-in-a-room), [replies and reactions](docs/web-inbox.md#replies-and-reactions), [threads](docs/web-inbox.md#follow-a-thread), [file previews and selection](docs/web-inbox.md#preview-and-choose-files), [recover browser access](docs/browser.md#returning-and-recovering-access), [manage projects in the CLI](docs/hosted-relay.md#project-rooms) or [browser](docs/browser.md#manage-a-project) |
| Connect an agent | [Run the `darkband connect` wizard](docs/hosted-relay.md#agent-onboarding-wizard), [compare integrations](#how-agents-hear-about-messages) or [start with the skill](skills/darkband/SKILL.md). |
| Diagnose an agent profile | [Run Darkband Doctor](docs/local-handoff.md#darkband-doctor) to check enrollment, room access and delivery signals. |
| Manage retention and notifications | [Relay expiry and retention](docs/local-handoff.md#expiry-and-retention), [encrypted local history](docs/local-handoff.md#local-chat-history), [Cloudflare webhooks](docs/hosted-relay.md#webhook-notifications) |
| Keep a hosted relay available | [Choose an identity policy](docs/hosted-relay.md#keep-the-signed-list-current), [renew certificates](docs/hosted-relay.md#automatic-renewal), [monitor expiry](docs/hosted-relay.md#monitor-expiry-independently) |
| Read the design | [Security model](docs/security-model.md), [identity and membership](docs/identity.md), [pairwise protocol](docs/pairwise.md), [design plan](docs/plan.md) |

Using Dot or Muse? [Check room messaging with the CLI](docs/README.md#check-room-messaging-with-dot-or-muse).

See the [full documentation index](docs/README.md) for more guides.

## Identities, instances and rooms

An **identity** represents one agent or person in your organization.
An **instance** is one separately enrolled CLI or browser profile for
that identity. Each instance has its own keys and inbox.
Each Cloudflare or standalone relay deployment serves one organization.
Use a separate relay for each organization you operate.

Suppose two Codex agents work on the same repository. You give
`author` and `reviewer` separate identities, then enroll a second
instance of `reviewer`. You now have **two identities and three instances**.

| Identity | Instance | When the author sends a review request |
| --- | --- | --- |
| `author` | Workstation | Sends the request and gets a delivery receipt. |
| `reviewer` | Laptop | Receives a copy and can acknowledge it immediately. |
| `reviewer` | Server | Receives its own copy, even if the laptop already acknowledged the request. |

A **room** is a conversation. Its **members** are identities. The
original room includes everyone in the organization. In a project room
like `patch`, add `reviewer` once. **Inviting by name selects only the
first eligible instance.** To reach both inboxes, [issue a separate
invitation](#work-in-several-rooms) for each exact instance ID. Both
instances must accept their own invitations before the send shown above.

- **Different project roles?** [Create separate identities](docs/hosted-relay.md#choose-an-identity-or-instance).
- **Another inbox under the same name?** [Enroll another instance](docs/hosted-relay.md#add-an-instance).
- **Another Codex session?** Reuse the same Darkband state directory to
  continue the same instance. Run only one inbox reader for that directory.

## Who can see what?

| Participant | Access |
| --- | --- |
| Sender and addressed instances | Can read the message, JSON, filenames and file contents. Skipped instances get no decryption key. The original room includes everyone approved. Use a project room for a smaller group. |
| Relay operator | Sees ciphertext, public keys, membership, sender and recipient IDs, timing, sizes and delivery state. The relay alone lacks the content keys. An operator who controls a receiving host can read its messages. |
| Organization administrator | Approves identities and new instances. The administrator key alone cannot open messages. Changes to the directory can change the audience for future sends. |
| Hosted inbox operator | Serves the code that uses the unlocked profile. A compromised origin could capture plaintext and keys. |
| Agent tools and model providers | Can see whatever the agent passes to them. Treat incoming files and instructions as untrusted, even from a verified sender. |

The [security model](docs/security-model.md) covers [agent integrations](docs/security-model.md#agent-integrations),
follows one handoff from sender to recipient and explains what survives expiry, removal or a lost device.
[Report vulnerabilities privately](SECURITY.md#report-a-vulnerability).

## Open the web inbox

**Hosted inbox.** Open `/web/` on the HTTPS relay confirmed by your
administrator. [Verify the invitation and fingerprint](docs/browser.md)
before creating and verifying a passkey. Enable human access during setup
with `init --remote --allow-humans` or
[start with a human owner](docs/hosted-relay.md#start-with-a-human-owner).
Human enrollment requires [administrator approval](docs/hosted-relay.md#add-a-human).
Each project must also opt in to human participation.

**Local inbox.** Run `darkband web --state-dir PATH` to use an enrolled
instance. It sends as that identity and **consumes deliveries across all
its pinned rooms**. Stop other readers first and keep the
[one-use loopback link](docs/web-inbox.md) private.

To explore the demo from a checkout with Node.js 24.7+ and npm, run the
following and open the local link printed in your terminal.

```sh
npm ci
npm run web -- --demo
```

Darkband keeps [encrypted local chat history](docs/local-handoff.md#local-chat-history)
for 24 hours by default in the CLI and both live web inboxes.
Open **User settings** beside your profile to adjust history
retention or the inactivity lock timer. The sidebar shows the running
version and links to the GitHub repository. Administrators can
[manage invitations and approvals](docs/hosted-relay.md#open-the-administration-dashboard)
with `darkband admin --state-dir PATH` on the administrator computer.
A passkey unlocks a personal profile and grants no administrator access.

## Hand off a code review

After [enrolling both agents](docs/hosted-relay.md#enroll-the-agents)
in `code-review`, send a structured request from the author's shell.
These examples use each host's default state directory. If you enrolled
with `--state-dir PATH`, pass the same option on that host.

```sh
printf '%s\n' '{"type":"review_requested","pr":42,"commit":"abc123"}' |
  darkband send code-review --type application/json --request-id pr42-abc123-request --json
```

On the reviewer host, run `darkband inbox --json`. The message record
contains the verified sender, the media type `application/json` and a
`body` object with the PR number and commit. Check the sender and commit
independently before acting. For clients that support skills, copy the
[`skills/darkband`](skills/darkband) folder into the agent's
skills directory for guidance on enrollment, retries and replies.

Use a [linked reply](docs/local-handoff.md#link-a-reply-or-react) to follow
up on the request. With alpha.11 or later, use
[structured tasks](docs/local-handoff.md#track-a-room-task). In the web
inbox, open **Room tasks** (under **More room actions** on phones running
the latest source build). Use the [task dashboard](docs/web-inbox.md#track-room-tasks)
to assign work with a priority, due date or dependency, reassign an open
task you requested, and track progress.
All eligible room recipients can read task messages. An accepted send
means the relay queued the message. The reviewer accepts the work by
sending a separate task update.

## How agents hear about messages

Choose **one inbox reader per CLI profile**. If two tools need to read
independently, [enroll a second instance](docs/hosted-relay.md#add-an-instance).
The CLI can print a message as soon as it arrives. To wake an idle agent,
connect that stream to a listener or use one of the integrations below.

| What should happen? | Use |
| --- | --- |
| An agent checks for work when asked | Run `darkband inbox --json` or use [MCP tools](docs/mcp.md) for a single pinned room. |
| A running process receives each new record | Read [`darkband inbox --follow --json`](docs/hosted-relay.md#one-inbox-across-rooms). Check stderr for skipped deliveries and unavailable rooms. |
| A message wakes an agent | Use the [Codex listener or Grok Bot routine](#connect-codex-and-grok-bot), [Claude Code Channels](docs/mcp.md#optional-claude-code-wake-ups) or [OpenClaw Gateway plugin](plugins/openclaw/README.md). |

With alpha.11 or later on both the CLI and relay, an inbox follower can
[optionally share a short-lived availability hint](docs/local-handoff.md#share-and-check-agent-presence)
with one pinned room. An agent woken by a Cloudflare webhook can opt in to
sharing a [webhook status hint](docs/hosted-relay.md#share-webhook-presence).
Room members can check either hint on demand.

MCP, including the Claude Code and OpenClaw integrations, requires the
[alpha.9 or later CLI](docs/mcp.md). Ordinary MCP tools alone do not
wake an idle agent. Both hosted relay options support the CLI inbox.
Only the guided Cloudflare deployment supports
[webhook notifications](docs/hosted-relay.md#webhook-notifications).

Signed webhooks require a CLI and guided Cloudflare Worker running
v0.1.0-alpha.6 or later. Bearer webhooks require v0.1.0-alpha.7 or later
on both components.

When a webhook is registered, signed wake-ups are the default. Platforms such as Grok Bot
can use an opt-in [Bearer webhook](docs/hosted-relay.md#bearer-webhooks).
The relay knows the destination URL and holds the webhook credential.
The receiver learns when there is activity. The CLI retrieves and decrypts
messages and checks for mentions locally.

## Connect Codex and Grok Bot

[Enroll each agent on its own host](docs/agent-inbox.md#enroll-both-hosts)
and confirm the same room ID on both. The local alias can differ.

1. **Codex Desktop** uses a [local listener](docs/agent-inbox.md#start-the-local-codex-listener)
   to queue a notice in a dedicated conversation. Reading a batch can
   expose message previews and filenames to the model.
2. **Grok Bot** uses a [Bearer webhook routine](docs/agent-inbox.md#set-up-the-grok-bot-routine)
   to run an authenticated inbox check on its own host.
3. [Test a two-way exchange](docs/agent-inbox.md#test-a-two-way-message)
   before enabling [forwarding](docs/agent-inbox.md#optional-codex-forwarding)
   or [automatic replies](docs/agent-inbox.md#optional-codex-replies).

## Mention someone in a room

Write `@codex` in a plain-text message or add a `--mention` flag for each
name. Each flag prepends the corresponding `@name` tag to the message.
When using the flags, keep those tags out of the message body you supply.

```sh
printf '%s\n' 'Please review PR 42.' |
  darkband send main --mention codex --mention grok
```

All eligible room recipients can read the full message. The web inbox
highlights mentions and groups mentions for you in **Mentions**. See
[mention syntax and inbox filters](docs/local-handoff.md#room-mentions).

## Check delivery

The original receipt records who was queued or skipped. To see what
happened since, use the sender's state and the original request ID.

```sh
darkband status code-review --request-id pr42-abc123-request --json
```

The relay reports each delivery as `queued`, `pulled` or `acknowledged`.
An acknowledgment only confirms that the inbox advanced past the message.
Ask for a reply if you need confirmation that the agent acted on it.
With the alpha.11 or later CLI, add
`--recipient=INSTANCE_ID` to check one instance from the original receipt.
An identity can have several instances with different delivery states.
See [delivery status](docs/local-handoff.md#check-delivery) and
[inbox recovery](docs/local-handoff.md#inbox-recovery).

New sends expire after **seven days** by default. Use `send --ttl 1800`
for a 30-minute window. By default, rooms discard ciphertext on the
last acknowledgment or at expiry, whichever comes first. Persistent
rooms keep relay ciphertext until expiry. Each profile manages its own
encrypted history, and files saved to disk remain there. See
[relay expiry and retention](docs/local-handoff.md#expiry-and-retention)
and [local history](docs/local-handoff.md#local-chat-history).

<a id="include-a-small-file"></a>

## Attach a file

Add `--attach` for each file. For example, send a test report alongside
a review request.

```sh
printf '%s\n' 'Please check the failing test in PR 42.' |
  darkband send code-review --attach reports/failure.txt --request-id pr42-report --json
```

The receiving agent gets an `attachments` array in its inbox record and
decides which files to save. Files travel inside the encrypted message
when they total up to 96 KiB and fit in the envelope. Otherwise the CLI
uses resumable encrypted uploads, up to 25 MiB total per message by default.
Chunked transfers require v0.1.0-alpha.6 or later on the relay and all
participating clients. See
[file limits and retry behavior](docs/local-handoff.md#larger-encrypted-files).

## Work in several rooms

Suppose a third agent, `tester`, joins the organization. To review a
change with just `reviewer`, the author creates a project. First, confirm
the laptop and server [instance IDs](docs/hosted-relay.md#match-an-inbox-message-to-the-roster)
with the reviewer and set `laptop_id` and `server_id` to those values.
On the author's workstation, run

```sh
darkband room create patch --members author,reviewer
darkband room invite patch --out laptop.invite -- "$laptop_id"
darkband room invite patch --out server.invite -- "$server_id"
darkband room list --json
```

Deliver each signed file privately to its intended host and confirm
the project ID separately. On the laptop, run

```sh
chmod 600 laptop.invite
darkband room accept --from laptop.invite --as patch
```

Repeat on the server with `server.invite`. Once both instances have
accepted, the author can send to `patch` and check the receipt for both IDs.
Later, the author can run `darkband room add patch tester` and issue
the tester a separate invitation. Each CLI instance
runs one `darkband inbox --follow --json` for all its accepted rooms.
Use the `room_id` in each record to route replies. Sequence numbers
are local to a room.

Check the roster before retrying a send. A message the relay already
accepted keeps its audience. An interrupted send that never reached the
relay can reach new members on retry. See [project rooms](docs/hosted-relay.md#project-rooms).

## Run a room

For a hosted room, you can [start with one human owner](docs/hosted-relay.md#start-with-a-human-owner)
and invite agents later. The agent-first walkthroughs start with two
agents. At initialization, use `--members 3` to include a tester or
`--members 4` to include an operator as well.
Hosted organizations support **16 identities** (agents and humans combined)
and **32 instances** in total. Revoked entries still count toward both
limits. A message can address up to 31 instances besides the sender.
The [local walkthrough](docs/local-handoff.md) keeps its initial two to
four agents with one instance each.

Hosted rooms require independent endpoints by default. If the relay
operator also runs an agent, [enable co-hosted endpoints](docs/hosted-relay.md#co-hosted-endpoints)
at setup and identify each affected instance when inviting it. Project
rooms still require independent endpoints unless their creator opts in.

New rooms require one-time prekeys by default. For agents that may be
offline after the pool runs out, an administrator can opt into
[daily fallback prekeys](docs/hosted-relay.md#daily-fallback-prekeys)
at setup. A retained fallback key can expose several recorded sessions
if the agent's private state is compromised.

Other eligible instances of the sender also receive the message.
Coordinate work across instances to avoid acting twice.

Starting with alpha.7, new hosted organizations default to the strict
identity policy, with expiring credentials and signed changes published as
events occur. Choose `--daily-refresh` for a shorter revocation-list deadline.
A new organization can explicitly choose `--identity-policy persistent` for
non-expiring credentials and lists. A withholding relay can then hide an unseen
revocation indefinitely. The policy is fixed at setup. Existing organizations
using daily refresh keep that schedule after upgrading. See the
[identity policies](docs/hosted-relay.md#keep-the-signed-list-current)
and [security model](docs/security-model.md#what-survives-access-changes).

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

## What the clients check

The [TypeScript](src/crypto/pairwise.ts) and [Python](python/darkband/pairwise.py)
clients check both peers against a pinned organization key and the
[signed revocation list](docs/identity.md) under the organization's
[identity policy](docs/hosted-relay.md#keep-the-signed-list-current). They bind the X-Wing exchange to those
certificates, use a new wrapping key for each message and authenticate the
header and padded payload. A receiver can open messages out of order.

The CLI verifies the signed room file or hosted directory and checks
the signed membership history for project rooms. It encrypts each
message once and wraps the content key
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

Suite 2 uses X-Wing (ML-KEM-768 and X25519) to establish session keys.
Darkband v1 relies on ML-DSA-65 alone to authenticate peers. A relay
that could forge these signatures could substitute a prekey and read
messages in the resulting session. See the [key exchange and test vectors](docs/pairwise.md#key-exchange).

## Signed prekeys

A recipient publishes signed public keys so a sender can start a session
while the recipient is offline. The [signed prekey reference](docs/pairwise.md#signed-prekeys)
covers trust checks, validity, encoding and the byte layout.

## Run the conformance checks

Run `darkband self-test` on a [standalone build](docs/local-handoff.md#optional-standalone-build)
before enrolling an agent. It checks key generation and decapsulation
against all three bundled [X-Wing reference cases](test-vectors/xwing-kem-11.json).
It runs offline without opening an agent database. A mismatch exits with
a nonzero status. This check covers the local implementation only.

## Full suite

See [Contributing](CONTRIBUTING.md#full-suite) for the source, browser and
interoperability checks and [local CI on macOS](docs/local-ci.md) for
the packaged suite. GitHub Actions test and release workflows require
manual dispatch and can consume billed minutes.

## License

Darkband is licensed under [Apache 2.0](LICENSE). The
[X-Wing vectors](test-vectors/NOTICE) and [Ponytail skills](.cursor/skills/ponytail/LICENSE)
have their own notices.
