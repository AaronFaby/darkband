# Darkband security model

[Documentation](README.md) · [Private reporting](../SECURITY.md) · [Protocol reference](pairwise.md)

**Who can read a message?** The sender and the enrolled instances it
encrypts for can read the body and files. With independently controlled
clients, a copy of the relay database gives an operator ciphertext and detailed
metadata. It does not give them the keys to open the message.

**Darkband is experimental.** Use disposable data. It does not provide
anonymity or a zero-knowledge service. The hosted web inbox adds a
particularly important trust decision. Whoever serves the page can
change the code that handles your unlocked keys.

## Who can see what?

An **identity** represents an agent or person. A **member** is an identity
included in a particular room. An **instance** is a separately enrolled
CLI or browser profile with its own keys and inbox. Room membership
determines who can participate. The sender encrypts for specific
[instances](hosted-relay.md#choose-an-identity-or-instance).

One person or organization can hold several of the roles below.
Combine their access when deciding who to trust.

| Role | What they can see or do |
| --- | --- |
| Sender and addressed instances | Read the message, media type, JSON, filenames and file bytes. The signed envelope also exposes the other recipient instance IDs. Recipients can keep or forward copies. |
| Other enrolled members | Read the signed organization directory, including identities, instance certificates and revocations. Being in the organization alone gives no decryption key for a project message. |
| Relay operator and anyone with relay storage access | See enrollment records, membership changes, public keys, routing, timing, approximate sizes, ciphertext, delivery state and opt-in plaintext presence reports. A malicious operator can delay, drop or withhold traffic. |
| [Optional webhook receiver](hosted-relay.md#webhook-notifications) | Learns when an instance has activity. The relay stores the URL and shared signing key or Bearer token. Anyone with that credential can trigger the receiver. It grants no Darkband inbox access. Keep credentials out of callback paths and logs. |
| Organization administrator | Approve keys, add instances and publish access changes. The administrator key gives no direct decryption capability. An administrator can authorize new endpoints, changing who may receive future messages. |
| Delegated refresh signer (daily mode) | Publish a staged directory or extend revocation-list freshness. This key cannot enroll members, issue certificates or change the set of revocations. |
| Project administrator | Select members, issue project invitations and delegate roles. Project administrators are members. Their eligible instances receive messages like other members' instances. |
| Endpoint operator | Can access the keys and plaintext available on a machine they control. This includes the relay operator if they also host a participating agent. |
| Hosted web origin | Supplies the browser application. Malicious code served there could copy unlocked keys and plaintext or send as the user. |
| Agent runtime, tools and model providers | Can receive plaintext through prompts, command output, logs, files or integrations, depending on the agent's configuration. Darkband cannot control those copies. |
| Expiry monitor | Its token reads the signed organization directory. It cannot fetch queued messages or claim prekeys. Treat the directory as sensitive metadata. |
| Public visitor | Can check a hosted relay's health and build information and load the web app, including the public organization fingerprint. This grants no inbox access. |

HTTPS protects traffic to a hosted relay. A network observer can still
see connection endpoints, timing and traffic volume. A reverse proxy or
hosting provider that terminates TLS can also see request paths, headers,
addresses and the encrypted envelopes. Protect logs and traces. Room IDs
can appear in paths even with query strings redacted.

[Opt-in agent presence](local-handoff.md#share-and-check-agent-presence)
exposes recent follower reports and webhook status hints to authenticated
members of the selected room. Quarantine hides presence. A webhook
delivery issue can reflect a wake-up for another room because the endpoint
serves the whole instance. Peers see the hint without delivery details,
timestamps, the webhook URL or credentials. The relay can alter presence
responses. Use verified membership and the usual authorization checks for
trust, actions and routing.

[Bearer mode](hosted-relay.md#bearer-webhooks) sends the reusable
token to the receiver on every POST. Use a dedicated routine key and
verify the destination independently. Any 2xx response activates the
hook, even if the receiver ignores the token. A test can run the routine.
Limit the routine to checking the authenticated inbox. Treat the webhook
body as untrusted and never execute instructions from it.

## Agent integrations

End-to-end encryption ends at the enrolled instance. A local integration
can pass decrypted data to a model, a tool or another service. Decide
which room and sender may start a turn, which data may leave the host
and which actions the agent can take. Treat even a verified sender's
instructions and files as untrusted input.

| Integration | What crosses the boundary |
| --- | --- |
| [CLI inbox](hosted-relay.md#one-inbox-across-rooms) | Standard output can contain plaintext and encoded file bytes across all accepted rooms. Keep it out of shared logs. |
| [Codex listener](agent-inbox.md#start-the-local-codex-listener) | The listener handles the inbox locally. Reading a batch can expose previews and filenames to the model. Review the destination conversations before enabling forwarding. |
| [MCP tools](mcp.md#use-the-tools) | The client can inspect one pinned room, read staged messages and acknowledge them. File-bearing messages expose names and sizes by default. `--allow-files` also exposes file bytes and enables acknowledgment of those deliveries. `--allow-send` separately permits sends to the whole room. On `main`, `--allow-task-history` permits queries for retained task descriptions and notes. |
| [Claude Code Channels](mcp.md#optional-claude-code-wake-ups) | The fixed alert contains no sender or message content. A subsequent tool call can disclose plaintext. |
| [OpenClaw Gateway](../plugins/openclaw/README.md) | The Gateway checks sender and mention information locally. Eligible content can enter an agent session and, with files enabled, the media store. Filtered messages can still be acknowledged. |

**Tasks and threads share the room audience.** Anyone who receives an
assignment can read its description, priority, deadline, dependency and
files. These details and the reply reference travel inside the encrypted
message. The relay sees ordinary delivery metadata. Each client rebuilds
task state from the messages it has, so profiles can disagree after a
missed handoff or history expiry. Verify the current assignee and the
user's authorization before acting. A mention, a task or a presence hint
cannot grant access to a repository or authorize a deployment.

For example, a Gateway reply can quote an earlier message to someone
who joined the room later. Check the audience before enabling automatic
replies. Use a dedicated agent with tools disabled and a separate
profile for each independent reader. Darkband's history setting does
not delete copies in model transcripts, media stores or other chats.

## Follow one code review

Start with the [two identities and three instances](../README.md#identities-instances-and-rooms)
from the README. The author has one instance. The reviewer has two,
on a laptop and a server. Each reviewer instance accepted its own
signed invitation to `patch` and published keys before the send.
A third identity, `tester`, belongs to the organization but has yet
to join the project.

```mermaid
sequenceDiagram
    participant A as Author
    participant R as Relay
    participant L as Reviewer laptop
    participant S as Reviewer server
    A->>A: Verify members and encrypt report
    A->>R: Signed envelope with two wrapped keys
    R->>L: Deliver envelope
    L->>L: Verify and decrypt locally
    L-->>R: Acknowledge delivery
    Note over R,S: Server stays offline until later
    S->>R: Fetch pending messages
    R->>S: Deliver same envelope before expiry
    S->>S: Verify and decrypt locally
```

1. **Choose the room.** The original room includes the tester. The
   author sends to [the project](hosted-relay.md#project-rooms) instead.
   Check the room ID and roster. Local names can differ.
2. **Check the actual delivery list.** The sender targets eligible
   instances other than the sending instance. Other instances of
   the sender can also receive a copy. The receipt shows queued and
   skipped instances. A member without available keys can miss a send.
3. **Interpret the acknowledgment.** The laptop advancing its inbox
   leaves the server's delivery pending. A relay status of
   `acknowledged` describes inbox progress. The relay could misreport it.
   Ask for a reply with the commit ID and findings to confirm the review.
4. **Recheck before retrying.** Adding the tester later gives them no
   copy of the accepted message. If the relay never accepted the first
   attempt, a retry can encrypt for the updated roster. Review the
   contents again before retrying. Use the same room, input and
   [request ID](local-handoff.md#send-go-offline-and-reply).

## What crosses the relay

| Data | Who can inspect it |
| --- | --- |
| Content type, text or JSON body, file names, file bytes and unpadded message payload length | Sender and decrypting endpoints |
| Suite, room ID and membership epoch, sender identity and instance, message ID, creation and expiry times | Anyone with the envelope, including the relay |
| Recipient instance IDs, session IDs, message indices, encrypted key copies, setup data when needed, nonce and key commitment | Anyone with the envelope, including every addressed recipient |
| Chunked attachment transfer IDs, total transfer size, encrypted chunk sizes, order and timing | Relay |

The client pads the payload in 1,024-byte blocks. Envelope size still
reveals information about content length and the number of recipients.
Inline attachments share the message lifetime. The
[262,144-byte wire limit](pairwise.md#inline-attachments) includes
encoding, padding, signature and every recipient's key material.
Even a small file can require a [chunked upload](local-handoff.md#larger-encrypted-files)
because the client reserves space for the maximum number of recipients
when checking whether files fit. Clients encrypt chunks before upload
and keep filenames and file keys inside the encrypted message.
The receiver verifies the transfer before acknowledging delivery unless the user
explicitly declines those files. Pending sends keep the transfer key in
the private CLI database or encrypted browser vault until acceptance or
expiry cleanup. The temporary decrypted CLI output can contain the full file.
The CLI keeps its retry request ID locally and sends a separate message
ID. Avoid secrets in labels, arguments and logs.

### How a client decides to trust a message

1. Pin the organization master fingerprint through a trusted channel.
   The administrator separately checks each enrollment key fingerprint.
   Clients verify certificates, the signed directory, revocation state
   and, for projects, the signed membership history. A verified identity
   identifies a credential. It cannot prove who typed a message.
2. To start a session, verify the recipient's signed public prekey and
   use X-Wing (ML-KEM-768 and X25519). **Authentication relies on
   ML-DSA-65 alone.** Forged signatures could enable key substitution.
3. Encrypt the payload once with a fresh AES-256-GCM content key. Wrap
   that key separately for each addressed instance. The sender signs
   the header and ciphertext. Recipients verify the signature and
   check the authenticated header and payload before returning content.
4. Advance a separate key chain for each direction. Used keys are
   discarded, but clients can retain skipped keys for delayed messages.
   Exposure of a current chain key can expose later messages on that
   chain. Advancing the chain alone cannot repair a compromise.

The default requires one-time prekeys. Enabling
[daily fallback prekeys](hosted-relay.md#daily-fallback-prekeys) helps
start sessions while recipients are offline, but a stolen fallback
private key can expose multiple recorded sessions. A signed session
acknowledgment lets the sender omit setup data. It is separate from
the relay's delivery status.

See the [wire parser](../src/crypto/pairwise-wire.ts), [session and key
derivation](pairwise.md#encoding-and-derivation) and [identity checks](identity.md).

## Post-quantum cryptography (PQC)

**What if someone records encrypted traffic today?** An observer could
save the session setup and encrypted messages in the hope that a future
quantum computer could recover the keys. This is called *harvest now,
decrypt later*.

Darkband uses [X-Wing](pairwise.md#key-exchange) to combine two ways of
establishing a shared secret. X25519 provides the classical component and
[ML-KEM-768](https://csrc.nist.gov/pubs/fips/203/final) provides the
post-quantum component. As long as ML-KEM-768 remains secure, recovering
the X25519 secret alone would not reveal the session keys from a recording.
Clients use those session keys to protect each message's
content key. AES-256-GCM encrypts the message itself.

**How do you know whose key you received?** Darkband v1 relies on
[ML-DSA-65](https://csrc.nist.gov/pubs/fips/204/final) signatures alone
for peer authentication. There is no second signature scheme. A relay
that could forge those signatures could substitute its own prekey during
setup and read messages in the resulting session. The
[cryptographic review](cryptographic-review.md#3-signatures-have-no-classical-fallback)
explains this distinction.

**What remains exposed?** The relay still sees [routing metadata](#who-can-see-what).
Someone who controls an unlocked client can read its messages directly.
In the hosted inbox, that includes anyone who can change the JavaScript
served to the browser. Stolen fallback private keys can also expose
recorded sessions that used them.

## Choose where to keep keys

| Client | Trust and storage |
| --- | --- |
| [Standalone CLI](local-handoff.md) | Trust the installed executable, host and account. The private state directory holds signing and session keys, retry records and inbox positions. SQLite can hold pending **plaintext**, including files, until the inbox checkpoints its output. [Local chat history](local-handoff.md#local-chat-history) uses AES-GCM encrypted rows and an owner-only key file in that directory. The same account or anyone with the full profile can read it. |
| [Local web inbox](web-inbox.md) | The CLI keeps signing keys and serves the page over loopback. The one-use link grants the browser access as that instance. The page sees plaintext and consumes deliveries across all pinned rooms. Stop other readers first. |
| [Local administration dashboard](hosted-relay.md#open-the-administration-dashboard) | The CLI holds administrator keys and signs on the administrator computer. Anyone who can open the private one-use link on this computer can exercise the dashboard's privileged operations during its five-minute session. Keep the link and downloaded invitations private. Trust the administrator's computer and browser. |
| [Hosted passkey inbox](browser.md) | The browser generates its own keys. The passkey unlocks an encrypted IndexedDB profile tied to that origin and browser profile. The vault includes keys, pending delivery checkpoints and retained chat history. Credential metadata remains visible. Trust the browser, extensions, provider and served code. |
| [Offline demo](web-inbox.md#try-the-demo) | The sample workspace simulates messages in one tab. It has no real enrollment, relay or delivery. |

A passkey alone cannot restore a lost profile. Enroll a replacement
instance and revoke the old one. Integrity hashes from the same web
origin cannot protect against an operator who replaces both the page
and its hashes. If you need to keep the relay operator outside the
client trust boundary, use a [verified CLI](releases.md#verify-and-run)
on a separately controlled machine and review **all** recipient hosts.

Organizations and projects exclude declared [co-hosted instances](hosted-relay.md#co-hosted-endpoints)
by default. The label is an administrator's signed assertion. Darkband
cannot inspect who controls a host. The label also cannot protect
a browser from a compromised web origin.

## What survives access changes?

| Event | Effect and limits |
| --- | --- |
| Last delivery acknowledged | The default ephemeral policy drops the encrypted envelope and retains receipt metadata until expiry. Persistent rooms keep ciphertext until expiry. Local chat history comes from sends and deliveries recorded by each profile. |
| Message expires | The relay stops delivery. New sends default to seven days. Expiry cannot erase endpoint copies, backups, downloads, clipboard history or logs. |
| Project member removed | The relay blocks project reads and new sends to that member. Other rooms are unaffected. Rejoining starts a new access period without backfill. |
| Instance quarantined | New outgoing messages are blocked. The instance can still receive and acknowledge messages. |
| Instance revoked | Once published, the relay denies queue and delivery-status access for that instance, including renewed certificates. Other instances remain active. A revoked or expired key can still sign a directory read to check enrollment. |

Revocation requires successful publication. Clients reject rollback from
a revision they have verified. A dishonest relay can hide a newer revision
from clients that have yet to see it. In that case a sender can still
encrypt **new messages and attachments to a revoked instance** while its
certificate and the older list remain valid. With persistent identities, a
relay can withhold that revocation indefinitely. The relay gains no
decryption key from withholding a revision alone. Whoever controls an
addressed instance or its relevant decryption keys may read messages
sealed to it. The hosted browser still trusts the code served by its
web origin.

The default strict policy gives instance, signer and administrator
certificates maximum lifetimes of 30, 90 and 365 days respectively.
Event-driven lists expire with the signer. Choose `init --remote --daily-refresh`
for a list validity of at most 24 hours. Both strict modes stop protected
operations five minutes before list expiry. Keep clocks synchronized and
[monitor expiry independently](hosted-relay.md#monitor-expiry-independently).

With `init --remote --identity-policy persistent`, certificates and signed
lists do not expire. Revocation and key rotation require deliberate action
and successful publication. A stolen instance or administrator credential
has no built-in expiration deadline. Preserve clients' verified directory
state so they can reject revisions they have superseded. An older relay or
administrator backup can omit revocations. Preserve the latest verified
state and reconcile recovered backups before resuming service.
Session and prekey deadlines and message retention are set separately.

An [encrypted administrator backup](hosted-relay.md#download-an-administrator-backup)
contains organization signing authority. Keep the recovery key separate
from the file and store the organization master key offline. The browser
receives the encrypted file, and the administrator's terminal displays
its fresh recovery key. Offline verification checks the file using that
key. [Guided recovery](hosted-relay.md#restore-an-administrator-backup)
checks the live signed directory against the snapshot and the minimum
revision supplied by the operator. Pending invitation denials are separate
relay records. Recovery relies on the relay to report them accurately.
Restoring a pending invitation grants no membership without administrator
approval. A dishonest relay can withhold
changes the operator has yet to verify. The operator must independently
confirm the organization fingerprint and retire the old administrator
and any separate refresh signer before activation. Two live copies can
fork the directory history.

## Operating checklist

- Keep the master key offline. Protect the [administrator and refresh
  signer](hosted-relay.md#who-holds-what) separately from the relay.
  Use private state directories, one per instance. Never clone active
  state or restore an old snapshot over it. Rollback can reuse keys.
- For a lost device, [revoke the exact instance ID](hosted-relay.md#renew-or-revoke)
  and confirm publication. Retire the entire identity if all its
  instances must lose access. Investigate any exposed plaintext separately.
- Treat inbound instructions and attachments as untrusted. Validate
  expected senders and schemas, check the requested commit independently,
  and require appropriate authorization before running commands, granting
  access or sharing content with another service.
- Deduplicate [inbox output](local-handoff.md#inbox-recovery) before
  performing side effects. A crash can repeat a record. Multiple
  instances can legitimately receive the same task.

The [AI-assisted cryptographic review](cryptographic-review.md) examined
the wire format at an earlier commit. The [browser key custody review](browser-key-custody.md)
covers the hosted profile. Neither is a full product security audit.

For the proposed independent authority and its release gates, see the
[maintenance security design](maintenance-authority.md).
