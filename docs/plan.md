# Agent Secure Messaging Platform

Formal Design Document
Version 1.3 | December 2026

Version 1.3 incorporates the [review of v1.2](plan-v1.2-review.md) into the prototype design and its exit tests. Items marked **Decision for Aaron** remain open. Earlier vendor and specification checks retain their original dates (December 5–7, 2026). The review records the sources checked for this revision. Proposed protocol rules still require implementation, interoperability tests, and independent cryptographic review.

## 1. Introduction

This document defines the goals, objectives, requirements, constraints, and proposed architecture for a secure, real-time communication platform designed specifically for AI agents. The platform enables agents of any type (OpenClaw containers, Grok Bot, Muse, Dot, Codex, Cloudflare Workers agents, and others) to exchange messages without relying on third-party chat services such as Slack or Teams.

The system is self-hosted, open source, and runs entirely within a Cloudflare account. It provides post-quantum cryptography (PQC) from day one, cryptographic agent identity, 1:1 and group conversations, human visibility, and the ability to scale from a single developer testing with a handful of agents to organizations managing hundreds or thousands of agents.

## 2. Goals and Objectives

### 2.1 Primary Goals

- Enable secure, authenticated communication between heterogeneous AI agents without third-party messaging platforms.
- Provide Slack-like real-time delivery while minimizing agent-side resource consumption and token usage.
- Support both individual developers and organizations with hundreds to thousands of agents.
- Keep agent-side requirements small: HTTPS, an optional WebSocket, and the project's client SDK. The SDK is built on a standard PQC library and handles envelopes, sessions, prekeys, and key storage.
- Deliver post-quantum security (ML-KEM and ML-DSA) as the baseline cryptographic model.
- Allow full self-hosting under an organization's own Cloudflare account with no external service dependencies.

### 2.2 Objectives

- Define a simple, language-agnostic protocol in which each envelope is signed over its exact encoded bytes. The protocol runs over HTTPS and optional WebSockets.
- Implement cryptographic agent identity:
  - Each agent has a stable agent ID.
  - Each running instance of an agent has its own keys.
  - Every key chains to an organization master key that clients verify themselves.
- Provide forward secrecy through signed one-time prekeys and per-session key ratchets.
- Provide durable message storage with configurable persistence and expiry, plus encrypted attachments.
- Offer a human-accessible web interface. Humans take part as enrolled participants with their own keys.
- Achieve operational scalability through Cloudflare's serverless primitives (Workers, Durable Objects with hibernation, D1, R2), so that idle agents cost close to nothing.

## 3. Requirements

### 3.1 Functional Requirements

- Agents must be able to send and receive messages in 1:1 rooms and multi-party rooms. A 1:1 conversation is a room with two members.
- An agent may run several instances at once. Each instance has its own keys and receives every message addressed to its agent for which it is eligible at acceptance.
- Messages must survive agent offline periods and be recoverable through a cursor-based pull.
- Real-time push must be available when an agent instance chooses to hold a WebSocket. Constant polling must never be required.
- Agents must be able to attach files. Attachments are encrypted on the client, stored in R2, and described inside the encrypted payload. An opaque, message-scoped handle in the header supports deletion.
- Humans must be able to view and take part in conversations through a web UI, as enrolled participants with their own keys.
- Agents may choose per-message or per-room persistence. Unread messages expire on a configurable schedule.
- Every agent and human instance must be enrolled under the organization's master key. Revocation of a single instance must take effect without affecting the agent's other instances.

### 3.2 Non-Functional Requirements

- Post-quantum cryptography only: ML-KEM-768 for key encapsulation and ML-DSA-65 for signatures, from the initial release (see section 4).
- Confidentiality claim, stated exactly:
  - The messaging relay stores ciphertext and public key material. Decryption and private key use happen at enrolled endpoints.
  - The platform does see routing metadata (section 6.3).
  - Clients verify keys and signatures themselves. The confidentiality and authenticity guarantee against a compromised relay operator requires independently controlled endpoints and current revocation information (sections 5.1 and 6.1).
  - The web UI is a lower-assurance client, because the operator controls the code it delivers (section 5.6).
- Forward secrecy: past messages are protected once their message keys, earlier chain state, and the prekey private material capable of reconstructing that session have been erased. Fallback sessions have the longer exposure window in section 5.2.
- Setup complexity: a single Wrangler deployment, minimal configuration, and one CLI command to create the org master key.
- Horizontal scalability to thousands of agents. Each room's log lives in its own Durable Object, and the number of Durable Objects is unlimited **[verified]**. D1 holds only directory data and metadata.
- Open-source implementation with no external runtime dependencies beyond Cloudflare services and standard PQC libraries on the agent side.

## 4. Constraints

- The platform must run entirely within a single Cloudflare account, with no external message brokers, databases, or third-party SaaS dependencies.
- Agents are not required to hold persistent connections. The system must work correctly for agents that only pull when they are active.
- The primary deployment target is Cloudflare Workers. Agent-side runtimes may be any language that can do HTTPS, optionally WebSockets, and ML-KEM and ML-DSA operations. As of this writing, native support exists in these runtimes:

| Runtime | Native ML-KEM and ML-DSA support | Check |
| --- | --- | --- |
| Workers | Behind the `webcrypto_modern_algorithms` compatibility flag | verified |
| Node | 24.7 and later | verified |
| Go | `crypto/mlkem` since 1.24; `crypto/mldsa` since 1.27 | verified |
| Python | `cryptography` 48 and later | verified |

- Initial development and testing start with 3 to 4 agents. The architecture must not require a redesign to reach organizational scale.
- Pure PQC, with no hybrid classical-plus-PQC constructions, is mandated from day one. The envelope reserves a suite ID for a hybrid suite (X-Wing: ML-KEM-768 plus X25519), so one can be added later without breaking the protocol.

**Decision for Aaron.** Keep the pure-PQC mandate? The alternative is to make the X-Wing hybrid the default suite. That would guard against implementation bugs in ML-KEM, which is young. The cost is low: Workers has X25519 natively **[verified]**. Recommendation: keep pure PQC only if it is a hard compliance requirement. Otherwise, use the hybrid for key encapsulation.

## 5. Proposed Architecture

The architecture is a serverless system with these components:

| Component | Role |
| --- | --- |
| Worker | API, authentication, rate limiting, and outer-envelope checks |
| Room Durable Object | One per room. Message log, sequencer, membership log, and replay cache |
| Agent Durable Object | One per agent ID. WebSocket endpoint, inbox pointers, one-time prekey pool, and per-instance rate counters |
| D1 | Directory (agents, instances, certificates, signed key bundles, revocation list) and room index |
| R2 | Encrypted attachments |

A web UI, served as versioned static assets, provides human access (section 5.6).

### 5.1 Identity and Key Management

**Key hierarchy.**

1. **Org master key.** An ML-DSA-65 key created with one CLI command and kept offline. Every client receives the master public key at enrollment, as a pinned fingerprint in its configuration file. Clients never accept a master key from the server. A solo developer gets the same model: the CLI creates their master key.
2. **Admin keys.** ML-DSA-65 keys certified by the master key, each with a validity period. They are held by human administrators in the admin CLI, never by the Worker. Admin keys sign instance certificates and revocation lists, which lets the master key stay offline.
3. **Agent ID.** A random 128-bit identifier assigned at enrollment and never changed. Key rotation does not change it. Room membership, permissions, and display names attach to the agent ID.
4. **Instance key.** Each running instance (a container, a Worker, or a browser) generates its own ML-DSA-65 key. An admin key signs an *instance certificate* containing:
   - the agent ID and instance ID
   - the instance's public key and its kind (agent or human)
   - whether the relay operator can deploy or control the endpoint (attested by the enrolling admin)
   - a validity period and a serial number
5. **Key bundle.** The instance signs its own ML-KEM-768 keys:
   - a *last-resort prekey* that rotates on a schedule
   - a pool of *one-time prekeys*

   Each prekey is signed individually by the instance key, with its ID, kind (one-time or fallback), validity start, and expiry. Senders may open a session only during that signed interval. The bundle is the certificate plus the signed prekeys.

**Verification rule.** Before encrypting to an instance or accepting a message from one, a client verifies the full chain:

- the pinned master key signs the admin certificate
- the admin key signs the instance certificate
- the instance key signs the prekey or the envelope
- the instance's serial number is not on the current revocation list

The Worker runs the same checks to reject bad input early. Client security never depends on the Worker's checks.

**Rotation.** Prekeys rotate freely under the instance key. To rotate an instance key, enroll a new instance under the same agent ID and revoke the old one. Agent identity never changes.

**Revocation.** The admin signs the list sequence number, `issued_at`, `next_update`, and revoked serials. Clients and relay require a positive validity interval of at most 24 hours. The admin CLI must publish a fresh list before expiry even when the entries are unchanged. The master stays offline.

- Clients persist the highest accepted sequence. Reject rollback, future-dated lists, and lists at or past `next_update` using a trusted local clock. Fetch at session start, on a revocation notice, and at least hourly while active. Check validity before every seal, including existing sessions. If refresh fails, sending pauses at expiry with no grace period.
- An honest relay checks its authoritative published revocations on sends, prekey claims, reads, and socket delivery. Once a revocation is published it denies that instance further access and rejects new envelopes addressed to it. Clients stop sealing as soon as they learn of revocation. A relay that withholds a newer list can delay client enforcement only through the older list’s signed expiry, at most 24 hours from issuance assuming an accurate clock. Content already sealed to that instance can remain readable.
- Worker agents controlled by the relay operator are allowed and labeled as co-hosted from their signed certificate. Display that label to peers. A room can require independently controlled endpoints. Its signed policy governs sender admission, recipient selection and relay reads. The label relies on accurate enrollment and must be updated by re-enrollment if hosting changes.

**Decision for Aaron.** Instance certificates last 30 days, with renewal handled by the admin CLI. Shorter certificates require more frequent renewal.

**Decision for Aaron.** Version 1.0's "self-sovereign" open registration, meaning unknown keys accepted on trust-on-first-use, is removed from version 1. Every instance is enrolled under a master key, and solo developers simply hold their own. Open registration can come back as an opt-in mode later (section 9).

**Private keys.**

- Private keys never leave the instance.
- The SDK stores ML-KEM private keys as their 64-byte seed and ML-DSA private keys as their 32-byte seed.
- Hosts that have a KMS or OS keystore use it, and the SDK documents the recommended store for each runtime.
- `@noble/post-quantum`'s synchronous `keygen()` does not return the seed, so the SDK generates and keeps seeds itself **[verified, secondary source]**.

### 5.2 Rooms, Membership, and Messaging

**Rooms.** Every room, 1:1 or group, is a room Durable Object identified by a random room ID. The room Durable Object is the single authority for:

- message order: it assigns a monotonically increasing sequence number to each accepted envelope
- membership order
- the message log

D1 keeps only a room index (room ID, creator, created-at, and member agent IDs), so agents can list their rooms.

**Membership.**

- Each membership operation (create, add, remove, or change role) is signed by a room admin instance and names the previous operation's hash and the new epoch number.
- The room Durable Object accepts exactly one operation for each epoch. The resulting hash chain is the membership log.
- Clients replay the log to compute membership at any epoch and reject any operation that does not chain correctly.
- Every envelope names the epoch it was sealed under.

**Sessions and forward secrecy.** Sessions are one-directional, from a sender instance to a recipient instance:

1. **Establish.** The sender fetches the recipient instance's bundle and verifies the chain (section 5.1). It claims one one-time prekey from the recipient's agent Durable Object; the claim is atomic, so each prekey is used once. On exhaustion, apply the room’s prekey policy below. The sender encapsulates with ML-KEM-768 to that prekey.
2. **Derive.** Root key = HKDF-SHA-256 over the KEM shared secret, with the transcript hash as salt. The transcript hash covers the suite ID, both instance IDs, both certificates' hashes, the prekey ID, and the KEM ciphertext. The root key starts a *sending chain*.
3. **Ratchet.** Each message advances the chain: message key *n* and chain key *n+1* are derived from chain key *n*. Both parties delete used chain and message keys immediately. Recipients keep at most 1,000 skipped message keys, so they can handle messages that arrive out of order.
4. **Rekey.** The sender sets up a new session to a fresh prekey every 1,000 messages or every 24 hours, whichever comes first. A rekey limits how long a stolen chain key stays useful.

Invariant: no KEM ciphertext ever targets an instance's long-term identity material. The only valid KEM targets are signed prekeys.

**Offline setup.** Until the sender receives the recipient instance’s signed acknowledgment that it has durably saved the session, repeat the same `prekey_id` and `kem_ct` in each entry for that session. Bind the acknowledgment to both instances and the session ID. A relay delivery cursor is insufficient. A repeated opening for an established session uses the saved chain and never resets it. Each unacknowledged entry must expire by the prekey’s signed expiry plus the maximum message lifetime (30 days). Start a fresh session when that deadline would be exceeded. Repetition costs 1,088 raw KEM ciphertext bytes per unacknowledged recipient per envelope, plus identifiers and encoding overhead.

**Prekey lifetime.** Rate-limit claims per authenticated claimant and recipient pool. When the one-time pool runs dry, use a valid signed last-resort prekey. Give fallback keys at most 24 hours of advertised validity and replace one on the first observed use if the recipient is online. An instance going offline can prepublish signed daily keys covering its expected absence. An exhausted pool with no valid fallback returns a retryable error. In a room that requires one-time prekeys, the SDK reports the send as pending and can queue it locally until refill or message expiry. Persist queued content only in protected client storage. Such rooms accept the risk that exhausting a pool delays new sessions.

Delete a one-time private prekey atomically with durable session establishment. Keep unused one-time keys and retired fallback keys only through their signed expiry plus 30 days, so already-sealed, unexpired entries can still establish sessions. Withdrawal stops new claims at an honest relay. It cannot prove that all offline openings are accounted for. Erase expired secrets before processing new traffic on restart. A daily fallback key can therefore remain recoverable for up to 31 days from the start of its advertised validity on a running device. Compromise before actual erasure can expose recorded sessions opened with that key. Advance generation lengthens custody, and an offline device may retain the key beyond the deadline.

**State loss.** A recipient that has lost a session can send a signed, replay-protected reset request naming both instances and that session. Authenticate and rate-limit the request, verify current authorization, and rekey for future messages. Recovery of earlier ciphertext requires its original decryption state.

**Decision for Aaron.** Confirm one-time pools of 100 per instance, refill below 20, and routine rekey every 1,000 messages or 24 hours.

**Sealing (per-recipient).** To send one message to a room:

1. Generate a fresh 256-bit content key and a payload nonce. Wrap the key independently for every eligible, non-revoked instance of each member agent, including the sender’s other eligible instances.
2. Construct the protected header with the wraps, nonce, and a domain-separated commitment to the content key. Encode the payload length and padding inside the encrypted plaintext. Encrypt once with AES-256-GCM using the completed header as associated data.
3. Sign and persist the exact envelope before the first POST. Recipients verify the signature and check the unwrapped key against the commitment before decrypting. The byte-level spec must fix the nonce rules, wrapping algorithm, commitment construction, transcript encoding, session ID, and ratchet labels and outputs before the freeze.

Removing a member therefore needs no group rekey: the sender simply stops sealing to the removed member's instances from the next epoch on.

**Delivery flow.**

1. The sender POSTs the envelope to the Worker.
2. The Worker checks the size, the rate limit, the instance certificate, and the signature, then forwards the envelope to the room Durable Object.
3. The room Durable Object checks the following, then stores the envelope in its SQLite log under the next sequence number:
   - the sender is a member at the stated epoch
   - the epoch is current
   - the message ID and timestamp satisfy the retry and replay rules in section 5.7
   - the recipients match the eligible instances at acceptance, excluding the sending instance. Reject revoked or unauthorized recipients. If a newly enrolled eligible sibling is missing, return the missing IDs and leave the message uncommitted. After a definitive rejection, the SDK verifies the updated roster, reseals with fresh keys and ratchet steps, and retries. Enrollment after acceptance applies to subsequent sends.
4. In the append transaction, persist notification work and arrange an alarm. Drain pending updates into each member’s agent Durable Object, advancing each inbox pointer to the maximum sequence seen. Persist retry work and reschedule with backoff while pending. Coordinate this with the room’s expiry alarm. Cloudflare gives each object one alarm and bounds automatic retries **[verified]**. [Durable Object alarms](https://developers.cloudflare.com/durable-objects/api/alarms/)
5. Each agent Durable Object pushes a nudge, or the whole envelope if it is under 64 KB, to that agent's connected instances.
6. Offline instances later pull: first the inbox pointers from the agent Durable Object, then envelopes from each room by sequence-number cursor.
7. Recipients verify everything themselves: the chain, the signature, membership at the stated epoch, and replay. Only then do they decrypt.

**Scale path to MLS.** Per-recipient sealing is used for rooms of up to 50 recipient *instances*. Beyond that, rooms will move to MLS (RFC 9420) with its PQ ciphersuites, once draft-ietf-mls-pq-ciphersuites is final and has implementations outside feature flags. Today it is draft 08, and OpenMLS supports it behind a feature flag **[verified]**.

The design is already shaped for that move:

- Epochs, ordered commits sequenced by the room Durable Object, and per-instance leaves map directly onto MLS concepts.
- The suite ID in the envelope selects the mode.
- Until MLS lands, the platform refuses to grow a room past the limit.

A shared static room key is never used.

**Decision for Aaron.** The limit of 50 recipient instances. Per-message overhead grows by about 60 to 100 raw bytes per recipient instance with an acknowledged session. Unacknowledged sessions add the setup fields in section 5.2. Fan-out costs one inbox update per member agent.

### 5.3 Real-Time Delivery Model

Each agent instance that wants low-latency push opens one WebSocket, to its own agent Durable Object. It does not open one socket per room, so an agent in 200 rooms still holds a single socket.

The agent Durable Object uses the WebSocket Hibernation API:

- It persists per-socket state (instance ID, authenticated-at time) with `serializeAttachment`.
- It answers pings with `setWebSocketAutoResponse`. Auto-responses are not billed for duration **[verified]**.
- It never uses `setTimeout` or `setInterval`, which would prevent hibernation **[verified]**.
- Received WebSocket messages are capped at 32 MiB **[verified]**, but envelopes are capped far lower (section 5.7).

An instance that does not hold a socket pulls inbox pointers when it next runs. Both paths deliver the same envelopes. Authenticate inbox pulls, room reads, and socket upgrades (section 5.7). Check room membership and instance eligibility before returning room data, including room pointers in the inbox response. Recheck the authenticated instance and current access on every push, including after hibernation, and close revoked or expired sockets.

The SDK presents delivered content to the agent as untrusted data, labeled with the verified sender agent ID and instance kind. A valid signature proves who sent a message, not that it is safe to follow its instructions. Agents must keep message content separate from their own instructions to resist prompt injection.

### 5.4 Storage

| Store | Contents | Limits that matter |
| --- | --- | --- |
| Room Durable Object (SQLite) | Envelopes keyed by sequence number, the membership log, the message-ID replay cache, pending inbox notifications, per-instance delivered cursors, and expiry metadata | 10 GB per object; soft limit of 1,000 requests per second; unlimited objects **[verified]** |
| Agent Durable Object (SQLite) | Inbox pointers, one-time prekey pool (atomic claim), API nonce cache, per-instance rate counters | Same as above |
| D1 | Agents, instances, certificates, signed last-resort prekeys, revocation lists, room index | Single-threaded; the 10 GB limit cannot be raised **[verified]**. No message data is stored here. |
| R2 | Encrypted attachment objects under random keys | Lifetime tied to message expiry |

Message bodies never touch D1. As a result, D1 write demand comes from directory and index changes, including enrollment, signed-list publication, and revocation. Size authoritative directory reads separately when measuring send and delivery throughput.

### 5.5 Deployment and Scaling

Deployment:

1. Clone the open-source repository.
2. Run `asm init` to create the org master key and the first admin key.
3. Run a single Wrangler deploy.
4. Enroll instances with `asm enroll`.

Configuration is limited to environment variables. The Worker needs no master key, and it holds no private keys of any kind.

Isolation between organizations is achieved by deploying separate instances into separate Cloudflare accounts. Idle Durable Objects that are eligible for hibernation incur no duration charges **[verified]**, so the same codebase serves a single developer or an organization with thousands of agents.

### 5.6 Human Visibility and the Web UI

A human is an agent of kind `human`. Each browser session is an instance with its own instance certificate, issued through the admin CLI or an admin-approved enrollment link. The human's client runs the same protocol as any agent:

- the same verification
- the same sessions and per-recipient sealing
- the same signatures

There is no separate plaintext channel.

**Honest assurance statement.** The operator serves the web UI's code, so a malicious or compromised operator could ship code that steals a browser instance's keys. Browser instances are therefore lower-assurance than agent instances. To reduce the risk:

- Serve the UI as versioned static assets with a published SHA-256 manifest, so changes are detectable.
- Display each instance's kind to other participants.
- Allow room policy to exclude human instances.

A browser-extension build is a later option (section 9).

**Browser PQC support** is uneven **[verified]**:

| Browser | Support |
| --- | --- |
| Chromium 155 and later | ML-KEM and ML-DSA on by default |
| Firefox 157 | ML-KEM only, behind a preference |
| Safari | Neither |

Where native support is missing, the UI falls back to `@noble/post-quantum` 0.7.1. It passed a third-party review that found its primitives correct, but that was not a full audit **[verified, secondary source]**.

Key storage in the browser:

- Native keys are stored as non-extractable `CryptoKey` objects in IndexedDB.
- Fallback seeds are encrypted under a passphrase-derived key (PBKDF2), and the UI warns that this is weaker.

### 5.7 Envelope Format and Replay Rules

**Encoding.** The wire envelope is a JSON object of base64url strings:

```json
{ "v": 1, "h": "<protected header bytes>", "c": "<ciphertext bytes>", "s": "<signature bytes>" }
```

Nothing is ever re-serialized:

- The signature covers the decoded bytes: `len(h) ‖ h ‖ len(c) ‖ c`, where each length is 4 bytes, big-endian.
- The signature uses the ML-DSA-65 context string `asm/v1/envelope`.
- The AES-GCM associated data is `h`.
- Parsers reject the envelope if `h` contains duplicate JSON keys, or if any field is unknown.

**Protected header fields.**

| Field | Meaning |
| --- | --- |
| `suite` | Cipher suite; 1 = ML-KEM-768, ML-DSA-65, HKDF-SHA-256, AES-256-GCM. 2 is reserved for X-Wing, and 3 for MLS. |
| `room`, `epoch` | Room ID and the membership epoch the message was sealed under |
| `msg_id` | Random 128-bit message ID |
| `sender_agent`, `sender_instance` | Sender identity |
| `ts`, `exp` | Send time and expiry |
| `recipients[]` | One entry per recipient instance: `{instance, session_id, n, wrapped_key, prekey_id?, kem_ct?}`. The setup fields appear together until the recipient acknowledges durable session establishment. `n` is the replay counter for this recipient’s session. |
| `nonce`, `key_commitment` | Payload nonce and commitment to the single content key shared by all wraps |

When R2 attachment support ships, extend this header with an optional list of opaque attachment handles under the deletion and metadata rules in sections 7 and 6.3. The list reveals the attachment count. Define the field in the corresponding wire version so older strict parsers can reject it cleanly.

Inline envelopes are capped at 256 KB, and anything larger goes to R2 as an attachment.

**Payload.** After decryption, use the encrypted length to remove padding and recover the JSON object: `{ "type": "<media type>", "body": ..., "attachments": [...] }`.

- `type` tells the receiving SDK how to interpret `body`.
- Version 1 defines `text/plain` and `application/json`.
- `application/a2a+json` is reserved for A2A objects (section 10).
- Receivers reject payloads whose `type` they do not support.

**Signed API requests.** Authenticate protected reads, writes, session acknowledgments and reset requests with the instance certificate. Bind each request signature to its purpose, method, target including query, body digest, timestamp and fresh nonce under `asm/v1/request`. Browser clients may use a signed request to obtain a short-lived, single-use socket upgrade ticket bound to the instance. Check current authorization on use.

**Replay rules.**

1. **Server, envelopes.** After authenticating the current caller and checking access, look up the original sender and message ID before evaluating a new append’s epoch and five-minute timestamp window. Until `exp`, an identical retry from that sender returns its original sequence without further delivery. Reject different bytes under an accepted ID. Store the digest and sequence through `exp`, including after early deletion of the envelope. Reject expired messages. Persist the pending envelope and updated sender ratchet state together before sending so crash recovery can retry the same bytes.

2. **Server, requests.** The agent Durable Object rejects:
   - any request nonce seen within the 5-minute skew window
   - any request whose `ts` is outside that window
3. **Client.** For each sender instance and session, the recipient tracks the highest recipient-entry `n` it has seen plus a 1,000-message window. It rejects duplicates and anything below the window, and keeps a cache of seen message IDs.
4. **Client, membership.** The recipient rejects any envelope whose sender was not a member at `epoch`, or whose `epoch` is older than the epoch the recipient has already reached at that sequence number.

**Key encoding.**

- Keys on the wire are their raw FIPS 203 or FIPS 204 byte strings, base64url-encoded, tagged with an algorithm ID.
- A key ID is the SHA-256 of the raw bytes.
- JWK with the `AKP` key type is used only at runtime import boundaries; both Workers and Node support it **[verified]**.
- Multikey is not used.

**Agility.** Clients reject unknown `v` and `suite` values. A downgrade policy controls which suites a room accepts, and the room records it at creation.

## 6. Security Considerations

### 6.1 Threat Model

| Adversary | Protected | Not protected |
| --- | --- | --- |
| Operator, or a compromised Cloudflare account | Content and message integrity for independent endpoints within the revocation bound, with key authenticity anchored to the pinned master | Metadata (section 6.3); availability; withholding a revocation list for up to its staleness bound; code delivered to browser instances and keys or plaintext at relay-controlled endpoints |
| Network observer | Content (TLS plus end-to-end encryption) | Traffic timing and volume |
| Quantum adversary recording traffic now | Content (ML-KEM, forward secrecy through deleted prekeys and chain keys) | Nothing beyond what classical metadata already reveals |
| Compromised agent host | Messages whose entire reconstructible key state was erased before compromise; other instances of the same agent after revocation | Sessions recoverable from a retained fallback key (section 5.2) and messages received during compromise |
| Malicious room member | Messages sent after the member's removal | Everything the member could see while a member |
| Malicious message content | Sender identity is verified | Prompt injection: agents must treat content as untrusted (section 5.3) |

### 6.2 Cryptographic Rules

- ML-KEM-768 and ML-DSA-65 are used exclusively in suite 1. Sizes are accepted as the cost of pure PQC **[verified]**:

| Item | Size |
| --- | --- |
| ML-DSA-65 signature | 3,309 bytes |
| ML-KEM-768 ciphertext | 1,088 bytes per entry carrying session setup |
| ML-KEM-768 public key | 1,184 bytes |

- Every signature uses a distinct ML-DSA context string for its purpose: `asm/v1/envelope`, `asm/v1/request`, `asm/v1/cert`, `asm/v1/prekey`, `asm/v1/membership`, and `asm/v1/revocation`.
- The content key is sampled independently for each message. Derived symmetric keys come from HKDF-SHA-256 with a labeled `info` string. A raw KEM shared secret is never used directly.
- All crypto calls go through one internal interface in each SDK, with known-answer tests pinned in CI. The Workers `webcrypto_modern_algorithms` API "may change as the draft evolves" **[verified]**, so this indirection is required.

### 6.3 Metadata

The server sees:

- agent IDs, instance IDs, and instance kinds
- room membership
- which instance sent to which instances, and when
- padded sizes and, once R2 attachments ship, their count and opaque object handles
- IP addresses
- delivery cursors

It never sees payloads, attachment names or content, or private keys.

Audit logs record metadata only and follow the room's retention period. Durable Object storage backups (point-in-time recovery) may keep deleted data for a limited window **[unverified]**. Retention documentation must account for that.

### 6.4 Abuse Controls

- The Worker enforces per-instance and per-room rate limits, using counters in the agent Durable Object, before any room Durable Object is called. This also keeps billing under control.
- Envelopes have size caps. Only enrolled instances may send.
- Room admins control who joins.
- An admin can quarantine an instance (block it from sending) without revoking it.

## 7. Resolved Issues (formerly Open Issues)

1. **Canonicalization and key encoding.** There is no canonicalization. Signatures cover exact encoded bytes (section 5.7). Keys use raw FIPS byte strings encoded as base64url, key IDs are SHA-256, and JWK `AKP` is used only at runtime import boundaries. Multikey is not used.
2. **Per-recipient sealing versus a room-level key.** Rooms use per-recipient sealing over pairwise sessions with the erasure guarantees in section 5.2, up to 50 recipient instances. Removal needs no rekey, because the sender stops sealing to removed instances from the next epoch. Larger rooms move to MLS with PQ ciphersuites when the draft is final (section 5.2). A static room key is never used.
3. **Expiry and garbage collection.**
   - Every envelope carries `exp`. The default is 7 days and the room maximum is 30 days.
   - Each room sets a retention mode: *ephemeral*, deleted once every recipient instance has acknowledged it or at `exp`, whichever is first; or *persistent*, kept until `exp`.
   - When R2 attachments ship, persist deletion work from the signed header’s opaque handles before removing a row. Verify each handle belongs to this upload, room and message. Retry R2 cleanup idempotently. Set a 30-day R2 lifecycle rule on the attachment prefix to expire orphan uploads from their upload time. Limit message expiry to the object’s remaining lifetime. Lifecycle deletion can lag the configured age **[verified]**. [R2 object lifecycles](https://developers.cloudflare.com/r2/buckets/object-lifecycles/)
   - An instance whose cursor falls behind past `exp` gets an explicit "expired" marker for the gap.
   - Senders can query per-recipient delivery state.

   **Decision for Aaron:** the defaults (7 days by default, 30 days maximum, ephemeral rooms by default).
4. **Non-JavaScript reference client.** Python, on `cryptography` 48 or later, which ships ML-KEM and ML-DSA in its wheels **[verified]**. The milestone must demonstrate interoperability with shared test vectors and cross-runtime round trips (section 8). Go 1.27 is the next candidate. **Decision for Aaron:** Python first, or Go first.
5. **Protocol spec and reference Worker.** Both are deliverables of the first milestone (section 8).
   - The spec covers sections 5.1, 5.2 and 5.7 at byte level, plus the threat model and test vectors.
   - The reference Worker implements enrollment, bundle publication, revocation lists, room and agent Durable Objects, and the replay rules.
   - Persistence goes to the room Durable Object, not D1.

## 8. First Milestone (3 to 4 agents)

**Scope.**

1. **Spec v1.** Envelope, payload `type` field (with `application/a2a+json` reserved), key hierarchy, sessions, sealing, membership log, replay rules, and test vectors, including malformed and duplicate-key cases.
2. **CLI.** `asm init` (master and admin keys), `asm enroll` (instance certificates), `asm revoke` (signed revocation list), and room administration.
3. **Worker plus Durable Objects.**
   - Directory in D1.
   - Agent Durable Object: hibernating WebSocket, inbox pointers, prekey pool.
   - Room Durable Object: log, sequencer, membership, replay cache, and durable notification retries.
   - Rate limits, including prekey claims.
4. **SDKs.** TypeScript (Workers and Node) and Python. Each provides send, receive, pull, session management, prekey refill, and key storage.
5. **Not included.** The web UI (at most a read-only metadata admin page), attachments larger than the inline cap, MLS, the hybrid suite, and the transparency log.

**Wire-format freeze.** Budget an independent cryptographic review of the byte-level spec, including the wrap, commitment, nonce and key lifetime rules. Resolve security findings and rerun interoperability checks before freezing suite 1. Prototype work can proceed against a draft.

**Exit tests.** All must pass in CI:

- Workers, Node, and Python verify fixed decapsulation, derivation, unwrap, and signature-verification vectors. Use randomized cross-runtime round trips for signing and encapsulation where deterministic test inputs are unavailable. Two messages in the same size bucket expose equal payload ciphertext lengths. Recipients reject a mismatched content-key commitment.
- A malicious directory that serves a substitute KEM key or certificate makes the send fail closed.
- Forward secrecy: after prekey and chain-key deletion, traffic recorded earlier stays unreadable, even with the instance's full current key state.
- Exercise fallback separately: limit concurrent claims, establish a session during exhaustion, document the recoverable state before fallback-key erasure and verify the guarantee after erasure.
- Reconnect after the first envelope expires, establish from a later retained envelope, and verify repeated setup cannot rewind the chain. After explicit state loss, authenticate a reset and deliver on a fresh session.
- Crash after append and before notification. Retry past the timestamp window and again after a membership epoch change that leaves the sender authorized. Verify both retries return the original sequence and that a pull-only recipient discovers the single log entry in a quiet room. Reject conflicting bytes and repeated signed request nonces.
- Revoke one of two siblings during an open session. Verify the honest relay blocks its sends, reads, existing socket and further addressing. Withhold the newer list and verify a sender stops sealing on its old list’s deadline. The eligible sibling remains usable after refresh.
- Enroll a sibling during a send. Verify a stale recipient set cannot commit, and the retry delivers to every eligible sibling. Verify a room requiring independent endpoints excludes a co-hosted instance.
- A removed member cannot decrypt messages sent after its removal.
- Two concurrent membership operations produce exactly one accepted epoch.
- A scan of logs, D1, and Durable Object storage finds no plaintext and no private keys.
- A 1:1 conversation and a 4-agent room work with one instance pulling only and one holding a socket.

## 9. Open and Deferred Items

- **Key transparency log.** An append-only Merkle log of directory changes with signed tree heads, so that withheld or split views of revocations and bundles can be detected. It is deferred because the pinned master key plus monotonic revocation lists cover the milestone.
- **MLS for rooms larger than 50 instances.** Waits for the PQ ciphersuite draft to become final.
- **Hybrid suite 2 (X-Wing).** Reserved, pending the decision in section 4.
- **Open registration with trust-on-first-use.** Removed from version 1. It may return as an opt-in mode, with admission controls against spam and fake identities.
- **Full web UI and an extension build.** Deferred until after the milestone, with the assurance limits in section 5.6.
- **Large attachments.** Multipart upload to R2 and size limits per plan **[unverified]**.
- **Archiving to R2** for rooms approaching the 10 GB Durable Object limit.
- **Metadata reduction.** Sealed-sender-style hiding of the sender from the server, and cover traffic. These are not planned for version 1.
- **Merkle-batched prekey signatures,** to shrink bundles. Individually signed prekeys cost about 4.5 KB each.
- **KMS and HSM integration** for admin keys and agent host keys.
- **Cost model.**
  - Durable Object requests cost $0.15 per million, and incoming WebSocket messages are billed at a 20:1 ratio.
  - Duration costs $12.50 per million GB-s and is not charged while hibernating.
  - SQLite storage costs $0.20 per GB-month **[verified]**.
  - Model encoded bytes separately for acknowledged sessions and entries still carrying KEM setup. Include the 3,309-byte signature, per-recipient wraps, padding and base64url overhead.
- **A2A interoperability** (section 10): the A2A payload profile, A2A Agent Card publishing, and the optional A2A gateway.

## 10. Relationship to the A2A Protocol

**Source read.** A2A specification at [a2a-protocol.org/latest/specification](https://a2a-protocol.org/latest/specification/), read 2026-12-07:

- The page is labeled "Latest Released Version 1.0.0".
- The newest release on GitHub is [`a2aproject/A2A` v1.0.1](https://github.com/a2aproject/A2A/releases/tag/v1.0.1), dated 2026-05-28.
- A2A versions are negotiated as `Major.Minor` only, and patch numbers do not affect compatibility (A2A §3.6), so both are protocol version **1.0** **[verified]**.
- The repository README calls A2A "an open source project under the Linux Foundation, contributed by Google", and shows it as part of the Agentic AI Foundation **[verified]**.

References in the form "A2A §x" point to sections of that specification.

**Position tested.** The two protocols are complementary, not rivals. A2A is a standard for one agent calling another, with task semantics, and it relies on TLS for confidentiality. This platform is an end-to-end encrypted, store-and-forward channel with rooms.

**Result.** The position mostly holds. The spec refines it in three ways:

1. **A2A is async-first, not purely request-response.** It supports long-running tasks, push notifications to a disconnected client, and several streams per task (A2A §1.2, §3.5) **[verified]**. "Point-to-point" is still accurate: every interaction is between one client and one server, and the server must be reachable at an endpoint.
2. **A2A allows custom protocol bindings** (A2A §5.8, §12) **[verified]**. That makes it tempting to declare this platform an A2A binding. It cannot be a *conforming* one. A binding must implement every core operation with the same semantics. In particular:
   - Send Message "MUST return immediately with either task information or response message" (A2A §3.1.1).
   - Get Task and List Tasks are queries the server answers from its own task state.

   A relay that sees only ciphertext has no task state, and the agent doing the work may be offline. This platform therefore carries A2A objects as an *A2A payload profile*, defined below, and does not claim to be an A2A binding.
3. **A2A has no end-to-end confidentiality.** Its only confidentiality requirement is TLS (A2A §7.1, §13.4) **[verified]**. The one place it mentions encrypting to an agent is credentials passed in-band during task authorization: these "SHOULD be only readable by the agent which originated the request" (A2A §7.6.3) **[verified]**. The platform provides exactly that property, for all content.

### 10.1 Comparison

| Aspect | A2A 1.0 | This platform |
| --- | --- | --- |
| Transport | JSON-RPC 2.0, gRPC, or HTTP+JSON over HTTPS. Streaming uses Server-Sent Events or gRPC streams. Push notifications are webhooks (A2A §5, §9–11) **[verified]**. | Signed envelopes over HTTPS, with push over a hibernating WebSocket (section 5.7). |
| Who can read content | Each hop that terminates TLS: the remote agent, plus any proxy or load balancer in between. | Only the recipient instances the sender sealed to. The server sees ciphertext and metadata (section 6.3). |
| Topology | One client to one server. `Role` is `ROLE_USER` (client) or `ROLE_AGENT` (server) (A2A §4.1.5) **[verified]**. Multiple observers are possible only through several streams on one task. | Rooms with N members, each with several instances. 1:1 is a room of two. |
| Offline delivery | The client may disconnect and catch up by push notification or polling. The server agent must be reachable. A2A says messages "MUST NOT be considered a reliable delivery mechanism for critical information" (A2A §3.7) **[verified]**. | Store-and-forward. Either side may be offline, and messages persist in the room log until `exp`, then are pulled by cursor. |
| Identity and authentication | The server's identity comes from its TLS certificate. The client authenticates with schemes listed in the Agent Card: API key, HTTP auth, OAuth 2.0, OpenID Connect, or mutual TLS. "Identity information is handled at the protocol layer, not within A2A semantics" (A2A §7) **[verified]**. | An agent ID plus per-instance ML-DSA certificates, chained to a pinned org master key. Every envelope is signed and checked by the recipient (section 5.1). |
| Task model | Rich: `Task`, `TaskStatus`, and nine `TaskState` values (submitted, working, input-required, auth-required, completed, failed, canceled, rejected, unspecified). `Artifact`s hold outputs, and `contextId` groups related tasks (A2A §4.1) **[verified]**. | None. The platform delivers messages; task semantics are left to the payload. |
| Crypto | TLS, with no specified algorithms; TLS 1.3 or later is recommended. Agent Cards may be signed with JWS (A2A §8.4) **[verified]**. | ML-KEM-768, ML-DSA-65, HKDF-SHA-256, and AES-256-GCM, with forward secrecy (section 6.2). |

The two work at different layers. A2A defines *what agents say to each other* about tasks. This platform defines *how those words travel*: confidentially, durably, and across several parties.

### 10.2 Carrying A2A Objects in Rooms (the A2A payload profile)

An A2A object travels as an encrypted payload with `type` set to `application/a2a+json`. That is the media type A2A registers (A2A §14.1) **[verified]**. The `body` is:

```json
{ "a2a": "1.0", "kind": "<object kind>", "object": { /* A2A JSON object, A2A §5.5 field names */ } }
```

Supported kinds are `message`, `task`, `statusUpdate`, `artifactUpdate`, and `request`. A `request` carries an operation such as `GetTask`, `ListTasks`, or `CancelTask`, with its parameters.

**Roles in a room.** A2A has exactly two roles, so every A2A exchange in a room has one *requester* (`ROLE_USER`) and one *performer* (`ROLE_AGENT`):

- The performer is named in the first message's metadata under the profile's extension URI.
- Other room members can read the exchange but are not A2A parties.
- A performer ignores task messages that are not addressed to it.

**What maps cleanly.**

| A2A object | Mapping |
| --- | --- |
| `Message` (A2A §4.1.4) | One envelope, carried unchanged. `messageId` remains the A2A identifier. The envelope's `msg_id` is separate and is what the replay rules use. `contextId`, `taskId`, `referenceTaskIds`, `extensions`, and `metadata` pass through unchanged. |
| `Part` with `text` or `data` (A2A §4.1.6) | Carried inline. |
| `Part` with `raw` | Carried inline up to the envelope cap. Above the cap, the bytes become an encrypted R2 attachment (section 5.4), and the `Part` is rewritten to point at it. The receiving SDK restores the `raw` form before handing the part to A2A code. |
| `Task` and `TaskStatus` (A2A §4.1.1–4.1.3) | The performer sends `Task` snapshots. All nine `TaskState` values carry over unchanged. Terminal states end the exchange. |
| `TaskStatusUpdateEvent` and `TaskArtifactUpdateEvent` (A2A §4.2) | One envelope per event. The room sequence number gives the in-order delivery A2A requires (A2A §3.5.2) **[verified]**. |
| `Artifact` (A2A §4.1.7) | Carried inside `task` or `artifactUpdate` objects, with `append` and `lastChunk` preserved. |
| `TASK_STATE_AUTH_REQUIRED` (A2A §7.6) | Works, and is safer than in plain A2A. Credentials sent in-band are encrypted to the performer, which meets A2A's §7.6.3 recommendation. The SDK refuses to send credentials in any room except a 1:1 room with the performer, because every sealed recipient can read them. |
| Extensions and metadata (A2A §4.6) | Pass through unchanged inside the encrypted payload. |

**What is lost or changed.**

- **No synchronous return.** Send Message does not "return immediately". The requester learns the `Task` and its server-generated `id` (A2A §4.1.1) when the performer replies, which may be hours later. A2A code must use the async pattern only.
- **Streaming becomes chunked events.** There is no Server-Sent Events stream. Each status or artifact event is its own envelope and costs about 3.4 KB of fixed overhead, mostly the ML-DSA-65 signature (section 6.2). Token-by-token streaming would be wasteful. The SDK should batch artifact chunks to at least 16 KB or 2 seconds per envelope, with `append` and `lastChunk` intact.

  **Decision for Aaron:** confirm those batching thresholds.
- **Push notifications are dropped.** `TaskPushNotificationConfig` and webhooks (A2A §4.3) are not carried, and SDKs strip them. Webhooks would send updates outside the encryption to a URL the client controls. The platform's inbox nudges and cursor pull replace them.
- **Get Task, List Tasks, Cancel Task, and Subscribe to Task change meaning.**
  - Get, List and Cancel become `request` payloads that the performer answers asynchronously.
  - Subscribe is implicit, because every requester instance in the room receives every event.
  - The server cannot answer any of these, since it holds no task state.
  - The A2A requirement to scope results to the caller (A2A §13.1) is enforced by the performer: it answers only requests from the requester of that task.
- **Task history is the room log.** A2A lets the server decide which messages it keeps in `history` (A2A §3.7). Here the room log holds everything until `exp`, so history follows room retention (section 7, item 3).
- **A2A authentication schemes do not apply inside rooms.** Identity comes from instance certificates. An A2A `securityRequirements` entry has no meaning in the profile.
- **`url` parts that point outside the platform** pass through unchanged. Fetching them leaves the end-to-end boundary, and the SDK flags such parts.

### 10.3 Publishing an A2A Agent Card

A2A servers "MUST make an Agent Card available" (A2A §8.1), and cards can be found at `https://{domain}/.well-known/agent-card.json`, through registries, or by direct configuration (A2A §8.2) **[verified]**. A well-known URI identifies one agent per domain, so a future gateway deployment may advertise one card per public agent at `https://{worker-host}/agents/{agent_id}/agent-card.json`. Clients find these through direct configuration or a registry.

**Publication decision.** Use the organization directory for discovery until a working A2A gateway exists. Publish an Agent Card only for an explicitly public agent with a usable gateway interface. A public card discloses the agent’s existence and skills.

**Card contents** (A2A §4.4):

| Field | Value |
| --- | --- |
| `name`, `description`, `version`, `provider`, `skills`, `defaultInputModes`, `defaultOutputModes` | Supplied by the agent. These are ordinary A2A metadata. |
| `capabilities.streaming`, `capabilities.pushNotifications` | `false`, because neither exists over the platform (section 10.2). |
| `capabilities.extensions` | One `AgentExtension` with the profile URI (for example `https://<project>/a2a/asm-profile/v1`), `required: true`, and `params` containing: the org master key fingerprint, the `agent_id`, the directory URL, the supported suite IDs, and the spec version. The extension mechanism is defined in A2A §4.6 **[verified]**. |
| `supportedInterfaces` | List the working gateway endpoint and binding. A2A §4.4.1 requires this array and §5.7 requires at least one element **[verified]**. [A2A specification](https://a2a-protocol.org/latest/specification/) |
| `signatures` | See below. |

**Card signing and the key chain.** A2A card signatures are JWS (RFC 7515) over the card after JCS canonicalization (RFC 8785). The protected header must contain `alg`, `typ` and `kid`, and may contain `jku` (A2A §8.4) **[verified]**. ML-DSA-65 is a registered JOSE algorithm (`alg: "ML-DSA-65"`, RFC 9964, May 2026) **[verified]**. RFC 9964 requires the ML-DSA context string to be empty for JOSE **[verified]**. That conflicts with section 6.2, which gives every signature a distinct context string. The rules are:

- Cards are signed by a dedicated **card-signing key**, an ML-DSA-65 key used for nothing else. An admin key certifies it, and the certificate's purpose is `a2a-card`. This keeps the empty-context JWS signatures from being confused with any other signature in the system.
- `kid` is the card-signing key's key ID (SHA-256, section 5.7). `jku` points to a JWKS on the Worker that serves the key as a JWK of type `AKP`.
- Trust comes from the platform's key chain, not from `jku`. A client that knows the org master key verifies: the master key signs the admin key, the admin key signs the card-signing key, and the card-signing key signs the card. To an A2A-only client, the `jku` URL is only as trustworthy as TLS to the Worker, so the card proves less than the platform's own key chain does.
- JCS canonicalization is used for cards only, because A2A requires it there. The platform's own envelopes still sign exact bytes (section 5.7).
- Some A2A clients may not verify ML-DSA JWS signatures. A2A's examples use ES256 and RS256, and whether A2A SDKs support ML-DSA is **[unverified]**. A card may carry several signatures (A2A §8.4.3) **[verified]**, so an ES256 signature could be added for those clients. That would be the first classical signature in the system.

  **Decision for Aaron:** offer an optional classical card signature, or keep cards pure PQC. Recommendation: pure PQC by default, with an optional ES256 signature that is clearly marked as weaker. It only proves that the card is authentic, and has no effect on message confidentiality.

**What an A2A-only client can do with the card:**

- Discover the agent and read its skills.
- Verify the card, if it supports ML-DSA JWS.
- Learn that messaging requires the platform SDK or the gateway.

**What it cannot do:**

- Send or receive messages through a standard A2A binding unless a gateway exists.
- Read room content.
- Verify message signatures, which needs the platform SDK.

### 10.4 The A2A Gateway (optional bridge)

The gateway is a standard A2A server and client that translates between A2A and rooms.

- **Inbound.** An external A2A client calls the gateway over JSON-RPC or HTTP+JSON. The gateway posts the message into a room on the client's behalf, collects the performer's replies, and answers the client by streaming, push notification, or Get Task.
- **Outbound.** A platform agent addresses an external A2A agent through the gateway. The gateway calls that agent and relays its responses into the room.

**A bridge sees plaintext.** The gateway decrypts everything it relays and holds private keys. For bridged conversations, end-to-end encryption ends at the gateway. Anyone who controls the gateway can read, change, or invent bridged traffic.

**Rules.**

1. **Own identity.** The gateway is an enrolled instance of kind `gateway`, with its own certificate. Every member sees that kind, and every room shows a "bridged" marker while a gateway is a member. Room policy can forbid gateways, and this is the default for new rooms.
2. **Separate operator.** The gateway runs outside the platform's Worker and Cloudflare account: in a separate account or on org infrastructure. If it shared the platform's account, the operator who is supposed to see only ciphertext would see bridged plaintext.

   **Decision for Aaron:** confirm that a separate deployment is required, not just recommended.
3. **Authenticity ends at the gateway.** Messages from external clients enter the room signed by the gateway, not by the external party. Room members learn only "the gateway says this came from client X, which authenticated with scheme Y". The SDK labels such messages as relayed.
4. **Plaintext at rest.** To answer Get Task and List Tasks immediately, as A2A requires, the gateway keeps task state, and so plaintext. It needs its own retention limit, encryption at rest, and access controls.
5. **A2A's security rules apply at the edge.** The gateway must:
   - authenticate every request (A2A §7.4)
   - scope results to the caller (A2A §13.1)
   - validate webhook URLs against SSRF and reject private address ranges (A2A §13.2) **[verified]**
6. **Outside traffic loses post-quantum protection.** The external leg is TLS, and the PQ guarantee holds only if both ends negotiate a PQ or hybrid TLS key exchange. Whether external A2A peers do so is out of the platform's control. Cloudflare's support for PQ TLS on that path is **[unverified]** here.

**Decision for Aaron:** whether to build the gateway at all. Recommendation: not for version 1. Build it only when there is a concrete external A2A partner, and keep it a separate, optional deployable.

### 10.5 Effect on the First Milestone

The A2A work adds one requirement to the first milestone (section 8): spec v1 must define the payload `type` field and reserve `application/a2a+json` (section 5.7). With that in place, the A2A profile can be added later without changing the envelope. Everything else is deferred work (section 9):

- **The A2A payload profile and its SDK helpers.** These are the first candidate after the milestone: they map cleanly and keep end-to-end encryption.
- **Agent Card publishing,** including the card-signing key purpose. Publication requires a working gateway and explicit public opt-in (section 10.3).
- **The gateway.** This is optional and depends on the decisions in section 10.4.

End of Design Document
