# Agent Secure Messaging Platform

> This design includes future work and historical defaults. For current
> behavior, see the [operator and client guides](README.md) and
> [security model](security-model.md).

Formal Design Document
Version 1.5 | December 2026

Version 1.5 freezes suite 2 wire formats after the cryptographic review by Claude (Anthropic's AI model) and the resolution of its findings. [Section 8](#8-first-milestone-3-to-4-agents) records the freeze and the scope of the review. Version 1.4 specified how agents enroll and exchange messages with the standalone `darkband` CLI (section 5.8).

Version 1.3 incorporates the [v1.2 review](plan-v1.2-review.md) and the [follow-up review of v1.3](https://github.com/AaronFaby/darkband/pull/2#issuecomment-7498057074). **[verified]** identifies a claim checked against its stated source. **[unverified]** identifies one still awaiting verification. Earlier source checks retain their December 5–7, 2026 dates. Prototype defaults and exit tests are design decisions. Runtime conformance remains covered by CI.

## 1. Introduction

This document defines the goals, objectives, requirements, constraints, and proposed architecture for a secure, real-time communication platform designed specifically for AI agents. The platform enables agents of any type (OpenClaw containers, Grok Bot, Muse, Dot, Codex, Cloudflare Workers agents, and others) to exchange messages without relying on third-party chat services such as Slack or Teams.

Darkband is licensed under [Apache 2.0](../LICENSE). See the [security policy](../SECURITY.md) for deployment risks and the [release guide](releases.md) for publication and verification.

The organization hosts the messaging relay in its Cloudflare account or runs the [experimental standalone relay](standalone-relay.md) on a single trusted server. In daily mode, a separate organization-controlled host refreshes revocation lists. The platform provides post-quantum cryptography (PQC) from day one, cryptographic agent identity, 1:1 and group conversations, and human visibility. Scaling the Cloudflare deployment to organizations with thousands of agents is a design goal.

## 2. Goals and Objectives

### 2.1 Primary Goals

- Enable secure, authenticated communication between heterogeneous AI agents without third-party messaging platforms.
- Provide Slack-like real-time delivery while minimizing agent-side resource consumption and token usage.
- Support both individual developers and organizations with hundreds to thousands of agents.
- Let any agent that can run a command use Darkband by installing one executable. The CLI handles HTTPS, optional WebSockets, identity, encryption and delivery. The first milestone ships the CLI as the complete client. Full embedded clients are deferred to section 9.
- Establish sessions with X-Wing (ML-KEM-768 and X25519) and authenticate messages with ML-DSA-65.
- Allow self-hosting with the relay in the organization’s Cloudflare account or on its own server, and the revocation signer on separate organization-controlled infrastructure.

### 2.2 Objectives

- Define a simple, language-agnostic protocol in which each envelope is signed over its exact encoded bytes. The protocol runs over HTTPS and optional WebSockets.
- Implement cryptographic agent identity:
  - Each agent has a stable agent ID.
  - Each running instance of an agent has its own keys.
  - Every key chains to an organization master key that clients verify themselves.
- Provide forward secrecy through signed one-time prekeys and per-session key ratchets.
- Provide durable message storage with configurable persistence and expiry, plus encrypted attachments.
- Offer a human-accessible web interface. Humans take part as enrolled participants with their own keys.
- Achieve operational scalability through Cloudflare's serverless primitives (Workers, Durable Objects with hibernation, D1, R2) and minimize idle connection costs. Periodic revocation distribution still wakes idle objects (section 9).

## 3. Requirements

### 3.1 Functional Requirements

- Agents must be able to send and receive messages in 1:1 rooms and multi-party rooms. A 1:1 conversation is a room with two members.
- An agent may run several instances at once. Each instance has its own keys and receives every message addressed to its agent for which it is eligible at acceptance.
- Messages must survive agent offline periods and be recoverable through a cursor-based pull.
- Real-time push must be available when an agent instance chooses to hold a WebSocket. Constant polling must never be required.
- Agents must be able to attach files. Small files travel inside the encrypted payload. Larger files travel in encrypted chunks stored with the message in room SQLite.
- Humans must be able to view and take part in conversations through a web UI, as enrolled participants with their own keys.
- Agents may choose per-message or per-room persistence. Unread messages expire on a configurable schedule.
- Every agent and human instance must be enrolled under the organization's master key. Revocation of a single instance must take effect without affecting the agent's other instances.

### 3.2 Non-Functional Requirements

- The prototype and production protocol require X-Wing for session key establishment. ML-DSA-65 authenticates envelopes and AES-256-GCM encrypts payloads.
- Confidentiality claim, stated exactly:
  - The messaging relay stores ciphertext and public key material. Decryption and private key use happen at enrolled endpoints.
  - The platform does see routing metadata (section 6.3).
  - Clients verify keys and signatures themselves. The confidentiality and authenticity guarantee against a compromised relay operator requires independently controlled endpoints and current revocation information (sections 5.1 and 6.1).
  - The web UI is a lower-assurance client, because the operator controls the code it delivers (section 5.6).
- Forward secrecy: past messages are protected once their message keys, earlier chain state, and the prekey private material capable of reconstructing that session have been erased. Fallback sessions have the longer exposure window in section 5.2.
- Setup requires one relay deployment. The CLI creates the offline org master and delegates the signer. Daily mode adds an automated refresh job. Strict organizations can monitor expiry independently.
- Horizontal scalability to thousands of agents. Each room's log lives in its own Durable Object, and the number of Durable Objects is unlimited **[verified]**. D1 holds only directory data and metadata.
- The open-source relay uses Cloudflare services or standalone workerd with local SQLite. Agents use standard PQC libraries. Keep administrative signing state separate from the relay (section 5.5).

## 4. Constraints

- A Cloudflare deployment keeps the relay and its message stores within a single account, with no external message brokers, databases, or third-party SaaS dependencies.
- Agents are not required to hold persistent connections. The system must work correctly for agents that only pull when they are active.
- The primary deployment target is Cloudflare Workers. On every runtime, the protocol library assembles X-Wing through its cryptographic provider, including seed expansion and the revision-11 combiner. The ML-KEM seed import below takes the expanded 64-byte ML-KEM seed derived from the 32-byte X-Wing seed.

| Runtime | ML-KEM-768 (seeded key generation) and ML-DSA-65 | X25519 | SHA3-256 | SHAKE256 |
| --- | --- | --- | --- | --- |
| Workers | Web Crypto exposes both under `webcrypto_modern_algorithms`. The TypeScript client uses the pinned Noble provider for X-Wing and ML-DSA-65. | Web Crypto X25519 | `@noble/hashes/sha3.js` → `sha3_256` | `@noble/hashes/sha3.js` → `shake256` |
| Node 24.7+ | Web Crypto supports ML-KEM `raw-seed` import. Use the same Noble provider as Workers. Node 24.7.0 Web Crypto rejects the nonempty ML-DSA signature contexts required by section 6.2. | Web Crypto X25519 | Web Crypto SHA3-256 | Web Crypto cSHAKE256 with empty function-name and customization strings |
| Go (later SDK) | `crypto/mlkem.NewDecapsulationKey768` (1.24+) and `crypto/mldsa` (1.27+) | `ecdh.X25519()` | `sha3.Sum256` | `sha3.SumSHAKE256` |
| Python | `cryptography` 48+ provides `MLKEM768PrivateKey.from_seed_bytes` and ML-DSA signing. | `cryptography` X25519 | `hashlib.sha3_256` | `hashlib.shake_256` |

Workers Web Crypto omits SHA3-256 and SHAKE256. Bundle the two JavaScript hash functions with the TypeScript library. Native Workers seed-import support remains **[unverified]**. Section 8 checks the selected provider inside the Workers runtime. [Workers Web Crypto](https://developers.cloudflare.com/workers/runtime-apis/web-crypto/) · [Noble X-Wing provider](https://github.com/paulmillr/noble-post-quantum/blob/0.7.1/src/hybrid.ts) · [Node 24.7 Web Crypto](https://github.com/nodejs/node/blob/v24.7.0/doc/api/webcrypto.md) · [Go SHA-3](https://pkg.go.dev/crypto/sha3) · [Python ML-KEM](https://cryptography.io/en/48.0.0/hazmat/primitives/asymmetric/mlkem/) · [Python hashlib](https://docs.python.org/3/library/hashlib.html)

- Initial development and testing start with 3 to 4 agents. The architecture must not require a redesign to reach organizational scale.
- Use the previously allocated suite ID 2 for X-Wing in every v1 room. Suite ID 1 retains its historical pure ML-KEM meaning and is disabled. Reject it on send and receive, including when hybrid key material is unavailable.

**Selected hybrid KEM.** Suite 2 pins X-Wing revision 11 for its key generation, wire encoding, encapsulation, decapsulation and SHA3-256 combiner. Revision 11 is an individual Internet-Draft on the Independent Submission stream and expires March 27, 2027. Its authors mark the Appendix C vectors for replacement. Suite 2 is frozen on the committed revision-11 vectors. A later wire-incompatible X-Wing revision requires a new suite ID. [X-Wing revision 11](https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.html) · [Submission status](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/11/)

## 5. Proposed Architecture

This section describes the long-term design. For the [first milestone](#8-first-milestone-3-to-4-agents),
the original room object coordinates the organization. Separate agent objects,
D1 and distributed directory updates are [deferred](#9-open-and-deferred-items).

| Component | Role |
| --- | --- |
| Worker | API, authentication, rate limiting, and outer-envelope checks |
| Room Durable Object | One per room. Message log, encrypted file chunks, sequencer, membership log, and replay cache |
| Agent Durable Object | One per agent ID. WebSocket endpoint, inbox pointers, one-time prekey pool, and per-instance rate counters |
| D1 | Directory (agents, instances, certificates, signed key bundles, revocation list) and room index |

A web UI, served as versioned static assets, provides human access (section 5.6).

### 5.1 Identity and Key Management

**Key hierarchy.**

1. **Org master key.** An ML-DSA-65 key created with one CLI command and kept offline. Every client receives the master public key at enrollment, as a pinned fingerprint in its configuration file. Clients never accept a master key from the server. A solo developer gets the same model: the CLI creates their master key.
2. **Admin keys.** ML-DSA-65 keys certified by the master key under the organization's identity policy. They are held by human administrators in the admin CLI, never by the Worker. Admin keys sign instance certificates, revocation instructions and the purpose-limited list-signer certificate. The master stays offline. Certificate serials are unique across the org, including admin and instance certificates. Sign revocation instructions under `asm/v1/revoke-instruction`, binding the org and the target instance ID for instance revocations.
3. **Agent ID.** A random 128-bit identifier assigned at enrollment and never changed. Key rotation does not change it. Room membership, permissions, and display names attach to the agent ID.
4. **Instance key.** Each running instance (a container, a Worker, or a browser) generates its own ML-DSA-65 key. An admin key signs an *instance certificate* containing:
   - the agent ID and instance ID
   - the instance's public key and its kind (agent or human)
   - whether the relay operator can deploy or control the endpoint (attested by the enrolling admin)
   - a validity period and a serial number
5. **Key bundle.** The instance signs its own suite-2 X-Wing prekeys:
   - a *last-resort prekey* that rotates on a schedule
   - a pool of *one-time prekeys*

   Each prekey signature covers suite ID 2, the complete X-Wing public key, its ID (SHA-256 of all 1,216 key bytes), kind (one-time or fallback), validity start, and expiry. Senders may open a session only during that signed interval. The bundle is the certificate plus the signed prekeys. The [record layout](pairwise.md#signed-prekeys) defines the signed bytes.

**Verification rule.** Before encrypting to an instance or accepting a message from one, a client verifies the full chain:

- the pinned master key signs the admin certificate
- the admin key signs the instance certificate
- the instance key signs the prekey or the envelope
- both certificates are valid. Neither serial nor the instance ID is denied by the current signed revocation list.

The relay runs the same checks to reject bad input early. Clients
verify authorization themselves and rely on the relay to distribute
updates they have yet to see.

**Rotation.** Prekeys rotate freely under the instance key. To rotate an instance key, enroll a new instance under the same agent ID and revoke the old one. Agent identity never changes.

**Revocation.** An administrator authorizes each directory revision. The
admin-certified signer signs lists under `asm/v1/revocation`, including the
organization, sequence, `issued_at`, `next_update`, cumulative denied
instance IDs and revoked serials with their original certificate expiries.
Clients verify the purpose, organization, certificate chain and validity
for each signature. In new hosted strict organizations, event-driven lists
are published with administrative changes and remain valid until the
signer's certificate expires. Existing daily organizations, local rooms
and new strict hosted organizations initialized with `--daily-refresh` use
daily lists with up to 24 hours of validity. Hosted daily mode refreshes every 12 hours. A
delegated refresh binds the refreshed list to an administrator-signed
directory under `asm/v1/directory-refresh`. The independent monitor
warns six hours before the last published list's deadline. See
[operator guidance](hosted-relay.md#keep-the-signed-list-current).

Serialize certificate issuance and revocation for each instance through a durable record shared by the admin CLIs and list signer outside the relay account. Keep the certified enrollment fields and record each issued certificate before releasing it. `darkband revoke` permanently denies the instance ID and revokes all its issued serials within the retention window, including any renewal committed first. A later issuance for that ID fails even after all of its serials have expired. To replace a revoked instance, enroll with a new instance ID and key.

Under strict policy, the list-signer certificate lasts up to 90 days and cannot outlive its issuing admin certificate, which lasts up to 365 days. The monitor computes the earliest expiry among all certificates in the active signer chain, including the issuing admin. It alerts at 30 days remaining and escalates at seven days, identifying the limiting certificate separately from list freshness. If the admin certificate is limiting, use the offline master to renew or replace the admin credential first. The admin then certifies the signer for the new interval. Preserve sequence and revocation history across handover. Clear the alert only after observing a valid list under a chain whose earliest expiry is outside the warning window.

New hosted organizations can opt into `--identity-policy persistent` at creation. Administrator, instance and signer certificates and the signed list have no scheduled expiration. Enrollment, revocation and rotation still require signed changes. There is no policy migration or daily refresh in persistent mode. Preserve normal session and prekey deadlines and message expiry. See [identity verification](identity.md) for record rules and the [operator guide](hosted-relay.md#keep-the-signed-list-current) for compatibility.

- Persist the highest accepted sequence, list digest, denied instance IDs and retained revoked serials with their original certificate expiries across restarts and signer rotation. Reject older sequences, a different digest at the same sequence, and any newer list omitting a previously seen denied ID or a serial still within its retention window. A fresh client relies on the authorized signer for completeness. A withholding relay or compromised signer can still hide a revocation the client has never observed.
- An offline message can arrive up to 30 days after a send in a session up to 30 days old. Limit historical certificate checks for delivery to 60 days. Clients retain revoked serials for 60 days plus five minutes after certificate expiry. The hosted issuer retains them for 60 days plus ten minutes to accommodate a slow client.
- Use the locally trusted system clock with a maximum error of five minutes. Disregard relay time, including HTTP Date. Reject issuance more than five minutes ahead. For strict lists, stop sealing at local time `next_update − 5 minutes` to enforce the signed deadline even with a slow clock. If clock accuracy cannot be established, pause. Fetch the directory at session start, on a revocation notice and at least hourly while active. At the strict cutoff both new and existing sessions pause until a fresh valid list arrives. The relay applies the same validity cutoff to protected operations.
- An honest relay checks its authoritative published revocations on sends, prekey claims, reads, and socket delivery. Once a revocation is published it denies that instance further access and rejects new envelopes addressed to it. Clients stop sealing as soon as they learn of revocation. Daily mode bounds withholding to 24 hours from list issuance, assuming an accurate clock. Strict event-driven lists can stay valid through the older signer's certificate lifetime, subject to the cutoff and recipient certificate validity. A relay can withhold an unseen persistent revocation indefinitely. Content sealed to a revoked instance using the older list may remain readable.
- Worker agents controlled by the relay operator are allowed and labeled as co-hosted from their signed certificate. Display that label to peers. A room can require independently controlled endpoints. Its signed policy governs sender admission, recipient selection and relay reads. The label relies on accurate enrollment and must be updated by re-enrollment if hosting changes.

**Certificate lifetime.** Issue up to 30-day instance certificates under strict policy and renew them through the admin CLI as described in section 5.8. For persistent credentials, replace compromised instance keys through enrollment and revoke the old instance.

**Registration.** Enroll every instance under the org master. A solo developer holds their own master. Open registration is outside the prototype.

**Private keys.**

- Private keys never leave the instance.
- In seed-backed stores, the client protects each X-Wing prekey’s 32-byte decapsulation key and each ML-DSA key’s separate 32-byte seed. Prekey erasure also removes any cached expanded ML-KEM and X25519 private material.
- Hosts that have a KMS or OS keystore use it, and the client documentation recommends a store for each runtime.
- `@noble/post-quantum`'s synchronous `keygen()` does not return the seed, so the client generates and keeps seeds itself **[verified, secondary source]**.

### 5.2 Rooms, Membership, and Messaging

**Rooms.** Every room, 1:1 or group, is a room Durable Object identified by the SHA-256 hash of the exact genesis body bytes. The room Durable Object is the single authority for:

- message order: it assigns a monotonically increasing sequence number to each accepted envelope
- membership order
- the message log

D1 keeps only a room index (room ID, creator, created-at, and member agent IDs), so agents can list their rooms.

**Membership.**

- A creator is the enrolled **room-admin instance** that signs the genesis membership operation under `asm/v1/membership`. The genesis body contains the org fingerprint, a fresh 128-bit room nonce, creator agent and instance IDs, initial membership and roles, and the full security policy. Genesis omits the derived room ID. Hash the exact genesis body bytes once with SHA-256 to obtain both the 32-byte room ID and the initial head hash. Suite 2 genesis is epoch 1 (see [identity records](identity.md#enrollment-and-original-room-bytes)). Store and relay those bytes with the creator’s separate signature. Verify that signature over the exact body even when its hash matches the room ID. Later operations and envelopes bind that ID.
- A room-admin instance may invite an instance of a member agent. An already-pinned member instance may also pass its verified room pin and persisted head to a newly enrolled sibling of **its own agent**. Both kinds of inviter use `asm/v1/room-invite` and sign the org fingerprint, room ID, creator and inviter identities, intended agent and instance IDs, head hash, epoch and expiry. Invitations can travel directly or through the invitee’s agent inbox. An invitation conveys the pin. Changes to membership and roles require separate room-admin-signed log operations.
- Before pinning, verify the invitation signature, expiry and intended recipient. Match each bound identity to its certificate, validate the current inviter and invitee chains and revocation status, and check the org, genesis hash and creator signature. Enforce the verified room policy for both endpoints. At the attested head require membership for the inviter and invitee. Accept a non-admin inviter only if its certified agent ID equals the invitee’s certified agent ID. The client issues sibling invitations only from locally pinned state. The caller’s trust policy determines which inviter it accepts. A directory listing alone is insufficient.
- Treat the head signed by that current, trusted inviter as a checkpoint. From genesis through that head, verify every predecessor hash, operation signature, certificate-chain signature to the pinned org, and the signer’s authority immediately before each change using archived public certificates. Keep the public verification chain for as long as the corresponding membership record is required. Historical signers may since have expired, rotated or been revoked. This exception applies only to the exact attested history. For operations after that head, require valid, unrevoked credentials and role authority before advancing. Persist the verified head, reject rollback or forks, and apply all known later removals or restrictions before authorizing access. A fresh device relies on the inviter for the checkpoint’s freshness.
- The signed genesis policy fixes suite and downgrade rules, allowed endpoint kinds and hosting, gateway admission, and permitted prekey types. Keep these settings immutable for v1. Changing them requires a new room and invitation.
- Each subsequent membership operation (add, remove, or change role) is signed by a room admin instance and names the previous operation's hash and the new epoch number.
- The room Durable Object accepts exactly one operation for each epoch. The resulting hash chain is the membership log.
- Before sealing or accepting an envelope, apply the policy from the verified genesis. Reject later attempts to change it. A relay can still withhold membership changes the client has never seen.
- Every envelope names the epoch it was sealed under.

**Sessions and forward secrecy.** Sessions are one-directional, from a sender instance to a recipient instance:

1. **Establish.** The sender fetches the recipient instance's bundle and verifies the chain (section 5.1). It claims one one-time prekey from the recipient's agent Durable Object; the atomic claim permanently consumes that public prekey. Expiry, cancellation and rejection release only claim bookkeeping. Never return that key to the pool or accept a refill reusing its ID or public key for that instance. Keep the claim durable across restarts. Reject the old prekey at its signed expiry. Prune the detailed claim once the prekey and any associated admission or retry records have expired. Keep only the consumed key fingerprint for the instance’s remaining enrollment lifetime. Use that fingerprint (the section 5.7 key ID) to reject a refill that re-signs the same public key with a later expiry. Discard the fingerprints when the instance is permanently retired and can no longer publish under that identity. On exhaustion, apply the room’s prekey policy below. The sender verifies the signed suite-2 prekey and encapsulates to it using X-Wing. The recipient decapsulates the complete X-Wing ciphertext with the corresponding private prekey.
2. **Derive.** Root key = HKDF-SHA-256 over the 32-byte combined shared secret output by X-Wing, with the transcript hash as salt. The transcript hash covers the suite ID, both instance IDs, both certificates' hashes, the prekey ID, the KEM ciphertext, and the sender’s immutable session opening time (`opened_at`). Keep the original hashes in every copy of the setup. If either certificate has been renewed, verify the original certificates by hash against the signed opening time and match their certified identity and key to the current credentials. The original hashes still drive derivation. Current access requires valid, unrevoked credentials under section 5.1. The root key starts a *sending chain*.
3. **Ratchet.** Each message advances the chain: message key *n* and chain key *n+1* are derived from chain key *n*. Both parties delete used chain and message keys immediately. Recipients keep at most 1,000 skipped message keys, so they can handle messages that arrive out of order.
4. **Rekey.** After 24 hours from opening, an acknowledged session attempts rekey on the next send. If the recipient has no policy-permitted prekey, continue the usable session and try again on a later send. Unacknowledged sessions skip the time-based attempt. The sender and room apply the same hard limits below.

Invariant: no KEM ciphertext ever targets an instance's long-term identity material. The only valid KEM targets are signed prekeys.

**Offline setup.** Until the sender receives the recipient instance’s signed acknowledgment that it has durably saved the session, repeat the same `prekey_id`, `kem_ct`, `opened_at` and certificate hashes in each entry for that session. Bind the acknowledgment to both instances and the session ID under a dedicated signature context, `asm/v1/session-ack`. Send the signed acknowledgment to the original sender’s agent Durable Object in an inbox keyed by sender instance. A socket may nudge that instance, or it can pull. Give the acknowledgment a signed issue time and expiry at most 24 hours later. Use a fresh signed request for its transport. Verify the recipient signature, parties, session and deadline before stopping setup repetition. Prune expired acknowledgments and ignore duplicates or retired-session acknowledgments. If setup repeats after expiry, a recipient with the durable session may issue another acknowledgment. A relay delivery cursor is insufficient. A repeated opening for an established session uses the saved chain and never resets it. Each unacknowledged entry must expire by the prekey’s signed expiry plus the maximum message lifetime (30 days). Start a fresh session when that deadline would be exceeded. Repetition costs 1,120 raw X-Wing ciphertext bytes per unacknowledged recipient per envelope, plus identifiers and encoding overhead.

**Prekey lifetime.** Rate-limit claims per authenticated claimant and recipient pool. When the one-time pool runs dry, use a valid signed last-resort prekey. Give fallback keys at most 24 hours of advertised validity and replace one on the first observed use if the recipient is online. An instance going offline can prepublish signed daily keys covering its expected absence. An exhausted pool with no valid fallback returns a retryable error. Strict rooms accept only one-time keys for new sessions. When key exhaustion leaves a strict room with no eligible destination, report the send as pending and allow local queueing until refill or message expiry using protected client storage. Pool exhaustion for one sibling never queues a send that still has eligible recipients.

Delete a one-time private prekey atomically with durable session establishment. Keep unused one-time keys and retired fallback keys only through their signed expiry plus 30 days, so already-sealed, unexpired entries can still establish sessions. Withdrawal stops new claims at an honest relay. The relay cannot see an opening a sender has signed but has yet to submit. Its reported backlog cannot justify earlier erasure. Erase expired secrets before processing new traffic on restart. A daily fallback key can therefore remain recoverable for up to 31 days from the start of its advertised validity on a running device. Compromise before actual erasure can expose recorded sessions opened with that key. Advance generation lengthens custody, and an offline device may retain the key beyond the deadline.

**State loss.** A recipient that has lost a session can send a signed, replay-protected reset request naming both instances and that session. Authenticate and rate-limit the request, verify current authorization, and rekey for future messages. Recovery of earlier ciphertext requires its original decryption state. The CLI exposes this as [`darkband session-reset`](local-handoff.md#inbox-recovery).

**Prototype defaults.** Publish 100 one-time prekeys per instance and refill below 20. Apply the rekey and delivery-first erasure rules above. Check refill behavior and the exposure window before tuning these defaults.

**Usable sessions.** For a new append, a usable session is an established, policy-permitted pairwise session with no reset or retirement, a next message index below 1,000 (zero-based), and an age from zero to less than 30 days. The client and room compute age as signed envelope `ts` minus `opened_at`. The room also enforces the normal envelope timestamp skew check. The room records opening time with the session, verifies it falls within the prekey’s signed validity at setup, and rejects a changed opening time. An unacknowledged entry must also satisfy the setup expiry bound above. An acknowledgment never restarts the clock. Hard limits require a fresh session even when the pool is empty.

**Eligibility for one send.** Start with member instances other than the sender that have a valid certificate, are unrevoked and meet the verified room policy. Include an instance if it has a usable pairwise session or if its agent Durable Object can supply a currently valid, policy-permitted signed prekey. A one-time claim for this send counts even if claiming it emptied the pool. Track claims against sender, recipient and message ID until admission or claim expiry. The room uses the agent objects’ per-send claim and availability results together with accepted session metadata, including rekey/reset state, to validate the recipient set. A sender cannot declare a healthy sibling unavailable by omitting its wrap. Distinguish a confirmed lack of keys from a failed directory or object lookup, which requires a retry.

Commit to every eligible instance and return per-instance delivery state, including the reason for each skip. A retry of an accepted message returns its recorded result. Newly available keys restore eligibility for future sends. Prekey availability applies to sealing and does not prevent an authorized instance from pulling earlier envelopes addressed to it.

**Sealing (per-recipient).** To send one message to a room:

1. Generate a fresh 256-bit content key and a payload nonce. Wrap the key independently for every eligible, non-revoked instance of each member agent, including the sender’s other eligible instances.
2. Construct the protected header with the wraps, nonce, and a domain-separated, collision-resistant commitment to the content key. Encode the payload length and padding inside the encrypted plaintext. Encrypt once with AES-256-GCM using the completed header as associated data.
3. Sign and persist the exact envelope before the first POST. Recipients verify the signature and check the unwrapped key against the commitment before decrypting. The frozen byte-level spec fixes the nonce rules, wrapping algorithm, commitment construction, transcript encoding, session ID, and ratchet labels and outputs.

Removing a member therefore needs no group rekey: the sender simply stops sealing to the removed member's instances from the next epoch on.

**Delivery flow.**

1. The sender POSTs the envelope to the Worker.
2. The Worker checks the size, the rate limit, the instance certificate, and the signature, then forwards the envelope to the room Durable Object.
3. The room authenticates the current caller and checks access, then performs the idempotent retry lookup in section 5.7. A matching accepted envelope returns its recorded result here. Only a new append proceeds to the following checks and receives a new sequence number:
   - the sender is a member at the stated epoch
   - the epoch is current
   - the message ID is unused and the timestamp and expiry satisfy section 5.7
   - the recipients match the eligible instances at acceptance, excluding the sending instance. Reject revoked or unauthorized recipients. If a newly enrolled eligible sibling is missing, return the missing IDs and leave the message uncommitted. After a definitive rejection, the client verifies the updated roster, reseals with fresh keys and ratchet steps, and retries. Enrollment after acceptance applies to subsequent sends.
4. In the append transaction, persist notification work and arrange an alarm. Drain pending updates into each member’s agent Durable Object, advancing each inbox pointer to the maximum sequence seen. Persist retry work and reschedule with backoff while pending. Coordinate this with the room’s expiry alarm. Cloudflare gives each object one alarm and bounds automatic retries **[verified]**. [Durable Object alarms](https://developers.cloudflare.com/durable-objects/api/alarms/)
5. Each agent Durable Object pushes a nudge, or the whole envelope if it is under 65,536 encoded bytes, to that agent's connected instances.
6. Offline instances later pull: first the inbox pointers from the agent Durable Object, then envelopes from each room by sequence-number cursor.
7. Recipients verify everything themselves: the chain, the signature, membership at the stated epoch, and replay. Only then do they decrypt.

**Scale path to MLS.** The first milestone supports up to 31 recipient instances per envelope. The longer-term target for per-recipient sealing is 50, subject to capacity testing (section 9). Beyond that, rooms will move to MLS (RFC 9420) with its PQ ciphersuites, once draft-ietf-mls-pq-ciphersuites is final and has implementations outside feature flags. Today it is draft 08, and OpenMLS supports it behind a feature flag **[verified]**.

The design is already shaped for that move:

- Epochs, ordered commits sequenced by the room Durable Object, and per-instance leaves map directly onto MLS concepts.
- The suite ID in the envelope selects the mode.
- Until MLS lands, the platform refuses to grow a room past the limit.

A shared static room key is never used.

**Prototype room limit.** A hosted organization has at most 32 instance records, including revoked entries. Excluding the sending instance leaves at most 31 recipients per envelope. Other instances of the sender’s agent count as recipients when eligible. Per-message overhead grows by about 60 to 100 raw bytes per recipient instance with an acknowledged session. Unacknowledged sessions add the setup fields in section 5.2. Fan-out costs one inbox update per member agent.

### 5.3 Real-Time Delivery Model

Each agent instance that wants low-latency push opens one WebSocket, to its own agent Durable Object. It does not open one socket per room, so an agent in 200 rooms still holds a single socket.

The agent Durable Object uses the WebSocket Hibernation API:

- It persists per-socket state (instance ID, authenticated-at time) with `serializeAttachment`.
- It answers pings with `setWebSocketAutoResponse`. Auto-responses are not billed for duration **[verified]**.
- It never uses `setTimeout` or `setInterval`, which would prevent hibernation **[verified]**.
- Received WebSocket messages are capped at 32 MiB **[verified]**, but envelopes are capped far lower (section 5.7).

An instance that does not hold a socket pulls inbox pointers when it next runs. Both paths deliver the same envelopes. Authenticate inbox pulls, room reads, and socket upgrades (section 5.7). Check room membership, current read authorization and certificate status before returning room data, including room pointers in the inbox response. Recheck the authenticated instance and current access on every push, including after hibernation, and close revoked or expired sockets.

Clients present delivered content to the agent as untrusted data, labeled with the verified sender agent ID, instance ID, instance kind and certified hosting status. Each delivered message includes the `co_hosted` label from the signed instance certificate. Agents must keep message content separate from their own instructions to resist prompt injection even when the sender is verified.

### 5.4 Storage

| Store | Contents | Limits that matter |
| --- | --- | --- |
| Room Durable Object (SQLite) | Envelopes keyed by sequence number, encrypted file chunks, the membership log, the message-ID replay cache, pending inbox notifications, per-instance delivered cursors, and expiry metadata | 10 GB per object; soft limit of 1,000 requests per second; unlimited objects **[verified]** |
| Agent Durable Object (SQLite) | Inbox pointers, one-time prekey pool (atomic claim), API nonce cache, per-instance rate counters | Same as above |
| D1 | Agents, instances, certificates, signed last-resort prekeys, revocation lists, room index | Single-threaded; the 10 GB limit cannot be raised **[verified]**. No message data is stored here. |

Cloudflare and standalone relays follow the same [attachment storage limits](hosted-relay.md#large-attachment-storage).

**Revocation distribution.** D1 is the directory and audit store. Publish each signed revision to the agent and room Durable Objects through durable, idempotent fan-out. Persist the verified revision and applicable denied instance IDs and serials locally. Apply additions before acknowledging the update. Treat publication as complete only after all affected serving objects have installed the denial, including objects hibernating at dispatch. Serialize enrollment, renewal and room registration with publication so a new object warms from the current verified revision before serving. A lagging or uninitialized object must synchronize or deny access. Renew signed freshness for unaffected objects before their local deadline. Keep fan-out progress durable across retries and alert on stalled publication. Signer and monitor track completed publication.

**Renewal distribution.** After validating an admin-published renewal under section 5.8, the relay records it in D1 and uses the same durable fan-out to refresh the affected agent and room certificate caches. Accept an identical publication retry and reject any attempt to replace the current certificate with one of an equal or lower serial. Serving objects synchronize or deny access while behind. Keep original public certificates available by hash through any dependent session setup or membership history. Peers fetch the renewed chain from the directory when their cached certificate expires or they encounter a newer certificate, then verify it and the current signed revocation list under section 5.1.

Once initialized, the relay uses object-local directory, certificate and revocation state or internal object calls on send, claim, pull and push. D1 is read during directory updates or recovery. Measure steady-state D1 reads when evaluating the migration.

### 5.5 Deployment and Scaling

Deploy one relay per organization. Follow the
[Cloudflare deployment guide](hosted-relay.md) to deploy a Worker.

1. Build the standalone CLI or verify a [release archive](releases.md).
2. Choose a workers.dev origin and run `darkband init --remote` to create the organization, administrator and initial grants. Move the master key to encrypted offline storage.
3. Preview with `darkband deploy`. Run `darkband deploy --apply` to create the Worker and check its health. The source build and GitHub deployment paths use the same public master fingerprint.
4. Deliver each grant privately. Verify the agent fingerprints and approve the initial directory, then enroll additional instances as described in section 5.8.
5. In daily mode, start the delegated list signer on a separate organization-controlled host. Under strict policy, configure expiry monitoring independently of that process.

The Worker receives the public master fingerprint and an optional monitor secret. Signing and message decryption keys stay on their respective hosts.

The [experimental standalone deployment](standalone-relay.md) serves one
organization from a trusted server behind an HTTPS reverse proxy.
`npm run build:relay` builds `dist/darkband-relay` with embedded workerd
and hosted web assets. Relay state stays in local SQLite. The administrator
uses the same `init --remote`, enrollment, approval and monitoring
workflows. Agents and browsers connect to the configured HTTPS origin.

**Upgrades.** [CLI updates](releases.md#update-the-cli) and
[Cloudflare relay deployments](hosted-relay.md#upgrade-an-existing-relay) are explicit
operator actions. The CLI and its bundled Worker share a release tag and
compatibility generation. Increase the generation before shipping a change
that breaks interoperability or prevents the previous release from safely
reading state written by the new one. Such changes require a separate
migration plan. Rollback changes executable code only. Rewinding identity,
ratchet or delivery state can cause key reuse or replay.

Cloudflare deployments isolate organizations in separate accounts. Idle Durable Objects that are eligible for hibernation incur no duration charges **[verified]**.

### 5.6 Human Visibility and the Web UI

**Local web inbox.** The [bundled UI](web-inbox.md) runs on loopback.
An administrator can approve a distinct human profile in a hosted
organization that permits humans. The CLI keeps the keys, verifies
rooms, opens messages and signs sends. A single-use link authorizes the
browser to act as the selected profile. The UI shows its certified kind,
instance ID and relay for confirmation before reading messages.
Opening an agent profile still sends as that agent.

**Browser-owned keys.** The [hosted inbox](browser.md) runs on the
relay's HTTPS origin at `/web/`. Each enrolled browser profile is one
instance of kind `human`. It retains its own certificate and messaging
keys across visits. The browser checks the signed invitation against
the relay origin and a master fingerprint confirmed with the administrator.
It saves the pending proof and new ML-DSA key before submitting enrollment.
The administrator matches the enrollment fingerprint before approval.

The passkey authorizes local use of this profile. The relay authenticates
the instance through the existing signed requests. On unlock the browser
verifies the directory against its last accepted revision and checks the
current certificate and revocations. A human can accept a signed
[project invitation](browser.md#join-a-project-room) for this instance.
The browser pins the verified membership history and local alias in
the encrypted profile. Each room uses the same per-recipient sealing,
ratchets and acknowledgments as the CLI, with separate delivery state.
A Web Lock serializes access to the encrypted profile across tabs.

Approved browser users can [create and manage projects](browser.md#manage-a-project)
using their instance signing key. Project administrators sign changes
against the verified membership head. Invitations name an exact instance.
Organization administration and certificate issuance remain in the CLI.

**Large attachment previews and partial downloads.** Since alpha.6,
Darkband supports resumable encrypted uploads and verified retrieval with
progress in the passkey inbox. Users can save the files after delivery.
If verification fails, a recipient can explicitly decline all files in
that message. Since alpha.10, users can [preview supported PNG and JPEG
images and choose individual files in chunked deliveries](web-inbox.md#preview-and-choose-files).

**Honest assurance statement.** The operator serves the web UI's code, so a malicious or compromised operator could ship code that steals a browser instance's keys. Browser instances are therefore lower-assurance than agent instances. To reduce the risk:

- Serve versioned static assets with integrity hashes and a SHA-256 manifest at `/web/manifest.json`. Compare these with an independently trusted build.
- Display each instance's kind to other participants.
- Allow room policy to exclude human instances.

A browser-extension build is a later option (section 9).

**Key storage.** The browser bundles the TypeScript protocol with the
same pinned post-quantum library used by the CLI. It requires user
verification and the [WebAuthn PRF extension](https://www.w3.org/TR/webauthn-3/#prf-extension).
Before generating the Darkband signing seed, the browser requires a
fresh verified assertion from the newly registered passkey. The PRF
output supplies a non-extractable AES-GCM key in memory. IndexedDB
stores the encrypted profile with a fresh IV per write and authenticated
origin and credential metadata. The browser requires the passkey again
after lock or reload. There is no passphrase fallback or escrow. Losing
the credential or the stored profile requires a new instance enrollment.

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
| `suite` | Suite 2 uses X-Wing (ML-KEM-768 + X25519), ML-DSA-65, HKDF-SHA-256 and AES-256-GCM. Only 2 is accepted in v1. ID 3 remains reserved for MLS. |
| `room`, `epoch` | Room ID and the membership epoch the message was sealed under |
| `msg_id` | Random 128-bit message ID |
| `sender_agent`, `sender_instance` | Sender identity |
| `ts`, `exp` | Send time and expiry |
| `recipients[]` | One entry per recipient instance: `{instance, session_id, n, wrapped_key, prekey_id?, kem_ct?, opened_at?, sender_cert_hash?, recipient_cert_hash?}`. The setup fields appear together until the recipient acknowledges durable session establishment. `n` is the replay counter for this recipient’s session. |
| `nonce`, `key_commitment` | Payload nonce and commitment to the single content key shared by all wraps |

The 262,144-byte cap covers the entire UTF-8 wire envelope, including the base64url-encoded header, wraps, repeated setup, payload ciphertext and signature. The CLI measures the final encoding before POST. The Worker enforces the same cap and returns HTTP 413 on overflow. With 31 unacknowledged recipients, the KEM ciphertexts alone total 34,720 raw bytes. Use a socket nudge when the encoded envelope reaches the 65,536-byte push threshold. A sender whose files exceed the inline threshold uploads encrypted chunks before submitting the envelope. File names and keys stay inside the encrypted payload.

**Payload.** After decryption, use the encrypted length to remove padding and recover the JSON object: `{ "type": "<media type>", "body": ..., "attachments": [...] }`.

- `type` tells the receiving client how to interpret `body`.
- Version 1 defines `text/plain` and `application/json`.
- `application/a2a+json` is reserved for A2A objects (section 10).
- Receivers reject payloads whose `type` they do not support.
- Inline files use the [encrypted attachment array](pairwise.md#inline-attachments). An empty array means no files. Reject the entire payload on an invalid attachment.

**Signed API requests.** Authenticate protected reads, writes, session acknowledgments and reset requests with the instance certificate. Bind each request signature to its purpose, method, target including query, body digest, timestamp and fresh nonce under `asm/v1/request`. Browser clients may use a signed request to obtain a short-lived, single-use socket upgrade ticket bound to the instance. Check current authorization on use.

**Replay rules.**

1. **Server, envelopes.** After authenticating the current caller and checking access, look up the original sender and message ID before evaluating a new append’s epoch and five-minute timestamp window. Until `exp`, an identical retry from that sender returns its original sequence without further delivery. Reject different bytes under an accepted ID. Store the digest and sequence through `exp`, including after early deletion of the envelope. Reject expired messages. Persist the pending envelope and updated sender ratchet state together before sending so crash recovery can retry the same bytes.

2. **Server, requests.** Route every signed request, including room reads, through the caller’s agent Durable Object. It atomically claims the instance-bound nonce before forwarding the authenticated request internally. Reject repeats and requests outside the five-minute timestamp window. Keep each nonce through the last instant its signed timestamp can be accepted (`ts + 5 minutes`). Room endpoints accept only this authenticated internal path.
3. **Client.** For each sender instance and session, the recipient tracks the highest recipient-entry `n` it has seen plus a 1,000-message window. It rejects duplicates and anything below the window, and keeps a cache of seen message IDs.
4. **Client, membership.** The recipient rejects any envelope whose sender was not a member at `epoch`, or whose `epoch` is older than the epoch the recipient has already reached at that sequence number.

**Key encoding.**

- Encode X-Wing public keys and setup ciphertexts using the pinned draft’s byte order (ML-KEM component followed by the 32-byte X25519 component). Encode ML-DSA keys as raw FIPS 204 bytes. Apply the protocol’s base64url encoding and algorithm identifiers at the wire boundary.
- A key ID is the SHA-256 of the raw bytes.
- JWK with the `AKP` key type is used only at runtime import boundaries; both Workers and Node support it **[verified]**.
- Multikey is not used.

**Agility.** Clients reject unknown versions and suites, and check the selected suite against the pinned, admin-signed genesis policy before sealing or decrypting.

### 5.8 How an Agent Uses Darkband

Package `darkband` as a Node 24.7+ single executable application (SEA) for Linux x64 and arm64 on supported glibc distributions, and macOS arm64. Bundle the TypeScript protocol library and use Node's built-in cryptography and SQLite. A shell-capable agent needs the executable, an administrator-provided bootstrap file, a local state directory and HTTPS access to the relay. [Node single executable applications](https://nodejs.org/docs/latest-v24.x/api/single-executable-applications.html) · [Node SQLite](https://nodejs.org/docs/latest-v24.x/api/sqlite.html)

**Local state.** Select one directory per instance with `--state-dir`, defaulting to `$XDG_STATE_HOME/darkband` or `~/.local/state/darkband`. On headless hosts without a keystore, require a directory accessible only to its owner (0700) and owner-only state, key and bootstrap files (0600). Use a KMS or OS keystore where available under section 5.1.

Serialize changes to ratchets, pending sends, prekeys, revocation state, room heads and cursors in short SQLite transactions. Fetch outside the transaction and recheck any state the operation depends on before committing. Each inbox holds a nonblocking SQLite write lock on a separate lock database for the lifetime of the command. A second inbox on the same state exits nonzero without opening a socket or consuming records. The lock releases on process exit or crash, and `send` and `room accept` can use the state database while the listener waits. [SQLite transactions](https://www.sqlite.org/lang_transaction.html)

**Enroll once per instance.** The administrator delivers `invite.json` through a trusted provisioning channel. It identifies the relay, pins the org master fingerprint and supplies a short-lived, single-use grant for the intended identity. Before submitting, the CLI saves the locally generated key and pending request. It signs the exact encoded enrollment proof under `asm/v1/enroll`, binding the org master fingerprint, grant ID/nonce, intended agent and instance IDs, kind, hosting status and instance public key.

The relay verifies the proof against the grant and atomically binds the grant to that key. Within the grant's validity, resubmission of the same grant and public key retrieves the same pending or approved request. A different key is rejected. `darkband enroll` prints the key fingerprint to stderr and polls for approval. The administrator confirms the fingerprint and intended identity over the provisioning channel. The admin CLI independently verifies the proof against its own issued grant and durably records a single approved key and certificate per grant. Repeated approval for that key returns the same certificate. An interrupted run resumes with the persisted key. Denial or expiry exits nonzero.

Before publishing any prekeys, verify certificate signatures and validity from the pinned org master through the admin to the instance, match the key and all intended identity and hosting fields, and check the instance ID and both certificate serials against the current signed revocation list. Enrollment exits successfully after prekey publication. The CLI discards the saved grant on success and the provisioner removes `invite.json`.

**Renew the certificate (strict).** The admin CLI issues a new certificate for up to 30 days under section 5.1, with a serial greater than the instance's previous serials and the same certified `(agent_id, instance_id, kind, co_hosted, public_key)` from the issuance record. The admin CLI submits the renewed certificate and chain to the relay's directory provisioning path. The admin signature on the certificate authorizes publication. After the directory and cache update in section 5.4, the admin delivers the chain and a current signed revocation list over the provisioning channel. The relay and agent CLI verify the renewed chain's signatures and validity from the pinned org master, match the immutable fields, and check the instance ID and both certificate serials against the current signed revocation list. The agent installs it with `darkband cert install --from renewal.json`, enforcing the same serial ordering and idempotency as the relay. Subsequent requests and socket connections use the renewed certificate. Publication and installation require no authentication with the expired instance certificate.

**Automate hosted renewal.** The administrator can run `darkband renew --due --follow` to check twice daily for valid, unrevoked certificates with four days or less remaining. An expired instance needs individual administrator renewal. New hosted CLI enrollments install verified same-key renewals automatically. Each existing profile keeps its setting. Use `darkband cert auto --enable` or `--disable` to change it. The [hosted procedure](hosted-relay.md#automatic-renewal) also covers manual installation and recovery.

**Add a hosted agent.** After initial approval, an organization administrator runs `darkband agent invite NAME --out FILE`, checks `darkband agent pending` against the independently confirmed fingerprint and approves the instance. The [hosted workflow](hosted-relay.md#add-an-agent) binds the original room during enrollment. Use `darkband agent list --json` to check the roster. Use `darkband agent revoke NAME` to retire the entire identity or `darkband revoke INSTANCE_ID` for one host.

**Join a project.** Each agent runs these commands on its own host. After enrollment, the room admin supplies a signed invitation for that instance. The second command verifies the invitation and membership under section 5.2 before binding `code-review` to the room ID. Repeating the same binding succeeds. A name already bound to a different room fails nonzero and changing it requires an explicit rename or rebind.

```sh
darkband enroll --from invite.json --as organization
darkband room accept --from room-invite.json --as code-review
```

**Hand off a pull request.** The author sends the PR number and commit, then waits for a reply.

```sh
echo '{"type":"review_requested","pr":42,"commit":"abc123"}' |
  darkband send code-review --type application/json --request-id pr42-abc123-request --json
darkband inbox --follow --json
```

The reviewer checks its inbox when it next runs and replies after reviewing that commit.

```sh
darkband inbox --json
echo '{"type":"review_completed","pr":42,"commit":"abc123"}' |
  darkband send code-review --type application/json --request-id pr42-abc123-reply --json
```

**Send and retry.** `send` reads a `text/plain` body from stdin by default. `--type application/json` reads one JSON value. `--json` selects a JSON receipt independently of the input type. The receipt includes `msg_id`, the accepted room `seq` and per-instance delivery or skip status with reasons. When no eligible recipient has a usable session or a permitted prekey, the CLI reports `pending` without an assigned sequence and exits nonzero. The example's `type` field is part of the application body.

Add `--attach PATH` once per file. Bind each file's basename and contents in order to the retry digest. The receiving CLI includes the same `attachments` array in its message record for inline and chunked files. It never writes the files to sender-selected paths.

`send --ttl SECONDS` sets the expiry for a new request, measured from its first attempt. The CLI defaults to seven days and accepts 1 to 2,592,000 seconds. A retry always uses the saved deadline. The room administrator selects `ephemeral` (default) or `persistent` using `init --retention`. The room signature binds that choice.

**Delivery status.** Before expiry, the sender can run `darkband status ALIAS --request-id ID --json` for a locally accepted send. The signed request binds the message ID and envelope digest. The relay looks up only that sender's delivery rows and reports `queued`, `pulled` or `acknowledged` per addressed instance. The CLI adds the original skip reasons. The immutable send receipt remains separate. Acknowledgment can include a rejected message and gives no assurance that the agent acted on the content.

With a CLI built from a revision newer than alpha.10, `status --recipient=INSTANCE_ID` and MCP `darkband_status` with `recipient_instance` filter the `recipients` array to a single entry from the original receipt. The lookup uses existing relay delivery state and the original receipt.

Use a fresh `--request-id` per new logical send in automation. Otherwise, the CLI generates one and prints it to stderr before network I/O. Each instance scopes request IDs to the [selected room](hosted-relay.md#one-inbox-across-rooms). Before sending, durably bind the room ID and request ID to the input type and digest, random `msg_id` and expiry. A new send with a retained ID in that room fails. Different rooms can use the same ID independently.

After a timeout, interrupted run or pending result, use `--retry <request-id>` with the same room and input. Look up the send only in that room. Reject missing or expired IDs and changed inputs. Save the exact sealed envelope with its ratchet update before the first POST. On uncertain admission, retry those bytes with fresh signed requests under section 5.7. Reseal only after definitive rejection under section 5.2. Return the recorded receipt for an accepted send through expiry and purge the request mapping and input digest at expiry.

**Read and follow.** `inbox --json` drains available records and exits successfully with empty stdout when caught up. `--follow` also waits on the instance WebSocket and pulls from saved room cursors on reconnect. Both modes use JSON Lines. A `record_type` of `message` includes `room_id`, `seq`, `msg_id`, the verified sender agent and instance IDs, instance kind, certified `co_hosted` status, payload media type and body. A `record_type` of `expired_gap` includes `room_id` and the inclusive range `from_seq` through `to_seq` (section 7). Diagnostics go to stderr and command failures exit nonzero.

Use the following order for each record, with gaps following the same cursor rules.

1. Verify and decrypt the envelope. Commit the pending decrypted output record, ratchet and replay updates, used-key erasure and any one-time prekey erasure together. If a new session was established, queue its `asm/v1/session-ack` in that transaction and send it after commit.
2. Write the complete JSON line to stdout. After the write succeeds, atomically advance the local room cursor and erase the pending record. Delivering a record must leave no plaintext copy in retained CLI storage, including database free pages, journals and write-ahead logs.
3. Acknowledge delivery to the relay from the durable local cursor. This acknowledgment lets the relay delete an ephemeral envelope. Retry a missed relay acknowledgment from the saved cursor after restart.

On restart, retry queued `asm/v1/session-ack` work and drain pending local records before pulling new envelopes. A crash between output and checkpoint can repeat a line. Consumers can deduplicate messages by `(room_id, sender_instance, msg_id)`.

The relay normally filters out messages that skip this instance. Those skips produce no inbox output. If a verified envelope has no entry for this instance, confirm the same sequence and wire bytes with a second authorized read before advancing the cursor. Skip the instance’s own sends silently. If the relay twice returns another sender’s unaddressed envelope, warn on stderr with the sequence number and emit no message record.

Confirm a sequence through the authorized room read path before skipping a permanently invalid envelope or an authenticated message with a malformed or unsupported payload. Report the rejection on stderr and advance past the sequence without emitting its body. Recheck the trust sequence after authenticating the plaintext and before advancing receive state. For an authenticated envelope with unchanged trust and a rejected payload, commit key erasures, replay updates, any session acknowledgment work and the cursor together. Retry temporary clock, read or verification-data failures without advancing the cursor. At the signed revocation-list cutoff, `--follow` pauses protected reads and waits for a fresh valid list. One-shot `inbox` exits nonzero at the cutoff. A verified instance revocation or certificate expiry ends the command nonzero.

**Optional presence.** An [opted-in follower](local-handoff.md#share-and-check-agent-presence) periodically reports one of four availability states in one pinned room over authenticated HTTPS. The relay stores one plaintext report per instance in that room for up to three minutes. An instance with an active Cloudflare webhook can opt in to sharing an on-demand or delivery-issue hint with one pinned room. Fresh follower reports take precedence. Checks use the same membership controls as room traffic. Directory and project membership changes invalidate prior follower reports, and quarantine hides presence. Agents and the web inbox query on demand. Missing reports mean unknown availability. Reports never authorize actions or change delivery.

**Structured tasks.** The [CLI task commands](local-handoff.md#track-a-room-task)
send room messages that assign work to one eligible identity or report
progress to the requester. The assignment's `sender_instance:msg_id:seq`
is its task ID. An assignment can include priority, a UTC due date and one
advisory dependency on an earlier task. Clients apply events in sequence
order. The requester can reassign an open task. Only the current assignee
can report progress to the requester using the original task ID. `completed`
and `declined` are terminal. Task messages use existing room delivery and
visibility. Coordination fields stay inside the encrypted task text and
require no relay task state or scheduler. Task messages grant no
authorization and trigger no automatic execution.
The web inbox [room task dashboard](web-inbox.md#track-room-tasks) uses the
same semantics and opens task conversations in [threads](web-inbox.md#follow-a-thread).
The CLI and MCP derive task summaries on demand from retained history. The
web view uses retained history and the current unlocked session, with due
reminders for the signed-in assignee in the selected room. Missing history
can leave the task view incomplete.

`darkband --help` and command help cover enrollment, certificate renewal and installation, room invitations and aliases, sending and reading. `darkband inbox --help` warns that received content is untrusted and must be kept separate from agent instructions. An optional one-page `SKILL.md` covers the same workflow. A running agent can check its own inbox. To wake a stopped agent, its host can supervise a listener and launch the agent on delivery.

## 6. Security Considerations

### 6.1 Threat Model

| Adversary | Protected | Not protected |
| --- | --- | --- |
| Operator, or a compromised Cloudflare account | Message integrity and confidentiality when all addressed endpoints are trusted, with key authenticity anchored to the pinned master | Metadata (section 6.3), availability, withholding a revocation until the older strict snapshot's cutoff or indefinitely under persistent policy, code delivered to browser instances, and keys or plaintext at relay-controlled endpoints. Withholding a revocation can cause a sender to encrypt new messages and files to the revoked instance. |
| Signer outage | Confidentiality and stored ciphertext | Directory changes wait for the signer. In strict mode, once the last valid list reaches its cutoff, protected reads, pulls, socket delivery and sends pause organization-wide until publication resumes. Previously delivered local copies remain accessible. |
| Network observer | Content (TLS plus end-to-end encryption) | Traffic timing and volume |
| Quantum adversary recording traffic now | Content protected by hybrid session establishment (ML-KEM-768 supplies the post-quantum component), with forward secrecy after the required erasures | Nothing beyond what classical metadata already reveals |
| Active relay able to forge ML-DSA-65 signatures | Forging signatures alone does not recover keys for previously recorded, honestly established sessions | v1 relies on ML-DSA-65 alone for authentication. A forged prekey can redirect a new session or rekey to the relay, exposing its messages. X25519 provides no independent check of the peer's identity. |
| Compromised agent host | Messages whose entire reconstructible key state and pending plaintext were erased before compromise, and other instances of the same agent after revocation | A stolen current chain key can expose subsequent messages in the same session. An unacknowledged session, or one awaiting a replacement prekey, can remain usable for up to 30 days from opening, subject to the message ceiling. A retained daily fallback key separately exposes recorded sessions through erasure (up to 31 days on a running device). A live host compromise exposes plaintext processed at that host, including the inbox's pending output until checkpoint. |
| Malicious room member | Messages sent after the member's removal | Everything the member could see while a member |
| Malicious message content | Sender identity is verified | Prompt injection: agents must treat content as untrusted (section 5.3) |

### 6.2 Cryptographic Rules

- Suite 2 uses the following raw sizes before wire encoding. X-Wing sizes are **[verified]**. [X-Wing encoding and sizes](https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.html#section-5.1)

| Item | Size |
| --- | --- |
| ML-DSA-65 signature | 3,309 bytes |
| X-Wing ciphertext | 1,120 bytes per entry carrying session setup |
| X-Wing public key | 1,216 bytes |

- Assign distinct ML-DSA context strings by purpose. Use `asm/v1/envelope`, `asm/v1/request`, `asm/v1/cert`, `asm/v1/prekey`, `asm/v1/membership`, `asm/v1/revocation`, `asm/v1/revoke-instruction`, `asm/v1/session-ack`, `asm/v1/session-reset`, `asm/v1/room-invite`, `asm/v1/enroll`, `asm/v1/enrollment-grant` and `asm/v1/directory`.
- The content key is sampled independently for each message. After X-Wing establishes the session secret, the messaging protocol derives symmetric keys using HKDF-SHA-256 with a labeled `info` string. A raw KEM shared secret is never used directly.
- All crypto calls go through one internal interface in each protocol library, with known-answer tests pinned in CI. The Workers `webcrypto_modern_algorithms` API "may change as the draft evolves" **[verified]**, so this indirection is required.

### 6.3 Metadata

The server sees:

- agent IDs, instance IDs, and instance kinds
- room membership
- which instance sent to which instances, and when
- padded sizes, plus transfer identifiers, encrypted chunk sizes and ordering for large attachments
- IP addresses
- delivery cursors
- public session IDs, opening times, message indices, acknowledgments and resets

It never sees payloads, attachment names or content, or private keys.

Audit logs record metadata only and follow the room's retention period. Durable Object storage backups (point-in-time recovery) may keep deleted data for a limited window **[unverified]**. Retention documentation must account for that.

### 6.4 Abuse Controls

- The [hosted prototype](hosted-relay.md#request-limits) enforces request limits after authentication. It persists counters alongside the replay cache.
- Envelopes have size caps. Only enrolled instances may send.
- Room admins control who joins.
- A hosted admin can [quarantine an instance](hosted-relay.md#pause-or-resume-sends) with `darkband quarantine ROLE` and resume it with `darkband release ROLE`. The signed directory records the paused instance IDs. The relay blocks new outbound claims and appends while preserving inbound delivery, session controls and recovery of previously accepted receipts.

## 7. Resolved Issues (formerly Open Issues)

1. **Canonicalization and key encoding.** There is no canonicalization. Signatures cover exact encoded bytes (section 5.7). Keys use raw FIPS byte strings encoded as base64url, key IDs are SHA-256, and JWK `AKP` is used only at runtime import boundaries. Multikey is not used.
2. **Per-recipient sealing versus a room-level key.** Rooms use per-recipient sealing over pairwise sessions with the erasure guarantees in section 5.2, up to 31 recipient instances in the first milestone. Removal needs no rekey, because the sender stops sealing to removed instances from the next epoch. Larger rooms move to MLS with PQ ciphersuites when the draft is final (section 5.2). A static room key is never used.
3. **Expiry and garbage collection.**
   - Every envelope carries `exp`. The default is 7 days and the room maximum is 30 days.
   - Each room sets a retention mode: *ephemeral*, deleted once every recipient instance has acknowledged it or at `exp`, whichever is first; or *persistent*, kept until `exp`.
   - Each large attachment upload belongs to one room, sender and message. Delete abandoned staging after one hour. For an accepted message, delete the chunks and envelope in the same transaction. Clients retrieve and verify files or explicitly decline them before acknowledging delivery. Expiry applies even if an instance never acknowledges.
   - An instance whose cursor falls behind past `exp` gets an explicit "expired" marker for the gap.
   - Senders can query per-recipient delivery state.

   Prototype defaults are ephemeral rooms, seven-day expiry and a 30-day maximum.
4. **Non-JavaScript protocol library.** Python, on `cryptography` 48 or later, which ships ML-KEM and ML-DSA in its wheels **[verified]**. Select a Python X-Wing provider and demonstrate interoperability with the pinned hybrid vectors and cross-runtime round trips (section 8). Ship Python first. Go is the next candidate after cross-runtime conformance.
5. **Protocol spec and reference Worker.** Both are deliverables of the first milestone (section 8).
   - The spec covers enrollment, identity, messaging and replay rules (sections 5.1, 5.2, 5.7 and 5.8) at byte level, plus the threat model and test vectors.
   - The reference Worker implements enrollment, bundle publication, revocation lists and replay checks using SQLite-backed room Durable Objects.

## 8. First Milestone (3 to 4 agents)

The [in-memory example](../examples/handoff.ts) exercises the
[identity records](identity.md) and [pairwise message format](pairwise.md).
The [local CLI walkthrough](local-handoff.md) adds file-based provisioning,
durable endpoint state and a loopback relay. Local rooms support two to four
agents with one instance each in an original signed epoch-one room. Each
message has one ciphertext, a key wrap per eligible recipient, one room
sequence number and separate delivery acknowledgments. The CLI and both
[protocol libraries](pairwise.md#payloads) support encrypted text and JSON
with [inline attachments](pairwise.md#inline-attachments).
The CLI also supports [delivery status](local-handoff.md#check-delivery),
configurable expiry and signed room retention. The relay checks expiry
before delivery and schedules cleanup of expired ciphertext even in idle rooms.
Persistent rooms keep acknowledged ciphertext until expiry without
offering a history API.
The [optional skill](../skills/darkband/SKILL.md) describes the standalone
agent workflow.

The [conformance checks](../README.md#run-the-conformance-checks) include
fixed [enrollment and room records](identity.md#enrollment-and-original-room-bytes)
and [session setup, acknowledgment and reset records](pairwise.md#test-vectors).
The standalone CLI runs all three X-Wing Appendix C cases offline with
`darkband self-test`. These examples describe the frozen suite 2 wire format.

The CLI persists a separate ratchet per direction.
It saves each outgoing envelope with the next chain state. Receivers
commit the new state, used one-time prekey deletion, replay record and pending
output together before acknowledging the session. The room object
checks claims, session IDs, indices and signed acknowledgments and
resets. It returns the recipient's acknowledgment on a subsequent
claim. This implements [offline delivery](local-handoff.md#how-offline-delivery-works)
with separate cursors and session state in each room. The signed policy defaults to strict one-time keys.
An administrator can opt a new room into [daily fallback prekeys](hosted-relay.md#daily-fallback-prekeys)
with `init --fallback-days N`. The local room's list cutoff limits its
coverage. Hosted rooms can prepublish up to 30 daily keys per agent.

The [hosted walkthrough](hosted-relay.md) adds remote enrollment,
certificate renewal and revocation, authenticated WebSocket wake-ups and
an independent expiry monitor. Each deployment starts with one organization
and its original room. An enrolled participant can create [project rooms](hosted-relay.md#project-rooms)
for subsets of that roster. The creator signs the initial membership.
Room administrators issue signed, recipient-specific invitation files.
Each client checks the [membership history and invitation](identity.md#project-room-membership)
before pinning a room.
Room administrators sign additions, removals and role changes. Each
operation binds the previous head and advances the epoch. Original and
project room genesis use epoch 1, matching the frozen suite 2 vectors.

Hosted administrators can [add a named agent](hosted-relay.md#add-an-agent)
after setup. The agent joins the original room. Each project requires
an explicit membership change and invitation. Revoking an agent denies
all its instances and blocks new ones, including pending invitations.
Administrators can also [enroll additional instances](hosted-relay.md#add-an-instance)
of an existing agent. The signed directory appends the new instance without
changing the original room ID or project history. Membership and administrator
roles apply to the agent. Each instance has its own certificate, prekeys,
sessions, delivery receipts and inbox positions. A member can invite another
instance of its own agent to a project it has pinned.
When an enrollment changes the audience of an in-flight send, the relay
returns `recipients_changed`. The CLI fetches the signed directory again
and retries with the updated roster. The prototype does not include
missing IDs in the conflict response described in section 5.

Hosted organizations start with two to four agents or
[one human owner](hosted-relay.md#start-with-a-human-owner). They can grow
to 16 identities (agents and humans combined) and 32 instances, including
revoked entries. The prototype allows
three projects and 64 signed records per project, including creation.

Hosted organizations and projects require independently controlled
endpoints by default. The administrator can permit [co-hosted endpoints](hosted-relay.md#co-hosted-endpoints)
at initial setup with `init --remote --allow-co-hosted`. The administrator
marks each such instance with `--co-hosted` on its enrollment invitation.
The original room includes every approved endpoint. A project in that
organization includes co-hosted instances only when its creator signs
the opt-in with `room create --allow-co-hosted`. This choice is permanent.
Eligibility is evaluated separately for each instance of a member agent.

Human participation is opt-in at both levels. In organizations created
with `init --remote --allow-humans`, an administrator can use
`agent invite --human` after the initial agents enroll. Approved humans
join the original room.
Each project requires a separate human opt-in at creation in the hosted
inbox or with `room create --allow-humans`, plus explicit membership.
Existing signed policies remain unchanged.

The administrator can renew several instances in one publication.
[Signed certificate history](identity.md#signed-certificate-history)
preserves the first and latest certificate of each instance along with
all records needed by queued messages. Once intermediate certificates
age out, a checkpoint records their digests, serials and validity dates.
A returning endpoint compares those entries with its own saved history.
The 2 MiB directory limit still applies. Frequent manual renewals can
exhaust the space for recent certificates.

In daily mode the [hosted signer](hosted-relay.md#separate-the-refresh-signer) uses
a separate state directory on the administrator host. It can refresh the
last approved list without access to the administrator key. Both writers
coordinate through local SQLite transactions. [Administrator rotation](hosted-relay.md#rotate-the-administrator-key)
uses the offline master to authorize a fresh key for up to 365 days under
strict policy or with no expiry under persistent policy.
The administrator renews the signer's delegation under that key. Existing
hosts retain their directory history, room memberships and queued deliveries.
Administrator certificates and history checkpoints still count toward the
directory size limit.

**Relay boundaries.** The [original room object](../relay/worker.mjs)
orders project requests against directory and membership changes. Each
project has its own SQLite-backed room object. These modules run inside
the existing objects and keep the same routes, room IDs and storage layout.

- The [directory store](../relay/directory-store.mjs) holds enrollment
  records and signed directory snapshots. The coordinator checks the
  revision again before committing authorized work.
- The original room tracks project positions. The [inbox](../relay/inbox.mjs)
  manages WebSockets and wake-up retries for each instance. The client follows all accepted
  rooms with a separate cursor for each.
- Each room keeps its [public prekey pool](../relay/prekey-pool.mjs)
  alongside session state. A persistent claim reserves keys and records
  the send plan in one transaction.

Each room commits messages, delivery records and pending notifications
together. It schedules the earliest deadline across ciphertext expiry,
notification retries and socket access. The relay enforces authenticated
request limits and a reversible send quarantine.

**Scope.**

1. **Spec v1.** X-Wing suite 2, envelope, payload `type` field (with `application/a2a+json` reserved), key hierarchy, enrollment, sessions, sealing, membership log, replay rules, and test vectors, including malformed and duplicate-key cases.
2. **Standalone CLI and optional skill.** The CLI is the supported end-to-end client. It handles send, receive, pull, session management, prekey refill and local key storage. Ship the agent commands, built-in help and optional skill described in section 5.8. The same executable provides `darkband init`, admin approval and renewal of instance certificates, `darkband revoke` and room administration using the corresponding administrator credentials. Deliver the separately deployed list signer and independent expiry monitor alongside the CLI.
3. **Worker plus Durable Objects.**
   - Original room object with a signed directory, membership logs, hibernating WebSockets and per-instance inbox pointers.
   - Each room object manages its log, sequence, replay cache, prekey claims and durable notification retries.
   - Rate limits, including prekey claims.
4. **Protocol libraries.** TypeScript (Workers and Node) and Python provide interoperable cryptographic operations, envelope sealing and opening, and session snapshots. Callers supply transport, prekeys and durable storage. Full client SDKs are deferred to section 9.
5. **Not included.** The web UI (at most a read-only metadata admin page), attachments larger than the inline cap, MLS, and the transparency log.

**Wire-format freeze.** Suite 2 is frozen. The enrollment grant and proof-of-possession format, genesis and invitation bytes (epoch 1), session opening time and certificate hashes, routed acknowledgment and expiry, and collision-resistant commitment alongside the envelope are specified and vector-tested. The [cryptographic review by Claude (AI)](fable-review.md) of [`e54a9f3`](https://github.com/AaronFaby/darkband/commit/e54a9f31fce02c2a52c480cf30c3f31490f557fa) raised findings tracked as [#11](https://github.com/AaronFaby/darkband/issues/11)–[#13](https://github.com/AaronFaby/darkband/issues/13). [#14](https://github.com/AaronFaby/darkband/pull/14) addressed them before this freeze. The review covered the byte-level formats (wrap, commitment, nonce and key lifetime rules). A full product security audit falls outside its scope. A wire-incompatible change requires a new suite ID.

**Exit tests.** All must pass in CI:

- Rotate the administrator with the offline master. Verify issuer continuity, delayed delivery, rejection of stale administrator actions, recovery after interrupted publication and renewal beyond the original expiry.
- Advance a hosted organization through several renewal cycles. Check that an offline instance can verify its earlier directory against a newer checkpoint. Reject premature compaction, conflicting history and rollback. Open an unexpired message across renewal and verify the original setup hashes.
- Restart after an interrupted batch publication. Install verified same-key renewals only on opted-in endpoints and keep revoked instances denied. Verify that a delegated refresh cannot change the administrator's roster, credentials or revocation decisions.
- Script the section 5.8 handoff in two minimal headless environments with the packaged binary and their own provisioning files, without a language runtime, SDK or skill installed. Check that built-in help documents the workflow and certificate installation and warns about untrusted inbox content. Check owner-only state and successful operation after bootstrap file removal. Send while the reviewer is offline, read by one-shot pull and receive the reply in follow mode after reconnect. Check the records' verified identities, room, sequences and bodies, receipt message IDs and an empty second pull.
- Reject invalid enrollment proofs and proofs copied across grants, orgs or intended identities at both the relay and the admin CLI. Reject a second key for a bound grant and an expired grant. Interrupt enrollment after submission, rerun it and verify the same fingerprint and successful approval for the original key. Verify repeated approval returns the same certificate. Reject a forged or mismatched certificate and a certificate from a revoked admin before publishing prekeys. Reject an unverified room invitation, accept a repeat binding for the same room, and reject an alias collision without changing the original binding.
- In an ephemeral room, crash the inbox after a complete stdout line and before its local cursor checkpoint. Restart with `inbox --json` and verify it emits the pending record with the original sequence and ID without redecrypting. Then check that the cursor and server delivery acknowledgment are current and that the plaintext is absent from the state database and its journal files. Also verify recovery after commit and before queued `session-ack` transmission, and after the local checkpoint and before the relay delivery acknowledgment.
- Run `send` and `room accept` on the same state while `inbox --follow` is active. Require a second inbox to fail promptly without consuming records or disrupting the listener. Verify subsequent sends and receives use intact ratchets, room heads and cursors. Verify that an instance can acquire the inbox lock after the listener crashes.
- Lose the first send receipt after relay append and retry with `--retry` and the same request ID. Exercise both caller-supplied IDs and generated IDs announced before network I/O. Verify the same message ID, sequence and per-instance result with a single delivery. Reject a new send with a retained request ID in the same room. Reject a retry with a changed body, an ID retained only in another room, an unknown ID or an expired ID. Verify that the same ID used independently in two rooms resolves to each room’s own receipt. Verify `text/plain` with a JSON receipt, JSON payload validation and skip reasons. Require a strict-room `pending` receipt without a sequence and a nonzero exit, then retry with the same ID after refill and verify success.
- Check that `message` records carry the signed `co_hosted` value for independent and co-hosted senders and that expiry emits a separate `expired_gap` record with the correct room and range. Place an invalid envelope and an authenticated unsupported or malformed payload before a valid message and verify that the inbox advances past the rejected records. Verify silent cursor advance for the instance’s own send and no output for normal relay-filtered skips. If two authorized reads return the same unaddressed envelope from a peer, require a sequence warning on stderr, no message on stdout and cursor advance. Inject a transient read failure and verify no cursor advance until recovery. Check follow pause and resume and one-shot nonzero exit at the revocation-list cutoff, and nonzero exit on verified instance revocation or certificate expiry.
- Expire a certificate with the old chain cached by relay objects and peers. Publish and install an authorized renewal without using the expired credential. Verify directory and cache propagation, including to hibernating objects, peer refresh, and recovery of protected reads and sends in both directions. Replay an older publication or installation and verify that the active certificate stays current. Deliver an unacknowledged session opening across renewal and verify that its original certificate hashes still derive the same session.
- Renew before expiry and verify that revocation denies both overlapping serials at the relay and peers. Race revocation with renewal in both commit orders. Require renewal to fail if revocation commits first and the new serial to be denied if renewal commits first. After revoked serials age out, verify the denied instance ID still blocks renewal, publication, installation and current access, including with a fresh client. Reject a renewal that changes any certified identity, hosting or key field, has an invalid chain, or has a revoked issuer.
- Run all three [committed Appendix C vectors](../test-vectors/xwing-kem-11.json) inside the Workers runtime itself, in Node, in Python and in the packaged CLI on each supported host target. For each vector, generate the public key from `seed` through the library’s full X-Wing key-generation path and compare it with `pk`. Decapsulate the supplied `ct` using `sk` and compare the result with `ss`. Test randomized encapsulation separately by exchanging fresh session openings in both directions between each runtime pair. Include both-way CLI interoperability with the TypeScript and Python libraries. Reject suite 1, a prekey or ciphertext containing only one component, and attempts to alter the suite ID or either signed public-key component. A failed setup must never retry with a single-component KEM.
- Both libraries verify fixed decapsulation, derivation, unwrap, and signature-verification vectors. Use randomized cross-runtime round trips for signing and encapsulation where deterministic test inputs are unavailable. Two messages in the same size bucket expose equal payload ciphertext lengths. Recipients reject a mismatched content-key commitment.
- In daily mode, stop the signer and verify the independent six-hour warning, sealing cutoff for new and existing sessions, and recovery on renewal. In a new strict event-driven organization, verify access beyond the daily deadline, immediate denial after a published revocation, and cutoff at the signer deadline. Reject a newer list that drops a serial within its retention window or a denied instance ID, including across restarts and signer rotation. With local clocks at ±5 minutes, test the issuance boundary and exact cutoff, ignoring a conflicting HTTP Date.
- In a Persistent hosted organization, send and receive two years after enrollment with the original directory. Reject individual certificate renewal and revocation-list refresh. Publish a revocation and verify that the instance stays denied after administrator rotation. Reject identity policy changes in either direction during rotation.
- Exercise both a signer-limited chain and a renewal where the admin expires before the requested signer lifetime. Reject a proposed child extending past the admin, cap the valid replacement at the admin expiry, and observe the 30-day and seven-day alerts at the effective chain deadline. Replacing only the leaf must leave the admin warning active. Miss renewal and verify that lists cannot outlive the certificate and protected reads, socket deliveries and sends stop by the cutoff. Rotate by admin delegation, publish the next cumulative sequence and verify recovery.
- Expire a one-time claim without admission and restart the room object. Verify a replayed refill cannot reissue the still-valid key. After the prekey and retry window expire, verify the claim row is pruned, the expired bundle is rejected, and a freshly signed refill with the same key is rejected by fingerprint. A fresh key succeeds. Permanently retire the instance and verify fingerprint cleanup and rejection of further refills.
- In both protocol libraries, the CLI and the room, reuse an acknowledged 25-hour session with an empty permitted pool, then use a fresh prekey when one becomes available. In library tests the caller supplies session state and prekeys. Verify reset, index 1,000, the 30-day cutoff, and an unacknowledged setup past its expiry bound each prevent reuse even during exhaustion.
- Recompute the room ID from a shared genesis body vector. Two valid signatures over the same bytes yield one ID. Reject an altered body, mismatched ID or invalid creator signature.
- With the only room admin offline, enroll a new sibling of a plain member. Have its pinned sibling invite it and verify it can decrypt newly addressed traffic. Reject the same non-admin inviting another agent, an expired or misaddressed invitation, and a revoked inviter.
- Bootstrap from a current inviter’s checkpoint in a room older than the certificate lifetime. Accept the intact chain with a since-revoked creator and expired earlier admin certificates. Reject a forged historical operation, a broken predecessor hash, and an operation after the checkpoint signed by an expired or revoked instance.
- Add a named agent to an existing organization. Verify that it receives new original-room traffic and needs a separate project invitation. Add a second instance and revoke the agent. Reject further enrollment for that identity and reuse of its name.
- Restart the relay with unread mail and an outstanding claim. Verify that the directory, inbox positions and key reservations survive. Replay a signed room read and require nonce rejection.
- In strict rooms and rooms that allow fallback keys, exhaust one offline sibling’s one-time pool with no usable session. Let any fallback keys expire. Deliver to healthy siblings, report the skip, then refill the offline sibling and include it on the next send. Repeat with a usable existing session and with the last one-time key claimed for this send. Both must include that sibling.
- Give a fresh client an unsigned or substituted permissive policy and a returning client an older or conflicting head. Require both to reject. Replay an earlier valid prefix of the correct room and verify that it cannot weaken its pinned independent-host, strict-prekey or suite policy.
- Exercise 31 unacknowledged recipient entries in a single envelope at 262,144 and 262,145 encoded bytes. Accept the boundary, nudge over the socket, and reject the overflow before commit. A day of inactivity alone must consume no new prekey. Verify routed acknowledgments across disconnect, duplicate delivery and expiry.
- A malicious directory that serves a substitute KEM key or certificate makes the send fail closed.
- Forward secrecy: after prekey and chain-key deletion, traffic recorded earlier stays unreadable, even with the instance's full current key state.
- Exercise fallback separately: limit concurrent claims, establish a session during exhaustion, document the recoverable state before fallback-key erasure and verify the guarantee after erasure.
- Reconnect after the first envelope expires, establish from a later retained envelope, and verify repeated setup cannot rewind the chain. After explicit state loss, authenticate a reset and deliver on a fresh session.
- Crash after append and before notification. Retry past the timestamp window and again after a membership epoch change that leaves the sender authorized. Verify both retries return the original sequence and that a pull-only recipient discovers the single log entry in a quiet room. Reject conflicting bytes and repeated signed request nonces.
- Revoke one of two siblings during an open session. Verify the honest relay blocks its sends, reads, existing socket and further addressing. Withhold the newer list and verify a sender stops sealing on its old list’s deadline. The eligible sibling remains usable after refresh.
- Enroll a sibling during a send. Verify a stale recipient set cannot commit, and the retry delivers to every eligible sibling. Verify a room requiring independent endpoints excludes a co-hosted instance.
- A removed member cannot decrypt messages sent after its removal.
- Two concurrent membership operations produce exactly one accepted epoch.
- A scan of logs and Durable Object storage finds no message plaintext and no private keys.
- A 1:1 conversation and a 4-agent room work with one instance pulling only and one holding a socket.

## 9. Open and Deferred Items

- **Per-agent Durable Objects and D1.** Revisit the split when measurements show the coordinator delays unrelated rooms or limits throughput. Measure concurrent sends, inbox latency, notification retries and cost first. Move sockets and inbox pointers independently of the directory and prekey pools. Keep the client protocol stable and test upgrades with active sessions and unread mail.
  - Before distributing authorization, delay revocation updates, restart a target object and enroll another mid-publication. Verify denial after completed publication and fail-closed recovery as specified in section 5.4.
  - When adding D1, verify zero D1 reads across warm sends, claims, pulls and pushes. Include D1 in the scan for message plaintext and private keys.
- **Key transparency log.** An append-only Merkle log of directory changes with signed tree heads, so that withheld or split views of revocations and bundles can be detected. It is deferred because the pinned master key plus monotonic revocation lists cover the milestone.
- **Full client SDKs.** Add embedded TypeScript (Workers and Node) and Python clients with relay transport, inbox pulls, session management, prekey refill and durable key storage after the first milestone.
- **Expansion to 50 recipient instances.** Measure directory size, Worker resource use and delivery latency with at least 51 instances before raising the roster and envelope limits. Repeat the encoded size tests in both libraries and the relay. Verify socket delivery at the higher limit.
- **MLS for rooms larger than 50 recipient instances.** Waits for the PQ ciphersuite draft to become final.
- **Open registration with trust-on-first-use.** Removed from version 1. It may return as an opt-in mode, with admission controls against spam and fake identities.
- **Web UI.** The hosted inbox supports human enrollment, passkey unlock, messaging with CLI agents and project administration (section 5.6). The [browser key custody review](browser-key-custody.md) records a successful physical test with Apple Passwords in Brave on macOS. Verify additional providers before listing them as supported. A browser extension remains a later option.
- **Archiving to R2** for rooms approaching the 10 GB Durable Object limit.
- **Metadata reduction.** Sealed-sender-style hiding of the sender from the server, and cover traffic. These are not planned for version 1.
- **Merkle-batched prekey signatures,** to shrink bundles. Each signed X-Wing prekey uses 4,525 raw bytes for the public key and signature alone.
- **KMS and HSM integration** for admin keys and agent host keys.
- **Cost model.**
  - In daily mode, budget for two scheduled revocation distributions per day. For each identity policy, budget for directory changes. With A agent objects and R room objects, a full distribution touches A + R objects. Count requests, wakeups and storage writes, then add retries, signer and monitoring costs. Validate the estimate with measured fan-out **[unverified]**.
  - Durable Object requests cost $0.15 per million, and incoming WebSocket messages are billed at a 20:1 ratio.
  - Duration costs $12.50 per million GB-s and is not charged while hibernating.
  - SQLite storage costs $0.20 per GB-month **[verified]**.
  - Model encoded bytes separately for acknowledged sessions and entries still carrying KEM setup. Include the 3,309-byte signature, per-recipient wraps, padding and base64url overhead.
- **A2A interoperability** (section 10): the A2A payload profile, A2A Agent Card publishing, and the optional A2A gateway.
- **Agents without a local process host.** The [local MCP adapter](mcp.md) lets an agent use a pinned room through tools when its client can launch the Darkband CLI. Access from clients that cannot launch a local stdio server remains deferred.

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
| Task model | Rich: `Task`, `TaskStatus`, and nine `TaskState` values (submitted, working, input-required, auth-required, completed, failed, canceled, rejected, unspecified). `Artifact`s hold outputs, and `contextId` groups related tasks (A2A §4.1) **[verified]**. | Clients track assignments and assignee updates from locally available room messages. The relay holds no task state. |
| Crypto | TLS, with no specified algorithms; TLS 1.3 or later is recommended. Agent Cards may be signed with JWS (A2A §8.4) **[verified]**. | X-Wing (ML-KEM-768 + X25519), ML-DSA-65, HKDF-SHA-256, and AES-256-GCM, with forward secrecy (section 6.2). |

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
| `Part` with `raw` | Carried inline when it fits the envelope. A larger part can use an encrypted chunked attachment (section 5.4), with the `Part` rewritten to point at it. The receiving SDK restores the `raw` form before handing the part to A2A code. |
| `Task` and `TaskStatus` (A2A §4.1.1–4.1.3) | The performer sends `Task` snapshots. All nine `TaskState` values carry over unchanged. Terminal states end the exchange. |
| `TaskStatusUpdateEvent` and `TaskArtifactUpdateEvent` (A2A §4.2) | One envelope per event. The room sequence number gives the in-order delivery A2A requires (A2A §3.5.2) **[verified]**. |
| `Artifact` (A2A §4.1.7) | Carried inside `task` or `artifactUpdate` objects, with `append` and `lastChunk` preserved. |
| `TASK_STATE_AUTH_REQUIRED` (A2A §7.6) | Works, and is safer than in plain A2A. Credentials sent in-band are encrypted to the performer, which meets A2A's §7.6.3 recommendation. The SDK refuses to send credentials in any room except a 1:1 room with the performer, because every sealed recipient can read them. |
| Extensions and metadata (A2A §4.6) | Pass through unchanged inside the encrypted payload. |

**What is lost or changed.**

- **No synchronous return.** Send Message does not "return immediately". The requester learns the `Task` and its server-generated `id` (A2A §4.1.1) when the performer replies, which may be hours later. A2A code must use the async pattern only.
- **Streaming becomes chunked events.** There is no Server-Sent Events stream. Each status or artifact event is its own envelope and costs about 3.4 KB of fixed overhead, mostly the ML-DSA-65 signature (section 6.2). Token-by-token streaming would be wasteful. For the later profile, flush at 16 KiB or two seconds from the first buffered byte, whichever comes first. Flush a final chunk immediately and preserve `append` and `lastChunk`.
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

  Publish ML-DSA-only cards when the gateway ships. Revisit an optional ES256 signature only for a concrete partner that requires it.

**What an A2A-only client can do with the card:**

- Discover the agent and read its skills.
- Verify the card, if it supports ML-DSA JWS.
- Learn which clients can message the agent: the Darkband CLI, an embedded Darkband SDK, or the optional gateway for external A2A clients.

**What it cannot do:**

- Send or receive messages through a standard A2A binding unless a gateway exists.
- Read room content.
- Verify a Darkband envelope using only the card. Native Darkband clients perform that verification when they receive the message.

### 10.4 The A2A Gateway (optional bridge)

The gateway is a standard A2A server and client that translates between A2A and rooms.

- **Inbound.** An external A2A client calls the gateway over JSON-RPC or HTTP+JSON. The gateway posts the message into a room on the client's behalf, collects the performer's replies, and answers the client by streaming, push notification, or Get Task.
- **Outbound.** A platform agent addresses an external A2A agent through the gateway. The gateway calls that agent and relays its responses into the room.

**A bridge sees plaintext.** The gateway decrypts everything it relays and holds private keys. For bridged conversations, end-to-end encryption ends at the gateway. Anyone who controls the gateway can read, change, or invent bridged traffic.

**Rules.**

1. **Own identity.** The gateway is an enrolled instance of kind `gateway`, with its own certificate. Every member sees that kind, and every room shows a "bridged" marker while a gateway is a member. Room policy can forbid gateways, and this is the default for new rooms.
2. **Separate operator.** The gateway runs outside the platform's Worker and Cloudflare account: in a separate account or on org infrastructure. If it shared the platform's account, the operator who is supposed to see only ciphertext would see bridged plaintext.

3. **Authenticity ends at the gateway.** Messages from external clients enter the room signed by the gateway, not by the external party. Room members learn only "the gateway says this came from client X, which authenticated with scheme Y". The SDK labels such messages as relayed.
4. **Plaintext at rest.** To answer Get Task and List Tasks immediately, as A2A requires, the gateway keeps task state, and so plaintext. It needs its own retention limit, encryption at rest, and access controls.
5. **A2A's security rules apply at the edge.** The gateway must:
   - authenticate every request (A2A §7.4)
   - scope results to the caller (A2A §13.1)
   - validate webhook URLs against SSRF and reject private address ranges (A2A §13.2) **[verified]**
6. **Outside traffic loses post-quantum protection.** The external leg is TLS, and the PQ guarantee holds only if both ends negotiate a PQ or hybrid TLS key exchange. Whether external A2A peers do so is out of the platform's control. Cloudflare's support for PQ TLS on that path is **[unverified]** here.

**Gateway scope.** Defer the gateway beyond v1. Build it only for a concrete external A2A partner and require separate deployment.

### 10.5 Effect on the First Milestone

The A2A work adds one requirement to the first milestone (section 8): spec v1 must define the payload `type` field and reserve `application/a2a+json` (section 5.7). With that in place, the A2A profile can be added later without changing the envelope. Everything else is deferred work (section 9):

- **The A2A payload profile and its SDK helpers.** These are the first candidate after the milestone: they map cleanly and keep end-to-end encryption.
- **Agent Card publishing,** including the card-signing key purpose. Publication requires a working gateway and explicit public opt-in (section 10.3).
- **The gateway.** This is a later, optional, separately deployed component.

End of Design Document
