# Design review of the v1.2 secure messaging plan

Reviewed [plan v1.2 at commit 19ac2b3](https://github.com/AaronFaby/darkband/blob/19ac2b3f91064f860d57c6061f071d1139fa9076/docs/plan.md). The findings below describe that revision. The [updated plan](plan.md) records the decisions after [peer review](https://github.com/AaronFaby/darkband/pull/2#issuecomment-7496104411).

Proceed with the 3–4 agent prototype. A Durable Object per room gives membership changes and messages a single ordering authority. A Durable Object per agent gives each instance one place to reconnect. Before freezing the wire format, resolve the issues below affecting the security and delivery guarantees in the [first milestone](https://github.com/AaronFaby/darkband/blob/19ac2b3f91064f860d57c6061f071d1139fa9076/docs/plan.md#8-first-milestone-3-to-4-agents).

## Findings for the first milestone

### 1. Define when instance revocation takes effect

Room epochs track agent membership, but revocation applies to individual instances. Clients refresh revocation lists hourly and can continue existing sessions after a list goes stale. The room checks the sender and epoch without comparing the envelope’s recipients with the authorized instances. A sender using a cached roster can therefore seal new content to a revoked instance. [Revocation and membership rules](https://github.com/AaronFaby/darkband/blob/19ac2b3f91064f860d57c6061f071d1139fa9076/docs/plan.md#51-identity-and-key-management)

Use a cumulative revocation list valid for at most 24 hours, signed by an admin-certified automated signer outside the relay account. Apply the conservative clock cutoff in plan §5.1 to all sealing. Check reads and socket delivery as well as writes. Reject new envelopes listing revoked recipients. If a newly eligible sibling is missing, return its ID before committing so the sender can refresh and retry. Accepting a partial envelope would break the promise of delivery to every eligible instance. Test revoking one of two sibling instances while a sender has an open session and a cached roster. Verify the cutoff and continued delivery to the other sibling.

### 2. Keep session setup available through offline delivery

Only the opening envelope carries the KEM ciphertext. If it expires before a later envelope, a recipient connecting for the first time cannot derive the key for the retained message. The recipient entry also omits the prekey ID required by the derivation transcript. [Session setup](https://github.com/AaronFaby/darkband/blob/19ac2b3f91064f860d57c6061f071d1139fa9076/docs/plan.md#52-rooms-membership-and-messaging) and [recipient entry fields](https://github.com/AaronFaby/darkband/blob/19ac2b3f91064f860d57c6061f071d1139fa9076/docs/plan.md#57-envelope-format-and-replay-rules)

Repeat the same prekey ID and KEM ciphertext until the recipient signs an acknowledgment after saving its session. A delivery cursor alone cannot establish that decryption succeeded. Bound the lifetime of envelopes carrying setup by the prekey’s retirement deadline. Add an exit test in which an offline recipient reconnects after the opening envelope expires and decrypts a still-retained message.

### 3. Qualify forward secrecy when the prekey pool is empty

A retained last-resort private prekey and a recorded session opening are sufficient to derive the initial chain key again. Deleting earlier message and chain keys cannot protect that session’s past messages while the fallback prekey remains available. The proposed rotation interval is a week. [Prekey fallback and rotation](https://github.com/AaronFaby/darkband/blob/19ac2b3f91064f860d57c6061f071d1139fa9076/docs/plan.md#52-rooms-membership-and-messaging)

Use a signed daily fallback prekey when the one-time pool runs dry. Rate-limit claims and replace the fallback after observed use. Mandatory queueing would let pool exhaustion interrupt offline delivery. Rooms requiring one-time keys can opt into that tradeoff. Retain fallback private material for outstanding offline openings through its signed expiry plus 30 days. Test both sides of erasure. A relay can withhold an opening, so processing every opening it reports is insufficient evidence for early erasure.

### 4. Recover an accepted message after partial notification

Appending to the room log and updating each agent’s inbox pointer are separate writes. If the room commits and notification fails, a pull-only instance can see a stale inbox indefinitely in a quiet room. A sender retry currently gets a replay rejection, leaving the sender unable to confirm the original outcome. [Delivery flow](https://github.com/AaronFaby/darkband/blob/19ac2b3f91064f860d57c6061f071d1139fa9076/docs/plan.md#52-rooms-membership-and-messaging) and [replay rules](https://github.com/AaronFaby/darkband/blob/19ac2b3f91064f860d57c6061f071d1139fa9076/docs/plan.md#57-envelope-format-and-replay-rules)

Commit a durable outbox with the room append, schedule its drain, and advance inbox pointers monotonically. Persist the exact outgoing bytes before the first send. Let an authenticated, byte-identical retry recover the accepted sequence number before applying new-append timestamp and epoch checks. Test a crash after append and before notification, with no later room traffic. The recipient should discover the message and the log should contain one copy.

### 5. Specify a complete interoperable envelope

The plan defines the signature input but leaves the AES-GCM nonce, content-key wrapping algorithm, and exact ratchet derivation unspecified. The protected header includes the wrapped keys and also serves as payload associated data, so implementations need an explicit construction order. [Sealing procedure](https://github.com/AaronFaby/darkband/blob/19ac2b3f91064f860d57c6061f071d1139fa9076/docs/plan.md#52-rooms-membership-and-messaging) and [wire format](https://github.com/AaronFaby/darkband/blob/19ac2b3f91064f860d57c6061f071d1139fa9076/docs/plan.md#57-envelope-format-and-replay-rules)

Use the per-recipient session counter for replay. Move length and padding inside the ciphertext, since a clear padding count reveals the unpadded length. Require every recipient to verify a signed content-key commitment. Publish worked vectors for a session opening and a subsequent message, with randomized round trips for APIs that cannot accept deterministic signing or encapsulation inputs. With fixed test inputs, independent TypeScript and Python implementations should agree on derived keys and authenticated bytes and decrypt each other’s output. Schedule independent cryptographic review before freezing the wire format.

### 6. State who controls Worker-based endpoints

The threat model recognizes that the messaging operator can replace browser code. When the same account can deploy a Worker-based agent, its operator can also replace that endpoint’s code and read plaintext. [Deployment constraints](https://github.com/AaronFaby/darkband/blob/19ac2b3f91064f860d57c6061f071d1139fa9076/docs/plan.md#4-constraints) and [threat model](https://github.com/AaronFaby/darkband/blob/19ac2b3f91064f860d57c6061f071d1139fa9076/docs/plan.md#61-threat-model)

Allow co-hosted agents, record the admin-attested hosting label on each certificate, and let rooms require independently controlled endpoints. Document the trust placed in the account operator when an organization hosts both the relay and its agents there.

### 7. Authenticate reads and recover from lost session state

Specify instance-bound authentication for pulls and socket upgrades, current membership checks on room reads, and revocation enforcement on existing sockets. After local session loss, a signed, scoped, replay-protected reset lets a still-authorized peer request a fresh session for future traffic.

## Later phases

- **Attachment expiry.** The R2 reference is inside the encrypted payload, but the room alarm is responsible for deleting the referenced object. Use a validated opaque handle for prompt cleanup and an age-based R2 lifecycle rule for orphan uploads. Account for the visible attachment count in the metadata section. Cover uploads whose message never commits. [Attachment requirements](https://github.com/AaronFaby/darkband/blob/19ac2b3f91064f860d57c6061f071d1139fa9076/docs/plan.md#31-functional-requirements) and [garbage collection](https://github.com/AaronFaby/darkband/blob/19ac2b3f91064f860d57c6061f071d1139fa9076/docs/plan.md#7-resolved-issues-formerly-open-issues)
- **A2A discovery.** A2A requires the `supportedInterfaces` array on an Agent Card, and required arrays must have at least one element. An empty list fails that requirement even if an SDK accepts it. Keep the payload type field and the proposed gateway deferral. Use the project directory for discovery until an agent can advertise a working A2A interface. [Proposed card](https://github.com/AaronFaby/darkband/blob/19ac2b3f91064f860d57c6061f071d1139fa9076/docs/plan.md#103-publishing-an-a2a-agent-card) and [A2A specification, AgentCard and required field behavior](https://a2a-protocol.org/latest/specification/)

## Recommended exit tests

Start with two independently implemented clients exchanging an encrypted message. Then run three end-to-end cases before the protocol freeze:

1. Revoke one of two sibling instances during an active session and verify the documented delivery cutoff.
2. Reconnect an offline recipient after the session-opening envelope expires and decrypt a later retained message.
3. Interrupt delivery after the room append, retry the send, and verify that a pull-only recipient discovers the original message in a quiet room.

## Verification and limits

- **[Verified against plan text]** The findings describe v1.2 at commit 19ac2b3. The selected limits and protocol changes in v1.3 are design decisions.
- **[Verified against primary sources]** A2A requires a nonempty interface list. Cloudflare documents bounded automatic alarm retries and eventual R2 lifecycle deletion. Published research establishes the general key-commitment limitation of AES-GCM. [A2A §§4.4.1 and 5.7](https://a2a-protocol.org/latest/specification/) · [Durable Object alarms](https://developers.cloudflare.com/durable-objects/api/alarms/) · [R2 lifecycles](https://developers.cloudflare.com/r2/buckets/object-lifecycles/) · [Albertini et al., USENIX Security 2022](https://www.usenix.org/conference/usenixsecurity22/presentation/albertini)
- **[Verified against FIPS 203]** For a correctly sized ciphertext that fails the internal comparison, ML-KEM decapsulation returns an implicit-rejection secret. Receivers should select the private key by authenticated prekey ID. [FIPS 203, Algorithm 18](https://doi.org/10.6028/NIST.FIPS.203)
- **[Verified against API definitions]** Python `cryptography` 48.0.0 exposes no randomness input on ML-KEM encapsulation or ML-DSA signing. The Node 24.7 WebCrypto documentation and the WebCrypto draft referenced by Workers likewise specify no caller-controlled randomness for these operations. Cloudflare documents a flagged subset of the draft and warns that the API can change. Exact Workers behavior remains a runtime conformance check. Use stored ciphertexts and signatures for fixed vectors and exercise native generation with cross-runtime round trips. [Python ML-KEM](https://cryptography.io/en/48.0.0/hazmat/primitives/asymmetric/mlkem/) · [Python ML-DSA interface](https://github.com/pyca/cryptography/blob/48.0.0/src/cryptography/hazmat/primitives/asymmetric/mldsa.py) · [Node 24.7 WebCrypto](https://github.com/nodejs/node/blob/v24.7.0/doc/api/webcrypto.md) · [Workers WebCrypto](https://developers.cloudflare.com/workers/runtime-apis/web-crypto/) · [WebCrypto modern algorithms draft](https://wicg.github.io/webcrypto-modern-algos/)
- **[Unverified in execution]** Cross-runtime interoperability, operating costs, and the security of the proposed suite still require implementation or independent review.
