# Design review of the v1.2 secure messaging plan

Proceed with the 3–4 agent prototype. A Durable Object per room gives membership changes and messages a single ordering authority. A Durable Object per agent gives each instance one place to reconnect. Before freezing the wire format, resolve six issues that affect the security and delivery guarantees in the [first milestone](plan.md#8-first-milestone-3-to-4-agents).

## Findings for the first milestone

### 1. Define when instance revocation takes effect

Room epochs track agent membership, but revocation applies to individual instances. Clients refresh revocation lists hourly and can continue existing sessions after a list goes stale. The room checks the sender and epoch without comparing the envelope’s recipients with the authorized instances. A sender using a cached roster can therefore seal new content to a revoked instance. [Revocation and membership rules](plan.md#51-identity-and-key-management)

Specify the roster a sender must verify before sealing and the recipient set an honest relay must require before accepting an envelope. Since a compromised relay can withhold updates, give senders an explicit freshness bound and specify when they must stop. Test revoking one of two sibling instances while a sender has an open session and a cached roster. Verify the cutoff and continued delivery to the other sibling.

### 2. Keep session setup available through offline delivery

Only the opening envelope carries the KEM ciphertext. If it expires before a later envelope, a recipient connecting for the first time cannot derive the key for the retained message. The recipient entry also omits the prekey ID required by the derivation transcript. [Session setup](plan.md#52-rooms-membership-and-messaging) and [recipient entry fields](plan.md#57-envelope-format-and-replay-rules)

Specify how the recipient identifies its prekey and how long both sides retain the material needed to establish the session. Add an exit test in which an offline recipient reconnects after the opening envelope expires and decrypts a still-retained message.

### 3. Qualify forward secrecy when the prekey pool is empty

A retained last-resort private prekey and a recorded session opening are sufficient to derive the initial chain key again. Deleting earlier message and chain keys cannot protect that session’s past messages while the fallback prekey remains available. The proposed rotation interval is a week. [Prekey fallback and rotation](plan.md#52-rooms-membership-and-messaging)

For the prototype, queue sends when the one-time pool is empty. If the product requires immediate delivery in this case, document the exposure window and add a separate compromise test for sessions established with the fallback key.

### 4. Recover an accepted message after partial notification

Appending to the room log and updating each agent’s inbox pointer are separate writes. If the room commits and notification fails, a pull-only instance can see a stale inbox indefinitely in a quiet room. A sender retry currently gets a replay rejection, leaving the sender unable to confirm the original outcome. [Delivery flow](plan.md#52-rooms-membership-and-messaging) and [replay rules](plan.md#57-envelope-format-and-replay-rules)

Persist pending notifications alongside the room append and retry pointer updates idempotently. Let an authenticated, byte-identical retry recover the accepted sequence number without appending again. Test a crash after append and before notification, with no later room traffic. The recipient should discover the message and the log should contain one copy.

### 5. Specify a complete interoperable envelope

The plan defines the signature input but leaves the AES-GCM nonce, content-key wrapping algorithm, and exact ratchet derivation unspecified. The protected header includes the wrapped keys and also serves as payload associated data, so implementations need an explicit construction order. [Sealing procedure](plan.md#52-rooms-membership-and-messaging) and [wire format](plan.md#57-envelope-format-and-replay-rules)

Publish worked vectors for a session opening and a subsequent message. With fixed test inputs, independent TypeScript and Python implementations should agree on derived keys and authenticated bytes and decrypt each other’s output. Schedule independent cryptographic review before freezing the wire format.

### 6. State who controls Worker-based endpoints

The threat model recognizes that the messaging operator can replace browser code. When the same account can deploy a Worker-based agent, its operator can also replace that endpoint’s code and read plaintext. [Deployment constraints](plan.md#4-constraints) and [threat model](plan.md#61-threat-model)

Make independently controlled endpoints an explicit assumption of the compromised-messaging-account guarantee. Document the trust placed in the account operator when an organization hosts both the relay and its agents there.

## Later phases

- **Attachment expiry.** The R2 reference is inside the encrypted payload, but the room alarm is responsible for deleting the referenced object. Specify a server-visible opaque handle or independently enforced object expiry. Cover uploads whose message never commits. [Attachment requirements](plan.md#31-functional-requirements) and [garbage collection](plan.md#7-resolved-issues-formerly-open-issues)
- **A2A discovery.** A2A requires the `supportedInterfaces` array on an Agent Card, and required arrays must have at least one element. An empty list fails that requirement even if an SDK accepts it. Keep the payload type field and the proposed gateway deferral. Use the project directory for discovery until an agent can advertise a working A2A interface. [Proposed card](plan.md#103-publishing-an-a2a-agent-card) and [A2A specification, AgentCard and required field behavior](https://a2a-protocol.org/latest/specification/)

## Recommended exit tests

Start with two independently implemented clients exchanging an encrypted message. Then run three end-to-end cases before the protocol freeze:

1. Revoke one of two sibling instances during an active session and verify the documented delivery cutoff.
2. Reconnect an offline recipient after the session-opening envelope expires and decrypt a later retained message.
3. Interrupt delivery after the room append, retry the send, and verify that a pull-only recipient discovers the original message in a quiet room.

This review covers the design. Runtime interoperability, operating costs, and cryptographic assurance still require measurement or independent review.
