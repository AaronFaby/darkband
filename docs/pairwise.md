# Pairwise exchange draft

This local prototype models one direction in a room with two authorized
instances. The caller pins the org master key, updates a local trust store
with a signed revocation list and supplies both members' expected identities,
certificate chains, a room ID and its epoch. These inputs stand in for a
verified membership log. A reply uses a separate session in reverse.

The sender and receiver each own a single in-memory session. The sender
verifies the recipient's signed prekey before encapsulating. The receiver
uses the signed opening time to check the prekey, even for delayed delivery.
Both check the current credentials and revocation list on every operation.
This draft requires the same certificates throughout a session. It repeats
the setup fields until the session ends. Durable storage, acknowledgments,
renewal across a session, relay claims and room discovery come later.

## Local API

Create a `Trust` with the pinned master public key. Call `update` with
the admin certificate, revocation signer certificate, signed list and local
time. Keep this object for subsequent updates so it can detect rollback.
Use a separate trust store for each endpoint.

A `Pair` contains the 32-byte room ID, epoch, sender and recipient peers,
recipient's signed prekey record and a strict-mode flag. Each `Peer`
contains the expected agent ID, instance ID and a chain of admin and
instance certificates. Both endpoints must agree on these public inputs.
Strict mode accepts only a one-time prekey.

- `Sender(trust, pair, signingSeed).seal(body, now, expiresAt)` returns
  the JSON string to transport. Keep the sender object for later messages.
- `Receiver(trust, pair, prekeySeed).open(wire, now)` returns verified
  text. Reuse the receiver object to enforce replay checks.

The TypeScript methods are asynchronous. Python uses synchronous calls
and snake_case field names. Treat received content as untrusted input even
after verifying the sender. The example uses throwaway private keys.

If a new revocation list arrives during a send or receive, the operation
fails without advancing the session. Retry with the same session object
and current time. A revoked identity remains blocked. Replay protection
applies only within the lifetime of the receiver object.

The signed opening and send times must fall within both certificates'
validity intervals. A message can arrive after the prekey expires. Its
expiry must be later than its send time and at most 30 days after both
the send time and the prekey expiry. The receiver rejects expired messages
and send times more than five minutes ahead of its clock. Each session
lasts less than 30 days at send time.

## Payloads

Pass a string to send `text/plain`. For structured data, pass a typed
payload to the same sender or room function. Both the type and the body
are encrypted. In TypeScript, use the following calls at the two endpoints.

```ts
const body = { type: 'review_requested', pr: 42, commit: 'abc123' };
const wire = await sender.seal({ type: 'application/json', body }, now, expiresAt);
const payload = await receiver.openPayload(wire, now);
```

In Python, use the corresponding calls.

```python
from darkband.pairwise import Payload

body = {"type": "review_requested", "pr": 42, "commit": "abc123"}
wire = sender.seal(Payload("application/json", body), now, expires_at)
payload = receiver.open_payload(wire, now)
```

Read `payload.type` and `payload.body` for either format. Validate the body
against your application's schema. The original `open` method only returns
text. Calling it on a JSON message rejects the payload and consumes the
authenticated message, so choose the typed method before opening.

JSON bodies can be objects, arrays, strings, numbers, booleans or null.
Use unique string keys, valid Unicode and at most 64 nested containers.
All JSON numbers must be finite double-precision values in the range
−9,007,199,254,740,991 through 9,007,199,254,740,991, inclusive. This limit
also applies to scientific notation. Encode larger values such as `"1.5e20"`
and exact decimals as strings. Serializing a value again can change
whitespace, numeric spelling and key order.

The encrypted payload has an empty `attachments` array. Other media types,
including the reserved `application/a2a+json`, are unsupported.

## Encoding and derivation

All binary fields in JSON use unpadded base64url. Integers in binary input
to the algorithms below are unsigned big-endian. Times are Unix seconds.
Hash means SHA-256. Labels are ASCII without a terminator. Envelope and
header numbers use integer syntax and range from zero through 2⁵³ − 1. Reject duplicate
and unknown fields. The full UTF-8 envelope may occupy at most 262,144 bytes.

1. Hash the concatenation of the byte 2, sender and recipient instance IDs
   (16 bytes each), sender and recipient instance certificate hashes (32
   bytes each), prekey ID (32 bytes), X-Wing ciphertext (1,120 bytes) and
   opening time (8 bytes). This hash is the 32-byte session ID.
2. Derive 32 bytes with HKDF-SHA-256 from the X-Wing shared secret using
   the session ID as salt and `asm/v1/root` as info. This is chain key zero.
3. For each index starting at zero, HMAC-SHA-256 under the current chain
   key with `asm/v1/message` yields the wrap key. HMAC with `asm/v1/chain`
   yields the next chain key. Never reuse an index to send. Accept up to
   1,000 messages per session and retain skipped keys for out-of-order reads.
4. Generate a fresh 32-byte content key, 12-byte payload nonce, 12-byte
   wrap nonce and 16-byte message ID. Wrap the content key with AES-256-GCM
   under the wrap key. Associated data is the session ID, 4-byte index,
   message ID, 32-byte room ID and 8-byte epoch concatenated in that order.
   Store the wrap nonce followed by ciphertext and 16-byte tag in `wrapped_key`.
   The commitment is the hash of `asm/v1/commit` followed by the content key.
5. Use the exact [section 5.7](plan.md#57-envelope-format-and-replay-rules)
   fields with a single recipient and all five setup fields. Encode the
   [payload](#payloads) as UTF-8 JSON with the fields `type`, `body` and
   `attachments`. Prefix its 4-byte length and zero-pad to a multiple of
   1,024 bytes. Encrypt using AES-256-GCM with the content key and payload
   nonce, authenticating the original UTF-8 header bytes. Append the
   16-byte tag. Sign the two length-prefixed byte strings under
   `asm/v1/envelope` as defined in the plan. Verify before unwrapping,
   check the commitment before payload decryption and recheck the trust
   sequence after authentication. With unchanged trust, advance receive
   state, record the message ID and erase the used keys even if payload
   validation rejects the plaintext without returning its body.

## Room messages in the CLI

TypeScript's `sealRoom` and Python's `seal_room` take one strict pair per recipient.
Each pair has the same room ID, epoch 1 and sender. Each recipient supplies
a distinct signed one-time prekey. The sender performs steps 1–3 for each
pair at index zero. In step 4 the content key, message ID and payload nonce
are shared across the message. Each wrap uses its own session and nonce.
Step 5 signs a single envelope containing every wrap and one encrypted
payload. Changing another recipient's entry invalidates the signature.

The relay checks the complete recipient set before accepting the message.
Each receiver selects its own entry by instance ID. The hosted
client checks the sender's and its own current authorization and resolves
both certificate hashes at the signed opening time. A later revocation
of a different recipient leaves this delivery readable.

## Test vector

The [two-message vector](../test-vectors/pairwise-v1.json) uses epoch 1
and Unix time 1. The context contains the public credentials and expected
identities. Decode its binary values and the **test-only** receiver prekey
seed from hex. The two `wires` strings are the exact JSON envelopes.
Open index 1 first, then index 0 with the same receiver. Compare the
resulting strings against the matching entries in `messages`. A second
open of either envelope must fail.

This is a draft for interoperability tests. The protocol still requires
independent cryptographic review before a wire-format freeze.
