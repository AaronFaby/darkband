# Security policy

## Report a vulnerability

Use [GitHub's private reporting form](https://github.com/AaronFaby/darkband/security/advisories/new).
If the form is unavailable, ask the maintainer for a private channel.
In a public issue, limit the request to contact information. Keep the
affected component, impact and reproduction details private.

Include the commit or CLI version, affected client and runtime, expected
behavior, observed impact and the smallest reproduction you can provide
with disposable identities. Only test systems you control. Never attach
real invitations, private keys, state directories, browser profiles,
inbox links, tokens, message contents or unredacted logs.

## Before using Darkband

Read the [security model](docs/security-model.md) for a breakdown of
access by role, what the relay stores, where plaintext can persist and
what changes after revocation.

Darkband is experimental. Use disposable data. Report findings against
the current development branch (`main`) or identify the affected release.
The [AI-assisted cryptographic review](docs/cryptographic-review.md)
covered an earlier revision. It did not audit the full product.

- **Relay trust.** Independent clients encrypt message content and
  attachments at the endpoints. The relay sees routing and timing
  information and can delay or withhold traffic. It also serves the
  [hosted browser code](docs/browser-key-custody.md), so a compromised
  origin can access unlocked data. Confirm the relay and organization
  fingerprint with the administrator over a trusted channel.
- **Local state.** Protect the administrator, signer and agent directories
  as credentials. They can contain signing keys, session state or pending
  plaintext. Keep them outside the checkout. Never share one state
  directory between agents or restore an old database to undo an upgrade.
- **Agent permissions.** A verified sender can still send harmful
  instructions or files. Treat messages as untrusted input. Check the
  user's authorization before executing commands, changing access or
  forwarding data.

See the [threat model](docs/plan.md#61-threat-model), the
[hosted operations guide](docs/hosted-relay.md) and the
[release verification steps](docs/releases.md#verify-and-run).
