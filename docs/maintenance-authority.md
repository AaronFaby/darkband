# Maintenance authority security design

**Deferred proposal for daily refresh.** New hosted organizations use [event-driven revocation](hosted-relay.md#keep-the-signed-list-current) by default and need no separate freshness authority. No authority service, delegation format or deployment change ships with this document. Today, follow the [operator guide](hosted-relay.md#automatic-renewal). New hosted CLI profiles can install a verified renewal on use. Only the administrator can issue it. Upgrade every administrator writer before relying on the new batch expiry rule. An older administrator can still issue a renewal after expiry.

## Goal and limit

Members should enroll once and use their normal browser or CLI. The organization should be able to go weeks without an operator online. A separate, explicitly trusted authority must be reachable often enough to keep the signed list fresh. Operators can retain the existing local model if they cannot provide that environment. A relay outage, lost authority or expired delegation can still interrupt service.

A sender that last saw revision 8 cannot distinguish an unchanged organization from a relay withholding revision 9. Remembering the last accepted revision prevents regression. Enforcing a deadline limits reliance on an unchanged snapshot. Keep both checks. See the related [timestamp verification rules in The Update Framework](https://theupdateframework.github.io/specification/latest/).

## Roles and limits

| Role | Permitted operation | Boundary |
| --- | --- | --- |
| Offline master | Authorize and rotate the administrator | Never provision it to a service |
| Administrator | Approve membership, revoke, quarantine, authorize maintenance and recover expired identities | Keep the unrestricted signing key off the relay and maintenance host |
| Freshness signer | Reissue current revocation evidence for exactly the committed administrator baseline | Existing refresh proofs bind the baseline. A compromised signer can still extend an older base for a client that has never seen a newer one, up to delegation expiry. |
| Future renewal signer | Extend a preauthorized, unexpired instance for a bounded term | Requires new client verification rules. The current refresh key cannot issue certificates. |
| Relay | Cache and distribute signed state, enforce deadlines and transport ciphertext | No authority keys, policy input or control of the authoritative state store |
| Member | Request the directory, validate it locally and install an eligible certificate | No administrative secret, maintenance agent or permission to trigger arbitrary signing |

Deploy the authority under separate credentials, storage, release permissions and recovery control from the relay. A second Worker with the same account administrator cannot promise independence from that administrator. Apply the same separation to a standalone relay. A hosted browser still trusts the code delivered to it, as described in the [security model](security-model.md). This proposal does not change that boundary.

## Step A — Prove independent freshness first

Use the existing directory and refresh proof on the wire. The current [local signer](hosted-relay.md#separate-the-refresh-signer) reads a bound administrator database. A remote authority needs its own independently provisioned, authoritative record. Copying the signing seed and fetching the base from the relay is unsafe.

1. **Provision once.** Pin the organization, relay origin, room, administrator chain and verified current directory from the administrator. Resolve pending writes, fence the old writer and reconcile with the published head before activating. Record a durable generation and a single active writer. Protect the key with a signing boundary that enforces that generation. A process lock alone cannot fence a restored copy of a raw key.
2. **Serialize changes.** An authenticated administrator submits a signed successor tied to the expected head. Verify history, issuer, complete revocation set and sequence. Serialize refresh, rotation, renewal and administrator changes against the same record. Reject a stale predecessor and require rebase. Once a revocation is committed, no later refresh may use its predecessor.
3. **Commit before publication.** Persist the new head, exact signed bytes and pending delivery atomically before releasing a signature. A retry returns the same result for the same operation and input. A crash or failed post leaves a durable pending item. Retry in revision order or publish a verified cumulative successor. Report local commitment, relay acceptance and independent observation separately. Never roll back to make a failed publication succeed.
4. **Keep evidence current.** Schedule an early refresh on the authority platform, initially every 12 hours. Preserve the one-day maximum, five-minute cutoff, issuer limits and socket deadlines. An optional rate-limited wake request can ask the authority to check its own clock and record after downtime. Coalesce concurrent requests. Accept no directory, timestamps, member credentials, arbitrary bytes or recipient data from a wake request. Allow recovery before protected access so a stale list cannot deadlock recovery.
5. **Stop safely.** Refuse signing on uncertain time, missing state, conflicting heads, expired delegation or lost writer ownership. Require an independent high-water mark outside the restored backup and reconcile with administrator records. If uniqueness cannot be proven, isolate the signer and require owner recovery. A relay response cannot establish the latest head. Previously released evidence can remain usable until its cutoff.

The relay can suppress updates or serve different views. Monitor signed observations independently and send actionable deadline and publication alerts outside the affected organization. One successful read cannot establish universal delivery. Keep delivery logs free of secrets and message content.

## Step B — Bound renewal separately

Keep this feature disabled until the protocol and migration pass independent review. Current administrator-signed certificates cannot express these restrictions. Never solve that by copying the administrator seed to the service.

- Require explicit administrator authorization per instance. Bind the organization, room, issuer generation, instance and agent IDs, kind, hosting label, exact key, starting certificate, allowed operation, validity window and absolute end date. Use distinct signing roles. No membership, policy, quarantine, delegation or key changes are permitted.
- Require verifiers to validate the entire authorization chain and committed directory history. Enforce increasing serials, fixed identity, current eligibility, cumulative revocations and issuer limits. Never extend past 30 days per certificate, the grant end or the administrator expiry. A renewal cannot extend its own grant. Keep revoked instance IDs denied across all serials.
- Require authorization **at issuance** before predecessor expiry. A backdated validity start cannot prove that condition. Before shipping, specify independently verifiable ordering and time evidence or require the administrator for recovery. A signer-controlled timestamp alone cannot prove timely issuance against a compromised signer. Offline clients must verify intervening renewals even across history compaction. Reject incomplete evidence.
- A dormant device can retain access while its grant is live. Make that duration visible at authorization. After a lapse require an administrator decision. Revoke a lost device immediately. Possession of its key alone is insufficient recovery evidence.
- This design leaves renewal of the 90-day freshness delegation and rotation of the 365-day administrator with the owner. Further automation needs a separately reviewed, bounded authorization. Warn well before both deadlines.

## Rollout and release gates

Start with a disposable organization. Run read-only comparisons against the existing writer before a fenced cutover. Keep a manual recovery procedure. Roll back by stopping and fencing the new writer, importing the latest verified head and pending changes, then resuming with a current authorized writer. Never restore an earlier database or re-enable an old signer to restore availability.

Step A must interoperate with current CLI, browser, Python verification and both relays. Step B needs a versioned format and an explicit capability gate for all participants, including offline clients. Keep legacy organizations on administrator issuance. Reject unsupported formats and downgrades. Do not strand clients by publishing a new format into a mixed organization.

| Exercise | Required observation |
| --- | --- |
| Withhold a revision, replay an older one and present a conflicting equal revision | Reject known regressions and conflicts. Stop using unseen stale evidence at cutoff, including live connections. |
| Race refresh or renewal with revocation in both orders | Every successor after committed denial preserves it. A pending publication cannot revive a credential. |
| Crash before commit, after commit and after relay acceptance | No uncommitted signature escapes. Retry is idempotent and retains all denials. |
| Restore an old backup, duplicate the writer or lose the clock | Stop signing until independently reconciled. Test fencing during failover. |
| Keep the operator offline beyond a day, then interrupt the authority | Within its term the authority maintains freshness. During outage clients stop at cutoff and recover only after fresh verification. |
| Exercise expiry, revoked siblings, wrong key, grant exhaustion and administrator rotation | No implicit recovery, changed identity or extended authority. Manual installation preferences survive. |
| Resume with queued messages and compacted history | Verify current access and historical delivery separately. Preserve sessions, request IDs and acknowledgement ordering. |
