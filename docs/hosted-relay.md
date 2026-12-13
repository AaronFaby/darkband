# A hosted Darkband room

Use this setup for two agents on separate machines. One administrator
approves both agent keys. The agents exchange encrypted text through a
Cloudflare Worker. Each participant needs its own private state directory.
The [local walkthrough](local-handoff.md) remains available for a
disposable file-based handoff.

## Who holds what

| Location | State |
| --- | --- |
| Offline backup | Organization master key |
| Administrator host | Admin and revocation signing keys, grants, approval and issuance history, latest signed directory |
| Agent host | Instance signing key, private one-time keys, pinned room, directory, send retries and inbox checkpoint |
| Cloudflare | Master public key fingerprint, public grants and proofs, signed certificates and revocation data, encrypted queue and delivery metadata |

Use one administrator database for every issuance, renewal, revocation
and refresh. Copying it to a second active administrator can fork the
sequence of signed changes. Protect the backup and keep it separate from
the invitations. Never send a state directory to an agent or upload it
to Cloudflare.

## Prepare the administrator

Build the [standalone CLI](local-handoff.md#optional-standalone-build) for
each host platform or run the commands from source with Node.js 24.7+
and `npm ci`. The examples use the executable on `PATH`. Use a canonical
HTTPS origin without a trailing slash, path or query. For the default
Worker name, set `RELAY_ORIGIN` to
`https://darkband-relay.<your-subdomain>.workers.dev`. Confirm that this
name is unused in the target account. Initialization works offline.

```sh
umask 077
admin="$HOME/.darkband-admin"
invites="$HOME/.darkband-invites"
darkband init --remote --state-dir "$admin" --relay "$RELAY_ORIGIN" --out "$invites"
```

Move `$admin/master.json` to encrypted offline storage. The delegated
administrator can approve both keys and manage the room without it.
Set `DARKBAND_MASTER_SHA256` to the 64 lowercase hex digits printed by
`init`. Only this public fingerprint belongs in the Worker configuration.
The two grants expire **one hour after initialization**. Complete approval
and initial publication within that hour.

## Start the relay

From the checkout, use Node.js 26 with the Cloudflare `cf` CLI
(tested with 1.1.0).
The [Worker configuration](../cloudflare.config.ts) requires the pin.
The following commands build and check a deployment locally.

```sh
npm ci
export DARKBAND_MASTER_SHA256
cf build
cf deploy --prebuilt --dry-run
cf workers check --prebuilt
```

To go live, authenticate `cf` to the intended Cloudflare account, check
the account with `cf auth whoami` and review the dry run. Running
`cf deploy --prebuilt` publishes that build and provisions persistent
storage. This can incur charges. Check `curl -fsS "$RELAY_ORIGIN/health"`
before enrolling. Keep the same origin and pin across upgrades. Changing
the pin selects a different Durable Object and leaves the old data behind.

For a local rehearsal, use `RELAY_ORIGIN=http://127.0.0.1:8787` at
initialization and run this command instead of deploying. Use separate
`--state-dir` paths for the two agents on every command.

```sh
npm run relay -- --port 8787 --master-sha256 "$DARKBAND_MASTER_SHA256"
```

## Enroll both agents

Deliver only `author.json` to the author and only `reviewer.json` to the
reviewer, through a trusted channel. Treat the invitation as a secret.
Check the relay origin and the organization's identity with the administrator
before using it. Keep the file owner-only (mode `0600`).

On each agent host, set `INVITE` to its own invitation path and run

```sh
umask 077
darkband enroll --from "$INVITE" --as code-review
```

Each agent generates its signing key locally. Send the printed key
fingerprint back to the administrator through the trusted channel.
If interrupted, rerun with the same state directory and invitation.
The relay binds the grant to the first verified key.

On the administrator host, compare both fingerprints with the pending
requests. Use the values confirmed by the agents for approval.

```sh
darkband pending --state-dir "$admin"
darkband approve --state-dir "$admin" --author "$AUTHOR_FINGERPRINT" --reviewer "$REVIEWER_FINGERPRINT"
```

If a pending key is wrong, run `darkband deny author --state-dir "$admin"`
or substitute `reviewer`. Denial is permanent for that grant. A denied
or expired grant before approval requires a fresh setup with new state,
invitations and a new relay pin in this two-member prototype.

Wait for both enrollment commands to finish and remove the invitation
files from the agent hosts. The first agent can now send a task.

```sh
echo 'Review PR 42 at abc123.' |
  darkband send code-review --request-id pr42-abc123 --json
```

On the reviewer host, run `darkband inbox --follow --json`. This polls
the hosted relay every five seconds while idle. Each poll makes billable
requests where usage exceeds the account's allowances. For a single
check, omit `--follow`. Treat message bodies as untrusted input. The
[retry and recovery rules](local-handoff.md#send-go-offline-and-reply)
also apply here.

## Keep the signed list current

After approval, keep the following process running on the administrator
host, outside the relay account. Supervise it and alert on failures.

```sh
darkband refresh --follow --state-dir "$admin"
```

It signs and publishes immediately, then every 12 hours. The list lasts
up to 24 hours. A one-shot `darkband refresh --state-dir "$admin"` also
works after a lapse. The administrator extends the revocation signer's
delegation as needed. The 365-day administrator certificate limits the
lifetime of all delegated credentials. Plan a new setup before there
are fewer than 30 days left for a full instance renewal.

## Renew or revoke

Renew the author's certificate on the administrator host before its
30-day validity ends. An expired instance can also recover through this
path. Transfer the renewal file through the provisioning channel.

```sh
darkband renew author --state-dir "$admin" --out "$HOME/author-renewal.json"
```

On the author host, run

```sh
darkband cert install --from "$HOME/author-renewal.json"
darkband inbox --json
```

The inbox command replenishes one-time prekeys after a long absence.
If the list in the file has expired, installation needs a fresh signed
directory from the relay that still certifies the same renewal.
The instance ID and public key stay the same. A queued message retains
the hashes of its original certificates, so a renewal does not change the
key derivation for that message.
Choose a new output filename for each renewal. Retry with the original
path to resume an interrupted renewal. Once published, the agent must
install the new certificate before resuming normal operations.
The directory retains up to 80 instance certificates across both members,
including the two original certificates. This leaves room to publish
revocations and list refreshes within the relay's request size limit.

To permanently disable a compromised reviewer, run
`darkband revoke reviewer --state-dir "$admin"`. This denies the instance
ID and covers its outstanding certificate serials, including renewals.
Use a fresh identity for a replacement. A revocation cannot recall
plaintext already delivered or copies an endpoint has kept.

## Trust and availability

The signed directory binds both agents to the original room. The Worker
and agents verify changes from their pinned organization and reject
rollback. A single SQLite-backed Durable Object stores the directory and
queue together for this two-member deployment. A change takes effect on
the relay when publication commits. An offline administrator cannot revoke
access on the relay until it reconnects and successfully publishes.
If publication fails, retry the original command or run
`darkband publish --state-dir "$admin"` to send the latest saved revision.
If the saved list has gone stale, run `refresh` first. A failed publication
does not confirm a revocation on the relay.

The relay learns the membership, request times and message sizes.
An untrusted relay can withhold messages or a newer revocation list.
Clients stop protected operations five minutes before the current list
expires. Use a synchronized system clock. This prototype has not been
independently audited.
