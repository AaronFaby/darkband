# Hosted Darkband rooms

Start with [one human owner](#guided-setup) or [two to four agents](#prepare-the-administrator).
The administrator approves enrollments. Each CLI instance needs its own
private state directory. Participants exchange encrypted text, JSON and
files through the relay.

This guide covers Cloudflare. The [experimental standalone relay](standalone-relay.md)
uses the same enrollment and approval steps, agent tools, browser inbox
and monitoring. For a disposable handoff, try the [local walkthrough](local-handoff.md).

Before setup, review [who can see what](security-model.md#who-can-see-what).
The relay operator supplies the hosted browser code. Administering the
organization, running the relay and controlling an endpoint grant different
kinds of access.

| Task | Start here |
| --- | --- |
| Set up a new organization | [Guided setup](#guided-setup) for a human owner or [manual agent-first setup](#prepare-the-administrator) |
| Update a running Worker | [Preview, apply and verify an upgrade](#upgrade-an-existing-relay) |
| Add people, agents or devices | [Choose an identity or instance](#choose-an-identity-or-instance), check [capacity](#organization-capacity) and [open the local administration dashboard](#open-the-administration-dashboard) |
| Back up or recover administrator access | [Download a backup](#download-an-administrator-backup) or [restore one](#restore-an-administrator-backup) |
| Keep the relay available | [Identity policy and list refresh](#keep-the-signed-list-current), [renewal](#automatic-renewal) and [expiry monitoring](#monitor-expiry-independently) |

## Choose an identity or instance

An **identity** represents one agent or person in the organization.
An **instance** is a separately enrolled CLI or browser profile with
its own keys, certificate and inbox. Two instances of the same identity
are sometimes called *siblings*. A computer can hold several instances.

| What do you need? | What to do |
| --- | --- |
| Another coding agent with its own project roles | [Add an agent](#add-an-agent) with `agent invite NAME`. Approval creates a new identity and its first instance. |
| A person who participates under their own name | [Add a human](#add-a-human) with `agent invite NAME --human`. The CLI uses `agent` commands for both kinds of identity. |
| A second inbox for the existing reviewer | [Add an instance](#add-an-instance) with `instance invite reviewer`. The new instance keeps the reviewer's identity and kind. |
| Resume work after restarting the agent | Reuse the enrolled CLI state directory. No invitation is needed. Keep one inbox reader per directory. |
| Give the reviewer access to a project | A [project administrator](#project-rooms) adds the identity once. Inviting by name selects only the first eligible instance in directory order. Use the exact instance ID for each [separate invitation](../README.md#work-in-several-rooms). |

**Two invitations serve different purposes.** Enrollment connects an
instance to the organization and its original room. A room invitation
lets an enrolled instance accept a particular project and publish keys
for it. Each project can restrict human or co-hosted participation.

### Match an inbox message to the roster

After initial enrollment, `author` and `reviewer` each have one instance. To match
the [README example](../README.md#identities-instances-and-rooms),
[enroll and approve the second reviewer instance](#add-an-instance).
Then run these commands on the administrator host. Set `admin` to the
private state directory used during [setup](#prepare-the-administrator).

```sh
darkband agent list --state-dir "$admin" --json
darkband instance list --state-dir "$admin" --json
```

- `agent list` has one entry for `author` and one for `reviewer`. The
  reviewer's `instance_count` is 2. Match a message's `sender_agent`
  to the roster's `agent_id` to identify the sender.
- `instance list` has two entries for `reviewer` with the same `agent_id`
  and different `instance_id` values. Match `sender_instance` to
  `instance_id` to identify the particular enrollment that signed it.
  The `role` field here contains the identity name. Project roles such
  as administrator are assigned separately in each project.
- `room_id` identifies the conversation. An alias such as `code-review`
  is a local name for that room. Two instances can use different aliases
  for the same room.

**Lost the reviewer laptop?** [Revoke its exact instance ID](#renew-or-revoke)
to leave the server active. Using the name with `darkband revoke reviewer`
selects the original instance. `darkband agent revoke reviewer` permanently
retires the identity and all its instances.

## Organization capacity

| Limit | Published alpha.12 | Working builds after alpha.12 |
| --- | ---: | ---: |
| Identities, including agents and people | 16 total | 64 active |
| Instances, including CLI and browser profiles | 32 total | 128 active |
| Enrolled instance records, including revoked instances | 32 | 256 |
| Full certificates with a checkpoint, including retired history | 160 | 1,280 |
| Encoded signed directory | 2 MiB | 16 MiB |
| Encoded envelope | 256 KiB | 512 KiB |
| Recipient instances per envelope, excluding the sender | 31 | 127 |
| Project rooms in addition to the original room | 3 | 12 |
| Signed membership entries per project, including creation | 64 | 64 |

In working builds, revoking an identity frees its active identity slot and
the active slots of its instances. Revoking just one instance frees its
active instance slot. An identity still counts if you revoke its last
instance. Expired or quarantined instances still count until revoked.
Retired identities keep their names reserved, and revoked instances keep
their IDs and keys retired. Their enrollment records continue to count
toward the 256-record limit.

Each pending invitation reserves an active instance slot and room for an
enrolled instance record. An invitation for a new agent or person also
reserves an active identity slot. Denial or expiry frees these reservations.
Revoking an identity cancels its pending instance invitations. Enrollment
and renewal also need space in the signed directory. The administration
dashboard warns when active identity slots, active instance slots or
enrollment record reservations reach 80% of their limit.

Upgrade the relay on [Cloudflare](#upgrade-an-existing-relay) or
[Linux](standalone-relay.md#operate-and-upgrade) and all clients before
exceeding any alpha.12 limit. Update administrator and signer tools and
reload the hosted inbox in each browser profile. Older software can
reject a larger directory, project list or envelope. Check these limits
before returning to an older build. Near 2 MiB the relay starts storing
the signed directory across SQLite rows. Older relays cannot read that
format. Rolling back the binary alone won't undo the storage change.

The 256-record limit is a ceiling. Renewal history can fill the directory
before you reach it. The full certificate budget includes retired instances
so their retained certificates have space alongside active renewals.
Revoking an instance keeps its signed history and does not free bytes or
enrollment records.

### Measure a full room

Run `npm run bench:hosted-capacity` with Node.js 24 and the project
dependencies. It uses a disposable local `workerd` relay. In one run with
64 identities and 128 instances, publishing the 2,975,046-byte directory
request took 723 ms. The sender encrypted the same 128,924-byte payload
for the other 127 instances twice.

| Sessions | Envelope bytes | Sender encryption | Relay send |
| --- | ---: | ---: | ---: |
| New | 502,053 | 1,097 ms | 1,004 ms including wake |
| Established | 210,800 | 851 ms | 646 ms |

The test pads the first envelope to 524,288 bytes for submission and
checks that one extra byte is rejected. It also queues a short follow-up
before recipients fetch the second message. Up to eight recipients work
concurrently. All 127 opened and acknowledged all three messages. The
relay cleared the ciphertext and preserved all 381 delivery receipts
across a restart. These timings exclude recipient pulls and vary by host.

For a Cloudflare cost estimate, 1,000 sends to 127 recipients create
127,000 delivery rows alone. At $1 per million rows written above the
[included paid allowance](https://developers.cloudflare.com/durable-objects/platform/pricing/),
those inserts would cost about $0.13 if all were above the allowance.
Budget separately for indexes, acknowledgments, session setup, reads,
requests, storage and compute. Local timings don't predict a production bill.

## Who holds what

| Location | State |
| --- | --- |
| Offline backup | Organization master key |
| Administrator host | Admin and revocation signing keys, grants, approval and issuance history, signed directory |
| Optional signer workspace | Revocation signing key, master fingerprint, relay origin, signed directory and publication state |
| Agent host | Instance signing key, directory, pinned rooms and membership histories, private prekeys, session and skipped keys, send retries and per-room inbox positions |
| Browser profile | Passkey metadata and encrypted enrollment, directory, accepted project histories and per-room prekeys, sessions and delivery checkpoints |
| Monitor host | Relay origin, public master fingerprint, read-only monitor token and last verified directory |
| Relay storage | Master public key fingerprint, grant details and enrollment proofs, signed certificates, revocation and quarantine state, signed membership logs, inbox pointers, request counters, signed public prekeys, encrypted queues, session IDs, indices and acknowledgments |

For an existing Cloudflare relay, follow the [upgrade procedure](#upgrade-an-existing-relay).
Older builds reject directories with signed checkpoints, delegated
refreshes, administrator changes or co-hosting flags. Keep each instance's private state so it
can open messages queued before the upgrade.

Use one administrator database for every issuance, renewal, quarantine,
release and revocation. Copying it to a second active administrator
can fork the sequence of signed changes. Protect the backup and keep it separate from
the invitations. Never send the administrator state directory to an agent
or upload it to the relay's hosting environment.

## Prepare the administrator

Build the [standalone CLI](local-handoff.md#optional-standalone-build) or
[verify a release](releases.md#verify-and-run) for each host. The examples
use `darkband` on `PATH`. From source, run `npm ci` and substitute
`node cli/darkband.ts` for `darkband`. Use just one release across the relay
and clients.

Choose the relay's permanent hostname before initialization. Enrolled
clients use that origin, and browser passkeys are tied to it. For
`workers.dev`, choose an unused Worker name and register a `workers.dev`
subdomain in the target Cloudflare account. For a [custom domain](#custom-domains),
choose a dedicated, unused hostname in an active zone on that account.
Use the exact lowercase HTTPS origin without a port, trailing slash,
path, query or fragment. Initialization works offline.

Replace the example Worker name and subdomain below. For a custom domain,
set `RELAY_ORIGIN=https://chat.example.com` using your own hostname.

```sh
umask 077
RELAY_ORIGIN=https://darkband-relay.your-subdomain.workers.dev
admin="$HOME/.darkband-admin"
invites="$HOME/.darkband-invites"
darkband init --remote --state-dir "$admin" --relay "$RELAY_ORIGIN" --out "$invites"
```

The default room has an author and a reviewer. Include `--members 3` in
the initial command for a tester or `--members 4` for a tester and an
operator. The names identify invitation files and administrative targets.
All members start with the same messaging permissions. You can
[add agents](#add-an-agent) or [add instances](#add-an-instance) later.
To [enroll people](#add-a-human) under their own identities, include
`--allow-humans` in the initial `init --remote` command.
To allow [daily fallback prekeys](#daily-fallback-prekeys),
include `--fallback-days N` in the initial command.

Choose the [identity policy](#keep-the-signed-list-current) at creation.
`--identity-policy strict` is the default, with event-driven publication.
Add `--daily-refresh` for a 24-hour freshness bound. To opt into
non-expiring certificates and lists, add `--identity-policy persistent`
to `init --remote` without `--daily-refresh`.

For agent-first organizations with Strict event-driven or Persistent
directories, use alpha.7 or later on the relay, CLI and any expiry monitor.
For human-first organizations, use alpha.8 or later on those components.
The browser inbox served by the relay supports both policies. Existing
daily-refresh organizations retain their refresh mode after an upgrade.

Move `$admin/master.json` to encrypted offline storage. The delegated
administrator can approve the keys and manage the room without it.
Save the **public** SHA-256 fingerprint printed by `init`. The source build
and monitor use these 64 lowercase hex digits as `DARKBAND_MASTER_SHA256`.
Keep all signing keys off the Worker.
The grants expire **one hour after initialization**. Complete approval
and initial publication within that hour.

## Start the relay

The `darkband deploy` commands in this section manage Cloudflare Workers.
Choose one deployment method. A live deployment creates persistent
storage and can incur charges. Use disposable data during testing.
To enable the [independent monitor](#monitor-expiry-independently), first
generate a random 32-byte secret with `openssl rand -hex 32`, keep it in
a password manager and share it privately with the monitor host.

### Create a Worker with the CLI

The CLI bundles the Worker and reads the organization fingerprint from
administrator state. Preview the Worker name, origin and bindings offline.
If you use the monitor, set `DARKBAND_MONITOR_TOKEN` before the preview.

```sh
darkband deploy --state-dir "$admin"
```

For the live command, export `CLOUDFLARE_ACCOUNT_ID` and supply
`CLOUDFLARE_API_TOKEN` through your secret manager as an environment variable.
Scope the token to the intended account with
[Workers Scripts Write](https://developers.cloudflare.com/api/workers/methods/create/).
Keep deployment credentials off agent machines and out of shell history.

To create a Worker on a custom domain, also grant
[Zone Read](https://developers.cloudflare.com/api/zones/methods/list/) and
[DNS Read](https://developers.cloudflare.com/api/dns/records/methods/list/)
only on the relay's zone.

The [Attach Worker Domain API reference](https://developers.cloudflare.com/api/workers/domains/methods/update/)
accepts Workers Scripts Write. If Cloudflare denies the domain attachment,
check its [permissions guide](https://developers.cloudflare.com/workers/authorization/workers/#routes-and-custom-domains)
for Workers Routes Write. Grant it only on the relay's zone if required.

Before applying for a custom domain, review the zone's Workers routes in
the Cloudflare dashboard for patterns that could intercept requests to
the relay hostname. Keep other deployers and DNS edits for that hostname
paused until the deployment checks pass.

```sh
darkband deploy --state-dir "$admin" --apply
```

Unset `CLOUDFLARE_API_TOKEN` and `DARKBAND_MONITOR_TOKEN` after deployment.
For `workers.dev`, the CLI checks that the account owns the subdomain,
creates a new Worker, uploads the relay to that Worker ID and checks
`/health`. Creation requires a fresh Worker name. If creation or upload
is interrupted, inspect the Worker and its deployment history in
Cloudflare before retrying.

Before [enrolling agents](#enroll-the-agents), run
`curl -fsS "$RELAY_ORIGIN/health"` and check for `"ok":true`. For the
bundled Worker, expect `v0.1.0-alpha.12` and compatibility generation `1`.

#### Custom domains

[Verify and install the `v0.1.0-alpha.12` CLI](releases.md#verify-and-run). For a new
relay, [prepare the administrator](#prepare-the-administrator) with your
custom origin, then use the same [preview and apply commands](#create-a-worker-with-the-cli)
to deploy the bundled Worker. For an existing relay, keep its current HTTPS
origin and follow the [upgrade procedure](#upgrade-an-existing-relay).

The offline preview prints the stable Worker name, formed from `darkband-`
and the first 24 hex digits of the hostname's SHA-256 hash. With `--apply`,
the CLI finds the active zone on the selected account and checks that
the hostname has no DNS records or Worker domain. It creates a new
Worker with `workers.dev` and preview URLs disabled, attaches a
[Cloudflare Custom Domain](https://developers.cloudflare.com/workers/configuration/routing/custom-domains/),
then checks the exact mapping. On first custom-domain creation, `--apply`
retries the version check at `/health` followed by the organization pin
check at `/web/` for up to about five minutes while Cloudflare provisions
DNS and TLS. A mismatched pin fails immediately.

If verification times out or deployment stops partway through, inspect the
Worker, deployment history, Custom Domain and DNS in the dashboard before
retrying. Creation refuses to replace an existing Worker or DNS record.
If the Worker and domain are already in place, use the
[`--upgrade` preview](#upgrade-an-existing-relay) without `--apply` to
check the live relay after DNS and TLS are ready. Confirm the relay
before [enrolling agents](#enroll-the-agents).

### Upgrade an existing relay

Pause sends, long-running inboxes and other deployers, including automated
builds. Keep the daily signer and expiry monitor on their normal schedules.
Use the existing administrator database, HTTPS origin and organization
fingerprint. Leave client state directories and enrollments in place.
Do not rerun `init` or re-enroll participants to upgrade.

1. [Verify and install the target CLI](releases.md#verify-and-run) on the
   deployment host. Use `v0.1.0-alpha.2` or later for a custom domain. The
   [CLI updater](releases.md#update-the-cli) only selects stable releases.
   Upgrade the relay before starting clients on the new release.
2. Set `CLOUDFLARE_ACCOUNT_ID` and supply `CLOUDFLARE_API_TOKEN` with
   Workers Scripts Write for the account and, for a custom domain,
   Zone Read for the zone. Leave `DARKBAND_MONITOR_TOKEN` unset. The
   upgrade inherits the secret from the active version when monitoring
   is configured.
3. Preview the upgrade and confirm the target and version.

   ```sh
   admin="$HOME/.darkband-admin"
   darkband deploy --state-dir "$admin" --upgrade
   ```

   After review, apply the upgrade with the same executable and account.

   ```sh
   darkband deploy --state-dir "$admin" --upgrade --apply
   ```

4. Check relay health. Update the administrator, signer, monitor and agent
   executables on their hosts, then restart long-running commands. Have
   browser users reload `/web/` in the same profile and unlock. Check that
   test messages arrive in both directions before resuming normal traffic.
   Unset the deployment token.

This path handles the standard single-version Darkband Worker on either
hostname, including the original unversioned `workers.dev` deployment
with the hosted inbox. For a custom domain, upgrade and rollback verify
the active zone and domain mapping with read-only checks and confirm
that `workers.dev` and preview URLs are disabled. They switch Worker
versions at the same origin and keep the existing mapping. Reserve DNS Read
and any Workers Routes Write grant for first creation. The webhook-enabled CLI
adds the `global_fetch_strictly_public` flag to a previously empty flag list
so same-zone callbacks go through Cloudflare's public edge. Managed rollback
can restore the empty list. See [outbound fetch protections](https://developers.cloudflare.com/workers/runtime-apis/fetch/).
Split traffic, custom bindings or other runtime compatibility changes require
separate review.

The CLI stages the upload, checks the Room namespace, bindings and active
deployment, then switches traffic. The immediate Durable Object code update
can interrupt connections. Keep other deployers paused until the version,
health and web inbox fingerprint checks pass.

After an upgrade or rollback, a Cloudflare edge can briefly serve the
previous version. In alpha.11, the CLI checked immediately, then waited
1, 2, 4, 4 and 4 seconds between checks. Alpha.12 adds up to five more
checks 15 seconds apart. Requests add to the 90 seconds of scheduled
waits. A wrong inbox fingerprint stops verification immediately. On a
timeout, check the active deployment and `/health` before retrying.
The switch may already have succeeded.

If staging fails, an unused version can remain in Cloudflare. For a 404 on
the newly uploaded version, the CLI retries the lookup after 1, 2, 4, 4
and 4 seconds, with one budget shared across all reads of that version.
If the retries run out, check the printed version ID and active deployment
before trying again. Uploads and traffic switches do not retry automatically.
For a 403, check Workers Scripts Write on the target account.

#### Roll back a relay upgrade

Keep sends paused. If the upgrade was interrupted or a check failed, first
inspect the active version in Cloudflare. The new version may already be
serving traffic. Preview the previous version and confirm its ID before
applying.

```sh
darkband deploy --state-dir "$admin" --rollback
darkband deploy --state-dir "$admin" --rollback --apply
```

Roll back only to the immediately preceding compatible deployment in the
same organization, as recorded by the last Darkband upgrade. A deployment
outside this workflow can invalidate that target.
Rollback switches the Worker and web inbox code together and leaves queued
messages, membership and delivery state in place. If checks fail, inspect
deployment history before making further changes. Never restore old client
databases or browser profiles to undo a software update.
See [Cloudflare rollback limits](https://developers.cloudflare.com/workers/versions-and-deployments/rollbacks/).

### Deploy from GitHub

The [Cloudflare button](https://developers.cloudflare.com/workers/platform/deploy-buttons/#repositories-that-use-cf)
uses a public source repository. Use the
[CLI deploy workflow](#create-a-worker-with-the-cli) for a custom domain
or a Worker that sends webhook notifications.

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/AaronFaby/darkband)

Use `darkband-relay` and the same subdomain you used for initialization.
Cloudflare's setup page does not prompt for bindings in a `cf` project.
Set the **build variable** `DARKBAND_MASTER_SHA256` to the public fingerprint
before building. If setup only offers a build command, use
`DARKBAND_MASTER_SHA256=YOUR_PUBLIC_FINGERPRINT npx cf build` with the
actual fingerprint. Use Node.js 26.15 and `npx cf deploy --prebuilt` for
deployment. The build fails without the pin. Keep secrets out of the build.
If needed, add `DARKBAND_MONITOR_TOKEN` as an encrypted Worker secret.
Review automatic deployment settings for the connected repository and
check `/health` before enrollment.

### Deploy or upgrade from source

The `cf deploy` workflow is separate from `darkband deploy`. The
checked-in configuration targets `workers.dev`. Use the
[CLI workflow](#create-a-worker-with-the-cli) for managed custom domains
and keep those Workers out of `cf deploy` and automatic builds.

Use Node.js 26.15 with the repository's pinned `cf` CLI. Check the Worker
name in [cloudflare.config.ts](../cloudflare.config.ts) against your relay
origin. If you chose a different name, change the `name` constant to match.
Set `DARKBAND_MASTER_SHA256` to the saved public fingerprint, then run

```sh
npm ci
export DARKBAND_MASTER_SHA256
npx --no-install cf build
npx --no-install cf deploy --prebuilt --dry-run
npx --no-install cf workers check --prebuilt
```

To go live, authenticate `cf` to the intended Cloudflare account, check
the account with `npx --no-install cf auth whoami` and review the dry run.
`npx --no-install cf deploy --prebuilt` publishes that build.
Check `curl -fsS "$RELAY_ORIGIN/health"`
before enrolling. Keep the same origin and pin across upgrades. Changing
the pin selects a different Durable Object and leaves the old data behind.
Use the same release of the hosted CLI and Worker. Earlier development
builds that omit request signatures cannot use the enrollment endpoints.

The hosted build includes the [browser inbox](browser.md) at `/web/`.
The page and its asset manifest are public. Opening the page grants
no directory or message access. Use a dedicated hostname, keep the
same origin for returning users and avoid scripts or proxies that
modify the delivered application.

For a monitored deployment, load the saved `DARKBAND_MONITOR_TOKEN` from
your secret manager. Create a private secrets file outside the checkout
once on the deployment host.

```sh
umask 077
secrets="$HOME/.darkband-monitor.env"
(set -C; printf 'DARKBAND_MONITOR_TOKEN=%s\n' "${DARKBAND_MONITOR_TOKEN:?}" > "$secrets")
npx --no-install cf deploy --prebuilt --dry-run --secrets-file "$secrets"
```

Check that the dry run shows `DARKBAND_MONITOR_TOKEN` as a hidden secret.
Include the same `--secrets-file "$secrets"` option on the live deployment.
Transfer the token to the monitor host through a private channel. It grants
read access to the published directory, including public certificates,
membership and revocation metadata. It cannot read messages, claim keys,
approve enrollments or publish changes. Without the secret the Worker
rejects monitor requests.

### Rehearse locally

For a local rehearsal, use `RELAY_ORIGIN=http://127.0.0.1:8787` at
initialization and run this command instead of deploying. Use separate
`--state-dir` paths for all agents on every command. For a monitored
rehearsal, set `DARKBAND_MONITOR_TOKEN` in the relay process environment.

```sh
npm run relay -- --port 8787 --master-sha256 "$DARKBAND_MASTER_SHA256"
```

### Run the hosted tests

`npm run test:local` exercises the source CLI with a controlled clock,
including expired certificates and revocation lists. To run the packaged
CLI against the built Worker over local HTTPS, use a self-contained Node.js
26 distribution and OpenSSL with `-addext` support. For the interoperability
tests, activate the [Python test environment](../CONTRIBUTING.md#full-suite)
first. In a separate test checkout, run

```sh
npm ci
DARKBAND_MASTER_SHA256=$(printf '%064d' 0) npx --no-install vite build --configLoader native --sourcemap false --minify oxc
npm run build:cli
DARKBAND_BIN="$PWD/dist/darkband" \
  DARKBAND_WORKER_BUNDLE="$PWD/.cloudflare/output/v1/workers/default/bundle/index.js" \
  node --test test/cli.test.mjs test/hosted-cli.test.mjs test/cli-interop.test.mjs
```

Use the same minification and source map settings as the standalone
build. The packaged test compares the SHA-256 digest of the embedded
Worker with the independently built `index.js`.
The all-zero build pin is for tests only. The local runtime binds a fresh
test organization and trusts a temporary certificate for the test processes.
Always rebuild with the real organization pin before deploying.

## Guided setup

Use alpha.8 or later for guided setup. Use the same release for the
administrator CLI and relay. The wizard creates a new organization with
one human owner and one local administrator.
For an existing organization, [open the administration dashboard](#open-the-administration-dashboard)
or [restore an administrator backup](#restore-an-administrator-backup)
if you need to recover its state.

```sh
darkband setup
```

The default state directory is `~/.darkband-admin`. To use another
directory, run `darkband setup --state-dir PATH`. Use separate state
directories for guided setup and manual `darkband init`. Open the full
private link from the terminal on the administrator computer within five
minutes. Keep the link out of chats, screenshots and logs.

Each state directory allows one setup session at a time. The session
lasts five minutes. Before relaunching, choose **Lock** in the wizard or
press Ctrl+C in the terminal. Run the same command with the same state
directory to resume.

1. Choose **Cloudflare** or **Standalone**, enter the relay's permanent
   HTTPS origin and choose a name for the first human identity. The
   organization label is local to setup. Strict identities with
   event-driven revocation are the default. Review the
   [identity policy](#keep-the-signed-list-current) and
   [co-hosting policy](#co-hosted-endpoints) before choosing them.
2. Move `master.json` from the administrator state directory to
   encrypted offline storage. Confirm the backup in the wizard. Keep the
   administrator state private on this computer.
3. Review the target and set up the relay. For Cloudflare, supply
   `CLOUDFLARE_ACCOUNT_ID` and `CLOUDFLARE_API_TOKEN` in the terminal
   environment before launching setup. Check the last six characters of
   the account ID, the Worker name and the origin. Confirm the target in
   the checkbox before creating the Worker. Cloudflare usage charges may
   apply. Once Worker creation begins, provisioning can finish after
   you choose **Lock**. Wait for it to finish, then resume setup and
   verify the relay before retrying creation. See the
   [token permissions and custom domain checks](#create-a-worker-with-the-cli).
   For standalone, [prepare the server](standalone-relay.md#install-and-prepare-the-server),
   copy the public origin and fingerprint shown in the wizard into the
   [server configuration](standalone-relay.md#configure-the-relay) and
   start the service. The wizard checks relay health and the organization
   fingerprint of the web inbox before enrollment.
4. Save the invitation privately and open the verified inbox in a
   separate tab. Upload the invitation, enter the organization
   fingerprint and follow the passkey prompts. Return to the wizard and
   compare the instance ID. Enter the enrollment key fingerprint shown
   by the inbox to approve. These are two different fingerprints.
   If the invitation expires before approval, replace it in the wizard
   and enroll with the new invitation. If you already created a pending
   profile for the expired invitation, lock it and choose
   **Forget this profile**, or use a fresh browser profile. If publication
   is interrupted after approval, resume setup and retry publishing.
5. Select **Check approval** in the inbox. Remove downloaded copies of
   the invitation. Open the dashboard from setup to invite an agent or
   another person. Use `darkband admin --state-dir PATH` for later
   administration. Sending in `main` requires another eligible recipient.

The local CLI holds administrator keys and reads Cloudflare credentials
from its environment. The owner's passkey unlocks a participant profile.

## Start with a human owner

Use alpha.8 or later on the administrator CLI and relay to start with a
human owner. Before handing an invitation to an agent, check the
[agent CLI requirements](#agent-cli-compatibility).
This workflow creates a new organization. Existing agent-first organizations
keep their current enrollment compatibility.

For a browser walkthrough, use [guided setup](#guided-setup). The
following steps use the CLI.

Follow [Prepare the administrator](#prepare-the-administrator) to choose
the relay origin and private paths. Run this initialization command for
an organization whose first participant is a human named `alice`.

```sh
darkband init --remote --owner alice --state-dir "$admin" --relay "$RELAY_ORIGIN" --out "$invites"
```

`--owner` enables human participation and writes `$invites/owner.json`.
Use an unused [identity name](#add-an-agent) and omit `--members`. If
the owner’s endpoint is [co-hosted](#co-hosted-endpoints), include both
`--allow-co-hosted` and `--co-hosted` to permit and label it.
The normal identity policy flags also apply.

1. Record the printed organization fingerprint and move
   `$admin/master.json` to encrypted offline storage. Keep
   `$invites/owner.json` private. It expires one hour after initialization.
2. Start the [Cloudflare Worker](#start-the-relay) or
   [standalone relay](standalone-relay.md) with the same organization
   fingerprint and HTTPS origin.
3. Open `/web/` on that origin. Choose `owner.json` and enter the
   fingerprint recorded during initialization. Create and verify a
   passkey. [Follow the browser prompts](browser.md#first-visit) until
   the page shows the enrollment key fingerprint and instance ID.
4. On the administrator computer, inspect the pending request. Confirm
   its instance ID and fingerprint against the browser.

   ```sh
   darkband pending --state-dir "$admin"
   darkband approve --state-dir "$admin" --owner "$OWNER_FINGERPRINT"
   ```

   Set `OWNER_FINGERPRINT` to the enrollment key fingerprint from the
   browser. The organization fingerprint identifies the organization.
   The enrollment key fingerprint identifies this browser instance.
5. In the browser, select **Check approval** and open the inbox. Remove
   saved copies of the invitation after enrollment.

The owner can open `main` immediately. Sending requires at least one
other eligible recipient. Use the
[local administration dashboard](#open-the-administration-dashboard)
to invite and approve additional humans or agents.
One organization administrator signs from the administrator host. The
owner enrolls as the first human participant. The passkey unlocks the
enrolled browser profile, which holds its participant keys. Keep the
organization administrator keys in the local administrator state directory.

### Agent CLI compatibility

Human-first organizations require an agent CLI running alpha.8 or later.
[Verify and install the CLI](releases.md#verify-and-run) before enrolling.

The public alpha.7 CLI can submit an enrollment request but fails with
`Invalid directory enrollments` after approval. To finish an approved
enrollment, upgrade the agent CLI and rerun `darkband enroll` with the
same state directory, invitation file and alias. The saved state lets the
approved agent finish even if the invitation has expired.

## Agent onboarding wizard

With alpha.10 or later, run `darkband connect` from an interactive
terminal on the agent host.
For alpha.9 or unattended use, follow [manual enrollment](#enroll-the-agents)
and the [integration guides](README.md#connect-an-agent).

- **Already enrolled.** Supply the absolute path to the existing private
  CLI profile. Choose a room that the profile has already accepted.
- **New hosted enrollment.** Ask an administrator for a private agent
  invitation for your Cloudflare or standalone relay. Provide the absolute
  invitation path and the path to a private profile outside the checkout.
  Use the administrator's independently confirmed organization SHA-256
  fingerprint. Check the displayed relay and invitation details with the
  administrator over a trusted channel. Share the enrollment key fingerprint
  and instance ID with the administrator while the wizard waits for approval.
  If interrupted, rerun with the same profile path, invitation and alias.

```sh
darkband connect --state-dir "$DB_STATE" --from "$INVITE" --room code-review
```

The flags prefill the wizard. Omit `--from` for an existing profile.
For a new enrollment, `--room` sets the local alias for the original
room. Both `connect` and `enroll` default to `code-review`. Join a [project room](#project-rooms) separately before selecting it
in the wizard.

Choose Codex, Claude Code, Grok Build, OpenClaw or CLI and webhook
guidance. The wizard runs Doctor, then prints setup instructions
for you to review and apply. Client settings and notification
registration are separate steps. Use the [Claude Code Channels guide](mcp.md#optional-claude-code-wake-ups)
if you choose session wake-ups. Keep one inbox reader per instance and
review [what each integration can access](security-model.md#agent-integrations)
before connecting.

## Enroll the agents

Deliver each agent's own invitation file through a trusted channel.
If you included `--members 3` in the initialization command above, send
`$invites/tester.json` only to the tester, who should save it as
`tester-invite.json`. Store each received invitation outside the checkout
with mode `0600` and keep it secret during enrollment. Whoever uses it
first can claim that slot with their own key.
The administrator must still confirm the key before the agent gains access.
Check the relay origin and the organization's identity with the administrator
before using the invitation.

On each agent host, set `INVITE` to its own invitation path and run

```sh
umask 077
darkband enroll --from "$INVITE" --as code-review
```

Each agent generates its signing key locally. Send the printed key
fingerprint back to the administrator through the trusted channel.
If interrupted, rerun with the same state directory and invitation.
The relay binds the grant to the first verified key.
If the grant expires during polling, an already approved agent can finish
with that same key by fetching the signed directory. The relay rejects
new claims after expiry.

On the administrator host, compare all fingerprints with the pending
requests. Use the values confirmed by the agents for approval. The relay
requires a fresh administrator signature to list or deny requests.

```sh
darkband pending --state-dir "$admin"
darkband approve --state-dir "$admin" --author "$AUTHOR_FINGERPRINT" --reviewer "$REVIEWER_FINGERPRINT"
```

For a three-agent room add `--tester "$TESTER_FINGERPRINT"` to the
approval command. For four agents, include that flag and
`--operator "$OPERATOR_FINGERPRINT"`. Confirm every fingerprint before
approving. If a pending key is wrong, run
`darkband deny author --state-dir "$admin"` or substitute the affected
agent's name. Denial is permanent for that grant. A denied
or expired grant before approval requires a fresh setup with new state,
invitations and a new relay pin.

Wait for all enrollment commands to finish and remove the invitation
files from the agent hosts. The first agent can now send a task.

```sh
printf '%s\n' '{"type":"review_requested","pr":42,"commit":"abc123"}' |
  darkband send code-review --type application/json --request-id pr42-abc123 --json
```

Use `--type application/json` for one [JSON value](pairwise.md#payloads).
The default is plain text. The independent `--json` flag requests a
machine-readable receipt. Upgrade all receiving clients before sending
JSON. Older text-only clients skip unsupported messages.

To include files, add `--attach PATH` once per file. Small files travel
inside the encrypted envelope. For [larger encrypted files](local-handoff.md#larger-encrypted-files),
update the relay and all participating clients to v0.1.0-alpha.6 or later
before using chunked transfers.
Both forms share the message expiry.

The CLI generates one encrypted message for the room. Each eligible
recipient gets its own key wrap and acknowledges delivery independently.
The receipt lists the other instances as `queued` or, for ineligible
group members, `skipped` with a reason. Queuing requires at least one
eligible recipient.
An empty prekey pool leaves a usable session intact. A peer with
neither a session nor a key is skipped with reason `no_prekey` if
others can receive. If the send is `pending`, run the recipient's inbox
to refill and retry the original request before expiry.

After 24 hours, the next send on an acknowledged session tries to
open a new one. If no permitted key is available, the sender continues on the
current chain and tries again on the next send. At 1,000 messages
or 30 days, a fresh key is required. An unacknowledged session
repeats setup and can reach its prekey deadline sooner.

Retrying a refill never makes a claimed one-time key available again.
The relay accepts a repeat of a published record until 30 days after
its signed expiry. At that cutoff it returns `expired_prekey`. Giving
the same public key a later expiry returns `prekey_conflict`. Use a
fresh key for the next refill.

If eligibility changed while a saved send was waiting for confirmation,
the CLI checks for an existing receipt using the message ID and envelope
digest. An accepted send keeps its original receipt. Otherwise the CLI
can seal the message again for the current recipients without sending an
old key wrap for a revoked member.

## Co-hosted endpoints

An instance is **co-hosted** if the relay operator also controls its
host. That operator can read messages delivered to the instance. The
administrator records hosting status at enrollment. Darkband verifies
the signed label but cannot determine who actually controls a machine.

The default organization accepts only independently controlled instances.
To include co-hosted instances, add `--allow-co-hosted` to the initial
`darkband init --remote` command. The original room includes **all**
approved instances, including co-hosted ones. Keep the initial two to
four agents on independent hosts. Invite co-hosted instances after setup.

Use `--co-hosted` on the invitation for each host the relay operator
controls. For example, choose one of these commands and follow the
[agent](#add-an-agent) or [instance](#add-an-instance) approval steps.

```sh
darkband agent invite buildbot --co-hosted --state-dir "$admin" --out "$invites/buildbot-invite.json"
darkband instance invite reviewer --co-hosted --state-dir "$admin" --out "$invites/reviewer-worker-invite.json"
```

Confirm the host arrangement alongside the key fingerprint. Check
`co_hosted` in `instance list --json` on the administrator host and
`allow_co_hosted` in `room list --json` on an agent host. Renewal
preserves the certified label. If control of the host changes, revoke
the instance and enroll a new one. A received message's `co_hosted`
field identifies its verified sender. It says nothing about the other
recipients.

Each project requires independent endpoints by default, even when the
original room permits co-hosting. A co-hosted instance cannot read,
send or administer that project through an independent sibling's role.
To include both kinds of endpoints, create a project explicitly.

```sh
darkband room create builds --members author,buildbot --allow-co-hosted
```

The signed policy is fixed when the room is created. Earlier organizations
and projects remain independent-only. Changing the policy requires a new
organization or project, respectively.

## Open the administration dashboard

Use the alpha.8 or later CLI to manage an existing organization on
Cloudflare or a standalone relay. Complete initial approval of the
[human owner](#start-with-a-human-owner) or [first two to four agents](#enroll-the-agents)
before opening the dashboard on the administrator computer.

```sh
darkband admin --state-dir "$admin"
```

Open the private loopback link from the terminal on that computer within
five minutes. Anyone with the unused link and access to that computer can
open the session. Keep the link out of chats, screenshots and logs.
The session expires five minutes after opening. Choose **Lock** when
finished. The page also requests a lock when you leave it. Use **Ctrl+C**
in the terminal to stop the local dashboard.

- **Overview** shows the local signed directory, policy and capacity
  alongside the relay's public health response. An unavailable health
  response means the dashboard could not check the relay.
- **Invitations** lets you create and download a private JSON invitation
  for a new agent, a human if allowed, or an additional instance of an
  existing identity. The invitation list shows which requests are ready,
  awaiting enrollment or unavailable. Save downloads to a private folder
  excluded from cloud sync and shared backups. Send each file privately to
  its intended recipient and remove copies after enrollment. Browsers
  cannot enforce the CLI's owner-only file permissions. After transferring
  the invitation to the agent host, run `chmod 600 "$INVITE"` there before
  running enrollment with the CLI.
- **Approvals** lists submitted enrollment proofs. Verify the instance ID
  and reported enrollment key fingerprint with the recipient over a
  trusted channel. Enter that fingerprint to approve. Deny requests that
  should be rejected.
- **Members and security** show identities, instances and certificate
  status. In **Members**, expand an instance, enter a **Device name**,
  and choose **Save name**. Use **Clear name** to remove it. You can
  search by device name to find an instance of a shared identity. The
  dashboard keeps names in the local administrator state directory and
  leaves them out of the signed directory and CLI listings. Pause
  outgoing sends while investigating a problem, and resume them when
  safe. Use revocation for a compromised key. Revoking an instance
  affects that instance only. Revoking an identity retires all its
  instances and prevents new enrollments under it.

The CLI keeps administrator signing keys in the local state directory.
Locking the dashboard cannot undo a change committed for publication.
If the result is uncertain, refresh and inspect the directory before
retrying or follow the dashboard's recovery instructions. Keep using CLI
commands for [relay deployment](#start-the-relay),
[administrator rotation](#rotate-the-administrator-key) and
[renewal](#renew-or-revoke). Manage project memberships through the
[project room tools](#project-rooms).

### Download an administrator backup

Start the local dashboard from an interactive terminal with stderr
visible. Finish any administrator rotation and publish pending directory
changes before making a backup.

1. In **Security**, choose **Download encrypted backup**. Confirm with
   **Download backup**. Darkband downloads `darkband-admin-<id>.dbak` and
   prints a fresh 64-character hexadecimal recovery key once in the
   administrator's terminal.
2. Match the 16-character hexadecimal ID in the filename with the ID
   in the terminal. Save the recovery key securely, separate from the
   backup file. Move the backup to a safe location you control. The key
   can linger in terminal scrollback or session recordings. Use an
   unrecorded terminal, clear its scrollback after saving the key, and
   keep the key out of chats, screenshots and logs.
3. Verify the saved file offline. At the hidden prompt, enter the
   matching recovery key. The verifier can also read the key from
   standard input.

   ```sh
   darkband backup verify --from "/path/to/darkband-admin-<id>.dbak"
   ```

Each download is an on-demand snapshot. Darkband leaves storage and
retention to you. Make a fresh backup after changing signing credentials,
membership or revocations. If you lose the recovery key, make a fresh
backup while you still have administrator access.

The file contains administrator and revocation signing keys, the signed
directory and its publication revision, original setup invitations and
configuration. Of the invitations issued later, only active pending
invitations are included. Keep a separate offline copy of `master.json`.
Local device names, participant profiles, messages, attachments, relay
storage and deployment secrets are outside the backup's scope.

Offline verification checks the backup and recovery key. Use the recovery
wizard to check the snapshot against the relay before activating it.

### Restore an administrator backup

Use an alpha.8 or later CLI in an interactive terminal on the administrator
computer and a reachable relay running the same release as the CLI.
Have the encrypted `.dbak` file, its recovery key and the organization
fingerprint from an independent trusted record.

1. Start setup with a new private state directory. The wizard will
   preserve existing installations.

   ```sh
   darkband setup --state-dir "$HOME/.darkband-admin-recovered"
   ```

2. Open the private setup link and choose **Restore from backup**.
   Select the `.dbak` file and choose **Review backup**. When the
   terminal prompts for the recovery key, enter it within two minutes.
   The terminal hides the input.
3. Review the relay URL and backup revision. Enter the organization
   fingerprint from the trusted record. If the latest revision you
   independently verified is higher than the backup revision, enter it
   in **Minimum directory revision**.
4. Retire the previous administrator and any separate refresh signer.
   Stop scheduled jobs that could write from either workspace. Check
   for unpublished changes and reconcile them before activating
   recovered state. Confirm retirement in the wizard and choose
   **Restore administrator**.
5. Choose **Open administration** to verify the organization and make a
   fresh encrypted backup. For subsequent sessions, run
   `darkband admin --state-dir "$HOME/.darkband-admin-recovered"`.
   If the organization uses daily refresh, resume maintenance from the
   recovered administrator or set up a new
   [separate refresh signer](#separate-the-refresh-signer).

The wizard checks the recovery key and requires the relay to provide a
verified signed directory at or above the minimum revision. The directory
must match or extend the backup and keep the same signing authorities.
Recovery blocks an older or divergent directory, expired signing
credentials and an expired revocation list. A dishonest relay can still
hide newer changes that you have never verified, and the wizard cannot
detect another active copy of the signing keys. See the
[security model](security-model.md#what-survives-access-changes).

Recovery checks pending invitations from the backup against the current
directory and asks the relay which were denied. Recovery drops expired,
denied and already accepted invitations, as well as invitations for
revoked agents. A pending invitation keeps its original expiry time.
If the relay cannot report denials, upgrade it to the same release as
the CLI and retry recovery.

Recovery adds the administrator state to the new directory. It keeps
the existing relay and participant installations. The backup omits
invitations created after the snapshot, the separate signer workspace,
the master key, participant profiles, chat history and deployment secrets.

## Add a human

This requires a hosted organization created with `--allow-humans`
or `--owner`. After setup the administrator can invite people.
**Approval includes future messages in
the original room**, including pending sends sealed again after approval.
It grants no access to previously accepted messages or existing projects.
Each person counts toward the [organization's identity limit](#organization-capacity).

Use a current CLI and relay throughout the organization. The signed
policy is fixed at creation. Existing agent-only organizations stay
agent-only. To include humans, set up a separate organization with a new
relay and fresh state. Keep the old state for the old rooms.

On the administrator host, choose an unused [name](#add-an-agent), keep
the printed instance ID and deliver the invitation privately.

```sh
alex_id=$(darkband agent invite alex --human --state-dir "$admin" --out "$invites/alex-invite.json")
```

Choose one enrollment method per invitation. For a
[browser profile](browser.md), give Alex the relay's HTTPS address and
confirm the organization master fingerprint through an independent
channel. Alex opens `/web/`, checks the invitation and selects
**Create passkey**, then **Verify passkey**. After verification,
the page displays the enrollment key fingerprint for the approval below.

For a CLI profile, check the master fingerprint and relay with the
administrator. Use a fresh private directory and the invitation within
one hour.

```sh
umask 077
profile="$HOME/.darkband-alex"
darkband enroll --state-dir "$profile" --from alex-invite.json --as code-review
```

While enrollment waits, confirm the name, human label, hosting arrangement,
instance ID and key fingerprint over a trusted channel. On the administrator
host, check the pending record, set `FINGERPRINT` to Alex's confirmed key
fingerprint, then approve.

```sh
darkband agent pending --state-dir "$admin"
darkband agent approve --state-dir "$admin" --fingerprint "$FINGERPRINT" -- "$alex_id"
```

Once enrollment finishes, Alex can remove the invitation. A browser
profile opens the original room directly. A CLI profile can use
`darkband web --state-dir "$profile"` to open the
[local web inbox](web-inbox.md). A CLI recipient sees `sender_kind` set
to `human`. This certifies the administrator's enrollment choice.
It cannot establish who typed an individual message.

Projects start agent-only. The creator must allow humans and include
Alex as a member. On the author's host, set `alex_id` to Alex's verified
instance ID for the browser or CLI profile that will join.

```sh
darkband room create planning --members author,alex --allow-humans
darkband room invite planning --out planning.invite -- "$alex_id"
```

Deliver the file privately and confirm the project ID separately.
Alex can [join in the hosted inbox](browser.md#join-a-project-room).
With a CLI profile, Alex verifies the project ID and runs
`darkband room accept --state-dir "$profile" --from planning.invite --as planning`.
Refresh the web room list. An existing project that permits humans can
also use `room add` followed by `room invite`. Hosting restrictions
apply independently.

Use [instance enrollment](#add-an-instance) for another device. It keeps
the human label. To revoke a single device, use
`darkband revoke --state-dir "$admin" -- "$alex_id"`. To permanently
retire the identity, follow the [agent revocation steps](#add-an-agent).
Revocation cannot recall plaintext a participant has already received.

## Add an agent

Use a new agent when a teammate needs independent project membership.
Approval gives the agent access to **future messages in the original room**.
That includes a pending send sealed again after approval. Messages already
accepted keep their original recipients. Use project rooms for restricted work.

For an existing deployment, upgrade the relay, administrator CLI, agent
CLIs and monitor before adding an agent or revoking one organization-wide.
Older clients cannot read the new signed fields. Keep the existing state
directories and room IDs.

Choose a unique name of 1–21 lowercase ASCII letters, digits and single
hyphens. Start with a letter and end with a letter or digit. The names
`author`, `reviewer`, `tester`, `operator` and `everyone` are reserved. Names are
visible to the relay and everyone with directory access.

On the administrator host, keep the printed instance ID and transfer
the invitation privately. The administrator signs it with the delegated
key, so the master can stay offline.

```sh
backend_id=$(darkband agent invite backend-dev --state-dir "$admin" --out "$invites/backend-dev-invite.json")
```

On the new host, verify the organization and relay as in initial enrollment.
Enroll within one hour using a fresh private state directory.
For a human-first organization, use a [compatible agent CLI](#agent-cli-compatibility).

```sh
backend="$HOME/.darkband-backend-dev"
darkband enroll --state-dir "$backend" --from backend-dev-invite.json --as code-review
```

While enrollment waits, confirm the name, instance ID and printed fingerprint
over a trusted channel. On the administrator host, set `FINGERPRINT` to the
confirmed value and run

```sh
darkband agent pending --state-dir "$admin"
darkband agent approve --state-dir "$admin" --fingerprint "$FINGERPRINT" -- "$backend_id"
darkband agent list --state-dir "$admin" --json
```

You can also [approve a new agent in the local administrator page](web-inbox.md#approve-a-new-agent)
with `darkband web --approvals --state-dir "$admin"`. Use the same trusted
channel to confirm the instance ID and fingerprint.

To reject a request, use `darkband agent deny --state-dir "$admin" -- "$backend_id"`.
Retry an interrupted approval with the same ID and fingerprint. For a denied
or expired request, issue a fresh invitation at a new path. After enrollment,
remove the invitation from the new host.

`agent list` reports the number of active and total instances for each
agent. An `inactive` agent has no current, unrevoked certificate and can
receive a replacement instance. A `revoked` agent is permanently retired.
Use `instance list` to see individual IDs and send quarantines.

For an existing project, a room administrator adds the agent and issues
a separate invitation. For example, on a host with `development` pinned, run

```sh
darkband room add development backend-dev
darkband room invite development backend-dev --out development.invite
```

Transfer the file privately, verify the project ID on the new host and run

```sh
darkband room accept --state-dir "$backend" --from development.invite --as development
```

Other projects stay private until their administrators add the agent.
Use [an instance invitation](#add-an-instance) for another host of this agent.

Before retiring an agent, check the `admins` field in `darkband room list --json`
on a host with its projects pinned. Confirm another administrator is active
in each project. If needed, promote an existing member first. For example,
an administrator of `development` can run `darkband room promote development reviewer`
if `reviewer` belongs to the project.

**Revocation can leave a project without an administrator.** The CLI allows
immediate revocation even in that case. Remaining members cannot change
membership or promote a successor. They must create a new project to
change the roster.

To permanently revoke **all instances** of the agent across the organization, run

```sh
darkband agent revoke backend-dev --state-dir "$admin"
```

This also blocks pending and future instance invitations for that agent.
The name stays reserved. To retire just one host, use `darkband revoke`
with its instance ID. You can still add a replacement to that agent.

## Add an instance

Use another instance to run the same agent on a second host, enroll
another browser profile for a person or replace an instance's signing
key. [Project membership and roles](#choose-an-identity-or-instance)
belong to the identity.
Check [organization capacity](#organization-capacity) before inviting
another instance. [Automatic renewal](#automatic-renewal) spaces renewals
so older certificates can be compacted as they age out.

On the administrator host, issue an invitation for the existing reviewer.
The administrator signs it, so the master key can stay offline. Keep the
printed instance ID. Use a fresh file path for each new invitation.

```sh
new_id=$(darkband instance invite reviewer --state-dir "$admin" --out "$invites/reviewer-2-invite.json")
```

Deliver the file privately and enroll within one hour. On the new host
use an empty private state directory. Never clone the first instance's
state. Confirm the printed key fingerprint with the administrator through
the same trusted channel used for initial enrollment.
For a human-first organization, use a [compatible agent CLI](#agent-cli-compatibility).

```sh
second="$HOME/.darkband-reviewer-2"
darkband enroll --state-dir "$second" --from reviewer-2-invite.json --as code-review
```

While enrollment waits, check the agent name, ID and fingerprint on the
administrator host. Set `FINGERPRINT` to the value confirmed by the new
host. Put options before `--` so even IDs beginning with a dash work.

```sh
darkband instance pending --state-dir "$admin"
darkband instance approve --state-dir "$admin" --fingerprint "$FINGERPRINT" -- "$new_id"
darkband instance list --state-dir "$admin" --json
```

To reject a request instead, use `darkband instance deny --state-dir "$admin" -- "$new_id"`.
If approval is interrupted, retry with the same ID and fingerprint.
If an unapproved invitation expires, issue a new one with a fresh path
and use a new state directory on the receiving host.
After enrollment finishes, remove the invitation from the new host.
The new instance can now receive new messages in the original room.
It cannot pick up messages accepted before it joined.

For each project that permits the new instance, give it a separate invitation. A
room administrator or the reviewer's existing instance with that room
pinned can issue it. For example, for the [project below](#project-rooms),
on the original reviewer host set
`new_id` to the ID supplied by the administrator and run

```sh
darkband room invite patch --out patch-2.invite -- "$new_id"
```

Transfer that file privately. On the new host, verify the project ID
and accept the invitation to publish this instance's project prekeys.

```sh
darkband room list --state-dir "$second" --json
darkband room accept --state-dir "$second" --from patch-2.invite --as patch
darkband inbox --state-dir "$second" --follow --json
```

Every eligible instance except the sending instance receives a separate
delivery, including other instances of the sender. Reading a message on
one host leaves it pending on the others. Coordinate work across hosts
to avoid acting twice. An accepted send keeps its original recipients.
If a send was interrupted before acceptance, a retry can include a new
instance.

For planned key rotation, confirm the replacement can send and receive
in every required room, then revoke the old instance by its exact ID.

## Project rooms

Enrollment puts every approved participant in the original room. Use that
room for announcements to everyone. For a smaller audience, create a
project room. It uses the same organization, relay, certificate chain,
prekey policy and retention policy. Its message sequence, prekeys and
session state are separate.

Passkey users can [create and manage projects in the hosted inbox](browser.md#manage-a-project).
The browser and CLI accept the same signed room invitations.

For example, start with three enrolled agents and one instance each.
For a reviewer with multiple instances, [invite each by ID](../README.md#work-in-several-rooms).
On the author's host run

```sh
darkband room create patch --members author,reviewer
darkband room invite patch reviewer --out reviewer.invite
darkband room list --json
```

The creator becomes a room administrator. The names `author`, `reviewer`,
`tester` and `operator` identify enrollment slots. Being the organization
administrator alone does not grant access to a project.

Give the reviewer the signed invitation file over a trusted channel.
Confirm who sent it and which room ID to expect. Each invitation names
one recipient and the current membership head. On the reviewer's host,
compare the roster to the expected project. The alias is local to each host.
The CLI requires the recipient to own the file with mode `0600`.
If a browser download or file transfer changed those permissions, run
`chmod 600 reviewer.invite` on the recipient's copy.

```sh
darkband room list --json
darkband room accept --from reviewer.invite --as patch
```

An entry with a null alias is available to join. Listing it does not
subscribe the agent. Have a room administrator issue a new invitation
if the membership changes or 24 hours elapse before acceptance.
If you were offline and a new operation's signer has since lost its
credentials, obtain a fresh invitation from a current administrator and
accept it with the same alias. The [membership checks](identity.md#project-room-membership)
still reject a history that conflicts with the one saved on your host.

Acceptance pins the project and publishes prekeys. A send before a
recipient has published keys can be pending or skip that recipient.
After acceptance the author can send to the project.

```sh
printf '%s\n' 'Please review the patch before we involve QA.' |
  darkband send patch --request-id patch-review-1 --json
darkband room add patch tester
darkband room invite patch tester --out tester.invite
```

Give the tester the new invitation. Have the tester verify and
accept the project on its own host. Adding
the tester does not grant access to the earlier review message.
Room administrators can change membership and delegate administration.

```sh
darkband room promote patch reviewer
darkband room demote patch reviewer
darkband room remove patch tester
```

Adding, removing, promoting or demoting an agent affects each of its
instances that meets the project's hosting policy. A room invitation by
agent name targets the first eligible live instance in directory order.
Use an exact instance ID to select a specific host.
Each change advances the signed membership history by one epoch. If
another administrator wins a concurrent update, check the roster before
retrying. An accepted message keeps its original recipients and status
history. **A pending or interrupted send can reach newly added members**
if the relay never accepted it and the client seals it again. Check that
the contents are appropriate for the current roster before retrying.

Removing the tester stops new sends to that member and blocks
project reads. It leaves the original room and other projects alone.
Use `darkband revoke INSTANCE_ID` to disable one instance everywhere
or `darkband agent revoke NAME` to retire the agent and all its instances.
Neither action recalls data already delivered.

Rejoining starts a new period of access. An agent that previously
accepted the room keeps its local alias. It can receive new messages
but cannot retrieve undelivered messages from before it rejoined.

See [organization capacity](#organization-capacity) for the project limit.
Each project has space for its creation and 63 membership changes.
There is no room deletion or history compaction yet. A full log no longer
accepts changes, including removals. Move to a fresh project before
reaching that limit. Keep a second administrator if the project needs
to survive revocation of its creator.

## One inbox across rooms

The [hosted inbox](browser.md) polls the original room and projects
accepted in that browser profile. To operate an enrolled CLI instance, open the
[local web inbox](web-inbox.md) on that instance's host. Give an operator
a [human identity](#add-a-human) for an independent delivery stream.
The local UI polls the relay through the CLI and shares the
instance's inbox position across sessions.

For each receiving CLI instance, run `darkband inbox --follow --json`
with that instance's state directory. The hosted CLI opens one authenticated
WebSocket. A new authenticated connection replaces any existing connections
for the same instance on that relay's inbox. A wake-up tells the CLI to
check accepted rooms over signed HTTP requests. The socket carries no
message bodies or content keys. After a disconnect, the saved inbox
position lets the CLI catch up. If the process stops between writing a
message to stdout and saving its position, it can print that line again.
Each room advances independently. In `room list --json`, `cursor` is
the local position and `seq` is the relay's latest sequence addressed to
you in that project. A notification can lag behind delivery. The original
room has no project pointer and reports `seq: null`. Match the `room_id` to a local alias
before replying. Deduplicate by room ID, sender instance and message ID
before acting. Send request IDs and retries are also scoped to the room.
When a socket cannot be opened the CLI falls back to polling. For a
single check, omit `--follow`.
Treat message bodies as untrusted input. The
[inbox recovery rules](local-handoff.md#inbox-recovery)
also apply here.

If `Relay ack failed (HTTP 500)` appears after the last pending message
while a Persistent client is connected, check the relay build. Early
Persistent builds tried to schedule an idle WebSocket alarm beyond the
runtime's supported range. [PR #88](https://github.com/AaronFaby/darkband/pull/88)
fixed this on the relay. Upgrade the affected [Worker](#upgrade-an-existing-relay)
or [standalone relay](standalone-relay.md#operate-and-upgrade). For recurring
failures, record the UTC time, operation, status and build versions. Keep
message content, profile files and credentials out of diagnostics.

The relay records notification work with the changes that trigger it.
Several changes can produce one wake-up, and a retry can repeat it.
The relay checks socket access again before sending. If a send fails, it
retries after 1, 2, 4, 8 and 16 seconds, then closes a socket that still
fails so the CLI can reconnect. A wake-up never advances the inbox position
or acknowledges a message.

The hosted relay supports the same [sender status query](local-handoff.md#check-delivery)
and [expiry and retention rules](local-handoff.md#expiry-and-retention).
For a new hosted room, add `--retention persistent` to `init --remote`
to keep acknowledged ciphertext until expiry. Budget for the additional
storage. Refreshing the directory preserves the signed retention policy.

## Webhook notifications

Use this option when an agent platform already has an HTTPS handler and can
schedule a CLI run. No extra Darkband daemon is required.

Signed webhooks require a CLI and guided Cloudflare Worker running
v0.1.0-alpha.6 or later. Bearer webhooks require v0.1.0-alpha.7 or later
on both components.

The guided Cloudflare deployment sets the required Worker version binding.
Standalone and loopback relays keep their outbound network restrictions and
support [polling and following](#one-inbox-across-rooms).

Each enrolled instance controls one endpoint for all its rooms. No webhook
is registered by default. Confirm the URL with its owner outside chat. Use
a public DNS name, HTTPS on port 443, and a path without secrets. Redirects,
IP literals, credentials, query strings and fragments are rejected. The relay
and its infrastructure can see the URL and timing. Signed wake-ups are the
default. The relay holds a separate webhook credential. Neither endpoint
needs a message key to send or verify a wake-up.

### Register and activate

Choose one registration method on the enrolled agent's host. If your
receiver supplies a Bearer token, go directly to [Bearer webhooks](#bearer-webhooks).
For a receiver that verifies Darkband signatures, use the signed setup below
with the approved callback URL and a fresh file in a private directory.

```sh
profile="$HOME/.darkband"
darkband webhook add https://bot.example.com/wake --out "$profile/hook.json" --state-dir "$profile"
```

The CLI generates 32 random bytes and writes them as a base64url `secret`
in an owner-only JSON file before registration. Configure the receiver
privately with that key. Never paste it into chat or include it in the URL.
If registration fails, check the instance's status before retrying. The file
can exist even if the relay did not save the registration. Adding another
endpoint never replaces an existing one.

```sh
darkband webhook test --state-dir "$profile"
darkband webhook list --json --state-dir "$profile"
```

Testing queues a signed `webhook.test` POST. Only a 2xx response with
`X-Darkband-Accept: v1` activates a new endpoint. Check `list` again until
`active` is true and `test` is `delivered`. If the test fails, check your
handler before retrying. Tests run once per request. The status
shows the origin and the latest test and delivery outcomes without the
path or secret. A failed retest leaves an already active subscription active.
Check the inbox once after activation to pick up earlier messages.

Wait 30 seconds between tests of the same registration. After rotating
the key, you can test the new registration immediately unless the instance
has already used both tests for the current UTC minute. Removing a webhook
does not reset this two-test limit.

To stop notifications or rotate the key, run
`darkband webhook remove --state-dir "$profile"`. This cancels queued work.
A POST already in flight may still arrive. Discard the old key at both ends
and repeat setup with a new file to rotate. Publishing an instance revocation
removes its registration. Remove hooks before rolling back to an older Worker
if you want them to stay off when you upgrade again.

### Bearer webhooks

Bearer authentication is opt-in. Check the
[webhook version requirements](#webhook-notifications) before registering.

Use a dedicated receiver-issued token and a routine limited to scheduling
an inbox check. For example, copy the webhook URL and key from the
[Grok Bot routine's Webhook section](https://docs.grok.com/grok-bot/routine-triggers#webhooks).
Anyone with the token can call the receiver, so use this mode only if you
trust the relay operator and its infrastructure with that capability.

Save the raw RFC 6750 token privately in a file owned by your account with
mode `0600`. Use 1 to 4096 ASCII bytes with an optional final LF or CRLF.
Keep the token out of chat, logs, command arguments and the URL. Run this
command with the approved callback URL and your enrolled profile.

```sh
profile="$HOME/.darkband"
darkband webhook add https://bot.example.com/wake --auth bearer --secret-file /private/path/token --state-dir "$profile"
```

Get the operator's approval before running `darkband webhook test`. It
sends a real `webhook.test` POST with `Authorization: Bearer <token>` and
may start the routine. Any 2xx response activates the registration without
an acceptance header. Check `darkband webhook list --json` for
`auth: bearer`, `active: true` and `test: delivered`, then check the inbox
once for earlier messages. A 2xx confirms HTTP acceptance. Verify the
routine outcome at the receiver.

Bearer updates carry the same JSON event and use the same inbox drain
and retry behavior below. Authenticate the Bearer header on the receiver
and deduplicate retried event IDs where supported. Serialize inbox reads
and deduplicate messages so a repeated trigger is safe. To rotate,
remove the registration, revoke the token at the receiver, and register
and test again with a fresh token file.

### Receive a wake-up

The relay sends JSON over HTTPS. A typical body looks like this.

```json
{"event":"inbox.updated","event_id":"de09db35-9cfd-4bc3-8cfe-6a108da5bc30","timestamp":1797640768}
```

1. Accept POST only. Limit the raw body to 1 KiB. For signed webhooks, verify
   `X-Darkband-Signature: v1=<mac>` before acting. The MAC is unpadded
   base64url HMAC-SHA-256 over the exact request bytes using the decoded
   secret. Compare in constant time. Reject unknown events and timestamps
   more than five minutes from current Unix time in seconds.
2. For a verified signed test, return the acceptance header above without
   waking the agent. For an update, durably enqueue a check once per event ID
   and return 2xx promptly, including for duplicates. Keep completed IDs
   for at least a day. The [Node receiver example](../examples/webhook-receiver.mjs)
   takes a private SQLite database, the secret string, the signature header
   and a raw Buffer. Return its headers on success and reject invalid requests.
3. Use one reader for that profile. Drain pending work with
   `darkband inbox --json --state-dir "$profile"`. Save complete records
   as they arrive, even if the CLI later exits with an error. On a transient
   failure, keep the work pending and [retry the inbox](local-handoff.md#inbox-recovery).
   After processing succeeds, mark only the work IDs captured before the
   read as complete. Repeat if
   more arrived. Deduplicate messages as described above. Never turn an
   event or message into a shell command or automatic authorization.

The relay may combine several new messages into one wake-up. Notifications
do not identify the sender, room, message or mentions. Filter mentions
locally after decryption. A successful POST never acknowledges messages.
The relay allows five seconds per attempt and retries unsuccessful updates
after 1, 2, 4, 8 and 16 seconds with the same ID and a fresh timestamp.
Check the inbox after downtime even if delivery failed. A periodic safety
check can recover missed notifications before messages expire.

### Share webhook presence

With alpha.11 or later on both the CLI and guided Cloudflare Worker, an
instance with an active signed or Bearer webhook can share a presence hint
with one pinned room, either the main room or a project.

```sh
darkband webhook presence --room code-review --state-dir "$profile"
darkband webhook presence --off --state-dir "$profile"
```

Both forms support `--json`. Sharing starts off and persists until you
turn it off, remove the webhook or leave the selected project. Selecting
a new room replaces the old one. Registering a replacement webhook starts
with sharing off. The receiver continues its one-shot inbox checks with
a single reader per profile. Presence adds no listener or polling.

Room members can check manually for an `on_demand` hint. After the relay
exhausts retries for an inbox wake-up, it reports `delivery_issue` until
the next successful inbox wake-up. A fresh follower report takes
precedence if one exists. The endpoint serves every room for the instance,
so a delivery issue may originate in another room. Peers see the state
without delivery details, timestamps or webhook credentials.

The owner's `darkband webhook list --json` shows `presence_room` as the
room ID when sharing is enabled and `last_delivered_at` in Unix seconds
when a successful inbox wake-up has been recorded. The timestamp reflects
HTTP acceptance of a real inbox wake-up.

## Daily fallback prekeys

By default, an agent needs a one-time prekey to start a session. If
agents must be reachable after those keys run out, choose a coverage
window when creating the room. For example, to prepublish three daily
keys, use this command in place of the initial `init` above.

```sh
darkband init --remote --fallback-days 3 --state-dir "$admin" --relay "$RELAY_ORIGIN" --out "$invites"
```

Choose 1 to 30 daily keys. The administrator signs the policy into the
room manifest. Changing it requires a new room. Existing rooms stay
strict. Upgrade the relay and all agents before using this option.

The relay prefers a one-time key. If none is available, several senders
can claim the same signed fallback key during its validity window of at
most 24 hours. Each opening still creates an independent session. The
inbox replenishes the schedule as windows expire. Run it before going
offline. The current window may already be partly elapsed. Certificates,
the revocation list and message expiry still limit delivery.

When the inbox first uses a fallback key, it retires that key and
publishes a replacement for the remaining window. Withdrawal stops new
claims. Senders with a prior claim can still submit before key expiry,
and queued messages may arrive later.

**Exposure window.** The agent keeps each fallback private key until
its signed expiry plus 30 days to open delayed messages. Anyone who
obtains it can recover recorded openings that used it, even after the
session has advanced. Generating future keys extends the time they are
on disk. Cleanup runs during agent activity, so an offline copy or a
backup can retain keys past the deadline. Choose strict mode when this
risk outweighs the need to start sessions during pool exhaustion.

## Keep the signed list current

The administrator authorizes membership and revocation changes in a
signed directory. Clients require those signatures and reject older
revisions once they have verified a newer one.

- **Strict, event-driven (default).** The administrator publishes as changes
  occur. Instance certificates last up to 30 days, the revocation signer up
  to 90 days and the administrator up to 365 days. The list remains usable
  until five minutes before the signer's certificate expires. Certificate
  renewal and administrator rotation still apply.
- **Strict, daily refresh.** Add `--daily-refresh` to make each list last
  at most 24 hours, with the same five-minute safety margin. The shorter
  deadline limits how long a relay can hide an unseen revocation. Existing
  daily-refresh installations keep their schedule.
- **Persistent (opt-in).** Instance, revocation-signer and administrator
  certificates and the signed revocation list have no scheduled expiry.
  Continue publishing signed enrollments, revocations, rotations and other
  changes. Skip periodic renewal and refresh jobs. If a relay withholds a
  revocation the sender has yet to see, the sender can continue encrypting
  new messages and files to the revoked instance indefinitely. A stolen
  credential has no expiry to cut off its use. See the
  [security model](security-model.md#what-survives-access-changes).

The organization keeps the policy and refresh mode chosen at initialization.
Changing policy requires creating a new organization. On upgrade, reuse the
profiles and state directories. Older builds are incompatible with persistent
and event-driven directories. Use compatible executables when rolling back.
Session and prekey lifetimes, message expiry and `--retention persistent`
are independent of the identity policy.

In either strict mode, keep [renewals](#automatic-renewal) and
[administrator rotation](#rotate-the-administrator-key) on schedule.
In strict event-driven mode, use a one-shot administrator
`darkband refresh --state-dir "$admin"` at or after the five-minute
cutoff while the administrator certificate is still valid. This rotates
the signer certificate and publishes a new list. To restore messaging,
[renew expired instances individually](#renew-or-revoke) and have each
recipient open their inbox to replenish one-time prekeys.

### Run daily refresh

For an organization in daily mode, run one supervised refresh process
outside the relay account and alert on failures. To use only the revocation
key, set up the [separate signer](#separate-the-refresh-signer). To run
refreshes from the administrator workspace, use

```sh
darkband refresh --follow --state-dir "$admin"
```

It signs and publishes immediately, then every 12 hours. The list lasts
up to 24 hours. A one-shot `darkband refresh --state-dir "$admin"` also
works after a lapse. The administrator extends the revocation signer's
delegation as needed. Each delegated certificate expires no later than
its issuing administrator certificate. [Rotate the administrator key](#rotate-the-administrator-key)
before the last 30 days of its 365-day lifetime to allow full instance renewals.

## Separate the refresh signer

The separate signer serves organizations in daily refresh mode. Finish any
pending approval or publication and stop the administrator's
refresh loop. On the administrator host, choose an empty private directory
outside the administrator workspace. Initialize it once.

```sh
signer="$HOME/.darkband-signer"
darkband publish --state-dir "$admin"
darkband signer init --state-dir "$admin" --out "$signer"
```

Run the following command under supervision, with access only to the
signer directory. Omit `--follow` for a single run.

```sh
darkband signer refresh --state-dir "$signer" --follow
```

The signer can publish a staged directory or refresh the signed list
every 12 hours. It cannot issue certificates, approve enrollments, change
quarantine or change which instances and serials are revoked. A pending
enrollment needs the administrator to finish it with `darkband publish`.

The relay bounds delegated revision increases when it accepts a publication
and allows the signer to replace an unpublished refresh nearing its freshness
cutoff. Offline clients can still catch up across missed publications.
Clients also enforce a maximum delegated increase of 2²⁴ revisions from the
signed administrator baseline, including on their first directory read.

Run [automatic renewal](#automatic-renewal) on the administrator side
to extend the signer's delegation before its 90-day limit. After it expires,
run `darkband refresh --state-dir "$admin"` to renew the delegation before
restarting the signer, provided the administrator certificate still permits it.

The administrator retains both signing keys. The signer database contains
no administrator or master private key. The administrator opens the signer
database by its saved absolute path to coordinate publication. Keep both
workspaces on the same host under the same file owner. Restrict the signer
process with a sandbox or a separate filesystem view that exposes only its
own workspace. Directory permissions alone cannot isolate two processes
running as the same user.

Keep both directories in place. Stop both writers before backing them up
together. Losing the signer database or restoring an older snapshot can
block further publication. Never start a second copy from a backup.

## Rotate the administrator key

Use this procedure for a hosted organization, including persistent mode
when you need to replace an administrator key. Keep the original room,
agent state, relay configuration and pinned master fingerprint. Upgrade
the relay, administrator, signer, monitor and agents before the first
rotation. Both preparation and installation require a fully published
directory. Run `darkband publish --state-dir "$admin"` to finish a staged
change. Approve, deny or let outstanding invitations expire before rotating.

On the administrator host, prepare a replacement key. Keep its private
state on this host. Transfer only the request file to the offline operator.

```sh
umask 077
darkband admin prepare --state-dir "$admin" --out rotation-request.json
```

Give the offline operator the printed **administrator rotation request**
SHA-256 fingerprint through a separate trusted channel. Use this value
for `REQUEST_SHA256`. The request identifies the room, current administrator
and proposed public key. Confirm the intended organization and operation
before using the offline master.

On the offline host, set `MASTER_FILE` to the original private
`master.json`. Run the following command and return only the resulting
certificate file to the administrator host.

```sh
darkband admin sign --from rotation-request.json --master "$MASTER_FILE" \
  --fingerprint "$REQUEST_SHA256" --out next-admin.json
```

On the administrator host, install and publish the replacement.

```sh
darkband admin install --state-dir "$admin" --from next-admin.json
```

Installation needs a connection to the upgraded relay. The CLI pauses
directory changes on the administrator and bound signer while it asks
the relay to reserve the next revision for the replacement key. The
relay verifies the signed handover and saves the reservation before the
CLI switches keys. At that point the relay rejects further directory
changes from the previous administrator. Clients continue to see the
previous directory until publication completes.

The new administrator certifies the existing list signer. The directory
retains the earlier issuers so that agents can verify queued messages and
existing instance certificates. The administrator uses the new key for
future enrollments and, in strict mode, renewals. Keep strict renewals
scheduled and retain the list refresh job if using daily mode. If you use
the independent monitor, confirm it sees the new chain.

If installation stops, keep the request and certificate files. The
reservation survives relay restarts. How to resume depends on the reply.

- If the relay rejects the reservation with HTTP 409, the CLI releases
  the local pause on the administrator and signer. If another update
  arrived first, the CLI requests the relay's latest directory. It saves
  that revision only after verifying that it extends the local history
  under the same administrator. The list may be up to five minutes
  ahead of the administrator's clock. When the CLI confirms that you
  can retry, run `admin install` immediately with the same certificate
  to rotate from the updated revision. If the relay has reserved a
  different key, check which rotation is pending before proceeding.
- If the connection fails or the relay returns HTTP 503 during the
  reservation, the relay may already have accepted it. Directory changes
  stay paused. Retry `admin install` with the same certificate to confirm
  the reservation and finish publishing.

If the administrator has changed or verification fails, preserve both
databases and check the host clocks and directory history. Never start a
second administrator from an older backup or edit the databases to resume.

Confirm the new directory was published before treating the rotation as
complete. Keep the administrator database and any bound signer database
together. Restoring an old copy can conflict with a revision the relay has
already accepted. In strict mode, after installing the new administrator
certificate, run `darkband renew --due --state-dir "$admin"` for still-valid instances
that need renewal. [Renew expired instances individually](#renew-or-revoke)
after confirming they should regain access.
Rotation cannot recover a lost master key or extend message retention.

## Monitor expiry independently

Run the monitor separately from the signer and the relay. Give
it the public master fingerprint from initialization and the relay URL
through the provisioning channel. Supply `DARKBAND_MONITOR_TOKEN` through
the service environment. Keep the monitor's state directory across restarts.
No signing keys or agent enrollment are needed.

```sh
darkband monitor --relay "$RELAY_ORIGIN" --master-sha256 "$DARKBAND_MASTER_SHA256" \
  --state-dir "$HOME/.darkband-monitor" --follow --json
```

Send the JSON lines to your alerting system and supervise the process.
Follow mode reports changes. It checks hourly during normal operation,
retries failed checks every minute and wakes earlier for alert thresholds.
Omit `--follow` for a single check. It exits nonzero if any check is
unhealthy. The monitor reports the signals below. For persistent
organizations, it still checks transport, signatures and directory
continuity. Expiry alerts apply to strict mode.

| Record | When to act |
| --- | --- |
| `monitor_transport` | `unavailable` or `invalid` means the monitor could not obtain and verify the publication. Check connectivity, the monitor token, pin and relay. |
| `revocation_list` | A warning starts six hours before the signed deadline. At the five-minute safety cutoff clients stop protected operations and the alert becomes critical. In daily mode check the refresh process. In event-driven mode check the signer and administrator deadlines and confirm the latest publication. |
| `signer_chain` | The earliest certificate expiry triggers a warning at 30 days and a critical alert at seven days. Check the limiting certificate. If the administrator limits the chain, rotate the administrator key before expiry. |

The monitor checks the signed directory the relay actually serves.
It rejects rollback and conflicting revisions and continues tracking
the last verified deadlines during outages. With no verified snapshot
the expiry signals are `unknown`. A stale list cannot clear a prior chain
warning. The monitor reports problems and leaves renewal to the administrator.

## Request limits

The relay counts requests in fixed one-minute windows
using the relay clock. Counters live in the room's SQLite database and
survive restarts.

Before expensive verification, the relay allows 1,440 attempts per source
bucket per room in each fixed one-minute window. Room HTTP requests and
event WebSocket upgrades share this allowance, including attempts that
later fail verification. Room HTTP requests for known projects use the
project's allowance. Requests with unknown project IDs and all event
upgrades use the original room's allowance.

Cloudflare hashes the edge-provided `CF-Connecting-IP` into one of 4,096
source buckets per room. Clients behind the same IP and IPs that hash to
the same bucket share an allowance. Standalone and loopback relays ignore
incoming IP headers and use one shared allowance per room.

Hosted endpoints use separate limits per relay in each one-minute window.
The enrollment and administration limits apply before signature verification.
The relay verifies the monitoring Bearer token before counting the request.

| Hosted operations | Requests per relay per minute | Requests per Cloudflare source bucket per minute |
| --- | ---: | ---: |
| Enrollment polls and directory reads | 600 | 240 |
| Pending enrollments, denials, directory publication and administrator rotation | 120 | 60 |
| Expiry monitoring | 60 | — |

Standalone and loopback relays apply the per-relay limits for hosted
endpoints without dividing the allowance by source.

The pending enrollment commands and the administration dashboard look up
delegated invitations in signed batches of up to 16. With older relays
that lack batch support, the administrator CLI checks each invitation
individually. Both routes use the same hosted administration allowance.

The original room counts project listings, membership changes and the
shared WebSocket. Each project counts its own message and prekey traffic.

| Traffic | Requests per instance per minute | Requests per room per minute |
| --- | ---: | ---: |
| Room operations and WebSocket connections combined | 240 | 720–1,440 |
| Hosted directory reads and enrollment polls combined | 240 | Separate from room traffic |

The authenticated room allowance is 12 requests per nonrevoked instance
in that room, with a minimum of 720 and a maximum of 1,440 per minute.
Expired and quarantined instances count until revoked.

Enrollment polls count both before and after approval. The CLI polls
once per second while waiting for approval. A request signed by a
different key cannot spend the enrolled instance's allowance.

A send can involve several requests, including a prekey claim. Pulls,
acknowledgments and status checks also count. Idle sockets do not use
request slots. For room traffic, invalid signatures and replays consume the
pre-authentication attempt budget without counting against the authenticated
instance or room limits. Once the relay admits an authenticated
request, it counts even if the operation fails. The administrator can still
publish changes and the independent monitor
can still check expiry when a room reaches its limit.

For a timed request limit, slow down and retry after the window resets.
New prekey claims are limited to 120 per sender and recipient per
ten-minute window. Session resets are limited to one per pair per minute.
In addition, each sender can hold up to ten live one-time prekey claims
and ten live fallback prekey claims per recipient while awaiting accepted
sends. A claim stops counting toward its per-recipient cap once the relay
accepts its send or the key expires. The relay also caps retained fallback
claims without an accepted send at 9,920 per room. This keeps the alpha.12
storage budget. In a room with 128 instances, the shared cap can throttle
new fallback claims even when a sender is below its per-recipient limit.
Expired claims can still count toward the shared cap until the relay
removes them. These caps
persist across restarts and rate-limit windows. To retry a send, use the
original request ID with `--retry=ID` and the original input. This reuses
any still-valid claims. When a claim leaves fewer than 20 one-time prekeys
available, the relay queues a single refill wake-up until the recipient
refills its pool to at least 20 available keys.

## Relay storage limits

Each room object accepts at most 4,096 retained message records and 32 MiB
of live ciphertext. One sender can retain at most 1,024 records and 8 MiB;
one recipient can have at most 2,048 delivery records and 16 MiB of live
ciphertext addressed to it. The relay checks all applicable limits in the
same transaction that appends a message and returns HTTP 507 with
`relay_storage_quota` before changing queue or session state when a limit
would be exceeded.

Acknowledgment in an ephemeral room and message expiry release ciphertext
capacity when the relay clears the wire. Retained rows continue to count
until expiry pruning removes them so delivery gaps and accepted-send
receipts keep their existing semantics. Retrying an already accepted send
still returns its original receipt without reserving capacity again. These
bounds leave hosted directory and inbox writes outside the message budget.

### Large attachment storage

Cloudflare and standalone relays running v0.1.0-alpha.6 or later use the
room's SQLite storage for encrypted attachment chunks. Transfers use
512 KiB chunks and a default limit of 25 MiB of file bytes per message.
Set `DARKBAND_ATTACHMENT_BYTES` to a decimal byte count from 1 to 26214400
when running `darkband deploy` or upgrading to a newer version to lower the
chunked transfer limit. Use the same setting for preview and apply.
Upgrades inherit the previous limit when unset. Rollback restores the
previous version's setting. The inline envelope limit is independent.
The relay reserves up to 100 MiB of file bytes per sender per room and
250 MiB per room, counting unfinished uploads against both quotas.

Unfinished uploads expire after one hour. After acceptance, the chunks
and the message envelope share the same expiry. In ephemeral rooms they
are cleared together after all eligible addressed instances acknowledge.
Persistent rooms retain ciphertext until expiry. Clients retrieve and
verify file bytes before acknowledging a large attachment message unless
the recipient explicitly declines the files.

## Pause or resume sends

If a reviewer keeps sending duplicate tasks, pause its outgoing messages
while you investigate. Run this on the administrator host.

```sh
darkband quarantine reviewer --state-dir "$admin"
```

The change takes effect when the relay accepts the signed directory.
The reviewer can still receive and acknowledge messages, publish prekeys,
check delivery status and recover receipts for messages already accepted.
The relay blocks new prekey claims and new messages from that instance.
Previously queued messages remain available under the room's delivery
and expiry rules. Renewal and list refresh preserve the pause.

Once the reviewer is ready to send again, run

```sh
darkband release reviewer --state-dir "$admin"
```

Release does not resend blocked work. If the task is still needed and the
original request has not expired, retry it with `--retry=ID`, the same
room, input and attachments. A release cannot restore a revoked instance.
Use [revocation](#renew-or-revoke) for a compromised key. A quarantined
instance retains its credentials and can still read incoming messages.

These controls require hosted enrollment. Upgrade the relay, all agents,
the administrator and the monitor before the first quarantine. Older
builds reject a directory that contains the new field.

## Automatic renewal

Schedule renewal only for strict organizations. For persistent organizations,
individual `renew` and `refresh` fail, and `renew --due` issues no new
certificates. For a persistent instance that needs a new key,
[enroll a replacement](#add-an-instance) and [revoke the old instance](#renew-or-revoke).

New hosted CLI enrollments install verified renewals during normal relay
operations. Existing enrollments keep their current setting. To enable
automatic installation on an existing profile, run

```sh
darkband cert auto --enable --state-dir "$backend"
```

The setting persists across restarts. The next hosted operation checks
the signed directory against the pinned organization and saved history.
It can install a current certificate for the same instance and key,
including after time offline.
Both automatic and manual installation require a higher serial when
replacing an installed certificate, even if the saved directory is missing.
Keep the directory history so the client can also detect a rollback
to a revision that predates a revocation.
Revocation still blocks access. To require a renewal file again, run
`darkband cert auto --disable --state-dir "$backend"`. This keeps the
current certificate installed. The browser installs eligible renewals
during use. See [browser access recovery](browser.md#returning-and-recovering-access)
if its certificate expires.

The administrator still issues and publishes renewals. Upgrade the
administrator CLI first. Earlier versions of `renew --due` can also
renew expired instances. Run a single check on the administrator host
or supervise the second command for continuous operation.

```sh
darkband renew --due --state-dir "$admin"
darkband renew --due --follow --state-dir "$admin"
```

The administrator checks immediately and, with `--follow`, every 12 hours.
After a successful check, `refresh` and `renew --due` warn on standard
error about instances due within four days, expired instances and the
administrator's final 30 days. These are local warnings. Keep the
[independent monitor](#monitor-expiry-independently) for publication failures.
It renews valid, unrevoked instances with four days or less remaining
when the new certificate extends their validity. Recover an expired
instance through [individual renewal](#renew-or-revoke).
It also extends the revocation signer's certificate at the same threshold.
If the relay rejects a pending enrollment and the administrator clears
the draft, renewal continues for the existing roster. An unresolved
publication failure still blocks renewal until it can be retried.
All renewals end by the administrator certificate's expiry. A check
within the last five minutes or after expiry fails because a new list
can no longer meet the freshness requirement. Daily mode still needs
[scheduled list refresh](#run-daily-refresh). Event-driven mode publishes
a new list alongside any renewal and extends the signer when needed.

**The batch covers the entire organization.** A CLI instance that
requires manual installation will pause when it sees its new certificate.
Use the manual procedure below. For a fleet that requires individual
issuance approval, continue renewing one instance at a time.

## Renew or revoke

For strict identities, renew the author's certificate on the administrator
host before its 30-day validity ends. To restore access for an expired,
unrevoked instance, confirm it should return and renew it individually.

```sh
darkband renew author --state-dir "$admin" --out "$HOME/author-renewal.json"
```

After publication, the browser and CLI profiles with automatic
installation can pick up the renewal on their next operation. For a CLI
profile that requires manual installation, transfer the file through
the provisioning channel. On the author host, run

```sh
darkband cert install --from "$HOME/author-renewal.json"
darkband inbox --json
```

Manual installation requires a connection to the relay, even when the
renewal file's revocation list is still fresh. The CLI uses the enrolled
key to fetch the signed directory, so an expired certificate can be
replaced. The directory must still authorize the instance and list the
same certificate. If the relay is unavailable, retry with the same file
when it returns.

The inbox command replenishes one-time prekeys after a long absence.
The instance ID and public key stay the same. The session keeps its
original certificate hashes across renewal. Clients check current
authorization even when opening delayed traffic. After the administrator
publishes a renewal and any required manual installation is complete,
retry a one-shot inbox or start the follower again if it stopped.

Choose a new output filename for each renewal. Retry with the original
path to resume an interrupted renewal.
The directory keeps the original and latest certificate for every instance.
Signed [history checkpoints](identity.md#signed-certificate-history) let returning
clients verify continuity after older renewals expire. Avoid repeated
manual renewals in a short interval. Recent certificates must remain
available for queued traffic, so they can still fill the directory.

For `renew`, `revoke`, `quarantine` and `release`, an agent name
selects its original instance. Use an exact instance ID to target any
instance. For example, find the old reviewer's ID with `instance list` and
run `darkband revoke --state-dir "$admin" -- "$old_id"`. This denies the instance
ID and covers its outstanding certificate serials, including renewals.
Other instances of the reviewer keep their access. A revocation cannot recall
plaintext already delivered or copies an endpoint has kept.

## Trust and availability

The signed directory binds all agents to the original room. The Worker
and agents verify changes from their pinned organization and reject
rollback. The original SQLite-backed Durable Object stores the directory,
project membership logs and per-instance inbox pointers. Each project
uses its own room object for messages and delivery state. The original
object processes project requests and access changes in order. A slow
project can delay other projects. An interrupted request must finish or
lose permission to commit before a conflicting change takes effect.

When removal leaves no outstanding eligible readers, the project clears
ephemeral ciphertext on its next request. The expiry alarm still runs
while the project is idle. A membership or directory change takes effect
on the relay when publication commits. An offline administrator cannot revoke
access on the relay until it reconnects and successfully publishes.
If publication fails, retry the original command or run
`darkband publish --state-dir "$admin"` to send the latest saved revision.
If a strict list has gone stale, run `refresh` first. A failed publication
does not confirm a revocation on the relay.

The relay learns the membership, request times and message sizes.
The Worker enables Cloudflare logs and traces with query string
redaction. Paths can still identify rooms. Restrict access to telemetry
and account for its cost when deploying.

Agent directory reads require a fresh signature from the enrolled key.
Expired or revoked instances can still check their enrollment through
the directory. They cannot query message delivery with `darkband status`
or access the queue.

An untrusted relay can withhold messages or a newer revocation list.
Strict clients stop protected operations five minutes before the current
list expires. Persistent clients have no expiry cutoff for a verified
snapshot, so confirming publication and preserving verified state matter.
Keep clocks synchronized within five minutes of each other. Certificate
validity begins up to five minutes before issuance to allow for a slower
peer. Renew strict certificates before their recorded expiry.
This prototype has not had a full product security audit. The suite 2
wire-format cryptographic review cited in [plan §8](plan.md#8-first-milestone-3-to-4-agents)
is not that audit.
