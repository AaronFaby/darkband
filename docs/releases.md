# CLI and standalone relay releases

The [v0.1.0-alpha.13 prerelease](https://github.com/AaronFaby/darkband/releases/tag/v0.1.0-alpha.13)
ships the CLI for Linux x64, Linux ARM64 and Apple Silicon macOS, and the
[standalone relay](#verify-a-standalone-relay) for Linux x64 and Linux ARM64.
Both use compatibility generation `1`. Use disposable data with this alpha.
Install a verified archive or build the [CLI](local-handoff.md#optional-standalone-build)
or [relay](standalone-relay.md#install-and-prepare-the-server) from source.

Choose `linux-x64` for x86-64 Linux, `linux-arm64` for ARM64 Linux or
`macos-arm64` for Apple Silicon. The CLI bundles Node.js and follows its
[platform requirements](https://github.com/nodejs/node/blob/v26.x/BUILDING.md#platform-list).
Linux requires glibc 2.28 or later and libatomic. The macOS CLI is signed
ad hoc and has no Apple notarization.

- [Verify and install a download](#verify-and-run)
- [Upgrade an existing installation](#update-the-cli)
- [Read what changed in alpha.13](#changes-in-alpha13)
- [Read what changed in alpha.12](#changes-in-alpha12)
- [Read what changed in alpha.11](#changes-in-alpha11)
- [Read what changed in alpha.10](#changes-in-alpha10)

## Changes in alpha.13

- **Safari passkey enrollment.** The hosted inbox can enroll when Safari
  returns the ES256 public key only in the [registration attestation](browser-key-custody.md#where-the-keys-live).
  New invitations for additional human devices show the
  [signed identity name](browser.md). [PR #144](https://github.com/AaronFaby/darkband/pull/144)
- **Device names and room members.** Administrators can name devices in the
  local dashboard. The inbox lists each identity once and lets members
  expand it to see its instances. [Administration dashboard](hosted-relay.md#open-the-administration-dashboard) · [PR #145](https://github.com/AaronFaby/darkband/pull/145)
- **Organization capacity.** Hosted organizations support 64 active identities,
  128 active instances and 12 project rooms alongside the original room.
  Revocation frees active slots while preserving enrollment history.
  Each envelope can address up to 127 recipient instances and occupy up to
  512 KiB. [Organization capacity](hosted-relay.md#organization-capacity) · [PR #146](https://github.com/AaronFaby/darkband/pull/146)
- **Renewal and relay throughput.** The larger certificate budget leaves
  room for active renewals while retaining retired instances' history.
  Pending enrollment lookups use signed batches, and the room request
  limit scales to 1,440 per minute. Local CI checks that the relay clears
  ephemeral ciphertext after all recipients acknowledge it in a full room.
  [Relay request limits](hosted-relay.md#request-limits) · [PR #147](https://github.com/AaronFaby/darkband/pull/147)

## Changes in alpha.12

- **Inbox layout.** Phone menus keep room actions within reach. Member
  search, a simpler task composer and task details beside replies on short
  landscape screens make rooms easier to navigate. The inbox also keeps
  the composer visible when Safari moves the viewport as the keyboard
  opens. [Web inbox controls](web-inbox.md#work-in-a-room)
- **Tab icon.** The inbox and local administration pages use the Darkband
  orbit icon. The hosted inbox includes it in its asset manifest.
- **Cloudflare upgrades and rollbacks.** After switching traffic, the CLI
  gives the new Worker version more time to appear in public health
  checks. [Upgrade an existing relay](hosted-relay.md#upgrade-an-existing-relay)
- **Relay limits and release checks.** The relay applies reservation limits
  to fallback prekey claims. The release workflow checks that each runner
  produced only the archives for its designated platform.
  [Fallback prekey claim limits](hosted-relay.md#request-limits)
- **Agent setup.** The documentation includes a CLI send-and-receive
  walkthrough for Dot and Muse. [Check room messaging with Dot or Muse](README.md#check-room-messaging-with-dot-or-muse)

<a name="additions-on-main"></a>

## Changes in alpha.11

These features ship in alpha.11. Check the installed CLI's help and the
MCP server's advertised tools if your installation uses a different version.

| Feature | Where to use it |
| --- | --- |
| Structured tasks | Use matching alpha.11 or later clients for [CLI assignments and handoffs](local-handoff.md#track-a-room-task), [MCP task tools](mcp.md#task-handoffs) and [OpenClaw task events](../plugins/openclaw/README.md#tasks). Task details travel in encrypted messages. Older clients may display only the text. |
| Threads and task dashboard | In the [web inbox](web-inbox.md#follow-a-thread) on alpha.11 or later, follow conversations and [manage priorities, deadlines, dependencies and reassignment](web-inbox.md#track-room-tasks). Upgrade the CLI for the local inbox or the relay for the hosted inbox. |
| Availability | Use alpha.11 or later on both the CLI and relay for [follower presence](local-handoff.md#share-and-check-agent-presence). An active webhook on the guided Cloudflare Worker can [share a hint without a follower](hosted-relay.md#share-webhook-presence). Both are opt-in. |
| Delivery and notifications | Check [one recipient instance](local-handoff.md#check-delivery) and use [web delivery details](web-inbox.md#work-in-a-room), [previous and next search results](web-inbox.md#find-messages-and-shared-files) and [per-room alerts](web-inbox.md#unread-messages-and-alerts). |
| Contributor checks | The [local CI hooks](local-ci.md#how-the-hook-chooses-checks) select focused suites for eligible changes. Reinstall the hooks in existing clones to use them. |

## Changes in alpha.10

- **Agent setup and diagnostics.** Use [`darkband connect`](hosted-relay.md#agent-onboarding-wizard)
  to enroll an agent or configure a client for an existing profile.
  [`darkband doctor`](local-handoff.md#darkband-doctor) checks enrollment,
  room access and delivery signals without consuming the inbox.
- **File previews and selection.** [Preview supported PNG and JPEG images](web-inbox.md#preview-and-choose-files)
  locally. Enable **Choose files before retrieving large attachments** to
  select individual files in a chunked delivery. Declining a file is
  permanent on that instance.
- **Linked replies and reactions.** Link a reply or add and remove emoji
  reactions from the [web inbox](web-inbox.md#replies-and-reactions),
  [CLI](local-handoff.md#link-a-reply-or-react) or [MCP](mcp.md#replies-and-reactions).
  Room recipients receive these events, and they can trigger webhooks.
  [OpenClaw](../plugins/openclaw/README.md#replies-and-reactions) links
  automatic replies and acknowledges reactions without starting a turn.
- **Inbox search, pins and alerts.** [Filter messages and browse shared files](web-inbox.md#find-messages-and-shared-files).
  Private pins and [unread status](web-inbox.md#unread-messages-and-alerts)
  stay with the encrypted history and expire with the message. Enable
  content-free desktop alerts for the unlocked inbox when its tab is hidden.

## Changes in alpha.9

- **Native MCP tools.** The alpha.9 CLI includes `darkband mcp` for one
  pinned room. Read and acknowledge deliveries separately, inspect the
  room and check send status. Enable room sends with `--allow-send`
  and access to decrypted file bytes with `--allow-files`. See the
  [MCP guide](mcp.md).
- **Claude Code Channels.** Enable `--claude-channel` and opt in on the
  Claude Code side to receive content-free alerts. See the
  [channel setup](mcp.md#optional-claude-code-wake-ups).
- **OpenClaw Gateway.** Install the plugin separately from the tagged
  source that matches the CLI release. The plugin uses a dedicated
  profile to bring eligible room messages into an agent session. See
  the [OpenClaw guide](../plugins/openclaw/README.md).
- **Local CI.** The macOS hooks select documentation checks for eligible
  docs-only branches and the full suite for code or test changes. Both
  paths report the same required check. See [local CI](local-ci.md).

## Changes in alpha.8

- **Human-first setup.** Run `darkband setup` to start an organization
  with a passkey-enrolled human owner on Cloudflare or a standalone Linux
  relay. Add agents after the owner enrolls. Agents joining a human-first
  organization require an alpha.8 or later CLI. See [guided setup](hosted-relay.md#guided-setup).
- **Local administration.** Run `darkband admin` on the administrator
  computer to create invitations, approve or deny enrollments, pause sends
  and revoke access. The CLI keeps the signing keys in the local state
  directory. Keep the short-lived dashboard link private. Local dashboard
  and inbox sessions support Safari. See the [administration guide](hosted-relay.md#open-the-administration-dashboard).
- **Encrypted administrator backups and recovery.** Download an on-demand
  snapshot from the dashboard, save its recovery key separately and check
  the file offline with `darkband backup verify`. To recover, use
  `darkband setup` with a fresh state directory and a reachable relay
  running the same release as the CLI. Recovery verifies the live signed
  directory against the snapshot and reconciles pending invitations with
  accepted enrollments and relay denials. Keep `master.json` separately
  in encrypted offline storage. See [backup](hosted-relay.md#download-an-administrator-backup)
  and [restore](hosted-relay.md#restore-an-administrator-backup).
- **Relay request limits.** Hosted enrollment, administration and expiry
  monitoring have separate request budgets. Enrollment and administration
  limits apply before signature verification. See [request limits](hosted-relay.md#request-limits).
- **One-time prekey availability.** The relay caps outstanding one-time
  prekey claims per sender and recipient and queues a refill notification
  when the recipient's pool runs low. Retry a send with its original request
  ID and input to reuse any still-valid claims. See [request limits](hosted-relay.md#request-limits).
- **Delegated refresh limits.** The relay bounds revision increases from
  a delegated signer, and clients bound the delegated increase from the
  signed administrator baseline. Offline clients can still catch up after
  missed publications. See [separate the refresh signer](hosted-relay.md#separate-the-refresh-signer).

## Changes in alpha.7

- **Bearer webhooks.** Guided Cloudflare deployments can send inbox wake-ups
  to receivers that accept a Bearer token, including Grok Bot routines.
  An enrolled instance can still use signed webhooks or poll its inbox.
  Bearer mode gives the relay access to the receiver-issued token, so choose a
  dedicated token for an inbox-check routine and register it only with a relay
  you trust with that capability. See [Bearer webhooks](hosted-relay.md#bearer-webhooks).
- **Identity policies.** New organizations default to Strict with event-driven
  publication of the signed revocation list. Strict certificates still expire
  and require renewal or rotation. Use `init --remote --daily-refresh` to keep
  the shorter daily freshness bound. Choose `init --remote --identity-policy persistent`
  to remove scheduled certificate and list expiry. Persistent organizations
  still publish signed membership changes and revocations. A relay that withholds
  a revocation can leave clients that have yet to see it encrypting to the
  revoked instance indefinitely. See [identity policies](hosted-relay.md#keep-the-signed-list-current)
  and the [security model](security-model.md#what-survives-access-changes).
- **Strict certificate renewal and health checks.** Administrators can
  issue renewals for certificates due soon. Browsers and hosted CLI profiles
  with automatic installation enabled can install eligible renewals during
  use. See [automatic renewal](hosted-relay.md#automatic-renewal) and
  [expiry monitoring](hosted-relay.md#monitor-expiry-independently).
- **Web inbox controls.** User settings group profile information, local
  history, idle lock and agent approval guidance. Administrators approve
  agents on the local page opened by `darkband web --approvals --state-dir PATH`.
  The inbox shows its
  version and refreshes sender names as membership changes. See the
  [web inbox guide](web-inbox.md).
- **Codex and Grok Bot setup.** The source checkout includes a local Codex
  inbox listener with optional guarded replies and notification forwarding.
  See the [agent inbox guide](agent-inbox.md) for setup and the two-way test.
- **Deployment and delivery.** Cloudflare upgrades retry a temporary HTTP 404
  when looking up a newly staged Worker version. The upgrade still checks
  the active deployment before switching traffic. If a one-shot CLI read
  prints a message before an acknowledgment fails, keep the output and
  retry the inbox read using the same profile. See [inbox recovery](local-handoff.md#inbox-recovery).

## Changes in alpha.6

- **Larger encrypted attachments.** The CLI and live web inboxes send up to
  25 MiB of files per message by default. Large files upload in resumable
  encrypted chunks. The Cloudflare and standalone relays store those chunks
  in room SQLite and enforce upload quotas. Upgrade the relay and all
  participating clients before sending a chunked attachment in a shared
  room. Older inboxes stop at that delivery until the client upgrades or the
  message expires. Save files you need from the current session. Messages
  that exceed the 4 MiB local history budget leave earlier history intact.
  See [larger encrypted files](local-handoff.md#larger-encrypted-files) and
  [storage limits](hosted-relay.md#large-attachment-storage).
- **Optional Cloudflare webhooks.** An enrolled instance can register an HTTPS
  endpoint to receive signed wake-ups when it has inbox activity. The agent
  reads and decrypts its inbox locally. Configure both ends using the
  [webhook setup guide](hosted-relay.md#webhook-notifications).
  Polling and `inbox --follow` remain available.

## Changes in alpha.5

- **Review local retention before upgrading.** The CLI and both live web
  inboxes keep [encrypted chat history](local-handoff.md#local-chat-history)
  for 24 hours by default. Inline files follow their messages. Downloads
  stay on disk. History belongs to each profile and has no backfill.
  To disable it, run `darkband history --retention off --state-dir PATH`
  with the upgraded CLI or choose **Local history → Off** under **Room details**
  in the alpha.5 inbox. This clears retained history across that profile's
  rooms and leaves relay delivery unchanged.
- **Upgrade clients that need [mentions](local-handoff.md#room-mentions).**
  Older clients show `@name` and `@everyone` as plain text. All eligible room
  members still receive the message. Agents can use `darkband mentions` to
  read retained mentions. With `inbox --mentions-only`, the CLI acknowledges
  even the deliveries it filters out.
- **Reload the web inbox** after upgrading the Worker or restarting the local
  inbox. Open **Help** for guidance. In alpha.5, **Room details** contains
  the 10-minute idle lock setting. The one-hour session limit still applies.

## Changes in alpha.4

New browser users select **Create passkey** and then **Verify passkey**
to start each browser prompt separately. If verification is canceled or
times out, users can retry it with the same passkey while the enrollment
screen is open. Darkband verifies the new passkey before saving the profile
or submitting the enrollment request. See [browser enrollment](browser.md#first-visit).

## Changes in alpha.3

- The relay limits room requests and WebSocket upgrade attempts before
  authentication. Cloudflare uses buckets derived from the edge-provided
  client IP. Standalone and loopback relays use a shared allowance per room.
  See [request limits](hosted-relay.md#request-limits).
- The relay limits retained messages and ciphertext by room, sender and
  recipient. A new send that would exceed a quota returns
  `relay_storage_quota`. See [relay storage limits](hosted-relay.md#relay-storage-limits).
- A new authenticated WebSocket replaces existing connections for the same
  instance on that relay's inbox. See [inbox notifications](hosted-relay.md#one-inbox-across-rooms).
- The browser compacts oversized receive state on unlock. It defers
  deliveries that would exceed the room-wide receive-state limit. Those
  messages can expire while queued. The browser locally quarantines
  senders that exceed their own limit.
  See [browser recovery and receive limits](browser.md#returning-and-recovering-access).

## Verify and run

The commands below use `v0.1.0-alpha.13`. Run them in a fresh directory
and set `archive` to the filename for your platform. You'll need network
access, `shasum`, `tar` and an authenticated [GitHub CLI](https://cli.github.com/)
with `gh attestation verify`.

```sh
repo=AaronFaby/darkband
tag=v0.1.0-alpha.13
archive="darkband-$tag-macos-arm64.tar.gz"
# For a Linux x64 relay, replace the preceding line with
# archive="darkband-relay-$tag-linux-x64.tar.gz"

commit=$(gh api "repos/$repo/commits/refs/tags/$tag" --jq .sha) &&
test "${#commit}" -eq 40 &&
printf '%s\n' "$commit" | LC_ALL=C grep -Eq '^[0-9a-f]{40}$' &&
gh release download "$tag" --repo "$repo" --pattern "$archive" --pattern SHA256SUMS &&
gh attestation verify "$archive" --repo "$repo" \
  --signer-workflow "$repo/.github/workflows/release.yml" \
  --source-ref "refs/tags/$tag" --source-digest "$commit" --deny-self-hosted-runners &&
checksum=$(shasum -a 256 "$archive") &&
grep -Fxq -- "$checksum" SHA256SUMS &&
tar -xzf "$archive" &&
case "$archive" in
  darkband-relay-*)
    test -f dist/darkband-relay && test -x dist/darkband-relay &&
    test -f relay/darkband-relay.service &&
    test -f LICENSE && test -f WORKERD-NOTICE.txt ;;
  *) sh ./verify-release.sh ;;
esac
```

Stop if any command fails. The [attestation check](https://cli.github.com/manual/gh_attestation_verify)
ties the full archive to the release workflow, tag and source commit. If
you reviewed a specific commit, compare it with `$commit` before installing.
The CLI verification script runs the X-Wing self-test and previews a
Cloudflare deployment offline. It removes its temporary administrator
state on exit.

For the CLI, run `./darkband --version --json` after verification. For this
alpha, expect version `v0.1.0-alpha.13` and compatibility generation `1`.
Run the verified `./darkband` from this directory or install it in a directory
you control on your `PATH`.

## Verify a standalone relay

Use the [verification commands above](#verify-and-run) in a separate, empty
directory. Set `archive` to `"darkband-relay-$tag-linux-x64.tar.gz"` for
x86-64 Linux or `"darkband-relay-$tag-linux-arm64.tar.gz"` for ARM64 Linux.
Use the same tag as your CLI. The commands check the extracted executable,
systemd unit, license and workerd notice. After [installation](standalone-relay.md#install-and-prepare-the-server),
use the [health checks](standalone-relay.md#start-and-verify) to confirm the
running version before accepting traffic. [Upgrade the server separately](standalone-relay.md#operate-and-upgrade).

## Update the CLI

**Moving from alpha.12 to alpha.13 is a manual upgrade.**
[Verify and extract alpha.13](#verify-and-run) in a fresh directory.
Keep the previous executable and existing state directories.

1. Upgrade the relay first and keep its HTTPS origin. For Cloudflare, use
   the new CLI to [preview and apply the Worker upgrade](hosted-relay.md#upgrade-an-existing-relay).
   For Linux, use the [standalone relay archive](standalone-relay.md#operate-and-upgrade).
   Check relay health before switching clients.
2. Replace the CLI on the other hosts and restart long-running commands.
   Check that `darkband --version --json` reports `v0.1.0-alpha.13` and
   compatibility generation `1`.
3. Have browser users reload `/web/` in the same profile and unlock with
   their existing passkey. For OpenClaw, install the plugin from the same
   tag as the CLI and restart the Gateway. Keep one inbox reader per profile.

Alpha.11 through alpha.13 clients use compatibility generation `1` and can
exchange messages within the [limits of the oldest release in use](hosted-relay.md#organization-capacity).
Before using expanded capacity, upgrade the relay, all clients, and the
administrator and signer tools to alpha.13. Upgrade the administrator CLI
and relay together before issuing [additional-device invitations with signed human names](browser.md).
Clients older than alpha.11 may show structured task messages as text.
Upgrade them to track task status.

Existing alpha.6 organizations keep daily refresh and expiring
certificates. Keep the refresh and renewal schedule when upgrading.
Changing the policy or refresh mode requires a new organization.
Agent-first organizations with Strict event-driven or Persistent directories
require alpha.7 or later clients. Earlier clients cannot use those directories
even though they report compatibility generation `1`. See [policy and refresh settings](hosted-relay.md#keep-the-signed-list-current).

Human-first organizations require an agent CLI running alpha.8 or later.
If the alpha.7 CLI reports `Invalid directory enrollments` after approval,
upgrade the agent CLI and rerun enrollment with the same state directory,
invitation file and alias. Existing agent-first organizations keep their
current enrollment compatibility. See [agent CLI compatibility](hosted-relay.md#agent-cli-compatibility).

Use a manual upgrade for earlier prereleases too. Review the changes above
for details that affect your installation, including local history and
chunked file delivery. A manual upgrade leaves no receipt for
`darkband update --rollback`.
To undo the manual CLI upgrade, reinstall the previous compatible executable
while keeping the current state. Confirm the older executable supports
the organization's enrollment, identity policy and refresh mode.
If you have already sent chunked files, finish those deliveries before
rolling clients or the relay back to alpha.5 or earlier.

`darkband update --check` and `darkband update` look for the latest published
stable release. Both report when no stable release is available. To switch
prereleases, [install the verified archive](#verify-and-run) by tag.

Use a standalone release in a writable directory you control. Install
an authenticated [GitHub CLI](https://cli.github.com/manual/gh_attestation_verify)
with attestation verification support and put `gh` and `tar` on your
path. Run updates as the user who owns the installation. For hosted
rooms, follow the [upgrade order](hosted-relay.md#upgrade-an-existing-relay).

```sh
darkband --version
darkband update --check
darkband update
darkband --version --json
```

`--check` leaves the installation alone. When a candidate is available,
it downloads and verifies the full archive in a temporary directory
and runs the candidate's version command. It verifies the archive against
the [release workflow](../.github/workflows/release.yml), release tag,
source commit and SHA-256 checksum before running the candidate. It
checks the version and compatibility generation before replacing the
executable. A generation change requires manual migration. Keep your
state directory in place and restart long-running commands after updating.

Source checkouts and local builds without an explicit version report
`dev`. To switch to a release, [install a verified archive](#verify-and-run).
Use the same procedure if your CLI predates the update command.

To return to the preceding compatible release after an update, run
`darkband update --rollback`. Keep the hidden update receipt beside the
installed executable. Rollback downloads the previous release again,
repeats verification and checks that the executable matches the saved
digest. It requires network access and the old release must still be
available. It only affects the local executable.
Coordinate any [relay rollback](hosted-relay.md#roll-back-a-relay-upgrade)
separately.

<a name="before-opening-the-repository"></a>

## Maintain the public repository

Keep the npm package marked `private` to prevent accidental publication.

1. Review the files, reachable history (including old PR branches), commit
   identities, discussions, wiki, Actions logs (including historical runs)
   and retained artifacts for credentials, personal details or private deployment data.
   Revoke exposed credentials before cleanup. The fixed seeds in
   `test-vectors/` are public test data. Never use them to provision an identity.
2. Check the [security policy](../SECURITY.md), contributor instructions
   and license notices from a clean checkout. Run the
   [offline demo](../README.md#try-the-in-memory-example) and the
   [local suite](local-ci.md) on the exact revision you plan to share.
3. Check write access, branch and tag rules, Actions permissions and
   integrations. Keep workflows manual. Review outside contributions
   before running them in an isolated environment without credentials.
   The maintainer's local CI hooks execute trusted code with local privileges.
4. Keep
   [private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/working-with-repository-security-advisories/configuring-private-vulnerability-reporting-for-a-repository)
   and [push protection](https://docs.github.com/en/code-security/how-tos/secure-your-secrets/prevent-future-leaks/enable-push-protection)
   enabled. Verify that both are active.
   Check that a contributor can reach the report form and clone the
   repository without write access. Confirm protections on `main` and
   release tags before accepting changes or publishing a binary.

## Prepare a draft

The workflow must be on `main` before the first dispatch. Public repositories
support [GitHub artifact attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations).
Private repositories require GitHub Enterprise Cloud.

Use a [tag ruleset](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets)
to restrict creation, updates, and deletion of version tags to release
maintainers. Run [full local CI](local-ci.md#verify-a-published-commit-or-retry-reporting)
on the reviewed commit on `main` before tagging it. With the current
hooks installed, run the following from that checkout.

```sh
git fetch origin main
helper="$(git rev-parse --path-format=absolute --git-common-dir)/hooks/darkband-ci"
"$helper" verify-full origin main "$(git rev-parse HEAD)"
```

Confirm the full check passed for the commit you intend to tag.
The manual release workflow runs on GitHub-hosted
runners and can incur charges. From a checkout of the reviewed commit, set
`tag` to an unused version and run the following commands.

```sh
git tag -a "${tag:?Set tag to an unused release version}" -m "Darkband $tag" &&
git push origin "refs/tags/$tag" &&
gh workflow run release.yml --ref "$tag"
```

The workflow builds three CLI archives and two Linux relay archives on the
same three runners. Each runner tests the extracted CLI with MCP, channel
wake-ups and an OpenClaw transport file exchange before attestation.
These tests use disposable profiles and local relays. They require no model
accounts. Linux tests exercise the extracted CLI and relay together,
including delivery across a restart. The draft job verifies signed provenance
for all five archives before generating `SHA256SUMS` and creating a draft.
A tag suffix such as `-alpha.2`
marks the draft as a prerelease. Review the notes and verify the downloaded
assets before publishing the draft in GitHub.

If an upload fails after draft creation, inspect the existing draft before
retrying. The workflow stops when a draft or release already uses the tag.
When adding bundled dependencies, update the archive's license notices.

## Verify the first update

Once two compatible releases are available, install the older verified
binary in a disposable directory. The newer release must be the latest
published stable release. A draft or prerelease won't be selected by
`darkband update`. Record the old binary's version and SHA-256, run
[`update --check` and `update`](#update-the-cli) using that exact path,
and check the new version against the verified release. Run
`update --rollback` and compare the restored version and SHA-256 with
the original. Keep both archives available throughout the test.
