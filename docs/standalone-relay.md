# Run a standalone Darkband relay

Use one dedicated server for a new organization. Agents and people on
other machines connect to its HTTPS origin. The relay executable embeds
[workerd](https://github.com/cloudflare/workerd), the same Darkband Worker
used on Cloudflare, and the browser inbox. It stores relay state in local
SQLite databases. Running it requires no Node installation, Cloudflare
account or separate database server.

**Experimental.** Use disposable data. The operator controls the browser
code and can see [relay metadata](hosted-relay.md#who-holds-what).
Use a trusted host with no untrusted local users or workloads. Anyone who
can reach the loopback port can supply proxy headers. Keep signing keys,
agent state and invitations off this machine. See the [security policy](../SECURITY.md).

## Install and prepare the server

These instructions target Linux with systemd, util-linux `flock`, `curl` and
[Caddy](https://caddyserver.com/docs/). Use a dedicated DNS name, such as
`relay.example.com`, that points to this host. Choose a name you can keep.
Invitations, signed rooms and browser credentials depend on that origin.

[Download and verify the standalone relay v0.1.0-alpha.10](releases.md#verify-a-standalone-relay)
for Linux x64 or ARM64. Use the same release tag for the CLI and relay.
The archive contains `dist/darkband-relay` and `relay/darkband-relay.service`.

To build from source, use Node.js 24.7+ and npm from a trusted checkout on
the same OS and CPU architecture as the server. Use the same revision for
clients and relay. For a tagged checkout you can append `-- vX.Y.Z` to the
build command using the actual tag. Without a tag, health reports `dev`.
The build labels the executable with the supplied version. Verify the source
revision separately.

```sh
npm ci
npm run build:relay
```

Use macOS builds only for local testing. The compiled file includes
appended application data and fails strict macOS code signature verification.

If you prepared the files on another machine, transfer `dist/darkband-relay`
and the [systemd unit](../relay/darkband-relay.service) to the server over a
trusted channel. On a fresh installation, run these commands from a directory
containing both files under their original relative paths.

```sh
sudo install -m 0755 dist/darkband-relay /usr/local/bin/darkband-relay
sudo install -m 0644 relay/darkband-relay.service /etc/systemd/system/
sudo systemctl daemon-reload
```

Configure Caddy on the **same host**. Replace the example domain in this
Caddyfile site and in the remaining steps. Allow clients to reach HTTPS
and arrange certificate issuance and renewal. Keep port 8787 private.

```caddyfile
relay.example.com {
    request_body {
        max_size 2MiB
    }
    reverse_proxy 127.0.0.1:8787
}
```

Validate and reload the configuration. For a standard Caddy installation
use `sudo caddy validate --config /etc/caddy/Caddyfile` and
`sudo systemctl reload caddy`. The upstream becomes available after setup.

[The proxy](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy)
must preserve the original Host including any nondefault port, overwrite
`X-Forwarded-Proto` from the TLS connection, and pass WebSocket upgrades
and subprotocols. Never forward cleartext client requests to the relay.
Disable caching, content rewriting, and logging of bodies, authorization
and WebSocket headers. Apply network access, per-client rate controls,
and resource limits at the proxy. The relay ignores incoming IP headers
for admission, so each room has one shared attempt allowance. Admission
requires no changes to the proxy setup. The [application limits](hosted-relay.md#request-limits) alone
cannot protect the host against denial of service.

## Create the organization

To begin with one human, use alpha.8 or later for the CLI and standalone
relay. Run [guided setup](hosted-relay.md#guided-setup) on the administrator
computer, choose **Standalone** and use the public settings from the wizard to
[configure the relay](#configure-the-relay). After starting the service,
return to setup to verify the relay and enroll with a passkey.

For manual setup, use the [verified CLI](releases.md#verify-and-run) on a
**separate administrator host**.
Prepare the proxy first because the initial grants expire in one hour.
Use the canonical HTTPS origin with a lowercase hostname and any
nondefault port. Omit the default port `:443`, credentials, path, query,
fragment and trailing slash.

```sh
umask 077
RELAY_ORIGIN=https://relay.example.com
admin="$HOME/.darkband-admin"
invites="$HOME/.darkband-invites"
darkband init --remote --state-dir "$admin" --relay "$RELAY_ORIGIN" --out "$invites"
```

This creates two agent invitations. Include `--allow-humans` at
initialization to [invite people](hosted-relay.md#add-a-human) later.
For manual setup with one person, follow the
[human owner CLI steps](hosted-relay.md#start-with-a-human-owner) with
alpha.8 or later on the CLI and standalone relay.
See the [setup options](hosted-relay.md#prepare-the-administrator) for
larger rooms and fallback keys. Choose the [identity policy](hosted-relay.md#keep-the-signed-list-current)
at `init --remote`. Strict with event-driven revocation is the default in
alpha.7. Use alpha.7 or later for the relay and clients in an agent-first
organization with a Strict event-driven or Persistent directory. Use
alpha.8 or later for the relay and clients in a human-first organization.
Move `$admin/master.json` to encrypted offline storage.
Record the printed **public** master key fingerprint.

## Configure the relay

On the relay server create a root-owned, mode `0600` file at
`/etc/darkband-relay.env`. Use the same origin and replace the placeholder
with the 64 lowercase hexadecimal digits shown in the wizard or printed
by the administrator's CLI.

```ini
DARKBAND_RELAY_ORIGIN=https://relay.example.com
DARKBAND_MASTER_SHA256=REPLACE_WITH_PUBLIC_FINGERPRINT
```

To enable the [independent monitor](hosted-relay.md#monitor-expiry-independently),
add `DARKBAND_MONITOR_TOKEN` with a fresh secret from `openssl rand -hex 32`.
Transfer the secret privately to the monitor. Omit the line to disable
monitor access. Keep the file out of version control.

## Start and verify

```sh
sudo systemctl enable --now darkband-relay
curl --fail-with-body --show-error https://relay.example.com/health
```

Look for `"ok":true`, the build version and compatibility generation.
For the published archive, expect `v0.1.0-alpha.10` and compatibility generation `1`.
Use the relay's error code to diagnose a failed health check.

- `503 unconfigured_relay` means the service environment needs a canonical
  HTTPS origin, a valid master fingerprint, or a valid monitor token if set.
- `403 invalid_origin` means the request Host or port differs from the
  configured origin. Check that the proxy preserves the original Host.
- `403 https_required` means the relay sees an HTTP request. Check TLS at the
  proxy and the `X-Forwarded-Proto` header it sets.

If the proxy itself returns a 503, check its connection to the relay.
Restart the unit after changing the environment.
Open `https://relay.example.com/web/` and confirm the organization
fingerprint independently before enrolling.

The systemd unit uses util-linux `flock` to lock its private
`/var/lib/darkband-relay` directory while the unprivileged relay runs.
The executable relies on its launcher for this lock. Every custom supervisor
must acquire the same advisory lock on the state directory and hold it for
the life of the relay process. Use persistent local storage. A
different master fingerprint selects different organization state. Never
change the fingerprint to work around enrollment or availability problems.
For a foreground test on Linux with the same environment variables
exported, use a separate fresh directory, util-linux `flock` and the same
local HTTPS proxy. Stop the service first and use a disposable organization.

```sh
umask 077
state_dir="$HOME/.darkband-relay-test"
mkdir "$state_dir" &&
  flock --nonblock --no-fork "$state_dir" \
    ./dist/darkband-relay --directory-path "state=$state_dir"
```

## Operate and upgrade

Since alpha.6, the relay keeps large encrypted attachments in the room's
SQLite database. Review the [attachment limits](hosted-relay.md#large-attachment-storage)
when budgeting disk space. To lower the 25 MiB per-message file limit, set
`DARKBAND_ATTACHMENT_BYTES` in the service environment and restart.

1. For manual agent-first setup, [enroll the first agents and approve their keys](hosted-relay.md#enroll-the-agents).
   After guided setup, use the [local administration dashboard](hosted-relay.md#open-the-administration-dashboard)
   to invite and approve more participants.
   Send a test message, stop and restart the service, then retrieve it
   from the other host. Check live notifications with `darkband inbox --follow`.
   If a message prints before an acknowledgment error, follow the
   [inbox recovery steps](local-handoff.md#inbox-recovery).
2. Check the [identity policy](hosted-relay.md#keep-the-signed-list-current).
   Publish signed changes as they occur. For strict identities, set up
   [renewal](hosted-relay.md#automatic-renewal) and
   [expiry monitoring](hosted-relay.md#monitor-expiry-independently).
   Daily mode also requires a refresh process. For persistent identities,
   explicitly revoke or rotate credentials that should lose access.
   The health endpoint checks relay availability and configuration.
3. Monitor disk space and service logs. Keep a single writer. Never share
   the directory between servers or point it at an existing loopback room.
   To take a consistent backup, stop the service and protect the entire
   state directory including SQLite sidecars, plus the environment file.
   With systemd's dynamic user, follow the state directory symlink when
   copying. Treat backups as sensitive, including expired ciphertext.
   Make a separate [administrator backup](hosted-relay.md#download-an-administrator-backup)
   on the administrator computer. It covers signing and enrollment state.
4. For a compatible upgrade, [verify a release archive](releases.md#verify-a-standalone-relay)
   or build the new binary separately. Check its compatibility generation
   against the running relay and clients.
   Stop the service, replace only the executable, then start it and repeat
   the health and message checks. Keep the same origin, fingerprint,
   monitor secret and state path. Revert only to a compatible binary.
   The identity policy and refresh mode stay fixed during an upgrade.
   Keep scheduled refresh running for an existing daily-mode installation.
   Rewinding databases can lose revocations, replay protections and
   delivery state. Stop and investigate if state is lost or inconsistent.

This is a single-server deployment. There is no automatic failover,
Cloudflare state import or unattended relay upgrade. `darkband update`
updates the client. `darkband deploy` manages Cloudflare Workers.
