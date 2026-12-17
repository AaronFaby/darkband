#!/bin/sh
set -eu
umask 077

binary="$(pwd -P)/darkband"
workspace=$(mktemp -d "${TMPDIR:-/tmp}/darkband-verify.XXXXXXXX")
trap 'rm -rf "$workspace"' 0
trap 'exit 1' HUP INT TERM
cd "$workspace"
workspace=$(pwd -P)

run_cli() {
  env -i PATH="$workspace" HOME="$workspace" XDG_STATE_HOME="$workspace" "$binary" "$@" </dev/null
}

fail() {
  printf '%s\n' "$1" >&2
  exit 1
}

run_cli self-test

worker=darkband-ci
relay="https://$worker.example-team.workers.dev"
run_cli init --remote --state-dir admin --relay "$relay" --out invites >init.log 2>&1 ||
  fail 'Could not initialize temporary hosted administrator state.'
pin=$(sed -n 's/^Organization master key SHA-256 //p' init.log)
if [ "${#pin}" -ne 64 ] || ! printf '%s\n' "$pin" | grep -Eq '^[0-9a-f]{64}$'; then
  fail 'Initialization did not report a valid master fingerprint.'
fi

run_cli deploy --state-dir admin >preview.out 2>preview.err ||
  fail 'The bundled Cloudflare Worker could not produce an offline deployment preview.'
awk -v pin="$pin" 'index($0, pin) { exit 1 }' preview.out preview.err ||
  fail 'The deployment preview exposed the master fingerprint.'
if ! grep -Fxq -e "Preview for $relay" preview.out ||
  ! grep -Fxq -e "Worker $worker uses a SQLite Durable Object and bindings ROOMS, DARKBAND_MASTER_SHA256, DARKBAND_WORKER_VERSION." preview.out ||
  ! grep -Eq '^Worker module SHA-256: [0-9a-f]{64}$' preview.out ||
  ! grep -Fq -e '--apply' preview.out; then
  fail 'The deployment preview did not report the expected Worker, bindings, module digest and --apply guidance.'
fi

printf '%s\n' 'Bundled Cloudflare Worker deployment preview passed.'
