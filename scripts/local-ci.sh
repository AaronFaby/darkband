#!/bin/bash
# darkband local CI
set -euo pipefail

fail() {
  printf 'Darkband CI: %s\n' "$*" >&2
  exit 1
}

case ${DARKBAND_CI_HOME:-} in
  /*) ;;
  *) fail 'DARKBAND_CI_HOME must be an absolute path' ;;
esac
node24="$DARKBAND_CI_HOME/node24/bin"
node26="$DARKBAND_CI_HOME/node26/bin"
npm="$node26/npm"
export PYTHON="$DARKBAND_CI_HOME/python/bin/python"
export PATH="$node24:$node26:$PATH" CI=true
unset DARKBAND_BIN DARKBAND_WORKER_BUNDLE
[[ $("$node24/node" -p 'process.versions.node.split(".")[0]') == 24 ]] || fail 'Node.js 24 is required'

require_tests() {
  awk '{ print } /^# tests / { count = $3 } END { exit !(count > 0) }' ||
    fail "$1 ran no tests"
}

suite=${1:-full}
if [[ $# -gt 0 ]]; then shift; fi
case $suite in
  docs|full) [[ $# -eq 0 ]] || fail "$suite does not take test paths" ;;
  quick|standard)
    [[ $# -gt 0 ]] || fail "$suite requires test paths"
    for file; do
      [[ $file =~ ^test/[a-zA-Z0-9_-]+\.test\.(ts|mjs)$ ||
         $file =~ ^plugins/openclaw/test/[a-zA-Z0-9_-]+\.test\.mjs$ ]] ||
        fail "Invalid test path: $file"
    done
    ;;
  *) fail "Unknown suite: $suite" ;;
esac

logs=$(mktemp -d "${TMPDIR:-/tmp}/ci.XXXXXX")
trap 'rm -rf "$logs"; printf "Darkband CI: %s finished in %ss\n" "$suite" "$SECONDS"' EXIT

run_check() {
  local label=$1 status=0 check_started=$SECONDS log
  shift
  log="$logs/${label//\//_}.log"
  printf 'Darkband CI: %s started\n' "$label"
  "$@" >"$log" 2>&1 || status=$?
  if [[ $status -ne 0 ]]; then
    printf 'Darkband CI: %s failed (%s) in %ss\n' "$label" "$status" "$((SECONDS - check_started))" >&2
    cat "$log" >&2
  else
    printf 'Darkband CI: %s passed in %ss\n' "$label" "$((SECONDS - check_started))"
  fi
  return "$status"
}

run_source_check() (
  local worker=$1
  shift
  # Keep paths short for macOS Unix sockets.
  export HOME="$logs/h$worker" TMPDIR="$logs/t$worker"
  mkdir "$HOME" "$TMPDIR" || return
  "$@"
)

test_file() {
  # Direct execution avoids Node counting a file with no tests as one passing test.
  "$node24/node" --test-reporter=tap "$1" | require_tests "$1"
}

run_test_files() {
  local worker=1 seen=' ' file
  for file; do
    if [[ $seen == *" $file "* ]]; then continue; fi
    seen+="$file "
    run_source_check "$worker" run_check "$file" test_file "$file"
    worker=$((worker + 1))
  done
}

if [[ $suite == docs ]]; then
  run_test_files test/docs.test.ts test/wire-freeze.test.ts
  printf 'Darkband CI: documentation checks passed\n'
  exit 0
fi

[[ $("$node26/node" -p 'process.versions.node.split(".")[0]') == 26 ]] || fail 'Node.js 26 is required'

if [[ $suite == quick || $suite == standard ]]; then
  run_check install "$npm" ci --prefer-offline --no-audit --no-fund
  run_source_check 0 run_check typecheck "$npm" run typecheck
  run_test_files "$@" test/docs.test.ts test/wire-freeze.test.ts
  printf 'Darkband CI: %s checks passed\n' "$suite"
  exit 0
fi

"$PYTHON" -I - <<'PY'
import sys
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

if sys.version_info[:2] != (3, 13):
    sys.exit("Darkband CI requires Python 3.13")
for line in Path("python/requirements.txt").read_text().splitlines():
    requirement = line.partition("#")[0].strip()
    if not requirement:
        continue
    package, separator, pin = requirement.partition("==")
    if not (package and separator and pin):
        sys.exit(f"Darkband CI expected an exact Python dependency pin: {requirement}")
    try:
        installed = version(package)
    except PackageNotFoundError:
        sys.exit(f"Darkband CI requires {requirement}")
    if installed != pin:
        sys.exit(f"Darkband CI requires {requirement}, found {package}=={installed}")
PY

test_shard() {
  local label=$1
  shift
  node --test --test-reporter=tap "$@" | require_tests "$label"
}

unit_checks() {
  run_check typecheck "$npm" run typecheck &&
    run_check unit "$npm" test &&
    run_check browser "$npm" run test:web &&
    run_check demo "$npm" run demo &&
    PYTHONPATH=python run_check python "$PYTHON" -m unittest discover -s python/tests -v &&
    run_check interop "$npm" run test:interop
}

packaged_build() (
  export DARKBAND_MASTER_SHA256=0000000000000000000000000000000000000000000000000000000000000000
  local isolated="$logs/self-test"
  ./node_modules/.bin/vite build --configLoader native --sourcemap false --minify oxc &&
    ./node_modules/.bin/cf deploy --prebuilt --dry-run &&
    ./node_modules/.bin/cf workers check --prebuilt --outfile "$logs/darkband-worker-startup.cpuprofile" &&
    "$npm" run build:cli &&
    mkdir "$isolated" &&
    cp dist/darkband "$isolated/" &&
    cd "$isolated" &&
    PATH="$isolated" NODE_PATH='' NODE_OPTIONS='' HOME="$isolated" XDG_STATE_HOME="$isolated" ./darkband self-test
)

run_check install "$npm" ci --prefer-offline --no-audit --no-fund

# ci-workflow.test.ts checks that these patterns cover the hosted CLI cases exactly once.
patterns=()
while IFS= read -r pattern; do patterns+=("$pattern"); done < <(awk '
  /^  local:$/ { local_job = 1; next }
  local_job && /^  [a-z-]+:$/ { exit }
  local_job && /^ +pattern: / { sub(/^ +pattern: /, ""); print }
' .github/workflows/test.yml)
[[ ${#patterns[@]} -eq 3 ]] || fail 'Expected three hosted CLI shards in .github/workflows/test.yml'

hosted_cli=test/hosted-cli.test.mjs
local_files=(test/relay.test.mjs test/cli.test.mjs test/send.test.mjs)
for file in test/hosted-*.test.mjs; do
  if [[ $file != "$hosted_cli" ]]; then local_files+=("$file"); fi
done

# Bound file concurrency while running the local and hosted CLI shards together.
run_source_check 0 unit_checks
run_source_check 1 run_check local test_shard local --test-concurrency=3 "${local_files[@]}" &
workers=("$!")
for i in "${!patterns[@]}"; do
  run_source_check "$((i + 2))" run_check "hosted-cli-$i" test_shard "hosted-cli-$i" --test-name-pattern="${patterns[$i]}" "$hosted_cli" &
  workers+=("$!")
done

status=0
# Packaged CLI previews have a short deadline and can time out under source test load.
for pid in "${workers[@]}"; do wait "$pid" || status=1; done
[[ $status -eq 0 ]] || fail 'One or more source checks failed'
export PATH="$node26:$PATH" CF_SEND_TELEMETRY=false
run_check packaged-build packaged_build
export DARKBAND_BIN="$PWD/dist/darkband"
export DARKBAND_WORKER_BUNDLE="$PWD/.cloudflare/output/v1/workers/default/bundle/index.js"
run_check packaged-cli test_shard packaged-cli test/cli.test.mjs "$hosted_cli" test/hosted-connect.test.mjs test/cli-interop.test.mjs
printf 'Darkband CI: all checks passed\n'
