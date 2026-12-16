#!/bin/bash
set -euo pipefail

fail() {
  printf 'Darkband local CI: %s\n' "$*" >&2
  exit 1
}

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
[[ $# == 0 ]] || fail "Usage: bash scripts/install-local-ci.sh"

if hooks_path=$(git config --get-all core.hooksPath); then
  fail "core.hooksPath is set ($hooks_path). Review that configuration before installing."
else
  [[ $? == 1 ]] || fail "Could not read core.hooksPath."
fi

common_dir=$(git rev-parse --path-format=absolute --git-common-dir)
hooks_dir="$common_dir/hooks"
ci_home="$common_dir/darkband-ci"
marker='# darkband local CI'
sources=(scripts/local-ci.sh scripts/ci-hooks/darkband-ci scripts/ci-hooks/reference-transaction scripts/ci-hooks/pre-push)
destinations=("$ci_home/local-ci.sh" "$hooks_dir/darkband-ci" "$hooks_dir/reference-transaction" "$hooks_dir/pre-push")

for directory in "$hooks_dir" "$ci_home"; do
  [[ ! -L "$directory" ]] || fail "Refusing to install into a symlink: $directory"
done

for index in "${!sources[@]}"; do
  source_file=${sources[$index]}
  destination=${destinations[$index]}
  [[ -f "$source_file" && $(sed -n '2p' "$source_file") == "$marker" ]] ||
    fail "Missing local CI script or ownership marker: $source_file"
  /bin/bash -n "$source_file"
  if [[ -e "$destination" || -L "$destination" ]]; then
    [[ ! -L "$destination" && -f "$destination" && $(sed -n '2p' "$destination") == "$marker" ]] ||
      fail "Refusing to replace existing file: $destination"
  fi
done

node24="$ci_home/node24/bin/node"
node26="$ci_home/node26/bin/node"
npm26="$ci_home/node26/bin/npm"
python="$ci_home/python/bin/python"
command -v gh >/dev/null || fail "Install the GitHub CLI (gh) and put it on PATH."
command -v shellcheck >/dev/null || fail "Install ShellCheck and put it on PATH."
[[ -x "$node24" && $("$node24" --version) == v24.* ]] ||
  fail "Provision Node 24 in $ci_home/node24."
if ! [[ -x "$node26" && -x "$npm26" ]] ||
  ! "$node26" -e 'process.exit(Number(process.versions.node.split(".")[0] !== "26" || process.config.variables.node_shared))' ||
  ! PATH="$ci_home/node26/bin:$PATH" "$npm26" --version >/dev/null; then
  fail "Provision an official Node 26 distribution with its bundled npm in $ci_home/node26."
fi
if ! [[ -x "$python" && $("$python" --version) == 'Python 3.13.'* ]] ||
  ! "$python" -I -c 'import cryptography'; then
  fail "Provision Python 3.13 in $ci_home/python and install python/requirements.txt."
fi

export PLAYWRIGHT_BROWSERS_PATH="${PLAYWRIGHT_BROWSERS_PATH:-$HOME/Library/Caches/ms-playwright}"
[[ "$PLAYWRIGHT_BROWSERS_PATH" == /* ]] ||
  fail "Set PLAYWRIGHT_BROWSERS_PATH to an absolute cache path."
"$node24" --input-type=module -e '
  import { chromium } from "playwright-core";
  const browser = await chromium.launch({ chromiumSandbox: process.platform === "darwin", timeout: 10000 });
  await browser.close();
' || fail "Run npm ci, then ./node_modules/.bin/playwright-core install chromium --only-shell."

mkdir -p -- "$hooks_dir"
for index in "${!sources[@]}"; do
  install -m 755 "${sources[$index]}" "${destinations[$index]}"
done
printf 'Darkband local CI installed in %s\n' "$hooks_dir"
