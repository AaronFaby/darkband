# Local CI on macOS

Push a branch with `git push` from a configured clone. Git runs the
checks before sending the branch. Each distinct outgoing branch tip
gets its own temporary checkout from `git archive`, home directory and
test state. Uncommitted edits stay out of the run. A failing command
blocks the push and prints its output in the terminal. Fix the problem,
commit the fix and push again.

After a successful push to `origin`, the local tracking ref changes.
The installed hook checks that GitHub has the same branch tip and posts
`ci/local-macos` to that commit in `AaronFaby/darkband`. The PR shows
the result even when it was opened after the push. Only the status and
a short description go to GitHub. A failed pre-push run has no new
remote commit to annotate.

## How the hook chooses checks

Both `git push` and [verification of a published commit](#verify-a-published-commit-or-retry-reporting)
compare the commit with its merge base against the local `origin/main`.
Fetch `origin` before checking a branch. The hook checks the cumulative
diff, so a docs commit on top of a code change still gets full CI.
The required GitHub status stays `ci/local-macos`. Its description
identifies the suite that passed, including on a reporting retry.

**Docs** runs `git diff --check`, then executes `test/docs.test.ts` and
`test/wire-freeze.test.ts` separately with Node 24 without installing
dependencies. Each file must report at least one test.
Every changed path must be a regular, non-executable file
in this list, including both sides of a rename.

- `README.md`, `CONTRIBUTING.md` or `SECURITY.md` at the repository root
- Markdown files ending in `.md` under `docs/`
- `plugins/openclaw/README.md` or `skills/darkband/SKILL.md`

**Full** runs for all other changes, including test files, CI scripts, dependencies,
images and mixed branches. Missing or ambiguous merge bases and empty
diffs also select full CI. A failed docs check blocks the push.

The full suite includes TypeScript checks, Node and Python tests, headless
Chromium, the demo, SDK interoperability, local and hosted relay tests,
a Worker build, dry run and startup check, the standalone CLI build,
isolated self-test and packaged CLI tests. Allow several minutes per
branch. The unit and browser checks finish before the CLI groups run in
parallel to reduce timeouts under load. Each group gets its own home and temporary
directory. Packaging starts after all source groups finish. The Worker
runs locally. No Cloudflare deployment is needed.

## Scope

Use this only for **trusted commits**. A push runs the commit's code
and dependencies with the local user's privileges. The temporary
directory and filtered environment keep routine tests separate from
the checkout but provide no security sandbox. Review changes to the
runner and hooks before installing them. Fetching a PR never starts
the suite.

The check covers the outgoing commit on this Mac. Linux builds and
the proposed merge result are separate checks. The hooks apply to one
clone and its linked worktrees. They cannot enforce checks on GitHub
edits, other clones, or clients that skip Git hooks. Tag pushes and
branch deletions skip the suite. The Tests and [release](releases.md)
workflows are manual and may incur GitHub charges. Leave Tests disabled
unless you explicitly want to run the hosted matrix.

Cloud agents can push and open PRs after running the checks available
to them. Before merging, review the changes and [verify the published
commit](#verify-a-published-commit-or-retry-reporting) on the trusted Mac.
The protected `main` branch in `AaronFaby/darkband` requires a pull
request and a passing `ci/local-macos` status.

### Cloud agent setup

`npm test` runs ShellCheck on the CI scripts. The manual Tests workflow
and [Cursor configuration](../.cursor/environment.json) provision it on
Ubuntu. For a [saved Cursor environment](https://docs.grok.com/build/agents-window/cloud-agent/configuration-in-code),
select this repository's `.cursor/environment.json` or add
`sudo apt-get update && sudo apt-get install -y shellcheck` to the
environment's setup. Use Node.js 24.7+ and run `npm ci` before testing.

## Install or update

Use an Apple Silicon Mac with Git 2.31+, ShellCheck, GitHub CLI
authenticated for commit statuses, OpenSSL with `-addext`, Python 3.13
and official Node.js 24 and 26 distributions. The hooks use
`reference-transaction` and the [Git 2.31 option `--path-format=absolute`](https://raw.githubusercontent.com/git/git/master/Documentation/RelNotes/2.31.0.adoc).
The examples use `uv` for Python. From a trusted
checkout, set `NODE24` and `NODE26` to the absolute directories of
the extracted macOS arm64 Node releases, each containing `bin/node`.
Use a standalone Node 26 build with its bundled npm for packaging.

```sh
ci_home="$(git rev-parse --path-format=absolute --git-common-dir)/darkband-ci"
mkdir -p "$ci_home"
ln -s "${NODE24:?set NODE24}" "$ci_home/node24"
ln -s "${NODE26:?set NODE26}" "$ci_home/node26"
uv venv --python 3.13 "$ci_home/python"
uv pip install --python "$ci_home/python/bin/python" -r python/requirements.txt
export PATH="$ci_home/node24/bin:$ci_home/node26/bin:$PATH"
npm ci
./node_modules/.bin/playwright-core install chromium --only-shell
gh auth status --hostname github.com
bash scripts/install-local-ci.sh
```

For additional coverage of Safari’s request handling, run
`./node_modules/.bin/playwright-core install webkit` after `npm ci`.
On supported Linux distributions, install the browser’s system
dependencies with `./node_modules/.bin/playwright-core install-deps webkit`.
The browser suite automatically tests opening and locking the local
dashboard in WebKit. It skips that subtest when WebKit is absent or
cannot start because Linux libraries are missing. The Chromium checks
still run in either case.

The installer copies the reviewed scripts into the common Git directory.
It refuses to replace unrelated hooks or override `core.hooksPath`.
Rerun the installer after reviewing changes to `scripts/ci-hooks/` or
`scripts/local-ci.sh`. Refresh the Python packages or Chromium when
their pinned versions change.

## Verify a published commit or retry reporting

For an existing trusted PR branch or a release candidate on `main`,
confirm the exact commit before running the suite. For example, with
the published branch checked out at its current tip, run

```sh
helper="$(git rev-parse --path-format=absolute --git-common-dir)/hooks/darkband-ci"
branch=$(git branch --show-current)
sha=$(git rev-parse HEAD)
"$helper" verify origin "$branch" "$sha"
```

If the suite passed but reporting failed, check GitHub authentication
and retry with `"$helper" report origin "$branch" "$sha"`. This requires
a saved success for that branch and commit and a matching tip on GitHub.
It consumes the saved result on success.
