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

Fetch `origin` first. The trusted hook normally checks the cumulative
diff from the merge base with `origin/main`. The terminal shows each
stage's elapsed time and the total. For Node test stages, the runner also
prints up to five of the slowest tests from the local TAP output. These
timings help identify expensive tests and stay on the machine. GitHub receives the suite name in
the description of the required `ci/local-macos` status.

| Suite | When the hook selects it | Checks |
| --- | --- | --- |
| Docs | Eligible Markdown and limited additions to the docs tests | Whitespace, documentation and frozen references |
| Quick | Only eligible test files, optionally with docs | Docs checks, clean install using npm's download cache, type checks and each changed test file |
| Standard | Recognized application files below, optionally with tests or docs | Quick checks plus the relevant integration suites |
| Full | Everything else, including shared delivery, identity, cryptography, relay, dependencies, packaging and CI changes | Entire suite, including packaged binaries |

Quick accepts regular files named `test/<name>.test.ts` or
`test/<name>.test.mjs` and OpenClaw's `plugins/openclaw/test/<name>.test.mjs`
with lowercase letters, digits and hyphens in the name. Changes to CI
scripts, their tests or frozen-reference tests select Full. Each selected file
must run at least one test. When Quick or Standard selects the browser
file, it runs the hosted passkey enrollment scenario and the remaining
browser tests in two isolated groups.

Standard combines the groups below and runs each selected test once.

- `web/app.js`, `web/index.html` and `web/style.css` run browser, web client
  and web server tests. The JavaScript and HTML files also run icon checks.
- The admin, approvals and setup stylesheets run CLI tests for the served
  assets and browser tests that open and interact with those pages.
- `cli/connect-output.ts` runs connection guide and hosted onboarding tests.
- `cli/tasks.ts` runs task coordination and send tests. The shared
  `web/task-format.js` and its declaration also run client delivery and
  browser tests.
- The OpenClaw channel, config, entry, setup and transport modules run
  the plugin tests and send integrations.

Eligible docs are `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, Markdown
under `docs/`, `plugins/openclaw/README.md` and `skills/darkband/SKILL.md`.

For a new documentation check, add a top-level `test('…')` in
`test/docs.test.ts` between existing tests or at the end. The hook compares
blocks starting with `test('` at the beginning of a line. Existing blocks
must stay intact and in order. The one exception is advancing the public
alpha assertion by one release. Editing or removing existing checks
selects Full. All docs and wire-freeze tests still run. Other changed
paths can require a larger suite.

Unknown paths, nonregular or executable files, deleted code or tests,
empty changes and missing or ambiguous bases select Full. Both sides of a
rename count.

### Review follow-ups

On a single branch push to the project's GitHub origin, the hook can use
the previous remote tip for a docs-only or test-only follow-up. It requires
a successful GitHub status report from this clone for that exact tip and
branch, unchanged installed scripts and `origin/main`, and a forward
history without intervening merges. The hook keeps the latest verified
commit and script/base fingerprint per branch under the common Git
directory. The status says `docs-incremental` or `quick-incremental`.
Without that evidence, or for any application changes, it checks the
cumulative diff. Manual verification always uses the cumulative diff
unless Full is required or requested.

The full suite includes TypeScript checks, Node and Python tests, headless
Chromium, the demo, SDK interoperability, local and hosted relay tests,
a Worker build, dry run and startup check, the standalone CLI build,
isolated self-test and packaged CLI tests. Allow several minutes per
branch. After the unit group passes, the local relay group runs up to
three test files at a time alongside the two browser groups. One browser
group runs the hosted passkey enrollment scenario and the other runs the
remaining browser tests. Once both browser groups pass, the three hosted
CLI groups start in parallel while any remaining local relay tests finish.
Each group gets its own home and temporary directory. Packaging starts
only after all source groups pass. The Worker runs locally. No Cloudflare
deployment is needed.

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
edits, other clones, or clients that skip Git hooks. Branch deletions and
non-release tags skip the suite.
Pushing a version tag starting with `v` and a digit checks the tagged
commit, including for annotated tags. The hook runs Full unless this clone
already reported a full check for that exact commit on `main` with the
same installed scripts and base. Tag checks do not post a new status.
The Tests and [release](releases.md) workflows are manual and may incur
GitHub charges. Leave Tests disabled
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

Verification on `main` always runs Full. To force that coverage on any
published branch, use `"$helper" verify-full origin "$branch" "$sha"`.
Before tagging a release, verify the reviewed `main` commit this way.

If the suite passed but reporting failed, check GitHub authentication
and retry with `"$helper" report origin "$branch" "$sha"`. This requires
a saved success for that branch and commit and a matching tip on GitHub.
It consumes the saved result on success.
