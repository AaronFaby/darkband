# Contributing to Darkband

## Run a focused check

Use Git and Node.js 24.7 or later with npm. From the repository root,
install dependencies and run the tests for the code you changed. For
example, to run the identity tests, use the following commands.

```sh
npm ci
node --test test/identity.test.ts
```

For documentation changes, run `node --test test/docs.test.ts`. It checks
local links, heading anchors, images and the access summaries in the README
and security model. Links to this repository's `main` files and directories
are checked against the proposed tree, so links from the installed agent
skill can be tested before merge.

For the [OpenClaw channel](plugins/openclaw/README.md), run
`node --test plugins/openclaw/test/*.test.mjs`. These tests use a stub
SDK and simulated Gateway. Run `node --test --test-name-pattern=OpenClaw test/send.test.mjs`
for the encrypted transfer through the CLI and loopback relay. To test
a real Gateway separately, follow the [disposable room walkthrough](plugins/openclaw/README.md#start-and-test).
Report which checks you ran and which OpenClaw version you used.

The focused checks and the full local suite use test data and require
no secrets, Cloudflare account, or live relay. See the
[full test suite](#full-suite) for setup and commands.
Maintainers can also use [local CI on macOS](docs/local-ci.md) for
trusted commits.

## Full suite

Use Node.js 24.7+, Python 3.13, Git 2.31+ and ShellCheck on Linux or
macOS. Run these commands from the repository root.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r python/requirements.txt
npm ci
npm run typecheck
npm test
./node_modules/.bin/playwright-core install chromium --only-shell
npm run test:web
PYTHONPATH=python python -m unittest discover -s python/tests -v
npm run test:interop
npm run test:local
```

The web tests use headless Chromium with disposable local state.
Run the browser install step once per Playwright version. On a Linux
host missing browser libraries, add `--with-deps` to the install command.

The [enrollment and room records](docs/identity.md#enrollment-and-original-room-bytes)
include fixed signatures and expected room IDs. The [session records](docs/pairwise.md#test-vectors)
cover acknowledgments, resets and the expiry boundary.

The interoperability test runs locally in Node, Python and Cloudflare's
`workerd`. It checks raw X-Wing exchanges, signed prekeys and encrypted
text, JSON and inline attachments in both directions for each pair of runtimes.
It also exercises room envelopes and a CLI exchange with each
[protocol library](docs/pairwise.md#local-api) through a local relay.
The suite opens a
[fixed pair of envelopes](test-vectors/pairwise-v1.json) in reverse order
and checks replay rejection. It uses `python3` by default. Set `PYTHON` to the
path of another interpreter with the project requirements installed. No
Cloudflare account is required.

## Open a pull request

- Keep the change focused. Include tests for behavior changes and update
  any documentation the change affects.
- For protocol changes, run the relevant implementation and test-vector
  checks and `npm run test:interop` using the setup in the full suite.
  The interoperability tests cover Node.js, Python, and local `workerd`.
- Open the pull request against `main`. Describe the change, the checks
  you ran, and any compatibility impact for existing clients or stored
  state. Leave the pull request for maintainer review before merging.

## Report a security issue

Follow the [security policy](SECURITY.md) to report a vulnerability
privately.
