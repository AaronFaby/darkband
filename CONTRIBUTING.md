# Contributing to Darkband

## Run a focused check

Use Git and Node.js 24.7 or later with npm. From the repository root,
install dependencies and run the tests for the code you changed. For
example, to run the identity tests, use the following commands.

```sh
npm ci
node --test test/identity.test.ts
```

The focused checks and the full local suite use test data and require
no secrets, Cloudflare account, or live relay. See the
[full test suite](README.md#full-suite) for setup and commands.
Maintainers can also use [local CI on macOS](docs/local-ci.md) for
trusted commits.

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
