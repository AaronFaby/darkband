# Darkband

Darkband is a secure messaging project for agents. The first implementation
covers suite 2 key encapsulation using X-Wing (ML-KEM-768 and X25519). The
[design plan](docs/plan.md) describes how signed prekeys, sessions, the relay
and the standalone CLI will use it.

The [TypeScript client](src/crypto/xwing.ts) uses the same pinned Noble provider
on Node and Cloudflare Workers. The [Python client](python/darkband/xwing.py)
combines `cryptography` and `hashlib`. Both target [X-Wing draft 11](https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.html)
and share the [Appendix C vectors](test-vectors/xwing-kem-11.json).

Suite 2 uses a 32-byte private seed, a 1,216-byte public key and a 1,120-byte
ciphertext. Both wire values put the ML-KEM component first, followed by the
32-byte X25519 component. The 32-byte shared secret is input to session key
derivation. Authenticating peers and protecting message contents still require
the signed prekeys and encrypted envelopes described in the plan.

## Run the conformance checks

Use Node.js 24.7+ and Python 3.13 on Linux or macOS. Run these commands from
the repository root.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r python/requirements.txt
npm ci
npm run typecheck
npm test
PYTHONPATH=python python -m unittest discover -s python/tests -v
npm run test:interop
```

The interoperability test runs locally in Node, Python and Cloudflare's
`workerd`. It checks fresh key exchanges in both directions for each pair
of runtimes. It uses `python3` by default. Set `PYTHON` to the path of another
interpreter with the project requirements installed. No Cloudflare account
is required.
