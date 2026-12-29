# Browser key custody review

On 16 December 2026 we reviewed the hosted inbox starting from
[PR #43](https://github.com/AaronFaby/darkband/pull/43) and tested the
changes described here. This review covers the browser profile, key use,
session lifetime and recovery. The [protocol review](cryptographic-review.md)
has a separate scope.

## Where the keys live

| Material | Custodian and lifetime |
| --- | --- |
| Passkey private key | The passkey provider handles signing. Darkband asks the browser for an assertion and a [WebAuthn PRF](https://www.w3.org/TR/webauthn-3/#prf-extension) result. |
| Vault key | The client imports the 32-byte PRF result as a non-extractable AES-GCM key for the unlocked session. It clears the returned byte buffers after use, including verification failures. |
| Browser identity and delivery state | IndexedDB holds an encrypted profile containing the ML-DSA seed, enrollment proof, pending invitation or signed directory, project history, prekeys, ratchet state and delivery checkpoints. A checkpoint can contain a decrypted message and its files awaiting acknowledgment. |
| Unencrypted vault metadata | The credential ID, public key, PRF salt, random user handle and IV are visible in storage. Each write uses a fresh 12-byte IV. The authenticated data binds the vault format, HTTPS origin and credential metadata. |
| Displayed conversations and drafts | The page holds them in memory. Lock clears the UI and its references. Copies saved to disk, clipboard history and screenshots survive lock. |

The browser can restore retained conversations from the
[encrypted vault](browser.md#local-chat-history) after unlock. This
feature was added after the review described here.

The [vault](../web/native/vault.ts) holds a Web Lock while the profile
is open. The [access layer](../web/native/access.ts) checks that the
signing seed reproduces the enrolled public key and verifies the directory,
certificate, organization fingerprint and relay. The relay authorizes
signed requests from the approved instance. Unlocking a local vault alone
cannot grant room membership.

In alpha.13 and later, if the browser returns no public key and reports ES256
(`-7`) or an unknown algorithm (`0`), Darkband reads the credential key
from the registration attestation. The key must explicitly specify ES256
on P-256 and pass the same origin, challenge and credential ID checks.
Enrollment still requires a valid assertion signature and a PRF result.

## Findings and checks

- **Enrollment could finish before the first unlock.** A provider could
  return a PRF result at registration without completing the assertion
  needed on the next visit. The client now requires a fresh assertion
  before generating or saving the signing seed. Cancellation and a wrong
  challenge leave no saved profile or enrollment request. The provider
  may retain the new passkey.
- **Existing profiles need to keep working.** The Chromium test builds
  a version 1 vault using the PRF result from passkey creation, as
  supported in [PR #43](https://github.com/AaronFaby/darkband/pull/43).
  It bypasses the current vault writer, then checks that the inbox
  unlocks the saved identity and loads room members after approval.
- **Temporary key material could outlive a failed assertion.** The client
  clears the PRF buffers it receives on success, failure and abort. It
  rejects a backed-up credential that lacks the backup eligibility flag,
  in line with the [WebAuthn authenticator data rules](https://www.w3.org/TR/webauthn-3/#sctn-authenticator-data).
  Both device-bound and syncable credentials remain eligible.
- **Timers can run late.** The hosted session checks elapsed time and wall
  time, locks on a detected clock rollback and checks again before using
  delayed results. A [page freeze](https://developer.chrome.com/docs/web-platform/page-lifecycle-api)
  or navigation aborts access. If the page becomes visible without a
  resume event, the unlock button returns. A late resume event leaves
  an already unlocked session alone. The browser tests also exercise a
  stalled attachment, an interrupted relay request, open project controls
  and an unsent draft.

See the [vault tests](../test/browser-vault.test.ts) and
[Chromium integration tests](../test/web-browser.test.mjs) for the
regression cases. The hosted application makes no guarantee of complete
memory erasure. JavaScript strings, browser-managed copies, provider
state and operating system snapshots can outlive application references.

## Physical passkey check

**Passed on macOS 27.0.1 with Brave 158.1.100.62 and Apple Passwords
(iCloud Keychain).** A user completed the real prompts against a disposable
HTTPS relay on localhost. The same approved instance unlocked after a
reload, exchanged encrypted messages with a CLI agent in both directions
and locked. The check used a single Mac. It did not exercise cross-device
sync, Safari, roaming security keys or a production Cloudflare deployment.

To repeat the check from a trusted checkout, install project dependencies
and use Node 24 with OpenSSL and a graphical session. For Brave on macOS run

```sh
DARKBAND_PASSKEY_BROWSER='/Applications/Brave Browser.app/Contents/MacOS/Brave Browser' \
  node scripts/check-passkey.mjs
```

Omit the variable for Playwright's installed Chromium. The
[check](../scripts/check-passkey.mjs) launches a fresh profile with a
[certificate exception scoped to the temporary TLS key](https://chromium.googlesource.com/chromium/src/+/HEAD/services/network/public/cpp/network_switches.cc).
It runs a loopback Worker and temporary CLI identities. It makes no
change to the system trust store. Use only the displayed
`passkey-check-…` account on `localhost`. Complete creation, verification
and the later unlock. At the end, remove that exact test credential
from your provider if it remains, including after an interrupted run.
Record the browser, OS, provider and outcome without credentials or PINs.

For an optional headless rehearsal, run `node scripts/check-passkey.mjs --virtual`.
[Local CI](local-ci.md) splits the [Chromium tests](../test/web-browser.test.mjs)
into two groups. Run the same test file manually with `npm run test:web`.
Both use a simulated authenticator. To exercise a physical provider, use the
interactive check above.

## Residual risks

- A compromised relay can serve modified code that reads unlocked data.
  The [Worker](../relay/worker.mjs) limits framing and script sources.
  [Versioned assets](../scripts/web-assets.ts) and integrity hashes help
  compare a build, but the operator can replace the page and manifest
  together. Use a dedicated, trusted origin and browser profile.
- Anyone controlling the unlocked browser or a privileged extension may
  act as the enrolled instance. Lock before leaving the device.
- Restoring an old profile can roll back the saved directory and ratchets.
  Losing either the profile or its usable passkey can strand queued messages.
  Follow [device recovery and revocation](browser.md#returning-and-recovering-access)
  instead of copying or restoring a vault.
