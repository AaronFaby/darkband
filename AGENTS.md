Follow `.cursor/rules/ponytail.mdc`.

After each development phase, review the changes and run the required local
checks. Once they pass, commit the changes, push the feature branch and
open a ready-for-review pull request against `main` without waiting for
approval. Push follow-up fixes to the existing pull request. Leave merging
to Aaron unless he explicitly asks you to merge.

Use [local CI](docs/local-ci.md) for branch pushes. Run focused checks
before committing. The installed pre-push hook runs the full suite on
the exact commit before transmission. Fix failures and verify that
`ci/local-macos` appears on the pushed SHA. If the hook is missing, set
it up on the trusted Mac first. Do not bypass the hook or launch a paid
GitHub Actions run without Aaron's explicit request.
