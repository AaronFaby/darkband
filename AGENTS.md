Follow `.cursor/rules/ponytail.mdc`.

After each development phase, review the changes and run the required local
checks. Once they pass, commit the changes, push the feature branch and
open a ready-for-review pull request against `main` without waiting for
approval. Push follow-up fixes to the existing pull request. Leave merging
to Aaron unless he explicitly asks you to merge.

Run focused checks before committing. On Aaron's Mac, keep the
[local CI](docs/local-ci.md) hooks enabled and verify `ci/local-macos`
on the pushed commit. The hook selects docs or full checks from the
[whole branch diff](docs/local-ci.md#how-the-hook-chooses-checks).
Use the normal push path for documentation changes too.
Cloud agents should run the available checks,
push and open or update the PR as usual. Include the branch and full
commit SHA in the handoff for `darkband-ci verify` on Aaron's Mac.
Do not launch paid GitHub Actions without Aaron's explicit request.
