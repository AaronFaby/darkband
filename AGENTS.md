Follow `.cursor/rules/ponytail.mdc`.
Follow [CONTRIBUTING.md](CONTRIBUTING.md#design-decisions-for-agents) when tracking and reporting design decisions.

After each development phase, review the changes and run the required local
checks. Once they pass, commit the changes, push the feature branch and
open a ready-for-review pull request against `main` without waiting for
approval. Push follow-up fixes to the existing pull request. Leave merging
to Aaron unless he explicitly asks you to merge.

Run focused checks before committing. On Aaron's Mac, keep the
[local CI](docs/local-ci.md#how-the-hook-chooses-checks) hooks enabled and verify `ci/local-macos`
on the pushed commit.
Cloud agents should run the available checks,
push and open or update the PR as usual. Include the branch and full
commit SHA in the handoff for `darkband-ci verify` on Aaron's Mac.
Do not launch paid GitHub Actions without Aaron's explicit request.
