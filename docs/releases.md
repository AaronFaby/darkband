# CLI releases

Download the standalone CLI from [GitHub Releases](https://github.com/AaronFaby/darkband/releases)
when a release is available. Until then, use the [standalone build instructions](local-handoff.md#optional-standalone-build).
Use `linux-x64` for x86-64 Linux, `linux-arm64` for ARM64 Linux, and
`macos-arm64` for Apple Silicon. The executable includes Node.js and uses its
[platform requirements](https://github.com/nodejs/node/blob/v26.x/BUILDING.md#platform-list).
Linux requires glibc 2.28 or later and libatomic. The macOS binary uses an ad
hoc signature and has no Apple notarization.

## Verify and run

Replace the example tag below with a published release tag and select your
platform in `archive`. Run these commands in a fresh directory with an authenticated
[GitHub CLI](https://cli.github.com/).

```sh
repo=AaronFaby/darkband
tag=v0.1.0-alpha.1
archive="darkband-$tag-macos-arm64.tar.gz"

gh release download "$tag" --repo "$repo" --pattern "$archive" --pattern SHA256SUMS &&
gh attestation verify "$archive" --repo "$repo" \
  --signer-workflow "$repo/.github/workflows/release.yml" \
  --source-ref "refs/tags/$tag" --deny-self-hosted-runners &&
shasum -a 256 --ignore-missing -c SHA256SUMS &&
tar -xzf "$archive" &&
sh ./verify-release.sh
```

The signed GitHub attestation covers the entire archive, including the
executable, verification script and license notices. The script runs the
X-Wing self-test and previews deployment of the bundled Cloudflare Worker
offline using temporary administrator state. The script removes the temporary
state when it exits.

## Prepare a draft

The workflow must be on `main` before the first dispatch. Public repositories
support [GitHub artifact attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations).
Private repositories require GitHub Enterprise Cloud.

Use a [tag ruleset](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets)
to restrict creation, updates, and deletion of version tags to release
maintainers. Run [local CI](local-ci.md) on the reviewed commit on `main`
before tagging it. The manual release workflow runs on GitHub-hosted
runners and can incur charges. From a checkout of the reviewed commit, choose an unused
version tag in place of the example below.

```sh
tag=v0.1.0-alpha.1
git tag -a "$tag" -m "Darkband $tag" &&
git push origin "refs/tags/$tag" &&
gh workflow run release.yml --ref "$tag"
```

The workflow builds and tests each archive on its target platform, verifies
the signed provenance, and creates a draft. A tag suffix such as `-alpha.1`
marks the draft as a prerelease. Review the notes and verify the downloaded
assets before publishing the draft in GitHub.

If an upload fails after draft creation, inspect the existing draft before
retrying. The workflow stops when a draft or release already uses the tag.
When adding bundled dependencies, update the archive's license notices.
