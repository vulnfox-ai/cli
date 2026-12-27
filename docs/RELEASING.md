# Releasing the CLI

A release is started **by hand, by the owner, from `main`, on the exact commit that CI tested**.
Tags do not trigger anything: `.github/workflows/release.yml` only has `workflow_dispatch`.

## Flow

```mermaid
flowchart LR
  A[PR merged into main<br/>required checks green] --> B[Owner runs release<br/>version, sha, publish=false]
  B --> C[verify: release_guard.sh]
  C --> D[build: tests + 6 archives<br/>no token, no publish]
  D --> E[artifact, 3 days]
  E --> F[Owner runs again<br/>publish=true]
  F --> G[draft: provenance +<br/>DRAFT release]
  G --> H[Owner reviews and publishes<br/>tag created, release immutable]
  H --> I[release_verify.sh]
```

| Job | Runs when | Permissions | What it does |
|---|---|---|---|
| `verify` | always | `contents`, `checks`, `pull-requests`: read | `scripts/release_guard.sh` (below) |
| `build` | after `verify` | `contents: read`, no token in steps | `go test`, local tag (never pushed), GoReleaser with `--skip=publish,announce,changelog`, `scripts/release_check_dist.sh`, artifact for 3 days |
| `draft` | only with `publish=true`, environment `release` | `contents`, `id-token`, `attestations`: write | checks the artifact again, signs build provenance (`actions/attest-build-provenance`), creates a **draft** release targeting the SHA, downloads it again and checks it |

The top-level `permissions` is `{}`; every action is pinned to a full commit SHA; inputs reach
scripts only through `env` (never `${{ inputs.* }}` inside `run:`); checkouts do not keep the
token (`persist-credentials: false`).

### What `release_guard.sh` refuses

- A version that is not `X.Y.Z` (no `v`, no pre-release, no extra characters) or a SHA that is
  not 40 hex characters.
- Any event other than `workflow_dispatch`, any ref other than `refs/heads/main`, any actor other
  than the owner (numeric actor id, so a renamed account cannot take over).
- A SHA that is not the run commit or not the current head of `main` (main moved: start again).
- A SHA that is not the merge commit of a merged pull request into `main` (no direct pushes).
- A required check (`test`, `goreleaser-check`, `install-script (ubuntu-24.04)`,
  `install-script (macos-latest)`) from GitHub Actions that is missing, failed, still running or
  ran more than once on that SHA. Check runs from other apps with the same name do not count.
- An existing tag or release for the version, or a version not higher than the latest `vX.Y.Z`
  tag (numeric order, so `0.10.0` > `0.9.0`).
- A missing or empty `docs/releases/vX.Y.Z.md` (it becomes the release notes).

`scripts/release_guard_test.sh` covers every case above with a fake `gh` (28 cases, offline).

## Steps

1. Merge the PR with the notes for the version (`docs/releases/vX.Y.Z.md`) through the normal
   PR flow. Wait for the required checks on `main`.
2. Dry run: Actions, `release`, Run workflow on `main` with `version=X.Y.Z`,
   `sha=<head of main>`, `publish=false`. Or:

   ```sh
   gh workflow run release.yml -R vulnfox-ai/cli --ref main \
     -f version=X.Y.Z -f sha="$(gh api repos/vulnfox-ai/cli/commits/main --jq .sha)" -f publish=false
   ```

   Check the run and the `release-vX.Y.Z` artifact.
3. Same inputs with `publish=true`. Approve the `release` environment when asked.
4. Review the draft release (six archives plus `checksums.txt`, notes, target commit) and
   publish it by hand (`gh release edit vX.Y.Z -R vulnfox-ai/cli --draft=false`, or the web UI).
   Publishing creates the tag on the SHA; with immutable releases the tag and the files can no
   longer change.
5. Verify as anyone would (needs gh 2.67 or newer for `gh attestation`):

   ```sh
   bash scripts/release_verify.sh vX.Y.Z <sha>
   ```

   It checks the tag points to the SHA, the release is published and immutable, the files match
   `checksums.txt`, and each file has provenance signed by this repository's `release.yml` from
   `refs/heads/main` at that SHA on a GitHub-hosted runner.
6. Then the action PR that moves its `version` default.

## Turning it on safely (owner, not done by this change)

Today the repository blocks this flow on purpose, and nothing here changes that:

- The **"PR events only"** Actions policy allows only `pull_request`, so `workflow_dispatch` is
  refused.
- The **"Freeze tags"** ruleset blocks creating, updating and deleting every tag, so publishing a
  release (which creates its tag) is refused, with no bypass.

Suggested changes, in this order, each one reversible:

1. **Environment `release`** (Settings, Environments): required reviewer the owner, deployment
   branches `main` only. No secrets.
2. **Immutable releases** (Settings, General, Releases): on. New releases lock their tag and
   files and get a release attestation. Turn it on **before** the first release of this flow.
3. **Actions execution policy:** keep "PR events only" for every workflow, and add one policy
   scoped to `.github/workflows/release.yml` that allows only `workflow_dispatch` and only the
   owner. Do not widen the existing policy to all workflows.
4. **Tag ruleset:** keep "Freeze tags" blocking update and deletion of every tag. For creation,
   either narrow the freeze to exclude `refs/tags/v*.*.*` and add a separate ruleset "Release
   tags" on `refs/tags/v*.*.*` with "Restrict creations", "Restrict updates" and "Restrict
   deletions" and the **repository admin role** as the only bypass actor (GitHub Actions cannot
   be a bypass actor, so a workflow token can never create a release tag), or temporarily add the
   admin bypass to "Freeze tags" for the release and remove it afterwards.
5. Keep "Main via tested PR" as it is: the guard relies on it (merge commits of reviewed PRs,
   required checks).

**Rollback of the setup:** remove the release policy (step 3) and the bypass (step 4). The
workflow is then refused again and tags are frozen as before.

## Limits and known cases

- **Current head of `main`:** GitHub does not link it to a merged PR, so the guard refuses it
  ("merge commit of a pull request"). The next commit merged through a PR passes. A dry run on
  today's head is therefore an expected negative test.
- **Squash or rebase merges:** the guard compares the SHA with the PR's `merge_commit_sha`, which
  is the commit on `main` for merge and squash merges (the last commit for rebase merges).
- **Old releases (`v0.1.0` to `v0.5.0`)** were built by the old tag workflow: no provenance and
  not immutable. Their integrity rests on `checksums.txt` from the same release only.
- **The draft is visible** to people with write access before publishing; nothing is public until
  the owner publishes.

## How people install it

- **`install.sh`** (Linux and macOS): `curl -fsSL
  https://raw.githubusercontent.com/vulnfox-ai/cli/main/install.sh | sh`. It follows
  `/releases/latest`, downloads `vulnfox_<version>_<os>_<arch>.tar.gz` and `checksums.txt` from
  that release, checks the SHA-256 and copies the binary. Its contract with GoReleaser: the
  archive names, `tar.gz` on linux and darwin, the binary at the root of the archive and
  `checksums.txt` in `sha256sum` format. `scripts/release_check_dist.sh` enforces the names.
- **Stronger check:** `gh attestation verify <file> --repo vulnfox-ai/cli` (releases from this
  flow only).
- **Windows:** the `.zip` of the release, by hand.

## Local dry run (nothing leaves the machine)

```sh
goreleaser check
git tag vX.Y.Z HEAD        # local only, do not push
goreleaser release --clean --parallelism 2 --skip=publish,announce,changelog
bash scripts/release_check_dist.sh dist X.Y.Z
sh scripts/install_test.sh dist
git tag -d vX.Y.Z
```

## Rolling back

- **This change:** revert the PR. The old tag-triggered workflow comes back, still refused by
  "Freeze tags".
- **A run failed before the draft:** nothing to undo; fix and run again.
- **A bad draft:** delete it (`gh release delete vX.Y.Z -R vulnfox-ai/cli --yes`); no tag exists
  yet.
- **A bad published release:** with immutable releases it cannot be changed and its tag cannot be
  reused. Publish a new patch version and mark the bad one in its notes.
