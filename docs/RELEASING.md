# Releasing the CLI

A release is started **by hand, from `main`, on a commit whose files CI tested**, by the owner or
by the bot that dispatches it for the owner (`openbotgit[bot]`), and **published only after the
owner approves** the `release` environment in the Actions UI, with the draft already there to
review. Tags do not trigger anything: `.github/workflows/release.yml` only has `workflow_dispatch`.

CI runs only on `pull_request` (the "PR events only" policy), so commits on `main` have no checks
of their own. The guard therefore takes its evidence from the CI run on the **head of the merged
PR** and proves that the release commit has exactly those files (below).

## Flow

```mermaid
flowchart LR
  A[PR merged into main<br/>CI green on its head] --> B[Owner or bot runs release<br/>version, sha, publish=false]
  B --> C[verify: release_guard.sh]
  C --> D[build: tests + 6 archives<br/>no token, no publish]
  D --> E[artifact, 3 days]
  E --> F[Owner or bot runs again<br/>publish=true]
  F --> G[draft: guard again,<br/>provenance, DRAFT release]
  G --> F2[Owner reviews the draft<br/>and approves environment release]
  F2 --> H[publish: guard again, same draft and files,<br/>publish: tag created, release immutable]
  H --> I[verify-release:<br/>release_verify.sh]
```

| Job | Runs when | Permissions | What it does |
|---|---|---|---|
| `verify` | always | `contents`, `checks`, `pull-requests`, `actions`: read | `scripts/release_guard.sh` (below) |
| `build` | after `verify` | `contents: read`, no token in steps | `go test`, local tag (never pushed), GoReleaser with `--skip=publish,announce,changelog`, copies only the six archives and `checksums.txt` to a clean folder, `scripts/release_check_dist.sh` (exactly those seven files, nothing else), artifact for 3 days |
| `draft` | only with `publish=true`, no environment | `contents`, `id-token`, `attestations`: write; `checks`, `pull-requests`, `actions`: read | runs the guard again and refuses an existing release or draft for the tag, checks the artifact again, signs build provenance (`actions/attest-build-provenance`), creates a **draft** release targeting the SHA, checks the draft's target is the SHA, downloads it again and checks it, passes the draft's id on |
| `publish` | only with `publish=true`, environment `release` (the owner approves here) | `contents: write`; `checks`, `pull-requests`, `actions`: read | **after the approval** runs the guard again (main moved or the tag appeared: it stops), then checks the draft by id: still a draft, same tag, target the SHA, the only release for the tag, its files pass `release_check_dist.sh` and its `checksums.txt` equals this run's artifact. Only then publishes it (this creates the tag); if the publish call fails, it reads the release back and goes on as published if it is, so a lost answer is not a raw failure. The publishing token is set in that one step only (see "Who creates the tag") |
| `verify-release` | after `publish`, also when `publish` failed after the release became public (`always()` and its `published` output) | `contents`, `attestations`: read | `scripts/release_verify.sh vX.Y.Z <sha>`, the same check anyone can run; if it fails the run is red |

The top-level `permissions` is `{}`; every action is pinned to a full commit SHA; inputs reach
scripts only through `env` (never `${{ inputs.* }}` inside `run:`); checkouts do not keep the
token (`persist-credentials: false`).

### What `release_guard.sh` refuses

- A version that is not `X.Y.Z` (no `v`, no pre-release, no extra characters) or a SHA that is
  not 40 hex characters.
- Any event other than `workflow_dispatch`, any ref other than `refs/heads/main`, any actor whose
  numeric id is not in `RELEASE_ACTOR_IDS` (today the owner `4028336` and `openbotgit[bot]`
  `335604065`; numeric ids, so a renamed account cannot take over; an empty list or a
  non-numeric entry is refused), and a re-run by someone else (`GITHUB_TRIGGERING_ACTOR` must be
  the actor).

  **Consequence of the re-run rule with the bot in the allowlist:** the rule compares the two
  actors, not the allowlist, so the owner cannot re-run a run the bot dispatched (nor the bot one
  the owner dispatched), although both ids are allowed. A transient failure in `draft` or
  `publish` of a bot-dispatched run then needs a new dispatch, and if the draft already exists
  the new dispatch is refused (one draft per tag): the owner first deletes the draft by hand
  (Rolling back, "A bad draft") and then dispatches again with the same version. Whether to relax
  this is part of the decision on who may dispatch a release; it is not changed here.
- A SHA that is not the run commit or not the current head of `main` (main moved: start again).
- A SHA that is not the merge commit of exactly one merged pull request into `main`.
- **Different files from what CI tested:** the SHA's git tree must equal the PR head's tree, and
  the previous `main` (first parent of the SHA) must already be in the PR head (`compare`
  `behind_by == 0`). With the "branch up to date" rule this means the `pull_request` merge ref
  that CI built had the same tree as the release commit.
- **CI not proven on that head:** the latest run of `.github/workflows/ci.yml` for that head must
  be a `pull_request` run, completed and successful. Each required check (`test`,
  `goreleaser-check`, `install-script (ubuntu-24.04)`, `install-script (macos-latest)`) must be in
  **that run's check suite**, from the GitHub Actions app, completed and successful. A job with the
  same name in another workflow, another run or another app does not count.
- A required check list in `release.yml` that misses a check the `main` ruleset requires (read
  from `rules/branches/main`), or no required checks at all.
- An existing tag or release for the version, or a version not higher than the latest `vX.Y.Z`
  tag (numeric order, so `0.10.0` > `0.9.0`).
- A missing or empty `docs/releases/vX.Y.Z.md` (it becomes the release notes).

`scripts/release_guard_test.sh` covers every case above with a fake `gh` (51 cases, offline).
Checked read-only against the real API: PR #11 passes (tree equal, parent contained, `ci.yml`
run and its four checks green); a wrong workflow path, a list shorter than the ruleset and PR #10
(not up to date, no `goreleaser-check`) are refused.

## Steps

0. Check the search caps the CLI mirrors by hand: `searchMaxKey` and `searchMaxAnon` in
   `internal/cli/incident.go` must equal `LIMIT` in vuln-tracker `src/vt/search.py` and
   `SEARCH_MAX` in `src/vt/anonquota.py`. `/v1/search` does not send its limit, so if they drift
   `incident --search --global` stops (or wrongly starts) saying the results were cut.
1. Merge the PR with the notes for the version (`docs/releases/vX.Y.Z.md`) through the normal
   PR flow (merge or squash; the branch must be up to date with `main`).
2. Dry run (the owner, or the bot for the owner): Actions, `release`, Run workflow on `main` with
   `version=X.Y.Z`, `sha=<head of main>`, `publish=false`. Or:

   ```sh
   gh workflow run release.yml -R vulnfox-ai/cli --ref main \
     -f version=X.Y.Z -f sha="$(gh api repos/vulnfox-ai/cli/commits/main --jq .sha)" -f publish=false
   ```

   Check the run and the `release-vX.Y.Z` artifact.
3. Same inputs with `publish=true`. The `draft` job creates the draft release and the run stops
   at `publish`, waiting for the owner's approval of the `release` environment.
4. The owner reviews the draft release (six archives plus `checksums.txt`, notes, target commit)
   and approves `publish` in the Actions UI (or rejects it: nothing is published). The job checks
   everything again after the approval; if `main` moved, the tag appeared or the draft changed,
   it stops. Otherwise it publishes the draft: this creates the tag on the SHA, and immutable
   releases lock the tag and the files. Right after publishing it downloads the release once more
   and fails the run if its `checksums.txt` is not the run's own or the tag (resolved to its
   commit, following an annotated tag; `target_commitish` is not trusted, it can say `main`) is
   not on the SHA (the draft could still be edited between the last check and the publish); from
   then on the files cannot change. If `publish`
   fails after publishing (or the runner dies after it), a re-run stops at once with "already
   published by this run": do not re-run it, check the release with step 5. If the draft was
   deleted by hand meanwhile, the re-run stops with "draft ... no longer exists": dispatch a new
   run instead.
   **Pending:** while "Freeze tags" covers every tag, publishing is expected to be refused (step 4
   of the setup).
5. `verify-release` runs the check below on its own, and the job summary says which result it
   got, with the script's output:

   | `release_verify.sh` exit | Meaning | What to do |
   | --- | --- | --- |
   | `0` | verified | nothing |
   | `1` | **mismatch**: wrong tag commit, draft, not immutable, assets other than exactly the six archives and `checksums.txt` (any extra file, whatever its name), files not matching `checksums.txt`, a download of the published and immutable release failing for a reason that is not the network, a rate limit or a permission, provenance missing for some files or not verifying, or no provenance for any file more than 30 minutes after publishing (it was never attested by `release.yml`) | do not re-run; the release is bad (Rolling back) |
   | `75` | **could not check**: GitHub API or network error (including timeouts, `context deadline exceeded`, `EOF`, closed connections), rate limit, provenance not visible yet in the first 30 minutes after publishing; the job already retried it 3 times over about 90 seconds, no longer | nothing was found wrong; re-run the job (or the script) later. Not a reason for a new patch |
   | `2` | **could not run here**: a missing tool (`git`, `gh`, `jq`), `gh` older than 2.67 or without `gh attestation verify`, no `gh` session (or an auth error later), no permission (HTTP 401, or 403 that is not a rate limit, such as "Resource not accessible by integration"), a missing Sigstore trusted root, a `release_check_dist.sh` that could not run (its exit 2), any other command that fails unexpectedly (reported by the script's ERR trap, never as exit 1), or bad usage. Tools are checked before any network call | fix the environment and run again; not a verdict on the release |
   | other | a bug in the job | fix it and re-run; not a verdict on the release |

   `scripts/release_verify_test.sh` covers each exit code with a fake `gh` and `git` (58 cases,
   offline, run by `go test ./...`).

   Anyone can run the check again from outside (needs gh 2.67 or newer for `gh attestation`):

   ```sh
   bash scripts/release_verify.sh vX.Y.Z <sha>
   ```

   It checks the tag points to the SHA, the release is published and immutable, the files match
   `checksums.txt`, and each file has provenance signed by this repository's `release.yml` from
   `refs/heads/main` at that SHA on a GitHub-hosted runner.
6. Then the action PR that moves its `version` default.

## Turning it on safely (owner, not done by this change)

Today the repository blocks this flow on purpose, and nothing here changes that:

- The **"PR events only"** workflow execution policy (Settings, Actions, Policies) allows only
  `pull_request` for `~ALL` workflows, so `workflow_dispatch` is refused.
- The **"Freeze tags"** ruleset blocks creating, updating and deleting every tag, with no bypass,
  so publishing a release (which creates its tag) is expected to be refused.

Suggested changes, in this order. None adds a bypass, opens `push`, opens tag creation or deletes
anything.

1. **Environment `release`** (Settings, Environments): required reviewer the owner, deployment
   branches `main` only. No secrets. It guards the `publish` job, not the draft. Leave "Prevent
   self-reviews" off while the owner may also dispatch releases, or the owner cannot approve
   their own runs.
2. **Immutable releases** (Settings, General, Releases): on, **before** the first release of this
   flow. It applies to future releases only: the tag of a published release is locked to its
   commit, its files cannot change, and the tag name cannot be reused.
3. **Execution policies, one per workflow file, so no rule depends on how policies combine**
   (the docs do not define it):
   - edit "PR events only": keep `include: ~ALL`, add `exclude: .github/workflows/release.yml`;
   - add "Release by owner": `include: .github/workflows/release.yml`, rules
     `restrict_action_events: [workflow_dispatch]` and `restrict_actions_actors: [User 4028336,
     Bot 335604065]` (the owner and `openbotgit[bot]`, the same ids as `RELEASE_ACTOR_IDS`).
   - the `openbotgit` GitHub App needs the repository permission **Actions: write** to dispatch
     `release.yml` (without it the API answers `Resource not accessible by integration`).

   Make both changes in Settings, Actions, Policies. Afterwards, check the result read-only; it
   should look like this:

   ```sh
   for id in $(gh api repos/vulnfox-ai/cli/actions/policies --jq '.policies[].id'); do
     gh api "repos/vulnfox-ai/cli/actions/policies/$id" --jq '{name, enforcement, conditions, rules}'
   done
   # {"name":"PR events only","enforcement":"active",
   #  "conditions":{"workflow_path":{"include":["~ALL"],"exclude":[".github/workflows/release.yml"]}},
   #  "rules":[{"type":"restrict_action_events","parameters":{"allowed_events":["pull_request"]}}]}
   # {"name":"Release by owner","enforcement":"active",
   #  "conditions":{"workflow_path":{"include":[".github/workflows/release.yml"],"exclude":[]}},
   #  "rules":[{"type":"restrict_action_events","parameters":{"allowed_events":["workflow_dispatch"]}},
   #           {"type":"restrict_actions_actors","parameters":{"allowed_actors":[{"id":4028336,"type":"User"},
   #                                                                              {"id":335604065,"type":"Bot"}]}}]}
   ```

   `push` stays blocked for every workflow, so CI still never runs on `main`; the guard does not
   need it. `evaluate` mode needs GitHub Enterprise, so it cannot be tried first; `active` is safe
   here because `publish` defaults to `false` and the guard refuses anything else.
4. **Tags: "Freeze tags" stays as it is. Publishing is pending, not part of this setup.** With
   steps 1 to 3 the flow can do dry runs and create drafts (a draft does not create its tag).
   Publishing a draft creates the tag, and "Freeze tags" is expected to refuse it. Do not open tag
   creation to everyone with write access: a tag created by someone else before publishing (the
   guard runs before the draft, publishing comes later) would be accepted by users who pin it, and
   the goal is that no arbitrary tag can exist.

   **Preconditions before turning on any tag route** (all of them; none is met by this change):
   - creating `refs/tags/v*.*.*` is restricted to **one authorized publishing identity** (for
     example a team with only the owner, or a dedicated GitHub App), as the only bypass of a
     ruleset that restricts **creation** of that pattern alone. No role bypass (admin, maintain,
     write), no bypass on any other rule;
   - updating and deleting `refs/tags/v*.*.*` stay blocked by a **separate** ruleset with no
     bypass, and immutable releases are on;
   - every other tag stays frozen by "Freeze tags", which excludes only `refs/tags/v*.*.*`;
   - right before publishing, the `publish` job checks that the draft targets the guarded SHA and
     that no `vX.Y.Z` tag exists (the guard again), and `verify-release` runs
     `scripts/release_verify.sh` after publishing; the owner reviews the draft before approving;
   - the route is **proven** first in a test repository with the same rulesets: publishing a draft
     as the authorized identity creates the tag, and creating the tag as any other write user
     (push, API, release UI) is refused. The docs do not say whether publishing a release is
     checked against "Restrict creations", so this cannot be assumed.

   Until that proof exists there is no tested route: keep "Freeze tags", leave publishing pending,
   and make no promise about tags. This change gives no guarantee about who can create a tag.

   **Who creates the tag.** The tag is created by the identity of the token that publishes, set
   in one line only: `GH_TOKEN` of the "Publish the draft" step of the `publish` job. Today it is
   the job's `github.token`, so the identity is this repository's GitHub Actions
   (`github-actions[bot]`), shared by every workflow here that has `contents: write` (today only
   `release.yml`, enforced by `internal/releasepolicy`). To publish as a dedicated GitHub App
   instead, add a pinned `actions/create-github-app-token` step before that one and point that
   line at its output; the job's `contents: write` can then drop to `read`. Whichever identity is
   chosen is the one the tag ruleset above must allow, and nothing else.
5. Keep "Main via tested PR" as it is: the guard relies on it (PRs only, branch up to date,
   required checks, no force push).

Checked against the official docs on 2026-12-27:
[workflow execution](https://docs.github.com/en/actions/how-tos/administer/control-workflow-execution),
[policies API](https://docs.github.com/en/rest/actions/policies),
[rulesets](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/creating-rulesets-for-a-repository),
[immutable releases](https://docs.github.com/en/code-security/supply-chain-security/understanding-your-software-supply-chain/immutable-releases).
Not stated in the docs: how two policies on the same workflow combine (avoided by the exclude),
and whether publishing a release is checked against "Restrict creations" (why step 4 needs a
proof first). Not tried live: changing settings is out of scope for this change.

**Rollback of the setup:** remove the `exclude` from "PR events only" and delete the "Release by
owner" policy. "Freeze tags" was never changed.

## Limits and known cases

- **Stacked PRs do not give a releasable commit.** Only the merge of a PR with base `main`, up to
  date with `main`, passes. Example: `8ae12be` (head of `main` after #14 and #15) is the merge of
  #15, whose base was `sec/manual-release`, and #15's head lacks the merge of #14 (`behind_by` 1),
  so the guard refuses it. Checked read-only: everything else passed on it (same tree as the
  tested head, `ci.yml` and its four checks green, ruleset list complete, `v0.5.1` free and higher
  than `v0.5.0`). Before merging the upper PR of a stack, change its base to `main` and update the
  branch, so its CI runs again against `main`; or release from a later PR such as the notes PR
  (Steps, 1).
- **Merge methods:** merge and squash pass. A rebase merge of several commits is refused (the
  first parent is not in the PR head); merge it as squash or merge commit.
- **The evidence is the PR's CI**, so the release builds what CI tested, not a fresh CI run on
  `main`. The build job runs `go test ./...` again on the exact SHA.
- **What CI runs comes from the PR itself** (a `pull_request` run uses the PR's workflow files).
  A PR that weakens `ci.yml` is in the reviewed diff, and the tree check makes the release carry
  that same `ci.yml`: review workflow changes before merging.
- **Old releases (`v0.1.0` to `v0.5.0`)** were built by the old tag workflow: no provenance and
  not immutable. Their integrity rests on `checksums.txt` from the same release only.
- **The draft is visible** to people with write access before publishing; nothing is public until
  the owner approves `publish`. Someone with write access could edit the draft while it waits:
  `publish` refuses changed files (its `checksums.txt` must equal the run's artifact) or a second
  release for the tag, and checks the files again right after publishing, which closes the gap
  between its check and the publish (if they changed there, the run is red and the release is
  bad: Rolling back). The title and notes are not checked again, so the owner reviews them in
  the draft before approving.
- **Accepted risk: the `draft` job writes without anyone watching.** The environment (the owner's
  approval) guards `publish`, so `draft` is the first job with `contents`, `id-token` and
  `attestations: write`, and it runs with no human in the loop. With the bot in
  `RELEASE_ACTOR_IDS`, a dispatch by the bot with `publish=true` creates the draft and signs build
  provenance for its files on its own. Nothing is public (no tag, the draft is only visible with
  write access, and the provenance is for files built by this workflow from a guarded commit),
  but the draft **burns that version number** until the owner deletes it by hand (Rolling back,
  "A bad draft"). Open alternative, not taken here because it changes what is attested and when
  (part of the pending decision on who may dispatch a release): move `id-token` and
  `attestations: write` to `publish`, so provenance is only signed after the approval.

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
- **A bad draft:** reject the `publish` approval (or let it expire), so it stays unpublished (no
  tag exists). The workflow deletes nothing and the draft job refuses a second draft for the same
  tag, so as long as the draft exists **that version number is burned**, even for a draft made
  before the owner reviewed anything: the next run needs the next patch version. To reuse the
  number, the owner deletes the draft by hand (no guard does this; check it is the draft, not a
  published release):

  ```sh
  gh release view vX.Y.Z -R vulnfox-ai/cli --json isDraft --jq .isDraft   # must print true
  gh release delete vX.Y.Z -R vulnfox-ai/cli --yes
  ```

  A draft has no tag, so nothing else is left; run the release again with the same version.
- **A bad published release:** with immutable releases it cannot be changed and its tag cannot be
  reused. Publish a new patch version and mark the bad one in its notes; do not delete it.
- **`publish` said "published but could not be re-verified":** the release is public and
  immutable, but the job could not download or read it back. Do not re-run `publish`; run
  `bash scripts/release_verify.sh vX.Y.Z <sha>` and treat the release as suspicious until it
  passes (exit 1: bad release, below; exit 75: try again later).
- **`verify-release` said MISMATCH (exit 1), or `publish` failed after publishing:** the release
  is already public and immutable. Do not re-run the job. Run
  `bash scripts/release_verify.sh vX.Y.Z <sha>` once by hand: a real mismatch repeats (exit 1).
  Then treat it as a bad published release: publish a new patch version and mark the old one as
  bad in its notes.
- **`verify-release` said "could not verify" (exit 75):** nothing was found wrong; do not burn
  the version. The job only retried for about 90 seconds: re-run the job or the script later.
  If it still cannot check after an hour, find out why (the job summary has the output) before
  deciding the release is bad.
