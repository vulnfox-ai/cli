#!/usr/bin/env bash
# Checks that a manual release (release.yml) may go ahead. Read-only: it only calls the GitHub
# API with the job token (contents, checks, pull-requests and actions: read) and never creates
# anything. release.yml runs it before the build, again right before the draft, and again
# after the environment approval, right before publishing, so main, the tag and the checks are
# rechecked.
#
# Required environment (release.yml sets it; tests use a fake gh):
#   VERSION            X.Y.Z asked for (no "v", no pre-release)
#   SHA                full commit SHA asked for
#   GITHUB_REPOSITORY  owner/repo
#   GITHUB_EVENT_NAME  must be workflow_dispatch
#   GITHUB_REF         must be refs/heads/main
#   GITHUB_SHA         the commit the run was dispatched on: must be SHA
#   GITHUB_ACTOR_ID    who dispatched: must be one of RELEASE_ACTOR_IDS
#   GITHUB_ACTOR, GITHUB_TRIGGERING_ACTOR  (runner defaults) must match: no re-run by others
#   RELEASE_ACTOR_IDS  numeric actor ids allowed to dispatch a release, separated by spaces or
#                      newlines (the owner, and the bot that dispatches for the owner to approve)
#   REQUIRED_CHECKS    check names that must have passed on the PR head, one per line
#   CI_WORKFLOW        path of the CI workflow that runs them (.github/workflows/ci.yml)
# Optional: GH (gh command), NOTES_DIR (default docs/releases), CHECKS_APP_ID (default 15368,
# the GitHub Actions app: a check with the same name from another app does not count).
#
# On success prints tag=vX.Y.Z and appends it to $GITHUB_OUTPUT when set.
set -euo pipefail

GH="${GH:-gh}"
NOTES_DIR="${NOTES_DIR:-docs/releases}"
CHECKS_APP_ID="${CHECKS_APP_ID:-15368}"

fail() {
  echo "::error::release guard: $*" >&2
  exit 1
}

for v in VERSION SHA GITHUB_REPOSITORY GITHUB_EVENT_NAME GITHUB_REF GITHUB_SHA GITHUB_ACTOR_ID \
  RELEASE_ACTOR_IDS REQUIRED_CHECKS CI_WORKFLOW; do
  [[ -n "${!v:-}" ]] || fail "$v is empty"
done

[[ "$VERSION" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] ||
  fail "version must be X.Y.Z (got '$VERSION')"
[[ "$SHA" =~ ^[0-9a-f]{40}$ ]] || fail "sha must be a full 40-character commit SHA"
read -r -d '' -a actor_ids <<<"$RELEASE_ACTOR_IDS" || true
[[ ${#actor_ids[@]} -gt 0 ]] || fail "RELEASE_ACTOR_IDS is empty"
for id in "${actor_ids[@]}"; do
  [[ "$id" =~ ^[0-9]+$ ]] || fail "RELEASE_ACTOR_IDS must be numeric actor ids (got '$id')"
done
tag="v$VERSION"
repo="$GITHUB_REPOSITORY"

# 1. Who, how and from where: only an allowed actor (numeric id, so a renamed account cannot take
#    over), dispatched from main, on the exact commit.
[[ "$GITHUB_EVENT_NAME" == workflow_dispatch ]] || fail "only workflow_dispatch can release"
[[ "$GITHUB_REF" == refs/heads/main ]] || fail "dispatch it from main (got $GITHUB_REF)"
allowed=false
for id in "${actor_ids[@]}"; do
  [[ "$GITHUB_ACTOR_ID" == "$id" ]] && allowed=true
done
[[ "$allowed" == true ]] || fail "actor id $GITHUB_ACTOR_ID is not in RELEASE_ACTOR_IDS"
# A re-run keeps the original actor; GITHUB_TRIGGERING_ACTOR is who pressed re-run.
[[ -n "${GITHUB_ACTOR:-}" && "${GITHUB_TRIGGERING_ACTOR:-}" == "$GITHUB_ACTOR" ]] ||
  fail "a re-run must be triggered by the same actor that dispatched the release"
[[ "$GITHUB_SHA" == "$SHA" ]] || fail "main moved: the run is on $GITHUB_SHA, not on $SHA"

# 2. SHA is still the head of main (main only moves through tested PRs).
head="$("$GH" api "repos/$repo/commits/main" | jq -r '.sha')"
[[ "$head" == "$SHA" ]] || fail "$SHA is not the head of main ($head)"

# 3. SHA came from exactly one merged pull request into main.
#    "PR events only" runs CI on pull_request alone, so main commits have no checks of their own:
#    the evidence is the CI run on the PR head, tied to SHA by the checks below.
pr="$("$GH" api "repos/$repo/commits/$SHA/pulls" |
  jq -c --arg sha "$SHA" '[.[] | select(.merged_at != null and .base.ref == "main"
    and .merge_commit_sha == $sha)] | if length == 1 then .[0] else empty end')"
[[ -n "$pr" ]] || fail "$SHA is not the merge commit of a pull request into main"
pr_number="$(jq -r '.number' <<<"$pr")"
pr_head="$(jq -r '.head.sha' <<<"$pr")"
[[ "$pr_head" =~ ^[0-9a-f]{40}$ ]] || fail "PR #$pr_number has no head SHA"

# 4. SHA has exactly the files that CI tested on the PR head:
#    a) same git tree as the PR head, and
#    b) the PR head already contained the previous main (strict "up to date" rule), so the
#       pull_request merge ref CI tested had that same tree too.
commit="$("$GH" api "repos/$repo/commits/$SHA")"
tree="$(jq -r '.commit.tree.sha' <<<"$commit")"
parent="$(jq -r '.parents[0].sha // empty' <<<"$commit")"
head_tree="$("$GH" api "repos/$repo/commits/$pr_head" | jq -r '.commit.tree.sha')"
[[ -n "$tree" && "$tree" == "$head_tree" ]] ||
  fail "$SHA does not have the same files as the tested head of PR #$pr_number"
[[ -n "$parent" ]] || fail "$SHA has no parent"
behind="$("$GH" api "repos/$repo/compare/$parent...$pr_head" | jq -r '.behind_by')"
[[ "$behind" == 0 ]] || fail "PR #$pr_number was not up to date with main when it was tested"

# 5. The CI workflow ($CI_WORKFLOW) ran on that head for a pull_request and passed: latest run of
#    that file, latest attempt. Check names only count inside that run's check suite, from the
#    GitHub Actions app.
run="$("$GH" api "repos/$repo/actions/runs?head_sha=$pr_head&event=pull_request&per_page=100" |
  jq -c --arg p "$CI_WORKFLOW" --arg h "$pr_head" '[.workflow_runs[]
    | select(.path == $p and .event == "pull_request" and .head_sha == $h)]
    | max_by(.id) // empty')"
[[ -n "$run" ]] || fail "$CI_WORKFLOW did not run on the head of PR #$pr_number"
[[ "$(jq -r '[.status, .conclusion] | join(" ")' <<<"$run")" == "completed success" ]] ||
  fail "$CI_WORKFLOW did not pass on the head of PR #$pr_number"
suite="$(jq -r '.check_suite_id' <<<"$run")"
runs="$("$GH" api "repos/$repo/commits/$pr_head/check-runs?filter=latest&per_page=100" |
  jq -r --argjson app "$CHECKS_APP_ID" --argjson suite "$suite" '.check_runs[]
    | select(.app.id == $app and .check_suite.id == $suite)
    | [.name, .status, (.conclusion // "")] | @tsv')"
while IFS= read -r name; do
  [[ -n "$name" ]] || continue
  line="$(awk -F '\t' -v n="$name" '$1 == n' <<<"$runs")"
  [[ -n "$line" ]] || fail "check '$name' did not run in $CI_WORKFLOW on PR #$pr_number"
  [[ "$(wc -l <<<"$line")" -eq 1 ]] || fail "check '$name' ran more than once on PR #$pr_number"
  [[ "$line" == "$name"$'\t'completed$'\t'success ]] ||
    fail "check '$name' did not pass on PR #$pr_number"
done <<<"$REQUIRED_CHECKS"

# 6. REQUIRED_CHECKS covers every check the main ruleset requires from that app, so the list in
#    release.yml cannot silently fall behind the rules.
required="$("$GH" api "repos/$repo/rules/branches/main" |
  jq -r --argjson app "$CHECKS_APP_ID" '.[] | select(.type == "required_status_checks")
    | .parameters.required_status_checks[] | select(.integration_id == $app) | .context')"
[[ -n "$required" ]] || fail "main has no required checks from app $CHECKS_APP_ID"
while IFS= read -r name; do
  grep -Fxq -- "$name" <<<"$REQUIRED_CHECKS" || fail "main requires '$name', missing from REQUIRED_CHECKS"
done <<<"$required"

# 7. A new, higher version: tags are never reused or moved.
tags="$("$GH" api "repos/$repo/git/matching-refs/tags/v" | jq -r '.[].ref')"
if grep -Fxq "refs/tags/$tag" <<<"$tags"; then
  fail "tag $tag already exists"
fi
if "$GH" api "repos/$repo/releases/tags/$tag" >/dev/null 2>&1; then
  fail "a release for $tag already exists"
fi
latest="$(sed -n 's#^refs/tags/v\([0-9]*\.[0-9]*\.[0-9]*\)$#\1#p' <<<"$tags" | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1)"
if [[ -n "$latest" ]]; then
  top="$(printf '%s\n%s\n' "$latest" "$VERSION" | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1)"
  [[ "$top" == "$VERSION" && "$latest" != "$VERSION" ]] ||
    fail "$VERSION is not higher than the latest release $latest"
fi

# 8. Hand-written notes for the version, reviewed in the same PR flow.
[[ -s "$NOTES_DIR/$tag.md" ]] || fail "missing release notes $NOTES_DIR/$tag.md"

echo "tag=$tag"
if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  echo "tag=$tag" >>"$GITHUB_OUTPUT"
fi
