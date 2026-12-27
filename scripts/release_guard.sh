#!/usr/bin/env bash
# Checks that a manual release (release.yml) may go ahead. Read-only: it only calls the GitHub
# API with the job token (contents: read, checks: read) and never creates anything.
#
# Required environment (release.yml sets it; tests use a fake gh):
#   VERSION            X.Y.Z asked for (no "v", no pre-release)
#   SHA                full commit SHA asked for
#   GITHUB_REPOSITORY  owner/repo
#   GITHUB_EVENT_NAME  must be workflow_dispatch
#   GITHUB_REF         must be refs/heads/main
#   GITHUB_SHA         the commit the run was dispatched on: must be SHA
#   GITHUB_ACTOR_ID    who dispatched: must be OWNER_ACTOR_ID
#   OWNER_ACTOR_ID     numeric id of the owner
#   REQUIRED_CHECKS    check names that must have passed on SHA, one per line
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
  OWNER_ACTOR_ID REQUIRED_CHECKS; do
  [[ -n "${!v:-}" ]] || fail "$v is empty"
done

[[ "$VERSION" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] ||
  fail "version must be X.Y.Z (got '$VERSION')"
[[ "$SHA" =~ ^[0-9a-f]{40}$ ]] || fail "sha must be a full 40-character commit SHA"
[[ "$OWNER_ACTOR_ID" =~ ^[0-9]+$ ]] || fail "OWNER_ACTOR_ID must be numeric"
tag="v$VERSION"
repo="$GITHUB_REPOSITORY"

# 1. Who, how and from where: only the owner, by hand, from main, on the exact commit.
[[ "$GITHUB_EVENT_NAME" == workflow_dispatch ]] || fail "only workflow_dispatch can release"
[[ "$GITHUB_REF" == refs/heads/main ]] || fail "dispatch it from main (got $GITHUB_REF)"
[[ "$GITHUB_ACTOR_ID" == "$OWNER_ACTOR_ID" ]] || fail "only the owner can release"
[[ "$GITHUB_SHA" == "$SHA" ]] || fail "main moved: the run is on $GITHUB_SHA, not on $SHA"

# 2. SHA is still the head of main (main only moves through tested PRs).
head="$("$GH" api "repos/$repo/commits/main" | jq -r '.sha')"
[[ "$head" == "$SHA" ]] || fail "$SHA is not the head of main ($head)"

# 3. SHA came from a merged pull request into main.
merged="$("$GH" api "repos/$repo/commits/$SHA/pulls" |
  jq --arg sha "$SHA" '[.[] | select(.merged_at != null and .base.ref == "main"
    and .merge_commit_sha == $sha)] | length')"
[[ "$merged" -ge 1 ]] || fail "$SHA is not the merge commit of a pull request into main"

# 4. Every required check passed on SHA, run by GitHub Actions (latest attempt only).
runs="$("$GH" api "repos/$repo/commits/$SHA/check-runs?filter=latest&per_page=100" |
  jq -r --argjson app "$CHECKS_APP_ID" '.check_runs[] | select(.app.id == $app)
    | [.name, .status, (.conclusion // "")] | @tsv')"
while IFS= read -r name; do
  [[ -n "$name" ]] || continue
  line="$(awk -F '\t' -v n="$name" '$1 == n' <<<"$runs")"
  [[ -n "$line" ]] || fail "check '$name' did not run on $SHA"
  [[ "$(wc -l <<<"$line")" -eq 1 ]] || fail "check '$name' ran more than once on $SHA"
  [[ "$line" == "$name"$'\t'completed$'\t'success ]] || fail "check '$name' did not pass on $SHA"
done <<<"$REQUIRED_CHECKS"

# 5. A new, higher version: tags are never reused or moved.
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

# 6. Hand-written notes for the version, reviewed in the same PR flow.
[[ -s "$NOTES_DIR/$tag.md" ]] || fail "missing release notes $NOTES_DIR/$tag.md"

echo "tag=$tag"
if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  echo "tag=$tag" >>"$GITHUB_OUTPUT"
fi
