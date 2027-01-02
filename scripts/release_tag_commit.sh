#!/usr/bin/env bash
# Prints the commit a tag points to, following annotated tags: for those, git/ref gives the tag
# object (object.type "tag"), not the commit. target_commitish is not used: it can say "main".
# Usage: bash scripts/release_tag_commit.sh <owner/repo> <tag>
# Exit codes: 0 printed the commit; 3 the tag does not exist; 1 could not read it.
set -euo pipefail

[[ $# -eq 2 ]] || { echo "usage: $0 <owner/repo> <tag>" >&2; exit 1; }
repo="$1"
tag="$2"
err="$(mktemp)"
trap 'rm -f "$err"' EXIT

if ! obj="$(gh api "repos/$repo/git/ref/tags/$tag" 2>"$err")"; then
  if grep -q 'HTTP 404' "$err"; then
    echo "tag $tag does not exist on $repo" >&2
    exit 3
  fi
  echo "could not read tag $tag on $repo: $(cat "$err")" >&2
  exit 1
fi
for _ in 1 2 3 4 5; do
  type="$(jq -r '.object.type // empty' <<<"$obj" 2>/dev/null)" || type=""
  sha="$(jq -r '.object.sha // empty' <<<"$obj" 2>/dev/null)" || sha=""
  [[ "$sha" =~ ^[0-9a-f]{40}$ ]] || { echo "could not read tag $tag on $repo: bad object sha '$sha'" >&2; exit 1; }
  case "$type" in
    commit)
      echo "$sha"
      exit 0
      ;;
    tag)
      obj="$(gh api "repos/$repo/git/tags/$sha" 2>"$err")" ||
        { echo "could not read tag object $sha: $(cat "$err")" >&2; exit 1; }
      ;;
    *)
      echo "tag $tag on $repo points to a '$type', not a commit" >&2
      exit 1
      ;;
  esac
done
echo "tag $tag on $repo: too many nested tags" >&2
exit 1
