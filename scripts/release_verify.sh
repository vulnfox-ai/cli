#!/usr/bin/env bash
# Checks a published release from the outside, like a user would (anyone can run it, no secret).
# Usage: bash scripts/release_verify.sh vX.Y.Z <full commit sha>
# Needs: git, curl, jq, and gh 2.67 or later for `gh attestation verify` (gh auth status ok).
set -euo pipefail

tag="$1"
sha="$2"
repo="${REPO:-vulnfox-ai/cli}"
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "bad tag '$tag'" >&2; exit 1; }
[[ "$sha" =~ ^[0-9a-f]{40}$ ]] || { echo "bad sha" >&2; exit 1; }
root="$(cd "$(dirname "$0")/.." && pwd)"

# 1. The tag points to the reviewed commit.
remote="$(git ls-remote "https://github.com/$repo.git" "refs/tags/$tag" "refs/tags/$tag^{}" |
  awk '{ print $1 }' | tail -n 1)"
[[ "$remote" == "$sha" ]] || { echo "tag $tag points to '$remote', not $sha" >&2; exit 1; }

# 2. Published (not a draft) and immutable.
rel="$(gh api "repos/$repo/releases/tags/$tag")"
[[ "$(jq -r .draft <<<"$rel")" == false ]] || { echo "release $tag is a draft" >&2; exit 1; }
if [[ "$(jq -r '.immutable // false' <<<"$rel")" != true ]]; then
  echo "release $tag is not immutable (enable immutable releases before publishing)" >&2
  exit 1
fi

# 3. Same files, same checksums, and build provenance from release.yml on main at that commit.
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
gh release download "$tag" --repo "$repo" --dir "$tmp"
bash "$root/scripts/release_check_dist.sh" "$tmp" "${tag#v}"
for f in "$tmp"/*.tar.gz "$tmp"/*.zip "$tmp"/checksums.txt; do
  gh attestation verify "$f" --repo "$repo" \
    --signer-workflow "$repo/.github/workflows/release.yml" \
    --source-ref refs/heads/main --source-digest "$sha" --deny-self-hosted-runners >/dev/null
done
echo "release $tag ok: tag on $sha, immutable, checksums and provenance verified"
