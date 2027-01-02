#!/usr/bin/env bash
# Checks a published release from the outside, like a user would (anyone can run it, no secret).
# Usage: bash scripts/release_verify.sh vX.Y.Z <full commit sha>
# Needs: git, curl, jq, and gh 2.67 or later for `gh attestation verify` (gh auth status ok).
#
# Exit codes (release.yml and docs/RELEASING.md act on them):
#   0   verified.
#   1   MISMATCH: the published release is not what it must be. Running again will not change
#       that: treat the release as bad.
#   2   bad usage.
#   75  could not check (GitHub API or network error, or the provenance is not visible yet).
#       Nothing was found wrong: safe to run again later.
set -euo pipefail

mismatch() { echo "MISMATCH: $*" >&2; exit 1; }
transient() { echo "TRANSIENT (safe to run again): $*" >&2; exit 75; }

[[ $# -eq 2 ]] || { echo "usage: $0 vX.Y.Z <full commit sha>" >&2; exit 2; }
tag="$1"
sha="$2"
repo="${REPO:-vulnfox-ai/cli}"
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "bad tag '$tag'" >&2; exit 2; }
[[ "$sha" =~ ^[0-9a-f]{40}$ ]] || { echo "bad sha" >&2; exit 2; }
root="$(cd "$(dirname "$0")/.." && pwd)"

sha256() {
  if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | awk '{ print $1 }'
}

# 1. The tag points to the reviewed commit.
refs="$(git ls-remote "https://github.com/$repo.git" "refs/tags/$tag" "refs/tags/$tag^{}")" ||
  transient "git ls-remote failed for $repo"
remote="$(awk '{ print $1 }' <<<"$refs" | tail -n 1)"
[[ -n "$remote" ]] || transient "tag $tag is not visible on $repo (yet)"
[[ "$remote" == "$sha" ]] || mismatch "tag $tag points to $remote, not $sha"

# 2. Published (not a draft) and immutable.
rel="$(gh api "repos/$repo/releases/tags/$tag")" || transient "could not read release $tag (GitHub API)"
state="$(jq -r '[(.draft | tostring), ((.immutable // false) | tostring)] | join(" ")' <<<"$rel" 2>/dev/null)" ||
  transient "unreadable answer from the GitHub API for release $tag"
case "$state" in
  "false true") ;;
  "true "*) mismatch "release $tag is a draft" ;;
  "false false") mismatch "release $tag is not immutable (enable immutable releases before publishing)" ;;
  *) transient "unexpected answer from the GitHub API for release $tag ($state)" ;;
esac

# 3. Same files, same checksums, and build provenance from release.yml on main at that commit.
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
gh release download "$tag" --repo "$repo" --dir "$tmp" || transient "could not download the files of $tag"
bash "$root/scripts/release_check_dist.sh" "$tmp" "${tag#v}" ||
  mismatch "the files of $tag do not match its checksums.txt (see above)"

# The draft job attests all seven files in one step, so they become visible together: none
# visible is "not yet" (transient), some visible and some not is a mismatch.
files=("$tmp"/*.tar.gz "$tmp"/*.zip "$tmp"/checksums.txt)
missing=()
for f in "${files[@]}"; do
  if out="$(gh api "repos/$repo/attestations/sha256:$(sha256 "$f")" --jq '.attestations | length' 2>&1)"; then
    [[ "$out" =~ ^[0-9]+$ ]] || transient "unexpected answer listing the provenance of $(basename "$f")"
    [[ "$out" -gt 0 ]] || missing+=("$(basename "$f")")
  elif grep -q 'HTTP 404' <<<"$out"; then
    missing+=("$(basename "$f")")
  else
    transient "could not read the provenance of $(basename "$f") (GitHub API): $out"
  fi
done
if [[ ${#missing[@]} -eq ${#files[@]} ]]; then
  transient "no provenance visible (yet) for any file of $tag"
elif [[ ${#missing[@]} -gt 0 ]]; then
  mismatch "no provenance for ${missing[*]} while the other files of $tag have it"
fi

for f in "${files[@]}"; do
  if ! out="$(gh attestation verify "$f" --repo "$repo" \
    --signer-workflow "$repo/.github/workflows/release.yml" \
    --source-ref refs/heads/main --source-digest "$sha" --deny-self-hosted-runners 2>&1)"; then
    # Errors reaching GitHub or Sigstore are not a verdict on the file.
    if grep -Eiq 'HTTP (5[0-9][0-9]|429)|rate limit|timed? ?out|connection (reset|refused)|TLS handshake|no such host|temporary failure' <<<"$out"; then
      transient "gh attestation verify could not reach its services for $(basename "$f"): $out"
    fi
    mismatch "the provenance of $(basename "$f") does not verify: $out"
  fi
done
echo "release $tag ok: tag on $sha, immutable, checksums and provenance verified"
