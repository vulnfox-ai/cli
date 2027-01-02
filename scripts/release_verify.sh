#!/usr/bin/env bash
# Checks a published release from the outside, like a user would (anyone can run it, no secret).
# Usage: bash scripts/release_verify.sh vX.Y.Z <full commit sha>
# Needs: git, jq, awk, sed, grep, head, tr, sort, cat, dirname, basename, mktemp, sha256sum (or shasum), and gh
# 2.67 or later for `gh attestation verify`, with a session (gh auth login, or GH_TOKEN).
#
# Exit codes (release.yml and docs/RELEASING.md act on them):
#   0   verified.
#   1   MISMATCH: the published release is not what it must be. Running again will not change
#       that: treat the release as bad.
#   2   could not run here: bad usage, a missing or too old tool, no gh session, or no
#       permission (HTTP 401/403 that is not a rate limit). Not a verdict on the release: fix
#       the environment and run again.
#   75  could not check (GitHub API or network error, or the provenance is not visible yet in
#       the first PROVENANCE_GRACE seconds after publishing). Nothing was found wrong: safe to
#       run again later.
# Any other failure of a command that is not handled below is reported as exit 2 (the ERR trap):
# never 1, which only a real mismatch returns, and never a code outside this contract.
set -Eeuo pipefail

# Provenance is signed before the draft is created, so a release this old with no provenance at
# all was never attested (made or changed by hand): a mismatch, not "not visible yet".
PROVENANCE_GRACE=1800

mismatch() { echo "MISMATCH: $*" >&2; exit 1; }
env_fail() { echo "ENVIRONMENT (not a verdict on the release): $*" >&2; exit 2; }
transient() { echo "TRANSIENT (safe to run again): $*" >&2; exit 75; }
# In a subshell only pass the status on (Bash 3.2 also fires ERR in a command substitution that
# is handled with ||); the main shell turns it into exit 2.
trap 'rc=$? cmd=$BASH_COMMAND; [[ ${BASH_SUBSHELL:-0} -eq 0 ]] || exit "$rc"; env_fail "unexpected failure (exit $rc) at line $LINENO: $cmd"' ERR
# A failed gh call is never a verdict by itself: a rate limit exits 75, a local or permission
# problem (auth, 403, missing subcommand, trust root) exits 2, anything else (network, API) 75.
# Order matters: GitHub answers a rate limit with 403 too, and that one is transient.
rate_errors='rate limit|HTTP 429'
env_errors='unknown command|not logged in|gh auth login|authentication|bad credentials|HTTP 401|HTTP 403|Resource not accessible|forbidden|trusted root'
# Errors reaching GitHub or Sigstore, including the Go forms gh prints (context deadline
# exceeded, EOF, context canceled, connection closed).
transport_errors='HTTP (5[0-9][0-9]|429)|rate limit|timed? ?out|deadline exceeded|context canceled|(^|[^[:alnum:]])EOF([^[:alnum:]]|$)|connection (reset|refused|closed)|broken pipe|TLS handshake|no such host|network is unreachable|temporary failure'
not_verdict() { # message output
  grep -Eiq "$rate_errors" <<<"$2" && transient "$1: $2"
  grep -Eiq "$env_errors" <<<"$2" && env_fail "$1: $2"
  transient "$1: $2"
}
# After the release is confirmed published and immutable it will never change: a failure that is
# not a rate limit, a local or permission problem, or a transport error is a verdict.
final_verdict() { # message output
  grep -Eiq "$rate_errors" <<<"$2" && transient "$1 (rate limited): $2"
  grep -Eiq "$env_errors" <<<"$2" && env_fail "$1: $2"
  grep -Eiq "$transport_errors" <<<"$2" && transient "$1 (could not reach GitHub or Sigstore): $2"
  mismatch "$1: $2"
}

[[ $# -eq 2 ]] || env_fail "usage: $0 vX.Y.Z <full commit sha>"
tag="$1"
sha="$2"
repo="${REPO:-vulnfox-ai/cli}"
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || env_fail "bad tag '$tag'"
[[ "$sha" =~ ^[0-9a-f]{40}$ ]] || env_fail "bad sha"

# 0. Prerequisites, before touching the network (all of these are local).
for tool in git gh jq awk sed grep head tr sort cat dirname basename mktemp; do
  command -v "$tool" >/dev/null || env_fail "$tool is not installed"
done
command -v sha256sum >/dev/null || command -v shasum >/dev/null || env_fail "sha256sum (or shasum) is not installed"
root="$(cd "$(dirname "$0")/.." && pwd)" || env_fail "could not find the folder of $0"
[[ -f "$root/scripts/release_check_dist.sh" ]] || env_fail "scripts/release_check_dist.sh not found next to $0"
ghv="$(gh --version 2>/dev/null | sed -n 's/^gh version \([0-9][0-9]*\)\.\([0-9][0-9]*\).*/\1 \2/p' | head -n 1)" || ghv=""
read -r ghmaj ghmin <<<"${ghv:-0 0}"
if ((ghmaj < 2 || (ghmaj == 2 && ghmin < 67))) || ! gh attestation verify --help >/dev/null 2>&1; then
  env_fail "gh 2.67 or later with 'gh attestation verify' is needed (got: $(gh --version 2>/dev/null | head -n 1))"
fi
gh auth token >/dev/null 2>&1 || env_fail "gh has no session: run gh auth login, or set GH_TOKEN"

work="$(mktemp -d)" || env_fail "mktemp failed"
trap 'rm -rf "$work"' EXIT
err="$work/err"

sha256() {
  if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | awk '{ print $1 }'
}

# 1. The tag points to the reviewed commit.
# stderr apart: a git warning must never be parsed as the tag's commit. An annotated tag has a
# peeled line (refs/tags/vX.Y.Z^{}) with the commit; a lightweight tag only the plain one.
refs="$(git ls-remote "https://github.com/$repo.git" "refs/tags/$tag" "refs/tags/$tag^{}" 2>"$err")" ||
  transient "git ls-remote failed for $repo: $(cat "$err")"
remote="$(awk -v t="refs/tags/$tag" '$2 == t "^{}" { peeled = $1 } $2 == t { plain = $1 }
  END { print (peeled != "" ? peeled : plain) }' <<<"$refs")"
[[ -z "$remote" || "$remote" =~ ^[0-9a-f]{40}$ ]] ||
  transient "could not parse git ls-remote for $tag (got '$remote'): not a verdict"
if [[ -z "$remote" ]]; then
  # No tag. If the release is there, the tag will never appear: that is a broken release.
  if gh api "repos/$repo/releases/tags/$tag" >/dev/null 2>"$err"; then
    mismatch "tag $tag does not exist on $repo although release $tag does"
  elif grep -q 'HTTP 404' "$err"; then
    transient "neither tag $tag nor its release is visible on $repo (yet)"
  else
    not_verdict "tag $tag is missing and the release could not be read (GitHub API)" "$(cat "$err")"
  fi
fi
[[ "$remote" == "$sha" ]] || mismatch "tag $tag points to $remote, not $sha"

# 2. Published (not a draft) and immutable.
rel="$(gh api "repos/$repo/releases/tags/$tag" 2>"$err")" ||
  not_verdict "could not read release $tag (GitHub API)" "$(cat "$err")"
state="$(jq -r '[(.draft | tostring), ((.immutable // false) | tostring)] | join(" ")' <<<"$rel" 2>/dev/null)" ||
  transient "unreadable answer from the GitHub API for release $tag"
case "$state" in
  "false true") ;;
  "true "*) mismatch "release $tag is a draft" ;;
  "false false") mismatch "release $tag is not immutable (enable immutable releases before publishing)" ;;
  *) transient "unexpected answer from the GitHub API for release $tag ($state)" ;;
esac

# 3. Exactly the seven files, same checksums, and build provenance from release.yml on main at
# that commit. From here on the release is published and immutable: it cannot change any more.
want="checksums.txt"
for t in linux_amd64.tar.gz linux_arm64.tar.gz darwin_amd64.tar.gz darwin_arm64.tar.gz \
  windows_amd64.zip windows_arm64.zip; do
  want+=$'\n'"vulnfox_${tag#v}_${t}"
done
want="$(sort <<<"$want")"
assets="$(jq -r '.assets // empty | .[].name' <<<"$rel" 2>/dev/null | sort)" ||
  transient "unreadable asset list from the GitHub API for release $tag"
if [[ "$assets" != "$want" ]]; then
  extra="$(grep -vxF -f <(printf '%s\n' "$want") <<<"$assets" | tr '\n' ' ')" || extra=""
  gone="$(grep -vxF -f <(printf '%s\n' "$assets") <<<"$want" | tr '\n' ' ')" || gone=""
  mismatch "release $tag must have exactly the six archives and checksums.txt as assets (unexpected: ${extra:-none}; missing: ${gone:-none})"
fi
tmp="$work/dist"
mkdir "$tmp"
out="$(gh release download "$tag" --repo "$repo" --dir "$tmp" 2>&1)" ||
  final_verdict "could not download the files of the published, immutable $tag" "$out"
# release_check_dist.sh: 1 is wrong contents, 2 (or anything else) is "could not check here".
rc=0
bash "$root/scripts/release_check_dist.sh" "$tmp" "${tag#v}" || rc=$?
case "$rc" in
  0) ;;
  1) mismatch "the files of $tag do not match its checksums.txt (see above)" ;;
  *) env_fail "release_check_dist.sh could not check the files of $tag (exit $rc, see above)" ;;
esac

# The draft job attests all seven files in one step, so they become visible together: some
# visible and some not is a mismatch; none visible is "not yet" (transient) only in the first
# PROVENANCE_GRACE seconds after publishing, and a mismatch after that.
files=("$tmp"/*.tar.gz "$tmp"/*.zip "$tmp"/checksums.txt)
missing=()
for f in "${files[@]}"; do
  if out="$(gh api "repos/$repo/attestations/sha256:$(sha256 "$f")" --jq '.attestations | length' 2>"$err")"; then
    [[ "$out" =~ ^[0-9]+$ ]] || transient "unexpected answer listing the provenance of $(basename "$f")"
    [[ "$out" -gt 0 ]] || missing+=("$(basename "$f")")
  elif grep -q 'HTTP 404' "$err"; then
    missing+=("$(basename "$f")")
  else
    not_verdict "could not read the provenance of $(basename "$f") (GitHub API)" "$(cat "$err")"
  fi
done
if [[ ${#missing[@]} -eq ${#files[@]} ]]; then
  age="$(jq -r '.published_at // empty | now - fromdateiso8601 | floor' <<<"$rel" 2>/dev/null)" || age=""
  [[ "$age" =~ ^-?[0-9]+$ ]] ||
    transient "no provenance visible for any file of $tag, and its publish time could not be read"
  if ((age > PROVENANCE_GRACE)); then
    mismatch "no provenance for any file of $tag, published $((age / 60)) minutes ago: it was never attested by release.yml"
  fi
  transient "no provenance visible yet for any file of $tag, published $age seconds ago (it can take a few minutes)"
elif [[ ${#missing[@]} -gt 0 ]]; then
  mismatch "no provenance for ${missing[*]} while the other files of $tag have it"
fi

for f in "${files[@]}"; do
  if ! out="$(gh attestation verify "$f" --repo "$repo" \
    --signer-workflow "$repo/.github/workflows/release.yml" \
    --source-ref refs/heads/main --source-digest "$sha" --deny-self-hosted-runners 2>&1)"; then
    # Local problems and errors reaching GitHub or Sigstore are not a verdict on the file.
    if grep -Eiq "$rate_errors" <<<"$out"; then
      transient "gh attestation verify was rate limited for $(basename "$f"): $out"
    fi
    if grep -Eiq "$env_errors" <<<"$out"; then
      env_fail "gh attestation verify could not run for $(basename "$f"): $out"
    fi
    if grep -Eiq "$transport_errors" <<<"$out"; then
      transient "gh attestation verify could not reach its services for $(basename "$f"): $out"
    fi
    mismatch "the provenance of $(basename "$f") does not verify: $out"
  fi
done
echo "release $tag ok: tag on $sha, immutable, checksums and provenance verified"
