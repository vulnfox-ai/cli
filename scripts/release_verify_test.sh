#!/usr/bin/env bash
# Offline tests of scripts/release_verify.sh exit codes with a fake gh and git (no network).
# 0 verified, 1 mismatch (bad release), 2 bad usage, 75 could not check (safe to run again).
# Run: bash scripts/release_verify_test.sh   (also run by go test ./... in internal/releasepolicy)
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
verify="$root/scripts/release_verify.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

SHA=1111111111111111111111111111111111111111
OTHER=2222222222222222222222222222222222222222
TAG=v0.6.0
mkdir -p "$work/bin"

cat >"$work/bin/git" <<'EOF'
#!/usr/bin/env bash
[[ "$1" == ls-remote ]] || { echo "fake git: only ls-remote" >&2; exit 2; }
[[ -f "$FAKE/lsremote.fail" ]] && { echo "fatal: unable to access" >&2; exit 128; }
cat "$FAKE/lsremote"
EOF

cat >"$work/bin/gh" <<'EOF'
#!/usr/bin/env bash
# Fake gh. Failure modes come from files in $FAKE.
case "$1" in
  api)
    case "$2" in
      */releases/tags/*)
        [[ -f "$FAKE/release.fail" ]] && { echo "gh: HTTP 502" >&2; exit 1; }
        cat "$FAKE/release.json" ;;
      */attestations/sha256:*)
        d="${2##*sha256:}"
        [[ -f "$FAKE/att.fail" ]] && { echo "gh: HTTP 503: Service Unavailable" >&2; exit 1; }
        grep -qx "$d" "$FAKE/attested" 2>/dev/null || { echo "gh: Not Found (HTTP 404)" >&2; exit 1; }
        echo 1 ;;
      *) echo "fake gh: unexpected api $2" >&2; exit 2 ;;
    esac ;;
  release)
    [[ "$2" == download ]] || exit 2
    [[ -f "$FAKE/download.fail" ]] && { echo "gh: HTTP 500" >&2; exit 1; }
    dir=""; while [[ $# -gt 0 ]]; do [[ "$1" == --dir ]] && dir="$2"; shift; done
    cp "$FAKE"/dist/* "$dir"/ ;;
  attestation)
    [[ -f "$FAKE/verify.out" ]] && { cat "$FAKE/verify.out" >&2; exit 1; }
    exit 0 ;;
  *) echo "fake gh: unexpected $1" >&2; exit 2 ;;
esac
EOF
chmod +x "$work/bin/git" "$work/bin/gh"

reset() {
  rm -rf "$work/fake"; mkdir -p "$work/fake/dist"
  printf '%s\trefs/tags/%s\n' "$SHA" "$TAG" >"$work/fake/lsremote"
  echo '{"draft":false,"immutable":true}' >"$work/fake/release.json"
  local t
  for t in linux_amd64.tar.gz linux_arm64.tar.gz darwin_amd64.tar.gz darwin_arm64.tar.gz \
    windows_amd64.zip windows_arm64.zip; do
    echo "$t" >"$work/fake/dist/vulnfox_0.6.0_$t"
  done
  (cd "$work/fake/dist" && sha256sum vulnfox_* >checksums.txt)
  (cd "$work/fake/dist" && sha256sum ./* | awk '{ print $1 }') >"$work/fake/attested"
}

pass=0
expect() { # want_code name [want_text]
  local out rc=0
  out="$(PATH="$work/bin:$PATH" FAKE="$work/fake" REPO=vulnfox-ai/cli bash "$verify" "${ARGS[@]}" 2>&1)" || rc=$?
  if [[ "$rc" != "$1" ]]; then echo "FAIL: $2: exit $rc, want $1"; echo "$out"; exit 1; fi
  if [[ -n "${3:-}" ]] && ! grep -Fq -- "$3" <<<"$out"; then
    echo "FAIL (wrong reason): $2: want '$3'"; echo "$out"; exit 1
  fi
  pass=$((pass + 1))
}
ARGS=("$TAG" "$SHA")

reset; expect 0 "good release" "release v0.6.0 ok"
ARGS=(0.6.0 "$SHA"); reset; expect 2 "tag without v" "bad tag"
ARGS=("$TAG"); reset; expect 2 "missing sha" "usage"
ARGS=("$TAG" "$SHA")

# Could not check: 75, safe to run again.
reset; touch "$work/fake/lsremote.fail"; expect 75 "ls-remote fails" "TRANSIENT"
reset; : >"$work/fake/lsremote"; expect 75 "tag not visible yet" "not visible"
reset; touch "$work/fake/release.fail"; expect 75 "release API 5xx" "could not read release"
reset; echo '<html>' >"$work/fake/release.json"; expect 75 "garbage from the API" "GitHub API"
reset; touch "$work/fake/download.fail"; expect 75 "download fails" "could not download"
reset; touch "$work/fake/att.fail"; expect 75 "attestations API 5xx" "could not read the provenance"
reset; : >"$work/fake/attested"; expect 75 "no provenance visible yet" "no provenance visible"
reset; echo "Error: HTTP 503 from tuf-repo-cdn.sigstore.dev" >"$work/fake/verify.out"; expect 75 "sigstore down" "could not reach"
reset; echo "Error: rate limit exceeded" >"$work/fake/verify.out"; expect 75 "rate limited" "could not reach"

# Mismatch: 1, the release is bad.
reset; printf '%s\trefs/tags/%s\n' "$OTHER" "$TAG" >"$work/fake/lsremote"; expect 1 "tag on another commit" "MISMATCH: tag v0.6.0 points to $OTHER"
reset; echo '{"draft":true,"immutable":false}' >"$work/fake/release.json"; expect 1 "still a draft" "is a draft"
reset; echo '{"draft":false}' >"$work/fake/release.json"; expect 1 "not immutable" "not immutable"
reset; echo tampered >"$work/fake/dist/vulnfox_0.6.0_linux_amd64.tar.gz"; expect 1 "file swapped" "do not match its checksums.txt"
reset; rm "$work/fake/dist/vulnfox_0.6.0_windows_arm64.zip"; expect 1 "file missing" "MISMATCH"
reset; sed -i.bak 1d "$work/fake/attested"; expect 1 "one file without provenance" "while the other files"
reset; echo "Error: verifying with issuer: signer workflow does not match" >"$work/fake/verify.out"; expect 1 "wrong signer" "does not verify"

echo "release_verify: $pass cases passed"
