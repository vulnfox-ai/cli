#!/usr/bin/env bash
# Offline tests of scripts/release_verify.sh exit codes with a fake gh and git (no network).
# 0 verified, 1 mismatch (bad release), 2 could not run here (usage, tools, no session),
# 75 could not check (safe to run again).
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
[[ -f "$FAKE/lsremote.warn" ]] && echo "warning: redirecting to https://github.com/vulnfox-ai/cli.git/" >&2
exit 0
EOF

cat >"$work/bin/gh" <<'EOF'
#!/usr/bin/env bash
# Fake gh. Failure modes come from files in $FAKE.
case "$1" in
  --version) echo "gh version $(cat "$FAKE/version" 2>/dev/null || echo 2.108.0) (2026-12-16)" ;;
  auth)
    [[ -f "$FAKE/noauth" ]] && exit 1
    echo ghs_fake ;;
  api)
    [[ -f "$FAKE/api.auth" ]] && { echo "gh: To get started with GitHub CLI, please run:  gh auth login" >&2; exit 4; }
    [[ -f "$FAKE/api.403" ]] && { echo "gh: Resource not accessible by integration (HTTP 403)" >&2; exit 1; }
    [[ -f "$FAKE/api.ratelimit" ]] && { echo "gh: API rate limit exceeded for installation ID 1. (HTTP 403)" >&2; exit 1; }
    case "$2" in
      */releases/tags/*)
        [[ -f "$FAKE/release.fail" ]] && { echo "gh: HTTP 502" >&2; exit 1; }
        [[ -f "$FAKE/release.404" ]] && { echo "gh: Not Found (HTTP 404)" >&2; exit 1; }
        cat "$FAKE/release.json" ;;
      */git/ref/tags/*)
        [[ -f "$FAKE/ref.json" ]] || { echo "gh: Not Found (HTTP 404)" >&2; exit 1; }
        cat "$FAKE/ref.json" ;;
      */git/tags/*)
        [[ -f "$FAKE/tagobj.fail" ]] && { echo "gh: HTTP 502" >&2; exit 1; }
        cat "$FAKE/tagobj.json" ;;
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
    [[ -f "$FAKE/download.out" ]] && { cat "$FAKE/download.out" >&2; exit 1; }
    dir=""; while [[ $# -gt 0 ]]; do [[ "$1" == --dir ]] && dir="$2"; shift; done
    cp -R "$FAKE"/dist/. "$dir"/
    [[ -f "$FAKE/unreadable" ]] && chmod 000 "$dir/vulnfox_0.6.0_linux_amd64.tar.gz"
    true ;;
  attestation)
    if [[ " $* " == *" --help "* ]]; then
      [[ -f "$FAKE/noattest" ]] && { echo 'unknown command "attestation" for "gh"' >&2; exit 1; }
      exit 0
    fi
    [[ -f "$FAKE/verify.out" ]] && { cat "$FAKE/verify.out" >&2; exit 1; }
    exit 0 ;;
  *) echo "fake gh: unexpected $1" >&2; exit 2 ;;
esac
EOF
chmod +x "$work/bin/git" "$work/bin/gh"

reset() {
  rm -rf "$work/fake"; mkdir -p "$work/fake/dist"
  printf '%s\trefs/tags/%s\n' "$SHA" "$TAG" >"$work/fake/lsremote"
  local t
  for t in linux_amd64.tar.gz linux_arm64.tar.gz darwin_amd64.tar.gz darwin_arm64.tar.gz \
    windows_amd64.zip windows_arm64.zip; do
    echo "$t" >"$work/fake/dist/vulnfox_0.6.0_$t"
  done
  (cd "$work/fake/dist" && sha256sum vulnfox_* >checksums.txt)
  (cd "$work/fake/dist" && sha256sum ./* | awk '{ print $1 }') >"$work/fake/attested"
  release_json "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
}
# release.json as the API returns it: published, immutable, the seven assets, published_at $1.
release_json() {
  (cd "$work/fake/dist" && ls) | jq -R . | jq -s --arg p "$1" \
    '{draft: false, immutable: true, published_at: $p, assets: map({name: .})}' >"$work/fake/release.json"
}
# The same, with one more asset in the API answer (and so in the download).
extra_asset() { echo "$2" >"$work/fake/dist/$1"; release_json "$(date -u +%Y-%m-%dT%H:%M:%SZ)"; }
OLD=2026-01-01T00:00:00Z

# A PATH without jq: links to everything the script needs except jq.
mkdir -p "$work/nojq"
for tool in bash git awk sed grep tail head tr cat cp ls mkdir mktemp rm dirname basename sort find sha256sum; do
  p="$(command -v "$tool")" && ln -sf "$p" "$work/nojq/$tool"
done
ln -sf "$work/bin/gh" "$work/nojq/gh"
ln -sf "$work/bin/git" "$work/nojq/git"

pass=0
SYSPATH="$PATH"
expect() { # want_code name [want_text]
  local out rc=0
  out="$(PATH="$work/bin:$SYSPATH" FAKE="$work/fake" REPO=vulnfox-ai/cli bash "$verify" "${ARGS[@]}" 2>&1)" || rc=$?
  if [[ "$rc" != "$1" ]]; then echo "FAIL: $2: exit $rc, want $1"; echo "$out"; exit 1; fi
  if [[ -n "${3:-}" ]] && ! grep -Fq -- "$3" <<<"$out"; then
    echo "FAIL (wrong reason): $2: want '$3'"; echo "$out"; exit 1
  fi
  pass=$((pass + 1))
}
ARGS=("$TAG" "$SHA")

reset; expect 0 "good release" "release v0.6.0 ok"
reset; touch "$work/fake/lsremote.warn"; expect 0 "git warning on stderr" "release v0.6.0 ok"
reset; printf '%s\trefs/tags/%s\n%s\trefs/tags/%s^{}\n' "$OTHER" "$TAG" "$SHA" "$TAG" >"$work/fake/lsremote"; expect 0 "annotated tag (peeled line wins)" "release v0.6.0 ok"
reset; printf '%s\trefs/tags/%s^{}\n%s\trefs/tags/%s\n' "$SHA" "$TAG" "$OTHER" "$TAG" >"$work/fake/lsremote"; expect 0 "annotated tag, peeled line first" "release v0.6.0 ok"
ARGS=(0.6.0 "$SHA"); reset; expect 2 "tag without v" "bad tag"
ARGS=("$TAG"); reset; expect 2 "missing sha" "usage"
ARGS=("$TAG" "$SHA")

# Could not run here: 2, fix the environment (never a mismatch, never "look at the API").
reset; echo 2.66.1 >"$work/fake/version"; expect 2 "gh older than 2.67" "gh 2.67 or later"
reset; touch "$work/fake/noattest"; expect 2 "gh without attestation" "gh 2.67 or later"
reset; touch "$work/fake/noauth"; expect 2 "gh without a session" "gh has no session"
reset; touch "$work/fake/api.auth"; expect 2 "auth error from an API call" "ENVIRONMENT"
reset; echo 'unknown command "verify" for "gh attestation"' >"$work/fake/verify.out"; expect 2 "verify subcommand missing" "ENVIRONMENT"
reset; echo "Error: failed to load trusted root" >"$work/fake/verify.out"; expect 2 "no trust root" "ENVIRONMENT"
reset; touch "$work/fake/api.403"; expect 2 "permission denied (403)" "ENVIRONMENT"
reset; echo "Error: HTTP 403: Resource not accessible by integration" >"$work/fake/verify.out"; expect 2 "verify without attestations: read" "ENVIRONMENT"
reset; touch "$work/fake/unreadable"; expect 2 "release_check_dist.sh cannot read a file" "release_check_dist.sh could not check"
reset; SYSPATH="$work/nojq"; expect 2 "jq not installed" "jq is not installed"; SYSPATH="$PATH"
# A PATH without sed (used to read gh --version): named as missing, not exit 127.
mkdir -p "$work/nosed"
for f in "$work/nojq"/*; do [[ "$(basename "$f")" == sed ]] || ln -sf "$(readlink "$f")" "$work/nosed/"; done
ln -sf "$(command -v jq)" "$work/nosed/jq"
reset; SYSPATH="$work/nosed"; expect 2 "sed not installed" "sed is not installed"; SYSPATH="$PATH"
# An unguarded command that fails (here mkdir) is exit 2 from the ERR trap, never 1 (mismatch).
mkdir -p "$work/badmkdir"; printf '#!/bin/sh\necho "mkdir: No space left on device" >&2\nexit 1\n' >"$work/badmkdir/mkdir"
chmod +x "$work/badmkdir/mkdir"
reset; SYSPATH="$work/badmkdir:$PATH"; expect 2 "unexpected failure (ERR trap)" "unexpected failure (exit 1)"; SYSPATH="$PATH"

# Could not check: 75, safe to run again.
reset; touch "$work/fake/lsremote.fail"; expect 75 "ls-remote fails" "TRANSIENT"
reset; : >"$work/fake/lsremote"; touch "$work/fake/release.404"; expect 75 "neither tag nor release visible yet" "neither tag"
reset; : >"$work/fake/lsremote"; touch "$work/fake/release.fail"; expect 75 "no tag, release API 5xx" "could not be read"
reset; touch "$work/fake/release.fail"; expect 75 "release API 5xx" "could not read release"
reset; echo '<html>' >"$work/fake/release.json"; expect 75 "garbage from the API" "GitHub API"
reset; touch "$work/fake/api.ratelimit"; expect 75 "rate limit answered with 403" "TRANSIENT"
reset; echo "garbage refs/tags/v0.6.0" >"$work/fake/lsremote"; expect 75 "unparsable ls-remote" "could not parse"
reset; touch "$work/fake/download.fail"; expect 75 "download fails" "could not download"
reset; touch "$work/fake/att.fail"; expect 75 "attestations API 5xx" "could not read the provenance"
reset; : >"$work/fake/attested"; expect 75 "no provenance visible yet (just published)" "no provenance visible yet"
reset; : >"$work/fake/attested"; release_json ""; jq 'del(.published_at)' "$work/fake/release.json" >"$work/fake/r" && mv "$work/fake/r" "$work/fake/release.json"
expect 75 "no provenance, publish time unknown" "publish time could not be read"
reset; echo "Error: context deadline exceeded" >"$work/fake/verify.out"; expect 75 "verify: Go timeout" "could not reach"
reset; echo "Error: Get \"https://tuf-repo-cdn.sigstore.dev/\": EOF" >"$work/fake/verify.out"; expect 75 "verify: EOF" "could not reach"
reset; echo "Error: unexpected EOF" >"$work/fake/verify.out"; expect 75 "verify: unexpected EOF" "could not reach"
reset; echo "Error: context canceled" >"$work/fake/verify.out"; expect 75 "verify: context canceled" "could not reach"
reset; echo "Error: http2: server sent GOAWAY and closed the connection; connection closed" >"$work/fake/verify.out"; expect 75 "verify: connection closed" "could not reach"
reset; echo "gh: Get \"https://objects.githubusercontent.com/...\": context deadline exceeded" >"$work/fake/download.out"; expect 75 "download: Go timeout" "could not reach GitHub"
reset; echo "Error: HTTP 503 from tuf-repo-cdn.sigstore.dev" >"$work/fake/verify.out"; expect 75 "sigstore down" "could not reach"
reset; echo "Error: rate limit exceeded" >"$work/fake/verify.out"; expect 75 "rate limited" "rate limited"

# Mismatch: 1, the release is bad.
reset; printf '%s\trefs/tags/%s\n%s\trefs/tags/%s^{}\n' "$SHA" "$TAG" "$OTHER" "$TAG" >"$work/fake/lsremote"; expect 1 "annotated tag on another commit" "points to $OTHER"
reset; printf '%s\trefs/tags/%s\n' "$OTHER" "$TAG" >"$work/fake/lsremote"; expect 1 "tag on another commit" "MISMATCH: tag v0.6.0 points to $OTHER"
reset; : >"$work/fake/lsremote"; expect 1 "release without its tag" "does not exist on vulnfox-ai/cli although release"
reset; echo '{"draft":true,"immutable":false}' >"$work/fake/release.json"; expect 1 "still a draft" "is a draft"
reset; echo '{"draft":false}' >"$work/fake/release.json"; expect 1 "not immutable" "not immutable"
reset; echo tampered >"$work/fake/dist/vulnfox_0.6.0_linux_amd64.tar.gz"; expect 1 "file swapped" "do not match its checksums.txt"
reset; rm "$work/fake/dist/vulnfox_0.6.0_windows_arm64.zip"; expect 1 "file missing" "MISMATCH"
reset; sed -i.bak 1d "$work/fake/attested"; expect 1 "one file without provenance" "while the other files"
reset; echo "Error: verifying with issuer: signer workflow does not match" >"$work/fake/verify.out"; expect 1 "wrong signer" "does not verify"
reset; extra_asset install.sh 'echo hi'; expect 1 "extra asset that is not an archive" "exactly the six archives and checksums.txt as assets"
reset; extra_asset README.txt notes; expect 1 "extra text asset" "unexpected: README.txt ; missing: none"
reset; rm "$work/fake/dist/vulnfox_0.6.0_windows_arm64.zip"; release_json "$OLD"; expect 1 "asset missing from the API" "missing: vulnfox_0.6.0_windows_arm64.zip"
reset; release_json "$OLD"; echo x >"$work/fake/dist/install.sh"; expect 1 "extra file in the download only" "do not match its checksums.txt"
reset; : >"$work/fake/attested"; release_json "$OLD"; expect 1 "no provenance long after publishing" "never attested"
reset; echo "release asset vulnfox_0.6.0_linux_amd64.tar.gz not found" >"$work/fake/download.out"; expect 1 "download: asset gone, published and immutable" "published, immutable"

# scripts/release_tag_commit.sh (used by release.yml after publishing): follows annotated tags.
TAGOBJ=3333333333333333333333333333333333333333
tagcommit() { # want_code want_output name
  local out rc=0
  out="$(PATH="$work/bin:$SYSPATH" FAKE="$work/fake" bash "$root/scripts/release_tag_commit.sh" vulnfox-ai/cli "$TAG" 2>&1)" || rc=$?
  if [[ "$rc" != "$1" ]] || ! grep -Fq -- "$2" <<<"$out"; then
    echo "FAIL: release_tag_commit $3: exit $rc, want $1 with '$2'"; echo "$out"; exit 1
  fi
  pass=$((pass + 1))
}
reset; echo "{\"object\":{\"type\":\"commit\",\"sha\":\"$SHA\"}}" >"$work/fake/ref.json"; tagcommit 0 "$SHA" "lightweight tag"
reset; echo "{\"object\":{\"type\":\"tag\",\"sha\":\"$TAGOBJ\"}}" >"$work/fake/ref.json"
echo "{\"object\":{\"type\":\"commit\",\"sha\":\"$SHA\"}}" >"$work/fake/tagobj.json"; tagcommit 0 "$SHA" "annotated tag (not the tag object)"
reset; tagcommit 3 "does not exist" "no tag"
reset; echo "{\"object\":{\"type\":\"tag\",\"sha\":\"$TAGOBJ\"}}" >"$work/fake/ref.json"; touch "$work/fake/tagobj.fail"; tagcommit 1 "could not read tag object" "tag object API 5xx"
reset; echo "{\"object\":{\"type\":\"tag\",\"sha\":\"$TAGOBJ\"}}" >"$work/fake/ref.json"; cp "$work/fake/ref.json" "$work/fake/tagobj.json"; tagcommit 1 "too many nested tags" "tag loop"
reset; echo "{\"object\":{\"type\":\"tree\",\"sha\":\"$SHA\"}}" >"$work/fake/ref.json"; tagcommit 1 "not a commit" "tag on a tree"

echo "release_verify: $pass cases passed"
