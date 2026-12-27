#!/usr/bin/env bash
# Offline tests of scripts/release_guard.sh with a fake gh (no network, no token).
# Run: bash scripts/release_guard_test.sh   (also run by go test ./... in internal/releasepolicy)
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
guard="$root/scripts/release_guard.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

SHA_OK=1111111111111111111111111111111111111111
SHA_OLD=2222222222222222222222222222222222222222
CHECKS=$'test\ngoreleaser-check\ninstall-script (ubuntu-24.04)\ninstall-script (macos-latest)'

cat >"$work/gh" <<'EOF'
#!/usr/bin/env bash
# Fake gh: answers `gh api <endpoint>` from the JSON files in $FAKE.
[[ "$1" == api ]] || { echo "fake gh: only api" >&2; exit 2; }
ep="$2"
case "$ep" in
  */commits/main) f=head.json ;;
  */pulls) f=pulls.json ;;
  */check-runs*) f=checks.json ;;
  */git/matching-refs/tags/v) f=tags.json ;;
  */releases/tags/*) f=release.json ;;
  *) echo "fake gh: unexpected $ep" >&2; exit 2 ;;
esac
[[ -f "$FAKE/$f" ]] || { echo '{"message":"Not Found"}'; exit 1; }
cat "$FAKE/$f"
EOF
chmod +x "$work/gh"

check() { # name status conclusion [app]
  printf '{"name":"%s","status":"%s","conclusion":%s,"app":{"id":%s}}' "$1" "$2" "$3" "${4:-15368}"
}

reset() {
  rm -rf "$work/fake" "$work/notes"
  mkdir -p "$work/fake" "$work/notes"
  echo "notes" >"$work/notes/v0.6.0.md"
  echo "{\"sha\":\"$SHA_OK\"}" >"$work/fake/head.json"
  echo "[{\"number\":12,\"merged_at\":\"2026-12-26T00:00:00Z\",\"base\":{\"ref\":\"main\"},\"merge_commit_sha\":\"$SHA_OK\"}]" \
    >"$work/fake/pulls.json"
  {
    printf '{"check_runs":['
    check test completed '"success"'; printf ','
    check goreleaser-check completed '"success"'; printf ','
    check 'install-script (ubuntu-24.04)' completed '"success"'; printf ','
    check 'install-script (macos-latest)' completed '"success"'
    printf ']}'
  } >"$work/fake/checks.json"
  echo '[{"ref":"refs/tags/v0.4.0"},{"ref":"refs/tags/v0.5.0"},{"ref":"refs/tags/v0.10.0-rc"}]' \
    >"$work/fake/tags.json"
}

run_guard() {
  env -i PATH="$PATH" HOME="$HOME" GH="$work/gh" FAKE="$work/fake" NOTES_DIR="$work/notes" \
    VERSION="${VERSION:-0.6.0}" SHA="${SHA:-$SHA_OK}" GITHUB_REPOSITORY=vulnfox-ai/cli \
    GITHUB_EVENT_NAME="${EVENT:-workflow_dispatch}" GITHUB_REF="${REF:-refs/heads/main}" \
    GITHUB_SHA="${RUN_SHA:-$SHA_OK}" GITHUB_ACTOR_ID="${ACTOR:-4028336}" OWNER_ACTOR_ID=4028336 \
    REQUIRED_CHECKS="$CHECKS" bash "$guard"
}

pass=0
ok() { # description
  if out="$(run_guard 2>&1)"; then pass=$((pass + 1)); else
    echo "FAIL (should pass): $1"; echo "$out"; exit 1
  fi
}
no() { # description expected-message
  if out="$(run_guard 2>&1)"; then
    echo "FAIL (should be refused): $1"; echo "$out"; exit 1
  fi
  if ! grep -Fq -- "$2" <<<"$out"; then
    echo "FAIL (wrong reason): $1: want '$2'"; echo "$out"; exit 1
  fi
  pass=$((pass + 1))
}

reset; ok "owner, main head, merged PR, checks green, new version"
reset; out="$(run_guard)"; [[ "$out" == "tag=v0.6.0" ]] || { echo "FAIL: output $out"; exit 1; }

reset; VERSION=v0.6.0 no "version with v" "version must be X.Y.Z"
reset; VERSION=0.6.0-rc.1 no "pre-release" "version must be X.Y.Z"
reset; VERSION='0.6.0;id' no "injection in version" "version must be X.Y.Z"
reset; SHA=abc123 no "short sha" "full 40-character"
reset; EVENT=push no "push event" "only workflow_dispatch"
reset; EVENT=pull_request no "pull_request event" "only workflow_dispatch"
reset; REF=refs/heads/feature no "other branch" "dispatch it from main"
reset; REF=refs/tags/v0.6.0 no "a tag ref" "dispatch it from main"
reset; ACTOR=123 no "not the owner" "only the owner"
reset; RUN_SHA=$SHA_OLD no "run on another commit" "main moved"
reset; echo "{\"sha\":\"$SHA_OLD\"}" >"$work/fake/head.json"; no "not the head of main" "is not the head of main"
reset; echo '[]' >"$work/fake/pulls.json"; no "pushed without a PR" "merge commit of a pull request"
reset; sed -i.bak 's/"merged_at":"[^"]*"/"merged_at":null/' "$work/fake/pulls.json"; no "PR not merged" "merge commit of a pull request"
reset; sed -i.bak 's/"ref":"main"/"ref":"dev"/' "$work/fake/pulls.json"; no "PR into another branch" "merge commit of a pull request"
reset; sed -i.bak "s/\"merge_commit_sha\":\"$SHA_OK\"/\"merge_commit_sha\":\"$SHA_OLD\"/" "$work/fake/pulls.json"; no "PR merged elsewhere" "merge commit of a pull request"
reset; sed -i.bak 's/"name":"test","status":"completed","conclusion":"success"/"name":"test","status":"completed","conclusion":"failure"/' "$work/fake/checks.json"; no "failed check" "check 'test' did not pass"
reset; sed -i.bak 's/"name":"goreleaser-check","status":"completed","conclusion":"success"/"name":"goreleaser-check","status":"in_progress","conclusion":null/' "$work/fake/checks.json"; no "running check" "check 'goreleaser-check' did not pass"
reset; sed -i.bak 's/"name":"install-script (macos-latest)"/"name":"other"/' "$work/fake/checks.json"; no "missing check" "check 'install-script (macos-latest)' did not run"
reset; sed -i.bak 's/"name":"test","status":"completed","conclusion":"success","app":{"id":15368}/"name":"test","status":"completed","conclusion":"success","app":{"id":999}/' "$work/fake/checks.json"; no "check from another app" "check 'test' did not run"
reset; echo '[{"ref":"refs/tags/v0.5.0"},{"ref":"refs/tags/v0.6.0"}]' >"$work/fake/tags.json"; no "tag exists" "tag v0.6.0 already exists"
reset; echo '{"tag_name":"v0.6.0"}' >"$work/fake/release.json"; no "release exists" "release for v0.6.0 already exists"
reset; VERSION=0.5.1 no "missing notes" "missing release notes"
reset; echo notes >"$work/notes/v0.4.9.md"; VERSION=0.4.9 no "lower version" "not higher than the latest release 0.5.0"
reset; echo notes >"$work/notes/v0.5.0.md"; VERSION=0.5.0 no "same version" "tag v0.5.0 already exists"
reset; echo '[{"ref":"refs/tags/v0.9.0"}]' >"$work/fake/tags.json"; no "lower than 0.9.0 (numeric order)" "not higher than the latest release 0.9.0"
reset; echo '[{"ref":"refs/tags/v0.10.0"}]' >"$work/fake/tags.json"; echo notes >"$work/notes/v0.9.9.md"; VERSION=0.9.9 no "0.9.9 below 0.10.0" "not higher than the latest release 0.10.0"
reset; : >"$work/notes/v0.6.0.md"; no "empty notes" "missing release notes"

echo "release_guard: $pass cases passed"
