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
PR_HEAD=3333333333333333333333333333333333333333
PARENT=4444444444444444444444444444444444444444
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
  */compare/*) f=compare.json; echo "$ep" >>"$FAKE/calls" ;;
  */actions/runs\?*) f=runs.json; echo "$ep" >>"$FAKE/calls" ;;
  */rules/branches/main) f=rules.json ;;
  */commits/3333333333333333333333333333333333333333) f=headcommit.json ;;
  */commits/*) f=commit.json ;;
  */git/matching-refs/tags/v) f=tags.json ;;
  */releases/tags/*) f=release.json ;;
  *) echo "fake gh: unexpected $ep" >&2; exit 2 ;;
esac
[[ -f "$FAKE/$f" ]] || { echo '{"message":"Not Found"}'; exit 1; }
cat "$FAKE/$f"
EOF
chmod +x "$work/gh"

check() { # name status conclusion [app] [suite]
  printf '{"name":"%s","status":"%s","conclusion":%s,"app":{"id":%s},"check_suite":{"id":%s}}' \
    "$1" "$2" "$3" "${4:-15368}" "${5:-77}"
}
rule() { printf '{"context":"%s","integration_id":15368}' "$1"; }

reset() {
  rm -rf "$work/fake" "$work/notes"
  mkdir -p "$work/fake" "$work/notes"
  echo "notes" >"$work/notes/v0.6.0.md"
  echo "{\"sha\":\"$SHA_OK\"}" >"$work/fake/head.json"
  echo "[{\"number\":12,\"merged_at\":\"2026-12-26T00:00:00Z\",\"base\":{\"ref\":\"main\"},\"merge_commit_sha\":\"$SHA_OK\",\"head\":{\"sha\":\"$PR_HEAD\"}}]" \
    >"$work/fake/pulls.json"
  echo "{\"sha\":\"$SHA_OK\",\"commit\":{\"tree\":{\"sha\":\"tree-a\"}},\"parents\":[{\"sha\":\"$PARENT\"},{\"sha\":\"$PR_HEAD\"}]}" \
    >"$work/fake/commit.json"
  echo '{"commit":{"tree":{"sha":"tree-a"}}}' >"$work/fake/headcommit.json"
  echo '{"status":"ahead","behind_by":0}' >"$work/fake/compare.json"
  echo "{\"workflow_runs\":[{\"id\":5,\"path\":\".github/workflows/ci.yml\",\"event\":\"pull_request\",\"head_sha\":\"$PR_HEAD\",\"status\":\"completed\",\"conclusion\":\"failure\",\"check_suite_id\":66},{\"id\":9,\"path\":\".github/workflows/ci.yml\",\"event\":\"pull_request\",\"head_sha\":\"$PR_HEAD\",\"status\":\"completed\",\"conclusion\":\"success\",\"check_suite_id\":77}]}" \
    >"$work/fake/runs.json"
  {
    printf '[{"type":"pull_request"},{"type":"required_status_checks","parameters":{"required_status_checks":['
    rule test; printf ','; rule goreleaser-check; printf ','
    rule 'install-script (ubuntu-24.04)'; printf ','; rule 'install-script (macos-latest)'
    printf ']}}]'
  } >"$work/fake/rules.json"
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
    GITHUB_SHA="${RUN_SHA:-$SHA_OK}" GITHUB_ACTOR_ID="${ACTOR:-4028336}" RELEASE_ACTOR_IDS="${IDS-4028336 335604065}" \
    GITHUB_ACTOR=owner GITHUB_TRIGGERING_ACTOR="${TRIGGER:-owner}" \
    REQUIRED_CHECKS="${REQ:-$CHECKS}" CI_WORKFLOW=.github/workflows/ci.yml bash "$guard"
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
reset; ACTOR=123 no "not the owner" "actor id 123 is not in RELEASE_ACTOR_IDS"
reset; ACTOR=335604065 ok "the release bot in the allowlist"
reset; ACTOR=335604065 IDS=4028336 no "the bot when only the owner is allowed" "actor id 335604065 is not in RELEASE_ACTOR_IDS"
reset; ACTOR=402833 no "a prefix of an allowed id" "actor id 402833 is not in RELEASE_ACTOR_IDS"
reset; ACTOR=335604065 IDS=$'4028336\n335604065' ok "allowlist one id per line"
reset; IDS= no "empty allowlist" "RELEASE_ACTOR_IDS is empty"
reset; IDS='  ' no "blank allowlist" "RELEASE_ACTOR_IDS is empty"
reset; IDS='4028336 pablokbs' no "a login in the allowlist" "must be numeric actor ids (got 'pablokbs')"
reset; IDS='4028336 -1' no "a negative id in the allowlist" "must be numeric actor ids (got '-1')"
reset; TRIGGER=someone no "re-run by someone else" "a re-run must be triggered by the same actor"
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
reset; sed -i.bak 's/"name":"test","status":"completed","conclusion":"success","app":{"id":15368},"check_suite":{"id":77}/"name":"test","status":"completed","conclusion":"success","app":{"id":15368},"check_suite":{"id":66}/' "$work/fake/checks.json"; no "same name, other workflow run" "check 'test' did not run in .github/workflows/ci.yml"
reset; out="$(run_guard)"; grep -Fq "actions/runs?head_sha=$PR_HEAD&event=pull_request" "$work/fake/calls" || { echo "FAIL: runs not asked for the PR head"; exit 1; }
grep -Fq "compare/$PARENT...$PR_HEAD" "$work/fake/calls" || { echo "FAIL: compare not parent...head"; exit 1; }; pass=$((pass + 1))
reset; echo '{"commit":{"tree":{"sha":"tree-b"}}}' >"$work/fake/headcommit.json"; no "main differs from the tested head" "does not have the same files as the tested head of PR #12"
reset; echo '{"status":"diverged","behind_by":3}' >"$work/fake/compare.json"; no "head not up to date with main" "was not up to date with main"
reset; sed -i.bak 's/"parents":\[[^]]*\]/"parents":[]/' "$work/fake/commit.json"; no "root commit" "has no parent"
reset; sed -i.bak 's/,"head":{"sha":"[0-9]*"}//' "$work/fake/pulls.json"; no "PR without head" "has no head SHA"
reset; sed -i.bak 's/\(.*\)}\]/\1},{"number":13,"merged_at":"x","base":{"ref":"main"},"merge_commit_sha":"'"$SHA_OK"'","head":{"sha":"'"$PR_HEAD"'"}}]/' "$work/fake/pulls.json"; no "two PRs claim the commit" "merge commit of a pull request"
reset; echo '{"workflow_runs":[]}' >"$work/fake/runs.json"; no "CI never ran (push to main only)" "did not run on the head of PR #12"
reset; sed -i.bak 's/"id":9,"path":".github\/workflows\/ci.yml"/"id":9,"path":".github\/workflows\/other.yml"/' "$work/fake/runs.json"; no "only a failed ci.yml run, newest is another file" "did not pass on the head"
reset; sed -i.bak 's/"id":9,\(.*\)"event":"pull_request"/"id":9,\1"event":"workflow_dispatch"/' "$work/fake/runs.json"; no "newest green run was a dispatch" "did not pass on the head"
reset; sed -i.bak 's/"id":5,/"id":15,/' "$work/fake/runs.json"; no "newest run failed after an older green one" "did not pass on the head"
reset; sed -i.bak 's/"conclusion":"success","check_suite_id":77/"conclusion":null,"status":"in_progress","check_suite_id":77/' "$work/fake/runs.json"; no "run still in progress" "did not pass on the head"
reset; REQ=$'test\ngoreleaser-check\ninstall-script (ubuntu-24.04)' no "list behind the ruleset" "main requires 'install-script (macos-latest)'"
reset; echo '[]' >"$work/fake/rules.json"; no "rules unreadable or empty" "main has no required checks"
reset; echo '[{"ref":"refs/tags/v0.5.0"},{"ref":"refs/tags/v0.6.0"}]' >"$work/fake/tags.json"; no "tag exists" "tag v0.6.0 already exists"
reset; echo '{"tag_name":"v0.6.0"}' >"$work/fake/release.json"; no "release exists" "release for v0.6.0 already exists"
reset; VERSION=0.5.1 no "missing notes" "missing release notes"
reset; echo notes >"$work/notes/v0.4.9.md"; VERSION=0.4.9 no "lower version" "not higher than the latest release 0.5.0"
reset; echo notes >"$work/notes/v0.5.0.md"; VERSION=0.5.0 no "same version" "tag v0.5.0 already exists"
reset; echo '[{"ref":"refs/tags/v0.9.0"}]' >"$work/fake/tags.json"; no "lower than 0.9.0 (numeric order)" "not higher than the latest release 0.9.0"
reset; echo '[{"ref":"refs/tags/v0.10.0"}]' >"$work/fake/tags.json"; echo notes >"$work/notes/v0.9.9.md"; VERSION=0.9.9 no "0.9.9 below 0.10.0" "not higher than the latest release 0.10.0"
reset; : >"$work/notes/v0.6.0.md"; no "empty notes" "missing release notes"

echo "release_guard: $pass cases passed"
