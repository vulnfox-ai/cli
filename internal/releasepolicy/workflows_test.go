package releasepolicy

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

type step struct {
	ID   string            `yaml:"id"`
	Name string            `yaml:"name"`
	Uses string            `yaml:"uses"`
	Run  string            `yaml:"run"`
	With map[string]any    `yaml:"with"`
	Env  map[string]string `yaml:"env"`
}

type job struct {
	Needs       any               `yaml:"needs"`
	If          string            `yaml:"if"`
	Environment any               `yaml:"environment"`
	Permissions any               `yaml:"permissions"`
	Env         map[string]string `yaml:"env"`
	Outputs     map[string]string `yaml:"outputs"`
	Uses        string            `yaml:"uses"`
	Steps       []step            `yaml:"steps"`
}

type workflow struct {
	On          any            `yaml:"on"`
	Permissions any            `yaml:"permissions"`
	Jobs        map[string]job `yaml:"jobs"`
}

func loadWorkflow(t *testing.T, path string) workflow {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var wf workflow
	if err := yaml.Unmarshal(data, &wf); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return wf
}

func workflowFiles(t *testing.T) []string {
	t.Helper()
	var files []string
	for _, pattern := range []string{"*.yml", "*.yaml"} {
		m, err := filepath.Glob(filepath.Join(repoRoot(t), ".github", "workflows", pattern))
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, m...)
	}
	if len(files) == 0 {
		t.Fatal("no workflows found")
	}
	sort.Strings(files)
	return files
}

// triggers returns the event names of `on:` (string, list or map form).
func triggers(on any) map[string]any {
	out := map[string]any{}
	switch v := on.(type) {
	case string:
		out[v] = nil
	case []any:
		for _, e := range v {
			out[e.(string)] = nil
		}
	case map[string]any:
		for k, e := range v {
			out[k] = e
		}
	}
	return out
}

// perms normalizes a permissions block to scope -> level. "read-all"/"write-all" map to "*".
func perms(t *testing.T, p any) map[string]string {
	t.Helper()
	out := map[string]string{}
	switch v := p.(type) {
	case nil:
	case string:
		out["*"] = v
	case map[string]any:
		for k, lvl := range v {
			s, _ := lvl.(string)
			out[k] = s
		}
	default:
		t.Fatalf("unexpected permissions %#v", p)
	}
	return out
}

func equalPerms(got map[string]string, want map[string]string) bool {
	if len(got) != len(want) {
		return false
	}
	for k, v := range want {
		if got[k] != v {
			return false
		}
	}
	return true
}

var shaPin = regexp.MustCompile(`^[^@\s]+@[0-9a-f]{40}$`)

// Every workflow: pinned actions, no dangerous triggers, no attacker-controlled
// expressions inside shell scripts, no job with write access outside the release draft and
// publish jobs.
func TestAllWorkflowsBaseline(t *testing.T) {
	dangerous := []string{"pull_request_target", "workflow_run", "release", "create", "delete",
		"issue_comment", "repository_dispatch", "schedule"}
	inRun := regexp.MustCompile(`\$\{\{\s*(inputs\.|github\.event\.|github\.head_ref)`)
	for _, f := range workflowFiles(t) {
		name := filepath.Base(f)
		wf := loadWorkflow(t, f)
		tr := triggers(wf.On)
		for _, d := range dangerous {
			if _, ok := tr[d]; ok {
				t.Errorf("%s: trigger %q is not allowed", name, d)
			}
		}
		if push, ok := tr["push"].(map[string]any); ok {
			if _, tags := push["tags"]; tags {
				t.Errorf("%s: push on tags must not trigger anything", name)
			}
		}
		if wf.Permissions == nil {
			t.Errorf("%s: top-level permissions must be explicit", name)
		}
		for _, p := range perms(t, wf.Permissions) {
			if p == "write" || p == "write-all" {
				t.Errorf("%s: top-level write permission", name)
			}
		}
		for jn, j := range wf.Jobs {
			if j.Uses != "" && !shaPin.MatchString(j.Uses) && !strings.HasPrefix(j.Uses, "./") {
				t.Errorf("%s/%s: reusable workflow %q not pinned to a SHA", name, jn, j.Uses)
			}
			jp := perms(t, j.Permissions)
			for scope, p := range jp {
				if p == "write" || p == "write-all" {
					if name != "release.yml" || (jn != "draft" && jn != "publish") {
						t.Errorf("%s/%s: %s: write only allowed in release.yml draft and publish", name, jn, scope)
					}
				}
			}
			for i, s := range j.Steps {
				if s.Uses != "" && !strings.HasPrefix(s.Uses, "./") && !shaPin.MatchString(s.Uses) {
					t.Errorf("%s/%s step %d: %q not pinned to a full SHA", name, jn, i, s.Uses)
				}
				if inRun.MatchString(s.Run) {
					t.Errorf("%s/%s step %d: pass inputs and event data through env, not inside run", name, jn, i)
				}
				if strings.Contains(s.Run, "secrets.") {
					t.Errorf("%s/%s step %d: secrets inside run", name, jn, i)
				}
			}
		}
	}
}

func TestCIWorkflow(t *testing.T) {
	wf := loadWorkflow(t, filepath.Join(repoRoot(t), ".github", "workflows", "ci.yml"))
	tr := triggers(wf.On)
	// Only pull_request: the "PR events only" Actions policy blocks push, so a push trigger
	// would end in startup_failure after every merge.
	if len(tr) != 1 {
		t.Errorf("ci.yml: want only pull_request, got %v", keys(tr))
	}
	if _, ok := tr["pull_request"]; !ok {
		t.Error("ci.yml: pull_request trigger missing (required checks run there)")
	}
	if !equalPerms(perms(t, wf.Permissions), map[string]string{"contents": "read"}) {
		t.Errorf("ci.yml: want permissions contents: read, got %v", wf.Permissions)
	}
	for _, need := range []string{"test", "goreleaser-check", "install-script"} {
		if _, ok := wf.Jobs[need]; !ok {
			t.Errorf("ci.yml: job %q is a required check and must exist", need)
		}
	}
	raw, _ := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", "ci.yml"))
	if strings.Contains(string(raw), "secrets.") {
		t.Error("ci.yml: pull request jobs must not use secrets")
	}
}

func keys(m map[string]any) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestReleaseWorkflow(t *testing.T) {
	path := filepath.Join(repoRoot(t), ".github", "workflows", "release.yml")
	wf := loadWorkflow(t, path)

	tr := triggers(wf.On)
	if len(tr) != 1 {
		t.Fatalf("release.yml: only workflow_dispatch allowed, got %v", keys(tr))
	}
	wd, ok := tr["workflow_dispatch"].(map[string]any)
	if !ok {
		t.Fatal("release.yml: workflow_dispatch with inputs required")
	}
	inputs, _ := wd["inputs"].(map[string]any)
	for _, in := range []string{"version", "sha", "publish"} {
		if _, ok := inputs[in]; !ok {
			t.Errorf("release.yml: input %q missing", in)
		}
	}
	if len(inputs) != 3 {
		t.Errorf("release.yml: unexpected inputs %v", keys(inputs))
	}
	if pub, _ := inputs["publish"].(map[string]any); pub["type"] != "boolean" || pub["default"] != false {
		t.Errorf("release.yml: publish must be boolean and default to false (dry run), got %v", pub)
	}
	if p := perms(t, wf.Permissions); len(p) != 0 {
		t.Errorf("release.yml: top-level permissions must be {}, got %v", p)
	}

	want := map[string]map[string]string{
		// actions: read lets the guard read the ci.yml run on the PR head (CI runs only on PRs).
		"verify": {"contents": "read", "checks": "read", "pull-requests": "read", "actions": "read"},
		"build":  {"contents": "read"},
		// The draft job runs the guard again before writing, so it needs the same reads.
		"draft": {"contents": "write", "id-token": "write", "attestations": "write",
			"checks": "read", "pull-requests": "read", "actions": "read"},
		// The publish job runs the guard again after the approval; it only publishes the draft.
		"publish": {"contents": "write", "checks": "read", "pull-requests": "read", "actions": "read"},
		// verify-release reads the release and its provenance, like anyone can.
		"verify-release": {"contents": "read", "attestations": "read"},
	}
	if len(wf.Jobs) != len(want) {
		t.Errorf("release.yml: want jobs verify, build, draft, publish, verify-release; got %d jobs", len(wf.Jobs))
	}
	for jn, wp := range want {
		j, ok := wf.Jobs[jn]
		if !ok {
			t.Errorf("release.yml: job %q missing", jn)
			continue
		}
		if got := perms(t, j.Permissions); !equalPerms(got, wp) {
			t.Errorf("release.yml/%s: permissions %v, want %v", jn, got, wp)
		}
		for i, s := range j.Steps {
			if strings.HasPrefix(s.Uses, "actions/checkout@") && s.With["persist-credentials"] != false {
				t.Errorf("release.yml/%s step %d: checkout must set persist-credentials: false", jn, i)
			}
		}
	}

	env := wfEnv(t, path)
	ids := strings.Fields(fmtAny(env["RELEASE_ACTOR_IDS"]))
	if len(ids) == 0 {
		t.Error("release.yml: RELEASE_ACTOR_IDS must list at least one actor id")
	}
	for _, id := range ids {
		if !regexp.MustCompile(`^[0-9]+$`).MatchString(id) {
			t.Errorf("release.yml: RELEASE_ACTOR_IDS must be numeric actor ids (not logins), got %q", id)
		}
	}
	// The guard proves CI through this workflow's pull_request run on the PR head.
	if fmtAny(env["CI_WORKFLOW"]) != ".github/workflows/ci.yml" {
		t.Errorf("release.yml: CI_WORKFLOW must be .github/workflows/ci.yml, got %q", fmtAny(env["CI_WORKFLOW"]))
	}
	for _, c := range []string{"test", "goreleaser-check", "install-script (ubuntu-24.04)", "install-script (macos-latest)"} {
		if !containsLine(fmtAny(env["REQUIRED_CHECKS"]), c) {
			t.Errorf("release.yml: required check %q not verified", c)
		}
	}

	verify := wf.Jobs["verify"]
	guard := false
	for _, s := range verify.Steps {
		if strings.Contains(s.Run, "scripts/release_guard.sh") {
			guard = true
			if s.Env["GITHUB_ACTOR_ID"] == "" || s.Env["VERSION"] == "" || s.Env["SHA"] == "" || s.Env["GH_TOKEN"] == "" {
				t.Error("release.yml/verify: guard needs VERSION, SHA, GITHUB_ACTOR_ID and GH_TOKEN")
			}
		}
	}
	if !guard {
		t.Error("release.yml/verify: must run scripts/release_guard.sh")
	}

	build := wf.Jobs["build"]
	if !needs(build, "verify") {
		t.Error("release.yml/build: must need verify")
	}
	skip := false
	for _, s := range build.Steps {
		if strings.HasPrefix(s.Uses, "goreleaser/goreleaser-action@") {
			args := fmtAny(s.With["args"])
			if !strings.Contains(args, "--skip=publish") {
				t.Error("release.yml/build: goreleaser must run with --skip=publish")
			}
			skip = true
		}
		if strings.Contains(s.Run, "git push") {
			t.Error("release.yml/build: must not push")
		}
		if s.Env["GITHUB_TOKEN"] != "" || s.Env["GH_TOKEN"] != "" {
			t.Error("release.yml/build: the build must not receive a token")
		}
	}
	if !skip {
		t.Error("release.yml/build: goreleaser step missing")
	}

	draft := wf.Jobs["draft"]
	if !needs(draft, "verify") || !needs(draft, "build") {
		t.Error("release.yml/draft: must need verify and build")
	}
	if strings.TrimSpace(draft.If) != "inputs.publish" {
		t.Errorf("release.yml/draft: must run only if inputs.publish, got %q", draft.If)
	}
	// The approval is on publish, so the owner reviews an existing draft before approving.
	if draft.Environment != nil {
		t.Errorf("release.yml/draft: the environment belongs to publish, got %v", draft.Environment)
	}
	// Before anything is written: the guard again (main, PR, CI, tag), the same tag as verify,
	// and no release or draft for the tag yet.
	attest, created, recheck := false, false, false
	for _, s := range draft.Steps {
		if strings.Contains(s.Run, "scripts/release_guard.sh") {
			if attest || created {
				t.Error("release.yml/draft: the guard must run again before provenance and the release")
			}
			recheck = true
			if s.Env["GITHUB_ACTOR_ID"] == "" || s.Env["VERSION"] == "" {
				t.Error("release.yml/draft: guard needs VERSION and GITHUB_ACTOR_ID")
			}
			if !strings.Contains(s.Run, `test "$out" = "tag=$TAG"`) {
				t.Error("release.yml/draft: the guard must confirm the same tag as verify")
			}
			if !strings.Contains(s.Run, "/releases?per_page=100") || !strings.Contains(s.Run, `select(.tag_name == $t)`) {
				t.Error("release.yml/draft: must refuse an existing release or draft for the tag")
			}
			if !strings.Contains(s.Run, "--paginate --slurp") {
				t.Error("release.yml/draft: the release list must be read from every page")
			}
			if !strings.Contains(s.Run, `[[ "$n" =~ ^[0-9]+$ ]] || {`) {
				t.Error("release.yml/draft: the release count must be checked to be a number first")
			}
		}
		if strings.HasPrefix(s.Uses, "actions/attest-build-provenance@") {
			attest = true
		}
		if strings.Contains(s.Run, "gh release create") {
			created = true
			// The draft id travels draft step -> draft job output -> publish env RELEASE_ID; a
			// typo would only show in a real release, after the owner approved the environment.
			if s.ID != "draft" || !strings.Contains(s.Run, `echo "release_id=$id" >>"$GITHUB_OUTPUT"`) {
				t.Error(`release.yml/draft: the step creating the draft must have id "draft" and write release_id to GITHUB_OUTPUT`)
			}
			for _, must := range []string{`test -n "$draft" || {`, `test "$target" = "$SHA" || {`, `[[ "$id" =~ ^[0-9]+$ ]] || {`} {
				if !strings.Contains(s.Run, must) {
					t.Errorf("release.yml/draft: %q must fail with its own error, not a bare assert", must)
				}
			}
			if strings.Contains(s.Run, "/releases?per_page=100") && !strings.Contains(s.Run, "--paginate --slurp") {
				t.Error("release.yml/draft: the draft lookup must read every page of releases")
			}
			if !strings.Contains(s.Run, "--draft") || !strings.Contains(s.Run, `--target "$SHA"`) {
				t.Error("release.yml/draft: release must be a draft targeting the verified SHA")
			}
			if !strings.Contains(s.Run, `test "$target" = "$SHA"`) {
				t.Error("release.yml/draft: must check that the draft targets the verified SHA")
			}
		}
		for _, bad := range []string{"gh release edit", "gh release delete", "draft=false", "git push", "git tag"} {
			if strings.Contains(s.Run, bad) {
				t.Errorf("release.yml/draft: %q not allowed (only the publish job publishes)", bad)
			}
		}
	}
	if !recheck {
		t.Error("release.yml/draft: must run scripts/release_guard.sh again after the approval")
	}
	if !attest || !created {
		t.Error("release.yml/draft: needs provenance attestation and a draft release")
	}

	if got := strings.TrimSpace(draft.Outputs["release_id"]); got != "${{ steps.draft.outputs.release_id }}" {
		t.Errorf("release.yml/draft: outputs.release_id must be ${{ steps.draft.outputs.release_id }}, got %q", got)
	}

	publish := wf.Jobs["publish"]
	if got := strings.TrimSpace(publish.Env["RELEASE_ID"]); got != "${{ needs.draft.outputs.release_id }}" {
		t.Errorf("release.yml/publish: env.RELEASE_ID must be ${{ needs.draft.outputs.release_id }}, got %q", got)
	}
	if !needs(publish, "verify") || !needs(publish, "build") || !needs(publish, "draft") {
		t.Error("release.yml/publish: must need verify, build and draft")
	}
	if strings.TrimSpace(publish.If) != "inputs.publish" {
		t.Errorf("release.yml/publish: must run only if inputs.publish, got %q", publish.If)
	}
	if fmtAny(publish.Environment) != "release" {
		t.Errorf("release.yml/publish: must use environment release, got %v", publish.Environment)
	}
	if _, ok := publish.Env["GH_TOKEN"]; ok {
		t.Error("release.yml/publish: no job-wide token; the publishing token is set in the publish step only")
	}
	// After the approval: the guard again before publishing, then publish exactly this run's
	// draft, with the files this run built.
	recheck, publishSteps, stopRerun := false, 0, false
	for _, s := range publish.Steps {
		// A re-run after this run published stops with its own error, before the guard would
		// refuse the existing tag.
		if strings.Contains(s.Run, `= "false $RELEASE_ID $TAG"`) {
			if strings.Contains(s.Run, ".target_commitish") {
				t.Error("release.yml/publish: a published release is recognised by its id, not target_commitish (it can say main)")
			}
			if recheck || publishSteps > 0 {
				t.Error("release.yml/publish: the already-published check must come before the guard")
			}
			if !strings.Contains(s.Run, "already published by this run") || !strings.Contains(s.Run, "exit 1") {
				t.Error("release.yml/publish: an already-published release must fail with an explicit error")
			}
			if !strings.Contains(s.Run, `if ! rel="$(gh api`) || !strings.Contains(s.Run, "no longer exists") {
				t.Error("release.yml/publish: a draft deleted by hand must fail with an explicit error")
			}
			stopRerun = true
		}
		if strings.Contains(s.Run, "scripts/release_guard.sh") {
			if publishSteps > 0 {
				t.Error("release.yml/publish: the guard must run again before publishing")
			}
			recheck = true
			if s.Env["GITHUB_ACTOR_ID"] == "" || s.Env["VERSION"] == "" || s.Env["GH_TOKEN"] == "" {
				t.Error("release.yml/publish: guard needs VERSION, GITHUB_ACTOR_ID and GH_TOKEN")
			}
			if !strings.Contains(s.Run, `test "$out" = "tag=$TAG"`) {
				t.Error("release.yml/publish: the guard must confirm the same tag as verify")
			}
		}
		if strings.Contains(s.Run, "draft=false") {
			publishSteps++
			if s.Env["GH_TOKEN"] == "" {
				t.Error("release.yml/publish: the publish step sets the publishing token")
			}
			flip := strings.Index(s.Run, "draft=false")
			for _, must := range []string{`releases/$RELEASE_ID`, `"true $TAG $SHA"`, `test "$n" = 1`,
				"--paginate --slurp", "scripts/release_check_dist.sh", "cmp dist/checksums.txt"} {
				if i := strings.Index(s.Run, must); i < 0 || i > flip {
					t.Errorf("release.yml/publish: publish step must check %q before publishing", must)
				}
			}
			// The draft can be edited between that check and the PATCH: check the published
			// (now immutable) files again after it, and fail hard if they differ.
			if i := strings.Index(s.Run, `[[ "$n" =~ ^[0-9]+$ ]] || {`); i < 0 || i > flip {
				t.Error("release.yml/publish: the release count must be checked to be a number first")
			}
			after := s.Run[flip:]
			// A lost answer to the PATCH must not kill the step before the post-publish checks:
			// read the release back and only treat it as not published if it is still a draft.
			if !strings.Contains(s.Run, `if ! gh api -X PATCH "repos/$GITHUB_REPOSITORY/releases/$RELEASE_ID" -F draft=false`) ||
				!strings.Contains(after, `--jq '.draft'`) || !strings.Contains(after, "false) echo") {
				t.Error("release.yml/publish: the PATCH must be guarded and the release read back on failure")
			}
			// published=true is written right after publishing, before any check that can exit 1,
			// so verify-release still runs when the post-publish check fails.
			out, firstCheck := strings.Index(after, `echo "published=true" >>"$GITHUB_OUTPUT"`), strings.Index(after, "unverified()")
			if s.ID != "publish" || out < 0 || firstCheck < 0 || out > firstCheck {
				t.Error("release.yml/publish: the publish step (id publish) must write published=true before the post-publish checks")
			}
			// After publishing the tag is resolved to its commit (annotated tags followed);
			// target_commitish can say "main" on a published release.
			if !strings.Contains(after, `scripts/release_tag_commit.sh "$GITHUB_REPOSITORY" "$TAG"`) ||
				!strings.Contains(after, `[[ "$commit" != "$SHA" ]]`) || strings.Contains(after, ".target_commitish") {
				t.Error("release.yml/publish: after publishing, compare the tag's commit with SHA, not target_commitish")
			}
			// A download or lookup error after the publish still says the release is public.
			if !strings.Contains(after, `if ! gh release download "$TAG"`) || !strings.Contains(after, "could not be re-verified") {
				t.Error("release.yml/publish: the download and lookup after publishing must fail with their own message")
			}
			for _, must := range []string{`gh release download "$TAG"`, "scripts/release_check_dist.sh",
				`cmp dist/checksums.txt "$after/checksums.txt"`, "exit 1"} {
				if !strings.Contains(after, must) {
					t.Errorf("release.yml/publish: publish step must check %q again after publishing", must)
				}
			}
		}
		for _, bad := range []string{"gh release create", "gh release delete", "git push", "git tag"} {
			if strings.Contains(s.Run, bad) {
				t.Errorf("release.yml/publish: %q not allowed (it only publishes the reviewed draft)", bad)
			}
		}
	}
	if !recheck || publishSteps != 1 {
		t.Error("release.yml/publish: needs the guard again, then exactly one publish step")
	}
	if !stopRerun {
		t.Error("release.yml/publish: must stop a re-run once this run's release is published")
	}

	if got := strings.TrimSpace(publish.Outputs["published"]); got != "${{ steps.publish.outputs.published }}" {
		t.Errorf("release.yml/publish: outputs.published must be ${{ steps.publish.outputs.published }}, got %q", got)
	}
	vr := wf.Jobs["verify-release"]
	// always(): it must also run when publish failed after the release became public.
	if !needs(vr, "publish") ||
		strings.TrimSpace(vr.If) != "always() && inputs.publish && needs.publish.outputs.published == 'true'" {
		t.Error("release.yml/verify-release: must need publish and run when publish published, even if publish failed")
	}
	verified := false
	for _, s := range vr.Steps {
		if strings.Contains(s.Run, `scripts/release_verify.sh "$TAG" "$SHA"`) {
			verified = true
			// Only "could not check" (75) is retried; a mismatch (1) is final.
			for _, must := range []string{`rc="${PIPESTATUS[0]}"`, `[[ "$rc" == 75 && "$attempt" -lt 3 ]] || break`,
				"MISMATCH", "safe to re-run", "Could not run release_verify.sh here", "GITHUB_STEP_SUMMARY", `[[ "$rc" == 0 ]] ||`} {
				if !strings.Contains(s.Run, must) {
					t.Errorf("release.yml/verify-release: must have %q (retry only transient failures, say which)", must)
				}
			}
		}
	}
	if !verified {
		t.Error("release.yml/verify-release: must run scripts/release_verify.sh on the tag and SHA")
	}
}

func wfEnv(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var raw struct {
		Env map[string]any `yaml:"env"`
	}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	return raw.Env
}

func fmtAny(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case nil:
		return ""
	default:
		b, _ := yaml.Marshal(x)
		return string(b)
	}
}

func containsLine(block, line string) bool {
	for _, l := range strings.Split(block, "\n") {
		if strings.TrimSpace(l) == line {
			return true
		}
	}
	return false
}

func needs(j job, name string) bool {
	switch v := j.Needs.(type) {
	case string:
		return v == name
	case []any:
		for _, n := range v {
			if n == name {
				return true
			}
		}
	}
	return false
}

// GoReleaser must not publish anywhere by itself (the workflow drafts the release).
func TestGoReleaserHasNoPublishers(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot(t), ".goreleaser.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"brews", "homebrew_casks", "scoops", "dockers", "docker_manifests", "kos",
		"blobs", "uploads", "artifactories", "publishers", "nfpms", "snapcrafts", "aurs", "winget",
		"nix", "announce", "signs", "docker_signs"} {
		if _, ok := cfg[k]; ok {
			t.Errorf(".goreleaser.yaml: %q adds a publisher or signer outside the reviewed flow", k)
		}
	}
}
