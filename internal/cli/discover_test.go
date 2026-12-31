package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// writeTree writes files (path -> content) under root. Fixtures are synthetic, not taken from
// real projects.
func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for p, content := range files {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func testdata(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "discover", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func exitCode(err error) int {
	var e *ExitError
	if err == nil {
		return 0
	}
	if errors.As(err, &e) {
		return e.Code
	}
	return 2
}

// mixedRepo is a synthetic repository with Java, Python, Node and Go subprojects, files that
// cannot be checked and directories that must not be read.
func mixedRepo(t *testing.T) string {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"go.mod":                           "module example.com/app\n\nrequire golang.org/x/text v0.3.0\n",
		"services/java/pom.xml":            testdata(t, "pom.xml"),
		"services/gradle/gradle.lockfile":  testdata(t, "gradle.lockfile"),
		"web/yarn/package.json":            "{}",
		"web/yarn/yarn.lock":               testdata(t, "yarn-v1.lock"),
		"web/pnpm/pnpm-lock.yaml":          testdata(t, "pnpm-v9.yaml"),
		"web/npm/package-lock.json":        `{"lockfileVersion":3,"packages":{}}`,
		"web/nolock/package.json":          "{}",
		"py/uv/uv.lock":                    testdata(t, "uv.lock"),
		"py/pipenv/Pipfile.lock":           testdata(t, "Pipfile.lock"),
		"py/req/requirements.txt":          "requests==2.25.0\nflask>=2.0\n",
		"py/ranges/requirements.txt":       "flask>=2.0\n",
		"broken/poetry.lock":               "BROKEN",
		"empty/go.mod":                     "module example.com/empty\n",
		"dotnet/app.csproj":                "<Project/>",
		"node_modules/x/package-lock.json": `{"lockfileVersion":3,"packages":{"node_modules/evil":{"version":"1.0.0"}}}`,
		".git/x/requirements.txt":          "evil==1.0\n",
		"src/main.go":                      "package main\n",
	})
	return root
}

func TestScanRepo(t *testing.T) {
	f := newFake(t)
	env := map[string]string{"VULNFOX_KEY": testKey}
	t.Chdir(mixedRepo(t))
	out, errOut, err := run(t, f, env, "", "scan")
	if exitCode(err) != 2 || !strings.Contains(err.Error(), "1 files could not be scanned") {
		t.Fatalf("exit %d (%v), want 2 for the broken file\n%s", exitCode(err), err, out)
	}
	if !strings.Contains(errOut, "Found 12 dependency files under .") {
		t.Errorf("stderr: %s", errOut)
	}
	for _, want := range []string{
		"go.mod\n", "services/java/pom.xml  (partial)", "· direct dependencies only",
		"· 3 without a version readable here", "web/yarn/yarn.lock  (partial)", "py/req/requirements.txt  (partial)",
		"· 1 lines without == not checked", "services/gradle/gradle.lockfile\n", "web/npm/package-lock.json\n",
		"Not scanned:", "web/nolock/package.json  no lockfile: only version ranges (npm install",
		"dotnet/app.csproj  format not supported yet (nuget)", "py/ranges/requirements.txt  no versions pinned with ==",
		"Errors:", "broken/poetry.lock  could not be read as poetry-lock",
		"Incomplete result: 9 scanned (6 partial), 3 not scanned, 1 with errors.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	// empty/go.mod lists nothing: not an error and not "not scanned".
	if strings.Contains(out, "empty/go.mod") {
		t.Errorf("empty go.mod reported:\n%s", out)
	}
	var uploaded []string
	var purls []string
	for _, b := range f.bodies {
		if name, ok := b["filename"].(string); ok {
			uploaded = append(uploaded, name)
		}
		for _, c := range list(b, "components") {
			purls = append(purls, c.(string))
		}
		content, _ := b["content"].(string)
		if strings.Contains(content+strings.Join(purls, " "), "evil") {
			t.Errorf("read an installed or VCS file: %v", b)
		}
	}
	slices.Sort(uploaded)
	// Only formats the API parses are uploaded; pom.xml, lockfiles read here are not.
	if want := []string{"go.mod", "go.mod", "package-lock.json", "poetry.lock", "requirements.txt"}; !slices.Equal(uploaded, want) {
		t.Errorf("uploaded %v, want %v", uploaded, want)
	}
	for _, want := range []string{
		"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "pkg:maven/com.google.guava/guava@30.1-jre",
		"pkg:npm/%40babel/core@7.1.0", "pkg:npm/react-dom@18.2.0", "pkg:pypi/urllib3@1.26.4", "pkg:pypi/django@3.2.0",
	} {
		if !slices.Contains(purls, want) {
			t.Errorf("purl %s not sent (sent %v)", want, purls)
		}
	}

	// JSON: complete is false and every left-out file is listed with a reason.
	out, _, err = run(t, f, env, "", "scan", "--json")
	if exitCode(err) != 2 {
		t.Fatalf("json exit %d", exitCode(err))
	}
	var doc struct {
		Complete bool
		Files    []struct {
			File, Format, Mode string
			Partial            bool
		}
		Skipped []fileNote
		Errors  []fileNote
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if doc.Complete || len(doc.Files) != 9 || len(doc.Errors) != 1 || doc.Errors[0].Error != "malformed" {
		t.Errorf("json: %+v", doc)
	}
	reasons := map[string]string{}
	for _, s := range doc.Skipped {
		reasons[s.Path] = s.Reason
	}
	want := map[string]string{"web/nolock/package.json": "no_lockfile", "dotnet/app.csproj": "unsupported",
		"py/ranges/requirements.txt": "no_pinned", "empty/go.mod": "no_deps"}
	for k, v := range want {
		if reasons[k] != v {
			t.Errorf("skipped %s = %q, want %q (all: %v)", k, reasons[k], v, reasons)
		}
	}
	for _, fl := range doc.Files {
		if fl.File == "services/java/pom.xml" && (fl.Mode != "local" || fl.Format != "pom" || !fl.Partial) {
			t.Errorf("pom entry: %+v", fl)
		}
	}

	// The Markdown summary for CI also says what was left out.
	summary := filepath.Join(t.TempDir(), "summary.md")
	run(t, f, env, "", "scan", "--summary-out", summary)
	b, _ := os.ReadFile(summary)
	if !strings.Contains(string(b), "web/nolock/package.json") || !strings.Contains(string(b), "Incomplete result") {
		t.Errorf("summary:\n%s", b)
	}
}

func TestScanRepoComplete(t *testing.T) {
	f := newFake(t)
	env := map[string]string{"VULNFOX_KEY": testKey}
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"app/go.mod":            "module x\n\nrequire golang.org/x/text v0.3.0\n",
		"web/package-lock.json": `{"lockfileVersion":3,"packages":{}}`,
		"web/package.json":      "{}",
	})
	t.Chdir(root)
	out, _, err := run(t, f, env, "", "scan")
	if err != nil || !strings.Contains(out, "2 files scanned.") || strings.Contains(out, "Incomplete") {
		t.Errorf("complete repo: %v\n%s", err, out)
	}
	if _, _, err := run(t, f, env, "", "scan", "--fail-on", "high"); exitCode(err) != 1 {
		t.Errorf("--fail-on high: exit %d", exitCode(err))
	}
	// A directory argument is walked the same way; paths are shown from the current directory.
	t.Chdir(filepath.Dir(root))
	out, _, err = run(t, f, env, "", "scan", filepath.Base(root))
	if err != nil || !strings.Contains(out, filepath.Base(root)+"/web/package-lock.json") {
		t.Errorf("directory argument: %v\n%s", err, out)
	}
}

func TestScanRepoWithoutSupportedFormats(t *testing.T) {
	f := newFake(t)
	env := map[string]string{"VULNFOX_KEY": testKey}
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"README.md":      "# nothing to scan\n",
		"src/main.c":     "int main(void) { return 0; }\n",
		"app/app.csproj": "<Project/>",
	})
	t.Chdir(root)
	out, _, err := run(t, f, env, "", "scan")
	if exitCode(err) != 2 || !strings.Contains(err.Error(), "No supported dependency files under .: nothing was checked") {
		t.Errorf("exit %d: %v", exitCode(err), err)
	}
	if !strings.Contains(out, "app/app.csproj  format not supported yet") || strings.Contains(out, "No results") {
		t.Errorf("output:\n%s", out)
	}
	if len(f.bodies) != 0 {
		t.Errorf("sent %d requests", len(f.bodies))
	}
}

func TestScanExplicitLocalFormat(t *testing.T) {
	f := newFake(t)
	env := map[string]string{"VULNFOX_KEY": testKey}
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"pom.xml": testdata(t, "pom.xml"), "bad/yarn.lock": "not a lockfile"})
	out, _, err := run(t, f, env, "", "scan", filepath.Join(dir, "pom.xml"))
	if err != nil || !strings.Contains(out, "direct dependencies only") {
		t.Errorf("pom.xml: %v\n%s", err, out)
	}
	if _, ok := f.lastBody["filename"]; ok || len(list(f.lastBody, "components")) != 3 {
		t.Errorf("pom.xml should be sent as package URLs: %v", f.lastBody)
	}
	if _, _, err := run(t, f, env, "", "scan", filepath.Join(dir, "bad", "yarn.lock")); exitCode(err) != 2 ||
		!strings.Contains(err.Error(), "could not be read as yarn-lock") {
		t.Errorf("bad yarn.lock: %v", err)
	}
}

// A legacy gradle/dependency-locks directory is checked as one file: one request, the
// coordinates of all its configurations once.
func TestScanLegacyGradleLocks(t *testing.T) {
	f := newFake(t)
	env := map[string]string{"VULNFOX_KEY": testKey}
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"build.gradle": "",
		"gradle/dependency-locks/compileClasspath.lockfile": "# Gradle\ncom.google.guava:guava:30.1-jre\n",
		"gradle/dependency-locks/runtimeClasspath.lockfile": "com.google.guava:guava:30.1-jre\norg.yaml:snakeyaml:1.26\n",
	})
	t.Chdir(root)
	out, _, err := run(t, f, env, "", "scan")
	if err != nil || !strings.Contains(out, "gradle/dependency-locks") || strings.Contains(out, "Incomplete") {
		t.Errorf("scan: %v\n%s", err, out)
	}
	if len(f.bodies) != 1 || len(list(f.lastBody, "components")) != 2 {
		t.Errorf("requests %d, last %v", len(f.bodies), f.lastBody)
	}
}

// Every request to /v1/scan is a scan of the daily quota: the count is shown before sending,
// --max-scans refuses a bigger run and a terminal asks first.
func TestScanRepoQuota(t *testing.T) {
	f := newFake(t)
	env := map[string]string{"VULNFOX_KEY": testKey}
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"a/go.mod":            "module a\n\nrequire golang.org/x/text v0.3.0\n",
		"b/go.mod":            "module b\n\nrequire golang.org/x/text v0.3.0\n",
		"c/package-lock.json": `{"lockfileVersion":3,"packages":{}}`,
	})
	t.Chdir(root)
	_, errOut, err := run(t, f, env, "", "scan")
	if err != nil || !strings.Contains(errOut, "This uses 3 scans of your daily quota") {
		t.Errorf("notice: %v\n%s", err, errOut)
	}
	out, _, _ := run(t, f, env, "", "scan", "--json")
	var doc struct{ Scans int }
	if err := json.Unmarshal([]byte(out), &doc); err != nil || doc.Scans != 3 {
		t.Errorf("json scans = %d (%v)", doc.Scans, err)
	}
	sent := len(f.bodies)
	_, _, err = run(t, f, env, "", "scan", "--max-scans", "2")
	if exitCode(err) != 2 || !strings.Contains(err.Error(), "more than --max-scans 2: nothing was sent") || len(f.bodies) != sent {
		t.Errorf("--max-scans: exit %d %v, %d new requests", exitCode(err), err, len(f.bodies)-sent)
	}

	// From 10 scans on, a terminal asks; "n" sends nothing, "y" and --yes go on.
	for i := range 8 {
		writeTree(t, root, map[string]string{fmt.Sprintf("m%d/go.mod", i): "module m\n\nrequire golang.org/x/text v0.3.0\n"})
	}
	tty := func(stdin string, args ...string) (string, error) {
		var o, e bytes.Buffer
		vars := map[string]string{"XDG_CONFIG_HOME": t.TempDir(), "VULNFOX_API": f.srv.URL + "/v1", "LANG": "en_US.UTF-8", "VULNFOX_KEY": testKey}
		r := NewRoot(Env{Stdin: strings.NewReader(stdin), Stdout: &o, Stderr: &e, Getenv: func(k string) string { return vars[k] },
			TTY: true, StdinTTY: true})
		r.SetArgs(args)
		err := r.Execute()
		return e.String(), err
	}
	sent = len(f.bodies)
	errOut, err = tty("n\n", "scan")
	if exitCode(err) != 2 || !strings.Contains(errOut, "Continue? [y/N]") || len(f.bodies) != sent {
		t.Errorf("answer n: exit %d %v, %d requests\n%s", exitCode(err), err, len(f.bodies)-sent, errOut)
	}
	if _, err := tty("y\n", "scan"); err != nil || len(f.bodies) != sent+11 {
		t.Errorf("answer y: %v, %d requests", err, len(f.bodies)-sent)
	}
	if errOut, err := tty("", "scan", "--yes"); err != nil || strings.Contains(errOut, "Continue?") {
		t.Errorf("--yes: %v\n%s", err, errOut)
	}
}

// Inside a git repository, files .gitignore ignores and nested repositories are left out and
// listed; they do not make the result incomplete. --include-ignored scans the ignored ones.
func TestScanRepoGitignore(t *testing.T) {
	f := newFake(t)
	env := map[string]string{"VULNFOX_KEY": testKey}
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		".git/HEAD":                  "ref: refs/heads/main\n",
		".gitignore":                 "dist/\n/legacy/package-lock.json\n",
		"go.mod":                     "module x\n\nrequire golang.org/x/text v0.3.0\n",
		"dist/package-lock.json":     `{"lockfileVersion":3,"packages":{}}`,
		"legacy/package-lock.json":   `{"lockfileVersion":3,"packages":{}}`,
		"third_party/lib/.git":       "gitdir: ../../.git/modules/lib\n",
		"third_party/lib/Cargo.lock": "",
		"empty/yarn.lock":            "\n\n",
	})
	t.Chdir(root)
	out, errOut, err := run(t, f, env, "", "scan")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{
		"Outside the repository (not scanned):", "legacy/package-lock.json  ignored by .gitignore",
		"third_party/lib  another repository", "1 directories ignored by .gitignore",
		"Not scanned:", "empty/yarn.lock  empty file", "Incomplete result: 1 scanned (0 partial), 1 not scanned, 0 with errors.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(errOut, "not inside a git repository") {
		t.Errorf("repository not detected: %s", errOut)
	}
	sent := len(f.bodies)
	if _, _, err := run(t, f, env, "", "scan", "--include-ignored", "--yes"); err != nil || len(f.bodies)-sent != 3 {
		t.Errorf("--include-ignored: %v, %d requests (want go.mod and both package-lock.json)", err, len(f.bodies)-sent)
	}
	// An empty file given by hand fails with the same clear reason.
	if _, _, err := run(t, f, env, "", "scan", "empty/yarn.lock"); exitCode(err) != 2 || !strings.Contains(err.Error(), "empty file") {
		t.Errorf("explicit empty file: %v", err)
	}
}
