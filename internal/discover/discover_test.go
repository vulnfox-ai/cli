package discover

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

// tree writes files (path -> content) under a new temporary directory.
func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for p, content := range files {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func paths(ms []Manifest) []string {
	var out []string
	for _, m := range ms {
		out = append(out, m.Path+" "+m.Format+" "+m.Mode.String())
	}
	slices.Sort(out)
	return out
}

func skips(ss []Skip) []string {
	var out []string
	for _, s := range ss {
		out = append(out, s.Path+" "+s.Reason)
	}
	return out
}

// A synthetic repository with Java, Python, Node and Go subprojects plus noise that must not
// be scanned (installed dependencies, VCS data, virtual environments, build output).
func mixedRepo(t *testing.T) string {
	return tree(t, map[string]string{
		"go.mod":                                   "module example.com/app\n\nrequire golang.org/x/text v0.3.0\n",
		"go.sum":                                   "",
		"README.md":                                "# app\n",
		"services/java/pom.xml":                    "<project/>",
		"services/java/target/classes/pom.xml":     "<project/>", // build output
		"services/gradle/build.gradle":             "",
		"services/gradle/gradle.lockfile":          "a:b:1=c\n",
		"services/gradle-nolock/build.gradle.kts":  "",
		"py/poetry/pyproject.toml":                 "",
		"py/poetry/poetry.lock":                    "",
		"py/uv/pyproject.toml":                     "",
		"py/uv/uv.lock":                            "",
		"py/pipenv/Pipfile":                        "",
		"py/pipenv/Pipfile.lock":                   "{}",
		"py/req/requirements.txt":                  "requests==2.25.0\n",
		"py/req/requirements/dev.txt":              "pytest==6.2.0\n",
		"py/bare/pyproject.toml":                   "",
		"py/.venv/lib/requirements.txt":            "x==1\n",
		"py/myenv/pyvenv.cfg":                      "home = /usr/bin\n",
		"py/myenv/lib/site/requirements.txt":       "x==1\n",
		"web/npm/package.json":                     "{}",
		"web/npm/package-lock.json":                "{}",
		"web/npm/node_modules/a/package.json":      "{}",
		"web/npm/node_modules/a/package-lock.json": "{}",
		"web/yarn/package.json":                    "{}",
		"web/yarn/yarn.lock":                       "",
		"web/pnpm/pnpm-lock.yaml":                  "",
		"web/pnpm/packages/ui/package.json":        "{}", // workspace member: covered by the parent lockfile
		"web/nolock/package.json":                  "{}",
		"dotnet/app.csproj":                        "",
		"sbom/app.cdx.json":                        "{}",
		".git/config":                              "",
		".git/modules/x/package-lock.json":         "{}",
		"vendor/github.com/x/go.mod":               "module x\n",
	})
}

func TestWalkMixedRepo(t *testing.T) {
	res, err := Walk(mixedRepo(t))
	if err != nil {
		t.Fatal(err)
	}
	wantManifests := []string{
		"go.mod go-mod upload",
		"py/pipenv/Pipfile.lock pipfile-lock local",
		"py/poetry/poetry.lock poetry-lock upload",
		"py/req/requirements.txt requirements upload",
		"py/req/requirements/dev.txt requirements upload",
		"py/uv/uv.lock uv-lock local",
		"sbom/app.cdx.json cyclonedx upload",
		"services/gradle/gradle.lockfile gradle-lockfile local",
		"services/java/pom.xml pom local",
		"web/npm/package-lock.json package-lock upload",
		"web/pnpm/pnpm-lock.yaml pnpm-lock local",
		"web/yarn/yarn.lock yarn-lock local",
	}
	if got := paths(res.Manifests); !slices.Equal(got, wantManifests) {
		t.Errorf("manifests:\n got %q\nwant %q", got, wantManifests)
	}
	wantSkips := []string{
		"dotnet/app.csproj unsupported",
		"py/bare/pyproject.toml no_lockfile",
		"services/gradle-nolock/build.gradle.kts no_lockfile",
		"web/nolock/package.json no_lockfile",
	}
	if got := skips(res.Skipped); !slices.Equal(got, wantSkips) {
		t.Errorf("skipped:\n got %q\nwant %q", got, wantSkips)
	}
	if res.Truncated {
		t.Error("truncated")
	}
}

func TestWalkNoSupportedFormats(t *testing.T) {
	root := tree(t, map[string]string{
		"README.md":      "# nothing here\n",
		"src/main.c":     "int main(){}\n",
		"app/app.csproj": "",
		"lib/Cargo.toml": "",
	})
	res, err := Walk(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Manifests) != 0 {
		t.Errorf("manifests: %v", res.Manifests)
	}
	want := []string{"app/app.csproj unsupported", "lib/Cargo.toml no_lockfile"}
	if got := skips(res.Skipped); !slices.Equal(got, want) {
		t.Errorf("skipped %q, want %q", got, want)
	}
}

func TestWalkDoesNotFollowSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	outside := tree(t, map[string]string{"secret/package-lock.json": "{}", "go.mod": "module x\n"})
	root := tree(t, map[string]string{"app/go.mod": "module app\n"})
	if err := os.Symlink(filepath.Join(outside, "secret"), filepath.Join(root, "linked-dir")); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(root, "lib"), 0o755)
	if err := os.Symlink(filepath.Join(outside, "go.mod"), filepath.Join(root, "lib", "go.mod")); err != nil {
		t.Fatal(err)
	}
	res, err := Walk(root)
	if err != nil {
		t.Fatal(err)
	}
	if got := paths(res.Manifests); !slices.Equal(got, []string{"app/go.mod go-mod upload"}) {
		t.Errorf("manifests %q", got)
	}
	if got := skips(res.Skipped); !slices.Equal(got, []string{"lib/go.mod symlink", "linked-dir symlink"}) {
		t.Errorf("skipped %q", got)
	}
}

func TestWalkLimits(t *testing.T) {
	root := tree(t, map[string]string{"a/go.mod": "", "b/go.mod": "", "c/go.mod": "", "d/e/f/go.mod": ""})
	res, err := WalkWith(root, Options{MaxFiles: 2})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Truncated || len(res.Manifests) != 2 || res.TruncatedBy != "manifests" || res.Limit != 2 {
		t.Errorf("truncated %v by %q (%d), %d manifests", res.Truncated, res.TruncatedBy, res.Limit, len(res.Manifests))
	}
	res, _ = WalkWith(root, Options{MaxDepth: 2})
	if !res.Truncated || res.TruncatedBy != "depth" || res.Limit != 2 || len(res.Manifests) != 3 {
		t.Errorf("depth: truncated %v by %q (%d), %d manifests", res.Truncated, res.TruncatedBy, res.Limit, len(res.Manifests))
	}
	res, _ = Walk(root)
	if res.Truncated || len(res.Manifests) != 4 {
		t.Errorf("defaults: truncated %v by %q, %d manifests", res.Truncated, res.TruncatedBy, len(res.Manifests))
	}
	defer func(n int) { maxEntries = n }(maxEntries)
	maxEntries = 3
	res, _ = Walk(root)
	if !res.Truncated || res.TruncatedBy != "entries" || res.Limit != 3 {
		t.Errorf("entries: truncated %v by %q (%d)", res.Truncated, res.TruncatedBy, res.Limit)
	}
	if _, err := Walk(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("missing root accepted")
	}
}

func TestClassify(t *testing.T) {
	cases := map[[2]string]string{
		{".", "requirements-dev.txt"}:                                "requirements",
		{"requirements", "base.txt"}:                                 "requirements",
		{".", "notes.txt"}:                                           "",
		{".", "app.spdx.json"}:                                       "spdx",
		{".", "npm-shrinkwrap.json"}:                                 "package-lock",
		{".", "buildscript-gradle.lockfile"}:                         "gradle-lockfile",
		{".", "settings-gradle.lockfile"}:                            "gradle-lockfile",
		{"app/gradle/dependency-locks", "compileClasspath.lockfile"}: "gradle-lockfile",
		{"gradle/dependency-locks", "runtimeClasspath.lockfile"}:     "gradle-lockfile",
		{"app/locks", "compileClasspath.lockfile"}:                   "",
	}
	for in, want := range cases {
		f, _, ok, _ := Classify(in[0], in[1])
		if (want != "") != ok || (ok && f != want) {
			t.Errorf("Classify(%q) = %q %v, want %q", in, f, ok, want)
		}
	}
}

// Gradle 4.8 to 5.x locked per configuration under gradle/dependency-locks: the directory is
// one manifest, it covers the build file of its project, and an empty one is not a manifest.
func TestWalkLegacyGradleLocks(t *testing.T) {
	res, err := Walk(tree(t, map[string]string{
		"app/build.gradle": "",
		"app/gradle/dependency-locks/compileClasspath.lockfile": "a:b:1\n",
		"app/gradle/dependency-locks/runtimeClasspath.lockfile": "a:b:1\nc:d:2\n",
		"app/gradle/dependency-locks/notes.txt":                 "",
		"lib/build.gradle.kts":                                  "",
		"lib/gradle/dependency-locks/README":                    "",
		"plugins/settings-gradle.lockfile":                      "x:y:3=classpath\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"app/gradle/dependency-locks gradle-legacy-locks local",
		"plugins/settings-gradle.lockfile gradle-lockfile local",
	}
	if got := paths(res.Manifests); !slices.Equal(got, want) {
		t.Errorf("manifests %q, want %q", got, want)
	}
	if got := skips(res.Skipped); !slices.Equal(got, []string{"lib/build.gradle.kts no_lockfile"}) {
		t.Errorf("skipped %q", got)
	}
}

func TestReadLegacyLocks(t *testing.T) {
	root := tree(t, map[string]string{
		"gradle/dependency-locks/a.lockfile": "a:b:1",
		"gradle/dependency-locks/b.lockfile": "c:d:2\n",
	})
	dir := filepath.Join(root, "gradle", "dependency-locks")
	data, err := ReadLegacyLocks(dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	purls, _, err := Parse("gradle-lockfile", data)
	if err != nil || !slices.Equal(purls, []string{"pkg:maven/a/b@1", "pkg:maven/c/d@2"}) {
		t.Errorf("purls %v, err %v", purls, err)
	}
	if _, err := ReadLegacyLocks(dir, 8); err != ErrTooLarge {
		t.Errorf("size limit: %v", err)
	}
}
