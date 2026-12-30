package discover

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestIgnoreMatcher(t *testing.T) {
	cases := []struct {
		pattern, base, path string
		dir, want           bool
	}{
		{"*.lock", "", "a/b/yarn.lock", false, true},
		{"yarn.lock", "", "yarn.lock", false, true},
		{"yarn.lock", "", "x/yarn.lock", false, true}, // no slash: any depth
		{"/yarn.lock", "", "x/yarn.lock", false, false},
		{"/yarn.lock", "", "yarn.lock", false, true},
		{"build/", "", "build", true, true},
		{"build/", "", "build", false, false}, // directories only
		{"build/", "", "a/build", true, true},
		{"docs/build", "", "a/docs/build", true, false}, // a middle slash anchors
		{"docs/build", "", "docs/build", true, true},
		{"**/fixtures", "", "a/b/fixtures", true, true},
		{"**/fixtures", "", "fixtures", true, true},
		{"a/**/z", "", "a/z", true, true},
		{"a/**/z", "", "a/b/c/z", true, true},
		{"out/**", "", "out/x/pom.xml", false, true},
		{"out/**", "", "out", true, false},
		{"lock?.json", "", "lock1.json", false, true},
		{"lock[0-9].json", "", "lock7.json", false, true},
		{"lock[!0-9].json", "", "lock7.json", false, false},
		{`\#x`, "", "#x", false, true},
		{"examples", "sub", "sub/examples", true, true},
		{"examples", "sub", "examples", true, false}, // rules apply below their directory
		{"/examples", "sub", "sub/x/examples", true, false},
		{"pom.xml   ", "", "pom.xml", false, true}, // trailing spaces dropped
	}
	for _, c := range cases {
		r, ok := parseIgnoreLine(c.pattern, c.base)
		if !ok {
			t.Fatalf("%q not parsed", c.pattern)
		}
		g := &ignorer{rules: []ignoreRule{r}}
		if got := g.ignored(c.path, c.dir); got != c.want {
			t.Errorf("%q (base %q) on %q dir=%v: %v, want %v", c.pattern, c.base, c.path, c.dir, got, c.want)
		}
	}
	for _, blank := range []string{"", "   ", "# comment", "!", "/"} {
		if _, ok := parseIgnoreLine(blank, ""); ok {
			t.Errorf("%q should not be a rule", blank)
		}
	}
	// The last match wins: negation re-includes a file.
	g := &ignorer{}
	for _, l := range []string{"*.lock", "!keep/yarn.lock"} {
		r, _ := parseIgnoreLine(l, "")
		g.rules = append(g.rules, r)
	}
	if g.ignored("keep/yarn.lock", false) || !g.ignored("drop/yarn.lock", false) {
		t.Error("negation not applied")
	}
}

func repoTree(t *testing.T, files map[string]string) string {
	t.Helper()
	files[".git/HEAD"] = "ref: refs/heads/main\n"
	return tree(t, files)
}

func TestWalkGitignore(t *testing.T) {
	root := repoTree(t, map[string]string{
		".git/info/exclude":                  "local-only/\n",
		".gitignore":                         "dist/\n*.generated.lock\n/tmp-lock/\n",
		"package.json":                       "{}",
		"package-lock.json":                  "{}",
		"dist/package-lock.json":             "{}", // ignored directory: not entered
		"local-only/go.mod":                  "module x\n",
		"tmp-lock/poetry.lock":               "",
		"api/tmp-lock/poetry.lock":           "", // /tmp-lock/ is anchored to the root
		"api/.gitignore":                     "examples/\n!examples/keep/\nCargo.lock\n",
		"api/Cargo.lock":                     "",
		"api/Cargo.toml":                     "", // its lockfile is ignored: not covered
		"api/examples/a/requirements.txt":    "x==1\n",
		"api/go.mod":                         "module api\n",
		"web/yarn.lock":                      "",
		"web/sub/yarn.generated.lock":        "",                                 // not a dependency file name: nothing to report
		"vendored/lib/.git":                  "gitdir: ../../.git/modules/lib\n", // a submodule
		"vendored/lib/package-lock.json":     "{}",
		"deep/a/b/c/d/e/f/package-lock.json": "{}",
	})
	defer func(d int) { MaxDepth = d }(MaxDepth)
	MaxDepth = 5
	res, err := Walk(root)
	if err != nil {
		t.Fatal(err)
	}
	wantM := []string{
		"api/go.mod go-mod upload",
		"api/tmp-lock/poetry.lock poetry-lock upload",
		"package-lock.json package-lock upload",
		"web/yarn.lock yarn-lock local",
	}
	if got := paths(res.Manifests); !slices.Equal(got, wantM) {
		t.Errorf("manifests:\n got %v\nwant %v", got, wantM)
	}
	wantS := []string{
		"api/Cargo.lock gitignored",
		"api/Cargo.toml no_lockfile",
		"vendored/lib nested_repo",
	}
	if got := skips(res.Skipped); !slices.Equal(got, wantS) {
		t.Errorf("skipped:\n got %v\nwant %v", got, wantS)
	}
	if !res.Truncated || res.TruncatedBy != "depth" {
		t.Errorf("deep tree: truncated=%v by %q, want depth", res.Truncated, res.TruncatedBy)
	}
	if res.IgnoredDirs != 4 { // dist, local-only, tmp-lock, api/examples
		t.Errorf("ignored dirs = %d, want 4", res.IgnoredDirs)
	}
	if res.Repo == "" {
		t.Error("repository root not found")
	}

	// Walking a subdirectory still applies the .gitignore files above it.
	sub, err := Walk(filepath.Join(root, "web"))
	if err != nil {
		t.Fatal(err)
	}
	if got := paths(sub.Manifests); !slices.Equal(got, []string{"yarn.lock yarn-lock local"}) {
		t.Errorf("subdirectory: %v", got)
	}

	// --include-ignored: everything except the nested repository and the depth limit.
	all, err := WalkWith(root, Options{IncludeIgnored: true})
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(paths(all.Manifests), "\n")
	for _, want := range []string{"dist/package-lock.json", "local-only/go.mod", "api/Cargo.lock", "api/examples/a/requirements.txt"} {
		if !strings.Contains(got, want) {
			t.Errorf("--include-ignored misses %s:\n%s", want, got)
		}
	}
	if all.IgnoredDirs != 0 {
		t.Errorf("--include-ignored entered no ignored dirs? %d", all.IgnoredDirs)
	}
}

// Outside a git repository every directory is walked, nested checkouts included, and each one's
// .gitignore applies below it.
func TestWalkNoRepo(t *testing.T) {
	root := tree(t, map[string]string{
		"one/.git/HEAD":         "x",
		"one/.gitignore":        "build/\n",
		"one/package-lock.json": "{}",
		"one/build/go.mod":      "module b\n",
		"two/.git/HEAD":         "x",
		"two/requirements.txt":  "a==1\n",
	})
	res, err := Walk(root)
	if err != nil {
		t.Fatal(err)
	}
	if res.Repo != "" {
		t.Skipf("the temporary directory is inside a git repository (%s)", res.Repo)
	}
	want := []string{"one/package-lock.json package-lock upload", "two/requirements.txt requirements upload"}
	if got := paths(res.Manifests); !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
