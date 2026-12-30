package discover

import (
	"encoding/json"
	"errors"
	"flag"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Real lockfiles (testdata/real, see PROVENANCE.md there): each dependency file has a
// <file>.golden next to it with the notes and the package URLs it must give. Regenerate with
// `go test ./internal/discover -run TestRealGolden -update` and review the diff: the goldens are
// also what the API's parity test (vuln-tracker tests/test_cli_purl_parity.py) checks.

var update = flag.Bool("update", false, "rewrite the .golden files of testdata/real")

const realDir = "testdata/real"

// realInputs lists the dependency files of testdata/real (rel path -> format). A legacy
// gradle/dependency-locks directory is one input.
func realInputs(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(realDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel := filepath.ToSlash(strings.TrimPrefix(p, realDir+string(filepath.Separator)))
		if d.IsDir() {
			if isLegacyGradleLocks(rel) {
				out[rel] = LegacyGradleLocks
				return fs.SkipDir
			}
			return nil
		}
		if format, mode, ok, _ := Classify(path.Dir(rel), d.Name()); ok && mode == Local {
			out[rel] = format
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// parseReal parses one input of testdata/real like `vulnfox scan` does.
func parseReal(t *testing.T, rel, format string) ([]string, Notes, error) {
	t.Helper()
	full := filepath.Join(realDir, filepath.FromSlash(rel))
	if format == LegacyGradleLocks {
		data, err := ReadLegacyLocks(full, 5<<20)
		if err != nil {
			t.Fatal(err)
		}
		return Parse("gradle-lockfile", data)
	}
	data, err := os.ReadFile(full)
	if err != nil {
		t.Fatal(err)
	}
	return Parse(format, data)
}

func golden(purls []string, n Notes) string {
	notes, _ := json.Marshal(n)
	return "# notes: " + string(notes) + "\n" + strings.Join(purls, "\n") + "\n"
}

func TestRealGolden(t *testing.T) {
	inputs := realInputs(t)
	if len(inputs) == 0 {
		t.Fatal("no real fixtures")
	}
	for rel, format := range inputs {
		t.Run(rel, func(t *testing.T) {
			purls, notes, err := parseReal(t, rel, format)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if len(purls) == 0 {
				t.Fatal("no package URLs")
			}
			got := golden(purls, notes)
			gp := filepath.Join(realDir, filepath.FromSlash(rel)) + ".golden"
			if *update {
				if err := os.WriteFile(gp, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(gp)
			if err != nil {
				t.Fatalf("%v (run with -update)", err)
			}
			if got != string(want) {
				t.Errorf("%s differs from the golden:\n got %s\nwant %s", rel, got, want)
			}
		})
	}
}

// A copy of a real file cut in the middle of a line, or with binary junk at the top, fails with
// ErrMalformed: it is never half read. (A cut that falls exactly between two entries of a
// line-based lockfile is still a valid, smaller lockfile and cannot be told apart.)
func TestRealCorrupted(t *testing.T) {
	for rel, format := range realInputs(t) {
		if format == LegacyGradleLocks {
			continue
		}
		t.Run(rel, func(t *testing.T) {
			data, _ := os.ReadFile(filepath.Join(realDir, filepath.FromSlash(rel)))
			for name, bad := range map[string][]byte{
				"cut":     data[:len(data)/2],
				"garbage": append([]byte("\x00\x01garbage\n"), data...),
			} {
				if purls, _, err := Parse(format, bad); !errors.Is(err, ErrMalformed) {
					t.Errorf("%s: err=%v with %d package URLs, want ErrMalformed", name, err, len(purls))
				}
			}
		})
	}
}

// The node/mono-* fixtures are one workspace project (two packages, an npm: alias, a registry
// tarball URL, ranges, dev and transitive dependencies) locked by each supported yarn and pnpm
// version. They must all give the same packages; the one exception is a version yarn 4 took
// from its metadata cache a day earlier than the others resolved.
func TestRealNodeToolsAgree(t *testing.T) {
	sets := map[string][]string{}
	for rel, format := range realInputs(t) {
		if strings.HasPrefix(rel, "node/mono-") {
			purls, _, err := parseReal(t, rel, format)
			if err != nil {
				t.Fatalf("%s: %v", rel, err)
			}
			sets[path.Dir(rel)] = purls
		}
	}
	known := map[string][2]string{ // dir -> {yarn 1 package URL, what this tool locked instead}
		"node/mono-yarn4": {"pkg:npm/electron-to-chromium@1.5.516", "pkg:npm/electron-to-chromium@1.5.515"},
	}
	ref := sets["node/mono-yarn1"]
	if len(sets) != 7 || len(ref) == 0 {
		t.Fatalf("want 7 lockfiles of the same project, got %d", len(sets))
	}
	for dir, got := range sets {
		want := ref
		if k, ok := known[dir]; ok {
			want = slices.Clone(ref)
			want[slices.Index(want, k[0])] = k[1]
			slices.Sort(want)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s differs from yarn 1:\n got %v\nwant %v", dir, got, want)
		}
	}
}

// uv-app/uv.lock was made by `uv lock`; uv-export.txt is `uv export` of the same project, so
// this checks the parser against uv itself, not against its own output: every pinned line is a
// package URL, and the git and editable lines are the ones left out.
func TestRealUvMatchesUvExport(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(realDir, "python", "uv-app", "uv-export.txt"))
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	other := 0
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if name, ver, ok := strings.Cut(line, "=="); ok {
			ver, _, _ = strings.Cut(ver, " ")
			want = append(want, pypiPURL(name, ver))
		} else {
			other++ // -e ./local or name @ git+…
		}
	}
	slices.Sort(want)
	got, notes, err := parseReal(t, "python/uv-app/uv.lock", "uv-lock")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, want) {
		t.Errorf("uv.lock vs uv export:\n got %v\nwant %v", got, want)
	}
	if other != 2 || notes.NonRegistry != 1 {
		t.Errorf("non-registry: export %d lines, notes %+v (want the git one only; the editable is local)", other, notes)
	}
}
