package discover

import (
	"encoding/json"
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

// A truncated or garbled copy of a real file fails with ErrMalformed or parses to a subset: it
// never invents packages that are not in the original.
func TestRealCorrupted(t *testing.T) {
	for rel, format := range realInputs(t) {
		if format == LegacyGradleLocks {
			continue
		}
		t.Run(rel, func(t *testing.T) {
			full, _, _ := parseReal(t, rel, format)
			data, _ := os.ReadFile(filepath.Join(realDir, filepath.FromSlash(rel)))
			for _, bad := range [][]byte{
				data[:len(data)/2],                           // cut in the middle of a line
				append([]byte("\x00\x01garbage\n"), data...), // binary junk at the top
			} {
				purls, _, err := Parse(format, bad)
				if err != nil {
					continue
				}
				for _, p := range purls {
					if !slices.Contains(full, p) {
						t.Errorf("corrupted copy invented %s", p)
					}
				}
			}
		})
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
