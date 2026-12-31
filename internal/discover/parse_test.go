package discover

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseFormats(t *testing.T) {
	cases := []struct {
		file, format string
		want         []string
		notes        Notes
	}{
		{"pom.xml", "pom", []string{
			"pkg:maven/com.example/example-lib@1.0.0",
			"pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.9.10",
			"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
		}, Notes{DirectOnly: true, Unresolved: 3}}, // parent-managed, range, undefined property
		{"gradle.lockfile", "gradle-lockfile", []string{
			"pkg:maven/com.google.guava/guava@30.1-jre",
			"pkg:maven/org.apache.commons/commons-text@1.9",
		}, Notes{}},
		{"yarn-v1.lock", "yarn-lock", []string{
			"pkg:npm/%40babel/core@7.1.0",
			"pkg:npm/lodash@4.17.20",
			"pkg:npm/minimist@1.2.5", // alias resolves to the real package
		}, Notes{NonRegistry: 1}},
		{"yarn-berry.lock", "yarn-lock", []string{
			"pkg:npm/%40types/node@20.1.0",
			"pkg:npm/lodash@4.17.20",
			"pkg:npm/resolve@1.22.0",
		}, Notes{}}, // workspace and patch: entries are not dependencies to report
		{"pnpm-v9.yaml", "pnpm-lock", []string{
			"pkg:npm/%40babel/core@7.1.0",
			"pkg:npm/lodash@4.17.20",
			"pkg:npm/react-dom@18.2.0",
		}, Notes{NonRegistry: 1}},
		{"pnpm-v6.yaml", "pnpm-lock", []string{
			"pkg:npm/%40babel/core@7.1.0",
			"pkg:npm/react-dom@18.2.0",
		}, Notes{}},
		{"pnpm-v5.yaml", "pnpm-lock", []string{
			"pkg:npm/%40babel/core@7.1.0",
			"pkg:npm/react-dom@18.2.0",
		}, Notes{NonRegistry: 1}},
		{"uv.lock", "uv-lock", []string{
			"pkg:pypi/requests@2.25.0",
			"pkg:pypi/urllib3@1.26.4",
		}, Notes{NonRegistry: 1}},
		{"Pipfile.lock", "pipfile-lock", []string{
			"pkg:pypi/django@3.2.0",
			"pkg:pypi/pytest@6.2.0",
		}, Notes{NonRegistry: 1}},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			got, notes, err := Parse(c.format, fixture(t, c.file))
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("purls:\n got %v\nwant %v", got, c.want)
			}
			if notes != c.notes {
				t.Errorf("notes = %+v, want %+v", notes, c.notes)
			}
			if notes.Partial() != (c.notes != Notes{}) {
				t.Errorf("Partial() = %v", notes.Partial())
			}
		})
	}
}

func TestParseMalformed(t *testing.T) {
	bad := map[string]string{
		"pom":             "<project><dependencies>",
		"gradle-lockfile": "not a coordinate=x\n",
		"yarn-lock":       "this is not a lockfile",
		"pnpm-lock":       "packages:\n  x: 1\n",
		"uv-lock":         "garbage",
		"pipfile-lock":    `{"default": {}}`,
	}
	for format, data := range bad {
		if _, _, err := Parse(format, []byte(data)); err == nil {
			t.Errorf("%s: no error for malformed input", format)
		}
	}
	if _, _, err := Parse("nope", nil); err == nil {
		t.Error("unknown format accepted")
	}
}

func TestYarnRegistryTarball(t *testing.T) {
	cases := map[string]bool{
		`left-pad@https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz`:          true,
		`"@s/p@https://registry.yarnpkg.com/@s/p/-/p-2.0.0-rc.1.tgz"`:                true,
		`left-pad@https://evil.example/left-pad/-/left-pad-1.3.0.tgz`:                false,
		`left-pad@https://registry.npmjs.org/other/-/other-1.3.0.tgz`:                false,
		`left-pad@http://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz`:           false,
		`left-pad@https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz?x=1`:      false,
		`left-pad@https://registry.npmjs.org/left-pad/-/left-pad-latest.tgz`:         false,
		`left-pad@https://registry.npmjs.org.evil.example/left-pad/-/left-pad-1.tgz`: false,
	}
	for spec, want := range cases {
		if _, got := yarnName(spec); got != want {
			t.Errorf("%s: registry=%v, want %v", spec, got, want)
		}
	}
	lock := "\"left-pad@https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz\":\n  version \"1.3.0\"\n" +
		"\"x@https://example.com/x-1.0.0.tgz\":\n  version \"1.0.0\"\n"
	purls, n, err := Parse("yarn-lock", []byte(lock))
	if err != nil || !slices.Equal(purls, []string{"pkg:npm/left-pad@1.3.0"}) || n.NonRegistry != 1 {
		t.Errorf("got %v %+v %v", purls, n, err)
	}
}

func TestYarnTruncated(t *testing.T) {
	for _, lock := range []string{
		"lodash@^4:\n  version \"4.17.21\"\nleft-pad@^1:\n",              // entry without a version
		"lodash@^4:\n  version \"4.17.21\"\n  resolved \"https://regi",   // open quote
		"lodash@^4:\n  version \"4.17.21\"\n  dependencies:\n    array-", // key without its value
	} {
		if _, _, err := Parse("yarn-lock", []byte(lock)); !errors.Is(err, ErrMalformed) {
			t.Errorf("%q: err=%v, want ErrMalformed", lock, err)
		}
	}
}

func TestRequirementsCount(t *testing.T) {
	pinned, unpinned := RequirementsCount(fixture(t, "requirements.txt"))
	// requests (continued line with --hash) and Django[bcrypt] are pinned; flask>= and -e are not;
	// --index-url and -r are options.
	if pinned != 2 || unpinned != 2 {
		t.Errorf("pinned %d, unpinned %d", pinned, unpinned)
	}
	if p, u := RequirementsCount([]byte("# only comments\n\n")); p != 0 || u != 0 {
		t.Errorf("empty: %d %d", p, u)
	}
}
