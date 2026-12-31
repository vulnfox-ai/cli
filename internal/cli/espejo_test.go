package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// espejoEntry is one row of the site's header spec (vuln-tracker docs/cli-espejo.json, copied to
// testdata): the `$ vulnfox ...` header a page shows, the arguments that run it and the /v1 route
// the page's data comes from.
type espejoEntry struct {
	Header string   `json:"header"`
	Where  string   `json:"where"`
	CLI    []string `json:"cli"`
	Route  *string  `json:"route"`
	Kind   string   `json:"kind"`
}

// loadEspejo reads testdata/cli-espejo.json, or $VULNFOX_ESPEJO (the file in a vuln-tracker
// checkout) to check this CLI against a newer site.
func loadEspejo(t *testing.T) []espejoEntry {
	t.Helper()
	path := os.Getenv("VULNFOX_ESPEJO")
	if path == "" {
		path = "testdata/cli-espejo.json"
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Headers []espejoEntry `json:"headers"`
	}
	if err := json.Unmarshal(b, &spec); err != nil || len(spec.Headers) == 0 {
		t.Fatalf("%s: %v", path, err)
	}
	return spec.Headers
}

// Every header of the site is a command of this CLI: it parses, and the data ones ask for the
// same /v1 route as the page. The fake server answers {} (the output does not matter here).
func TestSiteHeadersAreCommands(t *testing.T) {
	spec := loadEspejo(t)
	// Commands that read a file (`stack upload package-lock.json`) run next to a real one, or
	// they stop at the stat and never ask for their route.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"),
		[]byte(`{"name":"x","lockfileVersion":3,"packages":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	for _, h := range spec {
		if h.CLI == nil || h.Kind == "decorative" {
			continue
		}
		if !strings.HasPrefix(h.Header, "$ vulnfox") {
			t.Errorf("%q: not a vulnfox header", h.Header)
		}
		if h.Kind == "local" && h.CLI[0] == "auth" {
			continue // auth login asks for a key on the terminal: covered by its own tests
		}
		var mu sync.Mutex
		var paths []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			paths = append(paths, strings.TrimPrefix(r.URL.Path, "/v1"))
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{}`))
		}))
		_, _, err := runWithKey(t, srv.URL+"/v1", append(h.CLI, "--json")...)
		srv.Close()
		if err != nil && (strings.Contains(err.Error(), "unknown") || strings.Contains(err.Error(), "accepts") ||
			strings.Contains(err.Error(), "requires") || strings.Contains(err.Error(), "only works") ||
			strings.Contains(err.Error(), "does not work")) {
			t.Errorf("%q (%s): `vulnfox %s` is not a valid command: %v", h.Header, h.Where, strings.Join(h.CLI, " "), err)
			continue
		}
		switch {
		case h.Route == nil:
			if len(paths) != 0 {
				t.Errorf("%q: expected no request, got %v", h.Header, paths)
			}
		case len(paths) == 0 || paths[0] != *h.Route:
			t.Errorf("%q: `vulnfox %s` asked for %v, the page reads %s", h.Header, strings.Join(h.CLI, " "), paths, *h.Route)
		}
	}
}

// runWithKey is runAt with a (fake) key saved, for the commands that need an account.
func runWithKey(t *testing.T, base string, args ...string) (string, string, error) {
	t.Helper()
	var out, errb bytes.Buffer
	e := map[string]string{"XDG_CONFIG_HOME": t.TempDir(), "VULNFOX_API": base, "VULNFOX_KEY": "vf_test", "LANG": "en_US.UTF-8"}
	root := NewRoot(Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb, Getenv: func(k string) string { return e[k] }})
	root.SetArgs(args)
	err := root.Execute()
	return out.String(), errb.String(), err
}
