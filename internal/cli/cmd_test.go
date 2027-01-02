package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vulnfox-ai/cli/internal/image"
)

const testKey = "vf_abcdefghijklmnopqrstuvwxyz012345"

// fakeAPI imitates the /v1 routes the CLI uses and records what it received.
type fakeAPI struct {
	t        *testing.T
	srv      *httptest.Server
	lastBody map[string]any
	bodies   []map[string]any // every /v1/scan body, in order
	lastUA   string
	lastLang string   // Accept-Language of the last request
	anon     []string // paths asked under /v1/anon/, in order
	mcpVer   []string
	mu       sync.Mutex // the CLI may send MCP requests concurrently
}

func newFake(t *testing.T) *fakeAPI {
	f := &fakeAPI{t: t}
	today := time.Now().UTC().Format("2006-01-02")
	old := time.Now().UTC().AddDate(0, 0, -40).Format("2006-01-02")
	mux := http.NewServeMux()
	keyed := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+testKey {
				w.WriteHeader(401)
				io.WriteString(w, `{"error":"invalid_key"}`)
				return
			}
			h(w, r)
		}
	}
	js := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /v1/search", func(w http.ResponseWriter, r *http.Request) {
		f.lastUA = r.UserAgent()
		if r.URL.Query().Get("q") != "log4j core" {
			t.Errorf("q = %q", r.URL.Query().Get("q"))
		}
		js(w, map[string]any{"cve": []any{map[string]any{
			"id": "CVE-2021-44228", "title": map[string]any{"es": "RCE en Log4j", "en": "RCE in Log4j"},
			"product": "Apache Log4j2", "sev": "critical", "cvss": 10.0, "kev": true,
		}}, "advisory": []any{map[string]any{"id": "A-1", "title": "Log4j \x1b[31mbulletin", "source": "Cisco"}}})
	})
	mux.HandleFunc("GET /v1/cve/{id}", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("id") != "CVE-2021-44228" {
			w.WriteHeader(404)
			return
		}
		js(w, map[string]any{
			"id": "CVE-2021-44228", "severity": "critical", "published": "2021-12-10T10:15:09Z", "auth": false,
			"cvss": map[string]any{"score": 10.0, "vector": "CVSS:3.1/AV:N"},
			"epss": map[string]any{"score": 0.97, "percentile": 0.999},
			"kev":  map[string]any{"date_added": "2021-12-10", "ransomware": true},
			"untrusted": map[string]any{"vendor_name": "Apache", "product_name": "Log4j2", "desc_en": "desc",
				"ai": map[string]any{
					"en":          map[string]any{"untrusted_title": "RCE in Log4j", "untrusted_summary": "Bad bug."},
					"remediation": map[string]any{"fixed_versions": []any{"2.17.1"}, "untrusted_action_en": "Update now."},
				}},
		})
	})
	mux.HandleFunc("GET /v1/kev", func(w http.ResponseWriter, r *http.Request) {
		js(w, map[string]any{"items": []any{
			map[string]any{"id": "CVE-2026-1", "kev": today, "cvss": 9.8, "vendors": []any{"fortinet"},
				"untrusted": map[string]any{"vendor": "Fortinet", "name": "FortiOS bug"}},
			map[string]any{"id": "CVE-2026-2", "kev": today, "vendors": []any{"cisco"},
				"untrusted": map[string]any{"vendor": "Cisco", "name": "IOS bug"}},
			map[string]any{"id": "CVE-2020-3", "kev": old, "vendors": []any{"fortinet"}},
		}})
	})
	mux.HandleFunc("GET /v1/advisories", func(w http.ResponseWriter, r *http.Request) {
		js(w, map[string]any{"items": []any{
			map[string]any{"id": "a1", "source": "cisco", "name": "Cisco", "severity": "critical", "cves": 2.0,
				"exploited": 1.0, "published": today + "T00:00:00Z", "untrusted": map[string]any{"title": "t1"}},
			map[string]any{"id": "a2", "source": "msrc", "name": "Microsoft", "exploited": 0.0,
				"untrusted": map[string]any{"title": "t2"}},
		}})
	})
	mux.HandleFunc("GET /v1/me", keyed(func(w http.ResponseWriter, r *http.Request) {
		js(w, map[string]any{"email": "a@example.com"})
	}))
	mux.HandleFunc("/v1/watch", keyed(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			f.lastBody = nil
			json.NewDecoder(r.Body).Decode(&f.lastBody)
		}
		if r.Method == http.MethodDelete && r.URL.Query().Get("key") != "vendor:cisco" {
			t.Errorf("delete key = %q", r.URL.Query().Get("key"))
		}
		js(w, map[string]any{"watch": []any{map[string]any{
			"key": "product:fortinet/fortios", "label": "FortiOS", "versions": []any{"7.2"},
		}}})
	}))
	mux.HandleFunc("POST /v1/scan", keyed(func(w http.ResponseWriter, r *http.Request) {
		f.lastBody = nil
		json.NewDecoder(r.Body).Decode(&f.lastBody)
		f.bodies = append(f.bodies, f.lastBody)
		content, _ := f.lastBody["content"].(string)
		if strings.Contains(content, "BROKEN") {
			w.WriteHeader(400)
			js(w, map[string]any{"error": "malformed"})
			return
		}
		if f.lastBody["filename"] == "go.mod" && !strings.Contains(content, "require") {
			w.WriteHeader(400)
			js(w, map[string]any{"error": "no_components"})
			return
		}
		findings := []any{map[string]any{
			"ecosystem": "npm", "name": "lodash", "version": "4.17.20", "id": "CVE-2021-23337",
			"sev": "high", "kev": false, "status": "affected", "fixed": "4.17.21",
		}}
		if comps, ok := f.lastBody["components"].([]any); ok && len(comps) > 0 {
			if s, _ := comps[0].(string); strings.HasPrefix(s, "pkg:deb/") {
				js(w, map[string]any{"n_components": float64(len(comps)), "distros": []any{"Debian:12"}, "findings": []any{
					map[string]any{"ecosystem": "Debian:12", "name": "openssl", "version": "3.0.11-1~deb12u2", "id": "CVE-2024-1",
						"sev": "critical", "kev": false, "status": "affected", "fixed": "3.0.15-1~deb12u1", "unfixed": false},
					map[string]any{"ecosystem": "Debian:12", "name": "glibc", "version": "2.36-9", "id": "CVE-2024-2",
						"sev": "critical", "kev": false, "status": "affected", "fixed": nil, "unfixed": true},
				}})
				return
			}
		}
		if f.lastBody["filename"] == "clean.txt" {
			findings = []any{map[string]any{"id": "X", "sev": "critical", "kev": true, "status": "possible"}}
		}
		js(w, map[string]any{"n_components": 1.0, "counts": map[string]any{"total": 1.0, "high": 1.0}, "findings": findings})
	}))
	mux.HandleFunc("POST /mcp", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testKey {
			w.WriteHeader(401)
			io.WriteString(w, `{"error":"invalid_key"}`)
			return
		}
		f.mu.Lock()
		f.mcpVer = append(f.mcpVer, r.Header.Get("MCP-Protocol-Version"))
		f.mu.Unlock()
		var m map[string]any
		json.NewDecoder(r.Body).Decode(&m)
		if m["id"] == nil {
			w.WriteHeader(202)
			return
		}
		res := map[string]any{"tools": []any{}}
		if m["method"] == "initialize" {
			res = map[string]any{"protocolVersion": "2025-06-18"}
		}
		js(w, map[string]any{"jsonrpc": "2.0", "id": m["id"], "result": res})
	})
	// /v1/anon/… is served like the API does without login: the same routes, with the
	// x-ratelimit-* headers of the per-IP allowance (synthetic values).
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.lastLang = r.Header.Get("Accept-Language")
		f.mu.Unlock()
		if rest, ok := strings.CutPrefix(r.URL.Path, "/v1/anon/"); ok {
			if r.Header.Get("Authorization") != "" {
				t.Errorf("a key went to /v1/anon/%s", rest)
			}
			f.mu.Lock()
			f.anon = append(f.anon, r.Method+" "+rest)
			f.mu.Unlock()
			w.Header().Set("X-RateLimit-Limit", "100")
			w.Header().Set("X-RateLimit-Remaining", "97")
			if rest == "scan" {
				w.Header().Set("X-RateLimit-Limit", "10")
				w.Header().Set("X-RateLimit-Remaining", "9")
			}
			r.URL.Path = "/v1/" + rest
			r.Header.Set("Authorization", "Bearer "+testKey)
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

// fakeCatalog stands in for Syft.
var fakeCatalog func(ctx context.Context, ref, platform string) (*image.Inventory, error)

// run executes the CLI with args and returns stdout, stderr and the error.
func run(t *testing.T, f *fakeAPI, env map[string]string, stdin string, args ...string) (string, string, error) {
	t.Helper()
	var out, errb bytes.Buffer
	e := map[string]string{"XDG_CONFIG_HOME": t.TempDir(), "VULNFOX_API": f.srv.URL + "/v1", "LANG": "en_US.UTF-8"}
	for k, v := range env {
		e[k] = v
	}
	root := NewRoot(Env{Stdin: strings.NewReader(stdin), Stdout: &out, Stderr: &errb, Getenv: func(k string) string { return e[k] },
		Catalog: fakeCatalog})
	root.SetArgs(args)
	err := root.Execute()
	return out.String(), errb.String(), err
}

func TestSearch(t *testing.T) {
	f := newFake(t)
	out, _, err := run(t, f, nil, "", "search", "log4j", "core", "--lang", "es")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"CVE-2021-44228", "Crítica", "RCE en Log4j — Apache Log4j2", "Cisco: Log4j [31mbulletin"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Error("escape sequence from external text reached the terminal")
	}
	if !strings.HasPrefix(f.lastUA, "vulnfox-cli/") {
		t.Errorf("user agent %q", f.lastUA)
	}
}

func TestCVE(t *testing.T) {
	f := newFake(t)
	out, _, err := run(t, f, nil, "", "cve", "cve-2021-44228")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"RCE in Log4j", "97.0% (p100)", "2021-12-10, used in ransomware", "no authentication", "2.17.1", "Update now.", "/en/cve/CVE-2021-44228/"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	out, _, _ = run(t, f, nil, "", "cve", "CVE-2021-44228", "--json")
	var m map[string]any
	if json.Unmarshal([]byte(out), &m) != nil || m["id"] != "CVE-2021-44228" {
		t.Errorf("--json: %s", out)
	}
	if _, _, err := run(t, f, nil, "", "cve", "CVE-2099-0001"); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("missing CVE: %v", err)
	}
	if _, _, err := run(t, f, nil, "", "cve", "nope"); err == nil {
		t.Error("invalid ID accepted")
	}
}

func TestKEVAndAdvisories(t *testing.T) {
	f := newFake(t)
	out, _, _ := run(t, f, nil, "", "kev", "--vendor", "Fortinet")
	if !strings.Contains(out, "CVE-2026-1") || strings.Contains(out, "CVE-2026-2") || strings.Contains(out, "CVE-2020-3") {
		t.Errorf("kev --vendor:\n%s", out)
	}
	out, _, _ = run(t, f, nil, "", "kev", "--days", "60", "--json")
	var k struct{ Total int }
	json.Unmarshal([]byte(out), &k)
	if k.Total != 3 {
		t.Errorf("kev --days 60 total = %d", k.Total)
	}
	out, _, _ = run(t, f, nil, "", "advisories", "--exploited")
	if !strings.Contains(out, "a1") || strings.Contains(out, "a2") {
		t.Errorf("advisories --exploited:\n%s", out)
	}
}

func TestAuth(t *testing.T) {
	f := newFake(t)
	dir := t.TempDir()
	env := map[string]string{"XDG_CONFIG_HOME": dir}
	if _, _, err := run(t, f, env, "nope\n", "auth", "login"); err == nil {
		t.Error("bad key accepted")
	}
	if _, _, err := run(t, f, env, "vf_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\n", "auth", "login"); err == nil {
		t.Error("key rejected by the API was saved")
	}
	_, errOut, err := run(t, f, env, testKey+"\n", "auth", "login")
	if err != nil || !strings.Contains(errOut, "a@example.com") {
		t.Fatalf("login: %v %s", err, errOut)
	}
	st, err := os.Stat(filepath.Join(dir, "vulnfox", "config.json"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("config file: %v %v", err, st)
	}
	out, _, err := run(t, f, env, "", "auth", "status")
	if err != nil || !strings.Contains(out, "vf_abcd") || strings.Contains(out, testKey) {
		t.Errorf("status: %v %s", err, out)
	}
	run(t, f, env, "", "auth", "logout")
	if _, _, err := run(t, f, env, "", "watch"); err == nil || !strings.Contains(err.Error(), "auth login") {
		t.Errorf("after logout: %v", err)
	}
}

func TestWatch(t *testing.T) {
	f := newFake(t)
	env := map[string]string{"VULNFOX_KEY": testKey}
	out, _, err := run(t, f, env, "", "watch", "add", "product:fortinet/fortios", "--versions", "7.2,7.4.3")
	if err != nil || !strings.Contains(out, "FortiOS") {
		t.Fatalf("watch add: %v %s", err, out)
	}
	if v := f.lastBody["versions"].([]any); len(v) != 2 || v[1] != "7.4.3" {
		t.Errorf("versions sent: %v", f.lastBody)
	}
	run(t, f, env, "", "watch", "add", "vendor:cisco")
	if _, ok := f.lastBody["versions"]; ok {
		t.Error("versions sent without --versions")
	}
	if _, _, err := run(t, f, env, "", "watch", "rm", "vendor:cisco"); err != nil {
		t.Error(err)
	}
	if _, _, err := run(t, f, map[string]string{"VULNFOX_KEY": "vf_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"}, "", "watch"); err == nil ||
		!strings.Contains(err.Error(), "401") {
		t.Errorf("bad key: %v", err)
	}
}

func TestScanFailOn(t *testing.T) {
	f := newFake(t)
	env := map[string]string{"VULNFOX_KEY": testKey}
	dir := t.TempDir()
	lock := filepath.Join(dir, "package-lock.json")
	os.WriteFile(lock, []byte(`{"packages":{}}`), 0o600)
	clean := filepath.Join(dir, "clean.txt")
	os.WriteFile(clean, []byte("x"), 0o600)
	exit := func(err error) int {
		var e *ExitError
		if err == nil {
			return 0
		}
		if errors.As(err, &e) {
			return e.Code
		}
		return 2
	}
	out, _, err := run(t, f, env, "", "scan", lock)
	if exit(err) != 0 || !strings.Contains(out, "npm/lodash") || !strings.Contains(out, "4.17.21") {
		t.Errorf("scan: %v\n%s", err, out)
	}
	if f.lastBody["filename"] != "package-lock.json" || f.lastBody["content"] != `{"packages":{}}` {
		t.Errorf("body sent: %v", f.lastBody)
	}
	cases := map[string]int{"high": 1, "critical": 0, "kev": 0, "any": 1, "none": 0}
	for level, want := range cases {
		if _, _, err := run(t, f, env, "", "scan", lock, "--fail-on", level); exit(err) != want {
			t.Errorf("--fail-on %s: exit %d, want %d", level, exit(err), want)
		}
	}
	// "possible" findings never fail, even if critical and in KEV.
	if _, _, err := run(t, f, env, "", "scan", clean, "--fail-on", "any"); exit(err) != 0 {
		t.Errorf("possible finding failed: %v", err)
	}
	run(t, f, env, "", "scan", "--purl", "pkg:npm/a@1", "--purl", "pkg:npm/b@2")
	if c := f.lastBody["components"].([]any); len(c) != 2 {
		t.Errorf("purls sent: %v", f.lastBody)
	}
	if _, _, err := run(t, f, env, "", "scan", lock, "--fail-on", "nope"); exit(err) != 2 {
		t.Errorf("bad --fail-on: %v", err)
	}
	// No input walks the current directory; an empty one has nothing to check (exit 2).
	t.Chdir(t.TempDir())
	if _, _, err := run(t, f, env, "", "scan"); exit(err) != 2 {
		t.Errorf("no input in an empty directory: %v", err)
	}
}

func TestMCPServe(t *testing.T) {
	f := newFake(t)
	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		``,
	}, "\n")
	env := map[string]string{"VULNFOX_KEY": testKey, "VULNFOX_MCP_URL": f.srv.URL + "/mcp"}
	out, _, err := run(t, f, env, in, "mcp", "serve")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], `"protocolVersion":"2025-06-18"`) || !strings.Contains(lines[1], `"tools"`) {
		t.Fatalf("stdout:\n%s", out)
	}
	f.mu.Lock()
	if f.mcpVer[0] != "" || f.mcpVer[1] != "2025-06-18" || f.mcpVer[2] != "2025-06-18" {
		t.Errorf("MCP-Protocol-Version headers: %v", f.mcpVer)
	}
	f.mu.Unlock()
	env["VULNFOX_KEY"] = "vf_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	out, _, _ = run(t, f, env, `{"jsonrpc":"2.0","id":7,"method":"tools/list"}`+"\n", "mcp", "serve")
	var m struct {
		ID    int
		Error struct{ Message string }
	}
	if json.Unmarshal([]byte(out), &m) != nil || m.ID != 7 || !strings.Contains(m.Error.Message, "401") {
		t.Errorf("401 not turned into a JSON-RPC error: %s", out)
	}
}

func TestScanImage(t *testing.T) {
	f := newFake(t)
	env := map[string]string{"VULNFOX_KEY": testKey}
	var seenRef, seenPlatform string
	fakeCatalog = func(_ context.Context, ref, platform string) (*image.Inventory, error) {
		seenRef, seenPlatform = ref, platform
		if ref == "broken" {
			return nil, fmt.Errorf("could not read image %s", ref)
		}
		purls := make([]string, 0, 12001)
		for i := 0; i < 12001; i++ {
			purls = append(purls, fmt.Sprintf("pkg:deb/debian/p%d@1.0?distro=debian-12", i))
		}
		return &image.Inventory{Ref: ref, Distro: "debian 12", PURLs: purls}, nil
	}
	t.Cleanup(func() { fakeCatalog = nil })
	out, errOut, err := run(t, f, env, "", "scan", "--image", "debian:12", "--platform", "linux/arm64")
	if err != nil {
		t.Fatal(err)
	}
	if seenRef != "debian:12" || seenPlatform != "linux/arm64" || !strings.Contains(errOut, "debian:12") {
		t.Errorf("catalog called with %q %q; stderr %q", seenRef, seenPlatform, errOut)
	}
	// 12001 purls → 3 batches of up to 5000; findings of every batch add up.
	if c := f.lastBody["components"].([]any); len(c) != 2001 {
		t.Errorf("last batch has %d components", len(c))
	}
	for _, want := range []string{"debian:12  (debian 12)", "Debian:12/openssl", "no fix yet", "12001 components, 6 findings", "3 without a fix"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	out, _, err = run(t, f, env, "", "scan", "--image", "debian:12", "--ignore-unfixed", "--fail-on", "critical", "--json")
	var e *ExitError
	if !errors.As(err, &e) || e.Code != 1 {
		t.Errorf("critical fixable finding should fail: %v", err)
	}
	var res struct {
		Counts        map[string]int
		Findings      []map[string]any
		HiddenUnfixed int    `json:"hidden_unfixed"`
		ImageDistro   string `json:"image_distro"`
	}
	if json.Unmarshal([]byte(out), &res) != nil || len(res.Findings) != 3 || res.HiddenUnfixed != 3 || res.ImageDistro != "debian 12" {
		t.Errorf("--json: %s", out)
	}
	if _, _, err := run(t, f, env, "", "scan", "--image", "broken"); err == nil || !strings.Contains(err.Error(), "broken") {
		t.Errorf("catalog error: %v", err)
	}
	if _, _, err := run(t, f, env, "", "scan", "--sbom-out", "x.json", "a.json"); !errors.As(err, &e) || e.Code != 2 {
		t.Errorf("--sbom-out without --image: %v", err)
	}
}

// pagedKEV serves /v1/kev in pages of 2 (newest first unless swap) and counts the requests.
func pagedKEV(t *testing.T, rows []string, swap bool) (string, *int) {
	t.Helper()
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		start := 0
		fmt.Sscan(r.URL.Query().Get("cursor"), &start)
		end := min(start+2, len(rows))
		var items []map[string]any
		for i, d := range rows[start:end] {
			items = append(items, map[string]any{"id": fmt.Sprintf("CVE-2026-%d", start+i+1), "kev": d})
		}
		if swap && start == 2 {
			items[0], items[1] = items[1], items[0]
		}
		res := map[string]any{"items": items, "next_cursor": nil}
		if end < len(rows) {
			res["next_cursor"] = fmt.Sprint(end)
		}
		json.NewEncoder(w).Encode(res)
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/v1", &calls
}

func runAt(t *testing.T, base string, args ...string) (string, string, error) {
	t.Helper()
	var out, errb bytes.Buffer
	// With a key: these fakes serve the keyed routes (pages of any size, no /v1/anon/).
	e := map[string]string{"XDG_CONFIG_HOME": t.TempDir(), "VULNFOX_API": base, "LANG": "en_US.UTF-8", "VULNFOX_KEY": testKey}
	root := NewRoot(Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb, Getenv: func(k string) string { return e[k] }})
	root.SetArgs(args)
	err := root.Execute()
	return out.String(), errb.String(), err
}

func TestKEVPagesStopOnlyWhenOrderHolds(t *testing.T) {
	d := func(n int) string { return time.Now().UTC().AddDate(0, 0, -n).Format("2006-01-02") }
	rows := []string{d(1), d(2), d(20), d(21), d(22), d(23)}
	base, calls := pagedKEV(t, rows, false)
	out, _, err := runAt(t, base, "kev", "--days", "7", "--json")
	if err != nil || *calls != 2 || !strings.Contains(out, `"total": 2`) {
		t.Fatalf("ordered: calls=%d err=%v\n%s", *calls, err, out)
	}
	base, calls = pagedKEV(t, rows, true) // page 2 out of order: must read everything
	_, _, err = runAt(t, base, "kev", "--days", "7", "--json")
	if err != nil || *calls != 3 {
		t.Fatalf("unordered: calls=%d err=%v", *calls, err)
	}
}

func TestKEVTruncationIsNeverSilent(t *testing.T) {
	d := time.Now().UTC().Format("2006-01-02")
	base, calls := pagedKEV(t, []string{d, d, d, d, d, d}, false)
	out, errOut, err := runAt(t, base, "kev", "--days", "7", "--max-pages", "2", "--json")
	if err != nil || *calls != 2 || !strings.Contains(out, `"truncated": true`) ||
		!strings.Contains(errOut, "--max-pages 4") {
		t.Fatalf("calls=%d err=%v\nout=%s\nerr=%s", *calls, err, out, errOut)
	}
}
