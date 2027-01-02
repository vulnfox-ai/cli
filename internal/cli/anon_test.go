package cli

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// runNoKey runs the CLI against base with no key anywhere (no flag, env or saved config).
func runNoKey(t *testing.T, base string, extra map[string]string, args ...string) (string, string, error) {
	t.Helper()
	var out, errb bytes.Buffer
	e := map[string]string{"XDG_CONFIG_HOME": t.TempDir(), "VULNFOX_API": base, "LANG": "en_US.UTF-8"}
	for k, v := range extra {
		e[k] = v
	}
	root := NewRoot(Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb, Getenv: func(k string) string { return e[k] },
		Catalog: fakeCatalog})
	root.SetArgs(args)
	err := root.Execute()
	return out.String(), errb.String(), err
}

func TestAnonSearchSaysNoAccountAndWhatIsLeft(t *testing.T) {
	f := newFake(t)
	out, errOut, err := run(t, f, nil, "", "search", "log4j", "core")
	if err != nil {
		t.Fatal(err)
	}
	if len(f.anon) != 1 || f.anon[0] != "GET search" {
		t.Fatalf("anon requests = %v", f.anon)
	}
	if !strings.Contains(out, "CVE-2021-44228") {
		t.Errorf("no result:\n%s", out)
	}
	for _, want := range []string{"No account", "97 of 100 queries left today", "vulnfox auth login"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("missing %q in stderr %q", want, errOut)
		}
	}
	if strings.Contains(out, "No account") {
		t.Error("the summary went to stdout (breaks --json and pipes)")
	}
	if f.lastLang != "en-US, en;q=0.9" {
		t.Errorf("Accept-Language = %q", f.lastLang)
	}
	// In Spanish, from the environment.
	_, errOut, err = run(t, f, map[string]string{"LANG": "es_AR.UTF-8"}, "", "search", "log4j", "core")
	if err != nil || !strings.Contains(errOut, "Sin cuenta") || !strings.Contains(errOut, "Te quedan 97 de 100 consultas") {
		t.Fatalf("err=%v stderr=%q", err, errOut)
	}
	if f.lastLang != "es-AR, es;q=0.9" {
		t.Errorf("Accept-Language = %q", f.lastLang)
	}
}

func TestKeyedRunHasNoAnonSummary(t *testing.T) {
	f := newFake(t)
	_, errOut, err := run(t, f, map[string]string{"VULNFOX_KEY": testKey}, "", "search", "log4j", "core")
	if err != nil || len(f.anon) != 0 || strings.Contains(errOut, "No account") {
		t.Fatalf("err=%v anon=%v stderr=%q", err, f.anon, errOut)
	}
}

func TestAnonScan(t *testing.T) {
	f := newFake(t)
	_, errOut, err := run(t, f, nil, "", "scan", "--purl", "pkg:npm/lodash@4.17.20")
	if err != nil {
		t.Fatal(err)
	}
	if len(f.anon) != 1 || f.anon[0] != "POST scan" {
		t.Fatalf("anon requests = %v", f.anon)
	}
	if !strings.Contains(errOut, "9 of 10 scans left today") {
		t.Errorf("stderr %q", errOut)
	}
}

func TestAnonScanBatchesAreSmaller(t *testing.T) {
	f := newFake(t)
	args := []string{"scan"}
	for i := range 2500 {
		args = append(args, "--purl", "pkg:npm/p"+strings.Repeat("x", i%3)+"@1."+string(rune('0'+i%10)))
	}
	if _, _, err := run(t, f, nil, "", args...); err != nil {
		t.Fatal(err)
	}
	if len(f.bodies) != 2 {
		t.Fatalf("%d scan requests, want 2 (2,000 package URLs each without login)", len(f.bodies))
	}
	if n := len(f.bodies[0]["components"].([]any)); n != 2000 {
		t.Errorf("first batch %d", n)
	}
}

func TestAnonKEVIsOnePageAndSaysSo(t *testing.T) {
	d := time.Now().UTC().Format("2006-01-02")
	base, calls := pagedKEV(t, []string{d, d, d, d, d, d}, false)
	out, errOut, err := runNoKey(t, base, nil, "kev", "--days", "7", "--json")
	if err != nil || *calls != 1 || !strings.Contains(out, `"truncated": true`) {
		t.Fatalf("calls=%d err=%v\n%s", *calls, err, out)
	}
	if !strings.Contains(errOut, "only the first page") || strings.Contains(errOut, "--max-pages") {
		t.Errorf("stderr %q", errOut)
	}
}

// loginAPI answers every request with the 429 the API sends when the allowance without login
// runs out (synthetic values) and counts them.
func loginAPI(t *testing.T, body string) (string, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if !strings.HasPrefix(r.URL.Path, "/v1/anon/") {
			t.Errorf("path %s", r.URL.Path)
		}
		w.Header().Set("Retry-After", "3600")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/v1", &calls
}

func TestAnonLimitShowsServerMessageAsIs(t *testing.T) {
	msg := "Llegaste al límite gratis sin login: 10 escaneos por día por IP. Corré `vulnfox auth login` para seguir (beta por invitación: https://vulnfox.ai/es/beta/)."
	base, calls := loginAPI(t, `{"error":"login_required","scope":"anon_scan","limit":10,"login":"vulnfox auth login","message":"`+msg+`"}`)
	out, _, err := runNoKey(t, base, map[string]string{"LANG": "es_AR.UTF-8"}, "scan", "--purl", "pkg:npm/lodash@4.17.20", "--json")
	// scan names the input that stopped ("--purl: …"); the rest is the server's text untouched.
	if exitCode(err) != 2 || err.Error() != "--purl: "+msg {
		t.Fatalf("exit %d, err %q, want the server's message as is", exitCode(err), err)
	}
	if out != "" || calls.Load() != 1 {
		t.Errorf("out=%q calls=%d (no result and no retry on a spent allowance)", out, calls.Load())
	}
}

func TestAnonLimitAlwaysPointsToLogin(t *testing.T) {
	base, _ := loginAPI(t, `{"error":"login_required","scope":"anon_query","limit":100,"message":"Free limit reached."}`)
	_, _, err := runNoKey(t, base, nil, "kev")
	if err == nil || err.Error() != "Free limit reached. With an account, your full quota: `vulnfox auth login`." {
		t.Fatalf("err %q", err)
	}
	base, _ = loginAPI(t, `{"error":"login_required"}`)
	_, _, err = runNoKey(t, base, nil, "cve", "CVE-2021-44228")
	if err == nil || !strings.Contains(err.Error(), "vulnfox auth login") {
		t.Fatalf("err %q", err)
	}
}

func TestAnonCVEPrintsTrimNote(t *testing.T) {
	note := "Trimmed without login: up to 20 CPEs. The full record is available with an account: run `vulnfox auth login`."
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/anon/cve/CVE-2021-44228" {
			w.WriteHeader(404)
			return
		}
		_, _ = io.WriteString(w, `{"id":"CVE-2021-44228","severity":"critical","cpes":[],"cpes_total":372,
			"cpes_truncated":true,"truncated":true,"login":"vulnfox auth login","note":"`+note+`\u001b[31m"}`)
	}))
	t.Cleanup(srv.Close)
	out, errOut, err := runNoKey(t, srv.URL+"/v1", nil, "cve", "CVE-2021-44228")
	if err != nil || !strings.Contains(out, "CVE-2021-44228") {
		t.Fatalf("err=%v out=%s", err, out)
	}
	if !strings.Contains(errOut, note) || strings.Contains(errOut, "\x1b") {
		t.Errorf("stderr %q", errOut)
	}
}

func TestServerWithoutAnonAccessAsksForKey(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.WriteHeader(404)
			_, _ = io.WriteString(w, `{"error":"not_found"}`)
			return
		}
		w.WriteHeader(401)
		_, _ = io.WriteString(w, `{"error":"invalid_key"}`)
	}))
	t.Cleanup(srv.Close)
	for _, args := range [][]string{{"kev"}, {"scan", "--purl", "pkg:npm/lodash@4.17.20"}} {
		_, _, err := runNoKey(t, srv.URL+"/v1", nil, args...)
		if err == nil || !strings.Contains(err.Error(), "vulnfox auth login") {
			t.Errorf("%v: err %q", args, err)
		}
	}
}

func TestScanOnGitHubActionsStillNeedsKey(t *testing.T) {
	f := newFake(t)
	_, _, err := run(t, f, map[string]string{"GITHUB_ACTIONS": "true"}, "", "scan", "--purl", "pkg:npm/lodash@4.17.20")
	if exitCode(err) != 2 || len(f.anon) != 0 || len(f.bodies) != 0 {
		t.Fatalf("exit %d err=%v anon=%v bodies=%d", exitCode(err), err, f.anon, len(f.bodies))
	}
	// The reason, not a generic "no key": shared runner IPs share the per-IP allowance.
	for _, want := range []string{"On GitHub Actions", "runners share IP addresses", "VULNFOX_KEY", "/app/"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in %q", want, err)
		}
	}
	_, _, err = run(t, f, map[string]string{"GITHUB_ACTIONS": "true", "LANG": "es_AR.UTF-8"}, "", "scan", "--purl", "pkg:npm/lodash@4.17.20")
	if err == nil || !strings.Contains(err.Error(), "IPs compartidas") {
		t.Errorf("es: %q", err)
	}
	// With a key nothing changes on GitHub Actions.
	if _, _, err := run(t, f, map[string]string{"GITHUB_ACTIONS": "true", "VULNFOX_KEY": testKey}, "", "scan", "--purl", "pkg:npm/lodash@4.17.20"); err != nil {
		t.Errorf("keyed scan on GitHub Actions: %v", err)
	}
}
