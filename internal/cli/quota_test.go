package cli

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// quotaAPI answers every scan route (POST /v1/scan, POST /v1/stacks) with a 429 like the API's
// (synthetic values) and counts the requests, so the tests can check nothing is retried.
func quotaAPI(t *testing.T, body string, retryAfter string) (string, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testKey {
			w.WriteHeader(401)
			return
		}
		calls.Add(1)
		if retryAfter != "" {
			w.Header().Set("Retry-After", retryAfter)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/v1", &calls
}

const scanQuotaBody = `{"error":"rate_limited","scope":"scan","limit":50}`

// fixedNow pins the clock behind the reset time: 20:55 UTC, so 3 h 05 min is 00:00 UTC.
func fixedNow(t *testing.T) {
	t.Helper()
	old := now
	now = func() time.Time { return time.Date(2026, 12, 21, 20, 55, 0, 0, time.UTC) }
	t.Cleanup(func() { now = old })
}

func runQuota(t *testing.T, base string, extra map[string]string, args ...string) (string, string, error) {
	t.Helper()
	var out, errb strings.Builder
	e := map[string]string{"XDG_CONFIG_HOME": t.TempDir(), "VULNFOX_API": base, "VULNFOX_KEY": testKey, "LANG": "en_US.UTF-8"}
	for k, v := range extra {
		e[k] = v
	}
	root := NewRoot(Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb, Getenv: func(k string) string { return e[k] },
		Catalog: fakeCatalog})
	root.SetArgs(args)
	err := root.Execute()
	return out.String(), errb.String(), err
}

func TestScanQuotaStopsWithoutRetryOrResult(t *testing.T) {
	fixedNow(t)
	base, calls := quotaAPI(t, scanQuotaBody, "11100")
	out, _, err := runQuota(t, base, nil, "scan", "--purl", "pkg:npm/lodash@4.17.20", "--fail-on", "any", "--json")
	if code := exitCode(err); code != 2 {
		t.Fatalf("exit %d (err %v), want 2: a spent quota is an error, never findings", code, err)
	}
	for _, want := range []string{"HTTP 429", "daily scan quota of the account reached: 50 per day",
		"resets at 2026-12-22 00:00 UTC (in 3 h 05 min)", "Not retried automatically"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in %q", want, err)
		}
	}
	if out != "" {
		t.Errorf("--json printed a result on a spent quota (would read as 0 findings):\n%s", out)
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("%d requests, want 1 (no automatic retry)", n)
	}
}

func TestScanQuotaStopsARepositoryScan(t *testing.T) {
	fixedNow(t)
	dir := t.TempDir()
	for _, p := range []string{"a/requirements.txt", "b/requirements.txt", "c/requirements.txt"} {
		full := filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("examplepkg==1.0.0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	base, calls := quotaAPI(t, scanQuotaBody, "11100")
	sarif := filepath.Join(dir, "out.sarif")
	summary := filepath.Join(dir, "summary.md")
	out, _, err := runQuota(t, base, map[string]string{"GITHUB_STEP_SUMMARY": summary},
		"scan", dir, "--json", "--sarif-out", sarif, "--summary-out", summary)
	if exitCode(err) != 2 || !strings.Contains(err.Error(), "50 per day") {
		t.Fatalf("exit %d: %v", exitCode(err), err)
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("%d requests, want 1: the quota fails every file the same way", n)
	}
	if out != "" {
		t.Errorf("partial JSON printed:\n%s", out)
	}
	if _, err := os.Stat(sarif); !os.IsNotExist(err) {
		t.Errorf("SARIF written on a spent quota (stat err %v)", err)
	}
	b, err := os.ReadFile(summary)
	if err != nil || !strings.Contains(string(b), "daily scan quota of the account reached: 50 per day") ||
		!strings.Contains(string(b), "2026-12-22 00:00 UTC") {
		t.Errorf("job summary does not say why (err %v):\n%s", err, b)
	}
}

func TestStackUploadScanQuota(t *testing.T) {
	fixedNow(t)
	dir := t.TempDir()
	lock := filepath.Join(dir, "package-lock.json")
	if err := os.WriteFile(lock, []byte(`{"lockfileVersion":3,"packages":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	base, calls := quotaAPI(t, scanQuotaBody, "11100")
	out, _, err := runQuota(t, base, nil, "stack", "upload", lock, "--json", "--lang", "es")
	if exitCode(err) != 2 || out != "" || calls.Load() != 1 {
		t.Fatalf("exit %d, calls %d, out %q: %v", exitCode(err), calls.Load(), out, err)
	}
	for _, want := range []string{"cupo diario de escaneos de la cuenta: 50 por día", "00:00 UTC (en 3 h 05 min)", "No se reintenta solo"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in %q", want, err)
		}
	}
}

func TestScanQuotaWithoutDetails(t *testing.T) {
	base, _ := quotaAPI(t, `{"error":"rate_limited","scope":"scan"}`, "")
	_, _, err := runQuota(t, base, nil, "scan", "--purl", "pkg:npm/lodash@4.17.20")
	if exitCode(err) != 2 || !strings.Contains(err.Error(), "daily scan quota of the account reached. It resets at 00:00 UTC") {
		t.Fatalf("exit %d: %v", exitCode(err), err)
	}
}

func TestRequestRateLimit(t *testing.T) {
	base, calls := quotaAPI(t, `{"error":"rate_limited","scope":"minute","limit":60}`, "42")
	_, _, err := runQuota(t, base, nil, "scan", "--purl", "pkg:npm/lodash@4.17.20")
	if exitCode(err) != 2 || calls.Load() != 1 || !strings.Contains(err.Error(), "request limit reached (60 per minute). Retry in 42 s.") {
		t.Fatalf("exit %d, calls %d: %v", exitCode(err), calls.Load(), err)
	}
	if strings.Contains(err.Error(), "scan quota") {
		t.Errorf("request limit reported as the scan quota: %v", err)
	}
}

func TestWait(t *testing.T) {
	for sec, want := range map[int]string{1: "1 s", 59: "59 s", 60: "1 min", 61: "2 min", 3600: "1 h 00 min", 11100: "3 h 05 min", 86400: "24 h 00 min"} {
		if got := wait(sec); got != want {
			t.Errorf("wait(%d) = %q, want %q", sec, got, want)
		}
	}
}
