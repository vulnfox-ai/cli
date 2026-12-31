package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// scriptAPI answers POST /v1/scan with okBody for the first okCount requests and with the
// daily-quota 429 after that (synthetic values).
func scriptAPI(t *testing.T, okCount int32, okBody string) (string, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testKey {
			w.WriteHeader(401)
			return
		}
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n > okCount {
			w.Header().Set("Retry-After", "11100")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, scanQuotaBody)
			return
		}
		_, _ = io.WriteString(w, okBody)
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/v1", &calls
}

const oneFinding = `{"format":"components","n_components":1,"distros":[],"counts":{},
"findings":[{"id":"GHSA-test-0001","sev":"high","ecosystem":"Go","name":"golang.org/x/text","version":"0.3.0","fixed":"0.3.8"}]}`

func threeModules(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"a/go.mod": "module a\n\nrequire golang.org/x/text v0.3.0\n",
		"b/go.mod": "module b\n\nrequire golang.org/x/text v0.3.0\n",
		"c/go.mod": "module c\n\nrequire golang.org/x/text v0.3.0\n",
	})
	return dir
}

// A 429 after the first file: the findings already scanned (and charged) are shown, the rest is
// listed as not scanned with the server's reason, and the exit code is not zero.
func TestScanQuotaMidRunKeepsResults(t *testing.T) {
	fixedNow(t)
	dir := threeModules(t)
	base, calls := scriptAPI(t, 1, oneFinding)
	sarif := filepath.Join(t.TempDir(), "out.sarif")
	summary := filepath.Join(t.TempDir(), "summary.md")
	out, errOut, err := runQuota(t, base, nil, "scan", dir, "--sarif-out", sarif, "--summary-out", summary)
	if exitCode(err) != 2 {
		t.Fatalf("exit %d (%v), want 2", exitCode(err), err)
	}
	for _, want := range []string{"2 files not scanned and 0 scanned halfway", "HTTP 429",
		"daily scan quota of the account reached: 50 per day", "2026-12-22 00:00 UTC"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q: %v", want, err)
		}
	}
	if n := calls.Load(); n != 2 {
		t.Errorf("%d requests, want 2 (stop at the first 429, no retry)", n)
	}
	for _, want := range []string{"GHSA-test-0001", "Not scanned", "b/go.mod", "c/go.mod",
		"not scanned: the server stopped on a quota (429)", "Incomplete result: 1 scanned"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if _, err := os.Stat(sarif); !os.IsNotExist(err) {
		t.Errorf("partial SARIF written (would close alerts of unscanned files): %v", err)
	}
	if !strings.Contains(errOut, "was not written: the result is partial") {
		t.Errorf("no SARIF notice:\n%s", errOut)
	}
	b, _ := os.ReadFile(summary)
	for _, want := range []string{"GHSA-test-0001", "2 files not scanned", "50 per day"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("summary lacks %q:\n%s", want, b)
		}
	}

	// --json: the partial result, the skipped files with reason "quota" and why it stopped.
	base, _ = scriptAPI(t, 1, oneFinding)
	out, _, err = runQuota(t, base, nil, "scan", dir, "--json", "--fail-on", "none")
	if exitCode(err) != 2 {
		t.Fatalf("json exit %d", exitCode(err))
	}
	var doc struct {
		Complete bool
		Files    []map[string]any
		Skipped  []fileNote
		Stopped  string
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if doc.Complete || len(doc.Files) != 1 || len(doc.Skipped) != 2 || doc.Skipped[0].Reason != "quota" ||
		!strings.Contains(doc.Stopped, "50 per day") {
		t.Errorf("json: %+v", doc)
	}
}

// A 429 on the second request of one file (over 5,000 packages): its first part is kept and
// marked as cut.
func TestScanQuotaCutsAFile(t *testing.T) {
	fixedNow(t)
	var args []string
	for i := range batch + 10 {
		args = append(args, "--purl", fmt.Sprintf("pkg:npm/p%d@1.0.0", i))
	}
	base, calls := scriptAPI(t, 1, oneFinding)
	out, _, err := runQuota(t, base, nil, append([]string{"scan", "--json"}, args...)...)
	if exitCode(err) != 2 || !strings.Contains(err.Error(), "0 files not scanned and 1 scanned halfway") {
		t.Fatalf("exit %d: %v", exitCode(err), err)
	}
	if calls.Load() != 2 {
		t.Errorf("%d requests", calls.Load())
	}
	var res map[string]any
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if res["cut_requests"] != 1.0 || len(res["findings"].([]any)) != 1 {
		t.Errorf("result: %v", res)
	}
}

// Components the server did not recognize are shown (with the first ones and the reason) and
// make the file partial; an old server that does not send n_invalid changes nothing.
func TestScanShowsRejectedComponents(t *testing.T) {
	body := `{"format":"components","n_components":1,"distros":[],"counts":{},"findings":[],
"n_invalid":5,"invalid":[{"component":"pkg:npm/x","reason":"missing_version"},
{"component":{"ecosystem":"Nada","name":"y","version":"1"},"reason":"unknown_ecosystem"},
{"component":"basura\u001b[31m","reason":"not_a_purl"},{"component":"z","reason":"not_a_purl"}]}`
	base, _ := scriptAPI(t, 10, body)
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"a/go.mod": "module a\n\nrequire golang.org/x/text v0.3.0\n"})
	out, _, err := runQuota(t, base, nil, "scan", dir)
	if err != nil {
		t.Fatalf("%v", err)
	}
	want := `5 components the server did not recognize (not checked): pkg:npm/x (missing_version), ` +
		`{"ecosystem":"Nada","name":"y","version":"1"} (unknown_ecosystem), basura [31m (not_a_purl) and 2 more`
	if !strings.Contains(out, want) || strings.Contains(out, "\x1b") {
		t.Errorf("output lacks %q (or has raw escapes):\n%q", want, out)
	}
	if !strings.Contains(out, "(partial)") || !strings.Contains(out, "Incomplete result: 1 scanned (1 partial)") {
		t.Errorf("not marked partial:\n%s", out)
	}
	out, _, _ = runQuota(t, base, nil, "scan", dir, "--json")
	var doc struct {
		Files []struct {
			Partial bool
			Result  map[string]any
		}
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil || len(doc.Files) != 1 || !doc.Files[0].Partial ||
		doc.Files[0].Result["n_invalid"] != 5.0 || len(doc.Files[0].Result["invalid"].([]any)) != 4 {
		t.Errorf("json (%v): %s", err, out)
	}

	base, _ = scriptAPI(t, 10, oneFinding) // no n_invalid: an older server
	out, _, _ = runQuota(t, base, nil, "scan", dir)
	if strings.Contains(out, "did not recognize") || !strings.Contains(out, "1 files scanned.") {
		t.Errorf("old server:\n%s", out)
	}
}

// The walk limits: named, raised by flag up to a ceiling, and the cut says which one and how.
func TestScanWalkLimitFlags(t *testing.T) {
	base, _ := scriptAPI(t, 100, oneFinding)
	dir := threeModules(t)
	writeTree(t, dir, map[string]string{"d/e/f/g/go.mod": "module g\n\nrequire golang.org/x/text v0.3.0\n"})
	for _, c := range [][]string{{"--max-depth", "101"}, {"--max-files", "1001"}, {"--max-depth", "-1"}} {
		_, _, err := runQuota(t, base, nil, append([]string{"scan", dir}, c...)...)
		if exitCode(err) != 2 || !strings.Contains(err.Error(), c[0]+" must be between 1 and") {
			t.Errorf("%v: exit %d %v", c, exitCode(err), err)
		}
	}
	out, _, _ := runQuota(t, base, nil, "scan", dir, "--max-files", "2")
	if !strings.Contains(out, "limit of 2 dependency files: raise it with --max-files (up to 1000") {
		t.Errorf("files cut:\n%s", out)
	}
	out, _, _ = runQuota(t, base, nil, "scan", dir, "--max-depth", "2")
	if !strings.Contains(out, "limit of 2 directory levels: raise it with --max-depth (up to 100)") {
		t.Errorf("depth cut:\n%s", out)
	}
	out, _, _ = runQuota(t, base, nil, "scan", dir, "--max-depth", "4", "--yes")
	if strings.Contains(out, "stopped") || !strings.Contains(out, "d/e/f/g/go.mod") {
		t.Errorf("raised depth:\n%s", out)
	}
}
