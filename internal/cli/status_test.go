package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// latestServer serves a synthetic /v1/latest and counts every request it gets.
func latestServer(t *testing.T, body map[string]any) (string, *int) {
	t.Helper()
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path != "/v1/latest" {
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/v1", &calls
}

func statusFixture(daysAgo int) map[string]any {
	pub := time.Now().UTC().AddDate(0, 0, -daysAgo).Format("2006-01-02")
	return map[string]any{
		"date":          "2099-01-05",
		"figures":       map[string]any{"kev_30": 12.0, "critical_7": 7.0, "ransomware": 300.0, "kev_total": 1400.0},
		"last_critical": map[string]any{"id": "CVE-2099-0001", "published": pub, "cvss": 9.8},
	}
}

func TestStatus(t *testing.T) {
	base, calls := latestServer(t, statusFixture(3))
	out, _, err := runAt(t, base, "status")
	if err != nil || *calls != 1 {
		t.Fatalf("calls=%d err=%v", *calls, err)
	}
	for _, want := range []string{"Days without a critical CVE", " 3\n", "CVE-2099-0001 · CVSS 9.8",
		"Exploited, last 30 days", "12", "1400", "/en/cve/CVE-2099-0001/"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	out, _, err = runAt(t, base, "status", "--lang", "es")
	if err != nil || !strings.Contains(out, "Días sin un CVE crítico") || !strings.Contains(out, "/es/cve/CVE-2099-0001/") {
		t.Errorf("es: err=%v\n%s", err, out)
	}
}

func TestStatusJSONAndFutureDate(t *testing.T) {
	base, _ := latestServer(t, statusFixture(-2)) // published "in the future": never negative
	out, _, err := runAt(t, base, "status", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got["days_without_critical"] != 0.0 || got["date"] != "2099-01-05" {
		t.Errorf("json: %v", got)
	}
	if fig, _ := got["figures"].(map[string]any); fig["kev_total"] != 1400.0 {
		t.Errorf("figures: %v", got["figures"])
	}
}

func TestStatusEmpty(t *testing.T) {
	base, _ := latestServer(t, map[string]any{"date": "2099-01-05"})
	if _, _, err := runAt(t, base, "status"); err == nil {
		t.Error("no figures and no last critical CVE must be an error")
	}
	out, _, err := runAt(t, base, "status", "--json")
	if err != nil || strings.Contains(out, "days_without_critical") {
		t.Errorf("json without data: err=%v\n%s", err, out)
	}
}

func TestLegalMakesNoRequest(t *testing.T) {
	base, calls := latestServer(t, nil)
	out, _, err := runAt(t, base, "legal")
	if err != nil || !strings.Contains(out, "/en/privacy/") || !strings.Contains(out, "/en/terms/") {
		t.Errorf("legal: err=%v\n%s", err, out)
	}
	out, _, _ = runAt(t, base, "legal", "--privacy", "--lang", "es")
	if !strings.Contains(out, "Política de privacidad") || strings.Contains(out, "terms") {
		t.Errorf("--privacy:\n%s", out)
	}
	out, _, _ = runAt(t, base, "legal", "--terms", "--json")
	if !strings.Contains(out, `"terms"`) || strings.Contains(out, "privacy") {
		t.Errorf("--terms --json:\n%s", out)
	}
	if _, _, err := runAt(t, base, "legal", "--privacy", "--terms"); err == nil {
		t.Error("--privacy and --terms together must fail")
	}
	if *calls != 0 {
		t.Errorf("legal made %d requests", *calls)
	}
}

func TestAdvisoryListAlias(t *testing.T) {
	f := newFake(t)
	out, _, err := run(t, f, nil, "", "advisory", "--list")
	if err != nil || !strings.Contains(out, "t1") || !strings.Contains(out, "t2") {
		t.Errorf("advisory --list: err=%v\n%s", err, out)
	}
}
