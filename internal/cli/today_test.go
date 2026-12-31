package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// todayDoc is a synthetic GET /v1/today with the shape of vt.today.build: invented
// packages, CVEs and stacks (no real data).
func todayDoc() map[string]any {
	api := map[string]any{"id": "st1", "name": "api", "uploaded": "2099-12-28T10:00:00+00:00"}
	web := map[string]any{"id": "st2", "name": "web\x1b[2J", "uploaded": "2099-12-30T09:00:00+00:00"}
	return map[string]any{
		"generated":       "2099-12-31T14:05:00+00:00",
		"stacks":          []any{web, api},
		"oldest_analysis": "2099-12-28T10:00:00+00:00",
		"newest_analysis": "2099-12-30T09:00:00+00:00",
		"watch_count":     2,
		"failed":          []any{},
		"counts": map[string]any{"affected": 6, "act": 2, "week": 3, "week_pkgs": 1, "kev": 1,
			"malicious": 1, "critical_noauth": 0, "changed": 1,
			"rest":  map[string]any{"medium": 2, "low": 1, "unknown": 0, "possible": 0},
			"stale": 1, "watch": 1},
		"refresh": map[string]any{"asked": 5, "wanted": 6, "max": 300},
		"act": []any{
			map[string]any{"id": "MAL-2099-1", "ecosystem": "npm", "name": "evil-pkg", "version": "1.0.0",
				"tier": 1, "malicious": true, "sev": "malicious", "fixes": []any{}, "possible": "none",
				"why": []any{"malicious"}, "changed": []any{}, "stacks": []any{api}},
			map[string]any{"id": "CVE-2099-0001", "ecosystem": "npm", "name": "acme-lib", "version": "2.0.0",
				"tier": 2, "kev": true, "kev_due": "2100-01-15", "sev": "critical", "cvss": 9.8,
				"title": map[string]any{"en": "Remote code execution in acme-lib", "es": "Ejecución remota en acme-lib"},
				"fixes": []any{"2.0.5"}, "upgrade": "npm install acme-lib@2.0.5", "possible": "some",
				"why": []any{"kev", "rw", "noauth", "critical"}, "changed": []any{"kev"}, "stale": true,
				"notified": "2099-12-31T08:00:00+00:00", "stacks": []any{web, api}},
		},
		"act_more": 4,
		"week": []any{map[string]any{"ecosystem": "PyPI", "name": "widget", "version": "1.2.0", "tier": 4,
			"count": 3, "ids": []any{"CVE-2099-0002", "CVE-2099-0003"}, "sev": map[string]any{"critical": 1, "high": 2},
			"fix": "1.4.0", "fixes": []any{}, "upgrade": "pip install widget==1.4.0", "unfixed": 1, "possible": 0,
			"changed": []any{}, "stale": 0, "stacks": []any{api}}},
		"week_more":  0,
		"watch":      []any{map[string]any{"id": "CVE-2099-0009", "known": true, "kev": false, "sev": "high", "cvss": 8.1, "notified": "2099-12-29T12:00:00+00:00", "labels": []any{"Acme"}, "why": []any{}}},
		"watch_more": 0,
		"watch_days": 7,
	}
}

func todayServer(t *testing.T, doc map[string]any, hits *int) string {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*hits++
		if r.URL.Path != "/v1/today" || r.Method != "GET" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(404)
			return
		}
		if r.Header.Get("Authorization") == "" && r.Header.Get("X-Api-Key") == "" {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(doc)
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/v1"
}

func runToday(t *testing.T, base string, key bool, args ...string) (string, error) {
	t.Helper()
	var out, errb bytes.Buffer
	e := map[string]string{"XDG_CONFIG_HOME": t.TempDir(), "VULNFOX_API": base, "LANG": "en_US.UTF-8"}
	if key {
		e["VULNFOX_KEY"] = testKey
	}
	root := NewRoot(Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb, Getenv: func(k string) string { return e[k] }})
	root.SetArgs(append([]string{"today"}, args...))
	err := root.Execute()
	return out.String(), err
}

func TestTodayEnglish(t *testing.T) {
	hits := 0
	out, err := runToday(t, todayServer(t, todayDoc(), &hits), true)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"What affects you today",
		"Data freshness",
		"KEV, EPSS and CVSS: today's data, Dec 31 14:05 UTC",
		"1 finding was left out of the refresh",
		"Versions and fixes: from the scan of Dec 28 to Dec 30 (oldest, 3 days ago)",
		"If you already upgraded, upload it again.",
		"Act today 2 · In KEV 1 · Changed since the scan 1 · This week 3",
		"MALICIOUS · MAL-2099-1",
		"Remove it and check the machine",
		"KEV · Critical 9.8 · Ransomware · No authentication · CVE-2099-0001 · added to KEV after the scan",
		"Remote code execution in acme-lib",
		"acme-lib@2.0.0 · npm · possible · CISA due Jan 15 · data from the scan · alerted on Dec 31",
		"Safe version: 2.0.5",
		"npm install acme-lib@2.0.5",
		"In web [2J (scan of Dec 30), api (scan of Dec 28)",
		"and 4 more at",
		"This week (3)",
		"Critical 1 · High 2 · widget@1.2.0 · PyPI",
		"3 findings: CVE-2099-0002, CVE-2099-0003 and 1 more",
		"Safe version: 1.4.0",
		"1 without a reported fix",
		"Also: 2 medium · 1 low.",
		"Watchlist alerts (1)",
		"High 8.1 · CVE-2099-0009",
		"for Acme · alerted on Dec 29",
		"check whether you use it",
		"st1  api · scan of Dec 28 · 0 components",
		"/en/app/",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	// Today's data goes before the findings, and no invented metrics.
	if strings.Index(out, "Data freshness") > strings.Index(out, "MAL-2099-1") {
		t.Errorf("freshness must come first:\n%s", out)
	}
	for _, bad := range []string{"\x1b", "risk", "MTTR", "trend", "Partial", "Nothing urgent"} {
		if strings.Contains(out, bad) {
			t.Errorf("unexpected %q in\n%s", bad, out)
		}
	}
}

func TestTodaySpanish(t *testing.T) {
	hits := 0
	out, err := runToday(t, todayServer(t, todayDoc(), &hits), true, "--lang", "es")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Qué te afecta hoy",
		"KEV, EPSS y CVSS: datos de hoy, 31/12 14:05 UTC",
		"Versiones y correcciones: del análisis del 28/12 al 30/12 (el más viejo, hace 3 días)",
		"Ejecución remota en acme-lib",
		"plazo de CISA 15/01",
		"entró al KEV después del análisis",
		"Esta semana (3)",
		"3 hallazgos: CVE-2099-0002, CVE-2099-0003 y 1 más",
		"Versión segura: 1.4.0",
		"En web [2J (análisis del 30/12), api (análisis del 28/12)",
		"/es/app/",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
}

// A stack whose detail failed: say "partial results" first, and never "nothing urgent" as clean.
func TestTodayPartialNeverNothing(t *testing.T) {
	d := todayDoc()
	d["failed"] = []any{map[string]any{"id": "st3", "name": "billing", "uploaded": "2099-12-01T00:00:00+00:00"}}
	d["act"], d["act_more"], d["week"] = []any{}, 0, []any{}
	d["counts"].(map[string]any)["act"] = 0
	hits := 0
	out, err := runToday(t, todayServer(t, d, &hits), true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Partial results: we couldn't load the findings of billing.") {
		t.Errorf("no partial warning in\n%s", out)
	}
	if strings.Index(out, "Partial results") > strings.Index(out, "Data freshness") {
		t.Errorf("partial warning must go first:\n%s", out)
	}
	if strings.Contains(out, "Nothing urgent today") || !strings.Contains(out, "With partial results") {
		t.Errorf("partial results shown as clean:\n%s", out)
	}
}

func TestTodayEmptyAccount(t *testing.T) {
	d := map[string]any{"generated": "2099-12-31T14:05:00+00:00", "stacks": []any{}, "watch": []any{},
		"watch_count": 0, "failed": []any{}, "counts": map[string]any{}, "act": []any{}, "week": []any{}, "watch_days": 7}
	hits := 0
	out, err := runToday(t, todayServer(t, d, &hits), true)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"no stacks and follows nothing", "vulnfox stack upload package-lock.json", "vulnfox scan", "vulnfox watch add"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "Act today") {
		t.Errorf("empty account shows the panel:\n%s", out)
	}
}

func TestTodayNeedsKeyAndJSON(t *testing.T) {
	hits := 0
	base := todayServer(t, todayDoc(), &hits)
	_, err := runToday(t, base, false)
	if err == nil || !strings.Contains(err.Error(), "vulnfox auth login") || hits != 0 {
		t.Fatalf("want the no-key message without a request, got %v (hits %d)", err, hits)
	}
	_, err = runToday(t, base, false, "--lang", "es")
	if err == nil || !strings.Contains(err.Error(), "Sin key.") {
		t.Fatalf("want the Spanish no-key message, got %v", err)
	}
	out, err := runToday(t, base, true, "--json")
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil || got["oldest_analysis"] != "2099-12-28T10:00:00+00:00" {
		t.Fatalf("--json is not the raw answer: %v\n%s", err, out)
	}
}
