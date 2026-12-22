package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// briefingLatest is a synthetic /v1/latest with only the "briefing" part: invented CVEs,
// incidents and texts (no real data).
func briefingLatest() map[string]any {
	both := func(title, text string) map[string]any {
		return map[string]any{
			"en": map[string]any{"title": title, "text": text},
			"es": map[string]any{"title": "ES " + title, "text": "ES " + text},
		}
	}
	inc := func(id, kind, day string, outlets int, kev bool, title, text string) map[string]any {
		return map[string]any{"type": "incident", "id": id, "score": 30, "day": day, "kind": kind,
			"label": kind, "level": "high", "kev": kev, "outlets": outlets,
			"cves":      []any{map[string]any{"id": "CVE-2099-0002", "known": true}},
			"untrusted": both(title, text)}
	}
	cve := map[string]any{"type": "cve", "id": "CVE-2099-0001", "score": 40, "day": "2099-01-05",
		"kind": "kev", "level": "critical", "kev": true, "rw": true, "cvss": 9.8,
		"cves": []any{map[string]any{"id": "CVE-2099-0001", "known": true}}, "public_mechanism": false,
		"untrusted": map[string]any{"en": map[string]any{"title": "Acme \x1b[2Jgateway", "text": ""},
			"es": map[string]any{"title": "Pasarela Acme", "text": ""}}}
	return map[string]any{
		"date": "2099-01-05",
		"briefing": map[string]any{
			"day": map[string]any{"day": "2099-01-05", "first_day": "2099-01-04", "since": "x", "until": "y",
				"stories": []any{cve, inc("inc-1", "breach", "2099-01-05", 1, false, "Widgets leaked", "Someone leaked widgets. Rotate keys.")},
				"also":    []any{}},
			"week": map[string]any{"day": "2099-01-05", "first_day": "2098-12-30",
				"stories": []any{inc("inc-2", "ransomware", "2099-01-02", 4, true, "Big ransomware", "It spread.")},
				"also":    []any{inc("inc-3", "ddos", "2099-01-01", 2, false, "A DDoS", "x")}},
		},
	}
}

func briefingServer(t *testing.T, doc map[string]any) string {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/latest" {
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(doc)
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/v1"
}

func TestBriefingToday(t *testing.T) {
	base := briefingServer(t, briefingLatest())
	for _, args := range [][]string{{"briefing"}, {"briefing", "--today"}} {
		out, _, err := runAt(t, base, args...)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{
			"Monday's security briefing",
			"in 2 stories. About 2 minutes",
			" 1. Exploited · KEV · CVSS 9.8 · ransomware",
			"Acme [2Jgateway",
			"How it works hasn't been made public yet.",
			"CVE-2099-0001 · ",
			"/en/cve/CVE-2099-0001/",
			" 2. " + kindName("en", "breach") + " · 1 outlet", // "Data breach" once the incidents texts are in
			"Someone leaked widgets. Rotate keys.",
			"/en/incident/inc-1/",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%v: missing %q in\n%s", args, want, out)
			}
		}
		if strings.Contains(out, "\x1b") || strings.Contains(out, "Also this week") {
			t.Errorf("%v: escape or week-only text in\n%s", args, out)
		}
	}
}

func TestBriefingWeek(t *testing.T) {
	base := briefingServer(t, briefingLatest())
	out, _, err := runAt(t, base, "briefing", "--week")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"The week in security",
		"2098-12-30 – 2099-01-05 · the 1 story the most outlets covered. About 1 minutes.",
		" 1. 2099-01-02 · " + kindName("en", "ransomware") + " · KEV · 4 outlets",
		"Big ransomware",
		"Also this week: A DDoS.",
		"/en/incidents/",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	out, _, err = runAt(t, base, "briefing", "--week", "--lang", "es")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"La semana en seguridad", "4 medios", "ES Big ransomware", "/es/incident/inc-2/"} {
		if !strings.Contains(out, want) {
			t.Errorf("es: missing %q in\n%s", want, out)
		}
	}
}

func TestBriefingJSONEmptyAndSubscribe(t *testing.T) {
	base := briefingServer(t, briefingLatest())
	out, _, err := runAt(t, base, "briefing", "--week", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if got["view"] != "week" || len(got["stories"].([]any)) != 1 || len(got["also"].([]any)) != 1 {
		t.Errorf("json: %v", got)
	}

	empty := briefingServer(t, map[string]any{"date": "2099-01-05"})
	out, _, err = runAt(t, empty, "briefing")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "in 0 stories") || !strings.Contains(out, "No stories for this period yet.") {
		t.Errorf("empty: %s", out)
	}

	// --subscribe makes no request (the server would fail the test) and only prints the page.
	none := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("--subscribe made a request: %s %s", r.Method, r.URL.Path)
	}))
	t.Cleanup(none.Close)
	out, _, err = runAt(t, none.URL+"/v1", "briefing", "--subscribe")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, none.URL+"/en/briefing/") {
		t.Errorf("subscribe: %s", out)
	}
	if _, _, err := runAt(t, base, "briefing", "--today", "--week"); err == nil {
		t.Error("--today with --week should fail")
	}
}
