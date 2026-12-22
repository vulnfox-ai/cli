package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// trendingDoc is a synthetic /v1/trending: invented CVEs, handles and posts (no real data).
func trendingDoc() map[string]any {
	ago := func(d time.Duration) string { return time.Now().UTC().Add(-d).Format("2006-01-02T15:04:05+00:00") }
	post := func(text string) map[string]any {
		return map[string]any{"created": ago(time.Hour), "untrusted": map[string]any{
			"url": "https://bsky.example/post/1", "handle": "someone.example", "name": "Someone", "text": text}}
	}
	known := func(id, sev string, cvss float64, kev string, people, posts int, last time.Duration, title string) map[string]any {
		m := map[string]any{"id": id, "people": people, "posts": posts, "last": ago(last), "known": true,
			"sev": sev, "cvss": cvss, "title": map[string]any{"es": "ES " + title, "en": title},
			"untrusted": map[string]any{"vendor": "Acme", "last_post": post("look at " + id)}}
		if kev != "" {
			m["kev"] = kev
		}
		return m
	}
	return map[string]any{
		"generated": "2026-12-20T12:00:00+00:00", "source": "bluesky",
		"windows": map[string]any{
			"24h": []any{
				known("CVE-2099-0101", "critical", 9.8, "2026-12-19", 12, 30, 5*time.Minute, "Acme Router RCE"),
				known("CVE-2099-0102", "high", 7.5, "", 4, 4, 3*time.Hour, "Widget \x1b[2Jleak"),
				map[string]any{"id": "CVE-2099-0103", "people": 1, "posts": 1, "last": ago(72 * time.Hour), "known": false,
					"untrusted": map[string]any{"last_post": post("new one")}},
			},
			"7d":  []any{known("CVE-2099-0201", "medium", 5.0, "", 40, 90, 24*time.Hour, "Weekly bug")},
			"30d": []any{},
		},
	}
}

func trendingServer(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/trending" {
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(trendingDoc())
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestSocialList(t *testing.T) {
	base := trendingServer(t).URL + "/v1"
	for _, args := range [][]string{{"social"}, {"social", "--list", "--hot"}, {"trending", "--window", "24h"}} {
		out, _, err := runAt(t, base, args...)
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		i1, i2, i3 := strings.Index(out, "CVE-2099-0101"), strings.Index(out, "CVE-2099-0102"), strings.Index(out, "CVE-2099-0103")
		if i1 < 0 || i2 < i1 || i3 < i2 {
			t.Fatalf("%v: site order lost:\n%s", args, out)
		}
		for _, want := range []string{"PEOPLE", "POSTS", "Critical 9.8", "KEV", "Acme Router RCE",
			"5 min ago", "3 h ago", "3 d ago", "(not in VulnFox yet)", " 12 ", " 30 "} {
			if !strings.Contains(out, want) {
				t.Errorf("%v: missing %q:\n%s", args, want, out)
			}
		}
		if strings.Contains(out, "\x1b") || strings.Contains(out, "CVE-2099-0201") {
			t.Errorf("%v: escape kept or wrong window:\n%q", args, out)
		}
	}

	out, _, err := runAt(t, base, "social", "--window", "7d", "--lang", "es")
	if err != nil || !strings.Contains(out, "CVE-2099-0201") || !strings.Contains(out, "PERSONAS") ||
		!strings.Contains(out, "ES Weekly bug") || !strings.Contains(out, "Media 5.0") || !strings.Contains(out, "hace 24 h") {
		t.Errorf("7d es: %v\n%s", err, out)
	}

	out, _, err = runAt(t, base, "social", "--window", "30d")
	if err != nil || !strings.Contains(out, "No posts about CVEs") {
		t.Errorf("empty window: %v %q", err, out)
	}

	out, errOut, err := runAt(t, base, "social", "-n", "2")
	if err != nil || strings.Contains(out, "CVE-2099-0103") || !strings.Contains(errOut, "2 of 3 CVEs") {
		t.Errorf("limit: %v\n%s\n%s", err, out, errOut)
	}

	out, _, err = runAt(t, base, "social", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Window, Source string
		Total          int
		Items          []map[string]any
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil || got.Window != "24h" || got.Source != "bluesky" ||
		got.Total != 3 || obj(got.Items[0], "untrusted")["last_post"] == nil {
		t.Errorf("json: %v %+v", err, got)
	}

	for _, bad := range [][]string{{"social", "--window", "1h"}, {"social", "CVE-2099-0101"}} {
		if _, _, err := runAt(t, base, bad...); err == nil {
			t.Errorf("%v: expected an error", bad)
		}
	}
}

func TestAgo(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	for iso, want := range map[string]string{
		"2026-12-20T12:00:00+00:00": "1 min ago",
		"2026-12-20T11:01:00Z":      "59 min ago",
		"2026-12-20T11:00:00+00:00": "1 h ago",
		"2026-12-18T12:01:00+00:00": "47 h ago",
		"2026-12-18T12:00:00+00:00": "2 d ago",
		"2026-12-20T13:00:00+00:00": "1 min ago",
		"not a date":                "",
	} {
		if got := ago(iso, now, "en"); got != want {
			t.Errorf("ago(%q) = %q, want %q", iso, got, want)
		}
	}
	if got := ago("2026-12-20T09:00:00Z", now, "es"); got != "hace 3 h" {
		t.Errorf("es: %q", got)
	}
}

// A bad --limit fails with a clear error before any request; an empty window is [] in --json.
func TestSocialBadLimitAndEmptyJSON(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(500)
	}))
	defer srv.Close()
	for _, args := range [][]string{{"social", "-n", "0"}, {"social", "--limit", "-1"}, {"trending", "-n", "-5", "--json"}} {
		_, _, err := runAt(t, srv.URL+"/v1", args...)
		if err == nil || !strings.Contains(err.Error(), "must be 1 or more") {
			t.Errorf("%v: err = %v", args, err)
		}
	}
	if calls != 0 {
		t.Errorf("bad flags made %d requests", calls)
	}
	out, _, err := runAt(t, trendingServer(t).URL+"/v1", "social", "--window", "30d", "--json")
	if err != nil || !strings.Contains(out, `"items": []`) || !strings.Contains(out, `"total": 0`) {
		t.Errorf("want items: [], got err=%v\n%s", err, out)
	}
}
