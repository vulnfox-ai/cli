package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// newsRow is a synthetic /v1/news row: invented outlets, titles, links and CVEs (no real data).
func newsRow(id string, age time.Duration, lang, title string, cves ...string) map[string]any {
	cs := []any{}
	for _, c := range cves {
		cs = append(cs, c)
	}
	return map[string]any{
		"id": id, "source": "Example Outlet", "lang": lang, "cves": cs, "incident_id": nil,
		"published": time.Now().UTC().Add(-age).Format("2006-01-02T15:04:05+00:00"),
		"untrusted": map[string]any{"url": "https://news.example/" + id, "title": title, "summary": "Summary of " + id},
	}
}

// newsServer serves rows two per page with a numeric cursor and counts the requests.
func newsServer(t *testing.T, rows []map[string]any) (string, *int32) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/news" {
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(404)
			return
		}
		atomic.AddInt32(&calls, 1)
		start := 0
		fmt.Sscan(r.URL.Query().Get("cursor"), &start)
		end := min(start+2, len(rows))
		res := map[string]any{"total": len(rows), "items": rows[start:end], "next_cursor": nil}
		if end < len(rows) {
			res["next_cursor"] = fmt.Sprint(end)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(res)
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/v1", &calls
}

func sampleNews() []map[string]any {
	return []map[string]any{
		newsRow("n1", time.Hour, "en", "Acme patches \x1b[2Jrouter", "CVE-2099-0001"),
		newsRow("n2", 3*time.Hour, "es", "Nota en español"),
		newsRow("n3", 30*time.Hour, "en", "Older story", "CVE-2099-0002", "CVE-2099-0003", "CVE-2099-0004"),
		newsRow("n4", 50*time.Hour, "en", "Even older", "CVE-2099-0001"),
		newsRow("n5", 10*24*time.Hour, "en", "Ten days ago"),
		newsRow("n6", 11*24*time.Hour, "en", "Eleven days ago"),
	}
}

func TestNewsList(t *testing.T) {
	base, calls := newsServer(t, sampleNews())
	out, errOut, err := runAt(t, base, "news", "--list")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Acme patches [2Jrouter", "Example Outlet [ES]", "Nota en español",
		"CVE-2099-0002 and 2 more", "Eleven days ago"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") || strings.Contains(out, "news.example") {
		t.Errorf("escape or link in the table:\n%s", out)
	}
	if !strings.Contains(errOut, "--json") {
		t.Errorf("stderr should say where the links are: %q", errOut)
	}
	if *calls != 3 {
		t.Errorf("want 3 pages, got %d", *calls)
	}
}

func TestNewsTodayStopsEarly(t *testing.T) {
	base, calls := newsServer(t, sampleNews())
	out, _, err := runAt(t, base, "news", "--list", "--today")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Acme patches") || strings.Contains(out, "Older story") {
		t.Errorf("--today:\n%s", out)
	}
	if *calls != 2 { // page 2 reaches past 24 h: no third page
		t.Errorf("--today read %d pages, want 2", *calls)
	}

	// Out of order (an old server or a corrected date): once a page shows it, the walk keeps
	// reading instead of stopping at the first old row.
	rows := sampleNews()
	rows[2], rows[3] = rows[3], rows[2]
	rows[4] = newsRow("n5", 2*time.Hour, "en", "Late arrival")
	base, calls = newsServer(t, rows)
	out, _, err = runAt(t, base, "news", "--today")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Late arrival") || *calls != 3 {
		t.Errorf("out of order: %d pages\n%s", *calls, out)
	}
}

func TestNewsFilters(t *testing.T) {
	base, _ := newsServer(t, sampleNews())
	out, _, err := runAt(t, base, "news", "--with-cves", "--days", "3")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "Nota en español") || !strings.Contains(out, "Even older") || strings.Contains(out, "Ten days ago") {
		t.Errorf("--with-cves --days 3:\n%s", out)
	}
	out, _, err = runAt(t, base, "news", "--cve", "cve-2099-0001", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Total int              `json:"total"`
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if got.Total != 2 || got.Items[0]["id"] != "n1" || got.Items[1]["id"] != "n4" {
		t.Errorf("--cve: %+v", got)
	}
	if u := obj(got.Items[0], "untrusted"); str(u, "url") == "" {
		t.Errorf("--json should keep the link under untrusted: %v", got.Items[0])
	}
	out, _, err = runAt(t, base, "news", "-n", "1", "--lang", "es")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(out, "Example Outlet") != 1 || strings.Contains(out, "[ES]") {
		t.Errorf("-n 1 in Spanish:\n%s", out)
	}
	if _, _, err := runAt(t, base, "news", "--today", "--days", "2"); err == nil {
		t.Error("--today with --days should fail")
	}
	if _, _, err := runAt(t, base, "news", "--cve", "log4j"); err == nil {
		t.Error("--cve log4j should fail")
	}
	empty, _ := newsServer(t, nil)
	if out, _, _ := runAt(t, empty, "news"); !strings.Contains(out, "No news in this period yet.") {
		t.Errorf("empty: %s", out)
	}
}

// Bad --limit/--max-pages values fail with a clear error before any request; no match is [] in --json.
func TestNewsBadLimitsAndEmptyJSON(t *testing.T) {
	base, calls := newsServer(t, sampleNews())
	for _, args := range [][]string{
		{"news", "-n", "0"}, {"news", "--limit", "-1"}, {"news", "--today", "-n", "-5", "--json"},
		{"news", "--max-pages", "0"}, {"news", "--with-cves", "--max-pages", "-1"},
	} {
		_, _, err := runAt(t, base, args...)
		if err == nil || !strings.Contains(err.Error(), "must be 1 or more") {
			t.Errorf("%v: err = %v", args, err)
		}
	}
	if n := atomic.LoadInt32(calls); n != 0 {
		t.Errorf("bad flags made %d requests", n)
	}
	out, _, err := runAt(t, base, "news", "--cve", "CVE-2099-99999", "--json")
	if err != nil || !strings.Contains(out, `"items": []`) || !strings.Contains(out, `"total": 0`) {
		t.Errorf("want items: [], got err=%v\n%s", err, out)
	}
}
