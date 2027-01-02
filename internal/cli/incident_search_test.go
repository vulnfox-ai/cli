package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// searchAPI answers /v1/search like vuln-tracker: n made-up incidents for any query, cut to 20
// with a key and to 10 on /v1/anon/search (anonquota.SEARCH_MAX), plus the other result groups.
func searchAPI(t *testing.T, n int) (string, *[]string) {
	t.Helper()
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path+"?"+r.URL.RawQuery)
		mu.Unlock()
		most := 20
		switch r.URL.Path {
		case "/v1/search":
			if r.Header.Get("Authorization") == "" {
				w.WriteHeader(401)
				return
			}
		case "/v1/anon/search":
			most = 10
			w.Header().Set("X-RateLimit-Limit", "100")
			w.Header().Set("X-RateLimit-Remaining", "42")
		default:
			w.WriteHeader(404)
			return
		}
		inc := []map[string]any{}
		for i := 0; i < min(n, most); i++ {
			kind := "breach"
			if i%2 == 1 {
				kind = "ransomware"
			}
			inc = append(inc, map[string]any{
				"id": fmt.Sprintf("202612%02d-%06x", 1+i%28, i), "kind": kind, "label": kind,
				"title":   map[string]any{"es": fmt.Sprintf("Incidente %d", i), "en": fmt.Sprintf("Incident %d", i)},
				"victim":  []any{"Example Corp", nil}[i%2],
				"updated": fmt.Sprintf("2026-12-%02dT10:00:00+00:00", 1+i%28), "outlets": float64(1 + i%3),
			})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"api_version": "1", "q": r.URL.Query().Get("q"),
			"cve": []any{map[string]any{"id": "CVE-2021-44228"}}, "incident": inc, "news": []any{}, "advisory": []any{}})
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/v1", &paths
}

func TestIncidentSearchGlobalUsesSearch(t *testing.T) {
	base, paths := searchAPI(t, 3)
	out, errOut, err := runAt(t, base, "incident", "--search", "--global", "example", "corp")
	if err != nil {
		t.Fatal(err)
	}
	if len(*paths) != 1 || (*paths)[0] != "/v1/search?q=example+corp" {
		t.Fatalf("requests = %v", *paths)
	}
	for _, want := range []string{"Incident 0 — Example Corp", "Incident 1 — Multiple victims", "2026-12-02", "Ransomware"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "CVE-2021-44228") {
		t.Error("printed a result of another group")
	}
	if errOut != "" {
		t.Errorf("3 of at most 20 is not cut, stderr = %q", errOut)
	}
}

func TestIncidentSearchGlobalSaysWhenCut(t *testing.T) {
	base, _ := searchAPI(t, 50)
	out, errOut, err := runAt(t, base, "incident", "--search", "--global", "breach", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var res struct {
		Total     int              `json:"total"`
		Items     []map[string]any `json:"items"`
		Truncated bool             `json:"truncated"`
		Max       int              `json:"max"`
		Source    string           `json:"source"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if res.Total != 20 || len(res.Items) != 20 || !res.Truncated || res.Max != 20 || res.Source != "search" {
		t.Errorf("json = %+v", res)
	}
	// Title and victim come from news outlets and AI: under "untrusted", never bare on the row.
	it := res.Items[0]
	un, _ := it["untrusted"].(map[string]any)
	if _, bare := it["title"]; bare || un == nil || un["title"].(map[string]any)["en"] != "Incident 0" ||
		un["victim"] != "Example Corp" || it["id"] == nil || it["updated"] == nil {
		t.Errorf("row = %v", it)
	}
	if _, bare := it["victim"]; bare {
		t.Errorf("victim left bare: %v", it)
	}
	if !strings.Contains(errOut, "at most 20 incidents: there may be more") {
		t.Errorf("stderr = %q", errOut)
	}
}

func TestIncidentSearchGlobalWithoutAccount(t *testing.T) {
	base, paths := searchAPI(t, 50)
	out, errOut, err := runNoKey(t, base, nil, "incident", "--search", "--global", "breach", "-n", "5")
	if err != nil {
		t.Fatal(err)
	}
	if len(*paths) != 1 || !strings.HasPrefix((*paths)[0], "/v1/anon/search?") {
		t.Fatalf("requests = %v", *paths)
	}
	if !strings.Contains(out, "5 of 10 incidents from the search") {
		t.Errorf("stdout:\n%s", out)
	}
	for _, want := range []string{"Without an account the search returns at most 10 incidents",
		fmt.Sprintf("up to %d:", searchMaxKey),
		"42 of 100 queries left today"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("missing %q in stderr %q", want, errOut)
		}
	}
	if strings.Contains(errOut, "%!") {
		t.Errorf("format verbs and arguments do not match: %q", errOut)
	}
	// Fewer than 10: nothing was cut, so no note about it (the no-account line stays).
	base, _ = searchAPI(t, 4)
	_, errOut, err = runNoKey(t, base, nil, "incident", "--search", "--global", "breach")
	if err != nil || strings.Contains(errOut, "at most") || !strings.Contains(errOut, "No account") {
		t.Errorf("err=%v stderr=%q", err, errOut)
	}
}

func TestIncidentSearchGlobalKindAndRecent(t *testing.T) {
	base, _ := searchAPI(t, 6)
	out, _, err := runAt(t, base, "incident", "--search", "--global", "x", "--kind", "ransomware", "--recent", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var res struct {
		Order string           `json:"order"`
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, it := range res.Items {
		if it["kind"] != "ransomware" {
			t.Errorf("kind filter let %v through", it["kind"])
		}
		got = append(got, it["updated"].(string)[:10])
	}
	if res.Order != "recent" || strings.Join(got, ",") != "2026-12-06,2026-12-04,2026-12-02" {
		t.Errorf("order=%s got=%v", res.Order, got)
	}
}

func TestIncidentSearchGlobalRejectsFieldsItLacks(t *testing.T) {
	base, paths := searchAPI(t, 3)
	for _, args := range [][]string{
		{"--global", "x"},
		{"--search", "--global"},
		{"--search", "--global", ""},
		{"--search", "--global", "  ", " "},
		{"--list", "--search", "--global", "x"},
		{"--search", "--global", "x", "--hot"},
		{"--search", "--global", "x", "--sector", "health"},
		{"--search", "--global", "x", "--region", "latam"},
		{"--search", "--global", "x", "--cve"},
	} {
		if _, _, err := runAt(t, base, append([]string{"incident"}, args...)...); err == nil {
			t.Errorf("%v: no error", args)
		}
	}
	if len(*paths) != 0 {
		t.Errorf("made requests: %v", *paths)
	}
}

// vulnfox search shows the date of an incident: /v1/search gives incidents only "updated".
func TestSearchIncidentRowHasDate(t *testing.T) {
	base, _ := searchAPI(t, 1)
	out, _, err := runAt(t, base, "search", "anything")
	if err != nil || !strings.Contains(out, "2026-12-01") {
		t.Errorf("err=%v\n%s", err, out)
	}
}

// searchRows answers /v1/search with exactly these incidents.
func searchRows(t *testing.T, rows []map[string]any) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"api_version": "1", "incident": rows})
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/v1"
}

// --recent compares instants: mixed offsets, precisions and date-only rows, as the site may send.
func TestIncidentSearchGlobalRecentParsesDates(t *testing.T) {
	rows := []map[string]any{
		{"id": "a", "kind": "breach", "updated": "2026-12-01"},                // 00:00Z
		{"id": "b", "kind": "breach", "updated": "2026-12-01T14:00:00+00:00"}, // 14:00Z
		{"id": "c", "kind": "breach", "updated": "2026-12-01T10:00:00-05:00"}, // 15:00Z: string-wise older than b
		{"id": "d", "kind": "breach", "updated": "2026-12-01T14:30:00.5Z"},    // 14:30:00.5Z
		{"id": "e", "kind": "breach", "updated": "not a date"},
		{"id": "f", "kind": "breach", "updated": "2026-12-01T12:00:00"}, // no offset: UTC
		{"id": "g", "kind": "breach"},
	}
	out, _, err := runAt(t, searchRows(t, rows), "incident", "--search", "--global", "x", "--recent", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var res struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, it := range res.Items {
		got = append(got, it["id"].(string))
	}
	// Undated rows go last, in the relevance order they came in.
	if want := "c,d,b,f,a,e,g"; strings.Join(got, ",") != want {
		t.Errorf("order = %v, want %s", got, want)
	}
}

// items is [] (never null) when nothing matches, both with no rows and with --kind taking them all.
func TestIncidentSearchGlobalEmptyIsArray(t *testing.T) {
	for _, tc := range []struct {
		name string
		n    int
		args []string
	}{
		{"no rows", 0, nil},
		{"kind took all", 3, []string{"--kind", "ddos"}},
	} {
		base, _ := searchAPI(t, tc.n)
		out, _, err := runAt(t, base, append([]string{"incident", "--search", "--global", "x", "--json"}, tc.args...)...)
		if err != nil {
			t.Fatal(err)
		}
		var res map[string]json.RawMessage
		if err := json.Unmarshal([]byte(out), &res); err != nil {
			t.Fatalf("%s: %v\n%s", tc.name, err, out)
		}
		if string(res["items"]) != "[]" || string(res["total"]) != "0" {
			t.Errorf("%s: items=%s total=%s", tc.name, res["items"], res["total"])
		}
	}
}

// When --kind takes every row of a capped answer, the note blames --kind, not the cap.
func TestIncidentSearchGlobalKindEmptiedCapped(t *testing.T) {
	base, _ := searchAPI(t, 50) // 20 rows, breach and ransomware only
	out, errOut, err := runAt(t, base, "incident", "--search", "--global", "x", "--kind", "ddos")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "No incidents match these filters.") {
		t.Errorf("stdout:\n%s", out)
	}
	if strings.Contains(errOut, "at most") {
		t.Errorf("cap note with nothing shown: %q", errOut)
	}
	if !strings.Contains(errOut, "returned 20 incidents, but none of type ddos") {
		t.Errorf("stderr = %q", errOut)
	}
	// With rows left after --kind, the cap note stays.
	_, errOut, err = runAt(t, base, "incident", "--search", "--global", "x", "--kind", "breach")
	if err != nil || !strings.Contains(errOut, "at most 20 incidents") || strings.Contains(errOut, "none of type") {
		t.Errorf("err=%v stderr=%q", err, errOut)
	}
}

// untrustedSearch trusts only the fields it lists: a new field of the search is untrusted, an
// envelope the server sent is kept, and a row with nothing untrusted gets none.
func TestUntrustedSearch(t *testing.T) {
	rows := untrustedSearch([]map[string]any{
		{"id": "a", "kind": "breach", "title": "T", "victim": "V", "actor": "X",
			"untrusted": map[string]any{"summary": "S"}},
		{"id": "b", "kind": "breach", "updated": "2026-12-01", "outlets": 2.0},
	})
	un, _ := rows[0]["untrusted"].(map[string]any)
	if un["title"] != "T" || un["victim"] != "V" || un["actor"] != "X" || un["summary"] != "S" {
		t.Errorf("envelope = %v", un)
	}
	for _, k := range []string{"title", "victim", "actor"} {
		if _, bare := rows[0][k]; bare {
			t.Errorf("%s left bare: %v", k, rows[0])
		}
	}
	if rows[0]["id"] != "a" || rows[0]["kind"] != "breach" {
		t.Errorf("trusted fields moved: %v", rows[0])
	}
	if _, ok := rows[1]["untrusted"]; ok || len(rows[1]) != 4 {
		t.Errorf("row without untrusted text: %v", rows[1])
	}
}

// Null rows are not rows: they count neither toward the cap nor toward total.
func TestIncidentSearchGlobalNullRows(t *testing.T) {
	rows := []map[string]any{nil}
	for i := 0; i < searchMaxKey-1; i++ {
		rows = append(rows, map[string]any{"id": fmt.Sprintf("r%d", i), "kind": "breach"})
	}
	out, errOut, err := runAt(t, searchRows(t, rows), "incident", "--search", "--global", "x", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var res struct {
		Total     int  `json:"total"`
		Truncated bool `json:"truncated"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatal(err)
	}
	if res.Total != searchMaxKey-1 || res.Truncated || errOut != "" {
		t.Errorf("total=%d truncated=%v stderr=%q", res.Total, res.Truncated, errOut)
	}
}
