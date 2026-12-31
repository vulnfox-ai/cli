package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

// cvesServer is a synthetic /v1/cves (invented CVE-2099-* rows). It records every query and
// pages `rows` by `limit` with an opaque cursor, like the server.
func cvesServer(t *testing.T, rows []map[string]any) (string, *[]url.Values) {
	var got []url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/cves" {
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(404)
			return
		}
		q := r.URL.Query()
		got = append(got, q)
		start, _ := strconv.Atoi(q.Get("cursor"))
		limit, _ := strconv.Atoi(q.Get("limit"))
		end := min(start+limit, len(rows))
		var next any
		if end < len(rows) {
			next = strconv.Itoa(end)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"total": len(rows), "items": rows[start:end], "next_cursor": next})
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/v1", &got
}

func listRow(id, sev string, cvss float64, kev string, rw bool) map[string]any {
	m := map[string]any{"id": id, "sev": sev, "cvss": cvss, "published": "2099-01-02", "rw": rw,
		"untrusted": map[string]any{"vendor": "Acme", "product": "Acme Router", "name": "Router \x1b[31mbug"}}
	if kev != "" {
		m["kev"] = kev
	}
	return m
}

// Every filter of the page's form reaches /v1/cves with the page's parameter names; the rows
// come out in the server's order.
func TestCVEExplorer(t *testing.T) {
	rows := []map[string]any{
		listRow("CVE-2099-0003", "critical", 9.8, "2099-01-03", true),
		listRow("CVE-2099-0001", "high", 7.5, "", false),
	}
	cases := []struct {
		args []string
		want url.Values
	}{
		{[]string{"cve", "--list", "--kev"}, url.Values{"flags": {"kev"}}},
		{[]string{"cve", "--list", "--sort", "score"}, url.Values{}},
		{[]string{"cve", "--list", "--kev", "--ransomware", "--sort", "date"}, url.Values{"flags": {"kev,rw"}, "sort": {"date"}}},
		{[]string{"cve", "--list", "--vendor", "fortinet", "--severity", "Critical"}, url.Values{"vendor": {"fortinet"}, "sev": {"critical"}}},
		{[]string{"cve", "--list", "--month", "2099-01", "--category", "network", "--platform", "linux", "--text", "router bug", "--sort", "cvss"},
			url.Values{"month": {"2099-01"}, "cat": {"network"}, "platform": {"linux"}, "q": {"router bug"}, "sort": {"cvss"}}},
	}
	for _, c := range cases {
		base, got := cvesServer(t, rows)
		out, _, err := runAt(t, base, c.args...)
		if err != nil {
			t.Fatalf("%v: %v", c.args, err)
		}
		q := (*got)[0]
		q.Del("limit")
		if q.Encode() != c.want.Encode() {
			t.Errorf("%v: query %q, want %q", c.args, q.Encode(), c.want.Encode())
		}
		i3, i1 := strings.Index(out, "CVE-2099-0003"), strings.Index(out, "CVE-2099-0001")
		if i3 < 0 || i1 < i3 || !strings.Contains(out, "[ransomware]") || !strings.Contains(out, "Acme Router: Router") {
			t.Errorf("%v: rows or order lost:\n%s", c.args, out)
		}
		if strings.Contains(out, "\x1b") {
			t.Errorf("escape not stripped: %q", out)
		}
	}
}

// --limit follows next_cursor like the page's "show more", drops repeated ids and stops at the
// limit; --json keeps the rows, the total and the filters.
func TestCVEExplorerPagesAndJSON(t *testing.T) {
	var rows []map[string]any
	for i := 0; i < 230; i++ {
		rows = append(rows, listRow("CVE-2099-"+strconv.Itoa(10000+i), "high", 7, "", false))
	}
	rows[101] = rows[99] // a row that moved between pages comes again
	base, got := cvesServer(t, rows)
	out, stderr, err := runAt(t, base, "cve", "--list", "--kev", "-n", "150", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var res struct {
		View    string            `json:"view"`
		Total   int               `json:"total"`
		Filters map[string]string `json:"filters"`
		Items   []map[string]any  `json:"items"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatal(err)
	}
	seen := map[any]bool{}
	for _, it := range res.Items {
		if seen[it["id"]] {
			t.Errorf("repeated %v", it["id"])
		}
		seen[it["id"]] = true
	}
	if res.View != "list" || res.Total != 230 || len(res.Items) != 150 || res.Filters["flags"] != "kev" || stderr != "" {
		t.Errorf("json: view=%s total=%d items=%d filters=%v stderr=%q", res.View, res.Total, len(res.Items), res.Filters, stderr)
	}
	// 100 + 50 rows, one of them repeated, so a third page asks for the missing one.
	if len(*got) != 3 || (*got)[0].Get("limit") != "100" || (*got)[1].Get("cursor") != "100" ||
		(*got)[1].Get("limit") != "50" || (*got)[2].Get("limit") != "1" {
		t.Errorf("pages: %v", *got)
	}
	_, stderr, err = runAt(t, base, "cve", "--list", "--kev")
	if err != nil || !strings.Contains(stderr, "50 of 230") {
		t.Errorf("default 50 rows with a note: %v %q", err, stderr)
	}
}

func TestCVEExplorerBadFlagsMakeNoRequest(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(500)
	}))
	defer srv.Close()
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"cve", "--list", "--month", "2099-1"}, "YYYY-MM"},
		{[]string{"cve", "--list", "--severity", "critical,high"}, "one severity"},
		{[]string{"cve", "--list", "--severity", "huge"}, "use one of"},
		{[]string{"cve", "--list", "--sort", "name"}, "score, date or cvss"},
		{[]string{"cve", "--list", "--sort", "score", "-n", "501"}, "at most 500"},
		{[]string{"cve", "--urgent", "--vendor", "acme"}, "not of --urgent or --new"},
		{[]string{"cve", "--new", "--kev"}, "none of the others"},
		{[]string{"cve", "--list", "--kev", "--days", "3", "--sort", "date"}, "does not work with --days"},
		{[]string{"cve", "--list", "--days", "3"}, "only works with --kev"},
	} {
		_, _, err := runAt(t, srv.URL+"/v1", c.args...)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: err = %v, want %q", c.args, err, c.want)
		}
	}
	if calls != 0 {
		t.Errorf("bad flags made %d requests", calls)
	}
}

func TestCVEExplorerEmptyES(t *testing.T) {
	base, _ := cvesServer(t, nil)
	out, _, err := runAt(t, base, "--lang", "es", "cve", "--list", "--vendor", "nadie")
	if err != nil || !strings.Contains(out, "Ninguna CVE con esos filtros") {
		t.Errorf("%v %q", err, out)
	}
}
