package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// latestDoc is a synthetic /v1/latest: invented CVEs, products and titles (no real data).
func latestDoc() map[string]any {
	row := func(id, sev string, cvss float64, kev, vendor, product, title string, why ...string) map[string]any {
		m := map[string]any{
			"id": id, "sev": sev, "cvss": cvss, "published": "2026-12-15",
			"untrusted": map[string]any{"vendor": vendor, "product": product,
				"ai_title": map[string]any{"es": "ES " + title, "en": title}},
		}
		if kev != "" {
			m["kev"] = kev
		}
		if why != nil {
			m["why"] = why
		}
		return m
	}
	return map[string]any{
		"date": "2026-12-20",
		"ticker": []any{
			row("CVE-2099-0001", "critical", 9.8, "2026-12-18", "Acme", "Acme Gateway", "Auth bypass in the admin portal", "kev", "crit", "noauth"),
			row("CVE-2099-0002", "high", 8.1, "", "Globex", "Widget", "Path \x1b[31mtraversal", "epss", "new"),
			row("CVE-2099-0003", "critical", 9.1, "", "", "", "Overflow in a parser", "crit"),
		},
		"recent": []any{
			row("CVE-2099-0010", "critical", 9.3, "", "Initech", "Reports", "SQL injection"),
			row("CVE-2099-0011", "high", 7.5, "2026-12-19", "Umbrella", "Umbrella Hub", "Umbrella Hub file read"),
			row("CVE-2099-0012", "high", 7.2, "", "Hooli", "Mail", "Stored XSS"),
		},
		"briefing": map[string]any{"day": map[string]any{}},
	}
}

func latestServer(t *testing.T) (*httptest.Server, *int) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/latest" {
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(404)
			return
		}
		calls++
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(latestDoc())
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func TestCVEListUrgent(t *testing.T) {
	srv, calls := latestServer(t)
	base := srv.URL + "/v1"
	for _, args := range [][]string{{"cve", "--list"}, {"cve", "--list", "--urgent"}, {"cve", "--urgent"}} {
		out, _, err := runAt(t, base, args...)
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		i1, i2, i3 := strings.Index(out, "CVE-2099-0001"), strings.Index(out, "CVE-2099-0002"), strings.Index(out, "CVE-2099-0003")
		if i1 < 0 || i2 < i1 || i3 < i2 {
			t.Fatalf("%v: site order lost:\n%s", args, out)
		}
		for _, want := range []string{"WHY", "Exploited, Critical, No auth needed", "High EPSS, Recent",
			"Acme Gateway: Auth bypass", "Globex Widget: Path", "2026-12-18"} {
			if !strings.Contains(out, want) {
				t.Errorf("%v: missing %q:\n%s", args, want, out)
			}
		}
		if strings.Contains(out, "\x1b") {
			t.Errorf("escape sequence not stripped:\n%q", out)
		}
	}
	if *calls != 3 {
		t.Errorf("one /latest call per run, got %d", *calls)
	}

	out, _, err := runAt(t, base, "cve", "--list", "--lang", "es")
	if err != nil || !strings.Contains(out, "Explotada, Crítica, Sin autenticación") || !strings.Contains(out, "ES Auth bypass") {
		t.Errorf("es labels: %v\n%s", err, out)
	}

	out, errOut, err := runAt(t, base, "cve", "--urgent", "-n", "1")
	if err != nil || strings.Contains(out, "CVE-2099-0002") || !strings.Contains(errOut, "1 of 3 CVEs") {
		t.Errorf("limit: %v\n%s\n%s", err, out, errOut)
	}

	out, _, err = runAt(t, base, "cve", "--urgent", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		View, Date string
		Total      int
		Items      []map[string]any
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil || got.View != "urgent" || got.Date != "2026-12-20" ||
		got.Total != 3 || len(got.Items) != 3 || got.Items[0]["untrusted"] == nil {
		t.Errorf("json: %v %+v", err, got)
	}
}

func TestCVEListNew(t *testing.T) {
	srv, _ := latestServer(t)
	base := srv.URL + "/v1"
	ids := func(args ...string) []string {
		t.Helper()
		out, _, err := runAt(t, base, append(args, "--json")...)
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		var got struct{ Items []map[string]any }
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatal(err)
		}
		var r []string
		for _, it := range got.Items {
			r = append(r, str(it, "id"))
		}
		return r
	}
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"cve", "--list", "--new"}, "CVE-2099-0010 CVE-2099-0011 CVE-2099-0012"},
		{[]string{"cve", "--list", "--new", "--severity", "critical,high"}, "CVE-2099-0010 CVE-2099-0011 CVE-2099-0012"},
		{[]string{"cve", "--new", "--severity", "critical"}, "CVE-2099-0010"},
		{[]string{"cve", "--new", "--severity", "HIGH"}, "CVE-2099-0011 CVE-2099-0012"},
		{[]string{"cve", "--new", "-n", "2"}, "CVE-2099-0010 CVE-2099-0011"},
	}
	for _, c := range cases {
		if got := strings.Join(ids(c.args...), " "); got != c.want {
			t.Errorf("%v = %q, want %q", c.args, got, c.want)
		}
	}

	out, _, err := runAt(t, base, "cve", "--list", "--new")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"PUBLISHED", "2026-12-15", "Critical", "Initech Reports: SQL injection", "Umbrella Hub file read"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Umbrella Umbrella") || strings.Contains(out, "Umbrella Hub: Umbrella Hub") {
		t.Errorf("product repeated:\n%s", out)
	}

	for _, bad := range [][]string{
		{"cve", "--new", "--severity", "medium"},
		{"cve", "--urgent", "--severity", "critical"},
		{"cve", "--urgent", "--days", "3"},
		{"cve", "--new", "--vendor", "acme"},
		{"cve", "--urgent", "--new"},
		{"cve", "--list", "CVE-2021-44228"},
		{"cve", "--list", "--search", "x"},
		{"cve"},
	} {
		if _, _, err := runAt(t, base, bad...); err == nil {
			t.Errorf("%v: expected an error", bad)
		}
	}
}

func TestCVEListEmpty(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"date":"2026-12-20","ticker":[],"recent":[]}`))
	}))
	defer srv.Close()
	out, _, err := runAt(t, srv.URL+"/v1", "cve", "--urgent")
	if err != nil || !strings.Contains(out, "Nothing urgent") {
		t.Errorf("urgent empty: %v %q", err, out)
	}
	out, _, err = runAt(t, srv.URL+"/v1", "cve", "--new", "--lang", "es")
	if err != nil || !strings.Contains(out, "Ninguna CVE") {
		t.Errorf("new empty: %v %q", err, out)
	}
}

// --kev --days and --search reuse `vulnfox kev` and `vulnfox search`: same requests, same
// output. (--kev alone is the site's KEV page: TestCVEExplorer.)
func TestCVEListKEVAndSearch(t *testing.T) {
	f := newFake(t)
	kev, _, err := run(t, f, nil, "", "kev", "--vendor", "fortinet")
	if err != nil {
		t.Fatal(err)
	}
	same, _, err := run(t, f, nil, "", "cve", "--list", "--kev", "--days", "7", "--vendor", "fortinet")
	if err != nil || same != kev || !strings.Contains(same, "CVE-2026-1") {
		t.Errorf("cve --list --kev differs from kev: %v\n%s\n---\n%s", err, same, kev)
	}

	out, _, err := run(t, f, nil, "", "cve", "--search", "log4j", "core")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "CVE-2021-44228") || strings.Contains(out, "A-1") || strings.Contains(out, "bulletin") {
		t.Errorf("cve --search must show only CVEs:\n%s", out)
	}
	out, _, err = run(t, f, nil, "", "cve", "--search", "log4j", "core", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var res map[string]any
	if err := json.Unmarshal([]byte(out), &res); err != nil || res["cve"] == nil || res["advisory"] != nil {
		t.Errorf("cve --search --json: %v %v", err, res)
	}
	all, _, err := run(t, f, nil, "", "search", "log4j", "core")
	if err != nil || !strings.Contains(all, "A-1") {
		t.Errorf("search still lists every type: %v\n%s", err, all)
	}
}

// Bad --limit/--max-pages values fail with a clear error before any request (a negative --limit
// used to reach items[:limit] in kev and panic).
func TestCVEListBadLimitsMakeNoRequest(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(500)
	}))
	defer srv.Close()
	for _, args := range [][]string{
		{"cve", "--urgent", "-n", "0"}, {"cve", "--new", "--limit", "-1"}, {"cve", "--search", "x", "-n", "0"},
		{"cve", "--list", "--kev", "-n", "-2"}, {"cve", "--list", "--kev", "--max-pages", "0"},
		{"kev", "-n", "0"}, {"kev", "--limit", "-1", "--json"}, {"kev", "--max-pages", "-1"},
		{"search", "x", "-n", "0"}, {"search", "x", "--limit", "-3"},
	} {
		_, _, err := runAt(t, srv.URL+"/v1", args...)
		if err == nil || !strings.Contains(err.Error(), "must be 1 or more") {
			t.Errorf("%v: err = %v", args, err)
		}
	}
	if calls != 0 {
		t.Errorf("bad flags made %d requests", calls)
	}
}

func TestKEVJSONNoMatchesIsEmptyArray(t *testing.T) {
	d := time.Now().UTC().Format("2006-01-02")
	base, _ := pagedKEV(t, []string{d, d}, false)
	out, _, err := runAt(t, base, "kev", "--vendor", "nobody", "--json")
	if err != nil || !strings.Contains(out, `"items": []`) || !strings.Contains(out, `"total": 0`) {
		t.Errorf("want items: [], got err=%v\n%s", err, out)
	}
}

// The site's search groups ("advisory --search", "news --search") are /v1/search with one kind,
// like `cve --search`; list filters next to --search are an error, not ignored.
func TestSearchOneKind(t *testing.T) {
	f := newFake(t)
	out, _, err := run(t, f, nil, "", "advisory", "--search", "log4j", "core")
	if err != nil || !strings.Contains(out, "A-1") || strings.Contains(out, "CVE-2021-44228") {
		t.Errorf("advisory --search: %v\n%s", err, out)
	}
	out, _, err = run(t, f, nil, "", "advisories", "--search", "log4j", "core", "--json")
	var res map[string]any
	if err != nil || json.Unmarshal([]byte(out), &res) != nil || res["advisory"] == nil || res["cve"] != nil {
		t.Errorf("advisory --search --json: %v %s", err, out)
	}
	out, _, err = run(t, f, nil, "", "news", "--search", "log4j", "core", "--json")
	res = nil
	if err != nil || json.Unmarshal([]byte(out), &res) != nil || res["advisory"] != nil || res["cve"] != nil {
		t.Errorf("news --search --json: %v %s", err, out)
	}
	for _, args := range [][]string{
		{"advisory", "--search"}, {"news", "--search"},
		{"advisory", "--search", "x", "--source", "msrc"}, {"news", "--search", "x", "--today"},
		{"advisory", "x"}, {"news", "x"},
	} {
		if _, _, err := run(t, f, nil, "", args...); err == nil {
			t.Errorf("%v must fail", args)
		}
	}
}
