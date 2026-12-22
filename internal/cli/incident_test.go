package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Synthetic incidents (invented names and URLs): enough to check order, filters and detail.
func incidentRows() []map[string]any {
	src := func(name, title, day string) map[string]any {
		return map[string]any{"source": name, "lang": "en", "url": "https://news.example/" + day,
			"published": day + "T10:00:00+00:00", "title": title}
	}
	return []map[string]any{
		{
			"id": "20261210-aaaaaa", "created": "2026-12-10T08:00:00+00:00", "updated": "2026-12-11T08:00:00+00:00",
			"kind": "ransomware", "label": "ransomware", "sector": "health", "country": "AR", "region": "latam",
			"confirmation": "claimed", "cves": []any{}, "outlets": 2.0, "score": 20.0,
			"untrusted": map[string]any{"victim": "Hospital Ejemplo", "actor": "GrupoFicticio",
				"es":      map[string]any{"untrusted_title": "Ransomware en un hospital", "untrusted_summary": "Resumen ficticio."},
				"en":      map[string]any{"untrusted_title": "Ransomware at a hospital", "untrusted_summary": "Made-up summary."},
				"sources": []any{src("Example News", "Hospital hit", "2026-12-11"), src("Other Outlet", "Clinic down", "2026-12-10")}},
		},
		{
			"id": "20261212-bbbbbb", "created": "2026-12-12T08:00:00+00:00", "updated": "2026-12-14T09:00:00+00:00",
			"kind": "exploitation", "label": "active", "sector": "technology", "country": nil, "region": "unknown",
			"confirmation": "confirmed",
			"cves": []any{
				map[string]any{"id": "CVE-2026-1111", "known": true, "sev": "critical", "kev": true, "patched": true},
				map[string]any{"id": "CVE-2026-2222", "known": false},
			},
			"outlets": 5.0, "score": 61.5,
			"untrusted": map[string]any{"victim": nil, "actor": nil,
				"en": map[string]any{"untrusted_title": "Mass exploitation of a VPN \x1b[31mflaw", "untrusted_summary": "Invented."},
				"es": nil, "sources": []any{src("Example News", "VPN flaw exploited", "2026-12-12")}},
		},
		{
			"id": "20261213-cccccc", "created": "2026-12-13T08:00:00+00:00", "updated": "2026-12-15T07:00:00+00:00",
			"kind": "breach", "label": "breach", "sector": "government", "country": "ES", "region": "es",
			"confirmation": "reported", "cves": []any{}, "outlets": 1.0, "score": 12.0,
			"untrusted": map[string]any{"victim": "Ayuntamiento Ficticio", "actor": nil, "es": nil, "en": nil,
				"sources": []any{src("Diario Ejemplo", "Filtración en el ayuntamiento de Pérez", "2026-12-13")}},
		},
	}
}

// incidentServer pages the rows like /v1/incidents (newest created first, 2 per page).
func incidentServer(t *testing.T) (string, *int) {
	t.Helper()
	rows := incidentRows()
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/incidents" {
			w.WriteHeader(404)
			return
		}
		calls++
		ordered := []map[string]any{rows[2], rows[1], rows[0]}
		start := 0
		fmt.Sscan(r.URL.Query().Get("cursor"), &start)
		end := min(start+2, len(ordered))
		res := map[string]any{"total": len(ordered), "items": ordered[start:end], "next_cursor": nil}
		if end < len(ordered) {
			res["next_cursor"] = fmt.Sprint(end)
		}
		json.NewEncoder(w).Encode(res)
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/v1", &calls
}

func TestIncidentList(t *testing.T) {
	base, calls := incidentServer(t)
	out, _, err := runAt(t, base, "incident", "--list", "--hot")
	if err != nil {
		t.Fatal(err)
	}
	if *calls != 2 {
		t.Errorf("read %d pages, want the whole list (2)", *calls)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 4 {
		t.Fatalf("want header + 3 rows:\n%s", out)
	}
	for i, id := range []string{"20261212-bbbbbb", "20261210-aaaaaa", "20261213-cccccc"} {
		if !strings.Contains(lines[i+1], id) {
			t.Errorf("hot order: row %d should be %s:\n%s", i+1, id, out)
		}
	}
	for _, want := range []string{"Active exploitation", "CVE-2026-1111 +1 KEV", "Ransomware · Claimed by attacker",
		"Ransomware at a hospital — Hospital Ejemplo", "Filtración en el ayuntamiento de Pérez — Ayuntamiento Ficticio",
		"Mass exploitation of a VPN [31mflaw — Multiple victims"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Error("escape sequence from external text reached the terminal")
	}

	out, _, _ = runAt(t, base, "incident", "--recent")
	lines = strings.Split(strings.TrimSpace(out), "\n")
	if !strings.Contains(lines[1], "20261213-cccccc") || !strings.Contains(lines[3], "20261210-aaaaaa") {
		t.Errorf("recent order:\n%s", out)
	}

	out, _, _ = runAt(t, base, "incident", "--lang", "es", "-n", "1")
	if !strings.Contains(out, "Explotación activa") || !strings.Contains(out, "VPN flaw exploited") {
		t.Errorf("Spanish labels:\n%s", out)
	}
	if !strings.Contains(out, "1 de 3 incidentes") {
		t.Errorf("cut list must say so:\n%s", out)
	}
}

func TestIncidentFilters(t *testing.T) {
	base, _ := incidentServer(t)
	cases := []struct {
		args []string
		want []string
	}{
		{[]string{"--kind", "ransomware"}, []string{"20261210-aaaaaa"}},
		{[]string{"--kind", "active"}, []string{"20261212-bbbbbb"}},       // the label, as shown
		{[]string{"--kind", "exploitation"}, []string{"20261212-bbbbbb"}}, // and the stored kind
		{[]string{"--sector", "government"}, []string{"20261213-cccccc"}},
		{[]string{"--region", "latam"}, []string{"20261210-aaaaaa"}},
		{[]string{"--cve"}, []string{"20261212-bbbbbb"}},
		{[]string{"--search", "hospital", "ejemplo"}, []string{"20261210-aaaaaa"}},
		{[]string{"--search", "perez"}, []string{"20261213-cccccc"}}, // accents do not matter
		{[]string{"--search", "salud"}, []string{"20261210-aaaaaa"}}, // labels in both languages
		{[]string{"--search", "cve-2026-2222"}, []string{"20261212-bbbbbb"}},
		{[]string{"--search", "hospital", "vpn"}, nil}, // every word must match
		{[]string{"--region", "eu"}, nil},
	}
	for _, c := range cases {
		out, _, err := runAt(t, base, append([]string{"incident", "--json"}, c.args...)...)
		if err != nil {
			t.Fatalf("%v: %v", c.args, err)
		}
		var res struct {
			Total int
			Items []map[string]any
		}
		if err := json.Unmarshal([]byte(out), &res); err != nil {
			t.Fatalf("%v: %v\n%s", c.args, err, out)
		}
		var got []string
		for _, it := range res.Items {
			got = append(got, it["id"].(string))
		}
		if strings.Join(got, ",") != strings.Join(c.want, ",") || res.Total != len(c.want) {
			t.Errorf("%v: got %v (total %d), want %v", c.args, got, res.Total, c.want)
		}
	}
	out, _, _ := runAt(t, base, "incident", "--region", "eu")
	if strings.TrimSpace(out) != "No incidents match these filters." {
		t.Errorf("empty result: %q", out)
	}
	for _, bad := range [][]string{{"--kind", "nope"}, {"--hot", "--recent"}, {"a", "b"}, {"not-an-id"}} {
		if _, _, err := runAt(t, base, append([]string{"incident"}, bad...)...); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

func TestIncidentShow(t *testing.T) {
	base, calls := incidentServer(t)
	out, _, err := runAt(t, base, "incident", "20261212-BBBBBB")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"20261212-bbbbbb  Active exploitation · Confirmed · 5 outlets", "Mass exploitation of a VPN [31mflaw",
		"Multiple victims", "Invented.", "CVE-2026-1111  Critical · KEV · patch available",
		"CVE-2026-2222  not in VulnFox", "2026-12-12  Example News: VPN flaw exploited",
		"https://news.example/2026-12-12", "never to leak or extortion sites", "/en/incident/20261212-bbbbbb/",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Attacker") || strings.Contains(out, "Country") {
		t.Errorf("empty fields printed:\n%s", out)
	}
	if *calls != 1 {
		t.Errorf("stops reading once found: %d pages", *calls)
	}

	out, _, _ = runAt(t, base, "incident", "20261213-cccccc", "--lang", "es")
	for _, want := range []string{"Reportado por medios", "1 medio", "Ayuntamiento Ficticio", "ES · España",
		"Gobierno", "Todavía no hay resumen", "Filtración en el ayuntamiento de Pérez"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}

	out, _, _ = runAt(t, base, "incident", "20261210-aaaaaa", "--json")
	var d map[string]any
	if json.Unmarshal([]byte(out), &d) != nil || d["id"] != "20261210-aaaaaa" {
		t.Errorf("--json: %s", out)
	}
	if _, _, err := runAt(t, base, "incident", "20261201-dddddd"); err == nil || !strings.Contains(err.Error(), "last 30 days") {
		t.Errorf("missing incident: %v", err)
	}
}

func TestIncidentBadLimitsMakeNoRequest(t *testing.T) {
	base, calls := incidentServer(t)
	for _, args := range [][]string{
		{"--limit", "0"}, {"--limit", "-1"}, {"-n", "-5", "--json"},
		{"--max-pages", "0"}, {"--max-pages", "-1"}, {"20261210-aaaaaa", "--max-pages", "0"},
	} {
		_, _, err := runAt(t, base, append([]string{"incident"}, args...)...)
		if err == nil || !strings.Contains(err.Error(), "must be 1 or more") {
			t.Errorf("%v: err = %v", args, err)
		}
	}
	if *calls != 0 {
		t.Errorf("bad flags made %d requests", *calls)
	}
}

func TestIncidentJSONNoMatchesIsEmptyArray(t *testing.T) {
	base, _ := incidentServer(t)
	out, _, err := runAt(t, base, "incident", "--search", "nothing-matches-this", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Total int              `json:"total"`
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got.Items == nil || len(got.Items) != 0 || got.Total != 0 || !strings.Contains(out, `"items": []`) {
		t.Errorf("want items: [], got:\n%s", out)
	}
}
