package cli

import (
	"bytes"
	"encoding/json"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/vulnfox-ai/cli/internal/ui"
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
		// As vt.today builds it: counts.act is every act row, the two listed plus act_more.
		"counts": map[string]any{"affected": 12, "act": 6, "week": 3, "week_pkgs": 1, "kev": 1,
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
	return runTodayWidth(t, base, key, 0, args...)
}

// runTodayWidth is runToday on a terminal of the given columns (0 = the default width).
func runTodayWidth(t *testing.T, base string, key bool, width int, args ...string) (string, error) {
	t.Helper()
	var out, errb bytes.Buffer
	e := map[string]string{"XDG_CONFIG_HOME": t.TempDir(), "VULNFOX_API": base, "LANG": "en_US.UTF-8"}
	if key {
		e["VULNFOX_KEY"] = testKey
	}
	root := NewRoot(Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb, Width: width, Getenv: func(k string) string { return e[k] }})
	root.SetArgs(append([]string{"today"}, args...))
	err := root.Execute()
	return out.String(), err
}

// flat joins the output's words with single spaces, so an assertion doesn't depend on where the
// terminal width breaks a line.
func flat(s string) string { return strings.Join(strings.Fields(s), " ") }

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
		"Act today 6 · In KEV 1 · Changed since the scan 1 · This week 3",
		"MALICIOUS · MAL-2099-1",
		"Remove it and check the machine",
		"KEV · Critical 9.8 · Ransomware · No authentication · CVE-2099-0001 · added to KEV after the scan",
		"Remote code execution in acme-lib",
		"acme-lib@2.0.0 · npm · possible in some stacks · CISA due Jan 15 · data from the scan · alerted on Dec 31",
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
		"st1 api · scan of Dec 28 · 0 components",
		"/en/app/",
	} {
		if !strings.Contains(flat(out), want) {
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
		if !strings.Contains(flat(out), want) {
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
	if strings.Contains(out, "Nothing urgent today") || !strings.Contains(flat(out), "With partial results") {
		t.Errorf("partial results shown as clean:\n%s", out)
	}
}

// Every stack failed and nothing else came back: that is a partial result, not an empty account.
func TestTodayPartialNotEmptyAccount(t *testing.T) {
	d := map[string]any{"generated": "2099-12-31T14:05:00+00:00", "stacks": []any{}, "watch": []any{},
		"watch_count": 0, "counts": map[string]any{}, "act": []any{}, "week": []any{}, "watch_days": 7,
		"failed": []any{map[string]any{"id": "st3", "name": "billing"}}}
	hits := 0
	out, err := runToday(t, todayServer(t, d, &hits), true)
	if err != nil {
		t.Fatal(err)
	}
	f := flat(out)
	for _, bad := range []string{"no stacks and follows nothing", "Nothing urgent today", "No stacks: you only see"} {
		if strings.Contains(f, bad) {
			t.Errorf("partial result shown as clean (%q):\n%s", bad, out)
		}
	}
	for _, want := range []string{"Partial results: we couldn't load the findings of billing.", "With partial results"} {
		if !strings.Contains(f, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
}

// TestTodayBranches covers the renderer's fallbacks with small synthetic documents: each case
// changes todayDoc (or builds one) and lists what must and must not show.
func TestTodayBranches(t *testing.T) {
	cases := []struct {
		name      string
		edit      func(d map[string]any)
		want, not []string
	}{
		{"watch quiet", func(d map[string]any) { d["watch"] = []any{} },
			[]string{"Nothing new from what you follow in the last 7 days."}, []string{"Watchlist alerts"}},
		{"watch only", func(d map[string]any) {
			d["stacks"], d["act"], d["week"], d["failed"] = []any{}, []any{}, []any{}, []any{}
			d["act_more"] = 0
		}, []string{"Versions and fixes: —", "No stacks: you only see what your watchlist alerted.", "Watchlist alerts (1)"},
			[]string{"Act today (", "Your stacks"}},
		{"nothing urgent", func(d map[string]any) {
			d["act"], d["act_more"] = []any{}, 0
			d["counts"].(map[string]any)["act"] = 0
		}, []string{"Act today 0 ·", "Act today (0)", "Nothing urgent today"}, []string{"With partial results", "Partial results"}},
		{"nothing urgent, partial", func(d map[string]any) {
			d["act"], d["act_more"] = []any{}, 0
			d["failed"] = []any{map[string]any{"id": "st3"}}
		}, []string{"we couldn't load the findings of st3.", "With partial results"}, []string{"Nothing urgent today"}},
		{"failed without name or id", func(d map[string]any) {
			d["failed"] = []any{map[string]any{}, "st9", map[string]any{"name": " "}}
		}, []string{"we couldn't load the findings of 3 stacks."}, []string{"findings of ."}},
		{"failed: named and unnamed", func(d map[string]any) {
			d["failed"] = []any{map[string]any{"name": "billing"}, map[string]any{}}
		}, []string{"we couldn't load the findings of billing and 1 more stack."}, []string{"findings of billing."}},
		{"row without package", func(d map[string]any) {
			r := d["act"].([]any)[1].(map[string]any)
			delete(r, "name")
			delete(r, "version")
			w := d["week"].([]any)[0].(map[string]any)
			delete(w, "version")
		}, []string{"Remote code execution in acme-lib npm · possible", "High 2 · widget · PyPI"}, []string{"@ ·", "@2.0.0", "widget@"}},
		{"fixed in, no ids", func(d map[string]any) {
			w := d["week"].([]any)[0].(map[string]any)
			w["fix"], w["fixes"], w["ids"], w["possible"] = "", []any{"1.3.0", "1.4.0"}, []any{}, "all"
		}, []string{"3 findings · possible", "Fixed in 1.3.0 / 1.4.0"}, []string{"findings:", "and 3 more", "Safe version: 1.4.0"}},
		{"possible all vs count", func(d map[string]any) {
			d["act"].([]any)[1].(map[string]any)["possible"] = "all"
			d["week"].([]any)[0].(map[string]any)["possible"] = 2
		}, []string{"acme-lib@2.0.0 · npm · possible · CISA", "and 1 more · possible 2"}, []string{"possible in some stacks"}},
		{"possible as a count on a finding", func(d map[string]any) {
			d["act"].([]any)[1].(map[string]any)["possible"] = 1
		}, []string{"acme-lib@2.0.0 · npm · possible 1 · CISA"}, nil},
		{"malformed rows and no generated", func(d map[string]any) {
			delete(d, "generated")
			d["act"] = append(d["act"].([]any), "CVE-2099-9999", 42)
			d["week"] = append(d["week"].([]any), nil)
			d["watch"] = append(d["watch"].([]any), "x")
			d["stacks"] = append(d["stacks"].([]any), "st-bad")
			d["act"].([]any)[0].(map[string]any)["stacks"] = []any{"bad", d["stacks"].([]any)[1]}
		}, []string{"KEV, EPSS and CVSS: —", "MAL-2099-1", "widget@1.2.0", "where it was installed In api (scan of Dec 28) KEV"},
			[]string{"00:00 UTC", "CVE-2099-9999", "ago)", "· scan of — ·", "In (scan"}},
		{"scans a year apart", func(d map[string]any) {
			d["oldest_analysis"], d["newest_analysis"] = "2098-12-30T09:00:00+00:00", "2099-12-30T09:00:00+00:00"
		}, []string{"from the scan of Dec 30 to Dec 30 (oldest, 366 days ago)"}, nil},
		// The site reads the date of the ISO string as written (its own zone), not in UTC: at
		// 23:30 in -05:00 it is already the next day in UTC, and the CLI must not show that.
		{"dates in their own zone", func(d map[string]any) {
			d["oldest_analysis"] = "2099-12-30T22:00:00-05:00"
			d["stacks"].([]any)[1].(map[string]any)["uploaded"] = "2099-12-28T23:30:00-05:00"
		}, []string{"from the scan of Dec 30 (1 day ago)", "st1 api · scan of Dec 28 ·", "api (scan of Dec 28)"},
			[]string{"Dec 31 (", "scan of Dec 29", "oldest,"}},
		// unknown prints its own td.rest_unknown, not SevLabel's bare «unknown».
		{"rest with unknown severity", func(d map[string]any) {
			d["counts"].(map[string]any)["rest"].(map[string]any)["unknown"] = 3
		}, []string{"Also: 2 medium · 1 low · 3 with unknown severity."}, []string{"3 unknown", "3 ?"}},
		{"one component", func(d map[string]any) {
			d["stacks"].([]any)[1].(map[string]any)["components"] = 1
		}, []string{"st1 api · scan of Dec 28 · 1 component"}, []string{"1 components"}},
		// A title with terminal control codes is cleaned by text() like every other field.
		{"title with control codes", func(d map[string]any) {
			d["act"].([]any)[1].(map[string]any)["title"] = map[string]any{"en": "Remote\x1b[2J code execution"}
		}, []string{"code execution"}, []string{"\x1b"}},
		{"row without id", func(d map[string]any) {
			delete(d["watch"].([]any)[0].(map[string]any), "id")
		}, []string{"High 8.1 for Acme"}, []string{"High 8.1 ·"}},
		// Strings that clean to nothing are not items: no empty label, fix or id.
		{"blank strings in lists", func(d map[string]any) {
			d["watch"].([]any)[0].(map[string]any)["labels"] = []any{" ", "Acme", "\x1b"}
			d["act"].([]any)[1].(map[string]any)["fixes"] = []any{"\x1b\x07", "2.0.5"}
			d["week"].([]any)[0].(map[string]any)["ids"] = []any{"  ", "CVE-2099-0002"}
		}, []string{"for Acme · alerted", "Safe version: 2.0.5", "3 findings: CVE-2099-0002 and 2 more"},
			[]string{"for , Acme", "Acme,", "/ 2.0.5", ":  ,", ", CVE-2099-0002"}},
		// A fix that cleans to nothing is no fix: «no fix» and «1 without a reported fix» never together.
		{"blank fix and unfixed", func(d map[string]any) {
			d["week"].([]any)[0].(map[string]any)["fix"] = " \x1b "
		}, []string{"No fixed version reported"}, []string{"without a reported fix", "Safe version: 1.4.0"}},
		{"unparseable dates", func(d map[string]any) {
			r := d["act"].([]any)[1].(map[string]any)
			r["kev_due"], r["notified"] = "soon", "yesterday"
			d["watch"].([]any)[0].(map[string]any)["notified"] = "n/a"
		}, []string{"possible in some stacks · data from the scan Safe", "for Acme check"}, []string{"CISA due", "alerted on", "—"}},
		{"stack without name", func(d map[string]any) {
			d["act"].([]any)[1].(map[string]any)["stacks"] = []any{
				map[string]any{"id": "st9", "uploaded": "2099-12-30T09:00:00+00:00"}, map[string]any{"name": " "}, "st-bad"}
			d["act"].([]any)[0].(map[string]any)["stacks"] = []any{"bad", map[string]any{}}
		}, []string{"In st9 (scan of Dec 30) and 4 more at"}, []string{"In (scan", "st9 (scan of Dec 30),", "st-bad"}},
		// An upload date that does not parse drops the parentheses, not the stack, and does not
		// shift the dates of the stacks after it.
		{"unparseable upload date", func(d map[string]any) {
			d["act"].([]any)[1].(map[string]any)["stacks"] = []any{
				map[string]any{"name": "web", "uploaded": "n/a"},
				map[string]any{"name": "api", "uploaded": "2099-12-28T09:00:00+00:00"}}
		}, []string{"In web, api (scan of Dec 28)"}, []string{"(scan of —)", "web (", "()"}},
		// Same criterion in «Your stacks»: the scan date is left out, the stack and its
		// components stay. The api map is shared with the rows, so their where lines drop it too.
		{"unparseable upload date in your stacks", func(d map[string]any) {
			d["stacks"].([]any)[1].(map[string]any)["uploaded"] = "n/a"
		}, []string{"st1 api · 0 components", "scan of Dec 30 ·"},
			[]string{"scan of —", "· ·", "api (scan"}},
		{"row without head", func(d map[string]any) {
			w := d["watch"].([]any)[0].(map[string]any)
			delete(w, "id")
			delete(w, "sev")
			w["title"] = "Auth bypass"
		}, []string{"you follow. Auth bypass for Acme · alerted"}, nil},
		{"same day", func(d map[string]any) {
			d["oldest_analysis"], d["newest_analysis"] = "2099-12-30T01:00:00+00:00", "2099-12-30T23:00:00+00:00"
		}, []string{"from the scan of Dec 30 (1 day ago)"}, []string{"oldest,"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := todayDoc()
			c.edit(d)
			hits := 0
			out, err := runToday(t, todayServer(t, d, &hits), true)
			if err != nil {
				t.Fatal(err)
			}
			f := flat(out)
			for _, w := range c.want {
				if !strings.Contains(f, w) {
					t.Errorf("missing %q in\n%s", w, out)
				}
			}
			for _, ln := range strings.Split(out, "\n") {
				if ln != "" && strings.TrimSpace(ln) == "" {
					t.Errorf("a line of only spaces in\n%q", out)
					break
				}
			}
			for _, n := range c.not {
				if strings.Contains(f, n) {
					t.Errorf("unexpected %q in\n%s", n, out)
				}
			}
		})
	}
}

// On a narrow terminal the long lines (flags, package info, stacks, the empty account's
// commands) wrap between their parts instead of running past the width.
func TestTodayNarrow(t *testing.T) {
	d := todayDoc()
	r := d["act"].([]any)[1].(map[string]any)
	r["why"] = []any{"kev", "rw", "epss", "noauth"}
	r["changed"] = []any{"kev", "sev"}
	empty := map[string]any{"generated": "2099-12-31T14:05:00+00:00", "stacks": []any{}, "watch": []any{},
		"watch_count": 0, "failed": []any{}, "counts": map[string]any{}, "act": []any{}, "week": []any{}}
	for _, lang := range []string{"en", "es"} {
		for name, doc := range map[string]map[string]any{"panel": d, "empty": empty} {
			hits := 0
			out, err := runTodayWidth(t, todayServer(t, doc, &hits), true, 60, "--lang", lang)
			if err != nil {
				t.Fatal(err)
			}
			for _, ln := range strings.Split(out, "\n") {
				if strings.Contains(ln, "http") {
					continue // a URL doesn't break
				}
				if n := visibleLen(ln); n > 60 {
					t.Errorf("%s/%s: line of %d columns:\n%s", lang, name, n, ln)
				}
			}
		}
	}
	// Lines break between flags, never inside one; a broken line ends in the separator.
	hits := 0
	out, _ := runTodayWidth(t, todayServer(t, d, &hits), true, 60)
	for _, flag := range []string{"No authentication", "added to KEV after the scan", "severity went up after the scan"} {
		if !strings.Contains(out, flag) {
			t.Errorf("flag %q split across lines:\n%s", flag, out)
		}
	}
	if !strings.Contains(out, "KEV · Critical 9.8 · Ransomware · High EPSS ·\n    No authentication") {
		t.Errorf("flags line does not break at a separator:\n%s", out)
	}
}

// packLine never goes past w, counting the " ·" a broken line ends with, and skips parts that
// take no column (a Bold of an empty id is only color codes).
func TestPackLine(t *testing.T) {
	bold := func(s string) string { return "\x1b[1m" + s + "\x1b[0m" }
	cases := []struct {
		name  string
		parts []string
		w     int
		want  string
	}{
		// "  aaaa · bbbb" is exactly 13: without the trailing separator in the count, "bbbb"
		// stays and the break writes " ·" at columns 14-15.
		{"separator at the edge", []string{"aaaa", "bbbb", "cccc"}, 13, "  aaaa ·\n    bbbb ·\n    cccc"},
		{"last part fills the line", []string{"aaaa", "bbbb"}, 13, "  aaaa · bbbb"},
		{"color-only part", []string{"High", bold(""), "x"}, 40, "  High · x"},
		{"empty part", []string{"", "a", ""}, 40, "  a"},
		// After a break, a part of 15-16 columns leaves no room at w=20 for the " ·" of the
		// next break (4 of cont + 15 + 2 = 21): that line must break without it.
		{"full line after a break", []string{"aa", strings.Repeat("p", 15), "c"}, 20, "  aa ·\n    " + strings.Repeat("p", 15) + "\n    c"},
		{"full line after a break, edge", []string{"aa", strings.Repeat("p", 16), "c"}, 20, "  aa ·\n    " + strings.Repeat("p", 16) + "\n    c"},
		{"one column left for the separator", []string{"aa", strings.Repeat("p", 14), "c"}, 20, "  aa ·\n    " + strings.Repeat("p", 14) + " ·\n    c"},
	}
	for _, c := range cases {
		got := packLine(c.parts, " · ", c.w, "  ", "    ")
		if got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
		for _, ln := range strings.Split(got, "\n") {
			if n := visibleLen(ln); n > c.w {
				t.Errorf("%s: line of %d columns > %d: %q", c.name, n, c.w, ln)
			}
		}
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

// The empty-account text stands in for the panel only when the panel would render nothing: any
// one section with something in it (even with `stacks` empty) keeps the onboarding text out.
func TestTodayEmptyGuardSeesEverySection(t *testing.T) {
	full := todayDoc()
	only := map[string]func(d map[string]any){
		"act":         func(d map[string]any) { d["act"] = full["act"] },
		"week":        func(d map[string]any) { d["week"] = full["week"] },
		"watch":       func(d map[string]any) { d["watch"] = full["watch"] },
		"watch_count": func(d map[string]any) { d["watch_count"] = 3 },
		"failed":      func(d map[string]any) { d["failed"] = []any{map[string]any{"name": "billing"}} },
		"act_more":    func(d map[string]any) { d["act_more"] = 4 },
		"week_more":   func(d map[string]any) { d["week_more"] = 2 },
		"watch_more":  func(d map[string]any) { d["watch_more"] = 2 },
		"rest":        func(d map[string]any) { d["counts"] = map[string]any{"rest": map[string]any{"low": 1}} },
		"rest_possible": func(d map[string]any) {
			d["counts"] = map[string]any{"rest": map[string]any{"possible": 1}}
		},
		// The figures line prints counts.kev/changed/week even with every list empty.
		"counts_kev":     func(d map[string]any) { d["counts"] = map[string]any{"kev": 1} },
		"counts_changed": func(d map[string]any) { d["counts"] = map[string]any{"changed": 2} },
		"counts_week":    func(d map[string]any) { d["counts"] = map[string]any{"week": 3} },
	}
	for name, edit := range only {
		t.Run(name, func(t *testing.T) {
			d := map[string]any{"generated": "2099-12-31T14:05:00+00:00", "stacks": []any{}, "watch": []any{},
				"watch_count": 0, "failed": []any{}, "counts": map[string]any{}, "act": []any{}, "week": []any{}, "watch_days": 7}
			edit(d)
			hits := 0
			out, err := runToday(t, todayServer(t, d, &hits), true)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(flat(out), "no stacks and follows nothing") {
				t.Errorf("only %s: shown as an empty account:\n%s", name, out)
			}
		})
	}
}

// The «Act today» figure, its section's header and what the section lists are one number: the
// rows printed plus the "N more", whatever counts.act says. Nothing urgent is claimed only when
// that number is 0. Each case disagrees with counts.act on purpose (the first one is the old
// «Act today (2)» over «Nothing urgent today»), so going back to counts for either fails here.
func TestTodayCountsMatchTheList(t *testing.T) {
	figRe, headRe := regexp.MustCompile(`Act today (\d+) ·`), regexp.MustCompile(`Act today \((\d+)\)`)
	wFigRe := regexp.MustCompile(`Watchlist alerts \((\d+)\)`)
	cases := []struct {
		name          string
		edit          func(d map[string]any)
		listed, watch int
	}{
		{"counts say 2, list empty", func(d map[string]any) { d["act"], d["act_more"] = []any{}, 0 }, 0, 1},
		{"counts say 0, two rows", func(d map[string]any) { d["counts"].(map[string]any)["act"], d["act_more"] = 0, 0 }, 2, 1},
		{"only the N more", func(d map[string]any) { d["act"] = []any{} }, 4, 1},
		{"malformed rows are not listed", func(d map[string]any) {
			d["act"], d["act_more"] = []any{"CVE-2099-9999", 42}, 0
			d["watch"] = append(d["watch"].([]any), "x")
			d["counts"].(map[string]any)["watch"] = 5
		}, 0, 1},
		{"watch more", func(d map[string]any) { d["watch"], d["watch_more"] = []any{}, 3 }, 6, 3},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := todayDoc()
			c.edit(d)
			hits := 0
			out, err := runToday(t, todayServer(t, d, &hits), true)
			if err != nil {
				t.Fatal(err)
			}
			f := flat(out)
			want := strconv.Itoa(c.listed)
			fig, head := figRe.FindStringSubmatch(f), headRe.FindStringSubmatch(f)
			if fig == nil || head == nil || fig[1] != want || head[1] != want {
				t.Errorf("figure %v and header %v, want both %s:\n%s", fig, head, want, out)
			}
			if none := strings.Contains(f, "Nothing urgent today"); none != (c.listed == 0) {
				t.Errorf("«Nothing urgent today» shown=%v with %d listed:\n%s", none, c.listed, out)
			}
			if w := wFigRe.FindStringSubmatch(f); w == nil || w[1] != strconv.Itoa(c.watch) {
				t.Errorf("watchlist header %v, want %d:\n%s", w, c.watch, out)
			}
		})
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
	// Finding titles (advisories, AI) travel under "untrusted", never at the top of a row.
	act := got["act"].([]any)[1].(map[string]any)
	if _, ok := act["title"]; ok {
		t.Errorf("act row keeps a bare title: %v", act)
	}
	if un, _ := act["untrusted"].(map[string]any); un == nil || un["title"].(map[string]any)["en"] != "Remote code execution in acme-lib" {
		t.Errorf("act title not under untrusted: %v", act)
	}
	if _, ok := got["act"].([]any)[0].(map[string]any)["untrusted"]; ok {
		t.Errorf("a row without title gets an untrusted envelope")
	}
}

// untrustedToday covers the three places a finding title can come: act, watch (even null) and
// the top finding of a week row.
func TestUntrustedToday(t *testing.T) {
	d := todayDoc()
	// The server's own envelope is kept, and the title goes inside it.
	d["act"].([]any)[1].(map[string]any)["untrusted"] = map[string]any{"note": "x"}
	d["watch"].([]any)[0].(map[string]any)["title"] = nil
	d["week"].([]any)[0].(map[string]any)["top"] = map[string]any{"id": "CVE-2099-0002", "title": "Bad\x1b[2J"}
	untrustedToday(d)
	watch := d["watch"].([]any)[0].(map[string]any)
	if _, ok := watch["title"]; ok || watch["untrusted"].(map[string]any)["title"] != nil {
		t.Errorf("watch row: %v", watch)
	}
	act := d["act"].([]any)[1].(map[string]any)["untrusted"].(map[string]any)
	if act["note"] != "x" || act["title"] == nil {
		t.Errorf("act envelope: %v", act)
	}
	if _, ok := d["act"].([]any)[0].(map[string]any)["untrusted"]; ok {
		t.Errorf("a row without title got an envelope")
	}
	top := d["week"].([]any)[0].(map[string]any)["top"].(map[string]any)
	if _, ok := top["title"]; ok || top["untrusted"].(map[string]any)["title"] != "Bad\x1b[2J" || top["id"] != "CVE-2099-0002" {
		t.Errorf("week top: %v", top)
	}
}

var updateToday = flag.Bool("update", false, "rewrite testdata/today.golden.json")

// jsonPath reads the JSONPath subset the README uses for `vulnfox today --json`: $ followed by
// .key steps, where key[*] walks every element of an array. Like JSONPath, an element without
// the key yields nothing (act rows without a title have no untrusted); a key that is there with
// the wrong type fails the test.
func jsonPath(t *testing.T, v any, path string) []any {
	t.Helper()
	cur := []any{v}
	for _, step := range strings.Split(strings.TrimPrefix(path, "$."), ".") {
		key, all := strings.CutSuffix(step, "[*]")
		var next []any
		for _, c := range cur {
			m, ok := c.(map[string]any)
			if !ok {
				t.Fatalf("%s: %q is not under an object (%T)", path, key, c)
			}
			x, ok := m[key]
			if !ok {
				continue
			}
			if !all {
				next = append(next, x)
				continue
			}
			arr, ok := x.([]any)
			if !ok {
				t.Fatalf("%s: %q is not an array (%T)", path, key, x)
			}
			next = append(next, arr...)
		}
		cur = next
	}
	return cur
}

// TestTodayJSONGolden pins the contract the README documents in «### Today»: the JSONPath routes
// of the finding titles, no bare title left next to them, the rest of the answer as the server
// sent it (testdata/today.golden.json; regenerate with `go test ./internal/cli -run
// TestTodayJSONGolden -update` and review the diff), and, when a stack did not load, the partial
// warning written before the body (on stderr, so stdout parses as JSON).
func TestTodayJSONGolden(t *testing.T) {
	d := todayDoc()
	d["failed"] = []any{map[string]any{"id": "st3", "name": "billing"}}
	d["watch"].([]any)[0].(map[string]any)["title"] = map[string]any{"en": "Auth bypass in acme-router", "es": "Salteo de autenticación en acme-router"}
	d["week"].([]any)[0].(map[string]any)["top"] = map[string]any{"id": "CVE-2099-0002", "known": true, "sev": "critical",
		"cvss": 9.1, "why": []any{"critical"}, "title": map[string]any{"en": "Path traversal in widget", "es": "Path traversal en widget"}}
	hits := 0
	base := todayServer(t, d, &hits)

	// stdout and stderr into one buffer, in the order they are written.
	var both, stdout bytes.Buffer
	e := map[string]string{"XDG_CONFIG_HOME": t.TempDir(), "VULNFOX_API": base, "LANG": "en_US.UTF-8", "VULNFOX_KEY": testKey}
	root := NewRoot(Env{Stdin: strings.NewReader(""), Stdout: io.MultiWriter(&both, &stdout), Stderr: &both,
		Getenv: func(k string) string { return e[k] }})
	root.SetArgs([]string{"today", "--json"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	if hits != 1 {
		t.Fatalf("want one GET /v1/today, got %d requests", hits)
	}
	warn := "Partial results: we couldn't load the findings of billing."
	if w, body := strings.Index(both.String(), warn), strings.Index(both.String(), "{"); w < 0 || w > body {
		t.Errorf("the partial warning must come before the body:\n%s", both.String())
	}
	if strings.Contains(stdout.String(), "Partial results") {
		t.Errorf("the warning leaked into stdout:\n%s", stdout.String())
	}

	var got map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, stdout.String())
	}
	for path, want := range map[string][]string{
		"$.act[*].untrusted.title":      {"Remote code execution in acme-lib"}, // act[0] (malicious) has no title
		"$.watch[*].untrusted.title":    {"Auth bypass in acme-router"},
		"$.week[*].top.untrusted.title": {"Path traversal in widget"},
	} {
		var en []string
		for _, title := range jsonPath(t, got, path) {
			en = append(en, title.(map[string]any)["en"].(string))
		}
		if strings.Join(en, "|") != strings.Join(want, "|") {
			t.Errorf("%s: got %q, want %q", path, en, want)
		}
		// Where the title used to be, nothing is left.
		if bare := jsonPath(t, got, strings.TrimSuffix(path, ".untrusted.title")+".title"); len(bare) > 0 {
			t.Errorf("%s: bare titles left: %v", path, bare)
		}
	}
	if got["failed"].([]any)[0].(map[string]any)["name"] != "billing" {
		t.Errorf("failed is not in the body: %v", got["failed"])
	}

	gp := filepath.Join("testdata", "today.golden.json")
	if *updateToday {
		if err := os.WriteFile(gp, stdout.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(gp)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(stdout.Bytes(), want) {
		t.Errorf("--json differs from %s:\n got %s\nwant %s", gp, stdout.String(), want)
	}
}

// restLabel's three branches, through the real ui.T rather than inside internal/ui: its own
// td.rest_<key> in l; no text in l but one in English, so T's fallback prints the English one;
// and no td.rest_<key> anywhere, so the lowercase SevLabel. internal/cli cannot reach ui's texts
// to blank one (and ui exports no test hook on purpose), so the middle branch uses a language
// with no texts at all: the same fallback a text blank in l takes, which TestBlankTranslation-
// FallsBackToEnglish covers inside internal/ui.
func TestRestLabel(t *testing.T) {
	const noTexts = "xx"
	for _, l := range ui.Langs() {
		if l == noTexts {
			t.Fatalf("%q is a real language now; pick another one without texts", noTexts)
		}
	}
	for _, c := range []struct{ name, l, k, want string }{
		{"own text in es", "es", "unknown", "sin gravedad conocida"},
		{"own text in en", "en", "unknown", "with unknown severity"},
		{"no text in l, English fallback", noTexts, "unknown", "with unknown severity"},
		{"no td.rest_ anywhere, es", "es", "medium", "media"},
		{"no td.rest_ anywhere, en", "en", "low", "low"},
		{"no td.rest_ anywhere, no texts in l", noTexts, "medium", "medium"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := restLabel(c.l, c.k); got != c.want {
				t.Errorf("restLabel(%q, %q) = %q, want %q", c.l, c.k, got, c.want)
			}
		})
	}
}

// Every key of the three count slices prints a real label in every language: ui.T returns the
// raw key when a text is missing (a new figure without td.fig_<key> would print «td.fig_new 3»),
// and SevLabel turns a key it does not know into «unknown». todayRestGuardOnly is not printed,
// so it needs no label; moving a key from it to todayRestShown makes this test ask for one.
// The two rest slices are disjoint: a key in both would be printed and also read as guard-only.
func TestTodayKeyListsHaveLabels(t *testing.T) {
	langs := ui.Langs()
	if len(langs) < 2 {
		t.Fatalf("languages: %v", langs)
	}
	for _, l := range langs {
		for _, k := range todayFigures {
			if !ui.Has(l, "td.fig_"+k) {
				t.Errorf("%s: figure %q has no td.fig_%s", l, k, k)
			}
		}
		for _, k := range todayRestShown {
			if ui.Has(l, "td.rest_"+k) {
				continue
			}
			if s := ui.SevLabel(l, k); s == ui.T(l, "unknown") || s == ui.SevNone {
				t.Errorf("%s: rest key %q has no td.rest_%s and SevLabel falls back to %q", l, k, k, s)
			}
		}
	}
	shown := map[string]bool{}
	for _, k := range todayRestShown {
		shown[k] = true
	}
	for _, k := range todayRestGuardOnly {
		if shown[k] {
			t.Errorf("%q is in both todayRestShown and todayRestGuardOnly", k)
		}
	}
}
