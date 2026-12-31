//go:build staging

// Live parity against a VulnFox deployment (staging), not part of `go test ./...`:
//
//	VULNFOX_SITE=https://<staging> VULNFOX_KEY=$(cat <key file>) go test -tags staging -run Staging ./internal/cli/
//
// Each command of a site header (testdata/cli-espejo.json) runs through /v1 with the key and its
// --json is compared with what the page shows: the HTML (home, trending, incidents, news) or the
// page's own data route (/_site/v1/cves for /cves/ and /kev/). Pages are cached a few minutes
// at the edge and rebuilt every few minutes, so a mismatch is retried before failing.
package cli

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

func stagingEnv(t *testing.T) (site, key string) {
	site, key = strings.TrimRight(os.Getenv("VULNFOX_SITE"), "/"), os.Getenv("VULNFOX_KEY")
	if site == "" || key == "" {
		t.Skip("VULNFOX_SITE and VULNFOX_KEY are needed")
	}
	return site, key
}

func fetch(t *testing.T, url string) string {
	t.Helper()
	res, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	if res.StatusCode != 200 {
		t.Fatalf("%s: HTTP %d", url, res.StatusCode)
	}
	return string(b)
}

// cliJSON runs a command against the deployment's /v1 with the key and decodes --json.
func cliJSON(t *testing.T, site, key string, args ...string) map[string]any {
	t.Helper()
	var out, errb strings.Builder
	e := map[string]string{"XDG_CONFIG_HOME": t.TempDir(), "VULNFOX_API": site + "/v1", "VULNFOX_KEY": key, "LANG": "en_US.UTF-8"}
	root := NewRoot(Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb, Getenv: func(k string) string { return e[k] }})
	root.SetArgs(append(args, "--json"))
	if err := root.Execute(); err != nil {
		t.Fatalf("vulnfox %s: %v %s", strings.Join(args, " "), err, errb.String())
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(out.String()), &m); err != nil {
		t.Fatalf("vulnfox %s: %v", strings.Join(args, " "), err)
	}
	return m
}

func itemIDs(m map[string]any, field string) []string {
	var out []string
	for _, it := range list(m, "items") {
		r, _ := it.(map[string]any)
		v := str(r, field)
		if field == "url" {
			v = str(obj(r, "untrusted"), "url")
		}
		out = append(out, v)
	}
	return out
}

// box is the HTML from the element with this id to the end of its section.
func box(t *testing.T, html, id string) string {
	t.Helper()
	i := strings.Index(html, `id="`+id+`"`)
	if i < 0 {
		t.Fatalf("no %s in the page", id)
	}
	end := "</section>"
	if strings.HasPrefix(id, "trend-") {
		end = "</ol>"
	}
	j := strings.Index(html[i:], end)
	return html[i : i+j]
}

func uniq(all []string) []string {
	var out []string
	for _, s := range all {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

var (
	cveIDRe     = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)
	incidentRe2 = regexp.MustCompile(`href="/es/incident/([0-9a-z-]+)/"`)
	rowCIDRe    = regexp.MustCompile(`<span class="cid">(CVE-\d{4}-\d{4,})</span>`)
	glanceRe    = regexp.MustCompile(`<a href="/es/[^"]*">(\d+)</a>`)
)

// eventually retries f a few times: the edge cache and the rebuilds move the pages.
func eventually(t *testing.T, name string, f func() (bool, string)) {
	t.Helper()
	var why string
	for i := 0; i < 4; i++ {
		ok, w := f()
		if ok {
			return
		}
		why = w
		time.Sleep(20 * time.Second)
	}
	t.Errorf("%s: %s", name, why)
}

func TestStagingParity(t *testing.T) {
	site, key := stagingEnv(t)
	spec := loadEspejo(t)
	headers := map[string]bool{}
	for _, h := range spec {
		headers[h.Header] = true
	}

	t.Run("home", func(t *testing.T) {
		eventually(t, "patch first / status", func() (bool, string) {
			home := fetch(t, site+"/es/")
			pf := uniq(cveIDRe.FindAllString(box(t, home, "pf-h"), -1))
			urgent := itemIDs(cliJSON(t, site, key, "cve", "--list", "--urgent", "-n", "3"), "id")
			if !slices.Equal(pf, urgent) {
				return false, "patch-first box " + strings.Join(pf, ",") + " vs cve --list --urgent " + strings.Join(urgent, ",")
			}
			nums := glanceRe.FindAllStringSubmatch(box(t, home, "gl-h"), -1)
			fig := obj(cliJSON(t, site, key, "status"), "figures")
			kev, _ := num(fig, "kev_30")
			crit, _ := num(fig, "critical_7")
			if len(nums) != 2 || nums[0][1] != itoa(kev) || nums[1][1] != itoa(crit) {
				return false, "glance vs status figures"
			}
			return true, ""
		})
	})
	t.Run("trending", func(t *testing.T) {
		for _, w := range []string{"24h", "7d", "30d"} {
			path := "/es/trending/"
			if w != "24h" {
				path += w + "/"
			}
			eventually(t, "trending "+w, func() (bool, string) {
				page := fetch(t, site+path)
				if !strings.Contains(page, "$ vulnfox social --list --hot --window "+w) {
					return false, "header"
				}
				// Each row's own id (<span class="cid">), not the CVEs quoted in the posts.
				var shown []string
				for _, m := range rowCIDRe.FindAllStringSubmatch(box(t, page, "trend-list"), -1) {
					shown = append(shown, m[1])
				}
				got := itemIDs(cliJSON(t, site, key, "social", "--list", "--hot", "--window", w, "-n", "500"), "id")
				if len(got) == 0 || !slices.Equal(shown, got) {
					return false, "page " + strings.Join(shown, ",") + " vs cli " + strings.Join(got, ",")
				}
				return true, ""
			})
		}
	})
	t.Run("incidents", func(t *testing.T) {
		eventually(t, "incidents", func() (bool, string) {
			page := fetch(t, site+"/es/incidents/")
			var shown []string
			for _, m := range incidentRe2.FindAllStringSubmatch(page, -1) {
				shown = append(shown, m[1])
			}
			shown = uniq(shown)
			got := itemIDs(cliJSON(t, site, key, "incident", "--list", "--hot", "-n", "500"), "id")
			if len(got) == 0 || !slices.Equal(shown, got) {
				return false, "page " + strings.Join(shown, ",") + "\ncli  " + strings.Join(got, ",")
			}
			return true, ""
		})
		if !headers["$ vulnfox incident {id}"] {
			t.Error("spec lost the incident page")
		}
	})
	t.Run("news", func(t *testing.T) {
		eventually(t, "news", func() (bool, string) {
			page := fetch(t, site+"/es/news/")
			got := itemIDs(cliJSON(t, site, key, "news", "--list", "-n", "30"), "url")
			for _, u := range got {
				if !strings.Contains(page, `href="`+strings.ReplaceAll(u, "&", "&amp;")+`"`) {
					return false, "cli url not on the page: " + u
				}
			}
			return len(got) > 0, "no news"
		})
	})
	t.Run("cve lists", func(t *testing.T) {
		for _, c := range []struct {
			args  []string
			query string
		}{
			{[]string{"cve", "--list", "--kev"}, "flags=kev"},
			{[]string{"cve", "--list", "--sort", "score"}, ""},
			{[]string{"cve", "--list", "--kev", "--ransomware", "--sort", "date"}, "flags=kev,rw&sort=date"},
			{[]string{"cve", "--list", "--vendor", "microsoft", "--severity", "critical"}, "vendor=microsoft&sev=critical"},
		} {
			eventually(t, strings.Join(c.args, " "), func() (bool, string) {
				var page map[string]any
				if err := json.Unmarshal([]byte(fetch(t, site+"/_site/v1/cves?limit=50&"+c.query)), &page); err != nil {
					return false, err.Error()
				}
				got := cliJSON(t, site, key, c.args...)
				a, b := itemIDs(page, "id"), itemIDs(got, "id")
				t1, _ := num(page, "total")
				t2, _ := num(got, "total")
				if len(a) == 0 || !slices.Equal(a, b) || t1 != t2 {
					return false, "page " + strings.Join(a, ",") + "\ncli  " + strings.Join(b, ",")
				}
				return true, ""
			})
		}
	})
	t.Run("cve page", func(t *testing.T) {
		id := itemIDs(cliJSON(t, site, key, "cve", "--list", "--kev", "-n", "1"), "id")[0]
		page := fetch(t, site+"/es/cve/"+id+"/")
		got := cliJSON(t, site, key, "cve", id)
		if !strings.Contains(page, "$ vulnfox cve "+id+"<") || str(got, "id") != id {
			t.Errorf("cve %s: header or id differ", id)
		}
	})
}

func itoa(f float64) string { return strings.TrimSuffix(strings.TrimRight(jsonNum(f), "0"), ".") }

func jsonNum(f float64) string { b, _ := json.Marshal(f); return string(b) }
