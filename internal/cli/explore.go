package cli

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/vulnfox-ai/cli/internal/api"
	"github.com/vulnfox-ai/cli/internal/ui"
)

// The site's CVE list (/{lang}/cves/ and /kev/), from /v1/cves: the server filters, orders and
// pages exactly like the page's /_site/v1/cves, so the rows and their order are the page's.

var (
	monthRe        = regexp.MustCompile(`^\d{4}-\d{2}$`)
	listSeverities = []string{"critical", "high", "medium", "low", "none", "unknown"}
	listSorts      = []string{"score", "date", "cvss"}
)

// maxExplore bounds --limit: the list is live (a cursor is valid for one day and one set of
// filters), it is for reading what the page shows, not for exporting the base.
const maxExplore = 500

// exploreQuery turns the flags into the query of /v1/cves (the page's form fields).
func (o *cveListOpts) exploreQuery() (url.Values, error) {
	q := url.Values{}
	set := func(k, v string) {
		if v = strings.TrimSpace(v); v != "" {
			q.Set(k, v)
		}
	}
	set("q", o.text)
	set("vendor", o.vendor)
	if m := strings.TrimSpace(o.month); m != "" {
		if !monthRe.MatchString(m) {
			return nil, fmt.Errorf("--month %q: use YYYY-MM", o.month)
		}
		q.Set("month", m)
	}
	if o.changed("severity") {
		if len(o.severity) != 1 {
			return nil, fmt.Errorf("--severity: the CVE list filters by one severity (%s)", strings.Join(listSeverities, ", "))
		}
		s := strings.ToLower(strings.TrimSpace(o.severity[0]))
		if !slices.Contains(listSeverities, s) {
			return nil, fmt.Errorf("--severity %q: use one of %s", o.severity[0], strings.Join(listSeverities, ", "))
		}
		q.Set("sev", s)
	}
	set("cat", strings.ToLower(o.category))
	set("platform", strings.ToLower(o.platform))
	s := strings.ToLower(strings.TrimSpace(o.sortBy))
	if !slices.Contains(listSorts, s) {
		return nil, fmt.Errorf("--sort %q: use score, date or cvss", o.sortBy)
	}
	if s != "score" {
		q.Set("sort", s) // the page leaves the default out too
	}
	var flags []string
	if o.kev {
		flags = append(flags, "kev")
	}
	if o.ransomware {
		flags = append(flags, "rw")
	}
	if len(flags) > 0 {
		q.Set("flags", strings.Join(flags, ","))
	}
	return q, nil
}

func (a *app) exploreCVEs(o cveListOpts) error {
	q, err := o.exploreQuery()
	if err != nil {
		return err
	}
	want := o.limit(50)
	if want > maxExplore {
		return fmt.Errorf("--limit %d: the CVE list shows at most %d rows (narrow it with filters)", want, maxExplore)
	}
	items, total, err := a.explorePages(q, want)
	if err != nil {
		return a.explain(err)
	}
	if a.json {
		filters := map[string]string{}
		for k := range q {
			filters[k] = q.Get(k)
		}
		return a.raw(map[string]any{"view": "list", "filters": filters, "total": total, "items": items})
	}
	l := a.lang
	if len(items) == 0 {
		a.printf("%s\n", ui.T(l, "cl.empty_list"))
		return nil
	}
	t := ui.Table{Header: []string{ui.T(l, "col.id"), ui.T(l, "col.sev"), ui.T(l, "col.cvss"),
		ui.T(l, "col.kev"), ui.T(l, "cl.col.date"), ui.T(l, "col.title")}}
	for _, it := range items {
		sev := str(it, "sev")
		kev := str(it, "kev")
		if truthy(it["rw"]) {
			kev += " [ransomware]"
		}
		date := str(it, "published")
		if date == "" {
			date = str(it, "kev")
		}
		t.Add(ui.Cell{Text: str(it, "id"), Sev: sev}, ui.Cell{Text: ui.SevLabel(l, sev), Sev: sev},
			ui.C(cvssOrBlank(it)), ui.Cell{Text: strings.TrimSpace(kev), Sev: "kev"}, ui.C(trimDate(date)),
			ui.C(cveRowTitle(it, l)))
	}
	t.Render(a.out(), a.painter(), a.env.Width)
	if total > len(items) {
		fmt.Fprintf(a.env.Stderr, ui.T(l, "cl.shown")+"\n", len(items), total)
	}
	return nil
}

// explorePages reads the first `want` rows of the list, following next_cursor like the page's
// "show more". A repeated id (a row that moved between pages) is dropped, like the page does.
func (a *app) explorePages(q url.Values, want int) ([]map[string]any, int, error) {
	items, seen, total := []map[string]any{}, map[string]bool{}, 0
	for len(items) < want {
		q.Set("limit", strconv.Itoa(min(api.PageSize, want-len(items))))
		var page struct {
			Total      int              `json:"total"`
			Items      []map[string]any `json:"items"`
			NextCursor *string          `json:"next_cursor"`
		}
		if err := a.client().Get(ctx(), "/cves", q, &page); err != nil {
			return nil, 0, err
		}
		if total == 0 {
			total = page.Total
		}
		for _, it := range page.Items {
			if id := str(it, "id"); !seen[id] && len(items) < want {
				seen[id] = true
				items = append(items, it)
			}
		}
		if page.NextCursor == nil || *page.NextCursor == "" || len(page.Items) == 0 {
			break
		}
		q.Set("cursor", *page.NextCursor)
	}
	q.Del("limit")
	q.Del("cursor")
	return items, max(total, len(items)), nil
}
