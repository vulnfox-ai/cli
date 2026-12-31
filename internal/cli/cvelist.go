package cli

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/vulnfox-ai/cli/internal/ui"
)

// cveListOpts are the flags of `vulnfox cve` that turn it into a list, like the CVE sections of
// the site: --urgent is the home's "patch first" box, --new its recent critical and high CVEs,
// --kev the KEV page.
type cveListOpts struct {
	list, urgent, recent, kev, search bool
	ransomware                        bool
	severity                          []string
	days, n, maxPages                 int
	vendor, text, month, sortBy       string
	category, platform                string
	changed                           func(string) bool
}

// explorerFlags are the filters of the site's CVE list (/cves/ and /kev/): any of them turns
// `cve --list` into that list, read from /v1/cves (same rows and order as the page).
var explorerFlags = []string{"text", "month", "category", "platform", "ransomware", "sort"}

func (o *cveListOpts) flags(c *cobra.Command) {
	f := c.Flags()
	f.BoolVar(&o.list, "list", false, "list CVEs (--urgent by default)")
	f.BoolVar(&o.urgent, "urgent", false, "what to patch first: the site home's ranking (KEV of the last 30 days, critical and high of the last 14)")
	f.BoolVar(&o.recent, "new", false, "critical and high CVEs published in the last 14 days, hottest first")
	f.BoolVar(&o.kev, "kev", false, "the site's KEV page: exploited CVEs, by priority like the page (with --days: the KEV catalog by date, like vulnfox kev)")
	f.BoolVar(&o.search, "search", false, "search CVEs only: the arguments are the words")
	f.StringSliceVar(&o.severity, "severity", []string{"critical", "high"}, "with --new: critical, high or both; in the CVE list: one of critical, high, medium, low, none, unknown")
	f.IntVar(&o.days, "days", 7, "with --kev: the KEV catalog by date, added in the last N days")
	f.StringVar(&o.vendor, "vendor", "", "only this vendor (slug or name, e.g. fortinet)")
	f.IntVar(&o.maxPages, "max-pages", defaultMaxPages, "with --kev --days: stop after N pages of 100 rows (warns if cut)")
	f.StringVar(&o.text, "text", "", "CVE list: words that must all appear (or an exact CVE ID)")
	f.StringVar(&o.month, "month", "", "CVE list: published in this month (YYYY-MM); default: the last two months")
	f.StringVar(&o.category, "category", "", "CVE list: os, network, web, server, browser, firmware or app")
	f.StringVar(&o.platform, "platform", "", "CVE list: windows, linux, apple, multi, appliance or bmc")
	f.BoolVar(&o.ransomware, "ransomware", false, "CVE list: only KEV entries used in ransomware")
	f.StringVar(&o.sortBy, "sort", "score", "CVE list order: score (priority, like the site), date or cvss")
	f.IntVarP(&o.n, "limit", "n", 0, "max rows (default: all for --urgent and --new, 50 for the CVE list and --kev, 10 for --search)")
	c.MarkFlagsMutuallyExclusive("urgent", "new", "kev", "search")
	c.MarkFlagsMutuallyExclusive("list", "search")
	o.changed = f.Changed
}

func (o *cveListOpts) listing() bool {
	return o.list || o.urgent || o.recent || o.kev || o.explorer()
}

// explorer is the site's CVE list (/cves/, /kev/): --kev without --days, or any of its filters
// (--vendor and --severity too, unless they belong to --kev --days or --new).
func (o *cveListOpts) explorer() bool {
	if o.urgent || o.recent {
		return false
	}
	if o.kev {
		return !o.legacyKEV()
	}
	for _, fl := range append([]string{"vendor", "severity"}, explorerFlags...) {
		if o.changed(fl) {
			return true
		}
	}
	return false
}

// legacyKEV is `cve --list --kev --days N` (or --max-pages): the KEV catalog by date, exactly
// `vulnfox kev`, as before v0.6.
func (o *cveListOpts) legacyKEV() bool {
	return o.kev && (o.changed("days") || o.changed("max-pages"))
}

// check rejects a --limit or --max-pages below 1 before any request (0 means "the default" only
// when the flag is not given).
func (o *cveListOpts) check() error {
	if o.changed("limit") && o.n < 1 {
		return fmt.Errorf("--limit must be 1 or more, not %d", o.n)
	}
	if o.maxPages < 1 {
		return fmt.Errorf("--max-pages must be 1 or more, not %d", o.maxPages)
	}
	return nil
}

// limit is --limit, or def when it was not given.
func (o *cveListOpts) limit(def int) int {
	if o.n > 0 {
		return o.n
	}
	return def
}

// newSeverities are the only ones in the site's recent list (build.home_data keeps critical and
// high): asking for others would always print nothing, so it is an error instead.
var newSeverities = []string{"critical", "high"}

func (a *app) listCVEs(o cveListOpts) error {
	for _, fl := range []string{"days", "max-pages"} {
		if o.changed(fl) && !o.kev {
			return fmt.Errorf("--%s only works with --kev", fl)
		}
	}
	if o.urgent || o.recent {
		for _, fl := range append([]string{"vendor"}, explorerFlags...) {
			if o.changed(fl) {
				return fmt.Errorf("--%s is a filter of the CVE list, not of --urgent or --new", fl)
			}
		}
		if o.changed("severity") && !o.recent {
			return errors.New("--severity does not filter --urgent")
		}
	}
	if o.legacyKEV() {
		for _, fl := range explorerFlags {
			if o.changed(fl) {
				return fmt.Errorf("--%s does not work with --days (the KEV catalog by date)", fl)
			}
		}
		if o.changed("severity") {
			return errors.New("--severity does not work with --days (the KEV catalog by date)")
		}
		return a.listKEV(o.days, o.limit(50), o.maxPages, o.vendor)
	}
	if o.explorer() {
		return a.exploreCVEs(o)
	}
	var sev []string
	for _, s := range o.severity {
		s = strings.ToLower(strings.TrimSpace(s))
		if !slices.Contains(newSeverities, s) {
			return fmt.Errorf(ui.T(a.lang, "cl.bad_sev"), s)
		}
		sev = append(sev, s)
	}
	view, field := "urgent", "ticker"
	if o.recent {
		view, field = "new", "recent"
	}
	var latest map[string]any
	if err := a.client().Get(ctx(), "/latest", nil, &latest); err != nil {
		return a.explain(err)
	}
	items := []map[string]any{}
	for _, it := range list(latest, field) {
		m, ok := it.(map[string]any)
		if !ok || (o.recent && !slices.Contains(sev, str(m, "sev"))) {
			continue
		}
		items = append(items, m)
	}
	total := len(items)
	if n := o.limit(0); n > 0 && len(items) > n {
		items = items[:n]
	}
	if a.json {
		return a.raw(map[string]any{"view": view, "date": str(latest, "date"), "total": total, "items": items})
	}
	if len(items) == 0 {
		a.printf("%s\n", ui.T(a.lang, "cl.empty_"+view))
		return nil
	}
	l := a.lang
	var t ui.Table
	if o.recent {
		t.Header = []string{ui.T(l, "cl.col.published"), ui.T(l, "col.id"), ui.T(l, "col.sev"),
			ui.T(l, "col.cvss"), ui.T(l, "col.kev"), ui.T(l, "col.title")}
	} else {
		t.Header = []string{ui.T(l, "col.id"), ui.T(l, "col.cvss"), ui.T(l, "col.kev"),
			ui.T(l, "col.title"), ui.T(l, "cl.col.why")}
	}
	for _, it := range items {
		sev := str(it, "sev")
		id := ui.Cell{Text: str(it, "id"), Sev: sev}
		kev := ui.Cell{Text: str(it, "kev"), Sev: "kev"}
		title := cveRowTitle(it, l)
		if o.recent {
			t.Add(ui.C(str(it, "published")), id, ui.Cell{Text: ui.SevLabel(l, sev), Sev: sev},
				ui.C(cvssOrBlank(it)), kev, ui.C(title))
			continue
		}
		var why []string
		for _, w := range list(it, "why") {
			if k, ok := w.(string); ok {
				why = append(why, ui.T(l, "cl.why."+k))
			}
		}
		t.Add(id, ui.C(cvssOrBlank(it)), kev, ui.C(title), ui.Cell{Text: strings.Join(why, ", "), Dim: true})
	}
	t.Render(a.out(), a.painter(), a.env.Width)
	if total > len(items) {
		fmt.Fprintf(a.env.Stderr, ui.T(l, "cl.shown")+"\n", len(items), total)
	}
	return nil
}

// cveRowTitle is "product: title" for a CVE summary row, like the site's lists: the product
// label ("Fortinet FortiOS"), then the AI title or the KEV name. All of it is untrusted text.
func cveRowTitle(it map[string]any, lang string) string {
	un := obj(it, "untrusted")
	who := productLabel(text(un["vendor"], lang), text(un["product"], lang))
	title := text(un["ai_title"], lang)
	if title == "" {
		title = text(un["name"], lang)
	}
	switch {
	case title == "":
		return who
	case who == "" || strings.Contains(strings.ToLower(title), strings.ToLower(who)):
		return title
	}
	return who + ": " + title
}

// productLabel joins vendor and product like the site ("Spring" + "Spring AI" → "Spring AI").
func productLabel(vendor, product string) string {
	if product == "" {
		return vendor
	}
	if vendor == "" || strings.HasPrefix(strings.ToLower(product), strings.ToLower(vendor)) {
		return product
	}
	return vendor + " " + product
}
