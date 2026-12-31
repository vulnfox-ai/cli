package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/vulnfox-ai/cli/internal/api"
	"github.com/vulnfox-ai/cli/internal/ui"
)

var cveRe = regexp.MustCompile(`(?i)^CVE-\d{4}-\d{4,}$`)

func (a *app) searchCmd() *cobra.Command {
	var limit int
	c := &cobra.Command{
		Use:     "search <text>",
		Short:   "Search CVEs, advisories, incidents and news",
		Example: "  vulnfox search log4j\n  vulnfox search fortios ssl vpn",
		Args:    cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.search(strings.Join(args, " "), searchKinds, limit)
		},
	}
	c.Flags().IntVarP(&limit, "limit", "n", 10, "max results per type")
	return c
}

// searchKinds are the result types of /v1/search, in the order they are printed.
var searchKinds = []string{"cve", "advisory", "incident", "news"}

// search prints the /v1/search results of the given kinds (every kind for `vulnfox search`, only
// "cve" for `vulnfox cve --search`). --json keeps the API answer, without the other kinds.
func (a *app) search(q string, kinds []string, limit int) error {
	if limit < 1 {
		return fmt.Errorf("--limit must be 1 or more, not %d", limit)
	}
	var raw json.RawMessage
	if err := a.client().Get(ctx(), "/search", url.Values{"q": {q}}, &raw); err != nil {
		return a.explain(err)
	}
	if a.json && len(kinds) == len(searchKinds) {
		return a.raw(&raw)
	}
	var res map[string]any
	if err := json.Unmarshal(raw, &res); err != nil {
		return err
	}
	if a.json {
		for _, k := range searchKinds {
			if !slices.Contains(kinds, k) {
				delete(res, k)
			}
		}
		return a.raw(res)
	}
	t := ui.Table{Header: []string{
		ui.T(a.lang, "col.type"), ui.T(a.lang, "col.id"), ui.T(a.lang, "col.sev"),
		ui.T(a.lang, "col.cvss"), ui.T(a.lang, "col.kev"), ui.T(a.lang, "col.title"),
	}}
	for _, kind := range kinds {
		for i, it := range list(res, kind) {
			if i >= limit {
				break
			}
			m, _ := it.(map[string]any)
			sev := str(m, "sev")
			title := text(m["title"], a.lang)
			if p := text(m["product"], a.lang); p != "" && kind == "cve" && !strings.Contains(title, p) {
				title += " — " + p
			}
			if s := text(m["source"], a.lang); s != "" && kind != "cve" {
				title = s + ": " + title
			}
			id := str(m, "id")
			if kind == "news" || kind == "incident" {
				id = str(m, "date")
				if id == "" {
					id = str(m, "published")
				}
				if id == "" { // incidents of /v1/search have only their last update
					id = str(m, "updated")
				}
				id = trimDate(id)
			}
			t.Add(ui.Cell{Text: ui.T(a.lang, "type."+kind), Dim: true}, ui.C(id),
				ui.Cell{Text: ui.SevLabel(a.lang, sev), Sev: sev}, ui.C(cvssOrBlank(m)),
				ui.Cell{Text: yes(truthy(m["kev"])), Sev: "kev"}, ui.C(title))
		}
	}
	if len(t.Rows) == 0 {
		a.printf("%s\n", ui.T(a.lang, "no_results"))
		return nil
	}
	t.Render(a.out(), a.painter(), a.env.Width)
	return nil
}

func cvssOrBlank(m map[string]any) string {
	if _, ok := num(m, "cvss"); ok {
		return cvssText(m, "cvss")
	}
	return ""
}

func trimDate(s string) string {
	if len(s) >= 10 {
		return s[:10]
	}
	return s
}

func (a *app) cveCmd() *cobra.Command {
	var o cveListOpts
	c := &cobra.Command{
		Use:   "cve <CVE-ID> | --list [--urgent|--new|--kev] | --search <words>",
		Short: "Show a CVE (severity, EPSS, KEV, fixed versions, what to do) or list CVEs like the site",
		Example: "  vulnfox cve CVE-2021-44228\n  vulnfox cve cve-2024-3400 --json\n" +
			"  vulnfox cve --list --urgent\n  vulnfox cve --list --new --severity critical\n" +
			"  vulnfox cve --list --kev --days 30\n  vulnfox cve --search fortios ssl vpn",
		Args: func(cmd *cobra.Command, args []string) error {
			switch {
			case o.search:
				return cobra.MinimumNArgs(1)(cmd, args)
			case o.listing():
				return cobra.NoArgs(cmd, args)
			}
			return cobra.ExactArgs(1)(cmd, args)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := o.check(); err != nil {
				return err
			}
			if o.search {
				return a.search(strings.Join(args, " "), []string{"cve"}, o.limit(10))
			}
			if o.listing() {
				return a.listCVEs(o)
			}
			id := strings.ToUpper(strings.TrimSpace(args[0]))
			if !cveRe.MatchString(id) {
				return fmt.Errorf("%q is not a CVE ID (CVE-YYYY-NNNN)", args[0])
			}
			var raw json.RawMessage
			if err := a.client().Get(ctx(), "/cve/"+id, nil, &raw); err != nil {
				return a.explain(err)
			}
			if a.json {
				return a.raw(&raw)
			}
			var d map[string]any
			if err := json.Unmarshal(raw, &d); err != nil {
				return err
			}
			a.showCVE(d)
			// Without login the record comes trimmed; the server says what was cut and where the rest is.
			if d["truncated"] == true {
				if note := ui.Clean(str(d, "note")); note != "" {
					fmt.Fprintln(a.env.Stderr, a.painter().Dim(note))
				}
			}
			return nil
		},
	}
	o.flags(c)
	return c
}

func (a *app) showCVE(d map[string]any) {
	p, l := a.painter(), a.lang
	un := obj(d, "untrusted")
	ai := obj(un, "ai")
	aiLang := obj(ai, l)
	rem := obj(ai, "remediation")
	kev := obj(d, "kev")
	title := text(aiLang["untrusted_title"], l)
	if title == "" {
		title = text(obj(un, "kev")["name"], l)
	}
	sev := str(d, "severity")
	a.printf("%s  %s\n", p.Bold(str(d, "id")), p.Sev(sev, ui.SevLabel(l, sev)))
	if title != "" {
		a.printf("%s\n", title)
	}
	a.printf("\n")
	line := func(label, value string) {
		if value != "" {
			a.printf("  %-22s %s\n", p.Dim(label), value)
		}
	}
	if cv := obj(d, "cvss"); cv != nil {
		line("CVSS", fmt.Sprintf("%s  %s", cvssText(cv, "score"), p.Dim(str(cv, "vector"))))
	}
	if ep := obj(d, "epss"); ep != nil {
		s, _ := num(ep, "score")
		pc, _ := num(ep, "percentile")
		line(ui.T(l, "epss"), fmt.Sprintf("%.1f%% (p%.0f)", s*100, pc*100))
	}
	if kev != nil {
		v := p.Sev("kev", str(kev, "date_added"))
		if kev["ransomware"] == true {
			v += ", " + p.Sev("kev", ui.T(l, "ransomware"))
		}
		line(ui.T(l, "kev_added"), v)
	}
	if auth, ok := d["auth"].(bool); ok {
		if auth {
			line("Auth", ui.T(l, "needs_auth"))
		} else {
			line("Auth", ui.T(l, "no_auth"))
		}
	}
	line(ui.T(l, "published"), trimDate(str(d, "published")))
	prod := strings.TrimSpace(text(un["vendor_name"], l) + " " + text(un["product_name"], l))
	line(ui.T(l, "product"), prod)
	if fx := list(rem, "fixed_versions"); len(fx) > 0 {
		vs := make([]string, 0, len(fx))
		for _, v := range fx {
			if s, ok := v.(string); ok {
				vs = append(vs, ui.Clean(s))
			}
		}
		line(ui.T(l, "fix"), strings.Join(vs, ", "))
	}
	summary := text(aiLang["untrusted_summary"], l)
	if summary == "" {
		summary = text(un["desc_en"], l)
	}
	action := text(rem["untrusted_action_"+l], l)
	if action == "" {
		action = text(obj(un, "kev")["action"], l)
	}
	if summary != "" || action != "" {
		a.printf("\n%s\n", p.Dim(ui.T(l, "untrusted")))
	}
	if summary != "" {
		a.printf("\n%s\n%s\n", p.Bold(ui.T(l, "summary")), wrap(summary, a.wrapWidth()))
	}
	if action != "" {
		a.printf("\n%s\n%s\n", p.Bold(ui.T(l, "action")), wrap(action, a.wrapWidth()))
	}
	a.printf("\n%s %s/%s/cve/%s/\n", p.Dim(ui.T(l, "more")+":"), a.site(), l, str(d, "id"))
}

func (a *app) wrapWidth() int {
	if a.env.Width > 20 {
		return min(a.env.Width, 100)
	}
	return 100
}

// wrap breaks s into lines of at most w runes, on spaces.
func wrap(s string, w int) string {
	var b strings.Builder
	n := 0
	for i, word := range strings.Fields(s) {
		l := len([]rune(word))
		if i > 0 {
			if n+1+l > w {
				b.WriteByte('\n')
				n = 0
			} else {
				b.WriteByte(' ')
				n++
			}
		}
		b.WriteString(word)
		n += l
	}
	return b.String()
}

func (a *app) kevCmd() *cobra.Command {
	var days, limit, maxPages int
	var vendor string
	c := &cobra.Command{
		Use:     "kev",
		Short:   "Latest CVEs added to CISA KEV (exploited in the wild)",
		Example: "  vulnfox kev\n  vulnfox kev --days 30 --vendor fortinet",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.listKEV(days, limit, maxPages, vendor)
		},
	}
	c.Flags().IntVar(&days, "days", 7, "added in the last N days")
	c.Flags().IntVar(&maxPages, "max-pages", defaultMaxPages, "stop after N pages of 100 rows (warns if cut)")
	c.Flags().StringVar(&vendor, "vendor", "", "only this vendor (e.g. fortinet)")
	c.Flags().IntVarP(&limit, "limit", "n", 50, "max rows")
	return c
}

// listKEV prints the CVEs added to KEV in the last `days` days (`vulnfox kev` and
// `vulnfox cve --list --kev`).
func (a *app) listKEV(days, limit, maxPages int, vendor string) error {
	if limit < 1 {
		return fmt.Errorf("--limit must be 1 or more, not %d", limit)
	}
	if maxPages < 1 {
		return fmt.Errorf("--max-pages must be 1 or more, not %d", maxPages)
	}
	since := time.Now().UTC().AddDate(0, 0, -days).Format("2006-01-02")
	v := strings.ToLower(strings.TrimSpace(vendor))
	items := []map[string]any{} // never null in --json
	// The API sorts by KEV date, newest first: once a page reaches past --days the rest
	// is older. That is checked, not assumed: if any row comes out of order (an old
	// server, a date corrected between pages), it keeps reading to the end.
	ordered, last := true, "9999-99-99"
	err := a.client().Walk(ctx(), "/kev", nil, maxPages, func(rows []map[string]any) bool {
		older := false
		for _, it := range rows {
			d := str(it, "kev")
			if d > last {
				ordered = false
			}
			last = d
			if d < since {
				older = true
				continue
			}
			if v != "" && !matchVendor(it, v) {
				continue
			}
			items = append(items, it)
		}
		return !older || !ordered
	})
	truncated, err := a.partial(err, maxPages)
	if err != nil {
		return err
	}
	sort.SliceStable(items, func(i, j int) bool { return str(items[i], "kev") > str(items[j], "kev") })
	if len(items) > limit {
		items = items[:limit]
	}
	if a.json {
		return a.raw(map[string]any{"days": days, "total": len(items), "items": items, "truncated": truncated})
	}
	if len(items) == 0 {
		a.printf("%s\n", ui.T(a.lang, "no_results"))
		return nil
	}
	t := ui.Table{Header: []string{
		ui.T(a.lang, "col.added"), ui.T(a.lang, "col.id"), ui.T(a.lang, "col.cvss"),
		ui.T(a.lang, "col.vendor"), ui.T(a.lang, "col.title"),
	}}
	for _, it := range items {
		un := obj(it, "untrusted")
		rw := ""
		if truthy(it["rw"]) {
			rw = " [ransomware]"
		}
		t.Add(ui.C(str(it, "kev")), ui.Cell{Text: str(it, "id"), Sev: "kev"}, ui.C(cvssText(it, "cvss")),
			ui.C(text(un["vendor"], a.lang)), ui.C(text(un["name"], a.lang)+rw))
	}
	t.Render(a.out(), a.painter(), a.env.Width)
	return nil
}

// defaultMaxPages bounds a list walk (100 rows per page, each page counts for the quota). Hitting
// it is never silent: see partial.
const defaultMaxPages = 30

// partial turns a page-limit stop into a warning on stderr (the rows read so far are still
// shown, marked "truncated" in --json); any other error is explained and returned.
func (a *app) partial(err error, maxPages int) (bool, error) {
	var tr *api.ErrTruncated
	if errors.As(err, &tr) {
		fmt.Fprintf(a.env.Stderr, ui.T(a.lang, "truncated")+"\n", tr.Pages, maxPages*2)
		return true, nil
	}
	if err != nil {
		return false, a.explain(err)
	}
	// Without login a list is cut to its first page on purpose (the summary on stderr says so).
	return a.cl != nil && a.cl.Cut(), nil
}

func matchVendor(it map[string]any, v string) bool {
	for _, x := range list(it, "vendors") {
		if s, _ := x.(string); strings.EqualFold(s, v) {
			return true
		}
	}
	return strings.Contains(strings.ToLower(text(obj(it, "untrusted")["vendor"], "en")), v)
}

func (a *app) advisoriesCmd() *cobra.Command {
	var distros, exploited, search bool
	var source string
	var limit, maxPages int
	c := &cobra.Command{
		Use:     "advisories [--search <words>]",
		Aliases: []string{"advisory", "bulletins"},
		Short:   "Vendor and CERT security advisories (or Linux distros with --distros)",
		Example: "  vulnfox advisories --exploited\n  vulnfox advisories --source msrc\n  vulnfox advisories --distros\n  vulnfox advisory --search fortios",
		Args:    searchArgs(&search),
		RunE: func(cmd *cobra.Command, args []string) error {
			if limit < 1 {
				return fmt.Errorf("--limit must be 1 or more, not %d", limit)
			}
			if search {
				if err := onlySearch(cmd, "list", "distros", "exploited", "source", "max-pages"); err != nil {
					return err
				}
				return a.search(strings.Join(args, " "), []string{"advisory"}, limit)
			}
			if maxPages < 1 {
				return fmt.Errorf("--max-pages must be 1 or more, not %d", maxPages)
			}
			path := "/advisories"
			if distros {
				path += "/distros"
			}
			items := []map[string]any{} // never null in --json
			err := a.client().Walk(ctx(), path, nil, maxPages, func(rows []map[string]any) bool {
				for _, it := range rows {
					if exploited && !truthy(it["exploited"]) && !truthy(it["kev"]) {
						continue
					}
					if source != "" && !strings.EqualFold(str(it, "source"), source) {
						continue
					}
					items = append(items, it)
					if len(items) >= limit {
						return false
					}
				}
				return true
			})
			truncated, err := a.partial(err, maxPages)
			if err != nil {
				return err
			}
			if a.json {
				return a.raw(map[string]any{"total": len(items), "items": items, "truncated": truncated})
			}
			if len(items) == 0 {
				a.printf("%s\n", ui.T(a.lang, "no_results"))
				return nil
			}
			t := ui.Table{Header: []string{
				ui.T(a.lang, "col.date"), ui.T(a.lang, "col.source"), ui.T(a.lang, "col.sev"),
				ui.T(a.lang, "col.cves"), ui.T(a.lang, "col.exploited"), ui.T(a.lang, "col.id"),
				ui.T(a.lang, "col.title"),
			}}
			for _, it := range items {
				sev := str(it, "severity")
				ex := ""
				if n, _ := num(it, "exploited"); n > 0 {
					ex = fmt.Sprintf("%.0f", n)
				}
				cves, _ := num(it, "cves")
				t.Add(ui.C(trimDate(str(it, "published"))), ui.C(ui.Clean(str(it, "name"))),
					ui.Cell{Text: ui.SevLabel(a.lang, sev), Sev: sev}, ui.C(fmt.Sprintf("%.0f", cves)),
					ui.Cell{Text: ex, Sev: "kev"}, ui.C(ui.Clean(str(it, "id"))),
					ui.C(text(obj(it, "untrusted")["title"], a.lang)))
			}
			t.Render(a.out(), a.painter(), a.env.Width)
			return nil
		},
	}
	c.Flags().Bool("list", false, "list the advisories (what the command does anyway, as on the site)")
	c.Flags().BoolVar(&search, "search", false, "search advisories only: the arguments are the words (like the site's search)")
	c.Flags().BoolVar(&distros, "distros", false, "Red Hat and SUSE advisories (last 14 days)")
	c.Flags().BoolVar(&exploited, "exploited", false, "only advisories with exploited CVEs")
	c.Flags().StringVar(&source, "source", "", "only this source (msrc, cisco, fortinet, redhat, suse…)")
	c.Flags().IntVarP(&limit, "limit", "n", 30, "max rows")
	c.Flags().IntVar(&maxPages, "max-pages", defaultMaxPages, "stop after N pages of 100 rows (warns if cut)")
	return c
}

// searchArgs is the Args of a list command with --search: words with it, none without.
func searchArgs(search *bool) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if *search {
			return cobra.MinimumNArgs(1)(cmd, args)
		}
		return cobra.NoArgs(cmd, args)
	}
}

// onlySearch rejects the list filters next to --search: /v1/search has none of them, and
// ignoring one would print results the user did not ask for.
func onlySearch(cmd *cobra.Command, flags ...string) error {
	for _, fl := range flags {
		if cmd.Flags().Changed(fl) {
			return fmt.Errorf("--%s does not work with --search", fl)
		}
	}
	return nil
}
