package cli

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/vulnfox-ai/cli/internal/ui"
)

// incidentRe is the shape of incident IDs: day of the first story and a short hash.
var incidentRe = regexp.MustCompile(`^\d{8}-[0-9a-f]{6}$`)

// Closed lists of the incident fields, as on the site's filters.
var (
	incidentKinds   = []string{"ransomware", "breach", "exploitation", "supply_chain", "zero_day", "active", "campaign", "ddos", "other"}
	incidentSectors = []string{"government", "health", "finance", "education", "technology", "telecom", "energy", "manufacturing", "retail", "transport", "media", "defense", "other", "unknown"}
	incidentRegions = []string{"latam", "es", "na", "eu", "apac", "other", "unknown"}
)

type incidentFilter struct {
	kind, sector, region string
	withCVE              bool
	words                []string
}

func (a *app) incidentCmd() *cobra.Command {
	var f incidentFilter
	var listFlag, hot, recent, search, global bool
	var limit, maxPages int
	c := &cobra.Command{
		Use:     "incident [ID | --search [--global] words…]",
		Aliases: []string{"incidents"},
		Short:   "Incidents and hacks from the news of the last 30 days (or one by ID; --search --global: 365 days)",
		Long: "Incidents and hacks from the news of the last 30 days, like the Incidents page of the site.\n\n" +
			"Without arguments it lists them, hottest first (more outlets, more recent). With an ID it shows that\n" +
			"incident: summary, CVEs, victim, attacker and the news stories it comes from.\n\n" +
			"--search filters the incidents of the last 30 days here, word by word, like the filter box of the\n" +
			"Incidents page. --search --global asks the site's general search instead (/v1/search, the\n" +
			"Incidents group of the Search page): it also looks in the summaries, goes back 365 days, orders by\n" +
			fmt.Sprintf("relevance and returns at most %d incidents (%d without an account), so its rows can differ from the\n", searchMaxKey, searchMaxAnon) +
			"Incidents page and from --search alone. With --global the table has no CVE column, and --sector,\n" +
			"--region, --cve and --hot do not work: the search does not return those fields.\n\n" +
			"--recent with --global only reorders by date the rows the search already returned, which are the\n" +
			fmt.Sprintf("top %d (%d) by relevance: the most recent of those, not the most recent matches overall.\n\n", searchMaxKey, searchMaxAnon) +
			"Victim, attacker, titles and summaries come from news outlets and AI: in --json they are under\n" +
			"\"untrusted\", also in the rows of --search --global.",
		Example: "  vulnfox incident --list --hot\n  vulnfox incident --recent --kind ransomware --region latam\n" +
			"  vulnfox incident --search hospital\n  vulnfox incident --search --global microsoft\n" +
			"  vulnfox incident 20261219-a1b2c3",
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if limit < 1 {
				return fmt.Errorf("--limit must be 1 or more, not %d", limit)
			}
			if maxPages < 1 {
				return fmt.Errorf("--max-pages must be 1 or more, not %d", maxPages)
			}
			if hot && recent {
				return fmt.Errorf("--hot and --recent cannot be used together")
			}
			for _, v := range []struct {
				name, val string
				ok        []string
			}{
				{"kind", f.kind, incidentKinds}, {"sector", f.sector, incidentSectors}, {"region", f.region, incidentRegions},
			} {
				if v.val != "" && !slices.Contains(v.ok, v.val) {
					return fmt.Errorf("--%s %q: use one of %s", v.name, v.val, strings.Join(v.ok, ", "))
				}
			}
			if global {
				if listFlag {
					return fmt.Errorf("--list does not work with --global: --global is a search, " +
						"use vulnfox incident --search --global <words>")
				}
				// Words counted like the local --search (so `--global ""` or "  " has none), but the
				// query goes as typed, only with the blanks collapsed: the server folds it itself.
				q := strings.Join(strings.Fields(strings.Join(args, " ")), " ")
				if err := globalOK(search, hot, len(strings.Fields(fold(q))), f); err != nil {
					return err
				}
				return a.searchIncidents(q, f.kind, recent, limit)
			}
			if search {
				f.words = strings.Fields(fold(strings.Join(args, " ")))
				args = nil
			}
			if len(args) > 1 || (len(args) == 1 && listFlag) {
				return fmt.Errorf(ui.T(a.lang, "inc.bad_id"), strings.Join(args, " "), strings.Join(args, " "))
			}
			if len(args) == 1 {
				id := strings.ToLower(strings.TrimSpace(args[0]))
				if !incidentRe.MatchString(id) {
					return fmt.Errorf(ui.T(a.lang, "inc.bad_id"), args[0], args[0])
				}
				return a.showIncident(id, maxPages)
			}
			return a.listIncidents(f, recent, limit, maxPages)
		},
	}
	fl := c.Flags()
	fl.BoolVar(&listFlag, "list", false, "list incidents (the default without an ID)")
	fl.BoolVar(&hot, "hot", false, "hottest first: more outlets and more recent (the default)")
	fl.BoolVar(&recent, "recent", false, "most recently updated first (with --global: of the rows the search returned)")
	fl.BoolVar(&search, "search", false, "treat the arguments as words to look for (all must match)")
	fl.BoolVar(&global, "global", false, fmt.Sprintf("with --search: the site's general search (365 days, by relevance, "+
		"max %d, %d without an account)", searchMaxKey, searchMaxAnon))
	fl.StringVar(&f.kind, "kind", "", "only this type: "+strings.Join(incidentKinds, ", "))
	fl.StringVar(&f.sector, "sector", "", "only this sector: "+strings.Join(incidentSectors, ", "))
	fl.StringVar(&f.region, "region", "", "only this region: "+strings.Join(incidentRegions, ", "))
	fl.BoolVar(&f.withCVE, "cve", false, "only incidents that involve a CVE")
	fl.IntVarP(&limit, "limit", "n", 30, "max rows")
	fl.IntVar(&maxPages, "max-pages", defaultMaxPages, "stop after N pages of 100 rows (warns if cut)")
	return c
}

// Most incidents /v1/search returns for one query: 20 with a key, 10 without login. Getting that
// many means there may be more. The answer carries neither the limit nor a total, so these mirror
// vuln-tracker by hand: searchMaxKey is src/vt/search.py LIMIT and searchMaxAnon is
// src/vt/anonquota.py SEARCH_MAX. If either changes there, the truncation note silently stops
// (or fires wrongly) here: docs/RELEASING.md has a check for it. Keep them only here.
const (
	searchMaxKey  = 20
	searchMaxAnon = 10
)

// globalOK checks the flags of --search --global: the search only returns id, title, type,
// victim, outlets and date, so the filters on other fields cannot work.
func globalOK(search, hot bool, words int, f incidentFilter) error {
	switch {
	case !search:
		return fmt.Errorf("--global goes with --search: vulnfox incident --search --global <words>")
	case words == 0:
		return fmt.Errorf("--search --global needs words to look for")
	case hot:
		return fmt.Errorf("--hot does not work with --global: the search orders by relevance " +
			"(--recent reorders its top results by date)")
	}
	for _, v := range []struct {
		name string
		set  bool
	}{{"sector", f.sector != ""}, {"region", f.region != ""}, {"cve", f.withCVE}} {
		if v.set {
			return fmt.Errorf("--%s does not work with --global: the search does not return that field "+
				"(use --search without --global, which filters the last 30 days)", v.name)
		}
	}
	return nil
}

// searchIncidents prints the incidents group of /v1/search, like the Search page of the site:
// relevance order (or --recent), and a note when the search may have cut the results.
func (a *app) searchIncidents(q, kind string, recent bool, limit int) error {
	var res struct {
		Incident []map[string]any `json:"incident"`
	}
	if err := a.client().Get(ctx(), "/search", url.Values{"q": {q}}, &res); err != nil {
		return a.explain(err)
	}
	most := searchMaxKey
	if a.cl.Anonymous() {
		most = searchMaxAnon
	}
	// Null rows are dropped first, so capped, total and items all count the same rows.
	rows := make([]map[string]any, 0, len(res.Incident))
	for _, it := range res.Incident {
		if it != nil {
			rows = append(rows, it)
		}
	}
	// capped is about the server's cut, before --kind: how many came back, not how many survived.
	capped := len(rows) >= most
	items := []map[string]any{} // never null in --json (TestIncidentSearchGlobalEmptyIsArray)
	for _, it := range rows {
		if kind == "" || str(it, "kind") == kind || str(it, "label") == kind {
			items = append(items, it)
		}
	}
	order := "relevance"
	if recent {
		order = "recent"
		sortByUpdated(items)
	}
	matched := len(items)
	if len(items) > limit {
		items = items[:limit]
	}
	l := a.lang
	switch {
	case len(items) == 0 && kind != "" && len(rows) > 0:
		// --kind took every row: say so, not "add words", which would point at the wrong cause.
		defer fmt.Fprintln(a.env.Stderr, a.painter().Dim(fmt.Sprintf(ui.T(l, "inc.search.empty_kind"),
			len(rows), kind)))
	case capped && len(items) > 0:
		note := fmt.Sprintf(ui.T(l, "inc.search.capped"), most)
		if a.cl.Anonymous() {
			// Without an account it also says how many an account gets: searchMaxKey, not a literal.
			note = fmt.Sprintf(ui.T(l, "inc.search.capped_anon"), most, searchMaxKey)
		}
		defer fmt.Fprintln(a.env.Stderr, a.painter().Dim(note))
	}
	if a.json {
		// Payload contract (README, "Incidents"): total = rows after --kind and before -n;
		// items = at most -n of them, with title and victim under "untrusted"; truncated = as many
		// rows as the cap the CLI assumes (max), before --kind, and says nothing about -n (compare
		// len(items) with total for that).
		return a.raw(map[string]any{"q": q, "source": "search", "order": order, "total": matched,
			"items": untrustedSearch(items), "truncated": capped, "max": most})
	}
	if len(items) == 0 {
		a.printf("%s\n", ui.T(l, "inc.empty"))
		return nil
	}
	t := ui.Table{Header: []string{
		ui.T(l, "inc.col.updated"), ui.T(l, "col.id"), ui.T(l, "inc.col.kind"), ui.T(l, "inc.col.outlets"),
		ui.T(l, "inc.col.title"),
	}}
	for _, it := range items {
		outlets, _ := num(it, "outlets")
		title := text(it["title"], l)
		if title == "" {
			title = str(it, "id")
		}
		victim := text(it["victim"], l)
		if victim == "" {
			victim = ui.T(l, "inc.unknown_victim")
		}
		t.Add(ui.C(trimDate(str(it, "updated"))), ui.Cell{Text: str(it, "id"), Dim: true},
			ui.C(ui.T(l, "inc.kind."+incidentLabel(it))), ui.C(fmt.Sprintf("%.0f", outlets)), ui.C(title+" — "+victim))
	}
	t.Render(a.out(), a.painter(), a.env.Width)
	if matched > len(items) {
		a.printf("%s\n", a.painter().Dim(fmt.Sprintf(ui.T(l, "inc.search.shown"), len(items), matched)))
	}
	return nil
}

// searchTrusted are the fields of a /v1/search incident row that do not come from news outlets or
// AI (vt/search.py incident_row): ids, labels, the date and a count. Everything else goes under
// "untrusted", so a field the search adds tomorrow is untrusted until someone lists it here.
var searchTrusted = map[string]bool{"id": true, "kind": true, "label": true, "updated": true, "outlets": true}

// untrustedSearch copies the rows of /v1/search for --json with every field that is not in
// searchTrusted (today title and victim) under "untrusted", like the incident view and the rest
// of the CLI's --json (README, "Text from external sources"): a consumer that trusts everything
// outside "untrusted" must not trust those. The search itself returns them bare. An "untrusted"
// the server already sent is kept (the fields go inside a copy of it), and a row with nothing
// untrusted gets no envelope.
func untrustedSearch(items []map[string]any) []map[string]any {
	out := make([]map[string]any, 0, len(items))
	for _, it := range items {
		row := make(map[string]any, len(it))
		un := map[string]any{}
		switch u := it["untrusted"].(type) {
		case map[string]any:
			for k, v := range u {
				un[k] = v
			}
		case nil:
		default: // an unexpected shape: kept as is
			un["server"] = u
		}
		for k, v := range it {
			switch {
			case k == "untrusted":
			case searchTrusted[k]:
				row[k] = v
			default:
				un[k] = v
			}
		}
		if len(un) > 0 {
			row["untrusted"] = un
		}
		out = append(out, row)
	}
	return out
}

// sortByUpdated puts the last updated first, comparing instants, not strings: rows may mix offsets
// and precisions. Rows whose date does not parse keep their relevance order, after the dated ones.
// Each date is parsed once, before sorting.
func sortByUpdated(items []map[string]any) {
	type dated struct {
		row map[string]any
		t   time.Time
		ok  bool
	}
	ds := make([]dated, len(items))
	for i, it := range items {
		t, ok := parseUpdated(str(it, "updated"))
		ds[i] = dated{it, t, ok}
	}
	sort.SliceStable(ds, func(i, j int) bool {
		if ds[i].ok != ds[j].ok {
			return ds[i].ok
		}
		return ds[i].ok && ds[i].t.After(ds[j].t)
	})
	for i, d := range ds {
		items[i] = d.row
	}
}

// updatedLayouts are the date forms parseUpdated accepts, tried in order.
var updatedLayouts = []string{time.RFC3339Nano, "2006-01-02T15:04:05", "2006-01-02"}

// parseUpdated reads RFC 3339 (with or without fractions), and the offset-less and date-only
// forms as UTC.
func parseUpdated(s string) (time.Time, bool) {
	for _, layout := range updatedLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// readIncidents walks /incidents (the API keeps the last 30 days) until stop returns true, or to
// the end: the API pages by creation date, and both orders of the site need every row.
func (a *app) readIncidents(maxPages int, stop func(map[string]any) bool) ([]map[string]any, bool, error) {
	var items []map[string]any
	err := a.client().Walk(ctx(), "/incidents", nil, maxPages, func(rows []map[string]any) bool {
		for _, it := range rows {
			items = append(items, it)
			if stop != nil && stop(it) {
				return false
			}
		}
		return true
	})
	truncated, err := a.partial(err, maxPages)
	return items, truncated, err
}

func (a *app) listIncidents(f incidentFilter, recent bool, limit, maxPages int) error {
	all, truncated, err := a.readIncidents(maxPages, nil)
	if err != nil {
		return err
	}
	items := []map[string]any{} // never null in --json
	for _, it := range all {
		if a.incidentMatches(it, f) {
			items = append(items, it)
		}
	}
	sortIncidents(items, recent)
	matched := len(items)
	if len(items) > limit {
		items = items[:limit]
	}
	if a.json {
		order := "hot"
		if recent {
			order = "recent"
		}
		return a.raw(map[string]any{"total": matched, "order": order, "items": items, "truncated": truncated})
	}
	if len(items) == 0 {
		a.printf("%s\n", ui.T(a.lang, "inc.empty"))
		return nil
	}
	l := a.lang
	t := ui.Table{Header: []string{
		ui.T(l, "inc.col.updated"), ui.T(l, "col.id"), ui.T(l, "inc.col.kind"), ui.T(l, "inc.col.outlets"),
		ui.T(l, "inc.col.cve"), ui.T(l, "inc.col.title"),
	}}
	for _, it := range items {
		kind := ui.T(l, "inc.kind."+incidentLabel(it))
		if c := str(it, "confirmation"); c != "" && c != "confirmed" {
			kind += " · " + ui.T(l, "inc.conf."+c)
		}
		outlets, _ := num(it, "outlets")
		title := a.incidentTitle(it)
		if v := a.incidentVictim(it); v != "" {
			title += " — " + v
		}
		t.Add(ui.C(trimDate(str(it, "updated"))), ui.Cell{Text: str(it, "id"), Dim: true}, ui.C(kind),
			ui.C(fmt.Sprintf("%.0f", outlets)), cveCell(it), ui.C(title))
	}
	t.Render(a.out(), a.painter(), a.env.Width)
	if matched > len(items) {
		a.printf("%s\n", a.painter().Dim(fmt.Sprintf(ui.T(l, "inc.shown"), len(items), matched)))
	}
	return nil
}

// sortIncidents puts the hottest first (score, as on the site), or the last updated with recent.
func sortIncidents(items []map[string]any, recent bool) {
	sort.SliceStable(items, func(i, j int) bool {
		if !recent {
			si, _ := num(items[i], "score")
			sj, _ := num(items[j], "score")
			if si != sj {
				return si > sj
			}
		}
		if ti, tj := str(items[i], "updated"), str(items[j], "updated"); ti != tj {
			return ti > tj
		}
		return str(items[i], "id") > str(items[j], "id")
	})
}

// incidentLabel is the label the site shows: "active" for a confirmed or KEV exploitation.
func incidentLabel(it map[string]any) string {
	if l := str(it, "label"); l != "" {
		return l
	}
	if k := str(it, "kind"); k != "" {
		return k
	}
	return "other"
}

func (a *app) incidentMatches(it map[string]any, f incidentFilter) bool {
	if f.kind != "" && str(it, "kind") != f.kind && str(it, "label") != f.kind {
		return false
	}
	if f.sector != "" && str(it, "sector") != f.sector {
		return false
	}
	if f.region != "" && str(it, "region") != f.region {
		return false
	}
	if f.withCVE && len(list(it, "cves")) == 0 {
		return false
	}
	if len(f.words) == 0 {
		return true
	}
	hay := fold(strings.Join(a.incidentText(it), " "))
	for _, w := range f.words {
		if !strings.Contains(hay, w) {
			return false
		}
	}
	return true
}

// incidentText is what --search looks in, the same as a row of the site: labels in both
// languages, title, victim, attacker, country and CVE IDs.
func (a *app) incidentText(it map[string]any) []string {
	un := obj(it, "untrusted")
	out := []string{str(it, "id"), str(it, "country"), text(un["victim"], a.lang), text(un["actor"], a.lang)}
	for _, l := range []string{"es", "en"} {
		out = append(out, ui.T(l, "inc.kind."+incidentLabel(it)), ui.T(l, "inc.sector."+str(it, "sector")),
			ui.T(l, "inc.region."+str(it, "region")), text(obj(un, l)["untrusted_title"], l))
	}
	for _, s := range list(un, "sources") {
		if m, ok := s.(map[string]any); ok {
			out = append(out, text(m["title"], a.lang))
		}
	}
	for _, c := range list(it, "cves") {
		if m, ok := c.(map[string]any); ok {
			out = append(out, str(m, "id"))
		}
	}
	return out
}

// incidentTitle is the AI title in the reader's language, else the first story's title.
func (a *app) incidentTitle(it map[string]any) string {
	un := obj(it, "untrusted")
	if t := text(obj(un, a.lang)["untrusted_title"], a.lang); t != "" {
		return t
	}
	for _, s := range list(un, "sources") {
		if m, ok := s.(map[string]any); ok {
			if t := text(m["title"], a.lang); t != "" {
				return t
			}
		}
	}
	return str(it, "id")
}

func (a *app) incidentVictim(it map[string]any) string {
	if v := text(obj(it, "untrusted")["victim"], a.lang); v != "" {
		return v
	}
	return ui.T(a.lang, "inc.unknown_victim")
}

// cveCell is the first CVE of an incident plus how many more, colored by the worst one.
func cveCell(it map[string]any) ui.Cell {
	cves := list(it, "cves")
	if len(cves) == 0 {
		return ui.C("")
	}
	rank := map[string]int{"low": 1, "medium": 2, "high": 3, "critical": 4}
	first, worst, kev := "", "", false
	for _, c := range cves {
		m, _ := c.(map[string]any)
		if first == "" {
			first = str(m, "id")
		}
		if truthy(m["kev"]) {
			kev = true
		}
		if s := str(m, "sev"); rank[s] > rank[worst] {
			worst = s
		}
	}
	txt := first
	if len(cves) > 1 {
		txt += fmt.Sprintf(" +%d", len(cves)-1)
	}
	if kev {
		return ui.Cell{Text: txt + " KEV", Sev: "kev"}
	}
	return ui.Cell{Text: txt, Sev: worst}
}

func (a *app) showIncident(id string, maxPages int) error {
	all, truncated, err := a.readIncidents(maxPages, func(it map[string]any) bool { return str(it, "id") == id })
	if err != nil {
		return err
	}
	var it map[string]any
	for _, r := range all {
		if str(r, "id") == id {
			it = r
		}
	}
	if it == nil {
		msg := fmt.Sprintf(ui.T(a.lang, "inc.not_found"), id)
		if truncated {
			msg += fmt.Sprintf(" (--max-pages %d)", maxPages*2)
		}
		return fmt.Errorf("%s", msg)
	}
	if a.json {
		return a.raw(it)
	}
	p, l := a.painter(), a.lang
	un := obj(it, "untrusted")
	outlets, _ := num(it, "outlets")
	badges := []string{ui.T(l, "inc.kind."+incidentLabel(it))}
	if c := str(it, "confirmation"); c != "" {
		badges = append(badges, ui.T(l, "inc.conf."+c))
	}
	badges = append(badges, plural(l, "inc.outlets", int(outlets)))
	a.printf("%s  %s\n%s\n\n", p.Bold(id), strings.Join(badges, " · "), p.Bold(a.incidentTitle(it)))
	line := func(label, value string) {
		if value != "" {
			a.printf("  %-16s %s\n", p.Dim(label), value)
		}
	}
	line(ui.T(l, "inc.victim"), a.incidentVictim(it))
	line(ui.T(l, "inc.actor"), text(un["actor"], l))
	if s := str(it, "sector"); s != "" && s != "unknown" {
		line(ui.T(l, "inc.sector"), ui.T(l, "inc.sector."+s))
	}
	if r := str(it, "region"); str(it, "country") != "" || (r != "" && r != "unknown") {
		place := ui.T(l, "inc.region."+r)
		if c := ui.Clean(str(it, "country")); c != "" {
			place = c + " · " + place
		}
		line(ui.T(l, "inc.country"), place)
	}
	line(ui.T(l, "inc.first_seen"), trimDate(str(it, "created")))
	line(ui.T(l, "inc.updated"), trimDate(str(it, "updated")))

	a.printf("\n%s\n\n%s\n", p.Dim(ui.T(l, "untrusted")), p.Bold(ui.T(l, "summary")))
	if s := text(obj(un, l)["untrusted_summary"], l); s != "" {
		a.printf("%s\n", wrap(s, a.wrapWidth()))
	} else {
		a.printf("%s\n", p.Dim(ui.T(l, "inc.no_summary")))
	}
	if cves := list(it, "cves"); len(cves) > 0 {
		a.printf("\n%s\n", p.Bold("CVE"))
		for _, c := range cves {
			m, _ := c.(map[string]any)
			cid := ui.Clean(str(m, "id"))
			if !truthy(m["known"]) {
				a.printf("  %s  %s\n", cid, p.Dim(ui.T(l, "inc.not_tracked")))
				continue
			}
			parts := []string{p.Sev(str(m, "sev"), ui.SevLabel(l, str(m, "sev")))}
			if truthy(m["kev"]) {
				parts = append(parts, p.Sev("kev", "KEV"))
			}
			if truthy(m["patched"]) {
				parts = append(parts, ui.T(l, "inc.patched"))
			}
			a.printf("  %s  %s\n", cid, strings.Join(parts, " · "))
		}
	}
	if srcs := list(un, "sources"); len(srcs) > 0 {
		a.printf("\n%s\n", p.Bold(ui.T(l, "inc.sources")))
		for _, s := range srcs {
			m, _ := s.(map[string]any)
			a.printf("  %s  %s: %s\n", trimDate(str(m, "published")), text(m["source"], l), text(m["title"], l))
			if u := ui.Clean(str(m, "url")); strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://") {
				a.printf("  %s  %s\n", strings.Repeat(" ", 10), p.Dim(u))
			}
		}
	}
	a.printf("\n%s\n", p.Dim(wrap(ui.T(l, "inc.rules"), a.wrapWidth())))
	a.printf("\n%s %s/%s/incident/%s/\n", p.Dim(ui.T(l, "more")+":"), a.site(), l, id)
	return nil
}

// plural picks key.one or key.many for n.
func plural(lang, key string, n int) string {
	if n == 1 {
		return fmt.Sprintf(ui.T(lang, key+".one"), n)
	}
	return fmt.Sprintf(ui.T(lang, key+".many"), n)
}

// fold lowercases s and drops the accents of Spanish and Portuguese letters, like the site's
// filter (NFD without combining marks) for the letters that appear in practice.
func fold(s string) string {
	return accents.Replace(strings.ToLower(s))
}

var accents = strings.NewReplacer(
	"á", "a", "à", "a", "â", "a", "ã", "a", "ä", "a",
	"é", "e", "è", "e", "ê", "e", "ë", "e",
	"í", "i", "ì", "i", "î", "i", "ï", "i",
	"ó", "o", "ò", "o", "ô", "o", "õ", "o", "ö", "o",
	"ú", "u", "ù", "u", "û", "u", "ü", "u",
	"ñ", "n", "ç", "c",
)
