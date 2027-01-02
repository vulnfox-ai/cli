package cli

import (
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/vulnfox-ai/cli/internal/ui"
)

// todayCmd is the «Today» panel of /app/ in the terminal: GET /v1/today (vt.today in the
// backend, the same response the web panel uses). The CLI only prints what the backend sends:
// no aggregated risk, MTTR or trends.
//
// There is no anonymous version: the panel is about the account's stacks and watchlist, so it
// asks for a key with the same message as the other account commands. An empty account gets
// how to upload a lockfile instead of the web's sample (GET /today/sample): in a terminal the
// lockfile is right there and `vulnfox scan` gives real results without saving anything.
func (a *app) todayCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "today",
		Short: "What affects you today: your stacks and watchlist by real priority (needs a key)",
		Long: "What affects you today: the same as «Today» in /app/. Your stacks and your watchlist, sorted by real " +
			"priority (malicious packages, KEV, EPSS, severity, no authentication).\n\n" +
			"KEV, EPSS and CVSS are today's data; installed versions and fixes come from each stack's scan (the date is " +
			"printed at the top). If you already upgraded, upload the file again with `vulnfox stack upload`.\n\n" +
			"It does not scan or save anything, and counts as one request against your key's quota.\n\n" +
			"--json prints the GET /v1/today answer with one change: finding titles come from advisories and AI, so " +
			"they are moved under \"untrusted\" (untrusted.title on act and watch rows, top.untrusted.title on week rows).",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return a.today() },
	}
}

func (a *app) today() error {
	c, err := a.keyed()
	if err != nil {
		return err
	}
	var d map[string]any
	if err := c.Get(ctx(), "/today", nil, &d); err != nil {
		return a.explain(err)
	}
	if a.json {
		// Same rule as the panel: a partial result says so before anything else. On stderr, so
		// stdout stays the JSON answer (whose `failed` lists the same stacks), like the
		// truncation warning of the list commands.
		if failed := list(d, "failed"); len(failed) > 0 {
			fmt.Fprintln(a.env.Stderr, partialText(a.lang, failed))
		}
		return a.raw(untrustedToday(d))
	}
	l, p, w := a.lang, a.painter(), a.wrapWidth()
	stacks := list(d, "stacks")
	watchCount := intOf(d, "watch_count")
	// A stack whose findings failed to load is not an empty account: checking `failed` here too
	// keeps a partial result from ever reading as "you have nothing" (TestTodayPartialNeverNothing).
	failed := list(d, "failed")
	if todayEmpty(d) {
		a.printf("%s\n\n%s\n%s\n", p.Bold(ui.T(l, "td.title")), wrap(ui.T(l, "td.empty"), w), wrapBlock(ui.T(l, "td.empty_how"), w))
		a.printf("\n%s %s\n", p.Dim(ui.T(l, "td.web")), a.panelURL(l))
		return nil
	}
	counts := obj(d, "counts")
	// The act and watch counts are what those sections list (the rows the panel prints plus the
	// "N more at" the web shows), never counts.act/counts.watch: two sources could disagree and
	// print «Act today (2)» over «Nothing urgent today» (TestTodayCountsMatchTheList).
	act, watchRows := rows(d, "act"), rows(d, "watch")
	actN, watchN := len(act)+intOf(d, "act_more"), len(watchRows)+intOf(d, "watch_more")
	a.printf("%s\n%s\n", p.Bold(ui.T(l, "td.title")), p.Dim(wrap(ui.T(l, "td.note"), w)))

	// Partial results go first: below them, an empty list does not mean "nothing".
	if len(failed) > 0 {
		a.printf("\n%s\n", p.Sev("critical", wrap(partialText(l, failed), w)))
	}

	// The header that matters most: today's data against the versions of the scan. Without a
	// usable `generated` there is no time to show: "—" instead of an invented midnight.
	// The line says UTC, so date and time are both shown in UTC (the backend sends +00:00).
	gen := parseTime(str(d, "generated"))
	a.printf("\n%s\n", p.Bold(ui.T(l, "td.fresh")))
	if !gen.IsZero() {
		a.printf("%s\n", hang(ui.T(l, "td.live_k")+": "+fmt.Sprintf(ui.T(l, "td.live_v"), ddmm(gen.UTC(), l), gen.UTC().Format("15:04")), w, "  ", "    "))
	} else {
		a.printf("  %s: —\n", ui.T(l, "td.live_k"))
	}
	if n := intOf(counts, "stale"); n > 0 {
		a.printf("%s\n", p.Dim(hang(plural(l, "td.stale", n), w, "    ", "    ")))
	} else {
		a.printf("%s\n", p.Dim(hang(ui.T(l, "td.live_p"), w, "    ", "    ")))
	}
	if len(stacks) > 0 {
		from, to := parseTime(str(d, "oldest_analysis")), parseTime(str(d, "newest_analysis"))
		same := sameDay(from, to)
		when := ddmm(from, l)
		if !same {
			when = fmt.Sprintf(ui.T(l, "td.range"), ddmm(from, l), ddmm(to, l))
		}
		snap := fmt.Sprintf(ui.T(l, "td.snap_v"), when)
		if ago := daysAgo(l, from, gen); ago != "" {
			if !same {
				ago = ui.T(l, "td.oldest") + " " + ago
			}
			snap += " (" + ago + ")"
		}
		a.printf("%s\n", hang(ui.T(l, "td.snap_k")+": "+snap, w, "  ", "    "))
		a.printf("%s\n", p.Dim(hang(ui.T(l, "td.snap_p"), w, "    ", "    ")))
	} else {
		a.printf("  %s: —\n", ui.T(l, "td.snap_k"))
		if len(failed) == 0 {
			// With failed stacks "you only see your watchlist" would be false: the warning above says why.
			a.printf("%s\n", p.Dim(hang(ui.T(l, "td.no_stacks"), w, "    ", "    ")))
		}
	}

	// Figures: the backend's counts, except «Act today», which is the same number as its section.
	figs := []string{fmt.Sprintf("%s %d", ui.T(l, "td.fig_act"), actN)}
	for _, k := range todayFigures {
		figs = append(figs, fmt.Sprintf("%s %d", ui.T(l, "td.fig_"+k), intOf(counts, k)))
	}
	a.printf("\n%s\n", packLine(figs, " · ", w, "", ""))

	// Act today.
	if len(stacks) > 0 || actN > 0 || len(failed) > 0 {
		a.printf("\n%s\n%s\n", p.Bold(ui.T(l, "td.act_h")+fmt.Sprintf(" (%d)", actN)), p.Dim(wrap(ui.T(l, "td.act_help"), w)))
		if actN == 0 {
			key := "td.act_none"
			if len(failed) > 0 {
				key = "td.act_none_partial"
			}
			a.printf("%s\n", hang(ui.T(l, key), w, "  ", "  "))
		}
		for _, m := range act {
			a.todayRow(m, false)
		}
		a.more(l, intOf(d, "act_more"))
	}

	// This week, by package.
	if week := rows(d, "week"); len(week) > 0 || intOf(d, "week_more") > 0 {
		a.printf("\n%s\n%s\n", p.Bold(ui.T(l, "td.week_h")+fmt.Sprintf(" (%d)", intOf(counts, "week"))), p.Dim(wrap(ui.T(l, "td.week_help"), w)))
		for _, m := range week {
			a.pkgRow(m)
		}
		a.more(l, intOf(d, "week_more"))
	}

	// The rest, only as numbers.
	rest, parts := obj(counts, "rest"), []string{}
	for _, k := range todayRestShown {
		n := intOf(rest, k)
		if n <= 0 {
			continue
		}
		parts = append(parts, fmt.Sprintf("%d %s", n, restLabel(l, k)))
	}
	if len(parts) > 0 {
		a.printf("\n%s\n", p.Dim(wrap(fmt.Sprintf(ui.T(l, "td.rest"), strings.Join(parts, " · ")), w)))
	}

	// Watchlist: only what monitoring already alerted in the window.
	days := intOf(d, "watch_days")
	if watchN > 0 {
		a.printf("\n%s\n%s\n", p.Bold(ui.T(l, "td.wbox_h")+fmt.Sprintf(" (%d)", watchN)), p.Dim(wrap(fmt.Sprintf(ui.T(l, "td.wbox_help"), days), w)))
		for _, m := range watchRows {
			a.todayRow(m, true)
		}
		a.more(l, intOf(d, "watch_more"))
	} else if watchCount > 0 {
		a.printf("\n%s\n", p.Dim(wrap(fmt.Sprintf(ui.T(l, "td.wquiet"), days), w)))
	}

	if len(stacks) > 0 {
		a.printf("\n%s\n%s\n", p.Bold(ui.T(l, "td.stacks_h")), p.Dim(wrap(ui.T(l, "td.stacks_help"), w)))
		for _, s := range stacks {
			m, ok := s.(map[string]any)
			if !ok {
				continue
			}
			a.printf("%s\n", packLine([]string{
				ui.Clean(str(m, "id")) + "  " + ui.Clean(str(m, "name")),
				scanOf(l, m), // "" when the date does not parse: packLine skips it
				plural(l, "td.components", intOf(m, "components")),
			}, " · ", w, "  ", "    "))
		}
	}
	a.printf("\n%s %s\n", p.Dim(ui.T(l, "td.web")), a.panelURL(l))
	return nil
}

// The counts the panel prints as numbers. todayEmpty reads these same slices, so a new figure
// or rest count is one edit here and the onboarding guard sees it too
// (TestTodayEmptyGuardSeesEverySection).
var (
	// todayFigures are the counts keys of the figures line, after «Act today» (label td.fig_<key>).
	todayFigures = []string{"kev", "changed", "week"}
	// todayRestShown are the counts.rest keys the «rest» line prints, in this order.
	todayRestShown = []string{"medium", "low", "unknown"}
	// todayRestGuardOnly are counts.rest keys the rest line does not print but todayEmpty still
	// counts: an answer whose only count is one of these is not an empty account. Kept apart from
	// todayRestShown on purpose; moving one there would print it.
	todayRestGuardOnly = []string{"possible"}
)

// restLabel is how the rest line names counts.rest[k]: its own td.rest_<key> when there is one
// («with unknown severity», which is not the bare «unknown» of SevLabel), else the lowercase
// severity label.
func restLabel(l, k string) string {
	// Has in l or in English, like T's own fallback: a text not yet translated prints in English.
	key := "td.rest_" + k
	if ui.Has(l, key) || ui.Has("en", key) {
		return ui.T(l, key)
	}
	return strings.ToLower(ui.SevLabel(l, k))
}

// scanOf is a stack's «scan of 30/12», or "" when its upload date does not parse: the date is
// left out, not printed as «scan of —» (the same criterion as kev_due and notified).
func scanOf(l string, m map[string]any) string {
	t := parseTime(str(m, "uploaded"))
	if t.IsZero() {
		return ""
	}
	return fmt.Sprintf(ui.T(l, "td.scan_of"), ddmm(t, l))
}

// rows is the list under k keeping only the entries the panel can print (objects).
func rows(d map[string]any, k string) []map[string]any {
	var out []map[string]any
	for _, r := range list(d, k) {
		if m, ok := r.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

// todayEmpty says whether the answer has nothing the panel would render, so the onboarding text
// can stand in for it. It looks at every section the panel prints (stacks, failed stacks, the
// act/week/watch rows and their "N more", the watchlist size, the figures line's kev/changed/week
// counts and the rest counts): an account with a finding in `act` or `week`, or with a non-zero
// figure, is never told it has nothing, even if `stacks` and every list came back empty.
func todayEmpty(d map[string]any) bool {
	if len(list(d, "stacks")) > 0 || len(list(d, "failed")) > 0 {
		return false
	}
	for _, k := range []string{"act", "week", "watch"} {
		if len(rows(d, k)) > 0 {
			return false
		}
	}
	for _, k := range []string{"watch_count", "act_more", "week_more", "watch_more"} {
		if intOf(d, k) > 0 {
			return false
		}
	}
	counts := obj(d, "counts")
	for _, k := range todayFigures {
		if intOf(counts, k) > 0 {
			return false
		}
	}
	rest := obj(counts, "rest")
	for _, keys := range [][]string{todayRestShown, todayRestGuardOnly} {
		for _, k := range keys {
			if intOf(rest, k) > 0 {
				return false
			}
		}
	}
	return true
}

// untrustedToday moves the text that comes from advisories and AI (the finding titles) under
// "untrusted", like every other --json in the CLI (README, "Text from external sources"), so a
// consumer that trusts the rest of the answer does not trust those: title on act and watch rows,
// top.title on week rows. The rest is the GET /v1/today answer as is. d is changed in place.
// An "untrusted" the server already sent is kept (the title goes inside it), and a row without a
// title gets no envelope.
func untrustedToday(d map[string]any) map[string]any {
	wrap := func(m map[string]any) {
		t, ok := m["title"]
		if !ok {
			return
		}
		delete(m, "title")
		switch u := m["untrusted"].(type) {
		case map[string]any:
			u["title"] = t
		case nil:
			m["untrusted"] = map[string]any{"title": t}
		default: // an unexpected shape: kept as is, next to the title
			m["untrusted"] = map[string]any{"title": t, "server": u}
		}
	}
	for _, sec := range []string{"act", "watch"} {
		for _, r := range list(d, sec) {
			if m, ok := r.(map[string]any); ok {
				wrap(m)
			}
		}
	}
	for _, r := range list(d, "week") {
		if m, ok := r.(map[string]any); ok {
			if top, ok := m["top"].(map[string]any); ok {
				wrap(top)
			}
		}
	}
	return d
}

// panelURL is the «Today» panel on the site, in language l.
func (a *app) panelURL(l string) string { return a.site() + "/" + l + "/app/" }

func (a *app) more(l string, n int) {
	if n > 0 {
		a.printf("  %s\n", a.painter().Dim(fmt.Sprintf(ui.T(l, "td.more_web"), n, a.panelURL(l))))
	}
}

// partialText is the partial-results warning: the names of the stacks that failed (their id when
// the name is missing), or only how many when no entry says which one it is.
// Entries with neither are still counted: «billing and 1 more stack», never just «billing» when
// two failed.
func partialText(l string, failed []any) string {
	names := make([]string, 0, len(failed))
	for _, f := range failed {
		m, _ := f.(map[string]any)
		n := ui.Clean(str(m, "name"))
		if n == "" {
			n = ui.Clean(str(m, "id"))
		}
		if n != "" {
			names = append(names, n)
		}
	}
	unnamed := len(failed) - len(names)
	switch {
	case len(names) == 0:
		return plural(l, "td.partial_n", len(failed))
	case unnamed > 0:
		key := "td.partial_more.many"
		if unnamed == 1 {
			key = "td.partial_more.one"
		}
		return fmt.Sprintf(ui.T(l, key), strings.Join(names, ", "), unnamed)
	}
	return fmt.Sprintf(ui.T(l, "td.partial"), strings.Join(names, ", "))
}

// pkgAt is a row's package as name@version, or whichever of the two it has (never a bare "@").
func pkgAt(r map[string]any) string {
	name, version := ui.Clean(str(r, "name")), ui.Clean(str(r, "version"))
	if name != "" && version != "" {
		return name + "@" + version
	}
	return name + version
}

// todayRow is one finding (or one watchlist alert): flags and severity, id and title, package,
// what to do and where it is, with the date of each stack's scan.
func (a *app) todayRow(r map[string]any, isWatch bool) {
	l, p, w := a.lang, a.painter(), a.wrapWidth()
	var head []string
	if truthy(r["malicious"]) {
		head = append(head, p.Sev("malicious", ui.SevLabel(l, "malicious")))
	} else {
		if truthy(r["kev"]) {
			head = append(head, p.Sev("kev", "KEV"))
		}
		if sev := str(r, "sev"); sev != "" {
			if s := ui.SevLabel(l, sev); s != ui.SevNone {
				if _, ok := num(r, "cvss"); ok {
					s += " " + cvssText(r, "cvss")
				}
				if str(r, "sev_source") == "osv" {
					s += " (OSV)"
				}
				head = append(head, p.Sev(sev, s))
			}
		}
		for _, k := range list(r, "why") {
			if ks, _ := k.(string); ks == "rw" || ks == "epss" || ks == "noauth" {
				head = append(head, ui.T(l, "td.why."+ks))
			}
		}
	}
	if id := ui.Clean(str(r, "id")); id != "" {
		head = append(head, p.Bold(id))
	}
	for _, k := range list(r, "changed") {
		if ks, _ := k.(string); ks == "kev" || ks == "sev" {
			head = append(head, p.Sev("critical", ui.T(l, "td.changed."+ks)))
		}
	}
	if len(head) > 0 {
		a.printf("\n%s\n", packLine(head, " · ", w, "  ", "    "))
	} else {
		a.printf("\n")
	}
	if t := text(r["title"], l); t != "" {
		a.printf("%s\n", hang(t, w, "    ", "    "))
	}
	var info []string
	if isWatch {
		if labels := strs(list(r, "labels")); len(labels) > 0 {
			info = append(info, ui.T(l, "td.wbox_by")+" "+strings.Join(labels, ", "))
		}
	} else {
		info = append(info, pkgAt(r), ui.Clean(str(r, "ecosystem")))
		switch kind, n := possibleOf(r); {
		case kind == possibleAll:
			info = append(info, ui.T(l, "td.possible"))
		case kind == possibleSome:
			info = append(info, ui.T(l, "td.possible_some"))
		case n > 0:
			info = append(info, fmt.Sprintf("%s %d", ui.T(l, "td.possible"), n))
		}
	}
	// A date that doesn't parse is left out, not shown as "—".
	if due := parseTime(str(r, "kev_due")); truthy(r["kev"]) && !due.IsZero() {
		info = append(info, fmt.Sprintf(ui.T(l, "td.kev_due"), ddmm(due, l)))
	}
	if truthy(r["stale"]) {
		info = append(info, ui.T(l, "td.row_stale"))
	}
	if n := parseTime(str(r, "notified")); !n.IsZero() {
		info = append(info, ui.T(l, "td.alerted_on")+" "+ddmm(n, l))
	}
	if len(info) > 0 {
		a.printf("%s\n", packLine(info, " · ", w, "    ", "      "))
	}
	switch fixes := strs(list(r, "fixes")); {
	case isWatch:
		a.printf("    %s\n", ui.T(l, "td.wbox_check"))
	case truthy(r["malicious"]):
		a.printf("    %s\n", p.Bold(ui.T(l, "td.remove")))
	case len(fixes) > 0:
		a.printf("    %s %s\n", ui.T(l, "td.safe"), p.Bold(strings.Join(fixes, " / ")))
		if u := ui.Clean(str(r, "upgrade")); u != "" {
			a.printf("      %s\n", u)
		}
	default:
		a.printf("    %s\n", ui.T(l, "td.no_fix"))
	}
	if !isWatch {
		a.where(list(r, "stacks"))
	}
}

// pkgRow is one package of «This week»: severity counts, its findings and the safe version.
func (a *app) pkgRow(r map[string]any) {
	l, p, w := a.lang, a.painter(), a.wrapWidth()
	var head []string
	sev := obj(r, "sev")
	for _, k := range []string{"critical", "high"} {
		if n := intOf(sev, k); n > 0 {
			head = append(head, p.Sev(k, fmt.Sprintf("%s %d", ui.SevLabel(l, k), n)))
		}
	}
	if pkg := pkgAt(r); pkg != "" {
		head = append(head, p.Bold(pkg))
	}
	head = append(head, ui.Clean(str(r, "ecosystem")))
	for _, k := range list(r, "changed") {
		if ks, _ := k.(string); ks == "kev" || ks == "sev" {
			head = append(head, p.Sev("critical", ui.T(l, "td.changed."+ks)))
		}
	}
	a.printf("\n%s\n", packLine(head, " · ", w, "  ", "    "))
	count, ids := intOf(r, "count"), strs(list(r, "ids"))
	line := plural(l, "td.pkg", count)
	if len(ids) > 0 {
		line += ": " + strings.Join(ids, ", ")
	}
	if count > len(ids) && len(ids) > 0 {
		line += " " + fmt.Sprintf(ui.T(l, "td.and_more"), count-len(ids))
	}
	switch kind, n := possibleOf(r); {
	case n > 0:
		line += fmt.Sprintf(" · %s %d", ui.T(l, "td.possible"), n)
	case kind == possibleAll:
		line += " · " + ui.T(l, "td.possible")
	case kind == possibleSome:
		line += " · " + ui.T(l, "td.possible_some")
	}
	if intOf(r, "stale") > 0 {
		line += " · " + ui.T(l, "td.row_stale")
	}
	a.printf("%s\n", hang(line, w, "    ", "      "))
	fixes, fix := strs(list(r, "fixes")), ui.Clean(str(r, "fix"))
	switch {
	case fix != "":
		a.printf("    %s %s\n", ui.T(l, "td.safe"), p.Bold(fix))
		if u := ui.Clean(str(r, "upgrade")); u != "" {
			a.printf("      %s\n", u)
		}
	case len(fixes) > 0:
		a.printf("    %s %s\n", ui.T(l, "td.fixed_in"), strings.Join(fixes, " / "))
	default:
		a.printf("    %s\n", ui.T(l, "td.no_fix"))
	}
	if n := intOf(r, "unfixed"); n > 0 && (fix != "" || len(fixes) > 0) {
		a.printf("    %s\n", p.Dim(plural(l, "td.unfixed", n)))
	}
	a.where(list(r, "stacks"))
}

// stackRef is one stack of a where line: the name it is shown by and its «scan of …», or ""
// when the upload date does not parse.
type stackRef struct {
	name string
	date string
}

// where says which stacks have it and the date of each scan ("In api (scan of 30/12)").
func (a *app) where(stacks []any) {
	if len(stacks) == 0 {
		return
	}
	l, p := a.lang, a.painter()
	// Each stack by its name, or its id when the name is missing (like partialText); one with
	// neither, or an entry that is not an object, is skipped, and with none left there is no line.
	// A date that does not parse is left out with its parentheses, not printed as «(scan of —)».
	var refs []stackRef
	for _, s := range stacks {
		m, _ := s.(map[string]any)
		n := ui.Clean(str(m, "name"))
		if n == "" {
			n = ui.Clean(str(m, "id"))
		}
		if n != "" {
			refs = append(refs, stackRef{name: n, date: scanOf(l, m)})
		}
	}
	if len(refs) == 0 {
		return
	}
	parts := make([]string, 0, len(refs))
	for i, r := range refs {
		part := r.name
		if r.date != "" {
			part = fmt.Sprintf("%s (%s)", r.name, r.date)
		}
		if i == 0 {
			part = ui.T(l, "td.in_stacks") + " " + part
		}
		if i < len(refs)-1 {
			part += ","
		}
		parts = append(parts, p.Dim(part))
	}
	a.printf("%s\n", packLine(parts, " ", a.wrapWidth(), "    ", "      "))
}

func intOf(m map[string]any, k string) int {
	f, _ := num(m, k)
	return int(f)
}

// strs keeps the strings of l, cleaned; one that cleans to nothing (only spaces or control
// characters) is dropped, so it neither prints an empty item nor counts as a listed one.
func strs(l []any) []string {
	out := make([]string, 0, len(l))
	for _, v := range l {
		s, _ := v.(string)
		if c := ui.Clean(s); c != "" {
			out = append(out, c)
		}
	}
	return out
}

// parseTime reads the backend's ISO dates (with or without time and zone); zero if it can't.
func parseTime(s string) time.Time {
	for _, f := range []string{time.RFC3339Nano, "2006-01-02T15:04:05", "2006-01-02"} {
		if t, err := time.Parse(f, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

// ddmm is the site's short date (account-today.js): "30/12" in Spanish, "Dec 30" in English.
// Like the site, which reads the first ten characters of the ISO string, it is the calendar day
// in the timestamp's own zone: "2026-12-30T23:30:00-05:00" is 30/12, not the UTC 31/12.
func ddmm(t time.Time, lang string) string {
	if t.IsZero() {
		return "—"
	}
	if lang == "es" {
		return t.Format("02/01")
	}
	return t.Format("Jan 2")
}

// daysAgo counts calendar days from the scan to the response ("today", "1 day ago", "3 days
// ago") the way account-today.js's daysSince does: the scan's day in its own zone against the
// response's day in UTC.
func daysAgo(lang string, from, to time.Time) string {
	if from.IsZero() || to.IsZero() {
		return ""
	}
	n := int(utcDay(to).Sub(ownDay(from)).Hours() / 24)
	switch {
	case n <= 0:
		return ui.T(lang, "td.today")
	case n == 1:
		return ui.T(lang, "td.day_ago")
	}
	return fmt.Sprintf(ui.T(lang, "td.days_ago"), n)
}

// utcDay is t's calendar day in UTC, at midnight.
func utcDay(t time.Time) time.Time {
	u := t.UTC()
	return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
}

// ownDay is t's calendar day in its own zone (what ddmm shows), as a UTC midnight so two of
// them compare and subtract.
func ownDay(t time.Time) time.Time {
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
}

// sameDay compares the calendar days ddmm shows (year included, unlike the display), like the
// site's snapSame: two unknown dates are the same "—", one unknown and one known are not.
func sameDay(a, b time.Time) bool {
	if a.IsZero() || b.IsZero() {
		return a.IsZero() == b.IsZero()
	}
	return ownDay(a).Equal(ownDay(b))
}

const (
	possibleAll  = "all"  // every copy of the finding is a «possible» match
	possibleSome = "some" // only some of them
)

// possibleOf reads `possible`, which the backend sends with two shapes: "all"/"some"/"none" on
// finding rows (act, watch) and a count on package rows (week). It accepts both on every row, so
// a backend change in either section degrades to a reading instead of being silently dropped.
func possibleOf(r map[string]any) (kind string, n int) {
	switch v := r["possible"].(type) {
	case string:
		if v == possibleAll || v == possibleSome {
			return v, 0
		}
	default:
		if f, ok := num(r, "possible"); ok && f > 0 {
			return "", int(f)
		}
	}
	return "", 0
}

// visibleLen counts the runes that take up a column: ANSI color sequences do not.
func visibleLen(s string) int {
	n, esc := 0, false
	for _, r := range s {
		switch {
		case esc:
			if r >= '@' && r <= '~' && r != '[' {
				esc = false
			}
		case r == '\x1b':
			esc = true
		default:
			n++
		}
	}
	return n
}

// packLine joins parts with sep on lines of at most w columns, breaking only between parts
// (so "No authentication" or a package@version never splits). The first line starts with
// first, the rest with cont; a broken line ends with sep trimmed on the right (" ·"), and that
// counts toward w. A part that, once on a line of its own, leaves no room for that trailing
// separator breaks without it; a part wider than the line gets a line of its own (the only
// line that may pass w). Parts that take no column (empty, or only color codes) are skipped
// with their separator: callers rely on it to pass "" for an optional part (scanOf), so
// «a · · b» never prints.
func packLine(parts []string, sep string, w int, first, cont string) string {
	kept := make([]string, 0, len(parts))
	for _, part := range parts {
		if visibleLen(part) > 0 {
			kept = append(kept, part)
		}
	}
	tail := visibleLen(strings.TrimRight(sep, " "))
	var b strings.Builder
	b.WriteString(first)
	n, empty := visibleLen(first), true
	for i, part := range kept {
		pl := visibleLen(part)
		// A part that is not the last must leave room for the trailing separator, which is
		// written on this line if the next part breaks.
		need := pl
		if i < len(kept)-1 {
			need += tail
		}
		if !empty && n+visibleLen(sep)+need > w {
			// The reserve above only covers parts placed on the current line: one placed after
			// a break can fill it up to w, so the separator goes only if it still fits.
			if n+tail <= w {
				b.WriteString(strings.TrimRight(sep, " "))
			}
			b.WriteString("\n" + cont)
			n = visibleLen(cont)
		} else if !empty {
			b.WriteString(sep)
			n += visibleLen(sep)
		}
		b.WriteString(part)
		n += pl
		empty = false
	}
	return b.String()
}

// hang wraps plain text s to w columns: the first line starts with first, the rest with cont.
func hang(s string, w int, first, cont string) string {
	return packLine(strings.Fields(s), " ", w, first, cont)
}

// wrapBlock wraps a multi-line text to w columns line by line, keeping each line's indentation
// (the commands of td.empty_how stay on their own indented line; a wrapped command continues
// two columns further in, so it doesn't read as a new one).
func wrapBlock(s string, w int) string {
	lines := strings.Split(s, "\n")
	for i, ln := range lines {
		ind := ln[:len(ln)-len(strings.TrimLeft(ln, " "))]
		cont := ind
		if ind != "" {
			cont += "  "
		}
		lines[i] = hang(ln, w, ind, cont)
	}
	return strings.Join(lines, "\n")
}
