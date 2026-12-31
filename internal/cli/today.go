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
			"It does not scan or save anything, and counts as one request against your key's quota.",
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
		return a.raw(d)
	}
	l, p, w := a.lang, a.painter(), a.wrapWidth()
	stacks, watch := list(d, "stacks"), list(d, "watch")
	watchCount := intOf(d, "watch_count")
	if len(stacks) == 0 && len(watch) == 0 && watchCount == 0 {
		a.printf("%s\n\n%s\n%s\n", p.Bold(ui.T(l, "td.title")), wrap(ui.T(l, "td.empty"), w), ui.T(l, "td.empty_how"))
		a.printf("\n%s %s/%s/app/\n", p.Dim(ui.T(l, "td.web")), a.site(), l)
		return nil
	}
	counts := obj(d, "counts")
	a.printf("%s\n%s\n", p.Bold(ui.T(l, "td.title")), p.Dim(wrap(ui.T(l, "td.note"), w)))

	// Partial results go first: below them, an empty list does not mean "nothing".
	failed := list(d, "failed")
	if len(failed) > 0 {
		names := make([]string, 0, len(failed))
		for _, f := range failed {
			if m, ok := f.(map[string]any); ok {
				names = append(names, ui.Clean(str(m, "name")))
			}
		}
		a.printf("\n%s\n", p.Sev("critical", wrap(fmt.Sprintf(ui.T(l, "td.partial"), strings.Join(names, ", ")), w)))
	}

	// The header that matters most: today's data against the versions of the scan.
	gen := parseTime(str(d, "generated"))
	a.printf("\n%s\n", p.Bold(ui.T(l, "td.fresh")))
	a.printf("  %s: %s\n", ui.T(l, "td.live_k"), fmt.Sprintf(ui.T(l, "td.live_v"), ddmm(gen, l), gen.UTC().Format("15:04")))
	if n := intOf(counts, "stale"); n > 0 {
		a.printf("    %s\n", p.Dim(plural(l, "td.stale", n)))
	} else {
		a.printf("    %s\n", p.Dim(ui.T(l, "td.live_p")))
	}
	if len(stacks) > 0 {
		from, to := parseTime(str(d, "oldest_analysis")), parseTime(str(d, "newest_analysis"))
		same := ddmm(from, l) == ddmm(to, l)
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
		a.printf("  %s: %s\n", ui.T(l, "td.snap_k"), snap)
		a.printf("    %s\n", p.Dim(wrap(ui.T(l, "td.snap_p"), w-4)))
	} else {
		a.printf("  %s: —\n    %s\n", ui.T(l, "td.snap_k"), p.Dim(ui.T(l, "td.no_stacks")))
	}

	// Figures: only the backend's counts.
	a.printf("\n%s %d · %s %d · %s %d · %s %d\n",
		ui.T(l, "td.fig_act"), intOf(counts, "act"), ui.T(l, "td.fig_kev"), intOf(counts, "kev"),
		ui.T(l, "td.fig_changed"), intOf(counts, "changed"), ui.T(l, "td.fig_week"), intOf(counts, "week"))

	// Act today.
	act := list(d, "act")
	if len(stacks) > 0 || len(act) > 0 {
		a.printf("\n%s\n%s\n", p.Bold(ui.T(l, "td.act_h")+fmt.Sprintf(" (%d)", intOf(counts, "act"))), p.Dim(wrap(ui.T(l, "td.act_help"), w)))
		if len(act) == 0 {
			key := "td.act_none"
			if len(failed) > 0 {
				key = "td.act_none_partial"
			}
			a.printf("  %s\n", wrap(ui.T(l, key), w-2))
		}
		for _, r := range act {
			if m, ok := r.(map[string]any); ok {
				a.todayRow(m, false)
			}
		}
		a.more(intOf(d, "act_more"))
	}

	// This week, by package.
	if week := list(d, "week"); len(week) > 0 {
		a.printf("\n%s\n%s\n", p.Bold(ui.T(l, "td.week_h")+fmt.Sprintf(" (%d)", intOf(counts, "week"))), p.Dim(wrap(ui.T(l, "td.week_help"), w)))
		for _, r := range week {
			if m, ok := r.(map[string]any); ok {
				a.pkgRow(m)
			}
		}
		a.more(intOf(d, "week_more"))
	}

	// The rest, only as numbers.
	rest, parts := obj(counts, "rest"), []string{}
	for _, k := range []string{"medium", "low"} {
		if n := intOf(rest, k); n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, strings.ToLower(ui.SevLabel(l, k))))
		}
	}
	if n := intOf(rest, "unknown"); n > 0 {
		parts = append(parts, fmt.Sprintf("%d %s", n, ui.T(l, "td.rest_unknown")))
	}
	if len(parts) > 0 {
		a.printf("\n%s\n", p.Dim(wrap(fmt.Sprintf(ui.T(l, "td.rest"), strings.Join(parts, " · ")), w)))
	}

	// Watchlist: only what monitoring already alerted in the window.
	days := intOf(d, "watch_days")
	if len(watch) > 0 {
		a.printf("\n%s\n%s\n", p.Bold(ui.T(l, "td.wbox_h")+fmt.Sprintf(" (%d)", intOf(counts, "watch"))), p.Dim(wrap(fmt.Sprintf(ui.T(l, "td.wbox_help"), days), w)))
		for _, r := range watch {
			if m, ok := r.(map[string]any); ok {
				a.todayRow(m, true)
			}
		}
		a.more(intOf(d, "watch_more"))
	} else if watchCount > 0 {
		a.printf("\n%s\n", p.Dim(fmt.Sprintf(ui.T(l, "td.wquiet"), days)))
	}

	if len(stacks) > 0 {
		a.printf("\n%s\n%s\n", p.Bold(ui.T(l, "td.stacks_h")), p.Dim(ui.T(l, "td.stacks_help")))
		for _, s := range stacks {
			m, _ := s.(map[string]any)
			a.printf("  %s  %s · %s · %s\n", ui.Clean(str(m, "id")), ui.Clean(str(m, "name")),
				fmt.Sprintf(ui.T(l, "td.scan_of"), ddmm(parseTime(str(m, "uploaded")), l)),
				fmt.Sprintf(ui.T(l, "td.components"), intOf(m, "components")))
		}
	}
	a.printf("\n%s %s/%s/app/\n", p.Dim(ui.T(l, "td.web")), a.site(), l)
	return nil
}

func (a *app) more(n int) {
	if n > 0 {
		a.printf("  %s\n", a.painter().Dim(fmt.Sprintf(ui.T(a.lang, "td.more_web"), n, a.site()+"/"+a.lang+"/app/")))
	}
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
		if sev := str(r, "sev"); sev != "" && ui.SevLabel(l, sev) != "-" {
			s := ui.SevLabel(l, sev)
			if _, ok := num(r, "cvss"); ok {
				s += " " + cvssText(r, "cvss")
			}
			if str(r, "sev_source") == "osv" {
				s += " (OSV)"
			}
			head = append(head, p.Sev(sev, s))
		}
		for _, k := range list(r, "why") {
			if ks, _ := k.(string); ks == "rw" || ks == "epss" || ks == "noauth" {
				head = append(head, ui.T(l, "td.why."+ks))
			}
		}
	}
	id := ui.Clean(str(r, "id"))
	head = append(head, p.Bold(id))
	for _, k := range list(r, "changed") {
		if ks, _ := k.(string); ks == "kev" || ks == "sev" {
			head = append(head, p.Sev("critical", ui.T(l, "td.changed."+ks)))
		}
	}
	a.printf("\n  %s\n", strings.Join(head, " · "))
	if t := text(r["title"], l); t != "" {
		a.printf("    %s\n", wrap(t, w-4))
	}
	var info []string
	if isWatch {
		if labels := strs(list(r, "labels")); len(labels) > 0 {
			info = append(info, ui.T(l, "td.wbox_by")+" "+strings.Join(labels, ", "))
		}
	} else {
		info = append(info, ui.Clean(str(r, "name"))+"@"+ui.Clean(str(r, "version")), ui.Clean(str(r, "ecosystem")))
		if pv := str(r, "possible"); pv == "all" || pv == "some" {
			info = append(info, ui.T(l, "td.possible"))
		}
	}
	if truthy(r["kev"]) && str(r, "kev_due") != "" {
		info = append(info, fmt.Sprintf(ui.T(l, "td.kev_due"), ddmm(parseTime(str(r, "kev_due")), l)))
	}
	if truthy(r["stale"]) {
		info = append(info, ui.T(l, "td.stale"))
	}
	if n := str(r, "notified"); n != "" {
		info = append(info, ui.T(l, "td.alerted_on")+" "+ddmm(parseTime(n), l))
	}
	if len(info) > 0 {
		a.printf("    %s\n", strings.Join(info, " · "))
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
	l, p := a.lang, a.painter()
	var head []string
	sev := obj(r, "sev")
	for _, k := range []string{"critical", "high"} {
		if n := intOf(sev, k); n > 0 {
			head = append(head, p.Sev(k, fmt.Sprintf("%s %d", ui.SevLabel(l, k), n)))
		}
	}
	head = append(head, p.Bold(ui.Clean(str(r, "name"))+"@"+ui.Clean(str(r, "version"))), ui.Clean(str(r, "ecosystem")))
	for _, k := range list(r, "changed") {
		if ks, _ := k.(string); ks == "kev" || ks == "sev" {
			head = append(head, p.Sev("critical", ui.T(l, "td.changed."+ks)))
		}
	}
	a.printf("\n  %s\n", strings.Join(head, " · "))
	count, ids := intOf(r, "count"), strs(list(r, "ids"))
	line := plural(l, "td.pkg", count) + ": " + strings.Join(ids, ", ")
	if count > len(ids) {
		line += " " + fmt.Sprintf(ui.T(l, "td.and_more"), count-len(ids))
	}
	if n := intOf(r, "possible"); n > 0 {
		line += fmt.Sprintf(" · %s %d", ui.T(l, "td.possible"), n)
	}
	if intOf(r, "stale") > 0 {
		line += " · " + ui.T(l, "td.stale")
	}
	a.printf("    %s\n", line)
	fixes := strs(list(r, "fixes"))
	switch fix := ui.Clean(str(r, "fix")); {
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
	if n := intOf(r, "unfixed"); n > 0 && (str(r, "fix") != "" || len(fixes) > 0) {
		a.printf("    %s\n", p.Dim(plural(l, "td.unfixed", n)))
	}
	a.where(list(r, "stacks"))
}

// where says which stacks have it and the date of each scan ("In api (scan of 30/12)").
func (a *app) where(stacks []any) {
	if len(stacks) == 0 {
		return
	}
	l := a.lang
	parts := make([]string, 0, len(stacks))
	for _, s := range stacks {
		m, _ := s.(map[string]any)
		parts = append(parts, fmt.Sprintf("%s (%s)", ui.Clean(str(m, "name")),
			fmt.Sprintf(ui.T(l, "td.scan_of"), ddmm(parseTime(str(m, "uploaded")), l))))
	}
	a.printf("    %s\n", a.painter().Dim(ui.T(l, "td.in_stacks")+" "+strings.Join(parts, ", ")))
}

func intOf(m map[string]any, k string) int {
	f, _ := num(m, k)
	return int(f)
}

func strs(l []any) []string {
	out := make([]string, 0, len(l))
	for _, v := range l {
		if s, ok := v.(string); ok && s != "" {
			out = append(out, ui.Clean(s))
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
func ddmm(t time.Time, lang string) string {
	if t.IsZero() {
		return "—"
	}
	t = t.UTC()
	if lang == "es" {
		return t.Format("02/01")
	}
	return t.Format("Jan 2")
}

// daysAgo counts UTC days from the scan to the response ("today", "1 day ago", "3 days ago").
func daysAgo(lang string, from, to time.Time) string {
	if from.IsZero() || to.IsZero() {
		return ""
	}
	day := func(t time.Time) time.Time {
		u := t.UTC()
		return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
	}
	n := int(day(to).Sub(day(from)).Hours() / 24)
	switch {
	case n <= 0:
		return ui.T(lang, "td.today")
	case n == 1:
		return ui.T(lang, "td.day_ago")
	}
	return fmt.Sprintf(ui.T(lang, "td.days_ago"), n)
}
