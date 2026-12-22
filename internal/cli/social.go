package cli

import (
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/vulnfox-ai/cli/internal/ui"
)

// socialWindows are the site's trending periods (vt.trending.WINDOWS), in its order.
var socialWindows = []string{"24h", "7d", "30d"}

// socialCmd mirrors the site's Trending page ($ vulnfox social --list --hot --window 24h): the CVEs
// the most people are talking about on Bluesky, from /v1/trending in one request.
func (a *app) socialCmd() *cobra.Command {
	var window string
	var limit int
	var listFlag, hotFlag bool
	c := &cobra.Command{
		Use:     "social [--list] [--hot] [--window 24h|7d|30d]",
		Aliases: []string{"trending"},
		Short:   "CVEs trending on social media: the most people talking about them on Bluesky",
		Long: "CVEs trending on social media, like the site's Trending page: the CVEs the most people\n" +
			"are talking about on Bluesky. People are counted, not posts; accounts labeled bot or spam,\n" +
			"automated feeds (more than 5 CVE posts a day) and posts naming more than 3 CVEs are left out.",
		Example: "  vulnfox social --list --hot\n  vulnfox social --window 7d -n 10\n  vulnfox social --json",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !slices.Contains(socialWindows, window) {
				return fmt.Errorf("--window %q: use 24h, 7d or 30d", window)
			}
			if cmd.Flags().Changed("limit") && limit < 1 {
				return fmt.Errorf("--limit must be 1 or more, not %d", limit)
			}
			var d map[string]any
			if err := a.client().Get(ctx(), "/trending", nil, &d); err != nil {
				return a.explain(err)
			}
			rows := []map[string]any{} // never null in --json
			for _, r := range list(obj(d, "windows"), window) {
				if m, ok := r.(map[string]any); ok {
					rows = append(rows, m)
				}
			}
			total := len(rows)
			if limit > 0 && len(rows) > limit {
				rows = rows[:limit]
			}
			if a.json {
				return a.raw(map[string]any{"window": window, "generated": str(d, "generated"),
					"source": str(d, "source"), "total": total, "items": rows})
			}
			l := a.lang
			if len(rows) == 0 {
				a.printf("%s\n", ui.T(l, "so.empty"))
				return nil
			}
			t := ui.Table{Header: []string{"#", ui.T(l, "col.id"), ui.T(l, "col.sev"), ui.T(l, "col.kev"),
				ui.T(l, "so.col.people"), ui.T(l, "so.col.posts"), ui.T(l, "so.col.last"), ui.T(l, "col.title")}}
			now := time.Now()
			for i, r := range rows {
				people, _ := num(r, "people")
				posts, _ := num(r, "posts")
				sev, title := str(r, "sev"), text(r["title"], l)
				sevText := ""
				if truthy(r["known"]) {
					sevText = ui.SevLabel(l, sev)
					if cv := cvssOrBlank(r); cv != "" {
						sevText += " " + cv
					}
				}
				titleCell := ui.C(title)
				if !truthy(r["known"]) {
					titleCell = ui.Cell{Text: ui.T(l, "so.unknown"), Dim: true}
				}
				kev := ""
				if truthy(r["kev"]) {
					kev = "KEV"
				}
				t.Add(ui.Cell{Text: strconv.Itoa(i + 1), Dim: true}, ui.Cell{Text: str(r, "id"), Sev: sev},
					ui.Cell{Text: sevText, Sev: sev}, ui.Cell{Text: kev, Sev: "kev"},
					ui.C(fmt.Sprintf("%.0f", people)), ui.C(fmt.Sprintf("%.0f", posts)),
					ui.Cell{Text: ago(str(r, "last"), now, l), Dim: true}, titleCell)
			}
			t.Render(a.out(), a.painter(), a.env.Width)
			if total > len(rows) {
				fmt.Fprintf(a.env.Stderr, ui.T(l, "so.shown")+"\n", len(rows), total)
			}
			return nil
		},
	}
	f := c.Flags()
	f.BoolVar(&listFlag, "list", false, "list trending CVEs (the default; kept for the site's header)")
	f.BoolVar(&hotFlag, "hot", false, "most people first (the only order, like the site)")
	f.StringVar(&window, "window", "24h", "period: 24h, 7d or 30d")
	f.IntVarP(&limit, "limit", "n", 0, "max rows (default: all, up to 50 like the site)")
	return c
}

// ago is the site's short "time ago" (vt.render.ago): "5 min ago", "3 h ago", "2 d ago".
func ago(iso string, now time.Time, lang string) string {
	t, err := time.Parse(time.RFC3339, iso)
	if err != nil {
		return ""
	}
	mins := max(0, int(now.Sub(t).Minutes()))
	switch {
	case mins < 60:
		return fmt.Sprintf(ui.T(lang, "so.ago.min"), max(1, mins))
	case mins < 48*60:
		return fmt.Sprintf(ui.T(lang, "so.ago.h"), mins/60)
	}
	return fmt.Sprintf(ui.T(lang, "so.ago.d"), mins/(60*24))
}
