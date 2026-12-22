package cli

import (
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/vulnfox-ai/cli/internal/ui"
)

// briefingCmd is the site's home page: a few stories of the day or the week, explained in two
// sentences, with the CVEs behind them. The API already sends both views in /v1/latest
// ("briefing", built by vt.briefing), so this is a single request.
func (a *app) briefingCmd() *cobra.Command {
	var today, week, subscribe bool
	c := &cobra.Command{
		Use:   "briefing [--today|--week|--subscribe]",
		Short: "The site's security briefing: the stories of the day or the week",
		Long: "The site's security briefing: the stories that matter, explained in two sentences, with the CVEs behind them.\n\n" +
			"--today (the default) is what happened since yesterday; --week the stories the most outlets covered in 7 days. " +
			"Titles and summaries come from external sources and AI: in --json they are under \"untrusted\".\n\n" +
			"--subscribe prints where to get it by email (the CLI never subscribes you or sends anything).",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if subscribe {
				return a.briefingSubscribe()
			}
			view := "day"
			if week {
				view = "week"
			}
			return a.briefing(view)
		},
	}
	f := c.Flags()
	f.BoolVar(&today, "today", false, "what happened since yesterday (default)")
	f.BoolVar(&week, "week", false, "the last 7 days")
	f.BoolVar(&subscribe, "subscribe", false, "where to get the briefing by email")
	c.MarkFlagsMutuallyExclusive("today", "week", "subscribe")
	return c
}

func (a *app) briefingSubscribe() error {
	url := fmt.Sprintf("%s/%s/briefing/", a.site(), a.lang)
	if a.json {
		return a.raw(map[string]any{"url": url})
	}
	a.printf("%s\n%s\n", ui.T(a.lang, "br.subscribe"), url)
	return nil
}

func (a *app) briefing(view string) error {
	var latest map[string]any
	if err := a.client().Get(ctx(), "/latest", nil, &latest); err != nil {
		return a.explain(err)
	}
	b := obj(obj(latest, "briefing"), view)
	if a.json {
		out := map[string]any{"view": view}
		for k, v := range b {
			out[k] = v
		}
		return a.raw(out)
	}
	l, p := a.lang, a.painter()
	count := func(key string, n int) string {
		if n == 1 {
			return fmt.Sprintf(ui.T(l, key+".one"), n)
		}
		return fmt.Sprintf(ui.T(l, key+".many"), n)
	}
	stories := list(b, "stories")
	n := len(stories)
	mins := max(1, int(math.Round(float64(n)*0.8)))
	if view == "week" {
		a.printf("%s\n", p.Bold(ui.T(l, "br.week_title")))
		a.printf(ui.T(l, "br.week_lede")+"\n", str(b, "first_day"), str(b, "day"), count("br.stories", n), mins)
	} else {
		wd := ""
		if d, err := time.Parse("2006-01-02", str(b, "day")); err == nil {
			wd = ui.T(l, fmt.Sprintf("br.wd.%d", d.Weekday()))
		}
		a.printf("%s\n", p.Bold(strings.TrimSpace(fmt.Sprintf(ui.T(l, "br.day_title"), wd))))
		a.printf(ui.T(l, "br.day_lede")+"\n", count("br.stories", n), mins)
	}
	if n == 0 {
		a.printf("\n%s\n", ui.T(l, "br.empty"))
		return nil
	}
	a.printf("%s\n", p.Dim(ui.T(l, "untrusted")))
	w := a.wrapWidth() - 3
	indent := func(s string) string { return "   " + strings.ReplaceAll(wrap(s, w), "\n", "\n   ") }
	for i, it := range stories {
		s, _ := it.(map[string]any)
		u := storyText(s, l)
		tag := a.storyTag(s, count)
		if view == "week" && str(s, "day") != "" {
			tag = str(s, "day") + " · " + tag
		}
		lvl := str(s, "level")
		a.printf("\n%2d. %s\n", i+1, p.Sev(lvl, tag))
		title := text(u["title"], l)
		if title == "" {
			title = str(s, "id")
		}
		a.printf("%s\n", p.Bold(indent(title)))
		body := text(u["text"], l)
		if body == "" && str(s, "type") == "cve" {
			if truthy(s["public_mechanism"]) {
				body = ui.T(l, "br.no_summary")
			} else {
				body = ui.T(l, "br.no_mechanism")
			}
		}
		if body != "" {
			a.printf("%s\n", indent(body))
		}
		var ids []string
		for _, c := range list(s, "cves") {
			if m, ok := c.(map[string]any); ok && str(m, "id") != "" {
				ids = append(ids, ui.Clean(str(m, "id")))
			}
		}
		link := fmt.Sprintf("%s/%s/incident/%s/", a.site(), l, ui.Clean(str(s, "id")))
		if str(s, "type") == "cve" {
			link = fmt.Sprintf("%s/%s/cve/%s/", a.site(), l, ui.Clean(str(s, "id")))
		}
		meta := strings.Join(append(ids, link), " · ")
		a.printf("   %s\n", p.Dim(meta))
	}
	if also := list(b, "also"); view == "week" && len(also) > 0 {
		var titles []string
		for _, it := range also {
			s, _ := it.(map[string]any)
			if t := text(storyText(s, l)["title"], l); t != "" {
				titles = append(titles, t)
			}
		}
		if len(titles) > 0 {
			a.printf("\n%s\n", wrap(ui.T(l, "br.also")+" "+strings.Join(titles, "; ")+".", w+3))
			a.printf("%s: %s/%s/incidents/\n", p.Dim(ui.T(l, "br.all")), a.site(), l)
		}
	}
	return nil
}

// storyText is the story's {title, text} in lang (English when that language is missing).
func storyText(s map[string]any, lang string) map[string]any {
	u := obj(s, "untrusted")
	if m := obj(u, lang); m != nil {
		return m
	}
	return obj(u, "en")
}

// storyTag is the line above the title, like the site: "Exploited · KEV · CVSS 9.8" for a CVE,
// "Ransomware · KEV · 3 outlets" for an incident.
func (a *app) storyTag(s map[string]any, count func(string, int) string) string {
	l := a.lang
	var parts []string
	if str(s, "type") == "cve" {
		if truthy(s["kev"]) {
			parts = append(parts, ui.T(l, "br.cve_kev"))
		} else {
			parts = append(parts, ui.T(l, "br.cve_critical"))
		}
		if _, ok := num(s, "cvss"); ok {
			parts = append(parts, "CVSS "+cvssText(s, "cvss"))
		}
		if truthy(s["rw"]) {
			parts = append(parts, ui.T(l, "br.ransomware"))
		}
		return strings.Join(parts, " · ")
	}
	kind := ui.Clean(str(s, "label"))
	if kind == "" {
		kind = ui.Clean(str(s, "kind"))
	}
	parts = append(parts, kindName(l, kind))
	if truthy(s["kev"]) {
		parts = append(parts, "KEV")
	}
	outlets, _ := num(s, "outlets")
	parts = append(parts, count("br.outlets", int(outlets)))
	return strings.Join(parts, " · ")
}

// kindName is the translated incident type when the incidents texts ("inc.kind.*") are there,
// else the API code itself ("breach"): the names live with `vulnfox incident`, not repeated here.
func kindName(lang, kind string) string {
	if kind == "" {
		kind = "other"
	}
	if s := ui.T(lang, "inc.kind."+kind); s != "inc.kind."+kind {
		return s
	}
	return kind
}
