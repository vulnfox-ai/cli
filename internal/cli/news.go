package cli

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/vulnfox-ai/cli/internal/ui"
)

// newsCmd is the site's News page: what security media publish, newest first, with the CVEs each
// story mentions. /v1/news is the same list (30 days), paginated.
func (a *app) newsCmd() *cobra.Command {
	var listFlag, today, withCVEs, search bool
	var days, limit, maxPages int
	var cve string
	c := &cobra.Command{
		Use:   "news [--list] [--today] [--with-cves]",
		Short: "Security news from the media VulnFox follows, with the CVEs each story mentions",
		Long: "Security news from the media VulnFox follows (English and Spanish), newest first, like the site's News page.\n\n" +
			"Titles, summaries and links belong to each outlet: in --json they are under \"untrusted\".",
		Example: "  vulnfox news --list --today\n  vulnfox news --with-cves --days 7\n  vulnfox news --cve CVE-2021-44228\n  vulnfox news --search ransomware",
		Args:    searchArgs(&search),
		RunE: func(cmd *cobra.Command, args []string) error {
			if days < 0 {
				return errors.New("--days must be 0 or more")
			}
			if limit < 1 {
				return fmt.Errorf("--limit must be 1 or more, not %d", limit)
			}
			if search {
				if err := onlySearch(cmd, "list", "today", "days", "with-cves", "cve", "max-pages"); err != nil {
					return err
				}
				return a.search(strings.Join(args, " "), []string{"news"}, limit)
			}
			if maxPages < 1 {
				return fmt.Errorf("--max-pages must be 1 or more, not %d", maxPages)
			}
			var since time.Time
			switch {
			case today:
				since = time.Now().UTC().Add(-24 * time.Hour)
			case days > 0:
				since = time.Now().UTC().AddDate(0, 0, -days)
			}
			id := strings.ToUpper(strings.TrimSpace(cve))
			if id != "" && !strings.HasPrefix(id, "CVE-") {
				return fmt.Errorf("--cve wants a CVE id (CVE-2024-1234), not %q", cve)
			}
			return a.listNews(since, withCVEs || id != "", id, limit, maxPages)
		},
	}
	f := c.Flags()
	f.BoolVar(&listFlag, "list", false, "list the news (what the command does anyway, as on the site)")
	f.BoolVar(&today, "today", false, "only the last 24 hours")
	f.IntVar(&days, "days", 0, "only the last N days (default: all, the API keeps 30)")
	f.BoolVar(&withCVEs, "with-cves", false, "only stories that mention a CVE (the site's \"With CVEs\")")
	f.StringVar(&cve, "cve", "", "only stories that mention this CVE")
	f.BoolVar(&search, "search", false, "search news only: the arguments are the words (like the site's search)")
	f.IntVarP(&limit, "limit", "n", 30, "max rows")
	f.IntVar(&maxPages, "max-pages", defaultMaxPages, "stop after N pages of 100 rows (warns if cut)")
	c.MarkFlagsMutuallyExclusive("today", "days")
	return c
}

func (a *app) listNews(since time.Time, withCVEs bool, cve string, limit, maxPages int) error {
	items := []map[string]any{} // never null in --json
	// The API sorts by publication, newest first, so the walk stops at --limit or once a page
	// reaches past --today/--days. That order is checked, not assumed: if a row comes out of
	// order it keeps reading.
	ordered, last := true, time.Time{}
	err := a.client().Walk(ctx(), "/news", nil, maxPages, func(rows []map[string]any) bool {
		older := false
		for _, it := range rows {
			pub, _ := time.Parse(time.RFC3339, str(it, "published"))
			if !last.IsZero() && pub.After(last) {
				ordered = false
			}
			last = pub
			if !since.IsZero() && pub.Before(since) {
				older = true
				continue
			}
			if withCVEs && len(list(it, "cves")) == 0 {
				continue
			}
			if cve != "" && !mentions(it, cve) {
				continue
			}
			items = append(items, it)
		}
		if !ordered {
			return true
		}
		return !older && len(items) < limit
	})
	truncated, err := a.partial(err, maxPages)
	if err != nil {
		return err
	}
	if len(items) > limit {
		items = items[:limit]
	}
	if a.json {
		return a.raw(map[string]any{"total": len(items), "items": items, "truncated": truncated})
	}
	if len(items) == 0 {
		a.printf("%s\n", ui.T(a.lang, "nw.empty"))
		return nil
	}
	t := ui.Table{Header: []string{
		ui.T(a.lang, "col.date"), ui.T(a.lang, "col.source"), ui.T(a.lang, "col.cves"), ui.T(a.lang, "col.title"),
	}}
	for _, it := range items {
		when := str(it, "published")
		if pub, err := time.Parse(time.RFC3339, when); err == nil {
			when = pub.UTC().Format("2006-01-02 15:04")
		}
		src := ui.Clean(str(it, "source"))
		if l := str(it, "lang"); l != "" && l != a.lang {
			src += " [" + strings.ToUpper(ui.Clean(l)) + "]"
		}
		var ids []string
		for _, x := range list(it, "cves") {
			if s, ok := x.(string); ok {
				ids = append(ids, ui.Clean(s))
			}
		}
		cves := strings.Join(ids, ", ")
		if len(ids) > 2 {
			cves = fmt.Sprintf(ui.T(a.lang, "nw.more_cves"), ids[0], len(ids)-1)
		}
		t.Add(ui.C(when), ui.C(src), ui.C(cves), ui.C(text(obj(it, "untrusted")["title"], a.lang)))
	}
	t.Render(a.out(), a.painter(), a.env.Width)
	fmt.Fprintln(a.env.Stderr, a.painter().Dim(ui.T(a.lang, "nw.links")))
	return nil
}

// mentions reports whether a news row names the CVE.
func mentions(it map[string]any, cve string) bool {
	for _, x := range list(it, "cves") {
		if s, _ := x.(string); strings.EqualFold(s, cve) {
			return true
		}
	}
	return false
}
