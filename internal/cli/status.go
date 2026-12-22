package cli

import (
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/vulnfox-ai/cli/internal/ui"
)

// statusCmd is the site's "at a glance" box and its "Days without a critical CVE" counter, from
// the figures /v1/latest already has (one request).
func (a *app) statusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "At a glance: days without a critical CVE, exploited and new critical CVEs",
		Long: "At a glance, like the site: days since the last critical CVE (CVSS 9.0 or more) was published, " +
			"CVEs added to CISA KEV in the last 30 days, new critical CVEs in 7 days, and KEV totals.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.status(time.Now().UTC())
		},
	}
}

func (a *app) status(now time.Time) error {
	var latest map[string]any
	if err := a.client().Get(ctx(), "/latest", nil, &latest); err != nil {
		return a.explain(err)
	}
	fig := obj(latest, "figures")
	last := obj(latest, "last_critical")
	// Counted like the site's counter (app.js): whole UTC days since the publication date, so
	// it goes up every day even if the data was built earlier.
	days := -1
	if pub, err := time.Parse("2006-01-02", str(last, "published")); err == nil {
		today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
		days = max(0, int(today.Sub(pub).Hours()/24))
	}
	if a.json {
		out := map[string]any{"date": str(latest, "date"), "figures": fig, "last_critical": last}
		if days >= 0 {
			out["days_without_critical"] = days
		}
		return a.raw(out)
	}
	if fig == nil && last == nil {
		return errors.New(ui.T(a.lang, "st.none"))
	}
	l, p := a.lang, a.painter()
	line := func(label, value string) { a.printf("%s %s\n", p.Dim(fmt.Sprintf("%-32s", ui.T(l, label))), value) }
	count := func(k string) string {
		if n, ok := num(fig, k); ok {
			return fmt.Sprintf("%.0f", n)
		}
		return "-"
	}
	if days >= 0 {
		sev := "high"
		if days == 0 {
			sev = "critical"
		}
		line("st.days", p.Sev(sev, fmt.Sprint(days)))
		line("st.last", fmt.Sprintf(ui.T(l, "st.last_v"), ui.Clean(str(last, "id")), cvssText(last, "cvss"), str(last, "published")))
	}
	line("st.kev_30", p.Sev("kev", count("kev_30")))
	line("st.critical_7", count("critical_7"))
	line("st.ransomware", count("ransomware"))
	line("st.kev_total", count("kev_total"))
	if days >= 0 {
		a.printf("\n%s %s/%s/cve/%s/\n", p.Dim(ui.T(l, "more")+":"), a.site(), l, ui.Clean(str(last, "id")))
	}
	return nil
}

// legalCmd prints where the privacy policy and the terms are (the site's footer links).
func (a *app) legalCmd() *cobra.Command {
	var privacy, terms bool
	c := &cobra.Command{
		Use:   "legal [--privacy|--terms]",
		Short: "Where to read VulnFox's privacy policy and terms of use",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			pages := map[string]string{
				"privacy": fmt.Sprintf("%s/%s/privacy/", a.site(), a.lang),
				"terms":   fmt.Sprintf("%s/%s/terms/", a.site(), a.lang),
			}
			if privacy {
				delete(pages, "terms")
			}
			if terms {
				delete(pages, "privacy")
			}
			if a.json {
				return a.raw(pages)
			}
			for _, k := range []string{"privacy", "terms"} {
				if u, ok := pages[k]; ok {
					a.printf("%-22s %s\n", ui.T(a.lang, "st."+k), u)
				}
			}
			return nil
		},
	}
	c.Flags().BoolVar(&privacy, "privacy", false, "only the privacy policy")
	c.Flags().BoolVar(&terms, "terms", false, "only the terms of use")
	c.MarkFlagsMutuallyExclusive("privacy", "terms")
	return c
}
