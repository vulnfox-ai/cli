package ui

// Texts of `vulnfox news` (the site's i18n "news").
func init() {
	add := func(lang string, m map[string]string) {
		for k, v := range m {
			texts[lang][k] = v
		}
	}
	add("es", map[string]string{
		"nw.empty":     "Todavía no hay noticias en este período.",
		"nw.more_cves": "%s y %d más",
		"nw.links":     "Títulos de cada medio, sin modificar. Links y resúmenes: --json (untrusted).",
	})
	add("en", map[string]string{
		"nw.empty":     "No news in this period yet.",
		"nw.more_cves": "%s and %d more",
		"nw.links":     "Titles belong to each outlet, unmodified. Links and summaries: --json (untrusted).",
	})
}
