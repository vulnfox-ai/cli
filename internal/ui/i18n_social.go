package ui

// Texts of `vulnfox social`. Labels and "time ago" are the site's (i18n "trending" and "ago").
func init() {
	add := func(lang string, m map[string]string) {
		for k, v := range m {
			texts[lang][k] = v
		}
	}
	add("es", map[string]string{
		"so.col.people": "PERSONAS", "so.col.posts": "POSTS", "so.col.last": "ÚLTIMO",
		"so.unknown": "(todavía no está en VulnFox)",
		"so.empty":   "Todavía no hay posts sobre CVE en este período.",
		"so.shown":   "%d de %d CVE (más con --limit)",
		"so.ago.min": "hace %d min", "so.ago.h": "hace %d h", "so.ago.d": "hace %d d",
	})
	add("en", map[string]string{
		"so.col.people": "PEOPLE", "so.col.posts": "POSTS", "so.col.last": "LAST",
		"so.unknown": "(not in VulnFox yet)",
		"so.empty":   "No posts about CVEs in this period yet.",
		"so.shown":   "%d of %d CVEs (more with --limit)",
		"so.ago.min": "%d min ago", "so.ago.h": "%d h ago", "so.ago.d": "%d d ago",
	})
}
