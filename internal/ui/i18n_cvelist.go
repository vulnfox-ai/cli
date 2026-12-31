package ui

// Texts of `vulnfox cve --list`. The "why" labels are the site's (i18n "why").
func init() {
	add := func(lang string, m map[string]string) {
		for k, v := range m {
			texts[lang][k] = v
		}
	}
	add("es", map[string]string{
		"cl.col.published": "PUBLICADA", "cl.col.why": "POR QUÉ",
		"cl.why.crit": "Crítica", "cl.why.noauth": "Sin autenticación", "cl.why.rw": "Ransomware",
		"cl.why.new": "Reciente", "cl.why.kev": "Explotada", "cl.why.epss": "EPSS alto",
		"cl.empty_urgent": "Nada urgente para parchear ahora.",
		"cl.empty_new":    "Ninguna CVE de esa gravedad publicada en los últimos 14 días.",
		"cl.bad_sev":      "--severity %q: con --new solo hay critical y high (la lista del sitio no tiene otras)",
		"cl.shown":        "%d de %d CVE (más con --limit)",
		"cl.empty_list":   "Ninguna CVE con esos filtros.",
		"cl.col.date":     "FECHA",
	})
	add("en", map[string]string{
		"cl.col.published": "PUBLISHED", "cl.col.why": "WHY",
		"cl.why.crit": "Critical", "cl.why.noauth": "No auth needed", "cl.why.rw": "Ransomware",
		"cl.why.new": "Recent", "cl.why.kev": "Exploited", "cl.why.epss": "High EPSS",
		"cl.empty_urgent": "Nothing urgent to patch right now.",
		"cl.empty_new":    "No CVE of that severity published in the last 14 days.",
		"cl.bad_sev":      "--severity %q: --new only has critical and high (the site's list has no others)",
		"cl.shown":        "%d of %d CVEs (more with --limit)",
		"cl.empty_list":   "No CVE matches those filters.",
		"cl.col.date":     "DATE",
	})
}
