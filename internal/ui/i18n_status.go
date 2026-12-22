package ui

// Texts of `vulnfox status` and `vulnfox legal` (the site's i18n "nocrit", "brief" and "legal").
func init() {
	add := func(lang string, m map[string]string) {
		for k, v := range m {
			texts[lang][k] = v
		}
	}
	add("es", map[string]string{
		"st.days":       "Días sin un CVE crítico",
		"st.last":       "Último crítico",
		"st.last_v":     "%s · CVSS %s · publicado el %s",
		"st.kev_30":     "Explotadas, últimos 30 días",
		"st.critical_7": "Críticas nuevas, 7 días",
		"st.ransomware": "En el KEV, usadas en ransomware",
		"st.kev_total":  "En el KEV, total",
		"st.none":       "La API no devolvió el resumen de la portada.",
		"st.privacy":    "Política de privacidad",
		"st.terms":      "Términos de uso",
	})
	add("en", map[string]string{
		"st.days":       "Days without a critical CVE",
		"st.last":       "Last critical",
		"st.last_v":     "%s · CVSS %s · published %s",
		"st.kev_30":     "Exploited, last 30 days",
		"st.critical_7": "New critical, 7 days",
		"st.ransomware": "In KEV, used in ransomware",
		"st.kev_total":  "In KEV, total",
		"st.none":       "The API did not return the home page summary.",
		"st.privacy":    "Privacy policy",
		"st.terms":      "Terms of use",
	})
}
