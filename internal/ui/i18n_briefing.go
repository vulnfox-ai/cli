package ui

// Texts of `vulnfox briefing`. They are the site's (i18n "brief" and "briefing_page").
func init() {
	add := func(lang string, m map[string]string) {
		for k, v := range m {
			texts[lang][k] = v
		}
	}
	add("es", map[string]string{
		"br.day_title":   "Briefing del %s",
		"br.week_title":  "La semana en seguridad",
		"br.day_lede":    "Qué pasó desde ayer, en %s. Unos %d minutos con el café.",
		"br.week_lede":   "%s – %s · las %s que más medios cubrieron. Unos %d minutos.",
		"br.stories.one": "%d historia", "br.stories.many": "%d historias",
		"br.outlets.one": "%d medio", "br.outlets.many": "%d medios",
		"br.cve_kev":      "Explotada · KEV",
		"br.cve_critical": "Crítica",
		"br.ransomware":   "ransomware",
		"br.no_mechanism": "Todavía no se publicó cómo funciona.",
		"br.no_summary":   "Todavía no hay un resumen en español: la ficha tiene la descripción oficial.",
		"br.also":         "También esta semana:",
		"br.all":          "Todos los incidentes",
		"br.empty":        "Todavía no hay historias para este período. Vuelve en unas horas.",
		"br.subscribe":    "El briefing por email: todos los días a las 8 (UTC−3) o cada viernes. Gratis y sin cuenta. Suscríbete en:",
		"br.wd.0":         "domingo", "br.wd.1": "lunes", "br.wd.2": "martes", "br.wd.3": "miércoles",
		"br.wd.4": "jueves", "br.wd.5": "viernes", "br.wd.6": "sábado",
	})
	add("en", map[string]string{
		"br.day_title":   "%s's security briefing",
		"br.week_title":  "The week in security",
		"br.day_lede":    "What happened since yesterday, in %s. About %d minutes with your coffee.",
		"br.week_lede":   "%s – %s · the %s the most outlets covered. About %d minutes.",
		"br.stories.one": "%d story", "br.stories.many": "%d stories",
		"br.outlets.one": "%d outlet", "br.outlets.many": "%d outlets",
		"br.cve_kev":      "Exploited · KEV",
		"br.cve_critical": "Critical",
		"br.ransomware":   "ransomware",
		"br.no_mechanism": "How it works hasn't been made public yet.",
		"br.no_summary":   "No summary yet: the CVE page has the official description.",
		"br.also":         "Also this week:",
		"br.all":          "All incidents",
		"br.empty":        "No stories for this period yet. Check back in a few hours.",
		"br.subscribe":    "Get the briefing by email: daily at 8 am (UTC−3) or every Friday. Free, no account needed. Subscribe at:",
		"br.wd.0":         "Sunday", "br.wd.1": "Monday", "br.wd.2": "Tuesday", "br.wd.3": "Wednesday",
		"br.wd.4": "Thursday", "br.wd.5": "Friday", "br.wd.6": "Saturday",
	})
}
