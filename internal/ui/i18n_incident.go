package ui

// Texts of `vulnfox incident`, the same labels as the incidents pages of the site.
func init() {
	add := func(lang string, m map[string]string) {
		for k, v := range m {
			texts[lang][k] = v
		}
	}
	add("es", map[string]string{
		"inc.col.updated": "ACTUALIZADO", "inc.col.kind": "TIPO", "inc.col.outlets": "MEDIOS",
		"inc.col.cve": "CVE", "inc.col.title": "INCIDENTE",
		"inc.kind.ransomware": "Ransomware", "inc.kind.breach": "Brecha de datos",
		"inc.kind.exploitation": "Explotación de falla", "inc.kind.supply_chain": "Cadena de suministro",
		"inc.kind.zero_day": "Zero-day", "inc.kind.active": "Explotación activa",
		"inc.kind.campaign": "Campaña", "inc.kind.ddos": "DDoS", "inc.kind.other": "Otro",
		"inc.sector.government": "Gobierno", "inc.sector.health": "Salud", "inc.sector.finance": "Finanzas",
		"inc.sector.education": "Educación", "inc.sector.technology": "Tecnología",
		"inc.sector.telecom": "Telecomunicaciones", "inc.sector.energy": "Energía",
		"inc.sector.manufacturing": "Industria", "inc.sector.retail": "Comercio",
		"inc.sector.transport": "Transporte", "inc.sector.media": "Medios", "inc.sector.defense": "Defensa",
		"inc.sector.other": "Otro", "inc.sector.unknown": "Sin datos",
		"inc.region.latam": "Latinoamérica", "inc.region.es": "España", "inc.region.na": "EE. UU. y Canadá",
		"inc.region.eu": "Europa", "inc.region.apac": "Asia-Pacífico", "inc.region.other": "Otras regiones",
		"inc.region.unknown": "Sin país",
		"inc.conf.confirmed": "Confirmado", "inc.conf.claimed": "Según el atacante",
		"inc.conf.reported": "Reportado por medios",
		"inc.outlets.one":   "%d medio", "inc.outlets.many": "%d medios",
		"inc.unknown_victim": "Varios afectados",
		"inc.victim":         "Afectado", "inc.actor": "Atacante", "inc.sector": "Sector", "inc.country": "País",
		"inc.first_seen": "Primera nota", "inc.updated": "Actualizado", "inc.sources": "Fuentes",
		"inc.patched": "parche disponible", "inc.not_tracked": "no está en VulnFox",
		"inc.no_summary":   "Todavía no hay resumen: mirá las fuentes.",
		"inc.empty":        "No hay incidentes con estos filtros.",
		"inc.rules":        "Solo enlazamos a medios: nunca a sitios de filtraciones ni de extorsión, y no publicamos datos de personas. Lo que no está confirmado se marca como tal.",
		"inc.not_found":    "No hay un incidente %s en los últimos 30 días (el sitio y la API guardan ese período).",
		"inc.bad_id":       "%q no es un ID de incidente (AAAAMMDD-xxxxxx). Para buscar por texto: vulnfox incident --search %s",
		"inc.shown":        "%d de %d incidentes (últimos 30 días).",
		"inc.search.shown": "%d de %d incidentes de la búsqueda.",
		"inc.search.capped": "La búsqueda devuelve como mucho %d incidentes: puede haber más. Agregá palabras, " +
			"o usá --search sin --global para filtrar todos los de los últimos 30 días.",
		"inc.search.capped_anon": "Sin cuenta la búsqueda devuelve como mucho %d incidentes: puede haber más. " +
			"Con cuenta, hasta %d: `vulnfox auth login`.",
		"inc.search.empty_kind": "La búsqueda devolvió %d incidentes, pero ninguno es de tipo %s. " +
			"Probá sin --kind.",
	})
	add("en", map[string]string{
		"inc.col.updated": "UPDATED", "inc.col.kind": "TYPE", "inc.col.outlets": "OUTLETS",
		"inc.col.cve": "CVE", "inc.col.title": "INCIDENT",
		"inc.kind.ransomware": "Ransomware", "inc.kind.breach": "Data breach",
		"inc.kind.exploitation": "Exploitation", "inc.kind.supply_chain": "Supply chain",
		"inc.kind.zero_day": "Zero-day", "inc.kind.active": "Active exploitation",
		"inc.kind.campaign": "Campaign", "inc.kind.ddos": "DDoS", "inc.kind.other": "Other",
		"inc.sector.government": "Government", "inc.sector.health": "Health", "inc.sector.finance": "Finance",
		"inc.sector.education": "Education", "inc.sector.technology": "Technology",
		"inc.sector.telecom": "Telecom", "inc.sector.energy": "Energy",
		"inc.sector.manufacturing": "Manufacturing", "inc.sector.retail": "Retail",
		"inc.sector.transport": "Transport", "inc.sector.media": "Media", "inc.sector.defense": "Defense",
		"inc.sector.other": "Other", "inc.sector.unknown": "Unknown",
		"inc.region.latam": "Latin America", "inc.region.es": "Spain", "inc.region.na": "US and Canada",
		"inc.region.eu": "Europe", "inc.region.apac": "Asia-Pacific", "inc.region.other": "Other regions",
		"inc.region.unknown": "No country",
		"inc.conf.confirmed": "Confirmed", "inc.conf.claimed": "Claimed by attacker",
		"inc.conf.reported": "Reported by media",
		"inc.outlets.one":   "%d outlet", "inc.outlets.many": "%d outlets",
		"inc.unknown_victim": "Multiple victims",
		"inc.victim":         "Victim", "inc.actor": "Attacker", "inc.sector": "Sector", "inc.country": "Country",
		"inc.first_seen": "First seen", "inc.updated": "Updated", "inc.sources": "Sources",
		"inc.patched": "patch available", "inc.not_tracked": "not in VulnFox",
		"inc.no_summary":   "No summary yet: see the sources.",
		"inc.empty":        "No incidents match these filters.",
		"inc.rules":        "We only link to news outlets: never to leak or extortion sites, and we never publish personal data. Unconfirmed claims are marked as such.",
		"inc.not_found":    "No incident %s in the last 30 days (the site and the API keep that period).",
		"inc.bad_id":       "%q is not an incident ID (YYYYMMDD-xxxxxx). To search by text: vulnfox incident --search %s",
		"inc.shown":        "%d of %d incidents (last 30 days).",
		"inc.search.shown": "%d of %d incidents from the search.",
		"inc.search.capped": "The search returns at most %d incidents: there may be more. Add words, " +
			"or use --search without --global to filter every incident of the last 30 days.",
		"inc.search.capped_anon": "Without an account the search returns at most %d incidents: there may be more. " +
			"With an account, up to %d: `vulnfox auth login`.",
		"inc.search.empty_kind": "The search returned %d incidents, but none of type %s. Try without --kind.",
	})
}
