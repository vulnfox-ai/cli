package ui

import "strings"

// Lang picks "es" or "en": explicit flag, then VULNFOX_LANG, LC_ALL, LC_MESSAGES, LANG.
func Lang(flag string, getenv func(string) string) string {
	for _, v := range []string{flag, getenv("VULNFOX_LANG"), getenv("LC_ALL"), getenv("LC_MESSAGES"), getenv("LANG")} {
		v = strings.ToLower(v)
		if v == "" || v == "c" || v == "posix" {
			continue
		}
		if strings.HasPrefix(v, "es") {
			return "es"
		}
		return "en"
	}
	return "en"
}

var texts = map[string]map[string]string{
	"es": {
		"critical": "Crítica", "high": "Alta", "medium": "Media", "low": "Baja",
		"malicious": "MALICIOSO", "unknown": "?", "none": "-",
		"col.id": "ID", "col.sev": "GRAVEDAD", "col.cvss": "CVSS", "col.kev": "KEV",
		"col.title": "TÍTULO", "col.type": "TIPO", "col.date": "FECHA", "col.added": "AÑADIDA",
		"col.vendor": "FABRICANTE", "col.source": "FUENTE", "col.cves": "CVE",
		"col.exploited": "EXPLOTADAS", "col.key": "CLAVE", "col.label": "NOMBRE",
		"col.versions": "VERSIONES", "col.name": "NOMBRE", "col.format": "FORMATO",
		"col.components": "COMPONENTES", "col.findings": "HALLAZGOS", "col.uploaded": "SUBIDO",
		"col.package": "PAQUETE", "col.version": "VERSIÓN", "col.fixed": "CORREGIDA",
		"col.status": "ESTADO",
		"type.cve":   "cve", "type.advisory": "boletín", "type.incident": "incidente", "type.news": "noticia",
		"possible": "posible", "affected": "afectada",
		"no_results":   "Sin resultados.",
		"published":    "Publicada",
		"epss":         "EPSS",
		"kev_added":    "En el KEV desde",
		"ransomware":   "usada en ransomware",
		"no_auth":      "sin autenticación",
		"needs_auth":   "requiere autenticación o acceso local",
		"product":      "Producto",
		"summary":      "Resumen",
		"fix":          "Versiones corregidas",
		"action":       "Qué hacer",
		"more":         "Más",
		"untrusted":    "(texto de fuentes externas)",
		"summary_line": "%d componentes, %d hallazgos: %d críticas, %d altas, %d en KEV, %d maliciosos",
		"failed_on":    "Hay hallazgos al nivel de --fail-on=%s.",
		"logged_in":    "Listo: key guardada en %s (cuenta %s).",
		"paste_key":    "Pega tu API key (vf_…; se crea en %s/app/): ",
		"logged_out":   "Key borrada de %s.",
		"no_key":       "Sin key. Crea una en %s/app/ y corre `vulnfox auth login`, o exporta VULNFOX_KEY.",
		"truncated":    "Aviso: resultado incompleto, se cortó tras %d páginas. Para leer más: --max-pages %d.",
		"key_from":     "Key %s… (de %s), cuenta %s",
		"quota":        "Cuota: %s pedidos restantes de %s por minuto",
		"watch_empty":  "Tu watchlist está vacía.",
		"stacks_empty": "No tienes stacks.",
		"deleted":      "Borrado.",
		"col.url":      "URL", "col.state": "ESTADO", "col.last": "ÚLTIMA ENTREGA", "col.fails": "FALLOS",
		"col.ms": "MS", "col.when": "CUÁNDO",
		"hooks_empty":        "No tienes webhooks.",
		"hook_enabled":       "activo",
		"hook_disabled":      "desactivado",
		"hook_secret":        "Secreto del webhook %s (guárdalo ahora: no se vuelve a mostrar):",
		"hook_test_ok":       "Prueba enviada: respondió %v.",
		"hook_test_fail":     "La prueba falló: %v.",
		"hook_no_deliveries": "Sin entregas en los últimos 7 días.",
		"sig_valid":          "Firma válida.",
		"sig_invalid":        "Firma inválida (o timestamp de más de 5 minutos).",
		"uploaded":           "Stack %s subido: %d componentes, %d hallazgos.",
		"reading_image":      "Leyendo la imagen %s (local, con Syft)…",
		"distro_unsupported": "Aviso: %s no tiene soporte todavía; solo se revisaron los paquetes de lenguajes.",
		"summary_unfixed":    ", %d sin parche",
		"summary_hidden":     " (%d sin parche ocultos)",
		"no_fix":             "sin parche",
	},
	"en": {
		"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low",
		"malicious": "MALICIOUS", "unknown": "?", "none": "-",
		"col.id": "ID", "col.sev": "SEVERITY", "col.cvss": "CVSS", "col.kev": "KEV",
		"col.title": "TITLE", "col.type": "TYPE", "col.date": "DATE", "col.added": "ADDED",
		"col.vendor": "VENDOR", "col.source": "SOURCE", "col.cves": "CVES",
		"col.exploited": "EXPLOITED", "col.key": "KEY", "col.label": "NAME",
		"col.versions": "VERSIONS", "col.name": "NAME", "col.format": "FORMAT",
		"col.components": "COMPONENTS", "col.findings": "FINDINGS", "col.uploaded": "UPLOADED",
		"col.package": "PACKAGE", "col.version": "VERSION", "col.fixed": "FIXED",
		"col.status": "STATUS",
		"type.cve":   "cve", "type.advisory": "advisory", "type.incident": "incident", "type.news": "news",
		"possible": "possible", "affected": "affected",
		"no_results":   "No results.",
		"published":    "Published",
		"epss":         "EPSS",
		"kev_added":    "In KEV since",
		"ransomware":   "used in ransomware",
		"no_auth":      "no authentication",
		"needs_auth":   "requires authentication or local access",
		"product":      "Product",
		"summary":      "Summary",
		"fix":          "Fixed versions",
		"action":       "What to do",
		"more":         "More",
		"untrusted":    "(text from external sources)",
		"summary_line": "%d components, %d findings: %d critical, %d high, %d in KEV, %d malicious",
		"failed_on":    "Findings at the --fail-on=%s level.",
		"logged_in":    "Done: key saved to %s (account %s).",
		"paste_key":    "Paste your API key (vf_…; create one at %s/app/): ",
		"logged_out":   "Key removed from %s.",
		"no_key":       "No key. Create one at %s/app/ and run `vulnfox auth login`, or export VULNFOX_KEY.",
		"truncated":    "Warning: incomplete result, stopped after %d pages. To read more: --max-pages %d.",
		"key_from":     "Key %s… (from %s), account %s",
		"quota":        "Quota: %s of %s requests left this minute",
		"watch_empty":  "Your watchlist is empty.",
		"stacks_empty": "You have no stacks.",
		"deleted":      "Deleted.",
		"col.url":      "URL", "col.state": "STATE", "col.last": "LAST DELIVERY", "col.fails": "FAILURES",
		"col.ms": "MS", "col.when": "WHEN",
		"hooks_empty":        "You have no webhooks.",
		"hook_enabled":       "enabled",
		"hook_disabled":      "disabled",
		"hook_secret":        "Secret for webhook %s (save it now: it won't be shown again):",
		"hook_test_ok":       "Test sent: it replied %v.",
		"hook_test_fail":     "The test failed: %v.",
		"hook_no_deliveries": "No deliveries in the last 7 days.",
		"sig_valid":          "Valid signature.",
		"sig_invalid":        "Invalid signature (or timestamp older than 5 minutes).",
		"uploaded":           "Stack %s uploaded: %d components, %d findings.",
		"reading_image":      "Reading image %s (locally, with Syft)…",
		"distro_unsupported": "Note: %s is not supported yet; only language packages were checked.",
		"summary_unfixed":    ", %d without a fix",
		"summary_hidden":     " (%d without a fix hidden)",
		"no_fix":             "no fix yet",
	},
}

// T translates key into lang (falls back to English, then the key).
func T(lang, key string) string {
	if s, ok := texts[lang][key]; ok {
		return s
	}
	if s, ok := texts["en"][key]; ok {
		return s
	}
	return key
}

// SevLabel is the translated severity label ("-" when unknown).
func SevLabel(lang, sev string) string {
	switch sev {
	case "critical", "high", "medium", "low", "malicious":
		return T(lang, sev)
	case "", "none":
		return "-"
	}
	return T(lang, "unknown")
}
