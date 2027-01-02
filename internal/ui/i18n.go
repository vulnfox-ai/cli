package ui

import (
	"sort"
	"strings"
)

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
		"scanq":        "se agotó el cupo diario de escaneos de la cuenta: %d por día, compartido por todas sus keys (CLI, Action, MCP y web)",
		"scanq_nolim":  "se agotó el cupo diario de escaneos de la cuenta",
		"scanq_reset":  "Se renueva a las %s UTC (en %s). No se reintenta solo: vuelve a correrlo entonces.",
		"scanq_when":   "Se renueva a las 00:00 UTC. No se reintenta solo: vuelve a correrlo entonces.",
		"rate_lim":     "límite de pedidos alcanzado (%d por %s)",
		"rate_lim0":    "límite de pedidos alcanzado",
		"retry_in":     "Reintenta en %s.",
		"per_minute":   "minuto",
		"per_day":      "día",
		"watch_empty":  "Tu watchlist está vacía.",
		"stacks_empty": "No tienes stacks.",
		"deleted":      "Borrado.",
		"col.url":      "URL", "col.state": "ESTADO", "col.last": "ÚLTIMA ENTREGA", "col.fails": "FALLOS",
		"col.ms": "MS", "col.when": "CUÁNDO",
		"hooks_empty":            "No tienes webhooks.",
		"hook_enabled":           "activo",
		"hook_disabled":          "desactivado",
		"hook_secret":            "Secreto del webhook %s (guárdalo ahora: no se vuelve a mostrar):",
		"hook_test_ok":           "Prueba enviada: respondió %v.",
		"hook_test_fail":         "La prueba falló: %v.",
		"hook_no_deliveries":     "Sin entregas en los últimos 7 días.",
		"sig_valid":              "Firma válida.",
		"sig_invalid":            "Firma inválida (o timestamp de más de 5 minutos).",
		"uploaded":               "Stack %s subido: %d componentes, %d hallazgos.",
		"reading_image":          "Leyendo la imagen %s (local, con Syft)…",
		"distro_unsupported":     "Aviso: %s no tiene soporte todavía; solo se revisaron los paquetes de lenguajes.",
		"summary_unfixed":        ", %d sin parche",
		"summary_hidden":         " (%d sin parche ocultos)",
		"no_fix":                 "sin parche",
		"disc_found":             "%d archivos de dependencias encontrados en %s.",
		"disc_none":              "No hay archivos de dependencias compatibles en %s: no se revisó nada.",
		"disc_not_scanned":       "Sin revisar:",
		"disc_errors":            "Con errores:",
		"disc_complete":          "Revisados %d archivos.",
		"disc_incomplete":        "Resultado incompleto: %d revisados (%d parciales), %d sin revisar, %d con errores.",
		"disc_truncated":         "Se cortó la búsqueda al llegar al límite de %d archivos de dependencias: súbelo con --max-files (hasta %d; cada archivo es un escaneo del cupo) o revisa los subdirectorios por separado.",
		"disc_truncated_entries": "Se cortó la búsqueda tras recorrer %d entradas de directorios (límite fijo): revisa los subdirectorios por separado o pasa los archivos de dependencias como argumentos.",
		"disc_stopped":           "Escaneo cortado por un 429 del servidor: %d archivos sin escanear y %d escaneados a medias.",
		"sarif_partial":          "No se escribió %s: el resultado quedó a medias y subirlo a code scanning cerraría las alertas de los archivos que no se escanearon.",
		"reason.quota":           "sin escanear: el servidor cortó por cupo (429)",
		"note.cut":               "cortado por cupo: se revisaron %d de %d partes del archivo",
		"note.invalid":           "%d componentes que el servidor no reconoció (no se revisaron)",
		"invalid_more":           "y %d más",
		"bad_limit":              "%s tiene que estar entre 1 y %d",
		"disc_failed":            "%d archivos no se pudieron revisar.",
		"disc_partial":           "parcial",
		"disc_truncated_depth":   "Se cortó la búsqueda al llegar al límite de %d niveles de directorios: súbelo con --max-depth (hasta %d) o revisa los más profundos por separado.",
		"disc_left_out":          "Fuera del repositorio (no se revisan):",
		"disc_ignored_dirs":      "%d directorios ignorados por .gitignore no se recorrieron (--include-ignored los incluye).",
		"disc_no_repo":           "Aviso: %s no está dentro de un repositorio git: se recorre todo el árbol, incluidos otros repositorios que haya adentro (sus .gitignore se respetan).",
		"scan_quota":             "Esto usa %d escaneos de tu cupo diario: uno por archivo, y uno más cada %d paquetes.",
		"scan_quota_over":        "Se usarían %d escaneos, más que --max-scans %d: no se envió nada. Revisa menos directorios o sube el límite.",
		"scan_confirm":           "¿Seguir? [s/N] ",
		"scan_cancelled":         "Cancelado: no se envió nada ni se usó cupo.",
		"reason.empty":           "archivo vacío",
		"reason.gitignored":      "ignorado por .gitignore",
		"reason.nested_repo":     "otro repositorio (tiene su propio .git): revísalo aparte con vulnfox scan <dir>",
		"note.direct_only":       "solo dependencias directas (para el árbol completo, un SBOM CycloneDX)",
		"note.unresolved":        "%d sin versión legible aquí (pom padre, BOM, propiedad o rango)",
		"note.nonregistry":       "%d de git, ruta local o URL, no revisadas",
		"note.unpinned":          "%d líneas sin == no revisadas (rangos, -e, URLs)",
		"reason.no_lockfile":     "sin lockfile: solo hay rangos de versión (%s)",
		"reason.unsupported":     "formato todavía no soportado (%s)",
		"reason.symlink":         "enlace simbólico, no se sigue",
		"reason.unreadable":      "no se pudo leer",
		"reason.no_pinned":       "ninguna versión fijada con ==",
		"reason.no_deps":         "no lista dependencias",
		"reason.no_checkable":    "ninguna dependencia con versión revisable",
		"err.malformed":          "no se pudo leer como %s",
		"err.too_large":          "pesa más de 5 MB",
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
		"scanq":        "daily scan quota of the account reached: %d per day, shared by all its keys (CLI, Action, MCP and web)",
		"scanq_nolim":  "daily scan quota of the account reached",
		"scanq_reset":  "It resets at %s UTC (in %s). Not retried automatically: run it again then.",
		"scanq_when":   "It resets at 00:00 UTC. Not retried automatically: run it again then.",
		"rate_lim":     "request limit reached (%d per %s)",
		"rate_lim0":    "request limit reached",
		"retry_in":     "Retry in %s.",
		"per_minute":   "minute",
		"per_day":      "day",
		"watch_empty":  "Your watchlist is empty.",
		"stacks_empty": "You have no stacks.",
		"deleted":      "Deleted.",
		"col.url":      "URL", "col.state": "STATE", "col.last": "LAST DELIVERY", "col.fails": "FAILURES",
		"col.ms": "MS", "col.when": "WHEN",
		"hooks_empty":            "You have no webhooks.",
		"hook_enabled":           "enabled",
		"hook_disabled":          "disabled",
		"hook_secret":            "Secret for webhook %s (save it now: it won't be shown again):",
		"hook_test_ok":           "Test sent: it replied %v.",
		"hook_test_fail":         "The test failed: %v.",
		"hook_no_deliveries":     "No deliveries in the last 7 days.",
		"sig_valid":              "Valid signature.",
		"sig_invalid":            "Invalid signature (or timestamp older than 5 minutes).",
		"uploaded":               "Stack %s uploaded: %d components, %d findings.",
		"reading_image":          "Reading image %s (locally, with Syft)…",
		"distro_unsupported":     "Note: %s is not supported yet; only language packages were checked.",
		"summary_unfixed":        ", %d without a fix",
		"summary_hidden":         " (%d without a fix hidden)",
		"no_fix":                 "no fix yet",
		"disc_found":             "Found %d dependency files under %s.",
		"disc_none":              "No supported dependency files under %s: nothing was checked.",
		"disc_not_scanned":       "Not scanned:",
		"disc_errors":            "Errors:",
		"disc_complete":          "%d files scanned.",
		"disc_incomplete":        "Incomplete result: %d scanned (%d partial), %d not scanned, %d with errors.",
		"disc_truncated":         "The search stopped at its limit of %d dependency files: raise it with --max-files (up to %d; each file is one scan of the quota) or scan subdirectories one by one.",
		"disc_truncated_entries": "The search stopped after %d directory entries (a fixed limit): scan subdirectories one by one or pass the dependency files as arguments.",
		"disc_stopped":           "Scan stopped by a 429 from the server: %d files not scanned and %d scanned halfway.",
		"sarif_partial":          "%s was not written: the result is partial, and uploading it to code scanning would close the alerts of the files that were not scanned.",
		"reason.quota":           "not scanned: the server stopped on a quota (429)",
		"note.cut":               "cut by the quota: %d of %d parts of the file were checked",
		"note.invalid":           "%d components the server did not recognize (not checked)",
		"invalid_more":           "and %d more",
		"bad_limit":              "%s must be between 1 and %d",
		"disc_failed":            "%d files could not be scanned.",
		"disc_partial":           "partial",
		"disc_truncated_depth":   "The search stopped at its limit of %d directory levels: raise it with --max-depth (up to %d) or scan the deeper ones on their own.",
		"disc_left_out":          "Outside the repository (not scanned):",
		"disc_ignored_dirs":      "%d directories ignored by .gitignore were not walked (--include-ignored adds them).",
		"disc_no_repo":           "Note: %s is not inside a git repository: the whole tree is walked, other repositories inside it included (their .gitignore files apply).",
		"scan_quota":             "This uses %d scans of your daily quota: one per file, plus one per %d packages.",
		"scan_quota_over":        "This would use %d scans, more than --max-scans %d: nothing was sent. Scan fewer directories or raise the limit.",
		"scan_confirm":           "Continue? [y/N] ",
		"scan_cancelled":         "Cancelled: nothing was sent and no quota was used.",
		"reason.empty":           "empty file",
		"reason.gitignored":      "ignored by .gitignore",
		"reason.nested_repo":     "another repository (it has its own .git): scan it on its own with vulnfox scan <dir>",
		"note.direct_only":       "direct dependencies only (for the full tree, a CycloneDX SBOM)",
		"note.unresolved":        "%d without a version readable here (parent pom, BOM, property or range)",
		"note.nonregistry":       "%d from git, a local path or a URL, not checked",
		"note.unpinned":          "%d lines without == not checked (ranges, -e, URLs)",
		"reason.no_lockfile":     "no lockfile: only version ranges (%s)",
		"reason.unsupported":     "format not supported yet (%s)",
		"reason.symlink":         "symbolic link, not followed",
		"reason.unreadable":      "could not be read",
		"reason.no_pinned":       "no versions pinned with ==",
		"reason.no_deps":         "lists no dependencies",
		"reason.no_checkable":    "no dependency with a version that can be checked",
		"err.malformed":          "could not be read as %s",
		"err.too_large":          "bigger than 5 MB",
	},
}

// text is key's own text in lang. A key mapped to "" or to spaces only counts as missing, not
// present: a text left blank by mistake would otherwise print «3 » with a dangling space and pass
// every check.
func text(lang, key string) (string, bool) {
	s, ok := texts[lang][key]
	return s, ok && strings.TrimSpace(s) != ""
}

// resolve is T's fallback chain: key's own text in lang, else in English.
func resolve(lang, key string) (string, bool) {
	if s, ok := text(lang, key); ok {
		return s, true
	}
	return text("en", key)
}

// T translates key into lang (falls back to English, then the key).
func T(lang, key string) string {
	if s, ok := resolve(lang, key); ok {
		return s
	}
	return key
}

// Resolves says whether T(lang, key) gives a real text, through the same fallback as T, rather
// than the raw key. Callers that pick between a key and something else use it instead of naming
// the default language themselves.
func Resolves(lang, key string) bool {
	_, ok := resolve(lang, key)
	return ok
}

// Has says whether key has a text of its own in lang, without T's fallback to English: a key
// missing in one language would otherwise pass unnoticed. A blank text is not one.
func Has(lang, key string) bool {
	_, ok := text(lang, key)
	return ok
}

// Langs are the languages with texts, sorted.
func Langs() []string {
	out := make([]string, 0, len(texts))
	for l := range texts {
		out = append(out, l)
	}
	sort.Strings(out)
	return out
}

// SevNone is what SevLabel returns when there is no severity to show.
const SevNone = "-"

// SevLabel is the translated severity label (SevNone when there is none).
func SevLabel(lang, sev string) string {
	switch sev {
	case "critical", "high", "medium", "low", "malicious":
		return T(lang, sev)
	case "", "none":
		return SevNone
	}
	return T(lang, "unknown")
}
