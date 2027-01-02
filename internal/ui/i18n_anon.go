package ui

import (
	"regexp"
	"strings"
)

// Texts of the access without login (no key: /v1/anon/…, per-IP daily allowance).
func init() {
	add := func(lang string, m map[string]string) {
		for k, v := range m {
			texts[lang][k] = v
		}
	}
	add("es", map[string]string{
		"anon.mode":    "Sin cuenta (acceso sin login, cupo diario por IP).",
		"anon.left":    "Te quedan %d de %d %s de hoy.",
		"anon.query":   "consultas",
		"anon.scan":    "escaneos",
		"anon.cut":     "Sin cuenta las listas traen solo la primera página.",
		"anon.login":   "Con cuenta, tu cupo completo: `vulnfox auth login`.",
		"anon.limited": "Se agotó el cupo sin login. Corre `vulnfox auth login` para seguir.",
		"anon.ci": "En GitHub Actions el escaneo necesita una API key: los runners salen por IPs compartidas, " +
			"así que el cupo sin login (por IP) lo comparten proyectos ajenos y uno solo lo agota para todos. " +
			"Crea una key en %s/app/ y pásala como secreto en VULNFOX_KEY (la Action de VulnFox ya la pide).",
	})
	add("en", map[string]string{
		"anon.mode":    "No account (access without login, daily allowance per IP).",
		"anon.left":    "%d of %d %s left today.",
		"anon.query":   "queries",
		"anon.scan":    "scans",
		"anon.cut":     "Without an account lists bring only the first page.",
		"anon.login":   "With an account, your full quota: `vulnfox auth login`.",
		"anon.limited": "The allowance without login ran out. Run `vulnfox auth login` to keep going.",
		"anon.ci": "On GitHub Actions scanning needs an API key: runners share IP addresses, so the " +
			"allowance without login (per IP) is shared with unrelated projects and one of them spends it for all. " +
			"Create a key at %s/app/ and pass it as the VULNFOX_KEY secret (the VulnFox action already asks for it).",
	})
}

var localeTag = regexp.MustCompile(`^([a-z]{2,3})(?:[_-]([a-z]{2}|\d{3}))?$`)

// AcceptLanguage is the Accept-Language for the API, from the same sources as Lang (--lang,
// $VULNFOX_LANG, $LC_ALL, $LC_MESSAGES, $LANG): es_AR.UTF-8 → "es-AR, es;q=0.9", en → "en".
// C, POSIX or nothing gives "" (no header: the server answers in English).
func AcceptLanguage(flag string, getenv func(string) string) string {
	for _, v := range []string{flag, getenv("VULNFOX_LANG"), getenv("LC_ALL"), getenv("LC_MESSAGES"), getenv("LANG")} {
		v = strings.ToLower(strings.TrimSpace(v))
		if i := strings.IndexAny(v, ".@"); i >= 0 {
			v = v[:i]
		}
		if v == "" || v == "c" || v == "posix" {
			continue
		}
		m := localeTag.FindStringSubmatch(v)
		if m == nil {
			continue
		}
		if m[2] == "" {
			return m[1]
		}
		return m[1] + "-" + strings.ToUpper(m[2]) + ", " + m[1] + ";q=0.9"
	}
	return ""
}
