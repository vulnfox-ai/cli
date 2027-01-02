package ui

import (
	"bytes"
	"strconv"
	"strings"
	"testing"
)

func TestClean(t *testing.T) {
	cases := map[string]string{
		"plain":                      "plain",
		"a\x1b[31mred\x1b[0m":        "a [31mred [0m",
		"line\n\nbreak\ttab":         "line break tab",
		"rtl\u202eevil":              "rtl evil",
		"  spaces  ":                 "spaces",
		"bell\x07 and \x9b c1 codes": "bell and c1 codes",
	}
	for in, want := range cases {
		if got := Clean(in); got != want {
			t.Errorf("Clean(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLang(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if Lang("", env(map[string]string{"LANG": "es_AR.UTF-8"})) != "es" {
		t.Error("LANG es")
	}
	if Lang("en", env(map[string]string{"LANG": "es_AR.UTF-8"})) != "en" {
		t.Error("flag wins")
	}
	if Lang("", env(map[string]string{"LC_ALL": "C", "LANG": "es_ES"})) != "es" {
		t.Error("C is skipped")
	}
	if Lang("", env(nil)) != "en" {
		t.Error("default en")
	}
}

func TestTable(t *testing.T) {
	tb := Table{Header: []string{"ID", "SEV", "TITLE"}}
	tb.Add(C("CVE-1"), Cell{Text: "Crítica", Sev: "critical"}, C(strings.Repeat("x", 80)))
	var b bytes.Buffer
	tb.Render(&b, Painter{On: false}, 40)
	lines := strings.Split(strings.TrimSpace(b.String()), "\n")
	if lines[0] != "ID     SEV      TITLE" {
		t.Errorf("header %q", lines[0])
	}
	if !strings.HasSuffix(lines[1], "…") || len([]rune(lines[1])) > 40 {
		t.Errorf("row not cut to width: %q", lines[1])
	}
	b.Reset()
	tb.Render(&b, Painter{On: true}, 0)
	if !strings.Contains(b.String(), "\x1b[1;38;2;255;77;79mCrítica\x1b[0m  ") {
		t.Errorf("color or padding wrong: %q", b.String())
	}
}

func TestAcceptLanguage(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	for _, c := range []struct {
		flag string
		env  map[string]string
		want string
	}{
		{"", map[string]string{"LANG": "es_AR.UTF-8"}, "es-AR, es;q=0.9"},
		{"en", map[string]string{"LANG": "es_AR.UTF-8"}, "en"},
		{"", map[string]string{"LC_ALL": "C", "LANG": "es_ES@euro"}, "es-ES, es;q=0.9"},
		{"", map[string]string{"VULNFOX_LANG": "es"}, "es"},
		{"", map[string]string{"LANG": "C.UTF-8"}, ""},
		{"", map[string]string{"LANG": "garbage value\r\nX: y"}, ""},
		{"", nil, ""},
	} {
		if got := AcceptLanguage(c.flag, env(c.env)); got != c.want {
			t.Errorf("AcceptLanguage(%q, %v) = %q, want %q", c.flag, c.env, got, c.want)
		}
	}
}

// setText puts key's text in lang for one test, restoring what was there (or its absence) after.
// It mutates the package's shared texts, so a test that uses it must not call t.Parallel.
func setText(t *testing.T, lang, key, s string) {
	t.Helper()
	if texts[lang] == nil {
		t.Fatalf("unknown language %q", lang)
	}
	old, had := texts[lang][key]
	texts[lang][key] = s
	t.Cleanup(func() {
		if had {
			texts[lang][key] = old
		} else {
			delete(texts[lang], key)
		}
	})
}

// A text blanked by mistake, empty or spaces only, is missing, not present: Has and Resolves say
// false, so the tests that ask for a label fail instead of printing «3 » with a dangling space.
// Only the languages that have td.fig_act are blanked: one added without it is not this test's
// business (and TestTodayKeyListsHaveLabels does not guard td.fig_act either).
func TestBlankTextIsMissing(t *testing.T) {
	for _, blank := range []string{"", "  "} {
		t.Run(strconv.Quote(blank), func(t *testing.T) {
			var had []string
			for _, l := range Langs() {
				if !Has(l, "td.fig_act") {
					continue
				}
				had = append(had, l)
				setText(t, l, "td.fig_act", blank)
			}
			if len(had) == 0 {
				t.Fatal("no language has td.fig_act to blank")
			}
			// Blank in every language that had it: no own text, no fallback, T gives the raw key.
			for _, l := range had {
				if Has(l, "td.fig_act") {
					t.Errorf("%s: Has says a blank td.fig_act is present", l)
				}
				if Resolves(l, "td.fig_act") {
					t.Errorf("%s: Resolves says a blank td.fig_act resolves", l)
				}
				if got := T(l, "td.fig_act"); got != "td.fig_act" {
					t.Errorf("%s: T on a blank text = %q, want the raw key", l, got)
				}
			}
		})
	}
}

// Blank only in a translation: Has in that language says false, but Resolves says true and T
// falls back to the English text rather than printing "".
func TestBlankTranslationFallsBackToEnglish(t *testing.T) {
	setText(t, "es", "td.rest_unknown", "")
	if Has("es", "td.rest_unknown") {
		t.Error(`Has("es") says a blank td.rest_unknown is present`)
	}
	if !Resolves("es", "td.rest_unknown") {
		t.Error(`Resolves("es") is false although English has td.rest_unknown`)
	}
	if got, want := T("es", "td.rest_unknown"), T("en", "td.rest_unknown"); got != want {
		t.Errorf(`T("es") on a blank text = %q, want the English %q`, got, want)
	}
}

// Resolves follows T's fallback: a key only in English resolves in any language, which Has alone
// does not tell; a key in no language resolves in none, and T gives it back raw.
func TestResolves(t *testing.T) {
	const only = "test.only_en"
	setText(t, "en", only, "only in English")
	if Has("es", only) {
		t.Fatalf("Has(es, %s): the key should be missing in es", only)
	}
	if !Resolves("es", only) {
		t.Errorf("Resolves(es, %s) = false, want true through the English fallback", only)
	}
	if got := T("es", only); got != "only in English" {
		t.Errorf("T(es, %s) = %q", only, got)
	}
	for _, l := range Langs() {
		if Resolves(l, "test.nowhere") {
			t.Errorf("%s: Resolves says a key in no language resolves", l)
		}
	}
}
