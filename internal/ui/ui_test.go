package ui

import (
	"bytes"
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
