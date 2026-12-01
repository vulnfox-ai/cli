// Package ui renders tables, severity colors and translated labels for the terminal.
package ui

import (
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Clean makes text from external sources safe to print: control characters (ANSI escapes
// included) and bidi overrides become spaces, and runs of whitespace collapse.
func Clean(s string) string {
	var b strings.Builder
	space := false
	for _, r := range s {
		bad := unicode.IsControl(r) || (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) ||
			r == utf8.RuneError
		if bad || unicode.IsSpace(r) {
			if !space && b.Len() > 0 {
				b.WriteByte(' ')
			}
			space = true
			continue
		}
		space = false
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// Truncate cuts s to n runes with an ellipsis.
func Truncate(s string, n int) string {
	if n <= 0 || utf8.RuneCountInString(s) <= n {
		return s
	}
	if n == 1 {
		return "…"
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

// Colors for severities: the site's scale (orange is the brand, never a severity).
var sevRGB = map[string][3]int{
	"critical":  {0xff, 0x4d, 0x4f},
	"malicious": {0xff, 0x4d, 0x4f},
	"kev":       {0xff, 0x4d, 0x4f},
	"high":      {0xf5, 0xc5, 0x42},
	"medium":    {0x8f, 0xb3, 0xff},
	"low":       {0x8c, 0x8c, 0x8c},
}

// Painter colors text when enabled.
type Painter struct{ On bool }

// Sev paints s with the color of severity sev.
func (p Painter) Sev(sev, s string) string {
	c, ok := sevRGB[sev]
	if !p.On || !ok || s == "" {
		return s
	}
	bold := ""
	if sev == "critical" || sev == "malicious" || sev == "kev" {
		bold = "1;"
	}
	return fmt.Sprintf("\x1b[%s38;2;%d;%d;%dm%s\x1b[0m", bold, c[0], c[1], c[2], s)
}

// Dim paints s in a muted gray.
func (p Painter) Dim(s string) string {
	if !p.On || s == "" {
		return s
	}
	return "\x1b[2m" + s + "\x1b[0m"
}

// Bold paints s bold.
func (p Painter) Bold(s string) string {
	if !p.On || s == "" {
		return s
	}
	return "\x1b[1m" + s + "\x1b[0m"
}

// Cell is a table cell: plain text plus an optional severity color.
type Cell struct {
	Text string
	Sev  string // severity key for color, "" = none
	Dim  bool
}

// Table prints aligned columns. The last column is cut to fit width (0 = no limit).
type Table struct {
	Header []string
	Rows   [][]Cell
}

// Add appends a row.
func (t *Table) Add(cells ...Cell) { t.Rows = append(t.Rows, cells) }

// C is a plain cell.
func C(s string) Cell { return Cell{Text: s} }

// Render writes the table to w.
func (t *Table) Render(w io.Writer, p Painter, width int) {
	n := len(t.Header)
	widths := make([]int, n)
	for i, h := range t.Header {
		widths[i] = utf8.RuneCountInString(h)
	}
	for _, r := range t.Rows {
		for i := 0; i < n && i < len(r); i++ {
			widths[i] = max(widths[i], utf8.RuneCountInString(r[i].Text))
		}
	}
	if width > 0 && n > 0 {
		used := 0
		for i := 0; i < n-1; i++ {
			used += widths[i] + 2
		}
		widths[n-1] = min(widths[n-1], max(20, width-used))
	}
	line := func(cells []Cell, header bool) {
		var b strings.Builder
		for i := 0; i < n; i++ {
			var c Cell
			if i < len(cells) {
				c = cells[i]
			}
			txt := c.Text
			if i == n-1 {
				txt = Truncate(txt, widths[i])
			}
			pad := ""
			if i < n-1 {
				pad = strings.Repeat(" ", widths[i]-utf8.RuneCountInString(txt)+2)
			}
			switch {
			case header:
				txt = p.Dim(txt)
			case c.Sev != "":
				txt = p.Sev(c.Sev, txt)
			case c.Dim:
				txt = p.Dim(txt)
			}
			b.WriteString(txt + pad)
		}
		fmt.Fprintln(w, strings.TrimRight(b.String(), " "))
	}
	line(cellsOf(t.Header), true)
	for _, r := range t.Rows {
		line(r, false)
	}
}

func cellsOf(ss []string) []Cell {
	out := make([]Cell, len(ss))
	for i, s := range ss {
		out[i] = C(s)
	}
	return out
}
