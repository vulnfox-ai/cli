package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/vulnfox-ai/cli/internal/ui"
)

// Reports for CI: SARIF 2.1.0 (GitHub code scanning) and a Markdown summary
// ($GITHUB_STEP_SUMMARY). Third-party text (titles, upgrade commands) is left out of both.

var sevScore = map[string]float64{"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 2.0, "malicious": 10}

func findingURL(id string) string {
	if strings.HasPrefix(id, "CVE-") {
		return "https://vulnfox.ai/en/cve/" + id + "/"
	}
	return "https://osv.dev/vulnerability/" + id
}

func sarifLevel(f map[string]any) string {
	sev := str(f, "sev")
	switch {
	case f["malicious"] == true, f["kev"] == true, sev == "critical", sev == "high":
		if str(f, "status") == "possible" {
			return "warning"
		}
		return "error"
	case sev == "medium":
		return "warning"
	}
	return "note"
}

// location is the file a result points at: the scanned file, or for an image the Dockerfile
// next to it when there is one (code scanning needs a path), else the image reference.
func location(r scanResult) string {
	if !r.job.isImage {
		return strings.TrimPrefix(r.job.name, "./")
	}
	if _, err := os.Stat("Dockerfile"); err == nil {
		return "Dockerfile"
	}
	return r.job.name
}

func writeSARIF(w io.Writer, results []scanResult, version string) error {
	rules := map[string]map[string]any{}
	var out []map[string]any
	for _, r := range results {
		loc := location(r)
		for _, x := range r.findings {
			f, _ := x.(map[string]any)
			id := ui.Clean(str(f, "id"))
			if id == "" {
				continue
			}
			sev := str(f, "sev")
			score := sevScore[sev]
			if c, ok := num(f, "cvss"); ok && c > 0 {
				score = c
			}
			if f["malicious"] == true {
				score = 10
			}
			if _, ok := rules[id]; !ok {
				rules[id] = map[string]any{
					"id":               id,
					"name":             id,
					"shortDescription": map[string]any{"text": id},
					"helpUri":          findingURL(id),
					"help":             map[string]any{"text": "Details: " + findingURL(id)},
					"properties": map[string]any{
						"security-severity": fmt.Sprintf("%.1f", score),
						"tags":              []string{"security", "vulnerability", "dependency"},
					},
				}
			}
			pkg := ui.Clean(str(f, "ecosystem") + "/" + str(f, "name"))
			ver := ui.Clean(str(f, "version"))
			msg := fmt.Sprintf("%s %s is affected by %s", pkg, ver, id)
			switch {
			case f["malicious"] == true:
				msg = fmt.Sprintf("%s %s is a known malicious package (%s): remove it", pkg, ver, id)
			case str(f, "fixed") != "":
				msg += ", fixed in " + ui.Clean(str(f, "fixed"))
			case f["unfixed"] == true:
				msg += ", no fixed version yet"
			}
			if f["kev"] == true {
				msg += " (exploited in the wild: CISA KEV)"
			}
			if str(f, "status") == "possible" {
				msg += " (possible: the version could not be compared)"
			}
			fp := sha256.Sum256([]byte(id + "|" + pkg + "|" + loc))
			out = append(out, map[string]any{
				"ruleId":  id,
				"level":   sarifLevel(f),
				"message": map[string]any{"text": msg},
				"locations": []any{map[string]any{"physicalLocation": map[string]any{
					"artifactLocation": map[string]any{"uri": loc},
					"region":           map[string]any{"startLine": 1},
				}}},
				"partialFingerprints": map[string]any{"vulnfox/v1": hex.EncodeToString(fp[:16])},
			})
		}
	}
	ids := make([]string, 0, len(rules))
	for id := range rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	ruleList := make([]any, 0, len(ids))
	for _, id := range ids {
		ruleList = append(ruleList, rules[id])
	}
	if out == nil {
		out = []map[string]any{}
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name":           "VulnFox",
				"informationUri": "https://vulnfox.ai/en/developers/",
				"version":        version,
				"rules":          ruleList,
			}},
			"results": out,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(doc)
}

// md escapes text for a Markdown table cell.
func md(s string) string {
	r := strings.NewReplacer("|", `\|`, "`", "'", "<", "&lt;", ">", "&gt;", "[", `\[`, "]", `\]`, "*", `\*`, "_", `\_`, "\n", " ")
	return r.Replace(ui.Clean(s))
}

// maxSummaryRows keeps the job summary readable (GitHub caps it at 1 MB anyway).
const maxSummaryRows = 50

func writeSummary(w io.Writer, results []scanResult, lang string) error {
	var b strings.Builder
	for _, r := range results {
		head := md(r.job.name)
		if r.job.distro != "" {
			head += " (" + md(r.job.distro) + ")"
		}
		c := counts(r.findings)
		fmt.Fprintf(&b, "### VulnFox: %s\n\n", head)
		fmt.Fprintf(&b, ui.T(lang, "summary_line"), r.nComps, c["total"], c["critical"], c["high"], c["kev"], c["malicious"])
		if r.hidden > 0 {
			fmt.Fprintf(&b, ui.T(lang, "summary_hidden"), r.hidden)
		}
		b.WriteString("\n\n")
		if len(r.findings) == 0 {
			continue
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n|---|---|---|---|---|---|\n",
			ui.T(lang, "col.sev"), ui.T(lang, "col.kev"), ui.T(lang, "col.id"),
			ui.T(lang, "col.package"), ui.T(lang, "col.version"), ui.T(lang, "col.fixed"))
		for i, x := range r.findings {
			if i == maxSummaryRows {
				fmt.Fprintf(&b, "\n… +%d\n", len(r.findings)-maxSummaryRows)
				break
			}
			f, _ := x.(map[string]any)
			id := ui.Clean(str(f, "id"))
			fixed := md(str(f, "fixed"))
			if fixed == "" && f["unfixed"] == true && f["malicious"] != true {
				fixed = ui.T(lang, "no_fix")
			}
			fmt.Fprintf(&b, "| %s | %s | [%s](%s) | %s | %s | %s |\n",
				ui.SevLabel(lang, str(f, "sev")), yes(f["kev"] == true), md(id), findingURL(id),
				md(str(f, "ecosystem")+"/"+str(f, "name")), md(str(f, "version")), fixed)
		}
		b.WriteString("\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// writeReport opens path for appending ($GITHUB_STEP_SUMMARY is shared by the steps of a job)
// or truncates it, and runs fn.
func writeReport(path string, appendTo bool, fn func(io.Writer) error) error {
	flags := os.O_CREATE | os.O_WRONLY | os.O_TRUNC
	if appendTo {
		flags = os.O_CREATE | os.O_WRONLY | os.O_APPEND
	}
	f, err := os.OpenFile(path, flags, 0o644)
	if err != nil {
		return err
	}
	if err := fn(f); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
