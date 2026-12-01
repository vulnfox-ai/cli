package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"

	"github.com/spf13/cobra"

	"github.com/vulnfox-ai/cli/internal/image"
	"github.com/vulnfox-ai/cli/internal/ui"
)

var failLevels = []string{"none", "kev", "critical", "high", "medium", "low", "any"}

// rank orders severities for --fail-on (higher = worse).
var rank = map[string]int{"low": 1, "medium": 2, "high": 3, "critical": 4}

// batch is how many package URLs go in one /v1/scan request (the API takes up to 20,000).
const batch = 5000

// fails reports whether finding f reaches level. Malicious packages always fail; "possible"
// findings (version could not be compared) never do.
func fails(f map[string]any, level string) bool {
	if level == "none" {
		return false
	}
	if f["malicious"] == true {
		return true
	}
	if str(f, "status") != "affected" {
		return false
	}
	switch level {
	case "any":
		return true
	case "kev":
		return f["kev"] == true
	}
	return f["kev"] == true || rank[str(f, "sev")] >= rank[level]
}

// catalogFunc builds the inventory of an image (swapped in tests).
type catalogFunc func(ctx context.Context, ref, platform string) (*image.Inventory, error)

type scanJob struct {
	name    string
	distro  string // detected in an image
	bodies  []map[string]any
	isImage bool
}

type scanResult struct {
	job       scanJob
	findings  []any
	nComps    int
	distros   []string // distros the API could check
	hidden    int      // unfixed findings hidden by --ignore-unfixed
	rawResult []map[string]any
}

func (a *app) scanCmd() *cobra.Command {
	var failOn, platform, sbomOut, sarifOut, summaryOut string
	var purls, images []string
	var ignoreUnfixed bool
	c := &cobra.Command{
		Use:   "scan [file…]",
		Short: "Check lockfiles, SBOMs, container images or purls against OSV without saving anything",
		Long: "Check lockfiles, SBOMs, container images or package URLs against OSV and VulnFox (KEV,\n" +
			"EPSS) without saving anything. Formats: package-lock.json, requirements.txt, poetry.lock,\n" +
			"go.mod, Gemfile.lock, Cargo.lock, composer.lock, CycloneDX and SPDX (JSON).\n\n" +
			"--image reads the image locally with Syft (Docker or Podman daemon, a registry, or a\n" +
			"docker-archive:/oci-archive: tar) and sends only the package list. OS packages are checked\n" +
			"for Debian 11-13, Ubuntu 20.04-26.04 LTS, Alpine 3.19+ and Red Hat 8-10 (UBI); language\n" +
			"packages inside the image (jars, node_modules, site-packages…) too.\n\n" +
			"--fail-on exits with code 1 when an affected finding reaches the level: kev, critical\n" +
			"(includes KEV), high, medium, low or any. Malicious packages always fail; \"possible\"\n" +
			"findings (version could not be compared) never do. --ignore-unfixed hides findings that\n" +
			"have no fixed version yet. Errors exit with code 2.\n\n" +
			"For CI: --sarif-out writes SARIF 2.1.0 for GitHub code scanning and --summary-out a\n" +
			"Markdown table (appended when it is $GITHUB_STEP_SUMMARY).",
		Example: "  vulnfox scan package-lock.json\n  vulnfox scan go.mod requirements.txt --fail-on high\n" +
			"  vulnfox scan --image nginx:1.27 --ignore-unfixed --fail-on critical\n" +
			"  vulnfox scan --image docker-archive:app.tar --sbom-out app.cdx.json\n" +
			"  vulnfox scan package-lock.json --sarif-out vulnfox.sarif --summary-out \"$GITHUB_STEP_SUMMARY\"\n" +
			"  vulnfox scan --purl pkg:npm/lodash@4.17.20 --purl pkg:pypi/django@3.2.0",
		RunE: func(cmd *cobra.Command, args []string) error {
			if !slices.Contains(failLevels, failOn) {
				return &ExitError{2, fmt.Errorf("--fail-on must be one of %v", failLevels)}
			}
			if len(args) == 0 && len(purls) == 0 && len(images) == 0 {
				return &ExitError{2, errors.New("give at least one file, --image or --purl")}
			}
			if sbomOut != "" && len(images) != 1 {
				return &ExitError{2, errors.New("--sbom-out needs exactly one --image")}
			}
			cl, err := a.keyed()
			if err != nil {
				return err
			}
			var jobs []scanJob
			for _, f := range args {
				b, err := fileBody(f)
				if err != nil {
					return err
				}
				jobs = append(jobs, scanJob{name: f, bodies: []map[string]any{b}})
			}
			for _, ref := range images {
				fmt.Fprintf(a.env.Stderr, ui.T(a.lang, "reading_image")+"\n", ref)
				inv, err := a.catalog(cmd.Context(), ref, platform)
				if err != nil {
					return err
				}
				if sbomOut != "" {
					if err := writeSBOM(inv, sbomOut); err != nil {
						return err
					}
				}
				jobs = append(jobs, scanJob{name: ref, distro: inv.Distro, bodies: chunks(inv.PURLs), isImage: true})
			}
			if len(purls) > 0 {
				jobs = append(jobs, scanJob{name: "--purl", bodies: chunks(purls)})
			}
			failed := false
			var results []scanResult
			for _, j := range jobs {
				r := scanResult{job: j}
				distros := map[string]bool{}
				for _, body := range j.bodies {
					var res map[string]any
					if err := cl.Do(ctx(), http.MethodPost, "/scan", nil, body, &res); err != nil {
						return fmt.Errorf("%s: %w", j.name, a.explain(err))
					}
					r.rawResult = append(r.rawResult, res)
					n, _ := num(res, "n_components")
					r.nComps += int(n)
					for _, d := range list(res, "distros") {
						if s, ok := d.(string); ok {
							distros[s] = true
						}
					}
					for _, x := range list(res, "findings") {
						f, _ := x.(map[string]any)
						if ignoreUnfixed && f["unfixed"] == true && f["malicious"] != true {
							r.hidden++
							continue
						}
						r.findings = append(r.findings, f)
						if fails(f, failOn) {
							failed = true
						}
					}
				}
				for d := range distros {
					r.distros = append(r.distros, d)
				}
				slices.Sort(r.distros)
				results = append(results, r)
			}
			if sarifOut != "" {
				err := writeReport(sarifOut, false, func(w io.Writer) error { return writeSARIF(w, results, Version) })
				if err != nil {
					return &ExitError{2, err}
				}
			}
			if summaryOut != "" {
				appendTo := summaryOut == a.env.Getenv("GITHUB_STEP_SUMMARY")
				err := writeReport(summaryOut, appendTo, func(w io.Writer) error { return writeSummary(w, results, a.lang) })
				if err != nil {
					return &ExitError{2, err}
				}
			}
			if a.json {
				if err := a.scanJSON(results); err != nil {
					return err
				}
			} else {
				a.scanText(results)
			}
			if failed {
				return &ExitError{1, fmt.Errorf(ui.T(a.lang, "failed_on"), failOn)}
			}
			return nil
		},
	}
	f := c.Flags()
	f.StringVar(&failOn, "fail-on", "none", "exit 1 on findings at this level: kev, critical, high, medium, low, any")
	f.StringArrayVar(&purls, "purl", nil, "a package URL with version (repeatable)")
	f.StringArrayVar(&images, "image", nil, "a container image to scan (repeatable)")
	f.StringVar(&platform, "platform", "", "image platform, e.g. linux/arm64 (default: the image's or your machine's)")
	f.StringVar(&sbomOut, "sbom-out", "", "also save the image inventory as a CycloneDX JSON SBOM")
	f.BoolVar(&ignoreUnfixed, "ignore-unfixed", false, "hide findings with no fixed version yet")
	f.StringVar(&sarifOut, "sarif-out", "", "also write the findings as SARIF 2.1.0 (GitHub code scanning)")
	f.StringVar(&summaryOut, "summary-out", "", "also write a Markdown summary (e.g. $GITHUB_STEP_SUMMARY)")
	return c
}

func chunks(purls []string) []map[string]any {
	var out []map[string]any
	for i := 0; i < len(purls); i += batch {
		out = append(out, map[string]any{"components": purls[i:min(i+batch, len(purls))]})
	}
	if len(out) == 0 {
		out = append(out, map[string]any{"components": []string{}})
	}
	return out
}

func writeSBOM(inv *image.Inventory, path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if err := inv.WriteCycloneDX(f); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// counts summarizes findings like the API's "counts" (recomputed: batches and filters).
func counts(fs []any) map[string]int {
	c := map[string]int{"total": len(fs)}
	for _, x := range fs {
		f, _ := x.(map[string]any)
		if f["kev"] == true {
			c["kev"]++
		}
		if f["malicious"] == true {
			c["malicious"]++
		}
		if f["unfixed"] == true {
			c["unfixed"]++
		}
		c[str(f, "sev")]++
	}
	return c
}

func (a *app) scanText(results []scanResult) {
	p := a.painter()
	for i, r := range results {
		if len(results) > 1 || r.job.isImage {
			if i > 0 {
				a.printf("\n")
			}
			head := r.job.name
			if r.job.distro != "" {
				head += "  " + p.Dim("("+r.job.distro+")")
			}
			a.printf("%s\n", p.Bold(head))
		}
		if r.job.isImage && r.job.distro != "" && len(r.distros) == 0 {
			fmt.Fprintf(a.env.Stderr, ui.T(a.lang, "distro_unsupported")+"\n", r.job.distro)
		}
		if r.job.isImage && r.nComps == 0 && len(r.job.bodies) == 1 {
			a.printf("%s\n", ui.T(a.lang, "no_results"))
			continue
		}
		a.findings(r.findings)
		c := counts(r.findings)
		line := fmt.Sprintf(ui.T(a.lang, "summary_line"),
			r.nComps, c["total"], c["critical"], c["high"], c["kev"], c["malicious"])
		if c["unfixed"] > 0 {
			line += fmt.Sprintf(ui.T(a.lang, "summary_unfixed"), c["unfixed"])
		}
		if r.hidden > 0 {
			line += fmt.Sprintf(ui.T(a.lang, "summary_hidden"), r.hidden)
		}
		a.printf("\n%s\n", p.Dim(line))
	}
}

func (a *app) scanJSON(results []scanResult) error {
	var all []map[string]any
	for _, r := range results {
		c := counts(r.findings)
		out := map[string]any{
			"n_components": r.nComps,
			"distros":      r.distros,
			"counts":       c,
			"findings":     r.findings,
		}
		if r.job.isImage {
			out["image"] = r.job.name
			out["image_distro"] = r.job.distro
		}
		if len(r.rawResult) == 1 {
			if f, ok := r.rawResult[0]["format"]; ok {
				out["format"] = f
			}
		}
		if r.hidden > 0 {
			out["hidden_unfixed"] = r.hidden
		}
		all = append(all, map[string]any{"file": r.job.name, "result": out})
	}
	var v any = all
	if len(all) == 1 {
		v = all[0]["result"]
	}
	return a.raw(v)
}
