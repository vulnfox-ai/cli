package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/vulnfox-ai/cli/internal/api"
	"github.com/vulnfox-ai/cli/internal/discover"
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
	// Dependency files: format, how it was sent (upload or local) and what it left out.
	format     string
	mode       string
	notes      discover.Notes
	discovered bool // found by walking a directory
}

type scanResult struct {
	job       scanJob
	findings  []any
	nComps    int
	distros   []string // distros the API could check
	hidden    int      // unfixed findings hidden by --ignore-unfixed
	rawResult []map[string]any
	// invalid counts the components the server did not recognize (n_invalid); invalidSample
	// holds the first ones with the reason. An old server sends neither: 0.
	invalid       int
	invalidSample []any
	// cut counts the requests of this file not sent because a 429 stopped the run.
	cut int
}

// partial is true when the file was not checked in full: the parser left packages out, the
// server rejected some, or a quota stopped it halfway.
func (r scanResult) partial() bool {
	return r.job.notes.Partial() || r.invalid > 0 || r.cut > 0
}

// maxInvalidSample is how many rejected components are kept per file.
const maxInvalidSample = 20

func (a *app) scanCmd() *cobra.Command {
	var failOn, platform, sbomOut, sarifOut, summaryOut string
	var purls, images []string
	var ignoreUnfixed, includeIgnored, yes bool
	var maxScans, maxDepth, maxFiles int
	c := &cobra.Command{
		Use:   "scan [file|dir…]",
		Short: "Check a repository, lockfiles, SBOMs, container images or purls against OSV without saving anything",
		Long: "Check lockfiles, SBOMs, container images or package URLs against OSV and VulnFox (KEV,\n" +
			"EPSS) without saving anything. Formats: package-lock.json, requirements.txt, poetry.lock,\n" +
			"go.mod, Gemfile.lock, Cargo.lock, composer.lock, CycloneDX and SPDX (JSON), plus pom.xml,\n" +
			"gradle.lockfile (and Gradle 4.8-5 gradle/dependency-locks), yarn.lock, pnpm-lock.yaml,\n" +
			"uv.lock and Pipfile.lock (read here; only package URLs are sent).\n\n" +
			"Without files (or with a directory) it walks the tree, subprojects included, and checks\n" +
			"every dependency file it finds. It skips .git, node_modules, vendor, virtual environments\n" +
			"and build output, does not follow symbolic links and never runs project code. Inside a git\n" +
			"repository it applies .gitignore (--include-ignored scans ignored files too) and does not\n" +
			"enter nested repositories; it stops at 25 directory levels (--max-depth, up to 100) or 200\n" +
			"dependency files (--max-files, up to 1000) and says which limit it reached. Files it\n" +
			"cannot check (no lockfile, unsupported format, empty, parse errors) are listed; with any\n" +
			"error the exit code is 2, and a partial result is never reported as complete.\n\n" +
			"Each dependency file is one scan of the daily quota (plus one per 5,000 packages): the count\n" +
			"is shown before sending, a terminal asks from 10 scans on (--yes skips the question) and\n" +
			"--max-scans N refuses to send more than N, for CI. If a quota runs out (429) halfway, what\n" +
			"was already scanned is shown, the rest is listed as not scanned, no SARIF is written and the\n" +
			"exit code is 2. Components the server did not recognize are counted and shown.\n\n" +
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
		Example: "  vulnfox scan\n  vulnfox scan services/api --fail-on high\n" +
			"  vulnfox scan package-lock.json\n  vulnfox scan go.mod requirements.txt --fail-on high\n" +
			"  vulnfox scan --image nginx:1.27 --ignore-unfixed --fail-on critical\n" +
			"  vulnfox scan --image docker-archive:app.tar --sbom-out app.cdx.json\n" +
			"  vulnfox scan package-lock.json --sarif-out vulnfox.sarif --summary-out \"$GITHUB_STEP_SUMMARY\"\n" +
			"  vulnfox scan --purl pkg:npm/lodash@4.17.20 --purl pkg:pypi/django@3.2.0",
		RunE: func(cmd *cobra.Command, args []string) error {
			if !slices.Contains(failLevels, failOn) {
				return &ExitError{2, fmt.Errorf("--fail-on must be one of %v", failLevels)}
			}
			if maxDepth < 0 || maxDepth > discover.CeilingDepth {
				return &ExitError{2, fmt.Errorf(ui.T(a.lang, "bad_limit"), "--max-depth", discover.CeilingDepth)}
			}
			if maxFiles < 0 || maxFiles > discover.CeilingFiles {
				return &ExitError{2, fmt.Errorf(ui.T(a.lang, "bad_limit"), "--max-files", discover.CeilingFiles)}
			}
			if sbomOut != "" && len(images) != 1 {
				return &ExitError{2, errors.New("--sbom-out needs exactly one --image")}
			}
			// No input at all: walk the current directory. A directory argument is walked too.
			var roots, files []string
			if len(args) == 0 && len(purls) == 0 && len(images) == 0 {
				roots = []string{"."}
			}
			for _, arg := range args {
				if st, err := os.Stat(arg); err == nil && st.IsDir() {
					roots = append(roots, arg)
				} else {
					files = append(files, arg)
				}
			}
			// Without a key the scan goes without login (per-IP allowance, smaller batches), except
			// on GitHub Actions: CI (and the VulnFox action) always scans with a key, shared runner
			// IPs would spend the allowance of strangers.
			cl := a.client()
			if cl.Key == "" && a.env.Getenv("GITHUB_ACTIONS") == "true" {
				return &ExitError{2, fmt.Errorf(ui.T(a.lang, "anon.ci"), a.site())}
			}
			var jobs []scanJob
			for _, f := range files {
				if format, ok := localFormat(f); ok {
					job, reason, err := a.manifestJob(f, format, discover.Local)
					if err != nil {
						return &ExitError{2, fmt.Errorf("%s: %s", f, a.fileError(f, format, err).Text)}
					}
					if reason != "" {
						return &ExitError{2, fmt.Errorf("%s: %s", f, a.skipText(reason, format))}
					}
					jobs = append(jobs, *job)
					continue
				}
				b, err := fileBody(f)
				if err != nil {
					return err
				}
				jobs = append(jobs, scanJob{name: f, bodies: []map[string]any{b}})
			}
			var disc *discovery
			if len(roots) > 0 {
				disc = &discovery{}
				for _, root := range roots {
					found, err := a.walk(root, disc, discover.Options{IncludeIgnored: includeIgnored, MaxDepth: maxDepth, MaxFiles: maxFiles})
					if err != nil {
						return &ExitError{2, err}
					}
					jobs = append(jobs, found...)
				}
				fmt.Fprintf(a.env.Stderr, ui.T(a.lang, "disc_found")+"\n", disc.found, strings.Join(disc.roots, ", "))
				if disc.found == 0 {
					a.discoveryText(disc, nil)
					return &ExitError{2, fmt.Errorf(ui.T(a.lang, "disc_none"), strings.Join(disc.roots, ", "))}
				}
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
				jobs = append(jobs, scanJob{name: ref, distro: inv.Distro, bodies: chunks(inv.PURLs, a.batch()), isImage: true})
			}
			if len(purls) > 0 {
				jobs = append(jobs, scanJob{name: "--purl", bodies: chunks(purls, a.batch())})
			}
			if err := a.checkQuota(jobs, disc, maxScans, yes); err != nil {
				return err
			}
			failed := false
			var results []scanResult
			// stopErr is a 429 that came after something was already scanned (and charged):
			// what was scanned is still reported, the rest is listed as not scanned.
			var stopErr error
			var stopped []scanJob
			for ji, j := range jobs {
				r := scanResult{job: j}
				distros := map[string]bool{}
				skip := false
				for bi, body := range j.bodies {
					var res map[string]any
					if err := cl.Do(ctx(), http.MethodPost, "/scan", nil, body, &res); err != nil {
						if rateLimited(err) && (len(results) > 0 || bi > 0) {
							stopErr = err
							if bi > 0 {
								r.cut = len(j.bodies) - bi
							} else {
								skip = true
								stopped = append(stopped, j)
							}
							break
						}
						if !j.discovered || fatal(err) {
							// Nothing scanned yet: stop with no result and no retry (a spent
							// quota stays spent).
							a.quotaSummary(summaryOut, err)
							return fmt.Errorf("%s: %w", j.name, a.explain(err))
						}
						// One file failing does not stop a repository scan; it is listed.
						var e *api.Error
						if errors.As(err, &e) && e.Code == "no_components" {
							disc.skipped = append(disc.skipped, fileNote{Path: j.name, Format: j.format,
								Reason: "no_deps", Text: a.skipText("no_deps", j.format)})
						} else {
							disc.errors = append(disc.errors, a.fileError(j.name, j.format, err))
						}
						skip = true
						break
					}
					r.rawResult = append(r.rawResult, res)
					n, _ := num(res, "n_components")
					r.nComps += int(n)
					bad, _ := num(res, "n_invalid")
					r.invalid += int(bad)
					for _, x := range list(res, "invalid") {
						if len(r.invalidSample) < maxInvalidSample {
							r.invalidSample = append(r.invalidSample, x)
						}
					}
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
				if !skip {
					for d := range distros {
						r.distros = append(r.distros, d)
					}
					slices.Sort(r.distros)
					results = append(results, r)
				}
				if stopErr != nil {
					stopped = append(stopped, jobs[ji+1:]...)
					break
				}
			}
			stopText := ""
			if stopErr != nil {
				stopText = a.stopText(stopErr, stopped, results)
				for _, j := range stopped {
					n := fileNote{Path: j.name, Format: j.format, Reason: "quota", Text: ui.T(a.lang, "reason.quota")}
					if disc != nil {
						disc.skipped = append(disc.skipped, n)
					} else {
						fmt.Fprintf(a.env.Stderr, "%s: %s\n", ui.Clean(j.name), n.Text)
					}
				}
				if disc != nil {
					disc.stopped = stopText
				}
				if sarifOut != "" {
					// GitHub closes the alerts missing from an upload: a partial SARIF would
					// close those of the files that were never scanned.
					fmt.Fprintf(a.env.Stderr, ui.T(a.lang, "sarif_partial")+"\n", sarifOut)
					sarifOut = ""
				}
			}
			if sarifOut != "" {
				err := writeReport(sarifOut, false, func(w io.Writer) error { return writeSARIF(w, results, Version) })
				if err != nil {
					return &ExitError{2, err}
				}
			}
			if summaryOut != "" {
				appendTo := summaryOut == a.env.Getenv("GITHUB_STEP_SUMMARY")
				err := writeReport(summaryOut, appendTo, func(w io.Writer) error {
					if err := writeSummary(w, results, a.lang); err != nil {
						return err
					}
					if disc != nil {
						if err := writeDiscoverySummary(w, disc, results, a.lang); err != nil {
							return err
						}
					}
					if stopText != "" {
						_, err := fmt.Fprintf(w, "### VulnFox\n\n%s\n\n", md(stopText))
						return err
					}
					return nil
				})
				if err != nil {
					return &ExitError{2, err}
				}
			}
			switch {
			case a.json && disc != nil:
				if err := a.discoveryJSON(disc, results); err != nil {
					return err
				}
			case a.json:
				if err := a.scanJSON(results); err != nil {
					return err
				}
			default:
				a.scanText(results)
				if disc != nil {
					a.discoveryText(disc, results)
				}
			}
			if stopErr != nil {
				// Non-zero even with no findings: a CI run must not pass on a partial scan.
				return &ExitError{2, errors.New(stopText)}
			}
			if disc != nil && len(disc.errors) > 0 {
				return &ExitError{2, fmt.Errorf(ui.T(a.lang, "disc_failed"), len(disc.errors))}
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
	f.BoolVar(&includeIgnored, "include-ignored", false, "also scan dependency files that .gitignore ignores")
	f.IntVar(&maxScans, "max-scans", 0, "send nothing if the run would use more than this many scans of the quota (0 = no limit)")
	f.BoolVarP(&yes, "yes", "y", false, "do not ask before using many scans of the quota")
	f.IntVar(&maxDepth, "max-depth", 0, fmt.Sprintf("directory levels to walk (default %d, up to %d)", discover.DefaultMaxDepth, discover.CeilingDepth))
	f.IntVar(&maxFiles, "max-files", 0, fmt.Sprintf("dependency files to scan in a walk (default %d, up to %d)", discover.DefaultMaxFiles, discover.CeilingFiles))
	return c
}

// checkQuota says how many scans of the daily quota the run uses (one per request to
// /v1/scan) before anything is sent, refuses runs over --max-scans and, in a terminal, asks
// before a large one. Nothing is spent when it returns an error.
func (a *app) checkQuota(jobs []scanJob, disc *discovery, maxScans int, yes bool) error {
	scans := 0
	for _, j := range jobs {
		scans += len(j.bodies)
	}
	if disc != nil {
		disc.scans = scans
	}
	if maxScans > 0 && scans > maxScans {
		return &ExitError{2, fmt.Errorf(ui.T(a.lang, "scan_quota_over"), scans, maxScans)}
	}
	if scans <= 1 {
		return nil
	}
	fmt.Fprintf(a.env.Stderr, ui.T(a.lang, "scan_quota")+"\n", scans, batch)
	if scans < discover.ConfirmScans || yes || !a.env.StdinTTY || !a.env.TTY {
		return nil
	}
	_, _ = fmt.Fprint(a.env.Stderr, ui.T(a.lang, "scan_confirm"))
	line, _ := bufio.NewReader(a.env.Stdin).ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes", "s", "si", "sí":
		return nil
	}
	return &ExitError{2, errors.New(ui.T(a.lang, "scan_cancelled"))}
}

// rateLimited is a 429: a quota (daily scans, or requests per minute or day) ran out.
func rateLimited(err error) bool {
	var e *api.Error
	return errors.As(err, &e) && e.Status == http.StatusTooManyRequests
}

// stopText says how much a 429 left out and, with the server's own reason, why.
func (a *app) stopText(err error, stopped []scanJob, results []scanResult) string {
	cut := 0
	for _, r := range results {
		if r.cut > 0 {
			cut++
		}
	}
	msg := fmt.Sprintf(ui.T(a.lang, "disc_stopped"), len(stopped), cut)
	var e *api.Error
	if errors.As(err, &e) {
		msg += " " + e.Error() + ": " + a.rateText(e)
	}
	return msg
}

// quotaSummary leaves the reason in --summary-out when a quota stopped the scan, so a CI job
// summary does not end up empty. Nothing else is written: no findings, no SARIF.
func (a *app) quotaSummary(path string, err error) {
	var e *api.Error
	if path == "" || !errors.As(err, &e) || e.Status != http.StatusTooManyRequests {
		return
	}
	appendTo := path == a.env.Getenv("GITHUB_STEP_SUMMARY")
	_ = writeReport(path, appendTo, func(w io.Writer) error {
		_, err := fmt.Fprintf(w, "### VulnFox\n\n%s\n\n", md(a.rateText(e)))
		return err
	})
}

// batch is how many package URLs go in one scan request: fewer without login.
func (a *app) batch() int {
	if a.client().Key == "" {
		return api.AnonBatch
	}
	return batch
}

func chunks(purls []string, size int) []map[string]any {
	var out []map[string]any
	for i := 0; i < len(purls); i += size {
		out = append(out, map[string]any{"components": purls[i:min(i+size, len(purls))]})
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
		if len(results) > 1 || r.job.isImage || r.job.discovered {
			if i > 0 {
				a.printf("\n")
			}
			head := ui.Clean(r.job.name)
			if r.job.distro != "" {
				head += "  " + p.Dim("("+r.job.distro+")")
			}
			if r.partial() {
				head += "  " + p.Dim("("+ui.T(a.lang, "disc_partial")+")")
			}
			a.printf("%s\n", p.Bold(head))
		}
		for _, n := range a.resultNotes(r) {
			a.printf("  %s\n", p.Dim("· "+n))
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
		all = append(all, map[string]any{"file": r.job.name, "result": resultJSON(r)})
	}
	var v any = all
	if len(all) == 1 {
		v = all[0]["result"]
	}
	return a.raw(v)
}

// resultJSON is the result of one scanned input, as the API returns it with recomputed counts.
func resultJSON(r scanResult) map[string]any {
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
	if r.job.mode == "local" {
		out["format"] = r.job.format // the API saw only package URLs
	}
	if r.hidden > 0 {
		out["hidden_unfixed"] = r.hidden
	}
	if r.invalid > 0 {
		out["n_invalid"] = r.invalid
		out["invalid"] = r.invalidSample
	}
	if r.cut > 0 {
		out["cut_requests"] = r.cut
	}
	return out
}
