package cli

import (
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/spf13/cobra"

	"github.com/vulnfox-ai/cli/internal/ui"
)

var failLevels = []string{"none", "kev", "critical", "high", "medium", "low", "any"}

// rank orders severities for --fail-on (higher = worse).
var rank = map[string]int{"low": 1, "medium": 2, "high": 3, "critical": 4}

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

func (a *app) scanCmd() *cobra.Command {
	var failOn string
	var purls []string
	c := &cobra.Command{
		Use:   "scan [file…]",
		Short: "Check lockfiles, SBOMs or purls against OSV without saving anything (for CI)",
		Long: "Check lockfiles, SBOMs or package URLs against OSV and VulnFox (KEV, EPSS) without\n" +
			"saving anything. Formats: package-lock.json, requirements.txt, poetry.lock, go.mod,\n" +
			"Gemfile.lock, Cargo.lock, composer.lock, CycloneDX and SPDX (JSON).\n\n" +
			"--fail-on exits with code 1 when an affected finding reaches the level: kev, critical\n" +
			"(includes KEV), high, medium, low or any. Malicious packages always fail; \"possible\"\n" +
			"findings (version could not be compared) never do. Errors exit with code 2.",
		Example: "  vulnfox scan package-lock.json\n  vulnfox scan go.mod requirements.txt --fail-on high\n" +
			"  vulnfox scan --purl pkg:npm/lodash@4.17.20 --purl pkg:pypi/django@3.2.0",
		RunE: func(cmd *cobra.Command, args []string) error {
			if !slices.Contains(failLevels, failOn) {
				return &ExitError{2, fmt.Errorf("--fail-on must be one of %v", failLevels)}
			}
			if len(args) == 0 && len(purls) == 0 {
				return &ExitError{2, errors.New("give at least one file or --purl")}
			}
			cl, err := a.keyed()
			if err != nil {
				return err
			}
			type job struct {
				name string
				body map[string]any
			}
			var jobs []job
			for _, f := range args {
				b, err := fileBody(f)
				if err != nil {
					return err
				}
				jobs = append(jobs, job{f, b})
			}
			if len(purls) > 0 {
				jobs = append(jobs, job{"--purl", map[string]any{"components": purls}})
			}
			failed := false
			var all []map[string]any
			for i, j := range jobs {
				var res map[string]any
				if err := cl.Do(ctx(), http.MethodPost, "/scan", nil, j.body, &res); err != nil {
					return fmt.Errorf("%s: %w", j.name, a.explain(err))
				}
				fs := list(res, "findings")
				for _, x := range fs {
					if f, _ := x.(map[string]any); fails(f, failOn) {
						failed = true
					}
				}
				if a.json {
					all = append(all, map[string]any{"file": j.name, "result": res})
					continue
				}
				if len(jobs) > 1 {
					if i > 0 {
						a.printf("\n")
					}
					a.printf("%s\n", a.painter().Bold(j.name))
				}
				a.findings(fs)
				cnt := obj(res, "counts")
				n := func(k string) int { v, _ := num(cnt, k); return int(v) }
				comps, _ := num(res, "n_components")
				a.printf("\n%s\n", a.painter().Dim(fmt.Sprintf(ui.T(a.lang, "summary_line"),
					int(comps), n("total"), n("critical"), n("high"), n("kev"), n("malicious"))))
			}
			if a.json {
				var v any = all
				if len(all) == 1 {
					v = all[0]["result"]
				}
				if err := a.raw(v); err != nil {
					return err
				}
			}
			if failed {
				return &ExitError{1, fmt.Errorf(ui.T(a.lang, "failed_on"), failOn)}
			}
			return nil
		},
	}
	c.Flags().StringVar(&failOn, "fail-on", "none", "exit 1 on findings at this level: kev, critical, high, medium, low, any")
	c.Flags().StringArrayVar(&purls, "purl", nil, "a package URL with version (repeatable)")
	return c
}
