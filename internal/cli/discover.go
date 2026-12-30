package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/vulnfox-ai/cli/internal/api"
	"github.com/vulnfox-ai/cli/internal/discover"
	"github.com/vulnfox-ai/cli/internal/ui"
)

// `vulnfox scan` without files (or with a directory): find the dependency files, check each
// one with the same /v1/scan flow and say what was left out. Only dependency files are read;
// formats the API parses are sent as is, the others are read here and only their package URLs
// are sent. Nothing else from the repository leaves the machine.

// fileNote is a dependency file that was not scanned (skipped) or failed (error).
type fileNote struct {
	Path   string `json:"file"`
	Format string `json:"format,omitempty"`
	Reason string `json:"reason,omitempty"`
	Error  string `json:"error,omitempty"`
	Text   string `json:"message"` // translated explanation
}

// discovery collects what a directory walk found besides the scanned jobs.
type discovery struct {
	roots       []string
	found       int // dependency files found (scanned, skipped as empty, or failed)
	skipped     []fileNote
	errors      []fileNote
	truncated   bool
	truncatedBy string
	limit       int // value of the limit that stopped the walk
	// leftOut are outside the repository by design (.gitignore, nested repositories): listed,
	// but they do not make the result incomplete.
	leftOut     []fileNote
	ignoredDirs int
	scans       int    // requests to /v1/scan, each one a scan of the daily quota
	stopped     string // why a 429 stopped the run halfway ("" = it was not stopped)
}

// incomplete reasons: files that hold dependencies that were not checked. "no_deps" is not
// one of them (the file lists nothing).
func (d *discovery) notScanned() []fileNote {
	var out []fileNote
	for _, s := range d.skipped {
		if s.Reason != "no_deps" {
			out = append(out, s)
		}
	}
	return out
}

// truncatedText says which limit stopped the walk and how to raise it.
func (d *discovery) truncatedText(lang string) string {
	switch d.truncatedBy {
	case "depth":
		return fmt.Sprintf(ui.T(lang, "disc_truncated_depth"), d.limit, discover.CeilingDepth)
	case "entries":
		return fmt.Sprintf(ui.T(lang, "disc_truncated_entries"), d.limit)
	}
	return fmt.Sprintf(ui.T(lang, "disc_truncated"), d.limit, discover.CeilingFiles)
}

// lockHints say how to create the lockfile a range-only manifest needs (run by the user).
var lockHints = map[string]string{
	"package.json":     "npm install, yarn or pnpm install",
	"pyproject.toml":   "poetry lock, uv lock or pip freeze > requirements.txt",
	"Pipfile":          "pipenv lock",
	"setup.py":         "pip freeze > requirements.txt",
	"setup.cfg":        "pip freeze > requirements.txt",
	"build.gradle":     "gradle dependencies --write-locks",
	"build.gradle.kts": "gradle dependencies --write-locks",
	"Cargo.toml":       "cargo generate-lockfile",
	"Gemfile":          "bundle lock",
	"composer.json":    "composer update --lock",
}

func (a *app) skipText(reason, format string) string {
	switch reason {
	case "no_lockfile":
		return fmt.Sprintf(ui.T(a.lang, "reason.no_lockfile"), lockHints[format])
	case "unsupported":
		return fmt.Sprintf(ui.T(a.lang, "reason.unsupported"), format)
	}
	return ui.T(a.lang, "reason."+reason)
}

func (a *app) noteTexts(n discover.Notes) []string {
	var out []string
	if n.DirectOnly {
		out = append(out, ui.T(a.lang, "note.direct_only"))
	}
	if n.Unresolved > 0 {
		out = append(out, fmt.Sprintf(ui.T(a.lang, "note.unresolved"), n.Unresolved))
	}
	if n.NonRegistry > 0 {
		out = append(out, fmt.Sprintf(ui.T(a.lang, "note.nonregistry"), n.NonRegistry))
	}
	if n.Unpinned > 0 {
		out = append(out, fmt.Sprintf(ui.T(a.lang, "note.unpinned"), n.Unpinned))
	}
	return out
}

// resultNotes are the notes of a scanned file: what the parser left out, what the server did
// not recognize (with the first rejected components) and a quota cut.
func (a *app) resultNotes(r scanResult) []string {
	out := a.noteTexts(r.job.notes)
	if r.cut > 0 {
		out = append(out, fmt.Sprintf(ui.T(a.lang, "note.cut"), len(r.job.bodies)-r.cut, len(r.job.bodies)))
	}
	if r.invalid > 0 {
		msg := fmt.Sprintf(ui.T(a.lang, "note.invalid"), r.invalid)
		var shown []string
		for _, x := range r.invalidSample {
			if len(shown) == 3 {
				break
			}
			m, _ := x.(map[string]any)
			c, ok := m["component"].(string)
			if !ok {
				b, _ := json.Marshal(m["component"])
				c = string(b)
			}
			shown = append(shown, fmt.Sprintf("%s (%s)", ui.Clean(c), ui.Clean(str(m, "reason"))))
		}
		if len(shown) > 0 {
			msg += ": " + strings.Join(shown, ", ")
			if more := r.invalid - len(shown); more > 0 {
				msg += " " + fmt.Sprintf(ui.T(a.lang, "invalid_more"), more)
			}
		}
		out = append(out, msg)
	}
	return out
}

// readManifest reads a dependency file with the 5 MB limit of the API.
func readManifest(p string) ([]byte, error) {
	st, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", p)
	}
	if st.Size() > maxFile {
		return nil, errTooLarge
	}
	return os.ReadFile(p)
}

var errTooLarge = discover.ErrTooLarge

// manifestJob builds the scan job of one dependency file. It returns a skip reason when there
// is nothing to send, or an error when the file cannot be read in its format.
func (a *app) manifestJob(name, format string, mode discover.Mode) (*scanJob, string, error) {
	var data []byte
	var err error
	if format == discover.LegacyGradleLocks {
		data, err = discover.ReadLegacyLocks(name, maxFile)
	} else {
		data, err = readManifest(name)
	}
	if err != nil {
		return nil, "", err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, "empty", nil // nothing to send: a clear reason instead of a parse error
	}
	parseAs := format
	if format == discover.LegacyGradleLocks {
		parseAs = "gradle-lockfile"
	}
	job := &scanJob{name: name, format: format, mode: mode.String()}
	if mode == discover.Upload {
		if format == "requirements" {
			pinned, unpinned := discover.RequirementsCount(data)
			if pinned == 0 {
				if unpinned == 0 {
					return nil, "no_deps", nil
				}
				return nil, "no_pinned", nil
			}
			job.notes = discover.Notes{Unpinned: unpinned}
		}
		job.bodies = []map[string]any{{"filename": filepath.Base(name), "content": string(data)}}
		return job, "", nil
	}
	purls, notes, err := discover.Parse(parseAs, data)
	if err != nil {
		return nil, "", err
	}
	job.notes = notes
	if len(purls) == 0 {
		if notes.Unresolved+notes.NonRegistry > 0 {
			return nil, "no_checkable", nil
		}
		return nil, "no_deps", nil
	}
	job.bodies = chunks(purls, a.batch())
	return job, "", nil
}

// localFormat is the Local format of an explicit file argument, if it is one.
func localFormat(p string) (string, bool) {
	f, mode, ok, _ := discover.Classify(filepath.ToSlash(filepath.Dir(p)), filepath.Base(p))
	return f, ok && mode == discover.Local
}

// walk finds the dependency files under root and turns them into jobs.
func (a *app) walk(root string, d *discovery, opt discover.Options) ([]scanJob, error) {
	res, err := discover.WalkWith(root, opt)
	if err != nil {
		return nil, err
	}
	if res.Repo == "" {
		fmt.Fprintf(a.env.Stderr, ui.T(a.lang, "disc_no_repo")+"\n", root)
	}
	d.roots = append(d.roots, root)
	if res.Truncated && !d.truncated {
		d.truncated, d.truncatedBy, d.limit = true, res.TruncatedBy, res.Limit
	}
	d.ignoredDirs += res.IgnoredDirs
	join := func(rel string) string {
		if root == "." {
			return rel
		}
		return filepath.ToSlash(filepath.Join(root, filepath.FromSlash(rel)))
	}
	for _, s := range res.Skipped {
		n := fileNote{Path: join(s.Path), Format: s.Format, Reason: s.Reason, Text: a.skipText(s.Reason, s.Format)}
		if discover.Informational(s.Reason) {
			d.leftOut = append(d.leftOut, n)
		} else {
			d.skipped = append(d.skipped, n)
		}
	}
	var jobs []scanJob
	for _, m := range res.Manifests {
		d.found++
		name := join(m.Path)
		job, reason, err := a.manifestJob(name, m.Format, m.Mode)
		switch {
		case err != nil:
			d.errors = append(d.errors, a.fileError(name, m.Format, err))
		case reason != "":
			d.skipped = append(d.skipped, fileNote{Path: name, Format: m.Format, Reason: reason,
				Text: a.skipText(reason, m.Format)})
		default:
			job.discovered = true
			jobs = append(jobs, *job)
		}
	}
	return jobs, nil
}

func (a *app) fileError(name, format string, err error) fileNote {
	n := fileNote{Path: name, Format: format, Error: err.Error(), Text: err.Error()}
	var e *api.Error
	switch {
	case errors.Is(err, discover.ErrMalformed) || errors.As(err, &e) && e.Code == "malformed":
		n.Error, n.Text = "malformed", fmt.Sprintf(ui.T(a.lang, "err.malformed"), format)
	case errors.Is(err, errTooLarge) || errors.As(err, &e) && e.Code == "too_large":
		n.Error, n.Text = "too_large", ui.T(a.lang, "err.too_large")
	}
	return n
}

// fatal reports API errors that would fail every file the same way (key, quota, network):
// the scan stops instead of listing each file as failed.
func fatal(err error) bool {
	var e *api.Error
	if !errors.As(err, &e) {
		return true
	}
	return e.Status == http.StatusUnauthorized || e.Status == http.StatusForbidden || e.Status == http.StatusTooManyRequests
}

func (a *app) discoveryText(d *discovery, results []scanResult) {
	p := a.painter()
	ns := d.notScanned()
	if len(ns) > 0 {
		a.printf("\n%s\n", p.Bold(ui.T(a.lang, "disc_not_scanned")))
		for _, s := range ns {
			a.printf("  %s  %s\n", ui.Clean(s.Path), p.Dim(s.Text))
		}
	}
	if len(d.errors) > 0 {
		a.printf("\n%s\n", p.Bold(ui.T(a.lang, "disc_errors")))
		for _, e := range d.errors {
			a.printf("  %s  %s\n", ui.Clean(e.Path), ui.Clean(e.Text))
		}
	}
	if len(d.leftOut) > 0 {
		a.printf("\n%s\n", p.Bold(ui.T(a.lang, "disc_left_out")))
		for _, s := range d.leftOut {
			a.printf("  %s  %s\n", ui.Clean(s.Path), p.Dim(s.Text))
		}
	}
	if d.ignoredDirs > 0 {
		a.printf("\n%s\n", p.Dim(fmt.Sprintf(ui.T(a.lang, "disc_ignored_dirs"), d.ignoredDirs)))
	}
	if d.truncated {
		a.printf("\n%s\n", d.truncatedText(a.lang))
	}
	partial := 0
	for _, r := range results {
		if r.partial() {
			partial++
		}
	}
	if d.complete(results) {
		a.printf("\n%s\n", p.Dim(fmt.Sprintf(ui.T(a.lang, "disc_complete"), len(results))))
		return
	}
	a.printf("\n%s\n", p.Bold(fmt.Sprintf(ui.T(a.lang, "disc_incomplete"), len(results), partial, len(ns), len(d.errors))))
}

// complete is true only when every dependency file found was checked in full.
func (d *discovery) complete(results []scanResult) bool {
	if d.truncated || len(d.errors) > 0 || len(d.notScanned()) > 0 {
		return false
	}
	for _, r := range results {
		if r.partial() {
			return false
		}
	}
	return true
}

func (a *app) discoveryJSON(d *discovery, results []scanResult) error {
	files := []map[string]any{}
	for _, r := range results {
		files = append(files, map[string]any{
			"file":    r.job.name,
			"format":  r.job.format,
			"mode":    r.job.mode,
			"partial": r.partial(),
			"notes": map[string]any{
				"direct_only": r.job.notes.DirectOnly, "unresolved": r.job.notes.Unresolved,
				"non_registry": r.job.notes.NonRegistry, "unpinned": r.job.notes.Unpinned,
			},
			"result": resultJSON(r),
		})
	}
	var all []any
	for _, r := range results {
		all = append(all, r.findings...)
	}
	return a.raw(map[string]any{
		"roots":        d.roots,
		"complete":     d.complete(results),
		"truncated":    d.truncated,
		"truncated_by": d.truncatedBy,
		"scans":        d.scans,
		"counts":       counts(all),
		"files":        files,
		"skipped":      nonNil(d.skipped),
		"left_out":     nonNil(d.leftOut),
		"ignored_dirs": d.ignoredDirs,
		"errors":       nonNil(d.errors),
		"stopped":      d.stopped,
	})
}

func nonNil(n []fileNote) []fileNote {
	if n == nil {
		return []fileNote{}
	}
	return n
}

// writeDiscoverySummary adds what was not scanned to the Markdown summary.
func writeDiscoverySummary(w io.Writer, d *discovery, results []scanResult, lang string) error {
	var b strings.Builder
	if ns := d.notScanned(); len(ns) > 0 {
		fmt.Fprintf(&b, "**%s**\n\n", ui.T(lang, "disc_not_scanned"))
		for _, s := range ns {
			fmt.Fprintf(&b, "- %s: %s\n", md(s.Path), md(s.Text))
		}
		b.WriteString("\n")
	}
	if len(d.errors) > 0 {
		fmt.Fprintf(&b, "**%s**\n\n", ui.T(lang, "disc_errors"))
		for _, e := range d.errors {
			fmt.Fprintf(&b, "- %s: %s\n", md(e.Path), md(e.Text))
		}
		b.WriteString("\n")
	}
	if d.truncated {
		fmt.Fprintf(&b, "%s\n\n", md(d.truncatedText(lang)))
	}
	if d.scans > 1 {
		fmt.Fprintf(&b, "%s\n\n", md(fmt.Sprintf(ui.T(lang, "scan_quota"), d.scans, batch)))
	}
	if !d.complete(results) {
		partial := 0
		for _, r := range results {
			if r.partial() {
				partial++
			}
		}
		fmt.Fprintf(&b, ui.T(lang, "disc_incomplete")+"\n\n", len(results), partial, len(d.notScanned()), len(d.errors))
	}
	_, err := io.WriteString(w, b.String())
	return err
}
