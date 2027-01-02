// Package cli holds the vulnfox commands.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/vulnfox-ai/cli/internal/api"
	"github.com/vulnfox-ai/cli/internal/config"
	"github.com/vulnfox-ai/cli/internal/image"
	"github.com/vulnfox-ai/cli/internal/ui"
)

// Version is set at build time (-ldflags "-X github.com/vulnfox-ai/cli/internal/cli.Version=…").
var Version = "dev"

// Env is everything the commands touch outside the process, so tests can fake it.
type Env struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	Getenv func(string) string
	// TTY reports whether Stdout is a terminal (colors, width) and Width its columns.
	TTY   bool
	Width int
	// StdinTTY reports whether Stdin is a terminal (a person can answer a question).
	StdinTTY bool
	// ReadSecret reads a line without echo (nil = read Stdin as is).
	ReadSecret func() (string, error)
	// Catalog builds an image inventory (nil = Syft, image.Catalog).
	Catalog func(ctx context.Context, ref, platform string) (*image.Inventory, error)
}

// OSEnv is the real environment.
func OSEnv() Env {
	e := Env{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Getenv: os.Getenv}
	if fd := int(os.Stdout.Fd()); term.IsTerminal(fd) {
		e.TTY = true
		if w, _, err := term.GetSize(fd); err == nil {
			e.Width = w
		}
	}
	if fd := int(os.Stdin.Fd()); term.IsTerminal(fd) {
		e.StdinTTY = true
		e.ReadSecret = func() (string, error) {
			b, err := term.ReadPassword(fd)
			fmt.Fprintln(os.Stderr)
			return string(b), err
		}
	}
	return e
}

// ExitError carries a process exit code (1 = findings at --fail-on, 2 = error).
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string { return e.Err.Error() }
func (e *ExitError) Unwrap() error { return e.Err }

type app struct {
	env     Env
	lang    string
	json    bool
	apiFlag string
	keyFlag string
	langArg string
	noColor bool
	cfgDir  string
	cfg     config.Config
	catalog catalogFunc
	cl      *api.Client // one per run, so the summary sees every request without login
}

// NewRoot builds the command tree.
func NewRoot(env Env) *cobra.Command {
	a := &app{env: env, catalog: env.Catalog}
	if a.catalog == nil {
		a.catalog = image.Catalog
	}
	root := &cobra.Command{
		Use:   "vulnfox",
		Short: "VulnFox from the terminal: CVE, KEV, advisories, your watchlist and stack scans",
		Long: "VulnFox from the terminal: CVE, KEV, advisories, your watchlist and stack scans.\n\n" +
			"Without an API key, search, cve, kev, incident, advisories and scan use the access without login: a small\n" +
			"daily allowance per IP, short pages and a trimmed CVE record. Everything else, and your account's full\n" +
			"quota, needs a key: create it at https://vulnfox.ai/app/ and run `vulnfox auth login` (or export VULNFOX_KEY).",
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       Version,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			return a.init()
		},
		PersistentPostRun: func(cmd *cobra.Command, _ []string) {
			a.anonSummary()
		},
	}
	root.AddCommand(a.statusCmd(), a.legalCmd()) // on its own line so it does not conflict with other new commands
	root.SetIn(env.Stdin)
	root.SetOut(env.Stdout)
	root.SetErr(env.Stderr)
	root.AddCommand(a.briefingCmd()) // on its own line so it does not conflict with other new commands
	root.AddCommand(a.todayCmd())    // on its own line so it does not conflict with other new commands
	f := root.PersistentFlags()
	f.BoolVar(&a.json, "json", false, "print the raw JSON answer")
	f.StringVar(&a.langArg, "lang", "", "es or en (default: from $LANG)")
	f.StringVar(&a.apiFlag, "api", "", "API base URL (default $VULNFOX_API or "+api.DefaultBase+")")
	f.StringVar(&a.keyFlag, "key", "", "API key (default $VULNFOX_KEY or the saved one)")
	f.BoolVar(&a.noColor, "no-color", false, "disable colors (also $NO_COLOR)")
	root.AddCommand(a.newsCmd()) // on its own line so it does not conflict with other new commands
	root.AddCommand(
		a.authCmd(), a.searchCmd(), a.cveCmd(), a.kevCmd(), a.advisoriesCmd(), a.socialCmd(),
		a.watchCmd(), a.stackCmd(), a.webhookCmd(), a.scanCmd(), a.mcpCmd(), a.versionCmd(),
	)
	root.AddCommand(a.incidentCmd()) // on its own line so it does not conflict with other new commands
	return root
}

func (a *app) init() error {
	a.lang = ui.Lang(a.langArg, a.env.Getenv)
	dir, err := config.Dir(a.env.Getenv)
	if err != nil {
		return err
	}
	a.cfgDir = dir
	a.cfg, err = config.Load(dir)
	if err != nil {
		return fmt.Errorf("reading %s: %w", dir, err)
	}
	return nil
}

// base is the API base URL: --api, $VULNFOX_API, saved config, production.
func (a *app) base() string {
	for _, v := range []string{a.apiFlag, a.env.Getenv("VULNFOX_API"), a.cfg.API} {
		if v != "" {
			return strings.TrimRight(v, "/")
		}
	}
	return api.DefaultBase
}

// key is the API key and where it came from.
func (a *app) key() (string, string) {
	if a.keyFlag != "" {
		return a.keyFlag, "--key"
	}
	if k := a.env.Getenv("VULNFOX_KEY"); k != "" {
		return k, "VULNFOX_KEY"
	}
	if a.cfg.Key != "" {
		return a.cfg.Key, a.cfgDir
	}
	return "", ""
}

// site is the web site behind the API (https://api.vulnfox.ai/v1 → https://vulnfox.ai).
func (a *app) site() string {
	u, err := url.Parse(a.base())
	if err != nil {
		return "https://vulnfox.ai"
	}
	u.Host = strings.TrimPrefix(u.Host, "api.")
	u.Path = strings.TrimSuffix(u.Path, "/v1")
	return u.String()
}

func (a *app) client() *api.Client {
	if a.cl == nil {
		k, _ := a.key()
		a.cl = api.New(a.base(), k, Version)
		a.cl.Lang = ui.AcceptLanguage(a.langArg, a.env.Getenv)
	}
	return a.cl
}

// anonSummary says on stderr (stdout stays clean for --json and pipes) that the run had no
// account, how much of the allowance is left (x-ratelimit-*) and how to get the full quota.
func (a *app) anonSummary() {
	if a.cl == nil || !a.cl.Anonymous() {
		return
	}
	l := a.lang
	parts := []string{ui.T(l, "anon.mode")}
	q := a.cl.Quotas()
	for _, kind := range []string{"scan", "query"} {
		if v, ok := q[kind]; ok {
			parts = append(parts, fmt.Sprintf(ui.T(l, "anon.left"), v.Remaining, v.Limit, ui.T(l, "anon."+kind)))
		}
	}
	if a.cl.Cut() {
		parts = append(parts, ui.T(l, "anon.cut"))
	}
	parts = append(parts, ui.T(l, "anon.login"))
	fmt.Fprintln(a.env.Stderr, a.painter().Dim(strings.Join(parts, " ")))
}

// loginError is a 429 without login: it prints the server's message and keeps the API error.
type loginError struct {
	e   *api.Error
	msg string
}

func (l *loginError) Error() string { return l.msg }
func (l *loginError) Unwrap() error { return l.e }

// loginText is the server's message for a spent allowance without login, as is (only cleaned
// for the terminal); if it is missing or does not point to `vulnfox auth login`, the CLI adds it.
func (a *app) loginText(e *api.Error) string {
	msg := ui.Clean(e.Message)
	if msg == "" {
		return ui.T(a.lang, "anon.limited")
	}
	if !strings.Contains(msg, "vulnfox auth login") {
		msg += " " + ui.T(a.lang, "anon.login")
	}
	return msg
}

// keyed returns a client that has a key, or a friendly error.
func (a *app) keyed() (*api.Client, error) {
	c := a.client()
	if c.Key == "" {
		return nil, fmt.Errorf(ui.T(a.lang, "no_key"), a.site())
	}
	return c, nil
}

func (a *app) painter() ui.Painter {
	on := a.env.TTY && !a.noColor && a.env.Getenv("NO_COLOR") == "" && a.env.Getenv("TERM") != "dumb"
	return ui.Painter{On: on}
}

func (a *app) out() io.Writer { return a.env.Stdout }

func (a *app) printf(format string, args ...any) { fmt.Fprintf(a.env.Stdout, format, args...) }

// raw prints a JSON value indented.
func (a *app) raw(v any) error {
	if r, ok := v.(*json.RawMessage); ok {
		var x any
		if err := json.Unmarshal(*r, &x); err != nil {
			return err
		}
		v = x
	}
	enc := json.NewEncoder(a.env.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

// explain turns API errors into something actionable.
func (a *app) explain(err error) error {
	var e *api.Error
	if !errors.As(err, &e) {
		return err
	}
	if e.LoginRequired() {
		return &ExitError{2, &loginError{e, a.loginText(e)}}
	}
	// A server without access without login answers 401 to /v1/anon reads and 404 to the scan.
	if e.Anon && e.Status == 404 && e.Path == "/scan" {
		return fmt.Errorf("%w: %s", e, fmt.Sprintf(ui.T(a.lang, "no_key"), a.site()))
	}
	switch e.Status {
	case 401:
		return fmt.Errorf("%w: %s", e, fmt.Sprintf(ui.T(a.lang, "no_key"), a.site()))
	case 429:
		return &ExitError{2, fmt.Errorf("%w: %s", e, a.rateText(e))}
	}
	return err
}

// now is the clock behind quota reset times (swapped in tests).
var now = time.Now

// rateText explains a 429: which quota ran out, its size and when to try again (from
// Retry-After). The CLI never retries by itself: a spent scan quota stays spent until 00:00 UTC.
func (a *app) rateText(e *api.Error) string {
	if e.LoginRequired() {
		return a.loginText(e)
	}
	if e.ScanQuota() {
		msg := ui.T(a.lang, "scanq_nolim")
		if e.Limit > 0 {
			msg = fmt.Sprintf(ui.T(a.lang, "scanq"), e.Limit)
		}
		if e.RetryAfter > 0 {
			at := now().UTC().Add(time.Duration(e.RetryAfter) * time.Second)
			return msg + ". " + fmt.Sprintf(ui.T(a.lang, "scanq_reset"), at.Format("2006-01-02 15:04"), wait(e.RetryAfter))
		}
		return msg + ". " + ui.T(a.lang, "scanq_when")
	}
	msg := ui.T(a.lang, "rate_lim0")
	if per := ui.T(a.lang, "per_"+e.Scope); e.Limit > 0 && (e.Scope == "minute" || e.Scope == "day") {
		msg = fmt.Sprintf(ui.T(a.lang, "rate_lim"), e.Limit, per)
	}
	if e.RetryAfter > 0 {
		msg += ". " + fmt.Sprintf(ui.T(a.lang, "retry_in"), wait(e.RetryAfter))
	}
	return msg
}

// wait writes a delay for people: 45 s, 12 min, 3 h 05 min.
func wait(sec int) string {
	switch {
	case sec < 60:
		return fmt.Sprintf("%d s", sec)
	case sec < 3600:
		return fmt.Sprintf("%d min", (sec+59)/60)
	}
	m := (sec + 59) / 60
	return fmt.Sprintf("%d h %02d min", m/60, m%60)
}

func ctx() context.Context { return context.Background() }

// str reads a string field from decoded JSON.
func str(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

func num(m map[string]any, k string) (float64, bool) {
	f, ok := m[k].(float64)
	return f, ok
}

func obj(m map[string]any, k string) map[string]any {
	o, _ := m[k].(map[string]any)
	return o
}

func list(m map[string]any, k string) []any {
	l, _ := m[k].([]any)
	return l
}

// text picks the right language from a string or {"es":…, "en":…}, cleaned for the terminal.
func text(v any, lang string) string {
	switch t := v.(type) {
	case string:
		return ui.Clean(t)
	case map[string]any:
		if s, ok := t[lang].(string); ok && s != "" {
			return ui.Clean(s)
		}
		if s, ok := t["en"].(string); ok {
			return ui.Clean(s)
		}
	}
	return ""
}

func cvssText(m map[string]any, k string) string {
	if f, ok := num(m, k); ok {
		return fmt.Sprintf("%.1f", f)
	}
	return "-"
}

func yes(b bool) string {
	if b {
		return "KEV"
	}
	return ""
}

func truthy(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case string:
		return t != ""
	case float64:
		return t != 0
	case map[string]any:
		return len(t) > 0
	}
	return false
}
