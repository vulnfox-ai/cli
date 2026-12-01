package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/vulnfox-ai/cli/internal/ui"
)

func (a *app) watchCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "watch",
		Short: "Your watchlist: vendors, products, CVEs and keywords that send you alerts",
		Long: "Your watchlist. Keys:\n" +
			"  vendor:<slug>               e.g. vendor:fortinet\n" +
			"  product:<vendor>/<product>  e.g. product:fortinet/fortios (with --versions 7.2,7.4.3)\n" +
			"  cve:<id>                    e.g. cve:CVE-2024-3400\n" +
			"  kw:<word or phrase>         e.g. kw:openssh",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return a.watchDo(http.MethodGet, nil, nil) },
	}
	var versions []string
	add := &cobra.Command{
		Use:     "add <key>",
		Short:   "Follow something",
		Example: "  vulnfox watch add vendor:fortinet\n  vulnfox watch add product:fortinet/fortios --versions 7.2,7.4",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			body := map[string]any{"key": args[0]}
			if cmd.Flags().Changed("versions") {
				body["versions"] = versions
			}
			return a.watchDo(http.MethodPost, nil, body)
		},
	}
	add.Flags().StringSliceVar(&versions, "versions", nil, "only these versions of a product (7.2 = branch, 7.4.3 = exact); empty = all")
	c.AddCommand(add, &cobra.Command{
		Use:     "rm <key>",
		Aliases: []string{"remove"},
		Short:   "Stop following something",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.watchDo(http.MethodDelete, url.Values{"key": {args[0]}}, nil)
		},
	})
	return c
}

func (a *app) watchDo(method string, q url.Values, body any) error {
	cl, err := a.keyed()
	if err != nil {
		return err
	}
	var raw json.RawMessage
	if err := cl.Do(ctx(), method, "/watch", q, body, &raw); err != nil {
		return a.explain(err)
	}
	if a.json {
		return a.raw(&raw)
	}
	var res struct {
		Watch []map[string]any `json:"watch"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return err
	}
	if len(res.Watch) == 0 {
		a.printf("%s\n", ui.T(a.lang, "watch_empty"))
		return nil
	}
	t := ui.Table{Header: []string{ui.T(a.lang, "col.key"), ui.T(a.lang, "col.versions"), ui.T(a.lang, "col.label")}}
	for _, w := range res.Watch {
		var vs []string
		for _, v := range list(w, "versions") {
			if s, ok := v.(string); ok {
				vs = append(vs, ui.Clean(s))
			}
		}
		t.Add(ui.C(ui.Clean(str(w, "key"))), ui.C(strings.Join(vs, ",")), ui.C(ui.Clean(str(w, "label"))))
	}
	t.Render(a.out(), a.painter(), a.env.Width)
	return nil
}

func (a *app) stackCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "stack",
		Short: "Stacks monitored by VulnFox (lockfiles or SBOMs that send alerts)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cl, err := a.keyed()
			if err != nil {
				return err
			}
			var raw json.RawMessage
			if err := cl.Get(ctx(), "/stacks", nil, &raw); err != nil {
				return a.explain(err)
			}
			if a.json {
				return a.raw(&raw)
			}
			var res struct {
				Stacks []map[string]any `json:"stacks"`
			}
			if err := json.Unmarshal(raw, &res); err != nil {
				return err
			}
			if len(res.Stacks) == 0 {
				a.printf("%s\n", ui.T(a.lang, "stacks_empty"))
				return nil
			}
			t := ui.Table{Header: []string{
				ui.T(a.lang, "col.id"), ui.T(a.lang, "col.uploaded"), ui.T(a.lang, "col.format"),
				ui.T(a.lang, "col.components"), ui.T(a.lang, "col.findings"), ui.T(a.lang, "col.name"),
			}}
			for _, s := range res.Stacks {
				n, _ := num(s, "n_components")
				t.Add(ui.C(str(s, "id")), ui.C(trimDate(str(s, "uploaded"))), ui.C(str(s, "format")),
					ui.C(fmt.Sprintf("%.0f", n)), a.countsCell(obj(s, "counts")), ui.C(ui.Clean(str(s, "name"))))
			}
			t.Render(a.out(), a.painter(), a.env.Width)
			return nil
		},
	}
	var name string
	upload := &cobra.Command{
		Use:     "upload <file>",
		Short:   "Upload a lockfile or SBOM to be monitored (alerts when new vulnerabilities hit it)",
		Example: "  vulnfox stack upload package-lock.json --name web",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cl, err := a.keyed()
			if err != nil {
				return err
			}
			body, err := fileBody(args[0])
			if err != nil {
				return err
			}
			if name != "" {
				body["name"] = name
			}
			var raw json.RawMessage
			if err := cl.Do(ctx(), http.MethodPost, "/stacks", nil, body, &raw); err != nil {
				return a.explain(err)
			}
			if a.json {
				return a.raw(&raw)
			}
			var res map[string]any
			if err := json.Unmarshal(raw, &res); err != nil {
				return err
			}
			n, _ := num(res, "n_components")
			fmt.Fprintf(a.env.Stderr, ui.T(a.lang, "uploaded")+"\n", str(res, "id"), int(n), len(list(res, "findings")))
			a.findings(list(res, "findings"))
			return nil
		},
	}
	upload.Flags().StringVar(&name, "name", "", "name shown in VulnFox (default: the file name)")
	c.AddCommand(upload, &cobra.Command{
		Use:   "show <id>",
		Short: "A stack with its findings",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cl, err := a.keyed()
			if err != nil {
				return err
			}
			var raw json.RawMessage
			if err := cl.Get(ctx(), "/stacks/"+url.PathEscape(args[0]), nil, &raw); err != nil {
				return a.explain(err)
			}
			if a.json {
				return a.raw(&raw)
			}
			var res map[string]any
			if err := json.Unmarshal(raw, &res); err != nil {
				return err
			}
			a.printf("%s  %s\n\n", a.painter().Bold(ui.Clean(str(res, "name"))), a.painter().Dim(str(res, "id")))
			a.findings(list(res, "findings"))
			return nil
		},
	}, &cobra.Command{
		Use:     "rm <id>",
		Aliases: []string{"delete"},
		Short:   "Delete a stack",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cl, err := a.keyed()
			if err != nil {
				return err
			}
			if err := cl.Do(ctx(), http.MethodDelete, "/stacks/"+url.PathEscape(args[0]), nil, nil, nil); err != nil {
				return a.explain(err)
			}
			fmt.Fprintln(a.env.Stderr, ui.T(a.lang, "deleted"))
			return nil
		},
	})
	return c
}

// maxFile matches the API's limit for lockfiles and SBOMs.
const maxFile = 5 << 20

func fileBody(path string) (map[string]any, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Size() > maxFile {
		return nil, fmt.Errorf("%s is bigger than 5 MB", path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return map[string]any{"filename": filepath.Base(path), "content": string(b)}, nil
}

// countsCell is a short summary like "2 KEV · 3 crit · 10" colored by the worst.
func (a *app) countsCell(c map[string]any) ui.Cell {
	total, _ := num(c, "total")
	var parts []string
	worst := ""
	for _, k := range []string{"malicious", "kev", "critical", "high"} {
		if n, _ := num(c, k); n > 0 {
			label := "KEV"
			if k != "kev" {
				label = strings.ToLower(ui.T(a.lang, k))
			}
			parts = append(parts, fmt.Sprintf("%.0f %s", n, label))
			if worst == "" {
				worst = k
			}
		}
	}
	parts = append(parts, fmt.Sprintf("%.0f", total))
	return ui.Cell{Text: strings.Join(parts, " · "), Sev: worst}
}

// findings prints a findings table (stack show, stack upload, scan).
func (a *app) findings(fs []any) {
	if len(fs) == 0 {
		a.printf("%s\n", ui.T(a.lang, "no_results"))
		return
	}
	t := ui.Table{Header: []string{
		ui.T(a.lang, "col.sev"), ui.T(a.lang, "col.kev"), ui.T(a.lang, "col.id"),
		ui.T(a.lang, "col.package"), ui.T(a.lang, "col.version"), ui.T(a.lang, "col.fixed"),
		ui.T(a.lang, "col.status"), ui.T(a.lang, "col.title"),
	}}
	for _, x := range fs {
		f, _ := x.(map[string]any)
		sev := str(f, "sev")
		pkg := ui.Clean(str(f, "ecosystem") + "/" + str(f, "name"))
		fixed := ui.Clean(str(f, "fixed"))
		if fixed == "" && f["unfixed"] == true && f["malicious"] != true {
			fixed = ui.T(a.lang, "no_fix")
		} else if fixed == "" {
			fixed = "-"
		}
		st := str(f, "status")
		t.Add(ui.Cell{Text: ui.SevLabel(a.lang, sev), Sev: sev}, ui.Cell{Text: yes(f["kev"] == true), Sev: "kev"},
			ui.C(ui.Clean(str(f, "id"))), ui.C(pkg), ui.C(ui.Clean(str(f, "version"))), ui.C(fixed),
			ui.Cell{Text: ui.T(a.lang, st), Dim: st == "possible"}, ui.C(text(f["title"], a.lang)))
	}
	t.Render(a.out(), a.painter(), a.env.Width)
}
