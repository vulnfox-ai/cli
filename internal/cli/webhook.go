package cli

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/vulnfox-ai/cli/internal/api"
	"github.com/vulnfox-ai/cli/internal/ui"
)

// tolerance is how old a webhook timestamp can be (Standard Webhooks recommends 5 minutes).
const tolerance = 5 * time.Minute

func (a *app) webhookCmd() *cobra.Command {
	c := &cobra.Command{
		Use:     "webhook",
		Aliases: []string{"webhooks"},
		Short:   "Signed webhooks that receive your alerts as JSON",
		Long: "Signed webhooks: every alert from your stacks and watchlist is POSTed as JSON to your URL\n" +
			"as it happens. Signatures follow Standard Webhooks (webhook-id, webhook-timestamp,\n" +
			"webhook-signature), so its libraries can verify them; `vulnfox webhook verify` too.\n" +
			"Up to 3 per account, https on port 443 only.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return a.hookList() },
	}
	c.AddCommand(&cobra.Command{
		Use:     "add <url>",
		Short:   "Add a webhook and print its secret (shown only once)",
		Example: "  vulnfox webhook add https://example.com/vulnfox",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.hookSecret(http.MethodPost, "/webhooks", map[string]any{"url": args[0]})
		},
	}, &cobra.Command{
		Use:     "rm <id>",
		Aliases: []string{"delete"},
		Short:   "Delete a webhook",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cl, err := a.keyed()
			if err != nil {
				return err
			}
			if err := cl.Do(ctx(), http.MethodDelete, hookPath(args[0], ""), nil, nil, nil); err != nil {
				return a.explain(err)
			}
			fmt.Fprintln(a.env.Stderr, ui.T(a.lang, "deleted"))
			return nil
		},
	}, &cobra.Command{
		Use:   "test <id>",
		Short: "Send a signed ping (re-enables a disabled webhook if it answers 2xx)",
		Args:  cobra.ExactArgs(1),
		RunE:  func(cmd *cobra.Command, args []string) error { return a.hookTest(args[0]) },
	}, &cobra.Command{
		Use:   "rotate <id>",
		Short: "Rotate the secret (the old one stops working right away) and print the new one",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.hookSecret(http.MethodPost, hookPath(args[0], "/rotate"), nil)
		},
	}, &cobra.Command{
		Use:   "deliveries <id>",
		Short: "The last 20 deliveries (7 days)",
		Args:  cobra.ExactArgs(1),
		RunE:  func(cmd *cobra.Command, args []string) error { return a.hookDeliveries(args[0]) },
	}, a.verifyCmd())
	return c
}

func hookPath(id, suffix string) string { return "/webhooks/" + url.PathEscape(id) + suffix }

func (a *app) hookList() error {
	cl, err := a.keyed()
	if err != nil {
		return err
	}
	var raw json.RawMessage
	if err := cl.Get(ctx(), "/webhooks", nil, &raw); err != nil {
		return a.explain(err)
	}
	if a.json {
		return a.raw(&raw)
	}
	var res struct {
		Webhooks []map[string]any `json:"webhooks"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return err
	}
	if len(res.Webhooks) == 0 {
		a.printf("%s\n", ui.T(a.lang, "hooks_empty"))
		return nil
	}
	p := a.painter()
	t := ui.Table{Header: []string{
		ui.T(a.lang, "col.id"), ui.T(a.lang, "col.state"), ui.T(a.lang, "col.last"),
		ui.T(a.lang, "col.fails"), ui.T(a.lang, "col.url"),
	}}
	for _, w := range res.Webhooks {
		state := ui.C(ui.T(a.lang, "hook_enabled"))
		if w["enabled"] != true {
			state = ui.Cell{Text: ui.T(a.lang, "hook_disabled"), Dim: true}
		}
		last := "-"
		if s := str(w, "last_delivery"); s != "" {
			last = trimDate(s) + " · " + fmt.Sprint(w["last_status"])
		}
		n, _ := num(w, "failures")
		t.Add(ui.C(str(w, "id")), state, ui.C(last), ui.C(fmt.Sprintf("%.0f", n)), ui.C(ui.Clean(str(w, "url"))))
	}
	t.Render(a.out(), p, a.env.Width)
	return nil
}

// hookSecret creates or rotates and prints the secret on stdout (so it can be captured), with
// the explanation on stderr.
func (a *app) hookSecret(method, path string, body any) error {
	cl, err := a.keyed()
	if err != nil {
		return err
	}
	var raw json.RawMessage
	if err := cl.Do(ctx(), method, path, nil, body, &raw); err != nil {
		return a.explain(err)
	}
	if a.json {
		return a.raw(&raw)
	}
	var res map[string]any
	if err := json.Unmarshal(raw, &res); err != nil {
		return err
	}
	fmt.Fprintf(a.env.Stderr, ui.T(a.lang, "hook_secret")+"\n", str(res, "id"))
	a.printf("%s\n", str(res, "secret"))
	return nil
}

func (a *app) hookTest(id string) error {
	cl, err := a.keyed()
	if err != nil {
		return err
	}
	var res map[string]any
	err = cl.Do(ctx(), http.MethodPost, hookPath(id, "/test"), nil, nil, &res)
	var e *api.Error
	if errors.As(err, &e) && e.Status == http.StatusBadGateway && e.Body != nil {
		res, err = e.Body, nil // the endpoint answered badly: the body says how
	}
	if err != nil {
		return a.explain(err)
	}
	if a.json {
		if err := a.raw(res); err != nil {
			return err
		}
	}
	status := res["status"]
	if status == nil {
		status = "-"
	}
	if res["ok"] == true {
		if !a.json {
			fmt.Fprintf(a.env.Stderr, ui.T(a.lang, "hook_test_ok")+"\n", status)
		}
		return nil
	}
	return &ExitError{1, fmt.Errorf(ui.T(a.lang, "hook_test_fail"), status)}
}

func (a *app) hookDeliveries(id string) error {
	cl, err := a.keyed()
	if err != nil {
		return err
	}
	var raw json.RawMessage
	if err := cl.Get(ctx(), hookPath(id, "/deliveries"), nil, &raw); err != nil {
		return a.explain(err)
	}
	if a.json {
		return a.raw(&raw)
	}
	var res struct {
		Deliveries []map[string]any `json:"deliveries"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return err
	}
	if len(res.Deliveries) == 0 {
		a.printf("%s\n", ui.T(a.lang, "hook_no_deliveries"))
		return nil
	}
	p := a.painter()
	t := ui.Table{Header: []string{
		ui.T(a.lang, "col.when"), ui.T(a.lang, "col.type"), ui.T(a.lang, "col.status"),
		ui.T(a.lang, "col.ms"), ui.T(a.lang, "col.id"),
	}}
	for _, d := range res.Deliveries {
		st := ui.C(ui.Clean(fmt.Sprint(d["status"])))
		ms, _ := num(d, "ms")
		t.Add(ui.C(strings.Replace(str(d, "at"), "T", " ", 1)), ui.C(str(d, "type")), st,
			ui.C(fmt.Sprintf("%.0f", ms)), ui.C(str(d, "msg")))
	}
	t.Render(a.out(), p, a.env.Width)
	return nil
}

func (a *app) verifyCmd() *cobra.Command {
	var secret, id, ts, sig, bodyFile string
	var ignoreTime bool
	c := &cobra.Command{
		Use:   "verify",
		Short: "Check a webhook signature locally (to debug your receiver)",
		Long: "Checks a delivery against your secret, like your receiver should. The body must be the\n" +
			"exact bytes received. The secret comes from --secret or $VULNFOX_WEBHOOK_SECRET.\n" +
			"Exits 0 if valid, 1 if not. Nothing is sent anywhere.",
		Example: "  vulnfox webhook verify --id msg_… --timestamp 1764590400 \\\n" +
			"    --signature 'v1,K5oZ…' --body body.json",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if secret == "" {
				secret = a.env.Getenv("VULNFOX_WEBHOOK_SECRET")
			}
			if secret == "" || id == "" || ts == "" || sig == "" || bodyFile == "" {
				return &ExitError{2, errors.New("need --secret (or $VULNFOX_WEBHOOK_SECRET), --id, --timestamp, --signature and --body")}
			}
			var body []byte
			var err error
			if bodyFile == "-" {
				body, err = io.ReadAll(io.LimitReader(a.env.Stdin, 10<<20))
			} else {
				body, err = os.ReadFile(bodyFile)
			}
			if err != nil {
				return &ExitError{2, err}
			}
			now := time.Now()
			if ignoreTime {
				now = time.Time{}
			}
			ok, err := VerifySignature(secret, id, ts, sig, body, now)
			if err != nil {
				return &ExitError{2, err}
			}
			if !ok {
				return &ExitError{1, errors.New(ui.T(a.lang, "sig_invalid"))}
			}
			fmt.Fprintln(a.env.Stderr, ui.T(a.lang, "sig_valid"))
			return nil
		},
	}
	f := c.Flags()
	f.StringVar(&secret, "secret", "", "the webhook secret (whsec_…)")
	f.StringVar(&id, "id", "", "the webhook-id header")
	f.StringVar(&ts, "timestamp", "", "the webhook-timestamp header")
	f.StringVar(&sig, "signature", "", "the webhook-signature header")
	f.StringVar(&bodyFile, "body", "", "file with the raw body (- for stdin)")
	f.BoolVar(&ignoreTime, "ignore-time", false, "skip the 5-minute timestamp check (old captured deliveries)")
	return c
}

// VerifySignature checks a Standard Webhooks signature. A zero now skips the timestamp check.
// The header may hold several space-separated signatures; one match is enough.
func VerifySignature(secret, id, ts, header string, body []byte, now time.Time) (bool, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_"))
	if err != nil {
		return false, fmt.Errorf("the secret is not valid base64: %w", err)
	}
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return false, fmt.Errorf("--timestamp must be Unix seconds: %w", err)
	}
	if !now.IsZero() && math.Abs(now.Sub(time.Unix(sec, 0)).Seconds()) > tolerance.Seconds() {
		return false, nil
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(id + "." + ts + "."))
	mac.Write(body)
	want := "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
	for _, s := range strings.Fields(header) {
		if hmac.Equal([]byte(s), []byte(want)) {
			return true, nil
		}
	}
	return false, nil
}
