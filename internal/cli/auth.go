package cli

import (
	"bufio"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/vulnfox-ai/cli/internal/api"
	"github.com/vulnfox-ai/cli/internal/config"
	"github.com/vulnfox-ai/cli/internal/ui"
)

func (a *app) authCmd() *cobra.Command {
	c := &cobra.Command{Use: "auth", Short: "Save, check or remove your API key"}
	c.AddCommand(&cobra.Command{
		Use:   "login",
		Short: "Save an API key (read from the terminal without echo, or from stdin)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			key, _ := a.key()
			if a.keyFlag == "" {
				var err error
				if key, err = a.readKey(); err != nil {
					return err
				}
			}
			key = strings.TrimSpace(key)
			if !config.ValidKey(key) {
				return errors.New("that does not look like a VulnFox key (vf_ + 32 letters and digits)")
			}
			me, err := a.whoami(key)
			if err != nil {
				return err
			}
			a.cfg.Key = key
			if a.apiFlag != "" {
				a.cfg.API = a.base()
			}
			if err := config.Save(a.cfgDir, a.cfg); err != nil {
				return err
			}
			fmt.Fprintf(a.env.Stderr, ui.T(a.lang, "logged_in")+"\n", a.cfgDir, me)
			return nil
		},
	})
	c.AddCommand(&cobra.Command{
		Use:   "status",
		Short: "Show which key is in use and check it",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			key, from := a.key()
			if key == "" {
				return fmt.Errorf(ui.T(a.lang, "no_key"), a.site())
			}
			me, err := a.whoami(key)
			if err != nil {
				return err
			}
			a.printf(ui.T(a.lang, "key_from")+"\n", key[:min(7, len(key))], from, me)
			a.printf("API: %s\n", a.base())
			return nil
		},
	})
	c.AddCommand(&cobra.Command{
		Use:   "logout",
		Short: "Remove the saved key",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			a.cfg.Key = ""
			if err := config.Save(a.cfgDir, a.cfg); err != nil {
				return err
			}
			fmt.Fprintf(a.env.Stderr, ui.T(a.lang, "logged_out")+"\n", a.cfgDir)
			return nil
		},
	})
	return c
}

func (a *app) readKey() (string, error) {
	fmt.Fprintf(a.env.Stderr, ui.T(a.lang, "paste_key"), a.site())
	if a.env.ReadSecret != nil {
		return a.env.ReadSecret()
	}
	line, err := bufio.NewReader(a.env.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	fmt.Fprintln(a.env.Stderr)
	return line, nil
}

// whoami checks the key against /v1/me and returns the account's email (or username).
func (a *app) whoami(key string) (string, error) {
	var me map[string]any
	if err := api.New(a.base(), key, Version).Get(ctx(), "/me", nil, &me); err != nil {
		return "", a.explain(err)
	}
	for _, k := range []string{"email", "username"} {
		if s := str(me, k); s != "" {
			return ui.Clean(s), nil
		}
	}
	return "?", nil
}
