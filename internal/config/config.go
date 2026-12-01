// Package config stores the API key and base URL in the user's config directory.
package config

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
)

// Config is what `vulnfox auth login` saves.
type Config struct {
	Key string `json:"key,omitempty"`
	API string `json:"api,omitempty"`
}

var keyRe = regexp.MustCompile(`^vf_[A-Za-z0-9]{32}$`)

// ValidKey reports whether s looks like a VulnFox API key.
func ValidKey(s string) bool { return keyRe.MatchString(s) }

// Dir is $XDG_CONFIG_HOME/vulnfox or ~/.config/vulnfox (the OS config dir on Windows).
func Dir(getenv func(string) string) (string, error) {
	if d := getenv("XDG_CONFIG_HOME"); d != "" {
		return filepath.Join(d, "vulnfox"), nil
	}
	if runtime.GOOS == "windows" {
		d, err := os.UserConfigDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(d, "vulnfox"), nil
	}
	home := getenv("HOME")
	if home == "" {
		var err error
		if home, err = os.UserHomeDir(); err != nil {
			return "", err
		}
	}
	return filepath.Join(home, ".config", "vulnfox"), nil
}

// Load reads dir/config.json; a missing file is an empty config.
func Load(dir string) (Config, error) {
	var c Config
	b, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	return c, json.Unmarshal(b, &c)
}

// Save writes dir/config.json readable only by the user.
func Save(dir string, c Config) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	p := filepath.Join(dir, "config.json")
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}
