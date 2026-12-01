// Package api is a thin client for the VulnFox /v1 API.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// DefaultBase is the production API.
const DefaultBase = "https://api.vulnfox.ai/v1"

// maxResponse caps how much of a response body is read (the biggest public list is a few MB).
const maxResponse = 64 << 20

// Client talks to the API. Key may be empty for public routes.
type Client struct {
	Base    string
	Key     string
	Version string
	HTTP    *http.Client
}

// New returns a client with sane timeouts.
func New(base, key, version string) *Client {
	if base == "" {
		base = DefaultBase
	}
	return &Client{
		Base:    strings.TrimRight(base, "/"),
		Key:     key,
		Version: version,
		HTTP:    &http.Client{Timeout: 60 * time.Second},
	}
}

// UserAgent identifies the CLI to the API.
func (c *Client) UserAgent() string {
	return fmt.Sprintf("vulnfox-cli/%s (%s/%s)", c.Version, runtime.GOOS, runtime.GOARCH)
}

// Error is a non-2xx answer from the API.
type Error struct {
	Status     int
	Code       string // "error" field of the JSON body, when present
	RetryAfter int    // seconds, on 429
	Body       map[string]any
}

func (e *Error) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("HTTP %d: %s", e.Status, e.Code)
	}
	return fmt.Sprintf("HTTP %d", e.Status)
}

// ErrNoKey is returned when a keyed route is called without a key.
var ErrNoKey = errors.New("no API key")

// Get decodes GET path?query into out.
func (c *Client) Get(ctx context.Context, path string, query url.Values, out any) error {
	return c.Do(ctx, http.MethodGet, path, query, nil, out)
}

// Do sends a request; body (if not nil) goes as JSON and the JSON answer goes into out.
func (c *Client) Do(ctx context.Context, method, path string, query url.Values, body, out any) error {
	u := c.Base + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.UserAgent())
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Key != "" {
		req.Header.Set("Authorization", "Bearer "+c.Key)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		e := &Error{Status: resp.StatusCode}
		if json.Unmarshal(data, &e.Body) == nil {
			e.Code, _ = e.Body["error"].(string)
		}
		e.RetryAfter, _ = strconv.Atoi(resp.Header.Get("Retry-After"))
		return e
	}
	if out == nil {
		return nil
	}
	if raw, ok := out.(*json.RawMessage); ok {
		*raw = append((*raw)[:0], data...)
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("unexpected answer from %s: %w", path, err)
	}
	return nil
}

// MCPURL derives the MCP endpoint from the API base: api.<host>/v1 → mcp.<host>/mcp, otherwise
// <base without /v1>/mcp (staging and local).
func MCPURL(base string) string {
	u, err := url.Parse(strings.TrimRight(base, "/"))
	if err != nil {
		return strings.TrimSuffix(base, "/v1") + "/mcp"
	}
	if h, ok := strings.CutPrefix(u.Host, "api."); ok {
		u.Host = "mcp." + h
	}
	u.Path = strings.TrimSuffix(u.Path, "/v1") + "/mcp"
	return u.String()
}
