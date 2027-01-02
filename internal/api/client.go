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
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultBase is the production API.
const DefaultBase = "https://api.vulnfox.ai/v1"

// maxResponse caps how much of a response body is read (the biggest public list is a few MB).
const maxResponse = 64 << 20

// Client talks to the API. Key may be empty: then the routes that have a version without login
// go to /v1/anon/… (per-IP daily allowance) and the rest answer 401 as before.
type Client struct {
	Base    string
	Key     string
	Version string
	// Lang goes as Accept-Language (the server picks the language of its messages); "" = none.
	Lang string
	HTTP *http.Client

	mu sync.Mutex
	// What the requests without login saw: whether any was sent, the allowance left per kind
	// (x-ratelimit-*) and whether a list was cut to its first page.
	anonUsed bool
	quotas   map[string]Quota
	cut      bool
}

// Quota is what is left of an allowance, from the x-ratelimit-* headers.
type Quota struct {
	Limit     int
	Remaining int
}

// AnonPages is how many pages a list reads without login: each page costs one query of the
// per-IP allowance, so a walk does not spend it all at once.
const AnonPages = 1

// AnonBatch is how many package URLs go in one scan without login (the API takes up to 2,000).
const AnonBatch = 2000

var anonCVE = regexp.MustCompile(`^/cve/CVE-\d{4}-\d{4,}$`)

// anonPath is the /v1/anon/… version of a route, if it has one: reads of KEV, incidents,
// advisories, status, search and one CVE, and the scan.
func anonPath(method, path string) (string, bool) {
	switch method {
	case http.MethodPost:
		if path == "/scan" {
			return "/anon/scan", true
		}
	case http.MethodGet, http.MethodHead:
		switch path {
		case "/kev", "/incidents", "/advisories", "/status", "/search":
			return "/anon" + path, true
		}
		if anonCVE.MatchString(path) {
			return "/anon" + path, true
		}
	}
	return "", false
}

// Anonymous reports whether a request without login was sent.
func (c *Client) Anonymous() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.anonUsed
}

// Quotas returns the allowance left per kind ("scan", "query") seen in requests without login.
func (c *Client) Quotas() map[string]Quota {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]Quota, len(c.quotas))
	for k, v := range c.quotas {
		out[k] = v
	}
	return out
}

// Cut reports whether a list was cut to AnonPages because there is no login.
func (c *Client) Cut() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cut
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
	RetryAfter int    // seconds, on 429 (Retry-After as seconds or as an HTTP date); 0 = not sent
	// On 429: which quota ran out ("scan" = daily scans per account; "minute" or "day" =
	// requests per key) and its size. Empty or 0 when the answer does not say.
	Scope string
	Limit int
	// Message is the "message" field: on a 429 without login the server writes it (language
	// from Accept-Language) and the CLI shows it as is.
	Message string
	// Anon is true when the request went to /v1/anon/… (no key); Path is the route asked for.
	Anon bool
	Path string
	Body map[string]any
}

// LoginRequired reports whether the allowance without login ran out (429 login_required).
func (e *Error) LoginRequired() bool {
	return e.Status == http.StatusTooManyRequests && e.Code == "login_required"
}

// ScanQuota reports whether this is the daily scan quota of the account (429 scope=scan).
func (e *Error) ScanQuota() bool {
	return e.Status == http.StatusTooManyRequests && e.Scope == "scan"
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
	route, anon := path, false
	if c.Key == "" {
		if p, ok := anonPath(method, path); ok {
			path, anon = p, true
		}
	}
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
	if c.Lang != "" {
		req.Header.Set("Accept-Language", c.Lang)
	}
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
	if anon {
		c.sawAnon(route, resp.Header)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		e := &Error{Status: resp.StatusCode, Anon: anon, Path: route}
		if json.Unmarshal(data, &e.Body) == nil {
			e.Code, _ = e.Body["error"].(string)
			e.Scope, _ = e.Body["scope"].(string)
			e.Message, _ = e.Body["message"].(string)
			if n, ok := e.Body["limit"].(float64); ok && n > 0 {
				e.Limit = int(n)
			}
		}
		e.RetryAfter = retryAfter(resp.Header.Get("Retry-After"), time.Now())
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

// sawAnon records an answer to a request without login and the allowance it reports.
func (c *Client) sawAnon(route string, h http.Header) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.anonUsed = true
	limit, err1 := strconv.Atoi(strings.TrimSpace(h.Get("X-RateLimit-Limit")))
	left, err2 := strconv.Atoi(strings.TrimSpace(h.Get("X-RateLimit-Remaining")))
	if err1 != nil || err2 != nil || limit <= 0 || left < 0 {
		return
	}
	kind := "query"
	if route == "/scan" {
		kind = "scan"
	}
	if c.quotas == nil {
		c.quotas = map[string]Quota{}
	}
	c.quotas[kind] = Quota{Limit: limit, Remaining: left}
}

// retryAfter reads a Retry-After header: delay in seconds or an HTTP date (RFC 9110). 0 when it
// is missing, malformed or already past.
func retryAfter(v string, now time.Time) int {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if n, err := strconv.Atoi(v); err == nil {
		return max(n, 0)
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := t.Sub(now); d > 0 {
			return int((d + time.Second - 1) / time.Second)
		}
	}
	return 0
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

// PageSize is the page asked for when walking a list (the API allows up to 100).
const PageSize = 100

// ErrTruncated means Walk hit its page limit while the list still had more pages: the rows
// read so far are only part of the answer.
type ErrTruncated struct{ Pages int }

func (e *ErrTruncated) Error() string {
	return fmt.Sprintf("list truncated after %d pages", e.Pages)
}

// Walk reads a list route page by page, following next_cursor, and calls fn with the new rows
// of each page. A row whose id was already seen is dropped: the API is a live listing and a row
// whose date was corrected upstream can come again. fn returns false to stop. If maxPages pages
// were read and there are more, it returns *ErrTruncated (never a silent cut). An old unpaged
// answer (no next_cursor) is a single page.
func (c *Client) Walk(ctx context.Context, path string, query url.Values, maxPages int,
	fn func(rows []map[string]any) bool) error {
	q := url.Values{}
	for k, v := range query {
		q[k] = v
	}
	q.Set("limit", strconv.Itoa(PageSize))
	_, anon := anonPath(http.MethodGet, path)
	anon = anon && c.Key == ""
	if anon {
		maxPages = min(maxPages, AnonPages)
	}
	seen := map[string]bool{}
	for page := 0; page < maxPages; page++ {
		var res struct {
			Items      []map[string]any `json:"items"`
			NextCursor *string          `json:"next_cursor"`
		}
		if err := c.Get(ctx, path, q, &res); err != nil {
			return err
		}
		rows := make([]map[string]any, 0, len(res.Items))
		for _, it := range res.Items {
			id, _ := it["id"].(string)
			if id != "" {
				if seen[id] {
					continue
				}
				seen[id] = true
			}
			rows = append(rows, it)
		}
		if !fn(rows) || res.NextCursor == nil || *res.NextCursor == "" {
			return nil
		}
		if anon && page+1 == maxPages {
			// Without login a list is one short page on purpose: not an error, the summary says so.
			c.mu.Lock()
			c.cut = true
			c.mu.Unlock()
			return nil
		}
		q.Set("cursor", *res.NextCursor)
	}
	return &ErrTruncated{Pages: maxPages}
}
