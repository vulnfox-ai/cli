package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestMCPURL(t *testing.T) {
	cases := map[string]string{
		"https://api.vulnfox.ai/v1":                "https://mcp.vulnfox.ai/mcp",
		"https://api.vulnfox.ai/v1/":               "https://mcp.vulnfox.ai/mcp",
		"https://d111111abcdef8.cloudfront.net/v1": "https://d111111abcdef8.cloudfront.net/mcp",
		"http://localhost:8080/v1":                 "http://localhost:8080/mcp",
	}
	for in, want := range cases {
		if got := MCPURL(in); got != want {
			t.Errorf("MCPURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWalkFollowsCursorAndDropsRepeats(t *testing.T) {
	pages := map[string]string{
		"":   `{"total":5,"items":[{"id":"a"},{"id":"b"}],"next_cursor":"c1"}`,
		"c1": `{"total":5,"items":[{"id":"b"},{"id":"c"}],"next_cursor":"c2"}`,
		"c2": `{"total":5,"items":[{"id":"d"}],"next_cursor":null}`,
	}
	var limits []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limits = append(limits, r.URL.Query().Get("limit"))
		_, _ = w.Write([]byte(pages[r.URL.Query().Get("cursor")]))
	}))
	defer srv.Close()
	var got []string
	err := New(srv.URL, "k", "t").Walk(context.Background(), "/kev", nil, 10, func(rows []map[string]any) bool {
		for _, r := range rows {
			got = append(got, r["id"].(string))
		}
		return true
	})
	if err != nil || strings.Join(got, ",") != "a,b,c,d" {
		t.Fatalf("got %v, %v", got, err)
	}
	if strings.Join(limits, ",") != "100,100,100" {
		t.Fatalf("limits %v", limits)
	}
}

func TestWalkStopsAndReadsOldUnpagedAnswers(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = w.Write([]byte(`{"items":[{"id":"a"},{"id":"b"}]}`))
	}))
	defer srv.Close()
	n := 0
	err := New(srv.URL, "k", "t").Walk(context.Background(), "/kev", nil, 10, func(rows []map[string]any) bool {
		n += len(rows)
		return true
	})
	if err != nil || n != 2 || calls != 1 {
		t.Fatalf("n=%d calls=%d err=%v", n, calls, err)
	}
}

func TestWalkReportsTruncation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"items":[{"id":"` + r.URL.Query().Get("cursor") + `x"}],"next_cursor":"n` + r.URL.Query().Get("cursor") + `"}`))
	}))
	defer srv.Close()
	n := 0
	err := New(srv.URL, "k", "t").Walk(context.Background(), "/kev", nil, 3, func(rows []map[string]any) bool {
		n += len(rows)
		return true
	})
	var tr *ErrTruncated
	if !errors.As(err, &tr) || tr.Pages != 3 || n != 3 {
		t.Fatalf("n=%d err=%v", n, err)
	}
}

func TestQuotaErrorFields(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "3600")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":"rate_limited","scope":"scan","limit":50}`))
	}))
	defer srv.Close()
	err := New(srv.URL+"/v1", "k", "t").Do(context.Background(), http.MethodPost, "/scan", nil, map[string]any{}, nil)
	var e *Error
	if !errors.As(err, &e) || !e.ScanQuota() || e.Limit != 50 || e.RetryAfter != 3600 || e.Code != "rate_limited" {
		t.Fatalf("err = %#v", err)
	}
	for _, scope := range []string{"minute", "day", ""} {
		if (&Error{Status: 429, Scope: scope}).ScanQuota() {
			t.Errorf("scope %q taken as the scan quota", scope)
		}
	}
	if (&Error{Status: 403, Scope: "scan"}).ScanQuota() {
		t.Error("a 403 taken as the scan quota")
	}
}

func TestRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 21, 21, 0, 0, 0, time.UTC)
	cases := map[string]int{
		"":                              0,
		"120":                           120,
		" 7 ":                           7,
		"-5":                            0,
		"soon":                          0,
		"Tue, 22 Dec 2026 00:00:00 GMT": 3 * 3600,
		"Mon, 21 Dec 2026 20:00:00 GMT": 0, // already past
	}
	for in, want := range cases {
		if got := retryAfter(in, now); got != want {
			t.Errorf("retryAfter(%q) = %d, want %d", in, got, want)
		}
	}
}
