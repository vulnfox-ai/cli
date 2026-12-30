package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
)

// anonServer records method + path, Authorization and Accept-Language of every request and
// answers with the x-ratelimit-* headers the API sends without login (synthetic values).
type anonServer struct {
	mu    sync.Mutex
	paths []string
	auth  []string
	lang  []string
}

func (s *anonServer) start(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.paths = append(s.paths, r.Method+" "+r.URL.Path)
		s.auth = append(s.auth, r.Header.Get("Authorization"))
		s.lang = append(s.lang, r.Header.Get("Accept-Language"))
		s.mu.Unlock()
		if h != nil {
			h(w, r)
			return
		}
		w.Header().Set("X-RateLimit-Limit", "100")
		w.Header().Set("X-RateLimit-Remaining", "42")
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestAnonRoutesWithoutKey(t *testing.T) {
	var s anonServer
	srv := s.start(t, nil)
	c := New(srv.URL+"/v1", "", "t")
	c.Lang = "es-AR, es;q=0.9"
	bg := context.Background()
	for _, p := range []string{"/kev", "/incidents", "/advisories", "/status", "/search", "/cve/CVE-2021-44228",
		"/latest", "/news", "/trending", "/advisories/distros", "/cve/not-a-cve", "/me"} {
		_ = c.Get(bg, p, url.Values{"q": {"x"}}, nil)
	}
	_ = c.Do(bg, http.MethodPost, "/scan", nil, map[string]any{}, nil)
	_ = c.Do(bg, http.MethodPost, "/stacks", nil, map[string]any{}, nil)
	want := []string{"GET /v1/anon/kev", "GET /v1/anon/incidents", "GET /v1/anon/advisories", "GET /v1/anon/status",
		"GET /v1/anon/search", "GET /v1/anon/cve/CVE-2021-44228",
		// No version without login: they go as before and the API answers 401.
		"GET /v1/latest", "GET /v1/news", "GET /v1/trending", "GET /v1/advisories/distros", "GET /v1/cve/not-a-cve", "GET /v1/me",
		"POST /v1/anon/scan", "POST /v1/stacks"}
	if len(s.paths) != len(want) {
		t.Fatalf("paths = %v", s.paths)
	}
	for i := range want {
		if s.paths[i] != want[i] {
			t.Errorf("request %d = %q, want %q", i, s.paths[i], want[i])
		}
		if s.auth[i] != "" {
			t.Errorf("request %d sent Authorization without a key", i)
		}
		if s.lang[i] != "es-AR, es;q=0.9" {
			t.Errorf("request %d Accept-Language = %q", i, s.lang[i])
		}
	}
	if !c.Anonymous() {
		t.Error("Anonymous() = false after requests without login")
	}
	q := c.Quotas()
	if q["query"] != (Quota{100, 42}) || q["scan"] != (Quota{100, 42}) {
		t.Errorf("quotas = %v", q)
	}
}

func TestKeyNeverGoesAnon(t *testing.T) {
	var s anonServer
	srv := s.start(t, nil)
	c := New(srv.URL+"/v1", "vf_k", "t")
	_ = c.Get(context.Background(), "/kev", nil, nil)
	_ = c.Do(context.Background(), http.MethodPost, "/scan", nil, map[string]any{}, nil)
	if s.paths[0] != "GET /v1/kev" || s.paths[1] != "POST /v1/scan" || s.auth[0] != "Bearer vf_k" {
		t.Fatalf("paths = %v auth = %v", s.paths, s.auth)
	}
	if s.lang[0] != "" {
		t.Errorf("Accept-Language %q with no Lang set", s.lang[0])
	}
	if c.Anonymous() || len(c.Quotas()) != 0 {
		t.Error("a keyed client reported requests without login")
	}
}

func TestAnonWalkReadsOnePage(t *testing.T) {
	var s anonServer
	srv := s.start(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"items":[{"id":"a"},{"id":"b"}],"next_cursor":"n"}`))
	})
	c := New(srv.URL+"/v1", "", "t")
	n := 0
	err := c.Walk(context.Background(), "/kev", nil, 30, func(rows []map[string]any) bool { n += len(rows); return true })
	if err != nil || n != 2 || len(s.paths) != 1 || !c.Cut() {
		t.Fatalf("n=%d requests=%d cut=%v err=%v", n, len(s.paths), c.Cut(), err)
	}
	// A list that fits in one page is not cut.
	var s2 anonServer
	srv2 := s2.start(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"items":[{"id":"a"}],"next_cursor":null}`))
	})
	c2 := New(srv2.URL+"/v1", "", "t")
	if err := c2.Walk(context.Background(), "/kev", nil, 30, func([]map[string]any) bool { return true }); err != nil || c2.Cut() {
		t.Fatalf("cut=%v err=%v", c2.Cut(), err)
	}
}

func TestLoginRequiredError(t *testing.T) {
	var s anonServer
	srv := s.start(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "600")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":"login_required","scope":"anon_query","limit":100,"login":"vulnfox auth login","message":"M"}`))
	})
	err := New(srv.URL+"/v1", "", "t").Get(context.Background(), "/kev", nil, nil)
	var e *Error
	if !errors.As(err, &e) || !e.LoginRequired() || e.Message != "M" || !e.Anon || e.Path != "/kev" ||
		e.RetryAfter != 600 || e.Limit != 100 {
		t.Fatalf("err = %#v", err)
	}
	if (&Error{Status: 429, Code: "rate_limited"}).LoginRequired() {
		t.Error("a keyed 429 read as login_required")
	}
}
