package cli

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestVerifySignatureVector(t *testing.T) {
	// Vector from the Standard Webhooks libraries.
	secret := "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
	id, ts := "msg_p5jXN8AQM9LWM0D4loKWxJek", "1614265330"
	body := []byte(`{"test": 2432232314}`)
	sig := "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="
	ok, err := VerifySignature(secret, id, ts, sig, body, time.Unix(1614265330, 0))
	if err != nil || !ok {
		t.Fatalf("vector: %v %v", ok, err)
	}
	if ok, _ := VerifySignature(secret, id, ts, "v1,bad "+sig, body, time.Time{}); !ok {
		t.Error("one of several signatures should be enough")
	}
	if ok, _ := VerifySignature(secret, id, ts, sig, append(body, ' '), time.Time{}); ok {
		t.Error("altered body passed")
	}
	if ok, _ := VerifySignature(secret, id, ts, sig, body, time.Unix(1614265330+301, 0)); ok {
		t.Error("old timestamp passed")
	}
	if _, err := VerifySignature("whsec_***", id, ts, sig, body, time.Time{}); err == nil {
		t.Error("bad secret should error")
	}
}

func TestWebhookCommands(t *testing.T) {
	var tested int
	mux := http.NewServeMux()
	js := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(v)
	}
	hook := map[string]any{"id": "0123456789abcdef", "url": "https://example.com/h", "enabled": false,
		"failures": 20.0, "last_status": 500.0, "last_delivery": "2026-12-01T10:00:00+00:00"}
	mux.HandleFunc("/v1/webhooks", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testKey {
			js(w, 401, map[string]any{"error": "invalid_key"})
			return
		}
		if r.Method == http.MethodPost {
			var b map[string]any
			json.NewDecoder(r.Body).Decode(&b)
			if b["url"] != "https://example.com/h" {
				t.Errorf("url = %v", b["url"])
			}
			js(w, 201, map[string]any{"id": "0123456789abcdef", "secret": "whsec_abc"})
			return
		}
		js(w, 200, map[string]any{"webhooks": []any{hook}})
	})
	mux.HandleFunc("POST /v1/webhooks/{id}/test", func(w http.ResponseWriter, r *http.Request) {
		tested++
		if tested == 1 {
			js(w, 502, map[string]any{"ok": false, "status": "TimeoutError"})
			return
		}
		js(w, 200, map[string]any{"ok": true, "status": 204.0})
	})
	mux.HandleFunc("POST /v1/webhooks/{id}/rotate", func(w http.ResponseWriter, r *http.Request) {
		js(w, 200, map[string]any{"id": r.PathValue("id"), "secret": "whsec_new"})
	})
	mux.HandleFunc("GET /v1/webhooks/{id}/deliveries", func(w http.ResponseWriter, r *http.Request) {
		js(w, 200, map[string]any{"deliveries": []any{map[string]any{
			"msg": "msg_1", "type": "ping", "status": 204.0, "ms": 120.0, "ok": true, "at": "2026-12-01T10:00:00+00:00",
		}}})
	})
	mux.HandleFunc("DELETE /v1/webhooks/{id}", func(w http.ResponseWriter, r *http.Request) {
		js(w, 200, map[string]any{"webhooks": []any{}})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	f := &fakeAPI{t: t, srv: srv}
	env := map[string]string{"VULNFOX_KEY": testKey}

	out, errOut, err := run(t, f, env, "", "webhook", "add", "https://example.com/h")
	if err != nil || out != "whsec_abc\n" || !strings.Contains(errOut, "0123456789abcdef") {
		t.Errorf("add: %v %q %q", err, out, errOut)
	}
	out, _, err = run(t, f, env, "", "webhook")
	if err != nil || !strings.Contains(out, "disabled") || !strings.Contains(out, "https://example.com/h") {
		t.Errorf("list: %v\n%s", err, out)
	}
	_, _, err = run(t, f, env, "", "webhook", "test", "0123456789abcdef")
	var e *ExitError
	if !errors.As(err, &e) || e.Code != 1 || !strings.Contains(err.Error(), "TimeoutError") {
		t.Errorf("failed test: %v", err)
	}
	if _, errOut, err := run(t, f, env, "", "webhook", "test", "0123456789abcdef"); err != nil || !strings.Contains(errOut, "204") {
		t.Errorf("test ok: %v %q", err, errOut)
	}
	if out, _, err := run(t, f, env, "", "webhook", "rotate", "0123456789abcdef"); err != nil || out != "whsec_new\n" {
		t.Errorf("rotate: %v %q", err, out)
	}
	if out, _, err := run(t, f, env, "", "webhook", "deliveries", "0123456789abcdef"); err != nil || !strings.Contains(out, "msg_1") {
		t.Errorf("deliveries: %v\n%s", err, out)
	}
	if _, _, err := run(t, f, env, "", "webhook", "rm", "0123456789abcdef"); err != nil {
		t.Errorf("rm: %v", err)
	}

	// verify, offline, with the body on stdin.
	vec := []string{"webhook", "verify", "--secret", "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw",
		"--id", "msg_p5jXN8AQM9LWM0D4loKWxJek", "--timestamp", "1614265330",
		"--signature", "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=", "--body", "-"}
	if _, _, err := run(t, f, nil, `{"test": 2432232314}`, append(vec, "--ignore-time")...); err != nil {
		t.Errorf("verify: %v", err)
	}
	if _, _, err := run(t, f, nil, `{"test": 2432232314}`, vec...); !errors.As(err, &e) || e.Code != 1 {
		t.Errorf("verify with old timestamp: %v", err)
	}
	if _, _, err := run(t, f, nil, "", "webhook", "verify"); !errors.As(err, &e) || e.Code != 2 {
		t.Errorf("verify without args: %v", err)
	}
}

func TestScanReports(t *testing.T) {
	f := newFake(t)
	env := map[string]string{"VULNFOX_KEY": testKey}
	dir := t.TempDir()
	lock := filepath.Join(dir, "package-lock.json")
	os.WriteFile(lock, []byte(`{"packages":{}}`), 0o600)
	sarif := filepath.Join(dir, "out.sarif")
	summary := filepath.Join(dir, "summary.md")
	os.WriteFile(summary, []byte("previous step\n"), 0o600)
	env["GITHUB_STEP_SUMMARY"] = summary
	if _, _, err := run(t, f, env, "", "scan", lock, "--sarif-out", sarif, "--summary-out", summary); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Rules []map[string]any `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []map[string]any `json:"results"`
		} `json:"runs"`
	}
	b, _ := os.ReadFile(sarif)
	if err := json.Unmarshal(b, &doc); err != nil || doc.Version != "2.1.0" {
		t.Fatalf("sarif: %v\n%s", err, b)
	}
	r := doc.Runs[0]
	if len(r.Results) != 1 || r.Results[0]["ruleId"] != "CVE-2021-23337" || r.Results[0]["level"] != "error" {
		t.Errorf("results: %v", r.Results)
	}
	if !strings.Contains(string(b), "fixed in 4.17.21") || !strings.Contains(string(b), `"security-severity": "8.0"`) {
		t.Errorf("sarif content:\n%s", b)
	}
	md, _ := os.ReadFile(summary)
	if !strings.HasPrefix(string(md), "previous step\n") || !strings.Contains(string(md), "[CVE-2021-23337](https://vulnfox.ai/en/cve/CVE-2021-23337/)") {
		t.Errorf("summary:\n%s", md)
	}
	// A file that is not $GITHUB_STEP_SUMMARY is overwritten.
	other := filepath.Join(dir, "other.md")
	os.WriteFile(other, []byte("old"), 0o600)
	run(t, f, env, "", "scan", lock, "--summary-out", other)
	if b, _ := os.ReadFile(other); strings.HasPrefix(string(b), "old") {
		t.Error("summary file not truncated")
	}
}

func TestMarkdownEscaping(t *testing.T) {
	got := md("a|b `c` <script>[x](y)*_")
	for _, bad := range []string{"<script>", "`", "[x](", "a|b"} {
		if strings.Contains(got, bad) {
			t.Errorf("%q still has %q", got, bad)
		}
	}
}
