package cmd

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/c-lgrant/tvault/internal/config"
)

// fakeWebhook serves the two endpoints the CLI probes on a running webhook.
func fakeWebhook(t *testing.T) *httptest.Server {
	return fakeWebhookReporting(t, "")
}

// fakeWebhookReporting is fakeWebhook with a fixed reported webhookUrl; empty
// means the server's own address.
func fakeWebhookReporting(t *testing.T, reported string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/health":
			w.Write([]byte(`{"status":"healthy"}`))
		case "/v1/register-url":
			self := reported
			if self == "" {
				self = "http://" + r.Host
			}
			w.Write([]byte(`{"registrationUrl":"https://tv.example/register?hmac_hash=h1","code":"c1","expiresIn":60,"webhookUrl":"` + self + `"}`))
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestWebhookBind(t *testing.T) {
	wh := fakeWebhook(t)
	var bound string
	cp := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/vault/webhook-bind" {
			bound = r.Method
			w.Write([]byte(`{"status":"ok","vaultMode":"webhook","webhookCapabilities":["tv-store"]}`))
			return
		}
		w.WriteHeader(404)
	})
	setupContext(t, &config.Context{Type: "key", APIURL: cp.srv.URL, APIKey: "tvkey_k", Identity: "me"})
	origHTTP := webhookHTTP
	defer func() { webhookHTTP = origHTTP }()
	webhookHTTP = wh.Client()

	stdout, stderr, err := run(t, "webhook", "bind", "--url", wh.URL)
	if err != nil {
		t.Fatalf("bind: %v", err)
	}
	if bound != "POST" {
		t.Errorf("control plane bind not called")
	}
	if stdout != "" || !strings.Contains(stderr, "Webhook bound") {
		t.Errorf("stdout=%q stderr=%q", stdout, stderr)
	}
}

func TestSplitBindLink(t *testing.T) {
	cases := []struct{ in, url, token string }{
		{"https://wh.example.com", "https://wh.example.com", ""},
		{"wh.example.com/", "https://wh.example.com", ""},
		{"https://wh.example.com/bind?token=abc&tv=https%3A%2F%2Ftv", "https://wh.example.com", "abc"},
		{"https://wh.example.com/sub/bind?token=abc", "https://wh.example.com/sub", "abc"},
		{"https://wh.example.com/hooks/bind", "https://wh.example.com/hooks/bind", ""},
		{"https://wh.example.com/bind?tv=https%3A%2F%2Ftv", "https://wh.example.com", ""},
		{"https://wh.example.com/bind?token=a%zz", "https://wh.example.com/bind?token=a%zz", ""},
	}
	for _, c := range cases {
		u, tok := splitBindLink(c.in)
		if u != c.url || tok != c.token {
			t.Errorf("splitBindLink(%q) = %q, %q; want %q, %q", c.in, u, tok, c.url, c.token)
		}
	}
}

func TestWebhookBindSendsTokenFromBindLink(t *testing.T) {
	var gotToken string
	wh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/health":
			w.Write([]byte(`{"status":"healthy"}`))
		case "/v1/register-url":
			gotToken = r.Header.Get("x-tv-bind-token")
			if gotToken == "" {
				w.WriteHeader(403)
				return
			}
			w.Write([]byte(`{"registrationUrl":"https://tv.example/register?hmac_hash=h1","code":"c1","expiresIn":60,"webhookUrl":"http://` + r.Host + `"}`))
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(wh.Close)
	cp := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"status":"ok","vaultMode":"webhook","webhookCapabilities":[]}`))
	})
	setupContext(t, &config.Context{Type: "key", APIURL: cp.srv.URL, APIKey: "tvkey_k", Identity: "me"})
	origHTTP := webhookHTTP
	defer func() { webhookHTTP = origHTTP }()
	webhookHTTP = wh.Client()

	if _, _, err := run(t, "webhook", "bind", "--url", wh.URL); err == nil || !strings.Contains(err.Error(), "bind token") {
		t.Errorf("plain URL on an unbound webhook: err = %v, want a bind token error", err)
	}
	if _, _, err := run(t, "webhook", "bind", "--url", wh.URL+"/bind?token=tok-abc"); err != nil {
		t.Fatalf("bind link: %v", err)
	}
	if gotToken != "tok-abc" {
		t.Errorf("token sent = %q, want tok-abc", gotToken)
	}
}

func TestWebhookBindRequiresHTTPS(t *testing.T) {
	setupContext(t, &config.Context{Type: "key", APIURL: "http://127.0.0.1:1", APIKey: "tvkey_k", Identity: "me"})
	_, _, err := run(t, "webhook", "bind", "--url", "http://wh.example.com")
	if err == nil || !strings.Contains(err.Error(), "https") {
		t.Errorf("err = %v, want an https requirement", err)
	}
}

func TestWebhookBindOriginMismatch(t *testing.T) {
	wh := fakeWebhookReporting(t, "https://elsewhere.example.com")
	bound := false
	cp := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/vault/webhook-bind" {
			bound = true
		}
		w.WriteHeader(404)
	})
	setupContext(t, &config.Context{Type: "key", APIURL: cp.srv.URL, APIKey: "tvkey_k", Identity: "me"})
	origHTTP := webhookHTTP
	defer func() { webhookHTTP = origHTTP }()
	webhookHTTP = wh.Client()

	_, _, err := run(t, "webhook", "bind", "--url", wh.URL)
	if err == nil || !strings.Contains(err.Error(), "not the --url you gave") {
		t.Errorf("err = %v, want an origin mismatch", err)
	}
	if bound {
		t.Error("bind must not be sent on an origin mismatch")
	}
}

func TestWebhookBindNeedsURL(t *testing.T) {
	setupContext(t, &config.Context{Type: "key", APIURL: "http://127.0.0.1:1", APIKey: "tvkey_k", Identity: "me"})
	if _, _, err := run(t, "webhook", "bind"); err == nil || !strings.Contains(err.Error(), "--url") {
		t.Errorf("err = %v", err)
	}
}

func TestWebhookStatus(t *testing.T) {
	wh := fakeWebhook(t)
	cp := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/vault/status" {
			w.Write([]byte(`{"vaultMode":"webhook","webhook":{"url":"` + wh.URL + `","status":"active","lastHealthCheck":"t","lastHealthStatus":"healthy"},"webhookCapabilities":["tv-store"]}`))
			return
		}
		w.WriteHeader(404)
	})
	setupContext(t, &config.Context{Type: "key", APIURL: cp.srv.URL, APIKey: "tvkey_k", Identity: "me"})
	origHTTP := webhookHTTP
	defer func() { webhookHTTP = origHTTP }()
	webhookHTTP = wh.Client()

	stdout, stderr, err := run(t, "webhook", "status")
	if err != nil {
		t.Fatal(err)
	}
	out := stdout + stderr
	for _, want := range []string{"vault mode: webhook", "probe     : healthy", "tv-store"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %q", want, out)
		}
	}
	if strings.Contains(out, "Local:") {
		t.Errorf("local container state must be gone: %q", out)
	}
}

// The init/up/down subcommands were removed; cobra's unknown-command error
// is the whole story for old scripts.
func TestWebhookRemovedCommands(t *testing.T) {
	setupContext(t, &config.Context{Type: "key", APIURL: "http://127.0.0.1:1", APIKey: "tvkey_k", Identity: "me"})
	for _, sub := range []string{"init", "up", "down"} {
		_, _, err := run(t, "webhook", sub)
		if err == nil || !strings.Contains(err.Error(), "unknown command") {
			t.Errorf("webhook %s: err = %v, want unknown command", sub, err)
		}
	}
}
