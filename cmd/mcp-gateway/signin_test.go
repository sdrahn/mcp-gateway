package main

import (
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sdrahn/mcp-gateway/internal/config"
)

// The approval page and the console reach the sign-in issuer with its
// ca_file (#476): an identity provider whose certificate a private CA
// signed, named as the first of http.issuers, takes the page's sign-in;
// without the ca_file the page cannot reach it.
func TestApprovalPageSignInCA(t *testing.T) {
	idp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := "https://" + r.Host
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": base, "authorization_endpoint": base + "/authorize",
			"token_endpoint": base + "/token", "code_challenge_methods_supported": []string{"S256"}})
	}))
	t.Cleanup(idp.Close)
	caFile := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: idp.Certificate().Raw}), 0o644); err != nil {
		t.Fatal(err)
	}
	signIn := func(ca string) (int, string, string) {
		t.Helper()
		gw := &config.Gateway{HTTP: config.HTTP{Listen: ":9443", Audience: "https://gw.example.com:9443/mcp",
			Issuers: []config.Issuer{{Issuer: idp.URL, CAFile: ca}}}}
		gw.Approvals.Page.ClientID = "approvals"
		pg, err := newApprovalPage(slog.New(slog.DiscardHandler), gw, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(pg.Handler())
		defer srv.Close()
		c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := c.Get(srv.URL + "/approvals/")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header.Get("Location"), string(b)
	}
	if code, loc, body := signIn(caFile); code != http.StatusFound || !strings.HasPrefix(loc, idp.URL+"/authorize?") ||
		!strings.Contains(loc, "client_id=approvals") {
		t.Errorf("with ca_file: %d %q %s", code, loc, body)
	}
	if code, _, body := signIn(""); code != http.StatusBadGateway || !strings.Contains(body, "Sign-in unavailable") ||
		!strings.Contains(body, "certificate") {
		t.Errorf("without ca_file: %d %s", code, body)
	}
	// A ca_file that cannot be read: the gateway starts, and the page
	// cannot reach the provider (the doctor names the file).
	if code, _, body := signIn(filepath.Join(t.TempDir(), "missing.crt")); code != http.StatusBadGateway || !strings.Contains(body, "Sign-in unavailable") {
		t.Errorf("a missing ca_file: %d %s", code, body)
	}
}
