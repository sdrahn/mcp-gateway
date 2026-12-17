package main

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// --check reads neither the listener's certificate and key nor the mail
// password: root may not under AppArmor's mcp-gateway profile (#603).
// The key is a FIFO here, which a read would block on.
func TestCheckReadsNoReloadFiles(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "key.pem")
	if err := syscall.Mkfifo(key, 0o600); err != nil {
		t.Skip("no FIFO:", err)
	}
	pw := filepath.Join(dir, "smtp-password")
	if err := syscall.Mkfifo(pw, 0o600); err != nil {
		t.Fatal(err)
	}
	servers := filepath.Join(dir, "servers.d")
	if err := os.Mkdir(servers, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "gateway.yaml")
	if err := os.WriteFile(cfg, []byte(`socket: `+filepath.Join(dir, "mcp.sock")+`
servers_dir: `+servers+`
vendor_servers_dir: `+filepath.Join(dir, "vendor.d")+`
http:
  listen: 127.0.0.1:0
  cert_file: `+filepath.Join(dir, "cert.pem")+`
  key_file: `+key+`
  issuer: https://idp.example
  audience: https://gw.example/mcp
notifications:
  email:
    smtp: 127.0.0.1:25
    from: gw@example
    username: gw
    password_file: `+pw+`
`), 0o644); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- run(slog.New(slog.NewTextHandler(&logs, nil)), cfg, true, filepath.Join(dir, "policy"))
	}()
	select {
	case err := <-done:
		if err != nil && strings.Contains(err.Error(), "loading configuration") {
			t.Fatalf("the test's configuration is refused: %v", err)
		}
		if !strings.Contains(logs.String(), "configuration valid") {
			t.Fatalf("--check stopped early: %v\n%s", err, logs.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("--check read the listener's key or the mail password (blocked on the FIFO)")
	}
}
