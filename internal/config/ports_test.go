package config

import (
	"strings"
	"testing"
)

func TestURLPort(t *testing.T) {
	for u, want := range map[string]int{
		"https://h.example/mcp":      443,
		"http://127.0.0.1/mcp":       80,
		"https://h.example:8443/mcp": 8443,
		"http://proxy.example:3128":  3128,
	} {
		if got, err := URLPort(u); err != nil || got != want {
			t.Errorf("URLPort(%q) = %d, %v, want %d", u, got, err, want)
		}
	}
	if _, err := URLPort("h.example"); err == nil {
		t.Error("a URL without scheme or port")
	}
}

// 80 and 443 for servers and their sign-ins; also SELinux's proxy ports
// for proxies; servers.http_ports for both (D26).
func TestCheckURLPorts(t *testing.T) {
	g := &Gateway{}
	backends := func(defs ...Backend) map[string]*Backend {
		m := map[string]*Backend{}
		for i := range defs {
			defs[i].ApplyDefaults()
			m[defs[i].Name] = &defs[i]
		}
		return m
	}
	ok := backends(
		Backend{Name: "a", URL: "https://a.example/mcp"},
		Backend{Name: "b", URL: "https://b.example:443/mcp", Proxy: "http://proxy.example:3128"},
		Backend{Name: "c", URL: "https://c.example/mcp", Proxy: "http://proxy.example:10005"},
		Backend{Name: "d", URL: "http://127.0.0.1/mcp"},
		Backend{Name: "local", Command: []string{"/usr/bin/x"}},
	)
	if err := CheckURLPorts(g, ok); err != nil {
		t.Errorf("allowed: %v", err)
	}
	bad := backends(
		Backend{Name: "a", URL: "https://a.example:8443/mcp"},
		Backend{Name: "b", URL: "https://b.example/mcp", Proxy: "http://proxy.example:9999"},
		// A proxy port is not a server's port.
		Backend{Name: "c", URL: "https://c.example:3128/mcp"},
	)
	err := CheckURLPorts(g, bad)
	for _, want := range []string{"server a: url: port 8443 is not allowed", "server b: proxy: port 9999 is not allowed",
		"server c: url: port 3128 is not allowed", "servers.http_ports"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("refused: %v, want %q", err, want)
		}
	}
	g.Servers.HTTPPorts = []int{8443, 9999, 3128}
	if err := CheckURLPorts(g, bad); err != nil {
		t.Errorf("with servers.http_ports: %v", err)
	}
	if !g.HTTPPortAllowed(443) || g.HTTPPortAllowed(8080) || !g.ProxyPortAllowed(8080) || g.ProxyPortAllowed(9) {
		t.Error("the defaults")
	}
}

func TestLoadGatewayServersHTTPPorts(t *testing.T) {
	g, err := LoadGateway(writeFile(t, t.TempDir(), "gateway.yaml", "servers:\n  http_ports: [8443]\n"))
	if err != nil || len(g.Servers.HTTPPorts) != 1 || g.Servers.HTTPPorts[0] != 8443 {
		t.Fatalf("%v %+v", err, g.Servers)
	}
	for _, p := range []string{"0", "65536", "-1"} {
		if _, err := LoadGateway(writeFile(t, t.TempDir(), "gateway.yaml", "servers:\n  http_ports: ["+p+"]\n")); err == nil ||
			!strings.Contains(err.Error(), "servers.http_ports: "+p+" is not a port") {
			t.Errorf("%s: %v", p, err)
		}
	}
}
