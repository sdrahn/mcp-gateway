package config

import (
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
)

// Servers holds what applies to all servers.
type Servers struct {
	// HTTPPorts are ports that servers defined with url, the hosts of
	// their sign-ins and their proxies may use besides DefaultHTTPPorts
	// and DefaultProxyPorts, on a host where the gateway checks the ports
	// (AppArmor, D26; CheckURLPorts). Where SELinux confines the
	// connector, its policy decides, and this list is not used.
	HTTPPorts []int `yaml:"http_ports"`
}

// DefaultHTTPPorts are the ports a server defined with url, and the
// hosts of its sign-in, may use where the gateway checks the ports.
var DefaultHTTPPorts = []int{80, 443}

// DefaultProxyPorts are the ports a proxy may use besides
// DefaultHTTPPorts: those of SELinux's squid_port_t (3128, 3401, 4827)
// and http_cache_port_t (8080, 8118, 8123, 10001-10010), which the
// connector's and the sign-in helper's domains may connect to.
var DefaultProxyPorts = []int{3128, 3401, 4827, 8080, 8118, 8123,
	10001, 10002, 10003, 10004, 10005, 10006, 10007, 10008, 10009, 10010}

func (s Servers) validate() error {
	for _, p := range s.HTTPPorts {
		if p < 1 || p > 65535 {
			return fmt.Errorf("servers.http_ports: %d is not a port (1 to 65535)", p)
		}
	}
	return nil
}

// HTTPPortAllowed reports whether a server defined with url, or the host
// of its sign-in, may use port: DefaultHTTPPorts or servers.http_ports.
func (g *Gateway) HTTPPortAllowed(port int) bool {
	return slices.Contains(DefaultHTTPPorts, port) || slices.Contains(g.Servers.HTTPPorts, port)
}

// ProxyPortAllowed reports whether a proxy may use port: also
// DefaultProxyPorts.
func (g *Gateway) ProxyPortAllowed(port int) bool {
	return g.HTTPPortAllowed(port) || slices.Contains(DefaultProxyPorts, port)
}

// URLPort returns the port u names, or its scheme's (http 80, https 443).
func URLPort(u string) (int, error) {
	pu, err := url.Parse(u)
	if err != nil {
		return 0, err
	}
	if p := pu.Port(); p != "" {
		return strconv.Atoi(p)
	}
	switch pu.Scheme {
	case "http":
		return 80, nil
	case "https":
		return 443, nil
	}
	return 0, fmt.Errorf("%s: no port and no scheme with one", u)
}

// CheckURLPorts refuses servers defined with url whose port, or whose
// proxy's port, the gateway does not allow (HTTPPortAllowed,
// ProxyPortAllowed). The caller checks only where no security module
// bounds the connector's ports: on a host with AppArmor, whose rules
// name no ports, and a kernel whose Landlock does not either (D26).
func CheckURLPorts(g *Gateway, backends map[string]*Backend) error {
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(backends)) {
		b := backends[name]
		if b.URL == "" {
			continue
		}
		if port, err := URLPort(b.URL); err != nil || !g.HTTPPortAllowed(port) {
			errs = append(errs, fmt.Errorf("server %s: url: port %s is not allowed on this host: use 80 or 443, or add it to servers.http_ports in gateway.yaml", name, portText(port, err)))
		}
		if b.Proxy != "" {
			if port, err := URLPort(b.Proxy); err != nil || !g.ProxyPortAllowed(port) {
				errs = append(errs, fmt.Errorf("server %s: proxy: port %s is not allowed on this host: use 80, 443 or a proxy port (3128, 8080, …), or add it to servers.http_ports in gateway.yaml", name, portText(port, err)))
			}
		}
	}
	return errors.Join(errs...)
}

func portText(port int, err error) string {
	if err != nil {
		return "(" + err.Error() + ")"
	}
	return strconv.Itoa(port)
}
