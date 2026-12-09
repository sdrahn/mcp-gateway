package config

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/sdrahn/mcp-gateway/internal/landlock"
)

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadGatewayDefaults(t *testing.T) {
	p := writeFile(t, t.TempDir(), "gateway.yaml", "{}\n")
	g, err := LoadGateway(p)
	if err != nil {
		t.Fatal(err)
	}
	if g.Socket != DefaultSocket || g.Policy.OPASocket != DefaultOPASocket || g.Policy.Timeout != DefaultPolicyTimeout ||
		g.Supervisor.Mode != "systemd" || g.Supervisor.SELinux != "auto" || g.ApprovalTimeout != DefaultApprovalTimeout ||
		g.Supervisor.IdleTimeout != DefaultIdleTimeout || g.Supervisor.StartTimeout != DefaultStartTimeout ||
		g.Approvals.ControlSocket != DefaultControl || g.Policy.WatchInterval != DefaultWatchInterval ||
		g.Limits.SessionsPerPrincipal != DefaultSessionsPerPrincipal || g.Limits.InstancesPerPrincipal != DefaultInstancesPerPrincipal ||
		g.Limits.Instances != 0 || g.Limits.TasksPerPrincipal != DefaultTasksPerPrincipal ||
		g.Limits.ContextsPerPrincipal != DefaultContextsPerPrincipal ||
		g.Tasks.Retention != DefaultTaskRetention || g.Tasks.MaxResultBytes != DefaultTaskMaxResultBytes {
		t.Errorf("defaults not applied: %+v", g)
	}
}

// agents.max_version caps Kit unless set; an empty map caps no client.
func TestAgentsMaxVersion(t *testing.T) {
	for content, want := range map[string]map[string]string{
		"{}\n":                         {"kit": "2025-11-25"},
		"agents:\n  max_version: {}\n": {},
		"agents:\n  max_version:\n    claude-code: 2025-06-18\n": {"claude-code": "2025-06-18"},
	} {
		g, err := LoadGateway(writeFile(t, t.TempDir(), "gateway.yaml", content))
		if err != nil {
			t.Fatal(err)
		}
		if !maps.Equal(g.Agents.MaxVersion, want) {
			t.Errorf("%q: max_version = %v, want %v", content, g.Agents.MaxVersion, want)
		}
	}
}

// agents.no_request_timeout names Kit unless set; [] names none.
func TestAgentsNoRequestTimeout(t *testing.T) {
	for content, want := range map[string][]string{
		"{}\n":                                {"kit"},
		"agents:\n  no_request_timeout: []\n": {},
		"agents:\n  no_request_timeout: [my-agent]\n": {"my-agent"},
	} {
		g, err := LoadGateway(writeFile(t, t.TempDir(), "gateway.yaml", content))
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(g.Agents.NoRequestTimeout, want) {
			t.Errorf("%q: no_request_timeout = %v, want %v", content, g.Agents.NoRequestTimeout, want)
		}
	}
}

// approvals.no_wait names Kit unless set; [] names none; an empty name is
// an error.
func TestApprovalsNoWait(t *testing.T) {
	for content, want := range map[string][]string{
		"{}\n":                             {"kit"},
		"approvals:\n  no_wait: []\n":      {},
		"approvals:\n  no_wait: [\"*\"]\n": {"*"},
	} {
		g, err := LoadGateway(writeFile(t, t.TempDir(), "gateway.yaml", content))
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(g.Approvals.NoWait, want) {
			t.Errorf("%q: no_wait = %v, want %v", content, g.Approvals.NoWait, want)
		}
	}
	if _, err := LoadGateway(writeFile(t, t.TempDir(), "gateway.yaml", "approvals:\n  no_wait: [\" \"]\n")); err == nil ||
		!strings.Contains(err.Error(), "approvals.no_wait: empty client name") {
		t.Errorf("empty name: %v", err)
	}
}

func TestLoadGatewayShippedExample(t *testing.T) {
	g, err := LoadGateway("../../config/gateway.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if g.Policy.Timeout != 250*time.Millisecond {
		t.Errorf("policy.timeout = %v", g.Policy.Timeout)
	}
}

const httpYAML = `http:
  listen: ":8443"
  cert_file: c
  key_file: k
  issuer: http://127.0.0.1:9000/realms/mcp
  audience: https://gw.example.com:8443/mcp
  scopes: [mcp]
`

func TestLoadGatewayHTTP(t *testing.T) {
	p := writeFile(t, t.TempDir(), "gateway.yaml", httpYAML)
	g, err := LoadGateway(p)
	if err != nil {
		t.Fatal(err)
	}
	if g.HTTP.GroupsClaim != "groups" || g.HTTP.SessionIdleTimeout != DefaultHTTPSessionIdle || g.HTTP.Scopes[0] != "mcp" ||
		g.HTTP.MaxConnections != DefaultHTTPMaxConnections {
		t.Errorf("http = %+v", g.HTTP)
	}
	if _, err := LoadGateway(writeFile(t, t.TempDir(), "gateway.yaml", strings.Replace(httpYAML, "scopes: [mcp]", "scopes: [mcp]\n  max_connections: -1", 1))); err == nil ||
		!strings.Contains(err.Error(), "http.max_connections") {
		t.Errorf("negative max_connections: %v", err)
	}
}

// Mail to another host needs STARTTLS unless set otherwise; on the local
// host, it is used if offered.
func TestEmailStartTLSDefault(t *testing.T) {
	for smtp, want := range map[string]string{
		"mail.example.com:587": "always", "10.0.0.25:25": "always",
		"localhost:25": "auto", "127.0.0.1:25": "auto", "[::1]:25": "auto",
	} {
		g, err := LoadGateway(writeFile(t, t.TempDir(), "gateway.yaml", "notifications:\n  email:\n    smtp: \""+smtp+"\"\n    from: gw@x\n"))
		if err != nil {
			t.Fatal(err)
		}
		if got := g.Notifications.Email.StartTLS; got != want {
			t.Errorf("%s: starttls %s, want %s", smtp, got, want)
		}
	}
	g, err := LoadGateway(writeFile(t, t.TempDir(), "gateway.yaml", "notifications:\n  email:\n    smtp: mail.example.com:25\n    from: gw@x\n    starttls: auto\n"))
	if err != nil || g.Notifications.Email.StartTLS != "auto" {
		t.Errorf("set: %v %v", g.Notifications.Email.StartTLS, err)
	}
}

func TestLoadGatewayErrors(t *testing.T) {
	tests := map[string]string{
		"unknown field":    "sockett: /run/x.sock\n",
		"relative socket":  "socket: mcp.sock\n",
		"http no tls":      "http:\n  listen: ':8443'\n  issuer: x\n  audience: y\n",
		"http no issuer":   "http:\n  listen: ':8443'\n  cert_file: c\n  key_file: k\n",
		"mtls no ca":       "http:\n  listen: ':8443'\n  cert_file: c\n  key_file: k\n  issuer: x\n  audience: y\n  client_auth: required\n",
		"bound no mtls":    "http:\n  listen: ':8443'\n  cert_file: c\n  key_file: k\n  issuer: x\n  audience: y\n  require_bound_tokens: true\n",
		"bad client auth":  "http:\n  listen: ':8443'\n  cert_file: c\n  key_file: k\n  issuer: x\n  audience: y\n  client_auth: maybe\n  client_ca_file: ca.pem\n",
		"bad mode":         "supervisor:\n  mode: docker\n",
		"fast watch":       "policy:\n  watch_interval: 10ms\n",
		"bad audit":        "audit:\n  kernel: maybe\n",
		"bad mcs range":    "supervisor:\n  mcs_range: c10-c20\n",
		"mcs out of range": "supervisor:\n  mcs_range: c1000.c1100\n",
		"mcs too small":    "supervisor:\n  mcs_range: c1.c4\n",
		"bad mcs avoid":    "supervisor:\n  mcs_avoid: maybe\n",
		"start too short":  "supervisor:\n  start_timeout: 500ms\n",
		"smtp no port":     "notifications:\n  email:\n    smtp: mail\n    from: gw@x\n",
		"smtp no from":     "notifications:\n  email:\n    smtp: mail:25\n",
		"bad starttls":     "notifications:\n  email:\n    smtp: mail:25\n    from: gw@x\n    starttls: maybe\n",
		"user no pass":     "notifications:\n  email:\n    smtp: mail:25\n    from: gw@x\n    username: gw\n",
		"url no id":        "approvals:\n  url_template: https://h/approve\n",
		"url plain":        "approvals:\n  url_template: http://h.example.com/{id}\n",
		"relative ctl":     "approvals:\n  control_socket: ctl.sock\n",
		"http issuer url":  "http:\n  listen: ':8443'\n  cert_file: c\n  key_file: k\n  issuer: idp\n  audience: https://gw/mcp\n",
		"http plain aud":   "http:\n  listen: ':8443'\n  cert_file: c\n  key_file: k\n  issuer: https://idp\n  audience: http://gw.example.com/mcp\n",
		"bad selinux":      "supervisor:\n  selinux: maybe\n",
		"negative limit":   "limits:\n  instances: -1\n",
		"negative tasks":   "limits:\n  tasks_per_principal: -1\n",
		"short retention":  "tasks:\n  retention: 30s\n",
		"tiny results":     "tasks:\n  max_result_bytes: 100\n",
		"bad max version":  "agents:\n  max_version:\n    kit: '2025-12-01'\n",
		"empty client":     "agents:\n  max_version:\n    '': '2025-11-25'\n",
		"empty patient":    "agents:\n  no_request_timeout: ['']\n",
	}
	for name, content := range tests {
		t.Run(name, func(t *testing.T) {
			p := writeFile(t, t.TempDir(), "gateway.yaml", content)
			if _, err := LoadGateway(p); err == nil {
				t.Error("expected error")
			}
		})
	}
}

func TestLoadBackendsShippedExamples(t *testing.T) {
	bs, err := LoadBackends("../../config/servers.d")
	if err != nil {
		t.Fatal(err)
	}
	if len(bs) == 0 {
		t.Fatal("no backends loaded")
	}
	for name, b := range bs {
		if b.Name != name {
			t.Errorf("key %q != name %q", name, b.Name)
		}
	}
}

// A mapping with a complex key and a merge key made gopkg.in/yaml.v3
// v3.0.1 panic (hash of unhashable type), and the gateway with it at
// startup; go.yaml.in/yaml/v3 returns an error, which names the file.
func TestLoadBackendsUnhashableMergeKey(t *testing.T) {
	dir := t.TempDir()
	body := "version: 1\ncommand: [/bin/true]\nenv:\n  ? [1]\n  : 1\n  <<: {c: 1}\n"
	if err := os.WriteFile(filepath.Join(dir, "x.yaml"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBackends(dir); err == nil || !strings.Contains(err.Error(), "x.yaml") {
		t.Fatalf("err = %v, want one naming x.yaml", err)
	}
}

func TestLoadBackendsDefaults(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "a.yaml", "name: a\ncommand: [/usr/bin/a]\n")
	bs, err := LoadBackends(dir)
	if err != nil {
		t.Fatal(err)
	}
	b := bs["a"]
	if b.SELinuxType != DefaultSELinuxType || b.Isolation != IsolationPrincipal ||
		b.RunAs != DefaultRunAs || b.Sandbox.ProtectHome != DefaultProtectHome || b.Network {
		t.Errorf("defaults not applied: %+v", b)
	}
}

// A definition starting a command a release removed is reported as one
// that cannot start.
func TestLoadBackendsRemovedCommand(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "old.yaml", "name: old\ncommand: [/usr/bin/mcp-gateway, admin-server]\n")
	writeFile(t, dir, "new.yaml", "name: new\ncommand: [/usr/bin/mcp-gateway-admin, serve]\n")
	writeFile(t, dir, "gw.yaml", "name: gw\ncommand: [/usr/bin/mcp-gateway]\n")
	bs, err := LoadBackends(dir)
	if err != nil {
		t.Fatal(err)
	}
	if w := bs["old"].Warnings; len(w) != 1 || !strings.Contains(w[0], "mcp-gateway admin-server was removed in 0.8, so this server cannot start") ||
		!strings.Contains(w[0], "mcp-gateway-admin serve") {
		t.Errorf("old: %q", w)
	}
	for _, name := range []string{"new", "gw"} {
		if w := bs[name].Warnings; len(w) != 0 {
			t.Errorf("%s: %q", name, w)
		}
	}
}

func TestLoadBackendsVendorOverrideMask(t *testing.T) {
	vendor, admin := t.TempDir(), t.TempDir()
	writeFile(t, vendor, "fs.yaml", "name: fs\ncommand: [/usr/libexec/mcp-servers/fs]\n")
	writeFile(t, vendor, "git.yaml", "name: git\ncommand: [/usr/libexec/mcp-servers/git]\n")
	writeFile(t, vendor, "db.yaml", "name: db\ncommand: [/usr/libexec/mcp-servers/db]\n")
	// Override fs, mask git (empty file) and db (symlink to /dev/null), add local.
	writeFile(t, admin, "fs.yaml", "name: fs\ncommand: [/opt/fs]\nnetwork: true\n")
	writeFile(t, admin, "git.yaml", "")
	if err := os.Symlink("/dev/null", filepath.Join(admin, "db.yaml")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, admin, "local.yaml", "name: local\ncommand: [/usr/local/bin/local]\n")

	bs, err := LoadBackends(vendor, admin, filepath.Join(admin, "missing"))
	if err != nil {
		t.Fatal(err)
	}
	if len(bs) != 2 || bs["fs"] == nil || bs["local"] == nil {
		t.Fatalf("backends %v", bs)
	}
	if bs["fs"].Command[0] != "/opt/fs" || !bs["fs"].Network {
		t.Errorf("fs not overridden: %+v", bs["fs"])
	}
}

func TestParseCredentials(t *testing.T) {
	b := &Backend{Credentials: []string{"github-token", "db:/srv/secrets/db.pass"}}
	cs, err := b.ParseCredentials()
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 2 || cs[0] != (Credential{"github-token", DefaultCredentialsDir + "/github-token"}) ||
		cs[1] != (Credential{"db", "/srv/secrets/db.pass"}) {
		t.Fatalf("credentials %+v", cs)
	}
}

func TestResolveExplicitMissing(t *testing.T) {
	if _, _, err := Resolve(filepath.Join(t.TempDir(), "nope.yaml")); err == nil {
		t.Fatal("expected error for a missing explicit config")
	}
}

func TestLoadBackendsSandbox(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "a.yaml", "name: a\ncommand: [/usr/bin/a]\nsandbox:\n"+
		"  read_write_paths: [/var/lib/a, /srv/data]\n  state_directory: a/cache\n")
	reg, err := LoadBackends(dir)
	if err != nil {
		t.Fatal(err)
	}
	sb := reg["a"].Sandbox
	if len(sb.ReadWritePaths) != 2 || sb.ReadWritePaths[1] != "/srv/data" || sb.StateDirectory != "a/cache" {
		t.Errorf("sandbox %+v", sb)
	}
}

func TestLoadBackendsPrivileged(t *testing.T) {
	vendor, admin := t.TempDir(), t.TempDir()
	const def = "name: zypp\ncommand: [/usr/bin/mcp-server-zypp]\nrun_as: root\nprivileged: true\n"
	writeFile(t, admin, "zypp.yaml", def)
	bs, err := LoadBackends(vendor, admin)
	if err != nil {
		t.Fatal(err)
	}
	if !bs["zypp"].Privileged {
		t.Errorf("not privileged: %+v", bs["zypp"])
	}
	// A package (vendor dir) cannot define one, not even when the
	// administrator's directory is missing.
	writeFile(t, vendor, "other.yaml", strings.Replace(def, "zypp", "other", 1))
	for _, dirs := range [][]string{{vendor, admin}, {vendor, filepath.Join(admin, "missing")}} {
		if _, err := LoadBackends(dirs...); err == nil || !strings.Contains(err.Error(), "privileged: only allowed in") {
			t.Errorf("%v: err = %v", dirs, err)
		}
	}
}

func TestLoadBackendsCapabilities(t *testing.T) {
	vendor, admin := t.TempDir(), t.TempDir()
	const def = "name: tukit\ncommand: [/usr/bin/mcp-server-tukit]\nrun_as: root\nsandbox:\n  capabilities: [CAP_SYS_ADMIN]\n"
	writeFile(t, admin, "tukit.yaml", def)
	bs, err := LoadBackends(vendor, admin)
	if err != nil {
		t.Fatal(err)
	}
	b := bs["tukit"]
	if b.Privileged || !b.Elevated() || b.Sandbox.CapabilityMask() != 1<<21 {
		t.Errorf("tukit: privileged %v, elevated %v, mask %#x", b.Privileged, b.Elevated(), b.Sandbox.CapabilityMask())
	}
	two := Sandbox{Capabilities: []string{"CAP_NET_BIND_SERVICE", "CAP_SYS_ADMIN"}}
	if m := two.CapabilityMask(); m != 1<<10|1<<21 {
		t.Errorf("mask of two: %#x", m)
	}
	if (&Backend{}).Elevated() || (&Sandbox{}).CapabilityMask() != 0 {
		t.Error("a plain backend is elevated")
	}
	// As for privileged servers: not from a package.
	writeFile(t, vendor, "other.yaml", strings.Replace(def, "tukit", "other", 1))
	for _, dirs := range [][]string{{vendor, admin}, {vendor, filepath.Join(admin, "missing")}} {
		if _, err := LoadBackends(dirs...); err == nil || !strings.Contains(err.Error(), "sandbox.capabilities: only allowed in") {
			t.Errorf("%v: err = %v", dirs, err)
		}
	}
	for content, want := range map[string]string{
		"name: a\ncommand: [/usr/bin/a]\nsandbox:\n  capabilities: [cap_sys_admin]\n":                                 "unknown capability \"cap_sys_admin\"",
		"name: a\ncommand: [/usr/bin/a]\nsandbox:\n  capabilities: [CAP_EVERYTHING]\n":                                "unknown capability",
		"name: a\ncommand: [/usr/bin/a]\nsandbox:\n  capabilities: [CAP_SYS_ADMIN, CAP_SYS_ADMIN]\n":                  "named twice",
		"name: a\ncommand: [/usr/bin/a]\nrun_as: root\nprivileged: true\nsandbox:\n  capabilities: [CAP_SYS_ADMIN]\n": "no effect on a privileged backend",
		"name: a\nurl: https://mcp.example.com/mcp\nsandbox:\n  capabilities: [CAP_SYS_ADMIN]\n":                      "not for a url server",
	} {
		dir := t.TempDir()
		writeFile(t, dir, "a.yaml", content)
		if _, err := LoadBackends(dir); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: err = %v, want %q", content, err, want)
		}
	}
}

// contexts: true needs isolation: session (D22).
func TestBackendContexts(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "browser.yaml", "name: browser\ncommand: [/usr/bin/browser]\nisolation: session\ncontexts: true\n")
	bs, err := LoadBackends(dir)
	if err != nil {
		t.Fatal(err)
	}
	if b := bs["browser"]; b == nil || !b.Contexts || b.Isolation != IsolationSession {
		t.Fatalf("%+v", bs)
	}
}

// network_view: host, without network (Custos R7); none by default.
func TestBackendNetworkView(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "obs.yaml", "name: obs\ncommand: [/usr/bin/obs]\nnetwork_view: host\n")
	writeFile(t, dir, "plain.yaml", "name: plain\ncommand: [/usr/bin/plain]\n")
	bs, err := LoadBackends(dir)
	if err != nil {
		t.Fatal(err)
	}
	if b := bs["obs"]; b == nil || b.NetworkView != NetworkViewHost || b.Network {
		t.Fatalf("obs %+v", bs["obs"])
	}
	if b := bs["plain"]; b == nil || b.NetworkView != NetworkViewNone {
		t.Fatalf("plain %+v", bs["plain"])
	}
}

// requires: paths with the principal's variables (#348), outside the
// homes, which the gateway does not see.
func TestBackendRequires(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "podman.yaml", "name: podman\ncommand: [/usr/bin/p]\nrequires: [\"/run/user/${UID}/podman/podman.sock\"]\n")
	bs, err := LoadBackends(dir)
	if err != nil {
		t.Fatal(err)
	}
	if b := bs["podman"]; len(b.Requires) != 1 || b.Requires[0] != "/run/user/${UID}/podman/podman.sock" || b.NeedsHome() {
		t.Errorf("podman %+v", b)
	}
}

// sandbox.read_devices makes a server elevated: accepted in the
// administrator's directory only.
func TestReadDevices(t *testing.T) {
	vendor, admin := t.TempDir(), t.TempDir()
	def := "name: disks\ncommand: [/usr/bin/d]\nrun_as: dynamic\nsandbox:\n  read_devices: [block-sd, block-blkext]\n"
	writeFile(t, admin, "disks.yaml", def)
	bs, err := LoadBackends(vendor, admin)
	if err != nil {
		t.Fatal(err)
	}
	if b := bs["disks"]; !slices.Equal(b.Sandbox.ReadDevices, []string{"block-sd", "block-blkext"}) || !b.Elevated() {
		t.Fatalf("%+v", b)
	}
	writeFile(t, vendor, "disks2.yaml", strings.Replace(def, "name: disks", "name: disks2", 1))
	if _, err := LoadBackends(vendor, admin); err == nil || !strings.Contains(err.Error(), "sandbox.read_devices: only allowed in") {
		t.Errorf("from the vendor directory: %v", err)
	}
}

func TestLoadBackendsErrors(t *testing.T) {
	tests := map[string][]string{
		"bad name":             {"name: Bad_Name\ncommand: [/usr/bin/a]\n"},
		"relative command":     {"name: a\ncommand: [a]\n"},
		"empty command":        {"name: a\n"},
		"bad selinux type":     {"name: a\ncommand: [/usr/bin/a]\nselinux_type: unconfined_t\n"},
		"bad isolation":        {"name: a\ncommand: [/usr/bin/a]\nisolation: global\n"},
		"bad discovery":        {"name: a\ncommand: [/usr/bin/a]\ndiscovery: cached\n"},
		"gateway's variable":   {"name: a\ncommand: [/usr/bin/a]\nenv:\n  MCP_GATEWAY_PRINCIPAL: x\n"},
		"gateway's prefix":     {"name: a\ncommand: [/usr/bin/a]\nenv:\n  MCP_GATEWAY_OTHER: x\n"},
		"contexts alone":       {"name: a\ncommand: [/usr/bin/a]\ncontexts: true\n"},
		"view with network":    {"name: a\ncommand: [/usr/bin/a]\nnetwork: true\nnetwork_view: host\n"},
		"unknown view":         {"name: a\ncommand: [/usr/bin/a]\nnetwork_view: all\n"},
		"relative requires":    {"name: a\ncommand: [/usr/bin/a]\nrequires: [run/x]\n"},
		"unclean requires":     {"name: a\ncommand: [/usr/bin/a]\nrequires: [\"/run/user/${UID}/../x\"]\n"},
		"other variable":       {"name: a\ncommand: [/usr/bin/a]\nrequires: [\"/run/${XDG}/x\"]\n"},
		"many requires":        {"name: a\ncommand: [/usr/bin/a]\nrequires: [/a, /b, /c, /d, /e, /f, /g, /h, /i]\n"},
		"bad device class":     {"name: a\ncommand: [/usr/bin/a]\nsandbox:\n  read_devices: [/dev/sda]\n"},
		"device twice":         {"name: a\ncommand: [/usr/bin/a]\nsandbox:\n  read_devices: [block-sd, block-sd]\n"},
		"requires in home":     {"name: a\ncommand: [/usr/bin/a]\nrequires: [\"${HOME}/.config/a\"]\n"},
		"requires below /home": {"name: a\ncommand: [/usr/bin/a]\nrequires: [\"/home/${USER}/a\"]\n"},
		"view of url":          {"name: a\nurl: https://example.com/mcp\nnetwork_view: host\n"},
		"privileged view":      {"name: a\ncommand: [/usr/bin/a]\nprivileged: true\nrun_as: root\nnetwork_view: host\n"},
		"context setting":      {"name: a\ncommand: [/usr/bin/a]\nisolation: context\n"},
		"bad protect_home":     {"name: a\ncommand: [/usr/bin/a]\nsandbox:\n  protect_home: maybe\n"},
		"bad cred name":        {"name: a\ncommand: [/usr/bin/a]\ncredentials: [\"../x\"]\n"},
		"relative cred":        {"name: a\ncommand: [/usr/bin/a]\ncredentials: [\"db:secrets/db\"]\n"},
		"unclean cred":         {"name: a\ncommand: [/usr/bin/a]\ncredentials: [\"db:/etc/../root/x\"]\n"},
		"dup cred":             {"name: a\ncommand: [/usr/bin/a]\ncredentials: [db, \"db:/x\"]\n"},
		"relative rw path":     {"name: a\ncommand: [/usr/bin/a]\nsandbox:\n  read_write_paths: [var/lib/a]\n"},
		"unclean rw path":      {"name: a\ncommand: [/usr/bin/a]\nsandbox:\n  read_write_paths: [/var/lib/a/../mcp-gateway]\n"},
		"rw gateway state":     {"name: a\ncommand: [/usr/bin/a]\nsandbox:\n  read_write_paths: [/var/lib/mcp-gateway/x]\n"},
		"rw above gateway":     {"name: a\ncommand: [/usr/bin/a]\nsandbox:\n  read_write_paths: [/etc]\n"},
		"rw root":              {"name: a\ncommand: [/usr/bin/a]\nsandbox:\n  read_write_paths: [/]\n"},
		"absolute state":       {"name: a\ncommand: [/usr/bin/a]\nsandbox:\n  state_directory: /var/lib/a\n"},
		"dotdot state":         {"name: a\ncommand: [/usr/bin/a]\nsandbox:\n  state_directory: a/../../etc\n"},
		"gateway state":        {"name: a\ncommand: [/usr/bin/a]\nsandbox:\n  state_directory: mcp-gateway\n"},
		"duplicate":            {"name: a\ncommand: [/usr/bin/a]\n", "name: a\ncommand: [/usr/bin/b]\n"},
		"privileged user":      {"name: a\ncommand: [/usr/bin/a]\nprivileged: true\n"},
		"privileged rw":        {"name: a\ncommand: [/usr/bin/a]\nprivileged: true\nrun_as: root\nsandbox:\n  read_write_paths: [/srv]\n"},
	}
	for name, files := range tests {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for i, content := range files {
				writeFile(t, dir, strings.Repeat("x", i+1)+".yaml", content)
			}
			if _, err := LoadBackends(dir); err == nil {
				t.Error("expected error")
			}
		})
	}
}

func TestVersion(t *testing.T) {
	dir := t.TempDir()
	g, err := LoadGateway(writeFile(t, dir, "gateway.yaml", "version: 1\n"))
	if err != nil || g.Version != Version {
		t.Fatalf("version 1: %v, %+v", err, g)
	}
	if g, err := LoadGateway(writeFile(t, dir, "none.yaml", "{}\n")); err != nil || g.Version != Version {
		t.Fatalf("no version: %v, %+v", err, g)
	}
	for _, tc := range []struct{ content, want string }{
		{"version: 2\n", "version: 2 is newer than this gateway reads (1)"},
		{"version: -1\n", "version: -1 is not supported"},
	} {
		if _, err := LoadGateway(writeFile(t, dir, "bad.yaml", tc.content)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: error %v, want %q", tc.content, err, tc.want)
		}
	}

	vendor := t.TempDir()
	writeFile(t, vendor, "a.yaml", "version: 1\nname: a\ncommand: [/usr/bin/a]\n")
	writeFile(t, vendor, "b.yaml", "name: b\ncommand: [/usr/bin/b]\n")
	bs, err := LoadBackends(vendor)
	if err != nil || bs["a"].Version != Version || bs["b"].Version != Version {
		t.Fatalf("backends: %v, %+v", err, bs)
	}
	writeFile(t, vendor, "c.yaml", "version: 2\nname: c\ncommand: [/usr/bin/c]\n")
	if _, err := LoadBackends(vendor); err == nil || !strings.Contains(err.Error(), "c.yaml: version: 2 is newer") {
		t.Errorf("backend version 2: %v", err)
	}
}

func TestDeprecations(t *testing.T) {
	defer func(g, b []deprecation) { gatewayDeprecations, backendDeprecations = g, b }(gatewayDeprecations, backendDeprecations)
	gatewayDeprecations = []deprecation{
		{Key: "supervisor.idle_timeout", Since: "0.4", Use: "write x instead"},
		{Key: "audit.kernel", Since: "0.4", Use: "write y instead"},
	}
	backendDeprecations = []deprecation{{Key: "network", Since: "0.4", Use: "write z instead"}}

	dir := t.TempDir()
	g, err := LoadGateway(writeFile(t, dir, "gateway.yaml", "supervisor:\n  idle_timeout: 5m\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := "supervisor.idle_timeout is deprecated since 0.4 and will be removed in the next minor release: write x instead"
	if len(g.Warnings) != 1 || g.Warnings[0] != want {
		t.Errorf("warnings %q, want [%q]", g.Warnings, want)
	}
	if g.Supervisor.IdleTimeout != 5*time.Minute {
		t.Errorf("deprecated key not read: %v", g.Supervisor.IdleTimeout)
	}

	servers := t.TempDir()
	writeFile(t, servers, "a.yaml", "name: a\ncommand: [/usr/bin/a]\nnetwork: true\n")
	writeFile(t, servers, "b.yaml", "name: b\ncommand: [/usr/bin/b]\nenv: {network: x}\n")
	bs, err := LoadBackends(servers)
	if err != nil {
		t.Fatal(err)
	}
	if len(bs["a"].Warnings) != 1 || len(bs["b"].Warnings) != 0 {
		t.Errorf("a %q, b %q", bs["a"].Warnings, bs["b"].Warnings)
	}
}

func TestMetricsListen(t *testing.T) {
	dir := t.TempDir()
	g, err := LoadGateway(writeFile(t, dir, "ok.yaml", "metrics:\n  listen: 127.0.0.1:9464\n"))
	if err != nil || g.Metrics.Listen != "127.0.0.1:9464" {
		t.Fatalf("%v, %+v", err, g.Metrics)
	}
	for _, bad := range []string{"9464", "localhost", "127.0.0.1:"} {
		if _, err := LoadGateway(writeFile(t, dir, "bad.yaml", "metrics:\n  listen: \""+bad+"\"\n")); err == nil || !strings.Contains(err.Error(), "metrics.listen") {
			t.Errorf("%q: error %v", bad, err)
		}
	}
}

// policy.status_listen: a loopback host:port, not the metrics listener's.
func TestPolicyStatusListen(t *testing.T) {
	dir := t.TempDir()
	for _, ok := range []string{"127.0.0.1:9465", "[::1]:9465", "localhost:9465"} {
		g, err := LoadGateway(writeFile(t, dir, "ok.yaml", "policy:\n  status_listen: \""+ok+"\"\n"))
		if err != nil || g.Policy.StatusListen != ok {
			t.Errorf("%q: %v, %+v", ok, err, g.Policy)
		}
	}
	for _, bad := range []string{"9465", "0.0.0.0:9465", "192.168.1.5:9465", "gateway.example.com:9465", "127.0.0.1:"} {
		if _, err := LoadGateway(writeFile(t, dir, "bad.yaml", "policy:\n  status_listen: \""+bad+"\"\n")); err == nil || !strings.Contains(err.Error(), "policy.status_listen") {
			t.Errorf("%q: error %v", bad, err)
		}
	}
	same := "metrics:\n  listen: 127.0.0.1:9465\npolicy:\n  status_listen: 127.0.0.1:9465\n"
	if _, err := LoadGateway(writeFile(t, dir, "same.yaml", same)); err == nil || !strings.Contains(err.Error(), "must differ") {
		t.Errorf("the metrics listener's: %v", err)
	}
}

func TestLoadBackendsDuplicateName(t *testing.T) {
	vendor, admin := t.TempDir(), t.TempDir()
	write := func(dir, file string) {
		def := "name: snapper\ncommand: [\"/usr/bin/mcp-server-snapper\"]\n"
		if err := os.WriteFile(filepath.Join(dir, file), []byte(def), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(vendor, "snapper.yaml")
	write(admin, "snapper-mcp.yaml")
	_, err := LoadBackends(vendor, admin)
	if err == nil {
		t.Fatal("duplicate server name accepted")
	}
	for _, want := range []string{
		filepath.Join(admin, "snapper-mcp.yaml"), filepath.Join(vendor, "snapper.yaml"),
		"rename yours to " + filepath.Join(admin, "snapper.yaml"),
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
	// Under the package's file name, it replaces it.
	if err := os.Rename(filepath.Join(admin, "snapper-mcp.yaml"), filepath.Join(admin, "snapper.yaml")); err != nil {
		t.Fatal(err)
	}
	if bs, err := LoadBackends(vendor, admin); err != nil || len(bs) != 1 {
		t.Errorf("renamed: %v %v", bs, err)
	}
	// Both in one directory.
	write(vendor, "other.yaml")
	if _, err := LoadBackends(vendor); err == nil || !strings.Contains(err.Error(), "remove or rename one") {
		t.Errorf("same directory: %v", err)
	}
}

func TestBackendURL(t *testing.T) {
	ok := func(b Backend) *Backend {
		t.Helper()
		b.setDefaults()
		if err := b.Validate(); err != nil {
			t.Fatalf("%+v: %v", b, err)
		}
		return &b
	}
	b := ok(Backend{Name: "remote", URL: "https://mcp.example.com/mcp", Credentials: []string{"token"},
		Headers: map[string]string{"X-B": "2", "Authorization": "Bearer ${CREDENTIAL:token}"}})
	want := []string{HTTPConnector, "-url", "https://mcp.example.com/mcp",
		"-header", "Authorization: Bearer ${CREDENTIAL:token}", "-header", "X-B: 2"}
	if !slices.Equal(b.Command, want) || !b.Network || b.SELinuxType != HTTPSELinuxType || b.RunAs != HTTPRunAs {
		t.Errorf("defaults: %+v", b)
	}
	ok(Backend{Name: "local", URL: "http://127.0.0.1:8008/mcp", RunAs: "principal"})
	b = ok(Backend{Name: "proxied", URL: "https://mcp.example.com/mcp", Proxy: "http://proxy.example.com:3128",
		Credentials: []string{"proxy"}, ProxyHeaders: map[string]string{"Proxy-Authorization": "Basic ${CREDENTIAL:proxy}"}})
	want = []string{HTTPConnector, "-url", "https://mcp.example.com/mcp",
		"-proxy", "http://proxy.example.com:3128", "-proxy-header", "Proxy-Authorization: Basic ${CREDENTIAL:proxy}"}
	if !slices.Equal(b.Command, want) {
		t.Errorf("proxy command: %q", b.Command)
	}

	for _, c := range []struct {
		b   Backend
		err string
	}{
		{Backend{Name: "x", URL: "http://mcp.example.com/"}, "only to the local host"},
		{Backend{Name: "x", URL: "ftp://x/"}, "scheme"},
		{Backend{Name: "x", URL: "https://u:p@x/"}, "without user information"},
		{Backend{Name: "x", URL: "https://x/", Command: []string{"/bin/true"}}, "give one of them"},
		{Backend{Name: "x", URL: "https://x/", Privileged: true, RunAs: "root"}, "not with url"},
		{Backend{Name: "x", URL: "https://x/", Headers: map[string]string{"Bad Name": "v"}}, "not a header name"},
		{Backend{Name: "x", URL: "https://x/", Headers: map[string]string{"A": "a\nb"}}, "line break"},
		{Backend{Name: "x", URL: "https://x/", Headers: map[string]string{"A": "${CREDENTIAL:k}"}}, "does not list"},
		{Backend{Name: "x", Command: []string{"/bin/true"}, Headers: map[string]string{"A": "b"}}, "only with url"},
		{Backend{Name: "x", Command: []string{"/bin/true"}, Proxy: "http://p:3128"}, "proxy: only with url"},
		{Backend{Name: "x", URL: "http://127.0.0.1:8008/", Proxy: "http://p:3128"}, "only for an https:// url"},
		{Backend{Name: "x", URL: "https://x/", Proxy: "socks5://p:1080"}, "scheme must be http or https"},
		{Backend{Name: "x", URL: "https://x/", Proxy: "http://u:pw@p:3128"}, "without user information"},
		{Backend{Name: "x", URL: "https://x/", Proxy: "p:3128"}, "not a proxy URL"},
		{Backend{Name: "x", URL: "https://x/", ProxyHeaders: map[string]string{"A": "b"}}, "only with proxy"},
		{Backend{Name: "x", URL: "https://x/", Proxy: "http://p:3128", ProxyHeaders: map[string]string{"A": "${CREDENTIAL:k}"}}, "proxy_headers: A names the credential k"},
	} {
		c.b.setDefaults()
		if err := c.b.Validate(); err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("%+v: %v", c.b, err)
		}
	}
}

func TestBackendSignIn(t *testing.T) {
	b := Backend{Name: "tickets", URL: "https://mcp.example.com/mcp", SignIn: &SignIn{Scopes: []string{"read"}, PrivateHosts: []string{"idp.corp.example", "10.0.0.5"}}}
	b.setDefaults()
	if err := b.Validate(); err != nil {
		t.Fatal(err)
	}
	want := []string{HTTPConnector, "-url", "https://mcp.example.com/mcp", "-sign-in", "-header", "Authorization: Bearer ${CREDENTIAL:sign-in}"}
	if !slices.Equal(b.Command, want) || b.Discovery != DiscoveryInstance {
		t.Errorf("defaults: %q %s", b.Command, b.Discovery)
	}

	for _, c := range []struct {
		b   Backend
		err string
	}{
		{Backend{Name: "x", Command: []string{"/bin/true"}, SignIn: &SignIn{}}, "sign_in: only with url"},
		{Backend{Name: "x", URL: "https://x/", SignIn: &SignIn{}, Headers: map[string]string{"authorization": "Bearer x"}}, "Authorization header"},
		{Backend{Name: "x", URL: "https://x/", SignIn: &SignIn{}, Credentials: []string{"sign-in"}}, "use another name"},
		{Backend{Name: "x", URL: "https://x/", SignIn: &SignIn{ClientSecret: "s"}, Credentials: []string{"s"}}, "needs client_id"},
		{Backend{Name: "x", URL: "https://x/", SignIn: &SignIn{ClientID: "c", ClientSecret: "s"}}, "credentials does not list"},
		{Backend{Name: "x", URL: "https://x/", SignIn: &SignIn{Scopes: []string{"a b"}}}, "not a scope"},
		{Backend{Name: "x", URL: "https://x/", SignIn: &SignIn{}, Discovery: DiscoveryShared}, "discovery must be instance"},
		{Backend{Name: "x", URL: "https://x/", SignIn: &SignIn{PrivateHosts: []string{"https://idp"}}}, "private_hosts"},
		{Backend{Name: "x", URL: "https://x/", SignIn: &SignIn{PrivateHosts: []string{""}}}, "private_hosts"},
	} {
		c.b.setDefaults()
		if err := c.b.Validate(); err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("%+v: %v", c.b, err)
		}
	}
	ok := Backend{Name: "x", URL: "https://x/", SignIn: &SignIn{ClientID: "c", ClientSecret: "s"}, Credentials: []string{"s"}}
	ok.setDefaults()
	if err := ok.Validate(); err != nil {
		t.Error(err)
	}
}

func TestCheckSignIn(t *testing.T) {
	backends := map[string]*Backend{"tickets": {Name: "tickets", SignIn: &SignIn{}}, "fs": {Name: "fs"}}
	g := &Gateway{}
	if err := CheckSignIn(g, backends); err == nil || !strings.Contains(err.Error(), "server tickets: sign_in needs the HTTP listener") {
		t.Errorf("no listener: %v", err)
	}
	g.HTTP = HTTP{Listen: ":8443", Audience: "https://gw.example.com:8443/mcp"}
	if err := CheckSignIn(g, backends); err != nil {
		t.Error(err)
	}
	if got := g.RedirectURI(); got != "https://gw.example.com:8443/oauth/callback" {
		t.Errorf("redirect %s", got)
	}
}

// Tool notes: a tool name and a non-empty note of at most MaxToolNote
// characters each.
func TestBackendToolNotes(t *testing.T) {
	check := func(notes map[string]string) error {
		b := Backend{Name: "systemd", Command: []string{"/usr/bin/systemd-mcp"}, ToolNotes: notes}
		b.setDefaults()
		return b.Validate()
	}
	if err := check(map[string]string{"list_log": "from: RFC 3339, e.g. 2026-10-07T11:00:00+02:00"}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		notes map[string]string
		want  string
	}{
		{map[string]string{"": "x"}, "without a tool name"},
		{map[string]string{"list_log": " "}, "empty note"},
		{map[string]string{"list_log": strings.Repeat("ä", MaxToolNote+1)}, "longer than"},
	} {
		if err := check(c.notes); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v, want %q", c.notes, err, c.want)
		}
	}
	var b Backend
	if err := yaml.Unmarshal([]byte("name: x\ncommand: [/bin/true]\ntool_notes:\n  run: only on weekdays\n"), &b); err != nil || b.ToolNotes["run"] != "only on weekdays" {
		t.Errorf("yaml: %+v %v", b.ToolNotes, err)
	}
}

// A command or environment naming the principal makes instances differ by
// principal.
func TestPerPrincipal(t *testing.T) {
	for _, b := range []Backend{
		{Command: []string{"/usr/bin/x", "--root", "${HOME}"}},
		{Command: []string{"/usr/bin/x"}, Env: map[string]string{"N": "${USER}"}},
		{Command: []string{"/usr/bin/x"}, Env: map[string]string{"XDG_RUNTIME_DIR": "/run/user/${UID}"}},
	} {
		if !b.PerPrincipal() {
			t.Errorf("%+v: not per principal", b)
		}
	}
	if b := (Backend{Command: []string{"/usr/bin/x", "${OTHER}"}}); b.PerPrincipal() {
		t.Error("${OTHER}: per principal")
	}
}

// A command, environment or Landlock tree naming ${HOME} needs a home.
func TestNeedsHome(t *testing.T) {
	for _, b := range []Backend{
		{Command: []string{"/usr/bin/x", "--root", "${HOME}"}},
		{Command: []string{"/usr/bin/x"}, Env: map[string]string{"CONF": "${HOME}/.x"}},
		{Command: []string{"/usr/bin/x"}, Landlock: &landlock.Rules{Read: []string{"${HOME}"}}},
		{Command: []string{"/usr/bin/x"}, Landlock: &landlock.Rules{Write: []string{"/tmp", "${HOME}/.cache"}}},
		{Command: []string{"/usr/bin/x"}, Landlock: &landlock.Rules{Exec: []string{"${HOME}/bin"}}},
	} {
		if !b.NeedsHome() {
			t.Errorf("%+v: needs no home", b)
		}
	}
	for _, b := range []Backend{
		{Command: []string{"/usr/bin/x", "--user", "${USER}"}},
		{Command: []string{"/usr/bin/x"}, Env: map[string]string{"XDG_RUNTIME_DIR": "/run/user/${UID}"}},
		{Command: []string{"/usr/bin/x"}, Landlock: &landlock.Rules{Read: []string{"/usr/share"}}},
		{URL: "https://mcp.example/mcp"},
	} {
		if b.NeedsHome() {
			t.Errorf("%+v: needs a home", b)
		}
	}
}

func TestApprovalPage(t *testing.T) {
	const listener = "http:\n  listen: \":8443\"\n  cert_file: /c\n  key_file: /k\n  issuer: https://idp.example.com\n  audience: https://gw.example.com:8443/mcp\n"
	g, err := LoadGateway(writeFile(t, t.TempDir(), "gateway.yaml", listener+"approvals:\n  page:\n    client_id: approvals\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !g.PageEnabled() || g.Approvals.Page.SessionTTL != DefaultPageSessionTTL {
		t.Errorf("page %+v", g.Approvals.Page)
	}
	if got := g.ApprovalURLTemplate(); got != "https://gw.example.com:8443/approvals/{id}" {
		t.Errorf("url template %q: the page's by default", got)
	}
	g, err = LoadGateway(writeFile(t, t.TempDir(), "gateway.yaml", listener+
		"approvals:\n  url_template: https://cockpit.example.com/a/{id}\n  page:\n    client_id: approvals\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := g.ApprovalURLTemplate(); got != "https://cockpit.example.com/a/{id}" {
		t.Errorf("url template %q: an explicit one wins", got)
	}
	g, err = LoadGateway(writeFile(t, t.TempDir(), "gateway.yaml", listener))
	if err != nil {
		t.Fatal(err)
	}
	if g.PageEnabled() || g.ApprovalURLTemplate() != "" {
		t.Errorf("without client_id: page %v, template %q", g.PageEnabled(), g.ApprovalURLTemplate())
	}
	for content, want := range map[string]string{
		"approvals:\n  page:\n    client_id: a\n":                                       "needs the HTTP listener",
		listener + "approvals:\n  control_socket: \"-\"\n  page:\n    client_id: a\n":   "needs the control socket",
		listener + "approvals:\n  page:\n    client_id: a\n    client_secret_file: s\n": "must be an absolute path",
		listener + "approvals:\n  page:\n    client_secret_file: /s\n":                  "need approvals.page.client_id",
		listener + "approvals:\n  page:\n    device_client_id: cli\n":                   "need approvals.page.client_id",
		listener + "approvals:\n  page:\n    client_id: a\n    session_ttl: 10s\n":      "session_ttl: must be between",
		listener + "approvals:\n  page:\n    client_id: a\n    scopes: [\"a b\"]\n":     "invalid scope",
	} {
		if _, err := LoadGateway(writeFile(t, t.TempDir(), "gateway.yaml", content)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", content, err, want)
		}
	}
}

func TestWebhooks(t *testing.T) {
	g, err := LoadGateway(writeFile(t, t.TempDir(), "gateway.yaml", `approvals:
  webhooks:
    - name: chat
      url: https://hooks.example.com/mcp
      secret_file: /etc/mcp-gateway/webhook-chat.secret
      servers: [fs]
`))
	if err != nil {
		t.Fatal(err)
	}
	if w := g.Approvals.Webhooks; len(w) != 1 || w[0].Name != "chat" || w[0].IncludeArgs || len(w[0].Servers) != 1 {
		t.Errorf("webhooks %+v", w)
	}
	hook := func(name, url, secret string) string {
		return "    - name: " + name + "\n      url: " + url + "\n      secret_file: " + secret + "\n"
	}
	for content, want := range map[string]string{
		hook("Chat", "https://h/x", "/s"):                                     "must be lower-case",
		hook("chat", "https://h/x", "/s") + hook("chat", "https://h/y", "/t"): "is used twice",
		hook("chat", "http://hooks.example.com/x", "/s"):                      "url:",
		hook("chat", "https://h/x", "s"):                                      "secret_file: must be an absolute path",
		hook("chat", "https://h/x", "/s") + "      servers: [\"\"]\n":         "empty server name",
	} {
		content = "approvals:\n  webhooks:\n" + content
		if _, err := LoadGateway(writeFile(t, t.TempDir(), "gateway.yaml", content)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", content, err, want)
		}
	}
	// A restart applies them.
	next := *g
	next.Approvals.Webhooks = nil
	if got := RestartNeeded(g, &next); len(got) != 1 || got[0] != "approvals.webhooks" {
		t.Errorf("restart needed %v", got)
	}
}

func TestExposedSecret(t *testing.T) {
	dir := t.TempDir()
	for mode, want := range map[os.FileMode]string{0o600: "", 0o640: "", 0o644: "0644", 0o602: "0602", 0o666: "0666"} {
		p := filepath.Join(dir, fmt.Sprintf("s%o", mode))
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		if got, err := ExposedSecret(p); err != nil || got != want {
			t.Errorf("%o: %q %v, want %q", mode, got, err, want)
		}
	}
	if _, err := ExposedSecret(filepath.Join(dir, "none")); err == nil {
		t.Error("a missing file")
	}
}

// The prefix MCP_GATEWAY_ is the gateway's: a definition naming such a
// variable is refused with what to do.
func TestReservedEnv(t *testing.T) {
	b := &Backend{Name: "a", Command: []string{"/usr/bin/a"}, Env: map[string]string{"CALLER": "${USER}", "MCP_GATEWAY_PRINCIPAL": "{}"}}
	b.ApplyDefaults()
	if err := b.Validate(); err == nil || !strings.Contains(err.Error(), "env: MCP_GATEWAY_PRINCIPAL: the prefix MCP_GATEWAY_ is the gateway's") {
		t.Errorf("%v", err)
	}
	delete(b.Env, "MCP_GATEWAY_PRINCIPAL")
	if err := b.Validate(); err != nil {
		t.Errorf("without it: %v", err)
	}
}

// confinement names a server's SELinux domain and AppArmor profile (D26);
// selinux_type still works, with a warning, but not beside
// confinement.selinux.
func TestLoadBackendsConfinement(t *testing.T) {
	load := func(def string) (*Backend, error) {
		t.Helper()
		dir := t.TempDir()
		writeFile(t, dir, "s.yaml", "name: s\ncommand: [/usr/bin/s]\n"+def)
		bs, err := LoadBackends(dir)
		if err != nil {
			return nil, err
		}
		return bs["s"], nil
	}
	b, err := load("confinement:\n  selinux: mcpsrv_s_t\n  apparmor: mcp-server-s\n")
	if err != nil {
		t.Fatal(err)
	}
	if b.SELinuxType != "mcpsrv_s_t" || b.Confinement != (Confinement{SELinux: "mcpsrv_s_t", AppArmor: "mcp-server-s"}) || len(b.Warnings) != 0 {
		t.Errorf("confinement: %q %+v %v", b.SELinuxType, b.Confinement, b.Warnings)
	}
	// The defaults, and those of a server defined with url.
	if b, err = load(""); err != nil || b.SELinuxType != DefaultSELinuxType ||
		b.Confinement != (Confinement{SELinux: DefaultSELinuxType, AppArmor: DefaultAppArmorProfile}) {
		t.Errorf("defaults: %v %+v", err, b)
	}
	dir := t.TempDir()
	writeFile(t, dir, "h.yaml", "name: h\nurl: https://h.example/mcp\n")
	bs, err := LoadBackends(dir)
	if err != nil {
		t.Fatal(err)
	}
	if h := bs["h"]; h.SELinuxType != HTTPSELinuxType || h.Confinement != (Confinement{SELinux: HTTPSELinuxType, AppArmor: HTTPAppArmorProfile}) {
		t.Errorf("url defaults: %+v", h.Confinement)
	}
	// Only the AppArmor profile: the SELinux domain stays the default.
	if b, err = load("confinement:\n  apparmor: mcp-server-s\n"); err != nil || b.SELinuxType != DefaultSELinuxType || b.Confinement.AppArmor != "mcp-server-s" {
		t.Errorf("apparmor only: %v %+v", err, b)
	}
	// selinux_type: read as confinement.selinux, with the warning.
	b, err = load("selinux_type: mcpsrv_s_t\n")
	if err != nil {
		t.Fatal(err)
	}
	if b.SELinuxType != "mcpsrv_s_t" || b.Confinement.SELinux != "mcpsrv_s_t" || len(b.Warnings) != 1 ||
		!strings.Contains(b.Warnings[0], "selinux_type is deprecated since 2.2") || !strings.Contains(b.Warnings[0], "confinement.selinux") {
		t.Errorf("selinux_type: %q %+v %v", b.SELinuxType, b.Confinement, b.Warnings)
	}
	for def, want := range map[string]string{
		"selinux_type: mcpsrv_s_t\nconfinement:\n  selinux: mcpsrv_s_t\n": "set confinement.selinux only",
		"confinement:\n  selinux: s_t\n":                                  "confinement.selinux:",
		"confinement:\n  apparmor: /usr/bin/s\n":                          "confinement.apparmor:",
		"confinement:\n  apparmor: Mcp\n":                                 "confinement.apparmor:",
		"confinement:\n  apparmor: mcp-gateway\n":                         "confinement.apparmor:",
		"confinement:\n  apparmor: mcp-opa\n":                             "confinement.apparmor:",
		"confinement:\n  apparmor: unconfined\n":                          "confinement.apparmor:",
		"confinement:\n  apparmor: mcp-server-\n":                         "confinement.apparmor:",
		"confinement:\n  smack: x\n":                                      "field smack not found",
	} {
		if _, err := load(def); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", def, err, want)
		}
	}
}
