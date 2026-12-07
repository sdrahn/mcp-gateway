package supervisor

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/sdrahn/mcp-gateway/internal/config"
	"github.com/sdrahn/mcp-gateway/internal/landlock"
	"github.com/sdrahn/mcp-gateway/internal/principal"
)

func alice() principal.Principal {
	uid := uint32(1001)
	return principal.Principal{Sub: "alice", UID: &uid, Home: "/home/alice", SessionID: "0123456789abcdef"}
}

// With landlock, an instance starts through mcp-landlock with the rules
// expanded for its principal; the discovery instance (home /) reads /
// where the rules would let it write the home.
func TestCommandLandlock(t *testing.T) {
	b := &config.Backend{Name: "fs", Command: []string{"/usr/bin/fs", "--root", "${HOME}"},
		Landlock: &landlock.Rules{Write: []string{"${HOME}"}, Read: []string{"/srv/${USER}"}, TCPConnect: []int{}}}
	got := command(b, alice())
	if len(got) != 7 || got[0] != config.LandlockLauncher || got[1] != "-rules" || got[3] != "--" ||
		!slices.Equal(got[4:], []string{"/usr/bin/fs", "--root", "/home/alice"}) {
		t.Fatalf("command = %q", got)
	}
	var r landlock.Rules
	if err := json.Unmarshal([]byte(got[2]), &r); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(r.Write, []string{"/home/alice"}) || !slices.Equal(r.Read, []string{"/srv/alice"}) || r.TCPConnect == nil {
		t.Errorf("rules %s", got[2])
	}
	var d landlock.Rules
	_ = json.Unmarshal([]byte(command(b, principal.Discovery)[2]), &d)
	if len(d.Write) != 0 || !slices.Contains(d.Read, "/") {
		t.Errorf("discovery rules %+v", d)
	}
	// ${UID}: the principal's uid; a principal without one gets no such tree.
	b.Landlock.Read = append(b.Landlock.Read, "/run/user/${UID}")
	if r := landlockRules(*b.Landlock, alice()); !slices.Contains(r.Read, "/run/user/1001") {
		t.Errorf("rules %+v: no ${UID}", r)
	}
	if r := landlockRules(*b.Landlock, principal.Discovery); slices.ContainsFunc(r.Read, func(p string) bool { return strings.HasPrefix(p, "/run/user") }) {
		t.Errorf("discovery rules %+v name a uid", r)
	}
}

func TestCommandAndEnvironment(t *testing.T) {
	b := &config.Backend{
		Name:    "fs",
		Command: []string{"/usr/bin/fs", "--root", "${HOME}", "--keep", "${OTHER}"},
		Env:     map[string]string{"FOO": "${USER}-x"},
	}
	got := command(b, alice())
	want := []string{"/usr/bin/fs", "--root", "/home/alice", "--keep", "${OTHER}"}
	if !slices.Equal(got, want) {
		t.Errorf("command = %q", got)
	}
	env := environment(b, alice())
	for _, kv := range []string{"FOO=alice-x", "HOME=/home/alice", "USER=alice"} {
		if !slices.Contains(env, kv) {
			t.Errorf("environment %q lacks %q", env, kv)
		}
	}
	if !slices.IsSorted(env) {
		t.Errorf("environment not sorted: %q", env)
	}
	b.Env["XDG_RUNTIME_DIR"] = "/run/user/${UID}"
	if env := environment(b, alice()); !slices.Contains(env, "XDG_RUNTIME_DIR=/run/user/1001") {
		t.Errorf("environment %q: no ${UID}", env)
	}
	// Without a local account there is no uid: what names it is left out.
	remote := principal.Principal{Sub: "bob@example.com", Transport: principal.TransportHTTP}
	if env := environment(b, remote); slices.ContainsFunc(env, func(kv string) bool { return strings.HasPrefix(kv, "XDG_RUNTIME_DIR=") }) {
		t.Errorf("environment %q of a principal without uid", env)
	}
	if n := unitName(b, "0123456789abcdef"); n != "mcp-fs-0123456789abcdef.service" {
		t.Errorf("unit name %q", n)
	}
}

func TestMCSAllocator(t *testing.T) {
	a := NewMCSAllocator(0, 3) // 6 pairs
	seen := map[string]bool{}
	for range 6 {
		p, err := a.Allocate()
		if err != nil {
			t.Fatal(err)
		}
		var x, y int
		if _, err := fmt.Sscanf(p, "c%d,c%d", &x, &y); err != nil || x >= y || x < 0 || y > 3 {
			t.Fatalf("bad pair %q", p)
		}
		if seen[p] {
			t.Fatalf("duplicate pair %q", p)
		}
		seen[p] = true
	}
	if _, err := a.Allocate(); err != ErrMCSExhausted {
		t.Fatalf("want ErrMCSExhausted, got %v", err)
	}
	a.Release("c0,c1")
	if p, err := a.Allocate(); err != nil || p != "c0,c1" {
		t.Fatalf("after release: %q %v", p, err)
	}
}

func propMap(t *testing.T, s *Systemd, b *config.Backend, p principal.Principal, mcs string) map[string]any {
	t.Helper()
	props, err := s.Properties(b, p, 5, mcs)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]any{}
	for _, pr := range props {
		m[pr.Name] = pr.Value.Value()
	}
	return m
}

// network_view: host keeps the host's network namespace, to look at
// through netlink, and still no IP traffic (Custos R7).
func TestSystemdNetworkViewHost(t *testing.T) {
	s := &Systemd{}
	b := &config.Backend{Name: "obs", Command: []string{"/usr/bin/obs"}, SELinuxType: "mcpsrv_obs_t",
		RunAs: "principal", NetworkView: config.NetworkViewNone, Sandbox: config.Sandbox{ProtectHome: "yes"}}
	families := func(m map[string]any) []string {
		v, ok := m["RestrictAddressFamilies"].(struct {
			Allow    bool
			Families []string
		})
		if !ok || !v.Allow {
			t.Fatalf("RestrictAddressFamilies %#v", m["RestrictAddressFamilies"])
		}
		return v.Families
	}
	m := propMap(t, s, b, alice(), "c3,c7")
	if m["PrivateNetwork"] != true || !slices.Equal(families(m), []string{"AF_UNIX"}) {
		t.Errorf("none: PrivateNetwork %v, families %v", m["PrivateNetwork"], families(m))
	}
	if _, ok := m["IPAddressDeny"]; ok {
		t.Error("none: unexpected IPAddressDeny")
	}

	b.NetworkView = config.NetworkViewHost
	m = propMap(t, s, b, alice(), "c3,c7")
	if m["PrivateNetwork"] != false {
		t.Errorf("host: PrivateNetwork %v", m["PrivateNetwork"])
	}
	if f := families(m); !slices.Equal(f, []string{"AF_UNIX", "AF_NETLINK"}) {
		t.Errorf("host: families %v", f)
	}
	deny, _ := m["IPAddressDeny"].([]ipAddress)
	if len(deny) != 2 || deny[0].Family != 2 || deny[0].PrefixLen != 0 || deny[1].Family != 10 || deny[1].PrefixLen != 0 {
		t.Errorf("host: IPAddressDeny %v, want any", m["IPAddressDeny"])
	}
	if _, ok := m["IPAddressAllow"]; ok {
		t.Error("host: unexpected IPAddressAllow")
	}
	// The rest of the sandbox as without it.
	for k, want := range map[string]any{"NoNewPrivileges": true, "ProtectSystem": "strict", "PrivateDevices": true,
		"ProtectHome": "yes", "CapabilityBoundingSet": uint64(0)} {
		if m[k] != want {
			t.Errorf("host: %s = %v, want %v", k, m[k], want)
		}
	}
}

// sandbox.read_devices: the host's /dev with a device cgroup that allows
// the classes named, read only.
func TestSystemdReadDevices(t *testing.T) {
	s := &Systemd{}
	b := &config.Backend{Name: "storage", Command: []string{"/usr/bin/s"}, SELinuxType: "mcpsrv_storage_t", RunAs: "dynamic",
		Sandbox: config.Sandbox{ProtectHome: "yes", ReadDevices: []string{"block-sd", "block-blkext"}}}
	m := propMap(t, s, b, alice(), "c3,c7")
	allow, _ := m["DeviceAllow"].([]struct{ Path, Perms string })
	if m["PrivateDevices"] != false || m["DevicePolicy"] != "closed" || len(allow) != 2 ||
		allow[0] != (struct{ Path, Perms string }{"block-sd", "r"}) || allow[1] != (struct{ Path, Perms string }{"block-blkext", "r"}) {
		t.Errorf("PrivateDevices %v DevicePolicy %v DeviceAllow %v", m["PrivateDevices"], m["DevicePolicy"], m["DeviceAllow"])
	}
	b.Sandbox.ReadDevices = nil
	m = propMap(t, s, b, alice(), "c3,c7")
	if _, ok := m["DeviceAllow"]; ok || m["PrivateDevices"] != true {
		t.Errorf("without read_devices: %v %v", m["PrivateDevices"], m["DeviceAllow"])
	}
}

func TestSystemdProperties(t *testing.T) {
	s := &Systemd{Module: &SELinux{}}
	b := &config.Backend{Name: "fs", Command: []string{"/usr/bin/fs"}, SELinuxType: "mcpsrv_fs_t",
		RunAs: "principal", Sandbox: config.Sandbox{ProtectHome: "read-write"}}
	m := propMap(t, s, b, alice(), "c3,c7")
	if m["User"] != "alice" || m["ProtectHome"] != "no" || m["PrivateNetwork"] != true {
		t.Errorf("props %v", m)
	}
	// stderr to the journal, not duplicated from stdout (the socket).
	if m["StandardOutput"] != "null" || m["StandardError"] != "journal" {
		t.Errorf("StandardOutput %v, StandardError %v", m["StandardOutput"], m["StandardError"])
	}
	if m["SELinuxContext"] != "system_u:system_r:mcpsrv_fs_t:s0:c3,c7" {
		t.Errorf("SELinuxContext %v", m["SELinuxContext"])
	}
	if _, ok := m["RestrictAddressFamilies"]; !ok {
		t.Error("RestrictAddressFamilies missing")
	}
	for k, want := range map[string]any{"CapabilityBoundingSet": uint64(0), "AmbientCapabilities": uint64(0), "NoNewPrivileges": true,
		"RestrictSUIDSGID": true, "ProtectSystem": "strict", "UMask": uint32(0o077)} {
		if m[k] != want {
			t.Errorf("%s = %v, want %v", k, m[k], want)
		}
	}
	if _, ok := m["SystemCallFilter"]; !ok {
		t.Error("SystemCallFilter missing")
	}
	if p, ok := m["InaccessiblePaths"].([]string); !ok || len(p) != 1 || p[0] != "-/run/systemd/transient" {
		t.Errorf("InaccessiblePaths %v", m["InaccessiblePaths"])
	}
	for _, k := range []string{"ReadWritePaths", "StateDirectory"} {
		if _, ok := m[k]; ok {
			t.Errorf("unexpected %s without sandbox settings", k)
		}
	}

	b.Sandbox.ReadWritePaths = []string{"/var/lib/fs"}
	b.Sandbox.StateDirectory = "fs"
	m = propMap(t, s, b, alice(), "c3,c7")
	if rw, _ := m["ReadWritePaths"].([]string); len(rw) != 1 || rw[0] != "/var/lib/fs" {
		t.Errorf("ReadWritePaths %v", m["ReadWritePaths"])
	}
	if sd, _ := m["StateDirectory"].([]string); len(sd) != 1 || sd[0] != "fs" || m["StateDirectoryMode"] != uint32(0o700) {
		t.Errorf("StateDirectory %v mode %v", m["StateDirectory"], m["StateDirectoryMode"])
	}
	b.Sandbox.ReadWritePaths, b.Sandbox.StateDirectory = nil, ""

	b.Network, b.RunAs = true, "dynamic"
	m = propMap(t, s, b, alice(), "")
	if m["DynamicUser"] != true || m["PrivateNetwork"] != false {
		t.Errorf("props %v", m)
	}
	for _, k := range []string{"User", "SELinuxContext", "RestrictAddressFamilies"} {
		if _, ok := m[k]; ok {
			t.Errorf("unexpected %s", k)
		}
	}

	// A remote principal without a local account gets a dynamic user.
	b.RunAs = "principal"
	remote := principal.Principal{Sub: "bob@idp", SessionID: "x"}
	m = propMap(t, s, b, remote, "c1,c2")
	if m["DynamicUser"] != true || m["User"] != nil {
		t.Errorf("remote props %v", m)
	}
}

func TestSystemdPropertiesPrivileged(t *testing.T) {
	s := &Systemd{Module: &SELinux{}}
	b := &config.Backend{Name: "zypp", Command: []string{"/usr/bin/mcp-server-zypp"}, SELinuxType: "mcpsrv_zypp_t",
		RunAs: "root", Network: true, Privileged: true, Sandbox: config.Sandbox{ProtectHome: "read-only"}}
	m := propMap(t, s, b, alice(), "")
	if m["User"] != "root" || m["NoNewPrivileges"] != false || m["UMask"] != uint32(0o022) || m["PrivateNetwork"] != false {
		t.Errorf("props %v", m)
	}
	if m["SELinuxContext"] != "system_u:system_r:mcpsrv_zypp_t:s0" {
		t.Errorf("SELinuxContext %v", m["SELinuxContext"])
	}
	for _, k := range []string{"ProtectSystem", "ProtectHome", "CapabilityBoundingSet", "SystemCallFilter",
		"RestrictSUIDSGID", "PrivateDevices", "RestrictAddressFamilies", "ReadWritePaths"} {
		if _, ok := m[k]; ok {
			t.Errorf("unexpected %s on a privileged instance", k)
		}
	}
	for _, mod := range []Module{nil, Unconfined{}, Unconfined{Module: ModuleAppArmor}} {
		s.Module = mod
		if m = propMap(t, s, b, alice(), ""); m["SELinuxContext"] != nil {
			t.Errorf("SELinuxContext with module %v: %v", mod, m["SELinuxContext"])
		}
	}
}

// A server with capabilities keeps exactly those, in the bounding and
// the ambient set, and the rest of the sandbox.
func TestSystemdPropertiesCapabilities(t *testing.T) {
	s := &Systemd{Module: &SELinux{}}
	b := &config.Backend{Name: "tukit", Command: []string{"/usr/bin/mcp-server-tukit"}, SELinuxType: "mcpsrv_tukit_t",
		RunAs: "root", Sandbox: config.Sandbox{ProtectHome: "yes", Capabilities: []string{"CAP_SYS_ADMIN"}}}
	m := propMap(t, s, b, alice(), "c3,c7")
	for k, want := range map[string]any{"CapabilityBoundingSet": uint64(1 << 21), "AmbientCapabilities": uint64(1 << 21),
		"NoNewPrivileges": true, "ProtectSystem": "strict", "ProtectHome": "yes", "PrivateDevices": true,
		"RestrictSUIDSGID": true, "UMask": uint32(0o077), "User": "root", "PrivateNetwork": true} {
		if m[k] != want {
			t.Errorf("%s = %v, want %v", k, m[k], want)
		}
	}
	for _, k := range []string{"SystemCallFilter", "RestrictAddressFamilies"} {
		if _, ok := m[k]; !ok {
			t.Errorf("%s missing", k)
		}
	}
	if m["SELinuxContext"] != "system_u:system_r:mcpsrv_tukit_t:s0:c3,c7" {
		t.Errorf("SELinuxContext %v", m["SELinuxContext"])
	}
}

func TestExecLauncher(t *testing.T) {
	if _, err := os.Stat("/bin/cat"); err != nil {
		t.Skip("no /bin/cat")
	}
	uid := uint32(os.Getuid())
	p := principal.Principal{Sub: "me", UID: &uid, SessionID: "feedfacefeedface"}
	b := &config.Backend{Name: "cat", Command: []string{"/bin/cat"}, RunAs: "gateway"}
	inst, err := (&Exec{}).Start(context.Background(), b, p, "feedfacefeedface")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inst.Write([]byte("hello\n")); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(inst).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "hello" {
		t.Fatalf("got %q, %v", line, err)
	}
	if err := inst.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSystemdLoadCredential(t *testing.T) {
	b := &config.Backend{Name: "git", Command: []string{"/usr/bin/git-mcp"}, SELinuxType: "mcpsrv_generic_t",
		RunAs: "principal", Sandbox: config.Sandbox{ProtectHome: "read-only"},
		Credentials: []string{"github-token", "db:/srv/db.pass"}}
	m := propMap(t, &Systemd{}, b, alice(), "")
	got := fmt.Sprint(m["LoadCredential"])
	want := "[{github-token " + config.DefaultCredentialsDir + "/github-token} {db /srv/db.pass}]"
	if got != want {
		t.Fatalf("LoadCredential = %s, want %s", got, want)
	}
}

func TestExecCredentials(t *testing.T) {
	src := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(src, []byte("s3cr3t"), 0o600); err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Getuid())
	p := principal.Principal{Sub: "me", UID: &uid, SessionID: "cafe"}
	// The "server" prints its credential and where it found it, then exits.
	b := &config.Backend{Name: "sh", Command: []string{"/bin/sh", "-c", `cat "$CREDENTIALS_DIRECTORY/token"; echo; echo "$CREDENTIALS_DIRECTORY"`},
		RunAs: "gateway", Credentials: []string{"token:" + src}}
	inst, err := (&Exec{}).Start(context.Background(), b, p, "cafecafecafecafe")
	if err != nil {
		t.Fatal(err)
	}
	out, _ := io.ReadAll(inst)
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) != 2 || lines[0] != "s3cr3t" {
		t.Fatalf("output %q", out)
	}
	_ = inst.Close()
	if _, err := os.Stat(lines[1]); !os.IsNotExist(err) {
		t.Fatalf("credentials directory %s not removed: %v", lines[1], err)
	}
}

// Output written right before the process exits must not be lost (Wait
// used to close the pipe under the reader).
func TestExecOutputBeforeExit(t *testing.T) {
	uid := uint32(os.Getuid())
	p := principal.Principal{Sub: "me", UID: &uid, SessionID: "beef"}
	b := &config.Backend{Name: "sh", Command: []string{"/bin/sh", "-c", "seq 1 20000"}, RunAs: "gateway"}
	for range 20 {
		inst, err := (&Exec{}).Start(context.Background(), b, p, "beefbeefbeefbeef")
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond) // let the process exit first
		out, _ := io.ReadAll(inst)
		_ = inst.Close()
		if !strings.HasSuffix(string(out), "\n20000\n") {
			t.Fatalf("output truncated to %d bytes", len(out))
		}
	}
}

func TestHasSELinuxFS(t *testing.T) {
	with := `22 26 0:21 / /sys rw,nosuid,nodev,noexec,relatime shared:2 - sysfs sysfs rw
24 22 0:22 / /sys/fs/selinux rw,nosuid,noexec,relatime shared:3 - selinuxfs selinuxfs rw
`
	without := `22 26 0:21 / /sys rw,nosuid,nodev,noexec,relatime shared:2 - sysfs sysfs rw
30 22 0:26 / /sys/kernel/security rw,nosuid,nodev,noexec,relatime shared:7 - securityfs securityfs rw
`
	if !hasSELinuxFS(strings.NewReader(with)) {
		t.Error("selinuxfs mount not found")
	}
	if hasSELinuxFS(strings.NewReader(without)) {
		t.Error("selinuxfs found where there is none")
	}
}

// A call that fails because the connection to systemd closed (godbus'
// ErrClosed, or the read error a call waiting for its reply gets: EOF, or
// "use of closed network connection") runs once more after a reconnect;
// other errors, and a failed reconnect, end it.
func TestRetryClosed(t *testing.T) {
	other := errors.New("org.freedesktop.systemd1.UnitExists")
	for _, c := range []struct {
		name          string
		errs          []error
		renewErr      error
		calls, renews int
		want          error
	}{
		{"ok", []error{nil}, nil, 1, 0, nil},
		{"other error", []error{other}, nil, 1, 0, other},
		{"closed, then ok", []error{dbus.ErrClosed, nil}, nil, 2, 1, nil},
		{"closed twice", []error{dbus.ErrClosed, dbus.ErrClosed}, nil, 2, 1, dbus.ErrClosed},
		{"closed, reconnect fails", []error{dbus.ErrClosed}, errNoBus, 1, 1, errNoBus},
		// What a start waiting for its reply got when another caller's
		// dropBus closed the shared connection (VM test of PR #279).
		{"closed while waiting, then ok", []error{&net.OpError{Op: "read", Net: "unix", Err: net.ErrClosed}, nil}, nil, 2, 1, nil},
		{"dropped by the bus, then ok", []error{fmt.Errorf("read: %w", io.EOF), nil}, nil, 2, 1, nil},
	} {
		calls, renews := 0, 0
		err := retryClosed(func() error {
			calls++
			return c.errs[calls-1]
		}, func() error {
			renews++
			return c.renewErr
		})
		if calls != c.calls || renews != c.renews || !errors.Is(err, c.want) || (c.want == nil) != (err == nil) {
			t.Errorf("%s: %d calls, %d reconnects, %v", c.name, calls, renews, err)
		}
	}
}

// A definition naming ${USER} starts only for principals whose name may
// go into a command or a path.
func TestCheckUser(t *testing.T) {
	uid := uint32(1000)
	b := &config.Backend{Name: "s", Command: []string{"/usr/bin/srv", "--user=${USER}"}}
	for sub, ok := range map[string]bool{
		"alice": true, "u-123": true, "alice@example.com": true, "6f1c0e2a-0d3b-4c8e-9a52-1b2c3d4e5f60": true,
		"../etc": false, "a/b": false, "a..b": false, ".hidden": false, "a b": false, "a;rm": false, "": false, "a\nb": false,
	} {
		if err := CheckUser(b, principal.Principal{Sub: sub}); (err == nil) != ok {
			t.Errorf("%q: %v", sub, err)
		}
	}
	if err := CheckUser(&config.Backend{Name: "s", Command: []string{"/usr/bin/srv"}}, principal.Principal{Sub: "../x", UID: &uid}); err != nil {
		t.Errorf("no ${USER}: %v", err)
	}
	if err := CheckUser(&config.Backend{Name: "s", Command: []string{"/usr/bin/srv"}, Env: map[string]string{"WHO": "$USER"}}, principal.Principal{Sub: "a/b"}); err == nil {
		t.Error("$USER in env")
	}
}

// MCP_GATEWAY_PRINCIPAL: whom an instance serves, compact JSON in a fixed
// field order; the gateway's value, whatever the definition's env says;
// {"kind":"none"} for an instance that runs for no one.
func TestPrincipalEnv(t *testing.T) {
	uid := uint32(1001)
	mapped := uint32(1002)
	for _, c := range []struct {
		name string
		p    principal.Principal
		want string
	}{
		{"local", principal.Principal{Sub: "alice", UID: &uid, Home: "/home/alice", Groups: []string{"wheel"},
			Transport: principal.TransportUnix, SELinux: "unconfined_u:unconfined_r:unconfined_t:s0", SessionID: "s1"},
			`{"kind":"local","sub":"alice","uid":1001}`},
		{"remote", principal.Principal{Sub: "agent-x", Issuer: "https://idp.example.com/realms/agents",
			Groups: []string{"agents"}, Scopes: []string{"mcp"}, Roles: []string{"admin"}, Transport: principal.TransportHTTP,
			Cert: &principal.Cert{Subject: "CN=agent-x"}, Expires: time.Now().Add(time.Hour)},
			`{"kind":"remote","sub":"agent-x","iss":"https://idp.example.com/realms/agents"}`},
		{"remote mapped to a local account", principal.Principal{Sub: "bob", Issuer: "https://idp.example.com", UID: &mapped,
			Home: "/home/bob", Transport: principal.TransportHTTP},
			`{"kind":"remote","sub":"bob","iss":"https://idp.example.com","uid":1002}`},
		{"discovery", principal.Discovery, `{"kind":"none"}`},
		{"inspect", principal.Principal{Sub: "root", Transport: principal.TransportInternal, SessionID: "inspect"}, `{"kind":"none"}`},
	} {
		if got := PrincipalValue(c.p); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
		// In the environment, also against a definition that tries to
		// set it (config refuses one; the gateway's value wins anyway).
		b := &config.Backend{Name: "agents", Command: []string{"/usr/bin/x"},
			Env: map[string]string{PrincipalEnv: `{"kind":"local","sub":"root","uid":0}`}}
		env := environment(b, c.p)
		if !slices.Contains(env, PrincipalEnv+"="+c.want) {
			t.Errorf("%s: environment %q", c.name, env)
		}
		if n := len(slices.DeleteFunc(slices.Clone(env), func(kv string) bool { return !strings.HasPrefix(kv, PrincipalEnv+"=") })); n != 1 {
			t.Errorf("%s: %d values of %s", c.name, n, PrincipalEnv)
		}
	}
}
