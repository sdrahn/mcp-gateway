package supervisor

import (
	"context"
	"io/fs"
	"strings"
	"testing"

	"github.com/sdrahn/mcp-gateway/internal/config"
	"github.com/sdrahn/mcp-gateway/internal/principal"
)

// supervisor.selinux and the module the host enforces choose the module.
func TestChooseModule(t *testing.T) {
	for _, c := range []struct{ selinux, detected, want string }{
		{"auto", ModuleSELinux, ModuleSELinux},
		{"auto", ModuleAppArmor, ModuleAppArmor},
		{"auto", ModuleNone, ModuleNone},
		{"on", ModuleNone, ModuleSELinux},
		{"on", ModuleAppArmor, ModuleSELinux},
		{"off", ModuleSELinux, ModuleNone},
		{"off", ModuleAppArmor, ModuleAppArmor},
		{"off", ModuleNone, ModuleNone},
	} {
		if got := ChooseModule(c.selinux, c.detected); got != c.want {
			t.Errorf("ChooseModule(%q, %q) = %q, want %q", c.selinux, c.detected, got, c.want)
		}
	}
}

// SELinux reserves a pair per unprivileged instance and gives it back;
// a privileged one gets none. Unconfined reserves and sets nothing.
func TestModules(t *testing.T) {
	m := &SELinux{MCS: NewMCSAllocator(768, 769)}
	if m.Name() != ModuleSELinux {
		t.Errorf("name %q", m.Name())
	}
	b := &config.Backend{Name: "fs", SELinuxType: "mcpsrv_fs_t"}
	pair, err := m.Acquire(b)
	if err != nil || pair == "" {
		t.Fatalf("acquire: %q %v", pair, err)
	}
	// The range has one pair (c768,c769): a second instance gets none
	// until the first gives its back.
	if _, err := m.Acquire(b); err == nil {
		t.Error("a second pair from a range of one")
	}
	m.Release(pair)
	if again, err := m.Acquire(b); err != nil || again != pair {
		t.Errorf("after release: %q %v", again, err)
	}
	if p, err := m.Acquire(&config.Backend{Name: "zypp", Privileged: true}); err != nil || p != "" {
		t.Errorf("privileged: %q %v", p, err)
	}
	m.Release("") // nothing reserved: nothing to do

	for _, u := range []Unconfined{{}, {Module: ModuleNone}, {Module: ModuleAppArmor}} {
		want := u.Module
		if want == "" {
			want = ModuleNone
		}
		if u.Name() != want {
			t.Errorf("name %q, want %q", u.Name(), want)
		}
		if p, err := u.Acquire(b); err != nil || p != "" || u.Properties(b, "") != nil {
			t.Errorf("%s: %q %v", want, p, err)
		}
	}
	if (&Systemd{}).ModuleName() != ModuleNone {
		t.Error("a Systemd without a module is not unconfined")
	}
}

// AppArmor puts the instance's unit into the server's profile, as systemd
// reads AppArmorProfile on a transient unit: (bs), errors not ignored.
func TestAppArmorModule(t *testing.T) {
	b := &config.Backend{Name: "fs", Command: []string{"/usr/bin/fs"}, RunAs: "principal",
		Confinement: config.Confinement{SELinux: "mcpsrv_fs_t", AppArmor: "mcp-server-fs"}, SELinuxType: "mcpsrv_fs_t"}
	m := propMap(t, &Systemd{Module: AppArmor{}}, b, alice(), "")
	got, ok := m["AppArmorProfile"].(struct {
		IgnoreErrors bool
		Profile      string
	})
	if !ok || got.IgnoreErrors || got.Profile != "mcp-server-fs" || m["SELinuxContext"] != nil {
		t.Errorf("AppArmorProfile %#v, SELinuxContext %v", m["AppArmorProfile"], m["SELinuxContext"])
	}
	if p, err := (AppArmor{}).Acquire(b); err != nil || p != "" {
		t.Errorf("acquire: %q %v", p, err)
	}
	if (AppArmor{}).Name() != ModuleAppArmor || !LandlockNeeded(AppArmor{}) {
		t.Error("name, or Landlock")
	}
	// No AppArmorProfile from the other modules.
	for _, mod := range []Module{Unconfined{Module: ModuleAppArmor}, &SELinux{}} {
		if m := propMap(t, &Systemd{Module: mod}, b, alice(), ""); m["AppArmorProfile"] != nil {
			t.Errorf("%s: AppArmorProfile %v", mod.Name(), m["AppArmorProfile"])
		}
	}
}

// Without the right to read the list of loaded profiles (the gateway as
// mcp-gateway), the gateway's own profile tells.
func TestAppArmorProfilesLoadedByOwnLabel(t *testing.T) {
	denied := func() (map[string]string, error) { return nil, fs.ErrPermission }
	label := func(l string) func() (string, error) { return func() (string, error) { return l, nil } }
	for _, tc := range []struct {
		list  func() (map[string]string, error)
		label string
		want  bool
	}{
		{func() (map[string]string, error) {
			return map[string]string{config.DefaultAppArmorProfile: "enforce"}, nil
		}, "unconfined", true},
		{func() (map[string]string, error) { return map[string]string{}, nil }, "mcp-gateway (enforce)", false},
		{denied, "mcp-gateway (enforce)", true},
		{denied, "mcp-gateway (complain)", true},
		{denied, "unconfined", false},
		{denied, "mcp-gateway-other (enforce)", false},
	} {
		got, _ := appArmorProfilesLoaded(tc.list, label(tc.label))
		if got != tc.want {
			t.Errorf("label %q: %v, want %v", tc.label, got, tc.want)
		}
	}
	if ok, err := appArmorProfilesLoaded(func() (map[string]string, error) { return nil, fs.ErrNotExist }, label("mcp-gateway (enforce)")); ok || err == nil {
		t.Errorf("no securityfs: %v, %v", ok, err)
	}
}

func TestAppArmorProfilesLoaded(t *testing.T) {
	if AppArmorReady(map[string]string{"mcp-server-fs": "enforce"}) || !AppArmorReady(map[string]string{config.DefaultAppArmorProfile: "enforce"}) {
		t.Error("AppArmorReady goes by the generic profile")
	}
	backends := map[string]*config.Backend{
		"a": {Name: "a", Confinement: config.Confinement{AppArmor: "mcp-server-x"}},
		"b": {Name: "b", Confinement: config.Confinement{AppArmor: "mcp-server-x"}},
		"c": {Name: "c", Confinement: config.Confinement{AppArmor: "mcp-server-fs"}},
	}
	missing := MissingAppArmorProfiles(backends, map[string]string{"mcp-server-fs": "enforce"})
	if len(missing) != 1 || strings.Join(missing["mcp-server-x"], ",") != "a,b" {
		t.Errorf("missing %v", missing)
	}
}

// A privileged server does not start where AppArmor lacks the gateway's
// profiles, unless supervisor.allow_unconfined_privileged says so; a
// host without a module, or with SELinux off, starts it as before (#523).
func TestUnconfinedPrivileged(t *testing.T) {
	if !UnconfinedPrivileged(Unconfined{Module: ModuleAppArmor}) {
		t.Error("AppArmor without profiles")
	}
	for _, m := range []Module{Unconfined{}, Unconfined{Module: ModuleNone}, AppArmor{}, &SELinux{}} {
		if UnconfinedPrivileged(m) {
			t.Errorf("%T %+v", m, m)
		}
	}
	zypp := &config.Backend{Name: "zypp", Privileged: true, RunAs: "root", Command: []string{"/usr/bin/mcp-server-zypp"}}
	s := &Systemd{Module: Unconfined{Module: ModuleAppArmor}}
	_, err := s.Start(context.Background(), zypp, principal.Principal{Sub: "alice"}, "x")
	if err == nil || !strings.Contains(err.Error(), "zypp is privileged") || !strings.Contains(err.Error(), "supervisor.allow_unconfined_privileged") {
		t.Errorf("refused: %v", err)
	}
	// Allowed, or not privileged: past the check (to systemd, which a
	// test has not: another error).
	s.AllowUnconfinedPrivileged = true
	if _, err := s.Start(context.Background(), zypp, principal.Principal{Sub: "alice"}, "x"); err != nil && strings.Contains(err.Error(), "is privileged") {
		t.Errorf("allowed: %v", err)
	}
	s.AllowUnconfinedPrivileged = false
	plain := &config.Backend{Name: "fs", Command: []string{"/usr/libexec/mcp-servers/mcp-server-fs"}}
	if _, err := s.Start(context.Background(), plain, principal.Principal{Sub: "alice"}, "x"); err != nil && strings.Contains(err.Error(), "is privileged") {
		t.Errorf("not privileged: %v", err)
	}
}
