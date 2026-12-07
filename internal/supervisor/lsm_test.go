package supervisor

import (
	"testing"

	"github.com/sdrahn/mcp-gateway/internal/config"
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

func TestAppArmorOn(t *testing.T) {
	for in, want := range map[string]bool{"Y\n": true, "Y": true, "N\n": false, "": false} {
		if got := appArmorOn([]byte(in)); got != want {
			t.Errorf("appArmorOn(%q) = %v", in, got)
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
