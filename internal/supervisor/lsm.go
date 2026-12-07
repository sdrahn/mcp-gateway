package supervisor

import (
	"fmt"

	sddbus "github.com/coreos/go-systemd/v22/dbus"
	"github.com/godbus/dbus/v5"

	"github.com/sdrahn/mcp-gateway/internal/config"
	"github.com/sdrahn/mcp-gateway/internal/lsm"
)

// The Linux security modules an instance may be confined by, besides
// systemd's sandbox and Landlock (docs/architecture.md, section 5.8; D26).
const (
	ModuleSELinux  = lsm.SELinux
	ModuleAppArmor = lsm.AppArmor
	ModuleNone     = lsm.None
)

// Module is the Linux security module that confines a backend's
// instances: SELinux (a domain per server, an MCS pair per instance), or
// none. The supervisor asks it for what an instance needs before the
// instance starts, and for the properties that put the instance's unit
// into its confinement.
type Module interface {
	// Name is ModuleSELinux, ModuleAppArmor or ModuleNone.
	Name() string
	// Acquire reserves what an instance of b needs from the module before
	// it starts (SELinux: an MCS pair), "" if nothing.
	Acquire(b *config.Backend) (string, error)
	// Release returns what Acquire reserved; "" is nothing.
	Release(label string)
	// Properties are the unit properties that confine an instance of b,
	// label being what Acquire returned for it.
	Properties(b *config.Backend, label string) []sddbus.Property
}

// SELinux confines each instance in its server's domain (selinux_type)
// and, unless the server is privileged, an MCS category pair of its own.
type SELinux struct {
	MCS *MCSAllocator
}

// Name implements Module.
func (*SELinux) Name() string { return ModuleSELinux }

// Acquire allocates the instance's category pair. A privileged backend
// gets none: files it installs must stay readable for services running
// at s0.
func (m *SELinux) Acquire(b *config.Backend) (string, error) {
	if b.Privileged {
		return "", nil
	}
	return m.MCS.Allocate()
}

// Release frees the category pair.
func (m *SELinux) Release(label string) {
	if label != "" {
		m.MCS.Release(label)
	}
}

// Properties sets SELinuxContext=: the server's domain with the
// instance's pair, or at s0 for a privileged backend.
func (*SELinux) Properties(b *config.Backend, label string) []sddbus.Property {
	switch {
	case label != "":
		return []sddbus.Property{unitProp("SELinuxContext", fmt.Sprintf("system_u:system_r:%s:s0:%s", b.SELinuxType, label))}
	case b.Privileged:
		return []sddbus.Property{unitProp("SELinuxContext", fmt.Sprintf("system_u:system_r:%s:s0", b.SELinuxType))}
	}
	return nil
}

// Unconfined adds nothing to systemd's sandbox: a host without SELinux.
// On a host that enforces AppArmor (Module ModuleAppArmor) it stands in
// until the servers' AppArmor profiles exist (D26): until then such a
// host runs its instances as it did before, without a module.
type Unconfined struct {
	Module string
}

// Name implements Module.
func (u Unconfined) Name() string {
	if u.Module == "" {
		return ModuleNone
	}
	return u.Module
}

// Acquire reserves nothing.
func (Unconfined) Acquire(*config.Backend) (string, error) { return "", nil }

// Release frees nothing.
func (Unconfined) Release(string) {}

// Properties adds nothing.
func (Unconfined) Properties(*config.Backend, string) []sddbus.Property { return nil }

func unitProp(name string, v any) sddbus.Property {
	return sddbus.Property{Name: name, Value: dbus.MakeVariant(v)}
}

// DetectModule returns the module the host enforces (lsm.Detect).
func DetectModule() string { return lsm.Detect() }

// SELinuxEnabled reports whether SELinux is enabled on this host
// (lsm.SELinuxEnabled).
func SELinuxEnabled() bool { return lsm.SELinuxEnabled() }

// LandlockNeeded reports whether instances confined by module need
// Landlock to be kept apart: with AppArmor, whose profile is the
// server's and not the instance's, Landlock gives each instance its own
// trees, as SELinux's MCS pairs do (D26). A definition with landlock
// then does not start on a kernel without it.
func LandlockNeeded(module string) bool { return module == ModuleAppArmor }

// ChooseModule returns the module to use for supervisor.selinux and the
// detected module: "on" is SELinux whatever is detected, "off" rules
// SELinux out (another module detected is still used), "auto" is what is
// detected.
func ChooseModule(selinux, detected string) string {
	switch {
	case selinux == "on":
		return ModuleSELinux
	case selinux == "off" && detected == ModuleSELinux:
		return ModuleNone
	}
	return detected
}
