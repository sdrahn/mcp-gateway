package supervisor

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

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

// AppArmor confines each instance in its server's profile
// (confinement.apparmor), which the package mcp-gateway-apparmor loads;
// the gateway never loads profiles. Unlike SELinux it has no label per
// instance: Landlock keeps a server's instances apart (LandlockNeeded).
type AppArmor struct{}

// Name implements Module.
func (AppArmor) Name() string { return ModuleAppArmor }

// Acquire reserves nothing.
func (AppArmor) Acquire(*config.Backend) (string, error) { return "", nil }

// Release frees nothing.
func (AppArmor) Release(string) {}

// Properties sets AppArmorProfile=: systemd changes to the profile when
// it executes the instance, and fails the start if it is not loaded.
func (AppArmor) Properties(b *config.Backend, _ string) []sddbus.Property {
	return []sddbus.Property{unitProp("AppArmorProfile", struct {
		IgnoreErrors bool
		Profile      string
	}{false, b.Confinement.AppArmor})}
}

// AppArmorReady reports whether the gateway's AppArmor profiles are
// loaded (the package mcp-gateway-apparmor): the generic server profile
// stands for them. Without them a host with AppArmor runs its instances
// as before, in systemd's sandbox only.
func AppArmorReady(loaded map[string]string) bool {
	return loaded[config.DefaultAppArmorProfile] != ""
}

// GatewayAppArmorProfile is the gateway's own profile, which its unit
// starts it in (AppArmorProfile=).
const GatewayAppArmorProfile = "mcp-gateway"

// AppArmorProfilesLoaded reports whether the gateway's AppArmor profiles
// are loaded (AppArmorReady). The list of loaded profiles is root's only;
// the gateway, which runs as mcp-gateway, tells by its own label instead:
// its unit starts it in the profile mcp-gateway where that is loaded,
// and mcp-gateway-apparmor loads it with the servers' profiles.
func AppArmorProfilesLoaded() (bool, error) {
	return appArmorProfilesLoaded(lsm.AppArmorProfiles, lsm.CurrentAppArmorLabel)
}

func appArmorProfilesLoaded(list func() (map[string]string, error), self func() (string, error)) (bool, error) {
	loaded, err := list()
	if err == nil {
		return AppArmorReady(loaded), nil
	}
	if !errors.Is(err, fs.ErrPermission) {
		return false, err
	}
	label, lerr := self()
	if lerr != nil {
		return false, errors.Join(err, lerr)
	}
	name, _, _ := strings.Cut(label, " (")
	return name == GatewayAppArmorProfile, nil
}

// MissingAppArmorProfiles returns, per confinement.apparmor not in
// loaded, the servers that name it: their instances cannot start, as
// systemd fails to change to the profile.
func MissingAppArmorProfiles(backends map[string]*config.Backend, loaded map[string]string) map[string][]string {
	missing := map[string][]string{}
	for name, b := range backends {
		if p := b.Confinement.AppArmor; loaded[p] == "" {
			missing[p] = append(missing[p], name)
		}
	}
	for _, names := range missing {
		slices.Sort(names)
	}
	return missing
}

// Unconfined adds nothing to systemd's sandbox: a host without SELinux,
// or with AppArmor but without the gateway's profiles (AppArmorReady).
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

// LandlockNeeded reports whether instances confined by m need Landlock to
// be kept apart: with AppArmor, whose profile is the server's and not the
// instance's, Landlock gives each instance its own trees, as SELinux's
// MCS pairs do (D26). A definition with landlock then does not start on
// a kernel without it. A host with AppArmor but without the gateway's
// profiles (Unconfined) runs as before.
func LandlockNeeded(m Module) bool {
	_, ok := m.(AppArmor)
	return ok
}

// UnconfinedPrivileged reports whether m leaves privileged servers
// without a security module where one is expected: AppArmor without the
// gateway's profiles (D26, #523). They do not start there unless
// supervisor.allow_unconfined_privileged allows them. A host without
// SELinux and without AppArmor, or with SELinux turned off, runs them as
// before.
func UnconfinedPrivileged(m Module) bool {
	u, ok := m.(Unconfined)
	return ok && u.Module == ModuleAppArmor
}

// AppArmorConfines reports whether the supervisor, configured with
// supervisor.selinux, confines instances with AppArmor on this host:
// AppArmor is the module and the gateway's profiles are loaded. Then the
// gateway needs Landlock (LandlockNeeded) and checks the ports of servers
// defined with url itself (config.CheckURLPorts).
func AppArmorConfines(selinux string) bool {
	if ChooseModule(selinux, DetectModule()) != ModuleAppArmor {
		return false
	}
	ok, _ := AppArmorProfilesLoaded()
	return ok
}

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
