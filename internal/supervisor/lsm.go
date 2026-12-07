package supervisor

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"

	sddbus "github.com/coreos/go-systemd/v22/dbus"
	"github.com/godbus/dbus/v5"

	"github.com/sdrahn/mcp-gateway/internal/config"
)

// The Linux security modules an instance may be confined by, besides
// systemd's sandbox and Landlock (docs/architecture.md, section 5.8; D26).
const (
	ModuleSELinux  = "selinux"
	ModuleAppArmor = "apparmor"
	ModuleNone     = "none"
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

// apparmorEnabled is where the kernel says whether AppArmor is enabled
// ("Y"), readable by any process, unlike securityfs.
const apparmorEnabled = "/sys/module/apparmor/parameters/enabled"

// DetectModule returns the security module the host enforces:
// ModuleSELinux when selinuxfs is mounted, else ModuleAppArmor when the
// kernel has AppArmor enabled, else ModuleNone.
func DetectModule() string {
	if SELinuxEnabled() {
		return ModuleSELinux
	}
	b, err := os.ReadFile(apparmorEnabled)
	if err == nil && appArmorOn(b) {
		return ModuleAppArmor
	}
	return ModuleNone
}

func appArmorOn(b []byte) bool {
	return strings.TrimSpace(string(b)) == "Y"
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

// SELinuxEnabled reports whether SELinux is enabled on this host: whether
// selinuxfs is mounted. It reads the mount table rather than selinuxfs
// itself, which a confined process may not be allowed to look at.
func SELinuxEnabled() bool {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		_, err := os.Stat("/sys/fs/selinux/enforce")
		return err == nil
	}
	defer func() { _ = f.Close() }()
	return hasSELinuxFS(f)
}

// hasSELinuxFS reports whether a mountinfo table lists a selinuxfs mount.
func hasSELinuxFS(r io.Reader) bool {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		// ... mount-point options [optional fields] - fstype source super-options
		_, after, ok := strings.Cut(sc.Text(), " - ")
		if ok && strings.HasPrefix(after, "selinuxfs ") {
			return true
		}
	}
	return false
}
