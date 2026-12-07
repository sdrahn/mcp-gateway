// Package lsm tells which Linux security module the host enforces:
// SELinux, AppArmor or none (docs/architecture.md, section 5.8; D26). The
// supervisor confines instances with it, and the label a local client's
// socket carries (SO_PEERSEC) is that module's.
package lsm

import (
	"bufio"
	"io"
	"os"
	"strings"
)

// The modules.
const (
	SELinux  = "selinux"
	AppArmor = "apparmor"
	None     = "none"
)

// apparmorEnabled is where the kernel says whether AppArmor is enabled
// ("Y"), readable by any process, unlike securityfs.
const apparmorEnabled = "/sys/module/apparmor/parameters/enabled"

// Detect returns the module the host enforces: SELinux when selinuxfs is
// mounted, else AppArmor when the kernel has AppArmor enabled, else None.
func Detect() string {
	if SELinuxEnabled() {
		return SELinux
	}
	b, err := os.ReadFile(apparmorEnabled)
	if err == nil && appArmorOn(b) {
		return AppArmor
	}
	return None
}

func appArmorOn(b []byte) bool {
	return strings.TrimSpace(string(b)) == "Y"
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
