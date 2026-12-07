package lsm

import (
	"strings"
	"testing"
)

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

func TestAppArmorOn(t *testing.T) {
	for in, want := range map[string]bool{"Y\n": true, "Y": true, "N\n": false, "": false} {
		if got := appArmorOn([]byte(in)); got != want {
			t.Errorf("appArmorOn(%q) = %v", in, got)
		}
	}
}

// Detect names one of the three modules, whatever the host.
func TestDetect(t *testing.T) {
	switch m := Detect(); m {
	case SELinux, AppArmor, None:
	default:
		t.Errorf("Detect() = %q", m)
	}
}

func TestParseProfiles(t *testing.T) {
	got := parseProfiles(strings.NewReader("mcp-server-fs (enforce)\n/usr/bin/foo (complain)\nname with space (enforce)\njunk\n"))
	want := map[string]string{"mcp-server-fs": "enforce", "/usr/bin/foo": "complain", "name with space": "enforce"}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%q: %q, want %q", k, got[k], v)
		}
	}
}
