package lsm

import (
	"os"
	"testing"
)

func TestServerAppArmorLabel(t *testing.T) {
	for label, want := range map[string]bool{
		"unconfined":                                      false,
		"mcp-gateway (enforce)":                           false,
		"mcp-gateway-desktop (enforce)":                   false,
		"firefox (enforce)":                               false,
		"mcp-server (enforce)":                            false,
		"mcp-server-generic (enforce)":                    true,
		"mcp-server-exec//rpm-query (enforce)":            true,
		"mcp-server-exec//&mcp-server-exec//id (enforce)": true,
		"crun//&mcp-server-fs (enforce)":                  true,
		":ns:mcp-server-fs (enforce)":                     true,
		"mcp-opa (enforce)":                               true,
		"mcp-opa-x (enforce)":                             false,
		"mcp-policy-render (enforce)":                     true,
		"mcp-exec-learn-1a2b (complain)":                  true,
		"mcp-server-prof-fsprof (complain)":               true,
	} {
		if got := ServerAppArmorLabel(label); got != want {
			t.Errorf("ServerAppArmorLabel(%q) = %v, want %v", label, got, want)
		}
	}
}

func TestProcessAppArmorLabel(t *testing.T) {
	if _, err := os.Stat("/proc/self/attr/current"); err != nil {
		t.Skip("no /proc/self/attr")
	}
	pid := os.Getpid()
	if _, err := ProcessAppArmorLabel(pid, uint32(os.Getuid())); err != nil {
		// Without AppArmor the attribute may be unreadable; the uid
		// check below needs only /proc.
		t.Logf("own label: %v", err)
	}
	if _, err := ProcessAppArmorLabel(pid, uint32(os.Getuid())+1); err == nil {
		t.Error("another uid: no error")
	}
	if _, err := ProcessAppArmorLabel(0, 0); err == nil {
		t.Error("pid 0: no error")
	}
}
