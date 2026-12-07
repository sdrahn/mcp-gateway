package authn

import (
	"os"
	"os/user"
	"regexp"
	"testing"

	"github.com/sdrahn/mcp-gateway/internal/lsm"
	"github.com/sdrahn/mcp-gateway/internal/principal"
	"github.com/sdrahn/mcp-gateway/internal/transport"
)

func TestLocalCurrentUser(t *testing.T) {
	me, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	defer func(f func() string) { hostModule = f }(hostModule)
	hostModule = func() string { return lsm.SELinux }
	p, err := Local(transport.PeerCred{UID: uint32(os.Getuid()), Label: "staff_u:staff_r:staff_t:s0"})
	if err != nil {
		t.Fatal(err)
	}
	if p.Sub != me.Username || p.Home != me.HomeDir || p.UID == nil || *p.UID != uint32(os.Getuid()) {
		t.Errorf("principal = %+v", p)
	}
	if p.SELinux != "staff_u:staff_r:staff_t:s0" || p.Transport != "unix" ||
		p.SecurityLabel == nil || *p.SecurityLabel != (principal.SecurityLabel{Module: lsm.SELinux, Label: "staff_u:staff_r:staff_t:s0"}) {
		t.Errorf("principal = %+v", p)
	}
	if !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(p.SessionID) {
		t.Errorf("session id %q", p.SessionID)
	}
}

func TestLocalUnknownUID(t *testing.T) {
	if _, err := Local(transport.PeerCred{UID: 4000000123}); err == nil {
		t.Fatal("expected error")
	}
}

// The label is the host module's: selinux only on a host with SELinux;
// on one with AppArmor the profile, in security_label only.
func TestLocalSecurityLabel(t *testing.T) {
	defer func(f func() string) { hostModule = f }(hostModule)
	uid := uint32(os.Getuid())
	for _, c := range []struct {
		module, label string
		want          *principal.SecurityLabel
		selinux       string
	}{
		{lsm.AppArmor, "/usr/bin/agent (enforce)", &principal.SecurityLabel{Module: lsm.AppArmor, Label: "/usr/bin/agent (enforce)"}, ""},
		{lsm.AppArmor, "unconfined", &principal.SecurityLabel{Module: lsm.AppArmor, Label: "unconfined"}, ""},
		{lsm.None, "_", &principal.SecurityLabel{Module: lsm.None, Label: "_"}, ""},
		{lsm.SELinux, "", nil, ""},
	} {
		hostModule = func() string { return c.module }
		p, err := Local(transport.PeerCred{UID: uid, Label: c.label})
		if err != nil {
			t.Fatal(err)
		}
		if p.SELinux != c.selinux || (p.SecurityLabel == nil) != (c.want == nil) || (c.want != nil && *p.SecurityLabel != *c.want) {
			t.Errorf("%s %q: selinux %q, security_label %+v", c.module, c.label, p.SELinux, p.SecurityLabel)
		}
	}
}
