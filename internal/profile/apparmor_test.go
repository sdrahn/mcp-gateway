package profile

import (
	"strings"
	"testing"
	"time"
)

// Records as the kernel (AVC) and dbus-broker (USER_AVC) log them, with an
// audit rule's record and an SELinux denial that are not AppArmor denials.
const apparmorRecords = `type=AVC msg=audit(1765530000.100:10): apparmor="DENIED" operation="open" class="file" profile="mcp-server-fs" name="/etc/shadow" pid=812 comm="mcp-server-fs" requested_mask="r" denied_mask="r" fsuid=1000 ouid=0
type=AVC msg=audit(1765530000.200:11): apparmor="DENIED" operation="open" class="file" profile="mcp-server-fs" name="/etc/shadow" pid=812 comm="mcp-server-fs" requested_mask="r" denied_mask="r" fsuid=1000 ouid=0
type=AVC msg=audit(1765530001.000:12): apparmor="DENIED" operation="exec" class="file" info="no new name" error=-13 profile="mcp-server-exec" name="/usr/bin/id" pid=900 comm="mcp-server-exec" requested_mask="x" denied_mask="x" fsuid=1000 ouid=0
type=AVC msg=audit(1765530002.000:13): apparmor="ALLOWED" operation="open" class="file" profile="mcp-server-exec//uname" name="/etc/hostname" pid=901 comm="uname" requested_mask="r" denied_mask="r" fsuid=1000 ouid=0
type=AVC msg=audit(1765530003.000:14): apparmor="AUDIT" operation="open" class="file" profile="mcp-server-fs" name="/run/mcp-gateway/x" pid=812 comm="mcp-server-fs" requested_mask="r" fsuid=1000 ouid=0
type=USER_AVC msg=audit(1765530004.000:15): pid=700 uid=499 auid=4294967295 ses=4294967295 subj=unconfined msg='apparmor="DENIED" operation="dbus_method_call"  bus="system" path="/org/freedesktop/systemd1" interface="org.freedesktop.systemd1.Manager" member="PowerOff" mask="send" name="org.freedesktop.systemd1" pid=950 label="mcp-server-systemd" peer_pid=1 peer_label="unconfined" exe="/usr/bin/dbus-broker" sauid=499 hostname=? addr=? terminal=?'
type=AVC msg=audit(1765530005.000:16): avc:  denied  { read } for  pid=1 comm="x" name="y" scontext=system_u:system_r:mcpsrv_fs_t:s0 tcontext=system_u:object_r:shadow_t:s0 tclass=file permissive=0
type=AVC msg=audit(1765520000.000:1): apparmor="DENIED" operation="open" class="file" profile="mcp-server-fs" name="/old" pid=1 comm="x" requested_mask="r" denied_mask="r" fsuid=0 ouid=0
`

func TestParseAppArmor(t *testing.T) {
	ds := ParseAppArmor([]byte(apparmorRecords), time.Unix(1765529000, 0))
	if len(ds) != 5 {
		t.Fatalf("%d denials: %+v", len(ds), ds)
	}
	if d := ds[0]; d.Profile != "mcp-server-fs" || d.Operation != "open" || d.Class != "file" || d.Name != "/etc/shadow" ||
		d.Denied != "r" || d.Comm != "mcp-server-fs" || d.Complain {
		t.Errorf("%+v", d)
	}
	if d := ds[2]; d.Info != "no new name" || d.Name != "/usr/bin/id" || d.Denied != "x" {
		t.Errorf("%+v", d)
	}
	if d := ds[3]; !d.Complain || d.TopProfile() != "mcp-server-exec" {
		t.Errorf("%+v", d)
	}
	if d := ds[4]; d.Profile != "mcp-server-systemd" || d.Operation != "dbus_method_call" || d.Peer != "unconfined" ||
		d.Name != "org.freedesktop.systemd1.Manager.PowerOff" || d.Requested != "send" {
		t.Errorf("%+v", d)
	}
	sum := AppArmorSummary(ds)
	if len(sum) != 4 || sum[0] != "2  mcp-server-fs open file { r } /etc/shadow [mcp-server-fs]" {
		t.Errorf("%q", sum)
	}
	if !slicesHas(sum, "mcp-server-exec//uname open file { r } /etc/hostname [uname] complain") {
		t.Errorf("no complain line: %q", sum)
	}
}

func slicesHas(lines []string, sub string) bool {
	for _, l := range lines {
		if strings.Contains(l, sub) {
			return true
		}
	}
	return false
}
