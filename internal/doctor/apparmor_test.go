package doctor

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sdrahn/mcp-gateway/internal/config"
	"github.com/sdrahn/mcp-gateway/internal/profile"
)

// The profiles mcp-gateway-apparmor ships are those of apparmor/.
func TestShippedProfiles(t *testing.T) {
	entries, err := os.ReadDir(filepath.Join("..", "..", "apparmor"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "mcp-") && !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	slices.Sort(names)
	if !slices.Equal(names, shippedProfiles) {
		t.Errorf("apparmor/ has %v, shippedProfiles %v", names, shippedProfiles)
	}
}

// Every profile someone runs in must be loaded, and should enforce; the
// list needs root; without the gateway's profiles nothing is confined.
func TestAppArmorProfiles(t *testing.T) {
	backends := map[string]*config.Backend{
		"fs":   {Name: "fs", Confinement: config.Confinement{AppArmor: "mcp-server-fs"}},
		"mine": {Name: "mine", Confinement: config.Confinement{AppArmor: "mcp-server-mine"}},
		"web":  {Name: "web", URL: "https://x/mcp", SignIn: &config.SignIn{}, Confinement: config.Confinement{AppArmor: "mcp-server-http"}},
	}
	all := map[string]string{"mcp-gateway": "enforce", "mcp-opa": "enforce", "mcp-server-generic": "enforce",
		"mcp-server-fs": "enforce", "mcp-server-mine": "enforce", "mcp-server-http": "enforce", "mcp-server-oauth": "enforce",
		"mcp-policy-render": "enforce"}
	if rs := AppArmorProfiles(backends, all, nil, false); len(rs) != 1 || rs[0].Status != OK || !strings.Contains(rs[0].Summary, "the 7 profiles") {
		t.Errorf("all loaded: %+v", rs)
	}
	if rs := AppArmorProfiles(backends, nil, fs.ErrPermission, false); len(rs) != 1 || rs[0].Status != Skip {
		t.Errorf("not root: %+v", rs)
	}
	if rs := AppArmorProfiles(backends, map[string]string{"other": "enforce"}, nil, false); len(rs) != 1 || rs[0].Status != Fail ||
		!strings.Contains(rs[0].Details[0], "install mcp-gateway-apparmor") || len(rs[0].Details) != 2 {
		t.Errorf("no package: %+v", rs)
	}
	// Privileged servers do not start then, unless allowed (#523).
	backends["zypp"] = &config.Backend{Name: "zypp", Privileged: true, Confinement: config.Confinement{AppArmor: "mcp-server-generic"}}
	if rs := AppArmorProfiles(backends, map[string]string{}, nil, false); !strings.HasSuffix(rs[0].Summary, "; the privileged servers zypp do not start") ||
		!strings.Contains(rs[0].Details[2], "supervisor.allow_unconfined_privileged: true starts them") {
		t.Errorf("privileged: %+v", rs)
	}
	if rs := AppArmorProfiles(backends, map[string]string{}, nil, true); strings.Contains(rs[0].Summary, "do not start") ||
		!strings.Contains(rs[0].Details[2], "zypp run as root in systemd's sandbox only") {
		t.Errorf("privileged, allowed: %+v", rs)
	}
	delete(backends, "zypp")
	some := map[string]string{}
	for k, v := range all {
		some[k] = v
	}
	delete(some, "mcp-server-mine")
	delete(some, "mcp-server-oauth")
	some["mcp-server-fs"] = "complain"
	rs := AppArmorProfiles(backends, some, nil, false)
	if len(rs) != 3 {
		t.Fatalf("%+v", rs)
	}
	if rs[0].Check != "AppArmor profile mcp-server-fs" || rs[0].Status != Warn || !strings.Contains(rs[0].Summary, "complain mode") {
		t.Errorf("complain: %+v", rs[0])
	}
	if rs[1].Check != "AppArmor profile mcp-server-mine" || rs[1].Status != Fail ||
		rs[1].Summary != "not loaded: server mine cannot start in it" || !strings.Contains(rs[1].Details[0], "a server's own profile") {
		t.Errorf("own profile: %+v", rs[1])
	}
	if rs[2].Check != "AppArmor profile mcp-server-oauth" || rs[2].Summary != "not loaded: the sign-in of web cannot start in it" ||
		!strings.Contains(rs[2].Details[0], "mcp-gateway-apparmor ships it") {
		t.Errorf("shipped profile: %+v", rs[2])
	}
}

// The rules that let a profile execute a path, at the depth of its own
// rules, not of its child profiles'.
func TestExecRules(t *testing.T) {
	text := `profile mcp-server-exec flags=(attach_disconnected) {
  include <abstractions/base>
  /usr/{lib,libexec}/mcp-servers/mcp-server-exec mrix,
  /etc/mcp-gateway/exec.d/** r,
  deny /usr/bin/su x,
  audit /usr/bin/foo Px -> foo, # a comment
  Cx /usr/sbin/bar -> bar,
  owner "/opt/my tool" ix,
  profile child {
    /usr/bin/** ix,
  }
}
`
	got := ExecRules(text, 1)
	want := []string{"/usr/{lib,libexec}/mcp-servers/mcp-server-exec", "/usr/bin/foo", "/usr/sbin/bar", "/opt/my tool"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
	if got := ExecRules(text, 0); got != nil {
		t.Errorf("depth 0: %q", got)
	}
}

func TestGlobRegexp(t *testing.T) {
	for _, c := range []struct {
		glob, path string
		match      bool
	}{
		{"/usr/bin/uname", "/usr/bin/uname", true},
		{"/usr/bin/uname", "/usr/bin/unamex", false},
		{"/usr/{lib,libexec}/x", "/usr/libexec/x", true},
		{"/usr/bin/*", "/usr/bin/id", true},
		{"/usr/bin/*", "/usr/bin/sub/id", false},
		{"/usr/**", "/usr/bin/sub/id", true},
		{"/usr/bin/[a-c]at", "/usr/bin/cat", true},
		{"/usr/bin/[^a-c]at", "/usr/bin/cat", false},
		{"@{HOME}/bin/x", "/home/u/bin/x", true},
		{"/usr/bin/a.b", "/usr/bin/axb", false},
	} {
		re, err := globRegexp(c.glob)
		if err != nil {
			t.Fatalf("%s: %v", c.glob, err)
		}
		if re.MatchString(c.path) != c.match {
			t.Errorf("%s ~ %s: want %v", c.glob, c.path, c.match)
		}
	}
	if _, err := globRegexp("/usr/{a,b"); err == nil {
		t.Error("unbalanced braces accepted")
	}
}

// The shipped examples each have a child profile in the shipped local
// additions; a command added without one warns, by the program or by
// the path it resolves to.
func TestExecProfiles(t *testing.T) {
	main, err := os.ReadFile(filepath.Join("..", "..", "apparmor", "mcp-server-exec"))
	if err != nil {
		t.Fatal(err)
	}
	local, err := os.ReadFile(filepath.Join("..", "..", "apparmor", "local", "mcp-server-exec"))
	if err != nil {
		t.Fatal(err)
	}
	rules := append(ExecRules(string(main), 1), ExecRules(string(local), 0)...)
	examples := []ExecProgram{
		{"system_info", "/usr/bin/uname", "/usr/bin/uname"}, {"os_release", "/usr/bin/cat", "/usr/bin/cat"},
		{"uptime", "/usr/bin/uptime", "/usr/bin/uptime"}, {"memory", "/usr/bin/free", "/usr/bin/free"},
		{"disks", "/usr/bin/df", "/usr/bin/df"}, {"packages", "/usr/bin/rpm", "/usr/bin/rpm"},
	}
	if r := ExecProfiles("exec", "mcp-server-exec", examples, rules, nil); r.Status != OK || r.Check != "exec profiles exec" {
		t.Errorf("examples: %+v", r)
	}
	more := append(slices.Clone(examples), ExecProgram{"who", "/usr/bin/id", "/usr/bin/id"},
		ExecProgram{"link", "/bin/uname", "/usr/bin/uname"}, ExecProgram{"linked", "/usr/local/bin/x", "/opt/x"})
	r := ExecProfiles("exec", "mcp-server-exec", more, rules, nil)
	if r.Status != Warn || !strings.HasPrefix(r.Summary, "2 of its 9 commands have no child profile in /etc/apparmor.d/local/mcp-server-exec") ||
		r.Details[0] != "who (/usr/bin/id)" || r.Details[1] != "linked (/usr/local/bin/x, /opt/x)" {
		t.Errorf("without: %+v", r)
	}
	if r := ExecProfiles("exec", "mcp-server-exec", nil, rules, nil); r.Status != OK {
		t.Errorf("no commands: %+v", r)
	}
	if r := ExecProfiles("exec", "mcp-server-exec", examples, nil, errors.New("permission denied")); r.Status != Skip {
		t.Errorf("unreadable: %+v", r)
	}
}

func TestAppArmorDenials(t *testing.T) {
	now := time.Now()
	ds := []profile.AppArmorDenial{
		{Time: now, Profile: "mcp-server-exec//uname", Operation: "open", Name: "/etc/hostname", Denied: "r", Complain: true},
		{Time: now, Profile: "mcp-server-fs", Operation: "open", Name: "/etc/shadow", Denied: "r"},
		{Time: now, Profile: "mcp-server-fs", Operation: "open", Name: "/etc/shadow", Denied: "r", Complain: true},
		{Time: now, Profile: "/usr/sbin/cupsd", Operation: "open", Name: "/x", Denied: "r"},
	}
	rs := AppArmorDenials(ds, "boot")
	if len(rs) != 2 {
		t.Fatalf("%+v", rs)
	}
	if rs[0].Check != "AppArmor mcp-server-exec" || rs[0].Status != Warn || !strings.Contains(rs[0].Summary, "complain mode") {
		t.Errorf("complain: %+v", rs[0])
	}
	if rs[1].Check != "AppArmor mcp-server-fs" || rs[1].Status != Fail || rs[1].Summary != "2 denials (2 distinct) since boot" {
		t.Errorf("denied: %+v", rs[1])
	}
	if rs := AppArmorDenials(ds[3:], "boot"); len(rs) != 1 || rs[0].Status != OK || rs[0].Check != "AppArmor" {
		t.Errorf("others' only: %+v", rs)
	}
}
