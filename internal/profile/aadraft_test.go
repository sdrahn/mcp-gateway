package profile

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestNewAAProfile(t *testing.T) {
	if p := NewAAProfile("mine", "mcp-server-generic", "/opt/mine", "mcp-server-generic", "mcp-server-http"); !p.New ||
		p.Name != "mcp-server-mine" || p.TempName() != "mcp-server-prof-mine" || p.Commands || p.DraftFile() != "mcp-server-mine" {
		t.Errorf("new: %+v", p)
	}
	if p := NewAAProfile("exec", "mcp-server-exec", "/usr/libexec/mcp-servers/mcp-server-exec", "mcp-server-generic"); p.New ||
		p.Name != "mcp-server-exec" || !p.Commands || p.DraftFile() != "local-mcp-server-exec" {
		t.Errorf("existing: %+v", p)
	}
}

// The temporary profile is the shipped profile's rules, renamed and in
// complain mode; a new server's is the base.
func TestProfilingProfile(t *testing.T) {
	text, err := os.ReadFile(filepath.Join("..", "..", "apparmor", "mcp-server-exec"))
	if err != nil {
		t.Fatal(err)
	}
	body, ok := ProfileBody(string(text), "mcp-server-exec")
	if !ok || !slices.Contains(body, "  include if exists <local/mcp-server-exec>") {
		t.Fatalf("body %q", body)
	}
	p := NewAAProfile("exec", "mcp-server-exec", "/usr/libexec/mcp-servers/mcp-server-exec", "mcp-server-generic")
	prof := p.ProfilingProfile(body)
	if !strings.Contains(prof, "profile mcp-server-prof-exec flags=(complain,attach_disconnected,mediate_deleted) {\n") ||
		!strings.Contains(prof, "include if exists <local/mcp-server-exec>") || strings.Contains(prof, "profile mcp-server-exec ") {
		t.Errorf("%s", prof)
	}
	if _, ok := ProfileBody(string(text), "other"); ok {
		t.Error("found a profile that is not there")
	}
	n := NewAAProfile("mine", "", "/opt/mine")
	if prof := n.ProfilingProfile(nil); !strings.Contains(prof, "include <abstractions/mcp-server>") || !strings.Contains(prof, "/opt/mine mrix,") {
		t.Errorf("new: %s", prof)
	}
}

func aa(profile, line string) AppArmorDenial {
	ds := ParseAppArmor([]byte(`type=AVC msg=audit(1765530000.100:10): apparmor="ALLOWED" `+strings.ReplaceAll(line, "PROFILE", profile)), time.Time{})
	if len(ds) != 1 {
		panic(line)
	}
	return ds[0]
}

// A new server's records become its rules: files merged by path, /proc
// by @{pid}, capabilities, network, D-Bus; an unknown kind is a hint.
func TestDraftNew(t *testing.T) {
	p := NewAAProfile("mine", "", "/opt/mine/bin/mine")
	tp := p.TempName()
	recs := []AppArmorDenial{
		aa(tp, `operation="open" class="file" profile="PROFILE" name="/var/lib/mine/db" pid=1 comm="mine" requested_mask="r" denied_mask="r" fsuid=61234 ouid=61234`),
		aa(tp, `operation="open" class="file" profile="PROFILE" name="/var/lib/mine/db" pid=1 comm="mine" requested_mask="wc" denied_mask="wc" fsuid=61234 ouid=61234`),
		aa(tp, `operation="open" class="file" profile="PROFILE" name="/proc/812/mounts" pid=1 comm="mine" requested_mask="r" denied_mask="r" fsuid=0 ouid=0`),
		aa(tp, `operation="exec" class="file" profile="PROFILE" name="/usr/bin/git" pid=1 comm="mine" requested_mask="x" denied_mask="x" fsuid=0 ouid=0`),
		aa(tp+"//null-/usr/bin/git", `operation="open" class="file" profile="PROFILE" name="/etc/gitconfig" pid=2 comm="git" requested_mask="r" denied_mask="r" fsuid=0 ouid=1`),
		aa(tp, `operation="capable" class="cap" profile="PROFILE" pid=1 comm="mine" capability=19 capname="sys_ptrace"`),
		aa(tp, `operation="create" class="net" profile="PROFILE" pid=1 comm="mine" family="inet" sock_type="stream" protocol=6 requested_mask="create" denied_mask="create"`),
		aa(tp, `operation="mount" class="mount" info="failed flags match" profile="PROFILE" name="/mnt/" pid=1 comm="mine" fstype="tmpfs" srcname="tmpfs" flags="rw"`),
		aa("mcp-server-fs", `operation="open" class="file" profile="PROFILE" name="/elsewhere" pid=1 comm="x" requested_mask="r" denied_mask="r" fsuid=0 ouid=0`),
	}
	d := p.Draft(recs)
	want := []string{
		"  /etc/gitconfig r,",
		"  /usr/bin/git ix,",
		"  @{PROC}/@{pid}/mounts r,",
		"  owner /var/lib/mine/db rw,",
		"  capability sys_ptrace,",
		"  network inet stream,",
	}
	if !slices.Equal(d.Rules, want) {
		t.Errorf("rules\n%s\nwant\n%s", strings.Join(d.Rules, "\n"), strings.Join(want, "\n"))
	}
	if len(d.Hints) != 1 || !strings.HasPrefix(d.Hints[0], "not drafted: mcp-server-prof-mine mount mount") {
		t.Errorf("hints %q", d.Hints)
	}
	prof := p.Profile(d)
	for _, w := range []string{"profile mcp-server-mine flags=(attach_disconnected,mediate_deleted) {", "  /opt/mine/bin/mine mrix,",
		"  network inet stream,", "  include if exists <local/mcp-server-mine>\n}\n"} {
		if !strings.Contains(prof, w) {
			t.Errorf("profile lacks %q:\n%s", w, prof)
		}
	}
	uses := AppArmorUses(recs)
	if uses["/var/lib/mine/db"] != UseRead|UseWrite || uses["/usr/bin/git"]&UseExec == 0 {
		t.Errorf("uses %v", uses)
	}
}

// exec's command without a child profile gets one; what it did is its.
func TestDraftCommands(t *testing.T) {
	p := NewAAProfile("exec", "mcp-server-exec", "/usr/libexec/mcp-servers/mcp-server-exec", "mcp-server-generic")
	tp := p.TempName()
	recs := []AppArmorDenial{
		aa(tp, `operation="exec" class="file" info="no new name" profile="PROFILE" name="/usr/bin/id" pid=1 comm="mcp-server-exec" requested_mask="x" denied_mask="x" fsuid=1000 ouid=0`),
		aa(tp+"//null-/usr/bin/id", `operation="open" class="file" profile="PROFILE" name="/etc/group" pid=2 comm="id" requested_mask="r" denied_mask="r" fsuid=1000 ouid=0`),
		aa(tp, `operation="open" class="file" profile="PROFILE" name="/var/lib/x" pid=1 comm="mcp-server-exec" requested_mask="r" denied_mask="r" fsuid=1000 ouid=0`),
	}
	d := p.Draft(recs)
	if !slices.Equal(d.Rules, []string{"  /var/lib/x r,"}) || len(d.Children) != 1 {
		t.Fatalf("%+v", d)
	}
	if c := d.Children[0]; c.Name != "id" || c.Program != "/usr/bin/id" || !slices.Equal(c.Rules, []string{"  /etc/group r,", "  /usr/bin/id mr,"}) {
		t.Errorf("child %+v", c)
	}
	local := p.Profile(d)
	for _, w := range []string{"/etc/apparmor.d/local/mcp-server-exec", "\n/var/lib/x r,\n", "\n/etc/group r,\n/usr/bin/id mr,\n/usr/bin/id Pix -> &mcp-server-exec//id,\nprofile id flags=(attach_disconnected) {\n  include <abstractions/base>\n  include <abstractions/nameservice>\n  /etc/group r,\n  /usr/bin/id mr,\n}\n"} {
		if !strings.Contains(local, w) {
			t.Errorf("local additions lack %q:\n%s", w, local)
		}
	}
}

func TestFilePerms(t *testing.T) {
	for in, want := range map[string]string{"r": "r", "wc": "w", "::rw": "rw", "ra": "ra", "wa": "w", "x": "ix", "rmx": "mrix", "k": "k", "d": "w"} {
		if got := filePerms(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

// The drafts and the temporary profile compile (apparmor_parser, where
// installed), against the shipped abstractions.
func TestAADraftsCompile(t *testing.T) {
	parser, err := exec.LookPath("apparmor_parser")
	if err != nil {
		if parser, err = exec.LookPath("/usr/sbin/apparmor_parser"); err != nil {
			t.Skip("no apparmor_parser")
		}
	}
	shipped := filepath.Join("..", "..", "apparmor")
	text, err := os.ReadFile(filepath.Join(shipped, "mcp-server-exec"))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := ProfileBody(string(text), "mcp-server-exec")
	execP := NewAAProfile("exec", "mcp-server-exec", "/usr/libexec/mcp-servers/mcp-server-exec", "mcp-server-generic")
	newP := NewAAProfile("mine", "", "/opt/mine/bin/mine")
	tp := newP.TempName()
	draft := newP.Draft([]AppArmorDenial{
		aa(tp, `operation="open" class="file" profile="PROFILE" name="/var/lib/mine/my db" pid=1 comm="mine" requested_mask="wc" denied_mask="wc" fsuid=61234 ouid=61234`),
		aa(tp, `operation="capable" class="cap" profile="PROFILE" pid=1 comm="mine" capability=19 capname="sys_ptrace"`),
		aa(tp, `operation="create" class="net" profile="PROFILE" pid=1 comm="mine" family="inet" sock_type="stream" protocol=6 requested_mask="create" denied_mask="create"`),
		aa(tp, `operation="ptrace" class="ptrace" profile="PROFILE" pid=1 comm="mine" requested_mask="read" denied_mask="read" peer="unconfined"`),
	})
	dir := t.TempDir()
	// exec's additions, as local/mcp-server-exec, inside the shipped profile.
	et := execP.TempName()
	local := execP.Profile(execP.Draft([]AppArmorDenial{
		aa(et, `operation="exec" class="file" profile="PROFILE" name="/usr/bin/id" pid=1 comm="mcp-server-exec" requested_mask="x" denied_mask="x" fsuid=1000 ouid=0`),
		aa(et+"//null-/usr/bin/id", `operation="open" class="file" profile="PROFILE" name="/etc/group" pid=2 comm="id" requested_mask="r" denied_mask="r" fsuid=1000 ouid=0`),
	}))
	inc := filepath.Join(dir, "inc")
	if err := os.MkdirAll(filepath.Join(inc, "local"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(inc, "local", "mcp-server-exec"), []byte(local), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(parser, "--quiet", "--skip-kernel-load", "--skip-cache", "--skip-read-cache", "-I", inc, "-I", shipped, "-I", "/etc/apparmor.d",
		filepath.Join(shipped, "mcp-server-exec"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("exec with the drafted additions does not compile: %v\n%s\n%s", err, out, local)
	}
	for name, content := range map[string]string{
		"temp-exec": execP.ProfilingProfile(body),
		"temp-new":  newP.ProfilingProfile(nil),
		"draft-new": newP.Profile(draft),
	} {
		f := filepath.Join(dir, name)
		if err := os.WriteFile(f, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(parser, "--quiet", "--skip-kernel-load", "--skip-cache", "--skip-read-cache", "-I", shipped, "-I", "/etc/apparmor.d", f)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s does not compile: %v\n%s\n%s", name, err, out, content)
		}
	}
}

// What a command did in its learning profile, a shell script's
// children included, is its rules.
func TestLearnRules(t *testing.T) {
	const top = "mcp-exec-learn-1"
	recs := []AppArmorDenial{
		aa(top, `operation="open" class="file" profile="PROFILE" name="/proc/pressure/cpu" pid=1 comm="sh" requested_mask="r" denied_mask="r" fsuid=65534 ouid=0`),
		aa(top, `operation="exec" class="file" profile="PROFILE" name="/usr/bin/cat" pid=1 comm="sh" requested_mask="x" denied_mask="x" fsuid=65534 ouid=0`),
		aa(top+"//null-/usr/bin/cat", `operation="open" class="file" profile="PROFILE" name="/proc/pressure/memory" pid=2 comm="cat" requested_mask="r" denied_mask="r" fsuid=65534 ouid=0`),
		aa("other", `operation="open" class="file" profile="PROFILE" name="/etc/shadow" pid=3 comm="x" requested_mask="r" denied_mask="r" fsuid=0 ouid=0`),
	}
	rules, hints := LearnRules(recs, top)
	want := []string{"  /proc/pressure/cpu r,", "  /proc/pressure/memory r,", "  /usr/bin/cat ix,"}
	if !slices.Equal(rules, want) || len(hints) != 0 {
		t.Errorf("rules %q, hints %q", rules, hints)
	}
}
