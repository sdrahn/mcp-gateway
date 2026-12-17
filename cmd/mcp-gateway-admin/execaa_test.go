package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sdrahn/mcp-gateway/internal/doctor"
)

// shippedExecRules are the exec rules of the shipped profile and its
// local additions.
func shippedExecRules(t *testing.T) []doctor.ExecRule {
	t.Helper()
	var rules []doctor.ExecRule
	for _, f := range []struct {
		path  string
		depth int
	}{{"mcp-server-exec", 1}, {filepath.Join("local", "mcp-server-exec"), 0}} {
		b, err := os.ReadFile(filepath.Join("..", "..", "apparmor", f.path))
		if err != nil {
			t.Fatal(err)
		}
		rules = append(rules, doctor.ExecRules(string(b), f.depth)...)
	}
	return rules
}

// The shipped examples have their rules: nothing to generate.
func TestPlanExecShipped(t *testing.T) {
	cmds := execCommandsOf("exec", []string{filepath.Join("..", "..", "packaging", "exec-server", "examples.yaml")})
	if len(cmds) < 7 {
		t.Fatalf("%d commands", len(cmds))
	}
	plan, notes := planExec("mcp-server-exec", cmds, shippedExecRules(t), nil, nil, nil)
	if len(plan) != 0 || len(notes) != len(cmds) {
		t.Fatalf("plan %+v, notes %q", plan, notes)
	}
	// Each is named, with the child profile it runs in (#565).
	for _, n := range notes {
		if !strings.Contains(n, "outside the generated block, which this leaves alone; if the command is refused, widen the profile mcp-server-exec//") {
			t.Errorf("note %q", n)
		}
	}
}

// A shell's ${VAR} is no placeholder; exec's {name} is (#565).
func TestFillPlaceholders(t *testing.T) {
	script := `rpm -q --whatprovides "${PROVIDEVERSION}" {package}`
	out, missing := fillPlaceholders([]string{"/usr/bin/sh", "-c", script}, map[string]string{"package": "mcp-gateway"})
	if missing != "" || out[2] != `rpm -q --whatprovides "${PROVIDEVERSION}" mcp-gateway` {
		t.Errorf("%q, missing %q", out, missing)
	}
	if _, missing := fillPlaceholders([]string{"/usr/bin/rpm", "-q", "{package}", "{other}"}, nil); missing != "package" {
		t.Errorf("missing %q", missing)
	}
}

// Commands of one's own, as on the SP7 test system: two shell scripts
// share sh's child profile; env's program is run; a program with a rule
// of its own keeps it; a rule in the old form outside is named.
func TestPlanExecOwnCommands(t *testing.T) {
	cmds := []execCommandDef{
		{"exec", "pressure_stall", []string{"/usr/bin/sh", "-c", "cat /proc/pressure/cpu"}, true, ""},
		{"exec", "reboot_status", []string{"/usr/bin/sh", "-c", "test -e /run/reboot-needed"}, true, ""},
		{"exec", "time_status", []string{"/usr/bin/timedatectl", "status"}, true, ""},
		{"exec", "env_uptime", []string{"/usr/bin/env", "LC_ALL=C", "/usr/bin/uptime"}, true, ""},
		{"exec", "release", []string{"/usr/bin/head", "-n1", "/etc/os-release"}, true, ""},
		{"exec", "old", []string{"/usr/bin/id"}, true, ""},
		{"exec", "spaced", []string{"/usr/bin/wc", "/srv/my file"}, true, ""},
	}
	rules := append(shippedExecRules(t), doctor.ExecRule{Path: "/usr/bin/id", Perms: "Cx", Target: "id"})
	learnt := map[string][]string{"exec/pressure_stall": {"  /proc/pressure/cpu r,", "  /usr/bin/cat ix,"}}
	plan, notes := planExec("mcp-server-exec", cmds, rules, []string{"uname", "cat-os-release"}, learnt, nil)
	if !slices.ContainsFunc(notes, func(n string) bool {
		return strings.Contains(n, `exec/old (/usr/bin/id): its rule "/usr/bin/id Cx -> id," outside the generated block fails under no_new_privs`)
	}) {
		t.Errorf("notes %q", notes)
	}
	if len(plan) != 5 {
		t.Fatalf("plan %+v", plan)
	}
	block := execBlock("mcp-server-exec", plan)
	for _, want := range []string{
		"\n# /usr/bin/sh, for exec/pressure_stall, exec/reboot_status\n",
		// reboot_status was not learnt: the note says how.
		"# note: exec/reboot_status runs sh: what its script reads and runs is not in its argv; -learn runs it and adds that\n",
		// cat has the shipped stacked rule: the server's side gets no
		// second exec mode for it, the child's runs it.
		"# note: exec/pressure_stall, exec/reboot_status runs /usr/bin/cat, which has a rule of its own in mcp-server-exec",
		"  /proc/pressure/cpu r,\n  /usr/bin/sh mr,\n  /usr/bin/sh Pix -> &mcp-server-exec//sh,\n  profile sh flags=(attach_disconnected) {\n    include <abstractions/base>\n    include <abstractions/nameservice>\n    /proc/pressure/cpu r,\n    /usr/bin/cat ix,\n    /usr/bin/sh mr,\n  }\n",
		"  /usr/bin/timedatectl Pix -> &mcp-server-exec//timedatectl,\n",
		// env runs uptime, which has a rule of its own.
		"  /usr/bin/env mr,\n  /usr/bin/uptime mr,\n  /usr/bin/env Pix -> &mcp-server-exec//env,\n  profile env flags=(attach_disconnected) {\n    include <abstractions/base>\n    include <abstractions/nameservice>\n    /usr/bin/env mr,\n    /usr/bin/uptime mrix,\n  }\n",
		// A fixed path argument is read.
		"  /etc/os-release r,\n  /usr/bin/head mr,\n  /usr/bin/head Pix -> &mcp-server-exec//head,\n",
		"  \"/srv/my file\" r,\n  /usr/bin/wc mr,\n",
	} {
		if !strings.Contains(block, want) {
			t.Errorf("block lacks %q:\n%s", want, block)
		}
	}
	if strings.Contains(block, "\n  /usr/bin/cat ix,\n  /usr/bin/sh mr,") {
		t.Errorf("the server's side runs cat a second way:\n%s", block)
	}
}

// A command's working directory (dir) is read: rpm opens it. A command
// left to an existing rule is told the line to add there (#565).
func TestPlanExecDir(t *testing.T) {
	cmds := []execCommandDef{
		{Server: "exec", Name: "deps", Argv: []string{"/usr/bin/rpm", "-Va", "--nofiles"}, ReadOnly: true, Dir: "/usr"},
		{Server: "exec", Name: "list", Argv: []string{"/usr/bin/ls"}, ReadOnly: true, Dir: "/srv/my data/"},
		{Server: "exec", Name: "root", Argv: []string{"/usr/bin/id"}, ReadOnly: true, Dir: "/"},
	}
	plan, notes := planExec("mcp-server-exec", cmds, shippedExecRules(t), nil, nil, nil)
	if len(notes) != 1 || !strings.Contains(notes[0], `exec/deps (/usr/bin/rpm): runs under the rule`) ||
		!strings.Contains(notes[0], `(it runs in /usr: "/usr/ r," there and beside the rule)`) {
		t.Errorf("notes %q", notes)
	}
	block := execBlock("mcp-server-exec", plan)
	for _, want := range []string{
		"  \"/srv/my data/\" r,\n  /usr/bin/ls mr,\n  /usr/bin/ls Pix",
		"    \"/srv/my data/\" r,\n    /usr/bin/ls mr,\n  }",
		"  /usr/bin/id mr,\n  /usr/bin/id Pix",
	} {
		if !strings.Contains(block, want) {
			t.Errorf("block lacks %q:\n%s", want, block)
		}
	}
	if strings.Contains(block, "  / r,") {
		t.Errorf("the default / got a rule:\n%s", block)
	}
}

// A child's name is not one the file has already.
func TestPlanExecChildNames(t *testing.T) {
	cmds := []execCommandDef{{"exec", "a", []string{"/opt/x/uname"}, true, ""}, {"exec", "b", []string{"/opt/y/uname"}, true, ""}}
	plan, _ := planExec("mcp-server-exec", cmds, nil, []string{"uname"}, nil, nil)
	if len(plan) != 2 || plan[0].Child != "uname-2" || plan[1].Child != "uname-3" {
		t.Errorf("%+v", plan)
	}
}

func TestSplitExecBlock(t *testing.T) {
	text := "# mine\n  /usr/bin/x mr,\n" + execBlockBegin + "\nold\n" + execBlockEnd + "\n# after\n"
	outside, block, at := splitExecBlock(text)
	if outside != "# mine\n  /usr/bin/x mr,\n# after\n" || block != "old" || at != len("# mine\n  /usr/bin/x mr,\n") {
		t.Errorf("%q %q %d", outside, block, at)
	}
	if o, b, at := splitExecBlock("plain\n"); o != "plain\n" || b != "" || at != -1 {
		t.Errorf("%q %q %d", o, b, at)
	}
}

// -write puts the block in the local file, keeps the rest, writes
// nothing the second time, and restores the file when the profile does
// not compile.
func TestExecAAWrite(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "local"), 0o755); err != nil {
		t.Fatal(err)
	}
	main, err := os.ReadFile(filepath.Join("..", "..", "apparmor", "mcp-server-exec"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "mcp-server-exec"), main, 0o644); err != nil {
		t.Fatal(err)
	}
	local := filepath.Join(dir, "local", "mcp-server-exec")
	mine := "# my own\n  /usr/bin/uname mr,\n  /usr/bin/uname Pix -> &mcp-server-exec//uname,\n  profile uname {\n  }\n"
	if err := os.WriteFile(local, []byte(mine), 0o640); err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	loads := 0
	c := &execAACmd{aaDir: dir, write: true, stdout: &out, stderr: &errs,
		load: func(context.Context, string) error { loads++; return nil }}
	cmds := []execCommandDef{{"exec", "system_info", []string{"/usr/bin/uname", "-a"}, true, ""},
		{"exec", "time_status", []string{"/usr/bin/timedatectl"}, true, ""}}
	if c.profile("mcp-server-exec", cmds) != 0 || loads != 1 {
		t.Fatalf("%s %s", out.String(), errs.String())
	}
	b, _ := os.ReadFile(local)
	if !strings.HasPrefix(string(b), mine+"\n"+execBlockBegin) || !strings.Contains(string(b), "/usr/bin/timedatectl Pix -> &mcp-server-exec//timedatectl,") ||
		strings.Contains(string(b), "profile uname-2") {
		t.Errorf("written:\n%s", b)
	}
	if fi, _ := os.Stat(local); fi.Mode().Perm() != 0o640 {
		t.Errorf("mode %v", fi.Mode())
	}
	out.Reset()
	if c.profile("mcp-server-exec", cmds) != 0 || loads != 1 || !strings.Contains(out.String(), "is up to date") {
		t.Errorf("again: %d loads, %s", loads, out.String())
	}
	// A new command, and a profile that does not compile: as it was.
	c.load = func(context.Context, string) error { return errors.New("syntax error") }
	cmds = append(cmds, execCommandDef{"exec", "who", []string{"/usr/bin/id"}, true, ""})
	errs.Reset()
	if c.profile("mcp-server-exec", cmds) != 1 || !strings.Contains(errs.String(), "as it was") {
		t.Errorf("%s", errs.String())
	}
	if after, _ := os.ReadFile(local); !bytes.Equal(after, b) {
		t.Errorf("not restored:\n%s", after)
	}
	// Without -write: the block is printed, nothing written.
	c.write, c.load = false, nil
	out.Reset()
	if c.profile("mcp-server-exec", cmds) != 0 || !strings.Contains(out.String(), "/usr/bin/id Pix -> &mcp-server-exec//id,") {
		t.Errorf("%s", out.String())
	}
	if after, _ := os.ReadFile(local); !bytes.Equal(after, b) {
		t.Errorf("written without -write")
	}
}

// The generated block compiles beside the shipped rules, where
// apparmor_parser is installed.
func TestExecBlockCompiles(t *testing.T) {
	parser, err := exec.LookPath("apparmor_parser")
	if err != nil {
		t.Skip("no apparmor_parser")
	}
	if _, err := os.Stat("/etc/apparmor.d/tunables/global"); err != nil {
		t.Skip("no /etc/apparmor.d/tunables")
	}
	dir := t.TempDir()
	for _, sub := range []string{"local", "abstractions"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	copyFile := func(from, to string) {
		b, err := os.ReadFile(from)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(to, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	repo := filepath.Join("..", "..", "apparmor")
	copyFile(filepath.Join(repo, "mcp-server-exec"), filepath.Join(dir, "mcp-server-exec"))
	abs, _ := filepath.Glob(filepath.Join(repo, "abstractions", "*"))
	for _, a := range abs {
		copyFile(a, filepath.Join(dir, "abstractions", filepath.Base(a)))
	}
	shipped, err := os.ReadFile(filepath.Join(repo, "local", "mcp-server-exec"))
	if err != nil {
		t.Fatal(err)
	}
	cmds := []execCommandDef{
		{"exec", "pressure_stall", []string{"/usr/bin/sh", "-c", "cat /proc/pressure/cpu"}, true, ""},
		{"exec", "env_uptime", []string{"/usr/bin/env", "/usr/bin/uptime"}, true, ""},
		{"exec", "release", []string{"/usr/bin/head", "/etc/os-release"}, true, ""},
		{"exec", "listing", []string{"/usr/bin/ls"}, true, "/srv/my data"},
	}
	learnt := map[string][]string{"exec/pressure_stall": {"  /proc/pressure/cpu r,", "  /usr/bin/cat ix,"}}
	plan, _ := planExec("mcp-server-exec", cmds, shippedExecRules(t), nil, learnt, nil)
	text := string(shipped) + "\n" + execBlock("mcp-server-exec", plan)
	if err := os.WriteFile(filepath.Join(dir, "local", "mcp-server-exec"), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(parser, "-Q", "-K", "-T", "-I", dir, "-I", "/etc/apparmor.d", filepath.Join(dir, "mcp-server-exec")).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s\n%s", err, out, text)
	}
}
