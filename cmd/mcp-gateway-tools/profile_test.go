package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sdrahn/mcp-gateway/internal/config"
	"github.com/sdrahn/mcp-gateway/internal/landlock"
	"github.com/sdrahn/mcp-gateway/internal/profile"
)

func TestProfileDefinition(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	if err := os.Mkdir(src, 0o755); err != nil {
		t.Fatal(err)
	}
	def := "name: fwprof\ncommand: [\"/usr/libexec/mcpgw-fwprof\", \"--x\"]\nrun_as: mcp-sysmgmt\nenv: {A: b}\n"
	if err := os.WriteFile(filepath.Join(src, "fwprof.yaml"), []byte(def), 0o644); err != nil {
		t.Fatal(err)
	}
	backends, err := config.LoadBackends(src)
	if err != nil {
		t.Fatal(err)
	}
	d := profile.NewDomain("fwprof", backends["fwprof"].SELinuxType, config.DefaultSELinuxType, "/usr/libexec/mcpgw-fwprof")
	out, err := definition(backends["fwprof"], d, []string{"network: it connects to http_port_t ports"},
		&landlock.Rules{Read: []string{"/srv/data"}, Write: []string{"/var/lib/fwprof"}})
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "dst")
	if err := os.Mkdir(dst, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dst, "fwprof.yaml"), out, 0o644); err != nil {
		t.Fatal(err)
	}
	again, err := config.LoadBackends(dst)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	b := again["fwprof"]
	if b.SELinuxType != "mcpsrv_fwprof_t" || !b.Network || b.RunAs != "mcp-sysmgmt" || b.Env["A"] != "b" || len(b.Command) != 2 {
		t.Errorf("definition %+v\n%s", b, out)
	}
	if l := b.Landlock; l == nil || !slices.Equal(l.Read, []string{"/srv/data"}) || !slices.Equal(l.Write, []string{"/var/lib/fwprof"}) ||
		l.TCPConnect != nil || l.TCPBind != nil {
		t.Errorf("landlock %+v (TCP must stay unset)\n%s", b.Landlock, out)
	}
	if !strings.HasPrefix(string(out), "# Draft by mcp-gateway-admin profile") {
		t.Errorf("no header:\n%s", out)
	}
	// The draft names the domain as confinement.selinux, never the
	// deprecated selinux_type, so that it loads without a warning.
	if strings.Contains(string(out), "\nselinux_type:") || !strings.Contains(string(out), "confinement:\n    selinux: mcpsrv_fwprof_t") ||
		len(b.Warnings) != 0 {
		t.Errorf("confinement in the draft (warnings %v):\n%s", b.Warnings, out)
	}
}

func TestProfileUsage(t *testing.T) {
	for _, c := range []struct {
		args []string
		code int
	}{
		{nil, 2},
		{[]string{"--server", "x"}, 2}, // neither --out nor --verify
		{[]string{"--out", "d"}, 2},    // no server
		{[]string{"-h"}, 0},
	} {
		var out, errOut bytes.Buffer
		if got := runProfile(c.args, &out, &errOut); got != c.code {
			t.Errorf("%v: exit %d, want %d\n%s", c.args, got, c.code, errOut.String())
		}
	}
}

// The AppArmor draft names the profile and keeps the SELinux domain; a
// drafted inet rule turns the network on.
func TestProfileDefinitionAppArmor(t *testing.T) {
	dir := t.TempDir()
	def := "name: mine\ncommand: [\"/opt/mine/bin/mine\"]\nconfinement: {selinux: mcpsrv_mine_t}\n"
	if err := os.WriteFile(filepath.Join(dir, "mine.yaml"), []byte(def), 0o644); err != nil {
		t.Fatal(err)
	}
	backends, err := config.LoadBackends(dir)
	if err != nil {
		t.Fatal(err)
	}
	b := backends["mine"]
	p := profile.NewAAProfile("mine", b.Confinement.AppArmor, b.Command[0], config.DefaultAppArmorProfile, config.HTTPAppArmorProfile)
	out, err := definitionAA(b, p, profile.AADraft{Rules: []string{"  network inet stream,"}}, &landlock.Rules{Read: []string{"/srv"}})
	if err != nil {
		t.Fatal(err)
	}
	back := filepath.Join(dir, "back")
	if err := os.Mkdir(back, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(back, "mine.yaml"), out, 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := config.LoadBackends(back)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	g := got["mine"]
	if g.Confinement.AppArmor != "mcp-server-mine" || g.Confinement.SELinux != "mcpsrv_mine_t" || !g.Network ||
		g.Landlock == nil || !slices.Equal(g.Landlock.Read, []string{"/srv"}) {
		t.Errorf("%+v\n%s", g, out)
	}

	rep := &profile.AAReport{Server: "mine", Profile: p, Files: []string{p.DraftFile(), "mine.yaml"},
		Draft: profile.AADraft{Rules: []string{"  network inet stream,"}}}
	var buf bytes.Buffer
	if err := rep.Write(&buf); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"Server mine (-): AppArmor mcp-server-mine, new profile, complain mode (profiling, in mcp-server-prof-mine)",
		"Drafted rules (1)", "install -m 0644 mcp-server-mine /etc/apparmor.d/", "mcp-gateway-admin profile --server mine --verify"} {
		if !strings.Contains(buf.String(), w) {
			t.Errorf("report lacks %q:\n%s", w, buf.String())
		}
	}
}
