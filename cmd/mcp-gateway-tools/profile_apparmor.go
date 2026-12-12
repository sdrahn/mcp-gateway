package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/sdrahn/mcp-gateway/internal/config"
	"github.com/sdrahn/mcp-gateway/internal/landlock"
	"github.com/sdrahn/mcp-gateway/internal/lsm"
	"github.com/sdrahn/mcp-gateway/internal/profile"
	"github.com/sdrahn/mcp-gateway/internal/supervisor"
)

// aaDir is where the host's AppArmor profiles are.
const aaDir = "/etc/apparmor.d"

type aaOptions struct {
	out     string
	callAll bool
	verify  bool
}

// profileAppArmor is "mcp-gateway-admin profile" on a host with AppArmor
// (D26, #524): the server runs in a temporary profile in complain mode, a
// copy of its own or the shipped abstractions, and what complain mode
// logged becomes the draft. --verify runs it in its own profile,
// enforcing, and fails on a denial.
func profileAppArmor(ctx, cleanup context.Context, gw *config.Gateway, orig *config.Backend, given map[string][]map[string]any,
	opt aaOptions, stdout, stderr io.Writer) int {
	loaded, err := lsm.AppArmorProfiles()
	if err != nil {
		say(stderr, "reading the loaded AppArmor profiles:", err)
		return 1
	}
	if !supervisor.AppArmorReady(loaded) {
		say(stderr, "the gateway's AppArmor profiles are not loaded: install mcp-gateway-apparmor")
		return 1
	}
	b := *orig
	p := profile.NewAAProfile(b.Name, b.Confinement.AppArmor, b.Command[0], config.DefaultAppArmorProfile, config.HTTPAppArmorProfile)
	watch := b.Confinement.AppArmor
	if opt.verify {
		if mode := loaded[watch]; mode != "enforce" {
			sayf(stderr, "%s's profile %s is not loaded and enforcing (%s): there is nothing to verify", b.Name, watch, orDash(mode))
			return 1
		}
	} else {
		if err := os.MkdirAll(opt.out, 0o755); err != nil {
			say(stderr, err)
			return 1
		}
		var body []string
		if !p.New {
			text, err := os.ReadFile(filepath.Join(aaDir, p.Name))
			if err != nil {
				sayf(stderr, "%s's profile %s: %v", b.Name, p.Name, err)
				return 1
			}
			var ok bool
			if body, ok = profile.ProfileBody(string(text), p.Name); !ok {
				sayf(stderr, "%s/%s: no profile %s in it to copy", aaDir, p.Name, p.Name)
				return 1
			}
		}
		tmp, err := os.MkdirTemp("", "mcpprof-")
		if err != nil {
			say(stderr, err)
			return 1
		}
		defer func() { _ = os.RemoveAll(tmp) }()
		file := filepath.Join(tmp, p.TempName())
		if err := os.WriteFile(file, []byte(p.ProfilingProfile(body)), 0o644); err != nil {
			say(stderr, err)
			return 1
		}
		if err := profile.LoadAAProfile(ctx, file); err != nil {
			say(stderr, err)
			return 1
		}
		defer func() {
			if err := profile.UnloadAAProfile(cleanup, file); err != nil {
				say(stderr, err)
			}
		}()
		// Without its landlock, the server reaches what it needs: the
		// run drafts the trees (Landlock refuses without a record).
		b.Landlock = nil
		b.Confinement.AppArmor = p.TempName()
		watch = p.TempName()
	}

	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	launcher, err := supervisor.NewLauncher(log, gw.Supervisor)
	if err != nil {
		say(stderr, err)
		return 1
	}
	rep := &profile.AAReport{Server: b.Name, Profile: p, Verify: opt.verify}
	since := time.Now()
	failed := false
	sampler := profile.NewSampler()
	inner := &profile.Report{}
	if err := exercise(ctx, launcher, &b, given, opt.callAll, inner, sampler); err != nil {
		sayf(stderr, "%s: %v", b.Name, err)
		failed = true
	}
	rep.Program, rep.Calls, rep.Unknown = inner.Program, inner.Calls, inner.Unknown
	for _, o := range rep.Calls {
		if o.Err != "" {
			failed = true
		}
	}
	rep.SessionFailed = failed
	// Audit records arrive asynchronously.
	time.Sleep(2 * time.Second)
	raw, err := profile.ReadAudit(cleanup)
	if err != nil {
		say(stderr, "reading the audit records:", err)
		return 1
	}
	var refused []profile.AppArmorDenial
	for _, d := range profile.ParseAppArmor(raw, since) {
		// Profiling: complain mode's records; verifying: the refusals.
		switch {
		case d.TopProfile() != watch:
		case d.Complain != opt.verify:
			rep.Records = append(rep.Records, d)
		default:
			// While profiling, the child profiles the copy has
			// (exec's commands') enforce as before.
			refused = append(refused, d)
		}
	}
	rep.Hints = profile.CallHints(rep.Calls)
	for _, s := range profile.AppArmorSummary(refused) {
		rep.Hints = append(rep.Hints, "refused by a child profile, which enforces during the run too (widen it in "+
			aaDir+"/local/"+p.Name+"): "+strings.TrimLeft(s, "0123456789 "))
	}

	if opt.verify {
		if err := rep.Write(stdout); err != nil {
			say(stderr, err)
			return 1
		}
		if failed || len(rep.Records) > 0 {
			return 1
		}
		return 0
	}

	rep.Draft = p.Draft(rep.Records)
	rep.Hints = append(rep.Draft.Hints, rep.Hints...)
	used := sampler.Seen()
	for path, u := range profile.AppArmorUses(rep.Records) {
		used[path] |= u
	}
	rules := profile.DraftLandlock(used, isDir)
	rep.Landlock, rep.Samples, rep.HadLandlock = &rules, sampler.Samples, orig.Landlock != nil

	def, err := definitionAA(orig, p, rep.Draft, rep.Landlock)
	if err != nil {
		say(stderr, err)
		return 1
	}
	records, _ := json.MarshalIndent(rep.Records, "", "  ")
	calls, _ := json.MarshalIndent(rep.Calls, "", "  ")
	files := map[string][]byte{
		p.DraftFile():    []byte(p.Profile(rep.Draft)),
		b.Name + ".yaml": def,
		"calls.json":     append(calls, '\n'),
		"apparmor.json":  append(records, '\n'),
	}
	for _, name := range sortedFiles(files) {
		if err := os.WriteFile(filepath.Join(opt.out, name), files[name], 0o644); err != nil {
			say(stderr, err)
			return 1
		}
	}
	rep.Files = []string{p.DraftFile(), b.Name + ".yaml", "report.txt", "calls.json", "apparmor.json"}
	f, err := os.Create(filepath.Join(opt.out, "report.txt"))
	if err == nil {
		err = rep.Write(f)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}
	if err == nil {
		err = rep.Write(stdout)
	}
	if err != nil {
		say(stderr, err)
		return 1
	}
	if failed {
		return 1
	}
	return 0
}

// definitionAA drafts the server's definition with the profile drafted
// (its SELinux domain kept for hosts with SELinux) and what the run
// suggests (network, landlock).
func definitionAA(orig *config.Backend, p profile.AAProfile, d profile.AADraft, rules *landlock.Rules) ([]byte, error) {
	b := *orig
	sel := b.Confinement.SELinux
	if sel == "" {
		sel = b.SELinuxType
	}
	b.SELinuxType = ""
	b.Confinement = config.Confinement{SELinux: sel, AppArmor: p.Name}
	if rules != nil {
		b.Landlock = rules
	}
	if slices.ContainsFunc(d.Rules, func(r string) bool { return strings.HasPrefix(strings.TrimSpace(r), "network inet") }) {
		b.Network = true
	}
	body, err := yaml.Marshal(&b)
	if err != nil {
		return nil, err
	}
	head := fmt.Sprintf("# Draft by mcp-gateway-admin profile: the definition of %s with confinement.apparmor %s\n"+
		"# (and network: true if the run connected to the network), and a landlock of the\n"+
		"# trees its processes had open during the run beyond the base (files opened only\n"+
		"# between two samples are missed: widen it where the server needs more). Compare\n"+
		"# it with the definition in use before installing it in /etc/mcp-gateway/servers.d.\n", b.Name, p.Name)
	return append([]byte(head), body...), nil
}

func sortedFiles(m map[string][]byte) []string {
	names := make([]string, 0, len(m))
	for n := range m {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
