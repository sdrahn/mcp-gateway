package main

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/sdrahn/mcp-gateway/internal/doctor"
	"github.com/sdrahn/mcp-gateway/internal/lsm"
	"github.com/sdrahn/mcp-gateway/internal/profile"
)

// apparmor are the checks of a host whose gateway confines with AppArmor
// (D26): the profiles, exec's child profiles and AppArmor's denials.
func (d *doctorRun) apparmor() []doctor.Result {
	loaded, err := lsm.AppArmorProfiles()
	out := doctor.AppArmorProfiles(d.selected(), loaded, err, d.gw.Supervisor.AllowUnconfinedPrivileged)
	for _, name := range sortedNames(d.selected()) {
		b := d.backends[name]
		files := execCommandFilesOf(b)
		if files == nil {
			continue
		}
		rules, rerr := execRulesOf(b.Confinement.AppArmor)
		out = append(out, doctor.ExecProfiles(name, b.Confinement.AppArmor, execPrograms(files), rules, rerr))
	}
	return append(out, d.apparmorDenials()...)
}

// execRulesOf returns the exec rules of an AppArmor profile and of its
// local/ additions (doctor.ExecRules). A file that is not there adds no
// rule; one that cannot be read is an error.
func execRulesOf(prof string) ([]string, error) {
	var rules []string
	for _, f := range []struct {
		path  string
		depth int
	}{{filepath.Join(doctor.AppArmorDir, prof), 1}, {filepath.Join(doctor.AppArmorDir, "local", prof), 0}} {
		b, err := os.ReadFile(f.path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		rules = append(rules, doctor.ExecRules(string(b), f.depth)...)
	}
	return rules, nil
}

// execPrograms reads the commands of exec's command files: the program
// each runs (argv[0]), with symbolic links resolved as the kernel sees
// it. Files that do not parse are mcp-server-exec --check's to report.
func execPrograms(files []string) []doctor.ExecProgram {
	var out []doctor.ExecProgram
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var file struct {
			Commands map[string]struct {
				Argv []string `yaml:"argv"`
			} `yaml:"commands"`
		}
		if yaml.Unmarshal(b, &file) != nil {
			continue
		}
		for _, name := range sortedNames(file.Commands) {
			argv := file.Commands[name].Argv
			if len(argv) == 0 {
				continue
			}
			p := doctor.ExecProgram{Command: name, Program: argv[0], Resolved: argv[0]}
			if r, err := filepath.EvalSymlinks(argv[0]); err == nil {
				p.Resolved = r
			}
			out = append(out, p)
		}
	}
	return out
}

// apparmorDenials reads AppArmor's denials of the doctor's window from
// the audit log, as selinux does SELinux's.
func (d *doctorRun) apparmorDenials() []doctor.Result {
	if !d.root {
		return []doctor.Result{{Check: "AppArmor", Status: doctor.Skip, Summary: "reading the audit log needs root"}}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	raw, err := profile.ReadAudit(ctx)
	if err != nil {
		return []doctor.Result{{Check: "AppArmor", Status: doctor.Skip, Summary: "reading the audit log: " + err.Error()}}
	}
	from, label := denialWindow(time.Now(), d.since, bootTime(), d.allBoots)
	denials := profile.ParseAppArmor(raw, from)
	d.denied, d.denialsRead = map[string]bool{}, true
	for _, x := range denials {
		d.denied[x.TopProfile()] = true
	}
	if d.only != "" {
		// The server's profile only (shared by the servers that use it).
		p := d.backends[d.only].Confinement.AppArmor
		denials = slices.DeleteFunc(denials, func(x profile.AppArmorDenial) bool { return x.TopProfile() != p })
	}
	return doctor.AppArmorDenials(denials, label)
}

func sortedNames[V any](m map[string]V) []string {
	names := make([]string, 0, len(m))
	for n := range m {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}
