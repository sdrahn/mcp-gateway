package profile

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/sdrahn/mcp-gateway/internal/syscmd"
)

// Profiling a server on a host with AppArmor (D26, #524): the server runs
// in a temporary profile in complain mode, which logs what it would
// refuse (apparmor="ALLOWED") and refuses nothing; the draft is the
// rules those records ask for. A server whose profile exists runs in a
// copy of it, so the records are what the profile lacks: the draft is
// additions for local/<profile>. A new server runs in the shared
// abstractions only, and the draft is its whole profile. The commands of
// mcp-server-exec run in child profiles of their own: one it executes
// without one gets a drafted child profile, stacked on the server's
// (#557).

// AAProfile is the profile a run drafts.
type AAProfile struct {
	Server string // server name
	Name   string // the profile, mcp-server-<server> for a new one
	// New: the server has no profile of its own yet (it ran in
	// mcp-server-generic or mcp-server-http): the draft is a whole one.
	New  bool
	Exec string // the server's program
	// Commands: the server is mcp-server-exec, whose commands run in
	// child profiles.
	Commands bool
}

// NewAAProfile returns the profile to draft for server: its own if it
// has one (current is neither of the defaults), else a new one named
// after it.
func NewAAProfile(server, current, exec string, defaults ...string) AAProfile {
	p := AAProfile{Server: server, Exec: exec, Commands: filepath.Base(exec) == "mcp-server-exec"}
	if current != "" && !slices.Contains(defaults, current) {
		p.Name = current
		return p
	}
	p.Name, p.New = "mcp-server-"+server, true
	return p
}

// TempName is the profile the run uses, loaded in complain mode and
// removed at the end: never the profile in force, which other instances
// may be running in.
func (p AAProfile) TempName() string { return "mcp-server-prof-" + p.Server }

// profileHead finds a profile's block: "profile NAME [attachment]
// [flags=(…)] {".
var profileHead = regexp.MustCompile(`^\s*profile\s+(\S+)(?:\s+[^{]*)?\{\s*$`)

// ProfileBody returns the rules of the profile name in a profile file:
// the lines between its "profile name … {" and the matching "}".
func ProfileBody(text, name string) ([]string, bool) {
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		m := profileHead.FindStringSubmatch(l)
		if m == nil || m[1] != name {
			continue
		}
		depth := 1
		for j := i + 1; j < len(lines); j++ {
			code, _, _ := strings.Cut(lines[j], "#")
			depth += strings.Count(code, "{") - strings.Count(code, "}")
			if depth == 0 {
				return lines[i+1 : j], true
			}
		}
		return nil, false
	}
	return nil, false
}

// baseRules are a new server profile's rules before the run's: those of
// every shipped server profile.
func (p AAProfile) baseRules() []string {
	return []string{
		"  include <abstractions/mcp-server>",
		"  include <abstractions/mcp-server-etc>",
		"  include <abstractions/mcp-server-no-gateway-etc>",
		"",
		"  " + p.Exec + " mrix,",
	}
}

// ProfilingProfile is the text of the temporary profile, in complain
// mode: the rules of the existing profile (body, from its file) or, for
// a new one, the base.
func (p AAProfile) ProfilingProfile(body []string) string {
	rules := body
	if p.New || rules == nil {
		rules = p.baseRules()
	}
	return "abi <abi/3.0>,\ninclude <tunables/global>\n\n" +
		"profile " + p.TempName() + " flags=(complain,attach_disconnected,mediate_deleted) {\n" +
		strings.Join(rules, "\n") + "\n}\n"
}

// AADraft is what a run's records ask for.
type AADraft struct {
	// Rules for the server's profile (the whole profile when new, else
	// additions for local/<profile>).
	Rules []string
	// Children are drafted child profiles of exec's commands, by name,
	// with the program each is for.
	Children []AAChild
	// Hints are records no rule was drafted for, and what to look at.
	Hints []string
}

// AAChild is a drafted child profile for a command of exec.
type AAChild struct {
	Name    string
	Program string
	Rules   []string
}

var (
	procPid  = regexp.MustCompile(`^/proc/[0-9]+(/task/[0-9]+)?(/|$)`)
	nullKid  = "//null-"
	nonIdent = regexp.MustCompile(`[^a-z0-9-]+`)
)

// aaPath rewrites a path for a rule: /proc/<pid> as @{PROC}/@{pid}.
func aaPath(p string) string {
	if m := procPid.FindStringSubmatch(p); m != nil {
		rest := p[len(m[0]):]
		out := "@{PROC}/@{pid}"
		if m[1] != "" {
			out += "/task/@{tid}"
		}
		if m[2] == "/" {
			out += "/" + rest
		}
		return out
	}
	return p
}

// filePerms turns a record's mask into a file rule's permissions: c
// (create) and d (delete) are w; a is dropped beside w; x is ix (the
// child runs in the profile: a command of exec gets a child profile
// instead).
func filePerms(mask string) string {
	set := map[rune]bool{}
	for _, c := range strings.ReplaceAll(mask, ":", "") {
		switch c {
		case 'c', 'd', 'w':
			set['w'] = true
		case 'r', 'a', 'k', 'l', 'm':
			set[c] = true
		case 'x':
			set['x'] = true
		}
	}
	if set['w'] {
		delete(set, 'a')
	}
	var out strings.Builder
	for _, c := range "mrwalk" {
		if set[c] {
			out.WriteRune(c)
		}
	}
	if set['x'] {
		out.WriteString("ix")
	}
	return out.String()
}

// ruleSet collects rules, file rules merged by path.
type ruleSet struct {
	files map[string]string // path (with "owner " prefix) to perms
	other map[string]bool
}

func newRuleSet() *ruleSet {
	return &ruleSet{files: map[string]string{}, other: map[string]bool{}}
}

func (r *ruleSet) file(path, perms string, owner bool) {
	if perms == "" {
		return
	}
	k := path
	if owner {
		k = "owner " + path
	}
	merged := r.files[k] + perms
	r.files[k] = filePerms(strings.ReplaceAll(merged, "ix", "x"))
}

func (r *ruleSet) lines() []string {
	var out []string
	for _, k := range sortedKeys(r.files) {
		path, owner := strings.CutPrefix(k, "owner ")
		q := path
		if strings.ContainsAny(q, " \t") {
			q = `"` + q + `"`
		}
		if owner {
			q = "owner " + q
		}
		out = append(out, "  "+q+" "+r.files[k]+",")
	}
	other := make([]string, 0, len(r.other))
	for k := range r.other {
		other = append(other, "  "+k)
	}
	sort.Strings(other)
	return append(out, other...)
}

// add drafts the rule of one record into r, or returns a hint.
func (r *ruleSet) add(d AppArmorDenial) string {
	mask := d.Denied
	if mask == "" {
		mask = d.Requested
	}
	switch {
	case d.Operation == "capable" || d.Class == "cap":
		if d.Capability == "" {
			return ""
		}
		r.other["capability "+d.Capability+","] = true
	case d.Family == "unix" || d.Class == "unix":
		t := d.SockType
		if t == "" {
			t = "stream"
		}
		r.other[fmt.Sprintf("unix (%s) type=%s,", strings.Join(strings.Fields(mask), ", "), t)] = true
	case d.Family != "":
		rule := "network " + d.Family
		if d.SockType != "" {
			rule += " " + d.SockType
		}
		r.other[rule+","] = true
	case strings.HasPrefix(d.Operation, "dbus_"):
		rule := fmt.Sprintf("dbus (%s) bus=%s path=%s interface=%s member=%s", orWord(mask, "send"), d.Bus, d.ObjectPath, d.Interface, d.Member)
		if d.Dest != "" {
			rule += " peer=(name=" + d.Dest + ")"
		}
		r.other[rule+","] = true
	case d.Operation == "ptrace":
		r.other[fmt.Sprintf("ptrace (%s),", orWord(mask, "read"))] = true
	case d.Operation == "signal":
		rule := fmt.Sprintf("signal (%s)", orWord(mask, "send"))
		if d.Signal != "" {
			rule += " set=(" + d.Signal + ")"
		}
		if d.Peer != "" {
			rule += " peer=" + d.Peer
		}
		r.other[rule+","] = true
	case d.Class == "file" || d.Class == "" && strings.HasPrefix(d.Name, "/"):
		if !strings.HasPrefix(d.Name, "/") {
			return ""
		}
		r.file(aaPath(d.Name), filePerms(mask), d.Owner)
	default:
		return "not drafted: " + AppArmorSummary([]AppArmorDenial{d})[0][3:]
	}
	return ""
}

func orWord(mask, def string) string {
	f := strings.Fields(strings.ReplaceAll(mask, ",", " "))
	if len(f) == 0 {
		return def
	}
	return strings.Join(f, ", ")
}

// Draft turns the records of a run (ParseAppArmor, complain mode's
// "ALLOWED" ones) of the temporary profile and its children into rules.
// For exec (p.Commands), a program the server executed and what it did
// become a child profile; for other servers, what a child did is the
// profile's own, as ix runs it there.
func (p AAProfile) Draft(records []AppArmorDenial) AADraft {
	top := newRuleSet()
	kids := map[string]*ruleSet{}
	var hints []string
	for _, d := range records {
		if d.TopProfile() != p.TempName() {
			continue
		}
		prog := ""
		if _, child, ok := strings.Cut(d.Profile, nullKid); ok {
			prog = child
		}
		// The exec of a command, by the server itself.
		if p.Commands && prog == "" && d.Operation == "exec" && strings.HasPrefix(d.Name, "/") {
			prog = d.Name
		}
		target := top
		if p.Commands && prog != "" {
			if kids[prog] == nil {
				kids[prog] = newRuleSet()
				kids[prog].file(prog, "mr", false)
			}
			target = kids[prog]
			if d.Operation == "exec" && d.Name == prog {
				continue // the stacking rule runs it there
			}
		}
		if h := target.add(d); h != "" && !slices.Contains(hints, h) {
			hints = append(hints, h)
		}
	}
	out := AADraft{Rules: top.lines(), Hints: hints}
	for _, prog := range sortedKeys(kids) {
		name := strings.Trim(nonIdent.ReplaceAllString(strings.ToLower(filepath.Base(prog)), "-"), "-")
		if name == "" {
			name = "command"
		}
		out.Children = append(out.Children, AAChild{Name: name, Program: prog, Rules: kids[prog].lines()})
	}
	return out
}

// Profile is the drafted profile file of a new server, or the additions
// for local/<profile> of an existing one, with the child profiles of
// exec's commands.
func (p AAProfile) Profile(d AADraft) string {
	var b strings.Builder
	// Each command is stacked on the server's profile, as exec runs with
	// no_new_privs (#557): its rules are also the server's, as a stacked
	// command may do only what both profiles allow, then the rule that
	// stacks the child, named in full, and the child.
	children := func(indent string) {
		for _, c := range d.Children {
			fmt.Fprintf(&b, "\n%s# %s: stacked on %s, which must allow it too\n", indent, c.Program, p.Name)
			for _, r := range c.Rules {
				b.WriteString(indent + strings.TrimPrefix(r, "  ") + "\n")
			}
			fmt.Fprintf(&b, "%s%s Pix -> &%s//%s,\n%sprofile %s %s {\n%s  include <abstractions/base>\n%s  include <abstractions/nameservice>\n",
				indent, c.Program, p.Name, c.Name, indent, c.Name, ChildFlags, indent, indent)
			for _, r := range c.Rules {
				b.WriteString(indent + r + "\n")
			}
			b.WriteString(indent + "}\n")
		}
	}
	if !p.New {
		fmt.Fprintf(&b, "# Draft by mcp-gateway-admin profile: additions to the profile %s, for\n", p.Name)
		fmt.Fprintf(&b, "# /etc/apparmor.d/local/%s (which it includes). Review each rule:\n", p.Name)
		b.WriteString("# they are what the run did beyond the profile, nothing more.\n")
		for _, r := range d.Rules {
			b.WriteString(strings.TrimPrefix(r, "  ") + "\n")
		}
		children("")
		return b.String()
	}
	fmt.Fprintf(&b, "# Draft by mcp-gateway-admin profile: the AppArmor profile of %s, for\n", p.Server)
	fmt.Fprintf(&b, "# /etc/apparmor.d/%s. The shipped abstractions, then what the run did beyond\n", p.Name)
	b.WriteString("# them: review each rule, they cover what the run reached and nothing else.\n\n")
	b.WriteString("abi <abi/3.0>,\ninclude <tunables/global>\n\n")
	fmt.Fprintf(&b, "profile %s flags=(attach_disconnected,mediate_deleted) {\n", p.Name)
	b.WriteString(strings.Join(p.baseRules(), "\n") + "\n")
	if len(d.Rules) > 0 {
		b.WriteString("\n" + strings.Join(d.Rules, "\n") + "\n")
	}
	children("  ")
	fmt.Fprintf(&b, "\n  include if exists <local/%s>\n}\n", p.Name)
	return b.String()
}

// DraftFile is the name of the drafted file in the drafts directory.
func (p AAProfile) DraftFile() string {
	if p.New {
		return p.Name
	}
	return "local-" + p.Name
}

// AppArmorUses are the absolute paths of AppArmor records, by how they
// were used, for the drafted landlock.
func AppArmorUses(ds []AppArmorDenial) map[string]Use {
	out := map[string]Use{}
	for _, d := range ds {
		if !strings.HasPrefix(d.Name, "/") || d.Class != "file" && d.Class != "" {
			continue
		}
		mask := d.Denied + d.Requested
		u := UseRead
		if strings.ContainsAny(mask, "wacdl") {
			u |= UseWrite
		}
		if strings.Contains(mask, "x") {
			u |= UseExec
		}
		out[filepath.Clean(d.Name)] |= u
	}
	return out
}

// LoadAAProfile loads (or replaces) the profile in file into the kernel
// (apparmor_parser -r), with the system's abstractions.
func LoadAAProfile(ctx context.Context, file string) error {
	parser, err := syscmd.Path("apparmor_parser")
	if err != nil {
		return fmt.Errorf("loading a profile needs apparmor_parser (package apparmor-parser): %w", err)
	}
	if out, err := run(ctx, "", parser, "-r", "--skip-cache", file); err != nil {
		return fmt.Errorf("loading %s: %w\n%s", filepath.Base(file), err, out)
	}
	return nil
}

// UnloadAAProfile removes the profile in file from the kernel
// (apparmor_parser -R).
func UnloadAAProfile(ctx context.Context, file string) error {
	parser, err := syscmd.Path("apparmor_parser")
	if err != nil {
		return err
	}
	if out, err := run(ctx, "", parser, "-R", file); err != nil {
		return fmt.Errorf("removing %s: %w\n%s", filepath.Base(file), err, out)
	}
	return nil
}

// LearnRules drafts the rules a run asks for of the profile top: what
// the records of it and of its learning children (complain mode's
// null- profiles, as ix runs them) show it did. For exec's commands,
// learnt in a temporary profile of abstractions/base only (mcp-gateway-
// admin exec apparmor -learn): the rules for the command's child profile
// and, as it is stacked on the server's, for the server's too.
func LearnRules(records []AppArmorDenial, top string) (rules, hints []string) {
	rs := newRuleSet()
	for _, d := range records {
		if d.TopProfile() != top {
			continue
		}
		if h := rs.add(d); h != "" && !slices.Contains(hints, h) {
			hints = append(hints, h)
		}
	}
	return rs.lines(), hints
}

// ChildFlags are the flags of a command's child profile, as the shipped
// children of local/mcp-server-exec have them (#606): a command handed
// descriptors from another mount namespace, as nscd's to every account
// lookup, is refused them without attach_disconnected ("Failed name
// lookup - disconnected path"); abstractions/nameservice, included with
// it, lets the lookups read what they need.
const ChildFlags = "flags=(attach_disconnected)"
