package doctor

import (
	"bufio"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/sdrahn/mcp-gateway/internal/config"
	"github.com/sdrahn/mcp-gateway/internal/profile"
	"github.com/sdrahn/mcp-gateway/internal/supervisor"
)

// The checks of a host whose security module is AppArmor (SLES 15 SP7,
// D26): the gateway's profiles loaded and enforcing, a child profile for
// each command of exec, and AppArmor's denials in the audit log.

// OPAAppArmorProfile is OPA's profile, which mcp-opa.service starts it in.
const OPAAppArmorProfile = "mcp-opa"

// RenderAppArmorProfile is mcp-policy-render's, which its unit starts it
// in.
const RenderAppArmorProfile = "mcp-policy-render"

// AppArmorDir is where the profiles are, and local/ the administrator's
// additions to them.
const AppArmorDir = "/etc/apparmor.d"

// AppArmorProfiles checks that the profiles the gateway, OPA and the
// servers run in are loaded (loaded: the kernel's list, name to mode;
// listErr when it could not be read, which needs root) and enforcing. A
// profile that is not loaded keeps what starts in it from starting; one
// in complain mode logs what it would refuse and refuses nothing. Without
// the gateway's profiles, privileged servers do not start unless
// allowUnconfined (supervisor.allow_unconfined_privileged, #523).
func AppArmorProfiles(backends map[string]*config.Backend, loaded map[string]string, listErr error, allowUnconfined bool) []Result {
	if listErr != nil {
		return []Result{{Check: "AppArmor profiles", Status: Skip, Summary: "reading the loaded profiles: " + listErr.Error() + " (needs root)"}}
	}
	if !supervisor.AppArmorReady(loaded) {
		r := Result{Check: "AppArmor profiles", Status: Fail,
			Summary: "the gateway's profiles are not loaded: its instances run in systemd's sandbox only, and its servers' profiles are missing",
			Details: []string{"install mcp-gateway-apparmor, which loads them (or apparmor_parser -r " + AppArmorDir + "/mcp-*)",
				"then restart mcp-gateway.service, which decides how it confines its instances when it starts"}}
		var privileged []string
		for _, name := range sortedKeys(backends) {
			if backends[name].Privileged {
				privileged = append(privileged, name)
			}
		}
		switch {
		case len(privileged) == 0:
		case allowUnconfined:
			r.Details = append(r.Details, "the privileged servers "+strings.Join(privileged, ", ")+
				" run as root in systemd's sandbox only, without a profile (supervisor.allow_unconfined_privileged: true)")
		default:
			r.Summary += "; the privileged servers " + strings.Join(privileged, ", ") + " do not start"
			r.Details = append(r.Details, "supervisor.allow_unconfined_privileged: true starts them as root in systemd's sandbox only, without a profile")
		}
		return []Result{r}
	}
	// Who runs in each profile.
	users := map[string][]string{
		supervisor.GatewayAppArmorProfile: {"mcp-gateway.service"},
		OPAAppArmorProfile:                {"mcp-opa.service"},
		RenderAppArmorProfile:             {"mcp-policy-render.service"},
	}
	for _, name := range sortedKeys(backends) {
		b := backends[name]
		if p := b.Confinement.AppArmor; p != "" {
			users[p] = append(users[p], "server "+name)
		}
		if b.SignIn != nil {
			users[config.OAuthAppArmorProfile] = append(users[config.OAuthAppArmorProfile], "the sign-in of "+name)
		}
	}
	var out []Result
	enforcing := 0
	for _, p := range sortedKeys(users) {
		mode := loaded[p]
		who := strings.Join(users[p], ", ")
		switch mode {
		case "enforce", "kill":
			enforcing++
		case "":
			out = append(out, Result{Check: "AppArmor profile " + p, Status: Fail,
				Summary: "not loaded: " + who + " cannot start in it",
				Details: appArmorProfileFix(p)})
		default:
			out = append(out, Result{Check: "AppArmor profile " + p, Status: Warn,
				Summary: "in " + mode + " mode: what it would refuse " + who + " is logged, not refused",
				Details: []string{"aa-enforce " + AppArmorDir + "/" + p + " when the profile is drafted (a profiling run leaves it in complain mode)"}})
		}
	}
	if len(out) == 0 {
		out = append(out, Result{Check: "AppArmor profiles", Status: OK,
			Summary: fmt.Sprintf("the %d profiles of the gateway, OPA and the servers are loaded and enforcing", enforcing)})
	}
	return out
}

func appArmorProfileFix(p string) []string {
	if strings.HasPrefix(p, "mcp-server-") && !slices.Contains(shippedProfiles, p) {
		return []string{"a server's own profile: put it in " + AppArmorDir + "/" + p + " and load it (apparmor_parser -r " + AppArmorDir + "/" + p + ")",
			"or remove confinement.apparmor from the definition to use " + config.DefaultAppArmorProfile}
	}
	return []string{"mcp-gateway-apparmor ships it: reinstall the package, or load it with apparmor_parser -r " + AppArmorDir + "/" + p}
}

// shippedProfiles are the profiles in mcp-gateway-apparmor (apparmor/; a
// test keeps the list current).
var shippedProfiles = []string{
	"mcp-gateway", "mcp-opa", "mcp-policy-render",
	"mcp-server-exec", "mcp-server-fs", "mcp-server-generic", "mcp-server-http", "mcp-server-oauth",
	"mcp-server-restarts", "mcp-server-storage", "mcp-server-systemd",
}

// ExecProgram is a command of an exec server: its name (the tool) and
// the program it runs, as its file in exec.d says and as the kernel sees
// it (symbolic links resolved; the same when there are none).
type ExecProgram struct {
	Command  string
	Program  string
	Resolved string
}

// execRule finds the rules of an AppArmor profile that let it execute a
// path: "<path> <perms with x> [-> <target>]," with optional qualifiers
// (audit, owner, allow; deny rules are not). AppArmor takes the
// permissions before the path too.
var (
	execRuleAfter  = regexp.MustCompile(`^\s*(?:audit\s+)?(?:allow\s+)?(?:owner\s+)?(?:file\s+)?(/\S+|"/[^"]+")\s+([a-zA-Z]*[xX][a-zA-Z]*)\s*(?:->\s*\S+\s*)?,`)
	execRuleBefore = regexp.MustCompile(`^\s*(?:audit\s+)?(?:allow\s+)?(?:owner\s+)?(?:file\s+)?([a-zA-Z]*[xX][a-zA-Z]*)\s+(/\S+|"/[^"]+")\s*(?:->\s*\S+\s*)?,`)
)

// ExecRules returns the paths (AppArmor globs) that the rules of a
// profile's text at nesting depth let the profile execute: 1 for a
// profile file (its rules are inside "profile name { }"), 0 for its
// local/ additions, which it includes there. Rules deeper down are child
// profiles' own; the rule that moves a command into its child profile is
// the parent's.
func ExecRules(text string, depth int) []string {
	var out []string
	level := 0
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		at := level
		level += strings.Count(line, "{") - strings.Count(line, "}")
		if at != depth {
			continue
		}
		var path string
		if m := execRuleAfter.FindStringSubmatch(line); m != nil && validPerms(m[2]) {
			path = m[1]
		} else if m := execRuleBefore.FindStringSubmatch(line); m != nil && validPerms(m[1]) {
			path = m[2]
		}
		if path != "" {
			out = append(out, strings.Trim(path, `"`))
		}
	}
	return out
}

// validPerms reports whether s is a set of AppArmor file permissions
// with an exec mode, not a word that only happens to contain an x.
func validPerms(s string) bool {
	for _, c := range s {
		if !strings.ContainsRune("rwalkmixpucCPUXI", c) {
			return false
		}
	}
	return strings.ContainsAny(s, "xX")
}

// globRegexp turns an AppArmor glob into a regular expression: ** any
// path, * and ? within a path component, {a,b} alternatives, [..] a set;
// a variable (@{HOME}) matches anything, which errs towards "has a rule".
func globRegexp(glob string) (*regexp.Regexp, error) {
	var b strings.Builder
	b.WriteString("^")
	depth := 0
	for i := 0; i < len(glob); i++ {
		c := glob[i]
		switch {
		case c == '@' && i+1 < len(glob) && glob[i+1] == '{':
			end := strings.IndexByte(glob[i:], '}')
			if end < 0 {
				return nil, fmt.Errorf("%s: unterminated variable", glob)
			}
			b.WriteString(".*")
			i += end
		case c == '*' && i+1 < len(glob) && glob[i+1] == '*':
			b.WriteString(".*")
			i++
		case c == '*':
			b.WriteString("[^/]*")
		case c == '?':
			b.WriteString("[^/]")
		case c == '{':
			b.WriteString("(?:")
			depth++
		case c == '}' && depth > 0:
			b.WriteString(")")
			depth--
		case c == ',' && depth > 0:
			b.WriteString("|")
		case c == '[':
			end := strings.IndexByte(glob[i:], ']')
			if end < 0 {
				return nil, fmt.Errorf("%s: unterminated set", glob)
			}
			set := glob[i+1 : i+end]
			if strings.HasPrefix(set, "^") {
				set = "^" + regexp.QuoteMeta(set[1:])
			} else {
				set = regexp.QuoteMeta(set)
			}
			b.WriteString("[" + strings.ReplaceAll(set, `\-`, "-") + "]")
			i += end
		case c == '\\' && i+1 < len(glob):
			i++
			b.WriteString(regexp.QuoteMeta(string(glob[i])))
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	if depth != 0 {
		return nil, fmt.Errorf("%s: unbalanced braces", glob)
	}
	b.WriteString("$")
	return regexp.Compile(b.String())
}

// ExecProfiles checks that each command of the exec server name, whose
// profile is profileName, has a rule in the profile (rules: ExecRules of
// it and its local additions) that lets it execute the command's
// program, which puts the command into a child profile of its own. A
// command without one is refused when it is called (AppArmor denies the
// exec); the server runs. readErr is set when the profile could not be
// read.
func ExecProfiles(name, profileName string, programs []ExecProgram, rules []string, readErr error) Result {
	r := Result{Check: "exec profiles " + name}
	local := AppArmorDir + "/local/" + profileName
	if readErr != nil {
		r.Status, r.Summary = Skip, "reading the profile: "+readErr.Error()
		return r
	}
	if len(programs) == 0 {
		r.Status, r.Summary = OK, "no commands in its command files"
		return r
	}
	var res []*regexp.Regexp
	for _, g := range rules {
		if re, err := globRegexp(g); err == nil {
			res = append(res, re)
		}
	}
	matches := func(p string) bool {
		return slices.ContainsFunc(res, func(re *regexp.Regexp) bool { return re.MatchString(p) })
	}
	var without []string
	for _, p := range programs {
		if !matches(p.Program) && !matches(p.Resolved) {
			s := p.Command + " (" + p.Program
			if p.Resolved != p.Program {
				s += ", " + p.Resolved
			}
			without = append(without, s+")")
		}
	}
	if len(without) == 0 {
		r.Status, r.Summary = OK, fmt.Sprintf("each of its %d commands runs in a child profile", len(programs))
		return r
	}
	r.Status = Warn
	r.Summary = fmt.Sprintf("%d of its %d commands have no child profile in %s: AppArmor refuses them when they are called",
		len(without), len(programs), local)
	r.Details = append(capped(without),
		"for each, add a rule that runs its program in a child profile, and the profile, to "+local+
			" (\"/usr/bin/id Cx -> id,\" and \"profile id { ... }\"; the file shows the shipped commands'),",
		"then reload the server's profile: apparmor_parser -r "+AppArmorDir+"/"+profileName+" (user guide, chapter 4)")
	return r
}

// gatewayProfile reports whether an AppArmor profile is the gateway's,
// OPA's or an MCP server's.
func gatewayProfile(p string) bool {
	return p == supervisor.GatewayAppArmorProfile || p == OPAAppArmorProfile || p == RenderAppArmorProfile ||
		strings.HasPrefix(p, "mcp-server-")
}

// AppArmorDenials checks the AppArmor denials of the gateway's, OPA's and
// the servers' profiles (a child profile counts as its parent's): one
// result per profile, failing when one was refused; accesses that
// complain mode only logged warn.
func AppArmorDenials(denials []profile.AppArmorDenial, since string) []Result {
	byProfile := map[string][]profile.AppArmorDenial{}
	for _, d := range denials {
		if p := d.TopProfile(); gatewayProfile(p) {
			byProfile[p] = append(byProfile[p], d)
		}
	}
	var out []Result
	for _, p := range sortedKeys(byProfile) {
		ds := byProfile[p]
		status := Warn
		for _, d := range ds {
			if !d.Complain {
				status = Fail
			}
		}
		sum := profile.AppArmorSummary(ds)
		r := Result{Check: "AppArmor " + p, Status: status,
			Summary: fmt.Sprintf("%d denials (%d distinct) since %s", len(ds), len(sum), since), Details: capped(sum)}
		if status == Warn {
			r.Summary += ", all in complain mode (a profiling run?)"
		}
		out = append(out, r)
	}
	if len(out) == 0 {
		out = append(out, Result{Check: "AppArmor", Status: OK, Summary: "no denials of the gateway's, OPA's or MCP servers' profiles since " + since})
	}
	return out
}
