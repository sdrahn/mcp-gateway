package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sdrahn/mcp-gateway/internal/authn"
	"github.com/sdrahn/mcp-gateway/internal/config"
	"github.com/sdrahn/mcp-gateway/internal/display"
	"github.com/sdrahn/mcp-gateway/internal/doctor"
	"github.com/sdrahn/mcp-gateway/internal/httpsetup"
	"github.com/sdrahn/mcp-gateway/internal/inspect"
	"github.com/sdrahn/mcp-gateway/internal/landlock"
	"github.com/sdrahn/mcp-gateway/internal/notify"
	"github.com/sdrahn/mcp-gateway/internal/pep"
	"github.com/sdrahn/mcp-gateway/internal/policydata"
	"github.com/sdrahn/mcp-gateway/internal/principal"
	"github.com/sdrahn/mcp-gateway/internal/profile"
	"github.com/sdrahn/mcp-gateway/internal/statedir"
	"github.com/sdrahn/mcp-gateway/internal/supervisor"
	"github.com/sdrahn/mcp-gateway/internal/transport"
	"golang.org/x/sys/unix"
)

const doctorUsage = `usage: mcp-gateway-admin doctor [flags]

Checks the installation for what usually goes wrong with MCP servers
behind the gateway: the configuration and role data, the services and
OPA, state files the service cannot read (left by running the gateway
as root), servers that do not start (each registered server is started
once, as for shared discovery), roles naming tools a server does not
have, SELinux denials for the gateway and its servers, servers running
as an account no polkit rule names, a snapper server no snapper config
allows, users who may connect but hold no role, and approver groups in
which approval mail finds nobody. A warning names
what to change; what the doctor cannot tell is wrong is OK, with a note.
Run it as root; without root, the checks that need it are skipped.
Exits 1 if a check failed, 3 with -strict if one warned, 0 otherwise.

A gateway in a container (deployment: container) runs its own checks:
there, and with -gateway URL for one on another host (signed in with
mcp-gateway-admin approvals login), the doctor asks the gateway to run
them and shows its results.

`

func runDoctor(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mcp-gateway-admin doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		_, _ = fmt.Fprint(stderr, doctorUsage)
		fs.PrintDefaults()
	}
	configPath := fs.String("config", "", "gateway configuration")
	policyData := fs.String("policy-data", policydata.DefaultPath, "role data")
	shipped := fs.String("shipped-policy", policydata.DefaultShippedDir, "shipped policy with the roles of the server setups")
	rendered := fs.String("rendered-policy", policydata.RenderDir, "the role data as OPA loads it (mcp-policy-render)")
	defaultData := fs.String("default-policy-data", policydata.DefaultData, "the shipped default role data, in force while -policy-data's directory has none")
	only := fs.String("server", "", "check only this server (start, roles)")
	noStart := fs.Bool("no-start", false, "do not start the servers")
	since := fs.Duration("since", 24*time.Hour, "how far back to look for SELinux denials (within the current boot)")
	previousBoots := fs.Bool("previous-boots", false, "with -since, also count SELinux denials from before the current boot")
	timeout := fs.Duration("timeout", 30*time.Second, "how long to wait for each server")
	asJSON := fs.Bool("json", false, "print the results as JSON")
	strict := fs.Bool("strict", false, "exit 3 if a check warned (and none failed)")
	gateway := fs.String("gateway", "", "a gateway on another host, https://host:port: show its own checks (approvals login --gateway signs in)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return 2
	}
	if *gateway != "" || inContainer(*configPath) {
		return gatewayDoctor(*gateway, *asJSON, *strict, stdout, stderr)
	}
	d := &doctorRun{
		root:        os.Geteuid() == 0,
		policyData:  *policyData,
		shipped:     *shipped,
		rendered:    *rendered,
		defaultData: *defaultData,
		only:        *only,
		noStart:     *noStart,
		since:       *since,
		allBoots:    *previousBoots,
		timeout:     *timeout,
		log:         slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelError})),
		infoPipe:    &notify.InfoPipe{},
		sssdConf:    "/etc/sssd",
	}
	rs := d.run(*configPath)
	doctor.Identify(rs)
	var err error
	if *asJSON {
		err = doctor.WriteJSON(stdout, rs)
	} else {
		err = doctor.WriteText(stdout, rs, colorful(stdout))
	}
	if err != nil {
		say(stderr, err)
		return 1
	}
	return doctorExit(rs, *strict)
}

// inContainer tells whether the configuration is a gateway's in a
// container, whose checks the gateway runs itself.
func inContainer(configPath string) bool {
	gw, _, err := config.Resolve(configPath)
	return err == nil && gw.Container()
}

// gatewayDoctorTimeout bounds the gateway's run of its checks.
const gatewayDoctorTimeout = 2 * time.Minute

// gatewayDoctor has the gateway run its checks (POST /v1/doctor): the
// one at gateway, over its console API, or else the local one, over the
// control socket.
func gatewayDoctor(gateway string, asJSON, strict bool, stdout, stderr io.Writer) int {
	var cc *controlClient
	var err error
	if gateway != "" {
		cc, err = newConsoleClient(gateway)
	} else {
		cc, err = newControlClient("")
	}
	if err != nil {
		say(stderr, "mcp-gateway-admin doctor:", err)
		return 1
	}
	hc := *cc.http
	hc.Timeout = gatewayDoctorTimeout
	cc.http = &hc
	status, data, err := cc.request(http.MethodPost, "/v1/doctor", nil)
	if err != nil {
		say(stderr, "mcp-gateway-admin doctor:", err)
		return 1
	}
	if status != http.StatusOK {
		say(stderr, "mcp-gateway-admin doctor:", cc.message(status, data))
		return 1
	}
	type report struct {
		Checked     time.Time       `json:"checked"`
		Replica     string          `json:"replica"`
		Results     []doctor.Result `json:"results"`
		Unreachable string          `json:"unreachable"`
		Replicas    []report        `json:"replicas"`
	}
	var rep report
	if err := json.Unmarshal(data, &rep); err != nil {
		say(stderr, "mcp-gateway-admin doctor:", err)
		return 1
	}
	// With several replicas, each ran its own checks: the exit status
	// counts all; --json writes those of the replica that answered.
	all := slices.Clone(rep.Results)
	for _, o := range rep.Replicas {
		all = append(all, o.Results...)
		if o.Unreachable != "" {
			all = append(all, doctor.Result{Status: doctor.Fail})
		}
	}
	if asJSON {
		err = doctor.WriteJSON(stdout, rep.Results)
	} else {
		if rep.Replica != "" {
			say(stdout, "checked by the replica", display.Escape(rep.Replica))
		}
		err = doctor.WriteText(stdout, rep.Results, colorful(stdout))
		for _, o := range rep.Replicas {
			if err != nil {
				break
			}
			say(stdout)
			if o.Unreachable != "" {
				say(stdout, "the replica", display.Escape(o.Replica), "does not answer:", display.Escape(o.Unreachable))
				continue
			}
			say(stdout, "checked by the replica", display.Escape(o.Replica))
			err = doctor.WriteText(stdout, o.Results, colorful(stdout))
		}
	}
	if err != nil {
		say(stderr, err)
		return 1
	}
	return doctorExit(all, strict)
}

// doctorExit is the doctor's exit status: 1 if a check failed, 3 if one
// warned and strict is set, else 0.
func doctorExit(rs []doctor.Result, strict bool) int {
	switch {
	case doctor.Failed(rs):
		return 1
	case strict && doctor.Warned(rs):
		return 3
	}
	return 0
}

type doctorRun struct {
	root bool
	// isolated is the doctor of the gateway-admin server, which like every
	// server cannot reach the gateway's sockets or OPA.
	isolated            bool
	policyData, shipped string
	rendered            string // the role data as OPA loads it
	defaultData         string // the shipped default role data
	only                string
	noStart             bool
	since, timeout      time.Duration
	// allBoots counts denials from before the current boot too.
	allBoots bool
	log      *slog.Logger

	gw       *config.Gateway
	backends map[string]*config.Backend
	rbac     []byte // the role data, if read
	rbacFile string // the file it was read from (the one in force)
	// rbacBroken: the role data in force does not parse; the roles of
	// the servers are not checked against it.
	rbacBroken bool
	// versions are what the servers that started reported, by name;
	// tools their tools and prompts, for the policy listing check.
	versions map[string]string
	tools    map[string][]pep.Resource
	// failed are the servers that did not start; denied the SELinux
	// domains or AppArmor profiles the module denied something in the
	// window, if read (denialsRead): for LandlockSuspects.
	failed      []string
	denied      map[string]bool
	denialsRead bool
	// module is the security module the gateway confines its instances
	// with on this host (supervisor.ChooseModule).
	module string
	// infoPipe, if set, is SSSD's InfoPipe, asked for approver groups as
	// the approval mail asks it; sssdConf is SSSD's configuration
	// directory (/etc/sssd), read for whether it lets the gateway ask.
	infoPipe *notify.InfoPipe
	sssdConf string
}

func (d *doctorRun) run(configPath string) []doctor.Result {
	var rs []doctor.Result
	add := func(r ...doctor.Result) { rs = append(rs, r...) }
	// With -server, only that server is checked: the configuration and
	// role data are read for it and shown only when they fail.
	need := func(r doctor.Result) {
		if d.only == "" || r.Status == doctor.Fail || r.Status == doctor.Warn {
			add(r)
		}
	}

	need(d.configuration(configPath))
	if d.gw == nil {
		return rs
	}
	d.module = supervisor.ChooseModule(d.gw.Supervisor.SELinux, supervisor.DetectModule())
	if d.only != "" && d.backends[d.only] == nil {
		add(doctor.Result{Check: "server " + d.only, Status: doctor.Fail, Summary: "not in the registry"})
		return rs
	}
	need(d.roleData())
	if d.only == "" {
		add(d.rendering())
		add(d.jsonFiles())
		add(d.services()...)
		add(d.stateFiles())
		add(d.tls()...)
		add(d.firewall()...)
		add(d.identity()...)
		if d.isolated {
			add(doctor.Result{Check: "policy", Status: doctor.Skip,
				Summary: "servers cannot reach OPA (mcp-gateway-admin doctor as root asks it; explain_decision evaluates the policy files)"})
		} else {
			add(d.opa())
		}
	}
	add(d.servers()...)
	if d.module == supervisor.ModuleAppArmor {
		add(d.apparmor()...)
	} else {
		add(d.selinux()...)
	}
	add(doctor.LandlockSuspects(d.backends, d.failed, d.module, d.denied, d.denialsRead)...)
	add(doctor.LiteralSecrets(d.selected())...)
	add(doctor.NetworkViews(d.selected())...)
	add(doctor.Requires(d.selected())...)
	if supervisor.SELinuxEnabled() {
		add(doctor.SELinuxTypes(d.selected(), supervisor.ContextValid)...)
		helpers := doctor.TypedPrograms
		if d.only != "" {
			helpers = doctor.HelpersOf(d.selected())
		}
		add(doctor.ProgramLabels(d.selected(), helpers, fileType, policyType, readOnly)...)
	}
	if d.only == "" || d.backends[d.only].Privileged {
		add(doctor.ReadOnlyRoot(d.selected(), readOnly("/usr"))...)
	}
	_, launcherErr := os.Stat(config.LandlockLauncher)
	abi, disabled := landlock.Support()
	// Where the gateway confines its instances with AppArmor, Landlock
	// keeps them apart (D26), as the gateway's supervisor decides it.
	needed := d.gw.Supervisor.Mode == "systemd" && supervisor.AppArmorConfines(d.gw.Supervisor.SELinux)
	add(doctor.Landlock(d.selected(), doctor.LandlockKernel{ABI: abi, Disabled: disabled}, launcherErr == nil, needed)...)
	add(doctor.Polkit(d.selected(), d.versions, nil)...)
	add(doctor.Snapper(d.selected(), doctor.SnapperConfigsDir, userGroups)...)
	if d.only == "" {
		add(d.principals())
		if !d.isolated {
			add(d.listings())
		}
		_, notifyErr := os.Stat(doctor.NotifyAgent)
		add(doctor.ApprovalReach(d.gw, notifyErr == nil, d.cockpit()))
		_, actionErr := os.Stat(doctor.PolkitAction)
		add(doctor.OwnApprovals(d.gw, actionErr == nil))
		add(d.approverGroups()...)
	}
	return rs
}

// selected returns the servers to check (-server, or all).
func (d *doctorRun) selected() map[string]*config.Backend {
	if d.only == "" {
		return d.backends
	}
	return map[string]*config.Backend{d.only: d.backends[d.only]}
}

func (d *doctorRun) configuration(path string) doctor.Result {
	r := doctor.Result{Check: "configuration"}
	gw, used, err := config.Resolve(path)
	if err != nil {
		r.Status, r.Summary = doctor.Fail, err.Error()
		return r
	}
	if used == "" {
		used = "built-in defaults"
	}
	backends, err := config.LoadBackends(gw.VendorServersDir, gw.ServersDir)
	if err != nil {
		// The running gateway keeps the definitions it had (it reports
		// that as its status); the other checks go on without servers.
		d.gw, d.backends = gw, map[string]*config.Backend{}
		r.Status, r.Summary = doctor.Fail, "server definitions: "+err.Error()
		r.Details = []string{"a running gateway keeps serving the definitions it loaded before; fix the file, and it reloads by itself"}
		return r
	}
	d.gw, d.backends = gw, backends
	if err := config.CheckSignIn(gw, backends); err != nil {
		r.Status, r.Summary = doctor.Fail, err.Error()
		r.Details = []string{"set http.listen and http.audience (user guide, chapter 3, Remote access), or remove sign_in"}
		return r
	}
	r.Status = doctor.OK
	r.Summary = used
	if n := len(gw.DropIns); n > 0 {
		names := make([]string, n)
		for i, p := range gw.DropIns {
			names[i] = filepath.Base(p)
		}
		r.Summary += fmt.Sprintf(" with %d drop-in(s) (%s: %s)", n, config.DefaultDropInDir, strings.Join(names, ", "))
	}
	r.Summary += fmt.Sprintf(", %d servers", len(backends))
	if len(backends) > 0 {
		r.Summary += " (" + strings.Join(slices.Sorted(maps.Keys(backends)), ", ") + ")"
	}
	r.Details = append(r.Details, gw.Warnings...)
	for _, name := range slices.Sorted(maps.Keys(backends)) {
		for _, w := range backends[name].Warnings {
			r.Details = append(r.Details, name+": "+w)
		}
	}
	if len(r.Details) > 0 {
		r.Status = doctor.Warn
	}
	return r
}

func (d *doctorRun) roleData() doctor.Result {
	r := doctor.Result{Check: "role data"}
	file, data, ignored, err := policydata.ReadOr(d.policyData, d.defaultData)
	if errors.Is(err, fs.ErrNotExist) {
		r.Status, r.Summary = doctor.Skip, d.policyData+" does not exist (policy from a bundle?): not checked"
		return r
	}
	shippedDefault := ""
	if file == d.defaultData {
		shippedDefault = fmt.Sprintf(" (the shipped default: %s has no role data)", filepath.Dir(d.policyData))
	}
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return skipOrFail(r, err)
		}
		r.Status, r.Summary = doctor.Fail, err.Error()
		r.Details = []string{"OPA keeps the role data it had; the file does not parse"}
		if errors.Is(err, policydata.ErrJSON) {
			r.Details = []string{"OPA has no role data from it, and the gateway denies every request until it is converted"}
		}
		d.rbacBroken = true
		return r
	}
	d.rbac, d.rbacFile = data, file
	var shipped map[string]string
	var problems []string
	if d.shipped != "" {
		if shipped, problems, err = policydata.ShippedRoles(d.shipped); err != nil {
			r.Status, r.Summary = doctor.Fail, err.Error()
			return r
		}
	}
	own, err := policydata.CheckWith(data, shipped)
	if err != nil {
		r.Status, r.Summary = doctor.Fail, err.Error()
		return r
	}
	problems = append(problems, own...)
	if len(problems) > 0 {
		r.Status, r.Summary, r.Details = doctor.Fail, fmt.Sprintf("%s: %d problems; the policy treats invalid data as absent", file, len(problems)), problems
		return r
	}
	r.Status, r.Summary = doctor.OK, fmt.Sprintf("%s valid (%d shipped roles known)%s", file, len(shipped), shippedDefault)
	if len(ignored) > 0 {
		r.Status = doctor.Warn
		for _, f := range ignored {
			r.Details = append(r.Details, fmt.Sprintf("%s is ignored: %s is in force; remove it, or merge what it has into %s", f, file, filepath.Base(file)))
		}
	}
	return r
}

// rendering checks that OPA has the role data in force: that
// mcp-policy-render wrote it (to d.rendered) as it now is, and that no
// file below the role data's directory is left out.
func (d *doctorRun) rendering() doctor.Result {
	r := doctor.Result{Check: "role data for OPA"}
	if d.rbacFile == "" {
		r.Status, r.Summary = doctor.Skip, "no role data read"
		return r
	}
	fix := "systemctl restart mcp-policy-render.service; journalctl -u mcp-policy-render.service"
	p, err := policydata.PlanRender(filepath.Dir(d.policyData), d.defaultData, d.shipped)
	if err != nil {
		return skipOrFail(r, err)
	}
	if _, err := os.Stat(d.rendered); errors.Is(err, fs.ErrNotExist) {
		r.Status, r.Summary, r.Details = doctor.Fail, d.rendered+" does not exist: OPA has no role data", []string{fix}
		return r
	}
	write, remove, err := p.Stale(d.rendered)
	if err != nil {
		return skipOrFail(r, err)
	}
	for _, f := range write {
		r.Details = append(r.Details, "not current: "+filepath.Join(d.rendered, f))
	}
	for _, f := range remove {
		r.Details = append(r.Details, "left over: "+filepath.Join(d.rendered, f))
	}
	if len(r.Details) > 0 {
		r.Status, r.Summary = doctor.Warn, "OPA decides by role data that is not the one in force"
		r.Details = append(r.Details, fix)
		return r
	}
	r.Status, r.Summary = doctor.OK, d.rendered+" is current"
	if len(p.Unloaded) > 0 {
		r.Status = doctor.Warn
		for _, f := range p.Unloaded {
			r.Details = append(r.Details, f+" is not loaded: only data.yaml is role data (a rule belongs in "+
				filepath.Dir(filepath.Dir(d.policyData))+")")
		}
	}
	return r
}

// jsonFiles names the files of the local policy in JSON that 1.6 read as
// configuration, no longer read since 1.7 (step 38): role data that would
// be in force and the data of custom Rego, each with the command that
// converts it. While one is left over the gateway denies every request.
func (d *doctorRun) jsonFiles() doctor.Result {
	r := doctor.Result{Check: "policy data in JSON"}
	rbac := filepath.Dir(d.policyData)
	files, err := policydata.JSONFiles(filepath.Dir(rbac), rbac)
	if err != nil {
		return skipOrFail(r, err)
	}
	if len(files) == 0 {
		r.Status, r.Summary = doctor.OK, "none: the role data and the policy data below "+filepath.Dir(rbac)+" are YAML"
		return r
	}
	r.Status = doctor.Fail
	r.Summary = fmt.Sprintf("%d file(s) in JSON, no longer read since %s: the gateway denies every request until they are converted",
		len(files), policydata.RemovedSince)
	for _, f := range files {
		r.Details = append(r.Details, f+": "+policydata.ConvertCommand(f))
	}
	return r
}

// services checks the units and asks the running gateway for its state.
func (d *doctorRun) services() []doctor.Result {
	var rs []doctor.Result
	if _, err := exec.LookPath("systemctl"); err == nil {
		for _, unit := range []string{"mcp-gateway.service", "mcp-opa.service"} {
			out, _ := exec.Command("systemctl", "is-active", unit).Output()
			state := strings.TrimSpace(string(out))
			if state == "" {
				state = "unknown (systemd not reachable)"
			}
			r := doctor.Result{Check: unit, Status: doctor.OK, Summary: state}
			if state != "active" {
				r.Status = doctor.Fail
				r.Details = []string{"journalctl -u " + unit + " shows why"}
			}
			rs = append(rs, r)
		}
	}
	if sock := d.gw.Approvals.ControlSocket; sock != "-" && !d.isolated {
		rs = append(rs, gatewayStatus(sock))
	}
	return rs
}

// gatewayStatus asks the running gateway for its version, whether it was
// updated since its start and whether its server definitions reloaded.
func gatewayStatus(sock string) doctor.Result {
	r := doctor.Result{Check: "gateway status"}
	var st struct {
		Version        string   `json:"version"`
		RestartPending bool     `json:"restart_pending"`
		ServersError   string   `json:"servers_error"`
		ConfigError    string   `json:"config_error"`
		RestartNeeded  []string `json:"restart_needed"`
	}
	if err := controlGet(sock, "/v1/status", &st); err != nil {
		return skipOrFail(r, err)
	}
	r.Status, r.Summary = doctor.OK, "running version "+orDash(st.Version)
	if st.RestartPending {
		r.Status = doctor.Warn
		r.Summary += "; updated since its start: systemctl restart mcp-gateway.service"
	}
	if st.ServersError != "" {
		r.Status = doctor.Warn
		r.Summary += "; server definitions not reloaded, it serves the previous ones"
		r.Details = append(r.Details, st.ServersError, "fix the file (mcp-gateway --check shows the problem); the gateway reloads by itself")
	}
	if st.ConfigError != "" {
		r.Status = doctor.Warn
		r.Summary += "; gateway.yaml not reloaded, it runs with the configuration it had"
		r.Details = append(r.Details, st.ConfigError, "fix the file (mcp-gateway --check shows the problem); the gateway reloads by itself")
	}
	if len(st.RestartNeeded) > 0 {
		r.Status = doctor.Warn
		r.Summary += "; gateway.yaml changes keys that take effect at the next start: systemctl restart mcp-gateway.service"
		r.Details = append(r.Details, "changed since the start: "+strings.Join(st.RestartNeeded, ", "))
	}
	return r
}

// tls checks the HTTP listener's certificate and key (doctor.TLS), as
// the gateway's account would read them. The key is readable by that
// account alone, so only root checks it.
func (d *doctorRun) tls() []doctor.Result {
	if d.gw.HTTP.Listen == "" {
		return nil
	}
	if d.isolated || !d.root {
		return []doctor.Result{{Check: "TLS", Status: doctor.Skip,
			Summary: "the key is the gateway's alone: mcp-gateway-admin doctor as root checks it"}}
	}
	acct, err := gatewayAccount()
	if err != nil {
		return []doctor.Result{{Check: "TLS", Status: doctor.Skip, Summary: err.Error()}}
	}
	var types func(string) (string, error)
	if supervisor.SELinuxEnabled() {
		types = fileType
	}
	return doctor.TLS(d.gw.HTTP, acct, types, time.Now())
}

// firewall checks that firewalld lets remote clients reach the HTTP
// listener (doctor.Firewall); firewall-cmd needs root.
func (d *doctorRun) firewall() []doctor.Result {
	if d.gw.HTTP.Listen == "" {
		return nil
	}
	if _, err := exec.LookPath("firewall-cmd"); err != nil {
		return nil
	}
	if d.isolated || !d.root {
		return []doctor.Result{{Check: "firewall", Status: doctor.Skip,
			Summary: "firewall-cmd needs root: mcp-gateway-admin doctor as root checks it"}}
	}
	return doctor.Firewall(d.gw.HTTP.Listen, func(args ...string) (string, error) {
		out, err := exec.Command("firewall-cmd", args...).Output()
		return string(out), err
	})
}

// stateFiles finds files in the gateway's state directory that its
// account does not own, usually left by running the gateway as root: the
// service then fails to read them at start. (/run/mcp-gateway also holds
// OPA's socket; the gateway replaces a stale socket of its own whoever
// owns it.)
func (d *doctorRun) stateFiles() doctor.Result {
	r := doctor.Result{Check: "state files"}
	u, err := user.Lookup(statedir.User)
	if err != nil {
		r.Status, r.Summary = doctor.Skip, "no "+statedir.User+" account"
		return r
	}
	uid, _ := strconv.ParseUint(u.Uid, 10, 32)
	dir := d.gw.StateDir
	foreign, err := statedir.ForeignFiles(dir, uint32(uid))
	if err != nil && d.isolated && errors.Is(err, fs.ErrPermission) {
		r.Status, r.Summary = doctor.Skip, dir+" is the gateway's alone (0700), and this server has no capabilities: mcp-gateway-admin doctor as root checks it"
		return r
	}
	if err != nil {
		return skipOrFail(r, err)
	}
	for _, f := range foreign {
		r.Details = append(r.Details, f.String())
	}
	if len(r.Details) > 0 {
		r.Status = doctor.Fail
		r.Summary = fmt.Sprintf("not owned by %s: %d (was the gateway run as root?); the service fails to read them: chown -R %s: %s",
			statedir.User, len(r.Details), statedir.User, dir)
		return r
	}
	r.Status, r.Summary = doctor.OK, dir+" owned by "+statedir.User
	return r
}

// opa asks OPA for a decision a principal named mcp-doctor would get.
func (d *doctorRun) opa() doctor.Result {
	r := doctor.Result{Check: "policy"}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	opa := pep.NewOPA(d.gw.Policy.OPASocket, 5*time.Second)
	dec, err := opa.Decide(ctx, pep.Input{
		Principal: principal.Principal{Sub: "mcp-doctor", Transport: principal.TransportInternal},
		Action:    "tools.call",
		Resource:  pep.Resource{Server: "mcp-doctor", Kind: "tool", Name: "probe"},
	})
	if err != nil {
		if errors.Is(err, fs.ErrPermission) && !d.root {
			r.Status, r.Summary = doctor.Skip, "OPA's socket needs root"
			return r
		}
		r.Status, r.Summary = doctor.Fail, "OPA does not decide: "+err.Error()
		r.Details = []string{"every request is denied while this fails; journalctl -u mcp-opa.service"}
		return r
	}
	if err := dec.Validate(); err != nil {
		r.Status, r.Summary = doctor.Fail, "OPA's decision is invalid: "+err.Error()
		return r
	}
	r.Status, r.Summary = doctor.OK, fmt.Sprintf("OPA decides (%s for an unknown principal)", dec.Effect)
	return r
}

// servers starts each server once and checks the role data against the
// tools it has.
func (d *doctorRun) servers() []doctor.Result {
	sel := d.selected()
	if d.noStart {
		return []doctor.Result{{Check: "servers", Status: doctor.Skip, Summary: "not started (-no-start)"}}
	}
	if d.gw.Supervisor.Mode == "systemd" && !d.root {
		return []doctor.Result{{Check: "servers", Status: doctor.Skip, Summary: "starting servers through systemd needs root"}}
	}
	launcher, err := supervisor.NewLauncher(d.log, d.gw.Supervisor)
	if err != nil {
		return []doctor.Result{{Check: "servers", Status: doctor.Fail, Summary: err.Error()}}
	}
	roleFiles := d.roleFiles()
	var rs []doctor.Result
	for _, name := range slices.Sorted(maps.Keys(sel)) {
		b := sel[name]
		if r := perUserResult(name, b); r != nil {
			rs = append(rs, *r)
			continue
		}
		r := doctor.Result{Check: "server " + name}
		ctx, cancel := context.WithTimeout(context.Background(), d.timeout)
		res, err := inspect.Start(ctx, launcher, b, principal.Discovery)
		cancel()
		if err != nil {
			d.failed = append(d.failed, name)
			r.Status, r.Summary = doctor.Fail, "does not start: "+err.Error()
			r.Details = []string{fmt.Sprintf("journalctl -u 'mcp-%s-*' shows its output; mcp-gateway-admin inspect --server %s for more", name, name)}
			rs = append(rs, r)
			continue
		}
		if d.versions == nil {
			d.versions = map[string]string{}
		}
		d.versions[name] = res.Server.Version
		if d.tools == nil {
			d.tools = map[string][]pep.Resource{}
		}
		for _, t := range res.Tools {
			d.tools[name] = append(d.tools[name], pep.Resource{Server: name, Kind: "tool", Name: t.Name, Privileged: b.Elevated()})
		}
		for _, it := range res.Prompts {
			d.tools[name] = append(d.tools[name], pep.Resource{Server: name, Kind: "prompt", Name: it.Name, Privileged: b.Elevated()})
		}
		r.Status = doctor.OK
		r.Summary = fmt.Sprintf("starts: %s %s, %d tools, %d prompts, %d resource templates",
			orDash(res.Server.Name), res.Server.Version, len(res.Tools), len(res.Prompts), len(res.ResourceTemplates))
		if len(res.Tools) == 0 {
			r.Status = doctor.Warn
			r.Summary += " (no tools)"
			r.Details = []string{fmt.Sprintf("see what it offers: mcp-gateway-admin inspect --server %s; a server may offer", name),
				"its tools only to root, which needs a privileged definition (chapter 4), or none without its configuration"}
		}
		rs = append(rs, r)
		if r := toolNotesResult(name, b.ToolNotes, res.Tools); r != nil {
			rs = append(rs, *r)
		}
		if len(roleFiles) > 0 && !d.rbacBroken {
			findings, err := inspect.CheckRoles(roleFiles, name, res)
			if err != nil {
				rs = append(rs, doctor.Result{Check: "roles " + name, Status: doctor.Fail, Summary: err.Error()})
				continue
			}
			var msgs []string
			for _, f := range findings {
				if f.Level == "error" {
					msgs = append(msgs, f.Message)
				}
			}
			if r := rolesResult(name, res.Server.Version, b.RunAs, msgs); r != nil {
				rs = append(rs, *r)
			}
		}
	}
	if d.rbacBroken {
		rs = append(rs, doctor.Result{Check: "roles", Status: doctor.Skip,
			Summary: "the servers' tools are not checked against the role data: it does not parse (see role data)"})
	}
	return rs
}

// perUserResult skips a server whose lists come from each user's own
// instance (discovery: instance, as for sign_in or the podman setup): an
// instance for no one may not start at all (no sign-in, no Podman
// socket) and would not tell whether a user's does.
func perUserResult(name string, b *config.Backend) *doctor.Result {
	if b.Discovery != config.DiscoveryInstance {
		return nil
	}
	return &doctor.Result{Check: "server " + name, Status: doctor.Skip,
		Summary: "not started: each user's own instance lists its tools (discovery: instance)",
		Details: []string{fmt.Sprintf("a user's first call starts theirs; journalctl -u 'mcp-%s-*' shows how it went", name)}}
}

// toolNotesResult warns about tool_notes of server name for tools it
// does not offer (a typo, or a tool of another version): such a note is
// never shown.
func toolNotesResult(name string, notes map[string]string, tools []inspect.Tool) *doctor.Result {
	unknown := inspect.UnknownNotes(tools, notes)
	if len(unknown) == 0 {
		return nil
	}
	return &doctor.Result{Check: "tool notes " + name, Status: doctor.Warn,
		Summary: fmt.Sprintf("tool_notes name tools %s does not offer: %s", name, strings.Join(unknown, ", ")),
		Details: []string{fmt.Sprintf("its tools: mcp-gateway-admin inspect --server %s; fix the names in its definition", name)}}
}

// rolesResult reports role permissions naming tools that server name (at
// version, running as runAs) did not offer, or nil if there are none. The
// two usual causes go into the details: a server that is not root may
// hide the tools only root can use, and another version of the server may
// name its tools differently than the roles expect.
func rolesResult(name, version, runAs string, msgs []string) *doctor.Result {
	if len(msgs) == 0 {
		return nil
	}
	server := name
	if version != "" {
		server += " " + version
	}
	account := runAs
	if account == config.DefaultRunAs {
		account = "the discovery account"
	}
	details := slices.Clone(msgs)
	if runAs != "root" {
		details = append(details, "a server not running as root may offer some tools only to root: roles for them need a "+
			"privileged definition of the server (chapter 4), and are reported here otherwise")
	}
	details = append(details, fmt.Sprintf("tools missing for any account usually mean another version of the server "+
		"than the roles were written for: compare with mcp-gateway-admin inspect --server %s", name))
	return &doctor.Result{Check: "roles " + name, Status: doctor.Warn,
		Summary: fmt.Sprintf("%d permissions name what %s does not offer to %s", len(msgs), server, account),
		Details: details}
}

// roleFiles are the role data and the shipped setups' roles.
func (d *doctorRun) roleFiles() []inspect.RoleFile {
	var files []inspect.RoleFile
	if d.rbac != nil {
		files = append(files, inspect.RoleFile{Name: d.rbacFile, Data: d.rbac})
	}
	if d.shipped != "" {
		dirs, _ := policydata.ShippedDirs(d.shipped)
		for _, dir := range dirs {
			if p, data, _, err := policydata.Read(filepath.Join(dir, policydata.Names[1])); err == nil {
				files = append(files, inspect.RoleFile{Name: p, Data: data})
			}
		}
	}
	return files
}

func (d *doctorRun) selinux() []doctor.Result {
	if !d.root {
		return []doctor.Result{{Check: "SELinux", Status: doctor.Skip, Summary: "reading the audit log needs root"}}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	raw, err := profile.ReadAudit(ctx)
	if err != nil {
		return []doctor.Result{{Check: "SELinux", Status: doctor.Skip, Summary: "reading the audit log: " + err.Error()}}
	}
	from, label := denialWindow(time.Now(), d.since, bootTime(), d.allBoots)
	denials, errs := profile.Parse(raw, from)
	d.denied, d.denialsRead = map[string]bool{}, true
	for _, x := range denials {
		d.denied[x.Source], d.denied[x.Target] = true, true
	}
	if d.only != "" {
		// The server's domain only (shared by the servers of that type).
		dom := d.backends[d.only].SELinuxType
		denials = slices.DeleteFunc(denials, func(x profile.Denial) bool { return x.Source != dom && x.Target != dom })
		errs = nil
	}
	return doctor.Denials(denials, errs, label)
}

// colorful reports whether to color the output for w: a terminal, unless
// NO_COLOR is set (https://no-color.org) or TERM is dumb.
func colorful(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok || os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	return err == nil
}

// denialWindow returns since when denials count, and how to name that:
// since ago, but not before the current boot (unless allBoots). Denials
// from before a reboot were made by the policy and labels of then; on
// transactional systems, a module installed with the packages takes
// effect at the next boot, so those denials are expected and gone.
func denialWindow(now time.Time, since time.Duration, boot time.Time, allBoots bool) (time.Time, string) {
	from := now.Add(-since)
	if !allBoots && boot.After(from) {
		return boot, boot.Format(time.DateTime) + " (the current boot; -previous-boots for earlier ones)"
	}
	return from, from.Format(time.DateTime)
}

// bootTime is when the system booted (btime in /proc/stat), or the zero
// time if unknown.
func bootTime() time.Time {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return time.Time{}
	}
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, "btime "); ok {
			if s, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
				return time.Unix(s, 0)
			}
		}
	}
	return time.Time{}
}

// approverGroups checks, when approval mail is on, that the doctor finds
// members in each approver group (group: rules) as the mail does: those
// the group lists, and the users whose primary group it is as far as NSS
// enumerates users, the gateway has seen them (principals.json in the
// state directory) or SSSD's InfoPipe finds them; it warns about members
// only InfoPipe finds while SSSD does not let the gateway ask it.
func (d *doctorRun) approverGroups() []doctor.Result {
	if d.gw.Notifications.Email.SMTP == "" || d.rbac == nil {
		return nil
	}
	var data struct {
		Approvers map[string][]string `json:"approvers"`
	}
	_ = json.Unmarshal(d.rbac, &data)
	var groups []string
	for _, rules := range data.Approvers {
		for _, rule := range rules {
			if g, ok := strings.CutPrefix(rule, "group:"); ok && !slices.Contains(groups, g) {
				groups = append(groups, g)
			}
		}
	}
	if len(groups) == 0 {
		return nil
	}
	slices.Sort(groups)
	seen, err := notify.LoadSeen(filepath.Join(d.gw.StateDir, "principals.json"))
	if err != nil {
		// Not root, or the gateway-admin server, which may not read the
		// state directory: whom the mail finds cannot be told.
		return []doctor.Result{{Check: "approver group " + strings.Join(groups, ", "), Status: doctor.Skip,
			Summary: "the users the gateway has seen cannot be read (mcp-gateway-admin doctor as root reads them): " + err.Error()}}
	}
	known := seen.Names()
	var out []doctor.Result
	for _, g := range groups {
		members, dir, err := notify.GroupMembers(context.Background(), g, known, d.infoPipe)
		// (sssd.conf is read only if the gateway's leave to ask matters.)
		allowed := len(dir.Names) == 0 || d.sssdAllowsGateway()
		out = append(out, approverGroupResult(g, members, dir, err, allowed, d.sssdConf))
	}
	return out
}

// approverGroupResult is the check of one approver group: its members as
// the doctor found them (dir: those SSSD's InfoPipe added), and whether
// SSSD lets the gateway ask InfoPipe too (sssdConf: its configuration).
func approverGroupResult(g string, members []string, dir notify.Directory, err error, allowed bool, sssdConf string) doctor.Result {
	r := doctor.Result{Check: "approver group " + g}
	switch {
	case err != nil:
		r.Status, r.Summary = doctor.Warn, "group "+g+" not found: approval mail reaches nobody through it"
		r.Details = []string{"fix the group: rule in the approvers of the role data, or create the group"}
	case len(dir.Names) > 0 && !allowed:
		// Found by the doctor (root), not by the gateway.
		r.Status = doctor.Warn
		r.Summary = fmt.Sprintf("approval mail misses %d of %d members of %s: SSSD's InfoPipe does not let %s ask for them",
			len(dir.Names), len(members), g, statedir.User)
		r.Details = []string{"users whose primary group it is, from SSSD's directories: " + strings.Join(dir.Names, ", "),
			"add " + statedir.User + " to allowed_uids in the [ifp] section of " + sssdConf + "/sssd.conf (with 0 for root), and restart sssd"}
	case len(members) == 0:
		r.Status, r.Summary = doctor.Warn, "approval mail finds nobody in "+g
		r.Details = []string{"users whose primary group it is are found only if NSS enumerates users (SSSD, LDAP: enumerate = true),",
			"through SSSD's InfoPipe (sssd-dbus, with " + statedir.User + " in allowed_uids of [ifp] in sssd.conf),",
			"or once they used the gateway; name them as user: approvers instead"}
		if dir.Err != nil && !errors.Is(dir.Err, notify.ErrNoInfoPipe) {
			r.Details = append(r.Details, dir.Err.Error())
		}
	default:
		r.Status, r.Summary = doctor.OK, fmt.Sprintf("approval mail reaches %d members of %s", len(members), g)
		if len(dir.Names) > 0 {
			r.Summary += fmt.Sprintf(" (%d through SSSD's InfoPipe)", len(dir.Names))
		}
	}
	if dir.Truncated {
		r.Details = append(r.Details, fmt.Sprintf("SSSD's search stopped at %d users: some whose primary group %s is may be missing", notify.MaxInfoPipeUsers, g))
		if r.Status == doctor.OK {
			r.Status = doctor.Warn
		}
	}
	return r
}

// sssdAllowsGateway reports whether SSSD's configuration (sssd.conf and
// conf.d/*.conf, the later winning) names the gateway's account, by name
// or uid, in allowed_uids of its [ifp] section.
func (d *doctorRun) sssdAllowsGateway() bool {
	files := []string{filepath.Join(d.sssdConf, "sssd.conf")}
	more, _ := filepath.Glob(filepath.Join(d.sssdConf, "conf.d", "*.conf"))
	slices.Sort(more)
	allowed := "0"
	for _, f := range append(files, more...) {
		if v, ok := iniValue(f, "ifp", "allowed_uids"); ok {
			allowed = v
		}
	}
	uid := ""
	if u, err := user.Lookup(statedir.User); err == nil {
		uid = u.Uid
	}
	for _, a := range strings.Split(allowed, ",") {
		a = strings.TrimSpace(a)
		if a == statedir.User || uid != "" && a == uid {
			return true
		}
	}
	return false
}

// iniValue returns key's value in section of an INI file (sssd.conf's
// format), and whether the file sets it.
func iniValue(path, section, key string) (string, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	var value string
	var found bool
	in := false
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || line[0] == '#' || line[0] == ';':
		case line[0] == '[':
			in = strings.TrimSpace(strings.Trim(line, "[]")) == section
		case in:
			if k, v, ok := strings.Cut(line, "="); ok && strings.TrimSpace(k) == key {
				value, found = strings.TrimSpace(v), true
			}
		}
	}
	return value, found
}

// principals finds members of the socket group without a role.
func (d *doctorRun) principals() doctor.Result {
	r := doctor.Result{Check: "principals"}
	group := d.gw.SocketGroup
	if group == "" || d.rbac == nil {
		r.Status, r.Summary = doctor.Skip, "no socket_group, or no role data"
		return r
	}
	members, err := groupMembers(group)
	if err != nil {
		r.Status, r.Summary = doctor.Skip, err.Error()
		return r
	}
	var data struct {
		Bindings doctor.Bindings `json:"bindings"`
	}
	_ = json.Unmarshal(d.rbac, &data)
	unbound := doctor.Unbound(members, userGroups, data.Bindings)
	if len(unbound) > 0 {
		r.Status = doctor.Warn
		r.Summary = fmt.Sprintf("%d of %d members of %s hold no role: they may connect but see no server", len(unbound), len(members), group)
		r.Details = []string{strings.Join(unbound, ", "),
			"bind them to a role (" + d.rolesWhere() + "), or remove them from " + group}
		return r
	}
	r.Status, r.Summary = doctor.OK, fmt.Sprintf("all %d members of %s hold a role (remote principals are not checked)", len(members), group)
	return r
}

// cockpit reports whether the gateway's Cockpit page is installed: hints
// name it only then (SLES 15 has no Cockpit).
func (d *doctorRun) cockpit() bool {
	_, err := os.Stat(doctor.CockpitPage)
	return err == nil
}

// rolesWhere says where roles are bound: Cockpit's Roles tab where it is
// installed, the role data in any case.
func (d *doctorRun) rolesWhere() string {
	if d.cockpit() {
		return "Cockpit's Roles tab, or bindings in " + d.policyData
	}
	return "bindings in " + d.policyData
}

// maxListingPrincipals bounds the principals the policy listing check
// decides for (a socket group from a directory may be large).
const maxListingPrincipals = 500

// listings decides a listing for each principal the role data binds a
// role to: the members of socket_group and the users bound by name, with
// their groups (as the gateway sees them), and a member of each bound
// group. The servers' tools are those of the servers that started; for
// the others, a probe tool exercises the wildcard permissions.
func (d *doctorRun) listings() doctor.Result {
	r := doctor.Result{Check: "policy listing"}
	if d.rbac == nil || d.rbacBroken {
		r.Status, r.Summary = doctor.Skip, "no role data, or role data that does not parse"
		return r
	}
	if !d.root {
		r.Status, r.Summary = doctor.Skip, "OPA's socket needs root"
		return r
	}
	var data struct {
		Bindings doctor.Bindings `json:"bindings"`
	}
	_ = json.Unmarshal(d.rbac, &data)
	var names []string
	if d.gw.SocketGroup != "" {
		names, _ = groupMembers(d.gw.SocketGroup)
	}
	names = append(names, slices.Sorted(maps.Keys(data.Bindings.Users))...)
	var ps []doctor.ListingPrincipal
	seen := map[string]bool{}
	for _, n := range names {
		if seen[n] {
			continue
		}
		seen[n] = true
		p := principal.Principal{Sub: n, Transport: principal.TransportUnix}
		if u, err := user.Lookup(n); err == nil {
			if uid, err := strconv.ParseUint(u.Uid, 10, 32); err == nil {
				if lp, err := authn.Local(transport.PeerCred{UID: uint32(uid)}); err == nil {
					p = lp
				}
			}
		}
		label := n
		if len(p.Groups) > 0 {
			label += " (groups " + strings.Join(p.Groups, ", ") + ")"
		}
		ps = append(ps, doctor.ListingPrincipal{Label: label, Principal: p})
	}
	for _, g := range slices.Sorted(maps.Keys(data.Bindings.Groups)) {
		ps = append(ps, doctor.ListingPrincipal{Label: "a member of " + g,
			Principal: principal.Principal{Sub: "mcp-doctor", Groups: []string{g}, Transport: principal.TransportUnix}})
	}
	if len(ps) > maxListingPrincipals {
		ps = ps[:maxListingPrincipals]
	}
	var rs []pep.Resource
	for _, name := range slices.Sorted(maps.Keys(d.backends)) {
		if t, ok := d.tools[name]; ok && len(t) > 0 {
			rs = append(rs, t...)
			continue
		}
		rs = append(rs, pep.Resource{Server: name, Kind: "tool", Name: doctor.ListingProbe, Privileged: d.backends[name].Elevated()})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	opa := pep.NewOPA(d.gw.Policy.OPASocket, 5*time.Second)
	return doctor.Listings(ctx, ps, rs, opa.Visible)
}

// groupMembers lists a group's members through NSS (getent; users whose
// primary group it is are not listed).
func groupMembers(group string) ([]string, error) {
	out, err := exec.Command("getent", "group", group).Output()
	if err != nil {
		return nil, fmt.Errorf("group %s not found", group)
	}
	fields := strings.Split(strings.TrimSpace(string(out)), ":")
	if len(fields) < 4 || fields[3] == "" {
		return nil, nil
	}
	return strings.Split(fields[3], ","), nil
}

// userGroups returns the names of a user's groups.
func userGroups(name string) []string {
	u, err := user.Lookup(name)
	if err != nil {
		return nil
	}
	ids, err := u.GroupIds()
	if err != nil {
		return nil
	}
	var out []string
	for _, id := range ids {
		if g, err := user.LookupGroupId(id); err == nil {
			out = append(out, g.Name)
		}
	}
	return out
}

// controlGet fetches a control API path.
func controlGet(sock, path string, v any) error {
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
	}}
	resp, err := c.Get("http://gw" + path)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", path, resp.Status)
	}
	return json.NewDecoder(resp.Body).Decode(v)
}

// skipOrFail: a permission error without root skips, anything else fails.
func skipOrFail(r doctor.Result, err error) doctor.Result {
	if errors.Is(err, fs.ErrPermission) && os.Geteuid() != 0 {
		r.Status, r.Summary = doctor.Skip, "needs root: "+err.Error()
		return r
	}
	r.Status, r.Summary = doctor.Fail, err.Error()
	return r
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// identity checks the HTTP listener's identity provider, the approval
// page's client there and the approval webhooks' receivers, as the
// gateway reaches them (directly, not through a proxy). The gateway-admin server has no network: it says so.
func (d *doctorRun) identity() []doctor.Result {
	if d.gw.HTTP.Listen == "" && len(d.gw.Approvals.Webhooks) == 0 {
		return nil
	}
	if d.isolated && d.gw.HTTP.Listen == "" {
		return []doctor.Result{{Check: "webhooks", Status: doctor.Skip,
			Summary: "the gateway-admin server has no network (network: false): mcp-gateway-admin doctor checks the webhooks"}}
	}
	if d.isolated {
		return []doctor.Result{{Check: "identity provider", Status: doctor.Skip,
			Summary: "the gateway-admin server has no network (network: false): mcp-gateway-admin doctor checks the identity provider, the approval page's client and the webhooks"}}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*identityTimeout)
	defer cancel()
	client := &http.Client{Timeout: identityTimeout, Transport: &http.Transport{Proxy: nil}}
	var rs []doctor.Result
	if d.gw.HTTP.Listen != "" {
		rs = httpsetup.IdentityProvider(ctx, d.gw.HTTP, client)
	}
	if d.gw.PageEnabled() {
		rs = append(rs, httpsetup.ApprovalPage(ctx, d.gw, client, d.root))
	}
	return append(rs, doctor.Webhooks(ctx, d.gw, client, d.root)...)
}

// identityTimeout bounds each request to the identity provider.
const identityTimeout = 10 * time.Second
