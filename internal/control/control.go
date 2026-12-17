// Package control serves the gateway's control API to local users over a
// unix socket: pending approvals (decide on them), grants (list, revoke),
// backend servers and their instances (list, stop) and the policy status.
// Callers are identified by kernel peer credentials, so a Cockpit
// page talking to the socket through cockpit.http({unix: ...}) acts as
// the logged-in Cockpit user. What a caller may see and do is decided by
// policy (data.mcp.approvals: by default their own approvals and grants,
// and everyone's for the admin role).
//
// API (JSON):
//
//	GET    /v1/whoami
//	GET    /v1/status           {"version": "0.4.0", "restart_pending": true} after an update,
//	                            "servers_error" when servers.d could not be reloaded,
//	                            "config_error" when gateway.yaml could not be,
//	                            "restart_needed": keys of gateway.yaml changed since the start,
//	                            "config_reloads": how often gateway.yaml was reloaded since,
//	                            "replica" and "replicas": with several replicas, the one that
//	                            answers and the live ones
//	GET    /v1/approvals
//	GET    /v1/approvals/{id}
//	POST   /v1/approvals/{id}   {"decision": "approve"|"deny", "scope": "session", "via": "cli"}
//	GET    /v1/grants
//	DELETE /v1/grants/{id}      ?via=cli
//	GET    /v1/servers          registry, with the instances the caller may see
//	DELETE /v1/instances/{id}   stop an instance
//	GET    /v1/tasks            the agents' tasks the caller may see (running and kept)
//	POST   /v1/tasks/{id}/cancel  cancel a task: its call is cancelled as by its agent
//	GET    /v1/policy           active policy bundles and their revisions, roles shipped by server setups
//	POST   /v1/policy/whatif    role data → the decisions it would change
//	GET    /v1/events           server-sent events: approvals the caller may decide on
//	GET    /v1/metrics          metrics in the Prometheus text format (root only)
//	GET    /v1/doctor           the doctor's checks in the gateway (container mode), as last run
//	POST   /v1/doctor           run them now
//
// The approval page serves the same Handler on the HTTPS listener below
// /console/api/v1/ (the console, internal/approvalpage/console.go), to
// callers it signed in, which it passes in the request's context
// (WithCaller) instead of peer credentials.
//
// The fields of requests and responses are fixed in testdata/contract:
// within /v1, fields are only added (docs/architecture.md, decision D10).
package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/user"
	"slices"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/sdrahn/mcp-gateway/internal/broker"
	"github.com/sdrahn/mcp-gateway/internal/config"
	"github.com/sdrahn/mcp-gateway/internal/doctor"
	"github.com/sdrahn/mcp-gateway/internal/metrics"
	"github.com/sdrahn/mcp-gateway/internal/pep"
	"github.com/sdrahn/mcp-gateway/internal/principal"
	"github.com/sdrahn/mcp-gateway/internal/router"
	"github.com/sdrahn/mcp-gateway/internal/signin"
	"github.com/sdrahn/mcp-gateway/internal/transport"
	"github.com/sdrahn/mcp-gateway/internal/version"
)

// Instances lists and stops backend instances (router.Router).
type Instances interface {
	Instances() []router.InstanceInfo
	StopInstance(id string) bool
}

// Tasks lists and cancels the agents' tasks (router.Router).
type Tasks interface {
	Tasks() []router.TaskInfo
	CancelTask(id, by string) error
}

// Sessions lists and ends the gateway's clients (router.Router).
type Sessions interface {
	Sessions() []router.SessionInfo
	EndSession(id, by string) error
}

// PolicyStatus reports the policy OPA has activated (pep.OPA).
type PolicyStatus interface {
	Bundles(ctx context.Context) (map[string]string, error)
}

// ShippedRoleSource also lists the roles of the server setup packages
// (pep.OPA: data.mcp.profiles).
type ShippedRoleSource interface {
	ShippedRoles(ctx context.Context) (json.RawMessage, error)
}

// shippedRole is a role a server setup package ships, as GET /v1/policy
// shows it.
type shippedRole struct {
	Setup       string          `json:"setup"`
	Description string          `json:"description,omitempty"`
	Permissions json.RawMessage `json:"permissions"`
}

// PolicyReview answers "what changes?" for proposed role data (pep.OPA).
type PolicyReview interface {
	RoleData(ctx context.Context) (json.RawMessage, error)
	WhatIf(ctx context.Context, in pep.WhatIfInput) ([]pep.Change, error)
}

// Doctor runs the doctor's checks in the gateway (container mode; the
// doctor in the gateway, cmd/mcp-gateway/selfcheck.go).
type Doctor interface {
	// Report returns the last results, running the checks first if they
	// never ran.
	Report(ctx context.Context) DoctorReport
	// Run runs the checks now.
	Run(ctx context.Context) DoctorReport
}

// DoctorReport is the body of GET and POST /v1/doctor.
type DoctorReport struct {
	// Checked is when the checks ran; Trigger what ran them: "start",
	// "reload" or "request".
	Checked time.Time `json:"checked"`
	Trigger string    `json:"trigger"`
	// Replica names the replica of several that ran the checks.
	Replica string          `json:"replica,omitempty"`
	Results []doctor.Result `json:"results"`
	// Unreachable, in a report of another replica, tells why it did not
	// answer (it has no results then).
	Unreachable string `json:"unreachable,omitempty"`
	// Replicas are the other replicas' reports, with several replicas.
	Replicas []DoctorReport `json:"replicas,omitempty"`
}

// Catalog lists what the MCP servers offer (router.Router).
type Catalog interface {
	Catalog(ctx context.Context) router.Catalog
}

type peerKey struct{}

// Server is the control API.
type Server struct {
	Broker *broker.Broker
	// Backends returns the server registry, which changes when servers.d
	// is reloaded; Instances and Policy are optional.
	Backends  func() map[string]*config.Backend
	Instances Instances
	// Tasks serves /v1/tasks; optional.
	Tasks Tasks
	// Sessions serves /v1/sessions; optional.
	Sessions Sessions
	Policy   PolicyStatus
	// Review and Catalog serve POST /v1/policy/whatif; both optional.
	Review  PolicyReview
	Catalog Catalog
	Log     *slog.Logger
	// Identify maps peer credentials to an approver; defaults to NSS.
	Identify func(transport.PeerCred) (broker.Approver, error)
	// LookupPrincipal resolves a notice's principal to its local account
	// (nil: NSS).
	LookupPrincipal func(name string) principal.Principal
	// RestartPending, if set, tells whether the gateway's program was
	// replaced (the package does not restart it on update).
	RestartPending func() bool
	// ServersError, if set, returns why the last reload of the server
	// definitions failed ("" when it did not): the gateway then serves
	// the definitions it had.
	ServersError func() string
	// ConfigError, if set, returns why the last reload of gateway.yaml
	// failed; RestartNeeded the keys changed since the start that take
	// effect at the next start only.
	ConfigError   func() string
	RestartNeeded func() []string
	// ConfigReloads counts the reloads of gateway.yaml since the start.
	ConfigReloads func() int
	// Doctor serves /v1/doctor; optional (a host's doctor is the
	// command, mcp-gateway-admin doctor).
	Doctor Doctor
	// Replicas, with several replicas, returns this one's name and the
	// live ones' (GET /v1/status); optional.
	Replicas func() (string, []string)
	// Metrics serves GET /v1/metrics; optional.
	Metrics *metrics.Registry
	// SignIns serves /v1/sign-ins; optional.
	SignIns SignIns
	// OwnPassword, if set, authenticates the user behind peer before an
	// approval of their own request that only the approver rule "self"
	// allows (approvals.self_needs_password, roadmap step 40): the
	// control socket identifies an account, and the account's agent runs
	// as it too. It returns nil when the user gave their password.
	OwnPassword func(ctx context.Context, peer transport.PeerCred, p broker.Pending) error

	stopping <-chan struct{} // closed when Serve's context ends

	// streams counts the open event streams, per caller (ReaderKey) and
	// in all (#413).
	streamsMu sync.Mutex
	streams   map[string]int
	streamsN  int
}

// Event streams a caller, and all callers, may have open at a time
// (GET /v1/events): each holds a subscription for as long as it is open,
// and a sign-in of the console's can open them from anywhere.
const (
	maxStreamsPerCaller = 8
	maxStreams          = 256
)

// openStream counts a new event stream of a; false when a, or all, have
// as many as they may.
func (s *Server) openStream(a broker.Approver) bool {
	s.streamsMu.Lock()
	defer s.streamsMu.Unlock()
	k := a.ReaderKey()
	if s.streamsN >= maxStreams || s.streams[k] >= maxStreamsPerCaller {
		return false
	}
	if s.streams == nil {
		s.streams = map[string]int{}
	}
	s.streams[k]++
	s.streamsN++
	return true
}

func (s *Server) closeStream(a broker.Approver) {
	s.streamsMu.Lock()
	defer s.streamsMu.Unlock()
	k := a.ReaderKey()
	if s.streams[k]--; s.streams[k] <= 0 {
		delete(s.streams, k)
	}
	s.streamsN--
}

// Serve serves the API on l until ctx ends.
func (s *Server) Serve(ctx context.Context, l *transport.UnixListener) error {
	s.stopping = ctx.Done() // ends event streams, which would delay Shutdown
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if uc, ok := c.(*transport.UnixConn); ok {
				return context.WithValue(ctx, peerKey{}, uc.Peer)
			}
			return ctx
		},
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	err := srv.Serve(listener{l})
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// listener adapts a transport.UnixListener to net.Listener.
type listener struct{ l *transport.UnixListener }

func (l listener) Accept() (net.Conn, error) { return l.l.Accept() }
func (l listener) Close() error              { return l.l.Close() }
func (l listener) Addr() net.Addr            { return &net.UnixAddr{Name: l.l.Addr(), Net: "unix"} }

// Handler returns the API handler. Requests must carry peer credentials
// in their context (see Serve); others are refused.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/whoami", s.with(func(w http.ResponseWriter, _ *http.Request, a broker.Approver) {
		writeJSON(w, http.StatusOK, a)
	}))
	mux.HandleFunc("GET /v1/status", s.with(func(w http.ResponseWriter, r *http.Request, a broker.Approver) {
		st := statusResponse{Version: version.Version, RestartPending: s.RestartPending != nil && s.RestartPending()}
		if s.ServersError != nil {
			st.ServersError = s.ServersError()
		}
		if s.ConfigError != nil {
			st.ConfigError = s.ConfigError()
		}
		// Why a change was refused quotes the files, which may hold what
		// not everyone should read: the text for those who see the
		// doctor's results (#413), that it was refused for the others.
		if (st.ServersError != "" || st.ConfigError != "") && !s.seesConfiguration(r.Context(), a) {
			for _, e := range []*string{&st.ServersError, &st.ConfigError} {
				if *e != "" {
					*e = "the last change was refused (the doctor, and those who may review policy changes, see why)"
				}
			}
		}
		if s.RestartNeeded != nil {
			st.RestartNeeded = s.RestartNeeded()
		}
		if s.ConfigReloads != nil {
			st.ConfigReloads = s.ConfigReloads()
		}
		if s.Replicas != nil {
			st.Replica, st.Replicas = s.Replicas()
		}
		writeJSON(w, http.StatusOK, st)
	}))
	mux.HandleFunc("GET /v1/approvals", s.with(func(w http.ResponseWriter, r *http.Request, a broker.Approver) {
		writeJSON(w, http.StatusOK, s.Broker.ListPending(r.Context(), a))
	}))
	mux.HandleFunc("GET /v1/approvals/{id}", s.with(func(w http.ResponseWriter, r *http.Request, a broker.Approver) {
		p, err := s.Broker.GetPending(r.Context(), a, r.PathValue("id"))
		if err != nil {
			writeError(w, http.StatusNotFound, "no such approval")
			return
		}
		writeJSON(w, http.StatusOK, p)
	}))
	mux.HandleFunc("POST /v1/approvals/{id}", s.with(s.resolve))
	mux.HandleFunc("GET /v1/grants", s.with(func(w http.ResponseWriter, r *http.Request, a broker.Approver) {
		writeJSON(w, http.StatusOK, s.Broker.ListGrants(r.Context(), a))
	}))
	mux.HandleFunc("DELETE /v1/grants/{id}", s.with(func(w http.ResponseWriter, r *http.Request, a broker.Approver) {
		if err := s.Broker.RevokeGrantVia(r.Context(), a, r.PathValue("id"), viaOf(r, r.URL.Query().Get("via"))); err != nil {
			writeError(w, http.StatusNotFound, "no such grant")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	mux.HandleFunc("GET /v1/servers", s.with(s.servers))
	mux.HandleFunc("DELETE /v1/instances/{id}", s.with(s.stopInstance))
	mux.HandleFunc("GET /v1/tasks", s.with(s.tasks))
	mux.HandleFunc("GET /v1/sessions", s.with(s.sessions))
	mux.HandleFunc("GET /v1/sessions/history", s.with(s.sessionHistory))
	mux.HandleFunc("DELETE /v1/sessions/{id}", s.with(s.endSession))
	mux.HandleFunc("POST /v1/tasks/{id}/cancel", s.with(s.cancelTask))
	mux.HandleFunc("GET /v1/sign-ins", s.with(s.signIns))
	mux.HandleFunc("DELETE /v1/sign-ins/{server}", s.with(s.signOut))
	mux.HandleFunc("GET /v1/policy", s.with(s.policy))
	mux.HandleFunc("POST /v1/policy/whatif", s.with(s.whatIf))
	mux.HandleFunc("POST /v1/notices", s.with(s.postNotice))
	mux.HandleFunc("GET /v1/notices", s.with(func(w http.ResponseWriter, r *http.Request, a broker.Approver) {
		writeJSON(w, http.StatusOK, s.Broker.ListNotices(r.Context(), a))
	}))
	mux.HandleFunc("POST /v1/notices/{id}/dismiss", s.with(func(w http.ResponseWriter, r *http.Request, a broker.Approver) {
		if err := s.Broker.DismissNotice(r.Context(), a, r.PathValue("id")); err != nil {
			writeError(w, http.StatusNotFound, "no such notice")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	mux.HandleFunc("GET /v1/reviews", s.with(func(w http.ResponseWriter, r *http.Request, a broker.Approver) {
		writeJSON(w, http.StatusOK, s.Broker.ListReviews(r.Context(), a))
	}))
	mux.HandleFunc("GET /v1/reviews/{id}", s.with(func(w http.ResponseWriter, r *http.Request, a broker.Approver) {
		rv, err := s.Broker.GetReview(r.Context(), a, r.PathValue("id"))
		if err != nil {
			writeError(w, http.StatusNotFound, "no such review")
			return
		}
		writeJSON(w, http.StatusOK, rv)
	}))
	mux.HandleFunc("POST /v1/reviews/{id}", s.with(s.judge))
	mux.HandleFunc("GET /v1/events", s.with(s.events))
	mux.HandleFunc("GET /v1/metrics", s.with(s.metrics))
	mux.HandleFunc("GET /v1/doctor", s.with(s.doctor))
	mux.HandleFunc("POST /v1/doctor", s.with(s.doctor))
	return mux
}

// statusResponse is the body of GET /v1/status.
type statusResponse struct {
	// Version is the version of the running gateway.
	Version string `json:"version"`
	// RestartPending tells that the program was updated and the gateway
	// not yet restarted.
	RestartPending bool `json:"restart_pending"`
	// ServersError tells why the last reload of the server definitions
	// failed; the gateway serves the definitions it had.
	ServersError string `json:"servers_error,omitempty"`
	// ConfigError tells why the last reload of gateway.yaml failed; the
	// gateway runs with the configuration it had.
	ConfigError string `json:"config_error,omitempty"`
	// RestartNeeded lists the keys of gateway.yaml whose change takes
	// effect at the next start only.
	RestartNeeded []string `json:"restart_needed,omitempty"`
	// ConfigReloads counts the reloads of gateway.yaml since the start,
	// failed ones too; a command that changed it waits for it to grow.
	ConfigReloads int `json:"config_reloads"`
	// Replica names the replica of several that answers; Replicas are
	// the live ones, it among them, sorted.
	Replica  string   `json:"replica,omitempty"`
	Replicas []string `json:"replicas,omitempty"`
}

// policyResponse is the body of GET /v1/policy.
type policyResponse struct {
	Mode    string            `json:"mode"` // "directories" or "bundle"
	Bundles map[string]string `json:"bundles"`
	// ShippedRoles is missing if the policy engine cannot list them.
	ShippedRoles *map[string]shippedRole `json:"shipped_roles,omitempty"`
}

// whatIfResponse is the body of POST /v1/policy/whatif.
type whatIfResponse struct {
	Changes    []pep.Change      `json:"changes"`
	Principals int               `json:"principals"`
	Resources  int               `json:"resources"`
	Unchecked  map[string]string `json:"unchecked"`
}

// resolveRequest is the body of POST /v1/approvals/{id}.
type resolveRequest struct {
	Decision string `json:"decision"` // "approve" or "deny"
	Scope    string `json:"scope"`
	// Via names the way the decision came ("cockpit", "cli"), for the
	// audit; the caller names it, it authorizes nothing.
	Via string `json:"via,omitempty"`
}

// via is the way a decision came as the caller names it, for the audit:
// "cockpit" or "cli", "api" for anything else, "" for nothing.
func via(v string) string {
	switch v {
	case "", "cockpit", "cli":
		return v
	}
	return "api"
}

// errorResponse is the body of every error.
type errorResponse struct {
	Error string `json:"error"`
	// Code names a refusal a client handles (PasswordRequired).
	Code string `json:"code,omitempty"`
}

// doctor answers the doctor's results in the gateway, run anew on POST:
// to root, the gateway's own account (kubectl exec in its container,
// which reads all the gateway reads anyway) and those review_policy
// allows, as they name the gateway's files, issuers and servers'
// addresses.
// seesConfiguration reports whether a sees the doctor's results and why
// a change of the configuration was refused: root, the gateway's own
// account, and those data.mcp.approvals.review_policy allows.
func (s *Server) seesConfiguration(ctx context.Context, a broker.Approver) bool {
	own := !a.Remote && a.UID == uint32(os.Getuid())
	return a.Root() || own || s.Broker.MayReviewPolicy(ctx, a)
}

func (s *Server) doctor(w http.ResponseWriter, r *http.Request, a broker.Approver) {
	if s.Doctor == nil {
		writeError(w, http.StatusNotFound, "the gateway runs no checks of its own here: run mcp-gateway-admin doctor on its host")
		return
	}
	if !s.seesConfiguration(r.Context(), a) {
		writeError(w, http.StatusForbidden, "the doctor's results are for root and those data.mcp.approvals.review_policy allows")
		return
	}
	if r.Method == http.MethodPost {
		writeJSON(w, http.StatusOK, s.Doctor.Run(r.Context()))
		return
	}
	writeJSON(w, http.StatusOK, s.Doctor.Report(r.Context()))
}

// metrics writes the metrics, to root only: they count every
// principal's calls.
func (s *Server) metrics(w http.ResponseWriter, _ *http.Request, a broker.Approver) {
	if s.Metrics == nil {
		writeError(w, http.StatusNotFound, "no metrics")
		return
	}
	if !a.Root() {
		writeError(w, http.StatusForbidden, "metrics are for root")
		return
	}
	w.Header().Set("Content-Type", metrics.ContentType)
	_ = s.Metrics.WriteText(w)
}

// serverInfo is a registry entry as the API shows it (without command
// and environment, which may carry secrets).
// SignIns is what the control API needs of the sign-in manager
// (signin.Manager).
type SignIns interface {
	List() []signin.Entry
	PendingFor(uid uint32) []signin.PendingInfo
	SignOut(ctx context.Context, b *config.Backend, k signin.Key, by string) (found, revoked bool, err error)
}

// signInsResponse is the body of GET /v1/sign-ins.
type signInsResponse struct {
	// SignIns are the sign-ins the caller may see and end.
	SignIns []signin.Entry `json:"sign_ins"`
	// Pending are the caller's own sign-ins waiting for them to open the
	// link.
	Pending []signin.PendingInfo `json:"pending"`
}

// signOutResponse is the body of DELETE /v1/sign-ins/{server}.
type signOutResponse struct {
	SignedOut int `json:"signed_out"`
	// Revoked counts the sign-ins the authorization server revoked; the
	// others' tokens were only deleted (it offers no revocation, or
	// failed).
	Revoked int `json:"revoked"`
}

type serverInfo struct {
	Name        string           `json:"name"`
	SELinuxType string           `json:"selinux_type"`
	Isolation   config.Isolation `json:"isolation"`
	Network     bool             `json:"network"`
	// NetworkView is network_view: "none" or "host".
	NetworkView string `json:"network_view"`
	// Requires are the paths that must exist for a principal
	// (requires).
	Requires   []string `json:"requires,omitempty"`
	RunAs      string   `json:"run_as"`
	Privileged bool     `json:"privileged,omitempty"`
	// Capabilities are those the server's instances keep
	// (sandbox.capabilities).
	Capabilities []string `json:"capabilities,omitempty"`
	// ReadDevices are the device classes its instances read
	// (sandbox.read_devices).
	ReadDevices []string `json:"read_devices,omitempty"`
	// SignIn marks a server each principal signs in to (sign_in).
	SignIn bool `json:"sign_in,omitempty"`
	// Landlock marks a server whose definition restricts its instances
	// with Landlock (landlock).
	Landlock bool `json:"landlock,omitempty"`
	// Removed marks a server whose definition went away while instances
	// of it still run (they stop once their calls are answered).
	Removed bool `json:"removed,omitempty"`
	// Discovered names the Service a server discovered in the cluster
	// comes from (server_discovery); absent for a server file's.
	Discovered *config.Discovered    `json:"discovered,omitempty"`
	Instances  []router.InstanceInfo `json:"instances"`
}

func (s *Server) servers(w http.ResponseWriter, r *http.Request, a broker.Approver) {
	byServer := map[string][]router.InstanceInfo{}
	if s.Instances != nil {
		for _, in := range s.Instances.Instances() {
			if s.Broker.MayManageInstance(r.Context(), a, in.Server, in.UID) {
				byServer[in.Server] = append(byServer[in.Server], in)
			}
		}
	}
	out := []serverInfo{}
	var backends map[string]*config.Backend
	if s.Backends != nil {
		backends = s.Backends()
	}
	for name, b := range backends {
		insts := byServer[name]
		if insts == nil {
			insts = []router.InstanceInfo{}
		}
		out = append(out, serverInfo{Name: name, SELinuxType: b.SELinuxType, Isolation: b.Isolation,
			Network: b.Network, NetworkView: b.NetworkView, Requires: b.Requires, RunAs: b.RunAs, Privileged: b.Privileged, Capabilities: b.Sandbox.Capabilities, ReadDevices: b.Sandbox.ReadDevices, SignIn: b.SignIn != nil,
			Landlock: b.Landlock != nil, Discovered: b.Discovered, Instances: insts})
	}
	for name, insts := range byServer {
		if _, ok := backends[name]; !ok {
			out = append(out, serverInfo{Name: name, Removed: true, Instances: insts})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) signIns(w http.ResponseWriter, r *http.Request, a broker.Approver) {
	out := signInsResponse{SignIns: []signin.Entry{}, Pending: []signin.PendingInfo{}}
	if s.SignIns != nil {
		for _, e := range s.SignIns.List() {
			if s.Broker.MayManageSignIn(r.Context(), a, e.Server, e.Principal.UID) {
				out.SignIns = append(out.SignIns, e)
			}
		}
		// Pending sign-ins are the caller's own, by local uid: none for
		// an approver without a local account, whose UID is 0 but not
		// root's (#408).
		if !a.NoUID {
			if p := s.SignIns.PendingFor(a.UID); p != nil {
				out.Pending = p
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// signOut ends sign-ins to a server: the caller's own, or with
// ?principal=<sub> (and optionally transport and iss) another
// principal's, as the approver rules allow.
func (s *Server) signOut(w http.ResponseWriter, r *http.Request, a broker.Approver) {
	server := r.PathValue("server")
	var b *config.Backend
	if s.Backends != nil {
		b = s.Backends()[server]
	}
	if s.SignIns == nil || b == nil {
		writeError(w, http.StatusNotFound, "no such sign-in")
		return
	}
	q := r.URL.Query()
	n, revoked := 0, 0
	for _, e := range s.SignIns.List() {
		if e.Server != server {
			continue
		}
		if sub := q.Get("principal"); sub != "" {
			if e.Principal.Sub != sub || (q.Has("transport") && string(e.Principal.Transport) != q.Get("transport")) ||
				(q.Has("iss") && e.Principal.Issuer != q.Get("iss")) {
				continue
			}
		} else if a.NoUID || e.Principal.UID == nil || *e.Principal.UID != a.UID {
			continue
		}
		if !s.Broker.MayManageSignIn(r.Context(), a, server, e.Principal.UID) {
			continue
		}
		ok, rev, err := s.SignIns.SignOut(r.Context(), b, e.Principal, a.Name)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if rev {
			revoked++
		}
		if ok {
			n++
			if s.Log != nil {
				s.Log.Info("signed out via control API", "server", server, "principal", e.Principal.Sub, "by", a.Name)
			}
		}
	}
	if n == 0 {
		writeError(w, http.StatusNotFound, "no such sign-in")
		return
	}
	writeJSON(w, http.StatusOK, signOutResponse{SignedOut: n, Revoked: revoked})
}

func (s *Server) stopInstance(w http.ResponseWriter, r *http.Request, a broker.Approver) {
	id := r.PathValue("id")
	if s.Instances != nil {
		for _, in := range s.Instances.Instances() {
			if in.ID == id && s.Broker.MayManageInstance(r.Context(), a, in.Server, in.UID) {
				if in.Privileged && in.Busy {
					writeError(w, http.StatusConflict, "a call to this privileged server is running; it stops when the call ends")
					return
				}
				if s.Instances.StopInstance(id) {
					if s.Log != nil {
						s.Log.Info("instance stopped via control API", "instance", id, "server", in.Server, "by", a.Name)
					}
					w.WriteHeader(http.StatusNoContent)
					return
				}
			}
		}
	}
	writeError(w, http.StatusNotFound, "no such instance")
}

// taskTarget is a task as approver rules see it.
func taskTarget(t router.TaskInfo) broker.TaskTarget {
	return broker.TaskTarget{Server: t.Server, Tool: t.Tool, Sub: t.Sub, Issuer: t.Issuer, UID: t.UID, Transport: t.Transport}
}

// tasks lists the tasks the caller may manage
// (data.mcp.approvals.manage_task: by default their own, and everyone's
// for the approvers named for the server), newest first.
func (s *Server) tasks(w http.ResponseWriter, r *http.Request, a broker.Approver) {
	out := []router.TaskInfo{}
	if s.Tasks != nil {
		for _, t := range s.Tasks.Tasks() {
			if s.Broker.MayManageTask(r.Context(), a, taskTarget(t)) {
				out = append(out, t)
			}
		}
	}
	slices.Reverse(out)
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) cancelTask(w http.ResponseWriter, r *http.Request, a broker.Approver) {
	id := r.PathValue("id")
	if s.Tasks != nil {
		for _, t := range s.Tasks.Tasks() {
			if t.ID != id || !s.Broker.MayManageTask(r.Context(), a, taskTarget(t)) {
				continue
			}
			switch err := s.Tasks.CancelTask(id, by(r, a)); {
			case err == nil:
				if s.Log != nil {
					s.Log.Info("task cancelled via control API", "task", id, "server", t.Server, "tool", t.Tool, "by", a.Name)
				}
				w.WriteHeader(http.StatusNoContent)
			case errors.Is(err, router.ErrTaskEnded):
				writeError(w, http.StatusConflict, "the task has ended")
			default:
				writeError(w, http.StatusNotFound, "no such task")
			}
			return
		}
	}
	writeError(w, http.StatusNotFound, "no such task")
}

// sessionTarget is a client as approver rules see it.
func sessionTarget(c router.SessionInfo) broker.SessionTarget {
	return broker.SessionTarget{Sub: c.Sub, Issuer: c.Issuer, UID: c.UID, Transport: c.Transport,
		Endpoint: c.Endpoint, Servers: c.Servers, Client: c.Client}
}

// sessions lists the clients the caller may manage
// (data.mcp.approvals.manage_session: by default their own, and
// everyone's for the approvers named for the endpoint's servers), newest
// first.
func (s *Server) sessions(w http.ResponseWriter, r *http.Request, a broker.Approver) {
	out := []router.SessionInfo{}
	if s.Sessions != nil {
		for _, c := range s.Sessions.Sessions() {
			if s.Broker.MayManageSession(r.Context(), a, sessionTarget(c)) {
				out = append(out, c)
			}
		}
	}
	slices.Reverse(out)
	writeJSON(w, http.StatusOK, out)
}

// History lists the clients connected between two times (router.Router
// implements it).
type History interface {
	History(since, until time.Time) []router.ClientRecord
}

// defaultHistoryWindow is the history's time frame without ?since.
const defaultHistoryWindow = 24 * time.Hour

// sessionHistory lists the clients connected at some time in
// [since, until] (RFC 3339; default the last 24 hours) that the caller may
// manage, as for the clients connected now (manage_session), newest
// first.
func (s *Server) sessionHistory(w http.ResponseWriter, r *http.Request, a broker.Approver) {
	until := time.Now()
	since := until.Add(-defaultHistoryWindow)
	for name, t := range map[string]*time.Time{"since": &since, "until": &until} {
		v := r.URL.Query().Get(name)
		if v == "" {
			continue
		}
		parsed, err := time.Parse(time.RFC3339, v)
		if err != nil {
			writeError(w, http.StatusBadRequest, name+": want a time as 2026-11-06T08:00:00Z (RFC 3339)")
			return
		}
		*t = parsed
	}
	if until.Before(since) {
		writeError(w, http.StatusBadRequest, "until is before since")
		return
	}
	out := []router.ClientRecord{}
	if h, ok := s.Sessions.(History); ok {
		for _, c := range h.History(since, until) {
			if s.Broker.MayManageSession(r.Context(), a, sessionTarget(c.SessionInfo)) {
				out = append(out, c)
			}
		}
	}
	slices.Reverse(out)
	writeJSON(w, http.StatusOK, out)
}

// endSession ends a client the caller may manage, as if it had gone.
func (s *Server) endSession(w http.ResponseWriter, r *http.Request, a broker.Approver) {
	id := r.PathValue("id")
	if s.Sessions != nil {
		for _, c := range s.Sessions.Sessions() {
			if c.ID != id || !s.Broker.MayManageSession(r.Context(), a, sessionTarget(c)) {
				continue
			}
			if s.Sessions.EndSession(id, by(r, a)) == nil {
				if s.Log != nil {
					s.Log.Info("session ended via control API", "session", id, "sub", c.Sub, "client", c.Client.Name, "by", a.Name)
				}
				w.WriteHeader(http.StatusNoContent)
				return
			}
			break
		}
	}
	writeError(w, http.StatusNotFound, "no such session")
}

func (s *Server) policy(w http.ResponseWriter, r *http.Request, _ broker.Approver) {
	if s.Policy == nil {
		writeError(w, http.StatusNotFound, "no policy status")
		return
	}
	bundles, err := s.Policy.Bundles(r.Context())
	if err != nil {
		writeError(w, http.StatusBadGateway, "policy engine unavailable")
		return
	}
	mode := "directories"
	if len(bundles) > 0 {
		mode = "bundle"
	}
	resp := policyResponse{Mode: mode, Bundles: bundles}
	if src, ok := s.Policy.(ShippedRoleSource); ok {
		raw, err := src.ShippedRoles(r.Context())
		if err != nil {
			writeError(w, http.StatusBadGateway, "policy engine unavailable")
			return
		}
		roles := map[string]shippedRole{}
		var setups map[string]struct {
			Roles map[string]shippedRole `json:"roles"`
		}
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &setups); err != nil {
				writeError(w, http.StatusBadGateway, "invalid shipped roles")
				return
			}
		}
		for setup, d := range setups {
			for name, role := range d.Roles {
				role.Setup = setup
				roles[name] = role
			}
		}
		resp.ShippedRoles = &roles
	}
	writeJSON(w, http.StatusOK, resp)
}

// maxRoleData bounds the proposed role data of POST /v1/policy/whatif.
const maxRoleData = 4 << 20

// whatIf answers which decisions proposed role data (the request body, as
// in rbac/data.json) would change, for the users and groups the current
// and the proposed bindings name, over what the MCP servers offer.
func (s *Server) whatIf(w http.ResponseWriter, r *http.Request, a broker.Approver) {
	if s.Review == nil || s.Catalog == nil {
		writeError(w, http.StatusNotFound, "no policy review")
		return
	}
	if !s.Broker.MayReviewPolicy(r.Context(), a) {
		writeError(w, http.StatusForbidden, "not allowed to review policy changes")
		return
	}
	proposed, err := io.ReadAll(io.LimitReader(r.Body, maxRoleData+1))
	if err != nil || len(proposed) > maxRoleData {
		writeError(w, http.StatusBadRequest, "role data missing or too large")
		return
	}
	var next roleBindings
	if err := json.Unmarshal(proposed, &next); err != nil {
		writeError(w, http.StatusBadRequest, "role data is not a JSON object: "+err.Error())
		return
	}
	current, err := s.Review.RoleData(r.Context())
	if err != nil {
		writeError(w, http.StatusBadGateway, "policy engine unavailable")
		return
	}
	var cur roleBindings
	if len(current) > 0 {
		_ = json.Unmarshal(current, &cur)
	}
	catalog := s.Catalog.Catalog(r.Context())
	in := pep.WhatIfInput{
		Principals: whatIfPrincipals(cur, next),
		Resources:  catalog.Resources,
		Proposed:   proposed,
	}
	changes, err := s.Review.WhatIf(r.Context(), in)
	if err != nil {
		if s.Log != nil {
			s.Log.Warn("policy review failed", "err", err)
		}
		writeError(w, http.StatusBadGateway, "policy review failed")
		return
	}
	sort.Slice(changes, func(i, j int) bool {
		ci, cj := changes[i], changes[j]
		if ci.Principal != cj.Principal {
			return ci.Principal < cj.Principal
		}
		if ci.Server != cj.Server {
			return ci.Server < cj.Server
		}
		if ci.Kind != cj.Kind {
			return ci.Kind < cj.Kind
		}
		return ci.Name < cj.Name
	})
	if changes == nil {
		changes = []pep.Change{}
	}
	writeJSON(w, http.StatusOK, whatIfResponse{
		Changes:    changes,
		Principals: len(in.Principals),
		Resources:  len(in.Resources),
		Unchecked:  catalog.Unchecked,
	})
}

// roleBindings is the part of the role data that names principals.
type roleBindings struct {
	Bindings struct {
		Users  map[string]json.RawMessage `json:"users"`
		Groups map[string]json.RawMessage `json:"groups"`
	} `json:"bindings"`
}

// whatIfPrincipals are the users and groups bound in either role data:
// users as the gateway would see them (local account: uid, groups and home
// from NSS; else a remote principal), groups as a member bound to nothing
// else.
func whatIfPrincipals(datas ...roleBindings) []pep.WhatIfPrincipal {
	users, groups := map[string]bool{}, map[string]bool{}
	for _, d := range datas {
		for u := range d.Bindings.Users {
			users[u] = true
		}
		for g := range d.Bindings.Groups {
			groups[g] = true
		}
	}
	var out []pep.WhatIfPrincipal
	for _, name := range sortedSet(users) {
		out = append(out, pep.WhatIfPrincipal{Label: "user:" + name, Principal: lookupPrincipal(name)})
	}
	for _, g := range sortedSet(groups) {
		out = append(out, pep.WhatIfPrincipal{Label: "group:" + g, Principal: principal.Principal{
			Groups: []string{g}, Transport: principal.TransportUnix,
		}})
	}
	return out
}

func lookupPrincipal(name string) principal.Principal {
	u, err := user.Lookup(name)
	if err != nil {
		return principal.Principal{Sub: name, Transport: principal.TransportHTTP}
	}
	p := principal.Principal{Sub: name, Home: u.HomeDir, Transport: principal.TransportUnix}
	if id, err := strconv.ParseUint(u.Uid, 10, 32); err == nil {
		uid := uint32(id)
		p.UID = &uid
	}
	if gids, err := u.GroupIds(); err == nil {
		for _, gid := range gids {
			if g, err := user.LookupGroupId(gid); err == nil {
				p.Groups = append(p.Groups, g.Name)
			}
		}
	}
	return p
}

func sortedSet(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// eventKeepAlive is the interval of SSE comments that keep idle event
// streams (and proxies) alive.
var eventKeepAlive = 25 * time.Second

// approvalEvent is one event of GET /v1/events.
type approvalEvent struct {
	// Type is "pending" or "resolved" (approvals), "notice" or
	// "notice-closed" (notices: expired, or dismissed by the caller).
	Type    string          `json:"type"`
	ID      string          `json:"id"`
	New     bool            `json:"new,omitempty"`
	Pending *broker.Pending `json:"pending,omitempty"`
	Notice  *broker.Notice  `json:"notice,omitempty"`
	Review  *broker.Review  `json:"review,omitempty"`
	URL     string          `json:"url,omitempty"` // the approval page
	// Reason and Decision, for "resolved": "policy" and "allow" or "deny"
	// when a policy change decided the call instead of a person.
	Reason   string `json:"reason,omitempty"`
	Decision string `json:"decision,omitempty"`
}

// verdictRequest is the body of POST /v1/reviews/{id}.
type verdictRequest struct {
	Verdict string `json:"verdict"`
	Reason  string `json:"reason"`
	Via     string `json:"via"`
}

// judge records the caller's verdict on a review item. A verdict "ok"
// on one's own call that only "self" lets them review needs their
// password, as approving one's own request does; "incident" does not.
func (s *Server) judge(w http.ResponseWriter, r *http.Request, a broker.Approver) {
	var body verdictRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body")
		return
	}
	id := r.PathValue("id")
	if body.Verdict == broker.VerdictOK && s.ownPassword(r) {
		own, err := s.Broker.ReviewOwnOnly(r.Context(), a, id)
		if err != nil {
			writeError(w, http.StatusNotFound, "no such review")
			return
		}
		if own {
			rv, err := s.Broker.GetReview(r.Context(), a, id)
			if err != nil {
				writeError(w, http.StatusNotFound, "no such review")
				return
			}
			peer, _ := r.Context().Value(peerKey{}).(transport.PeerCred)
			if err := s.OwnPassword(r.Context(), peer, rv.AsPending()); err != nil {
				s.log().Warn("review of one's own call refused: no password", "id", id, "reviewer", a.Name, "err", err)
				writeJSON(w, http.StatusForbidden, errorResponse{Code: PasswordRequired, Error: "judging your own call fine needs your password (approvals.self_needs_password): " +
					err.Error() + "; run mcp-gateway-admin reviews ok " + id + " in a terminal, use the approval page, or ask a reviewer"})
				return
			}
		}
	}
	rv, err := s.Broker.Judge(r.Context(), a, id, body.Verdict, body.Reason, viaOf(r, body.Via))
	switch {
	case errors.Is(err, broker.ErrNotFound):
		writeError(w, http.StatusNotFound, "no such review")
	case errors.Is(err, broker.ErrBadVerdict):
		writeError(w, http.StatusBadRequest, err.Error())
	case err != nil:
		writeError(w, http.StatusInternalServerError, "internal error")
	default:
		writeJSON(w, http.StatusOK, rv)
	}
}

// noticeRequest is the body of POST /v1/notices.
type noticeRequest struct {
	Principal string   `json:"principal"`
	Servers   []string `json:"servers"`
	Severity  string   `json:"severity"`
	Title     string   `json:"title"`
	Text      string   `json:"text"`
}

// postNotice posts a notice to the approvers of a principal: root, or
// whom post_notice allows.
func (s *Server) postNotice(w http.ResponseWriter, r *http.Request, a broker.Approver) {
	var body noticeRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body")
		return
	}
	// The principal as approver rules see it: its local account's uid,
	// if it has one ("self").
	p := broker.NoticePrincipal{Sub: body.Principal}
	if body.Principal != "" {
		p.UID = s.lookup(body.Principal).UID
	}
	n, err := s.Broker.PostNotice(r.Context(), a, broker.Notice{Principal: p, Servers: body.Servers,
		Severity: body.Severity, Title: body.Title, Text: body.Text})
	switch {
	case errors.Is(err, broker.ErrForbidden):
		writeError(w, http.StatusForbidden, "not allowed to post notices")
	case errors.Is(err, broker.ErrBadNotice):
		writeError(w, http.StatusBadRequest, err.Error())
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
	default:
		writeJSON(w, http.StatusCreated, n)
	}
}

// lookup resolves a principal's local account (LookupPrincipal, by
// default NSS).
func (s *Server) lookup(name string) principal.Principal {
	if s.LookupPrincipal != nil {
		return s.LookupPrincipal(name)
	}
	return lookupPrincipal(name)
}

// events streams the approvals the caller may decide on as server-sent
// events: first the pending ones, then changes. Desktop notification
// agents (mcp-gateway-notify) use it.
func (s *Server) events(w http.ResponseWriter, r *http.Request, a broker.Approver) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	if !s.openStream(a) {
		writeError(w, http.StatusTooManyRequests, fmt.Sprintf("too many event streams open (at most %d per caller, %d in all)", maxStreamsPerCaller, maxStreams))
		return
	}
	defer s.closeStream(a)
	ch, stop := s.Broker.Subscribe() // before listing: nothing is missed
	defer stop()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	sent := map[string]bool{}
	write := func(ev approvalEvent) bool {
		data, err := json.Marshal(ev)
		if err != nil {
			return true
		}
		if _, err := fmt.Fprintf(w, "event: approval\ndata: %s\n\n", data); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}
	for _, p := range s.Broker.ListPending(r.Context(), a) {
		sent[p.ID] = true
		if !write(approvalEvent{Type: "pending", ID: p.ID, Pending: &p, URL: s.Broker.ApprovalURL(p.ID)}) {
			return
		}
	}
	for _, n := range s.Broker.ListNotices(r.Context(), a) {
		sent[n.ID] = true
		if !write(approvalEvent{Type: "notice", ID: n.ID, Notice: &n, URL: s.Broker.NoticesURL()}) {
			return
		}
	}
	for _, rv := range s.Broker.ListReviews(r.Context(), a) {
		sent[rv.ID] = true
		if !write(approvalEvent{Type: "review", ID: rv.ID, Review: &rv, URL: s.Broker.ReviewURL(rv.ID)}) {
			return
		}
	}
	flusher.Flush()
	ping := time.NewTicker(eventKeepAlive)
	defer ping.Stop()
	for {
		select {
		case ev := <-ch:
			switch {
			case ev.Type == "pending" && s.Broker.MayApprove(r.Context(), a, *ev.Pending):
				sent[ev.ID] = true
				if !write(approvalEvent{Type: ev.Type, ID: ev.ID, New: ev.New, Pending: ev.Pending, URL: s.Broker.ApprovalURL(ev.ID)}) {
					return
				}
			case ev.Type == "resolved" && sent[ev.ID]:
				delete(sent, ev.ID)
				if !write(approvalEvent{Type: ev.Type, ID: ev.ID, Reason: ev.Reason, Decision: ev.Decision}) {
					return
				}
			case ev.Type == "pending" && sent[ev.ID]:
				// Shown, but not the caller's to decide any more (the
				// policy changed): gone for them.
				delete(sent, ev.ID)
				if !write(approvalEvent{Type: "resolved", ID: ev.ID}) {
					return
				}
			case ev.Type == "notice" && ev.Notice != nil && s.Broker.MayReadNotice(r.Context(), a, *ev.Notice):
				sent[ev.ID] = true
				if !write(approvalEvent{Type: ev.Type, ID: ev.ID, New: ev.New, Notice: ev.Notice, URL: s.Broker.NoticesURL()}) {
					return
				}
			case ev.Type == "review" && ev.Review != nil && s.Broker.MayReview(r.Context(), a, *ev.Review):
				sent[ev.ID] = true
				if !write(approvalEvent{Type: ev.Type, ID: ev.ID, New: ev.New, Review: ev.Review, URL: s.Broker.ReviewURL(ev.ID)}) {
					return
				}
			case ev.Type == "review-closed" && sent[ev.ID]:
				delete(sent, ev.ID)
				if !write(approvalEvent{Type: ev.Type, ID: ev.ID}) {
					return
				}
			case ev.Type == "notice-closed" && sent[ev.ID] && (ev.Reader == "" || ev.Reader == a.ReaderKey()):
				delete(sent, ev.ID)
				if !write(approvalEvent{Type: ev.Type, ID: ev.ID}) {
					return
				}
			}
		case <-ping.C:
			if _, err := io.WriteString(w, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case <-r.Context().Done():
			return
		case <-s.stopping:
			return
		}
	}
}

func (s *Server) resolve(w http.ResponseWriter, r *http.Request, a broker.Approver) {
	var body resolveRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body")
		return
	}
	if body.Decision != "approve" && body.Decision != "deny" {
		writeError(w, http.StatusBadRequest, `decision must be "approve" or "deny"`)
		return
	}
	if body.Decision == "approve" && s.ownPassword(r) {
		if !s.ownAuthenticated(w, r, a) {
			return
		}
	}
	g, err := s.Broker.ResolveVia(r.Context(), a, r.PathValue("id"), body.Decision == "approve", body.Scope, viaOf(r, body.Via))
	switch {
	case errors.Is(err, broker.ErrNotFound), errors.Is(err, broker.ErrForbidden):
		writeError(w, http.StatusNotFound, "no such approval")
	case errors.Is(err, broker.ErrBadScope):
		writeError(w, http.StatusBadRequest, "scope not offered")
	case err != nil:
		writeError(w, http.StatusInternalServerError, "internal error")
	case g == nil:
		w.WriteHeader(http.StatusNoContent)
	default:
		writeJSON(w, http.StatusOK, g)
	}
}

// PasswordRequired is the code of a refusal for want of the user's
// password (403): the approval is the caller's own, only "self" lets
// them decide it, and polkit did not authenticate them.
const PasswordRequired = "password_required"

// ownAuthenticated asks for the user's password before an approval of
// their own request that no other rule allows, and answers the request
// when it is not given; it reports whether the decision may go on.
// Denying needs no password: it costs the agent only its own call.
func (s *Server) ownAuthenticated(w http.ResponseWriter, r *http.Request, a broker.Approver) bool {
	id := r.PathValue("id")
	own, err := s.Broker.OwnOnly(r.Context(), a, id)
	if err != nil {
		writeError(w, http.StatusNotFound, "no such approval")
		return false
	}
	if !own {
		return true
	}
	p, err := s.Broker.GetPending(r.Context(), a, id)
	if err != nil {
		writeError(w, http.StatusNotFound, "no such approval")
		return false
	}
	peer, _ := r.Context().Value(peerKey{}).(transport.PeerCred)
	if err := s.OwnPassword(r.Context(), peer, p); err != nil {
		s.log().Warn("approval of one's own request refused: no password", "id", id, "approver", a.Name, "err", err)
		writeJSON(w, http.StatusForbidden, errorResponse{Code: PasswordRequired, Error: "approving your own request needs your password (approvals.self_needs_password): " + err.Error() +
			"; run mcp-gateway-admin approvals approve " + id + " in a terminal, decide on the approval page, or ask an approver"})
		return false
	}
	s.log().Info("approval of one's own request: password given", "id", id, "approver", a.Name)
	return true
}

func (s *Server) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.New(slog.DiscardHandler)
}

// with identifies the caller and passes them to h: the approver the
// context carries (WithCaller), else the peer credentials' account.
func (s *Server) with(h func(http.ResponseWriter, *http.Request, broker.Approver)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if c, ok := r.Context().Value(callerKey{}).(caller); ok {
			h(w, r, c.a)
			return
		}
		peer, ok := r.Context().Value(peerKey{}).(transport.PeerCred)
		if !ok {
			writeError(w, http.StatusForbidden, "no peer credentials")
			return
		}
		identify := s.Identify
		if identify == nil {
			identify = Identify
		}
		a, err := identify(peer)
		if err != nil {
			writeError(w, http.StatusForbidden, "unknown user")
			return
		}
		h(w, r, a)
	}
}

// WithPeer returns ctx carrying peer credentials, for serving the Handler
// through other means (tests).
func WithPeer(ctx context.Context, p transport.PeerCred) context.Context {
	return context.WithValue(ctx, peerKey{}, p)
}

type callerKey struct{}

// caller is an approver identified before the Handler, and the way its
// actions are audited.
type caller struct {
	a   broker.Approver
	via string
}

// WithCaller returns ctx carrying an approver identified elsewhere: the
// console's sign-in on the HTTPS listener (docs/architecture.md, section
// 5.12.7). The Handler takes it instead of peer credentials, audits its
// decisions with via, whatever a request names, and asks for no local
// password (approvals.self_needs_password): the identity provider
// authenticated it.
func WithCaller(ctx context.Context, a broker.Approver, via string) context.Context {
	return context.WithValue(ctx, callerKey{}, caller{a: a, via: via})
}

// viaOf is how r's decision is audited: the way of a caller WithCaller
// identified, else the way the request names (via).
func viaOf(r *http.Request, named string) string {
	if c, ok := r.Context().Value(callerKey{}).(caller); ok {
		return c.via
	}
	return via(named)
}

// by names the caller in the logs and audit records of what it stopped,
// cancelled or ended: "alice (control API)", "alice (console)".
func by(r *http.Request, a broker.Approver) string {
	if c, ok := r.Context().Value(callerKey{}).(caller); ok {
		return a.Name + " (" + c.via + ")"
	}
	return a.Name + " (control API)"
}

// ownPassword reports whether r's caller is asked for their password
// before approving their own request: callers of the control socket, if
// OwnPassword is set.
func (s *Server) ownPassword(r *http.Request) bool {
	if _, ok := r.Context().Value(callerKey{}).(caller); ok {
		return false
	}
	return s.OwnPassword != nil
}

// Identify resolves peer credentials through NSS.
func Identify(p transport.PeerCred) (broker.Approver, error) {
	u, err := user.LookupId(strconv.FormatUint(uint64(p.UID), 10))
	if err != nil {
		return broker.Approver{}, err
	}
	a := broker.Approver{Name: u.Username, UID: p.UID}
	if gids, err := u.GroupIds(); err == nil {
		for _, gid := range gids {
			if g, err := user.LookupGroupId(gid); err == nil {
				a.Groups = append(a.Groups, g.Name)
			}
		}
	}
	return a, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, errorResponse{Error: msg})
}
