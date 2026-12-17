package control

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sdrahn/mcp-gateway/internal/broker"
	"github.com/sdrahn/mcp-gateway/internal/config"
	"github.com/sdrahn/mcp-gateway/internal/metrics"
	"github.com/sdrahn/mcp-gateway/internal/pep"
	"github.com/sdrahn/mcp-gateway/internal/principal"
	"github.com/sdrahn/mcp-gateway/internal/router"
	"github.com/sdrahn/mcp-gateway/internal/signin"
	"github.com/sdrahn/mcp-gateway/internal/transport"
)

type nopElicitor struct{}

func (nopElicitor) SupportsForm() bool { return false }
func (nopElicitor) SupportsURL() bool  { return false }
func (nopElicitor) Elicit(context.Context, any) (broker.ElicitResult, error) {
	return broker.ElicitResult{}, errors.New("unsupported")
}
func (nopElicitor) Notify(string, any) {}

var users = map[uint32]broker.Approver{
	1001: {Name: "alice", UID: 1001},
	1002: {Name: "bob", UID: 1002},
}

func identify(p transport.PeerCred) (broker.Approver, error) {
	if a, ok := users[p.UID]; ok {
		return a, nil
	}
	return broker.Approver{}, errors.New("unknown")
}

// setup returns a server and a pending approval of alice's, whose
// outcome arrives on the returned channel.
func setup(t *testing.T) (*Server, string, chan *pep.Grant) {
	t.Helper()
	b, err := broker.New(broker.Options{Timeout: 5 * time.Second, OOB: true}) // no policy: self only
	if err != nil {
		t.Fatal(err)
	}
	uid := uint32(1001)
	in := pep.Input{
		Principal: principal.Principal{Sub: "alice", UID: &uid, SessionID: "s1"},
		Action:    "tools.call",
		Resource:  pep.Resource{Server: "fs", Kind: "tool", Name: "write_file"},
	}
	outcome := make(chan *pep.Grant, 1)
	go func() {
		g, _ := b.Approve(context.Background(), nopElicitor{}, in, pep.AskSpec{Channel: pep.ChannelOOB, Scopes: []string{"once", "session"}})
		outcome <- g
	}()
	var id string
	for i := 0; i < 200 && id == ""; i++ {
		if ps := b.ListPending(context.Background(), broker.Approver{UID: 0}); len(ps) > 0 {
			id = ps[0].ID
		}
		time.Sleep(5 * time.Millisecond)
	}
	if id == "" {
		t.Fatal("no pending approval")
	}
	return &Server{Broker: b, Identify: identify}, id, outcome
}

func call(t *testing.T, s *Server, uid uint32, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if uid != 0 {
		req = req.WithContext(WithPeer(req.Context(), transport.PeerCred{UID: uid}))
	}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	return rec
}

func TestNoPeer(t *testing.T) {
	s, _, _ := setup(t)
	if rec := call(t, s, 0, "GET", "/v1/approvals", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("got %d", rec.Code)
	}
	if rec := call(t, s, 4242, "GET", "/v1/approvals", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("unknown uid: %d", rec.Code)
	}
}

func TestWhoami(t *testing.T) {
	s, _, _ := setup(t)
	rec := call(t, s, 1001, "GET", "/v1/whoami", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"name":"alice"`) {
		t.Fatalf("got %d %s", rec.Code, rec.Body)
	}
}

func TestListAndGet(t *testing.T) {
	s, id, _ := setup(t)
	var ps []broker.Pending
	rec := call(t, s, 1001, "GET", "/v1/approvals", "")
	if err := json.Unmarshal(rec.Body.Bytes(), &ps); err != nil || len(ps) != 1 || ps[0].ID != id || ps[0].Name != "write_file" {
		t.Fatalf("alice: %s %v", rec.Body, err)
	}
	rec = call(t, s, 1002, "GET", "/v1/approvals", "")
	if strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("bob sees %s", rec.Body)
	}
	if rec := call(t, s, 1001, "GET", "/v1/approvals/"+id, ""); rec.Code != 200 {
		t.Fatalf("get: %d", rec.Code)
	}
	if rec := call(t, s, 1002, "GET", "/v1/approvals/"+id, ""); rec.Code != 404 {
		t.Fatalf("bob get: %d", rec.Code)
	}
}

func TestResolve(t *testing.T) {
	s, id, outcome := setup(t)
	for _, tc := range []struct {
		uid  uint32
		body string
		want int
	}{
		{1001, `{"decision":"maybe"}`, 400},
		{1001, `not json`, 400},
		{1001, `{"decision":"approve","scope":"forever"}`, 400},
		{1002, `{"decision":"approve","scope":"once"}`, 404},
	} {
		if rec := call(t, s, tc.uid, "POST", "/v1/approvals/"+id, tc.body); rec.Code != tc.want {
			t.Fatalf("%d %s: got %d %s", tc.uid, tc.body, rec.Code, rec.Body)
		}
	}
	rec := call(t, s, 1001, "POST", "/v1/approvals/"+id, `{"decision":"approve","scope":"session"}`)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"approved_by":"alice"`) {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	if g := <-outcome; g == nil || g.Scope != "session" {
		t.Fatalf("outcome %+v", g)
	}
	if rec := call(t, s, 1001, "POST", "/v1/approvals/"+id, `{"decision":"deny"}`); rec.Code != 404 {
		t.Fatalf("second decision: %d", rec.Code)
	}

	// The session grant is listed for alice, not bob, and alice can revoke it.
	var gs []pep.Grant
	rec = call(t, s, 1001, "GET", "/v1/grants", "")
	if err := json.Unmarshal(rec.Body.Bytes(), &gs); err != nil || len(gs) != 1 {
		t.Fatalf("grants: %s", rec.Body)
	}
	if rec := call(t, s, 1002, "DELETE", "/v1/grants/"+gs[0].ID, ""); rec.Code != 404 {
		t.Fatalf("bob revoke: %d", rec.Code)
	}
	if rec := call(t, s, 1001, "DELETE", "/v1/grants/"+gs[0].ID, ""); rec.Code != 204 {
		t.Fatalf("revoke: %d", rec.Code)
	}
}

func TestDeny(t *testing.T) {
	s, id, outcome := setup(t)
	if rec := call(t, s, 1001, "POST", "/v1/approvals/"+id, `{"decision":"deny"}`); rec.Code != 204 {
		t.Fatalf("deny: %d", rec.Code)
	}
	if g := <-outcome; g != nil {
		t.Fatalf("outcome %+v", g)
	}
}

// Approving one's own request, which only "self" allows here (no
// policy), needs the password; denying does not (roadmap step 40).
func TestOwnApprovalNeedsPassword(t *testing.T) {
	s, id, outcome := setup(t)
	var asked []string
	given := errors.New("polkit did not authenticate you")
	s.OwnPassword = func(_ context.Context, peer transport.PeerCred, p broker.Pending) error {
		asked = append(asked, fmt.Sprintf("%d %s %s/%s", peer.UID, p.ID, p.Server, p.Name))
		return given
	}
	rec := call(t, s, 1001, "POST", "/v1/approvals/"+id, `{"decision":"approve","scope":"once"}`)
	var e errorResponse
	if rec.Code != 403 || json.Unmarshal(rec.Body.Bytes(), &e) != nil || e.Code != PasswordRequired ||
		!strings.Contains(e.Error, "approving your own request needs your password") || !strings.Contains(e.Error, "polkit did not authenticate you") ||
		!strings.Contains(e.Error, "mcp-gateway-admin approvals approve "+id) {
		t.Fatalf("no password: %d %s", rec.Code, rec.Body)
	}
	if len(asked) != 1 || asked[0] != "1001 "+id+" fs/write_file" {
		t.Errorf("asked %v", asked)
	}
	// Still pending: someone else, or alice with her password, decides.
	if rec := call(t, s, 1001, "GET", "/v1/approvals/"+id, ""); rec.Code != 200 {
		t.Fatalf("after the refusal: %d", rec.Code)
	}
	// Another user's attempt is not found, and asks no one.
	if rec := call(t, s, 1002, "POST", "/v1/approvals/"+id, `{"decision":"approve","scope":"once"}`); rec.Code != 404 || len(asked) != 1 {
		t.Fatalf("bob: %d, asked %v", rec.Code, asked)
	}
	given = nil
	if rec := call(t, s, 1001, "POST", "/v1/approvals/"+id, `{"decision":"approve","scope":"once"}`); rec.Code != 200 {
		t.Fatalf("with the password: %d %s", rec.Code, rec.Body)
	}
	if g := <-outcome; g == nil {
		t.Fatal("not approved")
	}

	s, id, outcome = setup(t)
	asked = nil
	s.OwnPassword = func(context.Context, transport.PeerCred, broker.Pending) error {
		asked = append(asked, "deny")
		return errors.New("no")
	}
	if rec := call(t, s, 1001, "POST", "/v1/approvals/"+id, `{"decision":"deny"}`); rec.Code != 204 || len(asked) != 0 {
		t.Fatalf("deny: %d, asked %v", rec.Code, asked)
	}
	if g := <-outcome; g != nil {
		t.Fatal("approved")
	}
}

func TestServeOverUnixSocket(t *testing.T) {
	b, err := broker.New(broker.Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(t.TempDir(), "control.sock")
	l, err := transport.ListenUnix(sock, 0o660, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &Server{Broker: b} // real NSS identification of the peer
	go func() { _ = s.Serve(ctx, l) }()

	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", sock)
	}}}
	resp, err := client.Get("http://control/v1/whoami")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var a broker.Approver
	if err := json.NewDecoder(resp.Body).Decode(&a); err != nil {
		t.Fatal(err)
	}
	if a.UID != uint32(os.Getuid()) || a.Name == "" {
		t.Fatalf("whoami %+v", a)
	}
}

type fakeInstances struct {
	list    []router.InstanceInfo
	stopped []string
}

func (f *fakeInstances) Instances() []router.InstanceInfo { return f.list }

func (f *fakeInstances) StopInstance(id string) bool {
	f.stopped = append(f.stopped, id)
	return true
}

type fakePolicy map[string]string

func (f fakePolicy) Bundles(context.Context) (map[string]string, error) { return f, nil }

func TestServersAndInstances(t *testing.T) {
	s, _, _ := setup(t)
	alice, bob := uint32(1001), uint32(1002)
	insts := &fakeInstances{list: []router.InstanceInfo{
		{ID: "i-alice", Server: "fs", Unit: "mcp-fs-1.service", Sub: "alice", UID: &alice},
		{ID: "i-bob", Server: "fs", Unit: "mcp-fs-2.service", Sub: "bob", UID: &bob},
		{ID: "i-zypp", Server: "zypp", Unit: "mcp-zypp-3.service", Sub: "alice", UID: &alice, Privileged: true, Busy: true},
	}}
	backends := map[string]*config.Backend{
		"fs": {Name: "fs", SELinuxType: "mcpsrv_fs_t", Isolation: config.IsolationPrincipal, RunAs: "principal", Command: []string{"/secret", "--token=x"},
			NetworkView: config.NetworkViewHost},
		"git":  {Name: "git", SELinuxType: "mcpsrv_git_t", Network: true, Requires: []string{"/run/user/${UID}/git.sock"}},
		"zypp": {Name: "zypp", SELinuxType: "mcpsrv_zypp_t", RunAs: "root", Privileged: true},
	}
	s.Backends = func() map[string]*config.Backend { return backends }
	s.Instances = insts

	rec := call(t, s, 1001, "GET", "/v1/servers", "")
	var got []serverInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if len(got) != 3 || got[0].Name != "fs" || got[1].Name != "git" || got[1].Privileged || !got[2].Privileged {
		t.Fatalf("servers %+v", got)
	}
	if len(got[0].Instances) != 1 || got[0].Instances[0].ID != "i-alice" {
		t.Fatalf("alice sees instances %+v", got[0].Instances)
	}
	if len(got[1].Requires) != 1 || got[1].Requires[0] != "/run/user/${UID}/git.sock" {
		t.Fatalf("requires of git: %+v", got[1])
	}
	if got[0].NetworkView != "host" || !strings.Contains(rec.Body.String(), `"network_view":"host"`) {
		t.Fatalf("network_view of fs: %+v", got[0])
	}
	if strings.Contains(rec.Body.String(), "secret") {
		t.Fatal("command line exposed")
	}

	// Bob cannot stop alice's instance (reported as unknown); alice can.
	if rec := call(t, s, 1002, "DELETE", "/v1/instances/i-alice", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("bob stop: %d", rec.Code)
	}
	if rec := call(t, s, 1001, "DELETE", "/v1/instances/i-alice", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("alice stop: %d", rec.Code)
	}
	// A privileged instance with a call running is not stopped.
	if rec := call(t, s, 1001, "DELETE", "/v1/instances/i-zypp", ""); rec.Code != http.StatusConflict {
		t.Fatalf("busy privileged stop: %d", rec.Code)
	}
	if rec := call(t, s, 1001, "DELETE", "/v1/instances/nope", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown instance: %d", rec.Code)
	}
	if len(insts.stopped) != 1 || insts.stopped[0] != "i-alice" {
		t.Fatalf("stopped %v", insts.stopped)
	}
}

type fakeTasks struct {
	list      []router.TaskInfo
	cancelled []string
}

func (f *fakeTasks) Tasks() []router.TaskInfo { return f.list }

func (f *fakeTasks) CancelTask(id, by string) error {
	for i := range f.list {
		if f.list[i].ID == id {
			if f.list[i].Status != "working" {
				return router.ErrTaskEnded
			}
			f.list[i].Status = "cancelled"
			f.cancelled = append(f.cancelled, id+" by "+by)
			return nil
		}
	}
	return router.ErrNoTask
}

// The agents' tasks: each user sees and cancels their own (as instances,
// by the approver rules); an ended task cannot be cancelled.
func TestTasks(t *testing.T) {
	s, _, _ := setup(t)
	alice, bob := uint32(1001), uint32(1002)
	now := time.Now()
	tasks := &fakeTasks{list: []router.TaskInfo{
		{ID: "t1", Server: "zypp", Tool: "confirm_install", Sub: "alice", UID: &alice, Status: "working", Created: now.Add(-time.Hour)},
		{ID: "t2", Server: "fs", Tool: "read_file", Sub: "alice", UID: &alice, Status: "completed", Created: now},
		{ID: "t3", Server: "fs", Tool: "read_file", Sub: "bob", UID: &bob, Status: "working", Created: now},
	}}
	s.Tasks = tasks
	rec := call(t, s, 1001, "GET", "/v1/tasks", "")
	var got []router.TaskInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if len(got) != 2 || got[0].ID != "t2" || got[1].ID != "t1" {
		t.Fatalf("alice sees %+v", got)
	}
	if rec := call(t, s, 1001, "POST", "/v1/tasks/t3/cancel", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("alice cancels bob's task: %d", rec.Code)
	}
	if rec := call(t, s, 1001, "POST", "/v1/tasks/t2/cancel", ""); rec.Code != http.StatusConflict {
		t.Fatalf("cancel an ended task: %d %s", rec.Code, rec.Body)
	}
	if rec := call(t, s, 1001, "POST", "/v1/tasks/t1/cancel", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("alice cancels her task: %d %s", rec.Code, rec.Body)
	}
	if rec := call(t, s, 1001, "POST", "/v1/tasks/nope/cancel", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown task: %d", rec.Code)
	}
	if len(tasks.cancelled) != 1 || !strings.HasPrefix(tasks.cancelled[0], "t1 by ") || !strings.HasSuffix(tasks.cancelled[0], "(control API)") {
		t.Fatalf("cancelled %v", tasks.cancelled)
	}
	// Without tasks (an older router), the list is empty.
	s.Tasks = nil
	if rec := call(t, s, 1001, "GET", "/v1/tasks", ""); rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("no tasks: %d %s", rec.Code, rec.Body)
	}
}

type fakeSessions struct {
	list  []router.SessionInfo
	ended []string
}

func (f *fakeSessions) Sessions() []router.SessionInfo { return f.list }

func (f *fakeSessions) EndSession(id, by string) error {
	for i, c := range f.list {
		if c.ID == id {
			f.list = append(f.list[:i], f.list[i+1:]...)
			f.ended = append(f.ended, id+" by "+by)
			return nil
		}
	}
	return router.ErrNoSession
}

// The clients: each user sees and ends their own (as instances, by the approver
// rules), newest first.
func TestSessions(t *testing.T) {
	s, _, _ := setup(t)
	alice, bob := uint32(1001), uint32(1002)
	now := time.Now()
	sessions := &fakeSessions{list: []router.SessionInfo{
		{ID: "s1", Kind: "session", Sub: "alice", UID: &alice, Endpoint: "all", Servers: []string{"fs"},
			Client: principal.Client{Name: "claude-ai", Version: "0.1"}, Requested: "2025-11-25", Protocol: "2025-06-18", Capped: "2025-06-18",
			Started: now.Add(-time.Hour)},
		{ID: "agent-1", Kind: "agent", Sub: "alice", UID: &alice, Endpoint: "fs", Servers: []string{"fs"}, Protocol: "2026-07-28", Started: now, Streams: 1},
		{ID: "s2", Kind: "session", Sub: "bob", UID: &bob, Endpoint: "fs", Servers: []string{"fs"}, Started: now},
	}}
	s.Sessions = sessions
	rec := call(t, s, 1001, "GET", "/v1/sessions", "")
	var got []router.SessionInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if len(got) != 2 || got[0].ID != "agent-1" || got[1].ID != "s1" || got[1].Capped != "2025-06-18" || got[1].Client.Name != "claude-ai" {
		t.Fatalf("alice sees %+v", got)
	}
	for _, field := range []string{`"kind":"session"`, `"requested":"2025-11-25"`, `"client":{"name":"claude-ai","version":"0.1"}`, `"streams":1`} {
		if !strings.Contains(rec.Body.String(), field) {
			t.Fatalf("no %s in %s", field, rec.Body)
		}
	}
	if rec := call(t, s, 1002, "GET", "/v1/sessions", ""); !strings.Contains(rec.Body.String(), `"id":"s2"`) || strings.Contains(rec.Body.String(), "alice") {
		t.Fatalf("bob sees %s", rec.Body)
	}
	// Each ends their own.
	if rec := call(t, s, 1001, "DELETE", "/v1/sessions/s2", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("alice ends bob's session: %d", rec.Code)
	}
	if rec := call(t, s, 1001, "DELETE", "/v1/sessions/s1", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("alice ends her session: %d %s", rec.Code, rec.Body)
	}
	if rec := call(t, s, 1001, "DELETE", "/v1/sessions/s1", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("an ended session: %d", rec.Code)
	}
	if len(sessions.ended) != 1 || sessions.ended[0] != "s1 by alice (control API)" {
		t.Fatalf("ended %v", sessions.ended)
	}
	// Without sessions (an older router), the list is empty.
	s.Sessions = nil
	if rec := call(t, s, 1002, "GET", "/v1/sessions", ""); rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("no sessions: %d %s", rec.Code, rec.Body)
	}
}

// Instances of a server whose definition went away are listed under it.
func TestServersRemovedWithInstances(t *testing.T) {
	s, _, _ := setup(t)
	alice := uint32(1001)
	s.Instances = &fakeInstances{list: []router.InstanceInfo{
		{ID: "i-old", Server: "web", Sub: "alice", UID: &alice, Definition: "removed"},
	}}
	s.Backends = func() map[string]*config.Backend { return map[string]*config.Backend{"fs": {Name: "fs"}} }
	rec := call(t, s, 1001, "GET", "/v1/servers", "")
	var got []serverInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[1].Name != "web" || !got[1].Removed || len(got[1].Instances) != 1 ||
		got[1].Instances[0].Definition != "removed" || got[0].Removed {
		t.Fatalf("servers %+v", got)
	}
}

func TestStatus(t *testing.T) {
	s, _, _ := setup(t)
	if rec := call(t, s, 1001, "GET", "/v1/status", ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"restart_pending":false`) ||
		strings.Contains(rec.Body.String(), "servers_error") || strings.Contains(rec.Body.String(), "replica") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	// One of several replicas: it and the live ones.
	s.Replicas = func() (string, []string) { return "gw-b", []string{"gw-a", "gw-b"} }
	if rec := call(t, s, 1001, "GET", "/v1/status", ""); !strings.Contains(rec.Body.String(), `"replica":"gw-b","replicas":["gw-a","gw-b"]`) {
		t.Fatalf("replicas: %s", rec.Body)
	}
	s.RestartPending = func() bool { return true }
	s.ServersError = func() string { return "web.yaml: unknown key" }
	// Why it was refused for root and those who may review policy, that
	// it was for others (#413): a caller whose uid is neither root's nor
	// the gateway's own (the test's, 1001 on CI's runner).
	alice := broker.Approver{Name: "alice", UID: uint32(os.Getuid()) + 1}
	if rec := callAs(t, s, alice, "cli", "GET", "/v1/status", ""); !strings.Contains(rec.Body.String(), `"restart_pending":true`) ||
		!strings.Contains(rec.Body.String(), `"servers_error":"the last change was refused`) || strings.Contains(rec.Body.String(), "unknown key") {
		t.Fatalf("alice: %d %s", rec.Code, rec.Body)
	}
	if rec := callAs(t, s, broker.Approver{Name: "root", UID: 0}, "cli", "GET", "/v1/status", ""); !strings.Contains(rec.Body.String(), `"servers_error":"web.yaml: unknown key"`) {
		t.Fatalf("root: %d %s", rec.Code, rec.Body)
	}
}

// A caller has at most maxStreamsPerCaller event streams open, and all
// callers maxStreams; one that ends frees its place (#413).
func TestEventStreamsLimited(t *testing.T) {
	s, _, _ := setup(t)
	a := broker.Approver{Name: "u-someone", Remote: true, NoUID: true}
	for range maxStreamsPerCaller {
		if !s.openStream(a) {
			t.Fatal("refused below the limit")
		}
	}
	if s.openStream(a) {
		t.Fatal("one stream too many for a caller")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequestWithContext(WithCaller(ctx, a, "console"), "GET", "/v1/events", nil)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("GET /v1/events beyond the limit: %d %s", rec.Code, rec.Body)
	}
	s.closeStream(a)
	if !s.openStream(a) {
		t.Fatal("a closed stream's place not freed")
	}
	// Another caller has its own, up to the limit in all.
	other := broker.Approver{Name: "u-other", Remote: true, NoUID: true}
	for i := 0; s.openStream(broker.Approver{Name: fmt.Sprint("u-", i), Remote: true, NoUID: true}); i++ {
	}
	if s.openStream(other) {
		t.Fatal("beyond the limit in all")
	}
	if s.streamsN != maxStreams {
		t.Fatalf("%d streams counted", s.streamsN)
	}
}

func TestPolicyStatus(t *testing.T) {
	s, _, _ := setup(t)
	s.Policy = fakePolicy{"mcp": "r42"}
	rec := call(t, s, 1001, "GET", "/v1/policy", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"mode":"bundle"`) || !strings.Contains(rec.Body.String(), `"mcp":"r42"`) {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	s.Policy = fakePolicy{}
	if rec := call(t, s, 1001, "GET", "/v1/policy", ""); !strings.Contains(rec.Body.String(), `"mode":"directories"`) {
		t.Fatalf("%s", rec.Body)
	}
}

type fakeShippedPolicy struct {
	fakePolicy
	shipped string
}

func (f fakeShippedPolicy) ShippedRoles(context.Context) (json.RawMessage, error) {
	return json.RawMessage(f.shipped), nil
}

func TestPolicyShippedRoles(t *testing.T) {
	s, _, _ := setup(t)
	s.Policy = fakeShippedPolicy{fakePolicy{}, `{"systemd": {"roles": {"systemd-reader": {"description": "read",
		"permissions": [{"server": "systemd", "tool": "list_units"}]}}}}`}
	rec := call(t, s, 1001, "GET", "/v1/policy", "")
	var got struct {
		ShippedRoles map[string]shippedRole `json:"shipped_roles"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	r := got.ShippedRoles["systemd-reader"]
	if r.Setup != "systemd" || r.Description != "read" || !strings.Contains(string(r.Permissions), "list_units") {
		t.Fatalf("shipped roles %+v", got.ShippedRoles)
	}
	// None installed: an empty list, not an error.
	s.Policy = fakeShippedPolicy{fakePolicy{}, ``}
	if rec := call(t, s, 1001, "GET", "/v1/policy", ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"shipped_roles":{}`) {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

func TestEvents(t *testing.T) {
	s, id, _ := setup(t)
	srv := httptest.NewUnstartedServer(s.Handler())
	srv.Config.ConnContext = func(ctx context.Context, _ net.Conn) context.Context {
		return WithPeer(ctx, transport.PeerCred{UID: 1001}) // alice
	}
	srv.Start()
	defer srv.Close()

	resp, err := srv.Client().Get(srv.URL + "/v1/events")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("content type %q", resp.Header.Get("Content-Type"))
	}
	events := make(chan approvalEvent, 8)
	go func() {
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			if data, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
				var ev approvalEvent
				if json.Unmarshal([]byte(data), &ev) == nil {
					events <- ev
				}
			}
		}
		close(events)
	}()
	next := func() approvalEvent {
		t.Helper()
		select {
		case ev := <-events:
			return ev
		case <-time.After(3 * time.Second):
			t.Fatal("no event")
		}
		return approvalEvent{}
	}
	// The pending approval of alice's comes first.
	if ev := next(); ev.Type != "pending" || ev.ID != id || ev.Pending == nil || ev.Pending.Name != "write_file" {
		t.Fatalf("initial %+v", ev)
	}
	// Bob's approvals are not alice's to see.
	uid := uint32(1002)
	go func() {
		_, _ = s.Broker.Approve(context.Background(), nopElicitor{}, pep.Input{
			Principal: principal.Principal{Sub: "bob", UID: &uid, SessionID: "s2"}, Action: "tools.call",
			Resource: pep.Resource{Server: "fs", Kind: "tool", Name: "delete_file"},
		}, pep.AskSpec{Channel: pep.ChannelOOB, Scopes: []string{"once"}})
	}()
	// Deciding alice's shows as resolved.
	if rec := call(t, s, 1001, "POST", "/v1/approvals/"+id, `{"decision":"deny"}`); rec.Code != 204 {
		t.Fatalf("deny: %d", rec.Code)
	}
	if ev := next(); ev.Type != "resolved" || ev.ID != id {
		t.Fatalf("got %+v (bob's approval must not show)", ev)
	}
	// One that a policy change ends shows as resolved by the policy
	// (#600).
	aliceUID := uint32(1001)
	go func() {
		_, _ = s.Broker.Approve(context.Background(), nopElicitor{}, pep.Input{
			Principal: principal.Principal{Sub: "alice", UID: &aliceUID, SessionID: "s1"}, Action: "tools.call",
			Resource: pep.Resource{Server: "fs", Kind: "tool", Name: "delete_file"},
		}, pep.AskSpec{Channel: pep.ChannelOOB, Scopes: []string{"once"},
			Recheck: func(context.Context) (pep.Decision, bool) { return pep.Decision{Effect: pep.Allow}, true }})
	}()
	ev := next()
	if ev.Type != "pending" || ev.Pending == nil || ev.Pending.Name != "delete_file" {
		t.Fatalf("got %+v", ev)
	}
	s.Broker.Recheck(context.Background(), "")
	if got := next(); got.Type != "resolved" || got.ID != ev.ID || got.Reason != "policy" || got.Decision != "allow" {
		t.Fatalf("got %+v", got)
	}
}

type fakeReview struct {
	current json.RawMessage
	got     pep.WhatIfInput
}

func (f *fakeReview) RoleData(context.Context) (json.RawMessage, error) { return f.current, nil }

func (f *fakeReview) WhatIf(_ context.Context, in pep.WhatIfInput) ([]pep.Change, error) {
	f.got = in
	return []pep.Change{
		{Principal: "user:zed", Server: "fs", Kind: "tool", Name: "write_file", Before: "deny", After: "ask"},
		{Principal: "group:dev", Server: "fs", Kind: "tool", Name: "read_file", Before: "deny", After: "allow"},
	}, nil
}

type fakeCatalog struct{}

func (fakeCatalog) Catalog(context.Context) router.Catalog {
	return router.Catalog{
		Resources: []pep.Resource{{Server: "fs", Kind: "tool", Name: "read_file"}},
		Unchecked: map[string]string{"db": "tools and prompts are listed per user (discovery: per-user)"},
	}
}

func TestWhatIf(t *testing.T) {
	s, _, _ := setup(t)
	review := &fakeReview{current: json.RawMessage(`{"roles": {}, "bindings": {"users": {"zed-no-such-user": ["r"]}}}`)}
	s.Review, s.Catalog = review, fakeCatalog{}
	proposed := `{"roles": {}, "bindings": {"users": {"zed": ["r"]}, "groups": {"dev": ["r"]}}}`

	// Without approver policy, only root may review.
	if rec := call(t, s, 1001, "POST", "/v1/policy/whatif", proposed); rec.Code != http.StatusForbidden {
		t.Fatalf("alice: %d %s", rec.Code, rec.Body)
	}
	s.Identify = func(transport.PeerCred) (broker.Approver, error) { return broker.Approver{Name: "root", UID: 0}, nil }
	req := httptest.NewRequest("POST", "/v1/policy/whatif", strings.NewReader(proposed))
	req = req.WithContext(WithPeer(req.Context(), transport.PeerCred{UID: 0}))
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("root: %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Changes    []pep.Change      `json:"changes"`
		Principals int               `json:"principals"`
		Resources  int               `json:"resources"`
		Unchecked  map[string]string `json:"unchecked"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	// Sorted by principal; the principals of both role data, users first.
	if len(out.Changes) != 2 || out.Changes[0].Principal != "group:dev" || out.Resources != 1 || out.Unchecked["db"] == "" {
		t.Fatalf("%+v", out)
	}
	var labels []string
	for _, p := range review.got.Principals {
		labels = append(labels, p.Label)
	}
	if strings.Join(labels, " ") != "user:zed user:zed-no-such-user group:dev" || out.Principals != 3 {
		t.Fatalf("principals %v", labels)
	}
	// An unknown user is a remote principal without a local account.
	if p := review.got.Principals[1].Principal; p.UID != nil || p.Transport != principal.TransportHTTP {
		t.Fatalf("unknown user: %+v", p)
	}
	if string(review.got.Proposed) != proposed {
		t.Fatalf("proposed %s", review.got.Proposed)
	}

	req = httptest.NewRequest("POST", "/v1/policy/whatif", strings.NewReader(`[1, 2]`))
	req = req.WithContext(WithPeer(req.Context(), transport.PeerCred{UID: 0}))
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("not an object: %d", rec.Code)
	}
}

func TestMetrics(t *testing.T) {
	s, _, _ := setup(t)
	if rec := call(t, s, 1001, "GET", "/v1/metrics", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("without metrics: %d", rec.Code)
	}
	reg := &metrics.Registry{}
	reg.Register(metrics.NewGauge("test_gauge", "a gauge", func() float64 { return 3 }))
	s.Metrics = reg
	if rec := call(t, s, 1001, "GET", "/v1/metrics", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("alice: %d", rec.Code)
	}
	s.Identify = func(transport.PeerCred) (broker.Approver, error) { return broker.Approver{Name: "root", UID: 0}, nil }
	req := httptest.NewRequest("GET", "/v1/metrics", nil)
	req = req.WithContext(WithPeer(req.Context(), transport.PeerCred{UID: 0}))
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 || rec.Header().Get("Content-Type") != metrics.ContentType || !strings.Contains(rec.Body.String(), "test_gauge 3\n") {
		t.Fatalf("root: %d %q %s", rec.Code, rec.Header().Get("Content-Type"), rec.Body)
	}
}

// fakeSignIns holds sign-ins for the control API's tests.
type fakeSignIns struct {
	entries []signin.Entry
	out     []string
}

func (f *fakeSignIns) List() []signin.Entry { return f.entries }
func (f *fakeSignIns) PendingFor(uid uint32) []signin.PendingInfo {
	switch uid {
	case 1001:
		return []signin.PendingInfo{{Server: "tickets", URL: "https://as/authorize?state=x"}}
	case 0:
		return []signin.PendingInfo{{Server: "tickets", URL: "https://as/authorize?state=root"}}
	}
	return nil
}
func (f *fakeSignIns) SignOut(_ context.Context, b *config.Backend, k signin.Key, by string) (bool, bool, error) {
	f.out = append(f.out, b.Name+"/"+k.Sub+" by "+by)
	return true, k.Sub == "alice", nil
}

func TestSignIns(t *testing.T) {
	s, _, _ := setup(t) // no policy: each principal their own
	alice, bob := uint32(1001), uint32(1002)
	si := &fakeSignIns{entries: []signin.Entry{
		{Server: "tickets", Principal: signin.Key{Transport: "unix", Sub: "alice", UID: &alice}},
		{Server: "tickets", Principal: signin.Key{Transport: "unix", Sub: "bob", UID: &bob}},
	}}
	s.SignIns = si
	s.Backends = func() map[string]*config.Backend {
		return map[string]*config.Backend{"tickets": {Name: "tickets", SignIn: &config.SignIn{}}}
	}
	rec := call(t, s, 1001, "GET", "/v1/sign-ins", "")
	var got signInsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if len(got.SignIns) != 1 || got.SignIns[0].Principal.Sub != "alice" || len(got.Pending) != 1 {
		t.Errorf("alice sees %+v", got)
	}
	if strings.Contains(rec.Body.String(), "sealed") || strings.Contains(rec.Body.String(), "token") {
		t.Errorf("body shows tokens: %s", rec.Body)
	}
	// Bob cannot sign alice out, alice can.
	if rec := call(t, s, 1002, "DELETE", "/v1/sign-ins/tickets?principal=alice", ""); rec.Code != 404 {
		t.Errorf("bob signs alice out: %d", rec.Code)
	}
	if rec := call(t, s, 1001, "DELETE", "/v1/sign-ins/tickets", ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"signed_out":1,"revoked":1`) {
		t.Errorf("alice signs out: %d %s", rec.Code, rec.Body)
	}
	if len(si.out) != 1 || si.out[0] != "tickets/alice by alice" {
		t.Errorf("signed out %v", si.out)
	}
	if rec := call(t, s, 1001, "DELETE", "/v1/sign-ins/nope", ""); rec.Code != 404 {
		t.Errorf("unknown server: %d", rec.Code)
	}
	// The servers list marks servers with sign_in.
	if rec := call(t, s, 1001, "GET", "/v1/servers", ""); !strings.Contains(rec.Body.String(), `"sign_in":true`) {
		t.Errorf("servers: %s", rec.Body)
	}
}

// A remote approver without a local account has no uid: it sees no
// principal's pending sign-ins, root's (uid 0) neither, and signs no
// sign-in out as its own (#408). One with a local account sees its own.
func TestSignInsRemoteWithoutAccount(t *testing.T) {
	s, _, _ := setup(t)
	root := uint32(0)
	si := &fakeSignIns{entries: []signin.Entry{
		{Server: "tickets", Principal: signin.Key{Transport: "unix", Sub: "root", UID: &root}},
	}}
	s.SignIns = si
	s.Backends = func() map[string]*config.Backend {
		return map[string]*config.Backend{"tickets": {Name: "tickets", SignIn: &config.SignIn{}}}
	}
	remote := broker.Approver{Name: "u-someone", Remote: true, NoUID: true}
	rec := callAs(t, s, remote, "console", "GET", "/v1/sign-ins", "")
	var got signInsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if len(got.Pending) != 0 || len(got.SignIns) != 0 || strings.Contains(rec.Body.String(), "state=root") {
		t.Errorf("a remote approver without an account sees %s", rec.Body)
	}
	if rec := callAs(t, s, remote, "console", "DELETE", "/v1/sign-ins/tickets", ""); rec.Code != 404 || len(si.out) != 0 {
		t.Errorf("a remote approver without an account signs out %v: %d %s", si.out, rec.Code, rec.Body)
	}
	mapped := broker.Approver{Name: "alice", UID: 1001, Remote: true}
	rec = callAs(t, s, mapped, "console", "GET", "/v1/sign-ins", "")
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || len(got.Pending) != 1 || got.Pending[0].URL != "https://as/authorize?state=x" {
		t.Errorf("a remote approver with alice's account sees %s", rec.Body)
	}
}
