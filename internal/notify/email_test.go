package notify

import (
	"bufio"
	"context"
	"io"
	"mime/quotedprintable"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sdrahn/mcp-gateway/internal/broker"
	"github.com/sdrahn/mcp-gateway/internal/config"
	"github.com/sdrahn/mcp-gateway/internal/principal"
	"github.com/sdrahn/mcp-gateway/internal/proposal"
)

type fakePolicy []string

func (f fakePolicy) Strings(context.Context, string, any) ([]string, error) { return f, nil }

// fakeSMTP accepts one mail per connection and records it.
type fakeSMTP struct {
	addr string
	mu   sync.Mutex
	rcpt []string
	data string
	got  chan struct{}
}

func startSMTP(t *testing.T) *fakeSMTP {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	f := &fakeSMTP{addr: l.Addr().String(), got: make(chan struct{}, 4)}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go f.serve(conn)
		}
	}()
	return f
}

func (f *fakeSMTP) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	r := bufio.NewReader(conn)
	say := func(s string) { _, _ = conn.Write([]byte(s + "\r\n")) }
	say("220 fake ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
			say("250 fake")
		case strings.HasPrefix(cmd, "MAIL FROM"):
			say("250 ok")
		case strings.HasPrefix(cmd, "RCPT TO"):
			f.mu.Lock()
			f.rcpt = append(f.rcpt, strings.TrimSpace(line)[len("RCPT TO:"):])
			f.mu.Unlock()
			say("250 ok")
		case cmd == "DATA":
			say("354 go on")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			f.mu.Lock()
			f.data = b.String()
			f.mu.Unlock()
			say("250 queued")
			f.got <- struct{}{}
		case cmd == "QUIT":
			say("221 bye")
			return
		default:
			say("502 unknown")
		}
	}
}

func pending() broker.Pending {
	uid := uint32(1001)
	return broker.Pending{ID: "a-1", Channel: "oob", Action: "tools.call", Server: "fs", Name: "write_file\r\nBcc: x@evil",
		Principal: principal.Principal{Sub: "alice", UID: &uid, Transport: principal.TransportUnix},
		Args:      map[string]any{"path": "/home/alice/secret"}, Expires: time.Now().Add(time.Minute), Waiting: true}
}

func TestEmail(t *testing.T) {
	srv := startSMTP(t)
	e, err := NewEmail(config.Email{SMTP: srv.addr, From: "mcp-gateway@gw", To: "{user}@example.com", StartTLS: "auto"},
		fakePolicy{"user:alice", "group:wheel", "user:bad name", "user:alice"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.GroupMembers = func(_ context.Context, g string) ([]string, error) {
		if g != "wheel" {
			t.Errorf("group %q", g)
		}
		return []string{"carol", "alice"}, nil
	}
	e.URL = func(id string) string { return "https://gw.example.com/approvals/" + id }

	events := make(chan broker.Event, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.Run(ctx, events)
	p := pending()
	events <- broker.Event{Type: "pending", ID: p.ID, New: true, Pending: &p}
	select {
	case <-srv.got:
	case <-time.After(5 * time.Second):
		t.Fatal("no mail")
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if strings.Join(srv.rcpt, ",") != "<alice@example.com>,<carol@example.com>" {
		t.Fatalf("recipients %v", srv.rcpt)
	}
	for _, want := range []string{"To: undisclosed-recipients:;", "Auto-Submitted: auto-generated",
		"https://gw.example.com/approvals/a-1", "alice via unix"} {
		if !strings.Contains(srv.data, want) {
			t.Errorf("mail lacks %q:\n%s", want, srv.data)
		}
	}
	if strings.Contains(srv.data, "\r\nBcc:") || strings.Contains(srv.data, "\nBcc:") {
		t.Errorf("header injection through the tool name:\n%s", srv.data)
	}
	if strings.Contains(srv.data, "secret") {
		t.Errorf("arguments in the mail without include_args:\n%s", srv.data)
	}
}

func TestEmailOnlyNewApprovals(t *testing.T) {
	sent := make(chan []string, 4)
	e, _ := NewEmail(config.Email{SMTP: "x:25", From: "gw@x", To: "{user}"}, fakePolicy{"user:alice"}, nil)
	e.Send = func(_ context.Context, to []string, _ []byte) error { sent <- to; return nil }
	events := make(chan broker.Event, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.Run(ctx, events)
	p := pending()
	events <- broker.Event{Type: "pending", ID: p.ID, New: false, Pending: &p} // taken over / orphaned
	events <- broker.Event{Type: "resolved", ID: p.ID}
	events <- broker.Event{Type: "pending", ID: "a-2", New: true, Pending: &p}
	select {
	case to := <-sent:
		if strings.Join(to, ",") != "alice" {
			t.Fatalf("to %v", to)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no mail for the new approval")
	}
	select {
	case to := <-sent:
		t.Fatalf("extra mail to %v", to)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestIncludeArgs(t *testing.T) {
	e, _ := NewEmail(config.Email{SMTP: "x:25", From: "gw@x", To: "{user}", IncludeArgs: true}, fakePolicy{}, nil)
	if msg := decoded(t, e.Message(pending())); !strings.Contains(msg, "/home/alice/secret") {
		t.Fatalf("arguments missing with include_args:\n%s", msg)
	}
}

// Without a link to the approval page, the mail names Cockpit where its
// page is installed, and the command line otherwise (SLES 15, #531).
func TestEmailWithoutPage(t *testing.T) {
	e, _ := NewEmail(config.Email{SMTP: "x:25", From: "gw@x", To: "{user}"}, fakePolicy{}, nil)
	p := pending()
	msg := decoded(t, e.Message(p))
	if strings.Contains(msg, "Cockpit") || !strings.Contains(msg, "Decide on the gateway's host: mcp-gateway-admin approvals approve "+p.ID) {
		t.Errorf("without Cockpit:\n%s", msg)
	}
	e.Cockpit = true
	if msg := decoded(t, e.Message(p)); !strings.Contains(msg, "Decide in the MCP Gateway page of Cockpit (Approvals), approval "+p.ID) {
		t.Errorf("with Cockpit:\n%s", msg)
	}
	e.URL = func(id string) string { return "https://gw.example.com/approvals/" + id }
	if msg := decoded(t, e.Message(p)); strings.Contains(msg, "Cockpit") || !strings.Contains(msg, "Decide on the approval page: https://gw.example.com/approvals/"+p.ID) {
		t.Errorf("with the page:\n%s", msg)
	}
}

// Known users are looked up by name; an unknown one (removed since) does
// not hide the others.
func TestKnownMembers(t *testing.T) {
	if _, err := exec.LookPath("getent"); err != nil {
		t.Skip("no getent")
	}
	got := knownMembers(context.Background(), "0", []string{"no-such-user-mcpgw", "root"})
	if !slices.Equal(got, []string{"root"}) {
		t.Errorf("got %v", got)
	}
	if got := knownMembers(context.Background(), "0", nil); got != nil {
		t.Errorf("no known users: %v", got)
	}
}

func TestSeen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "principals.json")
	s, err := LoadSeen(path)
	if err != nil || len(s.Names()) != 0 {
		t.Fatalf("%v %v", err, s.Names())
	}
	for _, n := range []string{"bob", "alice", "bob", "bad name", "-rf"} {
		if err := s.Add(n); err != nil {
			t.Fatal(err)
		}
	}
	again, err := LoadSeen(path)
	if err != nil || !slices.Equal(again.Names(), []string{"alice", "bob"}) {
		t.Fatalf("%v %v", err, again.Names())
	}
	var none *Seen
	if none.Add("x") != nil || none.Names() != nil {
		t.Error("nil Seen")
	}
}

func TestGetentMembers(t *testing.T) {
	if _, _, err := getentMembers(context.Background(), "bad name", nil, nil); err == nil {
		t.Fatal("invalid group name accepted")
	}
	members, _, err := getentMembers(context.Background(), "root", nil, nil)
	if err != nil {
		t.Skipf("getent: %v", err)
	}
	// root's primary group is root's: it is a member now.
	if !slices.Contains(members, "root") {
		t.Errorf("root not among the members of root: %v", members)
	}
}

// Users whose primary group it is count as members, after the listed
// ones and once.
func TestGroupMembersParsing(t *testing.T) {
	gid, listed := parseGroup("approvers:x:1500:alice,bob\n")
	if gid != "1500" || strings.Join(listed, ",") != "alice,bob" {
		t.Fatalf("parseGroup: %q %v", gid, listed)
	}
	if gid, listed := parseGroup("empty:x:1600:"); gid != "1600" || listed != nil {
		t.Errorf("no listed members: %q %v", gid, listed)
	}
	passwd := "root:x:0:0:root:/root:/bin/bash\n" +
		"carol:x:1001:1500:Carol:/home/carol:/bin/bash\n" +
		"bob:x:1002:1500:Bob:/home/bob:/bin/bash\n" +
		"dave:x:1003:100:Dave:/home/dave:/bin/bash\n" +
		"broken line\n"
	got := appendNew(listed, primaryMembers(passwd, gid)...)
	if strings.Join(got, ",") != "alice,bob,carol" {
		t.Errorf("members: %v", got)
	}
}

// A reload reads the password file anew; a configuration that does not
// load leaves the one in force; without smtp nothing is sent.
func TestEmailConfigure(t *testing.T) {
	pw := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(pw, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Email{SMTP: "x:25", From: "gw@x", To: "{user}", Username: "gw", PasswordFile: pw}
	e, err := NewEmail(cfg, fakePolicy{"user:alice"}, nil)
	if err != nil || e.state.Load().password != "old" || !e.Enabled() {
		t.Fatalf("%v %+v", err, e.state.Load())
	}
	if err := os.WriteFile(pw, []byte("new\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.Configure(cfg); err != nil || e.state.Load().password != "new" {
		t.Fatalf("%v %q", err, e.state.Load().password)
	}
	bad := cfg
	bad.PasswordFile = filepath.Join(t.TempDir(), "missing")
	bad.From = "other@x"
	if err := e.Configure(bad); err == nil || e.config().From != "gw@x" {
		t.Fatalf("%v %+v", err, e.config())
	}
	var sent int
	e.Send = func(context.Context, []string, []byte) error { sent++; return nil }
	if err := e.Configure(config.Email{}); err != nil || e.Enabled() {
		t.Fatalf("%v enabled=%v", err, e.Enabled())
	}
	e.notify(context.Background(), broker.Pending{ID: "a-1"})
	if sent != 0 {
		t.Fatal("mail sent without smtp")
	}
}

// serverPolicy names a recipient per server of a request.
type serverPolicy map[string][]string

func (f serverPolicy) Strings(_ context.Context, _ string, input any) ([]string, error) {
	return f[input.(broker.ApproverInput).Request.Server], nil
}

// A notice is mailed once, to the recipients of a request of its
// principal on each of its servers; its text line by line, with no
// header from it.
func TestNoticeMail(t *testing.T) {
	type mail struct {
		to  []string
		msg string
	}
	sent := make(chan mail, 4)
	e, _ := NewEmail(config.Email{SMTP: "x:25", From: "gw@x", To: "{user}@example.com"},
		serverPolicy{"zypp": {"user:pat", "user:olga"}, "fs": {"user:olga"}}, nil)
	e.Send = func(_ context.Context, to []string, msg []byte) error { sent <- mail{to, decoded(t, msg)}; return nil }
	e.NoticesURL = func() string { return "https://gw.example.com/approvals/" }
	events := make(chan broker.Event, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.Run(ctx, events)
	n := broker.Notice{ID: "n-1", Principal: broker.NoticePrincipal{Sub: "agent-patch-pilot"}, Servers: []string{"fs", "zypp"},
		Severity: broker.SeverityWarning, Title: "patch-errata demoted\r\nBcc: x@evil", Text: "Override rate 7.1 %\nback to supervised.",
		PostedBy: "root"}
	events <- broker.Event{Type: "notice", ID: n.ID, New: true, Notice: &n}
	events <- broker.Event{Type: "notice-closed", ID: n.ID}
	var m mail
	select {
	case m = <-sent:
	case <-time.After(3 * time.Second):
		t.Fatal("no mail")
	}
	if strings.Join(m.to, ",") != "olga@example.com,pat@example.com" {
		t.Fatalf("to %v", m.to)
	}
	for _, want := range []string{"Subject: [mcp-gateway] Warning: patch-errata demoted", "root posted a notice for the approvers of agent-patch-pilot",
		"Servers:    fs, zypp", "Override rate 7.1 %\r\nback to supervised.", "https://gw.example.com/approvals/", "asks for no decision"} {
		if !strings.Contains(m.msg, want) {
			t.Errorf("mail lacks %q:\n%s", want, m.msg)
		}
	}
	if strings.Contains(m.msg, "\r\nBcc:") {
		t.Errorf("header injection through the title:\n%s", m.msg)
	}
	select {
	case m := <-sent:
		t.Fatalf("extra mail to %v", m.to)
	case <-time.After(100 * time.Millisecond):
	}
}

// The mail shows the agent's proposal apart from the gateway's facts,
// marked as its claim; without one, as before.
func TestEmailProposal(t *testing.T) {
	e, _ := NewEmail(config.Email{SMTP: "x:25", From: "gw@x", To: "{user}"}, fakePolicy{"user:alice"}, nil)
	p := pending()
	if msg := decoded(t, e.Message(p)); strings.Contains(msg, "own account") {
		t.Fatalf("a proposal without one:\n%s", msg)
	}
	p.Proposal = &proposal.Proposal{Summary: "Write the notes.", Impact: "two\nlines", Steps: []string{"write x"},
		Context: map[string]string{"activity": "e-1"}, Warnings: []string{"suspected prompt injection"}, ClientSupplied: true}
	msg := decoded(t, e.Message(p))
	for _, want := range []string{"The agent's own account of the call (its claim, not checked by the gateway):",
		"  Summary:    Write the notes.", "  Impact:     two\r\n              lines", "  Step 1:     write x",
		"  activity: e-1", "  WARNING:    suspected prompt injection"} {
		if !strings.Contains(msg, want) {
			t.Errorf("mail lacks %q:\n%s", want, msg)
		}
	}
	if strings.Index(msg, "Times out") > strings.Index(msg, "own account") {
		t.Errorf("the proposal comes before the gateway's facts:\n%s", msg)
	}
}

// An approval over a rate says so in its mail.
func TestEmailOverRate(t *testing.T) {
	e, _ := NewEmail(config.Email{SMTP: "x:25", From: "gw@x", To: "{user}"}, fakePolicy{"user:alice"}, nil)
	p := pending()
	p.OverRate = "20/h"
	if msg := decoded(t, e.Message(p)); !strings.Contains(msg, "the rate 20/h was reached") {
		t.Fatalf("mail:\n%s", msg)
	}
}

// decoded is a message with its quoted-printable body decoded; the
// header as it is.
func decoded(t *testing.T, msg []byte) string {
	t.Helper()
	head, body, ok := strings.Cut(string(msg), "\r\n\r\n")
	if !ok || !strings.Contains(head, "Content-Transfer-Encoding: quoted-printable") {
		t.Fatalf("not a quoted-printable message:\n%s", msg)
	}
	text, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(body)))
	if err != nil {
		t.Fatalf("body: %v\n%s", err, msg)
	}
	return head + "\r\n\r\n" + string(text)
}

// No line of a message is longer than quoted-printable's 76 characters,
// however long an argument or a notice's text (#411).
func TestLongLines(t *testing.T) {
	e, _ := NewEmail(config.Email{SMTP: "x:25", From: "gw@x", To: "{user}", IncludeArgs: true}, fakePolicy{}, nil)
	long := strings.Repeat("ä0123456789", 500)
	p := pending()
	p.Args = map[string]any{"content": long}
	n := broker.Notice{ID: "n-1", Title: "t", Text: long, Severity: broker.SeverityInfo, PostedBy: "custos"}
	for name, msg := range map[string][]byte{"approval": e.Message(p), "notice": e.NoticeMessage(n)} {
		for i, l := range strings.Split(string(msg), "\r\n") {
			if len(l) > 76 {
				t.Errorf("%s: line %d has %d characters", name, i+1, len(l))
				break
			}
		}
		if text := decoded(t, msg); !strings.Contains(text, long) {
			t.Errorf("%s: the text is not in the decoded body", name)
		}
	}
}

// Arguments in mail show their bidirectional controls as escapes: an
// approver reads what the call is (#410).
func TestIncludeArgsHidden(t *testing.T) {
	e, _ := NewEmail(config.Email{SMTP: "x:25", From: "gw@x", To: "{user}", IncludeArgs: true}, fakePolicy{}, nil)
	p := pending()
	p.Args = map[string]any{"path": "/home/alice/report\u202efdp.sh"}
	msg := decoded(t, e.Message(p))
	if !strings.Contains(msg, `report\u202Efdp.sh`) || strings.ContainsRune(msg, 0x202e) {
		t.Fatalf("arguments:\n%s", msg)
	}
}

// The mail shows the server's account (approval_preview), before the
// agent's.
func TestEmailPreview(t *testing.T) {
	e, _ := NewEmail(config.Email{SMTP: "x:25", From: "gw@x", To: "{user}"}, fakePolicy{"user:alice"}, nil)
	p := pending()
	p.Preview = &proposal.Preview{Tool: "env_sync_preview", Text: "3 bundles created\n1 removed"}
	msg := decoded(t, e.Message(p))
	for _, want := range []string{"The server's account of the call (from its tool env_sync_preview, not checked by the gateway):",
		"  3 bundles created\r\n  1 removed"} {
		if !strings.Contains(msg, want) {
			t.Errorf("mail lacks %q:\n%s", want, msg)
		}
	}
}

// changingPolicy names the recipients a test sets.
type changingPolicy struct {
	mu    sync.Mutex
	names []string
}

func (c *changingPolicy) Strings(context.Context, string, any) ([]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.names), nil
}

// An approval a changed policy still asks for (#600) is mailed to the
// approvers it names now and was not mailed to before, and only to them.
func TestEmailRechecked(t *testing.T) {
	sent := make(chan []string, 4)
	pol := &changingPolicy{names: []string{"user:alice"}}
	e, _ := NewEmail(config.Email{SMTP: "x:25", From: "gw@x", To: "{user}"}, pol, nil)
	e.Send = func(_ context.Context, to []string, _ []byte) error { sent <- to; return nil }
	events := make(chan broker.Event, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.Run(ctx, events)
	p := pending()
	next := func(want string) {
		t.Helper()
		select {
		case to := <-sent:
			if strings.Join(to, ",") != want {
				t.Fatalf("to %v, want %s", to, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("no mail to %s", want)
		}
	}
	events <- broker.Event{Type: "pending", ID: p.ID, New: true, Pending: &p}
	next("alice")
	pol.mu.Lock()
	pol.names = []string{"user:alice", "user:bob"}
	pol.mu.Unlock()
	events <- broker.Event{Type: "pending", ID: p.ID, Rechecked: true, Pending: &p}
	next("bob")
	events <- broker.Event{Type: "pending", ID: p.ID, Rechecked: true, Pending: &p}
	select {
	case to := <-sent:
		t.Fatalf("mailed again to %v", to)
	case <-time.After(100 * time.Millisecond):
	}
}
