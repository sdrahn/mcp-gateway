// Package notify sends e-mail about pending approvals, the mail part of
// the out-of-band push channel (docs/architecture.md, section 5.6.3).
// Recipients are policy: data.mcp.approvals.notify names the approvers of
// a request as local users and groups; groups are expanded through NSS,
// and each user becomes an address from the configured template.
package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/smtp"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sdrahn/mcp-gateway/internal/broker"
	"github.com/sdrahn/mcp-gateway/internal/config"
	"github.com/sdrahn/mcp-gateway/internal/display"
)

// notifyPath is the policy rule naming whom to tell.
const notifyPath = broker.NotifyPath

// sendTimeout bounds one delivery to the mail server.
const sendTimeout = 30 * time.Second

// Policy answers the recipients query (pep.OPA implements it).
type Policy interface {
	Strings(ctx context.Context, path string, input any) ([]string, error)
}

// Email mails approvers about new pending approvals.
type Email struct {
	state  atomic.Pointer[emailState] // see Configure
	policy Policy
	// URL returns the approval page for an approval id ("" if none).
	URL func(id string) string
	// NoticesURL returns the page that lists notices ("" if none).
	NoticesURL func() string
	// Cockpit is whether the gateway's Cockpit page is installed
	// (config.CockpitPage): a mail without a link to the approval page
	// names it then, and the command line otherwise (SLES 15 has no
	// Cockpit).
	Cockpit bool
	Log     *slog.Logger
	// GroupMembers lists a group's members (default: getent, see
	// getentMembers, with the users Known returns).
	GroupMembers func(ctx context.Context, group string) ([]string, error)
	// Known, if set, returns local users the gateway has seen (Seen):
	// those whose primary group an approver group is are found also
	// where NSS does not enumerate users.
	Known func() []string
	// InfoPipe, if set, finds the users whose primary group an approver
	// group is in SSSD's directories, whether or not they enumerate.
	InfoPipe *InfoPipe
	// Send delivers a message (default: SMTP per cfg).
	Send func(ctx context.Context, to []string, msg []byte) error
	now  func() time.Time
	host string
	// logged holds the InfoPipe problems logged (logDirectory).
	logged sync.Map
	// mailed holds, per pending approval, the addresses mailed about it,
	// so that one a changed policy still asks for (Event.Rechecked) goes
	// to the approvers it names now and only to them.
	mailedMu sync.Mutex
	mailed   map[string][]string
}

// emailState is the configuration in force, with the password read from
// its file.
type emailState struct {
	cfg      config.Email
	password string
}

// NewEmail returns the notifier for cfg; it sends nothing while cfg.SMTP
// is empty.
func NewEmail(cfg config.Email, policy Policy, log *slog.Logger) (*Email, error) {
	e := &Email{policy: policy, Log: log, now: time.Now}
	e.GroupMembers = func(ctx context.Context, group string) ([]string, error) {
		var known []string
		if e.Known != nil {
			known = e.Known()
		}
		members, dir, err := getentMembers(ctx, group, known, e.InfoPipe)
		e.logDirectory(group, dir)
		return members, err
	}
	if err := e.Configure(cfg); err != nil {
		return nil, err
	}
	e.host, _ = os.Hostname()
	e.Send = e.smtpSend
	if e.Log == nil {
		e.Log = slog.New(slog.DiscardHandler)
	}
	if e.URL == nil {
		e.URL = func(string) string { return "" }
	}
	return e, nil
}

// Configure puts cfg in force (a reload of the configuration), reading
// the password file anew. On an error the configuration in force stays.
func (e *Email) Configure(cfg config.Email) error {
	st := &emailState{cfg: cfg}
	if cfg.PasswordFile != "" {
		b, err := os.ReadFile(cfg.PasswordFile)
		if err != nil {
			return fmt.Errorf("notifications.email.password_file: %w", err)
		}
		st.password = strings.TrimRight(string(b), "\r\n")
	}
	e.state.Store(st)
	return nil
}

func (e *Email) config() config.Email { return e.state.Load().cfg }

// Enabled reports whether mail is configured (notifications.email.smtp).
func (e *Email) Enabled() bool { return e.config().SMTP != "" }

// Run mails about the pending approvals announced on events until ctx
// ends or events is closed. Each approval is announced once.
func (e *Email) Run(ctx context.Context, events <-chan broker.Event) {
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-events:
			if !ok {
				return
			}
			if ev.Replica != "" {
				continue // another replica's: it mails it (several replicas)
			}
			switch {
			case ev.Type == "pending" && (ev.New || ev.Rechecked) && ev.Pending != nil:
				go e.notify(ctx, *ev.Pending)
			case ev.Type == "resolved":
				e.mailedMu.Lock()
				delete(e.mailed, ev.ID)
				e.mailedMu.Unlock()
			case ev.Type == "notice" && ev.New && ev.Notice != nil:
				go e.notifyNotice(ctx, *ev.Notice)
			}
		}
	}
}

func (e *Email) notify(ctx context.Context, p broker.Pending) {
	if !e.Enabled() {
		return
	}
	to, err := e.Recipients(ctx, p)
	if err != nil {
		e.Log.Warn("approval mail: finding recipients failed", "id", p.ID, "err", err)
		return
	}
	to = e.unmailed(p.ID, to)
	if len(to) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	if err := e.Send(ctx, to, e.Message(p)); err != nil {
		e.Log.Warn("approval mail not sent", "id", p.ID, "err", err)
		return
	}
	e.Log.Info("approval mail sent", "id", p.ID, "recipients", len(to))
}

// unmailed returns the addresses of to not mailed about approval id yet,
// and counts them as mailed.
func (e *Email) unmailed(id string, to []string) []string {
	e.mailedMu.Lock()
	defer e.mailedMu.Unlock()
	if e.mailed == nil {
		e.mailed = map[string][]string{}
	}
	var out []string
	for _, a := range to {
		if !slices.Contains(e.mailed[id], a) {
			out = append(out, a)
		}
	}
	e.mailed[id] = append(e.mailed[id], out...)
	return out
}

// Recipients returns the addresses to mail about p.
func (e *Email) Recipients(ctx context.Context, p broker.Pending) ([]string, error) {
	return e.recipients(ctx, broker.ApproverInput{Request: p.Target()})
}

// NoticeRecipients returns the addresses to mail about n: those of each
// request it is as for (a request of its principal on each server).
func (e *Email) NoticeRecipients(ctx context.Context, n broker.Notice) ([]string, error) {
	return e.recipients(ctx, n.Requests()...)
}

// recipients returns the addresses the notify rules name for inputs.
func (e *Email) recipients(ctx context.Context, inputs ...broker.ApproverInput) ([]string, error) {
	var names []string
	for _, in := range inputs {
		got, err := e.policy.Strings(ctx, notifyPath, in)
		if err != nil {
			return nil, err
		}
		names = append(names, got...)
	}
	var users []string
	for _, n := range names {
		switch {
		case strings.HasPrefix(n, "user:"):
			users = append(users, strings.TrimPrefix(n, "user:"))
		case strings.HasPrefix(n, "group:"):
			members, err := e.GroupMembers(ctx, strings.TrimPrefix(n, "group:"))
			if err != nil {
				e.Log.Warn("approval mail: group lookup failed", "group", n, "err", err)
				continue
			}
			users = append(users, members...)
		}
	}
	var to []string
	for _, u := range users {
		if !validName(u) {
			continue
		}
		addr := strings.ReplaceAll(e.config().To, "{user}", u)
		if !slices.Contains(to, addr) {
			to = append(to, addr)
		}
	}
	return to, nil
}

// notifyNotice mails the recipients of notice n.
func (e *Email) notifyNotice(ctx context.Context, n broker.Notice) {
	if !e.Enabled() {
		return
	}
	to, err := e.NoticeRecipients(ctx, n)
	if err != nil {
		e.Log.Warn("notice mail: finding recipients failed", "id", n.ID, "err", err)
		return
	}
	if len(to) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	if err := e.Send(ctx, to, e.NoticeMessage(n)); err != nil {
		e.Log.Warn("notice mail not sent", "id", n.ID, "err", err)
		return
	}
	e.Log.Info("notice mail sent", "id", n.ID, "recipients", len(to))
}

// NoticeMessage formats the mail about notice n.
func (e *Email) NoticeMessage(n broker.Notice) []byte {
	var b bytes.Buffer
	kind := "Notice"
	if n.Severity == broker.SeverityWarning {
		kind = "Warning"
	}
	subject := fmt.Sprintf("[mcp-gateway] %s: %s (%s)", kind, n.Title, n.Principal.Sub)
	hdr := func(k, v string) { fmt.Fprintf(&b, "%s: %s\r\n", k, v) }
	hdr("From", clean(e.config().From))
	hdr("To", "undisclosed-recipients:;")
	hdr("Subject", mime.QEncoding.Encode("utf-8", clean(subject)))
	hdr("Date", e.now().Format(time.RFC1123Z))
	hdr("Message-ID", fmt.Sprintf("<%s@%s>", n.ID, clean(e.host)))
	hdr("Auto-Submitted", "auto-generated")
	hdr("MIME-Version", "1.0")
	hdr("Content-Type", "text/plain; charset=utf-8")
	hdr("Content-Transfer-Encoding", "quoted-printable")
	b.WriteString("\r\n")
	var body bytes.Buffer
	line := func(format string, a ...any) {
		for i, v := range a {
			if s, ok := v.(string); ok {
				a[i] = clean(s)
			}
		}
		fmt.Fprintf(&body, format+"\r\n", a...)
	}
	line("%s posted a notice for the approvers of %s:", n.PostedBy, n.Principal.Sub)
	line("")
	line("  %s", n.Title)
	if len(n.Servers) > 0 {
		line("  Servers:    %s", strings.Join(n.Servers, ", "))
	}
	line("  Severity:   %s", n.Severity)
	line("")
	for _, l := range strings.Split(strings.ReplaceAll(n.Text, "\r", ""), "\n") {
		line("%s", l)
	}
	line("")
	if e.NoticesURL != nil {
		if u := e.NoticesURL(); u != "" {
			line("The notice is listed on the approval page: %s", u)
			line("")
		}
	}
	line("This notice asks for no decision.")
	return finish(&b, body.Bytes())
}

// finish writes body after the header in b, quoted-printable: lines stay
// within what SMTP allows (RFC 5322, 998 characters) whatever the text,
// a long argument too (#411).
func finish(b *bytes.Buffer, body []byte) []byte {
	w := quotedprintable.NewWriter(b)
	_, _ = w.Write(body)
	_ = w.Close()
	return b.Bytes()
}

// validName accepts plausible account names only (no header or SMTP
// command injection through odd names).
func validName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, c := range s {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._-$", c)
		if !ok {
			return false
		}
	}
	return true
}

// clean makes a value safe for a header line.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r < 0x20 {
			return ' '
		}
		return r
	}, s)
}

// Message formats the mail about p.
func (e *Email) Message(p broker.Pending) []byte {
	var b bytes.Buffer
	subject := fmt.Sprintf("[mcp-gateway] Approval needed: %s/%s for %s", p.Server, p.Name, p.Principal.Sub)
	hdr := func(k, v string) { fmt.Fprintf(&b, "%s: %s\r\n", k, v) }
	hdr("From", clean(e.config().From))
	hdr("To", "undisclosed-recipients:;")
	hdr("Subject", mime.QEncoding.Encode("utf-8", clean(subject)))
	hdr("Date", e.now().Format(time.RFC1123Z))
	hdr("Message-ID", fmt.Sprintf("<%s@%s>", p.ID, clean(e.host)))
	hdr("Auto-Submitted", "auto-generated")
	hdr("MIME-Version", "1.0")
	hdr("Content-Type", "text/plain; charset=utf-8")
	hdr("Content-Transfer-Encoding", "quoted-printable")
	b.WriteString("\r\n")
	var body bytes.Buffer

	// Values come from clients and backends: one line each.
	line := func(format string, a ...any) {
		for i, v := range a {
			if s, ok := v.(string); ok {
				a[i] = clean(s)
			}
		}
		fmt.Fprintf(&body, format+"\r\n", a...)
	}
	line("An AI agent asks for approval:")
	line("")
	who := p.Principal.Sub
	if p.Principal.Issuer != "" {
		who += " (" + p.Principal.Issuer + ")"
	}
	line("  Principal:  %s via %s", who, p.Principal.Transport)
	if p.Principal.Client.Name != "" {
		line("  Client:     %s %s (self-reported)", p.Principal.Client.Name, p.Principal.Client.Version)
	}
	line("  Call:       %s %s/%s", p.Action, p.Server, p.Name)
	if p.OverRate != "" {
		line("  Asked:      the rate %s was reached (the call runs once if approved)", p.OverRate)
	}
	if e.config().IncludeArgs && len(p.Args) > 0 {
		args, _ := display.JSON(p.Args, "              ", "  ")
		fmt.Fprintf(&body, "  Arguments:  %s\r\n", strings.ReplaceAll(args, "\n", "\r\n"))
	}
	line("  Times out:  %s", p.Expires.Local().Format(time.RFC1123))
	line("")
	if pv := p.Preview; pv != nil {
		// The server's account, from its preview tool (approval_preview).
		line("The server's account of the call (from its tool %s, not checked by the gateway):", pv.Tool)
		line("")
		for _, l := range strings.Split(pv.Text, "\n") {
			line("  %s", l)
		}
		if pv.Cut {
			line("  (cut: the server said more)")
		}
		line("")
	}
	if pr := p.Proposal; pr != nil {
		// The client's account, set apart from the gateway's facts above.
		line("The agent's own account of the call (its claim, not checked by the gateway):")
		line("")
		line("  Summary:    %s", pr.Summary)
		if pr.Impact != "" {
			for i, l := range strings.Split(pr.Impact, "\n") {
				if i == 0 {
					line("  Impact:     %s", l)
				} else {
					line("              %s", l)
				}
			}
		}
		for i, s := range pr.Steps {
			line("  Step %d:     %s", i+1, s)
		}
		for _, k := range slices.Sorted(maps.Keys(pr.Context)) {
			line("  %s: %s", k, pr.Context[k])
		}
		for _, w := range pr.Warnings {
			line("  WARNING:    %s", w)
		}
		line("")
	}
	if u := e.URL(p.ID); u != "" {
		line("Decide on the approval page: %s", u)
	} else if e.Cockpit {
		line("Decide in the MCP Gateway page of Cockpit (Approvals), approval %s.", p.ID)
	} else {
		line("Decide on the gateway's host: mcp-gateway-admin approvals approve %s", p.ID)
		line("(or deny %s).", p.ID)
	}
	line("")
	line("Only approve what you expect. This mail is informational: approving")
	line("happens on the page, where you authenticate.")
	return finish(&b, body.Bytes())
}

// smtpSend delivers msg through the configured mail server.
func (e *Email) smtpSend(ctx context.Context, to []string, msg []byte) error {
	st := e.state.Load()
	host, _, _ := net.SplitHostPort(st.cfg.SMTP)
	d := net.Dialer{}
	conn, err := d.DialContext(ctx, "tcp", st.cfg.SMTP)
	if err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return err
	}
	defer func() { _ = c.Close() }()
	if err := c.Hello(e.host); err != nil {
		return err
	}
	if ok, _ := c.Extension("STARTTLS"); ok && st.cfg.StartTLS != "never" {
		if err := c.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
			return err
		}
	} else if st.cfg.StartTLS == "always" {
		return errors.New("notify: the mail server does not offer STARTTLS")
	}
	if st.cfg.Username != "" {
		// PlainAuth refuses to send the password unencrypted except to
		// localhost.
		if err := c.Auth(smtp.PlainAuth("", st.cfg.Username, st.password, host)); err != nil {
			return err
		}
	}
	if err := c.Mail(st.cfg.From); err != nil {
		return err
	}
	for _, rcpt := range to {
		if err := c.Rcpt(rcpt); err != nil {
			return fmt.Errorf("recipient %s: %w", rcpt, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// Directory is what SSSD's InfoPipe added to a group's members.
type Directory struct {
	// Names are the users it found whose primary group the group is,
	// not found otherwise.
	Names []string
	// Truncated: SSSD's search stopped at the limit, some may be missing.
	Truncated bool
	// Err is why InfoPipe did not answer (ErrNoInfoPipe,
	// ErrInfoPipeDenied, ...); nil if it did, or was not asked.
	Err error
}

// getentMembers lists a group's members through NSS (also SSSD, LDAP):
// those its entry lists, and the users whose primary group it is, as far
// as NSS enumerates users (SSSD and LDAP often do not, without
// enumerate = true), among the known users, looked up by name, and as
// SSSD's InfoPipe finds them if ifp is set.
func getentMembers(ctx context.Context, group string, known []string, ifp *InfoPipe) ([]string, Directory, error) {
	var dir Directory
	if !validName(group) {
		return nil, dir, fmt.Errorf("invalid group name %q", group)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "getent", "group", group).Output()
	if err != nil {
		return nil, dir, err
	}
	gid, members := parseGroup(string(out))
	if gid == "" {
		return members, dir, nil
	}
	// An enumeration that fails leaves the listed members.
	if passwd, err := exec.CommandContext(ctx, "getent", "passwd").Output(); err == nil {
		members = appendNew(members, primaryMembers(string(passwd), gid)...)
	}
	members = appendNew(members, knownMembers(ctx, gid, known)...)
	if ifp != nil {
		if n, err := strconv.ParseUint(gid, 10, 32); err == nil {
			// The directory search has its own time: SSSD may fetch
			// thousands of users.
			ictx, icancel := context.WithTimeout(context.WithoutCancel(ctx), ifpTimeout)
			defer icancel()
			var names []string
			names, dir.Truncated, dir.Err = ifp.PrimaryMembers(ictx, uint32(n))
			for _, name := range names {
				if !slices.Contains(members, name) {
					dir.Names = append(dir.Names, name)
					members = append(members, name)
				}
			}
		}
	}
	return members, dir, nil
}

// ifpTimeout bounds one InfoPipe lookup.
const ifpTimeout = 60 * time.Second

// logDirectory logs, once per group and outcome, what InfoPipe did not
// do: a refusal an administrator can fix as a warning, its absence (the
// usual case without SSSD) not at all.
func (e *Email) logDirectory(group string, dir Directory) {
	var msg string
	switch {
	case dir.Err == nil && !dir.Truncated:
		return
	case errors.Is(dir.Err, ErrNoInfoPipe):
		return
	case dir.Err != nil:
		msg = dir.Err.Error()
	default:
		msg = fmt.Sprintf("SSSD's search stopped at %d users: some whose primary group it is may be missing", MaxInfoPipeUsers)
	}
	if _, logged := e.logged.LoadOrStore(group+"\x00"+msg, true); !logged {
		e.Log.Warn("approval mail: primary-group members from SSSD's directories not found", "group", group, "reason", msg)
	}
}

// GroupMembers lists a group's members as approval mail finds them: the
// members its entry lists, and the users whose primary group it is, as
// far as NSS enumerates users, among known (the users the gateway has
// seen, Seen) and as SSSD's InfoPipe finds them if ifp is set (dir).
func GroupMembers(ctx context.Context, group string, known []string, ifp *InfoPipe) ([]string, Directory, error) {
	return getentMembers(ctx, group, known, ifp)
}

// knownMembers returns the users of known whose primary group is gid,
// looked up by name (getent passwd NAME...), which works without
// enumeration.
func knownMembers(ctx context.Context, gid string, known []string) []string {
	if len(known) == 0 {
		return nil
	}
	// getent exits 2 if one of the names is unknown (a user since
	// removed) and prints the others.
	passwd, _ := exec.CommandContext(ctx, "getent", append([]string{"passwd", "--"}, known...)...).Output()
	return primaryMembers(string(passwd), gid)
}

// parseGroup returns the gid and the listed members of a group entry
// (name:password:gid:members).
func parseGroup(entry string) (gid string, members []string) {
	fields := strings.Split(strings.TrimSpace(entry), ":")
	if len(fields) < 4 {
		return "", nil
	}
	if fields[3] != "" {
		members = strings.Split(fields[3], ",")
	}
	return fields[2], members
}

// primaryMembers returns the users of passwd entries (name:password:uid:
// gid:...) whose primary group is gid.
func primaryMembers(passwd, gid string) []string {
	var users []string
	for _, line := range strings.Split(passwd, "\n") {
		fields := strings.Split(line, ":")
		if len(fields) >= 4 && fields[3] == gid && fields[0] != "" {
			users = append(users, fields[0])
		}
	}
	return users
}

// appendNew appends the names not in list yet.
func appendNew(list []string, names ...string) []string {
	for _, n := range names {
		if !slices.Contains(list, n) {
			list = append(list, n)
		}
	}
	return list
}
