package broker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sdrahn/mcp-gateway/internal/audit"
	"github.com/sdrahn/mcp-gateway/internal/metrics"
	"github.com/sdrahn/mcp-gateway/internal/pep"
	"github.com/sdrahn/mcp-gateway/internal/principal"
	"github.com/sdrahn/mcp-gateway/internal/proposal"
	"github.com/sdrahn/mcp-gateway/internal/store"
)

// Grant lifetimes.
const (
	OnceTTL    = time.Minute
	SessionTTL = 8 * time.Hour
	// MaxGrantTTL bounds duration scopes offered by policy ("24h", ...).
	MaxGrantTTL = 30 * 24 * time.Hour
	// OrphanOnceTTL is how long a "once" grant from an approval decided
	// while no call was waiting stays usable: the agent's next attempt
	// takes it.
	OrphanOnceTTL = 15 * time.Minute
	// NoWaitTTL is how long an approval stays pending that its call did
	// not wait for (approvals.no_wait): long enough for the agent's user
	// to find an approver, who decides it for the agent's next attempt.
	// A denial of it is kept as long, for that attempt (TakeDenial).
	NoWaitTTL = 15 * time.Minute
)

// Errors.
var (
	// ErrNoChannel means no approval channel usable for this request is
	// available; the request must be denied.
	ErrNoChannel = errors.New("broker: no usable approval channel")
	ErrNotFound  = errors.New("broker: no such approval")
	ErrForbidden = errors.New("broker: not allowed to approve this request")
	ErrBadScope  = errors.New("broker: scope not offered")
)

// ElicitParams are the params of a form-mode elicitation/create request.
type ElicitParams struct {
	Message         string         `json:"message"`
	RequestedSchema map[string]any `json:"requestedSchema"`
}

// URLElicitParams are the params of a URL-mode elicitation/create request
// (MCP 2025-11-25): the client offers the user to open URL; the result
// only says whether they agreed, the decision happens on that page.
type URLElicitParams struct {
	Mode          string `json:"mode"`
	Message       string `json:"message"`
	URL           string `json:"url"`
	ElicitationID string `json:"elicitationId"`
}

// ElicitResult is the result of an elicitation/create request.
type ElicitResult struct {
	// Action is "accept", "decline" or "cancel".
	Action  string         `json:"action"`
	Content map[string]any `json:"content,omitempty"`
}

// Elicitor is the client side of a session, as seen by the broker.
type Elicitor interface {
	// SupportsForm and SupportsURL report the elicitation modes the
	// client declared.
	SupportsForm() bool
	SupportsURL() bool
	// Elicit sends elicitation/create with params (ElicitParams or
	// URLElicitParams) and waits for the result.
	Elicit(ctx context.Context, params any) (ElicitResult, error)
	// Notify sends a notification to the client.
	Notify(method string, params any)
}

// Options configure a Broker.
type Options struct {
	// Timeout bounds how long a request waits for a human decision.
	Timeout time.Duration
	// GrantsFile persists duration grants ("" = memory only).
	GrantsFile string
	// PendingFile persists pending url and oob approvals, so they survive
	// the waiting call and restarts ("" = memory only).
	PendingFile string
	// NoticesFile persists notices ("" = memory only).
	NoticesFile string
	// ReviewsFile persists review items ("" = memory only).
	ReviewsFile string
	// URLTemplate is the approval page URL with "{id}" for the approval
	// id; empty disables the url channel.
	URLTemplate string
	// OOB enables out-of-band approvals (the control API is serving).
	OOB bool
	// Policy decides who may decide on approvals and manage grants
	// (data.mcp.approvals); nil allows only the principal themself.
	Policy BoolPolicy
	// Audit, if set, records approval decisions and grant revocations.
	Audit *audit.Logger
	Log   *slog.Logger
	// Shared, if set, keeps the grants, pending approvals, notices and
	// reviews in a shared store instead of the files
	// (docs/architecture.md, section 5.12.5).
	Shared *Shared
}

// Shared is the shared store's collections a broker keeps its state in.
type Shared struct {
	// Context ends the collections' watches and writers.
	Context context.Context
	// Grants holds the duration and stored once grants.
	Grants store.Collection
	// Pending, Notices and Reviews hold what PendingFile, NoticesFile and
	// ReviewsFile do: each replica's records named after it (Replica),
	// the others' followed and shown with them.
	Pending, Notices, Reviews store.Collection
	Replica                   string
	// Requests holds the changes asked of another replica's records: a
	// decision, a dismissal, a verdict (requests.go).
	Requests store.Collection
}

// BoolPolicy answers boolean policy queries (pep.OPA implements it).
type BoolPolicy interface {
	Bool(ctx context.Context, path string, input any) (bool, error)
}

// Policy paths for approver decisions.
const (
	approvePath        = "/v1/data/mcp/approvals/allow"
	approveOthersPath  = "/v1/data/mcp/approvals/allow_without_self"
	manageGrantPath    = "/v1/data/mcp/approvals/manage_grant"
	manageInstancePath = "/v1/data/mcp/approvals/manage_instance"
	manageSignInPath   = "/v1/data/mcp/approvals/manage_sign_in"
	manageTaskPath     = "/v1/data/mcp/approvals/manage_task"
	manageSessionPath  = "/v1/data/mcp/approvals/manage_session"
	reviewPolicyPath   = "/v1/data/mcp/approvals/review_policy"
)

// Broker obtains approvals and keeps grants.
type Broker struct {
	opts Options
	// live holds the options a configuration reload changes (Timeout,
	// URLTemplate); see SetApprovals.
	live  atomic.Pointer[liveOptions]
	now   func() time.Time
	store *Store
	log   *slog.Logger
	// where pending approvals, notices and reviews are kept
	pendingStore, noticesStore, reviewsStore stateKept
	// requests are the changes asked of other replicas' records, and of
	// this one's (nil without a shared store).
	requests *requests
	// remoteKick has a value when another replica's pending approvals,
	// notices or review items changed (remote.go).
	remoteKick chan struct{}

	mu      sync.Mutex
	pending map[string]*Pending
	subs    map[chan Event]struct{}
	// declined are approvals denied while no call waited for them, for
	// the next attempt of the same request (TakeDenial); not persisted.
	declined []declinedRequest
	// notices to approvers (notices.go)
	notices map[string]*storedNotice
	// reviews of calls that ran (reviews.go)
	reviews map[string]*Review
}

// declinedRequest is a request denied while no call waited.
type declinedRequest struct {
	p     Pending // the request (principal, action, target, arguments)
	until time.Time
}

// Event is a change of the pending approvals or the notices, for
// subscribers (the control API's event stream, e-mail notifications).
type Event struct {
	// Type is "pending" (an approval appeared, was taken over by a new
	// attempt, or lost its waiting call) or "resolved" (decided, timed
	// out, declined, expired); "notice" (posted) or "notice-closed"
	// (expired, or dismissed by Reader); "review" (a review item, new
	// or with a new verdict) or "review-closed" (expired).
	Type string `json:"type"`
	ID   string `json:"id"`
	// New marks the first announcement of an approval or notice.
	New     bool     `json:"new,omitempty"`
	Pending *Pending `json:"pending,omitempty"` // a copy, for "pending"
	Notice  *Notice  `json:"notice,omitempty"`  // a copy, for "notice"
	Review  *Review  `json:"review,omitempty"`  // a copy, for "review"
	// Reader is who dismissed a notice (notice-closed for them only);
	// "" for all.
	Reader string `json:"-"`
	// Replica, with several replicas, names the replica that holds the
	// approval, notice or review item when it is another one's (remote.go):
	// shown here, but announced by mail and webhooks there only.
	Replica string `json:"replica,omitempty"`
	// Rechecked marks the "pending" event of an approval that a changed
	// policy still asks for (Recheck): approvers it names now and did not
	// before are told about it.
	Rechecked bool `json:"rechecked,omitempty"`
	// Reason, for "resolved", is "policy" when a changed policy decided
	// the call instead of a person (Recheck), with Decision "allow" or
	// "deny"; empty otherwise.
	Reason   string `json:"reason,omitempty"`
	Decision string `json:"decision,omitempty"`
}

// Subscribe returns a channel of pending approval events and a function
// ending the subscription. Events that a slow subscriber does not take in
// time are dropped.
func (b *Broker) Subscribe() (<-chan Event, func()) {
	ch := make(chan Event, 64)
	b.mu.Lock()
	if b.subs == nil {
		b.subs = map[chan Event]struct{}{}
	}
	b.subs[ch] = struct{}{}
	b.mu.Unlock()
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			b.mu.Lock()
			delete(b.subs, ch)
			b.mu.Unlock()
		})
	}
}

// publish sends ev to the subscribers. Caller holds b.mu.
func (b *Broker) publish(ev Event) {
	for ch := range b.subs {
		select {
		case ch <- ev:
		default:
			b.log.Warn("approval event dropped for a slow subscriber", "id", ev.ID)
		}
	}
}

// publishPending announces p. Caller holds b.mu.
func (b *Broker) publishPending(p *Pending, isNew bool) {
	c := *p
	b.publish(Event{Type: "pending", ID: p.ID, New: isNew, Pending: &c})
}

// ApprovalURL returns the approval page URL for id ("" without
// approvals.url_template).
func (b *Broker) ApprovalURL(id string) string {
	if b.urlTemplate() == "" {
		return ""
	}
	return b.approvalURL(id)
}

// Pending is an approval waiting for a human decision.
type Pending struct {
	ID        string              `json:"id"`
	Channel   pep.Channel         `json:"channel"`
	Principal principal.Principal `json:"principal"`
	Action    string              `json:"action"`
	Server    string              `json:"server"`
	Name      string              `json:"name"`
	Args      map[string]any      `json:"args,omitempty"`
	Prompt    string              `json:"prompt"`
	// Proposal is the client's account of the call (its claim, marked
	// client_supplied), if it sent one.
	Proposal *proposal.Proposal `json:"proposal,omitempty"`
	// Preview is the server's account of the call, from its preview tool
	// (approval_preview), if it has one.
	Preview *proposal.Preview `json:"preview,omitempty"`
	// OverRate is the rate whose being reached asks for this approval
	// (obligation approval_over_rate), if that is why.
	OverRate string    `json:"over_rate,omitempty"`
	Scopes   []string  `json:"scopes"`
	Created  time.Time `json:"created"`
	Expires  time.Time `json:"expires"`
	// Waiting tells whether a call waits for the decision. An approval
	// whose call went away (the client left, the gateway restarted) stays
	// pending until it expires; deciding it stores the grant for the
	// agent's next attempt, which also picks up the approval itself if it
	// comes first.
	Waiting bool `json:"waiting"`

	result chan answer // nil channel: no call waits
	// recheck decides the call again when the policy changes (Recheck);
	// nil for an approval restored from an earlier run or another
	// replica's.
	recheck func(context.Context) (pep.Decision, bool)
}

// answer is what the call waiting for an approval gets: the grant of a
// person's decision (nil: denied), or the decision of a changed policy
// that no longer asks for the approval (Recheck).
type answer struct {
	grant  *pep.Grant
	policy *pep.Decision
}

// Approver is a human deciding on approvals: through the control API,
// identified by the kernel (a local account), or signed in on the
// gateway's approval page (Remote).
type Approver struct {
	Name   string   `json:"name"`
	UID    uint32   `json:"uid"`
	Groups []string `json:"groups"`
	// Remote: signed in with the identity provider on the approval page,
	// not identified by the kernel. A remote approver is never root, even
	// when its sign-in maps to uid 0, and policy sees "remote": true.
	Remote bool `json:"-"`
	// Issuer is a remote approver's identity provider.
	Issuer string `json:"-"`
	// NoUID: a remote approver without a local account; uid is left out
	// (so "self" matches nothing).
	NoUID bool `json:"-"`
}

// PolicyApprover is the approver as approver rules see it: uid only for
// an approver with a local account, so that "self" matches nothing for a
// remote approver without one.
type PolicyApprover struct {
	Name   string   `json:"name"`
	UID    *uint32  `json:"uid,omitempty"`
	Groups []string `json:"groups"`
	// Remote and Issuer: signed in on the approval page.
	Remote bool   `json:"remote,omitempty"`
	Issuer string `json:"issuer,omitempty"`
}

// policyView is a as approver rules see it.
func (a Approver) policyView() *PolicyApprover {
	v := &PolicyApprover{Name: a.Name, Groups: a.Groups, Remote: a.Remote, Issuer: a.Issuer}
	if !a.NoUID {
		uid := a.UID
		v.UID = &uid
	}
	return v
}

// Root reports whether a is the local root account, which may do
// everything the control API offers.
func (a Approver) Root() bool { return !a.Remote && a.UID == 0 }

// owns reports whether uid (nil: no local account) is a's own.
func (a Approver) owns(uid *uint32) bool { return !a.NoUID && uid != nil && *uid == a.UID }

// New returns a broker.
func New(opts Options) (*Broker, error) {
	log := opts.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	b := &Broker{opts: opts, now: time.Now, log: log, pending: map[string]*Pending{}}
	b.live.Store(&liveOptions{timeout: opts.Timeout, urlTemplate: opts.URLTemplate})
	now := func() time.Time { return b.now() }
	var grants *Store
	var err error
	if sh := opts.Shared; sh != nil {
		grants, err = OpenSharedStore(sh.Context, sh.Grants, now, log)
	} else {
		grants, err = OpenStore(opts.GrantsFile, now)
	}
	if err != nil {
		return nil, err
	}
	b.store = grants
	b.pendingStore = stateKept{file: opts.PendingFile, what: "pending approvals"}
	b.noticesStore = stateKept{file: opts.NoticesFile, what: "notices"}
	b.reviewsStore = stateKept{file: opts.ReviewsFile, what: "review items"}
	var pendingItems, noticeItems, reviewItems map[string][]byte
	if sh := opts.Shared; sh != nil {
		b.remoteKick = make(chan struct{}, 1)
		kick := func() {
			select {
			case b.remoteKick <- struct{}{}:
			default:
			}
		}
		for _, s := range []struct {
			c     store.Collection
			p     *stateKept
			items *map[string][]byte
		}{{sh.Pending, &b.pendingStore, &pendingItems}, {sh.Notices, &b.noticesStore, &noticeItems}, {sh.Reviews, &b.reviewsStore, &reviewItems}} {
			if *s.p, *s.items, err = openTable(sh.Context, s.c, sh.Replica, log, s.p.what, kick); err != nil {
				return nil, err
			}
		}
	}
	if err := b.loadPending(pendingItems); err != nil {
		return nil, err
	}
	if err := b.loadNotices(noticeItems); err != nil {
		return nil, err
	}
	if err := b.loadReviews(reviewItems); err != nil {
		return nil, err
	}
	if sh := opts.Shared; sh != nil && sh.Requests != nil {
		if err := b.openRequests(sh.Context, sh.Requests, sh.Replica); err != nil {
			return nil, fmt.Errorf("broker: requests: %w", err)
		}
	}
	if sh := opts.Shared; sh != nil {
		go b.followRemote(sh.Context, b.remoteState())
	}
	return b, nil
}

// Adopt takes over the pending approvals, notices and review items of
// replicas that are gone (live reports which are not), and of a single
// replica before there were several: the approvals kept without a
// waiting call, as after a restart.
func (b *Broker) Adopt(ctx context.Context, live func(replica string) bool) {
	pending := adopt[Pending](ctx, b.pendingStore, live, b.log)
	notices := adopt[storedNotice](ctx, b.noticesStore, live, b.log)
	reviews := adopt[Review](ctx, b.reviewsStore, live, b.log)
	if len(pending)+len(notices)+len(reviews) == 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, p := range pending {
		if p.ID != "" && p.Expires.After(b.now()) && b.pending[p.ID] == nil {
			orphan(p)
			b.pending[p.ID] = p
			b.log.Info("approval adopted from a replica that is gone", "id", p.ID, "sub", p.Principal.Sub, "server", p.Server)
			// Not new: mail and webhooks announced it where it was asked.
			b.publishPending(p, false)
		}
	}
	for _, n := range notices {
		if n.ID != "" && n.Expires.After(b.now()) && b.notices[n.ID] == nil {
			b.notices[n.ID] = n
		}
	}
	for _, r := range reviews {
		if r.ID != "" && r.Expires.After(b.now()) && b.reviews[r.ID] == nil {
			b.reviews[r.ID] = r
		}
	}
	b.persistPending()
	b.persistNotices()
	b.persistReviews()
}

// remotePending returns the other replicas' unexpired pending approvals
// not here, by id.
func (b *Broker) remotePending() map[string]*Pending {
	out := others[Pending](b.pendingStore, b.log)
	for id, p := range out {
		if !p.Expires.After(b.now()) {
			delete(out, id)
		}
	}
	return out
}

// Flush waits until the state saved so far is in the shared store, or
// ctx ends (at once without one).
func (b *Broker) Flush(ctx context.Context) error {
	for _, p := range []stateKept{b.pendingStore, b.noticesStore, b.reviewsStore} {
		if p.table != nil {
			if err := p.table.Flush(ctx); err != nil {
				return err
			}
		}
	}
	return nil
}

// liveOptions are the options a configuration reload changes.
type liveOptions struct {
	timeout     time.Duration
	urlTemplate string
}

// SetApprovals changes the approval timeout and the approval page's URL
// template (a reload of the configuration). Approvals already pending
// keep their expiry.
func (b *Broker) SetApprovals(timeout time.Duration, urlTemplate string) {
	b.live.Store(&liveOptions{timeout: timeout, urlTemplate: urlTemplate})
}

func (b *Broker) timeout() time.Duration { return b.live.Load().timeout }

func (b *Broker) urlTemplate() string { return b.live.Load().urlTemplate }

// loadPending restores the pending approvals of a previous run; no call
// waits for them any more.
func (b *Broker) loadPending(items map[string][]byte) error {
	list, err := loadList[Pending](b.pendingStore, items, b.log)
	if err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, p := range list {
		if p.ID == "" || !p.Expires.After(b.now()) {
			continue
		}
		orphan(p)
		b.pending[p.ID] = p
		b.log.Info("approval restored", "id", p.ID, "sub", p.Principal.Sub, "server", p.Server, "name", p.Name)
	}
	b.persistPending()
	return nil
}

// orphan marks p as having no waiting call. The session scope goes: the
// session that asked is gone.
func orphan(p *Pending) {
	p.result = nil
	p.Waiting = false
	p.Scopes = slices.DeleteFunc(slices.Clone(p.Scopes), func(s string) bool { return s == "session" })
	if len(p.Scopes) == 0 {
		p.Scopes = []string{"once"}
	}
}

// persistPending writes the pending approvals. Caller holds b.mu.
func (b *Broker) persistPending() {
	saveMap(b.pendingStore, b.pending, func(p *Pending) time.Time { return p.Created }, b.log)
}

// pruneExpired drops orphaned approvals past their expiry (waiting ones
// end with their call). Caller holds b.mu.
func (b *Broker) pruneExpired() {
	changed := false
	for id, p := range b.pending {
		if p.result == nil && !p.Expires.After(b.now()) {
			delete(b.pending, id)
			b.publish(Event{Type: "resolved", ID: id})
			changed = true
		}
	}
	if changed {
		b.persistPending()
	}
}

// Grants returns the principal's unexpired grants for server/tool
// (without stored "once" grants; see TakeOnce).
func (b *Broker) Grants(p principal.Principal, server, tool string) []pep.Grant {
	return b.store.Match(p, server, tool)
}

// TakeOnce takes a stored "once" grant of p for server/tool (from an
// approval decided while no call was waiting). The caller consumes it
// with the call it allows, or gives it back with ReturnOnce.
func (b *Broker) TakeOnce(p principal.Principal, server, tool string) (pep.Grant, bool) {
	return b.store.TakeOnce(p, server, tool)
}

// ReturnOnce gives back a grant from TakeOnce that did not allow a call.
func (b *Broker) ReturnOnce(g pep.Grant) {
	if err := b.store.Add(g); err != nil {
		b.log.Warn("returning once grant failed", "grant", g.ID, "err", err)
	}
}

// EndSession drops the session grants of a session.
func (b *Broker) EndSession(sessionID string) { b.store.EndSession(sessionID) }

// Approve asks a human to approve the request described by in, through
// the policy's channel or its fallback. It returns the resulting grant, or
// nil if the request was declined. A "once" grant is returned but not
// stored, so it is consumed by the single re-evaluation that uses it.
func (b *Broker) Approve(ctx context.Context, el Elicitor, in pep.Input, ask pep.AskSpec) (*pep.Grant, error) {
	ask = withScopes(ask)
	c, err := b.Channel(el, ask)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, b.timeout())
	defer cancel()
	switch c {
	case pep.ChannelForm:
		return b.viaForm(ctx, el, in, ask)
	case pep.ChannelURL:
		return b.viaURL(ctx, el, in, ask)
	default:
		return b.viaOOB(ctx, el, in, ask)
	}
}

// Channel returns the channel an approval asked with ask takes for the
// client el: the policy's channel, else its fallback, whichever the
// client and the gateway's configuration make usable; ErrNoChannel if
// neither is.
func (b *Broker) Channel(el Elicitor, ask pep.AskSpec) (pep.Channel, error) {
	for _, c := range []pep.Channel{ask.Channel, pep.Channel(ask.Fallback)} {
		switch c {
		case pep.ChannelForm:
			if el.SupportsForm() {
				return c, nil
			}
		case pep.ChannelURL:
			if b.urlTemplate() != "" && el.SupportsURL() {
				return c, nil
			}
		case pep.ChannelOOB:
			if b.opts.OOB {
				return c, nil
			}
		}
	}
	return "", ErrNoChannel
}

// withScopes returns ask with its scopes, "once" if policy named none.
func withScopes(ask pep.AskSpec) pep.AskSpec {
	if len(ask.Scopes) == 0 {
		ask.Scopes = []string{"once"}
	}
	return ask
}

// --- form ---------------------------------------------------------------

func (b *Broker) viaForm(ctx context.Context, el Elicitor, in pep.Input, ask pep.AskSpec) (*pep.Grant, error) {
	res, err := el.Elicit(ctx, formParams(in, ask.Prompt, ask.Scopes))
	if err != nil {
		return nil, fmt.Errorf("broker: elicitation failed: %w", err)
	}
	return b.formAnswer(in, ask, res)
}

// formAnswer records the client's answer res to an approval form: the
// grant, nil if declined.
func (b *Broker) formAnswer(in pep.Input, ask pep.AskSpec, res ElicitResult) (*pep.Grant, error) {
	if res.Action != "accept" {
		b.auditApproval("", false, in.Principal, in.Resource.Server, in.Resource.Name, in.Principal.Sub, "", pep.ChannelForm, "", in.Proposal, ask.OverRate)
		return nil, nil
	}
	scope, _ := res.Content["scope"].(string)
	// With form mode the governed client answers itself; the approval is
	// recorded as the principal's own.
	g, err := b.grant(in.Principal, in.Resource.Server, in.Resource.Name, scope, ask.Scopes, in.Principal.Sub, pep.ChannelForm, "")
	if err == nil {
		b.auditApproval(g.ID, true, in.Principal, in.Resource.Server, in.Resource.Name, in.Principal.Sub, scope, pep.ChannelForm, "", in.Proposal, ask.OverRate)
	}
	return g, err
}

var scopeTitles = map[string]string{
	"once":    "Only this call",
	"session": "For this session",
}

func scopeTitle(s string) string {
	if t, ok := scopeTitles[s]; ok {
		return t
	}
	return "For " + s
}

func describe(in pep.Input, prompt string) string {
	if prompt == "" {
		prompt = fmt.Sprintf("Allow %s/%s?", in.Resource.Server, in.Resource.Name)
	}
	args, _ := json.MarshalIndent(in.Args, "", "  ")
	msg := fmt.Sprintf("[mcp-gateway] %s\n\nServer: %s\nTool: %s\nArguments:\n%s",
		prompt, in.Resource.Server, in.Resource.Name, args)
	if pv := in.Preview; pv != nil {
		msg += fmt.Sprintf("\n\nThe server's account (from its tool %s, not checked by the gateway):\n%s", pv.Tool, pv.Text)
	}
	return msg
}

func formParams(in pep.Input, prompt string, scopes []string) ElicitParams {
	titles := make([]string, len(scopes))
	for i, s := range scopes {
		titles[i] = scopeTitle(s)
	}
	return ElicitParams{
		Message: describe(in, prompt),
		RequestedSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"scope": map[string]any{
					"type":        "string",
					"title":       "Approve",
					"description": "Choose how long this approval lasts. Decline to deny the call.",
					"enum":        scopes,
					"enumNames":   titles,
				},
			},
			"required": []string{"scope"},
		},
	}
}

// --- url and out-of-band ------------------------------------------------

func (b *Broker) approvalURL(id string) string {
	return strings.ReplaceAll(b.urlTemplate(), "{id}", id)
}

func (b *Broker) viaURL(ctx context.Context, el Elicitor, in pep.Input, ask pep.AskSpec) (g *pep.Grant, err error) {
	p := b.addPending(in, ask, pep.ChannelURL, true, 0)
	defer func() {
		b.endWait(p, err)
		if errors.Is(err, errDeclinedToOpen) {
			g, err = nil, nil // declined
		}
	}()
	defer el.Notify("notifications/elicitation/complete", map[string]any{"elicitationId": p.ID})

	type elicited struct {
		res ElicitResult
		err error
	}
	opened := make(chan elicited, 1)
	go func() {
		res, err := el.Elicit(ctx, b.urlParams(in, ask, p.ID))
		opened <- elicited{res, err}
	}()
	for {
		select {
		case a := <-p.result:
			return a.result()
		case e := <-opened:
			if e.err != nil {
				return nil, fmt.Errorf("broker: elicitation failed: %w", e.err)
			}
			if e.res.Action != "accept" {
				return nil, errDeclinedToOpen
			}
			opened = nil // keep waiting for the decision on the page
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (b *Broker) viaOOB(ctx context.Context, el Elicitor, in pep.Input, ask pep.AskSpec) (g *pep.Grant, err error) {
	p := b.addPending(in, ask, pep.ChannelOOB, true, 0)
	defer func() { b.endWait(p, err) }()
	b.notifyOOB(el, in, p.ID)
	select {
	case a := <-p.result:
		return a.result()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// urlParams is the URL elicitation of approval id.
func (b *Broker) urlParams(in pep.Input, ask pep.AskSpec, id string) URLElicitParams {
	return URLElicitParams{
		Mode:          "url",
		Message:       describe(in, ask.Prompt) + "\n\nOpen the approval page to decide.",
		URL:           b.approvalURL(id),
		ElicitationID: id,
	}
}

// MetaApproval is the _meta key of the approval notice: {"id": the
// approval id}, and, added by the router, the client request it is for
// ("requestId", "progressToken": what the request's _meta had), so that a
// client with several calls of one tool in flight knows which one waits.
const MetaApproval = "io.github.sdrahn.mcp-gateway/approval"

// notifyOOB tells the client where approval id is decided.
func (b *Broker) notifyOOB(el Elicitor, in pep.Input, id string) {
	where := "on the mcp-gateway approvals page"
	if b.urlTemplate() != "" {
		where = "at " + b.approvalURL(id)
	}
	el.Notify("notifications/message", map[string]any{
		"level":  "notice",
		"logger": "mcp-gateway",
		"data":   fmt.Sprintf("Waiting for approval of %s/%s %s (id %s).", in.Resource.Server, in.Resource.Name, where, id),
		"_meta":  map[string]any{MetaApproval: map[string]any{"id": id}},
	})
}

// addPending registers a pending approval for in, with a waiting call
// if waiting, expiring after ttl (0: approval_timeout). An approval of
// the same request left without a waiting call (by an earlier attempt,
// possibly before a restart) is taken over instead, keeping its id, so an
// approval page opened for it stays valid.
func (b *Broker) addPending(in pep.Input, ask pep.AskSpec, c pep.Channel, waiting bool, ttl time.Duration) *Pending {
	now := b.now()
	if ttl <= 0 {
		ttl = b.timeout()
	}
	var result chan answer
	if waiting {
		result = make(chan answer, 1)
	}
	b.mu.Lock()
	b.pruneExpired()
	for _, p := range b.pending {
		if p.result == nil && sameRequest(p, in) {
			p.Principal, p.Scopes, p.Channel, p.Prompt = in.Principal, ask.Scopes, c, ask.Prompt
			p.Proposal = in.Proposal // the new attempt's account
			p.Preview = in.Preview
			p.OverRate = ask.OverRate
			p.Expires = now.Add(ttl)
			p.result = result
			p.recheck = ask.Recheck
			p.Waiting = waiting
			b.persistPending()
			b.publishPending(p, false)
			b.mu.Unlock()
			b.log.Info("approval taken over by a new attempt", "id", p.ID, "sub", p.Principal.Sub, "server", p.Server, "name", p.Name)
			return p
		}
	}
	b.mu.Unlock()
	p := &Pending{
		ID:        "a-" + randomHex(16),
		Channel:   c,
		Principal: in.Principal,
		Action:    in.Action,
		Server:    in.Resource.Server,
		Name:      in.Resource.Name,
		Args:      in.Args,
		Proposal:  in.Proposal,
		Preview:   in.Preview,
		OverRate:  ask.OverRate,
		Prompt:    ask.Prompt,
		Scopes:    ask.Scopes,
		Created:   now,
		Expires:   now.Add(ttl),
		Waiting:   waiting,
		result:    result,
		recheck:   ask.Recheck,
	}
	b.mu.Lock()
	b.pending[p.ID] = p
	b.persistPending()
	b.publishPending(p, true)
	b.mu.Unlock()
	b.log.Info("approval pending", "id", p.ID, "channel", c, "sub", p.Principal.Sub, "server", p.Server, "name", p.Name)
	return p
}

// errDeclinedToOpen: the user did not open the URL-mode approval page.
var errDeclinedToOpen = errors.New("broker: approval page not opened")

// endWait ends the wait of the call for p: an approval decided, timed out
// or declined is gone; one whose call went away (the client left, the
// gateway shuts down) stays pending without a waiting call.
func (b *Broker) endWait(p *Pending, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.pending[p.ID] != p {
		return // decided
	}
	if errors.Is(err, context.Canceled) && p.Expires.After(b.now()) {
		orphan(p)
		b.log.Info("approval kept without a waiting call", "id", p.ID)
		b.publishPending(p, false)
	} else {
		delete(b.pending, p.ID)
		b.publish(Event{Type: "resolved", ID: p.ID})
	}
	b.persistPending()
}

// sameRequest reports whether pending approval p is for the same request
// as in: principal (not session), target and arguments.
func sameRequest(p *Pending, in pep.Input) bool {
	a, b := p.Principal, in.Principal
	if a.Transport != b.Transport || a.Issuer != b.Issuer || a.Sub != b.Sub || !sameUID(a.UID, b.UID) ||
		p.Action != in.Action || p.Server != in.Resource.Server || p.Name != in.Resource.Name {
		return false
	}
	x, _ := json.Marshal(p.Args)
	y, _ := json.Marshal(in.Args)
	return string(x) == string(y)
}

func sameUID(a, b *uint32) bool {
	return (a == nil && b == nil) || (a != nil && b != nil && *a == *b)
}

// ApproverInput is the input of the approver rules (data.mcp.approvals):
// the approver and what they want to act on.
type ApproverInput struct {
	Approver *PolicyApprover `json:"approver,omitempty"`
	Request  *ApprovalTarget `json:"request,omitempty"`
	Instance *InstanceTarget `json:"instance,omitempty"`
	Grant    *pep.Grant      `json:"grant,omitempty"`
	// SignIn is a principal's sign-in to a server (server and uid, as
	// for an instance).
	SignIn *InstanceTarget `json:"sign_in,omitempty"`
	// Task is an agent's task (roadmap step 32).
	Task *TaskTarget `json:"task,omitempty"`
	// Session is a client's session, or an agent of 2026-07-28 (roadmap
	// step 34).
	Session *SessionTarget `json:"session,omitempty"`
	// Notice is a notice to post or read (notices.go); with a notice,
	// Request is a request of its principal on one of its servers.
	Notice *NoticeTarget `json:"notice,omitempty"`
	// Review is a review item (reviews.go); Request is its call.
	Review *ReviewTarget `json:"review,omitempty"`
}

// SessionTarget is a client of the gateway, as approver rules see it: its
// principal, the endpoint ("all" for the aggregated one) and its servers,
// and the client's name and version as it gave them.
type SessionTarget struct {
	Sub       string              `json:"sub"`
	Issuer    string              `json:"iss,omitempty"`
	UID       *uint32             `json:"uid"`
	Transport principal.Transport `json:"transport"`
	Endpoint  string              `json:"endpoint"`
	Servers   []string            `json:"servers"`
	Client    principal.Client    `json:"client"`
}

// TaskTarget is an agent's task, as approver rules see it.
type TaskTarget struct {
	Server    string              `json:"server"`
	Tool      string              `json:"tool"`
	Sub       string              `json:"sub"`
	Issuer    string              `json:"iss,omitempty"`
	UID       *uint32             `json:"uid"`
	Transport principal.Transport `json:"transport"`
}

// ApprovalTarget is the call an approval is about, as approver rules see it.
type ApprovalTarget struct {
	Principal principal.Principal `json:"principal"`
	Server    string              `json:"server"`
	Name      string              `json:"name"`
	Action    string              `json:"action"`
	// Servers, for a notice (action "notice"): all the servers it names.
	Servers []string `json:"servers,omitempty"`
}

// Target returns the call p is about.
func (p *Pending) Target() *ApprovalTarget {
	return &ApprovalTarget{Principal: p.Principal, Server: p.Server, Name: p.Name, Action: p.Action}
}

// InstanceTarget is a backend instance, as approver rules see it.
type InstanceTarget struct {
	Server string  `json:"server"`
	UID    *uint32 `json:"uid"`
}

// ask queries the approver policy; errors deny. Root may always act: it
// controls the host (and the policy) anyway.
func (b *Broker) ask(ctx context.Context, a Approver, path string, input ApproverInput) bool {
	if a.Root() {
		return true
	}
	if b.opts.Policy == nil {
		return false
	}
	input.Approver = a.policyView()
	ok, err := b.opts.Policy.Bool(ctx, path, input)
	if err != nil {
		b.log.Warn("approver policy failed", "path", path, "err", err)
		return false
	}
	return ok
}

// mayApprove: as policy says; without policy, the principal themself.
// MayApprove reports whether a may decide on p.
func (b *Broker) MayApprove(ctx context.Context, a Approver, p Pending) bool {
	return b.mayApprove(ctx, a, &p)
}

func (b *Broker) mayApprove(ctx context.Context, a Approver, p *Pending) bool {
	if b.opts.Policy == nil && !a.Root() {
		return a.owns(p.Principal.UID)
	}
	return b.ask(ctx, a, approvePath, ApproverInput{Request: p.Target()})
}

// OwnOnly reports whether a may decide on the pending approval id only
// as its principal ("self"): no other approver rule names a, a is a
// local account and not root. Such a decision, made over the control
// socket, needs the user's password (roadmap step 40): the socket
// cannot tell the user from the user's agent. A policy without
// allow_without_self counts as naming no one else.
func (b *Broker) OwnOnly(ctx context.Context, a Approver, id string) (bool, error) {
	if a.Root() || a.Remote {
		return false, nil
	}
	p, err := b.GetPending(ctx, a, id)
	if err != nil {
		return false, err
	}
	if b.opts.Policy == nil {
		return a.owns(p.Principal.UID), nil
	}
	ok, err := b.opts.Policy.Bool(ctx, approveOthersPath, ApproverInput{Approver: a.policyView(), Request: p.Target()})
	if err != nil && !errors.Is(err, pep.ErrUndefined) {
		b.log.Warn("approver policy failed", "path", approveOthersPath, "err", err)
	}
	return !ok, nil
}

// MayReviewPolicy reports whether a may see how a role data change would
// change decisions ("what changes?"), which shows every principal's
// access: as policy says; without policy, root only.
func (b *Broker) MayReviewPolicy(ctx context.Context, a Approver) bool {
	return b.ask(ctx, a, reviewPolicyPath, ApproverInput{})
}

// MayManageTask reports whether a may see and cancel the task t
// (data.mcp.approvals.manage_task). A policy that does not define the
// rule decides as for the principal's instances of the server
// (manage_instance), so approval policies written before it keep
// working.
func (b *Broker) MayManageTask(ctx context.Context, a Approver, t TaskTarget) bool {
	if a.Root() {
		return true
	}
	if b.opts.Policy == nil {
		return a.owns(t.UID)
	}
	ok, err := b.opts.Policy.Bool(ctx, manageTaskPath, ApproverInput{Approver: a.policyView(), Task: &t})
	if errors.Is(err, pep.ErrUndefined) {
		return b.MayManageInstance(ctx, a, t.Server, t.UID)
	}
	if err != nil {
		b.log.Warn("approver policy failed", "path", manageTaskPath, "err", err)
		return false
	}
	return ok
}

// MayManageSession reports whether a may see and end the client c
// (data.mcp.approvals.manage_session). A policy that does not define the
// rule decides as for the principal's instances (manage_instance) of
// every server of the endpoint (of "default" for an endpoint without
// servers), so approval policies written before it keep working.
func (b *Broker) MayManageSession(ctx context.Context, a Approver, c SessionTarget) bool {
	if a.Root() {
		return true
	}
	if b.opts.Policy == nil {
		return a.owns(c.UID)
	}
	ok, err := b.opts.Policy.Bool(ctx, manageSessionPath, ApproverInput{Approver: a.policyView(), Session: &c})
	if errors.Is(err, pep.ErrUndefined) {
		servers := c.Servers
		if len(servers) == 0 {
			servers = []string{"default"}
		}
		for _, server := range servers {
			if !b.MayManageInstance(ctx, a, server, c.UID) {
				return false
			}
		}
		return true
	}
	if err != nil {
		b.log.Warn("approver policy failed", "path", manageSessionPath, "err", err)
		return false
	}
	return ok
}

// mayManage: as policy says; without policy, the principal's own grants.
// MayManageInstance reports whether a may see and stop a backend
// instance of server run for the principal with uid (nil: no local
// account). The same approver rules as for grants apply.
func (b *Broker) MayManageInstance(ctx context.Context, a Approver, server string, uid *uint32) bool {
	if b.opts.Policy == nil && !a.Root() {
		return a.owns(uid)
	}
	return b.ask(ctx, a, manageInstancePath, ApproverInput{Instance: &InstanceTarget{Server: server, UID: uid}})
}

// MayManageSignIn reports whether a may see and end the sign-in to server
// of the principal with uid (nil: no local account). The same approver
// rules as for instances apply.
func (b *Broker) MayManageSignIn(ctx context.Context, a Approver, server string, uid *uint32) bool {
	if b.opts.Policy == nil && !a.Root() {
		return a.owns(uid)
	}
	return b.ask(ctx, a, manageSignInPath, ApproverInput{SignIn: &InstanceTarget{Server: server, UID: uid}})
}

func (b *Broker) mayManage(ctx context.Context, a Approver, g pep.Grant) bool {
	if b.opts.Policy == nil && !a.Root() {
		return a.owns(g.UID)
	}
	return b.ask(ctx, a, manageGrantPath, ApproverInput{Grant: &g})
}

// snapshotPending copies the pending approvals.
func (b *Broker) snapshotPending() []Pending {
	remote := b.remotePending()
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pruneExpired()
	out := make([]Pending, 0, len(b.pending)+len(remote))
	for _, p := range b.pending {
		out = append(out, *p)
	}
	// The other replicas' (several replicas): shown here, decided where
	// their call waits.
	for id, p := range remote {
		if b.pending[id] == nil {
			out = append(out, *p)
		}
	}
	return out
}

// PendingCount returns the number of pending approvals. It takes only the
// broker's lock, so the watchdog can use it to see that the broker is not
// stuck.
func (b *Broker) PendingCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.pending)
}

// ListPending returns the pending approvals a may decide on.
func (b *Broker) ListPending(ctx context.Context, a Approver) []Pending {
	out := []Pending{}
	for _, p := range b.snapshotPending() {
		if b.mayApprove(ctx, a, &p) {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(x, y Pending) int { return x.Created.Compare(y.Created) })
	return out
}

// GetPending returns one pending approval if a may decide on it.
func (b *Broker) GetPending(ctx context.Context, a Approver, id string) (Pending, error) {
	b.mu.Lock()
	b.pruneExpired()
	p, ok := b.pending[id]
	var c Pending
	if ok {
		c = *p
	}
	b.mu.Unlock()
	if !ok {
		if r := b.remotePending()[id]; r != nil {
			c, ok = *r, true
		}
	}
	if !ok || !b.mayApprove(ctx, a, &c) {
		return Pending{}, ErrNotFound
	}
	return c, nil
}

// Resolve records a's decision on approval id. On approval it returns the
// grant for scope, which must be one the policy offered.
func (b *Broker) Resolve(ctx context.Context, a Approver, id string, approve bool, scope string) (*pep.Grant, error) {
	return b.ResolveVia(ctx, a, id, approve, scope, "")
}

// ResolveVia is Resolve, recording in the audit how the decision came
// (via: "cockpit", "cli"; "" leaves it out). The caller names it
// itself: it tells the ways apart, it authorizes nothing.
func (b *Broker) ResolveVia(ctx context.Context, a Approver, id string, approve bool, scope, via string) (*pep.Grant, error) {
	b.mu.Lock()
	b.pruneExpired()
	p, ok := b.pending[id]
	var c Pending
	if ok {
		c = *p
	}
	b.mu.Unlock()
	if !ok && b.requests != nil {
		if r := b.remotePending()[id]; r != nil {
			return b.resolveRemote(ctx, a, r, approve, scope, via)
		}
	}
	// Someone else's approval is reported as unknown.
	if !ok || !b.mayApprove(ctx, a, &c) {
		return nil, ErrNotFound
	}
	if approve && !slices.Contains(c.Scopes, scope) {
		return nil, ErrBadScope
	}
	// With several replicas, one decision per approval, wherever made.
	if claimed, err := b.claimDecision(ctx, a, id, approve, scope, via); err != nil {
		return nil, err
	} else if !claimed {
		return nil, ErrNotFound
	}
	return b.decide(id, p, approve, scope, a.Name, via)
}

// resolveRemote decides an approval another replica holds (several
// replicas): checked here as one of this replica's would be, claimed,
// and carried out by its replica, which wakes the call waiting there and
// makes the grant. The grant returned is what that replica makes, but
// for its id.
func (b *Broker) resolveRemote(ctx context.Context, a Approver, p *Pending, approve bool, scope, via string) (*pep.Grant, error) {
	if !b.mayApprove(ctx, a, p) {
		return nil, ErrNotFound
	}
	if approve && !slices.Contains(p.Scopes, scope) {
		return nil, ErrBadScope
	}
	if claimed, err := b.claimDecision(ctx, a, p.ID, approve, scope, via); err != nil {
		return nil, err
	} else if !claimed {
		return nil, ErrNotFound
	}
	b.log.Info("approval decided; its replica carries the decision out", "id", p.ID, "approved", approve, "by", a.Name, "scope", scope, "via", via)
	if !approve {
		return nil, nil
	}
	stored := scope
	if scope != "once" && scope != "session" {
		stored = "duration"
	}
	return &pep.Grant{Sub: p.Principal.Sub, Issuer: p.Principal.Issuer, UID: p.Principal.UID, Server: p.Server, Tool: p.Name,
		Scope: stored, ApprovedBy: a.Name, Channel: p.Channel, ApprovalID: p.ID}, nil
}

// decide carries out a decision by "by" on approval id, p here: the grant
// made and handed to the waiting call, or kept for the next attempt.
func (b *Broker) decide(id string, p *Pending, approve bool, scope, by, via string) (*pep.Grant, error) {
	b.mu.Lock()
	if b.pending[id] != p {
		b.mu.Unlock()
		return nil, ErrNotFound // decided or timed out meanwhile
	}
	// Re-read under the lock: a new attempt may have taken p over.
	c := *p
	if approve && !slices.Contains(c.Scopes, scope) {
		b.mu.Unlock()
		return nil, ErrBadScope
	}
	delete(b.pending, id)
	b.persistPending()
	b.publish(Event{Type: "resolved", ID: id})
	if !approve && c.result == nil {
		b.declined = append(b.declined, declinedRequest{p: c, until: b.now().Add(NoWaitTTL)})
	}
	b.mu.Unlock()

	var g *pep.Grant
	if approve {
		var err error
		if c.result == nil {
			g, err = b.orphanGrant(c, scope, by)
		} else {
			g, err = b.grant(c.Principal, c.Server, c.Name, scope, c.Scopes, by, c.Channel, id)
		}
		if err != nil {
			if c.result != nil {
				c.result <- answer{}
			}
			return nil, err
		}
	}
	decision := "deny"
	if approve {
		decision = "approve"
	}
	metrics.ApprovalsDecided.Inc(decision)
	b.log.Info("approval resolved", "id", id, "approved", approve, "by", by, "scope", scope, "waiting", c.result != nil, "via", via)
	b.auditApproval(id, approve, c.Principal, c.Server, c.Name, by, scope, c.Channel, via, c.Proposal, c.OverRate)
	if c.result != nil {
		c.result <- answer{grant: g}
	}
	return g, nil
}

// orphanGrant stores the grant for an approval decided while no call was
// waiting: a "once" grant is kept for the next attempt (OrphanOnceTTL).
func (b *Broker) orphanGrant(p Pending, scope, by string) (*pep.Grant, error) {
	if scope != "once" {
		return b.grant(p.Principal, p.Server, p.Name, scope, p.Scopes, by, p.Channel, p.ID)
	}
	g := pep.Grant{
		ID:         "g-" + randomHex(8),
		Sub:        p.Principal.Sub,
		Issuer:     p.Principal.Issuer,
		UID:        p.Principal.UID,
		Server:     p.Server,
		Tool:       p.Name,
		Scope:      "once",
		Expires:    b.now().Add(OrphanOnceTTL).UTC().Format(time.RFC3339),
		ApprovedBy: by,
		Channel:    p.Channel,
		ApprovalID: p.ID,
	}
	if err := b.store.Add(g); err != nil {
		return nil, fmt.Errorf("broker: storing grant: %w", err)
	}
	return &g, nil
}

// grant creates (and, unless "once", stores) a grant, for the approval
// approvalID if it was made for one.
func (b *Broker) grant(p principal.Principal, server, tool, scope string, offered []string, by string, c pep.Channel, approvalID string) (*pep.Grant, error) {
	if !slices.Contains(offered, scope) {
		return nil, fmt.Errorf("%w: %q", ErrBadScope, scope)
	}
	ttl, stored := OnceTTL, scope
	switch scope {
	case "once":
	case "session":
		ttl = SessionTTL
	default:
		d, err := time.ParseDuration(scope)
		if err != nil || d <= 0 || d > MaxGrantTTL {
			return nil, fmt.Errorf("%w: %q", ErrBadScope, scope)
		}
		ttl, stored = d, "duration"
	}
	g := &pep.Grant{
		ID:         "g-" + randomHex(8),
		Sub:        p.Sub,
		Issuer:     p.Issuer,
		UID:        p.UID,
		Server:     server,
		Tool:       tool,
		Scope:      stored,
		SessionID:  p.SessionID,
		Expires:    b.now().Add(ttl).UTC().Format(time.RFC3339),
		ApprovedBy: by,
		Channel:    c,
		ApprovalID: approvalID,
	}
	if scope != "once" {
		if err := b.store.Add(*g); err != nil {
			return nil, fmt.Errorf("broker: storing grant: %w", err)
		}
	}
	return g, nil
}

// ListGrants returns the grants a may see and revoke.
func (b *Broker) ListGrants(ctx context.Context, a Approver) []pep.Grant {
	out := []pep.Grant{}
	for _, g := range b.store.List() {
		if b.mayManage(ctx, a, g) {
			out = append(out, g)
		}
	}
	return out
}

// RevokeGrant removes a grant a may manage.
func (b *Broker) RevokeGrant(ctx context.Context, a Approver, id string) error {
	return b.RevokeGrantVia(ctx, a, id, "")
}

// RevokeGrantVia is RevokeGrant, recording via in the audit as
// ResolveVia does.
func (b *Broker) RevokeGrantVia(ctx context.Context, a Approver, id, via string) error {
	g, ok := b.store.Get(id)
	if !ok || !b.mayManage(ctx, a, g) {
		return ErrNotFound
	}
	b.log.Info("grant revoked", "id", id, "by", a.Name, "via", via)
	fields := map[string]string{
		"id": id, "by": a.Name, "principal": g.Sub, "server": g.Server, "target": g.Tool,
	}
	if via != "" {
		fields["via"] = via
	}
	b.opts.Audit.Event("mcp-grant-revoke", true, fields)
	return b.store.Revoke(id)
}

// auditApproval records an approval decision; declines are recorded as
// failed.
func (b *Broker) auditApproval(id string, approved bool, p principal.Principal, server, name, by, scope string, c pep.Channel, via string, pr *proposal.Proposal, overRate string) {
	if !approved {
		scope = ""
	}
	fields := map[string]string{
		"id": id, "principal": p.Sub, "server": server, "target": name,
		"by": by, "scope": scope, "channel": string(c),
	}
	if via != "" {
		fields["via"] = via
	}
	if d := pr.Digest(); d != "" {
		// What the approver was shown besides the call (the client's
		// proposal), as a digest.
		fields["proposal_digest"] = d
	}
	if overRate != "" {
		fields["over_rate"] = overRate
	}
	b.opts.Audit.Event("mcp-approval", approved, fields)
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}
