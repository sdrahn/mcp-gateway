package broker

import (
	"context"
	"slices"

	"github.com/sdrahn/mcp-gateway/internal/metrics"
	"github.com/sdrahn/mcp-gateway/internal/pep"
	"github.com/sdrahn/mcp-gateway/internal/principal"
)

// When the policy changes, the approvals pending are decided again as if
// their calls arrived now (docs/architecture.md, section 5.6.1): one the
// policy no longer asks for ends, and its call goes on with the new
// decision; one it still asks for stays, and is announced again for the
// approvers the policy names now.

// PolicyDecided is the error Approve returns when a changed policy no
// longer asks for the approval the call waited for (Recheck): the call
// goes on with Decision.
type PolicyDecided struct {
	Decision pep.Decision
}

func (e *PolicyDecided) Error() string {
	return "broker: approval ended by a policy change (" + string(e.Decision.Effect) + ")"
}

// result is a for Approve.
func (a answer) result() (*pep.Grant, error) {
	if a.policy != nil {
		return nil, &PolicyDecided{Decision: *a.policy}
	}
	return a.grant, nil
}

// outcome is a for Await: a call of 2026-07-28 asks the policy itself
// when its approval ended by a policy change.
func (a answer) outcome() (*pep.Grant, Outcome) {
	if a.policy != nil {
		return nil, Gone
	}
	return a.grant, Decided
}

// Recheck decides each pending approval of this replica again, with the
// policy as it is now (revision describes it for the audit, "" if
// unknown). An approval the policy no longer asks for is resolved by the
// policy: its waiting call gets the decision, and no grant is made.
// One it still asks for keeps its id and its call, takes the policy's
// prompt and scopes, and is announced again (Event.Rechecked). One the
// policy fails to decide stays as it was. It returns how many approvals
// ended.
//
// Only the approvals asked for in this run can be decided again (the
// others have no call to decide: restored from an earlier run, or held
// by another replica, which decides its own); the agent's next attempt
// decides those.
func (b *Broker) Recheck(ctx context.Context, revision string) int {
	type item struct {
		p       *Pending
		recheck func(context.Context) (pep.Decision, bool)
	}
	b.mu.Lock()
	b.pruneExpired()
	var items []item
	for _, p := range b.pending {
		if p.recheck != nil {
			items = append(items, item{p, p.recheck})
		}
	}
	b.mu.Unlock()
	ended := 0
	for _, it := range items {
		dec, ok := it.recheck(ctx)
		switch {
		case !ok:
			// The policy failed: the approval stays as it was, as the
			// call would be denied now only for the failure.
			continue
		case dec.Effect == pep.Ask && dec.Ask != nil:
			b.stillAsked(it.p, *dec.Ask)
			continue
		}
		if b.endByPolicy(it.p, dec, revision) {
			ended++
		}
	}
	if len(items) > 0 {
		b.log.Info("pending approvals decided again after a policy change", "approvals", len(items), "ended", ended, "revision", revision)
	}
	return ended
}

// stillAsked updates p, which the policy still asks for with ask, and
// announces it again.
func (b *Broker) stillAsked(p *Pending, ask pep.AskSpec) {
	ask = withScopes(ask)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.pending[p.ID] != p {
		return // decided, expired or taken over meanwhile
	}
	// The session scope only where it was offered already: a call
	// without a session, or whose session went, gets none.
	scopes := slices.DeleteFunc(slices.Clone(ask.Scopes), func(s string) bool {
		return s == "session" && !slices.Contains(p.Scopes, "session")
	})
	if len(scopes) == 0 {
		scopes = []string{"once"}
	}
	p.Prompt, p.Scopes = ask.Prompt, scopes
	b.persistPending()
	c := *p
	b.publish(Event{Type: "pending", ID: p.ID, Pending: &c, Rechecked: true})
}

// endByPolicy resolves p with the policy's decision dec (allow or deny):
// no grant, the waiting call gets dec. False if p was decided, expired or
// taken over meanwhile.
func (b *Broker) endByPolicy(p *Pending, dec pep.Decision, revision string) bool {
	b.mu.Lock()
	if b.pending[p.ID] != p {
		b.mu.Unlock()
		return false
	}
	c := *p
	delete(b.pending, p.ID)
	b.persistPending()
	effect := "deny"
	if dec.Effect == pep.Allow {
		effect = "allow"
	}
	b.publish(Event{Type: "resolved", ID: p.ID, Reason: "policy", Decision: effect})
	b.mu.Unlock()

	metrics.ApprovalsDecided.Inc("policy-" + effect)
	b.log.Info("approval ended by a policy change", "id", c.ID, "decision", effect, "reason", dec.Reason,
		"waiting", c.result != nil, "revision", revision)
	b.auditPolicyEnd(c, dec, revision)
	if c.result != nil {
		c.result <- answer{policy: &dec}
	}
	return true
}

// EndByPolicy ends parked approval id of who that a later round of its
// call (MRTR) found the policy no longer asks for: decided dec (allow or
// deny) by the policy, as Recheck would. Nothing happens if a round
// waits for it or it is not pending.
func (b *Broker) EndByPolicy(id string, who principal.Principal, dec pep.Decision) {
	b.mu.Lock()
	p, ok := b.pending[id]
	if !ok || p.result != nil || !samePrincipal(p.Principal, who) {
		b.mu.Unlock()
		return
	}
	b.mu.Unlock()
	b.endByPolicy(p, dec, "")
}

// auditPolicyEnd records that the policy decided approval p's call
// instead of a person.
func (b *Broker) auditPolicyEnd(p Pending, dec pep.Decision, revision string) {
	fields := map[string]string{
		"id": p.ID, "principal": p.Principal.Sub, "server": p.Server, "target": p.Name,
		"by": "", "decided_by": "policy", "channel": string(p.Channel),
	}
	if dec.Reason != "" {
		fields["reason"] = dec.Reason
	}
	if revision != "" {
		fields["revision"] = revision
	}
	if p.OverRate != "" {
		fields["over_rate"] = p.OverRate
	}
	b.opts.Audit.Event("mcp-approval", dec.Effect == pep.Allow, fields)
}
