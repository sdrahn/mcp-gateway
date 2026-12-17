package router

import (
	"context"

	"github.com/sdrahn/mcp-gateway/internal/pep"
)

// RecheckApprovals decides the pending approvals again after a policy
// change (broker.Recheck): revision describes the policy now, for the
// audit ("" if unknown).
func (r *Router) RecheckApprovals(ctx context.Context, revision string) {
	r.init()
	if r.Broker != nil {
		r.Broker.Recheck(ctx, revision)
	}
}

// recheck returns how t's call, which waits for an approval, is decided
// with the policy as it is at the time: as decide would at the call's
// arrival, without using a "once" grant (that is the call's to take),
// and with the hard cap counted already. An approval_over_rate rate
// still reached keeps asking. False if the policy failed: the approval
// stays rather than the call being refused for the failure.
func (s *Session) recheck(t *callTarget, decisionID string) func(context.Context) (pep.Decision, bool) {
	return func(ctx context.Context) (pep.Decision, bool) {
		p := s.snapshotPrincipal()
		in := pep.Input{
			Principal: p,
			Action:    t.action,
			Resource:  t.resource,
			Args:      t.args,
			Grants:    s.r.Broker.Grants(p, t.resource.Server, t.resource.Name),
			Context:   s.policyContext(decisionID),
		}
		in.Resource.Privileged = s.r.privileged(t.resource.Server)
		dec, err := s.r.PDP.Decide(ctx, in)
		if err == nil {
			err = dec.Validate()
		}
		if err != nil {
			s.log.Warn("deciding a pending approval's call again failed", "err", err)
			return pep.Decision{}, false
		}
		if dec.Effect != pep.Allow || dec.Obligations == nil || len(dec.Obligations.ApprovalOverRate) == 0 {
			return dec, true
		}
		ob, err := dec.Obligations.Compile()
		if err != nil || len(ob.OverRates) == 0 {
			return dec, true // the call denies invalid obligations
		}
		dec, _ = s.overRateAsk(t, dec, ob)
		return dec, true
	}
}
