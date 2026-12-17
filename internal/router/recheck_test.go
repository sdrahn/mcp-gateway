package router

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sdrahn/mcp-gateway/internal/pep"
)

// changingPDP is fakePDP with a policy for write_switch that a test
// changes: out of band approval until then.
type changingPDP struct {
	fakePDP
	dec atomic.Pointer[pep.Decision]
}

func (c *changingPDP) Decide(ctx context.Context, in pep.Input) (pep.Decision, error) {
	if in.Action == "tools.call" && in.Resource.Name == "write_switch" && in.Phase == "" {
		if d := c.dec.Load(); d != nil {
			return *d, nil
		}
		if len(in.Grants) > 0 {
			return pep.Decision{Effect: pep.Allow}, nil
		}
		return pep.Decision{Effect: pep.Ask, Ask: &pep.AskSpec{Channel: pep.ChannelOOB, Scopes: []string{"once"}}}, nil
	}
	return c.fakePDP.Decide(ctx, in)
}

func (c *changingPDP) set(d pep.Decision) { c.dec.Store(&d) }

func recheckRouter(t *testing.T) (*Router, *changingPDP) {
	t.Helper()
	r, _ := overRateRouter(t)
	pdp := &changingPDP{}
	r.PDP = pdp
	return r, pdp
}

// A call held for an approval when the policy changes is decided again:
// allowed, it runs; refused, it is refused with the policy's reason;
// either way its approval is gone.
func TestPolicyChangeDecidesHeldCalls(t *testing.T) {
	for _, tc := range []struct {
		name  string
		dec   pep.Decision
		want  string
		isErr bool
	}{
		{"allowed", pep.Decision{Effect: pep.Allow}, "fs did write_switch", false},
		{"refused", pep.Decision{Effect: pep.Deny, Reason: "writes are off"}, "writes are off", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, pdp := recheckRouter(t)
			c := connect(t, r, alice(), "fs", nil)
			c.send(1, "tools/call", map[string]any{"name": "write_switch"})
			pendingOne(t, r.Broker)
			r.RecheckApprovals(t.Context(), "") // unchanged: still asks
			if ps := r.Broker.ListPending(t.Context(), self); len(ps) != 1 {
				t.Fatalf("pending %+v", ps)
			}
			pdp.set(tc.dec)
			r.RecheckApprovals(t.Context(), "r2")
			if text, isErr := answer(c, "1"); isErr != tc.isErr || !strings.Contains(text, tc.want) {
				t.Fatalf("answer %q %v", text, isErr)
			}
			if ps := r.Broker.ListPending(t.Context(), self); len(ps) != 0 {
				t.Fatalf("still pending %+v", ps)
			}
		})
	}
}

// An agent of 2026-07-28: its approval ends when the policy changes, and
// its next round goes on with the new policy; a round that finds the
// policy no longer asks ends the approval itself.
func TestPolicyChangeDecidesAgentCalls(t *testing.T) {
	call := map[string]any{"name": "write_switch"}
	t.Run("recheck", func(t *testing.T) {
		r, pdp := recheckRouter(t)
		c := agent(t, r, alice(), "fs")
		ir := inputRequiredOf(t, c.roundTrip(1, "tools/call", withAgentMeta(call, nil)))
		pendingOne(t, r.Broker)
		pdp.set(pep.Decision{Effect: pep.Allow})
		r.RecheckApprovals(t.Context(), "")
		if ps := r.Broker.ListPending(t.Context(), self); len(ps) != 0 {
			t.Fatalf("still pending %+v", ps)
		}
		if text, isErr := toolText(t, c.roundTrip(2, "tools/call", retry(call, ir.RequestState, nil, nil))); isErr || text != "fs did write_switch" {
			t.Fatalf("next round: %q", text)
		}
	})
	t.Run("round", func(t *testing.T) {
		r, pdp := recheckRouter(t)
		events, stop := r.Broker.Subscribe()
		defer stop()
		c := agent(t, r, alice(), "fs")
		ir := inputRequiredOf(t, c.roundTrip(1, "tools/call", withAgentMeta(call, nil)))
		id := pendingOne(t, r.Broker).ID
		pdp.set(pep.Decision{Effect: pep.Deny, Reason: "writes are off"})
		if text, isErr := toolText(t, c.roundTrip(2, "tools/call", retry(call, ir.RequestState, nil, nil))); !isErr || !strings.Contains(text, "writes are off") {
			t.Fatalf("next round: %q %v", text, isErr)
		}
		if ps := r.Broker.ListPending(t.Context(), self); len(ps) != 0 {
			t.Fatalf("still pending %+v", ps)
		}
		timeout := time.After(5 * time.Second)
		for {
			select {
			case ev := <-events:
				if ev.Type != "resolved" {
					continue
				}
				if ev.ID != id || ev.Reason != "policy" || ev.Decision != "deny" {
					t.Fatalf("resolved %+v", ev)
				}
				return
			case <-timeout:
				t.Fatal("no resolved event")
			}
		}
	})
}
