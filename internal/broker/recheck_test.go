package broker

import (
	"context"
	"errors"
	"io"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sdrahn/mcp-gateway/internal/audit"
	"github.com/sdrahn/mcp-gateway/internal/pep"
)

// policyNow is a policy that a test changes: what Recheck finds.
type policyNow struct{ dec atomic.Pointer[pep.Decision] }

func (p *policyNow) set(d pep.Decision) { p.dec.Store(&d) }

func (p *policyNow) recheck(context.Context) (pep.Decision, bool) {
	d := p.dec.Load()
	if d == nil {
		return pep.Decision{}, false // failing
	}
	return *d, true
}

func asks(prompt string, scopes ...string) pep.Decision {
	return pep.Decision{Effect: pep.Ask, Ask: &pep.AskSpec{Channel: pep.ChannelOOB, Prompt: prompt, Scopes: scopes}}
}

// A call held for an approval goes on with the decision of a policy that
// no longer asks: allowed or refused, without a grant; the approval ends
// with the reason "policy" and the audit says the policy decided.
func TestRecheckEndsHeldCall(t *testing.T) {
	for _, tc := range []struct {
		name   string
		dec    pep.Decision
		effect string
		audit  string // the kernel audit record, after the id
	}{
		{"allowed", pep.Decision{Effect: pep.Allow}, "allow", " principal=alice revision=r2 server=fs target=write_file res=success"},
		{"refused", pep.Decision{Effect: pep.Deny, Reason: "off"}, "deny", " principal=alice reason=off revision=r2 server=fs target=write_file res=failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := &kernelLog{}
			b := newBroker(t, func(o *Options) { o.Audit = audit.New(io.Discard, audit.Options{Kernel: k}) })
			events, stop := b.Subscribe()
			defer stop()
			pol := &policyNow{}
			pol.set(asks("Write?", "once"))
			ask := urlAsk
			ask.Recheck = pol.recheck
			done := make(chan error, 1)
			go func() {
				g, err := b.Approve(context.Background(), &fakeElicitor{}, input(), ask)
				if g != nil {
					err = errors.New("a grant")
				}
				done <- err
			}()
			id := waitPending(t, b, func(ps []Pending) bool { return len(ps) == 1 })[0].ID

			// Unchanged: nothing ends.
			if n := b.Recheck(context.Background(), "r1"); n != 0 {
				t.Fatalf("ended %d still asked for", n)
			}
			pol.set(tc.dec)
			if n := b.Recheck(context.Background(), "r2"); n != 1 {
				t.Fatalf("ended %d", n)
			}
			var pd *PolicyDecided
			select {
			case err := <-done:
				if !errors.As(err, &pd) || pd.Decision.Effect != tc.dec.Effect || pd.Decision.Reason != tc.dec.Reason {
					t.Fatalf("approve: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the held call still waits")
			}
			if ps := b.ListPending(context.Background(), admin); len(ps) != 0 {
				t.Fatalf("still pending: %+v", ps)
			}
			if gs := b.Grants(alice, "fs", "write_file"); len(gs) != 0 {
				t.Errorf("grants: %+v", gs)
			}
			for ev := range events {
				if ev.Type == "resolved" && ev.ID == id {
					if ev.Reason != "policy" || ev.Decision != tc.effect {
						t.Errorf("resolved %+v", ev)
					}
					break
				}
			}
			k.mu.Lock()
			defer k.mu.Unlock()
			want := "op=mcp-approval channel=oob decided_by=policy id=" + id + tc.audit
			if !slices.Contains(k.msgs, want) {
				t.Errorf("audit %q, want %q", k.msgs, want)
			}
		})
	}
}

// An approval the policy still asks for keeps its id and its call, takes
// the policy's prompt and scopes (no session scope it did not offer), and
// is announced again.
func TestRecheckStillAsks(t *testing.T) {
	b := newBroker(t, nil)
	events, stop := b.Subscribe()
	defer stop()
	pol := &policyNow{}
	ask := pep.AskSpec{Channel: pep.ChannelOOB, Prompt: "Write?", Scopes: []string{"once"}, Recheck: pol.recheck}
	done := make(chan error, 1)
	go func() {
		_, err := b.Approve(context.Background(), &fakeElicitor{}, input(), ask)
		done <- err
	}()
	id := waitPending(t, b, func(ps []Pending) bool { return len(ps) == 1 })[0].ID
	// The policy fails: nothing changes.
	if n := b.Recheck(context.Background(), ""); n != 0 {
		t.Fatalf("ended %d while the policy failed", n)
	}
	if ps := b.ListPending(context.Background(), admin); len(ps) != 1 || ps[0].Prompt != "Write?" {
		t.Fatalf("pending %+v", ps)
	}
	pol.set(asks("Write, now that it is risky?", "once", "session", "1h"))
	if n := b.Recheck(context.Background(), ""); n != 0 {
		t.Fatalf("ended %d", n)
	}
	ps := b.ListPending(context.Background(), admin)
	if len(ps) != 1 || ps[0].ID != id || !ps[0].Waiting || ps[0].Prompt != "Write, now that it is risky?" ||
		!slices.Equal(ps[0].Scopes, []string{"once", "1h"}) {
		t.Fatalf("pending %+v", ps)
	}
	for ev := range events {
		if ev.Type == "pending" && ev.Rechecked {
			if ev.ID != id || ev.New {
				t.Errorf("announced again: %+v", ev)
			}
			break
		}
	}
	if _, err := b.Resolve(context.Background(), admin, id, true, "1h"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// An approval without a waiting call ends too; one restored from an
// earlier run (nothing to decide it with) stays for its next attempt.
func TestRecheckParkedAndRestored(t *testing.T) {
	b := newBroker(t, nil)
	pol := &policyNow{}
	pol.set(pep.Decision{Effect: pep.Allow})
	in := input()
	parked := b.Park(in, pep.AskSpec{Channel: pep.ChannelOOB, Scopes: []string{"once"}, Recheck: pol.recheck}, pep.ChannelOOB)
	other := input()
	other.Args = map[string]any{"path": "/home/alice/y"}
	restored := b.Park(other, pep.AskSpec{Channel: pep.ChannelOOB, Scopes: []string{"once"}}, pep.ChannelOOB)
	if n := b.Recheck(context.Background(), ""); n != 1 {
		t.Fatalf("ended %d", n)
	}
	ps := b.ListPending(context.Background(), admin)
	if len(ps) != 1 || ps[0].ID != restored {
		t.Fatalf("pending %+v (parked %s)", ps, parked)
	}
	// The agent's next round finds it gone, and asks the policy itself.
	if _, out := b.Await(context.Background(), parked, alice, time.Second); out != Gone {
		t.Errorf("await: %v", out)
	}
	if _, ok := b.TakeOnce(alice, "fs", "write_file"); ok {
		t.Error("a once grant was kept")
	}
}

// A round of 2026-07-28 that waits when the policy changes is answered
// Gone: it decides itself.
func TestRecheckWaitingRound(t *testing.T) {
	b := newBroker(t, nil)
	pol := &policyNow{}
	pol.set(pep.Decision{Effect: pep.Deny, Reason: "no"})
	id := b.Park(input(), pep.AskSpec{Channel: pep.ChannelOOB, Scopes: []string{"once"}, Recheck: pol.recheck}, pep.ChannelOOB)
	go func() {
		waitPending(t, b, func(ps []Pending) bool { return len(ps) == 1 && ps[0].Waiting })
		b.Recheck(context.Background(), "")
	}()
	if g, out := b.Await(context.Background(), id, alice, 5*time.Second); out != Gone || g != nil {
		t.Fatalf("await: %v %+v", out, g)
	}
}

// EndByPolicy ends a parked approval its principal's later round found no
// longer asked for, and leaves one a round waits for or someone else's.
func TestEndByPolicy(t *testing.T) {
	b := newBroker(t, nil)
	events, stop := b.Subscribe()
	defer stop()
	id := b.Park(input(), pep.AskSpec{Channel: pep.ChannelOOB, Scopes: []string{"once"}}, pep.ChannelOOB)
	bob := alice
	bob.Sub = "bob"
	b.EndByPolicy(id, bob, pep.Decision{Effect: pep.Allow})
	if len(b.ListPending(context.Background(), admin)) != 1 {
		t.Fatal("ended by someone else's round")
	}
	b.EndByPolicy(id, alice, pep.Decision{Effect: pep.Allow})
	if ps := b.ListPending(context.Background(), admin); len(ps) != 0 {
		t.Fatalf("pending %+v", ps)
	}
	for ev := range events {
		if ev.Type == "resolved" {
			if ev.ID != id || ev.Reason != "policy" || ev.Decision != "allow" {
				t.Errorf("resolved %+v", ev)
			}
			break
		}
	}
}
