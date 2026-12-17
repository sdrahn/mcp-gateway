// Package pep is the policy enforcement point. It builds the policy input
// for a message, asks the policy decision point (OPA) for a decision, and
// applies it. It fails closed: any error, timeout or malformed decision
// results in a deny.
//
// See docs/architecture.md, sections 5.4 and 6.
package pep

import (
	"context"
	"fmt"
	"github.com/sdrahn/mcp-gateway/internal/proposal"

	"github.com/sdrahn/mcp-gateway/internal/metrics"
	"github.com/sdrahn/mcp-gateway/internal/principal"
	"github.com/sdrahn/mcp-gateway/internal/pseudo"
)

// Effect is the outcome of a policy decision.
type Effect string

const (
	Allow Effect = "allow"
	Deny  Effect = "deny"
	Ask   Effect = "ask"
)

// Channel is how an approval is obtained when the effect is Ask.
type Channel string

const (
	ChannelForm Channel = "form"
	ChannelURL  Channel = "url"
	ChannelOOB  Channel = "oob"
)

// Resource is the target of an action.
type Resource struct {
	Server string `json:"server"`
	// Kind is "tool", "resource" or "prompt".
	Kind string `json:"kind"`
	Name string `json:"name"`
	// Privileged is set for privileged servers (docs/architecture.md,
	// section 5.7.1), which the gateway does not sandbox.
	Privileged bool `json:"privileged,omitempty"`
	// Annotations are the backend's tool annotations. They are untrusted
	// hints and must never grant access on their own.
	Annotations map[string]any `json:"annotations,omitempty"`
	// SignIn marks the tool sign_in the gateway offers in place of a
	// server's tools until the principal signed in to it
	// (docs/architecture.md, section 5.7.3).
	SignIn bool `json:"sign_in,omitempty"`
	// Builtin marks a tool of the gateway itself (gateway_capabilities:
	// what the principal's roles allow; docs/architecture.md, roadmap
	// step 29), not of a server.
	Builtin bool `json:"builtin,omitempty"`
	// Context marks the tools gateway_new_context and gateway_end_context
	// the gateway offers modern agents for a server with contexts
	// (docs/architecture.md, decision D22).
	Context bool `json:"context,omitempty"`
	// Discovered names the Service a server discovered in the cluster
	// comes from (server_discovery; docs/architecture.md, section
	// 5.12.8): in the shipped policy a permission whose server is a glob
	// matches it only with "discovered": true. Nil for a server file's.
	Discovered *Discovered `json:"discovered,omitempty"`
}

// Discovered is the namespace and the name of a discovered server's
// Service.
type Discovered struct {
	Namespace string `json:"namespace"`
	Service   string `json:"service"`
}

// Grant is a recorded human approval, as passed to policy.
type Grant struct {
	ID     string `json:"id"`
	Sub    string `json:"sub"`
	Issuer string `json:"iss,omitempty"`
	// UID is the principal's local uid, if any (for "own grant" checks).
	UID       *uint32        `json:"uid,omitempty"`
	Server    string         `json:"server"`
	Tool      string         `json:"tool"`
	ArgsMatch map[string]any `json:"args_match,omitempty"`
	// Scope is "once", "session" or "duration".
	Scope      string  `json:"scope"`
	SessionID  string  `json:"session_id,omitempty"`
	Expires    string  `json:"expires"`
	ApprovedBy string  `json:"approved_by"`
	Channel    Channel `json:"channel"`
	// ApprovalID is the approval the grant was made for (url and oob
	// channels; a form's answer has none).
	ApprovalID string `json:"approval_id,omitempty"`
}

// Context carries request metadata that is not part of the identity.
type Context struct {
	Time      string              `json:"time"`
	Transport principal.Transport `json:"transport"`
	RequestID string              `json:"request_id,omitempty"`
	// DecisionID correlates OPA's decision log with the gateway's audit
	// record for the same enforcement.
	DecisionID         string         `json:"decision_id,omitempty"`
	ClientCapabilities map[string]any `json:"client_capabilities,omitempty"`
	// ProtocolVersion is the MCP version of a modern agent's request
	// (2026-07-28); absent for legacy sessions.
	ProtocolVersion string `json:"protocol_version,omitempty"`
}

// InputVersion is the version of the policy input documents. The OPA
// client adds it as "version" to the input of every query, so that a
// policy can tell which gateway asks; changes within a version only add
// fields (docs/architecture.md, decision D10).
const InputVersion = 1

// DecisionVersion is the version of the decision document this gateway
// enforces. A decision may name it in "version"; a decision of another
// version is invalid and denies.
const DecisionVersion = 1

// Input is the policy input document (docs/architecture.md, section 6.2).
type Input struct {
	Principal principal.Principal `json:"principal"`
	Action    string              `json:"action"`
	Resource  Resource            `json:"resource"`
	Args      map[string]any      `json:"args,omitempty"`
	Grants    []Grant             `json:"grants,omitempty"`
	Context   Context             `json:"context"`
	// Phase is "delivery" when policy decides whether a call's result
	// goes to the principal (decision D20), on the call's input with the
	// principal as it is then; empty when it decides the call itself.
	Phase string `json:"phase,omitempty"`
	// Proposal is the client's account of the call, for the approval it
	// raises. Never part of the policy input: a client can say anything.
	Proposal *proposal.Proposal `json:"-"`
	// Preview is the server's account of the call, from its preview tool
	// (approval_preview), for the approval it raises. Never part of the
	// policy input either: policy decides on the call, not on what a
	// server says of it.
	Preview *proposal.Preview `json:"-"`
}

// PhaseDelivery is Input.Phase of a decision on delivering a result.
const PhaseDelivery = "delivery"

// AskSpec describes how to obtain an approval.
type AskSpec struct {
	Channel Channel  `json:"channel"`
	Prompt  string   `json:"prompt"`
	Scopes  []string `json:"scopes,omitempty"`
	// Fallback is the channel used when the client cannot do Channel, or
	// "deny".
	Fallback string `json:"fallback,omitempty"`
	// OverRate is the rate whose being reached raised this approval
	// (obligation approval_over_rate). Set by the gateway, never by
	// policy.
	OverRate string `json:"-"`
	// Recheck, if set, decides the call again as if it arrived now: the
	// broker calls it for the approval it keeps pending when the policy
	// changes (Broker.Recheck). A decision other than ask ends the
	// approval; false (the policy could not decide: an error) keeps it.
	// Set by the gateway, never by policy.
	Recheck func(context.Context) (Decision, bool) `json:"-"`
}

// Obligations are extra conditions attached to an allow; see
// obligations.go for their meaning and enforcement.
type Obligations struct {
	// RedactOutput are regular expressions; matches in any string of the
	// result are replaced with "[redacted]".
	RedactOutput []string `json:"redact_output,omitempty"`
	// MaxOutputBytes bounds the JSON size of the result (after redaction).
	MaxOutputBytes int64 `json:"max_output_bytes,omitempty"`
	// RateLimit are limits like "30/m" (per s, m or h), each applied per
	// principal and target. Policy may return a single string or a list.
	RateLimit StringList `json:"rate_limit,omitempty"`
	// ApprovalOverRate are rates counted as RateLimit's: a call over one
	// of them waits for an approval (out of band, scope "once") instead
	// of being denied; an approved one is not counted.
	ApprovalOverRate StringList `json:"approval_over_rate,omitempty"`
	// ArgConstraints are regular expressions per argument (a string or a
	// list; all must match); the argument must be present and a string.
	ArgConstraints map[string]StringList `json:"arg_constraints,omitempty"`
	// Audit is "digest" (default) or "full" (arguments logged verbatim).
	Audit string `json:"audit,omitempty"`
	// Pseudonymize replaces personal or confidential values in the result
	// (and in sampling requests) by per-session pseudonyms.
	Pseudonymize *pseudo.Spec `json:"pseudonymize,omitempty"`
	// Reidentify names the arguments in which the gateway replaces
	// pseudonyms by the original values before forwarding the call.
	Reidentify StringList `json:"reidentify,omitempty"`
	// Review marks a tool call for review by its approvers after it ran
	// (a review item, internal/broker/reviews.go).
	Review bool `json:"review,omitempty"`
}

// Decision is the policy decision document (docs/architecture.md, section
// 6.3).
type Decision struct {
	// Version is the decision document's version (DecisionVersion);
	// optional.
	Version     int          `json:"version,omitempty"`
	Effect      Effect       `json:"effect"`
	Reason      string       `json:"reason,omitempty"`
	Ask         *AskSpec     `json:"ask,omitempty"`
	Obligations *Obligations `json:"obligations,omitempty"`
	// OutsideScopes marks a denial because the request lies outside the
	// ceiling of the token's scopes (docs/architecture.md, section 6.7);
	// RequiredScopes are the scopes whose ceilings would allow it.
	OutsideScopes  bool     `json:"outside_scopes,omitempty"`
	RequiredScopes []string `json:"required_scopes,omitempty"`
}

// Validate reports whether d is well-formed enough to be enforced,
// including its obligations.
func (d Decision) Validate() error {
	if d.Version != 0 && d.Version != DecisionVersion {
		return fmt.Errorf("decision: version %d, this gateway enforces version %d", d.Version, DecisionVersion)
	}
	if d.Obligations != nil {
		if _, err := d.Obligations.Compile(); err != nil {
			return err
		}
	}
	switch d.Effect {
	case Allow, Deny:
	case Ask:
		if d.Ask == nil {
			return fmt.Errorf("decision: effect %q without ask spec", d.Effect)
		}
		switch d.Ask.Channel {
		case ChannelForm, ChannelURL, ChannelOOB:
		default:
			return fmt.Errorf("decision: unknown ask channel %q", d.Ask.Channel)
		}
	default:
		return fmt.Errorf("decision: unknown effect %q", d.Effect)
	}
	return nil
}

// Decider is the policy decision point. Implementations: the OPA sidecar
// client, and later possibly embedded OPA.
type Decider interface {
	Decide(ctx context.Context, in Input) (Decision, error)
}

// Evaluate asks d for a decision and fails closed: an error or an invalid
// decision is turned into a deny.
func Evaluate(ctx context.Context, d Decider, in Input) Decision {
	dec, err := d.Decide(ctx, in)
	if err != nil {
		metrics.PolicyFailures.Inc("error")
		metrics.Decisions.Inc(in.Action, string(Deny))
		return Decision{Effect: Deny, Reason: "policy evaluation failed"}
	}
	if err := dec.Validate(); err != nil {
		metrics.PolicyFailures.Inc("invalid")
		metrics.Decisions.Inc(in.Action, string(Deny))
		return Decision{Effect: Deny, Reason: "invalid policy decision"}
	}
	metrics.Decisions.Inc(in.Action, string(dec.Effect))
	return dec
}
