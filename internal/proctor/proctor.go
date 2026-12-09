// Package proctor is the pure decision core for agent egress policy.
//
// It answers "may this {namespace, serviceAccount} reach this host?" by
// consulting, in order:
//
//  1. the static allowlist (internal/policy, folded in as the first tier), and
//  2. time-bounded dynamic EgressGrants read through a GrantSource.
//
// The package is pure: it must never import controller-runtime, gRPC,
// client-go, or any network library (enforced by purity_test.go), so
// decisions are testable with a fake clock and no wiring.
//
// Everything fails closed: an invalid host, a missing request field, a
// grant-source error, a malformed cache entry, or an expired/unsuitable
// grant all produce a denial with a stable reason code — never an allow.
// Expiry is evaluated at decision time against the injected clock, never
// baked in when the cache is filled.
package proctor

import (
	"time"

	"github.com/wrossmorrow/agentrunner-envoyegress/internal/policy"
)

// Stable, log/metrics-friendly denial and allow reason codes. They extend
// the codes defined by internal/policy and are part of the wire-visible
// denial contract.
const (
	// ReasonAllowedStatic: the host matched the static allowlist.
	ReasonAllowedStatic = policy.ReasonAllowedStatic
	// ReasonAllowedGrant: an in-scope, unexpired grant covered the host.
	ReasonAllowedGrant = "EGRESS_ALLOWED_GRANT"
	// ReasonAllowedEscalation: the decision point held an
	// EGRESS_GRANT_REQUIRED denial, asked the central proctor to Resolve
	// it, and the proctor answered allow (escalation hold, see
	// docs/ARCHITECTURE.md). Reserved for an authoritative proctor verdict
	// (#33, Resolve-channel authn): the Resolve channel is unauthenticated
	// today, so an Allowed=true answer alone never allows (issue #57).
	ReasonAllowedEscalation = "EGRESS_ALLOWED_ESCALATION"
	// ReasonAllowedEscalationApproved: approve-during-hold (issue #57). The
	// escalation was approved inside the hold window and the decision
	// point's local cache independently confirmed a valid approved grant
	// for {host, namespace, serviceAccount} before the request was allowed.
	// Distinct from ReasonAllowedEscalation on purpose: reason codes are a
	// wire-visible contract, so a cache-confirmed allow (evidence in the
	// runner's own cache) stays distinguishable from a future
	// proctor-verdict allow (advisory -> authoritative, #33).
	ReasonAllowedEscalationApproved = "EGRESS_ALLOWED_ESCALATION_APPROVED"
	// ReasonHostInvalid: the host string could not be normalized (empty or
	// unparseable).
	ReasonHostInvalid = policy.ReasonHostInvalid
	// ReasonRequestInvalid: the request itself was missing data (namespace
	// or service account).
	ReasonRequestInvalid = "EGRESS_REQUEST_INVALID"
	// ReasonGrantSourceError: the grant source failed or is not configured.
	ReasonGrantSourceError = "EGRESS_GRANT_SOURCE_ERROR"
	// ReasonGrantRequired: no static match and no matching grant at all.
	ReasonGrantRequired = "EGRESS_GRANT_REQUIRED"
	// ReasonGrantExpired: a grant covers the host for this scope but its
	// expiry has passed.
	ReasonGrantExpired = "EGRESS_GRANT_EXPIRED"
	// ReasonGrantScopeMismatch: a grant covers the host but its
	// namespace/serviceAccount selectors do not match this identity.
	ReasonGrantScopeMismatch = "EGRESS_GRANT_SCOPE_MISMATCH"
	// ReasonGrantMalformed: only malformed cache entries were present for
	// the host (e.g. missing expiry or unparseable patterns).
	ReasonGrantMalformed = "EGRESS_GRANT_MALFORMED"
)

// Request is the identity/host tuple under evaluation. Namespace and
// ServiceAccount are required; an empty field denies with ReasonRequestInvalid.
type Request struct {
	Namespace      string
	ServiceAccount string
	Host           string
}

// Decision is the outcome of one evaluation. The embedded policy.Decision
// carries Host, Allowed, Reason, Guidance, and the DenyBody renderer.
type Decision struct {
	policy.Decision
	// Grant is the matched grant when Allowed via a dynamic grant; nil for
	// static allows and for all denials.
	Grant *EgressGrant
	// EscalationRef is the escalation / denied CR ref (namespace/name,
	// ResolveResponse.escalation_ref) when the escalation hold recorded
	// an escalation that answered deny; empty otherwise. It stays out of
	// policy.Decision and DenyBody — it rides the
	// x-agentrunner-egress-escalation header only.
	EscalationRef string
}

// Decider evaluates egress requests against the static allowlist and a
// GrantSource of dynamic grants. It is safe for concurrent use: Evaluate
// does not mutate state.
type Decider struct {
	static *policy.Policy
	source GrantSource
	now    func() time.Time
}

// NewDecider constructs a Decider. Nil arguments fall back to fail-closed
// defaults: an empty static policy, a grant source that always errors, and
// the wall clock.
func NewDecider(static *policy.Policy, source GrantSource, clock func() time.Time) *Decider {
	if static == nil {
		static = policy.NewPolicy(nil)
	}
	if source == nil {
		source = GrantFunc(func() ([]EgressGrant, error) { return nil, errNoSource })
	}
	if clock == nil {
		clock = time.Now
	}
	return &Decider{static: static, source: source, now: clock}
}

// Evaluate answers "may req reach req.Host?" and never returns an error:
// every failure mode is a denial with a reason code.
//
// When multiple host-matching grants fail, the denial reason is chosen with
// this deterministic precedence: expired > scope mismatch > malformed >
// required. Malformed entries anywhere in the cache count toward
// ReasonGrantMalformed when no allow is produced; a malformed entry can
// never mask a valid allow.
func (d *Decider) Evaluate(req Request) Decision {
	deny := func(host, reason string) Decision {
		return Decision{Decision: policy.Decision{Host: host, Reason: reason, Guidance: policy.RequestGuidance}}
	}

	host, ok := policy.NormalizeHost(req.Host)
	if !ok {
		return deny(req.Host, ReasonHostInvalid)
	}
	if req.Namespace == "" || req.ServiceAccount == "" {
		return deny(host, ReasonRequestInvalid)
	}

	// Tier 1: static allowlist.
	if dec := d.static.Evaluate(host); dec.Allowed {
		return Decision{Decision: dec}
	}

	// Tier 2: dynamic grants. Expiry is checked here, at decision time.
	now := d.now()
	grants, err := d.source.ListGrants()
	if err != nil {
		return deny(host, ReasonGrantSourceError)
	}
	var expired, mismatch, malformed int
	for i := range grants {
		g := grants[i]
		// Compile once per grant per request: the compiled patterns serve
		// both the malformed check and host matching.
		exact, suffixes, ok := g.compile()
		if !ok {
			// Malformed cache entry (missing expiry, no patterns, or an
			// unparseable pattern): skip it; it can never allow.
			malformed++
			continue
		}
		if !matchesHost(exact, suffixes, host) {
			continue
		}
		// Check expiry before scope so a grant that is BOTH expired and
		// out of scope counts as expired, honoring the documented
		// precedence (expired > scope mismatch) per grant.
		if g.expired(now) {
			expired++
			continue
		}
		if !g.scopeMatches(req.Namespace, req.ServiceAccount) {
			mismatch++
			continue
		}
		// Copy the per-iteration value and its Hosts backing array,
		// never a reference into grants: the GrantSource contract does
		// not guarantee lifetime of the returned slice or its Hosts
		// elements, so a cache-backed source reusing them could
		// otherwise mutate the decision while callers still read it.
		g.Hosts = append([]string(nil), g.Hosts...)
		return Decision{
			Decision: policy.Decision{Host: host, Allowed: true, Reason: ReasonAllowedGrant},
			Grant:    &g,
		}
	}
	switch {
	case expired > 0:
		return deny(host, ReasonGrantExpired)
	case mismatch > 0:
		return deny(host, ReasonGrantScopeMismatch)
	case malformed > 0:
		return deny(host, ReasonGrantMalformed)
	default:
		return deny(host, ReasonGrantRequired)
	}
}
