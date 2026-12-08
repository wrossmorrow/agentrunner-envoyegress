package proctor

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/wrossmorrow/agentrunner-envoyegress/internal/policy"
)

// EgressGrant is a time-bounded, scoped dynamic egress grant.
//
// Grant host pattern syntax (identical to the static allowlist):
//
//   - exact: "api.github.com" matches only that host;
//   - wildcard: "*.example.com" matches any subdomain of example.com at any
//     depth, plus the apex "example.com" itself.
//
// Patterns are bare DNS hostnames: no ports, paths, or URLs. They are
// normalized (lowercased, trimmed, trailing dot removed) via
// policy.NormalizeHost; anything it rejects (e.g. "example.com:443") makes
// the pattern — and the grant — malformed.
//
// Grants are always fail-closed: the zero value is malformed, and a grant
// without a non-zero ExpiresAt is rejected by NewGrant and never decidable
// by the Decider.
type EgressGrant struct {
	// Hosts are the host patterns this grant permits (see above).
	Hosts []string
	// Namespace restricts the grant to a single namespace. Empty means "any
	// namespace" (wildcard selector).
	Namespace string
	// ServiceAccount restricts the grant to a single service account name
	// within the scope namespace. Empty means "any service account".
	ServiceAccount string
	// ExpiresAt is the mandatory expiry. Expiry is half-open: the grant is
	// valid while now < ExpiresAt, so now == ExpiresAt already denies.
	ExpiresAt time.Time

	// Provenance: why this grant exists and who authorized it.
	Justification string
	RequestedBy   string
	ApprovedBy    string
	ApprovalRef   string
}

// NewGrant validates and normalizes a grant. It rejects grants with no
// non-zero ExpiresAt, no host patterns, or any pattern that is not a bare
// DNS hostname (optionally "*."-prefixed). Namespace and ServiceAccount
// selectors are trimmed; empty means wildcard.
func NewGrant(g EgressGrant) (EgressGrant, error) {
	if g.ExpiresAt.IsZero() {
		return EgressGrant{}, errors.New("proctor: grant requires a non-zero ExpiresAt")
	}
	if len(g.Hosts) == 0 {
		return EgressGrant{}, errors.New("proctor: grant requires at least one host pattern")
	}
	hosts := make([]string, len(g.Hosts))
	for i, raw := range g.Hosts {
		raw = strings.TrimSpace(raw)
		wildcard := strings.HasPrefix(raw, "*.")
		h, ok := policy.NormalizeHost(strings.TrimPrefix(raw, "*."))
		if !ok {
			return EgressGrant{}, fmt.Errorf("proctor: invalid grant host pattern %q", raw)
		}
		if wildcard {
			hosts[i] = "*." + h
		} else {
			hosts[i] = h
		}
	}
	g.Hosts = hosts
	g.Namespace = strings.TrimSpace(g.Namespace)
	g.ServiceAccount = strings.TrimSpace(g.ServiceAccount)
	return g, nil
}

// compile normalizes the grant's host patterns for matching. ok is false
// for a malformed entry (missing expiry, no patterns, or an unparseable
// pattern); the Decider skips malformed entries and never allows from them.
func (g EgressGrant) compile() (exact []string, suffixes []string, ok bool) {
	if g.ExpiresAt.IsZero() || len(g.Hosts) == 0 {
		return nil, nil, false
	}
	for _, raw := range g.Hosts {
		wildcard := strings.HasPrefix(raw, "*.")
		h, valid := policy.NormalizeHost(strings.TrimPrefix(raw, "*."))
		if !valid {
			return nil, nil, false
		}
		exact = append(exact, h)
		if wildcard {
			suffixes = append(suffixes, "."+h)
		}
	}
	return exact, suffixes, true
}

// matchesHost reports whether host matches one of the compiled patterns
// from compile: exact hostnames or wildcard suffixes. The patterns are
// passed in so the Decider compiles each grant exactly once per request;
// malformed grants compile to no patterns and never match.
func matchesHost(exact, suffixes []string, host string) bool {
	for _, e := range exact {
		if e == host {
			return true
		}
	}
	for _, sfx := range suffixes {
		if strings.HasSuffix(host, sfx) {
			return true
		}
	}
	return false
}

// scopeMatches reports whether the grant's namespace/serviceAccount
// selectors cover the given identity. Empty selectors are wildcards.
func (g EgressGrant) scopeMatches(namespace, serviceAccount string) bool {
	return (g.Namespace == "" || g.Namespace == namespace) &&
		(g.ServiceAccount == "" || g.ServiceAccount == serviceAccount)
}

// expired reports whether the grant is expired at now. The boundary
// instant itself is expired: validity is now < ExpiresAt.
func (g EgressGrant) expired(now time.Time) bool {
	return g.ExpiresAt.IsZero() || !now.Before(g.ExpiresAt)
}
