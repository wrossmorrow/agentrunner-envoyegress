package proctor

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/wrossmorrow/agentrunner-envoyegress/internal/policy"
)

var baseTime = time.Date(2026, 2, 5, 12, 0, 0, 0, time.UTC)

func clockAt(t time.Time) func() time.Time { return func() time.Time { return t } }

func mustGrant(t *testing.T, g EgressGrant) EgressGrant {
	t.Helper()
	out, err := NewGrant(g)
	if err != nil {
		t.Fatalf("NewGrant(%+v): %v", g, err)
	}
	return out
}

func TestEvaluate(t *testing.T) {
	static := policy.NewPolicy([]string{"api.github.com"})
	expired := mustGrant(t, EgressGrant{
		Hosts:     []string{"registry.example.com"},
		Namespace: "agents", ExpiresAt: baseTime.Add(-time.Nanosecond),
	})
	exact := mustGrant(t, EgressGrant{
		Hosts:          []string{"registry.example.com"},
		Namespace:      "agents",
		ServiceAccount: "agent-runner",
		ExpiresAt:      baseTime.Add(time.Hour),
		Justification:  "pull base image",
		RequestedBy:    "alice",
		ApprovedBy:     "carol",
		ApprovalRef:    "https://github.com/org/repo/pull/42",
	})
	wildcard := mustGrant(t, EgressGrant{
		Hosts:     []string{"*.internal.svc"},
		Namespace: "agents",
		ExpiresAt: baseTime.Add(24 * time.Hour),
	})
	mismatchNS := mustGrant(t, EgressGrant{
		Hosts: []string{"secret.example.com"}, Namespace: "other", ExpiresAt: baseTime.Add(time.Hour),
	})
	mismatchSA := mustGrant(t, EgressGrant{
		Hosts: []string{"secret.example.com"}, Namespace: "agents", ServiceAccount: "someone-else",
		ExpiresAt: baseTime.Add(time.Hour),
	})
	portPattern := EgressGrant{ // never constructed via NewGrant: malformed
		Hosts: []string{"registry.example.com:443"}, ExpiresAt: baseTime.Add(time.Hour),
	}

	cases := []struct {
		name   string
		source GrantSource
		req    Request
		allow  bool
		reason string
		grant  bool // want Decision.Grant set
	}{
		// Static tier (unchanged behavior, folded in as tier 1).
		{"static exact", GrantFuncList(nil), Request{Namespace: "agents", ServiceAccount: "sa", Host: "api.github.com"}, true, ReasonAllowedStatic, false},
		{"static case-insensitive", GrantFuncList(nil), Request{Namespace: "agents", ServiceAccount: "sa", Host: "API.GitHub.COM"}, true, ReasonAllowedStatic, false},
		{"invalid host empty", GrantFuncList(nil), Request{Namespace: "agents", ServiceAccount: "sa", Host: ""}, false, ReasonHostInvalid, false},
		{"invalid host unparseable", GrantFuncList(nil), Request{Namespace: "agents", ServiceAccount: "sa", Host: "bad host!"}, false, ReasonHostInvalid, false},
		{"missing namespace", GrantFuncList(nil), Request{ServiceAccount: "sa", Host: "evil.test"}, false, ReasonRequestInvalid, false},
		{"missing service account", GrantFuncList(nil), Request{Namespace: "agents", Host: "evil.test"}, false, ReasonRequestInvalid, false},

		// Grant tier: allows.
		{"grant exact host in scope", GrantFuncSource(exact), Request{Namespace: "agents", ServiceAccount: "agent-runner", Host: "registry.example.com"}, true, ReasonAllowedGrant, true},
		{"grant exact host case-insensitive", GrantFuncSource(exact), Request{Namespace: "agents", ServiceAccount: "agent-runner", Host: "REGISTRY.Example.com"}, true, ReasonAllowedGrant, true},
		{"wildcard grant subdomain", GrantFuncSource(wildcard), Request{Namespace: "agents", ServiceAccount: "any", Host: "a.b.internal.svc"}, true, ReasonAllowedGrant, true},
		{"wildcard grant apex", GrantFuncSource(wildcard), Request{Namespace: "agents", ServiceAccount: "any", Host: "internal.svc"}, true, ReasonAllowedGrant, true},
		{"empty selectors are wildcards", GrantFuncSource(mustGrant(t, EgressGrant{
			Hosts: []string{"open.example.com"}, ExpiresAt: baseTime.Add(time.Hour),
		})), Request{Namespace: "any-ns", ServiceAccount: "any-sa", Host: "open.example.com"}, true, ReasonAllowedGrant, true},
		{"valid grant wins over earlier expired one", GrantFuncList([]EgressGrant{expired, exact}), Request{Namespace: "agents", ServiceAccount: "agent-runner", Host: "registry.example.com"}, true, ReasonAllowedGrant, true},

		// Expiry boundaries (checked at decision time against the clock).
		{"expired grant denies", GrantFuncSource(expired), Request{Namespace: "agents", ServiceAccount: "agent-runner", Host: "registry.example.com"}, false, ReasonGrantExpired, false},
		{"expiresAt minus 1ns allows", GrantFuncSource(mustGrant(t, EgressGrant{
			Hosts: []string{"edge.test"}, Namespace: "agents", ExpiresAt: baseTime.Add(time.Nanosecond),
		})), Request{Namespace: "agents", ServiceAccount: "sa", Host: "edge.test"}, true, ReasonAllowedGrant, true},
		{"exact expiresAt denies (boundary is expired)", GrantFuncSource(mustGrant(t, EgressGrant{
			Hosts: []string{"edge.test"}, Namespace: "agents", ExpiresAt: baseTime,
		})), Request{Namespace: "agents", ServiceAccount: "sa", Host: "edge.test"}, false, ReasonGrantExpired, false},
		{"zero expiresAt entry is malformed", GrantFuncList([]EgressGrant{{
			Hosts: []string{"edge.test"}, Namespace: "agents", // no ExpiresAt
		}}), Request{Namespace: "agents", ServiceAccount: "sa", Host: "edge.test"}, false, ReasonGrantMalformed, false},

		// Scope mismatches.
		{"namespace mismatch", GrantFuncSource(mismatchNS), Request{Namespace: "agents", ServiceAccount: "sa", Host: "secret.example.com"}, false, ReasonGrantScopeMismatch, false},
		{"service account mismatch", GrantFuncSource(mismatchSA), Request{Namespace: "agents", ServiceAccount: "sa", Host: "secret.example.com"}, false, ReasonGrantScopeMismatch, false},

		// No match / no grant.
		{"no static and no grant", GrantFuncSource(wildcard), Request{Namespace: "agents", ServiceAccount: "any", Host: "other.test"}, false, ReasonGrantRequired, false},
		{"empty grant list", GrantFuncList(nil), Request{Namespace: "agents", ServiceAccount: "sa", Host: "other.test"}, false, ReasonGrantRequired, false},

		// Stale/failed cache: denials only.
		{"stale source error", GrantFunc(func() ([]EgressGrant, error) { return nil, errors.New("informer not synced") }),
			Request{Namespace: "agents", ServiceAccount: "agent-runner", Host: "registry.example.com"}, false, ReasonGrantSourceError, false},
		{"nil source fails closed", nil, Request{Namespace: "agents", ServiceAccount: "agent-runner", Host: "other.test"}, false, ReasonGrantSourceError, false},

		// Malformed entries never panic, never allow, never mask an allow.
		{"malformed port pattern denies", GrantFuncList([]EgressGrant{portPattern}),
			Request{Namespace: "agents", ServiceAccount: "sa", Host: "registry.example.com"}, false, ReasonGrantMalformed, false},
		{"zero value entry is malformed", GrantFuncList([]EgressGrant{{}}),
			Request{Namespace: "agents", ServiceAccount: "sa", Host: "x.test"}, false, ReasonGrantMalformed, false},
		{"malformed entry does not mask valid allow", GrantFuncList([]EgressGrant{{}, exact}),
			Request{Namespace: "agents", ServiceAccount: "agent-runner", Host: "registry.example.com"}, true, ReasonAllowedGrant, true},

		// Denial reason precedence: expired > mismatch.
		{"expired beats scope mismatch", GrantFuncList([]EgressGrant{{Hosts: []string{"registry.example.com"}, Namespace: "agents", ServiceAccount: "someone-else", ExpiresAt: baseTime.Add(time.Hour)}, expired}),
			Request{Namespace: "agents", ServiceAccount: "agent-runner", Host: "registry.example.com"}, false, ReasonGrantExpired, false},
		// A single grant that is both expired and out of scope must count
		// as expired (per-grant order must honor the documented precedence).
		{"expired-and-mismatched grant reports expired", GrantFuncList([]EgressGrant{{
			Hosts: []string{"registry.example.com"}, Namespace: "other-ns", ServiceAccount: "someone-else", ExpiresAt: baseTime.Add(-time.Hour),
		}}), Request{Namespace: "agents", ServiceAccount: "agent-runner", Host: "registry.example.com"}, false, ReasonGrantExpired, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := NewDecider(static, tc.source, clockAt(baseTime))
			got := d.Evaluate(tc.req)
			if got.Allowed != tc.allow {
				t.Errorf("Allowed = %v, want %v (reason %q)", got.Allowed, tc.allow, got.Reason)
			}
			if got.Reason != tc.reason {
				t.Errorf("Reason = %q, want %q", got.Reason, tc.reason)
			}
			if tc.allow {
				if tc.grant && got.Grant == nil {
					t.Error("Grant = nil, want matched grant")
				}
				if !tc.grant && got.Grant != nil {
					t.Errorf("Grant = %+v, want nil for static allow", got.Grant)
				}
			} else {
				if got.Grant != nil {
					t.Error("Grant set on denial")
				}
				if got.Guidance == "" {
					t.Error("denial missing request guidance")
				}
				if !strings.Contains(got.DenyBody(), tc.reason) {
					t.Errorf("DenyBody() %q missing reason %q", got.DenyBody(), tc.reason)
				}
			}
		})
	}
}

func TestGrantProvenanceSurfaced(t *testing.T) {
	g := mustGrant(t, EgressGrant{
		Hosts: []string{"registry.example.com"}, Namespace: "agents", ExpiresAt: baseTime.Add(time.Hour),
		Justification: "pull base image", RequestedBy: "alice", ApprovedBy: "carol", ApprovalRef: "pr/42",
	})
	d := NewDecider(nil, GrantFuncSource(g), clockAt(baseTime))
	got := d.Evaluate(Request{Namespace: "agents", ServiceAccount: "sa", Host: "registry.example.com"})
	if !got.Allowed || got.Grant == nil {
		t.Fatalf("want grant allow, got %+v", got.Decision)
	}
	if got.Grant.Justification != "pull base image" || got.Grant.RequestedBy != "alice" ||
		got.Grant.ApprovedBy != "carol" || got.Grant.ApprovalRef != "pr/42" {
		t.Errorf("provenance not preserved: %+v", got.Grant)
	}
}

// decision.Grant must point at a copy owned by the decision, not into the
// GrantSource's backing array: a cache-backed source (informer, reused
// scratch buffer) may mutate that array while callers still read the
// decision for logging or metrics.
func TestDecisionGrantDoesNotAliasSourceSlice(t *testing.T) {
	g := mustGrant(t, EgressGrant{
		Hosts: []string{"registry.example.com"}, Namespace: "agents", ExpiresAt: baseTime.Add(time.Hour),
		Justification: "pull base image", RequestedBy: "alice", ApprovedBy: "carol", ApprovalRef: "pr/42",
	})
	scratch := []EgressGrant{g}
	src := GrantFunc(func() ([]EgressGrant, error) { return scratch, nil })
	d := NewDecider(nil, src, clockAt(baseTime))
	got := d.Evaluate(Request{Namespace: "agents", ServiceAccount: "sa", Host: "registry.example.com"})
	if !got.Allowed || got.Grant == nil {
		t.Fatalf("want grant allow, got %+v", got.Decision)
	}
	// The source reuses its backing array and overwrites the entry in place;
	// the decision must retain its own provenance fields.
	scratch[0] = EgressGrant{Justification: "clobbered"}
	if got.Grant.Justification != "pull base image" || got.Grant.RequestedBy != "alice" ||
		got.Grant.ApprovedBy != "carol" || got.Grant.ApprovalRef != "pr/42" {
		t.Errorf("decision.Grant aliases source-owned memory: %+v", got.Grant)
	}
	// The Hosts slice must be deep-copied too: a cache-backed source may
	// rewrite the Hosts backing array in place after ListGrants returns.
	srcG := mustGrant(t, EgressGrant{
		Hosts: []string{"registry.example.com", "quay.example.com"}, Namespace: "agents", ExpiresAt: baseTime.Add(time.Hour),
	})
	hostsScratch := []EgressGrant{srcG}
	dec := NewDecider(nil, GrantFunc(func() ([]EgressGrant, error) { return hostsScratch, nil }), clockAt(baseTime))
	allow := dec.Evaluate(Request{Namespace: "agents", ServiceAccount: "sa", Host: "registry.example.com"})
	if !allow.Allowed || allow.Grant == nil {
		t.Fatalf("want grant allow, got %+v", allow.Decision)
	}
	hostsScratch[0].Hosts[1] = "evil.example.com"
	if len(allow.Grant.Hosts) != 2 || allow.Grant.Hosts[1] != "quay.example.com" {
		t.Errorf("decision.Grant.Hosts aliases source-owned backing array: %v", allow.Grant.Hosts)
	}
}

// A stale-but-readably-fetched cache can only cause denials: an old snapshot
// whose grants have since expired must not allow.
func TestStaleCacheOnlyDenies(t *testing.T) {
	stale := mustGrant(t, EgressGrant{
		Hosts: []string{"registry.example.com"}, Namespace: "agents", ExpiresAt: baseTime.Add(time.Minute),
	})
	oldClock := clockAt(baseTime)
	d := NewDecider(nil, GrantFuncSource(stale), oldClock)
	if got := d.Evaluate(Request{Namespace: "agents", ServiceAccount: "sa", Host: "registry.example.com"}); !got.Allowed {
		t.Fatalf("fresh decision denied: %+v", got.Decision)
	}
	// Cache still holds the same (now expired) entry; the newer clock denies.
	d = NewDecider(nil, GrantFuncSource(stale), clockAt(baseTime.Add(2*time.Minute)))
	if got := d.Evaluate(Request{Namespace: "agents", ServiceAccount: "sa", Host: "registry.example.com"}); got.Allowed {
		t.Errorf("stale cache allowed an expired grant: %+v", got.Decision)
	}
}

func TestNewDeciderNilDefaultsFailClosed(t *testing.T) {
	d := NewDecider(nil, nil, nil)
	for _, host := range []string{"example.com", "api.github.com", "x.test"} {
		got := d.Evaluate(Request{Namespace: "agents", ServiceAccount: "sa", Host: host})
		if got.Allowed {
			t.Errorf("nil-default decider allowed %q", host)
		}
		if got.Reason != ReasonGrantSourceError {
			t.Errorf("Reason = %q, want %q", got.Reason, ReasonGrantSourceError)
		}
	}
}

func TestReasonCodesAreStableDistinctValues(t *testing.T) {
	codes := []string{
		ReasonAllowedStatic, ReasonAllowedGrant, ReasonHostInvalid, ReasonRequestInvalid,
		ReasonGrantSourceError, ReasonGrantRequired, ReasonGrantExpired,
		ReasonGrantScopeMismatch, ReasonGrantMalformed,
	}
	seen := map[string]bool{}
	for _, c := range codes {
		if c == "" {
			t.Fatal("empty reason code")
		}
		if seen[c] {
			t.Errorf("duplicate reason code %q", c)
		}
		seen[c] = true
	}
}

// helpers

func GrantFuncSource(g EgressGrant) GrantSource {
	return GrantFunc(func() ([]EgressGrant, error) { return []EgressGrant{g}, nil })
}

func GrantFuncList(gs []EgressGrant) GrantSource {
	return GrantFunc(func() ([]EgressGrant, error) { return gs, nil })
}
