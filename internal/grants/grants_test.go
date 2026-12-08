package grants

import (
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/wrossmorrow/agentrunner-envoyegress/internal/policy"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/proctor"
)

// fakeCache is an in-memory grantCache stand-in for the informer store.
type fakeCache struct {
	synced bool
	objs   []any
}

func (f *fakeCache) HasSynced() bool { return f.synced }
func (f *fakeCache) List() []any     { return f.objs }

// grantCR builds an EgressGrant CR object as the dynamic informer stores it.
func grantCR(namespace, name, created string, spec map[string]any) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "egress.agentrunner.dev/v1alpha1",
		"kind":       "EgressGrant",
		"metadata": map[string]any{
			"name":      name,
			"namespace": namespace,
		},
		"spec": spec,
	}}
}

func validSpec() map[string]any {
	return map[string]any{
		"ttl":         "15m",
		"requestedBy": "agent-1",
		"reason":      "need pypi for dependency install",
		"state":       "approved",
		"approvedBy":  "admin-1",
		"source":      "https://example.test/pr/1",
		"scope":       map[string]any{"serviceAccount": "builder"},
		"hosts": map[string]any{
			"agentJustifiable": []any{"pypi.org"},
			"adminOnly":        []any{"*.internal.example.com"},
		},
	}
}

// specWithState overrides (or, for state == nil, removes) spec.state on an
// otherwise valid spec.
func specWithState(state any) map[string]any {
	spec := validSpec()
	if state == nil {
		delete(spec, "state")
	} else {
		spec["state"] = state
	}
	return spec
}

func withCreated(obj *unstructured.Unstructured, ts string) *unstructured.Unstructured {
	obj.Object["metadata"].(map[string]any)["creationTimestamp"] = ts
	return obj
}

func TestConvertGrant(t *testing.T) {
	obj := withCreated(grantCR("agents", "g1", "2026-01-01T00:00:00Z", validSpec()), "2026-01-01T00:00:00Z")
	g, err := ConvertGrant(obj)
	if err != nil {
		t.Fatalf("ConvertGrant: %v", err)
	}
	want := proctor.EgressGrant{
		Hosts:          []string{"pypi.org", "*.internal.example.com"},
		Namespace:      "agents",
		ServiceAccount: "builder",
		ExpiresAt:      time.Date(2026, 1, 1, 0, 15, 0, 0, time.UTC),
		Justification:  "need pypi for dependency install",
		RequestedBy:    "agent-1",
		ApprovedBy:     "admin-1",
		ApprovalRef:    "https://example.test/pr/1",
	}
	if g.Hosts[0] != want.Hosts[0] || g.Hosts[1] != want.Hosts[1] {
		t.Errorf("Hosts = %v, want %v", g.Hosts, want.Hosts)
	}
	if g.Namespace != want.Namespace || g.ServiceAccount != want.ServiceAccount {
		t.Errorf("scope = %q/%q, want %q/%q", g.Namespace, g.ServiceAccount, want.Namespace, want.ServiceAccount)
	}
	if !g.ExpiresAt.Equal(want.ExpiresAt) {
		t.Errorf("ExpiresAt = %v, want %v", g.ExpiresAt, want.ExpiresAt)
	}
	if g.Justification != want.Justification || g.RequestedBy != want.RequestedBy ||
		g.ApprovedBy != want.ApprovedBy || g.ApprovalRef != want.ApprovalRef {
		t.Errorf("provenance = %+v", g)
	}
}

func TestConvertGrantMalformed(t *testing.T) {
	cases := []struct {
		name string
		obj  *unstructured.Unstructured
	}{
		{"nil", nil},
		{"missing ttl", withCreated(grantCR("agents", "g", "2026-01-01T00:00:00Z", map[string]any{
			"requestedBy": "agent-1", "reason": "why",
			"hosts": map[string]any{"agentJustifiable": []any{"pypi.org"}},
		}), "2026-01-01T00:00:00Z")},
		{"unparseable ttl", withCreated(grantCR("agents", "g", "2026-01-01T00:00:00Z", map[string]any{
			"ttl": "soon", "requestedBy": "a", "reason": "why",
			"hosts": map[string]any{"agentJustifiable": []any{"pypi.org"}},
		}), "2026-01-01T00:00:00Z")},
		{"zero ttl", withCreated(grantCR("agents", "g", "2026-01-01T00:00:00Z", map[string]any{
			"ttl": "0s", "requestedBy": "a", "reason": "why",
			"hosts": map[string]any{"agentJustifiable": []any{"pypi.org"}},
		}), "2026-01-01T00:00:00Z")},
		{"ttl over cap", withCreated(grantCR("agents", "g", "2026-01-01T00:00:00Z", map[string]any{
			"ttl": "169h", "requestedBy": "a", "reason": "why",
			"hosts": map[string]any{"agentJustifiable": []any{"pypi.org"}},
		}), "2026-01-01T00:00:00Z")},
		{"missing creationTimestamp", grantCR("agents", "g", "", map[string]any{
			"ttl": "15m", "requestedBy": "a", "reason": "why",
			"hosts": map[string]any{"agentJustifiable": []any{"pypi.org"}},
		})},
		{"no hosts", withCreated(grantCR("agents", "g", "2026-01-01T00:00:00Z", map[string]any{
			"ttl": "15m", "requestedBy": "a", "reason": "why",
		}), "2026-01-01T00:00:00Z")},
		{"invalid host pattern", withCreated(grantCR("agents", "g", "2026-01-01T00:00:00Z", map[string]any{
			"ttl": "15m", "requestedBy": "a", "reason": "why",
			"hosts": map[string]any{"agentJustifiable": []any{"not a host!"}},
		}), "2026-01-01T00:00:00Z")},
		// Malformed nested fields must be rejected, not silently dropped:
		// dropping scope.serviceAccount would widen the grant to a
		// whole-namespace wildcard, and dropping a hosts list would
		// silently alter the host set.
		{"scope not an object", withCreated(grantCR("agents", "g", "2026-01-01T00:00:00Z", map[string]any{
			"ttl": "15m", "requestedBy": "a", "reason": "why",
			"hosts": map[string]any{"agentJustifiable": []any{"pypi.org"}},
			"scope": "builder",
		}), "2026-01-01T00:00:00Z")},
		{"serviceAccount not a string", withCreated(grantCR("agents", "g", "2026-01-01T00:00:00Z", map[string]any{
			"ttl": "15m", "requestedBy": "a", "reason": "why",
			"hosts": map[string]any{"agentJustifiable": []any{"pypi.org"}},
			"scope": map[string]any{"serviceAccount": 42},
		}), "2026-01-01T00:00:00Z")},
		{"serviceAccount null", withCreated(grantCR("agents", "g", "2026-01-01T00:00:00Z", map[string]any{
			"ttl": "15m", "requestedBy": "a", "reason": "why",
			"hosts": map[string]any{"agentJustifiable": []any{"pypi.org"}},
			"scope": map[string]any{"serviceAccount": nil},
		}), "2026-01-01T00:00:00Z")},
		{"agentJustifiable not a list", withCreated(grantCR("agents", "g", "2026-01-01T00:00:00Z", map[string]any{
			"ttl": "15m", "requestedBy": "a", "reason": "why",
			"hosts": map[string]any{"agentJustifiable": "pypi.org"},
		}), "2026-01-01T00:00:00Z")},
		{"adminOnly mistyped element", withCreated(grantCR("agents", "g", "2026-01-01T00:00:00Z", map[string]any{
			"ttl": "15m", "requestedBy": "a", "reason": "why",
			"hosts": map[string]any{"adminOnly": []any{42}},
		}), "2026-01-01T00:00:00Z")},
		// Pending state (issue #16): an EgressGrant with no approvedBy is a
		// pending escalation / unapproved draft, never an enforceable grant.
		// Enforcement must refuse the conversion so the Decider can never
		// allow from it.
		{"pending (no approvedBy)", withCreated(grantCR("agents", "pending", "2026-01-01T00:00:00Z", map[string]any{
			"ttl": "15m", "requestedBy": "a", "reason": "why",
			"hosts": map[string]any{"agentJustifiable": []any{"pypi.org"}},
		}), "2026-01-01T00:00:00Z")},
		{"blank approvedBy", withCreated(grantCR("agents", "pending", "2026-01-01T00:00:00Z", map[string]any{
			"ttl": "15m", "requestedBy": "a", "reason": "why", "approvedBy": "   ",
			"hosts": map[string]any{"agentJustifiable": []any{"pypi.org"}},
		}), "2026-01-01T00:00:00Z")},
		// Approval state machine (issue #46): only an explicit
		// spec.state: "approved" converts. Absent (the CRD default is
		// pending), pending, denied, a mistyped value, or approved with a
		// blank approvedBy (defense in depth) all fail closed.
		{"state absent", withCreated(grantCR("agents", "g", "2026-01-01T00:00:00Z", specWithState(nil)), "2026-01-01T00:00:00Z")},
		{"state pending", withCreated(grantCR("agents", "g", "2026-01-01T00:00:00Z", specWithState("pending")), "2026-01-01T00:00:00Z")},
		{"state denied", withCreated(grantCR("agents", "g", "2026-01-01T00:00:00Z", specWithState("denied")), "2026-01-01T00:00:00Z")},
		{"state wrong case", withCreated(grantCR("agents", "g", "2026-01-01T00:00:00Z", specWithState("Approved")), "2026-01-01T00:00:00Z")},
		{"state mistyped", withCreated(grantCR("agents", "g", "2026-01-01T00:00:00Z", specWithState(42)), "2026-01-01T00:00:00Z")},
		{"approved but blank approvedBy", withCreated(grantCR("agents", "g", "2026-01-01T00:00:00Z", func() map[string]any {
			spec := specWithState("approved")
			spec["approvedBy"] = "   "
			return spec
		}()), "2026-01-01T00:00:00Z")},
		// approvedAt (issue #47): a malformed approval timestamp is a
		// malformed CR — skip it, never silently fall back to creationTimestamp.
		{"approvedAt not RFC3339", withCreated(grantCR("agents", "g", "2026-01-01T00:00:00Z", func() map[string]any {
			spec := validSpec()
			spec["approvedAt"] = "yesterday-ish"
			return spec
		}()), "2026-01-01T00:00:00Z")},
		{"approvedAt mistyped", withCreated(grantCR("agents", "g", "2026-01-01T00:00:00Z", func() map[string]any {
			spec := validSpec()
			spec["approvedAt"] = 42
			return spec
		}()), "2026-01-01T00:00:00Z")},
		// approvedAt is client-writable and CEL guards only updates, so a
		// far-future approvedAt (hand-committed CR) would push the expiry
		// out indefinitely and void the TTL cap. Only small clock-skew
		// forward-dating is tolerated; reject anything beyond it.
		{"approvedAt far future", withCreated(grantCR("agents", "g", "2026-01-01T00:00:00Z", func() map[string]any {
			spec := validSpec()
			spec["approvedAt"] = time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
			return spec
		}()), "2026-01-01T00:00:00Z")},
		{"missing namespace", withCreated(grantCR("", "g", "2026-01-01T00:00:00Z", validSpec()), "2026-01-01T00:00:00Z")},
		{"blank namespace", withCreated(grantCR("   ", "g", "2026-01-01T00:00:00Z", validSpec()), "2026-01-01T00:00:00Z")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ConvertGrant(tc.obj); err == nil {
				t.Fatal("ConvertGrant should reject malformed objects")
			}
		})
	}
}

// TestConvertGrantApprovedConverts: an explicitly approved CR (state
// "approved" + approvedBy) converts — the state gate admits exactly the
// approved pair, nothing else. The CR predates spec.approvedAt, so the
// expiry falls back to creationTimestamp + TTL (the documented
// version-compat window for legacy approved CRs).
func TestConvertGrantApprovedConverts(t *testing.T) {
	obj := withCreated(grantCR("agents", "g1", "2026-01-01T00:00:00Z", validSpec()), "2026-01-01T00:00:00Z")
	g, err := ConvertGrant(obj)
	if err != nil {
		t.Fatalf("ConvertGrant: %v", err)
	}
	if g.ApprovedBy != "admin-1" {
		t.Errorf("ApprovedBy = %q, want admin-1", g.ApprovedBy)
	}
	if want := time.Date(2026, 1, 1, 0, 15, 0, 0, time.UTC); !g.ExpiresAt.Equal(want) {
		t.Errorf("legacy CR without approvedAt must fall back to creationTimestamp + TTL: ExpiresAt = %v, want %v", g.ExpiresAt, want)
	}
}

// TestConvertGrantApprovedAtAnchor (issue #47): an approved CR carrying
// spec.approvedAt anchors its expiry at approvedAt + TTL — a grant approved
// long after its escalation still gets its full TTL from the approval
// moment, not the creationTimestamp.
func TestConvertGrantApprovedAtAnchor(t *testing.T) {
	spec := validSpec()
	spec["approvedAt"] = "2026-01-01T00:20:00Z" // approved 20m after creation
	obj := withCreated(grantCR("agents", "g1", "2026-01-01T00:00:00Z", spec), "2026-01-01T00:00:00Z")
	g, err := ConvertGrant(obj)
	if err != nil {
		t.Fatalf("ConvertGrant: %v", err)
	}
	want := time.Date(2026, 1, 1, 0, 35, 0, 0, time.UTC) // approvedAt + 15m TTL
	if !g.ExpiresAt.Equal(want) {
		t.Errorf("ExpiresAt = %v, want %v (approvedAt + TTL)", g.ExpiresAt, want)
	}
}

// TestListGrantsNotSyncedFailClosed: before the informer syncs, ListGrants
// errors so the Decider denies with EGRESS_GRANT_SOURCE_ERROR.
func TestListGrantsNotSyncedFailClosed(t *testing.T) {
	src := NewSource(&fakeCache{synced: false}, nil)
	if _, err := src.ListGrants(); err == nil {
		t.Fatal("ListGrants must error while the cache has not synced")
	}
}

func TestListGrantsSkipsMalformed(t *testing.T) {
	good := withCreated(grantCR("agents", "good", "2026-01-01T00:00:00Z", validSpec()), "2026-01-01T00:00:00Z")
	bad := withCreated(grantCR("agents", "bad", "2026-01-01T00:00:00Z", map[string]any{
		"ttl": "15m", "requestedBy": "a", "reason": "why",
		"hosts": map[string]any{"agentJustifiable": []any{"not a host!"}},
	}), "2026-01-01T00:00:00Z")
	src := NewSource(&fakeCache{synced: true, objs: []any{good, bad}}, nil)

	grants, err := src.ListGrants()
	if err != nil {
		t.Fatalf("ListGrants: %v", err)
	}
	if len(grants) != 1 {
		t.Fatalf("malformed object must be skipped, got %d grants", len(grants))
	}
	// Fresh values: mutating the result must not alias any shared backing
	// array the cache could read again.
	grants[0].Hosts[0] = "mutated.example"
	again, _ := src.ListGrants()
	if again[0].Hosts[0] != "pypi.org" {
		t.Errorf("ListGrants must return fresh values, got %v", again[0].Hosts)
	}
}

// TestDeciderWithSource covers the requested decision flow through the real
// proctor.Decider: not-synced, grant hit, expired, and malformed-only.
func TestDeciderWithSource(t *testing.T) {
	const now = "2026-01-01T00:00:00Z"
	created, err := time.Parse(time.RFC3339, now)
	if err != nil {
		t.Fatal(err)
	}
	clock := func(ts time.Time) func() time.Time { return func() time.Time { return ts } }

	valid := withCreated(grantCR("agents", "g", now, validSpec()), now)

	t.Run("not synced denies EGRESS_GRANT_SOURCE_ERROR", func(t *testing.T) {
		src := NewSource(&fakeCache{synced: false}, nil)
		dec := proctor.NewDecider(policy.NewPolicy(nil), src, clock(created.Add(time.Minute)))
		d := dec.Evaluate(proctor.Request{Namespace: "agents", ServiceAccount: "builder", Host: "pypi.org"})
		if d.Allowed || d.Reason != proctor.ReasonGrantSourceError {
			t.Fatalf("decision = %+v, want deny %q", d, proctor.ReasonGrantSourceError)
		}
	})

	t.Run("grant hit allows EGRESS_ALLOWED_GRANT", func(t *testing.T) {
		src := NewSource(&fakeCache{synced: true, objs: []any{valid}}, nil)
		dec := proctor.NewDecider(policy.NewPolicy(nil), src, clock(created.Add(time.Minute)))
		d := dec.Evaluate(proctor.Request{Namespace: "agents", ServiceAccount: "builder", Host: "pypi.org"})
		if !d.Allowed || d.Reason != proctor.ReasonAllowedGrant {
			t.Fatalf("decision = %+v, want allow %q", d, proctor.ReasonAllowedGrant)
		}
	})

	t.Run("expired grant denies EGRESS_GRANT_EXPIRED", func(t *testing.T) {
		src := NewSource(&fakeCache{synced: true, objs: []any{valid}}, nil)
		// TTL is 15m; the clock is past creationTimestamp + TTL.
		dec := proctor.NewDecider(policy.NewPolicy(nil), src, clock(created.Add(16*time.Minute)))
		d := dec.Evaluate(proctor.Request{Namespace: "agents", ServiceAccount: "builder", Host: "pypi.org"})
		if d.Allowed || d.Reason != proctor.ReasonGrantExpired {
			t.Fatalf("decision = %+v, want deny %q", d, proctor.ReasonGrantExpired)
		}
	})

	t.Run("malformed CR skipped, never allows", func(t *testing.T) {
		bad := withCreated(grantCR("agents", "bad", now, map[string]any{
			"ttl": "15m", "requestedBy": "a", "reason": "why",
			"hosts": map[string]any{"agentJustifiable": []any{"pypi.org.evil:443"}},
		}), now)
		src := NewSource(&fakeCache{synced: true, objs: []any{bad}}, nil)
		dec := proctor.NewDecider(policy.NewPolicy(nil), src, clock(created.Add(time.Minute)))
		d := dec.Evaluate(proctor.Request{Namespace: "agents", ServiceAccount: "builder", Host: "pypi.org"})
		if d.Allowed {
			t.Fatalf("malformed CR must never allow, got %+v", d)
		}
	})

	t.Run("scope mismatch denies EGRESS_GRANT_SCOPE_MISMATCH", func(t *testing.T) {
		src := NewSource(&fakeCache{synced: true, objs: []any{valid}}, nil)
		dec := proctor.NewDecider(policy.NewPolicy(nil), src, clock(created.Add(time.Minute)))
		d := dec.Evaluate(proctor.Request{Namespace: "agents", ServiceAccount: "other-sa", Host: "pypi.org"})
		if d.Allowed || d.Reason != proctor.ReasonGrantScopeMismatch {
			t.Fatalf("decision = %+v, want deny %q", d, proctor.ReasonGrantScopeMismatch)
		}
	})
}
