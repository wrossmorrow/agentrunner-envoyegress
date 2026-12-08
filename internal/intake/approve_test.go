package intake

import (
	"context"
	"errors"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/wrossmorrow/agentrunner-envoyegress/internal/grants"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/proctor"
)

func TestApproveTransitionsPendingToApproved(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	name := escalationCRName("pypi.org", "agents", "builder")
	store.seed(pendingCR("agents", name, "pypi.org", "24h", metav1.NewTime(base)))

	notifier := &fakeNotifier{}
	approver := NewApprover(store, notifier, nil, WithApproverClock(func() time.Time { return base.Add(time.Hour) }))

	ref, err := approver.Approve(context.Background(), ApproveRequest{
		Namespace:  "agents",
		Name:       name,
		ApprovedBy: "admin-1",
		TTL:        4 * time.Hour,
	})
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	if ref != "agents/"+name {
		t.Errorf("ref = %q", ref)
	}

	// The CR is now approved, with provenance and a validated TTL.
	obj, err := store.Get(context.Background(), "agents", name)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if IsPending(obj) {
		t.Fatal("approved CR must not be pending")
	}
	approvedBy, _, _ := unstructured.NestedString(obj.Object, "spec", "approvedBy")
	if approvedBy != "admin-1" {
		t.Errorf("approvedBy = %q, want admin-1", approvedBy)
	}
	// The approval state machine (issue #46): state flips to "approved" in
	// the same update as approvedBy — atomically, in exactly one write, and
	// carrying the resourceVersion observed at the pre-read (the RV guard:
	// a concurrent mutation makes the commit conflict instead of clobbering).
	state, _, _ := unstructured.NestedString(obj.Object, "spec", "state")
	if state != "approved" {
		t.Errorf("state = %q, want approved", state)
	}
	if store.updates != 1 {
		t.Errorf("approval must commit in a single update, got %d updates", store.updates)
	}
	if lu := store.lastUpdate; lu == nil {
		t.Error("approval must issue an update")
	} else {
		luState, _, _ := unstructured.NestedString(lu.Object, "spec", "state")
		luApprovedBy, _, _ := unstructured.NestedString(lu.Object, "spec", "approvedBy")
		if luState != "approved" || luApprovedBy != "admin-1" {
			t.Errorf("the single update must carry state=approved + approvedBy together, got state=%q approvedBy=%q", luState, luApprovedBy)
		}
		if lu.GetResourceVersion() == "" {
			t.Error("the update must carry the observed resourceVersion (RV-guarded commit)")
		}
		luApprovedAt, _, _ := unstructured.NestedString(lu.Object, "spec", "approvedAt")
		if luApprovedAt == "" {
			t.Error("the approval update must stamp spec.approvedAt in the same write (issue #47)")
		}
	}
	source, _, _ := unstructured.NestedString(obj.Object, "spec", "source")
	if source != "agents/"+name {
		t.Errorf("source (ApprovalRef) = %q, want the escalation CR ref", source)
	}
	ttl, _, _ := unstructured.NestedString(obj.Object, "spec", "ttl")
	if ttl != "4h0m0s" {
		t.Errorf("ttl = %q, want 4h0m0s", ttl)
	}
	// requestedBy is preserved (the escalation requester).
	requestedBy, _, _ := unstructured.NestedString(obj.Object, "spec", "requestedBy")
	if requestedBy != "agents/builder" {
		t.Errorf("requestedBy = %q, want the requester agents/builder", requestedBy)
	}

	// The approved spec validates against the CRD/enforcement invariants via
	// the same conversion the decision point uses.
	g, err := grants.ConvertGrant(obj)
	if err != nil {
		t.Fatalf("approved CR must convert (CRD invariants): %v", err)
	}
	if len(g.Hosts) != 1 || g.Hosts[0] != "pypi.org" {
		t.Errorf("hosts = %v", g.Hosts)
	}
	if g.ApprovedBy != "admin-1" || g.RequestedBy != "agents/builder" {
		t.Errorf("provenance = %+v", g)
	}
	// Expiry = approvedAt (the approval moment) + new TTL, within the 168h
	// cap (issue #47: TTL is anchored on spec.approvedAt, not the
	// creationTimestamp).
	wantExp := base.Add(time.Hour).Add(4 * time.Hour)
	if !g.ExpiresAt.Equal(wantExp) {
		t.Errorf("ExpiresAt = %v, want %v", g.ExpiresAt, wantExp)
	}
	// The approval stamps spec.approvedAt in the same update.
	approvedAtRaw, _, _ := unstructured.NestedString(obj.Object, "spec", "approvedAt")
	if approvedAtRaw != base.Add(time.Hour).Format(time.RFC3339) {
		t.Errorf("approvedAt = %q, want %q", approvedAtRaw, base.Add(time.Hour).Format(time.RFC3339))
	}

	// Notification recorded after the commit.
	if len(notifier.approvals) != 1 {
		t.Fatalf("expected 1 approval notification, got %+v", notifier.approvals)
	}
	if notifier.approvals[0].ApprovedBy != "admin-1" {
		t.Errorf("notification = %+v", notifier.approvals[0])
	}
	// The (caller-asserted, unverified) requester is surfaced at approval time.
	if notifier.approvals[0].RequestedBy != "agents/builder" {
		t.Errorf("notification requestedBy = %q, want agents/builder", notifier.approvals[0].RequestedBy)
	}
}

// Issue #47: the TTL is anchored on spec.approvedAt, so a late approval of
// a short-TTL grant is legitimate — a grant approved 20m (or longer) after
// its escalation still gets its full requested TTL from the approval moment,
// instead of being refused with the retired ErrDeadGrant check.
func TestApproveLateApprovalGetsFullTTL(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	// Pending CR created at base with a long requested TTL (not lapsed);
	// the operator approves 20m later with a short 15m TTL. Under the old
	// creationTimestamp anchor this would have committed an already-expired
	// grant; approvedAt anchoring gives it the full 15m from approval.
	store.seed(pendingCR("agents", "e1", "pypi.org", "24h", metav1.NewTime(base)))
	notifier := &fakeNotifier{}
	now := base.Add(20 * time.Minute)
	approver := NewApprover(store, notifier, nil, WithApproverClock(func() time.Time { return now }))

	if _, err := approver.Approve(context.Background(), ApproveRequest{
		Namespace: "agents", Name: "e1", ApprovedBy: "admin-1", TTL: 15 * time.Minute,
	}); err != nil {
		t.Fatalf("late approval of a short-TTL grant must commit: %v", err)
	}
	obj, _ := store.Get(context.Background(), "agents", "e1")
	g, err := grants.ConvertGrant(obj)
	if err != nil {
		t.Fatalf("approved CR must convert: %v", err)
	}
	if want := now.Add(15 * time.Minute); !g.ExpiresAt.Equal(want) {
		t.Errorf("ExpiresAt = %v, want %v (approvedAt + TTL)", g.ExpiresAt, want)
	}
	if len(notifier.approvals) != 1 {
		t.Errorf("expected 1 approval notification, got %+v", notifier.approvals)
	}
}

func TestApproveValidation(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	newStore := func() *fakeStore {
		s := newFakeStore()
		s.seed(pendingCR("agents", "e1", "pypi.org", "24h", metav1.NewTime(base)))
		return s
	}
	clk := func() time.Time { return base.Add(time.Hour) }

	cases := []struct {
		name string
		req  ApproveRequest
		want error
	}{
		{"missing approvedBy", ApproveRequest{Namespace: "agents", Name: "e1", TTL: time.Hour}, nil},
		{"zero ttl", ApproveRequest{Namespace: "agents", Name: "e1", ApprovedBy: "a", TTL: 0}, nil},
		{"negative ttl", ApproveRequest{Namespace: "agents", Name: "e1", ApprovedBy: "a", TTL: -time.Hour}, nil},
		{"ttl over cap", ApproveRequest{Namespace: "agents", Name: "e1", ApprovedBy: "a", TTL: 169 * time.Hour}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			approver := NewApprover(newStore(), &fakeNotifier{}, nil, WithApproverClock(clk))
			if _, err := approver.Approve(context.Background(), tc.req); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func TestApproveAlreadyApproved(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	store.seed(approvedCR("agents", "e1", "pypi.org", "24h", metav1.NewTime(base), "admin-1"))
	approver := NewApprover(store, &fakeNotifier{}, nil, WithApproverClock(func() time.Time { return base }))

	_, err := approver.Approve(context.Background(), ApproveRequest{
		Namespace: "agents", Name: "e1", ApprovedBy: "admin-2", TTL: time.Hour,
	})
	if !errors.Is(err, ErrAlreadyApproved) {
		t.Fatalf("err = %v, want ErrAlreadyApproved", err)
	}
}

// A terminal denied CR (spec.state=denied) can never be approved: the
// denial is deliberate and terminal; only a delete re-opens the tuple
// (issue #48). Defense in depth — a denied CR carries no approvedBy, so
// without this gate it would pass the IsPending check and the CRD's CEL
// transition rule would be the only thing stopping the approval.
func TestApproveRefusesDenied(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	store.seed(deniedCR("agents", "e1", "pypi.org", "24h", metav1.NewTime(base)))
	approver := NewApprover(store, &fakeNotifier{}, nil, WithApproverClock(func() time.Time { return base.Add(time.Hour) }))

	_, err := approver.Approve(context.Background(), ApproveRequest{
		Namespace: "agents", Name: "e1", ApprovedBy: "admin-1", TTL: time.Hour,
	})
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("err = %v, want ErrDenied", err)
	}
	if store.updates != 0 {
		t.Fatalf("a denied CR must never be written to, got %d updates", store.updates)
	}
}

// Cross-door denial gate (issue #48 review): a terminal denial recorded
// under a different name for the same tuple — e.g. an /egress-request
// egress-req-* denial while a pending escalation egress-esc-* still sits
// open — must refuse the approval and leave the denial untouched. Approving
// the sibling would re-open the denied tuple with an enforceable grant.
func TestApproveRefusesCoveringDeniedSibling(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	escName := escalationCRName("api.example.com", "agents", "builder")
	reqName := requestCRName("api.example.com", "agents", "builder")
	store.seed(pendingCR("agents", escName, "api.example.com", "24h", metav1.NewTime(base)))
	store.seed(deniedCR("agents", reqName, "api.example.com", "24h", metav1.NewTime(base)))
	approver := NewApprover(store, &fakeNotifier{}, nil, WithApproverClock(func() time.Time { return base.Add(time.Hour) }))

	_, err := approver.Approve(context.Background(), ApproveRequest{
		Namespace: "agents", Name: escName, ApprovedBy: "admin-1", TTL: time.Hour,
	})
	if !errors.Is(err, ErrDeniedByCovering) {
		t.Fatalf("err = %v, want ErrDeniedByCovering", err)
	}
	if !errors.Is(err, ErrDenied) {
		t.Errorf("ErrDeniedByCovering must satisfy errors.Is(ErrDenied), got %v", err)
	}
	// The covering denial is untouched, and the target CR is not written to.
	denied, err := store.Get(context.Background(), "agents", reqName)
	if err != nil {
		t.Fatalf("the covering denial must survive: %v", err)
	}
	if !IsDenied(denied) {
		t.Fatal("the covering denial must not be mutated")
	}
	if store.updates != 0 {
		t.Fatalf("a refused approval must write nothing, got %d updates", store.updates)
	}
	target, _ := store.Get(context.Background(), "agents", escName)
	if !IsPending(target) {
		t.Fatal("the target CR must stay pending after a refused approval")
	}
}

// Wildcard direction: a "*.example.com" denial covers an "api.example.com"
// approval target for the same scope (coversRequest matching, same as the
// intake doors).
func TestApproveRefusesCoveringWildcardDenial(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	store.seed(pendingCR("agents", "target", "api.example.com", "24h", metav1.NewTime(base)))
	store.seed(deniedCR("agents", "wildcard-denial", "*.example.com", "24h", metav1.NewTime(base)))
	approver := NewApprover(store, &fakeNotifier{}, nil, WithApproverClock(func() time.Time { return base.Add(time.Hour) }))

	_, err := approver.Approve(context.Background(), ApproveRequest{
		Namespace: "agents", Name: "target", ApprovedBy: "admin-1", TTL: time.Hour,
	})
	if !errors.Is(err, ErrDeniedByCovering) {
		t.Fatalf("err = %v, want ErrDeniedByCovering (a wildcard denial covers the subdomain target)", err)
	}
	if store.updates != 0 {
		t.Fatalf("a refused approval must write nothing, got %d updates", store.updates)
	}
}

// A denial for a different tuple (different host, not covering; different
// serviceAccount scope) must not block an unrelated approval.
func TestApproveUnrelatedDenialDoesNotBlock(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	store.seed(pendingCR("agents", "target", "api.example.com", "24h", metav1.NewTime(base)))
	// Different host, no wildcard: does not cover api.example.com.
	store.seed(deniedCR("agents", "other-host", "db.example.com", "24h", metav1.NewTime(base)))
	// Same host but a different ServiceAccount scope: not the same tuple.
	crossSA := deniedCR("agents", "other-sa", "api.example.com", "24h", metav1.NewTime(base))
	_ = unstructured.SetNestedField(crossSA.Object, "runner", "spec", "scope", "serviceAccount")
	store.seed(crossSA)

	approver := NewApprover(store, &fakeNotifier{}, nil, WithApproverClock(func() time.Time { return base.Add(time.Hour) }))
	ref, err := approver.Approve(context.Background(), ApproveRequest{
		Namespace: "agents", Name: "target", ApprovedBy: "admin-1", TTL: time.Hour,
	})
	if err != nil {
		t.Fatalf("an unrelated denial must not block the approval: %v", err)
	}
	if ref != "agents/target" {
		t.Errorf("ref = %q", ref)
	}
}

// Fail closed: an undecidable covering scan (List failure) refuses the
// approval — a tuple that cannot be checked must not be approved, consistent
// with the repo's fail-closed enforcement posture.
func TestApproveCoveringScanFailureFailsClosed(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	store.seed(pendingCR("agents", "target", "api.example.com", "24h", metav1.NewTime(base)))
	store.failList = errors.New("api server unreachable")
	approver := NewApprover(store, &fakeNotifier{}, nil, WithApproverClock(func() time.Time { return base.Add(time.Hour) }))

	if _, err := approver.Approve(context.Background(), ApproveRequest{
		Namespace: "agents", Name: "target", ApprovedBy: "admin-1", TTL: time.Hour,
	}); err == nil {
		t.Fatal("a List failure must refuse the approval (fail closed)")
	}
	if store.updates != 0 {
		t.Fatalf("a refused approval must write nothing, got %d updates", store.updates)
	}
	obj, _ := store.Get(context.Background(), "agents", "target")
	if !IsPending(obj) {
		t.Fatal("a failed scan must leave the CR pending")
	}
}

// Host overrides (--host / --admin-host) must not bypass the cross-door
// covering-denial scan: an approval for safe.example.com overridden to add
// a denied host or subdomain covered by a wildcard denial is refused.
func TestApproveRefusesHostOverrideCoveredByDenial(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	cases := []struct {
		name      string
		hosts     []string
		adminHost []string
	}{
		{name: "exact host override", hosts: []string{"safe.example.com", "api.example.com"}},
		{name: "adminHost under wildcard denial", adminHost: []string{"sub.denied.example.com"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := newFakeStore()
			store.seed(pendingCR("agents", "target", "safe.example.com", "24h", metav1.NewTime(base)))
			store.seed(deniedCR("agents", requestCRName("api.example.com", "agents", "builder"), "api.example.com", "24h", metav1.NewTime(base)))
			store.seed(deniedCR("agents", "wc-denial", "*.denied.example.com", "24h", metav1.NewTime(base)))
			approver := NewApprover(store, &fakeNotifier{}, nil, WithApproverClock(func() time.Time { return base.Add(time.Hour) }))

			_, err := approver.Approve(context.Background(), ApproveRequest{
				Namespace:  "agents",
				Name:       "target",
				ApprovedBy: "admin-1",
				TTL:        time.Hour,
				Hosts:      tc.hosts,
				AdminHosts: tc.adminHost,
			})
			if !errors.Is(err, ErrDeniedByCovering) {
				t.Fatalf("err = %v, want ErrDeniedByCovering", err)
			}
			if !errors.Is(err, ErrDenied) {
				t.Errorf("ErrDeniedByCovering must satisfy errors.Is(ErrDenied), got %v", err)
			}
			if store.updates != 0 {
				t.Fatalf("a refused approval must write nothing, got %d updates", store.updates)
			}
			target, _ := store.Get(context.Background(), "agents", "target")
			if !IsPending(target) {
				t.Fatal("the target CR must stay pending after a refused approval")
			}
		})
	}
}

// Wildcard overlaps in both directions must be caught when overriding hosts:
// (1) approval widens with *.example.com over an exact denial api.example.com,
// (2) approval widens with *.example.com over a narrower wildcard denial *.sub.example.com,
// (3) approval overrides with *.api.example.com under a broader wildcard denial *.example.com.
func TestApproveRefusesWildcardOverrideOverlappingDenial(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	cases := []struct {
		name      string
		denialPat string
		hosts     []string
		adminHost []string
	}{
		{name: "wildcard host override over exact denial", denialPat: "api.example.com", hosts: []string{"*.example.com"}},
		{name: "wildcard adminHost override over narrower wildcard denial", denialPat: "*.sub.example.com", adminHost: []string{"*.example.com"}},
		{name: "narrower wildcard host override under broader wildcard denial", denialPat: "*.example.com", hosts: []string{"*.api.example.com"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := newFakeStore()
			store.seed(pendingCR("agents", "target", "safe.example.com", "24h", metav1.NewTime(base)))
			store.seed(deniedCR("agents", "denial", tc.denialPat, "24h", metav1.NewTime(base)))
			approver := NewApprover(store, &fakeNotifier{}, nil, WithApproverClock(func() time.Time { return base.Add(time.Hour) }))

			_, err := approver.Approve(context.Background(), ApproveRequest{
				Namespace:  "agents",
				Name:       "target",
				ApprovedBy: "admin-1",
				TTL:        time.Hour,
				Hosts:      tc.hosts,
				AdminHosts: tc.adminHost,
			})
			if !errors.Is(err, ErrDeniedByCovering) {
				t.Fatalf("err = %v, want ErrDeniedByCovering", err)
			}
			if store.updates != 0 {
				t.Fatalf("a refused approval must write nothing, got %d updates", store.updates)
			}
		})
	}
}

// Replacing a target's denied host via --host override with a non-denied host
// succeeds and grants only the non-denied override host.
func TestApproveHostOverrideReplacingDeniedHostSucceeds(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	store.seed(pendingCR("agents", "target", "api.example.com", "24h", metav1.NewTime(base)))
	store.seed(deniedCR("agents", "denial", "api.example.com", "24h", metav1.NewTime(base)))
	approver := NewApprover(store, &fakeNotifier{}, nil, WithApproverClock(func() time.Time { return base.Add(time.Hour) }))

	ref, err := approver.Approve(context.Background(), ApproveRequest{
		Namespace:  "agents",
		Name:       "target",
		ApprovedBy: "admin-1",
		TTL:        time.Hour,
		Hosts:      []string{"other.example.com"},
	})
	if err != nil {
		t.Fatalf("replacing the denied host with an unrelated host must succeed: %v", err)
	}
	if ref != "agents/target" {
		t.Errorf("ref = %q, want agents/target", ref)
	}
	obj, _ := store.Get(context.Background(), "agents", "target")
	aj, _, _ := unstructured.NestedStringSlice(obj.Object, "spec", "hosts", "agentJustifiable")
	if len(aj) != 1 || aj[0] != "other.example.com" {
		t.Errorf("agentJustifiable = %v, want [other.example.com]", aj)
	}
}

// Namespace-wide denial (empty spec.scope.serviceAccount) blocks an approval
// target scoped to a specific serviceAccount in the same namespace.
func TestApproveNamespaceWideDenialBlocksScopedTarget(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	store.seed(pendingCR("agents", "target", "api.example.com", "24h", metav1.NewTime(base)))
	nsWide := deniedCR("agents", "ns-wide-denial", "api.example.com", "24h", metav1.NewTime(base))
	_ = unstructured.SetNestedField(nsWide.Object, "", "spec", "scope", "serviceAccount")
	store.seed(nsWide)
	approver := NewApprover(store, &fakeNotifier{}, nil, WithApproverClock(func() time.Time { return base.Add(time.Hour) }))

	_, err := approver.Approve(context.Background(), ApproveRequest{
		Namespace:  "agents",
		Name:       "target",
		ApprovedBy: "admin-1",
		TTL:        time.Hour,
	})
	if !errors.Is(err, ErrDeniedByCovering) {
		t.Fatalf("err = %v, want ErrDeniedByCovering", err)
	}
	if store.updates != 0 {
		t.Fatalf("a refused approval must write nothing, got %d updates", store.updates)
	}
}

func TestApproveLapsed(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	// Pending CR with a 1h TTL, seeded at base; "now" is well past expiry.
	store.seed(pendingCR("agents", "e1", "pypi.org", "1h", metav1.NewTime(base)))
	approver := NewApprover(store, &fakeNotifier{}, nil, WithApproverClock(func() time.Time { return base.Add(2 * time.Hour) }))

	_, err := approver.Approve(context.Background(), ApproveRequest{
		Namespace: "agents", Name: "e1", ApprovedBy: "admin-1", TTL: time.Hour,
	})
	if !errors.Is(err, ErrLapsed) {
		t.Fatalf("err = %v, want ErrLapsed", err)
	}
}

// (d) An injected notification failure after a successful commit does not
// roll back or error the approval.
func TestApproveNotifyFailureIsFailOpen(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	name := escalationCRName("pypi.org", "agents", "builder")
	store.seed(pendingCR("agents", name, "pypi.org", "24h", metav1.NewTime(base)))
	notifier := &fakeNotifier{fail: errors.New("slack is down")}
	approver := NewApprover(store, notifier, nil, WithApproverClock(func() time.Time { return base.Add(time.Hour) }))

	ref, err := approver.Approve(context.Background(), ApproveRequest{
		Namespace: "agents", Name: name, ApprovedBy: "admin-1", TTL: 2 * time.Hour,
	})
	if err != nil {
		t.Fatalf("notify failure must not fail the approval: %v", err)
	}
	if ref == "" {
		t.Fatal("expected a ref")
	}
	// The commit stands: the CR is approved.
	obj, _ := store.Get(context.Background(), "agents", name)
	if IsPending(obj) {
		t.Fatal("the approved CR must stand despite a notify failure")
	}
}

// (e) A commit failure emits no notification and surfaces an error.
func TestApproveCommitFailureNoNotify(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	name := escalationCRName("pypi.org", "agents", "builder")
	store.seed(pendingCR("agents", name, "pypi.org", "24h", metav1.NewTime(base)))
	store.failUpdate = errors.New("api server unreachable")
	notifier := &fakeNotifier{}
	approver := NewApprover(store, notifier, nil, WithApproverClock(func() time.Time { return base.Add(time.Hour) }))

	_, err := approver.Approve(context.Background(), ApproveRequest{
		Namespace: "agents", Name: name, ApprovedBy: "admin-1", TTL: 2 * time.Hour,
	})
	if err == nil {
		t.Fatal("commit failure must surface an error")
	}
	if len(notifier.approvals) != 0 {
		t.Fatalf("commit failure must emit no notification, got %+v", notifier.approvals)
	}
	// The CR is unchanged (still pending).
	obj, _ := store.Get(context.Background(), "agents", name)
	if !IsPending(obj) {
		t.Fatal("a failed commit must leave the CR pending")
	}
}

// Host override and the agentJustifiable/adminOnly split are honored.
func TestApproveHostSplit(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	store.seed(pendingCR("agents", "e1", "pypi.org", "24h", metav1.NewTime(base)))
	approver := NewApprover(store, &fakeNotifier{}, nil, WithApproverClock(func() time.Time { return base.Add(time.Hour) }))

	_, err := approver.Approve(context.Background(), ApproveRequest{
		Namespace:  "agents",
		Name:       "e1",
		ApprovedBy: "admin-1",
		TTL:        2 * time.Hour,
		Hosts:      []string{"pypi.org", "files.pythonhosted.org"},
		AdminHosts: []string{"*.internal.example.com"},
	})
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	obj, _ := store.Get(context.Background(), "agents", "e1")
	aj, _, _ := unstructured.NestedStringSlice(obj.Object, "spec", "hosts", "agentJustifiable")
	ao, _, _ := unstructured.NestedStringSlice(obj.Object, "spec", "hosts", "adminOnly")
	if len(aj) != 2 || aj[0] != "pypi.org" || aj[1] != "files.pythonhosted.org" {
		t.Errorf("agentJustifiable = %v", aj)
	}
	if len(ao) != 1 || ao[0] != "*.internal.example.com" {
		t.Errorf("adminOnly = %v", ao)
	}
	// Validates through the decision core's constructor.
	if _, err := proctor.NewGrant(proctor.EgressGrant{
		Hosts:     append(aj, ao...),
		ExpiresAt: base.Add(3 * time.Hour),
	}); err != nil {
		t.Fatalf("approved hosts must satisfy proctor.NewGrant: %v", err)
	}
}

func TestApproveRejectsInvalidHost(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	store.seed(pendingCR("agents", "e1", "pypi.org", "24h", metav1.NewTime(base)))
	approver := NewApprover(store, &fakeNotifier{}, nil, WithApproverClock(func() time.Time { return base.Add(time.Hour) }))

	_, err := approver.Approve(context.Background(), ApproveRequest{
		Namespace: "agents", Name: "e1", ApprovedBy: "admin-1", TTL: time.Hour,
		Hosts: []string{"not a host!"},
	})
	if err == nil {
		t.Fatal("an invalid host override must be rejected")
	}
	// The CR is untouched (still pending) — validation happens before commit.
	obj, _ := store.Get(context.Background(), "agents", "e1")
	if !IsPending(obj) {
		t.Fatal("a rejected approval must leave the CR pending")
	}
}

func TestReapExpiredPending(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	// Lapsed pending (1h TTL), still-open pending (24h TTL), and an approved
	// grant with a lapsed TTL (must NOT be reaped — approval is terminal).
	store.seed(pendingCR("agents", "lapsed", "a.example", "1h", metav1.NewTime(base)))
	store.seed(pendingCR("agents", "open", "b.example", "24h", metav1.NewTime(base)))
	store.seed(approvedCR("agents", "approved-lapsed", "c.example", "1h", metav1.NewTime(base), "admin-1"))

	now := base.Add(2 * time.Hour)
	n, err := ReapExpiredPending(context.Background(), store, now, nil)
	if err != nil {
		t.Fatalf("ReapExpiredPending: %v", err)
	}
	if n != 1 {
		t.Fatalf("reaped = %d, want 1 (only the lapsed pending)", n)
	}
	// The lapsed pending CR is gone; the open pending and the approved grant
	// (terminal, never reaped) remain.
	if _, err := store.Get(context.Background(), "agents", "lapsed"); err == nil {
		t.Error("the lapsed pending CR must have been reaped")
	}
	for _, name := range []string{"open", "approved-lapsed"} {
		if _, err := store.Get(context.Background(), "agents", name); err != nil {
			t.Errorf("CR %q must remain, got error %v", name, err)
		}
	}
}
