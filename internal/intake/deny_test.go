package intake

import (
	"context"
	"errors"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// Issue #91: Approver.Deny — the pending-only terminal transition and the
// commit-then-notify trail, mirrored on the Approve discipline.

func TestDenyTransitionsPendingToDenied(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	store.seed(pendingCR("agents", "e1", "pypi.org", "24h", metav1.NewTime(base)))

	notifier := &fakeNotifier{}
	approver := NewApprover(store, notifier, nil)

	ref, err := approver.Deny(context.Background(), DenyRequest{
		Namespace: "agents",
		Name:      "e1",
		DeniedBy:  "admin-1",
		Reason:    "not a business need",
		CallerSA:  "system:serviceaccount:tools:session-hub",
	})
	if err != nil {
		t.Fatalf("Deny: %v", err)
	}
	if ref != "agents/e1" {
		t.Errorf("ref = %q", ref)
	}

	// The commit: a single resourceVersion-guarded update flipping
	// spec.state to denied — and carrying NO approvedBy/approvedAt (the
	// CRD forbids the pair outside state=approved).
	obj, err := store.Get(context.Background(), "agents", "e1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if IsDenied(obj) != true {
		t.Fatal("CR must be in the terminal denied state")
	}
	// (A denied CR still carries no approvedBy — "pending" in the
	// approvedBy sense — but spec.state=denied is terminal; enforcement
	// converts only state=approved CRs, so this can never allow.)
	if store.updates != 1 {
		t.Errorf("denial must commit in a single update, got %d updates", store.updates)
	}
	if lu := store.lastUpdate; lu == nil {
		t.Fatal("denial must issue an update")
	} else {
		luState, _, _ := unstructured.NestedString(lu.Object, "spec", "state")
		if luState != "denied" {
			t.Errorf("update state = %q, want denied", luState)
		}
		if lu.GetResourceVersion() == "" {
			t.Error("the update must carry the observed resourceVersion (RV-guarded commit)")
		}
		if _, found, _ := unstructured.NestedString(lu.Object, "spec", "approvedBy"); found {
			t.Error("denied CR must not carry approvedBy")
		}
	}

	// Audit trail (commit-then-notify): denied_by/reason/caller_sa are
	// recorded in the notification — and ONLY there (the CR schema carries
	// no denial fields; issue #91).
	if len(notifier.denials) != 1 {
		t.Fatalf("expected 1 denial notification, got %+v", notifier.denials)
	}
	ev := notifier.denials[0]
	if ev.Ref != "agents/e1" || ev.DeniedBy != "admin-1" || ev.Reason != "not a business need" ||
		ev.CallerSA != "system:serviceaccount:tools:session-hub" {
		t.Errorf("denial event = %+v", ev)
	}
	if len(notifier.approvals) != 0 {
		t.Errorf("denial must not emit an approval notification: %+v", notifier.approvals)
	}
}

func TestDenyRepeatIsIdempotent(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	store.seed(deniedCR("agents", "e1", "pypi.org", "24h", metav1.NewTime(base)))

	notifier := &fakeNotifier{}
	approver := NewApprover(store, notifier, nil)

	// A repeat Deny on the terminal denied CR is an idempotent success:
	// no commit, no notification (commit-then-notify requires a commit).
	ref, err := approver.Deny(context.Background(), DenyRequest{Namespace: "agents", Name: "e1", DeniedBy: "admin-1"})
	if err != nil {
		t.Fatalf("repeat Deny must be idempotent success, got %v", err)
	}
	if ref != "agents/e1" {
		t.Errorf("ref = %q", ref)
	}
	if store.updates != 0 {
		t.Errorf("repeat Deny must not commit, got %d updates", store.updates)
	}
	if len(notifier.denials) != 0 {
		t.Errorf("repeat Deny must not notify, got %+v", notifier.denials)
	}
}

func TestDenyApprovedIsRefused(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	store.seed(approvedCR("agents", "e1", "pypi.org", "24h", metav1.NewTime(base), "admin-0"))

	notifier := &fakeNotifier{}
	approver := NewApprover(store, notifier, nil)

	// Approvals are terminal in the other direction: a denial cannot
	// rewrite an approved grant (the CRD forbids approved -> denied).
	_, err := approver.Deny(context.Background(), DenyRequest{Namespace: "agents", Name: "e1", DeniedBy: "admin-1"})
	if !errors.Is(err, ErrAlreadyApproved) {
		t.Fatalf("Deny on approved CR = %v, want ErrAlreadyApproved", err)
	}
	if store.updates != 0 || len(notifier.denials) != 0 {
		t.Errorf("refused denial must not commit or notify (updates=%d denials=%d)", store.updates, len(notifier.denials))
	}
}

func TestDenyRequiresDeniedBy(t *testing.T) {
	store := newFakeStore()
	approver := NewApprover(store, &fakeNotifier{}, nil)
	_, err := approver.Deny(context.Background(), DenyRequest{Namespace: "agents", Name: "e1"})
	if !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("Deny without DeniedBy = %v, want ErrInvalidRequest", err)
	}
}

func TestDenyNonEscalationRefused(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	obj := pendingCR("agents", "e1", "pypi.org", "24h", metav1.NewTime(base))
	obj.SetLabels(nil) // not labeled as an escalation
	store.seed(obj)

	approver := NewApprover(store, &fakeNotifier{}, nil)
	if _, err := approver.Deny(context.Background(), DenyRequest{Namespace: "agents", Name: "e1", DeniedBy: "admin-1"}); !errors.Is(err, ErrNotPending) {
		t.Fatalf("Deny on unlabelled CR = %v, want ErrNotPending", err)
	}
}

func TestDenyCommitFailureEmitsNoNotification(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	store.seed(pendingCR("agents", "e1", "pypi.org", "24h", metav1.NewTime(base)))
	store.failUpdate = errors.New("apiserver is down")

	notifier := &fakeNotifier{}
	approver := NewApprover(store, notifier, nil)
	if _, err := approver.Deny(context.Background(), DenyRequest{Namespace: "agents", Name: "e1", DeniedBy: "admin-1"}); err == nil {
		t.Fatal("commit failure must surface as an error")
	}
	if len(notifier.denials) != 0 {
		t.Error("commit failure must emit NO notification (commit-then-notify)")
	}
}

func TestDenyNotificationFailureIsFailOpen(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	store.seed(pendingCR("agents", "e1", "pypi.org", "24h", metav1.NewTime(base)))

	notifier := &fakeNotifier{fail: errors.New("slack is down")}
	approver := NewApprover(store, notifier, nil)
	ref, err := approver.Deny(context.Background(), DenyRequest{Namespace: "agents", Name: "e1", DeniedBy: "admin-1"})
	if err != nil {
		t.Fatalf("notification failure must not fail the denial: %v", err)
	}
	if ref != "agents/e1" {
		t.Errorf("ref = %q", ref)
	}
	obj, _ := store.Get(context.Background(), "agents", "e1")
	if !IsDenied(obj) {
		t.Error("the denial commit stands regardless of notification failure")
	}
}

// Issue #91 chain-of-custody: the Approve RPC path records the
// TokenReview-verified caller_sa alongside approved_by in the audit event.
func TestApproveAuditRecordsCallerSA(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	store.seed(pendingCR("agents", "e1", "pypi.org", "24h", metav1.NewTime(base)))

	notifier := &fakeNotifier{}
	approver := NewApprover(store, notifier, nil, WithApproverClock(func() time.Time { return base.Add(time.Hour) }))
	if _, err := approver.Approve(context.Background(), ApproveRequest{
		Namespace:  "agents",
		Name:       "e1",
		ApprovedBy: "admin-1",
		TTL:        time.Hour,
		CallerSA:   "system:serviceaccount:tools:session-hub",
	}); err != nil {
		t.Fatalf("Approve: %v", err)
	}
	if len(notifier.approvals) != 1 || notifier.approvals[0].CallerSA != "system:serviceaccount:tools:session-hub" {
		t.Fatalf("approval audit event = %+v", notifier.approvals)
	}
}
