package intake

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/wrossmorrow/agentrunner-envoyegress/gen/egress/v1"
)

// fakeNotifier records notified events and can be made to fail, which is how
// the commit-then-notify ordering and fail-open notification are exercised.
type fakeNotifier struct {
	escalations []EscalationEvent
	approvals   []ApprovalEvent
	denials     []DenyEvent
	fail        error
}

func (f *fakeNotifier) NotifyEscalation(_ context.Context, ev EscalationEvent) error {
	if f.fail != nil {
		return f.fail
	}
	f.escalations = append(f.escalations, ev)
	return nil
}

func (f *fakeNotifier) NotifyApproval(_ context.Context, ev ApprovalEvent) error {
	if f.fail != nil {
		return f.fail
	}
	f.approvals = append(f.approvals, ev)
	return nil
}

func (f *fakeNotifier) NotifyDenial(_ context.Context, ev DenyEvent) error {
	if f.fail != nil {
		return f.fail
	}
	f.denials = append(f.denials, ev)
	return nil
}

func resolveReq(host, ns, sa string) *egressv1.ResolveRequest {
	return &egressv1.ResolveRequest{
		Host:           host,
		Namespace:      ns,
		ServiceAccount: sa,
		Reason:         "EGRESS_GRANT_REQUIRED",
	}
}

// (a) Resolve commits a pending CR and returns deny + guidance + reference.
func TestResolveCommitsPendingAndDenies(t *testing.T) {
	store := newFakeStore()
	notifier := &fakeNotifier{}
	srv := NewServer(store, notifier, nil, WithApprovalWait(0))

	resp, err := srv.Resolve(context.Background(), resolveReq("pypi.org", "agents", "builder"))
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if resp.GetAllowed() {
		t.Fatal("initial answer policy must always deny")
	}
	if resp.GetReason() != "EGRESS_GRANT_REQUIRED" {
		t.Errorf("reason = %q", resp.GetReason())
	}
	if resp.GetEscalationRef() == "" {
		t.Fatalf("expected a recorded escalation reference, got resp %+v", resp)
	}
	if !strings.Contains(resp.GetGuidance(), resp.GetEscalationRef()) {
		t.Errorf("guidance %q must carry the reference %q", resp.GetGuidance(), resp.GetEscalationRef())
	}

	// A pending CR was committed.
	if store.count() != 1 {
		t.Fatalf("expected exactly 1 committed CR, got %d", store.count())
	}
	if notifier.escalations == nil || len(notifier.escalations) != 1 {
		t.Fatalf("expected 1 escalation notification, got %+v", notifier.escalations)
	}
	ev := notifier.escalations[0]
	if ev.Outcome != OutcomeCommitted {
		t.Errorf("outcome = %q, want committed", ev.Outcome)
	}
	if ev.Host != "pypi.org" || ev.Namespace != "agents" || ev.ServiceAccount != "builder" {
		t.Errorf("event tuple = %+v", ev)
	}

	// The committed CR is pending (no approvedBy) and labeled.
	objs, _ := store.List(context.Background(), "", EscalationLabel)
	if len(objs) != 1 {
		t.Fatalf("committed CR must carry the escalation label, got %d", len(objs))
	}
	if !IsPending(objs[0]) {
		t.Error("committed escalation must be pending (no approvedBy)")
	}
}

// (a, fail-closed) Even when the CR write fails, Resolve still answers deny.
func TestResolveFailsClosedOnCommitError(t *testing.T) {
	store := newFakeStore()
	store.failCreate = errors.New("api server unreachable")
	notifier := &fakeNotifier{}
	srv := NewServer(store, notifier, nil, WithApprovalWait(0))

	resp, err := srv.Resolve(context.Background(), resolveReq("pypi.org", "agents", "builder"))
	if err != nil {
		t.Fatalf("Resolve must not return a gRPC error on a commit failure: %v", err)
	}
	if resp.GetAllowed() {
		t.Fatal("commit failure must still deny (fail closed)")
	}
	if strings.Contains(resp.GetGuidance(), "escalation recorded as") {
		t.Errorf("commit failure must not claim a recorded reference, got %q", resp.GetGuidance())
	}
	// (e) A commit failure emits no notification.
	if len(notifier.escalations) != 0 {
		t.Fatalf("commit failure must emit no notification, got %+v", notifier.escalations)
	}
}

// Invalid requests deny without committing a CR.
func TestResolveRejectsUnattributable(t *testing.T) {
	store := newFakeStore()
	notifier := &fakeNotifier{}
	srv := NewServer(store, notifier, nil, WithApprovalWait(0))

	for _, req := range []*egressv1.ResolveRequest{
		{Host: "", Namespace: "agents", ServiceAccount: "builder"},            // no host
		{Host: "pypi.org", Namespace: "", ServiceAccount: "builder"},          // no namespace
		{Host: "pypi.org", Namespace: "agents", ServiceAccount: ""},           // no sa
		{Host: "not a host!", Namespace: "agents", ServiceAccount: "builder"}, // invalid host
	} {
		resp, err := srv.Resolve(context.Background(), req)
		if err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		if resp.GetAllowed() {
			t.Fatalf("invalid request %+v must deny", req)
		}
	}
	if store.count() != 0 {
		t.Fatalf("invalid requests must not commit CRs, got %d", store.count())
	}
	if len(notifier.escalations) != 0 {
		t.Fatalf("invalid requests must not notify, got %+v", notifier.escalations)
	}
}

// (f) Duplicate Resolve for the same {host, ns, sa} does not fan out CRs.
func TestResolveDeduplicates(t *testing.T) {
	store := newFakeStore()
	notifier := &fakeNotifier{}
	srv := NewServer(store, notifier, nil, WithApprovalWait(0))

	for i := 0; i < 5; i++ {
		if _, err := srv.Resolve(context.Background(), resolveReq("pypi.org", "agents", "builder")); err != nil {
			t.Fatalf("Resolve #%d: %v", i, err)
		}
	}
	if store.count() != 1 {
		t.Fatalf("duplicate Resolve must reuse one CR, got %d CRs", store.count())
	}
	// First is committed, the rest are reuses.
	commits, reuses := 0, 0
	for _, ev := range notifier.escalations {
		switch ev.Outcome {
		case OutcomeCommitted:
			commits++
		case OutcomeReused:
			reuses++
		}
	}
	if commits != 1 || reuses != 4 {
		t.Fatalf("outcomes = committed:%d reused:%d, want 1/4", commits, reuses)
	}
}

// Different tuples get different CRs (dedup is per {host, ns, sa}).
func TestResolveDistinctTuples(t *testing.T) {
	store := newFakeStore()
	srv := NewServer(store, &fakeNotifier{}, nil, WithApprovalWait(0))
	if _, err := srv.Resolve(context.Background(), resolveReq("pypi.org", "agents", "builder")); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Resolve(context.Background(), resolveReq("pypi.org", "agents", "other")); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Resolve(context.Background(), resolveReq("example.com", "agents", "builder")); err != nil {
		t.Fatal(err)
	}
	if store.count() != 3 {
		t.Fatalf("distinct tuples must get distinct CRs, got %d", store.count())
	}
}

// (issue #48) A terminal denied CR for the same tuple is never
// delete-and-recreated: repeated Resolves keep denying while referencing
// the denied CR — no delete, no fresh commit, no notification — even long
// after the CR's TTL window (a denial is a decision, not a lapse).
func TestResolveDeniedDoesNotRecommit(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	name := escalationCRName("pypi.org", "agents", "builder")
	denied := deniedCR("agents", name, "pypi.org", "1h", metav1.NewTime(base))
	store.seed(denied)

	// Clock well past the denial's TTL: a lapsed *pending* CR would be
	// reaped and re-committed here, but a denial must stand forever.
	clock := base.Add(48 * time.Hour)
	notifier := &fakeNotifier{}
	srv := NewServer(store, notifier, nil, WithClock(func() time.Time { return clock }), WithApprovalWait(0))

	for i := 0; i < 3; i++ {
		resp, err := srv.Resolve(context.Background(), resolveReq("pypi.org", "agents", "builder"))
		if err != nil {
			t.Fatalf("Resolve #%d: %v", i, err)
		}
		if resp.GetAllowed() {
			t.Fatalf("Resolve #%d: denied tuple must still deny", i)
		}
		if resp.GetEscalationRef() != Ref(denied) {
			t.Errorf("Resolve #%d: ref = %q, want the denied CR %q", i, resp.GetEscalationRef(), Ref(denied))
		}
		if !strings.HasPrefix(resp.GetGuidance(), "escalation "+Ref(denied)+" was denied") {
			t.Errorf("Resolve #%d: guidance = %q, want the denial guidance", i, resp.GetGuidance())
		}
	}

	if store.count() != 1 || store.creates != 0 || store.deletes != 0 {
		t.Fatalf("denied tuple must never be re-committed or deleted: count=%d creates=%d deletes=%d",
			store.count(), store.creates, store.deletes)
	}
	objs, _ := store.List(context.Background(), "", EscalationLabel)
	if len(objs) != 1 || !IsDenied(objs[0]) {
		t.Fatalf("the denied CR must stand untouched, got %+v", objs)
	}
	if len(notifier.escalations) != 0 {
		t.Fatalf("a denied hit commits nothing and must notify nothing, got %+v", notifier.escalations)
	}
}

// Race window on the reap path: an operator's pending->denied transition
// lands between commitEscalation's read and its guarded reap delete. The RV
// precondition fails (conflict); the stale-state fallback must re-check the
// CR and report a denied hit — not a reused/recorded escalation.
func TestResolveConcurrentDenialDuringReapReportsDenied(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	name := escalationCRName("pypi.org", "agents", "builder")
	store.seed(pendingCR("agents", name, "pypi.org", "1h", metav1.NewTime(base)))

	// Simulate the race: the denial commits after the read but before the
	// guarded delete executes.
	store.beforeDeleteIfUnchanged = func(namespace, crName string) {
		obj, err := store.Get(context.Background(), namespace, crName)
		if err != nil {
			t.Fatalf("concurrent denial: %v", err)
		}
		if err := unstructured.SetNestedField(obj.Object, "denied", "spec", "state"); err != nil {
			t.Fatalf("concurrent denial: %v", err)
		}
		if _, err := store.Update(context.Background(), obj); err != nil {
			t.Fatalf("concurrent denial: %v", err)
		}
	}

	clock := base.Add(48 * time.Hour) // the 1h window lapsed: the reap path runs
	notifier := &fakeNotifier{}
	srv := NewServer(store, notifier, nil, WithClock(func() time.Time { return clock }), WithApprovalWait(0))
	resp, err := srv.Resolve(context.Background(), resolveReq("pypi.org", "agents", "builder"))
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if resp.GetAllowed() {
		t.Fatal("must deny")
	}
	if resp.GetEscalationRef() != "agents/"+name {
		t.Errorf("ref = %q, want the denied CR", resp.GetEscalationRef())
	}
	if !strings.HasPrefix(resp.GetGuidance(), "escalation agents/"+name+" was denied") {
		t.Errorf("guidance = %q, want the denial guidance (not 'recorded; retry')", resp.GetGuidance())
	}
	if store.deletes != 0 || store.creates != 0 {
		t.Fatalf("a concurrent denial must not be reaped or re-committed: creates=%d deletes=%d", store.creates, store.deletes)
	}
	if len(notifier.escalations) != 0 {
		t.Fatalf("a denied hit commits nothing and must notify nothing, got %+v", notifier.escalations)
	}
}

// denyOnCreateStore injects a denied CR right before the first Create: the
// caller's initial read saw no CR, but by commit time an operator (or a
// pre-created record) has denied the tuple, so the Create loses the race
// with the denied CR as the winner.
type denyOnCreateStore struct {
	*fakeStore
	denied *unstructured.Unstructured
	once   sync.Once
}

func (d *denyOnCreateStore) Create(ctx context.Context, obj *unstructured.Unstructured) (*unstructured.Unstructured, error) {
	d.once.Do(func() { d.seed(d.denied) })
	return d.fakeStore.Create(ctx, obj)
}

// Race window on the create path: the winning CR of the create race is a
// terminal denied CR (e.g. the operator pre-created the tuple's denial
// while this Resolve was in flight). The alreadyExists fallback must
// report a denied hit, not a reused/recorded escalation.
func TestResolveCreateRaceWithDeniedWinnerReportsDenied(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	name := escalationCRName("pypi.org", "agents", "builder")
	inner := newFakeStore()
	store := &denyOnCreateStore{fakeStore: inner, denied: deniedCR("agents", name, "pypi.org", "1h", metav1.NewTime(base))}

	notifier := &fakeNotifier{}
	srv := NewServer(store, notifier, nil, WithApprovalWait(0))
	resp, err := srv.Resolve(context.Background(), resolveReq("pypi.org", "agents", "builder"))
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if resp.GetAllowed() {
		t.Fatal("must deny")
	}
	if resp.GetEscalationRef() != "agents/"+name {
		t.Errorf("ref = %q, want the denied CR", resp.GetEscalationRef())
	}
	if !strings.HasPrefix(resp.GetGuidance(), "escalation agents/"+name+" was denied") {
		t.Errorf("guidance = %q, want the denial guidance (not 'recorded; retry')", resp.GetGuidance())
	}
	if inner.count() != 1 {
		t.Fatalf("the denied winner must stand, got %d CRs", inner.count())
	}
	if len(notifier.escalations) != 0 {
		t.Fatalf("a denied hit commits nothing and must notify nothing, got %+v", notifier.escalations)
	}
}

// Cross-door denial (issue #48): a terminal denial recorded under a
// DIFFERENT intake door's name — here an /egress-request comment-path
// denial (egress-req-*, the same {host, ns, sa} input under a different
// prefix) — also blocks Resolve: no fresh egress-esc- CR is committed and
// nothing is notified. Denial is terminal per-tuple, not per-name.
func TestResolveCrossDoorDenialBlocksEscalation(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	denied := deniedCR("agents", requestCRName("api.example.com", "agents", "builder"), "api.example.com", "1h", metav1.NewTime(base))
	denied.SetLabels(map[string]string{RequestLabel: "true"})
	store.seed(denied)

	notifier := &fakeNotifier{}
	srv := NewServer(store, notifier, nil, WithApprovalWait(0))
	resp, err := srv.Resolve(context.Background(), resolveReq("api.example.com", "agents", "builder"))
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if resp.GetAllowed() {
		t.Fatal("must deny")
	}
	if resp.GetEscalationRef() != Ref(denied) {
		t.Errorf("ref = %q, want the denied comment-path CR %q", resp.GetEscalationRef(), Ref(denied))
	}
	if !strings.HasPrefix(resp.GetGuidance(), "escalation "+Ref(denied)+" was denied") {
		t.Errorf("guidance = %q, want the denial guidance", resp.GetGuidance())
	}
	if store.count() != 1 || store.creates != 0 {
		t.Fatalf("no fresh escalation CR may be committed: count=%d creates=%d", store.count(), store.creates)
	}
	if len(notifier.escalations) != 0 {
		t.Fatalf("a denied hit commits nothing and must notify nothing, got %+v", notifier.escalations)
	}
}

// A wildcard denial covers subdomains symmetrically: a denial for
// "*.example.com" also blocks a Resolve for api.example.com (the scan
// reuses coversRequest, the comment path's host matcher).
func TestResolveWildcardDenialCoversSubdomain(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	denied := deniedCR("agents", requestCRName("*.example.com", "agents", "builder"), "*.example.com", "1h", metav1.NewTime(base))
	denied.SetLabels(map[string]string{RequestLabel: "true"})
	store.seed(denied)

	notifier := &fakeNotifier{}
	srv := NewServer(store, notifier, nil, WithApprovalWait(0))
	resp, err := srv.Resolve(context.Background(), resolveReq("api.example.com", "agents", "builder"))
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if resp.GetAllowed() {
		t.Fatal("must deny")
	}
	if resp.GetEscalationRef() != Ref(denied) {
		t.Errorf("ref = %q, want the wildcard-denied CR %q", resp.GetEscalationRef(), Ref(denied))
	}
	if store.count() != 1 || store.creates != 0 {
		t.Fatalf("no fresh escalation CR may be committed: count=%d creates=%d", store.count(), store.creates)
	}
	if len(notifier.escalations) != 0 {
		t.Fatalf("a denied hit commits nothing and must notify nothing, got %+v", notifier.escalations)
	}
}

// Denial is the only cross-door blocker: a NON-denied covering record
// (a lapsed pending comment-path CR for the same tuple) must not stop a
// fresh escalation commit — only IsDenied blocks.
func TestResolveNonDeniedCoveringRecordDoesNotBlock(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	// A lapsed pending comment-path CR for the same tuple: covering, but
	// not a denial, so escalation must still be able to open.
	stale := pendingCR("agents", requestCRName("pypi.org", "agents", "builder"), "pypi.org", "1h", metav1.NewTime(base))
	stale.SetLabels(map[string]string{RequestLabel: "true"})
	store.seed(stale)

	clock := base.Add(48 * time.Hour) // well past the stale CR's TTL
	notifier := &fakeNotifier{}
	srv := NewServer(store, notifier, nil, WithClock(func() time.Time { return clock }), WithApprovalWait(0))
	resp, err := srv.Resolve(context.Background(), resolveReq("pypi.org", "agents", "builder"))
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if resp.GetAllowed() {
		t.Fatal("initial answer policy must still deny")
	}
	wantRef := "agents/" + escalationCRName("pypi.org", "agents", "builder")
	if resp.GetEscalationRef() != wantRef {
		t.Errorf("ref = %q, want the fresh escalation CR %q", resp.GetEscalationRef(), wantRef)
	}
	if store.count() != 2 || store.creates != 1 {
		t.Fatalf("a non-denied covering record must not block: count=%d creates=%d", store.count(), store.creates)
	}
	if len(notifier.escalations) != 1 || notifier.escalations[0].Outcome != OutcomeCommitted {
		t.Fatalf("want one committed notification, got %+v", notifier.escalations)
	}
}

// The reaper spares terminal denied CRs: their TTL windows may pass, but a
// denial is a deliberate record, not garbage (reaping it would let a denied
// tuple silently re-open, issue #48).
func TestReapSkipsDeniedCR(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	store.seed(deniedCR("agents", escalationCRName("pypi.org", "agents", "builder"), "pypi.org", "1h", metav1.NewTime(base)))
	// A genuinely lapsed pending CR in the same run: exactly that one is reaped.
	store.seed(pendingCR("agents", escalationCRName("example.com", "agents", "builder"), "example.com", "1h", metav1.NewTime(base)))

	n, err := ReapExpiredPending(context.Background(), store, base.Add(48*time.Hour), nil)
	if err != nil {
		t.Fatalf("ReapExpiredPending: %v", err)
	}
	if n != 1 {
		t.Errorf("reaped = %d, want 1 (only the lapsed pending CR)", n)
	}
	if store.count() != 1 {
		t.Fatalf("the denied CR must survive the reaper, got %d CRs", store.count())
	}
	obj, err := store.Get(context.Background(), "agents", escalationCRName("pypi.org", "agents", "builder"))
	if err != nil {
		t.Fatalf("the denied CR must stand: %v", err)
	}
	if !IsDenied(obj) {
		t.Fatal("the surviving CR must still be denied")
	}
}

// (b) A lapsed pending escalation is reaped and replaced on the next Resolve.
func TestResolveReapsLapsedPending(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	// Seed a pending CR whose TTL (1h) lapsed long before "now".
	lapsed := pendingCR("agents", escalationCRName("pypi.org", "agents", "builder"), "pypi.org", "1h", metav1.NewTime(base))
	store.seed(lapsed)

	clock := base.Add(48 * time.Hour)
	srv := NewServer(store, &fakeNotifier{}, nil, WithClock(func() time.Time { return clock }), WithApprovalWait(0))

	resp, err := srv.Resolve(context.Background(), resolveReq("pypi.org", "agents", "builder"))
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if resp.GetAllowed() {
		t.Fatal("must deny")
	}
	// Still exactly one CR: the lapsed one was reaped and a fresh one committed.
	if store.count() != 1 {
		t.Fatalf("expected the lapsed CR to be replaced (count 1), got %d", store.count())
	}
	objs, _ := store.List(context.Background(), "", EscalationLabel)
	if len(objs) != 1 || !IsPending(objs[0]) {
		t.Fatalf("expected a single fresh pending CR, got %+v", objs)
	}
}

// An already-approved, non-expired CR for the same tuple is reused (still
// denies), never re-created or un-approved.
func TestResolveReusesApproved(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	store.seed(approvedCR("agents", escalationCRName("pypi.org", "agents", "builder"), "pypi.org", "168h", metav1.NewTime(base), "admin-1"))

	// Pin the clock inside the grant's TTL so the approved CR is not lapsed.
	srv := NewServer(store, &fakeNotifier{}, nil, WithClock(func() time.Time { return base.Add(time.Hour) }), WithApprovalWait(0))
	resp, err := srv.Resolve(context.Background(), resolveReq("pypi.org", "agents", "builder"))
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if resp.GetAllowed() {
		t.Fatal("initial answer policy denies even when an approved CR exists")
	}
	if store.count() != 1 {
		t.Fatalf("approved CR must be reused, not duplicated (count %d)", store.count())
	}
	objs, _ := store.List(context.Background(), "", EscalationLabel)
	if IsPending(objs[0]) {
		t.Fatal("reusing an approved CR must not flip it back to pending")
	}
}

// An approved CR whose grant has lapsed must not wedge re-escalation: Resolve
// deletes it and commits a fresh pending escalation for the same tuple, so
// the escalation path re-opens instead of silently absorbing every retry.
func TestResolveReopensEscalationAfterApprovedGrantExpiry(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	store.seed(approvedCR("agents", escalationCRName("pypi.org", "agents", "builder"), "pypi.org", "1h", metav1.NewTime(base), "admin-1"))

	clock := base.Add(48 * time.Hour) // the 1h grant lapsed long ago
	notifier := &fakeNotifier{}
	srv := NewServer(store, notifier, nil, WithClock(func() time.Time { return clock }), WithApprovalWait(0))
	resp, err := srv.Resolve(context.Background(), resolveReq("pypi.org", "agents", "builder"))
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if resp.GetAllowed() {
		t.Fatal("must deny")
	}
	if store.count() != 1 {
		t.Fatalf("the lapsed approved CR must be replaced by a fresh escalation (count %d)", store.count())
	}
	objs, _ := store.List(context.Background(), "", EscalationLabel)
	if len(objs) != 1 || !IsPending(objs[0]) {
		t.Fatalf("expected a single fresh pending CR after grant expiry, got %+v", objs)
	}
	if len(notifier.escalations) != 1 || notifier.escalations[0].Outcome != OutcomeCommitted {
		t.Fatalf("expected a committed outcome for the successor escalation, got %+v", notifier.escalations)
	}
	if resp.GetEscalationRef() != Ref(objs[0]) {
		t.Errorf("reference %q must point at the fresh CR %q", resp.GetEscalationRef(), Ref(objs[0]))
	}
}

// A concurrent mutation of the lapsed approved CR (e.g. a re-approval that
// refreshes its TTL between the read and the delete) must not be destroyed:
// the guarded delete carries a resourceVersion precondition and Resolve
// falls back to reusing the changed CR.
func TestResolveLapsedApprovedDoesNotDestroyConcurrentChange(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	store.seed(approvedCR("agents", escalationCRName("pypi.org", "agents", "builder"), "pypi.org", "1h", metav1.NewTime(base), "admin-1"))

	store.beforeDeleteIfUnchanged = func(namespace, crName string) {
		obj, err := store.Get(context.Background(), namespace, crName)
		if err != nil {
			t.Fatalf("concurrent re-approval: %v", err)
		}
		if err := unstructured.SetNestedField(obj.Object, "168h", "spec", "ttl"); err != nil {
			t.Fatalf("concurrent re-approval: %v", err)
		}
		if _, err := store.Update(context.Background(), obj); err != nil {
			t.Fatalf("concurrent re-approval: %v", err)
		}
	}

	clock := base.Add(48 * time.Hour)
	srv := NewServer(store, &fakeNotifier{}, nil, WithClock(func() time.Time { return clock }), WithApprovalWait(0))
	resp, err := srv.Resolve(context.Background(), resolveReq("pypi.org", "agents", "builder"))
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if resp.GetAllowed() {
		t.Fatal("initial answer policy must always deny")
	}
	if store.count() != 1 {
		t.Fatalf("the concurrently changed CR must survive the guarded delete, got %d CRs", store.count())
	}
	objs, _ := store.List(context.Background(), "", EscalationLabel)
	if len(objs) != 1 || objs[0].GetResourceVersion() == "" {
		t.Fatalf("the concurrently changed CR must stand, got %+v", objs)
	}
}

// (d) A notification failure after a successful commit does not roll back or
// error the escalation: the CR stands and the answer is unchanged.
func TestResolveNotifyFailureIsFailOpen(t *testing.T) {
	store := newFakeStore()
	notifier := &fakeNotifier{fail: errors.New("slack is down")}
	srv := NewServer(store, notifier, nil, WithApprovalWait(0))

	resp, err := srv.Resolve(context.Background(), resolveReq("pypi.org", "agents", "builder"))
	if err != nil {
		t.Fatalf("notify failure must not error the RPC: %v", err)
	}
	if resp.GetAllowed() {
		t.Fatal("must deny")
	}
	if store.count() != 1 {
		t.Fatalf("the committed CR must stand despite a notify failure, got %d", store.count())
	}
}

// Oversized caller-controlled fields are clamped to the CRD's maxLength
// limits (spec.reason 1024, spec.requestedBy 253) so the Create cannot be
// rejected and the escalation record is never silently lost.
func TestResolveClampsCallerControlledFields(t *testing.T) {
	store := newFakeStore()
	srv := NewServer(store, &fakeNotifier{}, nil, WithApprovalWait(0))

	longReason := strings.Repeat("é", 2000) // runes, not bytes
	longSA := strings.Repeat("s", 300)      // over 253 with ns/
	req := resolveReq("pypi.org", "agents", longSA)
	req.Reason = longReason
	resp, err := srv.Resolve(context.Background(), req)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if resp.GetEscalationRef() == "" {
		t.Fatalf("expected a recorded escalation reference, got %+v", resp)
	}

	objs, _ := store.List(context.Background(), "", EscalationLabel)
	if len(objs) != 1 {
		t.Fatalf("expected exactly 1 committed CR, got %d", len(objs))
	}
	reason, _, _ := unstructured.NestedString(objs[0].Object, "spec", "reason")
	requestedBy, _, _ := unstructured.NestedString(objs[0].Object, "spec", "requestedBy")
	if got := len([]rune(reason)); got > maxReasonLen {
		t.Errorf("reason = %d runes, want <= %d", got, maxReasonLen)
	}
	if !strings.HasPrefix(reason, "cannot decide: ") || !strings.Contains(reason, "é") {
		t.Errorf("reason = %q, want the clamped 'cannot decide: …' form", reason)
	}
	if got := len([]rune(requestedBy)); got > maxRequestedByLen {
		t.Errorf("requestedBy = %d runes, want <= %d", got, maxRequestedByLen)
	}
	if !strings.HasPrefix(requestedBy, "agents/") {
		t.Errorf("requestedBy = %q, want the clamped ns/sa form", requestedBy)
	}
}

// A concurrent approval that lands between the reaper's list read and its
// delete must not be destroyed: the delete carries a resourceVersion
// precondition, so the reaper skips the changed CR (fail closed for the
// operator-approved grant and its audit record).
func TestReapSkipsConcurrentlyApprovedCR(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	store.seed(pendingCR("agents", escalationCRName("pypi.org", "agents", "builder"), "pypi.org", "1h", metav1.NewTime(base)))

	// Simulate the race: an approval commits after the reaper's read but
	// before its Delete executes.
	store.beforeDeleteIfUnchanged = func(namespace, name string) {
		obj, err := store.Get(context.Background(), namespace, name)
		if err != nil {
			t.Fatalf("concurrent approval: %v", err)
		}
		if err := unstructured.SetNestedField(obj.Object, "admin-1", "spec", "approvedBy"); err != nil {
			t.Fatalf("concurrent approval: %v", err)
		}
		if _, err := store.Update(context.Background(), obj); err != nil {
			t.Fatalf("concurrent approval: %v", err)
		}
	}

	n, err := ReapExpiredPending(context.Background(), store, base.Add(48*time.Hour), nil)
	if err != nil {
		t.Fatalf("ReapExpiredPending: %v", err)
	}
	if n != 0 {
		t.Errorf("a concurrently approved CR must not be reaped, got n=%d", n)
	}
	if store.count() != 1 {
		t.Fatalf("the concurrently approved CR must survive the reaper, got %d CRs", store.count())
	}
	objs, _ := store.List(context.Background(), "", EscalationLabel)
	if len(objs) != 1 || IsPending(objs[0]) {
		t.Fatalf("the approval must stand (no longer pending), got %+v", objs)
	}
}

// Same precondition guarantee on the intake path: a lapsed pending CR that
// gets approved concurrently (between commitEscalation's read and its reap
// delete) must not be destroyed — Resolve reuses the approved CR and still
// denies.
func TestResolveLapsedReapDoesNotDestroyConcurrentApproval(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	name := escalationCRName("pypi.org", "agents", "builder")
	store.seed(pendingCR("agents", name, "pypi.org", "1h", metav1.NewTime(base)))

	store.beforeDeleteIfUnchanged = func(namespace, crName string) {
		obj, err := store.Get(context.Background(), namespace, crName)
		if err != nil {
			t.Fatalf("concurrent approval: %v", err)
		}
		if err := unstructured.SetNestedField(obj.Object, "admin-1", "spec", "approvedBy"); err != nil {
			t.Fatalf("concurrent approval: %v", err)
		}
		if _, err := store.Update(context.Background(), obj); err != nil {
			t.Fatalf("concurrent approval: %v", err)
		}
	}

	clock := base.Add(48 * time.Hour)
	notifier := &fakeNotifier{}
	srv := NewServer(store, notifier, nil, WithClock(func() time.Time { return clock }), WithApprovalWait(0))
	resp, err := srv.Resolve(context.Background(), resolveReq("pypi.org", "agents", "builder"))
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if resp.GetAllowed() {
		t.Fatal("initial answer policy must always deny")
	}
	if store.count() != 1 {
		t.Fatalf("the concurrently approved CR must survive the reap, got %d CRs", store.count())
	}
	objs, _ := store.List(context.Background(), "", EscalationLabel)
	if len(objs) != 1 || IsPending(objs[0]) {
		t.Fatalf("the approval must stand (no longer pending), got %+v", objs)
	}
}

// WithPendingTTL stamps the configured TTL and rejects out-of-range values.
func TestPendingTTLOption(t *testing.T) {
	store := newFakeStore()
	srv := NewServer(store, &fakeNotifier{}, nil, WithPendingTTL(6*time.Hour), WithApprovalWait(0))
	if srv.pendingTT != 6*time.Hour {
		t.Fatalf("pendingTT = %v, want 6h", srv.pendingTT)
	}
	// Out-of-range falls back to the default.
	srv2 := NewServer(store, &fakeNotifier{}, nil, WithPendingTTL(0), WithApprovalWait(0))
	if srv2.pendingTT != DefaultPendingTTL {
		t.Errorf("pendingTT = %v, want default", srv2.pendingTT)
	}
	srv3 := NewServer(store, &fakeNotifier{}, nil, WithPendingTTL(200*time.Hour), WithApprovalWait(0))
	if srv3.pendingTT != DefaultPendingTTL {
		t.Errorf("pendingTT = %v, want default (over cap)", srv3.pendingTT)
	}
}

// gatingStore blocks the first Get until release is closed, ignoring ctx
// cancellation. That is how the in-flight commit bound (issue #35) is
// exercised: a call that reaches the store without holding a resolveSem slot
// cannot be rescued by ctx cancellation, so it would hang past the test
// deadline if the semaphore were missing or misplaced.
type gatingStore struct {
	Store
	entered chan struct{}
	once    sync.Once
	release chan struct{}
}

func (g *gatingStore) Get(ctx context.Context, namespace, name string) (*unstructured.Unstructured, error) {
	g.once.Do(func() { close(g.entered) })
	select {
	case <-g.release:
	case <-ctx.Done():
		// Ignore cancellation on purpose: only the resolveSem ctx path may
		// abandon a queued call before it reaches the store (see comment).
		<-g.release
	}
	return g.Store.Get(ctx, namespace, name)
}

// Issue #35: Resolve handling is bounded by an in-flight cap around
// commitEscalation. Over-cap calls queue on the semaphore; a cancelled
// (disconnected) caller is denied without a recorded escalation, and the
// slot is reused once a commit completes.
func TestResolveBoundedInFlightCommits(t *testing.T) {
	gs := &gatingStore{Store: newFakeStore(), entered: make(chan struct{}), release: make(chan struct{})}
	srv := NewServer(gs, &fakeNotifier{}, nil, WithMaxConcurrentResolves(1), WithApprovalWait(0))

	// First Resolve holds the only slot (blocked inside the gated store).
	type result struct {
		resp *egressv1.ResolveResponse
		err  error
	}
	done1 := make(chan result, 1)
	go func() {
		resp, err := srv.Resolve(context.Background(), resolveReq("evil1.example.org", "agents", "sa"))
		done1 <- result{resp, err}
	}()
	select {
	case <-gs.entered: // first commit is in flight
	case <-time.After(2 * time.Second):
		t.Fatal("first commit never started")
	}

	// Second Resolve over the cap: it must queue, not commit. The gate
	// ignores ctx cancellation, so only the semaphore's ctx path can abandon
	// this call before the store: assert (a) it has not answered while ctx2
	// is live, and (b) it answers promptly once ctx2 is cancelled. Without
	// the resolveSem select, (b) would hang (the gate would never release).
	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan result, 1)
	go func() {
		resp, err := srv.Resolve(ctx2, resolveReq("evil2.example.org", "agents", "sa"))
		done2 <- result{resp, err}
	}()
	time.Sleep(50 * time.Millisecond) // let it reach the semaphore
	select {
	case r := <-done2:
		t.Fatalf("over-cap Resolve answered before its caller cancelled (gate is shut): %+v", r)
	default: // queued on the semaphore, not in the store
	}
	cancel2() // caller disconnects while queued
	select {
	case r := <-done2:
		if r.err != nil {
			t.Fatalf("Resolve: %v", r.err)
		}
		if r.resp.GetAllowed() {
			t.Fatal("over-cap/cancelled caller must still be denied (fail closed)")
		}
		if r.resp.GetEscalationRef() != "" || r.resp.GetGuidance() != GuidanceUnrecorded {
			t.Errorf("queued+cancelled caller resp = %+v, want unrecorded deny without a reference", r.resp)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled queued Resolve must return promptly")
	}

	// Release the first commit: it completes, the slot frees.
	close(gs.release)
	select {
	case r := <-done1:
		if r.err != nil {
			t.Fatalf("first Resolve: %v", r.err)
		}
		if r.resp.GetEscalationRef() == "" {
			t.Fatalf("first Resolve resp = %+v, want a recorded escalation", r.resp)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("first Resolve never completed after release")
	}

	// Slot reused: a fresh Resolve commits (gate is open now).
	resp3, err := srv.Resolve(context.Background(), resolveReq("evil3.example.org", "agents", "sa"))
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if resp3.GetEscalationRef() == "" {
		t.Errorf("third Resolve resp = %+v, want a recorded escalation (slot must be reusable)", resp3)
	}
}

func TestWithMaxConcurrentResolvesDefaults(t *testing.T) {
	// Values <= 0 fall back to DefaultMaxConcurrentResolves.
	srv := NewServer(newFakeStore(), &fakeNotifier{}, nil, WithMaxConcurrentResolves(0), WithApprovalWait(0))
	if cap(srv.resolveSem) != DefaultMaxConcurrentResolves {
		t.Errorf("resolveSem cap = %d, want the default %d", cap(srv.resolveSem), DefaultMaxConcurrentResolves)
	}
}

// --- Approve-during-hold (issue #57) ---

// waitServer builds a Server with a configured approval-wait window and a
// short polling cadence so the wait tests stay fast and deterministic.
func waitServer(store Store, n Notifier, wait, poll time.Duration) *Server {
	srv := NewServer(store, n, nil, WithApprovalWait(wait))
	srv.approvalPoll = poll
	return srv
}

// waitForPendingCR blocks until the tuple's escalation CR is committed and
// pending (the wait tests need the commit to have landed before they
// transition the CR).
func waitForPendingCR(t *testing.T, store *fakeStore, host, ns, sa string) string {
	t.Helper()
	name := escalationCRName(host, ns, sa)
	deadline := time.Now().Add(5 * time.Second)
	for {
		obj, err := store.Get(context.Background(), ns, name)
		if err == nil && IsPending(obj) {
			return name
		}
		if time.Now().After(deadline) {
			t.Fatalf("escalation CR %s/%s never became pending (last err: %v)", ns, name, err)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// Test 1: an approval landing during the hold window turns the answer into
// the allow HINT (+ ref) — the same request is not denied twice (issue #57).
func TestResolveWaitsForApprovalAndAnswersAllow(t *testing.T) {
	store := newFakeStore()
	notifier := &fakeNotifier{}
	srv := waitServer(store, notifier, 5*time.Second, 2*time.Millisecond)

	done := make(chan *egressv1.ResolveResponse, 1)
	go func() {
		resp, err := srv.Resolve(context.Background(), resolveReq("pypi.org", "agents", "builder"))
		if err != nil {
			t.Errorf("Resolve: %v", err)
		}
		done <- resp
	}()

	name := waitForPendingCR(t, store, "pypi.org", "agents", "builder")
	approver := NewApprover(store, notifier, nil)
	if _, err := approver.Approve(context.Background(), ApproveRequest{
		Namespace:  "agents",
		Name:       name,
		ApprovedBy: "admin-1",
		TTL:        time.Hour,
	}); err != nil {
		t.Fatalf("Approve: %v", err)
	}

	select {
	case resp := <-done:
		if !resp.GetAllowed() {
			t.Fatalf("approved during hold must answer the allow hint, got %+v", resp)
		}
		if resp.GetEscalationRef() != "agents/"+name {
			t.Errorf("ref = %q, want the approved CR", resp.GetEscalationRef())
		}
		if !strings.Contains(resp.GetGuidance(), "agents/"+name) {
			t.Errorf("guidance %q must carry the approved CR reference", resp.GetGuidance())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Resolve never answered after the approval landed")
	}
}

// Test 3: no approval within the window ⇒ deny + recorded reference exactly
// as before (today's behavior preserved), after the window elapses.
func TestResolveApprovalWaitTimeoutDeniesWithReference(t *testing.T) {
	store := newFakeStore()
	srv := waitServer(store, &fakeNotifier{}, 150*time.Millisecond, 2*time.Millisecond)

	start := time.Now()
	resp, err := srv.Resolve(context.Background(), resolveReq("pypi.org", "agents", "builder"))
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if resp.GetAllowed() {
		t.Fatal("no approval within the window must deny")
	}
	if resp.GetEscalationRef() == "" || !strings.Contains(resp.GetGuidance(), resp.GetEscalationRef()) {
		t.Fatalf("resp = %+v, want deny + recorded reference", resp)
	}
	if elapsed < 150*time.Millisecond {
		t.Errorf("elapsed = %v, want the wait window to elapse before answering", elapsed)
	}
}

// Test 4: caller cancellation mid-wait stops the wait promptly (gRPC cancels
// the server ctx on client disconnect / hold deadline) — and the commit
// slot is not held during the wait, so an abandoned wait pins nothing.
func TestResolveApprovalWaitAbortsOnCallerCancel(t *testing.T) {
	store := newFakeStore()
	srv := waitServer(store, &fakeNotifier{}, 10*time.Second, 2*time.Millisecond)
	srv.resolveSem = make(chan struct{}, 1)

	done := make(chan *egressv1.ResolveResponse, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		resp, _ := srv.Resolve(ctx, resolveReq("pypi.org", "agents", "builder"))
		done <- resp
	}()

	// The wait is in flight and the commit slot is already released: the
	// approval wait runs OUTSIDE resolveSem, so a long wait pins no commit
	// slot (issue #57: a cancelled caller frees the slot immediately).
	waitForPendingCR(t, store, "pypi.org", "agents", "builder")
	if n := len(srv.resolveSem); n != 0 {
		t.Fatalf("resolveSem held %d slot(s) during the approval wait, want 0", n)
	}
	cancel() // caller disconnects mid-wait
	select {
	case resp := <-done:
		// The handler returns a deny value, but nothing is delivered on a
		// cancelled stream; the caller's side is already fail-closed deny.
		if resp.GetAllowed() {
			t.Fatal("cancelled wait must never produce an allow")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled wait must stop promptly, not run out the 10s window")
	}
}

// Test 4b (issue #71): a caller deadline SHORTER than the approval window
// clamps the wait — the deny + recorded reference answer lands well inside
// the caller's deadline (wait ends deadline - delivery margin) instead of
// the wait structurally outliving the hold and being abandoned.
func TestResolveApprovalWaitClampsToCallerDeadline(t *testing.T) {
	store := newFakeStore()
	srv := waitServer(store, &fakeNotifier{}, 10*time.Second, 2*time.Millisecond)

	const callerDeadline = 2500 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), callerDeadline)
	defer cancel()
	start := time.Now()
	resp, err := srv.Resolve(ctx, resolveReq("pypi.org", "agents", "builder"))
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if resp.GetAllowed() {
		t.Fatal("no approval within the clamped window must deny")
	}
	if resp.GetEscalationRef() == "" || !strings.Contains(resp.GetGuidance(), resp.GetEscalationRef()) {
		t.Fatalf("resp = %+v, want deny + recorded reference", resp)
	}
	// Clamped wait = callerDeadline - approvalDeliveryMargin = 500ms: the
	// answer must land inside the caller's deadline, not after the 10s
	// window (and not by racing the deadline itself).
	if elapsed >= callerDeadline {
		t.Errorf("elapsed = %v, want the answer before the %v caller deadline", elapsed, callerDeadline)
	}
	if elapsed > 2*time.Second {
		t.Errorf("elapsed = %v, want the wait clamped to deadline-margin, not run out the 10s window", elapsed)
	}
}

// Test 5: a denied tuple (#48 semantics) never waits: the deny answer
// references the denial record immediately — no wait, no churn.
func TestResolveDeniedTupleDoesNotWait(t *testing.T) {
	store := newFakeStore()
	denied := deniedCR("agents", escalationCRName("pypi.org", "agents", "builder"), "pypi.org", "1h", metav1.NewTime(time.Now()))
	store.seed(denied)
	srv := waitServer(store, &fakeNotifier{}, 5*time.Second, 2*time.Millisecond)

	start := time.Now()
	resp, err := srv.Resolve(context.Background(), resolveReq("pypi.org", "agents", "builder"))
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if elapsed > time.Second {
		t.Errorf("elapsed = %v, want no wait on a denied tuple", elapsed)
	}
	if resp.GetAllowed() {
		t.Fatal("a denied tuple must deny")
	}
	if resp.GetEscalationRef() != Ref(denied) {
		t.Errorf("ref = %q, want the denial record %q", resp.GetEscalationRef(), Ref(denied))
	}
	if store.creates != 0 || store.deletes != 0 {
		t.Errorf("denied tuple must not churn the record: creates=%d deletes=%d", store.creates, store.deletes)
	}
}

// Test 6: a reaped CR (deleted mid-wait — the reaper deletes lapsed pending
// CRs, and the wait can outlive the reap) stops the wait immediately instead
// of pinning the caller for the whole window while polling a dead CR. The
// answer is the deny + recorded reference (deny-as-today).
func TestResolveApprovalWaitStopsOnReapedCR(t *testing.T) {
	store := newFakeStore()
	srv := waitServer(store, &fakeNotifier{}, 10*time.Second, 2*time.Millisecond)

	done := make(chan *egressv1.ResolveResponse, 1)
	start := time.Now()
	go func() {
		resp, err := srv.Resolve(context.Background(), resolveReq("pypi.org", "agents", "builder"))
		if err != nil {
			t.Errorf("Resolve: %v", err)
		}
		done <- resp
	}()

	name := waitForPendingCR(t, store, "pypi.org", "agents", "builder")
	// The reaper (or an operator) deletes the lapsed pending CR mid-wait.
	if err := store.DeleteIfUnchanged(context.Background(), "agents", name, ""); err != nil {
		t.Fatalf("reap delete: %v", err)
	}

	select {
	case resp := <-done:
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Errorf("elapsed = %v; a reaped CR must stop the wait at once, not run out the 10s window", elapsed)
		}
		if resp.GetAllowed() {
			t.Fatal("a reaped CR must deny (no transition to honor)")
		}
		if resp.GetEscalationRef() == "" || !strings.Contains(resp.GetGuidance(), resp.GetEscalationRef()) {
			t.Errorf("resp = %+v, want deny + recorded reference", resp)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a reaped CR must stop the wait, not keep polling")
	}
}

// Test 7: an undecidable read (transient/persistent API error) also stops
// the wait immediately — no point polling a failing API for the whole
// window — answering the deny + recorded reference (deny-as-today).
func TestResolveApprovalWaitStopsOnReadFailure(t *testing.T) {
	store := newFakeStore()
	srv := waitServer(store, &fakeNotifier{}, 10*time.Second, 2*time.Millisecond)

	done := make(chan *egressv1.ResolveResponse, 1)
	start := time.Now()
	go func() {
		resp, err := srv.Resolve(context.Background(), resolveReq("pypi.org", "agents", "builder"))
		if err != nil {
			t.Errorf("Resolve: %v", err)
		}
		done <- resp
	}()

	waitForPendingCR(t, store, "pypi.org", "agents", "builder")
	store.mu.Lock()                                      // lock: the wait goroutine is polling Get concurrently
	store.failGet = errors.New("api server unreachable") // non-NotFound failure
	store.mu.Unlock()

	select {
	case resp := <-done:
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Errorf("elapsed = %v; a failing read must stop the wait at once, not run out the 10s window", elapsed)
		}
		if resp.GetAllowed() {
			t.Fatal("an undecidable read must deny (fail closed)")
		}
		if resp.GetEscalationRef() == "" || !strings.Contains(resp.GetGuidance(), resp.GetEscalationRef()) {
			t.Errorf("resp = %+v, want deny + recorded reference", resp)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a failing read must stop the wait, not keep polling")
	}
}

// Test 8: the approval wait is bounded by its own generously-sized wait
// semaphore (the wait runs outside resolveSem, and the intake channel is
// unauthenticated until #33): over the cap the caller sheds to the
// immediate deny + recorded reference — fail-closed, escalation still
// recorded — instead of spawning another poller. With capacity free again,
// the wait still delivers the allow hint.
func TestResolveApprovalWaitCapacitySheds(t *testing.T) {
	store := newFakeStore()
	srv := waitServer(store, &fakeNotifier{}, 10*time.Second, 2*time.Millisecond)

	// Generously sized relative to the commit bound (issue #57 review).
	if got, want := cap(srv.waitSem), DefaultMaxConcurrentResolves*approvalWaitSlotsPerResolve; got != want {
		t.Fatalf("waitSem cap = %d, want %d", got, want)
	}

	// Exhaust the wait capacity: Resolve must shed, not join the wait.
	for i := 0; i < cap(srv.waitSem); i++ {
		srv.waitSem <- struct{}{}
	}
	start := time.Now()
	resp, err := srv.Resolve(context.Background(), resolveReq("pypi.org", "agents", "builder"))
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("elapsed = %v; an over-cap caller must shed immediately, not wait", elapsed)
	}
	if resp.GetAllowed() {
		t.Fatal("an over-cap caller must deny (shed preserves fail-closed)")
	}
	if resp.GetEscalationRef() == "" || !strings.Contains(resp.GetGuidance(), resp.GetEscalationRef()) {
		t.Errorf("resp = %+v, want deny + recorded reference (the escalation stays recorded)", resp)
	}

	// Capacity freed up: the wait path works again and delivers the allow
	// hint (semaphore never leaks a permanently-exhausted state). Use a
	// fresh tuple: the phase-1 CR may already be settled by the time this
	// call commits, and only a still-pending CR is worth waiting on.
	for i := 0; i < cap(srv.waitSem); i++ {
		<-srv.waitSem
	}
	done := make(chan *egressv1.ResolveResponse, 1)
	go func() {
		resp, err := srv.Resolve(context.Background(), resolveReq("pypi2.org", "agents", "builder"))
		if err != nil {
			t.Errorf("Resolve: %v", err)
		}
		done <- resp
	}()
	name := waitForPendingCR(t, store, "pypi2.org", "agents", "builder")
	approver := NewApprover(store, &fakeNotifier{}, nil)
	if _, err := approver.Approve(context.Background(), ApproveRequest{
		Namespace:  "agents",
		Name:       name,
		ApprovedBy: "admin-1",
		TTL:        time.Hour,
	}); err != nil {
		t.Fatalf("Approve: %v", err)
	}
	select {
	case resp := <-done:
		if !resp.GetAllowed() {
			t.Fatalf("with capacity free, an approval during the hold must answer the allow hint, got %+v", resp)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Resolve never answered after the approval landed")
	}
}
