package intake

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/wrossmorrow/agentrunner-envoyegress/internal/policy"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/proctor"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// ApproveRequest is one admin approval of a pending escalation.
type ApproveRequest struct {
	// Namespace and Name identify the pending escalation CR.
	Namespace string
	Name      string
	// ApprovedBy is the operator identity; mandatory (provenance: every
	// approved grant is attributable).
	ApprovedBy string
	// TTL is the granted duration: mandatory, positive, and capped at 168h
	// (the CRD's CEL maximum, re-validated here so a bypassed admission
	// cannot extend a grant past the cap).
	TTL time.Duration
	// Hosts optionally overrides the agent-justifiable host list; empty
	// carries the escalation's hosts through.
	Hosts []string
	// AdminHosts optionally overrides the admin-only host list; empty
	// carries the escalation's list through. The agentJustifiable/adminOnly
	// split from the CRD is preserved (agent flow vs. higher-trust state).
	AdminHosts []string
	// Source is the approval reference (ticket/comment URL) recorded as
	// spec.source / proctor ApprovalRef. Empty defaults to the escalation
	// CR's own reference.
	Source string
	// CallerSA is the TokenReview-verified calling ServiceAccount
	// ("system:serviceaccount:<ns>:<sa>"), empty for the break-glass CLI.
	// Audit-only (approval log + metric, chain-of-custody): the CR schema
	// carries no caller field, and adding one would need a config/crd
	// change (issue #91).
	CallerSA string
}

// DenyRequest is one admin denial of a pending escalation (issue #91).
type DenyRequest struct {
	// Namespace and Name identify the pending escalation CR.
	Namespace string
	Name      string
	// DeniedBy is the operator identity; mandatory (recorded in the denial
	// audit trail — log + metric).
	DeniedBy string
	// Reason is an optional denial note / source reference. Audit-only:
	// the EgressGrant CR schema carries no denial fields (denied_by/reason
	// live in the audit trail only — recording them on the CR would need a
	// config/crd change, which is automerge-blocked; issue #91).
	Reason string
	// CallerSA is the TokenReview-verified calling ServiceAccount, empty
	// for out-of-band callers; audit-only, like DeniedBy/Reason.
	CallerSA string
}

// Approver transitions a pending escalation CR to an approved grant through
// the validated write path, commit-then-notify.
type Approver struct {
	store    Store
	notifier Notifier
	logger   *slog.Logger
	now      func() time.Time
}

// ApproverOption customizes an Approver.
type ApproverOption func(*Approver)

// WithApproverClock overrides the clock (tests).
func WithApproverClock(now func() time.Time) ApproverOption {
	return func(a *Approver) { a.now = now }
}

// NewApprover builds the admin approval path. store and notifier are
// required; a nil logger falls back to slog.Default.
func NewApprover(store Store, notifier Notifier, logger *slog.Logger, opts ...ApproverOption) *Approver {
	if logger == nil {
		logger = slog.Default()
	}
	a := &Approver{store: store, notifier: notifier, logger: logger, now: time.Now}
	for _, opt := range opts {
		opt(a)
	}
	return a
}

// ErrAlreadyApproved is returned when the target CR is no longer pending
// (already approved) — approving twice is refused, never double-applied.
var ErrAlreadyApproved = errors.New("intake: escalation is already approved")

// ErrNotPending is returned when the target CR is not an escalation CR or
// is not pending.
var ErrNotPending = errors.New("intake: CR is not a pending escalation")

// ErrDenied is returned when the target CR is in the terminal denied state
// (spec.state=denied, issue #46): a denial is a deliberate rejection and is
// terminal — approving it retroactively is refused. The only way out of a
// denial is deleting the CR (an operator action).
var ErrDenied = errors.New("intake: escalation was denied; denials are terminal (delete the CR to re-open)")

// ErrDeniedByCovering is returned when a terminal denial recorded under a
// DIFFERENT name for the same {host, namespace, serviceAccount} covers the
// approval target (issue #48 review). Tuple state is not unique per intake
// door: an agent can hold a pending escalation (egress-esc-*) while its
// /egress-request record (egress-req-*) sits denied — approving the sibling
// would re-open the denied tuple with an enforceable grant and no operator
// action, defeating the "denied stays denied until the record is deleted"
// invariant. The covering denial must be deleted to re-open the tuple.
// Wraps ErrDenied, so callers checking for terminal denials still match.
var ErrDeniedByCovering = fmt.Errorf("%w (covering denial under another name)", ErrDenied)

// ErrLapsed is returned when the pending escalation's TTL has lapsed: a
// lapsed escalation must be re-escalated, not approved retroactively.
var ErrLapsed = errors.New("intake: escalation has lapsed; re-escalate instead of approving")

// ErrInvalidRequest marks a request-shaped rejection (missing identity,
// bad TTL, empty host list, ...): the Approve/Deny RPC handlers map it to
// codes.InvalidArgument, distinct from the state-machine refusals below
// (FailedPrecondition) and store failures (Internal).
var ErrInvalidRequest = errors.New("intake: invalid request")

// ErrDeadGrant is retired (issue #47): enforcement now anchors the expiry
// on spec.approvedAt (set in this same update), so an approved grant always
// expires at approvalTime + TTL — a late approval of a short-TTL escalation
// can never commit an already-expired grant.

// Approve transitions the pending escalation CR to an approved grant.
//
// Write discipline (commit-then-notify):
//  1. Validate everything up front: mandatory operator identity, mandatory
//     positive TTL <= 168h, pending + unexpired escalation CR, hosts through
//     proctor.NewGrant (the same invariants the decision core enforces), and
//     the CRD's agentJustifiable/adminOnly split preserved.
//  2. Commit: update the CR's spec (ttl, hosts, state, approvedBy,
//     approvedAt, source). spec.state flips to "approved", and the approval
//     timestamp (spec.approvedAt, RFC3339) plus approvedBy land in the same
//     update, so the CR is never observable as approved-state-without-
//     approver or approver-without-approved-state (the CRD's CEL rules and
//     the enforcement plane's state check both require the pair). spec.approvedAt
//     anchors the TTL (issue #47): enforcement expires the grant at
//     approvedAt + spec.ttl, so a grant approved long after its escalation
//     still gets its full TTL. The CR write IS the committed state. Commit
//     failure returns an error and emits NO notification.
//  3. Notify: record the approval (log + counter) as a separate outcome.
//     Notification failure is fail-open: it never rolls the commit back and
//     never fails the approval.
//
// Provenance: spec.requestedBy stays the escalation requester, spec.approvedBy
// becomes the operator, and spec.source (ApprovalRef) records the approval
// reference (default: the escalation CR's own reference).
//
// Trust caveat: spec.requestedBy is caller-asserted. The Resolve intake
// surface is authenticated transport-wise (TLS + --auth-mode=required, issue
// #93 closing #33), but the RPC still carries no per-caller identity beyond
// the decision-point's own SA: the recorded requester remains attributed
// input — a compromised or misconfigured decision-point can file a pending
// escalation attributed to an arbitrary namespace/SA, and the deterministic
// name only dedups identical (host, ns, sa) tuples. Operators approving from
// the pending list are approving caller-asserted attribution — treat
// RequestedBy as a hint, not a verified identity. The recorded requester is
// surfaced in the approval notification for operator visibility.
//
// It returns the approved CR's reference ("namespace/name").
func (a *Approver) Approve(ctx context.Context, req ApproveRequest) (string, error) {
	if a == nil || a.store == nil || a.notifier == nil {
		return "", errors.New("intake: approver not wired")
	}
	if req.ApprovedBy == "" {
		return "", fmt.Errorf("%w: ApprovedBy (operator identity) is mandatory", ErrInvalidRequest)
	}
	if req.TTL <= 0 {
		return "", fmt.Errorf("%w: TTL is mandatory and must be positive", ErrInvalidRequest)
	}
	if req.TTL > maxTTL {
		return "", fmt.Errorf("%w: TTL %v exceeds the %v cap", ErrInvalidRequest, req.TTL, maxTTL)
	}

	obj, err := a.store.Get(ctx, req.Namespace, req.Name)
	if err != nil {
		return "", fmt.Errorf("intake: fetch escalation %s/%s: %w", req.Namespace, req.Name, err)
	}
	if IsDenied(obj) {
		// Defense in depth (issue #48): the CRD's CEL rules already forbid
		// a denied -> approved transition, but every write path here
		// re-validates so a bypassed admission cannot resurrect a denied
		// escalation (denied CRs carry no approvedBy, so they would
		// otherwise pass the IsPending gate below).
		return "", fmt.Errorf("%w: %s", ErrDenied, Ref(obj))
	}
	if !IsPending(obj) {
		return "", fmt.Errorf("%w: %s", ErrAlreadyApproved, Ref(obj))
	}
	if !IsEscalation(obj) {
		return "", fmt.Errorf("%w (not labeled as an escalation)", ErrNotPending)
	}
	if exp, ok := Expiry(obj); ok && !a.now().Before(exp) {
		return "", fmt.Errorf("%w: %s lapsed at %v", ErrLapsed, Ref(obj), exp)
	}

	// Hosts: override or carry through; preserve the CRD split.
	agentJustifiable, aoErr := hostList(obj, "agentJustifiable")
	if aoErr != nil {
		return "", aoErr
	}
	adminOnly, aoErr := hostList(obj, "adminOnly")
	if aoErr != nil {
		return "", aoErr
	}
	if len(req.Hosts) > 0 {
		agentJustifiable = req.Hosts
	}
	if len(req.AdminHosts) > 0 {
		adminOnly = req.AdminHosts
	}
	if len(agentJustifiable)+len(adminOnly) == 0 {
		return "", fmt.Errorf("%w: approved grant must list at least one host (CRD invariant)", ErrInvalidRequest)
	}

	// Validate through the same constructor the decision core uses.
	scopeSA, _, _ := unstructured.NestedString(obj.Object, "spec", "scope", "serviceAccount")
	validated, err := proctor.NewGrant(proctor.EgressGrant{
		Hosts:          append(append([]string{}, agentJustifiable...), adminOnly...),
		Namespace:      obj.GetNamespace(),
		ServiceAccount: scopeSA,
		ExpiresAt:      a.now().Add(req.TTL),
	})
	if err != nil {
		return "", fmt.Errorf("intake: invalid approved spec: %w", err)
	}

	// Cross-door denied scan (issue #48 review): check the EFFECTIVE
	// post-override hosts (including --host/--admin-host flags) after
	// validation so a host override cannot widen past a covering terminal
	// denial (exact or wildcard overlap in either direction). Fail closed:
	// an undecidable scan (List error) refuses the approval.
	cover, cerr := a.findCoveringDenied(ctx, obj, validated.Hosts, validated.ServiceAccount)
	if cerr != nil {
		return "", cerr
	}
	if cover != nil {
		return "", fmt.Errorf("%w: %s covers %s; an operator must delete the covering denial to re-open", ErrDeniedByCovering, Ref(cover), Ref(obj))
	}

	// Commit: transition the same CR (no second CRD, no private store).
	source := req.Source
	if source == "" {
		source = Ref(obj) // ApprovalRef = escalation CR ref
	}
	if err := unstructured.SetNestedField(obj.Object, req.TTL.String(), "spec", "ttl"); err != nil {
		return "", err
	}
	if err := unstructured.SetNestedField(obj.Object, req.ApprovedBy, "spec", "approvedBy"); err != nil {
		return "", err
	}
	// The state machine (issue #46): the approval flips spec.state to
	// "approved" in this same update — enforcement (grants.ConvertGrant)
	// converts only CRs whose state is explicitly "approved", and the CRD
	// requires approvedBy exactly when state=approved, so the two fields
	// must land atomically. The update carries the object's resourceVersion
	// (read at the pre-check above), so a concurrent mutation makes the
	// commit fail with a conflict instead of clobbering it.
	if err := unstructured.SetNestedField(obj.Object, "approved", "spec", "state"); err != nil {
		return "", err
	}
	// The approval timestamp (issue #47): stamped in this same RV-guarded
	// update, so the grant's expiry (approvedAt + spec.ttl) is anchored at
	// the approval moment and is immutable afterwards (CRD CEL rule).
	if err := unstructured.SetNestedField(obj.Object, a.now().UTC().Format(time.RFC3339), "spec", "approvedAt"); err != nil {
		return "", err
	}
	if err := unstructured.SetNestedField(obj.Object, source, "spec", "source"); err != nil {
		return "", err
	}
	hosts := map[string]any{}
	if len(agentJustifiable) > 0 {
		hosts["agentJustifiable"] = anySlice(agentJustifiable)
	}
	if len(adminOnly) > 0 {
		hosts["adminOnly"] = anySlice(adminOnly)
	}
	if err := unstructured.SetNestedMap(obj.Object, hosts, "spec", "hosts"); err != nil {
		return "", err
	}

	updated, err := a.store.Update(ctx, obj)
	if err != nil {
		// Commit failure: no notification, error surfaced to the operator.
		return "", fmt.Errorf("intake: commit approval for %s failed (no notification emitted): %w", Ref(obj), err)
	}
	if updated == nil {
		updated = obj
	}

	// Notify (fail-open): recorded after the commit; failure never rolls it
	// back and never fails the approval.
	requestedBy, _, _ := unstructured.NestedString(updated.Object, "spec", "requestedBy")
	nerr := a.notifier.NotifyApproval(ctx, ApprovalEvent{
		Ref:         Ref(updated),
		Hosts:       append(append([]string{}, agentJustifiable...), adminOnly...),
		ApprovedBy:  req.ApprovedBy,
		TTL:         req.TTL,
		RequestedBy: requestedBy,  // unverified: caller-asserted at intake
		CallerSA:    req.CallerSA, // TokenReview-verified, when the RPC path set it
	})
	if nerr != nil {
		a.logger.Warn("approval notification failed (fail-open; commit stands)",
			slog.String("ref", Ref(updated)), slog.String("error", nerr.Error()))
	}
	return Ref(updated), nil
}

// Deny transitions the pending escalation CR to the terminal denied state
// (spec.state=denied; CRD state machine issue #46 already allows
// pending -> denied — no CRD change). Same write discipline as Approve:
//
//  1. Validate up front: mandatory operator identity (DeniedBy), the CR
//     exists, and it is a pending escalation.
//  2. Commit: a single resourceVersion-guarded update flips spec.state to
//     "denied". denied_by/reason are NOT written to the CR — the EgressGrant
//     schema carries no denial fields, and adding one would require a
//     config/crd change (automerge-blocked); they are recorded in the audit
//     trail (log + metric) only. Commit failure returns an error and emits
//     NO notification.
//  3. Notify (fail-open): NotifyDenial records the denial outcome; failure
//     never rolls the commit back and never fails the denial.
//
// Terminality/idempotency: denied is terminal (the only way out is deleting
// the CR). A repeat Deny on an already-denied CR is an idempotent success —
// it commits nothing and emits no notification (commit-then-notify requires
// a commit). Denying an already-approved CR is refused with
// ErrAlreadyApproved: approvals are terminal in the other direction (no
// un-approve), and denial is not a rewrite of history.
//
// Unlike Approve, Deny does not check the escalation's expiry: closing a
// lapsed pending escalation is a legitimate operator action (the covering
// denial scan downstream of it is what matters). It returns the CR's
// reference ("namespace/name").
func (a *Approver) Deny(ctx context.Context, req DenyRequest) (string, error) {
	if a == nil || a.store == nil || a.notifier == nil {
		return "", errors.New("intake: approver not wired")
	}
	if req.DeniedBy == "" {
		return "", fmt.Errorf("%w: DeniedBy (operator identity) is mandatory", ErrInvalidRequest)
	}

	obj, err := a.store.Get(ctx, req.Namespace, req.Name)
	if err != nil {
		return "", fmt.Errorf("intake: fetch escalation %s/%s: %w", req.Namespace, req.Name, err)
	}
	if IsDenied(obj) {
		// Repeat Deny: the tuple is already closed. Idempotent success,
		// no commit, no notification (nothing was committed).
		return Ref(obj), nil
	}
	if !IsPending(obj) {
		// The CR is approved: approvals are terminal — a denial cannot
		// rewrite an approved grant into a denial (and the CRD forbids
		// approved -> denied anyway).
		return "", fmt.Errorf("%w: %s (denial refused; approvals are terminal)", ErrAlreadyApproved, Ref(obj))
	}
	if !IsEscalation(obj) {
		return "", fmt.Errorf("%w (not labeled as an escalation)", ErrNotPending)
	}

	// Commit: flip spec.state to "denied" in one RV-guarded update — the
	// update carries the resourceVersion read above, so a concurrent
	// mutation (e.g. an approval committing between the read and this
	// write) makes the commit conflict instead of clobbering it. Denied CRs
	// must not carry approvedBy/approvedAt (CRD CEL rules), and this update
	// writes neither.
	if err := unstructured.SetNestedField(obj.Object, "denied", "spec", "state"); err != nil {
		return "", err
	}
	updated, err := a.store.Update(ctx, obj)
	if err != nil {
		return "", fmt.Errorf("intake: commit denial for %s failed (no notification emitted): %w", Ref(obj), err)
	}
	if updated == nil {
		updated = obj
	}

	// Notify (fail-open): audit-only provenance — denied_by/reason/caller_sa
	// land in the log + metric, never the CR (see DenyRequest.Reason).
	nerr := a.notifier.NotifyDenial(ctx, DenyEvent{
		Ref:      Ref(updated),
		DeniedBy: req.DeniedBy,
		Reason:   req.Reason,
		CallerSA: req.CallerSA,
	})
	if nerr != nil {
		a.logger.Warn("denial notification failed (fail-open; commit stands)",
			slog.String("ref", Ref(updated)), slog.String("error", nerr.Error()))
	}
	return Ref(updated), nil
}

// findCoveringDenied scans the target's namespace (requiring `list` on
// egressgrants in deploy/rbac.yaml's egress-admin ClusterRole) for a terminal
// denied CR recorded under a different name whose host patterns and
// serviceAccount scope overlap any of the effective post-override hosts and
// scopeSA — the cross-door form of the denial gate in Approve (issue #48
// review). Only the target CR's own name is excluded (its own denial is
// refused earlier, at the IsDenied gate). Matching checks bidirectional
// wildcard overlap via hostPatternsOverlap (a "*.example.com" denial covers an
// "api.example.com" or "*.api.example.com" approval, and a "*.example.com"
// approval override overlaps an "api.example.com" or "*.sub.example.com"
// denial), and treats an empty serviceAccount on either CR as namespace-wide
// wildcard scope. A List error is returned as-is: the caller fails closed —
// an undecidable tuple must not approve. The scan runs pre-commit and is
// best-effort across doors: a covering denial committed after it (an
// operator denying the sibling tuple's record concurrently) is not seen by the
// RV-guarded write. See findDeniedCovering in intake.go for the remedies
// considered and the accepted posture.
func (a *Approver) findCoveringDenied(ctx context.Context, target *unstructured.Unstructured, hosts []string, scopeSA string) (*unstructured.Unstructured, error) {
	objs, err := a.store.List(ctx, target.GetNamespace(), "")
	if err != nil {
		return nil, fmt.Errorf("scan for covering denied CR for %s: %w", Ref(target), err)
	}
	scopeSA = strings.TrimSpace(scopeSA)
	approvedPol := policy.NewPolicy(hosts)
	for _, obj := range objs {
		if obj == nil || obj.GetName() == target.GetName() || !IsDenied(obj) {
			continue
		}
		candSA, _, saErr := unstructured.NestedString(obj.Object, "spec", "scope", "serviceAccount")
		if saErr != nil {
			continue
		}
		candSA = strings.TrimSpace(candSA)
		if candSA != "" && scopeSA != "" && candSA != scopeSA {
			continue
		}
		candAJ, ajErr := hostList(obj, "agentJustifiable")
		if ajErr != nil {
			continue
		}
		candAO, aoErr := hostList(obj, "adminOnly")
		if aoErr != nil {
			continue
		}
		candHosts := append(append([]string{}, candAJ...), candAO...)
		if len(candHosts) == 0 {
			continue
		}
		if hostPatternsOverlap(hosts, approvedPol, candHosts) {
			return obj, nil
		}
	}
	return nil, nil
}

// hostPatternsOverlap reports whether any normalized host pattern in
// approvedHosts overlaps any pattern in deniedHosts in either direction:
// a denied wildcard covering an approved exact/sub-wildcard host, or an
// approved wildcard override widening over a denied exact/sub-wildcard host.
// Both directions follow policy.NewPolicy semantics (wildcards match subdomains
// and the bare apex), achieved by evaluating each pattern's apex/hostname
// (with any "*." prefix stripped) against the opposite compiled policy.
func hostPatternsOverlap(approvedHosts []string, approvedPol *policy.Policy, deniedHosts []string) bool {
	deniedPol := policy.NewPolicy(deniedHosts)
	for _, h := range approvedHosts {
		if deniedPol.Evaluate(strings.TrimPrefix(h, "*.")).Allowed {
			return true
		}
	}
	for _, d := range deniedHosts {
		if approvedPol.Evaluate(strings.TrimPrefix(strings.TrimSpace(d), "*.")).Allowed {
			return true
		}
	}
	return false
}

// hostList reads one of the spec.hosts lists, failing closed on a mistyped
// value (a dropped or widened host list would silently alter the grant).
func hostList(obj *unstructured.Unstructured, key string) ([]string, error) {
	v, _, err := unstructured.NestedStringSlice(obj.Object, "spec", "hosts", key)
	if err != nil {
		return nil, fmt.Errorf("intake: spec.hosts.%s: %w", key, err)
	}
	return v, nil
}

func anySlice(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}
