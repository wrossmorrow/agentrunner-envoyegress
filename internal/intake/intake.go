// Package intake is the central proctor's escalation intake and admin
// approval path (issue #16, docs/ARCHITECTURE.md § Config delivery).
//
// Escalation intake uses the same commit-then-record flow as grants:
//
//  1. Each Resolve call commits an EgressGrant CR carrying the escalation
//     (requested host, requesting {namespace, serviceAccount}, a
//     "cannot decide" reason, and an expiry-bounded TTL so pending
//     escalations lapse). The CR write IS the committed state — the
//     Kubernetes API is the single source of truth; there is no private
//     proctor-side record store and no second CRD.
//  2. Only after the commit succeeds is a notification recorded: a
//     structured log line plus a counter metric, via a Notifier. A
//     notification failure is fail-open (logged, never rolls the commit
//     back); a commit failure emits no notification at all.
//  3. Enforcement stays fail closed throughout: a CR-write failure still
//     answers deny (just without an escalation reference).
//
// Pending state: a pending escalation is an EgressGrant whose spec.approvedBy
// is empty/absent (see IsPending). The enforcement plane never allows from a
// pending CR (internal/grants refuses the conversion), so a committed
// escalation can never open egress by itself.
//
// Dedup: the CR name is derived from {host, namespace, serviceAccount}, so
// duplicate or rapid-fire Resolve calls reuse the one open CR instead of
// fanning out unbounded CRs. A CR in the terminal denied state
// (spec.state=denied, issue #46/#48) is never re-committed: Resolve denies
// referencing the denied CR, and the reaper spares it. The denial is
// terminal per-tuple, not per-name: a denied covering record under any
// other name (e.g. an /egress-request denial, egress-req-*) blocks a fresh
// escalation commit just the same. The /egress-request
// comment path (comments.go) enforces the same rule: a denied record is
// never deleted or replaced, and its reply states the denial instead of
// "already pending".
//
// Denied-state posture: the denial invariant is enforced by pre-commit
// covering scans on every write path (escalation commit, comment intake,
// approval) plus resourceVersion-guarded same-CR writes. That makes it
// exact within a single CR, but best-effort across doors: a covering
// denial committed by a concurrent operator after the scan — e.g. an
// approve racing a fresh denial on the same tuple — is not seen by the
// write and cannot be closed without a transaction (see
// findDeniedCovering for the remedies considered). The denial record
// stands until an operator deletes it.
//
// The admin approval path (Approver) transitions the pending CR to an
// approved grant through the same validated-write discipline: proctor.NewGrant
// invariants, mandatory TTL (CEL cap 168h), and provenance (RequestedBy =
// escalation requester, ApprovedBy = operator, ApprovalRef = escalation CR
// ref), then commits, then notifies.
//
// Approve-during-hold (issue #57): after the commit, Resolve waits out the
// approval window (DefaultApprovalWait, WithApprovalWait) watching the
// committed CR for the pending->approved transition. Approved in time =>
// an Allowed=true HINT plus the CR reference; timeout, denial, deletion, or
// caller cancellation => the ordinary deny + reference answer. The hint is
// advisory: the decision point re-validates against its own informer-backed
// cache before honoring it, so intake never becomes the enforcement
// authority (the Resolve channel is unauthenticated until #33). Denied
// tuples (issue #48) never wait: the deny answer references the denial
// record and nothing is re-committed.
package intake

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/wrossmorrow/agentrunner-envoyegress/gen/egress/v1"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/auth"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/policy"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/proctor"
)

// DefaultPendingTTL bounds how long a committed escalation stays pending
// before it lapses (and is reaped). Pending escalations are expiry-bounded
// by design: an unanswered escalation must not sit around forever.
const DefaultPendingTTL = 24 * time.Hour

// DefaultApprovalWait is how long Resolve watches a committed pending
// escalation for the pending->approved transition before answering deny
// (issue #57, approve-during-hold). The wait is clamped to the caller's
// remaining Resolve deadline (the decision point's hold), minus
// approvalDeliveryMargin (issue #71): a caller whose hold is shorter than
// this window gets its deny+reference answer before the hold expires
// instead of abandoning the wait, so robustness does not depend on
// operators keeping approval-wait and the decision-point hold in lockstep.
const DefaultApprovalWait = 25 * time.Second

// PodNameExtraKey is the TokenReview UserInfo extra claim carrying the
// caller's pod name (issue #90). When the caller presented a verified
// identity, this provenance enriches the escalation record alongside
// ResolveRequest.decision_point_id.
const PodNameExtraKey = "authentication.kubernetes.io/pod-name"

// serviceAccountUserPrefix is the Kubernetes username prefix for
// ServiceAccount principals: system:serviceaccount:<namespace>:<name>.
const serviceAccountUserPrefix = "system:serviceaccount:"

// approvalDeliveryMargin is subtracted from a deadline-clamped approval
// wait (issue #71): when the caller's deadline is shorter than
// s.approvalWait, the wait ends this much before the deadline so the
// deny+recorded-reference answer can be returned and delivered rather than
// racing the caller's give-up.
const approvalDeliveryMargin = 2 * time.Second

// defaultApprovalPoll is the approval-wait polling cadence: the store is
// the Kubernetes API (approvals are resourceVersion-guarded writes), so the
// wait observes CR state with a short poll rather than a private watch.
const defaultApprovalPoll = 250 * time.Millisecond

// approvalWaitSlotsPerResolve sizes the approval-wait semaphore (issue #57
// review): the wait runs outside resolveSem, and each waiter polls the
// store every approvalPoll for up to approvalWait (default 25s) — far
// longer than a commit slot is held. On the unauthenticated intake channel
// (until #33) an unbounded wait phase would let any client reach the
// ClusterIP hold thousands of pollers against the API server; this cap
// bounds total concurrent pollers. A caller arriving over the cap sheds to
// the immediate deny + recorded-reference answer — still fail-closed, and
// the escalation stays recorded for out-of-band approval.
const approvalWaitSlotsPerResolve = 4

// DefaultMaxConcurrentResolves bounds the in-flight Resolve handling that
// commits escalation CRs (issue #35). The dedup path already bounds junk-CR
// growth for same-tuple storms (deterministic CR name ⇒ reuse); this cap
// bounds the proctor-side resource footprint (goroutines + API-server
// round trips) for cross-host storms, which dedup alone does not bound.
// Decision points shed excess load themselves (their own bounded holds), so
// a small cap is safe: waiting Resolve calls queue behind free slots until
// their own hold deadline (decision point) or stream cancellation arrives
// (gRPC cancels the server ctx on client disconnect).
const DefaultMaxConcurrentResolves = 32

// CRD maxLength limits on the spec fields intake fills from caller-controlled
// input (config/crd EgressGrant). Caller-controlled strings are clamped to
// these before the CR is built: an over-limit Create is rejected by the API
// server, and the escalation record — the only operator-visible artifact —
// would be silently lost (enforcement still denies, but nothing is recorded).
const (
	maxReasonLen      = 1024 // CRD spec.reason maxLength
	maxRequestedByLen = 253  // CRD spec.requestedBy maxLength
)

// Guidance strings rendered into the ResolveResponse (and thus into the
// decision point's 403 body — it passes the guidance through rather than
// inventing its own text). The back-off wording is required: each retry
// re-holds a decision-point stream.
const (
	// GuidanceRecorded renders when the escalation was recorded; %s is the
	// escalation CR reference. No trailing period: the decision point's
	// DenyBody appends one.
	GuidanceRecorded = "escalation recorded as %s; retry shortly with exponential backoff"
	// GuidanceUnrecorded renders when nothing could be recorded (invalid
	// request or CR-write failure). Enforcement still denies (fail closed);
	// only the recording failed open.
	GuidanceUnrecorded = "escalation could not be recorded; retry shortly with exponential backoff"
	// GuidanceDenied renders when the tuple's CR is in the terminal denied
	// state (issue #48): the escalation was explicitly rejected, nothing is
	// re-committed, and the response points at the denial record. No
	// trailing period: the decision point's DenyBody appends one.
	GuidanceDenied = "escalation %s was denied; this request is not recorded, contact your operator"
	// GuidanceApproved renders when the escalation was approved during the
	// hold window (issue #57): the response is the allow HINT and the
	// decision point still re-validates locally before allowing. %s is the
	// approved CR reference.
	GuidanceApproved = "escalation %s was approved; the request may proceed"
)

// Outcome labels for the escalation/approval counters.
const (
	OutcomeCommitted    = "committed"
	OutcomeReused       = "reused"
	OutcomeApproved     = "approved"
	OutcomeCommitFailed = "commit_failed"
	// OutcomeDenied marks a Resolve that matched a terminal denied CR:
	// the deny path answers referencing the denied CR and nothing is
	// re-committed (issue #48). It is an internal intake outcome — no
	// notification is emitted for it (commit-then-notify requires a
	// successful commit, and a denied hit commits nothing).
	OutcomeDenied = "denied"
)

// EscalationEvent is the recorded outcome of one escalation intake: emitted
// only after the CR commit succeeded (commit-then-notify).
type EscalationEvent struct {
	// Ref is the escalation CR reference "namespace/name".
	Ref string
	// Outcome is OutcomeCommitted or OutcomeReused (dedup hit).
	Outcome         string
	Host            string
	Namespace       string
	ServiceAccount  string
	Reason          string
	DecisionPointID string
	// PodName is the caller's pod name as claimed by TokenReview
	// (extra["authentication.kubernetes.io/pod-name"]), when the caller
	// presented a verified identity (issue #90). Empty otherwise.
	PodName string
}

// ApprovalEvent is the recorded outcome of one admin approval, emitted only
// after the CR commit succeeded.
type ApprovalEvent struct {
	// Ref is the approved grant's CR reference "namespace/name".
	Ref string
	// Hosts is the full approved host set (agentJustifiable + adminOnly).
	Hosts []string
	// ApprovedBy is the operator identity.
	ApprovedBy string
	// TTL is the granted duration.
	TTL time.Duration
	// RequestedBy is the CR's recorded escalation requester. Unverified:
	// caller-asserted at intake (the intake surface is unauthenticated until
	// the mTLS/audience gate lands), surfaced here so operators see at
	// approval time what attribution they are approving.
	RequestedBy string
	// CallerSA is the TokenReview-verified calling ServiceAccount for the
	// Approve RPC path (empty for the break-glass CLI): chain-of-custody
	// provenance recorded in the audit trail alongside ApprovedBy
	// (issue #91). Audit-only — the CR schema carries no caller field.
	CallerSA string
}

// DenyEvent is the recorded outcome of one admin denial, emitted only after
// the CR commit succeeded (commit-then-notify). DeniedBy/Reason/CallerSA are
// audit-only provenance (issue #91): the EgressGrant CR carries no denial
// fields, so the audit trail is the only denial record.
type DenyEvent struct {
	// Ref is the denied escalation CR reference "namespace/name".
	Ref string
	// DeniedBy is the operator identity.
	DeniedBy string
	// Reason is the optional denial note / source reference.
	Reason string
	// CallerSA is the TokenReview-verified calling ServiceAccount (chain of
	// custody; empty when the caller did not come through the RPC path).
	CallerSA string
}

// Notifier records the separately-recorded outcome of a commit (log line +
// counter metric today; Slack/UI later, in isolation). Implementations must
// never be called before the corresponding CR commit succeeds, and their
// failure must never roll the commit back or change the caller's answer:
// notification is fail-open by contract.
type Notifier interface {
	NotifyEscalation(ctx context.Context, ev EscalationEvent) error
	NotifyApproval(ctx context.Context, ev ApprovalEvent) error
	NotifyDenial(ctx context.Context, ev DenyEvent) error
}

// Metrics holds the intake/approval counters on a private registry so the
// binary can serve them (promhttp) without touching the default
// registerer.
type Metrics struct {
	registry    *prometheus.Registry
	escalations *prometheus.CounterVec
	approvals   *prometheus.CounterVec
	denials     *prometheus.CounterVec
}

// NewMetrics builds the counters on a fresh registry (nil registry => new).
func NewMetrics(registry *prometheus.Registry) *Metrics {
	if registry == nil {
		registry = prometheus.NewRegistry()
	}
	m := &Metrics{
		registry: registry,
		escalations: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "agentrunner_egress_escalations_total",
			Help: "Escalation intakes recorded by the central proctor, by outcome (committed|reused).",
		}, []string{"outcome"}),
		approvals: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "agentrunner_egress_approvals_total",
			Help: "Admin approvals of pending escalations, by outcome.",
		}, []string{"outcome"}),
		denials: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "agentrunner_egress_denials_total",
			Help: "Admin denials of pending escalations, by outcome (audit-only: the CR carries no denial fields).",
		}, []string{"outcome"}),
	}
	registry.MustRegister(m.escalations, m.approvals, m.denials)
	return m
}

// Registry returns the registry the counters live on (for promhttp).
func (m *Metrics) Registry() *prometheus.Registry { return m.registry }

// LogNotifier is the default Notifier: a structured log line plus a counter
// metric — the "recorded outcome" of the commit-then-record flow.
type LogNotifier struct {
	Logger  *slog.Logger
	Metrics *Metrics
}

// NotifyEscalation records an escalation intake outcome.
func (n *LogNotifier) NotifyEscalation(_ context.Context, ev EscalationEvent) error {
	if n.Logger != nil {
		n.Logger.Info("escalation recorded",
			slog.String("ref", ev.Ref),
			slog.String("outcome", ev.Outcome),
			slog.String("host", ev.Host),
			slog.String("namespace", ev.Namespace),
			slog.String("service_account", ev.ServiceAccount),
			slog.String("reason", ev.Reason),
			slog.String("decision_point_id", ev.DecisionPointID),
			slog.String("pod_name", ev.PodName))
	}
	if n.Metrics != nil {
		n.Metrics.escalations.WithLabelValues(ev.Outcome).Inc()
	}
	return nil
}

// NotifyApproval records an admin approval outcome. CallerSA (when set) is
// the TokenReview-verified calling ServiceAccount — chain-of-custody
// provenance next to approved_by (issue #91).
func (n *LogNotifier) NotifyApproval(_ context.Context, ev ApprovalEvent) error {
	if n.Logger != nil {
		n.Logger.Info("escalation approved",
			slog.String("ref", ev.Ref),
			slog.String("approved_by", ev.ApprovedBy),
			slog.String("caller_sa", ev.CallerSA),
			slog.String("requested_by_unverified", ev.RequestedBy),
			slog.Any("hosts", ev.Hosts),
			slog.Duration("ttl", ev.TTL))
	}
	if n.Metrics != nil {
		n.Metrics.approvals.WithLabelValues(OutcomeApproved).Inc()
	}
	return nil
}

// NotifyDenial records an admin denial outcome (audit-only provenance: the
// CR carries no denied_by/reason fields — issue #91).
func (n *LogNotifier) NotifyDenial(_ context.Context, ev DenyEvent) error {
	if n.Logger != nil {
		n.Logger.Info("escalation denied",
			slog.String("ref", ev.Ref),
			slog.String("denied_by", ev.DeniedBy),
			slog.String("reason", ev.Reason),
			slog.String("caller_sa", ev.CallerSA))
	}
	if n.Metrics != nil {
		n.Metrics.denials.WithLabelValues(OutcomeCommitted).Inc()
	}
	return nil
}

// Server implements egressv1.EgressServiceServer: the escalation intake
// endpoint the decision points call over gRPC.
type Server struct {
	egressv1.UnimplementedEgressServiceServer
	store        Store
	notifier     Notifier
	logger       *slog.Logger
	metrics      *Metrics
	pendingTT    time.Duration
	maxResolve   int
	resolveSem   chan struct{} // bounded in-flight commitEscalation (issue #35)
	waitSem      chan struct{} // bounded in-flight approval waits (issue #57)
	approvalWait time.Duration // approve-during-hold window (issue #57)
	approvalPoll time.Duration // approval-wait polling cadence
	now          func() time.Time
	// resolveAllowlist holds non-ServiceAccount caller usernames explicitly
	// allowed through Resolve identity binding (issue #90); none by default.
	resolveAllowlist map[string]struct{}
	approver         *Approver // admin Approve/Deny RPC path (issue #91)
	writeGate        WriteGate // hard gate for the Approve/Deny RPCs (issue #91)
}

// ServerOption customizes a Server.
type ServerOption func(*Server)

// WithPendingTTL sets the expiry-bounded TTL stamped on pending escalation
// CRs. Values <= 0 or over the 168h cap fall back to DefaultPendingTTL
// (fail safe: never an unbounded pending record).
func WithPendingTTL(d time.Duration) ServerOption {
	return func(s *Server) {
		if d > 0 && d <= maxTTL {
			s.pendingTT = d
		}
	}
}

// WithClock overrides the clock (tests).
func WithClock(now func() time.Time) ServerOption {
	return func(s *Server) { s.now = now }
}

// WithApprovalWait sets the approve-during-hold window (issue #57): how
// long Resolve watches a committed pending escalation for the
// pending->approved transition before answering deny. Values > 0 set the
// window; 0 disables the wait (answer immediately — the pre-#57 behavior);
// negative falls back to DefaultApprovalWait. The window is clamped to the
// caller's remaining Resolve deadline minus approvalDeliveryMargin
// (issue #71), so a hold shorter than the configured window never leaves
// the wait structurally outliving the caller.
func WithApprovalWait(d time.Duration) ServerOption {
	return func(s *Server) {
		switch {
		case d > 0:
			s.approvalWait = d
		case d < 0:
			s.approvalWait = DefaultApprovalWait
		default:
			s.approvalWait = 0
		}
	}
}

// WithResolveCallerAllowlist explicitly allowlists non-ServiceAccount
// caller usernames through Resolve identity binding (issue #90,
// docs/PROCTOR-AUTH.md §2): a TokenReview-verified principal that is NOT
// system:serviceaccount:<ns>:<sa> would otherwise be rejected with
// PermissionDenied. Allowlisted usernames skip the {namespace,
// serviceAccount} binding (their claims cannot be bound to an SA
// identity). None are allowlisted by default; the option exists for
// deliberate, explicit exceptions — not for routine decision-point
// wiring.
func WithResolveCallerAllowlist(usernames ...string) ServerOption {
	return func(s *Server) {
		if s.resolveAllowlist == nil {
			s.resolveAllowlist = map[string]struct{}{}
		}
		for _, u := range usernames {
			s.resolveAllowlist[u] = struct{}{}
		}
	}
}

// WithMaxConcurrentResolves bounds the number of Resolve calls in flight
// through commitEscalation (issue #35). Values <= 0 fall back to
// DefaultMaxConcurrentResolves. Calls over the cap wait for a free slot
// until the request context is done (client disconnect ⇒ gRPC cancels the
// server ctx), then deny without a recorded escalation (fail-open
// recording; enforcement still denies).
func WithMaxConcurrentResolves(n int) ServerOption {
	return func(s *Server) {
		if n > 0 {
			s.maxResolve = n
		}
	}
}

// NewServer builds the escalation intake server. store and notifier are
// required; a nil logger falls back to slog.Default.
func NewServer(store Store, notifier Notifier, logger *slog.Logger, opts ...ServerOption) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	s := &Server{
		store:        store,
		notifier:     notifier,
		logger:       logger,
		pendingTT:    DefaultPendingTTL,
		maxResolve:   DefaultMaxConcurrentResolves,
		approvalWait: DefaultApprovalWait,
		approvalPoll: defaultApprovalPoll,
		now:          time.Now,
	}
	for _, opt := range opts {
		opt(s)
	}
	s.resolveSem = make(chan struct{}, s.maxResolve)
	s.waitSem = make(chan struct{}, s.maxResolve*approvalWaitSlotsPerResolve)
	return s
}

// SetMetrics wires the counters (nil-safe; used by the binary's wiring).
func (s *Server) SetMetrics(m *Metrics) { s.metrics = m }

// SetWriteGate wires the Approve/Deny RPC gate's SubjectAccessReview
// authorizer after construction (nil-safe; used by the binary's wiring:
// the kubernetes clientset only exists when --auth-mode is not off).
func (s *Server) SetWriteGate(g WriteGate) { s.writeGate = g }

// Resolve answers a decision point's "can't decide" call.
//
// Answer policy (docs/ARCHITECTURE.md, issue #57): the escalation is
// recorded by committing a pending EgressGrant CR first (the durable
// record), and the log+metric notification is recorded only after the commit
// succeeds. Resolve then watches the committed CR for the pending->approved
// transition out the approval window (WithApprovalWait): approved in time =>
// an Allowed=true HINT plus the CR reference; otherwise deny. The hint is
// advisory — the decision point re-validates against its own cache before
// honoring it, so intake is never the enforcement authority (the Resolve
// channel is unauthenticated until #33). Fail closed on enforcement, fail
// open on recording: a CR-write failure still answers deny, just without an
// escalation reference. Denied tuples (#48) answer deny referencing the
// denial record with no wait, no churn, and no re-commit.
//
// Resolve never returns a gRPC error for a well-formed call: transport-level
// failures at the decision point already mean "deny" (fail closed), and an
// error answer would only add noise. Only programmer errors (nil store)
// surface as status errors.
func (s *Server) Resolve(ctx context.Context, req *egressv1.ResolveRequest) (*egressv1.ResolveResponse, error) {
	if s == nil || s.store == nil || s.notifier == nil {
		return nil, status.Error(codes.Internal, "intake: server not wired")
	}
	// Identity binding (issue #90, docs/PROCTOR-AUTH.md §2 AuthZ): when the
	// caller presented a verified TokenReview identity, the self-asserted
	// {namespace, serviceAccount} claims must match it; a mismatch is
	// PermissionDenied, never recorded. The tokenless bridge path (--auth-
	// mode=off|optional) carries no identity and is unchanged.
	podName, err := s.authorizeCaller(ctx, req)
	if err != nil {
		return nil, err
	}
	reason := req.GetReason()
	if reason == "" {
		reason = proctor.ReasonGrantRequired
	}
	deny := func(guidance, ref string) *egressv1.ResolveResponse {
		return &egressv1.ResolveResponse{
			Allowed:       false,
			Reason:        reason,
			Guidance:      guidance,
			EscalationRef: ref,
		}
	}

	host, ok := policy.NormalizeHost(req.GetHost())
	if !ok || req.GetNamespace() == "" || req.GetServiceAccount() == "" {
		// Nothing attributable to record; deny (fail closed) without a CR.
		s.logger.Warn("escalation intake rejected an unattributable request",
			slog.String("host", req.GetHost()),
			slog.String("namespace", req.GetNamespace()),
			slog.String("service_account", req.GetServiceAccount()))
		return deny(GuidanceUnrecorded, ""), nil
	}

	// Bounded in-flight commit (issue #35): queue behind free slots; a
	// cancelled/disconnected caller (ctx done) denies without recording.
	// The hold stays best-effort end-to-end — enforcement still denies.
	select {
	case s.resolveSem <- struct{}{}:
	case <-ctx.Done():
		s.logger.Warn("escalation intake abandoned while waiting for a commit slot",
			slog.String("host", host), slog.String("error", ctx.Err().Error()))
		return deny(GuidanceUnrecorded, ""), nil
	}

	ref, outcome, cur, err := s.commitEscalation(ctx, host, req, podName)
	// Release the commit slot as soon as the commit outcome is known: the
	// approve-during-hold wait (issue #57) must not pin a commit slot, and a
	// caller that disconnects mid-wait frees nothing it still holds.
	<-s.resolveSem
	if err != nil {
		// Commit failure: fail closed on enforcement (still deny), fail open
		// on recording — log the failure and emit NO notification.
		s.logger.Error("failed to commit escalation CR; denying without a reference",
			slog.String("host", host),
			slog.String("namespace", req.GetNamespace()),
			slog.String("service_account", req.GetServiceAccount()),
			slog.String("error", err.Error()))
		return deny(GuidanceUnrecorded, ""), nil
	}

	// Terminal denied state (issue #48): the tuple's escalation CR is
	// denied — the request was explicitly rejected. Deny through the
	// existing deny path referencing the denied CR; no delete, no
	// re-commit, and no notification (a denied hit commits nothing).
	if outcome == OutcomeDenied {
		s.logger.Info("escalation intake matched a denied CR; denying without re-committing",
			slog.String("ref", ref),
			slog.String("host", host),
			slog.String("namespace", req.GetNamespace()),
			slog.String("service_account", req.GetServiceAccount()))
		return deny(fmt.Sprintf(GuidanceDenied, ref), ref), nil
	}

	// Commit succeeded: record the notification as a separate outcome.
	// Notification failure is fail-open and never changes the answer.
	nerr := s.notifier.NotifyEscalation(ctx, EscalationEvent{
		Ref:             ref,
		Outcome:         outcome,
		Host:            host,
		Namespace:       req.GetNamespace(),
		ServiceAccount:  req.GetServiceAccount(),
		Reason:          reason,
		DecisionPointID: req.GetDecisionPointId(),
		PodName:         podName,
	})
	if nerr != nil {
		s.logger.Warn("escalation notification failed (fail-open; commit stands)",
			slog.String("ref", ref), slog.String("error", nerr.Error()))
	}

	// Approve-during-hold (issue #57): a still-pending CR is worth waiting
	// on — watch it for the pending->approved transition out the approval
	// window. Non-pending reuses (e.g. an already-approved, unexpired CR)
	// keep the ordinary deny + reference answer below; denied tuples already
	// returned above (issue #48: no wait, no churn).
	if s.approvalWait > 0 && cur != nil && IsPending(cur) {
		// The wait runs outside resolveSem, so it carries its own bound
		// (issue #57 review): a generously-sized wait semaphore caps how
		// many concurrent pollers the unauthenticated intake channel can
		// spawn. Over the cap, shed to the immediate deny + recorded-
		// reference answer — fail-closed, and the escalation stays recorded.
		select {
		case s.waitSem <- struct{}{}:
			defer func() { <-s.waitSem }()
			if resp := s.waitForApproval(ctx, ref, reason); resp != nil {
				return resp, nil
			}
		default:
			s.logger.Warn("approval wait capacity exhausted; answering deny without waiting",
				slog.String("ref", ref))
		}
	}
	return deny(fmt.Sprintf(GuidanceRecorded, ref), ref), nil
}

// authorizeCaller binds Resolve's self-asserted {namespace,
// serviceAccount} claims to the TokenReview-verified caller identity when
// one is present (issue #90, docs/PROCTOR-AUTH.md §2 AuthZ).
//
//   - No verified identity in the context (--auth-mode=off, or optional
//     with no token — the bridge path): claims stay accepted exactly as
//     before; returns no pod name.
//   - Verified ServiceAccount principal
//     (system:serviceaccount:<ns>:<sa>): req.Namespace and
//     req.ServiceAccount must match <ns>/<sa> exactly; a mismatch (or an
//     empty claim) is PermissionDenied — spoofed provenance is rejected,
//     not recorded. Returns the caller's pod name from the TokenReview
//     extra claims (PodNameExtraKey) for provenance, or "" when absent.
//   - Any other principal: PermissionDenied unless its username is on the
//     explicit allowlist (WithResolveCallerAllowlist; none by default).
func (s *Server) authorizeCaller(ctx context.Context, req *egressv1.ResolveRequest) (string, error) {
	id, ok := auth.IdentityFrom(ctx)
	if !ok {
		return "", nil
	}
	ns, sa, isSA := parseServiceAccountUser(id.User)
	if !isSA {
		if _, allowlisted := s.resolveAllowlist[id.User]; allowlisted {
			return "", nil
		}
		s.logger.Warn("Resolve caller is not a ServiceAccount principal; rejecting",
			slog.String("caller", id.User))
		return "", status.Errorf(codes.PermissionDenied,
			"Resolve: caller %q is not a ServiceAccount principal", id.User)
	}
	if req.GetNamespace() != ns || req.GetServiceAccount() != sa {
		s.logger.Warn("Resolve caller claims do not match the verified identity; rejecting",
			slog.String("caller", id.User),
			slog.String("claimed_namespace", req.GetNamespace()),
			slog.String("claimed_service_account", req.GetServiceAccount()))
		return "", status.Error(codes.PermissionDenied,
			"Resolve: request namespace/serviceAccount does not match the verified caller identity")
	}
	return firstExtraValue(id, PodNameExtraKey), nil
}

// parseServiceAccountUser splits a Kubernetes ServiceAccount username
// (system:serviceaccount:<ns>:<name>) into its namespace and service
// account. Anything else — wrong prefix, missing or empty components, a
// malformed username — is not a ServiceAccount principal (ok=false).
func parseServiceAccountUser(user string) (namespace, serviceAccount string, ok bool) {
	rest, found := strings.CutPrefix(user, serviceAccountUserPrefix)
	if !found {
		return "", "", false
	}
	ns, sa, found := strings.Cut(rest, ":")
	if !found || ns == "" || sa == "" {
		return "", "", false
	}
	return ns, sa, true
}

// firstExtraValue returns the first value of the UserInfo extra claim key,
// or "" when the claim is absent.
func firstExtraValue(id *auth.Identity, key string) string {
	vs := id.Extra[key]
	if len(vs) == 0 {
		return ""
	}
	return vs[0]
}

// waitForApproval implements approve-during-hold (issue #57): block up to
// min(s.approvalWait, caller deadline - approvalDeliveryMargin) (issue #71)
// watching the committed escalation CR for the
// pending->approved (or pending->denied) transition, polling the store —
// the Kubernetes API is the single source of truth and approvals are
// resourceVersion-guarded writes, so the observation follows the same state
// semantics the decision point's cache relies on.
//
//   - approved in time (spec.approvedBy set) ⇒ the allow HINT: Allowed=true
//     plus the CR reference and reason. The hint is advisory — the decision
//     point re-validates against its own informer-backed cache before
//     honoring it, so intake stays a hint-giver, never the enforcement
//     authority.
//   - denied in time ⇒ the #48 deny answer referencing the denial record.
//   - window elapsed (s.approvalWait, clamped to the caller's remaining
//     deadline minus the delivery margin so the answer lands before the
//     caller gives up — issue #71), CR deleted, undecidable read, or
//     caller cancellation (gRPC cancels the server ctx on client
//     disconnect) ⇒ nil: the caller answers deny + the recorded reference
//     exactly as before. A deleted CR (e.g. reaped) and any read failure stop the wait
//     immediately rather than run out the window — there is no point
//     polling a dead or erroring CR. A cancelled caller gets no answer
//     delivered — its own side is already fail-closed to deny — and no
//     commit slot is held (the wait runs outside resolveSem).
func (s *Server) waitForApproval(ctx context.Context, ref, reason string) *egressv1.ResolveResponse {
	// ref is "namespace/name" (the canonical CR reference).
	ns, name, ok := strings.Cut(ref, "/")
	if !ok || ns == "" || name == "" {
		return nil
	}
	// observe reports (resp, keepWatching): keepWatching is true only while
	// the CR is still pending; any terminal or undecidable outcome stops the
	// wait immediately, and resp (nil for deny-as-today) is the answer.
	observe := func() (*egressv1.ResolveResponse, bool) {
		obj, err := s.store.Get(ctx, ns, name)
		switch {
		case err != nil:
			if notFound(err) {
				return nil, false // deleted (e.g. reaped): stop waiting, deny as today
			}
			s.logger.Warn("approval wait: CR read failed; answering as recorded",
				slog.String("ref", ref), slog.String("error", err.Error()))
			return nil, false // undecidable: stop waiting, deny as today
		case IsDenied(obj):
			s.logger.Info("escalation denied during hold; answering deny referencing the denial record",
				slog.String("ref", Ref(obj)))
			return &egressv1.ResolveResponse{
				Allowed:       false,
				Reason:        reason,
				Guidance:      fmt.Sprintf(GuidanceDenied, Ref(obj)),
				EscalationRef: Ref(obj),
			}, false
		case !IsPending(obj):
			s.logger.Info("escalation approved during hold; answering allow hint (decision point re-validates)",
				slog.String("ref", Ref(obj)))
			return &egressv1.ResolveResponse{
				Allowed:       true,
				Reason:        proctor.ReasonAllowedEscalation,
				Guidance:      fmt.Sprintf(GuidanceApproved, Ref(obj)),
				EscalationRef: Ref(obj),
			}, false
		}
		return nil, true // still pending: keep watching
	}
	if resp, keep := observe(); !keep {
		return resp // transition landed, or stop waiting per observe
	}
	// Issue #71: clamp the window to the caller's remaining deadline so
	// the wait never structurally outlives the caller's hold — a hold
	// shorter than s.approvalWait used to mean "approval wait abandoned:
	// caller gone" on every request. ctx.Done() remains the hard bail-out
	// for genuine disconnects; this clamp only bounds the wait itself.
	wait := s.approvalWait
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= approvalDeliveryMargin {
			// The caller gives up before a waited-for answer could be
			// delivered: stop waiting and answer deny + recorded reference
			// right now instead.
			return nil
		}
		if clamped := remaining - approvalDeliveryMargin; clamped < wait {
			wait = clamped
		}
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	ticker := time.NewTicker(s.approvalPoll)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			// Caller disconnected (or its hold deadline hit): stop. Nothing
			// else to do — the commit slot is already released and the
			// caller's side fails closed to deny.
			s.logger.Warn("approval wait abandoned: caller gone",
				slog.String("ref", ref), slog.String("error", ctx.Err().Error()))
			return nil
		case <-timer.C:
			return nil // window elapsed: deny + recorded reference as today
		case <-ticker.C:
			if resp, keep := observe(); !keep {
				return resp
			}
		}
	}
}

// commitEscalation commits the pending escalation CR for {host, ns, sa},
// reusing the deterministic-name CR when one is already open (dedup),
// reaping a lapsed one first, and short-circuiting on a terminal denied
// CR — whether recorded under the deterministic name or under another
// intake door (never delete-and-recreate a denial, issue #48). It returns
// the CR reference, the outcome (committed|reused|denied), and the CR as
// observed/committed at this point (the approve-during-hold wait uses it to
// tell a still-pending CR from a settled reuse; nil only when nothing was
// observed alongside an error).
func (s *Server) commitEscalation(ctx context.Context, host string, req *egressv1.ResolveRequest, podName string) (ref, outcome string, cur *unstructured.Unstructured, err error) {
	name := escalationCRName(host, req.GetNamespace(), req.GetServiceAccount())
	existing, gerr := s.store.Get(ctx, req.GetNamespace(), name)
	switch {
	case gerr == nil && IsDenied(existing):
		// Terminal denied state (issues #46/#48): this tuple's
		// escalation was explicitly rejected — it is NOT a lapse and
		// must never be delete-and-recreated (that would re-open the
		// escalation path forever). Reuse the denied CR as the
		// reference; Resolve answers deny referencing it without a
		// re-commit. The reaper spares denied CRs, so this record
		// stands until an operator deletes it.
		return Ref(existing), OutcomeDenied, existing, nil
	case gerr != nil && !notFound(gerr):
		return "", "", nil, fmt.Errorf("look up escalation CR: %w", gerr)
	}

	// Cross-door denied scan (issue #48): a terminal denial blocks this
	// tuple under ANY name — most notably an /egress-request comment-path
	// denial (egress-req-*, the same {host, ns, sa} input under a different
	// prefix) or an operator-written denied CR — so Resolve must not commit
	// a fresh pending escalation and notify for an explicitly rejected tuple.
	// This runs before the lapse/reopen branches below so a lapsed or
	// open record can never mask a denial; the deterministic-name Get above
	// stays the fast path for the common same-door repeat.
	denied, derr := s.findDeniedCovering(ctx, host, req.GetNamespace(), req.GetServiceAccount())
	if derr != nil {
		return "", "", nil, derr
	}
	if denied != nil {
		return Ref(denied), OutcomeDenied, denied, nil
	}

	if existing != nil {
		switch {
		case !IsPending(existing):
			if exp, ok := Expiry(existing); ok && !s.now().Before(exp) {
				// Approved but the grant has lapsed: enforcement denies and no
				// one will approve this record again (approve refuses an
				// already-approved CR), so reusing it would permanently wedge
				// re-escalation for this tuple. Delete it (resourceVersion
				// precondition: a concurrent mutation — e.g. a re-approval —
				// makes the lapse decision stale, so reuse instead) and fall
				// through to commit a fresh pending escalation, reopening the
				// escalation path.
				s.logger.Info("deleting lapsed approved escalation to re-open escalation path",
					slog.String("ref", Ref(existing)))
				if derr := s.store.DeleteIfUnchanged(ctx, existing.GetNamespace(), existing.GetName(), existing.GetResourceVersion()); derr != nil && !notFound(derr) {
					if conflict(derr) {
						return Ref(existing), OutcomeReused, existing, nil
					}
					return "", "", nil, fmt.Errorf("delete lapsed approved escalation %s: %w", Ref(existing), derr)
				}
			} else {
				// Already approved and still within its TTL: the grant (if
				// any) is enforced by the decision point locally; the initial
				// answer policy is still deny, and the existing CR is the
				// reference. An undecidable expiry falls here too (fail safe:
				// never delete a record whose lapse cannot be established).
				return Ref(existing), OutcomeReused, existing, nil
			}
		default:
			if exp, ok := Expiry(existing); ok && !s.now().Before(exp) {
				// Lapsed pending escalation: reap it and commit a fresh one
				// (a new creationTimestamp restarts the TTL window). The
				// delete carries a resourceVersion precondition: if the CR
				// changed concurrently (e.g. an approval committed between
				// this read and the delete), the lapsed decision is stale —
				// never destroy the changed state; reuse the CR instead.
				s.logger.Info("reaping lapsed pending escalation",
					slog.String("ref", Ref(existing)))
				if derr := s.store.DeleteIfUnchanged(ctx, existing.GetNamespace(), existing.GetName(), existing.GetResourceVersion()); derr != nil && !notFound(derr) {
					if conflict(derr) {
						// The RV precondition failed: the CR changed concurrently
						// (e.g. an operator transitioned it pending->denied
						// between the read above and this delete). Re-fetch so a
						// terminal denial landing in the race window is reported
						// as a denied hit, never as a normal reused escalation.
						if cur, gerr := s.store.Get(ctx, existing.GetNamespace(), existing.GetName()); gerr == nil && IsDenied(cur) {
							return Ref(cur), OutcomeDenied, cur, nil
						}
						return Ref(existing), OutcomeReused, existing, nil
					}
					return "", "", nil, fmt.Errorf("reap lapsed escalation %s: %w", Ref(existing), derr)
				}
			} else {
				// Open pending escalation: reuse it (debounce).
				return Ref(existing), OutcomeReused, existing, nil
			}
		}
	}

	obj, err := s.pendingCR(host, req, name, podName)
	if err != nil {
		return "", "", nil, err
	}
	if _, cerr := s.store.Create(ctx, obj); cerr != nil {
		if alreadyExists(cerr) {
			// Lost a create race for the same deterministic name: reuse the
			// winner's CR rather than fanning out. Re-check its state: if the
			// winner is a terminal denied CR (e.g. an operator denied the
			// tuple while this commit was in flight), report a denied hit —
			// not a reused/recorded escalation (issue #48 invariant).
			if got, rerr := s.store.Get(ctx, req.GetNamespace(), name); rerr == nil {
				if IsDenied(got) {
					return Ref(got), OutcomeDenied, got, nil
				}
				return Ref(got), OutcomeReused, got, nil
			}
		}
		return "", "", nil, fmt.Errorf("commit escalation CR: %w", cerr)
	}
	return obj.GetNamespace() + "/" + obj.GetName(), OutcomeCommitted, obj, nil
}

// findDeniedCovering scans the namespace for a terminal denied CR —
// recorded under any name (egress-esc-*, egress-req-*, or operator-written)
// — whose host patterns cover host within the tuple's scope. Denial is
// terminal per-tuple, not per-name (issue #48): it blocks re-escalation
// through every intake door while the record stands. Host matching reuses
// coversRequest, so a "*.example.com" denial covers "api.example.com"
// symmetrically with the comment path. Only denials block: lapsed pending
// or approved records are not cross-door blockers.
//
// This scan (and its symmetric counterparts in Approve and findCovering)
// is best-effort, not transactional: it runs pre-commit, and a covering
// denial committed after the scan but before the RV-guarded write — e.g.
// an operator denying egress-req-* while an approval of the same tuple's
// escalation commits in flight — is invisible to that write. Closing that
// cross-door window would require one of: (a) a multi-CR transaction —
// unavailable, the Kubernetes API has none; (b) a post-commit denial
// re-scan — relocates the race rather than closing it; (c) per-tuple
// serialization (e.g. a Lease lock) — cross-process cost disproportionate
// to an operator-vs-operator race window. The accepted posture is
// documented best-effort: exact within a CR (RV-guarded writes),
// best-effort across doors. Airtight cross-door denial is out of scope
// here; it would take a new milestone (and likely a new issue) to justify
// one of the remedies above.
func (s *Server) findDeniedCovering(ctx context.Context, host, namespace, serviceAccount string) (*unstructured.Unstructured, error) {
	objs, err := s.store.List(ctx, namespace, "")
	if err != nil {
		return nil, fmt.Errorf("scan for covering denied CR: %w", err)
	}
	for _, obj := range objs {
		if obj != nil && IsDenied(obj) && coversRequest(obj, host, serviceAccount) {
			return obj, nil
		}
	}
	return nil, nil
}

// pendingCR builds the pending EgressGrant CR for one escalation. The spec
// satisfies the CRD invariants (ttl, requestedBy, reason, hosts split) and
// the proctor.NewGrant invariants; approvedBy is deliberately absent so the
// CR is pending (IsPending) and can never be enforced as a grant.
func (s *Server) pendingCR(host string, req *egressv1.ResolveRequest, name, podName string) (*unstructured.Unstructured, error) {
	// Caller-controlled fields are clamped to the CRD's maxLength limits so
	// the Create cannot be rejected for oversized strings (which would lose
	// the only operator-visible escalation record).
	reason := clampString(fmt.Sprintf("cannot decide: %s", req.GetReason()), maxReasonLen)
	if dp := req.GetDecisionPointId(); dp != "" {
		suffix := fmt.Sprintf(" (decision-point %s)", dp)
		if len(reason)+len(suffix) > maxReasonLen {
			suffix = clampString(suffix, maxReasonLen-len(reason))
		}
		reason += suffix
	}
	// Pod provenance (issue #90): the TokenReview-verified pod name rides
	// alongside the decision-point id so operators can attribute the
	// escalation to a specific replica pod.
	if pod := podName; pod != "" {
		suffix := fmt.Sprintf(" (pod %s)", pod)
		if len(reason)+len(suffix) > maxReasonLen {
			suffix = clampString(suffix, maxReasonLen-len(reason))
		}
		reason += suffix
	}
	requestedBy := clampString(req.GetNamespace()+"/"+req.GetServiceAccount(), maxRequestedByLen)
	// Validate through the same constructor the decision core uses, so a
	// malformed escalation can never be committed (fail closed on writes).
	if _, err := proctor.NewGrant(proctor.EgressGrant{
		Hosts:          []string{host},
		Namespace:      req.GetNamespace(),
		ServiceAccount: req.GetServiceAccount(),
		ExpiresAt:      s.now().Add(s.pendingTT),
		Justification:  reason,
		RequestedBy:    requestedBy,
	}); err != nil {
		return nil, fmt.Errorf("escalation spec invalid: %w", err)
	}
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "egress.agentrunner.dev/v1alpha1",
		"kind":       "EgressGrant",
		"metadata": map[string]any{
			"name":      name,
			"namespace": req.GetNamespace(),
			"labels":    map[string]any{EscalationLabel: "true"},
		},
		"spec": map[string]any{
			"ttl":         s.pendingTT.String(),
			"requestedBy": requestedBy,
			"reason":      reason,
			"scope":       map[string]any{"serviceAccount": req.GetServiceAccount()},
			"hosts": map[string]any{
				"agentJustifiable": []any{host},
			},
		},
	}}
	return obj, nil
}

// clampString truncates s to at most maxRunes runes (the CRD's maxLength
// counts characters/runes, not bytes), never splitting a rune.
func clampString(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes])
}

// ReapExpiredPending deletes pending escalation CRs whose TTL has lapsed
// (or whose expiry is not decidable — fail closed: garbage pending records
// go too). Approved grants are never touched; neither are denied CRs
// (spec.state=denied is a terminal, deliberate record — reaping it would
// let a denied tuple silently re-open, issue #48). Expiry is re-checked
// against now at reap time. Returns the number of CRs reaped.
func ReapExpiredPending(ctx context.Context, store Store, now time.Time, logger *slog.Logger) (int, error) {
	if logger == nil {
		logger = slog.Default()
	}
	objs, err := store.List(ctx, "", EscalationLabel)
	if err != nil {
		return 0, fmt.Errorf("list escalations for reap: %w", err)
	}
	reaped := 0
	for _, obj := range objs {
		if IsDenied(obj) {
			continue // terminal denial record: never reaped (issue #48)
		}
		if !IsPending(obj) {
			continue
		}
		exp, ok := Expiry(obj)
		if ok && now.Before(exp) {
			continue // still open
		}
		// Delete with a precondition on the resourceVersion observed at list
		// time: a concurrent mutation (e.g. an approval committing between
		// this read and the delete) makes the lapsed decision stale — skip
		// the CR, never destroy the changed state (fail closed for the
		// operator-approved grant and its audit record).
		if err := store.DeleteIfUnchanged(ctx, obj.GetNamespace(), obj.GetName(), obj.GetResourceVersion()); err != nil {
			if notFound(err) {
				continue
			}
			if conflict(err) {
				logger.Info("skipped reap: escalation changed concurrently (e.g. just approved)",
					slog.String("ref", Ref(obj)))
				continue
			}
			logger.Warn("failed to reap lapsed escalation",
				slog.String("ref", Ref(obj)), slog.String("error", err.Error()))
			continue
		}
		reaped++
		logger.Info("reaped lapsed pending escalation", slog.String("ref", Ref(obj)))
	}
	return reaped, nil
}
