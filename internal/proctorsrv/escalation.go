// Escalation hold path: when the Decider reports EGRESS_GRANT_REQUIRED (no
// static match, no covering grant) or EGRESS_GRANT_EXPIRED (a covering grant
// that has lapsed — the reopen path re-commits a fresh pending escalation,
// issue #73), the decision point holds the request briefly and asks the
// central proctor to Resolve the {host, namespace, serviceAccount} tuple
// over gRPC (proto/egress/v1/egress.proto).
//
// Per docs/ARCHITECTURE.md ("Escalation protocol"):
//   - the hold is a blocking wait on denials only; allows never touch the
//     proctor;
//   - the hold duration must stay below Envoy's ext_proc stream timeout
//     (deploy/envoy/proctor-bootstrap.yaml pins grpc_service.timeout and
//     message_timeout above the default 30s hold), else the hold degrades
//     into a 504 instead of a clean 403;
//   - fail-open shipping: any escalation-call failure (proctor down,
//     non-OK) falls through to the ordinary structured 403 — an escalation
//     failure must never change the deny or the fail-closed posture. A
//     DeadlineExceeded from Resolve is the exception (issue #71): the hold
//     window elapsed after a possible commit, so the deny keeps the
//     escalation back-off guidance instead of degrading to the plain
//     /egress-request text.
//
// Concurrency bound (issue #35): holds are bounded by a small semaphore
// (DefaultMaxConcurrentHolds slots). When every slot is in flight the hold
// is SKIPPED and the ordinary structured 403 answers immediately — the hold
// is best-effort by contract, so skipping it preserves fail-open shipping.
// Blast radius, stated precisely: allows short-circuit before the hold (the
// Decider answers statically or from a covering grant), so the bound never
// weakens the allow path; under a hostile retry loop the bound only caps
// denial-path throughput and proctor load, not enforcement of static rules.
//
// Approve-during-hold (issue #57): the intake side of Resolve waits out the
// hold window watching the committed pending EgressGrant for the
// pending->approved transition and answers Allowed=true + ref when a human
// approves in time. The decision point treats that answer as a HINT, not a
// verdict: on Allowed=true it re-runs Decider.Evaluate against its
// informer-backed cache and allows only when the cache independently
// contains a valid approved grant for {host, namespace, serviceAccount}
// (ReasonAllowedEscalationApproved).
//
// SECURITY DEBT — RESOLVED (issue #93, closing #33): while the
// decision-point→proctor channel was plaintext, this re-validation was the
// hard gate that kept an impersonated/MITM'd proctor harmless: its
// Allowed=true was (and remains) a wake-up-and-revalidate nudge only, and a
// disagreeing cache falls through to the ordinary deny path. As of issue
// #93 the channel is mandatorily authenticated — DialProctor refuses
// plaintext dials and always dials TLS + projected-SA-token Bearer against
// a proctor running --auth-mode=required — so remote identity can no longer
// be forged. The local re-validation is KEPT anyway: the decision-point's
// cache remains the only enforcement authority, and the hint-not-verdict
// posture means a misconfigured or downgraded proctor can still never grant
// egress on its say-so. Do not reintroduce a plaintext dial or promote
// Allowed=true to an authoritative verdict without an explicit design.
//
// KNOWN LIMITATION — hold is not yet tied to the ext_proc stream lifecycle.
// The hold context should abort when the client disconnects / the Envoy
// stream cancels, but the ext_proc SDK (envoy-extproc-sdk-go v0.4.0) cannot
// surface stream cancellation to a RequestProcessor: RequestContext carries
// no Go context, and the server loop blocks inside phase processing, so it
// only observes srv.Context().Done() between phases — a cancellation that
// lands mid-hold is invisible to the handler until the hold returns. Until
// the SDK exposes a per-request context, the bounded semaphore above is the
// interim mitigation (a cancelled stream's slot frees at the hold deadline,
// not earlier); the escalation machinery itself already honors ctx.Done
// end-to-end — and so does the intake side: gRPC cancels the server context
// when the caller disconnects or the hold deadline passes, which stops the
// approval wait there (issue #57), so wiring a stream context later needs no
// further changes here beyond passing it into escalate's parent.
package proctorsrv

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/wrossmorrow/agentrunner-envoyegress/gen/egress/v1"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/policy"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/proctor"
)

// DefaultHoldDuration is the default escalation hold (ARCHITECTURE: "~30s,
// configurable, denials only"). The Envoy bootstrap's grpc_service.timeout
// and message_timeout must stay above it with margin.
const DefaultHoldDuration = 30 * time.Second

// DefaultMaxConcurrentHolds caps the number of escalation holds in flight
// per decision-point instance (issue #35). Each hold pins one ext_proc
// stream handler for up to the hold duration; without a bound, a retry
// storm of denied requests saturates decision-point capacity. The value is
// deliberately small: holds are best-effort (skipped when exhausted), and
// N concurrent holds are already N in-flight proctor Resolve calls, so the
// cap doubles as a load-shedding bound on the proctor.
const DefaultMaxConcurrentHolds = 8

const (
	// EscalationDenyGuidanceTemplate renders the DenyBody guidance for a
	// denial whose escalation was recorded (ResolveResponse.escalation_ref
	// set). Rendered into policy.Decision.Guidance so the 403 body keeps
	// the ratified `<REASON_CODE>: <host>. <guidance>.` shape; the back-off
	// wording is required: each retry re-holds a decision-point stream, so a
	// naive retry loop could pin decision-point capacity. No trailing
	// period — DenyBody appends it.
	EscalationDenyGuidanceTemplate = "escalation recorded as %s; retry shortly with exponential backoff"
	// EscalationDenyGuidanceFallback is the guidance when the proctor
	// answered deny without an escalation reference or guidance of its own.
	EscalationDenyGuidanceFallback = "request was held for escalation review; retry shortly with exponential backoff"
)

// EscalationResolver is the escalation RPC surface to the central proctor.
// It is satisfied by the generated egressv1.EgressServiceClient; tests use
// fakes.
type EscalationResolver interface {
	Resolve(ctx context.Context, in *egressv1.ResolveRequest, opts ...grpc.CallOption) (*egressv1.ResolveResponse, error)
}

// DialProctor opens a gRPC connection to the central proctor's
// EgressService (addr is host:port, e.g. the deploy/proctor-service.yaml
// ClusterIP on 8443) and returns a resolver plus a closer. grpc.NewClient
// does not dial eagerly: a proctor that is down surfaces as a Resolve
// error, which the hold path treats as fail-open (ordinary deny).
//
// The dial is mandatorily authenticated (issue #93, closing #33; docs/
// PROCTOR-AUTH.md §2): tls.CAFile verifies the proctor's serving
// certificate over TLS (re-read on rotation) and tls.TokenFile is attached
// as a per-RPC Bearer (re-read per RPC for kubelet rotation). A CA-less
// (plaintext) dial is refused — there is no migration-bridge fallback
// anymore, so cmd/decision-point requires --proctor-ca and --proctor-token
// whenever --proctor-address is set.
//
// Verdict semantics are unchanged by the dial being authenticated: a
// proctor's Allowed=true is still a hint re-validated against the local
// grant cache (see escalate), and any dial/Resolve failure fails open to
// the ordinary structured 403.
func DialProctor(_ context.Context, addr string, tls ProctorTLS) (EscalationResolver, func() error, error) {
	opts, err := tls.dialOptions()
	if err != nil {
		return nil, nil, fmt.Errorf("dial proctor %q: %w", addr, err)
	}
	conn, err := grpc.NewClient(addr, opts...)
	if err != nil {
		return nil, nil, fmt.Errorf("dial proctor %q: %w", addr, err)
	}
	return egressv1.NewEgressServiceClient(conn), conn.Close, nil
}

// escalationGuidance picks the guidance text for an escalation denial:
// prefer the proctor's pass-through guidance (the proto contract: the
// decision point passes it through rather than inventing its own text),
// then a rendered escalation reference, then the back-off fallback.
func escalationGuidance(resp *egressv1.ResolveResponse) string {
	if g := resp.GetGuidance(); g != "" {
		return g
	}
	if ref := resp.GetEscalationRef(); ref != "" {
		return fmt.Sprintf(EscalationDenyGuidanceTemplate, ref)
	}
	return EscalationDenyGuidanceFallback
}

// escalate implements the hold: block up to e.hold on Resolve, then turn
// the answer into a Decision.
//
//   - no free hold slot (concurrency bound, issue #35) ⇒ return dec
//     unchanged without calling Resolve: the ordinary structured 403 answers
//     immediately (the hold is best-effort; fail-open shipping preserved).
//   - DeadlineExceeded from Resolve (issue #71): the hold window elapsed
//     after a possible commit, so answer deny (same reason code) with the
//     back-off fallback guidance — no EscalationRef is fabricated (the
//     header stays omitted per the x-agentrunner-egress-escalation
//     contract).
//   - other Resolve error / non-OK (e.g. proctor down, parent cancellation
//     — see the package note on the SDK limitation) ⇒ return dec unchanged
//     (fail-open shipping: the ordinary structured 403 — an escalation
//     failure must never change the deny or the fail-closed posture).
//   - allowed answer ⇒ HINT, not verdict (issue #57): re-run the Decider
//     against the informer-backed cache and allow only when the cache
//     independently contains a valid approved grant for the tuple
//     (proctor.ReasonAllowedEscalationApproved). A disagreeing cache falls
//     through to the ordinary deny path below — the channel is
//     authenticated since issue #93 (closing #33), but the re-validation
//     stays as defense-in-depth: enforcement is the decision-point's own
//     cache, never a remote say-so.
//   - deny answer ⇒ deny (same reason code) with the escalation guidance
//     (back-off wording; DenyBody renders it unchanged) and the
//     structured EscalationRef from ResolveResponse.escalation_ref.
//   - unconfirmed hint (issue #57 recheck disagrees, e.g. informer lag) ⇒
//     deny (same reason code) with the back-off fallback guidance: the
//     proctor's Allowed=true guidance ("was approved; the request may
//     proceed") must never ride a deny — it would contradict the 403 and
//     drop the back-off wording the protocol relies on to avoid hold-slot
//     retry storms.
func (e *EgressProcessor) escalate(parent context.Context, dec proctor.Decision, caller Caller) proctor.Decision {
	// Bounded concurrency: never queue — a denied request with no free
	// hold slot skips the hold and denies immediately, so a retry storm
	// sheds load instead of pinning streams behind each other.
	select {
	case e.holdSem <- struct{}{}:
		defer func() { <-e.holdSem }()
	default:
		e.logger.Warn("escalation hold slots exhausted; ordinary deny (bounded holds)",
			slog.String("host", dec.Host),
			slog.String("reason", dec.Reason),
			slog.Int("max_concurrent_holds", cap(e.holdSem)))
		return dec
	}

	holdCtx, cancel := context.WithTimeout(parent, e.hold)
	defer cancel()

	resp, err := e.escalation.Resolve(holdCtx, &egressv1.ResolveRequest{
		Host:            dec.Host,
		Namespace:       caller.Namespace,
		ServiceAccount:  caller.ServiceAccount,
		Reason:          dec.Reason,
		DecisionPointId: e.decisionPointID,
	})
	if err != nil {
		if status.Code(err) == codes.DeadlineExceeded {
			// Issue #71: the hold window elapsed after a possible commit —
			// the escalation is likely recorded — so keep the escalation
			// semantics: deny (same reason code) with the back-off fallback
			// guidance instead of degrading to the plain /egress-request
			// text. Never fabricate an EscalationRef: the
			// x-agentrunner-egress-escalation header stays omitted on
			// Resolve errors.
			e.logger.Warn("escalation hold window elapsed; denying with escalation guidance",
				slog.String("host", dec.Host),
				slog.String("reason", dec.Reason),
				slog.String("error", err.Error()))
			return proctor.Decision{Decision: policy.Decision{
				Host:     dec.Host,
				Reason:   dec.Reason,
				Guidance: EscalationDenyGuidanceFallback,
			}}
		}
		// Fail-open shipping: never change the deny on an escalation
		// failure; log and fall through to the ordinary 403.
		e.logger.Warn("escalation call failed; ordinary deny (fail-open shipping)",
			slog.String("host", dec.Host),
			slog.String("reason", dec.Reason),
			slog.String("error", err.Error()))
		return dec
	}
	if resp.GetAllowed() {
		// Issue #57, half 1: a remote Allowed=true is never enforcement
		// authority. Treat it as a hint and re-validate locally: allow only
		// when the informer-backed cache independently contains a valid
		// approved grant for the tuple (an approval that landed during the
		// hold shows up here). The channel is authenticated since issue
		// #93 (closing #33), but this re-validation is deliberately kept:
		// the decision-point's cache is the only enforcement authority.
		recheck := e.decider.Evaluate(proctor.Request{
			Namespace:      caller.Namespace,
			ServiceAccount: caller.ServiceAccount,
			Host:           dec.Host,
		})
		if recheck.Allowed {
			e.logger.Info("escalation allow hint confirmed by local cache; allowing",
				slog.String("host", dec.Host),
				slog.String("caller_namespace", caller.Namespace),
				slog.String("caller_service_account", caller.ServiceAccount))
			return proctor.Decision{Decision: policy.Decision{
				Host:     dec.Host,
				Allowed:  true,
				Reason:   proctor.ReasonAllowedEscalationApproved,
				Guidance: resp.GetGuidance(),
			}}
		}
		e.logger.Warn("escalation allow hint not confirmed by local cache; denying (hint, not verdict)",
			slog.String("host", dec.Host),
			slog.String("reason", dec.Reason))
		return proctor.Decision{Decision: policy.Decision{
			Host:     dec.Host,
			Reason:   dec.Reason,
			Guidance: EscalationDenyGuidanceFallback,
		}}
	}
	return proctor.Decision{
		Decision: policy.Decision{
			Host:     dec.Host,
			Reason:   dec.Reason,
			Guidance: escalationGuidance(resp),
		},
		// Structured escalation ref for the
		// x-agentrunner-egress-escalation header (never parsed out of
		// the guidance prose).
		EscalationRef: resp.GetEscalationRef(),
	}
}
