// Escalation hold path: when the Decider reports EGRESS_GRANT_REQUIRED (no
// static match, no covering grant), the decision point holds the request
// briefly and asks the central proctor to Resolve the {host, namespace,
// serviceAccount} tuple over gRPC (proto/egress/v1/egress.proto).
//
// Per docs/ARCHITECTURE.md ("Escalation protocol"):
//   - the hold is a blocking wait on denials only; allows never touch the
//     proctor;
//   - the hold duration must stay below Envoy's ext_proc stream timeout
//     (deploy/envoy/proctor-bootstrap.yaml pins grpc_service.timeout and
//     message_timeout above the default 30s hold), else the hold degrades
//     into a 504 instead of a clean 403;
//   - fail-open shipping: any escalation-call failure (proctor down, hold
//     timeout, non-OK) falls through to the ordinary structured 403 — an
//     escalation failure must never change the deny or the fail-closed
//     posture.
package proctorsrv

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/wrossmorrow/agentrunner-envoyegress/gen/egress/v1"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/policy"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/proctor"
)

// DefaultHoldDuration is the default escalation hold (ARCHITECTURE: "~30s,
// configurable, denials only"). The Envoy bootstrap's grpc_service.timeout
// and message_timeout must stay above it with margin.
const DefaultHoldDuration = 30 * time.Second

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
// SECURITY DEBT — HARD GATE for session B: the transport is plaintext
// (insecure credentials) and the proctor cannot verify which workload is
// asking. Today this degrades harmlessly to deny (the proctor serves no
// Resolve yet). Before the proctor ever honors Allowed=true, this channel
// needs mTLS (or at minimum SA-token authn plus a restrictive proctor
// ingress NetworkPolicy admitting only decision-point identities); until
// that gate is met the proctor side must stay deny-only. Plaintext must
// never carry live allow decisions.
func DialProctor(_ context.Context, addr string) (EscalationResolver, func() error, error) {
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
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
//   - Resolve error, non-OK, or hold deadline exceeded ⇒ return dec
//     unchanged (fail-open shipping: the ordinary structured 403 — an
//     escalation failure must never change the deny or the fail-closed
//     posture).
//   - allowed answer ⇒ allow with proctor.ReasonAllowedEscalation.
//   - deny answer ⇒ deny (same reason code) with escalation guidance
//     (back-off wording; DenyBody renders it unchanged).
func (e *EgressProcessor) escalate(parent context.Context, dec proctor.Decision, caller Caller) proctor.Decision {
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
		// Fail-open shipping: never change the deny on an escalation
		// failure; log and fall through to the ordinary 403.
		e.logger.Warn("escalation call failed; ordinary deny (fail-open shipping)",
			slog.String("host", dec.Host),
			slog.String("reason", dec.Reason),
			slog.String("error", err.Error()))
		return dec
	}
	if resp.GetAllowed() {
		return proctor.Decision{Decision: policy.Decision{
			Host:     dec.Host,
			Allowed:  true,
			Reason:   proctor.ReasonAllowedEscalation,
			Guidance: resp.GetGuidance(),
		}}
	}
	return proctor.Decision{Decision: policy.Decision{
		Host:     dec.Host,
		Reason:   dec.Reason,
		Guidance: escalationGuidance(resp),
	}}
}
