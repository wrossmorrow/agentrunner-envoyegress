// Approve/Deny RPC handlers on EgressService (issue #91, docs/PROCTOR-AUTH.md
// §3.5): external apps (e.g. session-hub) route human approvals/denials
// through the proctor's validated write path (Approver: covering-denial
// scan, proctor.NewGrant invariants, commit-then-notify) instead of writing
// EgressGrant CRs directly.
//
// The handlers are registered unconditionally (they are part of the service
// surface the proto defines) but hard-gated: every call answers
// FailedPrecondition unless the proctor serves the escalation listener over
// TLS AND runs --auth-mode=required. Only then does a TokenReview-verified
// caller identity exist in the request context (internal/auth's interceptor),
// and only then may the per-RPC SubjectAccessReview run: the caller must
// hold the `approve` (or `deny`) verb on egress.agentrunner.dev/egressgrants
// scoped to the target namespace/CR — otherwise PermissionDenied. There are
// zero hardcoded ServiceAccount names anywhere: approver membership is
// standard Kubernetes RoleBinding/ClusterRoleBinding data (deploy/rbac.yaml
// ships ClusterRole/agentrunner-envoyegress-approver, unbound by default).
//
// Error mapping (pinned by issue #91):
//   - Approve: ErrAlreadyApproved -> OK with already_approved=true (repeat
//     approvals are idempotent diagnostics, not errors); ErrDenied,
//     ErrLapsed, ErrNotPending -> FailedPrecondition; ErrInvalidRequest ->
//     InvalidArgument; anything else (store/commit failures) -> Internal.
//   - Deny: repeat denials are idempotent inside Approver.Deny (OK);
//     ErrAlreadyApproved (the target is approved — approvals are terminal)
//     -> FailedPrecondition; ErrInvalidRequest -> InvalidArgument; anything
//     else -> Internal.
//
// Chain-of-custody (issue #91 item 5): the TokenReview-verified caller
// ServiceAccount is recorded in the audit trail (approval/denial log lines +
// metrics) alongside approved_by/denied_by. It is NOT written to the CR:
// the EgressGrant schema carries no caller/denial fields, and adding one
// would require a config/crd change (automerge-blocked) — flagged for
// reviewers in the issue.
package intake

import (
	"context"
	"errors"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/wrossmorrow/agentrunner-envoyegress/gen/egress/v1"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/auth"
)

// VerbAuthorizer is the SubjectAccessReview surface the Approve/Deny gate
// needs; *auth.Authorizer satisfies it. It exists so the gate is testable
// without a Kubernetes API server.
type VerbAuthorizer interface {
	CheckVerb(ctx context.Context, user string, groups []string, extra map[string][]string, apiGroup, resource, namespace, name, verb string) (bool, error)
}

// WriteGate is the hard gate configuration for the Approve/Deny RPCs
// (issue #91): the RPCs answer FailedPrecondition unless the escalation
// listener serves TLS and --auth-mode=required. The Authorizer delegates
// per-RPC authorization to Kubernetes RBAC via SubjectAccessReview; a nil
// Authorizer fails closed (Internal) when the rest of the gate is open.
type WriteGate struct {
	// TLSConfigured mirrors whether --tls-cert/--tls-key are set: a bearer
	// identity must never have been verified over a plaintext listener.
	TLSConfigured bool
	// AuthMode is the --auth-mode setting from cmd/proctor serve.
	AuthMode auth.Mode
	// Authorizer runs the SubjectAccessReview checks (approve/deny verbs on
	// egress.agentrunner.dev/egressgrants).
	Authorizer VerbAuthorizer
}

// WithWriteRPCs wires the Approve/Deny RPC path (issue #91): approver is the
// validated admin write path the RPCs delegate to, gate is the hard-gate
// configuration. Passing neither keeps the pre-#91 behavior (the RPCs still
// exist on the service surface and answer FailedPrecondition — an unwired
// gate is not an open one).
func WithWriteRPCs(approver *Approver, gate WriteGate) ServerOption {
	return func(s *Server) {
		s.approver = approver
		s.writeGate = gate
	}
}

// Approve transitions a pending escalation CR to an approved grant through
// the admin write path (Approver.Approve). Hard-gated (see the file doc):
// FailedPrecondition unless TLS + --auth-mode=required; the TokenReview-
// verified caller must hold `approve` on the target CR (SubjectAccessReview,
// otherwise PermissionDenied).
//
// A repeat Approve on an already-approved escalation answers OK with
// already_approved=true (idempotent diagnostic), never an error.
func (s *Server) Approve(ctx context.Context, req *egressv1.ApproveRequest) (*egressv1.ApproveResponse, error) {
	id, namespace, name, ref, err := s.authorizeWrite(ctx, req.GetEscalationRef(), "approve")
	if err != nil {
		return nil, err
	}
	ttl := time.Duration(req.GetTtlSeconds()) * time.Second
	_, aerr := s.approver.Approve(ctx, ApproveRequest{
		Namespace:  namespace,
		Name:       name,
		ApprovedBy: req.GetApprovedBy(),
		TTL:        ttl,
		Hosts:      req.GetHosts(),
		AdminHosts: req.GetAdminHosts(),
		Source:     req.GetSource(),
		CallerSA:   id.User, // TokenReview-verified, for the audit trail
	})
	if aerr != nil {
		if errors.Is(aerr, ErrAlreadyApproved) {
			// Idempotent repeat: the escalation is already approved. The
			// CR is terminal-approved; surface the signal, not an error.
			return &egressv1.ApproveResponse{EscalationRef: ref, AlreadyApproved: true}, nil
		}
		return nil, mapWriteError(aerr, ref)
	}
	return &egressv1.ApproveResponse{EscalationRef: ref}, nil
}

// Deny transitions a pending escalation CR to the terminal denied state
// through the admin write path (Approver.Deny). Same hard gate as Approve,
// with the `deny` verb. Repeat Deny on an already-denied escalation is an
// idempotent OK (no new commit); denying an approved escalation is refused
// (approvals are terminal) with FailedPrecondition.
func (s *Server) Deny(ctx context.Context, req *egressv1.DenyRequest) (*egressv1.DenyResponse, error) {
	id, namespace, name, ref, err := s.authorizeWrite(ctx, req.GetEscalationRef(), "deny")
	if err != nil {
		return nil, err
	}
	_, derr := s.approver.Deny(ctx, DenyRequest{
		Namespace: namespace,
		Name:      name,
		DeniedBy:  req.GetDeniedBy(),
		Reason:    req.GetReason(),
		CallerSA:  id.User, // TokenReview-verified, for the audit trail
	})
	if derr != nil {
		return nil, mapWriteError(derr, ref)
	}
	return &egressv1.DenyResponse{EscalationRef: ref}, nil
}

// authorizeWrite runs the full hard gate for one Approve/Deny RPC:
//
//  1. Hard gate: TLS configured AND --auth-mode=required, otherwise
//     FailedPrecondition (the write surface must never open on a plaintext
//     or best-effort-authenticated listener).
//  2. Identity: the TokenReview-verified caller from the auth interceptor
//     (with the gate open, every call carries one — mode required rejects
//     tokenless calls — but a missing identity fails closed as
//     Unauthenticated anyway).
//  3. Target: escalation_ref parses as "<namespace>/<name>"
//     (InvalidArgument otherwise).
//  4. Authorization: SubjectAccessReview for verb on
//     egress.agentrunner.dev/egressgrants scoped to the target
//     namespace/CR (PermissionDenied on a deny verdict, Internal on an API
//     error — fail closed). No hardcoded ServiceAccount names anywhere.
//
// It returns the verified identity, the parsed namespace/name, and the
// canonical CR reference for responses.
func (s *Server) authorizeWrite(ctx context.Context, escalationRef, verb string) (*auth.Identity, string, string, string, error) {
	if s == nil || s.approver == nil || s.store == nil || s.notifier == nil {
		return nil, "", "", "", status.Error(codes.Internal, "intake: approval RPC path not wired")
	}
	if !s.writeGate.TLSConfigured || s.writeGate.AuthMode != auth.ModeRequired {
		rpcName := "Approve"
		if verb == "deny" {
			rpcName = "Deny"
		}
		return nil, "", "", "", status.Errorf(codes.FailedPrecondition,
			"%s RPC requires TLS (--tls-cert/--tls-key) and --auth-mode=required on the proctor", rpcName)
	}
	id, ok := auth.IdentityFrom(ctx)
	if !ok {
		return nil, "", "", "", status.Error(codes.Unauthenticated, "no TokenReview-verified caller identity")
	}
	namespace, name, ok := strings.Cut(escalationRef, "/")
	if !ok || namespace == "" || name == "" {
		return nil, "", "", "", status.Errorf(codes.InvalidArgument, "escalation_ref must be <namespace>/<name> (got %q)", escalationRef)
	}
	if s.writeGate.Authorizer == nil {
		// Fail closed: with the transport gate open but no reviewer wired,
		// authorization is undecidable.
		return nil, "", "", "", status.Error(codes.Internal, "intake: SubjectAccessReview authorizer not wired")
	}
	allowed, aerr := s.writeGate.Authorizer.CheckVerb(ctx, id.User, id.Groups, id.Extra,
		egressGrantGVR.Group, egressGrantGVR.Resource, namespace, name, verb)
	if aerr != nil {
		return nil, "", "", "", status.Errorf(codes.Internal, "authorization review failed: %v", aerr)
	}
	if !allowed {
		return nil, "", "", "", status.Errorf(codes.PermissionDenied,
			"caller %q lacks the %q verb on %s/%s in namespace %q", id.User, verb, egressGrantGVR.Group, egressGrantGVR.Resource, namespace)
	}
	return id, namespace, name, namespace + "/" + name, nil
}

// mapWriteError maps an Approver.Approve/Deny error onto a gRPC code (issue
// #91 pinned mapping): state-machine refusals (ErrDenied, ErrLapsed,
// ErrNotPending, ErrAlreadyApproved — the latter only reaches Deny, the
// Approve handler short-circuits it to already_approved=true) are
// FailedPrecondition, request-shaped rejections (ErrInvalidRequest) are
// InvalidArgument, and anything else (store/commit failures) is Internal.
func mapWriteError(err error, ref string) error {
	switch {
	case errors.Is(err, ErrAlreadyApproved), errors.Is(err, ErrDenied), errors.Is(err, ErrLapsed), errors.Is(err, ErrNotPending):
		return status.Errorf(codes.FailedPrecondition, "%s: %v", ref, err)
	case errors.Is(err, ErrInvalidRequest):
		return status.Errorf(codes.InvalidArgument, "%s: %v", ref, err)
	default:
		return status.Errorf(codes.Internal, "%s: %v", ref, err)
	}
}
