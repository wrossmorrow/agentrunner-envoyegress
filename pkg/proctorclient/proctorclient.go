// Package proctorclient is a minimal, stable Go client for the central
// proctor's EgressService Approve/Deny admin RPCs
// (proto/egress/v1/egress.proto), intended for external control-plane apps
// (e.g. session-hub in interactive-coding-kubernetes) that approve or deny
// egress escalations without writing EgressGrant CRs directly.
//
// # Transport and credentials
//
// The client speaks gRPC over TLS only: the caller supplies the proctor CA
// bundle (caFile) and a file holding an audience-scoped projected
// ServiceAccount token for the agentrunner-egress-proctor audience
// (tokenFile). The token is attached to every RPC as an
// Authorization: Bearer credential and is RE-READ from disk on every call,
// so kubelet's periodic projected-token rotation (~hourly, well before the
// expirationSeconds bound) is picked up seamlessly without restarting the
// caller — mirroring the credential contract documented in
// docs/PROCTOR-AUTH.md §2 ("Per-RPC credentials over TLS"). Bearer tokens
// are never sent without TLS verifying the proctor's certificate against
// caFile.
//
// # Usage and fail-closed error semantics
//
//	// client blocks up to ctx for the channel to become ready; a bad CA,
//	// an unreachable proctor, or an expired deadline all fail at Dial
//	// rather than surfacing later as mysterious RPC errors.
//	client, err := proctorclient.Dial(ctx,
//		"agentrunner-envoyegress.agentrunner-egress.svc:8443",
//		"/etc/proctor-ca/ca.crt", "/var/run/secrets/proctor-token/token")
//	if err != nil {
//		return err
//	}
//	defer client.Close()
//
//	res, err := client.Approve(ctx, proctorclient.ApproveParams{
//		EscalationRef: "agents-run/grant-abc123",
//		ApprovedBy:    "octocat",
//		TTL:          4 * time.Hour,
//	})
//
// Callers must treat every error as "the escalation was NOT approved/denied
// by this call" — the client never retries and never fabricates success.
// Errors are wrapped so both the status code and the underlying cause stay
// inspectable (Code unwraps through fmt.Errorf %w chains); see the
// method docs for the status codes external approvers should expect from
// the proctor's hard-gated Approve/Deny path (docs/PROCTOR-AUTH.md §3.5).
//
// # Import boundary
//
// This package is consumed by EXTERNAL repositories only. No package under
// cmd/ or internal/ may import it (a test in this package enforces that):
// in-repo components build their own channels (internal/proctorsrv,
// internal/intake), and pulling this package into an image would force
// images/*/Dockerfile changes past TestDockerfilesCopyAllImportedSource.
package proctorclient

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	egressv1 "github.com/wrossmorrow/agentrunner-envoyegress/gen/egress/v1"
)

// MaxTTL is the hard cap on an approval TTL, matching the EgressGrant CRD's
// CEL maximum (168h). The proctor re-validates server-side; the client
// rejects larger values up front so a misconfigured caller fails locally
// instead of burning an RPC.
const MaxTTL = 168 * time.Hour

// Client is a gRPC client for the central proctor's EgressService. It is
// safe for concurrent use by multiple goroutines (grpc.ClientConn is).
type Client struct {
	conn *grpc.ClientConn
	svc  egressv1.EgressServiceClient
}

// Dial opens a TLS-authenticated gRPC client for the proctor's escalation
// listener (addr is host:port, e.g. the agentrunner-envoyegress proctor
// Service on :8443).
//
//   - caFile is the PEM-encoded proctor CA bundle used to verify the
//     proctor's serving certificate (docs/PROCTOR-AUTH.md §3.1, e.g. the
//     proctor-ca ConfigMap's ca.crt). Plaintext is deliberately not an
//     option: Approve/Deny require TLS + --auth-mode=required on the
//     proctor, and a bearer token must never ride an unencrypted channel.
//   - tokenFile holds an audience-scoped projected ServiceAccount token.
//     The file must exist and be readable at Dial time, and its contents
//     are re-read on every RPC so kubelet token rotation works without a
//     restart.
//
// Dial blocks until the channel is ready (or fails) within ctx: an
// unreachable proctor, a certificate the CA bundle does not verify, or an
// expired ctx all return an error. Callers must close the client with
// Close when done.
func Dial(ctx context.Context, addr, caFile, tokenFile string) (*Client, error) {
	if addr == "" || caFile == "" || tokenFile == "" {
		return nil, errors.New("proctorclient: addr, caFile, and tokenFile are all required (the Approve/Deny channel is TLS-only)")
	}
	if _, err := os.ReadFile(tokenFile); err != nil {
		// Fail fast on a missing/unreadable projected token instead of
		// discovering it on the first RPC.
		return nil, fmt.Errorf("proctorclient: read bearer token file %q: %w", tokenFile, err)
	}
	tlsCreds, err := credentials.NewClientTLSFromFile(caFile, "")
	if err != nil {
		return nil, fmt.Errorf("proctorclient: load CA file %q: %w", caFile, err)
	}
	conn, err := grpc.NewClient(addr,
		grpc.WithTransportCredentials(tlsCreds),
		grpc.WithPerRPCCredentials(&fileToken{path: tokenFile}),
	)
	if err != nil {
		return nil, fmt.Errorf("proctorclient: dial proctor %q: %w", addr, err)
	}
	client := &Client{conn: conn, svc: egressv1.NewEgressServiceClient(conn)}
	if err := client.awaitReady(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return client, nil
}

// awaitReady blocks until the channel reports Ready, or fails. A first
// TransientFailure (handshake rejection, DNS/connection failure) is
// terminal for Dial: configuration mistakes must surface now, not as a
// mystery on the first Approve.
func (c *Client) awaitReady(ctx context.Context) error {
	c.conn.Connect()
	for {
		state := c.conn.GetState()
		if state == connectivity.Ready {
			return nil
		}
		if state == connectivity.TransientFailure {
			return fmt.Errorf("proctorclient: proctor channel failed to connect (check reachability and that caFile verifies the proctor certificate)")
		}
		if state == connectivity.Shutdown {
			return errors.New("proctorclient: proctor channel shut down while connecting")
		}
		if !c.conn.WaitForStateChange(ctx, state) {
			if ctx.Err() != nil {
				return fmt.Errorf("proctorclient: waiting for proctor channel: %w", ctx.Err())
			}
			return errors.New("proctorclient: proctor channel left connecting without becoming ready")
		}
	}
}

// Close tears down the underlying gRPC connection. It is safe to call
// exactly once, after which the Client must not be used.
func (c *Client) Close() error {
	return c.conn.Close()
}

// ApproveParams describes one Approve RPC. EscalationRef and ApprovedBy are
// required; TTL must be at least 1s (whole-second granularity) and at most
// MaxTTL (the CRD's CEL cap).
// Empty Hosts/AdminHosts/Source carry the escalation's own lists/provenance
// through (see proto/egress/v1/egress.proto).
type ApproveParams struct {
	// EscalationRef is "<namespace>/<name>" of the pending escalation CR.
	EscalationRef string
	// ApprovedBy is the human operator identity for chain-of-custody
	// (the TokenReview-verified ServiceAccount is recorded by the proctor
	// alongside it).
	ApprovedBy string
	// TTL is the grant duration; required, whole-second granularity (the
	// wire field is ttl_seconds; sub-second values are rejected up front),
	// capped at MaxTTL (168h).
	TTL time.Duration
	// Hosts optionally overrides the agent-justifiable host list.
	Hosts []string
	// AdminHosts optionally overrides the admin-only host list.
	AdminHosts []string
	// Source optionally records an approval reference (ticket/comment URL)
	// as the grant's provenance.
	Source string
}

// Approve transitions a pending escalation to an approved grant through the
// proctor's validated admin write path. A repeat Approve on an already
// approved escalation answers successfully with
// ApproveResponse.AlreadyApproved=true (idempotent), never an error.
//
// Expected status codes on error (inspect with Code):
//   - codes.FailedPrecondition: the proctor is not serving TLS +
//     --auth-mode=required (the write path is hard-gated off); the target
//     escalation is denied, lapsed, or not pending; or a covering denial
//     blocks the approval (an already-approved target answers OK with
//     AlreadyApproved instead, never an error);
//   - codes.PermissionDenied: the calling ServiceAccount lacks the `approve`
//     verb on egressgrants for the target (SubjectAccessReview);
//   - codes.InvalidArgument: e.g. TTL out of range, missing identity, or an
//     empty effective host list (a missing escalation_ref surfaces as
//     codes.Internal, never codes.NotFound);
//   - codes.Unauthenticated: the bearer token is expired/invalid;
//   - codes.Internal: store/commit failures — including a
//     missing/deleted escalation CR (the proctor never emits
//     codes.NotFound).
func (c *Client) Approve(ctx context.Context, p ApproveParams) (*egressv1.ApproveResponse, error) {
	ref, err := validateActor("Approve", p.EscalationRef, p.ApprovedBy)
	if err != nil {
		return nil, err
	}
	if p.TTL < time.Second {
		// The wire field is ttl_seconds: a positive sub-second TTL would
		// truncate to 0 and be rejected server-side. Reject it here so the
		// caller gets a clear local error (never round up — that would
		// silently extend the grant's lifetime).
		return nil, fmt.Errorf("proctorclient: Approve %s: TTL is required, at least 1s (whole-second granularity), and positive (grants have mandatory expiry)", ref)
	}
	if p.TTL > MaxTTL {
		return nil, fmt.Errorf("proctorclient: Approve %s: TTL %s exceeds the maximum %s", ref, p.TTL, MaxTTL)
	}
	resp, err := c.svc.Approve(ctx, &egressv1.ApproveRequest{
		EscalationRef: ref,
		ApprovedBy:    p.ApprovedBy,
		TtlSeconds:    int64(p.TTL.Seconds()),
		Hosts:         p.Hosts,
		AdminHosts:    p.AdminHosts,
		Source:        p.Source,
	})
	if err != nil {
		return nil, fmt.Errorf("proctorclient: Approve %s: %w", ref, err)
	}
	return resp, nil
}

// DenyParams describes one Deny RPC. EscalationRef and DeniedBy are
// required; Reason is optional (audit-only).
type DenyParams struct {
	// EscalationRef is "<namespace>/<name>" of the pending escalation CR.
	EscalationRef string
	// DeniedBy is the human operator identity, recorded in the denial audit
	// trail (log + metric).
	DeniedBy string
	// Reason is an optional denial note / source reference.
	Reason string
}

// Deny transitions a pending escalation to the terminal denied state
// (spec.state=denied). A repeat Deny on an already denied escalation is
// idempotent and answers successfully with no new commit.
//
// Expected status codes on error match Approve, with the `deny` verb in
// place of `approve` (see Approve). One difference: a codes.FailedPrecondition
// on Deny also fires when the target escalation is already APPROVED
// (approvals are terminal — denial is not a rewrite of history); repeat
// denials of an already-denied escalation are idempotent OK.
func (c *Client) Deny(ctx context.Context, p DenyParams) (*egressv1.DenyResponse, error) {
	ref, err := validateActor("Deny", p.EscalationRef, p.DeniedBy)
	if err != nil {
		return nil, err
	}
	resp, err := c.svc.Deny(ctx, &egressv1.DenyRequest{
		EscalationRef: ref,
		DeniedBy:      p.DeniedBy,
		Reason:        p.Reason,
	})
	if err != nil {
		return nil, fmt.Errorf("proctorclient: Deny %s: %w", ref, err)
	}
	return resp, nil
}

// Code reports the gRPC status code of an error returned by this package
// (it unwraps the fmt.Errorf %w chains the wrappers build), or
// codes.Unknown when err carries no status at all. This is the single clean
// classification point for callers; see the Approve method doc for what each
// code means (codes.FailedPrecondition — gate/lapsed/denied/not-pending/covering
// denial, codes.PermissionDenied — wrong RBAC, codes.Unauthenticated —
// rotated token rejected, codes.Internal — store failures including a
// deleted escalation; codes.NotFound is never emitted).
func Code(err error) codes.Code {
	if err == nil {
		return codes.OK
	}
	// status.FromError unwraps errors.As-style chains, so the wrapper's
	// fmt.Errorf %w context does not hide the server's status.
	st, _ := status.FromError(err)
	return st.Code()
}

// validateActor checks the two fields both admin RPCs require: an
// "<namespace>/<name>" escalation ref and a non-empty human identity.
func validateActor(op, ref, actor string) (string, error) {
	ns, name, ok := strings.Cut(ref, "/")
	if !ok || ns == "" || name == "" || strings.Contains(name, "/") {
		return "", fmt.Errorf("proctorclient: %s: escalation_ref %q must be \"<namespace>/<name>\"", op, ref)
	}
	if actor == "" {
		return "", fmt.Errorf("proctorclient: %s %s: %s is required (every grant transition is attributable to a human operator)", op, ref, actorField(op))
	}
	return ref, nil
}

func actorField(op string) string {
	if op == "Approve" {
		return "approved_by"
	}
	return "denied_by"
}

// fileToken is a grpc.PerRPCCredentials that reads the bearer token from a
// file on EVERY RPC. Re-reading (instead of caching at Dial) is the point:
// kubelet rotates projected ServiceAccount tokens in place (~hourly), and a
// cached token would wedge the caller into Unauthenticated when the old
// token expires. Fail-closed: an unreadable or empty token file aborts the
// RPC rather than sending a request without credentials.
type fileToken struct {
	path string
}

func (f *fileToken) GetRequestMetadata(_ context.Context, _ ...string) (map[string]string, error) {
	raw, err := os.ReadFile(f.path)
	if err != nil {
		return nil, fmt.Errorf("proctorclient: read bearer token file %q: %w", f.path, err)
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return nil, fmt.Errorf("proctorclient: bearer token file %q is empty", f.path)
	}
	return map[string]string{"authorization": "Bearer " + token}, nil
}

// RequireTransportSecurity is true: the bearer token may only ride a TLS
// connection (docs/PROCTOR-AUTH.md security invariant).
func (f *fileToken) RequireTransportSecurity() bool { return true }
