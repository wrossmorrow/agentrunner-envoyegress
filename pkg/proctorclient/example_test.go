package proctorclient_test

import (
	"context"
	"fmt"
	"log"
	"time"

	"google.golang.org/grpc/codes"

	"github.com/wrossmorrow/agentrunner-envoyegress/pkg/proctorclient"
)

// Example shows the intended wiring for an external approver app
// (e.g. session-hub): TLS against the proctor CA bundle, a projected
// ServiceAccount token read from its mounted (and kubelet-rotated) file,
// and fail-closed error handling — every error means "not approved/denied",
// and each expected status code maps to a distinct operator response.
//
// Token rotation: the token file (/var/run/secrets/proctor-token/token) is
// re-read on EVERY RPC by the client, so kubelet's ~hourly in-place
// rotation of the projected token is picked up seamlessly — never restart
// the app to refresh credentials, and never cache the token elsewhere.
func Example() {
	ctx := context.Background()

	client, err := proctorclient.Dial(ctx,
		"agentrunner-envoyegress.agentrunner-egress.svc:8443",
		"/etc/proctor-ca/ca.crt",
		"/var/run/secrets/proctor-token/token",
	)
	if err != nil {
		// Bad CA, missing/unreadable token file, or unreachable proctor.
		// Fail closed: refuse to serve approvals rather than run
		// unauthenticated.
		log.Fatalf("proctorclient.Dial: %v", err)
	}
	defer func() { _ = client.Close() }()

	res, err := client.Approve(ctx, proctorclient.ApproveParams{
		EscalationRef: "agents-run/grant-abc123", // "<namespace>/<name>" of the pending EgressGrant CR
		ApprovedBy:    "octocat",                 // human identity for chain-of-custody
		TTL:           4 * time.Hour,             // required, capped at proctorclient.MaxTTL (168h)
		Source:        "https://github.com/org/repo/pull/42#issuecomment-1",
	})
	if err != nil {
		// Fail-closed semantics: err != nil means the escalation was NOT
		// approved by this call — never treat an error as success.
		switch proctorclient.Code(err) {
		case codes.PermissionDenied:
			fmt.Println("this ServiceAccount lacks the 'approve' verb; check the approver RoleBinding")
		case codes.FailedPrecondition:
			fmt.Println("proctor is locked down (TLS + --auth-mode=required), or the escalation is denied/lapsed/not pending, or a covering denial blocks the approval")
		case codes.Unauthenticated:
			fmt.Println("projected token rejected (expired or wrong audience); it will be retried automatically after kubelet rotates it")
		case codes.Internal:
			// The proctor never emits codes.NotFound: a deleted/missing
			// escalation CR fails as an Internal store error.
			fmt.Println("escalation no longer exists or the proctor failed to commit the approval; check the CR state")
		default:
			fmt.Printf("approve failed: %v\n", err)
		}
		return
	}
	if res.GetAlreadyApproved() {
		fmt.Println("already approved (idempotent)")
		return
	}
	fmt.Println("approved:", res.GetEscalationRef())
}
