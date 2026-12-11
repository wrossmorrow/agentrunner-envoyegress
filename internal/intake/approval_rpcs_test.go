package intake

import (
	"context"
	"errors"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/wrossmorrow/agentrunner-envoyegress/gen/egress/v1"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/auth"
)

// Issue #91: the Approve/Deny RPC handlers are registered unconditionally
// but hard-gated (TLS + --auth-mode=required) and authorized per-RPC via
// SubjectAccessReview.

// fakeVerbChecker records the SubjectAccessReview inputs and returns a
// canned verdict; it stands in for *auth.Authorizer.
type fakeVerbChecker struct {
	allowed bool
	err     error
	calls   []sarCall
}

type sarCall struct {
	user      string
	groups    []string
	apiGroup  string
	resource  string
	namespace string
	name      string
	verb      string
}

func (f *fakeVerbChecker) CheckVerb(_ context.Context, user string, groups []string, _ map[string][]string, apiGroup, resource, namespace, name, verb string) (bool, error) {
	f.calls = append(f.calls, sarCall{user: user, groups: groups, apiGroup: apiGroup, resource: resource, namespace: namespace, name: name, verb: verb})
	if f.err != nil {
		return false, f.err
	}
	return f.allowed, nil
}

// fakeTokenReviewer authenticates every token as a fixed ServiceAccount
// identity, mirroring a successful TokenReview.
type fakeTokenReviewer struct{ user string }

func (f fakeTokenReviewer) Create(_ context.Context, _ *authenticationv1.TokenReview, _ metav1.CreateOptions) (*authenticationv1.TokenReview, error) {
	return &authenticationv1.TokenReview{
		Spec: authenticationv1.TokenReviewSpec{Audiences: []string{auth.DefaultAudience}},
		Status: authenticationv1.TokenReviewStatus{
			Authenticated: true,
			User:          authenticationv1.UserInfo{Username: f.user, Groups: []string{"system:authenticated"}},
		},
	}, nil
}

// verifiedCallerCtx runs the real auth interceptor (required mode) over a
// bearer-token call and returns the request context the handler would see:
// a TokenReview-verified identity, exactly as cmd/proctor serve wires it.
func verifiedCallerCtx(t *testing.T, user string) context.Context {
	t.Helper()
	authn := auth.NewAuthenticator(fakeTokenReviewer{user: user}, auth.DefaultAudience, auth.DefaultCacheTTL)
	icpt := auth.UnaryServerInterceptor(authn, auth.ModeRequired)
	md := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer test-token"))
	var got context.Context
	_, err := icpt(md, "req", nil, func(ctx context.Context, _ any) (any, error) {
		got = ctx
		return nil, nil
	})
	if err != nil || got == nil {
		t.Fatalf("interceptor: %v", err)
	}
	return got
}

func writeGateServer(t *testing.T, tlsConfigured bool, mode auth.Mode, checker VerbAuthorizer) (*Server, *fakeNotifier) {
	t.Helper()
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store := newFakeStore()
	store.seed(pendingCR("agents", "e1", "pypi.org", "24h", metav1.NewTime(base)))
	notifier := &fakeNotifier{}
	srv := NewServer(store, notifier, nil,
		WithApprovalWait(0),
		WithWriteRPCs(NewApprover(store, notifier, nil, WithApproverClock(func() time.Time { return base.Add(time.Hour) })), WriteGate{
			TLSConfigured: tlsConfigured,
			AuthMode:      mode,
			Authorizer:    checker,
		}))
	return srv, notifier
}

func TestApproveDenyRPCsHardGatedWithoutTLSAndRequiredMode(t *testing.T) {
	cases := []struct {
		name string
		tls  bool
		mode auth.Mode
	}{
		{name: "no TLS, mode off", tls: false, mode: auth.ModeOff},
		{name: "no TLS, mode required", tls: false, mode: auth.ModeRequired},
		{name: "TLS, mode off", tls: true, mode: auth.ModeOff},
		{name: "TLS, mode optional", tls: true, mode: auth.ModeOptional},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			checker := &fakeVerbChecker{allowed: true}
			srv, notifier := writeGateServer(t, tc.tls, tc.mode, checker)
			ctx := verifiedCallerCtx(t, "system:serviceaccount:tools:session-hub")

			_, err := srv.Approve(ctx, &egressv1.ApproveRequest{EscalationRef: "agents/e1", ApprovedBy: "admin-1", TtlSeconds: 3600})
			if status.Code(err) != codes.FailedPrecondition {
				t.Errorf("Approve = %v, want FailedPrecondition", err)
			}
			_, err = srv.Deny(ctx, &egressv1.DenyRequest{EscalationRef: "agents/e1", DeniedBy: "admin-1"})
			if status.Code(err) != codes.FailedPrecondition {
				t.Errorf("Deny = %v, want FailedPrecondition", err)
			}
			// The gate refuses before any identity/SAR/write work.
			if len(checker.calls) != 0 || len(notifier.approvals) != 0 || len(notifier.denials) != 0 {
				t.Error("gated call must not reach the authorizer or the write path")
			}
		})
	}
}

func TestApproveDenyRPCsRequireVerifiedIdentity(t *testing.T) {
	// Gate open (TLS + required) but the context carries no TokenReview
	// identity (e.g. the interceptor is not installed): fail closed as
	// Unauthenticated, before any SAR or write.
	checker := &fakeVerbChecker{allowed: true}
	srv, notifier := writeGateServer(t, true, auth.ModeRequired, checker)
	ctx := context.Background() // no bearer token, no identity

	_, err := srv.Approve(ctx, &egressv1.ApproveRequest{EscalationRef: "agents/e1", ApprovedBy: "admin-1", TtlSeconds: 3600})
	if status.Code(err) != codes.Unauthenticated {
		t.Errorf("Approve without identity = %v, want Unauthenticated", err)
	}
	_, err = srv.Deny(ctx, &egressv1.DenyRequest{EscalationRef: "agents/e1", DeniedBy: "admin-1"})
	if status.Code(err) != codes.Unauthenticated {
		t.Errorf("Deny without identity = %v, want Unauthenticated", err)
	}
	if len(checker.calls) != 0 || len(notifier.approvals) != 0 || len(notifier.denials) != 0 {
		t.Error("call without identity must not reach the authorizer or the write path")
	}
}

func TestApproveDenyRPCsSARVerdictMapping(t *testing.T) {
	user := "system:serviceaccount:tools:session-hub"
	t.Run("SAR denial maps to PermissionDenied", func(t *testing.T) {
		checker := &fakeVerbChecker{allowed: false}
		srv, notifier := writeGateServer(t, true, auth.ModeRequired, checker)
		ctx := verifiedCallerCtx(t, user)

		_, err := srv.Approve(ctx, &egressv1.ApproveRequest{EscalationRef: "agents/e1", ApprovedBy: "admin-1", TtlSeconds: 3600})
		if status.Code(err) != codes.PermissionDenied {
			t.Errorf("Approve = %v, want PermissionDenied", err)
		}
		_, err = srv.Deny(ctx, &egressv1.DenyRequest{EscalationRef: "agents/e1", DeniedBy: "admin-1"})
		if status.Code(err) != codes.PermissionDenied {
			t.Errorf("Deny = %v, want PermissionDenied", err)
		}
		if len(notifier.approvals) != 0 || len(notifier.denials) != 0 {
			t.Error("SAR-denied call must not reach the write path")
		}
		// The SAR is scoped to the target namespace/CR with the per-RPC verb.
		if len(checker.calls) != 2 {
			t.Fatalf("SAR calls = %d, want 2", len(checker.calls))
		}
		for i, want := range []struct{ verb, ns, name string }{
			{"approve", "agents", "e1"},
			{"deny", "agents", "e1"},
		} {
			c := checker.calls[i]
			if c.user != user || c.verb != want.verb || c.apiGroup != "egress.agentrunner.dev" ||
				c.resource != "egressgrants" || c.namespace != want.ns || c.name != want.name {
				t.Errorf("SAR call %d = %+v, want user=%s verb=%s ns=%s name=%s", i, c, user, want.verb, want.ns, want.name)
			}
		}
	})
	t.Run("SAR error fails closed as Internal", func(t *testing.T) {
		checker := &fakeVerbChecker{err: errors.New("apiserver is down")}
		srv, _ := writeGateServer(t, true, auth.ModeRequired, checker)
		ctx := verifiedCallerCtx(t, user)
		_, err := srv.Approve(ctx, &egressv1.ApproveRequest{EscalationRef: "agents/e1", ApprovedBy: "admin-1", TtlSeconds: 3600})
		if status.Code(err) != codes.Internal {
			t.Errorf("Approve = %v, want Internal", err)
		}
	})
	t.Run("nil authorizer fails closed as Internal", func(t *testing.T) {
		srv, _ := writeGateServer(t, true, auth.ModeRequired, nil)
		ctx := verifiedCallerCtx(t, user)
		_, err := srv.Deny(ctx, &egressv1.DenyRequest{EscalationRef: "agents/e1", DeniedBy: "admin-1"})
		if status.Code(err) != codes.Internal {
			t.Errorf("Deny = %v, want Internal", err)
		}
	})
}

func TestApproveRPCSuccessAndErrorMapping(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	user := "system:serviceaccount:tools:session-hub"

	newSrv := func(store *fakeStore, notifier *fakeNotifier) *Server {
		return NewServer(store, notifier, nil,
			WithApprovalWait(0),
			WithWriteRPCs(NewApprover(store, notifier, nil, WithApproverClock(func() time.Time { return base.Add(time.Hour) })), WriteGate{
				TLSConfigured: true,
				AuthMode:      auth.ModeRequired,
				Authorizer:    &fakeVerbChecker{allowed: true},
			}))
	}

	t.Run("happy path approves and records caller_sa", func(t *testing.T) {
		store := newFakeStore()
		store.seed(pendingCR("agents", "e1", "pypi.org", "24h", metav1.NewTime(base)))
		notifier := &fakeNotifier{}
		srv := newSrv(store, notifier)

		resp, err := srv.Approve(verifiedCallerCtx(t, user), &egressv1.ApproveRequest{
			EscalationRef: "agents/e1", ApprovedBy: "admin-1", TtlSeconds: 3600,
		})
		if err != nil {
			t.Fatalf("Approve: %v", err)
		}
		if resp.EscalationRef != "agents/e1" || resp.AlreadyApproved {
			t.Errorf("resp = %+v", resp)
		}
		obj, _ := store.Get(context.Background(), "agents", "e1")
		if IsPending(obj) {
			t.Error("CR must be approved, not pending")
		}
		// Chain-of-custody: the TokenReview-verified caller_sa lands in the
		// audit event alongside approved_by.
		if len(notifier.approvals) != 1 || notifier.approvals[0].CallerSA != user {
			t.Errorf("approval audit event = %+v", notifier.approvals)
		}
	})
	t.Run("repeat approve is idempotent success", func(t *testing.T) {
		store := newFakeStore()
		store.seed(approvedCR("agents", "e1", "pypi.org", "24h", metav1.NewTime(base), "admin-0"))
		notifier := &fakeNotifier{}
		srv := newSrv(store, notifier)

		resp, err := srv.Approve(verifiedCallerCtx(t, user), &egressv1.ApproveRequest{
			EscalationRef: "agents/e1", ApprovedBy: "admin-1", TtlSeconds: 3600,
		})
		if err != nil {
			t.Fatalf("repeat Approve must answer OK, got %v", err)
		}
		if !resp.AlreadyApproved || resp.EscalationRef != "agents/e1" {
			t.Errorf("resp = %+v, want already_approved", resp)
		}
	})
	t.Run("denied target maps to FailedPrecondition", func(t *testing.T) {
		store := newFakeStore()
		store.seed(deniedCR("agents", "e1", "pypi.org", "24h", metav1.NewTime(base)))
		srv := newSrv(store, &fakeNotifier{})
		_, err := srv.Approve(verifiedCallerCtx(t, user), &egressv1.ApproveRequest{
			EscalationRef: "agents/e1", ApprovedBy: "admin-1", TtlSeconds: 3600,
		})
		if status.Code(err) != codes.FailedPrecondition {
			t.Errorf("Approve on denied CR = %v, want FailedPrecondition", err)
		}
	})
	t.Run("lapsed target maps to FailedPrecondition", func(t *testing.T) {
		store := newFakeStore()
		store.seed(pendingCR("agents", "e1", "pypi.org", "24h", metav1.NewTime(base)))
		notifier := &fakeNotifier{}
		srv := NewServer(store, notifier, nil,
			WithApprovalWait(0),
			WithClock(func() time.Time { return base.Add(48 * time.Hour) }),
			WithWriteRPCs(NewApprover(store, notifier, nil, WithApproverClock(func() time.Time { return base.Add(48 * time.Hour) })), WriteGate{
				TLSConfigured: true,
				AuthMode:      auth.ModeRequired,
				Authorizer:    &fakeVerbChecker{allowed: true},
			}))
		_, err := srv.Approve(verifiedCallerCtx(t, user), &egressv1.ApproveRequest{
			EscalationRef: "agents/e1", ApprovedBy: "admin-1", TtlSeconds: 3600,
		})
		if status.Code(err) != codes.FailedPrecondition {
			t.Errorf("Approve on lapsed CR = %v, want FailedPrecondition", err)
		}
	})
	t.Run("invalid request maps to InvalidArgument", func(t *testing.T) {
		store := newFakeStore()
		store.seed(pendingCR("agents", "e1", "pypi.org", "24h", metav1.NewTime(base)))
		srv := newSrv(store, &fakeNotifier{})
		// ttl_seconds=0: the mandatory-TTL check fires.
		_, err := srv.Approve(verifiedCallerCtx(t, user), &egressv1.ApproveRequest{
			EscalationRef: "agents/e1", ApprovedBy: "admin-1",
		})
		if status.Code(err) != codes.InvalidArgument {
			t.Errorf("Approve with no TTL = %v, want InvalidArgument", err)
		}
	})
	t.Run("malformed escalation_ref is InvalidArgument", func(t *testing.T) {
		store := newFakeStore()
		srv := newSrv(store, &fakeNotifier{})
		_, err := srv.Approve(verifiedCallerCtx(t, user), &egressv1.ApproveRequest{
			EscalationRef: "no-slash", ApprovedBy: "admin-1", TtlSeconds: 3600,
		})
		if status.Code(err) != codes.InvalidArgument {
			t.Errorf("Approve with bad ref = %v, want InvalidArgument", err)
		}
	})
}

func TestDenyRPCSuccessAndErrorMapping(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	user := "system:serviceaccount:tools:session-hub"

	newSrv := func(store *fakeStore, notifier *fakeNotifier) *Server {
		return NewServer(store, notifier, nil,
			WithApprovalWait(0),
			WithWriteRPCs(NewApprover(store, notifier, nil), WriteGate{
				TLSConfigured: true,
				AuthMode:      auth.ModeRequired,
				Authorizer:    &fakeVerbChecker{allowed: true},
			}))
	}

	t.Run("happy path denies and records the audit trail", func(t *testing.T) {
		store := newFakeStore()
		store.seed(pendingCR("agents", "e1", "pypi.org", "24h", metav1.NewTime(base)))
		notifier := &fakeNotifier{}
		srv := newSrv(store, notifier)

		resp, err := srv.Deny(verifiedCallerCtx(t, user), &egressv1.DenyRequest{
			EscalationRef: "agents/e1", DeniedBy: "admin-1", Reason: "not a business need",
		})
		if err != nil {
			t.Fatalf("Deny: %v", err)
		}
		if resp.EscalationRef != "agents/e1" {
			t.Errorf("resp = %+v", resp)
		}
		obj, _ := store.Get(context.Background(), "agents", "e1")
		if !IsDenied(obj) {
			t.Error("CR must be in the terminal denied state")
		}
		if len(notifier.denials) != 1 || notifier.denials[0].DeniedBy != "admin-1" ||
			notifier.denials[0].Reason != "not a business need" || notifier.denials[0].CallerSA != user {
			t.Errorf("denial audit event = %+v", notifier.denials)
		}
	})
	t.Run("repeat deny is idempotent success", func(t *testing.T) {
		store := newFakeStore()
		store.seed(deniedCR("agents", "e1", "pypi.org", "24h", metav1.NewTime(base)))
		notifier := &fakeNotifier{}
		srv := newSrv(store, notifier)

		if _, err := srv.Deny(verifiedCallerCtx(t, user), &egressv1.DenyRequest{
			EscalationRef: "agents/e1", DeniedBy: "admin-1",
		}); err != nil {
			t.Fatalf("repeat Deny must answer OK, got %v", err)
		}
		if store.updates != 0 || len(notifier.denials) != 0 {
			t.Errorf("repeat Deny must not commit or notify (updates=%d denials=%d)", store.updates, len(notifier.denials))
		}
	})
	t.Run("approved target maps to FailedPrecondition", func(t *testing.T) {
		store := newFakeStore()
		store.seed(approvedCR("agents", "e1", "pypi.org", "24h", metav1.NewTime(base), "admin-0"))
		srv := newSrv(store, &fakeNotifier{})
		_, err := srv.Deny(verifiedCallerCtx(t, user), &egressv1.DenyRequest{
			EscalationRef: "agents/e1", DeniedBy: "admin-1",
		})
		if status.Code(err) != codes.FailedPrecondition {
			t.Errorf("Deny on approved CR = %v, want FailedPrecondition", err)
		}
	})
}

// Compile-time guard: the fake SAR checker satisfies the gate interface and
// the server keeps implementing the generated service (Approve/Deny are
// registered unconditionally — the gate answers, not the registration).
var (
	_ VerbAuthorizer               = (*fakeVerbChecker)(nil)
	_ egressv1.EgressServiceServer = (*Server)(nil)
)
