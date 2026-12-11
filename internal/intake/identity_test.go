package intake

import (
	"context"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/wrossmorrow/agentrunner-envoyegress/internal/auth"
)

// identityReviewer is a TokenReviewer stub answering a fixed identity for
// any token, so tests can drive the real auth.UnaryServerInterceptor and
// exercise the full token -> identity -> Resolve identity-binding path.
type identityReviewer struct {
	user  string
	extra map[string][]string
}

func (r identityReviewer) extraValue() map[string]authenticationv1.ExtraValue {
	out := make(map[string]authenticationv1.ExtraValue, len(r.extra))
	for k, v := range r.extra {
		out[k] = authenticationv1.ExtraValue(v)
	}
	return out
}

func (r identityReviewer) Create(_ context.Context, _ *authenticationv1.TokenReview, _ metav1.CreateOptions) (*authenticationv1.TokenReview, error) {
	return &authenticationv1.TokenReview{
		Status: authenticationv1.TokenReviewStatus{
			Authenticated: true,
			User: authenticationv1.UserInfo{
				Username: r.user,
				Extra:    r.extraValue(),
			},
		},
	}, nil
}

// ctxWithIdentity runs the real TokenReview interceptor over a bearer-token
// context and returns the context the handler sees (identity bound by
// auth.UnaryServerInterceptor), so the tests exercise the same identity
// plumbing the interceptor installs in production.
func ctxWithIdentity(t *testing.T, user string, extra map[string][]string) context.Context {
	t.Helper()
	a := auth.NewAuthenticator(identityReviewer{user: user, extra: extra}, auth.DefaultAudience, 0)
	ic := auth.UnaryServerInterceptor(a, auth.ModeOptional)
	md := metadata.Pairs("authorization", "Bearer test-token")
	var handlerCtx context.Context
	_, err := ic(metadata.NewIncomingContext(context.Background(), md), nil, nil,
		func(ctx context.Context, _ any) (any, error) {
			handlerCtx = ctx
			return nil, nil
		})
	if err != nil {
		t.Fatalf("interceptor: %v", err)
	}
	if _, ok := auth.IdentityFrom(handlerCtx); !ok {
		t.Fatal("interceptor must bind a verified identity into the context")
	}
	return handlerCtx
}

// Issue #90: a matching verified ServiceAccount identity lets the call
// proceed exactly as the tokenless path does (escalation recorded, deny
// answer with a reference).
func TestResolveMatchingIdentityProceeds(t *testing.T) {
	store := newFakeStore()
	notifier := &fakeNotifier{}
	srv := NewServer(store, notifier, nil, WithApprovalWait(0))

	ctx := ctxWithIdentity(t, "system:serviceaccount:agents:builder", nil)
	resp, err := srv.Resolve(ctx, resolveReq("pypi.org", "agents", "builder"))
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if resp.GetAllowed() {
		t.Fatal("answer policy must still deny")
	}
	if resp.GetEscalationRef() == "" {
		t.Fatalf("matching identity must record the escalation, got %+v", resp)
	}
	if store.count() != 1 || len(notifier.escalations) != 1 {
		t.Fatalf("expected one committed CR and one notification, got %d CRs, %d events", store.count(), len(notifier.escalations))
	}
}

// Issue #90: spoofed or mismatched claims are rejected with
// PermissionDenied and never recorded.
func TestResolveMismatchedIdentityRejected(t *testing.T) {
	for _, tc := range []struct {
		name      string
		identity  string
		namespace string
		sa        string
	}{
		{"namespace mismatch", "system:serviceaccount:agents:builder", "other", "builder"},
		{"service account mismatch", "system:serviceaccount:agents:builder", "agents", "other"},
		{"both mismatch", "system:serviceaccount:agents:builder", "other", "other"},
		{"empty claims", "system:serviceaccount:agents:builder", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := newFakeStore()
			notifier := &fakeNotifier{}
			srv := NewServer(store, notifier, nil, WithApprovalWait(0))
			ctx := ctxWithIdentity(t, tc.identity, nil)

			_, err := srv.Resolve(ctx, resolveReq("pypi.org", tc.namespace, tc.sa))
			if status.Code(err) != codes.PermissionDenied {
				t.Fatalf("err = %v, want PermissionDenied", err)
			}
			if store.count() != 0 {
				t.Fatalf("rejected caller must not commit a CR, got %d", store.count())
			}
			if len(notifier.escalations) != 0 {
				t.Fatalf("rejected caller must not notify, got %+v", notifier.escalations)
			}
		})
	}
}

// Issue #90: non-ServiceAccount principals are rejected unless explicitly
// allowlisted (none by default).
func TestResolveNonSAIdentityRejectedUnlessAllowlisted(t *testing.T) {
	newSrv := func(opts ...ServerOption) (*Server, *fakeStore, *fakeNotifier) {
		store := newFakeStore()
		notifier := &fakeNotifier{}
		srv := NewServer(store, notifier, nil, append([]ServerOption{WithApprovalWait(0)}, opts...)...)
		return srv, store, notifier
	}

	// Default (no allowlist): a human/user principal is PermissionDenied.
	srv, store, notifier := newSrv()
	ctx := ctxWithIdentity(t, "alice", nil)
	if _, err := srv.Resolve(ctx, resolveReq("pypi.org", "agents", "builder")); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("non-SA principal must be rejected, got err=%v", err)
	}
	if store.count() != 0 || len(notifier.escalations) != 0 {
		t.Fatal("rejected principal must not record anything")
	}

	// Malformed ServiceAccount usernames are not SA principals either.
	for _, user := range []string{"system:serviceaccount:agents", "system:serviceaccount::builder", "system:serviceaccount:agents:"} {
		srv, store, _ := newSrv()
		ctx := ctxWithIdentity(t, user, nil)
		if _, err := srv.Resolve(ctx, resolveReq("pypi.org", "agents", "builder")); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("malformed SA username %q must be rejected, got err=%v", user, err)
		}
		if store.count() != 0 {
			t.Fatalf("malformed SA username %q must not record anything", user)
		}
	}

	// Explicit allowlist: the same principal is let through.
	srv, store, notifier = newSrv(WithResolveCallerAllowlist("alice"))
	ctx = ctxWithIdentity(t, "alice", nil)
	if _, err := srv.Resolve(ctx, resolveReq("pypi.org", "agents", "builder")); err != nil {
		t.Fatalf("allowlisted principal must pass, got %v", err)
	}
	if store.count() != 1 || len(notifier.escalations) != 1 {
		t.Fatalf("allowlisted principal must record the escalation, got %d CRs", store.count())
	}
}

// Issue #90 (verification bullet 3): the no-token bridge path
// (--auth-mode=off|optional with no bearer token) is unchanged — a plain
// context with no identity behaves exactly as it did before.
func TestResolveNoIdentityUnchanged(t *testing.T) {
	store := newFakeStore()
	notifier := &fakeNotifier{}
	srv := NewServer(store, notifier, nil, WithApprovalWait(0))

	resp, err := srv.Resolve(context.Background(), resolveReq("pypi.org", "agents", "builder"))
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if resp.GetEscalationRef() == "" || store.count() != 1 {
		t.Fatalf("tokenless path must record as before, got resp=%+v crs=%d", resp, store.count())
	}
	if notifier.escalations[0].PodName != "" {
		t.Errorf("tokenless path must not invent a pod name, got %q", notifier.escalations[0].PodName)
	}
}

// Issue #90 (requested change 2): the TokenReview pod-name claim enriches
// the escalation provenance alongside the decision-point id — both in the
// notification event and in the committed CR's reason.
func TestResolvePodNameProvenance(t *testing.T) {
	store := newFakeStore()
	notifier := &fakeNotifier{}
	srv := NewServer(store, notifier, nil, WithApprovalWait(0))

	ctx := ctxWithIdentity(t, "system:serviceaccount:agents:builder", map[string][]string{
		PodNameExtraKey: {"builder-pod-7f9c"},
	})
	req := resolveReq("pypi.org", "agents", "builder")
	req.DecisionPointId = "dp-1"
	if _, err := srv.Resolve(ctx, req); err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	if len(notifier.escalations) != 1 {
		t.Fatalf("expected 1 notification, got %+v", notifier.escalations)
	}
	if got := notifier.escalations[0].PodName; got != "builder-pod-7f9c" {
		t.Errorf("event PodName = %q, want builder-pod-7f9c", got)
	}
	if got := notifier.escalations[0].DecisionPointID; got != "dp-1" {
		t.Errorf("event DecisionPointID = %q, want dp-1", got)
	}

	objs, _ := store.List(context.Background(), "", EscalationLabel)
	if len(objs) != 1 {
		t.Fatalf("expected 1 CR, got %d", len(objs))
	}
	reason, _, _ := unstructured.NestedString(objs[0].Object, "spec", "reason")
	if !strings.Contains(reason, "(decision-point dp-1)") || !strings.Contains(reason, "(pod builder-pod-7f9c)") {
		t.Errorf("CR reason = %q, want the decision-point and pod provenance", reason)
	}
}

// TestParseServiceAccountUser covers the username split directly.
func TestParseServiceAccountUser(t *testing.T) {
	for _, tc := range []struct {
		user, ns, sa string
		ok           bool
	}{
		{"system:serviceaccount:agents:builder", "agents", "builder", true},
		{"system:serviceaccount:a:b:c", "a", "b:c", true},
		{"alice", "", "", false},
		{"system:serviceaccount:agents", "", "", false},
		{"system:serviceaccount::builder", "", "", false},
		{"system:serviceaccount:agents:", "", "", false},
	} {
		ns, sa, ok := parseServiceAccountUser(tc.user)
		if ok != tc.ok || ns != tc.ns || sa != tc.sa {
			t.Errorf("parseServiceAccountUser(%q) = (%q, %q, %v), want (%q, %q, %v)",
				tc.user, ns, sa, ok, tc.ns, tc.sa, tc.ok)
		}
	}
}
