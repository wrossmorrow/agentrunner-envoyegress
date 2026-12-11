package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// fakeReviewer is a controllable TokenReviewer recording every request.
type fakeReviewer struct {
	resp     *authenticationv1.TokenReview
	err      error
	requests []*authenticationv1.TokenReview
}

func (f *fakeReviewer) Create(_ context.Context, in *authenticationv1.TokenReview, _ metav1.CreateOptions) (*authenticationv1.TokenReview, error) {
	f.requests = append(f.requests, in)
	if f.err != nil {
		return nil, f.err
	}
	return f.resp, nil
}

// fakeSARReviewer is a controllable SubjectAccessReviewer recording every request.
type fakeSARReviewer struct {
	resp     *authorizationv1.SubjectAccessReview
	err      error
	requests []*authorizationv1.SubjectAccessReview
}

func (f *fakeSARReviewer) Create(_ context.Context, in *authorizationv1.SubjectAccessReview, _ metav1.CreateOptions) (*authorizationv1.SubjectAccessReview, error) {
	f.requests = append(f.requests, in)
	if f.err != nil {
		return nil, f.err
	}
	return f.resp, nil
}

func authenticatedReview(user string, groups []string, extra map[string][]string) *authenticationv1.TokenReview {
	ev := map[string]authenticationv1.ExtraValue{}
	for k, v := range extra {
		ev[k] = authenticationv1.ExtraValue(v)
	}
	return &authenticationv1.TokenReview{
		Status: authenticationv1.TokenReviewStatus{
			Authenticated: true,
			User: authenticationv1.UserInfo{
				Username: user,
				Groups:   groups,
				Extra:    ev,
			},
		},
	}
}

func deniedReview() *authenticationv1.TokenReview {
	return &authenticationv1.TokenReview{Status: authenticationv1.TokenReviewStatus{Authenticated: false}}
}

func withBearer(token string) context.Context {
	return metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+token))
}

func passthroughHandler(ctx context.Context, _ any) (any, error) {
	if id, ok := IdentityFrom(ctx); ok {
		return id.User, nil
	}
	return "anon", nil
}

func newTestAuthenticator(r TokenReviewer) *Authenticator {
	a := NewAuthenticator(r, DefaultAudience, DefaultCacheTTL)
	return a
}

func TestValidateMode(t *testing.T) {
	for _, ok := range []string{"off", "optional", "required"} {
		if err := ValidateMode(ok); err != nil {
			t.Errorf("ValidateMode(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{"", "On", "REQUIRED", "true"} {
		if err := ValidateMode(bad); err == nil {
			t.Errorf("ValidateMode(%q) = nil, want error", bad)
		}
	}
}

func TestInterceptorOffPassesThroughWithoutReview(t *testing.T) {
	r := &fakeReviewer{}
	a := newTestAuthenticator(r)
	i := UnaryServerInterceptor(a, ModeOff)
	got, err := i(withBearer("tok"), "req", nil, passthroughHandler)
	if err != nil || got != "anon" {
		t.Fatalf("off mode with token: got (%v, %v), want (anon, nil)", got, err)
	}
	if len(r.requests) != 0 {
		t.Fatalf("off mode must not submit TokenReviews, got %d", len(r.requests))
	}
}

func TestInterceptorOptionalNoTokenBehavesAsToday(t *testing.T) {
	r := &fakeReviewer{}
	a := newTestAuthenticator(r)
	i := UnaryServerInterceptor(a, ModeOptional)
	got, err := i(context.Background(), "req", nil, passthroughHandler)
	if err != nil || got != "anon" {
		t.Fatalf("optional without token: got (%v, %v), want (anon, nil)", got, err)
	}
	if len(r.requests) != 0 {
		t.Fatalf("optional without token must not submit TokenReviews, got %d", len(r.requests))
	}
}

func TestInterceptorVerifiesBearerAndPropagatesIdentity(t *testing.T) {
	r := &fakeReviewer{resp: authenticatedReview("system:serviceaccount:runners:decision-point", []string{"system:authenticated"}, map[string][]string{"authentication.kubernetes.io/pod-name": {"dp-1"}})}
	a := newTestAuthenticator(r)
	i := UnaryServerInterceptor(a, ModeOptional)

	var seen string
	capture := func(ctx context.Context, _ any) (any, error) {
		id, ok := IdentityFrom(ctx)
		if !ok {
			t.Fatal("verified token must carry an identity in context")
		}
		seen = id.User
		return "ok", nil
	}
	if _, err := i(withBearer("tok"), "req", nil, capture); err != nil {
		t.Fatalf("optional with valid token: %v", err)
	}
	if seen != "system:serviceaccount:runners:decision-point" {
		t.Fatalf("identity user = %q", seen)
	}
	if len(r.requests) != 1 {
		t.Fatalf("want 1 TokenReview, got %d", len(r.requests))
	}
	// The review must be audience-scoped to the configured audience and
	// carry the raw token (the API server validates it, not us).
	spec := r.requests[0].Spec
	if got := strings.Join(spec.Audiences, ","); got != DefaultAudience {
		t.Errorf("TokenReview audiences = %q, want %q", got, DefaultAudience)
	}
	if spec.Token != "tok" {
		t.Errorf("TokenReview spec token = %q, want the raw bearer token", spec.Token)
	}
}

func TestInterceptorRequiredRejectsTokenlessCall(t *testing.T) {
	r := &fakeReviewer{resp: authenticatedReview("u", nil, nil)}
	a := newTestAuthenticator(r)
	i := UnaryServerInterceptor(a, ModeRequired)
	_, err := i(context.Background(), "req", nil, passthroughHandler)
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("required without token: err = %v, want Unauthenticated", err)
	}
	if len(r.requests) != 0 {
		t.Fatalf("tokenless call must not reach the API server, got %d reviews", len(r.requests))
	}
}

func TestInterceptorFailsClosed(t *testing.T) {
	cases := []struct {
		name string
		resp *authenticationv1.TokenReview
		err  error
	}{
		{name: "denied token", resp: deniedReview()},
		{name: "api error", err: context.DeadlineExceeded},
	}
	for _, tc := range cases {
		for _, mode := range []Mode{ModeOptional, ModeRequired} {
			t.Run(tc.name+"/"+string(mode), func(t *testing.T) {
				r := &fakeReviewer{resp: tc.resp, err: tc.err}
				a := newTestAuthenticator(r)
				i := UnaryServerInterceptor(a, mode)
				_, err := i(withBearer("tok"), "req", nil, passthroughHandler)
				if status.Code(err) != codes.Unauthenticated {
					t.Fatalf("err = %v, want Unauthenticated (fail closed)", err)
				}
			})
		}
	}
}

func TestVerifyCacheHitMissAndKeying(t *testing.T) {
	r := &fakeReviewer{resp: authenticatedReview("u", []string{"g"}, map[string][]string{"k": {"v"}})}
	a := newTestAuthenticator(r)

	for range 2 {
		id, err := a.Verify(context.Background(), "tok")
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if id.User != "u" || len(id.Extra["k"]) != 1 || id.Extra["k"][0] != "v" {
			t.Fatalf("identity = %+v", id)
		}
	}
	if len(r.requests) != 1 {
		t.Fatalf("second Verify of the same token must be a cache hit, got %d reviews", len(r.requests))
	}
	if _, err := a.Verify(context.Background(), "other"); err != nil {
		t.Fatalf("Verify(other): %v", err)
	}
	if len(r.requests) != 2 {
		t.Fatalf("a different token must miss the cache, got %d reviews", len(r.requests))
	}
}

func TestVerifyPreservesMultiValuedExtras(t *testing.T) {
	// PR #97 review: TokenReview claim values are []string and must stay
	// []string in the identity — no join-and-rehydrate round trip.
	r := &fakeReviewer{resp: authenticatedReview("u", []string{"g1", "g2"}, map[string][]string{"team": {"team-a", "team-b"}})}
	a := newTestAuthenticator(r)
	id, err := a.Verify(context.Background(), "tok")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"team-a", "team-b"}
	if got := id.Extra["team"]; !slices.Equal(got, want) {
		t.Fatalf("identity extra[team] = %v, want %v", got, want)
	}
	if got := id.Groups; !slices.Equal(got, []string{"g1", "g2"}) {
		t.Fatalf("identity groups = %v", got)
	}
}

func TestVerifyNeverCachesDenialsOrErrors(t *testing.T) {
	t.Run("denial", func(t *testing.T) {
		r := &fakeReviewer{resp: deniedReview()}
		a := newTestAuthenticator(r)
		for range 2 {
			if _, err := a.Verify(context.Background(), "tok"); status.Code(err) != codes.Unauthenticated {
				t.Fatalf("err = %v, want Unauthenticated", err)
			}
		}
		if len(r.requests) != 2 {
			t.Fatalf("denials must never be cached, got %d reviews for 2 calls", len(r.requests))
		}
	})
	t.Run("api error", func(t *testing.T) {
		r := &fakeReviewer{err: context.DeadlineExceeded}
		a := newTestAuthenticator(r)
		if _, err := a.Verify(context.Background(), "tok"); status.Code(err) != codes.Unauthenticated {
			t.Fatalf("API error must fail closed as Unauthenticated, got %v", err)
		}
		// The error must not have poisoned the cache: a subsequent
		// successful review is returned to the caller.
		r.err = nil
		r.resp = authenticatedReview("u", nil, nil)
		if _, err := a.Verify(context.Background(), "tok"); err != nil {
			t.Fatalf("recovery after API error: %v", err)
		}
		if len(r.requests) != 2 {
			t.Fatalf("API errors must never be cached, got %d reviews", len(r.requests))
		}
	})
}

func TestVerifyCacheTTLExpiry(t *testing.T) {
	r := &fakeReviewer{resp: authenticatedReview("u", nil, nil)}
	a := newTestAuthenticator(r)
	clock := time.Unix(1700000000, 0)
	a.cache.now = func() time.Time { return clock }

	if _, err := a.Verify(context.Background(), "tok"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Verify(context.Background(), "tok"); err != nil {
		t.Fatal(err)
	}
	if len(r.requests) != 1 {
		t.Fatalf("want cache hit within TTL, got %d reviews", len(r.requests))
	}
	// Advance past the TTL: the entry must be re-verified.
	clock = clock.Add(DefaultCacheTTL + time.Second)
	if _, err := a.Verify(context.Background(), "tok"); err != nil {
		t.Fatal(err)
	}
	if len(r.requests) != 2 {
		t.Fatalf("expired entry must re-review, got %d reviews", len(r.requests))
	}
}

func TestCacheSetSweepsExpiredEntries(t *testing.T) {
	// Projected SA tokens rotate, so every refresh yields a fresh cache
	// key. set() must sweep expired entries on write, or dead entries
	// accumulate for the lifetime of the process.
	c := newTTLCache(time.Minute)
	clock := time.Unix(1700000000, 0)
	c.now = func() time.Time { return clock }

	for i := range 10 {
		c.set(fmt.Sprintf("key-%d", i), "v")
	}
	if len(c.entries) != 10 {
		t.Fatalf("entries = %d, want 10 before expiry", len(c.entries))
	}

	// A new (rotated) key is written after the TTL elapsed: all the old
	// entries must be swept, leaving only the new one.
	clock = clock.Add(time.Minute + time.Second)
	c.set("rotated-token", "v")
	if len(c.entries) != 1 {
		t.Fatalf("entries = %d after sweep, want 1 (only the fresh key)", len(c.entries))
	}
	if v, ok := c.get("rotated-token"); !ok || v != "v" {
		t.Fatalf("fresh entry must survive the sweep, got (%v, %v)", v, ok)
	}

	// Entries still within the TTL must not be swept.
	clock = clock.Add(30 * time.Second)
	c.set("key-b", "v")
	if len(c.entries) != 2 {
		t.Fatalf("entries = %d, want 2 (unexpired entries must survive)", len(c.entries))
	}
}

func TestCacheTTLIsCappedAt60s(t *testing.T) {
	// Cache discipline (docs/PROCTOR-AUTH.md §6): TTL <= 60s, no matter
	// what a caller asks for.
	if got := newTTLCache(24 * time.Hour).ttl; got != DefaultCacheTTL {
		t.Errorf("TTL above the cap must be clamped, got %v", got)
	}
	if got := newTTLCache(0).ttl; got != DefaultCacheTTL {
		t.Errorf("non-positive TTL must fall back to the default, got %v", got)
	}
	if got := newTTLCache(-time.Second).ttl; got != DefaultCacheTTL {
		t.Errorf("negative TTL must fall back to the default, got %v", got)
	}
	if got := newTTLCache(MaxCacheTTL).ttl; got != MaxCacheTTL {
		t.Errorf("TTL exactly at the cap must be kept, got %v", got)
	}
}

func TestTokenCacheKeyIsSHA256NotRawToken(t *testing.T) {
	token := "super-secret-bearer-token"
	key := tokenCacheKey(token)
	sum := sha256.Sum256([]byte(token))
	want := hex.EncodeToString(sum[:])
	if key != want {
		t.Errorf("cache key = %q, want the SHA-256 digest %q", key, want)
	}
	if strings.Contains(key, token) {
		t.Error("cache key must never contain the raw token")
	}
}

func TestCheckVerb(t *testing.T) {
	allow := &authorizationv1.SubjectAccessReview{Status: authorizationv1.SubjectAccessReviewStatus{Allowed: true}}
	deny := &authorizationv1.SubjectAccessReview{Status: authorizationv1.SubjectAccessReviewStatus{Allowed: false}}
	const (
		apiGroup = "egress.agentrunner.dev"
		resource = "egressgrants"
		ns       = "runners"
		name     = "esc-1"
		verb     = "approve"
	)

	t.Run("allow is cached", func(t *testing.T) {
		r := &fakeSARReviewer{resp: allow}
		z := NewAuthorizer(r, DefaultCacheTTL)
		for range 2 {
			ok, err := z.CheckVerb(context.Background(), "system:serviceaccount:hub:session-hub", []string{"system:authenticated"}, map[string][]string{"pod": {"h"}}, apiGroup, resource, ns, name, verb)
			if err != nil || !ok {
				t.Fatalf("CheckVerb = (%v, %v), want (true, nil)", ok, err)
			}
		}
		if len(r.requests) != 1 {
			t.Fatalf("allowed results must be cached, got %d reviews for 2 calls", len(r.requests))
		}
		// The review must carry the caller identity and the requested
		// resource attributes verbatim.
		spec := r.requests[0].Spec
		if spec.User != "system:serviceaccount:hub:session-hub" || spec.ResourceAttributes == nil {
			t.Fatalf("SAR spec = %+v", spec)
		}
		ra := spec.ResourceAttributes
		if ra.Group != apiGroup || ra.Resource != resource || ra.Namespace != ns || ra.Name != name || ra.Verb != verb {
			t.Errorf("SAR resource attributes = %+v", ra)
		}
	})

	t.Run("denial is not cached", func(t *testing.T) {
		r := &fakeSARReviewer{resp: deny}
		z := NewAuthorizer(r, DefaultCacheTTL)
		for range 2 {
			ok, err := z.CheckVerb(context.Background(), "u", nil, nil, apiGroup, resource, ns, name, verb)
			if err != nil {
				t.Fatal(err)
			}
			if ok {
				t.Fatal("denied caller must not be allowed")
			}
		}
		if len(r.requests) != 2 {
			t.Fatalf("denials must never be cached, got %d reviews for 2 calls", len(r.requests))
		}
	})

	t.Run("api error fails closed and is not cached", func(t *testing.T) {
		r := &fakeSARReviewer{err: context.DeadlineExceeded}
		z := NewAuthorizer(r, DefaultCacheTTL)
		ok, err := z.CheckVerb(context.Background(), "u", nil, nil, apiGroup, resource, ns, name, verb)
		if err == nil || ok {
			t.Fatalf("CheckVerb = (%v, %v), want (false, error)", ok, err)
		}
		r.err = nil
		r.resp = allow
		ok, err = z.CheckVerb(context.Background(), "u", nil, nil, apiGroup, resource, ns, name, verb)
		if err != nil || !ok {
			t.Fatalf("recovery after API error = (%v, %v), want (true, nil)", ok, err)
		}
		if len(r.requests) != 2 {
			t.Fatalf("API errors must never be cached, got %d reviews", len(r.requests))
		}
	})

	t.Run("distinct tuples do not collide", func(t *testing.T) {
		r := &fakeSARReviewer{resp: deny}
		z := NewAuthorizer(r, DefaultCacheTTL)
		if _, err := z.CheckVerb(context.Background(), "u", nil, nil, apiGroup, resource, ns, "esc-1", verb); err != nil {
			t.Fatal(err)
		}
		if _, err := z.CheckVerb(context.Background(), "u", nil, nil, apiGroup, resource, ns, "esc-2", verb); err != nil {
			t.Fatal(err)
		}
		if _, err := z.CheckVerb(context.Background(), "u", nil, nil, apiGroup, resource, ns, "esc-1", "deny"); err != nil {
			t.Fatal(err)
		}
		if len(r.requests) != 3 {
			t.Fatalf("distinct SAR tuples must each be reviewed, got %d reviews", len(r.requests))
		}
	})

	// PR #97 review: extra claims are multi-valued []string end-to-end —
	// never comma-joined — and the cache key is length-prefixed so
	// claim-derived strings containing commas or NUL bytes cannot shift
	// tuple boundaries or collapse distinct claim sets.
	t.Run("multi-valued extras reach the SAR verbatim", func(t *testing.T) {
		r := &fakeSARReviewer{resp: deny}
		z := NewAuthorizer(r, DefaultCacheTTL)
		if _, err := z.CheckVerb(context.Background(), "u", nil, map[string][]string{"team": {"team-a", "team-b"}}, apiGroup, resource, ns, name, verb); err != nil {
			t.Fatal(err)
		}
		got := r.requests[0].Spec.Extra["team"]
		if len(got) != 2 || got[0] != "team-a" || got[1] != "team-b" {
			t.Fatalf("SAR extra[team] = %v, want the individual values [team-a team-b] (no join round trip)", got)
		}
	})

	t.Run("comma- and NUL-bearing claim sets are distinct", func(t *testing.T) {
		r := &fakeSARReviewer{resp: deny}
		z := NewAuthorizer(r, DefaultCacheTTL)
		tuples := []struct {
			groups []string
			extra  map[string][]string
		}{
			{extra: map[string][]string{"team": {"a,b"}}},    // one value containing a comma
			{extra: map[string][]string{"team": {"a", "b"}}}, // two values
			{groups: []string{"a\x00b"}},                     // one group containing NUL
			{groups: []string{"a", "b"}},                     // two groups
			{extra: map[string][]string{"": {"v"}}},          // empty claim key
			{extra: map[string][]string{"k": {""}}},          // empty claim value
		}
		for _, tc := range tuples {
			if _, err := z.CheckVerb(context.Background(), "u", tc.groups, tc.extra, apiGroup, resource, ns, name, verb); err != nil {
				t.Fatal(err)
			}
		}
		if len(r.requests) != len(tuples) {
			t.Fatalf("distinct claim-derived tuples must each be reviewed, got %d reviews for %d tuples", len(r.requests), len(tuples))
		}
	})
}

// Compile-time guard: the interceptor must satisfy the gRPC signature used
// by grpc.NewServer.
var _ grpc.UnaryServerInterceptor = UnaryServerInterceptor(&Authenticator{}, ModeOff)

// fakeServerStream is a minimal grpc.ServerStream for exercising the stream
// interceptor; only Context() is consulted by the interceptor and handlers.
type fakeServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *fakeServerStream) Context() context.Context { return s.ctx }

func streamPassthroughHandler(_ any, stream grpc.ServerStream) error {
	if id, ok := IdentityFrom(stream.Context()); ok {
		if id.User == "" {
			return fmt.Errorf("identity user = %q", id.User)
		}
	}
	return nil
}

// TestStreamInterceptorRequiredRejectsTokenlessStream covers the PR #104
// review fix: grpc.UnaryInterceptor never runs for server-streaming RPCs, so
// Health/Watch must be gated by a stream interceptor mirroring the unary
// token check — a tokenless Watch must be rejected, not silently served.
func TestStreamInterceptorRequiredRejectsTokenlessStream(t *testing.T) {
	r := &fakeReviewer{resp: authenticatedReview("u", nil, nil)}
	a := newTestAuthenticator(r)
	si := StreamServerInterceptor(a, ModeRequired)
	err := si(nil, &fakeServerStream{ctx: context.Background()}, nil, streamPassthroughHandler)
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("required tokenless stream: err = %v, want Unauthenticated", err)
	}
	if len(r.requests) != 0 {
		t.Fatalf("tokenless stream must not reach the API server, got %d reviews", len(r.requests))
	}
}

func TestStreamInterceptorOptionalNoTokenPassesThrough(t *testing.T) {
	r := &fakeReviewer{}
	a := newTestAuthenticator(r)
	si := StreamServerInterceptor(a, ModeOptional)
	if err := si(nil, &fakeServerStream{ctx: context.Background()}, nil, streamPassthroughHandler); err != nil {
		t.Fatalf("optional tokenless stream: %v", err)
	}
	if len(r.requests) != 0 {
		t.Fatalf("optional tokenless stream must not submit TokenReviews, got %d", len(r.requests))
	}
}

func TestStreamInterceptorVerifiesBearerAndPropagatesIdentity(t *testing.T) {
	r := &fakeReviewer{resp: authenticatedReview("system:serviceaccount:runners:dp", nil, nil)}
	a := newTestAuthenticator(r)
	si := StreamServerInterceptor(a, ModeOptional)
	var seen string
	capture := func(_ any, stream grpc.ServerStream) error {
		id, ok := IdentityFrom(stream.Context())
		if !ok {
			return fmt.Errorf("verified token must carry an identity in the stream context")
		}
		seen = id.User
		return nil
	}
	if err := si(nil, &fakeServerStream{ctx: withBearer("tok")}, nil, capture); err != nil {
		t.Fatalf("optional stream with valid token: %v", err)
	}
	if seen != "system:serviceaccount:runners:dp" {
		t.Fatalf("identity user = %q", seen)
	}
}

func TestStreamInterceptorFailsClosed(t *testing.T) {
	r := &fakeReviewer{resp: deniedReview()}
	a := newTestAuthenticator(r)
	for _, mode := range []Mode{ModeOptional, ModeRequired} {
		si := StreamServerInterceptor(a, mode)
		err := si(nil, &fakeServerStream{ctx: withBearer("tok")}, nil, streamPassthroughHandler)
		if status.Code(err) != codes.Unauthenticated {
			t.Fatalf("%s denied stream: err = %v, want Unauthenticated (fail closed)", mode, err)
		}
	}
}

// TestStreamInterceptorOffPassesThrough: mode off installs nothing in
// cmd/proctor serve, but the interceptor itself must be a no-op pass-through.
func TestStreamInterceptorOffPassesThrough(t *testing.T) {
	r := &fakeReviewer{}
	a := newTestAuthenticator(r)
	si := StreamServerInterceptor(a, ModeOff)
	if err := si(nil, &fakeServerStream{ctx: context.Background()}, nil, streamPassthroughHandler); err != nil {
		t.Fatalf("off stream: %v", err)
	}
	if len(r.requests) != 0 {
		t.Fatalf("off mode must not submit TokenReviews, got %d", len(r.requests))
	}
}
