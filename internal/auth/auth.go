// Package auth authenticates callers of the proctor's gRPC surface
// (docs/PROCTOR-AUTH.md §2, stage 2 of issue #88).
//
// Authentication is Kubernetes TokenReview: a gRPC unary interceptor
// extracts `Authorization: Bearer <token>`, submits an
// authentication.k8s.io/v1 TokenReview scoped to the configured audience,
// and only a verified token yields a caller identity. Authorization is
// delegated to Kubernetes RBAC via the SubjectAccessReview helper
// CheckVerb, reserved for the later Approve/Deny RPCs.
//
// Cache discipline (docs/PROCTOR-AUTH.md §6): results are cached with a
// TTL of at most 60s, allow-only (a TokenReview denial or a failed SAR is
// never cached), keyed on the SHA-256 digest of the token (raw tokens are
// never stored or logged). kube-apiserver errors are never cached and
// always fail closed: an unverifiable caller is not an authenticated
// caller.
//
// The whole surface is opt-in: cmd/proctor serve wires it behind
// --auth-mode=off|optional|required (default off), so deployments without
// the flag see exactly the behavior they had before.
package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Mode is the --auth-mode setting: how strictly the interceptor demands a
// verified caller identity.
type Mode string

const (
	// ModeOff does not authenticate at all: the interceptor is not even
	// installed. This is the default; existing deployments are unaffected.
	ModeOff Mode = "off"
	// ModeOptional verifies the identity when a Bearer token is present
	// (a bad or unverifiable token is still rejected) and passes
	// tokenless calls through unchanged. It never grants enforcement
	// authority: unauthenticated callers get the same deny-only behavior
	// they get with ModeOff.
	ModeOptional Mode = "optional"
	// ModeRequired rejects every call without a verified Bearer identity.
	// This mode is only safe over TLS; cmd/proctor serve refuses to start
	// it without --tls-cert/--tls-key.
	ModeRequired Mode = "required"
)

// DefaultAudience is the TokenReview audience (--auth-audience default):
// callers mount a projected serviceAccountToken scoped to exactly this
// audience, so a leaked proctor token cannot authenticate anywhere else
// (docs/PROCTOR-AUTH.md §2).
const DefaultAudience = "agentrunner-egress-proctor"

// MaxCacheTTL is the hard cap on cache lifetime (docs/PROCTOR-AUTH.md §6:
// TTL <= 60s). Constructor values above it are clamped down to it.
const MaxCacheTTL = 60 * time.Second

// DefaultCacheTTL is the cache TTL used when none is configured.
const DefaultCacheTTL = 30 * time.Second

// TokenReviewer is the TokenReview surface the Authenticator needs;
// kubernetes.Clientset's AuthenticationV1().TokenReviews() satisfies it.
type TokenReviewer interface {
	Create(ctx context.Context, in *authenticationv1.TokenReview, opts metav1.CreateOptions) (*authenticationv1.TokenReview, error)
}

// SubjectAccessReviewer is the SubjectAccessReview surface CheckVerb needs;
// kubernetes.Clientset's AuthorizationV1().SubjectAccessReviews() satisfies it.
type SubjectAccessReviewer interface {
	Create(ctx context.Context, in *authorizationv1.SubjectAccessReview, opts metav1.CreateOptions) (*authorizationv1.SubjectAccessReview, error)
}

// Identity is the TokenReview-verified caller identity: what the Kubernetes
// API server says about the bearer token, nothing more.
type Identity struct {
	User   string
	Groups []string
	Extra  map[string]string
}

// Authenticator verifies bearer tokens via TokenReview, with an allow-only
// SHA-256-keyed cache.
type Authenticator struct {
	reviews  TokenReviewer
	audience string
	cache    *ttlCache
}

// NewAuthenticator builds an Authenticator that verifies tokens against
// audience with the given reviewer. ttl is clamped into (0, MaxCacheTTL].
func NewAuthenticator(reviews TokenReviewer, audience string, ttl time.Duration) *Authenticator {
	return &Authenticator{reviews: reviews, audience: audience, cache: newTTLCache(ttl)}
}

// Verify resolves the bearer token to a verified Identity, consulting the
// cache first. Denials and API errors are never cached (they fail closed
// at the call site); only successful reviews are cached.
func (a *Authenticator) Verify(ctx context.Context, token string) (*Identity, error) {
	if token == "" {
		return nil, status.Error(codes.Unauthenticated, "missing bearer token")
	}
	key := tokenCacheKey(token)
	if id, ok := a.cache.get(key); ok {
		return id.(*Identity), nil
	}
	review, err := a.reviews.Create(ctx, &authenticationv1.TokenReview{
		Spec: authenticationv1.TokenReviewSpec{
			Token:     token,
			Audiences: []string{a.audience},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		// Fail closed: a kube-apiserver outage is not a pass, and errors
		// are never cached.
		return nil, status.Errorf(codes.Unauthenticated, "token review failed: %v", err)
	}
	st := review.Status
	if !st.Authenticated {
		// Denials are never cached: a token that just became valid (e.g.
		// after rotation) must not stay rejected for a TTL.
		return nil, status.Error(codes.Unauthenticated, "bearer token is not authenticated")
	}
	extra := map[string]string{}
	for k, v := range st.User.Extra {
		extra[k] = strings.Join(v, ",")
	}
	id := &Identity{User: st.User.Username, Groups: st.User.Groups, Extra: extra}
	a.cache.set(key, id)
	return id, nil
}

// Authorizer delegates authorization to Kubernetes RBAC via
// SubjectAccessReview, with the same cache discipline: allow-only, short
// TTL, keyed on (user, groups, extra, verb, resource, namespace, name).
type Authorizer struct {
	reviews SubjectAccessReviewer
	cache   *ttlCache
}

// NewAuthorizer builds an Authorizer backed by the given reviewer. ttl is
// clamped into (0, MaxCacheTTL].
func NewAuthorizer(reviews SubjectAccessReviewer, ttl time.Duration) *Authorizer {
	return &Authorizer{reviews: reviews, cache: newTTLCache(ttl)}
}

// CheckVerb reports whether the verified caller (user/groups/extra, as
// surfaced by TokenReview) may perform verb on apiGroup/resource in
// namespace/name, per the Kubernetes RBAC rules. Denials and errors are
// never cached; only allowed=true is, so a RoleBinding fix takes effect
// within one TTL.
func (z *Authorizer) CheckVerb(ctx context.Context, user string, groups []string, extra map[string]string, apiGroup, resource, namespace, name, verb string) (bool, error) {
	key := sarCacheKey(user, groups, extra, apiGroup, resource, namespace, name, verb)
	if allowed, ok := z.cache.get(key); ok {
		return allowed.(bool), nil
	}
	review, err := z.reviews.Create(ctx, &authorizationv1.SubjectAccessReview{
		Spec: authorizationv1.SubjectAccessReviewSpec{
			User:   user,
			Groups: groups,
			Extra:  sarExtra(extra),
			ResourceAttributes: &authorizationv1.ResourceAttributes{
				Group:     apiGroup,
				Resource:  resource,
				Namespace: namespace,
				Name:      name,
				Verb:      verb,
			},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		// Fail closed on API errors: never cache, never allow.
		return false, fmt.Errorf("subject access review failed: %w", err)
	}
	st := review.Status
	if !st.Allowed {
		return false, nil
	}
	z.cache.set(key, true)
	return true, nil
}

// sarExtra converts a TokenReview extra map to the SubjectAccessReview
// ExtraValue shape (map[string][]string).
func sarExtra(extra map[string]string) map[string]authorizationv1.ExtraValue {
	out := map[string]authorizationv1.ExtraValue{}
	for k, v := range extra {
		out[k] = authorizationv1.ExtraValue{v}
	}
	return out
}

// ValidateMode reports whether s is a legal --auth-mode value.
func ValidateMode(s string) error {
	switch Mode(s) {
	case ModeOff, ModeOptional, ModeRequired:
		return nil
	default:
		return fmt.Errorf("--auth-mode must be one of off, optional, required (got %q)", s)
	}
}

type contextKeyType struct{}

var identityContextKey contextKeyType

// UnaryServerInterceptor returns the gRPC unary interceptor enforcing the
// auth mode. mode off passes every call through untouched (cmd/proctor
// serve does not install the interceptor at all in that case); mode
// optional verifies a bearer token when one is present and passes
// tokenless calls through unchanged; mode required rejects tokenless and
// unverified calls. On success the verified Identity is stored in the
// request context (IdentityFrom).
func UnaryServerInterceptor(a *Authenticator, mode Mode) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if mode == ModeOff {
			return handler(ctx, req)
		}
		token, hasToken := bearerToken(ctx)
		if !hasToken {
			if mode == ModeRequired {
				return nil, status.Error(codes.Unauthenticated, "missing bearer token")
			}
			// optional + no token: behave exactly as before auth existed.
			return handler(ctx, req)
		}
		id, err := a.Verify(ctx, token)
		if err != nil {
			// Verify fails closed (bad token, denial, or API error).
			return nil, err
		}
		return handler(withIdentity(ctx, id), req)
	}
}

// IdentityFrom returns the TokenReview-verified identity stored by the
// interceptor, if any. optional mode without a token yields no identity.
func IdentityFrom(ctx context.Context) (*Identity, bool) {
	id, ok := ctx.Value(identityContextKey).(*Identity)
	return id, ok
}

// withIdentity returns a context carrying the verified caller identity.
func withIdentity(ctx context.Context, id *Identity) context.Context {
	return context.WithValue(ctx, identityContextKey, id)
}

// bearerToken extracts the token from the Authorization: Bearer <token>
// gRPC metadata. The scheme comparison is case-insensitive per RFC 7235.
func bearerToken(ctx context.Context) (string, bool) {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return "", false
	}
	for _, v := range md.Get("authorization") {
		scheme, token, found := strings.Cut(v, " ")
		if !found || !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(token) == "" {
			continue
		}
		return strings.TrimSpace(token), true
	}
	return "", false
}

// tokenCacheKey derives the cache key from the SHA-256 digest of the raw
// token: the raw token itself is never stored in memory (docs/PROCTOR-AUTH.md
// §6).
func tokenCacheKey(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// sarCacheKey derives the cache key for a SubjectAccessReview check. Fields
// are joined with NUL bytes (illegal in every component per gRPC/k8s
// identifier rules) so distinct tuples cannot collide.
func sarCacheKey(user string, groups []string, extra map[string]string, apiGroup, resource, namespace, name, verb string) string {
	var b strings.Builder
	b.WriteString(user)
	b.WriteByte(0)
	for _, g := range groups {
		b.WriteString(g)
		b.WriteByte(0)
	}
	b.WriteByte(0)
	for _, k := range slices.Sorted(maps.Keys(extra)) {
		b.WriteString(k)
		b.WriteByte(1)
		b.WriteString(extra[k])
		b.WriteByte(0)
	}
	b.WriteString(apiGroup)
	b.WriteByte(0)
	b.WriteString(resource)
	b.WriteByte(0)
	b.WriteString(namespace)
	b.WriteByte(0)
	b.WriteString(name)
	b.WriteByte(0)
	b.WriteString(verb)
	return b.String()
}

// ttlCache is a tiny mutex-guarded, TTL-bounded, allow-only cache. Values
// are only ever stored after an allow verdict; expiry drops entries lazily.
type ttlCache struct {
	mu      sync.Mutex
	ttl     time.Duration
	now     func() time.Time
	entries map[string]cacheEntry
}

type cacheEntry struct {
	value   any
	expires time.Time
}

func newTTLCache(ttl time.Duration) *ttlCache {
	if ttl <= 0 || ttl > MaxCacheTTL {
		// Clamp into (0, MaxCacheTTL]: callers must not be able to raise
		// the TTL past the documented 60s discipline.
		ttl = DefaultCacheTTL
	}
	return &ttlCache{ttl: ttl, now: time.Now, entries: map[string]cacheEntry{}}
}

func (c *ttlCache) get(key string) (any, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	if !ok {
		return nil, false
	}
	if !c.now().Before(e.expires) {
		delete(c.entries, key)
		return nil, false
	}
	return e.value, true
}

func (c *ttlCache) set(key string, value any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[key] = cacheEntry{value: value, expires: c.now().Add(c.ttl)}
}
