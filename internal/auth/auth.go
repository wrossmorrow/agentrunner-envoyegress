// Package auth authenticates callers of the proctor's gRPC surface
// (docs/PROCTOR-AUTH.md §2, stage 2 of issue #88).
//
// Authentication is Kubernetes TokenReview: a gRPC interceptor extracts
// `Authorization: Bearer <token>`, submits an
// authentication.k8s.io/v1 TokenReview scoped to the configured audience,
// and only a verified token yields a caller identity. Unary and streaming
// RPCs are both covered (StreamServerInterceptor mirrors
// UnaryServerInterceptor), so no stream can slip past the token boundary.
// Authorization is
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
	"strconv"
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
	// they get with ModeOff. cmd/proctor serve refuses to start it
	// without --tls-cert/--tls-key too: any caller that does present a
	// token must never send it over a plaintext channel.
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
	// Extra mirrors UserInfo.Extra: each claim keeps its full multi-valued
	// []string shape (TokenReview claim values are never flattened or
	// re-tokenized — a joined "a,b" would be indistinguishable from the
	// distinct set ["a","b"] to any downstream authorization input).
	Extra map[string][]string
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
	extra := make(map[string][]string, len(st.User.Extra))
	for k, v := range st.User.Extra {
		extra[k] = slices.Clone(v)
	}
	id := &Identity{User: st.User.Username, Groups: slices.Clone(st.User.Groups), Extra: extra}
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
func (z *Authorizer) CheckVerb(ctx context.Context, user string, groups []string, extra map[string][]string, apiGroup, resource, namespace, name, verb string) (bool, error) {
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

// sarExtra passes the multi-valued extra map straight through to the
// SubjectAccessReview ExtraValue shape (both are map[string][]string) —
// every individual claim value reaches the authorizer verbatim.
func sarExtra(extra map[string][]string) map[string]authorizationv1.ExtraValue {
	out := make(map[string]authorizationv1.ExtraValue, len(extra))
	for k, v := range extra {
		out[k] = authorizationv1.ExtraValue(v)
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

// StreamServerInterceptor returns the gRPC streaming interceptor enforcing
// the same auth mode as UnaryServerInterceptor. Unary interceptors never
// run for server-streaming RPCs, so without this the token boundary would
// silently not apply to streams (e.g. grpc.health.v1.Health/Watch): under
// mode required a tokenless stream would be served even though a tokenless
// unary RPC is rejected. The check mirrors the unary interceptor exactly
// (off passes through, optional verifies when a token is present, required
// rejects tokenless and unverified streams, fail closed) and stores the
// verified Identity in the stream context (IdentityFrom).
func StreamServerInterceptor(a *Authenticator, mode Mode) grpc.StreamServerInterceptor {
	return func(srv any, stream grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if mode == ModeOff {
			return handler(srv, stream)
		}
		ctx := stream.Context()
		token, hasToken := bearerToken(ctx)
		if !hasToken {
			if mode == ModeRequired {
				return status.Error(codes.Unauthenticated, "missing bearer token")
			}
			// optional + no token: behave exactly as before auth existed.
			return handler(srv, stream)
		}
		id, err := a.Verify(ctx, token)
		if err != nil {
			// Verify fails closed (bad token, denial, or API error).
			return err
		}
		return handler(srv, &identityStream{ServerStream: stream, ctx: withIdentity(ctx, id)})
	}
}

// identityStream wraps a ServerStream so the verified caller identity rides
// on stream.Context() for downstream handlers.
type identityStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *identityStream) Context() context.Context { return s.ctx }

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

// sarCacheKey derives the cache key for a SubjectAccessReview check. The
// user/groups/extra strings are TokenReview/OIDC claim values and can carry
// arbitrary bytes (including NUL and commas), so no separator-based encoding
// is safe: every string is length-prefixed ("<len>:<bytes>") and every
// list is count-prefixed, which makes the encoding injective — distinct
// tuples (e.g. ["a\x00b"] vs ["a","b"], or ["a,b"] vs ["a","b"]) always
// produce distinct keys.
func sarCacheKey(user string, groups []string, extra map[string][]string, apiGroup, resource, namespace, name, verb string) string {
	var b strings.Builder
	writeKeyField(&b, user)
	writeKeyList(&b, groups)
	for _, k := range slices.Sorted(maps.Keys(extra)) {
		writeKeyField(&b, k)
		writeKeyList(&b, extra[k])
	}
	writeKeyField(&b, apiGroup)
	writeKeyField(&b, resource)
	writeKeyField(&b, namespace)
	writeKeyField(&b, name)
	writeKeyField(&b, verb)
	return b.String()
}

// writeKeyField appends s as "<byte-length>:<bytes>".
func writeKeyField(b *strings.Builder, s string) {
	b.WriteString(strconv.Itoa(len(s)))
	b.WriteByte(':')
	b.WriteString(s)
}

// writeKeyList appends n (count) followed by each element as a length-
// prefixed field, so the list length is part of the tuple boundary.
func writeKeyList(b *strings.Builder, ss []string) {
	b.WriteString(strconv.Itoa(len(ss)))
	b.WriteByte(':')
	for _, s := range ss {
		writeKeyField(b, s)
	}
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
	now := c.now()
	// Sweep expired entries on write: projected SA tokens rotate, so each
	// refresh yields a fresh cache key. Without the sweep, dead entries
	// would accumulate for the lifetime of the process (the TTL bounds
	// staleness, not memory).
	for k, e := range c.entries {
		if !now.Before(e.expires) {
			delete(c.entries, k)
		}
	}
	c.entries[key] = cacheEntry{value: value, expires: now.Add(c.ttl)}
}
