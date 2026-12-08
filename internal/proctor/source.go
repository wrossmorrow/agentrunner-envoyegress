package proctor

import "errors"

// GrantSource is the read-only view of dynamic grants the Decider
// consults. The watcher/informer that populates the backing store lives in
// the wiring layer, outside this package.
//
// Contract:
//   - Returning an error is always safe: the Decider fails closed and denies
//     with ReasonGrantSourceError.
//   - Returning stale or partially populated data is safe with respect to
//     expiry, because the Decider re-checks ExpiresAt against its own clock
//     at decision time; TTL is never extended by a stale cache. Revocation
//     is not instantaneous: a grant deleted or narrowed in the API stays
//     effective until the cache observes the change. Implementations should
//     prefer returning an error over silently dropping entries they could
//     not read.
type GrantSource interface {
	ListGrants() ([]EgressGrant, error)
}

// GrantFunc adapts a plain function to GrantSource (handy for tests and
// for wiring layers backed by a simple in-memory cache).
type GrantFunc func() ([]EgressGrant, error)

// ListGrants implements GrantSource.
func (f GrantFunc) ListGrants() ([]EgressGrant, error) { return f() }

// errNoSource is returned by the fail-closed default source installed when
// NewDecider is given a nil GrantSource.
var errNoSource = errors.New("proctor: no grant source configured")
