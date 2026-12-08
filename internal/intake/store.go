package intake

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
)

// maxTTL mirrors the CRD's CEL cap on spec.ttl (168h). The schema is
// best-effort; every write path re-validates so a bypassed admission can
// never extend a grant past the documented maximum.
const maxTTL = 168 * time.Hour

// approvedAtMaxSkew bounds how far spec.approvedAt may lead the local
// clock (mirrors internal/grants): approvedAt is client-writable, so a
// far-future value would push the expiry arbitrarily far out and void the
// maxTTL cap. Only forward-dating beyond this clock-skew allowance is
// rejected (fail closed); back-dating simply yields an expired grant.
const approvedAtMaxSkew = 10 * time.Minute

// EscalationLabel marks EgressGrant CRs committed by escalation intake.
// Reaper and admin tooling select on it; the label alone never affects
// enforcement (see IsPending).
const EscalationLabel = "agentrunner.dev/egress-escalation"

// egressGrantGVR is the managed resource: egressgrants.egress.agentrunner.dev/v1alpha1.
var egressGrantGVR = schema.GroupVersionResource{
	Group:    "egress.agentrunner.dev",
	Version:  "v1alpha1",
	Resource: "egressgrants",
}

// Store is the minimal EgressGrant CR surface the intake server and the
// admin approval path use. The Kubernetes API is the single source of truth
// (no private proctor-side record store); a successful Create/Update *is*
// the committed state, and notification is a separate outcome recorded
// after it (commit-then-notify).
type Store interface {
	// Get returns the CR; a missing object yields an apierrors NotFound.
	Get(ctx context.Context, namespace, name string) (*unstructured.Unstructured, error)
	// List returns CRs in namespace ("" = all namespaces) whose labels
	// match labelSelector.
	List(ctx context.Context, namespace, labelSelector string) ([]*unstructured.Unstructured, error)
	// Create commits a new CR; an existing object yields apierrors
	// AlreadyExists.
	Create(ctx context.Context, obj *unstructured.Unstructured) (*unstructured.Unstructured, error)
	// Update commits changes to an existing CR.
	Update(ctx context.Context, obj *unstructured.Unstructured) (*unstructured.Unstructured, error)
	// DeleteIfUnchanged removes the CR only if its resourceVersion still
	// matches the one observed at read time; a concurrent mutation (e.g. an
	// approval committing between the read and the delete) yields
	// apierrors.Conflict instead of silently deleting the changed object.
	// An empty resourceVersion issues an unconditional delete (objects read
	// from the API server always carry one).
	DeleteIfUnchanged(ctx context.Context, namespace, name, resourceVersion string) error
}

// dynamicStore implements Store over a client-go dynamic client.
type dynamicStore struct{ dyn dynamic.Interface }

// NewStore returns a Store backed by a dynamic client.
func NewStore(dyn dynamic.Interface) Store { return dynamicStore{dyn: dyn} }

func (s dynamicStore) Get(ctx context.Context, namespace, name string) (*unstructured.Unstructured, error) {
	u, err := s.dyn.Resource(egressGrantGVR).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	return u, nil
}

func (s dynamicStore) List(ctx context.Context, namespace, labelSelector string) ([]*unstructured.Unstructured, error) {
	l, err := s.dyn.Resource(egressGrantGVR).Namespace(namespace).List(ctx, metav1.ListOptions{LabelSelector: labelSelector})
	if err != nil {
		return nil, err
	}
	out := make([]*unstructured.Unstructured, 0, len(l.Items))
	for i := range l.Items {
		u := l.Items[i].DeepCopy()
		out = append(out, u)
	}
	return out, nil
}

func (s dynamicStore) Create(ctx context.Context, obj *unstructured.Unstructured) (*unstructured.Unstructured, error) {
	return s.dyn.Resource(egressGrantGVR).Namespace(obj.GetNamespace()).Create(ctx, obj, metav1.CreateOptions{})
}

func (s dynamicStore) Update(ctx context.Context, obj *unstructured.Unstructured) (*unstructured.Unstructured, error) {
	return s.dyn.Resource(egressGrantGVR).Namespace(obj.GetNamespace()).Update(ctx, obj, metav1.UpdateOptions{})
}

func (s dynamicStore) DeleteIfUnchanged(ctx context.Context, namespace, name, resourceVersion string) error {
	opts := metav1.DeleteOptions{}
	if resourceVersion != "" {
		rv := resourceVersion
		opts.Preconditions = &metav1.Preconditions{ResourceVersion: &rv}
	}
	return s.dyn.Resource(egressGrantGVR).Namespace(namespace).Delete(ctx, name, opts)
}

// IsEscalation reports whether the CR carries the escalation-intake label.
func IsEscalation(u *unstructured.Unstructured) bool {
	if u == nil {
		return false
	}
	v, ok := u.GetLabels()[EscalationLabel]
	return ok && v == "true"
}

// IsPending reports whether the CR is in the pending state.
//
// Pending-state convention (issue #16, documented in docs/ARCHITECTURE.md):
// a pending escalation (or any unapproved grant draft) is an EgressGrant
// whose spec.approvedBy is empty or absent. The enforcement plane never
// allows from a pending CR (internal/grants refuses the conversion), so a
// committed-but-unapproved escalation can never open egress. Approval
// transitions the same CR by setting spec.approvedBy (plus TTL/hosts/
// provenance); there is no second CRD and no status-based state.
func IsPending(u *unstructured.Unstructured) bool {
	if u == nil {
		return false
	}
	v, _, err := unstructured.NestedString(u.Object, "spec", "approvedBy")
	return err == nil && strings.TrimSpace(v) == ""
}

// IsDenied reports whether the CR is in the terminal denied state
// (spec.state == "denied", issue #46). Denied is terminal: the escalation
// was explicitly rejected, and the CRD's CEL rules only allow transitions
// from pending (the only way out of denied is delete). A denied CR still
// has no approvedBy — enforcement never allows it (grants.ConvertGrant
// converts only spec.state == "approved") — and, unlike a lapsed pending
// escalation, it must never be reaped or re-committed: every write path
// runs a pre-commit covering scan (best-effort across doors — a denial
// committed after the scan is not seen; see the intake package doc for the
// rationale) that treats a denied {host, namespace, serviceAccount} tuple
// as closed, and the denial record stands until an operator deletes the
// CR (issue #48).
func IsDenied(u *unstructured.Unstructured) bool {
	if u == nil {
		return false
	}
	v, _, err := unstructured.NestedString(u.Object, "spec", "state")
	return err == nil && v == "denied"
}

// Expiry computes the CR's expiry: spec.approvedAt + spec.ttl when the CR
// carries spec.approvedAt (an RFC3339 approval timestamp, issue #47 —
// approvals are stamped, so a grant gets its full TTL from the approval
// moment); otherwise creationTimestamp + spec.ttl. The fallback keeps
// enforcement of CRs predating the approvedAt field (a documented
// version-compat window) and covers pending CRs, which must never carry an
// approval timestamp. ok is false when the TTL or the anchor (approvedAt,
// failing that creationTimestamp) is missing or unparseable — callers treat
// that as "not decidable" and fail closed (skip, never allow).
func Expiry(u *unstructured.Unstructured) (exp time.Time, ok bool) {
	if u == nil {
		return time.Time{}, false
	}
	ttlRaw, found, err := unstructured.NestedString(u.Object, "spec", "ttl")
	if err != nil || !found || ttlRaw == "" {
		return time.Time{}, false
	}
	ttl, err := time.ParseDuration(ttlRaw)
	if err != nil || ttl <= 0 || ttl > maxTTL {
		return time.Time{}, false
	}
	anchor := u.GetCreationTimestamp()
	approvedAtRaw, found, err := unstructured.NestedString(u.Object, "spec", "approvedAt")
	if err != nil {
		// approvedAt present but not a string: not decidable — fail closed.
		return time.Time{}, false
	}
	if found && strings.TrimSpace(approvedAtRaw) != "" {
		parsed, err := time.Parse(time.RFC3339, approvedAtRaw)
		if err != nil {
			// Malformed approvedAt: not decidable — fail closed.
			return time.Time{}, false
		}
		if time.Now().Add(approvedAtMaxSkew).Before(parsed) {
			// Far-future approvedAt: the anchor is untrustworthy — fail
			// closed rather than mint an unbounded expiry.
			return time.Time{}, false
		}
		anchor = metav1.NewTime(parsed)
	}
	if anchor.IsZero() {
		return time.Time{}, false
	}
	return anchor.Add(ttl), true
}

// Ref returns the canonical CR reference "namespace/name" used in
// escalation references and approval provenance.
func Ref(u *unstructured.Unstructured) string {
	if u == nil {
		return ""
	}
	return u.GetNamespace() + "/" + u.GetName()
}

// escalationCRName derives a deterministic CR name from the dedup key
// {host, namespace, serviceAccount}: duplicate/rapid-fire Resolve calls for
// the same tuple reuse one open CR instead of fanning out unbounded CRs.
// The name is a DNS-1123 label (prefix + 16 hex chars of the SHA-256).
func escalationCRName(host, namespace, serviceAccount string) string {
	sum := sha256.Sum256([]byte(host + "\x00" + namespace + "\x00" + serviceAccount))
	return "egress-esc-" + hex.EncodeToString(sum[:])[:16]
}

// notFound is a small helper so callers can branch on missing objects
// without importing apierrors at every call site.
func notFound(err error) bool { return apierrors.IsNotFound(err) }

// conflict reports whether err is a precondition failure from a
// resourceVersion-guarded delete: the object changed between the read and
// the delete, so the guarded action must not proceed against the new state.
func conflict(err error) bool { return apierrors.IsConflict(err) }

// alreadyExists is the counterpart of notFound for create races.
func alreadyExists(err error) bool { return apierrors.IsAlreadyExists(err) }
