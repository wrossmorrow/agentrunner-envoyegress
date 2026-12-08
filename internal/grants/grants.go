// Package grants wires the pure decision core (internal/proctor) to the
// Kubernetes API: a namespaced dynamic informer caches EgressGrant CRs
// (egress.agentrunner.dev/v1alpha1) and adapts them to proctor.GrantSource.
//
// The decision point is a sidecar next to Envoy: it watches its own
// namespace only, because an EgressGrant authorizes only the namespace its
// object lives in and the grant scope key {namespace, ServiceAccount} comes
// from the pod's own identity (see docs/ARCHITECTURE.md § Config delivery).
//
// Everything fails closed:
//
//   - ListGrants returns an error while the informer has not yet synced, so
//     the Decider denies with EGRESS_GRANT_SOURCE_ERROR. Expiry is re-checked
//     at decision time, so TTL is always enforced; deletion or narrowing of
//     a grant lags until the watch delivers the delete/update, so a stale
//     cache honors a revoked grant for that window. Relist-on-reconnect is
//     the best-effort mitigation, not a guarantee of immediate revocation.
//   - An object that cannot be converted to a valid proctor.EgressGrant
//     (missing/invalid TTL, missing creationTimestamp, no hosts, invalid
//     host pattern, or a missing spec.approvedBy) is logged and skipped; it
//     can never allow. A missing approvedBy is the pending state (issue
//     #16): escalation intake commits pending EgressGrant CRs with no
//     approver, and enforcement must never allow from a CR no human has
//     approved — approval transitions the same CR by setting approvedBy.
//   - The spec.state approval state machine (issue #46) is the primary
//     gate: only a CR whose spec.state is explicitly "approved" converts.
//     Absent (the CRD default is pending), "pending", and "denied" all
//     fail closed, as does an approved-but-blank approvedBy (defense in
//     depth).
//
// The watched objects are read as unstructured (no generated typeset): the
// dynamic informer keeps the diff small, and the conversion re-validates
// everything the CRD schema promises, so enforcement never trusts schema
// validation alone.
package grants

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/wrossmorrow/agentrunner-envoyegress/internal/proctor"
)

// maxTTL mirrors the CRD's CEL cap on spec.ttl. The schema is
// best-effort; the conversion re-validates so a bypassed admission can
// never extend a grant past the documented maximum.
const maxTTL = 168 * time.Hour

// approvedAtMaxSkew bounds how far spec.approvedAt may lead the local
// clock. approvedAt is client-writable and the CEL transition rules only
// guard updates (not creates), so a hand-committed CR can carry a
// far-future approvedAt that would push the expiry (approvedAt + TTL)
// arbitrarily far out and silently void the maxTTL cap. Back-dating is
// harmless (the grant is instantly expired); only forward-dating beyond
// this small clock-skew allowance is rejected (fail closed).
const approvedAtMaxSkew = 10 * time.Minute

// egressGrantGVR is the watched resource: egressgrants.egress.agentrunner.dev/v1alpha1.
var egressGrantGVR = schema.GroupVersionResource{
	Group:    "egress.agentrunner.dev",
	Version:  "v1alpha1",
	Resource: "egressgrants",
}

// Source adapts a namespaced, synced informer cache of EgressGrant CRs to
// proctor.GrantSource. It is safe for concurrent use: ListGrants reads the
// informer's store and converts into fresh values.
type Source struct {
	cache  grantCache
	logger *slog.Logger
}

// NewSource builds a GrantSource over an informer-backed cache. The logger
// may be nil (slog.Default is used).
func NewSource(c grantCache, logger *slog.Logger) *Source {
	if logger == nil {
		logger = slog.Default()
	}
	return &Source{cache: c, logger: logger}
}

// ListGrants implements proctor.GrantSource. While the cache has not synced
// it returns an error (fail closed: the Decider then denies with
// EGRESS_GRANT_SOURCE_ERROR). Malformed objects are logged and skipped; they
// can never allow. Returned grants always carry fresh Hosts slices
// (proctor.NewGrant copies), so callers never alias the informer cache.
func (s *Source) ListGrants() ([]proctor.EgressGrant, error) {
	if !s.cache.HasSynced() {
		return nil, errors.New("grants: informer cache has not synced yet; failing closed")
	}
	objs := s.cache.List()
	grants := make([]proctor.EgressGrant, 0, len(objs))
	for _, obj := range objs {
		u, ok := obj.(*unstructured.Unstructured)
		if !ok || u == nil {
			s.logger.Warn("skipping unexpected object in EgressGrant cache",
				slog.String("type", fmt.Sprintf("%T", obj)))
			continue
		}
		g, err := ConvertGrant(u)
		if err != nil {
			// Malformed CR: skip it. It can never allow; enforcement stays
			// fail closed while operators see the problem in the log.
			s.logger.Warn("skipping malformed EgressGrant",
				slog.String("namespace", u.GetNamespace()),
				slog.String("name", u.GetName()),
				slog.String("error", err.Error()))
			continue
		}
		grants = append(grants, g)
	}
	return grants, nil
}

// ConvertGrant converts an EgressGrant CR (unstructured, as held by the
// dynamic informer) into a validated proctor.EgressGrant. It is fail
// closed: any missing or malformed field — no hosts, missing or
// unparseable TTL, TTL over the 168h cap, missing creationTimestamp or
// unparseable spec.approvedAt (the expiry anchors on approvedAt when
// present, creationTimestamp otherwise), an invalid host pattern, a
// spec.state that is not explicitly "approved", or a missing
// spec.approvedBy — is an error and the caller must skip the object.
//
// The grant scope is {metadata.namespace, spec.scope.serviceAccount}: the
// object's namespace scopes the grant (the CRD spec has no namespace field),
// and spec.scope.serviceAccount narrows within it (empty = whole namespace).
func ConvertGrant(u *unstructured.Unstructured) (proctor.EgressGrant, error) {
	if u == nil {
		return proctor.EgressGrant{}, errors.New("grants: nil object")
	}
	ttlRaw, found, err := unstructured.NestedString(u.Object, "spec", "ttl")
	if err != nil || !found || ttlRaw == "" {
		return proctor.EgressGrant{}, errors.New("grants: spec.ttl missing")
	}
	ttl, err := time.ParseDuration(ttlRaw)
	if err != nil || ttl <= 0 {
		return proctor.EgressGrant{}, fmt.Errorf("grants: spec.ttl %q is not a positive duration", ttlRaw)
	}
	if ttl > maxTTL {
		return proctor.EgressGrant{}, fmt.Errorf("grants: spec.ttl %q exceeds the %v cap", ttlRaw, maxTTL)
	}
	created := u.GetCreationTimestamp()
	if created.IsZero() {
		return proctor.EgressGrant{}, errors.New("grants: metadata.creationTimestamp missing; expiry (creationTimestamp + TTL) is not computable")
	}

	// A mistyped or mistyped-intermediate nested field errors here; treat any
	// such error as a conversion failure so a malformed CR is skipped, never
	// accepted with a widened scope (e.g. an unparseable serviceAccount must
	// not degrade to the empty-string namespace wildcard).
	agentJustifiable, _, ajErr := unstructured.NestedStringSlice(u.Object, "spec", "hosts", "agentJustifiable")
	if ajErr != nil {
		return proctor.EgressGrant{}, fmt.Errorf("grants: spec.hosts.agentJustifiable: %w", ajErr)
	}
	adminOnly, _, aoErr := unstructured.NestedStringSlice(u.Object, "spec", "hosts", "adminOnly")
	if aoErr != nil {
		return proctor.EgressGrant{}, fmt.Errorf("grants: spec.hosts.adminOnly: %w", aoErr)
	}
	hosts := append(append([]string{}, agentJustifiable...), adminOnly...)

	serviceAccount, _, saErr := unstructured.NestedString(u.Object, "spec", "scope", "serviceAccount")
	if saErr != nil {
		return proctor.EgressGrant{}, fmt.Errorf("grants: spec.scope.serviceAccount: %w", saErr)
	}
	justification, _, _ := unstructured.NestedString(u.Object, "spec", "reason")
	requestedBy, _, _ := unstructured.NestedString(u.Object, "spec", "requestedBy")
	approvedBy, _, _ := unstructured.NestedString(u.Object, "spec", "approvedBy")
	approvalRef, _, _ := unstructured.NestedString(u.Object, "spec", "source")
	approvedAtRaw, approvedAtFound, aaErr := unstructured.NestedString(u.Object, "spec", "approvedAt")
	if aaErr != nil {
		return proctor.EgressGrant{}, fmt.Errorf("grants: spec.approvedAt: %w", aaErr)
	}

	// Approval state machine (issue #46): enforcement honors only a CR whose
	// spec.state is explicitly "approved". Absent (the CRD default is
	// "pending"), "pending", and "denied" all fail closed — the conversion
	// never trusts anything but an explicit approval. The CEL rules pin
	// approved <==> approvedBy on schema-validated writes, but schema
	// validation is best-effort, so the approvedBy refusal below stays as
	// defense in depth.
	state, _, stateErr := unstructured.NestedString(u.Object, "spec", "state")
	if stateErr != nil {
		return proctor.EgressGrant{}, fmt.Errorf("grants: spec.state: %w", stateErr)
	}
	if state != "approved" {
		return proctor.EgressGrant{}, fmt.Errorf("grants: spec.state %q is not \"approved\": pending, denied, or unset CRs are never enforceable", state)
	}

	// Pending state (issue #16): an EgressGrant with no approvedBy is a
	// pending escalation or an unapproved draft, never an enforceable
	// grant. Fail closed: refuse the conversion so the Decider can never
	// allow from it.
	if strings.TrimSpace(approvedBy) == "" {
		return proctor.EgressGrant{}, errors.New("grants: spec.approvedBy missing: pending or unapproved CR; enforcement requires an approver")
	}

	// TTL anchor (issue #47): approved CRs carry spec.approvedAt (an
	// immutable RFC3339 timestamp), and the expiry is approvedAt + TTL — a
	// grant approved long after its escalation still gets its full TTL from
	// the approval moment. Version-compat window: an approved CR predating
	// the field has no approvedAt, so the expiry falls back to
	// creationTimestamp + TTL (the pre-#47 behavior) rather than refusing a
	// legacy CR that was enforceable under the old schema. An
	// unparseable approvedAt is a malformed CR: skip it, never fall back.
	anchor := created.Time
	if approvedAtFound && strings.TrimSpace(approvedAtRaw) != "" {
		parsed, err := time.Parse(time.RFC3339, approvedAtRaw)
		if err != nil {
			return proctor.EgressGrant{}, fmt.Errorf("grants: spec.approvedAt %q is not an RFC3339 timestamp: %w", approvedAtRaw, err)
		}
		if limit := time.Now().Add(approvedAtMaxSkew); parsed.After(limit) {
			return proctor.EgressGrant{}, fmt.Errorf("grants: spec.approvedAt %q is more than %v in the future: refusing an unbounded expiry anchor (clock skew only)", approvedAtRaw, approvedAtMaxSkew)
		}
		anchor = parsed
	}

	ns := strings.TrimSpace(u.GetNamespace())
	if ns == "" {
		return proctor.EgressGrant{}, errors.New("grants: metadata.namespace missing; a grant cannot widen to all namespaces")
	}

	g, err := proctor.NewGrant(proctor.EgressGrant{
		Hosts:          hosts,
		Namespace:      ns,
		ServiceAccount: serviceAccount,
		ExpiresAt:      anchor.Add(ttl),
		Justification:  justification,
		RequestedBy:    requestedBy,
		ApprovedBy:     approvedBy,
		ApprovalRef:    approvalRef,
	})
	if err != nil {
		return proctor.EgressGrant{}, fmt.Errorf("grants: invalid spec: %w", err)
	}
	return g, nil
}

// grantCache is the minimal view of the informer store Source needs: sync
// state plus a snapshot of the cached objects (the dynamic informer stores
// them as *unstructured.Unstructured values).
type grantCache interface {
	HasSynced() bool
	List() []any
}

// informerCache adapts a client-go SharedIndexInformer to grantCache.
type informerCache struct {
	informer cache.SharedIndexInformer
}

func (c informerCache) HasSynced() bool { return c.informer.HasSynced() }
func (c informerCache) List() []any     { return c.informer.GetIndexer().List() }

// StartSource builds a Kubernetes dynamic client, starts a namespaced
// EgressGrant informer, and returns a GrantSource fed by its cache. The
// informer runs until ctx is cancelled. The informer cache is only trusted
// once synced: until then ListGrants errors and the Decider fails closed.
//
// Credentials: kubeconfig selects a kubeconfig file; otherwise the in-cluster
// config is used, falling back to the default loading rules
// ($KUBECONFIG, ~/.kube/config) for local development.
func StartSource(ctx context.Context, kubeconfig, namespace string, logger *slog.Logger) (*Source, error) {
	if logger == nil {
		logger = slog.Default()
	}
	cfg, err := RestConfig(kubeconfig)
	if err != nil {
		return nil, fmt.Errorf("grants: kubernetes config: %w", err)
	}
	dyn, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("grants: dynamic client: %w", err)
	}
	// No resync period: expiry is re-evaluated against the clock at decision
	// time, so TTL never depends on the cache. Revocation lags until the
	// watch delivers the delete/update; relist-on-reconnect is a best-effort
	// mitigation, not a guarantee that a stale cache cannot honor a revoked
	// grant in that window.
	factory := dynamicinformer.NewFilteredDynamicSharedInformerFactory(dyn, 0, namespace, nil)
	informer := factory.ForResource(egressGrantGVR).Informer()
	go factory.Start(ctx.Done())
	return NewSource(informerCache{informer}, logger), nil
}

// RestConfig resolves Kubernetes credentials: an explicit kubeconfig path,
// else in-cluster, else the default loading rules ($KUBECONFIG,
// ~/.kube/config). Exported for the central proctor binary, which writes
// EgressGrant CRs through the same credential resolution.
func RestConfig(kubeconfig string) (*rest.Config, error) {
	overrides := &clientcmd.ConfigOverrides{}
	if kubeconfig != "" {
		return clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
			&clientcmd.ClientConfigLoadingRules{ExplicitPath: kubeconfig}, overrides).ClientConfig()
	}
	if cfg, err := rest.InClusterConfig(); err == nil {
		return cfg, nil
	}
	return clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
		clientcmd.NewDefaultClientConfigLoadingRules(), overrides).ClientConfig()
}
