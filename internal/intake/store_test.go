package intake

import (
	"context"
	"fmt"
	"sort"
	"sync"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// fakeStore is an in-memory Store for unit tests. It records calls and can
// be made to fail any operation, which is how the commit-then-notify and
// fail-closed paths are exercised without a real API server. Like the API
// server, it maintains metadata.resourceVersion: Create/Update stamp a new
// version, and DeleteIfUnchanged refuses (apierrors.Conflict) when the
// caller's observed version no longer matches.
type fakeStore struct {
	mu   sync.Mutex
	objs map[string]*unstructured.Unstructured // key: namespace/name

	// Failure injection.
	failGet    error
	failList   error
	failCreate error
	failUpdate error
	failDelete error

	// beforeDeleteIfUnchanged, when set, runs before DeleteIfUnchanged
	// applies its precondition check — tests use it to simulate a concurrent
	// mutation (e.g. an approval) landing between the read and the delete.
	// It must not call other fakeStore methods' locks re-entrantly in a way
	// that deadlocks (it runs before the mutex is taken).
	beforeDeleteIfUnchanged func(namespace, name string)

	creates int
	updates int
	deletes int
	rvSeq   int

	// lastUpdate records a deep copy of the object passed to the most recent
	// successful Update, so tests can assert what the write path committed
	// (e.g. that the approval landed state=approved + approvedBy in one
	// resourceVersion-carrying update).
	lastUpdate *unstructured.Unstructured
}

func newFakeStore() *fakeStore {
	return &fakeStore{objs: map[string]*unstructured.Unstructured{}}
}

func key(namespace, name string) string { return namespace + "/" + name }

func (f *fakeStore) seed(obj *unstructured.Unstructured) {
	f.mu.Lock()
	defer f.mu.Unlock()
	stored := obj.DeepCopy()
	// The API server always stamps a resourceVersion; mirror that so
	// precondition semantics are exercised.
	stored.SetResourceVersion(f.nextRV())
	f.objs[key(obj.GetNamespace(), obj.GetName())] = stored
}

func (f *fakeStore) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.objs)
}

func (f *fakeStore) Get(_ context.Context, namespace, name string) (*unstructured.Unstructured, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failGet != nil {
		return nil, f.failGet
	}
	obj, ok := f.objs[key(namespace, name)]
	if !ok {
		return nil, apierrors.NewNotFound(schema.GroupResource{Group: "egress.agentrunner.dev", Resource: "egressgrants"}, name)
	}
	return obj.DeepCopy(), nil
}

func (f *fakeStore) List(_ context.Context, namespace, labelSelector string) ([]*unstructured.Unstructured, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failList != nil {
		return nil, f.failList
	}
	var out []*unstructured.Unstructured
	for _, obj := range f.objs {
		if namespace != "" && obj.GetNamespace() != namespace {
			continue
		}
		if labelSelector != "" && !matchesLabel(obj, labelSelector) {
			continue
		}
		out = append(out, obj.DeepCopy())
	}
	sort.Slice(out, func(i, j int) bool {
		return key(out[i].GetNamespace(), out[i].GetName()) < key(out[j].GetNamespace(), out[j].GetName())
	})
	return out, nil
}

func (f *fakeStore) Create(_ context.Context, obj *unstructured.Unstructured) (*unstructured.Unstructured, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failCreate != nil {
		return nil, f.failCreate
	}
	k := key(obj.GetNamespace(), obj.GetName())
	if _, exists := f.objs[k]; exists {
		return nil, apierrors.NewAlreadyExists(schema.GroupResource{Group: "egress.agentrunner.dev", Resource: "egressgrants"}, obj.GetName())
	}
	stored := obj.DeepCopy()
	stored.SetResourceVersion(f.nextRV())
	f.objs[k] = stored
	f.creates++
	return stored.DeepCopy(), nil
}

// nextRV stamps the next simulated resourceVersion (API-server-like);
// callers hold f.mu.
func (f *fakeStore) nextRV() string {
	f.rvSeq++
	return fmt.Sprintf("rv-%d", f.rvSeq)
}

func (f *fakeStore) Update(_ context.Context, obj *unstructured.Unstructured) (*unstructured.Unstructured, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failUpdate != nil {
		return nil, f.failUpdate
	}
	k := key(obj.GetNamespace(), obj.GetName())
	if _, exists := f.objs[k]; !exists {
		return nil, apierrors.NewNotFound(schema.GroupResource{Group: "egress.agentrunner.dev", Resource: "egressgrants"}, obj.GetName())
	}
	stored := obj.DeepCopy()
	stored.SetResourceVersion(f.nextRV())
	f.objs[k] = stored
	f.updates++
	f.lastUpdate = obj.DeepCopy()
	return stored.DeepCopy(), nil
}

func (f *fakeStore) DeleteIfUnchanged(_ context.Context, namespace, name, resourceVersion string) error {
	if f.beforeDeleteIfUnchanged != nil {
		f.beforeDeleteIfUnchanged(namespace, name)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failDelete != nil {
		return f.failDelete
	}
	k := key(namespace, name)
	obj, exists := f.objs[k]
	if !exists {
		return apierrors.NewNotFound(schema.GroupResource{Group: "egress.agentrunner.dev", Resource: "egressgrants"}, name)
	}
	if resourceVersion != "" && obj.GetResourceVersion() != resourceVersion {
		return apierrors.NewConflict(schema.GroupResource{Group: "egress.agentrunner.dev", Resource: "egressgrants"}, name,
			fmt.Errorf("the stored object has been modified: resourceVersion %q != observed %q", obj.GetResourceVersion(), resourceVersion))
	}
	delete(f.objs, k)
	f.deletes++
	return nil
}

// matchesLabel implements the tiny subset of label-selector semantics the
// reaper needs: a bare "key" (presence) or "key=value".
func matchesLabel(obj *unstructured.Unstructured, selector string) bool {
	for _, part := range splitSelector(selector) {
		k, v, hasValue := cut(part)
		got, ok := obj.GetLabels()[k]
		if !ok {
			return false
		}
		if hasValue && got != v {
			return false
		}
	}
	return true
}

func splitSelector(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == ',' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

func cut(s string) (k, v string, hasValue bool) {
	for i := 0; i < len(s); i++ {
		if s[i] == '=' {
			return s[:i], s[i+1:], true
		}
	}
	return s, "", false
}

// pendingCR builds a pending escalation CR (no approvedBy) for seeding.
func pendingCR(namespace, name, host, ttl string, created metav1.Time) *unstructured.Unstructured {
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "egress.agentrunner.dev/v1alpha1",
		"kind":       "EgressGrant",
		"metadata": map[string]any{
			"name":              name,
			"namespace":         namespace,
			"creationTimestamp": created.UTC().Format("2006-01-02T15:04:05Z"),
			"labels":            map[string]any{EscalationLabel: "true"},
		},
		"spec": map[string]any{
			"ttl":         ttl,
			"requestedBy": namespace + "/builder",
			"reason":      "cannot decide: EGRESS_GRANT_REQUIRED",
			"scope":       map[string]any{"serviceAccount": "builder"},
			"hosts":       map[string]any{"agentJustifiable": []any{host}},
		},
	}}
	return obj
}

// approvedCR builds an already-approved grant CR (state "approved" +
// approvedBy set, the pair the CRD's CEL rules and enforcement require).
func approvedCR(namespace, name, host, ttl string, created metav1.Time, approvedBy string) *unstructured.Unstructured {
	obj := pendingCR(namespace, name, host, ttl, created)
	spec := obj.Object["spec"].(map[string]any)
	spec["state"] = "approved"
	spec["approvedBy"] = approvedBy
	return obj
}

// deniedCR builds a terminal denied escalation CR (state "denied", no
// approvedBy — the CRD requires approvedBy exactly when state=approved).
func deniedCR(namespace, name, host, ttl string, created metav1.Time) *unstructured.Unstructured {
	obj := pendingCR(namespace, name, host, ttl, created)
	spec := obj.Object["spec"].(map[string]any)
	spec["state"] = "denied"
	return obj
}

var _ Store = (*fakeStore)(nil)
