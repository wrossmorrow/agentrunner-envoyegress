package intake

import (
	"context"
	"sort"
	"sync"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// fakeStore is an in-memory Store for unit tests. It records calls and can
// be made to fail any operation, which is how the commit-then-notify and
// fail-closed paths are exercised without a real API server.
type fakeStore struct {
	mu   sync.Mutex
	objs map[string]*unstructured.Unstructured // key: namespace/name

	// Failure injection.
	failGet    error
	failList   error
	failCreate error
	failUpdate error
	failDelete error

	creates int
	updates int
	deletes int
}

func newFakeStore() *fakeStore {
	return &fakeStore{objs: map[string]*unstructured.Unstructured{}}
}

func key(namespace, name string) string { return namespace + "/" + name }

func (f *fakeStore) seed(obj *unstructured.Unstructured) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.objs[key(obj.GetNamespace(), obj.GetName())] = obj.DeepCopy()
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
	f.objs[k] = stored
	f.creates++
	return stored.DeepCopy(), nil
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
	f.objs[k] = stored
	f.updates++
	return stored.DeepCopy(), nil
}

func (f *fakeStore) Delete(_ context.Context, namespace, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failDelete != nil {
		return f.failDelete
	}
	k := key(namespace, name)
	if _, exists := f.objs[k]; !exists {
		return apierrors.NewNotFound(schema.GroupResource{Group: "egress.agentrunner.dev", Resource: "egressgrants"}, name)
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

// approvedCR builds an already-approved grant CR (approvedBy set).
func approvedCR(namespace, name, host, ttl string, created metav1.Time, approvedBy string) *unstructured.Unstructured {
	obj := pendingCR(namespace, name, host, ttl, created)
	obj.Object["spec"].(map[string]any)["approvedBy"] = approvedBy
	return obj
}

var _ Store = (*fakeStore)(nil)
