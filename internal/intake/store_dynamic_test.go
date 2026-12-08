package intake

import (
	"context"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/scheme"
)

func TestHelpers(t *testing.T) {
	created := metav1.NewTime(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))

	t.Run("IsPending by approvedBy presence", func(t *testing.T) {
		p := pendingCR("agents", "e1", "pypi.org", "1h", created)
		if !IsPending(p) {
			t.Error("CR without approvedBy must be pending")
		}
		a := approvedCR("agents", "e1", "pypi.org", "1h", created, "admin-1")
		if IsPending(a) {
			t.Error("CR with approvedBy must not be pending")
		}
	})

	t.Run("IsEscalation by label", func(t *testing.T) {
		p := pendingCR("agents", "e1", "pypi.org", "1h", created)
		if !IsEscalation(p) {
			t.Error("labeled CR must be an escalation")
		}
		unlabeled := pendingCR("agents", "e1", "pypi.org", "1h", created)
		unlabeled.Object["metadata"].(map[string]any)["labels"] = map[string]any{}
		if IsEscalation(unlabeled) {
			t.Error("unlabeled CR must not be an escalation")
		}
	})

	t.Run("Expiry", func(t *testing.T) {
		p := pendingCR("agents", "e1", "pypi.org", "90m", created)
		exp, ok := Expiry(p)
		if !ok {
			t.Fatal("Expiry must succeed for a well-formed CR")
		}
		want := created.Add(90 * time.Minute)
		if !exp.Equal(want) {
			t.Errorf("Expiry = %v, want %v", exp, want)
		}
	})

	// Issue #47: approvedAt anchors the expiry for approved CRs.
	t.Run("Expiry anchors on approvedAt", func(t *testing.T) {
		a := approvedCR("agents", "e1", "pypi.org", "90m", created, "admin-1")
		approvedAt := created.Add(2 * time.Hour)
		a.Object["spec"].(map[string]any)["approvedAt"] = approvedAt.UTC().Format(time.RFC3339)
		exp, ok := Expiry(a)
		if !ok {
			t.Fatal("Expiry must succeed for an approvedAt-anchored CR")
		}
		if want := approvedAt.Add(90 * time.Minute); !exp.Equal(want) {
			t.Errorf("Expiry = %v, want %v (approvedAt + TTL)", exp, want)
		}
	})

	t.Run("Expiry rejects bad approvedAt", func(t *testing.T) {
		// An unparseable approvedAt is not decidable: fail closed, and never
		// silently fall back to creationTimestamp.
		a := approvedCR("agents", "e1", "pypi.org", "90m", created, "admin-1")
		a.Object["spec"].(map[string]any)["approvedAt"] = "yesterday-ish"
		if _, ok := Expiry(a); ok {
			t.Error("Expiry must reject a malformed approvedAt")
		}
	})

	t.Run("Expiry rejects non-string approvedAt", func(t *testing.T) {
		// A non-string approvedAt (e.g. approvedAt: 42) is not decidable:
		// fail closed rather than silently anchoring on creationTimestamp,
		// matching internal/grants ConvertGrant's hard-error handling.
		a := approvedCR("agents", "e1", "pypi.org", "90m", created, "admin-1")
		a.Object["spec"].(map[string]any)["approvedAt"] = 42
		if _, ok := Expiry(a); ok {
			t.Error("Expiry must reject a non-string approvedAt")
		}
	})

	t.Run("Expiry rejects far-future approvedAt", func(t *testing.T) {
		// approvedAt is client-writable; a far-future anchor would push the
		// expiry (approvedAt + TTL) arbitrarily far out and void the TTL cap.
		// Only small clock-skew forward-dating is tolerated — fail closed.
		a := approvedCR("agents", "e1", "pypi.org", "90m", created, "admin-1")
		a.Object["spec"].(map[string]any)["approvedAt"] = time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
		if _, ok := Expiry(a); ok {
			t.Error("Expiry must reject a far-future approvedAt")
		}
	})

	t.Run("Expiry rejects bad ttl", func(t *testing.T) {
		for _, ttl := range []string{"", "soon", "0s", "-5m", "169h"} {
			p := pendingCR("agents", "e1", "pypi.org", ttl, created)
			if _, ok := Expiry(p); ok {
				t.Errorf("Expiry must reject ttl %q", ttl)
			}
		}
	})

	t.Run("Ref", func(t *testing.T) {
		p := pendingCR("agents", "e1", "pypi.org", "1h", created)
		if got := Ref(p); got != "agents/e1" {
			t.Errorf("Ref = %q, want agents/e1", got)
		}
	})

	t.Run("escalationCRName is deterministic and stable per tuple", func(t *testing.T) {
		a := escalationCRName("pypi.org", "agents", "builder")
		b := escalationCRName("pypi.org", "agents", "builder")
		c := escalationCRName("pypi.org", "agents", "other")
		if a != b {
			t.Error("same tuple must yield the same name")
		}
		if a == c {
			t.Error("different service account must yield a different name")
		}
	})
}

func TestDynamicStore(t *testing.T) {
	obj := pendingCR("agents", "e1", "pypi.org", "1h", metav1.Now())
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(
		scheme.Scheme,
		map[schema.GroupVersionResource]string{egressGrantGVR: "EgressGrantList"},
		obj.DeepCopy(),
	)
	store := NewStore(dyn)
	ctx := context.Background()

	// Get the seeded object.
	got, err := store.Get(ctx, "agents", "e1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !IsEscalation(got) || !IsPending(got) {
		t.Fatalf("seeded object round-tripped wrong: %+v", got)
	}

	// List by label.
	list, err := store.List(ctx, "", EscalationLabel)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(list) != 1 || Ref(list[0]) != "agents/e1" {
		t.Fatalf("List = %v, want [agents/e1]", list)
	}

	// Create a new object, then expect an error on a duplicate.
	fresh := pendingCR("agents", "e2", "example.com", "2h", metav1.Now())
	if _, err := store.Create(ctx, fresh); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := store.Create(ctx, fresh.DeepCopy()); err == nil {
		t.Fatal("Create of a duplicate must fail")
	}

	// Update flips it out of pending.
	cur, _ := store.Get(ctx, "agents", "e2")
	_ = unstructured.SetNestedField(cur.Object, "admin-1", "spec", "approvedBy")
	if _, err := store.Update(ctx, cur); err != nil {
		t.Fatalf("Update: %v", err)
	}
	after, _ := store.Get(ctx, "agents", "e2")
	if IsPending(after) {
		t.Error("after setting approvedBy the CR must no longer be pending")
	}

	// DeleteIfUnchanged with the observed resourceVersion removes it.
	rv := after.GetResourceVersion()
	if err := store.DeleteIfUnchanged(ctx, "agents", "e2", rv); err != nil {
		t.Fatalf("DeleteIfUnchanged: %v", err)
	}
	if _, err := store.Get(ctx, "agents", "e2"); err == nil {
		t.Error("Get after DeleteIfUnchanged must fail")
	}
}
