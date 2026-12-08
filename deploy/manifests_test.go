// Smoke tests for the deployment manifests in this directory, the CRD under
// ../config/crd, and the image Dockerfile under ../images/proctor.
//
// These are dependency-free structural checks (stdlib only) guarding the
// invariants that CI cannot see otherwise:
//
//   - the CRD requires TTL + provenance at schema level and splits hosts into
//     agent-justifiable vs admin-only lists (the Go core re-validates TTL on
//     read regardless; enforcement is fail-closed),
//   - the RBAC keeps the two trust domains disjoint: the enforcement SA gets
//     read-only grant access + TokenReview create and no CR write verbs; the
//     admin Role gets create/update/patch only (no watch/list, no pod access),
//   - the NetworkPolicy restricts proctor ingress to labeled Envoy sidecars
//     and egress to DNS + the Kubernetes API server,
//   - the Deployment is hardened (non-root, read-only root FS, dropped
//     capabilities, projected SA token, resource bounds, probes),
//   - the Dockerfile is multi-stage with a non-root final user.
//
// Admin write-path rules (see README.md): the admin path validates invariants
// and writes the CR only — the Kubernetes API is the single source of truth
// for grants (no private grant store). The successful apply of the CR is the
// commit; notification/audit is a separately recorded outcome that may fail
// independently (audit stays fail-open) and is never a precondition for the
// grant existing.
package deploy

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func mustRead(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", path))
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

func TestCRD(t *testing.T) {
	crd := mustRead(t, "config/crd/egress.agentrunner.dev_egressgrants.yaml")

	for _, want := range []string{
		"name: egressgrants.egress.agentrunner.dev",
		"group: egress.agentrunner.dev",
		"kind: EgressGrant",
		"name: v1alpha1",
	} {
		if !strings.Contains(crd, want) {
			t.Errorf("CRD missing %q", want)
		}
	}

	// Required fields: TTL + provenance must be schema-enforced.
	for _, req := range []string{"ttl", "requestedBy", "reason", "hosts"} {
		if !regexp.MustCompile(`(?m)^\s*- ` + req + `\s*$`).MatchString(crd) {
			t.Errorf("CRD spec.required missing %q", req)
		}
	}

	// TTL CEL rule: positive duration with an explicit maximum.
	if !strings.Contains(crd, "duration(self) > duration('0s')") ||
		!strings.Contains(crd, "duration('168h')") {
		t.Error("CRD ttl must CEL-validate a positive duration capped at 168h")
	}

	// Hosts split: agent-justifiable vs admin-only, plus non-empty CEL rule.
	for _, want := range []string{"agentJustifiable:", "adminOnly:", "agentJustifiable.size() > 0"} {
		if !strings.Contains(crd, want) {
			t.Errorf("CRD missing host split element %q", want)
		}
	}

	// status reserved for observation only, separate subresource.
	if !strings.Contains(crd, "status: {}") {
		t.Error("CRD must declare the status subresource")
	}
	if !strings.Contains(crd, "Reserved for observation only") {
		t.Error("CRD status must be documented as observation-only")
	}
}

// verbsForGrants extracts the verbs on the egressgrants rule from a manifest.
func verbsForGrants(t *testing.T, manifest string) []string {
	t.Helper()
	idx := strings.Index(manifest, `resources: ["egressgrants"]`)
	if idx < 0 {
		t.Fatal("no egressgrants rule found")
	}
	m := regexp.MustCompile(`verbs: \[([^\]]*)\]`).FindStringSubmatch(manifest[idx:])
	if m == nil {
		t.Fatal("egressgrants rule has no verbs")
	}
	var verbs []string
	for _, v := range strings.Split(m[1], ",") {
		verbs = append(verbs, strings.Trim(strings.TrimSpace(v), `"`))
	}
	return verbs
}

func TestRBACTrustDomains(t *testing.T) {
	rbac := mustRead(t, "deploy/rbac.yaml")
	docs := strings.Split(rbac, "\n---\n")

	var proctorClusterRole, adminRole string
	for _, d := range docs {
		switch {
		case strings.Contains(d, "kind: ClusterRole\nmetadata:") && strings.Contains(d, "agentrunner-envoyegress-proctor"):
			proctorClusterRole = d
		case strings.Contains(d, "kind: Role\nmetadata:") && strings.Contains(d, "agentrunner-envoyegress-admin"):
			adminRole = d
		}
	}
	if proctorClusterRole == "" || adminRole == "" {
		t.Fatal("rbac.yaml must define the proctor ClusterRole and the admin Role")
	}

	// Enforcement plane: read-only grants + TokenReview create, nothing else.
	allowed := map[string]bool{"get": true, "list": true, "watch": true}
	for _, v := range verbsForGrants(t, proctorClusterRole) {
		if !allowed[v] {
			t.Errorf("proctor must not have verb %q on egressgrants", v)
		}
	}
	if !strings.Contains(proctorClusterRole, `resources: ["tokenreviews"]`) ||
		!strings.Contains(proctorClusterRole, `verbs: ["create"]`) {
		t.Error("proctor must be able to create tokenreviews")
	}

	// Admin path: create/update/patch only; no watch/list, no other resources.
	// (Comment text mentions "watch/list", so scan the verbs lines, not raw
	// substrings.)
	verbLines := regexp.MustCompile(`verbs: \[([^\]]*)\]`).FindAllStringSubmatch(adminRole, -1)
	if len(verbLines) != 1 {
		t.Fatalf("admin role should have exactly one rule, found %d", len(verbLines))
	}
	for _, v := range strings.Split(verbLines[0][1], ",") {
		switch strings.Trim(strings.TrimSpace(v), `"`) {
		case "create", "update", "patch":
		default:
			t.Errorf("admin role must not have verb %q", strings.Trim(strings.TrimSpace(v), `"`))
		}
	}
	if strings.Count(adminRole, "apiGroups:") != 1 {
		t.Error("admin role must touch egressgrants only")
	}
}

func TestNetworkPolicy(t *testing.T) {
	np := mustRead(t, "deploy/networkpolicy.yaml")

	for _, want := range []string{
		"policyTypes:",
		"- Ingress",
		"- Egress",
		"agentrunner.dev/egress: enabled",
		"agentrunner.dev/role: envoy-sidecar",
		"port: 8443",
		"port: 53",
		"port: 443",
	} {
		if !strings.Contains(np, want) {
			t.Errorf("NetworkPolicy missing %q", want)
		}
	}
	// Egress must be limited: only DNS + API server ports, nothing broader.
	egress := np[strings.Index(np, "  egress:"):]
	if !strings.Contains(egress, "ipBlock:") || strings.Contains(egress, "port: 8443") {
		t.Error("NetworkPolicy egress should allow only DNS + API server (ipBlock)")
	}
}

func TestProctorDeploymentHardening(t *testing.T) {
	dep := mustRead(t, "deploy/proctor-deployment.yaml")

	for _, want := range []string{
		"serviceAccountName: proctor",
		"automountServiceAccountToken: false",
		"serviceAccountToken:",
		"runAsNonRoot: true",
		"readOnlyRootFilesystem: true",
		`drop: ["ALL"]`,
		"allowPrivilegeEscalation: false",
		"readinessProbe:",
		"livenessProbe:",
		"requests:",
		"limits:",
	} {
		if !strings.Contains(dep, want) {
			t.Errorf("Deployment missing %q", want)
		}
	}
	if !strings.Contains(dep, "namespace: agentrunner-egress") {
		t.Error("Deployment must run in the agentrunner-egress namespace")
	}

	svc := mustRead(t, "deploy/proctor-service.yaml")
	if !strings.Contains(svc, "port: 8443") {
		t.Error("Service must expose the ext_proc port 8443")
	}
}

func TestDockerfile(t *testing.T) {
	dockerfile := mustRead(t, "images/proctor/Dockerfile")

	if n := strings.Count(dockerfile, "\nFROM "); n < 2 {
		t.Errorf("Dockerfile should be multi-stage, found %d FROM lines", n)
	}
	if !strings.Contains(dockerfile, "gcr.io/distroless/") {
		t.Error("final stage should be distroless")
	}
	if !regexp.MustCompile(`(?m)^USER nonroot`).MatchString(dockerfile) {
		t.Error("final stage must run as non-root")
	}
	if strings.Contains(dockerfile, "apt-get") || strings.Contains(dockerfile, "apk ") {
		t.Error("no package manager may remain in the final stage")
	}
}
