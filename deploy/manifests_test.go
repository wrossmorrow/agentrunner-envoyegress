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
//     admin ClusterRole gets create/update/patch only (no watch/list, no pod
//     access) and is cluster-scoped, because a grant only authorizes the
//     namespace its object lives in and runner namespaces are unknown at
//     manifest time — a namespaced admin Role could never serve them,
//   - the NetworkPolicy restricts proctor ingress to labeled Envoy sidecars
//     and egress to DNS + the Kubernetes API server, with the API server
//     CIDR shipping as a fail-closed unroutable placeholder that must be
//     edited before applying,
//   - the Deployment is hardened (non-root, read-only root FS, dropped
//     capabilities, projected SA token, resource bounds), launches the
//     decision-point binary with flags it actually implements, and settles
//     the ext_proc port at 50051 across Deployment, Service, NetworkPolicy,
//     and the Envoy bootstrap (readiness is a native gRPC probe on numeric
//     port 50051 — grpc probes do not accept named ports),
//   - the Dockerfile is multi-stage with a non-root final user and builds
//     ./cmd/decision-point.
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

	var proctorClusterRole, adminClusterRole, adminBinding string
	for _, d := range docs {
		switch {
		case strings.Contains(d, "kind: ClusterRole\nmetadata:") && strings.Contains(d, "agentrunner-envoyegress-proctor"):
			proctorClusterRole = d
		case strings.Contains(d, "kind: ClusterRole\nmetadata:") && strings.Contains(d, "agentrunner-envoyegress-admin"):
			adminClusterRole = d
		case strings.Contains(d, "kind: ClusterRoleBinding\nmetadata:") && strings.Contains(d, "agentrunner-envoyegress-admin"):
			adminBinding = d
		}
	}
	if proctorClusterRole == "" || adminClusterRole == "" || adminBinding == "" {
		t.Fatal("rbac.yaml must define the proctor ClusterRole and the cluster-scoped admin ClusterRole + ClusterRoleBinding")
	}
	// Grants only authorize the namespace their object lives in (runner
	// namespaces unknown at manifest time), so the admin write path must be
	// cluster-scoped; a namespaced Role could never serve runner namespaces.
	if strings.Contains(rbac, "kind: Role\n") {
		t.Error("admin write path must not be a namespaced Role: grants only match the namespace of their own object, so a Role bound in agentrunner-egress could never authorize a runner namespace")
	}
	if !strings.Contains(adminBinding, "kind: ClusterRole") || !strings.Contains(adminBinding, "name: agentrunner-envoyegress-admin") {
		t.Error("admin ClusterRoleBinding must reference the admin ClusterRole")
	}
	if !strings.Contains(adminBinding, "name: egress-admin") || !strings.Contains(adminBinding, "namespace: agentrunner-egress") {
		t.Error("admin ClusterRoleBinding must bind the egress-admin ServiceAccount in agentrunner-egress")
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
	verbLines := regexp.MustCompile(`verbs: \[([^\]]*)\]`).FindAllStringSubmatch(adminClusterRole, -1)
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
	if strings.Count(adminClusterRole, "apiGroups:") != 1 {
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
		"port: 50051",
		"port: 53",
		"port: 443",
	} {
		if !strings.Contains(np, want) {
			t.Errorf("NetworkPolicy missing %q", want)
		}
	}
	// Egress must be limited: only DNS + API server ports, nothing broader.
	egress := np[strings.Index(np, "  egress:"):]
	if !strings.Contains(egress, "ipBlock:") || strings.Contains(egress, "port: 50051") {
		t.Error("NetworkPolicy egress should allow only DNS + API server (ipBlock)")
	}
	// The API server CIDR placeholder must fail closed: an unroutable
	// documentation CIDR (RFC 5737 TEST-NET-1), not a broad internal range.
	if !strings.Contains(egress, "cidr: 192.0.2.1/32") {
		t.Error("NetworkPolicy API server egress must ship the fail-closed 192.0.2.1/32 placeholder (operators must set the real CIDR before applying)")
	}
	if strings.Contains(egress, "10.0.0.0/8") {
		t.Error("NetworkPolicy must not ship a broad 10.0.0.0/8 API server placeholder: an unedited apply would widen proctor egress to every internal 10/8 address")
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
		"requests:",
		"limits:",
		"containerPort: 50051",
		"--allow=",
	} {
		if !strings.Contains(dep, want) {
			t.Errorf("Deployment missing %q", want)
		}
	}
	if !strings.Contains(dep, "namespace: agentrunner-egress") {
		t.Error("Deployment must run in the agentrunner-egress namespace")
	}

	// The manifest contract: the Deployment launches only flags
	// cmd/decision-point implements (--allow, --server-options, --namespace,
	// --service-account), exposes only the ext_proc port 50051 the Envoy
	// bootstrap dials, and gates readiness with a native gRPC probe on that
	// listener: envoy-extproc-sdk-go registers grpc.health.v1.Health on the
	// ext_proc listener itself (the binary's HTTP /healthz on :8080 and SDK
	// metrics listener on :9090 are deliberately unexposed and unadmitted).
	args := regexp.MustCompile(`(?m)^\s+- --?(\S+)`).FindAllStringSubmatch(dep, -1)
	if len(args) == 0 {
		t.Error("Deployment must launch the decision-point binary with explicit flags")
	}
	implemented := map[string]bool{"--allow": true, "--server-options": true, "--namespace": true, "--service-account": true}
	for _, m := range args {
		flagName := "--" + strings.SplitN(m[1], "=", 2)[0]
		if !implemented[flagName] {
			t.Errorf("Deployment launches unimplemented flag %q: cmd/decision-point implements only --allow, --server-options, --namespace, --service-account", flagName)
		}
	}
	ports := regexp.MustCompile(`(?m)containerPort:\s*(\d+)`).FindAllStringSubmatch(dep, -1)
	if len(ports) != 1 || ports[0][1] != "50051" {
		t.Errorf("Deployment must expose exactly one container port, 50051 (matching the Envoy bootstrap); found %v", ports)
	}
	if !strings.Contains(dep, "name: grpc-extproc") {
		t.Error("the 50051 container port must be named grpc-extproc so probes and the Service can target it")
	}
	// Probe policy: pods would otherwise go Ready at container start, before
	// the ext_proc listener is up, and Envoy (failure_mode_allow: false)
	// would 504 requests routed to them, so readiness must be a native kubelet
	// grpc probe on the ext_proc listener (the SDK registers
	// grpc.health.v1.Health there). core/v1 GRPCAction.port is int32: the API
	// server rejects named ports here (named ports are only valid for
	// httpGet/tcpSocket/Service targetPort), so assert the numeric port
	// literally — a bare "grpc:" check passes with a named port that kubectl
	// apply would reject.
	if !regexp.MustCompile(`(?ms)readinessProbe:\s*\n\s*grpc:\s*\n\s*port: 50051\b`).MatchString(dep) {
		t.Error("Deployment must configure a native grpc readinessProbe on numeric port 50051 (GRPCAction.port is int32; named ports fail to decode): without it, pods go Ready before the listener is serving and Envoy (failure_mode_allow: false) 504s requests routed to them")
	}
	// Only grpc-type probes are admissible: httpGet/tcpSocket/exec probes
	// would either target an HTTP endpoint the NetworkPolicy never admits
	// (8080 /healthz, 9090 /metrics) or gate on a bare TCP accept, which is
	// what the readiness-on-listener contract is meant to avoid.
	for _, unwanted := range []string{"httpGet:", "tcpSocket:", "exec:"} {
		if strings.Contains(dep, unwanted) {
			t.Errorf("Deployment must not contain %q: readiness must be a native grpc probe on 50051", unwanted)
		}
	}

	svc := mustRead(t, "deploy/proctor-service.yaml")
	if !strings.Contains(svc, "port: 50051") {
		t.Error("Service must expose the ext_proc port 50051 (matching deploy/envoy/proctor-bootstrap.yaml)")
	}
	if !strings.Contains(svc, "targetPort: grpc-extproc") {
		t.Error("Service must target the grpc-extproc port by name")
	}

	// The Envoy bootstrap dials the decision-point on 50051; keep the
	// manifests and the bootstrap in agreement.
	bootstrap := mustRead(t, "deploy/envoy/proctor-bootstrap.yaml")
	if !strings.Contains(bootstrap, "port_value: 50051") {
		t.Error("Envoy bootstrap must dial the decision-point ext_proc port 50051")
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
	// The image builds the decision-point binary (the ext_proc server per
	// docs/ARCHITECTURE.md).
	if !strings.Contains(dockerfile, "./cmd/decision-point") {
		t.Error("Dockerfile must build ./cmd/decision-point")
	}
}
