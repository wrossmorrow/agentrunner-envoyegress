// Smoke tests for the deployment manifests in this directory, the CRD under
// ../config/crd, and the image Dockerfiles under ../images.
//
// These are dependency-free structural checks (stdlib only) guarding the
// invariants that CI cannot see otherwise:
//
//   - the CRD requires TTL + provenance at schema level and splits hosts into
//     agent-justifiable vs admin-only lists (the Go core re-validates TTL on
//     read regardless; enforcement is fail-closed),
//   - the settled contract (docs/ARCHITECTURE.md, issue #12): ext_proc /
//     escalation port is 8443 everywhere it appears, no sidecar-audience
//     flag anywhere, /healthz served by both binaries (decision-point on
//     :8080; central proctor on its :8443 debug listener alongside the
//     escalation gRPC surface) — and none
//     of the drifted spellings (the old cross-pod ext_proc port, the
//     sidecar-audience flag) may reappear, see TestSettledContractNoDrift
//     (which walks deploy/ and images/, including this file, so its
//     needle strings are assembled at runtime to stay clean of them),
//   - the RBAC keeps the three trust domains disjoint per ARCHITECTURE: the
//     decision-point SA gets namespaced read-only get/list/watch on
//     egressgrants; the central proctor SA is the grant writer (CRUD +
//     status writes, cluster-scoped); the admin ClusterRole gets
//     get + create/update/patch only (get is the approval flow's mandatory
//     pre-read; still no list/watch, no pod access) and is
//     cluster-scoped, because a grant only authorizes the namespace its
//     object lives in and runner namespaces are unknown at manifest time —
//     a namespaced admin Role could never serve them; nothing requests
//     TokenReview create (caller identity comes from the pod's own
//     ServiceAccount),
//   - the NetworkPolicy admits 8443 ingress to the central proctor (its
//     escalation gRPC surface, deny-only until mTLS) and restricts egress to
//     DNS + the Kubernetes API
//     server, with the API server CIDR shipping as a fail-closed unroutable
//     placeholder that must be edited before applying,
//   - the Deployment is hardened (non-root, read-only root FS, dropped
//     capabilities, projected SA token, resource bounds, probes),
//   - the Dockerfiles are multi-stage with a non-root final user and build
//     their respective commands,
//   - the Envoy bootstrap ConfigMap parses against the real Envoy bootstrap
//     v3 schema (protojson with unknown fields rejected + Envoy's
//     protovalidate constraints), because CI only ever lints it as YAML and
//     an unvalidated bootstrap is a startup-failure class of its own
//     (issue #34: the ext_proc cluster shipped without
//     http2_protocol_options, which gRPC requires of its upstream). Where a
//     real envoy binary is available (ENVOY_BIN or PATH), the same rendered
//     config is additionally run through `envoy --mode validate`.
//
// Admin write-path rules (see README.md): the admin path validates invariants
// and writes the CR only — the Kubernetes API is the single source of truth
// for grants (no private grant store). The successful apply of the CR is the
// commit; notification/audit is a separately recorded outcome that may fail
// independently (audit stays fail-open) and is never a precondition for the
// grant existing.
package deploy

import (
	bootstrapv3 "github.com/envoyproxy/go-control-plane/envoy/config/bootstrap/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/listener/tls_inspector/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/tcp_proxy/v3"
	"google.golang.org/protobuf/encoding/protojson"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sigs.k8s.io/yaml"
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

// requireInClusterProjection asserts the manifest projects the full set of
// files client-go's InClusterConfig() reads from the service-account mount
// directory: token, ca.crt (from the auto-provisioned kube-root-ca.crt
// ConfigMap) and namespace (downwardAPI). A projected serviceAccountToken
// source alone yields only the token file, and InClusterConfig() errors
// before any request when ca.crt or namespace is missing — the pod can never
// reach the Kubernetes API at all (grant watch fails closed to deny-all).
func requireInClusterProjection(t *testing.T, manifest, label string) {
	t.Helper()
	for _, want := range []string{
		"serviceAccountToken:",
		"path: token",
		"name: kube-root-ca.crt",
		"path: ca.crt",
		"downwardAPI:",
		"fieldPath: metadata.namespace",
	} {
		if !strings.Contains(manifest, want) {
			t.Errorf("%s projected volume missing %q: InClusterConfig() requires token, ca.crt and namespace in the mount directory", label, want)
		}
	}
}

// Drifted-contract needles, assembled at runtime because TestSettledContractNoDrift
// scans every file under deploy/ (this one included) for them.
const (
	oldExtProcPort = "50" + "051"
	audienceFlag   = "--" + "audience"
)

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

	var proctorClusterRole, adminClusterRole, adminBinding, decisionPointRole, decisionPointBinding string
	for _, d := range docs {
		switch {
		case strings.Contains(d, "kind: ClusterRole\nmetadata:") && strings.Contains(d, "agentrunner-envoyegress-proctor"):
			proctorClusterRole = d
		case strings.Contains(d, "kind: ClusterRole\nmetadata:") && strings.Contains(d, "agentrunner-envoyegress-admin"):
			adminClusterRole = d
		case strings.Contains(d, "kind: ClusterRoleBinding\nmetadata:") && strings.Contains(d, "agentrunner-envoyegress-admin"):
			adminBinding = d
		case strings.Contains(d, "kind: Role\nmetadata:"):
			decisionPointRole = d
		case strings.Contains(d, "kind: RoleBinding\nmetadata:"):
			decisionPointBinding = d
		}
	}
	if proctorClusterRole == "" || adminClusterRole == "" || adminBinding == "" {
		t.Fatal("rbac.yaml must define the proctor ClusterRole and the cluster-scoped admin ClusterRole + ClusterRoleBinding")
	}
	if decisionPointRole == "" || decisionPointBinding == "" {
		t.Fatal("rbac.yaml must define the namespaced decision-point Role + RoleBinding (enforcement plane is read-only, per ARCHITECTURE)")
	}

	// Central proctor: the grant writer — CRUD + status writes,
	// cluster-scoped (grants are written in runner namespaces, unknown at
	// manifest time).
	proctorVerbs := verbsForGrants(t, proctorClusterRole)
	proctorVerbSet := map[string]bool{}
	for _, v := range proctorVerbs {
		proctorVerbSet[v] = true
	}
	for _, want := range []string{"create", "delete", "get", "list", "patch", "update", "watch"} {
		if !proctorVerbSet[want] {
			t.Errorf("proctor (grant writer) ClusterRole missing verb %q on egressgrants", want)
		}
	}
	if !strings.Contains(proctorClusterRole, `resources: ["egressgrants/status"]`) {
		t.Error("proctor ClusterRole must carry status writes on egressgrants")
	}

	// Decision-point: namespaced, read-only get/list/watch on egressgrants,
	// nothing else — no write verbs (a stale cache must only fail closed).
	dpVerbs := verbsForGrants(t, decisionPointRole)
	allowed := map[string]bool{"get": true, "list": true, "watch": true}
	if len(dpVerbs) == 0 {
		t.Error("decision-point Role must grant get/list/watch on egressgrants")
	}
	for _, v := range dpVerbs {
		if !allowed[v] {
			t.Errorf("decision-point must not have verb %q on egressgrants", v)
		}
	}
	if strings.Count(decisionPointRole, "apiGroups:") != 1 {
		t.Error("decision-point Role must touch egressgrants only")
	}
	if !strings.Contains(decisionPointBinding, "name: decision-point") || !strings.Contains(decisionPointBinding, "namespace: agentrunner-egress") {
		t.Error("decision-point RoleBinding must bind the decision-point ServiceAccount in agentrunner-egress")
	}

	// The admin write path stays cluster-scoped: grants only match the
	// namespace of their own object, so a namespaced admin Role could never
	// authorize a runner namespace. Any namespaced Role in this file must
	// therefore be read-only (the decision-point example).
	if strings.Contains(rbac, "kind: Role\n") {
		for _, d := range docs {
			if !strings.Contains(d, "kind: Role\nmetadata:") {
				continue
			}
			for _, v := range verbsForGrants(t, d) {
				if !allowed[v] {
					t.Errorf("namespaced Role must be read-only on egressgrants (the admin write path must stay cluster-scoped), found verb %q", v)
				}
			}
		}
	}
	if !strings.Contains(adminBinding, "kind: ClusterRole") || !strings.Contains(adminBinding, "name: agentrunner-envoyegress-admin") {
		t.Error("admin ClusterRoleBinding must reference the admin ClusterRole")
	}
	if !strings.Contains(adminBinding, "name: egress-admin") || !strings.Contains(adminBinding, "namespace: agentrunner-egress") {
		t.Error("admin ClusterRoleBinding must bind the egress-admin ServiceAccount in agentrunner-egress")
	}

	// No TokenReview rule anywhere: caller identity comes from the pod's own
	// ServiceAccount; tokenreviews create returns only with the escalation
	// identity threat model.
	if strings.Contains(rbac, `resources: ["tokenreviews"]`) {
		t.Error("rbac.yaml must not grant tokenreviews: nothing in code does TokenReview today")
	}

	// Admin path: get + create/update/patch only; no list/watch, no other
	// resources. `get` is the approval flow's mandatory pre-read (`proctor
	// approve` reads the pending CR before validating and writing it), so it
	// is required, not optional.
	// (Comment text mentions "list/watch", so scan the verbs lines, not raw
	// substrings.)
	verbLines := regexp.MustCompile(`verbs: \[([^\]]*)\]`).FindAllStringSubmatch(adminClusterRole, -1)
	if len(verbLines) != 1 {
		t.Fatalf("admin role should have exactly one rule, found %d", len(verbLines))
	}
	adminVerbSet := map[string]bool{}
	for _, v := range strings.Split(verbLines[0][1], ",") {
		verb := strings.Trim(strings.TrimSpace(v), `"`)
		adminVerbSet[verb] = true
		switch verb {
		case "get", "create", "update", "patch":
		default:
			t.Errorf("admin role must not have verb %q", verb)
		}
	}
	if !adminVerbSet["get"] {
		t.Error("admin ClusterRole must grant `get` on egressgrants: the `proctor approve` flow's mandatory pre-read 403s without it")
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
		"port: 53",
		"port: 443",
		// Where decision-point ingress belongs (documented, not shipped here).
		"decision-point",
	} {
		if !strings.Contains(np, want) {
			t.Errorf("NetworkPolicy missing %q", want)
		}
	}
	// The central proctor now serves the escalation intake gRPC surface on
	// 8443 (plus /healthz + /metrics on the same debug listener), so an
	// explicit 8443 ingress rule is required. It is admitted from any source
	// because the surface is deny-only until mTLS/audience verification
	// lands (see the policy header); ext_proc itself still lives in the
	// runner-pod decision-point, not here.
	if !strings.Contains(np, "port: 8443") {
		t.Error("NetworkPolicy must admit 8443 ingress for the escalation gRPC surface")
	}
	if !strings.Contains(np, "deny-only") && !strings.Contains(np, "DENY-ONLY") {
		t.Error("NetworkPolicy 8443 ingress must be documented as safe only while the surface is deny-only")
	}
	// Egress must be limited: only DNS + API server ports, nothing broader.
	egress := np[strings.Index(np, "  egress:"):]
	if !strings.Contains(egress, "ipBlock:") || strings.Contains(egress, "port: 8443") {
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
		"agentrunner-envoyegress-proctor:",
		"serviceAccountName: proctor",
		"automountServiceAccountToken: false",
		"runAsNonRoot: true",
		"readOnlyRootFilesystem: true",
		`drop: ["ALL"]`,
		"allowPrivilegeEscalation: false",
		"readinessProbe:",
		"livenessProbe:",
		"requests:",
		"limits:",
		// The proctor serves the escalation gRPC surface + /healthz + /metrics
		// on the single debug listener :8443 (the settled escalation port).
		"containerPort: 8443",
		"--addr=:8443",
	} {
		if !strings.Contains(dep, want) {
			t.Errorf("Deployment missing %q", want)
		}
	}
	if !strings.Contains(dep, "namespace: agentrunner-egress") {
		t.Error("Deployment must run in the agentrunner-egress namespace")
	}
	// The grant-write path needs a complete InClusterConfig trio, not just a
	// token (see requireInClusterProjection).
	requireInClusterProjection(t, dep, "proctor Deployment")
	// Settled contract: the central proctor has no ext_proc port and no
	// sidecar-audience flag (ext_proc is the decision-point role). It does
	// expose 8443 for the escalation gRPC surface (see above).
	if strings.Contains(dep, audienceFlag) {
		t.Error("central proctor Deployment must not pass the sidecar-audience flag: ext_proc is the decision-point role")
	}

	svc := mustRead(t, "deploy/proctor-service.yaml")
	if !strings.Contains(svc, "port: 8443") {
		t.Error("Service must expose 8443 (the settled escalation/ext_proc port contract)")
	}
	if !strings.Contains(svc, "escalation") {
		t.Error("Service must be documented as the future escalation-gRPC surface")
	}
}

func TestDecisionPointManifest(t *testing.T) {
	dp := mustRead(t, "deploy/decision-point.yaml")

	for _, want := range []string{
		"serviceAccountName: decision-point",
		"agentrunner-envoyegress-decision-point:",
		"--allow=",
		"--health-addr=:8080",
		"containerPort: 8443",
		"extproc_port: 8443",
		"containerPort: 8080",
		"readOnlyRootFilesystem: true",
		`drop: ["ALL"]`,
		"readinessProbe:",
		"livenessProbe:",
		// The pod's SA holds namespaced get/list/watch on egressgrants (its
		// decision cache is fed by watching grants), so the sidecar must
		// carry API credentials: projected token, automount off, same
		// hardening pattern as proctor-deployment.yaml.
		"automountServiceAccountToken: false",
		"/var/run/secrets/kubernetes.io/serviceaccount",
	} {
		if !strings.Contains(dp, want) {
			t.Errorf("decision-point reference manifest missing %q", want)
		}
	}
	// Settled contract: no sidecar-audience flag; --namespace/--service-account
	// remain documented stubs, unpopulated until downward-API identity lands.
	// Same InClusterConfig requirement as the proctor: the grant watch needs
	// token + ca.crt + namespace, not just a token.
	requireInClusterProjection(t, dp, "decision-point manifest")
	if strings.Contains(dp, audienceFlag) {
		t.Error("decision-point must not pass the sidecar-audience flag: identity comes from the pod's own ServiceAccount")
	}
	if regexp.MustCompile(`(?m)^\s*-\s*--(namespace|service-account)=`).MatchString(dp) {
		t.Error("decision-point --namespace/--service-account stubs must stay unpopulated until session B wires downward-API identity")
	}
}

// parseAllowFlags extracts the --allow entry values from a manifest.
func parseAllowFlags(t *testing.T, manifest string) map[string]bool {
	t.Helper()
	matches := regexp.MustCompile(`--allow=(\S+)`).FindAllStringSubmatch(manifest, -1)
	if len(matches) == 0 {
		t.Fatal("manifest has no --allow entries")
	}
	out := map[string]bool{}
	for _, m := range matches {
		out[m[1]] = true
	}
	return out
}

// parseSNIserverNames extracts the server_names list from the bootstrap's
// SNI filter-chain match.
func parseSNIserverNames(t *testing.T, bootstrap string) map[string]bool {
	t.Helper()
	lines := strings.Split(bootstrap, "\n")
	out := map[string]bool{}
	for i, ln := range lines {
		if strings.TrimSpace(ln) != "server_names:" {
			continue
		}
		for _, next := range lines[i+1:] {
			trimmed := strings.TrimSpace(next)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			if !strings.HasPrefix(trimmed, "- ") {
				break
			}
			entry := strings.TrimPrefix(trimmed, "- ")
			out[strings.Trim(strings.TrimSpace(entry), `"`)] = true
		}
		return out
	}
	t.Fatal("bootstrap has no server_names list")
	return nil
}

// expectedSNIServerNames builds the expected Envoy SNI server_names set from
// the decision-point --allow entries: policy wildcards ("*.example.com") also
// match the apex, whereas Envoy server_names wildcards do not, so each
// "*.name" entry adds an explicit apex "name".
func expectedSNIServerNames(allow map[string]bool) map[string]bool {
	expected := map[string]bool{}
	for entry := range allow {
		expected[entry] = true
		if strings.HasPrefix(entry, "*.") {
			expected[strings.TrimPrefix(entry, "*.")] = true
		}
	}
	return expected
}

func TestExpectedSNIServerNames(t *testing.T) {
	got := expectedSNIServerNames(map[string]bool{
		"pypi.org":      true,
		"*.example.com": true,
	})
	for _, want := range []string{"pypi.org", "*.example.com", "example.com"} {
		if !got[want] {
			t.Errorf("expectedSNIServerNames missing %q", want)
		}
	}
	if got[".example.com"] {
		t.Error("expectedSNIServerNames produced leading-dot \".example.com\" instead of apex \"example.com\"")
	}
	if len(got) != 3 {
		t.Errorf("expectedSNIServerNames len = %d, want 3 (%v)", len(got), got)
	}
}

// TestAllowListMirrorsBootstrapSNI enforces the bootstrap header's
// requirement that the SNI passthrough chain mirrors the decision-point's
// --allow list: an allowlisted name missing from server_names dies in the
// default HCM (a TLS ClientHello is not parseable as HTTP), and an SNI entry
// not in the --allow list passes the SNI matcher without being an intended
// egress destination. Policy wildcards also match the apex, but Envoy's
// server_names wildcard does not, so each "*.name" entry additionally needs
// an explicit apex.
func TestAllowListMirrorsBootstrapSNI(t *testing.T) {
	dp := mustRead(t, "deploy/decision-point.yaml")
	bs := mustRead(t, "deploy/envoy/proctor-bootstrap.yaml")

	allow := parseAllowFlags(t, dp)
	sni := parseSNIserverNames(t, bs)

	expected := expectedSNIServerNames(allow)

	for entry := range expected {
		if !sni[entry] {
			t.Errorf("bootstrap SNI server_names missing %q: the SNI list must mirror the decision-point --allow list", entry)
		}
	}
	for entry := range sni {
		if !expected[entry] {
			t.Errorf("bootstrap SNI server_names carries %q, which is not in the decision-point --allow list: the SNI list must mirror it", entry)
		}
	}
}

// renderEnvoyBootstrap extracts the data.envoy.yaml payload from the
// bootstrap ConfigMap and strips its four-space indent, yielding exactly the
// document Envoy would load.
func renderEnvoyBootstrap(t *testing.T) string {
	t.Helper()
	cm := mustRead(t, "deploy/envoy/proctor-bootstrap.yaml")
	const key = "  envoy.yaml: |\n"
	i := strings.Index(cm, key)
	if i < 0 {
		t.Fatal("bootstrap ConfigMap has no data.envoy.yaml key")
	}
	var lines []string
	for _, ln := range strings.Split(cm[i+len(key):], "\n") {
		if ln == "" {
			lines = append(lines, "")
			continue
		}
		if !strings.HasPrefix(ln, "    ") {
			break
		}
		lines = append(lines, strings.TrimPrefix(ln, "    "))
	}
	return strings.Join(lines, "\n")
}

// TestEnvoyBootstrapSchema validates the rendered bootstrap against the real
// Envoy bootstrap v3 protobuf schema: protojson with unknown fields rejected
// (catches typos, removed/renamed fields, and wrong-shaped typed_config) plus
// Envoy's protovalidate constraints. CI lints the ConfigMap as YAML only, so
// this is the first check that the document is a loadable Envoy config at all
// (issue #34). It runs everywhere `go test` runs — no envoy binary needed.
// The blank imports above register the concrete filter-extension types the
// bootstrap's Any-typed typed_config fields reference, so protojson can
// resolve and schema-check them.
func TestEnvoyBootstrapSchema(t *testing.T) {
	jsonDoc, err := yaml.YAMLToJSON([]byte(renderEnvoyBootstrap(t)))
	if err != nil {
		t.Fatalf("rendered bootstrap is not valid YAML: %v", err)
	}
	var bs bootstrapv3.Bootstrap
	// protojson rejects unknown fields by default (DiscardUnknown=false),
	// which is what makes this a schema check rather than a loose parse.
	if err := protojson.Unmarshal(jsonDoc, &bs); err != nil {
		t.Fatalf("rendered bootstrap does not parse against the Envoy bootstrap v3 schema: %v", err)
	}
	if err := bs.Validate(); err != nil {
		t.Fatalf("rendered bootstrap violates Envoy bootstrap v3 validation constraints: %v", err)
	}

	// Issue #34 proper: the ext_proc filter's grpc_service targets the
	// decision-point cluster, and gRPC requires an HTTP/2-capable upstream.
	// Assert it structurally rather than by substring so the check cannot be
	// satisfied by the wrong cluster (or by comment text).
	for _, c := range bs.StaticResources.Clusters {
		if c.Name == "decision-point" && c.Http2ProtocolOptions == nil {
			t.Error("decision-point cluster must set http2_protocol_options: ext_proc grpc_service needs an HTTP/2-capable upstream (issue #34)")
		}
	}
}

// TestEnvoyBootstrapValidateWithRealEnvoy is the ground truth the issue asks
// for: a real `envoy --mode validate -c envoy.yaml` on the rendered
// bootstrap. It skips when no envoy binary is available (ENVOY_BIN or PATH);
// environments without one fall back to the schema-level checks in
// TestEnvoyBootstrapSchema, and maintainer CI with envoy installed gets the
// full check automatically.
func TestEnvoyBootstrapValidateWithRealEnvoy(t *testing.T) {
	bin := os.Getenv("ENVOY_BIN")
	if bin == "" {
		bin, _ = exec.LookPath("envoy")
	}
	if bin == "" {
		t.Skip("no envoy binary (set ENVOY_BIN or put envoy on PATH); schema-level validation runs in TestEnvoyBootstrapSchema")
	}
	path := filepath.Join(t.TempDir(), "envoy.yaml")
	if err := os.WriteFile(path, []byte(renderEnvoyBootstrap(t)), 0o600); err != nil {
		t.Fatalf("write rendered bootstrap: %v", err)
	}
	out, err := exec.Command(bin, "--mode", "validate", "-c", path).CombinedOutput()
	if err != nil {
		t.Fatalf("envoy --mode validate failed: %v\n%s", err, out)
	}
	t.Logf("envoy --mode validate: %s", out)
}

func TestEnvoyBootstrapContract(t *testing.T) {
	bs := mustRead(t, "deploy/envoy/proctor-bootstrap.yaml")

	if !strings.Contains(bs, "port_value: 8443") {
		t.Error("bootstrap ext_proc cluster must target the settled port 8443")
	}
	if strings.Contains(bs, oldExtProcPort) {
		t.Error("bootstrap must not carry the drifted cross-pod ext_proc port")
	}
	if strings.Contains(bs, "proctor.agents.svc") {
		t.Error("bootstrap must not target a cross-pod proctor DNS name: ext_proc is the local decision-point sidecar")
	}
	if !strings.Contains(bs, "cluster_name: decision-point") {
		t.Error("ext_proc filter must reference the decision-point cluster")
	}
	// The ext_proc cluster targets the fixed loopback literal, so it must be
	// STATIC: a DNS-backed cluster (STRICT_DNS/LOGICAL_DNS) re-resolves the
	// "name" and can drop all hosts on a resolver hiccup, 504ing every
	// ext_proc call even with a healthy sidecar.
	if !strings.Contains(bs, "type: STATIC") {
		t.Error("bootstrap ext_proc cluster must be STATIC (fixed loopback endpoint, no DNS re-resolution)")
	}
	if strings.Contains(bs, "type: STRICT_DNS") || strings.Contains(bs, "type: LOGICAL_DNS") {
		t.Error("bootstrap must not use a DNS-backed cluster type for the loopback literal 127.0.0.1: use STATIC")
	}
	// Enforcement credit belongs to cmd/decision-point, not cmd/proctor.
	if !strings.Contains(bs, "cmd/decision-point") {
		t.Error("bootstrap header must credit cmd/decision-point with enforcement")
	}
}

// TestSettledContractNoDrift is the greppable contract from issue #12: no
// deploy/ or images/ artifact may carry the drifted spellings — the old
// cross-pod ext_proc port and the sidecar-audience flag. This test file
// lives under deploy/ and is scanned too, so the needles are assembled at
// runtime rather than written out literally.
func TestSettledContractNoDrift(t *testing.T) {
	for _, root := range []string{"deploy", "images"} {
		err := filepath.Walk(filepath.Join("..", root), func(path string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() {
				return err
			}
			content := mustRead(t, strings.TrimPrefix(path, "../"))
			for _, bad := range []string{oldExtProcPort, audienceFlag} {
				if strings.Contains(content, bad) {
					t.Errorf("%s contains drifted contract spelling %q", path, bad)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}
}

func TestDockerfiles(t *testing.T) {
	for _, tc := range []struct{ path, binary string }{
		{"images/proctor/Dockerfile", "./cmd/proctor"},
		{"images/decision-point/Dockerfile", "./cmd/decision-point"},
	} {
		t.Run(tc.binary, func(t *testing.T) {
			dockerfile := mustRead(t, tc.path)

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
			if !strings.Contains(dockerfile, tc.binary) {
				t.Errorf("Dockerfile must build %s", tc.binary)
			}
		})
	}
}

// TestDockerfilesCopyAllImportedSource guards against the failure class from
// issue #30: an enumerated COPY list in the build stage that misses a
// top-level source directory the binary transitively imports, so the image
// build fails with "package not found" even though the local build passes.
// For each image, every top-level repo directory containing a package in the
// binary's transitive dependency graph must be covered by a COPY instruction
// (or a full-tree "COPY . .").
func TestDockerfilesCopyAllImportedSource(t *testing.T) {
	module := readModulePath(t)

	for _, tc := range []struct{ path, cmd string }{
		{"images/proctor/Dockerfile", "./cmd/proctor"},
		{"images/decision-point/Dockerfile", "./cmd/decision-point"},
	} {
		t.Run(tc.cmd, func(t *testing.T) {
			listCmd := exec.Command("go", "list", "-deps", "-f", "{{.ImportPath}}", tc.cmd)
			listCmd.Dir = ".." // go list must run at the module root, not in deploy/
			out, err := listCmd.Output()
			if err != nil {
				t.Fatalf("go list -deps %s: %v", tc.cmd, err)
			}

			tops := map[string]bool{}
			for line := range strings.SplitSeq(strings.TrimSpace(string(out)), "\n") {
				pkg := strings.TrimSpace(line)
				rest, ok := strings.CutPrefix(pkg, module+"/")
				if !ok {
					continue // stdlib or external module
				}
				top, _, _ := strings.Cut(rest, "/")
				tops[top] = true
			}

			copied := dockerfileCopySources(t, tc.path)
			for dir := range maps.Keys(tops) {
				covered := false
				for _, src := range copied {
					if src == "." || src == dir || strings.HasPrefix(src, dir+"/") {
						covered = true
						break
					}
				}
				if !covered {
					t.Errorf("%s transitively imports repo packages under top-level dir %q (issue #30), "+
						"but the Dockerfile never COPYs it into the build stage; add \"COPY %s/ %s/\"",
						tc.path, dir, dir, dir)
				}
			}
		})
	}
}

// readModulePath returns the module path declared in the root go.mod.
func readModulePath(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		if mod, ok := strings.CutPrefix(strings.TrimSpace(line), "module "); ok {
			return strings.TrimSpace(mod)
		}
	}
	t.Fatalf("go.mod declares no module path")
	return ""
}

// dockerfileCopySources returns the normalized source paths of all COPY
// instructions in a Dockerfile (flags and trailing slashes stripped).
func dockerfileCopySources(t *testing.T, path string) []string {
	t.Helper()
	var sources []string
	for line := range strings.SplitSeq(mustRead(t, path), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != "COPY" {
			continue
		}
		for _, src := range fields[1 : len(fields)-1] {
			if strings.HasPrefix(src, "--") {
				continue
			}
			sources = append(sources, strings.TrimSuffix(src, "/"))
		}
	}
	return sources
}
