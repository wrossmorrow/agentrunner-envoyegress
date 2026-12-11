// Smoke tests for the deployment manifests in this directory, the CRD under
// ../config/crd, and the image Dockerfiles under ../images.
//
// These are dependency-free structural checks (stdlib only) guarding the
// invariants that CI cannot see otherwise:
//
//   - the CRD requires TTL + provenance at schema level and splits hosts into
//     agent-justifiable vs admin-only lists (the Go core re-validates TTL on
//     read regardless; enforcement is fail-closed),
//   - the settled contract (docs/ARCHITECTURE.md, issue #12, UDS variant
//     issue #78): the escalation port is 8443 where it appears, ext_proc is
//     served by the decision-point on a pod-private Unix domain socket
//     (no TCP ext_proc listener), no sidecar-audience
//     flag anywhere, /healthz served by both binaries (decision-point on
//     :8080; central proctor on a dedicated :8080 --health-addr listener and,
//     during the issue #86 migration bridge, on its :8443 debug listener
//     alongside the escalation gRPC surface) — and none
//     of the drifted spellings (the old cross-pod ext_proc port, the
//     sidecar-audience flag) may reappear, see TestSettledContractNoDrift
//     (which walks deploy/ and images/, including this file, so its
//     needle strings are assembled at runtime to stay clean of them),
//   - the RBAC keeps the three trust domains disjoint per ARCHITECTURE: the
//     decision-point SA gets namespaced read-only get/list/watch on
//     egressgrants; the central proctor SA is the grant writer (CRUD +
//     status writes, cluster-scoped); the admin ClusterRole gets
//     get + list + create/update/patch only (get is the approval flow's
//     mandatory pre-read and list supports the cross-door covering-denial
//     scan; still no watch, no delete, no pod access) and is
//     cluster-scoped, because a grant only authorizes the namespace its
//     object lives in and runner namespaces are unknown at manifest time —
//     a namespaced admin Role could never serve them; the only
//     caller-auth grants are proctor-side TokenReview create for the opt-in
//     --auth-mode interceptor (issue #88) and proctor-side SubjectAccessReview
//     create for the Approve/Deny RPCs (issue #91) — decision-point and admin
//     never carry either, and the only rule granting the custom approve/deny
//     verbs is the unbound approver ClusterRole (every granted verb needs a
//     live in-tree consumer)
//   - the Envoy bootstrap is the explicit forward-proxy topology from
//     issue #40 with the internal-listener SNI re-check from issue #76
//     (HTTP_PROXY/HTTPS_PROXY + CONNECT + dynamic_forward_proxy; the outer
//     CONNECT route hops through the tls_inspect internal listener so
//     decision-point policy-checks the real TLS SNI, not just the claimed
//     CONNECT :authority): parsed offline into bootstrapv3.Bootstrap with
//     protojson so `just check` catches Envoy proto typos without docker,
//     with filter order, route matchers, and the dns_cache_config shared
//     (full proto equality) between the dynamic_forward_proxy HTTP filters
//     and their cluster — `envoy --mode validate` does not catch a
//     cache-config mismatch),
//   - the NetworkPolicy admits 8443 ingress to the central proctor (its
//     escalation gRPC surface, deny-only until mTLS), ships no any-source
//     8080 health/debug ingress until issue #95 settles the scrape path,
//     and restricts egress to DNS + the Kubernetes API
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
	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	dfpcluster "github.com/envoyproxy/go-control-plane/envoy/extensions/clusters/dynamic_forward_proxy/v3"
	dfpfilter "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/dynamic_forward_proxy/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	// Named import: the contract test asserts on the internal-listener
	// bootstrap extension typed_config (issue #76); it also registers the
	// proto so protojson resolves its @type URL.
	internallistenerv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/bootstrap/internal_listener/v3"
	// Blank import: register the router proto so protojson can resolve its
	// @type URL inside the bootstrap.
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/router/v3"
	// Named imports: the contract test asserts on the listener filter and
	// the tunneling tcp_proxy config directly (issue #76 SNI re-check).
	// (The router proto stays registered transitively via the named
	// imports above.)
	tlsinspectv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/listener/tls_inspector/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	tcpproxyv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/tcp_proxy/v3"
	upstreamhttpv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/http/v3"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sigs.k8s.io/yaml"
	"strings"
	"testing"
	"time"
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
	// loopbackExtProc is the pre-issue-#78 spelling of the ext_proc
	// endpoint (a pod-loopback TCP listener). Assembled at runtime because
	// this test file scans the docs it greps.
	loopbackExtProc = "127.0.0.1" + ":" + "8443"
	extprocSocket   = "/var/run/decision-point/" + "extproc.sock"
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

	// Approval state machine (issue #46): spec.state is a pending|approved|
	// denied enum defaulting to pending; transitions are only allowed from
	// pending (approved and denied are terminal — the only way out is
	// delete); and approvedBy is required exactly when state=approved.
	// Enforcement additionally converts only explicit state=approved CRs
	// (internal/grants.ConvertGrant), so a drifted rule here would silently
	// widen what can become enforceable.
	for _, want := range []string{
		"state:",
		"- pending",
		"- approved",
		"- denied",
		"default: pending",
		"!has(oldSelf.state) || oldSelf.state == 'pending' ||",
		"self.state == oldSelf.state",
		"!has(self.approvedBy) || self.state == 'approved'",
		"self.state != 'approved' || has(self.approvedBy)",
	} {
		if !strings.Contains(crd, want) {
			t.Errorf("CRD missing spec.state element %q (issue #46 state machine)", want)
		}
	}

	// approvedAt (issue #47): the immutable RFC3339 approval timestamp
	// anchors the grant TTL (approvedAt + spec.ttl). Required exactly when
	// state=approved, forbidden otherwise, immutable once set (CEL rule
	// against oldSelf); enforcement falls back to creationTimestamp + TTL
	// for approved CRs predating the field. A drifted rule here would let a
	// caller move a grant's expiry by rewriting approvedAt. The absent->
	// present transition must only be allowed from a non-approved state:
	// otherwise a legacy approved CR (no approvedAt) could re-anchor its
	// expiry forward by stamping approvedAt once.
	for _, want := range []string{
		"approvedAt:",
		"format: date-time",
		"!has(self.approvedAt) || self.state == 'approved'",
		"self.state != 'approved' || has(self.approvedAt)",
		"(has(oldSelf.approvedAt) && self.approvedAt == oldSelf.approvedAt) || (!has(oldSelf.approvedAt) && oldSelf.state != 'approved')",
	} {
		if !strings.Contains(crd, want) {
			t.Errorf("CRD missing spec.approvedAt element %q (issue #47 approvedAt-anchored TTL)", want)
		}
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

	var proctorClusterRole, adminClusterRole, adminBinding, decisionPointRole, decisionPointBinding, approverClusterRole string
	for _, d := range docs {
		switch {
		case strings.Contains(d, "kind: ClusterRole\nmetadata:") && strings.Contains(d, "name: agentrunner-envoyegress-proctor\n"):
			proctorClusterRole = d
		case strings.Contains(d, "kind: ClusterRole\nmetadata:") && strings.Contains(d, "name: agentrunner-envoyegress-admin\n"):
			adminClusterRole = d
		case strings.Contains(d, "kind: ClusterRole\nmetadata:") && strings.Contains(d, "name: agentrunner-envoyegress-approver\n"):
			approverClusterRole = d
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

	// Caller-auth TokenReview (issue #88, docs/PROCTOR-AUTH.md §3.3): the
	// opt-in --auth-mode interceptor needs tokenreviews create — on the
	// proctor ClusterRole only. The decision-point and admin roles must
	// never carry it (decision-point caller identity comes from the pod's
	// own ServiceAccount).
	wantRule := "apiGroups: [\"authentication.k8s.io\"]\n    resources: [\"tokenreviews\"]\n    verbs: [\"create\"]"
	if !strings.Contains(proctorClusterRole, wantRule) {
		t.Error("proctor ClusterRole must grant create on authentication.k8s.io tokenreviews for --auth-mode, create-only")
	}
	for _, doc := range []struct{ name, body string }{
		{"decision-point Role", decisionPointRole},
		{"admin ClusterRole", adminClusterRole},
	} {
		if strings.Contains(doc.body, "tokenreviews") {
			t.Errorf("%s must not carry tokenreviews: auth TokenReview belongs to the proctor ClusterRole only", doc.name)
		}
	}
	// SubjectAccessReview create (issue #91): the Approve/Deny RPC handlers
	// run a per-RPC SAR for the approve/deny verbs — this is the live
	// in-tree consumer of auth.Authorizer/CheckVerb, so the rule ships now
	// on the proctor ClusterRole only (create: the resource is never
	// readable/listable). Every other role stays without it.
	wantSAR := "apiGroups: [\"authorization.k8s.io\"]\n    resources: [\"subjectaccessreviews\"]\n    verbs: [\"create\"]"
	if !strings.Contains(proctorClusterRole, wantSAR) {
		t.Error("proctor ClusterRole must grant create on authorization.k8s.io subjectaccessreviews for the Approve/Deny RPCs, create-only")
	}
	for _, doc := range []struct{ name, body string }{
		{"decision-point Role", decisionPointRole},
		{"admin ClusterRole", adminClusterRole},
	} {
		if strings.Contains(doc.body, "subjectaccessreviews") {
			t.Errorf("%s must not carry subjectaccessreviews: the Approve/Deny RPC gate belongs to the proctor ClusterRole only", doc.name)
		}
	}

	// Approver ClusterRole (issue #91): the custom approve/deny verbs the
	// proctor's Approve/Deny RPCs check via SubjectAccessReview. Exactly
	// those verbs on egressgrants, and UNBOUND by default: no
	// ClusterRoleBinding or Role in this file may reference it (approver
	// membership is opt-in RBAC data the operator binds explicitly; the
	// custom verbs never authorize direct CR writes at the API server).
	if approverClusterRole == "" {
		t.Fatal("rbac.yaml must define ClusterRole/agentrunner-envoyegress-approver (custom approve/deny verbs for the Approve/Deny RPCs)")
	}
	approverVerbs := verbsForGrants(t, approverClusterRole)
	if len(approverVerbs) != 2 || approverVerbs[0] != "approve" || approverVerbs[1] != "deny" {
		t.Errorf("approver ClusterRole must grant exactly [approve deny] on egressgrants, got %v", approverVerbs)
	}
	if strings.Count(approverClusterRole, "apiGroups:") != 1 {
		t.Error("approver ClusterRole must touch egressgrants only")
	}
	for _, d := range docs {
		if (strings.Contains(d, "kind: ClusterRoleBinding\nmetadata:") || strings.Contains(d, "kind: RoleBinding\nmetadata:")) &&
			strings.Contains(d, "agentrunner-envoyegress-approver") {
			t.Error("approver ClusterRole must be unbound by default: no binding in rbac.yaml may reference it")
		}
	}

	// Admin path: get + list + create/update/patch only; no watch, no delete,
	// no other resources. `get` is the approval flow's mandatory pre-read
	// (`proctor approve` reads the pending CR before validating and writing it),
	// and `list` supports `proctor approve`'s cross-door covering-denial scan
	// (issue #48), so both are required, not optional.
	verbLines := regexp.MustCompile(`verbs: \[([^\]]*)\]`).FindAllStringSubmatch(adminClusterRole, -1)
	if len(verbLines) != 1 {
		t.Fatalf("admin role should have exactly one rule, found %d", len(verbLines))
	}
	adminVerbSet := map[string]bool{}
	for _, v := range strings.Split(verbLines[0][1], ",") {
		verb := strings.Trim(strings.TrimSpace(v), `"`)
		adminVerbSet[verb] = true
		switch verb {
		case "get", "list", "create", "update", "patch":
		default:
			t.Errorf("admin role must not have verb %q", verb)
		}
	}
	if !adminVerbSet["get"] {
		t.Error("admin ClusterRole must grant `get` on egressgrants: the `proctor approve` flow's mandatory pre-read 403s without it")
	}
	if !adminVerbSet["list"] {
		t.Error("admin ClusterRole must grant `list` on egressgrants: `proctor approve`'s cross-door covering-denial scan 403s without it")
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
	// Issue #86 / PR #94 review round 2: the dedicated health/debug listener
	// (:8080) has no in-cluster consumer yet (kubelet probes ride the :8443
	// debug listener; the Prometheus scrape source is not pinned), so the
	// policy must NOT ship an any-source 8080 ingress rule — fail closed
	// until issue #95 settles the scrape path and narrows the rule.
	if ingress := np[:strings.Index(np, "  egress:")]; strings.Contains(ingress, "port: 8080") {
		t.Error("NetworkPolicy must not admit any-source 8080 ingress until issue #95 settles the scrape path")
	}
	if !strings.Contains(np, "#95") {
		t.Error("NetworkPolicy must document the :8080 ingress narrowing as tracked by issue #95")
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
		// The proctor serves the escalation gRPC surface on the debug
		// listener :8443 (the settled escalation port; /healthz + /metrics
		// ride it too during the issue #86 migration bridge) plus a
		// dedicated plain-HTTP health/debug listener on :8080.
		"containerPort: 8443",
		"--addr=:8443",
		"containerPort: 8080",
	} {
		if !strings.Contains(dep, want) {
			t.Errorf("Deployment missing %q", want)
		}
	}
	// The :8080 health listener must come from the --health-addr binary
	// default, NOT an explicit flag: the image tag is mutable and pulled
	// with IfNotPresent, so a node with the pre-#86 binary cached would
	// exit 1 on the unknown flag, defeating the either-roll-order
	// migration bridge. (decision-point has passed the flag since #80 and
	// keeps its explicit expectation in TestDecisionPointManifest.)
	if strings.Contains(dep, "- --health-addr") {
		t.Error("proctor Deployment must rely on the --health-addr binary default: passing it explicitly breaks pre-#86 cached images (CrashLoopBackOff on old image + new manifest)")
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

	// Opt-in TLS (issue #87): the reference Deployment must NOT pass the
	// TLS flags — :8443 stays plaintext h2c here; the flags + the
	// Secret/proctor-tls mount are wired only by install-proctor.sh with
	// TLS_ENABLED=true. (Comment prose mentioning the flags is fine; the
	// pin is on actual container args.)
	if re := regexp.MustCompile(`(?m)^\s*-\s*--tls-(cert|key)=`); re.MatchString(dep) {
		t.Error("proctor Deployment must stay TLS-flag-free: :8443 TLS is opt-in (issue #87) and wired only by install-proctor.sh TLS_ENABLED=true")
	}
}

// TestCertManagerManifest pins the opt-in proctor PKI from issue #87
// (docs/PROCTOR-AUTH.md §3.1): self-signed bootstrap Issuer -> proctor-ca CA
// Certificate -> proctor-ca-issuer -> serving Certificate/proctor-tls with
// the Service DNS SANs, 90d duration and 75d renewal. It also pins that no
// trust-manager Bundle ships uncommented: this repo does not assume
// trust-manager is installed, so CA distribution defaults to the documented
// copy (install-proctor.sh TLS_DISTRIBUTION_NAMESPACES).
func TestCertManagerManifest(t *testing.T) {
	raw := mustRead(t, "deploy/cert-manager.yaml")

	// trust-manager is not assumed installed: any Bundle must ship
	// commented out.
	for i, ln := range strings.Split(raw, "\n") {
		if strings.Contains(ln, "kind: Bundle") && !strings.HasPrefix(strings.TrimSpace(ln), "#") {
			t.Errorf("cert-manager.yaml line %d ships an uncommented trust-manager Bundle: this repo must not assume trust-manager is installed (issue #87)", i+1)
		}
	}

	docs := strings.Split(raw, "\n---\n")
	type obj struct {
		APIVersion string         `json:"apiVersion"`
		Kind       string         `json:"kind"`
		Metadata   map[string]any `json:"metadata"`
		Spec       map[string]any `json:"spec"`
	}
	byName := map[string]obj{}
	for i, d := range docs {
		if strings.TrimSpace(d) == "" {
			continue
		}
		var o obj
		if err := yaml.Unmarshal([]byte(d), &o); err != nil {
			t.Fatalf("document %d is not valid YAML: %v", i, err)
		}
		name, _ := o.Metadata["name"].(string)
		if name == "" {
			continue // comment-only document (the CA distribution notes)
		}
		byName[name] = o
		if ns, _ := o.Metadata["namespace"].(string); ns != "agentrunner-egress" {
			t.Errorf("document %q must live in the agentrunner-egress namespace, got %q", name, ns)
		}
		if o.APIVersion != "cert-manager.io/v1" {
			t.Errorf("document %q apiVersion = %q, want cert-manager.io/v1", name, o.APIVersion)
		}
	}

	// Chain shape: bootstrap self-signed Issuer -> CA Certificate -> CA
	// Issuer -> serving leaf Certificate (issue #87).
	ss, ok := byName["proctor-selfsigned"]
	if !ok || ss.Kind != "Issuer" {
		t.Fatal("cert-manager.yaml must define the self-signed bootstrap Issuer/proctor-selfsigned")
	}
	if _, has := ss.Spec["selfSigned"]; !has {
		t.Error("Issuer/proctor-selfsigned must be a selfSigned: {} Issuer")
	}
	ca, ok := byName["proctor-ca"]
	if !ok || ca.Kind != "Certificate" {
		t.Fatal("cert-manager.yaml must define the CA Certificate/proctor-ca")
	}
	if isCA, _ := ca.Spec["isCA"].(bool); !isCA {
		t.Error("Certificate/proctor-ca must set isCA: true")
	}
	if sn, _ := ca.Spec["secretName"].(string); sn != "proctor-ca" {
		t.Errorf("Certificate/proctor-ca secretName = %q, want proctor-ca", sn)
	}
	// The CA is the pinned trust anchor for distributed ca.crt copies
	// (PR #96 review): without an explicit duration cert-manager's 90d
	// default renews it, and Go's x509 verifier checks validity periods of
	// pooled roots, so stale ca.crt copies would fail every leaf verification.
	if got, _ := ca.Spec["duration"].(string); got != "87600h" {
		t.Errorf("Certificate/proctor-ca duration = %q, want 87600h (10y: the CA is the pinned trust anchor for distributed ca.crt copies)", got)
	}
	if ref, _ := ca.Spec["issuerRef"].(map[string]any); ref["name"] != "proctor-selfsigned" || ref["kind"] != "Issuer" {
		t.Error("Certificate/proctor-ca must be signed by Issuer/proctor-selfsigned")
	}
	cai, ok := byName["proctor-ca-issuer"]
	if !ok || cai.Kind != "Issuer" {
		t.Fatal("cert-manager.yaml must define the CA Issuer/proctor-ca-issuer")
	}
	if caRef, _ := cai.Spec["ca"].(map[string]any); caRef["secretName"] != "proctor-ca" {
		t.Error("Issuer/proctor-ca-issuer must be backed by Secret/proctor-ca (spec.ca.secretName)")
	}
	leaf, ok := byName["proctor-tls"]
	if !ok || leaf.Kind != "Certificate" {
		t.Fatal("cert-manager.yaml must define the serving Certificate/proctor-tls")
	}
	if sn, _ := leaf.Spec["secretName"].(string); sn != "proctor-tls" {
		t.Errorf("Certificate/proctor-tls secretName = %q, want proctor-tls", sn)
	}
	if ref, _ := leaf.Spec["issuerRef"].(map[string]any); ref["name"] != "proctor-ca-issuer" || ref["kind"] != "Issuer" {
		t.Error("Certificate/proctor-tls must be signed by Issuer/proctor-ca-issuer")
	}
	if got, _ := leaf.Spec["duration"].(string); got != "2160h" {
		t.Errorf("Certificate/proctor-tls duration = %q, want 2160h (90d leaf)", got)
	}
	if got, _ := leaf.Spec["renewBefore"].(string); got != "360h" {
		t.Errorf("Certificate/proctor-tls renewBefore = %q, want 360h", got)
	}
	// The serving SANs must match deploy/proctor-service.yaml's DNS name.
	wantSANs := []string{
		"agentrunner-envoyegress.agentrunner-egress.svc",
		"agentrunner-envoyegress.agentrunner-egress.svc.cluster.local",
	}
	sansAny, _ := leaf.Spec["dnsNames"].([]any)
	var sans []string
	for _, s := range sansAny {
		str, _ := s.(string)
		sans = append(sans, str)
	}
	if len(sans) != len(wantSANs) {
		t.Fatalf("Certificate/proctor-tls dnsNames = %v, want %v", sans, wantSANs)
	}
	for i, want := range wantSANs {
		if sans[i] != want {
			t.Errorf("Certificate/proctor-tls dnsNames[%d] = %q, want %q", i, sans[i], want)
		}
	}

	// The serving leaf must stay reloadable: cmd/proctor serves it through
	// tls.Config.GetCertificate with live reload (issue #87), so the CA must
	// not rotate underneath already-issued leaves.
	if pk, _ := ca.Spec["privateKey"].(map[string]any); pk["rotationPolicy"] != "Never" {
		t.Error("Certificate/proctor-ca privateKey.rotationPolicy must be Never (a rotating CA invalidates every issued leaf)")
	}
}

// TestInstallerTLSInjection pins the TLS_ENABLED=true branch of
// install-proctor.sh (issue #87, PR #96 review): it must inject the
// --tls-cert/--tls-key args, the Secret/proctor-tls mount and volume, and
// MUST move both kubelet probes off the (now TLS-only) :8443 escalation
// port onto the plain-HTTP :8080 health port — kubelet httpGet probes are
// plain HTTP and would fail against a TLS listener, stalling the rollout
// (docs/PROCTOR-AUTH.md §3.2 / Stage 1). The test extracts the real
// transform from the installer script and runs it against the reference
// Deployment, so a drift in either file fails here rather than in a live
// rollout.
func TestInstallerTLSInjection(t *testing.T) {
	script := mustRead(t, "deploy/install-proctor.sh")

	// Extract the TLS-branch python heredoc that transforms the Deployment.
	const startMarker = "python3 - deploy/proctor-deployment.yaml <<'PY'"
	start := strings.Index(script, startMarker)
	if start < 0 {
		t.Fatal("install-proctor.sh must contain the TLS-branch Deployment transform (python3 - deploy/proctor-deployment.yaml <<'PY')")
	}
	rest := script[start+len(startMarker):]
	// The heredoc opener line continues with `| kctl apply -f -`; skip to
	// the start of the heredoc body.
	bodyStart := strings.Index(rest, "\n")
	if bodyStart < 0 {
		t.Fatal("install-proctor.sh TLS-branch heredoc opener is unterminated")
	}
	rest = rest[bodyStart:]
	end := strings.Index(rest, "\nPY\n")
	if end < 0 {
		t.Fatal("install-proctor.sh TLS-branch heredoc is not terminated by a PY line")
	}
	py := rest[:end]

	python3, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available: cannot exercise the installer TLS transform")
	}
	cmd := exec.Command(python3, "-", "../deploy/proctor-deployment.yaml")
	cmd.Env = append(os.Environ(), "IMAGE_TAG=sha-test1234")
	cmd.Stdin = strings.NewReader(py)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("installer TLS transform failed: %v\n%s", err, out)
	}
	dep := string(out)

	for _, want := range []string{
		"- --tls-cert=/etc/proctor/tls/tls.crt",
		"- --tls-key=/etc/proctor/tls/tls.key",
		"- name: proctor-tls",
		"secretName: proctor-tls",
		"ghcr.io/wrossmorrow/agentrunner-envoyegress-proctor:sha-test1234",
	} {
		if !strings.Contains(dep, want) {
			t.Errorf("TLS-injected Deployment missing %q", want)
		}
	}
	// Both probes must move to the plain-HTTP :8080 health port: kubelet
	// httpGet is plain HTTP and fails against the now TLS-only :8443.
	if n := strings.Count(dep, "              port: health\n"); n != 2 {
		t.Errorf("TLS-injected Deployment has %d probes on port health, want 2 (readiness + liveness must move off TLS-only :8443, docs/PROCTOR-AUTH.md §3.2)", n)
	}
	if strings.Contains(dep, "port: escalation") {
		t.Error("TLS-injected Deployment must not keep either probe on port escalation (:8443 is TLS-only in this mode; plain-HTTP kubelet probes would fail and stall the rollout)")
	}
	// The :8443 container port declaration itself must survive (the
	// escalation listener still serves TLS there; only probes move).
	if !strings.Contains(dep, "containerPort: 8443") {
		t.Error("TLS-injected Deployment must still declare the :8443 escalation containerPort")
	}

	// PR #96 review: in TLS mode the probes (and the documented Prometheus
	// scrape path) move to :8080, but the shipped NetworkPolicy deliberately
	// has NO :8080 ingress rule (issue #95). The installer must warn that
	// :8080 ingress must be allowed (or the CNI verified to exempt kubelet
	// probe traffic), or probes/scrapes silently depend on CNI behavior and
	// liveness/readiness failures stall the rollout.
	for _, want := range []string{
		"NO :8080 ingress rule",
		"issue #95",
		"stall the rollout",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("install-proctor.sh TLS warning must mention the :8080 ingress gap (issue #95); missing %q", want)
		}
	}
}

func TestDecisionPointManifest(t *testing.T) {
	dp := mustRead(t, "deploy/decision-point.yaml")

	for _, want := range []string{
		"serviceAccountName: decision-point",
		"agentrunner-envoyegress-decision-point:",
		"--allow=",
		"--health-addr=:8080",
		"--proctor-address=agentrunner-envoyegress.agentrunner-egress.svc.cluster.local:8443",
		"EGRESS_NAMESPACE",
		"EGRESS_SERVICE_ACCOUNT",
		"EGRESS_INSTANCE_ID",
		"fieldPath: spec.serviceAccountName",
		// Issue #78 UDS contract: ext_proc serves on the pod-private Unix
		// domain socket (no TCP listener, no grpc-extproc port, no
		// extproc_port in the server options) and the socket dir ships as a
		// pod-private emptyDir.
		"--extproc-unix-socket=/var/run/decision-point/extproc.sock",
		"name: decision-point-extproc",
		"emptyDir: {}",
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
	// Settled contract: no sidecar-audience flag. Identity (--namespace /
	// --service-account) is fed from the downward-API env vars
	// EGRESS_NAMESPACE / EGRESS_SERVICE_ACCOUNT (session B wired the grant
	// scope key; the render populates it — pinned structurally in
	// TestDecisionPointNativeSidecarShape); the flags stay unset here as
	// optional overrides. Same InClusterConfig requirement as the proctor:
	// the grant watch needs token + ca.crt + namespace, not just a token.
	requireInClusterProjection(t, dp, "decision-point manifest")
	if strings.Contains(dp, audienceFlag) {
		t.Error("decision-point must not pass the sidecar-audience flag: identity comes from the pod's own ServiceAccount")
	}
	// Issue #78: the TCP ext_proc shape must not come back — no ext_proc
	// container port and no extproc_port option (the binary serves ext_proc
	// on the UDS; extproc_port only configures the disabled SDK TCP path).
	if strings.Contains(dp, "containerPort: 8443") {
		t.Error("decision-point manifest must not declare a TCP ext_proc containerPort: ext_proc serves on the pod-private UDS (issue #78)")
	}
	if strings.Contains(dp, "extproc_port:") {
		t.Error("decision-point server options must not pin extproc_port: the SDK TCP ext_proc path is disabled in UDS mode (issue #78)")
	}
	if regexp.MustCompile(`(?m)^\s*-\s*--(namespace|service-account)=`).MatchString(dp) {
		t.Error("decision-point --namespace/--service-account must stay unset in the reference manifest: identity is fed via EGRESS_NAMESPACE/EGRESS_SERVICE_ACCOUNT env (the flags are optional overrides)")
	}
	if !strings.Contains(dp, "EGRESS_NAMESPACE") || !strings.Contains(dp, "EGRESS_SERVICE_ACCOUNT") {
		t.Error("decision-point manifest must carry the EGRESS_NAMESPACE/EGRESS_SERVICE_ACCOUNT downward-API env wiring (issue #66 render contract)")
	}
}

func TestGKESmokeTestManifest(t *testing.T) {
	raw := mustRead(t, "deploy/smoke-test/gke-smoke-test.yaml")
	docs := strings.Split(raw, "\n---\n")
	if len(docs) < 5 {
		t.Fatalf("expected at least 5 YAML documents in gke-smoke-test.yaml, got %d", len(docs))
	}

	var pod struct {
		Kind     string `json:"kind"`
		Metadata struct {
			Namespace string `json:"namespace"`
		} `json:"metadata"`
		Spec struct {
			ServiceAccountName           string `json:"serviceAccountName"`
			AutomountServiceAccountToken *bool  `json:"automountServiceAccountToken"`
			InitContainers               []struct {
				Name          string   `json:"name"`
				Image         string   `json:"image"`
				RestartPolicy string   `json:"restartPolicy"`
				Args          []string `json:"args"`
				Env           []struct {
					Name string `json:"name"`
				} `json:"env"`
				VolumeMounts []struct {
					Name string `json:"name"`
				} `json:"volumeMounts"`
				StartupProbe *struct {
					TCPSocket *struct {
						Port any `json:"port"`
					} `json:"tcpSocket"`
					Exec *struct {
						Command []string `json:"command"`
					} `json:"exec"`
				} `json:"startupProbe"`
			} `json:"initContainers"`
			Containers []struct {
				Name string `json:"name"`
				Env  []struct {
					Name  string `json:"name"`
					Value string `json:"value"`
				} `json:"env"`
				VolumeMounts []struct {
					Name string `json:"name"`
				} `json:"volumeMounts"`
			} `json:"containers"`
		} `json:"spec"`
	}

	foundPod := false
	for i, doc := range docs {
		var meta map[string]any
		if err := yaml.Unmarshal([]byte(doc), &meta); err != nil {
			t.Fatalf("document %d invalid YAML: %v", i, err)
		}
		if kind, _ := meta["kind"].(string); kind == "Pod" {
			foundPod = true
			if err := yaml.Unmarshal([]byte(doc), &pod); err != nil {
				t.Fatalf("unmarshal smoke-test Pod: %v", err)
			}
		}
	}
	if !foundPod {
		t.Fatal("gke-smoke-test.yaml missing Pod document")
	}
	if pod.Metadata.Namespace != "egress-smoke-test" {
		t.Errorf("Pod namespace = %q, want egress-smoke-test", pod.Metadata.Namespace)
	}
	if pod.Spec.ServiceAccountName != "decision-point" {
		t.Errorf("Pod serviceAccountName = %q, want decision-point", pod.Spec.ServiceAccountName)
	}
	if pod.Spec.AutomountServiceAccountToken == nil || *pod.Spec.AutomountServiceAccountToken {
		t.Error("Pod must set automountServiceAccountToken: false")
	}
	requireInClusterProjection(t, raw, "gke-smoke-test manifest")

	// Validate native sidecars: decision-point + envoy.
	var dpFound, envoyFound bool
	tokenMounts := 0
	socketMounts := map[string]int{}
	for _, c := range pod.Spec.InitContainers {
		if c.RestartPolicy != "Always" {
			t.Errorf("initContainer %q must have restartPolicy: Always", c.Name)
		}
		for _, vm := range c.VolumeMounts {
			if vm.Name == "kube-api-token" {
				tokenMounts++
			}
			if vm.Name == "decision-point-extproc" {
				socketMounts[c.Name]++
			}
		}
		switch c.Name {
		case "decision-point":
			dpFound = true
			envSet := map[string]bool{}
			for _, e := range c.Env {
				envSet[e.Name] = true
			}
			for _, req := range []string{"EGRESS_NAMESPACE", "EGRESS_SERVICE_ACCOUNT", "EGRESS_INSTANCE_ID"} {
				if !envSet[req] {
					t.Errorf("decision-point sidecar missing env %q", req)
				}
			}
			hasProctorAddr := false
			hasUDSArg := false
			for _, arg := range c.Args {
				if strings.HasPrefix(arg, "--proctor-address=") {
					hasProctorAddr = true
				}
				if arg == "--extproc-unix-socket=/var/run/decision-point/extproc.sock" {
					hasUDSArg = true
				}
			}
			if !hasProctorAddr {
				t.Error("decision-point sidecar missing --proctor-address=")
			}
			if !hasUDSArg {
				t.Error("decision-point sidecar missing --extproc-unix-socket=/var/run/decision-point/extproc.sock (the UDS shape must match the bootstrap pipe: cluster, issue #78)")
			}
		case "envoy":
			envoyFound = true
			if c.Image != "envoyproxy/envoy:v1.40-latest" {
				t.Errorf("envoy sidecar image = %q, want envoyproxy/envoy:v1.40-latest", c.Image)
			}
			if c.StartupProbe == nil {
				t.Error("envoy sidecar missing startupProbe")
			} else {
				if c.StartupProbe.TCPSocket != nil {
					t.Error("envoy sidecar startupProbe must not use tcpSocket (Envoy binds 127.0.0.1:10000, so tcpSocket dials the Pod IP and fails on GKE Autopilot)")
				}
				if c.StartupProbe.Exec == nil || len(c.StartupProbe.Exec.Command) == 0 {
					t.Error("envoy sidecar startupProbe must use exec to probe loopback 127.0.0.1:10000")
				}
			}
		}
	}
	if !dpFound || !envoyFound {
		t.Fatalf("expected decision-point and envoy native sidecars, found dp=%v envoy=%v", dpFound, envoyFound)
	}

	// Client container must configure HTTP_PROXY/HTTPS_PROXY -> 127.0.0.1:10000
	// and hold zero k8s API token mounts.
	if len(pod.Spec.Containers) != 1 || pod.Spec.Containers[0].Name != "client" {
		t.Fatalf("expected single client container, got %+v", pod.Spec.Containers)
	}
	client := pod.Spec.Containers[0]
	for _, vm := range client.VolumeMounts {
		if vm.Name == "kube-api-token" {
			tokenMounts++
		}
		if vm.Name == "decision-point-extproc" {
			socketMounts[client.Name]++
		}
	}
	if tokenMounts != 1 {
		t.Errorf("kube-api-token must be mounted ONLY in decision-point, found %d mounts", tokenMounts)
	}
	// Issue #78: the pod-private ext_proc socket emptyDir is mounted in
	// exactly decision-point + envoy — never the client container.
	for name, want := range map[string]int{"decision-point": 1, "envoy": 1, "client": 0} {
		if got := socketMounts[name]; got != want {
			t.Errorf("decision-point-extproc must be mounted %d time(s) in %q, found %d", want, name, got)
		}
	}
	proxyVars := map[string]string{}
	for _, e := range client.Env {
		proxyVars[e.Name] = e.Value
	}
	for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY"} {
		if proxyVars[key] != "http://127.0.0.1:10000" {
			t.Errorf("client env %s = %q, want http://127.0.0.1:10000", key, proxyVars[key])
		}
	}
}

// sidecarProbe models the probe handlers we pin structurally: an httpGet
// health probe, a tcpSocket port probe and/or an exec command probe.
type sidecarProbe struct {
	HTTPGet *struct {
		Path string `json:"path"`
		Port any    `json:"port"`
	} `json:"httpGet"`
	TCPSocket *struct {
		Port any `json:"port"`
	} `json:"tcpSocket"`
	Exec *struct {
		Command []string `json:"command"`
	} `json:"exec"`
}

// TestDecisionPointNativeSidecarShape pins the Session C native-sidecar pod
// shape structurally (issue #66; docs/ARCHITECTURE.md "What the agentrunner
// render must emit" items 2, 4 and 5): decision-point and envoy are
// initContainers with restartPolicy: Always (decision-point first, with its
// /healthz startupProbe as the actual cold-start ordering gate for envoy —
// in UDS mode the binary binds the ext_proc socket before /healthz,
// issue #78), envoy's probes are exec checks against the loopback listener (a
// tcpSocket: port probe dials the pod IP and fails because Envoy binds
// 127.0.0.1:10000 only), both sidecars drop ALL capabilities and disallow
// privilege escalation, the grant-scope identity + provenance env vars are
// downward-API wired, the projected API credentials are mounted only in
// decision-point, and the runner container carries the loopback proxy env
// in both casings.
func TestDecisionPointNativeSidecarShape(t *testing.T) {
	full := mustRead(t, "deploy/decision-point.yaml")
	var podDoc string
	for _, d := range strings.Split(full, "\n---\n") {
		if strings.Contains(d, "kind: Pod") {
			podDoc = d
		}
	}
	if podDoc == "" {
		t.Fatal("reference manifest must contain a Pod document")
	}
	var pod struct {
		Spec struct {
			InitContainers []struct {
				Name          string   `json:"name"`
				Image         string   `json:"image"`
				Command       []string `json:"command"`
				RestartPolicy string   `json:"restartPolicy"`
				Args          []string `json:"args"`
				Env           []struct {
					Name      string `json:"name"`
					ValueFrom *struct {
						FieldRef *struct {
							FieldPath string `json:"fieldPath"`
						} `json:"fieldRef"`
					} `json:"valueFrom"`
				} `json:"env"`
				VolumeMounts []struct {
					Name      string `json:"name"`
					MountPath string `json:"mountPath"`
					ReadOnly  bool   `json:"readOnly"`
				} `json:"volumeMounts"`
				SecurityContext *struct {
					AllowPrivilegeEscalation *bool  `json:"allowPrivilegeEscalation"`
					RunAsNonRoot             *bool  `json:"runAsNonRoot"`
					ReadOnlyRootFilesystem   *bool  `json:"readOnlyRootFilesystem"`
					RunAsUser                *int64 `json:"runAsUser"`
					RunAsGroup               *int64 `json:"runAsGroup"`
					Capabilities             *struct {
						Drop []string `json:"drop"`
					} `json:"capabilities"`
				} `json:"securityContext"`
				StartupProbe   *sidecarProbe `json:"startupProbe"`
				ReadinessProbe *sidecarProbe `json:"readinessProbe"`
			} `json:"initContainers"`
			Containers []struct {
				Name string `json:"name"`
				Env  []struct {
					Name  string `json:"name"`
					Value string `json:"value"`
				} `json:"env"`
				VolumeMounts []struct {
					Name      string `json:"name"`
					MountPath string `json:"mountPath"`
					ReadOnly  bool   `json:"readOnly"`
				} `json:"volumeMounts"`
			} `json:"containers"`
			Volumes []struct {
				Name     string         `json:"name"`
				EmptyDir map[string]any `json:"emptyDir"`
			} `json:"volumes"`
		} `json:"spec"`
	}
	if err := yaml.Unmarshal([]byte(podDoc), &pod); err != nil {
		t.Fatalf("parse Pod document: %v", err)
	}

	// Native sidecars: exactly two initContainers, decision-point first, both
	// with restartPolicy: Always; at least one main container (Kubernetes
	// requires it — the render substitutes the real runner image).
	inits := pod.Spec.InitContainers
	if len(inits) != 2 || inits[0].Name != "decision-point" || inits[1].Name != "envoy" {
		t.Fatalf("initContainers must be [decision-point, envoy] (decision-point first; its /healthz startupProbe is what actually gates envoy's start — the UDS ext_proc listener binds before /healthz, issue #78), got %+v", inits)
	}
	if len(pod.Spec.Containers) == 0 {
		t.Fatal("the runner container (agentrunner's own) must remain as the pod's main container")
	}
	// Envoy image + explicit command: the reference render must pin the
	// smoke-tested envoy line (same tag TestGKESmokeTestManifest enforces
	// for deploy/smoke-test/gke-smoke-test.yaml — an older, never-smoke-
	// tested envoy line would break the validated posture) and set command
	// explicitly rather than relying on the image's default entrypoint.
	if inits[1].Image != "envoyproxy/envoy:v1.40-latest" {
		t.Errorf("envoy sidecar image = %q, want envoyproxy/envoy:v1.40-latest (the GKE-Autopilot-validated smoke-test line)", inits[1].Image)
	}
	if len(inits[1].Command) != 1 || inits[1].Command[0] != "envoy" {
		t.Errorf("envoy sidecar must set command: [\"envoy\"] explicitly (mirroring the smoke test) instead of relying on the image default entrypoint, got %v", inits[1].Command)
	}
	for _, c := range inits {
		if c.RestartPolicy != "Always" {
			t.Errorf("initContainer %q must set restartPolicy: Always (native sidecar shape); plain initContainers exit and are never restarted", c.Name)
		}
	}

	// Grant-scope identity + provenance from the downward API.
	wantEnv := map[string]string{
		"EGRESS_NAMESPACE":       "metadata.namespace",
		"EGRESS_SERVICE_ACCOUNT": "spec.serviceAccountName",
		"EGRESS_INSTANCE_ID":     "metadata.name",
	}
	gotEnv := map[string]string{}
	for _, e := range inits[0].Env {
		if e.ValueFrom != nil && e.ValueFrom.FieldRef != nil {
			gotEnv[e.Name] = e.ValueFrom.FieldRef.FieldPath
		}
	}
	for name, path := range wantEnv {
		if gotEnv[name] != path {
			t.Errorf("decision-point env %s = %q (fieldRef), want %q: the render must populate the {namespace, serviceAccount} grant-scope key and provenance", name, gotEnv[name], path)
		}
	}

	// Envoy probes: exec against the loopback listener, never a port probe
	// (Envoy binds 127.0.0.1:10000 only; a tcpSocket: probe dials the pod IP
	// and fails on GKE).
	for _, probe := range []struct {
		label string
		p     *sidecarProbe
	}{{"startupProbe", inits[1].StartupProbe}, {"readinessProbe", inits[1].ReadinessProbe}} {
		if probe.p == nil {
			t.Errorf("envoy must define a %s", probe.label)
			continue
		}
		if probe.p.TCPSocket != nil {
			t.Errorf("envoy %s must not be a tcpSocket: port probe: Envoy binds 127.0.0.1:10000 only, and a port probe dials the pod IP (fails on GKE)", probe.label)
		}
		if probe.p.Exec == nil {
			t.Errorf("envoy %s must exec-probe the loopback listener (exec 3<>/dev/tcp/127.0.0.1/10000)", probe.label)
			continue
		}
		cmd := strings.Join(probe.p.Exec.Command, " ")
		if !strings.Contains(cmd, "dev/tcp/127.0.0.1/10000") {
			t.Errorf("envoy %s must exec-probe the loopback listener (exec 3<>/dev/tcp/127.0.0.1/10000), got %q", probe.label, cmd)
		}
	}

	// Decision-point startupProbe: the cold-start ordering gate for the
	// sidecar pair. Kubelet waits only on the previous sidecar's
	// startupProbe (readiness probes do not gate ordering) before starting
	// envoy. In UDS mode (issue #78) the binary binds the ext_proc socket
	// BEFORE /healthz, so an httpGet /healthz probe on :8080 is a valid
	// gate — and the pre-UDS tcpSocket ext_proc-port probe must not come
	// back: there is no TCP ext_proc listener at all anymore.
	if inits[0].StartupProbe == nil {
		t.Fatal("decision-point must define a startupProbe: it is the only signal kubelet waits on before starting envoy (readiness probes do not gate native-sidecar ordering)")
	}
	if inits[0].StartupProbe.Exec != nil {
		t.Error("decision-point is distroless (no shell): its startupProbe must not be exec")
	}
	if inits[0].StartupProbe.TCPSocket != nil {
		t.Error("decision-point startupProbe must not tcpSocket an ext_proc port: ext_proc serves on the pod-private UDS (issue #78) — there is no TCP ext_proc listener")
	}
	hg := inits[0].StartupProbe.HTTPGet
	if hg == nil || hg.Path != "/healthz" {
		t.Errorf("decision-point startupProbe must httpGet /healthz (the UDS ext_proc listener binds before /healthz, making it a valid cold-start gate for envoy), got %+v", inits[0].StartupProbe)
	} else if got := hg.Port; got != "health" && got != float64(8080) && got != 8080 {
		t.Errorf("decision-point startupProbe port = %v, want health (or 8080)", got)
	}

	// Issue #78 UDS wiring: decision-point passes --extproc-unix-socket on
	// the socket path inside the decision-point-extproc volume, and the
	// socket dir ships as a pod-private emptyDir mounted in exactly
	// decision-point (writable) + envoy (read) — never the runner container.
	// (The binary's TCP fallback when the flag is unset is tested binary-
	// side in cmd/decision-point, EGR-07b.1; the manifests always pass the
	// flag, so no TCP listener exists in the deployed topology.)
	const socketArg = "--extproc-unix-socket=/var/run/decision-point/extproc.sock"
	foundSocketArg := false
	for _, arg := range inits[0].Args {
		if arg == socketArg {
			foundSocketArg = true
		}
	}
	if !foundSocketArg {
		t.Errorf("decision-point must pass %q (issue #78): ext_proc serves on the pod-private UDS the bootstrap pipe: cluster targets", socketArg)
	}
	emptyDirDeclared := false
	for _, v := range pod.Spec.Volumes {
		if v.Name == "decision-point-extproc" {
			emptyDirDeclared = v.EmptyDir != nil
		}
	}
	if !emptyDirDeclared {
		t.Fatal("pod must declare a decision-point-extproc emptyDir volume: the UDS socket dir must be pod-private (readOnlyRootFilesystem: true blocks a filesystem path)")
	}
	type socketMounts struct {
		Name      string `json:"name"`
		MountPath string `json:"mountPath"`
		ReadOnly  bool   `json:"readOnly"`
	}
	findSocketMount := func(vs []struct {
		Name      string `json:"name"`
		MountPath string `json:"mountPath"`
		ReadOnly  bool   `json:"readOnly"`
	}) (socketMounts, bool) {
		for _, v := range vs {
			if v.Name == "decision-point-extproc" {
				return socketMounts{v.Name, v.MountPath, v.ReadOnly}, true
			}
		}
		return socketMounts{}, false
	}
	if m, ok := findSocketMount(inits[0].VolumeMounts); !ok || m.MountPath != "/var/run/decision-point" || m.ReadOnly {
		t.Errorf("decision-point must mount decision-point-extproc at /var/run/decision-point writable (it creates the socket there), got %+v %v", m, ok)
	}
	if m, ok := findSocketMount(inits[1].VolumeMounts); !ok || m.MountPath != "/var/run/decision-point" || !m.ReadOnly {
		t.Errorf("envoy must mount decision-point-extproc at /var/run/decision-point read-only (reaching the UDS needs write permission on the socket file, not the directory), got %+v %v", m, ok)
	}
	for _, c := range pod.Spec.Containers {
		if _, ok := findSocketMount(c.VolumeMounts); ok {
			t.Errorf("runner container %q must not mount decision-point-extproc: the same-pod agent must have no filesystem path to the ext_proc socket (issue #78)", c.Name)
		}
	}

	// Least-privilege securityContext on both sidecars: envoy needs no
	// capabilities and binds only 127.0.0.1:10000 (>1024), so dropping ALL
	// and disallowing privilege escalation is drop-in safe for it too. Both
	// sidecars must also be non-root with a read-only rootfs (Autopilot
	// rejects root containers), and envoy must pin the fixed non-root
	// uid/gid 101 the GKE-Autopilot-validated envoy container uses (the
	// envoy image's default user runs as root unless uid is pinned).
	for _, c := range inits {
		sc := c.SecurityContext
		if sc == nil || sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation {
			t.Errorf("%s sidecar must set allowPrivilegeEscalation: false", c.Name)
		}
		if sc == nil || sc.RunAsNonRoot == nil || !*sc.RunAsNonRoot {
			t.Errorf("%s sidecar must set runAsNonRoot: true", c.Name)
		}
		if sc == nil || sc.ReadOnlyRootFilesystem == nil || !*sc.ReadOnlyRootFilesystem {
			t.Errorf("%s sidecar must set readOnlyRootFilesystem: true", c.Name)
		}
		dropAll := false
		if sc != nil && sc.Capabilities != nil {
			for _, cap := range sc.Capabilities.Drop {
				if cap == "ALL" {
					dropAll = true
				}
			}
		}
		if !dropAll {
			t.Errorf("%s sidecar must drop ALL capabilities", c.Name)
		}
	}
	if sc := inits[1].SecurityContext; sc == nil || sc.RunAsUser == nil || *sc.RunAsUser != 101 || sc.RunAsGroup == nil || *sc.RunAsGroup != 101 {
		t.Errorf("envoy sidecar must pin runAsUser/runAsGroup 101 (the GKE-Autopilot-validated posture from deploy/smoke-test/gke-smoke-test.yaml): Autopilot rejects root containers, so a render copying a default-user envoy verbatim would fail admission or run enforcement as root")
	}
	if sc := inits[0].SecurityContext; sc == nil || sc.RunAsUser == nil || *sc.RunAsUser != 65532 || sc.RunAsGroup == nil || *sc.RunAsGroup != 65532 {
		t.Errorf("decision-point sidecar must pin runAsUser/runAsGroup 65532 under runAsNonRoot: true (the GKE-smoke-tested posture from deploy/smoke-test/gke-smoke-test.yaml): the kubelet rejects pods with runAsNonRoot and no runAsUser when the image user is non-numeric (\"container has runAsNonRoot and image has non-numeric user\")")
	}

	// The projected API credentials (kube-api-token) are mounted only in
	// decision-point — envoy and the runner container get no token at all.
	mountsToken := func(vs []struct {
		Name      string `json:"name"`
		MountPath string `json:"mountPath"`
		ReadOnly  bool   `json:"readOnly"`
	}) int {
		n := 0
		for _, m := range vs {
			if m.Name == "kube-api-token" {
				n++
			}
		}
		return n
	}
	if mountsToken(inits[0].VolumeMounts) != 1 {
		t.Error("decision-point must mount the projected kube-api-token volume")
	}
	if mountsToken(inits[1].VolumeMounts) != 0 {
		t.Error("envoy must not mount the kube-api-token volume: only decision-point talks to the Kubernetes API")
	}
	for _, c := range pod.Spec.Containers {
		if mountsToken(c.VolumeMounts) != 0 {
			t.Errorf("runner container %q must not mount the kube-api-token volume: only decision-point talks to the Kubernetes API", c.Name)
		}
	}

	// Runner container proxy env: loopback Envoy listener in both casings
	// plus NO_PROXY/no_proxy (render contract item 5).
	if len(pod.Spec.Containers) == 0 {
		t.Fatal("runner container missing")
	}
	runnerEnv := map[string]string{}
	for _, e := range pod.Spec.Containers[0].Env {
		runnerEnv[e.Name] = e.Value
	}
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		if runnerEnv[name] != "http://127.0.0.1:10000" {
			t.Errorf("runner container env %s = %q, want http://127.0.0.1:10000 (the loopback Envoy listener)", name, runnerEnv[name])
		}
	}
	for _, name := range []string{"NO_PROXY", "no_proxy"} {
		if _, ok := runnerEnv[name]; !ok {
			t.Errorf("runner container env must include %s (render contract item 5)", name)
		}
	}
}

// TestRenderContractDocs guards the Session C render contract in
// docs/ARCHITECTURE.md (issue #66): the native-sidecar pod shape, the envoy
// loopback exec probe, the downward-API identity env vars, and the denial
// header suite reference must stay in the contract text, and the stale
// "cache-sync parameters" wording (there are no cache-sync flags) must not
// return.
func TestRenderContractDocs(t *testing.T) {
	arch := mustRead(t, "docs/ARCHITECTURE.md")
	for _, want := range []string{
		"restartPolicy: Always",
		"dev/tcp/127.0.0.1/10000",
		"EGRESS_NAMESPACE",
		"EGRESS_SERVICE_ACCOUNT",
		"x-agentrunner-egress",
		"decision-point-server-options",
		"169.254.20.10/32",
	} {
		if !strings.Contains(arch, want) {
			t.Errorf("docs/ARCHITECTURE.md render contract missing %q", want)
		}
	}
	const cacheSync = "cache-" + "sync"
	if strings.Contains(arch, cacheSync) {
		t.Error("docs/ARCHITECTURE.md must not carry the stale cache-sync wording: cmd/decision-point has no cache-sync flags (issue #66)")
	}
}

// loadBootstrap extracts the envoy.yaml document from the bootstrap
// ConfigMap and parses it into bootstrapv3.Bootstrap with protojson. The
// protojson step is deliberately strict (unknown fields are an error): it
// lets `just check` catch Envoy config proto typos offline, with no
// docker/`envoy --mode validate` round trip.
func loadBootstrap(t *testing.T) *bootstrapv3.Bootstrap {
	t.Helper()
	var cm struct {
		Data map[string]string `json:"data"`
	}
	if err := yaml.Unmarshal([]byte(mustRead(t, "deploy/envoy/proctor-bootstrap.yaml")), &cm); err != nil {
		t.Fatalf("unmarshal bootstrap ConfigMap: %v", err)
	}
	envoyYAML, ok := cm.Data["envoy.yaml"]
	if !ok || strings.TrimSpace(envoyYAML) == "" {
		t.Fatal("bootstrap ConfigMap has no data[\"envoy.yaml\"]")
	}
	envoyJSON, err := yaml.YAMLToJSON([]byte(envoyYAML))
	if err != nil {
		t.Fatalf("envoy.yaml is not valid YAML: %v", err)
	}
	var bs bootstrapv3.Bootstrap
	if err := protojson.Unmarshal(envoyJSON, &bs); err != nil {
		t.Fatalf("envoy.yaml does not parse as bootstrapv3.Bootstrap (protojson typo?): %v", err)
	}
	return &bs
}

// unpackAny decodes an Any payload into target (a fresh zero-valued
// message), failing the test when the payload is missing or of a different
// message type.
func unpackAny(t *testing.T, label string, a *anypb.Any, target proto.Message) {
	t.Helper()
	if a == nil {
		t.Fatalf("%s: no typed_config present", label)
	}
	if err := a.UnmarshalTo(target); err != nil {
		t.Fatalf("%s: typed_config does not match %T: %v", label, target, err)
	}
}

// httpFilter returns the http_filter with the given name from the single
// egress HCM chain.
func httpFilter(t *testing.T, hcm *hcmv3.HttpConnectionManager, name string) *hcmv3.HttpFilter {
	t.Helper()
	for _, f := range hcm.HttpFilters {
		if f.GetName() == name {
			return f
		}
	}
	t.Fatalf("http_filters missing %q", name)
	return nil
}

// clusterByName returns the named cluster from the parsed bootstrap.
func clusterByName(t *testing.T, bs *bootstrapv3.Bootstrap, name string) *clusterv3.Cluster {
	t.Helper()
	for _, c := range bs.GetStaticResources().GetClusters() {
		if c.GetName() == name {
			return c
		}
	}
	t.Fatalf("bootstrap missing cluster %q", name)
	return nil
}

// requireSingleHCM asserts a listener has exactly one filter chain whose
// only network filter is the HttpConnectionManager, and returns the decoded
// HCM.
func requireSingleHCM(t *testing.T, label string, l *listenerv3.Listener) *hcmv3.HttpConnectionManager {
	t.Helper()
	if len(l.GetFilterChains()) != 1 {
		t.Fatalf("%s: must have exactly one filter chain, found %d", label, len(l.GetFilterChains()))
	}
	filters := l.GetFilterChains()[0].GetFilters()
	if len(filters) != 1 || filters[0].GetName() != "envoy.filters.network.http_connection_manager" {
		t.Fatalf("%s: the single filter chain must contain exactly one HTTP connection manager", label)
	}
	hcm := &hcmv3.HttpConnectionManager{}
	unpackAny(t, label+" HCM", filters[0].GetTypedConfig(), hcm)
	return hcm
}

// listenerByName returns the named listener from the parsed bootstrap.
func listenerByName(t *testing.T, bs *bootstrapv3.Bootstrap, name string) *listenerv3.Listener {
	t.Helper()
	for _, l := range bs.GetStaticResources().GetListeners() {
		if l.GetName() == name {
			return l
		}
	}
	t.Fatalf("bootstrap missing listener %q", name)
	return nil
}

// requireExtProcInvariants pins the ext_proc contract on an HCM: filter
// order ext_proc → dynamic_forward_proxy → router (ext_proc first so a
// denied host never triggers an upstream DNS lookup, router terminal),
// fail-closed, 45s timeouts (escalation hold + margin), decision-point gRPC
// target, `egress` metadata namespace accepted.
func requireExtProcInvariants(t *testing.T, label string, hcm *hcmv3.HttpConnectionManager) {
	t.Helper()
	var names []string
	for _, f := range hcm.GetHttpFilters() {
		names = append(names, f.GetName())
	}
	want := []string{
		"envoy.filters.http.ext_proc",
		"envoy.filters.http.dynamic_forward_proxy",
		"envoy.filters.http.router",
	}
	if !reflect.DeepEqual(names, want) {
		t.Errorf("%s: http_filters order = %v, want %v (ext_proc must precede dynamic_forward_proxy so denied hosts never trigger DNS lookups; router must be terminal)", label, names, want)
	}

	ep := &extprocv3.ExternalProcessor{}
	unpackAny(t, label+" ext_proc", httpFilter(t, hcm, "envoy.filters.http.ext_proc").GetTypedConfig(), ep)
	if got := ep.GetGrpcService().GetEnvoyGrpc().GetClusterName(); got != "decision-point" {
		t.Errorf("%s: ext_proc grpc cluster = %q, want decision-point", label, got)
	}
	if got := ep.GetGrpcService().GetTimeout().AsDuration(); got != 45*time.Second {
		t.Errorf("%s: ext_proc grpc_service.timeout = %v, want 45s (escalation hold + margin)", label, got)
	}
	if got := ep.GetMessageTimeout().AsDuration(); got != 45*time.Second {
		t.Errorf("%s: ext_proc message_timeout = %v, want 45s", label, got)
	}
	if ep.GetFailureModeAllow() {
		t.Errorf("%s: ext_proc must be fail-closed (failure_mode_allow: false)", label)
	}
	if got := ep.GetProcessingMode().GetRequestHeaderMode(); got != extprocv3.ProcessingMode_SEND {
		t.Errorf("%s: ext_proc request_header_mode = %v, want SEND", label, got)
	}
	foundEgressNS := false
	for _, ns := range ep.GetMetadataOptions().GetReceivingNamespaces().GetUntyped() {
		if ns == "egress" {
			foundEgressNS = true
		}
	}
	if !foundEgressNS {
		t.Errorf("%s: ext_proc metadata_options.receiving_namespaces.untyped must admit the %q namespace, got %v", label, "egress", ep.GetMetadataOptions().GetReceivingNamespaces().GetUntyped())
	}
}

// TestEnvoyBootstrapForwardProxyContract pins the explicit forward-proxy
// topology from issue #40 with the internal-listener SNI re-check from
// issue #76: three listeners — the outer `egress` HCM (CONNECT enabled,
// ext_proc ordered strictly before dynamic_forward_proxy with router
// terminal, plain-HTTP route on dynamic_forward_proxy_cluster, CONNECT
// route on tls_inspect_cluster and NOT on dynamic_forward_proxy_cluster),
// the `tls_inspect` internal listener (tls_inspector listener filter, a
// single transport_protocol: "tls" chain, tcp_proxy to sni_ext_proc_cluster
// with tunneling hostname %REQUESTED_SERVER_NAME%:443 — non-TLS payloads
// match no chain and are closed), and the `sni_ext_proc` internal listener (same HCM
// shape as the outer chain, CONNECT route on dynamic_forward_proxy_cluster)
// so decision-point policy-checks the real TLS SNI, not just the claimed
// CONNECT :authority. A missing SNI expands Envoy's %REQUESTED_SERVER_NAME%
// substitution to "-" and is denied as EGRESS_HOST_INVALID. The
// dns_cache_config must be identical (full proto
// equality, not just the name) between both dynamic_forward_proxy HTTP
// filters and the cluster — same-name caches are shared and Envoy refuses
// to load the config when their settings differ, and `envoy --mode
// validate` does not catch it.
func TestEnvoyBootstrapForwardProxyContract(t *testing.T) {
	bs := loadBootstrap(t)

	// Internal listeners are only loadable with the
	// envoy.bootstrap.internal_listener bootstrap extension (issue #76).
	foundInternalListenerExt := false
	for _, be := range bs.GetBootstrapExtensions() {
		if be.GetName() != "envoy.bootstrap.internal_listener" {
			continue
		}
		foundInternalListenerExt = true
		cfg := &internallistenerv3.InternalListener{}
		unpackAny(t, "bootstrap_extensions[envoy.bootstrap.internal_listener]", be.GetTypedConfig(), cfg)
	}
	if !foundInternalListenerExt {
		t.Error("bootstrap_extensions must enable envoy.bootstrap.internal_listener (the tls_inspect/sni_ext_proc internal listeners, issue #76)")
	}

	listeners := bs.GetStaticResources().GetListeners()
	if len(listeners) != 3 {
		t.Fatalf("bootstrap must define exactly three listeners (egress, tls_inspect, sni_ext_proc), found %d", len(listeners))
	}

	// ---- outer egress listener ----
	egress := listenerByName(t, bs, "egress")
	if egress.GetInternalListener() != nil {
		t.Error("egress must remain the socket listener (127.0.0.1:10000), not an internal listener")
	}
	if len(egress.GetListenerFilters()) != 0 {
		t.Error("the outer egress listener must not carry listener filters (SNI sniffing happens on the tls_inspect internal listener)")
	}
	egressHCM := requireSingleHCM(t, "egress", egress)
	if len(egressHCM.GetUpgradeConfigs()) != 1 || egressHCM.GetUpgradeConfigs()[0].GetUpgradeType() != "CONNECT" {
		t.Errorf("egress HCM upgrade_configs must enable CONNECT exactly once, got %+v", egressHCM.GetUpgradeConfigs())
	}
	requireExtProcInvariants(t, "egress", egressHCM)

	// Routes: CONNECT matcher first (HTTPS tunnels) → tls_inspect_cluster
	// (the SNI re-check hop, issue #76) — and crucially NOT
	// dynamic_forward_proxy_cluster; then the plain-HTTP catch-all on
	// dynamic_forward_proxy_cluster. The CONNECT route keeps the CONNECT
	// upgrade config with connect_config.
	vhosts := egressHCM.GetRouteConfig().GetVirtualHosts()
	if len(vhosts) != 1 || len(vhosts[0].GetRoutes()) != 2 {
		t.Fatalf("egress route_config must define one virtual host with exactly 2 routes (connect_matcher + catch-all), got %d vhost(s)", len(vhosts))
	}
	routes := vhosts[0].GetRoutes()
	cr := routes[0]
	if cr.GetMatch().GetConnectMatcher() == nil {
		t.Error("first route must match connect_matcher (HTTPS CONNECT tunnels)")
	}
	if got := cr.GetRoute().GetCluster(); got == "dynamic_forward_proxy_cluster" {
		t.Error("CONNECT route must NOT target dynamic_forward_proxy_cluster: the tunnel must hop through tls_inspect for the SNI re-check (issue #76)")
	} else if got != "tls_inspect_cluster" {
		t.Errorf("CONNECT route cluster = %q, want tls_inspect_cluster", got)
	}
	foundConnect := false
	for _, uc := range cr.GetRoute().GetUpgradeConfigs() {
		if uc.GetUpgradeType() == "CONNECT" && uc.GetConnectConfig() != nil {
			foundConnect = true
		}
	}
	if !foundConnect {
		t.Error("CONNECT route must carry upgrade_configs [{upgrade_type: CONNECT, connect_config: {}}]")
	}
	pr := routes[1]
	if pr.GetMatch().GetPrefix() != "/" {
		t.Errorf("second route must match prefix %q, got %q", "/", pr.GetMatch().GetPrefix())
	}
	if got := pr.GetRoute().GetCluster(); got != "dynamic_forward_proxy_cluster" {
		t.Errorf("plain-HTTP route cluster = %q, want dynamic_forward_proxy_cluster", got)
	}

	// ---- tls_inspect internal listener ----
	tlsInspect := listenerByName(t, bs, "tls_inspect")
	if tlsInspect.GetInternalListener() == nil {
		t.Error("tls_inspect must be an internal listener (in-process hop, no socket)")
	}
	lfs := tlsInspect.GetListenerFilters()
	if len(lfs) != 1 || lfs[0].GetName() != "envoy.filters.listener.tls_inspector" {
		t.Fatalf("tls_inspect must carry exactly the envoy.filters.listener.tls_inspector listener filter, got %+v", lfs)
	}
	ti := &tlsinspectv3.TlsInspector{}
	unpackAny(t, "tls_inspector", lfs[0].GetTypedConfig(), ti)
	if len(tlsInspect.GetFilterChains()) != 1 {
		t.Fatalf("tls_inspect must have exactly one filter chain (fail-closed: non-TLS payloads must match no chain and be closed), found %d", len(tlsInspect.GetFilterChains()))
	}
	// A default_filter_chain on listenerv3.Listener would make tls_inspect
	// fail-open for non-TLS payloads (they would match the default chain
	// instead of being closed) — pin its absence explicitly.
	if tlsInspect.GetDefaultFilterChain() != nil {
		t.Fatal("tls_inspect must not define default_filter_chain (fail-closed: non-TLS payloads must match no chain and be closed)")
	}
	chain := tlsInspect.GetFilterChains()[0]
	if got := chain.GetFilterChainMatch().GetTransportProtocol(); got != "tls" {
		t.Errorf("tls_inspect filter_chain_match.transport_protocol = %q, want \"tls\" (non-TLS payloads must not reach an upstream)", got)
	}
	cfilters := chain.GetFilters()
	if len(cfilters) != 1 || cfilters[0].GetName() != "envoy.filters.network.tcp_proxy" {
		t.Fatalf("the tls_inspect chain must contain exactly one tcp_proxy network filter, got %+v", cfilters)
	}
	tp := &tcpproxyv3.TcpProxy{}
	unpackAny(t, "tls_inspect tcp_proxy", cfilters[0].GetTypedConfig(), tp)
	if got := tp.GetCluster(); got != "sni_ext_proc_cluster" {
		t.Errorf("tls_inspect tcp_proxy cluster = %q, want sni_ext_proc_cluster", got)
	}
	// The tunneling hostname re-presents the sniffed SNI as the CONNECT
	// :authority for the next hop. When the client sends no SNI, Envoy
	// expands the unset %REQUESTED_SERVER_NAME% to "-" (not an empty
	// string), so the hostname is "-:443": decision-point strips the port
	// to "-" and denies it as EGRESS_HOST_INVALID (fail closed) — pin the
	// exact spelling.
	if got := tp.GetTunnelingConfig().GetHostname(); got != "%REQUESTED_SERVER_NAME%:443" {
		t.Errorf("tls_inspect tcp_proxy tunneling_config.hostname = %q, want %%REQUESTED_SERVER_NAME%%:443", got)
	}

	// ---- sni_ext_proc internal listener ----
	sniListener := listenerByName(t, bs, "sni_ext_proc")
	if sniListener.GetInternalListener() == nil {
		t.Error("sni_ext_proc must be an internal listener (in-process hop, no socket)")
	}
	hcm := requireSingleHCM(t, "sni_ext_proc", sniListener)
	if len(hcm.GetUpgradeConfigs()) != 1 || hcm.GetUpgradeConfigs()[0].GetUpgradeType() != "CONNECT" {
		t.Errorf("sni_ext_proc HCM upgrade_configs must enable CONNECT exactly once (the tunneling tcp_proxy speaks CONNECT), got %+v", hcm.GetUpgradeConfigs())
	}
	requireExtProcInvariants(t, "sni_ext_proc", hcm)
	sniVhosts := hcm.GetRouteConfig().GetVirtualHosts()
	if len(sniVhosts) != 1 || len(sniVhosts[0].GetRoutes()) != 1 {
		t.Fatalf("sni_ext_proc route_config must define one virtual host with exactly 1 route (connect_matcher), got %d vhost(s)", len(sniVhosts))
	}
	sniRoute := sniVhosts[0].GetRoutes()[0]
	if sniRoute.GetMatch().GetConnectMatcher() == nil {
		t.Error("sni_ext_proc route must match connect_matcher (the tunneled CONNECT presents :authority = <real SNI>:443)")
	}
	if got := sniRoute.GetRoute().GetCluster(); got != "dynamic_forward_proxy_cluster" {
		t.Errorf("sni_ext_proc CONNECT route cluster = %q, want dynamic_forward_proxy_cluster", got)
	}
	foundConnect = false
	for _, uc := range sniRoute.GetRoute().GetUpgradeConfigs() {
		if uc.GetUpgradeType() == "CONNECT" && uc.GetConnectConfig() != nil {
			foundConnect = true
		}
	}
	if !foundConnect {
		t.Error("sni_ext_proc CONNECT route must carry upgrade_configs [{upgrade_type: CONNECT, connect_config: {}}]")
	}

	// ---- internal upstream clusters (issue #76) ----
	for name, wantListener := range map[string]string{
		"tls_inspect_cluster":  "tls_inspect",
		"sni_ext_proc_cluster": "sni_ext_proc",
	} {
		c := clusterByName(t, bs, name)
		if c.GetType() != clusterv3.Cluster_STATIC {
			t.Errorf("cluster %q type = %v, want STATIC (internal listener endpoint)", name, c.GetType())
		}
		endpoints := c.GetLoadAssignment().GetEndpoints()
		if len(endpoints) != 1 || len(endpoints[0].GetLbEndpoints()) != 1 {
			t.Fatalf("cluster %q must have exactly one lb endpoint", name)
		}
		addr := endpoints[0].GetLbEndpoints()[0].GetEndpoint().GetAddress()
		if addr.GetEnvoyInternalAddress().GetServerListenerName() != wantListener {
			t.Errorf("cluster %q endpoint = %+v, want envoy_internal_address{server_listener_name: %q}", name, addr, wantListener)
		}
	}

	// dns_cache_config must be identical between BOTH dynamic_forward_proxy
	// HTTP filters and the dynamic_forward_proxy cluster: same-name
	// DnsCacheConfig instances are shared, and Envoy refuses to load the
	// config if the settings differ (and `envoy --mode validate` does not
	// catch it). Compare the full protos, not just the name — a drifted
	// field (e.g. dns_lookup_family left at its AUTO default on one side)
	// would otherwise slip through.
	dfc := clusterByName(t, bs, "dynamic_forward_proxy_cluster")
	cc := &dfpcluster.ClusterConfig{}
	unpackAny(t, "dynamic_forward_proxy cluster", dfc.GetClusterType().GetTypedConfig(), cc)
	clusterCache := cc.GetDnsCacheConfig()
	if clusterCache.GetName() == "" {
		t.Error("dns_cache_config.name must be non-empty")
	}
	if got := clusterCache.GetDnsLookupFamily(); got != clusterv3.Cluster_V4_ONLY {
		t.Errorf("dynamic forward proxy dns_lookup_family = %v, want V4_ONLY", got)
	}
	for label, h := range map[string]*hcmv3.HttpConnectionManager{"egress": egressHCM, "sni_ext_proc": hcm} {
		fc := &dfpfilter.FilterConfig{}
		unpackAny(t, label+" dynamic_forward_proxy filter", httpFilter(t, h, "envoy.filters.http.dynamic_forward_proxy").GetTypedConfig(), fc)
		if fc.GetDnsCacheConfig().GetName() == "" {
			t.Errorf("%s: dns_cache_config.name must be non-empty", label)
		}
		if !proto.Equal(fc.GetDnsCacheConfig(), clusterCache) {
			t.Errorf("%s: dns_cache_config differs between the filter (%+v) and the cluster (%+v): same-name caches must have identical settings or Envoy fails to load the config", label, fc.GetDnsCacheConfig(), clusterCache)
		}
	}
}

// TestEnvoyBootstrapClusters pins the cluster-level contract: decision-point
// is STATIC on the pod-private Unix domain socket (pipe: address, issue #78)
// with HTTP/2 enabled (ext_proc speaks gRPC), the
// forward-proxy cluster uses envoy.clusters.dynamic_forward_proxy, and no
// ORIGINAL_DST passthrough cluster remains.
func TestEnvoyBootstrapClusters(t *testing.T) {
	bs := loadBootstrap(t)

	dp := clusterByName(t, bs, "decision-point")
	if dp.GetType() != clusterv3.Cluster_STATIC {
		t.Errorf("decision-point cluster type = %v, want STATIC (fixed pipe endpoint)", dp.GetType())
	}
	endpoints := dp.GetLoadAssignment().GetEndpoints()
	if len(endpoints) != 1 || len(endpoints[0].GetLbEndpoints()) != 1 {
		t.Fatal("decision-point cluster must have exactly one lb endpoint")
	}
	addr := endpoints[0].GetLbEndpoints()[0].GetEndpoint().GetAddress()
	if sa := addr.GetSocketAddress(); sa != nil {
		t.Errorf("decision-point endpoint must be a pipe:, not a socket_address (%s:%d): a TCP loopback ext_proc listener is exactly what the UDS switch removed (issue #78)", sa.GetAddress(), sa.GetPortValue())
	}
	var pipe *corev3.Pipe
	if p := addr.GetPipe(); p != nil {
		pipe = p
	}
	if pipe == nil || pipe.GetPath() != "/var/run/decision-point/extproc.sock" {
		t.Errorf("decision-point pipe path = %v, want /var/run/decision-point/extproc.sock (must match the manifest's --extproc-unix-socket and the shared emptyDir mount)", pipe)
	}
	hpoAny := dp.GetTypedExtensionProtocolOptions()["envoy.extensions.upstreams.http.v3.HttpProtocolOptions"]
	if hpoAny == nil {
		t.Fatal("decision-point cluster must enable HTTP/2 via typed_extension_protocol_options (ext_proc is gRPC)")
	}
	hpo := &upstreamhttpv3.HttpProtocolOptions{}
	unpackAny(t, "decision-point HttpProtocolOptions", hpoAny, hpo)
	if hpo.GetExplicitHttpConfig().GetHttp2ProtocolOptions() == nil {
		t.Error("decision-point HttpProtocolOptions must set explicit_http_config.http2_protocol_options")
	}

	dfc := clusterByName(t, bs, "dynamic_forward_proxy_cluster")
	if got := dfc.GetClusterType().GetName(); got != "envoy.clusters.dynamic_forward_proxy" {
		t.Errorf("forward-proxy cluster_type.name = %q, want envoy.clusters.dynamic_forward_proxy", got)
	}
	// The DFP cluster type provides its own LB; without CLUSTER_PROVIDED,
	// `envoy --mode validate` fails the bootstrap ("cluster provided LB not
	// specified").
	if got := dfc.GetLbPolicy(); got != clusterv3.Cluster_CLUSTER_PROVIDED {
		t.Errorf("forward-proxy cluster lb_policy = %v, want CLUSTER_PROVIDED", got)
	}
	for _, c := range bs.StaticResources.Clusters {
		if c.GetType() == clusterv3.Cluster_ORIGINAL_DST {
			t.Errorf("cluster %q is ORIGINAL_DST: the transparent-passthrough topology is superseded (issue #40)", c.GetName())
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
	// satisfied by the wrong cluster (or by comment text). HTTP/2 may be
	// spelled either via typed_extension_protocol_options (the
	// non-deprecated form the rest of the suite pins) or via the deprecated
	// direct http2_protocol_options field; either satisfies the upstream
	// requirement.
	for _, c := range bs.StaticResources.Clusters {
		if c.Name != "decision-point" {
			continue
		}
		h2 := c.Http2ProtocolOptions != nil
		if hpoAny := c.GetTypedExtensionProtocolOptions()["envoy.extensions.upstreams.http.v3.HttpProtocolOptions"]; hpoAny != nil {
			hpo := &upstreamhttpv3.HttpProtocolOptions{}
			if err := hpoAny.UnmarshalTo(hpo); err == nil {
				h2 = h2 || hpo.GetExplicitHttpConfig().GetHttp2ProtocolOptions() != nil
			}
		}
		if !h2 {
			t.Error("decision-point cluster must enable HTTP/2 (typed_extension_protocol_options or http2_protocol_options): ext_proc grpc_service needs an HTTP/2-capable upstream (issue #34)")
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

	if !strings.Contains(bs, "pipe:") || !strings.Contains(bs, "path: /var/run/decision-point/extproc.sock") {
		t.Error("bootstrap ext_proc cluster must target the pod-private Unix domain socket (pipe: /var/run/decision-point/extproc.sock, issue #78)")
	}
	if strings.Contains(bs, "port_value: 8443") {
		t.Error("bootstrap ext_proc cluster must not target TCP 8443: ext_proc serves on the pod-private UDS (issue #78)")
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
	// The ext_proc cluster targets a fixed pipe path, so it must be
	// STATIC: a DNS-backed cluster (STRICT_DNS/LOGICAL_DNS) re-resolves the
	// "name" and can drop all hosts on a resolver hiccup, 504ing every
	// ext_proc call even with a healthy sidecar.
	if !strings.Contains(bs, "type: STATIC") {
		t.Error("bootstrap ext_proc cluster must be STATIC (fixed pipe endpoint, no DNS re-resolution)")
	}
	if strings.Contains(bs, "type: STRICT_DNS") || strings.Contains(bs, "type: LOGICAL_DNS") {
		t.Error("bootstrap must not use a DNS-backed cluster type for the ext_proc pipe: use STATIC")
	}
	// Enforcement credit belongs to cmd/decision-point, not cmd/proctor.
	if !strings.Contains(bs, "cmd/decision-point") {
		t.Error("bootstrap header must credit cmd/decision-point with enforcement")
	}
}

// TestDocsMatchUnixSocketContract guards the docs against re-introducing the
// pre-issue-#78 depiction of the ext_proc listener: after #78/#80/#82 the
// decision-point serves ext_proc only on the pod-private Unix domain socket,
// and 8443 belongs solely to the central proctor. The top-level README and
// deploy/README must reference the UDS path and must never spell the old
// loopback ext_proc endpoint (the bootstrap cluster targets pipe:, and
// TestSettledContractNoDrift already keeps that spelling out of deploy/ and
// images/). Issue #83.
func TestDocsMatchUnixSocketContract(t *testing.T) {
	for _, doc := range []string{"README.md", "deploy/README.md"} {
		t.Run(doc, func(t *testing.T) {
			content := mustRead(t, doc)
			if strings.Contains(content, loopbackExtProc) {
				t.Errorf("%s still references the pre-#78 loopback ext_proc endpoint %s", doc, loopbackExtProc)
			}
			if !strings.Contains(content, extprocSocket) {
				t.Errorf("%s must reference the ext_proc Unix domain socket path %s", doc, extprocSocket)
			}
		})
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
			if !regexp.MustCompile(`(?m)^USER 65532:65532`).MatchString(dockerfile) {
				t.Error("final stage must run as numeric USER 65532:65532: the kubelet rejects non-numeric image users under runAsNonRoot: true (\"container has runAsNonRoot and image has non-numeric user\")")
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
