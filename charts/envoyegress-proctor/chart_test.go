// Structural tests for the envoyegress-proctor Helm chart (issue #106).
//
// The chart mirrors the settled reference manifests under deploy/ (see
// charts/envoyegress-proctor/README.md); these tests guard the invariants
// the chart must not regress:
//
//   - chart identity: name envoyegress-proctor, and NO crds/ directory (the
//     CRD is applied with kubectl and documented — Helm crds/ never
//     upgrades, and the v1alpha1 CEL schema churns),
//   - values.yaml defaults reproduce the reference-manifest behavior
//     (image pin, replicas, proctor tunables equal to the cmd/proctor
//     binary defaults, the fail-closed unroutable API server CIDR
//     placeholder, mandatory-auth defaults),
//   - template guards: the Deployment never offers a plaintext/auth-off
//     mode (TLS + --auth-mode=required are mandatory since issue #93),
//     the NetworkPolicy's :8080 ingress rule is gated behind
//     healthIngress.enabled (default off — issue #95 posture) with
//     fail-closed zero-peers/wildcard-CIDR guards (issue #124), the
//     Service's named health-debug/:8080 port is gated behind
//     service.healthDebugPort (issue #125), and the PKI is gated on
//     pki.enabled,
//   - rendered output (when helm is on PATH — not required in CI, see
//     the chart README): default and minimal-values renders produce the
//     reference Deployment/NetworkPolicy semantics (names, args, ports,
//     securityContext, projected-volume trio; zero :8080 ingress in the
//     default render), the healthIngress opt-in renders exactly one
//     narrowed :8080 rule (and fails closed with no peers / wildcard
//     CIDRs), and `helm package` ships no crds/ entry.
//
// deploy/manifests_test.go guards the deploy/ reference manifests and is
// intentionally untouched by the chart draft (issue #45 decision: deploy/
// stays operational until the chart proves successful usage).
package envoyegressproctor

import (
	"archive/tar"
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

const chartDir = "."

func readFile(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(chartDir, name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(b)
}

func TestChartMetadata(t *testing.T) {
	var chart struct {
		APIVersion string `json:"apiVersion"`
		Name       string `json:"name"`
		Version    string `json:"version"`
		AppVersion string `json:"appVersion"`
	}
	if err := yaml.Unmarshal([]byte(readFile(t, "Chart.yaml")), &chart); err != nil {
		t.Fatalf("parse Chart.yaml: %v", err)
	}
	if chart.APIVersion != "v2" {
		t.Errorf("apiVersion = %q, want v2", chart.APIVersion)
	}
	if chart.Name != "envoyegress-proctor" {
		t.Errorf("chart name = %q, want envoyegress-proctor", chart.Name)
	}
	if chart.Version == "" || chart.AppVersion == "" {
		t.Errorf("chart version/appVersion must be set (got %q/%q)", chart.Version, chart.AppVersion)
	}

	// No crds/ directory: the CRD is applied with kubectl and documented
	// (Helm crds/ never upgrades; v1alpha1 CEL churn).
	if _, err := os.Stat(filepath.Join(chartDir, "crds")); err == nil {
		t.Error("chart must not ship a crds/ directory (kubectl apply -f config/crd/... is the documented upgrade story)")
	}
}

func TestValuesDefaults(t *testing.T) {
	var v map[string]any
	if err := yaml.Unmarshal([]byte(readFile(t, "values.yaml")), &v); err != nil {
		t.Fatalf("parse values.yaml: %v", err)
	}
	image, _ := v["image"].(map[string]any)
	if image == nil || image["repository"] != "ghcr.io/wrossmorrow/agentrunner-envoyegress-proctor" {
		t.Errorf("image.repository default = %v, want ghcr.io/wrossmorrow/agentrunner-envoyegress-proctor", image)
	}
	if image == nil || image["tag"] != "0.0.0" {
		t.Errorf("image.tag default = %v, want the pinned 0.0.0 (release promotion moves the pin)", image["tag"])
	}
	// Proctor tunables must equal the cmd/proctor binary defaults so the
	// default render is semantically identical to the reference manifest.
	for key, want := range map[string]string{
		"pendingTTL":         "24h",
		"reapInterval":       "1h",
		"approvalWait":       "25s",
		"authAudience":       "agentrunner-egress-proctor",
		"apiServerCidr":      "192.0.2.1/32", // fail-closed unroutable placeholder
		"apiServerPort":      "443",
		"replicas":           "2",
		"resolveConcurrency": "32",
	} {
		got, ok := v[key]
		if !ok {
			t.Errorf("values.yaml missing key %q", key)
			continue
		}
		if s := toString(got); s != want {
			t.Errorf("values.yaml %s = %q, want %q", key, s, want)
		}
	}
	pki, _ := v["pki"].(map[string]any)
	if pki == nil || pki["enabled"] != true {
		t.Errorf("pki.enabled default = %v, want true (TLS is mandatory)", pki)
	}
	if ns, ok := v["tlsDistributionNamespaces"].([]any); !ok || len(ns) != 0 {
		t.Errorf("tlsDistributionNamespaces default = %v, want empty list", v["tlsDistributionNamespaces"])
	}
	// :8080 ingress must default closed (issue #95 posture; the opt-in
	// healthIngress knob is issue #124).
	hi, _ := v["healthIngress"].(map[string]any)
	if hi == nil || hi["enabled"] != false {
		t.Errorf("healthIngress.enabled default = %v, want false (:8080 ingress defaults closed)", hi)
	}
	// The CA-distribution hook job holds a token that can read
	// Secret/proctor-ca (CA key material): its image must be pinned by
	// @sha256 digest by default, never a mutable tag alone.
	cd, _ := v["caDistribution"].(map[string]any)
	cdImage, _ := cd["image"].(map[string]any)
	digest, _ := cdImage["digest"].(string)
	if !strings.HasPrefix(digest, "sha256:") || len(digest) != len("sha256:")+64 {
		t.Errorf("caDistribution.image.digest default = %q, want a full sha256:<64 hex> pin", digest)
	}
}

func toString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case int:
		return strconv.Itoa(x)
	default:
		b, _ := yaml.Marshal(v)
		return strings.TrimSpace(string(b))
	}
}

func TestTemplateGuards(t *testing.T) {
	deployment := readFile(t, filepath.Join("templates", "deployment.yaml"))
	netpol := readFile(t, filepath.Join("templates", "networkpolicy.yaml"))
	pki := readFile(t, filepath.Join("templates", "pki.yaml"))
	svc := readFile(t, filepath.Join("templates", "service.yaml"))

	// TLS + required auth are mandatory (issue #93 closing #33): the
	// Deployment must render them unconditionally and must never offer a
	// plaintext/auth-off mode.
	for _, needle := range []string{
		"--auth-mode=required",
		"--tls-cert=/etc/proctor/tls/tls.crt",
		"--tls-key=/etc/proctor/tls/tls.key",
		"--health-addr=:8080",
		"runAsNonRoot: true",
		"readOnlyRootFilesystem: true",
		"seccompProfile:",
		"RuntimeDefault",
		// projected kube-api-token trio (client-go InClusterConfig needs all
		// three, not just the token).
		"serviceAccountToken:",
		"kube-root-ca.crt",
		"downwardAPI:",
		"secretName: proctor-tls",
	} {
		if !strings.Contains(deployment, needle) {
			t.Errorf("deployment template missing %q", needle)
		}
	}
	for _, forbidden := range []string{"--auth-mode=off", "--auth-mode=optional", "authMode"} {
		if strings.Contains(deployment, forbidden) {
			t.Errorf("deployment template must never offer %q (plaintext/auth-off is closed since issue #93)", forbidden)
		}
	}

	// NetworkPolicy: 8443 ingress unconditionally; the :8080 rule is GATED
	// behind healthIngress.enabled (default off — issue #95 posture, opt-in
	// knob issue #124) and must fail closed on zero peers and wildcard
	// CIDRs. The render-level invariant (zero :8080 in the DEFAULT render)
	// is asserted by TestRenderDefaults.
	if !strings.Contains(netpol, "port: 8443") {
		t.Error("networkpolicy template missing 8443 ingress port")
	}
	gate := strings.Index(netpol, ".Values.healthIngress.enabled")
	portIdx := strings.Index(netpol, "port: 8080")
	if gate < 0 {
		t.Error("networkpolicy template must gate the :8080 rule on .Values.healthIngress.enabled")
	}
	if portIdx < 0 {
		t.Error("networkpolicy template missing the gated :8080 ingress rule (healthIngress, issue #124)")
	}
	if gate >= 0 && portIdx >= 0 && gate > portIdx {
		t.Error("port: 8080 must render only under the healthIngress.enabled gate")
	}
	for _, needle := range []string{
		"at least one peer", // zero-peers fail guard
		`"0.0.0.0/0"`,       // wildcard-CIDR fail guard
		`"::/0"`,
	} {
		if !strings.Contains(netpol, needle) {
			t.Errorf("networkpolicy template missing %q (healthIngress fail-closed guards)", needle)
		}
	}
	if !strings.Contains(netpol, ".Values.apiServerCidr") {
		t.Error("networkpolicy template must parameterize the API server egress CIDR")
	}

	// Service: grpc-escalation/8443 unconditional; the named health-debug
	// :8080 port is GATED behind service.healthDebugPort (issue #125 —
	// default render keeps exactly one port, mirroring
	// deploy/proctor-service.yaml). The render-level invariants (one port
	// by default, two on opt-in) are asserted by TestRenderDefaults and
	// TestRenderHealthDebugPort.
	if !strings.Contains(svc, "port: 8443") {
		t.Error("service template missing the 8443 grpc-escalation port")
	}
	svcGate := strings.Index(svc, ".Values.service.healthDebugPort")
	svcPortIdx := strings.Index(svc, "port: 8080")
	if svcGate < 0 {
		t.Error("service template must gate the health-debug port on .Values.service.healthDebugPort")
	}
	if svcPortIdx < 0 {
		t.Error("service template missing the gated health-debug/8080 port (issue #125)")
	}
	if svcGate >= 0 && svcPortIdx >= 0 && svcGate > svcPortIdx {
		t.Error("port: 8080 must render only under the service.healthDebugPort gate")
	}
	for _, needle := range []string{"name: health-debug", "targetPort: 8080", "protocol: TCP"} {
		if !strings.Contains(svc, needle) {
			t.Errorf("service template missing %q (health-debug port block, issue #125)", needle)
		}
	}

	// PKI gated on pki.enabled and mirroring the cert-manager chain.
	if !strings.Contains(pki, "pki.enabled") {
		t.Error("pki template must be gated on pki.enabled")
	}
	for _, kind := range []string{"kind: Issuer", "kind: Certificate", "name: proctor-selfsigned", "name: proctor-ca", "name: proctor-ca-issuer", "name: proctor-tls"} {
		if !strings.Contains(pki, kind) {
			t.Errorf("pki template missing %q (bootstrap Issuer -> proctor-ca -> proctor-tls chain)", kind)
		}
	}
}

// helmPresent reports whether the helm binary is available (it is NOT in CI;
// the render tests skip there and run locally, per the chart README).
func helmPresent() bool {
	_, err := exec.LookPath("helm")
	return err == nil
}

func runHelm(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command("helm", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("helm %s: %v\n%s", strings.Join(args, " "), err, stderr.String())
	}
	return stdout.String()
}

// renderDocs runs `helm template` with the given --set args and returns the
// rendered documents keyed by "<kind>/<name>".
func renderDocs(t *testing.T, setArgs ...string) map[string]map[string]any {
	t.Helper()
	args := append([]string{"template", "test-release", chartDir, "--namespace", "agentrunner-egress"}, setArgs...)
	out := runHelm(t, args...)
	docs := map[string]map[string]any{}
	for _, chunk := range strings.Split(out, "\n---") {
		if !strings.Contains(chunk, "apiVersion:") {
			continue
		}
		var doc map[string]any
		if err := yaml.Unmarshal([]byte(chunk), &doc); err != nil || doc["kind"] == nil {
			continue
		}
		name, _ := doc["metadata"].(map[string]any)["name"].(string)
		docs[doc["kind"].(string)+"/"+name] = doc
	}
	if len(docs) == 0 {
		t.Fatalf("helm template produced no documents:\n%s", out)
	}
	return docs
}

func TestHelmLint(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (not required in CI; run locally per chart README)")
	}
	runHelm(t, "lint", chartDir)
}

func TestRenderDefaults(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (not required in CI; run locally per chart README)")
	}
	docs := renderDocs(t)

	// ServiceAccount: proctor grant writer + egress-admin (separate trust
	// domain per deploy/rbac.yaml).
	for _, name := range []string{"proctor", "egress-admin"} {
		sa, ok := docs["ServiceAccount/"+name]
		if !ok {
			t.Fatalf("missing ServiceAccount/%s", name)
		}
		if ns, _ := sa["metadata"].(map[string]any)["namespace"].(string); ns != "agentrunner-egress" {
			t.Errorf("ServiceAccount/%s namespace = %q, want agentrunner-egress", name, ns)
		}
	}

	// ClusterRoles: proctor grant writer CRUD + status + tokenreviews/SAR
	// create; admin get/list + create/update/patch only.
	proctorCR, ok := docs["ClusterRole/agentrunner-envoyegress-proctor"]
	if !ok {
		t.Fatal("missing ClusterRole/agentrunner-envoyegress-proctor")
	}
	if !rulesHaveVerbs(t, proctorCR, "egressgrants", "create", "delete", "get", "list", "patch", "update", "watch") {
		t.Error("proctor ClusterRole missing grant CRUD+watch verbs")
	}
	if !rulesHaveVerbs(t, proctorCR, "tokenreviews", "create") {
		t.Error("proctor ClusterRole missing tokenreviews create")
	}
	adminCR, ok := docs["ClusterRole/agentrunner-envoyegress-admin"]
	if !ok {
		t.Fatal("missing ClusterRole/agentrunner-envoyegress-admin")
	}
	if !rulesHaveVerbs(t, adminCR, "egressgrants", "get", "list", "create", "update", "patch") {
		t.Error("admin ClusterRole must carry get/list + create/update/patch on egressgrants")
	}
	for _, forbidden := range []string{"watch", "delete"} {
		if rulesHaveOnlyVerbs(t, adminCR, "egressgrants", forbidden) {
			t.Errorf("admin ClusterRole must not carry %q on egressgrants", forbidden)
		}
	}
	// Bindings exist for both SAs.
	for _, name := range []string{"agentrunner-envoyegress-proctor", "agentrunner-envoyegress-admin"} {
		if _, ok := docs["ClusterRoleBinding/"+name]; !ok {
			t.Errorf("missing ClusterRoleBinding/%s", name)
		}
	}

	// In-cluster approver ClusterRole (mirrors deploy/rbac.yaml's
	// agentrunner-envoyegress-approver): custom approve/deny verbs on
	// egressgrants, UNBOUND by default — the Approve/Deny RPC path
	// (docs/PROCTOR-AUTH.md §3.3) needs something to bind.
	approverCR, ok := docs["ClusterRole/agentrunner-envoyegress-approver"]
	if !ok {
		t.Fatal("missing ClusterRole/agentrunner-envoyegress-approver (unbound-by-default approver verbs role)")
	}
	if !rulesHaveVerbs(t, approverCR, "egressgrants", "approve", "deny") {
		t.Error("approver ClusterRole must carry the custom approve/deny verbs on egressgrants")
	}
	for key := range docs {
		if strings.HasPrefix(key, "ClusterRoleBinding/") && strings.Contains(key, "approver") {
			t.Errorf("approver ClusterRole must be UNBOUND by default, found %s", key)
		}
	}

	// Service: ClusterIP 8443 (escalation), the only exposed port.
	svc, ok := docs["Service/agentrunner-envoyegress"]
	if !ok {
		t.Fatal("missing Service/agentrunner-envoyegress")
	}
	ports := svc["spec"].(map[string]any)["ports"].([]any)
	if len(ports) != 1 {
		t.Fatalf("service must expose exactly one port, got %d", len(ports))
	}
	p := ports[0].(map[string]any)
	if p["port"] != float64(8443) || p["name"] != "grpc-escalation" {
		t.Errorf("service port = %v, want grpc-escalation/8443", p)
	}

	// NetworkPolicy: 8443 ingress, NO :8080 ingress (issue #95), egress
	// DNS + API server with the fail-closed default CIDR.
	np, ok := docs["NetworkPolicy/agentrunner-envoyegress"]
	if !ok {
		t.Fatal("missing NetworkPolicy/agentrunner-envoyegress")
	}
	spec := np["spec"].(map[string]any)
	ingress, _ := spec["ingress"].([]any)
	if len(ingress) != 1 {
		t.Fatalf("networkpolicy must have exactly one ingress rule, got %d", len(ingress))
	}
	inPorts := ingress[0].(map[string]any)["ports"].([]any)
	if len(inPorts) != 1 || inPorts[0].(map[string]any)["port"] != float64(8443) {
		t.Errorf("networkpolicy ingress ports = %v, want only 8443 (no :8080 rule, issue #95)", inPorts)
	}
	egress, _ := spec["egress"].([]any)
	if len(egress) != 2 {
		t.Fatalf("networkpolicy egress must be DNS + API server only, got %d rules", len(egress))
	}

	// Deployment: reference-manifest semantics (deploy/proctor-deployment.yaml).
	dep, ok := docs["Deployment/agentrunner-envoyegress"]
	if !ok {
		t.Fatal("missing Deployment/agentrunner-envoyegress")
	}
	podSpec := dep["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	if sa := podSpec["serviceAccountName"]; sa != "proctor" {
		t.Errorf("serviceAccountName = %v, want proctor", sa)
	}
	if podSpec["automountServiceAccountToken"] != false {
		t.Error("automountServiceAccountToken must be false (projected trio is the API credential)")
	}
	podSC := podSpec["securityContext"].(map[string]any)
	if podSC["runAsNonRoot"] != true || podSC["runAsUser"] != float64(65532) {
		t.Errorf("pod securityContext = %v, want runAsNonRoot 65532", podSC)
	}
	if seccomp, _ := podSC["seccompProfile"].(map[string]any)["type"]; seccomp != "RuntimeDefault" {
		t.Errorf("seccompProfile = %v, want RuntimeDefault", seccomp)
	}
	containers := podSpec["containers"].([]any)
	if len(containers) != 1 {
		t.Fatalf("exactly one container expected, got %d", len(containers))
	}
	c := containers[0].(map[string]any)
	if c["image"] != "ghcr.io/wrossmorrow/agentrunner-envoyegress-proctor:0.0.0" {
		t.Errorf("image = %v, want the pinned default", c["image"])
	}
	args := toStringSlice(c["args"])
	for _, want := range []string{
		"--addr=:8443",
		"--tls-cert=/etc/proctor/tls/tls.crt",
		"--tls-key=/etc/proctor/tls/tls.key",
		"--auth-mode=required",
		"--health-addr=:8080",
	} {
		if !containsString(args, want) {
			t.Errorf("deployment args missing %q (got %v)", want, args)
		}
	}
	csc := c["securityContext"].(map[string]any)
	if csc["readOnlyRootFilesystem"] != true || csc["allowPrivilegeEscalation"] != false {
		t.Errorf("container securityContext = %v, want readOnlyRootFilesystem + no privilege escalation", csc)
	}
	// Projected kube-api-token trio + Secret/proctor-tls mount.
	volumes := podSpec["volumes"].([]any)
	var projectedFound, secretFound bool
	for _, vol := range volumes {
		v := vol.(map[string]any)
		if v["name"] == "kube-api-token" {
			projectedFound = true
			sources := v["projected"].(map[string]any)["sources"].([]any)
			if len(sources) != 3 {
				t.Errorf("projected volume must carry the InClusterConfig trio (3 sources), got %d", len(sources))
			}
		}
		if v["name"] == "proctor-tls" {
			secretFound = true
			if got := v["secret"].(map[string]any)["secretName"]; got != "proctor-tls" {
				t.Errorf("proctor-tls volume secretName = %v", got)
			}
		}
	}
	if !projectedFound || !secretFound {
		t.Errorf("deployment volumes missing kube-api-token projection or proctor-tls secret (got %v)", volumes)
	}

	// PKI: the cert-manager chain renders by default.
	for _, key := range []string{"Issuer/proctor-selfsigned", "Certificate/proctor-ca", "Issuer/proctor-ca-issuer", "Certificate/proctor-tls"} {
		if _, ok := docs[key]; !ok {
			t.Errorf("missing %s (pki.enabled defaults to true)", key)
		}
	}
	tlsCert := docs["Certificate/proctor-tls"]
	dnsNames := toStringSlice(tlsCert["spec"].(map[string]any)["dnsNames"])
	wantSANs := []string{"agentrunner-envoyegress.agentrunner-egress.svc", "agentrunner-envoyegress.agentrunner-egress.svc.cluster.local"}
	for _, want := range wantSANs {
		if !containsString(dnsNames, want) {
			t.Errorf("Certificate/proctor-tls dnsNames missing %q (got %v)", want, dnsNames)
		}
	}
}

// TestRenderNoDuplicateLabelKeys guards the kubeconform/kubeval strict
// parsers: no rendered YAML mapping may carry app.kubernetes.io/component
// twice (sigs.k8s.io/yaml tolerates last-wins; strict YAML rejects). The
// shared labels helper must be the only writer of that key in a mapping —
// call sites must never append a second component line after the include.
func TestRenderNoDuplicateLabelKeys(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (not required in CI; run locally per chart README)")
	}
	out := runHelm(t, "template", "test-release", chartDir, "--namespace", "agentrunner-egress",
		"--set", "tlsDistributionNamespaces={agents}")
	const key = "app.kubernetes.io/component:"
	type compLine struct {
		indent int
		num    int
		text   string
	}
	var prev compLine
	var found bool
	for i, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimLeft(line, " \t")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(trimmed)
		if strings.HasPrefix(trimmed, key) {
			// Same indent with no shallower line in between = the same
			// mapping = duplicate mapping key.
			if found && prev.indent == indent {
				t.Errorf("duplicate mapping key %q in one mapping (line %d: %q, line %d: %q) — strict parsers like kubeconform reject this",
					strings.TrimSuffix(key, ":"), prev.num, prev.text, i, strings.TrimSpace(line))
			}
			prev = compLine{indent, i, strings.TrimSpace(line)}
			found = true
		} else if found && prev.indent > indent {
			// A shallower line closes the mapping that held the key.
			found = false
		}
	}
}

// TestRenderCaDistribution guards the CA-distribution hook RBAC and job
// posture: the caller-namespace Role is name-scoped to proctor-ca (except
// create), and the Job has backoffLimit 0 regardless of readyRetries (the
// in-container loop owns the wait budget; pod-level retries would multiply
// it and pin helm install), and the hook image is pinned by @sha256 digest.
func TestRenderCaDistribution(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (not required in CI; run locally per chart README)")
	}
	// readyRetries=0 would have rendered backoffLimit: -1 with the old
	// sub-1 arithmetic; the Job must still render a valid (0) backoffLimit.
	out := runHelm(t, "template", "test-release", chartDir, "--namespace", "agentrunner-egress",
		"--set", "tlsDistributionNamespaces={agents}", "--set", "caDistribution.readyRetries=0")

	const distName = "agentrunner-envoyegress-ca-dist"
	var callerRole, job map[string]any
	for _, doc := range parseDocs(out) {
		md, _ := doc["metadata"].(map[string]any)
		if md["name"] != distName {
			continue
		}
		switch doc["kind"] {
		case "Role":
			if ns, _ := md["namespace"].(string); ns == "agents" {
				callerRole = doc
			}
		case "Job":
			job = doc
		}
	}
	if callerRole == nil {
		t.Fatalf("no Role/%s rendered in namespace agents", distName)
	}
	var scopedGetOK, createOK bool
	for _, r := range callerRole["rules"].([]any) {
		rule := r.(map[string]any)
		if !containsString(toStringSlice(rule["resources"]), "configmaps") {
			continue
		}
		names := toStringSlice(rule["resourceNames"])
		verbs := toStringSlice(rule["verbs"])
		switch {
		case allContain(verbs, []string{"get", "update", "patch"}):
			// Reads/writes must be name-scoped to proctor-ca: a standing
			// all-ConfigMaps grant in runner namespaces is a review finding.
			if !containsString(names, "proctor-ca") || len(names) > 1 {
				t.Errorf("get/update/patch on configmaps must be resourceNames-scoped to [proctor-ca], got %v", names)
			}
			scopedGetOK = true
		case containsString(verbs, "create"):
			if len(verbs) > 1 || verbs[0] != "create" {
				t.Errorf("create rule must grant only create, got %v", verbs)
			}
			createOK = true
		default:
			t.Errorf("unexpected configmaps rule in caller-namespace Role: %v", rule)
		}
	}
	if !scopedGetOK {
		t.Error("caller-namespace Role must scope get/update/patch to resourceNames [proctor-ca]")
	}
	if !createOK {
		t.Error("caller-namespace Role must grant create on configmaps (create is exempt from resourceNames)")
	}

	if job == nil {
		t.Fatalf("missing Job/%s", distName)
	}
	if bl := job["spec"].(map[string]any)["backoffLimit"]; bl != float64(0) {
		t.Errorf("hook Job backoffLimit = %v, want 0 (in-container retry owns the wait budget)", bl)
	}

	// Hook image digest pin: the job container image must carry an
	// @sha256: digest (the tag alone is a mutable upstream reference).
	containers := job["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)["containers"].([]any)
	if len(containers) != 1 {
		t.Fatalf("hook Job must have exactly one container, got %d", len(containers))
	}
	img, _ := containers[0].(map[string]any)["image"].(string)
	at := strings.LastIndex(img, "@sha256:")
	if at < 0 || len(img)-at != len("@sha256:")+64 {
		t.Errorf("hook image = %q, want repository:tag@sha256:<64 hex> (digest-pinned)", img)
	}

	// Hook RBAC lifecycle: the SA/Role/RoleBinding hook resources must carry
	// hook-succeeded so helm deletes them after a successful run (the CA-write
	// grant must not stand in caller namespaces between runs); before-hook-creation
	// recreates them on the next upgrade. The Job keeps only before-hook-creation
	// (its cleanup is ttlSecondsAfterFinished, keeping its logs readable).
	rbacKinds := map[string]bool{"ServiceAccount": true, "Role": true, "RoleBinding": true}
	for _, doc := range parseDocs(out) {
		md, _ := doc["metadata"].(map[string]any)
		if md["name"] != distName {
			continue
		}
		kind, _ := doc["kind"].(string)
		ann, _ := md["annotations"].(map[string]any)
		policy, _ := ann["helm.sh/hook-delete-policy"].(string)
		switch {
		case rbacKinds[kind]:
			if !strings.Contains(policy, "hook-succeeded") {
				t.Errorf("%s/%s hook-delete-policy = %q, want it to include hook-succeeded (CA-write grant must not stand between hook runs)", kind, distName, policy)
			}
			if !strings.Contains(policy, "before-hook-creation") {
				t.Errorf("%s/%s hook-delete-policy = %q, want it to include before-hook-creation (recreate on next upgrade)", kind, distName, policy)
			}
		case kind == "Job":
			if strings.Contains(policy, "hook-succeeded") {
				t.Errorf("Job/%s hook-delete-policy = %q, want only before-hook-creation (ttlSecondsAfterFinished owns Job cleanup)", kind, policy)
			}
		}
	}
}

// TestRenderCaDistributionRequiresDigest guards the template-level digest
// guard: an empty caDistribution.image.digest must fail the render rather
// than silently fall back to a mutable tag for the CA-key-read hook job.
func TestRenderCaDistributionRequiresDigest(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (not required in CI; run locally per chart README)")
	}
	cmd := exec.Command("helm", "template", "test-release", chartDir, "--namespace", "agentrunner-egress",
		"--set", "tlsDistributionNamespaces={agents}", "--set", "caDistribution.image.digest=")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err == nil {
		t.Fatal("helm template must fail when caDistribution.image.digest is empty (mutable-tag fallback)")
	}
	if !strings.Contains(stderr.String(), "caDistribution.image.digest") {
		t.Errorf("render failure must name the missing digest value, got:\n%s", stderr.String())
	}
}

// parseDocs splits raw `helm template` output into YAML documents.
func parseDocs(out string) []map[string]any {
	var docs []map[string]any
	for _, chunk := range strings.Split(out, "\n---") {
		if !strings.Contains(chunk, "apiVersion:") {
			continue
		}
		var doc map[string]any
		if err := yaml.Unmarshal([]byte(chunk), &doc); err != nil || doc["kind"] == nil {
			continue
		}
		docs = append(docs, doc)
	}
	return docs
}

// TestRenderHealthDebugPort guards the opt-in named :8080 Service port
// (issue #125): the default render keeps exactly one port
// (grpc-escalation/8443 — also asserted structurally by
// TestRenderDefaults), --set service.healthDebugPort=true appends a
// health-debug port with hardcoded 8080/TCP, and the port combines with
// the healthIngress NetworkPolicy rule (typical ServiceMonitor setup).
func TestRenderHealthDebugPort(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (not required in CI; run locally per chart README)")
	}

	// Default render: no :8080 anywhere (Service keeps the single
	// grpc-escalation/8443 port).
	if out := runHelm(t, "template", "test-release", chartDir, "--namespace", "agentrunner-egress"); strings.Contains(out, "port: 8080") {
		t.Error("default render must contain no port: 8080 (Service keeps the single grpc-escalation/8443 port)")
	}

	// Opt-in: two ports, second is health-debug with hardcoded 8080/TCP.
	docs := renderDocs(t, "--set", "service.healthDebugPort=true")
	svc, ok := docs["Service/agentrunner-envoyegress"]
	if !ok {
		t.Fatal("missing Service/agentrunner-envoyegress")
	}
	ports := svc["spec"].(map[string]any)["ports"].([]any)
	if len(ports) != 2 {
		t.Fatalf("service.healthDebugPort=true must expose two ports, got %d: %v", len(ports), ports)
	}
	first := ports[0].(map[string]any)
	if first["name"] != "grpc-escalation" || first["port"] != float64(8443) {
		t.Errorf("first port = %v, want grpc-escalation/8443 (unchanged)", first)
	}
	second := ports[1].(map[string]any)
	if second["name"] != "health-debug" {
		t.Errorf("second port name = %v, want health-debug (ServiceMonitors select by port name — contract)", second["name"])
	}
	if second["port"] != float64(8080) || second["targetPort"] != float64(8080) {
		t.Errorf("second port = %v, want hardcoded 8080/8080 (matches --health-addr=:8080)", second)
	}
	if second["protocol"] != "TCP" {
		t.Errorf("second port protocol = %v, want TCP", second["protocol"])
	}
	// The Service must stay ClusterIP: the endpoint is unauthenticated
	// plain HTTP (/healthz + /metrics).
	if svcType := svc["spec"].(map[string]any)["type"]; svcType != "ClusterIP" {
		t.Errorf("service type = %v, want ClusterIP (unauthenticated plain-HTTP endpoint)", svcType)
	}

	// Combined ServiceMonitor setup: Service port + a single narrowed
	// :8080 NetworkPolicy ingress rule.
	nsSelector := `healthIngress.namespaceSelector.kubernetes\.io/metadata\.name=monitoring`
	docs = renderDocs(t,
		"--set", "service.healthDebugPort=true",
		"--set", "healthIngress.enabled=true",
		"--set", nsSelector)
	svc = docs["Service/agentrunner-envoyegress"]
	if ports := svc["spec"].(map[string]any)["ports"].([]any); len(ports) != 2 {
		t.Errorf("combined render: Service must have two ports, got %d", len(ports))
	}
	np, ok := docs["NetworkPolicy/agentrunner-envoyegress"]
	if !ok {
		t.Fatal("missing NetworkPolicy/agentrunner-envoyegress (combined render)")
	}
	if ingress := np["spec"].(map[string]any)["ingress"].([]any); len(ingress) != 2 {
		t.Errorf("combined render: want 8443 + one narrowed :8080 rule, got %d ingress rules", len(ingress))
	}
}

func TestRenderMinimalValues(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (not required in CI; run locally per chart README)")
	}
	docs := renderDocs(t, "--set", "image.tag=test", "--set", "apiServerCidr=10.0.0.0/8")

	dep := docs["Deployment/agentrunner-envoyegress"]
	if dep == nil {
		t.Fatal("missing Deployment/agentrunner-envoyegress")
	}
	c := dep["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)
	if c["image"] != "ghcr.io/wrossmorrow/agentrunner-envoyegress-proctor:test" {
		t.Errorf("image = %v, want the --set tag override applied", c["image"])
	}
	np := docs["NetworkPolicy/agentrunner-envoyegress"]
	if np == nil {
		t.Fatal("missing NetworkPolicy/agentrunner-envoyegress")
	}
	egress := np["spec"].(map[string]any)["egress"].([]any)
	apiRule := egress[len(egress)-1].(map[string]any)
	ipBlock := apiRule["to"].([]any)[0].(map[string]any)["ipBlock"].(map[string]any)
	if ipBlock["cidr"] != "10.0.0.0/8" {
		t.Errorf("api server egress cidr = %v, want 10.0.0.0/8", ipBlock["cidr"])
	}
}

// TestRenderHealthIngress guards the opt-in :8080 ingress knob (issue
// #124): the default render keeps zero :8080 rules (issue #95 posture —
// also asserted structurally by TestRenderDefaults), enabled+peers
// renders exactly one hardcoded-8080 rule with matchLabels-wrapped
// selectors, and enabled-without-peers or wildcard CIDRs FAIL the render
// (an any-source :8080 rule is impossible by construction).
func TestRenderHealthIngress(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (not required in CI; run locally per chart README)")
	}

	// Default render: no :8080 ingress rule at all.
	if out := runHelm(t, "template", "test-release", chartDir, "--namespace", "agentrunner-egress"); strings.Contains(out, "port: 8080") {
		t.Error("default render must contain zero port: 8080 rules (issue #95 posture)")
	}

	// Namespace peer: exactly one additional rule, port 8080, one peer
	// with the flat label map wrapped in matchLabels.
	docs := renderDocs(t,
		"--set", "healthIngress.enabled=true",
		"--set", `healthIngress.namespaceSelector.kubernetes\.io/metadata\.name=monitoring`)
	np, ok := docs["NetworkPolicy/agentrunner-envoyegress"]
	if !ok {
		t.Fatal("missing NetworkPolicy/agentrunner-envoyegress")
	}
	ingress := np["spec"].(map[string]any)["ingress"].([]any)
	if len(ingress) != 2 {
		t.Fatalf("healthIngress render must add exactly one ingress rule (8443 + opt-in 8080), got %d", len(ingress))
	}
	rule := ingress[1].(map[string]any)
	ports := rule["ports"].([]any)
	if len(ports) != 1 || ports[0].(map[string]any)["port"] != float64(8080) {
		t.Errorf("second ingress rule ports = %v, want exactly hardcoded 8080", ports)
	}
	peers := rule["from"].([]any)
	if len(peers) != 1 {
		t.Fatalf("want exactly one peer, got %d: %v", len(peers), peers)
	}
	peer := peers[0].(map[string]any)
	nsSel, ok := peer["namespaceSelector"].(map[string]any)
	if !ok {
		t.Fatalf("peer missing namespaceSelector: %v", peer)
	}
	labels, ok := nsSel["matchLabels"].(map[string]any)
	if !ok {
		t.Fatalf("namespaceSelector must wrap labels in matchLabels, got %v", nsSel)
	}
	if labels["kubernetes.io/metadata.name"] != "monitoring" || len(nsSel) != 1 || len(labels) != 1 {
		t.Errorf("namespaceSelector = %v, want matchLabels-only with kubernetes.io/metadata.name=monitoring", nsSel)
	}
	for _, forbidden := range []string{"podSelector", "ipBlock"} {
		if _, ok := peer[forbidden]; ok {
			t.Errorf("peer must not carry %q when unset (never emit an empty selector)", forbidden)
		}
	}

	// podSelector alone: one peer scoped to the release namespace, wrapped
	// in matchLabels, no namespaceSelector.
	docs = renderDocs(t, "--set", "healthIngress.enabled=true", "--set", "healthIngress.podSelector.app=prometheus")
	np = docs["NetworkPolicy/agentrunner-envoyegress"]
	peers = np["spec"].(map[string]any)["ingress"].([]any)[1].(map[string]any)["from"].([]any)
	if len(peers) != 1 {
		t.Fatalf("podSelector-only render: want one peer, got %v", peers)
	}
	peer = peers[0].(map[string]any)
	psSel, ok := peer["podSelector"].(map[string]any)
	if !ok {
		t.Fatalf("peer missing podSelector: %v", peer)
	}
	if labels, _ := psSel["matchLabels"].(map[string]any); labels["app"] != "prometheus" || len(psSel) != 1 {
		t.Errorf("podSelector = %v, want matchLabels-only {app: prometheus}", psSel)
	}
	if _, ok := peer["namespaceSelector"]; ok {
		t.Error("podSelector-only render must not emit a namespaceSelector (empty selector = match-all)")
	}

	// ipBlock peers: one peer per CIDR.
	docs = renderDocs(t, "--set", "healthIngress.enabled=true",
		"--set", "healthIngress.ipBlockCidrs={10.96.0.0/16,192.0.2.4/32}")
	np = docs["NetworkPolicy/agentrunner-envoyegress"]
	peers = np["spec"].(map[string]any)["ingress"].([]any)[1].(map[string]any)["from"].([]any)
	if len(peers) != 2 {
		t.Fatalf("want one ipBlock peer per CIDR (2), got %v", peers)
	}
	for i, want := range []string{"10.96.0.0/16", "192.0.2.4/32"} {
		block, _ := peers[i].(map[string]any)["ipBlock"].(map[string]any)
		if block == nil || block["cidr"] != want {
			t.Errorf("peer[%d].ipBlock.cidr = %v, want %s", i, block, want)
		}
	}

	// Fail-closed guards: enabled with no peers, and wildcard/empty CIDRs,
	// must FAIL the render (never an any-source :8080 rule).
	mustFailRender := func(setArgs ...string) string {
		t.Helper()
		args := append([]string{"template", "test-release", chartDir, "--namespace", "agentrunner-egress"}, setArgs...)
		cmd := exec.Command("helm", args...)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err == nil {
			t.Fatalf("helm %v must fail the render", args[1:])
		}
		return stderr.String()
	}
	if msg := mustFailRender("--set", "healthIngress.enabled=true"); !strings.Contains(msg, "at least one peer") {
		t.Errorf("no-peers render failure must carry the zero-peers guard message, got:\n%s", msg)
	}
	// Every /0 spelling is any-source and must fail the render guard, not
	// just the exact "0.0.0.0/0"/"::/0" literals (all parse via netip).
	// Multi-zero prefix lengths (00, 000) are accepted as /0 by the sloppy
	// CIDR parsers (k8s.io/utils ParseCIDRSloppy/dtoi), so "/0+$" is required.
	for _, cidr := range []string{"0.0.0.0/0", "::/0", "", "::0/0", "0:0:0:0:0:0:0:0/0", "0000::/0", "::ffff:0.0.0.0/0", "0.0.0.0/00", "::/00", "::ffff:0.0.0.0/00"} {
		msg := mustFailRender("--set", "healthIngress.enabled=true", "--set", "healthIngress.ipBlockCidrs[0]="+cidr)
		if !strings.Contains(msg, "wildcard") {
			t.Errorf("ipBlockCidrs[0]=%q render failure must carry the wildcard-CIDR guard message, got:\n%s", cidr, msg)
		}
	}
}

func TestPackageShipsNoCRDs(t *testing.T) {
	if !helmPresent() {
		t.Skip("helm not on PATH (not required in CI; run locally per chart README)")
	}
	dir := t.TempDir()
	runHelm(t, "package", chartDir, "--destination", dir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read package dir: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected one chart package, got %v", entries)
	}
	f, err := os.Open(filepath.Join(dir, entries[0].Name()))
	if err != nil {
		t.Fatalf("open package: %v", err)
	}
	defer f.Close()
	tr := tar.NewReader(f)
	for {
		hdr, err := tr.Next()
		if err != nil {
			break
		}
		if strings.HasPrefix(filepath.ToSlash(hdr.Name), "envoyegress-proctor/crds") {
			t.Errorf("chart package must not contain crds/ entries, found %q", hdr.Name)
		}
	}
}

// --- helpers ---

func rulesHaveVerbs(t *testing.T, obj map[string]any, resource string, verbs ...string) bool {
	t.Helper()
	rules, _ := obj["rules"].([]any)
	for _, r := range rules {
		rule := r.(map[string]any)
		resources := toStringSlice(rule["resources"])
		if !containsString(resources, resource) {
			continue
		}
		have := toStringSlice(rule["verbs"])
		if allContain(have, verbs) {
			return true
		}
	}
	return false
}

func rulesHaveOnlyVerbs(t *testing.T, obj map[string]any, resource, forbidden string) bool {
	t.Helper()
	rules, _ := obj["rules"].([]any)
	for _, r := range rules {
		rule := r.(map[string]any)
		if containsString(toStringSlice(rule["resources"]), resource) && containsString(toStringSlice(rule["verbs"]), forbidden) {
			return true
		}
	}
	return false
}

func toStringSlice(v any) []string {
	items, _ := v.([]any)
	out := make([]string, 0, len(items))
	for _, item := range items {
		switch x := item.(type) {
		case string:
			out = append(out, x)
		default:
			out = append(out, toString(x))
		}
	}
	return out
}

func containsString(haystack []string, needle string) bool {
	for _, s := range haystack {
		if s == needle {
			return true
		}
	}
	return false
}

func allContain(haystack []string, needles []string) bool {
	for _, n := range needles {
		if !containsString(haystack, n) {
			return false
		}
	}
	return true
}
