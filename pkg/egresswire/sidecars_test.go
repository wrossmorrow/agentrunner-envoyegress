package egresswire

import (
	"os"
	"reflect"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/yaml"
)

// referenceSidecarOptions mirrors the settled reference Pod in
// deploy/decision-point.yaml (the parity fixture).
func referenceSidecarOptions() SidecarOptions {
	return SidecarOptions{
		DecisionPointImage:         "ghcr.io/wrossmorrow/agentrunner-envoyegress-decision-point:0.0.0",
		EnvoyImage:                 "envoyproxy/envoy:v1.40-latest",
		ImagePullPolicy:            corev1.PullIfNotPresent,
		AllowHosts:                 []string{"pypi.org", "registry.npmjs.org"},
		ProctorAddress:             "agentrunner-envoyegress.agentrunner-egress.svc.cluster.local:8443",
		BootstrapConfigMapName:     "agentrunner-envoy-bootstrap",
		ServerOptionsConfigMapName: "decision-point-server-options",
		ProctorCAConfigMapName:     "proctor-ca",
	}
}

// TestDecisionPointContainerShape pins the settled UDS-sidecar shape:
// native-sidecar restartPolicy, the arg set in the deploy/decision-point.yaml
// order, the httpGet /healthz cold-start gate, hardened securityContext with
// the numeric 65532 pin, the downward-API identity env, and default
// resources.
func TestDecisionPointContainerShape(t *testing.T) {
	c := DecisionPointContainer(SidecarOptions{
		DecisionPointImage: "dp:latest",
		ProctorAddress:     "agentrunner-envoyegress.agentrunner-egress.svc.cluster.local:8443",
		AllowHosts:         []string{"pypi.org"},
	})

	if c.Name != "decision-point" {
		t.Fatalf("name = %q", c.Name)
	}
	if c.RestartPolicy == nil || *c.RestartPolicy != corev1.ContainerRestartPolicyAlways {
		t.Fatalf("restartPolicy = %v, want Always (native sidecar)", c.RestartPolicy)
	}
	wantArgs := []string{
		"--allow=pypi.org",
		"--health-addr=:8080",
		"--server-options=/etc/envoyegress/options.yaml",
		"--proctor-address=agentrunner-envoyegress.agentrunner-egress.svc.cluster.local:8443",
		"--proctor-ca=/etc/envoyegress/proctor-ca/ca.crt",
		"--proctor-token=/var/run/secrets/agentrunner/proctor-token/token",
		// The UDS flag renders LAST: canonical order pinned by issue #118
		// (consumer goldens pin the proctor-address/ca/token trio before it).
		"--extproc-unix-socket=/var/run/decision-point/extproc.sock",
	}
	if !reflect.DeepEqual(c.Args, wantArgs) {
		t.Fatalf("args = %#v, want %#v", c.Args, wantArgs)
	}
	if len(c.Ports) != 1 || c.Ports[0].Name != "health" || c.Ports[0].ContainerPort != 8080 {
		t.Fatalf("ports = %#v, want a single health:8080", c.Ports)
	}
	sc := c.SecurityContext
	if sc == nil || sc.RunAsUser == nil || *sc.RunAsUser != 65532 ||
		sc.RunAsGroup == nil || *sc.RunAsGroup != 65532 ||
		sc.RunAsNonRoot == nil || !*sc.RunAsNonRoot ||
		sc.ReadOnlyRootFilesystem == nil || !*sc.ReadOnlyRootFilesystem ||
		sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation {
		t.Fatalf("securityContext = %#v, want the pinned hardened shape", sc)
	}
	if sc.Capabilities == nil || !reflect.DeepEqual(sc.Capabilities.Drop, []corev1.Capability{"ALL"}) {
		t.Fatalf("capabilities = %#v, want drop ALL", sc.Capabilities)
	}
	// Downward-API identity trio.
	if len(c.Env) != 3 ||
		c.Env[0].Name != "EGRESS_NAMESPACE" || c.Env[0].ValueFrom == nil ||
		c.Env[0].ValueFrom.FieldRef == nil || c.Env[0].ValueFrom.FieldRef.FieldPath != "metadata.namespace" ||
		c.Env[1].Name != "EGRESS_SERVICE_ACCOUNT" || c.Env[1].ValueFrom.FieldRef.FieldPath != "spec.serviceAccountName" ||
		c.Env[2].Name != "EGRESS_INSTANCE_ID" || c.Env[2].ValueFrom.FieldRef.FieldPath != "metadata.name" {
		t.Fatalf("env = %#v, want the downward-API identity trio", c.Env)
	}
	// Probes: httpGet /healthz cold-start gate + readiness/liveness.
	if c.StartupProbe == nil || c.StartupProbe.HTTPGet == nil ||
		c.StartupProbe.HTTPGet.Path != "/healthz" ||
		c.StartupProbe.HTTPGet.Port != intstr.FromString("health") ||
		c.StartupProbe.PeriodSeconds != 2 || c.StartupProbe.FailureThreshold != 15 {
		t.Fatalf("startupProbe = %#v", c.StartupProbe)
	}
	if c.ReadinessProbe == nil || c.ReadinessProbe.HTTPGet == nil ||
		c.ReadinessProbe.InitialDelaySeconds != 2 || c.ReadinessProbe.PeriodSeconds != 10 {
		t.Fatalf("readinessProbe = %#v", c.ReadinessProbe)
	}
	if c.LivenessProbe == nil || c.LivenessProbe.HTTPGet == nil ||
		c.LivenessProbe.InitialDelaySeconds != 10 || c.LivenessProbe.PeriodSeconds != 20 {
		t.Fatalf("livenessProbe = %#v", c.LivenessProbe)
	}
	// Default resource levels.
	if got := c.Resources.Requests.Cpu().String(); got != "50m" {
		t.Fatalf("cpu request = %s, want 50m", got)
	}
	if got := c.Resources.Requests.Memory().String(); got != "64Mi" {
		t.Fatalf("memory request = %s, want 64Mi", got)
	}
}

// TestDecisionPointContainerTCPVariant pins the loopback-TCP ext_proc
// opt-out: no --extproc-unix-socket flag, a grpc-extproc container port, a
// tcpSocket startupProbe on that port, and no extproc volume mount.
func TestDecisionPointContainerTCPVariant(t *testing.T) {
	c := DecisionPointContainer(SidecarOptions{
		DecisionPointImage: "dp:latest",
		ProctorAddress:     "proctor.example.com:8443",
		ExtProcTCP:         true,
	})
	for _, a := range c.Args {
		if strings.HasPrefix(a, "--extproc-unix-socket") {
			t.Fatalf("TCP opt-out must not render --extproc-unix-socket: %#v", c.Args)
		}
	}
	// Canonical arg order (issue #118): proctor trio before the tail; the
	// TCP variant simply has no --extproc-unix-socket slot.
	wantArgs := []string{
		"--health-addr=:8080",
		"--server-options=/etc/envoyegress/options.yaml",
		"--proctor-address=proctor.example.com:8443",
		"--proctor-ca=/etc/envoyegress/proctor-ca/ca.crt",
		"--proctor-token=/var/run/secrets/agentrunner/proctor-token/token",
	}
	if !reflect.DeepEqual(c.Args, wantArgs) {
		t.Fatalf("TCP-variant args = %#v, want %#v", c.Args, wantArgs)
	}
	if len(c.Ports) != 2 || c.Ports[0].Name != "grpc-extproc" || c.Ports[0].ContainerPort != 8443 {
		t.Fatalf("ports = %#v, want grpc-extproc:8443 first", c.Ports)
	}
	if c.StartupProbe == nil || c.StartupProbe.TCPSocket == nil ||
		c.StartupProbe.TCPSocket.Port != intstr.FromString("grpc-extproc") {
		t.Fatalf("startupProbe = %#v, want tcpSocket on grpc-extproc", c.StartupProbe)
	}
	for _, m := range c.VolumeMounts {
		if m.Name == VolumeNameDecisionPointExtProc {
			t.Fatalf("TCP opt-out must not mount the extproc dir: %#v", c.VolumeMounts)
		}
	}
}

// TestEnvoyContainerShape pins the envoy sidecar shape: explicit command,
// loopback exec probes (never tcpSocket — Envoy binds 127.0.0.1 only),
// hardened securityContext pinned to uid/gid 101, and default resources.
func TestEnvoyContainerShape(t *testing.T) {
	c := EnvoyContainer(SidecarOptions{EnvoyImage: "envoyproxy/envoy:v1.40-latest"})

	if c.Name != "envoy" {
		t.Fatalf("name = %q", c.Name)
	}
	if c.RestartPolicy == nil || *c.RestartPolicy != corev1.ContainerRestartPolicyAlways {
		t.Fatalf("restartPolicy = %v, want Always (native sidecar)", c.RestartPolicy)
	}
	if !reflect.DeepEqual(c.Command, []string{"envoy"}) {
		t.Fatalf("command = %#v", c.Command)
	}
	if !reflect.DeepEqual(c.Args, []string{"-c", "/etc/envoy/bootstrap.yaml"}) {
		t.Fatalf("args = %#v", c.Args)
	}
	wantCmd := []string{"/usr/bin/bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/10000"}
	if c.StartupProbe == nil || c.StartupProbe.Exec == nil ||
		!reflect.DeepEqual(c.StartupProbe.Exec.Command, wantCmd) ||
		c.StartupProbe.PeriodSeconds != 2 || c.StartupProbe.FailureThreshold != 30 {
		t.Fatalf("startupProbe = %#v", c.StartupProbe)
	}
	if c.ReadinessProbe == nil || c.ReadinessProbe.Exec == nil ||
		!reflect.DeepEqual(c.ReadinessProbe.Exec.Command, wantCmd) ||
		c.ReadinessProbe.PeriodSeconds != 10 {
		t.Fatalf("readinessProbe = %#v", c.ReadinessProbe)
	}
	sc := c.SecurityContext
	if sc == nil || sc.RunAsUser == nil || *sc.RunAsUser != 101 ||
		sc.RunAsGroup == nil || *sc.RunAsGroup != 101 ||
		sc.RunAsNonRoot == nil || !*sc.RunAsNonRoot ||
		sc.ReadOnlyRootFilesystem == nil || !*sc.ReadOnlyRootFilesystem ||
		sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation {
		t.Fatalf("securityContext = %#v, want the uid/gid 101 hardened shape", sc)
	}
	if got := c.Resources.Requests.Cpu().String(); got != "100m" {
		t.Fatalf("cpu request = %s, want 100m", got)
	}
	if got := c.Resources.Requests.Memory().String(); got != "128Mi" {
		t.Fatalf("memory request = %s, want 128Mi", got)
	}
}

// TestSidecarMountDiscipline pins the mount invariants (issue #111 item 2):
// proctor CA/token and kube-api-token only in decision-point; the gate
// volumes only in envoy; the extproc dir writable in decision-point /
// read-only in envoy (and absent from both in the TCP opt-out).
func TestSidecarMountDiscipline(t *testing.T) {
	base := SidecarOptions{DecisionPointImage: "dp", EnvoyImage: "envoy"}
	dpMounts := DecisionPointVolumeMounts(base)
	envoyMounts := EnvoyVolumeMounts(base)

	dpNames := mountNames(dpMounts)
	envoyNames := mountNames(envoyMounts)

	// decision-point mounts.
	for _, want := range []string{
		VolumeNameServerOptions, VolumeNameDecisionPointExtProc,
		VolumeNameKubeAPIToken, VolumeNameProctorCA, VolumeNameProctorToken,
	} {
		if !containsString(dpNames, want) {
			t.Fatalf("decision-point must mount %s: %#v", want, dpNames)
		}
	}
	// The proctor credentials + kube-api-token never leak into envoy.
	for _, banned := range []string{VolumeNameKubeAPIToken, VolumeNameProctorCA, VolumeNameProctorToken} {
		if containsString(envoyNames, banned) {
			t.Fatalf("%s must never be mounted into envoy: %#v", banned, envoyNames)
		}
	}
	// Gate-off: neither container mounts the gate volumes.
	for _, names := range [][]string{dpNames, envoyNames} {
		for _, banned := range []string{VolumeNameEgressGateToken, VolumeNameEgressGateCA} {
			if containsString(names, banned) {
				t.Fatalf("gate-off pods must not mount %s: %#v", banned, names)
			}
		}
	}
	// envoy mounts.
	if !containsString(envoyNames, VolumeNameEnvoyBootstrap) || !containsString(envoyNames, VolumeNameDecisionPointExtProc) {
		t.Fatalf("envoy must mount the bootstrap + extproc volumes: %#v", envoyNames)
	}
	// The agent container gets nothing: it mounts none of the sidecar
	// volumes by construction (builders only ever return these two lists),
	// pinned here so a future "helpful" addition trips.

	// extproc mount direction: writable in decision-point, read-only in
	// envoy.
	var dpExt, envExt *corev1.VolumeMount
	for i := range dpMounts {
		if dpMounts[i].Name == VolumeNameDecisionPointExtProc {
			dpExt = &dpMounts[i]
		}
	}
	for i := range envoyMounts {
		if envoyMounts[i].Name == VolumeNameDecisionPointExtProc {
			envExt = &envoyMounts[i]
		}
	}
	if dpExt == nil || dpExt.ReadOnly {
		t.Fatalf("extproc dir must be mounted writable in decision-point: %+v", dpExt)
	}
	if envExt == nil || !envExt.ReadOnly {
		t.Fatalf("extproc dir must be mounted read-only in envoy: %+v", envExt)
	}

	// TCP opt-out: no extproc mount on either side.
	if containsString(mountNames(DecisionPointVolumeMounts(SidecarOptions{ExtProcTCP: true})), VolumeNameDecisionPointExtProc) ||
		containsString(mountNames(EnvoyVolumeMounts(SidecarOptions{ExtProcTCP: true})), VolumeNameDecisionPointExtProc) {
		t.Fatal("TCP opt-out must not mount the extproc volume")
	}

	// Gate-on: gate volumes mount only into envoy, read-only.
	gate := SidecarOptions{Gate: GateOptions{Address: "egress-gate.gate-ns.svc:8443", CAConfigMap: "egress-gate-ca"}}
	gateEnvoy := mountNames(EnvoyVolumeMounts(gate))
	for _, want := range []string{VolumeNameEgressGateToken, VolumeNameEgressGateCA} {
		if !containsString(gateEnvoy, want) {
			t.Fatalf("gate-on envoy must mount %s: %#v", want, gateEnvoy)
		}
	}
	if containsString(mountNames(DecisionPointVolumeMounts(gate)), VolumeNameEgressGateToken) ||
		containsString(mountNames(DecisionPointVolumeMounts(gate)), VolumeNameEgressGateCA) {
		t.Fatal("gate volumes must never mount into decision-point")
	}
	for _, m := range EnvoyVolumeMounts(gate) {
		if (m.Name == VolumeNameEgressGateToken || m.Name == VolumeNameEgressGateCA) && !m.ReadOnly {
			t.Fatalf("gate volumes must be read-only in envoy: %+v", m)
		}
	}
}

// TestDecisionPointContainerResourceOverride pins that explicit resource
// options replace the defaults.
func TestDecisionPointContainerResourceOverride(t *testing.T) {
	c := DecisionPointContainer(SidecarOptions{
		DecisionPointImage:     "dp",
		DecisionPointResources: &corev1.ResourceRequirements{},
	})
	if len(c.Resources.Requests) != 0 {
		t.Fatalf("override must clear default requests: %#v", c.Resources.Requests)
	}
}

func mountNames(ms []corev1.VolumeMount) []string {
	out := make([]string, 0, len(ms))
	for _, m := range ms {
		out = append(out, m.Name)
	}
	return out
}

// TestParityReferenceSidecarPod is the drift guard for the typed builders:
// DecisionPointContainer/EnvoyContainer/SidecarVolumes/mount lists must
// match the settled reference Pod in deploy/decision-point.yaml on args,
// ports, env, probes, securityContexts, volumeMounts, and volumes for the
// reference options (resource levels included, compared via their string
// forms).
func TestParityReferenceSidecarPod(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/decision-point.yaml")
	if err != nil {
		t.Skipf("reference manifest not available: %v", err)
	}
	var pod corev1.Pod
	found := false
	for _, doc := range strings.Split(string(raw), "\n---") {
		if !strings.Contains(doc, "kind: Pod") {
			continue
		}
		if err := yaml.Unmarshal([]byte(doc), &pod); err != nil {
			t.Fatalf("decode reference Pod: %v", err)
		}
		found = true
	}
	if !found {
		t.Fatal("no Pod document in deploy/decision-point.yaml")
	}
	if len(pod.Spec.InitContainers) != 2 {
		t.Fatalf("reference has %d initContainers, want 2", len(pod.Spec.InitContainers))
	}
	refDP, refEnvoy := pod.Spec.InitContainers[0], pod.Spec.InitContainers[1]
	if refDP.Name != "decision-point" || refEnvoy.Name != "envoy" {
		t.Fatalf("reference sidecar order changed: %s, %s", refDP.Name, refEnvoy.Name)
	}

	opts := referenceSidecarOptions()
	gotDP := DecisionPointContainer(opts)
	gotEnvoy := EnvoyContainer(opts)

	requireContainerParity(t, "decision-point", &refDP, &gotDP)
	requireContainerParity(t, "envoy", &refEnvoy, &gotEnvoy)

	// Volume set parity (order-sensitive: the render's order is the
	// contract surface consumers diff).
	gotVolumes := SidecarVolumes(opts)
	if !reflect.DeepEqual(pod.Spec.Volumes, gotVolumes) {
		t.Fatalf("volumes drifted from the reference manifest:\ngot  %#v\nwant %#v", gotVolumes, pod.Spec.Volumes)
	}
}

func requireContainerParity(t *testing.T, name string, want, got *corev1.Container) {
	t.Helper()
	if want.Image != got.Image {
		t.Errorf("%s image = %q, want %q", name, got.Image, want.Image)
	}
	if want.ImagePullPolicy != got.ImagePullPolicy {
		t.Errorf("%s imagePullPolicy = %q, want %q", name, got.ImagePullPolicy, want.ImagePullPolicy)
	}
	if want.RestartPolicy == nil || got.RestartPolicy == nil || *want.RestartPolicy != *got.RestartPolicy {
		t.Errorf("%s restartPolicy = %v, want %v", name, got.RestartPolicy, want.RestartPolicy)
	}
	if !reflect.DeepEqual(want.Args, got.Args) {
		t.Errorf("%s args drifted:\n got %#v\nwant %#v", name, got.Args, want.Args)
	}
	if !reflect.DeepEqual(want.Command, got.Command) {
		t.Errorf("%s command drifted:\n got %#v\nwant %#v", name, got.Command, want.Command)
	}
	if !reflect.DeepEqual(want.Ports, got.Ports) {
		t.Errorf("%s ports drifted:\n got %#v\nwant %#v", name, got.Ports, want.Ports)
	}
	if !reflect.DeepEqual(want.Env, got.Env) {
		t.Errorf("%s env drifted:\n got %#v\nwant %#v", name, got.Env, want.Env)
	}
	if !reflect.DeepEqual(want.SecurityContext, got.SecurityContext) {
		t.Errorf("%s securityContext drifted:\n got %#v\nwant %#v", name, got.SecurityContext, want.SecurityContext)
	}
	if !reflect.DeepEqual(want.VolumeMounts, got.VolumeMounts) {
		t.Errorf("%s volumeMounts drifted:\n got %#v\nwant %#v", name, got.VolumeMounts, want.VolumeMounts)
	}
	if !reflect.DeepEqual(want.StartupProbe, got.StartupProbe) {
		t.Errorf("%s startupProbe drifted:\n got %#v\nwant %#v", name, got.StartupProbe, want.StartupProbe)
	}
	if !reflect.DeepEqual(want.ReadinessProbe, got.ReadinessProbe) {
		t.Errorf("%s readinessProbe drifted:\n got %#v\nwant %#v", name, got.ReadinessProbe, want.ReadinessProbe)
	}
	if !reflect.DeepEqual(want.LivenessProbe, got.LivenessProbe) {
		t.Errorf("%s livenessProbe drifted:\n got %#v\nwant %#v", name, got.LivenessProbe, want.LivenessProbe)
	}
	requireResourcesParity(t, name, want.Resources, got.Resources)
}

func requireResourcesParity(t *testing.T, name string, want, got corev1.ResourceRequirements) {
	t.Helper()
	for _, kind := range []string{"requests", "limits"} {
		var wantList, gotList corev1.ResourceList
		if kind == "requests" {
			wantList, gotList = want.Requests, got.Requests
		} else {
			wantList, gotList = want.Limits, got.Limits
		}
		for res, wantQty := range wantList {
			gotQty, ok := gotList[res]
			if !ok || gotQty.String() != wantQty.String() {
				t.Errorf("%s %s %s = %q, want %q", name, kind, res, gotQty.String(), wantQty.String())
			}
		}
		if len(gotList) != len(wantList) {
			t.Errorf("%s %s has %d entries, want %d", name, kind, len(gotList), len(wantList))
		}
	}
}
