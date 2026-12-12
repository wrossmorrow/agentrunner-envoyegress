// Package egresswire renders the Envoy bootstrap and decision-point
// configuration that consumer repos (wrossmorrow/github-agent-runner,
// wrossmorrow/interactive-coding-kubernetes) must embed in the runner pods
// they provision. It is the single source of truth for those payloads
// (issue #110): the dynamic-mode bootstrap and decision-point server
// options are byte-identical to the canonical deploy/envoy/proctor-
// bootstrap.yaml and deploy/decision-point.yaml payloads (drift-guarded by
// the parity tests in this package), and the render-time mutations
// consumers used to hand-mutate vendored copies — stdout access-log
// injection, the loopback-TCP ext_proc opt-out swap, and the EGR-01
// egress-gate wiring — plus the static allowlist-mode bootstrap live here
// once, instead of being re-implemented per consumer.
//
// The package renders the egress sidecar configuration AND the typed
// k8s.io/api Kubernetes object builders (issue #110 part 1b, #111): the
// decision-point + envoy native-sidecar container specs, the shared volume
// set and mount discipline, the EGR-03 DNS lockdown, the runner proxy env,
// and the egress NetworkPolicy rule builders consumers compose pod
// selectors, ingress rules, and policyTypes around. Shared contract
// constants (socket paths, mount paths, ports, audience defaults, volume
// names) are defined here so consumers and the builders agree on the same
// values.
package egresswire

// Topology and contract constants shared by consumers of this package.
const (
	// DefaultEgressProxyPort is the loopback listener port the rendered
	// bootstraps bind (HTTP_PROXY/HTTPS_PROXY target
	// http://127.0.0.1:<port>). The dynamic-mode template hard-codes it;
	// StaticOptions.ListenerPort can override it for the static renderer.
	DefaultEgressProxyPort = 10000

	// ExtProcLoopbackPort is the settled ext_proc port used by the
	// explicit loopback-TCP opt-out (ExtProcLoopbackTCP): the
	// decision-point gRPC listener, the port the rendered ext_proc cluster
	// targets after the endpoint swap, and the port a native-sidecar
	// startupProbe would gate envoy on in that topology. Unrelated to the
	// proctor escalation address (its own :8443) — do not conflate the two.
	ExtProcLoopbackPort = 8443

	// DecisionPointExtProcUDSPath is the pod-private Unix domain socket the
	// decision-point binds (and the dynamic-mode bootstrap's ext_proc
	// cluster dials via its pipe: endpoint) in the default UDS topology.
	DecisionPointExtProcUDSPath = "/var/run/decision-point/extproc.sock"
	// DecisionPointExtProcUDSDir is the shared emptyDir mount path for the
	// ext_proc socket: decision-point mounts it writable, envoy mounts it
	// read-only; no other container mounts it.
	DecisionPointExtProcUDSDir = "/var/run/decision-point"

	// DecisionPointHealthPort is the decision-point /healthz port
	// (internal/healthz); native-sidecar startupProbe/readinessProbe and
	// envoy's exec probe target it.
	DecisionPointHealthPort = 8080
	// DecisionPointMetricsPort is the decision-point Prometheus metrics
	// listener port (metrics_http_port in the server-options payload;
	// loopback-bound only).
	DecisionPointMetricsPort = 9090

	// DefaultProctorTokenAudience is the projected ServiceAccount token
	// audience the decision-point presents for proctor TokenReview auth
	// (matches the proctor's --auth-audience default; --proctor-token).
	DefaultProctorTokenAudience = "agentrunner-egress-proctor"
	// DecisionPointProctorCAMountPath is where the proctor-ca ConfigMap
	// (key ca.crt) is mounted in the decision-point container for the
	// authenticated decision-point -> proctor dial.
	DecisionPointProctorCAMountPath = "/etc/envoyegress/proctor-ca"
	// DecisionPointProctorTokenDir is where the projected proctor
	// serviceAccountToken volume (audience
	// DefaultProctorTokenAudience, path "token") is mounted in the
	// decision-point container.
	DecisionPointProctorTokenDir = "/var/run/secrets/agentrunner/proctor-token"

	// EnvoySidecarUID/GID is the envoy image's own non-root user
	// (envoyproxy/envoy: uid/gid 101); GKE Autopilot rejects root
	// containers, so consumer pods pin the envoy sidecar to it numerically.
	EnvoySidecarUID = 101
	// DecisionPointSidecarUID is the decision-point image's non-root user
	// (distroless nonroot, uid/gid 65532), pinned numerically for
	// runAsNonRoot compliance.
	DecisionPointSidecarUID = 65532

	// DecisionPointServerOptionsMountPath is where the server-options
	// ConfigMap (options.yaml) is mounted in the decision-point container;
	// --server-options points at <path>/options.yaml and the proctor CA
	// mount nests inside it.
	DecisionPointServerOptionsMountPath = "/etc/envoyegress"
	// DecisionPointKubeAPITokenMountPath is where the projected
	// kube-api-token trio (token + ca.crt + namespace, the full client-go
	// InClusterConfig set) is mounted in the decision-point container.
	DecisionPointKubeAPITokenMountPath = "/var/run/secrets/kubernetes.io/serviceaccount"
	// EnvoyConfigMountPath is where the envoy-bootstrap ConfigMap
	// (envoy.yaml remapped to bootstrap.yaml) is mounted in the envoy
	// container.
	EnvoyConfigMountPath = "/etc/envoy"

	// DefaultProctorCAConfigName is the default per-namespace ConfigMap
	// name holding the pinned proctor CA bundle (key ca.crt), distributed
	// by deploy/install-proctor.sh / deploy/cert-manager.yaml.
	DefaultProctorCAConfigMapName = "proctor-ca"

	// Volume names shared by the SidecarVolumes builder and the mount
	// builders (invariants: the extproc dir is writable in decision-point /
	// read-only in envoy and never in the agent container; proctor CA/token
	// and kube-api-token only in decision-point; the gate volumes only in
	// envoy).
	VolumeNameServerOptions        = "server-options"
	VolumeNameEnvoyBootstrap       = "envoy-bootstrap"
	VolumeNameDecisionPointExtProc = "decision-point-extproc"
	VolumeNameKubeAPIToken         = "kube-api-token"
	VolumeNameProctorCA            = "proctor-ca"
	VolumeNameProctorToken         = "proctor-token"
	VolumeNameEgressGateToken      = "egress-gate-token"
	VolumeNameEgressGateCA         = "egress-gate-ca"
)

// Egress-gate (EGR-01) contract constants: mount paths, SDS file names, and
// the Envoy object names the gate wiring injects into both bootstrap modes.
const (
	// DefaultEgressGateNamespace is the default namespace hosting the
	// gate Service (used for the UpstreamTlsContext SNI when the gate
	// address carries no embedded cluster-service namespace).
	DefaultEgressGateNamespace = "egress-gate"
	// DefaultEgressGateServiceName is the fallback gate Service name used
	// for the derived SNI and EgressGateRule podSelector when the gate
	// Address is unparseable (there is no host to derive a name from).
	// Normally the Service name derives from the Address host's first DNS
	// label (GateOptions.gateServiceName).
	DefaultEgressGateServiceName = "egress-gate"
	// DefaultEgressGateAudience is the default projected ServiceAccount
	// token audience for egress-gate TokenReview auth.
	DefaultEgressGateAudience = "agentrunner-egress-gate"

	// EgressGateTokenDir is where the projected ServiceAccount token and
	// the composed filesystem-SDS document live in the envoy container.
	EgressGateTokenDir = "/var/run/secrets/tokens"
	// EgressGateTokenFile is the projected SA token file name (its content
	// is the bearer JWT the credential_injector forwards).
	EgressGateTokenFile = "egress-gate-token"
	// EgressGateSDSFile is the filename (within the projected token
	// directory and the bootstrap ConfigMap) of the filesystem-SDS
	// DiscoveryResponse document GateSDSDocument renders.
	EgressGateSDSFile = "sds.yaml"
	// EgressGateCADir/EgressGateCAFile pin where the gate CA bundle
	// (from the configured CA ConfigMap) is mounted in the envoy
	// container; the egress_gate cluster's UpstreamTlsContext trusted_ca
	// points at EgressGateCADir/EgressGateCAFile.
	EgressGateCADir  = "/etc/egress-gate"
	EgressGateCAFile = "ca.crt"

	// EgressGateSecretName is the filesystem-SDS secret name the
	// DiscoveryResponse document declares and credential_injector
	// references.
	EgressGateSecretName = "egress-gate-token"
	// EgressGateClusterName is the outer egress-gate upstream cluster
	// (STRICT_DNS, TLS, HTTP/2).
	EgressGateClusterName = "egress_gate"
	// EgressGateHopListenerName is the internal credential-injecting HCM
	// listener the tunnels hop through.
	EgressGateHopListenerName = "egress_gate_hop"
	// EgressGateHopClusterName is the internal cluster carrying SNI-checked
	// tunnels from the tls-inspect hop into the gate hop listener.
	EgressGateHopClusterName = "egress_gate_hop_cluster"
)

// Internal Envoy object names shared by the rendered bootstraps.
const (
	// ListenerEgress is the outer loopback forward-proxy listener name.
	ListenerEgress = "egress"
	// ListenerSNIExtProc is the SNI re-check HCM internal listener of the
	// dynamic-mode bootstrap's tls_inspect/sni_ext_proc hop.
	ListenerSNIExtProc = "sni_ext_proc"
	// ListenerTLSInspect is the dynamic-mode TLS SNI inspection internal
	// listener (tcp_proxy hop into ListenerSNIExtProc).
	ListenerTLSInspect = "tls_inspect"
	// StaticTLSInspectListenerName is the shared name of the static-mode
	// EGR-11 internal listener and the envoy_internal_address cluster that
	// carries allowed CONNECT tunnels into it.
	StaticTLSInspectListenerName = "tls-inspect"

	// ClusterDecisionPoint is the decision-point ext_proc cluster name in
	// the dynamic-mode bootstrap.
	ClusterDecisionPoint = "decision-point"
	// ClusterDynamicForwardProxy is the shared upstream cluster name in
	// both modes (its dns_cache_config.name must match every filter-side
	// dns_cache_config).
	ClusterDynamicForwardProxy = "dynamic_forward_proxy_cluster"
	// EgressDNSCacheName is the shared dynamic_forward_proxy DNS cache name
	// (filter-side and cluster-side instances must be identical).
	EgressDNSCacheName = "egress-dns-cache"
)
