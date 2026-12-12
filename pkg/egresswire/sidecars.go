package egresswire

import (
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// SidecarOptions parameterizes the typed Kubernetes builders in this package
// (DecisionPointContainer, EnvoyContainer, SidecarVolumes,
// DecisionPointVolumeMounts, EnvoyVolumeMounts): the settled native-sidecar
// pod shape both consumer repos render around the egress sidecar pair.
//
// The zero value selects the settled defaults (IfNotPresent pull policy,
// UDS ext_proc transport, the deploy/decision-point.yaml reference resource
// levels, the "proctor-ca" CA ConfigMap name). Image fields and the
// ConfigMap names are consumer-supplied; empty values render empty strings
// (the builders do not guess image tags or ConfigMap names).
type SidecarOptions struct {
	// DecisionPointImage is the decision-point sidecar image (required).
	DecisionPointImage string
	// EnvoyImage is the Envoy sidecar image (required; the settled default
	// line is envoyproxy/envoy:v1.40-latest, pinned by
	// deploy/smoke-test/gke-smoke-test.yaml).
	EnvoyImage string
	// ImagePullPolicy applies to both sidecars (default IfNotPresent).
	ImagePullPolicy corev1.PullPolicy

	// AllowHosts renders the repeated --allow=<host> flags (static
	// allowlist-mode hosts; dynamic mode renders none).
	AllowHosts []string
	// ProctorAddress is the central proctor host:port rendered into
	// --proctor-address (required for the mandatory-authenticated dial).
	// WARNING: an empty value renders "--proctor-address=", which
	// cmd/decision-point interprets as "escalation hold disabled" — the
	// pod then fail-closes with plain 403 denials and no escalation,
	// signaled only by a startup Warn log. Consumers must supply a
	// non-empty address for escalation-capable pods; this builder
	// deliberately does not guess or validate it.
	ProctorAddress string

	// ExtProcTCP opts into the explicit loopback-TCP ext_proc variant
	// (github-agent-runner's extProcUnixSocket: false opt-out): the
	// decision-point serves ext_proc on ExtProcLoopbackPort instead of the
	// pod-private UDS, the grpc-extproc container port is declared, the
	// decision-point startupProbe becomes a tcpSocket probe on that port,
	// and neither sidecar mounts the decision-point-extproc volume (no
	// socket exists). The default (false) is the settled UDS transport.
	// TCP-mode pods must render DecisionPointServerOptionsForTCP(
	// ExtProcLoopbackPort) — not DecisionPointServerOptions() — into the
	// server-options ConfigMap: the SDK TCP path binds extproc_port, which
	// the UDS payload deliberately omits (issue #118).
	ExtProcTCP bool

	// DecisionPointResources/EnvoyResources override the resource
	// requests/limits (nil = the deploy/decision-point.yaml reference
	// levels: decision-point 50m/64Mi requests, envoy 100m/128Mi requests).
	DecisionPointResources *corev1.ResourceRequirements
	EnvoyResources         *corev1.ResourceRequirements

	// BootstrapConfigMapName is the per-pod Envoy bootstrap ConfigMap
	// mounted (with the envoy.yaml -> bootstrap.yaml key remap) into the
	// envoy sidecar and projected as the gate SDS document when gating.
	BootstrapConfigMapName string
	// ServerOptionsConfigMapName is the decision-point server-options
	// ConfigMap (DecisionPointServerOptions payload) mounted into the
	// decision-point sidecar.
	ServerOptionsConfigMapName string
	// ProctorCAConfigMapName is the ConfigMap holding the pinned proctor
	// CA bundle (key ca.crt), distributed per caller namespace
	// (default "proctor-ca").
	ProctorCAConfigMapName string
	// Gate configures the EGR-01 egress-gate wiring; when Gate.Enabled(),
	// the gate-only volumes are added to the volume set and mounted into
	// the envoy sidecar only.
	Gate GateOptions
}

// withDefaults returns a copy of opts with defaulted values applied.
func (o SidecarOptions) withDefaults() SidecarOptions {
	if strings.TrimSpace(string(o.ImagePullPolicy)) == "" {
		o.ImagePullPolicy = corev1.PullIfNotPresent
	}
	if strings.TrimSpace(o.ProctorCAConfigMapName) == "" {
		o.ProctorCAConfigMapName = DefaultProctorCAConfigMapName
	}
	return o
}

// DecisionPointContainer renders the decision-point ext_proc native sidecar
// (an initContainer with restartPolicy: Always, first in the sidecar pair).
//
// In the default UDS mode there is no TCP listener at all: the binary binds
// the pod-private Unix socket BEFORE /healthz (the #78 contract), so the
// startupProbe is an httpGet /healthz check — a green health check is a
// valid envoy cold-start gate. Only the explicit ExtProcTCP opt-out restores
// the legacy shape: there the binary binds /healthz before the gRPC
// listener, so the startupProbe targets the ext_proc port instead (the
// decision-point binds the pod IP there, so tcpSocket is valid).
//
// Caller identity (EGRESS_NAMESPACE / EGRESS_SERVICE_ACCOUNT /
// EGRESS_INSTANCE_ID) comes from the downward API: empty identity denies
// every non-static host, so the render must populate them.
func DecisionPointContainer(opts SidecarOptions) corev1.Container {
	opts = opts.withDefaults()

	args := make([]string, 0, len(opts.AllowHosts)+7)
	for _, h := range opts.AllowHosts {
		args = append(args, "--allow="+h)
	}
	args = append(args,
		fmt.Sprintf("--health-addr=:%d", DecisionPointHealthPort),
		"--server-options="+DecisionPointServerOptionsMountPath+"/options.yaml",
	)
	args = append(args,
		"--proctor-address="+opts.ProctorAddress,
		// Mandatorily authenticated decision-point -> proctor dial: the CA
		// pin and the audience-scoped projected token are REQUIRED (the
		// plaintext fallback was removed; startup fails without the pair).
		"--proctor-ca="+DecisionPointProctorCAMountPath+"/ca.crt",
		"--proctor-token="+DecisionPointProctorTokenDir+"/token",
	)
	if !opts.ExtProcTCP {
		// The UDS flag flips the binary to the socket transport; the socket
		// stays at the binary's 0666 default so envoy (uid 101) reaches it
		// without a pod fsGroup. Rendered LAST on purpose: flag parsing is
		// order-insensitive, but manifests render verbatim and consumer
		// goldens pin the proctor-address/ca/token trio before it (issue
		// #118) — do not reorder without a coordinated consumer update.
		args = append(args, "--extproc-unix-socket="+DecisionPointExtProcUDSPath)
	}

	ports := []corev1.ContainerPort{}
	if opts.ExtProcTCP {
		ports = append(ports, corev1.ContainerPort{
			Name:          "grpc-extproc",
			ContainerPort: int32(ExtProcLoopbackPort),
			Protocol:      corev1.ProtocolTCP,
		})
	}
	ports = append(ports, corev1.ContainerPort{
		Name:          "health",
		ContainerPort: int32(DecisionPointHealthPort),
		Protocol:      corev1.ProtocolTCP,
	})

	// Cold-start ordering gate for the native-sidecar pair: kubelet waits
	// on this startupProbe before starting envoy (readiness probes do not
	// gate sidecar ordering).
	startupProbe := corev1.Probe{
		ProbeHandler:     corev1.ProbeHandler{},
		PeriodSeconds:    2,
		FailureThreshold: 15,
	}
	if opts.ExtProcTCP {
		// TCP opt-out: the gRPC listener binds after /healthz there, so the
		// probe must target the ext_proc port.
		startupProbe.ProbeHandler.TCPSocket = &corev1.TCPSocketAction{
			Port: intstr.FromString("grpc-extproc"),
		}
	} else {
		startupProbe.ProbeHandler.HTTPGet = &corev1.HTTPGetAction{
			Path: "/healthz",
			Port: intstr.FromString("health"),
		}
	}
	healthProbe := corev1.Probe{
		ProbeHandler: corev1.ProbeHandler{
			HTTPGet: &corev1.HTTPGetAction{
				Path: "/healthz",
				Port: intstr.FromString("health"),
			},
		},
	}
	readinessProbe := healthProbe
	readinessProbe.InitialDelaySeconds = 2
	readinessProbe.PeriodSeconds = 10
	livenessProbe := healthProbe
	livenessProbe.InitialDelaySeconds = 10
	livenessProbe.PeriodSeconds = 20

	resources := defaultDecisionPointResources()
	if opts.DecisionPointResources != nil {
		resources = *opts.DecisionPointResources
	}

	return corev1.Container{
		Name:            "decision-point",
		Image:           opts.DecisionPointImage,
		ImagePullPolicy: opts.ImagePullPolicy,
		// Native sidecar: kubelet keeps this container running and orders
		// envoy's start after its startupProbe.
		RestartPolicy: func() *corev1.ContainerRestartPolicy {
			p := corev1.ContainerRestartPolicyAlways
			return &p
		}(),
		Args:            args,
		Ports:           ports,
		Resources:       resources,
		SecurityContext: decisionPointSecurityContext(),
		Env: []corev1.EnvVar{
			{
				Name: "EGRESS_NAMESPACE",
				ValueFrom: &corev1.EnvVarSource{
					FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.namespace"},
				},
			},
			{
				Name: "EGRESS_SERVICE_ACCOUNT",
				ValueFrom: &corev1.EnvVarSource{
					FieldRef: &corev1.ObjectFieldSelector{FieldPath: "spec.serviceAccountName"},
				},
			},
			{
				Name: "EGRESS_INSTANCE_ID",
				ValueFrom: &corev1.EnvVarSource{
					FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.name"},
				},
			},
		},
		StartupProbe:   &startupProbe,
		ReadinessProbe: &readinessProbe,
		LivenessProbe:  &livenessProbe,
		VolumeMounts:   DecisionPointVolumeMounts(opts),
	}
}

// EnvoyContainer renders the Envoy forward-proxy native sidecar (init
// Container with restartPolicy: Always, second in the sidecar pair, after
// decision-point). Envoy binds loopback only (127.0.0.1:10000), so its
// startup/readiness checks must be exec probes dialing the loopback
// listener — a tcpSocket probe dials the pod IP and fails on GKE. Envoy is
// pinned to the image's own non-root uid/gid (GKE Autopilot rejects root
// containers).
func EnvoyContainer(opts SidecarOptions) corev1.Container {
	opts = opts.withDefaults()

	execCmd := []string{
		"/usr/bin/bash",
		"-c",
		fmt.Sprintf("exec 3<>/dev/tcp/127.0.0.1/%d", DefaultEgressProxyPort),
	}
	execProbe := corev1.ProbeHandler{
		Exec: &corev1.ExecAction{Command: execCmd},
	}
	startupProbe := corev1.Probe{
		ProbeHandler:     execProbe,
		PeriodSeconds:    2,
		FailureThreshold: 30,
	}
	readinessProbe := corev1.Probe{
		ProbeHandler:  execProbe,
		PeriodSeconds: 10,
	}

	resources := defaultEnvoyResources()
	if opts.EnvoyResources != nil {
		resources = *opts.EnvoyResources
	}

	return corev1.Container{
		Name:            "envoy",
		Image:           opts.EnvoyImage,
		ImagePullPolicy: opts.ImagePullPolicy,
		RestartPolicy: func() *corev1.ContainerRestartPolicy {
			p := corev1.ContainerRestartPolicyAlways
			return &p
		}(),
		// Explicit command: do not rely on the image's default entrypoint.
		Command:   []string{"envoy"},
		Args:      []string{"-c", "/etc/envoy/bootstrap.yaml"},
		Resources: resources,
		SecurityContext: &corev1.SecurityContext{
			RunAsUser:                ptrTo(int64(EnvoySidecarUID)),
			RunAsGroup:               ptrTo(int64(EnvoySidecarUID)),
			RunAsNonRoot:             ptrTo(true),
			AllowPrivilegeEscalation: ptrTo(false),
			ReadOnlyRootFilesystem:   ptrTo(true),
			Capabilities: &corev1.Capabilities{
				Drop: []corev1.Capability{"ALL"},
			},
		},
		StartupProbe:   &startupProbe,
		ReadinessProbe: &readinessProbe,
		VolumeMounts:   EnvoyVolumeMounts(opts),
	}
}

// DecisionPointVolumeMounts returns the decision-point sidecar's mounts: the
// server-options ConfigMap (read-only), the pod-private ext_proc socket
// directory (WRITABLE — the sidecar creates the socket there; omitted in
// the TCP opt-out, where no socket exists), and the projected
// kube-api-token + proctor CA/token credentials, which are mounted ONLY in
// decision-point (mount-discipline invariants, issue #111): kube-api-token
// and the proctor pair never appear in the envoy or agent/runner mounts, and
// the gate volumes never appear here.
func DecisionPointVolumeMounts(opts SidecarOptions) []corev1.VolumeMount {
	opts = opts.withDefaults()
	mounts := []corev1.VolumeMount{
		{
			Name:      VolumeNameServerOptions,
			MountPath: DecisionPointServerOptionsMountPath,
			ReadOnly:  true,
		},
	}
	if !opts.ExtProcTCP {
		// Writable mount: the decision-point creates the socket in this
		// directory (readOnlyRootFilesystem: true would otherwise block it).
		mounts = append(mounts, corev1.VolumeMount{
			Name:      VolumeNameDecisionPointExtProc,
			MountPath: DecisionPointExtProcUDSDir,
		})
	}
	mounts = append(mounts,
		corev1.VolumeMount{
			// The projected API credentials are mounted ONLY in
			// decision-point (the sole container that talks to the
			// Kubernetes API).
			Name:      VolumeNameKubeAPIToken,
			MountPath: DecisionPointKubeAPITokenMountPath,
			ReadOnly:  true,
		},
		corev1.VolumeMount{
			// Proctor dial credentials, mounted ONLY in decision-point
			// (token separation: envoy/agent/runner never see the CA pin or
			// the audience-scoped proctor token). The CA mount nests inside
			// the read-only server-options mount — the same shape
			// deploy/decision-point.yaml ships.
			Name:      VolumeNameProctorCA,
			MountPath: DecisionPointProctorCAMountPath,
			ReadOnly:  true,
		},
		corev1.VolumeMount{
			Name:      VolumeNameProctorToken,
			MountPath: DecisionPointProctorTokenDir,
			ReadOnly:  true,
		},
	)
	return mounts
}

// EnvoyVolumeMounts returns the envoy sidecar's mounts: its bootstrap
// ConfigMap, plus — in the default UDS mode — the decision-point's ext_proc
// socket directory mounted READ-ONLY (mount-discipline invariant: connecting
// to a UDS needs write permission on the socket file, not the directory),
// plus — when egress-gate tunneling (EGR-01) is enabled — the projected
// ServiceAccount token + SDS document directory and the gate CA ConfigMap,
// both read-only and mounted ONLY into envoy (never into decision-point or
// the agent container).
func EnvoyVolumeMounts(opts SidecarOptions) []corev1.VolumeMount {
	mounts := []corev1.VolumeMount{
		{
			Name:      VolumeNameEnvoyBootstrap,
			MountPath: EnvoyConfigMountPath,
			ReadOnly:  true,
		},
	}
	if !opts.withDefaults().ExtProcTCP {
		mounts = append(mounts, corev1.VolumeMount{
			Name:      VolumeNameDecisionPointExtProc,
			MountPath: DecisionPointExtProcUDSDir,
			ReadOnly:  true,
		})
	}
	if opts.Gate.Enabled() {
		mounts = append(mounts,
			corev1.VolumeMount{
				Name:      VolumeNameEgressGateToken,
				MountPath: EgressGateTokenDir,
				ReadOnly:  true,
			},
			corev1.VolumeMount{
				Name:      VolumeNameEgressGateCA,
				MountPath: EgressGateCADir,
				ReadOnly:  true,
			},
		)
	}
	return mounts
}

// decisionPointSecurityContext pins the distroless nonroot uid/gid
// numerically: the kubelet rejects runAsNonRoot: true without runAsUser when
// the image's USER is a non-numeric string.
func decisionPointSecurityContext() *corev1.SecurityContext {
	return &corev1.SecurityContext{
		RunAsUser:                ptrTo(int64(DecisionPointSidecarUID)),
		RunAsGroup:               ptrTo(int64(DecisionPointSidecarUID)),
		RunAsNonRoot:             ptrTo(true),
		AllowPrivilegeEscalation: ptrTo(false),
		ReadOnlyRootFilesystem:   ptrTo(true),
		Capabilities: &corev1.Capabilities{
			Drop: []corev1.Capability{"ALL"},
		},
	}
}

// defaultDecisionPointResources / defaultEnvoyResources are the currently
// shipped resource levels (the deploy/decision-point.yaml reference Pod):
// decision-point 50m/64Mi requests, envoy 100m/128Mi requests. Fresh values
// per call (the returned struct holds maps).
func defaultDecisionPointResources() corev1.ResourceRequirements {
	return corev1.ResourceRequirements{
		Requests: corev1.ResourceList{
			corev1.ResourceCPU:    resource.MustParse("50m"),
			corev1.ResourceMemory: resource.MustParse("64Mi"),
		},
		Limits: corev1.ResourceList{
			corev1.ResourceCPU:    resource.MustParse("500m"),
			corev1.ResourceMemory: resource.MustParse("128Mi"),
		},
	}
}

func defaultEnvoyResources() corev1.ResourceRequirements {
	return corev1.ResourceRequirements{
		Requests: corev1.ResourceList{
			corev1.ResourceCPU:    resource.MustParse("100m"),
			corev1.ResourceMemory: resource.MustParse("128Mi"),
		},
		Limits: corev1.ResourceList{
			corev1.ResourceCPU:    resource.MustParse("1"),
			corev1.ResourceMemory: resource.MustParse("512Mi"),
		},
	}
}

func ptrTo[T any](v T) *T { return &v }
