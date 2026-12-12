package egresswire

import (
	corev1 "k8s.io/api/core/v1"
)

// SidecarVolumes returns the pod volume set the decision-point + envoy
// sidecar pair needs, as typed corev1.Volumes:
//
//   - server-options: the decision-point server-options ConfigMap
//     (DecisionPointServerOptions payload);
//   - decision-point-extproc: the pod-private ext_proc UDS emptyDir
//     (omitted in the ExtProcTCP opt-out, where no socket exists);
//   - envoy-bootstrap: the per-pod Envoy bootstrap ConfigMap, with the
//     envoy.yaml -> bootstrap.yaml key remap the sidecar loads;
//   - kube-api-token: the projected client-go InClusterConfig trio
//     (token + ca.crt + namespace) — a serviceAccountToken source alone
//     yields only the token file and InClusterConfig() fails without the
//     rest;
//   - proctor-ca / proctor-token: the pinned proctor CA bundle and the
//     audience-scoped projected ServiceAccount token for the mandatory
//     authenticated decision-point -> proctor dial (token separation:
//     deliberately distinct from kube-api-token, so a leaked proctor token
//     cannot authenticate to the Kubernetes API and vice versa);
//   - egress-gate-token / egress-gate-ca (ONLY when Gate.Enabled()): the
//     projected gate SA token + filesystem-SDS document (from the bootstrap
//     ConfigMap) and the gate CA bundle — the credential-injecting hop's
//     Envoy-side inputs.
//
// Mount discipline is enforced by the mount builders, not here: the
// kube-api-token, proctor-ca, and proctor-token volumes are mounted ONLY
// in decision-point; the gate volumes are mounted ONLY in envoy; the
// extproc dir is writable in decision-point / read-only in envoy and never
// in the agent container. No NetworkPolicy rule backs either proctor
// volume: the TLS dial rides the namespace-scoped proctor rule and the
// projected audience token is issued by the kubelet — never widen an egress
// rule for these volumes.
func SidecarVolumes(opts SidecarOptions) []corev1.Volume {
	opts = opts.withDefaults()
	volumes := []corev1.Volume{
		{
			Name: VolumeNameServerOptions,
			VolumeSource: corev1.VolumeSource{
				ConfigMap: &corev1.ConfigMapVolumeSource{
					LocalObjectReference: corev1.LocalObjectReference{Name: opts.ServerOptionsConfigMapName},
				},
			},
		},
	}
	if !opts.ExtProcTCP {
		volumes = append(volumes, corev1.Volume{
			Name: VolumeNameDecisionPointExtProc,
			VolumeSource: corev1.VolumeSource{
				EmptyDir: &corev1.EmptyDirVolumeSource{},
			},
		})
	}
	volumes = append(volumes,
		corev1.Volume{
			Name: VolumeNameEnvoyBootstrap,
			VolumeSource: corev1.VolumeSource{
				ConfigMap: &corev1.ConfigMapVolumeSource{
					LocalObjectReference: corev1.LocalObjectReference{Name: opts.BootstrapConfigMapName},
					Items: []corev1.KeyToPath{
						{Key: "envoy.yaml", Path: "bootstrap.yaml"},
					},
				},
			},
		},
		corev1.Volume{
			Name: VolumeNameKubeAPIToken,
			VolumeSource: corev1.VolumeSource{
				Projected: &corev1.ProjectedVolumeSource{
					Sources: []corev1.VolumeProjection{
						{
							ServiceAccountToken: &corev1.ServiceAccountTokenProjection{
								ExpirationSeconds: ptrTo(int64(3600)),
								Path:              "token",
							},
						},
						{
							ConfigMap: &corev1.ConfigMapProjection{
								LocalObjectReference: corev1.LocalObjectReference{Name: "kube-root-ca.crt"},
								Items: []corev1.KeyToPath{
									{Key: "ca.crt", Path: "ca.crt"},
								},
							},
						},
						{
							DownwardAPI: &corev1.DownwardAPIProjection{
								Items: []corev1.DownwardAPIVolumeFile{
									{
										Path: "namespace",
										FieldRef: &corev1.ObjectFieldSelector{
											FieldPath: "metadata.namespace",
										},
									},
								},
							},
						},
					},
				},
			},
		},
		corev1.Volume{
			Name: VolumeNameProctorCA,
			VolumeSource: corev1.VolumeSource{
				ConfigMap: &corev1.ConfigMapVolumeSource{
					LocalObjectReference: corev1.LocalObjectReference{Name: opts.ProctorCAConfigMapName},
					Items: []corev1.KeyToPath{
						{Key: "ca.crt", Path: "ca.crt"},
					},
				},
			},
		},
		corev1.Volume{
			Name: VolumeNameProctorToken,
			VolumeSource: corev1.VolumeSource{
				Projected: &corev1.ProjectedVolumeSource{
					Sources: []corev1.VolumeProjection{
						{
							ServiceAccountToken: &corev1.ServiceAccountTokenProjection{
								Audience:          DefaultProctorTokenAudience,
								ExpirationSeconds: ptrTo(int64(3600)),
								Path:              "token",
							},
						},
					},
				},
			},
		},
	)
	if opts.Gate.Enabled() {
		volumes = append(volumes,
			corev1.Volume{
				Name: VolumeNameEgressGateToken,
				VolumeSource: corev1.VolumeSource{
					Projected: &corev1.ProjectedVolumeSource{
						Sources: []corev1.VolumeProjection{
							{
								ServiceAccountToken: &corev1.ServiceAccountTokenProjection{
									Audience:          opts.Gate.AudienceValue(),
									ExpirationSeconds: ptrTo(int64(3600)),
									Path:              EgressGateTokenFile,
								},
							},
							{
								// The filesystem-SDS document (GateSDSDocument
								// payload) rides the same bootstrap ConfigMap
								// under key EgressGateSDSFile; watched_directory
								// rotation reloads envoy on token rotation.
								ConfigMap: &corev1.ConfigMapProjection{
									LocalObjectReference: corev1.LocalObjectReference{Name: opts.BootstrapConfigMapName},
									Items: []corev1.KeyToPath{
										{Key: EgressGateSDSFile, Path: EgressGateSDSFile},
									},
								},
							},
						},
					},
				},
			},
			corev1.Volume{
				Name: VolumeNameEgressGateCA,
				VolumeSource: corev1.VolumeSource{
					ConfigMap: &corev1.ConfigMapVolumeSource{
						LocalObjectReference: corev1.LocalObjectReference{Name: opts.Gate.CAConfigMap},
						Items: []corev1.KeyToPath{
							{Key: EgressGateCAFile, Path: EgressGateCAFile},
						},
					},
				},
			},
		)
	}
	return volumes
}
