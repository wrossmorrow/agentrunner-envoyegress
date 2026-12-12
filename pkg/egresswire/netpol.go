package egresswire

import (
	"strings"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// Typed egress NetworkPolicy rule builders for runner pods (issue #111).
// Each returns a networkingv1.NetworkPolicyEgressRule; consumers compose
// pod selectors, ingress rules, policyTypes, and metadata themselves (the
// policies differ per consumer repo — gar and ick each render their own
// podSelector/ingress posture).

// InternetEgressOptions parameterizes InternetEgressRule.
type InternetEgressOptions struct {
	// StrictPrivateBlock opts out of the strict private block (EGR-05b,
	// default-on). Nil means default-on; set to a false *bool only to
	// reproduce a non-strict deployment.
	StrictPrivateBlock *bool
	// PrivateAllowCIDRs are the private ranges re-allowed by carving them
	// out of the strict deny list (gar's --egress-private-allow-cidrs
	// escape hatch). The metadata /32s are never carved out, so IMDS stays
	// blocked even under an over-broad allow.
	PrivateAllowCIDRs []string
	// ExtraPorts are additional TCP ports beyond the settled 80/443
	// (consumer endpoint ports; duplicates, non-positive ports, and ports
	// above 65535 are dropped — the apiserver rejects invalid ports, which
	// would fail the whole NetworkPolicy apply).
	ExtraPorts []int32
	// NoPort80 suppresses the implicit TCP 80 entry (and any 80 supplied
	// via ExtraPorts — the opt-out must not be re-widened through the
	// extras path), leaving 443 (plus other ExtraPorts) as the internet
	// allowlist. This is NOT cosmetic: TCP 80
	// to 0.0.0.0/0 is plain-HTTP egress to the entire internet, so dropping
	// it is a real egress-posture narrowing that consumers with a settled
	// 443-only posture opt into (or a widening to avoid when swapping render
	// sources). Default false keeps the settled 80/443 pair.
	NoPort80 bool
}

// InternetEgressRule renders the internet-facing egress rule: TCP 80/443
// (plus ExtraPorts) to 0.0.0.0/0 (IPv4-scoped, no ::/0 — matching Envoy's
// V4_ONLY resolver; IPv6 egress is denied by absence) with the cloud
// metadata blocklist (MetadataBlockCIDRs) always excepted, and — under the
// default-on strict private block (EGR-05b) — RFC1918 + 169.254.0.0/16 +
// 100.64.0.0/10 excepted too, minus the ranges carved out by
// PrivateAllowCIDRs (CarveAllowedCIDRs). Deny-by-absence: Egress-only
// NetworkPolicy semantics deny anything not allowed.
func InternetEgressRule(opts InternetEgressOptions) networkingv1.NetworkPolicyEgressRule {
	seen := map[int32]struct{}{443: {}}
	var ports []networkingv1.NetworkPolicyPort
	if opts.NoPort80 {
		// Suppress 80 even if it reappears in ExtraPorts: the opt-out is a
		// posture narrowing and must not be re-widened via the extras path.
		seen[80] = struct{}{}
	} else {
		seen[80] = struct{}{}
		ports = append(ports, tcpPort(80))
	}
	ports = append(ports, tcpPort(443))
	for _, p := range opts.ExtraPorts {
		if _, dup := seen[p]; dup || p <= 0 || p > 65535 {
			continue
		}
		seen[p] = struct{}{}
		ports = append(ports, tcpPort(p))
	}

	except := append([]string{}, metadataBlockCIDRs...)
	if opts.StrictPrivateBlock == nil || *opts.StrictPrivateBlock {
		strict := StrictPrivateBlockCIDRs()
		if len(opts.PrivateAllowCIDRs) > 0 {
			strict = CarveAllowedCIDRs(strict, opts.PrivateAllowCIDRs)
		}
		for _, c := range strict {
			dup := false
			for _, e := range except {
				if e == c {
					dup = true
					break
				}
			}
			if !dup {
				except = append(except, c)
			}
		}
	}

	return networkingv1.NetworkPolicyEgressRule{
		Ports: ports,
		To: []networkingv1.NetworkPolicyPeer{
			{
				IPBlock: &networkingv1.IPBlock{
					CIDR:   "0.0.0.0/0",
					Except: except,
				},
			},
		},
	}
}

// ScopedDNSOptions parameterizes ScopedDNSRuleWithOptions.
type ScopedDNSOptions struct {
	// ExtraCIDRs are additional resolver CIDRs beyond the scoped defaults
	// (empty/whitespace entries dropped).
	ExtraCIDRs []string
	// NoNodeLocalDNS drops both NodeLocal DNSCache peers — the node-local-dns
	// podSelector and the GKE NodeLocal DNSCache link-local /32
	// (NodeLocalDNSCacheCIDR) — leaving only kube-dns plus ExtraCIDRs.
	// Consumers without NodeLocal DNSCache would otherwise render peers that
	// match nothing; default false keeps both peers.
	NoNodeLocalDNS bool
}

// ScopedDNSRule renders the scoped DNS egress rule (EGR-02) with the
// default peer set (issue #111 shape) and the caller's extra CIDRs.
func ScopedDNSRule(extraCIDRs []string) networkingv1.NetworkPolicyEgressRule {
	return ScopedDNSRuleWithOptions(ScopedDNSOptions{ExtraCIDRs: extraCIDRs})
}

// ScopedDNSRuleWithOptions renders the scoped DNS egress rule (EGR-02):
// UDP/TCP 53 to cluster DNS only — kube-dns pods (kube-system namespace,
// k8s-app: kube-dns), NodeLocal DNSCache pods (kube-system, k8s-app:
// node-local-dns), the GKE NodeLocal DNSCache link-local address
// (169.254.20.10/32), plus any caller-supplied extra resolver CIDRs
// (empty/whitespace entries dropped) — so raw :53 sockets cannot use
// external attacker-controlled nameservers as an exfiltration/C2 channel
// that never touches Envoy. NoNodeLocalDNS drops both NodeLocal DNSCache
// peers; the default output is identical to ScopedDNSRule.
func ScopedDNSRuleWithOptions(opts ScopedDNSOptions) networkingv1.NetworkPolicyEgressRule {
	to := []networkingv1.NetworkPolicyPeer{
		kubeSystemPodPeer("kube-dns"),
	}
	if !opts.NoNodeLocalDNS {
		to = append(to,
			kubeSystemPodPeer("node-local-dns"),
			networkingv1.NetworkPolicyPeer{IPBlock: &networkingv1.IPBlock{CIDR: NodeLocalDNSCacheCIDR}},
		)
	}
	for _, c := range opts.ExtraCIDRs {
		if trimmed := strings.TrimSpace(c); trimmed != "" {
			to = append(to, networkingv1.NetworkPolicyPeer{
				IPBlock: &networkingv1.IPBlock{CIDR: trimmed},
			})
		}
	}
	udp := corev1.ProtocolUDP
	return networkingv1.NetworkPolicyEgressRule{
		Ports: []networkingv1.NetworkPolicyPort{
			{Protocol: &udp, Port: intstrPtr(53)},
			{Protocol: ptrTo(corev1.ProtocolTCP), Port: intstrPtr(53)},
		},
		To: to,
	}
}

// KubernetesAPIEgressRule renders the Kubernetes API server egress rule for
// the decision-point grant watch: TCP 443 to each caller-supplied CIDR
// (empty/whitespace entries dropped). When no CIDR is configured, the
// unroutable FailClosedKubernetesAPIPlaceholderCIDR (192.0.2.1/32, RFC 5737
// TEST-NET-1) is rendered instead: an unconfigured cluster denies grants
// (fail closed) instead of silently widening access.
func KubernetesAPIEgressRule(cidrs []string) networkingv1.NetworkPolicyEgressRule {
	var to []networkingv1.NetworkPolicyPeer
	for _, c := range cidrs {
		if trimmed := strings.TrimSpace(c); trimmed != "" {
			to = append(to, networkingv1.NetworkPolicyPeer{
				IPBlock: &networkingv1.IPBlock{CIDR: trimmed},
			})
		}
	}
	if len(to) == 0 {
		to = []networkingv1.NetworkPolicyPeer{
			{IPBlock: &networkingv1.IPBlock{CIDR: FailClosedKubernetesAPIPlaceholderCIDR}},
		}
	}
	return networkingv1.NetworkPolicyEgressRule{
		Ports: []networkingv1.NetworkPolicyPort{tcpPort(443)},
		To:    to,
	}
}

// ProctorEgressRule renders the escalation egress rule to the central
// proctor: TCP to the proctor address's port, scoped to the proctor's
// namespace (derived from the cluster-service DNS host, same parse rules as
// both consumers' current helpers) with a podSelector for the proctor pods
// (labels verified against deploy/proctor-deployment.yaml). The returned
// bool reports whether a rule was rendered: it is false for an unparseable
// port or a non-cluster-scoped address (no namespace to scope to), so the
// caller can skip the rule rather than ship a wildcard.
//
// The authenticated decision-point -> proctor TLS dial (--proctor-ca /
// --proctor-token) rides this same rule, and the projected audience token
// is issued by the kubelet (no Kubernetes API egress): never widen this
// rule (or any egress rule) for the proctor credentials.
func ProctorEgressRule(proctorAddress string) (networkingv1.NetworkPolicyEgressRule, bool) {
	port := ProctorEgressPort(proctorAddress)
	if port <= 0 {
		return networkingv1.NetworkPolicyEgressRule{}, false
	}
	ns := clusterServiceNamespace(ProctorEgressHost(proctorAddress))
	if ns == "" {
		return networkingv1.NetworkPolicyEgressRule{}, false
	}
	return networkingv1.NetworkPolicyEgressRule{
		Ports: []networkingv1.NetworkPolicyPort{tcpPort(int32(port))},
		To: []networkingv1.NetworkPolicyPeer{
			{
				NamespaceSelector: &metav1.LabelSelector{
					MatchLabels: map[string]string{
						"kubernetes.io/metadata.name": ns,
					},
				},
				PodSelector: &metav1.LabelSelector{
					MatchLabels: map[string]string{
						"app.kubernetes.io/name":      "agentrunner-envoyegress",
						"app.kubernetes.io/component": "proctor",
					},
				},
			},
		},
	}, true
}

// EgressGateRule renders the egress-gate (EGR-01) egress rule: TCP to the
// gate Service port, scoped to the gate namespace (GateOptions' namespace
// derivation: a namespace embedded in a cluster-scoped Address wins) with a
// podSelector for the gate pods: GatePodSelector when set, otherwise
// app.kubernetes.io/name: <Service name derived from the gate Address
// host's first DNS label> (so a gate deployed under a different name
// matches its own pods instead of silently matching none). The returned
// bool reports whether a rule was rendered (false when gating is off or
// the gate address/port is invalid — note ParseTarget requires
// CAConfigMap, so a CA-less "gate" renders no rule; it could not boot the
// bootstrap wiring either).
//
// When gating is on, consumers REPLACE the internet-wide InternetEgressRule
// with this rule (not merely join): every internet-facing dial rides the
// in-pod Envoy -> egress-gate tunnel, so no 0.0.0.0/0 remains anywhere in
// the pod policy and `curl --noproxy '*'` cannot escape on :443. Without
// this rule Envoy's TLS dial to the gate — a ClusterIP the strict private
// block excludes and a port outside the internet allowlist — would fail
// closed and cut off all egress.
func EgressGateRule(gate GateOptions) (networkingv1.NetworkPolicyEgressRule, bool) {
	if !gate.Enabled() {
		return networkingv1.NetworkPolicyEgressRule{}, false
	}
	_, port, err := gate.ParseTarget()
	if err != nil {
		return networkingv1.NetworkPolicyEgressRule{}, false
	}
	return networkingv1.NetworkPolicyEgressRule{
		Ports: []networkingv1.NetworkPolicyPort{tcpPort(int32(port))},
		To: []networkingv1.NetworkPolicyPeer{
			{
				NamespaceSelector: &metav1.LabelSelector{
					MatchLabels: map[string]string{
						"kubernetes.io/metadata.name": gate.selectorNamespace(),
					},
				},
				PodSelector: &metav1.LabelSelector{
					MatchLabels: gate.gatePodSelector(),
				},
			},
		},
	}, true
}

// kubeSystemPodPeer builds a kube-system-namespaced pod selector peer.
func kubeSystemPodPeer(app string) networkingv1.NetworkPolicyPeer {
	return networkingv1.NetworkPolicyPeer{
		NamespaceSelector: &metav1.LabelSelector{
			MatchLabels: map[string]string{
				"kubernetes.io/metadata.name": "kube-system",
			},
		},
		PodSelector: &metav1.LabelSelector{
			MatchLabels: map[string]string{
				"k8s-app": app,
			},
		},
	}
}

func tcpPort(p int32) networkingv1.NetworkPolicyPort {
	proto := corev1.ProtocolTCP
	return networkingv1.NetworkPolicyPort{Protocol: &proto, Port: intstrPtr(p)}
}

func intstrPtr(p int32) *intstr.IntOrString {
	v := intstr.FromInt32(p)
	return &v
}
