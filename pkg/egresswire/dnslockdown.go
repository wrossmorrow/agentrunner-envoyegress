package egresswire

import (
	"strings"

	corev1 "k8s.io/api/core/v1"
)

// EgressGateDNSLockdown returns the EGR-03 pod-level DNS lockdown rendered
// into runner pods when egress gating is enabled: dnsPolicy "None" plus a
// dnsConfig that pins the resolver to the operator-supplied cluster DNS
// servers, confines the pod's search domains to cluster-internal suffixes
// (namespace-scoped), and pins ndots to the kubelet default (5).
//
// Rationale: with dnsPolicy "None" kubelet does NOT fall back to the node's
// resolver — a dnsConfig without nameservers leaves the pod with no resolver
// at all — so nameservers must list the cluster resolver IPs (the
// kube-dns/CoreDNS Service ClusterIP and/or the GKE NodeLocal DNSCache
// link-local address 169.254.20.10): exactly the targets the scoped
// port-53 NetworkPolicy rule polices (ScopedDNSRule), so the pod cannot
// gain a DNS path the policy does not already police.
//
// namespace is the runner pod namespace ("default" when empty/blank);
// nameservers are cluster DNS IPs (the caller validates non-empty IP
// literals — dnsConfig.nameservers requires resolver IPs, never hostnames).
// Semantics are identical to github-agent-runner's EgressGateDNSLockdown
// helper (search-domain and ndots parity).
func EgressGateDNSLockdown(namespace string, nameservers []string) (string, corev1.PodDNSConfig) {
	if strings.TrimSpace(namespace) == "" {
		namespace = "default"
	}
	servers := make([]string, 0, len(nameservers))
	servers = append(servers, nameservers...)
	return string(corev1.DNSNone), corev1.PodDNSConfig{
		Nameservers: servers,
		Searches: []string{
			namespace + ".svc.cluster.local",
			"svc.cluster.local",
			"cluster.local",
		},
		Options: []corev1.PodDNSConfigOption{
			{Name: "ndots", Value: ptrTo("5")},
		},
	}
}

// ProxyEnv returns the runner/agent container proxy env block: the four
// HTTP(S)_PROXY vars in both casings plus NO_PROXY/no_proxy, pointing
// in-pod clients at the Envoy loopback listener. Toolchains vary on which
// casing they honor, so both are always set. proxyAddr is typically
// http://127.0.0.1:10000 (DefaultEgressProxyPort); noProxy is the
// cluster-specific bypass list.
func ProxyEnv(proxyAddr, noProxy string) []corev1.EnvVar {
	return []corev1.EnvVar{
		{Name: "HTTP_PROXY", Value: proxyAddr},
		{Name: "HTTPS_PROXY", Value: proxyAddr},
		{Name: "NO_PROXY", Value: noProxy},
		{Name: "http_proxy", Value: proxyAddr},
		{Name: "https_proxy", Value: proxyAddr},
		{Name: "no_proxy", Value: noProxy},
	}
}
