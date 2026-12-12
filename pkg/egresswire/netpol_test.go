package egresswire

import (
	"net"
	"reflect"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func portInt(t *testing.T, p *networkingv1.NetworkPolicyPort) int32 {
	t.Helper()
	if p.Port == nil {
		t.Fatalf("port entry has no port: %#v", p)
	}
	if p.Port.Type != intstr.Int || p.Port.IntVal <= 0 {
		t.Fatalf("port entry %v is not a positive integer", p.Port)
	}
	return p.Port.IntVal
}

// exceptCovers reports whether any except CIDR covers ip.
func exceptCovers(t *testing.T, except []string, ip string) bool {
	t.Helper()
	addr := net.ParseIP(ip)
	for _, c := range except {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			t.Fatalf("invalid except CIDR %q: %v", c, err)
		}
		if n.Contains(addr) {
			return true
		}
	}
	return false
}

// TestScopedDNSRuleShape pins the EGR-02 scoped DNS rule: UDP/TCP 53 to
// kube-dns and node-local-dns pods in kube-system, the NodeLocal DNSCache
// link-local /32, plus caller CIDRs (blank entries dropped).
func TestScopedDNSRuleShape(t *testing.T) {
	rule := ScopedDNSRule([]string{"10.96.0.0/16", "  ", ""})
	if len(rule.Ports) != 2 {
		t.Fatalf("ports = %#v, want UDP 53 + TCP 53", rule.Ports)
	}
	if *rule.Ports[0].Protocol != corev1.ProtocolUDP || portInt(t, &rule.Ports[0]) != 53 {
		t.Fatalf("ports[0] = %#v, want UDP/53", rule.Ports[0])
	}
	if *rule.Ports[1].Protocol != corev1.ProtocolTCP || portInt(t, &rule.Ports[1]) != 53 {
		t.Fatalf("ports[1] = %#v, want TCP/53", rule.Ports[1])
	}
	if len(rule.To) != 4 {
		t.Fatalf("peers = %#v, want 3 base + 1 caller CIDR", rule.To)
	}
	kubeDNS := rule.To[0]
	if kubeDNS.NamespaceSelector == nil ||
		kubeDNS.NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"] != "kube-system" ||
		kubeDNS.PodSelector == nil || kubeDNS.PodSelector.MatchLabels["k8s-app"] != "kube-dns" {
		t.Fatalf("kube-dns peer = %#v", kubeDNS)
	}
	nldns := rule.To[1]
	if nldns.PodSelector == nil || nldns.PodSelector.MatchLabels["k8s-app"] != "node-local-dns" {
		t.Fatalf("node-local-dns peer = %#v", nldns)
	}
	if rule.To[2].IPBlock == nil || rule.To[2].IPBlock.CIDR != NodeLocalDNSCacheCIDR {
		t.Fatalf("link-local peer = %#v", rule.To[2])
	}
	if rule.To[3].IPBlock == nil || rule.To[3].IPBlock.CIDR != "10.96.0.0/16" {
		t.Fatalf("caller CIDR peer = %#v", rule.To[3])
	}
}

// TestScopedDNSRuleNoNodeLocalDNS pins the issue #119 opt-out: the
// node-local-dns pod peer AND the link-local /32 both drop, kube-dns and
// caller CIDRs survive, ports unchanged.
func TestScopedDNSRuleNoNodeLocalDNS(t *testing.T) {
	rule := ScopedDNSRuleWithOptions(ScopedDNSOptions{
		ExtraCIDRs:     []string{"10.96.0.0/16"},
		NoNodeLocalDNS: true,
	})
	if len(rule.Ports) != 2 ||
		*rule.Ports[0].Protocol != corev1.ProtocolUDP || portInt(t, &rule.Ports[0]) != 53 ||
		*rule.Ports[1].Protocol != corev1.ProtocolTCP || portInt(t, &rule.Ports[1]) != 53 {
		t.Fatalf("ports = %#v, want UDP 53 + TCP 53 unchanged", rule.Ports)
	}
	if len(rule.To) != 2 {
		t.Fatalf("peers = %#v, want kube-dns + 1 caller CIDR only", rule.To)
	}
	kubeDNS := rule.To[0]
	if kubeDNS.PodSelector == nil || kubeDNS.PodSelector.MatchLabels["k8s-app"] != "kube-dns" {
		t.Fatalf("kube-dns peer = %#v", kubeDNS)
	}
	if rule.To[1].IPBlock == nil || rule.To[1].IPBlock.CIDR != "10.96.0.0/16" {
		t.Fatalf("caller CIDR peer = %#v", rule.To[1])
	}
	for _, peer := range rule.To {
		if peer.PodSelector != nil && peer.PodSelector.MatchLabels["k8s-app"] == "node-local-dns" {
			t.Fatalf("node-local-dns peer must be dropped: %#v", peer)
		}
		if peer.IPBlock != nil && peer.IPBlock.CIDR == NodeLocalDNSCacheCIDR {
			t.Fatalf("link-local /32 must be dropped: %#v", peer)
		}
	}
	// Default output is byte-identical to the pre-knob ScopedDNSRule.
	legacy := ScopedDNSRule([]string{"10.96.0.0/16"})
	defaultOpts := ScopedDNSRuleWithOptions(ScopedDNSOptions{ExtraCIDRs: []string{"10.96.0.0/16"}})
	if !reflect.DeepEqual(defaultOpts, legacy) {
		t.Fatalf("default ScopedDNSRuleWithOptions must equal ScopedDNSRule")
	}
}

// TestInternetEgressRuleDefault pins the default internet rule: TCP 80/443
// to 0.0.0.0/0 with the metadata blocklist AND the strict private block
// excepted (default-on), no duplicates.
func TestInternetEgressRuleDefault(t *testing.T) {
	rule := InternetEgressRule(InternetEgressOptions{})
	if len(rule.Ports) != 2 ||
		*rule.Ports[0].Protocol != corev1.ProtocolTCP || portInt(t, &rule.Ports[0]) != 80 ||
		portInt(t, &rule.Ports[1]) != 443 {
		t.Fatalf("ports = %#v, want TCP 80 + 443", rule.Ports)
	}
	if len(rule.To) != 1 || rule.To[0].IPBlock == nil || rule.To[0].IPBlock.CIDR != "0.0.0.0/0" {
		t.Fatalf("peers = %#v, want a single 0.0.0.0/0 ipBlock", rule.To)
	}
	except := rule.To[0].IPBlock.Except
	want := append(MetadataBlockCIDRs(), StrictPrivateBlockCIDRs()...)
	// 169.254.169.254/32 appears in both lists; dedupe keeps it once.
	var deduped []string
	seen := map[string]bool{}
	for _, c := range want {
		if !seen[c] {
			seen[c] = true
			deduped = append(deduped, c)
		}
	}
	if !reflect.DeepEqual(except, deduped) {
		t.Fatalf("except = %#v, want %#v", except, deduped)
	}
}

// TestInternetEgressRuleNonStrict pins the opt-out: only the metadata
// blocklist remains excepted.
func TestInternetEgressRuleNonStrict(t *testing.T) {
	off := false
	rule := InternetEgressRule(InternetEgressOptions{StrictPrivateBlock: &off})
	if !reflect.DeepEqual(rule.To[0].IPBlock.Except, MetadataBlockCIDRs()) {
		t.Fatalf("non-strict except = %#v, want only the metadata blocklist", rule.To[0].IPBlock.Except)
	}
}

// TestInternetEgressRuleCarve pins the private-allow carve: the strict list
// is carved (10.0.0.0/8 splits around the allowed /16), while metadata /32s
// are never carved even under an over-broad allow.
func TestInternetEgressRuleCarve(t *testing.T) {
	rule := InternetEgressRule(InternetEgressOptions{
		PrivateAllowCIDRs: []string{"10.1.0.0/16", "169.254.0.0/16"},
	})
	except := rule.To[0].IPBlock.Except
	if containsString(except, "10.0.0.0/8") {
		t.Fatalf("10.0.0.0/8 must be split by the 10.1.0.0/16 carve: %#v", except)
	}
	if containsString(except, "169.254.0.0/16") {
		t.Fatalf("169.254.0.0/16 must be carved: %#v", except)
	}
	// IMDS stays blocked even though 169.254.0.0/16 was allowed: the
	// metadata entry rides the (never-carved) metadata list.
	if !containsString(except, "169.254.169.254/32") {
		t.Fatalf("metadata IMDS entry must survive the carve: %#v", except)
	}
	// Coverage semantics: the allowed /16 is reachable, the rest of the /8
	// still denied.
	if exceptCovers(t, except, "10.1.0.5") {
		t.Fatalf("allowed 10.1.0.0/16 must not be excepted: %#v", except)
	}
	for _, denied := range []string{"10.2.3.4", "10.255.255.255", "10.0.0.1"} {
		if !exceptCovers(t, except, denied) {
			t.Fatalf("%s must still be excepted: %#v", denied, except)
		}
	}
}

// TestInternetEgressRuleExtraPorts pins extra TCP ports (dedup, drop
// non-positive and >65535 ports that the apiserver would reject).
func TestInternetEgressRuleExtraPorts(t *testing.T) {
	rule := InternetEgressRule(InternetEgressOptions{ExtraPorts: []int32{443, 8443, 0, -1, 65536, 65535}})
	if len(rule.Ports) != 4 {
		t.Fatalf("ports = %#v, want 80/443/8443/65535", rule.Ports)
	}
	if portInt(t, &rule.Ports[2]) != 8443 {
		t.Fatalf("ports[2] = %#v, want 8443", rule.Ports[2])
	}
	if portInt(t, &rule.Ports[3]) != 65535 {
		t.Fatalf("ports[3] = %#v, want 65535 (boundary must be kept)", rule.Ports[3])
	}
}

// TestInternetEgressRuleNoPort80 pins the issue #119 opt-out: TCP 80 is
// suppressed while 443 and valid ExtraPorts survive, invalid extras keep
// being dropped, and the except list is untouched.
func TestInternetEgressRuleNoPort80(t *testing.T) {
	rule := InternetEgressRule(InternetEgressOptions{
		NoPort80:   true,
		ExtraPorts: []int32{443, 8443, 0, -1, 65536, 80},
	})
	if len(rule.Ports) != 2 {
		t.Fatalf("ports = %#v, want TCP 443 + 8443 only (80 and invalid entries dropped)", rule.Ports)
	}
	for _, p := range rule.Ports {
		if *p.Protocol != corev1.ProtocolTCP {
			t.Fatalf("port entry = %#v, want TCP", p)
		}
		if port := portInt(t, &p); port == 80 {
			t.Fatalf("port 80 must be suppressed: %#v", rule.Ports)
		}
	}
	if portInt(t, &rule.Ports[0]) != 443 || portInt(t, &rule.Ports[1]) != 8443 {
		t.Fatalf("ports = %#v, want 443 then 8443", rule.Ports)
	}
	// Except list unaffected by the port opt-out (metadata list + strict
	// private block, 169.254.169.254/32 deduped across both lists).
	want := MetadataBlockCIDRs()
	seen := map[string]bool{}
	for _, c := range want {
		seen[c] = true
	}
	for _, c := range StrictPrivateBlockCIDRs() {
		if !seen[c] {
			want = append(want, c)
		}
	}
	if !reflect.DeepEqual(rule.To[0].IPBlock.Except, want) {
		t.Fatalf("except = %#v, want metadata + strict lists", rule.To[0].IPBlock.Except)
	}
}

// TestKubernetesAPIEgressRuleShape pins the grant-watch rule: caller CIDRs
// (blank dropped) and the fail-closed unroutable placeholder when unset.
func TestKubernetesAPIEgressRuleShape(t *testing.T) {
	rule := KubernetesAPIEgressRule([]string{"10.0.0.443/32", "  ", " 192.168.1.5/32 "})
	if len(rule.To) != 2 {
		t.Fatalf("peers = %#v, want 2 CIDRs", rule.To)
	}
	if rule.To[0].IPBlock.CIDR != "10.0.0.443/32" || rule.To[1].IPBlock.CIDR != "192.168.1.5/32" {
		t.Fatalf("CIDRs = %#v", rule.To)
	}
	if len(rule.Ports) != 1 || *rule.Ports[0].Protocol != corev1.ProtocolTCP || portInt(t, &rule.Ports[0]) != 443 {
		t.Fatalf("ports = %#v, want TCP/443", rule.Ports)
	}
	placeholder := KubernetesAPIEgressRule(nil)
	if len(placeholder.To) != 1 || placeholder.To[0].IPBlock.CIDR != FailClosedKubernetesAPIPlaceholderCIDR {
		t.Fatalf("unset CIDRs must render the fail-closed placeholder: %#v", placeholder.To)
	}
	blank := KubernetesAPIEgressRule([]string{"", "  "})
	if blank.To[0].IPBlock.CIDR != FailClosedKubernetesAPIPlaceholderCIDR {
		t.Fatalf("blank-only CIDRs must render the placeholder: %#v", blank.To)
	}
}

// TestProctorEgressRuleShape pins the escalation rule: port + namespace
// derived from the proctor address, podSelector on the proctor's labels,
// and no rule for non-cluster or invalid addresses.
func TestProctorEgressRuleShape(t *testing.T) {
	rule, ok := ProctorEgressRule("agentrunner-envoyegress.agentrunner-egress.svc.cluster.local:8443")
	if !ok {
		t.Fatal("cluster-scoped proctor address must render a rule")
	}
	if len(rule.Ports) != 1 || portInt(t, &rule.Ports[0]) != 8443 {
		t.Fatalf("ports = %#v, want :8443", rule.Ports)
	}
	peer := rule.To[0]
	if peer.NamespaceSelector == nil ||
		peer.NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"] != "agentrunner-egress" {
		t.Fatalf("namespaceSelector = %#v", peer.NamespaceSelector)
	}
	if peer.PodSelector == nil ||
		peer.PodSelector.MatchLabels["app.kubernetes.io/name"] != "agentrunner-envoyegress" ||
		peer.PodSelector.MatchLabels["app.kubernetes.io/component"] != "proctor" {
		t.Fatalf("podSelector = %#v", peer.PodSelector)
	}
	// Three-label bare svc form still resolves.
	if _, ok := ProctorEgressRule("proctor.agentrunner-egress.svc:8443"); !ok {
		t.Fatal("bare svc form must render a rule")
	}
	// Non-cluster-scoped host: no namespace to scope to, no rule.
	if _, ok := ProctorEgressRule("proctor.example.com:8443"); ok {
		t.Fatal("external host must not render a rule")
	}
	// Invalid port: no rule.
	if _, ok := ProctorEgressRule("proctor.agentrunner-egress.svc.cluster.local"); ok {
		t.Fatal("missing port must not render a rule")
	}
	if _, ok := ProctorEgressRule("proctor.agentrunner-egress.svc.cluster.local:99999"); ok {
		t.Fatal("invalid port must not render a rule")
	}
}

// TestEgressGateRuleShape pins the gate rule: gate port + namespace
// (namespace embedded in a cluster-scoped address wins) + egress-gate
// podSelector; nothing when gating is off or the address is invalid.
func TestEgressGateRuleShape(t *testing.T) {
	if _, ok := EgressGateRule(GateOptions{}); ok {
		t.Fatal("gate-off must not render a rule")
	}
	rule, ok := EgressGateRule(GateOptions{
		Address:     "egress-gate.custom-gate.svc.cluster.local:9443",
		CAConfigMap: "egress-gate-ca",
	})
	if !ok {
		t.Fatal("gate address must render a rule")
	}
	if len(rule.Ports) != 1 || portInt(t, &rule.Ports[0]) != 9443 {
		t.Fatalf("ports = %#v, want :9443", rule.Ports)
	}
	peer := rule.To[0]
	if peer.NamespaceSelector == nil ||
		peer.NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"] != "custom-gate" {
		t.Fatalf("namespaceSelector = %#v, want the embedded namespace", peer.NamespaceSelector)
	}
	if peer.PodSelector == nil || peer.PodSelector.MatchLabels["app.kubernetes.io/name"] != "egress-gate" {
		t.Fatalf("podSelector = %#v", peer.PodSelector)
	}
	// Non-default Service name: the podSelector derives from the address,
	// not from a hard-coded egress-gate label.
	rule, ok = EgressGateRule(GateOptions{
		Address:     "edge-proxy.gate-ns.svc:9443",
		CAConfigMap: "gate-ca",
	})
	if !ok {
		t.Fatal("non-default gate service name must render a rule")
	}
	if rule.To[0].NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"] != "gate-ns" {
		t.Fatalf("namespaceSelector = %#v, want gate-ns", rule.To[0].NamespaceSelector)
	}
	if rule.To[0].PodSelector.MatchLabels["app.kubernetes.io/name"] != "edge-proxy" {
		t.Fatalf("podSelector = %#v, want app.kubernetes.io/name: edge-proxy", rule.To[0].PodSelector)
	}
	// GatePodSelector override wins over the derived default.
	rule, ok = EgressGateRule(GateOptions{
		Address:         "edge-proxy.gate-ns.svc:9443",
		CAConfigMap:     "gate-ca",
		GatePodSelector: map[string]string{"app.kubernetes.io/name": "custom-gate-label", "tier": "edge"},
	})
	if !ok {
		t.Fatal("gate must render a rule")
	}
	if rule.To[0].PodSelector.MatchLabels["app.kubernetes.io/name"] != "custom-gate-label" || rule.To[0].PodSelector.MatchLabels["tier"] != "edge" {
		t.Fatalf("podSelector = %#v, want the GatePodSelector override", rule.To[0].PodSelector)
	}
	// Configured Namespace applies when the address is not cluster-scoped.
	rule, ok = EgressGateRule(GateOptions{
		Address: "10.96.5.4:8443", Namespace: "my-gate", CAConfigMap: "ca",
	})
	if !ok || rule.To[0].NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"] != "my-gate" {
		t.Fatalf("configured namespace rule = %#v ok=%v", rule, ok)
	}
	// An IP-addressed gate has no <svc> component: the derived podSelector
	// falls back to the default Service name, not the first '.'-label of the
	// IP ("10"), which would match no pods.
	if rule.To[0].PodSelector.MatchLabels["app.kubernetes.io/name"] != "egress-gate" {
		t.Fatalf("IP-addressed gate podSelector = %#v, want app.kubernetes.io/name: egress-gate", rule.To[0].PodSelector)
	}
	// Same fallback for IP spellings net.ParseIP itself rejects: a
	// trailing-dot IPv4 literal and a zone-scoped IPv6 (neither may flow
	// its first segment into the podSelector).
	for _, addr := range []string{"10.96.5.4.:8443", "[fe80::1%eth0]:8443"} {
		rule, ok := EgressGateRule(GateOptions{Address: addr, CAConfigMap: "ca"})
		if !ok {
			t.Fatalf("gate address %q must render a rule", addr)
		}
		if rule.To[0].PodSelector.MatchLabels["app.kubernetes.io/name"] != "egress-gate" {
			t.Fatalf("gate %q podSelector = %#v, want app.kubernetes.io/name: egress-gate", addr, rule.To[0].PodSelector)
		}
	}
	// Invalid port: no rule.
	if _, ok := EgressGateRule(GateOptions{Address: "egress-gate:abc", CAConfigMap: "ca"}); ok {
		t.Fatal("invalid gate port must not render a rule")
	}
	// Enabled gate without CAConfigMap: no rule (ParseTarget fail-closed).
	if _, ok := EgressGateRule(GateOptions{Address: "egress-gate:8443"}); ok {
		t.Fatal("CA-less gate must not render a rule")
	}
}
