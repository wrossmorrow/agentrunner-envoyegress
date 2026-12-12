package egresswire

import (
	"net"
	"strconv"
	"strings"
)

// NetworkPolicy CIDR contract constants shared by the egress rule builders
// (and exported so consumers assert against the same values).
const (
	// NodeLocalDNSCacheCIDR is GKE's NodeLocal DNSCache link-local address,
	// allowed alongside cluster DNS in the port-53 egress rule (EGR-02).
	NodeLocalDNSCacheCIDR = "169.254.20.10/32"
	// FailClosedKubernetesAPIPlaceholderCIDR is the unroutable TEST-NET-1
	// placeholder rendered for the Kubernetes-API egress rule when no caller
	// CIDRs are configured (same convention as deploy/networkpolicy.yaml):
	// an unconfigured cluster denies grants instead of silently widening
	// access.
	FailClosedKubernetesAPIPlaceholderCIDR = "192.0.2.1/32"
)

// strictPrivateBlockCIDRs are the ranges the strict private block (EGR-05b,
// default-on) denies by absence: RFC1918, the full link-local range
// 169.254.0.0/16 (cloud metadata plus vCenter/ESXi hosts, router UIs, other
// metadata variants), and CGNAT 100.64.0.0/10 (RFC 6598, common EKS/GKE/
// Cilium pod and service CIDRs). Private endpoints reached directly
// (NO_PROXY) are re-allowed by carving PrivateAllowCIDRs out of this list.
var strictPrivateBlockCIDRs = []string{
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"169.254.169.254/32", // cloud metadata IMDS (subsumed by 169.254.0.0/16, kept for intent)
	"169.254.0.0/16",     // remaining link-local ranges (vCenter/ESXi, router UIs, metadata variants)
	"100.64.0.0/10",      // CGNAT (RFC 6598): common EKS/GKE/Cilium pod and service CIDRs
}

// metadataBlockCIDRs are excluded from the internet-facing egress rule in
// every render (regardless of the strict private block): the cloud metadata
// service (IMDS) and the common EKS Pod Identity / AWS NodeLocal link-local
// endpoints a compromised agent could reach directly, bypassing the Envoy
// proxy (EGR-04). Unlike strictPrivateBlockCIDRs this never conflicts with
// RFC1918 private endpoints.
var metadataBlockCIDRs = []string{
	"169.254.169.254/32", // EC2/GCP/Azure IMDS
	"169.254.170.2/32",   // EKS Pod Identity / AWS NodeLocal pattern
	"169.254.170.23/32",  // AWS NodeLocal DNS/pod pattern
}

// StrictPrivateBlockCIDRs returns a copy of the strict private block base
// CIDR list (callers pass their allow CIDRs through CarveAllowedCIDRs).
func StrictPrivateBlockCIDRs() []string {
	out := make([]string, len(strictPrivateBlockCIDRs))
	copy(out, strictPrivateBlockCIDRs)
	return out
}

// MetadataBlockCIDRs returns a copy of the always-excepted metadata
// blocklist CIDRs.
func MetadataBlockCIDRs() []string {
	out := make([]string, len(metadataBlockCIDRs))
	copy(out, metadataBlockCIDRs)
	return out
}

// ClusterServiceNamespace returns the namespace component of a host that is
// a cluster service DNS name, or "" when the host is not cluster-scoped.
// Same parse rules as both consumers' current helpers (see
// clusterServiceNamespace for the supported spellings).
func ClusterServiceNamespace(host string) string {
	return clusterServiceNamespace(host)
}

// ProctorEgressPort returns the TCP port of a proctor address (host:port),
// or 0 for a missing/invalid port — the decision-point reports to the
// central proctor from the agent pod, so the egress NetworkPolicy must
// allow this port.
func ProctorEgressPort(address string) int {
	_, portStr, err := net.SplitHostPort(strings.TrimSpace(address))
	if err != nil {
		return 0
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p <= 0 || p > 65535 {
		return 0
	}
	return p
}

// ProctorEgressHost returns the trimmed host component of a proctor
// address (the bare address when no port is present).
func ProctorEgressHost(address string) string {
	addr := strings.TrimSpace(address)
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}

// CarveAllowedCIDRs removes the IP ranges covered by allow from each CIDR
// in block, splitting block entries via CIDR math when an allow only
// overlaps them partially (allowing 10.1.0.0/16 replaces 10.0.0.0/8 with
// the /8-minus-/16 sibling CIDRs; an allow covering a whole block CIDR
// drops it entirely). Invalid allow entries — and entries whose mask is not
// pure IPv4 (IPv4-mapped IPv6 forms like ::ffff:10.0.0.0/104 carry a
// 16-byte mask that breaks the bisection math) — are ignored; when no
// allow parses, block is returned unchanged (caller-visible CIDR strings
// are preserved verbatim). Ported from github-agent-runner's
// carveAllowedCIDRs, which exists nowhere else.
func CarveAllowedCIDRs(block, allow []string) []string {
	allows := make([]*net.IPNet, 0, len(allow))
	for _, a := range allow {
		// Skip non-IPv4 masks: IPv4-mapped forms such as ::ffff:10.0.0.0/104
		// parse fine and pass the To4() family check but carry a 16-byte mask
		// with Ones()>32, which breaks the bisection in subtractOne.
		_, ipNet, err := net.ParseCIDR(strings.TrimSpace(a))
		if err != nil || len(ipNet.Mask) != net.IPv4len {
			continue
		}
		allows = append(allows, ipNet)
	}
	if len(allows) == 0 {
		return block
	}
	var out []string
	for _, b := range block {
		_, ipNet, err := net.ParseCIDR(strings.TrimSpace(b))
		if err != nil {
			out = append(out, b)
			continue
		}
		out = append(out, subtractCIDRs(ipNet, allows)...)
	}
	return out
}

// subtractCIDRs returns the CIDR strings of base minus every range in
// allows.
func subtractCIDRs(base *net.IPNet, allows []*net.IPNet) []string {
	pieces := []*net.IPNet{base}
	for _, a := range allows {
		var next []*net.IPNet
		for _, p := range pieces {
			next = append(next, subtractOne(p, a)...)
		}
		pieces = next
	}
	out := make([]string, 0, len(pieces))
	for _, p := range pieces {
		out = append(out, p.String())
	}
	return out
}

// subtractOne returns p minus a: p unchanged when they are disjoint, nothing
// when a covers p, otherwise p bisected recursively (prefixes are either
// nested or disjoint, so an intersecting pair where a does not cover p means
// p strictly contains a).
func subtractOne(p, a *net.IPNet) []*net.IPNet {
	if !ipNetsIntersect(p, a) {
		return []*net.IPNet{p}
	}
	if ipNetContains(a, p) {
		return nil
	}
	low, high := splitCIDRInHalf(p)
	return append(subtractOne(low, a), subtractOne(high, a)...)
}

// splitCIDRInHalf bisects a CIDR into its two sibling /+1 subnets.
func splitCIDRInHalf(p *net.IPNet) (*net.IPNet, *net.IPNet) {
	low := p.IP.Mask(p.Mask)
	ones, bits := p.Mask.Size()
	high := make(net.IP, len(low))
	copy(high, low)
	high[ones/8] |= 1 << (7 - uint(ones%8))
	mask := net.CIDRMask(ones+1, bits)
	return &net.IPNet{IP: low, Mask: mask}, &net.IPNet{IP: high, Mask: mask}
}

// ipNetContains reports whether outer fully covers inner (same family only).
// The base-address check alone is insufficient: an allow CIDR with a longer
// prefix (e.g. 10.0.0.0/16) contains the base address of a larger block
// (10.0.0.0/8) without covering it, so outer's prefix must be at least as
// long as inner's for full containment.
func ipNetContains(outer, inner *net.IPNet) bool {
	if (outer.IP.To4() == nil) != (inner.IP.To4() == nil) {
		return false
	}
	outerOnes, _ := outer.Mask.Size()
	innerOnes, _ := inner.Mask.Size()
	if outerOnes > innerOnes {
		return false
	}
	return outer.Contains(inner.IP)
}

// ipNetsIntersect reports whether two CIDRs overlap (same family only).
// Prefixes are either nested or disjoint, so a mutual base-address check
// suffices.
func ipNetsIntersect(a, b *net.IPNet) bool {
	return ipNetContains(a, b) || ipNetContains(b, a)
}
