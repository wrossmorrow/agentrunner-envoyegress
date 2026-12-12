package egresswire

import (
	"net"
	"reflect"
	"testing"
)

// TestCIDRCarveFullDrop pins the whole-CIDR drop guard: an allow covering
// a block CIDR drops it entirely.
func TestCIDRCarveFullDrop(t *testing.T) {
	got := CarveAllowedCIDRs(StrictPrivateBlockCIDRs(), []string{"10.0.0.0/8"})
	if containsString(got, "10.0.0.0/8") {
		t.Fatalf("fully allowed 10.0.0.0/8 must drop: %#v", got)
	}
	for _, kept := range []string{"172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"} {
		if !containsString(got, kept) {
			t.Fatalf("unrelated %s must survive: %#v", kept, got)
		}
	}
}

// TestCIDRCarveBaseAddressOnly pins the containment regression: an allow
// whose prefix is longer than the block but which contains the block's
// base address (10.0.0.0/16 inside 10.0.0.0/8) carves only the /16, never
// the whole /8.
func TestCIDRCarveBaseAddressOnly(t *testing.T) {
	got := CarveAllowedCIDRs([]string{"10.0.0.0/8"}, []string{"10.0.0.0/16"})
	if containsString(got, "10.0.0.0/8") {
		t.Fatalf("partial allow must not drop the whole /8: %#v", got)
	}
	var siblings []*net.IPNet
	for _, g := range got {
		_, n, err := net.ParseCIDR(g)
		if err != nil {
			t.Fatalf("invalid carve output %q: %v", g, err)
		}
		siblings = append(siblings, n)
	}
	if len(siblings) < 2 {
		t.Fatalf("expected sibling CIDRs, got %#v", got)
	}
	covered := func(ip string) bool {
		addr := net.ParseIP(ip)
		for _, n := range siblings {
			if n.Contains(addr) {
				return true
			}
		}
		return false
	}
	for _, outside := range []string{"10.1.0.1", "10.2.3.4", "10.128.0.1", "10.255.255.255"} {
		if !covered(outside) {
			t.Fatalf("siblings must still cover %s: %#v", outside, got)
		}
	}
	for _, inside := range []string{"10.0.0.0", "10.0.0.10", "10.0.128.1", "10.0.255.255"} {
		if covered(inside) {
			t.Fatalf("allowed %s must be carved out: %#v", inside, got)
		}
	}
}

// TestCIDRCarveGuards pins the guard behaviors: invalid allow entries are
// ignored, IPv4-mapped IPv6 masks are ignored (not fed to the bisection
// math), a no-parse-allow carve returns the block unchanged, and
// unparseable block entries are preserved verbatim.
func TestCIDRCarveGuards(t *testing.T) {
	block := []string{"10.0.0.0/8", "not-a-cidr"}

	// No valid allows: block returned unchanged (verbatim strings).
	if got := CarveAllowedCIDRs(block, []string{"garbage", "", "  "}); !reflect.DeepEqual(got, block) {
		t.Fatalf("no-parse allows must return block verbatim: %#v", got)
	}
	// IPv4-mapped IPv6 allows are ignored, not carved.
	if got := CarveAllowedCIDRs([]string{"10.0.0.0/8"}, []string{"::ffff:10.0.0.0/104", "2001:db8::/32"}); !reflect.DeepEqual(got, []string{"10.0.0.0/8"}) {
		t.Fatalf("non-IPv4 allows must be ignored: %#v", got)
	}
	// Unparseable block entries survive even with valid allows.
	got := CarveAllowedCIDRs([]string{"garbage", "10.0.0.0/8"}, []string{"10.1.0.0/16"})
	if !containsString(got, "garbage") {
		t.Fatalf("unparseable block entry must be preserved verbatim: %#v", got)
	}
	if containsString(got, "10.0.0.0/8") {
		t.Fatalf("10.0.0.0/8 must be carved: %#v", got)
	}
}

// TestCIDRSubtractExact pins the bisection math on known subtractions
// (coverage-sampled, so the assertions never depend on hand-enumerated
// sibling lists).
func TestCIDRSubtractExact(t *testing.T) {
	base := mustParseCIDR(t, "10.0.0.0/8")
	allow := mustParseCIDR(t, "10.0.0.0/16")
	got := subtractCIDRs(base, []*net.IPNet{allow})
	if len(got) < 2 {
		t.Fatalf("/8 minus first /16 must split into siblings, got %#v", got)
	}
	for _, g := range got {
		_, n, err := net.ParseCIDR(g)
		if err != nil {
			t.Fatalf("invalid sibling %q: %v", g, err)
		}
		if n.Contains(net.ParseIP("10.0.0.1")) {
			t.Fatalf("sibling %s must not cover the allowed /16", g)
		}
	}
	// Coverage: every sampled address outside 10.0.0.0/16 but inside
	// 10.0.0.0/8 is covered by exactly one sibling.
	for _, ip := range []string{"10.1.0.1", "10.2.3.4", "10.128.0.1", "10.255.255.255"} {
		addr := net.ParseIP(ip)
		hits := 0
		for _, g := range got {
			_, n, _ := net.ParseCIDR(g)
			if n.Contains(addr) {
				hits++
			}
		}
		if hits != 1 {
			t.Fatalf("%s covered by %d siblings (want exactly 1): %#v", ip, hits, got)
		}
	}

	// Covering allow yields nothing.
	if out := subtractCIDRs(base, []*net.IPNet{mustParseCIDR(t, "0.0.0.0/0")}); len(out) != 0 {
		t.Fatalf("0.0.0.0/0 must swallow the base: %#v", out)
	}
	// Disjoint allow keeps the base unchanged.
	out := subtractCIDRs(base, []*net.IPNet{mustParseCIDR(t, "192.168.0.0/16")})
	if !reflect.DeepEqual(out, []string{"10.0.0.0/8"}) {
		t.Fatalf("disjoint subtraction must keep base: %#v", out)
	}
}

// TestCIDRSplitInHalf pins the bisection primitive.
func TestCIDRSplitInHalf(t *testing.T) {
	p := mustParseCIDR(t, "10.0.0.0/8")
	low, high := splitCIDRInHalf(p)
	if low.String() != "10.0.0.0/9" || high.String() != "10.128.0.0/9" {
		t.Fatalf("split = %s / %s, want 10.0.0.0/9 / 10.128.0.0/9", low, high)
	}
	// Every address in p lands in exactly one half.
	for _, ip := range []string{"10.0.0.1", "10.127.255.254", "10.128.0.0", "10.255.255.255"} {
		addr := net.ParseIP(ip)
		hits := 0
		for _, h := range []*net.IPNet{low, high} {
			if h.Contains(addr) {
				hits++
			}
		}
		if hits != 1 {
			t.Fatalf("%s in %d halves (want 1)", ip, hits)
		}
	}
}

// TestCIDRClusterServiceNamespace pins the host-parse rules shared with
// both consumers' current helpers.
func TestCIDRClusterServiceNamespace(t *testing.T) {
	cases := map[string]string{
		"gw.agentrunner-egress.svc.cluster.local":     "agentrunner-egress",
		"gw.agentrunner-egress.svc.cluster.local.":    "agentrunner-egress",
		"gw.agentrunner-egress.svc":                   "agentrunner-egress",
		"GW.AgentRunner-Egress.SVC.cluster.local":     "agentrunner-egress",
		"gw.ns.svc.local":                             "",
		"example.com":                                 "",
		"gw..svc.cluster.local":                       "",
		"  gw.agentrunner-egress.svc.cluster.local  ": "agentrunner-egress",
	}
	for host, want := range cases {
		if got := ClusterServiceNamespace(host); got != want {
			t.Fatalf("ClusterServiceNamespace(%q) = %q, want %q", host, got, want)
		}
	}
}

// TestCIDRProctorEgressPortParse pins the port parse rules for proctor
// addresses (host:port, bare hosts, invalid ports).
func TestCIDRProctorEgressPortParse(t *testing.T) {
	cases := map[string]int{
		"proctor.agentrunner-egress.svc.cluster.local:8443": 8443,
		"proctor.agentrunner-egress.svc.cluster.local":      0,
		"proctor.example.com:0":                             0,
		"proctor.example.com:99999":                         0,
		"proctor.example.com:abc":                           0,
		"  proctor.example.com:8443  ":                      8443,
	}
	for addr, want := range cases {
		if got := ProctorEgressPort(addr); got != want {
			t.Fatalf("ProctorEgressPort(%q) = %d, want %d", addr, got, want)
		}
	}
	if got := ProctorEgressHost("  proctor.example.com:8443"); got != "proctor.example.com" {
		t.Fatalf("ProctorEgressHost = %q", got)
	}
	if got := ProctorEgressHost("proctor.example.com"); got != "proctor.example.com" {
		t.Fatalf("ProctorEgressHost(bare) = %q", got)
	}
}

func mustParseCIDR(t *testing.T, s string) *net.IPNet {
	t.Helper()
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		t.Fatalf("ParseCIDR(%q): %v", s, err)
	}
	return n
}

func containsString(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}
