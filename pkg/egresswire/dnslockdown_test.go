package egresswire

import (
	"reflect"
	"testing"
)

// TestDNSLockdownShape pins the EGR-03 lockdown: dnsPolicy None, pinned
// nameservers, namespace-scoped cluster search domains, and ndots 5 —
// identical semantics to github-agent-runner's EgressGateDNSLockdown.
func TestDNSLockdownShape(t *testing.T) {
	policy, cfg := EgressGateDNSLockdown("actions-runners", []string{"169.254.20.10"})
	if policy != "None" {
		t.Fatalf("dnsPolicy = %q, want None", policy)
	}
	if !reflect.DeepEqual(cfg.Nameservers, []string{"169.254.20.10"}) {
		t.Fatalf("nameservers = %#v", cfg.Nameservers)
	}
	wantSearches := []string{
		"actions-runners.svc.cluster.local",
		"svc.cluster.local",
		"cluster.local",
	}
	if !reflect.DeepEqual(cfg.Searches, wantSearches) {
		t.Fatalf("searches = %#v, want %#v", cfg.Searches, wantSearches)
	}
	if len(cfg.Options) != 1 || cfg.Options[0].Name != "ndots" {
		t.Fatalf("options = %#v, want a single ndots option", cfg.Options)
	}
	if cfg.Options[0].Value == nil || *cfg.Options[0].Value != "5" {
		t.Fatalf("ndots = %v, want 5", cfg.Options[0].Value)
	}
}

// TestDNSLockdownDefaultNamespace pins the blank-namespace fallback to
// "default" (same guard behavior as github-agent-runner's helper).
func TestDNSLockdownDefaultNamespace(t *testing.T) {
	for _, ns := range []string{"", "   "} {
		_, cfg := EgressGateDNSLockdown(ns, []string{"10.96.0.10"})
		if cfg.Searches[0] != "default.svc.cluster.local" {
			t.Fatalf("namespace %q: searches[0] = %q, want the default namespace", ns, cfg.Searches[0])
		}
	}
}

// TestDNSLockdownNameserversVerbatim pins that nameservers pass through in
// order (no trimming/reordering — the helper is a pure shape renderer).
func TestDNSLockdownNameserversVerbatim(t *testing.T) {
	_, cfg := EgressGateDNSLockdown("ns", []string{"10.96.0.10", "169.254.20.10"})
	if !reflect.DeepEqual(cfg.Nameservers, []string{"10.96.0.10", "169.254.20.10"}) {
		t.Fatalf("nameservers = %#v", cfg.Nameservers)
	}
	_, cfg2 := EgressGateDNSLockdown("ns", nil)
	if len(cfg2.Nameservers) != 0 {
		t.Fatalf("nil nameservers must render empty, got %#v", cfg2.Nameservers)
	}
}

// TestProxyEnvShape pins the six-var proxy env block: HTTP(S)_PROXY in both
// casings pointing at the proxy address, plus NO_PROXY/no_proxy.
func TestProxyEnvShape(t *testing.T) {
	got := ProxyEnv("http://127.0.0.1:10000", "127.0.0.1,localhost,.svc,.cluster.local")
	want := []struct{ name, value string }{
		{"HTTP_PROXY", "http://127.0.0.1:10000"},
		{"HTTPS_PROXY", "http://127.0.0.1:10000"},
		{"NO_PROXY", "127.0.0.1,localhost,.svc,.cluster.local"},
		{"http_proxy", "http://127.0.0.1:10000"},
		{"https_proxy", "http://127.0.0.1:10000"},
		{"no_proxy", "127.0.0.1,localhost,.svc,.cluster.local"},
	}
	if len(got) != len(want) {
		t.Fatalf("ProxyEnv returned %d vars, want %d: %#v", len(got), len(want), got)
	}
	for i, w := range want {
		if got[i].Name != w.name || got[i].Value != w.value {
			t.Fatalf("env[%d] = %s=%s, want %s=%s", i, got[i].Name, got[i].Value, w.name, w.value)
		}
		if got[i].ValueFrom != nil {
			t.Fatalf("env[%d] must be a plain value, not a ValueFrom", i)
		}
	}
}
