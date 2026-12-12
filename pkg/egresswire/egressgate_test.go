package egresswire

import (
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

func TestGateOptionsEnabled(t *testing.T) {
	if (GateOptions{}).Enabled() {
		t.Error("empty gate options must be disabled")
	}
	if (GateOptions{Address: "   "}).Enabled() {
		t.Error("whitespace gate address must be disabled")
	}
	if !(GateOptions{Address: "egress-gate.egress-gate.svc:8443"}).Enabled() {
		t.Error("non-empty gate address must be enabled")
	}
}

func TestGateOptionsParseTargetErrors(t *testing.T) {
	ca := GateOptions{CAConfigMap: "gate-ca"}
	for _, tc := range []struct {
		name    string
		address string
		substr  string
	}{
		{"no_port", "egress-gate.egress-gate.svc", "must be host:port"},
		{"empty_host", ":8443", "must be host:port"},
		{"non_numeric_port", "gate.example.com:abc", "has invalid port"},
		{"zero_port", "gate.example.com:0", "has invalid port"},
		{"port_overflow", "gate.example.com:70000", "has invalid port"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := ca
			g.Address = tc.address
			if _, _, err := g.ParseTarget(); err == nil || !strings.Contains(err.Error(), tc.substr) {
				t.Fatalf("ParseTarget(%q) = %v, want error containing %q", tc.address, err, tc.substr)
			}
		})
	}
	t.Run("ca_required", func(t *testing.T) {
		g := GateOptions{Address: "gate.example.com:8443"}
		_, _, err := g.ParseTarget()
		if err == nil || !strings.Contains(err.Error(), "egressGateCAConfigMap is required") {
			t.Fatalf("ParseTarget without CA ConfigMap = %v, want CA-required error", err)
		}
	})
	t.Run("ok", func(t *testing.T) {
		g := ca
		g.Address = "egress-gate.custom-gate.svc:8443"
		host, port, err := g.ParseTarget()
		if err != nil || host != "egress-gate.custom-gate.svc" || port != 8443 {
			t.Fatalf("ParseTarget = (%q, %d, %v)", host, port, err)
		}
	})
}

func TestGateOptionsSNI(t *testing.T) {
	for _, tc := range []struct {
		name string
		g    GateOptions
		want string
	}{
		{"default_namespace", GateOptions{Address: "gate.example.com:8443", CAConfigMap: "c"}, "egress-gate.egress-gate.svc"},
		{"configured_namespace", GateOptions{Address: "gate.example.com:8443", CAConfigMap: "c", Namespace: "custom-gate"}, "egress-gate.custom-gate.svc"},
		{"address_namespace_wins", GateOptions{Address: "egress-gate.custom-gate.svc:8443", CAConfigMap: "c", Namespace: "other"}, "egress-gate.custom-gate.svc"},
		{"address_fqdn_namespace_wins", GateOptions{Address: "egress-gate.custom-gate.svc.cluster.local:8443", CAConfigMap: "c"}, "egress-gate.custom-gate.svc"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.g.SNI(); got != tc.want {
				t.Errorf("SNI() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestClusterServiceNamespace(t *testing.T) {
	for host, want := range map[string]string{
		"gate.ns.svc.cluster.local":  "ns",
		"gate.ns.svc":                "ns",
		"gate.ns.svc.cluster.local.": "ns",
		"gate.ns.svc.local":          "",
		"gate.example.com":           "",
		"single-label":               "",
		".svc":                       "",
		"gate..svc.cluster.local":    "",
		"agentrunner-envoyegress.agentrunner-egress.svc.cluster.local": "agentrunner-egress",
	} {
		if got := clusterServiceNamespace(host); got != want {
			t.Errorf("clusterServiceNamespace(%q) = %q, want %q", host, got, want)
		}
	}
}

func TestGateSDSDocument(t *testing.T) {
	doc := GateSDSDocument()
	for _, want := range []string{
		"resources:",
		"type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret",
		"name: " + EgressGateSecretName,
		"generic_secret:",
		"filename: " + EgressGateTokenDir + "/" + EgressGateTokenFile,
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("SDS document missing %q", want)
		}
	}
	// Must parse as YAML.
	var parsed map[string]any
	if err := yaml.Unmarshal([]byte(doc), &parsed); err != nil {
		t.Fatalf("SDS document is not valid YAML: %v", err)
	}
}

// TestInjectEgressGateDynamicSpotCheck is the cross-check against the
// working github-agent-runner reference: after injection, sni_ext_proc's
// CONNECT route targets egress_gate_hop_cluster with a bare CONNECT upgrade
// (no connect_config), dynamic_forward_proxy is dropped from that chain,
// the gate hop listener + clusters exist, the credential_injector carries
// the Bearer prefix + filesystem SDS with watched_directory, and node.id /
// node.cluster are present for GenericSecretSdsApi.
func TestInjectEgressGateDynamicSpotCheck(t *testing.T) {
	out := mustRender(t, DynamicOptions{InjectAccessLog: true, Gate: testGateOptions()})
	var bootstrap map[string]any
	if err := yaml.Unmarshal([]byte(out), &bootstrap); err != nil {
		t.Fatalf("rendered gate bootstrap is not valid YAML: %v", err)
	}

	// node.id / node.cluster for GenericSecretSdsApi.
	node, ok := bootstrap["node"].(map[string]any)
	if !ok || node["id"] != "agentrunner-envoy" || node["cluster"] != "agentrunner-egress" {
		t.Fatalf("bootstrap missing node.id/node.cluster for GenericSecretSdsApi: %v", bootstrap["node"])
	}

	statics := bootstrap["static_resources"].(map[string]any)
	clusters := map[string]map[string]any{}
	for _, raw := range statics["clusters"].([]any) {
		c := raw.(map[string]any)
		clusters[c["name"].(string)] = c
	}
	hopCluster, ok := clusters[EgressGateHopClusterName]
	if !ok {
		t.Fatalf("missing %s cluster", EgressGateHopClusterName)
	}
	hopAddr := hopCluster["load_assignment"].(map[string]any)["endpoints"].([]any)[0].(map[string]any)["lb_endpoints"].([]any)[0].(map[string]any)["endpoint"].(map[string]any)["address"].(map[string]any)["envoy_internal_address"].(map[string]any)["server_listener_name"]
	if hopAddr != EgressGateHopListenerName {
		t.Errorf("hop cluster targets %v, want %s", hopAddr, EgressGateHopListenerName)
	}
	gateCluster, ok := clusters[EgressGateClusterName]
	if !ok {
		t.Fatalf("missing %s cluster", EgressGateClusterName)
	}
	if gateCluster["type"] != "STRICT_DNS" || gateCluster["dns_lookup_family"] != "V4_ONLY" {
		t.Errorf("gate cluster must be STRICT_DNS + V4_ONLY, got %v/%v", gateCluster["type"], gateCluster["dns_lookup_family"])
	}
	ts := gateCluster["transport_socket"].(map[string]any)["typed_config"].(map[string]any)
	if ts["sni"] != "egress-gate.egress-gate.svc" {
		t.Errorf("gate cluster SNI = %v", ts["sni"])
	}
	trustedCA := ts["common_tls_context"].(map[string]any)["validation_context"].(map[string]any)["trusted_ca"].(map[string]any)["filename"]
	if trustedCA != EgressGateCADir+"/"+EgressGateCAFile {
		t.Errorf("gate trusted_ca = %v, want %s/%s", trustedCA, EgressGateCADir, EgressGateCAFile)
	}

	// sni_ext_proc retarget.
	var sniListener map[string]any
	for _, raw := range statics["listeners"].([]any) {
		l := raw.(map[string]any)
		if l["name"] == ListenerSNIExtProc {
			sniListener = l
		}
	}
	if sniListener == nil {
		t.Fatal("sni_ext_proc listener vanished")
	}
	hcm := sniListener["filter_chains"].([]any)[0].(map[string]any)["filters"].([]any)[0].(map[string]any)["typed_config"].(map[string]any)
	for _, f := range hcm["http_filters"].([]any) {
		if f.(map[string]any)["name"] == "envoy.filters.http.dynamic_forward_proxy" {
			t.Error("dynamic_forward_proxy must be dropped from sni_ext_proc when gated")
		}
	}
	route := hcm["route_config"].(map[string]any)["virtual_hosts"].([]any)[0].(map[string]any)["routes"].([]any)[0].(map[string]any)["route"].(map[string]any)
	if route["cluster"] != EgressGateHopClusterName {
		t.Errorf("sni_ext_proc CONNECT route cluster = %v, want %s", route["cluster"], EgressGateHopClusterName)
	}
	ups := route["upgrade_configs"].([]any)[0].(map[string]any)
	if ups["upgrade_type"] != "CONNECT" {
		t.Errorf("sni_ext_proc upgrade_type = %v", ups["upgrade_type"])
	}
	if _, hasConnectConfig := ups["connect_config"]; hasConnectConfig {
		t.Error("sni_ext_proc upgrade_config must NOT carry connect_config (CONNECT must ride through to egress_gate_hop)")
	}
	// ext_proc must survive on sni_ext_proc (real SNI still policy-checked).
	sawExtProc := false
	for _, f := range hcm["http_filters"].([]any) {
		if f.(map[string]any)["name"] == "envoy.filters.http.ext_proc" {
			sawExtProc = true
		}
	}
	if !sawExtProc {
		t.Error("ext_proc must remain on sni_ext_proc when gated")
	}

	// Gate hop listener: credential_injector with Bearer prefix and
	// filesystem SDS + watched_directory, routing CONNECT to egress_gate.
	var hopListener map[string]any
	for _, raw := range statics["listeners"].([]any) {
		l := raw.(map[string]any)
		if l["name"] == EgressGateHopListenerName {
			hopListener = l
		}
	}
	if hopListener == nil {
		t.Fatal("missing egress_gate_hop listener")
	}
	hopHCM := hopListener["filter_chains"].([]any)[0].(map[string]any)["filters"].([]any)[0].(map[string]any)["typed_config"].(map[string]any)
	filters := hopHCM["http_filters"].([]any)
	ci := filters[0].(map[string]any)
	if ci["name"] != "envoy.filters.http.credential_injector" {
		t.Fatalf("first hop filter = %v, want credential_injector", ci["name"])
	}
	generic := ci["typed_config"].(map[string]any)["credential"].(map[string]any)["typed_config"].(map[string]any)
	if generic["header"] != "Proxy-Authorization" || generic["header_value_prefix"] != "Bearer " {
		t.Errorf("credential_injector header/prefix = %v/%v", generic["header"], generic["header_value_prefix"])
	}
	sdsPath := generic["credential"].(map[string]any)["sds_config"].(map[string]any)["path_config_source"].(map[string]any)
	if sdsPath["path"] != EgressGateTokenDir+"/"+EgressGateSDSFile {
		t.Errorf("SDS path = %v", sdsPath["path"])
	}
	if wd := sdsPath["watched_directory"].(map[string]any)["path"]; wd != EgressGateTokenDir {
		t.Errorf("watched_directory = %v, want %s", wd, EgressGateTokenDir)
	}
	hopRoute := hopHCM["route_config"].(map[string]any)["virtual_hosts"].([]any)[0].(map[string]any)["routes"].([]any)[0].(map[string]any)["route"].(map[string]any)
	if hopRoute["cluster"] != EgressGateClusterName {
		t.Errorf("hop route cluster = %v, want %s", hopRoute["cluster"], EgressGateClusterName)
	}
	// Dynamic access-log path on the hop listener carries the egress field.
	hopLog := hopHCM["access_log"].([]any)[0].(map[string]any)["typed_config"].(map[string]any)["log_format"].(map[string]any)["json_format"].(map[string]any)
	if _, ok := hopLog["egress"]; !ok {
		t.Error("dynamic gate hop access_log must carry the egress dynamic-metadata field")
	}
}
