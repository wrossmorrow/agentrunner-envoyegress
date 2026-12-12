package egresswire

import (
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

func TestRenderStaticBasicShape(t *testing.T) {
	out := mustRenderStatic(t, StaticOptions{
		Domains:      []string{"github.com", "*.example.com"},
		ListenerPort: 0, // default 10000
	})
	if !strings.Contains(out, "socket_address: { address: 127.0.0.1, port_value: 10000 }") {
		t.Error("default loopback listener port 10000 missing")
	}
	if strings.Contains(out, "envoy.filters.http.ext_proc") {
		t.Error("static bootstrap must not carry the ext_proc filter")
	}
	if !strings.Contains(out, "- name: allow-github.com\n") || !strings.Contains(out, "- name: allow-*.example.com\n") {
		t.Error("per-host virtual_hosts missing")
	}
	// Bare host + mandatory-port CONNECT domains.
	if !strings.Contains(out, "domains: ['github.com', 'github.com:443']") {
		t.Error("github.com vhost domains missing bare/port-443 entries")
	}
	if !strings.Contains(out, `'(?i)^github\.com:443$'`) {
		t.Error("github.com CONNECT regex missing mandatory :443 port")
	}
	if !strings.Contains(out, `'(?i)^(?:[A-Za-z0-9-]+\.)+example\.com:443$'`) {
		t.Error("wildcard CONNECT regex wrong")
	}
	// Port-stripping options must stay absent (the header comment discusses
	// them; the YAML keys must not be set).
	if strings.Contains(out, "strip_matching_host_port:") || strings.Contains(out, "strip_any_host_port:") {
		t.Error("static bootstrap must NOT set host/authority port stripping options")
	}
	// Ratified 403 catch-alls.
	if !strings.Contains(out, "deny-all") || !strings.Contains(out, "EGRESS_HOST_NOT_ALLOWED") {
		t.Error("ratified 403 deny-all catch-alls missing")
	}
	if n := strings.Count(out, "x-agentrunner-egress-reason"); n < 3 {
		t.Errorf("expected per-host + deny-all 403 headers, got %d", n)
	}
	// EGR-11 tls-inspect listener with SNI enforcement (server_names carry
	// the bare allowlist domains).
	if !strings.Contains(out, "server_names: ['github.com', '*.example.com']") {
		t.Error("tls-inspect server_names missing allowlist domains")
	}
	if !strings.Contains(out, "port_value: 443") || !strings.Contains(out, "sni_dynamic_forward_proxy") {
		t.Error("tls-inspect sni_dynamic_forward_proxy hop missing")
	}
	// Access log without the dynamic-only egress field.
	if !strings.Contains(out, "%REQ(:METHOD)%") {
		t.Error("static access log missing")
	}
	if strings.Contains(out, "%DYNAMIC_METADATA(egress)%") {
		t.Error("static bootstrap must NOT carry the dynamic-only egress metadata field")
	}
	// Must parse.
	var parsed map[string]any
	if err := yaml.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("static bootstrap is not valid YAML: %v", err)
	}
}

func TestRenderStaticListenerPortAndPins(t *testing.T) {
	out := mustRenderStatic(t, StaticOptions{
		Domains:      []string{"sink.example.com"},
		ListenerPort: 11000,
		EndpointPins: EndpointPins{
			ConnectHTTPS: map[string][]int{"sink.example.com": {8443, 443}}, // 443 must not duplicate
			PlainHTTP:    map[string]PlainHTTPPortPin{"sink.example.com": {Implicit80: false, Ports: []int{8080, 8080}}},
		},
	})
	if !strings.Contains(out, "port_value: 11000 }") {
		t.Error("custom listener port missing")
	}
	if !strings.Contains(out, "domains: ['sink.example.com', 'sink.example.com:443', 'sink.example.com:8443', 'sink.example.com:8080']") {
		t.Error("pinned-port vhost domains wrong (expect 443 deduped, 8443 + 8080 added)")
	}
	if !strings.Contains(out, `'(?i)^sink\.example\.com(:443|:8443)$'`) {
		t.Error("multi-port CONNECT regex wrong")
	}
	if !strings.Contains(out, `'(?i)^sink\.example\.com:8080$'`) {
		t.Error("explicit-only pin must REQUIRE the declared port (no implicit :80)")
	}
	// EGR-11 WARNING note for the pinned non-443 HTTPS port.
	if !strings.Contains(out, "WARNING (EGR-11)") || !strings.Contains(out, "sink.example.com:8443") {
		t.Error("EGR-11 port-remap WARNING note missing")
	}
	// Plain-HTTP allow route present with the :8080-only regex, followed by
	// the per-host deny route.
	if !strings.Contains(out, "allow-sink.example.com-plain-http") {
		t.Error("plain-HTTP allow route missing")
	}
	if !strings.Contains(out, "allow-sink.example.com-plain-http-deny") {
		t.Error("plain-HTTP per-host deny route missing")
	}
}

func TestRenderStaticImplicit80OpensBareAndExplicit80(t *testing.T) {
	out := mustRenderStatic(t, StaticOptions{
		Domains: []string{"sink.example.com"},
		EndpointPins: EndpointPins{
			PlainHTTP: map[string]PlainHTTPPortPin{"sink.example.com": {Implicit80: true, Ports: []int{8080}}},
		},
	})
	if !strings.Contains(out, `'(?i)^sink\.example\.com(?::80|:8080)?$'`) {
		t.Error("implicit-80 host must allow bare host, :80, and :8080")
	}
}

func TestRenderStaticNoPortsPinFailsClosed(t *testing.T) {
	// A PlainHTTP pin with no declared ports and Implicit80=false must
	// render an unsatisfiable :authority regex so the allow route never
	// matches: port 80 is never silently opened (fail closed, per-host 403
	// deny route handles the request).
	out := mustRenderStatic(t, StaticOptions{
		Domains: []string{"sink.example.com"},
		EndpointPins: EndpointPins{
			PlainHTTP: map[string]PlainHTTPPortPin{"sink.example.com": {Implicit80: false}},
		},
	})
	if !strings.Contains(out, `regex: '(?i)^$'`) {
		t.Error("no-ports plain-HTTP pin must render an unsatisfiable authority regex")
	}
	if strings.Contains(out, `(?i)^sink\.example\.com(?::80)?$`) {
		t.Error("no-ports plain-HTTP pin must not open bare host / :80 (fail-open regression)")
	}
	if !strings.Contains(out, "allow-sink.example.com-plain-http-deny") {
		t.Error("per-host plain-HTTP deny route missing")
	}
	var parsed map[string]any
	if err := yaml.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("static bootstrap is not valid YAML: %v", err)
	}
}

func TestRenderStaticGateWiring(t *testing.T) {
	out := mustRenderStatic(t, StaticOptions{
		Domains: []string{"github.com"},
		Gate:    testGateOptions(),
	})
	// node.id/node.cluster for GenericSecretSdsApi.
	if !strings.HasPrefix(out, "node:\n  id: agentrunner-envoy\n  cluster: agentrunner-egress\n") {
		t.Error("gated static bootstrap must open with node.id/node.cluster")
	}
	// Gate clusters.
	if !strings.Contains(out, "- name: egress_gate\n      type: STRICT_DNS") {
		t.Error("egress_gate cluster missing")
	}
	if !strings.Contains(out, "sni: 'egress-gate.egress-gate.svc'") {
		t.Error("egress_gate cluster SNI missing")
	}
	if !strings.Contains(out, "filename: "+EgressGateCADir+"/"+EgressGateCAFile) {
		t.Error("egress_gate pinned CA path missing")
	}
	if !strings.Contains(out, "address: 'egress-gate.egress-gate.svc'\n                      port_value: 8443") {
		t.Error("egress_gate endpoint missing")
	}
	// tls-inspect retargeted to the gate hop with tunneling_config.
	if !strings.Contains(out, "cluster: "+EgressGateHopClusterName) {
		t.Error("gated tls-inspect must forward to egress_gate_hop_cluster")
	}
	if !strings.Contains(out, `hostname: "%REQUESTED_SERVER_NAME%:443"`) {
		t.Error("gated tls-inspect tunneling_config missing")
	}
	if strings.Contains(out, "sni_dynamic_forward_proxy") {
		t.Error("gated static bootstrap must not keep sni_dynamic_forward_proxy")
	}
	// Gate hop listener with credential_injector.
	if !strings.Contains(out, "- name: egress_gate_hop\n") || !strings.Contains(out, "header_value_prefix: \"Bearer \"") {
		t.Error("egress_gate_hop listener with credential_injector missing")
	}
	if !strings.Contains(out, "watched_directory:") {
		t.Error("SDS watched_directory missing")
	}
	var parsed map[string]any
	if err := yaml.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("gated static bootstrap is not valid YAML: %v", err)
	}
}

func TestRenderStaticGateValidationErrors(t *testing.T) {
	for _, tc := range []struct {
		name   string
		gate   GateOptions
		substr string
	}{
		{"no_port", GateOptions{Address: "gate.svc", CAConfigMap: "c"}, "must be host:port"},
		{"ca_required", GateOptions{Address: "gate.svc:8443"}, "egressGateCAConfigMap is required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := RenderStaticBootstrap(StaticOptions{Domains: []string{"a.com"}, Gate: tc.gate}); err == nil || !strings.Contains(err.Error(), tc.substr) {
				t.Fatalf("RenderStaticBootstrap error = %v, want containing %q", err, tc.substr)
			}
		})
	}
	t.Run("bad_listener_port", func(t *testing.T) {
		if _, err := RenderStaticBootstrap(StaticOptions{ListenerPort: 70000}); err == nil {
			t.Fatal("expected listener-port range error")
		}
	})
}

func TestRenderStaticRejectsMalformedHosts(t *testing.T) {
	// 254 characters total (e.g. a 250-char label + ".com"): over the
	// 253-character hostname cap.
	tooLong := strings.Repeat("a", 250) + ".com"
	for _, tc := range []struct {
		name, host, substr string
	}{
		{"empty", "", "must not be empty"},
		{"port_bearing", "example.com:443", "example.com:443"},
		{"path_bearing", "example.com/path", "example.com/path"},
		{"embedded_newline", "example.com\n- name: injected", "example.com"},
		{"embedded_quote", "exa'mple.com", "exa'mple.com"},
		{"comment_char", "example.com # injected", "example.com"},
		{"double_dot_label", "example..com", "example..com"},
		{"trailing_dot", "example.com.", "example.com."},
		{"leading_hyphen_label", "-example.com", "-example.com"},
		{"wildcard_only", "*.", "*"},
		{"too_long_254", tooLong, "253 characters"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := RenderStaticBootstrap(StaticOptions{Domains: []string{"github.com", tc.host}})
			if err == nil || !strings.Contains(err.Error(), tc.substr) {
				t.Fatalf("RenderStaticBootstrap error = %v, want containing %q", err, tc.substr)
			}
		})
	}
}

func TestRenderStaticRejectsMalformedPinHosts(t *testing.T) {
	// Pin keys must be valid hostnames too: a malformed key can't render
	// into route names and can't silently no-op against an unallowlisted
	// spelling.
	if _, err := RenderStaticBootstrap(StaticOptions{
		Domains:      []string{"github.com"},
		EndpointPins: EndpointPins{ConnectHTTPS: map[string][]int{"sink.example.com:8443": {8443}}},
	}); err == nil || !strings.Contains(err.Error(), "EndpointPins.ConnectHTTPS") {
		t.Fatalf("malformed ConnectHTTPS key: error = %v, want mentioning EndpointPins.ConnectHTTPS", err)
	}
	if _, err := RenderStaticBootstrap(StaticOptions{
		Domains:      []string{"github.com"},
		EndpointPins: EndpointPins{PlainHTTP: map[string]PlainHTTPPortPin{"sink.example.com\n# x": {Implicit80: true}}},
	}); err == nil || !strings.Contains(err.Error(), "EndpointPins.PlainHTTP") {
		t.Fatalf("malformed PlainHTTP key: error = %v, want mentioning EndpointPins.PlainHTTP", err)
	}
}

func TestRenderStaticValidHostsRender(t *testing.T) {
	// Valid hosts — including the "*." wildcard spelling — must keep
	// rendering unchanged (the validation must not reject them).
	out := mustRenderStatic(t, StaticOptions{
		Domains: []string{"example.com", "*.example.com", "a-b.c.example.com", "x.io"},
		EndpointPins: EndpointPins{
			ConnectHTTPS: map[string][]int{"example.com": {8443}},
			PlainHTTP:    map[string]PlainHTTPPortPin{"*.example.com": {Implicit80: true}},
		},
	})
	for _, want := range []string{
		"- name: allow-example.com\n",
		"- name: allow-*.example.com\n",
		"- name: allow-example.com-connect\n",
		"- name: allow-*.example.com-plain-http\n",
		"server_names: ['example.com', '*.example.com', 'a-b.c.example.com', 'x.io']",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("valid hosts must still render %q", want)
		}
	}
	var parsed map[string]any
	if err := yaml.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("static bootstrap is not valid YAML: %v", err)
	}
}

// consumerStaticCommentWording pins the YAML comment blocks the static
// bootstrap renders verbatim, word-for-word as the consumer pins them
// (issue #120): the file header attribution, the access-log "GKE Autopilot
// ships container stdout" sentence, and the tls-inspect trade-off wording.
// The rendered bootstrap ships as ConfigMap data verbatim, so every comment
// byte is render-visible: a silent reword here would change the consumer's
// rendered manifests even though the YAML semantics are untouched. Any
// deliberate rewording must be coordinated with the consumer in the same
// change (and the testdata/golden static*.yaml files regenerated).
func TestStaticBootstrapCommentsMatchConsumerWording(t *testing.T) {
	wants := []struct {
		name string
		want string
	}{
		{
			name: "file header attribution",
			want: `# Static Envoy egress bootstrap, generated per deployment by agentrunner
# (static egress mode; EGR-00). Unlike the vendored dynamic-mode bootstrap
# (pkg/render/testdata/envoy-bootstrap.yaml, which delegates every host
# decision to the decision-point ext_proc sidecar), this bootstrap
`,
		},
		{
			name: "access-log stdout sentence",
			want: `                # envoy sidecar keeps readOnlyRootFilesystem: true); GKE
                # Autopilot ships container stdout to Cloud Logging. The same
                # entry is injected into the vendored dynamic-mode bootstrap at
                # render time (see injectEnvoyAccessLog in render.go); the
`,
		},
	}
	gateOpts := testGateOptions()
	variants := map[string]string{
		"plain": mustRenderStatic(t, StaticOptions{Domains: []string{"github.com"}}),
		"gate":  mustRenderStatic(t, StaticOptions{Domains: []string{"github.com"}, Gate: gateOpts}),
	}
	for name, out := range variants {
		for _, w := range wants {
			if !strings.Contains(out, w.want) {
				t.Errorf("%s static bootstrap: %s comment wording drifted from the consumer-pinned text (issue #120)\nwant substring:\n%s", name, w.name, w.want)
			}
		}
	}
	// The tls-inspect trade-off wording is rendered only by the ungated
	// tls-inspect listener (the gated variant hops to egress_gate_hop).
	if !strings.Contains(variants["plain"], `    # Trade-offs (docs/SECURITY.md Pitfall #4): IP-literal HTTPS through the
    # proxy is rejected (RFC 6066 — IP-literal ClientHellos carry no SNI);
    # domain-based HTTPS/HTTP2/gRPC/wss:// need no TLS MITM certificates.
`) {
		t.Error("plain static bootstrap: tls-inspect trade-off wording drifted from the consumer-pinned text (issue #120)")
	}
}

func TestPlainAuthorityRegexVariants(t *testing.T) {
	for _, tc := range []struct {
		name         string
		got, wantStr string
	}{
		{"no_ports_fail_closed", plainAuthorityRegex("h.example.com", false, nil), "(?i)^$"},
		{"only_nonpositive_ports_fail_closed", plainAuthorityRegex("h.example.com", false, []int{0, -1}), "(?i)^$"},
		{"implicit80_false_no_ports_never_opens_80", plainAuthorityRegex("h.example.com", false, []int{}), "(?i)^$"},
		{"single_explicit", plainAuthorityRegex("h.example.com", false, []int{8080}), "(?i)^h\\.example\\.com:8080$"},
		{"multi_explicit", plainAuthorityRegex("h.example.com", false, []int{8080, 9090}), "(?i)^h\\.example\\.com(?::8080|:9090)$"},
		{"implicit80", plainAuthorityRegex("h.example.com", true, []int{8080}), "(?i)^h\\.example\\.com(?::80|:8080)?$"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.wantStr {
				t.Errorf("regex = %q, want %q", tc.got, tc.wantStr)
			}
		})
	}
}
