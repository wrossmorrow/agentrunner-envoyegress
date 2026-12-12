package egresswire

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"sigs.k8s.io/yaml"
)

// GateOptions configures the EGR-01 outer egress-gate tunneling wiring:
// SNI-validated CONNECT tunnels hop through an internal
// credential-injecting HCM (credential_injector + filesystem SDS) that
// attaches Proxy-Authorization: Bearer <jwt> from a projected
// ServiceAccount token before forwarding the HTTP/2 CONNECT to the
// cluster egress-gate Service.
type GateOptions struct {
	// Address is the host:port of the cluster egress-gate Service. Empty
	// disables egress gating (default off).
	Address string
	// Namespace is the namespace hosting the gate Service. It scopes the
	// UpstreamTlsContext SNI; a namespace embedded in a cluster-scoped
	// Address (<svc>.<ns>.svc...) takes precedence for the SNI (see SNI).
	// Defaults to DefaultEgressGateNamespace when empty.
	Namespace string
	// SNIOverride optionally replaces the derived UpstreamTlsContext SNI
	// (see SNI) for callers whose gate cert SAN differs from the dial name
	// the Address host derives (for example a gate addressed by IP or an
	// external name, or a cert pinned to a custom SAN). When set, it wins
	// over the <svc>.<ns>.svc derivation everywhere the gate SNI is
	// rendered (both the static and dynamic-mode egress_gate clusters).
	SNIOverride string
	// GatePodSelector optionally overrides the podSelector MatchLabels
	// EgressGateRule renders for gate pods (default
	// app.kubernetes.io/name: <Service name derived from the Address
	// host>). The namespace-scoped kubernetes.io/metadata.name selector is
	// always derived from the gate namespace (see SNI) and is not
	// configurable.
	GatePodSelector map[string]string
	// CAConfigMap is the ConfigMap name (in each runner namespace) holding
	// the ca.crt bundle trusted by in-pod Envoy when dialing egress-gate
	// over TLS. Required when Address is non-empty; consumers use it to
	// mount the CA at EgressGateCADir/EgressGateCAFile, which the rendered
	// egress_gate cluster pins as its trusted_ca.
	CAConfigMap string
	// CAFilePath optionally overrides the pinned CA bundle path rendered
	// into the egress_gate cluster's UpstreamTlsContext (default
	// EgressGateCADir + "/" + EgressGateCAFile). Tests use the override to
	// point validation at a real temporary bundle.
	CAFilePath string
	// Audience optionally overrides the projected ServiceAccount token
	// audience for gate auth (default DefaultEgressGateAudience). Consumers
	// project it into the egress-gate-token volume the Kubernetes builders
	// emit when Enabled().
	Audience string
}

// Enabled reports whether egress-gate tunneling (EGR-01) is configured.
func (g GateOptions) Enabled() bool {
	return strings.TrimSpace(g.Address) != ""
}

// ParseTarget validates and splits Address into host and port, requiring
// CAConfigMap whenever gating is enabled (the egress_gate cluster pins the
// CA bundle as its trusted_ca, so a gate address without a CA is a
// misconfiguration, not a rendering choice).
func (g GateOptions) ParseTarget() (host string, port int, err error) {
	addr := strings.TrimSpace(g.Address)
	h, pStr, splitErr := net.SplitHostPort(addr)
	if splitErr != nil || strings.TrimSpace(h) == "" {
		return "", 0, fmt.Errorf("egressGateAddress %q must be host:port", g.Address)
	}
	p, convErr := strconv.Atoi(pStr)
	if convErr != nil || p <= 0 || p > 65535 {
		return "", 0, fmt.Errorf("egressGateAddress %q has invalid port %q", g.Address, pStr)
	}
	if strings.TrimSpace(g.CAConfigMap) == "" {
		return "", 0, fmt.Errorf("egressGateCAConfigMap is required when egressGateAddress (%q) is set", g.Address)
	}
	return strings.TrimSpace(h), p, nil
}

// selectorNamespace returns the namespace the egress-gate lives in: when
// the Address host is a cluster service DNS name (<svc>.<ns>.svc...), its
// namespace component wins (so an address pointing at a gate deployed
// outside Namespace is still reachable), otherwise the configured
// Namespace (defaulted to DefaultEgressGateNamespace) applies. The
// UpstreamTlsContext SNI derives from this single derivation so it can
// never disagree with the namespace the gate is actually looked up in.
func (g GateOptions) selectorNamespace() string {
	if host, _, err := g.ParseTarget(); err == nil {
		if ns := clusterServiceNamespace(host); ns != "" {
			return ns
		}
	}
	if ns := strings.TrimSpace(g.Namespace); ns != "" {
		return ns
	}
	return DefaultEgressGateNamespace
}

// SNI returns the UpstreamTlsContext SNI for the egress_gate cluster:
// <svc>.<ns>.svc, where <svc> is the Service name derived from the first
// DNS label of the Address host and <ns> is the selector namespace
// (selectorNamespace). The derivation therefore always agrees with the
// dial target: a gate deployed as edge-proxy.gate-ns.svc:9443 renders
// edge-proxy.gate-ns.svc, never a hard-coded egress-gate.<ns>.svc (whose
// SAN would never match and every tunnel would fail TLS verification —
// fail closed but dead on arrival). SNIOverride wins for callers whose
// cert SAN differs from the dial name. An unparseable Address (including
// the empty address) falls back to
// DefaultEgressGateServiceName.DefaultEgressGateNamespace; IP-addressed
// gates (v4, bare v6, trailing-dot v4, zone-scoped v6) fall back the same
// way, since an IP host has no <svc> component to derive.
func (g GateOptions) SNI() string {
	if o := strings.TrimSpace(g.SNIOverride); o != "" {
		return o
	}
	return fmt.Sprintf("%s.%s.svc", g.gateServiceName(), g.selectorNamespace())
}

// gateServiceName returns the gate Service name: the first DNS label of
// the Address host, or DefaultEgressGateServiceName when the Address is
// unparseable or the host is an IP address (neither case has a Service
// name to derive: an IP host like 10.96.5.4 must not flow its first
// dot-segment "10" into an SNI/podSelector that matches nothing). IP
// hosts include the spellings net.ParseIP itself rejects — trailing-dot
// v4 literals (10.96.5.4. and 10.96.5.4..) and zone-scoped v6
// (fe80::1%eth0) — so the host is normalized (all trailing dots trimmed)
// before the ParseIP check, and hosts containing ':' or '%' (never
// DNS Service-name characters) fall back too. The derived label must also
// be a valid Kubernetes label value (non-empty, <=63 chars, alphanumeric
// start/end, interior [a-z0-9._-]); an invalid label would render a
// podSelector matchLabels the API server rejects, so anything outside
// those bounds falls back to DefaultEgressGateServiceName. The label is
// the <svc> component of the cluster-service DNS spellings
// clusterServiceNamespace/clusterServiceName parse.
func (g GateOptions) gateServiceName() string {
	host, _, err := g.ParseTarget()
	host = strings.TrimRight(host, ".")
	if err != nil || net.ParseIP(host) != nil || strings.ContainsAny(host, ":%") {
		return DefaultEgressGateServiceName
	}
	name := clusterServiceName(host)
	if !validLabelValue(name) {
		return DefaultEgressGateServiceName
	}
	return name
}

// validLabelValue reports whether s is a valid Kubernetes label value:
// at most 63 characters, starting and ending alphanumeric, with only
// [a-z0-9._-] in between (empty is invalid).
func validLabelValue(s string) bool {
	if s == "" || len(s) > 63 {
		return false
	}
	alnum := func(c byte) bool {
		return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case i == 0 || i == len(s)-1:
			if !alnum(c) {
				return false
			}
		case !alnum(c) && c != '-' && c != '_' && c != '.':
			return false
		}
	}
	return true
}

// gatePodSelector returns the EgressGateRule podSelector MatchLabels:
// GatePodSelector verbatim when set (copied, so callers cannot mutate the
// options through the rendered rule), otherwise the default
// app.kubernetes.io/name: <gateServiceName>.
func (g GateOptions) gatePodSelector() map[string]string {
	if len(g.GatePodSelector) > 0 {
		out := make(map[string]string, len(g.GatePodSelector))
		for k, v := range g.GatePodSelector {
			out[k] = v
		}
		return out
	}
	return map[string]string{"app.kubernetes.io/name": g.gateServiceName()}
}

// AudienceValue returns the projected ServiceAccount token audience for
// gate auth: the configured Audience when set, otherwise
// DefaultEgressGateAudience.
func (g GateOptions) AudienceValue() string {
	if ns := strings.TrimSpace(g.Audience); ns != "" {
		return ns
	}
	return DefaultEgressGateAudience
}

// caFilePath returns the rendered trusted_ca filename.
func (g GateOptions) caFilePath() string {
	if p := strings.TrimSpace(g.CAFilePath); p != "" {
		return p
	}
	return EgressGateCADir + "/" + EgressGateCAFile
}

// GateSDSDocument returns the composed Envoy filesystem-SDS
// DiscoveryResponse document consumers project alongside the projected
// ServiceAccount token (EgressGateTokenDir/EgressGateSDSFile). Envoy's
// filesystem SDS parses the path as a DiscoveryResponse (not a raw JWT),
// and watched_directory on EgressGateTokenDir triggers reloads whenever
// kubelet rotates the projected token. Consumers add it to the bootstrap
// ConfigMap under key EgressGateSDSFile when GateOptions.Enabled().
func GateSDSDocument() string {
	return fmt.Sprintf(`resources:
  - "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret
    name: %s
    generic_secret:
      secret:
        filename: %s/%s
`, EgressGateSecretName, EgressGateTokenDir, EgressGateTokenFile)
}

// buildEgressGateClustersYAML renders the egress_gate_hop_cluster (internal
// address) and egress_gate (STRICT_DNS, V4_ONLY, HTTP/2, UpstreamTlsContext)
// cluster YAML entries for the static-mode Envoy bootstrap.
func (g GateOptions) buildClustersYAML() (string, error) {
	host, port, err := g.ParseTarget()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(`    # EGR-01 (1B-Gate): internal cluster carrying SNI-checked tunnels from
    # tls-inspect into the %s credential-injecting HCM.
    - name: %s
      type: STATIC
      connect_timeout: 1s
      load_assignment:
        cluster_name: %s
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    envoy_internal_address:
                      server_listener_name: %s
    # EGR-01 (1B-Gate): outer stateless egress-gate Service (TLS, HTTP/2).
    - name: %s
      type: STRICT_DNS
      dns_lookup_family: V4_ONLY
      connect_timeout: 5s
      typed_extension_protocol_options:
        envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
          "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
          explicit_http_config:
            http2_protocol_options: {}
      transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
          sni: %s
          common_tls_context:
            validation_context:
              trusted_ca:
                filename: %s
      load_assignment:
        cluster_name: %s
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address:
                      address: %s
                      port_value: %d
`,
		EgressGateHopListenerName,
		EgressGateHopClusterName,
		EgressGateHopClusterName,
		EgressGateHopListenerName,
		EgressGateClusterName,
		yamlSingleQuoted(g.SNI()),
		g.caFilePath(),
		EgressGateClusterName,
		yamlSingleQuoted(host),
		port,
	), nil
}

// buildHopListenerYAML renders the egress_gate_hop internal HCM listener
// for static mode: injects Proxy-Authorization: Bearer <jwt> from the
// projected ServiceAccount token via credential_injector + filesystem SDS
// (watched_directory rotation) and forwards the HTTP/2 CONNECT
// end-to-end to the egress_gate cluster (no connect_config: egress-gate is
// itself a CONNECT proxy and authenticates the tunnel via
// Proxy-Authorization).
func buildHopListenerYAML() string {
	return fmt.Sprintf(`    # EGR-01 (1B-Gate): internal HCM that injects the projected SA JWT as
    # Proxy-Authorization via credential_injector (filesystem SDS + directory
    # watch for kubelet token rotation) and proxies the HTTP/2 CONNECT
    # end-to-end to egress-gate (no connect_config: egress-gate is itself a
    # CONNECT proxy and authenticates the tunnel via Proxy-Authorization).
    - name: %s
      internal_listener: {}
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: %s
                access_log:
                  - name: envoy.access_loggers.stdout
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog
                      log_format:
                        json_format:
                          method: '%%REQ(:METHOD)%%'
                          authority: '%%REQ(:AUTHORITY)%%'
                          response_code: '%%RESPONSE_CODE%%'
                          response_flags: '%%RESPONSE_FLAGS%%'
                          bytes_received: '%%BYTES_RECEIVED%%'
                          bytes_sent: '%%BYTES_SENT%%'
                          duration: '%%DURATION%%'
                          upstream_host: '%%UPSTREAM_HOST%%'
                upgrade_configs:
                  - upgrade_type: "CONNECT"
                http_filters:
                  - name: envoy.filters.http.credential_injector
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.credential_injector.v3.CredentialInjector
                      overwrite: true
                      credential:
                        name: envoy.http.injected_credentials.generic
                        typed_config:
                          "@type": type.googleapis.com/envoy.extensions.http.injected_credentials.generic.v3.Generic
                          header: Proxy-Authorization
                          # header_value_prefix is the upstream Generic field
                          # the gate requires ("Bearer " scheme).
                          header_value_prefix: "Bearer "
                          credential:
                            name: %s
                            sds_config:
                              path_config_source:
                                path: %s/%s
                                watched_directory:
                                  path: %s
                  - name: envoy.filters.http.router
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
                route_config:
                  name: %s
                  virtual_hosts:
                    - name: %s
                      domains: ["*"]
                      routes:
                        - match:
                            connect_matcher: {}
                          route:
                            cluster: %s
                            upgrade_configs:
                              - upgrade_type: "CONNECT"
`,
		EgressGateHopListenerName,
		EgressGateHopListenerName,
		EgressGateSecretName,
		EgressGateTokenDir,
		EgressGateSDSFile,
		EgressGateTokenDir,
		EgressGateHopListenerName,
		EgressGateClusterName,
		EgressGateClusterName,
	)
}

// Scope note (intentional, per EGR-01 review): only CONNECT/HTTPS tunnels
// transit the gate. Plain-HTTP absolute-form requests still bypass it —
// dynamic mode keeps the prefix-/ route to dynamic_forward_proxy_cluster
// and static mode routes http://-pinned hosts the same way — so they never
// see the credential_injector hop. The gate is the credential-tunnel
// choke point, not a choke point for every request.
//
// injectEgressGateDynamic mutates the rendered dynamic-mode Envoy bootstrap
// to route SNI-validated CONNECT tunnels from sni_ext_proc through
// egress_gate_hop_cluster -> egress_gate_hop (credential_injector) ->
// egress_gate. The canonical template stays verbatim (the parity test
// guards it).
func injectEgressGateDynamic(payload string, g GateOptions) (string, error) {
	host, port, err := g.ParseTarget()
	if err != nil {
		return "", err
	}
	var bootstrap map[string]any
	if err := yaml.Unmarshal([]byte(payload), &bootstrap); err != nil {
		return "", fmt.Errorf("unmarshal dynamic envoy bootstrap for egress-gate injection: %w", err)
	}
	// Envoy's GenericSecretSdsApi (used by credential_injector's filesystem
	// SDS) requires node.id and node.cluster in the bootstrap.
	if _, hasNode := bootstrap["node"]; !hasNode {
		bootstrap["node"] = map[string]any{
			"id":      "agentrunner-envoy",
			"cluster": "agentrunner-egress",
		}
	}
	statics, ok := bootstrap["static_resources"].(map[string]any)
	if !ok {
		return "", fmt.Errorf("dynamic envoy bootstrap: static_resources missing or not a mapping")
	}
	clusters, ok := statics["clusters"].([]any)
	if !ok {
		return "", fmt.Errorf("dynamic envoy bootstrap: clusters missing or not a list")
	}
	listeners, ok := statics["listeners"].([]any)
	if !ok {
		return "", fmt.Errorf("dynamic envoy bootstrap: listeners missing or not a list")
	}

	// Append egress_gate_hop_cluster and egress_gate clusters.
	clusters = append(clusters,
		map[string]any{
			"name":            EgressGateHopClusterName,
			"type":            "STATIC",
			"connect_timeout": "1s",
			"load_assignment": map[string]any{
				"cluster_name": EgressGateHopClusterName,
				"endpoints": []any{
					map[string]any{
						"lb_endpoints": []any{
							map[string]any{
								"endpoint": map[string]any{
									"address": map[string]any{
										"envoy_internal_address": map[string]any{
											"server_listener_name": EgressGateHopListenerName,
										},
									},
								},
							},
						},
					},
				},
			},
		},
		map[string]any{
			"name":              EgressGateClusterName,
			"type":              "STRICT_DNS",
			"dns_lookup_family": "V4_ONLY",
			"connect_timeout":   "5s",
			"typed_extension_protocol_options": map[string]any{
				"envoy.extensions.upstreams.http.v3.HttpProtocolOptions": map[string]any{
					"@type": "type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions",
					"explicit_http_config": map[string]any{
						"http2_protocol_options": map[string]any{},
					},
				},
			},
			"transport_socket": map[string]any{
				"name": "envoy.transport_sockets.tls",
				"typed_config": map[string]any{
					"@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext",
					"sni":   g.SNI(),
					"common_tls_context": map[string]any{
						"validation_context": map[string]any{
							"trusted_ca": map[string]any{
								"filename": g.caFilePath(),
							},
						},
					},
				},
			},
			"load_assignment": map[string]any{
				"cluster_name": EgressGateClusterName,
				"endpoints": []any{
					map[string]any{
						"lb_endpoints": []any{
							map[string]any{
								"endpoint": map[string]any{
									"address": map[string]any{
										"socket_address": map[string]any{
											"address":    host,
											"port_value": port,
										},
									},
								},
							},
						},
					},
				},
			},
		},
	)
	statics["clusters"] = clusters

	// Retarget sni_ext_proc's CONNECT route from dynamic_forward_proxy_cluster
	// to egress_gate_hop_cluster (keeping ext_proc intact so the real SNI is
	// still policy-checked before reaching egress_gate_hop, and omitting
	// connect_config so CONNECT rides through to egress_gate_hop).
	retargeted := false
	for _, raw := range listeners {
		l, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if name, _ := l["name"].(string); name != ListenerSNIExtProc {
			continue
		}
		if err := retargetSNIExtProcToGateHop(l); err != nil {
			return "", err
		}
		retargeted = true
		break
	}
	if !retargeted {
		return "", fmt.Errorf("dynamic envoy bootstrap: missing %s listener for egress-gate wiring", ListenerSNIExtProc)
	}

	// Append the egress_gate_hop internal listener (access_log +
	// credential_injector, with the egress dynamic-metadata field).
	listeners = append(listeners, buildEgressGateHopListenerObject(true))
	statics["listeners"] = listeners

	out, err := yaml.Marshal(bootstrap)
	if err != nil {
		return "", fmt.Errorf("re-marshal dynamic envoy bootstrap after egress-gate injection: %w", err)
	}
	return string(out), nil
}

// retargetSNIExtProcToGateHop rewires the sni_ext_proc listener in place:
// drop dynamic_forward_proxy from its http_filters (no in-pod upstream DNS
// lookup before egress_gate_hop) and point its CONNECT route at
// egress_gate_hop_cluster with a plain CONNECT upgrade_config (no
// connect_config: {}, which would terminate the CONNECT before
// egress_gate_hop sees it).
func retargetSNIExtProcToGateHop(listener map[string]any) error {
	chains, ok := listener["filter_chains"].([]any)
	if !ok || len(chains) != 1 {
		return fmt.Errorf("dynamic envoy bootstrap: %s: expected 1 filter_chain, got %d", ListenerSNIExtProc, len(chains))
	}
	chain, ok := chains[0].(map[string]any)
	if !ok {
		return fmt.Errorf("dynamic envoy bootstrap: %s: filter_chain[0] not a mapping", ListenerSNIExtProc)
	}
	filters, ok := chain["filters"].([]any)
	if !ok || len(filters) == 0 {
		return fmt.Errorf("dynamic envoy bootstrap: %s: no filters", ListenerSNIExtProc)
	}
	hcm, ok := filters[0].(map[string]any)
	if !ok {
		return fmt.Errorf("dynamic envoy bootstrap: %s: filter[0] not a mapping", ListenerSNIExtProc)
	}
	tc, ok := hcm["typed_config"].(map[string]any)
	if !ok {
		return fmt.Errorf("dynamic envoy bootstrap: %s: typed_config not a mapping", ListenerSNIExtProc)
	}
	// Drop dynamic_forward_proxy from sni_ext_proc's http_filters so no
	// in-pod upstream DNS lookup is attempted before egress_gate_hop.
	if httpFilters, ok := tc["http_filters"].([]any); ok {
		kept := make([]any, 0, len(httpFilters))
		for _, f := range httpFilters {
			fm, ok := f.(map[string]any)
			if ok && fm["name"] == "envoy.filters.http.dynamic_forward_proxy" {
				continue
			}
			kept = append(kept, f)
		}
		tc["http_filters"] = kept
	}
	rc, ok := tc["route_config"].(map[string]any)
	if !ok {
		return fmt.Errorf("dynamic envoy bootstrap: %s: route_config not a mapping", ListenerSNIExtProc)
	}
	vhosts, ok := rc["virtual_hosts"].([]any)
	if !ok || len(vhosts) == 0 {
		return fmt.Errorf("dynamic envoy bootstrap: %s: virtual_hosts missing", ListenerSNIExtProc)
	}
	vh, ok := vhosts[0].(map[string]any)
	if !ok {
		return fmt.Errorf("dynamic envoy bootstrap: %s: virtual_hosts[0] not a mapping", ListenerSNIExtProc)
	}
	routes, ok := vh["routes"].([]any)
	if !ok || len(routes) == 0 {
		return fmt.Errorf("dynamic envoy bootstrap: %s: routes missing", ListenerSNIExtProc)
	}
	r0, ok := routes[0].(map[string]any)
	if !ok {
		return fmt.Errorf("dynamic envoy bootstrap: %s: routes[0] not a mapping", ListenerSNIExtProc)
	}
	routeAction, ok := r0["route"].(map[string]any)
	if !ok {
		return fmt.Errorf("dynamic envoy bootstrap: %s: routes[0].route not a mapping", ListenerSNIExtProc)
	}
	routeAction["cluster"] = EgressGateHopClusterName
	// End-to-end CONNECT upgrade to egress_gate_hop (no connect_config: {}
	// which would terminate the CONNECT before egress_gate_hop sees it).
	routeAction["upgrade_configs"] = []any{
		map[string]any{
			"upgrade_type": "CONNECT",
		},
	}
	return nil
}

// buildEgressGateHopListenerObject returns the egress_gate_hop internal
// listener as a Go map for the dynamic-mode (YAML re-marshal) injection
// path. includeEgressMetadata adds the %DYNAMIC_METADATA(egress)% access-log
// field (dynamic mode only).
func buildEgressGateHopListenerObject(includeEgressMetadata bool) map[string]any {
	return map[string]any{
		"name":              EgressGateHopListenerName,
		"internal_listener": map[string]any{},
		"filter_chains": []any{
			map[string]any{
				"filters": []any{
					map[string]any{
						"name": "envoy.filters.network.http_connection_manager",
						"typed_config": map[string]any{
							"@type":       "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager",
							"stat_prefix": EgressGateHopListenerName,
							"access_log":  []any{stdoutAccessLogEntry(includeEgressMetadata)},
							"upgrade_configs": []any{
								map[string]any{"upgrade_type": "CONNECT"},
							},
							"http_filters": []any{
								map[string]any{
									"name": "envoy.filters.http.credential_injector",
									"typed_config": map[string]any{
										"@type":     "type.googleapis.com/envoy.extensions.filters.http.credential_injector.v3.CredentialInjector",
										"overwrite": true,
										"credential": map[string]any{
											"name": "envoy.http.injected_credentials.generic",
											"typed_config": map[string]any{
												"@type":  "type.googleapis.com/envoy.extensions.http.injected_credentials.generic.v3.Generic",
												"header": "Proxy-Authorization",
												// header_value_prefix: the gate requires the
												// "Bearer " scheme — keep (see the static-mode copy).
												"header_value_prefix": "Bearer ",
												"credential": map[string]any{
													"name": EgressGateSecretName,
													"sds_config": map[string]any{
														"path_config_source": map[string]any{
															"path": EgressGateTokenDir + "/" + EgressGateSDSFile,
															"watched_directory": map[string]any{
																"path": EgressGateTokenDir,
															},
														},
													},
												},
											},
										},
									},
								},
								map[string]any{
									"name": "envoy.filters.http.router",
									"typed_config": map[string]any{
										"@type": "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router",
									},
								},
							},
							"route_config": map[string]any{
								"name": EgressGateHopListenerName,
								"virtual_hosts": []any{
									map[string]any{
										"name":    EgressGateClusterName,
										"domains": []any{"*"},
										"routes": []any{
											map[string]any{
												"match": map[string]any{
													"connect_matcher": map[string]any{},
												},
												"route": map[string]any{
													"cluster": EgressGateClusterName,
													"upgrade_configs": []any{
														map[string]any{
															"upgrade_type": "CONNECT",
														},
													},
												},
											},
										},
									},
								},
							},
						},
					},
				},
			},
		},
	}
}

// clusterServiceName returns the Service name component of a host: the
// first DNS label, normalized exactly like clusterServiceNamespace parses
// it (lowercased, trailing dot trimmed). Callers pair it with
// clusterServiceNamespace (or GateOptions.gateServiceName) so the SNI and
// the NetPol selector derive from one spelling of the dial target.
func clusterServiceName(host string) string {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if i := strings.IndexByte(host, '.'); i >= 0 {
		return host[:i]
	}
	return host
}

// clusterServiceNamespace returns the namespace component of a host that is
// a cluster service DNS name, or "" when the host is not cluster-scoped.
// Supported spellings (a trailing-dot FQDN form like gw.ns.svc.cluster.local.
// is normalized first):
//
//   - <svc>.<ns>.svc[.<cluster-domain>...] — the canonical form, with any
//     number of trailing cluster-domain labels (e.g.
//     gw.agentrunner-egress.svc.cluster.local);
//   - <svc>.<ns>.svc — the bare three-label form without a trailing cluster
//     domain ("svc" is the last label).
//
// Matching is positional: for the canonical form parts[len-3] must be
// exactly "svc" and the namespace label parts[len-4] must be non-empty; for
// the bare form parts[2] must be "svc" and parts[1] must be non-empty.
// Spellings where "svc" is not in the suffix position — e.g. a single-label
// cluster domain like gw.ns.svc.local — are NOT recognized and return ""
// (the host is then treated as external).
func clusterServiceNamespace(host string) string {
	parts := strings.Split(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), "."), ".")
	if len(parts) == 3 {
		if parts[2] == "svc" && parts[1] != "" {
			return parts[1]
		}
		return ""
	}
	if len(parts) < 4 || parts[len(parts)-3] != "svc" || parts[len(parts)-4] == "" {
		return ""
	}
	return parts[len(parts)-4]
}
