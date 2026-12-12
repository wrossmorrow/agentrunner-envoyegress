package egresswire

import (
	_ "embed"
	"fmt"

	"sigs.k8s.io/yaml"
)

// dynamicBootstrapYAML is the canonical dynamic-mode Envoy bootstrap: the
// explicit forward-proxy + ext_proc-over-UDS topology with the
// tls_inspect/sni_ext_proc SNI re-check hop. It is byte-identical to the
// envoy.yaml payload of the canonical deploy/envoy/proctor-bootstrap.yaml
// ConfigMap (drift-guarded by TestParityDynamicBootstrapTemplate, which
// extracts the payload with the same slicing `just validate-envoy`
// performs). Do not move or edit deploy/envoy/proctor-bootstrap.yaml; this
// template and the manifest are kept in sync by that drift test instead.
//
// Highlights baked into the template (do not regress):
//   - the decision-point ext_proc cluster targets the pod-private Unix
//     domain socket via a pipe: address (issue #78);
//   - ext_proc runs before dynamic_forward_proxy (denied hosts never
//     trigger an upstream DNS lookup) and failure_mode_allow: false is the
//     fail-closed mapping of failure_mode_deny: true;
//   - the ext_proc grpc_service.timeout and message_timeout (45s) exceed
//     the decision-point escalation hold (default 30s) + margin;
//   - CONNECT tunnels hop through the tls_inspect/sni_ext_proc internal
//     listeners so the real TLS SNI is policy-checked before any upstream
//     dial (issues #76/#78).
//
//go:embed templates/envoy-bootstrap.yaml
var dynamicBootstrapYAML string

// DynamicBootstrapTemplate returns the canonical dynamic-mode Envoy
// bootstrap payload verbatim (the deploy/envoy/proctor-bootstrap.yaml
// envoy.yaml payload). Use RenderDynamicBootstrap for the render-time
// mutations consumers need.
func DynamicBootstrapTemplate() string {
	return dynamicBootstrapYAML
}

// DynamicOptions selects the render-time mutations applied to the
// canonical dynamic-mode bootstrap. Zero value renders the verbatim
// template.
type DynamicOptions struct {
	// InjectAccessLog adds the stdout JSON access_log entry to both
	// HttpConnectionManagers (the outer egress listener and the
	// sni_ext_proc SNI re-check hop), with the %DYNAMIC_METADATA(egress)%
	// caller-identity field (dynamic mode only — the decision-point is
	// the only thing that emits that namespace).
	InjectAccessLog bool
	// ExtProcLoopbackTCP swaps the decision-point ext_proc cluster
	// endpoint from the pod-private Unix domain socket pipe to the legacy
	// loopback TCP literal (127.0.0.1:ExtProcLoopbackPort) for the
	// explicit UDS opt-out. STATIC + typed_extension_protocol_options are
	// kept: the SDK TCP path speaks gRPC exactly like a pipe.
	ExtProcLoopbackTCP bool
	// Gate wires the EGR-01 egress-gate hop (credential_injector) into
	// the SNI re-check chain. Zero value disables gating.
	Gate GateOptions
}

// RenderDynamicBootstrap renders the canonical dynamic-mode Envoy
// bootstrap with the requested render-time mutations, applied in the
// settled order: loopback-TCP ext_proc swap, then access-log injection,
// then egress-gate wiring (the gate hop listener must observe the final
// filter chain). Every mutation fails closed on bootstrap shapes it does
// not understand.
func RenderDynamicBootstrap(opts DynamicOptions) (string, error) {
	payload := dynamicBootstrapYAML
	var err error
	if opts.ExtProcLoopbackTCP {
		if payload, err = switchExtProcEndpointToSocket(payload); err != nil {
			return "", err
		}
	}
	if opts.InjectAccessLog {
		if payload, err = injectEnvoyAccessLog(payload); err != nil {
			return "", err
		}
	}
	if opts.Gate.Enabled() {
		if payload, err = injectEgressGateDynamic(payload, opts.Gate); err != nil {
			return "", err
		}
	}
	return payload, nil
}

// injectEnvoyAccessLog adds the stdout JSON access_log entry to every
// HttpConnectionManager of the dynamic-mode bootstrap and re-marshals the
// result. The canonical template stays verbatim (the parity test guards
// it); the access_log block is injected at render time instead.
//
// Two HCMs are instrumented:
//
//   - the outer "egress" listener (the socket-bound proxy entry point), and
//   - the "sni_ext_proc" internal listener of the SNI re-check hop: it is
//     the hop that evaluates the *real* TLS SNI against policy, so without
//     an access_log there its denials would never appear in Envoy's stdout
//     audit trail — only decision-point logs and the outer tunnel-close
//     event would record them.
func injectEnvoyAccessLog(payload string) (string, error) {
	var bootstrap map[string]any
	if err := yaml.Unmarshal([]byte(payload), &bootstrap); err != nil {
		return "", fmt.Errorf("unmarshal dynamic envoy bootstrap for access_log injection: %w", err)
	}
	statics, ok := bootstrap["static_resources"].(map[string]any)
	if !ok {
		return "", fmt.Errorf("dynamic envoy bootstrap: static_resources missing or not a mapping")
	}
	listeners, ok := statics["listeners"].([]any)
	if !ok {
		return "", fmt.Errorf("dynamic envoy bootstrap: listeners missing or not a list")
	}
	// Select the listeners to instrument by name. The bootstrap carries the
	// tls_inspect/sni_ext_proc internal listeners of the SNI re-check hop
	// next to the outer egress listener; both the outer HCM and the
	// sni_ext_proc HCM need the audit entry (the tls_inspect hop is a
	// tcp_proxy with no HCM and gets no entry).
	byName := map[string]map[string]any{}
	for _, raw := range listeners {
		l, ok := raw.(map[string]any)
		if !ok {
			return "", fmt.Errorf("dynamic envoy bootstrap: listener entry is not a mapping")
		}
		name, _ := l["name"].(string)
		byName[name] = l
	}
	for _, name := range []string{ListenerEgress, ListenerSNIExtProc} {
		listener, ok := byName[name]
		if !ok || listener == nil {
			return "", fmt.Errorf("dynamic envoy bootstrap: missing %s listener", name)
		}
		if err := injectAccessLogIntoHCM(listener, name); err != nil {
			return "", err
		}
	}
	out, err := yaml.Marshal(bootstrap)
	if err != nil {
		return "", fmt.Errorf("re-marshal dynamic envoy bootstrap after access_log injection: %w", err)
	}
	return string(out), nil
}

// injectAccessLogIntoHCM attaches the stdout JSON access_log entry to the
// single HttpConnectionManager of one listener's filter chain, failing
// closed on any shape the injection does not understand.
func injectAccessLogIntoHCM(listener map[string]any, listenerName string) error {
	chains, ok := listener["filter_chains"].([]any)
	if !ok || len(chains) != 1 {
		return fmt.Errorf("dynamic envoy bootstrap: %s listener: expected exactly 1 filter_chain, got %d", listenerName, len(chains))
	}
	chain, ok := chains[0].(map[string]any)
	if !ok {
		return fmt.Errorf("dynamic envoy bootstrap: %s listener: filter_chain[0] is not a mapping", listenerName)
	}
	filters, ok := chain["filters"].([]any)
	if !ok || len(filters) == 0 {
		return fmt.Errorf("dynamic envoy bootstrap: %s listener: filter_chain[0] has no filters", listenerName)
	}
	hcm, ok := filters[0].(map[string]any)
	if !ok {
		return fmt.Errorf("dynamic envoy bootstrap: %s listener: first network filter is not a mapping", listenerName)
	}
	// Fail loudly if the first network filter is not the HCM: on a future
	// template change the filter order could shift, and injecting into the
	// wrong filter would silently lose HCM-level HTTP audit logging.
	if name, _ := hcm["name"].(string); name != "envoy.filters.network.http_connection_manager" {
		return fmt.Errorf("dynamic envoy bootstrap: %s listener: first network filter is %q, expected envoy.filters.network.http_connection_manager", listenerName, name)
	}
	typedConfig, ok := hcm["typed_config"].(map[string]any)
	if !ok {
		return fmt.Errorf("dynamic envoy bootstrap: %s listener: HttpConnectionManager typed_config is not a mapping", listenerName)
	}
	// Fail closed rather than silently discarding a template-configured log
	// sink if the bootstrap ever gains one.
	if _, exists := typedConfig["access_log"]; exists {
		return fmt.Errorf("dynamic envoy bootstrap: %s listener: HttpConnectionManager already declares an access_log; refusing to overwrite it", listenerName)
	}
	typedConfig["access_log"] = []any{stdoutAccessLogEntry(true)}
	return nil
}

// stdoutAccessLogEntry returns the stdout JSON access_log entry the Envoy
// HttpConnectionManager emits in both egress modes (structured access logs
// on container stdout — no extra clusters, no container ports, no
// NetworkPolicy rules, no writable filesystem).
//
// json_format always emits a parseable JSON line: numeric substitutions
// (%RESPONSE_CODE%, %BYTES_*, %DURATION%) render as JSON numbers, string
// substitutions as quoted strings, and any missing/empty substitution
// (e.g. %DYNAMIC_METADATA(egress)% when the decision-point attached no
// caller identity) renders as an empty value rather than breaking the line.
//
// includeEgressMetadata adds the "egress" field carrying the
// decision-point's caller-identity dynamic metadata
// (%DYNAMIC_METADATA(egress)%) in dynamic mode. It is dynamic-only: the
// decision-point never runs in static mode, so the static bootstrap omits
// the field entirely.
func stdoutAccessLogEntry(includeEgressMetadata bool) map[string]any {
	jsonFormat := map[string]any{
		"method":         "%REQ(:METHOD)%",
		"authority":      "%REQ(:AUTHORITY)%",
		"response_code":  "%RESPONSE_CODE%",
		"response_flags": "%RESPONSE_FLAGS%",
		"bytes_received": "%BYTES_RECEIVED%",
		"bytes_sent":     "%BYTES_SENT%",
		"duration":       "%DURATION%",
		"upstream_host":  "%UPSTREAM_HOST%",
	}
	if includeEgressMetadata {
		// The bootstrap's ext_proc filter already accepts the `egress`
		// dynamic-metadata namespace (metadata_options.receiving_namespaces),
		// so the decision-point's caller-identity metadata survives to the
		// log.
		jsonFormat["egress"] = "%DYNAMIC_METADATA(egress)%"
	}
	return map[string]any{
		"name": "envoy.access_loggers.stdout",
		"typed_config": map[string]any{
			"@type": "type.googleapis.com/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog",
			"log_format": map[string]any{
				"json_format": jsonFormat,
			},
		},
	}
}
