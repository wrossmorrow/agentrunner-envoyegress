package egresswire

import (
	"fmt"
	"strings"

	"sigs.k8s.io/yaml"
)

// switchExtProcEndpointToSocket rewrites the dynamic-mode bootstrap's
// decision-point ext_proc cluster endpoint from the pod-private Unix
// domain socket pipe (pipe: /var/run/decision-point/extproc.sock — the
// default, verbatim from the canonical template) to the legacy loopback
// TCP literal (socket_address 127.0.0.1:ExtProcLoopbackPort) rendered for
// the explicit UDS opt-out. STATIC + typed_extension_protocol_options are
// kept: the SDK TCP path speaks gRPC exactly like a pipe. The substitution
// fails closed on any shape it does not recognize (a template change that
// moves or reshapes the endpoint must not silently render a TCP cluster
// pointing at nothing).
func switchExtProcEndpointToSocket(payload string) (string, error) {
	var bootstrap map[string]any
	if err := yaml.Unmarshal([]byte(payload), &bootstrap); err != nil {
		return "", fmt.Errorf("unmarshal dynamic envoy bootstrap for ext_proc socket swap: %w", err)
	}
	statics, ok := bootstrap["static_resources"].(map[string]any)
	if !ok {
		return "", fmt.Errorf("dynamic envoy bootstrap: static_resources missing or not a mapping")
	}
	clusters, ok := statics["clusters"].([]any)
	if !ok {
		return "", fmt.Errorf("dynamic envoy bootstrap: clusters missing or not a list")
	}
	var dpCluster map[string]any
	for _, raw := range clusters {
		c, ok := raw.(map[string]any)
		if !ok {
			return "", fmt.Errorf("dynamic envoy bootstrap: cluster entry is not a mapping")
		}
		if name, _ := c["name"].(string); name == ClusterDecisionPoint {
			dpCluster = c
			break
		}
	}
	if dpCluster == nil {
		return "", fmt.Errorf("dynamic envoy bootstrap: missing %s ext_proc cluster", ClusterDecisionPoint)
	}
	loadAssignment, ok := dpCluster["load_assignment"].(map[string]any)
	if !ok {
		return "", fmt.Errorf("dynamic envoy bootstrap: %s cluster: load_assignment missing or not a mapping", ClusterDecisionPoint)
	}
	endpointGroups, ok := loadAssignment["endpoints"].([]any)
	if !ok || len(endpointGroups) != 1 {
		return "", fmt.Errorf("dynamic envoy bootstrap: %s cluster: expected exactly 1 endpoint group, got %d", ClusterDecisionPoint, len(endpointGroups))
	}
	group, ok := endpointGroups[0].(map[string]any)
	if !ok {
		return "", fmt.Errorf("dynamic envoy bootstrap: %s cluster: endpoint group is not a mapping", ClusterDecisionPoint)
	}
	lbEndpoints, ok := group["lb_endpoints"].([]any)
	if !ok || len(lbEndpoints) != 1 {
		return "", fmt.Errorf("dynamic envoy bootstrap: %s cluster: expected exactly 1 lb_endpoint, got %d", ClusterDecisionPoint, len(lbEndpoints))
	}
	lbEndpoint, ok := lbEndpoints[0].(map[string]any)
	if !ok {
		return "", fmt.Errorf("dynamic envoy bootstrap: %s cluster: lb_endpoint is not a mapping", ClusterDecisionPoint)
	}
	endpoint, ok := lbEndpoint["endpoint"].(map[string]any)
	if !ok {
		return "", fmt.Errorf("dynamic envoy bootstrap: %s cluster: endpoint is not a mapping", ClusterDecisionPoint)
	}
	address, ok := endpoint["address"].(map[string]any)
	if !ok {
		return "", fmt.Errorf("dynamic envoy bootstrap: %s cluster: endpoint address is not a mapping", ClusterDecisionPoint)
	}
	// Fail closed unless the endpoint is the expected pipe literal.
	pipe, ok := address["pipe"].(map[string]any)
	if !ok {
		return "", fmt.Errorf("dynamic envoy bootstrap: %s cluster: expected a pipe endpoint, got %v", ClusterDecisionPoint, address)
	}
	if pipe["path"] != DecisionPointExtProcUDSPath {
		return "", fmt.Errorf("dynamic envoy bootstrap: %s cluster: expected pipe %s, got %v", ClusterDecisionPoint, DecisionPointExtProcUDSPath, pipe)
	}
	endpoint["address"] = map[string]any{
		"socket_address": map[string]any{
			"address":    "127.0.0.1",
			"port_value": ExtProcLoopbackPort,
		},
	}
	out, err := yaml.Marshal(bootstrap)
	if err != nil {
		return "", fmt.Errorf("re-marshal dynamic envoy bootstrap after ext_proc socket swap: %w", err)
	}
	// Post-check: the swap must have taken, and no pipe ext_proc endpoint
	// may survive (fail-closed guard against a silent re-marshal surprise).
	if !strings.Contains(string(out), fmt.Sprintf("port_value: %d", ExtProcLoopbackPort)) || !strings.Contains(string(out), "127.0.0.1") {
		return "", fmt.Errorf("swapped envoy bootstrap lost the 127.0.0.1:%d ext_proc endpoint", ExtProcLoopbackPort)
	}
	if strings.Contains(string(out), DecisionPointExtProcUDSPath) {
		return "", fmt.Errorf("swapped envoy bootstrap still carries the ext_proc pipe path %s", DecisionPointExtProcUDSPath)
	}
	return string(out), nil
}
