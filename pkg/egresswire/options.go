package egresswire

import (
	_ "embed"
	"strings"
)

// decisionPointServerOptionsYAML is the decision-point server-options
// payload (options.yaml): the SDK ServerOptions the decision-point binary
// loads via --server-options. It is byte-identical to the payload of the
// canonical deploy/decision-point.yaml ConfigMap (drift-guarded by
// TestParityDecisionPointServerOptions): there is no extproc_port field —
// ext_proc serves on the pod-private Unix domain socket, and the field
// only configures the SDK TCP path — with every remaining SDK ServerOptions
// field spelled out, because ServerOptions replaces defaults wholesale.
//
//go:embed templates/options.yaml
var decisionPointServerOptionsYAML string

// DecisionPointServerOptions returns the canonical decision-point
// server-options payload (options.yaml). Consumers render it into their
// per-pod decision-point-server-options ConfigMap verbatim; any divergence
// is a render bug, not a customization point.
func DecisionPointServerOptions() string {
	return decisionPointServerOptionsYAML
}

// hasServerOptionsFields is a cheap sanity guard used by tests: the payload
// must spell out every SDK ServerOptions field except extproc_port.
func hasServerOptionsFields(payload string) bool {
	for _, field := range []string{
		"metrics_http_port:",
		"max_concurrent_streams:",
		"unready_propagation_delay_seconds:",
		"termination_grace_period_seconds:",
	} {
		if !strings.Contains(payload, field) {
			return false
		}
	}
	// extproc_port may only appear inside comments, never as a YAML key.
	for _, line := range strings.Split(payload, "\n") {
		if strings.HasPrefix(line, "extproc_port") {
			return false
		}
	}
	return true
}
