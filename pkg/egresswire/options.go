package egresswire

import (
	_ "embed"
	"fmt"
	"strings"
	"text/template"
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

// decisionPointServerOptionsTCPTYAML is the TCP-mode variant of the
// server-options payload (issue #118): the same field set as the UDS
// payload above, plus an extproc_port key pinning the SDK TCP listener
// port. It exists because the ExtProcTCP opt-out (SidecarOptions.
// ExtProcTCP) serves ext_proc on a TCP port (bound on all pod interfaces;
// see the payload's own comment), and the SDK TCP
// path has no port to bind otherwise.
//
//go:embed templates/options-tcp.yaml
var decisionPointServerOptionsTCPTYAML string

// decisionPointServerOptionsTCP is the parsed TCP-variant template. Parsed
// once from a static embedded template; a parse error is a code bug, not a
// runtime condition.
var decisionPointServerOptionsTCP = template.Must(
	template.New("options-tcp.yaml").Parse(decisionPointServerOptionsTCPTYAML),
)

// DecisionPointServerOptionsForTCP renders the TCP-mode decision-point
// server-options payload: the same field set as DecisionPointServerOptions
// (the UDS payload, returned verbatim) plus an extproc_port key set to
// port. Render it into the per-pod decision-point-server-options
// ConfigMap whenever SidecarOptions.ExtProcTCP is true — the SDK TCP path
// has no extproc_port to bind otherwise, so a TCP-mode pod served the UDS
// payload never starts its listener. DecisionPointServerOptions() stays
// the UDS payload byte-for-byte; the two payloads diverge only in the
// extproc_port key (and its explanatory comment).
func DecisionPointServerOptionsForTCP(port int) (string, error) {
	if port <= 0 || port > 65535 {
		return "", fmt.Errorf("egresswire: invalid extproc port %d", port)
	}
	var buf strings.Builder
	if err := decisionPointServerOptionsTCP.Execute(
		&buf, struct{ ExtProcPort int }{port},
	); err != nil {
		return "", fmt.Errorf("egresswire: render TCP server options: %w", err)
	}
	return buf.String(), nil
}

// hasServerOptionsFields is a cheap sanity guard used by tests: the payload
// must spell out every SDK ServerOptions field, and wantExtProcPort
// selects whether extproc_port must appear as a YAML key (TCP variant) or
// must be absent (UDS payload — extproc_port only configures the SDK TCP
// path, which UDS mode disables).
func hasServerOptionsFields(payload string, wantExtProcPort bool) bool {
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
	sawExtProcPort := false
	for _, line := range strings.Split(payload, "\n") {
		if strings.HasPrefix(line, "extproc_port") {
			sawExtProcPort = true
		}
	}
	return sawExtProcPort == wantExtProcPort
}
