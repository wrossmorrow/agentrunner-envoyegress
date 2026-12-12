package egresswire

import (
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// extractConfigMapPayload extracts the payload of a `  <key>: |` block
// scalar from a ConfigMap manifest, dedenting by 4 spaces — the same
// slicing `just validate-envoy` performs with awk on
// deploy/envoy/proctor-bootstrap.yaml. The block ends at the first line
// that is neither indented by 4+ spaces nor empty.
func extractConfigMapPayload(t *testing.T, path, key string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	// Trim one trailing newline (the phantom last element of Split); awk's
	// print emits exactly one newline per real line, including the last.
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	marker := "  " + key + ": |"
	var out []string
	inBlock := false
	for _, line := range lines {
		if !inBlock {
			if line == marker {
				inBlock = true
			}
			continue
		}
		switch {
		case strings.HasPrefix(line, "    "):
			out = append(out, strings.TrimPrefix(line, "    "))
		case line == "":
			out = append(out, "")
		default:
			return strings.Join(out, "\n") + "\n"
		}
	}
	// A block running to EOF is legitimate (the envoy.yaml payload is the
	// ConfigMap's last key).
	return strings.Join(out, "\n") + "\n"
}

// TestParityDynamicBootstrapTemplate is the drift guard for the embedded
// dynamic-mode bootstrap: pkg/egresswire's template must stay byte-identical
// to the envoy.yaml payload of the canonical deploy/envoy/proctor-bootstrap.yaml
// (extracted with the same slicing `just validate-envoy` performs). If this
// fails, the two copies have drifted — update pkg/egresswire/templates/
// envoy-bootstrap.yaml from the deploy manifest (or fix the deploy manifest
// upstream of it).
func TestParityDynamicBootstrapTemplate(t *testing.T) {
	want := extractConfigMapPayload(t, "../../deploy/envoy/proctor-bootstrap.yaml", "envoy.yaml")
	got := DynamicBootstrapTemplate()
	if got != want {
		t.Errorf("embedded dynamic bootstrap drifted from deploy/envoy/proctor-bootstrap.yaml payload")
		reportFirstDiff(t, got, want)
	}
}

// TestParityDecisionPointServerOptions is the drift guard for the embedded
// decision-point server-options payload: it must stay byte-identical to the
// options.yaml payload of the canonical deploy/decision-point.yaml.
func TestParityDecisionPointServerOptions(t *testing.T) {
	want := extractConfigMapPayload(t, "../../deploy/decision-point.yaml", "options.yaml")
	got := DecisionPointServerOptions()
	if got != want {
		t.Errorf("embedded decision-point server options drifted from deploy/decision-point.yaml payload")
		reportFirstDiff(t, got, want)
	}
	if !hasServerOptionsFields(got, false) {
		t.Errorf("server-options payload must spell out metrics_http_port, max_concurrent_streams, " +
			"unready_propagation_delay_seconds, termination_grace_period_seconds and carry no extproc_port")
	}
}

// TestParityServerOptionsTCPVariant guards the TCP-mode server-options
// payload (issue #118): DecisionPointServerOptionsForTCP must render the
// UDS field set plus exactly one extproc_port key at the requested port,
// while the UDS payload stays verbatim (byte-identical to the template and
// the deploy manifest, guarded above).
func TestParityServerOptionsTCPVariant(t *testing.T) {
	got, err := DecisionPointServerOptionsForTCP(ExtProcLoopbackPort)
	if err != nil {
		t.Fatalf("DecisionPointServerOptionsForTCP(%d): %v", ExtProcLoopbackPort, err)
	}
	if !hasServerOptionsFields(got, true) {
		t.Errorf("TCP server-options payload must spell out every ServerOptions field and carry extproc_port")
	}
	// Exactly one extproc_port key, at the requested port.
	wantKey := fmt.Sprintf("extproc_port: %d", ExtProcLoopbackPort)
	count := 0
	for _, line := range strings.Split(got, "\n") {
		if strings.HasPrefix(line, "extproc_port") {
			count++
			if line != wantKey {
				t.Errorf("extproc_port key = %q, want %q", line, wantKey)
			}
		}
	}
	if count != 1 {
		t.Errorf("extproc_port key appears %d times, want exactly 1", count)
	}
	// Field parity: the TCP payload's YAML keys are exactly the UDS
	// payload's keys plus extproc_port (comments excluded — the two
	// payloads document different transports).
	if gotKeys, wantKeys := yamlKeys(got), yamlKeys(DecisionPointServerOptions()); !reflect.DeepEqual(gotKeys, append([]string{"extproc_port: " + strconv.Itoa(ExtProcLoopbackPort)}, wantKeys...)) {
		t.Errorf("TCP payload keys = %#v, want %#v", gotKeys, wantKeys)
	}
	// Port validation: the rendered port is parameterized, and invalid
	// ports are refused rather than silently rendered.
	custom, err := DecisionPointServerOptionsForTCP(9999)
	if err != nil || !strings.Contains(custom, "extproc_port: 9999\n") {
		t.Errorf("DecisionPointServerOptionsForTCP(9999) = %q, %v; want a payload pinning 9999", custom, err)
	}
	for _, bad := range []int{0, -1, 65536} {
		if _, err := DecisionPointServerOptionsForTCP(bad); err == nil {
			t.Errorf("DecisionPointServerOptionsForTCP(%d) must fail", bad)
		}
	}
}

// yamlKeys returns the non-comment YAML key lines of a payload, in order
// (trailing newline normalized away).
func yamlKeys(payload string) []string {
	var out []string
	for _, line := range strings.Split(payload, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		out = append(out, trimmed)
	}
	return out
}

// reportFirstDiff prints the first differing line of got vs want to speed
// up drift triage.
func reportFirstDiff(t *testing.T, got, want string) {
	t.Helper()
	gotLines := strings.Split(got, "\n")
	wantLines := strings.Split(want, "\n")
	n := len(gotLines)
	if len(wantLines) > n {
		n = len(wantLines)
	}
	for i := 0; i < n; i++ {
		var g, w string
		if i < len(gotLines) {
			g = gotLines[i]
		}
		if i < len(wantLines) {
			w = wantLines[i]
		}
		if g != w {
			t.Fatalf("first difference at line %d:\n  template: %q\n  deploy:   %q", i+1, g, w)
		}
	}
}
