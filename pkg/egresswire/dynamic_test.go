package egresswire

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// testGateOptions is the deterministic gate configuration used by the
// golden and structural tests (default CA path, so rendered output is
// stable and environment-independent).
func testGateOptions() GateOptions {
	return GateOptions{
		Address:     "egress-gate.egress-gate.svc:8443",
		CAConfigMap: "egress-gate-ca",
	}
}

func mustRender(t *testing.T, opts DynamicOptions) string {
	t.Helper()
	out, err := RenderDynamicBootstrap(opts)
	if err != nil {
		t.Fatalf("RenderDynamicBootstrap(%+v): %v", opts, err)
	}
	return out
}

func mustRenderStatic(t *testing.T, opts StaticOptions) string {
	t.Helper()
	out, err := RenderStaticBootstrap(opts)
	if err != nil {
		t.Fatalf("RenderStaticBootstrap(%+v): %v", opts, err)
	}
	return out
}

// goldenVariants returns every rendered variant that gets a golden file.
func goldenVariants(t *testing.T) []struct {
	name string
	yaml string
} {
	return []struct {
		name string
		yaml string
	}{
		{"dynamic-access-log", mustRender(t, DynamicOptions{InjectAccessLog: true})},
		{"dynamic-access-log-gate", mustRender(t, DynamicOptions{InjectAccessLog: true, Gate: testGateOptions()})},
		{"dynamic-extproc-tcp", mustRender(t, DynamicOptions{ExtProcLoopbackTCP: true})},
		{"static", mustRenderStatic(t, StaticOptions{Domains: []string{"github.com", "api.github.com", "*.example.com"}})},
		{"static-gate", mustRenderStatic(t, StaticOptions{
			Domains: []string{"github.com", "api.github.com"},
			EndpointPins: EndpointPins{
				ConnectHTTPS: map[string][]int{"api.github.com": {8443}},
				PlainHTTP:    map[string]PlainHTTPPortPin{"github.com": {Implicit80: true}},
			},
			Gate: testGateOptions(),
		})},
	}
}

// TestGoldenRenderedVariants compares each rendered variant against the
// golden files under testdata/golden. Update them deliberately with:
//
//	EGRESSWIRE_UPDATE_GOLDEN=1 go test ./pkg/egresswire/ -run Golden
func TestGoldenRenderedVariants(t *testing.T) {
	for _, v := range goldenVariants(t) {
		v := v
		t.Run(v.name, func(t *testing.T) {
			goldenPath := filepath.Join("testdata", "golden", v.name+".yaml")
			if os.Getenv("EGRESSWIRE_UPDATE_GOLDEN") == "1" {
				if err := os.MkdirAll(filepath.Dir(goldenPath), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(goldenPath, []byte(v.yaml), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(goldenPath)
			if err != nil {
				t.Fatalf("read golden %s (regenerate with EGRESSWIRE_UPDATE_GOLDEN=1): %v", goldenPath, err)
			}
			if v.yaml != string(want) {
				t.Errorf("rendered %s does not match golden %s", v.name, goldenPath)
				reportFirstDiff(t, v.yaml, string(want))
			}
		})
	}
}

// TestRenderDynamicVariantsAreValidYAML guards the re-marshal path: every
// mutated render must round-trip as YAML.
func TestRenderDynamicVariantsAreValidYAML(t *testing.T) {
	for _, opts := range []DynamicOptions{
		{},
		{InjectAccessLog: true},
		{ExtProcLoopbackTCP: true},
		{InjectAccessLog: true, ExtProcLoopbackTCP: true, Gate: testGateOptions()},
	} {
		out := mustRender(t, opts)
		var parsed map[string]any
		if err := yaml.Unmarshal([]byte(out), &parsed); err != nil {
			t.Fatalf("rendered variant %+v is not valid YAML: %v", opts, err)
		}
	}
}

// TestRenderDynamicAccessLog checks the injected access_log entries: both
// HCMs (egress + sni_ext_proc) carry the stdout JSON entry with the
// dynamic-only %DYNAMIC_METADATA(egress)% field, and the canonical template
// itself is untouched.
func TestRenderDynamicAccessLog(t *testing.T) {
	if strings.Contains(DynamicBootstrapTemplate(), "access_log") {
		t.Fatal("canonical template must not carry access_log (injected at render time)")
	}
	out := mustRender(t, DynamicOptions{InjectAccessLog: true})
	if n := strings.Count(out, "envoy.access_loggers.stdout"); n != 2 {
		t.Fatalf("expected access_log on both egress and sni_ext_proc listeners, got %d entries", n)
	}
	if !strings.Contains(out, "%DYNAMIC_METADATA(egress)%") {
		t.Error("dynamic access log must carry the %DYNAMIC_METADATA(egress)% caller-identity field")
	}
}

// TestRenderDynamicExtProcTCPSwap checks the loopback-TCP opt-out swap: the
// pipe endpoint is replaced by 127.0.0.1:ExtProcLoopbackPort and the UDS
// path disappears entirely.
func TestRenderDynamicExtProcTCPSwap(t *testing.T) {
	out := mustRender(t, DynamicOptions{ExtProcLoopbackTCP: true})
	if strings.Contains(out, DecisionPointExtProcUDSPath) {
		t.Error("swapped bootstrap still carries the ext_proc pipe path")
	}
	if strings.Contains(out, "pipe:") {
		t.Error("swapped bootstrap still carries a pipe: endpoint")
	}
	if !strings.Contains(out, "socket_address") || !strings.Contains(out, "127.0.0.1") {
		t.Error("swapped bootstrap lost the loopback ext_proc socket_address")
	}
}

// TestDynamicMutationsFailClosed checks that the mutations refuse perturbed
// bootstrap shapes instead of rendering a silently wrong config.
func TestDynamicMutationsFailClosed(t *testing.T) {
	template := DynamicBootstrapTemplate()

	t.Run("accesslog_missing_sni_listener", func(t *testing.T) {
		perturbed := strings.Replace(template, "- name: sni_ext_proc\n", "- name: sni_ext_proc_x\n", 1)
		if perturbed == template {
			t.Fatal("test setup: perturbation did not apply")
		}
		if _, err := injectEnvoyAccessLog(perturbed); err == nil {
			t.Error("access-log injection on a bootstrap missing sni_ext_proc must fail closed")
		}
	})

	t.Run("accesslog_existing_access_log", func(t *testing.T) {
		// Render once with the access log, then again: the second injection
		// must refuse to overwrite the first entry.
		once := mustRender(t, DynamicOptions{InjectAccessLog: true})
		if _, err := injectEnvoyAccessLog(once); err == nil {
			t.Error("re-injecting access_log into an already-instrumented bootstrap must fail closed")
		}
	})

	t.Run("tcp_swap_missing_cluster", func(t *testing.T) {
		perturbed := strings.Replace(template, "- name: decision-point\n", "- name: decision-point_x\n", 1)
		if perturbed == template {
			t.Fatal("test setup: perturbation did not apply")
		}
		if _, err := switchExtProcEndpointToSocket(perturbed); err == nil {
			t.Error("TCP swap on a bootstrap missing the decision-point cluster must fail closed")
		}
	})

	t.Run("tcp_swap_wrong_pipe_path", func(t *testing.T) {
		perturbed := strings.Replace(template, "path: "+DecisionPointExtProcUDSPath, "path: /tmp/other.sock", 1)
		if perturbed == template {
			t.Fatal("test setup: perturbation did not apply")
		}
		if _, err := switchExtProcEndpointToSocket(perturbed); err == nil {
			t.Error("TCP swap on a non-canonical pipe path must fail closed")
		}
	})

	t.Run("gate_missing_sni_listener", func(t *testing.T) {
		perturbed := strings.Replace(template, "- name: sni_ext_proc\n", "- name: sni_ext_proc_x\n", 1)
		if perturbed == template {
			t.Fatal("test setup: perturbation did not apply")
		}
		if _, err := injectEgressGateDynamic(perturbed, testGateOptions()); err == nil {
			t.Error("gate injection on a bootstrap missing sni_ext_proc must fail closed")
		}
	})
}
