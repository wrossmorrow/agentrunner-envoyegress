package egresswire

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestRenderedBootstrapEnvoyValidate runs `envoy --mode validate` over every
// rendered variant. Binary discovery mirrors the `just validate-envoy`
// recipe: $ENVOY_BIN, then envoy on PATH, then Docker ($ENVOY_IMAGE,
// default envoyproxy/envoy:v1.40-latest). Without any of those it skips
// with a notice (the offline checks in this package still run).
func TestRenderedBootstrapEnvoyValidate(t *testing.T) {
	validate := findEnvoyValidator(t)

	// The gate variant pins a trusted_ca file and a filesystem-SDS
	// credential path; envoy --mode validate requires every referenced
	// local path to exist, so materialize both under one temp tree and
	// retarget the rendered YAML at it (see retargetGateSDSPaths).
	work := t.TempDir()
	caPath := filepath.Join(work, "ca.crt")
	if err := os.WriteFile(caPath, []byte(selfSignedCAPEM(t)), 0o644); err != nil {
		t.Fatal(err)
	}
	tokenDir := writeGateTokenDir(t, work)
	// The Docker validation path mounts this directory into the envoy
	// container; make it world-traversable so the container can read the
	// tree even when the daemon's user namespace does not map the host
	// uid that owns the temp dir (same posture as the `just validate-envoy`
	// CI recipe, which mounts a 0644 config file).
	if err := os.Chmod(work, 0o755); err != nil {
		t.Fatal(err)
	}
	gate := testGateOptions()
	gate.CAFilePath = caPath

	staticOpts := StaticOptions{
		Domains: []string{"github.com", "api.github.com", "*.example.com"},
		EndpointPins: EndpointPins{
			ConnectHTTPS: map[string][]int{"api.github.com": {8443}},
			PlainHTTP:    map[string]PlainHTTPPortPin{"github.com": {Implicit80: true}},
		},
	}
	staticGateOpts := staticOpts
	staticGateOpts.Gate = gate

	for _, tc := range []struct {
		name string
		yaml string
	}{
		{"dynamic", mustRender(t, DynamicOptions{})},
		{"dynamic-access-log", mustRender(t, DynamicOptions{InjectAccessLog: true})},
		{"dynamic-access-log-gate", retargetGateSDSPaths(t, mustRender(t, DynamicOptions{InjectAccessLog: true, Gate: gate}), tokenDir)},
		{"dynamic-extproc-tcp", mustRender(t, DynamicOptions{ExtProcLoopbackTCP: true})},
		{"static", mustRenderStatic(t, staticOpts)},
		{"static-gate", retargetGateSDSPaths(t, mustRenderStatic(t, staticGateOpts), tokenDir)},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			validate(t, tc.yaml)
		})
	}
}

// envoyValidator runs `--mode validate` against a rendered config written
// under a temporary directory (extraMounts paths must live under it).
type envoyValidator func(t *testing.T, configYAML string)

func findEnvoyValidator(t *testing.T) envoyValidator {
	t.Helper()
	if bin := strings.TrimSpace(os.Getenv("ENVOY_BIN")); bin != "" {
		return func(t *testing.T, configYAML string) {
			t.Helper()
			cfgPath := writeConfig(t, configYAML)
			cmd := exec.Command(bin, "--mode", "validate", "-c", cfgPath)
			run(t, cmd)
		}
	}
	if bin, err := exec.LookPath("envoy"); err == nil {
		return func(t *testing.T, configYAML string) {
			t.Helper()
			cfgPath := writeConfig(t, configYAML)
			cmd := exec.Command(bin, "--mode", "validate", "-c", cfgPath)
			run(t, cmd)
		}
	}
	if docker, err := exec.LookPath("docker"); err == nil {
		if err := exec.Command(docker, "info").Run(); err == nil {
			image := strings.TrimSpace(os.Getenv("ENVOY_IMAGE"))
			if image == "" {
				image = "envoyproxy/envoy:v1.40-latest"
			}
			return func(t *testing.T, configYAML string) {
				t.Helper()
				dir, cfgPath := writeConfigDir(t, configYAML)
				// Mount the whole temp dir at its own path so the rendered
				// gate trusted_ca path (inside the dir) resolves too.
				cmd := exec.Command(docker, "run", "--rm",
					"-v", dir+":"+dir+":ro",
					image, "--mode", "validate", "-c", cfgPath)
				run(t, cmd)
			}
		}
	}
	t.Skip("note: no envoy binary or docker daemon found (set ENVOY_BIN or install envoy/docker); " +
		"parity/golden checks in this package run without one")
	return nil
}

// writeGateTokenDir materializes the egress-gate credential injector's
// filesystem-SDS layout (the sds.yaml DiscoveryResponse document plus the
// projected token file it names) under parent, mirroring what consumers
// project at EgressGateTokenDir in the envoy container.
func writeGateTokenDir(t *testing.T, parent string) string {
	t.Helper()
	tokenDir := filepath.Join(parent, "tokens")
	if err := os.MkdirAll(tokenDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sds := strings.ReplaceAll(GateSDSDocument(), EgressGateTokenDir, tokenDir)
	if err := os.WriteFile(filepath.Join(tokenDir, EgressGateSDSFile), []byte(sds), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tokenDir, EgressGateTokenFile), []byte("test-jwt"), 0o644); err != nil {
		t.Fatal(err)
	}
	return tokenDir
}

// retargetGateSDSPaths rewrites the production egress-gate token directory
// in a rendered bootstrap to the test-materialized tokenDir so envoy
// --mode validate (which requires filesystem-SDS paths to exist) can
// validate the gate variants. Only this path is retargeted; the rest of
// the rendered config is validated verbatim.
func retargetGateSDSPaths(t *testing.T, configYAML, tokenDir string) string {
	t.Helper()
	if !strings.Contains(configYAML, EgressGateTokenDir) {
		t.Fatalf("rendered gate bootstrap does not reference %s; retargeting is stale", EgressGateTokenDir)
	}
	return strings.ReplaceAll(configYAML, EgressGateTokenDir, tokenDir)
}

func writeConfig(t *testing.T, configYAML string) string {
	t.Helper()
	_, cfgPath := writeConfigDir(t, configYAML)
	return cfgPath
}

func writeConfigDir(t *testing.T, configYAML string) (dir, cfgPath string) {
	t.Helper()
	dir = t.TempDir()
	cfgPath = filepath.Join(dir, "envoy.yaml")
	// 0644 + world-traversable dir: the Docker fallback mounts this dir
	// into the envoy container, and the container user may not map to the
	// host uid that owns the temp dir. Keep the mounted tree readable by
	// anyone, mirroring the proven `just validate-envoy` CI recipe.
	if err := os.WriteFile(cfgPath, []byte(configYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir, cfgPath
}

func run(t *testing.T, cmd *exec.Cmd) {
	t.Helper()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("envoy --mode validate failed: %v\n%s", err, string(out))
	}
}

// selfSignedCAPEM generates an ephemeral self-signed CA bundle so the gate
// variants' trusted_ca path points at a parseable PEM file.
func selfSignedCAPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "egresswire-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
