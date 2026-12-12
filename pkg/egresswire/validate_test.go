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

	// The gate variant pins a trusted_ca file; point it at a real
	// (self-signed, ephemeral) bundle so validation exercises the UpstreamTlsContext
	// without depending on /etc/egress-gate existing on the test host.
	caDir := t.TempDir()
	caPath := filepath.Join(caDir, "ca.crt")
	if err := os.WriteFile(caPath, []byte(selfSignedCAPEM(t)), 0o600); err != nil {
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
		{"dynamic-access-log-gate", mustRender(t, DynamicOptions{InjectAccessLog: true, Gate: gate})},
		{"dynamic-extproc-tcp", mustRender(t, DynamicOptions{ExtProcLoopbackTCP: true})},
		{"static", mustRenderStatic(t, staticOpts)},
		{"static-gate", mustRenderStatic(t, staticGateOpts)},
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

func writeConfig(t *testing.T, configYAML string) string {
	t.Helper()
	_, cfgPath := writeConfigDir(t, configYAML)
	return cfgPath
}

func writeConfigDir(t *testing.T, configYAML string) (dir, cfgPath string) {
	t.Helper()
	dir = t.TempDir()
	cfgPath = filepath.Join(dir, "envoy.yaml")
	if err := os.WriteFile(cfgPath, []byte(configYAML), 0o600); err != nil {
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
