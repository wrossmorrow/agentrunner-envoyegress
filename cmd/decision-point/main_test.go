package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/wrossmorrow/envoy-extproc-sdk-go"
	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/wrossmorrow/agentrunner-envoyegress/internal/policy"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/proctor"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/proctorsrv"
)

// TestValidateProctorTLSPairing pins the both-or-neither rule on the opt-in
// validateProctorTLS contract (issue #89, enforced by issue #93 closing
// #33): the --proctor-ca/--proctor-token pair is both-or-neither, and both
// are REQUIRED whenever --proctor-address is set (the plaintext dial
// fallback is gone). A half-configured pair is a startup error (a bearer
// must never ride plaintext, and a CA without a token leaves the caller
// unverifiable).
func TestValidateProctorTLSPairing(t *testing.T) {
	const addr = "proctor.egress.svc:8443"
	cases := []struct {
		name    string
		addr    string
		ca      string
		token   string
		wantErr bool
	}{
		{name: "address unset: both unset disables escalation", wantErr: false},
		{name: "address unset: both set is accepted", addr: "", ca: "/etc/envoyegress/proctor-ca/ca.crt", token: "/var/run/secrets/agentrunner/proctor-token/token", wantErr: false},
		{name: "address set: both set enables the TLS dial", addr: addr, ca: "/etc/envoyegress/proctor-ca/ca.crt", token: "/var/run/secrets/agentrunner/proctor-token/token", wantErr: false},
		{name: "address set: neither set is rejected (no plaintext fallback)", addr: addr, wantErr: true},
		{name: "CA without token rejected", ca: "/etc/envoyegress/proctor-ca/ca.crt", wantErr: true},
		{name: "token without CA rejected", token: "/var/run/secrets/agentrunner/proctor-token/token", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateProctorTLS(tc.addr, tc.ca, tc.token)
			if tc.wantErr && err == nil {
				t.Error("validateProctorTLS accepted an invalid flag set, want an error")
			}
			if !tc.wantErr && err != nil {
				t.Errorf("validateProctorTLS(%q, %q, %q) = %v, want nil", tc.addr, tc.ca, tc.token, err)
			}
		})
	}
}

// TestRunRejectsProctorAddressWithoutTLSFlags: issue #93 — a
// --proctor-address with no --proctor-ca/--proctor-token must fail startup
// (fail fast, before any listener binds): the plaintext dial fallback is
// removed, so the proctor (TLS + --auth-mode=required) would reject every
// plaintext handshake.
func TestRunRejectsProctorAddressWithoutTLSFlags(t *testing.T) {
	err := run([]string{
		"--proctor-address=proctor.egress.svc:8443",
		"--health-addr=127.0.0.1:0",
	})
	if err == nil || !strings.Contains(err.Error(), "--proctor-ca") || !strings.Contains(err.Error(), "--proctor-token") {
		t.Fatalf("run(--proctor-address without TLS flags) = %v, want the --proctor-ca/--proctor-token requirement", err)
	}
}

// TestRunRejectsUnpairedProctorTLSFlags drives run() with a half-configured
// --proctor-ca/--proctor-token pair: the pairing check must fire at startup
// (fail fast, before any listener binds) rather than silently downgrading
// the escalation dial to plaintext.
func TestRunRejectsUnpairedProctorTLSFlags(t *testing.T) {
	for _, args := range [][]string{
		{"--proctor-ca=/etc/envoyegress/proctor-ca/ca.crt"},
		{"--proctor-token=/var/run/secrets/agentrunner/proctor-token/token"},
	} {
		err := run(append(args, "--health-addr=127.0.0.1:0"))
		if err == nil || !strings.Contains(err.Error(), "--proctor-ca") || !strings.Contains(err.Error(), "--proctor-token") {
			t.Fatalf("run(%v) = %v, want the both-or-neither --proctor-ca/--proctor-token rejection", args, err)
		}
	}
}

// TestRunFailsFastOnUnusableProctorCA: a deterministic DialProctor startup
// failure (unreadable/malformed CA bundle; grpc.NewClient never dials
// eagerly, so a down proctor cannot fail here) must fail startup like the
// flag validation, rather than serving with escalation silently disabled
// behind a green /healthz.
func TestRunFailsFastOnUnusableProctorCA(t *testing.T) {
	garbage := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(garbage, []byte("not a certificate"), 0o600); err != nil {
		t.Fatalf("write garbage CA: %v", err)
	}
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("tok"), 0o600); err != nil {
		t.Fatalf("write token: %v", err)
	}

	for name, caFile := range map[string]string{
		"missing":   filepath.Join(t.TempDir(), "missing.crt"),
		"malformed": garbage,
	} {
		err := run([]string{
			"--proctor-address=proctor.egress.svc:8443",
			"--proctor-ca=" + caFile,
			"--proctor-token=" + token,
			"--health-addr=127.0.0.1:0",
		})
		if err == nil {
			t.Fatalf("%s CA: run() succeeded, want a fail-fast startup error", name)
		}
		if !strings.Contains(err.Error(), "--proctor-ca") {
			t.Errorf("%s CA: run() error %v does not mention --proctor-ca", name, err)
		}
	}
}

// writeSelfSignedCA writes a throwaway self-signed CA bundle and returns
// its path (valid enough for the eager CA validation; no handshake happens
// in these startup tests).
func writeSelfSignedCA(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-ca"},
		IsCA:         true,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	path := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write CA: %v", err)
	}
	return path
}

// TestRunFailsFastOnUnusableProctorToken: with a valid CA and a
// missing/empty --proctor-token path, the startup token validation in
// DialProctor (symmetric with the eager CA read) must fail run() before any
// listener binds, instead of serving green with the escalation path silently
// dead behind per-RPC token-read errors.
func TestRunFailsFastOnUnusableProctorToken(t *testing.T) {
	caFile := writeSelfSignedCA(t)
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty-token")
	if err := os.WriteFile(empty, []byte("  \n"), 0o600); err != nil {
		t.Fatalf("write empty token: %v", err)
	}

	for name, tokenFile := range map[string]string{
		"missing": filepath.Join(dir, "does-not-exist"),
		"empty":   empty,
	} {
		err := run([]string{
			"--proctor-address=proctor.egress.svc:8443",
			"--proctor-ca=" + caFile,
			"--proctor-token=" + tokenFile,
			"--health-addr=127.0.0.1:0",
		})
		if err == nil {
			t.Fatalf("%s token: run() succeeded, want a fail-fast startup error", name)
		}
		if !strings.Contains(err.Error(), "--proctor-token") {
			t.Errorf("%s token: run() error %v does not mention --proctor-token", name, err)
		}
	}
}

// TestFlagOrEnvPrecedence pins the identity env fallback precedence
// (flag > env > empty) shared by --namespace, --service-account, and
// --instance-id: the flag wins, the downward-API env is used when the
// flag is empty, and empty-after-fallback stays empty (fail closed).
func TestFlagOrEnvPrecedence(t *testing.T) {
	t.Setenv("EGRESS_NAMESPACE", "from-env")

	cases := []struct {
		name string
		flag string
		env  string
		want string
	}{
		{name: "flag wins over env", flag: "from-flag", env: "EGRESS_NAMESPACE", want: "from-flag"},
		{name: "env used when flag empty", flag: "", env: "EGRESS_NAMESPACE", want: "from-env"},
		{name: "empty when flag and env both unset", flag: "", env: "EGRESS_UNSET_VAR", want: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := flagOrEnv(tc.flag, tc.env); got != tc.want {
				t.Errorf("flagOrEnv(%q, %q) = %q, want %q", tc.flag, tc.env, got, tc.want)
			}
		})
	}
}

// TestUnixSocketEnvFallback pins the --extproc-unix-socket env fallback:
// flag wins, $EGRESS_EXTPROC_UNIX_SOCKET is used when the flag is empty,
// and empty-after-fallback keeps the TCP path (SDK behavior unchanged).
func TestUnixSocketEnvFallback(t *testing.T) {
	t.Setenv(extprocUnixSocketEnv, "/run/egress/extproc.sock")

	if got := flagOrEnv("/flag/override.sock", extprocUnixSocketEnv); got != "/flag/override.sock" {
		t.Errorf("flag should win over env, got %q", got)
	}
	if got := flagOrEnv("", extprocUnixSocketEnv); got != "/run/egress/extproc.sock" {
		t.Errorf("env fallback broken, got %q", got)
	}
	if got := flagOrEnv("", "EGRESS_UNSET_SOCKET_VAR"); got != "" {
		t.Errorf("unset flag and env must stay empty (TCP path), got %q", got)
	}
}

func TestUDSSocketModeParsing(t *testing.T) {
	mode, err := parseSocketMode("0666")
	if err != nil || mode != 0o666 {
		t.Fatalf("parseSocketMode(0666) = %v, %v; want 0666, nil", mode, err)
	}
	if _, err := parseSocketMode("not-octal"); err == nil {
		t.Fatal("parseSocketMode(not-octal) should fail")
	}
}

// unixSocketsSupported skips the test when the environment forbids Unix
// domain sockets (sandboxed CI, weird /tmp mounts).
func unixSocketsSupported(t *testing.T) {
	t.Helper()
	ln, err := net.Listen("unix", filepath.Join(t.TempDir(), "probe.sock"))
	if err != nil {
		t.Skipf("unix sockets unavailable in this environment: %v", err)
	}
	_ = ln.Close()
}

// freePort reserves then releases a loopback port for a test-local bind.
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// testLogger is a quiet logger for server-side code under test.
func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// denyProcessor is an EgressProcessor that denies every host (empty static
// allowlist, empty grant cache): non-allowlisted hosts deny with
// EGRESS_GRANT_REQUIRED as a structured 403.
func denyProcessor() *proctorsrv.EgressProcessor {
	decider := proctor.NewDecider(policy.NewPolicy(nil), proctor.GrantFunc(func() ([]proctor.EgressGrant, error) { return nil, nil }), nil)
	return proctorsrv.NewEgressProcessor(decider, proctorsrv.NewStaticCallerResolver("agents", "agent-sa"), testLogger())
}

// unixServerOptions writes a server-options YAML pinning test-local ports
// and fast (zero/short) shutdown timings.
func unixServerOptions(t *testing.T, extProcPort, metricsPort int) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "server-options.yaml")
	body := fmt.Sprintf("extproc_port: %d\nmetrics_http_port: %d\nmax_concurrent_streams: 100\nunready_propagation_delay_seconds: 0\ntermination_grace_period_seconds: 1\n", extProcPort, metricsPort)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write server options: %v", err)
	}
	return path
}

func testSocketPath(t *testing.T) string {
	return filepath.Join(t.TempDir(), "extproc.sock")
}

// TestUDSListenBindsSocket: the listener creates the socket file
// with the requested mode and is dialable.
func TestUDSListenBindsSocket(t *testing.T) {
	unixSocketsSupported(t)
	path := testSocketPath(t)

	ln, err := listenUnixExtProc(path, 0o666)
	if err != nil {
		t.Fatalf("listenUnixExtProc: %v", err)
	}
	defer func() { _ = ln.Close(); _ = os.Remove(path) }()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("socket file not created: %v", err)
	}
	if info.Mode().Perm() != 0o666 {
		t.Errorf("socket mode = %#o, want 0666", info.Mode().Perm())
	}
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("dial unix socket: %v", err)
	}
	_ = conn.Close()
}

// TestUDSListenReplacesStaleFile: a leftover regular file at the
// socket path (stale state from a prior run) is removed and replaced with a
// working listener instead of failing the bind.
func TestUDSListenReplacesStaleFile(t *testing.T) {
	unixSocketsSupported(t)
	path := testSocketPath(t)
	if err := os.WriteFile(path, []byte("stale leftover"), 0o600); err != nil {
		t.Fatalf("pre-create stale file: %v", err)
	}

	ln, err := listenUnixExtProc(path, 0o600)
	if err != nil {
		t.Fatalf("listenUnixExtProc over stale file: %v", err)
	}
	defer func() { _ = ln.Close(); _ = os.Remove(path) }()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat socket: %v", err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("path is not a socket after startup: mode %v", info.Mode())
	}
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("dial replaced socket: %v", err)
	}
	_ = conn.Close()
}

// startServeExtProcUnix starts serveExtProcUnix in the background and
// returns a cancel function that gracefully shuts it down (asserting the
// clean exit path at test end).
func startServeExtProcUnix(t *testing.T, socketPath string, opts *extproc.ServerOptions, metricsAddr string) {
	t.Helper()
	unixSocketsSupported(t)

	ln, err := listenUnixExtProc(socketPath, 0o666)
	if err != nil {
		t.Fatalf("listenUnixExtProc: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- serveExtProcUnix(ctx, ln, opts, denyProcessor(), metricsAddr, testLogger()) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-errCh:
			if err != nil {
				t.Errorf("serveExtProcUnix exit: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("serveExtProcUnix did not exit after cancel")
		}
		_ = os.Remove(socketPath)
	})
}

// dialUDS dials the ext_proc gRPC surface over the Unix socket, retrying
// briefly until the server is accepting.
func dialUDS(t *testing.T, socketPath string) *grpc.ClientConn {
	t.Helper()
	conn, err := grpc.NewClient("unix://"+socketPath,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socketPath)
		}))
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		conn.Connect()
		state := conn.GetState()
		if state == connectivity.Ready {
			t.Cleanup(func() { _ = conn.Close() })
			return conn
		}
		if time.Now().After(deadline) {
			t.Fatalf("ext_proc UDS server never became reachable (state %v)", state)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestUDSExtProcRoundTripDeny drives one real ext_proc stream over
// the Unix socket (h2c gRPC, insecure) and asserts the structured 403 for a
// non-allowlisted host — the same wire contract the SDK TCP path delivers.
func TestUDSExtProcRoundTripDeny(t *testing.T) {
	opts := extproc.NewDefaultServerOptions()
	opts.MetricsHTTPPort = freePort(t)
	opts.UnreadyPropagationDelaySeconds = 0
	opts.TerminationGracePeriodSeconds = 1
	socketPath := testSocketPath(t)
	startServeExtProcUnix(t, socketPath, opts, "127.0.0.1:"+fmt.Sprint(opts.MetricsHTTPPort))

	conn := dialUDS(t, socketPath)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	stream, err := extprocv3.NewExternalProcessorClient(conn).Process(ctx)
	if err != nil {
		t.Fatalf("open ext_proc stream: %v", err)
	}
	req := &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestHeaders{
		RequestHeaders: &extprocv3.HttpHeaders{
			Headers: &corev3.HeaderMap{Headers: []*corev3.HeaderValue{
				{Key: ":authority", RawValue: []byte("blocked.example.org")},
				{Key: ":method", RawValue: []byte("GET")},
				{Key: ":path", RawValue: []byte("/")},
				{Key: ":scheme", RawValue: []byte("https")},
			}},
			EndOfStream: true,
		},
	}}
	if err := stream.Send(req); err != nil {
		t.Fatalf("send request headers: %v", err)
	}
	resp, err := stream.Recv()
	if err != nil {
		t.Fatalf("recv response: %v", err)
	}
	imm := resp.GetImmediateResponse()
	if imm == nil {
		t.Fatalf("expected immediate response, got %+v", resp)
	}
	if code := imm.GetStatus().GetCode(); code != 403 {
		t.Errorf("status code = %d, want 403", code)
	}
	reason := ""
	for _, mutation := range imm.GetHeaders().GetSetHeaders() {
		if mutation.GetHeader().GetKey() == proctorsrv.ReasonHeader {
			reason = string(mutation.GetHeader().GetRawValue())
		}
	}
	if reason != proctor.ReasonGrantRequired {
		t.Errorf("%s = %q, want %q", proctorsrv.ReasonHeader, reason, proctor.ReasonGrantRequired)
	}
}

// TestUDSExtProcTCPIsolation: with the UDS listener active, the TCP
// ext_proc port is never bound and the metrics listener is reachable on
// loopback only.
func TestUDSExtProcTCPIsolation(t *testing.T) {
	path := testSocketPath(t)
	tcpPort := freePort(t)
	metricsPort := freePort(t)
	opts := extproc.NewDefaultServerOptions()
	opts.MetricsHTTPPort = metricsPort
	opts.UnreadyPropagationDelaySeconds = 0
	opts.TerminationGracePeriodSeconds = 1
	startServeExtProcUnix(t, path, opts, "127.0.0.1:"+fmt.Sprint(metricsPort))

	// The metrics listener serves /metrics on loopback.
	var metricsOK bool
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/metrics", metricsPort)) //nolint:gosec // test-local port
		if err == nil {
			_ = resp.Body.Close()
			metricsOK = resp.StatusCode == http.StatusOK
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !metricsOK {
		t.Fatal("metrics endpoint not reachable on 127.0.0.1")
	}

	// The TCP ext_proc port is never bound: a connect must fail.
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", tcpPort), time.Second) //nolint:gosec // test-local port
	if err == nil {
		_ = conn.Close()
		t.Fatalf("TCP port %d was bound despite UDS mode being configured", tcpPort)
	}
}

// TestUDSMetricsBindFailureNonFatal: when the metrics port is already
// occupied (bind failure), serveExtProcUnix logs the failure and keeps
// serving ext_proc on the Unix socket instead of exiting — mirroring the
// SDK TCP path where a metrics listener failure is non-fatal.
func TestUDSMetricsBindFailureNonFatal(t *testing.T) {
	unixSocketsSupported(t)
	// Occupy the metrics port so the serveExtProcUnix bind fails.
	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("occupy metrics port: %v", err)
	}
	defer func() { _ = blocker.Close() }()
	metricsAddr := blocker.Addr().String()

	socketPath := testSocketPath(t)
	opts := extproc.NewDefaultServerOptions()
	opts.UnreadyPropagationDelaySeconds = 0
	opts.TerminationGracePeriodSeconds = 1
	// startServeExtProcUnix fails the test if serveExtProcUnix returns an
	// error and asserts a clean shutdown at test end — i.e. the failed
	// metrics bind must not have killed the server.
	startServeExtProcUnix(t, socketPath, opts, metricsAddr)

	// ext_proc is still serving over the Unix socket.
	conn := dialUDS(t, socketPath)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := extprocv3.NewExternalProcessorClient(conn).Process(ctx); err != nil {
		t.Fatalf("ext_proc stream over UDS after metrics bind failure: %v", err)
	}
}

// TestRunRejectsEmptyMetricsBindAddress: an explicit empty
// --metrics-bind-address would JoinHostPort to ":port" (all interfaces) —
// the exposure the loopback default exists to shrink — so run() rejects it
// in UDS mode instead of binding wide.
func TestRunRejectsEmptyMetricsBindAddress(t *testing.T) {
	unixSocketsSupported(t)
	err := run([]string{
		"--extproc-unix-socket=" + testSocketPath(t),
		"--metrics-bind-address=",
		"--health-addr=127.0.0.1:0",
	})
	if err == nil || !strings.Contains(err.Error(), "--metrics-bind-address") {
		t.Fatalf("run() with empty --metrics-bind-address = %v, want rejection error", err)
	}
}

// ---- Subprocess integration tests ---------------------------------------
//
// These drive the full run() startup path (flags → listener bind → serve)
// by re-executing the test binary as a child process, so the real entry
// point — including signal-driven shutdown — is exercised.

const dpHelperEnv = "AGENTRUNNER_DP_HELPER"

// TestDecisionPointHelperProcess runs decision-point run() in a child test
// process. It is a no-op in normal test runs.
func TestDecisionPointHelperProcess(t *testing.T) {
	if os.Getenv(dpHelperEnv) != "1" {
		t.Skip("helper process for decision-point subprocess tests; not a real test case")
	}
	args := strings.Fields(os.Getenv("AGENTRUNNER_DP_HELPER_ARGS"))
	if err := run(args); err != nil {
		fmt.Fprintln(os.Stderr, "decision-point run error:", err)
		os.Exit(1)
	}
}

// startDecisionPoint runs the test binary as a decision-point child with
// the given args, and arranges graceful termination at test end.
func startDecisionPoint(t *testing.T, args []string, dropUnixSocketEnv bool) (*exec.Cmd, *bytes.Buffer) {
	t.Helper()
	var out bytes.Buffer
	c := exec.Command(os.Args[0], "-test.run=^TestDecisionPointHelperProcess$")
	env := os.Environ()
	if dropUnixSocketEnv {
		filtered := env[:0:0]
		for _, e := range env {
			if !strings.HasPrefix(e, extprocUnixSocketEnv+"=") {
				filtered = append(filtered, e)
			}
		}
		env = filtered
	}
	c.Env = append(env, dpHelperEnv+"=1", "AGENTRUNNER_DP_HELPER_ARGS="+strings.Join(args, " "))
	c.Stdout, c.Stderr = &out, &out
	if err := c.Start(); err != nil {
		t.Fatalf("start decision-point subprocess: %v", err)
	}
	t.Cleanup(func() {
		if c.Process != nil {
			_ = c.Process.Signal(syscall.SIGTERM)
		}
		_ = c.Wait()
		if c.ProcessState != nil && !c.ProcessState.Exited() {
			t.Errorf("decision-point subprocess misbehaved; output:\n%s", out.String())
		}
	})
	return c, &out
}

// waitExited waits for the child to exit after a SIGTERM and requires a
// clean exit (SDK/UDS shutdown paths return nil).
func waitExited(t *testing.T, c *exec.Cmd, out *bytes.Buffer) {
	t.Helper()
	done := make(chan error, 1)
	if err := c.Process.Signal(syscall.SIGTERM); err != nil {
		// Already exited: just reap.
		if werr := c.Wait(); werr != nil {
			t.Fatalf("decision-point subprocess exited with error: %v; output:\n%s", werr, out.String())
		}
		return
	}
	go func() { done <- c.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("decision-point subprocess did not exit cleanly: %v; output:\n%s", err, out.String())
		}
	case <-time.After(15 * time.Second):
		_ = c.Process.Kill()
		if werr := <-done; werr != nil {
			// Expected after Kill; surfaced below via t.Fatalf.
			_ = werr
		}
		t.Fatalf("decision-point subprocess did not exit within 15s of SIGTERM; output:\n%s", out.String())
	}
}

// TestDecisionPointSubprocessUnixSocket: with --extproc-unix-socket set,
// startup binds the socket file (never the TCP ext_proc port), serves
// /healthz, and shuts down gracefully on SIGTERM.
func TestDecisionPointSubprocessUnixSocket(t *testing.T) {
	unixSocketsSupported(t)
	socketPath := testSocketPath(t)
	extProcPort := freePort(t)
	metricsPort := freePort(t)
	healthPort := freePort(t)
	optsPath := unixServerOptions(t, extProcPort, metricsPort)

	c, out := startDecisionPoint(t, []string{
		"--server-options=" + optsPath,
		"--health-addr=127.0.0.1:" + fmt.Sprint(healthPort),
		"--extproc-unix-socket=" + socketPath,
	}, false)

	// The socket file appears (bind happened before healthz).
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(socketPath); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("unix socket %q never appeared; output:\n%s", socketPath, out.String())
		}
		time.Sleep(50 * time.Millisecond)
	}

	// healthz is up.
	deadline = time.Now().Add(5 * time.Second)
	for {
		resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/healthz", healthPort)) //nolint:gosec // test-local port
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("healthz status = %d, want 200", resp.StatusCode)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("healthz never came up: %v; output:\n%s", err, out.String())
		}
		time.Sleep(50 * time.Millisecond)
	}

	// The TCP ext_proc port is never bound in UDS mode.
	if conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", extProcPort), time.Second); err == nil { //nolint:gosec // test-local port
		_ = conn.Close()
		t.Fatalf("TCP ext_proc port %d was bound despite UDS mode", extProcPort)
	}

	waitExited(t, c, out)
}

// TestDecisionPointSubprocessTCPFallbackWithoutUDS: with the UDS flag unset (and its
// env fallback unset), behavior is unchanged — the TCP ext_proc port is
// bound and no socket file is created.
func TestDecisionPointSubprocessTCPFallbackWithoutUDS(t *testing.T) {
	extProcPort := freePort(t)
	metricsPort := freePort(t)
	healthPort := freePort(t)
	socketPath := testSocketPath(t)
	optsPath := unixServerOptions(t, extProcPort, metricsPort)

	c, out := startDecisionPoint(t, []string{
		"--server-options=" + optsPath,
		"--health-addr=127.0.0.1:" + fmt.Sprint(healthPort),
	}, true)

	// The TCP ext_proc port is bound (SDK path).
	deadline := time.Now().Add(5 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", extProcPort), time.Second) //nolint:gosec // test-local port
		if err == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("TCP ext_proc port %d never bound; output:\n%s", extProcPort, out.String())
		}
		time.Sleep(50 * time.Millisecond)
	}

	// No socket file is created.
	if _, err := os.Stat(socketPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected socket file at %q (stat err=%v); output:\n%s", socketPath, err, out.String())
	}

	waitExited(t, c, out)
}
