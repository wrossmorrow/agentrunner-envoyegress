package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"

	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	"github.com/wrossmorrow/agentrunner-envoyegress/internal/healthz"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/intake"
)

// TestDebugMuxHealthAndMetrics verifies the listener split at the handler
// level (issue #86, finalized by issue #93):
//
//   - the dedicated health/debug mux (--health-addr) serves GET /healthz
//     and GET /metrics and nothing else;
//   - the escalation listener mux (--addr) serves ONLY the gRPC surface:
//     the /healthz + /metrics migration-bridge copies are gone, so plain
//     HTTP probes/scrapes 404 there (kubelet and Prometheus must target
//     :8080).
//
// The escalation mux is exercised through h2c.NewHandler exactly as serve()
// wires it, so the plain HTTP/1.1 paths are covered too.
func TestDebugMuxHealthAndMetrics(t *testing.T) {
	metrics := intake.NewMetrics(nil)
	probe := prometheus.NewCounter(prometheus.CounterOpts{Name: "proctor_probe_counter_total"})
	metrics.Registry().MustRegister(probe)
	probe.Inc()

	// Dedicated health listener: /healthz + /metrics only, no gRPC surface.
	healthSrv := httptest.NewServer(debugMux(metrics))
	defer healthSrv.Close()

	// Escalation listener: gRPC surface only, wrapped in h2c exactly like
	// serve() does. Use a stand-in gRPC handler and the same "/" catch-all
	// escalationMux wires (the real mux mounts *grpc.Server there).
	var grpcHits atomic.Int32
	escMux := http.NewServeMux()
	escMux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		grpcHits.Add(1)
		http.NotFound(w, r)
	}))
	escSrv := httptest.NewServer(h2c.NewHandler(escMux, &http2.Server{}))
	defer escSrv.Close()

	// The exact mux serve() wires in production: no /healthz, no /metrics.
	prodEscSrv := httptest.NewServer(h2c.NewHandler(escalationMux(grpc.NewServer()), &http2.Server{}))
	defer prodEscSrv.Close()

	getStatus := func(t *testing.T, url string) (int, string) {
		t.Helper()
		resp, err := http.Get(url) //nolint:noctx // test probe
		if err != nil {
			t.Fatalf("GET %s: %v", url, err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}

	// Both endpoints reachable on the dedicated health addr.
	if code, _ := getStatus(t, healthSrv.URL+"/healthz"); code != http.StatusOK {
		t.Errorf("health-addr GET /healthz = %d, want 200", code)
	}
	if code, body := getStatus(t, healthSrv.URL+"/metrics"); code != http.StatusOK {
		t.Errorf("health-addr GET /metrics = %d, want 200", code)
	} else if !strings.Contains(body, "proctor_probe_counter_total") {
		t.Error("health-addr GET /metrics does not serve the proctor's registry")
	}

	// Issue #93: the migration bridge is gone — /healthz and /metrics must
	// NOT be reachable on the escalation listener (production mux included).
	if code, _ := getStatus(t, escSrv.URL+"/healthz"); code != http.StatusNotFound {
		t.Errorf("addr GET /healthz = %d, want 404 (the issue #86 migration bridge must stay removed; issue #93)", code)
	}
	if code, _ := getStatus(t, escSrv.URL+"/metrics"); code != http.StatusNotFound {
		t.Errorf("addr GET /metrics = %d, want 404 (the issue #86 migration bridge must stay removed; issue #93)", code)
	}
	if code, _ := getStatus(t, prodEscSrv.URL+"/healthz"); code == http.StatusOK {
		t.Errorf("escalationMux GET /healthz = 200 (escalation listener must serve the gRPC surface only)")
	}

	// The escalation mux still falls through to the gRPC handler for
	// everything else (h2c path unchanged); the health mux 404s without
	// touching the gRPC handler at all.
	if code, _ := getStatus(t, escSrv.URL+"/nope"); code != http.StatusNotFound {
		t.Errorf("addr GET /nope = %d, want 404 from the gRPC fallback", code)
	}
	if grpcHits.Load() == 0 {
		t.Error("addr mux did not fall through to the gRPC handler for /nope")
	}
	if code, _ := getStatus(t, healthSrv.URL+"/nope"); code != http.StatusNotFound {
		t.Errorf("health-addr GET /nope = %d, want 404", code)
	}
}

// writeSelfSignedLeaf writes a fresh self-signed leaf cert/key pair and
// returns its serial number (issue #87 test fixture).
func writeSelfSignedLeaf(t *testing.T, certPath, keyPath string, serial int64) *big.Int {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: "proctor-tls-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		t.Fatalf("written pair does not parse: %v", err)
	}
	return tmpl.SerialNumber
}

// dialPeerCert connects to the listener and returns the serial number of the
// certificate the server presented in the handshake.
func dialPeerCert(t *testing.T, addr string) *big.Int {
	t.Helper()
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test fixture cert
	if err != nil {
		t.Fatalf("tls dial %s: %v", addr, err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.Handshake(); err != nil {
		t.Fatalf("tls handshake %s: %v", addr, err)
	}
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		t.Fatalf("tls handshake %s presented no certificate", addr)
	}
	return certs[0].SerialNumber
}

// TestReloadCertLoaderSwapsWithoutRestart is the issue #87 acceptance test:
// the pair served through tls.Config.GetCertificate follows a cert/key swap
// on disk with no restart — a fresh TLS handshake to the still-running
// listener presents the new leaf. It also pins the loader's fail-fast
// contract: load() errors on a missing/malformed pair before the listener
// ever starts.
func TestReloadCertLoaderSwapsWithoutRestart(t *testing.T) {
	dir := t.TempDir()
	certPath := dir + "/tls.crt"
	keyPath := dir + "/tls.key"

	leafA := writeSelfSignedLeaf(t, certPath, keyPath, 1)
	if leafA.Cmp(big.NewInt(1)) != 0 {
		t.Fatalf("fixture serial = %v, want 1", leafA)
	}
	loader := &reloadCertLoader{certFile: certPath, keyFile: keyPath}
	if err := loader.load(); err != nil {
		t.Fatalf("initial load: %v", err)
	}

	// Serve the mux over the reloading config exactly as serve() wires it in
	// TLS mode; /healthz must answer over the TLS listener too.
	mux := debugMux(intake.NewMetrics(nil))
	addr, stop, err := healthz.StartTLS("127.0.0.1:0", mux, &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: loader.getCertificate,
	})
	if err != nil {
		t.Fatalf("StartTLS: %v", err)
	}
	defer stop()

	// Present A.
	if got := dialPeerCert(t, addr.String()); got.Cmp(big.NewInt(1)) != 0 {
		t.Fatalf("first handshake presented serial %v, want 1", got)
	}

	// Simulate cert-manager rotation: swap both files in place (kubelet's
	// projected-secret update), bumping mtime explicitly so the loader's
	// change detection cannot ride sub-second timestamp granularity.
	writeSelfSignedLeaf(t, certPath, keyPath, 2)
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(certPath, future, future); err != nil {
		t.Fatalf("chtimes cert: %v", err)
	}
	if err := os.Chtimes(keyPath, future, future); err != nil {
		t.Fatalf("chtimes key: %v", err)
	}

	// No restart: the same running listener must now present B.
	if got := dialPeerCert(t, addr.String()); got.Cmp(big.NewInt(2)) != 0 {
		t.Fatalf("post-swap handshake presented serial %v, want 2 (live reload did not take effect)", got)
	}

	// Fail fast on a bad pair before serving: serve() calls load() at startup.
	bad := &reloadCertLoader{certFile: dir + "/missing.crt", keyFile: dir + "/missing.key"}
	if err := bad.load(); err == nil {
		t.Error("load() with missing files must fail (startup fail-fast)")
	}
	// With nothing loaded yet, a failed getCertificate fails closed.
	if _, err := bad.getCertificate(nil); err == nil {
		t.Error("getCertificate with an unloadable pair must fail closed")
	}
}

// TestServeTLSFlagsPairing pins the flag contract: --tls-cert and --tls-key
// are opt-in and must be set together (unset both = plaintext h2c exactly as
// before, which the h2c tests above keep covering).
func TestServeTLSFlagsPairing(t *testing.T) {
	// The pairing check runs before any listener bind or kube config read,
	// so a half-set pair fails fast with a clear error regardless of the
	// rest of the environment.
	cases := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{name: "cert without key", args: []string{"--tls-cert=/tmp/c.crt"}, wantErr: "--tls-cert and --tls-key must be set together"},
		{name: "key without cert", args: []string{"--tls-key=/tmp/t.key"}, wantErr: "--tls-cert and --tls-key must be set together"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := serve(tc.args, slog.New(slog.NewTextHandler(io.Discard, nil)))
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("serve(%v) error = %v, want %q", tc.args, err, tc.wantErr)
			}
		})
	}
}

func TestServeAuthModeFlags(t *testing.T) {
	// The --auth-mode gates (issue #88) run before any listener bind or
	// kube config read, so they fail fast with a clear error in any
	// environment. default (off) is never refused: an existing deployment
	// without the flags must be untouched.
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))
	cases := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{
			name:    "unknown mode",
			args:    []string{"--auth-mode=bogus"},
			wantErr: "--auth-mode must be one of off, optional, required",
		},
		{
			name:    "required without TLS",
			args:    []string{"--auth-mode=required"},
			wantErr: "--auth-mode=required requires TLS",
		},
		{
			// PR #97 review: optional must also refuse plaintext — a caller
			// presenting a Bearer token would otherwise transmit it over the
			// cleartext h2c listener.
			name:    "optional without TLS",
			args:    []string{"--auth-mode=optional"},
			wantErr: "--auth-mode=optional requires TLS",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := serve(tc.args, discard)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("serve(%v) error = %v, want %q", tc.args, err, tc.wantErr)
			}
		})
	}

	// required/optional with a TLS pair pass the auth gates (they then
	// proceed to kube config, which the forced-bad --kubeconfig makes fail —
	// not with an auth error, and never a hang).
	for _, mode := range []string{"required", "optional"} {
		err := serve([]string{"--auth-mode=" + mode, "--tls-cert=/nonexistent.crt", "--tls-key=/nonexistent.key", "--kubeconfig=/nonexistent-kubeconfig"}, discard)
		if err != nil && strings.Contains(err.Error(), "--auth-mode") {
			t.Fatalf("%s with TLS pair must clear the auth gates, got %v", mode, err)
		}
	}
}

// TestHealthServiceOnEscalationListener verifies issue #102: the escalation
// gRPC listener serves the standard grpc.health.v1.Health service alongside
// EgressService, so protocol-level gRPC health clients get a readiness
// signal instead of UNIMPLEMENTED — and the drain path (hs.Shutdown() before
// GracefulStop) flips Check to NOT_SERVING, mirroring the decision-point's
// MarkUnready() pattern.
//
// The health server is wired exactly as serve() does it and served over the
// same h2c wrapper on an ephemeral port, then dialed with an insecure gRPC
// client the way a decision-point health client would.
func TestHealthServiceOnEscalationListener(t *testing.T) {
	// Neutralize any proxy env pickup in the test environment (gRPC's proxy
	// resolution honors HTTP(S)_PROXY) so the client reaches the listener
	// directly.
	for _, k := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "GRPC_PROXY"} {
		t.Setenv(k, "")
	}

	grpcServer := grpc.NewServer()
	hs := health.NewServer()
	hs.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)
	hs.SetServingStatus("grpc.health.v1.Health", healthpb.HealthCheckResponse_SERVING)
	healthpb.RegisterHealthServer(grpcServer, hs)
	t.Cleanup(grpcServer.Stop)

	srv := httptest.NewServer(h2c.NewHandler(grpcServer, &http2.Server{}))
	defer srv.Close()
	tpcAddr := strings.TrimPrefix(srv.URL, "http://")

	conn, err := grpc.NewClient("dns:///"+tpcAddr,
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer func() { _ = conn.Close() }()

	client := healthpb.NewHealthClient(conn)
	for _, svc := range []string{"", "grpc.health.v1.Health"} {
		resp, err := client.Check(context.Background(), &healthpb.HealthCheckRequest{Service: svc})
		if err != nil {
			t.Fatalf("Health/Check(%q): %v", svc, err)
		}
		if got := resp.GetStatus(); got != healthpb.HealthCheckResponse_SERVING {
			t.Errorf("Health/Check(%q) = %v, want SERVING", svc, got)
		}
	}

	// Drain hygiene: hs.Shutdown() (called before GracefulStop in serve())
	// must make Check report NOT_SERVING rather than keep claiming SERVING.
	hs.Shutdown()
	resp, err := client.Check(context.Background(), &healthpb.HealthCheckRequest{})
	if err != nil {
		t.Fatalf("Health/Check after Shutdown: %v", err)
	}
	if got := resp.GetStatus(); got != healthpb.HealthCheckResponse_NOT_SERVING {
		t.Errorf("Health/Check after Shutdown = %v, want NOT_SERVING", got)
	}
}

// TestDrainTimeoutFor verifies the PR #104 review fix for the hardcoded
// 25s drain bound: the graceful-stop bound must follow the effective
// --approval-wait (mirroring the intake.WithApprovalWait clamps) plus the
// delivery margin, so a non-default approval hold is never force-stopped
// mid-hold, and 0 (wait disabled) keeps a short idle bound.
func TestDrainTimeoutFor(t *testing.T) {
	for _, tc := range []struct {
		name string
		flag time.Duration
		want time.Duration
	}{
		{
			name: "default approval wait gets window plus margin",
			flag: intake.DefaultApprovalWait,
			want: intake.DefaultApprovalWait + drainTimeoutMargin,
		},
		{
			name: "non-default approval wait is not truncated",
			flag: 90 * time.Second,
			want: 90*time.Second + drainTimeoutMargin,
		},
		{
			name: "negative falls back to the default window (intake.WithApprovalWait clamp)",
			flag: -time.Second,
			want: intake.DefaultApprovalWait + drainTimeoutMargin,
		},
		{
			name: "zero disables the wait and keeps the short idle bound",
			flag: 0,
			want: idleDrainTimeout,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := drainTimeoutFor(tc.flag); got != tc.want {
				t.Errorf("drainTimeoutFor(%v) = %v, want %v", tc.flag, got, tc.want)
			}
		})
	}
}

// TestBoundedGracefulStop verifies the PR #104 review fix: grpcGo's
// GracefulStop blocks until every RPC drains, and a live
// grpc.health.v1.Health/Watch stream (whose server handler keeps looping
// after hs.Shutdown(), pushing NOT_SERVING but never closing) would hold the
// drain open forever. boundedGracefulStop must force the stop after the
// timeout in that case, and return immediately when nothing is in flight.
func TestBoundedGracefulStop(t *testing.T) {
	for _, k := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "GRPC_PROXY"} {
		t.Setenv(k, "")
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	t.Run("idle server drains immediately", func(t *testing.T) {
		lis, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		grpcServer := grpc.NewServer()
		go grpcServer.Serve(lis)
		start := time.Now()
		boundedGracefulStop(grpcServer, 5*time.Second, logger)
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Errorf("boundedGracefulStop took %v on an idle server; want immediate drain", elapsed)
		}
	})

	t.Run("stuck Watch stream forces stop after timeout", func(t *testing.T) {
		lis, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		grpcServer := grpc.NewServer()
		hs := health.NewServer()
		hs.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)
		healthpb.RegisterHealthServer(grpcServer, hs)
		go grpcServer.Serve(lis)

		conn, err := grpc.NewClient("dns:///"+lis.Addr().String(),
			grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			t.Fatalf("grpc.NewClient: %v", err)
		}
		defer func() { _ = conn.Close() }()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		stream, err := healthpb.NewHealthClient(conn).Watch(ctx, &healthpb.HealthCheckRequest{})
		if err != nil {
			t.Fatalf("Watch: %v", err)
		}
		// Consume the initial status so the Watch handler is running
		// server-side.
		if _, err := stream.Recv(); err != nil {
			t.Fatalf("Watch Recv: %v", err)
		}
		// Push the drain status; the Watch handler still keeps its stream open
		// (grpc-go health Watch loops until the stream context ends), so a
		// plain GracefulStop blocks here forever.
		hs.Shutdown()

		done := make(chan struct{})
		start := time.Now()
		go func() {
			boundedGracefulStop(grpcServer, 100*time.Millisecond, logger)
			close(done)
		}()
		select {
		case <-done:
			if elapsed := time.Since(start); elapsed < 100*time.Millisecond {
				t.Errorf("boundedGracefulStop returned after %v; want it to wait out the timeout before forcing the stop", elapsed)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("boundedGracefulStop hung; the forced Stop() did not terminate the stuck Watch stream")
		}
	})
}

// stuckDrainServer is a grpcDrainStopper whose GracefulStop never returns:
// it stands in for the PR #104 review's pathological case where GracefulStop
// wedges in handlersWG.Wait() (a handler ignoring ctx cancellation), which on
// grpc-go v1.83.0 can hold the server mutex such that even Stop() may block
// behind it — so the wait after the forced Stop() must itself be bounded.
// Stop() blocks forever after signalling, mirroring the mutex wedge: this is
// what catches a synchronous Stop() call in boundedGracefulStop (the bound
// would be unreachable and the test would hang).
type stuckDrainServer struct {
	gracefulCalled chan struct{}
	stopCalled     chan struct{}
}

func (s *stuckDrainServer) GracefulStop() { close(s.gracefulCalled); select {} }
func (s *stuckDrainServer) Stop()         { close(s.stopCalled); select {} }

// TestBoundedGracefulStopPostForceBound covers the PR #104 review fix (prior
// thread PRRT_kwDOWLzbTM7C8Nta): after the drain timeout forces Stop(), the
// wait on the GracefulStop goroutine is no longer unbounded — if the
// goroutine still has not returned within forcedStopWait, boundedGracefulStop
// returns anyway (the process exits; the lingering goroutine dies with it).
func TestBoundedGracefulStopPostForceBound(t *testing.T) {
	t.Setenv("GRPC_PROXY", "")
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	st := &stuckDrainServer{
		gracefulCalled: make(chan struct{}),
		stopCalled:     make(chan struct{}),
	}
	done := make(chan struct{})
	start := time.Now()
	go func() {
		boundedGracefulStop(st, 100*time.Millisecond, logger)
		close(done)
	}()
	select {
	case <-done:
		elapsed := time.Since(start)
		// Want: drain timeout (100ms) + forcedStopWait (2s) + slack, and
		// well under the pre-fix behavior (hang forever).
		if elapsed < forcedStopWait {
			t.Errorf("boundedGracefulStop returned after %v; want it to wait at least forcedStopWait (%v) after the forced stop", elapsed, forcedStopWait)
		}
		if elapsed > forcedStopWait+2*time.Second {
			t.Errorf("boundedGracefulStop took %v; want it to give up at forcedStopWait (%v) after the forced stop", elapsed, forcedStopWait)
		}
		select {
		case <-st.stopCalled:
		default:
			t.Error("forced Stop() was never called after the drain timeout")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("boundedGracefulStop hung; the post-force wait is not bounded")
	}
}
