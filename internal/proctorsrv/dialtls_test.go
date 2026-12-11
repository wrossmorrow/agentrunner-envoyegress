package proctorsrv

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"

	"github.com/wrossmorrow/agentrunner-envoyegress/gen/egress/v1"
)

// Issue #89 dial tests: the opt-in authenticated TLS escalation dial verifies
// against a test CA (documented SANs), the per-RPC bearer only ever rides
// TLS, token rotation is picked up per RPC, and the plaintext path is
// unchanged when no CA is configured.

// resolveRecorder is an EgressService test server that records the
// authorization metadata of every Resolve it receives.
type resolveRecorder struct {
	egressv1.UnimplementedEgressServiceServer

	mu     sync.Mutex
	authed []string
}

func (r *resolveRecorder) Resolve(ctx context.Context, _ *egressv1.ResolveRequest) (*egressv1.ResolveResponse, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.authed = append(r.authed, md.Get("authorization")...)
	return &egressv1.ResolveResponse{Allowed: true, EscalationRef: "runner-ns/escalation-1"}, nil
}

// startProctor starts a gRPC EgressService test server on a loopback port
// (tls wraps it in a TLS listener serving cert) and returns its dial
// address plus the recorder.
func startProctor(t *testing.T, tlsCert *tls.Certificate) (string, *resolveRecorder) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var opts []grpc.ServerOption
	if tlsCert != nil {
		opts = append(opts, grpc.Creds(credentials.NewServerTLSFromCert(tlsCert)))
	}
	srv := grpc.NewServer(opts...)
	rec := &resolveRecorder{}
	egressv1.RegisterEgressServiceServer(srv, rec)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return lis.Addr().String(), rec
}

// testCA is a generated CA plus the PEM the decision-point would mount.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	// PEM is the ca.crt bundle content (only this CA).
	PEM string
}

func newTestCA(t *testing.T) testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "agentrunner-egress-proctor-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("self-sign CA: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	return testCA{
		cert: cert,
		key:  key,
		PEM:  string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
	}
}

// leaf issues a serving certificate signed by the CA with the given DNS
// SANs (the documented proctor Service identities, docs/PROCTOR-AUTH.md
// §3.1). passLoopbackIP adds 127.0.0.1 as an IP SAN so loopback-dial tests
// verify against the dial target.
func (ca testCA) leaf(t *testing.T, dnsNames []string, passLoopbackIP bool) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		DNSNames:     dnsNames,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if passLoopbackIP {
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatalf("sign leaf: %v", err)
	}
	cert, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: mustMarshalEC(t, key)}))
	if err != nil {
		t.Fatalf("pair leaf keypair: %v", err)
	}
	return cert
}

func mustMarshalEC(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}
	return der
}

// writeCAFile writes pem to a ca.crt-style file and returns its path.
func writeCAFile(t *testing.T, dir, pemContent string) string {
	t.Helper()
	p := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(p, []byte(pemContent), 0o600); err != nil {
		t.Fatalf("write CA file: %v", err)
	}
	return p
}

func writeTokenFile(t *testing.T, dir, token string) string {
	t.Helper()
	p := filepath.Join(dir, "token")
	if err := os.WriteFile(p, []byte(token+"\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}
	return p
}

// proctorServiceDNSNames are the serving SANs documented for the proctor
// Service (docs/PROCTOR-AUTH.md §3.1).
var proctorServiceDNSNames = []string{
	"agentrunner-envoyegress.agentrunner-egress.svc",
	"agentrunner-envoyegress.agentrunner-egress.svc.cluster.local",
}

// TestDialProctorPlaintextUnchangedWhenUnset: no CA configured is the
// pre-#89 plaintext dial — unchanged, and no bearer rides it.
func TestDialProctorPlaintextUnchangedWhenUnset(t *testing.T) {
	addr, rec := startProctor(t, nil)
	resolver, closeProctor, err := DialProctor(context.Background(), addr, ProctorTLS{})
	if err != nil {
		t.Fatalf("DialProctor: %v", err)
	}
	defer closeProctor() //nolint:errcheck

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := resolver.Resolve(ctx, &egressv1.ResolveRequest{Host: "pypi.org"})
	if err != nil {
		t.Fatalf("plaintext Resolve over unset ProctorTLS: %v", err)
	}
	if !resp.GetAllowed() {
		t.Error("plaintext Resolve response missing allowed=true")
	}
	if got := rec.authed; len(got) != 0 {
		t.Errorf("plaintext dial attached auth metadata %v, want none (bearer is TLS-only)", got)
	}
}

// TestDialProctorTLSDialVerifiesAgainstCA: with a CA file the dial verifies
// the proctor's leaf over TLS and attaches the projected bearer per RPC.
func TestDialProctorTLSDialVerifiesAgainstCA(t *testing.T) {
	ca := newTestCA(t)
	serving := ca.leaf(t, proctorServiceDNSNames, true)
	addr, rec := startProctor(t, &serving)

	caFile := writeCAFile(t, t.TempDir(), ca.PEM)
	tokenFile := writeTokenFile(t, t.TempDir(), "projected-token-value-1")

	resolver, closeProctor, err := DialProctor(context.Background(), addr, ProctorTLS{CAFile: caFile, TokenFile: tokenFile})
	if err != nil {
		t.Fatalf("DialProctor: %v", err)
	}
	defer closeProctor() //nolint:errcheck

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := resolver.Resolve(ctx, &egressv1.ResolveRequest{Host: "pypi.org"}); err != nil {
		t.Fatalf("TLS Resolve against the pinned CA: %v", err)
	}
	if got, want := rec.authed, []string{"Bearer projected-token-value-1"}; len(got) != 1 || got[0] != want[0] {
		t.Errorf("server saw auth metadata %v, want [%q]", got, want[0])
	}
}

// TestDialProctorTLSRejectsUntrustedCA: a leaf signed by a different CA
// fails the dial (fail closed) and no request reaches the proctor.
func TestDialProctorTLSRejectsUntrustedCA(t *testing.T) {
	serverCA := newTestCA(t)
	otherCA := newTestCA(t)
	serving := serverCA.leaf(t, proctorServiceDNSNames, true)
	addr, rec := startProctor(t, &serving)

	caFile := writeCAFile(t, t.TempDir(), otherCA.PEM)
	resolver, closeProctor, err := DialProctor(context.Background(), addr, ProctorTLS{CAFile: caFile})
	if err != nil {
		t.Fatalf("DialProctor: %v", err)
	}
	defer closeProctor() //nolint:errcheck

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := resolver.Resolve(ctx, &egressv1.ResolveRequest{Host: "pypi.org"}); err == nil {
		t.Error("Resolve against an untrusted proctor leaf succeeded, want a TLS failure")
	}
	rec.mu.Lock()
	got := len(rec.authed)
	rec.mu.Unlock()
	if got != 0 {
		t.Errorf("untrusted-CA dial delivered %d request(s) to the server, want 0", got)
	}
}

// TestDialProctorTLSRejectsWrongSANs: a leaf whose SANs do not cover the
// dial target fails verification (the documented Service SANs are the
// contract, not any certificate).
func TestDialProctorTLSRejectsWrongSANs(t *testing.T) {
	ca := newTestCA(t)
	serving := ca.leaf(t, []string{"not-the-proctor.example.com"}, false)
	addr, _ := startProctor(t, &serving)

	caFile := writeCAFile(t, t.TempDir(), ca.PEM)
	resolver, closeProctor, err := DialProctor(context.Background(), addr, ProctorTLS{CAFile: caFile})
	if err != nil {
		t.Fatalf("DialProctor: %v", err)
	}
	defer closeProctor() //nolint:errcheck

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := resolver.Resolve(ctx, &egressv1.ResolveRequest{Host: "pypi.org"}); err == nil {
		t.Error("Resolve succeeded against a leaf without the dial target's SAN, want a verification failure")
	}
}

// TestDialProctorBearerRotationPickedUpPerRPC: the bearer re-reads the
// mounted token file per RPC, so kubelet rotation is picked up without
// reconnecting.
func TestDialProctorBearerRotationPickedUpPerRPC(t *testing.T) {
	ca := newTestCA(t)
	serving := ca.leaf(t, proctorServiceDNSNames, true)
	addr, rec := startProctor(t, &serving)

	tokenFile := writeTokenFile(t, t.TempDir(), "rotated-token-0")
	caFile := writeCAFile(t, t.TempDir(), ca.PEM)
	resolver, closeProctor, err := DialProctor(context.Background(), addr, ProctorTLS{CAFile: caFile, TokenFile: tokenFile})
	if err != nil {
		t.Fatalf("DialProctor: %v", err)
	}
	defer closeProctor() //nolint:errcheck

	call := func() {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := resolver.Resolve(ctx, &egressv1.ResolveRequest{Host: "pypi.org"}); err != nil {
			t.Fatalf("Resolve: %v", err)
		}
	}
	call()
	// kubelet rotation: the projected file is swapped under the mount.
	if err := os.WriteFile(tokenFile, []byte("rotated-token-1\n"), 0o600); err != nil {
		t.Fatalf("rotate token: %v", err)
	}
	call()

	rec.mu.Lock()
	defer rec.mu.Unlock()
	want := []string{"Bearer rotated-token-0", "Bearer rotated-token-1"}
	if len(rec.authed) != len(want) {
		t.Fatalf("server saw %d auth values %v, want %d", len(rec.authed), rec.authed, len(want))
	}
	for i := range want {
		if rec.authed[i] != want[i] {
			t.Errorf("authed[%d] = %q, want %q", i, rec.authed[i], want[i])
		}
	}
}

// TestDialProctorCAFileReload: the CA bundle is re-read when it changes on
// disk (trust-anchor rotation), so a newly rotated proctor leaf verifies
// without restarting the decision-point.
func TestDialProctorCAFileReload(t *testing.T) {
	oldCA := newTestCA(t)
	newCA := newTestCA(t)
	// Server serves a leaf signed by the NEW CA (rotation completed).
	serving := newCA.leaf(t, proctorServiceDNSNames, true)
	addr, _ := startProctor(t, &serving)

	caFile := writeCAFile(t, t.TempDir(), oldCA.PEM)
	resolver, closeProctor, err := DialProctor(context.Background(), addr, ProctorTLS{CAFile: caFile})
	if err != nil {
		t.Fatalf("DialProctor: %v", err)
	}
	defer closeProctor() //nolint:errcheck

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := resolver.Resolve(ctx, &egressv1.ResolveRequest{Host: "pypi.org"}); err == nil {
		t.Fatal("Resolve against the stale trust anchor succeeded, want a failure")
	}

	// Rotate the mounted CA bundle to the new trust anchor. Kubelet's
	// configMap/secret projection swaps the file behind the mount path
	// (remove + new inode); the next connection re-reads it.
	if err := os.Remove(caFile); err != nil {
		t.Fatalf("remove CA file: %v", err)
	}
	if err := os.WriteFile(caFile, []byte(newCA.PEM), 0o600); err != nil {
		t.Fatalf("rotate CA file: %v", err)
	}
	// The channel reconnects with backoff after the stale-anchor failure;
	// the next handshake re-reads the bundle. Poll until the rotation is
	// picked up (bounded well under the test deadline).
	deadline := time.Now().Add(15 * time.Second)
	for {
		ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
		_, err := resolver.Resolve(ctx2, &egressv1.ResolveRequest{Host: "pypi.org"})
		cancel2()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("CA rotation was not picked up within 15s: %v", err)
		}
	}
}

// TestDialProctorMissingTokenFileFailsFastAtStartup: a missing or empty
// token file aborts dial setup (symmetric with the eager CA validation) so a
// deterministic token misconfig surfaces at startup instead of silently
// killing the escalation path with per-RPC errors. No request ever reaches
// the proctor.
func TestDialProctorMissingTokenFileFailsFastAtStartup(t *testing.T) {
	ca := newTestCA(t)
	serving := ca.leaf(t, proctorServiceDNSNames, true)
	addr, rec := startProctor(t, &serving)

	missing := filepath.Join(t.TempDir(), "does-not-exist")
	if _, _, err := DialProctor(context.Background(), addr, ProctorTLS{
		CAFile:    writeCAFile(t, t.TempDir(), ca.PEM),
		TokenFile: missing,
	}); err == nil {
		t.Error("DialProctor accepted a missing token file, want a startup error")
	}

	empty := writeTokenFile(t, t.TempDir(), "\n")
	if _, _, err := DialProctor(context.Background(), addr, ProctorTLS{
		CAFile:    writeCAFile(t, t.TempDir(), ca.PEM),
		TokenFile: empty,
	}); err == nil {
		t.Error("DialProctor accepted an empty token file, want a startup error")
	}

	rec.mu.Lock()
	got := len(rec.authed)
	rec.mu.Unlock()
	if got != 0 {
		t.Errorf("missing/empty-token dial delivered %d request(s) to the server, want 0", got)
	}
}

// TestDialProctorTokenWithoutCAStaysPlaintextNoBearer: a token configured
// without a CA never rides the dial (cmd/decision-point rejects the pair at
// startup; this pins the library-level guarantee that the bearer is only
// ever attached over TLS).
func TestDialProctorTokenWithoutCAStaysPlaintextNoBearer(t *testing.T) {
	addr, rec := startProctor(t, nil)
	tokenFile := writeTokenFile(t, t.TempDir(), "never-attached")

	resolver, closeProctor, err := DialProctor(context.Background(), addr, ProctorTLS{TokenFile: tokenFile})
	if err != nil {
		t.Fatalf("DialProctor: %v", err)
	}
	defer closeProctor() //nolint:errcheck

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := resolver.Resolve(ctx, &egressv1.ResolveRequest{Host: "pypi.org"}); err != nil {
		t.Fatalf("plaintext dial with a token configured: %v", err)
	}
	rec.mu.Lock()
	got := append([]string(nil), rec.authed...)
	rec.mu.Unlock()
	if len(got) != 0 {
		t.Errorf("plaintext dial attached bearer %v, want none", got)
	}
}

// TestFileBearerContract pins the PerRPCCredentials contract: TLS-only by
// definition, and an empty token file is an error, never a silent empty
// bearer.
func TestFileBearerContract(t *testing.T) {
	b := &fileBearer{path: filepath.Join(t.TempDir(), "token")}
	if !b.RequireTransportSecurity() {
		t.Error("fileBearer.RequireTransportSecurity() = false; the bearer must be TLS-only")
	}
	if _, err := b.GetRequestMetadata(context.Background(), ""); err == nil {
		t.Error("GetRequestMetadata with a missing token file succeeded, want an error")
	}
	path := writeTokenFile(t, t.TempDir(), "  abc123\n")
	b.path = path
	md, err := b.GetRequestMetadata(context.Background(), "")
	if err != nil {
		t.Fatalf("GetRequestMetadata: %v", err)
	}
	if got, want := md["authorization"], "Bearer abc123"; got != want {
		t.Errorf("authorization = %q, want %q (token trimmed, Bearer scheme)", got, want)
	}
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(empty, []byte("\n"), 0o600); err != nil {
		t.Fatalf("write empty token: %v", err)
	}
	if _, err := (&fileBearer{path: empty}).GetRequestMetadata(context.Background(), ""); err == nil {
		t.Error("GetRequestMetadata with an empty token file succeeded, want an error")
	}
}

// TestNewCAPoolProviderRejectsGarbage: a bad path or a PEM file with no
// certificates fails at dial setup, not silently at handshake time.
func TestNewCAPoolProviderRejectsGarbage(t *testing.T) {
	if _, err := newCAPoolProvider(filepath.Join(t.TempDir(), "missing.crt")); err == nil {
		t.Error("newCAPoolProvider accepted a missing file, want an error")
	}
	dir := t.TempDir()
	garbage := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(garbage, []byte("not a certificate"), 0o600); err != nil {
		t.Fatalf("write garbage: %v", err)
	}
	if _, err := newCAPoolProvider(garbage); err == nil {
		t.Error("newCAPoolProvider accepted a file with no PEM certificates, want an error")
	}
}

// TestNewCAPoolProviderStartupRotationSelfCorrects pins the stat-before-read
// ordering in newCAPoolProvider: a rotation landing between the startup stat
// and the read must be detected by the first certsFor call, not pinned as
// unchanged. (Statting after the read instead would pair the old pool with
// the new file's stat and serve a stale trust anchor forever.)
func TestNewCAPoolProviderStartupRotationSelfCorrects(t *testing.T) {
	oldCA := newTestCA(t)
	newCA := newTestCA(t)
	file := writeCAFile(t, t.TempDir(), oldCA.PEM)
	// Rotated bundle is distinct in size AND content: old + new CA.
	rotatedPEM := oldCA.PEM + newCA.PEM

	oldPool := x509.NewCertPool()
	if !oldPool.AppendCertsFromPEM([]byte(oldCA.PEM)) {
		t.Fatal("parse old CA PEM")
	}

	p, err := newCAPoolProviderWithReadHook(file, func() (*x509.CertPool, error) {
		// Rotation lands in the startup window (after the constructor's
		// stat, before the read is recorded): kubelet swaps the bundle and
		// the startup read still completes with the OLD content.
		if err := os.WriteFile(file, []byte(rotatedPEM), 0o600); err != nil {
			t.Fatalf("rotate CA file: %v", err)
		}
		return oldPool, nil
	})
	if err != nil {
		t.Fatalf("newCAPoolProviderWithReadHook: %v", err)
	}

	got, err := p.certsFor()
	if err != nil {
		t.Fatalf("certsFor: %v", err)
	}
	want := x509.NewCertPool()
	if !want.AppendCertsFromPEM([]byte(rotatedPEM)) {
		t.Fatal("parse rotated CA PEM")
	}
	// Equal compares the pools' certificates: the first certsFor call must
	// see the rotated file (stat drift) and serve the NEW bundle, not the
	// stale single-CA pool pinned at startup.
	if !got.Equal(want) {
		t.Errorf("certsFor served a stale pool; want the rotated 2-cert bundle (startup stat/read order pinned the old one)")
	}
}
