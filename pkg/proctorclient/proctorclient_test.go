package proctorclient_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	egressv1 "github.com/wrossmorrow/agentrunner-envoyegress/gen/egress/v1"
	"github.com/wrossmorrow/agentrunner-envoyegress/pkg/proctorclient"
)

// ---- in-process TLS proctor stand-in -------------------------------------

// fakeEgressServer is a configurable EgressServiceServer that records the
// bearer credentials and requests it receives.
type fakeEgressServer struct {
	egressv1.UnimplementedEgressServiceServer

	mu           sync.Mutex
	approves     []*egressv1.ApproveRequest
	denies       []*egressv1.DenyRequest
	authHeaders  []string
	approveReply func(*egressv1.ApproveRequest) (*egressv1.ApproveResponse, error)
	denyReply    func(*egressv1.DenyRequest) (*egressv1.DenyResponse, error)
}

func (s *fakeEgressServer) Approve(ctx context.Context, req *egressv1.ApproveRequest) (*egressv1.ApproveResponse, error) {
	s.mu.Lock()
	s.approves = append(s.approves, req)
	s.authHeaders = append(s.authHeaders, authHeader(ctx))
	reply := s.approveReply
	s.mu.Unlock()
	if reply != nil {
		return reply(req)
	}
	return &egressv1.ApproveResponse{EscalationRef: req.GetEscalationRef()}, nil
}

func (s *fakeEgressServer) Deny(ctx context.Context, req *egressv1.DenyRequest) (*egressv1.DenyResponse, error) {
	s.mu.Lock()
	s.denies = append(s.denies, req)
	s.authHeaders = append(s.authHeaders, authHeader(ctx))
	reply := s.denyReply
	s.mu.Unlock()
	if reply != nil {
		return reply(req)
	}
	return &egressv1.DenyResponse{EscalationRef: req.GetEscalationRef()}, nil
}

func authHeader(ctx context.Context) string {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return ""
	}
	return strings.Join(md.Get("authorization"), ",")
}

func (s *fakeEgressServer) counts() (approves, denies int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.approves), len(s.denies)
}

func (s *fakeEgressServer) lastAuth() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.authHeaders) == 0 {
		return ""
	}
	return s.authHeaders[len(s.authHeaders)-1]
}

// makeCA returns a throwaway self-signed CA.
func makeCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "proctorclient-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	return ca, key
}

// leafFor issues a server cert for the CA, valid for localhost/127.0.0.1.
func leafFor(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func writeFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	return path
}

// startProctor boots an in-process gRPC server with TLS terminated by a
// test CA, plus a token file, and returns the dial address, caFile, and
// tokenFile paths.
func startProctor(t *testing.T, srv egressv1.EgressServiceServer) (addr, caFile, tokenFile string) {
	t.Helper()
	dir := t.TempDir()

	ca, caKey := makeCA(t)
	certPEM, keyPEM := leafFor(t, ca, caKey)
	certFile := writeFile(t, dir, "serving.crt", certPEM)
	keyFile := writeFile(t, dir, "serving.key", keyPEM)
	caFile = writeFile(t, dir, "ca.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}))

	grpcSrv := grpc.NewServer(grpc.Creds(mustServerCreds(t, certFile, keyFile)))
	egressv1.RegisterEgressServiceServer(grpcSrv, srv)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() { _ = grpcSrv.Serve(lis) }()
	t.Cleanup(grpcSrv.Stop)

	tokenFile = writeFile(t, dir, "token", []byte("token-v1"))
	return lis.Addr().String(), caFile, tokenFile
}

func mustServerCreds(t *testing.T, certFile, keyFile string) credentials.TransportCredentials {
	t.Helper()
	creds, err := credentials.NewServerTLSFromFile(certFile, keyFile)
	if err != nil {
		t.Fatalf("server TLS creds: %v", err)
	}
	return creds
}

func dialClient(t *testing.T, addr, caFile, tokenFile string) *proctorclient.Client {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, err := proctorclient.Dial(ctx, addr, caFile, tokenFile)
	if err != nil {
		t.Fatalf("Dial(%s): %v", addr, err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// ---- tests ----------------------------------------------------------------

func TestDialRejectsBadInputs(t *testing.T) {
	ctx := context.Background()
	_, caFile, tokenFile := startProctor(t, &fakeEgressServer{})

	if _, err := proctorclient.Dial(ctx, "", caFile, tokenFile); err == nil {
		t.Error("empty addr: want error")
	}
	if _, err := proctorclient.Dial(ctx, "localhost:1", "", tokenFile); err == nil {
		t.Error("empty caFile: want error")
	}
	if _, err := proctorclient.Dial(ctx, "localhost:1", caFile, ""); err == nil {
		t.Error("empty tokenFile: want error")
	}
	if _, err := proctorclient.Dial(ctx, "localhost:1", caFile, filepath.Join(t.TempDir(), "missing-token")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing token file: want os.ErrNotExist, got %v", err)
	}
	if _, err := proctorclient.Dial(ctx, "localhost:1", filepath.Join(t.TempDir(), "missing-ca"), tokenFile); err == nil {
		t.Error("missing caFile: want error")
	}
}

func TestDialRejectsUntrustedCA(t *testing.T) {
	addr, _, tokenFile := startProctor(t, &fakeEgressServer{})

	// A different CA bundle must not verify the proctor's certificate:
	// the bearer token must never ride a connection the client cannot
	// authenticate, so Dial itself must fail.
	dir := t.TempDir()
	otherCA, otherKey := makeCA(t)
	caFile := writeFile(t, dir, "other-ca.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: otherCA.Raw}))
	_ = otherKey

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := proctorclient.Dial(ctx, addr, caFile, tokenFile); err == nil {
		t.Fatal("untrusted CA: want Dial error, got nil")
	}
}

func TestApproveDenyRoundTripAndTokenRotation(t *testing.T) {
	fake := &fakeEgressServer{}
	addr, caFile, tokenFile := startProctor(t, fake)
	client := dialClient(t, addr, caFile, tokenFile)
	ctx := context.Background()

	res, err := client.Approve(ctx, proctorclient.ApproveParams{
		EscalationRef: "agents-run/grant-abc123",
		ApprovedBy:    "octocat",
		TTL:           4 * time.Hour,
		Hosts:         []string{"api.example.com"},
		AdminHosts:    []string{"admin.example.com"},
		Source:        "https://example.com/pr/42",
	})
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	if res.GetEscalationRef() != "agents-run/grant-abc123" || res.GetAlreadyApproved() {
		t.Errorf("Approve response = %+v", res)
	}
	fake.mu.Lock()
	req := fake.approves[0]
	fake.mu.Unlock()
	if req.GetApprovedBy() != "octocat" || req.GetTtlSeconds() != 14400 ||
		strings.Join(req.GetHosts(), ",") != "api.example.com" ||
		strings.Join(req.GetAdminHosts(), ",") != "admin.example.com" ||
		req.GetSource() != "https://example.com/pr/42" {
		t.Errorf("server saw %+v", req)
	}
	if got := fake.lastAuth(); got != "Bearer token-v1" {
		t.Errorf("authorization header = %q, want %q", got, "Bearer token-v1")
	}

	// Token rotation: kubelet rewrites the projected token in place; the
	// next RPC must carry the NEW token without redialing.
	if err := os.WriteFile(tokenFile, []byte("token-v2\n"), 0o600); err != nil {
		t.Fatalf("rotate token: %v", err)
	}
	if _, err := client.Deny(ctx, proctorclient.DenyParams{
		EscalationRef: "agents-run/grant-abc123",
		DeniedBy:      "octocat",
		Reason:        "host not justified",
	}); err != nil {
		t.Fatalf("Deny: %v", err)
	}
	fake.mu.Lock()
	denyReq := fake.denies[0]
	fake.mu.Unlock()
	if denyReq.GetDeniedBy() != "octocat" || denyReq.GetReason() != "host not justified" {
		t.Errorf("server saw %+v", denyReq)
	}
	if got := fake.lastAuth(); got != "Bearer token-v2" {
		t.Errorf("after rotation authorization header = %q, want %q", got, "Bearer token-v2")
	}
}

func TestMissingOrEmptyTokenFileFailsClosed(t *testing.T) {
	fake := &fakeEgressServer{}
	addr, caFile, tokenFile := startProctor(t, fake)
	client := dialClient(t, addr, caFile, tokenFile)
	ctx := context.Background()

	if err := os.Remove(tokenFile); err != nil {
		t.Fatalf("remove token: %v", err)
	}
	_, err := client.Approve(ctx, proctorclient.ApproveParams{
		EscalationRef: "agents-run/grant-1",
		ApprovedBy:    "octocat",
		TTL:           time.Hour,
	})
	if err == nil {
		t.Fatal("deleted token file: want error, got nil")
	}
	if !strings.Contains(err.Error(), "token") || !strings.Contains(err.Error(), "no such file") {
		t.Errorf("error should surface the missing token file: %v", err)
	}
	// The credentials failure travels back as an Unauthenticated RPC
	// failure: the call never leaves the client, and it is never
	// silently sent without credentials.
	if got := proctorclient.Code(err); got != codes.Unauthenticated {
		t.Errorf("Code(err) = %s, want Unauthenticated (err = %v)", got, err)
	}

	// An empty token file must not send an unauthenticated RPC either.
	if err := os.WriteFile(tokenFile, []byte("  \n"), 0o600); err != nil {
		t.Fatalf("rewrite token: %v", err)
	}
	if _, err := client.Deny(ctx, proctorclient.DenyParams{EscalationRef: "ns/grant-1", DeniedBy: "octocat"}); err == nil {
		t.Fatal("empty token file: want error, got nil")
	}

	if approves, denies := fake.counts(); approves != 0 || denies != 0 {
		t.Errorf("credential failures reached the server (approves=%d denies=%d)", approves, denies)
	}
}

func TestErrorMapping(t *testing.T) {
	tests := []struct {
		name string
		err  error
		code codes.Code
	}{
		{"internal (store/commit failure, incl. missing CR)", status.Error(codes.Internal, `intake: fetch escalation "grant-1": egressgrant "grant-1" not found`), codes.Internal},
		{"permission denied", status.Error(codes.PermissionDenied, "caller lacks approve verb"), codes.PermissionDenied},
		{"failed precondition", status.Error(codes.FailedPrecondition, "proctor must serve TLS with --auth-mode=required"), codes.FailedPrecondition},
		{"unauthenticated", status.Error(codes.Unauthenticated, "TokenReview: token has expired"), codes.Unauthenticated},
		{"invalid argument", status.Error(codes.InvalidArgument, "ttl_seconds exceeds 604800"), codes.InvalidArgument},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeEgressServer{
				approveReply: func(*egressv1.ApproveRequest) (*egressv1.ApproveResponse, error) {
					return nil, tc.err
				},
			}
			addr, caFile, tokenFile := startProctor(t, fake)
			client := dialClient(t, addr, caFile, tokenFile)

			_, err := client.Approve(context.Background(), proctorclient.ApproveParams{
				EscalationRef: "agents-run/grant-1",
				ApprovedBy:    "octocat",
				TTL:           time.Hour,
			})
			if err == nil {
				t.Fatal("want error, got nil")
			}
			if got := proctorclient.Code(err); got != tc.code {
				t.Errorf("Code(err) = %s, want %s (err = %v)", got, tc.code, err)
			}
			// The wrapper must preserve the ref for operator-facing logs
			// while remaining unwrappable.
			if !strings.Contains(err.Error(), "agents-run/grant-1") {
				t.Errorf("wrapped error lost the escalation ref: %v", err)
			}
			if got, ok := status.FromError(err); !ok || got.Code() != tc.code {
				t.Errorf("status.FromError(err) = %v, %v; want code %s", got, ok, tc.code)
			}
		})
	}
}

func TestClientSideValidation(t *testing.T) {
	fake := &fakeEgressServer{}
	addr, caFile, tokenFile := startProctor(t, fake)
	client := dialClient(t, addr, caFile, tokenFile)
	ctx := context.Background()

	bad := []struct {
		name string
		err  error
	}{
		{"approve: missing namespace in ref", wrapCall(func() error {
			_, e := client.Approve(ctx, proctorclient.ApproveParams{EscalationRef: "grant-1", ApprovedBy: "octocat", TTL: time.Hour})
			return e
		})},
		{"approve: missing approved_by", wrapCall(func() error {
			_, e := client.Approve(ctx, proctorclient.ApproveParams{EscalationRef: "ns/grant-1", TTL: time.Hour})
			return e
		})},
		{"approve: zero TTL", wrapCall(func() error {
			_, e := client.Approve(ctx, proctorclient.ApproveParams{EscalationRef: "ns/grant-1", ApprovedBy: "octocat"})
			return e
		})},
		{"approve: sub-second TTL (would truncate to ttl_seconds=0)", wrapCall(func() error {
			_, e := client.Approve(ctx, proctorclient.ApproveParams{EscalationRef: "ns/grant-1", ApprovedBy: "octocat", TTL: 999 * time.Millisecond})
			return e
		})},
		{"approve: TTL above CRD cap", wrapCall(func() error {
			_, e := client.Approve(ctx, proctorclient.ApproveParams{EscalationRef: "ns/grant-1", ApprovedBy: "octocat", TTL: proctorclient.MaxTTL + time.Minute})
			return e
		})},
		{"deny: missing denied_by", wrapCall(func() error {
			_, e := client.Deny(ctx, proctorclient.DenyParams{EscalationRef: "ns/grant-1"})
			return e
		})},
		{"deny: malformed ref", wrapCall(func() error {
			_, e := client.Deny(ctx, proctorclient.DenyParams{EscalationRef: "ns/a/b", DeniedBy: "octocat"})
			return e
		})},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if tc.err == nil {
				t.Fatal("want validation error, got nil")
			}
		})
	}
	if approves, denies := fake.counts(); approves != 0 || denies != 0 {
		t.Errorf("validation errors reached the server (approves=%d denies=%d)", approves, denies)
	}
	if got := proctorclient.Code(nil); got != codes.OK {
		t.Errorf("Code(nil) = %s, want OK", got)
	}
	if got := proctorclient.Code(errors.New("plain")); got != codes.Unknown {
		t.Errorf("Code(plain error) = %s, want Unknown", got)
	}
}

func wrapCall(f func() error) error { return f() }

// TestApproveSubSecondTTLValidation pins the whole-second-granularity
// contract: a positive TTL below 1s is rejected client-side (the wire field
// is ttl_seconds and would truncate to 0, which the proctor rejects with
// InvalidArgument), while exactly 1s passes and reaches the server as
// ttl_seconds=1.
func TestApproveSubSecondTTLValidation(t *testing.T) {
	fake := &fakeEgressServer{}
	addr, caFile, tokenFile := startProctor(t, fake)
	client := dialClient(t, addr, caFile, tokenFile)
	ctx := context.Background()

	_, err := client.Approve(ctx, proctorclient.ApproveParams{
		EscalationRef: "ns/grant-1", ApprovedBy: "octocat", TTL: 500 * time.Millisecond,
	})
	if err == nil {
		t.Fatal("sub-second TTL: want client-side validation error, got nil")
	}
	if !strings.Contains(err.Error(), "1s") {
		t.Errorf("sub-second TTL error should explain the granularity: %v", err)
	}

	if _, err := client.Approve(ctx, proctorclient.ApproveParams{
		EscalationRef: "ns/grant-1", ApprovedBy: "octocat", TTL: time.Second,
	}); err != nil {
		t.Fatalf("1s TTL at the boundary should pass client validation: %v", err)
	}
	fake.mu.Lock()
	req := fake.approves[0]
	fake.mu.Unlock()
	if req.GetTtlSeconds() != 1 {
		t.Errorf("ttl_seconds = %d, want 1", req.GetTtlSeconds())
	}
}
