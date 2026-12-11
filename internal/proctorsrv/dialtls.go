// Authenticated TLS for the decision-point → proctor escalation dial
// (issue #89, enforced by issue #93 closing #33; docs/PROCTOR-AUTH.md §2):
// a CA-file root pool verifying the proctor's serving certificate
// (re-read on rotation), and an audience-scoped projected ServiceAccount
// token attached as a per-RPC Bearer that re-reads the mounted token file
// per RPC (kubelet rotates projected tokens hourly). The dial is
// MANDATORILY authenticated: with no CA configured DialProctor fails
// instead of falling back to plaintext (the plaintext-Resolve channel of
// issue #33 is closed).
//
// The bearer is NEVER attached over plaintext: RequireTransportSecurity is
// true, and the TLS transport is the only dial mode. Verdict semantics do
// not change — a proctor Allowed=true answer remains a hint re-validated
// against the decision-point's own grant cache (escalation.go), so an
// authentication failure only degrades the hold to the ordinary structured
// 403 (fail-open shipping, fail-closed verdicts).
package proctorsrv

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// ProctorTLS configures the authenticated TLS escalation dial.
//
// Both fields are paths into files mounted into the pod (a ConfigMap
// ca.crt and a projected ServiceAccount token). Both are required whenever
// a proctor address is configured (issue #93): cmd/decision-point enforces
// it at startup, and DialProctor itself refuses a CA-less (plaintext) dial.
// The bearer is only ever attached over the TLS transport.
type ProctorTLS struct {
	// CAFile is the PEM CA bundle verifying the proctor's serving leaf
	// (the DNS SANs documented in docs/PROCTOR-AUTH.md §3.1:
	// agentrunner-envoyegress.agentrunner-egress.svc[.cluster.local]).
	// The file is re-read when it changes on disk (trust-anchor rotation
	// without a pod restart); the previous pool keeps serving if a
	// rotation-in-flight read fails (stale CAs only fail closed). Required.
	CAFile string
	// TokenFile is the projected ServiceAccount token (audience
	// agentrunner-egress-proctor) attached as a per-RPC Bearer. It is
	// re-read per RPC, so kubelet's periodic token rotation is picked up
	// without reconnecting. Optional at the library level (the token only
	// ever rides TLS), but REQUIRED in practice: cmd/decision-point refuses
	// --proctor-address without both files, and a tokenless caller is
	// rejected by the proctor's --auth-mode=required.
	TokenFile string
}

// Enabled reports whether the authenticated TLS dial is configured (a CA
// file is present). DialProctor no longer offers a plaintext mode, so a
// false result is a dial-time error, not a fallback.
func (c ProctorTLS) Enabled() bool { return c.CAFile != "" }

// caPoolProvider serves a *x509.CertPool loaded from a CA file, re-reading
// the file whenever it changes on disk (mtime or size moved, or the inode
// was swapped) so trust-anchor rotation needs no pod restart. The shape
// mirrors cmd/proctor's reloadCertLoader (the server side, issue #87).
//
// A failed re-read while a previous pool is already loaded keeps serving the
// previous pool: a rotation-in-flight transient must not drop escalation,
// and a stale CA pool can only fail closed (an untrusted leaf). With no pool
// loaded yet, the error propagates and the handshake fails.
type caPoolProvider struct {
	file string

	// readHook overrides the disk read performed at startup (nil in
	// production). Tests use it to simulate a rotation landing inside the
	// startup window, pinning the stat-before-read ordering.
	readHook func() (*x509.CertPool, error)

	mu    sync.Mutex
	certs *x509.CertPool
	stat  os.FileInfo
}

// newCAPoolProvider reads the CA file once and records the stat it was read
// from, so a bad path or malformed PEM fails startup fast instead of at the
// first handshake.
func newCAPoolProvider(file string) (*caPoolProvider, error) {
	return newCAPoolProviderWithReadHook(file, nil)
}

// newCAPoolProviderWithReadHook is newCAPoolProvider with an injectable
// startup read (tests only); readHook nil means the normal file read.
func newCAPoolProviderWithReadHook(file string, readHook func() (*x509.CertPool, error)) (*caPoolProvider, error) {
	p := &caPoolProvider{file: file, readHook: readHook}
	// Stat BEFORE reading (same order as certsFor below): if a rotation
	// lands in this window, the recorded stat still describes the old file,
	// so the next certsFor call detects the drift and re-reads. Statting
	// after reading instead would pin the NEW file's stat against the OLD
	// pool and serve a stale trust anchor for the process lifetime.
	stat, err := os.Stat(file)
	if err != nil {
		return nil, fmt.Errorf("stat CA file %q: %w", file, err)
	}
	read := p.read
	if readHook != nil {
		read = readHook
	}
	pool, err := read()
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	p.certs = pool
	p.stat = stat
	p.mu.Unlock()
	return p, nil
}

// certsFor returns the current CA pool, re-reading the file when it changed.
func (p *caPoolProvider) certsFor() (*x509.CertPool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	curStat, statErr := os.Stat(p.file)
	if p.certs != nil && statErr == nil && !statChanged(p.stat, curStat) {
		return p.certs, nil
	}
	pool, err := p.read()
	if err != nil {
		if p.certs != nil {
			return p.certs, nil // rotation in flight: keep the previous pool
		}
		return nil, err
	}
	p.certs = pool
	if statErr == nil {
		p.stat = curStat
	}
	return pool, nil
}

// read loads the PEM bundle from disk into a fresh pool.
func (p *caPoolProvider) read() (*x509.CertPool, error) {
	pem, err := os.ReadFile(p.file)
	if err != nil {
		return nil, fmt.Errorf("read CA file %q: %w", p.file, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("CA file %q contains no parsable PEM certificates", p.file)
	}
	return pool, nil
}

// statChanged reports whether a re-stat shows a different file: a different
// inode (kubelet/configMap projection swaps files behind the mount path), or
// the same inode with a moved size or mtime (in-place rewrite).
func statChanged(prev, cur os.FileInfo) bool {
	if prev == nil {
		return true
	}
	if cur == nil {
		return true
	}
	if !os.SameFile(prev, cur) {
		return true
	}
	if prev.Size() != cur.Size() {
		return true
	}
	return !prev.ModTime().Equal(cur.ModTime())
}

// tlsAuthInfo is the credentials.AuthInfo reported after the TLS handshake
// (gRPC surfaces it as the connection's AuthInfo; nothing else consumes it).
type tlsAuthInfo struct {
	credentials.CommonAuthInfo
	state tls.ConnectionState
}

// AuthType implements credentials.AuthInfo.
func (a *tlsAuthInfo) AuthType() string { return "tls" }

// caTransportCredentials is a credentials.TransportCredentials verifying the
// proctor's leaf against a reloadable CA pool. The server name comes from
// the dial target, so the documented Service DNS SANs (or IP SANs for
// loopback tests) verify like they would under credentials.NewTLS.
type caTransportCredentials struct {
	provider *caPoolProvider
}

var _ credentials.TransportCredentials = (*caTransportCredentials)(nil)

// ClientHandshake performs the TLS upgrade over rawConn with the current CA
// pool and the dial target's host as ServerName.
func (c *caTransportCredentials) ClientHandshake(ctx context.Context, authority string, rawConn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	pool, err := c.provider.certsFor()
	if err != nil {
		return nil, nil, err
	}
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    pool,
		// ALPN h2: the gRPC server requires it (credentials.NewServerTLSFromCert
		// sets NextProtos ["h2"]); without it the handshake aborts.
		NextProtos: []string{"h2"},
	}
	if host, _, err := net.SplitHostPort(authority); err == nil && host != "" {
		cfg.ServerName = host
	}
	conn := tls.Client(rawConn, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	return conn, &tlsAuthInfo{
		CommonAuthInfo: credentials.CommonAuthInfo{SecurityLevel: credentials.PrivacyAndIntegrity},
		state:          conn.ConnectionState(),
	}, nil
}

// ServerHandshake is unused: the escalation dial is client-only.
func (c *caTransportCredentials) ServerHandshake(net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return nil, nil, fmt.Errorf("proctor dial credentials are client-only")
}

// Info reports the TLS security protocol. SecurityVersion is deliberately
// left unset (deprecated: callers should read the connection's AuthInfo).
func (c *caTransportCredentials) Info() credentials.ProtocolInfo {
	return credentials.ProtocolInfo{SecurityProtocol: "tls"}
}

// Clone returns an equivalent set: the CA pool provider is shared, so a
// clone re-reads the same (reloadable) file.
func (c *caTransportCredentials) Clone() credentials.TransportCredentials {
	return &caTransportCredentials{provider: c.provider}
}

// OverrideServerName is a no-op: the server name is pinned to the dial
// target's host, which must match the certificate's SAN.
func (c *caTransportCredentials) OverrideServerName(string) error { return nil }

// fileBearer is a grpc PerRPCCredentials that re-reads a mounted projected
// ServiceAccount token file per RPC, so kubelet's periodic token rotation
// (hourly by default) is picked up without reconnecting the channel. The
// shape mirrors pkg/proctorclient's fileToken (the Approve/Deny caller side).
type fileBearer struct {
	path string
}

var _ credentials.PerRPCCredentials = (*fileBearer)(nil)

// GetRequestMetadata reads the token fresh on every RPC. An unreadable or
// empty token file is an error, never a silent empty bearer: the RPC fails
// and the escalation hold degrades to the ordinary structured 403 (an
// auth failure must fail closed, exactly like a proctor outage).
func (b *fileBearer) GetRequestMetadata(context.Context, ...string) (map[string]string, error) {
	raw, err := os.ReadFile(b.path)
	if err != nil {
		return nil, fmt.Errorf("read proctor token file %q: %w", b.path, err)
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return nil, fmt.Errorf("proctor token file %q is empty", b.path)
	}
	return map[string]string{"authorization": "Bearer " + token}, nil
}

// RequireTransportSecurity keeps the bearer TLS-only by contract: gRPC will
// refuse to send it on a plaintext transport even if it were ever wired
// there by mistake.
func (b *fileBearer) RequireTransportSecurity() bool { return true }

// dialOptions returns the gRPC dial options for the authenticated TLS dial.
// The dial is mandatorily authenticated (issue #93 closing #33): with no
// CA file there is no fallback — the plaintext dial the pre-#89 code kept
// for the migration bridge is refused, because the proctor now serves TLS
// with --auth-mode=required and a plaintext caller is unauthenticated. A
// configured token file attaches the per-RPC bearer (still TLS-only).
func (cfg ProctorTLS) dialOptions() ([]grpc.DialOption, error) {
	if !cfg.Enabled() {
		return nil, fmt.Errorf("proctor dial requires a CA bundle (--proctor-ca): the plaintext dial fallback is removed (issue #93 closing #33)")
	}
	provider, err := newCAPoolProvider(cfg.CAFile)
	if err != nil {
		return nil, fmt.Errorf("proctor TLS dial: %w", err)
	}
	opts := []grpc.DialOption{grpc.WithTransportCredentials(&caTransportCredentials{provider: provider})}
	if cfg.TokenFile != "" {
		// Symmetric startup validation of the bearer file (the CA is
		// validated eagerly above): a missing/empty/unreadable token path
		// fails startup fast instead of turning the escalation path
		// silently dead with per-RPC 'read proctor token file' errors.
		// This one-time read does not displace kubelet rotation: fileBearer
		// still re-reads the file per RPC as the source of truth.
		if err := validateTokenFile(cfg.TokenFile); err != nil {
			return nil, fmt.Errorf("proctor TLS dial: %w", err)
		}
		// Bearer only ever rides the TLS transport (fileBearer's
		// RequireTransportSecurity makes that a hard contract too).
		opts = append(opts, grpc.WithPerRPCCredentials(&fileBearer{path: cfg.TokenFile}))
	}
	return opts, nil
}

// validateTokenFile performs the one-time startup read of the bearer token
// file, mirroring fileBearer's per-RPC checks (existence + non-empty after
// trim) without echoing the token contents. Returns an error suitable for
// wrapping, never the token itself.
func validateTokenFile(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read proctor token file %q: %w", path, err)
	}
	if strings.TrimSpace(string(raw)) == "" {
		return fmt.Errorf("proctor token file %q is empty", path)
	}
	return nil
}
