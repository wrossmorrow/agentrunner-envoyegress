package healthz

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestMuxHealthzOK(t *testing.T) {
	srv := httptest.NewServer(Mux())
	t.Cleanup(srv.Close)

	resp, err := http.Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", resp.StatusCode)
	}
}

func TestMuxHealthzWrongMethod(t *testing.T) {
	srv := httptest.NewServer(Mux())
	t.Cleanup(srv.Close)

	resp, err := http.Post(srv.URL+"/healthz", "text/plain", nil)
	if err != nil {
		t.Fatalf("POST /healthz: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", resp.StatusCode)
	}
}

func TestMuxOtherPath404(t *testing.T) {
	srv := httptest.NewServer(Mux())
	t.Cleanup(srv.Close)

	resp, err := http.Get(srv.URL + "/nope")
	if err != nil {
		t.Fatalf("GET /nope: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d, want 404", resp.StatusCode)
	}
}

func TestStartBindsAndStops(t *testing.T) {
	addr, stop, err := Start("127.0.0.1:0")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer stop()

	resp, err := http.Get("http://" + addr.String() + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", resp.StatusCode)
	}
}

func TestStartBindFailure(t *testing.T) {
	// Occupy a port, then try to bind it again: Start must return an error
	// so callers fail fast (non-zero exit) instead of running unhealthy.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("occupy port: %v", err)
	}
	defer ln.Close()

	if _, _, err := Start(ln.Addr().String()); err == nil {
		t.Fatal("Start on occupied addr: want error, got nil")
	}
}

// TestStartTLSHeldResponseNotCutOff pins the PR #96 review fix: net/http's
// Read/WriteTimeout on a TLS listener apply per HTTP/2 stream and would reset
// a held stream mid-flight (approve-during-hold waits up to ~25s), so start()
// must leave them zero on the TLS path. A handler that holds past the
// configured read/write timeouts must still deliver its full response over
// TLS, while the plaintext h2 path (which hijacks gRPC streams and is
// immune to these deadlines anyway) keeps them for slowloris hygiene.
func TestStartTLSHeldResponseNotCutOff(t *testing.T) {
	origRead, origWrite := readTimeout, writeTimeout
	readTimeout = 100 * time.Millisecond
	writeTimeout = 100 * time.Millisecond
	t.Cleanup(func() { readTimeout, writeTimeout = origRead, origWrite })

	tlsCfg, pool := selfSignedTLSConfig(t)
	addr, stop, err := StartTLS("127.0.0.1:0", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// Hold longer than either configured timeout, like a held Resolve.
		time.Sleep(3 * readTimeout)
		_, _ = w.Write([]byte("ok\n"))
	}), tlsCfg)
	if err != nil {
		t.Fatalf("StartTLS: %v", err)
	}
	defer stop()

	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "localhost"},
	}}
	defer client.CloseIdleConnections()
	resp, err := client.Get("https://" + addr.String() + "/healthz")
	if err != nil {
		t.Fatalf("GET over TLS after held response: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "ok\n" {
		t.Errorf("status/body = %d/%q, want 200/%q", resp.StatusCode, string(body), "ok\n")
	}
}

func selfSignedTLSConfig(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{"localhost"},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}, pool
}

// TestStartWithHandlerReadHeaderTimeout verifies slowloris hygiene: a
// connection that opens but never completes its request headers is closed
// once ReadHeaderTimeout elapses.
func TestStartWithHandlerReadHeaderTimeout(t *testing.T) {
	orig := readHeaderTimeout
	readHeaderTimeout = 100 * time.Millisecond
	t.Cleanup(func() { readHeaderTimeout = orig })

	addr, stop, err := Start("127.0.0.1:0")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer stop()

	conn, err := net.Dial("tcp", addr.String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	// Write a partial request (headers never terminated) and expect the
	// server to close the connection rather than hold it open.
	if _, err := conn.Write([]byte("GET /healthz HTTP/1.1\r\nHost: x")); err != nil {
		t.Fatalf("write partial request: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err != io.EOF {
		t.Errorf("read after ReadHeaderTimeout = %v, want io.EOF", err)
	}
}
