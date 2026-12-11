// Package healthz provides the minimal health endpoint shared by the
// proctor (central) and decision-point binaries: GET /healthz → 200.
package healthz

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"time"
)

// Mux returns a handler serving GET /healthz → 200 "ok". Every other path
// 404s. Stdlib net/http only, per the manifest health-probe contract.
func Mux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	return mux
}

// Start binds addr synchronously (so callers can fail fast on a bind error)
// and serves /healthz in a background goroutine. It returns the actual
// listener address (useful with a :0 port) and a stop function that
// gracefully shuts the server down.
func Start(addr string) (net.Addr, func(), error) {
	return StartWithHandler(addr, Mux())
}

// Conservative fixed timeouts for the health/debug listener: in plaintext
// mode it serves /healthz and /metrics and the escalation gRPC surface rides
// h2c upgrades, whose hijacked connections are unaffected by server-level
// timeouts, so Slowloris hygiene with fixed bounds is safe. On the TLS
// listener these Read/Write deadlines instead apply per HTTP/2 stream and
// would reset any Resolve held longer than the timeout mid-hold
// (approve-during-hold waits up to ~25s), so start() skips them there. Vars so tests can shrink them.
var (
	readHeaderTimeout = 10 * time.Second
	readTimeout       = 10 * time.Second
	writeTimeout      = 10 * time.Second
	idleTimeout       = 60 * time.Second
)

// StartWithHandler is Start with an explicit handler: the central proctor
// serves the escalation gRPC surface, /metrics, and /healthz from one small
// debug listener, so the mux is assembled by the caller.
func StartWithHandler(addr string, h http.Handler) (net.Addr, func(), error) {
	return start(addr, &http.Server{Handler: h})
}

// StartTLS is StartWithHandler with a TLS config on the listener: the
// central proctor's opt-in escalation TLS mode (issue #87). TLSConfig.GetCertificate
// is expected to reload the served pair from disk, so cert-manager leaf
// rotation needs no restart; ALPN then negotiates h2 (the gRPC surface) and
// http/1.1 (the plain /healthz + /metrics copies) on the same port.
func StartTLS(addr string, h http.Handler, tlsCfg *tls.Config) (net.Addr, func(), error) {
	return start(addr, &http.Server{Handler: h, TLSConfig: tlsCfg})
}

// start binds addr synchronously (so callers can fail fast on a bind error)
// and serves srv in a background goroutine. It returns the actual listener
// address (useful with a :0 port) and a stop function that gracefully shuts
// the server down.
func start(addr string, srv *http.Server) (net.Addr, func(), error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	if srv.TLSConfig == nil {
		// Plaintext h2c hijacks gRPC streams, so these deadlines never
		// apply to them; a TLS/HTTP2 listener applies them per stream
		// and would reset any Resolve held longer than the read/write
		// timeout (approve-during-hold waits up to ~25s) mid-flight.
		srv.ReadTimeout = readTimeout
		srv.WriteTimeout = writeTimeout
	}
	srv.ReadHeaderTimeout = readHeaderTimeout
	srv.IdleTimeout = idleTimeout
	if srv.TLSConfig != nil {
		go func() { _ = srv.ServeTLS(ln, "", "") }()
	} else {
		go func() { _ = srv.Serve(ln) }()
	}
	stop := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}
	return ln.Addr(), stop, nil
}
