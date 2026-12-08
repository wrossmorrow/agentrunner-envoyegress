// Package healthz provides the minimal health endpoint shared by the
// proctor (central) and decision-point binaries: GET /healthz → 200.
package healthz

import (
	"context"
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

// Conservative fixed timeouts for the health/debug listener: it serves
// /healthz and /metrics (plain HTTP/1.1 only — no long-lived streams; the
// escalation gRPC surface rides h2c upgrades, whose hijacked connections
// are unaffected by server-level timeouts). Slowloris hygiene with fixed
// bounds is safe. Vars so tests can shrink them.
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
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
	}
	go func() { _ = srv.Serve(ln) }()
	stop := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}
	return ln.Addr(), stop, nil
}
