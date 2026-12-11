package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	"github.com/wrossmorrow/agentrunner-envoyegress/internal/intake"
)

// TestDebugMuxHealthAndMetrics verifies the issue #86 listener split at the
// handler level:
//
//   - the dedicated health/debug mux (--health-addr) serves GET /healthz and
//     GET /metrics and nothing else;
//   - the escalation debug mux (--addr) still serves the same two endpoints
//     (the migration bridge) plus its "/" gRPC fallback, so image and
//     manifest can roll out in either order.
//
// The escalation mux is exercised through h2c.NewHandler exactly as serve()
// wires it, so the plain HTTP/1.1 probe/scrape paths are covered too.
func TestDebugMuxHealthAndMetrics(t *testing.T) {
	metrics := intake.NewMetrics(nil)
	probe := prometheus.NewCounter(prometheus.CounterOpts{Name: "proctor_probe_counter_total"})
	metrics.Registry().MustRegister(probe)
	probe.Inc()

	// Dedicated health listener: /healthz + /metrics only, no gRPC surface.
	healthSrv := httptest.NewServer(debugMux(metrics))
	defer healthSrv.Close()

	// Escalation debug listener: same endpoints plus "/" -> gRPC, wrapped in
	// h2c exactly like serve() does.
	var grpcHits atomic.Int32
	escMux := debugMux(metrics)
	escMux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		grpcHits.Add(1)
		http.NotFound(w, r)
	}))
	escSrv := httptest.NewServer(h2c.NewHandler(escMux, &http2.Server{}))
	defer escSrv.Close()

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

	// Migration bridge: both endpoints still on the escalation mux too.
	if code, _ := getStatus(t, escSrv.URL+"/healthz"); code != http.StatusOK {
		t.Errorf("addr GET /healthz = %d, want 200 (migration bridge regressed)", code)
	}
	if code, _ := getStatus(t, escSrv.URL+"/metrics"); code != http.StatusOK {
		t.Errorf("addr GET /metrics = %d, want 200 (migration bridge regressed)", code)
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
