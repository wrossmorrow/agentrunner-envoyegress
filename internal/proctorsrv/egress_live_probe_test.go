package proctorsrv_test

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"
)

// TestLiveEgressProbe is a temporary live-cluster probe (DO NOT MERGE) used
// to observe Envoy egress enforcement, x-agentrunner-egress-* denial headers,
// and proctor escalation hold behavior from inside a runner pod.
//
// It is gated behind EGRESS_LIVE_PROBE so the default suite (just check /
// go test ./...) never performs live network I/O. When enabled, all outcomes
// — allow, 403 deny, or transport error — are observed via t.Logf only:
// a deny is the system's intended fail-closed posture and must not fail the
// build, and the probe must not depend on external network availability.
func TestLiveEgressProbe(t *testing.T) {
	if os.Getenv("EGRESS_LIVE_PROBE") == "" {
		t.Skip("set EGRESS_LIVE_PROBE=1 to run this live-cluster probe")
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.OnProxyConnectResponse = func(_ context.Context, proxyURL *url.URL, connectReq *http.Request, proxyResp *http.Response) error {
		t.Logf("CONNECT %s via %s -> %s headers=%v", connectReq.Host, proxyURL, proxyResp.Status, proxyResp.Header)
		return nil
	}

	client := &http.Client{
		Transport: tr,
		Timeout:   50 * time.Second,
	}

	for _, u := range []string{"http://example.com", "https://example.com"} {
		resp, err := client.Get(u)
		if err != nil {
			t.Logf("GET %s failed (observe-only): %v", u, err)
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 512))
		_ = resp.Body.Close()
		if readErr != nil {
			t.Logf("GET %s body read error: %v", u, readErr)
		}
		// Observe-only: log the outcome (200 allow or 403 deny both count as
		// successful probe observations); never fail the build on enforcement
		// behavior or network availability.
		t.Logf("GET %s -> %s headers=%v body=%q", u, resp.Status, resp.Header, string(body))
	}
}
