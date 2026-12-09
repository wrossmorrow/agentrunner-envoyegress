package proctorsrv_test

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"testing"
	"time"
)

// TestLiveEgressProbe is a temporary live-cluster probe (DO NOT MERGE) used
// to observe Envoy egress enforcement, x-agentrunner-egress-* denial headers,
// and proctor escalation hold behavior from inside a runner pod.
func TestLiveEgressProbe(t *testing.T) {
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
			t.Errorf("GET %s failed: %v", u, err)
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 512))
		_ = resp.Body.Close()
		if readErr != nil {
			t.Logf("GET %s body read error: %v", u, readErr)
		}
		t.Logf("GET %s -> %s headers=%v body=%q", u, resp.Status, resp.Header, string(body))
		if resp.StatusCode != http.StatusOK {
			t.Errorf("GET %s status = %d, want 200 (headers=%v body=%q)", u, resp.StatusCode, resp.Header, string(body))
		}
	}
}
