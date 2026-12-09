package intake

import (
	"context"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/wrossmorrow/agentrunner-envoyegress/gen/egress/v1"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/healthz"
)

// TestResolveOverGRPCH2C exercises the real transport contract: a decision
// point dials the proctor with insecure (h2c) gRPC on the same listener that
// serves /healthz. This verifies the h2c.NewHandler wiring in cmd/proctor —
// that gRPC (HTTP/2 prior-knowledge) and the HTTP/1.1 health endpoint coexist
// on one port and that Resolve answers deny + a recorded reference end to end.
func TestResolveOverGRPCH2C(t *testing.T) {
	store := newFakeStore()
	srv := NewServer(store, &fakeNotifier{}, nil, WithApprovalWait(0))

	grpcServer := grpc.NewServer()
	egressv1.RegisterEgressServiceServer(grpcServer, srv)

	mux := healthz.Mux()
	mux.Handle("/", grpcServer)
	handler := h2c.NewHandler(mux, &http2.Server{})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	httpSrv := &http.Server{Handler: handler}
	go func() { _ = httpSrv.Serve(ln) }()
	defer func() { _ = httpSrv.Close() }()

	// /healthz still answers over HTTP/1.1 on the same listener.
	hc := &http.Client{Timeout: 5 * time.Second}
	hresp, err := hc.Get("http://" + ln.Addr().String() + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	_ = hresp.Body.Close()
	if hresp.StatusCode != http.StatusOK {
		t.Errorf("/healthz = %d, want 200", hresp.StatusCode)
	}

	conn, err := grpc.NewClient(ln.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	client := egressv1.NewEgressServiceClient(conn)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := client.Resolve(ctx, resolveReq("pypi.org", "agents", "builder"))
	if err != nil {
		t.Fatalf("Resolve over gRPC: %v", err)
	}
	if resp.GetAllowed() {
		t.Fatal("must deny")
	}
	if resp.GetEscalationRef() == "" {
		t.Fatalf("expected a recorded escalation reference, got %+v", resp)
	}
	if !strings.Contains(resp.GetGuidance(), resp.GetEscalationRef()) {
		t.Errorf("guidance %q must carry ref %q", resp.GetGuidance(), resp.GetEscalationRef())
	}
	if store.count() != 1 {
		t.Fatalf("expected 1 committed CR, got %d", store.count())
	}
}
