// Command proctor is the central component (source of truth) for agentrunner
// egress: it owns EgressGrant CR writes and escalation intake from decision
// points. Both responsibilities are wired in later work items — see
// docs/ARCHITECTURE.md. This skeleton serves the health endpoint only; there
// is no gRPC server, CRD surface, or policy wiring yet.
//
// The Envoy ext_proc server (the "decision-point" role) is a separate binary:
// cmd/decision-point.
package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/wrossmorrow/agentrunner-envoyegress/internal/healthz"
)

func main() {
	logger := slog.Default()
	healthAddr := flag.String("health-addr", ":8080", "address for the health listener serving GET /healthz")
	flag.Parse()

	addr, stop, err := healthz.Start(*healthAddr)
	if err != nil {
		logger.Error("failed to bind health listener", "addr", *healthAddr, "error", err)
		os.Exit(1)
	}
	defer stop()
	logger.Info("proctor (central) skeleton starting", "health-addr", addr.String())

	// Block until interrupted; the real wiring lands in later work items.
	ctx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()
	<-ctx.Done()
	logger.Info("proctor (central) skeleton shutting down")
}
