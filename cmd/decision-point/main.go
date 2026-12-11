// Command decision-point runs the agentrunner egress decision-point: the
// Envoy ext_proc server deployed as a sidecar next to Envoy. Envoy sends
// request headers, the Decider evaluates the static allowlist and the
// EgressGrant CRs watched from the pod's own namespace, and denials are
// structured 403s. The central component (EgressGrant writes, escalation
// intake) is the proctor — see docs/ARCHITECTURE.md.
//
// Fail closed: an empty allowlist denies every host, an unset caller
// identity denies with EGRESS_REQUEST_INVALID, and a grant source that
// cannot be reached (or has not synced) denies with
// EGRESS_GRANT_SOURCE_ERROR.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	epb "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/wrossmorrow/envoy-extproc-sdk-go"
	"google.golang.org/grpc"
	hpb "google.golang.org/grpc/health/grpc_health_v1"

	"github.com/wrossmorrow/agentrunner-envoyegress/internal/grants"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/healthz"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/policy"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/proctor"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/proctorsrv"
)

// extprocUnixSocketEnv is the env fallback for --extproc-unix-socket (same
// flagOrEnv precedence shape as the identity flags).
const extprocUnixSocketEnv = "EGRESS_EXTPROC_UNIX_SOCKET"

// defaultSocketMode is the default permission for the UDS ext_proc socket
// file. decision-point runs as 65532:65532 and the envoy sidecar as 101, so
// a 0660 socket would be unreachable by envoy unless the pod sets an fsGroup
// (wired in the manifest issue); 0666 is reachable by both without fsGroup.
const defaultSocketMode = "0666"

// flagOrEnv resolves a flag with a downward-API env fallback in the same
// precedence shape as --instance-id: the flag wins; when the flag is empty
// the named env var is used; empty-after-fallback keeps the documented
// fail-closed behavior.
func flagOrEnv(flagValue, envVar string) string {
	if flagValue != "" {
		return flagValue
	}
	return os.Getenv(envVar)
}

// allowList collects repeatable --allow flags.
type allowList []string

func (a *allowList) String() string { return "" }

func (a *allowList) Set(v string) error {
	*a = append(*a, v)
	return nil
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		slog.Error("decision-point exited with error", "error", err)
		os.Exit(1)
	}
}

// run parses args and serves the decision-point until the process is asked
// to shut down (SIGINT/SIGTERM), then returns nil. Errors are returned (not
// os.Exit-ed) so tests can drive the full startup path in-process.
func run(args []string) error {
	fs := flag.NewFlagSet("decision-point", flag.ContinueOnError)
	var allow allowList
	serverOptionsPath := fs.String("server-options", "", "path to extproc server options YAML (see SDK NewServerOptionsFromYaml); defaults apply when unset")
	namespace := fs.String("namespace", "", "the pod's own namespace, set via the downward API; falls back to $EGRESS_NAMESPACE; part of the EgressGrant scope key {namespace, serviceAccount}. Empty (flag and env) denies every non-static host (EGRESS_REQUEST_INVALID) and disables the grant watch.")
	serviceAccount := fs.String("service-account", "", "the pod's own ServiceAccount name, set via the downward API; falls back to $EGRESS_SERVICE_ACCOUNT; part of the EgressGrant scope key {namespace, serviceAccount}. Empty (flag and env) denies every non-static host (EGRESS_REQUEST_INVALID).")
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig used to watch EgressGrant CRs in --namespace; defaults to the in-cluster config, falling back to $KUBECONFIG/~/.kube/config")
	healthAddr := fs.String("health-addr", ":8080", "address for the health listener serving GET /healthz (kept pod-IP reachable by default: kubelet httpGet probes dial the pod IP)")
	extprocUnixSocket := fs.String("extproc-unix-socket", "", "serve the ext_proc gRPC server on this Unix domain socket path instead of TCP --server-options extproc_port; falls back to $"+extprocUnixSocketEnv+". The socket is pod-private: it must never be mounted into the agent container")
	unixSocketMode := fs.String("unix-socket-mode", defaultSocketMode, "octal permission mode for the UDS ext_proc socket file (only used with --extproc-unix-socket). Defaults to 0666 so the envoy sidecar (uid 101) can reach the socket owned by decision-point (uid 65532); use 0660 only when the pod sets a shared fsGroup")
	metricsBindAddress := fs.String("metrics-bind-address", "127.0.0.1", "bind address for the metrics HTTP listener in Unix-socket mode (only used with --extproc-unix-socket; the SDK TCP path binds metrics on all interfaces). Loopback by default: metrics need no pod-IP exposure")
	proctorAddr := fs.String("proctor-address", "", "address (host:port) of the central proctor's escalation EgressService (see deploy/proctor-service.yaml, port 8443); empty disables the escalation hold path (plain structured 403 denials); setting it REQUIRES --proctor-ca + --proctor-token (plaintext dials are refused, issue #93 closing #33)")
	proctorCA := fs.String("proctor-ca", "", "path to the CA bundle (ca.crt) verifying the proctor's TLS certificate on the escalation dial; re-read on rotation; REQUIRED with --proctor-token whenever --proctor-address is set (issue #93)")
	proctorToken := fs.String("proctor-token", "", "path to the mounted projected ServiceAccount token (audience agentrunner-egress-proctor), attached as per-RPC Bearer auth over TLS and re-read per RPC (kubelet rotation); REQUIRED with --proctor-ca whenever --proctor-address is set (issue #93)")
	escalationHold := fs.Duration("escalation-hold", proctorsrv.DefaultHoldDuration, "how long to hold an EGRESS_GRANT_REQUIRED denial while asking the proctor to Resolve it (denials only). Must stay below the Envoy ext_proc grpc_service.timeout / message_timeout in the bootstrap (45s), else the hold degrades to a 504.")
	escalationHoldLimit := fs.Int("escalation-hold-limit", proctorsrv.DefaultMaxConcurrentHolds, "max escalation holds in flight per instance; when exhausted the hold is skipped and the ordinary structured 403 answers immediately (the hold is best-effort; bounds decision-point capacity under retry storms)")
	instanceID := fs.String("instance-id", "", "opaque identifier of this decision-point instance (e.g. the pod name) sent as ResolveRequest.decision_point_id for escalation provenance; falls back to $EGRESS_INSTANCE_ID (the downward-API wiring: pod name via metadata.name). Empty leaves the field unset")
	fs.Var(&allow, "allow", "allowlist entry (repeatable; exact hostname or *.wildcard). Empty => deny-all (fail closed).")
	if err := fs.Parse(args); err != nil {
		return err
	}

	// Identity env fallbacks (same precedence as --instance-id): flag wins,
	// then the downward-API env. Empty after fallback keeps the documented
	// fail-closed behavior (empty namespace/identity denies non-static hosts).
	*namespace = flagOrEnv(*namespace, "EGRESS_NAMESPACE")
	*serviceAccount = flagOrEnv(*serviceAccount, "EGRESS_SERVICE_ACCOUNT")
	udsPath := flagOrEnv(*extprocUnixSocket, extprocUnixSocketEnv)

	// An explicitly empty --metrics-bind-address would JoinHostPort to
	// ":port" (all interfaces) — the exact exposure the loopback default
	// exists to shrink — so reject it in UDS mode instead of binding wide.
	if udsPath != "" && *metricsBindAddress == "" {
		return errors.New("--metrics-bind-address must not be empty (would bind all interfaces); use 127.0.0.1 for loopback")
	}

	// Authenticated TLS to the proctor (issue #89, enforced by issue #93):
	// validated up front (before any listener binds) so a misconfigured dial
	// fails fast at startup instead of silently downgrading to plaintext.
	if err := validateProctorTLS(*proctorAddr, *proctorCA, *proctorToken); err != nil {
		return err
	}

	socketMode, err := parseSocketMode(*unixSocketMode)
	if err != nil {
		return err
	}

	opts := extproc.NewDefaultServerOptions()
	if *serverOptionsPath != "" {
		opts, err = extproc.NewServerOptionsFromYaml(*serverOptionsPath)
		if err != nil {
			return fmt.Errorf("failed to load server options %q: %w", *serverOptionsPath, err)
		}
	}

	// Unix-socket mode binds the ext_proc listener BEFORE the health
	// listener, so a green HTTP /healthz implies the ext_proc listener is
	// already up (a valid startupProbe gate; the manifest wiring follows in
	// the next issue). TCP mode keeps the SDK Serve ordering.
	var udsLn net.Listener
	if udsPath != "" {
		udsLn, err = listenUnixExtProc(udsPath, socketMode)
		if err != nil {
			return err
		}
		defer func() { _ = os.Remove(udsPath) }()
		slog.Info("ext_proc unix socket listener bound", "path", udsPath, "mode", fmt.Sprintf("%#o", socketMode))
	}

	addr, stopHealth, err := healthz.Start(*healthAddr)
	if err != nil {
		return fmt.Errorf("failed to bind health listener %q: %w", *healthAddr, err)
	}
	defer stopHealth()
	slog.Info("decision-point health listener up", "addr", addr.String())

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	logger := slog.Default()
	p := policy.NewPolicy(allow)

	// Watch EgressGrant CRs in the pod's own namespace into the Decider's
	// grant tier. Without an identity there is no grant scope to match, so
	// the watch is skipped; a failed watch fails closed (the Decider then
	// denies non-static hosts with EGRESS_GRANT_SOURCE_ERROR).
	var source proctor.GrantSource
	if *namespace != "" {
		src, err := grants.StartSource(ctx, *kubeconfig, *namespace, logger)
		if err != nil {
			logger.Error("failed to start EgressGrant informer; dynamic grants denied (fail closed)", "error", err)
		} else {
			logger.Info("watching EgressGrant CRs", "namespace", *namespace)
			source = src
		}
	} else {
		logger.Warn("--namespace unset; caller identity empty and EgressGrant watch disabled: non-static hosts will be denied (fail closed)")
	}

	decider := proctor.NewDecider(p, source, nil)

	// Escalation hold path: on EGRESS_GRANT_REQUIRED the processor holds
	// the request up to --escalation-hold while the proctor Resolves the
	// {host, namespace, serviceAccount} tuple. Disabled when no proctor
	// address is configured. Fail-open shipping: any escalation-call
	// failure falls through to the ordinary structured 403.
	var escalationOpts []proctorsrv.Option
	if *proctorAddr != "" {
		resolver, closeProctor, err := proctorsrv.DialProctor(ctx, *proctorAddr, proctorsrv.ProctorTLS{CAFile: *proctorCA, TokenFile: *proctorToken})
		if err != nil {
			// A dial failure is a deterministic config error (unreadable/
			// malformed --proctor-ca or --proctor-token, or an invalid
			// target — grpc.NewClient never dials eagerly, so a down proctor
			// cannot surface here). Fail fast, like the flag validation,
			// instead of serving with escalation silently disabled. (Issue
			// #93: with --proctor-address set, the TLS pair is mandatory,
			// so there is no plaintext warn-and-degrade path left.)
			return fmt.Errorf("failed to set up authenticated proctor escalation dial to %q (check --proctor-ca/--proctor-token): %w", *proctorAddr, err)
		} else {
			defer closeProctor() //nolint:errcheck // best-effort shutdown
			escalationOpts = append(escalationOpts, proctorsrv.WithEscalation(resolver, *escalationHold), proctorsrv.WithMaxConcurrentHolds(*escalationHoldLimit))
			// Instance identifier for escalation provenance: flag first,
			// then the downward-API env (the pod name cannot be baked into
			// args — it is only known at schedule time, and the downward
			// API populates env, not args).
			dpID := *instanceID
			if dpID == "" {
				dpID = os.Getenv("EGRESS_INSTANCE_ID")
			}
			if dpID != "" {
				escalationOpts = append(escalationOpts, proctorsrv.WithDecisionPointID(dpID))
			} else {
				logger.Warn("no --instance-id or $EGRESS_INSTANCE_ID; escalation requests carry no decision_point_id (provenance)")
			}
			logger.Info("escalation hold enabled", "proctor_address", *proctorAddr, "hold", *escalationHold, "authenticated_tls", true)
		}
	} else {
		logger.Warn("--proctor-address unset; escalation hold disabled: EGRESS_GRANT_REQUIRED denials answer immediately")
	}

	proc := proctorsrv.NewEgressProcessor(decider, proctorsrv.NewStaticCallerResolver(*namespace, *serviceAccount), logger, escalationOpts...)

	if udsLn != nil {
		metricsAddr := net.JoinHostPort(*metricsBindAddress, strconv.Itoa(opts.MetricsHTTPPort))
		logger.Info("serving ext_proc on unix socket (SDK TCP path disabled)", "path", udsPath, "metrics_addr", metricsAddr)
		return serveExtProcUnix(ctx, udsLn, opts, proc, metricsAddr, logger)
	}
	logger.Info("serving ext_proc via SDK TCP path", "extproc_port", opts.ExtProcPort)
	if err := extproc.Serve(opts, proc, logger); err != nil {
		return fmt.Errorf("ext_proc server exited: %w", err)
	}
	return nil
}

// validateProctorTLS enforces the authenticated proctor dial contract
// (issue #89, enforced by issue #93 closing #33):
//
//   - both-or-neither, always: a bearer token must never ride a plaintext
//     channel, and a CA without a token would authenticate the server but
//     leave the caller unverifiable;
//   - both REQUIRED whenever --proctor-address is set: the plaintext dial
//     fallback is gone (the proctor serves TLS with --auth-mode=required),
//     so an address without the TLS pair is a startup error rather than a
//     dial that would fail every handshake. Failing fast (before any
//     listener binds) keeps the misconfiguration loud instead of silently
//     killing the escalation path.
func validateProctorTLS(proctorAddr, caFile, tokenFile string) error {
	if (caFile == "") != (tokenFile == "") {
		return errors.New("--proctor-ca and --proctor-token must be set together (both or neither)")
	}
	if proctorAddr != "" && caFile == "" {
		return errors.New("--proctor-address requires --proctor-ca and --proctor-token: the plaintext dial fallback is removed (issue #93 closing #33); the proctor serves TLS + required auth")
	}
	return nil
}

// parseSocketMode parses an octal permission string (e.g. "0666") into an
// os.FileMode.
func parseSocketMode(s string) (os.FileMode, error) {
	v, err := strconv.ParseUint(s, 8, 32)
	if err != nil {
		return 0, fmt.Errorf("invalid socket mode %q: %w", s, err)
	}
	return os.FileMode(v), nil
}

// listenUnixExtProc binds a Unix domain socket listener at socketPath,
// removing a stale socket file first (a leftover socket from a previous run
// makes net.Listen fail with "address already in use") and chmod-ing the
// socket to mode so the envoy sidecar can reach it. The socket file is left
// behind on close; callers should os.Remove it on shutdown.
func listenUnixExtProc(socketPath string, mode os.FileMode) (net.Listener, error) {
	if err := os.Remove(socketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("failed to remove stale unix socket %q: %w", socketPath, err)
	}
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("failed to listen on unix socket %q: %w", socketPath, err)
	}
	if err := os.Chmod(socketPath, mode); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("failed to chmod unix socket %q to %#o: %w", socketPath, mode, err)
	}
	return ln, nil
}

// serveExtProcUnix serves the ext_proc gRPC server on an already-bound Unix
// domain socket listener, mirroring the SDK's extproc.Serve lifecycle
// (metrics listener, ready-health registration, graceful drain on ctx
// cancellation) with two differences: the SDK v0.4.0 ServerOptions has no
// unix-socket listen field, and the metrics listener binds metricsAddr
// (loopback by default) instead of all interfaces. The SDK's Serve owns
// signal handling; here the caller's ctx is the shutdown trigger (run wires
// it to SIGINT/SIGTERM via signal.NotifyContext).
func serveExtProcUnix(ctx context.Context, ln net.Listener, opts *extproc.ServerOptions, processor extproc.RequestProcessor, metricsAddr string, logger *slog.Logger) error {
	if processor == nil {
		return errors.New("cannot process request stream without processor")
	}

	// Metrics listener (loopback-bound by default; see --metrics-bind-address).
	registry := prometheus.NewRegistry()
	metrics := extproc.NewEmptyMetrics().Register(registry)

	// The metrics listener is best-effort, mirroring the SDK's TCP path
	// (extproc.Serve logs a metrics ListenAndServe failure and keeps
	// serving): an in-use or occupied metrics port must not take down the
	// ext_proc/enforcement surface with it.
	var metricsServer *http.Server
	metricsLis, metricsErr := net.Listen("tcp", metricsAddr)
	if metricsErr != nil {
		logger.Error("failed to bind metrics listener; serving ext_proc without metrics",
			"addr", metricsAddr, "error", metricsErr.Error())
	} else {
		// A dedicated mux (not http.DefaultServeMux) so this can run more
		// than once per process without a duplicate-route panic.
		metricsMux := http.NewServeMux()
		metricsMux.Handle("/metrics", promhttp.HandlerFor(registry, promhttp.HandlerOpts{EnableOpenMetrics: true}))
		metricsServer = &http.Server{Handler: metricsMux, ReadHeaderTimeout: 5 * time.Second}
		go func() {
			logger.Info("Started metrics HTTP server", "addr", metricsLis.Addr().String())
			if err := metricsServer.Serve(metricsLis); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Error("Failed to start metrics HTTP server", "error", err.Error())
			}
		}()
	}

	grpcSrv := grpc.NewServer(grpc.MaxConcurrentStreams(opts.MaxConcurrentStreams))
	extprocSrv, err := extproc.NewGenericExtProcServer(processor, metrics, logger)
	if err != nil {
		return err
	}
	epb.RegisterExternalProcessorServer(grpcSrv, extprocSrv)
	health := extproc.NewReadyHealthServer()
	hpb.RegisterHealthServer(grpcSrv, health)

	logger.Info("Starting extproc gRPC server on unix socket", "name", processor.GetName())

	serveErr := make(chan error, 1)
	go func() { serveErr <- grpcSrv.Serve(ln) }()

	grace := time.Duration(opts.TerminationGracePeriodSeconds) * time.Second

	select {
	case err := <-serveErr:
		// Serve returns nil only after Stop/GracefulStop.
		if err == nil {
			logger.Warn("gRPC server exited without error before shutdown was requested")
			return nil
		}
		logger.Error("gRPC server exited unexpectedly", "error", err.Error())
		return err

	case <-ctx.Done():
		logger.Info("shutdown requested; draining ext_proc streams",
			"grace_period", grace,
			"grace_period_seconds", opts.TerminationGracePeriodSeconds)

		health.MarkUnready()
		time.Sleep(time.Duration(opts.UnreadyPropagationDelaySeconds) * time.Second)

		// GOAWAY + wait for in-flight streams, bounded by the grace period.
		stopped := make(chan struct{})
		go func() {
			grpcSrv.GracefulStop() // closes ln for us; do NOT call ln.Close()
			close(stopped)
		}()

		select {
		case <-stopped:
			logger.Info("all active streams drained")
		case <-time.After(grace):
			logger.Warn("grace period elapsed, forcing stop")
			grpcSrv.Stop() // aborts remaining streams
			<-stopped
		}

		if metricsServer != nil {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := metricsServer.Shutdown(shutdownCtx); err != nil {
				logger.Error("metrics HTTP server shutdown error", "error", err.Error())
			}
		}

		if err := extprocSrv.Close(opts.TerminationGracePeriodSeconds); err != nil {
			logger.Error("processor close error", "error", err.Error())
			return err
		}
		return nil
	}
}
