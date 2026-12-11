// Command proctor is the central component (source of truth) for
// agentrunner egress (docs/ARCHITECTURE.md § Two roles):
//
//   - escalation intake: it serves the egress.v1.EgressService Resolve RPC
//     the decision points call when they cannot decide. The initial answer
//     policy is always deny + a recorded escalation reference: each call
//     commits a pending EgressGrant CR first (the durable record — the
//     Kubernetes API is the single source of truth), then records the log +
//     metric notification as a separate outcome (commit-then-notify).
//   - admin approval: `proctor approve` transitions a pending escalation CR
//     to an approved grant through the validated write path (proctor.NewGrant
//     invariants, mandatory TTL capped at 168h, provenance), commit-then-notify.
//   - comment intake (issue #17): `proctor watch-comments` polls configured
//     repos for `/egress-request <host> <ttl> <reason>` comments and commits a
//     pending EgressGrant per request (dedup on the CR, replies are the
//     fail-open notification). It runs here, with the CRD and the write path,
//     not in agentrunner: agentrunner never imports these types.
//
// The Envoy ext_proc server (the "decision-point" role) is a separate binary:
// cmd/decision-point.
//
// Usage:
//
//	proctor [serve] [--addr :8443] [--health-addr :8080] [--tls-cert path --tls-key path]
//	    [--auth-mode off|optional|required] [--auth-audience <aud>] [--kubeconfig path] [--pending-ttl 24h] [--reap-interval 1h]
//	proctor approve --escalation <namespace>/<name> --ttl <dur> --approved-by <operator>
//	    [--host <h>]... [--admin-host <h>]... [--source <ref>] [--kubeconfig path]
//	proctor watch-comments --repo <owner>/<name> [--repo ...] --namespace <ns>
//	    [--service-account <sa>] [--interval 1m]
//	    [--github-api-url <url>] [--kubeconfig path]
//	    (GitHub token via $GITHUB_TOKEN or $GH_TOKEN; there is deliberately
//	    no --github-token flag: a flag value lands in argv, the pod spec, and
//	    CI logs)
//
// The serve command binds two listeners: the escalation listener (--addr,
// default :8443, the settled escalation port deploy/proctor-service.yaml
// targets) serving ONLY the escalation gRPC surface (plaintext h2c, or TLS
// with --tls-cert/--tls-key), and a dedicated plain-HTTP health/debug
// listener (--health-addr, default :8080, matching cmd/decision-point)
// serving GET /healthz + GET /metrics (issue #86). The :8443 copies of
// /healthz + /metrics were an either-roll-order migration bridge; they are
// removed as of issue #93 (the transport-auth enforce cutover), so :8443 is
// a gRPC-only listener.
//
// The escalation listener's TLS mode (issue #87) is opt-in: --tls-cert and
// --tls-key (both required together) make :8443 serve TLS instead of
// plaintext h2c, loading the pair through tls.Config.GetCertificate with
// live reload so cert-manager's 90-day leaf rotation needs no restarts. Unset
// (the default) keeps plaintext h2c exactly as before — no cluster is forced
// onto TLS by this flag.
//
// Caller authentication (issue #88, docs/PROCTOR-AUTH.md) is likewise
// opt-in: --auth-mode=off|optional|required (default off) gates a TokenReview
// unary interceptor on the gRPC surface, with --auth-audience setting the
// projected-token audience. Both optional and required refuse to start
// without TLS, since a bearer token must never ride a plaintext channel.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	"github.com/wrossmorrow/agentrunner-envoyegress/gen/egress/v1"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/auth"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/grants"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/healthz"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/intake"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
)

// stringList collects repeatable flags.
type stringList []string

func (l *stringList) String() string { return strings.Join(*l, ",") }

func (l *stringList) Set(v string) error {
	*l = append(*l, v)
	return nil
}

func main() {
	logger := slog.Default()
	// Parse the subcommand from the raw argv: the default flagset is never
	// Parse()d, so flag.Args() would always be empty (and every flag would be
	// silently ignored). Each subcommand's own FlagSet parses args below.
	args := os.Args[1:]
	subcommand := "serve"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		subcommand = args[0]
		args = args[1:]
	}

	switch subcommand {
	case "serve":
		if err := serve(args, logger); err != nil {
			logger.Error("proctor exited", "error", err)
			os.Exit(1)
		}
	case "approve":
		if err := approve(args, logger); err != nil {
			logger.Error("approval failed", "error", err)
			os.Exit(1)
		}
	case "watch-comments":
		if err := watchComments(args, logger); err != nil {
			logger.Error("comment intake failed", "error", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q; expected one of: serve, approve, watch-comments\n", subcommand)
		os.Exit(2)
	}
}

// serve runs the central proctor: the escalation intake gRPC server, the
// /healthz + /metrics debug listener, and the pending-escalation reaper.
func serve(args []string, logger *slog.Logger) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	addr := fs.String("addr", ":8443", "address of the escalation gRPC listener (plaintext h2c, or TLS with --tls-cert/--tls-key; serves nothing but the gRPC surface — probes and scraping ride --health-addr)")
	healthAddr := fs.String("health-addr", ":8080", "address of the dedicated plain-HTTP listener serving GET /healthz and GET /metrics (matching cmd/decision-point; the sole home of probes and scraping since issue #93 removed the :8443 migration bridge)")
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig for EgressGrant CR writes; defaults to the in-cluster config, falling back to $KUBECONFIG/~/.kube/config")
	pendingTTL := fs.Duration("pending-ttl", intake.DefaultPendingTTL, "expiry-bounded TTL stamped on pending escalation CRs so unanswered escalations lapse (must be positive and <= 168h)")
	reapInterval := fs.Duration("reap-interval", time.Hour, "how often to reap lapsed pending escalation CRs; 0 disables reaping")
	resolveConcurrency := fs.Int("resolve-concurrency", intake.DefaultMaxConcurrentResolves, "max in-flight escalation Resolve calls committing CRs; over-cap calls queue and are denied without a recorded escalation when their context is done (bounds proctor-side footprint under cross-host storms)")
	approvalWait := fs.Duration("approval-wait", intake.DefaultApprovalWait, "how long Resolve watches a committed pending escalation for the pending->approved transition before answering deny (approve-during-hold, issue #57); the allow answer is a hint the decision point re-validates locally; the wait is clamped to the caller's remaining hold deadline minus a delivery margin (issue #71); 0 disables the wait")
	tlsCert := fs.String("tls-cert", "", "path to the TLS certificate served on the escalation listener (opt-in, issue #87); must be set together with --tls-key; the pair reloads live from disk (cert-manager 90-day leaf rotation, no restarts); unset keeps plaintext h2c exactly as before")
	tlsKey := fs.String("tls-key", "", "path to the TLS private key served on the escalation listener (opt-in, issue #87); must be set together with --tls-cert")
	authMode := fs.String("auth-mode", string(auth.ModeOff), "caller authentication on the escalation gRPC surface (issue #88, docs/PROCTOR-AUTH.md): off (default, unchanged), optional (verify the caller via TokenReview when a Bearer token is present, otherwise behave exactly as today — never grants enforcement authority), or required (reject every call without a verified Bearer identity); both optional and required demand TLS (a bearer token must never ride a plaintext listener), so set --tls-cert/--tls-key")
	authAudience := fs.String("auth-audience", auth.DefaultAudience, "TokenReview audience callers' projected ServiceAccount tokens must carry (TokenReview spec.audiences)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if (*tlsCert == "") != (*tlsKey == "") {
		return errors.New("--tls-cert and --tls-key must be set together (both or neither)")
	}
	if err := auth.ValidateMode(*authMode); err != nil {
		return err
	}
	if *authMode != string(auth.ModeOff) && *tlsCert == "" {
		// Any mode that verifies bearer tokens refuses plaintext: even
		// optional mode would otherwise let a caller's Bearer token ride
		// the cleartext h2c listener (a decision-point configured with a
		// token but no TLS belief-set would leak its projected SA token).
		// Tokenless calls on the plaintext surface remain reachable with
		// --auth-mode=off; token verification is a TLS feature (the
		// production deploys ship --auth-mode=required together with
		// --tls-cert/--tls-key — issue #93 closing #33).
		return fmt.Errorf("--auth-mode=%s requires TLS: set --tls-cert and --tls-key (a bearer token must never ride a plaintext listener)", *authMode)
	}

	cfg, err := grants.RestConfig(*kubeconfig)
	if err != nil {
		return fmt.Errorf("kubernetes config: %w", err)
	}
	dyn, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return fmt.Errorf("dynamic client: %w", err)
	}

	metrics := intake.NewMetrics(nil)
	notifier := &intake.LogNotifier{Logger: logger, Metrics: metrics}
	store := intake.NewStore(dyn)
	// Admin write path shared by the `proctor approve` CLI and the gated
	// Approve/Deny RPCs (issue #91): the RPC handlers hard-gate on TLS +
	// --auth-mode=required and delegate here (Approver: covering-denial
	// scan, proctor.NewGrant invariants, commit-then-notify).
	approver := intake.NewApprover(store, notifier, logger)
	writeGate := intake.WriteGate{TLSConfigured: *tlsCert != "", AuthMode: auth.Mode(*authMode)}
	srv := intake.NewServer(store, notifier, logger, intake.WithPendingTTL(*pendingTTL), intake.WithMaxConcurrentResolves(*resolveConcurrency), intake.WithApprovalWait(*approvalWait), intake.WithWriteRPCs(approver, writeGate))
	srv.SetMetrics(metrics)

	// Opt-in caller authentication (issue #88): the TokenReview interceptor
	// is installed only when --auth-mode is not off, so the default server
	// is bit-for-bit the pre-auth server. The reviewer is the proctor's own
	// ServiceAccount calling the Kubernetes API (tokenreviews/
	// subjectaccessreviews create RBAC, deploy/rbac.yaml).
	var grpcOpts []grpc.ServerOption
	if *authMode != string(auth.ModeOff) {
		clientset, err := kubernetes.NewForConfig(cfg)
		if err != nil {
			return fmt.Errorf("kubernetes clientset: %w", err)
		}
		authn := auth.NewAuthenticator(clientset.AuthenticationV1().TokenReviews(), *authAudience, auth.DefaultCacheTTL)
		// Unary interceptor covers the RPCs; the stream interceptor mirrors it
		// for server-streaming RPCs (PR #104 review): grpc.UnaryInterceptor
		// never runs for streams, so without the mirror a tokenless
		// Health/Watch would slip past the boundary Health/Check enforces.
		mode := auth.Mode(*authMode)
		grpcOpts = append(grpcOpts,
			grpc.UnaryInterceptor(auth.UnaryServerInterceptor(authn, mode)),
			grpc.StreamInterceptor(auth.StreamServerInterceptor(authn, mode)),
		)
		// Approve/Deny RPC authorization (issue #91): per-RPC
		// SubjectAccessReview for the `approve`/`deny` verbs — the rule
		// ships here because this is the PR that wires CheckVerb's only
		// consumer (deploy/rbac.yaml: subjectaccessreviews create on the
		// proctor ClusterRole). Only reachable with --auth-mode=required +
		// TLS (the handlers refuse anything else), and a nil authorizer
		// fails closed even then.
		writeGate.Authorizer = auth.NewAuthorizer(clientset.AuthorizationV1().SubjectAccessReviews(), auth.DefaultCacheTTL)
		srv.SetWriteGate(writeGate)
	}

	grpcServer := grpc.NewServer(grpcOpts...)
	egressv1.RegisterEgressServiceServer(grpcServer, srv)
	// Standard gRPC health service (issue #102): a protocol-level readiness
	// signal beside the plain-HTTP /healthz copies, mirroring the
	// decision-point's ext_proc health server. Registered unconditionally;
	// under --auth-mode=required a tokenless Check or Watch returns
	// Unauthenticated by design (the auth interceptors — unary and stream —
	// both enforce the token; no interceptor exemption).
	hs := health.NewServer()
	hs.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)
	hs.SetServingStatus("grpc.health.v1.Health", healthpb.HealthCheckResponse_SERVING)
	healthpb.RegisterHealthServer(grpcServer, hs)

	// The escalation listener serves the gRPC surface only: "/" -> gRPC,
	// anything else 404s. The /healthz + /metrics copies that shared this
	// mux during the issue #86 migration bridge are removed as of issue #93
	// (:8443 is a gRPC-only listener; probes and scraping ride the dedicated
	// --health-addr listener).
	mux := escalationMux(grpcServer)

	// Dedicated plain-HTTP health/debug listener (issue #86): GET /healthz +
	// GET /metrics, exactly the endpoints probes and Prometheus need, with no
	// gRPC surface on this port (and never TLS: it is the probe/scrape target).
	healthLnAddr, stopHealth, err := healthz.StartWithHandler(*healthAddr, debugMux(metrics))
	if err != nil {
		return fmt.Errorf("bind %s: %w", *healthAddr, err)
	}
	defer stopHealth()

	var lnAddr net.Addr
	var stop func()
	if *tlsCert != "" {
		// TLS mode (issue #87, enforced in the reference Deployment by
		// issue #93): the escalation listener serves the gRPC surface over
		// TLS instead of plaintext h2c. The pair is loaded through
		// tls.Config.GetCertificate, which re-reads the files when either
		// changes on disk — cert-manager rotates the 90-day proctor-tls leaf
		// without a pod restart. The h2c wrapper is plaintext-only and stays
		// on the unset path below.
		loader := &reloadCertLoader{certFile: *tlsCert, keyFile: *tlsKey}
		if err := loader.load(); err != nil {
			return fmt.Errorf("load --tls-cert/--tls-key: %w", err)
		}
		tlsCfg := &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: loader.getCertificate,
		}
		lnAddr, stop, err = healthz.StartTLS(*addr, mux, tlsCfg)
	} else {
		// Plaintext h2c (the default, unchanged): decision points dial the
		// escalation surface with insecure (h2c) gRPC, while /healthz and
		// /metrics are plain HTTP/1.1. gRPC's ServeHTTP rides Go's standard
		// HTTP/2 server, which a cleartext net/http listener does not enable
		// by default; h2c.NewHandler accepts HTTP/2 prior-knowledge (gRPC)
		// and passes HTTP/1.1 (health/metrics) through to the same mux.
		handler := h2c.NewHandler(mux, &http2.Server{})
		lnAddr, stop, err = healthz.StartWithHandler(*addr, handler)
	}
	if err != nil {
		return fmt.Errorf("bind %s: %w", *addr, err)
	}
	defer stop()
	logger.Info("proctor (central) listening",
		"addr", lnAddr.String(),
		"health_addr", healthLnAddr.String(),
		"tls", *tlsCert != "",
		"auth_mode", *authMode,
		"pending_ttl", *pendingTTL,
		"reap_interval", *reapInterval)

	ctx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()

	// Periodic bookkeeping: lapsed pending escalations are reaped so the
	// durable record does not accumulate dead CRs (ARCHITECTURE: central
	// role owns "expiring stale escalations").
	if *reapInterval > 0 {
		go reapLoop(ctx, store, *reapInterval, logger)
	}

	<-ctx.Done()
	logger.Info("proctor (central) shutting down")
	// Drain hygiene (issue #102): mark the health service not-serving before
	// draining in-flight RPCs so standard gRPC health clients observe the
	// drain (mirrors the decision-point's MarkUnready() pattern). The drain
	// itself is bounded (PR #104 review): Health/Watch streams outlive
	// hs.Shutdown(), so a plain GracefulStop could hang SIGTERM forever.
	hs.Shutdown()
	boundedGracefulStop(grpcServer, drainTimeoutFor(*approvalWait), logger)
	return nil
}

// drainTimeout bounds the graceful-stop wait on the escalation gRPC server
// on top of the effective approval window. It covers a Resolve handler that
// answers the instant its approval hold elapses, so the bound is the
// configured approval-wait plus this small margin (issue #102 follow-up,
// PR #104 review): a hardcoded 25s silently truncated non-default
// --approval-wait holds (e.g. --approval-wait=90s force-stopped handlers
// 65s into their hold).
const drainTimeoutMargin = 5 * time.Second

// idleDrainTimeout bounds the graceful drain when the approval wait is
// disabled (--approval-wait=0): Resolve answers immediately, so the only
// long-lived streams left are the Health/Watch ones, which
// boundedGracefulStop force-stops rather than giving a full approval
// window's worth of grace.
const idleDrainTimeout = 5 * time.Second

// drainTimeoutFor derives the graceful-stop bound for the escalation gRPC
// server from the effective approval wait (PR #104 review): the longest
// request this server holds is the Resolve approval hold, whose length is
// operator-set via --approval-wait rather than pinned to
// intake.DefaultApprovalWait. It mirrors the intake.WithApprovalWait clamps
// (positive sets the window, 0 disables the wait, negative falls back to
// intake.DefaultApprovalWait) so the drain never truncates a hold that the
// server itself would have allowed. hs.Shutdown() flips the health status
// and notifies Watch streams, but the grpc.health.v1.Health/Watch server
// handler loops until the stream context ends, so a watching client keeps
// its connection open through a plain GracefulStop; without this bound the
// proctor would hang on SIGTERM until kubelet SIGKILLs it.
func drainTimeoutFor(approvalWait time.Duration) time.Duration {
	switch {
	case approvalWait > 0:
		return approvalWait + drainTimeoutMargin
	case approvalWait < 0:
		return intake.DefaultApprovalWait + drainTimeoutMargin
	default:
		return idleDrainTimeout
	}
}

// forcedStopWait bounds the wait on the GracefulStop goroutine after
// grpcServer.Stop() has been called (PR #104 review): on grpc-go v1.83.0,
// stop(graceful=true) holds the server mutex across handlersWG.Wait(), so
// Stop() itself can block on that mutex before force-closing transports,
// and a handler that ignores context cancellation wedges the wait forever.
// Once the bound elapses the process exits; the lingering GracefulStop
// goroutine dies with it. The shutdown path thus has a hard bound regardless
// of handler behavior or grpc-go version.
const forcedStopWait = 2 * time.Second

// boundedGracefulStop runs grpcServer.GracefulStop in a goroutine and forces
// grpcServer.Stop() if the drain does not complete within timeout (review on
// PR #104, issue #102): the health service adds a long-lived streaming RPC
// (Health/Watch) that GracefulStop waits on forever, so the drain must fall
// back to a forced stop instead of holding SIGTERM past the pod's
// terminationGracePeriodSeconds. Mirrors the decision-point's bounded drain
// (TerminationGracePeriodSeconds, then grpcServer.Stop()). The post-force
// wait is itself bounded (forcedStopWait): on grpc-go v1.83.0 Stop() can
// block behind the GracefulStop goroutine's mutex, so the final wait on
// stopped is capped rather than unbounded — after the cap the function
// returns and the process exits, killing the lingering goroutine. For that
// cap to be reachable, Stop() itself must run in its own goroutine (PR #104
// review): when the wedged GracefulStop holds the grpc-go server mutex,
// Stop() blocks on s.mu.Lock(), and an inline Stop() call would park
// boundedGracefulStop before the bounded wait below.
func boundedGracefulStop(grpcServer grpcDrainStopper, timeout time.Duration, logger *slog.Logger) {
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		grpcServer.GracefulStop()
	}()
	select {
	case <-stopped:
	case <-time.After(timeout):
		logger.Warn("grpc drain timed out; forcing stop")
		go grpcServer.Stop()
		select {
		case <-stopped:
		case <-time.After(forcedStopWait):
			logger.Warn("graceful stop did not return after forced stop; exiting anyway")
		}
	}
}

// grpcDrainStopper is the grpc.Server surface boundedGracefulStop needs
// (a test seam: *grpc.Server satisfies it).
type grpcDrainStopper interface {
	GracefulStop()
	Stop()
}

// reloadCertLoader serves the --tls-cert/--tls-key pair through
// tls.Config.GetCertificate (issue #87), re-reading the files whenever
// either one changes on disk (mtime or size): cert-manager rotates the
// 90-day proctor-tls leaf via the projected secret, and kubelet swaps the
// files under the mount without a pod restart. GetCertificate runs per TLS
// handshake, so the stat check is the only cost between rotations; the pair
// itself is cached until a change is seen.
//
// A failed re-read while a previous pair is already serving keeps serving
// the previous pair (stale certs only fail closed as they expire — a
// mid-rotation transient read must not drop the listener); with no pair
// loaded yet, the error propagates and the handshake fails.
type reloadCertLoader struct {
	certFile string
	keyFile  string

	mu       sync.Mutex
	cert     *tls.Certificate
	certStat os.FileInfo
	keyStat  os.FileInfo
}

// load reads the pair from disk and records the file stats it was read
// from. serve() calls it once at startup so a bad path or malformed pair
// fails the process fast instead of at the first handshake.
func (l *reloadCertLoader) load() error {
	cert, err := tls.LoadX509KeyPair(l.certFile, l.keyFile)
	if err != nil {
		return err
	}
	certInfo, err := os.Stat(l.certFile)
	if err != nil {
		return err
	}
	keyInfo, err := os.Stat(l.keyFile)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.cert = &cert
	l.certStat, l.keyStat = certInfo, keyInfo
	return nil
}

// getCertificate implements tls.Config.GetCertificate with live reload.
func (l *reloadCertLoader) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	certInfo, certErr := os.Stat(l.certFile)
	keyInfo, keyErr := os.Stat(l.keyFile)
	if l.cert != nil && certErr == nil && keyErr == nil && !statChanged(l.certStat, certInfo) && !statChanged(l.keyStat, keyInfo) {
		return l.cert, nil
	}
	cert, err := tls.LoadX509KeyPair(l.certFile, l.keyFile)
	if err != nil {
		if l.cert != nil {
			return l.cert, nil // keep serving the previous pair (rotation in flight)
		}
		return nil, fmt.Errorf("load %s/%s: %w", l.certFile, l.keyFile, err)
	}
	l.cert = &cert
	l.certStat, l.keyStat = certInfo, keyInfo
	return l.cert, nil
}

// statChanged reports whether a re-stat shows a different file: mtime or
// size moved, or there is no previous stat. kubelet's secret projection
// swaps the file behind the mount path (new inode); a same-inode rewrite is
// still caught by the mtime.
func statChanged(prev, cur os.FileInfo) bool {
	if prev == nil {
		return true
	}
	return !prev.ModTime().Equal(cur.ModTime()) || prev.Size() != cur.Size()
}

// debugMux builds the plain-HTTP debug mux: GET /healthz (200 "ok") and
// GET /metrics (the proctor's Prometheus registry). The dedicated health
// listener (--health-addr) serves exactly this mux — and, since issue #93
// removed the :8443 migration bridge, the ONLY listener that serves it.
// Stdlib net/http only, per the manifest probe contract.
func debugMux(m *intake.Metrics) *http.ServeMux {
	mux := healthz.Mux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(m.Registry(), promhttp.HandlerOpts{}))
	return mux
}

// escalationMux builds the escalation listener's handler: everything falls
// through to the gRPC server (h2c or TLS per the caller's wiring; gRPC's
// ServeHTTP answers non-gRPC paths with its own 404). No /healthz or
// /metrics routes ride this mux — probes and scraping are the dedicated
// --health-addr listener's job (issue #93).
func escalationMux(grpcServer *grpc.Server) *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle("/", grpcServer)
	return mux
}

// reapLoop deletes lapsed pending escalation CRs on a ticker until ctx ends.
func reapLoop(ctx context.Context, store intake.Store, interval time.Duration, logger *slog.Logger) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			n, err := intake.ReapExpiredPending(ctx, store, time.Now(), logger)
			if err != nil {
				logger.Warn("escalation reap failed", "error", err.Error())
				continue
			}
			if n > 0 {
				logger.Info("reaped lapsed pending escalations", "count", n)
			}
		}
	}
}

// watchComments runs the /egress-request comment intake (issue #17): it polls
// the configured repos and turns each request comment into a pending
// EgressGrant CR (commit first), then posts the reply comment as the separate,
// fail-open notification.
func watchComments(args []string, logger *slog.Logger) error {
	fs := flag.NewFlagSet("watch-comments", flag.ContinueOnError)
	var repos stringList
	fs.Var(&repos, "repo", "GitHub repo to poll as <owner>/<name> (repeatable; required)")
	namespace := fs.String("namespace", "", "Kubernetes namespace committed requests land in (required; it scopes the grant)")
	serviceAccount := fs.String("service-account", "", "narrow committed requests to one ServiceAccount in that namespace; empty means the whole namespace")
	interval := fs.Duration("interval", time.Minute, "how often to poll each repo; must be positive")
	// No --github-token flag: a flag value lands in argv, the pod spec, and
	// CI logs. The token comes only from $GITHUB_TOKEN then $GH_TOKEN (may be
	// empty for public read-only repos); it is never logged.
	apiURL := fs.String("github-api-url", intake.DefaultGitHubAPIURL, "GitHub REST API base URL (override for GitHub Enterprise or tests)")
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig for the CR writes; defaults to the in-cluster config, falling back to $KUBECONFIG/~/.kube/config")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(repos) == 0 {
		return errors.New("--repo is required (at least one <owner>/<name>)")
	}
	for _, r := range repos {
		if !strings.Contains(r, "/") {
			return fmt.Errorf("--repo %q must be <owner>/<name>", r)
		}
	}
	if *namespace == "" {
		return errors.New("--namespace is required")
	}
	if *interval <= 0 {
		return errors.New("--interval must be positive")
	}

	tok := os.Getenv("GITHUB_TOKEN")
	if tok == "" {
		tok = os.Getenv("GH_TOKEN")
	}
	gh, err := intake.NewGitHubClient(tok, *apiURL, nil)
	if err != nil {
		return err
	}

	cfg, err := grants.RestConfig(*kubeconfig)
	if err != nil {
		return fmt.Errorf("kubernetes config: %w", err)
	}
	dyn, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return fmt.Errorf("dynamic client: %w", err)
	}

	intakeOpts := []intake.CommentIntakeOption{}
	if *serviceAccount != "" {
		intakeOpts = append(intakeOpts, intake.WithRequestServiceAccount(*serviceAccount))
	}
	ci := intake.NewCommentIntake(intake.NewStore(dyn), gh, *namespace, logger, intakeOpts...)

	ctx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()
	logger.Info("polling repos for /egress-request comments",
		"repos", strings.Join(repos, ","), "namespace", *namespace, "interval", *interval)

	t := time.NewTicker(*interval)
	defer t.Stop()
	poll := func() {
		for _, repo := range repos {
			if err := ci.PollOnce(ctx, repo); err != nil {
				// Poll failures are recorded, not fatal: the next tick retries,
				// and nothing is ever allowed while the intake is broken.
				logger.Warn("comment poll failed", "repo", repo, "error", err.Error())
			}
		}
	}
	poll()
	for {
		select {
		case <-ctx.Done():
			logger.Info("comment intake shutting down")
			return nil
		case <-t.C:
			poll()
		}
	}
}

// approve runs the admin approval path: transition a pending escalation CR
// to an approved grant (commit-then-notify).
func approve(args []string, logger *slog.Logger) error {
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	escalation := fs.String("escalation", "", "pending escalation CR reference <namespace>/<name> (required)")
	ttl := fs.Duration("ttl", 0, "granted duration; required, positive, capped at 168h (the CRD's CEL maximum)")
	approvedBy := fs.String("approved-by", "", "operator identity recorded as spec.approvedBy; required (provenance)")
	var hosts, adminHosts stringList
	fs.Var(&hosts, "host", "agent-justifiable host (repeatable; defaults to the escalation's hosts)")
	fs.Var(&adminHosts, "admin-host", "admin-only host (repeatable; defaults to the escalation's admin-only list)")
	source := fs.String("source", "", "approval reference (ticket/comment URL) recorded as the grant's ApprovalRef; defaults to the escalation CR's own reference")
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig for the CR write; defaults to the in-cluster config, falling back to $KUBECONFIG/~/.kube/config")
	if err := fs.Parse(args); err != nil {
		return err
	}

	namespace, name, ok := strings.Cut(*escalation, "/")
	if !ok || namespace == "" || name == "" {
		return errors.New("--escalation must be <namespace>/<name>")
	}

	cfg, err := grants.RestConfig(*kubeconfig)
	if err != nil {
		return fmt.Errorf("kubernetes config: %w", err)
	}
	dyn, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return fmt.Errorf("dynamic client: %w", err)
	}

	notifier := &intake.LogNotifier{Logger: logger, Metrics: intake.NewMetrics(nil)}
	approver := intake.NewApprover(intake.NewStore(dyn), notifier, logger)
	ref, err := approver.Approve(context.Background(), intake.ApproveRequest{
		Namespace:  namespace,
		Name:       name,
		ApprovedBy: *approvedBy,
		TTL:        *ttl,
		Hosts:      hosts,
		AdminHosts: adminHosts,
		Source:     *source,
	})
	if err != nil {
		return err
	}
	fmt.Printf("approved %s\n", ref)
	return nil
}
