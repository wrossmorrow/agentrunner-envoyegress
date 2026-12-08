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
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/wrossmorrow/envoy-extproc-sdk-go"

	"github.com/wrossmorrow/agentrunner-envoyegress/internal/grants"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/healthz"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/policy"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/proctor"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/proctorsrv"
)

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
	var allow allowList
	serverOptionsPath := flag.String("server-options", "", "path to extproc server options YAML (see SDK NewServerOptionsFromYaml); defaults apply when unset")
	namespace := flag.String("namespace", "", "the pod's own namespace, set via the downward API; falls back to $EGRESS_NAMESPACE; part of the EgressGrant scope key {namespace, serviceAccount}. Empty (flag and env) denies every non-static host (EGRESS_REQUEST_INVALID) and disables the grant watch.")
	serviceAccount := flag.String("service-account", "", "the pod's own ServiceAccount name, set via the downward API; falls back to $EGRESS_SERVICE_ACCOUNT; part of the EgressGrant scope key {namespace, serviceAccount}. Empty (flag and env) denies every non-static host (EGRESS_REQUEST_INVALID).")
	kubeconfig := flag.String("kubeconfig", "", "kubeconfig used to watch EgressGrant CRs in --namespace; defaults to the in-cluster config, falling back to $KUBECONFIG/~/.kube/config")
	healthAddr := flag.String("health-addr", ":8080", "address for the health listener serving GET /healthz")
	proctorAddr := flag.String("proctor-address", "", "address (host:port) of the central proctor's escalation EgressService (see deploy/proctor-service.yaml, port 8443); empty disables the escalation hold path (plain structured 403 denials)")
	escalationHold := flag.Duration("escalation-hold", proctorsrv.DefaultHoldDuration, "how long to hold an EGRESS_GRANT_REQUIRED denial while asking the proctor to Resolve it (denials only). Must stay below the Envoy ext_proc grpc_service.timeout / message_timeout in the bootstrap (45s), else the hold degrades to a 504.")
	escalationHoldLimit := flag.Int("escalation-hold-limit", proctorsrv.DefaultMaxConcurrentHolds, "max escalation holds in flight per instance; when exhausted the hold is skipped and the ordinary structured 403 answers immediately (the hold is best-effort; bounds decision-point capacity under retry storms)")
	instanceID := flag.String("instance-id", "", "opaque identifier of this decision-point instance (e.g. the pod name) sent as ResolveRequest.decision_point_id for escalation provenance; falls back to $EGRESS_INSTANCE_ID (the downward-API wiring: pod name via metadata.name). Empty leaves the field unset")
	flag.Var(&allow, "allow", "allowlist entry (repeatable; exact hostname or *.wildcard). Empty => deny-all (fail closed).")
	flag.Parse()

	// Identity env fallbacks (same precedence as --instance-id): flag wins,
	// then the downward-API env. Empty after fallback keeps the documented
	// fail-closed behavior (empty namespace/identity denies non-static hosts).
	*namespace = flagOrEnv(*namespace, "EGRESS_NAMESPACE")
	*serviceAccount = flagOrEnv(*serviceAccount, "EGRESS_SERVICE_ACCOUNT")

	addr, stopHealth, err := healthz.Start(*healthAddr)
	if err != nil {
		slog.Error("failed to bind health listener", "addr", *healthAddr, "error", err)
		os.Exit(1)
	}
	defer stopHealth()
	slog.Info("decision-point health listener up", "addr", addr.String())

	opts := extproc.NewDefaultServerOptions()
	if *serverOptionsPath != "" {
		var err error
		opts, err = extproc.NewServerOptionsFromYaml(*serverOptionsPath)
		if err != nil {
			slog.Error("failed to load server options", "path", *serverOptionsPath, "error", err)
			os.Exit(1)
		}
	}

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
		resolver, closeProctor, err := proctorsrv.DialProctor(ctx, *proctorAddr)
		if err != nil {
			slog.Error("failed to dial proctor escalation service; escalation hold disabled", "address", *proctorAddr, "error", err)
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
			logger.Info("escalation hold enabled", "proctor_address", *proctorAddr, "hold", *escalationHold)
		}
	} else {
		logger.Warn("--proctor-address unset; escalation hold disabled: EGRESS_GRANT_REQUIRED denials answer immediately")
	}

	proc := proctorsrv.NewEgressProcessor(decider, proctorsrv.NewStaticCallerResolver(*namespace, *serviceAccount), logger, escalationOpts...)
	if err := extproc.Serve(opts, proc, logger); err != nil {
		logger.Error("ext_proc server exited", "error", err)
		os.Exit(1)
	}
}
