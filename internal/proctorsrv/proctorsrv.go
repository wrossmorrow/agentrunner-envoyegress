// Package proctorsrv wires the egress decision core into the Envoy ext_proc
// server contract via envoy-extproc-sdk-go.
//
// This milestone implements the request-headers phase only: every request is
// evaluated by a *proctor.Decider (static allowlist, then time-bounded
// dynamic EgressGrants) and either continued or denied with a structured 403
// (proctor.Decision.DenyBody()). Enforcement is fail-closed: GetOptions
// reports AbortOnProcessorFailure so a processor error aborts the stream
// instead of failing open, matching the bootstrap's failure_mode_allow:
// false.
//
// Caller identity is an enforcement input: the {namespace, ServiceAccount}
// pair is the grant scope key and is taken from the resolved caller
// identity (the --namespace/--service-account flags: the downward-API-set
// pod identity). An unresolved or empty identity denies with
// EGRESS_REQUEST_INVALID. Richer identity proof (TokenReview with caching)
// lands in a later milestone.
package proctorsrv

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/wrossmorrow/envoy-extproc-sdk-go"

	"github.com/wrossmorrow/agentrunner-envoyegress/internal/policy"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/proctor"
)

// Constants that are part of the wire-visible contract.
const (
	// ProcessorName identifies the processor in logs and x-extproc-names.
	ProcessorName = "agentrunner-egress-proctor"
	// ReasonHeader carries the policy reason code on denials. It uses the
	// project-owned x-agentrunner- prefix to avoid Envoy's reserved
	// x-envoy-* header namespace (Envoy owns and may strip/rewrite those).
	ReasonHeader = "x-agentrunner-egress-reason"
	// HostHeader carries the normalized denied host (decision.Host) on
	// denials. Set only when the host is non-empty and normalizes cleanly
	// via policy.NormalizeHost: on EGRESS_HOST_INVALID the decision's host
	// is the raw un-normalized input, so the header is omitted there.
	HostHeader = "x-agentrunner-egress-host"
	// EscalationHeader carries the escalation / denied CR ref
	// (namespace/name, ResolveResponse.escalation_ref) on denials whose
	// escalation was recorded. Set only when an escalation ref exists:
	// never on plain (non-escalated) denials, hold-skip paths, or Resolve
	// errors.
	EscalationHeader = "x-agentrunner-egress-escalation"
	// GuidanceHeader carries the single-line guidance string
	// (decision.Guidance), so `curl -v` shows the exact next action
	// (retry with backoff vs. post an /egress-request vs. terminal
	// denial) even when the body is discarded.
	GuidanceHeader = "x-agentrunner-egress-guidance"
	// MetadataNamespace is the dynamic-metadata namespace for identity.
	MetadataNamespace = "egress"
)

// Caller identifies the workload behind a request.
type Caller struct {
	Namespace      string
	ServiceAccount string
}

// CallerResolver resolves the caller identity from request headers. The real
// implementation (TokenReview with caching) lands in a later milestone.
type CallerResolver interface {
	ResolveCaller(ctx context.Context, headers extproc.AllHeaders) (Caller, error)
}

// StaticCallerResolver always reports a fixed identity. Used in tests and as
// the default wiring until TokenReview lands.
type StaticCallerResolver struct {
	Caller Caller
}

// NewStaticCallerResolver returns a resolver reporting the given identity.
func NewStaticCallerResolver(namespace, serviceAccount string) *StaticCallerResolver {
	return &StaticCallerResolver{Caller: Caller{Namespace: namespace, ServiceAccount: serviceAccount}}
}

// ResolveCaller returns the fixed identity; it never fails.
func (r *StaticCallerResolver) ResolveCaller(context.Context, extproc.AllHeaders) (Caller, error) {
	return r.Caller, nil
}

// DenyingCallerResolver always fails. Used to test the fail-closed identity
// path.
type DenyingCallerResolver struct{}

// ResolveCaller always returns an error.
func (DenyingCallerResolver) ResolveCaller(context.Context, extproc.AllHeaders) (Caller, error) {
	return Caller{}, context.DeadlineExceeded
}

// EgressProcessor implements extproc.RequestProcessor over a proctor.Decider
// (static allowlist + dynamic EgressGrant tiers).
type EgressProcessor struct {
	decider         *proctor.Decider
	callers         CallerResolver
	logger          *slog.Logger
	escalation      EscalationResolver
	hold            time.Duration
	decisionPointID string
	maxHolds        int
	holdSem         chan struct{} // bounded in-flight escalation holds (issue #35)
}

// Option customizes the EgressProcessor.
type Option func(*EgressProcessor)

// WithEscalation wires the escalation hold path: on
// proctor.ReasonGrantRequired or proctor.ReasonGrantExpired the processor
// holds the request up to hold waiting on resolver.Resolve
// (docs/ARCHITECTURE.md "Escalation protocol"). The expired reason fires
// too so a lapsed approved grant re-escalates (intake's lapsed-approved
// reopen path re-commits a fresh pending CR; issue #73). A nil resolver or
// hold <= 0 disables the path (plain denials).
func WithEscalation(resolver EscalationResolver, hold time.Duration) Option {
	return func(e *EgressProcessor) {
		e.escalation = resolver
		e.hold = hold
	}
}

// WithDecisionPointID labels every escalation Resolve request with an
// opaque identifier of this decision-point instance
// (ResolveRequest.decision_point_id, proto field 5 — escalation
// provenance). Wire the pod name via the downward API so the proctor can
// attribute escalation records to a specific replica; empty leaves the
// field unset.
func WithDecisionPointID(id string) Option {
	return func(e *EgressProcessor) {
		e.decisionPointID = id
	}
}

// WithMaxConcurrentHolds bounds the number of escalation holds in flight per
// processor (issue #35). Values <= 0 fall back to DefaultMaxConcurrentHolds.
// When every slot is in flight the hold is skipped and the ordinary
// structured 403 answers immediately (the hold is best-effort).
func WithMaxConcurrentHolds(n int) Option {
	return func(e *EgressProcessor) {
		if n > 0 {
			e.maxHolds = n
		}
	}
}

// NewEgressProcessor builds the processor. A nil decider falls back to a
// fail-closed Decider (deny everything not explicitly allowed). callers and
// logger may be nil handling: nil callers use a resolver that always fails
// (fail closed).
func NewEgressProcessor(d *proctor.Decider, callers CallerResolver, logger *slog.Logger, opts ...Option) *EgressProcessor {
	if d == nil {
		d = proctor.NewDecider(nil, nil, nil)
	}
	if callers == nil {
		callers = DenyingCallerResolver{}
	}
	if logger == nil {
		logger = slog.Default()
	}
	e := &EgressProcessor{decider: d, callers: callers, logger: logger, maxHolds: DefaultMaxConcurrentHolds}
	for _, opt := range opts {
		opt(e)
	}
	e.holdSem = make(chan struct{}, e.maxHolds)
	return e
}

// GetName implements extproc.RequestProcessor.
func (e *EgressProcessor) GetName() string { return ProcessorName }

// GetOptions implements extproc.RequestProcessor. AbortOnProcessorFailure is
// set so a processor error aborts the stream (fail closed), matching the
// bootstrap's failure_mode_allow: false.
func (e *EgressProcessor) GetOptions() *extproc.ProcessingOptions {
	return &extproc.ProcessingOptions{AbortOnProcessorFailure: true}
}

// ProcessRequestHeaders evaluates the target host against the decision core.
func (e *EgressProcessor) ProcessRequestHeaders(ctx *extproc.RequestContext, headers extproc.AllHeaders) error {
	// :authority first (for CONNECT this is host:port); fall back to Host.
	// Missing authority evaluates "" so the core denies as
	// ReasonHostInvalid (fail closed).
	host := ""
	if v, ok := headers.Get(":authority"); ok {
		host = stripPort(v)
	} else if v, ok := headers.Get("host"); ok {
		// Host = uri-host [":" port] (HTTP/1.1); strip the port so
		// `Host: pypi.org:443` matches the :authority contract.
		host = stripPort(v)
	}

	caller, err := e.callers.ResolveCaller(context.Background(), headers)
	if err != nil {
		// Identity is an enforcement input (the grant scope key
		// {namespace, serviceAccount}); without it the dynamic grant tier
		// cannot be evaluated, so fail closed with an empty identity and
		// let the Decider deny with EGRESS_REQUEST_INVALID.
		e.logger.Warn("caller identity unresolved; denying request (fail closed)",
			slog.String("phase", ctx.GetPhaseName()), slog.String("error", err.Error()))
		caller = Caller{}
	}
	_ = ctx.SetDynamicMetadata(MetadataNamespace, "caller_namespace", caller.Namespace)
	_ = ctx.SetDynamicMetadata(MetadataNamespace, "caller_service_account", caller.ServiceAccount)

	decision := e.decider.Evaluate(proctor.Request{
		Namespace:      caller.Namespace,
		ServiceAccount: caller.ServiceAccount,
		Host:           host,
	})

	// Escalation hold (denials only): a "can't decide" result (no static
	// match, no covering grant, or a covering grant that has lapsed) blocks
	// up to the hold duration on the proctor's Resolve before answering. Allows never touch the resolver
	// (ARCHITECTURE: the latency cost is deliberate, don't optimize it
	// away).
	if !decision.Allowed && e.escalation != nil && e.hold > 0 &&
		(decision.Reason == proctor.ReasonGrantRequired || decision.Reason == proctor.ReasonGrantExpired) {
		// The hold context is parented on context.Background(): the ext_proc
		// SDK (v0.4.0) cannot surface stream cancellation to the processor
		// (RequestContext carries no Go context; see escalation.go's package
		// note on the limitation), so concurrency is bounded by holdSem
		// instead. When the SDK exposes a per-request context, pass it here
		// and a cancelled stream will abort the Resolve.
		decision = e.escalate(context.Background(), decision, caller)
		if decision.Allowed {
			e.logger.Info("egress allowed via escalation",
				slog.String("host", decision.Host),
				slog.String("reason", decision.Reason),
				slog.String("caller_namespace", caller.Namespace),
				slog.String("caller_service_account", caller.ServiceAccount))
		}
	}

	if !decision.Allowed {
		// Fail-open audit log: a blocked egress attempt (host, reason, caller
		// identity) is the primary signal operators need. Logging must never
		// block or change the deny below.
		e.logger.Warn("egress denied",
			slog.String("phase", ctx.GetPhaseName()),
			slog.String("host", decision.Host),
			slog.String("reason", decision.Reason),
			slog.String("caller_namespace", caller.Namespace),
			slog.String("caller_service_account", caller.ServiceAccount))
		headers := map[string]extproc.HeaderValue{
			ReasonHeader:   {Value: decision.Reason},
			GuidanceHeader: {Value: sanitizeHeaderValue(decision.Guidance)},
		}
		// Host header only for a cleanly normalized host: on
		// EGRESS_HOST_INVALID the decision's host is the raw input, so
		// the header is omitted (see HostHeader doc).
		if h, ok := policy.NormalizeHost(decision.Host); ok && h != "" {
			headers[HostHeader] = extproc.HeaderValue{Value: sanitizeHeaderValue(h)}
		}
		// Escalation header only when the hold path recorded an
		// escalation ref (plain denials, hold-skip, and Resolve errors
		// leave it empty).
		if decision.EscalationRef != "" {
			headers[EscalationHeader] = extproc.HeaderValue{Value: sanitizeHeaderValue(decision.EscalationRef)}
		}
		return ctx.CancelRequest(403, headers, decision.DenyBody())
	}
	return ctx.ContinueRequest()
}

// sanitizeHeaderValue strips CR and LF so a header value can never carry
// embedded newlines (header injection / response splitting). Guidance can
// be proctor pass-through (resp.GetGuidance() over plaintext gRPC —
// untrusted input per the SECURITY DEBT note in escalation.go), so it must
// always pass through this sanitizer; the body is not sanitized.
func sanitizeHeaderValue(v string) string {
	if !strings.ContainsAny(v, "\r\n") {
		return v
	}
	return strings.NewReplacer("\r", "", "\n", "").Replace(v)
}

// ProcessResponseHeaders is a no-op continue; response phases are NONE in
// this milestone.
func (e *EgressProcessor) ProcessResponseHeaders(ctx *extproc.RequestContext, _ extproc.AllHeaders) error {
	return ctx.ContinueRequest()
}

// ProcessRequestBody is a no-op continue; body modes are NONE in this milestone.
func (e *EgressProcessor) ProcessRequestBody(ctx *extproc.RequestContext, _ []byte) error {
	return ctx.ContinueRequest()
}

// ProcessResponseBody is a no-op continue; body modes are NONE in this milestone.
func (e *EgressProcessor) ProcessResponseBody(ctx *extproc.RequestContext, _ []byte) error {
	return ctx.ContinueRequest()
}

// ProcessRequestTrailers is a no-op continue; trailer modes are NONE in this milestone.
func (e *EgressProcessor) ProcessRequestTrailers(ctx *extproc.RequestContext, _ extproc.AllHeaders) error {
	return ctx.ContinueRequest()
}

// ProcessResponseTrailers is a no-op continue; trailer modes are NONE in this milestone.
func (e *EgressProcessor) ProcessResponseTrailers(ctx *extproc.RequestContext, _ extproc.AllHeaders) error {
	return ctx.ContinueRequest()
}

// ErrorHandler logs the phase and error via slog.
func (e *EgressProcessor) ErrorHandler(_ *extproc.RequestContext, phase int, err error) {
	e.logger.Error("ext_proc processing error",
		slog.String("processor", ProcessorName),
		slog.String("phase", extproc.RequestPhaseToString(phase)),
		slog.String("error", err.Error()))
}

// Close implements extproc.RequestProcessor; nothing to shut down.
func (e *EgressProcessor) Close(int32) error { return nil }

// stripPort removes a trailing :port (e.g. a CONNECT :authority of
// host:443) when the suffix is a valid TCP port (1..65535). Non-numeric or
// out-of-range suffixes are left intact so policy normalization rejects them
// as EGRESS_HOST_INVALID (fail closed). IPv6 literals in brackets are kept
// as-is; policy normalization rejects them, which fails closed.
func stripPort(hostPort string) string {
	if strings.HasPrefix(hostPort, "[") {
		if i := strings.Index(hostPort, "]"); i >= 0 {
			return hostPort[:i+1]
		}
		return hostPort
	}
	if i := strings.LastIndex(hostPort, ":"); i >= 0 && isValidPort(hostPort[i+1:]) {
		return hostPort[:i]
	}
	return hostPort
}

func isValidPort(s string) bool {
	if s == "" || len(s) > 5 {
		return false
	}
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return false
		}
		n = n*10 + int(c-'0')
	}
	return n >= 1 && n <= 65535
}
