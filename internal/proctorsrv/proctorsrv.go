// Package proctorsrv wires the static egress policy core into the Envoy
// ext_proc server contract via envoy-extproc-sdk-go.
//
// This milestone implements the request-headers phase only: every request is
// evaluated against the static allowlist and either continued or denied with
// a structured 403 (policy.Decision.DenyBody()). Enforcement is fail-closed:
// GetOptions reports AbortOnProcessorFailure so a processor error aborts the
// stream instead of failing open, matching the bootstrap's
// failure_mode_allow: false.
//
// Caller identity is resolved through a CallerResolver interface but is NOT
// yet an enforcement input: a resolver error is logged and the request
// proceeds with an "unknown" identity recorded as dynamic metadata. Gating on
// identity lands with the TokenReview cache milestone.
package proctorsrv

import (
	"context"
	"log/slog"
	"strings"

	"github.com/wrossmorrow/envoy-extproc-sdk-go"

	"github.com/wrossmorrow/agentrunner-envoyegress/internal/policy"
)

// Constants that are part of the wire-visible contract.
const (
	// ProcessorName identifies the processor in logs and x-extproc-names.
	ProcessorName = "agentrunner-egress-proctor"
	// ReasonHeader carries the policy reason code on denials.
	ReasonHeader = "x-envoy-egress-reason"
	// MetadataNamespace is the dynamic-metadata namespace for identity.
	MetadataNamespace = "egress"
	// UnknownCaller is recorded when identity could not be resolved.
	UnknownCaller = "unknown"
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

// EgressProcessor implements extproc.RequestProcessor over a static policy.
type EgressProcessor struct {
	policy  *policy.Policy
	callers CallerResolver
	logger  *slog.Logger
}

// NewEgressProcessor builds the processor. policy and callers may not be nil.
func NewEgressProcessor(p *policy.Policy, callers CallerResolver, logger *slog.Logger) *EgressProcessor {
	if logger == nil {
		logger = slog.Default()
	}
	return &EgressProcessor{policy: p, callers: callers, logger: logger}
}

// GetName implements extproc.RequestProcessor.
func (e *EgressProcessor) GetName() string { return ProcessorName }

// GetOptions implements extproc.RequestProcessor. AbortOnProcessorFailure is
// set so a processor error aborts the stream (fail closed), matching the
// bootstrap's failure_mode_allow: false.
func (e *EgressProcessor) GetOptions() *extproc.ProcessingOptions {
	return &extproc.ProcessingOptions{AbortOnProcessorFailure: true}
}

// ProcessRequestHeaders evaluates the target host against the policy.
func (e *EgressProcessor) ProcessRequestHeaders(ctx *extproc.RequestContext, headers extproc.AllHeaders) error {
	// :authority first (for CONNECT this is host:port); fall back to Host.
	// Missing authority evaluates "" so the policy denies as
	// ReasonHostInvalid (fail closed).
	host := ""
	if v, ok := headers.Get(":authority"); ok {
		host = stripPort(v)
	} else if v, ok := headers.Get("host"); ok {
		// Host = uri-host [":" port] (HTTP/1.1); strip the port so
		// `Host: pypi.org:443` matches the :authority contract.
		host = stripPort(v)
	}

	decision := e.policy.Evaluate(host)

	caller, err := e.callers.ResolveCaller(context.Background(), headers)
	if err != nil {
		// Identity is not yet an enforcement input: log and proceed with an
		// unknown identity. Gating on identity lands with the TokenReview
		// cache milestone.
		e.logger.Warn("caller identity unresolved; proceeding with unknown identity",
			slog.String("phase", ctx.GetPhaseName()), slog.String("error", err.Error()))
		caller = Caller{Namespace: UnknownCaller, ServiceAccount: UnknownCaller}
	}
	_ = ctx.SetDynamicMetadata(MetadataNamespace, "caller_namespace", caller.Namespace)
	_ = ctx.SetDynamicMetadata(MetadataNamespace, "caller_service_account", caller.ServiceAccount)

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
		return ctx.CancelRequest(403,
			map[string]extproc.HeaderValue{
				ReasonHeader: {Value: decision.Reason},
			},
			decision.DenyBody())
	}
	return ctx.ContinueRequest()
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
// host:443). IPv6 literals in brackets are kept as-is; policy normalization
// rejects them, which fails closed.
func stripPort(hostPort string) string {
	if strings.HasPrefix(hostPort, "[") {
		if i := strings.Index(hostPort, "]"); i >= 0 {
			return hostPort[:i+1]
		}
		return hostPort
	}
	if i := strings.LastIndex(hostPort, ":"); i >= 0 {
		return hostPort[:i]
	}
	return hostPort
}
