package proctorsrv

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"github.com/wrossmorrow/envoy-extproc-sdk-go"
	"google.golang.org/grpc/metadata"

	"github.com/wrossmorrow/agentrunner-envoyegress/internal/policy"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/proctor"
)

// noGrants is a GrantSource with no dynamic grants: a host outside the
// static allowlist then denies with EGRESS_GRANT_REQUIRED.
func noGrants() proctor.GrantSource {
	return proctor.GrantFunc(func() ([]proctor.EgressGrant, error) { return nil, nil })
}

// streamFake is a minimal local extprocv3.ExternalProcessor_ProcessServer fed
// queued ProcessingRequests (the SDK's own processStreamFake in server_test.go
// is unexported, so tests drive the SDK contract with this fake instead).
type streamFake struct {
	ctx      context.Context
	requests []*extprocv3.ProcessingRequest
	idx      int
	sent     []*extprocv3.ProcessingResponse
}

func (f *streamFake) Context() context.Context { return f.ctx }

func (f *streamFake) Send(m *extprocv3.ProcessingResponse) error {
	f.sent = append(f.sent, m)
	return nil
}

func (f *streamFake) Recv() (*extprocv3.ProcessingRequest, error) {
	if f.idx >= len(f.requests) {
		return nil, io.EOF
	}
	req := f.requests[f.idx]
	f.idx++
	return req, nil
}

func (f *streamFake) RecvMsg(m any) error { _, err := f.Recv(); return err }
func (f *streamFake) SendMsg(m any) error {
	return f.Send(m.(*extprocv3.ProcessingResponse))
}
func (f *streamFake) SetHeader(metadata.MD) error  { return nil }
func (f *streamFake) SendHeader(metadata.MD) error { return nil }
func (f *streamFake) SetTrailer(metadata.MD)       {}

func headersRequest(headers ...*corev3.HeaderValue) *extprocv3.ProcessingRequest {
	return &extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_RequestHeaders{
			RequestHeaders: &extprocv3.HttpHeaders{
				Headers:     &corev3.HeaderMap{Headers: headers},
				EndOfStream: true,
			},
		},
	}
}

func hdr(key, value string) *corev3.HeaderValue {
	return &corev3.HeaderValue{Key: key, RawValue: []byte(value)}
}

func runRequestHeaders(t *testing.T, proc *EgressProcessor, headers ...*corev3.HeaderValue) *extprocv3.ProcessingResponse {
	t.Helper()
	srv, err := extproc.NewGenericExtProcServer(proc, extproc.NewEmptyMetrics(), slog.Default())
	if err != nil {
		t.Fatalf("NewGenericExtProcServer: %v", err)
	}
	fake := &streamFake{ctx: context.Background(), requests: []*extprocv3.ProcessingRequest{headersRequest(headers...)}}
	if err := srv.Process(fake); err != nil {
		t.Fatalf("Process: %v", err)
	}
	if len(fake.sent) != 1 {
		t.Fatalf("expected 1 response, got %d", len(fake.sent))
	}
	return fake.sent[0]
}

func TestReasonHeaderWireContract(t *testing.T) {
	// Pin the wire-visible header names: the project-owned
	// x-agentrunner- prefix (x-envoy-* is reserved by Envoy and may be
	// stripped/rewritten). Bumping any of these is a breaking wire-contract
	// change; update the docs in lockstep (README.md, docs/ARCHITECTURE.md,
	// deploy/envoy bootstrap).
	for got, want := range map[string]string{
		ReasonHeader:     "x-agentrunner-egress-reason",
		HostHeader:       "x-agentrunner-egress-host",
		EscalationHeader: "x-agentrunner-egress-escalation",
		GuidanceHeader:   "x-agentrunner-egress-guidance",
	} {
		if got != want {
			t.Errorf("header = %q, want %q", got, want)
		}
	}
}

// headerMap extracts the set headers from an immediate response into a map.
func headerMap(imm *extprocv3.ImmediateResponse) map[string]string {
	out := map[string]string{}
	if imm == nil {
		return out
	}
	for _, h := range imm.GetHeaders().GetSetHeaders() {
		out[h.GetHeader().GetKey()] = string(h.GetHeader().GetRawValue())
	}
	return out
}

func TestSanitizeHeaderValue(t *testing.T) {
	cases := []struct{ in, want string }{
		{"clean value", "clean value"},
		{"ok\r\nX-Injected: 1", "okX-Injected: 1"},
		{"\nhidden", "hidden"},
		{"\r\n", ""},
		{"", ""},
		{"kept\tvalue", "kept\tvalue"}, // tabs are legal in header values
	}
	for _, tc := range cases {
		if got := sanitizeHeaderValue(tc.in); got != tc.want {
			t.Errorf("sanitizeHeaderValue(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestEgressProcessor(t *testing.T) {
	cases := []struct {
		name        string
		headers     []*corev3.HeaderValue
		wantAllowed bool
		wantReason  string
	}{
		{"allow-exact", []*corev3.HeaderValue{hdr(":authority", "pypi.org")}, true, policy.ReasonAllowedStatic},
		{"allow-wildcard-sub", []*corev3.HeaderValue{hdr(":authority", "a.b.internal.example.com")}, true, policy.ReasonAllowedStatic},
		{"allow-wildcard-apex", []*corev3.HeaderValue{hdr(":authority", "internal.example.com")}, true, policy.ReasonAllowedStatic},
		{"deny-exact", []*corev3.HeaderValue{hdr(":authority", "evil.example.org")}, false, proctor.ReasonGrantRequired},
		{"deny-wildcard-nonmatch", []*corev3.HeaderValue{hdr("host", "public.example.com")}, false, proctor.ReasonGrantRequired},
		{"missing-host", nil, false, policy.ReasonHostInvalid},
		{"invalid-host", []*corev3.HeaderValue{hdr(":authority", "not a host!")}, false, policy.ReasonHostInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := policy.NewPolicy([]string{"pypi.org", "*.internal.example.com"})
			dec := proctor.NewDecider(p, noGrants(), nil)
			proc := NewEgressProcessor(dec, NewStaticCallerResolver("agents", "agent"), slog.Default())
			resp := runRequestHeaders(t, proc, tc.headers...)
			want := dec.Evaluate(proctor.Request{Namespace: "agents", ServiceAccount: "agent", Host: targetHostFor(tc.headers)})
			if want.Reason != tc.wantReason {
				t.Fatalf("decision reason = %q, want %q", want.Reason, tc.wantReason)
			}
			if tc.wantAllowed {
				if imm := resp.GetImmediateResponse(); imm != nil {
					t.Fatalf("expected continue, got immediate response: %v", imm)
				}
				if resp.GetRequestHeaders() == nil {
					t.Fatalf("expected request_headers response, got %T", resp.Response)
				}
				return
			}
			imm := resp.GetImmediateResponse()
			if imm == nil {
				t.Fatalf("expected immediate_response, got %T", resp.Response)
			}
			if code := imm.GetStatus().GetCode(); code != typev3.StatusCode_Forbidden {
				t.Errorf("status = %v, want 403", code)
			}
			if got := string(imm.GetBody()); got != want.DenyBody() {
				t.Errorf("body = %q, want %q", got, want.DenyBody())
			}
			if tc.name == "missing-host" && !strings.Contains(string(imm.GetBody()), "(missing host)") {
				t.Errorf("body %q should mention the missing host", imm.GetBody())
			}
			var reason string
			for _, h := range imm.GetHeaders().GetSetHeaders() {
				if h.GetHeader().GetKey() == ReasonHeader {
					reason = string(h.GetHeader().GetRawValue())
				}
			}
			if reason != want.Reason {
				t.Errorf("%s = %q, want %q", ReasonHeader, reason, want.Reason)
			}
			// Denial header suite (issue #64): host and guidance ride
			// alongside the reason; the escalation header is absent on
			// plain (non-escalated) denials, and the host header is
			// omitted when the host does not normalize (e.g.
			// EGRESS_HOST_INVALID).
			hdrs := headerMap(imm)
			if got := hdrs[GuidanceHeader]; got != want.Guidance {
				t.Errorf("%s = %q, want %q", GuidanceHeader, got, want.Guidance)
			}
			if _, present := hdrs[EscalationHeader]; present {
				t.Errorf("%s must be absent on plain denials (got %q)", EscalationHeader, hdrs[EscalationHeader])
			}
			if h, ok := policy.NormalizeHost(want.Host); ok && h != "" {
				if got := hdrs[HostHeader]; got != h {
					t.Errorf("%s = %q, want %q", HostHeader, got, h)
				}
			} else if _, present := hdrs[HostHeader]; present {
				t.Errorf("%s must be absent when the host does not normalize (got %q)", HostHeader, hdrs[HostHeader])
			}
		})
	}
}

// targetHostFor mirrors the processor's host extraction (":authority" then
// "host") for test assertions only.
func targetHostFor(headers []*corev3.HeaderValue) string {
	for _, h := range headers {
		if h.GetKey() == ":authority" || h.GetKey() == "host" {
			return stripPort(string(h.GetRawValue()))
		}
	}
	return ""
}

func TestHostExtraction(t *testing.T) {
	p := policy.NewPolicy([]string{"pypi.org"})
	dec := proctor.NewDecider(p, noGrants(), nil)
	proc := NewEgressProcessor(dec, NewStaticCallerResolver("agents", "agent"), slog.Default())

	t.Run("stripPort", func(t *testing.T) {
		cases := map[string]string{
			"pypi.org":          "pypi.org",
			"pypi.org:443":      "pypi.org",
			"pypi.org:65535":    "pypi.org",
			"host":              "host",
			"[::1]:443":         "[::1]",
			"pypi.org:443:8443": "pypi.org:443",
			"pypi.org:notaport": "pypi.org:notaport",
			"pypi.org:":         "pypi.org:",
			"pypi.org:0":        "pypi.org:0",
			"pypi.org:65536":    "pypi.org:65536",
			"pypi.org:+443":     "pypi.org:+443",
			"pypi.org:-1":       "pypi.org:-1",
		}
		for in, want := range cases {
			if got := stripPort(in); got != want {
				t.Errorf("stripPort(%q) = %q, want %q", in, got, want)
			}
		}
	})

	// Drive host extraction end to end: an allowed target host continues;
	// anything else is denied fail-closed.
	cases := []struct {
		name        string
		headers     []*corev3.HeaderValue
		wantAllowed bool
	}{
		{"authority-upper-case-and-port", []*corev3.HeaderValue{hdr(":authority", "PYPI.ORG:443")}, true},
		{"authority-beats-host", []*corev3.HeaderValue{hdr(":authority", "pypi.org"), hdr("host", "other.example")}, true},
		{"authority-not-fallback-to-host", []*corev3.HeaderValue{hdr(":authority", "pypi.org.evil"), hdr("host", "pypi.org")}, false},
		{"authority-non-numeric-port-denied", []*corev3.HeaderValue{hdr(":authority", "pypi.org:notaport")}, false},
		{"authority-zero-port-denied", []*corev3.HeaderValue{hdr(":authority", "pypi.org:0")}, false},
		{"authority-oversize-port-denied", []*corev3.HeaderValue{hdr(":authority", "pypi.org:70000")}, false},
		{"authority-empty-port-denied", []*corev3.HeaderValue{hdr(":authority", "pypi.org:")}, false},
		{"host-fallback", []*corev3.HeaderValue{hdr("host", "pypi.org")}, true},
		{"host-fallback-with-port", []*corev3.HeaderValue{hdr("host", "pypi.org:443")}, true},
		{"host-fallback-with-port-denied", []*corev3.HeaderValue{hdr("host", "evil.example.org:443")}, false},
		{"no-host-denied-invalid", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := runRequestHeaders(t, proc, tc.headers...)
			if gotAllowed := resp.GetImmediateResponse() == nil; gotAllowed != tc.wantAllowed {
				t.Fatalf("allowed = %v, want %v (resp %T)", gotAllowed, tc.wantAllowed, resp.Response)
			}
		})
	}
}

// TestDenialIsLogged verifies the enforcement audit signal: a denied request
// must emit a Warn log with host, reason, and caller identity before the 403,
// and the log must never change the deny decision.
func TestDenialIsLogged(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	p := policy.NewPolicy([]string{"pypi.org"})
	dec := proctor.NewDecider(p, noGrants(), nil)
	proc := NewEgressProcessor(dec, NewStaticCallerResolver("agents", "agent-sa"), logger)

	resp := runRequestHeaders(t, proc, hdr(":authority", "evil.example.org:443"))
	if imm := resp.GetImmediateResponse(); imm == nil {
		t.Fatalf("expected 403 immediate response, got %T", resp.Response)
	}

	var rec map[string]any
	if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
		t.Fatalf("denial did not emit a log record: %v (buffer %q)", err, buf.String())
	}
	if rec["level"] != "WARN" {
		t.Errorf("log level = %v, want WARN", rec["level"])
	}
	if rec["msg"] != "egress denied" {
		t.Errorf("log msg = %v, want %q", rec["msg"], "egress denied")
	}
	for key, want := range map[string]string{
		"host":                   "evil.example.org",
		"reason":                 proctor.ReasonGrantRequired,
		"caller_namespace":       "agents",
		"caller_service_account": "agent-sa",
	} {
		if got, _ := rec[key].(string); got != want {
			t.Errorf("log %s = %q, want %q", key, got, want)
		}
	}
}

func TestCallerResolver(t *testing.T) {
	static := NewStaticCallerResolver("agents", "agent-sa")
	c, err := static.ResolveCaller(context.Background(), extproc.AllHeaders{})
	if err != nil || c.Namespace != "agents" || c.ServiceAccount != "agent-sa" {
		t.Fatalf("static resolver = %+v, %v", c, err)
	}
	if _, err := (DenyingCallerResolver{}).ResolveCaller(context.Background(), extproc.AllHeaders{}); err == nil {
		t.Fatal("denying resolver should error")
	}

	// Identity is an enforcement input: a resolver error means the grant
	// scope key is unknown, so even a statically allowed host is denied
	// fail closed with EGRESS_REQUEST_INVALID.
	dec := proctor.NewDecider(policy.NewPolicy([]string{"pypi.org"}), noGrants(), nil)
	proc := NewEgressProcessor(dec, DenyingCallerResolver{}, slog.Default())
	resp := runRequestHeaders(t, proc, hdr(":authority", "pypi.org"))
	imm := resp.GetImmediateResponse()
	if imm == nil {
		t.Fatalf("host with resolver error should be denied, got %T", resp.Response)
	}
	if code := imm.GetStatus().GetCode(); code != typev3.StatusCode_Forbidden {
		t.Errorf("status = %v, want 403", code)
	}
	var reason string
	for _, h := range imm.GetHeaders().GetSetHeaders() {
		if h.GetHeader().GetKey() == ReasonHeader {
			reason = string(h.GetHeader().GetRawValue())
		}
	}
	if reason != proctor.ReasonRequestInvalid {
		t.Errorf("%s = %q, want %q", ReasonHeader, reason, proctor.ReasonRequestInvalid)
	}
}

// TestEmptyIdentityDenies verifies the fail-closed identity path: an empty
// {namespace, serviceAccount} denies even a statically allowed host with
// EGRESS_REQUEST_INVALID, because the grant scope key is unknown.
func TestEmptyIdentityDenies(t *testing.T) {
	dec := proctor.NewDecider(policy.NewPolicy([]string{"pypi.org"}), noGrants(), nil)
	proc := NewEgressProcessor(dec, NewStaticCallerResolver("", ""), slog.Default())
	resp := runRequestHeaders(t, proc, hdr(":authority", "pypi.org"))
	imm := resp.GetImmediateResponse()
	if imm == nil {
		t.Fatalf("empty identity should deny even static hosts, got %T", resp.Response)
	}
	if !strings.Contains(string(imm.GetBody()), proctor.ReasonRequestInvalid) {
		t.Errorf("body = %q, want it to carry %q", imm.GetBody(), proctor.ReasonRequestInvalid)
	}
}

// TestGrantAllowViaProcessor verifies the two-tier flow end to end: a host
// outside the static allowlist is allowed when a matching dynamic grant
// covers it for this caller identity.
func TestGrantAllowViaProcessor(t *testing.T) {
	g, err := proctor.NewGrant(proctor.EgressGrant{
		Hosts:          []string{"grants.example.org"},
		Namespace:      "agents",
		ServiceAccount: "agent-sa",
		ExpiresAt:      time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("NewGrant: %v", err)
	}
	source := proctor.GrantFunc(func() ([]proctor.EgressGrant, error) { return []proctor.EgressGrant{g}, nil })
	dec := proctor.NewDecider(policy.NewPolicy([]string{"pypi.org"}), source, nil)
	proc := NewEgressProcessor(dec, NewStaticCallerResolver("agents", "agent-sa"), slog.Default())

	resp := runRequestHeaders(t, proc, hdr(":authority", "grants.example.org"))
	if imm := resp.GetImmediateResponse(); imm != nil {
		t.Fatalf("grant-covered host should continue, got 403: %s", imm.GetBody())
	}

	// A different service account is out of scope: denied.
	other := NewEgressProcessor(dec, NewStaticCallerResolver("agents", "other-sa"), slog.Default())
	resp = runRequestHeaders(t, other, hdr(":authority", "grants.example.org"))
	if imm := resp.GetImmediateResponse(); imm == nil || !strings.Contains(string(imm.GetBody()), proctor.ReasonGrantScopeMismatch) {
		t.Fatalf("out-of-scope grant should deny with %q, got %T", proctor.ReasonGrantScopeMismatch, resp.Response)
	}
}

func TestProcessorContract(t *testing.T) {
	var proc extproc.RequestProcessor = NewEgressProcessor(nil, NewStaticCallerResolver("", ""), slog.Default())
	if proc.GetName() != ProcessorName {
		t.Errorf("GetName = %q", proc.GetName())
	}
	if opts := proc.GetOptions(); opts == nil || !opts.AbortOnProcessorFailure {
		t.Errorf("GetOptions = %+v, want AbortOnProcessorFailure set", opts)
	}
	if err := proc.Close(0); err != nil {
		t.Errorf("Close: %v", err)
	}
}
