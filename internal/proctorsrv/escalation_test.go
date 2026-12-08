package proctorsrv

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/wrossmorrow/agentrunner-envoyegress/gen/egress/v1"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/policy"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/proctor"
)

// fakeResolver is a stand-in for the proctor's EgressService client: it
// records calls and answers with a canned response, error, or delay.
type fakeResolver struct {
	calls  atomic.Int32
	last   *egressv1.ResolveRequest
	resp   *egressv1.ResolveResponse
	err    error
	delay  time.Duration
	cancel bool // honor ctx cancellation (mimics a real RPC)
}

func (f *fakeResolver) Resolve(ctx context.Context, in *egressv1.ResolveRequest, _ ...grpc.CallOption) (*egressv1.ResolveResponse, error) {
	f.calls.Add(1)
	f.last = in
	if f.delay > 0 || f.cancel {
		if f.cancel {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(f.delay):
			}
		} else {
			time.Sleep(f.delay)
		}
	}
	if f.err != nil {
		return nil, f.err
	}
	return f.resp, nil
}

func escalationProcessor(t *testing.T, resolver EscalationResolver, hold time.Duration) *EgressProcessor {
	t.Helper()
	p := policy.NewPolicy([]string{"pypi.org"})
	dec := proctor.NewDecider(p, noGrants(), nil)
	return NewEgressProcessor(dec, NewStaticCallerResolver("agents", "agent-sa"), discardLogger(),
		WithEscalation(resolver, hold), WithDecisionPointID("agentrunner-runner-example-xyz"))
}

// discardLogger keeps escalation-path logs out of test output.
func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestEscalationHoldDenyCarriesEscalationGuidance(t *testing.T) {
	// (a) The hold path fires on EGRESS_GRANT_REQUIRED and the proctor
	// answers deny with a recorded escalation reference: the 403 keeps the
	// EGRESS_GRANT_REQUIRED reason but the guidance says the escalation was
	// recorded and the agent must retry with exponential backoff.
	fake := &fakeResolver{resp: &egressv1.ResolveResponse{
		Allowed:       false,
		Reason:        proctor.ReasonGrantRequired,
		EscalationRef: "esc-123",
	}}
	proc := escalationProcessor(t, fake, 5*time.Second)

	resp := runRequestHeaders(t, proc, hdr(":authority", "evil.example.org"))
	imm := resp.GetImmediateResponse()
	if imm == nil {
		t.Fatalf("expected 403, got %T", resp.Response)
	}
	body := string(imm.GetBody())
	if !strings.Contains(body, "escalation recorded as esc-123") {
		t.Errorf("body = %q, want it to carry the escalation reference", body)
	}
	if !strings.Contains(body, "exponential backoff") {
		t.Errorf("body = %q, want the required back-off wording", body)
	}
	// Reason code stays EGRESS_GRANT_REQUIRED (the escalation guidance is a
	// DenyBody guidance variant, not a new code).
	var reason string
	for _, h := range imm.GetHeaders().GetSetHeaders() {
		if h.GetHeader().GetKey() == ReasonHeader {
			reason = string(h.GetHeader().GetRawValue())
		}
	}
	if reason != proctor.ReasonGrantRequired {
		t.Errorf("%s = %q, want %q", ReasonHeader, reason, proctor.ReasonGrantRequired)
	}
	// The Resolve request carries the enforcement inputs plus the
	// decision-point instance identifier (escalation provenance).
	if fake.calls.Load() != 1 {
		t.Fatalf("Resolve calls = %d, want 1", fake.calls.Load())
	}
	if fake.last.GetHost() != "evil.example.org" || fake.last.GetNamespace() != "agents" ||
		fake.last.GetServiceAccount() != "agent-sa" || fake.last.GetReason() != proctor.ReasonGrantRequired {
		t.Errorf("ResolveRequest = %+v, want the denied host + caller identity + reason", fake.last)
	}
	if got := fake.last.GetDecisionPointId(); got != "agentrunner-runner-example-xyz" {
		t.Errorf("DecisionPointId = %q, want the wired instance identifier", got)
	}
}

func TestEscalationFailOpenShippingFallsBackToOrdinaryDeny(t *testing.T) {
	// (b) Any escalation-call failure — proctor error, non-OK, or hold
	// exceeded (deadline) — falls through to the ordinary structured 403:
	// the deny and the fail-closed posture never change, and no allow is
	// ever produced from a failed escalation.
	p := policy.NewPolicy([]string{"pypi.org"})
	plainDec := proctor.NewDecider(p, noGrants(), nil)
	plain := plainDec.Evaluate(proctor.Request{Namespace: "agents", ServiceAccount: "agent-sa", Host: "evil.example.org"})

	cases := []struct {
		name string
		fake *fakeResolver
	}{
		{"server-error", &fakeResolver{err: status.Error(codes.Unavailable, "proctor down")}},
		{"non-ok-status", &fakeResolver{err: status.Error(codes.PermissionDenied, "nope")}},
		{"hold-exceeded", &fakeResolver{err: context.DeadlineExceeded, cancel: true, delay: 2 * time.Second}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hold := 5 * time.Second
			if tc.name == "hold-exceeded" {
				hold = 50 * time.Millisecond
			}
			proc := NewEgressProcessor(plainDec, NewStaticCallerResolver("agents", "agent-sa"), discardLogger(), WithEscalation(tc.fake, hold))
			resp := runRequestHeaders(t, proc, hdr(":authority", "evil.example.org"))
			imm := resp.GetImmediateResponse()
			if imm == nil {
				t.Fatalf("escalation failure must never allow, got %T", resp.Response)
			}
			if got := string(imm.GetBody()); got != plain.DenyBody() {
				t.Errorf("body = %q, want the ordinary deny body %q", got, plain.DenyBody())
			}
			if tc.fake.calls.Load() != 1 {
				t.Errorf("Resolve calls = %d, want 1", tc.fake.calls.Load())
			}
		})
	}
}

func TestEscalationAllow(t *testing.T) {
	// (c) A Resolve allow answer continues the request with the escalation
	// reason code EGRESS_ALLOWED_ESCALATION.
	fake := &fakeResolver{resp: &egressv1.ResolveResponse{
		Allowed:  true,
		Reason:   proctor.ReasonAllowedEscalation,
		Guidance: "granted by escalation",
	}}
	proc := escalationProcessor(t, fake, 5*time.Second)

	resp := runRequestHeaders(t, proc, hdr(":authority", "escalated.example.org"))
	if imm := resp.GetImmediateResponse(); imm != nil {
		t.Fatalf("escalation allow should continue, got 403: %s", imm.GetBody())
	}
	if fake.calls.Load() != 1 {
		t.Errorf("Resolve calls = %d, want 1", fake.calls.Load())
	}
	if proctor.ReasonAllowedEscalation != "EGRESS_ALLOWED_ESCALATION" {
		t.Errorf("reason code = %q, want the wire-visible EGRESS_ALLOWED_ESCALATION", proctor.ReasonAllowedEscalation)
	}
}

func TestAllowsNeverInvokeEscalation(t *testing.T) {
	// (d) The hold is denials only: allows never touch the proctor.
	fake := &fakeResolver{resp: &egressv1.ResolveResponse{Allowed: true}}
	proc := escalationProcessor(t, fake, 5*time.Second)

	// Static allow.
	if resp := runRequestHeaders(t, proc, hdr(":authority", "pypi.org")); resp.GetImmediateResponse() != nil {
		t.Fatalf("static allow should continue, got 403")
	}
	// Grant-covered allow.
	g, err := proctor.NewGrant(proctor.EgressGrant{
		Hosts:          []string{"grants.example.org"},
		Namespace:      "agents",
		ServiceAccount: "agent-sa",
		ExpiresAt:      time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("NewGrant: %v", err)
	}
	grantProc := NewEgressProcessor(
		proctor.NewDecider(policy.NewPolicy([]string{"pypi.org"}), proctor.GrantFunc(func() ([]proctor.EgressGrant, error) { return []proctor.EgressGrant{g}, nil }), nil),
		NewStaticCallerResolver("agents", "agent-sa"), discardLogger(), WithEscalation(fake, 5*time.Second))
	if resp := runRequestHeaders(t, grantProc, hdr(":authority", "grants.example.org")); resp.GetImmediateResponse() != nil {
		t.Fatalf("grant allow should continue, got 403")
	}
	// Non-escalatable denials (invalid host / invalid request) also never
	// hold: only EGRESS_GRANT_REQUIRED escalates.
	if resp := runRequestHeaders(t, proc, hdr(":authority", "not a host!")); resp.GetImmediateResponse() == nil {
		t.Fatalf("invalid host should deny")
	}
	noIdentity := NewEgressProcessor(
		proctor.NewDecider(policy.NewPolicy(nil), noGrants(), nil),
		NewStaticCallerResolver("", ""), discardLogger(), WithEscalation(fake, 5*time.Second))
	if resp := runRequestHeaders(t, noIdentity, hdr(":authority", "pypi.org")); resp.GetImmediateResponse() == nil {
		t.Fatalf("empty identity should deny")
	}
	if fake.calls.Load() != 0 {
		t.Errorf("Resolve calls = %d, want 0: allows and non-escalatable denials must not invoke the RPC", fake.calls.Load())
	}
}

func TestEscalationDecisionPointIDOptional(t *testing.T) {
	// Without WithDecisionPointID the field stays empty (backward
	// compatible); the hold path itself is unaffected.
	fake := &fakeResolver{resp: &egressv1.ResolveResponse{Allowed: false}}
	dec := proctor.NewDecider(policy.NewPolicy(nil), noGrants(), nil)
	proc := NewEgressProcessor(dec, NewStaticCallerResolver("agents", "agent-sa"), discardLogger(), WithEscalation(fake, 5*time.Second))
	if resp := runRequestHeaders(t, proc, hdr(":authority", "evil.example.org")); resp.GetImmediateResponse() == nil {
		t.Fatalf("expected 403")
	}
	if got := fake.last.GetDecisionPointId(); got != "" {
		t.Errorf("DecisionPointId = %q, want empty when no instance identifier is wired", got)
	}
}

func TestEscalationGuidancePassThrough(t *testing.T) {
	// The proto contract: the proctor's guidance is passed through rather
	// than replaced; the template/fallback only fill gaps.
	p := policy.NewPolicy(nil)
	dec := proctor.NewDecider(p, noGrants(), nil)

	t.Run("proctor-guidance-wins", func(t *testing.T) {
		fake := &fakeResolver{resp: &egressv1.ResolveResponse{
			EscalationRef: "esc-9",
			Guidance:      "escalation pending admin approval; retry shortly with exponential backoff",
		}}
		proc := NewEgressProcessor(dec, NewStaticCallerResolver("agents", "agent-sa"), discardLogger(), WithEscalation(fake, time.Second))
		resp := runRequestHeaders(t, proc, hdr(":authority", "evil.example.org"))
		body := string(resp.GetImmediateResponse().GetBody())
		if !strings.Contains(body, "escalation pending admin approval") {
			t.Errorf("body = %q, want the proctor's pass-through guidance", body)
		}
	})

	t.Run("fallback-when-nothing-recorded", func(t *testing.T) {
		fake := &fakeResolver{resp: &egressv1.ResolveResponse{Allowed: false}}
		proc := NewEgressProcessor(dec, NewStaticCallerResolver("agents", "agent-sa"), discardLogger(), WithEscalation(fake, time.Second))
		resp := runRequestHeaders(t, proc, hdr(":authority", "evil.example.org"))
		body := string(resp.GetImmediateResponse().GetBody())
		if !strings.Contains(body, EscalationDenyGuidanceFallback) {
			t.Errorf("body = %q, want the back-off fallback guidance", body)
		}
		if !strings.HasSuffix(body, ".") || strings.Count(body, ". ") != 1 {
			t.Errorf("body = %q, want exactly one sentence-final period per DenyBody contract", body)
		}
	})
}

func TestEscalationDisabledWithoutWiring(t *testing.T) {
	// No resolver wired (default constructor): EGRESS_GRANT_REQUIRED denies
	// immediately with the ordinary body, no hold.
	dec := proctor.NewDecider(policy.NewPolicy([]string{"pypi.org"}), noGrants(), nil)
	proc := NewEgressProcessor(dec, NewStaticCallerResolver("agents", "agent-sa"), discardLogger())
	resp := runRequestHeaders(t, proc, hdr(":authority", "evil.example.org"))
	imm := resp.GetImmediateResponse()
	if imm == nil {
		t.Fatalf("expected ordinary 403")
	}
	want := dec.Evaluate(proctor.Request{Namespace: "agents", ServiceAccount: "agent-sa", Host: "evil.example.org"})
	if got := string(imm.GetBody()); got != want.DenyBody() {
		t.Errorf("body = %q, want %q", got, want.DenyBody())
	}
}
