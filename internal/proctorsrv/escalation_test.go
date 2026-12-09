package proctorsrv

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/wrossmorrow/envoy-extproc-sdk-go"

	"github.com/wrossmorrow/agentrunner-envoyegress/gen/egress/v1"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/policy"
	"github.com/wrossmorrow/agentrunner-envoyegress/internal/proctor"
)

// fakeResolver is a stand-in for the proctor's EgressService client: it
// records calls and answers with a canned response, error, or delay.
type fakeResolver struct {
	calls       atomic.Int32
	last        *egressv1.ResolveRequest
	resp        *egressv1.ResolveResponse
	err         error
	delay       time.Duration
	cancel      bool          // honor ctx cancellation (mimics a real RPC)
	release     chan struct{} // when non-nil, park until closed (deterministic hold end)
	entered     chan struct{} // closed (once) when the first Resolve call starts
	enteredOnce sync.Once
}

func (f *fakeResolver) Resolve(ctx context.Context, in *egressv1.ResolveRequest, _ ...grpc.CallOption) (*egressv1.ResolveResponse, error) {
	f.calls.Add(1)
	f.last = in
	if f.entered != nil {
		f.enteredOnce.Do(func() { close(f.entered) })
	}
	if f.release != nil {
		// Deterministic parking: block until release is closed (a closed
		// channel returns immediately), or the context is cancelled.
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-f.release:
		}
	} else if f.delay > 0 || f.cancel {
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

// resolverFunc adapts a function to EscalationResolver (tests).
type resolverFunc func(ctx context.Context, in *egressv1.ResolveRequest, opts ...grpc.CallOption) (*egressv1.ResolveResponse, error)

func (f resolverFunc) Resolve(ctx context.Context, in *egressv1.ResolveRequest, opts ...grpc.CallOption) (*egressv1.ResolveResponse, error) {
	return f(ctx, in, opts...)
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
	// DenyBody guidance variant, not a new code), and the structured header
	// suite (issue #64) carries the escalation ref and the (sanitized)
	// guidance alongside it.
	hdrs := headerMap(imm)
	if got := hdrs[ReasonHeader]; got != proctor.ReasonGrantRequired {
		t.Errorf("%s = %q, want %q", ReasonHeader, got, proctor.ReasonGrantRequired)
	}
	if got := hdrs[EscalationHeader]; got != "esc-123" {
		t.Errorf("%s = %q, want the escalation ref %q", EscalationHeader, got, "esc-123")
	}
	if got := hdrs[GuidanceHeader]; got != "escalation recorded as esc-123; retry shortly with exponential backoff" {
		t.Errorf("%s = %q, want the rendered escalation guidance", GuidanceHeader, got)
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
	// (b) Any escalation-call failure — proctor error, non-OK, or the hold
	// deadline elapsed — falls through to a structured 403: the deny and
	// the fail-closed posture never change, and no allow is ever produced
	// from a failed escalation. A DeadlineExceeded is the one exception
	// (issue #71): the hold window elapsed after a possible commit, so the
	// deny keeps the escalation back-off guidance rather than degrading to
	// the plain /egress-request text.
	p := policy.NewPolicy([]string{"pypi.org"})
	plainDec := proctor.NewDecider(p, noGrants(), nil)
	plain := plainDec.Evaluate(proctor.Request{Namespace: "agents", ServiceAccount: "agent-sa", Host: "evil.example.org"})

	cases := []struct {
		name       string
		fake       *fakeResolver
		escalation bool // the deny keeps escalation guidance (issue #71)
	}{
		{"server-error", &fakeResolver{err: status.Error(codes.Unavailable, "proctor down")}, false},
		{"non-ok-status", &fakeResolver{err: status.Error(codes.PermissionDenied, "nope")}, false},
		{"hold-exceeded", &fakeResolver{err: status.Error(codes.DeadlineExceeded, "context deadline exceeded")}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			proc := NewEgressProcessor(plainDec, NewStaticCallerResolver("agents", "agent-sa"), discardLogger(), WithEscalation(tc.fake, 5*time.Second))
			resp := runRequestHeaders(t, proc, hdr(":authority", "evil.example.org"))
			imm := resp.GetImmediateResponse()
			if imm == nil {
				t.Fatalf("escalation failure must never allow, got %T", resp.Response)
			}
			body := string(imm.GetBody())
			if tc.escalation {
				if !strings.Contains(body, EscalationDenyGuidanceFallback) {
					t.Errorf("body = %q, want the escalation back-off fallback guidance (issue #71)", body)
				}
			} else if body != plain.DenyBody() {
				t.Errorf("body = %q, want the ordinary deny body %q", body, plain.DenyBody())
			}
			// Fail-open fall-through keeps the escalation header absent:
			// no escalation ref was delivered with the error.
			if _, present := headerMap(imm)[EscalationHeader]; present {
				t.Errorf("%s must be absent when the hold fails open (got %q)", EscalationHeader, headerMap(imm)[EscalationHeader])
			}
			if tc.fake.calls.Load() != 1 {
				t.Errorf("Resolve calls = %d, want 1", tc.fake.calls.Load())
			}
		})
	}
}

func TestEscalationDeadlineExceededKeepsEscalationGuidance(t *testing.T) {
	// Issue #71: a Resolve that ends in DeadlineExceeded means the hold
	// window elapsed after a possible commit — the escalation is likely
	// recorded. The deny keeps the escalation back-off guidance (not the
	// plain /egress-request text), the reason code is unchanged, and no
	// EscalationRef is fabricated (the header stays omitted per the
	// x-agentrunner-egress-escalation contract: never on Resolve errors).
	fake := &fakeResolver{err: status.Error(codes.DeadlineExceeded, "context deadline exceeded")}
	proc := escalationProcessor(t, fake, 5*time.Second)

	resp := runRequestHeaders(t, proc, hdr(":authority", "evil.example.org"))
	imm := resp.GetImmediateResponse()
	if imm == nil {
		t.Fatalf("deadline-exceeded must still deny, got %T", resp.Response)
	}
	body := string(imm.GetBody())
	if !strings.Contains(body, EscalationDenyGuidanceFallback) {
		t.Errorf("body = %q, want the escalation back-off fallback guidance", body)
	}
	hdrs := headerMap(imm)
	if _, present := hdrs[EscalationHeader]; present {
		t.Errorf("%s must be absent on Resolve errors (got %q)", EscalationHeader, hdrs[EscalationHeader])
	}
	if got := hdrs[ReasonHeader]; got != proctor.ReasonGrantRequired {
		t.Errorf("%s = %q, want %q", ReasonHeader, got, proctor.ReasonGrantRequired)
	}
	if fake.calls.Load() != 1 {
		t.Errorf("Resolve calls = %d, want 1", fake.calls.Load())
	}
}

func TestEscalationHoldFiresOnExpiredGrant(t *testing.T) {
	// Issue #73: a lapsed approved grant (EGRESS_GRANT_EXPIRED) also holds
	// and calls Resolve, so intake's lapsed-approved reopen path can
	// re-commit a fresh pending escalation CR — otherwise the expired CR
	// would wedge re-escalation for the tuple until manual deletion. The
	// 403 keeps the EGRESS_GRANT_EXPIRED reason code, carries the recorded
	// escalation ref, and the Resolve request reports the expired reason.
	fake := &fakeResolver{resp: &egressv1.ResolveResponse{
		Allowed:       false,
		Reason:        proctor.ReasonGrantRequired,
		EscalationRef: "esc-73",
	}}
	proc := NewEgressProcessor(expiredGrantDecider(t, "lapsed.example.org"),
		NewStaticCallerResolver("agents", "agent-sa"), discardLogger(),
		WithEscalation(fake, 5*time.Second))

	resp := runRequestHeaders(t, proc, hdr(":authority", "lapsed.example.org"))
	imm := resp.GetImmediateResponse()
	if imm == nil {
		t.Fatalf("expected 403, got %T", resp.Response)
	}
	body := string(imm.GetBody())
	if !strings.Contains(body, "escalation recorded as esc-73") {
		t.Errorf("body = %q, want it to carry the escalation reference", body)
	}
	hdrs := headerMap(imm)
	if got := hdrs[ReasonHeader]; got != proctor.ReasonGrantExpired {
		t.Errorf("%s = %q, want %q", ReasonHeader, got, proctor.ReasonGrantExpired)
	}
	if got := hdrs[EscalationHeader]; got != "esc-73" {
		t.Errorf("%s = %q, want the escalation ref %q", EscalationHeader, got, "esc-73")
	}
	if fake.calls.Load() != 1 {
		t.Fatalf("Resolve calls = %d, want 1", fake.calls.Load())
	}
	if fake.last.GetHost() != "lapsed.example.org" || fake.last.GetNamespace() != "agents" ||
		fake.last.GetServiceAccount() != "agent-sa" || fake.last.GetReason() != proctor.ReasonGrantExpired {
		t.Errorf("ResolveRequest = %+v, want the denied host + caller identity + the expired reason", fake.last)
	}
}

func TestEscalationHoldSemanticsOnExpiredGrant(t *testing.T) {
	// Issue #73: the hold semantics are unchanged for the expired reason:
	// DeadlineExceeded keeps the escalation back-off fallback guidance
	// (issue #71) with the reason code intact, and hold-slot exhaustion
	// (issue #35) still skips the hold with the ordinary 403.
	t.Run("deadline-exceeded-keeps-escalation-guidance", func(t *testing.T) {
		fake := &fakeResolver{err: status.Error(codes.DeadlineExceeded, "context deadline exceeded")}
		proc := NewEgressProcessor(expiredGrantDecider(t, "lapsed.example.org"),
			NewStaticCallerResolver("agents", "agent-sa"), discardLogger(), WithEscalation(fake, 5*time.Second))

		resp := runRequestHeaders(t, proc, hdr(":authority", "lapsed.example.org"))
		imm := resp.GetImmediateResponse()
		if imm == nil {
			t.Fatal("deadline-exceeded must still deny, got continue")
		}
		if got := string(imm.GetBody()); !strings.Contains(got, EscalationDenyGuidanceFallback) {
			t.Errorf("body = %q, want the escalation back-off fallback guidance", got)
		}
		hdrs := headerMap(imm)
		if _, present := hdrs[EscalationHeader]; present {
			t.Errorf("%s must be absent on Resolve errors (got %q)", EscalationHeader, hdrs[EscalationHeader])
		}
		if got := hdrs[ReasonHeader]; got != proctor.ReasonGrantExpired {
			t.Errorf("%s = %q, want %q", ReasonHeader, got, proctor.ReasonGrantExpired)
		}
		if fake.calls.Load() != 1 {
			t.Errorf("Resolve calls = %d, want 1", fake.calls.Load())
		}
	})

	t.Run("exhausted-holds-skip-resolve", func(t *testing.T) {
		// One hold slot, both requests target expired-grant hosts: the first
		// parks on release (deterministic hold end), the second must skip
		// the hold and answer with the ordinary EGRESS_GRANT_EXPIRED deny.
		release := make(chan struct{})
		fake := &fakeResolver{
			resp:    &egressv1.ResolveResponse{Allowed: false}, // deny, no ref => fallback guidance
			release: release,
			entered: make(chan struct{}),
		}
		dec := expiredGrantDecider(t, "*.lapsed.example.org")
		proc := NewEgressProcessor(dec, NewStaticCallerResolver("agents", "agent-sa"), discardLogger(),
			WithEscalation(fake, 5*time.Second), WithMaxConcurrentHolds(1))
		plain := dec.Evaluate(proctor.Request{Namespace: "agents", ServiceAccount: "agent-sa", Host: "bar.lapsed.example.org"})

		stream1, done1 := startStream(t, proc, context.Background(), hdr(":authority", "foo.lapsed.example.org"))
		select {
		case <-fake.entered:
		case <-time.After(5 * time.Second):
			t.Fatal("first escalation hold never started")
		}

		stream2, done2 := startStream(t, proc, context.Background(), hdr(":authority", "bar.lapsed.example.org"))
		select {
		case err := <-done2:
			if err != nil {
				t.Fatalf("second stream: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("exhausted hold must deny immediately, but the request queued")
		}
		got := string(stream2.sent[0].GetImmediateResponse().GetBody())
		if got != plain.DenyBody() {
			t.Errorf("exhausted-hold body = %q, want the ordinary deny body %q", got, plain.DenyBody())
		}
		if n := fake.calls.Load(); n != 1 {
			t.Fatalf("Resolve calls = %d, want 1 (exhausted hold must not call Resolve)", n)
		}

		close(release)
		select {
		case err := <-done1:
			if err != nil {
				t.Fatalf("first stream: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("first hold never completed")
		}
		if got := string(stream1.sent[0].GetImmediateResponse().GetBody()); !strings.Contains(got, EscalationDenyGuidanceFallback) {
			t.Errorf("first-hold body = %q, want the escalation guidance", got)
		}
	})
}

func TestNonEscalatableDenialsNeverInvokeResolve(t *testing.T) {
	// Issue #73 scope guard: widening the hold gate to the expired reason
	// must NOT pull in other deny reasons. A scope-mismatched grant or a
	// failing grant source still answers with the ordinary 403 and never
	// touches the escalation RPC.
	t.Run("scope-mismatch", func(t *testing.T) {
		// A live grant scoped to a different {namespace, serviceAccount}
		// yields EGRESS_GRANT_SCOPE_MISMATCH.
		g, err := proctor.NewGrant(proctor.EgressGrant{
			Hosts:          []string{"scoped.example.org"},
			Namespace:      "other",
			ServiceAccount: "other-sa",
			ExpiresAt:      time.Now().Add(time.Hour),
		})
		if err != nil {
			t.Fatalf("NewGrant: %v", err)
		}
		dec := proctor.NewDecider(policy.NewPolicy(nil), proctor.GrantFunc(func() ([]proctor.EgressGrant, error) {
			return []proctor.EgressGrant{g}, nil
		}), nil)
		if got := dec.Evaluate(proctor.Request{Namespace: "agents", ServiceAccount: "agent-sa", Host: "scoped.example.org"}); got.Reason != proctor.ReasonGrantScopeMismatch {
			t.Fatalf("decision = %+v, want %q", got, proctor.ReasonGrantScopeMismatch)
		}
		fake := &fakeResolver{resp: &egressv1.ResolveResponse{Allowed: false}}
		proc := NewEgressProcessor(dec, NewStaticCallerResolver("agents", "agent-sa"), discardLogger(), WithEscalation(fake, 5*time.Second))
		if imm := runRequestHeaders(t, proc, hdr(":authority", "scoped.example.org")).GetImmediateResponse(); imm == nil {
			t.Fatal("scope mismatch must deny")
		}
		if fake.calls.Load() != 0 {
			t.Errorf("Resolve calls = %d, want 0: scope mismatch must not escalate", fake.calls.Load())
		}
	})

	t.Run("grant-source-error", func(t *testing.T) {
		dec := proctor.NewDecider(policy.NewPolicy(nil), proctor.GrantFunc(func() ([]proctor.EgressGrant, error) {
			return nil, errors.New("informer outage")
		}), nil)
		if got := dec.Evaluate(proctor.Request{Namespace: "agents", ServiceAccount: "agent-sa", Host: "x.example.org"}); got.Reason != proctor.ReasonGrantSourceError {
			t.Fatalf("decision = %+v, want %q", got, proctor.ReasonGrantSourceError)
		}
		fake := &fakeResolver{resp: &egressv1.ResolveResponse{Allowed: false}}
		proc := NewEgressProcessor(dec, NewStaticCallerResolver("agents", "agent-sa"), discardLogger(), WithEscalation(fake, 5*time.Second))
		if imm := runRequestHeaders(t, proc, hdr(":authority", "x.example.org")).GetImmediateResponse(); imm == nil {
			t.Fatal("grant source error must deny")
		}
		if fake.calls.Load() != 0 {
			t.Errorf("Resolve calls = %d, want 0: grant source error must not escalate", fake.calls.Load())
		}
	})
}

// expiredGrantDecider returns a Decider whose cache holds a single grant
// covering hosts that expired an hour ago (issue #73 fixtures).
func expiredGrantDecider(t *testing.T, hosts string) *proctor.Decider {
	t.Helper()
	g, err := proctor.NewGrant(proctor.EgressGrant{
		Hosts:          []string{hosts},
		Namespace:      "agents",
		ServiceAccount: "agent-sa",
		ExpiresAt:      time.Now().Add(-time.Hour),
	})
	if err != nil {
		t.Fatalf("NewGrant: %v", err)
	}
	return proctor.NewDecider(policy.NewPolicy([]string{"pypi.org"}),
		proctor.GrantFunc(func() ([]proctor.EgressGrant, error) { return []proctor.EgressGrant{g}, nil }), nil)
}

func TestEscalationAllowRequiresCacheConfirmation(t *testing.T) {
	// (c) Issue #57, half 1: the proctor's allowed:true answer is a HINT,
	// not a verdict — the request continues (approve-during-hold e2e at the
	// processor level: the approved grant is already in the informer-backed
	// cache before the re-validation) and the allow carries the
	// cache-confirmed reason code EGRESS_ALLOWED_ESCALATION_APPROVED.
	g, err := proctor.NewGrant(proctor.EgressGrant{
		Hosts:          []string{"escalated.example.org"},
		Namespace:      "agents",
		ServiceAccount: "agent-sa",
		ExpiresAt:      time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("NewGrant: %v", err)
	}

	// Simulate approve-during-hold end to end at the processor level: the
	// cache starts empty (so the request escalates), the approval lands
	// while the hold is in flight (the resolver call is the stand-in for the
	// window), and the informer-backed cache holds the approved grant by the
	// time the decision point re-validates the hint.
	var (
		mu    sync.Mutex
		cache []proctor.EgressGrant
	)
	source := proctor.GrantFunc(func() ([]proctor.EgressGrant, error) {
		mu.Lock()
		defer mu.Unlock()
		return append([]proctor.EgressGrant(nil), cache...), nil
	})
	dec := proctor.NewDecider(policy.NewPolicy([]string{"pypi.org"}), source, nil)
	fake := &fakeResolver{resp: &egressv1.ResolveResponse{
		Allowed:  true,
		Reason:   proctor.ReasonAllowedEscalation,
		Guidance: "granted by escalation",
	}}
	// The wrapper plays the proctor that approves during the hold: by the
	// time it answers, the approved CR is already in the local cache.
	approving := resolverFunc(func(ctx context.Context, in *egressv1.ResolveRequest, opts ...grpc.CallOption) (*egressv1.ResolveResponse, error) {
		mu.Lock()
		cache = append(cache, g)
		mu.Unlock()
		return fake.Resolve(ctx, in, opts...)
	})
	proc := NewEgressProcessor(dec, NewStaticCallerResolver("agents", "agent-sa"), discardLogger(),
		WithEscalation(approving, 5*time.Second))

	// Hint + cache agree ⇒ the request continues.
	if resp := runRequestHeaders(t, proc, hdr(":authority", "escalated.example.org")); resp.GetImmediateResponse() != nil {
		t.Fatalf("hint + cache agreement should continue, got 403: %s", resp.GetImmediateResponse().GetBody())
	}
	if fake.calls.Load() != 1 {
		t.Errorf("Resolve calls = %d, want 1", fake.calls.Load())
	}

	// The allow carries the cache-confirmed reason code, never the
	// proctor's own answer code.
	got := proc.escalate(context.Background(),
		proctor.Decision{Decision: policy.Decision{Host: "escalated.example.org", Reason: proctor.ReasonGrantRequired}},
		Caller{Namespace: "agents", ServiceAccount: "agent-sa"})
	if !got.Allowed {
		t.Fatalf("escalate = %+v, want allow", got)
	}
	if got.Reason != proctor.ReasonAllowedEscalationApproved {
		t.Errorf("reason = %q, want the cache-confirmed code %q", got.Reason, proctor.ReasonAllowedEscalationApproved)
	}
	if proctor.ReasonAllowedEscalationApproved != "EGRESS_ALLOWED_ESCALATION_APPROVED" {
		t.Errorf("reason code = %q, want the wire-visible token", proctor.ReasonAllowedEscalationApproved)
	}
}

func TestEscalationAllowHintWithoutCacheAgreementDenies(t *testing.T) {
	// The impersonation/lag test (issue #57): the Resolve channel is
	// unauthenticated until #33, so an impersonated/MITM'd proctor answering
	// allowed:true must be harmless — the local cache holds no approved
	// grant, and the deny keeps its EGRESS_GRANT_REQUIRED reason with the
	// back-off fallback guidance. The proctor-supplied guidance must NOT be
	// passed through on this path: an allow-flavored hint ("was approved; the
	// request may proceed") contradicts the 403 and would drop the mandatory
	// back-off wording the agent relies on to avoid hold-slot retry storms
	// (also the expected answer when informer lag outruns the recheck). The
	// decision point's cache is the only enforcement authority.
	fake := &fakeResolver{resp: &egressv1.ResolveResponse{
		Allowed:  true,
		Reason:   proctor.ReasonAllowedEscalation,
		Guidance: "escalation egr-123 was approved; the request may proceed",
	}}
	proc := escalationProcessor(t, fake, 5*time.Second) // cache has no grants

	resp := runRequestHeaders(t, proc, hdr(":authority", "evil.example.org"))
	imm := resp.GetImmediateResponse()
	if imm == nil {
		t.Fatal("hint without cache agreement must deny, got continue")
	}
	var reason string
	for _, h := range imm.GetHeaders().GetSetHeaders() {
		if h.GetHeader().GetKey() == ReasonHeader {
			reason = string(h.GetHeader().GetRawValue())
		}
	}
	if reason != proctor.ReasonGrantRequired {
		t.Errorf("%s = %q, want %q", ReasonHeader, reason, proctor.ReasonGrantRequired)
	}
	got := string(imm.GetBody())
	if !strings.Contains(got, EscalationDenyGuidanceFallback) {
		t.Errorf("body = %q, want the back-off fallback guidance", got)
	}
	if strings.Contains(got, "may proceed") || strings.Contains(got, "trust me") {
		t.Errorf("body = %q, must not carry the proctor's allow-flavored hint guidance", got)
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
	// hold: only EGRESS_GRANT_REQUIRED and EGRESS_GRANT_EXPIRED escalate.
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

func TestEscalationGuidanceHeaderSanitized(t *testing.T) {
	// Guidance may be proctor pass-through over plaintext gRPC (untrusted
	// input per the SECURITY DEBT note in escalation.go): header values
	// must never carry CR/LF (header injection), while the body passes
	// through unchanged.
	const raw = "escalation pending\r\ninjected: header\r\n; retry with exponential backoff"
	fake := &fakeResolver{resp: &egressv1.ResolveResponse{
		EscalationRef: "esc-crlf",
		Guidance:      raw,
	}}
	proc := escalationProcessor(t, fake, 5*time.Second)

	resp := runRequestHeaders(t, proc, hdr(":authority", "evil.example.org"))
	imm := resp.GetImmediateResponse()
	if imm == nil {
		t.Fatalf("expected 403, got %T", resp.Response)
	}
	hdrs := headerMap(imm)
	got := hdrs[GuidanceHeader]
	if strings.ContainsAny(got, "\r\n") {
		t.Errorf("%s = %q, want no CR/LF", GuidanceHeader, got)
	}
	if want := strings.NewReplacer("\r", "", "\n", "").Replace(raw); got != want {
		t.Errorf("%s = %q, want %q", GuidanceHeader, got, want)
	}
	if body := string(imm.GetBody()); !strings.Contains(body, raw) {
		t.Errorf("body = %q, want the unsanitized guidance pass-through", body)
	}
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

// startStream runs the processor over a dedicated ext_proc stream on the
// given context (a cancellable one simulates client disconnects) and returns
// the fake stream plus a channel carrying Process's result.
func startStream(t *testing.T, proc *EgressProcessor, ctx context.Context, header *corev3.HeaderValue) (*streamFake, <-chan error) {
	t.Helper()
	srv, err := extproc.NewGenericExtProcServer(proc, extproc.NewEmptyMetrics(), discardLogger())
	if err != nil {
		t.Fatalf("NewGenericExtProcServer: %v", err)
	}
	fake := &streamFake{ctx: ctx, requests: []*extprocv3.ProcessingRequest{headersRequest(header)}}
	done := make(chan error, 1)
	go func() { done <- srv.Process(fake) }()
	return fake, done
}

func TestEscalationHoldConcurrencyBounded(t *testing.T) {
	// Issue #35: in-flight holds are bounded. With one slot in flight and a
	// cap of 1, a concurrent denied request skips the hold and gets the
	// ordinary structured 403 immediately (no queueing, no second Resolve),
	// and the slot is released for the next request once the first hold ends.
	// Holds park on release instead of racing a timer against the hold
	// context deadline (Issue #53): the test closes release to end the
	// hold deterministically, so no timer-scheduling jitter can decide
	// whether the hold completes or times out.
	release := make(chan struct{})
	fake := &fakeResolver{
		resp:    &egressv1.ResolveResponse{Allowed: false}, // deny, no ref => fallback guidance
		release: release,
		entered: make(chan struct{}),
	}
	dec := proctor.NewDecider(policy.NewPolicy(nil), noGrants(), nil)
	proc := NewEgressProcessor(dec, NewStaticCallerResolver("agents", "agent-sa"), discardLogger(),
		WithEscalation(fake, 5*time.Second), WithMaxConcurrentHolds(1))
	plain := dec.Evaluate(proctor.Request{Namespace: "agents", ServiceAccount: "agent-sa", Host: "evil2.example.org"})

	stream1, done1 := startStream(t, proc, context.Background(), hdr(":authority", "evil1.example.org"))
	select {
	case <-fake.entered: // first hold is in flight
	case <-time.After(5 * time.Second):
		t.Fatal("first escalation hold never started")
	}

	// Exhausted: the second request must answer immediately with the
	// ordinary 403 (no hold, no Resolve call).
	stream2, done2 := startStream(t, proc, context.Background(), hdr(":authority", "evil2.example.org"))
	select {
	case err := <-done2:
		if err != nil {
			t.Fatalf("second stream: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("exhausted hold must deny immediately, but the request queued")
	}
	if got := string(stream2.sent[0].GetImmediateResponse().GetBody()); got != plain.DenyBody() {
		t.Errorf("exhausted-hold body = %q, want the ordinary deny body %q", got, plain.DenyBody())
	}
	if n := fake.calls.Load(); n != 1 {
		t.Fatalf("Resolve calls = %d, want 1 (exhausted hold must not call Resolve)", n)
	}

	// End the first hold deterministically: the parked Resolve returns and
	// the hold completes with the escalation guidance, releasing the slot.
	close(release)
	select {
	case err := <-done1:
		if err != nil {
			t.Fatalf("first stream: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("first hold never completed")
	}
	if got := string(stream1.sent[0].GetImmediateResponse().GetBody()); !strings.Contains(got, EscalationDenyGuidanceFallback) {
		t.Errorf("first-hold body = %q, want the escalation guidance", got)
	}

	// Slot released: a subsequent denial holds again. Its Resolve parks on
	// release too, but release stays closed, so it returns promptly.
	_, done3 := startStream(t, proc, context.Background(), hdr(":authority", "evil3.example.org"))
	select {
	case err := <-done3:
		if err != nil {
			t.Fatalf("third stream: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("hold slot was never released")
	}
	if n := fake.calls.Load(); n != 2 {
		t.Errorf("Resolve calls = %d, want 2 (slot must be reusable after release)", n)
	}
}

func TestEscalationHoldAbortsOnParentCancellation(t *testing.T) {
	// Issue #35 (documented SDK limitation, interim bound): the escalation
	// machinery itself honors ctx cancellation — a cancelled parent aborts
	// the held Resolve (fake observes ctx.Done) and escalates fail-open to
	// the ordinary deny. Today ProcessRequestHeaders parents the hold on
	// context.Background() because the ext_proc SDK cannot surface stream
	// cancellation (escalation.go package note); passing the stream context
	// as parent later needs no further changes here.
	fake := &fakeResolver{
		resp:    &egressv1.ResolveResponse{Allowed: false},
		cancel:  true,
		delay:   30 * time.Second,
		entered: make(chan struct{}),
	}
	proc := escalationProcessor(t, fake, 30*time.Second)
	dec := proctor.Decision{Decision: policy.Decision{
		Host:     "evil.example.org",
		Reason:   proctor.ReasonGrantRequired,
		Guidance: "retry later",
	}}

	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-fake.entered
		time.Sleep(20 * time.Millisecond)
		cancel() // simulate stream cancellation once wired through
	}()

	start := time.Now()
	got := proc.escalate(parent, dec, Caller{Namespace: "agents", ServiceAccount: "agent-sa"})
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("cancelled parent took %v to abort the hold; want an immediate abort", elapsed)
	}
	if got.Allowed {
		t.Fatal("cancelled hold must never allow")
	}
	if got.Reason != dec.Reason || got.Guidance != dec.Guidance {
		t.Errorf("cancelled hold = %+v, want the ordinary deny %+v", got, dec)
	}
	if fake.calls.Load() != 1 {
		t.Errorf("Resolve calls = %d, want 1", fake.calls.Load())
	}
}

func TestWithMaxConcurrentHoldsDefaultsAndClamp(t *testing.T) {
	// Values <= 0 fall back to DefaultMaxConcurrentHolds.
	fake := &fakeResolver{resp: &egressv1.ResolveResponse{Allowed: false}}
	proc := NewEgressProcessor(proctor.NewDecider(policy.NewPolicy(nil), noGrants(), nil),
		NewStaticCallerResolver("agents", "agent-sa"), discardLogger(),
		WithEscalation(fake, time.Second), WithMaxConcurrentHolds(0))
	if cap(proc.holdSem) != DefaultMaxConcurrentHolds {
		t.Errorf("holdSem cap = %d, want the default %d", cap(proc.holdSem), DefaultMaxConcurrentHolds)
	}
}
