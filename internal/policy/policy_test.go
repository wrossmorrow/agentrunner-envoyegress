package policy

import (
	"strings"
	"testing"
)

func TestNewPolicyEvaluate(t *testing.T) {
	p := NewPolicy([]string{
		"api.github.com",
		"*.example.com",
		"  Pinned-Domain.Org ", // normalization + trimming
		"",                     // skipped
		"not a host!",          // malformed, skipped
	})

	cases := []struct {
		host    string
		allowed bool
		reason  string
	}{
		{"api.github.com", true, ReasonAllowedStatic},
		{"API.GitHub.com", true, ReasonAllowedStatic},
		{"github.com", false, ReasonHostNotAllowed}, // exact entry, no implicit parent
		{"example.com", true, ReasonAllowedStatic},  // wildcard apex
		{"a.b.example.com", true, ReasonAllowedStatic},
		{"example.com.evil.test", false, ReasonHostNotAllowed},
		{"pinned-domain.org", true, ReasonAllowedStatic},
		{"evil.test", false, ReasonHostNotAllowed},
		{"", false, ReasonHostInvalid},
		{"bad host", false, ReasonHostInvalid},
		{"-leading.test", false, ReasonHostInvalid},
		{"trailing-.example.com", false, ReasonHostInvalid},
		{"example.com-", false, ReasonHostInvalid},
		{"a.-b.example.com", false, ReasonHostInvalid},
		{"trailing-dot.example.com.", true, ReasonAllowedStatic},
		{".example.com", false, ReasonHostInvalid},
		{"example..com", false, ReasonHostInvalid},
		{"example.com..", false, ReasonHostInvalid},
	}
	for _, tc := range cases {
		d := p.Evaluate(tc.host)
		if d.Allowed != tc.allowed {
			t.Errorf("Evaluate(%q).Allowed = %v, want %v", tc.host, d.Allowed, tc.allowed)
		}
		if !d.Allowed && d.Reason != tc.reason {
			t.Errorf("Evaluate(%q).Reason = %q, want %q", tc.host, d.Reason, tc.reason)
		}
		if d.Allowed && d.Reason != ReasonAllowedStatic {
			t.Errorf("Evaluate(%q).Reason = %q, want %q", tc.host, d.Reason, ReasonAllowedStatic)
		}
	}
}

// Regression: an exact entry and a wildcard entry for the same domain must
// not dedup into each other, in either order.
func TestExactAndWildcardSameDomain(t *testing.T) {
	for _, allowlist := range [][]string{
		{"example.com", "*.example.com"},
		{"*.example.com", "example.com"},
	} {
		p := NewPolicy(allowlist)
		for _, host := range []string{"example.com", "a.example.com", "a.b.example.com"} {
			if d := p.Evaluate(host); !d.Allowed {
				t.Errorf("NewPolicy(%v).Evaluate(%q) = denied (%s), want allowed", allowlist, host, d.Reason)
			}
		}
	}
}

func TestEmptyPolicyDeniesEverything(t *testing.T) {
	p := NewPolicy(nil)
	for _, h := range []string{"api.github.com", "example.com", "x"} {
		if d := p.Evaluate(h); d.Allowed {
			t.Errorf("Evaluate(%q) allowed under empty policy", h)
		}
	}
}

func TestDenialsCarryGuidance(t *testing.T) {
	p := NewPolicy(nil)
	d := p.Evaluate("wrossmorrowart.com")
	if d.Guidance == "" {
		t.Fatal("denial missing request guidance")
	}
	body := d.DenyBody()
	for _, want := range []string{ReasonHostNotAllowed, "wrossmorrowart.com", "/egress-request"} {
		if !strings.Contains(body, want) {
			t.Errorf("DenyBody() %q missing %q", body, want)
		}
	}
}

func TestDenyBodyShape(t *testing.T) {
	p := NewPolicy(nil)
	d := p.Evaluate("wrossmorrowart.com")
	got := d.DenyBody()
	// Ratified convention (docs/ARCHITECTURE.md, "Egress denial
	// convention"): `<REASON_CODE>: <host>. <guidance>.` — the guidance
	// sentence is terminated by exactly one period, and the body is a
	// single logical line.
	if !strings.HasPrefix(got, ReasonHostNotAllowed+": wrossmorrowart.com. ") {
		t.Errorf("DenyBody() = %q, want prefix %q", got, ReasonHostNotAllowed+": wrossmorrowart.com. ")
	}
	if !strings.HasSuffix(got, ").") || strings.HasSuffix(got, "..") {
		t.Errorf("DenyBody() = %q, want exactly one terminating '.' after the guidance", got)
	}
	if strings.Contains(got, "\n") {
		t.Errorf("DenyBody() = %q, want a single logical line", got)
	}
}

func TestDenyBodyMissingHost(t *testing.T) {
	p := NewPolicy(nil)
	d := p.Evaluate("")
	if got := d.DenyBody(); !strings.Contains(got, "(missing host)") {
		t.Errorf("DenyBody() = %q, want (missing host)", got)
	}
}

func TestNormalizeHostLabelBounds(t *testing.T) {
	ok63 := strings.Repeat("a", 63) + ".example.com"
	if got, ok := NormalizeHost(ok63); !ok || got != ok63 {
		t.Errorf("NormalizeHost(63-char label) = (%q, %v), want (%q, true)", got, ok, ok63)
	}
	bad64 := strings.Repeat("a", 64) + ".example.com"
	if got, ok := NormalizeHost(bad64); ok {
		t.Errorf("NormalizeHost(64-char label) = (%q, %v), want false", got, ok)
	}
}
