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
		{"trailing-dot.example.com.", true, ReasonAllowedStatic},
		{".example.com", false, ReasonHostInvalid},
		{"example..com", false, ReasonHostInvalid},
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

func TestDenyBodyMissingHost(t *testing.T) {
	p := NewPolicy(nil)
	d := p.Evaluate("")
	if got := d.DenyBody(); !strings.Contains(got, "(missing host)") {
		t.Errorf("DenyBody() = %q, want (missing host)", got)
	}
}
