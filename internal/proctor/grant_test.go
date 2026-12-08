package proctor

import (
	"testing"
	"time"
)

func TestNewGrantValidation(t *testing.T) {
	exp := baseTime.Add(time.Hour)
	cases := []struct {
		name    string
		in      EgressGrant
		wantErr bool
	}{
		{"valid", EgressGrant{Hosts: []string{"api.github.com"}, ExpiresAt: exp}, false},
		{"valid wildcard", EgressGrant{Hosts: []string{"*.example.com"}, ExpiresAt: exp}, false},
		{"zero expiry rejected", EgressGrant{Hosts: []string{"a.test"}}, true},
		{"no hosts rejected", EgressGrant{ExpiresAt: exp}, true},
		{"empty host rejected", EgressGrant{Hosts: []string{""}, ExpiresAt: exp}, true},
		{"host with port rejected", EgressGrant{Hosts: []string{"a.test:443"}, ExpiresAt: exp}, true},
		{"host with path rejected", EgressGrant{Hosts: []string{"https://a.test/x"}, ExpiresAt: exp}, true},
		{"bare wildcard rejected", EgressGrant{Hosts: []string{"*."}, ExpiresAt: exp}, true},
		{"url-ish host rejected", EgressGrant{Hosts: []string{"not a host"}, ExpiresAt: exp}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewGrant(tc.in)
			if (err != nil) != tc.wantErr {
				t.Errorf("NewGrant err = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestNewGrantNormalizes(t *testing.T) {
	g, err := NewGrant(EgressGrant{
		Hosts:          []string{"  API.GitHub.com ", " *.Example.COM "},
		Namespace:      " agents ",
		ServiceAccount: " runner ",
		ExpiresAt:      baseTime.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("NewGrant: %v", err)
	}
	if g.Hosts[0] != "api.github.com" || g.Hosts[1] != "*.example.com" {
		t.Errorf("Hosts = %q, want normalized", g.Hosts)
	}
	if g.Namespace != "agents" || g.ServiceAccount != "runner" {
		t.Errorf("selectors = %q/%q, want trimmed", g.Namespace, g.ServiceAccount)
	}
}

func TestGrantExpiredBoundary(t *testing.T) {
	g := EgressGrant{Hosts: []string{"a.test"}, ExpiresAt: baseTime}
	if g.expired(baseTime.Add(-time.Nanosecond)) {
		t.Error("grant expired before expiry instant")
	}
	if !g.expired(baseTime) {
		t.Error("grant must be expired exactly at ExpiresAt (half-open interval)")
	}
	if !g.expired(baseTime.Add(time.Nanosecond)) {
		t.Error("grant must be expired after ExpiresAt")
	}
	// A zero expiry is treated as expired/malformed, never valid.
	if !(EgressGrant{Hosts: []string{"a.test"}}).expired(baseTime) {
		t.Error("zero expiry must count as expired")
	}
}

// TestCompiledMatchesHost pins the compiled-pattern matcher: exact hits,
// wildcard apex+subdomain hits, non-matches, and malformed grants
// (compile ok == false) that never match.
func TestCompiledMatchesHost(t *testing.T) {
	g := EgressGrant{Hosts: []string{"api.github.com", "*.example.com"}, ExpiresAt: baseTime.Add(time.Hour)}
	exact, suffixes, ok := g.compile()
	if !ok {
		t.Fatal("compile of valid grant failed")
	}
	for _, host := range []string{"api.github.com", "example.com", "a.b.example.com"} {
		if !matchesHost(exact, suffixes, host) {
			t.Errorf("matchesHost(%q) = false, want true", host)
		}
	}
	for _, host := range []string{"evil.example.com.attacker.test", "apifiles.github.com", "other.test"} {
		if matchesHost(exact, suffixes, host) {
			t.Errorf("matchesHost(%q) = true, want false", host)
		}
	}
	// Malformed grants: no compiled patterns, never match.
	m := EgressGrant{Hosts: []string{"ok.test", "bad host:443"}, ExpiresAt: baseTime.Add(time.Hour)}
	if _, _, ok := m.compile(); ok {
		t.Fatal("compile of malformed grant succeeded, want failure")
	}
	if matchesHost(nil, nil, "ok.test") {
		t.Error("matchesHost with no compiled patterns = true, want false")
	}
}
