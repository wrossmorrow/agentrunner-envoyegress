// Package policy evaluates egress decisions against the static allowlist.
//
// This is the enforcement decision core for the proctor. It is
// dependency-free and side-effect-free so it can be exercised directly in
// tests before the ext_proc and admin paths exist. Decisions fail closed:
// anything not explicitly allowed is denied, and invalid input is denied
// rather than passed through.
package policy

import "strings"

// Reason codes carried in every Decision. They are part of the wire-visible
// denial contract (the 403 body) and should be treated as stable.
const (
	// ReasonAllowedStatic is set when the host matched the static allowlist.
	ReasonAllowedStatic = "EGRESS_ALLOWED_STATIC"
	// ReasonHostNotAllowed is set when the host is valid but not allowlisted.
	ReasonHostNotAllowed = "EGRESS_HOST_NOT_ALLOWED"
	// ReasonHostInvalid is set when the host string could not be normalized.
	ReasonHostInvalid = "EGRESS_HOST_INVALID"
)

// RequestGuidance is appended to denials so the client (an LLM agent) knows
// what to do next. The exact request channel is documented by agentrunner;
// proctor only points at it. It is exported so the internal/proctor decision
// core can attach the same guidance without duplicating the string.
//
// Note: no trailing period — DenyBody terminates the guidance sentence with
// exactly one '.', per the ratified body convention (docs/ARCHITECTURE.md,
// "Egress denial convention").
const RequestGuidance = "To request temporary access, post an /egress-request comment " +
	"(see the agentrunner egress documentation for the channel and required fields)"

// Decision is the outcome of evaluating one host against the policy.
type Decision struct {
	Host     string
	Allowed  bool
	Reason   string
	Guidance string
}

// DenyBody renders a Decision as the human/agent-readable denial message
// used for the 403 response body. The exact body convention is owned by
// agentrunner docs; this is proctor's emission of it.
func (d Decision) DenyBody() string {
	var b strings.Builder
	b.WriteString(d.Reason)
	b.WriteString(": ")
	if d.Host == "" {
		b.WriteString("(missing host)")
	} else {
		b.WriteString(d.Host)
	}
	if d.Guidance != "" {
		b.WriteString(". ")
		b.WriteString(d.Guidance)
	}
	b.WriteString(".")
	return b.String()
}

// Policy is an immutable static allowlist. Entries are exact hostnames or
// "*.example.com" wildcards (which also match the bare apex domain).
type Policy struct {
	exact  map[string]struct{}
	suffix []string // longest first; entries carry leading dot, e.g. ".example.com"
}

// NewPolicy compiles a static allowlist. Nil or empty entries are skipped;
// malformed entries are skipped too (fail closed: a bad entry can never
// widen the allowlist).
func NewPolicy(allowlist []string) *Policy {
	p := &Policy{exact: map[string]struct{}{}}
	seen := map[string]bool{}
	for _, raw := range allowlist {
		entry := strings.TrimSpace(raw)
		wildcard := strings.HasPrefix(entry, "*.")
		if wildcard {
			entry = entry[2:]
		}
		entry = normalize(entry)
		// Dedup key must distinguish an exact entry from a wildcard entry for
		// the same domain, or the second one is silently dropped.
		key := entry
		if wildcard {
			key = "*." + entry
		}
		if entry == "" || seen[key] {
			continue
		}
		seen[key] = true
		if wildcard {
			p.suffix = append(p.suffix, "."+entry)
			p.exact[entry] = struct{}{} // apex
		} else {
			p.exact[entry] = struct{}{}
		}
	}
	// Sort longest suffix first for deterministic matching.
	for i := 0; i < len(p.suffix); i++ {
		for j := i + 1; j < len(p.suffix); j++ {
			if len(p.suffix[j]) > len(p.suffix[i]) {
				p.suffix[i], p.suffix[j] = p.suffix[j], p.suffix[i]
			}
		}
	}
	return p
}

// Evaluate decides whether host may be reached. It never returns an error:
// parse and lookup failures produce denials.
func (p *Policy) Evaluate(host string) Decision {
	h, ok := NormalizeHost(host)
	if !ok {
		return Decision{Host: host, Reason: ReasonHostInvalid, Guidance: RequestGuidance}
	}
	if _, ok := p.exact[h]; ok {
		return Decision{Host: h, Allowed: true, Reason: ReasonAllowedStatic}
	}
	for _, sfx := range p.suffix {
		if strings.HasSuffix(h, sfx) {
			return Decision{Host: h, Allowed: true, Reason: ReasonAllowedStatic}
		}
	}
	return Decision{Host: h, Reason: ReasonHostNotAllowed, Guidance: RequestGuidance}
}

// NormalizeHost lowercases and trims a hostname, rejecting anything that is
// not a plausible DNS hostname (RFC 1035/1123 labels: 1..63 chars of
// [a-z0-9-], no leading or trailing hyphen per label, total <= 253). It is
// fail-closed: when in doubt, invalid.
func NormalizeHost(host string) (string, bool) {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 {
		return "", false
	}
	labelLen := 0
	for i := 0; i < len(h); i++ {
		c := h[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			labelLen++
			if labelLen > 63 {
				return "", false
			}
		case c == '-':
			// hyphen cannot start or end a label
			if labelLen == 0 || i == len(h)-1 || h[i+1] == '.' {
				return "", false
			}
			labelLen++
			if labelLen > 63 {
				return "", false
			}
		case c == '.':
			if labelLen == 0 || i == len(h)-1 {
				return "", false
			}
			labelLen = 0
		default:
			return "", false
		}
	}
	return h, true
}

func normalize(h string) string {
	n, _ := NormalizeHost(h)
	return n
}
