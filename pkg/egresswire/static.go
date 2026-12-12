package egresswire

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Static Envoy egress mode (allowlist-enforced): the merged allowlist is
// enforced inside the rendered Envoy bootstrap itself, so the pod needs no
// decision-point sidecar, no EgressGrant CRD, and no external proctor.
//
// The rendered bootstrap keeps the dynamic-mode bootstrap's
// dynamic_forward_proxy shape (same cluster name and dns_cache_config
// invariants) but:
//
//   - has no ext_proc HTTP filter and no decision-point cluster,
//   - runs one HttpConnectionManager with upgrade_configs: CONNECT and
//     deliberately NO port-stripping option (neither
//     strip_matching_host_port nor strip_any_host_port). A CONNECT target
//     carries an explicit port (CONNECT api.github.com:443), so :authority
//     reaches routing as "api.github.com:443"; keeping the port visible is
//     what makes EGR-10a (port-scoped CONNECT) enforceable, because
//     strip_any_host_port removes the host/authority port "before any
//     processing of request by HTTP filters or routing", which would make
//     any :authority port check unreachable. Envoy still dials the original
//     CONNECT target (host and port) upstream for the tunnel.
//   - pairs one virtual_host per allowlisted/endpoint host with domains for
//     the bare host plus host:<allowed port> (the port-suffixed domains are
//     what a CONNECT authority matches once routing keeps the port, and what
//     an http://host:8080/ absolute-form authority matches for explicit
//     http:// endpoint ports), and a CONNECT route whose :authority regex
//     anchors on an explicit allowed port: :443 plus any explicit external
//     HTTPS endpoint port (EGR-10a). Every other CONNECT — allowed hosts on
//     other ports, and port-less CONNECT targets — falls through to the
//     per-host 403 direct_response; the absolute-form plain-HTTP allow route
//     is rendered only for hosts in EndpointPins.PlainHTTP (external
//     http:// endpoint hosts; internal/NO_PROXY hosts go direct and are
//     the consumer's call) and is itself :authority-scoped to the implicit
//     port (:80) plus that host's explicitly pinned http ports (EGR-10a),
//     so cleartext absolute-form egress stays inside the declared http
//     ports; every other absolute-form request (including the host's
//     CONNECT-only ports, e.g. http://host:443/) gets a per-host 403 deny
//     route, and
//   - keeps a final catch-all domains: ["*"] virtual host whose routes
//     return the ratified 403 direct_response (x-agentrunner-egress-reason
//     header + EGRESS_HOST_NOT_ALLOWED body) for everything else.
//
// EGR-11 (static mode): allowed CONNECT tunnels no longer go straight to
// dynamic_forward_proxy_cluster. The CONNECT route targets the in-process
// "tls-inspect" internal listener (reached through an envoy_internal_address
// cluster, enabled by the envoy.bootstrap.internal_listener bootstrap
// extension), which runs the tls_inspector listener filter and matches
// filter_chain_match transport_protocol: "tls" + server_names: [<merged
// allowlist>]. The tunnel's TLS ClientHello SNI must therefore be an
// allowlisted host: a matching SNI is forwarded via sni_dynamic_forward_proxy
// (port_value: 443, shared egress-dns-cache) + tcp_proxy on
// dynamic_forward_proxy_cluster, while an SNI mismatch, a missing SNI, or raw
// non-TLS tunnel bytes (SSH/C2 over CONNECT :443) match no filter chain and
// are closed fail-closed inside Envoy without any upstream connection. The
// ratified 403 EGRESS_HOST_NOT_ALLOWED direct_response routes are unchanged
// for everything rejected at the outer HttpConnectionManager (an established
// CONNECT tunnel is raw bytes and cannot carry an HTTP response body).
// Endpoint-pinned non-443 HTTPS ports stay route-allowed (EGR-10a), but the
// fixed port_value: 443 sni hop ignores them on the data path; the rendered
// bootstrap emits a per-host WARNING comment above each affected CONNECT
// route so the mismatch is visible at deploy time.
// Trade-offs (IP-literal HTTPS through the proxy is rejected — RFC 6066 —
// because IP-literal ClientHellos carry no SNI; domain-based HTTPS/HTTP2/
// gRPC/wss:// keep working with no TLS MITM certs).

// denyResponseYAML is the shared direct_response denial action: the
// EGRESS_HOST_NOT_ALLOWED status token travels in both the body and the
// x-agentrunner-egress-reason response header (the same denial convention
// the decision-point ext_proc sidecar renders in dynamic mode; see
// docs/ARCHITECTURE.md "Egress denial convention"). The response
// headers_to_add block is applied by the router filter to local replies,
// so the header rides along with the direct_response body.
const denyResponseYAML = `direct_response:
  status: 403
  body:
    inline_string: "403 egress host not allowed: EGRESS_HOST_NOT_ALLOWED"
response_headers_to_add:
  - header:
      key: x-agentrunner-egress-reason
      value: EGRESS_HOST_NOT_ALLOWED
`

// denyRouteYAML renders one denial route with the given (unique) name.
func denyRouteYAML(name, matchYAML string) string {
	return fmt.Sprintf(
		"- name: %s\n  match: %s\n%s",
		name, matchYAML, indentBlock(denyResponseYAML, 2),
	)
}

// indentBlock indents every non-empty line of block by n spaces.
func indentBlock(block string, n int) string {
	pad := strings.Repeat(" ", n)
	lines := strings.Split(strings.TrimRight(block, "\n"), "\n")
	for i, line := range lines {
		if line != "" {
			lines[i] = pad + line
		}
	}
	return strings.Join(lines, "\n") + "\n"
}

// PlainHTTPPortPin captures the http:// endpoint port pinning for one host
// that should receive an absolute-form plain-HTTP allow route.
type PlainHTTPPortPin struct {
	// Implicit80 records that the host is referenced by an http:// endpoint
	// URL with no explicit port (implicit port 80), where both bare "host"
	// and "host:80" authorities are valid. Hosts that ONLY pin an explicit
	// non-80 http:// port (e.g. http://sink.example.com:8080/ingest) leave
	// this false, so port 80 is not silently opened for them.
	Implicit80 bool
	// Ports lists the explicit ports pinned by the host's http:// endpoint
	// URLs (an explicit :80 belongs here too: the "host:80" authority is
	// distinct from the bare-host "host" domain). Each is emitted as a
	// host:<port> vhost domain so the authority of http://host:8080/
	// requests matches the vhost.
	Ports []int
}

// EndpointPins captures per-host endpoint port pinning the consumer derives
// from its endpoint URLs (gateway, session sink, MCP servers, ...) for the
// static-mode bootstrap.
type EndpointPins struct {
	// ConnectHTTPS maps host -> the explicit non-443 HTTPS endpoint ports
	// for that host: static-mode CONNECT routes allow those ports alongside
	// :443 (EGR-10a).
	ConnectHTTPS map[string][]int
	// PlainHTTP maps host -> its plain-HTTP port pin for hosts that appear
	// as external http:// endpoint URLs. Only hosts present here get the
	// absolute-form plain-HTTP allow route; in-cluster/NO_PROXY http
	// endpoints use direct egress, so consumers omit them (the render then
	// emits the per-host plain-HTTP deny route instead).
	PlainHTTP map[string]PlainHTTPPortPin
}

// StaticOptions parameterizes RenderStaticBootstrap: an explicit options
// struct, with no consumer-repo types.
type StaticOptions struct {
	// Domains is the merged allowlist: bare hosts plus "*.suffix" wildcard
	// entries. One virtual_host is rendered per entry, in order, before the
	// catch-all deny-all host.
	Domains []string
	// EndpointPins captures per-host endpoint port pinning (port-suffixed
	// vhost domains, the mandatory-port CONNECT regex, and the
	// absolute-form plain-HTTP allow routes).
	EndpointPins EndpointPins
	// ListenerPort overrides the loopback listener port (default
	// DefaultEgressProxyPort; the explicit HTTP_PROXY/HTTPS_PROXY contract
	// targets it).
	ListenerPort int
	// Gate configures the EGR-01 egress-gate wiring (zero value disables
	// gating).
	Gate GateOptions
}

// RenderStaticBootstrap renders the allowlist-enforced static-mode Envoy
// bootstrap for the configured options. It fails closed on invalid gate
// options (host:port, CA required), an out-of-range ListenerPort, and any
// malformed allowlist host or endpoint-pin key (validateAllowlistHost).
func RenderStaticBootstrap(opts StaticOptions) (string, error) {
	listenerPort := opts.ListenerPort
	if listenerPort == 0 {
		listenerPort = DefaultEgressProxyPort
	}
	if listenerPort < 1 || listenerPort > 65535 {
		return "", fmt.Errorf("static envoy bootstrap: listener port %d out of range", listenerPort)
	}
	if opts.Gate.Enabled() {
		if _, _, err := opts.Gate.ParseTarget(); err != nil {
			return "", err
		}
	}
	for _, host := range opts.Domains {
		if err := validateAllowlistHost(host); err != nil {
			return "", fmt.Errorf("static envoy bootstrap: invalid Domains entry: %w", err)
		}
	}
	for _, host := range sortedPinKeys(opts.EndpointPins.ConnectHTTPS) {
		if err := validateAllowlistHost(host); err != nil {
			return "", fmt.Errorf("static envoy bootstrap: invalid EndpointPins.ConnectHTTPS key: %w", err)
		}
	}
	for _, host := range sortedPinKeys(opts.EndpointPins.PlainHTTP) {
		if err := validateAllowlistHost(host); err != nil {
			return "", fmt.Errorf("static envoy bootstrap: invalid EndpointPins.PlainHTTP key: %w", err)
		}
	}
	return renderStaticBootstrap(opts, listenerPort), nil
}

// staticHostLabelPattern matches one DNS label: alphanumeric at both ends,
// hyphens only inside the label.
var staticHostLabelPattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$`)

// validateAllowlistHost validates one allowlist host entry (with optional
// "*." wildcard prefix) before rendering. Hosts are interpolated unquoted
// into route names (allow-<host>, allow-<host>-connect, ...) and YAML
// comments, so an entry containing a newline, quote, port, path component,
// or other YAML/regex-relevant character would corrupt the rendered
// bootstrap and surface only as an envoy parse error in the generated
// ConfigMap. Validating here fails closed at render time instead: the
// optional "*." prefix must be followed by a hostname whose labels each
// match [A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?, with total length <= 253.
func validateAllowlistHost(host string) error {
	if len(host) == 0 {
		return fmt.Errorf("host must not be empty")
	}
	if len(host) > 253 {
		return fmt.Errorf("host %q exceeds 253 characters", host)
	}
	rest, isWildcard := strings.CutPrefix(host, "*.")
	if isWildcard && rest == "" {
		return fmt.Errorf("wildcard host %q has no domain after %q", host, "*.")
	}
	for _, label := range strings.Split(rest, ".") {
		if !staticHostLabelPattern.MatchString(label) {
			return fmt.Errorf("host %q has invalid label %q (labels must match [A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)", host, label)
		}
	}
	return nil
}

// sortedPinKeys returns the sorted keys of a pin map (any value type), so
// pin-key validation reports the same offending entry on every run.
func sortedPinKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func renderStaticBootstrap(opts StaticOptions, listenerPort int) string {
	domains := opts.Domains
	gated := opts.Gate.Enabled()

	var b strings.Builder
	if gated {
		// Envoy's GenericSecretSdsApi (used by credential_injector's
		// filesystem SDS) requires node.id and node.cluster in the
		// bootstrap.
		b.WriteString("node:\n  id: agentrunner-envoy\n  cluster: agentrunner-egress\n")
	}
	b.WriteString(`# Static Envoy egress bootstrap, generated per deployment by agentrunner
# (static egress mode; EGR-00). Unlike the vendored dynamic-mode bootstrap
# (pkg/render/testdata/envoy-bootstrap.yaml, which delegates every host
# decision to the decision-point ext_proc sidecar), this bootstrap
# enforces the merged allowlist in its own route_config: one virtual_host
# per allowlisted/endpoint host, plus a catch-all "*" virtual host returning
# the 403 EGRESS_HOST_NOT_ALLOWED direct_response for everything else. No
# ext_proc filter and no decision-point cluster: static mode needs no
# external proctor, no EgressGrant CRD, and no Kubernetes API access.
#
# EGR-11: the envoy.bootstrap.internal_listener bootstrap extension is
# enabled so allowed CONNECT tunnels can be chained into the tls-inspect
# internal listener, which inspects the tunnel's TLS ClientHello SNI (see
# the tls-inspect listener below).
bootstrap_extensions:
  - name: envoy.bootstrap.internal_listener
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.bootstrap.internal_listener.v3.InternalListener
static_resources:
  clusters:
    # Upstream cluster for both plain-HTTP and CONNECT traffic. Its
    # dns_cache_config.name MUST equal the name in the
    # envoy.filters.http.dynamic_forward_proxy filter config below:
    # ` + "`envoy --mode validate`" + ` does not catch a cache-name mismatch —
    # the filter and the cluster would silently use two different caches.
    - name: dynamic_forward_proxy_cluster
      # CLUSTER_PROVIDED: the dynamic_forward_proxy cluster type supplies
      # its own load-balancer context.
      lb_policy: CLUSTER_PROVIDED
      cluster_type:
        name: envoy.clusters.dynamic_forward_proxy
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.clusters.dynamic_forward_proxy.v3.ClusterConfig
          dns_cache_config:
            name: egress-dns-cache
            dns_lookup_family: V4_ONLY
    # EGR-11: cluster that carries every allowed CONNECT tunnel into the
    # tls-inspect internal listener below. The endpoint is an internal
    # address (server_listener_name), so the tunnel bytes never leave the
    # Envoy process — no loopback port, no NetworkPolicy rule.
    - name: tls-inspect
      type: STATIC
      load_assignment:
        cluster_name: tls-inspect
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    envoy_internal_address:
                      server_listener_name: tls-inspect
`)
	if gated {
		clustersYAML, err := opts.Gate.buildClustersYAML()
		if err != nil {
			// RenderStaticBootstrap validated the gate options already.
			panic("egresswire: unreachable gate validation failure: " + err.Error())
		}
		b.WriteString(clustersYAML)
	}
	b.WriteString(`  listeners:
    - name: egress
      address:
        socket_address: { address: 127.0.0.1, port_value: ` + strconv.Itoa(listenerPort) + ` }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: egress
                # Structured JSON access logs on Envoy stdout (EGR-00 item 3):
                # one JSON line per proxied request (method, :authority, status,
                # flags, byte counts, duration, upstream host). Stdout is the
                # deliberate sink: zero extra clusters, zero container ports,
                # zero NetworkPolicy rules, and no writable filesystem (the
                # envoy sidecar keeps readOnlyRootFilesystem: true); GKE
                # Autopilot ships container stdout to Cloud Logging. The same
                # entry is injected into the vendored dynamic-mode bootstrap at
                # render time (see injectEnvoyAccessLog in render.go); the
                # dynamic-mode copy additionally carries an "egress" field with
                # the decision-point's caller-identity dynamic metadata — the
                # decision-point never runs in static mode, so this bootstrap
                # omits it.
                access_log:
                  - name: envoy.access_loggers.stdout
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog
                      log_format:
                        json_format:
                          method: '%REQ(:METHOD)%'
                          authority: '%REQ(:AUTHORITY)%'
                          response_code: '%RESPONSE_CODE%'
                          response_flags: '%RESPONSE_FLAGS%'
                          bytes_received: '%BYTES_RECEIVED%'
                          bytes_sent: '%BYTES_SENT%'
                          duration: '%DURATION%'
                          upstream_host: '%UPSTREAM_HOST%'
                # Enable CONNECT so HTTPS clients can tunnel through the
                # explicit proxy (CONNECT <host>:443).
                upgrade_configs:
                  - upgrade_type: "CONNECT"
                # DELIBERATELY ABSENT: strip_matching_host_port / strip_any_host_port.
                # A CONNECT target carries an explicit port (CONNECT
                # api.github.com:443), and Envoy removes the host/authority
                # port "before any processing of request by HTTP filters or
                # routing" when either strip option is set — which would make
                # the per-host :authority port regex below unreachable and
                # silently allow CONNECT to allowlisted hosts on ANY port
                # (EGR-10a). Leaving the port in :authority is what lets the
                # routes scope tunnels to :443 plus the explicitly pinned
                # external HTTPS endpoint ports; every virtual_host therefore
                # lists host and host:<allowed port> domains. Envoy still
                # dials the original CONNECT target host and port upstream.
                http_filters:
                  - name: envoy.filters.http.dynamic_forward_proxy
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.dynamic_forward_proxy.v3.FilterConfig
                      # INVARIANT: this dns_cache_config must match
                      # dynamic_forward_proxy_cluster's dns_cache_config
                      # above (same-name caches are shared and must agree,
                      # including dns_lookup_family: V4_ONLY).
                      dns_cache_config:
                        name: egress-dns-cache
                        dns_lookup_family: V4_ONLY
                  - name: envoy.filters.http.router
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
                route_config:
                  name: egress
                  virtual_hosts:
`)

	for _, host := range domains {
		extra := sortedDedup(opts.EndpointPins.ConnectHTTPS[host])
		regex := connectAuthorityRegex(host, extra)
		fmt.Fprintf(&b, "                    # %s: allowlisted host.\n", host)
		fmt.Fprintf(&b, "                    - name: allow-%s\n", host)
		// The bare host domain serves absolute-form plain-HTTP requests; the
		// host:<port> domains are what CONNECT authorities match, since the
		// bootstrap keeps the CONNECT target port in :authority. Explicit
		// http:// endpoint ports get their own host:<port> domains too, so an
		// http://host:8080/ authority matches this vhost instead of falling
		// through to the deny-all 403.
		var plainPorts []int
		if pin, ok := opts.EndpointPins.PlainHTTP[host]; ok {
			plainPorts = sortedDedup(pin.Ports)
		}
		fmt.Fprintf(&b, "                      domains: %s\n", yamlDomainList(vhostDomains(host, extra, plainPorts)))
		fmt.Fprintf(&b, "                      routes:\n")
		if len(extra) > 0 {
			// EGR-11 data-path caveat, surfaced at deploy time: the CONNECT
			// route grants the pinned non-443 HTTPS ports (EGR-10a), but the
			// tls-inspect chain's sni_dynamic_forward_proxy forwards EVERY
			// accepted tunnel to port 443 of the SNI host, so the pinned
			// ports are ignored on the data path. Emit a WARNING comment
			// (visible in the generated envoy-bootstrap ConfigMap) so the
			// failure mode is visible at deploy time, not at agent runtime.
			b.WriteString(indentBlock(connectPortRemapNoteYAML(host, extra), 24))
		}
		// EGR-10a: CONNECT tunnels are scoped to :443 plus any explicit
		// external HTTPS endpoint port for this host. The regex requires an
		// explicit allowed port (no port-less alternative), so a CONNECT to
		// an allowlisted host on any other port — and any port-less CONNECT —
		// misses this route and falls through to the deny route below, which
		// rejects it with the ratified 403 convention instead of reaching the
		// proxy.
		fmt.Fprintf(&b, "                        - name: allow-%s-connect\n", host)
		fmt.Fprintf(&b, "                          match:\n")
		fmt.Fprintf(&b, "                            connect_matcher: {}\n")
		fmt.Fprintf(&b, "                            headers:\n")
		fmt.Fprintf(&b, "                              - name: \":authority\"\n")
		fmt.Fprintf(&b, "                                string_match:\n")
		fmt.Fprintf(&b, "                                  safe_regex:\n")
		fmt.Fprintf(&b, "                                    regex: %s\n", yamlSingleQuoted(regex))
		fmt.Fprintf(&b, "                          route:\n")
		// EGR-11: the tunnel is chained into the tls-inspect internal
		// listener (envoy_internal_address cluster) instead of straight to
		// dynamic_forward_proxy_cluster, so the tunnel's TLS ClientHello SNI
		// is checked against the merged allowlist before any upstream dial.
		fmt.Fprintf(&b, "                            cluster: %s\n", StaticTLSInspectListenerName)
		fmt.Fprintf(&b, "                            upgrade_configs:\n")
		fmt.Fprintf(&b, "                              - upgrade_type: \"CONNECT\"\n")
		fmt.Fprintf(&b, "                                connect_config: {}\n")
		// Catch-all CONNECT denial for this host (non-allowed target ports
		// and any CONNECT the scoped route above does not match).
		b.WriteString(indentBlock(denyRouteYAML(
			"allow-"+host+"-connect-deny", "{ connect_matcher: {} }"), 24))
		// Plain HTTP: absolute-form request targets are resolved via the same
		// dynamic forward proxy — but only for hosts in EndpointPins.PlainHTTP
		// (external http:// endpoint hosts; internal/NO_PROXY hosts go direct
		// and get the deny route instead). The allow route includes the
		// mandatory RouteMatch path_specifier (prefix: "/") and is
		// :authority-scoped to the host's declared http:// port(s) only, so an
		// absolute-form request to an undeclared port (including :80 when only
		// :8080 was configured, or CONNECT-only :443) fails the regex instead
		// of being proxied in cleartext. A per-host 403 plain-HTTP deny route
		// always follows.
		if pin, hasHTTP := opts.EndpointPins.PlainHTTP[host]; hasHTTP {
			fmt.Fprintf(&b, "                        - name: allow-%s-plain-http\n", host)
			fmt.Fprintf(&b, "                          match:\n")
			fmt.Fprintf(&b, "                            prefix: \"/\"\n")
			fmt.Fprintf(&b, "                            headers:\n")
			fmt.Fprintf(&b, "                              - name: \":authority\"\n")
			fmt.Fprintf(&b, "                                string_match:\n")
			fmt.Fprintf(&b, "                                  safe_regex:\n")
			fmt.Fprintf(&b, "                                    regex: %s\n", yamlSingleQuoted(plainAuthorityRegex(host, pin.Implicit80, sortedDedup(pin.Ports))))
			fmt.Fprintf(&b, "                          route:\n")
			fmt.Fprintf(&b, "                            cluster: %s\n", ClusterDynamicForwardProxy)
		}
		b.WriteString(indentBlock(denyRouteYAML(
			"allow-"+host+"-plain-http-deny", "{ prefix: \"/\" }"), 24))
	}

	// Final catch-all: every host that matched no allowlisted virtual_host
	// lands here and gets the ratified 403 direct_response. The CONNECT and
	// plain-HTTP routes both deny so CONNECT targets (which carry no path)
	// and absolute-form requests are both covered.
	b.WriteString("                    - name: deny-all\n")
	b.WriteString("                      domains: [\"*\"]\n")
	b.WriteString("                      routes:\n")
	b.WriteString(indentBlock(denyRouteYAML("deny-all-connect", "{ connect_matcher: {} }"), 24))
	b.WriteString(indentBlock(denyRouteYAML("deny-all-plain-http", "{ prefix: \"/\" }"), 24))

	// EGR-11: the tls-inspect internal listener that terminates every
	// allowed CONNECT tunnel and enforces the tunnel's TLS SNI. When
	// egress-gate tunneling (EGR-01) is enabled, matching tunnels hop to
	// egress_gate_hop (credential_injector -> egress_gate) instead of
	// sni_dynamic_forward_proxy.
	b.WriteString(buildStaticTLSInspectListenerYAML(domains, gated))
	if gated {
		b.WriteString(buildHopListenerYAML())
	}

	return b.String()
}

// authorityHostPart renders the host part of a :authority safe_regex: the
// host itself, with "*.example.com" allowlist entries expanding to one or
// more subdomain labels (never matching the bare apex "example.com"). (?i)
// in the caller matches Envoy's case-insensitive virtual-host domain
// matching so mixed-case authorities behave like lowercase ones.
func authorityHostPart(host string) string {
	if rest, ok := strings.CutPrefix(host, "*."); ok {
		return `(?:[A-Za-z0-9-]+\.)+` + regexp.QuoteMeta(rest)
	}
	return regexp.QuoteMeta(host)
}

// connectAuthorityRegex builds the :authority constraint for an allowlisted
// host's CONNECT route: the host itself followed by a MANDATORY allowed
// port — :443 plus any explicitly pinned HTTPS endpoint port. The port is
// required, not optional: because the bootstrap does not strip the
// host/authority port (see the file header), a CONNECT to an allowlisted
// host on a disallowed port (CONNECT api.github.com:22) or with no port at
// all fails this regex and falls through to the per-host 403 deny route
// (EGR-10a).
func connectAuthorityRegex(host string, extraPorts []int) string {
	hostPart := authorityHostPart(host)
	ports := connectPorts(extraPorts)
	parts := make([]string, 0, len(ports))
	for _, p := range ports {
		parts = append(parts, ":"+strconv.Itoa(p))
	}
	portPart := strings.Join(parts, "|")
	if len(parts) > 1 {
		// More than one allowed port: group the alternation so the host
		// regex is anchored ("^host(:443|:8443)$", never "^host:443|:8443$").
		portPart = "(" + portPart + ")"
	}
	return "(?i)^" + hostPart + portPart + "$"
}

// plainAuthorityRegex builds the :authority constraint for a host's
// plain-HTTP allow route:
//   - when port 80 is declared (either via an implicit-port http://host/...
//     URL or an explicit http://host:80/... URL), both bare "host" and
//     "host:80" authorities are allowed alongside any other explicitly
//     pinned http:// endpoint ports;
//   - when ONLY explicit non-80 http:// endpoint ports are declared (e.g.
//     http://host:8080/ingest), an explicit declared port is REQUIRED so
//     port 80 is not opened silently;
//   - when no usable port is declared at all (and no implicit :80), an
//     unsatisfiable pattern is rendered so NO authority ever matches and
//     the per-host 403 plain-HTTP deny route handles the request — port 80
//     is never silently opened.
//
// An absolute-form request to any undeclared port — e.g. the host's
// CONNECT-only :443 (http://host:443/) — fails this regex and falls through
// to the per-host 403 plain-HTTP deny route (EGR-10a).
func plainAuthorityRegex(host string, allowImplicit80 bool, httpPorts []int) string {
	hostPart := authorityHostPart(host)
	var all []int
	if allowImplicit80 {
		all = append(all, 80)
	}
	all = append(all, httpPorts...)
	sort.Ints(all)
	seen := map[int]struct{}{}
	parts := make([]string, 0, len(all))
	has80 := false
	for _, p := range all {
		if p <= 0 {
			continue
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		if p == 80 {
			has80 = true
		}
		parts = append(parts, ":"+strconv.Itoa(p))
	}
	if len(parts) == 0 {
		// No declared ports and no implicit :80: fail closed with an
		// unsatisfiable pattern — no HTTP authority (which is never empty)
		// matches, so the per-host 403 plain-HTTP deny route handles the
		// request instead of silently opening the bare host / :80.
		return "(?i)^$"
	}
	if has80 {
		// Both bare-host ("host") and explicit ":80" (plus any extra pinned
		// http ports) are valid authorities when port 80 is allowed.
		return "(?i)^" + hostPart + "(?:" + strings.Join(parts, "|") + ")?$"
	}
	if len(parts) == 1 {
		return "(?i)^" + hostPart + parts[0] + "$"
	}
	return "(?i)^" + hostPart + "(?:" + strings.Join(parts, "|") + ")$"
}

// connectPorts returns the CONNECT ports allowed for a host: :443 plus any
// explicitly pinned HTTPS endpoint ports, deduped and sorted.
func connectPorts(extraPorts []int) []int {
	seen := map[int]struct{}{}
	out := make([]int, 0, len(extraPorts)+1)
	for _, p := range append([]int{443}, extraPorts...) {
		if p <= 0 {
			continue
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

// connectDomains renders the virtual_host domains list for an allowlisted
// host: the bare host (absolute-form plain-HTTP requests) plus one
// port-suffixed domain per allowed CONNECT port. Suffix wildcard hosts work
// the same way ("*.example.com:443" matches any subdomain's :443
// authority).
func connectDomains(host string, extraPorts []int) []string {
	out := []string{host}
	for _, p := range connectPorts(extraPorts) {
		out = append(out, host+":"+strconv.Itoa(p))
	}
	return out
}

// vhostDomains renders the domains list for an allowlisted host's
// virtual_host: the bare host plus one port-suffixed domain per allowed
// CONNECT port (connectDomains), plus one port-suffixed domain per explicit
// http:// endpoint port (absolute-form authorities carry the explicit port,
// e.g. "host:8080"), deduped in that order.
func vhostDomains(host string, connectExtra []int, httpExtra []int) []string {
	out := connectDomains(host, connectExtra)
	seen := make(map[string]struct{}, len(out)+len(httpExtra))
	for _, d := range out {
		seen[d] = struct{}{}
	}
	for _, p := range sortedDedup(httpExtra) {
		d := host + ":" + strconv.Itoa(p)
		if _, dup := seen[d]; dup {
			continue
		}
		seen[d] = struct{}{}
		out = append(out, d)
	}
	return out
}

// yamlDomainList renders domains as a YAML flow sequence of single-quoted
// scalars.
func yamlDomainList(domains []string) string {
	quoted := make([]string, 0, len(domains))
	for _, d := range domains {
		quoted = append(quoted, yamlSingleQuoted(d))
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

// yamlSingleQuoted renders s as a YAML single-quoted scalar (safe for the
// regex text, which contains backslashes that a double-quoted scalar would
// misinterpret as YAML escapes).
func yamlSingleQuoted(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// buildStaticTLSInspectListenerYAML renders the EGR-11 tls-inspect internal
// listener for the merged allowlist (domains): a tls_inspector-listener-
// filtered chain that only matches TLS tunnels whose ClientHello SNI is on
// the allowlist (server_names; "*.example.com" wildcards match any
// subdomain), forwarding them via sni_dynamic_forward_proxy (port_value:
// 443) + tcp_proxy on the shared dynamic_forward_proxy_cluster. Chains that
// match nothing — SNI mismatch, missing SNI, or raw non-TLS tunnel bytes —
// are closed by Envoy without opening any upstream connection
// (fail-closed; an established CONNECT tunnel carries raw bytes, so an HTTP
// 403 body cannot ride it back — the ratified 403 EGRESS_HOST_NOT_ALLOWED
// direct_response stays at the outer HttpConnectionManager, unchanged).
func buildStaticTLSInspectListenerYAML(domains []string, egressGate bool) string {
	if egressGate {
		return fmt.Sprintf(`    # EGR-11 + EGR-01 (1B-Gate): in-process internal listener that terminates
    # every allowed CONNECT tunnel (cluster tls-inspect above) and enforces
    # the tunnel's TLS ClientHello SNI against the merged allowlist before
    # tunneling the verified SNI (%s:443) into egress_gate_hop (where
    # credential_injector attaches Proxy-Authorization: Bearer <jwt> and
    # forwards the HTTP/2 CONNECT to egress-gate). Chains that match nothing
    # (SNI mismatch, missing SNI, or raw non-TLS bytes) are closed fail-closed
    # before reaching egress-gate.
    - name: %s
      internal_listener: {}
      listener_filters:
        - name: envoy.filters.listener.tls_inspector
          typed_config:
            "@type": type.googleapis.com/envoy.extensions.filters.listener.tls_inspector.v3.TlsInspector
      filter_chains:
        - filter_chain_match:
            transport_protocol: "tls"
            server_names: %s
          filters:
            - name: envoy.filters.network.tcp_proxy
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy
                stat_prefix: egress-gate-hop
                cluster: %s
                tunneling_config:
                  hostname: "%%REQUESTED_SERVER_NAME%%:443"
`, "%REQUESTED_SERVER_NAME%", StaticTLSInspectListenerName, yamlDomainList(domains), EgressGateHopClusterName)
	}
	return fmt.Sprintf(`    # EGR-11: in-process internal listener that terminates every allowed
    # CONNECT tunnel (cluster tls-inspect above) and inspects the tunnel's
    # TLS ClientHello SNI, so the CONNECT :authority allowlist check (EGR-10a)
    # and the tunnel's TLS identity are both inside the merged allowlist.
    # The tls_inspector listener filter detects TLS and extracts SNI;
    # filter_chain_match then requires transport_protocol "tls" (set by the
    # inspector; raw non-TLS tunnel bytes such as SSH/C2 match nothing) AND
    # an SNI on the merged allowlist (server_names; "*.example.com" matches
    # any subdomain). A tunnel whose SNI mismatches, carries no SNI, or is
    # not TLS matches no filter chain: Envoy closes it before any upstream
    # connection is opened (fail-closed domain-fronting / non-TLS block; an
    # already-established CONNECT tunnel is raw bytes and cannot carry an
    # HTTP 403 body, so the ratified EGRESS_HOST_NOT_ALLOWED direct_response
    # stays at the outer HttpConnectionManager). Matching tunnels are
    # forwarded on port 443 of the SNI host through the same
    # dynamic_forward_proxy_cluster + egress-dns-cache as plain-HTTP egress.
    # Trade-offs (docs/SECURITY.md Pitfall #4): IP-literal HTTPS through the
    # proxy is rejected (RFC 6066 — IP-literal ClientHellos carry no SNI);
    # domain-based HTTPS/HTTP2/gRPC/wss:// need no TLS MITM certificates.
    - name: %s
      internal_listener: {}
      listener_filters:
        - name: envoy.filters.listener.tls_inspector
          typed_config:
            "@type": type.googleapis.com/envoy.extensions.filters.listener.tls_inspector.v3.TlsInspector
      filter_chains:
        - filter_chain_match:
            transport_protocol: "tls"
            server_names: %s
          filters:
            - name: envoy.filters.network.sni_dynamic_forward_proxy
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.sni_dynamic_forward_proxy.v3.FilterConfig
                # INVARIANT: this dns_cache_config must match
                # dynamic_forward_proxy_cluster's dns_cache_config (same-name
                # caches are shared and must agree, including
                # dns_lookup_family: V4_ONLY).
                port_value: 443
                dns_cache_config:
                  name: egress-dns-cache
                  dns_lookup_family: V4_ONLY
            - name: envoy.filters.network.tcp_proxy
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy
                stat_prefix: egress-sni-tunnel
                cluster: dynamic_forward_proxy_cluster
`, StaticTLSInspectListenerName, yamlDomainList(domains))
}

// connectPortRemapNoteYAML renders the render-time WARNING note emitted
// above a host's CONNECT route when that host's endpoint URLs pin explicit
// non-443 HTTPS ports (EGR-10a pinning). The CONNECT route grants those
// ports, but the EGR-11 tls-inspect chain's sni_dynamic_forward_proxy
// (fixed port_value: 443) forwards every accepted tunnel to port 443 of the
// SNI host, so the data path ignores the pinned port: an accepted CONNECT
// host:<p> tunnels to whatever TLS service listens on :443 for that
// hostname (SNI/cert validation still passes for the same hostname), or
// fails if none does. Until sni_dynamic_forward_proxy can express a dynamic
// port, the note keeps that mismatch visible at deploy time instead of
// letting it surface only at agent runtime.
func connectPortRemapNoteYAML(host string, ports []int) string {
	parts := make([]string, 0, len(ports))
	for _, p := range ports {
		parts = append(parts, host+":"+strconv.Itoa(p))
	}
	return fmt.Sprintf(`# WARNING (EGR-11): endpoint URLs pin non-443 HTTPS port(s) for this host
# (%s). The CONNECT route below grants those ports (EGR-10a), but the
# tls-inspect chain's sni_dynamic_forward_proxy forwards EVERY accepted
# tunnel to port 443 of the SNI host: the pinned ports are ignored on the
# data path. A CONNECT to a pinned port therefore tunnels to whatever TLS
# service listens on :443 for this hostname (SNI/cert validation still
# passes for the same hostname), or fails if none does. Drop the pin, or
# revisit this route once sni_dynamic_forward_proxy can express a dynamic
# port.`, strings.Join(parts, ", "))
}

// sortedDedup returns the deduped, ascending slice of set (nil-safe).
func sortedDedup(set []int) []int {
	seen := make(map[int]struct{}, len(set))
	out := make([]int, 0, len(set))
	for _, p := range set {
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}
