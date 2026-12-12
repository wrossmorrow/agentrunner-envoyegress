# ARCHITECTURE — topology and roles

Decisions from the session-A planning discussion (maintainer, 2026-12-08).
This document is the settled layout for `agentrunner-envoyegress`; where
`NOTES.md` still carries older handoff wording, this document wins.

## Two roles, one module, two artifacts

The system has two roles. One Go module, two commands, two images:

### `cmd/proctor` — central (source of truth)

- Owns **EgressGrant CR writes**: the admin write path validates invariants
  and writes CRs only. The Kubernetes API is the single source of truth for
  grants; there is no private proctor-side grant store.
- **Escalation intake**: receives "can't decide" calls from decision points,
  records them, and answers them. Initial answer policy: **deny** (record the
  escalation; notification/UI/Slack polish comes later, in isolation).
- Periodic "can't decide" bookkeeping (e.g. expiring stale escalations).

### `cmd/decision-point` — distributed (per runner instance)

- The Envoy **ext_proc server**, deployed alongside Envoy in each runner pod
  (sidecar), built on `wrossmorrow/envoy-extproc-sdk-go`.
- Makes **local decisions** against a cached allowlist: static config +
  EgressGrant CRs watched directly. No per-request dependency on the proctor
  for normal allows or denials.
- **Escalates to the proctor when it can't decide** (see below).

Naming: "proctor" always means the central component; the ext_proc binary is
the "decision-point". The repo name `agentrunner-envoyegress` names the
system, not a binary.

> Migration note: the rename landed — the ext_proc server now lives in
> `cmd/decision-point` (flags and behavior unchanged, plus a `--health-addr`
> `/healthz` listener), and `cmd/proctor` is the central component: it now
> hosts the escalation-intake gRPC server (`Resolve`, always deny + commits a
> pending `EgressGrant` CR) and the `proctor approve` admin path (issue #16),
> alongside the grant-writer role described above. The `deploy/` manifests were
> settled (issue #12) and updated for the intake server (issue #16): the proctor
> Deployment/Service expose the escalation gRPC surface on 8443 (no ext_proc
> port, no sidecar-audience flag), `deploy/decision-point.yaml` is the reference
> sidecar shape, RBAC splits the decision-point (read-only) from the grant
> writer (proctor), and the Envoy bootstrap targets the local decision-point
> sidecar over its pod-private Unix domain socket (EGR-07b, issue #78: the
> bootstrap cluster is a `pipe:` endpoint at
> `/var/run/decision-point/extproc.sock` on a pod-private emptyDir — no TCP
> ext_proc listener) — one contract: escalation port **8443**, ext_proc on the
> pod-private UDS, no
> `--audience` flag, `/healthz` served by both binaries on their dedicated
> `--health-addr :8080` listener (the proctor's earlier `:8443` probe/metrics
> copies were an issue #86 migration bridge, removed in issue #93 — see
> [Health probes](#health-probes-http-for-kubelet-grpc-health-for-clients)).

## Config delivery

- **Decision points watch EgressGrant CRs directly** (k8s API is already the
  source of truth; no proctor push path needed for grant distribution).
  - RBAC (documented in `deploy/rbac.yaml`): the decision point watches
    `egressgrants.egress.agentrunner.dev` in its own namespace only (the
    grant scope key comes from the pod's own downward-API identity), so a
    namespaced Role/RoleBinding with `get/list/watch` per runner namespace
    suffices; do not bind the decision point to the proctor ClusterRole —
    it carries full grant CRUD plus status writes, far beyond the read
    access the enforcement sidecar needs.
  - Identity: the decision point *is* the pod's sidecar, so the
    {namespace, ServiceAccount} grant-scope key comes from the pod's own
    ServiceAccount (downward API or config) — no TokenReview on the hot
    path. TokenReview stays optional, only for a future threat model that
    needs per-request identity proof.
- **Proctor owns writes** (admin path). Proctor RBAC to document: full
  CRUD + status write on EgressGrant, plus whatever recording escalations
  requires. Escalation intake uses the same commit flow as grants: the
  intake server commits an `EgressGrant` CR in a pending state as the
  durable record (no second CRD, no private record store), then emits log +
  metric as the separately recorded notification (maintainer decision,
  supersedes earlier "log + metric only" wording; issue #16).
  - **Pending-state convention (chosen):** pending lives on the existing
    `EgressGrant` as an **empty/absent `spec.approvedBy`** — not a `status`
    observation. A grant with no `approvedBy` is a pending escalation /
    unapproved draft and is *never* enforced: the decision point's grant
    conversion refuses it (fail closed), so it can never produce an allow.
    Approval sets `spec.approvedBy` (plus TTL/provenance), flipping the CR to
    an enforceable grant. This keeps a single CRD and one source of truth
    (`spec`), and the pending→approved transition is a plain `spec` update.
- **Envoy bootstrap is an explicit forward proxy** (issue #40; supersedes the
  earlier baked-static-SNI-fallback shape):
  - Runner pods set `HTTP_PROXY=http://127.0.0.1:10000` and
    `HTTPS_PROXY=http://127.0.0.1:10000` (the loopback Envoy listener) — a
    drop-in Squid-sidecar replacement with zero `iptables` init containers
    and zero `NET_ADMIN` capability.
  - HTTPS clients tunnel with `CONNECT <host>:443`; the ext_proc filter runs
    on the CONNECT request headers (`:authority`), so the static allowlist,
    dynamic EgressGrant CRs, escalation holds, and structured 403 bodies all
    apply to HTTP **and** HTTPS without terminating TLS (no MITM certs).
  - The CONNECT route never dials the upstream directly (issue #76): the
    claimed `CONNECT :authority` is only the first hop. The tunnel is routed
    into a `tls_inspect` internal listener (tls_inspector, single
    `transport_protocol: "tls"` chain) whose tcp_proxy re-presents the
    sniffed TLS SNI as a fresh CONNECT `:authority` into a `sni_ext_proc`
    internal listener, where the *same* ext_proc → dynamic_forward_proxy →
    router chain re-runs the full policy against the **real** SNI before any
    upstream dial. This defeats domain fronting (a `CONNECT` to an allowed
    host cannot smuggle a TLS session with a different SNI) and non-TLS
    smuggling (a tunnel that isn't TLS matches no filter chain and is
    closed); a missing SNI expands to "-" and is denied fail-closed
    (EGRESS_HOST_INVALID).
    CONNECT target port scoping is subsumed by this re-check — the tunnel
    destination is rewritten to `<SNI>:443`.
  - Upstreams go through `dynamic_forward_proxy`: Envoy resolves the checked
    `:authority` via DNS itself and dials the resolved address, so a
    client-dialed destination IP is never trusted (`Host`-spoofing eliminated
    on the HTTP path). The pod `NetworkPolicy` (blocking RFC1918 +
    `169.254.169.254/32`) remains the outer L3/L4 guardrail against DNS
    rebinding.
  - The bootstrap carries **no host policy**: there is no baked static SNI
    fallback list and no `server_names`/SNI passthrough chain to keep in sync
    with `--allow`. The decision-point is the only host-policy evaluator.

## Escalation protocol ("can't decide")

Trigger: the decision point has no static match, no covering (in-scope,
unexpired) grant, and no explicit user directive for a host.

Flow:

1. Decision point **holds the request ~30s** (configurable) instead of
   answering immediately.
2. Meanwhile it asks the proctor over gRPC ("what should I do about
   {host, namespace, serviceAccount}?"). HTTP would also be acceptable; gRPC
   is the lean because both sides are Go and it matches the ext_proc
   transport idiom.
3. Proctor's initial answer: **deny**. The escalation is recorded
   commit-then-record: a pending `EgressGrant` CR is committed first (the
   durable record, expiry-bounded TTL), then a structured log line + counter
   metric are recorded as the separate notification (see
   [Config delivery](#config-delivery)). A CR-write failure still answers
   **deny** (fail closed on enforcement) and logs the failure but emits no
   notification (fail open on recording). Duplicate/rapid-fire escalations for
   the same {host, namespace, serviceAccount} upsert one CR (deterministic
   name) so they cannot fan out unbounded CRs; lapsed pending CRs are reaped.
   User-facing notification is later, isolated polish.
4. Decision point returns a 403 whose guidance says the escalation was
   recorded and the agent should retry shortly (a `DenyBody()` variant),
   rather than the bare `/egress-request` guidance used for plain denials;
   see [Egress denial convention](#egress-denial-convention-ratified).

Approve-during-hold (issue #57): instead of answering in milliseconds,
intake's `Resolve` waits out the approval window (proctor `--approval-wait`,
default 25s — clamped to the caller's remaining hold deadline minus a small
delivery margin, so the wait never structurally outlives the caller's hold
(issue #71)) watching the committed pending
CR for the pending→approved transition. Approved in time ⇒ the answer is
`allowed: true` + the CR reference — a **hint, not a verdict**. The decision
point re-runs its Decider against its informer-backed cache and allows only
when the cache independently contains a valid approved grant for
{host, namespace, serviceAccount} (`EGRESS_ALLOWED_ESCALATION_APPROVED`);
a disagreeing cache falls through to the ordinary deny. Timeout, deletion,
or caller cancellation ⇒ the ordinary deny + recorded reference. Denied
tuples never wait (issue #48 semantics unchanged). The decision point's
cache is the only enforcement authority; the unauthenticated channel never
carries a live allow verdict.

Constraints and consequences:

- The hold is a **blocking wait on denials only**; allows never touch the
  proctor. This latency cost is deliberate — don't "optimize" it away.
- Hold duration must stay **below Envoy's stream timeout** implied by
  `failure_mode_allow: false`, or the hold degrades into a 504 instead of a
  clean 403.
- Retries re-hold: each agent retry of a held request blocks another ~30s.
  The 403 guidance must tell the agent to back off; enforcement of the bound
  is a small **concurrency cap** on in-flight holds per decision point
  (default 8): when every slot is in flight the hold is skipped and the
  ordinary structured 403 answers immediately (the hold is best-effort, so
  skipping it preserves fail-open shipping). Stated precisely: allows
  short-circuit before the hold, so the cap never weakens the allow path —
  under a hostile retry loop it bounds only denial-path throughput and
  proctor load. The proctor side mirrors this with an in-flight cap on
  Resolve commits (default 32) alongside the deterministic-name dedup. The
  documented escalation-denial body is defined in
  [Egress denial convention](#egress-denial-convention-ratified) below.
- **Known limitation (issue #35):** the hold should abort when the client
  disconnects, but the ext_proc SDK (v0.4.0) cannot surface stream
  cancellation to a `RequestProcessor` — so today a cancelled stream's hold
  runs to its deadline before the slot frees. The concurrency cap is the
  interim mitigation; the escalation machinery already honors ctx
  cancellation end-to-end, so wiring a per-request context later needs no
  further design.
- **Transport auth: resolved (issue #93, closing #33).** The
  decision-point→proctor Resolve channel was plaintext gRPC while
  `Allowed=true` answers were only advisory hints — the decision point
  allowed only on its own cache evidence, so an impersonated proctor was
  harmless. As of issue #93 the channel is mandatorily authenticated:
  `DialProctor` refuses plaintext dials (TLS + projected-SA-token bearer
  via `--proctor-ca`/`--proctor-token`), and the proctor serves :8443 as
  TLS gRPC only with `--auth-mode=required` (TokenReview + audience
  `agentrunner-egress-proctor`). The local re-validation is kept anyway:
  the decision point's own grant cache remains the only enforcement
  authority, so a remote `Allowed=true` is still a hint, never a verdict —
  enforcement never rides on the channel. See
  [`docs/PROCTOR-AUTH.md`](PROCTOR-AUTH.md) for the `cert-manager` TLS +
  `TokenReview`/`SubjectAccessReview` design and the staged rollout that
  landed here.

## Egress denial convention (ratified)

Ratifies the 403 the decision-point sidecar returns when it denies egress.
The client of every 403 is an LLM agent, so the body must be actionable and
greppable, not a bare proxy error. The producer is
`policy.Decision.DenyBody()` (`internal/policy`); this section is the
authoritative statement of the contract the producer emits.

### 403 body shape

Plain-text body, one logical line:

```
<REASON_CODE>: <host>. <guidance>.
```

- `<REASON_CODE>` — stable machine-readable token (snake case), see table.
- `<host>` — the normalized host; the literal `(missing host)` when the
  request carried no host.
- `<guidance>` — human/agent-recourse text, terminated by **exactly one**
  sentence-final period (the code appends it; guidance strings must not
  carry their own trailing period).

Example (plain denial):

```
EGRESS_HOST_NOT_ALLOWED: wrossmorrowart.com. To request temporary access, post an /egress-request comment (see the agentrunner egress documentation for the channel and required fields).
```

Reason codes are a **wire-visible stable contract** — agents grep for the
token. Current set (defined in `internal/policy`, extended by
`internal/proctor`):

| Code | Meaning |
| --- | --- |
| `EGRESS_ALLOWED_STATIC` | Host matched the baked/config static allowlist (allow; not a 403 body). |
| `EGRESS_ALLOWED_GRANT` | An in-scope, unexpired EgressGrant covered the host (allow; not a 403 body). |
| `EGRESS_ALLOWED_ESCALATION` | The request was held and the proctor's escalation Resolve answered allow as an **authoritative verdict** (reserved for #33, Resolve-channel authn; allow; not a 403 body). |
| `EGRESS_ALLOWED_ESCALATION_APPROVED` | The escalation was approved during the hold and the decision point's local cache independently confirmed a valid approved grant before allowing (issue #57, approve-during-hold; allow; not a 403 body). |
| `EGRESS_HOST_NOT_ALLOWED` | Host is valid but not allowlisted and not covered by a grant. |
| `EGRESS_HOST_INVALID` | Host string could not be normalized (empty or unparseable). |
| `EGRESS_REQUEST_INVALID` | Request itself was missing identity data (namespace or service account). |
| `EGRESS_GRANT_REQUIRED` | No static match and no covering grant at all. |
| `EGRESS_GRANT_EXPIRED` | A grant covers the host for this scope, but its expiry has passed. |
| `EGRESS_GRANT_SCOPE_MISMATCH` | A grant covers the host, but its namespace/serviceAccount selectors don't match. |
| `EGRESS_GRANT_MALFORMED` | Only malformed cache entries were present for the host. |
| `EGRESS_GRANT_SOURCE_ERROR` | Grant source failed or is not configured (fail-closed). |

New reason codes are **additive**: existing codes are never redefined or
removed, so a grep for a known token stays stable as codes are added.

### Denial headers

Every 403 also carries a compact header suite under the project-owned
`x-agentrunner-` prefix (defined in `internal/proctorsrv`, pinned by
`TestReasonHeaderWireContract`), so denial state is inspectable via
`curl -v` even when the body is discarded:

| Header | Value | Omit rule |
| --- | --- | --- |
| `x-agentrunner-egress-reason` | the reason code (same token as the body) | never — present on every 403 |
| `x-agentrunner-egress-host` | the normalized denied host | omitted when the host is empty or does not normalize cleanly (on `EGRESS_HOST_INVALID` the body's host is the raw un-normalized input, so it is not published as a header) |
| `x-agentrunner-egress-escalation` | the escalation / denied CR ref (`namespace/name`, `ResolveResponse.escalation_ref`) | omitted unless the escalation was recorded — never on plain (non-escalated) denials, hold-skip paths, or Resolve errors |
| `x-agentrunner-egress-guidance` | the single-line guidance string (`decision.Guidance`) | never — present on every 403 |

Header values are sanitized: CR/LF are stripped (the guidance can be
proctor pass-through over plaintext gRPC — untrusted input). The `DenyBody()`
body is **not** sanitized; it keeps emitting the full text unchanged.

The escalation ref is a structured field on `proctor.Decision`
(`Decision.EscalationRef`); it deliberately stays out of `policy.Decision`
and `DenyBody()` — the ref rides the header only. The ref may also appear
in guidance prose (the escalation template embeds it), but clients must
read the header, never parse prose.

### Escalation variant

When the request was held and escalated (see [Escalation protocol](#escalation-protocol-cant-decide))
and the escalation was recorded and answered with a denial, the body keeps
the same `<REASON_CODE>: <host>. <guidance>.` shape but the guidance says
the request was **held and escalated**, and instructs the agent to
**back off and retry shortly** — not to retry immediately or in a loop.
Each retry re-holds a decision-point stream for ~30s (see Escalation), so a
naive retry loop could pin decision-point capacity. The back-off guidance is
a `DenyBody()` guidance variant, not a new body shape or a new code.

### CONNECT tunnel denials (HTTPS clients)

Under the explicit-proxy topology (issue #40), a denied HTTPS request fails at
the `CONNECT` stage, before TLS starts: Envoy's `ext_proc` `ImmediateResponse`
rejects the tunnel with `403`, and the escalation hold and pending
`EgressGrant` CR commit execute identically to the HTTP path. What is lost is
the client-visible payload, not the decision (one exception, issue #76: a
`CONNECT` whose claimed host is allowed but whose tunneled TLS SNI is *not* is
denied inside the tunnel — the client sees the CONNECT succeed and then the
tunnel close or a TLS failure, not a proxy 403):

- Standard HTTPS clients (`curl`, `git`, Go `net/http`, Python
  `urllib3`/`requests`) **discard the HTTP 403 response body** of a failed
  `CONNECT` and surface only e.g.
  `Received HTTP code 403 from proxy after CONNECT`.
- `x-agentrunner-egress-reason` survives only on some clients.
- Envoy's `ext_proc` `ImmediateResponse` cannot set custom HTTP/1.1 status
  reason phrases, so the reason code cannot ride the status line.

The mitigation for the body loss is the denial header suite (see
[Denial headers](#denial-headers)): `curl -v` on a `CONNECT` denial shows
the reason, host, escalation ref (when recorded), and the exact next action
in the response headers, so the agent does not need the body or extra
endpoints to distinguish "retry with backoff (escalation recorded)" from
"post an `/egress-request`" from "terminal denial".

Consequences for the contract above: the full `DenyBody()` body shape and the
`x-agentrunner-egress-reason` header apply verbatim to plain-HTTP (non-CONNECT)
requests. On `CONNECT` denials an agent should treat the proxy 403 as
"denied, reason not visible from this client"; a client-independent fallback
(a loopback-only read-only endpoint on `decision-point`, e.g.
`GET http://127.0.0.1:8080/denials/recent`, letting agents inspect the exact
reason code and guidance after any 403) is the tracked remedy for clients
that lose the actionable guidance text.

### `/egress-request` comment contract

Agents request temporary access by posting a comment:

```
/egress-request <host> <ttl> <reason>
```

posted as an issue or PR comment on the repo that owns the agent workflow.

- **One host per comment.** Multiple hosts require multiple comments.
- `<ttl>` is a Go duration string (e.g. `30m`, `48h`). The EgressGrant CRD
  (`egress.agentrunner.dev/v1alpha1`) enforces a CEL cap: `ttl` must be a
  positive duration **no greater than 168h (7 days)** — there are no
  "no expiry" grants. Request anything beyond that cap and it will be
  rejected.
- `<reason>` is a human-readable justification, recorded as provenance:
  `spec.reason` (required) and the commenter's identity as
  `spec.requestedBy` (required). Grants must be attributable; the approval
  comment URL, when available, is recorded as `spec.source`.
- **Intake owner: this repo (issue #17).** The comment-watching controller is
  `proctor watch-comments` (`internal/intake`, `internal/intake/github.go`).
  It lives with the CRD, the invariants and the write path: agentrunner core
  never imports these types and never reads EgressGrant, so a controller in
  agentrunner would require exactly the coupling the split prevents. It polls
  (no webhook receiver, no public inbound endpoint) the configured repos, and
  for each request either commits a **pending** `EgressGrant` or replies with
  an actionable rejection (host pattern rules, positive TTL ≤ 168h, reason
  required) and no CR. Pending state is the settled convention from the
  escalation path — an empty `spec.approvedBy`, which `internal/grants` refuses
  to convert, so a comment request can never allow egress on its own; approval
  is a human flipping that field via `proctor approve`. Dedup: an existing open
  (pending or approved) record covering the same {host, namespace, scope} gets
  an "already requested/approved" reply instead of a second CR. Commit-then-
  notify: the CR commits first and the reply comment is a separate, fail-open
  outcome (a failed reply never rolls back or retries into a duplicate CR).

## Failure posture (unchanged, restated for the split)

- Fail-closed enforcement everywhere; audit/escalation shipping is fail-open
  (an escalation call failing must never change the deny decision).
- Proctor/API down ⇒ decision points keep enforcing the cached/baked static
  list; dynamic grants stop resolving (fail closed); escalations queue or are
  dropped per their fail-open shipping rule.
- ext_proc failure (`failure_mode_allow: false` / `AbortOnProcessorFailure`)
  ⇒ Envoy fails the stream closed.

## Health probes: HTTP for kubelet, gRPC health for clients

Health status is served through two deliberately different mechanisms. The
split is design, not accident — do not "unify" them or switch kubelet probes
to `grpc:`.

**The two-mechanism split.**

- **kubelet → plain HTTP `GET /healthz`** (stdlib-only contract,
  `internal/healthz`: `GET /healthz` → 200 "ok", everything else 404s). Both
  binaries serve it on their dedicated `--health-addr` listener (default
  `:8080`) and both manifests probe with `httpGet /healthz`. In UDS mode
  (issue #78) the decision-point binds the ext_proc Unix socket **before**
  `/healthz` goes green, so a green `/healthz` gates envoy's startup ordering
  on an actually-bound ext_proc listener (`deploy/decision-point.yaml`).
- **gRPC clients → standard `grpc.health.v1.Health`**, not kubelet. The
  decision-point registers it on its ext_proc gRPC server
  (`extproc.NewReadyHealthServer`): on shutdown `MarkUnready()` flips it to
  not-serving, waits out the unready-propagation delay, then GOAWAYs — Envoy
  observes the drain before streams end. The proctor registers the stock
  health service on its escalation listener (`:8443`, issue #102) as a
  protocol-level convenience for gRPC clients, and marks it not-serving
  before its bounded drain on SIGTERM. In TLS mode
  (`--tls-cert`/`--tls-key`, issue #87) it stays reachable by TLS-capable
  gRPC clients on the escalation port.

**Why kubelet does not use gRPC probes.**

- The issue #86 rollout bridge originally served `/healthz` + `/metrics` from
  the proctor's `:8443` debug listener so old and new images passed probes in
  either roll order; issue #93 removed that bridge, and probes and scraping
  now ride the dedicated `:8080` health listener exclusively
  (`deploy/proctor-deployment.yaml`). Either way the probes were plain HTTP —
  no rollout ever depended on gRPC probes.
- Kubelet's `grpc:` probe is **insecure-only** (kubelet cannot speak TLS to a
  probe target), so once the proctor adopts `--tls-cert`/`--tls-key` a gRPC
  probe on the escalation port is a dead end *regardless of probe protocol*:
  TLS adoption forces the probes onto the plain-HTTP `:8080` health
  listener.
- Proctor health is a convenience signal, not an enforcement input: its
  fail-closed clients (decision-points) already treat transport errors on
  Resolve as deny, so nothing should key enforcement on the proctor's health
  status.

**Auth interaction (proctor escalation listener).** `--auth-mode`
`optional|required` forces TLS on the escalation listener, and the
server-wide `internal/auth` interceptor covers every RPC — unary *and*
streaming — with **no health-service exemption**: under `required` a tokenless
`Health/Check` or `Health/Watch` is rejected `Unauthenticated`. That is
deliberate — the interceptor's stream coverage exists precisely to close
that hole — and it costs nothing with kubelet, which cannot consume the TLS
gRPC health endpoint anyway.

## What the agentrunner render must emit (contract for session C)

Selected per deployment by `spec.agent.egress.backend: squid | envoy`
(default squid; parallel-run, not migrate). For envoy it emits:

1. **Envoy bootstrap ConfigMap**: the explicit forward-proxy listener/
   filter-chain template — `HTTP_PROXY`/`HTTPS_PROXY` at
   `http://127.0.0.1:10000`, `CONNECT` + `dynamic_forward_proxy`, and the
   ext_proc filter pointing at the decision-point cluster, whose endpoint is
   a **`pipe:` address** (`/var/run/decision-point/extproc.sock`, issue #78)
   — the decision-point serves ext_proc on a pod-private Unix domain socket,
   so no TCP loopback ext_proc listener exists for the same-pod agent to
   reach (residual limitation: loopback scraping of the remaining loopback
   listeners — metrics `:9090`, proxy `:10000` — is mitigated by their
   loopback binds, not eliminated). The CONNECT route
   must hop through the `tls_inspect`/`sni_ext_proc` internal-listener SNI
   re-check (enabled by the `envoy.bootstrap.internal_listener` bootstrap
   extension) rather than dialing the upstream directly (issue #76). There
   is **no baked static SNI fallback list** and no `server_names` expansion
   requirement: the bootstrap carries no host policy (issue #40).
   **Timeout contract (required shape):** the ext_proc filter's
   `grpc_service.timeout` and `message_timeout` must each be **greater than
   the decision-point escalation hold duration + margin** (e.g. 45s for the
   default 30s hold; see `deploy/envoy/proctor-bootstrap.yaml`), else the
   ~30s escalation hold degrades into a 504 instead of a clean 403.
2. **The sidecar pair, in native-sidecar shape**: decision-point and envoy
   must both be `initContainers` with `restartPolicy: Always` (Kubernetes
   native sidecars), with **decision-point first** — but ordering alone does
   not wait for the ext_proc listener: for a sidecar, kubelet waits only on
   the previous sidecar's **startupProbe** (readiness probes don't gate
   ordering). In UDS mode (issue #78) the binary binds the ext_proc Unix
   socket **before** `/healthz`, so the render must give decision-point an
   **`httpGet /healthz` startupProbe on `:8080`** — a green `/healthz`
   implies the socket is already bound, which gates envoy's start on the
   actual ext_proc listener with no TCP ext_proc port to dial (the gap is
   fail-closed either
   way: ext_proc refused → `failure_mode_allow: false` → 403/503). The socket
   lives on a **pod-private `emptyDir`** (`decision-point-extproc`, socket
   dir `/var/run/decision-point`), mounted **only** into decision-point
   (writable — `readOnlyRootFilesystem: true` blocks a filesystem path) and
   envoy (read is enough: connecting to a UDS needs write permission on the
   socket file, not the directory), **never** into the runner/agent
   container; the socket keeps the binary's `0666` default mode (EGR-07b.1)
   so envoy (uid 101) reaches it without a pod `fsGroup`. TCP fallback note:
   the binary still serves ext_proc on TCP when `--extproc-unix-socket` is
   unset (that fallback is covered by the EGR-07b.1 cmd/decision-point
   tests), but both shipped manifests always pass the flag — the deployed
   topology has no TCP ext_proc listener. Both
   sidecars ship a hardened `securityContext` (`runAsNonRoot: true`,
   `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`,
   `drop: ["ALL"]`, and a fixed non-root uid/gid — envoy: 101, matching the
   GKE-Autopilot-validated envoy container in the smoke test; Autopilot
   rejects root containers). Envoy needs no capabilities and binds only
   `127.0.0.1:10000`. The decision-point container carries the image
   and args for the proctor address (`--proctor-address`), the escalation
   hold (`--escalation-hold`, `--escalation-hold-limit`), the static
   allowlist (`--allow`, repeatable; deny-all when empty),
   `--extproc-unix-socket` (the UDS path), `--server-options`
   and `--health-addr` — **there is no grant-sync flag surface**: grants
   arrive via the in-pod informer watch, not a flag. The grant-scope
   identity (`{namespace, serviceAccount}`) and provenance
   (`EGRESS_INSTANCE_ID`) come from the downward-API env vars
   `EGRESS_NAMESPACE` (`metadata.namespace`),
   `EGRESS_SERVICE_ACCOUNT` (`spec.serviceAccountName`) and
   `EGRESS_INSTANCE_ID` (`metadata.name`) — the render **must** populate
   them (directly or via the equivalent `--namespace`/`--service-account`
   flags): empty identity denies every non-static host with
   `EGRESS_REQUEST_INVALID`. **Envoy probe requirement:** envoy's
   readiness/startup check must be an **exec probe against the loopback
   listener** — e.g.
   `/usr/bin/bash -c "exec 3<>/dev/tcp/127.0.0.1/10000"` — **not** a
   `tcpSocket:` port probe: Envoy binds `127.0.0.1:10000` only, and a port
   probe dials the pod IP, which fails on GKE.
3. **`decision-point-server-options` ConfigMap**: **no `extproc_port`** —
   ext_proc serves on the pod-private Unix domain socket, so the SDK TCP
   listen-port field does not apply (UDS mode disables the SDK TCP path and
   the binary ignores the field) — plus **all** remaining SDK `ServerOptions`
   fields spelled out (`metrics_http_port` et al.) — the SDK replaces
   defaults wholesale, so every field must appear (see the mounted options
   file in `deploy/decision-point.yaml`). The metrics listener binds
   loopback only (the binary's `--metrics-bind-address` default).
4. **Per-runner-namespace RBAC + token wiring**: a ServiceAccount with a
   read-only Role/RoleBinding on `egressgrants` (get/list/watch, mirroring
   `deploy/rbac.yaml`), with `automountServiceAccountToken: false` and the
   projected-token trio (`token`, `ca.crt` from `kube-root-ca.crt`,
   `namespace` via downwardAPI) mounted **only in the decision-point
   container** — a `serviceAccountToken` projection source alone yields only
   the token file, and `InClusterConfig()` fails without `ca.crt`/`namespace`
   before any request.
5. **Runner container proxy env**: `HTTP_PROXY`/`HTTPS_PROXY`/`http_proxy`/
   `https_proxy` = `http://127.0.0.1:10000` (lowercase variants included —
   toolchains vary on which casing they honor), plus `NO_PROXY`/`no_proxy`.
6. **Per-runner-pod NetworkPolicy**: egress allow to DNS (including the
   `169.254.20.10/32` node-local DNS path), the Kubernetes API server (the
   grant watch), the proctor `:8443` in `agentrunner-egress` (escalation),
   and internet `80/443` — while blocking RFC1918 and `169.254.169.254/32`
   (the outer L3/L4 DNS-rebinding guardrail referenced in
   [Config delivery](#config-delivery) and `deploy/envoy/proctor-bootstrap.yaml`,
   never spelled out anywhere else).

Coupling to this repo is by address/config only; agentrunner never reads
EgressGrant itself. `deploy/decision-point.yaml` is the greppable
reference statement of this pod shape.

### `pkg/egresswire` — shared render source (issue #110)

Consumer repos (github-agent-runner, interactive-coding-kubernetes)
previously vendored and hand-mutated copies of the bootstrap above, and
the copies drifted. `pkg/egresswire` is now the single render source for
the payloads and mutations the consumer render contract needs:

- the **dynamic-mode bootstrap** (this section's template, embedded and
  byte-parity drift-tested against the `deploy/envoy/proctor-bootstrap.yaml`
  payload) with render-time mutations: stdout JSON access-log injection
  (with the `%DYNAMIC_METADATA(egress)%` caller-identity field), the
  loopback-TCP ext_proc opt-out swap, and the EGR-01 egress-gate wiring
  (`sni_ext_proc` retarget to `egress_gate_hop_cluster`, the
  `egress_gate`/`egress_gate_hop_cluster` clusters, the
  `credential_injector` hop listener, filesystem SDS + `watched_directory`
  rotation, and the `node.id`/`node.cluster` fields
  `GenericSecretSdsApi` requires);
- the **static allowlist-mode bootstrap** (per-host port-scoped
  `:authority` routes, the EGR-11 `tls-inspect` SNI-enforcement hop, the
  ratified 403 `EGRESS_HOST_NOT_ALLOWED` catch-alls, endpoint-port pins
  and their EGR-11 WARNING note), parameterized by an explicit options
  struct;
- the **decision-point server-options payload** (`options.yaml`, no
  `extproc_port`, all SDK `ServerOptions` fields spelled out),
  byte-parity drift-tested against the `deploy/decision-point.yaml`
  payload; and
- table-driven `envoy --mode validate` tests over every rendered variant
  (`ENVOY_BIN`/PATH/Docker discovery, skipping with a notice when none is
  available), plus golden tests.

Issue #111 (part 1b) extended the package with the **typed `k8s.io/api`
Kubernetes object builders** the consumer repos previously hand-rolled
(gar in `map[string]any` maps, ick in typed `corev1`):

- `DecisionPointContainer` / `EnvoyContainer` — the settled native-sidecar
  container specs (initContainer-with-`restartPolicy: Always`, decision-point
  first, the `httpGet /healthz` UDS cold-start gate, the envoy loopback
  `exec 3<>/dev/tcp/127.0.0.1/10000` probes, numeric uid/gid pins
  65532/101, hardened securityContexts, the full decision-point arg set,
  the downward-API identity env, and the deploy/decision-point.yaml
  reference resource levels — all overridable), including the loopback-TCP
  ext_proc opt-out variant (grpc-extproc port + tcpSocket startupProbe);
- `SidecarVolumes` + `DecisionPointVolumeMounts` / `EnvoyVolumeMounts` —
  the shared volume set with the mount-discipline invariants baked in
  (extproc dir writable in decision-point / read-only in envoy and never
  in the agent container; proctor CA/token and kube-api-token only in
  decision-point; the gate volumes only in envoy, and only when gate
  options are set);
- `EgressGateDNSLockdown` — the EGR-03 pod DNS lockdown (dnsPolicy `None`
  + pinned nameservers + cluster-internal searches + ndots 5, ported from
  github-agent-runner's helper with identical semantics) and `ProxyEnv`
  (the four proxy vars in both casings + `NO_PROXY`/`no_proxy`);
- the egress `networkingv1.NetworkPolicyEgressRule` builders — scoped DNS,
  internet 80/443 with the metadata blocklist always excepted, strict
  private-block except-CIDRs with the carved allow-CIDR subtraction math
  (`CarveAllowedCIDRs`, ported from github-agent-runner), the Kubernetes
  API `:443` rule with the unroutable `192.0.2.1/32` fail-closed
  placeholder, the proctor `:8443` namespace-scoped rule, and the
  egress-gate rule — whose `UpstreamTlsContext` SNI (`<svc>.<ns>.svc`) and
  `EgressGateRule` podSelector derive from the configured gate `Address`
  host (first DNS label + gate namespace) rather than a hard-coded
  `egress-gate` service name, with `GateOptions.SNIOverride` /
  `GatePodSelector` escape hatches. Consumers compose pod selectors,
  ingress rules, and policyTypes themselves. A structural drift test pins
  both sidecar containers and the volume set against the
  `deploy/decision-point.yaml` reference Pod.

Consumers render through this package instead of re-implementing the
mutations; `deploy/**` manifests stay canonical and untouched. gar's
render pipeline serializes `map[string]any` objects, so its migration
converts at the boundary and must keep its golden manifests
byte-identical.

## Session plan after this document

- **Session B (grant lifecycle):** CR → informer → `GrantSource` → `Decider`
  wiring lands in **decision-point** (not proctor). New proto surface: one
  escalation RPC (`Resolve(host, ns, sa) → allow | deny | guidance`); the
  decision-point client + ~30s hold landed in #15. The central proctor
  escalation-intake server and admin-approval workflow landed in #16: Resolve
  always denies and commits a pending `EgressGrant` CR (pending state = empty
  `spec.approvedBy`, see [Config delivery](#config-delivery)) with
  commit-then-record notification, dedup by deterministic CR name, and a
  reaper for lapsed pending CRs; `proctor approve` transitions a pending CR to
  an approved grant through the same validated write path (commit-then-notify).
  The `/egress-request` comment intake owner is settled (issue #17): this
  repo, as `proctor watch-comments` — see
  [the comment contract](#egress-request-comment-contract).
- **Session C (agentrunner render + conventions):** the render contract
  above; the denial conventions are ratified in
  [Egress denial convention](#egress-denial-convention-ratified) above —
  agentrunner docs and render notes must reference **both** the ratified 403
  body convention and the `x-agentrunner-egress-{reason,host,escalation,guidance}`
  response-header suite ([Denial headers](#denial-headers)), because on
  `CONNECT` tunnel denials clients discard the 403 body and the response
  headers are the only observable denial signal (see
  [CONNECT tunnel denials](#connect-tunnel-denials-https-clients)). The
  `/egress-request` comment-watching controller is this repo's
  (`proctor watch-comments`, issue #17); agentrunner only renders the
  sidecar and never reads EgressGrant.