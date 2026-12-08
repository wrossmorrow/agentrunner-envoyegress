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
> `/healthz` listener), and `cmd/proctor` is now the minimal **central**
> skeleton described above (health listener only for now). Still open:
> the `deploy/` manifests must be updated to match; they currently describe
> the *central* proctor but launch the ext_proc binary with flags it does not
> implement (`--audience`) and disagree with the Envoy bootstrap on the
> ext_proc port (8443 vs 50051). Fixing that drift is a follow-up task and
> should settle one contract.

## Config delivery

- **Decision points watch EgressGrant CRs directly** (k8s API is already the
  source of truth; no proctor push path needed for grant distribution).
  - RBAC to document (not yet wired): decision-point ServiceAccount gets
    `get/list/watch` on `egressgrants.egress.agentrunner.dev`, namespaced.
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
- **Envoy bootstrap bakes a minimal static fallback**, not the policy:
  - *What* to bake: the subset of hosts a runner needs to survive a
    proctor/API outage and still do basic CI — git host, container registry,
    package indexes. Explicitly "fallback only; not the policy source of
    truth".
  - Baking is done by agentrunner's envoyEgress render; this repo documents
    the required *shape*: apex-inclusive wildcard expansion is mandatory
    (policy wildcards `*.example.com` match the apex, but Envoy
    `server_names` wildcards do not — every wildcard needs an explicit apex
    entry). SNI is client-asserted: the baked SNI chain is an honest-client
    filter, not a hostile-agent boundary.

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
3. Proctor's initial answer: **deny**. The escalation is recorded (log +
   metric for now); user-facing notification is later, isolated polish.
4. Decision point returns a 403 whose guidance says the escalation was
   recorded and the agent should retry shortly (a `DenyBody()` variant),
   rather than the bare `/egress-request` guidance used for plain denials.

Constraints and consequences:

- The hold is a **blocking wait on denials only**; allows never touch the
  proctor. This latency cost is deliberate — don't "optimize" it away.
- Hold duration must stay **below Envoy's stream timeout** implied by
  `failure_mode_allow: false`, or the hold degrades into a 504 instead of a
  clean 403.
- Retries re-hold: each agent retry of a held request blocks another ~30s.
  Fine at current scale (tens of concurrent decisions), but the 403 guidance
  must tell the agent to back off, or a retry loop could pin decision-point
  streams.

## Failure posture (unchanged, restated for the split)

- Fail-closed enforcement everywhere; audit/escalation shipping is fail-open
  (an escalation call failing must never change the deny decision).
- Proctor/API down ⇒ decision points keep enforcing the cached/baked static
  list; dynamic grants stop resolving (fail closed); escalations queue or are
  dropped per their fail-open shipping rule.
- ext_proc failure (`failure_mode_allow: false` / `AbortOnProcessorFailure`)
  ⇒ Envoy fails the stream closed.

## What the agentrunner render must emit (contract for session C)

Selected per deployment by `spec.agent.egress.backend: squid | envoy`
(default squid; parallel-run, not migrate). For envoy it emits:

1. Envoy bootstrap ConfigMap: listener/filter-chain template with the baked
   minimal SNI fallback list (apex-inclusive) and the ext_proc filter
   pointing at the decision-point address.
2. The **decision-point sidecar container**: image, and args for proctor
   address, hold duration, and cache-sync parameters.

Coupling to this repo is by address/config only; agentrunner never reads
EgressGrant itself.

## Session plan after this document

- **Session B (grant lifecycle):** CR → informer → `GrantSource` → `Decider`
  wiring lands in **decision-point** (not proctor). New proto surface: one
  escalation RPC (e.g. `Resolve(host, ns, sa) → allow | deny | guidance`).
  Pending-escalation recording commits an `EgressGrant` CR (pending state)
  first, notification after (commit-then-notify); see issue #16. Includes
  the admin-approval workflow (pending escalation → approved CR,
  commit-then-notify ordering)
  and decides the `/egress-request` comment intake owner.
- **Session C (agentrunner render + conventions):** the render contract
  above; ratify the 403 body convention against agentrunner docs
  (`DenyBody()` is a first cut); decide who runs the `/egress-request`
  comment-watching controller.