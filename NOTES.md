# NOTES — agentrunner-envoyegress planning

Context for future planning/agent sessions. Design handoff summary, decisions
already made, current state, and candidate work items. Update as things land;
this file is a scratchpad, not a spec.

## Goal

Replace/augment static Squid allowlists with an Envoy + ext_proc ("proctor")
egress control system for agentrunner (k8s/ARC v2 runner pods where an LLM
agent does CI work behind a Squid allowlist sidecar + NetworkPolicy).

Repo split:

- **This repo (`agentrunner-envoyegress`)**: the proctor binary (ext_proc gRPC
  server, admin write path, policy cache, audit emitter), the EgressGrant CRD
  it owns, its image, and deploy manifests. Own Go module, own release
  cadence. agentrunner core never imports any of this.
- **`wrossmorrow/github-agent-runner`**: only an optional envoyEgress render —
  Envoy bootstrap ConfigMap + sidecar swap selected per deployment
  (`spec.agent.egress.backend: squid | envoy`, default squid). The proctor
  Service address is the only coupling; agentrunner never reads EgressGrant
  itself.

## Decisions already made (don't relitigate without reason)

- **Shared proctor, not per-pod.** Scale is tens of concurrent decisions; one
  small Go binary, no sharding for now.
- **Caller identity:** Envoy sidecars present projected ServiceAccount tokens
  (audience = proctor); proctor does cached TokenReview → {namespace, SA} is
  the grant scope key. NetworkPolicy in front of the proctor is the outer
  layer.
- **EgressGrant CRD, proctor-owned:** time-bound (mandatory TTL), scoped
  (namespace/deployment), with provenance fields (justification, requestedBy,
  approvedBy, approvalRef). Hosts split into agent-justifiable vs admin-only.
- **Two trust domains in one binary:** enforcement path (ext_proc) is
  read-only, cache fed by watching grants, validated against expiresAt at
  decision time (stale cache can only fail closed). Admin path is separate
  authN, validates invariants and writes CRs only — the k8s API is the single
  source of truth, no private proctor-side grant store.
- **Failure posture:** static allowlist baked into Envoy bootstrap (SNI
  matcher, direct allow, no proctor round-trip); ext_proc
  `failure_mode_deny: true`; proctor/API down ⇒ static egress still works,
  dynamic grants stop (fail closed); audit shipping is fail-open (same
  philosophy as agentrunner's transcript session-sink).
- **Documented denials:** 403 carries reason code, host, and how-to-request
  guidance. Motivating scenario: an agent got a bare Squid 403 for
  wrossmorrowart.com with no recourse — the denial must be actionable by an
  LLM agent, because the agent is the client.
- **Dynamic grant workflow (target):** agent posts
  `/egress-request <host> <ttl> <reason>` (issue/PR comment) → controller
  creates pending CR → human approves → active. Or admin writes CR directly.
  TTL-bound, revocable, git-recorded provenance.
- **ext_proc implementation:** built on
  `wrossmorrow/envoy-extproc-sdk-go` (maintainer confirmed). The Envoy/ext_proc
  version pin follows the SDK's CONFORMANCE.md rather than a hand-picked proto
  version.

## Resolved / updated since the original handoff

- Repo name, CI, just-based verification: resolved by the initial skeleton
  (PR #1). `just check` is the verification gate; CI covers fmt/vet/test.
- Automerge constraints (repo AGENTS.md): bot PRs cannot push
  `.github/workflows/**` or CODEOWNERS; `blockedPaths` in
  `.github/automerge-policy.json` includes `.github/**`, `**/CODEOWNERS`,
  `config/crd/**`, `charts/**`, `deploy/**`, `images/**`, `go.mod`, `go.sum`.
  Work items touching these need human review — plan for that, don't fight it.
  Caps: 10 files / 500 lines per automerge-eligible diff.
- Sandbox tooling notes (for agents): `go`, `protoc`, `buf`, `just`, `shellcheck`,
  `hadolint`, `actionlint`, `yq`, `gh` available. `controller-gen`, `kustomize`,
  `setup-envtest` NOT installed — get maintainer approval before installing;
  hand-write CRDs until then.

## Current state

- `internal/policy`: static allowlist decision core (exact + `*.domain`
  wildcards incl. apex), fail-closed evaluation, reason-code taxonomy
  (`EGRESS_ALLOWED_STATIC`, `EGRESS_HOST_NOT_ALLOWED`, `EGRESS_HOST_INVALID`),
  `DenyBody()` emission with /egress-request guidance. Landed via PR #2
  (incl. wildcard/exact dedup fix).
- `deploy/` + `config/crd/` + `images/proctor/`: EgressGrant CRD
  (`egress.agentrunner.dev/v1alpha1`: required TTL/`requestedBy`/`reason`/hosts,
  CEL positive-TTL cap 168h, hosts split `agentJustifiable`/`adminOnly`,
  observation-only status), disjoint RBAC (proctor: get/list/watch grants +
  tokenreviews create; admin: create/update/patch only), NetworkPolicy
  (ingress from labeled Envoy sidecars only; egress DNS + API server),
  Deployment/Service, distroless Dockerfile (scaffolding until `cmd/proctor`
  lands), and `deploy/README.md` runbook with the admin write-path rules
  (CR-only writes, grant-commit-then-notify, no private grant store) and
  smoke/negative checks. Landed via the issue #7 PR. Manifest smoke tests in
  `deploy/manifests_test.go` (stdlib only).
- Still missing: proctor binary (`cmd/proctor`), ext_proc server, image
  build, k8s watcher/cache wiring.

## Candidate work items (for planning sessions)

### 1. Proctor core library: grants, cache, decision logic

Pure Go package, no gRPC/k8s/network deps: an `EgressGrant` domain model
(host patterns, namespace/SA scope, mandatory TTL with `expiresAt`, provenance
fields), a decision function answering "may this {namespace, serviceAccount}
reach this host?" — static allowlist first, then grant scope+expiry, always
fail-closed, denial reason codes extending `internal/policy` (invalid host, no
static match, expired grant, scope mismatch, malformed cache entry). Cache
interface designed here (`GrantSource` read by the decision layer, fed by a
watcher in a wiring layer). Test story: stale cache only produces denials;
expiry checked at decision time, not cache-fill time (clock injected);
malformed CRs never panic or allow. `internal/policy` folds in as the static
tier. Acceptance: table-driven tests for every reason code, expiry boundaries,
scope matching; package imports nothing from controller-runtime or gRPC.

### 2. ext_proc server skeleton on envoy-extproc-sdk-go + static fallback

`cmd/proctor` implementing the SDK's `RequestProcessor`: request-headers phase
only (SNI/CONNECT host extraction); milestone behavior = consult static policy,
allow or return structured 403. `failure_mode_deny: true` semantics documented
and exercised via SDK error paths. Caller identity stubbed behind an interface
(real cached TokenReview lands later; fake {namespace, SA} in tests). Same
item: Envoy bootstrap ConfigMap template with the static SNI-matcher allowlist
baked in as the no-proctor fallback, and a conformance note pinning envoy/SDK
versions via CONFORMANCE.md. Keep the Dockerfile out of this PR (item 3) so it
stays automerge-eligible. Acceptance: `just check` green; SDK-level test
driving header phases and asserting the 403 body; README section with the
exact Envoy config snippet agentrunner's render would emit.

### 3. Deployment mechanics: EgressGrant CRD, k8s wiring, deploy manifests

The k8s-facing layer: EgressGrant CRD manifest (proctor-owned group; TTL
mandatory at schema level + validated in core; provenance required; hosts split
agent-justifiable vs admin-only), RBAC splitting the two trust domains
(enforcement Deployment: grants watch + tokenreviews-create only; admin path:
CR write), NetworkPolicy (proctor reachable only by runner-namespace Envoy
sidecars presenting projected SA tokens, audience = proctor), Deployment/
Service + Dockerfile under `images/` and `deploy/`. Admin write path:
validate invariants, write CRs only, no private grant store;
grant-commit-then-notify ordering (no network calls inside a transaction; the
CR is the committed state, notification/audit a separately recorded outcome).
Acceptance: manifest validation (kubectl dry-run or equivalent), `hadolint`,
README runbook. PR needs human review by design (`deploy/**`, `images/**`,
`config/crd/**` are automerge-blocked).

**Seams:** 2 depends on 1's decision-function signature but can stub it; 3 is
mostly independent until the Deployment references the proctor image; the
agentrunner-side envoyEgress render is out of scope for all three (separate
repo, coupled only by the proctor Service address). Suggested order: 1 → 2 → 3,
with 3's CRD schema reviewable in parallel once the grant model from 1 is
approved.

## Open questions (still undecided)

- **License:** no LICENSE file yet. Apache-2.0 suggested (matches Envoy
  ecosystem) — needs maintainer call.
- **403 body convention:** agentrunner docs own the convention; proctor emits
  it. `DenyBody()` is a first cut — align before the ext_proc path lands.
- **Migrate vs parallel-run** of squid/envoy backends in agentrunner: leaning
  parallel with a per-deployment flag (`spec.agent.egress.backend`).
- **Pending-grant creation path:** who runs the controller that turns
  `/egress-request` comments into pending CRs — proctor repo or
  github-agent-runner? Affects where the CRD watcher lives.
- **TokenReview cache TTL / invalidation** and whether admin path reuses the
  same authN or gets its own (handoff says separate authN; mechanism open).
- **Denial observability:** metrics format (Envoy stats vs proctor-emitted),
  audit sink protocol (fail-open shipping), and whether audit records
  allow+deny or deny-only.

## Carried-over constraints (from agentrunner AGENTS.md)

- No network calls inside transactions: grant commit first, notification is a
  separate recorded outcome; handle call failure / process death between
  statements.
- Fail-closed enforcement, fail-open audit.
- Conventional Commits; nothing commits to main; PRs need "How to verify".
- Read PR feedback with `just pr-feedback <n>` where available (note: this
  repo's justfile does not yet have that recipe — use `gh` directly).