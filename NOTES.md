# NOTES — agentrunner-envoyegress planning

Context for future planning/agent sessions. Design handoff summary, decisions
already made, current state, and candidate work items. Update as things land;
this file is a scratchpad, not a spec.

**Authoritative layout:** see `docs/ARCHITECTURE.md` (session-A outcomes:
central proctor + per-runner decision-point split, config delivery,
  escalation
protocol). Where this file's older handoff wording conflicts, that document
wins.

## Goal

Replace/augment static Squid allowlists with an Envoy + ext_proc ("proctor")
egress control system for agentrunner (k8s/ARC v2 runner pods where an LLM
agent does CI work behind a Squid allowlist sidecar + NetworkPolicy).

Repo split:

- **This repo (`agentrunner-envoyegress`)**: the two-role system — central
  proctor (CRD writes/admin path, escalation intake) and per-runner
  decision-point (ext_proc server), the EgressGrant CRD, images, and deploy
  manifests. Own Go module, own release cadence. agentrunner core never
  imports any of this.
- **`wrossmorrow/github-agent-runner`**: only an optional envoyEgress render —
  Envoy bootstrap ConfigMap + sidecar swap selected per deployment
  (`spec.agent.egress.backend: squid | envoy`, default squid). The proctor
  Service address is the only coupling; agentrunner never reads EgressGrant
  itself.

## Decisions already made (don't relitigate without reason)

- **Two roles, one module, two artifacts** (session A, superseding the older
  "shared proctor, not per-pod" wording): central `cmd/proctor` (source of
  truth, CR writes, escalation intake) + distributed `cmd/decision-point`
  (per-runner ext_proc server, local decisions from a watched CR cache).
  Details in `docs/ARCHITECTURE.md`.
- **Caller identity:** decision points know their own {namespace, SA} from
  the pod's ServiceAccount (no TokenReview on the hot path); the older
  projected-token/TokenReview story now applies to proctor↔k8s access only.
  NetworkPolicy in front of the proctor is the outer layer.
- **EgressGrant CRD, proctor-owned:** time-bound (mandatory TTL), scoped
  (namespace/deployment), with provenance fields (justification, requestedBy,
  approvedBy, approvalRef). Hosts split into agent-justifiable vs admin-only.
- **Two trust domains:** enforcement (decision-point) is read-only, cache fed
  by watching grants, validated against expiresAt at decision time (stale
  cache can only fail closed). Admin path (proctor) has separate authN,
  validates invariants and writes CRs only — the k8s API is the single source
  of truth, no private grant store.
- **Failure posture:** minimal static allowlist baked into Envoy bootstrap
  (fallback only — see ARCHITECTURE.md for what to bake); ext_proc
  `failure_mode_allow: false` / `AbortOnProcessorFailure`; proctor/API down ⇒
  cached/baked egress still works, dynamic grants stop (fail closed),
  escalations drop fail-open; audit shipping is fail-open (same philosophy as
  agentrunner's transcript session-sink).
- **Escalation on "can't decide":** decision point holds the request ~30s
  (denials only, configurable, must stay under Envoy's stream timeout) and
  asks the proctor via gRPC; proctor's initial answer is deny + record
  (notification polish comes later). Full protocol in ARCHITECTURE.md.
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
  wildcards incl. apex), fail-closed, reason codes, `DenyBody()` with
  /egress-request guidance. (PR #2.)
- `internal/proctor`: pure grant/cache/decision core — EgressGrant model
  (mandatory TTL, scope selectors, provenance), `GrantSource` seam, `Decider`
  with two-tier evaluation and stable reason codes (expired > scope mismatch
  > malformed > required). Purity enforced by dependency test. (PR #5.)
- `internal/proctorsrv` + `cmd/decision-point`: ext_proc server skeleton on
  envoy-extproc-sdk-go (request-headers phase, static-policy-only decisions,
  structured 403s, caller identity stubbed), Envoy bootstrap ConfigMap with
  baked SNI fallback, conformance notes. (PR #8; renamed to the
  decision-point role in PR #18 — `cmd/proctor` is now the central skeleton.)
- `config/crd/` + `deploy/` + `images/`: EgressGrant CRD
  (`egress.agentrunner.dev/v1alpha1`: required TTL/`requestedBy`/`reason`/
  hosts, CEL positive-TTL cap 168h, agentJustifiable/adminOnly split), RBAC,
  NetworkPolicy, Deployment/Service, distroless Dockerfiles, runbook.
  (PR #9.) **Settled (issue #12):** the manifests now match the role split —
  proctor Deployment/Service describe the central skeleton (no ext_proc
  port, no sidecar-audience flag, `/healthz:8080` probes), a decision-point
  reference manifest + `images/decision-point/Dockerfile` cover the
  sidecar role, RBAC splits enforcement (decision-point read-only) from the
  grant writer (proctor CRUD + status) with tokenreviews dropped, and the
  bootstrap targets the local decision-point sidecar on 8443.
- Still missing: CR watcher/cache wiring into decision-point, escalation RPC,
  admin write path, image builds wired to CI, license.

## Candidate work items (for planning sessions)

The original three items (core library, ext_proc skeleton, deployment
mechanics) have all landed — see Current state. The refined plan is in
`docs/ARCHITECTURE.md` ("Session plan after this document"): session B
(grant lifecycle wiring + escalation RPC) and session C (agentrunner render +
conventions), preceded by the role-split rename follow-up.

## Open questions (still undecided)

- **License:** no LICENSE file yet. Apache-2.0 suggested (matches Envoy
  ecosystem) — needs maintainer call.
- **403 body convention:** ratified — see `docs/ARCHITECTURE.md`
  § "Egress denial convention". `DenyBody()` emits exactly that shape;
  the agentrunner-side docs reference (and its troubleshooting-table row)
  is pending in the agentrunner repo.
- **Migrate vs parallel-run** of squid/envoy backends in agentrunner: leaning
  parallel with a per-deployment flag (`spec.agent.egress.backend`).
- **Pending-grant creation path:** resolved (issue #17) — this repo. The
  `/egress-request` comment intake is `proctor watch-comments`
  (`internal/intake`): it polls the configured repos, commits a *pending*
  EgressGrant CR per request (empty `spec.approvedBy`, so enforcement can
  never allow from it), replies with actionable rejections, dedups against
  existing open records, and treats the reply comment as a fail-open
  notification after the commit.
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