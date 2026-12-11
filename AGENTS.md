# AGENTS.md — agentrunner-envoyegress

Network egress controls for running agent pods (Go 1.26).

`docs/ARCHITECTURE.md` and `NOTES.md` are the sources of truth for design;
this file is the agent-facing operating summary.

## Architecture: two roles, one module, two artifacts

- **`cmd/proctor` — central (source of truth).** Escalation-intake gRPC
  server (`EgressService/Resolve` — deny-only until the transport-auth gate
  in issue #33 is met), `proctor approve` admin write path,
  `proctor watch-comments` (`/egress-request` comment intake,
  `internal/intake`), pending-escalation reaper, and `/healthz` + `/metrics`
  on its `:8443` debug listener. The Kubernetes API is the single source of
  truth for grants — no private proctor-side grant store.
- **`cmd/decision-point` — distributed (per runner pod).** The Envoy ext_proc
  sidecar (built on `wrossmorrow/envoy-extproc-sdk-go`) making **local
  decisions** from a watched EgressGrant cache (`internal/grants` +
  `internal/proctor`), with a ~30s best-effort escalation hold and
  `/healthz` on `:8080`. No per-request dependency on the proctor for normal
  allows or denials.

Naming: "proctor" always means the central component; the ext_proc binary is
the "decision-point". Deploy contract (settled, issue #12; ext_proc UDS
variant issue #78): ext_proc serves on a pod-private Unix domain socket
(`/var/run/decision-point/extproc.sock`, decision-point + envoy share the
socket-dir emptyDir; escalation port stays **8443**), no `--audience` flag
(caller identity comes from
the pod's own ServiceAccount), RBAC in `deploy/rbac.yaml` splits
enforcement (decision-point, read-only) from grant writer (proctor).

**Envoy bootstrap topology (issue #40, landed):** explicit forward proxy —
runners set `HTTP_PROXY`/`HTTPS_PROXY` to `http://127.0.0.1:10000`, HTTPS
tunnels via `CONNECT` through `dynamic_forward_proxy`, and the bootstrap
carries **no host policy** (no baked static SNI fallback list). The
decision-point is the only host-policy evaluator; the ext_proc filter
timeouts must exceed the escalation hold duration (see
`deploy/envoy/proctor-bootstrap.yaml`).

## Proto contract

- Contract: `proto/egress/v1/egress.proto` (buf-managed; see `buf.yaml` /
  `buf.gen.yaml`), generated Go in `gen/`. The RPC surface is
  `EgressService.Resolve` — the escalation call from decision-point to
  proctor; transport errors at the call site mean "deny", fail closed.
- Just recipes:
  - `just proto-lint` and `just proto-fmt-check` — **wired into `just check`**;
    a proto edit that breaks lint or formatting fails CI.
  - `just proto-gen` — regenerate `gen/` via buf (requires `buf`,
    `protoc-gen-go`, `protoc-gen-go-grpc` on PATH). **Not** in `just check`;
    run it manually and commit the regenerated code after editing the proto.
  - `just proto-breaking BASE="main"` — buf API-compatibility check against a
    base branch. Not in `just check`; run before publishing wire-visible
    proto changes.

## Containerization

- Images: `images/proctor/Dockerfile` (builds `./cmd/proctor`) and
  `images/decision-point/Dockerfile` (builds `./cmd/decision-point`) —
  multi-stage, distroless, non-root.
- Just recipes: `just containerize-proctor tag=...`,
  `just containerize-decision-point tag=...`, or `just containerize` for both;
  images push to `ghcr.io/wrossmorrow/agentrunner-envoyegress-{proctor,decision-point}`.
- `just lint-docker` runs hadolint on both Dockerfiles.
- **Drift guards in `deploy/manifests_test.go`** (run under `just check`):
  manifest/CRD/RBAC contract tests plus `TestDockerfiles` and
  `TestDockerfilesCopyAllImportedSource` (issue #32) — the latter fails if
  any Go package imported by a binary is not `COPY`ed into the image build
  context, so adding a new internal package with image-affecting imports
  needs no Dockerfile change awareness, but the test will tell you if one is
  required. Keep manifests, CRD, and Dockerfiles in sync — these tests fail
  on drift.

## Grant lifecycle invariants (do not regress)

- **Pending grant = unapproved.** A pending `EgressGrant` has empty
  `spec.approvedBy`; approval is a human setting `spec.approvedBy`
  (`proctor approve`) — never something intake can do.
- **`internal/grants.ConvertGrant` fails closed.** It refuses to convert a
  CR whose `spec.state` is not explicitly `approved` (CRD state machine,
  issue #46: `pending → approved | denied`, transitions only from
  `pending`), or whose `spec.approvedBy` is blank. Enforcement therefore
  requires an approver; a pending or denied CR can never produce an allow,
  even if CEL schema validation is bypassed.
- **TTL is anchored at approval.** `spec.approvedAt` (required when
  state=approved) anchors the grant TTL (`approvedAt + spec.ttl`); TTLs are
  mandatory and CEL-capped at 168h — there are no "no expiry" grants.
  Expiry is re-checked at decision time (a stale cache can only fail closed).

## Intake/escalation posture

- **Commit-then-notify.** Escalations and `/egress-request` comments commit
  the durable record (a pending `EgressGrant` CR, deterministic name for
  dedup) first; the notification (log line + metric for escalations, reply
  comment for intake) is a separately recorded, **fail-open** outcome — a
  failed notification never rolls back or duplicates the CR.
- **Fail-closed enforcement, fail-open recording.** A CR-write failure still
  answers **deny** (fail closed) with no notification; audit/notification
  sink outages never stall or bypass enforcement.
- **Authenticated escalation channel (issue #33, closed by #93).** The
  decision-point→proctor Resolve channel is mandatorily authenticated:
  `internal/proctorsrv.DialProctor` refuses plaintext dials — TLS (pinned
  CA via `--proctor-ca`) plus a projected-SA-token bearer
  (`--proctor-token`, audience `agentrunner-egress-proctor`) on every RPC —
  and the proctor serves `:8443` as TLS gRPC only with
  `--auth-mode=required` (TokenReview). Enforcement still never rides the
  channel: a remote `Allowed=true` is a hint re-validated against the
  decision-point's own grant cache. Plaintext must never come back.

## Verification

- `just check` — fmt-check, proto-lint, proto-fmt-check, vet, build,
  `go test -race -shuffle=on -count=1 ./...`.
  This is what CI and every agent workflow verify with.
- `just validate-envoy` — validates the rendered Envoy bootstrap with a real
  envoy binary (`ENVOY_BIN`, PATH, or Docker); the offline protojson check in
  `go test ./deploy` covers sandboxed environments.
- `just lint-workflows` — runs `actionlint` against `.github/workflows/*.yml`.
- CI bot PRs cannot push `.github/workflows/**` or `CODEOWNERS`.

## Invariants (do not regress)

- **Fail-closed egress enforcement.** Deny by default on missing, expired, or
  invalid policy/grant state; never silently allow on parse or lookup error.
  Audit log shipping stays fail-open so sink outages do not stall or bypass
  enforcement.
- **Health probes are plain HTTP for kubelet by design.** kubelet probes are
  `httpGet /healthz` on the `--health-addr :8080` listener (`internal/healthz`);
  the standard `grpc.health.v1.Health` service exists for gRPC clients (Envoy
  drain, protocol-level convenience), not kubelet. kubelet's gRPC probe is
  insecure-only, so TLS adoption makes it a dead end — do not "fix" probes by
  switching them to `grpc:`. Rationale: `docs/ARCHITECTURE.md` § "Health
  probes".
- **Authz/infra-sensitive files are automerge-blocked** (`.github/automerge-policy.json`
  `blockedPaths`): `.github/**`, `**/CODEOWNERS`, `config/crd/**`, `charts/**`,
  `deploy/**`, `images/**`, `go.mod`, `go.sum`. Prefer changes that avoid these;
  if a task requires them, flag it for human review — the PR cannot automerge.

## Working style

- Small, single-concern diffs (automerge caps: 10 files / 500 lines).
- Conventional Commits (`type: subject`).
- Every PR description: "How to verify" with the exact `just` command(s).