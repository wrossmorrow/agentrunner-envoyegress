# Central Proctor Transport Auth, Approver RPCs & Rollout Plan

> **Status:** Design & rollout plan landed (issue #93 closed #33: TLS-only
> `:8443` + `--auth-mode=required` + mandatory authenticated caller dial;
> central `cmd/proctor` established as the sole in-cluster CR writer).

This document defines how to authenticate and authorize callers to central `cmd/proctor` over TLS using Kubernetes projected ServiceAccount JWTs (`TokenReview`), delegate caller authorization to Kubernetes RBAC (`SubjectAccessReview`), and expose `Approve`/`Deny` RPCs so external control-plane apps (e.g., `session-hub` in `interactive-coding-kubernetes`) no longer write `EgressGrant` CRs directly.

---

## 1. Overview, Goals & Non-Goals

### Goals
- **Make central `proctor` the sole cluster authority and CR writer for `EgressGrant` mutations:** Both `Resolve` (escalation intake) and human/app approvals (`Approve` / `Deny`) flow through `cmd/proctor`, ensuring `internal/intake.Approver` (cross-door covering-denial scan, `proctor.NewGrant` validation, deterministic naming, and unified audit logs/metrics) gates every transition.
- **Close the plaintext `Resolve` channel gap ([#33](https://github.com/wrossmorrow/agentrunner-envoyegress/issues/33)):** Authenticate `proctor` to callers with cluster-internal TLS (via `cert-manager`) and authenticate callers to `proctor` with audience-scoped projected ServiceAccount tokens verified by `TokenReview`.
- **Keep RBAC in Kubernetes:** Separate requesters (`decision-point`) from approvers (`session-hub`, Slack/UI bots) via `SubjectAccessReview` with custom RBAC verbs (`approve`, `deny`), with zero custom user stores or hardcoded ServiceAccount lists in `proctor`.
- **Preserve the laptop break-glass CLI:** `proctor approve --kubeconfig ...` remains supported for out-of-band operator access directly against the Kubernetes API.

### Non-Goals
- No service mesh (Istio/Linkerd) or SPIFFE/SPIRE control plane requirement.
- No `TokenReview` or central-proctor dependency on Envoy's hot allow/deny path: `cmd/decision-point` continues evaluating static `--allow` rules and its local namespaced `EgressGrant` informer cache independently.
- No custom JWT issuer/JWKS verification code inside `proctor`; Kubernetes `TokenReview` handles signature, issuer, audience, expiry, and pod/SA existence checks.

---

## 2. Target Architecture & Trust Model

```text
  Requesters (runner/sandbox pods)            Approvers (e.g. session-hub / UI)
  +------------------------------+            +--------------------------------+
  | decision-point sidecar       |            | session-hub                    |
  |  - mounts proctor-ca (cm)    |            |  - mounts proctor-ca (cm)      |
  |  - mounts proctor-token      |            |  - mounts proctor-token        |
  |    (aud: agentrunner-        |            |    (aud: agentrunner-          |
  |     egress-proctor)          |            |     egress-proctor)            |
  +--------------+---------------+            +---------------+----------------+
                 | gRPC Resolve                               | gRPC Approve / Deny
                 | TLS :8443 + Bearer JWT                     | TLS :8443 + Bearer JWT
                 +-------------------+   +--------------------+
                                     |   |
                                     v   v
                 +-----------------------------------------------+
                 | central proctor (agentrunner-egress)          |
                 |  - :8443 TLS gRPC (EgressService)             |
                 |  - :8080 plain HTTP (/healthz, /metrics)      |
                 |  - AuthN: TokenReview (aud-scoped SA JWT)     |
                 |  - AuthZ: SubjectAccessReview                 |
                 |  - Logic: intake.Server + intake.Approver     |
                 +-----------------------+-----------------------+
                                         |
                                         | K8s API (sole in-cluster CR writer)
                                         v
                 +-----------------------------------------------+
                 | Kubernetes API                                |
                 |  - EgressGrant CRs (egress.agentrunner.dev)   |
                 |  - authentication.k8s.io/v1 TokenReview       |
                 |  - authorization.k8s.io/v1 SubjectAccessReview|
                 +-----------------------------------------------+
                                         ^
                                         | Break-glass CLI only (proctor approve)
                 +-----------------------+-----------------------+
                 | Human operator laptop (egress-admin RBAC)     |
                 +-----------------------------------------------+
```

### AuthN: Projected ServiceAccount JWT + `TokenReview`
1. **Dedicated audience-scoped token:** Callers mount a projected `serviceAccountToken` volume **separate** from any kube-apiserver token:
   ```yaml
   volumes:
     - name: proctor-token
       projected:
         sources:
           - serviceAccountToken:
               audience: agentrunner-egress-proctor
               expirationSeconds: 3600
               path: token
     - name: proctor-ca
       configMap:
         name: proctor-ca
         items:
           - key: ca.crt
             path: ca.crt
   ```
   - A leaked `proctor-token` cannot authenticate to the Kubernetes API server because its `aud` is scoped strictly to `agentrunner-egress-proctor`.
   - Neither `proctor-token` nor `kube-api-token` is ever mounted in the untrusted agent container.
2. **Per-RPC credentials over TLS:** Callers attach `Authorization: Bearer <token>` via gRPC `PerRPCCredentials`, re-reading the mounted file on-demand (or with a short file-read cache) so kubelet's periodic token rotation works seamlessly. Bearer tokens are **never** sent without TLS verifying `proctor`'s certificate against `proctor-ca`.
3. **Server-side verification:** `proctor` extracts the Bearer token and submits an `authentication.k8s.io/v1` `TokenReview` with `spec.audiences: ["agentrunner-egress-proctor"]`. Kubernetes checks the signature, issuer (`iss`), audience (`aud`), validity window (`exp`/`nbf`), and whether the bound `Pod` and `ServiceAccount` still exist. A failed or unauthenticated review fails closed (`Unauthenticated`).

### AuthZ: `SubjectAccessReview` with Custom RBAC Verbs
After `TokenReview` yields the caller's verified identity (`status.user.username`, `status.user.groups`, `status.user.extra`), `proctor` enforces authorization per RPC:

- **`Resolve` (requesters):**
  - Parse `system:serviceaccount:<ns>:<sa>` from `status.user.username` (rejecting non-ServiceAccount users unless explicitly authorized).
  - Verify `req.Namespace == <ns>` and `req.ServiceAccount == <sa>`, rejecting mismatched/spoofed claims with `PermissionDenied`.
  - Optionally enrich escalation provenance from `extra["authentication.kubernetes.io/pod-name"]` alongside `req.DecisionPointId`.
- **`Approve` / `Deny` (approvers):**
  - Validate `req.Escalation` (`<namespace>/<name>`).
  - Submit an `authorization.k8s.io/v1` `SubjectAccessReview` (`User`, `Groups`, `Extra`) checking whether the verified caller holds custom verb **`approve`** (or **`deny`**) on `apiGroups: ["egress.agentrunner.dev"]`, `resources: ["egressgrants"]`, `namespace: <target-namespace>`, `name: <cr-name>`.
  - **Why custom RBAC verbs prevent bypass:** The Kubernetes API server ignores RBAC rules for custom HTTP/API verbs when authorizing etcd writes, so a ServiceAccount holding `verbs: ["approve", "deny"]` **cannot mutate `EgressGrant` CRs directly against the Kubernetes API**. `decision-point` SAs (holding only `get`/`list`/`watch`) fail SAR automatically, while approver membership remains standard Kubernetes `RoleBinding`/`ClusterRoleBinding` data with zero hardcoded names in `proctor`.
- **Chain-of-custody provenance:** `ApproveRequest.approved_by` records the authenticated human user surfaced by the approving app (e.g., GitHub/OIDC username from `session-hub`), while `proctor` logs and records the `TokenReview`-verified calling ServiceAccount (`system:serviceaccount:<ns>:<sa>`) alongside it in audit logs and CR provenance.

---

## 3. Concrete Manifest, Proto & Flag Contracts

### 3.1 `cert-manager` Internal PKI (`deploy/cert-manager.yaml`)
With `cert-manager` already running in the cluster, `proctor` can maintain a dedicated, zero-external-CA internal trust chain inside `agentrunner-egress`:

1. Namespace-scoped self-signed bootstrap `Issuer` (`proctor-selfsigned`).
2. Root CA `Certificate` (`proctor-ca`, `isCA: true`, `secretName: proctor-ca`) signed by `proctor-selfsigned`.
3. CA `Issuer` (`proctor-ca-issuer`) backed by `Secret/proctor-ca`.
4. Serving `Certificate` (`proctor-tls`, `secretName: proctor-tls`, `duration: 2160h` / `90d`, `renewBefore: 360h`) signed by `proctor-ca-issuer`, with DNS SANs matching `deploy/proctor-service.yaml`:
   - `agentrunner-envoyegress.agentrunner-egress.svc`
   - `agentrunner-envoyegress.agentrunner-egress.svc.cluster.local`

**CA distribution (`ca.crt`):**
- If `trust-manager` is installed alongside `cert-manager`, a single `Bundle` synced from `Secret/proctor-ca` (`ca.crt`) can publish ConfigMap `proctor-ca` to target namespaces automatically.
- Otherwise, `deploy/install-proctor.sh` (and namespace spawners in `github-agent-runner` / `interactive-coding-kubernetes`) copies `ca.crt` from `agentrunner-egress` Secret `proctor-ca` into each caller namespace as ConfigMap `proctor-ca`.

**Live certificate reload:** `cmd/proctor` loads `--tls-cert` and `--tls-key` via `tls.Config.GetCertificate` (reloading when file mtime/contents change) so 90-day `cert-manager` leaf rotations require no pod restarts.

### 3.2 Split Health/Metrics Listener vs. TLS gRPC Port
In `deploy/proctor-deployment.yaml`, `:8443` currently multiplexes h2c gRPC with plain HTTP `/healthz` and `/metrics` for `h2c.NewHandler`. Because kubelet `httpGet` probes and Prometheus scrapers expect plain HTTP while `:8443` moves to TLS gRPC:

- **`:8443` (`escalation`):** Dedicated TLS gRPC server (`EgressService` only).
- **`:8080` (`health`):** Separate plain HTTP listener (`--health-addr=:8080`, matching `cmd/decision-point`) serving `GET /healthz` and `GET /metrics`.
- `deploy/networkpolicy.yaml` continues exposing only `:8443` through `Service/agentrunner-envoyegress` while permitting kubelet / Prometheus access to `:8080` as needed.

### 3.3 RBAC (`deploy/rbac.yaml`)
- **`ClusterRole/agentrunner-envoyegress-proctor`:** Add:
  ```yaml
  - apiGroups: ["authentication.k8s.io"]
    resources: ["tokenreviews"]
    verbs: ["create"]
  - apiGroups: ["authorization.k8s.io"]
    resources: ["subjectaccessreviews"]
    verbs: ["create"]
  ```
- **New `ClusterRole/agentrunner-envoyegress-approver`:** For in-cluster approver apps (`session-hub`, bots), replacing direct CR write RBAC:
  ```yaml
  apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRole
  metadata:
    name: agentrunner-envoyegress-approver
    labels:
      app.kubernetes.io/name: agentrunner-envoyegress
  rules:
    - apiGroups: ["egress.agentrunner.dev"]
      resources: ["egressgrants"]
      verbs: ["approve", "deny"]
  ```
  (Bind cluster-wide via `ClusterRoleBinding`, or per-sandbox-namespace via `RoleBinding` to scope approval authority to specific namespaces.)
- **`ClusterRole/agentrunner-envoyegress-admin`:** Kept strictly for human break-glass `proctor approve` CLI usage.

### 3.4 NetworkPolicy (`deploy/networkpolicy.yaml`)
Update `deploy/networkpolicy.yaml` ingress on `:8443` to explicitly allow approving app pods/namespaces (e.g., `session-hub`'s namespace/pod selector) alongside runner namespaces, keeping `:8443` restricted to known client namespaces.

### 3.5 Proto Extensions (`proto/egress/v1/egress.proto`)
Extend `EgressService` backward-compatibly (`Approve`/`Deny`, plus optional read/list later if approving UIs shouldn't hold even `get/list` CR RBAC):

```protobuf
service EgressService {
  rpc Resolve(ResolveRequest) returns (ResolveResponse);
  rpc Approve(ApproveRequest) returns (ApproveResponse);
  rpc Deny(DenyRequest) returns (DenyResponse);
}

message ApproveRequest {
  string escalation_ref = 1;     // "<namespace>/<name>"
  string approved_by = 2;        // human operator identity (mandatory)
  int64 ttl_seconds = 3;         // positive, capped at 168h
  repeated string hosts = 4;     // optional override for agentJustifiable
  repeated string admin_hosts = 5; // optional override for adminOnly
  string source = 6;             // optional ticket/comment provenance ref
}

message ApproveResponse {
  string escalation_ref = 1;
  bool already_approved = 2;     // idempotent/diagnostic signal on repeat
}

message DenyRequest {
  string escalation_ref = 1;     // "<namespace>/<name>"
  string denied_by = 2;          // human operator identity (mandatory)
  string reason = 3;             // optional denial note / source ref
}

message DenyResponse {
  string escalation_ref = 1;
}
```

### 3.6 Binary Flags
> **Naming constraint:** `deploy/manifests_test.go` (`TestSettledContractNoDrift`) forbids the legacy sidecar-audience flag name across `deploy/` and `images/`. Use **`--auth-audience`** for `proctor`'s `TokenReview` audience flag so the settled enforcement contract stays unambiguous.

- **`cmd/proctor serve`:**
  - `--health-addr` (default `:8080`): plain HTTP `/healthz` and `/metrics` listener.
  - `--tls-cert`, `--tls-key`: TLS certificate and key paths for `:8443` (mandatory whenever `--auth-mode=required` or `Approve`/`Deny` are enabled).
  - `--auth-mode` (`off` | `optional` | `required`, default `off` initially, switching to `required` in Stage 6).
  - `--auth-audience` (default `agentrunner-egress-proctor`).
- **`cmd/decision-point`:**
  - `--proctor-ca`: path to CA bundle (`ca.crt`) used to verify `proctor`'s TLS certificate.
  - `--proctor-token`: path to projected JWT (`token`) attached as Bearer auth on `Resolve`.

---

## 4. Staged Implementation Plan

Implement as 6 small, single-concern PRs (staying within CI automerge size caps; note `deploy/**` and `config/crd/**` PRs require human review per `.github/automerge-policy.json`):

1. **Stage 1 — Split health port + TLS on `proctor` (`cmd/proctor`, `deploy/cert-manager.yaml`)**
   - Move `/healthz` and `/metrics` in `cmd/proctor serve` onto `--health-addr=:8080`.
   - Add live-reloading TLS (`--tls-cert`, `--tls-key`) for `:8443` while preserving plaintext h2c when unset (migration bridge).
   - Add `deploy/cert-manager.yaml` and wire optional cert-manager/CA steps in `deploy/install-proctor.sh`.
   - Update `deploy/proctor-deployment.yaml` probes to `:8080`.

2. **Stage 2 — `internal/auth` (`TokenReview` + `SubjectAccessReview`)**
   - Implement gRPC unary interceptor validating Bearer JWTs via Kubernetes `TokenReview` (`audiences: [aud]`), plus `SubjectAccessReview` helper (`CheckVerb(ctx, user, group, resource, namespace, name, verb)`).
   - Include a short TTL (≤ 60s), positive-only in-memory cache keyed by token SHA-256 / `(user, verb, namespace, name)` — **never** cache failures or API errors, and always fail closed on kube-apiserver errors.
   - Wire `--auth-mode=off|optional|required` and `--auth-audience` into `cmd/proctor serve`.
   - Add `tokenreviews` and `subjectaccessreviews` (`create`) rules to `ClusterRole/agentrunner-envoyegress-proctor` in `deploy/rbac.yaml`.

3. **Stage 3 — Authenticated `Resolve` from `decision-point`**
   - Extend `internal/proctorsrv.DialProctor` and `cmd/decision-point` with `--proctor-ca` and `--proctor-token` (`PerRPCCredentials` re-reading the token file for kubelet rotation).
   - In `proctor`'s `Resolve` handler, when caller auth is present (always when `--auth-mode=required`), verify `req.Namespace`/`req.ServiceAccount` match the `TokenReview`-verified ServiceAccount (returning `PermissionDenied` on mismatch).
   - Update `deploy/decision-point.yaml` and `deploy/smoke-test/gke-smoke-test.yaml` with the `proctor-token` and `proctor-ca` mounts.

4. **Stage 4 — `Approve` and `Deny` RPCs on `proctor`**
   - Update `proto/egress/v1/egress.proto`, run `just proto-gen` and `just proto-breaking BASE="main"`.
   - Add `Approver.Deny` in `internal/intake/approve.go` alongside `Approver.Approve` (reusing the same `pending → denied` CEL/validation path and commit-then-notify audit trail).
   - Wire `Approve`/`Deny` RPC handlers behind `SubjectAccessReview` checks for custom verbs `approve`/`deny` on `egress.agentrunner.dev/egressgrants`.
   - **Hard fail-closed gate:** Refuse to start (and return `FailedPrecondition` at runtime) for `Approve`/`Deny` unless TLS is enabled **and** `--auth-mode=required`.
   - Add `ClusterRole/agentrunner-envoyegress-approver` in `deploy/rbac.yaml` and `session-hub` ingress rule notes in `deploy/networkpolicy.yaml`.

5. **Stage 5 — Exported Go client (`pkg/proctorclient`) for external apps**
   - Provide a minimal, stable Go client wrapper (`Dial(ctx, addr, caFile, tokenFile)` + `Approve` / `Deny` / `Resolve` typed wrappers) so `interactive-coding-kubernetes` (`session-hub`) can call `EgressService` over TLS + rotating SA token without duplicating gRPC/TLS/credential boilerplate.

6. **Stage 6 — Enforce TLS + auth everywhere and close `#33`**
   - Set `--tls-cert`, `--tls-key`, and `--auth-mode=required` in `deploy/proctor-deployment.yaml` and `deploy/install-proctor.sh`.
   - Remove the plaintext dial fallback from `internal/proctorsrv.DialProctor` (`decision-point` requires `--proctor-ca` and `--proctor-token` whenever `--proctor-address` is set).
   - Update `docs/ARCHITECTURE.md` and `README.md`, and close [#33](https://github.com/wrossmorrow/agentrunner-envoyegress/issues/33).

---

## 5. Cluster Adoption & Zero-Downtime Rollout Runbook

Follow this order across `agentrunner-envoyegress`, `github-agent-runner`, and `interactive-coding-kubernetes`:

1. **Provision PKI in `agentrunner-egress`:**
   - Apply `deploy/cert-manager.yaml` and wait for `Certificate/proctor-tls` (`Ready=True`).
   - Distribute `proctor-ca` (`ca.crt`) ConfigMap to runner namespaces, `egress-smoke-test`, and the `session-hub` namespace.
2. **Cut over `:8443` from h2c to TLS (`--auth-mode=optional` bridge):**
   - *Recommended direct cutover:* Because `EgressService/Resolve` is fail-open (existing static allowlists and cached `EgressGrant` CRs continue working locally in `decision-point` even while `Resolve` is unreachable), deploy Stage 3 `proctor` with TLS enabled on `:8443`, health on `:8080`, and `--auth-mode=optional`.
   - *(Optional zero-drop alternative if you want zero rejected escalations during rollout: temporarily bind TLS on `:8444` alongside h2c `:8443`, migrate callers to `:8444`, then move TLS back to `:8443` and drop h2c.)*
3. **Roll runner and sandbox templates:**
   - Update `github-agent-runner` and `interactive-coding-kubernetes` pod specs to mount `proctor-ca` + projected `proctor-token` (`audience: agentrunner-egress-proctor`) **only into the `decision-point` container** and pass `--proctor-ca` + `--proctor-token`.
   - Confirm in `proctor` logs/metrics that unauthenticated `Resolve` calls have dropped to zero.
4. **Lock down `proctor` (`--auth-mode=required`):**
   - Switch `deploy/proctor-deployment.yaml` to `--auth-mode=required` (activating `Approve`/`Deny` and rejecting unauthenticated `Resolve`).
5. **Migrate `session-hub` (approver):**
   - Mount `proctor-ca` + `proctor-token` in `session-hub`, bind `ClusterRole/agentrunner-envoyegress-approver` (or per-namespace `RoleBinding`s) to `session-hub`'s ServiceAccount, and permit `session-hub` ingress on `:8443` in `deploy/networkpolicy.yaml`.
   - Switch `session-hub` approvals/denials to call `EgressService.Approve` / `Deny` via `pkg/proctorclient`.
   - Revoke any direct `egressgrants` write RBAC from `session-hub` (leaving only read-only `get/list/watch` if needed for UI display, or none once a `ListPending` RPC is added).
6. **Verify end-to-end:**
   - Run `bash deploy/smoke-test/smoke-test.sh`.
   - Run a negative authz check: invoke `EgressService.Approve` using a `decision-point` pod's `proctor-token` and verify `proctor` returns `PermissionDenied`.

---

## 6. Security Invariants & Operational Pitfalls

- **`Approve`/`Deny` never run unauthenticated:** Both startup validation and the RPC handlers themselves must refuse `Approve`/`Deny` unless TLS is configured and `--auth-mode=required`.
- **Token separation:** `proctor-token` uses `audience: agentrunner-egress-proctor`; `kube-api-token` uses the Kubernetes API default audience. Never combine them into one token file, and never mount either in the agent container.
- **Certificate rotation:** Always load cert/key pairs dynamically (`GetCertificate`) on `proctor`, and re-read `proctor-ca` / `proctor-token` on dial or per RPC on callers (`PerRPCCredentials`) so `cert-manager` 90-day renewals and kubelet 1-hour token rotations never wedge connections.
- **Cache discipline:** If caching `TokenReview` or `SubjectAccessReview` results to keep kube-apiserver QPS low under retry storms, keep TTL ≤ 60s and cache **allow-only (`authenticated: true` / `allowed: true`)**, keyed on a SHA-256 digest of the token (never store raw tokens in memory/logs). API errors and denials must never be cached.
- **Automerge policy reminder:** Changes under `deploy/**` and `config/crd/**` are blocked by `.github/automerge-policy.json` and require human review (`needs-human`).
