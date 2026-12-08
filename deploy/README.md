# Deployment runbook — agentrunner-envoyegress

Kubernetes-facing manifests for the two-role egress system: the `EgressGrant`
CRD, RBAC for the three trust domains, a restrictive NetworkPolicy for the
central proctor, the central-proctor Deployment/Service, the
Envoy bootstrap template, and the decision-point reference manifest. See
`../docs/ARCHITECTURE.md` for the settled topology (central `cmd/proctor` +
per-runner `cmd/decision-point` sidecar) and the settled contract: ext_proc /
escalation port **8443**, no sidecar-audience flag (identity comes from the
pod's own ServiceAccount), `/healthz` on `:8080` served by both binaries.

> These paths (`config/crd/**`, `deploy/**`, `images/**`) are
> automerge-blocked per `.github/automerge-policy.json`; changes here require
> human review (`needs-human`).

## Components

| File | Purpose |
| --- | --- |
| `../config/crd/egress.agentrunner.dev_egressgrants.yaml` | `EgressGrant` CRD (`egress.agentrunner.dev/v1alpha1`) |
| `rbac.yaml` | Namespace + ServiceAccounts + RBAC (decision-point read-only, proctor grant writer, admin write path) |
| `networkpolicy.yaml` | Central-proctor policy: no ingress (it serves no pod-facing port), egress DNS + API server |
| `proctor-deployment.yaml` | Central proctor Deployment (skeleton: `/healthz` only; projected SA token, hardened securityContext) |
| `proctor-service.yaml` | ClusterIP Service on 8443 — future escalation-gRPC surface (session B); no ready endpoints until the server lands |
| `decision-point.yaml` | **Reference only, not installed**: the decision-point sidecar shape agentrunner's envoyEgress render emits (session C) |
| `envoy/proctor-bootstrap.yaml` | Envoy bootstrap template: ext_proc → local decision-point sidecar on `127.0.0.1:8443`, baked SNI fallback |
| `../images/proctor/Dockerfile` | Central proctor image (`./cmd/proctor`), multi-stage, distroless, non-root |
| `../images/decision-point/Dockerfile` | Decision-point image (`./cmd/decision-point`), same shape |

## Trust domains

- **Decision-point enforcement plane** (SA `decision-point`, sidecar in
  runner pods): namespaced `get/list/watch` on `egressgrants` — nothing else,
  no CR write verbs. It watches EgressGrant CRs in its own namespace only
  (the grant scope key is the pod's own downward-API identity); its local
  decision cache is fed by watching grants; an unsynced cache denies (fail
  closed) and expiry is re-checked at decision time, but revocation lags
  until the watch observes it. RBAC in `rbac.yaml` ships the reference
  Role/RoleBinding in `agentrunner-egress`; the agentrunner render must
  replicate the SA + Role + RoleBinding into each runner namespace.
  No `tokenreviews`: caller identity is the pod's own ServiceAccount, not a
  TokenReview of a sidecar-audience token.
- **Central proctor / grant writer** (SA `agentrunner-egress/proctor`):
  full CRUD + `status` writes on `egressgrants`, cluster-scoped (grants are
  written in runner namespaces). The admin write path below validates
  invariants before these writes; there is no private grant store.
- **Admin write path** (SA `agentrunner-egress/egress-admin`): `create/update/patch`
  on `egressgrants` only. No watch on runtime config, no pod access. Bind only
  to human/automation identities holding admin credentials; never to `proctor`
  or `decision-point`.
  The admin role is a **ClusterRole** on purpose: an `EgressGrant` authorizes
  the namespace its object lives in (the core compares the grant's namespace
  selector to the caller's namespace; empty = wildcard, and the CRD `spec`
  has no namespace field), so a namespaced Role in `agentrunner-egress` could
  only ever create grants for callers in `agentrunner-egress` — which contains
  no agent workloads. Runner namespaces are unknown at manifest time, so the
  shipped binding shape must be cluster-scoped. If your policy requires
  tighter scoping, replace the admin `ClusterRole`/`ClusterRoleBinding` in
  `rbac.yaml` with a per-runner-namespace `Role`/`RoleBinding` (same
  create/update/patch verbs) — that per-namespace binding step is then
  mandatory for each runner namespace, otherwise grants created in
  `agentrunner-egress` will silently never match a caller there. The failure
  mode is fail-closed (no matching grant = deny), never a bypass.
  (The decision-point Role is deliberately namespaced and read-only — that
  split does not apply to write paths.)

## Admin write-path rules (binding)

These rules govern the admin service code as it lands (they should appear as
doc comments on the admin service package):

1. **Validate, then write the CR — only the CR.** The admin path validates
   invariants (TTL within bounds, host membership in the correct list —
   agent-justifiable vs. admin-only — provenance present) and then writes the
   `EgressGrant` CR. **The Kubernetes API is the single source of truth for
   grants. No private grant store, no cache-as-authority.** A successful `apply`
   of the CR *is* the commit.
2. **Grant-commit-then-notify ordering.** No network calls (Slack/email/webhook
   notification, audit shipping) inside the same transaction as the CR write.
   Notification and audit are separately recorded outcomes that may fail
   independently of the grant; they are never a precondition for the grant
   existing. Handle process death between commit and notify: the audit record
   is written after a successful commit and its failure does not roll back or
   withhold the grant. Audit shipping stays **fail-open** (repo invariant);
   enforcement stays **fail-closed**.
3. **Host list discipline.** Hosts an agent may justify come only from
   `spec.hosts.agentJustifiable` (via the `/egress-request` flow). Hosts in
   `spec.hosts.adminOnly` require admin provenance (`requestedBy`,
   `approvedBy`) and admin credentials — the admin path must reject
   admin-only hosts on a non-admin write, and the CRD keeps the two lists
   separate so this is auditable from the CR alone.

## Install order

```sh
kubectl apply -f ../config/crd/egress.agentrunner.dev_egressgrants.yaml
kubectl apply -f rbac.yaml
# REQUIRED GATE: edit networkpolicy.yaml first — the API server egress
# ipBlock ships as the unroutable documentation placeholder 192.0.2.1/32
# (RFC 5737 TEST-NET-1). Applied unedited it fails closed (the proctor
# reaches no API server, grant writes fail). Set it to your cluster's actual
# control-plane/API load-balancer CIDR before applying.
kubectl apply -f networkpolicy.yaml
kubectl apply -f proctor-service.yaml -f proctor-deployment.yaml
# decision-point.yaml is a reference manifest (the agentrunner render's
# sidecar shape, session C) — do NOT apply it to agentrunner-egress; runner
# namespaces get their own SA/Role/RoleBinding replicas + the sidecar.
```

## Smoke tests

A valid grant (expect accepted):

```sh
kubectl create -f - <<'EOF'
apiVersion: egress.agentrunner.dev/v1alpha1
kind: EgressGrant
metadata:
  name: smoke-test
  namespace: default
spec:
  ttl: "15m"
  requestedBy: "octocat"
  reason: "smoke test"
  hosts:
    agentJustifiable:
      - "registry.npmjs.org"
EOF
```

Negative checks (documented expected results):

```sh
# 1. Missing TTL is rejected by the API server (schema-level required).
kubectl create -f - <<'EOF' 2>&1 | grep -q 'spec.ttl' && echo PASS || echo FAIL
apiVersion: egress.agentrunner.dev/v1alpha1
kind: EgressGrant
metadata:
  name: no-ttl
  namespace: default
spec:
  requestedBy: "octocat"
  reason: "no ttl"
  hosts:
    agentJustifiable:
      - "registry.npmjs.org"
EOF

# 2. Zero or >168h TTL is rejected (CEL: positive, capped).
kubectl create -f - <<'EOF' 2>&1 | grep -q 'spec.ttl' && echo PASS || echo FAIL
apiVersion: egress.agentrunner.dev/v1alpha1
kind: EgressGrant
metadata:
  name: no-expiry
  namespace: default
spec:
  ttl: "0s"
  requestedBy: "octocat"
  reason: "no expiry"
  hosts:
    agentJustifiable:
      - "registry.npmjs.org"
EOF

# 3. Decision-point SA: read grants, cannot write.
kubectl auth can-i watch egressgrants.egress.agentrunner.dev \
  --as system:serviceaccount:agentrunner-egress:decision-point   # expect: yes
kubectl auth can-i create egressgrants.egress.agentrunner.dev \
  --as system:serviceaccount:agentrunner-egress:decision-point   # expect: no
kubectl auth can-i update egressgrants.egress.agentrunner.dev \
  --as system:serviceaccount:agentrunner-egress:decision-point   # expect: no

# 4. Proctor SA (grant writer): can write (cluster-scoped).
kubectl auth can-i create egressgrants.egress.agentrunner.dev \
  --as system:serviceaccount:agentrunner-egress:proctor          # expect: yes
kubectl auth can-i delete egressgrants.egress.agentrunner.dev \
  --as system:serviceaccount:agentrunner-egress:proctor          # expect: yes

# 5. Admin SA: can write (cluster-scoped), cannot watch/list.
kubectl auth can-i create egressgrants.egress.agentrunner.dev \
  --as system:serviceaccount:agentrunner-egress:egress-admin   # expect: yes
kubectl auth can-i watch egressgrants.egress.agentrunner.dev \
  --as system:serviceaccount:agentrunner-egress:egress-admin   # expect: no
kubectl auth can-i list egressgrants.egress.agentrunner.dev \
  --as system:serviceaccount:agentrunner-egress:egress-admin   # expect: no
```

## Caller identity

The decision point **is** the runner pod's sidecar, so the
`{namespace, ServiceAccount}` grant-scope key comes from the pod's own
ServiceAccount (downward API / config) — no TokenReview on the hot path.
TokenReview is dropped from RBAC entirely until a future threat model needs
per-request identity proof. The NetworkPolicy in the runner namespace (the
agentrunner render's job) is the outer layer; unresolved identity always
denies (fail closed).

## Notes

- The proctor's own ServiceAccount token (for API grant writes) is projected
  without a custom audience so the kube-apiserver accepts it; there is no
  sidecar-audience token story on the deployment side. See comments in
  `proctor-deployment.yaml`.
- `deploy/proctor-deployment.yaml` runs the current `./cmd/proctor` skeleton
  (`/healthz` only) as `ghcr.io/wrossmorrow/agentrunner-envoyegress-proctor:0.0.0`;
  grant writes and escalation intake wire up in session B work items.
  `images/proctor/Dockerfile` builds `./cmd/proctor`; the ext_proc server is
  `images/decision-point/Dockerfile` building `./cmd/decision-point`.
- Manifests are validated in review with `kubeconform -strict -summary
  config/crd/ deploy/` when available; CEL rules are skipped by
  `kubectl apply --dry-run=client`.