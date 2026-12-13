# envoyegress-proctor

Helm chart for the **central proctor** (`cmd/proctor`) of
[agentrunner-envoyegress](https://github.com/wrossmorrow/agentrunner-envoyegress):
the escalation-intake control plane that commits `EgressGrant` CRs, serves
`EgressService/Resolve` as **TLS gRPC on :8443 with mandatory TokenReview
auth** (issue #93 closing #33), and reaps lapsed pending escalations.

This chart **mirrors** the settled reference manifests under `deploy/`
(`proctor-deployment.yaml`, `rbac.yaml`, `networkpolicy.yaml`,
`proctor-service.yaml`, `cert-manager.yaml`); the defaults reproduce the
reference-manifest behavior. `deploy/` + `deploy/install-proctor.sh` remain
the operational source of truth until this chart has proven successful
usage (issue #45 decision — chart-canonical migration is a follow-up).

Deliberately **not** in this chart (issue #106 scope): the decision-point
sidecar (agentrunner renders it per-pod; `deploy/decision-point.yaml` stays
reference-only), the Envoy bootstrap, and `smoke-test/` manifests.

> **NOTE:** `charts/**` is in `.github/automerge-policy.json` `blockedPaths`
> — changes here require human review by design.

## Prerequisites (mandatory, in order)

1. **CRD** — the chart does not ship a `crds/` directory (Helm `crds/` never
   upgrades; v1alpha1 CEL churn). Apply the CRD with `kubectl` first:

   ```sh
   kubectl apply -f config/crd/egress.agentrunner.dev_egressgrants.yaml
   ```

2. **cert-manager** installed in the cluster (cluster prerequisite, matching
   `deploy/install-proctor.sh`). The chart's PKI (`pki.enabled=true`, the
   default) issues the serving leaf `Certificate/proctor-tls` that the
   Deployment mounts. There is **no plaintext path** — do not install the
   proctor without cert-manager unless you provide `Secret/proctor-tls`
   out of band (`pki.enabled=false`).

3. **API server CIDR** — `apiServerCidr` defaults to an unroutable
   placeholder (`192.0.2.1/32`) that **fails closed**: applied unedited the
   proctor cannot reach the Kubernetes API and grant writes fail (deny by
   absence). Set it to your cluster's control-plane/API load-balancer CIDR
   (the installer auto-discovers it — see `API_SERVER_CIDR` in
   `deploy/install-proctor.sh`).

## Install

```sh
helm install agentrunner-egress ./charts/envoyegress-proctor \
  --namespace agentrunner-egress --create-namespace \
  --set image.tag=<pinned-sha-or-release> \
  --set apiServerCidr=<your-api-server-cidr>/32
```

For caller namespaces that need the CA (`ConfigMap/proctor-ca`, key
`ca.crt`, mounted for `--proctor-ca`), list them in
`tlsDistributionNamespaces`; a post-install hook job then copies
`Secret/proctor-ca` into each (mirroring `TLS_DISTRIBUTION_NAMESPACES` in
`deploy/install-proctor.sh`).

## TLS + auth are mandatory

Since issue #93 the escalation channel is mandatorily authenticated
(docs/PROCTOR-AUTH.md §4 Stage 6): the Deployment always renders
`--tls-cert`/`--tls-key` (from `Secret/proctor-tls`) + `--auth-mode=required`,
and the chart offers **no** plaintext or auth-off mode. Callers
(decision-points) must dial with TLS (pinned CA) + a projected SA token with
audience `agentrunner-egress-proctor` (`authAudience`).

### :8080 health/debug listener and monitoring

The :8080 health/debug listener is **not exposed** by the NetworkPolicy by
**default** (issue #95: no any-source 8080 ingress ships — kubelet probes are
host-originated; ensure your CNI exempts them, or liveness/readiness will
fail and stall the rollout, same caveat as `deploy/networkpolicy.yaml`).

If your monitoring stack needs :8080, opt in a **narrowed** rule via
`healthIngress` (issue #124) — the default stays closed. The port is
**hardcoded to 8080** (the Deployment's `--health-addr=:8080`; there is no
port value), and any-source :8080 remains impossible: the render **fails**
with zero peers and with empty/wildcard CIDRs (`""` and any /0 spelling,
e.g. `0.0.0.0/0`, `::/0`, `0.0.0.0/00`).

Enable it for a monitoring namespace:

```sh
helm upgrade --install agentrunner-egress ./charts/envoyegress-proctor \
  --namespace agentrunner-egress \
  --set healthIngress.enabled=true \
  --set 'healthIngress.namespaceSelector.kubernetes\.io/metadata\.name=monitoring'
```

Selector semantics (matching the DNS-rule style): `namespaceSelector` and
`podSelector` are **flat label maps**, wrapped in `matchLabels:` only when
non-empty; setting **both** combines them into **one** peer (namespace *and*
pod must match). Empty selector objects are never emitted — an empty
selector means "match all" in Kubernetes. `podSelector` alone selects pods
in the **release namespace only**. Each `ipBlockCidrs` entry becomes its own
ipBlock peer (a known-CIDR out-of-cluster scraper).

For pod-annotation scraping, point Prometheus at :8080 via the pod-template
passthrough (no template change needed):

```yaml
podAnnotations:
  prometheus.io/scrape: "true"
  prometheus.io/port: "8080"
```

For **ServiceMonitor / Service-DNS scrapers** (monitoring stacks configured
around Services rather than pods), opt in a second, named Service port via
`service.healthDebugPort` (issue #125, default off — the default render
keeps exactly one port, `grpc-escalation/8443`). Like `healthIngress`, the
port is **hardcoded to 8080** (no port value that can drift from
`--health-addr=:8080` / `containerPort: 8080`), and the port is named
`health-debug` — ServiceMonitors select by port name, so the name is
contract. The endpoint is **unauthenticated plain HTTP** (`/healthz` +
`/metrics`), so the Service must stay **ClusterIP**.

The two knobs are **independent**: enabling `service.healthDebugPort`
without a `healthIngress` rule leaves pod-level :8080 ingress blocked by
the default NetworkPolicy — reachable only where the CNI is permissive.
Typical ServiceMonitor setups enable **both**, with
`healthIngress.namespaceSelector` matching the Prometheus namespace:

```sh
helm upgrade --install agentrunner-egress ./charts/envoyegress-proctor \
  --namespace agentrunner-egress \
  --set service.healthDebugPort=true \
  --set healthIngress.enabled=true \
  --set 'healthIngress.namespaceSelector.kubernetes\.io/metadata\.name=monitoring'
```

## Values

| Key | Default | Description |
| --- | --- | --- |
| `nameOverride` | `agentrunner-envoyegress` | Base resource name (mirrors deploy/ manifests). |
| `image.repository` | `ghcr.io/wrossmorrow/agentrunner-envoyegress-proctor` | Proctor image. |
| `image.tag` | `0.0.0` | **Pinned** tag; release promotion moves this pin. Never `latest`. |
| `image.pullPolicy` | `IfNotPresent` | |
| `replicas` | `2` | |
| `resources` | 50m/64Mi → 500m/128Mi | Container resource bounds. |
| `pendingTTL` | `24h` | `--pending-ttl`: TTL stamped on pending escalation CRs (≤ 168h, CEL-capped by the CRD). |
| `reapInterval` | `1h` | `--reap-interval`: how often lapsed pending CRs are reaped; `0s` disables. |
| `resolveConcurrency` | `32` | `--resolve-concurrency`: max in-flight Resolve calls committing CRs. |
| `approvalWait` | `25s` | `--approval-wait`: approve-during-hold watch window; `0s` disables. |
| `authAudience` | `agentrunner-egress-proctor` | `--auth-audience`: TokenReview audience for caller tokens. |
| `apiServerCidr` | `192.0.2.1/32` | **Set this** — fail-closed placeholder until edited (see prerequisites). |
| `apiServerPort` | `443` | API server port for the egress rule. |
| `healthIngress.enabled` | `false` | Opt-in NetworkPolicy ingress rule for the :8080 health/debug listener, narrowed to declared peers (issue #124). Default stays closed (issue #95). Port is hardcoded to 8080 — no port value. |
| `healthIngress.namespaceSelector` / `healthIngress.podSelector` | `{}` / `{}` | Flat label maps, wrapped in `matchLabels:` only when non-empty; both set = one combined peer. `podSelector` alone = release namespace only. Never emitted empty (an empty selector would match all). |
| `healthIngress.ipBlockCidrs` | `[]` | One ipBlock peer per CIDR (out-of-namespace scrapers). `""` and any /0 spelling (e.g. `0.0.0.0/0`, `::/0`, `0.0.0.0/00`) fail the render — any-source :8080 is impossible. |
| `service.healthDebugPort` | `false` | Opt-in named `health-debug` :8080 Service port for ServiceMonitor / Service-DNS scraping (issue #125). Port hardcoded to 8080 (matches `--health-addr=:8080`) — no port value. Independent of `healthIngress`: without a `healthIngress` rule pod-level :8080 ingress stays blocked by the default NetworkPolicy. Endpoint is unauthenticated plain HTTP — the Service must stay ClusterIP. |
| `tlsDistributionNamespaces` | `[]` | Namespaces receiving `ConfigMap/proctor-ca` via a post-install hook job (mirrors `TLS_DISTRIBUTION_NAMESPACES`). |
| `podAnnotations` / `nodeSelector` / `tolerations` | `{}` / `{}` / `[]` | Pod template passthroughs. |
| `serviceAccount.name` | `proctor` | Grant-writer SA. |
| `serviceAccount.adminName` | `egress-admin` | Admin write-path SA + deliberately cluster-scoped get/list + create/update/patch ClusterRole. Bound only to admin-credential identities — never to `proctor`/`decision-point`. `""` skips it. |
| `serviceAccount.approver` | `true` | Unbound-by-default `<name>-approver` ClusterRole (mirrors deploy/rbac.yaml): custom `approve`/`deny` verbs the Approve/Deny RPCs check via SubjectAccessReview (docs/PROCTOR-AUTH.md §3.3). No binding ships — bind it to approver apps explicitly. |
| `pki.enabled` | `true` | cert-manager PKI: bootstrap Issuer → `proctor-ca` CA → `Certificate/proctor-tls`. |
| `caDistribution.image` | `dtzar/helm-kubectl:3.17` + pinned digest | Image for the CA-distribution hook job (needs kubectl + `/bin/sh`). Pinned **by @sha256 digest** (the job holds a token that can read `Secret/proctor-ca`); the digest is required — the render fails without it. Bump tag+digest together or swap for an in-house image. |
| `caDistribution.readyRetries` | `60` | Retries (5s apart) waiting for `Secret/proctor-ca` to be issued (in-container wait budget; the hook Job itself has `backoffLimit: 0`). |

## Verifying locally

```sh
helm lint charts/envoyegress-proctor
helm template agentrunner-egress charts/envoyegress-proctor --namespace agentrunner-egress
```