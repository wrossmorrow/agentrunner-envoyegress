**NOTE:** This was successful, and further updates will land directly in https://github.com/wrossmorrow/github-agent-runner

# agentrunner-envoyegress

Fail-closed, two-role network egress controls for Kubernetes agent pods (Go 1.26). Each runner pod pairs an Envoy explicit forward proxy with a per-pod `decision-point` (`ext_proc`) sidecar that evaluates static allowlists and watched `EgressGrant` custom resources (`egress.agentrunner.dev/v1alpha1`) locally, while a central `proctor` control plane owns escalation intake, `/egress-request` comment intake, and human-approved grant writes against the Kubernetes API.

- Architecture & protocol spec: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- Kubernetes manifests & RBAC runbook: [`deploy/README.md`](deploy/README.md)
- Envoy & SDK version pins: [`docs/CONFORMANCE.md`](docs/CONFORMANCE.md)

## Architecture

```text
Runner Pod                                     Central Control Plane (agentrunner-egress)
+-----------------------------------------+    +------------------------------------------+
| agent container                         |    | proctor (cmd/proctor)                    |
|   HTTP_PROXY / HTTPS_PROXY              |    |   :8443 TLS gRPC EgressService           |
|   -> http://127.0.0.1:10000             |    |   (auth-mode=required)                    |
|         |                               |    |   :8080 /healthz, /metrics               |
|         |                               |    |   pending-CR reaper                      |
|         v                               |    |   proctor approve / watch-comments       |
| envoy sidecar                           |    +------------------------------------------+
|   127.0.0.1:10000                       |          ^                       |
|   CONNECT + dynamic_forward_proxy       |          | TLS gRPC Resolve  | CR writes
|         | ext_proc (gRPC/h2c) via UDS   |          | (escalation      | (single source
|         v                               |          |  intake)          |  of truth)
| decision-point sidecar                  |          |                       v
|   (cmd/decision-point)                  |    +------------------------------------------+
|   /var/run/decision-point/extproc.sock  |    | Kubernetes API                           |
|   :8080 /healthz                        |    |   EgressGrant CRs                        |
|   read-only namespace EgressGrant watch +--->|   (egress.agentrunner.dev/v1alpha1)      |
+-----------------------------------------+    +------------------------------------------+
```

The system splits responsibilities across two binaries in one Go module:

- **`cmd/proctor` (central control plane):** Runs the `EgressService/Resolve` gRPC intake server on `:8443` as a TLS-only listener with `--auth-mode=required` caller authentication (issue #93, closing #33), `/healthz` + `/metrics` on the dedicated `:8080` health listener (issue #86; the pre-#93 `:8443` migration-bridge copies are removed), the pending-escalation reaper, the `proctor approve` CLI write path, and `proctor watch-comments` for `/egress-request` PR/issue comments. The Kubernetes API is the single source of truth — there is no private proctor-side grant store.
- **`cmd/decision-point` (per-runner sidecar):** Built on `wrossmorrow/envoy-extproc-sdk-go`. Makes **local** allow/deny decisions from static `--allow` rules plus a namespaced `EgressGrant` informer cache — ext_proc is served on the pod-private Unix domain socket `/var/run/decision-point/extproc.sock` (issue #78), with `/healthz` on `:8080` — with a bounded best-effort escalation hold and no per-request dependency on the central proctor for normal allows or denials.

## How it works

- **Explicit forward proxy (no `NET_ADMIN`, no TLS MITM):** Runner containers set `HTTP_PROXY` and `HTTPS_PROXY` to `http://127.0.0.1:10000`. HTTPS clients send `CONNECT <host>:443` before the TLS handshake; Envoy checks the claimed `:authority` via `ext_proc`, then hops the tunnel through the `tls_inspect` → `sni_ext_proc` internal listeners so `decision-point` re-checks the real TLS SNI **before** `dynamic_forward_proxy` resolves DNS or dials upstream (defeating domain fronting and closing non-TLS or missing-SNI tunnels fail-closed). Plain HTTP requests are similarly checked by `ext_proc` before DNS resolution, eliminating `ORIGINAL_DST` host spoofing and preventing denied hosts from triggering upstream DNS lookups.
- **Two-tier local policy evaluation:** Requests are checked against the static `--allow` list (`exact` host or `*.wildcard`; an empty list denies all non-granted hosts) and then against `EgressGrant` CRs matching the pod's downward-API identity (`EGRESS_NAMESPACE`, `EGRESS_SERVICE_ACCOUNT`, `EGRESS_INSTANCE_ID`).
- **Grant lifecycle (`EgressGrant` CRD):** Schema CEL rules enforce a `pending → approved | denied` state machine (transitions only from `pending`). Pending CRs carry an empty `spec.approvedBy` and cannot authorize traffic; `internal/grants.ConvertGrant` fails closed unless `spec.state == "approved"` and `spec.approvedBy` is non-empty. Approved grants anchor TTL at `spec.approvedAt` (`approvedAt + spec.ttl`, mandatory, capped at `168h`), and expiry is re-checked at decision time.
- **Escalation hold & approve-during-hold:** On `EGRESS_GRANT_REQUIRED` or `EGRESS_GRANT_EXPIRED` (when `--proctor-address` is configured), `decision-point` opens a bounded best-effort hold (default `30s`, `--escalation-hold`) while calling `EgressService/Resolve`. The central proctor commits a deterministic pending `EgressGrant` CR first (*commit-then-notify*) and watches for `pending → approved` clamped to the caller's remaining hold deadline. Any allow hint is locally re-validated by `decision-point` against its own watched CR cache before admitting the request; otherwise the caller receives a structured `403` referencing the escalation CR.

## Denial contract

Denied requests return HTTP `403 Forbidden` with body `policy.Decision.DenyBody()` (`REASON: host. guidance.`) and a four-header suite using the project-owned `x-agentrunner-` prefix (Envoy strips `x-envoy-*` headers by default):

- `x-agentrunner-egress-reason` — the denial reason code
- `x-agentrunner-egress-host` — normalized denied host (omitted if empty or unnormalizable, e.g. `EGRESS_HOST_INVALID`)
- `x-agentrunner-egress-escalation` — recorded escalation / denied CR ref (`namespace/name`), set only when recorded
- `x-agentrunner-egress-guidance` — single-line actionable guidance (retry with backoff, post an `/egress-request`, or terminal denial)

> **Client note:** On HTTPS `CONNECT` rejections, standard HTTP clients (`curl`, `git`, Go `net/http`, Python `urllib3`/`requests`) discard the `403` body and report only the status line, while response headers remain inspectable via `curl -v` or proxy hooks. If the `CONNECT` target is allowed but the tunneled TLS SNI is denied inside `sni_ext_proc`, the tunnel closes mid-handshake instead of returning a proxy `403`. Plain HTTP denials preserve both body and headers.

[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) § "Egress denial convention" specifies all **12** ratified reason codes (4 allow codes and 8 deny codes across `internal/policy` and `internal/proctor`), the wire contract, and the `/egress-request` comment format.

## Envoy filter configuration

[`deploy/envoy/proctor-bootstrap.yaml`](deploy/envoy/proctor-bootstrap.yaml) configures `envoy.filters.http.ext_proc` before `envoy.filters.http.dynamic_forward_proxy` and `router` using this filter block (verbatim):

```yaml
- name: envoy.filters.http.ext_proc
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor
    grpc_service:
      envoy_grpc:
        cluster_name: decision-point
      timeout: 45s
    message_timeout: 45s
    processing_mode:
      request_header_mode: SEND
      response_header_mode: SKIP
      request_body_mode: NONE
      response_body_mode: NONE
      request_trailer_mode: SKIP
      response_trailer_mode: SKIP
    failure_mode_allow: false
    metadata_options:
      receiving_namespaces:
        untyped:
          - egress
```

Key bootstrap invariants:

- **`cluster_name: decision-point`:** Targets `pipe: /var/run/decision-point/extproc.sock` (the pod-private Unix domain socket from issue #78 — no loopback TCP listener) with `STATIC` load assignment and h2c spelled via `typed_extension_protocol_options` (`extension_protocol_options.http2_protocol_options: {}`, the non-deprecated form).
- **`timeout: 45s` / `message_timeout: 45s`:** Must exceed `--escalation-hold` (`30s` default) with margin so escalation holds never degrade into `504` gateway timeouts.
- **Header-only enforcement:** Body modes use `NONE` and header/trailer skip modes use `SKIP`; `failure_mode_allow: false` ensures sidecar errors fail closed.
- **Filter ordering & DNS cache:** `ext_proc` runs before `dynamic_forward_proxy` in both HCMs (`egress` and `sni_ext_proc`), and both `dynamic_forward_proxy` filters share the identical `dns_cache_config` (`egress-dns-cache`, `V4_ONLY`) with `dynamic_forward_proxy_cluster`.

## Operator CLI & `/egress-request` workflow

```bash
# Central proctor gRPC escalation server, /healthz + /metrics, and reaper (serve is default)
proctor serve [--addr :8443] [--health-addr :8080] [--pending-ttl 24h] [--reap-interval 1h] \
  [--approval-wait 25s] [--resolve-concurrency 32] [--kubeconfig path]

# Approve a pending escalation or /egress-request CR (TTL capped at 168h)
proctor approve --escalation <namespace>/<name> --ttl <dur> --approved-by <operator> \
  [--host <h>]... [--admin-host <h>]... [--source <ref>] [--kubeconfig path]

# Watch GitHub PR/issue comments for `/egress-request <host> <ttl> <reason>`
# Reads token from $GITHUB_TOKEN or $GH_TOKEN (deliberately no --github-token flag)
proctor watch-comments --repo <owner>/<name> [--repo ...] --namespace <ns> \
  [--service-account <sa>] [--interval 1m] [--github-api-url <url>] [--kubeconfig path]

# Per-runner decision-point sidecar
decision-point [--allow <host-or-wildcard>]... [--server-options <yaml>] \
  [--proctor-address <host:port>] [--escalation-hold 30s] [--escalation-hold-limit 8] \
  [--health-addr :8080] [--namespace <ns>] [--service-account <sa>] [--instance-id <id>]
```

For `decision-point`, `--namespace`, `--service-account`, and `--instance-id` fall back to the downward-API environment variables `EGRESS_NAMESPACE`, `EGRESS_SERVICE_ACCOUNT`, and `EGRESS_INSTANCE_ID` respectively.

To request access asynchronously from a pull request or issue comment, post:

```text
/egress-request <host> <ttl> <reason>
```

## Deployment & smoke testing

Published multi-arch container images on GHCR:

- `ghcr.io/wrossmorrow/agentrunner-envoyegress-proctor`
- `ghcr.io/wrossmorrow/agentrunner-envoyegress-decision-point`

`deploy/proctor-deployment.yaml` uses `imagePullPolicy: IfNotPresent`, so prefer explicit `sha-<commit>` tags when upgrading.

### Install or upgrade the central proctor

```bash
git fetch origin main
just deploy-proctor                  # injects sha-<7-char origin/main> by default
# or explicitly:
bash deploy/install-proctor.sh sha-<commit>
```

[`deploy/install-proctor.sh`](deploy/install-proctor.sh) applies the `EgressGrant` CRD, RBAC, `NetworkPolicy` (auto-discovering the cluster API server IP/port unless `API_SERVER_CIDR`/`API_SERVER_PORT` are set), `Service`, and `Deployment` in settled order and waits for rollout.

### End-to-end GKE Autopilot smoke test

```bash
bash deploy/smoke-test/smoke-test.sh
```

[`deploy/smoke-test/smoke-test.sh`](deploy/smoke-test/smoke-test.sh) installs/upgrades the central proctor, launches the smoke-test pod in `egress-smoke-test`, verifies static allow (`https://pypi.org`), plain HTTP and HTTPS `CONNECT` escalation denials (`example.com`), domain-fronted SNI denial (`CONNECT pypi.org` with mismatched SNI) and non-TLS `CONNECT` tunnel closure, pending `EgressGrant` discovery, `proctor approve`, and post-approval access. See [`deploy/README.md`](deploy/README.md) for full manifest and RBAC details.

## Repository layout

| Path | Purpose |
| --- | --- |
| `cmd/proctor` | Central control-plane binary (`serve`, `approve`, `watch-comments`) |
| `cmd/decision-point` | Per-runner Envoy `ext_proc` sidecar binary |
| `config/crd/` | `EgressGrant` CRD (`egress.agentrunner.dev/v1alpha1`) with CEL state-machine and TTL rules |
| `proto/egress/v1/`, `gen/` | Buf-managed `EgressService` protobuf schema and generated Go stubs |
| `internal/policy` | Host normalization, static allowlist evaluation, `DenyBody`, and reason codes |
| `internal/proctor` | Pure decision core (static allowlist + bounded `EgressGrant` evaluation, `NewGrant` invariants) |
| `internal/grants` | Kubernetes informer cache and fail-closed `ConvertGrant` mapper |
| `internal/proctorsrv` | `extproc.RequestProcessor` implementation, escalation hold, local cache re-validation, `DialProctor` |
| `internal/intake` | `EgressService/Resolve` intake server, `Approver`, `/egress-request` GitHub watcher, pending-CR reaper |
| `internal/healthz` | `/healthz` HTTP listener shared by both binaries |
| `deploy/` | Kubernetes manifests, [`envoy/proctor-bootstrap.yaml`](deploy/envoy/proctor-bootstrap.yaml), [`install-proctor.sh`](deploy/install-proctor.sh), [`smoke-test/`](deploy/smoke-test/smoke-test.sh), `manifests_test.go`, and [`README.md`](deploy/README.md) |
| `images/` | Multi-stage, distroless, non-root Dockerfiles (`USER 65532`) for `proctor` and `decision-point` |
| `docs/` | [`ARCHITECTURE.md`](docs/ARCHITECTURE.md) and [`CONFORMANCE.md`](docs/CONFORMANCE.md) |

## Security posture & current limitations

- **Fail-closed enforcement, fail-open recording:** Missing or invalid hosts, unsynced or unreachable grant caches, pending/denied/expired CRs, and sidecar failures (`failure_mode_allow: false` / `AbortOnProcessorFailure: true`) always deny. Audit logging and intake notifications fail open so sink outages never stall or bypass enforcement.
- **Authenticated `Resolve` channel ([#33](https://github.com/wrossmorrow/agentrunner-envoyegress/issues/33), closed by [#93](https://github.com/wrossmorrow/agentrunner-envoyegress/issues/93)):** the `decision-point → proctor` `EgressService/Resolve` channel is mandatorily authenticated: `DialProctor` refuses plaintext dials and always dials TLS (pinned CA via `--proctor-ca`) with a projected ServiceAccount bearer (`--proctor-token`, audience `agentrunner-egress-proctor`), and the proctor serves `:8443` as TLS gRPC only with `--auth-mode=required` (TokenReview). Enforcement still never rides the channel: `decision-point` treats any `Allowed=true` response as an advisory hint only and re-validates locally against its own Kubernetes `EgressGrant` informer cache before admitting traffic.
- **Packaging ([#45](https://github.com/wrossmorrow/agentrunner-envoyegress/issues/45)):** Deployment uses raw Kubernetes manifests and `deploy/install-proctor.sh`; Helm chart packaging is tracked separately.

## Development & verification

```bash
just check              # fmt-check, proto-lint, proto-fmt-check, vet, build, go test -race -shuffle=on -count=1 ./...
just validate           # alias for check
just validate-envoy     # validate extracted deploy/envoy/proctor-bootstrap.yaml via envoy --mode validate (ENVOY_BIN, PATH, or Docker)
just lint-docker        # hadolint over images/proctor/Dockerfile and images/decision-point/Dockerfile
just lint-workflows     # actionlint over .github/workflows/*.yml
just proto-gen          # regenerate gen/ from proto/ via buf (run manually after proto edits)
just proto-breaking     # buf breaking check against BASE="main"
just containerize       # build both container images (or containerize-proctor / containerize-decision-point)
```

## License

Apache License 2.0 — see [LICENSE](LICENSE), matching the sibling `github-agent-runner` repository.
