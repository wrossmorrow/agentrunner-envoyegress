# Conformance notes

Version pins are owned by `envoy-extproc-sdk-go`; this repo references them
rather than restating or vendoring them. See the SDK's `CONFORMANCE.md`
(https://github.com/wrossmorrow/envoy-extproc-sdk-go/blob/v0.4.0/CONFORMANCE.md)
for the authoritative matrix.

## Pins (by reference to the SDK's CONFORMANCE.md)

| Component | Pin | Source of truth |
| :--- | :--- | :--- |
| `github.com/wrossmorrow/envoy-extproc-sdk-go` | `v0.4.0` | SDK `CONFORMANCE.md` § Version Baseline |
| `go-control-plane/envoy` (ext_proc protos) | `v1.37.0` | SDK `go.mod` / `CONFORMANCE.md` |
| `google.golang.org/grpc` | `v1.83.0` | SDK `go.mod` / `CONFORMANCE.md` |
| Envoy runtime | `v1.40-latest` (SDK default; matrix `v1.37`–`v1.40`) | SDK `CONFORMANCE.md` Version Baseline |

## The ext_proc proto pin question (resolved)

We compile against `envoy/service/ext_proc/v3` exactly as delivered by
go-control-plane `v1.37.0` via SDK `v0.4.0`. We do **not** vendor or fork the
protos; we track the SDK's conformance matrix (Envoy v1.37–v1.40) and bump in
lockstep with SDK releases. Any Envoy/SDK upgrade is a coordinated bump of the
SDK pin and its transitive go-control-plane version.