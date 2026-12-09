# Multi-stage build for the decision-point image (cmd/decision-point): the
# Envoy ext_proc server deployed as a per-runner sidecar. The central
# proctor is a separate binary — see ../proctor/Dockerfile. Same shape as
# the proctor image: pinned base images, non-root final user, no package
# manager in the final stage.
FROM --platform=$BUILDPLATFORM golang:1.26-bookworm AS build
ARG TARGETOS
ARG TARGETARCH

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY internal/ internal/
COPY cmd/ cmd/
COPY gen/ gen/
RUN CGO_ENABLED=0 GOOS="${TARGETOS:-linux}" GOARCH="${TARGETARCH:-$(go env GOARCH)}" \
    go build -trimpath -ldflags="-s -w" -o /out/decision-point ./cmd/decision-point

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/decision-point /decision-point
# 65532 is the distroless "nonroot" uid/gid; spell it numerically so the
# kubelet can verify non-root under runAsNonRoot: true (a named USER fails
# validation with "image has non-numeric user").
USER 65532:65532
ENTRYPOINT ["/decision-point"]