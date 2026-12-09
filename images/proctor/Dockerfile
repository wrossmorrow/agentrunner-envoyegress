# Multi-stage build for the central proctor image (cmd/proctor): the grant
# writer / escalation-intake skeleton. The ext_proc server is a separate
# binary — see ../decision-point/Dockerfile. Pinned base images, non-root
# final user, no package manager in the final stage.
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
    go build -trimpath -ldflags="-s -w" -o /out/proctor ./cmd/proctor

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/proctor /proctor
# 65532 is the distroless "nonroot" uid/gid; spell it numerically so the
# kubelet can verify non-root under runAsNonRoot: true (a named USER fails
# validation with "image has non-numeric user").
USER 65532:65532
ENTRYPOINT ["/proctor"]