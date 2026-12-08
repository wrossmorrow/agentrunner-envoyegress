# Multi-stage build for the decision-point image (cmd/decision-point): the
# Envoy ext_proc server deployed as a per-runner sidecar. The central
# proctor is a separate binary — see ../proctor/Dockerfile. Same shape as
# the proctor image: pinned base images, non-root final user, no package
# manager in the final stage.
FROM golang:1.26-bookworm AS build

WORKDIR /src
COPY go.mod go.sum ./
COPY internal/ internal/
COPY cmd/ cmd/
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" \
    -o /out/decision-point ./cmd/decision-point

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/decision-point /decision-point
USER nonroot:nonroot
ENTRYPOINT ["/decision-point"]