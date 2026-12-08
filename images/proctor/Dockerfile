# Multi-stage build for the proctor image. Pinned base images, non-root final
# user, no package manager in the final stage.
#
# NOTE: ./cmd/decision-point is the ext_proc server (decision-point role per
# docs/ARCHITECTURE.md); this image builds that command.
FROM golang:1.26-bookworm AS build

WORKDIR /src
COPY go.mod doc.go ./
COPY internal/ internal/
COPY cmd/ cmd/
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" \
    -o /out/proctor ./cmd/decision-point

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/proctor /proctor
USER nonroot:nonroot
ENTRYPOINT ["/proctor"]