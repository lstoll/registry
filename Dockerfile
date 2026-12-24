# syntax=docker/dockerfile:1

# Compile natively on the build machine and cross-compile for the target, so
# building amd64 on an arm64 Mac needs no emulation.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS builder
ARG TARGETOS TARGETARCH
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/registry ./cmd/registry

FROM alpine:3.21
RUN apk --no-cache add ca-certificates tzdata
COPY --from=builder /out/registry /usr/local/bin/registry

EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/registry"]
