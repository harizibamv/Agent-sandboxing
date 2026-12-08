# All images of this project. Targets: service, host, mirror, host-base (used by the privileged tests).
FROM node:22-alpine AS node
RUN apk del --no-cache apk-tools 2>/dev/null; rm -rf /var/cache/apk /root/.npm /usr/local/share/man; \
    find / -xdev -perm /6000 -type f -exec chmod a-s {} +; \
    mkdir -p /workspace /sbin && : > /etc/machine-id && : > /sbin/sandbox-guest

FROM debian:12-slim AS gvisor
ARG GVISOR_RELEASE=20261228.0
ARG GVISOR_SHA512=4f1d599f3e72167a983111f6754be2915d649c90efba0dcd647b9096a8ba11132ea4a7f0ff956415e1a3315f41ac2e81fe231a8ac588da30cb5089c3a1c0b4a8
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends ca-certificates curl zstd >/dev/null
RUN set -e; cd /tmp; curl -fsSLO https://storage.googleapis.com/gvisor/releases/release/${GVISOR_RELEASE}/x86_64/gvisor.tar.zstd; \
    echo "${GVISOR_SHA512}  gvisor.tar.zstd" | sha512sum -c -; mkdir /gvisor; tar --zstd -xf gvisor.tar.zstd -C /gvisor; \
    rm -f /gvisor/containerd-shim-runsc-v1 /gvisor/gvisor-bin/runsc-metric-server

FROM debian:12-slim AS host-base
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends ca-certificates nftables runc >/dev/null && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 64100 --no-create-home --shell /usr/sbin/nologin sandboxproxy
COPY --from=gvisor /gvisor/ /usr/local/bin/
COPY --from=node / /opt/sandbox/rootfs/node/

FROM golang:1.27-bookworm AS build
WORKDIR /src
COPY apps/backend/go.mod apps/backend/go.sum ./
RUN go mod download
COPY apps/backend/ ./
ENV CGO_ENABLED=0
RUN --mount=type=cache,target=/root/.cache/go-build go build -trimpath -ldflags='-s -w' -o /out/ ./cmd/...
# HOST_RACE=1 builds the host's binary with the race detector, for the end-to-end tests.
ARG HOST_RACE=0
RUN --mount=type=cache,target=/root/.cache/go-build if [ "$HOST_RACE" = 1 ]; then CGO_ENABLED=1 go build -race -o /out/sandbox-host ./cmd/sandbox; else cp /out/sandbox /out/sandbox-host; fi
# The blob directories are shared by group between the API, the worker and the host.
RUN mkdir -p /blobs/input /blobs/log /blobs/artifact && chown -R 64200:64200 /blobs && chmod -R 2770 /blobs && mkdir -m 0755 /ca

FROM scratch AS service
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/sandbox /sandbox
COPY --from=build /blobs /var/lib/sandbox/blobs
USER 64200:64200
ENTRYPOINT ["/sandbox"]

FROM scratch AS mirror
COPY --from=build /out/fake-mirror /fake-mirror
COPY --from=build /out/sandbox /sandbox
COPY --from=build /ca /ca
ENTRYPOINT ["/fake-mirror"]

FROM scratch AS demo
COPY --from=build /out/demo /out/sandbox-probe /
ENTRYPOINT ["/demo"]

FROM host-base AS host
COPY --from=build /out/sandbox-host /usr/local/bin/sandbox
COPY --from=build /out/sandbox-guest /opt/sandbox/rootfs/node/sbin/sandbox-guest
ENTRYPOINT ["/usr/local/bin/sandbox", "host"]
