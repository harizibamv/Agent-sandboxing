# Everything a sandbox host needs except this project's own binaries. Versions are pinned.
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

FROM debian:12-slim
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends ca-certificates nftables runc >/dev/null && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 64100 --no-create-home --shell /usr/sbin/nologin sandboxproxy
COPY --from=gvisor /gvisor/ /usr/local/bin/
COPY --from=node / /opt/sandbox/rootfs/node/
