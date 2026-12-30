# syntax=docker/dockerfile:1

# ── Root filesystem ──────────────────────────────────────────────────────────
# Packages are installed here and the result is copied into an empty image
# below, so the final image has a single OS layer. Upgrading in place on top of
# alpine would leave the base layer's original (older, possibly vulnerable)
# libcrypto3/busybox files in the image, where scanners still find them.
FROM alpine:3.25 AS rootfs

# Minimum versions with known fixes. apk refuses to resolve anything older, so
# the build fails instead of shipping a stale package if a mirror lags behind.
# Raise these when a new advisory lands; `apk upgrade` already takes the newest.
ARG MIN_OPENSSL=3.5.10-r0
ARG MIN_BUSYBOX=1.37.0-r32

# ca-certificates for HTTPS certificate verification; curl for the
# healthcheck; tini as PID 1 so any process reparented to it (the healthcheck
# runs through a shell) is reaped instead of accumulating as a zombie.
RUN set -eu; \
    apk upgrade --no-cache; \
    apk add --no-cache \
        ca-certificates curl tini \
        "libcrypto3>=${MIN_OPENSSL}" "libssl3>=${MIN_OPENSSL}" \
        "busybox>=${MIN_BUSYBOX}" "busybox-binsh>=${MIN_BUSYBOX}" \
        "ssl_client>=${MIN_BUSYBOX}"; \
    apk info -v | grep -E '^(libcrypto3|libssl3|busybox|busybox-binsh|ssl_client)-[0-9]' | sort; \
    rm -rf /var/cache/apk/* /tmp/*; \
    mkdir -p /data

# ── Runtime image ────────────────────────────────────────────────────────────
FROM scratch
COPY --from=rootfs / /

ARG CRATE_VERSION
ARG TARGETARCH
# Build provenance. Both default to empty so a plain `docker build` still works.
ARG GIT_COMMIT=""
ARG BUILT_AT=""
# GitHub links a ghcr.io package to the repository named here, and refuses to
# publish it under a repository that does not match. The workflows pass their
# own repository URL.
ARG IMAGE_SOURCE="https://github.com/nrosier/bichon"

# `FROM scratch` carries no environment, so restore alpine's.
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# Set maintainer metadata
LABEL maintainer="rustmailer <rustmailer.git@gmail.com>"
LABEL version="${CRATE_VERSION}"
LABEL description="Dockerized Bichon service"

# Standard annotations, so `docker inspect` on a running container is enough to
# find the commit it was built from.
LABEL org.opencontainers.image.title="Bichon"
LABEL org.opencontainers.image.description="A lightweight, high-performance Rust email archiver with WebUI"
LABEL org.opencontainers.image.source="${IMAGE_SOURCE}"
LABEL org.opencontainers.image.licenses="AGPL-3.0-or-later"
LABEL org.opencontainers.image.version="${CRATE_VERSION}"
LABEL org.opencontainers.image.revision="${GIT_COMMIT}"
LABEL org.opencontainers.image.created="${BUILT_AT}"

# Compiled binaries (statically linked against musl, so they run unmodified
# here). --chmod sets the mode in the copy itself; a separate `RUN chmod` would
# store a second full copy of each binary in a new layer.
COPY --chmod=0755 ${TARGETARCH}/bichon-server /opt/bichon/bichon-server
COPY ${TARGETARCH}/LICENSE /opt/bichon/
# Third-party notices for every binary shipped in this image.
COPY ${TARGETARCH}/third-party-licenses/ /opt/bichon/third-party-licenses/

# cli tools
COPY --chmod=0755 ${TARGETARCH}/bichon-cli /usr/local/bin/bichon-cli
COPY --chmod=0755 ${TARGETARCH}/bichon-admin /usr/local/bin/bichon-admin

# Expose default ports
EXPOSE 15630

# Set volume and working directory
WORKDIR /data

# --max-time stays below the healthcheck timeout so curl exits on its own
# instead of being orphaned when Docker kills a timed-out check.
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD curl -fs --max-time 4 http://localhost:${BICHON_HTTP_PORT:-15630}/api/status || exit 1

# tini as PID 1: reaps reparented children and forwards SIGTERM to the server.
ENTRYPOINT ["/sbin/tini","--"]
CMD ["/opt/bichon/bichon-server"]
