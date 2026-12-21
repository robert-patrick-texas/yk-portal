# The yk-portal lab: yk-portal installed as the deployment guide installs it, in
# a container the host's reverse proxy reaches (lab/README.md).
#
#   docker build -f lab/Dockerfile -t yk-portal-lab .
#   docker build -f lab/Dockerfile --build-arg INSTALL_OPTIONS=--postgresql-c -t yk-portal-lab:pg .
#   docker build -f lab/Dockerfile --build-arg DEB=dist/yk-portal_VERSION_ARCH.deb -t yk-portal-lab:deb .
#
# lab/lab builds and runs it; nothing here is for production.

FROM ubuntu:26.04

ARG UV_VERSION=0.13.12
ARG INSTALL_OPTIONS=""
ARG DEB=""

# The deployment guide's prerequisites; the build tools only for --postgresql-c.
# Docker keeps apt's lists and downloads, and uv's (below), between builds:
# cache mounts, which are not in the image. So a build after a change
# downloads only what is new. Ubuntu's docker-clean would delete apt's
# downloads after each apt-get; a server has no such file.
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \
    rm -f /etc/apt/apt.conf.d/docker-clean \
    && apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        python3 libpq5 ca-certificates curl sqlite3 tini \
    && if [ -n "$INSTALL_OPTIONS" ]; then \
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
            build-essential python3-dev libpq-dev; \
    fi

RUN curl -LsSf "https://astral.sh/uv/${UV_VERSION}/install.sh" \
    | env UV_INSTALL_DIR=/usr/local/bin UV_NO_MODIFY_PATH=1 sh

COPY . /usr/local/src/yk-portal
# The package (DEB, a path in the source tree), or from source as deploy/install
# installs it. uv's cache keeps the packages it downloads and the ones it builds
# (psycopg's C implementation); UV_LINK_MODE=copy, as the cache is a mount of its own.
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \
    --mount=type=cache,target=/root/.cache/uv,sharing=locked \
    if [ -n "$DEB" ]; then \
        apt-get update \
        && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
            "/usr/local/src/yk-portal/$DEB"; \
    else \
        UV_LINK_MODE=copy /usr/local/src/yk-portal/deploy/install --no-systemd $INSTALL_OPTIONS; \
    fi

EXPOSE 8000
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/src/yk-portal/lab/entrypoint"]
