# syntax=docker/dockerfile:1.7

FROM debian:trixie-slim AS builder

COPY --from=ghcr.io/astral-sh/uv:0.11.19 /uv /usr/local/bin/uv

ARG LISTBOT_UID=1000

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_PREFERENCE=only-managed \
    UV_PYTHON_INSTALL_DIR=/opt/python

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY pyproject.toml uv.lock .python-version ./
RUN uv python install \
    && uv sync --frozen --no-dev --no-editable --no-install-project

COPY README.md LICENSE ./
COPY src ./src
RUN uv sync --frozen --no-dev --no-editable

# Remove what the runtime never uses.
RUN rm -rf /opt/python/*/bin/pip* \
        /opt/python/*/lib/python3.14/site-packages/pip* \
        /opt/python/*/lib/python3.14/ensurepip \
        /opt/python/*/lib/python3.14/test \
        /opt/python/*/lib/python3.14/idlelib \
        /opt/python/*/lib/python3.14/tkinter \
        /opt/python/*/lib/python3.14/turtledemo \
    && mkdir -p /rootfs/config /rootfs/data /rootfs/cache/listbot \
    && chown -R "${LISTBOT_UID}:0" /rootfs \
    && chmod -R g=u /rootfs

# No shell, package manager, uv, pip or source tree in the image.
FROM gcr.io/distroless/cc-debian13 AS runtime

ARG LISTBOT_UID=1000
ARG LISTBOT_GID=1000

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt

WORKDIR /app

COPY --from=builder /opt/python /opt/python
COPY --from=builder /app/.venv /app/.venv

# Numeric so Kubernetes runAsNonRoot can verify it. Writable dirs are owned by
# group 0 as well, so pods running with an arbitrary UID in group 0 still work.
COPY --from=builder --chown=${LISTBOT_UID}:0 /rootfs/config /config
COPY --from=builder --chown=${LISTBOT_UID}:0 /rootfs/data /data
COPY --from=builder --chown=${LISTBOT_UID}:0 /rootfs/cache /cache
COPY --chown=${LISTBOT_UID}:0 config.toml /config/listbot.toml

USER ${LISTBOT_UID}:${LISTBOT_GID}

ENTRYPOINT ["/app/.venv/bin/listbot"]
CMD ["run", "--config", "/config/listbot.toml", "--output-dir", "/data", "--cache-dir", "/cache/listbot"]
