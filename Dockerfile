# syntax=docker/dockerfile:1.7
FROM python:3.12-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build
COPY pyproject.toml README.md ./
COPY src ./src
RUN python -m pip wheel --wheel-dir /wheels .

FROM python:3.12-slim AS runtime

LABEL org.opencontainers.image.title="aegis-sre" \
      org.opencontainers.image.description="Autonomous incident triage, blast-radius analysis, and policy-gated remediation engine." \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AEGIS_HOST=0.0.0.0 \
    AEGIS_PORT=8080 \
    AEGIS_STORAGE_PATH=/var/lib/aegis/aegis.db \
    AEGIS_POLICY_PATH=/app/config/policies.yaml \
    AEGIS_TOPOLOGY_PATH=/app/config/topology.yaml \
    AEGIS_RUNBOOKS_DIR=/app/runbooks

RUN groupadd --gid 10001 aegis \
    && useradd --uid 10001 --gid aegis --shell /usr/sbin/nologin --create-home aegis \
    && mkdir -p /app /var/lib/aegis \
    && chown -R aegis:aegis /app /var/lib/aegis

WORKDIR /app
COPY --from=builder /wheels /wheels
RUN python -m pip install --no-cache-dir /wheels/*.whl && rm -rf /wheels

COPY --chown=aegis:aegis config ./config
COPY --chown=aegis:aegis runbooks ./runbooks
COPY --chown=aegis:aegis policies ./policies

USER 10001:10001
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2)" || exit 1

ENTRYPOINT ["aegis", "serve", "--host", "0.0.0.0", "--port", "8080"]
