# syntax=docker/dockerfile:1
FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1
WORKDIR /app

FROM base AS deps
COPY backend/requirements.txt /app/requirements.txt
RUN pip install --upgrade pip && pip install -r /app/requirements.txt

FROM base AS runtime
RUN useradd --create-home --uid 10001 gateway
COPY --from=deps /usr/local /usr/local
COPY backend /app/backend
COPY config /app/config
COPY sql /app/sql
WORKDIR /app/backend
RUN mkdir -p /app/data \
    && chmod +x /app/backend/docker-entrypoint.sh \
    && chown -R gateway:gateway /app
USER gateway
ENV POLICY_PATH=/app/data/policy.yaml \
    DATA_DIR=/app/data \
    DATABASE_ADAPTER=postgres \
    VAULT_BACKEND=postgres \
    AUDIT_SQLITE_PATH=/app/data/audit.sqlite \
    GATEWAY_HOST=0.0.0.0 \
    GATEWAY_PORT=8000
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')"
ENTRYPOINT ["/app/backend/docker-entrypoint.sh"]
