FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src \
    OUROBOROS_EDGE_URL=https://sentinel.ouroboros-sentinel.workers.dev

RUN groupadd --gid 10001 ouroboros \
    && useradd --uid 10001 --gid ouroboros --shell /usr/sbin/nologin --create-home ouroboros \
    && mkdir -p /app \
    && chown -R ouroboros:ouroboros /app

WORKDIR /app
COPY --chown=ouroboros:ouroboros pyproject.toml README.md LICENSE ./
COPY --chown=ouroboros:ouroboros src ./src

USER ouroboros

ENTRYPOINT ["python", "-m", "ouroboros_sentinel.mcp_server"]
