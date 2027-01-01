FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src \
    OUROBOROS_EDGE_URL=https://ouroboros-sentinel.dev

LABEL org.opencontainers.image.title="ouroboros-sentinel" \
      org.opencontainers.image.version="3.12.1" \
      org.opencontainers.image.licenses="MIT"

RUN groupadd --gid 10040 ouroboros \
    && useradd --uid 10040 --gid ouroboros --shell /usr/sbin/nologin --create-home ouroboros \
    && mkdir -p /app /var/lib/ouroboros/state /run/mcp \
    && chown -R ouroboros:ouroboros /app /var/lib/ouroboros /run/mcp

WORKDIR /app
COPY --chown=ouroboros:ouroboros pyproject.toml README.md LICENSE ./
COPY --chown=ouroboros:ouroboros src ./src

RUN pip install --no-cache-dir --no-deps --no-build-isolation .

USER 10040:10040

ENTRYPOINT ["ouroboros-sentinel"]
