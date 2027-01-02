FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS builder
WORKDIR /build
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip wheel --no-cache-dir --no-deps --wheel-dir /wheels .

FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONNOUSERSITE=1 \
    PYTHONSAFEPATH=1 \
    OUROBOROS_EDGE_URL=https://ouroboros-sentinel.dev

LABEL org.opencontainers.image.title="ouroboros-sentinel" \
      org.opencontainers.image.version="3.12.7" \
      org.opencontainers.image.licenses="MIT"

RUN groupadd --gid 10040 ouroboros \
    && useradd --uid 10040 --gid ouroboros --shell /usr/sbin/nologin --create-home ouroboros \
    && mkdir -p /app /var/lib/ouroboros/state /run/mcp /run/ouroboros \
    && chown -R ouroboros:ouroboros /var/lib/ouroboros /run/mcp /run/ouroboros

WORKDIR /app
COPY --from=builder /wheels/*.whl /tmp/
RUN pip install --no-cache-dir --no-deps /tmp/*.whl \
    && rm -f /tmp/*.whl \
    && chmod -R a+rX,go-w /app

USER 10040:10040

ENTRYPOINT ["ouroboros-sentinel"]
