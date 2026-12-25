FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src \
    OUROBOROS_ENV=production \
    OUROBOROS_HOST=0.0.0.0 \
    OUROBOROS_PORT=8000 \
    OUROBOROS_LEDGER_DB=/var/lib/ouroboros-sentinel/ledger.db

RUN groupadd --gid 10001 ouroboros \
    && useradd --uid 10001 --gid ouroboros --shell /usr/sbin/nologin --create-home ouroboros \
    && mkdir -p /app /var/lib/ouroboros-sentinel \
    && chown -R ouroboros:ouroboros /app /var/lib/ouroboros-sentinel

WORKDIR /app
COPY --chown=ouroboros:ouroboros pyproject.toml README.md ./
COPY --chown=ouroboros:ouroboros src ./src

USER ouroboros
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/livez', timeout=3)"]

ENTRYPOINT ["python", "-m", "ouroboros_sentinel"]
CMD ["--serve", "--host", "0.0.0.0", "--port", "8000"]
