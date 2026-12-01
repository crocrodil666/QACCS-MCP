FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PORT=8000 \
    DATA_DIR=/var/data \
    PUBLIC_BASE_URL=http://localhost:8000

WORKDIR /app

# libgomp1 is required by scipy (via cirq-core); curl backs the healthcheck.
RUN apt-get update \
    && apt-get install -y --no-install-recommends libgomp1 curl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt requirements.lock ./
RUN pip install --no-cache-dir -r requirements.lock

COPY app ./app
COPY interop ./interop
COPY server.py ./
COPY tests ./tests
COPY scripts ./scripts
COPY plugin ./plugin

RUN useradd --create-home --uid 10001 qaccs \
    && mkdir -p /var/data \
    && chown -R qaccs:qaccs /var/data /app
USER qaccs

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=25s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:${PORT}/healthz" || exit 1

CMD ["sh", "-c", "uvicorn app.http_server:app --host 0.0.0.0 --port ${PORT:-8000} --workers 1"]
