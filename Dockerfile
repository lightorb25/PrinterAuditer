# syntax=docker/dockerfile:1
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PLAYWRIGHT_BROWSERS_PATH=/ms-playwright DATABASE_PATH=/data/printer_audit.db COOKIE_SECURE=0
WORKDIR /app
COPY requirements.txt .
COPY app ./app
RUN --mount=type=secret,id=proxy_ca,required=false \
    if [ -f /run/secrets/proxy_ca ]; then export PIP_CERT=/run/secrets/proxy_ca NODE_EXTRA_CA_CERTS=/run/secrets/proxy_ca; fi; \
    pip install --no-cache-dir -r requirements.txt && \
    python -m playwright install --with-deps chromium-headless-shell && \
    useradd -m appuser && mkdir -p /data && chown -R appuser:appuser /app /data && \
    chmod -R a+rX /ms-playwright
USER appuser
EXPOSE 9800
CMD ["sh", "-c", "exec uvicorn app.main:app --host \"${HOST:-0.0.0.0}\" --port \"${PORT:-9800}\" --workers 1"]
