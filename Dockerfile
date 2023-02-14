# --- console build ---------------------------------------------------------
FROM node:22.12.0-alpine AS console

WORKDIR /console
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

# --- runtime ---------------------------------------------------------------
FROM python:3.12.4-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    ORACLE_DB_PATH=/app/var/oracle.sqlite3

WORKDIR /app

RUN adduser --system --uid 10001 --group oracle \
    && mkdir -p /app/var /app/web \
    && chown -R oracle:oracle /app

COPY pyproject.toml README.md LICENSE ./
COPY cli.py ./
COPY oracle ./oracle
COPY server ./server
COPY sandbox ./sandbox
COPY --from=console /console/dist ./web/dist

RUN pip install --no-cache-dir .

USER oracle

EXPOSE 8080 8099

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/api/health', timeout=3).status == 200 else 1)"

CMD ["python", "-m", "uvicorn", "server.app:app", "--host", "0.0.0.0", "--port", "8080"]
