FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATA_DIR=/data
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt
COPY app.py VERSION /app/
COPY fcb /app/fcb
COPY static /app/static
# Run as non-root. Existing deployments: chown -R 10001:10001 ./data
# once before upgrading (the app chmods data/blob/tmp to 700 itself).
RUN groupadd -g 10001 fcb && useradd -u 10001 -g 10001 -d /app -s /usr/sbin/nologin fcb \
 && mkdir -p /data && chown -R 10001:10001 /data /app
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=4)" || exit 1
# Threads: 16/worker so P2P SSE signaling (global cap FCB_SSE_MAX_GLOBAL,
# default 12 streams/process, each ended after FCB_SSE_MAX_STREAM_SECONDS,
# default 240s < --timeout 300) can never starve uploads/pickup/healthcheck.
# If you lower --threads, lower FCB_SSE_MAX_GLOBAL to stay below it.
CMD ["gunicorn", "-b", "0.0.0.0:8000", "-w", "2", "--threads", "16", "--timeout", "300", "--graceful-timeout", "60", "--keep-alive", "30", "--max-requests", "2000", "--max-requests-jitter", "200", "--worker-tmp-dir", "/dev/shm", "--access-logfile", "-", "--error-logfile", "-", "app:app"]
