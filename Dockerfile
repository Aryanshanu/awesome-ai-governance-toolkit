# Multi-stage Dockerfile — Awesome AI Governance Toolkit
# Stage 1: dependency builder (keeps final image lean)
FROM python:3.13-slim AS builder

WORKDIR /build
COPY requirements.txt .
# The test tools stay out of the image.
RUN grep -Ev '^(pytest|httpx)' requirements.txt > runtime.txt \
    && pip install --no-cache-dir --prefix=/install -r runtime.txt


# Stage 2: runtime image
FROM python:3.13-slim AS runtime

LABEL org.opencontainers.image.title="Awesome AI Governance Toolkit"
LABEL org.opencontainers.image.description="Runtime firewall and cryptographic audit ledger for enterprise AI"
LABEL org.opencontainers.image.licenses="Apache-2.0"

# Copy installed packages from builder
COPY --from=builder /install /usr/local

# The code stays owned by root, so the service cannot rewrite its own rules.
WORKDIR /app
COPY . .

# Everything the service writes (ledger, head, kill switch, index) lives in /data.
RUN useradd --create-home --uid 10001 app \
    && mkdir /data && chown app:app /data \
    && cp -r /app/.streamlit /home/app/.streamlit
ENV PYTHONPATH=/app
WORKDIR /data
USER app

# Expose both service ports
EXPOSE 8000 8501
VOLUME ["/data"]

# Health check against the FastAPI health endpoint
HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')" || exit 1

# Start API server + Streamlit dashboard in parallel
CMD ["sh", "-c", \
  "uvicorn src.main:app --host 0.0.0.0 --port 8000 & \
   exec streamlit run /app/dashboard.py --server.port 8501 --server.address 0.0.0.0 --server.headless true"]
