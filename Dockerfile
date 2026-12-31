# Multi-stage Dockerfile — Awesome AI Governance Toolkit
# The base image is pinned by digest (multi-arch index of python:3.13-slim,
# read from Docker Hub on 2026-12-31). Bump the tag and digest together.
ARG PYTHON_IMAGE=python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f

# Stage 1: dependency builder (keeps final image lean)
FROM ${PYTHON_IMAGE} AS builder

WORKDIR /build
COPY requirements.txt .
# The test tools stay out of the image.
# Behind a TLS-intercepting proxy, pass its CA as a build secret:
#   docker build --secret id=build_ca,src=ca.crt --build-arg HTTPS_PROXY=... .
# A secret is mounted for this RUN only and never written to a layer.
RUN --mount=type=secret,id=build_ca,required=false \
    if [ -s /run/secrets/build_ca ]; then export PIP_CERT=/run/secrets/build_ca; fi \
    && grep -Ev '^(pytest|httpx)' requirements.txt > runtime.txt \
    && pip install --no-cache-dir --prefix=/install -r runtime.txt


# Stage 2: runtime image
FROM ${PYTHON_IMAGE} AS runtime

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
