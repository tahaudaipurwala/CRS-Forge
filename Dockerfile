# ---- Stage 1: Build C++17 Guard FFI shared library (libcrs_guard_ffi.so) ----
FROM python:3.10-slim-bookworm AS builder

ENV DEBIAN_FRONTEND=noninteractive
RUN sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources \
    && apt-get -o Acquire::ForceIPv4=true -o Acquire::Retries=5 -o Acquire::https::Timeout=30 update \
    && apt-get -o Acquire::ForceIPv4=true -o Acquire::Retries=5 -o Acquire::https::Timeout=30 install -y --no-install-recommends \
        build-essential \
        cmake \
        libssl-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY CMakeLists.txt ./
COPY cpp ./cpp

RUN cmake -S . -B cpp/build -DCMAKE_BUILD_TYPE=Release \
    && cmake --build cpp/build --config Release --parallel \
    && ctest --test-dir cpp/build --output-on-failure

# ---- Stage 2: Minimal unprivileged runtime image ----
FROM python:3.10-slim-bookworm AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    CRS_GUARD_LIB_PATH=/app/cpp/build/cpp/libcrs_guard_ffi.so \
    CRS_AUDIT_LOG_PATH=/app/logs/guard_audit.jsonl \
    CRS_OPERATIONAL_LOG_PATH=/app/logs/guard_ops.jsonl \
    CRS_CAMPAIGN_DB_PATH=/app/logs/campaigns.sqlite3 \
    CRS_TRUSTED_KEYS_PATH=/app/config/trusted_keys.json

RUN groupadd --gid 10001 crsforge \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin crsforge

WORKDIR /app

COPY --from=builder /build/cpp/build/cpp/libcrs_guard_ffi.so /app/cpp/build/cpp/libcrs_guard_ffi.so
COPY python ./python

RUN python -m pip install --upgrade pip \
    && pip install --no-cache-dir ./python \
    && mkdir -p /app/logs /app/config /app/workspace \
    && chown -R 10001:10001 /app/logs /app/config /app/workspace

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=3)"]

CMD ["uvicorn", "crs_forge.api.app:app", "--host", "0.0.0.0", "--port", "8000"]
