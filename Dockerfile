# ---- Stage 1: Build C++17 Fail-Closed Guard Kernel ----
FROM ubuntu:24.04 AS builder
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake libssl-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY cpp ./cpp
RUN cmake -S cpp -B cpp/build -DCMAKE_BUILD_TYPE=Release \
    && cmake --build cpp/build --config Release -j"$(nproc)" \
    && ctest --test-dir cpp/build --output-on-failure \
    && test -f /src/cpp/build/libcrs_guard_ffi.so

# ---- Stage 2: Hardened Non-Root Python Runtime ----
FROM python:3.11-slim-bookworm AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    CRS_FORGE_DATA_DIR=/var/lib/crs-forge \
    PORT=8000

RUN apt-get update && apt-get install -y --no-install-recommends \
    libssl3 curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 crsforge \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin crsforge

WORKDIR /app
COPY --from=builder /src/cpp/build/libcrs_guard_ffi.so /app/cpp/build/libcrs_guard_ffi.so
COPY python /app/python

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir ./python \
    && mkdir -p /var/lib/crs-forge \
    && chown -R 10001:10001 /app /var/lib/crs-forge

USER 10001:10001
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:${PORT}/health/live || exit 1

CMD ["uvicorn", "crs_forge.api.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
