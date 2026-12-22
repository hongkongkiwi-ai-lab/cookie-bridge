# syntax=docker/dockerfile:1.7
# Multi-stage, multi-arch (linux/amd64 & linux/arm64) OCI image for cookie-bridge.
# Works with both Docker (`docker build -f Containerfile .`) and Apple Containers (`container build -f Containerfile .`).

FROM rust:1-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked --bin cookie-bridge

FROM debian:bookworm-slim AS runtime
ARG DEBIAN_FRONTEND=noninteractive

LABEL org.opencontainers.image.source="https://github.com/hongkongkiwi-ai-lab/cookie-bridge" \
      org.opencontainers.image.description="Sync browser cookies and login sessions across Chrome, Firefox, Safari, Diting, and AI IDE preview browsers over CDP — Rust CLI and MCP server" \
      org.opencontainers.image.licenses="MIT"

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -m -d /data -s /usr/sbin/nologin cookiebridge \
    && mkdir -p /data/.config/cookie-bridge \
    && chown -R cookiebridge:cookiebridge /data

COPY --from=builder /src/target/release/cookie-bridge /usr/local/bin/cookie-bridge
COPY LICENSE /usr/share/doc/cookie-bridge/LICENSE

USER cookiebridge
WORKDIR /data
ENV HOME=/data \
    XDG_CONFIG_HOME=/data/.config

ENTRYPOINT ["/usr/local/bin/cookie-bridge"]
CMD ["--help"]
