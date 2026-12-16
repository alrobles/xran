FROM rust:1-bookworm AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock deny.toml ./
COPY src ./src
RUN cargo build --release --locked

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl bubblewrap \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home xran
COPY --from=builder /usr/local/cargo /usr/local/cargo
COPY --from=builder /usr/local/rustup /usr/local/rustup
ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:$PATH
COPY --from=builder /build/target/release/xran /usr/local/bin/xran
COPY seed-packages /app/seed-packages
RUN mkdir -p /data && chown -R xran:xran /data /app
USER xran
WORKDIR /app
EXPOSE 8788
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8788/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/xran"]
CMD ["serve", "--bind", "0.0.0.0:8788", "--data-dir", "/data", "--seed-dir", "/app/seed-packages"]
