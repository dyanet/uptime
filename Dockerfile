FROM rust:1.97-slim-bookworm AS builder

RUN apt-get update && apt-get install -y cmake g++ pkg-config libssl-dev && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY uptime-store ./uptime-store
COPY src ./src

RUN cargo build --release

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y ca-certificates libssl3 && rm -rf /var/lib/apt/lists/*

COPY --from=builder /app/target/release/uptime /usr/local/bin/uptime
COPY entrypoint.sh /entrypoint.sh
# Strip CRLF so an image built from a Windows checkout (core.autocrlf) still has a valid shebang.
RUN tr -d '\r' < /entrypoint.sh > /entrypoint.lf && mv /entrypoint.lf /entrypoint.sh && chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
