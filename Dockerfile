# Headless Canary node for a seed. This file is not deployed by the repository.
# The entrypoint is testnet only. RPC stays on 127.0.0.1 inside the container.
# Build: docker build -t canaryd .
# Run:   docker run --rm -p 18520:18520 -v canary-data:/data canaryd
FROM rust:1.85-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release -p canary-cli

FROM debian:bookworm-slim
RUN useradd --create-home --shell /usr/sbin/nologin canary \
    && mkdir -p /data && chown canary:canary /data
COPY --from=build /src/target/release/canary /usr/local/bin/canary
COPY deploy/seed-entrypoint.sh /usr/local/bin/seed-entrypoint
RUN chmod +x /usr/local/bin/seed-entrypoint
WORKDIR /data
EXPOSE 18520
ENTRYPOINT ["/usr/local/bin/seed-entrypoint"]
