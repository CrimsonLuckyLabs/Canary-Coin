# Headless Canary node for a mainnet seed. This file is not deployed.
# The entrypoint is mainnet. RPC stays on 127.0.0.1:18621 inside the container.
# The process listens for peers on 0.0.0.0:18620. The headline and honeypot
# public keys are pinned in the source this image copies. It has not been deployed.
# Build: docker build -t canaryd .
# Run:   docker run --rm -p 18620:18620 -v canary-data:/data canaryd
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
EXPOSE 18620
ENTRYPOINT ["/usr/local/bin/seed-entrypoint"]
