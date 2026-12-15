# Headless Canary node for a seed. This file is not deployed by the repository.
# Build: docker build -t canaryd .
# Run (testnet, RPC stays inside the container on 127.0.0.1):
#   docker run --rm -p 18520:18520 -v canary-data:/data canaryd
FROM rust:1.85-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release -p canary-cli

FROM debian:bookworm-slim
RUN useradd --create-home --shell /usr/sbin/nologin canary
COPY --from=build /src/target/release/canary /usr/local/bin/canary
USER canary
WORKDIR /data
EXPOSE 18520
ENTRYPOINT ["canary", "node", "--network", "testnet", "--datadir", "/data", "--listen-public"]
