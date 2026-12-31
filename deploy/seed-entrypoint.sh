#!/bin/sh
# Mainnet seed. The headline and honeypot public keys are pinned in the binary.
# RPC stays on 127.0.0.1:18621. Port 18622 is a separate read-only explorer:
# chain facts only, no wallet or admin methods. It is not given a public proxy.
# [::] is dual-stack, so the website can reach it on Railway's private network.
# A Railway volume mounted at /data is root-owned; fix that, then drop privileges.
#
# Public seeds accept more peers than a desktop node. Override with
# CANARY_MAX_PEERS and CANARY_MAX_PEERS_PER_IP. An older binary without
# --max-peers still starts with its built-in cap.
# The per-IP default is 32, below --max-peers. Desktop nodes still default
# to 8 inbound connections from one remote IP.
# A seed that sits behind a TCP proxy, including Railway's public proxy,
# sees every inbound peer as the proxy's address. On those seeds set
# CANARY_MAX_PEERS_PER_IP=256 so the per-IP cap matches --max-peers.
# Leaving the default of 32 would stop the seed at 32 inbound peers.
set -eu
mkdir -p /data
chown canary:canary /data
set -- canary node --network mainnet --datadir /data --listen-public --explorer '[::]:18622'
help="$(canary node --help 2>/dev/null || true)"
max_peers="${CANARY_MAX_PEERS:-256}"
max_peers_per_ip="${CANARY_MAX_PEERS_PER_IP:-32}"
case "$help" in
  *--max-peers*)
    set -- "$@" --max-peers "$max_peers"
    ;;
esac
case "$help" in
  *--max-peers-per-ip*)
    set -- "$@" --max-peers-per-ip "$max_peers_per_ip"
    ;;
esac
exec runuser --user canary -- "$@"
