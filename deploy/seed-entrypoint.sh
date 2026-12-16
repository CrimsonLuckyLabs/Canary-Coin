#!/bin/sh
# Mainnet seed. The headline and honeypot public keys are pinned in the binary.
# RPC stays on 127.0.0.1:18621. Port 18622 is a separate read-only explorer:
# chain facts only, no wallet or admin methods. It is not given a public proxy.
# [::] is dual-stack, so the website can reach it on Railway's private network.
# A Railway volume mounted at /data is root-owned; fix that, then drop privileges.
set -eu
mkdir -p /data
chown canary:canary /data
exec runuser --user canary -- canary node --network mainnet --datadir /data --listen-public --explorer '[::]:18622'
