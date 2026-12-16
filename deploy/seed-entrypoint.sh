#!/bin/sh
# Mainnet seed. It refuses to start while the headline is a placeholder
# or the honeypot public keys are empty.
# A Railway volume mounted at /data is root-owned; fix that, then drop privileges.
set -eu
mkdir -p /data
chown canary:canary /data
exec runuser --user canary -- canary node --network mainnet --datadir /data --listen-public
