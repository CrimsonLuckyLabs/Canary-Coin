#!/bin/sh
# Testnet seed. Mainnet is not a flag here.
# A Railway volume mounted at /data is root-owned; fix that, then drop privileges.
set -eu
mkdir -p /data
chown canary:canary /data
exec runuser --user canary -- canary node --network testnet --datadir /data --listen-public
