#!/bin/sh
# Mainnet seed. The headline and honeypot public keys are pinned in the binary.
# This script has not been deployed.
# A Railway volume mounted at /data is root-owned; fix that, then drop privileges.
set -eu
mkdir -p /data
chown canary:canary /data
exec runuser --user canary -- canary node --network mainnet --datadir /data --listen-public
