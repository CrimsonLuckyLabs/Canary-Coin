#!/usr/bin/env bash
# Start three devnet nodes, mine, and confirm a 1 CANARY Falcon-512 payment.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo run -p canary-cli -- devnet
