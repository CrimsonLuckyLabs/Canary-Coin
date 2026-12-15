# Canary

Canary is a quantum-secure proof-of-work cryptocurrency. The ticker is **CANARY**. The base unit is a **feather**: 1 CANARY = 100,000,000 feathers. Amounts are stored as `u64` feathers. A balance is shown as `12.5 CANARY`. A fee is shown in feathers.

This repository is a private v0.1 devnet. It is not a public network, it has no premine that anyone can spend, and mainnet will not start.

## What v0.1 runs

- A Rust node: UTXO chain, mempool, wallet, miner, and JSON-RPC on `127.0.0.1`.
- libp2p sync sufficient for three local nodes.
- Falcon-512 signatures at launch, with consensus identifiers for ML-DSA-65, Falcon-1024, and SLH-DSA-SHAKE-128s.
- A desktop UI (Tauri 2, React, Tailwind) for macOS and Windows. CI builds unsigned installers. Code signing is not done.
- `cargo test`, including a three-node devnet that mines and confirms a Falcon-512 payment.

The block explorer and indexer are a separate project. The node exposes the read methods that indexer will need.

## Run the three-node devnet

```bash
cargo test -p canary-node --lib three_node
# or
./scripts/devnet.sh
```

The test starts three nodes, mines a coinbase, pays `1 CANARY` from one wallet to another, and checks that the third node and a restarted node still show the payment.

## Run one node and the wallet UI

```bash
cargo run -p canary-cli -- node --datadir .canary --rpc-port 18421
```

RPC is `http://127.0.0.1:18421`. There is no authentication. Do not expose it.

In another shell, the UI:

```bash
cd apps/desktop
npm ci
npm run dev
```

Open `http://127.0.0.1:1420`. Create a wallet, write down the 24 words, then mine and send. The UI reads the live node. It does not ship demo balances. Creation shows the entropy, Argon2id, and key-derivation stages as each one finishes. The first address also derives the SLH-DSA backup key. Debug builds compile that library optimized, so the wait is the algorithm, not an unoptimized interpreter loop. The node remembers the address after that. Lock wipes the seed from memory. It locks itself after 10 minutes without a wallet action. An optional BIP39 passphrase is not stored in the wallet file.

The Tauri shell (`apps/desktop/src-tauri`) starts the same devnet node in-process. `.github/workflows/ci.yml` is a GitHub Actions workflow for an unsigned Apple silicon `.dmg`, an unsigned Intel `.dmg`, and an unsigned Windows NSIS installer. This repository is a private Origin draft, so that workflow does not run on push. See [docs/SIGNING.md](docs/SIGNING.md).

## Tests

```bash
cargo test --workspace --exclude canary-desktop
```

`canary-desktop` is excluded because the webview libraries are not part of the Ubuntu test job. Consensus tests include lattice mining and one SLH-DSA signature; a debug build of that signature takes several minutes.

## Economics, in short

- Target spacing is 2 minutes on the mainnet draft and 8 seconds of header time on devnet. The devnet miner stamps `parent + spacing` so the toy lottery does not run away.
- The main subsidy starts at 10 CANARY (1,000,000,000 feathers) and halves every 1,050,000 blocks by an integer right shift, down to zero. The exact sum is 2,099,999,986,350,000 feathers, which is 20,999,999.8635 CANARY. That is 13,650,000 feathers (0.1365 CANARY) under 21,000,000.
- A separate tail of 0.3 CANARY (30,000,000 feathers) is added on top of the main subsidy at every height, including after the main subsidy is zero. The tail is not a floor and it is not capped.
- From height 1, the combined subsidy (main plus tail) splits 85% / 10% / 5% (miner / bounty pool / canary ladder). Fees go to the miner only. Height 0 burns the combined subsidy in a `Null` output.
- The bounty and ladder outputs cannot be spent in v0.1.

## Honesty

Read [docs/SECURITY.md](docs/SECURITY.md) before treating any of this as secure, and [docs/WHITEPAPER-NOTES.md](docs/WHITEPAPER-NOTES.md) for the consensus notes. v0.1 proof-of-work uses a toy modulus. It is not the calibrated lattice from the design report, and it is not safe to point at the public internet.
