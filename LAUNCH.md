# Before a public Canary network

Nothing here has been launched. `canary node --network mainnet` refuses to start while `MAINNET_HEADLINE` in `crates/canary-consensus/src/rules.rs` contains `PLACEHOLDER`. Do not remove that word to “try it”. The list below is what is still required.

## Finalise the genesis headline

The owner picks a dated headline, at most 80 bytes. One command prints the hash and does not listen, mine, or write a chain:

```bash
cargo run -p canary-cli -- genesis --network mainnet --headline "YYYY-MM-DD The headline"
```

Then set `MAINNET_HEADLINE` to that exact string, put the printed hash in `MAINNET_GENESIS` in `crates/canary-consensus/src/tests.rs`, and rebuild. Two binaries with different headlines are different networks. The node stays refused until the constant no longer contains `PLACEHOLDER`.

Current placeholder genesis (do not ship it): `5d74532b52463d993ac57de5233925a597f16baa4e6aa35a9758d4cd3014e652`.

## Signing certificates

Desktop installers are unsigned. Buy and install an Apple Developer ID certificate and a Windows Authenticode certificate, then follow [docs/SIGNING.md](docs/SIGNING.md). Do not tell anyone to bypass Gatekeeper or SmartScreen as the install path.

## Seed servers

`seeds.example` is the file format: comments, multiaddrs, `host:port`, and `dns:host`. A running seed is:

```bash
canary node --network testnet --datadir /var/lib/canary --listen-public --seed-file /etc/canary/seeds.txt
```

RPC stays on 127.0.0.1. `Dockerfile` builds that process. It has not been deployed. Before a public testnet, run at least two seeds on networks you control, publish their multiaddrs, and put a DNS name in the seed file only after that name resolves to those machines. An empty seed list means a node talks only to peers you dial by hand.

## Testnet period

Run testnet, not mainnet, until several machines have mined through the retarget and the block interval is actually near 2 minutes. The launch lottery (1 in 2,791 at dimension 16) was measured on one 4-core Linux release build with the default three miner threads: 23.26 successful tickets per second. One such machine expects about 120 seconds. Two expect about 60 until the retarget moves. Other CPUs will differ. The retarget clamps at 4× per block. Keep the testnet up long enough to see that, with real wall-clock timestamps, and to fill the first checkpoints into `NetworkParams::checkpoints` from hashes you have actually seen.

Devnet (`dcanary1…`, ports 18420/18421, 8-second header grid) is for local tests. Testnet is `tcanary1…`, ports 18520/18521. Mainnet is `canary1…`, ports 18620/18621.

## External audit

This tree has a self-review in [docs/SECURITY.md](docs/SECURITY.md). That is not an audit. Before mainnet, pay a reviewer who did not write this code to look at consensus, the integer canonical vector, the honeypot public-key construction, wallet encryption, and the p2p limits. Do not start mainnet on the strength of the tests in this repository.

## Still not built

Signed gossipsub peer scores, public checkpoints, STARK aggregation, a spendable ladder output, and a block explorer. The miner runs on several threads. The bounty output is a honeypot, not a treasury that a foundation can spend.
