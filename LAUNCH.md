# Before a public Canary network

Nothing here has been launched. `canary node --network mainnet` refuses to start while `MAINNET_HEADLINE` in `crates/canary-consensus/src/rules.rs` contains `PLACEHOLDER`. Do not remove that word to “try it”. The list below is what is still required.

## Honeypot keys

The bounty output is a real key, not a key with no private key. Generate the four ladder keys on an offline machine:

```bash
canary honeypot keygen --network mainnet --password-file ./honeypot.password --out ./honeypot-mainnet.keys
```

The command prints the public keys and writes the secrets to `honeypot-mainnet.keys` (mode 0600, Argon2id and XChaCha20-Poly1305). It refuses to overwrite that file. It does not print the secrets. Delete the password file after you have stored the password somewhere else. Keep `honeypot-mainnet.keys` offline.

Paste the four public keys into `MAINNET_HONEYPOT_PUBLIC` in `crates/canary-consensus/src/rules.rs`, in ladder order: Falcon-512, ML-DSA-65, Falcon-1024, SLH-DSA-SHAKE-128s. Rebuild. Empty slices are not keys. `canary node --network mainnet` refuses to start until those keys have the right lengths and the headline no longer contains `PLACEHOLDER`.

The holder of the secret can spend the honeypot and turn that scheme red at will. A stolen key lets an attacker do the same. That is the trade-off: the output is a real Falcon (or ML-DSA, or SLH-DSA) key, so a break of the scheme can spend it, and so can whoever kept the file.

Devnet and testnet do not use this file. Their honeypot keys come from the public seed `canary-honeypot-TEST-ONLY-v1`. Anyone can re-derive the secrets. Do not copy that seed into mainnet.

## Finalise the genesis headline

The owner picks a dated headline, at most 80 bytes. One command prints the hash and does not listen, mine, or write a chain:

```bash
cargo run -p canary-cli -- genesis --network mainnet --headline "YYYY-MM-DD The headline"
```

Then set `MAINNET_HEADLINE` to that exact string, put the printed hash in `MAINNET_GENESIS` in `crates/canary-consensus/src/tests.rs`, and rebuild. Two binaries with different headlines are different networks. The node stays refused until the constant no longer contains `PLACEHOLDER`.

Current placeholder genesis, with empty honeypot keys (do not ship it): `14de862f9928fc9edf3be566fc3f47b59644dcddf1150bc07ede9ea785bb2743`. Pinning real public keys changes this hash.

## Signing certificates

Desktop installers are unsigned. Buy and install an Apple Developer ID certificate and a Windows Authenticode certificate, then follow [docs/SIGNING.md](docs/SIGNING.md). Do not tell anyone to bypass Gatekeeper or SmartScreen as the install path.

## Seed servers

`seeds.example` is the file format: comments, multiaddrs, `host:port`, and `dns:host`. A running seed is:

```bash
canary node --network mainnet --datadir /var/lib/canary --listen-public --seed-file /etc/canary/seeds.txt
```

RPC stays on 127.0.0.1:18621. Peers listen on 18620. `Dockerfile` builds that process and has not been deployed. The process refuses to start while `MAINNET_HEADLINE` contains PLACEHOLDER or `MAINNET_HONEYPOT_PUBLIC` is empty. The libp2p key is `datadir/p2p.key`, so the peer id survives a restart. An empty seed list means a node talks only to peers you dial by hand.

## Before a public chain

The configured network is mainnet. The node still refuses to start, so nothing is launched. When it can start, several machines need to mine before the block interval is treated as near 2 minutes. The launch lottery (1 in 2,791 at dimension 16) was measured on one 4-core Linux release build with the default three miner threads: 23.26 successful tickets per second. One such machine expects about 120 seconds. Difficulty is ASERT with an 8-hour half-life, anchored at the first block. One fast block does not multiply the next target by 4. Other CPUs will differ. Keep the testnet up long enough to see the interval, with real wall-clock timestamps, and to fill the first checkpoints into `NetworkParams::checkpoints` from hashes you have actually seen.

Devnet (`dcanary1…`, ports 18420/18421, 8-second header grid) is for local tests. Testnet is `tcanary1…`, ports 18520/18521. Mainnet is `canary1…`, ports 18620/18621.

## External audit

This tree has a self-review in [docs/SECURITY.md](docs/SECURITY.md). That is not an audit. Before mainnet, pay a reviewer who did not write this code to look at consensus, the integer canonical vector, the honeypot public-key construction, wallet encryption, and the p2p limits. Do not start mainnet on the strength of the tests in this repository.

## Still not built

Signed gossipsub peer scores, public checkpoints, STARK aggregation, a spendable ladder output, and a block explorer. The miner runs on several threads. The bounty output is a honeypot, not a treasury that a foundation can spend.
