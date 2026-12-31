# Before a public Canary network

Nothing here has been launched on a public network. The mainnet headline and the four honeypot public keys are pinned in this tree, and `canary node --network mainnet` can start. The list below is what is still required before a public chain.

## Honeypot keys

The bounty output is a real key, not a key with no private key. Generate the four ladder keys on an offline machine:

```bash
canary honeypot keygen --network mainnet --password-file ./honeypot.password --out ./honeypot-mainnet.keys
```

The command prints the public keys and writes the secrets to `honeypot-mainnet.keys` (mode 0600, Argon2id and XChaCha20-Poly1305). It refuses to overwrite that file. It does not print the secrets. Delete the password file after you have stored the password somewhere else. Keep `honeypot-mainnet.keys` offline.

The four public keys are pinned in `MAINNET_HONEYPOT_PUBLIC`, in ladder order: Falcon-512, ML-DSA-65, Falcon-1024, SLH-DSA-SHAKE-128s. The secret file is not in this tree. A node still refuses to start if those keys are missing or the wrong length.

The holder of the secret can spend the honeypot and turn that scheme red at will. A stolen key lets an attacker do the same. That is the trade-off: the output is a real Falcon (or ML-DSA, or SLH-DSA) key, so a break of the scheme can spend it, and so can whoever kept the file.

Devnet and testnet do not use this file. Their honeypot keys come from the public seed `canary-honeypot-TEST-ONLY-v1`. Anyone can re-derive the secrets. Do not copy that seed into mainnet.

## Finalise the genesis headline

The owner picks a dated headline, at most 80 bytes. One command prints the hash and does not listen, mine, or write a chain:

```bash
cargo run -p canary-cli -- genesis --network mainnet --headline "YYYY-MM-DD The headline"
```

`MAINNET_HEADLINE` is pinned to `2026-12-05 UK backs 11 firms with over 140m pounds for quantum testbeds`. `MAINNET_GENESIS` is `2e3eda3849a528b9496cb3d9c258523dade38bbb1ee1a3e741e959c85d3bb1db`. Two binaries with different headlines are different networks. Changing the string or the public keys changes the hash.

## Signing certificates

Desktop installers are unsigned. Buy and install an Apple Developer ID certificate and a Windows Authenticode certificate, then follow [docs/SIGNING.md](docs/SIGNING.md). Do not tell anyone to bypass Gatekeeper or SmartScreen as the install path.

## Seed servers

`seeds.example` is the file format: comments, multiaddrs, `host:port`, and `dns:host`. A running seed is:

```bash
canary node --network mainnet --datadir /var/lib/canary --listen-public --seed-file /etc/canary/seeds.txt
```

RPC stays on 127.0.0.1:18621. Peers listen on 18620. `Dockerfile` builds that process and has not been deployed. The seed image defaults `CANARY_MAX_PEERS_PER_IP` to 32. A seed behind Railway's TCP proxy sees every inbound peer as one address, so that seed must set `CANARY_MAX_PEERS_PER_IP=256`. The libp2p key is `datadir/p2p.key`, so the peer id survives a restart. The desktop app reads `seeds.txt` in its data directory and can save a peer from the Network screen. The Railway public host and port are written there after the TCP proxy exists. They are not compiled into the installer. A line must be `host:port` or a multiaddr. The proxy’s public port is not 18620.

## Before a public chain

The configured network is mainnet. A local node can start. No public chain has been started. Several machines need to mine before the block interval is treated as near 2 minutes. The launch lottery (1 in 2,791 at dimension 16) was measured on one 4-core Linux release build with the default three miner threads: 23.26 successful tickets per second. One such machine expects about 120 seconds. Difficulty is ASERT with an 8-hour half-life, anchored at the first block (and again at the difficulty upgrade, median time past 2026-12-24 09:00:00 UTC). One fast block does not multiply the next target by 4. Other CPUs will differ. Keep the testnet up long enough to see the interval, with real wall-clock timestamps, and to fill the first checkpoints into `NetworkParams::checkpoints` from hashes you have actually seen.

Devnet (`dcanary1…`, ports 18420/18421, 8-second header grid) is for local tests. Testnet is `tcanary1…`, ports 18520/18521. Mainnet is `canary1…`, ports 18620/18621.

## External audit

This tree has a self-review in [docs/SECURITY.md](docs/SECURITY.md). That is not an audit. Before mainnet, pay a reviewer who did not write this code to look at consensus, the integer canonical vector, the honeypot public-key construction, wallet encryption, and the p2p limits. Do not start mainnet on the strength of the tests in this repository.

## Still not built

Signed gossipsub peer scores, public checkpoints, STARK aggregation, and a spendable ladder output. The website explorer is a read-only view of the chain. The miner runs on several threads. The bounty output is a honeypot, not a treasury that a foundation can spend.
