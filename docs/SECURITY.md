# Security notes for v0.1

Nothing in this repository has been audited. The devnet is for development on one machine. Do not send it coins that matter. Do not expose the RPC port. Mainnet parameters exist so the identifiers stay stable, and the node refuses to start them.

## Self-review, December 2026

This is a reading of the code in this tree. It is not an external audit.

- The modulus is the prime `q = 1_000_003`. Devnet mines dimension 8 with an easy lottery so tests finish. Testnet and the mainnet draft mine dimension 16 at `f = 1600`. On one release build here, dimension 16 found a vector on 8 of 8 seeds in 756.9 ms (94.6 ms each). The launch lottery accepts 1 hash in 1,270, which is about 120 seconds on that CPU. A different machine will not match it. The per-block retarget walks toward 120 seconds, clamped at 4×. Dimension 32 also found vectors (2 of 2) but each ticket took about 7.6 seconds, so it is not the launch dimension.
- Verification re-runs `find_vector` and accepts only that vector, so a second short vector of the same lattice is not a second ticket. `find_vector` is IEEE-754 LLL (`δ = 0.99`) plus an integer BKZ-2 cleanup (coefficients in `-4..=4`). It is deterministic in one process. Two libm builds can still round a Gram-Schmidt coefficient differently and disagree on the canonical vector. That can fork a network. fplll is not used.
- The canary thresholds are `180/512` (amber) and `210/512` (red). 210 is the highest dimension on the TU Darmstadt SVP Challenge hall of fame as of 2026-12-15 (norm 3808, seed 0, Jintai Ding and Ziyu Zhao, sieving, submitted 2026-01-01): <https://www.latticechallenge.org/svp-challenge/halloffame.php>. Those lattices are not Falcon and not this proof-of-work. Falcon-512's parameter dimension stays 512. A solved dimension of 16 does not turn the gauge red.
- The header commits to a witness root. Load recomputes the Merkle root and the header hash, so editing outputs in `chain.redb` breaks the link to the next block. A pruned block (every non-coinbase witness empty) is accepted on replay even when the recomputed empty-witness root differs from the header. Replacing those empty witnesses with different signatures fails the commitment. Rewriting the whole chain, including valid proofs, is still possible for whoever can write the database. There are no public checkpoints yet.
- Gossipsub topics `canary-blocks` and `canary-txs` carry 33-byte announcements. Bodies are still pushed to connected peers and pulled by height. Messages are anonymous, so this is not libp2p's signed peer score. The node keeps its own score, bans at -100, caps connections at 16, and drops a peer that sends more than 40 requests in a second. Frames are capped at 4 MB. Orphans are capped at 32. The mempool caps at 4,096 transactions, 8 MB, and 25 unconfirmed ancestors. None of that is eclipse resistance.
- RPC binds to `127.0.0.1` only. Callers send HTTP Basic auth: user `__cookie__` with the secret in `datadir/rpc.cookie` (mode 0600), or user `canary` with `--rpc-password`. There is no TLS. Anyone who can read the cookie file, or who is on the machine while the wallet is unlocked, can spend.
- Commit-reveal of record vectors is not built. STARK aggregation is not built (`aux` must be zero). Bounty and ladder outputs cannot be spent. Relative locktime is not enforced.
- The wallet encryption is Argon2id (19 MiB, t=2, p=1) and XChaCha20-Poly1305. Tests and the devnet scenario use a tiny KDF. The CLI node uses the 19 MiB parameters. Lock drops the decrypted words, the BIP39 passphrase, and the cached keypairs. The UI has a Lock control, and both the UI and the node drop those secrets after 10 minutes without wallet activity. `createwallet` still leaves the wallet unlocked until that happens.
- An optional BIP39 passphrase is not stored in the wallet file. The file stores a seed tag so the wrong passphrase fails unlock. The words without that passphrase derive a different wallet. The encryption password does not recover a forgotten passphrase.
- Code signing is not done. See [SIGNING.md](SIGNING.md).

## Cryptography crates

| Piece | What we use | Maturity |
| --- | --- | --- |
| Falcon-512 and Falcon-1024 | Vendored PQClean clean sources at `0586a824fc0d49df0b6b6e9179d8d15d06d0974f`. Arithmetic is unmodified. Rust supplies `PQCLEAN_randombytes` from a SHAKE256 tape. | Reference C, not a formal audit of this embedding. Official uncompressed Falcon KATs are a different wire format, so the tests check determinism and reject tampered signatures. |
| ML-DSA-65 | `fips204` 0.5.1, pure Rust, feature `ml-dsa-65`. | Pre-1.0. The test checks the C2SP accumulated hash for 100 iterations. |
| SLH-DSA-SHAKE-128s | `fips205` 0.5.0, pure Rust. | Pre-1.0. The test checks a deterministic sign and verify. A single debug signature takes minutes, so the suite does not run the long external KAT. |
| Hashing | `sha3` 0.10.8 (SHA3-256 and SHAKE256) for consensus. BLAKE3 only as a p2p frame checksum. | Widely used RustCrypto crates. Not a consensus audit. |
| Addresses | `bech32` 0.11, Bech32m only. | Checksum library, not a wallet audit. |
| Seed | `bip39` 3.0. Sub-seeds are SHAKE256, not BIP-32. | BIP39 wordlist and PBKDF2. |
| At rest | `argon2` 0.5 and `chacha20poly1305` 0.10. | Standard constructions. Parameters are the OWASP memory floor, not a custom cipher. |
| Storage | `redb` 2.6. | Not authenticated. |
| Network | `libp2p` 0.56 (noise, yamux, tcp, cbor request-response, ping, gossipsub 0.49). | Transport library. The protocol on top is new and unaudited. Gossipsub messages are anonymous. |

Do not describe these dependencies as audited because they appear in this list.

## Open risks

- A public deployment has not been made. Mainnet refuses to start while the genesis headline contains `PLACEHOLDER`. The launch lottery is one machine's measurement, not a worldwide calibration.
- The gauge uses a published SVP-challenge dimension as a policy ratio. It does not detect a Falcon break.
- An attacker who can write `chain.redb` can still substitute a fully re-mined history. Pruned witnesses are not re-checked; the witness root stops a silent swap of those witnesses.
- An attacker who can read `rpc.cookie`, or who is on localhost while the wallet is unlocked, can call `sendtoaddress`.
- Floating-point LLL inside verification can disagree across libm and fork the chain.
- The floating-point search can fail to find a vector that exists. That loses a race. An invalid vector is still rejected.
- SLH-DSA and ML-DSA are wired and tested for determinism, and the wallet can derive them. The devnet payment test spends with Falcon-512 only. An emergency SLH-DSA spend is covered by the consensus tests, not by the three-node test.
- There is no audit, no bug bounty, and no claim of production readiness.
