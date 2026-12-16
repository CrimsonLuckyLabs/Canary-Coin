# Security notes for v0.1

Nothing in this repository has been audited. The devnet is for development on one machine. Do not send it coins that matter. Do not expose the RPC port. The mainnet headline and honeypot public keys are pinned. A public network has not been started.

## Self-review, December 2026

This is a reading of the code in this tree. It is not an external audit.

- The modulus is the prime `q = 1_000_003`. Devnet mines dimension 8 with an easy lottery so tests finish. Testnet and the mainnet draft mine dimension 16 at `f = 1600`. On this release build (4 physical cores), one thread found a vector on 8 of 8 seeds in 1,046 ms (7.65 tickets/s). Three threads, the default, found 24 of 24 in 1,032 ms (23.26 tickets/s). The launch lottery accepts 1 hash in 2,791, about 120 seconds for that one machine. k such machines expect about 120/k. Difficulty is ASERT with an 8-hour half-life, anchored at the first block, so one lucky block does not multiply the target by 4. A header must be later than its parent and later than the median time of the last 11 ancestors, and no more than two hours ahead of the node's clock.
- Verification re-runs `find_vector` and accepts only that vector, so a second short vector of the same lattice is not a second ticket. The search is integer fixed-point Gram-Schmidt (scale `1 << 20`, δ = 99/100) plus integer BKZ-2 (coefficients in `-4..=4`). Overflow skips the nonce. There is no `f32` or `f64` in the consensus or proof-of-work crates. fplll is not used. Golden vectors are pinned in the proof-of-work tests. The CI job that runs them on Linux, macOS arm64, and Windows is configured and has not been executed from this draft.
- The canary thresholds are `180/512` (amber) and `210/512` (red). 210 is the highest dimension on the TU Darmstadt SVP Challenge hall of fame as of 2026-12-15 (norm 3808, seed 0, Jintai Ding and Ziyu Zhao, sieving, submitted 2026-01-01): <https://www.latticechallenge.org/svp-challenge/halloffame.php>. Those lattices are not Falcon and not this proof-of-work. Falcon-512's parameter dimension stays 512. A solved dimension of 16 does not turn the gauge red.
- The header commits to a witness root and to the UTXO set after the block. Load checks both, and it checks signatures. Witnesses are not deleted: deleting them would make the node refuse its own history. Editing an output in `chain.redb` fails that load. Rewriting the whole chain, including valid proofs, is still possible for whoever can write the database. There are no public checkpoints yet.
- Gossipsub topics `canary-blocks` and `canary-txs` carry 33-byte announcements. Bodies are still pushed to connected peers and pulled by height. Messages are anonymous, so this is not libp2p's signed peer score. The node keeps its own score, bans at -100, caps connections at 16, and drops a peer that sends more than 40 requests in a second. Frames are capped at 4 MB. Orphans are capped at 32. The mempool caps at 4,096 transactions, 8 MB, and 25 unconfirmed ancestors. None of that is eclipse resistance.
- RPC binds to `127.0.0.1` only. Callers send HTTP Basic auth: user `__cookie__` with the secret in `datadir/rpc.cookie` (mode 0600), or user `canary` with `--rpc-password`. There is no TLS. Anyone who can read the cookie file, or who is on the machine while the wallet is unlocked, can spend.
- Commit-reveal of record vectors is not built. STARK aggregation is not built (`aux` must be zero). The ladder output cannot be spent. Relative locktime is not enforced.
- From height 1 the bounty output (10%) is a honeypot for the scheme that is active when the block is checked. The public key is a real keygen key for that scheme (Falcon-512, ML-DSA-65, Falcon-1024, or SLH-DSA-SHAKE-128s). Mainnet keys are created by `canary honeypot keygen --network mainnet`, which draws OS randomness, prints the public keys, and writes the secrets to an Argon2id + XChaCha20-Poly1305 file. The owner holds that file. The holder can spend the honeypot and trip the scheme red whenever they choose. A stolen key lets an attacker do the same. That is the trade-off for using a real key instead of a uniform polynomial: a break of real keygen can spend this output, and so can the person who kept the secret. Devnet and testnet do not use that file. Their keys are derived from the public seed `canary-honeypot-TEST-ONLY-v1`, which is in the source, so anyone can spend them. Do not use that seed for mainnet. The genesis coinbase commits a hash of the four public keys. Mainnet refuses to start while any of those keys is missing.
- A valid honeypot spend sets that scheme tripped at the end of the block. The next block treats it as red even if the lattice record is still green: primary spends are refused, and a committed SPHINCS+ backup can spend during the migration window (`migration_window` blocks; 30 on devnet, 10,080 on testnet and the mainnet draft). The lattice-record red rule is unchanged and still allows primary spends until the deadline. The mempool rejects primary spends once the scheme is tripped, and it drops pooled primary spends when a honeypot spend arrives, so a revealed key is not relayed ahead of the trip. A miner who ignores the mempool can still include a primary spend in the same block as the honeypot spend. The following block refuses it. If the SLH-DSA honeypot is spent, SLH-DSA spends stop as well, including vaults and backups, because the backup is the same scheme and there is no further rung.
- The miner uses several low-priority threads (default: physical cores minus one, at least one). Eco mode sleeps three times the ticket duration. Tickets per second count successful vectors against wall time. The launch lottery above is that three-thread rate.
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

- A public deployment has not been made. The genesis headline and the four honeypot public keys are pinned in this tree. The launch lottery is one machine's measurement, not a worldwide calibration.
- The gauge uses a published SVP-challenge dimension as a policy ratio. It does not detect a Falcon break.
- An attacker who can write `chain.redb` can still substitute a fully re-mined history. A one-block edit fails the witness commitment, the UTXO commitment, or the proof of work.
- An attacker who can read `rpc.cookie`, or who is on localhost while the wallet is unlocked, can call `sendtoaddress`.
- The integer search fails closed when a coefficient overflows. That skips a nonce on every platform. It can miss a vector that exists. An invalid vector is still rejected.
- The honeypot trips when its real key signs a spend. The holder of the mainnet secret can force that trip. A stolen secret can too. The devnet test spends the published test key. A node refuses to start mainnet when the public keys are missing, and it refuses to start if a test-only honeypot override is set.
- SLH-DSA and ML-DSA are wired and tested for determinism, and the wallet can derive them. The devnet payment test spends with Falcon-512 only. An emergency SLH-DSA spend is covered by the consensus tests, not by the three-node test.
- There is no audit, no bug bounty, and no claim of production readiness.
