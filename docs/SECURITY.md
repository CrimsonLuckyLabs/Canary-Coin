# Security notes for v0.1

Nothing in this repository has been audited. The devnet is for development on one machine. Do not send it coins that matter. Do not expose the RPC port. Mainnet parameters exist so the identifiers stay stable, and the node refuses to start them.

## What is assumed or stubbed

- Proof of work uses `q = 257` and dimension 8. A short vector is easy to find. The lottery target is what makes a block rare only when it is not set to the maximum, and devnet starts at the maximum so blocks are cheap. This is not the large-q lattice from the design report, and a naive extrapolation of that report to Falcon's dimension is not a security proof.
- The miner is a floating-point LLL (`δ = 0.99`) plus a short integer search. It is a heuristic. Consensus does not re-run it. Two machines may find different vectors; only the witness is checked, and that check is integer arithmetic. BKZ is not implemented. Sieving is not implemented.
- One lattice can yield several short vectors. Each is another lottery ticket. That advantage is documented and not closed.
- The canary gauge compares the largest solved dimension with a configured parameter dimension. Falcon-512 uses 512 (the ring degree `n`, not `2n`). ML-DSA-65 uses 256 as a placeholder, not a reduction. SLH-DSA uses `u16::MAX` because a lattice gauge does not apply to it. On devnet the solved dimension is 8, so the gauge stays green. Red is implemented and tested with a lowered parameter dimension. The default thresholds are not a claim about when Falcon-512 is broken.
- Commit-reveal of record vectors is not built. STARK signature aggregation is not built (`aux` must be zero).
- Bounty and ladder outputs cannot be spent. Relative locktime is not enforced. The sequence field is stored and ignored.
- Witness pruning trusts the local database. A database written by someone else is not authenticated. Signature checks are skipped only when every non-coinbase witness is empty.
- libp2p floods blocks and transactions to connected peers and pulls missing heights one block at a time. Gossipsub, peer scoring, and eclipse resistance are not built. A BLAKE3 checksum on the frame is not a consensus hash. The node checks SHA3-256, the Merkle root, and the lattice witness after decode.
- JSON-RPC binds to `127.0.0.1` and has no authentication and no TLS. Anyone who can reach the port can spend an unlocked wallet.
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
| Network | `libp2p` 0.56 (noise, yamux, tcp, cbor request-response, ping). | Transport library. The protocol on top is new and unaudited. |

Do not describe these dependencies as audited because they appear in this list.

## Open risks

- A public deployment of the devnet parameters would be trivial to mine.
- The gauge will not warn about a real Falcon break at dimension 8.
- An attacker who can write `chain.redb` can feed the node a history it will not re-verify after pruning.
- An attacker on localhost can call `sendtoaddress` while the wallet is unlocked.
- Extra short vectors remain an unpriced advantage.
- The floating-point miner can fail to find a vector that exists. That loses a race; it does not accept an invalid block.
- SLH-DSA and ML-DSA are wired and tested for determinism, and the wallet can derive them. The devnet payment test spends with Falcon-512 only. An emergency SLH-DSA spend is covered by the consensus tests, not by the three-node test.
- There is no audit, no bug bounty, and no claim of production readiness.
