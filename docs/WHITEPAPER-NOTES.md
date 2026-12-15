# Whitepaper notes (v0.1)

These notes describe the rules this code actually implements. They are not a claim that the parameters are safe, and they are not a substitute for a paper or an audit.

## Proof of work

Mining is Fix A only. For each nonce the miner derives a fresh unstructured q-ary lattice from

`SHAKE256("canary-lattice-A-v1" || H(header without the vector))`.

The header hash includes the nonce, so each nonce is a new lattice. A block is valid when a sign-normalized vector `v` is in that lattice, `||v||` is within `f` times the Gaussian heuristic, and

`SHA3-256("canary-block-v1" || header including v) < lottery_target`.

Verification checks membership, the integer norm bound, and equality with the single vector `find_vector` returns. The comparison is

`||v||² · TWO_PI_E_NUM · 1_000_000 ≤ f_millis² · n · q · TWO_PI_E_DEN`

with `TWO_PI_E_NUM = 17_079_468_445_347` and `TWO_PI_E_DEN = 1_000_000_000_000`. Overflow fails closed.

The modulus is the prime `q = 1_000_003` at every dimension. Devnet pins dimension 8 and an easy lottery so the three-node test stays fast. Testnet and the mainnet draft pin dimension 16 and `f = 1600`. The launch lottery is 1 in 2,791, from a release measurement on this 4-core machine: three threads found 24 of 24 dimension-16 vectors in 1,032 ms. One thread took 1,046 ms for 8 vectors. See [SECURITY.md](SECURITY.md) for the SVP-record citations behind the gauge. BKZ-2 in this miner is an integer coefficient search, not fplll. fplll was skipped because it is LGPL.

`find_vector` is the only accepted vector, so one lattice is one ticket. Sign-normalization still rejects `-v`. The search is integer fixed-point LLL (scale `1 << 20`) and integer BKZ-2. It does not use floating point. Golden vectors are in the proof-of-work tests. The multi-OS CI job that re-runs them is configured and has not been run from this draft.

Ring and NTRU lattices are not used. A fixed lattice with a new CVP target per nonce is not used.

The header field `aux` must be zero. It is reserved for a future STARK aggregate commitment. That aggregation is not built. Commit-reveal for record-breaking canary vectors is not built: the solved dimension is public in the header immediately.

## Retarget

Difficulty is ASERT (the Bitcoin Cash aserti3-2d integer approximation), anchored at height 1 so a genesis timestamp in the past does not make the first blocks easiest. Height 1 uses the launch target. Later blocks set the target from how far the parent is ahead of or behind a schedule of one block per target spacing, with an 8-hour half-life. One fast block barely moves the target. The result is clamped to `[target_min, target_max]`. Dimension and `f` stay at the network's launch values. A header must be later than its parent and later than the median of the last 11 ancestor timestamps, and it must be no more than two hours ahead of the node's clock.

## Money

`1 CANARY = 100_000_000` feathers. The main subsidy starts at `1_000_000_000` feathers and halves every `1_050_000` blocks by an integer right shift (`initial >> era`), the same rule Bitcoin uses, until the shift is zero. Era 29 pays 1 feather. Era 30 pays 0. The sum over every non-zero era is exactly `2_099_999_986_350_000` feathers, or 20,999,999.8635 CANARY. The gap under 21,000,000 CANARY is `1_050_000 * popcount(1_000_000_000) = 13_650_000` feathers, which is 0.1365 CANARY.

The tail is a separate stream of `30_000_000` feathers (0.3 CANARY) added at every height, including height 0 and including heights where the main subsidy is already zero. It is not a floor under the halved reward, and it is not included in the 20,999,999.8635 figure. The tail has no cap.

Height 0 burns the combined subsidy (main plus tail, 10.3 CANARY) in a `Null` output. From height 1 the coinbase has three outputs that split that combined amount: miner (85% plus fees), a honeypot for the active scheme (10%), and the ladder treasury (5%). Any remainder of the integer split goes to the miner. The ladder output and `Null` are unspendable. The honeypot public key is a real keygen key. On mainnet the owner generates it with `canary honeypot keygen` and holds the secret offline. The holder can spend the honeypot and trip that scheme red at will. A stolen key lets an attacker do the same. Devnet and testnet use a published test seed, so anyone can spend those honeypots. A valid spend trips that scheme at the end of the block. From the next block, spends signed by it are refused and the SPHINCS+ backup can spend for `migration_window` blocks. The same red state is also reached by the lattice-record rule, which still allows primary spends until the deadline. The mempool refuses primary spends once the scheme is tripped. SLH-DSA has no further rung: spending its honeypot stops SLH-DSA spends, including backups.

Consensus accepts a zero fee. The mempool and the wallet require `relay_fee_feathers_per_byte` (1 on devnet) times the canonical encoding length. Fees are feathers, not a fraction of a CANARY in the protocol.

Coinbase maturity is 1 block on devnet and 100 on the mainnet draft. A transaction cannot spend its own outputs. Mempool transactions must already have their inputs in a block. Chains of unconfirmed parents are not accepted.

## Addresses and keys

Addresses are Bech32m with human-readable part `canary`, so they start with `canary1`. A standard address commits to `H(scheme || pubkey)` and `H(SPHINCS+ backup pubkey)` from the same seed index. The full public key appears only in the spend. A vault address is SLH-DSA only and is opt-in. Hashes are SHA3-256 and 256 bits wide.

The mnemonic is 24 BIP39 words from 256 bits of OS entropy. An optional BIP39 passphrase is mixed in by the standard BIP39 PBKDF2. The wallet file stores the words, encrypted, and a SHA3-256 tag of the resulting seed so a wrong passphrase is rejected. The passphrase itself is not written to disk. Losing it means the words open a different wallet. The encryption password only unwraps the local file. The seed is split by

`SHAKE256("canary-subseed-v1" || master || scheme || index)`.

That is not BIP-32. Falcon, ML-DSA, and SLH-DSA key generation consume that sub-seed. There is no silent fallback to an OS-random key.

The scheme ladder is Falcon-512, then ML-DSA-65, then Falcon-1024, then SLH-DSA-SHAKE-128s. A red canary opens a migration window. During the window the current scheme and the backup key can both spend. After the deadline the current scheme is disabled and the next scheme becomes active. Backup spends are rejected while the gauge is green or amber. SLH-DSA is not disabled by the lattice gauge. The desktop shows the gauge. A dedicated migration button is not in the UI yet; the wallet library can build the migration transaction.

## Fork choice

The best chain is the one with the most cumulative work, not the most blocks. Equal work breaks toward the lower header hash. A failed reorg reconnects the previous canonical blocks. Witnesses may be deleted after 144 blocks. Replaying those blocks skips signature checks and trusts this node's own database.

## Network identifiers

Devnet magic is `0x434E4456` (`CNDV`). The mainnet draft is `0x43414E59` (`CANY`). The node refuses to launch or mine mainnet.
