# Canary whitepaper

This document specifies the Canary protocol as implemented in this repository. Every constant, formula, and status statement below is taken from the current source on `main`. It describes that code. It is not a formal third-party security audit, and it is not a claim that the parameters are safe.

Canary is a post-quantum proof-of-work cryptocurrency. The ticker is **CANARY**. The base unit is a **feather**: `1 CANARY = 100_000_000` feathers. Amounts are `u64` feathers. The first signature scheme is Falcon-512. Blocks are found with lattice proof of work. There is no premine.

Related reading: [SECURITY.md](SECURITY.md) (self-review and open risks) and [SIGNING.md](SIGNING.md) (optional installer signing).

## Networks and launch status

Three networks are defined in `NetworkParams`:

| Network | Magic | Address prefix | P2P / RPC | Dimension | `f_millis` | Spacing | Coinbase maturity | Migration window |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Devnet | `0x434E4456` (`CNDV`) | `dcanary` | 18420 / 18421 | 8 | 1_600 | 8 seconds of header time | 1 | 30 blocks |
| Testnet | `0x434E5453` (`CNTS`) | `tcanary` | 18520 / 18521 | 16 | 1_600 | 120_000 ms | 100 | 10_080 blocks |
| Mainnet | `0x43414E59` (`CANY`) | `canary` | 18620 / 18621 | 16 | 1_600 | 120_000 ms | 100 | 10_080 blocks |

Mainnet genesis is fixed in the source. The headline is `2026-12-05 UK backs 11 firms with over 140m pounds for quantum testbeds`. The genesis hash is `2e3eda3849a528b9496cb3d9c258523dade38bbb1ee1a3e741e959c85d3bb1db`. The four honeypot public keys are stored as constants in `MAINNET_HONEYPOT_PUBLIC`. `NetworkParams::mainnet_draft()` sets `launchable` when that headline is not a placeholder and every honeypot public key has the scheme’s length. The node starts mainnet under those conditions, and mining is allowed. The CLI default network is mainnet. The desktop app starts a mainnet node on `127.0.0.1:18621`. If neither `--seed` nor a seed file is given, a mainnet node connects to `iriguchi.proxy.rlwy.net:29867` and `reseau.proxy.rlwy.net:32116`.

A node refuses to start a network whose `launchable` flag is false. It also refuses mainnet when any honeypot public key is missing or the wrong length, and it refuses any network that has a test-only honeypot override set.

Genesis time on every network is `1_735_689_600_000` milliseconds (2025-01-01 00:00:00 UTC). Genesis is assembled by the node. It is not mined: the genesis header carries an empty vector, nonce 0, and `aux` of zero. Mainnet pins settled header hashes at heights 1, 10000, 20000, and 29000. Devnet and testnet leave `checkpoints` empty.

The software is experimental.

## Proof of work

Each nonce derives a fresh unstructured q-ary lattice. The header lattice seed is

`SHA3-256("canary-lattice-seed-v1" || header without the vector)`.

The lattice matrix is then expanded from

`SHAKE256("canary-lattice-A-v1" || lattice_seed)`.

The header hash includes the nonce, so each nonce is a new lattice. A block is valid when a sign-normalized vector `v` is in that lattice, `||v||` is within the bound set by `f_millis`, the vector equals the single vector `find_vector` returns, and

`SHA3-256("canary-block-v1" || header including v) < lottery_target`.

Hashes compare as big-endian integers. Verification of an untrusted block checks vector shape, membership, the integer norm bound, equality with `find_vector`, and the lottery. Replay of a block already stored on disk still checks membership, the norm bound, and the lottery, and skips the integer LLL search.

The consensus inequality, before the integer division used in the code, is

`||v||² · TWO_PI_E_NUM · 1_000_000 ≤ f_millis² · n · q · TWO_PI_E_DEN`

with `TWO_PI_E_NUM = 17_079_468_445_347` and `TWO_PI_E_DEN = 1_000_000_000_000`. Those two integers are `2πe` rounded down and scaled by `10^12`. The code computes the maximum allowed squared norm by integer division and accepts `0 < ||v||² ≤ max`. If the squared-norm or bound arithmetic overflows, verification fails. Each coordinate of `v` must satisfy `|c| ≤ 1_000_000`. The zero vector is rejected. Sign-normalization requires the first nonzero coordinate to be positive, so `-v` is rejected.

The modulus is the prime `q = 1_000_003` at every dimension. Dimension must be even and in `8..=128`. The matrix is `m × m` with `m = dimension / 2`. Devnet uses dimension 8 and a lottery that accepts every hash (`initial_target = target_max`) so the three-node test completes quickly. Testnet and mainnet use dimension 16 and `f_millis = 1_600`. Dimension and `f_millis` stay at those launch values; retarget changes only the lottery.

The launch lottery is `target_one_in(2_791)`, that is `floor(2^256 / 2_791)`. The odds `2_791` are recorded in `LAUNCH_LOTTERY_ODDS` from a release measurement dated 2026-12-15 on Linux x86_64 with 4 physical cores, integer LLL, `q = 1_000_003`, `f_millis = 1_600`: one thread found a vector on 8 of 8 seeds in 1,046 ms (7.65 tickets/s); three threads found 24 of 24 in 1,032 ms (23.26 tickets/s). At that three-thread rate, 2,791 tickets is about 120 seconds on that one machine. A different CPU will not match this number. See [SECURITY.md](SECURITY.md) for the SVP-record citations behind the lattice-record thresholds.

`find_vector` is the only accepted vector, so one lattice is one ticket. The search is integer fixed-point LLL with Gram–Schmidt scale `1 << 20` and Lovász parameter `δ = 99/100`, then integer BKZ-2. BKZ-2 here is a coefficient search over pairs of reduced vectors with coefficients in `-4..=4`. fplll is not used. The consensus and proof-of-work code does not use floating point. Fixed reference vectors are stored in the proof-of-work tests. `.github/workflows/ci.yml` defines a multi-OS job that re-runs those tests. That workflow runs only when started manually (`workflow_dispatch`).

Miners call `find_vector_mine`, which returns that same vector. Untrusted blocks still re-run `find_vector`. The miner search is specified in [MINING.md](MINING.md). It does not change the proof.

Ring and NTRU lattices are not used. A fixed lattice with a new CVP target per nonce is not used.

The header field `aux` must be zero. It is reserved for a future STARK aggregate commitment. That aggregation is not implemented. Commit-reveal for record-breaking canary vectors is not implemented: the solved dimension is public in the header immediately.

## Retarget

Difficulty is ASERT, using the Bitcoin Cash aserti3-2d integer approximation, including a cubic approximation of the fractional part. The relative error of that cubic approximation is under 0.013%. The half-life is `ASERT_HALF_LIFE_MS = 8 * 60 * 60 * 1000` (8 hours).

The anchor is height 1, so a past genesis timestamp does not make the first blocks the easiest. Height 1 uses the launch target. Later blocks set the target from how far the parent is ahead of or behind a schedule of one block per `target_spacing_ms`, measured from the height-1 timestamp. One fast block changes the target only slightly. If the integer shift is greater than 4_096 the result is `target_max`; if it is less than -4_096 the result is `target_min`. The result is otherwise limited to the range `[target_min, target_max]`.

`target_max` is 32 bytes of `0xff`. `target_min` is `0x00 0x00 0x0f` followed by 29 bytes of `0xff`, which accepts about one hash in 2^20.

### Difficulty upgrade

`target_min` is a ceiling on difficulty. With more hashrate than it expects, the target stays at `target_min`, blocks come faster than `target_spacing_ms`, and the height-1 schedule keeps counting the chain further ahead. Removing the ceiling alone would ask for all of that time back in the next block.

Mainnet and testnet therefore change the rule once, at `DIFFICULTY_UPGRADE_MTP_MS = 1_798_102_800_000` (2026-12-24 09:00:00 UTC). The trigger is the median time past of a block's parent: the same median of the parent and up to ten ancestors that the timestamp rule uses. Median time past never decreases along a valid chain, so once a chain is past the switch it stays past it.

The upgrade anchor is the first block at height 1 or above whose median time past is at least the activation time. Every block whose parent's median time past is at least the activation time uses ASERT anchored at the upgrade anchor: the anchor's own `lottery_target` and timestamp replace the launch target and the height-1 timestamp, and `height_diff` counts from the anchor. The anchor's child therefore keeps the anchor's target. The new hardest target is the integer 1, so there is no practical ceiling. Blocks before the switch are unchanged. Schedule error from before the anchor is not carried over in either direction.

Nodes without the upgrade expect the launch rule after the switch and reject blocks that follow the upgrade; upgraded nodes reject blocks that do not. Every node and miner on the network needs the upgrade before the switch. Devnet has no upgrade. `getblockchaininfo` reports `difficulty_upgrade` with the activation time, the tip's median time past, and the anchor height once active.

### ASERT retune

An 8-hour half-life absorbs a doubling or halving of hashrate over 8 hours of schedule error. On a young network where one miner can bring most of the hashrate, that is slow: when a miner with 4/5 of the hashrate leaves, blocks stay well above 2 minutes for more than a day.

Mainnet and testnet therefore shorten the half-life once more, to `ASERT_RETUNE_HALF_LIFE_MS = 2 * 60 * 60 * 1000` (2 hours), at `ASERT_RETUNE_MTP_MS = 1_798_200_000_000` (2026-12-25 12:00:00 UTC). The trigger and the anchor work as for the difficulty upgrade: the retune anchor is the first block at height 1 or above whose median time past is at least the activation time, its child keeps the anchor's target, and later blocks use ASERT from the anchor's target and timestamp with the 2-hour half-life. The hardest target stays the integer 1. Blocks before the switch are unchanged.

With constant hashrate either half-life settles on exactly 120 seconds, and the daily average stays within about 2 seconds of it. Individual blocks still vary, because finding a block is random. What changes is how quickly the average returns to 2 minutes after a large change in hashrate. In the deterministic simulation in the tests, blocks are back within 10% of 2 minutes after a 5x drop in 10 hours instead of 24. A block timestamped at the two-hour future limit makes only the next block's target 2x easier (1.19x with 8 hours).

Nodes without the retune reject blocks after the switch, so every node and miner needs it before then. Devnet has no retune. `getblockchaininfo` reports `asert_retune` with the activation time, the half-life, and the anchor height once active.

A header must be strictly later than its parent and strictly later than the median of the last 11 ancestor timestamps (or of every ancestor, when fewer than 11 exist). It must be no more than `max_future_ms` (two hours) ahead of the node's clock.

## Money and supply

`1 CANARY = 100_000_000` feathers.

The main subsidy starts at `INITIAL_SUBSIDY = 1_000_000_000` feathers (10 CANARY) and halves every `HALVING_INTERVAL = 1_050_000` blocks by an integer right shift (`initial >> era`). Era 29 pays 1 feather. Era 30 pays 0. The sum over every non-zero era is exactly `MAIN_SUPPLY_FEATHERS = 2_099_999_986_350_000` feathers, or 20,999,999.8635 CANARY. The difference from 21,000,000 CANARY is `1_050_000 * popcount(1_000_000_000) = 13_650_000` feathers, which is 0.1365 CANARY.

The tail is a separate stream of `TAIL_SUBSIDY = 30_000_000` feathers (0.3 CANARY) added at every height, including height 0 and including heights where the main subsidy is already zero. It is paid in addition to the halved main subsidy. It does not replace that subsidy with a minimum payout. It is not included in the 20,999,999.8635 figure. The tail has no cap.

Height 0 pays the combined subsidy (main plus tail, `1_030_000_000` feathers, 10.3 CANARY) to a `Null` output. That output cannot be spent. The genesis coinbase also carries two zero-value `Note` outputs: the headline (at most 80 bytes) and the 32-byte honeypot commitment. That commitment is `SHA3-256` under domain `canary-honeypot-keys-v1` over four parts, one per ladder scheme in order. Each part is the scheme index as one byte, the public-key length as a little-endian `u32`, and the public-key bytes. Later blocks cannot create `Note` outputs.

From height 1 the coinbase has three outputs that split the combined subsidy: miner (85% plus fees), a honeypot for the scheme that is active when the block is checked (10%), and the ladder treasury (5%). `split_subsidy` uses integer division; any remainder goes to the miner. The miner output must be `PayToKey` or `Vault`. The honeypot output is `Honeypot { scheme }` for the active scheme. The ladder output is `Treasury { Ladder }`. `Treasury` and `Null` have no spend path. From height 1, coinbase `extra` must store that height in the high 32 bits (`COINBASE_UNIQUE_FROM = 1`).

Consensus accepts a zero fee. A transaction fee is input sum minus output sum, in feathers. The mempool and the wallet require `relay_fee_feathers_per_byte` times the canonical encoding length. That rate is `DEFAULT_FEE_FEATHERS_PER_BYTE = 1` on devnet, testnet, and mainnet. Fees are feathers.

Coinbase maturity is 1 block on devnet and 100 on testnet and mainnet. A transaction cannot spend an output created by that same transaction. A later transaction in the same block may spend an output created earlier in that block. Absolute `lock_time` is a block height; zero means unlocked. Relative locktime is not implemented.

The mempool accepts a transaction whose inputs are already in a block or already in the pool. Ancestor chains are capped at 25 transactions. The pool is limited to 4,096 transactions or 8 MB. Two pool transactions cannot spend the same output; the first accepted transaction is kept. Encoded size above `MAX_TX_BYTES` (100_000) is refused.

CHIRPS20 is the native fungible token standard. It is a hard fork specified in [TOKENS.md](TOKENS.md). Mainnet and testnet set `tokens_activation_mtp_ms` to `1_799_928_000_000` (2027-01-14 12:00:00 UTC). A block may carry version 2 transactions when its parent's median time past is at least that value. After that switch the UTXO commitment is `canary-utxo-v2`. Devnet leaves the activation unset. Tests may set the activation to `Some(0)`. Token identity is a hash, supply is fixed at issue, and a version 1 transaction cannot spend an output that holds tokens.

Built-in contracts are the same hard fork, specified in [CONTRACTS.md](CONTRACTS.md). Mainnet and testnet set `contracts_activation_mtp_ms` to the same median time past. Devnet leaves it unset. The contracts are escrow, M-of-N payments, and atomic swaps. They are fixed scripts, not a virtual machine. The switch, and the steps for operators, are in [UPGRADE.md](UPGRADE.md).

## Honeypot and canary trigger

The honeypot output uses a public key from a real generated keypair for the active scheme.

On mainnet the four public keys are compiled in, in ladder order: Falcon-512, ML-DSA-65, Falcon-1024, SLH-DSA-SHAKE-128s. They are stored in `crates/canary-consensus/src/keys/`. The matching secret file is not in this repository. `canary honeypot keygen --network mainnet` draws OS randomness, prints the public keys, and writes the secrets to an Argon2id + XChaCha20-Poly1305 file (mode 0600 on Unix). It refuses to overwrite that file and does not print the secrets. After keygen, those public keys have to be stored as constants and the binary rebuilt. The holder of the secret file and its password can spend the honeypot and trip that scheme. A stolen key lets an attacker do the same. That is the trade-off of using a real key: a break of the scheme can spend the output, and so can whoever holds the file.

Devnet and testnet do not use that file. Their honeypot keys are derived from the public seed `canary-honeypot-TEST-ONLY-v1`. Anyone who can read the source can spend those honeypots.

A valid honeypot spend sets that scheme `tripped` at the end of the block. The next block treats the scheme as red even if the lattice record is still green: primary spends of a tripped scheme are refused, and a committed SLH-DSA backup can spend while the lattice-record status is red or the scheme is disabled. The trip is applied at the end of the block, so a miner can still include a primary spend in the same block as the honeypot spend. The following block refuses it.

The mempool refuses primary spends of a scheme once that scheme is tripped, and it also refuses them while a honeypot spend of that scheme is already in the pool. When a honeypot spend enters the pool, pooled primary spends of that scheme are dropped.

The same red state is also reached by the lattice-record rule. Amber is `max_solved / param_dim >= 180/512`. Red is `>= 210/512`. The parameter dimensions are Falcon-512: 512, ML-DSA-65: 256, Falcon-1024: 1024, SLH-DSA: `u16::MAX` (the lattice-record status does not apply). `max_solved` is the highest block `dimension` seen after genesis. A solved mining dimension of 16 does not turn the lattice-record status red. The lattice-record red rule still allows primary spends until the migration deadline. Reaching red opens `migration_deadline = height + migration_window` when no window is already open and the active scheme is not SLH-DSA. The block at the deadline still validates under the previous state. After that block is applied, the current scheme is disabled and the next scheme becomes active.

SLH-DSA is the last scheme. There is no scheme after it. Spending its honeypot stops SLH-DSA spends, including vaults and backups, because the backup is the same scheme.

## Addresses, keys, and the signature ladder

Addresses are Bech32m. Mainnet uses human-readable part `canary` (`canary1…`). Testnet uses `tcanary`. Devnet uses `dcanary`.

A standard address (version 0) commits to the scheme id, `SHA3-256("canary-pk-v1" || scheme || pubkey)`, and `SHA3-256("canary-backup-v1" || slh-dsa || backup_pubkey)`. The backup key is SLH-DSA-SHAKE-128s from the same seed index and the same derivation chain as the primary key. The full public key appears only in the spend witness. A vault address (version 1) is SLH-DSA only and commits only to `SHA3-256("canary-pk-v1" || slh-dsa || pubkey)`. Consensus accepts vault outputs. The wallet’s `new_address` path issues standard addresses. Hashes are SHA3-256 and 256 bits wide.

The mnemonic is 24 BIP39 words from 256 bits of OS entropy. An optional BIP39 passphrase is mixed in by the standard BIP39 PBKDF2-HMAC-SHA512. The wallet file stores the words, encrypted with Argon2id and XChaCha20-Poly1305, and a SHA3-256 tag `canary-seed-tag-v1` of the resulting seed so a wrong passphrase is rejected. Recommended Argon2id parameters are 19_456 KiB, `t = 2`, `p = 1`. The passphrase itself is not written to disk. Losing it means the words open a different wallet. The encryption password only decrypts the local file.

Legacy sequential addresses derive a sub-seed by

`SHAKE256("canary-subseed-v1" || master || scheme || index_le32)`.

New receive (`chain` 0) and change (`chain` 1) addresses derive

`SHAKE256("canary-subseed-v2" || master || scheme || chain || index_le32)`.

That derivation is not BIP-32. Falcon-512, ML-DSA-65, Falcon-1024, and SLH-DSA-SHAKE-128s key generation consume that 32-byte sub-seed. There is no fallback to an OS-random key. Older sequential addresses still load, count toward the balance, and spend.

The scheme ladder is Falcon-512, then ML-DSA-65, then Falcon-1024, then SLH-DSA-SHAKE-128s. During a migration window the current scheme and the backup key can both spend, except that a honeypot trip refuses primary spends of the tripped scheme immediately from the next block. After the deadline the current scheme is disabled and the next scheme becomes active. Backup spends are rejected while the lattice-record status is green or amber. SLH-DSA is not disabled by the lattice-record status.

The desktop Security screen shows the lattice-record status and a migration control. The control is a three-step confirmation that calls the node `migrate` RPC with the early flag. That call moves every mature, unreserved output on the active scheme to a fresh address on the next scheme that is not tripped or disabled, signed with the primary key unless the scheme is already disabled. The same move is `canary wallet migrate --early`, or RPC `migrate` with `true`. Without that flag, `migrate` sweeps tripped or disabled schemes and leaves healthy coins on the active scheme. Voluntary migration while the lattice-record status is green is allowed: it is an ordinary primary-key spend to the next scheme.

## Fork choice and storage

The best chain is the one with the most cumulative work, not the most blocks. Block work is

`dimension³ · floor(1_600_000 / f_millis) · 2^256 / lottery_target`,

with `f_millis` floored at 1 and `dimension` floored at 2. When cumulative work is equal, the chain with the lower header hash is chosen. A failed reorganization reconnects the previous canonical blocks.

`prune_witness_depth` is 144, and the node calls `prune_witnesses` with that depth. Witness deletion is disabled: `Store::prune_witnesses` returns without writing. Witnesses stay in the stored body so the header witness commitment can be rechecked on load. Load replays stored blocks with `consider_stored`: signature checks still run, and the integer LLL search is skipped because the block was already accepted under full verification when it was first stored. Untrusted blocks from peers, RPC, mining, or import still run `find_vector`.

The header also commits to the UTXO set after the block. Load checks the witness root, the UTXO root, parent linkage, and signatures.

## Network identifiers

| Network | Magic | ASCII |
| --- | --- | --- |
| Devnet | `0x434E4456` | `CNDV` |
| Testnet | `0x434E5453` | `CNTS` |
| Mainnet | `0x43414E59` | `CANY` |

Mainnet P2P uses port 18620. RPC remains on `127.0.0.1:18621`.
