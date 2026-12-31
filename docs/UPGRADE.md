# Upgrade notice: CHIRPS20 and built-in contracts

Mainnet and testnet activate CHIRPS20, the native fungible token standard, and the built-in contracts together. The scheduled time is **12:00:00 UTC on Thursday 14 January 2027**.

This is a hard fork. Nodes, miners, pools, wallets, and the desktop app must run a build that includes this upgrade before the chain reaches the switch. Devnet does not schedule this upgrade.

Canary is experimental software. This upgrade has not had an external security audit. No commercial hardware wallet signs Canary transactions.

## When the rules change

The switch is not the wall clock. A block may carry token transactions and contract scripts only when the median time past of its parent is at least `1799928000000`, which is 2027-01-14 12:00:00 UTC.

Median time past is the median timestamp of the parent and up to ten ancestors. A new block must be later than that median. Along one valid chain the median never decreases, so once that chain is past the switch it stays past it. The first block whose parent has reached the scheduled median is the first block that may use the new rules. Blocks before that keep the previous rules.

A reorg can replace the tip with another branch. If that branch's median time past is still below the scheduled time, the new rules are off again on that tip. After a restart, a node replays the stored chain and derives the same result from the median time past. It does not store a separate activation flag.

`getblockchaininfo` reports `mediantime`, `tokens_active`, `tokens_activation_mtp_ms`, `contracts_active`, `contracts_activation_mtp_ms`, `ladder_active`, and `ladder_activation_mtp_ms`.

## What changes at the switch

- Version 2 transactions become valid. They carry CHIRPS20 tokens. Fees stay in CANARY.
- Escrow, M-of-N, and atomic-swap outputs become valid.
- The header UTXO root switches from `canary-utxo-v1` to `canary-utxo-v2`, even in a block that contains no token transaction. An old node rejects that block.
- Existing CANARY outputs, version 1 payments, and the CANARY supply stay valid. A version 1 payment still cannot spend an output that holds tokens.
- Before the switch, an upgraded node rejects version 2 transactions and contract scripts. An old node cannot decode those encodings at all.
- Ladder: a tripped scheme can be spent with the backup key even when that scheme is not the active one. The coinbase stops paying the honeypot bounty to a tripped scheme and pays the next untripped scheme, or the bounty treasury if none remain. When the migration window ends, the ladder skips a rung that is already tripped. Before the switch, those three rules stay as they were.

CHIRPS20 rules are in [TOKENS.md](TOKENS.md). Contract rules are in [CONTRACTS.md](CONTRACTS.md).

## Node operators

1. Install a build that contains this upgrade before 14 January 2027. Confirm `getblockchaininfo` shows `tokens_activation_mtp_ms`, `contracts_activation_mtp_ms`, and `ladder_activation_mtp_ms` equal to `1799928000000`.
2. Keep the node running across the switch. No manual flag turns the rules on.
3. Watch `mediantime`. The new rules apply to the next block only after that median reaches the scheduled time.
4. An old node will fall off the chain at the first block whose parent median time past is at least the scheduled time, because that block's UTXO root uses the new commitment.

Seeds and public explorers need the same build. The explorer in this repository reads a local node and does not change consensus. Any other program that decodes Canary blocks or transactions, including an explorer backend pinned to an older revision, must be rebuilt before the switch. An older decoder cannot read a version 2 trailer or script tags 6 through 8, and it stops at the first block that contains one.

## Miners and pools

A miner that asks this node for work does not need a new template format. `getblocktemplate` returns the full block bytes, including any version 2 or contract transactions the node accepted.

A pool that submits those block bytes unchanged can keep doing that. A pool that rebuilds transactions itself must preserve the version 2 encoding, token amounts, and contract scripts. Dropping the token trailer changes the transaction and makes the block invalid.

Until the parent median time past reaches the scheduled time, the node will not put version 2 or contract transactions in a template.

## Wallet users

Ordinary CANARY balances and version 1 payments do not need a new address format. Upgrade the wallet, CLI, or desktop app before using CHIRPS20 or contracts.

Until the connected node reports that the upgrades are active, token and contract actions stay unavailable. After activation, creating a token, sending a token, and using escrow, multisig, or a swap are ordinary wallet actions. Losing the keys still loses the funds. A multisig output cannot move if fewer than the threshold of keys remain. A swap stays locked until it is filled or the maker cancels it.

No commercial hardware wallet signs Canary. Air-gapped signing is described in [OFFLINE.md](OFFLINE.md). An offline signature is an ordinary Canary signature once it is broadcast. The chain does not record that it was made offline.

## What this upgrade does not include

- An external audit
- Hardware-wallet support
- Token decimals, or more than one token type on one output
- A general smart-contract system, more than five multisig signers, partial swap fills, or an order book
