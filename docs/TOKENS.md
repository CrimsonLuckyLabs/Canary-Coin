# CHIRPS20

CHIRPS20 is the native fungible token standard on Canary. This is its first version. Token-for-CANARY swaps are specified in [CONTRACTS.md](CONTRACTS.md) and stay inactive until contracts are activated.

Mainnet and testnet activate CHIRPS20 at `TOKEN_CONTRACT_ACTIVATION_MTP_MS = 1_799_928_000_000` (2027-01-14 12:00:00 UTC). A block may carry tokens when its parent's median time past is at least that value. Devnet leaves `tokens_activation_mtp_ms` unset. Tests set `Some(0)` so the rules apply from the first block. Until the parent median time past reaches the scheduled time, upgraded nodes reject version 2 transactions and keep the old UTXO commitment, so existing history, transactions, and the CANARY supply stay valid. The operator steps are in [UPGRADE.md](UPGRADE.md).

## What a token is

Anyone can create a token by choosing a name, a ticker, and a fixed supply. The whole supply is paid to the creator. After that, nobody can mint more. There is no reissue, freeze, admin key, or creator privilege.

Each token has a 32-byte id:

`SHA3-256("canary-token-id-v1" || genesis || first input || name || ticker || supply || creator script)`

The domain string `canary-token-id-v1` is part of the token id. Renaming the standard to CHIRPS20 does not change that string.

A copied ticker does not make two tokens the same. Wallets and the explorer key balances by the id, and they show the creator address and how much the creator still holds.

Users can create, send, and burn tokens. Fees are paid in CANARY. Every upgraded node checks token transactions and rejects a transaction that creates extra units or spends tokens the signer does not own.

## Ideas taken from other systems

From Cardano native assets:

- Tokens live in the same UTXO set as the base currency.
- Identity is a hash, not a display name.
- A token output must carry a minimum of the base currency (`TOKEN_CARRIER_FEATHERS`, 10,000 feathers).
- Token quantities are conserved. Fees stay in the base currency.

From Ravencoin assets:

- Issue, transfer, and burn are ordinary transactions on a Bitcoin-like UTXO chain.
- A burn is explicit.

Not taken from Ravencoin: unique user-chosen names as identity, reissuance, ownership tokens, restricted assets, and a required burn to reserve a name. Those add privilege or make a ticker look like proof of identity.

## Rules

- Version 1 transactions stay valid and keep the old encoding.
- Version 2 transactions append a canonical token trailer. The trailer is part of the txid and the signature hash.
- Before the parent median time past reaches the activation time, version 2 is rejected.
- A version 1 transaction cannot spend an output that holds tokens. An ordinary CANARY payment therefore cannot drop tokens.
- The signature hash covers the version 2 trailer, so changing a token id, amount, name, ticker, supply, or burn after signing fails verification.
- The sighash also covers the genesis hash, so a token transaction cannot be replayed onto another Canary network. Spending the same output twice is rejected by the UTXO set.
- There is no admin key, freeze, reissue, or creator privilege after the issue transaction.
- Token outputs must pay a spendable address and carry at least the carrier amount.
- Names are 1 to 32 bytes of ASCII letters, digits, space, `.`, `-`, and `_`, with no leading, trailing, or doubled spaces. Tickers are 2 to 8 uppercase letters or digits. `CANARY` is reserved.
- Supply is from 1 to 1,000,000,000,000,000.
- One transaction may touch at most 8 token ids and 16 token outputs.
- After activation, the header UTXO root uses `canary-utxo-v2` and commits to token holds.

## Operators

Node, seed, pool, and miner operators must run this build before the parent median time past reaches 2027-01-14 12:00:00 UTC. An old node cannot decode a version 2 transaction and will reject those blocks. After activation, the UTXO root changes even if a block carries no token transaction, so an old node leaves the chain at that boundary. Pools that submit the node's `getblocktemplate` bytes do not need a new template format: the template already includes the transactions the node accepted. A pool that rebuilds transactions itself must preserve the version 2 encoding.

## Not built yet

- Token decimals
- Multiple token types on one output
