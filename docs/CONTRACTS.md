# Built-in contracts

This is the first version of built-in contracts on Canary. There is no virtual machine and no general smart-contract language. Escrow, M-of-N payments, and atomic swaps are fixed output scripts, next to CHIRPS20 tokens.

Mainnet and testnet activate these contracts at `TOKEN_CONTRACT_ACTIVATION_MTP_MS = 1_799_236_800_000` (2027-01-06 12:00:00 UTC), the same median-time-past switch as CHIRPS20. A block may carry contract outputs and contract spends when its parent's median time past is at least that value. Devnet leaves `contracts_activation_mtp_ms` unset. Tests set `Some(0)`. Until the switch, upgraded nodes reject contract outputs and contract spends. The operator steps are in [UPGRADE.md](UPGRADE.md).

Tokens and contracts have separate activation flags, and this release sets both to the same time on mainnet and testnet. A contract can lock CANARY, and once CHIRPS20 is also active it can lock a CHIRPS20 token. Fees are paid in CANARY.

## Design

Terms live in the output script, so the txid and the signature hash cover them. A party is the same identity as a wallet address, including the SLH-DSA backup. After a scheme is disabled, that backup can still authorize the contract, so a migration does not freeze the funds.

There is no admin key, freeze, or extra mint. Old nodes reject the new script tags and the new witness tag, so this is a hard fork.

A contract output is an ordinary UTXO. Restart and reorg follow the existing undo and replay path.

## Escrow

Buyer, seller, and arbiter must be three distinct addresses. The creating transaction chooses a timeout height and a later claim height, both within 50,000 blocks.

- Buyer and seller together, or the arbiter alone, can release the locked funds to the seller.
- Buyer and seller together, the arbiter alone, or the buyer alone at or after the timeout, can refund the buyer.
- The seller alone can claim at or after the claim height.

The destination must receive the locked CANARY and the full token hold. Escrow input `i` is settled only by output `i`, so one payment cannot release two escrows. The fee has to come from other inputs. After the claim height, a buyer timeout refund and a seller claim can both be valid; the first confirmed spend wins.

## Multi-approval payments

An output names 2 to 5 distinct signers in canonical order and a threshold from 1 to that count. A spend needs that many distinct valid signatures. Duplicate or unsorted signers are rejected when the output is decoded. If fewer than the threshold of keys remain, the funds cannot move.

## Atomic swaps

The maker locks an offer of CANARY or one token, and names the asset and amount wanted in return. The two asset ids must differ. Before the expiry height, anyone can fill the swap by paying the maker the wanted asset in the same transaction. The fill carries no signature: payment and delivery happen together or not at all. Swap input `i` is settled only by output `i`, so one payment cannot fill two offers.

The maker can cancel at any time, including after expiry, and must receive the offered asset back, including the CANARY locked with a token offer. Cancel input `i` is settled only by output `i`. A fill at or after expiry is rejected.

## Wallets

`canary wallet contracts`, the desktop Contracts screen, and the explorer show open outputs. Cooperative escrow and multisig spends that this wallet cannot finish alone return the partial transaction so another signer can run `signcontract`.

This wallet spends one contract at a time. It puts that contract first among the inputs and puts the settlement payment first among the outputs. A transaction that spends more than one escrow or swap must put each settlement payment at the same index as the contract input it pays.

## Not built yet

- A general smart-contract system
- More than five multisig signers
- Partial fills or order books
