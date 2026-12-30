# Offline signing

Canary does not currently support any commercial hardware wallet. This page describes the air-gapped flow that is built, and what a real device would still need.

No device in this repository has been tested. The tests sign with a software wallet standing in for the offline machine.

## What exists today

Canary signatures are Falcon-512 at launch, then ML-DSA-65, Falcon-1024, and SLH-DSA-SHAKE-128s. A spend also commits to Canary's own signature hash: genesis, the witness-free transaction, the input index, and the prevout value and script. CHIRPS20 transfers use a version 2 trailer. Escrow, multisig, and swaps use contract scripts and a contract witness.

As of December 2026:

- Ledger's December 2026 note says ML-DSA and ML-KEM are experimental SDK APIs, without side-channel hardening. It does not offer Falcon or SLH-DSA transaction signing, and there is no Canary app. Ledger Atom is a 2027 roadmap item, not a Canary signer.
- Trezor Safe 7 uses SLH-DSA-128 and ML-DSA-44 for boot, firmware checks, and device attestation. Trezor's own FAQ says those protections are not blockchain transaction signing.
- Research ports, including a Falcon implementation aimed at a Ledger Nano S+, and announced Solana devices, do not implement Canary addresses, Canary sighash, token trailers, or contract scripts.

Do not treat any of those devices as a Canary hardware wallet.

## Air-gapped flow

1. On the offline machine that holds `wallet.json`, run `canary wallet export-watch --out watch.json`. The file contains addresses, public script hashes, and spare change scripts. It does not contain the seed, the phrase, or a private key.
2. On the online machine, keep `watch.json` and do not copy `wallet.json`. `canary wallet load-watch watch.json` loads it. A watch-only wallet cannot unlock or sign.
3. On the online machine, `canary wallet prepare send '<address>' 1 --out request.json` builds an unsigned transaction. The same command accepts `sendtoken`, `issuetoken`, `burntoken`, `createescrow`, `createmulti`, `createswap`, `spendescrow`, `spendmulti`, `fillswap`, and `cancelswap`.
4. Move `request.json` to the offline machine. `canary offline review request.json` prints the fingerprint and the review. The review is computed from the transaction bytes and prevouts: genesis, inputs, token ids and amounts, recipients, contract terms, and the fee.
5. `canary offline sign request.json --confirm <fingerprint> --out signed.json` signs only when the typed fingerprint matches that recomputed review. The response contains the signed transaction. It does not contain a key.
6. Move `signed.json` back. `canary wallet submit-signed request.json signed.json` checks that the body is unchanged, that each prevout still matches the chain, and that every returned signature verifies. It broadcasts only a complete transaction. A contract that still needs another signer returns a partial transaction and does not broadcast it.

The desktop Offline screen does the same steps. Signing on the same computer that holds the seed and the online node is not an air gap.

## Checks

- The fingerprint covers genesis, height, canary flags, the witness-free body, and every prevout.
- The signer recomputes the review and refuses a request whose stored review or fingerprint does not match the bytes.
- The signer refuses a request that already contains signatures, a prevout that does not match its input, or a genesis hash from another network.
- The online node refuses a signed body that differs from the request, a bad signature, a public key that does not match the prevout, and an input that is no longer unspent.
- Replay of a confirmed request fails because the inputs are spent. The signature hash already binds genesis, so a request cannot be replayed onto another network.

Change addresses cannot be derived on the watch-only machine. The watch file includes the next 4 change scripts. Export again before those are used up. Each spare address also records its SLH-DSA backup hash, so a larger batch would make export slow.

## What a real device would need

A hardware wallet could replace the offline computer only after all of the following exist:

- On-device key generation and signing for Falcon-512, and later ML-DSA-65, Falcon-1024, and SLH-DSA-SHAKE-128s, with the private key never leaving the device.
- Canary's SHAKE256 sub-seed derivation from the BIP39 seed. BIP32 is not used.
- On-device decoding of the Canary transaction, token trailer, and contract scripts, and a screen that shows token id, amounts, recipients, fee, and contract terms from those bytes.
- The `canary-sighash-v1` digest, including genesis and each prevout.
- A signature check on the host before broadcast, which this software already does.
- Side-channel protection suitable for the signing implementation. An experimental SDK primitive is not enough.

Until a device does that, and until it has been tested on that hardware, Canary's supported path is the offline software signer above.

## Not built

USB, Bluetooth, QR animation, PSBT, and any vendor protocol. This flow does not turn CHIRPS20 or contracts on. Mainnet and testnet activate both when a block's parent median time past reaches 12:00 UTC on 14 January 2027. Devnet leaves that switch off.
