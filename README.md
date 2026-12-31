# Canary

![Canary logo](apps/site/logo.png)

Canary is a post-quantum proof-of-work cryptocurrency. The ticker is **CANARY**. The base unit is a **feather**: 1 CANARY = 100,000,000 feathers. Amounts are stored as `u64` feathers.

Signatures start on Falcon-512. If that scheme ever weakens, the network can move up a key ladder: ML-DSA-65, Falcon-1024, then SLH-DSA-SHAKE-128s. Blocks are found with lattice proof of work. There is no premine.

This software is experimental. Read [docs/SECURITY.md](docs/SECURITY.md) and [docs/WHITEPAPER.md](docs/WHITEPAPER.md) before relying on it.

CHIRPS20, the native fungible token standard, is specified in [docs/TOKENS.md](docs/TOKENS.md). Built-in escrow, multisig, and swaps are specified in [docs/CONTRACTS.md](docs/CONTRACTS.md). Mainnet and testnet activate both when a block's parent median time past reaches 12:00 UTC on 14 January 2027. See [docs/UPGRADE.md](docs/UPGRADE.md). An ordinary CANARY payment cannot spend a token output. No commercial hardware wallet signs Canary. Air-gapped signing is specified in [docs/OFFLINE.md](docs/OFFLINE.md).

## Desktop app

Prebuilt installers, when published, are on the GitHub Releases page:

- macOS Apple silicon `.dmg`
- macOS Intel `.dmg`
- Windows NSIS installer

Installers are unsigned unless release signing secrets are configured. See [docs/SIGNING.md](docs/SIGNING.md).

From source:

```bash
cd apps/desktop
npm ci
npm run dev
```

The Tauri shell starts a mainnet node on `127.0.0.1:18621`. Create a wallet, write down the 24 words, then receive, send, or mine. The first start dials the public seeds `iriguchi.proxy.rlwy.net:29867` and `reseau.proxy.rlwy.net:32116`.

## CLI

Prebuilt `canary` binaries for macOS (arm64 and x64), Windows x64, and Linux x64 are produced by `.github/workflows/installers.yml`.

From source:

```bash
cargo build --release -p canary-cli
# binary: target/release/canary
```

### Create or restore a wallet

Start a node first, or write the wallet file and start the node afterwards.

```bash
canary node --network mainnet --datadir .canary
```

In another shell:

```bash
canary wallet create --datadir .canary --password-file ./wallet.password
# write down the 24 words; they are shown once

canary wallet restore --datadir .canary --phrase-file ./words.txt --password-file ./wallet.password
canary wallet unlock --datadir .canary --password-file ./wallet.password
canary wallet address --datadir .canary
canary wallet new-address --datadir .canary
canary wallet addresses --datadir .canary
canary wallet balance --datadir .canary
canary wallet send <address> 1.25 --scheme falcon-512 --datadir .canary
canary wallet migrate --datadir .canary
canary wallet migrate --early --datadir .canary
canary wallet tokens --datadir .canary
canary wallet issue-token "Blue Jay" JAY 1000 --datadir .canary
canary wallet send-token <token-id> <address> 10 --datadir .canary
canary wallet burn-token <token-id> 1 --datadir .canary
```

`--scheme` is required when the wallet holds coins on more than one ladder scheme. One transaction cannot mix schemes.

Receive addresses, change addresses, and the mining payout are separate. A send does not change the receive address or the pinned payout. Pin a payout with:

```bash
canary wallet addresses --datadir .canary --payout <address>
```

Existing `wallet.json` files keep working. Older sequential addresses still load, count toward the balance, and spend.

### Run a mainnet node

```bash
canary node --network mainnet --datadir .canary --listen-public
```

RPC stays on `127.0.0.1`. The node writes `datadir/rpc.cookie`. CLI commands read that cookie by default. Do not publish the RPC port.

A desktop or home node keeps at most 16 peers, and at most 8 inbound connections from one remote IP. Raise those caps on a public seed:

```bash
canary node --network mainnet --datadir .canary --listen-public --max-peers 256 --max-peers-per-ip 32
```

`--max-peers-per-ip` defaults to 8. The seed image in `deploy/seed-entrypoint.sh` passes `--max-peers 256` and `--max-peers-per-ip 32` when the binary supports those flags. A seed behind a TCP proxy, including Railway's public proxy, sees every inbound peer as one address. Those seeds must set `CANARY_MAX_PEERS_PER_IP=256` so the per-IP cap matches the peer cap. `CANARY_MAX_PEERS` and `CANARY_MAX_PEERS_PER_IP` override the seed defaults. An older binary without those flags still starts. A node keeps some outbound slots free so inbound peers cannot fill every connection.

While the node is synced, it asks peers for Status every 5 seconds. Catch-up, and a new block announcement, keep the faster 400 ms loop so sync still starts promptly. Status replies may include cumulative work. A peer that omits work is still asked for headers when its tip differs, including when that peer is shorter. After the bodies arrive, fork choice uses cumulative work. Mainnet pins settled header hashes at heights 1, 10000, 20000, and 29000.

With no `--seed` and no seed file, a mainnet node dials:

- `iriguchi.proxy.rlwy.net:29867`
- `reseau.proxy.rlwy.net:32116`

Devnet uses `--network devnet` and ports 18420/18421. Testnet uses `--network testnet`. Addresses are `dcanary1…` on devnet, `tcanary1…` on testnet, and `canary1…` on mainnet.

### Mine

```bash
canary node --mine --threads 3 --eco --payout <address> --datadir .canary
# or
canary mine --threads 3 --eco --payout <address> --datadir .canary
```

- `--mine` starts hashing after the node is up
- `--threads N` sets miner threads (`0` uses physical cores minus one)
- `--eco` caps the miner at about a quarter of one core
- `--payout <addr>` sets the coinbase address
- `--pause-without-peers` pauses hashing while no peer is connected and resumes when one reconnects

Mining uses the CPU integer search on Windows, macOS, and Linux. The miner returns the same vector that nodes recompute when they check a block. See [docs/MINING.md](docs/MINING.md).

The terminal prints height, peers, mining state, ticket rate, and blocks found. Ctrl-C stops the miner and the node.

If mining is on with 0 connected peers, the CLI and the desktop app warn that newly found blocks may end up on an isolated fork.

RPC helpers, cookie auth by default:

```bash
canary status --datadir .canary
canary peers --datadir .canary
canary mine-start --datadir .canary
canary mine-stop --datadir .canary
canary rpc getblockcount --datadir .canary
```

### Bitcoin-style RPC

The RPC speaks the dialect of Bitcoin Core, so tools written for `bitcoind` work with few changes. `canary rpc help` lists every command.

- Bitcoin commands: `getdifficulty`, `getnetworkhashps`, `getchaintips`, `getchaintxstats`, `getblockstats`, `gettxoutsetinfo`, `getmempoolentry`, `getrawmempool true`, `testmempoolaccept`, `decoderawtransaction`, `estimatesmartfee`, `getconnectioncount`, `uptime`, `ping`, `help`.
- Bitcoin fields next to the Canary ones: `getblockchaininfo` gives `chain`, `headers`, `difficulty`, `mediantime`, `verificationprogress`, `initialblockdownload` and `chainwork`; `getblock` and `getblockheader` give `confirmations`, `previousblockhash`, `nextblockhash`, `merkleroot`, `bits`, `difficulty` and `nTx`; `getmininginfo`, `getmempoolinfo`, `getnetworkinfo` and `validateaddress` gain theirs. No existing field changed.
- `getblock <hash> 2` decodes every transaction. `getrawtransaction <txid> true` decodes one, `false` returns plain hex, and no flag keeps the original `{hex, blockhash}` reply.
- Wallet commands: `getwalletinfo`, `listunspent`, `getaddressinfo`, `gettransaction`, `getreceivedbyaddress`, `listwallets`, `listlabels`, `signmessage`, `verifymessage`, `walletpassphrase <password> <seconds>` and `walletlock`. `walletpassphrase` locks again after its timeout even while the wallet is in use, and the idle auto-lock still applies; a wallet made with a BIP39 passphrase unlocks with `unlock`, which takes both.
- Spending: `sendmany "" {"address":amount,...}` pays several addresses in one transaction (`subtractfeefrom`, `fee_rate` in feathers per byte, `verbose`, and an 11th parameter to pick the paying scheme, as in `sendtoaddress`). `createrawtransaction` builds an unsigned transaction, `fundrawtransaction` adds wallet coins, change and the fee (`add_inputs`, `changeAddress`, `changePosition`, `lockUnspents`, `fee_rate`, `subtractFeeFromOutputs`), and `signrawtransactionwithwallet` signs the inputs that spend the wallet's coins. Canary has one signature hash, which covers the whole transaction (Bitcoin's `ALL`), and no data outputs.
- Coin control: `lockunspent false [{"txid","vout"}] true` keeps coins out of every send and out of `listunspent`; `listlockunspent` lists them. Persistent locks are kept in `lockedunspent.json` in the data directory.
- History and balances: `getbalances`, `listsinceblock` and `listreceivedbyaddress`.
- Waiting payments are kept: the mempool is saved to `mempool.dat` (within a few seconds of a change, and on shutdown) and read back at start, dropping what a block already holds. Every 10 minutes the node announces the wallet's own unconfirmed payments to its peers again; `resendwallettransactions` does it now and `savemempool` saves now.
- `signmessage` signs with the address's own post-quantum key. An address holds only a hash of its key, so the base64 signature carries the public key: version byte `1`, scheme byte, key length (2 bytes, little endian), key, then the signature over `SHA3-256("canary-message-v1" ‖ length as 8 bytes LE ‖ message)`. A Falcon-512 signature is about 2 KB of base64.
- Errors carry Bitcoin's codes: -32601 unknown method, -5 unknown block or transaction, -8 bad parameter, -18 no wallet, -13 wallet locked, -14 wrong password, -6 not enough coins, -4 other wallet errors, -22 undecodable transaction, -26 rejected transaction, and -1 for the rest.
- A JSON array is a batch, answered in order. A request with `"jsonrpc": "2.0"` gets a JSON-RPC 2.0 reply, as before; any other gets Bitcoin's legacy reply, with `result`, `error` and `id`.

Canary units stay: times are Unix **milliseconds**, difficulty is the expected number of tickets per block (`2^256 / lottery_target`), and amounts are a CANARY number next to an exact `*_feathers` integer.

### Indexers

`getblock <hash> 0` (or `false`) returns the whole block as hex, in the same encoding `submitblock` takes. `getblockheader <hash> 0` returns the header as hex, proof vector included. With no second parameter, or any other value, both return JSON as before. An address indexer can read each block in one call this way, instead of one `getrawtransaction` per transaction.

### Pool mining

A pool, or any outside miner, can build on the node over the same local RPC:

```bash
canary rpc getblocktemplate canary1… --datadir .canary
canary rpc submitblock <block hex> --datadir .canary
```

Pool software should POST JSON-RPC to `127.0.0.1:18621` with the cookie instead: a full block can be 8 MB of hex, longer than one command-line argument allows.

`getblocktemplate [payout]` returns the next block with an empty proof: `height`, `previousblockhash`, `time`, `dimension`, `f_millis`, `lottery_target`, `coinbase_value` (feathers), the included `transactions`, and the whole `block` as hex. With no address it pays the node's mining payout. Each call takes a fresh coinbase extra, so two templates never share a nonce space. The call is refused with no connected peer, and while a peer reports a higher chain.

To solve it, decode `block`, then for each nonce set `header.nonce`, clear `header.vector`, and run `find_vector` on the lattice seed (`Header::attempt` does this). A ticket whose block hash is below `lottery_target` is a block. A pool can count tickets against an easier target of its own as shares.

`submitblock <hex>` checks the block in full and returns `result` (`extended`, `reorg`, `side`, `duplicate`, or `orphan`), `hash`, `height`, and the current `tip`. A block that fails a check returns an error that starts with `rejected:`. Accepted blocks are announced to peers.

`validateaddress <address>` returns `isvalid` and, when false, an `error`. An address for another Canary network is not valid. Pools use it to check the login of each miner.

#### Share checks for pool servers: `canary-ffi`

`crates/canary-ffi` builds `libcanary_ffi.so` (`canary_ffi.dll` on Windows), a C library with four functions. A pool calls it instead of re-implementing the proof of work:

- `canary_block_header(block, len, out, cap, out_len)`: the header of a template block with the nonce zeroed and no vector. This is the work a miner gets.
- `canary_ticket(header, len, nonce, hash_out)`: one attempt. Returns `1` and writes the 32-byte block hash when the nonce gives a ticket, `0` when it does not.
- `canary_precheck(header, len, nonce, vector, vector_len, target, hash_out)`: the cheap check for a share sent with its vector. Returns `1` when the vector is in the nonce's lattice, short enough, and gives a hash below `target`; `0` otherwise. It does not re-run the search, so a share that passes still goes through `canary_ticket` and the hashes must match.
- `canary_seal(block, len, nonce, out, cap, out_len)`: the full block with that nonce and its vector, ready for `submitblock`.

Bad input returns `-1`, a small output buffer `-2`. Hashes compare as big-endian numbers. A share at difficulty `d` needs `hash < 2^256 / d`, so `d` is the expected number of tickets per share.

```bash
cargo build --release -p canary-ffi
```

#### Mining for a pool: `canary pool-mine`

```bash
canary pool-mine --pool pool.example:3333 --user canary1….rig1 --threads 4
```

No local node is needed: the pool sends the work. `--user` is your payout address, optionally followed by `.worker`. `--eco` and `--threads` work as they do for `canary node --mine`. The miner reconnects on its own and stops only when the pool refuses the login.

The protocol is newline-delimited JSON-RPC over TCP:

```text
-> mining.subscribe  ["canary/<version>"]          <- ["<session>", "<extranonce: 4 hex>"]
-> mining.authorize  ["<address>[.<worker>]", "<password>"]   <- true
<- mining.set_target ["<share target: 64 hex>"]
<- mining.notify     ["<job>", "<header hex>", <height>, <clean>]
-> mining.submit     ["<address>[.<worker>]", "<job>", "<nonce: 16 hex>", "<vector>"]   <- true
```

The top 16 bits of every nonce are the connection's extranonce, so two miners never search the same nonces. The pool checks a share by running `canary_ticket` on the same header and nonce. The fourth submit parameter is the vector the miner found (comma-separated integers): a pool can run `canary_precheck` on it first and refuse junk without repeating the search.

## Economics, in short

- Target spacing is 2 minutes on mainnet and 8 seconds of header time on devnet.
- The main subsidy starts at 10 CANARY and halves every 1,050,000 blocks by an integer right shift, down to zero. The exact sum is 20,999,999.8635 CANARY.
- A separate tail of 0.3 CANARY is added on top of the main subsidy at every height, including after the main subsidy is zero.
- From height 1, the combined subsidy splits 85% / 10% / 5% (miner / bounty pool / canary ladder). Fees go to the miner only. Height 0 burns the combined subsidy in a `Null` output.
- The bounty output is a real honeypot key for the active scheme. A valid spend turns that scheme red from the next block. The ladder output cannot be spent.

## Tests

```bash
cargo test --workspace --exclude canary-desktop
cargo test -p canary-node --lib three_node
./scripts/devnet.sh
```

`canary-desktop` is excluded from the Ubuntu workspace job because the webview libraries are not part of that image. Desktop unit tests: `cargo test -p canary-desktop`. Frontend build: `cd apps/desktop && npm run build`.

## Further reading

- [docs/SECURITY.md](docs/SECURITY.md) — self-review and open risks
- [docs/WHITEPAPER.md](docs/WHITEPAPER.md) — protocol specification
- [docs/SIGNING.md](docs/SIGNING.md) — optional installer signing
