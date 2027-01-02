//! Emission, ASERT difficulty, and the canary ladder.
//!
//! Amounts are integer feathers (1 CANARY = 100,000,000 feathers). The main
//! subsidy starts at 10 CANARY and halves every 1,050,000 blocks by an integer
//! right shift, the same way Bitcoin does, until it is zero. That sum is
//! exactly 2,099,999,986,350,000 feathers (20,999,999.8635 CANARY), which is
//! 13,650,000 feathers under 21,000,000 CANARY. A separate tail of 0.3 CANARY
//! is added on top of the main subsidy at every height, including after the
//! main subsidy has reached zero. The tail is not capped. There is no premine:
//! the height-0 subsidy, main plus tail, is paid to a null output and cannot
//! be spent.
//!
//! A transaction's fee is its input sum minus its output sum, in feathers.
//! Wallet and relay policy price that fee in feathers per byte of the
//! canonical encoding. Consensus accepts any fee that does not create value.

use crate::error::Error;
use crate::types::{Block, Header, Script, Tx, TxIn, TxOut};
use canary_primitives::{Hash, SchemeId, FEATHERS_PER_CANARY};
use num_bigint::BigUint;

pub const HALVING_INTERVAL: u64 = 1_050_000;
/// First height whose coinbase `extra` must store that height in the high 32 bits.
/// This build assumes the live chain restarts from genesis. Height 0 is the
/// genesis coinbase and keeps `extra` 0. From height 1, a restarted counter
/// cannot repeat a reward id. The blocks already mined on mainnet used a plain
/// counter, and this rule rejects them. Keeping those blocks would mean a
/// threshold of 122, which would also allow the same repeated ids on a new chain.
pub const COINBASE_UNIQUE_FROM: u64 = 1;

/// Grind mixed into a coinbase. Before [`COINBASE_UNIQUE_FROM`] the grind is
/// stored as-is. At and after that height the high 32 bits are the height.
pub fn tag_coinbase_extra(unique_from: u64, height: u64, grind: u64) -> u64 {
    if height < unique_from {
        grind
    } else {
        (height << 32) | (grind & 0xffff_ffff)
    }
}

/// True when `extra` is allowed for a coinbase at `height`.
pub fn coinbase_extra_ok(unique_from: u64, height: u64, extra: u64) -> bool {
    height < unique_from || (extra >> 32) == height
}
/// 10 CANARY, in feathers.
pub const INITIAL_SUBSIDY: u64 = 10 * FEATHERS_PER_CANARY;
/// 0.3 CANARY, in feathers. Added at every height, not a floor under the main subsidy.
pub const TAIL_SUBSIDY: u64 = 3 * FEATHERS_PER_CANARY / 10;
/// Exact sum of [`main_subsidy`] over every era, in feathers.
/// 20,999,999.8635 CANARY. The 13,650,000-feather gap under 21,000,000 CANARY
/// is `halving_interval * popcount(initial_subsidy)`.
pub const MAIN_SUPPLY_FEATHERS: u128 = 2_099_999_986_350_000;
/// Devnet magic. ASCII `CNDV`. The display ticker is CANARY.
pub const DEVNET_ID: u32 = 0x434E_4456;
/// Testnet magic. ASCII `CNTS`.
pub const TESTNET_ID: u32 = 0x434E_5453;
/// Mainnet magic. ASCII `CANY`. The display ticker is CANARY, which does not fit in four bytes.
pub const MAINNET_ID: u32 = 0x4341_4E59;

pub const DEVNET_P2P_PORT: u16 = 18_420;
pub const DEVNET_RPC_PORT: u16 = 18_421;
pub const TESTNET_P2P_PORT: u16 = 18_520;
pub const TESTNET_RPC_PORT: u16 = 18_521;
pub const MAINNET_P2P_PORT: u16 = 18_620;
pub const MAINNET_RPC_PORT: u16 = 18_621;

pub const DEVNET_HRP: &str = "dcanary";
pub const TESTNET_HRP: &str = "tcanary";
pub const MAINNET_HRP: &str = "canary";

pub const DEVNET_HEADLINE: &str = "canary-devnet-1";
pub const TESTNET_HEADLINE: &str = "canary-testnet-1";
/// Owner-pinned genesis headline. The genesis hash changes if this string changes.
pub const MAINNET_HEADLINE: &str =
    "2026-12-05 UK backs 11 firms with over 140m pounds for quantum testbeds";

/// Lottery odds for the dimension-16 launch point.
///
/// Measured on this repository's release build, Linux x86_64, 4 physical
/// cores, 2026-12-15, integer LLL, q = 1_000_003, f = 1600. One thread:
/// 8 of 8 seeds in 1,046 ms (7.65 tickets/s). Three threads, the default
/// (physical cores minus one): 24 of 24 seeds in 1,032 ms (23.26 tickets/s).
/// 2_791 tickets is about 120 seconds on that one machine with eco mode off.
/// A network of k such machines expects about 120/k seconds. ASERT then
/// moves the lottery toward 120 seconds with an 8-hour half-life. A different
/// CPU will not match this number. Dimension 32 is not the launch dimension.
pub const LAUNCH_LOTTERY_ODDS: u64 = 2_791;

/// ASERT half-life. One doubling or halving of hashrate is absorbed over
/// 8 hours of wall time. Chosen for a small launch network and 2-minute
/// blocks: short enough that a 10× change is mostly corrected within a day,
/// long enough that one lucky block does not move the target.
pub const ASERT_HALF_LIFE_MS: u64 = 8 * 60 * 60 * 1000;

/// ASERT half-life from [`AsertRetune`]. A doubling or halving of hashrate is
/// absorbed over 2 hours instead of 8, so block times return to 2 minutes
/// more than twice as fast after a large miner joins or leaves. Over a day
/// the average is 120 seconds either way. A block timestamped at the 2-hour
/// future limit makes only the next block's target 2× easier.
pub const ASERT_RETUNE_HALF_LIFE_MS: u64 = 2 * 60 * 60 * 1000;

/// Mainnet and testnet switch to [`ASERT_RETUNE_HALF_LIFE_MS`] when the median
/// time of a block's parent and its ten ancestors reaches
/// 2026-12-25 12:00:00 UTC.
pub const ASERT_RETUNE_MTP_MS: u64 = 1_798_200_000_000;

/// Mainnet and testnet switch to the difficulty upgrade when the median time
/// of a block's parent and its ten ancestors reaches 2026-12-24 09:00:00 UTC.
pub const DIFFICULTY_UPGRADE_MTP_MS: u64 = 1_798_102_800_000;

/// Mainnet and testnet activate native tokens and built-in contracts when the
/// median time of a block's parent and its ten ancestors reaches
/// 2027-01-06 12:00:00 UTC. The wall clock is not the switch. A block may
/// carry the new rules only when its parent's median time past is at least
/// this value. Median time past never decreases along one valid chain, so
/// once that chain is past the switch it stays past it. A reorg can still
/// move the tip back to a branch whose median time past is below this value,
/// and those rules turn off again on that tip.
pub const TOKEN_CONTRACT_ACTIVATION_MTP_MS: u64 = 1_799_236_800_000;

/// A one-time change to the difficulty rule, switched on by median time.
///
/// Before it, the target is never harder than [`NetworkParams::target_min`]
/// (one hash in about 2^20 at launch). A network with more hashrate than that
/// ceiling expects stays at the ceiling, blocks come faster than
/// `target_spacing_ms`, and ASERT keeps counting the chain ahead of its
/// schedule. Lowering the ceiling alone would then ask for all of that
/// counted time back at once.
///
/// From the upgrade, ASERT is anchored again at the upgrade anchor: the first
/// block at height 1 or above whose median time past is at least
/// `activation_mtp_ms`. Its child uses the anchor's own target, and later
/// blocks follow ASERT from the anchor's target and timestamp, with
/// `target_min` as the new ceiling. The schedule before the anchor is not
/// carried over in either direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DifficultyUpgrade {
    /// A block follows the upgrade when its parent's median time past (the
    /// median timestamp of the parent and up to ten ancestors) is at least
    /// this, in milliseconds. Median time past never decreases along a chain,
    /// so the upgrade cannot switch off again.
    pub activation_mtp_ms: u64,
    /// Hardest target after the upgrade.
    pub target_min: Hash,
}

impl DifficultyUpgrade {
    /// The upgrade used by mainnet and testnet. The new ceiling is the
    /// integer 1, so ASERT alone sets the difficulty however much hashrate
    /// joins.
    pub fn launch() -> Self {
        let mut hardest = Hash([0u8; 32]);
        hardest.0[31] = 1;
        Self {
            activation_mtp_ms: DIFFICULTY_UPGRADE_MTP_MS,
            target_min: hardest,
        }
    }
}

/// A second change to the difficulty rule, switched on by median time after
/// [`DifficultyUpgrade`]: ASERT keeps its 2-minute spacing but uses
/// `half_life_ms`.
///
/// It is anchored again in the same way as the upgrade: at the first block at
/// height 1 or above whose median time past is at least `activation_mtp_ms`.
/// Its child uses the anchor's own target, so nothing jumps at the switch,
/// and later blocks follow ASERT from the anchor's target and timestamp. The
/// hardest target stays [`DifficultyUpgrade::target_min`]. A network with a
/// retune must also have the upgrade, with an earlier activation time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AsertRetune {
    /// A block follows the retune when its parent's median time past is at
    /// least this, in milliseconds.
    pub activation_mtp_ms: u64,
    /// ASERT half-life from the retune anchor on.
    pub half_life_ms: u64,
}

impl AsertRetune {
    /// The retune used by mainnet and testnet.
    pub fn launch() -> Self {
        Self {
            activation_mtp_ms: ASERT_RETUNE_MTP_MS,
            half_life_ms: ASERT_RETUNE_HALF_LIFE_MS,
        }
    }
}

/// Median timestamp of the last 11 headers of `ancestors` (all of them when
/// there are fewer). A new header must be later than this. Panics when
/// `ancestors` is empty.
pub fn median_time_past(ancestors: &[Header]) -> u64 {
    let start = ancestors.len().saturating_sub(11);
    let mut times: Vec<u64> = ancestors[start..].iter().map(|h| h.time).collect();
    times.sort_unstable();
    times[times.len() / 2]
}

/// Mainnet honeypot public keys, ladder order: Falcon-512, ML-DSA-65,
/// Falcon-1024, SLH-DSA-SHAKE-128s. The matching hex is in `src/keys/`.
/// The secret file is not in this tree. Devnet and testnet do not use these.
pub const MAINNET_HONEYPOT_PUBLIC: [&[u8]; 4] = [
    include_bytes!("keys/falcon512.bin"),
    include_bytes!("keys/mldsa65.bin"),
    include_bytes!("keys/falcon1024.bin"),
    include_bytes!("keys/slh128s.bin"),
];

/// Amber when solved/scheme_dim >= 180/512.
/// Red when solved/scheme_dim >= 210/512.
///
/// 210 is the highest dimension on the TU Darmstadt SVP Challenge hall of
/// fame as of 2026-12-15: Euclidean norm 3808, seed 0, Jintai Ding and Ziyu
/// Zhao, sieving, submitted 2026-01-01.
/// <https://www.latticechallenge.org/svp-challenge/halloffame.php>
/// Dimension 180 is a warning band under that record. Also listed there:
/// dimension 200 (Zhao and Ding, 2025-03-04), 192 (Shi Bai and others,
/// 2026-09-17), 190 (Yao Sun and Shuai Chang, 2024-07-21).
///
/// Those are random integer challenge lattices. They are not Falcon keys and
/// they are not Canary's q-ary proof-of-work lattices. Crossing the ratio
/// opens the migration window. It is not a claim that Falcon-512 is broken.
pub const SVP_AMBER_NUM: u32 = 180;
pub const SVP_AMBER_DEN: u32 = 512;
pub const SVP_RED_NUM: u32 = 210;
pub const SVP_RED_DEN: u32 = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CanaryStatus {
    Green,
    Amber,
    Red,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanaryState {
    pub max_solved: u16,
    pub active: SchemeId,
    pub disabled: [bool; 4],
    /// First height at which the active scheme is disabled, if a red window
    /// is open. The block at this height still validates under the previous
    /// state; the scheme is disabled after that block is applied.
    pub migration_deadline: Option<u64>,
    /// Set when a block spends that scheme's honeypot. Applied at the end of
    /// the block, so the next block is the first one that treats the scheme as
    /// red because of the trip. Primary spends of a tripped scheme are refused
    /// even while the migration window is still open.
    pub tripped: [bool; 4],
}

impl CanaryState {
    pub fn launch() -> Self {
        Self {
            max_solved: 0,
            active: SchemeId::Falcon512,
            disabled: [false; 4],
            migration_deadline: None,
            tripped: [false; 4],
        }
    }

    pub fn status(&self, params: &NetworkParams) -> CanaryStatus {
        if self.tripped[self.active as u8 as usize] {
            return CanaryStatus::Red;
        }
        canary_status(self.max_solved, self.active, params)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkParams {
    pub dimension: u16,
    pub f_millis: u32,
    pub lottery_target: Hash,
}

#[derive(Clone, Debug)]
pub struct NetworkParams {
    pub network_id: u32,
    pub name: &'static str,
    /// The node refuses to start a network that is not launchable.
    pub launchable: bool,
    pub target_spacing_ms: u64,
    pub max_block_bytes: u32,
    pub coinbase_maturity: u64,
    /// First height whose coinbase `extra` must store that height in the high
    /// 32 bits. Genesis (height 0) is below this. A chain that already used a
    /// plain counter is not valid under the default.
    pub coinbase_unique_from: u64,
    pub initial_dimension: u16,
    pub dim_min: u16,
    pub dim_max: u16,
    pub initial_f_millis: u32,
    pub f_min: u32,
    pub f_max: u32,
    pub f_step: u32,
    pub initial_target: Hash,
    /// Hardest target before [`NetworkParams::difficulty_upgrade`].
    pub target_min: Hash,
    pub target_max: Hash,
    /// Later difficulty rule. `None` keeps the launch rule forever.
    pub difficulty_upgrade: Option<DifficultyUpgrade>,
    /// Shorter ASERT half-life after the upgrade. `None` keeps
    /// [`ASERT_HALF_LIFE_MS`].
    pub asert_retune: Option<AsertRetune>,
    /// Median time past at which native tokens become valid. `None` leaves
    /// the upgrade off. Mainnet and testnet use
    /// [`TOKEN_CONTRACT_ACTIVATION_MTP_MS`]. Devnet stays `None`.
    /// A block may carry tokens when its parent's median time past is at least
    /// this value. Tests set `Some(0)` to turn the rules on from height 1.
    pub tokens_activation_mtp_ms: Option<u64>,
    /// Median time past at which escrow, multisig, and swap outputs become
    /// valid. `None` leaves the upgrade off. Mainnet and testnet use
    /// [`TOKEN_CONTRACT_ACTIVATION_MTP_MS`]. Devnet stays `None`. Tests set
    /// `Some(0)`.
    pub contracts_activation_mtp_ms: Option<u64>,
    /// Median time past at which the ladder spends, bounty routing, and
    /// tripped-rung skip become valid. `None` leaves those rules off.
    /// Mainnet and testnet use [`TOKEN_CONTRACT_ACTIVATION_MTP_MS`].
    /// Devnet stays `None`. Tests set `Some(0)`.
    pub ladder_activation_mtp_ms: Option<u64>,
    /// A block timestamp more than this far ahead of the node's clock is rejected.
    pub max_future_ms: u64,
    pub genesis_time: u64,
    /// Red when `max_solved / param_dim >= red_num / red_den`.
    pub red_num: u32,
    pub red_den: u32,
    /// Amber when `max_solved / param_dim >= amber_num / amber_den` and not red.
    pub amber_num: u32,
    pub amber_den: u32,
    pub migration_window: u64,
    pub param_dim: [u16; 4],
    pub prune_witness_depth: u64,
    /// Mempool and wallet policy. Not a consensus minimum: a block may include
    /// a transaction whose fee is below this rate. Unit is feathers per byte
    /// of the canonical transaction encoding.
    pub relay_fee_feathers_per_byte: u64,
    /// Bech32m human-readable part. Distinct per network.
    pub hrp: &'static str,
    pub p2p_port: u16,
    pub rpc_port: u16,
    /// UTF-8 bytes committed in the genesis coinbase. At most 80 bytes.
    pub headline: String,
    /// When true, the miner stamps wall-clock time. Devnet stamps
    /// `parent + target_spacing` so tests do not wait on the clock.
    pub wall_clock: bool,
    /// Height and expected header hash. Mainnet pins a few settled heights.
    /// Devnet and testnet leave this empty.
    pub checkpoints: Vec<(u64, Hash)>,
    /// Real keygen public keys, one per ladder scheme. Mainnet starts empty.
    /// Devnet and testnet hold keys from the published TEST-ONLY seed.
    pub honeypot_public: [Vec<u8>; 4],
    /// Test-only replacement for a honeypot public key. Production networks
    /// leave every entry empty. A node refuses to start if any entry is set.
    pub honeypot_override: [Option<Vec<u8>>; 4],
}

fn test_honeypot_keys(network_id: u32) -> [Vec<u8>; 4] {
    SchemeId::all().map(|scheme| canary_crypto::honeypot_test_public(network_id, scheme))
}

/// Settled mainnet header hashes, read from the public explorer.
/// A node that reaches one of these heights rejects any other hash.
fn mainnet_checkpoints() -> Vec<(u64, Hash)> {
    const ROWS: [(u64, &str); 4] = [
        (
            1,
            "000ea1071bfeedacf50430b84b5eaa0709a5973d55157f1a1986c0312c6a4858",
        ),
        (
            10_000,
            "0000033fd74538abcd70f6c10d99bb17f918251bc03b95a25d35c02ca47b7d0e",
        ),
        (
            20_000,
            "00000a00cb0d2cd7d5f4394ada3182c00e07ab02e39faa9256098ffab77fadce",
        ),
        (
            29_000,
            "00000892d0ca4ca10bcdffcb881eda4fce07d767faa0b68f5614e89f7d924523",
        ),
    ];
    ROWS.iter()
        .map(|(height, hex)| {
            (
                *height,
                Hash::from_hex(hex).expect("mainnet checkpoint hash"),
            )
        })
        .collect()
}

impl NetworkParams {
    pub fn devnet() -> Self {
        let mut p = Self::draft(DEVNET_ID, "devnet", true);
        p.target_spacing_ms = 8_000;
        p.coinbase_maturity = 1;
        p.dim_min = 8;
        p.dim_max = 8;
        p.initial_dimension = 8;
        // Easy lottery and an 8-second header grid. The lattice modulus is
        // the same prime as mainnet. Dimension stays 8 so the three-node
        // test does not spend a tenth of a second on every ticket.
        p.initial_f_millis = 1_600;
        p.migration_window = 30;
        p.initial_target = p.target_max;
        p.hrp = DEVNET_HRP;
        p.p2p_port = DEVNET_P2P_PORT;
        p.rpc_port = DEVNET_RPC_PORT;
        p.headline = DEVNET_HEADLINE.to_string();
        p.wall_clock = false;
        p.honeypot_public = test_honeypot_keys(DEVNET_ID);
        p
    }

    pub fn testnet() -> Self {
        let mut p = Self::launch_family(TESTNET_ID, "testnet", TESTNET_HRP, TESTNET_HEADLINE);
        p.p2p_port = TESTNET_P2P_PORT;
        p.rpc_port = TESTNET_RPC_PORT;
        p.honeypot_public = test_honeypot_keys(TESTNET_ID);
        p.difficulty_upgrade = Some(DifficultyUpgrade::launch());
        p.asert_retune = Some(AsertRetune::launch());
        p.tokens_activation_mtp_ms = Some(TOKEN_CONTRACT_ACTIVATION_MTP_MS);
        p.contracts_activation_mtp_ms = Some(TOKEN_CONTRACT_ACTIVATION_MTP_MS);
        p.ladder_activation_mtp_ms = Some(TOKEN_CONTRACT_ACTIVATION_MTP_MS);
        p.launchable = true;
        p
    }

    pub fn mainnet_draft() -> Self {
        let mut p = Self::launch_family(MAINNET_ID, "mainnet", MAINNET_HRP, MAINNET_HEADLINE);
        p.p2p_port = MAINNET_P2P_PORT;
        p.rpc_port = MAINNET_RPC_PORT;
        p.honeypot_public = MAINNET_HONEYPOT_PUBLIC.map(|key| key.to_vec());
        p.difficulty_upgrade = Some(DifficultyUpgrade::launch());
        p.asert_retune = Some(AsertRetune::launch());
        p.tokens_activation_mtp_ms = Some(TOKEN_CONTRACT_ACTIVATION_MTP_MS);
        p.contracts_activation_mtp_ms = Some(TOKEN_CONTRACT_ACTIVATION_MTP_MS);
        p.ladder_activation_mtp_ms = Some(TOKEN_CONTRACT_ACTIVATION_MTP_MS);
        p.launchable =
            !MAINNET_HEADLINE.contains("PLACEHOLDER") && p.honeypot_keys_configured();
        p.checkpoints = mainnet_checkpoints();
        p
    }

    /// Dimension 16, f = 1600, lottery at [`LAUNCH_LOTTERY_ODDS`].
    fn launch_family(
        network_id: u32,
        name: &'static str,
        hrp: &'static str,
        headline: &'static str,
    ) -> Self {
        let mut p = Self::draft(network_id, name, false);
        p.target_spacing_ms = 120_000;
        p.coinbase_maturity = 100;
        p.initial_dimension = 16;
        p.dim_min = 16;
        p.dim_max = 16;
        p.initial_f_millis = 1_600;
        p.f_min = 1_600;
        p.f_max = 1_600;
        p.migration_window = 10_080;
        p.initial_target = target_one_in(LAUNCH_LOTTERY_ODDS);
        p.hrp = hrp;
        p.headline = headline.to_string();
        p.wall_clock = true;
        p
    }

    fn draft(network_id: u32, name: &'static str, launchable: bool) -> Self {
        let target_max = Hash([0xff; 32]);
        let mut target_min = Hash([0xff; 32]);
        target_min.0[0] = 0x00;
        target_min.0[1] = 0x00;
        target_min.0[2] = 0x0f;
        let dims = SchemeId::all().map(SchemeId::default_param_dimension);
        Self {
            network_id,
            name,
            launchable,
            target_spacing_ms: 120_000,
            max_block_bytes: 4_000_000,
            coinbase_maturity: 100,
            coinbase_unique_from: COINBASE_UNIQUE_FROM,
            initial_dimension: 8,
            dim_min: 8,
            dim_max: 8,
            initial_f_millis: 1_600,
            f_min: 1_050,
            f_max: 1_600,
            f_step: 50,
            initial_target: target_max,
            target_min,
            target_max,
            difficulty_upgrade: None,
            asert_retune: None,
            tokens_activation_mtp_ms: None,
            contracts_activation_mtp_ms: None,
            ladder_activation_mtp_ms: None,
            max_future_ms: 2 * 60 * 60 * 1000,
            genesis_time: 1_735_689_600_000,
            red_num: SVP_RED_NUM,
            red_den: SVP_RED_DEN,
            amber_num: SVP_AMBER_NUM,
            amber_den: SVP_AMBER_DEN,
            migration_window: 10_080,
            param_dim: dims,
            prune_witness_depth: 144,
            relay_fee_feathers_per_byte: canary_primitives::DEFAULT_FEE_FEATHERS_PER_BYTE,
            hrp: DEVNET_HRP,
            p2p_port: DEVNET_P2P_PORT,
            rpc_port: DEVNET_RPC_PORT,
            headline: DEVNET_HEADLINE.to_string(),
            wall_clock: false,
            checkpoints: Vec::new(),
            honeypot_public: [Vec::new(), Vec::new(), Vec::new(), Vec::new()],
            honeypot_override: [None, None, None, None],
        }
    }

    /// True when a child of a parent with this median time past may carry tokens.
    pub fn tokens_active_after_mtp(&self, parent_mtp: u64) -> bool {
        match self.tokens_activation_mtp_ms {
            Some(at) => parent_mtp >= at,
            None => false,
        }
    }

    /// True when a child of a parent with this median time past may carry contracts.
    pub fn contracts_active_after_mtp(&self, parent_mtp: u64) -> bool {
        match self.contracts_activation_mtp_ms {
            Some(at) => parent_mtp >= at,
            None => false,
        }
    }

    /// True when a child of a parent with this median time past uses the
    /// ladder spend, bounty, and rung-skip rules.
    pub fn ladder_active_after_mtp(&self, parent_mtp: u64) -> bool {
        match self.ladder_activation_mtp_ms {
            Some(at) => parent_mtp >= at,
            None => false,
        }
    }

    /// Same median-time switch as the ladder rules. Mainnet and testnet set
    /// that switch from [`TOKEN_CONTRACT_ACTIVATION_MTP_MS`].
    pub fn upgrade_rules_after_mtp(&self, parent_mtp: u64) -> bool {
        self.ladder_active_after_mtp(parent_mtp)
    }

    /// Easiest lottery target allowed for a child of this parent.
    /// After the upgrade switch the easy end is the launch target, so a long
    /// stall cannot open the lottery to every hash.
    pub fn easy_target_cap(&self, parent_mtp: u64) -> Hash {
        if self.upgrade_rules_after_mtp(parent_mtp)
            && hash_int(&self.initial_target) < hash_int(&self.target_max)
        {
            self.initial_target
        } else {
            self.target_max
        }
    }

    /// True when every ladder scheme has a public key of the scheme's length.
    pub fn honeypot_keys_configured(&self) -> bool {
        SchemeId::all().iter().all(|scheme| {
            self.honeypot_public[*scheme as u8 as usize].len()
                == canary_crypto::public_len(*scheme)
        })
    }

    /// Published honeypot public key for `scheme`. The override is test-only.
    pub fn honeypot_key(&self, scheme: SchemeId) -> Vec<u8> {
        self.honeypot_override[scheme as u8 as usize]
            .clone()
            .unwrap_or_else(|| self.honeypot_public[scheme as u8 as usize].clone())
    }

    /// SHA3-256 of the four configured public keys. Committed in the genesis coinbase.
    pub fn honeypot_commitment(&self) -> Hash {
        let tagged: Vec<Vec<u8>> = self
            .honeypot_public
            .iter()
            .enumerate()
            .map(|(i, key)| {
                let mut part = vec![i as u8];
                part.extend_from_slice(&(key.len() as u32).to_le_bytes());
                part.extend_from_slice(key);
                part
            })
            .collect();
        let refs: Vec<&[u8]> = tagged.iter().map(Vec::as_slice).collect();
        Hash::sha3(b"canary-honeypot-keys-v1", &refs)
    }

    pub fn subsidy(&self, height: u64) -> u64 {
        subsidy(height)
    }

    pub fn genesis_block(&self) -> Block {
        let note = self.headline.as_bytes();
        let note = if note.len() > 80 { &note[..80] } else { note };
        let tx = Tx {
            version: 1,
            inputs: vec![TxIn::coinbase()],
            outputs: vec![
                TxOut {
                    value: self.subsidy(0),
                    script: Script::Null,
                },
                TxOut {
                    value: 0,
                    script: Script::Note(note.to_vec()),
                },
                TxOut {
                    value: 0,
                    script: Script::Note(self.honeypot_commitment().0.to_vec()),
                },
            ],
            lock_time: 0,
            extra: 0,
            output_tokens: Vec::new(),
            token_op: crate::tokens::TokenOp::Transfer,
        };
        let merkle = crate::types::merkle_root(&[tx.txid()]);
        let witness_root = crate::types::witness_commitment(std::slice::from_ref(&tx));
        let utxo_root = crate::types::utxo_commitment(&[(
            tx.txid(),
            0,
            tx.outputs[0].value,
            &tx.outputs[0].script,
            0,
            true,
        )]);
        Block {
            header: Header {
                version: 1,
                network_id: self.network_id,
                prev: Hash::zero(),
                merkle,
                tx_count: 1,
                time: self.genesis_time,
                dimension: self.initial_dimension,
                f_millis: self.initial_f_millis,
                lottery_target: self.initial_target,
                nonce: 0,
                aux: Hash::zero(),
                witness_root,
                utxo_root,
                vector: Vec::new(),
            },
            txs: vec![tx],
        }
    }
}

/// A target that accepts about one hash in `odds`.
///
/// `odds` of 0 or 1 is the easy end of the range: every hash is below the
/// all-ones target except the single all-ones hash, which `below_target`
/// already treats as not strictly below. Without this, `2^256 / 1` does not
/// fit in 32 bytes and the previous encoding collapsed to a zero target.
pub fn target_one_in(odds: u64) -> Hash {
    let two: BigUint = BigUint::from(1u8) << 256;
    let mut scaled = two.clone() / BigUint::from(odds.max(1));
    if scaled == BigUint::from(0u32) {
        scaled = BigUint::from(1u32);
    }
    if scaled >= two {
        return Hash([0xff; 32]);
    }
    int_hash(&scaled)
}

/// Main subsidy only. Zero once the right shift has cleared every bit.
pub fn main_subsidy(height: u64) -> u64 {
    let era = height / HALVING_INTERVAL;
    if era >= 63 {
        0
    } else {
        INITIAL_SUBSIDY >> era
    }
}

/// Block subsidy: the halved main amount plus the permanent tail.
pub fn subsidy(height: u64) -> u64 {
    main_subsidy(height).saturating_add(TAIL_SUBSIDY)
}

/// Winner, bounty pool, canary ladder. Any remainder from the integer split
/// goes to the winner. Fees are not included here; they are added to the winner.
pub fn split_subsidy(amount: u64) -> (u64, u64, u64) {
    let winner = amount * 85 / 100;
    let bounty = amount * 10 / 100;
    let ladder = amount * 5 / 100;
    let winner = winner + (amount - winner - bounty - ladder);
    (winner, bounty, ladder)
}

pub fn canary_status(max_solved: u16, active: SchemeId, params: &NetworkParams) -> CanaryStatus {
    let dim = params.param_dim[active as u8 as usize];
    if dim == u16::MAX {
        return CanaryStatus::Green;
    }
    if crossed(max_solved, dim, params.red_num, params.red_den) {
        CanaryStatus::Red
    } else if crossed(max_solved, dim, params.amber_num, params.amber_den) {
        CanaryStatus::Amber
    } else {
        CanaryStatus::Green
    }
}

fn crossed(max_solved: u16, dim: u16, num: u32, den: u32) -> bool {
    if den == 0 {
        return false;
    }
    (max_solved as u128) * (den as u128) >= (dim as u128) * (num as u128)
}

/// State after `block_height` is applied. Transactions in that block were
/// checked against `before`.
/// First scheme at or after `active` that is not tripped and not disabled.
/// If every later scheme is tripped or disabled, the last scheme is returned.
pub fn healthy_scheme(state: &CanaryState) -> SchemeId {
    let mut scheme = state.active;
    loop {
        let index = scheme as u8 as usize;
        if !state.tripped[index] && !state.disabled[index] {
            return scheme;
        }
        match scheme.next() {
            Some(next) => scheme = next,
            None => return SchemeId::SlhDsaShake128s,
        }
    }
}

/// Coinbase bounty destination. Before the ladder rules, this is always the
/// active scheme's honeypot. After those rules, a tripped scheme is skipped
/// and the bounty goes to the next untripped honeypot. If every remaining
/// scheme is tripped, the bounty goes to the bounty treasury, which has no
/// spend path.
pub fn bounty_script(state: &CanaryState, ladder_on: bool) -> crate::types::Script {
    if !ladder_on {
        return crate::types::Script::Honeypot {
            scheme: state.active,
        };
    }
    let mut scheme = state.active;
    loop {
        if !state.tripped[scheme as u8 as usize] {
            return crate::types::Script::Honeypot { scheme };
        }
        match scheme.next() {
            Some(next) => scheme = next,
            None => {
                return crate::types::Script::Treasury {
                    kind: crate::types::TreasuryKind::Bounty,
                };
            }
        }
    }
}

/// Emergency spends stay limited to a red canary or a disabled scheme until
/// the ladder rules activate. After that, a tripped scheme may also spend
/// with the backup key, including a scheme that is not the active one.
pub fn emergency_spend_allowed(
    state: &CanaryState,
    params: &NetworkParams,
    scheme: SchemeId,
    ladder_on: bool,
) -> bool {
    let allowed = state.status(params) == CanaryStatus::Red
        || state.disabled[scheme as u8 as usize]
        || (ladder_on && state.tripped[scheme as u8 as usize]);
    allowed && !state.tripped[SchemeId::SlhDsaShake128s as u8 as usize]
}

pub fn advance_canary(
    before: &CanaryState,
    block_height: u64,
    dimension: u16,
    params: &NetworkParams,
    tripped: [bool; 4],
    ladder_on: bool,
) -> CanaryState {
    let mut s = before.clone();
    for i in 0..4 {
        if tripped[i] {
            s.tripped[i] = true;
        }
    }
    if block_height > 0 {
        s.max_solved = s.max_solved.max(dimension);
    }
    if let Some(deadline) = s.migration_deadline {
        if block_height >= deadline {
            if s.active != SchemeId::SlhDsaShake128s {
                s.disabled[s.active as u8 as usize] = true;
                s.active = if ladder_on {
                    let mut next = s.active.next().unwrap_or(SchemeId::SlhDsaShake128s);
                    while s.tripped[next as u8 as usize] {
                        match next.next() {
                            Some(later) => next = later,
                            None => break,
                        }
                    }
                    next
                } else {
                    s.active.next().unwrap_or(SchemeId::SlhDsaShake128s)
                };
            }
            s.migration_deadline = None;
        }
    }
    let status = s.status(params);
    if status == CanaryStatus::Red
        && s.migration_deadline.is_none()
        && s.active != SchemeId::SlhDsaShake128s
    {
        s.migration_deadline = Some(block_height.saturating_add(params.migration_window));
    }
    s
}

fn hash_int(h: &Hash) -> BigUint {
    BigUint::from_bytes_be(&h.0).max(BigUint::from(1u32))
}

fn int_hash(n: &BigUint) -> Hash {
    let bytes = n.to_bytes_be();
    let mut out = [0u8; 32];
    if bytes.len() >= 32 {
        out.copy_from_slice(&bytes[bytes.len() - 32..]);
    } else {
        out[32 - bytes.len()..].copy_from_slice(&bytes);
    }
    Hash(out)
}

/// ASERT target for the child of a block at `height_diff` above the anchor.
///
/// The anchor is height 1. `anchor_time` is that block's timestamp. The
/// schedule is defined so a chain that keeps producing blocks exactly
/// `spacing_ms` apart stays on `anchor_target`. The exponent is the
/// Bitcoin Cash aserti3-2d integer approximation of
/// `2^((actual - ideal) / half_life)`, with a cubic on the fractional part.
/// The relative error of that cubic is under 0.013%. The result is clamped
/// to `[target_min, target_max]`.
///
/// `height_diff` is the parent's height minus 1. Zero means the parent is
/// the anchor, and the next target equals `anchor_target`.
pub fn asert_target(
    anchor_target: &Hash,
    parent_time: u64,
    anchor_time: u64,
    height_diff: u64,
    spacing_ms: u64,
    half_life_ms: u64,
    target_min: &Hash,
    target_max: &Hash,
) -> Hash {
    let spacing = spacing_ms.max(1) as i128;
    let half_life = half_life_ms.max(1) as i128;
    let time_diff = parent_time as i128 - anchor_time as i128 + spacing;
    let ideal = spacing * (height_diff as i128 + 1);
    let exponent = (time_diff - ideal).saturating_mul(65_536) / half_life;
    let frac = exponent as u16 as u128;
    let square = frac * frac;
    let cube = square * frac;
    let poly = 195_766_423_245_049u128 * frac
        + 971_821_376u128 * square
        + 5_127u128 * cube
        + (1u128 << 47);
    let factor = BigUint::from(65_536u128 + (poly >> 48));
    let mut next = hash_int(anchor_target) * factor;
    let shifts = (exponent >> 16) - 16;
    if shifts > 4_096 {
        return *target_max;
    }
    if shifts < -4_096 {
        return *target_min;
    }
    if shifts >= 0 {
        next <<= shifts as usize;
    } else {
        next >>= (-shifts) as usize;
    }
    if next == BigUint::from(0u32) {
        next = BigUint::from(1u32);
    }
    let min_i = hash_int(target_min);
    let max_i = hash_int(target_max);
    if next < min_i {
        next = min_i;
    }
    if next > max_i {
        next = max_i;
    }
    int_hash(&next)
}

/// Expected block interval for a constant hashrate, in milliseconds.
/// `hashrate_num / hashrate_den` is relative to the hashrate that solves
/// `reference` once per `spacing_ms`. Integer division, minimum 1.
pub fn deterministic_interval_ms(
    spacing_ms: u64,
    reference: &Hash,
    current: &Hash,
    hashrate_num: u64,
    hashrate_den: u64,
) -> u64 {
    let num = BigUint::from(spacing_ms.max(1))
        * hash_int(reference)
        * BigUint::from(hashrate_den.max(1));
    let den = hash_int(current) * BigUint::from(hashrate_num.max(1));
    let q = num / den;
    let digits = q.to_u32_digits();
    if digits.len() > 2 || digits.get(1).copied().unwrap_or(0) != 0 {
        return u64::MAX;
    }
    (digits.first().copied().unwrap_or(0) as u64).max(1)
}

/// Work parameters required of the child of `ancestors.last()`.
/// `ancestors` starts at genesis and ends at the parent.
///
/// Height 1 uses the launch target. Later heights use ASERT anchored at
/// height 1, so a genesis timestamp in the past does not make the first
/// blocks easiest. After [`NetworkParams::difficulty_upgrade`], ASERT is
/// anchored at the upgrade anchor instead. Dimension and `f` stay at the
/// network's launch values.
pub fn required_work(params: &NetworkParams, ancestors: &[Header]) -> Result<WorkParams, Error> {
    if ancestors.is_empty() {
        return Err(Error::BadParent);
    }
    let parent_height = ancestors.len() as u64 - 1;
    let anchor = if parent_height >= 1 {
        Some(&ancestors[1])
    } else {
        None
    };
    let upgrade_anchor = params
        .difficulty_upgrade
        .and_then(|upgrade| mtp_anchor(ancestors, upgrade.activation_mtp_ms));
    let retune_anchor = params
        .asert_retune
        .and_then(|retune| mtp_anchor(ancestors, retune.activation_mtp_ms));
    required_work_for(
        params,
        parent_height,
        anchor,
        upgrade_anchor,
        retune_anchor,
        ancestors.last().expect("ancestors is not empty"),
        median_time_past(ancestors),
    )
}

/// The first header at height 1 or above whose median time past is at least
/// `activation_mtp_ms`, when the parent (`ancestors.last()`) has reached it.
fn mtp_anchor(ancestors: &[Header], activation_mtp_ms: u64) -> Option<(u64, &Header)> {
    if ancestors.len() < 2 || median_time_past(ancestors) < activation_mtp_ms {
        return None;
    }
    (1..ancestors.len())
        .find(|&i| median_time_past(&ancestors[..=i]) >= activation_mtp_ms)
        .map(|i| (i as u64, &ancestors[i]))
}

/// Work required of the child of a block at `parent_height`.
/// `anchor` is the height-1 header on that same chain when `parent_height` is
/// at least 1. Height 1 uses the launch target.
///
/// `upgrade_anchor` is the height and header of the upgrade anchor on that
/// same chain (see [`DifficultyUpgrade`]), given only when the upgrade
/// applies to the child: the network has an upgrade, `parent_height` is at
/// least 1, and the parent's median time past is at least
/// `activation_mtp_ms`. Otherwise it is `None`.
///
/// `retune_anchor` is the same for [`NetworkParams::asert_retune`] (see
/// [`AsertRetune`]). When it is given it takes precedence.
pub fn required_work_for(
    params: &NetworkParams,
    parent_height: u64,
    anchor: Option<&Header>,
    upgrade_anchor: Option<(u64, &Header)>,
    retune_anchor: Option<(u64, &Header)>,
    parent: &Header,
    parent_mtp: u64,
) -> Result<WorkParams, Error> {
    let easy = params.easy_target_cap(parent_mtp);
    let fixed = WorkParams {
        dimension: params.initial_dimension,
        f_millis: params.initial_f_millis,
        lottery_target: params.initial_target,
    };
    if parent_height == 0 {
        return Ok(fixed);
    }
    if let Some((anchor_height, retune_anchor)) = retune_anchor {
        let retune = params.asert_retune.ok_or(Error::BadParent)?;
        let upgrade = params.difficulty_upgrade.ok_or(Error::BadParent)?;
        if anchor_height == 0 || upgrade_anchor.is_none() {
            return Err(Error::BadParent);
        }
        let height_diff = parent_height
            .checked_sub(anchor_height)
            .ok_or(Error::BadParent)?;
        return Ok(WorkParams {
            lottery_target: asert_target(
                &retune_anchor.lottery_target,
                parent.time,
                retune_anchor.time,
                height_diff,
                params.target_spacing_ms,
                retune.half_life_ms,
                &upgrade.target_min,
                &easy,
            ),
            ..fixed
        });
    }
    if let Some((anchor_height, upgrade_anchor)) = upgrade_anchor {
        let upgrade = params.difficulty_upgrade.ok_or(Error::BadParent)?;
        if anchor_height == 0 {
            return Err(Error::BadParent);
        }
        let height_diff = parent_height
            .checked_sub(anchor_height)
            .ok_or(Error::BadParent)?;
        return Ok(WorkParams {
            lottery_target: asert_target(
                &upgrade_anchor.lottery_target,
                parent.time,
                upgrade_anchor.time,
                height_diff,
                params.target_spacing_ms,
                ASERT_HALF_LIFE_MS,
                &upgrade.target_min,
                &easy,
            ),
            ..fixed
        });
    }
    let anchor = anchor.ok_or(Error::BadParent)?;
    let height_diff = parent_height - 1;
    Ok(WorkParams {
        lottery_target: asert_target(
            &params.initial_target,
            parent.time,
            anchor.time,
            height_diff,
            params.target_spacing_ms,
            ASERT_HALF_LIFE_MS,
            &params.target_min,
            &easy,
        ),
        ..fixed
    })
}

/// Approximate cumulative weight. Higher dimension and a harder lottery both
/// count. Ties in the chain are broken by the lower header hash.
pub fn block_work(header: &Header) -> BigUint {
    let f = u128::from(header.f_millis.max(1));
    let dim = u128::from(header.dimension.max(2));
    let fine = (1_600u128 * 1_000) / f;
    let target = hash_int(&header.lottery_target);
    let two = BigUint::from(1u8) << 256;
    BigUint::from(dim * dim * dim * fine) * two / target
}
