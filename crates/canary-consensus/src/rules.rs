//! Emission, per-block retarget, and the canary ladder.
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
/// Replace this before launch. The genesis hash changes with the string.
/// `canary genesis --network mainnet --headline "..."` prints the new hash.
pub const MAINNET_HEADLINE: &str = "CANARY-GENESIS-HEADLINE-PLACEHOLDER";

/// Lottery odds for the dimension-16 launch point.
///
/// Measured on this repository's release build, Linux x86_64, 4 physical
/// cores, 2026-12-15, integer LLL, q = 1_000_003, f = 1600. One thread:
/// 8 of 8 seeds in 1,046 ms (7.65 tickets/s). Three threads, the default
/// (physical cores minus one): 24 of 24 seeds in 1,032 ms (23.26 tickets/s).
/// 2_791 tickets is about 120 seconds on that one machine with eco mode off.
/// A network of k such machines expects about 120/k seconds until the
/// retarget, which clamps at 4× per block. A different CPU will not match
/// this number. Dimension 32 is not the launch dimension.
pub const LAUNCH_LOTTERY_ODDS: u64 = 2_791;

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
    pub initial_dimension: u16,
    pub dim_min: u16,
    pub dim_max: u16,
    pub initial_f_millis: u32,
    pub f_min: u32,
    pub f_max: u32,
    pub f_step: u32,
    pub initial_target: Hash,
    pub target_min: Hash,
    pub target_max: Hash,
    pub retarget_window: usize,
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
    /// Height and expected header hash. Empty until a public chain exists.
    pub checkpoints: Vec<(u64, Hash)>,
    /// Test-only replacement for a honeypot public key. Production networks
    /// leave every entry empty. A node refuses to start if any entry is set.
    pub honeypot_override: [Option<Vec<u8>>; 4],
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
        p
    }

    pub fn testnet() -> Self {
        let mut p = Self::launch_family(TESTNET_ID, "testnet", TESTNET_HRP, TESTNET_HEADLINE);
        p.p2p_port = TESTNET_P2P_PORT;
        p.rpc_port = TESTNET_RPC_PORT;
        p.launchable = true;
        p
    }

    pub fn mainnet_draft() -> Self {
        let mut p = Self::launch_family(MAINNET_ID, "mainnet", MAINNET_HRP, MAINNET_HEADLINE);
        p.p2p_port = MAINNET_P2P_PORT;
        p.rpc_port = MAINNET_RPC_PORT;
        p.launchable = !MAINNET_HEADLINE.contains("PLACEHOLDER");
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
            retarget_window: 6,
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
            honeypot_override: [None, None, None, None],
        }
    }

    /// Published honeypot public key for `scheme`. The override is test-only.
    pub fn honeypot_key(&self, scheme: SchemeId) -> Vec<u8> {
        self.honeypot_override[scheme as u8 as usize]
            .clone()
            .unwrap_or_else(|| canary_crypto::honeypot_public(scheme))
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
            ],
            lock_time: 0,
            extra: 0,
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
pub fn target_one_in(odds: u64) -> Hash {
    let two = BigUint::from(1u8) << 256;
    let mut scaled = two / BigUint::from(odds.max(1));
    if scaled == BigUint::from(0u32) {
        scaled = BigUint::from(1u32);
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
pub fn advance_canary(
    before: &CanaryState,
    block_height: u64,
    dimension: u16,
    params: &NetworkParams,
    tripped: [bool; 4],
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
                s.active = s.active.next().unwrap_or(SchemeId::SlhDsaShake128s);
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

/// Scale a target by num/den, then clamp. Returns (target, hit_easy_cap, hit_hard_cap).
fn scale_target(target: &Hash, num: u64, den: u64, min: &Hash, max: &Hash) -> (Hash, bool, bool) {
    let old = hash_int(target);
    let den = BigUint::from(den.max(1));
    let mut scaled = old * num / den;
    if scaled == BigUint::from(0u32) {
        scaled = BigUint::from(1u32);
    }
    let min_i = hash_int(min);
    let max_i = hash_int(max);
    let hit_hard = scaled < min_i;
    let hit_easy = scaled > max_i;
    if hit_hard {
        scaled = min_i;
    }
    if hit_easy {
        scaled = max_i;
    }
    (int_hash(&scaled), hit_easy, hit_hard)
}

fn clamped_ratio(dt: u64, spacing: u64) -> (u64, u64) {
    let den = spacing.max(1);
    let mut num = dt.max(1);
    if num > den.saturating_mul(4) {
        num = den.saturating_mul(4);
    }
    if num.saturating_mul(4) < den {
        return (1, 4);
    }
    (num, den)
}

/// Work parameters required of the child of `ancestors.last()`.
/// `ancestors` starts at genesis and ends at the parent. Genesis's own child
/// uses the initial parameters; there is no interval before the genesis.
pub fn required_work(params: &NetworkParams, ancestors: &[Header]) -> Result<WorkParams, Error> {
    if ancestors.is_empty() {
        return Err(Error::BadParent);
    }
    if ancestors.len() == 1 {
        return Ok(WorkParams {
            dimension: params.initial_dimension,
            f_millis: params.initial_f_millis,
            lottery_target: params.initial_target,
        });
    }
    let parent = ancestors.last().unwrap();
    let grand = &ancestors[ancestors.len() - 2];
    let dt = parent.time.saturating_sub(grand.time).max(1);
    let (num, den) = clamped_ratio(dt, params.target_spacing_ms);
    let (lottery_target, hit_easy, hit_hard) = scale_target(
        &parent.lottery_target,
        num,
        den,
        &params.target_min,
        &params.target_max,
    );
    let mut f = parent.f_millis;
    if hit_easy {
        f = f.saturating_add(params.f_step).min(params.f_max);
    } else if hit_hard {
        f = f.saturating_sub(params.f_step).max(params.f_min);
    }
    let mut dimension = parent.dimension;
    let mut easy_run = 0usize;
    let mut hard_run = 0usize;
    for i in (1..ancestors.len()).rev() {
        let h = &ancestors[i];
        let prev = &ancestors[i - 1];
        let dti = h.time.saturating_sub(prev.time).max(1);
        let easy = h.f_millis == params.f_max && dti > params.target_spacing_ms;
        let hard = h.f_millis == params.f_min && dti < params.target_spacing_ms;
        if easy && hard_run == 0 {
            easy_run += 1;
        } else if hard && easy_run == 0 {
            hard_run += 1;
        } else {
            break;
        }
        if easy_run >= params.retarget_window || hard_run >= params.retarget_window {
            break;
        }
    }
    if easy_run >= params.retarget_window {
        dimension = dimension.saturating_sub(2).max(params.dim_min);
        if dimension % 2 == 1 {
            dimension = dimension.saturating_sub(1).max(params.dim_min);
        }
    } else if hard_run >= params.retarget_window {
        dimension = dimension.saturating_add(2).min(params.dim_max);
        if dimension % 2 == 1 {
            dimension = dimension.saturating_add(1).min(params.dim_max);
        }
    }
    Ok(WorkParams {
        dimension,
        f_millis: f,
        lottery_target,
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
