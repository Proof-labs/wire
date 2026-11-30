//! A live market's settings sequence, and the admin quorum's
//! `UpdateMarketFees` payload, which names the sequence it was proposed
//! against.
//!
//! A quorum change executes at its last approval, possibly days after it was
//! proposed, and writes absolute values. It names the market's settings
//! sequence at proposal, so a change made in between is never silently
//! reverted.

use core::fmt;

use serde::{Deserialize, Serialize};

use crate::types::{
    ExecError, FeeTier, FundingDeadBandBps, FundingInterestRate, MarkSourceMode, MarketId,
};

/// The settings changes recorded for a market since the sequence was
/// introduced: every admin quorum `UpdateMarketFees` that changes at least
/// one of its settings adds one. A market with none
/// is at 0, so a market that existed before reads 0 whatever its history.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct MarketSettingsSequence(pub u64);

impl MarketSettingsSequence {
    /// The sequence after one more settings change.
    pub fn next(self) -> Result<Self, ExecError> {
        self.0.checked_add(1).map(Self).ok_or(ExecError::Overflow)
    }
}

impl fmt::Display for MarketSettingsSequence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Payload of [`crate::types::AdminAction::UpdateMarketFees`]: applies
/// `change` to its market only while the market is at the settings sequence
/// `predecessor`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QuorumUpdateMarketFees {
    /// The market's settings sequence when the change was proposed.
    pub predecessor: MarketSettingsSequence,
    /// The settings to change. The quorum is the authorization, so the
    /// change names no signer.
    pub change: MarketSettingsChange,
}

/// The settings one admin-quorum change sets on an existing `market`. Every
/// field is optional: `None` leaves that setting as it is. A change that would
/// break an invariant of the market (for example `mm_bps > im_bps`) is refused
/// with `ExecError::InvalidMarketConfig`. A market's identity and kind are not
/// settings and never change.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarketSettingsChange {
    pub market: MarketId,
    /// New taker fee in basis points. `None` = leave unchanged.
    #[serde(default)]
    pub taker_fee_bps: Option<u32>,
    /// New maker fee in basis points. `None` = leave unchanged.
    #[serde(default)]
    pub maker_fee_bps: Option<u32>,
    /// New max funding rate cap in basis points per interval, bounded to
    /// 3,000 bps (30%). `None` = leave unchanged. Setting to 0 forces the
    /// computed funding rate to zero; `funding_interval_ms = 0` disables the
    /// funding schedule.
    #[serde(default)]
    pub max_funding_rate_bps: Option<u32>,
    /// New funding interval in ms. `None` = leave unchanged.
    #[serde(default)]
    pub funding_interval_ms: Option<u64>,
    /// New per-account position cap in contracts. `None` = leave
    /// unchanged. Setting to 0 disables the cap.
    #[serde(default)]
    pub max_position_size: Option<u64>,
    /// New default order TTL in milliseconds. `None` = leave
    /// unchanged. Setting to 0 disables auto-cancel sweeps for this
    /// market. Recommended: 60_000 (1 minute) for perpetuals, longer for
    /// conditionals whose market makers re-quote less often. Without it,
    /// orphaned orders can pile up and lock initial margin; see
    /// `run_order_expiry`.
    #[serde(default)]
    pub default_ttl_ms: Option<u64>,
    /// Set the reserved net-delta flag on this market.
    /// `None` = leave unchanged.
    ///
    /// The flag grants no relief under the launch margin rule; it is kept
    /// so admin updates retain their wire shape. See
    /// `MarketConfig::net_delta_margin`.
    #[serde(default)]
    pub net_delta_margin: Option<bool>,
    /// Tick size in micro-USDC. `None` = leave unchanged. Setting to 0
    /// disables the tick check (any price accepted).
    #[serde(default)]
    pub tick_size: Option<u64>,
    /// Lot size in contracts. `None` = leave unchanged. Setting to 0
    /// disables the lot check (any quantity accepted).
    #[serde(default)]
    pub lot_size: Option<u64>,
    /// Primary oracle signer for this market. `None` = leave unchanged.
    /// `Some(addr)` sets the primary to `addr`.
    ///
    /// Wire-format note: msgpack via rmp-serde collapses `Option<Option<T>>`
    /// in positional arrays — both `None` and `Some(None)` encode as `nil`,
    /// so we can't distinguish "leave alone" from "clear" with bare option
    /// nesting. To clear the primary without re-creating the market, send
    /// `Some([0u8; 20])` — the engine treats the all-zero address as a
    /// "clear primary" sentinel (mirrors the `FEE_OVERRIDE_REVERT_SENTINEL`
    /// pattern). Real signer addresses are derived from
    /// keccak256 of an Ed25519 public key, which collides with the all-zero
    /// address only with negligible probability — safe to use as a sentinel.
    ///
    /// Alternative: setting `oracle_staleness_ms = 0` disables the gate
    /// entirely (any authorized oracle accepted) without disturbing the
    /// primary slot — useful when you want to suspend the gate temporarily.
    #[serde(default)]
    pub primary_oracle_signer: Option<[u8; 20]>,
    /// Oracle staleness threshold in ms. `None` = leave unchanged.
    /// Only consulted when `primary_oracle_signer` is set; see
    /// `MarketConfig::oracle_staleness_ms`.
    #[serde(default)]
    pub oracle_staleness_ms: Option<u64>,
    /// New mark-source mode. `None` = leave unchanged.
    /// `Some(MarkSourceMode::Median)` opts the market into the
    /// multi-source median path. Has no effect on prediction binaries and
    /// conditionals, which always mark off their book's EWMA.
    ///
    /// Flipping `OracleOnly -> Median` on a live market that has a thin or
    /// absent book returns oracle-only at the floor, the same value as
    /// before, until the book is liquid enough to pass the spread guard.
    #[serde(default)]
    pub mark_source_mode: Option<MarkSourceMode>,
    /// New thin-book spread cap in bps for the median guard.
    /// `None` = leave unchanged. `Some(0)` resets
    /// to the built-in default `DEFAULT_MAX_MARK_SPREAD_BPS` (100 bps).
    /// Ignored on a perpetual unless `mark_source_mode` is `Median`. On a
    /// conditional it caps the impact spread; `Some(0)` resets it to
    /// `DEFAULT_CONDITIONAL_MAX_IMPACT_SPREAD_BPS` (500 bps).
    #[serde(default)]
    pub max_mark_spread_bps: Option<u32>,
    /// Max age (ms) for a composite-CEX price update
    /// before it's excluded from the median. `None` = leave unchanged.
    /// `Some(0)` resets to the built-in default
    /// `DEFAULT_CEX_COMPOSITE_STALENESS_MS` (30s). Ignored unless
    /// `mark_source_mode` is `Median` and the market has at least
    /// one composite update.
    #[serde(default)]
    pub cex_composite_staleness_ms: Option<u64>,
    /// Replace the rolling-volume fee-tier table. `None` = leave
    /// unchanged. `Some([])` clears the table and returns the market to
    /// flat `taker_fee_bps` / `maker_fee_bps` pricing. Non-empty tables
    /// must start at volume 0 and have strictly increasing thresholds.
    #[serde(default)]
    pub fee_tiers: Option<Vec<FeeTier>>,
    /// New initial margin ratio in basis points. `None` = leave unchanged.
    /// Governed increases and decreases apply on the next check. The paired
    /// effective rates must satisfy `0 < mm_bps <= im_bps <= 10_000`.
    #[serde(default)]
    pub im_bps: Option<u32>,
    /// New maintenance margin ratio in basis points. `None` = leave unchanged.
    /// Must satisfy `0 < mm_bps <= im_bps` after any paired IM update.
    /// An unresolved conditional may not fall below its underlying's MM;
    /// an underlying may not rise above any unresolved attached conditional.
    #[serde(default)]
    pub mm_bps: Option<u32>,
    /// New aggregate open-interest cap in contracts. `None` = leave
    /// unchanged. `0` is refused.
    #[serde(default)]
    pub max_open_interest: Option<u64>,
    /// New impact notional Q for a conditional, in microUSDC. `None` = leave
    /// unchanged. `0` is refused, as is any value on another kind of market.
    #[serde(default)]
    pub impact_notional: Option<u64>,
    /// New funding dead-band half-width, at most 3,000 bps. `None` = leave unchanged.
    /// Required, so an older, shorter payload cannot decode with its fields shifted.
    pub funding_dead_band_bps: Option<FundingDeadBandBps>,
    /// New funding interest leg, at most ±3,000 bps per 8h. `None` = leave unchanged.
    pub funding_interest_rate: Option<FundingInterestRate>,
}
