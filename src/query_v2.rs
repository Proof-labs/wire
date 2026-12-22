//! Version 2 read views encoded as MessagePack maps keyed by field name.
//! A view uses `Option` for absence and ends each enum with `Unknown`,
//! so readers skip keys and variants they do not know and storage can change underneath.
//! The withdrawal progress view is private and requires caller authentication before serving.

use serde::{de::DeserializeOwned, Deserialize, Serialize};

mod deposit_journal;
pub use deposit_journal::*;
mod withdrawal_progress_auth;
pub use withdrawal_progress_auth::*;

use crate::bridge::ids::{ProofChainId, SolanaGenesisHash};
use crate::bridge::{
    DebitHeight, DeploymentId, DepositTokenAccount, UnixSeconds, WithdrawalAuthorizationDigest,
};
use crate::market_settings::MarketSettingsSequence;
use crate::types::{
    ClientTriggerGroupId, ClientTriggerId, EventId, FeeOverrideSeq, FundingRate, MarketId,
    MicroUsdc, OrderId, PositionEpoch, ProposalId, RegistryEpoch, RegistryVersion,
    SignatureThreshold, TriggerSlippageBps, WithdrawalId,
};

pub fn encode<T: Serialize>(view: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(view)
}

pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, rmp_serde::decode::Error> {
    rmp_serde::from_slice(bytes)
}

/// A 20-byte account address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Address(#[serde(with = "serde_bytes")] pub [u8; 20]);

/// A 32-byte hash, digest or chain id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Hash32(#[serde(with = "serde_bytes")] pub [u8; 32]);

/// A 32-byte Solana account address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SolanaAddress(#[serde(with = "serde_bytes")] pub [u8; 32]);

/// A sub-account's 32-byte label, as its owner set it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SubAccountName(#[serde(with = "serde_bytes")] pub [u8; 32]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Side {
    Buy,
    Sell,
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Branch {
    Yes,
    No,
    #[serde(other)]
    Unknown,
}

// ---------------------------------------------------------------------------
// Markets and events
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MarketKind {
    Perpetual,
    Conditional {
        event_id: EventId,
        branch: Branch,
    },
    PredictionBinary {
        event_id: EventId,
        branch: Branch,
    },
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MarkSource {
    OracleOnly,
    Median,
    #[serde(other)]
    Unknown,
}

/// How a perpetual's mark price is derived.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarkConfig {
    pub source: MarkSource,
    /// Oldest oracle reading a margin read accepts; `None` means the guard is unset and the
    /// market has no mark until governance sets it.
    pub max_oracle_age_ms: Option<u64>,
    /// Top-of-book spread above which the book mid leaves the median.
    pub max_spread_bps: u32,
    /// Oldest composite exchange price the median accepts.
    pub cex_composite_max_age_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeeTier {
    pub min_30d_volume_micro_usdc: u64,
    /// Negative is a maker rebate.
    pub maker_fee_tenth_bps: i16,
    pub taker_fee_tenth_bps: i16,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Market {
    pub market: MarketId,
    pub ticker: Option<String>,
    pub kind: MarketKind,
    pub sz_decimals: u8,
    pub tick_size: Option<u64>,
    pub lot_size: Option<u64>,
    pub im_bps: u32,
    pub mm_bps: u32,
    pub taker_fee_bps: u32,
    pub maker_fee_bps: u32,
    pub fee_tiers: Vec<FeeTier>,
    /// `None` when the market pays no funding.
    pub funding_interval_ms: Option<u64>,
    pub max_funding_rate_bps: u32,
    pub max_position_size: Option<u64>,
    pub max_open_interest: Option<u64>,
    /// Resting orders older than this are cancelled; `None` means they rest until cancelled.
    pub default_ttl_ms: Option<u64>,
    /// `None` for event books, which mark off their own book.
    pub mark: Option<MarkConfig>,
    pub status: MarketStatus,
    /// Effective funding dead-band half-width in bps; `None` when the market pays no funding.
    pub funding_dead_band_bps: Option<u32>,
    /// Effective funding interest leg per 8h in units of 1e-8; `None` when the market pays no funding.
    pub funding_interest_rate: Option<i32>,
    /// Settings changes recorded for the market since the sequence was introduced, 0 when none;
    /// a quorum `UpdateMarketFees` names it as its `predecessor`.
    #[serde(default)]
    pub settings_sequence: MarketSettingsSequence,
    /// Conditional impact notional Q in microUSDC: the conditional marks at its
    /// impact mid at Q. `None` for non-conditionals.
    #[serde(default)]
    pub impact_notional: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MarketStatus {
    Trading,
    ReduceOnly,
    Halted,
    Delisted,
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventStatus {
    Trading,
    PreResolution,
    Resolved,
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Yes,
    No,
    Void,
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PriceComparison {
    GreaterThan,
    LessThan,
    GreaterThanOrEqual,
    LessThanOrEqual,
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ResolutionSource {
    /// Yes when `market`'s oracle price compares to `strike_price` as `comparison` says.
    MarketOracle {
        market: MarketId,
        strike_price: u64,
        comparison: PriceComparison,
    },
    /// No oracle rule: the admin quorum's `SettleEvent` names the outcome.
    QuorumAttested,
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachedConditional {
    pub underlying_market: MarketId,
    pub yes_market: MarketId,
    pub no_market: MarketId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub event_id: EventId,
    pub binary_market: MarketId,
    pub question: String,
    pub settlement_ms: u64,
    pub resolution_window_ms: u64,
    pub status: EventStatus,
    /// Set once the event resolves.
    pub outcome: Option<Outcome>,
    pub created_ms: u64,
    pub resolved_ms: Option<u64>,
    pub resolution_source: ResolutionSource,
    pub attached_conditionals: Vec<AttachedConditional>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarketOpenInterest {
    pub market: MarketId,
    pub long: u64,
    pub short: u64,
}

/// Every market, event and open interest from one committed state view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarketsSnapshot {
    pub chain_id: Hash32,
    pub height: u64,
    pub markets: Vec<Market>,
    pub events: Vec<Event>,
    pub open_interest: Vec<MarketOpenInterest>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeeSchedule {
    pub market: MarketId,
    pub taker_fee_bps: u32,
    pub maker_fee_bps: u32,
    pub fee_tiers: Vec<FeeTier>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Funding {
    pub market: MarketId,
    /// Whole bps, truncated toward zero; `None` until the first funding tick.
    pub funding_rate_bps: Option<i64>,
    pub cumulative_funding: Option<i64>,
    pub last_funding_time_ms: Option<u64>,
    /// Written by fills and by the funding tick's re-anchor toward the oracle; `None` until
    /// either writes it.
    pub mark_price_ewma: Option<u64>,
    pub oracle_price: Option<u64>,
    pub funding_interval_ms: Option<u64>,
    pub max_funding_rate_bps: u32,
    /// Exact rate of the last funding interval; `None` until the first funding tick.
    #[serde(default)]
    pub funding_rate: Option<FundingRate>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BookLevel {
    pub price: u64,
    pub total_quantity: u64,
    pub order_count: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Orderbook {
    pub bids: Vec<BookLevel>,
    pub asks: Vec<BookLevel>,
}

/// A profitable position ranked for auto-deleveraging, highest score first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdlQueueEntry {
    pub owner: Address,
    pub market: MarketId,
    pub side: Side,
    pub size: u64,
    pub upnl_now: i64,
    pub adl_score: i64,
}

// ---------------------------------------------------------------------------
// Orders, withdrawals, sub-accounts
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Order {
    pub order_id: OrderId,
    pub market: MarketId,
    pub owner: Address,
    pub side: Side,
    pub price: u64,
    pub remaining_quantity: u64,
    pub original_quantity: Option<u64>,
    pub filled_quantity: u64,
    pub client_order_id: Option<u64>,
    pub created_ms: Option<u64>,
    pub post_only: bool,
    pub reduce_only: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WithdrawalStatus {
    Pending,
    Completed,
    Failed,
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Withdrawal {
    pub withdrawal_id: u64,
    pub owner: Address,
    pub amount: u64,
    pub solana_destination: SolanaAddress,
    pub status: WithdrawalStatus,
    pub request_height: u64,
    /// The bridge-vote upgrade quarantined this `Pending` withdrawal: it held
    /// a payout record of the retired lease model, so it refuses payout
    /// records until operators resolve it. Absent decodes as `false`.
    #[serde(default)]
    pub quarantined: bool,
}

/// A withdrawal's Proof status and independently attested custody milestone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WithdrawalProgress {
    pub withdrawal_id: crate::bridge::WithdrawalId,
    pub owner: Address,
    pub request_height: crate::query::FinalizedHeight,
    pub net_amount: crate::bridge::MicroUsdc,
    pub status: WithdrawalStatus,
    pub milestone: WithdrawalMilestone,
    /// The immutable Solana admission deadline while Proof awaits committed admission.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_deadline: Option<UnixSeconds>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WithdrawalMilestone {
    Unavailable,
    AwaitingAdmission,
    Queued,
    Paid,
    RefundPending,
    Refunded,
    #[serde(other)]
    Unknown,
}

/// Terminal custody evidence whose settlement or refund has committed on Proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FundedWithdrawalSettlement {
    pub proof_chain_id: crate::bridge::ids::ProofChainId,
    #[serde(with = "serde_bytes")]
    pub evidence: [u8; crate::bridge::FinalizedWithdrawalEvidenceV1::ENCODED_LEN],
}

// ---------------------------------------------------------------------------
// Bridge custody
// ---------------------------------------------------------------------------

/// A bridge operator's 32-byte ed25519 verification key: it signs the
/// operator's votes, pause votes and payout records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OperatorKey(#[serde(with = "serde_bytes")] pub [u8; 32]);

/// A 64-byte ed25519 signature by an [`OperatorKey`] over one bridge message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OperatorSignature(#[serde(with = "serde_bytes")] pub [u8; 64]);

/// A 64-byte Solana transaction signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TxSignature(#[serde(with = "serde_bytes")] pub [u8; 64]);

/// Where inside one Solana transaction a USDC transfer sits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositLocator {
    pub top_index: u16,
    pub inner_index: Option<u16>,
}

/// One member's vote on a pending withdrawal's payout, re-verifiable by readers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WithdrawalPaidVote {
    /// The member's ed25519 verification key.
    pub voter: OperatorKey,
    pub registry_epoch: RegistryEpoch,
    /// What the member attests about the recorded payout.
    pub verdict: PayoutVerdict,
    /// The Squads payout configuration address of the payout this vote names.
    pub vault: SolanaAddress,
    pub squads_transaction_index: u32,
    /// The signing time the signature covers.
    pub signed_at_ms: u64,
    pub signature: OperatorSignature,
}

/// One member's vote on a pending deposit: the credit it observed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositVote {
    /// The member's ed25519 verification key.
    pub voter: OperatorKey,
    pub registry_epoch: RegistryEpoch,
    pub owner: Address,
    pub amount_micro_usdc: MicroUsdc,
    /// The signing time the signature covers.
    pub signed_at_ms: u64,
    pub signature: OperatorSignature,
    /// The account a V2 vote signed; absent on a V1 vote. A V2 signature
    /// covers it, so a reader needs it to rebuild the signed message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deposit_token_account: Option<DepositTokenAccount>,
}

/// The Squads payout a bridge operator recorded for a pending withdrawal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WithdrawalPayoutReport {
    /// The registry key that signed the record.
    pub recorder: OperatorKey,
    /// The Squads payout configuration address of the recorded payout.
    pub vault: SolanaAddress,
    pub squads_transaction_index: u32,
    pub registry_epoch: RegistryEpoch,
    /// Engine block time of the record: members approve only after it, so
    /// the payout's execute is never older.
    pub recorded_at_ms: u64,
}

/// A pending withdrawal with everything a peer member needs to act on it:
/// the record, the recorded payout proposal and the votes so far.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingWithdrawal {
    pub withdrawal: Withdrawal,
    pub payout: Option<WithdrawalPayoutReport>,
    pub votes: Vec<WithdrawalPaidVote>,
    /// Payouts a Dead threshold cleared; members still vote Paid on one that executed.
    #[serde(default)]
    pub cleared_payouts: Vec<ClearedPayout>,
}

/// Immutable inputs for a funded Hot withdrawal. Admission adds the attempt by
/// reading the finalized bridge deployment and its active authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FundedPendingWithdrawal {
    pub withdrawal_id: WithdrawalId,
    pub owner: Address,
    pub destination_owner: SolanaAddress,
    pub amount_micro_usdc: MicroUsdc,
    pub fee_micro_usdc: MicroUsdc,
    pub debit_height: DebitHeight,
    pub program_id: SolanaAddress,
    pub deployment_id: DeploymentId,
    pub request_deadline: UnixSeconds,
}

/// A bounded scan of pending withdrawals, filtered to committed funded routes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FundedPendingWithdrawalPage {
    pub rows: Vec<FundedPendingWithdrawal>,
    /// Last scanned ID if more keys may remain, even when this page has no rows.
    pub next_cursor: Option<WithdrawalId>,
    pub policy: WithdrawalPolicy,
    pub paused: bool,
}

/// A funded debit with the authorization digest bound by a committed admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FundedAdmittedWithdrawal {
    pub debit: FundedPendingWithdrawal,
    pub authorization_digest: WithdrawalAuthorizationDigest,
}

/// Pending funded withdrawals with a committed admission and no settlement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FundedAdmittedWithdrawalPage {
    pub rows: Vec<FundedAdmittedWithdrawal>,
    /// Last scanned pending ID. Filtered pages may be empty and still advance.
    pub next_cursor: Option<WithdrawalId>,
}

/// Operator inputs for one unsettled funded withdrawal at a single committed state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FundedWithdrawalContext {
    pub debit: FundedPendingWithdrawal,
    pub authorization_digest: Option<WithdrawalAuthorizationDigest>,
    pub registry: Option<OperatorRegistry>,
    pub pause_state: BridgePauseState,
}

/// Withdrawal context and retained envelope nonces from the same committed state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FundedWithdrawalSigningContext {
    pub context: FundedWithdrawalContext,
    pub signer: Address,
    pub recent_nonces: Vec<u64>,
}

/// Bridge pause state at the commit witnessed by the withdrawal context.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum BridgePauseState {
    Active {
        /// Votes signed at or before this time do not count.
        unpaused_at_ms: Option<UnpausedAtMs>,
    },
    Paused,
    #[serde(other)]
    Unknown,
}

/// Proof block timestamp of an unpause, in Unix milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct UnpausedAtMs(pub u64);

/// Governed Clock signing inputs before a debit. Read with a committed-state witness.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FundedWithdrawalClockContext {
    pub proof_chain_id: ProofChainId,
    pub proof_genesis: GenesisFingerprint,
    pub solana_genesis: SolanaGenesisHash,
    pub program_id: SolanaAddress,
    pub registry: OperatorRegistry,
    pub paused: bool,
}

/// A Squads payout a Dead threshold cleared from a withdrawal's slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClearedPayout {
    /// The Squads payout configuration address of the cleared payout.
    pub vault: SolanaAddress,
    pub squads_transaction_index: u32,
}

/// A pending deposit: its transfer identity and every member's vote.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingDeposit {
    pub solana_tx_sig: TxSignature,
    pub locator: Option<DepositLocator>,
    pub votes: Vec<DepositVote>,
}

/// One page of pending withdrawals; `next_cursor` is the last scanned id, absent once exhausted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingWithdrawalPage {
    pub rows: Vec<PendingWithdrawal>,
    pub next_cursor: Option<WithdrawalId>,
}

/// What a member attests about a withdrawal's recorded payout.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PayoutVerdict {
    Paid,
    Dead,
    #[serde(other)]
    Unknown,
}

/// Where a pending-deposits page resumes: the last scanned transfer
/// identity. The route takes it back as the hex of `solana_tx_sig`
/// followed by `top_index` and `inner_index` as two big-endian bytes each,
/// `inner_index` `0xFFFF` when absent (the deposit vote message's identity
/// bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositCursor {
    pub solana_tx_sig: TxSignature,
    pub locator: DepositLocator,
}

/// One page of pending deposits; `next_cursor` is the last scanned
/// transfer identity, absent once exhausted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingDepositPage {
    pub rows: Vec<PendingDeposit>,
    pub next_cursor: Option<DepositCursor>,
}

/// A deposit the roster threshold agreed on whose credit is held.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgreedDeposit {
    pub owner: Address,
    pub amount_micro_usdc: MicroUsdc,
    pub solana_tx_sig: TxSignature,
    pub locator: Option<DepositLocator>,
    pub registry_epoch: RegistryEpoch,
    pub agreed_height: u64,
    pub agreed_at_ms: u64,
    /// The account a V2 quorum agreed on; absent on a V1 agreement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deposit_token_account: Option<DepositTokenAccount>,
}

/// A queued agreed deposit and its place in the credit queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueuedDeposit {
    pub sequence: u64,
    pub deposit: AgreedDeposit,
}

/// Why an agreed deposit is parked: an amount no receipt window can admit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParkCause {
    OverPerReceiptMax,
    OverWindowCap,
    BalanceOverflow,
    #[serde(other)]
    Unknown,
}

/// An agreed deposit no receipt window can admit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParkedDeposit {
    pub deposit: AgreedDeposit,
    pub cause: ParkCause,
    pub parked_height: u64,
}

/// One page of the agreed-deposit credit queue, oldest first; `next_cursor`
/// is the last scanned sequence, absent once exhausted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueuedDepositPage {
    pub rows: Vec<QueuedDeposit>,
    pub next_cursor: Option<u64>,
}

/// One page of parked deposits by transfer identity; `next_cursor` is the
/// last scanned raw store key, absent once exhausted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParkedDepositPage {
    pub rows: Vec<ParkedDeposit>,
    pub next_cursor: Option<Vec<u8>>,
}

/// The bridge's state: paused, active with the pending withdrawal count at or
/// above the alert level (an alert, never a refusal), or active.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BridgeStatus {
    Active,
    Paused,
    WithdrawalBacklog,
}

/// The governed Squads payout configuration address, from which the Squads
/// payout vault is derived, and its rent collector: what every member checks
/// the on-chain Squads configuration against before proposing or approving.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgePayoutConfig {
    pub payout_multisig: SolanaAddress,
    pub ops_wallet: SolanaAddress,
}

/// The governed caps on vote-credited deposits, as the last executed
/// `SetDepositReceiptLimit` stored them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositReceiptLimit {
    /// Largest amount one vote-credited deposit may credit; `None` when off.
    pub per_receipt_max_micro_usdc: Option<MicroUsdc>,
    /// Most all vote-credited deposits together may add inside one rolling
    /// window; `None` when off.
    pub window_cap_micro_usdc: Option<MicroUsdc>,
    /// The rolling window's length, fixed by the first set.
    pub window_secs: u32,
}

/// The withdrawal policy a `WithdrawRequest` meets: the net amount the
/// request gate refuses below, and the fee charged on top of the net amount.
/// The engine and the bridge program each enforce a minimum on that net
/// amount. While the engine's is the lower one, a request between the two
/// passes the engine and is debited, and the bridge program refuses to queue
/// it, so a consumer flags `min_withdrawal_micro_usdc` below the bridge
/// program's `min_withdrawal_micro_usdc`; a higher engine minimum is safe.
/// The view is an input to that cross-repository consistency check, not an
/// authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WithdrawalPolicy {
    /// The effective minimum: the stored minimum, floored at the fee. A
    /// request naming less is refused with `WithdrawalBelowMinimum`, before
    /// any debit.
    pub min_withdrawal_micro_usdc: MicroUsdc,
    /// The flat fee debited on top of the net amount.
    pub fee_micro_usdc: MicroUsdc,
    /// No policy is stored and both values are the engine's default.
    pub is_default: bool,
}

/// One bridge operator in the operator receipt registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorMember {
    /// The operator's ed25519 key: it signs the operator's votes and payout
    /// records.
    pub key: OperatorKey,
}

/// The operator receipt registry at one epoch: the roster every payout gate
/// and vote verifies against.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorRegistry {
    pub deployment_id: Hash32,
    pub epoch: RegistryEpoch,
    pub threshold: SignatureThreshold,
    pub members: Vec<OperatorMember>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubAccount {
    pub master: Address,
    pub sub_account_id: u32,
    pub address: Address,
    pub name: SubAccountName,
    pub created_height: u64,
}

/// One validator of the set the engine last handed to consensus: the address
/// its key is registered under, the key, and its voting power.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Validator {
    pub address: Address,
    pub scheme: u8,
    #[serde(with = "serde_bytes")]
    pub key: Vec<u8>,
    pub power: u64,
}

/// The public key registered under a version 3 address. `scheme` is the
/// address's first byte (`exchange-wire/BYTES.md`, "Address type bytes").
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountKey {
    pub address: Address,
    pub scheme: u8,
    #[serde(with = "serde_bytes")]
    pub key: Vec<u8>,
}

// ---------------------------------------------------------------------------
// Accounts
// ---------------------------------------------------------------------------

/// One position valued at its own current mark. Per-position margin figures do not
/// sum to the account's; those are the binding-scenario values on [`Account`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PositionSummary {
    pub market: MarketId,
    pub side: Side,
    pub entry_price: u64,
    pub size: u64,
    /// The position's epoch generation; `None` on a legacy position whose
    /// epoch sidecar row has not been backfilled.
    pub position_epoch: Option<PositionEpoch>,
    /// `None` for prediction binaries, which have no current mark.
    pub upnl_now: Option<i64>,
    pub mm_now: u64,
    pub im_now: u64,
    pub pnl_if_fires: i64,
    pub pnl_if_dies: i64,
    pub funding_since: i64,
    pub adl_score: i64,
    /// Exact micro-USDC reference for current PnL and per-position margin.
    /// A conditional's firing-scenario price may instead be strike-bounded.
    /// For prediction binaries this is the firing payout, not a trading mark.
    /// Absent on older responses.
    #[serde(default)]
    pub valuation_price: Option<u64>,
    /// Whether this conditional book's thin-book restriction is active: takers
    /// may only reduce and triggers are held. A market status of `ReduceOnly`
    /// or `Halted` restricts trading separately and is not reflected here.
    /// Absent for other market kinds and on older responses.
    #[serde(default)]
    pub book_restricted: Option<bool>,
    /// Why the market's live price is unusable, when the position is valued
    /// at its last accepted price instead.
    #[serde(default)]
    pub stale: Option<SettlementReferenceUnavailable>,
}

/// A position no price can value: listed, and left out of every total.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnpricedPosition {
    pub market: MarketId,
    pub side: Side,
    pub entry_price: u64,
    pub size: u64,
    pub reason: SettlementReferenceUnavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingOutcome {
    pub event_id: EventId,
    pub branch: Branch,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    pub balance: u64,
    pub equity: i64,
    pub total_mm: u64,
    /// Leaves out resting orders on a market no price can value.
    pub total_im: u64,
    /// Binding-scenario equity over maintenance margin; `None` when no scenario
    /// carries risk, or when `unpriced` holds a position the ratio would leave out.
    pub margin_ratio_bps: Option<u64>,
    pub binding_scenario: Vec<BindingOutcome>,
    pub fees_accrued: i64,
    pub volume_30d_micro_usdc: u64,
    pub cashout_equity: i64,
    pub positions: Vec<PositionSummary>,
    #[serde(default)]
    pub unpriced: Vec<UnpricedPosition>,
    /// False while `unpriced` holds a position: `equity`, `cashout_equity`,
    /// `total_mm` and `margin_ratio_bps` then leave it out, so they do not
    /// describe the whole account. True when absent, as from a node that
    /// refused such an account.
    #[serde(default = "totals_complete_when_absent")]
    pub totals_complete: bool,
    /// Resting orders owned by this account, read from the same committed
    /// state as `balance` and `positions`.
    pub orders: Vec<Order>,
}

fn totals_complete_when_absent() -> bool {
    true
}

/// A position as the ledger holds it, with the funding it owes or is owed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerPosition {
    pub market: MarketId,
    pub side: Side,
    pub size: u64,
    /// Average entry price, rounded down.
    pub entry_price: u64,
    /// Total entry cost in µUSDC, rounded up.
    pub entry_cost: u64,
    /// Funding accrued since the position last settled, to the owner; negative is owed.
    pub pending_funding: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountState {
    pub owner: Address,
    pub finalized_height: u64,
    pub balance: u64,
    pub positions: Vec<LedgerPosition>,
}

/// Current stored trading-agent grants. Grants have no stored expiry or per-action scope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizedAgents {
    pub owner: Address,
    pub finalized_height: u64,
    /// Strictly increasing address order, with at most `AUTHORIZED_AGENTS_LIMIT` entries.
    pub agents: Vec<Address>,
    /// False when further grants exist beyond the bounded result.
    pub complete: bool,
}

pub const AUTHORIZED_AGENTS_LIMIT: usize = 100;

/// An account's own initial-margin settings, one per market it has set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserMarketLeverage {
    pub owner: Address,
    pub finalized_height: u64,
    /// Ascending market id; a market without a setting is absent and charges its own IM.
    pub markets: Vec<MarketLeverage>,
}

/// One market's initial-margin ratios for an account, in bps of notional.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarketLeverage {
    pub market: MarketId,
    pub user_im_bps: u32,
    pub market_im_bps: u32,
    /// What initial-margin checks charge here: the stricter of the two,
    /// capped at 10,000; a prediction binary always reports the market's.
    pub effective_im_bps: u32,
}

/// An account's fee override; `None` on a side means the market's fee applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeeOverride {
    pub taker_fee_bps: Option<u32>,
    pub maker_fee_bps: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollingVolume {
    pub last_update_ms: u64,
    pub volume_micro_usdc: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountLedger {
    pub owner: Address,
    pub balance: Option<u64>,
    pub fees_accrued: Option<i64>,
    pub fee_override: Option<FeeOverride>,
    pub rolling_volume: Option<RollingVolume>,
    pub positions: Vec<LedgerPosition>,
    /// Highest fee-override `seq` accepted for the account; a quorum
    /// `SetAccountFeeOverride` must name a higher one. `None` when the account
    /// has never had one accepted, and on older responses.
    #[serde(default)]
    pub fee_override_seq: Option<FeeOverrideSeq>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarketLedger {
    pub market: MarketId,
    pub pool_id: u8,
    pub sz_decimals: u8,
    pub maker_fee_bps: u32,
    pub taker_fee_bps: u32,
    pub fee_tiers: Vec<FeeTier>,
    pub funding_interval_ms: Option<u64>,
    pub max_funding_rate_bps: u32,
    pub cumulative_funding: Option<i64>,
    pub funding_rate_bps: Option<i64>,
    pub last_funding_time_ms: Option<u64>,
    pub mark_price_ewma: Option<u64>,
    /// Exact rate of the last funding interval.
    #[serde(default)]
    pub funding_rate: Option<FundingRate>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InsurancePool {
    pub pool_id: u8,
    pub balance: Option<i64>,
}

/// Maximum preview length, not an account exposure or execution limit.
pub const INSURANCE_FUND_POSITIONS_LIMIT: usize = 100;

/// Current cash ledger, not marked portfolio equity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InsuranceFundLedger {
    pub pool_id: crate::types::InsurancePoolId,
    pub owner: Address,
    pub registered: bool,
    pub stored_ledger: bool,
    pub cash: u64,
    pub debt: u64,
    /// Stored cash minus debt. Funding accrued on the fund's own positions
    /// but not yet settled is not included, and a withdrawal collects it
    /// first, so this is not the amount a `WithdrawInsuranceFund` can take.
    pub net_cash: i64,
}

/// Registered pools and canonical fund accounts with stored ledger state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InsuranceFundDirectory {
    pub finalized_height: u64,
    pub finalized_time_ms: u64,
    pub funds: Vec<InsuranceFundLedger>,
}

/// Exact unsigned microUSDC amount serialized as decimal text to preserve 128 bits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct NotionalMicroUsdc(pub String);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettlementReferenceUnavailable {
    Stale,
    GuardUnset,
    NoVerdict,
    NoMark,
    ThinBook,
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum InsurancePositionNotional {
    /// The engine settlement reference, including conditional clamping/anchor fallback.
    Priced {
        reference_price: u64,
        /// Floor(reference_price * raw size / 10^sz_decimals), not equity or exit proceeds.
        notional_micro_usdc: NotionalMicroUsdc,
    },
    Unpriced {
        reason: SettlementReferenceUnavailable,
    },
    /// Binary payoff bounds are not a current trading mark.
    UnsupportedBinary,
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InsuranceFundPosition {
    pub market: MarketId,
    pub side: Side,
    pub size: u64,
    pub sz_decimals: u8,
    pub notional: InsurancePositionNotional,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InsuranceFundState {
    pub finalized_height: u64,
    pub finalized_time_ms: u64,
    pub fund: InsuranceFundLedger,
    /// Ascending market id, at most `INSURANCE_FUND_POSITIONS_LIMIT` entries.
    /// A bounded preview, not total exposure or evidence authorizing execution.
    pub positions: Vec<InsuranceFundPosition>,
    /// False means positions were omitted; this interface has no pagination.
    /// Cash and debt in `fund` remain the complete ledger, not preview sums.
    pub positions_complete: bool,
}

/// The ledger layout a [`FinancialState`] projects. Numbered with the v1
/// positional ledger formats it is read from, so a reader can refuse a
/// snapshot whose layout it does not know.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FinancialFormat(pub u8);

/// Selected raw ledgers at one finalized height.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinancialState {
    pub format: FinancialFormat,
    pub finalized_height: u64,
    pub finalized_time_ms: u64,
    pub accounts: Vec<AccountLedger>,
    pub markets: Vec<MarketLedger>,
    pub fee_pool_balance: Option<i64>,
    pub insurance_pools: Vec<InsurancePool>,
}

// ---------------------------------------------------------------------------
// Triggers
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerLimbState {
    Armed,
    Filled,
    Partial,
    NoFill,
    Rejected,
    Cancelled,
    Invalidated,
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerOutcomeReason {
    PositionClosed,
    PositionSideChanged,
    BelowMaintenance,
    IndeterminateAccount,
    MarkUnavailable,
    MarkStale,
    NoEligibleLiquidity,
    ExecutionRejected,
    OracleSessionClosed,
    OracleExpiredSource,
    OraclePolicyMissing,
    InsufficientMargin,
    InsufficientBalance,
    ReduceOnlyWouldIncrease,
    PositionLimitExceeded,
    OpenInterestLimitExceeded,
    MarketClosed,
    EngineFault,
    MarketHalted,
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriggerOutcome {
    pub requested_quantity: u64,
    pub filled_quantity: u64,
    pub reason: Option<TriggerOutcomeReason>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriggerLimbInfo {
    pub trigger_price: u64,
    pub max_slippage_bps: TriggerSlippageBps,
    pub client_trigger_id: Option<ClientTriggerId>,
    pub state: TriggerLimbState,
    pub last_outcome: Option<TriggerOutcome>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PositionTriggers {
    pub owner: Address,
    pub market: MarketId,
    pub position_epoch: PositionEpoch,
    pub position_side: Side,
    pub client_group_id: Option<ClientTriggerGroupId>,
    pub stop_loss: Option<TriggerLimbInfo>,
    pub take_profit: Option<TriggerLimbInfo>,
}

// ---------------------------------------------------------------------------
// Oracle permissions
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OraclePermission {
    Satisfied,
    Unavailable,
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OracleReason {
    InvalidPolicy,
    UpdateLimitExceeded,
    ClockRegression,
    ManualHalt,
    SessionUnknown,
    SessionClosed,
    BadQuality,
    ReferenceUnavailable,
    MovementBound,
    MissingSource,
    ExpiredSource,
    OutsideSession,
    RecoveryPending,
    Fresh,
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertifiedPrice {
    pub price: u64,
    pub provider_time_ms: u64,
}

/// Whether the oracle permits trading `market` at the finalized height.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OraclePermissions {
    pub market: MarketId,
    pub finalized_height: u64,
    pub permission: OraclePermission,
    /// The price trading may use at this height.
    pub certified: Option<CertifiedPrice>,
    /// Why trading is not permitted; `None` when permitted or no verdict is committed.
    pub reason: Option<OracleReason>,
}

// ---------------------------------------------------------------------------
// Governance, upgrades, configuration
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ratio {
    pub numerator: u32,
    pub denominator: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiquidationConfig {
    pub target_ratio_bps: u32,
    /// Accounts below this equity-to-maintenance ratio close in full.
    pub full_close_threshold: Ratio,
    pub partial_penalty_bps: u32,
    pub takeover_discount_bps: u32,
    /// The insurance fund's gross notional limits, in basis points of its equity.
    #[serde(default)]
    pub fund_gross_limit_bps: Option<u32>,
    #[serde(default)]
    pub fund_market_limit_bps: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExpiryReason {
    Ttl,
    RegistryChanged,
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ProposalStatus {
    Pending,
    Executed,
    Failed {
        code: u32,
    },
    Rejected {
        by: Address,
    },
    Expired {
        reason: ExpiryReason,
    },
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proposal {
    pub proposal_id: ProposalId,
    /// A pending proposal past its expiry reads as expired.
    pub status: ProposalStatus,
    pub registry_version: RegistryVersion,
    pub threshold: SignatureThreshold,
    pub proposer: Address,
    pub approvals: Vec<Address>,
    pub rejections: Vec<Address>,
    pub created_height: u64,
    pub created_ms: u64,
    pub expiry_ms: u64,
    pub action_tag: u8,
    #[serde(with = "serde_bytes")]
    pub action_canonical_bytes: Vec<u8>,
    pub content_hash: Hash32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposalPage {
    pub items: Vec<Proposal>,
    pub next_cursor: Option<ProposalId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineRelease {
    pub major: u32,
    pub minor: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum UpgradeStatus {
    /// The successor engine executes from block `target_height` on.
    Scheduled {
        target_height: u64,
        /// The sha256 of the successor engine library.
        successor_sha256: Hash32,
    },
    Activated {
        activated_height: u64,
    },
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Upgrade {
    /// `None` for a plan stored before plans named their release.
    pub release: Option<EngineRelease>,
    pub status: UpgradeStatus,
}

/// Activated upgrades in activation order, then the scheduled one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Upgrades {
    pub upgrades: Vec<Upgrade>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerRegistry {
    pub version: RegistryVersion,
    pub threshold: SignatureThreshold,
    pub members: Vec<Address>,
}

/// `registry` is `None` while multisig administration is disabled.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerRegistryInfo {
    pub registry: Option<SignerRegistry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Authorities {
    pub oracle: Vec<Address>,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
