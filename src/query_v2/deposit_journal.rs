use serde::{Deserialize, Serialize};

use super::{Address, DepositCursor, Hash32};
use crate::bridge::{DeploymentId, DepositTokenAccount};
use crate::query::FinalizedHeight;
use crate::types::MicroUsdc;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositCreditOrdinal(pub u32);

/// Credit order inside a committed Proof block.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositCreditPosition {
    pub height: FinalizedHeight,
    pub ordinal: DepositCreditOrdinal,
}

/// Fingerprint of the Proof genesis a journal belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct GenesisFingerprint(#[serde(with = "serde_bytes")] pub [u8; 32]);

/// Identity of one journal generation. An unproven generation is fenced and
/// never resumed; a rebuild starts a new one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct JournalGeneration(#[serde(with = "serde_bytes")] pub [u8; 32]);

/// The journal a read is bound to: the Proof chain and genesis, the bridge
/// deployment whose credits it holds, and the journal generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct JournalScope {
    pub chain_id: Hash32,
    pub genesis_fingerprint: GenesisFingerprint,
    pub deployment_id: DeploymentId,
    pub generation: JournalGeneration,
}

/// An opaque, integrity-protected continuation of one scan. Replay it
/// unchanged to read the next page; its coordinates alone continue nothing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalContinuation(#[serde(with = "serde_bytes")] pub Vec<u8>);

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommittedDepositCredit {
    pub transfer: DepositCursor,
    pub deployment_id: DeploymentId,
    pub owner: Address,
    pub amount_micro_usdc: MicroUsdc,
    pub position: DepositCreditPosition,
    /// The destination token account attested by a V2 quorum.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deposit_token_account: Option<DepositTokenAccount>,
}

/// One page of a scoped scan. `next_cursor` is `None` once the scan through
/// `through_height` is exhausted.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommittedDepositCreditPage {
    pub scope: JournalScope,
    pub through_height: FinalizedHeight,
    pub rows: Vec<CommittedDepositCredit>,
    pub next_cursor: Option<JournalContinuation>,
}
