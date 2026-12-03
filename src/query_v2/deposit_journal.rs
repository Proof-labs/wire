use serde::{Deserialize, Serialize};

use super::{Address, DepositCursor};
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

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommittedDepositCreditPage {
    pub through_height: FinalizedHeight,
    pub rows: Vec<CommittedDepositCredit>,
    pub next_cursor: Option<DepositCreditPosition>,
}
