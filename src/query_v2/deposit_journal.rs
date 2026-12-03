use serde::{Deserialize, Serialize};

use super::{Address, DepositCursor};
use crate::bridge::DeploymentId;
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
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommittedDepositCreditPage {
    pub through_height: FinalizedHeight,
    pub rows: Vec<CommittedDepositCredit>,
    pub next_cursor: Option<DepositCreditPosition>,
}
