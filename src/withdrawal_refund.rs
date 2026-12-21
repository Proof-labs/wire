use serde::{Deserialize, Serialize};
use std::num::NonZeroU64;

use crate::bridge::ids::SolanaBlockhash;
use crate::bridge::{DeploymentId, SolanaPubkey, WithdrawalExclusionEvidenceV1};
use crate::types::{
    MicroUsdc, OwnerAddress, RegistryEpoch, WithdrawalId, WithdrawalSettlementSignature,
};

/// Current Proof operators attest to one finalized Bridge assignment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordExcludedWithdrawalRefund {
    #[serde(with = "serde_bytes")]
    pub exclusion: [u8; WithdrawalExclusionEvidenceV1::ENCODED_LEN],
    pub assignment: ExcludedWithdrawalRefundAssignment,
    pub registry_epoch: RegistryEpoch,
    pub votes: Vec<WithdrawalSettlementSignature>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExcludedWithdrawalRefundAssignment {
    pub program_id: SolanaPubkey,
    pub deployment: DeploymentId,
    pub account: SolanaPubkey,
    pub withdrawal: WithdrawalId,
    pub owner: OwnerAddress,
    pub request_commitment: [u8; 32],
    pub amount: MicroUsdc,
    pub generation: NonZeroU64,
    pub frozen_root: [u8; 32],
    pub frozen_height: NonZeroU64,
    pub freeze_slot: NonZeroU64,
    pub assignment_slot: NonZeroU64,
    pub assignment_bank_hash: SolanaBlockhash,
}

impl RecordExcludedWithdrawalRefund {
    /// Sign the exact custody observation, Proof registry epoch and vote time.
    pub fn vote_message(&self, chain_id: &[u8; 32], signed_at_ms: u64) -> Vec<u8> {
        let mut message = b"Proof/excluded-withdrawal-refund/v1\0".to_vec();
        message.extend_from_slice(chain_id);
        message.extend(self.registry_epoch.to_u64().to_be_bytes());
        message.extend(signed_at_ms.to_be_bytes());
        message.extend(self.observation_bytes());
        message
    }

    /// The custody observation is independent of the Proof voting epoch and time.
    pub fn observation_bytes(&self) -> Vec<u8> {
        let mut message = self.exclusion.to_vec();
        let assignment = &self.assignment;
        message.extend_from_slice(assignment.program_id.as_bytes());
        message.extend_from_slice(assignment.deployment.as_bytes());
        message.extend_from_slice(assignment.account.as_bytes());
        message.extend(assignment.withdrawal.to_u64().to_be_bytes());
        message.extend_from_slice(assignment.owner.as_bytes());
        message.extend(assignment.request_commitment);
        message.extend(assignment.amount.to_micro().to_be_bytes());
        message.extend(assignment.generation.get().to_be_bytes());
        message.extend(assignment.frozen_root);
        message.extend(assignment.frozen_height.get().to_be_bytes());
        message.extend(assignment.freeze_slot.get().to_be_bytes());
        message.extend(assignment.assignment_slot.get().to_be_bytes());
        message.extend_from_slice(assignment.assignment_bank_hash.as_bytes());
        message
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::OperatorSignature;
    use sha2::{Digest, Sha256};

    /// Every field holds a different value, so a swapped field shows.
    fn sample() -> RecordExcludedWithdrawalRefund {
        let positive = NonZeroU64::MIN;
        RecordExcludedWithdrawalRefund {
            exclusion: [4; WithdrawalExclusionEvidenceV1::ENCODED_LEN],
            assignment: ExcludedWithdrawalRefundAssignment {
                program_id: SolanaPubkey::new([5; 32]),
                deployment: DeploymentId::new([6; 32]),
                account: SolanaPubkey::new([7; 32]),
                withdrawal: WithdrawalId::new(8),
                owner: OwnerAddress::new([9; 20]),
                request_commitment: [10; 32],
                amount: MicroUsdc::new(11),
                generation: positive.saturating_add(12),
                frozen_root: [14; 32],
                frozen_height: positive.saturating_add(14),
                freeze_slot: positive.saturating_add(15),
                assignment_slot: positive.saturating_add(16),
                assignment_bank_hash: SolanaBlockhash::new([18; 32]),
            },
            registry_epoch: RegistryEpoch::new(2),
            votes: Vec::new(),
        }
    }

    #[test]
    fn refund_vote_preimage_is_stable() {
        let refund = sample();
        assert_eq!(
            hex::encode(Sha256::digest(refund.vote_message(&[1; 32], 3))),
            "d4b39a65db0690c37e288703a75f55f1cd19a265899eb75a3067985d5acf64a3"
        );
    }

    /// Frozen payload bytes. Regenerate by printing the encoded payload on a
    /// mismatch.
    #[test]
    fn excluded_refund_payload_bytes_are_frozen() -> Result<(), rmp_serde::encode::Error> {
        let mut refund = sample();
        refund.votes.push(WithdrawalSettlementSignature {
            signed_at_ms: 19,
            signature: OperatorSignature::new([20; 64]),
        });
        let payload = rmp_serde::to_vec(&refund)?;
        assert_eq!(
            hex::encode(&payload),
            include_str!("../vectors/record_excluded_withdrawal_refund.hex").trim()
        );
        Ok(())
    }
}
