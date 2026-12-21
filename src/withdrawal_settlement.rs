use serde::{Deserialize, Serialize};

use crate::bridge::FinalizedWithdrawalEvidenceV1;
use crate::types::{
    OperatorKey, OperatorSignature, RegistryEpoch, SignatureThreshold, WithdrawalId,
};

/// One current Proof-registry vote over a finalized withdrawal outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordWithdrawalSettlement {
    #[serde(with = "serde_bytes")]
    pub evidence: [u8; FinalizedWithdrawalEvidenceV1::ENCODED_LEN],
    pub registry_epoch: RegistryEpoch,
    pub vote: WithdrawalSettlementSignature,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithdrawalSettlementSignature {
    pub signed_at_ms: u64,
    pub signature: OperatorSignature,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WithdrawalSettlementRefusal {
    MalformedEvidence,
    MissingAdmission(WithdrawalId),
    ReceiptChanged(WithdrawalId),
    ProgramMismatch(WithdrawalId),
    AuthorizationMismatch(WithdrawalId),
    AlreadySettled(WithdrawalId),
    RecordIdMismatch {
        key: WithdrawalId,
        record: WithdrawalId,
    },
    NotPending(WithdrawalId),
    MissingPendingMarker(WithdrawalId),
    DuplicateOperator(OperatorKey),
    ConflictingEvidence(OperatorKey),
    RefundRequiresReconciliation(WithdrawalId),
    /// A refund bundle lists more signatures than the roster has members.
    TooManySignatures {
        submitted: usize,
        roster: usize,
    },
    /// A refund bundle carries fewer distinct operators than the threshold.
    InsufficientQuorum {
        distinct: u16,
        threshold: SignatureThreshold,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{
        action_block_phase, decode_tx, peek_action_type, sign_and_encode_with_chain, Action,
        ActionType, BlockPhase,
    };
    use sha2::{Digest, Sha256};

    #[test]
    fn settlement_action_tag_and_payload_are_stable() -> Result<(), crate::types::ExecError> {
        let command = RecordWithdrawalSettlement {
            evidence: [42; FinalizedWithdrawalEvidenceV1::ENCODED_LEN],
            registry_epoch: RegistryEpoch::new(7),
            vote: WithdrawalSettlementSignature {
                signed_at_ms: 8,
                signature: OperatorSignature::new([3; 64]),
            },
        };
        let bytes = sign_and_encode_with_chain(
            &[1; 32],
            &Action::RecordWithdrawalSettlement(command.clone()),
            8,
            &ed25519_dalek::SigningKey::from_bytes(&[9; 32]),
        )?;
        assert_eq!(peek_action_type(&bytes), Some(0x3A));
        let decoded = decode_tx(&bytes)?;
        assert_eq!(
            hex::encode(Sha256::digest(decoded.auth.payload)),
            "65aeadf172e79eedb9243747515b83b2fc3b8bfc5750e99e36ded66203e4ebc1"
        );
        assert!(matches!(
            decoded.action,
            Action::RecordWithdrawalSettlement(decoded) if decoded == command
        ));
        assert_eq!(
            action_block_phase(ActionType::RecordWithdrawalSettlement),
            BlockPhase::PriceCreditPrefix
        );
        Ok(())
    }
}
