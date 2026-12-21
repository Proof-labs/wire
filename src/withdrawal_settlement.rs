use serde::{Deserialize, Serialize};

use crate::bridge::FinalizedWithdrawalEvidenceV1;
use crate::types::{
    OperatorKey, OperatorSignature, RegistryEpoch, SignatureThreshold, WithdrawalId,
};

/// Current Proof-registry signatures over one finalized withdrawal outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordWithdrawalSettlement {
    #[serde(with = "serde_bytes")]
    pub evidence: [u8; FinalizedWithdrawalEvidenceV1::ENCODED_LEN],
    pub registry_epoch: RegistryEpoch,
    pub signatures: Vec<WithdrawalSettlementSignature>,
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
    TooManySignatures {
        submitted: usize,
        roster: usize,
    },
    InsufficientQuorum {
        distinct: u16,
        threshold: SignatureThreshold,
    },
    DuplicateOperator(OperatorKey),
    RefundRequiresReconciliation(WithdrawalId),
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
            signatures: vec![WithdrawalSettlementSignature {
                signed_at_ms: 8,
                signature: OperatorSignature::new([3; 64]),
            }],
        };
        let payload = rmp_serde::to_vec(&command).expect("settlement payload encodes");
        assert_eq!(
            hex::encode(Sha256::digest(payload)),
            "89255aa8665ee53ea354236d10f9ed245ddf310d77c6509cf1c0764868b90279"
        );
        let bytes = sign_and_encode_with_chain(
            &[1; 32],
            &Action::RecordWithdrawalSettlement(command.clone()),
            8,
            &ed25519_dalek::SigningKey::from_bytes(&[9; 32]),
        )?;
        assert_eq!(peek_action_type(&bytes), Some(0x3A));
        assert!(matches!(
            decode_tx(&bytes)?.action,
            Action::RecordWithdrawalSettlement(decoded) if decoded == command
        ));
        assert_eq!(
            action_block_phase(ActionType::RecordWithdrawalSettlement),
            BlockPhase::PriceCreditPrefix
        );
        Ok(())
    }
}
