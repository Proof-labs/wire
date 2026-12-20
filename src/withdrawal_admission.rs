use core::num::NonZeroU64;

use serde::{Deserialize, Serialize};

use crate::bridge::ids::{ProofChainId, SolanaBlockhash};
use crate::bridge::{
    Hasher, RustCrypto, UnixSeconds, WithdrawalAuthorizationDigest, WithdrawalAuthorizationV2,
    WithdrawalId,
};
use crate::types::{
    OperatorKey, OperatorSignature, RegistryEpoch, SignatureThreshold, SolanaPubkey,
};

/// A certificate over an independently verified finalized Solana admission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordWithdrawalAdmission {
    pub program_id: SolanaPubkey,
    #[serde(with = "serde_bytes")]
    pub authorization: [u8; WithdrawalAuthorizationV2::ENCODED_LEN],
    pub authorization_digest: WithdrawalAuthorizationDigest,
    pub admission_slot: AdmissionSlot,
    pub admission_blockhash: SolanaBlockhash,
    pub admitted_unix_seconds: UnixSeconds,
    pub registry_epoch: RegistryEpoch,
    pub signatures: Vec<WithdrawalAdmissionSignature>,
}

/// A nonzero Solana slot in which an admission finalized.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AdmissionSlot(NonZeroU64);

impl AdmissionSlot {
    pub const fn new(slot: NonZeroU64) -> Self {
        Self(slot)
    }

    pub const fn to_u64(self) -> u64 {
        self.0.get()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithdrawalAdmissionSignature {
    pub signer: OperatorKey,
    pub signed_at_ms: u64,
    pub signature: OperatorSignature,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WithdrawalAdmissionRefusal {
    MalformedAuthorization,
    MissingAdmissionBank,
    DigestMismatch(WithdrawalId),
    LateAdmission(WithdrawalId),
    NotFunded(WithdrawalId),
    DifferentAttempt(WithdrawalId),
    NotPending(WithdrawalId),
    DebitNotFinalized(WithdrawalId),
    DebitMismatch(WithdrawalId),
    TooManySignatures {
        submitted: usize,
        roster: usize,
    },
    InsufficientQuorum {
        distinct: u16,
        threshold: SignatureThreshold,
    },
    DuplicateOperator(OperatorKey),
}

impl RecordWithdrawalAdmission {
    /// Ed25519 signs this digest. The authorization digest covers the full
    /// canonical authorization, including the Solana deployment identity.
    #[must_use]
    pub fn signing_digest(&self, proof_chain_id: ProofChainId, signed_at_ms: u64) -> [u8; 32] {
        RustCrypto::sha256(&[
            b"proof.withdrawal.admission.v1",
            proof_chain_id.as_bytes(),
            self.program_id.as_bytes(),
            self.authorization_digest.as_bytes(),
            &self.admission_slot.to_u64().to_le_bytes(),
            self.admission_blockhash.as_bytes(),
            &self.admitted_unix_seconds.to_i64().to_le_bytes(),
            &self.registry_epoch.to_u64().to_le_bytes(),
            &signed_at_ms.to_le_bytes(),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{
        action_block_phase, decode_tx, peek_action_type, sign_and_encode_with_chain, Action,
        ActionType, BlockPhase,
    };

    #[test]
    fn admission_domain_and_action_tag_are_stable() -> Result<(), crate::types::ExecError> {
        let command = RecordWithdrawalAdmission {
            program_id: SolanaPubkey::new([2; 32]),
            authorization: [0; WithdrawalAuthorizationV2::ENCODED_LEN],
            authorization_digest: WithdrawalAuthorizationDigest::new([3; 32]),
            admission_slot: AdmissionSlot::new(NonZeroU64::MIN),
            admission_blockhash: SolanaBlockhash::new([5; 32]),
            admitted_unix_seconds: UnixSeconds::new(-6),
            registry_epoch: RegistryEpoch::new(7),
            signatures: Vec::new(),
        };
        assert_eq!(
            hex::encode(command.signing_digest(ProofChainId::new([1; 32]), 8)),
            "c6c90b8d788ae0bb7b4d9abffb88f0e72f3b74ee1499f7a6bdd591214f310f7a"
        );
        let bytes = sign_and_encode_with_chain(
            &[1; 32],
            &Action::RecordWithdrawalAdmission(command.clone()),
            8,
            &ed25519_dalek::SigningKey::from_bytes(&[9; 32]),
        )?;
        assert_eq!(peek_action_type(&bytes), Some(0x3C));
        let decoded = decode_tx(&bytes)?;
        assert!(
            matches!(decoded.action, Action::RecordWithdrawalAdmission(result) if result == command)
        );
        assert_eq!(
            action_block_phase(ActionType::RecordWithdrawalAdmission),
            BlockPhase::PriceCreditPrefix
        );
        Ok(())
    }

    /// Frozen payload bytes. Every field holds a different value, so a swapped
    /// field shows. Regenerate by printing the encoded payload on a mismatch.
    #[test]
    fn admission_payload_bytes_are_frozen() -> Result<(), rmp_serde::encode::Error> {
        let command = RecordWithdrawalAdmission {
            program_id: SolanaPubkey::new([2; 32]),
            authorization: [4; WithdrawalAuthorizationV2::ENCODED_LEN],
            authorization_digest: WithdrawalAuthorizationDigest::new([3; 32]),
            admission_slot: AdmissionSlot::new(NonZeroU64::MIN.saturating_add(15)),
            admission_blockhash: SolanaBlockhash::new([5; 32]),
            admitted_unix_seconds: UnixSeconds::new(1_800_000_020),
            registry_epoch: RegistryEpoch::new(7),
            signatures: vec![WithdrawalAdmissionSignature {
                signer: OperatorKey::new([8; 32]),
                signed_at_ms: 1_800_000_000_000,
                signature: OperatorSignature::new([9; 64]),
            }],
        };
        let payload = rmp_serde::to_vec(&command)?;
        assert_eq!(
            hex::encode(payload),
            include_str!("../vectors/record_withdrawal_admission.hex").trim()
        );
        Ok(())
    }
}
