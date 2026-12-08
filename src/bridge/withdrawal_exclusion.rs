//! Evidence bytes for the proposed [pre-admission exclusion] of a hot-route
//! withdrawal. A missing account or an expired attempt is not exclusion.
//!
//! The codec matches the supplied request facts. It does not prove canonical
//! PDA derivation, account closure, finality, time after the deadline, or
//! closing authority.
//!
//! [pre-admission exclusion]: https://github.com/Proof-labs/ProofOfBrain/pull/1087

use super::fields::{domains, read_array};
use super::{DeploymentId, Hasher, MicroUsdc, ProofOwner, Slot, SolanaPubkey, WithdrawalId};

/// The immutable facts of a committed hot-route withdrawal.
///
/// The route is implicit in the domain. The deployment ID binds both chains,
/// the bridge program and the mint. No queue attempt is needed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WithdrawalRequestIdentity {
    /// The Solana bridge program.
    pub program_id: SolanaPubkey,
    /// The committed bridge deployment.
    pub deployment_id: DeploymentId,
    /// The Proof withdrawal ID.
    pub withdrawal_id: WithdrawalId,
    /// The account debited on Proof.
    pub proof_owner: ProofOwner,
    /// The committed recipient wallet, not its derived token account.
    pub destination_owner: SolanaPubkey,
    /// The amount the recipient would receive.
    pub amount_micro_usdc: MicroUsdc,
    /// The fee fixed at the Proof debit.
    pub fee_micro_usdc: MicroUsdc,
    /// The Proof block height of the committed debit.
    pub debit_height: WithdrawalDebitHeight,
    /// The admission address. The caller must establish that it is canonical.
    pub withdrawal_address: SolanaPubkey,
    /// The request deadline fixed at debit, not an attempt deadline.
    pub request_deadline: WithdrawalRequestDeadline,
}

impl WithdrawalRequestIdentity {
    /// The zero-padded domain for the immutable hot-route request.
    pub const DOMAIN: [u8; 32] = domains::WITHDRAWAL_REQUEST;

    /// SHA-256 of the domain followed by the fields in declaration order.
    /// Integers are little-endian. No attempt, epoch or observation enters
    /// this commitment.
    #[must_use]
    pub fn commitment<H: Hasher>(&self) -> WithdrawalRequestCommitment {
        // TODO(formal): Check that the fixed-width preimage is injective in the request facts.
        WithdrawalRequestCommitment(H::sha256(&[
            &Self::DOMAIN,
            self.program_id.as_bytes(),
            self.deployment_id.as_bytes(),
            &self.withdrawal_id.to_u64().to_le_bytes(),
            self.proof_owner.as_bytes(),
            self.destination_owner.as_bytes(),
            &self.amount_micro_usdc.to_micro().to_le_bytes(),
            &self.fee_micro_usdc.to_micro().to_le_bytes(),
            &self.debit_height.0.to_le_bytes(),
            self.withdrawal_address.as_bytes(),
            &self.request_deadline.0.to_le_bytes(),
        ]))
    }
}

/// The Proof height of a withdrawal debit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WithdrawalDebitHeight(pub u64);

/// An immutable request deadline in Solana Unix seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WithdrawalRequestDeadline(pub i64);

/// SHA-256 commitment to the immutable request, not an attempt authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WithdrawalRequestCommitment([u8; 32]);

impl WithdrawalRequestCommitment {
    /// The raw commitment bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The blockhash of the Solana bank named in an exclusion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExclusionBlockhash(pub [u8; 32]);

/// Why the evidence bytes were refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WithdrawalExclusionEvidenceError {
    /// The input did not match the fixed width.
    WrongLength {
        /// Length of the input, in bytes.
        actual: usize,
    },
    /// The domain tag did not match this encoding.
    WrongDomain {
        /// The received tag, including its padding.
        actual: [u8; 32],
    },
    /// The slot named the genesis bank.
    ZeroFinalizedSlot,
    /// The blockhash field was all zero bytes.
    ZeroBlockhash,
    /// The authority field was all zero bytes.
    ZeroClosingAuthority,
    /// The encoded commitment does not match the committed request.
    RequestCommitmentMismatch {
        /// The commitment in the evidence.
        evidence: WithdrawalRequestCommitment,
        /// The commitment recomputed from the supplied request facts.
        expected: WithdrawalRequestCommitment,
    },
}

/// A claimed finalized exclusion of a never-admitted request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WithdrawalExclusionEvidenceV1 {
    /// Request facts from which the codec derives the commitment.
    pub request: WithdrawalRequestIdentity,
    /// The slot of the bank where the exclusion was observed.
    pub finalized_slot: Slot,
    /// The blockhash of that bank.
    pub finalized_blockhash: ExclusionBlockhash,
    /// The claimed signer of the close.
    pub closing_authority: SolanaPubkey,
}

impl WithdrawalExclusionEvidenceV1 {
    /// The zero-padded evidence domain, distinct from the request and terminal domains.
    pub const DOMAIN: [u8; 32] = domains::WITHDRAWAL_EXCLUSION;
    /// The exact encoded length.
    pub const ENCODED_LEN: usize = 136;

    /// Encode the domain, derived request commitment, finalized slot (LE),
    /// blockhash and closing authority.
    #[must_use]
    #[allow(clippy::indexing_slicing)]
    pub fn encode<H: Hasher>(&self) -> [u8; Self::ENCODED_LEN] {
        use layout as L;
        let mut out = [0; Self::ENCODED_LEN];
        out[..L::COMMITMENT].copy_from_slice(&Self::DOMAIN);
        out[L::COMMITMENT..L::SLOT].copy_from_slice(self.request.commitment::<H>().as_bytes());
        out[L::SLOT..L::BLOCKHASH].copy_from_slice(&self.finalized_slot.to_u64().to_le_bytes());
        out[L::BLOCKHASH..L::AUTHORITY].copy_from_slice(&self.finalized_blockhash.0);
        out[L::AUTHORITY..].copy_from_slice(self.closing_authority.as_bytes());
        out
    }

    /// Check the fixed-width encoding and its commitment against independently
    /// supplied `committed` facts. This compares bytes, not Solana state.
    pub fn decode<H: Hasher>(
        bytes: &[u8],
        committed: &WithdrawalRequestIdentity,
    ) -> Result<Self, WithdrawalExclusionEvidenceError> {
        use layout as L;
        use WithdrawalExclusionEvidenceError as Error;
        let bytes: &[u8; Self::ENCODED_LEN] = bytes.try_into().map_err(|_| Error::WrongLength {
            actual: bytes.len(),
        })?;
        let domain = read_array(bytes, 0);
        if domain != Self::DOMAIN {
            return Err(Error::WrongDomain { actual: domain });
        }
        let finalized_slot = u64::from_le_bytes(read_array(bytes, L::SLOT));
        if finalized_slot == 0 {
            return Err(Error::ZeroFinalizedSlot);
        }
        let finalized_blockhash = read_array(bytes, L::BLOCKHASH);
        if finalized_blockhash == [0; 32] {
            return Err(Error::ZeroBlockhash);
        }
        let closing_authority = read_array(bytes, L::AUTHORITY);
        if closing_authority == [0; 32] {
            return Err(Error::ZeroClosingAuthority);
        }
        let evidence = WithdrawalRequestCommitment(read_array(bytes, L::COMMITMENT));
        let expected = committed.commitment::<H>();
        if evidence != expected {
            return Err(Error::RequestCommitmentMismatch { evidence, expected });
        }
        Ok(Self {
            request: *committed,
            finalized_slot: Slot::new(finalized_slot),
            finalized_blockhash: ExclusionBlockhash(finalized_blockhash),
            closing_authority: SolanaPubkey::new(closing_authority),
        })
    }

    /// SHA-256 of the encoded exclusion evidence.
    #[must_use]
    pub fn digest<H: Hasher>(&self) -> WithdrawalExclusionEvidenceDigest {
        WithdrawalExclusionEvidenceDigest(H::sha256(&[&self.encode::<H>()]))
    }
}

/// SHA-256 of an encoded [`WithdrawalExclusionEvidenceV1`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WithdrawalExclusionEvidenceDigest([u8; 32]);

impl WithdrawalExclusionEvidenceDigest {
    /// The raw digest bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

mod layout {
    pub const COMMITMENT: usize = 32;
    pub const SLOT: usize = COMMITMENT + 32;
    pub const BLOCKHASH: usize = SLOT + 8;
    pub const AUTHORITY: usize = BLOCKHASH + 32;
    pub const END: usize = AUTHORITY + 32;
}

const _: () = assert!(layout::END == WithdrawalExclusionEvidenceV1::ENCODED_LEN);

#[cfg(all(test, feature = "rust-crypto"))]
mod tests;
