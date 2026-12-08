//! Commitment to the terminal state of an admitted withdrawal: Paid or
//! Cancelled after queueing.
//!
//! The codec does not establish finality or authenticate the source program,
//! account contents, or authorization. Neither a Squads transaction index nor
//! a Solana transaction signature is part of the commitment.

use super::fields::{read_array, read_u64};
use super::{DeploymentId, Hasher, RegistryEpoch, Slot, SolanaPubkey, WithdrawalId};

const VOTE_DOMAIN: &[u8] = b"proof.bridge.terminal-quorum.v1";
const VOTE_CHAIN_END: usize = VOTE_DOMAIN.len() + 32;
const VOTE_EPOCH_END: usize = VOTE_CHAIN_END + 8;
const VOTE_TIME_END: usize = VOTE_EPOCH_END + 8;

/// SHA-256 of the canonical withdrawal authorization bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "bridge",
    derive(borsh::BorshSerialize, borsh::BorshDeserialize)
)]
#[cfg_attr(
    feature = "full",
    derive(serde::Serialize, serde::Deserialize),
    serde(transparent)
)]
pub struct WithdrawalAuthorizationDigest(
    #[cfg_attr(feature = "full", serde(with = "crate::wire_bytes"))] [u8; 32],
);

impl WithdrawalAuthorizationDigest {
    /// Wrap raw digest bytes without verifying them, as a decoder does. A
    /// producer computes one with `WithdrawalAuthorizationV1::authorization_digest`.
    #[must_use]
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The raw digest bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// SHA-256 of an encoded [`FinalizedWithdrawalEvidenceV1`]: the identity
/// observers compare, distinct from the authorization and receipt digests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FinalizedWithdrawalEvidenceDigest([u8; 32]);

impl FinalizedWithdrawalEvidenceDigest {
    /// The raw digest bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Why finalized withdrawal evidence could not be constructed or decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FinalizedWithdrawalEvidenceError {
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
    /// The terminal state byte was neither Paid nor Cancelled.
    UnknownTerminalState {
        /// Terminal state byte from the input.
        discriminant: u8,
    },
    /// The slot was zero, the value used before a terminal transition.
    ZeroTerminalSlot,
    /// The authorization digest contained only zero bytes.
    ZeroAuthorizationDigest,
}

/// Terminal state attested by finalized withdrawal evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinalizedWithdrawalKind {
    /// The bridge paid the withdrawal.
    Paid,
    /// The bridge cancelled the queued withdrawal without payment.
    Cancelled,
}

impl FinalizedWithdrawalKind {
    const fn to_wire(self) -> u8 {
        match self {
            Self::Paid => 1,
            Self::Cancelled => 2,
        }
    }

    fn from_wire(discriminant: u8) -> Result<Self, FinalizedWithdrawalEvidenceError> {
        match discriminant {
            1 => Ok(Self::Paid),
            2 => Ok(Self::Cancelled),
            _ => Err(FinalizedWithdrawalEvidenceError::UnknownTerminalState { discriminant }),
        }
    }
}

/// Bridge observes a [`super::TerminalState`]; it passes straight into the evidence.
#[cfg(feature = "bridge")]
impl From<super::TerminalState> for FinalizedWithdrawalKind {
    fn from(state: super::TerminalState) -> Self {
        match state {
            super::TerminalState::Paid => Self::Paid,
            super::TerminalState::Cancelled => Self::Cancelled,
        }
    }
}

/// The identity observers compare for an admitted withdrawal's terminal record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FinalizedWithdrawalEvidenceV1 {
    program_id: SolanaPubkey,
    deployment_id: DeploymentId,
    withdrawal_id: WithdrawalId,
    authorization_digest: WithdrawalAuthorizationDigest,
    terminal_slot: Slot,
    terminal_state: FinalizedWithdrawalKind,
}

impl FinalizedWithdrawalEvidenceV1 {
    /// The zero-padded payload domain.
    pub const DOMAIN: [u8; 32] = super::domains::FINALIZED_WITHDRAWAL;
    /// The exact encoded length.
    pub const ENCODED_LEN: usize = 145;

    /// The preimage an operator signs to attest to this terminal evidence.
    ///
    /// The domain and Proof chain ID precede the Proof registry epoch and
    /// signing time in big-endian order. The evidence encoding is unchanged.
    /// This does not encode a transaction or establish finality.
    #[must_use]
    #[allow(
        clippy::indexing_slicing,
        reason = "fixed offsets in a fixed-width preimage"
    )]
    pub fn vote_message(
        &self,
        chain_id: &[u8; 32],
        registry_epoch: RegistryEpoch,
        signed_at_ms: u64,
    ) -> [u8; VOTE_TIME_END + Self::ENCODED_LEN] {
        let mut message = [0; VOTE_TIME_END + Self::ENCODED_LEN];
        message[..VOTE_DOMAIN.len()].copy_from_slice(VOTE_DOMAIN);
        message[VOTE_DOMAIN.len()..VOTE_CHAIN_END].copy_from_slice(chain_id);
        message[VOTE_CHAIN_END..VOTE_EPOCH_END]
            .copy_from_slice(&registry_epoch.to_u64().to_be_bytes());
        message[VOTE_EPOCH_END..VOTE_TIME_END].copy_from_slice(&signed_at_ms.to_be_bytes());
        message[VOTE_TIME_END..].copy_from_slice(&self.encode());
        message
    }

    /// Construct evidence with a nonzero terminal slot and authorization digest.
    /// This does not verify the record or establish finality.
    pub fn new(
        program_id: SolanaPubkey,
        deployment_id: DeploymentId,
        withdrawal_id: WithdrawalId,
        authorization_digest: WithdrawalAuthorizationDigest,
        terminal_slot: Slot,
        terminal_state: FinalizedWithdrawalKind,
    ) -> Result<Self, FinalizedWithdrawalEvidenceError> {
        if *authorization_digest.as_bytes() == [0; 32] {
            return Err(FinalizedWithdrawalEvidenceError::ZeroAuthorizationDigest);
        }
        if terminal_slot.to_u64() == 0 {
            return Err(FinalizedWithdrawalEvidenceError::ZeroTerminalSlot);
        }
        Ok(Self {
            program_id,
            deployment_id,
            withdrawal_id,
            authorization_digest,
            terminal_slot,
            terminal_state,
        })
    }

    /// The Solana bridge program that owns the record.
    #[must_use]
    pub const fn program_id(&self) -> SolanaPubkey {
        self.program_id
    }

    /// The deployment that admitted the withdrawal.
    #[must_use]
    pub const fn deployment_id(&self) -> DeploymentId {
        self.deployment_id
    }

    /// The Proof withdrawal ID in the record.
    #[must_use]
    pub const fn withdrawal_id(&self) -> WithdrawalId {
        self.withdrawal_id
    }

    /// The digest of the authorization used to admit the withdrawal.
    #[must_use]
    pub const fn authorization_digest(&self) -> WithdrawalAuthorizationDigest {
        self.authorization_digest
    }

    /// The slot recorded at the terminal transition, not the observation slot.
    #[must_use]
    pub const fn terminal_slot(&self) -> Slot {
        self.terminal_slot
    }

    /// The terminal state recorded on Solana.
    #[must_use]
    pub const fn terminal_state(&self) -> FinalizedWithdrawalKind {
        self.terminal_state
    }

    /// Encode domain, program, deployment, withdrawal ID, authorization digest,
    /// terminal slot, and terminal state. Integers are little-endian; the
    /// terminal state byte is 1 for Paid and 2 for Cancelled.
    #[must_use]
    // Const offsets into a fixed array, with the end checked below.
    #[allow(clippy::indexing_slicing)]
    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        use layout as L;
        let mut out = [0; Self::ENCODED_LEN];
        out[L::DOMAIN..L::PROGRAM_ID].copy_from_slice(&Self::DOMAIN);
        out[L::PROGRAM_ID..L::DEPLOYMENT_ID].copy_from_slice(self.program_id.as_bytes());
        out[L::DEPLOYMENT_ID..L::WITHDRAWAL_ID].copy_from_slice(self.deployment_id.as_bytes());
        out[L::WITHDRAWAL_ID..L::AUTHORIZATION_DIGEST]
            .copy_from_slice(&self.withdrawal_id.to_u64().to_le_bytes());
        out[L::AUTHORIZATION_DIGEST..L::TERMINAL_SLOT]
            .copy_from_slice(self.authorization_digest.as_bytes());
        out[L::TERMINAL_SLOT..L::TERMINAL_STATE]
            .copy_from_slice(&self.terminal_slot.to_u64().to_le_bytes());
        out[L::TERMINAL_STATE] = self.terminal_state.to_wire();
        out
    }

    /// Decode canonical evidence without verifying the underlying record.
    // TODO(formal): Prove that decode inverts encode for every constructible value.
    // Width checked before the const-offset reads.
    #[allow(clippy::indexing_slicing)]
    pub fn decode(bytes: &[u8]) -> Result<Self, FinalizedWithdrawalEvidenceError> {
        use layout as L;
        use FinalizedWithdrawalEvidenceError as Error;
        let bytes: &[u8; Self::ENCODED_LEN] = bytes.try_into().map_err(|_| Error::WrongLength {
            actual: bytes.len(),
        })?;
        let domain = read_array(bytes, L::DOMAIN);
        if domain != Self::DOMAIN {
            return Err(Error::WrongDomain { actual: domain });
        }
        Self::new(
            SolanaPubkey::new(read_array(bytes, L::PROGRAM_ID)),
            DeploymentId::new(read_array(bytes, L::DEPLOYMENT_ID)),
            WithdrawalId::new(read_u64(bytes, L::WITHDRAWAL_ID)),
            WithdrawalAuthorizationDigest::new(read_array(bytes, L::AUTHORIZATION_DIGEST)),
            Slot::new(read_u64(bytes, L::TERMINAL_SLOT)),
            FinalizedWithdrawalKind::from_wire(bytes[L::TERMINAL_STATE])?,
        )
    }

    /// SHA-256 of the canonical encoded evidence.
    #[must_use]
    pub fn digest<H: Hasher>(&self) -> FinalizedWithdrawalEvidenceDigest {
        FinalizedWithdrawalEvidenceDigest(H::sha256(&[&self.encode()]))
    }
}

mod layout {
    pub const DOMAIN: usize = 0;
    pub const PROGRAM_ID: usize = DOMAIN + 32;
    pub const DEPLOYMENT_ID: usize = PROGRAM_ID + 32;
    pub const WITHDRAWAL_ID: usize = DEPLOYMENT_ID + 32;
    pub const AUTHORIZATION_DIGEST: usize = WITHDRAWAL_ID + 8;
    pub const TERMINAL_SLOT: usize = AUTHORIZATION_DIGEST + 32;
    pub const TERMINAL_STATE: usize = TERMINAL_SLOT + 8;
    pub const END: usize = TERMINAL_STATE + 1;
}

const _: () = assert!(layout::END == FinalizedWithdrawalEvidenceV1::ENCODED_LEN);

#[cfg(test)]
mod tests;
