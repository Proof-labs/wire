//! Evidence bytes for [pre-admission exclusion] of a Hot withdrawal.
//!
//! The codec checks request binding and the transition's recorded time.
//! Callers independently verify the finalized exclusion at the canonical PDA
//! of the original deployment. The observer's bank is not part of the evidence.
//!
//! The request commitment is SHA-256 of this preimage:
//!
//! | Offset | Width | Field |
//! | ---: | ---: | --- |
//! | 0 | 32 | ASCII `bridge.hot-withdrawal-request.v1` |
//! | 32 | 32 | Bridge program ID |
//! | 64 | 32 | Original deployment ID |
//! | 96 | 8 | Withdrawal ID (`u64`) |
//! | 104 | 20 | Proof owner |
//! | 124 | 32 | Solana destination owner |
//! | 156 | 8 | Net amount (`u64`, micro-USDC) |
//! | 164 | 8 | Frozen fee (`u64`, micro-USDC) |
//! | 172 | 8 | Debit height (`u64`, nonzero) |
//! | 180 | 8 | Request deadline (`i64`, Unix seconds) |
//!
//! Exclusion evidence encodes these fields:
//!
//! | Offset | Width | Field |
//! | ---: | ---: | --- |
//! | 0 | 32 | ASCII `bridge.withdrawal-exclusion.v1`, zero-padded |
//! | 32 | 32 | Request commitment |
//! | 64 | 8 | Exclusion slot (`u64`) |
//! | 72 | 8 | Exclusion time (`i64`, Unix seconds) |
//! | 80 | 32 | Closing authority |
//! | 112 | 8 | Hot authority epoch (`u64`; zero is the initial epoch) |
//!
//! All integers are little-endian. The evidence digest is SHA-256 of all
//! 120 bytes. The request commitment binds the deadline and identity, so the
//! evidence does not repeat them. Unlike Paid and Cancelled evidence, it
//! cannot name an admitted authorization digest. A refund submission pairs
//! these bytes with a current Proof quorum's finalized assignment observation.
//!
//! [pre-admission exclusion]: https://github.com/Proof-labs/ProofOfBrain/blob/HEAD/delivery/epics/bridge-hot-sweep-and-withdrawals.md#pre-admission-deadline

use super::fields::{domains, read_array, read_i64, read_u64};
use super::{
    DebitHeight, DeploymentId, Hasher, HotAuthorityEpoch, MicroUsdc, ProofOwner, Slot,
    SolanaPubkey, UnixSeconds, WithdrawalId,
};

/// The immutable facts of a committed Hot withdrawal.
///
/// The domain identifies the Hot route. The original deployment ID binds both
/// chains, the bridge program and the mint. No queue attempt is needed.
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
    pub debit_height: DebitHeight,
    /// The request deadline fixed at debit, not an attempt deadline.
    pub request_deadline: UnixSeconds,
}

impl WithdrawalRequestIdentity {
    /// The domain for the immutable Hot request.
    pub const DOMAIN: [u8; 32] = domains::HOT_WITHDRAWAL_REQUEST;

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
            &self.debit_height.to_u64().to_le_bytes(),
            &self.request_deadline.to_i64().to_le_bytes(),
        ]))
    }
}

/// SHA-256 commitment to the immutable request, not an attempt authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "full",
    derive(serde::Serialize, serde::Deserialize),
    serde(transparent)
)]
pub struct WithdrawalRequestCommitment(
    #[cfg_attr(feature = "full", serde(with = "crate::wire_bytes"))] [u8; 32],
);

impl WithdrawalRequestCommitment {
    /// Wrap the commitment bytes read from a marker.
    #[must_use]
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The raw commitment bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Fields retained by the bridge's never-admitted exclusion marker.
///
/// This type carries record values, not proof of the account, its owner or
/// finality.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WithdrawalExclusionMarker {
    /// Deployment in the marker header.
    pub deployment_id: DeploymentId,
    /// Withdrawal ID in the marker header.
    pub withdrawal_id: WithdrawalId,
    /// Request commitment retained by the marker.
    pub request_commitment: WithdrawalRequestCommitment,
    /// Request deadline retained by the marker.
    pub request_deadline: UnixSeconds,
    /// Slot of the exclusion transition.
    pub excluded_at_slot: Slot,
    /// Solana Unix time of the exclusion transition.
    pub excluded_at_unix: UnixSeconds,
    /// Hot authority that signed the exclusion instruction.
    pub closing_authority: SolanaPubkey,
    /// Solana Hot epoch at exclusion, not the Proof voting epoch.
    pub hot_epoch: HotAuthorityEpoch,
}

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
    /// The marker is for a different deployment than the original request.
    DeploymentMismatch {
        /// Deployment in the marker.
        marker: DeploymentId,
        /// Deployment in the committed request.
        expected: DeploymentId,
    },
    /// The marker is for a different withdrawal than the original request.
    WithdrawalIdMismatch {
        /// Withdrawal ID in the marker.
        marker: WithdrawalId,
        /// Withdrawal ID in the committed request.
        expected: WithdrawalId,
    },
    /// The marker's deadline differs from the original request deadline.
    RequestDeadlineMismatch {
        /// Deadline in the marker.
        marker: UnixSeconds,
        /// Deadline in the committed request.
        expected: UnixSeconds,
    },
    /// The transition slot is zero.
    ZeroExclusionSlot,
    /// The authority field was all zero bytes.
    ZeroClosingAuthority,
    /// The commitment field was all zero bytes.
    ZeroRequestCommitment,
    /// Exclusion did not occur strictly after the request deadline.
    NotAfterRequestDeadline {
        /// Unix time of the exclusion transition.
        excluded_at: UnixSeconds,
        /// Deadline in the committed request.
        deadline: UnixSeconds,
    },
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
    request: WithdrawalRequestIdentity,
    marker: WithdrawalExclusionMarker,
}

impl WithdrawalExclusionEvidenceV1 {
    /// The zero-padded evidence domain, distinct from the request and terminal domains.
    pub const DOMAIN: [u8; 32] = domains::WITHDRAWAL_EXCLUSION;
    /// The exact encoded length.
    pub const ENCODED_LEN: usize = 120;

    /// Check marker values against the independently supplied committed request.
    ///
    /// This does not authenticate either input. The caller must verify the
    /// marker's finality, canonical address, program ownership and account
    /// state, and supply the original committed request.
    pub fn new<H: Hasher>(
        committed: &WithdrawalRequestIdentity,
        marker: WithdrawalExclusionMarker,
    ) -> Result<Self, WithdrawalExclusionEvidenceError> {
        use WithdrawalExclusionEvidenceError as Error;
        if marker.deployment_id != committed.deployment_id {
            return Err(Error::DeploymentMismatch {
                marker: marker.deployment_id,
                expected: committed.deployment_id,
            });
        }
        if marker.withdrawal_id != committed.withdrawal_id {
            return Err(Error::WithdrawalIdMismatch {
                marker: marker.withdrawal_id,
                expected: committed.withdrawal_id,
            });
        }
        if marker.request_deadline != committed.request_deadline {
            return Err(Error::RequestDeadlineMismatch {
                marker: marker.request_deadline,
                expected: committed.request_deadline,
            });
        }
        if marker.excluded_at_slot.to_u64() == 0 {
            return Err(Error::ZeroExclusionSlot);
        }
        if marker.closing_authority.as_bytes() == &[0; 32] {
            return Err(Error::ZeroClosingAuthority);
        }
        if marker.request_commitment.as_bytes() == &[0; 32] {
            return Err(Error::ZeroRequestCommitment);
        }
        if marker.excluded_at_unix <= committed.request_deadline {
            return Err(Error::NotAfterRequestDeadline {
                excluded_at: marker.excluded_at_unix,
                deadline: committed.request_deadline,
            });
        }
        let expected = committed.commitment::<H>();
        if marker.request_commitment != expected {
            return Err(Error::RequestCommitmentMismatch {
                evidence: marker.request_commitment,
                expected,
            });
        }
        Ok(Self {
            request: *committed,
            marker,
        })
    }

    /// The committed request matched by the evidence.
    #[must_use]
    pub const fn request(&self) -> &WithdrawalRequestIdentity {
        &self.request
    }

    /// The exclusion marker values bound by the evidence. After decoding,
    /// deployment, ID and deadline come from the supplied committed request.
    #[must_use]
    pub const fn marker(&self) -> &WithdrawalExclusionMarker {
        &self.marker
    }

    /// Encode the domain, request commitment, exclusion slot and Unix time,
    /// closing authority and Hot epoch. Integers are little-endian.
    #[must_use]
    #[allow(clippy::indexing_slicing)]
    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        use layout as L;
        let mut out = [0; Self::ENCODED_LEN];
        out[..L::COMMITMENT].copy_from_slice(&Self::DOMAIN);
        out[L::COMMITMENT..L::SLOT].copy_from_slice(self.marker.request_commitment.as_bytes());
        out[L::SLOT..L::UNIX].copy_from_slice(&self.marker.excluded_at_slot.to_u64().to_le_bytes());
        out[L::UNIX..L::AUTHORITY]
            .copy_from_slice(&self.marker.excluded_at_unix.to_i64().to_le_bytes());
        out[L::AUTHORITY..L::EPOCH].copy_from_slice(self.marker.closing_authority.as_bytes());
        out[L::EPOCH..].copy_from_slice(&self.marker.hot_epoch.to_u64().to_le_bytes());
        out
    }

    /// Check the fixed-width encoding and its commitment against independently
    /// supplied `committed` facts. This compares bytes, not Solana state;
    /// use [`Self::new`] to check the values of an independently read marker.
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
        Self::new::<H>(
            committed,
            WithdrawalExclusionMarker {
                deployment_id: committed.deployment_id,
                withdrawal_id: committed.withdrawal_id,
                request_deadline: committed.request_deadline,
                request_commitment: WithdrawalRequestCommitment::new(read_array(
                    bytes,
                    L::COMMITMENT,
                )),
                excluded_at_slot: Slot::new(read_u64(bytes, L::SLOT)),
                excluded_at_unix: UnixSeconds::new(read_i64(bytes, L::UNIX)),
                closing_authority: SolanaPubkey::new(read_array(bytes, L::AUTHORITY)),
                hot_epoch: HotAuthorityEpoch::new(read_u64(bytes, L::EPOCH)),
            },
        )
    }

    /// SHA-256 of the encoded exclusion evidence.
    #[must_use]
    pub fn digest<H: Hasher>(&self) -> WithdrawalExclusionEvidenceDigest {
        WithdrawalExclusionEvidenceDigest(H::sha256(&[&self.encode()]))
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
    pub const UNIX: usize = SLOT + 8;
    pub const AUTHORITY: usize = UNIX + 8;
    pub const EPOCH: usize = AUTHORITY + 32;
    pub const END: usize = EPOCH + 8;
}

const _: () = assert!(layout::END == WithdrawalExclusionEvidenceV1::ENCODED_LEN);

#[cfg(all(test, feature = "rust-crypto"))]
mod tests;
