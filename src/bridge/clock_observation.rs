//! Signing bytes for a bridge operator's Solana clock observation. The codec
//! does not authenticate the claimed chain, deployment, bank or signer.
//!
//! | Offset | Width | Field |
//! | ---: | ---: | --- |
//! | 0 | 32 | ASCII `bridge.clock-observation.v1`, zero-padded |
//! | 32 | 32 | Proof chain id |
//! | 64 | 32 | Solana genesis hash |
//! | 96 | 32 | Deployment id |
//! | 128 | 32 | Finalized bank blockhash |
//! | 160 | 32 | SHA-256 of the `Clock` sysvar account data at that bank |
//! | 192 | 8 | Finalized slot (`u64`, little-endian) |
//! | 200 | 8 | Observed `Clock.unix_timestamp` (`i64`, little-endian) |
//! | 208 | 8 | Registry epoch (`u64`, little-endian) |

use super::epoch::RegistryEpoch;
use super::fields::domains;
use super::ids::{
    DeploymentId, GenesisFingerprint, OperatorSignature, ProofChainId, SolanaBlockhash,
    SolanaClockDigest, SolanaGenesisHash,
};
use super::{Slot, UnixSeconds};

const WITHDRAWAL_CLOCK_DOMAIN_END: usize = domains::WITHDRAWAL_CLOCK.len();
const WITHDRAWAL_CLOCK_GENESIS_END: usize =
    WITHDRAWAL_CLOCK_DOMAIN_END + GenesisFingerprint::BYTE_LEN;

#[cfg(feature = "full")]
mod scalar_serde;

/// A bridge operator's reported reading of a finalized Solana bank's `Clock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "full", derive(serde::Serialize, serde::Deserialize))]
pub struct ClockObservation {
    /// The Proof chain identifier named by the observation.
    pub chain_id: ProofChainId,
    /// The reported Solana genesis hash.
    pub solana_genesis_hash: SolanaGenesisHash,
    /// The bridge deployment named by the observation.
    pub deployment_id: DeploymentId,
    /// The blockhash of the reported finalized bank.
    pub finalized_blockhash: SolanaBlockhash,
    /// SHA-256 of that bank's `Clock` sysvar account data, binding every
    /// `Clock` field, not only the decoded timestamp.
    pub clock_digest: SolanaClockDigest,
    /// The slot of that bank.
    #[cfg_attr(feature = "full", serde(with = "scalar_serde::slot"))]
    pub finalized_slot: Slot,
    /// That bank's reported `Clock.unix_timestamp`.
    #[cfg_attr(feature = "full", serde(with = "scalar_serde::unix_seconds"))]
    pub unix_timestamp: UnixSeconds,
    /// The signing registry epoch named by the observation.
    pub registry_epoch: RegistryEpoch,
}

impl ClockObservation {
    /// ASCII `bridge.clock-observation.v1` zero-padded to 32 bytes.
    pub const DOMAIN: [u8; 32] = domains::CLOCK_OBSERVATION;

    /// The exact encoded length.
    pub const ENCODED_LEN: usize = 216;

    /// The fixed-width bytes an operator signs, not the MessagePack representation.
    #[must_use]
    #[allow(clippy::indexing_slicing)] // Constant ranges into a fixed-length array.
    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        use layout as L;
        let mut out = [0u8; Self::ENCODED_LEN];
        out[L::DOMAIN..L::CHAIN_ID].copy_from_slice(&Self::DOMAIN);
        out[L::CHAIN_ID..L::SOLANA_GENESIS_HASH].copy_from_slice(self.chain_id.as_bytes());
        out[L::SOLANA_GENESIS_HASH..L::DEPLOYMENT_ID]
            .copy_from_slice(self.solana_genesis_hash.as_bytes());
        out[L::DEPLOYMENT_ID..L::FINALIZED_BLOCKHASH]
            .copy_from_slice(self.deployment_id.as_bytes());
        out[L::FINALIZED_BLOCKHASH..L::CLOCK_DIGEST]
            .copy_from_slice(self.finalized_blockhash.as_bytes());
        out[L::CLOCK_DIGEST..L::FINALIZED_SLOT].copy_from_slice(self.clock_digest.as_bytes());
        out[L::FINALIZED_SLOT..L::UNIX_TIMESTAMP]
            .copy_from_slice(&self.finalized_slot.to_u64().to_le_bytes());
        out[L::UNIX_TIMESTAMP..L::REGISTRY_EPOCH]
            .copy_from_slice(&self.unix_timestamp.to_i64().to_le_bytes());
        out[L::REGISTRY_EPOCH..L::END].copy_from_slice(&self.registry_epoch.to_u64().to_le_bytes());
        out
    }

    /// The signing bytes for a funded withdrawal debit. The Proof genesis
    /// fingerprint disambiguates deployments that reuse a chain ID.
    #[must_use]
    #[allow(
        clippy::indexing_slicing,
        reason = "constant ranges match the fixed-width fields"
    )]
    pub fn withdrawal_signing_bytes(
        &self,
        proof_genesis: GenesisFingerprint,
    ) -> [u8; WITHDRAWAL_CLOCK_GENESIS_END + Self::ENCODED_LEN] {
        let mut out = [0; WITHDRAWAL_CLOCK_GENESIS_END + Self::ENCODED_LEN];
        out[..WITHDRAWAL_CLOCK_DOMAIN_END].copy_from_slice(&domains::WITHDRAWAL_CLOCK);
        out[WITHDRAWAL_CLOCK_DOMAIN_END..WITHDRAWAL_CLOCK_GENESIS_END]
            .copy_from_slice(proof_genesis.as_bytes());
        out[WITHDRAWAL_CLOCK_GENESIS_END..].copy_from_slice(&self.encode());
        out
    }
}

mod layout {
    pub const DOMAIN: usize = 0;
    pub const CHAIN_ID: usize = DOMAIN + 32;
    pub const SOLANA_GENESIS_HASH: usize = CHAIN_ID + 32;
    pub const DEPLOYMENT_ID: usize = SOLANA_GENESIS_HASH + 32;
    pub const FINALIZED_BLOCKHASH: usize = DEPLOYMENT_ID + 32;
    pub const CLOCK_DIGEST: usize = FINALIZED_BLOCKHASH + 32;
    pub const FINALIZED_SLOT: usize = CLOCK_DIGEST + 32;
    pub const UNIX_TIMESTAMP: usize = FINALIZED_SLOT + 8;
    pub const REGISTRY_EPOCH: usize = UNIX_TIMESTAMP + 8;
    pub const END: usize = REGISTRY_EPOCH + 8;
}

const _: () = assert!(layout::END == ClockObservation::ENCODED_LEN);

// TODO(formal): prove that `ClockObservation::encode` is injective.

/// An observation paired with its claimed Ed25519 signature. Decoding does
/// not verify the signature or establish authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "full", derive(serde::Serialize, serde::Deserialize))]
pub struct SignedClockObservation {
    /// The observation the signature is claimed to cover.
    pub observation: ClockObservation,
    /// The claimed signature over [`ClockObservation::encode`].
    pub signature: OperatorSignature,
}

#[cfg(feature = "full")]
mod withdrawal;
#[cfg(feature = "full")]
pub use withdrawal::{
    RequestFundedWithdrawal, SetFundedWithdrawalPolicy, WithdrawalClockShare,
    MAX_WITHDRAWAL_CLOCK_SHARES, WITHDRAWAL_CLOCK_QUORUM,
};

#[cfg(test)]
mod tests;
