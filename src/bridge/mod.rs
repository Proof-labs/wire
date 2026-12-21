//! The bridge payloads clients sign and the field types they carry.
//! `bridge-core` depends on this module, so it is self-contained: it builds
//! with the `bridge` feature alone.
//!
//! The identity, epoch and unit newtypes also build under `full` (with serde
//! instead of Borsh), so the engine's bridge actions, records and events
//! carry the same types the payloads do; the Borsh payloads need `bridge`.
//! `Slot`, the domain tags and both withdrawal evidence codecs build under
//! either feature.

// bridge-core's lint set: these bytes are decoded on chain, where a panic aborts
// the transaction. Tests may expect, panic and index.
#![deny(clippy::indexing_slicing, missing_docs)]
#![forbid(unsafe_code)]
#![cfg_attr(
    test,
    allow(clippy::expect_used, clippy::panic, clippy::indexing_slicing)
)]

#[cfg(any(feature = "bridge", feature = "full"))]
pub mod clock_observation;
#[cfg(feature = "bridge")]
pub mod deposit_sweep;
pub mod epoch;
#[cfg(any(feature = "bridge", feature = "full"))]
mod fields;
#[cfg(any(feature = "bridge", feature = "full"))]
pub mod finalized_withdrawal;
pub mod hash;
pub mod ids;
mod locator_suffix;
#[cfg(feature = "bridge")]
pub mod payload;
#[cfg(any(feature = "bridge", feature = "full"))]
pub mod queue_authorization;
#[cfg(any(feature = "bridge", feature = "full"))]
pub mod tier;
pub mod units;
#[cfg(any(feature = "bridge", feature = "full"))]
pub mod withdrawal_exclusion;

#[cfg(feature = "bridge")]
pub use deposit_sweep::DepositSweepAuthorizationV1;
pub use epoch::{EpochError, RegistryEpoch};
#[cfg(any(feature = "bridge", feature = "full"))]
pub use fields::{domains, DebitHeight, HotAuthorityEpoch, Slot, UnixSeconds};
#[cfg(any(feature = "bridge", feature = "full"))]
pub use finalized_withdrawal::{
    FinalizedWithdrawalEvidenceDigest, FinalizedWithdrawalEvidenceError,
    FinalizedWithdrawalEvidenceV1, FinalizedWithdrawalKind, WithdrawalAuthorizationDigest,
};
pub use hash::Hasher;
#[cfg(feature = "rust-crypto")]
pub use hash::RustCrypto;
pub use ids::{
    DeploymentId, DepositTokenAccount, OperatorKey, OperatorSignature, ProofOwner, SolanaPubkey,
    TxSignature, WithdrawalId,
};
pub use locator_suffix::{DepositTransferId, LocatorSuffix, ReservedInnerIndex};
#[cfg(feature = "bridge")]
pub use payload::{
    BridgeReceiptV1, PayloadError, ReceiptQuorumKind, TerminalState, WithdrawalAuthorizationV1,
};
#[cfg(any(feature = "bridge", feature = "full"))]
pub use queue_authorization::{
    AdmissionDeadlines, QueueAuthorizationError, WithdrawalAuthorizationV2,
};
#[cfg(any(feature = "bridge", feature = "full"))]
pub use tier::{UnknownVaultTier, VaultTier};
pub use units::{MicroUsdc, UnitsError};
#[cfg(any(feature = "bridge", feature = "full"))]
pub use withdrawal_exclusion::{
    WithdrawalExclusionEvidenceDigest, WithdrawalExclusionEvidenceError,
    WithdrawalExclusionEvidenceV1, WithdrawalExclusionMarker, WithdrawalRequestCommitment,
    WithdrawalRequestIdentity,
};
