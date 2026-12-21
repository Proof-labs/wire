use core::num::NonZeroU64;

use serde::{Deserialize, Deserializer, Serialize};

use super::ClockObservation;
use crate::bridge::ids::{DeploymentId, GenesisFingerprint, SolanaGenesisHash};
use crate::order_lists::EntryList;
use crate::types::{
    MicroUsdc, OperatorKey, OperatorSignature, OwnerAddress, RegistryEpoch, SignatureThreshold,
    SolanaPubkey, WithdrawalPolicy,
};

/// Maximum number of signatures in a funded debit from the four-operator fleet.
pub const MAX_WITHDRAWAL_CLOCK_SHARES: usize = 4;
/// Number of distinct operators required to authenticate a funded debit's Clock.
pub const WITHDRAWAL_CLOCK_QUORUM: SignatureThreshold = SignatureThreshold(3);

/// An owner debit backed by a quorum attesting to one finalized Solana bank.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestFundedWithdrawal {
    /// Proof account to debit.
    pub owner: OwnerAddress,
    /// Net USDC amount for the recipient.
    pub amount: MicroUsdc,
    /// Solana owner of the recipient's token account.
    pub destination: SolanaPubkey,
    /// Clock reading shared by every signer.
    pub observation: ClockObservation,
    /// Signatures over the withdrawal-specific Clock message.
    #[serde(deserialize_with = "deserialize_shares")]
    pub shares: EntryList<WithdrawalClockShare>,
}

fn deserialize_shares<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<EntryList<WithdrawalClockShare>, D::Error> {
    EntryList::deserialize_bounded::<D, MAX_WITHDRAWAL_CLOCK_SHARES>(deserializer)
}

/// One operator's signature over the request's shared observation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithdrawalClockShare {
    /// Key in the current Proof receipt registry.
    pub signer: OperatorKey,
    /// Ed25519 signature over the withdrawal-specific Clock message.
    pub signature: OperatorSignature,
}

/// Funded withdrawal policy carried by a governance proposal. The engine refuses
/// the action while funded dispatch is unavailable.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetFundedWithdrawalPolicy {
    /// Deployment named by the authorized receipt registry.
    pub deployment: DeploymentId,
    /// Receipt registry epoch authorized to sign Clock observations.
    pub registry_epoch: RegistryEpoch,
    /// Custody program for new funded debits.
    pub program: SolanaPubkey,
    /// Genesis fingerprint bound by operator signatures.
    pub proof_genesis: GenesisFingerprint,
    /// Genesis hash of the Solana cluster providing Clock observations.
    pub solana_genesis: SolanaGenesisHash,
    /// Net minimum read from the deployed custody program.
    pub bridge_minimum: MicroUsdc,
    /// Net minimum and fee that Proof uses for new debits.
    pub withdrawal: WithdrawalPolicy,
    /// Maximum age of a finalized Clock reading against Proof block time.
    pub max_age_seconds: u64,
    /// Maximum lead of a finalized Clock reading against Proof block time.
    pub max_future_skew_seconds: u64,
    /// Seconds added to the observed Solana time to derive the request deadline.
    pub admission_budget_seconds: NonZeroU64,
}
