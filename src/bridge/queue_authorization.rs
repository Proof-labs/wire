//! Canonical bytes for a hot withdrawal queue attempt.
//!
//! | Offset | Width | Field |
//! | ---: | ---: | --- |
//! | 0 | 32 | ASCII `bridge.withdrawal.v2`, zero-padded |
//! | 32 | 32 | Deployment ID (including the configured mint) |
//! | 64 | 1 | Vault tier (`1`, Hot) |
//! | 65 | 8 | Withdrawal ID (`u64`) |
//! | 73 | 20 | Proof owner |
//! | 93 | 32 | Solana destination owner |
//! | 125 | 32 | Solana destination token account |
//! | 157 | 8 | Net payout (`u64` micro-USDC) |
//! | 165 | 8 | Frozen fee (`u64` micro-USDC) |
//! | 173 | 8 | Debit height (`u64`) |
//! | 181 | 8 | Solana hot-capability epoch (`u64`) |
//! | 189 | 8 | Request deadline (`i64` Unix seconds) |
//! | 197 | 8 | Attempt deadline (`i64` Unix seconds) |
//!
//! All integers are little-endian. As in V1, the deployment ID is SHA-256 of
//! the zero-padded 32-byte `bridge.deployment.v1` domain followed by the Proof
//! genesis hash, Solana genesis hash, bridge program ID and mint (32 bytes
//! each). The authorization digest is SHA-256 of all 205 bytes above.

use core::num::NonZeroU64;

use super::WithdrawalId;
use super::{DeploymentId, Hasher, MicroUsdc, ProofOwner, SolanaPubkey, UnixSeconds, VaultTier};

/// Proof block height at which the withdrawal debit was committed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DebitHeight(NonZeroU64);

impl DebitHeight {
    /// Wrap a Proof block height; `None` for zero, which is not a block height.
    #[must_use]
    pub const fn new(height: u64) -> Option<Self> {
        match NonZeroU64::new(height) {
            Some(height) => Some(Self(height)),
            None => None,
        }
    }

    /// The raw height, for wire encoding.
    #[must_use]
    pub const fn to_u64(self) -> u64 {
        self.0.get()
    }
}

/// Solana hot-capability epoch number, not a Proof signer-registry epoch.
/// Callers must check it against the active hot epoch record. V2 carries no
/// slot: a retired epoch bounds its verification of a V2 request by the Unix
/// expiry the bridge program computes at admission, not by a signed expiry slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HotAuthorityEpoch(u64);

impl HotAuthorityEpoch {
    /// Wrap a Solana hot-capability epoch number.
    #[must_use]
    pub const fn new(epoch: u64) -> Self {
        Self(epoch)
    }

    /// The raw epoch number, for wire encoding.
    #[must_use]
    pub const fn to_u64(self) -> u64 {
        self.0
    }
}

/// Why an authorization or its admission time was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum QueueAuthorizationError {
    /// The input is not exactly one V2 authorization.
    WrongLength {
        /// Observed input length in bytes.
        actual: usize,
    },
    /// The domain is not the V2 withdrawal authorization domain.
    WrongDomain,
    /// The tier discriminant is not Hot.
    NotHot {
        /// Observed tier discriminant.
        actual: u8,
    },
    /// The debit height is zero, which is not a Proof block height.
    ZeroDebitHeight,
    /// An attempt's admission deadline exceeds the request's deadline.
    AttemptAfterRequest {
        /// The request deadline.
        request: UnixSeconds,
        /// The attempt deadline.
        attempt: UnixSeconds,
    },
    /// The clock exceeds the request deadline.
    RequestExpired,
    /// The clock exceeds the attempt deadline but not the request deadline.
    AttemptExpired,
}

/// Inclusive Solana Unix-second bounds on queue admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdmissionDeadlines {
    request: UnixSeconds,
    attempt: UnixSeconds,
}

impl AdmissionDeadlines {
    /// Pair the debit's committed deadline with an attempt's deadline.
    pub fn new(
        request: UnixSeconds,
        attempt: UnixSeconds,
    ) -> Result<Self, QueueAuthorizationError> {
        if attempt > request {
            return Err(QueueAuthorizationError::AttemptAfterRequest { request, attempt });
        }
        Ok(Self { request, attempt })
    }

    /// The committed request's last admissible second.
    #[must_use]
    pub const fn request(self) -> UnixSeconds {
        self.request
    }

    /// This attempt's last admissible second.
    #[must_use]
    pub const fn attempt(self) -> UnixSeconds {
        self.attempt
    }

    /// Check the request first, then the attempt, against Solana
    /// `Clock.unix_timestamp`. Equality is allowed. This compares times only;
    /// it does not verify a clock source, authorize queueing, or prove exclusion.
    pub fn check_admission_time(self, now: UnixSeconds) -> Result<(), QueueAuthorizationError> {
        if now > self.request {
            return Err(QueueAuthorizationError::RequestExpired);
        }
        if now > self.attempt {
            return Err(QueueAuthorizationError::AttemptExpired);
        }
        Ok(())
    }
}

/// Squads proposal payload for a hot withdrawal queue attempt. Decoding checks
/// the wire format only. It does not authenticate a signer, verify the active
/// epoch, or match the fields against the committed debit or bridge accounts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WithdrawalAuthorizationV2 {
    /// Atomic deployment identity, including its configured mint as in V1.
    pub deployment_id: DeploymentId,
    /// The committed withdrawal's ID.
    pub withdrawal_id: WithdrawalId,
    /// The debited Proof account.
    pub proof_owner: ProofOwner,
    /// The Solana wallet receiving the payout.
    pub destination_owner: SolanaPubkey,
    /// The destination token account for the configured mint and token program.
    pub destination_token_acct: SolanaPubkey,
    /// Net payout in micro-USDC.
    pub amount_micro_usdc: MicroUsdc,
    /// Fee frozen at debit, in micro-USDC.
    pub fee_micro_usdc: MicroUsdc,
    /// The Proof block height of the debit.
    pub debit_height: DebitHeight,
    /// The Solana hot-capability epoch this attempt names.
    pub hot_authority_epoch: HotAuthorityEpoch,
    /// The request and attempt admission deadlines.
    pub deadlines: AdmissionDeadlines,
}

impl WithdrawalAuthorizationV2 {
    /// ASCII `bridge.withdrawal.v2` zero-padded to 32 bytes.
    pub const DOMAIN: [u8; 32] = super::fields::domains::WITHDRAWAL_V2;

    /// The exact encoded length.
    pub const ENCODED_LEN: usize = 205;

    /// The tier bound into every V2 authorization.
    pub const VAULT_TIER: VaultTier = VaultTier::Hot;

    /// Encode the canonical bytes. Slot bounds and execution windows are not carried.
    #[must_use]
    #[allow(clippy::indexing_slicing)] // Constant ranges into a fixed-length array.
    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        use layout as L;
        let mut out = [0; Self::ENCODED_LEN];
        out[L::DOMAIN..L::DEPLOYMENT_ID].copy_from_slice(&Self::DOMAIN);
        out[L::DEPLOYMENT_ID..L::VAULT_TIER].copy_from_slice(self.deployment_id.as_bytes());
        out[L::VAULT_TIER] = Self::VAULT_TIER.to_wire();
        out[L::WITHDRAWAL_ID..L::PROOF_OWNER]
            .copy_from_slice(&self.withdrawal_id.to_u64().to_le_bytes());
        out[L::PROOF_OWNER..L::DESTINATION_OWNER].copy_from_slice(self.proof_owner.as_bytes());
        out[L::DESTINATION_OWNER..L::DESTINATION_TOKEN_ACCT]
            .copy_from_slice(self.destination_owner.as_bytes());
        out[L::DESTINATION_TOKEN_ACCT..L::AMOUNT]
            .copy_from_slice(self.destination_token_acct.as_bytes());
        out[L::AMOUNT..L::FEE].copy_from_slice(&self.amount_micro_usdc.to_micro().to_le_bytes());
        out[L::FEE..L::DEBIT_HEIGHT].copy_from_slice(&self.fee_micro_usdc.to_micro().to_le_bytes());
        out[L::DEBIT_HEIGHT..L::HOT_EPOCH]
            .copy_from_slice(&self.debit_height.to_u64().to_le_bytes());
        out[L::HOT_EPOCH..L::REQUEST_DEADLINE]
            .copy_from_slice(&self.hot_authority_epoch.to_u64().to_le_bytes());
        out[L::REQUEST_DEADLINE..L::ATTEMPT_DEADLINE]
            .copy_from_slice(&self.deadlines.request().to_i64().to_le_bytes());
        out[L::ATTEMPT_DEADLINE..L::END]
            .copy_from_slice(&self.deadlines.attempt().to_i64().to_le_bytes());
        out
    }

    /// Check exact length, V2 domain, Hot tier, deadline ordering and a
    /// non-zero debit height, in that order. No clock or deployment checks are
    /// performed.
    #[allow(clippy::indexing_slicing)] // Length is checked before any constant-offset read.
    pub fn decode(bytes: &[u8]) -> Result<Self, QueueAuthorizationError> {
        use super::fields::read_array;
        use layout as L;

        let bytes: &[u8; Self::ENCODED_LEN] =
            bytes
                .try_into()
                .map_err(|_| QueueAuthorizationError::WrongLength {
                    actual: bytes.len(),
                })?;
        if bytes[L::DOMAIN..L::DEPLOYMENT_ID] != Self::DOMAIN {
            return Err(QueueAuthorizationError::WrongDomain);
        }
        let tier = bytes[L::VAULT_TIER];
        if tier != Self::VAULT_TIER.to_wire() {
            return Err(QueueAuthorizationError::NotHot { actual: tier });
        }
        let deadlines = AdmissionDeadlines::new(
            UnixSeconds::new(i64::from_le_bytes(read_array(bytes, L::REQUEST_DEADLINE))),
            UnixSeconds::new(i64::from_le_bytes(read_array(bytes, L::ATTEMPT_DEADLINE))),
        )?;
        let read_u64 = |offset| u64::from_le_bytes(read_array(bytes, offset));
        let debit_height = DebitHeight::new(read_u64(L::DEBIT_HEIGHT))
            .ok_or(QueueAuthorizationError::ZeroDebitHeight)?;
        Ok(Self {
            deployment_id: DeploymentId::new(read_array(bytes, L::DEPLOYMENT_ID)),
            withdrawal_id: WithdrawalId::new(read_u64(L::WITHDRAWAL_ID)),
            proof_owner: ProofOwner::new(read_array(bytes, L::PROOF_OWNER)),
            destination_owner: SolanaPubkey::new(read_array(bytes, L::DESTINATION_OWNER)),
            destination_token_acct: SolanaPubkey::new(read_array(bytes, L::DESTINATION_TOKEN_ACCT)),
            amount_micro_usdc: MicroUsdc::new(read_u64(L::AMOUNT)),
            fee_micro_usdc: MicroUsdc::new(read_u64(L::FEE)),
            debit_height,
            hot_authority_epoch: HotAuthorityEpoch::new(read_u64(L::HOT_EPOCH)),
            deadlines,
        })
    }

    /// SHA-256 of the exact canonical bytes, including the domain.
    #[must_use]
    pub fn digest<H: Hasher>(&self) -> [u8; 32] {
        H::sha256(&[&self.encode()])
    }
}

mod layout {
    pub const DOMAIN: usize = 0;
    pub const DEPLOYMENT_ID: usize = DOMAIN + 32;
    pub const VAULT_TIER: usize = DEPLOYMENT_ID + 32;
    pub const WITHDRAWAL_ID: usize = VAULT_TIER + 1;
    pub const PROOF_OWNER: usize = WITHDRAWAL_ID + 8;
    pub const DESTINATION_OWNER: usize = PROOF_OWNER + 20;
    pub const DESTINATION_TOKEN_ACCT: usize = DESTINATION_OWNER + 32;
    pub const AMOUNT: usize = DESTINATION_TOKEN_ACCT + 32;
    pub const FEE: usize = AMOUNT + 8;
    pub const DEBIT_HEIGHT: usize = FEE + 8;
    pub const HOT_EPOCH: usize = DEBIT_HEIGHT + 8;
    pub const REQUEST_DEADLINE: usize = HOT_EPOCH + 8;
    pub const ATTEMPT_DEADLINE: usize = REQUEST_DEADLINE + 8;
    pub const END: usize = ATTEMPT_DEADLINE + 8;
}

// TODO(formal): prove canonical encoding is injective and its decoder never
// panics on arbitrary input.
const _: () = assert!(layout::END == WithdrawalAuthorizationV2::ENCODED_LEN);

#[cfg(test)]
mod tests;
