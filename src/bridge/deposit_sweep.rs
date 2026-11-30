//! Canonical authorization to sweep a deposit that Proof has credited.
//!
//! The bridge program routes the sweep under DEC-105: an inflow that would
//! exceed a tier's ceiling moves to a slower tier without splitting. DEC-320
//! changes the starting tier from cold to hot and preserves that promotion
//! rule. The authorization binds the transfer and amount; it does not let the
//! signer choose a destination tier.

use super::{
    DeploymentId, LocatorSuffix, MicroUsdc, PayloadError, RegistryEpoch, SolanaPubkey, TxSignature,
};

/// Identifies one transfer inside a Solana transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DepositTransferId {
    /// The transaction carrying the transfer.
    pub signature: TxSignature,
    /// The encoded location of the transfer within the transaction.
    pub locator_suffix: LocatorSuffix,
}

#[cfg(feature = "full")]
impl DepositTransferId {
    /// Build the replay identity using the same locator encoding as Proof.
    /// `locator` is the one Proof keyed the credit under:
    /// `DepositLocator::LEGACY` when the credit carried none.
    pub fn from_locator(
        signature: TxSignature,
        locator: crate::types::DepositLocator,
    ) -> Result<Self, super::ReservedInnerIndex> {
        Ok(Self {
            signature,
            locator_suffix: locator.try_into()?,
        })
    }
}

/// The bytes the bridge operators sign to authorize sweeping one credited deposit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DepositSweepAuthorizationV1 {
    /// The bridge deployment receiving the funds.
    pub deployment_id: DeploymentId,
    /// The original transfer, used as the replay key within the deployment.
    /// This identity does not change on signer rotation.
    pub transfer: DepositTransferId,
    /// The deposit token account to debit.
    pub deposit_ata: SolanaPubkey,
    /// The exact amount credited for the transfer on Proof, in micro-USDC.
    pub amount: MicroUsdc,
    /// The registry epoch authorizing the sweep.
    pub signer_epoch: RegistryEpoch,
}

impl DepositSweepAuthorizationV1 {
    /// The zero-padded payload domain.
    pub const DOMAIN: [u8; 32] = super::payload::domains::DEPOSIT_SWEEP;
    /// The exact encoded length.
    pub const ENCODED_LEN: usize = 180;

    /// Encode the canonical bytes. The locator retains Proof's dedup-key
    /// encoding; the amount and signer epoch are little-endian.
    #[must_use]
    // Const offsets into a const-sized array, `END` compile-checked against
    // `ENCODED_LEN`.
    #[allow(clippy::indexing_slicing)]
    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        use layout as L;
        let mut out = [0u8; Self::ENCODED_LEN];
        out[L::DOMAIN..L::DEPLOYMENT_ID].copy_from_slice(&Self::DOMAIN);
        out[L::DEPLOYMENT_ID..L::TX_SIGNATURE].copy_from_slice(self.deployment_id.as_bytes());
        out[L::TX_SIGNATURE..L::LOCATOR_SUFFIX].copy_from_slice(self.transfer.signature.as_bytes());
        out[L::LOCATOR_SUFFIX..L::DEPOSIT_ATA]
            .copy_from_slice(self.transfer.locator_suffix.as_bytes());
        out[L::DEPOSIT_ATA..L::AMOUNT].copy_from_slice(self.deposit_ata.as_bytes());
        out[L::AMOUNT..L::SIGNER_EPOCH].copy_from_slice(&self.amount.to_micro().to_le_bytes());
        out[L::SIGNER_EPOCH..L::END].copy_from_slice(&self.signer_epoch.to_u64().to_le_bytes());
        out
    }

    /// Decode the exact bytes — [`Self::encode`]'s inverse.
    // Const offsets, same layout proof as `encode`.
    #[allow(clippy::indexing_slicing)]
    pub fn decode(bytes: &[u8; Self::ENCODED_LEN]) -> Result<Self, PayloadError> {
        use super::payload::read_array;
        use layout as L;

        if bytes[L::DOMAIN..L::DEPLOYMENT_ID] != Self::DOMAIN {
            return Err(PayloadError::WrongDomain);
        }
        Ok(Self {
            deployment_id: DeploymentId::new(read_array(bytes, L::DEPLOYMENT_ID)),
            transfer: DepositTransferId {
                signature: TxSignature::new(read_array(bytes, L::TX_SIGNATURE)),
                locator_suffix: LocatorSuffix::from_bytes(read_array(bytes, L::LOCATOR_SUFFIX)),
            },
            deposit_ata: SolanaPubkey::new(read_array(bytes, L::DEPOSIT_ATA)),
            amount: MicroUsdc::new(u64::from_le_bytes(read_array(bytes, L::AMOUNT))),
            signer_epoch: RegistryEpoch::new(u64::from_le_bytes(read_array(
                bytes,
                L::SIGNER_EPOCH,
            ))),
        })
    }
}

/// Byte offsets of every field: each is the previous offset plus the previous
/// field's width.
mod layout {
    pub const DOMAIN: usize = 0;
    pub const DEPLOYMENT_ID: usize = DOMAIN + 32;
    pub const TX_SIGNATURE: usize = DEPLOYMENT_ID + 32;
    pub const LOCATOR_SUFFIX: usize = TX_SIGNATURE + 64;
    pub const DEPOSIT_ATA: usize = LOCATOR_SUFFIX + super::LocatorSuffix::LEN;
    pub const AMOUNT: usize = DEPOSIT_ATA + 32;
    pub const SIGNER_EPOCH: usize = AMOUNT + 8;
    pub const END: usize = SIGNER_EPOCH + 8;
}

const _: () = assert!(layout::END == DepositSweepAuthorizationV1::ENCODED_LEN);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sweep_bytes_bind_the_credited_transfer() {
        let authorization = DepositSweepAuthorizationV1 {
            deployment_id: DeploymentId::new([1; 32]),
            transfer: DepositTransferId {
                signature: TxSignature::new([2; 64]),
                locator_suffix: LocatorSuffix::top_level(3),
            },
            deposit_ata: SolanaPubkey::new([4; 32]),
            amount: MicroUsdc::new(99_000_000),
            signer_epoch: RegistryEpoch::new(5),
        };
        let mut expected = b"bridge.deposit-sweep.v1".to_vec();
        expected.resize(32, 0);
        expected.extend([1; 32]);
        expected.extend([2; 64]);
        expected.extend([0, 3, 0xff, 0xff]);
        expected.extend([4; 32]);
        expected.extend(99_000_000_u64.to_le_bytes());
        expected.extend(5_u64.to_le_bytes());

        let mut encoded = authorization.encode();
        assert_eq!(encoded.as_slice(), expected);
        assert_eq!(
            DepositSweepAuthorizationV1::decode(&encoded),
            Ok(authorization)
        );
        encoded[0] = 0;
        assert_eq!(
            DepositSweepAuthorizationV1::decode(&encoded),
            Err(PayloadError::WrongDomain)
        );
    }

    #[cfg(feature = "full")]
    #[test]
    fn separate_transfers_in_one_transaction_have_distinct_replay_keys() {
        use crate::types::DepositLocator;

        let signature = TxSignature::new([2; 64]);
        let outer = DepositLocator {
            top_index: 3,
            inner_index: None,
        };
        let inner = DepositLocator {
            inner_index: Some(0),
            ..outer
        };
        let outer_id =
            DepositTransferId::from_locator(signature, outer).expect("top-level transfer is valid");
        let inner_id =
            DepositTransferId::from_locator(signature, inner).expect("inner transfer is valid");
        assert_eq!(outer_id.locator_suffix.into_bytes(), [0, 3, 0xff, 0xff]);
        assert_ne!(outer_id, inner_id);
    }

    /// The replay key holds Proof's dedup-key suffix byte for byte: big-endian
    /// `[top(2)][inner-or-sentinel(2)]`, never the payload's little-endian
    /// integers, and it decodes back to the locator Proof keyed the credit under.
    #[cfg(feature = "full")]
    #[test]
    fn the_replay_key_is_proofs_big_endian_locator_suffix() {
        use crate::types::DepositLocator;

        let signature = TxSignature::new([2; 64]);
        let cases = [
            (
                DepositLocator {
                    top_index: 0x0102,
                    inner_index: Some(0x0304),
                },
                [0x01, 0x02, 0x03, 0x04],
            ),
            (DepositLocator::LEGACY, [0, 0, 0xff, 0xff]),
        ];
        for (locator, suffix) in cases {
            let transfer = DepositTransferId::from_locator(signature, locator)
                .expect("test locator is representable");
            assert_eq!(transfer.locator_suffix.into_bytes(), suffix, "{locator:?}");
            assert_eq!(locator.id_suffix(), suffix);
            assert_eq!(DepositLocator::from(transfer.locator_suffix), locator);

            let query_locator = crate::query_v2::DepositLocator::from(transfer.locator_suffix);
            assert_eq!(
                LocatorSuffix::try_from(query_locator),
                Ok(transfer.locator_suffix)
            );
        }

        let reserved = DepositLocator {
            top_index: 3,
            inner_index: Some(u16::MAX),
        };
        assert_eq!(reserved.id_suffix(), [0, 3, 0xff, 0xff]);
        assert_eq!(
            DepositTransferId::from_locator(signature, reserved),
            Err(super::super::ReservedInnerIndex)
        );
    }
}
