use core::num::NonZeroU32;

use ed25519_dalek::{Signature, VerifyingKey};

use crate::crypto::{derive_sub_account, pubkey_to_owner};
use crate::types::{OwnerAddress, WithdrawalId};

const DOMAIN: &[u8] = b"ProofExchange-withdrawal-progress-v1";
const MAX_AGE_MS: u64 = 60_000;

/// The scope of a short-lived signature authorizing one withdrawal progress read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WithdrawalProgressScope {
    pub owner: OwnerAddress,
    pub withdrawal_id: WithdrawalId,
    pub signed_at_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WithdrawalProgressAuthError {
    UnboundChain,
    OutsideSigningWindow,
    WrongOwner,
    InvalidSignature,
}

impl WithdrawalProgressScope {
    /// Build the preimage with fixed-width SCALE encoding for both `u64` fields.
    #[must_use]
    pub fn signing_message(self, chain_id: &[u8; 32]) -> Vec<u8> {
        let mut message = Vec::new();
        message.extend_from_slice(DOMAIN);
        message.extend_from_slice(chain_id);
        message.extend_from_slice(self.owner.as_bytes());
        message.extend_from_slice(&self.withdrawal_id.to_u64().to_le_bytes());
        message.extend_from_slice(&self.signed_at_ms.to_le_bytes());
        message
    }

    /// Verify a direct owner key or the master key of the named sub-account.
    ///
    /// The sub-account ID selects the key-derived owner; the signed owner
    /// address remains the exact query scope.
    pub fn verify(
        self,
        chain_id: &[u8; 32],
        now_ms: u64,
        pubkey: &[u8; 32],
        signature: &[u8; 64],
        sub_account_id: Option<NonZeroU32>,
    ) -> Result<(), WithdrawalProgressAuthError> {
        use WithdrawalProgressAuthError as Error;

        if chain_id == &crate::crypto::UNBOUND_CHAIN_ID {
            return Err(Error::UnboundChain);
        }
        if self.signed_at_ms.abs_diff(now_ms) > MAX_AGE_MS {
            return Err(Error::OutsideSigningWindow);
        }
        let master = OwnerAddress::new(pubkey_to_owner(pubkey));
        let signer_owner =
            sub_account_id.map_or(master, |id| derive_sub_account(&master, id.get()));
        if signer_owner != self.owner {
            return Err(Error::WrongOwner);
        }
        let key = VerifyingKey::from_bytes(pubkey).map_err(|_| Error::InvalidSignature)?;
        key.verify_strict(
            &self.signing_message(chain_id),
            &Signature::from_bytes(signature),
        )
        .map_err(|_| Error::InvalidSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn master_signature_is_bound_to_exact_request_and_chain() {
        let signer = SigningKey::from_bytes(&[7; 32]);
        let pubkey = signer.verifying_key().to_bytes();
        let master = OwnerAddress::new(pubkey_to_owner(&pubkey));
        let owner = derive_sub_account(&master, 1);
        let chain_id = [42; 32];
        let signed_at_ms = 1_800_000_000_000;
        let scope = WithdrawalProgressScope {
            owner,
            withdrawal_id: WithdrawalId::new(9_007_199_254_740_993),
            signed_at_ms,
        };
        let signature = signer.sign(&scope.signing_message(&chain_id)).to_bytes();
        let sub_account = Some(NonZeroU32::MIN);
        assert_eq!(
            scope.verify(&chain_id, signed_at_ms, &pubkey, &signature, sub_account),
            Ok(())
        );
        let adjacent = WithdrawalProgressScope {
            withdrawal_id: WithdrawalId::new(9_007_199_254_740_994),
            ..scope
        };
        let invalid = Err(WithdrawalProgressAuthError::InvalidSignature);
        assert_eq!(
            adjacent.verify(&chain_id, signed_at_ms, &pubkey, &signature, sub_account),
            invalid
        );
        assert_eq!(
            scope.verify(&[43; 32], signed_at_ms, &pubkey, &signature, sub_account),
            invalid
        );
        assert_eq!(
            scope.verify(&chain_id, signed_at_ms, &pubkey, &signature, None),
            Err(WithdrawalProgressAuthError::WrongOwner),
        );
        assert_eq!(
            scope.verify(
                &chain_id,
                1_800_000_060_001,
                &pubkey,
                &signature,
                sub_account
            ),
            Err(WithdrawalProgressAuthError::OutsideSigningWindow),
        );
    }

    #[test]
    fn an_owner_key_signs_the_documented_bytes() {
        let signer = SigningKey::from_bytes(&[7; 32]);
        let pubkey = signer.verifying_key().to_bytes();
        let owner = OwnerAddress::new(pubkey_to_owner(&pubkey));
        let chain_id = [42; 32];
        let signed_at_ms = 1_800_000_000_000;
        let scope = WithdrawalProgressScope {
            owner,
            withdrawal_id: WithdrawalId::new(0x0102),
            signed_at_ms,
        };

        // The order every external signer reproduces, spelled out by hand.
        let mut message = b"ProofExchange-withdrawal-progress-v1".to_vec();
        message.extend_from_slice(&[42; 32]);
        message.extend_from_slice(owner.as_bytes());
        message.extend_from_slice(&[2, 1, 0, 0, 0, 0, 0, 0]);
        message.extend_from_slice(&[0, 0x50, 0x5c, 0x18, 0xa3, 0x01, 0, 0]);
        assert_eq!(scope.signing_message(&chain_id), message);

        let signature = signer.sign(&message).to_bytes();
        let verify =
            |chain_id: &[u8; 32], now_ms| scope.verify(chain_id, now_ms, &pubkey, &signature, None);
        for now_ms in [signed_at_ms - MAX_AGE_MS, signed_at_ms + MAX_AGE_MS] {
            assert_eq!(verify(&chain_id, now_ms), Ok(()));
        }
        for now_ms in [signed_at_ms - MAX_AGE_MS - 1, signed_at_ms + MAX_AGE_MS + 1] {
            assert_eq!(
                verify(&chain_id, now_ms),
                Err(WithdrawalProgressAuthError::OutsideSigningWindow)
            );
        }
        assert_eq!(
            verify(&crate::crypto::UNBOUND_CHAIN_ID, signed_at_ms),
            Err(WithdrawalProgressAuthError::UnboundChain)
        );
    }
}
