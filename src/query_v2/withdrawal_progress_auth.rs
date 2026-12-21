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
    #[must_use]
    pub fn signing_message(self, chain_id: &[u8; 32]) -> Vec<u8> {
        let mut message = Vec::new();
        message.extend_from_slice(DOMAIN);
        message.extend_from_slice(chain_id);
        message.extend_from_slice(self.owner.as_bytes());
        message.extend_from_slice(&self.withdrawal_id.to_u64().to_be_bytes());
        message.extend_from_slice(&self.signed_at_ms.to_be_bytes());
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
}
