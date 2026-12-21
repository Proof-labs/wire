//! Offline funded withdrawal carrier. Its action tag is not a network contract.

use std::fmt;
use std::ops::Deref;

#[cfg(test)]
use ed25519_dalek::SigningKey;
use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use proof_wire::bridge::clock_observation::ClockObservation;
use proof_wire::bridge::ids::ProofChainId;
#[cfg(test)]
use proof_wire::codec::sign_and_encode_payload;
use proof_wire::codec::{decode_tx_raw, encode_signed_tx_raw, TxSigner};
use proof_wire::crypto::{pubkey_to_owner, verify_signature};
use proof_wire::types::{ExecError, OperatorKey, OperatorSignature, OwnerAddress, WithdrawRequest};

// The existing sentinel is never assigned to an action on the network.
pub(super) const FIXTURE_TAG: u8 = u8::MAX;
pub(super) const FIXTURE_ROSTER_SIZE: usize = 4;

pub(super) struct FixtureBytes(pub(super) Vec<u8>);

impl Deref for FixtureBytes {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct FundedWithdrawRequest {
    pub(super) request: WithdrawRequest,
    pub(super) observation: ClockObservation,
    pub(super) shares: ClockShares,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct ClockShare {
    pub(super) signer: OperatorKey,
    pub(super) signature: OperatorSignature,
}

#[derive(Debug, Clone, Serialize)]
#[serde(transparent)]
pub(super) struct ClockShares(pub(super) Vec<ClockShare>);

#[derive(Debug, Clone)]
pub(super) struct SignedFundedWithdrawRequest {
    pub(super) action: FundedWithdrawRequest,
    pub(super) signer: OwnerAddress,
    pub(super) seq: u64,
}

pub(super) struct CanonicalFundedWithdrawRequest {
    pub(super) action: FundedWithdrawRequest,
    payload: FixtureBytes,
    seq: u64,
    pubkey: [u8; 32],
    signature: [u8; 64],
}

impl<'de> Deserialize<'de> for ClockShares {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct SharesVisitor;

        impl<'de> Visitor<'de> for SharesVisitor {
            type Value = ClockShares;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "at most {FIXTURE_ROSTER_SIZE} Clock signature shares")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let len = seq
                    .size_hint()
                    .ok_or_else(|| de::Error::custom("missing Clock share array length"))?;
                if len > FIXTURE_ROSTER_SIZE {
                    return Err(de::Error::invalid_length(len, &self));
                }
                let mut shares = Vec::with_capacity(len);
                for i in 0..len {
                    shares.push(
                        seq.next_element()?
                            .ok_or_else(|| de::Error::invalid_length(i, &self))?,
                    );
                }
                Ok(ClockShares(shares))
            }
        }

        de.deserialize_seq(SharesVisitor)
    }
}

impl FundedWithdrawRequest {
    pub(super) fn encode_payload(&self) -> Result<FixtureBytes, ExecError> {
        if self.shares.0.len() > FIXTURE_ROSTER_SIZE {
            return Err(ExecError::DecodeError("too many Clock shares".into()));
        }
        rmp_serde::to_vec(self)
            .map(FixtureBytes)
            .map_err(|err| ExecError::InternalError(err.to_string()))
    }

    #[cfg(test)]
    pub(super) fn sign(
        &self,
        chain_id: ProofChainId,
        seq: u64,
        key: &SigningKey,
    ) -> Result<FixtureBytes, ExecError> {
        let payload = self.encode_payload()?;
        sign_and_encode_payload(chain_id.as_bytes(), FIXTURE_TAG, &payload, seq, key)
            .map(FixtureBytes)
    }

    pub(super) fn decode_canonical(
        bytes: &[u8],
    ) -> Result<CanonicalFundedWithdrawRequest, ExecError> {
        let envelope = decode_tx_raw(bytes)?;
        if envelope.action_type != FIXTURE_TAG {
            return Err(ExecError::DecodeError(
                "not a funded withdrawal fixture".into(),
            ));
        }
        let TxSigner::InlineEd25519 { pubkey, signature } = envelope.signer else {
            return Err(ExecError::DecodeError(
                "the funded fixture requires an inline Ed25519 key".into(),
            ));
        };
        let canonical = encode_signed_tx_raw(
            FIXTURE_TAG,
            &envelope.payload,
            envelope.seq,
            &pubkey,
            &signature,
        )?;
        if canonical != bytes {
            return Err(ExecError::DecodeError("noncanonical envelope".into()));
        }
        let action: Self = rmp_serde::from_slice(&envelope.payload)
            .map_err(|err| ExecError::DecodeError(err.to_string()))?;
        if action.encode_payload()?.0 != envelope.payload {
            return Err(ExecError::DecodeError(
                "noncanonical funded withdrawal payload".into(),
            ));
        }
        Ok(CanonicalFundedWithdrawRequest {
            action,
            payload: FixtureBytes(envelope.payload),
            seq: envelope.seq,
            pubkey,
            signature,
        })
    }

    /// Check framing and identify the envelope signer without authorizing the debit.
    #[cfg(test)]
    pub(super) fn decode_signed(
        bytes: &[u8],
        chain_id: ProofChainId,
    ) -> Result<SignedFundedWithdrawRequest, ExecError> {
        Self::decode_canonical(bytes)?.verify(chain_id)
    }
}

impl CanonicalFundedWithdrawRequest {
    pub(super) fn verify(
        self,
        chain_id: ProofChainId,
    ) -> Result<SignedFundedWithdrawRequest, ExecError> {
        verify_signature(
            chain_id.as_bytes(),
            &self.pubkey,
            &self.signature,
            FIXTURE_TAG,
            self.seq,
            &self.payload,
        )?;
        Ok(SignedFundedWithdrawRequest {
            action: self.action,
            signer: OwnerAddress::new(pubkey_to_owner(&self.pubkey)),
            seq: self.seq,
        })
    }
}
