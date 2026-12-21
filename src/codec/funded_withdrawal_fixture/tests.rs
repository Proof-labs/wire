#![allow(clippy::expect_used, reason = "fixtures assert named invariants")]

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::bridge::ids::{DeploymentId, SolanaBlockhash, SolanaClockDigest, SolanaGenesisHash};
use crate::bridge::{RegistryEpoch, Slot, UnixSeconds};

use super::funded_withdrawal_fixture::*;
use super::{
    canonical_action_type, decode_tx, decode_tx_raw, encode_signed_tx_raw, sign_and_encode_payload,
    sign_and_encode_with_chain, Action, ActionType, TxSigner,
};
use crate::bridge::clock_observation::ClockObservation;
use crate::bridge::ids::ProofChainId;
use crate::crypto::pubkey_to_owner;
use crate::query_v2::GenesisFingerprint;
use crate::types::{OperatorKey, OperatorSignature, WithdrawRequest};

const CHAIN: ProofChainId = ProofChainId::new([21; 32]);
const GENESIS: GenesisFingerprint = GenesisFingerprint([20; 32]);
const NONCE: u64 = 42;

fn owner_key() -> SigningKey {
    SigningKey::from_bytes(&[11; 32])
}

fn request(roster: &[u8]) -> FundedWithdrawRequest {
    let key = owner_key();
    let observation = ClockObservation {
        chain_id: CHAIN,
        solana_genesis_hash: SolanaGenesisHash::new([22; 32]),
        deployment_id: DeploymentId::new([23; 32]),
        finalized_blockhash: SolanaBlockhash::new([24; 32]),
        clock_digest: SolanaClockDigest::new([25; 32]),
        finalized_slot: Slot::new(1000),
        unix_timestamp: UnixSeconds::new(1_700_000_000),
        registry_epoch: RegistryEpoch::new(3),
    };
    let shares = roster
        .iter()
        .map(|&seed| {
            let signer = SigningKey::from_bytes(&[seed; 32]);
            ClockShare {
                signer: OperatorKey::new(signer.verifying_key().to_bytes()),
                signature: OperatorSignature::new(
                    signer
                        .sign(&observation.withdrawal_signing_bytes(GENESIS))
                        .to_bytes(),
                ),
            }
        })
        .collect();
    FundedWithdrawRequest {
        request: WithdrawRequest {
            owner: pubkey_to_owner(key.verifying_key().as_bytes()),
            amount: 50_000_000,
            solana_destination: [26; 32],
        },
        observation,
        shares: ClockShares(shares),
    }
}

fn sign_raw(payload: &[u8]) -> Vec<u8> {
    sign_and_encode_payload(CHAIN.as_bytes(), FIXTURE_TAG, payload, NONCE, &owner_key())
        .expect("fixture envelope encodes")
}

#[test]
fn owner_and_operators_sign_one_common_bank() {
    let action = request(&[1, 2, 3, 4]);
    let signed = action
        .sign(CHAIN, NONCE, &owner_key())
        .expect("owner signs action");
    let verified = FundedWithdrawRequest::decode_signed(&signed, CHAIN)
        .expect("canonical owner-signed action decodes");
    assert_eq!(verified.signer.as_bytes(), &action.request.owner);
    assert_eq!(verified.seq, NONCE);
    let decoded = verified.action;
    assert_eq!(decoded.request.owner, action.request.owner);
    assert_eq!(decoded.request.amount, action.request.amount);
    assert_eq!(
        decoded.request.solana_destination,
        action.request.solana_destination
    );
    assert_eq!(decoded.observation, action.observation);
    assert_eq!(decoded.shares.0.len(), FIXTURE_ROSTER_SIZE);
    for share in decoded.shares.0 {
        let key = VerifyingKey::from_bytes(share.signer.as_bytes()).expect("fixture operator key");
        let sig = Signature::from_bytes(share.signature.as_bytes());
        key.verify_strict(&decoded.observation.withdrawal_signing_bytes(GENESIS), &sig)
            .expect("operator signed the shared Clock observation");
        let another_bank = ClockObservation {
            finalized_blockhash: SolanaBlockhash::new([27; 32]),
            ..decoded.observation
        };
        assert!(key
            .verify_strict(&another_bank.withdrawal_signing_bytes(GENESIS), &sig)
            .is_err());
    }
}

#[test]
fn refuses_wrong_chain_and_payload_tampering() -> Result<(), &'static str> {
    let mut action = request(&[1, 2, 3]);
    let signed = action
        .sign(CHAIN, NONCE, &owner_key())
        .expect("owner signs action");
    assert!(FundedWithdrawRequest::decode_signed(&signed, ProofChainId::new([9; 32])).is_err());

    let envelope = decode_tx_raw(&signed).expect("fixture envelope decodes");
    let TxSigner::InlineEd25519 { pubkey, signature } = envelope.signer else {
        return Err("the offline fixture must use an inline Ed25519 key");
    };
    action.request.amount = 60_000_000;
    let tampered = encode_signed_tx_raw(
        FIXTURE_TAG,
        &action.encode_payload().expect("changed payload encodes"),
        NONCE,
        &pubkey,
        &signature,
    )
    .expect("tampered envelope encodes");
    assert!(FundedWithdrawRequest::decode_signed(&tampered, CHAIN).is_err());
    Ok(())
}

#[test]
fn refuses_oversized_shares_before_decoding_a_share() {
    // A bare array32 header, with no entries to read.
    let oversized_shares = [0xdd, 0xff, 0xff, 0xff, 0xff];
    let error = rmp_serde::from_slice::<ClockShares>(&oversized_shares)
        .expect_err("share length must fail before reading an entry");
    assert!(error.to_string().contains("invalid length"), "{error}");

    let action = request(&[1, 2, 3, 4, 5]);
    assert!(action.encode_payload().is_err());
    let oversized_payload =
        rmp_serde::to_vec(&action).expect("serialize unbounded payload for test");
    assert!(FundedWithdrawRequest::decode_signed(&sign_raw(&oversized_payload), CHAIN).is_err());
}

#[test]
fn refuses_noncanonical_framing_even_with_the_owner_signature() {
    let action = request(&[1, 2, 3]);
    let payload = action.encode_payload().expect("fixture payload encodes");
    let mut trailing_payload = payload.0.clone();
    trailing_payload.push(0xc0);
    let map_payload =
        rmp_serde::to_vec_named(&action).expect("fixture payload can be encoded as maps");
    for malformed in [trailing_payload, map_payload] {
        assert!(FundedWithdrawRequest::decode_signed(&sign_raw(&malformed), CHAIN).is_err());
    }

    let signed = sign_raw(&payload);
    let (&array_header, body) = signed.split_first().expect("envelope has an array header");
    let wide_array = [&[0xdc, 0, array_header & 0x0f][..], body].concat();
    let mut trailing_envelope = signed.clone();
    trailing_envelope.push(0xc0);
    for malformed in [wide_array, trailing_envelope] {
        assert!(FundedWithdrawRequest::decode_signed(&malformed, CHAIN).is_err());
    }
}

#[test]
fn fixture_has_no_public_action_and_legacy_withdrawal_still_decodes() {
    let action = request(&[1, 2, 3]);
    let funded = action
        .sign(CHAIN, NONCE, &owner_key())
        .expect("owner signs fixture");
    assert!(ActionType::try_from(FIXTURE_TAG).is_err());
    assert!(decode_tx(&funded).is_err());
    assert_eq!(canonical_action_type(&funded), None);

    let legacy = sign_and_encode_with_chain(
        CHAIN.as_bytes(),
        &Action::WithdrawRequest(action.request),
        NONCE,
        &owner_key(),
    )
    .expect("legacy withdrawal still signs");
    assert_eq!(
        canonical_action_type(&legacy),
        Some(ActionType::WithdrawRequest)
    );
    assert!(FundedWithdrawRequest::decode_signed(&legacy, CHAIN).is_err());
}
