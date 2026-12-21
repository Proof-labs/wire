use super::*;

/// 32 consecutive byte values from `start`, so the vector pins byte order
/// inside every hash field.
fn run(start: u8) -> [u8; 32] {
    std::array::from_fn(|offset| {
        let offset = u8::try_from(offset).expect("a 32-byte field offset fits u8");
        start.wrapping_add(offset)
    })
}

fn observation() -> ClockObservation {
    ClockObservation {
        chain_id: ProofChainId::new(run(0x00)),
        solana_genesis_hash: SolanaGenesisHash::new(run(0x20)),
        deployment_id: DeploymentId::new(run(0x40)),
        finalized_blockhash: SolanaBlockhash::new(run(0x60)),
        clock_digest: SolanaClockDigest::new(run(0x80)),
        finalized_slot: Slot::new(0x0102_0304_0506_0708),
        unix_timestamp: UnixSeconds::new(-1_800_000_000),
        registry_epoch: RegistryEpoch::new(0x0a0b_0c0d_0e0f_1011),
    }
}

// Regenerate independently with Python's struct:
// run = lambda start: bytes(range(start, start + 32))
// print(struct.pack("<32s32s32s32s32s32sQqQ", b"bridge.clock-observation.v1",
//                   run(0x00), run(0x20), run(0x40), run(0x60), run(0x80),
//                   0x0102030405060708, -1_800_000_000, 0x0a0b0c0d0e0f1011).hex())
const GOLDEN_HEX: &str = concat!(
    "6272696467652e636c6f636b2d6f62736572766174696f6e2e76310000000000",
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
    "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
    "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f",
    "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
    "0807060504030201002eb694ffffffff11100f0e0d0c0b0a",
);

#[test]
fn canonical_bytes_match_the_golden_vector() {
    let golden = hex::decode(GOLDEN_HEX).expect("golden wire bytes are valid hex");
    assert_eq!(observation().encode().as_slice(), golden);
}

/// The bytes an operator signs for a funded debit: its own domain, then the
/// Proof genesis fingerprint, then the observation.
#[test]
fn withdrawal_signing_bytes_match_the_golden_vector() {
    let mut golden = b"bridge.withdrawal-clock.v1\0\0\0\0\0\0".to_vec();
    golden.extend_from_slice(&run(0xa0));
    golden.extend(hex::decode(GOLDEN_HEX).expect("golden wire bytes are valid hex"));
    let signed = observation().withdrawal_signing_bytes(GenesisFingerprint(run(0xa0)));
    assert_eq!(signed.as_slice(), golden);
}

#[cfg(feature = "full")]
mod withdrawal_payloads {
    use super::*;
    use crate::codec::{decode_tx, sign_and_encode_payload, Action, ActionType};
    use crate::order_lists::EntryList;
    use crate::types::{
        AdminAction, AdminActionType, ExecError, MicroUsdc, OperatorKey, OwnerAddress,
        SolanaPubkey, WithdrawalPolicy,
    };
    use core::num::NonZeroU64;
    use ed25519_dalek::SigningKey;

    fn request() -> RequestFundedWithdrawal {
        let shares = (1_u8..=4)
            .map(|index| WithdrawalClockShare {
                signer: OperatorKey::new([index; 32]),
                signature: OperatorSignature::new([index.saturating_add(4); 64]),
            })
            .collect::<Vec<_>>();
        RequestFundedWithdrawal {
            owner: OwnerAddress::new([0xa0; 20]),
            amount: MicroUsdc::new(1_234_567),
            destination: SolanaPubkey::new(run(0xa0)),
            observation: observation(),
            shares: EntryList::try_from(shares).expect("four shares fit the request"),
        }
    }

    fn decode_request(payload: &[u8]) -> Result<Action, ExecError> {
        let envelope = sign_and_encode_payload(
            &[1; 32],
            ActionType::RequestFundedWithdrawal as u8,
            payload,
            1,
            &SigningKey::from_bytes(&[7; 32]),
        )?;
        Ok(decode_tx(&envelope)?.action)
    }

    // To regenerate a vector after a deliberate wire change, rerun its test
    // and copy the encoded hex (the assertion's left operand).
    #[test]
    fn funded_request_payload_matches_the_frozen_vector() {
        let request = request();
        let payload = rmp_serde::to_vec(&request).expect("funded request encodes");
        assert_eq!(
            hex::encode(&payload),
            include_str!("../../../vectors/request_funded_withdrawal.hex").trim()
        );
        assert!(matches!(
            decode_request(&payload).expect("four shares decode under the registered action"),
            Action::RequestFundedWithdrawal(decoded) if decoded == request
        ));
    }

    #[test]
    fn funded_request_refuses_more_than_four_shares_at_decode() {
        let mut request = request();
        let mut shares = request.shares.as_slice().to_vec();
        shares.push(WithdrawalClockShare {
            signer: OperatorKey::new([9; 32]),
            signature: OperatorSignature::new([10; 64]),
        });
        request.shares = EntryList::try_from(shares).expect("five shares fit the generic list");
        let payload = rmp_serde::to_vec(&request).expect("the over-limit fixture encodes");
        assert!(matches!(
            decode_request(&payload),
            Err(ExecError::DecodeError(_))
        ));
    }

    #[test]
    fn funded_policy_payload_matches_the_frozen_vector() {
        let policy = AdminAction::SetFundedWithdrawalPolicy(SetFundedWithdrawalPolicy {
            deployment: DeploymentId::new(run(0x10)),
            registry_epoch: RegistryEpoch::new(7),
            program: SolanaPubkey::new(run(0x30)),
            proof_genesis: GenesisFingerprint(run(0x50)),
            solana_genesis: SolanaGenesisHash::new(run(0x70)),
            bridge_minimum: MicroUsdc::new(1_000_000),
            withdrawal: WithdrawalPolicy {
                fee_micro_usdc: 2_000_000,
                min_withdrawal_micro_usdc: 3_000_000,
            },
            max_age_seconds: 60,
            max_future_skew_seconds: 5,
            admission_budget_seconds: NonZeroU64::MIN.saturating_add(899),
        });
        let payload = rmp_serde::to_vec(&policy).expect("funded policy encodes");
        assert_eq!(
            hex::encode(&payload),
            include_str!("../../../vectors/set_funded_withdrawal_policy.hex").trim()
        );
        let decoded: AdminAction = rmp_serde::from_slice(&payload).expect("funded policy decodes");
        assert_eq!(
            decoded.action_type(),
            AdminActionType::SetFundedWithdrawalPolicy
        );
        assert_eq!(
            rmp_serde::to_vec(&decoded).expect("funded policy re-encodes"),
            payload
        );
    }
}

#[test]
fn every_field_changes_the_signed_bytes() {
    let observation = observation();
    let mutations = [
        ClockObservation {
            chain_id: ProofChainId::new([0x0d; 32]),
            ..observation
        },
        ClockObservation {
            solana_genesis_hash: SolanaGenesisHash::new([0x62; 32]),
            ..observation
        },
        ClockObservation {
            deployment_id: DeploymentId::new([0xd2; 32]),
            ..observation
        },
        ClockObservation {
            finalized_blockhash: SolanaBlockhash::new([0xb3; 32]),
            ..observation
        },
        ClockObservation {
            clock_digest: SolanaClockDigest::new([0xc4; 32]),
            ..observation
        },
        ClockObservation {
            finalized_slot: Slot::new(0x0102_0304_0506_0709),
            ..observation
        },
        ClockObservation {
            unix_timestamp: UnixSeconds::new(-2),
            ..observation
        },
        ClockObservation {
            registry_epoch: RegistryEpoch::new(5),
            ..observation
        },
    ];

    for mutation in mutations {
        assert_ne!(
            mutation.encode(),
            observation.encode(),
            "changing a field in {mutation:?} must change the signed bytes"
        );
    }
}

#[cfg(feature = "full")]
#[test]
fn signed_observation_matches_the_positional_messagepack_layout() {
    let observation = ClockObservation {
        unix_timestamp: UnixSeconds::new(-2),
        ..observation()
    };
    let signed = SignedClockObservation {
        observation,
        signature: OperatorSignature::new([0xab; 64]),
    };
    let positional = (
        run(0x00),
        run(0x20),
        run(0x40),
        run(0x60),
        run(0x80),
        0x0102_0304_0506_0708_u64,
        -2_i64,
        0x0a0b_0c0d_0e0f_1011_u64,
    );
    let bytes = rmp_serde::to_vec(&signed).expect("signed observation encodes");
    let expected = rmp_serde::to_vec(&(positional, [0xab_u8; 64].as_slice()))
        .expect("positional fixture encodes");
    assert_eq!(bytes, expected);
    assert_eq!(
        rmp_serde::from_slice::<SignedClockObservation>(&expected)
            .expect("the signed observation decodes from positional bytes"),
        signed
    );
}

#[cfg(feature = "full")]
#[test]
fn a_signature_over_the_golden_bytes_does_not_verify_for_another_observation() {
    use ed25519_dalek::{Signer, SigningKey};

    let key = SigningKey::from_bytes(&[0xd1; 32]);
    let golden = hex::decode(GOLDEN_HEX).expect("golden wire bytes are valid hex");
    let signature = key.sign(&golden);
    let observed = observation();
    assert!(key
        .verifying_key()
        .verify_strict(&observed.encode(), &signature)
        .is_ok());
    let other = ClockObservation {
        unix_timestamp: UnixSeconds::new(-1_799_999_999),
        ..observed
    };
    assert!(key
        .verifying_key()
        .verify_strict(&other.encode(), &signature)
        .is_err());
}
