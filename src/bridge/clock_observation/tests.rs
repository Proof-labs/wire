use super::*;

fn observation() -> ClockObservation {
    ClockObservation {
        chain_id: ProofChainId::new([0x0c; 32]),
        solana_genesis_hash: SolanaGenesisHash::new([0x61; 32]),
        deployment_id: DeploymentId::new([0xd1; 32]),
        finalized_blockhash: SolanaBlockhash::new([0xb2; 32]),
        finalized_slot: Slot::new(0x0102_0304_0506_0708),
        unix_timestamp: UnixSeconds::new(1_800_000_000),
        registry_epoch: RegistryEpoch::new(4),
    }
}

// Regenerate independently with Python's struct:
// print(struct.pack("<32s32s32s32s32sQqQ", b"bridge.clock-observation.v1",
//                   b"\x0c"*32, b"\x61"*32, b"\xd1"*32, b"\xb2"*32,
//                   0x0102030405060708, 1_800_000_000, 4).hex())
const GOLDEN_HEX: &str = concat!(
    "6272696467652e636c6f636b2d6f62736572766174696f6e2e76310000000000",
    "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c",
    "6161616161616161616161616161616161616161616161616161616161616161",
    "d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1",
    "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2",
    "080706050403020100d2496b000000000400000000000000",
);

#[test]
fn canonical_bytes_match_the_golden_vector() {
    let golden = hex::decode(GOLDEN_HEX).expect("golden wire bytes are valid hex");
    assert_eq!(observation().encode().as_slice(), golden);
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
        [0x0c_u8; 32],
        [0x61_u8; 32],
        [0xd1_u8; 32],
        [0xb2_u8; 32],
        0x0102_0304_0506_0708_u64,
        -2_i64,
        4_u64,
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
        unix_timestamp: UnixSeconds::new(1_800_000_001),
        ..observed
    };
    assert!(key
        .verifying_key()
        .verify_strict(&other.encode(), &signature)
        .is_err());
}
