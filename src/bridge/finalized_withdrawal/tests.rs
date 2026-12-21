use super::layout as L;
use crate::bridge::{
    DeploymentId, FinalizedWithdrawalEvidenceError as Error, FinalizedWithdrawalEvidenceV1,
    FinalizedWithdrawalKind, RegistryEpoch, Slot, SolanaPubkey, WithdrawalAuthorizationDigest,
    WithdrawalId,
};

const TERMINAL_STATES: [FinalizedWithdrawalKind; 2] = [
    FinalizedWithdrawalKind::Paid,
    FinalizedWithdrawalKind::Cancelled,
];
const GOLDEN_SLOT: Slot = Slot::new(0x8192_93a4_b5c6_d7e8);

fn golden_authorization_digest() -> WithdrawalAuthorizationDigest {
    WithdrawalAuthorizationDigest::new(std::array::from_fn(|i| 64 | i as u8))
}

fn construct_evidence(
    terminal_state: FinalizedWithdrawalKind,
    terminal_slot: Slot,
    authorization_digest: WithdrawalAuthorizationDigest,
) -> Result<FinalizedWithdrawalEvidenceV1, Error> {
    FinalizedWithdrawalEvidenceV1::new(
        SolanaPubkey::new(std::array::from_fn(|i| i as u8)),
        DeploymentId::new(std::array::from_fn(|i| 32 | i as u8)),
        WithdrawalId::new(0x0102_0304_0506_0708),
        authorization_digest,
        terminal_slot,
        terminal_state,
    )
}

fn evidence(terminal_state: FinalizedWithdrawalKind) -> FinalizedWithdrawalEvidenceV1 {
    construct_evidence(terminal_state, GOLDEN_SLOT, golden_authorization_digest())
        .expect("the golden evidence has a nonzero terminal slot and authorization digest")
}

// Independent byte vector: no production layout offsets or discriminants.
fn golden_bytes(discriminant: u8) -> Vec<u8> {
    let mut bytes = b"bridge.finalized-withdrawal.v1".to_vec();
    bytes.resize(32, 0);
    bytes.extend(0..32);
    bytes.extend(32..64);
    bytes.extend([8, 7, 6, 5, 4, 3, 2, 1]);
    bytes.extend(64..96);
    bytes.extend([0xe8, 0xd7, 0xc6, 0xb5, 0xa4, 0x93, 0x92, 0x81]);
    bytes.push(discriminant);
    bytes
}

#[test]
fn vote_message_matches_the_golden_preimage() {
    let mut expected = b"proof.bridge.terminal-quorum.v1".to_vec();
    expected.extend(96..128);
    expected.extend([0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18]);
    expected.extend([0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28]);
    expected.extend(golden_bytes(1));

    let chain_id = std::array::from_fn(|i| 96 | i as u8);
    let message = evidence(FinalizedWithdrawalKind::Paid).vote_message(
        &chain_id,
        RegistryEpoch::new(0x1112_1314_1516_1718),
        0x2122_2324_2526_2728,
    );
    assert_eq!(message.as_slice(), expected);
}

#[test]
fn paid_and_cancelled_match_golden_encodings() {
    for terminal_state in TERMINAL_STATES {
        let value = evidence(terminal_state);
        let expected = golden_bytes(match terminal_state {
            FinalizedWithdrawalKind::Paid => 1,
            FinalizedWithdrawalKind::Cancelled => 2,
        });
        assert_eq!(value.encode().as_slice(), expected);
        let decoded = FinalizedWithdrawalEvidenceV1::decode(&expected)
            .expect("the golden bytes are valid finalized withdrawal evidence");
        assert_eq!(decoded, value);
        assert_eq!(
            decoded.program_id().as_bytes().as_slice(),
            &expected[L::PROGRAM_ID..L::DEPLOYMENT_ID]
        );
        assert_eq!(
            decoded.deployment_id().as_bytes().as_slice(),
            &expected[L::DEPLOYMENT_ID..L::WITHDRAWAL_ID]
        );
        assert_eq!(
            decoded.withdrawal_id(),
            WithdrawalId::new(0x0102_0304_0506_0708)
        );
        assert_eq!(
            decoded.authorization_digest(),
            golden_authorization_digest()
        );
        assert_eq!(decoded.terminal_slot(), GOLDEN_SLOT);
        assert_eq!(decoded.terminal_state(), terminal_state);
    }
}

#[cfg(feature = "full")]
#[test]
fn authorization_digest_uses_the_fixed_array_messagepack_shape() {
    let bytes = [0x5au8; 32];
    let digest = WithdrawalAuthorizationDigest::new(bytes);
    let encoded = rmp_serde::to_vec(&digest).expect("digest encodes as MessagePack");
    assert_eq!(
        encoded,
        rmp_serde::to_vec(&bytes).expect("fixed array encodes as MessagePack"),
    );
    assert_eq!(
        rmp_serde::from_slice::<WithdrawalAuthorizationDigest>(&encoded)
            .expect("fixed array decodes as a digest"),
        digest,
    );
}

#[cfg(feature = "rust-crypto")]
#[test]
fn paid_and_cancelled_match_golden_digests() {
    use crate::bridge::{Hasher, RustCrypto};

    for terminal_state in TERMINAL_STATES {
        let (discriminant, frozen_hex) = match terminal_state {
            FinalizedWithdrawalKind::Paid => (
                1,
                "39676c6447155c4462a79ae41cbed8d2f9e8fee69b5aff117760042ac13b87ad",
            ),
            FinalizedWithdrawalKind::Cancelled => (
                2,
                "520238fd3c5cc3d00bb17a87a277bc00e98b5dc09b3167f3bc219abab562c3b7",
            ),
        };
        let expected = RustCrypto::sha256(&[&golden_bytes(discriminant)]);
        assert_eq!(hex::encode(expected), frozen_hex);
        assert_eq!(
            evidence(terminal_state).digest::<RustCrypto>().as_bytes(),
            &expected
        );
    }
}

#[test]
fn rejects_truncation_and_trailing_metadata() {
    let mut bytes = golden_bytes(1);
    for actual in 0..bytes.len() {
        assert_eq!(
            FinalizedWithdrawalEvidenceV1::decode(&bytes[..actual]),
            Err(Error::WrongLength { actual }),
        );
    }
    const FIRST_TRAILING_LEN: usize = FinalizedWithdrawalEvidenceV1::ENCODED_LEN + 1;
    bytes.extend([0x11; 64]);
    for actual in FIRST_TRAILING_LEN..=bytes.len() {
        assert_eq!(
            FinalizedWithdrawalEvidenceV1::decode(&bytes[..actual]),
            Err(Error::WrongLength { actual }),
        );
    }
}

#[test]
fn rejects_other_domains_and_noncanonical_padding() {
    use crate::bridge::domains::{DEPOSIT_SWEEP, WITHDRAWAL, WITHDRAWAL_RECEIPT};

    let mut bytes = golden_bytes(1);
    for actual in [WITHDRAWAL_RECEIPT, DEPOSIT_SWEEP, WITHDRAWAL] {
        bytes[L::DOMAIN..L::PROGRAM_ID].copy_from_slice(&actual);
        assert_eq!(
            FinalizedWithdrawalEvidenceV1::decode(&bytes),
            Err(Error::WrongDomain { actual }),
        );
    }
    let mut actual = FinalizedWithdrawalEvidenceV1::DOMAIN;
    const LAST_DOMAIN_BYTE: usize = L::PROGRAM_ID - 1;
    actual[LAST_DOMAIN_BYTE] = 1;
    bytes[L::DOMAIN..L::PROGRAM_ID].copy_from_slice(&actual);
    assert_eq!(
        FinalizedWithdrawalEvidenceV1::decode(&bytes),
        Err(Error::WrongDomain { actual }),
    );
}

#[test]
fn rejects_every_terminal_state_except_paid_and_cancelled() {
    for discriminant in (0..=u8::MAX).filter(|byte| !matches!(byte, 1 | 2)) {
        assert_eq!(
            FinalizedWithdrawalEvidenceV1::decode(&golden_bytes(discriminant)),
            Err(Error::UnknownTerminalState { discriminant }),
        );
    }
}

#[test]
fn rejects_a_zero_terminal_slot() {
    for terminal_state in TERMINAL_STATES {
        assert_eq!(
            construct_evidence(terminal_state, Slot::new(0), golden_authorization_digest()),
            Err(Error::ZeroTerminalSlot),
        );
        let mut bytes = evidence(terminal_state).encode();
        bytes[L::TERMINAL_SLOT..L::TERMINAL_STATE].fill(0);
        assert_eq!(
            FinalizedWithdrawalEvidenceV1::decode(&bytes),
            Err(Error::ZeroTerminalSlot),
        );
    }
}

#[test]
fn rejects_an_all_zero_authorization_digest() {
    for terminal_state in TERMINAL_STATES {
        assert_eq!(
            construct_evidence(
                terminal_state,
                GOLDEN_SLOT,
                WithdrawalAuthorizationDigest::new([0; 32])
            ),
            Err(Error::ZeroAuthorizationDigest),
        );
        let mut bytes = evidence(terminal_state).encode();
        bytes[L::AUTHORIZATION_DIGEST..L::TERMINAL_SLOT].fill(0);
        assert_eq!(
            FinalizedWithdrawalEvidenceV1::decode(&bytes),
            Err(Error::ZeroAuthorizationDigest),
        );
    }
}

#[test]
fn accepted_boundary_values_round_trip() {
    let mut one_bit = [0; 32];
    one_bit[31] = 1;
    let authorization_digest = WithdrawalAuthorizationDigest::new(one_bit);
    for terminal_state in TERMINAL_STATES {
        for terminal_slot in [Slot::new(1), Slot::new(u64::MAX)] {
            let value = construct_evidence(terminal_state, terminal_slot, authorization_digest)
                .expect("the full nonzero slot range and a one-bit digest are valid");
            assert_eq!(
                FinalizedWithdrawalEvidenceV1::decode(&value.encode()),
                Ok(value)
            );
        }
    }
}

#[test]
fn wire_bridge_domains_do_not_collide_with_each_other_or_the_bridge_snapshot() {
    use crate::bridge::domains::{
        CLOCK_OBSERVATION, DEPOSIT_SWEEP, FINALIZED_WITHDRAWAL, HOT_WITHDRAWAL_REQUEST, WITHDRAWAL,
        WITHDRAWAL_CLOCK, WITHDRAWAL_EXCLUSION, WITHDRAWAL_RECEIPT, WITHDRAWAL_V2,
    };
    use std::collections::BTreeSet;

    // Proof-labs/bridge at 02b5f6792a88c92b0ab419de5cf93e3f9b7205d9:
    // bridge-core/src/{deposit,payload}.rs, excluding re-exports from proof-wire.
    // This snapshot does not track later Bridge changes.
    const BRIDGE_CORE_TAGS: [&[u8]; 7] = [
        b"bridge.attested-root.v1",
        b"bridge.deposit-receipt.v1",
        b"bridge.deposit.v1",
        b"bridge.deployment.v1",
        b"bridge.escape-rebind.v1",
        b"bridge.signer-key-table.v1",
        b"bridge.signer-set.v1",
    ];

    let tags = [
        DEPOSIT_SWEEP,
        FINALIZED_WITHDRAWAL,
        WITHDRAWAL,
        WITHDRAWAL_EXCLUSION,
        WITHDRAWAL_RECEIPT,
        HOT_WITHDRAWAL_REQUEST,
        WITHDRAWAL_V2,
        CLOCK_OBSERVATION,
        WITHDRAWAL_CLOCK,
    ];
    let mut unique = BTreeSet::from(tags);
    assert_eq!(unique.len(), tags.len());
    for tag in BRIDGE_CORE_TAGS {
        let mut padded = [0; 32];
        padded
            .get_mut(..tag.len())
            .expect("a Bridge domain fits the 32-byte field")
            .copy_from_slice(tag);
        assert!(unique.insert(padded), "duplicate domain: {tag:?}");
    }
}

#[cfg(feature = "bridge")]
#[test]
fn bridge_terminal_state_converts_with_the_same_wire_tag() {
    use crate::bridge::TerminalState;
    for state in [TerminalState::Paid, TerminalState::Cancelled] {
        assert_eq!(
            FinalizedWithdrawalKind::from(state).to_wire(),
            state.to_wire()
        );
    }
}
