use super::*;
use crate::bridge::{
    FinalizedWithdrawalEvidenceError, FinalizedWithdrawalEvidenceV1, FinalizedWithdrawalKind,
    RustCrypto, WithdrawalAuthorizationDigest,
};

const ID: u64 = 0x0102_0304_0506_0708;
const NET: u64 = 1_000_000_000_000;
const FEE: u64 = 0x0011_0000_0001;
const HEIGHT: u64 = 0x1122_3344_5566_7788;
const DEADLINE: i64 = 0x0001_2345_6789;
const EXCLUDED_UNIX: i64 = DEADLINE + 1;
const SLOT: u64 = 0x8192_93a4_b5c6_d7e8;
const EPOCH: u64 = 0x1020_3040_5060_7080;
const COMMITMENT_HEX: &str = "cdb82456e04e6d33d884d21a055aba45fbd30da54fdd6a41df303966c9d5ccd5";
const EVIDENCE_DIGEST_HEX: &str =
    "d9b5e6076016f2cd86bcb2136bc0515b3063662d6b04f17b4bbc36163c695d48";

fn request() -> WithdrawalRequestIdentity {
    WithdrawalRequestIdentity {
        program_id: SolanaPubkey::new(std::array::from_fn(|i| i as u8)),
        deployment_id: DeploymentId::new(std::array::from_fn(|i| 32 | i as u8)),
        withdrawal_id: WithdrawalId::new(ID),
        proof_owner: ProofOwner::new(std::array::from_fn(|i| 64 | i as u8)),
        destination_owner: SolanaPubkey::new(std::array::from_fn(|i| 96 | i as u8)),
        amount_micro_usdc: MicroUsdc::new(NET),
        fee_micro_usdc: MicroUsdc::new(FEE),
        debit_height: DebitHeight::new(HEIGHT).expect("fixture height is nonzero"),
        request_deadline: UnixSeconds::new(DEADLINE),
    }
}

fn marker(committed: &WithdrawalRequestIdentity) -> WithdrawalExclusionMarker {
    WithdrawalExclusionMarker {
        deployment_id: committed.deployment_id,
        withdrawal_id: committed.withdrawal_id,
        request_deadline: committed.request_deadline,
        request_commitment: committed.commitment::<RustCrypto>(),
        excluded_at_slot: Slot::new(SLOT),
        excluded_at_unix: UnixSeconds::new(EXCLUDED_UNIX),
        closing_authority: SolanaPubkey::new(std::array::from_fn(|i| 224 | i as u8)),
        hot_epoch: HotAuthorityEpoch::new(EPOCH),
    }
}

// Regenerate COMMITMENT_HEX with SHA-256 over these bytes.
fn request_preimage() -> Vec<u8> {
    [
        b"bridge.hot-withdrawal-request.v1".as_slice(),
        &(0..32).collect::<Vec<_>>(),
        &(32..64).collect::<Vec<_>>(),
        &ID.to_le_bytes(),
        &(64..84).collect::<Vec<_>>(),
        &(96..128).collect::<Vec<_>>(),
        &NET.to_le_bytes(),
        &FEE.to_le_bytes(),
        &HEIGHT.to_le_bytes(),
        &DEADLINE.to_le_bytes(),
    ]
    .concat()
}

// Regenerate EVIDENCE_DIGEST_HEX with SHA-256 over these bytes.
fn golden_bytes() -> Vec<u8> {
    let mut bytes = b"bridge.withdrawal-exclusion.v1\0\0".to_vec();
    bytes.extend(hex::decode(COMMITMENT_HEX).expect("request commitment is hex"));
    bytes.extend(SLOT.to_le_bytes());
    bytes.extend(EXCLUDED_UNIX.to_le_bytes());
    bytes.extend(224..=255);
    bytes.extend(EPOCH.to_le_bytes());
    bytes
}

fn decode(
    bytes: &[u8],
    committed: &WithdrawalRequestIdentity,
) -> Result<WithdrawalExclusionEvidenceV1, WithdrawalExclusionEvidenceError> {
    WithdrawalExclusionEvidenceV1::decode::<RustCrypto>(bytes, committed)
}

#[test]
fn request_and_exclusion_match_golden_bytes_without_attempt_inputs() {
    let committed = request();
    let commitment = committed.commitment::<RustCrypto>();
    assert_eq!(hex::encode(commitment.as_bytes()), COMMITMENT_HEX);
    assert_eq!(
        *commitment.as_bytes(),
        RustCrypto::sha256(&[&request_preimage()])
    );

    let marker = marker(&committed);
    let evidence = WithdrawalExclusionEvidenceV1::new::<RustCrypto>(&committed, marker)
        .expect("marker matches the committed request");
    let bytes = golden_bytes();
    assert_eq!(evidence.encode().as_slice(), bytes);
    let decoded = decode(&bytes, &committed).expect("golden exclusion must match committed facts");
    assert_eq!(decoded, evidence);
    assert_eq!(decoded.request(), &committed);
    assert_eq!(decoded.marker(), &marker);
    assert_eq!(decoded.encode().as_slice(), bytes);
    assert_eq!(
        hex::encode(decoded.digest::<RustCrypto>().as_bytes()),
        EVIDENCE_DIGEST_HEX
    );
}

#[test]
fn changing_each_request_fact_breaks_the_match() {
    let base = request();
    let bytes = golden_bytes();
    for other in [
        WithdrawalRequestIdentity {
            program_id: SolanaPubkey::new([0xaa; 32]),
            ..base
        },
        WithdrawalRequestIdentity {
            deployment_id: DeploymentId::new([0xaa; 32]),
            ..base
        },
        WithdrawalRequestIdentity {
            withdrawal_id: WithdrawalId::new(1),
            ..base
        },
        WithdrawalRequestIdentity {
            proof_owner: ProofOwner::new([0xaa; 20]),
            ..base
        },
        WithdrawalRequestIdentity {
            destination_owner: SolanaPubkey::new([0xaa; 32]),
            ..base
        },
        WithdrawalRequestIdentity {
            amount_micro_usdc: MicroUsdc::new(1),
            ..base
        },
        WithdrawalRequestIdentity {
            fee_micro_usdc: MicroUsdc::new(1),
            ..base
        },
        WithdrawalRequestIdentity {
            debit_height: DebitHeight::new(1).expect("height one is nonzero"),
            ..base
        },
        WithdrawalRequestIdentity {
            request_deadline: UnixSeconds::new(1),
            ..base
        },
    ] {
        let evidence = base.commitment::<RustCrypto>();
        let expected = other.commitment::<RustCrypto>();
        assert_ne!(evidence, expected, "changed facts: {other:?}");
        assert_eq!(
            decode(&bytes, &other),
            Err(WithdrawalExclusionEvidenceError::RequestCommitmentMismatch { evidence, expected }),
        );
        let other_bytes = WithdrawalExclusionEvidenceV1::new::<RustCrypto>(&other, marker(&other))
            .expect("the other marker matches its own request")
            .encode();
        assert_eq!(
            decode(&other_bytes, &base),
            Err(
                WithdrawalExclusionEvidenceError::RequestCommitmentMismatch {
                    evidence: expected,
                    expected: evidence,
                }
            ),
        );
    }
}

#[test]
fn changing_each_transition_field_changes_the_digest_but_not_the_request() {
    let committed = request();
    let base = marker(&committed);
    let evidence = WithdrawalExclusionEvidenceV1::new::<RustCrypto>(&committed, base)
        .expect("original marker matches");
    for other in [
        WithdrawalExclusionMarker {
            excluded_at_slot: Slot::new(1),
            ..base
        },
        WithdrawalExclusionMarker {
            excluded_at_unix: UnixSeconds::new(EXCLUDED_UNIX + 1),
            ..base
        },
        WithdrawalExclusionMarker {
            closing_authority: SolanaPubkey::new([0xaa; 32]),
            ..base
        },
        WithdrawalExclusionMarker {
            hot_epoch: HotAuthorityEpoch::new(0),
            ..base
        },
    ] {
        let other = WithdrawalExclusionEvidenceV1::new::<RustCrypto>(&committed, other)
            .expect("changed transition still matches the request");
        let bytes = other.encode();
        assert_eq!(decode(&bytes, &committed), Ok(other));
        assert_eq!(other.marker().request_commitment, base.request_commitment);
        assert_ne!(
            other.digest::<RustCrypto>(),
            evidence.digest::<RustCrypto>(),
            "{other:?}"
        );
    }
}

#[test]
fn rejects_wrong_width_and_noncanonical_padding() {
    use WithdrawalExclusionEvidenceError as Error;
    let committed = request();
    let mut bytes = golden_bytes();
    let width = bytes.len();
    bytes.extend([0x11; 64]);
    for actual in (0..=bytes.len()).filter(|&len| len != width) {
        assert_eq!(
            decode(&bytes[..actual], &committed),
            Err(Error::WrongLength { actual })
        );
    }

    let mut actual = WithdrawalExclusionEvidenceV1::DOMAIN;
    actual[31] = 1;
    bytes[..32].copy_from_slice(&actual);
    assert_eq!(
        decode(&bytes[..width], &committed),
        Err(Error::WrongDomain { actual })
    );
    let actual = WithdrawalRequestIdentity::DOMAIN;
    bytes[..32].copy_from_slice(&actual);
    assert_eq!(
        decode(&bytes[..width], &committed),
        Err(Error::WrongDomain { actual })
    );
}

#[test]
fn rejects_unset_transition_fields_and_a_replaced_commitment() {
    use WithdrawalExclusionEvidenceError as Error;
    let committed = request();
    let mut bytes = golden_bytes();
    bytes[64..72].fill(0);
    assert_eq!(decode(&bytes, &committed), Err(Error::ZeroExclusionSlot));
    let mut bytes = golden_bytes();
    bytes[80..112].fill(0);
    assert_eq!(decode(&bytes, &committed), Err(Error::ZeroClosingAuthority));
    let mut bytes = golden_bytes();
    bytes[32..64].fill(0);
    assert_eq!(
        decode(&bytes, &committed),
        Err(Error::ZeroRequestCommitment)
    );

    let mut bytes = golden_bytes();
    let mut digest = *committed.commitment::<RustCrypto>().as_bytes();
    digest[0] ^= 1;
    bytes[32..64].copy_from_slice(&digest);
    assert_eq!(
        decode(&bytes, &committed),
        Err(Error::RequestCommitmentMismatch {
            evidence: WithdrawalRequestCommitment::new(digest),
            expected: committed.commitment::<RustCrypto>(),
        }),
    );
}

#[test]
fn rejects_exclusion_at_or_before_deadline_in_constructor_and_decoder() {
    use WithdrawalExclusionEvidenceError as Error;
    let committed = request();
    for timestamp in [DEADLINE - 1, DEADLINE, i64::MIN] {
        let excluded_at = UnixSeconds::new(timestamp);
        let expected = Err(Error::NotAfterRequestDeadline {
            excluded_at,
            deadline: committed.request_deadline,
        });
        let marker = WithdrawalExclusionMarker {
            excluded_at_unix: excluded_at,
            ..marker(&committed)
        };
        assert_eq!(
            WithdrawalExclusionEvidenceV1::new::<RustCrypto>(&committed, marker),
            expected
        );
        let mut bytes = golden_bytes();
        bytes[72..80].copy_from_slice(&timestamp.to_le_bytes());
        assert_eq!(decode(&bytes, &committed), expected);
    }
}

#[test]
fn rejects_mismatched_marker_header_and_deadline_even_with_the_right_commitment() {
    use WithdrawalExclusionEvidenceError as Error;
    let committed = request();
    let original = marker(&committed);
    let deployment_id = DeploymentId::new([0xaa; 32]);
    let withdrawal_id = WithdrawalId::new(1);
    let request_deadline = UnixSeconds::new(DEADLINE - 1);
    struct Case {
        marker: WithdrawalExclusionMarker,
        error: Error,
    }
    for case in [
        Case {
            marker: WithdrawalExclusionMarker {
                deployment_id,
                ..original
            },
            error: Error::DeploymentMismatch {
                marker: deployment_id,
                expected: original.deployment_id,
            },
        },
        Case {
            marker: WithdrawalExclusionMarker {
                withdrawal_id,
                ..original
            },
            error: Error::WithdrawalIdMismatch {
                marker: withdrawal_id,
                expected: original.withdrawal_id,
            },
        },
        Case {
            marker: WithdrawalExclusionMarker {
                request_deadline,
                ..original
            },
            error: Error::RequestDeadlineMismatch {
                marker: request_deadline,
                expected: original.request_deadline,
            },
        },
    ] {
        assert_eq!(
            WithdrawalExclusionEvidenceV1::new::<RustCrypto>(&committed, case.marker),
            Err(case.error),
        );
    }
}

#[test]
fn negative_unix_seconds_round_trip_when_exclusion_is_after_the_deadline() {
    let committed = WithdrawalRequestIdentity {
        request_deadline: UnixSeconds::new(i64::MIN),
        ..request()
    };
    let marker = WithdrawalExclusionMarker {
        excluded_at_unix: UnixSeconds::new(i64::MIN + 1),
        ..marker(&committed)
    };
    let evidence = WithdrawalExclusionEvidenceV1::new::<RustCrypto>(&committed, marker)
        .expect("signed Unix timestamp is after the signed deadline");
    assert_eq!(decode(&evidence.encode(), &committed), Ok(evidence));
}

#[test]
fn paid_and_cancelled_use_a_different_width_and_domain() {
    let committed = request();
    let exclusion = golden_bytes();
    let finalized_width = FinalizedWithdrawalEvidenceV1::ENCODED_LEN;
    assert_eq!(
        FinalizedWithdrawalEvidenceV1::decode(&exclusion),
        Err(FinalizedWithdrawalEvidenceError::WrongLength {
            actual: exclusion.len()
        }),
    );
    let mut padded = exclusion;
    padded.resize(finalized_width, 0);
    assert_eq!(
        FinalizedWithdrawalEvidenceV1::decode(&padded),
        Err(FinalizedWithdrawalEvidenceError::WrongDomain {
            actual: WithdrawalExclusionEvidenceV1::DOMAIN,
        }),
    );
    for kind in [
        FinalizedWithdrawalKind::Paid,
        FinalizedWithdrawalKind::Cancelled,
    ] {
        let terminal = FinalizedWithdrawalEvidenceV1::new(
            committed.program_id,
            committed.deployment_id,
            committed.withdrawal_id,
            WithdrawalAuthorizationDigest::new([0xaa; 32]),
            Slot::new(SLOT),
            kind,
        )
        .expect("terminal evidence has a nonzero slot and authorization digest");
        let bytes = terminal.encode();
        assert_eq!(FinalizedWithdrawalEvidenceV1::decode(&bytes), Ok(terminal));
        assert_eq!(
            decode(&bytes, &committed),
            Err(WithdrawalExclusionEvidenceError::WrongLength {
                actual: finalized_width
            }),
        );
        assert_eq!(
            decode(
                &bytes[..WithdrawalExclusionEvidenceV1::ENCODED_LEN],
                &committed
            ),
            Err(WithdrawalExclusionEvidenceError::WrongDomain {
                actual: FinalizedWithdrawalEvidenceV1::DOMAIN,
            }),
        );
    }
}
