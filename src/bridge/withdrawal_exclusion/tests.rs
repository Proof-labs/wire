use super::*;
use crate::bridge::{
    FinalizedWithdrawalEvidenceError, FinalizedWithdrawalEvidenceV1, FinalizedWithdrawalKind,
    RustCrypto, WithdrawalAuthorizationDigest,
};

const ID: u64 = 0x0102_0304_0506_0708;
const NET: u64 = 1_000_000_000_000;
const FEE: u64 = 1_000_001;
const HEIGHT: u64 = 0x1122_3344;
const DEADLINE: i64 = 1_700_000_000;
const SLOT: u64 = 0x8192_93a4_b5c6_d7e8;
const COMMITMENT_HEX: &str = "ac7041fb8155fc6b3db3c24fddc9b37a28a6ddfd39e6b3b6d9b05458b21f8078";
const EVIDENCE_DIGEST_HEX: &str =
    "4d303ae2f161107638a8e439066b986d8457f51f662b7357669a4be5bc9e0d08";

fn request() -> WithdrawalRequestIdentity {
    WithdrawalRequestIdentity {
        program_id: SolanaPubkey::new(std::array::from_fn(|i| i as u8)),
        deployment_id: DeploymentId::new(std::array::from_fn(|i| 32 | i as u8)),
        withdrawal_id: WithdrawalId::new(ID),
        proof_owner: ProofOwner::new(std::array::from_fn(|i| 64 | i as u8)),
        destination_owner: SolanaPubkey::new(std::array::from_fn(|i| 96 | i as u8)),
        amount_micro_usdc: MicroUsdc::new(NET),
        fee_micro_usdc: MicroUsdc::new(FEE),
        debit_height: WithdrawalDebitHeight(HEIGHT),
        withdrawal_address: SolanaPubkey::new(std::array::from_fn(|i| 160 | i as u8)),
        request_deadline: WithdrawalRequestDeadline(DEADLINE),
    }
}

fn exclusion() -> WithdrawalExclusionEvidenceV1 {
    WithdrawalExclusionEvidenceV1 {
        request: request(),
        finalized_slot: Slot::new(SLOT),
        finalized_blockhash: ExclusionBlockhash(std::array::from_fn(|i| 192 | i as u8)),
        closing_authority: SolanaPubkey::new(std::array::from_fn(|i| 224 | i as u8)),
    }
}

// Regenerate COMMITMENT_HEX with SHA-256 over these bytes.
fn request_preimage() -> Vec<u8> {
    [
        b"bridge.withdrawal-request.v1\0\0\0\0".as_slice(),
        &(0..32).collect::<Vec<_>>(),
        &(32..64).collect::<Vec<_>>(),
        &ID.to_le_bytes(),
        &(64..84).collect::<Vec<_>>(),
        &(96..128).collect::<Vec<_>>(),
        &NET.to_le_bytes(),
        &FEE.to_le_bytes(),
        &HEIGHT.to_le_bytes(),
        &(160..192).collect::<Vec<_>>(),
        &DEADLINE.to_le_bytes(),
    ]
    .concat()
}

// Regenerate EVIDENCE_DIGEST_HEX with SHA-256 over these bytes.
fn golden_bytes() -> Vec<u8> {
    let mut bytes = b"bridge.withdrawal-exclusion.v1\0\0".to_vec();
    bytes.extend(hex::decode(COMMITMENT_HEX).expect("request commitment is hex"));
    bytes.extend(SLOT.to_le_bytes());
    bytes.extend(192..224);
    bytes.extend(224..=255);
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

    let evidence = exclusion();
    let bytes = golden_bytes();
    assert_eq!(evidence.encode::<RustCrypto>().as_slice(), bytes);
    let decoded = decode(&bytes, &committed).expect("golden exclusion must match committed facts");
    assert_eq!(decoded, evidence);
    assert_eq!(decoded.encode::<RustCrypto>().as_slice(), bytes);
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
            debit_height: WithdrawalDebitHeight(1),
            ..base
        },
        WithdrawalRequestIdentity {
            withdrawal_address: SolanaPubkey::new([0xaa; 32]),
            ..base
        },
        WithdrawalRequestIdentity {
            request_deadline: WithdrawalRequestDeadline(1),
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
        let other_bytes = WithdrawalExclusionEvidenceV1 {
            request: other,
            ..exclusion()
        }
        .encode::<RustCrypto>();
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
fn changed_observation_changes_evidence_digest_but_not_request_commitment() {
    let base = exclusion();
    let bytes = base.encode::<RustCrypto>();
    for other in [
        WithdrawalExclusionEvidenceV1 {
            finalized_slot: Slot::new(1),
            ..base
        },
        WithdrawalExclusionEvidenceV1 {
            finalized_blockhash: ExclusionBlockhash([0xaa; 32]),
            ..base
        },
        WithdrawalExclusionEvidenceV1 {
            closing_authority: SolanaPubkey::new([0xaa; 32]),
            ..base
        },
    ] {
        assert_eq!(other.encode::<RustCrypto>()[32..64], bytes[32..64]);
        assert_ne!(
            other.digest::<RustCrypto>(),
            base.digest::<RustCrypto>(),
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
fn rejects_unset_observation_fields_and_a_replaced_commitment() {
    use WithdrawalExclusionEvidenceError as Error;
    let committed = request();
    let mut bytes = golden_bytes();
    bytes[64..72].fill(0);
    assert_eq!(decode(&bytes, &committed), Err(Error::ZeroFinalizedSlot));
    let mut bytes = golden_bytes();
    bytes[72..104].fill(0);
    assert_eq!(decode(&bytes, &committed), Err(Error::ZeroBlockhash));
    let mut bytes = golden_bytes();
    bytes[104..136].fill(0);
    assert_eq!(decode(&bytes, &committed), Err(Error::ZeroClosingAuthority));

    let mut bytes = golden_bytes();
    let mut digest = *committed.commitment::<RustCrypto>().as_bytes();
    digest[0] ^= 1;
    bytes[32..64].copy_from_slice(&digest);
    assert_eq!(
        decode(&bytes, &committed),
        Err(Error::RequestCommitmentMismatch {
            evidence: WithdrawalRequestCommitment(digest),
            expected: committed.commitment::<RustCrypto>(),
        }),
    );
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
