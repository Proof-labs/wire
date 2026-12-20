use super::*;
#[cfg(feature = "bridge")]
use crate::bridge::{RegistryEpoch, Slot, WithdrawalAuthorizationV1};
use layout as L;

const LEN: usize = WithdrawalAuthorizationV2::ENCODED_LEN;
#[cfg(feature = "bridge")]
const LEGACY_LEN: usize = WithdrawalAuthorizationV1::ENCODED_LEN;
/// The last zero-padding byte of the domain.
const DOMAIN_PAD: usize = L::DEPLOYMENT_ID - 1;

/// Distinct ascending bytes per field, so a swapped or reordered field fails the golden vector.
fn ascending<const N: usize>(start: u8) -> [u8; N] {
    core::array::from_fn(|i| {
        start.wrapping_add(u8::try_from(i).expect("fixture fields are under 256 bytes"))
    })
}

fn authorization() -> WithdrawalAuthorizationV2 {
    WithdrawalAuthorizationV2 {
        deployment_id: DeploymentId::new(ascending(0x00)),
        withdrawal_id: WithdrawalId::new(0x0102_0304_0506_0708),
        proof_owner: ProofOwner::new(ascending(0x20)),
        destination_owner: SolanaPubkey::new(ascending(0x40)),
        destination_token_acct: SolanaPubkey::new(ascending(0x60)),
        amount_micro_usdc: MicroUsdc::new(50_000_000),
        fee_micro_usdc: MicroUsdc::new(2_000_000),
        debit_height: DebitHeight::new(0x11_2233).expect("the fixture height is non-zero"),
        hot_authority_epoch: HotAuthorityEpoch::new(0x4455),
        deadlines: AdmissionDeadlines::new(
            UnixSeconds::new(1_800_001_800),
            UnixSeconds::new(1_800_000_600),
        )
        .expect("the fixture attempt ends before the request"),
    }
}

// Regenerate independently with Python's struct and hashlib:
// asc = lambda s, n: bytes(s + i for i in range(n))
// b = struct.pack("<32s32sBQ20s32s32sQQQQqq", b"bridge.withdrawal.v2", asc(0x00, 32),
//                 1, 0x0102030405060708, asc(0x20, 20), asc(0x40, 32), asc(0x60, 32),
//                 50_000_000, 2_000_000, 0x112233, 0x4455, 1_800_001_800, 1_800_000_600)
// print(b.hex(), hashlib.sha256(b).hexdigest())
const GOLDEN_HEX: &str = concat!(
    "6272696467652e7769746864726177616c2e7632000000000000000000000000",
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    "01",
    "0807060504030201",
    "202122232425262728292a2b2c2d2e2f30313233",
    "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
    "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f",
    "80f0fa0200000000",
    "80841e0000000000",
    "3322110000000000",
    "5544000000000000",
    "08d9496b00000000",
    "58d4496b00000000",
);

#[test]
fn canonical_bytes_match_the_golden_vector_in_both_directions() {
    let bytes = hex::decode(GOLDEN_HEX).expect("golden wire bytes are valid hex");
    let authorization = authorization();
    assert_eq!(authorization.encode().as_slice(), bytes);
    assert_eq!(WithdrawalAuthorizationV2::decode(&bytes), Ok(authorization));
}

#[cfg(feature = "rust-crypto")]
#[test]
fn authorization_digest_matches_the_golden_sha256() {
    assert_eq!(
        hex::encode(authorization().digest::<crate::bridge::RustCrypto>()),
        "15d9676856744cf4754fb85073be5d36f9f72005c76b0c358ca977436c9e5956"
    );
}

#[test]
#[cfg(feature = "bridge")]
fn legacy_authorization_and_queue_authorization_are_disjoint() {
    let modern = authorization();
    let legacy = WithdrawalAuthorizationV1 {
        deployment_id: modern.deployment_id,
        vault_tier: VaultTier::Hot,
        withdrawal_id: modern.withdrawal_id,
        proof_owner: modern.proof_owner,
        destination_owner: modern.destination_owner,
        destination_token_acct: modern.destination_token_acct,
        amount_micro_usdc: modern.amount_micro_usdc,
        fee_micro_usdc: modern.fee_micro_usdc,
        engine_height: modern.debit_height.to_u64(),
        signer_epoch: RegistryEpoch::new(7),
        not_before_slot: Slot::new(100),
        expires_at_slot: Slot::new(200),
        not_before_unix_seconds: UnixSeconds::new(1_800_000_000),
        expires_at_unix_seconds: UnixSeconds::new(1_800_001_800),
    };
    let legacy_bytes = legacy.encode();
    assert_eq!(legacy_bytes.len(), LEGACY_LEN);
    assert_eq!(WithdrawalAuthorizationV1::decode(&legacy_bytes), Ok(legacy));
    assert_eq!(
        WithdrawalAuthorizationV2::decode(&legacy_bytes),
        Err(QueueAuthorizationError::WrongLength { actual: LEGACY_LEN })
    );
    assert_eq!(
        WithdrawalAuthorizationV2::decode(&legacy_bytes[..LEN]),
        Err(QueueAuthorizationError::WrongDomain)
    );

    let mut padded_modern = [0; LEGACY_LEN];
    padded_modern[..LEN].copy_from_slice(&modern.encode());
    assert_eq!(
        WithdrawalAuthorizationV1::decode(&padded_modern),
        Err(crate::bridge::PayloadError::WrongDomain)
    );
}

#[test]
fn decode_refuses_truncation_extension_and_noncanonical_headers() {
    let mut bytes = authorization().encode().to_vec();
    for actual in 0..bytes.len() {
        assert_eq!(
            WithdrawalAuthorizationV2::decode(&bytes[..actual]),
            Err(QueueAuthorizationError::WrongLength { actual })
        );
    }
    bytes.push(0);
    assert_eq!(
        WithdrawalAuthorizationV2::decode(&bytes),
        Err(QueueAuthorizationError::WrongLength { actual: LEN + 1 })
    );
    bytes.truncate(LEN);

    bytes[DOMAIN_PAD] = 1;
    assert_eq!(
        WithdrawalAuthorizationV2::decode(&bytes),
        Err(QueueAuthorizationError::WrongDomain),
        "padding is part of the domain"
    );
    bytes[DOMAIN_PAD] = 0;
    for actual in (0..=u8::MAX).filter(|&tier| tier != VaultTier::Hot.to_wire()) {
        bytes[L::VAULT_TIER] = actual;
        assert_eq!(
            WithdrawalAuthorizationV2::decode(&bytes),
            Err(QueueAuthorizationError::NotHot { actual })
        );
    }
}

#[test]
fn inverted_deadlines_cannot_be_constructed_or_decoded() {
    let request = UnixSeconds::new(1_800_001_800);
    let attempt = UnixSeconds::new(1_800_001_801);
    let expected = QueueAuthorizationError::AttemptAfterRequest { request, attempt };
    assert_eq!(AdmissionDeadlines::new(request, attempt), Err(expected));

    let mut bytes = authorization().encode();
    bytes[L::ATTEMPT_DEADLINE..L::END].copy_from_slice(&attempt.to_i64().to_le_bytes());
    assert_eq!(WithdrawalAuthorizationV2::decode(&bytes), Err(expected));

    bytes[L::VAULT_TIER] = 2;
    assert_eq!(
        WithdrawalAuthorizationV2::decode(&bytes),
        Err(QueueAuthorizationError::NotHot { actual: 2 })
    );
    bytes[DOMAIN_PAD] = 1;
    assert_eq!(
        WithdrawalAuthorizationV2::decode(&bytes),
        Err(QueueAuthorizationError::WrongDomain)
    );
    assert_eq!(
        WithdrawalAuthorizationV2::decode(&bytes[..LEN - 1]),
        Err(QueueAuthorizationError::WrongLength { actual: LEN - 1 })
    );
}

#[test]
fn admission_checks_inclusive_bounds_and_reports_request_expiry_first() {
    let deadlines = AdmissionDeadlines::new(UnixSeconds::new(20), UnixSeconds::new(10))
        .expect("the attempt may end before the request");
    for now in [9, 10] {
        assert_eq!(
            deadlines.check_admission_time(UnixSeconds::new(now)),
            Ok(())
        );
    }
    for now in [11, 20] {
        assert_eq!(
            deadlines.check_admission_time(UnixSeconds::new(now)),
            Err(QueueAuthorizationError::AttemptExpired)
        );
    }
    assert_eq!(
        deadlines.check_admission_time(UnixSeconds::new(21)),
        Err(QueueAuthorizationError::RequestExpired)
    );

    let bound = UnixSeconds::new(20);
    let equal = AdmissionDeadlines::new(bound, bound).expect("equal bounds are valid");
    assert_eq!(equal.check_admission_time(bound), Ok(()));
}

#[test]
fn deadlines_use_signed_i64_without_clock_arithmetic() {
    let request = UnixSeconds::new(i64::MAX);
    let attempt = UnixSeconds::new(i64::MIN);
    let authorization = WithdrawalAuthorizationV2 {
        deadlines: AdmissionDeadlines::new(request, attempt)
            .expect("signed ordering places the minimum before the maximum"),
        ..authorization()
    };
    let bytes = authorization.encode();
    assert_eq!(
        &bytes[L::REQUEST_DEADLINE..L::ATTEMPT_DEADLINE],
        &[255, 255, 255, 255, 255, 255, 255, 127]
    );
    assert_eq!(
        &bytes[L::ATTEMPT_DEADLINE..L::END],
        &[0, 0, 0, 0, 0, 0, 0, 128]
    );
    let decoded =
        WithdrawalAuthorizationV2::decode(&bytes).expect("both i64 endpoints fit on the wire");
    assert_eq!(decoded, authorization);
    assert_eq!(decoded.deadlines.check_admission_time(attempt), Ok(()));
    assert_eq!(
        decoded.deadlines.check_admission_time(request),
        Err(QueueAuthorizationError::AttemptExpired)
    );
}

#[test]
fn zero_debit_height_cannot_be_constructed_or_decoded() {
    assert_eq!(DebitHeight::new(0), None);

    let mut bytes = authorization().encode();
    bytes[L::DEBIT_HEIGHT..L::HOT_EPOCH].fill(0);
    assert_eq!(
        WithdrawalAuthorizationV2::decode(&bytes),
        Err(QueueAuthorizationError::ZeroDebitHeight)
    );

    bytes[L::DEBIT_HEIGHT] = 1;
    assert_eq!(
        WithdrawalAuthorizationV2::decode(&bytes).map(|decoded| decoded.debit_height.to_u64()),
        Ok(1)
    );
}
