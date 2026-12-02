#![cfg(feature = "bridge")]

use proof_wire::bridge::payload::{
    domains::{WITHDRAWAL, WITHDRAWAL_RECEIPT},
    BridgeReceiptV1, DeploymentId, PayloadError, ReceiptQuorumKind, Slot, TerminalState,
    UnixSeconds, WithdrawalAuthorizationV1,
};
use proof_wire::bridge::WithdrawalAuthorizationDigest;

// Match the imports used by bridge-core.
#[test]
fn bridge_core_payload_paths_remain_public() {
    assert_eq!(WithdrawalAuthorizationV1::DOMAIN, WITHDRAWAL);
    assert_eq!(BridgeReceiptV1::DOMAIN, WITHDRAWAL_RECEIPT);

    let _: fn(&WithdrawalAuthorizationV1) -> DeploymentId = |payload| payload.deployment_id;
    let _: fn(&WithdrawalAuthorizationV1) -> UnixSeconds =
        |payload| payload.expires_at_unix_seconds;
    let _: fn(&BridgeReceiptV1) -> WithdrawalAuthorizationDigest =
        |receipt| receipt.authorization_digest;
    let _: fn(&BridgeReceiptV1) -> Slot = |receipt| receipt.finalized_slot;
    let _: fn(&BridgeReceiptV1) -> ReceiptQuorumKind = |receipt| receipt.receipt_quorum_kind;
}

#[test]
#[allow(clippy::expect_used)]
fn receipt_authorization_digest_keeps_the_raw_array_borsh_encoding() {
    let bytes = std::array::from_fn(|i| i as u8);
    let digest = WithdrawalAuthorizationDigest::new(bytes);
    assert_eq!(
        borsh::to_vec(&digest).expect("the typed digest serializes to the raw Borsh array"),
        bytes
    );
    assert_eq!(
        borsh::from_slice::<WithdrawalAuthorizationDigest>(&bytes)
            .expect("raw Borsh array bytes decode as the typed digest"),
        digest
    );
}

#[test]
#[allow(clippy::expect_used)]
fn receipt_terminal_state_keeps_its_wire_and_borsh_encodings() {
    assert_eq!(TerminalState::from_wire(1), Ok(TerminalState::Paid));
    assert_eq!(TerminalState::from_wire(2), Ok(TerminalState::Cancelled));
    for discriminant in (0..=u8::MAX).filter(|byte| !matches!(byte, 1 | 2)) {
        assert_eq!(
            TerminalState::from_wire(discriminant),
            Err(PayloadError::UnknownTerminalState)
        );
    }

    assert_eq!(
        borsh::from_slice::<TerminalState>(&[0]).expect("the stored Paid state has Borsh tag 0"),
        TerminalState::Paid
    );
    assert_eq!(
        borsh::from_slice::<TerminalState>(&[1])
            .expect("the stored Cancelled state has Borsh tag 1"),
        TerminalState::Cancelled
    );
    assert_eq!(
        borsh::to_vec(&TerminalState::Paid).expect("the Paid state serializes to Borsh"),
        [0]
    );
    assert_eq!(
        borsh::to_vec(&TerminalState::Cancelled).expect("the Cancelled state serializes to Borsh"),
        [1]
    );
    assert!(borsh::from_slice::<TerminalState>(&[2]).is_err());
}
