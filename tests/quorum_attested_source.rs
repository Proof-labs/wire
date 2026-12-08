//! An event with no oracle rule is settled on the admin quorum's word: its
//! oracle source is `QuorumAttested`.

#![allow(clippy::expect_used)]

use proof_wire::query_v2::ResolutionSource;
use proof_wire::types::EventOracleSource;

/// The MessagePack encoding of a unit variant named `name`: a fixstr.
fn unit_variant(name: &str) -> Vec<u8> {
    rmp_serde::to_vec(name).expect("a variant name encodes")
}

#[test]
fn the_quorum_attested_source_encodes_under_its_name() {
    let bytes = rmp_serde::to_vec(&EventOracleSource::QuorumAttested).expect("the source encodes");
    assert_eq!(bytes, unit_variant("QuorumAttested"));
    assert_eq!(
        EventOracleSource::QuorumAttested.to_string(),
        "quorum_attested"
    );
}

/// The v2 read model writes the source under its snake-case tag.
#[test]
fn the_v2_resolution_source_writes_its_tag() {
    let tag = r#"{"type":"quorum_attested"}"#;
    assert_eq!(
        serde_json::to_string(&ResolutionSource::QuorumAttested).expect("the source writes"),
        tag
    );
    let decoded: ResolutionSource = serde_json::from_str(tag).expect("the tag reads");
    assert_eq!(decoded, ResolutionSource::QuorumAttested);
}
