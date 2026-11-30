//! An event with no oracle rule is settled on the admin quorum's word: its
//! oracle source is `QuorumAttested`. Stored records written under the
//! source's earlier name still decode to it, and so does the v2 read model's
//! earlier tag.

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

#[test]
fn a_stored_source_under_the_earlier_name_still_decodes() {
    let earlier = "RelayerAttested"; // vocabulary-lint: allow
    let decoded: EventOracleSource =
        rmp_serde::from_slice(&unit_variant(earlier)).expect("the earlier name decodes");
    assert_eq!(decoded, EventOracleSource::QuorumAttested);
}

/// The v2 read model's resolution source reads the earlier tag as the
/// current one, so a client on this release reading a node from before the
/// rename still sees a quorum-settled event, not `Unknown`.
#[test]
fn the_v2_resolution_source_reads_the_earlier_tag() {
    let earlier = r#"{"type":"relayer_attested"}"#; // vocabulary-lint: allow
    let decoded: ResolutionSource = serde_json::from_str(earlier).expect("the earlier tag reads");
    assert_eq!(decoded, ResolutionSource::QuorumAttested);
    assert_eq!(
        serde_json::to_string(&ResolutionSource::QuorumAttested).expect("the source writes"),
        r#"{"type":"quorum_attested"}"#
    );
}
