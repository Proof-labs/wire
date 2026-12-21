//! `proof-wire`: the single definition of the Proof exchange wire contract.
//!
//! MessagePack codec, Ed25519 signing preimage, action + wire types, the
//! `ExecError` code table, and the trigger-policy wire payloads. Both
//! `exchange-core` (the engine) and `proof-trading-sdk` (the client SDK)
//! depend on this crate, so the bytes are identical by construction: the
//! contract cannot drift between engine and SDK.
//!
//! Deliberately dep-light and wasm/pyo3-clean: no `getrandom`. Engine-only
//! concerns (state store, matching, liquidation, bridge-receipt verification)
//! stay in `exchange-core`.

#[cfg(all(test, feature = "bridge", feature = "full"))]
extern crate self as proof_wire;

#[cfg(feature = "full")]
pub mod abci_event;
#[cfg(any(feature = "bridge", feature = "full"))]
pub mod bridge;
#[cfg(feature = "full")]
pub mod codec;
#[cfg(feature = "full")]
pub mod crypto;
#[cfg(feature = "full")]
pub mod keys;
#[cfg(feature = "full")]
pub mod liquidation_config;
#[cfg(feature = "full")]
pub mod liquidation_progress;
#[cfg(feature = "full")]
pub mod liquidation_report;
#[cfg(feature = "full")]
pub mod margin_offsets;
#[cfg(feature = "full")]
pub mod market_settings;
#[cfg(feature = "full")]
pub mod oracle_verdict;
#[cfg(feature = "full")]
pub mod order_lists;
#[cfg(feature = "full")]
pub mod query;
#[cfg(feature = "full")]
pub mod query_v2;
#[cfg(feature = "full")]
pub mod ticker;
#[cfg(feature = "full")]
pub mod triggers;
#[cfg(feature = "full")]
pub mod types;
#[cfg(feature = "full")]
pub mod wire_bytes;
#[cfg(feature = "full")]
mod withdrawal_admission;
#[cfg(feature = "full")]
mod withdrawal_refund;
#[cfg(feature = "full")]
mod withdrawal_settlement;
