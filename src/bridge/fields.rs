//! Shared fields and readers for fixed-width bridge encodings.

use core::num::NonZeroU64;

#[cfg(feature = "bridge")]
use borsh::{BorshDeserialize, BorshSerialize};

/// A Solana slot number. Distinct type from `UnixSeconds` — one clock's
/// value must not satisfy the other's check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "bridge", derive(BorshSerialize, BorshDeserialize))]
#[cfg_attr(feature = "full", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "full", serde(transparent))]
pub struct Slot(u64);

impl Slot {
    /// Wrap a raw slot number.
    #[must_use]
    pub const fn new(slot: u64) -> Self {
        Self(slot)
    }

    /// The raw slot number, for wire encoding.
    #[must_use]
    pub const fn to_u64(self) -> u64 {
        self.0
    }
}

/// Proof block height at which the withdrawal debit was committed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "full", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "full", serde(transparent))]
pub struct DebitHeight(NonZeroU64);

impl DebitHeight {
    /// Wrap a Proof block height; `None` for zero, which is not a block height.
    #[must_use]
    pub const fn new(height: u64) -> Option<Self> {
        match NonZeroU64::new(height) {
            Some(height) => Some(Self(height)),
            None => None,
        }
    }

    /// The raw height, for wire encoding.
    #[must_use]
    pub const fn to_u64(self) -> u64 {
        self.0.get()
    }
}

/// A Solana `Clock.unix_timestamp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "bridge", derive(BorshSerialize, BorshDeserialize))]
#[cfg_attr(feature = "full", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "full", serde(transparent))]
pub struct UnixSeconds(i64);

impl UnixSeconds {
    /// Wrap a raw timestamp.
    #[must_use]
    pub const fn new(seconds: i64) -> Self {
        Self(seconds)
    }

    /// The raw timestamp, for wire encoding.
    #[must_use]
    pub const fn to_i64(self) -> i64 {
        self.0
    }

    /// This timestamp advanced by `seconds`, refusing to wrap.
    pub fn checked_add_seconds(self, seconds: i64) -> Option<Self> {
        self.0.checked_add(seconds).map(Self)
    }
}

/// Solana Hot capability epoch, not a Proof signer-registry epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HotAuthorityEpoch(u64);

impl HotAuthorityEpoch {
    /// Wrap a Solana Hot capability epoch number.
    #[must_use]
    pub const fn new(epoch: u64) -> Self {
        Self(epoch)
    }

    /// The raw epoch number, for wire encoding.
    #[must_use]
    pub const fn to_u64(self) -> u64 {
        self.0
    }
}

/// `N` bytes of `bytes` starting at `at`, for the fixed-offset decoders.
// Bounds hold by each caller's `layout` end assert; the double slice avoids
// offset arithmetic entirely.
#[allow(clippy::indexing_slicing)]
pub(super) fn read_array<const N: usize>(bytes: &[u8], at: usize) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes[at..][..N]);
    out
}

pub(super) fn read_u64(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(read_array(bytes, at))
}

pub(super) fn read_i64(bytes: &[u8], at: usize) -> i64 {
    i64::from_le_bytes(read_array(bytes, at))
}

/// Domain tags are literal ASCII names padded with zeros to 32 bytes.
pub mod domains {
    use super::ascii_domain;

    /// `"bridge.withdrawal.v1"`, zero-padded.
    pub const WITHDRAWAL: [u8; 32] = ascii_domain(b"bridge.withdrawal.v1");

    /// `"bridge.withdrawal.v2"`, zero-padded.
    pub const WITHDRAWAL_V2: [u8; 32] = ascii_domain(b"bridge.withdrawal.v2");

    /// `"bridge.withdrawal-receipt.v1"`, zero-padded.
    pub const WITHDRAWAL_RECEIPT: [u8; 32] = ascii_domain(b"bridge.withdrawal-receipt.v1");

    /// `ascii32("bridge.deposit-sweep.v1")`.
    pub const DEPOSIT_SWEEP: [u8; 32] = ascii_domain(b"bridge.deposit-sweep.v1");

    /// Domain of the unsigned finalized withdrawal evidence commitment.
    pub const FINALIZED_WITHDRAWAL: [u8; 32] = ascii_domain(b"bridge.finalized-withdrawal.v1");

    /// `"bridge.hot-withdrawal-request.v1"`, the immutable Hot request domain.
    pub const HOT_WITHDRAWAL_REQUEST: [u8; 32] = ascii_domain(b"bridge.hot-withdrawal-request.v1");

    /// `"bridge.withdrawal-exclusion.v1"`, zero-padded. It tags evidence for
    /// a never-admitted withdrawal's exclusion.
    pub const WITHDRAWAL_EXCLUSION: [u8; 32] = ascii_domain(b"bridge.withdrawal-exclusion.v1");

    /// `"bridge.clock-observation.v1"`, zero-padded. It tags a bridge
    /// operator's observation of a finalized Solana `Clock`.
    pub const CLOCK_OBSERVATION: [u8; 32] = ascii_domain(b"bridge.clock-observation.v1");

    /// Tags a finalized Clock observation signed for a funded withdrawal.
    pub const WITHDRAWAL_CLOCK: [u8; 32] = ascii_domain(b"bridge.withdrawal-clock.v1");
}

const MAX_TAG_LEN: usize = 32;

/// Pad an ASCII name to the field width. Reject longer tags at compile time.
//
// Indexing/increment are const-evaluated with the bound asserted above;
// narrow allow, not crate-wide.
#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
const fn ascii_domain(tag: &[u8]) -> [u8; 32] {
    assert!(
        tag.len() <= MAX_TAG_LEN,
        "domain tag exceeds the 32-byte field and would be truncated into a \
         collision with any tag sharing its prefix"
    );

    let mut padded = [0u8; 32];
    let mut index = 0;
    while index < tag.len() {
        padded[index] = tag[index];
        index += 1;
    }
    padded
}
