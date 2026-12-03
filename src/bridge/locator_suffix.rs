//! The original deposit transfer identity and its fixed-width locator.

use super::TxSignature;

/// Identifies one transfer inside a Solana transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DepositTransferId {
    /// The transaction carrying the transfer.
    pub signature: TxSignature,
    /// The encoded location of the transfer within the transaction.
    pub locator_suffix: LocatorSuffix,
}

#[cfg(feature = "full")]
impl DepositTransferId {
    /// Build the replay identity using the same locator encoding as Proof.
    /// `locator` is the one Proof keyed the credit under:
    /// `DepositLocator::LEGACY` when the credit carried none.
    pub fn from_locator(
        signature: TxSignature,
        locator: crate::types::DepositLocator,
    ) -> Result<Self, ReservedInnerIndex> {
        Ok(Self {
            signature,
            locator_suffix: locator.try_into()?,
        })
    }
}

/// Big-endian `[top index][inner index or 0xffff]` from the Proof deposit key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LocatorSuffix([u8; Self::LEN]);

/// An inner index of `0xffff` would alias a top-level transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReservedInnerIndex;

impl core::fmt::Display for ReservedInnerIndex {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("inner instruction index 65535 is reserved for top-level transfers")
    }
}

impl core::error::Error for ReservedInnerIndex {}

impl LocatorSuffix {
    /// The encoded width in bytes.
    pub const LEN: usize = 4;

    const NO_INNER: u16 = u16::MAX;

    /// Encode the indices, rejecting the reserved inner-index value.
    pub fn new(top_index: u16, inner_index: Option<u16>) -> Result<Self, ReservedInnerIndex> {
        match inner_index {
            Some(Self::NO_INNER) => Err(ReservedInnerIndex),
            Some(inner) => Ok(Self::encode(top_index, inner)),
            None => Ok(Self::top_level(top_index)),
        }
    }

    /// Encode a transfer outside a CPI.
    #[must_use]
    pub const fn top_level(top_index: u16) -> Self {
        Self::encode(top_index, Self::NO_INNER)
    }

    const fn encode(top_index: u16, inner_index_or_sentinel: u16) -> Self {
        let [top_high, top_low] = top_index.to_be_bytes();
        let [inner_high, inner_low] = inner_index_or_sentinel.to_be_bytes();
        Self([top_high, top_low, inner_high, inner_low])
    }

    /// Read the encoded key bytes. Every four-byte suffix denotes a locator.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }

    /// Borrow the canonical bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }

    /// Return the canonical bytes by value.
    #[must_use]
    pub const fn into_bytes(self) -> [u8; Self::LEN] {
        self.0
    }

    /// The index of the top-level instruction in the transaction.
    #[must_use]
    pub const fn top_index(self) -> u16 {
        let [high, low, ..] = self.0;
        u16::from_be_bytes([high, low])
    }

    /// The inner instruction index, or `None` for a top-level transfer.
    #[must_use]
    pub const fn inner_index(self) -> Option<u16> {
        let [.., high, low] = self.0;
        match u16::from_be_bytes([high, low]) {
            Self::NO_INNER => None,
            inner => Some(inner),
        }
    }
}

#[cfg(feature = "full")]
macro_rules! locator_conversions {
    ($locator:path) => {
        impl TryFrom<$locator> for LocatorSuffix {
            type Error = ReservedInnerIndex;

            fn try_from(locator: $locator) -> Result<Self, Self::Error> {
                Self::new(locator.top_index, locator.inner_index)
            }
        }

        impl From<LocatorSuffix> for $locator {
            fn from(suffix: LocatorSuffix) -> Self {
                Self {
                    top_index: suffix.top_index(),
                    inner_index: suffix.inner_index(),
                }
            }
        }
    };
}

#[cfg(feature = "full")]
locator_conversions!(crate::types::DepositLocator);
#[cfg(feature = "full")]
locator_conversions!(crate::query_v2::DepositLocator);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suffix_preserves_big_endian_indices_and_rejects_the_reserved_inner() {
        let suffix =
            LocatorSuffix::new(0x0102, Some(0x0304)).expect("both indices are representable");
        assert_eq!(suffix.into_bytes(), [1, 2, 3, 4]);
        assert_eq!(suffix.top_index(), 0x0102);
        assert_eq!(suffix.inner_index(), Some(0x0304));
        assert_eq!(
            LocatorSuffix::top_level(0x0102).into_bytes(),
            [1, 2, 255, 255]
        );
        assert_eq!(
            LocatorSuffix::from_bytes([1, 2, 255, 255]).inner_index(),
            None
        );
        assert_eq!(
            LocatorSuffix::new(0x0102, Some(u16::MAX)),
            Err(ReservedInnerIndex)
        );
        assert_eq!(
            LocatorSuffix::from_bytes([1, 2, 255, 254]).inner_index(),
            Some(u16::MAX - 1)
        );
    }
}
