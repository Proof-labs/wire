//! Signature schemes, scheme-tagged public keys and the addresses keyed by them.

use core::fmt;

use sha3::{Digest, Keccak256};

use crate::types::OwnerAddress;

/// A signature scheme. Its byte is the first byte of every address keyed
/// under it. A retired byte is never reused; `exchange-wire/BYTES.md` lists
/// the allocations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Scheme {
    Ed25519 = 0x01,
    MlDsa65 = 0x02,
}

impl Scheme {
    pub const ALL: [Self; 2] = [Self::Ed25519, Self::MlDsa65];

    pub const fn byte(self) -> u8 {
        self as u8
    }

    pub const fn public_key_len(self) -> usize {
        match self {
            Self::Ed25519 => 32,
            Self::MlDsa65 => 1952,
        }
    }

    pub const fn signature_len(self) -> usize {
        match self {
            Self::Ed25519 => 64,
            Self::MlDsa65 => 3309,
        }
    }
}

impl TryFrom<u8> for Scheme {
    type Error = KeyError;

    fn try_from(byte: u8) -> Result<Self, KeyError> {
        match byte {
            0x01 => Ok(Self::Ed25519),
            0x02 => Ok(Self::MlDsa65),
            other => Err(KeyError::UnknownScheme(other)),
        }
    }
}

/// Why bytes are not a valid key, address or signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyError {
    UnknownScheme(u8),
    PublicKeyLength { scheme: Scheme, len: usize },
    SignatureLength { scheme: Scheme, len: usize },
    SchemeMismatch { address: Scheme, signature: Scheme },
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownScheme(byte) => write!(f, "unknown signature scheme 0x{byte:02x}"),
            Self::PublicKeyLength { scheme, len } => write!(
                f,
                "{scheme:?} public key is {} bytes, got {len}",
                scheme.public_key_len()
            ),
            Self::SignatureLength { scheme, len } => write!(
                f,
                "{scheme:?} signature is {} bytes, got {len}",
                scheme.signature_len()
            ),
            Self::SchemeMismatch { address, signature } => {
                write!(f, "{signature:?} signature for a {address:?} address")
            }
        }
    }
}

/// A public key and its scheme. The length always matches the scheme.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    scheme: Scheme,
    bytes: Vec<u8>,
}

impl PublicKey {
    pub fn new(scheme: Scheme, bytes: Vec<u8>) -> Result<Self, KeyError> {
        if bytes.len() != scheme.public_key_len() {
            return Err(KeyError::PublicKeyLength {
                scheme,
                len: bytes.len(),
            });
        }
        Ok(Self { scheme, bytes })
    }

    pub const fn scheme(&self) -> Scheme {
        self.scheme
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The account this key owns. See [`OwnerAddress::scheme`].
    pub fn address(&self) -> OwnerAddress {
        let digest = Keccak256::new()
            .chain_update([self.scheme.byte()])
            .chain_update(&self.bytes)
            .finalize();
        let mut bytes = [0u8; 20];
        bytes[0] = self.scheme.byte();
        bytes[1..].copy_from_slice(&digest[..19]);
        OwnerAddress::new(bytes)
    }
}

/// A signature and its scheme. The length always matches the scheme.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeySignature {
    scheme: Scheme,
    bytes: Vec<u8>,
}

impl KeySignature {
    pub fn new(scheme: Scheme, bytes: Vec<u8>) -> Result<Self, KeyError> {
        if bytes.len() != scheme.signature_len() {
            return Err(KeyError::SignatureLength {
                scheme,
                len: bytes.len(),
            });
        }
        Ok(Self { scheme, bytes })
    }

    pub const fn scheme(&self) -> Scheme {
        self.scheme
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// A key's address is its account: `scheme byte || keccak256(scheme byte ||
/// public key)[..19]`, so the first byte names the scheme.
impl OwnerAddress {
    /// The scheme the first byte names, refusing an unknown byte.
    pub fn scheme(&self) -> Result<Scheme, KeyError> {
        Scheme::try_from(self.as_bytes()[0])
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn address_leads_with_the_scheme_byte_and_hashes_it_with_the_key() {
        let key = PublicKey::new(Scheme::MlDsa65, vec![7u8; 1952]).expect("ML-DSA-65 key length");
        let address = key.address();

        let mut preimage = vec![0x02];
        preimage.extend_from_slice(&[7u8; 1952]);
        let hash = Keccak256::digest(&preimage);
        let bytes = address.into_bytes();
        assert_eq!(bytes[0], 0x02, "first byte is the scheme");
        assert_eq!(&bytes[1..], &hash[..19], "rest is the hash prefix");
        assert_eq!(address.scheme(), Ok(Scheme::MlDsa65));
    }

    #[test]
    fn ed25519_key_address_differs_from_its_legacy_owner() {
        let raw = [9u8; 32];
        let key = PublicKey::new(Scheme::Ed25519, raw.to_vec()).expect("Ed25519 key length");
        assert_ne!(
            key.address().into_bytes(),
            crate::crypto::pubkey_to_owner(&raw),
            "a v3 Ed25519 key owns a different account from its v2 owner"
        );
    }

    #[test]
    fn every_scheme_has_its_ledger_row() {
        let ledger = include_str!("../BYTES.md");
        for scheme in Scheme::ALL {
            let row = format!(
                "| {:#04x} | `{scheme:?}` | {} | {} | assigned |",
                scheme.byte(),
                scheme.public_key_len(),
                scheme.signature_len()
            );
            let squeezed: String = ledger.split_whitespace().collect::<Vec<_>>().join(" ");
            assert!(
                squeezed.contains(&row),
                "BYTES.md is missing the address type row {row}"
            );
        }
    }

    #[test]
    fn all_lists_every_decodable_scheme() {
        let decodable: Vec<Scheme> = (0..=u8::MAX)
            .filter_map(|b| Scheme::try_from(b).ok())
            .collect();
        assert_eq!(decodable, Scheme::ALL.to_vec());
    }

    #[test]
    fn unknown_scheme_byte_is_refused() {
        assert_eq!(
            OwnerAddress::new([0x00; 20]).scheme(),
            Err(KeyError::UnknownScheme(0x00))
        );
        assert_eq!(Scheme::try_from(0x03), Err(KeyError::UnknownScheme(0x03)));
    }

    #[test]
    fn lengths_must_match_the_scheme() {
        assert_eq!(
            PublicKey::new(Scheme::MlDsa65, vec![0; 32]),
            Err(KeyError::PublicKeyLength {
                scheme: Scheme::MlDsa65,
                len: 32
            })
        );
        assert_eq!(
            KeySignature::new(Scheme::Ed25519, vec![0; 3309]),
            Err(KeyError::SignatureLength {
                scheme: Scheme::Ed25519,
                len: 3309
            })
        );
    }
}
