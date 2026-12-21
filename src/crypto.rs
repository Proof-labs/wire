use ed25519_dalek::{Signature, VerifyingKey};
use sha3::{Digest, Keccak256};

use crate::types::{ExecError, InsurancePoolId, OwnerAddress};

/// Domain separator for v3 signing messages. Bumped from v2 when the
/// envelope gained a 32-byte `chain_id` binding: v2 had no chain ID,
/// which let a tx signed for one chain be replayed on another (or any
/// post-wipe fresh chain) with the same pubkey. Any v2 signature
/// submitted post-v3 will verify against different message bytes and fail.
const DOMAIN_PREFIX: &[u8] = b"ProofExchange-v3";

/// 32-byte zero chain_id. Used in tests and in engine startup paths
/// before a real `chain_id` has been bound (the monorepo's node
/// replay harness, for example). Treat this as "unbound chain" —
/// a production deployment MUST bind a non-zero chain_id or every
/// tx becomes replayable across deployments. Bindings happen at
/// `engine_new` / snapshot-restore boundaries.
pub const UNBOUND_CHAIN_ID: [u8; 32] = [0u8; 32];

/// Derive a 20-byte internal owner address from a 32-byte Ed25519 public key.
///
/// Uses Keccak-256 and takes the last 20 bytes (same as Ethereum's approach,
/// applied to Solana Ed25519 keys).
pub fn pubkey_to_owner(pubkey: &[u8; 32]) -> [u8; 20] {
    let hash = Keccak256::digest(pubkey);
    let mut owner = [0u8; 20];
    owner.copy_from_slice(&hash[12..32]);
    owner
}

/// Domain separator for derived sub-account addresses.
pub const SUB_ACCOUNT_DERIVATION_DOMAIN: &[u8] = b"ProofExchange-sub-account-v1";

/// Derive a sub-account address:
/// `Keccak256(SUB_ACCOUNT_DERIVATION_DOMAIN || master(20) || sub_account_id(4, big-endian))[0..20]`.
///
/// Domain-separated from every other digest in the system. Preimage and
/// second-preimage resistance mean no keypair can target a derived address:
/// derived addresses are not keypair addresses — no private key exists for
/// them, so only the engine's transfer semantics can move their funds. The
/// instantiation is frozen; changing it changes every derived address and
/// requires a new domain string.
pub fn derive_sub_account(master: &OwnerAddress, sub_account_id: u32) -> OwnerAddress {
    let mut preimage = Vec::with_capacity(SUB_ACCOUNT_DERIVATION_DOMAIN.len().saturating_add(24));
    preimage.extend_from_slice(SUB_ACCOUNT_DERIVATION_DOMAIN);
    preimage.extend_from_slice(master.as_bytes());
    preimage.extend_from_slice(&sub_account_id.to_be_bytes());
    let hash = Keccak256::digest(&preimage);
    let mut out = [0u8; 20];
    out.copy_from_slice(&hash[..20]);
    OwnerAddress::new(out)
}

/// Domain separator for protocol vault addresses.
pub const VAULT_DERIVATION_DOMAIN: &[u8] = b"ProofExchange-vault-v1";

/// A protocol-owned account whose address is derived, not keyed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Vault {
    Insurance(InsurancePoolId),
}

impl Vault {
    fn kind(self) -> u8 {
        match self {
            Self::Insurance(_) => 0,
        }
    }
}

/// `Keccak256(VAULT_DERIVATION_DOMAIN || kind(1) || id)[0..20]`, where the
/// insurance vault's kind is 0 and its id is the pool byte. No key exists for
/// a vault address, so it can never sign. Frozen like [`derive_sub_account`].
pub fn derive_vault(vault: Vault) -> OwnerAddress {
    let mut preimage = Vec::with_capacity(VAULT_DERIVATION_DOMAIN.len().saturating_add(2));
    preimage.extend_from_slice(VAULT_DERIVATION_DOMAIN);
    preimage.push(vault.kind());
    match vault {
        Vault::Insurance(pool) => preimage.push(pool.0),
    }
    let hash = Keccak256::digest(&preimage);
    let mut out = [0u8; 20];
    out.copy_from_slice(&hash[..20]);
    OwnerAddress::new(out)
}

/// Hash a CometBFT chain_id string into the 32-byte form used in the
/// signing envelope. Keccak-256 so every language (Rust, Go, TS) can
/// reproduce the binding without dragging in an extra hash dependency.
/// Called once at genesis / snapshot-load and then cached; callers
/// don't need to re-hash per tx.
pub fn chain_id_from_string(chain_id: &str) -> [u8; 32] {
    let hash = Keccak256::digest(chain_id.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&hash);
    out
}

/// Construct the deterministic signing message for a transaction.
///
/// V3 layout: `DOMAIN_PREFIX(16) || chain_id(32) || action_type(1) || seq_be(8) || payload`
///
/// The `chain_id` field binds the signature to a specific chain. Two
/// chains with the same user keys but different chain_ids will produce
/// mutually invalid signatures, closing the cross-chain replay vector.
pub fn signing_message(chain_id: &[u8; 32], action_type: u8, seq: u64, payload: &[u8]) -> Vec<u8> {
    // 16 (domain prefix) + 32 (chain_id) + 1 (action_type) + 8 (seq) + payload
    let cap = DOMAIN_PREFIX
        .len()
        .saturating_add(32)
        .saturating_add(9)
        .saturating_add(payload.len());
    let mut msg = Vec::with_capacity(cap);
    msg.extend_from_slice(DOMAIN_PREFIX);
    msg.extend_from_slice(chain_id);
    msg.push(action_type);
    msg.extend_from_slice(&seq.to_be_bytes());
    msg.extend_from_slice(payload);
    msg
}

/// Domain separator for transactions in a version 3 envelope, signed by a
/// registered key.
const REGISTERED_DOMAIN_PREFIX: &[u8] = b"ProofExchange-v4";

/// The bytes a registered key signs for a version 3 envelope:
/// `"ProofExchange-v4"(16) || chain_id(32) || version(1) || action_type(1)
/// || seq_be(8) || address(20) || payload`.
pub fn registered_signing_message(
    chain_id: &[u8; 32],
    action_type: u8,
    seq: u64,
    address: &crate::types::OwnerAddress,
    payload: &[u8],
) -> Vec<u8> {
    let cap = REGISTERED_DOMAIN_PREFIX
        .len()
        .saturating_add(62)
        .saturating_add(payload.len());
    let mut msg = Vec::with_capacity(cap);
    msg.extend_from_slice(REGISTERED_DOMAIN_PREFIX);
    msg.extend_from_slice(chain_id);
    msg.push(crate::codec::REGISTERED_ENVELOPE_VERSION);
    msg.push(action_type);
    msg.extend_from_slice(&seq.to_be_bytes());
    msg.extend_from_slice(address.as_bytes());
    msg.extend_from_slice(payload);
    msg
}

/// Verify a version 3 signature by `key` over [`registered_signing_message`].
/// The engine and the gateway both call this, so they accept the same
/// signatures.
#[cfg(feature = "ml-dsa")]
pub fn verify_registered(
    chain_id: &[u8; 32],
    key: &crate::keys::PublicKey,
    signature: &crate::keys::KeySignature,
    action_type: u8,
    seq: u64,
    payload: &[u8],
) -> Result<(), ExecError> {
    let msg = registered_signing_message(chain_id, action_type, seq, &key.address(), payload);
    verify_key_signature(key, signature, &msg)
}

/// Verify a detached signature using a scheme-tagged key.
///
/// The caller supplies the preimage and is responsible for domain separation,
/// scope and, when required, checking that the key is registered.
#[cfg(feature = "ml-dsa")]
pub fn verify_key_signature(
    key: &crate::keys::PublicKey,
    signature: &crate::keys::KeySignature,
    message: &[u8],
) -> Result<(), ExecError> {
    use crate::keys::Scheme;
    if signature.scheme() != key.scheme() {
        return Err(ExecError::InvalidSignature);
    }
    match key.scheme() {
        Scheme::Ed25519 => {
            let public: [u8; 32] = key
                .as_bytes()
                .try_into()
                .map_err(|_| ExecError::InvalidSignature)?;
            let signature: [u8; 64] = signature
                .as_bytes()
                .try_into()
                .map_err(|_| ExecError::InvalidSignature)?;
            verify_ed25519_signature(&public, &signature, message)
        }
        Scheme::MlDsa65 => aws_lc_rs::signature::UnparsedPublicKey::new(
            &aws_lc_rs::signature::ML_DSA_65,
            key.as_bytes(),
        )
        .verify(message, signature.as_bytes())
        .map_err(|_| ExecError::InvalidSignature),
    }
}

/// Verify an Ed25519 signature over the canonical v3 signing message.
///
/// Uses `verify_strict` which rejects non-canonical S values and small-order
/// public keys, matching Solana's signature verification behavior.
pub fn verify_signature(
    chain_id: &[u8; 32],
    pubkey: &[u8; 32],
    signature: &[u8; 64],
    action_type: u8,
    seq: u64,
    payload: &[u8],
) -> Result<(), ExecError> {
    let msg = signing_message(chain_id, action_type, seq, payload);
    verify_ed25519_signature(pubkey, signature, &msg)
}

pub(crate) fn verify_ed25519_signature(
    pubkey: &[u8; 32],
    signature: &[u8; 64],
    message: &[u8],
) -> Result<(), ExecError> {
    let verifying_key =
        VerifyingKey::from_bytes(pubkey).map_err(|_| ExecError::InvalidSignature)?;
    verifying_key
        .verify_strict(message, &Signature::from_bytes(signature))
        .map_err(|_| ExecError::InvalidSignature)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    /// Both schemes verify their own signature and refuse a changed message
    /// or a signature of the other scheme.
    #[cfg(feature = "ml-dsa")]
    #[test]
    fn verify_registered_checks_each_scheme() {
        use crate::keys::{KeySignature, PublicKey, Scheme};
        use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};

        let ed = SigningKey::from_bytes(&[7; 32]);
        let ed_key = PublicKey::new(Scheme::Ed25519, ed.verifying_key().to_bytes().to_vec())
            .expect("Ed25519 key length");
        let ml = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).expect("ML-DSA-65 key generates");
        let ml_key = PublicKey::new(Scheme::MlDsa65, ml.public_key().as_ref().to_vec())
            .expect("ML-DSA-65 key length");
        let sign = |key: &PublicKey, payload: &[u8]| -> KeySignature {
            let msg = registered_signing_message(&UNBOUND_CHAIN_ID, 9, 1, &key.address(), payload);
            let bytes = match key.scheme() {
                Scheme::Ed25519 => {
                    use ed25519_dalek::Signer;
                    ed.sign(&msg).to_bytes().to_vec()
                }
                Scheme::MlDsa65 => {
                    let mut out = vec![0; ML_DSA_65_SIGNING.signature_len()];
                    let len = ml.sign(&msg, &mut out).expect("ML-DSA-65 signs");
                    out.truncate(len);
                    out
                }
            };
            KeySignature::new(key.scheme(), bytes).expect("signature length")
        };
        for key in [&ed_key, &ml_key] {
            let signature = sign(key, b"payload");
            assert!(
                verify_registered(&UNBOUND_CHAIN_ID, key, &signature, 9, 1, b"payload").is_ok(),
                "{:?} verifies its own signature",
                key.scheme()
            );
            assert!(
                matches!(
                    verify_registered(&UNBOUND_CHAIN_ID, key, &signature, 9, 1, b"changed"),
                    Err(ExecError::InvalidSignature)
                ),
                "{:?} refuses a changed payload",
                key.scheme()
            );
        }
        assert!(
            matches!(
                verify_registered(&UNBOUND_CHAIN_ID, &ml_key, &sign(&ed_key, b"p"), 9, 1, b"p"),
                Err(ExecError::InvalidSignature)
            ),
            "a signature of the other scheme is refused"
        );
    }

    fn test_keypair() -> SigningKey {
        SigningKey::from_bytes(&[0x42; 32])
    }

    const TEST_CHAIN: [u8; 32] = [0u8; 32];

    fn sign(key: &SigningKey, action_type: u8, seq: u64, payload: &[u8]) -> [u8; 64] {
        use ed25519_dalek::Signer;
        let msg = signing_message(&TEST_CHAIN, action_type, seq, payload);
        let sig = key.sign(&msg);
        sig.to_bytes()
    }

    #[test]
    fn sign_verify_round_trip() {
        let key = test_keypair();
        let pubkey = key.verifying_key().to_bytes();
        let payload = b"test payload";
        let sig = sign(&key, 0x01, 42, payload);
        assert!(verify_signature(&TEST_CHAIN, &pubkey, &sig, 0x01, 42, payload).is_ok());
    }

    #[test]
    fn wrong_key_fails() {
        let key = test_keypair();
        let wrong_key = SigningKey::from_bytes(&[0x43; 32]);
        let wrong_pubkey = wrong_key.verifying_key().to_bytes();
        let payload = b"test payload";
        let sig = sign(&key, 0x01, 42, payload);
        assert!(verify_signature(&TEST_CHAIN, &wrong_pubkey, &sig, 0x01, 42, payload).is_err());
    }

    #[test]
    fn tampered_payload_fails() {
        let key = test_keypair();
        let pubkey = key.verifying_key().to_bytes();
        let payload = b"test payload";
        let sig = sign(&key, 0x01, 42, payload);
        assert!(verify_signature(&TEST_CHAIN, &pubkey, &sig, 0x01, 42, b"tampered").is_err());
    }

    #[test]
    fn tampered_signature_fails() {
        let key = test_keypair();
        let pubkey = key.verifying_key().to_bytes();
        let payload = b"test payload";
        let mut sig = sign(&key, 0x01, 42, payload);
        sig[0] ^= 0xFF;
        assert!(verify_signature(&TEST_CHAIN, &pubkey, &sig, 0x01, 42, payload).is_err());
    }

    #[test]
    fn wrong_action_type_fails() {
        let key = test_keypair();
        let pubkey = key.verifying_key().to_bytes();
        let payload = b"test payload";
        let sig = sign(&key, 0x01, 42, payload);
        assert!(verify_signature(&TEST_CHAIN, &pubkey, &sig, 0x02, 42, payload).is_err());
    }

    #[test]
    fn wrong_seq_fails() {
        let key = test_keypair();
        let pubkey = key.verifying_key().to_bytes();
        let payload = b"test payload";
        let sig = sign(&key, 0x01, 42, payload);
        assert!(verify_signature(&TEST_CHAIN, &pubkey, &sig, 0x01, 43, payload).is_err());
    }

    /// Regression test: a signature generated for chain_id A must
    /// NOT verify against chain_id B. Without this binding, any user
    /// key promoted from dev → testnet → prod would have all their
    /// historical txs re-playable. If this test ever passes trivially
    /// again, v3 signing has been silently downgraded.
    #[test]
    fn v3_cross_chain_replay_rejected() {
        let key = test_keypair();
        let pubkey = key.verifying_key().to_bytes();
        let payload = b"mint 1M";
        let chain_a = chain_id_from_string("proof-dev-1");
        let chain_b = chain_id_from_string("proof-prod-1");
        assert_ne!(chain_a, chain_b);

        // Sign for chain A.
        use ed25519_dalek::Signer;
        let sig_a = key
            .sign(&signing_message(&chain_a, 0x01, 7, payload))
            .to_bytes();

        // Must verify against chain A.
        assert!(verify_signature(&chain_a, &pubkey, &sig_a, 0x01, 7, payload).is_ok());
        // Must NOT verify against chain B.
        assert!(verify_signature(&chain_b, &pubkey, &sig_a, 0x01, 7, payload).is_err());
    }

    #[test]
    fn pubkey_to_owner_deterministic() {
        let key = test_keypair();
        let pubkey = key.verifying_key().to_bytes();
        let a = pubkey_to_owner(&pubkey);
        let b = pubkey_to_owner(&pubkey);
        assert_eq!(a, b);
        assert_ne!(a, [0u8; 20]);
    }

    #[test]
    fn pubkey_to_owner_different_keys_different_owners() {
        let k1 = SigningKey::from_bytes(&[0x01; 32]);
        let k2 = SigningKey::from_bytes(&[0x02; 32]);
        let o1 = pubkey_to_owner(&k1.verifying_key().to_bytes());
        let o2 = pubkey_to_owner(&k2.verifying_key().to_bytes());
        assert_ne!(o1, o2);
    }

    #[test]
    fn signing_message_includes_domain_separator() {
        let msg = signing_message(&TEST_CHAIN, 0x01, 1, b"payload");
        assert!(msg.starts_with(DOMAIN_PREFIX));
    }

    #[test]
    fn signing_message_deterministic() {
        let a = signing_message(&TEST_CHAIN, 0x01, 42, b"payload");
        let b = signing_message(&TEST_CHAIN, 0x01, 42, b"payload");
        assert_eq!(a, b);
    }

    /// The instantiation is frozen: these vectors must match byte-for-byte.
    #[test]
    fn derive_sub_account_golden_vectors_are_frozen() {
        let vectors: [(&[u8; 20], u32, &str); 4] = [
            (&[0xaa; 20], 1, "0a886444bda9f5afa621054d9b4d6ae9c0d4bdb7"),
            (
                &[0x11; 20],
                0xDEADBEEF,
                "2eddfeb4b455de6de44a8340610a15defd9cab9d",
            ),
            (&[0x00; 20], 2, "fb0de5d58603e96d7d5fea63bbd3adbf33ba97ec"),
            (
                &[0x42; 20],
                u32::MAX,
                "e7209241aa6c581de222b4671f8586cf8ddf33c7",
            ),
        ];
        for (master, sub_account_id, expected) in vectors {
            let derived = derive_sub_account(&OwnerAddress::new(*master), sub_account_id);
            let hex: String = derived
                .as_bytes()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            assert_eq!(
                hex, expected,
                "frozen sub-account derivation vector changed for \
                 sub_account_id {sub_account_id}"
            );
        }
    }

    /// A different domain must not produce any frozen vector address: the
    /// domain keeps the derived-address space disjoint from every other
    /// Keccak preimage in the system.
    #[test]
    fn derive_sub_account_other_domain_never_matches_frozen_vectors() {
        let cases: [(&[u8; 20], u32); 4] = [
            (&[0xaa; 20], 1),
            (&[0x11; 20], 0xDEADBEEF),
            (&[0x00; 20], 2),
            (&[0x42; 20], u32::MAX),
        ];
        let frozen: Vec<OwnerAddress> = cases
            .iter()
            .map(|(master, sub_account_id)| {
                derive_sub_account(&OwnerAddress::new(**master), *sub_account_id)
            })
            .collect();

        for domain in [
            b"ProofExchange-sub-account-v2".as_slice(),
            b"proofexchange-sub-account-v1",
            b"ProofExchange-sub-account",
            b"ProofExchange-v3",
        ] {
            for (master, sub_account_id) in cases {
                let mut preimage = Vec::with_capacity(domain.len() + 24);
                preimage.extend_from_slice(domain);
                preimage.extend_from_slice(master);
                preimage.extend_from_slice(&sub_account_id.to_be_bytes());
                let hash = Keccak256::digest(&preimage);
                let mut other = [0u8; 20];
                other.copy_from_slice(&hash[..20]);
                assert!(
                    !frozen.contains(&OwnerAddress::new(other)),
                    "domain {domain:?} reproduced a frozen sub-account address"
                );
            }
        }
    }

    /// Regenerate: print `derive_vault` for each pool and paste the hex.
    #[test]
    fn derive_vault_golden_vectors_are_frozen() {
        let vectors: [(u8, &str); 3] = [
            (0, "f87da77f118cfaead95a77acb4b79ae9b765e425"),
            (1, "06c04f4a7a58785bbfecc565a4799ad600bb18f4"),
            (u8::MAX, "950957025e3ad4a58c8f42f0347a7e22a7573219"),
        ];
        for (pool, expected) in vectors {
            let derived = derive_vault(Vault::Insurance(InsurancePoolId(pool)));
            let hex: String = derived
                .as_bytes()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            assert_eq!(
                hex, expected,
                "frozen insurance vault vector changed for pool {pool}"
            );
            assert_ne!(
                derived,
                derive_sub_account(&OwnerAddress::new([pool; 20]), u32::from(pool)),
                "vault and sub-account domains collide"
            );
        }
    }

    // -------------------------------------------------------------------
    // Stress tests
    // -------------------------------------------------------------------

    #[test]
    fn stress_10000_unique_keypairs_sign_verify() {
        for i in 0u32..10_000 {
            let mut seed = [0u8; 32];
            seed[0..4].copy_from_slice(&i.to_le_bytes());
            let key = SigningKey::from_bytes(&seed);
            let pubkey = key.verifying_key().to_bytes();
            let payload = i.to_be_bytes();
            let sig = sign(&key, 0x01, i as u64, &payload);
            assert!(
                verify_signature(&TEST_CHAIN, &pubkey, &sig, 0x01, i as u64, &payload).is_ok(),
                "round-trip failed at i={i}"
            );
        }
    }

    #[test]
    fn stress_10000_keypairs_no_address_collisions() {
        use std::collections::HashSet;
        let mut seen = HashSet::new();
        for i in 0u32..10_000 {
            let mut seed = [0u8; 32];
            seed[0..4].copy_from_slice(&i.to_le_bytes());
            let key = SigningKey::from_bytes(&seed);
            let owner = pubkey_to_owner(&key.verifying_key().to_bytes());
            assert!(seen.insert(owner), "address collision at i={i}");
        }
        assert_eq!(seen.len(), 10_000);
    }

    #[test]
    fn stress_variable_payload_sizes() {
        let key = test_keypair();
        let pubkey = key.verifying_key().to_bytes();

        for size in [
            0, 1, 15, 16, 31, 32, 63, 64, 127, 128, 255, 256, 512, 1024, 4096, 8192,
        ] {
            let payload: Vec<u8> = (0..size).map(|i| (i & 0xFF) as u8).collect();
            let sig = sign(&key, 0x03, 99, &payload);
            assert!(
                verify_signature(&TEST_CHAIN, &pubkey, &sig, 0x03, 99, &payload).is_ok(),
                "failed for payload size {size}"
            );
        }
    }

    #[test]
    fn stress_all_action_types_all_seqs() {
        let key = test_keypair();
        let pubkey = key.verifying_key().to_bytes();
        let payload = b"test";

        // Action-type bytes 0x01..=0x0F; the preimage does not care whether a byte
        // is assigned (0x0E and 0x0F are retired), only that it is covered.
        for action_type in 0x01u8..=0x0F {
            // Boundary seq values
            for seq in [0u64, 1, u64::MAX / 2, u64::MAX - 1, u64::MAX] {
                let sig = sign(&key, action_type, seq, payload);
                assert!(
                    verify_signature(&TEST_CHAIN, &pubkey, &sig, action_type, seq, payload).is_ok(),
                    "failed for action={action_type:#x} seq={seq}"
                );
                // Wrong action_type should fail
                let wrong_at = if action_type == 0x0F {
                    0x01
                } else {
                    action_type + 1
                };
                assert!(
                    verify_signature(&TEST_CHAIN, &pubkey, &sig, wrong_at, seq, payload).is_err(),
                    "should fail with wrong action_type at={action_type:#x}"
                );
            }
        }
    }

    #[test]
    fn stress_tamper_every_byte_of_signature() {
        let key = test_keypair();
        let pubkey = key.verifying_key().to_bytes();
        let payload = b"important data";
        let sig = sign(&key, 0x01, 1, payload);

        for byte_idx in 0..64 {
            let mut tampered = sig;
            tampered[byte_idx] ^= 0x01; // flip one bit
            assert!(
                verify_signature(&TEST_CHAIN, &pubkey, &tampered, 0x01, 1, payload).is_err(),
                "tampered byte {byte_idx} should invalidate signature"
            );
        }
    }

    #[test]
    fn stress_tamper_every_byte_of_payload() {
        let key = test_keypair();
        let pubkey = key.verifying_key().to_bytes();
        let payload: Vec<u8> = (0u8..=255).collect();
        let sig = sign(&key, 0x01, 1, &payload);

        for byte_idx in 0..payload.len() {
            let mut tampered = payload.clone();
            tampered[byte_idx] ^= 0xFF;
            assert!(
                verify_signature(&TEST_CHAIN, &pubkey, &sig, 0x01, 1, &tampered).is_err(),
                "tampered payload byte {byte_idx} should fail"
            );
        }
    }

    #[test]
    fn stress_boundary_pubkeys() {
        // All-zeros pubkey should fail (low-order point)
        let zero_pubkey = [0u8; 32];
        let fake_sig = [0u8; 64];
        assert!(verify_signature(&TEST_CHAIN, &zero_pubkey, &fake_sig, 0x01, 1, b"x").is_err());

        // All-ones pubkey should fail (not on curve)
        let ones_pubkey = [0xFF; 32];
        assert!(verify_signature(&TEST_CHAIN, &ones_pubkey, &fake_sig, 0x01, 1, b"x").is_err());
    }
}
