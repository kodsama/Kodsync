// SPDX-License-Identifier: AGPL-3.0-only
//! ML-DSA-87 (FIPS 204) signing. A public key is the raw 2592-byte key, with no
//! suite byte. Every signature is a P1 CMS container (`cms`): the signed message
//! is its eContent, and `sign` and `verify` take and give that form.

use crate::cms;
#[cfg(any(test, feature = "test-support"))]
use ml_dsa::KeyExport;
#[cfg(any(test, feature = "test-support"))]
use ml_dsa::signature::Keypair;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa87};
use sha2::{Digest, Sha512};

/// A public key: the raw ML-DSA-87 encoding.
pub const SIGN_PUB_BYTES: usize = 2592;
/// A raw ML-DSA-87 signature.
pub const ML_SIG_BYTES: usize = 4627;
/// The ML-DSA-87 seed, which FIPS 204 calls xi.
pub const SEED_BYTES: usize = 32;

/// SHA-512 of the raw public key, cut to 32 bytes. A CMS signer names its key by it.
pub fn key_identifier(raw_public: &[u8]) -> [u8; 32] {
    let digest = Sha512::digest(raw_public);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest[..32]);
    out
}

/// Decoded keys by the SHA-512 of their bytes. 4096 keys is far more than any
/// pool holds, and bounds the memory the cache can take.
const KEY_CACHE_MAX: usize = 4096;

static KEY_CACHE: std::sync::Mutex<std::collections::BTreeMap<[u8; 64], SignPub>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// The seed `rho` that opens an ML-DSA public key; `t1` follows it.
const RHO_BYTES: usize = 32;

#[derive(Clone)]
pub struct SignPub {
    key: ml_dsa::VerifyingKey<MlDsa87>,
    raw: Vec<u8>,
}

impl SignPub {
    /// The raw key, 2592 bytes. `None` for any other length.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != SIGN_PUB_BYTES {
            return None;
        }
        Self::from_raw(bytes)
    }

    /// The raw key, as a CMS signer's identifier is computed from it. A key whose
    /// `t1` is all zero is refused: under it the signature with `z = 0` and no
    /// hints verifies for every message, so anyone could sign as its device.
    pub fn from_raw(raw: &[u8]) -> Option<Self> {
        if raw
            .get(RHO_BYTES..)
            .is_some_and(|t1| t1.iter().all(|&b| b == 0))
        {
            return None;
        }
        let enc = EncodedVerifyingKey::<MlDsa87>::try_from(raw).ok()?;
        Some(Self {
            key: ml_dsa::VerifyingKey::decode(&enc),
            raw: raw.to_vec(),
        })
    }

    /// As `from_bytes`, but a key seen before is copied from a cache: decoding a
    /// 2592-byte key costs more than the signature check, and the same device keys
    /// check every request. The cache is cleared when it fills, so it stays bounded.
    pub fn cached(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != SIGN_PUB_BYTES {
            return None;
        }
        let id: [u8; 64] = Sha512::digest(bytes).into();
        let mut cache = KEY_CACHE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(key) = cache.get(&id) {
            return Some(key.clone());
        }
        let key = Self::from_bytes(bytes)?;
        if cache.len() >= KEY_CACHE_MAX {
            cache.clear();
        }
        cache.insert(id, key.clone());
        Some(key)
    }

    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    pub fn key_identifier(&self) -> [u8; 32] {
        key_identifier(&self.raw)
    }

    /// Checks a P1 signature of `message`: `signature` is the CMS container.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        cms::verify_p1(self, message, signature)
    }

    /// Checks a bare ML-DSA-87 signature with the empty context.
    pub(crate) fn verify_raw(&self, message: &[u8], raw_signature: &[u8]) -> bool {
        let Ok(enc) = EncodedSignature::<MlDsa87>::try_from(raw_signature) else {
            return false;
        };
        ml_dsa::Signature::decode(&enc)
            .is_some_and(|sig| self.key.verify_with_context(message, &[], &sig))
    }
}

#[cfg(any(test, feature = "test-support"))]
/// An ML-DSA-87 signing key, built from its 32-byte seed.
pub struct SignKey(ml_dsa::SigningKey<MlDsa87>);

#[cfg(any(test, feature = "test-support"))]
impl SignKey {
    pub fn from_seed(xi: &[u8; SEED_BYTES]) -> Self {
        Self(ml_dsa::SigningKey::from_seed(&(*xi).into()))
    }

    /// The key a 32-byte secret names. `None` for any other length.
    pub fn from_secret(secret: &[u8]) -> Option<Self> {
        <&[u8; SEED_BYTES]>::try_from(secret)
            .ok()
            .map(Self::from_seed)
    }

    /// The raw ML-DSA-87 public key, 2592 bytes.
    pub fn public(&self) -> Vec<u8> {
        self.0.verifying_key().to_bytes().to_vec()
    }

    pub fn verifying(&self) -> SignPub {
        SignPub::from_bytes(&self.public()).expect("our own public key is well formed")
    }

    /// The P1 signature of `message`. Hedged: the ML-DSA signing randomness comes
    /// from the OS RNG, as the Dart side does, so the same input signs differently each time.
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        cms::sign_p1(self, message)
    }

    /// The bare ML-DSA-87 signature with the empty context, for a CMS container to carry.
    pub(crate) fn sign_raw(&self, message: &[u8]) -> Vec<u8> {
        self.0
            .expanded_key()
            .sign_randomized(message, &[], &mut getrandom::SysRng)
            .expect("empty context is within the limit")
            .encode()
            .to_vec()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_key_whose_t1_is_zero_is_refused() {
        let mut raw = vec![0u8; SIGN_PUB_BYTES];
        raw[..RHO_BYTES].fill(7);
        assert!(SignPub::from_bytes(&raw).is_none());
        assert!(SignPub::cached(&raw).is_none());
        raw[RHO_BYTES] = 1;
        assert!(SignPub::from_bytes(&raw).is_some());
    }

    #[test]
    fn a_full_key_cache_is_emptied_and_the_key_that_filled_it_is_still_answered() {
        // Decoding real keys to fill the cache would take far longer than the check.
        let filler = SignPub::from_bytes(&SignKey::from_seed(&[1; SEED_BYTES]).public()).unwrap();
        {
            let mut cache = KEY_CACHE.lock().unwrap();
            cache.clear();
            for i in 0..KEY_CACHE_MAX {
                let mut id = [0u8; 64];
                id[..8].copy_from_slice(&(i as u64).to_be_bytes());
                cache.insert(id, filler.clone());
            }
        }
        let public = SignKey::from_seed(&[2; SEED_BYTES]).public();
        let answered = SignPub::cached(&public).expect("a key of the right length");
        assert_eq!(answered.raw(), public.as_slice());
        assert!(KEY_CACHE.lock().unwrap().len() < KEY_CACHE_MAX);
    }

    #[test]
    fn a_cached_key_is_the_same_key_and_other_lengths_are_refused() {
        let key = SignKey::from_seed(&[7; SEED_BYTES]);
        let public = key.public();
        let first = SignPub::cached(&public).expect("well formed");
        let again = SignPub::cached(&public).expect("cached");
        assert_eq!(first.raw(), again.raw());
        assert!(SignPub::cached(&public[1..]).is_none());
    }

    use super::*;

    fn key(seed: u8) -> SignKey {
        SignKey::from_seed(&[seed; SEED_BYTES])
    }

    #[test]
    fn a_key_signs_what_its_public_key_verifies() {
        let key = key(9);
        let public = SignPub::from_bytes(&key.public()).unwrap();
        let sig = key.sign(b"m");
        assert!(public.verify(b"m", &sig));
        assert!(!public.verify(b"n", &sig));
        assert_ne!(
            sig,
            key.sign(b"m"),
            "hedged: each signing draws fresh randomness"
        );
        assert!(public.verify(b"m", &key.sign(b"m")));
    }

    #[test]
    fn a_signature_that_is_not_p1_is_refused() {
        let key = key(9);
        let public = key.verifying();
        let sig = key.sign(b"m");
        assert!(!public.verify(b"m", &sig[..sig.len() - 1]));
        let mut long = sig.clone();
        long.push(0);
        assert!(!public.verify(b"m", &long));
        assert!(!public.verify(b"m", &[]));
    }

    #[test]
    fn keys_of_another_length_are_refused() {
        let public = key(1).public();
        assert_eq!(public.len(), SIGN_PUB_BYTES);
        assert!(SignPub::from_bytes(&public[1..]).is_none());
        let mut longer = public;
        longer.push(0);
        assert!(SignPub::from_bytes(&longer).is_none());
    }

    #[test]
    fn the_secret_must_be_a_32_byte_seed() {
        assert!(SignKey::from_secret(&[1; SEED_BYTES]).is_some());
        assert!(SignKey::from_secret(&[1; 31]).is_none());
        assert!(SignKey::from_secret(&[1; 64]).is_none());
    }

    /// A raw signature of any other length is refused without being parsed.
    #[test]
    fn a_raw_signature_of_the_wrong_length_is_refused() {
        let key = SignKey::from_seed(&[7; SEED_BYTES]);
        assert!(!key.verifying().verify_raw(b"m", &[0; 10]));
    }

    /// The Dart package's ML-DSA-87 vectors: its seed gives this crate's key,
    /// and its raw signatures verify here.
    #[test]
    fn ml_dsa_seed_gives_the_dart_key_and_its_signatures_verify() {
        let v: serde_json::Value = serde_json::from_str(include_str!(
            "../../kodsync/test/vectors/pq_interop_from_dart.json"
        ))
        .unwrap();
        for c in v["mlDsa87"].as_array().unwrap() {
            let seed: [u8; SEED_BYTES] = unhex(&c["seed"]).try_into().unwrap();
            let key = SignKey::from_seed(&seed);
            let pk = unhex(&c["pk"]);
            assert_eq!(key.public(), pk);
            let public = SignPub::from_bytes(&pk).unwrap();
            assert!(public.verify_raw(&unhex(&c["msg"]), &unhex(&c["sig"])));
        }
    }

    fn unhex(s: &serde_json::Value) -> Vec<u8> {
        let s = s.as_str().unwrap();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
}
