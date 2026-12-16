// SPDX-License-Identifier: AGPL-3.0-only
//! Wire formats: canonical base64url, the id shapes and the device description
//! every registering route takes. Anything else is `400 invalid_request`.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;

use crate::cms;
use crate::error::ApiError;
use crate::protocol::SIGNATURE_MAX_BYTES;
use crate::protocol::{WRAP_INNER_BYTES, box_pub_ok};
use crate::sign::SignPub;

pub const CROCKFORD: &str = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

pub fn b64u(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Rejects padding and non-canonical trailing bits.
pub fn decode_b64u(field: &str, text: &str) -> Result<Vec<u8>, ApiError> {
    URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| ApiError::invalid(field, "Not canonical base64url without padding."))
}

/// A sealed payload, non-empty and at most `max` bytes once decoded.
pub fn decode_sealed(field: &str, text: &str, max: usize) -> Result<Vec<u8>, ApiError> {
    let bytes = decode_b64u(field, text)?;
    if bytes.is_empty() || bytes.len() > max {
        return Err(ApiError::invalid(
            field,
            format!("Must decode to 1 to {max} bytes."),
        ));
    }
    Ok(bytes)
}

pub fn decode_exact<const N: usize>(field: &str, text: &str) -> Result<[u8; N], ApiError> {
    decode_b64u(field, text)?
        .try_into()
        .map_err(|_| ApiError::invalid(field, format!("Must decode to {N} bytes.")))
}

/// 16 random bytes as 22 canonical characters: device ids and offer ids.
pub fn check_id22(field: &str, text: &str) -> Result<(), ApiError> {
    if text.len() == 22 && decode_b64u(field, text).is_ok_and(|b| b.len() == 16) {
        Ok(())
    } else {
        Err(ApiError::invalid(
            field,
            "Must be 22 characters of base64url (16 bytes).",
        ))
    }
}

pub fn check_pool_id(field: &str, text: &str) -> Result<(), ApiError> {
    if text.len() == 16 && text.chars().all(|c| CROCKFORD.contains(c)) {
        Ok(())
    } else {
        Err(ApiError::invalid(
            field,
            "Must be 16 uppercase Crockford base32 symbols.",
        ))
    }
}

pub fn check_app(field: &str, text: &str) -> Result<(), ApiError> {
    let mut chars = text.chars();
    let ok = (2..=32).contains(&text.len())
        && chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if ok {
        Ok(())
    } else {
        Err(ApiError::invalid(
            field,
            "Must be 2 to 32 of a-z, 0-9 and -, starting with a letter.",
        ))
    }
}

/// A sealed blob of an exact length, e.g. a 1801-byte wrap.
pub fn decode_blob(field: &str, text: &str, len: usize) -> Result<Vec<u8>, ApiError> {
    let bytes = decode_b64u(field, text)?;
    if bytes.len() == len {
        Ok(bytes)
    } else {
        Err(ApiError::invalid(
            field,
            format!("Must decode to {len} bytes."),
        ))
    }
}

/// A box (KEM) key: a raw ML-KEM-1024 encapsulation key.
pub fn decode_box_pub(field: &str, text: &str) -> Result<Vec<u8>, ApiError> {
    let bytes = decode_b64u(field, text)?;
    if !box_pub_ok(&bytes) {
        return Err(ApiError::invalid(
            field,
            "Must be a raw ML-KEM-1024 public key: 1568 bytes.",
        ));
    }
    Ok(bytes)
}

/// A signing key: a raw ML-DSA-87 public key. `SignPub::from_bytes` checks the
/// length, so nobody registers a key that no signature can verify against.
pub fn decode_sign_pub(field: &str, text: &str) -> Result<Vec<u8>, ApiError> {
    let bytes = decode_b64u(field, text)?;
    if SignPub::from_bytes(&bytes).is_none() {
        return Err(ApiError::invalid(
            field,
            "Must be a raw ML-DSA-87 public key: 2592 bytes.",
        ));
    }
    Ok(bytes)
}

/// A signature: one P1 CMS container (`cms`) over the signed message. Its
/// structure is checked here; the signature is checked against the key later.
pub fn decode_signature(field: &str, text: &str) -> Result<Vec<u8>, ApiError> {
    let bytes = decode_b64u(field, text)?;
    if bytes.len() > SIGNATURE_MAX_BYTES || cms::content(&bytes).is_none() {
        return Err(ApiError::invalid(
            field,
            "Must be a CMS SignedData signature (P1) with an ML-DSA-87 signer.",
        ));
    }
    Ok(bytes)
}

/// A wrap: a P3 envelope under the wrap key whose content is the P2 envelope to
/// the device's box key. The server checks the outer layer and the inner size.
pub fn decode_wrap(field: &str, text: &str) -> Result<Vec<u8>, ApiError> {
    let bytes = decode_b64u(field, text)?;
    if !cms::check_wrap(&bytes, WRAP_INNER_BYTES) {
        return Err(ApiError::invalid(
            field,
            "Must be a CMS P3 envelope under a 32-byte key id, with a 2011-byte inner P2.",
        ));
    }
    Ok(bytes)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceIn {
    pub id: String,
    pub sign_pub: String,
    pub box_pub: String,
    pub platform: String,
    pub client: String,
    pub library: String,
    pub protocol_min: i64,
    pub protocol_max: i64,
}

pub struct Device {
    pub id: String,
    pub sign_pub: Vec<u8>,
    pub box_pub: Vec<u8>,
    pub platform: String,
    pub client: String,
    pub library: String,
    pub protocol_min: u16,
    pub protocol_max: u16,
}

impl DeviceIn {
    /// `prefix` names the field in errors, e.g. `device`.
    pub fn validate(self, prefix: &str) -> Result<Device, ApiError> {
        let f = |name: &str| format!("{prefix}.{name}");
        check_id22(&f("id"), &self.id)?;
        let sign_pub = decode_sign_pub(&f("signPub"), &self.sign_pub)?;
        let box_pub = decode_box_pub(&f("boxPub"), &self.box_pub)?;
        let ok = (1..=32).contains(&self.platform.len())
            && self
                .platform
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
        if !ok {
            return Err(ApiError::invalid(
                &f("platform"),
                "Must be 1 to 32 of a-z, 0-9 and -.",
            ));
        }
        let (protocol_min, protocol_max) = check_versions(
            prefix,
            &self.client,
            &self.library,
            self.protocol_min,
            self.protocol_max,
        )?;
        Ok(Device {
            id: self.id,
            sign_pub,
            box_pub,
            platform: self.platform,
            client: self.client,
            library: self.library,
            protocol_min,
            protocol_max,
        })
    }
}

/// The version fields a device reports on registration and on every session.
/// `prefix` is empty for the top-level fields of a session body.
pub fn check_versions(
    prefix: &str,
    client: &str,
    library: &str,
    min: i64,
    max: i64,
) -> Result<(u16, u16), ApiError> {
    let f = |name: &str| {
        if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}.{name}")
        }
    };
    if !(1..=64).contains(&client.len()) || !client.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return Err(ApiError::invalid(
            &f("client"),
            "Must be 1 to 64 printable ASCII characters.",
        ));
    }
    let library_ok = (1..=32).contains(&library.len())
        && library
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-'));
    if !library_ok {
        return Err(ApiError::invalid(
            &f("library"),
            "Must be 1 to 32 of 0-9, A-Z, a-z, . + and -.",
        ));
    }
    if !(1..=65535).contains(&min) || !(min..=65535).contains(&max) {
        return Err(ApiError::invalid(
            &f("protocolMin"),
            "Need 1 <= protocolMin <= protocolMax <= 65535.",
        ));
    }
    Ok((min as u16, max as u16))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_box_key_is_the_raw_key_at_its_own_length() {
        let mut key = vec![2u8; 1568];
        assert!(decode_box_pub("boxPub", &b64u(&key)).is_ok());
        key.pop();
        assert!(decode_box_pub("boxPub", &b64u(&key)).is_err(), "short");
        key.push(0);
        key.push(0);
        assert!(decode_box_pub("boxPub", &b64u(&key)).is_err(), "long");
    }

    #[test]
    fn a_box_key_of_another_length_is_refused_under_its_field_name() {
        let bytes = vec![2u8; 1569];
        let err = decode_box_pub("boxPub", &b64u(&bytes)).unwrap_err();
        assert_eq!(err.code, "invalid_request");
        assert_eq!(
            err.details.get("field").and_then(|v| v.as_str()),
            Some("boxPub")
        );
    }

    /// A wrap is a P3 envelope around the 2011-byte inner P2. Any other outer
    /// or inner size, a 31-byte key id, or a bare P2 is refused.
    #[test]
    fn a_wrap_is_a_p3_envelope_around_the_inner_p2() {
        use crate::cms::fixtures;
        let inner = |content: usize| {
            fixtures::p2(&[1; 32], &[2; 1568], &[3; 40], &vec![4; content], &[5; 16])
        };
        let wrap = |kek: &[u8], inner: &[u8]| fixtures::p3(kek, &[3; 40], inner, &[5; 16]);
        assert!(decode_wrap("wrap", &b64u(&wrap(&[9; 32], &inner(196)))).is_ok());
        assert!(
            decode_wrap("wrap", &b64u(&wrap(&[9; 31], &inner(196)))).is_err(),
            "a key id of 31 bytes"
        );
        assert!(
            decode_wrap("wrap", &b64u(&wrap(&[9; 32], &inner(195)))).is_err(),
            "a short inner P2"
        );
        assert!(
            decode_wrap("wrap", &b64u(&inner(196))).is_err(),
            "a bare P2 without the outer layer"
        );
        assert!(decode_wrap("wrap", &b64u(&[2u8; 1858])).is_err(), "not CMS");
    }

    #[test]
    fn version_errors_name_the_nested_field() {
        let err = check_versions("session", "", "lib", 1, 1).unwrap_err();
        assert_eq!(
            err.details.get("field").and_then(|v| v.as_str()),
            Some("session.client")
        );
        assert!(check_versions("", "client", "lib", 1, 1).is_ok());
    }

    #[test]
    fn ids_must_be_canonical() {
        let good = b64u(&[7u8; 16]);
        assert!(check_id22("id", &good).is_ok());
        assert!(check_id22("id", &format!("{good}=")).is_err(), "padding");
        // The last character of a 16-byte value carries 4 spare bits; set one.
        let mut loose = good.clone();
        loose.pop();
        loose.push('B');
        assert!(check_id22("id", &loose).is_err(), "trailing bits");
        assert!(check_id22("id", &good[..21]).is_err());
    }

    #[test]
    fn pool_ids_are_uppercase_crockford() {
        assert!(check_pool_id("p", "0123456789ABCDEF").is_ok());
        assert!(check_pool_id("p", "0123456789abcdef").is_err());
        assert!(
            check_pool_id("p", "0123456789ABCDEU").is_err(),
            "U is not in the alphabet"
        );
        assert!(check_pool_id("p", "0123-4567-89AB-CD").is_err());
    }

    #[test]
    fn apps_follow_the_spec_shape() {
        assert!(check_app("a", "notes").is_ok());
        assert!(check_app("a", "x").is_err());
        assert!(check_app("a", "1abc").is_err());
        assert!(check_app("a", "Abc").is_err());
        assert!(check_app("a", &"a".repeat(33)).is_err());
    }
}
