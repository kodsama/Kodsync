// SPDX-License-Identifier: AGPL-3.0-only
//! Envelope builders for the tests: P2 and P3 structures with the profile's
//! shape and caller-chosen bytes. The server never seals anything. This file is
//! compiled into the library's unit tests (`src/cms.rs`) and into the
//! integration tests (`tests/common`), so it depends on nothing else.

const TAG_INT: u8 = 0x02;
const TAG_OCTET: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_SEQ: u8 = 0x30;
const TAG_SET: u8 = 0x31;
const KEK_BYTES: usize = 32;
const GCM_NONCE_BYTES: usize = 12;

/// Bodies of the object identifiers the envelopes use.
mod oid {
    pub const DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
    pub const AUTH_ENVELOPED_DATA: &[u8] = &[
        0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x17,
    ];
    pub const ORI_KEM: &[u8] = &[
        0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x0d, 0x03,
    ];
    pub const ML_KEM_1024: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03];
    pub const HKDF_SHA512: &[u8] = &[
        0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x03, 0x1e,
    ];
    pub const AES256_WRAP: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2d];
    pub const AES256_GCM: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2e];
}

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = body.len();
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let bytes = n.to_be_bytes();
        let digits = &bytes[bytes.iter().position(|&b| b != 0).unwrap_or(7)..];
        out.push(0x80 | digits.len() as u8);
        out.extend_from_slice(digits);
    }
    out.extend_from_slice(body);
    out
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(TAG_SEQ, &cat(parts))
}

fn oid_tlv(body: &[u8]) -> Vec<u8> {
    tlv(TAG_OID, body)
}

fn alg_tlv(body: &[u8]) -> Vec<u8> {
    seq(&[&oid_tlv(body)])
}

/// A P2 envelope to a key with this identifier, with given bytes for the
/// KEM ciphertext, wrapped key, content and mac.
pub fn p2(ski: &[u8], kem_ct: &[u8], wrapped: &[u8], content: &[u8], mac: &[u8]) -> Vec<u8> {
    let kem = seq(&[
        &tlv(TAG_INT, &[0]),
        &tlv(0x80, ski),
        &alg_tlv(oid::ML_KEM_1024),
        &tlv(TAG_OCTET, kem_ct),
        &alg_tlv(oid::HKDF_SHA512),
        &tlv(TAG_INT, &[KEK_BYTES as u8]),
        &alg_tlv(oid::AES256_WRAP),
        &tlv(TAG_OCTET, wrapped),
    ]);
    // ori [4] is IMPLICIT: its body is the OID and the value, with no SEQUENCE.
    let ori = cat(&[&oid_tlv(oid::ORI_KEM), &kem]);
    envelope(&tlv(0xa4, &ori), content, mac)
}

/// A P3 envelope under a symmetric key with this key identifier.
pub fn p3(kek_id: &[u8], wrapped: &[u8], content: &[u8], mac: &[u8]) -> Vec<u8> {
    // [2] IMPLICIT KEKRecipientInfo: its body is the fields, with no SEQUENCE.
    let kek = cat(&[
        &tlv(TAG_INT, &[4]),
        &seq(&[&tlv(TAG_OCTET, kek_id)]),
        &alg_tlv(oid::AES256_WRAP),
        &tlv(TAG_OCTET, wrapped),
    ]);
    p3_with_kek(&kek, content, mac)
}

/// A P3 envelope whose KEKRecipientInfo body is `kek` as given, so a test can
/// break the fields.
pub fn p3_with_kek(kek: &[u8], content: &[u8], mac: &[u8]) -> Vec<u8> {
    envelope(&tlv(0xa2, kek), content, mac)
}

/// The version, the one recipient, the content and the mac, in a ContentInfo.
fn envelope(recipient: &[u8], content: &[u8], mac: &[u8]) -> Vec<u8> {
    let gcm = seq(&[&tlv(TAG_OCTET, &[0; GCM_NONCE_BYTES]), &tlv(TAG_INT, &[16])]);
    let aeci = seq(&[
        &oid_tlv(oid::DATA),
        &seq(&[&oid_tlv(oid::AES256_GCM), &gcm]),
        &tlv(0x80, content),
    ]);
    let env = seq(&[
        &tlv(TAG_INT, &[0]),
        &tlv(TAG_SET, recipient),
        &aeci,
        &tlv(TAG_OCTET, mac),
    ]);
    seq(&[&oid_tlv(oid::AUTH_ENVELOPED_DATA), &tlv(0xa0, &env)])
}
