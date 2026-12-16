// SPDX-License-Identifier: AGPL-3.0-only
//! CMS containers (RFC 5652) of protocol 2. P1 is a signature: ML-DSA-87 in
//! SignedData (RFC 9882) with the signed body as eContent. P2 is an envelope to
//! an ML-KEM-1024 key (RFC 5083 with the KEMRecipientInfo of RFC 9629). P3 is an
//! envelope under a symmetric key (KEKRecipientInfo). The server verifies P1,
//! checks P2 and P3 structure, and never opens either envelope.
//!
//! The reader is strict DER: definite minimal lengths, single-byte tags, no
//! trailing bytes, and every field checked for its exact tag, length and OID.

use crate::auth::sha512;
#[cfg(any(test, feature = "test-support"))]
use crate::sign::SignKey;
use crate::sign::{ML_SIG_BYTES, SignPub};

/// Bodies of the object identifiers the profiles use, without tag and length.
pub mod oid {
    /// 1.2.840.113549.1.7.2
    pub const SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
    /// 1.2.840.113549.1.7.1
    pub const DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
    /// 1.2.840.113549.1.9.3
    pub const CONTENT_TYPE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03];
    /// 1.2.840.113549.1.9.4
    pub const MESSAGE_DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
    /// 2.16.840.1.101.3.4.2.3
    pub const SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
    /// 2.16.840.1.101.3.4.3.19
    pub const ML_DSA_87: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];
    /// 1.2.840.113549.1.9.16.1.23
    pub const AUTH_ENVELOPED_DATA: &[u8] = &[
        0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x17,
    ];
    /// 1.2.840.113549.1.9.16.13.3
    pub const ORI_KEM: &[u8] = &[
        0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x0d, 0x03,
    ];
    /// 2.16.840.1.101.3.4.4.3
    pub const ML_KEM_1024: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03];
    /// 1.2.840.113549.1.9.16.3.30
    pub const HKDF_SHA512: &[u8] = &[
        0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x03, 0x1e,
    ];
    /// 2.16.840.1.101.3.4.1.45
    pub const AES256_WRAP: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2d];
    /// 2.16.840.1.101.3.4.1.46
    pub const AES256_GCM: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2e];
}

const TAG_INT: u8 = 0x02;
const TAG_OCTET: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_SEQ: u8 = 0x30;
const TAG_SET: u8 = 0x31;
const TAG_BITS: u8 = 0x03;
/// The deepest nesting of a DER value, counting the outermost as 1. The client reader uses the same limit.
const MAX_DEPTH: usize = 12;
/// The most children one constructed value may hold, and the most values one
/// check may visit. The client's reader (lib/src/der.dart) uses the same caps,
/// so an input both sides see is refused by both, and before anything is held.
const MAX_CHILDREN: usize = 64;
const MAX_NODES: usize = 4096;
/// ML-KEM-1024 ciphertext.
const KEM_CT_BYTES: usize = 1568;
/// An AES-256 key wrap of a 32-byte content key.
const WRAPPED_KEY_BYTES: usize = 40;
const GCM_NONCE_BYTES: usize = 12;
const GCM_TAG_BYTES: usize = 16;
const KEK_BYTES: i64 = 32;
const SKI_BYTES: usize = 32;

/// A strict DER reader over a byte slice.
#[derive(Clone, Copy)]
struct Der<'a>(&'a [u8]);

impl<'a> Der<'a> {
    fn done(&self) -> bool {
        self.0.is_empty()
    }

    /// The next element: its tag, its body and its whole encoding.
    fn any(&mut self) -> Option<(u8, &'a [u8], &'a [u8])> {
        let (&tag, rest) = self.0.split_first()?;
        if tag & 0x1f == 0x1f {
            return None;
        }
        let (&first, rest) = rest.split_first()?;
        let (len, rest) = if first < 0x80 {
            (usize::from(first), rest)
        } else {
            let n = usize::from(first & 0x7f);
            if n == 0 || n > 4 || rest.len() < n {
                return None;
            }
            let (digits, after) = rest.split_at(n);
            if digits[0] == 0 {
                return None;
            }
            let len = digits
                .iter()
                .fold(0usize, |acc, &b| acc << 8 | usize::from(b));
            if len < 0x80 {
                return None;
            }
            (len, after)
        };
        if rest.len() < len {
            return None;
        }
        let header = self.0.len() - rest.len();
        let whole = &self.0[..header + len];
        let body = &rest[..len];
        self.0 = &rest[len..];
        Some((tag, body, whole))
    }

    fn take(&mut self, tag: u8) -> Option<&'a [u8]> {
        let (found, body, _) = self.any()?;
        (found == tag).then_some(body)
    }

    fn seq(&mut self) -> Option<Der<'a>> {
        self.take(TAG_SEQ).map(Der)
    }

    fn set(&mut self) -> Option<Der<'a>> {
        self.take(TAG_SET).map(Der)
    }

    /// A non-negative INTEGER of one byte with this value.
    fn int(&mut self, value: u8) -> bool {
        self.take(TAG_INT).is_some_and(|b| b == [value])
    }

    fn oid(&mut self, expected: &[u8]) -> bool {
        self.take(TAG_OID).is_some_and(|b| b == expected)
    }

    /// An AlgorithmIdentifier with this OID and no parameters.
    fn alg(&mut self, expected: &[u8]) -> bool {
        self.seq().is_some_and(|mut a| a.oid(expected) && a.done())
    }
}

/// `tag` and the body's length, minimal DER.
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

#[cfg(any(test, feature = "test-support"))]
fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

#[cfg(any(test, feature = "test-support"))]
fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(TAG_SEQ, &cat(parts))
}

#[cfg(any(test, feature = "test-support"))]
fn oid_tlv(body: &[u8]) -> Vec<u8> {
    tlv(TAG_OID, body)
}

#[cfg(any(test, feature = "test-support"))]
fn alg_tlv(body: &[u8]) -> Vec<u8> {
    seq(&[&oid_tlv(body)])
}

/// The total length of the DER element at the start of `bytes`, if it is a
/// SEQUENCE. A chain entry or token knows where its signature ends this way.
pub fn sequence_len(bytes: &[u8]) -> Option<usize> {
    let mut der = Der(bytes);
    let (tag, _, whole) = der.any()?;
    (tag == TAG_SEQ).then_some(whole.len())
}

/// The signed-attributes SET as its signature covers it: tag 0x31, not the
/// implicit [0] the SignerInfo carries.
fn signed_set(attrs_body: &[u8]) -> Vec<u8> {
    tlv(TAG_SET, attrs_body)
}

#[cfg(any(test, feature = "test-support"))]
/// Makes a P1 signature of `content`, which is the body the CMS carries as eContent.
pub fn sign_p1(key: &SignKey, content: &[u8]) -> Vec<u8> {
    build_p1(content, &[signer_info(key, content)])
}

#[cfg(any(test, feature = "test-support"))]
/// One SignerInfo over `content`: the signed attributes, then the signature
/// over their SET encoding.
fn signer_info(key: &SignKey, content: &[u8]) -> Vec<u8> {
    let digest = sha512(content);
    let attrs = cat(&[
        &seq(&[
            &oid_tlv(oid::CONTENT_TYPE),
            &tlv(TAG_SET, &oid_tlv(oid::DATA)),
        ]),
        &seq(&[
            &oid_tlv(oid::MESSAGE_DIGEST),
            &tlv(TAG_SET, &tlv(TAG_OCTET, &digest)),
        ]),
    ]);
    let signature = key.sign_raw(&signed_set(&attrs));
    seq(&[
        &tlv(TAG_INT, &[3]),
        &tlv(0x80, &key.verifying().key_identifier()),
        &alg_tlv(oid::SHA512),
        &tlv(0xa0, &attrs),
        &alg_tlv(oid::ML_DSA_87),
        &tlv(TAG_OCTET, &signature),
    ])
}

#[cfg(any(test, feature = "test-support"))]
/// The SignedData around `signers`, each an encoded SignerInfo.
fn build_p1(content: &[u8], signers: &[Vec<u8>]) -> Vec<u8> {
    let signed = seq(&[
        &tlv(TAG_INT, &[3]),
        &tlv(TAG_SET, &alg_tlv(oid::SHA512)),
        &seq(&[&oid_tlv(oid::DATA), &tlv(0xa0, &tlv(TAG_OCTET, content))]),
        &tlv(TAG_SET, &signers.concat()),
    ]);
    seq(&[&oid_tlv(oid::SIGNED_DATA), &tlv(0xa0, &signed)])
}

/// A P1 signature, parsed but not yet checked.
struct P1<'a> {
    content: &'a [u8],
    ski: &'a [u8],
    digest: &'a [u8],
    attrs: &'a [u8],
    signature: &'a [u8],
}

/// Checks that `der` is exactly one DER value throughout, with the rules of the
/// client reader: no trailing bytes, minimal INTEGERs, valid OIDs and BIT
/// STRINGs, no end-of-contents tags, SET elements in DER order, nesting within
/// `MAX_DEPTH`.
fn check_der(der: &[u8]) -> Option<()> {
    let mut nodes = 0;
    count_node(&mut nodes)?;
    let (tag, body, whole) = Der(der).any()?;
    if whole.len() != der.len() {
        return None;
    }
    check_element(tag, body, 1, &mut nodes)
}

fn count_node(nodes: &mut usize) -> Option<()> {
    *nodes += 1;
    (*nodes <= MAX_NODES).then_some(())
}

fn check_element(tag: u8, body: &[u8], depth: usize, nodes: &mut usize) -> Option<()> {
    if depth > MAX_DEPTH || tag == 0x00 || tag == 0x20 {
        return None;
    }
    if tag & 0xe0 == 0 {
        check_primitive(tag, body)?;
    }
    if tag & 0x20 != 0 {
        let elements = check_children(body, depth + 1, nodes)?;
        if tag == TAG_SET && elements.windows(2).any(|pair| pair[0] >= pair[1]) {
            return None;
        }
    }
    Some(())
}

/// The encodings of the elements of `bytes`, each checked as its own element.
fn check_children<'a>(bytes: &'a [u8], depth: usize, nodes: &mut usize) -> Option<Vec<&'a [u8]>> {
    let mut der = Der(bytes);
    let mut wholes = Vec::new();
    while !der.done() {
        if wholes.len() == MAX_CHILDREN {
            return None;
        }
        let (tag, body, whole) = der.any()?;
        count_node(nodes)?;
        check_element(tag, body, depth, nodes)?;
        wholes.push(whole);
    }
    Some(wholes)
}

/// The content of a universal primitive, checked for its syntax.
fn check_primitive(tag: u8, content: &[u8]) -> Option<()> {
    match tag {
        TAG_INT => {
            if content.is_empty() {
                return None;
            }
            if let [first, second, ..] = content
                && ((*first == 0 && second & 0x80 == 0) || (*first == 0xff && second & 0x80 != 0))
            {
                return None;
            }
        }
        TAG_OID => {
            if content.last()? & 0x80 != 0 {
                return None;
            }
            let mut arc_start = true;
            let mut value: u64 = 0;
            for &byte in content {
                if arc_start && byte == 0x80 {
                    return None;
                }
                arc_start = false;
                if value > (1u64 << 53) >> 7 {
                    return None;
                }
                value = (value << 7) | u64::from(byte & 0x7f);
                if byte & 0x80 == 0 {
                    value = 0;
                    arc_start = true;
                }
            }
        }
        TAG_BITS if content.first() != Some(&0) => return None,
        _ => {}
    }
    Some(())
}

fn parse_p1(der: &[u8]) -> Option<P1<'_>> {
    check_der(der)?;
    let mut top = Der(der);
    let mut info = top.seq()?;
    if !top.done() || !info.oid(oid::SIGNED_DATA) {
        return None;
    }
    let mut data = info.take(0xa0).map(Der)?;
    if !info.done() {
        return None;
    }
    let mut signed = data.seq()?;
    if !data.done() || !signed.int(3) {
        return None;
    }
    let mut digests = signed.set()?;
    if !digests.alg(oid::SHA512) || !digests.done() {
        return None;
    }
    let mut encap = signed.seq()?;
    if !encap.oid(oid::DATA) {
        return None;
    }
    let mut econtent = encap.take(0xa0).map(Der)?;
    let body = econtent.take(TAG_OCTET)?;
    if !econtent.done() || !encap.done() {
        return None;
    }
    // No certificates or CRLs: the key is named by its identifier alone.
    let mut signers = signed.set()?;
    if !signed.done() {
        return None;
    }
    let mut signer = signers.seq()?;
    if !signers.done() || !signer.int(3) {
        return None;
    }
    let ski = signer.take(0x80)?;
    if ski.len() != SKI_BYTES || !signer.alg(oid::SHA512) {
        return None;
    }
    // Signed attributes: exactly contentType (id-data) and messageDigest (64
    // bytes), each with one value, in DER order. Any other attribute, a
    // repeat, or a value count other than one is refused. The client profile
    // is the same, so both sides accept one set of containers.
    let attrs = signer.take(0xa0)?;
    let mut fields = Der(attrs);
    let mut previous: &[u8] = &[];
    let mut count = 0;
    let mut content_type_seen = false;
    let mut digest: Option<&[u8]> = None;
    while !fields.done() {
        let (tag, body, whole) = fields.any()?;
        if tag != TAG_SEQ || whole <= previous {
            return None;
        }
        previous = whole;
        count += 1;
        let mut attr = Der(body);
        let kind = attr.take(TAG_OID)?;
        let mut values = attr.set()?;
        if !attr.done() {
            return None;
        }
        let (value_tag, value, _) = values.any()?;
        if !values.done() {
            return None;
        }
        if kind == oid::CONTENT_TYPE {
            if content_type_seen || value_tag != TAG_OID || value != oid::DATA {
                return None;
            }
            content_type_seen = true;
        } else if kind == oid::MESSAGE_DIGEST {
            if digest.is_some() || value_tag != TAG_OCTET || value.len() != 64 {
                return None;
            }
            digest = Some(value);
        } else {
            return None;
        }
    }
    if count != 2 {
        return None;
    }
    let digest = digest.filter(|_| content_type_seen)?;
    if !signer.alg(oid::ML_DSA_87) {
        return None;
    }
    let signature = signer.take(TAG_OCTET)?;
    if signature.len() != ML_SIG_BYTES || !signer.done() {
        return None;
    }
    Some(P1 {
        content: body,
        ski,
        digest,
        attrs,
        signature,
    })
}

/// The eContent of a P1 container, checked for its structure but not its
/// signature. A reader takes the signed message from here, then verifies.
pub fn content(der: &[u8]) -> Option<&[u8]> {
    parse_p1(der).map(|p| p.content)
}

/// Checks a P1 signature over `content` against `signer`: the signer's
/// identifier, the message digest and the ML-DSA-87 signature.
pub fn verify_p1(signer: &SignPub, content: &[u8], der: &[u8]) -> bool {
    let Some(p) = parse_p1(der) else {
        return false;
    };
    p.content == content
        && p.ski == signer.key_identifier()
        && p.digest == sha512(content)
        && signer.verify_raw(&signed_set(p.attrs), p.signature)
}

/// Structure of a P2 or P3 envelope's AuthEnvelopedData tail: the content
/// encryption (AES-256-GCM, 12-byte nonce, 16-byte tag) and its ciphertext of
/// `content_len` bytes, then the mac.
fn check_content(env: &mut Der<'_>, content_len: usize) -> Option<()> {
    let mut aeci = env.seq()?;
    if !aeci.oid(oid::DATA) {
        return None;
    }
    let mut alg = aeci.seq()?;
    if !alg.oid(oid::AES256_GCM) {
        return None;
    }
    let mut params = alg.seq()?;
    let nonce = params.take(TAG_OCTET)?;
    if nonce.len() != GCM_NONCE_BYTES || !params.int(GCM_TAG_BYTES as u8) || !params.done() {
        return None;
    }
    if !alg.done() {
        return None;
    }
    if aeci.take(0x80)?.len() != content_len || !aeci.done() {
        return None;
    }
    let mac = env.take(TAG_OCTET)?;
    (mac.len() == GCM_TAG_BYTES).then_some(())
}

/// Opens the ContentInfo of an AuthEnvelopedData, with no trailing bytes.
fn auth_enveloped(der: &[u8]) -> Option<Der<'_>> {
    let mut top = Der(der);
    let mut info = top.seq()?;
    if !top.done() || !info.oid(oid::AUTH_ENVELOPED_DATA) {
        return None;
    }
    let mut content = info.take(0xa0).map(Der)?;
    let env = content.seq()?;
    (info.done() && content.done()).then_some(env)
}

/// Checks a P2 envelope's structure. It must have one KEMRecipientInfo keyed
/// by a 32-byte identifier, an ML-KEM-1024 ciphertext of 1568 bytes, a 32-byte
/// KEK from HKDF-SHA-512 wrapping the content key with AES-256, and AES-256-GCM
/// content of `content_len` bytes. The server cannot open it, so it checks
/// the shape and never the keys.
pub fn check_p2(der: &[u8], content_len: usize) -> bool {
    check_p2_inner(der, content_len).is_some()
}

fn check_p2_inner(der: &[u8], content_len: usize) -> Option<()> {
    let mut env = auth_enveloped(der)?;
    if !env.int(0) {
        return None;
    }
    let mut recipients = env.set()?;
    let ori = recipients.take(0xa4)?;
    if !recipients.done() {
        return None;
    }
    let mut ori = Der(ori);
    if !ori.oid(oid::ORI_KEM) {
        return None;
    }
    let mut kem = ori.seq()?;
    if !ori.done() || !kem.int(0) {
        return None;
    }
    if kem.take(0x80)?.len() != SKI_BYTES || !kem.alg(oid::ML_KEM_1024) {
        return None;
    }
    if kem.take(TAG_OCTET)?.len() != KEM_CT_BYTES || !kem.alg(oid::HKDF_SHA512) {
        return None;
    }
    if !kem.take(TAG_INT).is_some_and(|b| b == [KEK_BYTES as u8]) {
        return None;
    }
    if !kem.alg(oid::AES256_WRAP) {
        return None;
    }
    if kem.take(TAG_OCTET)?.len() != WRAPPED_KEY_BYTES || !kem.done() {
        return None;
    }
    check_content(&mut env, content_len)?;
    env.done().then_some(())
}

/// Checks a P3 envelope's structure: one KEKRecipientInfo (version 4) whose
/// key identifier is non-empty, the AES-256 wrap, then the same content and
/// mac as P2.
pub fn check_p3(der: &[u8], content_len: usize) -> bool {
    check_p3_inner(der, content_len, None).is_some()
}

/// Checks an epoch wrap: a P3 envelope under a 32-byte key identifier whose
/// content is an inner P2 envelope of `inner_len` bytes. The server cannot open
/// the outer layer, so the inner one is only sized here.
pub fn check_wrap(der: &[u8], inner_len: usize) -> bool {
    check_p3_inner(der, inner_len, Some(SKI_BYTES)).is_some()
}

fn check_p3_inner(der: &[u8], content_len: usize, key_id_len: Option<usize>) -> Option<()> {
    let mut env = auth_enveloped(der)?;
    if !env.int(0) {
        return None;
    }
    let mut recipients = env.set()?;
    let mut kek = Der(recipients.take(0xa2)?);
    if !recipients.done() || !kek.int(4) {
        return None;
    }
    let mut kekid = kek.seq()?;
    let id = kekid.take(TAG_OCTET)?;
    if id.is_empty() || key_id_len.is_some_and(|n| id.len() != n) || !kekid.done() {
        return None;
    }
    if !kek.alg(oid::AES256_WRAP) || kek.take(TAG_OCTET)?.len() != WRAPPED_KEY_BYTES {
        return None;
    }
    if !kek.done() {
        return None;
    }
    check_content(&mut env, content_len)?;
    env.done().then_some(())
}

/// Envelope builders, shared with the integration tests (`tests/common/envelope.rs`).
#[cfg(test)]
#[path = "../tests/common/envelope.rs"]
pub mod fixtures;

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> SignKey {
        SignKey::from_seed(&[seed; 32])
    }

    #[test]
    fn a_p1_signature_verifies_under_its_signer() {
        let key = key(1);
        let der = sign_p1(&key, b"body");
        assert!(verify_p1(&key.verifying(), b"body", &der));
    }

    #[test]
    fn a_p1_signature_fails_for_other_content() {
        let key = key(1);
        let der = sign_p1(&key, b"body");
        assert!(!verify_p1(&key.verifying(), b"bodx", &der));
    }

    #[test]
    fn a_p1_signature_fails_under_another_key() {
        let der = sign_p1(&key(1), b"body");
        assert!(!verify_p1(&key(2).verifying(), b"body", &der));
    }

    /// A P1 with exactly these signed attributes, signed as they are encoded.
    fn p1_with_attrs(key: &SignKey, content: &[u8], attrs: &[Vec<u8>]) -> Vec<u8> {
        let body = attrs.concat();
        let signature = key.sign_raw(&signed_set(&body));
        let signer = seq(&[
            &tlv(TAG_INT, &[3]),
            &tlv(0x80, &key.verifying().key_identifier()),
            &alg_tlv(oid::SHA512),
            &tlv(0xa0, &body),
            &alg_tlv(oid::ML_DSA_87),
            &tlv(TAG_OCTET, &signature),
        ]);
        build_p1(content, &[signer])
    }

    fn content_type_attr() -> Vec<u8> {
        seq(&[
            &oid_tlv(oid::CONTENT_TYPE),
            &tlv(TAG_SET, &oid_tlv(oid::DATA)),
        ])
    }

    fn digest_attr(content: &[u8]) -> Vec<u8> {
        seq(&[
            &oid_tlv(oid::MESSAGE_DIGEST),
            &tlv(TAG_SET, &tlv(TAG_OCTET, &sha512(content))),
        ])
    }

    /// signingTime (1.2.840.113549.1.9.5) with the given value encoding.
    fn signing_time_attr(value: &[u8]) -> Vec<u8> {
        let signing_time = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x05];
        seq(&[&oid_tlv(&signing_time), &tlv(TAG_SET, value)])
    }

    #[test]
    fn a_p1_with_exactly_contenttype_and_digest_verifies() {
        let key = key(4);
        let attrs = [content_type_attr(), digest_attr(b"m")];
        assert!(verify_p1(
            &key.verifying(),
            b"m",
            &p1_with_attrs(&key, b"m", &attrs)
        ));
    }

    #[test]
    fn a_p1_with_an_extra_signed_attribute_is_refused() {
        let key = key(4);
        let time = signing_time_attr(&tlv(0x17, b"260101000000Z"));
        let attrs = [content_type_attr(), digest_attr(b"m"), time];
        assert!(!verify_p1(
            &key.verifying(),
            b"m",
            &p1_with_attrs(&key, b"m", &attrs)
        ));
    }

    #[test]
    fn a_p1_with_an_empty_attribute_value_set_is_refused() {
        let key = key(4);
        let time = signing_time_attr(&[]);
        let attrs = [content_type_attr(), digest_attr(b"m"), time];
        assert!(!verify_p1(
            &key.verifying(),
            b"m",
            &p1_with_attrs(&key, b"m", &attrs)
        ));
    }

    #[test]
    fn a_p1_message_digest_with_two_values_is_refused() {
        let key = key(4);
        let two = seq(&[
            &oid_tlv(oid::MESSAGE_DIGEST),
            &tlv(
                TAG_SET,
                &[tlv(TAG_OCTET, &sha512(b"m")), tlv(TAG_OCTET, &sha512(b"m"))].concat(),
            ),
        ]);
        let attrs = [content_type_attr(), two];
        assert!(!verify_p1(
            &key.verifying(),
            b"m",
            &p1_with_attrs(&key, b"m", &attrs)
        ));
    }

    /// The value of an extra attribute is not parsed by the attribute walk, so
    /// the whole-structure check must refuse its non-minimal length.
    #[test]
    fn a_non_minimal_length_inside_an_extra_attribute_is_refused() {
        let key = key(4);
        let value = [
            0x17, 0x81, 13, b'2', b'6', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0', b'0',
            b'Z',
        ];
        let attrs = [
            content_type_attr(),
            digest_attr(b"m"),
            signing_time_attr(&value),
        ];
        assert!(!verify_p1(
            &key.verifying(),
            b"m",
            &p1_with_attrs(&key, b"m", &attrs)
        ));
    }

    #[test]
    fn whole_structure_checks_match_the_client_reader() {
        assert!(check_der(&tlv(TAG_INT, &[0, 0x80])).is_some());
        assert!(
            check_der(&tlv(TAG_INT, &[0, 0x01])).is_none(),
            "non-minimal integer"
        );
        assert!(check_der(&tlv(TAG_INT, &[])).is_none(), "empty integer");
        assert!(
            check_der(&tlv(TAG_OID, &[0x80, 0x01])).is_none(),
            "non-minimal arc"
        );
        assert!(check_der(&tlv(TAG_BITS, &[1, 0])).is_none(), "unused bits");
        assert!(check_der(&tlv(0x00, &[])).is_none(), "end-of-contents tag");
        let sorted = [tlv(TAG_OCTET, b"a"), tlv(TAG_OCTET, b"b")].concat();
        let unsorted = [tlv(TAG_OCTET, b"b"), tlv(TAG_OCTET, b"a")].concat();
        assert!(check_der(&tlv(TAG_SET, &sorted)).is_some());
        assert!(
            check_der(&tlv(TAG_SET, &unsorted)).is_none(),
            "SET out of DER order"
        );
        assert!(
            check_der(&[tlv(TAG_INT, &[1]), vec![0]].concat()).is_none(),
            "trailing bytes"
        );
    }

    /// The client caps a constructed value at 64 children and a parse at 4096
    /// values. A value past either is refused, whatever else it holds.
    /// A P1 container built from its parts, each a hook for one malformed case.
    struct Parts {
        info_extra: Vec<u8>,
        econtent_extra: Vec<u8>,
        signed_extra: Vec<u8>,
        attrs: Vec<u8>,
        signer_extra: Vec<u8>,
    }

    impl Parts {
        fn valid() -> Self {
            let content_type = seq(&[
                &oid_tlv(oid::CONTENT_TYPE),
                &tlv(TAG_SET, &oid_tlv(oid::DATA)),
            ]);
            let digest = seq(&[
                &oid_tlv(oid::MESSAGE_DIGEST),
                &tlv(TAG_SET, &tlv(TAG_OCTET, &[0; 64])),
            ]);
            Self {
                info_extra: Vec::new(),
                econtent_extra: Vec::new(),
                signed_extra: Vec::new(),
                attrs: cat(&[&content_type, &digest]),
                signer_extra: Vec::new(),
            }
        }
    }

    fn container(p: &Parts) -> Vec<u8> {
        let signer = seq(&[
            &tlv(TAG_INT, &[3]),
            &tlv(0x80, &[7; SKI_BYTES]),
            &alg_tlv(oid::SHA512),
            &tlv(0xa0, &p.attrs),
            &alg_tlv(oid::ML_DSA_87),
            &tlv(TAG_OCTET, &[0; ML_SIG_BYTES]),
            &p.signer_extra,
        ]);
        let encap = seq(&[
            &oid_tlv(oid::DATA),
            &tlv(0xa0, &cat(&[&tlv(TAG_OCTET, b"body"), &p.econtent_extra])),
        ]);
        let signed = seq(&[
            &tlv(TAG_INT, &[3]),
            &tlv(TAG_SET, &alg_tlv(oid::SHA512)),
            &encap,
            &tlv(TAG_SET, &signer),
            &p.signed_extra,
        ]);
        seq(&[
            &oid_tlv(oid::SIGNED_DATA),
            &tlv(0xa0, &signed),
            &p.info_extra,
        ])
    }

    /// Each part that breaks the container's structure is refused, and the
    /// container with none of them broken parses.
    #[test]
    fn a_p1_container_with_one_malformed_part_is_refused() {
        let valid = container(&Parts::valid());
        assert!(parse_p1(&valid).is_some());
        let broken = |edit: &dyn Fn(&mut Parts)| {
            let mut parts = Parts::valid();
            edit(&mut parts);
            container(&parts)
        };
        let nul = || tlv(0x05, &[]);
        assert!(
            parse_p1(&broken(&|p| p.info_extra = nul())).is_none(),
            "info"
        );
        assert!(
            parse_p1(&broken(&|p| p.econtent_extra = nul())).is_none(),
            "content"
        );
        assert!(
            parse_p1(&broken(&|p| p.signed_extra = nul())).is_none(),
            "signed"
        );
        assert!(
            parse_p1(&broken(&|p| p.signer_extra = nul())).is_none(),
            "signer"
        );
        let digest = Parts::valid().attrs.split_off(0);
        let content_type =
            |values: &[u8]| seq(&[&oid_tlv(oid::CONTENT_TYPE), &tlv(TAG_SET, values)]);
        // A second value in one attribute.
        let two_values = cat(&[&tlv(TAG_OCTET, &[1]), &oid_tlv(oid::DATA)]);
        assert!(
            parse_p1(&broken(
                &|p| p.attrs = cat(&[&content_type(&two_values), &digest])
            ))
            .is_none(),
            "attribute value"
        );
        // An element after an attribute's value set.
        let extra = seq(&[
            &oid_tlv(oid::CONTENT_TYPE),
            &tlv(TAG_SET, &oid_tlv(oid::DATA)),
            &tlv(TAG_OCTET, &[1]),
        ]);
        assert!(
            parse_p1(&broken(&|p| p.attrs = cat(&[&extra, &digest]))).is_none(),
            "attribute element"
        );
    }

    #[test]
    fn children_and_values_past_the_client_caps_are_refused() {
        let nulls = |n: usize| [0x05u8, 0x00].repeat(n);
        assert!(check_der(&tlv(TAG_SEQ, &nulls(MAX_CHILDREN))).is_some());
        assert!(check_der(&tlv(TAG_SEQ, &nulls(MAX_CHILDREN + 1))).is_none());
        let nested = |children: usize, each: usize| {
            let inner = tlv(TAG_SEQ, &nulls(each));
            tlv(TAG_SEQ, &inner.repeat(children))
        };
        assert!(check_der(&nested(64, 60)).is_some(), "3905 values");
        assert!(check_der(&nested(64, 64)).is_none(), "4161 values");
    }

    #[test]
    fn nesting_past_the_depth_limit_is_refused() {
        let nested = |n: usize| {
            let mut v = vec![TAG_SEQ, 0];
            for _ in 1..n {
                v = tlv(TAG_SEQ, &v);
            }
            v
        };
        assert!(check_der(&nested(MAX_DEPTH)).is_some());
        assert!(check_der(&nested(MAX_DEPTH + 1)).is_none());
    }

    /// Every byte of the container is checked: flipping any one breaks it.
    /// A flip in the length headers can also make it parse differently, and
    /// the strict reader still refuses it.
    #[test]
    fn a_tampered_p1_container_fails_at_any_byte() {
        let key = key(3);
        let der = sign_p1(&key, b"tamper me");
        let public = key.verifying();
        for at in 0..der.len() {
            let mut bent = der.clone();
            bent[at] ^= 0x01;
            assert!(!verify_p1(&public, b"tamper me", &bent), "byte {at}");
        }
    }

    #[test]
    fn trailing_bytes_after_a_p1_container_fail() {
        let key = key(3);
        let mut der = sign_p1(&key, b"m");
        der.push(0);
        assert!(!verify_p1(&key.verifying(), b"m", &der));
    }

    /// Every single-byte change to a valid P2, P3 or wrap envelope is parsed and
    /// refused or accepted, never panicked on; the unchanged envelope is accepted.
    #[test]
    fn single_byte_changes_to_envelopes_never_panic() {
        let p2 = fixtures::p2(&[1; 32], &[2; 1568], &[3; 40], &[4; 196], &[5; 16]);
        let p3 = fixtures::p3(&[9; 32], &[3; 40], &p2, &[5; 16]);
        assert!(check_p2(&p2, 196));
        assert!(check_wrap(&p3, p2.len()));
        for good in [&p2, &p3] {
            for i in 0..good.len() {
                for x in [1u8, 0x80, 0xff] {
                    let mut bent = good.clone();
                    bent[i] ^= x;
                    let _ = (
                        check_p2(&bent, 196),
                        check_p3(&bent, p2.len()),
                        check_wrap(&bent, p2.len()),
                        content(&bent),
                    );
                }
            }
        }
    }

    /// Marks the bodies the server cannot judge: every primitive OCTET STRING and
    /// primitive [0] holds an identifier, a key, the nonce, content or the mac.
    /// The walk uses the checks' own reader, so the ranges come from the parse.
    fn opaque_mask(der: &[u8]) -> Vec<bool> {
        fn walk(bytes: &[u8], base: usize, mask: &mut [bool]) {
            let mut rest = Der(bytes);
            while !rest.done() {
                let before = rest.0.len();
                let (tag, body, whole) = rest.any().expect("the envelope parses");
                let body_at = base + (bytes.len() - before) + whole.len() - body.len();
                if tag & 0x20 != 0 {
                    walk(body, body_at, mask);
                } else if tag == TAG_OCTET || tag == 0x80 {
                    mask[body_at..body_at + body.len()].fill(true);
                }
            }
        }
        let mut mask = vec![false; der.len()];
        walk(der, 0, &mut mask);
        mask
    }

    /// Every single-byte change outside the opaque bytes is refused, so the
    /// tags, lengths, OIDs, version, key-id and wrap-key sizes and the GCM
    /// parameters are all checked. The unchanged envelope is accepted.
    fn refuses_every_structural_change(good: &[u8], accepts: impl Fn(&[u8]) -> bool) {
        assert!(accepts(good), "the unchanged envelope is accepted");
        let opaque = opaque_mask(good);
        let mut checked = 0;
        for i in (0..good.len()).filter(|&i| !opaque[i]) {
            for x in [1u8, 0x80, 0xff] {
                let mut bent = good.to_vec();
                bent[i] ^= x;
                assert!(!accepts(&bent), "byte {i} ^ {x:#04x} accepted");
                checked += 1;
            }
        }
        assert!(checked > 0, "the envelope has structural bytes");
    }

    #[test]
    fn structural_changes_to_a_p2_envelope_are_refused() {
        let p2 = fixtures::p2(
            &[1; 32],
            &[2; KEM_CT_BYTES],
            &[3; WRAPPED_KEY_BYTES],
            &[4; 196],
            &[5; 16],
        );
        refuses_every_structural_change(&p2, |b| check_p2(b, 196));
    }

    #[test]
    fn structural_changes_to_a_p3_envelope_are_refused() {
        let p3 = fixtures::p3(&[9; 32], &[3; WRAPPED_KEY_BYTES], &[4; 64], &[5; 16]);
        refuses_every_structural_change(&p3, |b| check_p3(b, 64));
    }

    #[test]
    fn structural_changes_to_an_epoch_wrap_are_refused() {
        let (ski, ct, wrapped, content, mac) = p2_parts();
        let inner = fixtures::p2(&ski, &ct, &wrapped, &content, &mac);
        let outer = fixtures::p3(&[9; 32], &[3; WRAPPED_KEY_BYTES], &inner, &mac);
        refuses_every_structural_change(&outer, |b| check_wrap(b, inner.len()));
    }

    /// Each structural break of a valid container is refused, never accepted or panicked on.
    #[test]
    fn malformed_containers_are_refused() {
        let key = key(9);
        let valid = sign_p1(&key, b"hello");
        assert!(verify_p1(&key.verifying(), b"hello", &valid));
        let at = |from: &[u8], n: usize| {
            valid
                .windows(from.len())
                .enumerate()
                .filter(|(_, w)| *w == from)
                .nth(n)
                .unwrap()
                .0
        };
        let edits: Vec<(usize, Vec<u8>, Vec<u8>)> = vec![
            (
                at(&[0x02, 0x01, 0x03], 0),
                vec![0x02, 0x01, 0x03],
                vec![0x02, 0x01, 0x04],
            ),
            (
                at(&[0x02, 0x01, 0x03], 1),
                vec![0x02, 0x01, 0x03],
                vec![0x02, 0x01, 0x04],
            ),
            (at(&[0x80, 0x20], 0), vec![0x80, 0x20], vec![0x80, 0x1f]),
            (
                at(oid::SHA512, 0),
                oid::SHA512.to_vec(),
                vec![0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
            ),
            (at(oid::DATA, 0), oid::DATA.to_vec(), oid::SHA512.to_vec()),
            (
                at(oid::ML_DSA_87, 0),
                oid::ML_DSA_87.to_vec(),
                vec![0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12],
            ),
            (at(&[0xa0], 0), vec![0xa0], vec![0xa1]),
        ];
        for (index, from, to) in edits {
            let mut bent = valid.clone();
            bent.splice(index..index + from.len(), to.iter().copied());
            assert!(
                !verify_p1(&key.verifying(), b"hello", &bent),
                "edit at {index}"
            );
        }
        for garbage in [
            &[][..],
            &[0x30][..],
            &[0x31, 0x00][..],
            &[0x30, 0x03, 0x06, 0x01, 0x00][..],
        ] {
            assert!(content(garbage).is_none());
        }
    }

    /// A signer whose attributes are `extra` plus the two required, in the order given.
    fn signer_with(key: &SignKey, attrs: Vec<Vec<u8>>) -> Vec<u8> {
        let body = attrs.concat();
        let sig = key.sign_raw(&signed_set(&body));
        seq(&[
            &tlv(TAG_INT, &[3]),
            &tlv(0x80, &key.verifying().key_identifier()),
            &alg_tlv(oid::SHA512),
            &tlv(0xa0, &body),
            &alg_tlv(oid::ML_DSA_87),
            &tlv(TAG_OCTET, &sig),
        ])
    }

    fn required(content: &[u8]) -> Vec<Vec<u8>> {
        vec![
            seq(&[
                &oid_tlv(oid::CONTENT_TYPE),
                &tlv(TAG_SET, &oid_tlv(oid::DATA)),
            ]),
            seq(&[
                &oid_tlv(oid::MESSAGE_DIGEST),
                &tlv(TAG_SET, &tlv(TAG_OCTET, &sha512(content))),
            ]),
        ]
    }

    /// An extra attribute is outside the profile, even in DER order and signed.
    #[test]
    fn an_extra_attribute_is_refused_in_der_order() {
        let key = key(8);
        let mut attrs = required(b"m");
        attrs.push(seq(&[
            &oid_tlv(&[0x2a, 0x03]),
            &tlv(TAG_SET, &tlv(TAG_OCTET, b"extra")),
        ]));
        attrs.sort();
        let der = build_p1(b"m", &[signer_with(&key, attrs)]);
        assert!(!verify_p1(&key.verifying(), b"m", &der));
    }

    /// The same attributes out of DER order are refused, even when signed.
    #[test]
    fn attributes_out_of_der_order_are_refused() {
        let key = key(8);
        let mut attrs = required(b"m");
        attrs.reverse();
        let der = build_p1(b"m", &[signer_with(&key, attrs)]);
        assert!(!verify_p1(&key.verifying(), b"m", &der));
    }

    #[test]
    fn a_duplicate_content_type_is_refused() {
        let key = key(8);
        let mut attrs = required(b"m");
        attrs.push(attrs[0].clone());
        attrs.sort();
        let der = build_p1(b"m", &[signer_with(&key, attrs)]);
        assert!(!verify_p1(&key.verifying(), b"m", &der));
    }

    #[test]
    fn a_missing_message_digest_is_refused() {
        let key = key(8);
        let attrs = vec![required(b"m").remove(0)];
        let der = build_p1(b"m", &[signer_with(&key, attrs)]);
        assert!(!verify_p1(&key.verifying(), b"m", &der));
    }

    #[test]
    fn a_wrong_content_type_is_refused() {
        let key = key(8);
        let mut attrs = required(b"m");
        attrs[0] = seq(&[
            &oid_tlv(oid::CONTENT_TYPE),
            &tlv(TAG_SET, &oid_tlv(oid::SIGNED_DATA)),
        ]);
        attrs.sort();
        let der = build_p1(b"m", &[signer_with(&key, attrs)]);
        assert!(!verify_p1(&key.verifying(), b"m", &der));
    }

    /// A valid signer followed by a second one is outside the profile, even
    /// when both are the same valid signature.
    #[test]
    fn a_second_signer_fails() {
        let key = key(6);
        let one = signer_info(&key, b"m");
        let two = build_p1(b"m", &[one.clone(), one.clone()]);
        assert!(verify_p1(&key.verifying(), b"m", &build_p1(b"m", &[one])));
        assert!(!verify_p1(&key.verifying(), b"m", &two));
    }

    /// The encapsulated content must be the body the caller checks, not a copy of it.
    #[test]
    fn a_p1_container_over_other_content_fails() {
        let der = sign_p1(&key(7), b"one");
        assert!(!verify_p1(&key(7).verifying(), b"two", &der));
    }

    #[test]
    fn a_non_minimal_length_is_refused() {
        // 0x81 0x05 encodes 5 in long form, which DER forbids.
        let bent = [0x30, 0x81, 0x05, 0x02, 0x01, 0x03, 0x00];
        assert_eq!(sequence_len(&bent), None);
        assert_eq!(sequence_len(&[0x30, 0x02, 0x02, 0x00]), Some(4));
    }

    /// The ski, KEM ciphertext, wrapped key, content and mac of a valid P2 envelope.
    type P2Parts = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

    /// The outer P3 of an epoch wrap checks its key id length and inner size.
    #[test]
    fn a_wrap_is_checked_by_its_key_id_and_inner_size() {
        let (ski, ct, wrapped, content, mac) = p2_parts();
        let inner = fixtures::p2(&ski, &ct, &wrapped, &content, &mac);
        assert_eq!(
            inner.len(),
            crate::protocol::WRAP_INNER_BYTES,
            "the profile size"
        );
        let outer = fixtures::p3(&[9; 32], &[3; WRAPPED_KEY_BYTES], &inner, &mac);
        assert!(check_wrap(&outer, inner.len()));
        let short_id = fixtures::p3(&[9; 31], &[3; WRAPPED_KEY_BYTES], &inner, &mac);
        assert!(!check_wrap(&short_id, inner.len()));
        assert!(
            check_p3(&short_id, inner.len()),
            "blob chunks take any key id"
        );
        assert!(!check_wrap(&outer, inner.len() - 1));
    }

    fn p2_parts() -> P2Parts {
        (
            vec![1; 32],
            vec![2; KEM_CT_BYTES],
            vec![3; WRAPPED_KEY_BYTES],
            vec![4; 196],
            vec![5; 16],
        )
    }

    #[test]
    fn a_p2_envelope_of_the_profile_passes() {
        let (ski, ct, wrapped, content, mac) = p2_parts();
        let der = fixtures::p2(&ski, &ct, &wrapped, &content, &mac);
        assert!(check_p2(&der, 196));
    }

    #[test]
    fn a_p2_envelope_with_the_wrong_kem_ciphertext_length_fails() {
        let (ski, _, wrapped, content, mac) = p2_parts();
        let der = fixtures::p2(&ski, &[2; 1569], &wrapped, &content, &mac);
        assert!(!check_p2(&der, 196));
    }

    #[test]
    fn a_p2_envelope_with_the_wrong_content_length_fails() {
        let (ski, ct, wrapped, _, mac) = p2_parts();
        let der = fixtures::p2(&ski, &ct, &wrapped, &[4; 197], &mac);
        assert!(!check_p2(&der, 196));
    }

    #[test]
    fn a_p2_envelope_with_another_kem_fails() {
        let (ski, ct, wrapped, content, mac) = p2_parts();
        let der = fixtures::p2(&ski, &ct, &wrapped, &content, &mac);
        // ML-KEM-768's OID differs from ML-KEM-1024's by one byte.
        let bent = bend_last_byte(&der, oid::ML_KEM_1024, 0x02);
        assert!(!check_p2(&bent, 196));
    }

    #[test]
    fn a_p2_envelope_with_a_wrong_ori_oid_fails() {
        let (ski, ct, wrapped, content, mac) = p2_parts();
        let der = fixtures::p2(&ski, &ct, &wrapped, &content, &mac);
        let bent = bend_last_byte(&der, oid::ORI_KEM, 0x04);
        assert!(!check_p2(&bent, 196));
    }

    #[test]
    fn a_p2_envelope_with_trailing_bytes_fails() {
        let (ski, ct, wrapped, content, mac) = p2_parts();
        let mut der = fixtures::p2(&ski, &ct, &wrapped, &content, &mac);
        der.push(0);
        assert!(!check_p2(&der, 196));
    }

    #[test]
    fn a_p3_envelope_of_the_profile_passes() {
        let der = fixtures::p3(b"blob-id", &[3; WRAPPED_KEY_BYTES], &[9; 64], &[5; 16]);
        assert!(check_p3(&der, 64));
        assert!(!check_p3(&der, 65));
        assert!(!check_p2(&der, 64), "P3 is not P2");
    }

    #[test]
    fn a_p2_envelope_with_a_wrapped_key_of_another_length_fails() {
        let (ski, ct, _, content, mac) = p2_parts();
        let der = fixtures::p2(&ski, &ct, &[3; WRAPPED_KEY_BYTES - 1], &content, &mac);
        assert!(!check_p2(&der, 196));
    }

    /// Bytes after the wrapped key in a KEKRecipientInfo are refused; the same
    /// fields without them pass.
    #[test]
    fn a_p3_recipient_with_bytes_after_the_wrapped_key_fails() {
        let wrapped = tlv(TAG_OCTET, &[3; WRAPPED_KEY_BYTES]);
        let kek = |tail: &[u8]| {
            cat(&[
                &tlv(TAG_INT, &[4]),
                &seq(&[&tlv(TAG_OCTET, &[9; 32])]),
                &alg_tlv(oid::AES256_WRAP),
                &wrapped,
                tail,
            ])
        };
        let exact = fixtures::p3_with_kek(&kek(&[]), &[4; 64], &[5; 16]);
        assert!(check_p3(&exact, 64));
        let extra = fixtures::p3_with_kek(&kek(&tlv(TAG_INT, &[0])), &[4; 64], &[5; 16]);
        assert!(!check_p3(&extra, 64));
    }

    /// Sets the last byte of the first `oid` in `der` to `last`.
    fn bend_last_byte(der: &[u8], oid: &[u8], last: u8) -> Vec<u8> {
        let mut out = der.to_vec();
        let at = out
            .windows(oid.len())
            .position(|w| w == oid)
            .expect("the OID is in the envelope");
        out[at + oid.len() - 1] = last;
        out
    }
}
