#![no_main]

//! Path validation of a chain under a fixed anchor.
//!
//! The input is a row of DER certificates, the end entity first, then the CAs up to the one
//! below the anchor. A changed certificate would only fail its signature check, so the chain
//! is issued again: the subject and the extensions come from the input, the rest from here.
//! The input is validated as it is, too. Without seeds hardly any input is a certificate.
//! The first directory gets the new inputs:
//!
//! ```text
//! mkdir -p corpus/fuzz_validate_chain
//! for f in ../tests/fixtures/checks/p256/*.pem; do
//!     openssl x509 -in "$f" -outform DER -out "corpus/fuzz_validate_chain/$(basename "$f" .pem)"
//! done
//! cargo +nightly fuzz run fuzz_validate_chain -- -max_len=8192
//! ```

use der::{Decode, Encode, Reader, SliceReader};
use libfuzzer_sys::fuzz_target;
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use std::sync::LazyLock;
use usg_est_client::Certificate;
use usg_est_client::validation::{CertificateValidator, ValidationConfig, ValidationResult};

/// Certificates that are read from the input
const MAX_CERTS: usize = 4;

/// AlgorithmIdentifier of ecdsa-with-SHA256
const ECDSA_SHA256: [u8; 12] = [
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
];
/// SubjectPublicKeyInfo of a P-256 key, up to the point
const P256_SPKI: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
/// CN=Fuzz Anchor
const ANCHOR_NAME: [u8; 24] = *b"\x30\x16\x31\x14\x30\x12\x06\x03\x55\x04\x03\x0c\x0bFuzz Anchor";
/// basicConstraints with CA:TRUE
const ANCHOR_EXTENSIONS: [u8; 16] = [
    0x30, 0x0e, 0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff,
];

/// A key for each position in the chain, the anchor last
static KEYS: LazyLock<Vec<SigningKey>> = LazyLock::new(|| {
    (1..=MAX_CERTS as u8 + 1)
        .map(|n| SigningKey::from_slice(&[n; 32]).unwrap())
        .collect()
});
static ANCHOR: LazyLock<Certificate> = LazyLock::new(|| {
    issue(
        &ANCHOR_NAME,
        Some(&ANCHOR_EXTENSIONS),
        MAX_CERTS,
        &ANCHOR_NAME,
        MAX_CERTS,
    )
    .unwrap()
});

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag, 0x83];
    match content.len() {
        n @ 0..=0x7f => out[1] = n as u8,
        n @ 0x80..=0xff => out.splice(1.., [0x81, n as u8]).for_each(drop),
        n @ 0x100..=0xffff => out
            .splice(1.., [0x82, (n >> 8) as u8, n as u8])
            .for_each(drop),
        n => out.extend([(n >> 16) as u8, (n >> 8) as u8, n as u8]),
    }
    out.extend(content);
    out
}

/// Make a certificate, valid from 2020 to 2049, with the key `KEYS[key]`.
fn issue(
    subject: &[u8],
    extensions: Option<&[u8]>,
    key: usize,
    issuer: &[u8],
    issuer_key: usize,
) -> Option<Certificate> {
    let validity = [tlv(0x17, b"200101000000Z"), tlv(0x17, b"491231235959Z")];
    let point = KEYS[key].verifying_key().to_sec1_point(false);
    let tbs = [
        tlv(0xa0, &[0x02, 0x01, 0x02]),
        vec![0x02, 0x01, key as u8 + 1],
        ECDSA_SHA256.to_vec(),
        issuer.to_vec(),
        tlv(0x30, &validity.concat()),
        subject.to_vec(),
        [&P256_SPKI[..], point.as_bytes()].concat(),
        extensions.map(|e| tlv(0xa3, e)).unwrap_or_default(),
    ];
    let tbs = tlv(0x30, &tbs.concat());
    let signature: Signature = KEYS[issuer_key].sign(&tbs);
    let signature = [&[0][..], signature.to_der().as_bytes()].concat();
    let cert = [tbs, ECDSA_SHA256.to_vec(), tlv(0x03, &signature)];
    Certificate::from_der(&tlv(0x30, &cert.concat())).ok()
}

fn certificates(data: &[u8]) -> Vec<Certificate> {
    let mut certs = Vec::new();
    let Ok(mut reader) = SliceReader::new(data) else {
        return certs;
    };
    while certs.len() < MAX_CERTS && !reader.is_finished() {
        match Certificate::decode(&mut reader) {
            Ok(cert) => certs.push(cert),
            Err(_) => break,
        }
    }
    certs
}

/// Issue the chain again, from the anchor down.
fn reissue(certs: &[Certificate]) -> Option<Vec<Certificate>> {
    let mut chain = Vec::new();
    let (mut issuer, mut issuer_key) = (ANCHOR_NAME.to_vec(), MAX_CERTS);
    for (key, cert) in certs.iter().enumerate().rev() {
        let tbs = cert.tbs_certificate();
        let subject = tbs.subject().to_der().ok()?;
        let extensions = tbs.extensions().map(|e| e.to_der()).transpose().ok()?;
        chain.push(issue(
            &subject,
            extensions.as_deref(),
            key,
            &issuer,
            issuer_key,
        )?);
        (issuer, issuer_key) = (subject, key);
    }
    chain.reverse();
    Some(chain)
}

fn validate(anchor: &Certificate, chain: &[Certificate], checks: bool) -> ValidationResult {
    let config = ValidationConfig {
        enforce_name_constraints: checks,
        enforce_policy_constraints: checks,
        ..ValidationConfig::default()
    };
    let result = CertificateValidator::with_config(vec![anchor.clone()], config)
        .validate(&chain[0], &chain[1..])
        .unwrap();
    assert_eq!(result.is_valid, result.errors.is_empty());
    if result.is_valid {
        assert_eq!(result.chain.first(), Some(&chain[0]));
        assert_eq!(result.chain.last(), Some(anchor));
    }
    result
}

fuzz_target!(|data: &[u8]| {
    let certs = certificates(data);
    if certs.is_empty() {
        return;
    }
    // As received: nothing here is signed by the anchor.
    assert!(!validate(&ANCHOR, &certs, true).is_valid);
    // The last one as the anchor, whose signature does not count.
    validate(&certs[certs.len() - 1], &certs, true);

    let Some(chain) = reissue(&certs) else {
        return;
    };
    let strict = validate(&ANCHOR, &chain, true);
    let lax = validate(&ANCHOR, &chain, false);
    // A check can only refuse more.
    assert!(lax.is_valid || !strict.is_valid);

    // The CA above the end entity as the anchor
    if let Some(ca) = chain.get(1) {
        validate(ca, &chain, true);
    }
});
