// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 U.S. Federal Government (in countries where recognized)

//! ECDSA signature verification for CSRs, certificates and CRLs.
//!
//! X.509 names the hash and the curve separately: the signature algorithm OID
//! names the hash, and the public key names the curve. Both are taken from there,
//! so a signature is never checked with the usual hash of the curve instead.
//!
//! With `fips` the AWS-LC module does the work, otherwise `p256` and `p384`.
//! `validation.rs` has its own `fips` branch for certificates.

use const_oid::ObjectIdentifier;
use const_oid::db::rfc5912::{
    ECDSA_WITH_SHA_256, ECDSA_WITH_SHA_384, ECDSA_WITH_SHA_512, ID_EC_PUBLIC_KEY, SECP_256_R_1,
    SECP_384_R_1,
};

use crate::error::{EstError, Result};

/// Verify a DER-encoded ECDSA `signature` over `message` with the issuer's key.
///
/// Like [`ecdsa_signature_matches`], but a signature that does not match is an
/// error too.
#[cfg(any(
    test,
    feature = "revocation",
    all(feature = "validation", not(feature = "fips"))
))]
pub(crate) fn verify_ecdsa(
    alg_oid: ObjectIdentifier,
    issuer_spki: &spki::SubjectPublicKeyInfoOwned,
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    if ecdsa_signature_matches(alg_oid, issuer_spki, message, signature)? {
        return Ok(());
    }
    Err(EstError::operational(format!(
        "ECDSA-{} signature verification failed",
        hash_name(alg_oid)?
    )))
}

/// Whether a DER-encoded ECDSA `signature` over `message` was made with this key.
///
/// Supports SHA-256, SHA-384 and SHA-512, each with P-256 and P-384. Every other
/// hash, curve or key type is an error, and so is a key that cannot be parsed.
pub(crate) fn ecdsa_signature_matches(
    alg_oid: ObjectIdentifier,
    spki: &spki::SubjectPublicKeyInfoOwned,
    message: &[u8],
    signature: &[u8],
) -> Result<bool> {
    hash_name(alg_oid)?;
    let curve = named_curve(spki)?;
    let key_bytes = spki
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| EstError::operational("Public key has unused bits"))?;

    matches_on_curve(alg_oid, curve, key_bytes, message, signature)
}

/// The hash that an ECDSA signature algorithm OID names.
///
/// RFC 5758 §3.2: the OID names the hash and says nothing about the curve.
fn hash_name(alg_oid: ObjectIdentifier) -> Result<&'static str> {
    match alg_oid {
        ECDSA_WITH_SHA_256 => Ok("SHA256"),
        ECDSA_WITH_SHA_384 => Ok("SHA384"),
        ECDSA_WITH_SHA_512 => Ok("SHA512"),
        other => Err(EstError::operational(format!(
            "Unsupported ECDSA signature algorithm: {}",
            other
        ))),
    }
}

fn unsupported_pair(alg_oid: ObjectIdentifier, curve: ObjectIdentifier) -> EstError {
    EstError::operational(format!(
        "Unsupported elliptic curve {} for ECDSA signature algorithm {}",
        curve, alg_oid
    ))
}

/// Verify inside the AWS-LC FIPS module.
///
/// The module does not tell a malformed signature from a wrong one: both are
/// `Ok(false)`.
#[cfg(feature = "fips")]
fn matches_on_curve(
    alg_oid: ObjectIdentifier,
    curve: ObjectIdentifier,
    key_bytes: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool> {
    use aws_lc_rs::signature::{
        ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA384_ASN1, ECDSA_P256_SHA512_ASN1,
        ECDSA_P384_SHA256_ASN1, ECDSA_P384_SHA384_ASN1, ECDSA_P384_SHA512_ASN1,
        EcdsaVerificationAlgorithm, ParsedPublicKey,
    };

    let algorithm: &'static EcdsaVerificationAlgorithm = match (curve, alg_oid) {
        (SECP_256_R_1, ECDSA_WITH_SHA_256) => &ECDSA_P256_SHA256_ASN1,
        (SECP_256_R_1, ECDSA_WITH_SHA_384) => &ECDSA_P256_SHA384_ASN1,
        (SECP_256_R_1, ECDSA_WITH_SHA_512) => &ECDSA_P256_SHA512_ASN1,
        (SECP_384_R_1, ECDSA_WITH_SHA_256) => &ECDSA_P384_SHA256_ASN1,
        (SECP_384_R_1, ECDSA_WITH_SHA_384) => &ECDSA_P384_SHA384_ASN1,
        (SECP_384_R_1, ECDSA_WITH_SHA_512) => &ECDSA_P384_SHA512_ASN1,
        _ => return Err(unsupported_pair(alg_oid, curve)),
    };
    let key = ParsedPublicKey::new(algorithm, key_bytes)
        .map_err(|e| EstError::operational(format!("Failed to parse EC public key: {}", e)))?;
    Ok(key.verify_sig(message, signature).is_ok())
}

/// Verify with RustCrypto.
///
/// The `Verifier` trait of `p256` and `p384` always uses the hash that belongs to
/// the curve, so this computes the named hash and verifies the finished digest.
#[cfg(not(feature = "fips"))]
fn matches_on_curve(
    alg_oid: ObjectIdentifier,
    curve: ObjectIdentifier,
    key_bytes: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool> {
    use sha2::{Digest, Sha256, Sha384, Sha512};
    use signature::hazmat::PrehashVerifier;

    let digest = match alg_oid {
        ECDSA_WITH_SHA_256 => Sha256::digest(message).to_vec(),
        ECDSA_WITH_SHA_384 => Sha384::digest(message).to_vec(),
        ECDSA_WITH_SHA_512 => Sha512::digest(message).to_vec(),
        _ => return Err(unsupported_pair(alg_oid, curve)),
    };
    let bad_key = |e| EstError::operational(format!("Failed to parse EC public key: {}", e));
    let bad_signature = |e| EstError::operational(format!("Invalid ECDSA signature: {}", e));

    match curve {
        SECP_256_R_1 => {
            let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(key_bytes).map_err(bad_key)?;
            let signature = p256::ecdsa::Signature::from_der(signature).map_err(bad_signature)?;
            Ok(key.verify_prehash(&digest, &signature).is_ok())
        }
        SECP_384_R_1 => {
            let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(key_bytes).map_err(bad_key)?;
            let signature = p384::ecdsa::Signature::from_der(signature).map_err(bad_signature)?;
            Ok(key.verify_prehash(&digest, &signature).is_ok())
        }
        _ => Err(unsupported_pair(alg_oid, curve)),
    }
}

/// The curve of an EC public key.
///
/// RFC 5480 §2.1.1: the parameters of `id-ecPublicKey` MUST be a named curve.
pub(crate) fn named_curve(spki: &spki::SubjectPublicKeyInfoOwned) -> Result<ObjectIdentifier> {
    if spki.algorithm.oid != ID_EC_PUBLIC_KEY {
        return Err(EstError::operational(format!(
            "ECDSA signature, but the key type is {}",
            spki.algorithm.oid
        )));
    }

    spki.algorithm
        .parameters
        .as_ref()
        .ok_or_else(|| EstError::operational("EC public key names no curve"))?
        .decode_as::<ObjectIdentifier>()
        .map_err(|e| EstError::operational(format!("EC public key names no curve: {}", e)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use der::{Decode, Encode};

    /// Each case changes one thing about a valid P-256 certificate, so the reason
    /// for the refusal is the changed algorithm and not the signature.
    #[test]
    fn refuses_unsupported_hash_key_type_and_missing_curve() {
        let load = |pem: &[u8]| {
            let (_, der) = der::pem::decode_vec(pem).unwrap();
            x509_cert::Certificate::from_der(&der).unwrap()
        };
        let ca = load(include_bytes!("../tests/fixtures/ecdsa/ca-p256.pem"));
        let leaf = load(include_bytes!(
            "../tests/fixtures/ecdsa/leaf-p256-sha256.pem"
        ));
        let message = leaf.tbs_certificate().to_der().unwrap();
        let signature = leaf.signature().raw_bytes();
        let key = ca.tbs_certificate().subject_public_key_info().clone();
        let verify = |oid, key: &_| verify_ecdsa(oid, key, &message, signature);
        verify(ECDSA_WITH_SHA_256, &key).unwrap();

        // The right key and signature, but the OID names another hash.
        let err = verify(ECDSA_WITH_SHA_384, &key).unwrap_err().to_string();
        assert!(err.contains("ECDSA-SHA384 signature"), "got: {err}");

        // ecdsa-with-SHA1
        let sha1 = ObjectIdentifier::new_unwrap("1.2.840.10045.4.1");
        let err = verify(sha1, &key).unwrap_err().to_string();
        assert!(err.contains("Unsupported ECDSA"), "got: {err}");

        let mut rsa_key = key.clone();
        rsa_key.algorithm.oid = const_oid::db::rfc5912::RSA_ENCRYPTION;
        let err = verify(ECDSA_WITH_SHA_256, &rsa_key).unwrap_err();
        assert!(err.to_string().contains("key type"), "got: {err}");

        let mut no_curve = key;
        no_curve.algorithm.parameters = None;
        let err = verify(ECDSA_WITH_SHA_256, &no_curve).unwrap_err();
        assert!(err.to_string().contains("names no curve"), "got: {err}");
    }
}
