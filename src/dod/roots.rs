// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 U.S. Federal Government (in countries where recognized)

//! DoD Root CA Certificates
//!
//! This module contains the DoD Root CA certificates 3 to 6 and loads trust anchors,
//! embedded or from a PEM bundle.
//!
//! # Embedded DoD Root CAs
//!
//! | Root | Key | Signature | Valid |
//! |------|-----|-----------|-------|
//! | DoD Root CA 3 | RSA 2048 | SHA-256 | 2012-03-20 to 2029-12-30 |
//! | DoD Root CA 4 | ECDSA P-256 | SHA-256 | 2012-07-30 to 2032-07-25 |
//! | DoD Root CA 5 | ECDSA P-384 | SHA-384 | 2016-06-14 to 2041-06-14 |
//! | DoD Root CA 6 | RSA 4096 | SHA-384 | 2023-01-24 to 2053-01-24 |
//!
//! They come from the DoD bundle v5.14.
//!
//! # Other Roots
//!
//! To use other roots, or those of a newer bundle, see [`load_root_cas_from_pem`] and
//! [`ValidationOptionsBuilder::trust_anchors_pem`](crate::dod::ValidationOptionsBuilder::trust_anchors_pem).
//!
//! The DoD publishes its certificates as PKCS#7, which these functions do not read:
//! <https://dl.dod.cyber.mil/wp-content/uploads/pki-pke/zip/unclass-certificates_pkcs7_DoD.zip>
//!
//! 1. Convert the file: `openssl pkcs7 -print_certs -in <file> -out all.pem`, with
//!    `-inform der` if it is not PEM.
//! 2. Copy only the self-signed roots to a new file. The bundle also holds the issuing CAs,
//!    and every certificate that is loaded becomes a trust anchor. A chain then ends at the
//!    issuing CA, and nobody checks whether that CA was revoked.
//! 3. Compare the fingerprints of the roots with a source other than the download.
//!
//! # Example
//!
//! ```no_run
//! use usg_est_client::dod::load_dod_root_cas;
//!
//! # fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Load all active DoD Root CAs
//! let roots = load_dod_root_cas()?;
//! println!("Loaded {} DoD Root CAs", roots.len());
//!
//! for root in &roots {
//!     println!("  - {}: {} (expires {})",
//!         root.name, root.subject_dn, root.not_after);
//! }
//! # Ok(())
//! # }
//! ```

use crate::dod::validation::DodChainValidator;
use crate::error::{EstError, Result};
use der::Decode;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use tracing::warn;
use x509_cert::Certificate;

/// DoD Root CA certificate with metadata
#[derive(Debug, Clone)]
pub struct DodRootCa {
    /// Friendly name (e.g., "DoD Root CA 3")
    pub name: String,

    /// X.509 certificate
    pub certificate: Certificate,

    /// Subject Distinguished Name (formatted)
    pub subject_dn: String,

    /// Issuer Distinguished Name (formatted)
    pub issuer_dn: String,

    /// Certificate validity period - Not Before
    pub not_before: String,

    /// Certificate validity period - Not After
    pub not_after: String,

    /// SHA-256 fingerprint (hex)
    pub fingerprint_sha256: String,
}

// Embedded DoD Root CA certificates (DER). A test pins their SHA-256 fingerprints.
// Source: https://dl.dod.cyber.mil/wp-content/uploads/pki-pke/zip/unclass-certificates_pkcs7_DoD.zip (v5.14)

/// Name and DER encoding of the embedded DoD Root CA certificates.
const DOD_ROOT_CAS: [(&str, &[u8]); 4] = [
    ("DoD Root CA 3", include_bytes!("certs/dod-root-ca-3.der")),
    ("DoD Root CA 4", include_bytes!("certs/dod-root-ca-4.der")),
    ("DoD Root CA 5", include_bytes!("certs/dod-root-ca-5.der")),
    ("DoD Root CA 6", include_bytes!("certs/dod-root-ca-6.der")),
];

/// Load the embedded DoD Root CA certificates
///
/// Returns DoD Root CA 3, 4, 5 and 6 with metadata. Their validity period is not checked
/// here.
///
/// # Errors
///
/// Returns an error if any of the embedded certificates cannot be parsed, never a
/// shorter list.
///
/// # Example
///
/// ```no_run
/// use usg_est_client::dod::load_dod_root_cas;
///
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let roots = load_dod_root_cas()?;
/// println!("Loaded {} DoD Root CAs", roots.len());
/// # Ok(())
/// # }
/// ```
pub fn load_dod_root_cas() -> Result<Vec<DodRootCa>> {
    let roots = DOD_ROOT_CAS
        .iter()
        .map(|(name, der_bytes)| parse_dod_root_ca(name, der_bytes))
        .collect::<Result<Vec<_>>>()?;

    // Without a root there is nothing to check a chain against.
    if roots.is_empty() {
        return Err(EstError::config("No DoD Root CA certificates are embedded"));
    }

    Ok(roots)
}

/// Load trust anchors from a PEM bundle
///
/// For roots that replace the embedded ones. The certificates are parsed, not verified:
/// the bundle must come from a trusted source. **Every** certificate in it is returned, also
/// one that is no root or no CA, so remove the others first.
///
/// The input is PEM (RFC 7468) with `CERTIFICATE` sections, in ASCII or UTF-8, with or
/// without a byte order mark. DER and PKCS#7 have to be converted, see the
/// [module documentation](self#other-roots). Text between the certificates is ignored.
///
/// # Errors
///
/// Returns an error if the bundle contains no certificate, a certificate that cannot be
/// parsed, a PEM section of another type, or a line that looks like a damaged or cut off
/// marker. So a damaged section is an error and not a shorter list, as long as one of its
/// markers can still be recognised. Nothing can show that a file was cut off between two
/// certificates: compare the number of roots.
///
/// # Example
///
/// ```no_run
/// use usg_est_client::dod::load_root_cas_from_pem;
///
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let roots = load_root_cas_from_pem(&std::fs::read("dod-roots.pem")?)?;
/// println!("Loaded {} root CAs", roots.len());
/// # Ok(())
/// # }
/// ```
pub fn load_root_cas_from_pem(pem_data: &[u8]) -> Result<Vec<Certificate>> {
    // RFC 7468 §2 permits text before the first section. The PEM reader finds a marker only
    // at the start of a line, so a byte order mark would hide the first one.
    let pem_data = pem_data
        .strip_prefix(b"\xEF\xBB\xBF".as_slice())
        .unwrap_or(pem_data);

    // `tls::parse_pem_certificates` skips a certificate that it cannot decode, which
    // would shorten the list of anchors, so it is not used here.
    let roots = CertificateDer::pem_slice_iter(pem_data)
        .map(|section| {
            let der_bytes = section
                .map_err(|e| EstError::invalid_pem(format!("Invalid root CA bundle: {}", e)))?;
            Certificate::from_der(der_bytes.as_ref()).map_err(|e| {
                EstError::certificate_parsing(format!("Invalid root CA certificate: {}", e))
            })
        })
        .collect::<Result<Vec<_>>>()?;

    // The PEM reader passes over other sections and damaged markers without an error.
    if count_occurrences(pem_data, b"-----BEGIN PKCS7-----") > 0 {
        return Err(EstError::invalid_pem(
            "Root CA bundle contains PKCS#7: convert it to PEM certificates and keep only the roots",
        ));
    }
    let markers = pem_data
        .split(|byte| matches!(byte, b'\n' | b'\r'))
        .filter(|line| resembles_marker(line))
        .count();
    if count_occurrences(pem_data, b"-----BEGIN ") != roots.len()
        || count_occurrences(pem_data, b"-----END ") != roots.len()
        || markers != roots.len().saturating_mul(2)
        || ends_inside_marker(pem_data)
    {
        return Err(EstError::invalid_pem(
            "Root CA bundle contains something other than complete CERTIFICATE sections: \
             another PEM section such as a key or CRL, a damaged marker, or a marker that \
             does not start its line (text or a byte order mark in front of it)",
        ));
    }

    if roots.is_empty() {
        return Err(EstError::invalid_pem(
            "Root CA bundle contains no certificate: expected PEM CERTIFICATE sections in \
             ASCII or UTF-8, not DER, PKCS#7 or UTF-16",
        ));
    }

    Ok(roots)
}

/// Whether a line is a PEM marker or looks like a damaged one
///
/// That is a line that starts with a dash and, after the dashes, with BEGIN or END, or that
/// names a certificate section without the dashes in front or with blanks beside them. A
/// blank before another label is text, such as "--- End of roots ---". Case does not matter.
fn resembles_marker(line: &[u8]) -> bool {
    let starts_with = |text: &[u8], prefix: &[u8]| {
        text.get(..prefix.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
    };
    let line = line.trim_ascii();
    let dashes = line.iter().take_while(|byte| **byte == b'-').count();
    let label = line.get(dashes..).unwrap_or_default();

    if dashes > 0 {
        // The label alone, also from "---- BEGIN CERTIFICATE ----"
        let inner: Vec<u8> = label.iter().copied().filter(|b| *b != b'-').collect();
        let inner = inner.trim_ascii();
        starts_with(label, b"BEGIN")
            || starts_with(label, b"END")
            || (label.ends_with(b"-")
                && (inner.eq_ignore_ascii_case(b"BEGIN CERTIFICATE")
                    || inner.eq_ignore_ascii_case(b"END CERTIFICATE")))
    } else {
        starts_with(label, b"BEGIN CERTIFICATE-") || starts_with(label, b"END CERTIFICATE-")
    }
}

/// Whether the data ends in the middle of the line that begins a certificate
fn ends_inside_marker(data: &[u8]) -> bool {
    let last_line = data
        .rsplit(|byte| matches!(byte, b'\n' | b'\r'))
        .next()
        .unwrap_or_default();
    !last_line.is_empty() && b"-----BEGIN CERTIFICATE-----".starts_with(last_line)
}

/// Count how often `marker` occurs in `data`
///
/// `marker` is a constant of the caller and not empty: `windows` panics on a size of zero.
fn count_occurrences(data: &[u8], marker: &[u8]) -> usize {
    debug_assert!(!marker.is_empty());
    data.windows(marker.len().max(1))
        .filter(|window| *window == marker)
        .count()
}

/// Parse a DoD Root CA certificate from DER bytes
fn parse_dod_root_ca(name: &str, der_bytes: &[u8]) -> Result<DodRootCa> {
    // Parse certificate
    let certificate = Certificate::from_der(der_bytes)
        .map_err(|e| EstError::CertificateParsing(format!("Failed to parse {}: {}", name, e)))?;

    // Extract subject DN
    let subject_dn = format_dn(&certificate.tbs_certificate().subject());

    // Extract issuer DN
    let issuer_dn = format_dn(&certificate.tbs_certificate().issuer());

    // Extract validity period
    let not_before = format_time(&certificate.tbs_certificate().validity().not_before);
    let not_after = format_time(&certificate.tbs_certificate().validity().not_after);

    // Calculate SHA-256 fingerprint
    let fingerprint_sha256 = calculate_fingerprint_sha256(der_bytes);

    Ok(DodRootCa {
        name: name.to_string(),
        certificate,
        subject_dn,
        issuer_dn,
        not_before,
        not_after,
        fingerprint_sha256,
    })
}

/// Format a Distinguished Name for display
fn format_dn(name: &x509_cert::name::Name) -> String {
    // Extract RDN components and format
    // For DoD certs, this is typically:
    // C=US, O=U.S. Government, OU=DoD, OU=PKI, CN=DoD Root CA X

    let mut components = Vec::new();

    // Common DN attribute OIDs
    const CN: der::asn1::ObjectIdentifier = der::asn1::ObjectIdentifier::new_unwrap("2.5.4.3"); // commonName
    const O: der::asn1::ObjectIdentifier = der::asn1::ObjectIdentifier::new_unwrap("2.5.4.10"); // organizationName
    const OU: der::asn1::ObjectIdentifier = der::asn1::ObjectIdentifier::new_unwrap("2.5.4.11"); // organizationalUnitName
    const C: der::asn1::ObjectIdentifier = der::asn1::ObjectIdentifier::new_unwrap("2.5.4.6"); // countryName

    for atv in name.iter() {
        let oid = &atv.oid;
        let value = &atv.value;

        let attr_name = if *oid == CN {
            "CN"
        } else if *oid == O {
            "O"
        } else if *oid == OU {
            "OU"
        } else if *oid == C {
            "C"
        } else {
            continue;
        };

        if let Ok(s) = std::str::from_utf8(value.value()) {
            components.push(format!("{}={}", attr_name, s));
        }
    }

    // Reverse to get DN in standard order (C, O, OU, CN)
    components.reverse();
    components.join(", ")
}

/// Format a Time value for display
fn format_time(time: &x509_cert::time::Time) -> String {
    // Convert to DateTime for consistent formatting
    let datetime = time.to_date_time();
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        datetime.year(),
        datetime.month(),
        datetime.day(),
        datetime.hour(),
        datetime.minutes(),
        datetime.seconds()
    )
}

/// Calculate SHA-256 fingerprint of certificate
fn calculate_fingerprint_sha256(der_bytes: &[u8]) -> String {
    let result = crate::fips_crypto::sha256(der_bytes);

    // Format as hex string with colons
    result
        .iter()
        .map(|b| format!("{:02X}", b))
        .collect::<Vec<_>>()
        .join(":")
}

/// Validate that a certificate chains to an embedded DoD Root CA
///
/// Short form of [`DodChainValidator::validate`](crate::dod::DodChainValidator::validate)
/// with default options, which describes what is checked. It requires no DoD policy.
///
/// There may be warnings about what the path check accepts but could not decide. This
/// function only logs them: use the validator to see them in the result.
///
/// # Arguments
///
/// * `cert` - The certificate to validate
/// * `intermediates` - Intermediate certificates in the chain
///
/// # Errors
///
/// Returns an error that describes why the certificate was refused.
///
/// # Example
///
/// ```no_run
/// use usg_est_client::dod::validate_dod_chain;
/// # use x509_cert::Certificate;
///
/// # fn example(cert: Certificate, issuing_ca: Certificate) -> Result<(), Box<dyn std::error::Error>> {
/// validate_dod_chain(&cert, &[issuing_ca])?;
/// println!("Certificate chains to a DoD Root CA");
/// # Ok(())
/// # }
/// ```
pub fn validate_dod_chain(cert: &Certificate, intermediates: &[Certificate]) -> Result<()> {
    let result = DodChainValidator::new()?.validate(cert, intermediates)?;
    for warning in &result.warnings {
        warn!("DoD chain validation: {}", warning);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SHA-256 fingerprints of the embedded roots, as in the DoD bundle v5.14.
    const FINGERPRINTS: [(&str, &str); 4] = [
        (
            "DoD Root CA 3",
            "b107b33f453e5510f68e513110c6f6944bacc263df0137f821c1b3c2f8f863d2",
        ),
        (
            "DoD Root CA 4",
            "559a5189452b13f8233f0022363c06f26e3c517c1d4b77445035959df3244f74",
        ),
        (
            "DoD Root CA 5",
            "1f4ede9dc2a241f6521bf518424acd49ebe84420e69daf5bac57af1f8ee294a9",
        ),
        (
            "DoD Root CA 6",
            "2a5e41aca93df7cc496d2369b7a0a037045d502f1abaaf76975fc07c6660cf93",
        ),
    ];

    #[test]
    fn test_load_dod_root_cas_fingerprints() {
        let roots = load_dod_root_cas().unwrap();
        assert_eq!(roots.len(), FINGERPRINTS.len());

        for (root, (name, fingerprint)) in roots.iter().zip(FINGERPRINTS) {
            assert_eq!(root.name, name);
            assert!(root.subject_dn.contains(&format!("CN={name}")));
            assert_eq!(root.subject_dn, root.issuer_dn);
            assert_eq!(
                root.fingerprint_sha256.replace(':', "").to_lowercase(),
                fingerprint
            );
        }
    }

    #[test]
    fn test_load_dod_root_cas_validity() {
        let roots = load_dod_root_cas().unwrap();
        let days: Vec<_> = roots
            .iter()
            .map(|r| (&r.not_before[..10], &r.not_after[..10]))
            .collect();
        assert_eq!(
            days,
            [
                ("2012-03-20", "2029-12-30"),
                ("2012-07-30", "2032-07-25"),
                ("2016-06-14", "2041-06-14"),
                ("2023-01-24", "2053-01-24"),
            ]
        );
    }

    const RSA_ROOT: &str = include_str!("../../tests/fixtures/dod/rsa2048/root.pem");
    const P384_ROOT: &str = include_str!("../../tests/fixtures/dod/p384/root.pem");

    #[test]
    fn test_load_root_cas_from_pem() {
        let bundle = format!("subject=first\n{RSA_ROOT}\nsubject=second\n{P384_ROOT}");
        let roots = load_root_cas_from_pem(bundle.as_bytes()).unwrap();
        assert_eq!(roots.len(), 2);
        assert_ne!(roots[0], roots[1]);
    }

    #[test]
    fn test_load_root_cas_from_pem_empty() {
        for bundle in ["", "\n", "no certificate here"] {
            let err = load_root_cas_from_pem(bundle.as_bytes()).unwrap_err();
            assert!(
                matches!(&err, EstError::InvalidPem(m) if m.contains("no certificate")),
                "{err}"
            );
        }
    }

    #[test]
    fn test_load_root_cas_from_pem_malformed_certificate() {
        // A valid certificate first: the bad one must not be dropped from the list.
        let not_der = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        let err = load_root_cas_from_pem(format!("{RSA_ROOT}{not_der}").as_bytes()).unwrap_err();
        assert!(matches!(err, EstError::CertificateParsing(_)), "{err}");

        let not_base64 = "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";
        let err = load_root_cas_from_pem(format!("{RSA_ROOT}{not_base64}").as_bytes()).unwrap_err();
        assert!(matches!(err, EstError::InvalidPem(_)), "{err}");

        let cut_off = &P384_ROOT[..P384_ROOT.len() / 2];
        let err = load_root_cas_from_pem(format!("{RSA_ROOT}{cut_off}").as_bytes()).unwrap_err();
        assert!(matches!(err, EstError::InvalidPem(_)), "{err}");
    }

    #[test]
    fn test_load_root_cas_from_pem_damaged_certificate_in_front() {
        // The bad certificate comes first, so a good one follows it.
        let half = P384_ROOT.len() / 2;
        let no_end = &P384_ROOT[..half];
        let end_marker = "-----END CERTIFICATE-----";
        let short = format!("{}\n{end_marker}\n", &P384_ROOT[..28 + 4 * 65]);
        for first in [no_end, short.as_str()] {
            load_root_cas_from_pem(format!("{first}\n{RSA_ROOT}").as_bytes()).unwrap_err();
        }
    }

    #[test]
    fn test_load_root_cas_from_pem_private_key_section() {
        // Only the markers of a key: no key belongs in the repository.
        let key = P384_ROOT.replace(" CERTIFICATE-", " PRIVATE KEY-");
        for bundle in [format!("{RSA_ROOT}{key}"), format!("{key}{RSA_ROOT}")] {
            let err = load_root_cas_from_pem(bundle.as_bytes()).unwrap_err();
            assert!(
                matches!(&err, EstError::InvalidPem(m) if m.contains("something other")),
                "{err}"
            );
        }
    }

    #[test]
    fn test_load_root_cas_from_pem_other_sections() {
        let other_type = P384_ROOT.replace(" CERTIFICATE-", " TRUSTED CERTIFICATE-");
        let damaged_begin = P384_ROOT.replace("-----BEGIN", "----BEGIN");
        for second in [other_type, damaged_begin] {
            let err = load_root_cas_from_pem(format!("{RSA_ROOT}{second}").as_bytes()).unwrap_err();
            assert!(
                matches!(&err, EstError::InvalidPem(m) if m.contains("something other")),
                "{err}"
            );
        }
    }

    #[test]
    fn test_load_root_cas_from_pem_byte_order_mark() {
        let bundle = format!("\u{feff}{RSA_ROOT}{P384_ROOT}");
        assert_eq!(load_root_cas_from_pem(bundle.as_bytes()).unwrap().len(), 2);
        assert_eq!(
            load_root_cas_from_pem(format!("\u{feff}{RSA_ROOT}").as_bytes())
                .unwrap()
                .len(),
            1
        );

        // Inside the file, from joining two files, it hides a marker.
        let err = load_root_cas_from_pem(format!("{RSA_ROOT}\u{feff}{P384_ROOT}").as_bytes())
            .unwrap_err();
        assert!(err.to_string().contains("byte order mark"), "{err}");

        // UTF-16 with its own byte order mark
        let utf16: Vec<u8> = format!("\u{feff}{RSA_ROOT}")
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let err = load_root_cas_from_pem(&utf16).unwrap_err();
        assert!(err.to_string().contains("UTF-16"), "{err}");
    }

    #[test]
    fn test_load_root_cas_from_pem_both_markers_damaged() {
        let damage: [fn(&str) -> String; 7] = [
            |pem| {
                pem.replace("-----BEGIN CERTIFICATE-----", "---- BEGIN CERTIFICATE ----")
                    .replace("-----END CERTIFICATE-----", "---- END CERTIFICATE ----")
            },
            |pem| {
                pem.replace("-----BEGIN ", "----- BEGIN ")
                    .replace("-----END ", "----- END ")
            },
            |pem| {
                pem.replace("-----BEGIN", "----BEGIN")
                    .replace("-----END", "----END")
            },
            |pem| {
                pem.replace("-----BEGIN", "-BEGIN")
                    .replace("-----END", "-END")
            },
            |pem| {
                pem.replace("-----BEGIN ", "BEGIN ")
                    .replace("-----END ", "END ")
            },
            |pem| {
                pem.replace("BEGIN CERTIFICATE", "begin certificate")
                    .replace("END CERT", "end cert")
            },
            |pem| {
                pem.replace("BEGIN CERTIFICATE", "BEGINCERTIFICATE")
                    .replace("END CERT", "ENDCERT")
            },
        ];
        for damage in damage {
            let damaged = damage(P384_ROOT);
            assert_ne!(damaged, P384_ROOT);
            for bundle in [
                format!("{RSA_ROOT}{damaged}"),
                format!("{damaged}{RSA_ROOT}"),
            ] {
                let err = load_root_cas_from_pem(bundle.as_bytes()).unwrap_err();
                assert!(
                    matches!(&err, EstError::InvalidPem(m) if m.contains("something other")),
                    "{err}\n{bundle}"
                );
            }
        }
    }

    #[test]
    fn test_load_root_cas_from_pem_both_markers_not_at_the_start_of_a_line() {
        for prefix in ["root: ", " ", "\t"] {
            let moved = P384_ROOT.replace("-----BEGIN", &format!("{prefix}-----BEGIN"));
            let moved = moved.replace("-----END", &format!("{prefix}-----END"));
            for bundle in [format!("{RSA_ROOT}{moved}"), format!("{moved}{RSA_ROOT}")] {
                assert!(
                    load_root_cas_from_pem(bundle.as_bytes()).is_err(),
                    "{bundle}"
                );
            }
        }
        // A blank in front of damaged markers
        let moved = P384_ROOT
            .replace("-----BEGIN", " ----BEGIN")
            .replace("-----END", " ----END");
        load_root_cas_from_pem(format!("{RSA_ROOT}{moved}").as_bytes()).unwrap_err();
    }

    #[test]
    fn test_load_root_cas_from_pem_carriage_returns_only() {
        let bundle = format!("{RSA_ROOT}{P384_ROOT}").replace('\n', "\r");
        assert_eq!(load_root_cas_from_pem(bundle.as_bytes()).unwrap().len(), 2);
        let damaged = P384_ROOT
            .replace("-----BEGIN", "----BEGIN")
            .replace("-----END", "----END");
        for second in [damaged.as_str(), "-----BEG"] {
            let bundle = format!("{RSA_ROOT}{second}").replace('\n', "\r");
            load_root_cas_from_pem(bundle.as_bytes()).unwrap_err();
        }
    }

    #[test]
    fn test_load_root_cas_from_pem_lower_case_markers_without_closing_dashes() {
        let damaged = P384_ROOT
            .replace("-----BEGIN CERTIFICATE-----", "-----begin certificate")
            .replace("-----END CERTIFICATE-----", "-----end certificate");
        for bundle in [
            format!("{RSA_ROOT}{damaged}"),
            format!("{damaged}{RSA_ROOT}"),
        ] {
            assert!(
                load_root_cas_from_pem(bundle.as_bytes()).is_err(),
                "{bundle}"
            );
        }
    }

    #[test]
    fn test_load_root_cas_from_pem_cut_off() {
        // A cut anywhere in the second certificate, both markers included, is an error.
        let second = P384_ROOT.trim_end();
        for len in 1..second.len() {
            let bundle = format!("{RSA_ROOT}{}", &second[..len]);
            let result = load_root_cas_from_pem(bundle.as_bytes());
            assert!(matches!(result, Err(EstError::InvalidPem(_))), "{len}");
        }
        let whole = format!("{RSA_ROOT}{second}");
        assert_eq!(load_root_cas_from_pem(whole.as_bytes()).unwrap().len(), 2);
    }

    #[test]
    fn test_load_root_cas_from_pem_text_between_certificates() {
        // Text that only resembles a marker a little is still text.
        for text in [
            "- end of the first root",
            "--- End of roots ---",
            "- end certificate 1 -",
            "- End certificate",
            "End of list",
            "Begin certificate two",
            "---------------",
            "=====",
            "-- ",
        ] {
            let bundle = format!("{text}\r\n{RSA_ROOT}\n{text}\n{P384_ROOT}{text}\n");
            assert_eq!(
                load_root_cas_from_pem(bundle.as_bytes()).unwrap().len(),
                2,
                "{text}"
            );
        }
    }

    #[test]
    fn test_load_root_cas_from_pem_names_pkcs7() {
        // Only the markers matter here.
        let pkcs7 = P384_ROOT.replace(" CERTIFICATE-", " PKCS7-");
        for bundle in [pkcs7.clone(), format!("{RSA_ROOT}{pkcs7}")] {
            let err = load_root_cas_from_pem(bundle.as_bytes()).unwrap_err();
            assert!(
                matches!(&err, EstError::InvalidPem(m) if m.contains("contains PKCS#7")),
                "{err}"
            );
        }
    }

    #[test]
    fn test_format_dn() {
        // Test DN formatting with empty name
        let name = x509_cert::name::Name::default();
        let formatted = format_dn(&name);
        assert_eq!(formatted, "");
    }

    #[test]
    fn test_calculate_fingerprint_sha256() {
        // Test SHA-256 fingerprint calculation
        let test_data = b"test data";
        let fingerprint = calculate_fingerprint_sha256(test_data);

        // Verify format (64 hex chars with colons)
        assert_eq!(fingerprint.len(), 95); // 64 hex + 31 colons
        assert!(fingerprint.contains(':'));
    }

    // NOTE: Test code uses unwrap() deliberately - test fixtures are known valid

    #[test]
    fn test_calculate_fingerprint_sha256_deterministic() {
        let data = b"deterministic test";
        let fp1 = calculate_fingerprint_sha256(data);
        let fp2 = calculate_fingerprint_sha256(data);
        assert_eq!(fp1, fp2);
    }

    #[test]
    fn test_calculate_fingerprint_sha256_different_inputs() {
        let fp1 = calculate_fingerprint_sha256(b"input one");
        let fp2 = calculate_fingerprint_sha256(b"input two");
        assert_ne!(fp1, fp2);
    }

    #[test]
    fn test_parse_dod_root_ca_with_real_cert() {
        // Use the test CA cert fixture as a stand-in for a root CA
        let pem = include_bytes!("../../tests/fixtures/certs/ca.pem");
        let cert_der = CertificateDer::pem_slice_iter(pem).next().unwrap().unwrap();
        let root = parse_dod_root_ca("Test Root CA", cert_der.as_ref()).unwrap();

        assert_eq!(root.name, "Test Root CA");
        assert!(!root.subject_dn.is_empty());
        assert!(!root.issuer_dn.is_empty());
        assert!(!root.not_before.is_empty());
        assert!(!root.not_after.is_empty());
        assert!(!root.fingerprint_sha256.is_empty());
        assert_eq!(root.fingerprint_sha256.len(), 95);
    }

    #[test]
    fn test_parse_dod_root_ca_invalid_der() {
        let result = parse_dod_root_ca("Bad CA", &[0xFF, 0x01, 0x02]);
        assert!(result.is_err());
    }

    #[test]
    fn test_format_dn_with_real_cert() {
        let pem = include_bytes!("../../tests/fixtures/certs/ca.pem");
        let cert_der = CertificateDer::pem_slice_iter(pem).next().unwrap().unwrap();
        let cert = Certificate::from_der(cert_der.as_ref()).unwrap();
        let dn = format_dn(&cert.tbs_certificate().subject());
        // The test CA has CN=EST Test CA, O=EST Test Organization, C=US
        assert!(dn.contains("CN="));
        assert!(dn.contains("EST Test CA"));
    }

    #[test]
    fn test_format_time_utc() {
        let pem = include_bytes!("../../tests/fixtures/certs/ca.pem");
        let cert_der = CertificateDer::pem_slice_iter(pem).next().unwrap().unwrap();
        let cert = Certificate::from_der(cert_der.as_ref()).unwrap();
        let time_str = format_time(&cert.tbs_certificate().validity().not_before);
        // Should produce a formatted date string containing UTC
        assert!(time_str.contains("UTC"));
    }

    #[test]
    fn test_validate_dod_chain_refuses_unknown_issuer() {
        let pem = include_bytes!("../../tests/fixtures/certs/client.pem");
        let cert_der = CertificateDer::from_pem_slice(pem).unwrap();
        let cert = Certificate::from_der(cert_der.as_ref()).unwrap();
        let err = validate_dod_chain(&cert, &[]).unwrap_err();
        assert!(
            err.to_string()
                .contains("Could not find certificate issuer"),
            "{err}"
        );
    }

    #[test]
    fn test_validate_dod_chain_accepts_embedded_root() {
        // DoD Root CA 6 is the root that expires last (2053).
        let root = load_dod_root_cas().unwrap().pop().unwrap();
        validate_dod_chain(&root.certificate, &[]).unwrap();
    }
}
