// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 U.S. Federal Government (in countries where recognized)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! PKCS#7/CMS parsing utilities.
//!
//! This module provides functions for parsing PKCS#7/CMS structures
//! used in EST responses, particularly the "certs-only" SignedData format.

use base64::prelude::*;
use cms::content_info::ContentInfo;
use cms::signed_data::SignedData;
use der::asn1::AnyRef;
use der::{Decode, Encode, Reader, SliceReader, Tagged};
use x509_cert::Certificate;

use crate::error::{EstError, Result};

/// Collection of CA certificates returned from the /cacerts endpoint.
#[derive(Debug, Clone)]
pub struct CaCertificates {
    /// The CA certificates.
    pub certificates: Vec<Certificate>,
}

impl CaCertificates {
    /// Create a new CA certificates collection.
    pub fn new(certificates: Vec<Certificate>) -> Self {
        Self { certificates }
    }

    /// Returns true if the collection is empty.
    pub fn is_empty(&self) -> bool {
        self.certificates.is_empty()
    }

    /// Returns the number of certificates.
    pub fn len(&self) -> usize {
        self.certificates.len()
    }

    /// Get the first (root) certificate, if any.
    pub fn root(&self) -> Option<&Certificate> {
        self.certificates.first()
    }

    /// Iterate over the certificates.
    pub fn iter(&self) -> impl Iterator<Item = &Certificate> {
        self.certificates.iter()
    }
}

impl IntoIterator for CaCertificates {
    type Item = Certificate;
    type IntoIter = std::vec::IntoIter<Certificate>;

    fn into_iter(self) -> Self::IntoIter {
        self.certificates.into_iter()
    }
}

impl<'a> IntoIterator for &'a CaCertificates {
    type Item = &'a Certificate;
    type IntoIter = std::slice::Iter<'a, Certificate>;

    fn into_iter(self) -> Self::IntoIter {
        self.certificates.iter()
    }
}

/// Parse a PKCS#7 certs-only response.
///
/// This parses the CMS SignedData structure used in EST responses for
/// /cacerts, /simpleenroll, and /simplereenroll endpoints.
///
/// The response body is base64-encoded DER per RFC 7030, but some EST servers
/// return raw binary DER (no `Content-Transfer-Encoding: base64`). Both are
/// accepted.
pub fn parse_certs_only(body: &[u8]) -> Result<Vec<Certificate>> {
    parse_signed_data(&decode_signed_data(body)?)
}

/// [`parse_certs_only`] for a server that is not verified: a response with more than `max`
/// certificates, CRLs or other elements in one list is an error. They are counted before they
/// are decoded.
pub(crate) fn parse_certs_only_at_most(body: &[u8], max: usize) -> Result<Vec<Certificate>> {
    let signed_data = decode_signed_data(body)?;
    check_list_sizes(&signed_data, max)?;
    parse_signed_data(&signed_data)
}

/// Decode a response body to the DER encoding of its SignedData.
fn decode_signed_data(body: &[u8]) -> Result<Vec<u8>> {
    // A CMS ContentInfo is a DER SEQUENCE (leading tag 0x30); its base64 form
    // always begins with 'M'. So a leading 0x30 means the body is already raw
    // DER and must not be base64-decoded.
    let trimmed_start = body.iter().position(|b| !b.is_ascii_whitespace());
    let der_bytes = match trimmed_start {
        Some(i) if body[i] == 0x30 => body[i..].to_vec(),
        _ => decode_base64(body)?,
    };

    // Parse ContentInfo
    let content_info = ContentInfo::from_der(&der_bytes)
        .map_err(|e| EstError::cms_parsing(format!("Failed to parse ContentInfo: {}", e)))?;

    extract_signed_data(&content_info)
}

/// Parse the DER encoding of a SignedData and extract its certificates.
fn parse_signed_data(der: &[u8]) -> Result<Vec<Certificate>> {
    let signed_data = SignedData::from_der(der)
        .map_err(|e| EstError::cms_parsing(format!("Failed to parse SignedData: {}", e)))?;
    extract_certificates(&signed_data)
}

/// Check that no field of a SignedData has more than `max` elements. Reads tags and lengths
/// only.
fn check_list_sizes(der: &[u8], max: usize) -> Result<()> {
    let mut fields = SliceReader::new(AnyRef::from_der(der)?.value())?;
    // Ends with the data: each field takes at least its tag and length.
    while !fields.is_finished() {
        let field = AnyRef::decode(&mut fields)?;
        if !field.tag().is_constructed() {
            continue;
        }
        let mut elements = SliceReader::new(field.value())?;
        for _ in 0..max {
            if elements.is_finished() {
                break;
            }
            AnyRef::decode(&mut elements)?;
        }
        if !elements.is_finished() {
            return Err(EstError::cms_parsing(format!(
                "More than {max} certificates or other elements in the response"
            )));
        }
    }
    Ok(())
}

/// Parse a PKCS#7 response that may contain a single certificate.
///
/// Used for enrollment responses where we expect exactly one certificate.
#[allow(dead_code)]
pub fn parse_single_certificate(body: &[u8]) -> Result<Certificate> {
    let mut certs = parse_certs_only(body)?;

    match certs.len() {
        0 => Err(EstError::cms_parsing("No certificate in response")),
        1 => Ok(certs.remove(0)),
        n => {
            // Return the first certificate (the issued one)
            // Additional certificates are typically the CA chain
            tracing::debug!("Response contains {} certificates, using first", n);
            Ok(certs.remove(0))
        }
    }
}

/// Decode base64 data, handling various line ending formats.
fn decode_base64(data: &[u8]) -> Result<Vec<u8>> {
    // Strip whitespace and decode
    let cleaned: Vec<u8> = data
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();

    BASE64_STANDARD.decode(&cleaned).map_err(EstError::Base64)
}

/// Extract the DER encoding of SignedData from ContentInfo.
fn extract_signed_data(content_info: &ContentInfo) -> Result<Vec<u8>> {
    // OID for SignedData: 1.2.840.113549.1.7.2
    const SIGNED_DATA_OID: &str = "1.2.840.113549.1.7.2";

    let oid_str = content_info.content_type.to_string();
    if oid_str != SIGNED_DATA_OID {
        return Err(EstError::cms_parsing(format!(
            "Expected SignedData OID, got {}",
            oid_str
        )));
    }

    content_info
        .content
        .to_der()
        .map_err(|e| EstError::cms_parsing(format!("Failed to encode content: {}", e)))
}

/// Extract certificates from SignedData.
fn extract_certificates(signed_data: &SignedData) -> Result<Vec<Certificate>> {
    let cert_set = match &signed_data.certificates {
        Some(certs) => certs,
        None => return Ok(Vec::new()),
    };

    let mut certificates = Vec::new();
    let mut skipped = 0usize;
    let mut first_reason = None;

    for cert_choice in cert_set.0.iter() {
        // CertificateChoices can be Certificate, ExtendedCertificate, or AttributeCertificate
        // We only handle standard X.509 certificates
        let cert_der = cert_choice
            .to_der()
            .map_err(|e| EstError::cms_parsing(format!("Failed to encode certificate: {}", e)))?;

        match Certificate::from_der(&cert_der) {
            Ok(cert) => certificates.push(cert),
            Err(e) => {
                skipped = skipped.saturating_add(1);
                first_reason.get_or_insert(e);
            }
        }
    }

    // One line, because the server decides on the number
    if let Some(reason) = first_reason {
        tracing::warn!(
            "Skipped {} non-X.509 certificates, the first one because: {}",
            skipped,
            reason
        );
    }

    Ok(certificates)
}

/// Encode a certificate to base64 DER format.
#[allow(dead_code)]
pub fn encode_certificate_base64(cert: &Certificate) -> Result<String> {
    let der = cert.to_der().map_err(|e| {
        EstError::certificate_parsing(format!("Failed to encode certificate: {}", e))
    })?;

    Ok(BASE64_STANDARD.encode(&der))
}

/// Encode DER data to base64 with line wrapping.
///
/// Per RFC 7030, responses use base64 Content-Transfer-Encoding.
#[allow(dead_code)]
pub fn encode_base64_wrapped(data: &[u8], line_length: usize) -> String {
    let encoded = BASE64_STANDARD.encode(data);

    // Wrap lines
    encoded
        .as_bytes()
        .chunks(line_length)
        .map(|chunk| std::str::from_utf8(chunk).unwrap())
        .collect::<Vec<_>>()
        .join("\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    // NOTE: Test code uses unwrap() deliberately - test fixtures are known valid
    // and panics in tests provide clear failure messages. See ERROR-HANDLING-PATTERNS.md
    // Pattern 5 for justification.

    #[test]
    fn test_decode_base64_with_whitespace() {
        let data = b"SGVs\nbG8g\r\nV29ybGQ=";
        let decoded = decode_base64(data).unwrap();
        assert_eq!(decoded, b"Hello World");
    }

    #[test]
    fn test_encode_base64_wrapped() {
        let data = b"Hello World, this is a test of base64 encoding with line wrapping";
        let encoded = encode_base64_wrapped(data, 20);
        assert!(encoded.contains("\r\n"));
    }

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let length = der::Length::try_from(content.len()).unwrap();
        [&[tag][..], &length.to_der().unwrap(), content].concat()
    }

    /// A response with the CA fixture, this many certificates of another format, and this
    /// many CRLs of another format.
    fn response(others: usize, crls: usize) -> Vec<u8> {
        const SIGNED_DATA: [u8; 11] = [6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 2];
        const DATA: [u8; 13] = [0x30, 11, 6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 1];
        // The identifier 1.2 (for CRLs in a SEQUENCE), and NULL
        let certificate = tlv(0xa3, &[6, 1, 0x2a, 5, 0]);
        let crl = tlv(0xa1, &[0x30, 3, 6, 1, 0x2a, 5, 0]);

        let ca = include_bytes!("../../tests/fixtures/certs/ca.pem");
        let mut certificates = crate::tls::parse_pem_certificates(ca).unwrap()[0].to_vec();
        certificates.extend(certificate.repeat(others));
        let signed_data = [
            &[2, 1, 1, 0x31, 0][..],
            &DATA,
            &tlv(0xa0, &certificates),
            &tlv(0xa1, &crl.repeat(crls)),
            &[0x31, 0],
        ];
        let signed_data = tlv(0xa0, &tlv(0x30, &signed_data.concat()));
        tlv(0x30, &[&SIGNED_DATA[..], &signed_data].concat())
    }

    #[test]
    fn test_skipped_certificates_give_one_log_line() {
        #[derive(Clone, Default)]
        struct Log(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Log {
            fn write(&mut self, text: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(text);
                Ok(text.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        // With only one subscriber alive, `tracing` asks just the current thread whether a log
        // statement is on. A test in another thread that gets there first would switch it off
        // for this one too. A second subscriber makes it ask all of them.
        let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());

        for others in [0, 1, 1000] {
            let log = Log::default();
            let writer = log.clone();
            let subscriber = tracing_subscriber::fmt()
                .with_writer(move || writer.clone())
                .finish();
            let body = response(others, 0);
            let certs = tracing::subscriber::with_default(subscriber, || parse_certs_only(&body));
            assert_eq!(certs.unwrap().len(), 1);

            let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
            assert_eq!(text.lines().count(), others.min(1), "{text}");
            assert!(others == 0 || text.contains(&format!("Skipped {others} ")));
        }
    }

    /// The limit is for the list of each field, whatever the elements are.
    #[test]
    fn test_number_of_elements_is_limited() {
        for (others, crls, accepted) in
            [(0, 0, true), (31, 32, true), (32, 0, false), (0, 33, false)]
        {
            let body = response(others, crls);
            let limited = parse_certs_only_at_most(&body, 32);
            assert_eq!(limited.is_ok(), accepted, "{others} {crls}: {limited:?}");
            assert_eq!(parse_certs_only(&body).unwrap().len(), 1);
        }
    }

    #[test]
    fn test_ca_certificates_iteration() {
        let certs = CaCertificates::new(vec![]);
        assert!(certs.is_empty());
        assert_eq!(certs.len(), 0);
    }
}
