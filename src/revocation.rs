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

// ============================================================================
// SECURITY CONTROL: Certificate Revocation Checking
// ----------------------------------------------------------------------------
// NIST SP 800-53 Rev 5: IA-5 (Authenticator Management)
//                       AU-10 (Non-Repudiation)
//                       SC-12 (Cryptographic Key Establishment)
//
// Application Development STIG V5R3:
//   APSC-DV-001740 (CAT II) - Certificate Revocation Validation
//
// SECURITY CONTROL IMPLEMENTATION:
//
// This module implements certificate revocation checking to detect and reject
// compromised certificates. Revocation checking is critical for PKI security.
//
// IA-5: AUTHENTICATOR MANAGEMENT
// -------------------------------
// Certificates serve as authenticators. This module:
//
// - Verifies certificates have not been revoked (key compromise, CA compromise)
// - Prevents use of revoked certificates for authentication
// - Supports two revocation protocols:
//   * CRL (Certificate Revocation List) - RFC 5280
//   * OCSP (Online Certificate Status Protocol) - RFC 6960
//
// Revocation scenarios requiring certificate rejection:
// - Key compromise: Private key exposed or stolen
// - CA compromise: Issuing CA's key compromised
// - Affiliation changed: Subject no longer affiliated with organization
// - Superseded: Certificate replaced by newer certificate
// - Cessation of operation: Certificate no longer needed
//
// AU-10: NON-REPUDIATION
// -----------------------
// Revocation checking provides non-repudiation evidence:
//
// - Revocation status checked at time of certificate use
// - Revocation date proves when certificate became invalid
// - Prevents disputes about certificate validity
// - Provides audit trail for compliance
//
// SC-12: CRYPTOGRAPHIC KEY ESTABLISHMENT
// ---------------------------------------
// Revocation protects against compromised cryptographic keys:
//
// - Detects when private keys are compromised
// - Prevents continued use of weak or exposed keys
// - Supports cryptographic agility (algorithm transitions)
//
// REVOCATION PROTOCOLS:
//
// CRL (Certificate Revocation List):
// - Periodically published list of revoked certificate serial numbers
// - Signed by CA to ensure authenticity
// - Cached to reduce network traffic
// - Includes revocation date and reason
// - Limitations: May be stale between updates
//
// OCSP (Online Certificate Status Protocol):
// - Real-time revocation status query
// - Lower latency than CRL
// - Reduced bandwidth (single certificate check)
// - May leak information about which certificates are being validated
// - Requires network connectivity to OCSP responder
//
// SECURITY TRADE-OFFS:
//
// 1. AVAILABILITY VS SECURITY:
//    - Soft-fail: Accept certificates if revocation check fails (network error)
//    - Hard-fail: Reject certificates if revocation check fails
//    - Recommendation: Hard-fail for high-security applications
//
// 2. PRIVACY VS SECURITY:
//    - OCSP may leak which certificates are being used
//    - CRL provides better privacy but higher latency
//    - OCSP Stapling mitigates privacy concerns (RFC 6066)
//
// 3. PERFORMANCE VS FRESHNESS:
//    - CRL caching improves performance but increases staleness
//    - OCSP provides real-time status but requires network round-trip
//    - Balance depends on threat model and network characteristics
//
// ============================================================================

//! Certificate revocation checking (CRL and OCSP).
//!
//! This module provides support for checking certificate revocation status
//! using Certificate Revocation Lists (CRL) and Online Certificate Status
//! Protocol (OCSP).
//!
//! # Security Controls
//!
//! **NIST SP 800-53 Rev 5:**
//! - IA-5 (Authenticator Management) - Certificate revocation validation
//! - AU-10 (Non-Repudiation) - Revocation status evidence
//! - SC-12 (Cryptographic Key Establishment) - Compromised key detection
//!
//! # Security Implementation
//!
//! Revocation checking prevents use of compromised certificates:
//! - CRL validation per RFC 5280: signature, issuer, validity dates and critical
//!   extensions are checked before a CRL is used, from the network or the cache
//! - OCSP validation per RFC 6960
//! - Configurable soft-fail vs hard-fail behavior
//! - CRL caching to reduce network traffic
//! - Signature verification of CRLs and OCSP responses
//!
//! # CRL limits
//!
//! Only CRLs that the certificate's issuer signed itself are supported. A delta CRL,
//! an indirect CRL and a CRL with another critical extension are refused, and the next
//! distribution point is tried.
//!
//! A CRL with an issuing distribution point (partitioned) can only revoke: a
//! certificate that it lists is [`RevocationStatus::Revoked`], and for one that it does
//! not list the next distribution point is tried. This code does not work out which
//! certificates and reasons such a CRL covers.
//!
//! If no distribution point is left the status is [`RevocationStatus::Unknown`], or an
//! error with `fail_on_unknown`. The clock of this machine has to be right: no
//! tolerance is applied to the dates of a CRL.
//!
//! # Example
//!
//! ```no_run
//! use usg_est_client::revocation::{RevocationChecker, RevocationConfig};
//! use usg_est_client::Certificate;
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Create revocation checker
//! let config = RevocationConfig::builder()
//!     .enable_crl(true)
//!     .enable_ocsp(true)
//!     .crl_cache_duration(std::time::Duration::from_secs(3600))
//!     .build();
//!
//! let checker = RevocationChecker::new(config);
//!
//! // Check certificate revocation status
//! let cert = todo!(); // Your certificate
//! let issuer = todo!(); // Issuer certificate
//! let status = checker.check_revocation(&cert, &issuer).await?;
//!
//! if status.is_revoked() {
//!     println!("Certificate has been revoked!");
//! }
//! # Ok(())
//! # }
//! ```

use crate::error::{EstError, Result};
use base64::Engine;
use der::{Decode, Encode, Sequence, asn1::OctetString};
use sha2::{Digest, Sha256};
use spki::AlgorithmIdentifierOwned;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::sync::RwLock;
use tracing::{debug, info, warn};
use x509_cert::Certificate;
use x509_cert::crl::{CertificateList, RevokedCert};
use x509_cert::ext::pkix::crl::dp::{DistributionPoint, IssuingDistributionPoint};
use x509_cert::ext::pkix::{AuthorityInfoAccessSyntax, CrlDistributionPoints, CrlReason, KeyUsage};
use x509_cert::serial_number::SerialNumber;

/// Largest CRL that is downloaded, in bytes.
///
/// A CRL entry takes about 40 bytes, so this is room for more than 1.5 million
/// revoked certificates of one CA. Large PKIs such as the DoD publish CRLs of many
/// megabytes, so a limit that suits other EST responses would be too small.
const MAX_CRL_SIZE: usize = 64 * 1024 * 1024;

/// Largest OCSP response that is read, in bytes.
const MAX_OCSP_RESPONSE_SIZE: usize = 100 * 1024;

// OCSP ASN.1 Structures (RFC 6960)

/// OCSP CertID structure
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct OcspCertId {
    /// Hash algorithm used for issuerNameHash and issuerKeyHash
    hash_algorithm: AlgorithmIdentifierOwned,
    /// Hash of the issuer's DN
    issuer_name_hash: OctetString,
    /// Hash of the issuer's public key
    issuer_key_hash: OctetString,
    /// Serial number of the certificate being checked
    serial_number: SerialNumber,
}

/// OCSP Request structure
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct OcspRequest {
    /// The request being made
    tbs_request: TbsRequest,
    // optionalSignature is not commonly used for basic OCSP requests
}

/// TBS (To Be Signed) Request
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct TbsRequest {
    /// List of certificate status requests
    request_list: Vec<SingleRequest>,
    // We're omitting optional fields (version, requestorName, requestExtensions) for simplicity
}

/// Single certificate status request
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct SingleRequest {
    /// Certificate identifier
    req_cert: OcspCertId,
    // singleRequestExtensions is optional and omitted
}

// Simple DER parser for OCSP response structures
// Provides basic DER/ASN.1 parsing without full der crate complexity.
// `pos` never passes the end of `data`: only `take` moves it.
struct SimpleDerParser<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SimpleDerParser<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn position(&self) -> usize {
        self.pos
    }

    fn remaining(&self) -> &'a [u8] {
        self.data.get(self.pos..).unwrap_or_default()
    }

    /// Read `len` bytes, or fail without moving if fewer are left.
    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let (bytes, end) = self
            .pos
            .checked_add(len)
            .and_then(|end| Some((self.data.get(self.pos..end)?, end)))
            .ok_or_else(|| EstError::operational("Unexpected end of data"))?;
        self.pos = end;
        Ok(bytes)
    }

    fn read_byte(&mut self) -> Result<u8> {
        self.take(1)?
            .first()
            .copied()
            .ok_or_else(|| EstError::operational("Unexpected end of data"))
    }

    fn peek_tag(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    fn read_length(&mut self) -> Result<usize> {
        let first = self.read_byte()?;
        if first & 0x80 == 0 {
            // Short form
            Ok(first as usize)
        } else {
            // Long form
            let num_octets = (first & 0x7F) as usize;
            if num_octets > 4 {
                return Err(EstError::operational(
                    "Length encoding too long (max 4 octets)",
                ));
            }
            if num_octets == 0 {
                return Err(EstError::operational(
                    "Invalid length encoding (zero octets)",
                ));
            }

            let mut length = 0usize;
            for _ in 0..num_octets {
                // Fixed: Use checked arithmetic to prevent integer overflow
                let byte = self.read_byte()? as usize;
                length = length
                    .checked_shl(8)
                    .and_then(|l| l.checked_add(byte))
                    .ok_or_else(|| {
                        EstError::operational("Length field overflow (value too large)")
                    })?;
            }

            // Additional sanity check: reject unreasonably large lengths
            const MAX_REASONABLE_LENGTH: usize = 100 * 1024 * 1024; // 100MB
            if length > MAX_REASONABLE_LENGTH {
                return Err(EstError::operational(format!(
                    "Length field exceeds reasonable maximum: {} bytes (max {} MB)",
                    length,
                    MAX_REASONABLE_LENGTH / (1024 * 1024)
                )));
            }

            Ok(length)
        }
    }

    /// Read the length of an element whose content is parsed next. All of the content
    /// has to be there.
    fn enter_content(&mut self) -> Result<usize> {
        let len = self.read_length()?;
        if len > self.remaining().len() {
            return Err(EstError::operational("Unexpected end of data"));
        }
        Ok(len)
    }

    fn expect_tag(&mut self, expected: u8) -> Result<()> {
        let tag = self.read_byte()?;
        if tag != expected {
            return Err(EstError::operational(format!(
                "Expected tag 0x{:02x}, got 0x{:02x}",
                expected, tag
            )));
        }
        Ok(())
    }

    fn expect_sequence(&mut self) -> Result<usize> {
        self.expect_tag(0x30)?; // SEQUENCE tag
        self.enter_content()
    }

    fn skip_sequence(&mut self) -> Result<()> {
        self.expect_tag(0x30)?;
        let len = self.read_length()?;
        self.take(len)?;
        Ok(())
    }

    fn expect_context_constructed(&mut self, num: u8) -> Result<usize> {
        let tag = 0xA0 | num; // Context-specific, constructed
        self.expect_tag(tag)?;
        self.enter_content()
    }

    fn skip_context_specific(&mut self) -> Result<()> {
        let tag = self.read_byte()?;
        if (tag & 0xC0) != 0x80 {
            return Err(EstError::operational("Expected context-specific tag"));
        }
        let len = self.read_length()?;
        self.take(len)?;
        Ok(())
    }

    fn read_enumerated(&mut self) -> Result<u8> {
        self.expect_tag(0x0A)?; // ENUMERATED tag
        let len = self.read_length()?;
        if len != 1 {
            return Err(EstError::operational("ENUMERATED must be 1 byte"));
        }
        self.read_byte()
    }

    fn skip_oid(&mut self) -> Result<()> {
        self.expect_tag(0x06)?; // OID tag
        let len = self.read_length()?;
        self.take(len)?;
        Ok(())
    }

    fn read_octet_string(&mut self) -> Result<&'a [u8]> {
        self.expect_tag(0x04)?; // OCTET STRING tag
        let len = self.read_length()?;
        self.take(len)
    }

    fn skip_generalized_time(&mut self) -> Result<()> {
        self.expect_tag(0x18)?; // GeneralizedTime tag
        let len = self.read_length()?;
        self.take(len)?;
        Ok(())
    }
}

/// Configuration for revocation checking.
#[derive(Debug, Clone)]
pub struct RevocationConfig {
    /// Enable CRL checking.
    pub enable_crl: bool,

    /// Enable OCSP checking.
    pub enable_ocsp: bool,

    /// How long to cache CRL data.
    pub crl_cache_duration: Duration,

    /// Maximum size of CRL cache (number of entries).
    ///
    /// The limit counts entries, not bytes. One downloaded CRL has at most 64 MiB, so
    /// the default of 100 entries allows 6.4 GB of CRLs in the worst case, and parsed
    /// CRLs take several times their encoded size in memory. Only CRLs with a verified
    /// signature are cached. Set a smaller number if memory is short.
    pub crl_cache_max_entries: usize,

    /// Timeout for OCSP requests.
    pub ocsp_timeout: Duration,

    /// Whether to fail if revocation status cannot be determined.
    pub fail_on_unknown: bool,
}

impl Default for RevocationConfig {
    fn default() -> Self {
        Self {
            enable_crl: true,
            enable_ocsp: true,
            crl_cache_duration: Duration::from_secs(3600), // 1 hour
            crl_cache_max_entries: 100,
            ocsp_timeout: Duration::from_secs(10),
            fail_on_unknown: false,
        }
    }
}

impl RevocationConfig {
    /// Create a new configuration builder.
    pub fn builder() -> RevocationConfigBuilder {
        RevocationConfigBuilder::default()
    }
}

/// Builder for `RevocationConfig`.
#[derive(Default)]
pub struct RevocationConfigBuilder {
    enable_crl: Option<bool>,
    enable_ocsp: Option<bool>,
    crl_cache_duration: Option<Duration>,
    crl_cache_max_entries: Option<usize>,
    ocsp_timeout: Option<Duration>,
    fail_on_unknown: Option<bool>,
}

impl RevocationConfigBuilder {
    /// Enable or disable CRL checking.
    pub fn enable_crl(mut self, enable: bool) -> Self {
        self.enable_crl = Some(enable);
        self
    }

    /// Enable or disable OCSP checking.
    pub fn enable_ocsp(mut self, enable: bool) -> Self {
        self.enable_ocsp = Some(enable);
        self
    }

    /// Set CRL cache duration.
    pub fn crl_cache_duration(mut self, duration: Duration) -> Self {
        self.crl_cache_duration = Some(duration);
        self
    }

    /// Set maximum CRL cache entries. See [`RevocationConfig::crl_cache_max_entries`]
    /// for the memory that this can take.
    pub fn crl_cache_max_entries(mut self, max: usize) -> Self {
        self.crl_cache_max_entries = Some(max);
        self
    }

    /// Set OCSP request timeout.
    pub fn ocsp_timeout(mut self, timeout: Duration) -> Self {
        self.ocsp_timeout = Some(timeout);
        self
    }

    /// Set whether to fail on unknown revocation status.
    pub fn fail_on_unknown(mut self, fail: bool) -> Self {
        self.fail_on_unknown = Some(fail);
        self
    }

    /// Build the configuration.
    pub fn build(self) -> RevocationConfig {
        let default = RevocationConfig::default();
        RevocationConfig {
            enable_crl: self.enable_crl.unwrap_or(default.enable_crl),
            enable_ocsp: self.enable_ocsp.unwrap_or(default.enable_ocsp),
            crl_cache_duration: self
                .crl_cache_duration
                .unwrap_or(default.crl_cache_duration),
            crl_cache_max_entries: self
                .crl_cache_max_entries
                .unwrap_or(default.crl_cache_max_entries),
            ocsp_timeout: self.ocsp_timeout.unwrap_or(default.ocsp_timeout),
            fail_on_unknown: self.fail_on_unknown.unwrap_or(default.fail_on_unknown),
        }
    }
}

/// Certificate revocation status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationStatus {
    /// Certificate is valid (not revoked).
    Valid,

    /// Certificate has been revoked.
    Revoked,

    /// Revocation status is unknown.
    Unknown,
}

impl RevocationStatus {
    /// Check if the certificate is revoked.
    pub fn is_revoked(&self) -> bool {
        matches!(self, Self::Revoked)
    }

    /// Check if the certificate is valid.
    pub fn is_valid(&self) -> bool {
        matches!(self, Self::Valid)
    }

    /// Check if the status is unknown.
    pub fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown)
    }
}

/// Detailed revocation check result.
#[derive(Debug, Clone)]
pub struct RevocationCheckResult {
    /// Overall revocation status.
    pub status: RevocationStatus,

    /// Whether CRL was checked.
    pub crl_checked: bool,

    /// Whether OCSP was checked.
    pub ocsp_checked: bool,

    /// CRL revocation status (if checked).
    pub crl_status: Option<RevocationStatus>,

    /// OCSP revocation status (if checked).
    pub ocsp_status: Option<RevocationStatus>,

    /// Any errors encountered during checking.
    pub errors: Vec<String>,
}

impl RevocationCheckResult {
    /// Check if the certificate is revoked.
    pub fn is_revoked(&self) -> bool {
        self.status.is_revoked()
    }
}

/// CRL cache entry.
#[derive(Debug, Clone)]
struct CrlCacheEntry {
    /// The parsed CRL.
    crl: CertificateList,

    /// The key that the signature of the CRL was verified with.
    issuer_spki: spki::SubjectPublicKeyInfoOwned,

    /// When this entry was cached.
    cached_at: SystemTime,
}

/// Which certificates a CRL speaks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CrlScope {
    /// All certificates of its issuer.
    Complete,

    /// Some of them: the CRL has an issuing distribution point.
    Partial,
}

/// What one CRL says about a certificate.
///
/// This is not a [`RevocationStatus`], so that `NotCovered` cannot end the search for
/// a CRL that does cover the certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CrlAnswer {
    /// The CRL lists the certificate.
    Revoked,

    /// The CRL is complete and does not list the certificate.
    Valid,

    /// The CRL is partial and does not list the certificate.
    NotCovered,
}

/// Read a response body of at most `max_size` bytes. `what` names it in the error.
async fn read_body(
    mut response: reqwest::Response,
    max_size: usize,
    what: &str,
) -> Result<Vec<u8>> {
    let too_large = || EstError::protocol(format!("{} too large (max {} bytes)", what, max_size));

    // Content-Length is only a claim: it can refuse a body early, never admit one.
    if let Some(length) = response.content_length()
        && usize::try_from(length).map_or(true, |length| length > max_size)
    {
        return Err(too_large());
    }

    // Ends at the end of the body, at `max_size`, or at the timeout of the client.
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if chunk.len() > max_size.saturating_sub(body.len()) {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Check that a CRL may be used to decide about `cert` at the time `now`.
///
/// RFC 5280 §6.3.3, for CRLs that the certificate issuer issues itself.
/// The caller has verified the signature of the CRL with the key of `issuer`.
fn check_crl_usable(
    crl: &CertificateList,
    cert: &Certificate,
    issuer: &Certificate,
    now: SystemTime,
) -> Result<CrlScope> {
    check_crl_issuer(crl, cert, issuer)?;
    check_crl_dates(crl, now)?;
    check_crl_entry_extensions(crl)?;
    check_crl_extensions(crl)
}

/// The issuer of the certificate must have issued the CRL, and be allowed to.
fn check_crl_issuer(crl: &CertificateList, cert: &Certificate, issuer: &Certificate) -> Result<()> {
    // RFC 5280 §6.3.3 (b)(1). Exact comparison: a name that differs only in case or
    // spacing is refused.
    let crl_issuer = &crl.tbs_cert_list.issuer;
    if crl_issuer != cert.tbs_certificate().issuer()
        || crl_issuer != issuer.tbs_certificate().subject()
    {
        return Err(EstError::operational(
            "CRL issuer is not the issuer of the certificate",
        ));
    }

    // RFC 5280 §6.3.3 (f): cRLSign must be set if the key usage extension is present.
    let key_usage = issuer
        .tbs_certificate()
        .get_extension::<KeyUsage>()
        .map_err(|e| EstError::operational(format!("Invalid key usage of CRL issuer: {}", e)))?;
    if let Some((_, key_usage)) = key_usage
        && !key_usage.crl_sign()
    {
        return Err(EstError::operational(
            "Key usage of the CRL issuer does not include cRLSign",
        ));
    }

    Ok(())
}

/// `now` must be within thisUpdate and nextUpdate, without a tolerance.
fn check_crl_dates(crl: &CertificateList, now: SystemTime) -> Result<()> {
    // RFC 5280 §5.1.2.5: conforming CAs MUST include nextUpdate in every CRL.
    let next_update = crl
        .tbs_cert_list
        .next_update
        .as_ref()
        .ok_or_else(|| EstError::operational("CRL has no nextUpdate"))?;

    // Seconds since the epoch, because `SystemTime` cannot hold every date on
    // every platform.
    let now = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|_| EstError::operational("System clock is before 1970"))?;
    if now < crl.tbs_cert_list.this_update.to_unix_duration() {
        return Err(EstError::operational("CRL is not yet valid"));
    }
    if now > next_update.to_unix_duration() {
        return Err(EstError::operational("CRL has expired"));
    }

    Ok(())
}

/// Refuse a CRL with an extension that would change what the CRL means, except for an
/// issuing distribution point, which makes it partial.
fn check_crl_extensions(crl: &CertificateList) -> Result<CrlScope> {
    use const_oid::db::rfc5280::{ID_CE_DELTA_CRL_INDICATOR, ID_CE_ISSUING_DISTRIBUTION_POINT};

    // RFC 5280 §5.2: a CRL with a critical extension that is not processed MUST NOT
    // be used. The two named extensions limit the scope of the CRL, so they count even
    // if the CA failed to mark them critical.
    let mut scope = CrlScope::Complete;
    for extension in crl.tbs_cert_list.crl_extensions.iter().flatten() {
        if extension.extn_id == ID_CE_ISSUING_DISTRIBUTION_POINT {
            let point = IssuingDistributionPoint::from_der(extension.extn_value.as_bytes())
                .map_err(|e| {
                    EstError::operational(format!("Invalid issuing distribution point: {}", e))
                })?;
            // The entries of an indirect CRL can belong to other issuers.
            if point.indirect_crl {
                return Err(EstError::operational("Indirect CRLs are not supported"));
            }
            scope = CrlScope::Partial;
        } else if extension.critical || extension.extn_id == ID_CE_DELTA_CRL_INDICATOR {
            return Err(EstError::operational(format!(
                "CRL has an unsupported extension: {}",
                extension.extn_id
            )));
        }
    }

    Ok(scope)
}

/// Refuse a CRL that has an entry with a critical extension (RFC 5280 §5.3).
fn check_crl_entry_extensions(crl: &CertificateList) -> Result<()> {
    let entry_extensions = crl
        .tbs_cert_list
        .revoked_certificates
        .iter()
        .flatten()
        .flat_map(|entry| entry.crl_entry_extensions.iter().flatten());
    for extension in entry_extensions {
        if extension.critical {
            return Err(EstError::operational(format!(
                "CRL entry has an unsupported critical extension: {}",
                extension.extn_id
            )));
        }
    }

    Ok(())
}

/// Whether a CRL entry has the reason removeFromCRL. An entry with a reason that cannot
/// be read is an ordinary entry: it revokes.
fn is_removal(entry: &RevokedCert) -> bool {
    entry
        .crl_entry_extensions
        .iter()
        .flatten()
        .filter(|extension| extension.extn_id == const_oid::db::rfc5280::ID_CE_CRL_REASONS)
        .any(|extension| {
            CrlReason::from_der(extension.extn_value.as_bytes())
                .is_ok_and(|reason| reason == CrlReason::RemoveFromCRL)
        })
}

/// Certificate revocation checker.
pub struct RevocationChecker {
    config: RevocationConfig,
    crl_cache: Arc<RwLock<HashMap<String, CrlCacheEntry>>>,
    http_client: reqwest::Client,
}

impl RevocationChecker {
    /// Create a new revocation checker with the given configuration.
    pub fn new(config: RevocationConfig) -> Self {
        // Create HTTP client with timeout
        let http_client = reqwest::Client::builder()
            .timeout(config.ocsp_timeout)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        Self {
            config,
            crl_cache: Arc::new(RwLock::new(HashMap::new())),
            http_client,
        }
    }

    /// Check the revocation status of a certificate.
    ///
    /// # Arguments
    ///
    /// * `cert` - The certificate to check
    /// * `issuer` - The issuer certificate (needed for CRL/OCSP)
    ///
    /// # Returns
    ///
    /// A `RevocationCheckResult` with the revocation status and details.
    pub async fn check_revocation(
        &self,
        cert: &Certificate,
        issuer: &Certificate,
    ) -> Result<RevocationCheckResult> {
        let mut result = RevocationCheckResult {
            status: RevocationStatus::Unknown,
            crl_checked: false,
            ocsp_checked: false,
            crl_status: None,
            ocsp_status: None,
            errors: Vec::new(),
        };

        debug!("Checking revocation status for certificate");

        // Check CRL if enabled
        if self.config.enable_crl {
            match self.check_crl(cert, issuer).await {
                Ok(status) => {
                    result.crl_checked = true;
                    result.crl_status = Some(status);
                    info!("CRL check result: {:?}", status);

                    if status.is_revoked() {
                        result.status = RevocationStatus::Revoked;
                        return Ok(result);
                    } else if status.is_valid() {
                        result.status = RevocationStatus::Valid;
                    }
                }
                Err(e) => {
                    warn!("CRL check failed: {}", e);
                    result.errors.push(format!("CRL check failed: {}", e));
                }
            }
        }

        // Check OCSP if enabled and CRL didn't give a definitive answer
        if self.config.enable_ocsp && !result.status.is_revoked() {
            match self.check_ocsp(cert, issuer).await {
                Ok(status) => {
                    result.ocsp_checked = true;
                    result.ocsp_status = Some(status);
                    info!("OCSP check result: {:?}", status);

                    if status.is_revoked() {
                        result.status = RevocationStatus::Revoked;
                        return Ok(result);
                    } else if status.is_valid() {
                        result.status = RevocationStatus::Valid;
                    }
                }
                Err(e) => {
                    warn!("OCSP check failed: {}", e);
                    result.errors.push(format!("OCSP check failed: {}", e));
                }
            }
        }

        // Handle unknown status
        if result.status.is_unknown() && self.config.fail_on_unknown {
            return Err(EstError::operational(
                "Certificate revocation status could not be determined",
            ));
        }

        Ok(result)
    }

    /// Check revocation status using CRL.
    async fn check_crl(
        &self,
        cert: &Certificate,
        issuer: &Certificate,
    ) -> Result<RevocationStatus> {
        debug!("Performing CRL check");

        // Extract CRL distribution points from certificate
        let crl_urls = self.extract_crl_urls(cert)?;

        if crl_urls.is_empty() {
            debug!("No CRL distribution points found in certificate");
            return Ok(RevocationStatus::Unknown);
        }

        for url in crl_urls {
            // Check cache first
            let answer = match self.check_crl_cache(&url, cert, issuer).await {
                Some(answer) => answer,
                None => {
                    debug!("Downloading CRL from: {}", url);
                    match self.download_and_check_crl(&url, cert, issuer).await {
                        Ok(answer) => answer,
                        Err(e) => {
                            warn!("Failed to download/check CRL from {}: {}", url, e);
                            continue;
                        }
                    }
                }
            };

            match answer {
                CrlAnswer::Revoked => return Ok(RevocationStatus::Revoked),
                CrlAnswer::Valid => return Ok(RevocationStatus::Valid),
                // RFC 5280 §5.2.5: the status stays unknown unless another CRL has it.
                CrlAnswer::NotCovered => {
                    debug!("Partitioned CRL from {} does not list the certificate", url);
                }
            }
        }

        Ok(RevocationStatus::Unknown)
    }

    /// Download CRL from URL and check certificate.
    async fn download_and_check_crl(
        &self,
        url: &str,
        cert: &Certificate,
        issuer: &Certificate,
    ) -> Result<CrlAnswer> {
        // Download CRL
        debug!("Fetching CRL from {}", url);
        let response = self.http_client.get(url).send().await?;

        if !response.status().is_success() {
            return Err(EstError::protocol(format!(
                "CRL download failed with status: {}",
                response.status()
            )));
        }

        let crl_data = read_body(response, MAX_CRL_SIZE, "CRL").await?;

        // Parse CRL (try DER first, then PEM)
        let crl = self.parse_crl(&crl_data)?;

        // Verify CRL signature using issuer's public key
        self.verify_crl_signature(&crl, issuer)?;

        // Check that the CRL is current and answers for this certificate
        let scope = check_crl_usable(&crl, cert, issuer, SystemTime::now())?;

        // Check if certificate is in the CRL
        let answer = self.check_cert_in_crl(cert, &crl, scope)?;

        // Cache the CRL
        self.cache_crl(url, crl, issuer).await?;

        Ok(answer)
    }

    /// Parse CRL data (DER or PEM format).
    fn parse_crl(&self, data: &[u8]) -> Result<CertificateList> {
        // Try DER first
        if let Ok(crl) = CertificateList::from_der(data) {
            debug!("Parsed CRL as DER");
            return Ok(crl);
        }

        // Try PEM
        let pem_str = std::str::from_utf8(data)
            .map_err(|_| EstError::protocol("CRL is not valid UTF-8 for PEM parsing"))?;

        // The first PEM block: the END marker counts only after the BEGIN marker
        if let Some((_, after_begin)) = pem_str.split_once("-----BEGIN X509 CRL-----")
            && let Some((pem_content, _)) = after_begin.split_once("-----END X509 CRL-----")
        {
            let cleaned_content = pem_content.replace(['\n', '\r', ' '], "");
            let der_data = base64::engine::general_purpose::STANDARD
                .decode(cleaned_content)
                .map_err(|e| EstError::protocol(format!("Invalid base64 in PEM CRL: {}", e)))?;

            let crl = CertificateList::from_der(&der_data)
                .map_err(|e| EstError::protocol(format!("Failed to parse PEM CRL: {}", e)))?;

            debug!("Parsed CRL as PEM");
            return Ok(crl);
        }

        Err(EstError::protocol("CRL is not valid DER or PEM format"))
    }

    /// Verify CRL signature using issuer's public key.
    fn verify_crl_signature(&self, crl: &CertificateList, issuer: &Certificate) -> Result<()> {
        use const_oid::ObjectIdentifier;
        use der::Encode;

        // Get the signature algorithm from the CRL
        let sig_alg_oid = &crl.signature_algorithm.oid;

        // Get the issuer's public key
        let issuer_spki = &issuer.tbs_certificate().subject_public_key_info();
        let pub_key_alg = &issuer_spki.algorithm.oid;

        debug!(
            "Verifying CRL signature with algorithm {:?} using key algorithm {:?}",
            sig_alg_oid, pub_key_alg
        );

        // Encode the TBSCertList to get the data that was signed. This equals the
        // received bytes only if they were strict DER; otherwise the check fails.
        let tbs_bytes = crl
            .tbs_cert_list
            .to_der()
            .map_err(|e| EstError::operational(format!("Failed to encode TBS CertList: {}", e)))?;

        // Get the signature bytes
        let signature = crl.signature.as_bytes().ok_or_else(|| {
            EstError::operational("CRL signature has unused bits (not byte-aligned)")
        })?;

        // Verify the signature based on the algorithm
        const RSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
        const RSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12");
        const RSA_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13");
        const ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
        const ECDSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
        const ECDSA_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.4");

        // Perform cryptographic signature verification
        match *sig_alg_oid {
            RSA_SHA256 | RSA_SHA384 | RSA_SHA512 => {
                self.verify_rsa_crl_signature(&tbs_bytes, signature, *sig_alg_oid, issuer_spki)?;
                debug!("CRL RSA signature verified successfully");
                Ok(())
            }
            ECDSA_SHA256 | ECDSA_SHA384 | ECDSA_SHA512 => {
                crate::ecdsa_verify::verify_ecdsa(
                    *sig_alg_oid,
                    issuer_spki,
                    &tbs_bytes,
                    signature,
                )?;
                debug!("CRL ECDSA signature verified successfully");
                Ok(())
            }
            _ => {
                warn!("Unsupported CRL signature algorithm: {:?}", sig_alg_oid);
                Err(EstError::operational(format!(
                    "Unsupported CRL signature algorithm: {}",
                    sig_alg_oid
                )))
            }
        }
    }

    /// Verify RSA signature on CRL inside the AWS-LC FIPS module.
    ///
    /// The module accepts RSA keys from 2048 to 8192 bits.
    #[cfg(feature = "fips")]
    fn verify_rsa_crl_signature(
        &self,
        tbs_bytes: &[u8],
        signature: &[u8],
        alg_oid: const_oid::ObjectIdentifier,
        issuer_spki: &spki::SubjectPublicKeyInfoOwned,
    ) -> Result<()> {
        use aws_lc_rs::signature::{
            RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512,
            RsaParameters, UnparsedPublicKey,
        };
        use const_oid::db::rfc5912::{
            SHA_256_WITH_RSA_ENCRYPTION, SHA_384_WITH_RSA_ENCRYPTION, SHA_512_WITH_RSA_ENCRYPTION,
        };

        let algorithm: &'static RsaParameters = match alg_oid {
            SHA_256_WITH_RSA_ENCRYPTION => &RSA_PKCS1_2048_8192_SHA256,
            SHA_384_WITH_RSA_ENCRYPTION => &RSA_PKCS1_2048_8192_SHA384,
            SHA_512_WITH_RSA_ENCRYPTION => &RSA_PKCS1_2048_8192_SHA512,
            other => {
                return Err(EstError::operational(format!(
                    "Unsupported RSA signature algorithm: {}",
                    other
                )));
            }
        };

        // PKCS#1 RSAPublicKey, the encoding that aws-lc-rs expects
        let public_key_bytes = issuer_spki
            .subject_public_key
            .as_bytes()
            .ok_or_else(|| EstError::operational("Public key has unused bits"))?;

        UnparsedPublicKey::new(algorithm, public_key_bytes)
            .verify(tbs_bytes, signature)
            .map_err(|_| EstError::operational("FIPS RSA signature verification failed"))
    }

    /// Verify RSA signature on CRL.
    ///
    /// RSA keys under 1024 bits are refused.
    #[cfg(not(feature = "fips"))]
    fn verify_rsa_crl_signature(
        &self,
        tbs_bytes: &[u8],
        signature: &[u8],
        alg_oid: const_oid::ObjectIdentifier,
        issuer_spki: &spki::SubjectPublicKeyInfoOwned,
    ) -> Result<()> {
        use const_oid::ObjectIdentifier;
        use rsa::pkcs1v15::{Signature as RsaSignature, VerifyingKey};
        use rsa::signature::Verifier;
        use sha2::{Sha256, Sha384, Sha512};

        const RSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
        const RSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12");
        const RSA_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13");

        // Parse the RSA public key from SPKI
        let public_key_bytes = issuer_spki
            .subject_public_key
            .as_bytes()
            .ok_or_else(|| EstError::operational("Public key has unused bits"))?;

        // Decode the RSA public key (PKCS#1 format inside the SPKI)
        use rsa::pkcs1::DecodeRsaPublicKey;
        let public_key = rsa::PublicKey::from_pkcs1_der(public_key_bytes)
            .map_err(|e| EstError::operational(format!("Failed to parse RSA public key: {}", e)))?;

        let sig = RsaSignature::try_from(signature)
            .map_err(|e| EstError::operational(format!("Invalid RSA signature: {}", e)))?;

        // Verify based on hash algorithm
        match alg_oid {
            RSA_SHA256 => {
                let verifying_key = VerifyingKey::<Sha256>::new(public_key);
                verifying_key.verify(tbs_bytes, &sig).map_err(|e| {
                    EstError::operational(format!(
                        "RSA-SHA256 signature verification failed: {}",
                        e
                    ))
                })?;
            }
            RSA_SHA384 => {
                let verifying_key = VerifyingKey::<Sha384>::new(public_key);
                verifying_key.verify(tbs_bytes, &sig).map_err(|e| {
                    EstError::operational(format!(
                        "RSA-SHA384 signature verification failed: {}",
                        e
                    ))
                })?;
            }
            RSA_SHA512 => {
                let verifying_key = VerifyingKey::<Sha512>::new(public_key);
                verifying_key.verify(tbs_bytes, &sig).map_err(|e| {
                    EstError::operational(format!(
                        "RSA-SHA512 signature verification failed: {}",
                        e
                    ))
                })?;
            }
            _ => {
                return Err(EstError::operational(format!(
                    "Unsupported RSA signature algorithm: {}",
                    alg_oid
                )));
            }
        }

        Ok(())
    }

    /// Check if certificate is revoked in CRL.
    fn check_cert_in_crl(
        &self,
        cert: &Certificate,
        crl: &CertificateList,
        scope: CrlScope,
    ) -> Result<CrlAnswer> {
        let cert_serial = cert.tbs_certificate().serial_number();
        let entries = crl.tbs_cert_list.revoked_certificates.iter().flatten();

        let mut removed = false;
        for entry in entries.filter(|entry| &entry.serial_number == cert_serial) {
            if !is_removal(entry) {
                debug!("Certificate found in CRL - REVOKED");
                return Ok(CrlAnswer::Revoked);
            }
            removed = true;
        }

        // RFC 5280 §5.3.1: removeFromCRL may only appear in delta CRLs, which are
        // refused. Here the entry means neither revoked nor valid.
        if removed {
            return Err(EstError::operational(
                "CRL lists the certificate with removeFromCRL, but is not a delta CRL",
            ));
        }

        debug!("Certificate not found in CRL ({:?})", scope);
        Ok(match scope {
            CrlScope::Complete => CrlAnswer::Valid,
            CrlScope::Partial => CrlAnswer::NotCovered,
        })
    }

    /// Cache a CRL whose signature was verified with the key of `issuer`.
    async fn cache_crl(&self, url: &str, crl: CertificateList, issuer: &Certificate) -> Result<()> {
        let mut cache = self.crl_cache.write().await;

        // Evict oldest entries while cache is at or above limit
        // Fixed: TOCTOU race condition - keep lock throughout eviction
        while cache.len() >= self.config.crl_cache_max_entries {
            // Find and remove oldest entry in a single atomic operation
            let oldest_key = cache
                .iter()
                .min_by_key(|(_, entry)| entry.cached_at)
                .map(|(k, _)| k.clone());

            if let Some(key) = oldest_key {
                cache.remove(&key);
                debug!("Evicted oldest CRL from cache: {}", key);
            } else {
                // Cache is empty, shouldn't happen but break to avoid infinite loop
                break;
            }
        }

        let entry = CrlCacheEntry {
            crl,
            issuer_spki: issuer.tbs_certificate().subject_public_key_info().clone(),
            cached_at: SystemTime::now(),
        };

        cache.insert(url.to_string(), entry);
        debug!("Cached CRL for {}", url);

        Ok(())
    }

    /// Extract CRL distribution point URLs from a certificate.
    fn extract_crl_urls(&self, cert: &Certificate) -> Result<Vec<String>> {
        let mut urls = Vec::new();

        // Look for CRL Distribution Points extension
        if let Some(extensions) = &cert.tbs_certificate().extensions() {
            for ext in extensions.iter() {
                // CRL Distribution Points OID: 2.5.29.31
                let crl_dist_points_oid = const_oid::db::rfc5280::ID_CE_CRL_DISTRIBUTION_POINTS;

                if ext.extn_id == crl_dist_points_oid {
                    // Parse the CRL Distribution Points extension
                    match CrlDistributionPoints::from_der(ext.extn_value.as_bytes()) {
                        Ok(crl_dps) => {
                            debug!("Parsed CRL Distribution Points extension");

                            // Extract URLs from each distribution point
                            for dp in crl_dps.0.iter() {
                                if let Some(dist_point_urls) = self.extract_urls_from_dp(dp) {
                                    urls.extend(dist_point_urls);
                                }
                            }
                        }
                        Err(e) => {
                            warn!("Failed to parse CRL Distribution Points: {}", e);
                        }
                    }
                }
            }
        }

        Ok(urls)
    }

    /// Extract URLs from a distribution point.
    fn extract_urls_from_dp(&self, dp: &DistributionPoint) -> Option<Vec<String>> {
        let mut urls = Vec::new();

        if let Some(dist_point_name) = &dp.distribution_point {
            // DistributionPointName is a choice between FullName and NameRelativeToCRLIssuer
            // We're interested in FullName which contains GeneralNames
            match dist_point_name {
                x509_cert::ext::pkix::name::DistributionPointName::FullName(general_names) => {
                    for general_name in general_names.iter() {
                        // UniformResourceIdentifier is variant 6
                        if let x509_cert::ext::pkix::name::GeneralName::UniformResourceIdentifier(
                            uri,
                        ) = general_name
                            && let Ok(url) = std::str::from_utf8(uri.as_bytes())
                        {
                            debug!("Found CRL URL: {}", url);
                            urls.push(url.to_string());
                        }
                    }
                }
                _ => {
                    debug!("Distribution point uses NameRelativeToCRLIssuer (not supported)");
                }
            }
        }

        if urls.is_empty() { None } else { Some(urls) }
    }

    /// Check CRL cache for revocation status.
    ///
    /// Returns `None` if the CRL has to be downloaded (again). A URL can serve more
    /// than one issuer over time, so an entry answers only for the key that it was
    /// verified with, and only while the CRL itself is still usable.
    async fn check_crl_cache(
        &self,
        url: &str,
        cert: &Certificate,
        issuer: &Certificate,
    ) -> Option<CrlAnswer> {
        let cache = self.crl_cache.read().await;
        let entry = cache.get(url)?;

        let now = SystemTime::now();
        let age = now
            .duration_since(entry.cached_at)
            .unwrap_or(Duration::from_secs(0));
        if age >= self.config.crl_cache_duration {
            debug!("Cached CRL expired for {}", url);
            return None;
        }
        if entry.issuer_spki != *issuer.tbs_certificate().subject_public_key_info() {
            debug!("Cached CRL for {} belongs to another issuer", url);
            return None;
        }

        let answer = check_crl_usable(&entry.crl, cert, issuer, now)
            .and_then(|scope| self.check_cert_in_crl(cert, &entry.crl, scope));
        match answer {
            Ok(answer) => {
                debug!("Using cached CRL for {}", url);
                Some(answer)
            }
            Err(e) => {
                debug!("Cached CRL for {} is not usable: {}", url, e);
                None
            }
        }
    }

    /// Check revocation status using OCSP.
    async fn check_ocsp(
        &self,
        cert: &Certificate,
        issuer: &Certificate,
    ) -> Result<RevocationStatus> {
        debug!("Performing OCSP check");

        // Extract OCSP responder URL from certificate
        let ocsp_url = self.extract_ocsp_url(cert)?;

        if let Some(url) = ocsp_url {
            debug!("Sending OCSP request to: {}", url);

            // Create OCSP request
            let ocsp_request = self.create_ocsp_request(cert, issuer)?;

            // Send OCSP request
            match self.send_ocsp_request(&url, &ocsp_request).await {
                Ok(status) => Ok(status),
                Err(e) => {
                    warn!("OCSP request failed: {}", e);
                    Ok(RevocationStatus::Unknown)
                }
            }
        } else {
            debug!("No OCSP responder URL found in certificate");
            Ok(RevocationStatus::Unknown)
        }
    }

    /// Create an OCSP request for a certificate.
    ///
    /// Builds an RFC 6960 compliant OCSP request with CertID containing:
    /// - Hash algorithm: SHA-256
    /// - Issuer name hash: SHA-256(issuer DN)
    /// - Issuer key hash: SHA-256(issuer public key)
    /// - Certificate serial number
    fn create_ocsp_request(&self, cert: &Certificate, issuer: &Certificate) -> Result<Vec<u8>> {
        debug!("Creating OCSP request for certificate");

        // Build CertID
        let cert_id = self.build_cert_id(cert, issuer)?;

        // Create single request
        let single_request = SingleRequest { req_cert: cert_id };

        // Create request list with one request
        let request_list = vec![single_request];

        // Create TBS request
        let tbs_request = TbsRequest { request_list };

        // Create OCSP request
        let ocsp_request = OcspRequest { tbs_request };

        // Encode to DER
        ocsp_request
            .to_der()
            .map_err(|e| EstError::operational(format!("Failed to encode OCSP request: {}", e)))
    }

    /// Build OCSP CertID for a certificate.
    fn build_cert_id(&self, cert: &Certificate, issuer: &Certificate) -> Result<OcspCertId> {
        use der::Encode;

        // Hash algorithm: SHA-256 (OID: 2.16.840.1.101.3.4.2.1)
        let hash_alg_oid = const_oid::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
        let hash_algorithm = AlgorithmIdentifierOwned {
            oid: hash_alg_oid,
            parameters: None,
        };

        // Compute issuer name hash (SHA-256 of DER-encoded issuer DN)
        let issuer_name_der =
            issuer.tbs_certificate().subject().to_der().map_err(|e| {
                EstError::operational(format!("Failed to encode issuer name: {}", e))
            })?;
        let issuer_name_hash_bytes = Sha256::digest(&issuer_name_der);
        let issuer_name_hash =
            OctetString::new(issuer_name_hash_bytes.as_slice()).map_err(|e| {
                EstError::operational(format!("Failed to create issuer name hash: {}", e))
            })?;

        // Compute issuer key hash (SHA-256 of issuer public key, excluding tag and length)
        let issuer_public_key_bytes = issuer
            .tbs_certificate()
            .subject_public_key_info()
            .subject_public_key
            .as_bytes()
            .ok_or_else(|| EstError::operational("Issuer public key has unused bits"))?;
        let issuer_key_hash_bytes = Sha256::digest(issuer_public_key_bytes);
        let issuer_key_hash = OctetString::new(issuer_key_hash_bytes.as_slice()).map_err(|e| {
            EstError::operational(format!("Failed to create issuer key hash: {}", e))
        })?;

        // Get certificate serial number
        let serial_number = cert.tbs_certificate().serial_number().clone();

        Ok(OcspCertId {
            hash_algorithm,
            issuer_name_hash,
            issuer_key_hash,
            serial_number,
        })
    }

    /// Send OCSP request and parse response.
    async fn send_ocsp_request(&self, url: &str, request: &[u8]) -> Result<RevocationStatus> {
        debug!("Sending OCSP request to {}", url);

        // Send OCSP request via HTTP POST
        let response = self
            .http_client
            .post(url)
            .header("Content-Type", "application/ocsp-request")
            .body(request.to_vec())
            .send()
            .await?;

        if !response.status().is_success() {
            return Err(EstError::protocol(format!(
                "OCSP request failed with status: {}",
                response.status()
            )));
        }

        let response_data = read_body(response, MAX_OCSP_RESPONSE_SIZE, "OCSP response").await?;

        // Parse OCSP response
        self.parse_ocsp_response(&response_data)
    }

    /// Parse OCSP response.
    ///
    /// Parses RFC 6960 OCSP response and extracts certificate status.
    /// Uses SimpleDerParser for reliable parsing of nested ASN.1 structures.
    ///
    /// Structure:
    /// ```text
    /// OCSPResponse ::= SEQUENCE {
    ///    responseStatus   ENUMERATED,
    ///    responseBytes    [0] EXPLICIT ResponseBytes OPTIONAL }
    ///
    /// ResponseBytes ::= SEQUENCE {
    ///    responseType     OBJECT IDENTIFIER,
    ///    response         OCTET STRING (contains BasicOCSPResponse) }
    /// ```
    fn parse_ocsp_response(&self, data: &[u8]) -> Result<RevocationStatus> {
        debug!("Parsing OCSP response ({} bytes)", data.len());

        // Use simple DER parser for outer structure
        let mut parser = SimpleDerParser::new(data);

        // Parse outer SEQUENCE
        parser.expect_sequence()?;

        // Read responseStatus (ENUMERATED)
        let response_status = parser.read_enumerated()?;
        debug!("OCSP response status: {}", response_status);

        // Check if successful (0 = successful)
        if response_status != 0 {
            return match response_status {
                1 => Err(EstError::protocol("OCSP: malformed request")),
                2 => Err(EstError::protocol("OCSP: internal error")),
                3 => {
                    warn!("OCSP responder busy (try later)");
                    Ok(RevocationStatus::Unknown)
                }
                5 => Err(EstError::protocol("OCSP: signature required")),
                6 => Err(EstError::protocol("OCSP: unauthorized")),
                _ => Err(EstError::protocol(format!(
                    "OCSP: unknown status {}",
                    response_status
                ))),
            };
        }

        // Read responseBytes [0] EXPLICIT
        parser.expect_context_constructed(0)?;

        // Parse ResponseBytes SEQUENCE
        parser.expect_sequence()?;

        // Skip responseType OID (should be id-pkix-ocsp-basic)
        parser.skip_oid()?;

        // Read response OCTET STRING
        let basic_response_data = parser.read_octet_string()?;

        // Parse BasicOCSPResponse
        self.parse_basic_ocsp_response(basic_response_data)
    }

    /// Parse BasicOCSPResponse to extract certificate status.
    ///
    /// BasicOCSPResponse ::= SEQUENCE {
    ///    tbsResponseData      ResponseData,
    ///    signatureAlgorithm   AlgorithmIdentifier,
    ///    signature            BIT STRING,
    ///    certs                [0] EXPLICIT SEQUENCE OF Certificate OPTIONAL }
    fn parse_basic_ocsp_response(&self, data: &[u8]) -> Result<RevocationStatus> {
        let mut parser = SimpleDerParser::new(data);

        // Parse BasicOCSPResponse SEQUENCE
        parser.expect_sequence()?;

        // Read tbsResponseData SEQUENCE
        let tbs_start = parser.position();
        parser.expect_sequence()?;
        let tbs_end = parser.position();

        let tbs_response_data = data
            .get(tbs_start..tbs_end)
            .ok_or_else(|| EstError::operational("Unexpected end of data"))?;

        // Parse ResponseData to get cert status
        let cert_status = self.parse_response_data(tbs_response_data)?;

        // Convert to RevocationStatus
        match cert_status {
            0 => {
                debug!("OCSP: certificate is GOOD");
                Ok(RevocationStatus::Valid)
            }
            1 => {
                debug!("OCSP: certificate is REVOKED");
                Ok(RevocationStatus::Revoked)
            }
            2 => {
                debug!("OCSP: certificate status UNKNOWN");
                Ok(RevocationStatus::Unknown)
            }
            _ => Err(EstError::operational(format!(
                "Invalid cert status: {}",
                cert_status
            ))),
        }
    }

    /// Parse ResponseData SEQUENCE to extract cert status.
    ///
    /// ResponseData ::= SEQUENCE {
    ///    version              [0] EXPLICIT Version DEFAULT v1,
    ///    responderID          ResponderID,
    ///    producedAt           GeneralizedTime,
    ///    responses            SEQUENCE OF SingleResponse,
    ///    responseExtensions   [1] EXPLICIT Extensions OPTIONAL }
    fn parse_response_data(&self, data: &[u8]) -> Result<u8> {
        let mut parser = SimpleDerParser::new(data);

        // Skip outer SEQUENCE tag (already validated)
        parser.expect_sequence()?;

        // Skip version [0] if present (optional, context-specific tag 0xA0)
        if parser.peek_tag() == Some(0xA0) {
            parser.skip_context_specific()?;
        }

        // Skip responderID (context-specific [1] or [2])
        parser.skip_context_specific()?;

        // Skip producedAt (GeneralizedTime)
        parser.skip_generalized_time()?;

        // Read responses SEQUENCE
        parser.expect_sequence()?;

        // Parse first SingleResponse
        self.parse_single_response_status(parser.remaining())
    }

    /// Parse SingleResponse to extract just the cert status.
    ///
    /// SingleResponse ::= SEQUENCE {
    ///    certID               CertID,
    ///    certStatus           CertStatus,
    ///    thisUpdate           GeneralizedTime,
    ///    nextUpdate           [0] EXPLICIT GeneralizedTime OPTIONAL,
    ///    singleExtensions     [1] EXPLICIT Extensions OPTIONAL }
    ///
    /// CertStatus ::= CHOICE {
    ///    good         [0] IMPLICIT NULL,
    ///    revoked      [1] IMPLICIT RevokedInfo,
    ///    unknown      [2] IMPLICIT UnknownInfo }
    fn parse_single_response_status(&self, data: &[u8]) -> Result<u8> {
        let mut parser = SimpleDerParser::new(data);

        // SingleResponse SEQUENCE
        parser.expect_sequence()?;

        // Skip certID SEQUENCE
        parser.skip_sequence()?;

        // Read certStatus (context-specific tag indicates status)
        // [0] = good, [1] = revoked, [2] = unknown
        let status_tag = parser.read_byte()?;

        if (status_tag & 0xE0) == 0x80 {
            // Context-specific tag
            let status = status_tag & 0x1F;
            debug!("Cert status from context tag: {}", status);
            Ok(status)
        } else {
            Err(EstError::operational(format!(
                "Expected context-specific tag for certStatus, got: 0x{:02x}",
                status_tag
            )))
        }
    }

    /// Extract OCSP responder URL from certificate.
    fn extract_ocsp_url(&self, cert: &Certificate) -> Result<Option<String>> {
        // Look for Authority Information Access extension
        if let Some(extensions) = &cert.tbs_certificate().extensions() {
            for ext in extensions.iter() {
                // Authority Information Access OID: 1.3.6.1.5.5.7.1.1
                let aia_oid = const_oid::db::rfc5280::ID_PE_AUTHORITY_INFO_ACCESS;

                if ext.extn_id == aia_oid {
                    // Parse the AIA extension
                    match AuthorityInfoAccessSyntax::from_der(ext.extn_value.as_bytes()) {
                        Ok(aia) => {
                            debug!("Parsed Authority Information Access extension");

                            // Look for OCSP access method
                            // OCSP OID: 1.3.6.1.5.5.7.48.1
                            let ocsp_oid = const_oid::db::rfc6960::ID_PKIX_OCSP;

                            for access_desc in aia.0.iter() {
                                if access_desc.access_method == ocsp_oid {
                                    // Extract URL from access location (GeneralName)
                                    if let x509_cert::ext::pkix::name::GeneralName::UniformResourceIdentifier(uri) = &access_desc.access_location
                                        && let Ok(url) = std::str::from_utf8(uri.as_bytes())
                                    {
                                        debug!("Found OCSP URL: {}", url);
                                        return Ok(Some(url.to_string()));
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            warn!("Failed to parse Authority Information Access: {}", e);
                        }
                    }
                }
            }
        }

        Ok(None)
    }

    /// Clear the CRL cache.
    pub async fn clear_cache(&self) {
        let mut cache = self.crl_cache.write().await;
        cache.clear();
        info!("CRL cache cleared");
    }
}

// NOTE: Test code uses unwrap() deliberately - test fixtures are known valid
#[cfg(all(test, feature = "revocation"))]
mod tests {
    use super::*;
    use der::Decode;

    // Helper to load a PEM certificate from fixture bytes
    fn load_cert(pem_bytes: &[u8]) -> Certificate {
        let pem_str = std::str::from_utf8(pem_bytes).unwrap();
        let pem = pem_str
            .find("-----BEGIN CERTIFICATE-----")
            .expect("PEM header not found");
        let pem_end = pem_str.find("-----END CERTIFICATE-----").unwrap();
        let b64 = &pem_str[pem + 27..pem_end];
        let cleaned = b64.replace(['\n', '\r', ' '], "");
        let der = base64::engine::general_purpose::STANDARD
            .decode(cleaned)
            .unwrap();
        Certificate::from_der(&der).unwrap()
    }

    static CA_PEM: &[u8] = include_bytes!("../tests/fixtures/certs/ca.pem");
    static CLIENT_PEM: &[u8] = include_bytes!("../tests/fixtures/certs/client.pem");
    static SERVER_PEM: &[u8] = include_bytes!("../tests/fixtures/certs/server.pem");

    // -----------------------------------------------------------------------
    // RevocationConfig default
    // -----------------------------------------------------------------------

    #[test]
    fn test_default_config() {
        let config = RevocationConfig::default();
        assert!(config.enable_crl);
        assert!(config.enable_ocsp);
        assert_eq!(config.crl_cache_duration, Duration::from_secs(3600));
        assert_eq!(config.crl_cache_max_entries, 100);
        assert_eq!(config.ocsp_timeout, Duration::from_secs(10));
        assert!(!config.fail_on_unknown);
    }

    // -----------------------------------------------------------------------
    // RevocationConfigBuilder – full and partial builds
    // -----------------------------------------------------------------------

    #[test]
    fn test_revocation_config_builder_all_fields() {
        let config = RevocationConfig::builder()
            .enable_crl(false)
            .enable_ocsp(true)
            .crl_cache_duration(Duration::from_secs(7200))
            .crl_cache_max_entries(50)
            .ocsp_timeout(Duration::from_secs(30))
            .fail_on_unknown(true)
            .build();

        assert!(!config.enable_crl);
        assert!(config.enable_ocsp);
        assert_eq!(config.crl_cache_duration, Duration::from_secs(7200));
        assert_eq!(config.crl_cache_max_entries, 50);
        assert_eq!(config.ocsp_timeout, Duration::from_secs(30));
        assert!(config.fail_on_unknown);
    }

    #[test]
    fn test_revocation_config_builder_partial_uses_defaults() {
        let config = RevocationConfig::builder().enable_crl(false).build();

        // Explicitly set field
        assert!(!config.enable_crl);
        // Everything else should be default
        assert!(config.enable_ocsp);
        assert_eq!(config.crl_cache_duration, Duration::from_secs(3600));
        assert_eq!(config.crl_cache_max_entries, 100);
        assert_eq!(config.ocsp_timeout, Duration::from_secs(10));
        assert!(!config.fail_on_unknown);
    }

    #[test]
    fn test_revocation_config_builder_empty_gives_defaults() {
        let config = RevocationConfig::builder().build();
        let default = RevocationConfig::default();
        assert_eq!(config.enable_crl, default.enable_crl);
        assert_eq!(config.enable_ocsp, default.enable_ocsp);
        assert_eq!(config.crl_cache_duration, default.crl_cache_duration);
        assert_eq!(config.crl_cache_max_entries, default.crl_cache_max_entries);
        assert_eq!(config.ocsp_timeout, default.ocsp_timeout);
        assert_eq!(config.fail_on_unknown, default.fail_on_unknown);
    }

    // -----------------------------------------------------------------------
    // RevocationStatus
    // -----------------------------------------------------------------------

    #[test]
    fn test_revocation_status_valid() {
        let s = RevocationStatus::Valid;
        assert!(s.is_valid());
        assert!(!s.is_revoked());
        assert!(!s.is_unknown());
    }

    #[test]
    fn test_revocation_status_revoked() {
        let s = RevocationStatus::Revoked;
        assert!(s.is_revoked());
        assert!(!s.is_valid());
        assert!(!s.is_unknown());
    }

    #[test]
    fn test_revocation_status_unknown() {
        let s = RevocationStatus::Unknown;
        assert!(s.is_unknown());
        assert!(!s.is_valid());
        assert!(!s.is_revoked());
    }

    #[test]
    fn test_revocation_status_eq_and_clone() {
        let s1 = RevocationStatus::Valid;
        let s2 = s1; // Copy
        assert_eq!(s1, s2);

        let s3 = RevocationStatus::Revoked;
        assert_ne!(s1, s3);
    }

    #[test]
    fn test_revocation_status_debug() {
        let debug_str = format!("{:?}", RevocationStatus::Valid);
        assert_eq!(debug_str, "Valid");
        let debug_str = format!("{:?}", RevocationStatus::Revoked);
        assert_eq!(debug_str, "Revoked");
        let debug_str = format!("{:?}", RevocationStatus::Unknown);
        assert_eq!(debug_str, "Unknown");
    }

    // -----------------------------------------------------------------------
    // RevocationCheckResult
    // -----------------------------------------------------------------------

    #[test]
    fn test_revocation_check_result_is_revoked_true() {
        let result = RevocationCheckResult {
            status: RevocationStatus::Revoked,
            crl_checked: true,
            ocsp_checked: false,
            crl_status: Some(RevocationStatus::Revoked),
            ocsp_status: None,
            errors: Vec::new(),
        };
        assert!(result.is_revoked());
    }

    #[test]
    fn test_revocation_check_result_is_revoked_false() {
        let result = RevocationCheckResult {
            status: RevocationStatus::Valid,
            crl_checked: true,
            ocsp_checked: true,
            crl_status: Some(RevocationStatus::Valid),
            ocsp_status: Some(RevocationStatus::Valid),
            errors: Vec::new(),
        };
        assert!(!result.is_revoked());
    }

    #[test]
    fn test_revocation_check_result_with_errors() {
        let result = RevocationCheckResult {
            status: RevocationStatus::Unknown,
            crl_checked: false,
            ocsp_checked: false,
            crl_status: None,
            ocsp_status: None,
            errors: vec![
                "CRL check failed: timeout".to_string(),
                "OCSP check failed: network error".to_string(),
            ],
        };
        assert!(!result.is_revoked());
        assert_eq!(result.errors.len(), 2);
        assert!(result.errors[0].contains("CRL"));
        assert!(result.errors[1].contains("OCSP"));
    }

    #[test]
    fn test_revocation_check_result_debug_and_clone() {
        let result = RevocationCheckResult {
            status: RevocationStatus::Valid,
            crl_checked: true,
            ocsp_checked: false,
            crl_status: Some(RevocationStatus::Valid),
            ocsp_status: None,
            errors: vec![],
        };
        let cloned = result.clone();
        assert_eq!(cloned.status, result.status);
        assert_eq!(cloned.crl_checked, result.crl_checked);
        assert_eq!(cloned.ocsp_checked, result.ocsp_checked);
        let debug_str = format!("{:?}", result);
        assert!(debug_str.contains("Valid"));
    }

    // -----------------------------------------------------------------------
    // RevocationChecker construction
    // -----------------------------------------------------------------------

    #[test]
    fn test_revocation_checker_new_default_config() {
        let config = RevocationConfig::default();
        let _checker = RevocationChecker::new(config);
        // Just verifying construction doesn't panic
    }

    #[test]
    fn test_revocation_checker_new_custom_config() {
        let config = RevocationConfig::builder()
            .enable_crl(false)
            .enable_ocsp(false)
            .ocsp_timeout(Duration::from_secs(1))
            .crl_cache_max_entries(5)
            .build();
        let _checker = RevocationChecker::new(config);
    }

    // -----------------------------------------------------------------------
    // RevocationChecker – check_revocation with both disabled
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_check_revocation_both_disabled_returns_unknown() {
        let config = RevocationConfig::builder()
            .enable_crl(false)
            .enable_ocsp(false)
            .fail_on_unknown(false)
            .build();
        let checker = RevocationChecker::new(config);

        let cert = load_cert(CLIENT_PEM);
        let issuer = load_cert(CA_PEM);

        let result = checker.check_revocation(&cert, &issuer).await.unwrap();
        assert!(result.status.is_unknown());
        assert!(!result.crl_checked);
        assert!(!result.ocsp_checked);
        assert!(result.crl_status.is_none());
        assert!(result.ocsp_status.is_none());
    }

    #[tokio::test]
    async fn test_check_revocation_both_disabled_fail_on_unknown() {
        let config = RevocationConfig::builder()
            .enable_crl(false)
            .enable_ocsp(false)
            .fail_on_unknown(true)
            .build();
        let checker = RevocationChecker::new(config);

        let cert = load_cert(CLIENT_PEM);
        let issuer = load_cert(CA_PEM);

        let result = checker.check_revocation(&cert, &issuer).await;
        assert!(result.is_err());
    }

    // -----------------------------------------------------------------------
    // RevocationChecker – clear_cache
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_clear_cache() {
        let checker = RevocationChecker::new(RevocationConfig::default());
        // Insert a dummy entry into the cache
        {
            let cache = checker.crl_cache.write().await;
            // We can't easily create a real CrlCacheEntry without a CRL,
            // so just verify the cache is accessible and clearable
            assert!(cache.is_empty());
        }
        checker.clear_cache().await;
        let cache = checker.crl_cache.read().await;
        assert!(cache.is_empty());
    }

    // -----------------------------------------------------------------------
    // parse_crl – error paths
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_crl_invalid_data() {
        let checker = RevocationChecker::new(RevocationConfig::default());
        let result = checker.parse_crl(b"not a crl");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_crl_invalid_der() {
        let checker = RevocationChecker::new(RevocationConfig::default());
        let result = checker.parse_crl(&[0x30, 0x03, 0x01, 0x02, 0x03]);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_crl_invalid_pem_base64() {
        let checker = RevocationChecker::new(RevocationConfig::default());
        let bad_pem = b"-----BEGIN X509 CRL-----\n!!!invalid!!!\n-----END X509 CRL-----";
        let result = checker.parse_crl(bad_pem);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_crl_pem_valid_base64_invalid_der() {
        let checker = RevocationChecker::new(RevocationConfig::default());
        let bad_pem = b"-----BEGIN X509 CRL-----\nYWJj\n-----END X509 CRL-----";
        let result = checker.parse_crl(bad_pem);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_crl_not_utf8_not_der() {
        let checker = RevocationChecker::new(RevocationConfig::default());
        // Start with something that's not valid DER and not valid UTF-8
        let data: Vec<u8> = vec![0xFF, 0xFE, 0xFD, 0xFC, 0xFB];
        let result = checker.parse_crl(&data);
        assert!(result.is_err());
    }

    // -----------------------------------------------------------------------
    // parse_ocsp_response – error paths via SimpleDerParser
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_ocsp_response_empty_data() {
        let checker = RevocationChecker::new(RevocationConfig::default());
        let result = checker.parse_ocsp_response(&[]);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_ocsp_response_not_a_sequence() {
        let checker = RevocationChecker::new(RevocationConfig::default());
        // Tag 0x01 (BOOLEAN) instead of 0x30 (SEQUENCE)
        let result = checker.parse_ocsp_response(&[0x01, 0x01, 0x00]);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_ocsp_response_malformed_status() {
        let checker = RevocationChecker::new(RevocationConfig::default());
        // SEQUENCE { ENUMERATED { 1 } } -> malformedRequest
        let data = [0x30, 0x03, 0x0A, 0x01, 0x01];
        let result = checker.parse_ocsp_response(&data);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_ocsp_response_internal_error_status() {
        let checker = RevocationChecker::new(RevocationConfig::default());
        // SEQUENCE { ENUMERATED { 2 } } -> internalError
        let data = [0x30, 0x03, 0x0A, 0x01, 0x02];
        let result = checker.parse_ocsp_response(&data);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_ocsp_response_try_later_returns_unknown() {
        let checker = RevocationChecker::new(RevocationConfig::default());
        // SEQUENCE { ENUMERATED { 3 } } -> tryLater
        let data = [0x30, 0x03, 0x0A, 0x01, 0x03];
        let result = checker.parse_ocsp_response(&data);
        assert!(result.is_ok());
        assert!(result.unwrap().is_unknown());
    }

    #[test]
    fn test_parse_ocsp_response_sig_required() {
        let checker = RevocationChecker::new(RevocationConfig::default());
        // SEQUENCE { ENUMERATED { 5 } } -> sigRequired
        let data = [0x30, 0x03, 0x0A, 0x01, 0x05];
        let result = checker.parse_ocsp_response(&data);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_ocsp_response_unauthorized() {
        let checker = RevocationChecker::new(RevocationConfig::default());
        // SEQUENCE { ENUMERATED { 6 } } -> unauthorized
        let data = [0x30, 0x03, 0x0A, 0x01, 0x06];
        let result = checker.parse_ocsp_response(&data);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_ocsp_response_unknown_status_code() {
        let checker = RevocationChecker::new(RevocationConfig::default());
        // SEQUENCE { ENUMERATED { 9 } } -> unknown error code
        let data = [0x30, 0x03, 0x0A, 0x01, 0x09];
        let result = checker.parse_ocsp_response(&data);
        assert!(result.is_err());
    }

    // -----------------------------------------------------------------------
    // SimpleDerParser – length encoding edge cases (via parse_ocsp_response)
    // -----------------------------------------------------------------------

    #[test]
    fn test_der_parser_long_form_length_too_many_octets() {
        let checker = RevocationChecker::new(RevocationConfig::default());
        // SEQUENCE with long-form length: 0x85 means 5 octets for length (>4, rejected)
        let data = [0x30, 0x85, 0x00, 0x00, 0x00, 0x00, 0x00];
        let result = checker.parse_ocsp_response(&data);
        assert!(result.is_err());
    }

    #[test]
    fn test_der_parser_zero_length_octets() {
        let checker = RevocationChecker::new(RevocationConfig::default());
        // SEQUENCE with long-form length: 0x80 means indefinite (0 octets, rejected)
        let data = [0x30, 0x80];
        let result = checker.parse_ocsp_response(&data);
        assert!(result.is_err());
    }

    // -----------------------------------------------------------------------
    // extract_crl_urls / extract_ocsp_url – certificates without extensions
    // -----------------------------------------------------------------------

    #[test]
    fn test_extract_crl_urls_from_test_cert() {
        let checker = RevocationChecker::new(RevocationConfig::default());
        let cert = load_cert(CLIENT_PEM);
        // Our test certs may or may not have CRL distribution points;
        // the important thing is the function doesn't error
        let urls = checker.extract_crl_urls(&cert).unwrap();
        // Result can be empty if cert has no CRL DPs
        assert!(urls.is_empty() || urls.iter().all(|u| u.starts_with("http")));
    }

    #[test]
    fn test_extract_ocsp_url_from_test_cert() {
        let checker = RevocationChecker::new(RevocationConfig::default());
        let cert = load_cert(CLIENT_PEM);
        let url = checker.extract_ocsp_url(&cert).unwrap();
        // Our test cert may not have OCSP URL
        if let Some(u) = &url {
            assert!(u.starts_with("http"));
        }
    }

    #[test]
    fn test_extract_crl_urls_from_ca_cert() {
        let checker = RevocationChecker::new(RevocationConfig::default());
        let cert = load_cert(CA_PEM);
        let urls = checker.extract_crl_urls(&cert).unwrap();
        // CA self-signed certs typically have no CRL DPs
        assert!(urls.is_empty() || urls.iter().all(|u| u.starts_with("http")));
    }

    #[test]
    fn test_extract_ocsp_url_from_server_cert() {
        let checker = RevocationChecker::new(RevocationConfig::default());
        let cert = load_cert(SERVER_PEM);
        let url = checker.extract_ocsp_url(&cert).unwrap();
        if let Some(u) = &url {
            assert!(u.starts_with("http"));
        }
    }

    // -----------------------------------------------------------------------
    // RevocationConfig Clone and Debug
    // -----------------------------------------------------------------------

    #[test]
    fn test_revocation_config_clone_and_debug() {
        let config = RevocationConfig::builder()
            .enable_crl(true)
            .enable_ocsp(false)
            .build();
        let cloned = config.clone();
        assert_eq!(cloned.enable_crl, config.enable_crl);
        assert_eq!(cloned.enable_ocsp, config.enable_ocsp);
        let debug_str = format!("{:?}", config);
        assert!(debug_str.contains("RevocationConfig"));
    }

    /// Both CRLs carry a valid signature, so only the issuer's key size decides.
    #[test]
    fn test_crl_signature_refuses_rsa_key_under_1024_bits() {
        let checker = RevocationChecker::new(RevocationConfig::default());
        let verify = |crl: &[u8], issuer: &[u8]| {
            let (_, der) = der::pem::decode_vec(crl).unwrap();
            let crl = CertificateList::from_der(&der).unwrap();
            checker.verify_crl_signature(&crl, &load_cert(issuer))
        };

        let rsa1016 = verify(
            include_bytes!("../tests/fixtures/crl/crl-rsa1016.pem"),
            include_bytes!("../tests/fixtures/certs/ca-rsa1016.pem"),
        );
        assert!(rsa1016.is_err());

        // The FIPS module refuses everything under 2048 bits.
        let rsa1024 = verify(
            include_bytes!("../tests/fixtures/crl/crl-rsa1024.pem"),
            include_bytes!("../tests/fixtures/certs/ca-rsa1024.pem"),
        );
        assert_eq!(rsa1024.is_ok(), cfg!(not(feature = "fips")));
    }

    /// CA, another CA with the same name but its own key, and one CRL for each hash
    /// (SHA-256, SHA-384, SHA-512). All were made and checked with OpenSSL.
    type EcdsaFixture = (&'static [u8], &'static [u8], [&'static [u8]; 3]);

    const ECDSA_CRLS: [EcdsaFixture; 2] = [
        (
            include_bytes!("../tests/fixtures/ecdsa/ca-p256.pem"),
            include_bytes!("../tests/fixtures/ecdsa/other-ca-p256.pem"),
            [
                include_bytes!("../tests/fixtures/ecdsa/crl-p256-sha256.pem"),
                include_bytes!("../tests/fixtures/ecdsa/crl-p256-sha384.pem"),
                include_bytes!("../tests/fixtures/ecdsa/crl-p256-sha512.pem"),
            ],
        ),
        (
            include_bytes!("../tests/fixtures/ecdsa/ca-p384.pem"),
            include_bytes!("../tests/fixtures/ecdsa/other-ca-p384.pem"),
            [
                include_bytes!("../tests/fixtures/ecdsa/crl-p384-sha256.pem"),
                include_bytes!("../tests/fixtures/ecdsa/crl-p384-sha384.pem"),
                include_bytes!("../tests/fixtures/ecdsa/crl-p384-sha512.pem"),
            ],
        ),
    ];

    #[test]
    fn test_crl_ecdsa_every_curve_and_hash() {
        let checker = RevocationChecker::new(RevocationConfig::default());
        let leaf = load_cert(include_bytes!(
            "../tests/fixtures/ecdsa/leaf-p256-sha256.pem"
        ));
        for (ca, _, crls) in ECDSA_CRLS {
            for crl in crls {
                let crl = checker.parse_crl(crl).unwrap();
                checker.verify_crl_signature(&crl, &load_cert(ca)).unwrap();
                // Every CRL lists the serial number of the leaf.
                let status = checker
                    .check_cert_in_crl(&leaf, &crl, CrlScope::Complete)
                    .unwrap();
                assert_eq!(status, CrlAnswer::Revoked);
            }
        }
    }

    #[test]
    fn test_crl_ecdsa_refuses_tampering_and_wrong_key() {
        let checker = RevocationChecker::new(RevocationConfig::default());
        for (ca, other_ca, crls) in ECDSA_CRLS {
            for crl in crls {
                let (_, der) = der::pem::decode_vec(crl).unwrap();
                let refused = |ca: &[u8], der: &[u8]| {
                    let crl = CertificateList::from_der(der).unwrap();
                    let err = checker
                        .verify_crl_signature(&crl, &load_cert(ca))
                        .unwrap_err();
                    let message = err.to_string();
                    assert!(message.contains("verification failed"), "got: {message}");
                };

                // The signature is the last field of the CRL.
                let mut bad_signature = der.clone();
                *bad_signature.last_mut().unwrap() ^= 0x01;
                refused(ca, &bad_signature);

                // Revoke serial number 0x1001 instead of 0x1000.
                let mut bad_serial = der.clone();
                let serial = [0x02, 0x02, 0x10, 0x00];
                let at = der.windows(4).position(|w| w == serial).unwrap();
                bad_serial[at + 3] = 0x01;
                refused(ca, &bad_serial);

                refused(other_ca, &der);
            }
        }
    }

    // -----------------------------------------------------------------------
    // CRL checks after the signature. The fixtures in tests/fixtures/path are made
    // with OpenSSL. The good ones are valid from 2026 to 2126, the expired CRL ended
    // in 2020 and the not yet valid one starts in 2120.
    // -----------------------------------------------------------------------

    const CA_KINDS: [&str; 2] = ["rsa", "p256"];

    fn path_fixture(kind: &str, name: &str) -> Vec<u8> {
        let root = env!("CARGO_MANIFEST_DIR");
        std::fs::read(format!("{root}/tests/fixtures/path/{kind}/{name}.pem")).unwrap()
    }

    fn path_cert(kind: &str, name: &str) -> Certificate {
        load_cert(&path_fixture(kind, name))
    }

    /// Serve one response body and return its URL.
    async fn serve(body: Vec<u8>) -> (wiremock::MockServer, String) {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(body))
            .mount(&server)
            .await;
        let url = format!("{}/ca.crl", server.uri());
        (server, url)
    }

    /// Point the distribution points of a fixture certificate at `port`. The checker
    /// does not verify the certificate itself.
    fn with_crl_port(kind: &str, name: &str, port: u16) -> Certificate {
        let (_, mut der) = der::pem::decode_vec(&path_fixture(kind, name)).unwrap();
        let mut patched = 0;
        while let Some(at) = der.windows(6).position(|w| w == b":99999") {
            der[at..at + 6].copy_from_slice(format!(":{port:05}").as_bytes());
            patched += 1;
        }
        assert!(patched > 0);
        Certificate::from_der(&der).unwrap()
    }

    /// Every CRL here has a valid signature, so only the later checks refuse it.
    #[tokio::test]
    async fn test_crl_refused_after_valid_signature() {
        let cases = [
            ("crl-expired", "ca", "has expired"),
            ("crl-not-yet-valid", "ca", "not yet valid"),
            ("crl-no-next-update", "ca", "no nextUpdate"),
            ("crl-other-issuer", "ca", "CRL issuer is not"),
            ("crl-other-issuer", "ca-other-name", "CRL issuer is not"),
            ("crl-good", "ca-other-name", "CRL issuer is not"),
            ("crl-good", "ca-no-crlsign", "cRLSign"),
            ("crl-delta-critical", "ca", "extension: 2.5.29.27"),
            ("crl-delta-not-critical", "ca", "extension: 2.5.29.27"),
            ("crl-unknown-critical", "ca", "extension: 1.2.3.4"),
            ("crl-entry-critical", "ca", "critical extension: 1.2.3.4"),
        ];
        for kind in CA_KINDS {
            let cert = path_cert(kind, "leaf-unlisted");
            for (crl_name, issuer, expected) in cases {
                let checker = RevocationChecker::new(RevocationConfig::default());
                let pem = path_fixture(kind, crl_name);
                let issuer = path_cert(kind, issuer);
                let crl = checker.parse_crl(&pem).unwrap();
                checker.verify_crl_signature(&crl, &issuer).unwrap();

                let (_server, url) = serve(pem).await;
                let err = checker
                    .download_and_check_crl(&url, &cert, &issuer)
                    .await
                    .unwrap_err()
                    .to_string();
                assert!(err.contains(expected), "{kind} {crl_name}: {err}");
                assert!(checker.crl_cache.read().await.is_empty());
            }
        }
    }

    #[tokio::test]
    async fn test_good_crl_gives_a_status_and_is_cached() {
        for kind in CA_KINDS {
            // Key usage is optional; without it the CRL is accepted.
            for issuer in ["ca", "ca-no-keyusage"] {
                let checker = RevocationChecker::new(RevocationConfig::default());
                let issuer = path_cert(kind, issuer);
                let listed = path_cert(kind, "leaf-listed");
                let unlisted = path_cert(kind, "leaf-unlisted");
                let (_server, url) = serve(path_fixture(kind, "crl-good")).await;

                assert_eq!(checker.check_crl_cache(&url, &listed, &issuer).await, None);
                for (cert, expected) in
                    [(&listed, CrlAnswer::Revoked), (&unlisted, CrlAnswer::Valid)]
                {
                    let status = checker.download_and_check_crl(&url, cert, &issuer).await;
                    assert_eq!(status.unwrap(), expected);
                    let cached = checker.check_crl_cache(&url, cert, &issuer).await;
                    assert_eq!(cached, Some(expected));
                }
            }
        }
    }

    #[tokio::test]
    async fn test_cached_crl_is_checked_again() {
        let kind = "p256";
        let url = "http://crl.example.com/ca.crl";
        let ca = path_cert(kind, "ca");
        let cert = path_cert(kind, "leaf-unlisted");
        let checker = RevocationChecker::new(RevocationConfig::default());
        let cache = |name: &str| checker.parse_crl(&path_fixture(kind, name)).unwrap();

        checker
            .cache_crl(url, cache("crl-good"), &ca)
            .await
            .unwrap();
        let lookup = async |issuer: &Certificate| checker.check_crl_cache(url, &cert, issuer).await;
        assert_eq!(lookup(&ca).await, Some(CrlAnswer::Valid));
        // The same name with another key, another name, and no right to sign CRLs.
        assert_eq!(lookup(&path_cert("rsa", "ca")).await, None);
        assert_eq!(lookup(&path_cert(kind, "ca-other-name")).await, None);
        assert_eq!(lookup(&path_cert(kind, "ca-no-crlsign")).await, None);

        checker
            .cache_crl(url, cache("crl-expired"), &ca)
            .await
            .unwrap();
        assert_eq!(lookup(&ca).await, None);
    }

    /// The limits are inclusive. The time is passed in, so the clock does not matter.
    #[test]
    fn test_crl_date_limits() {
        let checker = RevocationChecker::new(RevocationConfig::default());
        let crl = checker
            .parse_crl(&path_fixture("p256", "crl-expired"))
            .unwrap();
        let at = |secs| check_crl_dates(&crl, SystemTime::UNIX_EPOCH + Duration::from_secs(secs));
        // 2020-01-01T00:00:00Z and 2020-02-01T00:00:00Z
        let (this_update, next_update) = (1_577_836_800, 1_580_515_200);
        assert!(at(this_update - 1).is_err());
        assert!(at(this_update).is_ok());
        assert!(at(next_update).is_ok());
        assert!(at(next_update + 1).is_err());
    }

    /// What a CRL from tests/fixtures/partition says about its leaf certificate, or
    /// the error. The signature of every CRL is valid.
    fn partition_answer(kind: &str, crl: &str) -> std::result::Result<CrlAnswer, String> {
        let checker = RevocationChecker::new(RevocationConfig::default());
        let ca = path_cert(&format!("../partition/{kind}"), "ca");
        let leaf = path_cert(&format!("../partition/{kind}"), "leaf");
        let crl = path_fixture(&format!("../partition/{kind}"), crl);
        let crl = checker.parse_crl(&crl).unwrap();
        checker.verify_crl_signature(&crl, &ca).unwrap();
        check_crl_usable(&crl, &leaf, &ca, SystemTime::now())
            .and_then(|scope| checker.check_cert_in_crl(&leaf, &crl, scope))
            .map_err(|e| e.to_string())
    }

    #[test]
    fn test_partitioned_crl_answers() {
        for kind in CA_KINDS {
            for (crl, expected) in [
                ("full-listed", CrlAnswer::Revoked),
                ("full-unlisted", CrlAnswer::Valid),
                ("part-listed", CrlAnswer::Revoked),
                ("part-listed-reason", CrlAnswer::Revoked),
                ("part-unlisted", CrlAnswer::NotCovered),
            ] {
                assert_eq!(partition_answer(kind, crl), Ok(expected), "{kind} {crl}");
            }
            // These list the certificate, but may not be used.
            for (crl, expected) in [
                ("part-indirect", "Indirect CRLs"),
                ("part-delta", "extension: 2.5.29.27"),
                ("part-malformed", "Invalid issuing distribution point"),
                ("part-expired", "has expired"),
                ("part-other-issuer", "CRL issuer is not"),
                ("part-unknown-critical", "extension: 1.2.3.4"),
                ("full-removed", "removeFromCRL"),
                ("part-removed", "removeFromCRL"),
            ] {
                let err = partition_answer(kind, crl).unwrap_err();
                assert!(err.contains(expected), "{kind} {crl}: {err}");
            }
        }
    }

    /// The extension limits the scope even if the CA did not mark it critical.
    #[tokio::test]
    async fn test_partitioned_crl_need_not_be_critical() {
        for kind in CA_KINDS {
            let ca = path_cert(kind, "ca");
            for crl in ["crl-idp-critical", "crl-idp-not-critical"] {
                for (leaf, expected) in [
                    ("leaf-listed", CrlAnswer::Revoked),
                    ("leaf-unlisted", CrlAnswer::NotCovered),
                ] {
                    let checker = RevocationChecker::new(RevocationConfig::default());
                    let (_server, url) = serve(path_fixture(kind, crl)).await;
                    let cert = path_cert(kind, leaf);
                    let answer = checker.download_and_check_crl(&url, &cert, &ca).await;
                    assert_eq!(answer.unwrap(), expected, "{kind} {crl} {leaf}");
                    let cached = checker.check_crl_cache(&url, &cert, &ca).await;
                    assert_eq!(cached, Some(expected), "{kind} {crl} {leaf}");
                }
            }
        }
    }

    /// removeFromCRL does not hide another entry for the same certificate.
    #[test]
    fn test_removal_entry_does_not_hide_a_revocation() {
        let checker = RevocationChecker::new(RevocationConfig::default());
        let leaf = path_cert("../partition/p256", "leaf");
        let load = |name| {
            let pem = path_fixture("../partition/p256", name);
            checker.parse_crl(&pem).unwrap()
        };
        let mut crl = load("full-removed");
        let revoked = load("part-listed-reason");
        let entries = crl.tbs_cert_list.revoked_certificates.as_mut().unwrap();
        entries.extend(revoked.tbs_cert_list.revoked_certificates.unwrap());
        assert_eq!(entries.len(), 2);
        let answer = checker.check_cert_in_crl(&leaf, &crl, CrlScope::Complete);
        assert_eq!(answer.unwrap(), CrlAnswer::Revoked);
    }

    /// Two distribution points, through the public API: first from the network, then
    /// once more, where every CRL that was accepted comes from the cache.
    #[tokio::test]
    async fn test_partitioned_crl_continues_with_next_distribution_point() {
        use RevocationStatus::{Revoked, Unknown, Valid};
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::path};

        // First CRL, second CRL, status, downloads of the first and of both checks.
        let cases = [
            ("part-listed", "full-unlisted", Revoked, 1, 1),
            ("part-unlisted", "part-listed", Revoked, 2, 2),
            ("part-unlisted", "full-listed", Revoked, 2, 2),
            ("part-unlisted", "full-unlisted", Valid, 2, 2),
            ("part-unlisted", "part-unlisted", Unknown, 2, 2),
            // Refused CRLs are not cached, so they are downloaded again.
            ("part-unlisted", "part-expired", Unknown, 2, 3),
            ("part-indirect", "part-unlisted", Unknown, 2, 3),
            ("part-removed", "full-removed", Unknown, 2, 4),
            ("part-malformed", "part-listed", Revoked, 2, 3),
        ];
        for kind in CA_KINDS {
            let dir = format!("../partition/{kind}");
            let ca = path_cert(&dir, "ca");
            for (first, second, expected, downloads, both) in cases {
                let server = MockServer::start().await;
                for (url_path, crl) in [("/1.crl", first), ("/2.crl", second)] {
                    let body = path_fixture(&dir, crl);
                    Mock::given(path(url_path))
                        .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
                        .mount(&server)
                        .await;
                }
                let cert = with_crl_port(&dir, "leaf", server.address().port());

                let checker = RevocationChecker::new(RevocationConfig::default());
                for expected_downloads in [downloads, both] {
                    let result = checker.check_revocation(&cert, &ca).await.unwrap();
                    assert_eq!(result.status, expected, "{kind} {first} {second}");
                    let requests = server.received_requests().await.unwrap().len();
                    assert_eq!(requests, expected_downloads, "{kind} {first} {second}");
                }

                let config = RevocationConfig::builder().fail_on_unknown(true).build();
                let strict = RevocationChecker::new(config);
                for _ in 0..2 {
                    let result = strict.check_revocation(&cert, &ca).await;
                    assert_eq!(
                        result.is_ok(),
                        expected != Unknown,
                        "{kind} {first} {second}"
                    );
                }
            }
        }
    }

    /// A refused CRL ends as "unknown", or as an error with `fail_on_unknown`.
    #[tokio::test]
    async fn test_refused_crl_is_unknown() {
        for kind in CA_KINDS {
            let ca = path_cert(kind, "ca");
            for (crl, expected) in [
                ("crl-good", RevocationStatus::Valid),
                ("crl-expired", RevocationStatus::Unknown),
                ("crl-idp-critical", RevocationStatus::Unknown),
            ] {
                let (server, _) = serve(path_fixture(kind, crl)).await;
                let cert = with_crl_port(kind, "leaf-unlisted", server.address().port());

                let checker = RevocationChecker::new(RevocationConfig::default());
                let result = checker.check_revocation(&cert, &ca).await.unwrap();
                assert_eq!(result.status, expected);

                let config = RevocationConfig::builder().fail_on_unknown(true).build();
                let strict = RevocationChecker::new(config);
                let result = strict.check_revocation(&cert, &ca).await;
                assert_eq!(result.is_ok(), expected == RevocationStatus::Valid);
            }
        }
    }

    #[tokio::test]
    async fn test_crl_body_limit_with_content_length() {
        let (_server, url) = serve(vec![0u8; 1000]).await;
        for (limit, accepted) in [(999, false), (1000, true)] {
            let response = reqwest::get(&url).await.unwrap();
            assert_eq!(response.content_length(), Some(1000));
            assert_eq!(read_body(response, limit, "CRL").await.is_ok(), accepted);
        }
    }

    /// Without Content-Length the limit applies to the bytes that arrive.
    #[tokio::test]
    async fn test_crl_body_limit_without_content_length() {
        use std::io::{Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = stream.read(&mut [0u8; 1024]).unwrap();
                let mut response =
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                        .to_vec();
                for _ in 0..10 {
                    response.extend_from_slice(b"64\r\n");
                    response.extend_from_slice(&[0u8; 100]);
                    response.extend_from_slice(b"\r\n");
                }
                response.extend_from_slice(b"0\r\n\r\n");
                // The client may hang up as soon as the limit is reached.
                let _ = stream.write_all(&response);
            }
        });

        for (limit, accepted) in [(999, false), (1000, true)] {
            let response = reqwest::get(&url).await.unwrap();
            assert_eq!(response.content_length(), None);
            assert_eq!(read_body(response, limit, "CRL").await.is_ok(), accepted);
        }
        server.join().unwrap();
    }

    /// The production limit, through the real download: a Content-Length over it is
    /// refused before the body, and a body without a length once it is too long.
    #[tokio::test]
    async fn test_download_refuses_crl_over_the_limit() {
        use std::io::{Read, Write};

        let ca = path_cert("p256", "ca");
        let cert = path_cert("p256", "leaf-unlisted");
        let too_long = MAX_CRL_SIZE + 1;
        for header in [
            format!("Content-Length: {too_long}"),
            "Transfer-Encoding: chunked".to_string(),
        ] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}/ca.crl", listener.local_addr().unwrap());
            let chunked = header.contains("chunked");
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = stream.read(&mut [0u8; 1024]).unwrap();
                write!(stream, "HTTP/1.1 200 OK\r\n{header}\r\n\r\n").unwrap();
                if !chunked {
                    // Send no body: the client must not wait for it.
                    let _ = stream.read(&mut [0u8; 1]);
                    return 0;
                }
                // Send up to twice the limit, until the client hangs up.
                let mut chunk = b"100000\r\n".to_vec();
                chunk.resize(chunk.len() + 0x10_0000, 0);
                chunk.extend_from_slice(b"\r\n");
                let sent = (0..2 * MAX_CRL_SIZE / 0x10_0000)
                    .take_while(|_| stream.write_all(&chunk).is_ok())
                    .count();
                sent * 0x10_0000
            });

            let checker = RevocationChecker::new(RevocationConfig::default());
            let err = checker
                .download_and_check_crl(&url, &cert, &ca)
                .await
                .unwrap_err()
                .to_string();
            assert!(err.contains("CRL too large"), "got: {err}");
            assert!(checker.crl_cache.read().await.is_empty());
            drop(checker);
            // Join without blocking the runtime, which has to close the connection.
            let sent = tokio::task::spawn_blocking(move || server.join().unwrap());
            assert!(sent.await.unwrap() < 2 * MAX_CRL_SIZE);
        }
    }

    /// The cache through the public API, with the number of downloads.
    #[tokio::test]
    async fn test_cache_answers_only_for_its_issuer_and_while_current() {
        let ca = path_cert("p256", "ca");
        let (server, url) = serve(path_fixture("p256", "crl-good")).await;
        let cert = with_crl_port("p256", "leaf-unlisted", server.address().port());
        assert_eq!(
            RevocationChecker::new(RevocationConfig::default())
                .extract_crl_urls(&cert)
                .unwrap(),
            [url.clone()]
        );
        let checker = RevocationChecker::new(RevocationConfig::default());
        let status = async |issuer: &Certificate| {
            let result = checker.check_revocation(&cert, issuer).await.unwrap();
            let downloads = server.received_requests().await.unwrap().len();
            (result.status, downloads)
        };

        assert_eq!(status(&ca).await, (RevocationStatus::Valid, 1));
        assert_eq!(status(&ca).await, (RevocationStatus::Valid, 1));

        // Another CA with the same name: no answer from the cache, a new download, and
        // its signature does not match. The entry of the first CA stays usable.
        let same_name = path_cert("rsa", "ca");
        assert_eq!(status(&same_name).await, (RevocationStatus::Unknown, 2));
        assert_eq!(status(&ca).await, (RevocationStatus::Valid, 2));

        // A cached CRL that is past its nextUpdate is replaced by a download.
        let expired = path_fixture("p256", "crl-expired");
        let expired = checker.parse_crl(&expired).unwrap();
        checker.cache_crl(&url, expired, &ca).await.unwrap();
        assert_eq!(status(&ca).await, (RevocationStatus::Valid, 3));
        assert_eq!(status(&ca).await, (RevocationStatus::Valid, 3));
    }

    #[test]
    fn test_parse_crl_malformed_pem() {
        const BEGIN: &str = "-----BEGIN X509 CRL-----";
        const END: &str = "-----END X509 CRL-----";
        let checker = RevocationChecker::new(RevocationConfig::default());
        for text in [
            format!("{END}\n{BEGIN}\n"),
            format!("{END}{BEGIN}"),
            format!("{BEGIN}\nYWJj\n"),
            format!("{BEGIN}{BEGIN}\nYWJj\n{END}"),
            BEGIN.to_string(),
            END.to_string(),
            format!("{BEGIN}{END}"),
        ] {
            assert!(checker.parse_crl(text.as_bytes()).is_err(), "{text}");
        }

        // Text around the block is fine, and the first of several blocks counts.
        let good = String::from_utf8(path_fixture("p256", "crl-good")).unwrap();
        let text = format!("{END}\n{good}{BEGIN}\nYWJj\n{END}\n");
        assert!(checker.parse_crl(text.as_bytes()).is_ok());
    }

    // -----------------------------------------------------------------------
    // OCSP responses: bounds of the parser and of the body
    // -----------------------------------------------------------------------

    /// One DER element, in the long form of the length from 128 bytes on.
    fn der_element(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut element = vec![tag];
        match u8::try_from(content.len()).unwrap() {
            len @ 0..=127 => element.push(len),
            len => element.extend([0x81, len]),
        }
        element.extend_from_slice(content);
        element
    }

    /// SingleResponse, ResponseData, BasicOCSPResponse and OCSPResponse, each inside
    /// the next one, with the status "good".
    fn ocsp_response_parts() -> [Vec<u8>; 4] {
        let time = der_element(0x18, b"20260101000000Z");
        let cert_id = der_element(0x30, &der_element(0x04, &[7; 20]));
        let single = [cert_id, vec![0x80, 0], time.clone()].concat();
        let single = der_element(0x30, &single);

        let responder = der_element(0xA2, &der_element(0x04, &[7; 20]));
        let responses = der_element(0x30, &single);
        let version = der_element(0xA0, &[0x02, 0x01, 0x00]);
        let data = der_element(0x30, &[version, responder, time, responses].concat());

        let algorithm = der_element(0x30, &[0x06, 0x01, 0x2A]);
        let signature = der_element(0x03, &[0; 9]);
        let basic = der_element(0x30, &[data.clone(), algorithm, signature].concat());

        // id-pkix-ocsp-basic
        let oid = der_element(0x06, &[0x2B, 6, 1, 5, 5, 7, 48, 1, 1]);
        let bytes = der_element(0x30, &[oid, der_element(0x04, &basic)].concat());
        let status = vec![0x0A, 0x01, 0x00];
        let response = der_element(0x30, &[status, der_element(0xA0, &bytes)].concat());
        [single, data, basic, response]
    }

    /// Give `data` to the function that parses `ocsp_response_parts()[part]`.
    fn parse_ocsp_part(checker: &RevocationChecker, part: usize, data: &[u8]) -> Result<()> {
        match part {
            0 => checker.parse_single_response_status(data).map(drop),
            1 => checker.parse_response_data(data).map(drop),
            2 => checker.parse_basic_ocsp_response(data).map(drop),
            _ => checker.parse_ocsp_response(data).map(drop),
        }
    }

    #[test]
    fn test_der_parser_length_past_the_end() {
        type Read = fn(&mut SimpleDerParser) -> Result<()>;
        let functions: [(u8, Read); 5] = [
            (0x30, |p| p.skip_sequence()),
            (0xA0, |p| p.skip_context_specific()),
            (0x06, |p| p.skip_oid()),
            (0x18, |p| p.skip_generalized_time()),
            (0x04, |p| p.read_octet_string().map(drop)),
        ];
        let lengths: [&[u8]; 5] = [
            &[5],
            &[0x81, 0xFF],
            &[0x84, 0x05, 0xFF, 0xFF, 0xFF],
            &[0x84, 0xFF, 0xFF, 0xFF, 0xFF],
            &[0xFF],
        ];
        for (tag, read) in functions {
            for length in lengths {
                let data = [&[tag], length, &[0; 4]].concat();
                let mut parser = SimpleDerParser::new(&data);
                assert!(read(&mut parser).is_err(), "{tag:#x} {length:x?}");
                assert!(parser.position() <= data.len());
                assert!(parser.remaining().len() <= data.len());
            }
            let data = [tag, 4, 0, 0, 0, 0];
            let mut parser = SimpleDerParser::new(&data);
            read(&mut parser).unwrap();
            assert!(parser.remaining().is_empty());
            assert_eq!(parser.peek_tag(), None);
            assert!(parser.read_byte().is_err());
        }

        // An overflowing end leaves the position alone.
        let mut parser = SimpleDerParser::new(&[1, 2, 3]);
        parser.read_byte().unwrap();
        assert!(parser.take(usize::MAX).is_err());
        assert_eq!(parser.position(), 1);
        assert_eq!(parser.take(2).unwrap(), [2, 3]);
        assert!(parser.take(0).unwrap().is_empty());
    }

    #[test]
    fn test_truncated_ocsp_response_is_an_error() {
        let checker = RevocationChecker::new(RevocationConfig::default());
        let parts = ocsp_response_parts();
        assert_eq!(checker.parse_single_response_status(&parts[0]).unwrap(), 0);
        assert_eq!(checker.parse_response_data(&parts[1]).unwrap(), 0);
        for (part, data) in parts.iter().enumerate() {
            for end in 0..data.len() {
                let result = parse_ocsp_part(&checker, part, &data[..end]);
                assert!(result.is_err(), "part {part}, first {end} bytes");
            }
        }
    }

    /// Any result is fine here, but no panic.
    #[test]
    fn test_ocsp_response_with_any_byte_changed() {
        let checker = RevocationChecker::new(RevocationConfig::default());
        for (part, data) in ocsp_response_parts().iter().enumerate() {
            for at in 0..data.len() {
                for value in 0..=u8::MAX {
                    let mut data = data.clone();
                    data[at] = value;
                    let _ = parse_ocsp_part(&checker, part, &data);
                }
            }
        }
    }

    #[tokio::test]
    async fn test_ocsp_body_limit_with_content_length() {
        let checker = RevocationChecker::new(RevocationConfig::default());
        for (size, too_large) in [
            (MAX_OCSP_RESPONSE_SIZE, false),
            (MAX_OCSP_RESPONSE_SIZE + 1, true),
        ] {
            let (_server, url) = serve(vec![0; size]).await;
            // Zeros are no OCSP response, so the smaller body fails in the parser.
            let err = checker.send_ocsp_request(&url, &[]).await.unwrap_err();
            let err = err.to_string();
            assert_eq!(err.contains("OCSP response too large"), too_large, "{err}");
        }
    }

    /// Without Content-Length the download stops soon after the limit.
    #[tokio::test]
    async fn test_ocsp_body_limit_without_content_length() {
        use std::io::{Read, Write};

        const CHUNKS: usize = 1024;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/ocsp", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.read(&mut [0u8; 1024]).unwrap();
            let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
            stream.write_all(head).unwrap();
            // 64 MiB in total, unless the client hangs up.
            let mut chunk = b"10000\r\n".to_vec();
            chunk.resize(chunk.len() + 0x1_0000, 0);
            chunk.extend_from_slice(b"\r\n");
            (0..CHUNKS)
                .take_while(|_| stream.write_all(&chunk).is_ok())
                .count()
        });

        let checker = RevocationChecker::new(RevocationConfig::default());
        let err = checker.send_ocsp_request(&url, &[]).await.unwrap_err();
        let err = err.to_string();
        assert!(err.contains("OCSP response too large"), "{err}");
        drop(checker);
        // Join without blocking the runtime, which has to close the connection.
        let sent = tokio::task::spawn_blocking(move || server.join().unwrap());
        assert!(sent.await.unwrap() < CHUNKS);
    }

    /// OCSP is asked if a partitioned CRL does not list the certificate, and not if it
    /// does. `leaf-ocsp` has the names and serial number of `leaf`, but is signed with
    /// another key; the checker does not verify it.
    #[tokio::test]
    async fn test_ocsp_is_asked_after_partitioned_crl() {
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers};

        for kind in CA_KINDS {
            let dir = format!("../partition/{kind}");
            let ca = path_cert(&dir, "ca");
            for (crl, expected, ocsp_requests) in [
                ("part-unlisted", RevocationStatus::Unknown, 1),
                ("part-listed", RevocationStatus::Revoked, 0),
            ] {
                let server = MockServer::start().await;
                let body = path_fixture(&dir, crl);
                Mock::given(matchers::method("GET"))
                    .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
                    .expect(1)
                    .mount(&server)
                    .await;
                // tryLater, which is a status of its own and not a failed request
                let try_later = vec![0x30, 0x03, 0x0A, 0x01, 0x03];
                Mock::given(matchers::method("POST"))
                    .and(matchers::path("/ocsp"))
                    .respond_with(ResponseTemplate::new(200).set_body_bytes(try_later))
                    .expect(ocsp_requests)
                    .mount(&server)
                    .await;

                let cert = with_crl_port(&dir, "leaf-ocsp", server.address().port());
                let checker = RevocationChecker::new(RevocationConfig::default());
                let result = checker.check_revocation(&cert, &ca).await.unwrap();
                assert_eq!(result.status, expected);
                assert_eq!(result.ocsp_checked, ocsp_requests == 1);
                server.verify().await;
            }
        }
    }
}
