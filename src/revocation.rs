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
// NIST SP 800-53 Rev 5: IA-5(2) (Public Key-Based Authentication)
//                       SC-5 (Denial-of-Service Protection)
//                       SI-10 (Information Input Validation)
//
// Application Development STIG V5R3:
//   APSC-DV-001740 (CAT II) - Certificate Revocation Validation
//
// Trade-offs that the caller decides:
//
// - Availability or security: by default a check without a result is "unknown" and not
//   an error (soft-fail). `fail_on_unknown` makes it an error (hard-fail), which is
//   recommended where security comes first.
// - Performance or freshness: a cached CRL is used until `crl_cache_duration` or its
//   nextUpdate, whichever is earlier.
// ============================================================================

//! Certificate revocation checking with certificate revocation lists (CRLs).
//!
//! # Security Controls
//!
//! **NIST SP 800-53 Rev 5:**
//! - IA-5(2) (Public Key-Based Authentication) - Certificate revocation validation
//! - SC-5 (Denial-of-Service Protection) - Limited downloads
//! - SI-10 (Information Input Validation) - URLs of CRLs
//!
//! # Security Implementation
//!
//! - The signature, issuer, validity dates and critical extensions of a CRL are checked
//!   (RFC 5280 §6.3.3) before it is used, from the network or the cache
//! - Soft-fail or hard-fail with [`RevocationConfig::fail_on_unknown`]. The reasons for an
//!   unknown status are in [`RevocationCheckResult::errors`]
//! - CRL caching to reduce network traffic
//!
//! **Validate the certificate first**, for example with the `validation` module. This
//! module verifies neither the certificate nor its issuer: it takes the CRL URLs from the
//! certificate, and the key that has to sign the CRL from the issuer.
//!
//! # No OCSP
//!
//! OCSP (RFC 6960) is not supported. With [`RevocationConfig::enable_ocsp`] every check is
//! an error. A certificate that names only an OCSP responder has the status
//! [`RevocationStatus::Unknown`].
//!
//! # CRL limits
//!
//! Only CRLs that the certificate's issuer signed itself are supported. Its name in the
//! CRL may differ from that in the certificate in case, spaces and string type if it is
//! ASCII (RFC 5280 §7.1); other names must have the same encoding. A delta CRL,
//! an indirect CRL, a CRL for attribute certificates and a CRL with another critical
//! extension are refused, and the next distribution point is tried.
//!
//! A CRL with an issuing distribution point (partitioned) can only revoke: a
//! certificate that it lists is [`RevocationStatus::Revoked`], and for one that it does
//! not list the next distribution point is tried. This code does not work out which
//! certificates and reasons such a CRL covers. The same holds for every CRL of a
//! distribution point that has `reasons`.
//!
//! If no distribution point is left the status is [`RevocationStatus::Unknown`], or an
//! error with `fail_on_unknown`. The clock of this machine has to be right: no
//! tolerance is applied to the dates of a CRL.
//!
//! # Download limits
//!
//! Somebody else chooses the URLs in a certificate. So for each certificate at most 8
//! different `http` and `https` URLs are tried, each with one timeout
//! ([`RevocationConfig::ocsp_timeout`]) for up to 3 redirects and 64 MiB. An `https` server
//! has to support TLS 1.3. A URL with a user name or password is refused, and so are the
//! addresses that are listed at [`RevocationConfig::allowed_hosts`], such as loopback and
//! link-local ones. Private addresses can be reached, also those of this machine, unless
//! that setting limits the servers to a list.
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
//!     .crl_cache_duration(std::time::Duration::from_secs(3600))
//!     .fail_on_unknown(true)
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
use crate::name_match::{NameMatch, compare_names};
use base64::Engine;
use der::Decode;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::sync::RwLock;
use tracing::{debug, info, warn};
use url::Url;
use x509_cert::Certificate;
use x509_cert::crl::{CertificateList, RevokedCert};
use x509_cert::ext::pkix::crl::dp::{DistributionPoint, IssuingDistributionPoint};
use x509_cert::ext::pkix::name::{DistributionPointName, GeneralName};
use x509_cert::ext::pkix::{CrlDistributionPoints, CrlReason, KeyUsage};

mod fetch;

use fetch::{CrlFetcher, display_url};

/// Largest CRL that is downloaded, in bytes.
///
/// A CRL entry takes about 40 bytes, so this is room for more than 1.5 million
/// revoked certificates of one CA. Large PKIs such as the DoD publish CRLs of many
/// megabytes, so a limit that suits other EST responses would be too small.
const MAX_CRL_SIZE: usize = 64 * 1024 * 1024;

/// CRL URLs that are tried for one certificate.
///
/// The certificate chooses them, and each can take the whole timeout. Usual certificates
/// have one to three.
const MAX_CRL_URLS: usize = 8;

/// Configuration for revocation checking.
#[derive(Debug, Clone)]
pub struct RevocationConfig {
    /// Enable CRL checking.
    pub enable_crl: bool,

    /// Not supported (default: false). If true, every check returns an error before it sends
    /// a request.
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

    /// Timeout for each download of a CRL, with its redirects and the whole body. The name is
    /// historical: there are no OCSP requests.
    pub ocsp_timeout: Duration,

    /// Whether to fail if revocation status cannot be determined. The error names the
    /// reasons.
    pub fail_on_unknown: bool,

    /// The only hosts that CRLs are downloaded from (default: `None`).
    ///
    /// A host is a name or an IP address, without scheme and port, and has to match the one
    /// in the URL except for case. Redirects need an entry for each host. An empty list
    /// refuses every download, and an entry that is no host makes every check with CRLs an
    /// error.
    ///
    /// With `None`, every host is allowed except loopback, link-local, multicast, broadcast
    /// and unspecified addresses, and names that resolve to them only. **Private addresses
    /// are allowed**, because internal PKIs use them. A list has no limit on addresses, so
    /// it is also the way to use a CRL server on this machine.
    ///
    /// If the environment sets an HTTP proxy, the proxy resolves the names. Then only the
    /// addresses in URLs are checked, and a list is the better protection. Without a list,
    /// a proxy on this machine has to be set by its address, not as `localhost`.
    pub allowed_hosts: Option<Vec<String>>,
}

impl Default for RevocationConfig {
    fn default() -> Self {
        Self {
            enable_crl: true,
            enable_ocsp: false,
            crl_cache_duration: Duration::from_secs(3600), // 1 hour
            crl_cache_max_entries: 100,
            ocsp_timeout: Duration::from_secs(10),
            fail_on_unknown: false,
            allowed_hosts: None,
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
    allowed_hosts: Option<Vec<String>>,
}

impl RevocationConfigBuilder {
    /// Enable or disable CRL checking.
    pub fn enable_crl(mut self, enable: bool) -> Self {
        self.enable_crl = Some(enable);
        self
    }

    /// OCSP is not supported: with `true` every check returns an error. See
    /// [`RevocationConfig::enable_ocsp`].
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

    /// Set the timeout for each download of a CRL. See [`RevocationConfig::ocsp_timeout`].
    pub fn ocsp_timeout(mut self, timeout: Duration) -> Self {
        self.ocsp_timeout = Some(timeout);
        self
    }

    /// Set whether to fail on unknown revocation status.
    pub fn fail_on_unknown(mut self, fail: bool) -> Self {
        self.fail_on_unknown = Some(fail);
        self
    }

    /// Download CRLs from these hosts only. See [`RevocationConfig::allowed_hosts`].
    ///
    /// # Example
    ///
    /// ```
    /// use usg_est_client::revocation::RevocationConfig;
    ///
    /// let config = RevocationConfig::builder()
    ///     .allowed_hosts(["crl.example.com", "10.0.0.5"])
    ///     .build();
    /// assert_eq!(config.allowed_hosts.unwrap().len(), 2);
    /// ```
    pub fn allowed_hosts(mut self, hosts: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.allowed_hosts = Some(hosts.into_iter().map(Into::into).collect());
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
            allowed_hosts: self.allowed_hosts.or(default.allowed_hosts),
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

    /// Whether CRL checking is enabled. `crl_status` has its result.
    pub crl_checked: bool,

    /// Always false: OCSP is not supported.
    pub ocsp_checked: bool,

    /// CRL revocation status (if checked).
    pub crl_status: Option<RevocationStatus>,

    /// Always `None`: OCSP is not supported.
    pub ocsp_status: Option<RevocationStatus>,

    /// Why distribution points gave no answer, also if a later one did. Never empty if the
    /// status is [`RevocationStatus::Unknown`].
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
    // RFC 5280 §6.3.3 (b)(1). Names that cannot be compared are no match.
    let crl_issuer = &crl.tbs_cert_list.issuer;
    if compare_names(crl_issuer, cert.tbs_certificate().issuer()) != NameMatch::Equal
        || compare_names(crl_issuer, issuer.tbs_certificate().subject()) != NameMatch::Equal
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
            // RFC 5280 §6.3.3 (b)(2)(iv): the entries are not public key certificates, so the
            // serial numbers mean nothing here.
            if point.only_contains_attribute_certs {
                return Err(EstError::operational(
                    "CRL is for attribute certificates only",
                ));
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

/// Where a CRL for a certificate can be found.
#[derive(Clone, Debug, PartialEq, Eq)]
struct CrlSource {
    url: Url,
    /// Whether a distribution point names this URL for all reasons
    all_reasons: bool,
}

/// The different `http` and `https` URLs in the distribution points of a certificate, at
/// most [`MAX_CRL_URLS`]. What is left out adds at most one reason of each kind to `errors`.
/// URLs of other schemes, such as `ldap`, are skipped.
fn extract_crl_sources(cert: &Certificate, errors: &mut Vec<String>) -> Vec<CrlSource> {
    let points = match cert
        .tbs_certificate()
        .get_extension::<CrlDistributionPoints>()
    {
        Ok(points) => points,
        Err(e) => {
            errors.push(format!("Invalid CRL distribution points: {}", e));
            return Vec::new();
        }
    };

    let mut sources: Vec<CrlSource> = Vec::new();
    let (mut invalid, mut too_many) = (false, false);
    let points = points.iter().flat_map(|(_, points)| points.0.iter());
    for (text, all_reasons) in
        points.flat_map(|point| urls_of_point(point).map(|url| (url, point.reasons.is_none())))
    {
        let url = match Url::parse(text) {
            Ok(url) if matches!(url.scheme(), "http" | "https") => url,
            Ok(url) => {
                debug!("Skipped a CRL URL with the scheme {}", url.scheme());
                continue;
            }
            Err(_) => {
                invalid = true;
                continue;
            }
        };
        if let Some(known) = sources.iter_mut().find(|source| source.url == url) {
            known.all_reasons |= all_reasons;
        } else if sources.len() >= MAX_CRL_URLS {
            too_many = true;
        } else {
            sources.push(CrlSource { url, all_reasons });
        }
    }
    if invalid {
        errors.push("Certificate has a malformed CRL URL".to_string());
    }
    if too_many {
        errors.push(format!(
            "Certificate has more than {} CRL URLs; the others are not tried",
            MAX_CRL_URLS
        ));
    }
    sources
}

/// The URLs in the full name of a distribution point. A name relative to the CRL issuer is
/// not supported.
fn urls_of_point(point: &DistributionPoint) -> impl Iterator<Item = &str> {
    let names = match &point.distribution_point {
        Some(DistributionPointName::FullName(names)) => names.as_slice(),
        _ => &[],
    };
    names.iter().filter_map(|name| match name {
        GeneralName::UniformResourceIdentifier(uri) => Some(uri.as_str()),
        _ => None,
    })
}

/// Certificate revocation checker.
pub struct RevocationChecker {
    config: RevocationConfig,
    crl_cache: Arc<RwLock<HashMap<Url, CrlCacheEntry>>>,
    /// Or why there is none
    fetcher: std::result::Result<CrlFetcher, String>,
}

impl RevocationChecker {
    /// Create a new revocation checker with the given configuration.
    ///
    /// If the configuration cannot be used, [`Self::check_revocation`] returns the error.
    pub fn new(config: RevocationConfig) -> Self {
        let fetcher = CrlFetcher::new(&config).map_err(|e| e.to_string());

        Self {
            config,
            crl_cache: Arc::new(RwLock::new(HashMap::new())),
            fetcher,
        }
    }

    /// Check the revocation status of a certificate.
    ///
    /// # Arguments
    ///
    /// * `cert` - The certificate to check
    /// * `issuer` - The issuer certificate, whose key has to verify the CRL
    ///
    /// Validate both first: this function does not verify them.
    ///
    /// # Returns
    ///
    /// A `RevocationCheckResult` with the revocation status and details.
    ///
    /// # Errors
    ///
    /// Returns an error
    /// - if the configuration enables OCSP, which is not supported
    /// - if CRLs are enabled and cannot be downloaded at all: an entry of
    ///   [`RevocationConfig::allowed_hosts`] is no host, or, with the `fips` feature, the TLS
    ///   provider of this process is not in FIPS mode
    /// - with [`RevocationConfig::fail_on_unknown`], if the status cannot be determined
    pub async fn check_revocation(
        &self,
        cert: &Certificate,
        issuer: &Certificate,
    ) -> Result<RevocationCheckResult> {
        // The caller asked for a check that is not done, so there is no result.
        if self.config.enable_ocsp {
            return Err(EstError::operational(
                "OCSP is not supported, and enable_ocsp is set",
            ));
        }

        let mut result = RevocationCheckResult {
            status: RevocationStatus::Unknown,
            crl_checked: false,
            ocsp_checked: false,
            crl_status: None,
            ocsp_status: None,
            errors: Vec::new(),
        };

        debug!("Checking revocation status for certificate");

        if self.config.enable_crl {
            // An error also if the cache or a missing URL makes the download unnecessary, so
            // that a wrong configuration shows at the first check.
            self.fetcher()?;
            let status = self.check_crl(cert, issuer, &mut result.errors).await;
            info!("CRL check result: {:?}", status);
            result.crl_checked = true;
            result.crl_status = Some(status);
            result.status = status;
        } else {
            result
                .errors
                .push("CRL checking is switched off".to_string());
        }

        // Handle unknown status
        if result.status.is_unknown() && self.config.fail_on_unknown {
            return Err(EstError::operational(format!(
                "Certificate revocation status could not be determined: {}",
                result.errors.join("; ")
            )));
        }

        Ok(result)
    }

    fn fetcher(&self) -> Result<&CrlFetcher> {
        self.fetcher
            .as_ref()
            .map_err(|e| EstError::config(format!("CRLs cannot be downloaded: {}", e)))
    }

    /// Check revocation status using CRL. Each distribution point that gives no answer adds
    /// a reason to `errors`.
    async fn check_crl(
        &self,
        cert: &Certificate,
        issuer: &Certificate,
        errors: &mut Vec<String>,
    ) -> RevocationStatus {
        debug!("Performing CRL check");

        let sources = extract_crl_sources(cert, errors);
        if sources.is_empty() && errors.is_empty() {
            errors.push("Certificate names no CRL that can be downloaded".to_string());
        }

        for CrlSource { url, all_reasons } in sources {
            let shown = display_url(&url);
            match self.check_crl_url(&url, cert, issuer).await {
                Ok(CrlAnswer::Revoked) => return RevocationStatus::Revoked,
                Ok(CrlAnswer::Valid) if all_reasons => return RevocationStatus::Valid,
                // RFC 5280 §6.3.3 (d), (l): the certificate can be revoked for another reason.
                Ok(CrlAnswer::Valid) => errors.push(format!(
                    "CRL from {}: for some reasons only, and does not list the certificate",
                    shown
                )),
                // RFC 5280 §5.2.5: the status stays unknown unless another CRL has it.
                Ok(CrlAnswer::NotCovered) => errors.push(format!(
                    "CRL from {}: partitioned, and does not list the certificate",
                    shown
                )),
                Err(e) => {
                    warn!("Failed to download/check CRL from {}: {}", shown, e);
                    errors.push(format!("CRL from {}: {}", shown, e));
                }
            }
        }

        RevocationStatus::Unknown
    }

    /// Ask the CRL of one distribution point, from the cache if possible.
    async fn check_crl_url(
        &self,
        url: &Url,
        cert: &Certificate,
        issuer: &Certificate,
    ) -> Result<CrlAnswer> {
        match self.check_crl_cache(url, cert, issuer).await {
            Some(answer) => Ok(answer),
            None => self.download_and_check_crl(url, cert, issuer).await,
        }
    }

    /// Download CRL from URL and check certificate.
    async fn download_and_check_crl(
        &self,
        url: &Url,
        cert: &Certificate,
        issuer: &Certificate,
    ) -> Result<CrlAnswer> {
        // Download CRL
        debug!("Fetching CRL from {}", display_url(url));
        let crl_data = self.fetcher()?.fetch(url, MAX_CRL_SIZE).await?;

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

        // RFC 5280 §5.1.1.2: both fields MUST be the same, parameters included. Only the inner
        // one is signed.
        if crl.signature_algorithm != crl.tbs_cert_list.signature {
            return Err(EstError::operational(
                "CRL signature algorithm differs from the signed one",
            ));
        }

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
                // RFC 4055 §1.2: a key of the type id-RSASSA-PSS is for PSS signatures only.
                if *pub_key_alg != const_oid::db::rfc5912::RSA_ENCRYPTION {
                    return Err(EstError::operational(format!(
                        "RSA PKCS#1 v1.5 signature, but the key type is {}",
                        pub_key_alg
                    )));
                }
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
    async fn cache_crl(&self, url: &Url, crl: CertificateList, issuer: &Certificate) -> Result<()> {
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

        cache.insert(url.clone(), entry);
        debug!("Cached CRL for {}", url);

        Ok(())
    }

    /// Check CRL cache for revocation status.
    ///
    /// Returns `None` if the CRL has to be downloaded (again). A URL can serve more
    /// than one issuer over time, so an entry answers only for the key that it was
    /// verified with, and only while the CRL itself is still usable.
    async fn check_crl_cache(
        &self,
        url: &Url,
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
    use crate::tls::read_body;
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

    /// The servers of these tests are on this machine.
    fn local_config() -> RevocationConfigBuilder {
        RevocationConfig::builder().allowed_hosts(["127.0.0.1"])
    }

    fn local_checker() -> RevocationChecker {
        RevocationChecker::new(local_config().build())
    }

    static CA_PEM: &[u8] = include_bytes!("../tests/fixtures/certs/ca.pem");
    static CLIENT_PEM: &[u8] = include_bytes!("../tests/fixtures/certs/client.pem");

    // -----------------------------------------------------------------------
    // RevocationConfig default
    // -----------------------------------------------------------------------

    #[test]
    fn test_default_config() {
        let config = RevocationConfig::default();
        assert!(config.enable_crl);
        assert!(!config.enable_ocsp);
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
        assert!(!config.enable_ocsp);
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
        assert_eq!(config.allowed_hosts, None);
        assert_eq!(default.allowed_hosts, None);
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
        let checker = local_checker();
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
        let checker = local_checker();
        let result = checker.parse_crl(b"not a crl");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_crl_invalid_der() {
        let checker = local_checker();
        let result = checker.parse_crl(&[0x30, 0x03, 0x01, 0x02, 0x03]);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_crl_invalid_pem_base64() {
        let checker = local_checker();
        let bad_pem = b"-----BEGIN X509 CRL-----\n!!!invalid!!!\n-----END X509 CRL-----";
        let result = checker.parse_crl(bad_pem);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_crl_pem_valid_base64_invalid_der() {
        let checker = local_checker();
        let bad_pem = b"-----BEGIN X509 CRL-----\nYWJj\n-----END X509 CRL-----";
        let result = checker.parse_crl(bad_pem);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_crl_not_utf8_not_der() {
        let checker = local_checker();
        // Start with something that's not valid DER and not valid UTF-8
        let data: Vec<u8> = vec![0xFF, 0xFE, 0xFD, 0xFC, 0xFB];
        let result = checker.parse_crl(&data);
        assert!(result.is_err());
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
        let checker = local_checker();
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
        let checker = local_checker();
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
        let checker = local_checker();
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
    async fn serve(body: Vec<u8>) -> (wiremock::MockServer, Url) {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(body))
            .mount(&server)
            .await;
        let url = Url::parse(&format!("{}/ca.crl", server.uri())).unwrap();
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
                let checker = local_checker();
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
                let checker = local_checker();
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
        let url = &Url::parse("http://crl.example.com/ca.crl").unwrap();
        let ca = path_cert(kind, "ca");
        let cert = path_cert(kind, "leaf-unlisted");
        let checker = local_checker();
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
        let checker = local_checker();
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
        let checker = local_checker();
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
                    let checker = local_checker();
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
        let checker = local_checker();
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

                let checker = local_checker();
                for expected_downloads in [downloads, both] {
                    let result = checker.check_revocation(&cert, &ca).await.unwrap();
                    assert_eq!(result.status, expected, "{kind} {first} {second}");
                    let requests = server.received_requests().await.unwrap().len();
                    assert_eq!(requests, expected_downloads, "{kind} {first} {second}");
                }

                let config = local_config().fail_on_unknown(true).build();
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

                let checker = local_checker();
                let result = checker.check_revocation(&cert, &ca).await.unwrap();
                assert_eq!(result.status, expected);
                let reason = match crl {
                    "crl-good" => None,
                    "crl-expired" => Some("CRL has expired"),
                    _ => Some("partitioned"),
                };
                assert_eq!(result.errors.is_empty(), reason.is_none());
                assert!(result.errors.iter().all(|e| e.contains(reason.unwrap())));

                let config = local_config().fail_on_unknown(true).build();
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
            let response = reqwest::get(url.clone()).await.unwrap();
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
            let response = reqwest::get(url.clone()).await.unwrap();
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
            let url = Url::parse(&url).unwrap();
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

            let checker = local_checker();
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
        let source = CrlSource {
            url: url.clone(),
            all_reasons: true,
        };
        assert_eq!(extract_crl_sources(&cert, &mut Vec::new()), [source]);
        let checker = local_checker();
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
        let checker = local_checker();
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
    // Reasons and scope. The fixtures in tests/fixtures/revocation are made by make.sh
    // beside them.
    // -----------------------------------------------------------------------

    /// Serve the CRLs of tests/fixtures/revocation under these paths, and give the
    /// certificate `leaf` the port of the server. Other paths are not found.
    async fn serve_crls(
        kind: &str,
        leaf: &str,
        crls: &[(&str, &str)],
    ) -> (wiremock::MockServer, Certificate) {
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::path};

        let dir = format!("../revocation/{kind}");
        let server = MockServer::start().await;
        for (url_path, crl) in crls {
            let body = path_fixture(&dir, crl);
            Mock::given(path(*url_path))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
                .mount(&server)
                .await;
        }
        let cert = with_crl_port(&dir, leaf, server.address().port());
        (server, cert)
    }

    /// Check `cert` with the default configuration, and with `fail_on_unknown`, which has to
    /// be an error with the same reasons if the status is unknown.
    async fn check_both_modes(cert: &Certificate, issuer: &Certificate) -> RevocationCheckResult {
        let result = local_checker()
            .check_revocation(cert, issuer)
            .await
            .unwrap();
        let config = local_config().fail_on_unknown(true).build();
        let strict = RevocationChecker::new(config)
            .check_revocation(cert, issuer)
            .await;
        match strict {
            Ok(strict) => assert_eq!(strict.status, result.status),
            Err(e) => {
                assert!(result.status.is_unknown());
                assert!(!result.errors.is_empty());
                for reason in &result.errors {
                    assert!(e.to_string().contains(reason), "{e}: {reason}");
                }
            }
        }
        assert!(!result.ocsp_checked);
        assert_eq!(result.ocsp_status, None);
        result
    }

    #[tokio::test]
    async fn test_reasons_for_each_distribution_point() {
        use RevocationStatus::{Revoked, Unknown, Valid};

        // Status and reasons, for the CRLs behind the two URLs of the certificate
        let cases: [(&[(&str, &str)], RevocationStatus, &[&str]); 5] = [
            (&[("/1.crl", "unlisted")], Valid, &[]),
            (&[("/1.crl", "listed")], Revoked, &[]),
            (&[], Unknown, &["/1.crl: ", "/2.crl: "]),
            (
                &[("/1.crl", "other-name-listed"), ("/2.crl", "unlisted")],
                Valid,
                &["/1.crl: Operation not supported: CRL issuer is not"],
            ),
            (
                &[("/2.crl", "attribute-only-listed")],
                Unknown,
                &[
                    "CRL download failed with status: 404",
                    "attribute certificates only",
                ],
            ),
        ];
        for (crls, status, reasons) in cases {
            for kind in CA_KINDS {
                let (_server, cert) = serve_crls(kind, "leaf", crls).await;
                let issuer = path_cert(&format!("../revocation/{kind}"), "ca");
                let result = check_both_modes(&cert, &issuer).await;
                assert_eq!(result.status, status);
                assert_eq!(result.crl_status, Some(status));
                assert_eq!(result.errors.len(), reasons.len(), "{:?}", result.errors);
                for (error, reason) in result.errors.iter().zip(reasons) {
                    assert!(error.contains(reason), "{error}: {reason}");
                }
            }
        }
    }

    /// RFC 5280 §6.3.3 (d), (l): the CRL of a distribution point with `reasons` says nothing
    /// about the other reasons. The fixtures in tests/fixtures/reasons are made by make.sh
    /// beside them.
    #[tokio::test]
    async fn test_distribution_point_for_some_reasons_cannot_give_valid() {
        use RevocationStatus::{Revoked, Unknown, Valid};
        let ca = path_cert("../reasons", "ca");
        for (leaf, first, second, expected, unanswered) in [
            ("some", "unlisted", "unlisted", Unknown, 1),
            ("some", "listed", "unlisted", Revoked, 0),
            ("some-some", "unlisted", "unlisted", Unknown, 2),
            ("some-some", "unlisted", "listed", Revoked, 1),
            ("some-all", "unlisted", "unlisted", Valid, 1),
            ("some-all", "unlisted", "listed", Revoked, 1),
            // The same URL in two points, one of them for all reasons
            ("same-some-all", "unlisted", "unlisted", Valid, 0),
            ("same-all-some", "unlisted", "unlisted", Valid, 0),
        ] {
            let crls = [("/1.crl", first), ("/2.crl", second)];
            let (_server, cert) = serve_crls("../reasons", leaf, &crls).await;
            let result = check_both_modes(&cert, &ca).await;
            assert_eq!(result.status, expected, "{leaf} {:?}", result.errors);
            assert_eq!(result.errors.len(), unanswered, "{:?}", result.errors);
            let is_reason = |e: &String| e.contains("for some reasons only");
            assert!(result.errors.iter().all(is_reason), "{:?}", result.errors);
        }
    }

    /// Certificates and CRLs of an RSA-3072 CA, made and checked with OpenSSL.
    #[test]
    fn test_crl_rsa_signature_with_every_hash() {
        let checker = local_checker();
        let ca = path_cert("../rsa_hashes", "ca");
        for crl in ["crl-sha256", "crl-sha384", "crl-sha512"] {
            let (_, der) = der::pem::decode_vec(&path_fixture("../rsa_hashes", crl)).unwrap();
            let verify = |der: &[u8]| {
                let crl = CertificateList::from_der(der).unwrap();
                checker.verify_crl_signature(&crl, &ca)
            };
            verify(&der).unwrap();

            // The signature is the last field.
            let mut bad_signature = der.clone();
            *bad_signature.last_mut().unwrap() ^= 0x01;
            // Revoke serial number 0x1001 instead of 0x1000.
            let mut bad_serial = der.clone();
            let serial = [0x02, 0x02, 0x10, 0x00];
            let at = der.windows(4).position(|w| w == serial).unwrap();
            bad_serial[at + 3] = 0x01;
            for der in [bad_signature, bad_serial] {
                let err = verify(&der).unwrap_err().to_string();
                assert!(err.contains("verification failed"), "{crl}: {err}");
            }
        }
    }

    /// The key bytes of the CA stay the same and would verify the signature.
    #[test]
    fn test_crl_key_type_has_to_fit_the_signature_algorithm() {
        use der::Encode;
        let checker = local_checker();
        // The last byte of the key type: rsaEncryption becomes id-RSASSA-PSS, and
        // id-ecPublicKey a type that does not exist.
        for (kind, oid, other, other_oid) in [
            (
                "rsa",
                &[6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1][..],
                0x0a,
                "1.2.840.113549.1.1.10",
            ),
            (
                "p256",
                &[6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1],
                0x02,
                "1.2.840.10045.2.2",
            ),
        ] {
            let ca = path_cert(kind, "ca");
            let crl = checker.parse_crl(&path_fixture(kind, "crl-good")).unwrap();
            checker.verify_crl_signature(&crl, &ca).unwrap();

            let mut der = ca.to_der().unwrap();
            let at = der.windows(oid.len()).position(|w| w == oid).unwrap();
            der[at + oid.len() - 1] = other;
            let ca = Certificate::from_der(&der).unwrap();
            let err = checker.verify_crl_signature(&crl, &ca).unwrap_err();
            let expected = format!("the key type is {other_oid}");
            assert!(err.to_string().contains(&expected), "{kind}: {err}");
        }
    }

    #[tokio::test]
    async fn test_reasons_without_a_download() {
        for kind in CA_KINDS {
            let dir = format!("../revocation/{kind}");
            let issuer = path_cert(&dir, "ca");
            for (leaf, reason) in [
                ("leaf-no-points", "names no CRL"),
                ("leaf-bad-points", "Invalid CRL distribution points"),
            ] {
                let result = check_both_modes(&path_cert(&dir, leaf), &issuer).await;
                assert_eq!(result.status, RevocationStatus::Unknown);
                assert_eq!(result.errors.len(), 1);
                assert!(result.errors[0].contains(reason), "{:?}", result.errors);
            }
        }

        let config = local_config().enable_crl(false).build();
        let result = RevocationChecker::new(config)
            .check_revocation(&load_cert(CLIENT_PEM), &load_cert(CA_PEM))
            .await
            .unwrap();
        assert_eq!(result.errors, ["CRL checking is switched off"]);
    }

    /// RFC 5280 §6.3.3 (b)(2): the serial numbers in a CRL for attribute certificates are not
    /// those of public key certificates.
    #[tokio::test]
    async fn test_crl_for_other_kinds_of_certificates() {
        for kind in CA_KINDS {
            let issuer = path_cert(&format!("../revocation/{kind}"), "ca");
            for (crl, status, reason) in [
                ("user-only-listed", RevocationStatus::Revoked, None),
                (
                    "attribute-only-listed",
                    RevocationStatus::Unknown,
                    Some("attribute certificates only"),
                ),
            ] {
                let crls = [("/1.crl", crl), ("/2.crl", crl)];
                let (_server, cert) = serve_crls(kind, "leaf", &crls).await;
                let result = check_both_modes(&cert, &issuer).await;
                assert_eq!(result.status, status, "{kind} {crl}");
                assert!(
                    result
                        .errors
                        .iter()
                        .all(|e| reason.is_some_and(|r| e.contains(r)))
                );
            }
        }
    }

    /// The CRL names its issuer in another string type, case and spacing (RFC 5280 §7.1).
    #[tokio::test]
    async fn test_crl_issuer_name_in_another_encoding() {
        use RevocationStatus::{Revoked, Unknown, Valid};

        for kind in CA_KINDS {
            for (issuer, leaf, crl, status) in [
                ("ca", "leaf", "printable-listed", Revoked),
                ("ca", "leaf", "printable-unlisted", Valid),
                ("ca-printable", "leaf", "listed", Revoked),
                ("ca", "leaf", "other-name-listed", Unknown),
                // Not the issuer of the leaf
                ("ca-other-name", "leaf", "other-name-listed", Unknown),
                ("ca-other-name", "leaf", "listed", Unknown),
                ("ca-accent", "leaf-accent", "accent-listed", Revoked),
                // Not ASCII, in another encoding: OpenSSL compares these, this crate does not.
                ("ca-accent", "leaf-accent", "accent-bmp-listed", Unknown),
            ] {
                let (_server, cert) = serve_crls(kind, leaf, &[("/1.crl", crl)]).await;
                let issuer = path_cert(&format!("../revocation/{kind}"), issuer);
                let result = check_both_modes(&cert, &issuer).await;
                assert_eq!(result.status, status, "{kind} {crl} {:?}", result.errors);
                if status == Unknown {
                    assert!(result.errors[0].contains("CRL issuer is not"));
                }
            }
        }
    }

    /// Both CRLs have a correct SHA-256 signature by the label outside.
    #[test]
    fn test_crl_signature_algorithm_is_the_same_inside_and_outside() {
        let checker = local_checker();
        for (kind, name) in [
            ("rsa", "other-hash"),
            ("p256", "other-hash"),
            ("rsa", "no-null"),
        ] {
            let dir = format!("../revocation/{kind}");
            let ca = path_cert(&dir, "ca");
            let mut crl = checker.parse_crl(&path_fixture(&dir, name)).unwrap();
            let err = checker.verify_crl_signature(&crl, &ca).unwrap_err();
            assert!(err.to_string().contains("differs from the signed one"));

            // The other way round, and with both fields changed
            std::mem::swap(
                &mut crl.signature_algorithm,
                &mut crl.tbs_cert_list.signature,
            );
            assert!(checker.verify_crl_signature(&crl, &ca).is_err());
            crl.signature_algorithm = crl.tbs_cert_list.signature.clone();
            assert!(checker.verify_crl_signature(&crl, &ca).is_err());
        }
    }

    /// `leaf-ocsp` names an OCSP responder and two CRLs on the same server.
    #[tokio::test]
    async fn test_no_ocsp_request() {
        for kind in CA_KINDS {
            let dir = format!("../partition/{kind}");
            let ca = path_cert(&dir, "ca");
            let (server, _) = serve(path_fixture(&dir, "part-unlisted")).await;
            let cert = with_crl_port(&dir, "leaf-ocsp", server.address().port());

            // The request for a check that is not supported is refused before any request.
            for enable_crl in [true, false] {
                let config = local_config()
                    .enable_ocsp(true)
                    .enable_crl(enable_crl)
                    .build();
                let checker = RevocationChecker::new(config);
                let err = checker.check_revocation(&cert, &ca).await.unwrap_err();
                assert!(err.to_string().contains("OCSP is not supported"), "{err}");
            }
            assert!(server.received_requests().await.unwrap().is_empty());

            let checker = local_checker();
            let result = checker.check_revocation(&cert, &ca).await.unwrap();
            assert_eq!(result.status, RevocationStatus::Unknown);
            assert!(!result.ocsp_checked);
            let requests = server.received_requests().await.unwrap();
            assert!(!requests.is_empty());
            assert!(requests.iter().all(|r| r.method.as_str() == "GET"));
        }
    }
    // -----------------------------------------------------------------------
    // Which servers are asked. The rules themselves are tested in fetch.rs.
    // -----------------------------------------------------------------------

    /// The paths that `server` was asked for
    async fn requested_paths(server: &wiremock::MockServer) -> Vec<String> {
        let requests = server.received_requests().await.unwrap();
        requests.iter().map(|r| r.url.path().to_string()).collect()
    }

    /// The certificate names an `ldap` URL, /1.crl twice, and /2.crl to /10.crl.
    #[tokio::test]
    async fn test_number_of_urls_is_limited() {
        use RevocationStatus::{Revoked, Unknown};

        for kind in CA_KINDS {
            let issuer = path_cert(&format!("../revocation/{kind}"), "ca");
            for (crl_path, status, requests) in [("/8.crl", Revoked, 8), ("/9.crl", Unknown, 8)] {
                let (server, cert) =
                    serve_crls(kind, "leaf-ten-urls", &[(crl_path, "listed")]).await;
                let result = local_checker()
                    .check_revocation(&cert, &issuer)
                    .await
                    .unwrap();
                assert_eq!(result.status, status);
                let expected: Vec<_> = (1..=requests).map(|n| format!("/{n}.crl")).collect();
                assert_eq!(requested_paths(&server).await, expected);
                // One reason for the limit, and one for each URL that failed
                let failed = requests - usize::from(status == Revoked);
                assert_eq!(result.errors.len(), 1 + failed, "{:?}", result.errors);
                assert!(result.errors[0].contains("more than 8 CRL URLs"));
            }
        }
    }

    /// The cache answers for `crl_cache_duration`, and the server is asked again after that.
    #[tokio::test]
    async fn test_cache_duration_is_applied() {
        for (seconds, requests) in [(3600, 1), (0, 2)] {
            let (server, cert) = serve_crls("p256", "leaf", &[("/1.crl", "unlisted")]).await;
            let issuer = path_cert("../revocation/p256", "ca");
            let config = local_config().crl_cache_duration(Duration::from_secs(seconds));
            let checker = RevocationChecker::new(config.build());
            for _ in 0..2 {
                let result = checker.check_revocation(&cert, &issuer).await.unwrap();
                assert_eq!(result.status, RevocationStatus::Valid);
            }
            assert_eq!(requested_paths(&server).await.len(), requests);
        }
    }

    /// A URL that cannot be parsed is reported, and the others are still tried.
    #[tokio::test]
    async fn test_malformed_url_is_reported() {
        use der::Encode;

        let (_server, cert) = serve_crls("p256", "leaf", &[("/2.crl", "listed")]).await;
        let issuer = path_cert("../revocation/p256", "ca");
        let mut der = cert.to_der().unwrap();
        let host = b"//127.0.0.1";
        let at = der.windows(host.len()).position(|w| w == host).unwrap();
        der[at + 2] = b'[';
        let cert = Certificate::from_der(&der).unwrap();
        let result = check_both_modes(&cert, &issuer).await;
        assert_eq!(result.status, RevocationStatus::Revoked);
        assert_eq!(result.errors, ["Certificate has a malformed CRL URL"]);
    }

    /// The certificate names a server on this machine in six spellings.
    #[tokio::test]
    async fn test_servers_on_this_machine_need_the_list() {
        for kind in CA_KINDS {
            let issuer = path_cert(&format!("../revocation/{kind}"), "ca");
            let paths: Vec<_> = (1..=6).map(|n| format!("/{n}.crl")).collect();
            let crls: Vec<_> = paths.iter().map(|p| (p.as_str(), "listed")).collect();
            let (server, cert) = serve_crls(kind, "leaf-local-urls", &crls).await;

            let result = RevocationChecker::new(RevocationConfig::default())
                .check_revocation(&cert, &issuer)
                .await
                .unwrap();
            assert_eq!(result.status, RevocationStatus::Unknown);
            assert_eq!(result.errors.len(), 6);
            let refused = |e: &String| e.contains("is not allowed");
            assert!(result.errors.iter().all(refused), "{:?}", result.errors);
            assert!(requested_paths(&server).await.is_empty());

            let status = async |hosts: &[&str]| {
                let config = RevocationConfig::builder()
                    .allowed_hosts(hosts.iter().copied())
                    .build();
                let checker = RevocationChecker::new(config);
                let result = checker.check_revocation(&cert, &issuer).await.unwrap();
                result.status
            };
            assert_eq!(status(&[]).await, RevocationStatus::Unknown);
            let others = ["crl.example.com", "127.0.0.2", "::1"];
            assert_eq!(status(&others).await, RevocationStatus::Unknown);
            assert!(requested_paths(&server).await.is_empty());
            assert_eq!(status(&["127.0.0.1"]).await, RevocationStatus::Revoked);
            assert_eq!(requested_paths(&server).await, ["/1.crl"]);
            assert_eq!(status(&["LocalHost"]).await, RevocationStatus::Revoked);
            assert_eq!(requested_paths(&server).await, ["/1.crl", "/6.crl"]);
        }
    }

    #[tokio::test]
    async fn test_url_with_a_password_is_refused_and_not_shown() {
        for kind in CA_KINDS {
            let issuer = path_cert(&format!("../revocation/{kind}"), "ca");
            let crls = [("/1.crl", "listed")];
            let (server, cert) = serve_crls(kind, "leaf-user-url", &crls).await;
            let result = check_both_modes(&cert, &issuer).await;
            assert_eq!(result.status, RevocationStatus::Unknown);
            assert!(result.errors[0].contains("URL has a user name or password"));
            let shown = result.errors.concat();
            assert!(
                !shown.contains("secret") && !shown.contains("someone"),
                "{shown}"
            );
            assert!(requested_paths(&server).await.is_empty());
        }
    }

    /// The server of an `https` URL sees an offer of TLS 1.3 only.
    #[tokio::test]
    async fn test_https_crl_server_needs_tls13() {
        use crate::tls::test_server::{ONLY_TLS13, client_hello};

        let issuer = path_cert("../revocation/p256", "ca");
        let hello = client_hello(async |port| {
            let cert = with_crl_port("../revocation/p256", "leaf-https-url", port);
            let result = local_checker()
                .check_revocation(&cert, &issuer)
                .await
                .unwrap();
            assert_eq!(result.status, RevocationStatus::Unknown);
        });
        let hello = hello.await;
        assert!(hello.windows(ONLY_TLS13.len()).any(|w| w == ONLY_TLS13));
    }

    /// An entry that is no host is an error of every check, and never ignored.
    #[tokio::test]
    async fn test_invalid_allowed_host_is_an_error() {
        let cert = path_cert("../revocation/p256", "leaf-no-points");
        let issuer = path_cert("../revocation/p256", "ca");
        for host in ["", "http://crl.example.com", "crl.example.com:80", "a b"] {
            let config = RevocationConfig::builder()
                .allowed_hosts(["crl.example.com", host])
                .build();
            let checker = RevocationChecker::new(config);
            let err = checker.check_revocation(&cert, &issuer).await.unwrap_err();
            assert!(err.to_string().contains("allowed_hosts"), "{err}");
        }
    }
}
