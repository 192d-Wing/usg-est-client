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

//! Certificate chain validation and path building.
//!
//! # Security Controls
//!
//! **NIST SP 800-53 Rev 5:**
//! - IA-2: Identification and Authentication (certificate-based authentication)
//! - SC-23: Session Authenticity (certificate validation ensures session binding)
//! - SI-10: Information Input Validation (certificate data validation)
//!
//! **Application Development STIG V5R3:**
//! - APSC-DV-003235 (CAT I): Certificate Validation - RFC 5280 compliant path validation
//! - APSC-DV-000500 (CAT I): Input Validation - certificate structure and data validation
//!
//! # Overview
//!
//! This module validates certification paths (RFC 5280 Section 6). It finds the paths itself:
//! the caller passes the end entity, any number of intermediate CAs in any order, and the
//! trust anchors. The first path that passes every check is the result.
//!
//! ## Validation Steps
//!
//! 1. **Path Search**: Follow the issuers whose key verifies the signature below, up to a
//!    configured trust anchor. Several CAs of one name are all tried
//! 2. **Validity Period**: Check notBefore and notAfter, of the anchor too
//! 3. **Extensions**: Refuse critical extensions that are not processed, and duplicates
//! 4. **Basic Constraints and Key Usage**: Check CA flag, path length and keyCertSign
//! 5. **Name Constraints**: Compare DNS names, email addresses, URIs, directory names and IP
//!    addresses with the permitted and excluded subtrees of every CA
//! 6. **Policy Constraints**: If an explicit policy is required, the certificates below the
//!    anchor must have a valid certificate policy in common
//!
//! ## Not Checked
//!
//! - **Revocation**: see the `revocation` module, and validate the path first
//! - **Name and purpose of the end entity**: whether its subject alternative name is the
//!   expected one, and whether its key usage and extended key usage fit
//! - **Policies**: which policies the path is valid for is not returned, and policy
//!   qualifiers are not shown
//!
//! ## Supported Algorithms
//!
//! - **RSA**: PKCS#1 v1.5 with SHA-256/384/512. The key must have at least 1024 bits,
//!   or 2048 bits with the `fips` feature. RSA-PSS is not supported
//! - **ECDSA**: P-256 and P-384 with SHA-256/384/512. With the `fips` feature only
//!   P-256 with SHA-256 and P-384 with SHA-384
//!
//! With the `fips` feature the AWS-LC FIPS module verifies the signatures, otherwise the
//! RustCrypto crates do.
//!
//! # Example
//!
//! ```no_run
//! use usg_est_client::validation::{CertificateValidator, ValidationConfig};
//! use usg_est_client::Certificate;
//!
//! # fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Load certificates
//! let end_entity_cert = todo!(); // Your end-entity certificate
//! let intermediates = vec![]; // Intermediate CA certificates
//! let trust_anchors = vec![]; // Trusted root CA certificates
//!
//! // Create validator
//! let validator = CertificateValidator::new(trust_anchors);
//!
//! // Validate certificate chain
//! let result = validator.validate(&end_entity_cert, &intermediates)?;
//!
//! if result.is_valid {
//!     println!("Certificate chain is valid!");
//! }
//! # Ok(())
//! # }
//! ```

use crate::error::{EstError, Result};
use crate::name_match::{NameMatch, compare_names};
use const_oid::{AssociatedOid, ObjectIdentifier};
use der::Decode;
use std::fmt::Display;
use std::time::SystemTime;
use tracing::{debug, warn};
use x509_cert::Certificate;
use x509_cert::ext::pkix::KeyUsage;

mod critical;
mod names;
mod path;
mod policy;
mod work;

use names::NameState;
use path::PathSearch;
use policy::PolicyState;
use work::Work;

/// What the certificates of a path demand of those below them (RFC 5280 §6.1.2).
struct PathState<'a> {
    /// CA certificates that may follow, self-issued ones not counted (§6.1.2 (k)).
    max_path_length: usize,
    /// `None` if the caller switched off `enforce_policy_constraints`.
    policy: Option<PolicyState>,
    /// `None` if the caller switched off `enforce_name_constraints`.
    names: Option<NameState<'a>>,
}

impl<'a> PathState<'a> {
    /// Start a path of `chain_len` certificates, the anchor included.
    fn new(config: &ValidationConfig, chain_len: usize, work: &'a mut Work) -> Self {
        Self {
            // Above the number of CAs, so that only a pathLenConstraint can use it up
            max_path_length: chain_len,
            policy: config
                .enforce_policy_constraints
                .then(|| PolicyState::new(chain_len)),
            names: config
                .enforce_name_constraints
                .then(|| NameState::new(work)),
        }
    }

    /// Check certificate `i` against the certificates above it. Certificate 0 is the end
    /// entity.
    fn check(&mut self, i: usize, cert: &Certificate, errors: &mut Vec<String>) {
        if let Some(policy) = &mut self.policy
            && let Err(e) = policy.check(cert, i == 0)
        {
            errors.push(format!("Certificate {} policy constraints: {}", i, e));
        }
        if let Some(names) = &mut self.names
            && let Err(e) = names.check(cert, i == 0)
        {
            errors.push(format!("Certificate {} name constraints: {}", i, e));
        }
    }

    /// Take over what CA certificate `i` demands of the certificates below it, with the
    /// pathLenConstraint `path_len`.
    fn descend(
        &mut self,
        i: usize,
        ca: &Certificate,
        path_len: Option<u8>,
        errors: &mut Vec<String>,
    ) {
        // RFC 5280 §6.1.4 (l): `ca` itself uses up one place, unless it is self-issued.
        if !is_self_issued(ca) {
            match self.max_path_length.checked_sub(1) {
                Some(rest) => self.max_path_length = rest,
                None => errors.push(format!(
                    "Certificate {} exceeds the path length constraint of a CA above it",
                    i
                )),
            }
        }
        // §6.1.4 (m): a constraint lowers the limit, never raises it.
        if let Some(path_len) = path_len {
            self.max_path_length = self.max_path_length.min(usize::from(path_len));
        }

        if let Some(policy) = &mut self.policy
            && let Err(e) = policy.descend(ca)
        {
            errors.push(format!("Certificate {} policy constraints: {}", i, e));
        }
        if let Some(names) = &mut self.names
            && let Err(e) = names.descend(ca)
        {
            errors.push(format!("Certificate {} name constraints: {}", i, e));
        }
    }
}

/// Whether subject and issuer have the same name (RFC 5280 §6.1).
fn is_self_issued(cert: &Certificate) -> bool {
    let tbs = cert.tbs_certificate();
    compare_names(tbs.subject(), tbs.issuer()) == NameMatch::Equal
}

/// Decode an extension. A malformed one is an error, and so is a second one (RFC 5280 §4.2).
fn extension<'a, T>(cert: &'a Certificate, name: &str) -> Result<Option<T>>
where
    T: Decode<'a, Error: Display> + AssociatedOid,
{
    cert.tbs_certificate()
        .get_extension::<T>()
        .map(|found| found.map(|(_, value)| value))
        .map_err(|e| EstError::operational(format!("Failed to parse {}: {}", name, e)))
}

/// Configuration for certificate validation.
///
/// # Security Controls
///
/// **NIST SP 800-53 Rev 5:**
/// - SC-23 (Session Authenticity) - Name constraint enforcement
/// - IA-5 (Authenticator Management) - Validity period checks
///
/// # Security Implementation
///
/// This configuration controls security-critical validation behaviors:
///
/// - **max_chain_length**: Prevents denial-of-service from deeply nested chains.
///   Counts every certificate, the end entity and the anchor included.
///
/// - **check_revocation**: Not yet implemented. When true, the result has a warning that
///   revocation was not checked. Use the `revocation` module for the check.
///
/// - **enforce_name_constraints**: When true, validates that CA certificates
///   only issue for permitted domains/names per RFC 5280 Section 4.2.1.10.
///   Prevents CAs from issuing for unauthorized namespaces. When false, a critical name
///   constraints extension below the anchor gives a warning.
///
/// - **enforce_policy_constraints**: When true, requires a certificate policy that is
///   valid for the whole chain where a CA demands it per RFC 5280 Section 4.2.1.11
///   (requireExplicitPolicy). When false, critical policy extensions below the anchor give
///   a warning.
///
/// - **allow_expired**: **TESTING ONLY**. When true, skips validity period checks.
///   **WARNING**: Never enable in production - allows use of expired certificates.
#[derive(Debug, Clone)]
pub struct ValidationConfig {
    /// Maximum chain length (default: 10).
    pub max_chain_length: usize,

    /// Whether to check certificate revocation (CRL/OCSP).
    pub check_revocation: bool,

    /// Whether to enforce name constraints.
    pub enforce_name_constraints: bool,

    /// Whether to enforce policy constraints.
    pub enforce_policy_constraints: bool,

    /// Allow expired certificates (for testing only).
    pub allow_expired: bool,
}

impl Default for ValidationConfig {
    fn default() -> Self {
        Self {
            max_chain_length: 10,
            check_revocation: false,
            enforce_name_constraints: true,
            enforce_policy_constraints: true,
            allow_expired: false,
        }
    }
}

/// Result of certificate validation.
///
/// # Security Controls
///
/// **NIST SP 800-53 Rev 5:**
/// - IA-2 (Identification and Authentication) - Validation result for authentication
/// - AU-3 (Content of Audit Records) - Errors and warnings for audit logging
///
/// # Security Implementation
///
/// This structure contains the complete validation result including:
///
/// - **is_valid**: Boolean indicating if all validation checks passed. Only true
///   if errors list is empty.
///
/// - **chain**: The certificates from the end entity to the trust anchor. If `is_valid` is
///   false, this is the first chain that reached an anchor, or empty if none did. A
///   self-issued CA in it need not be the anchor: it can be a CA with a new key.
///
/// - **errors**: Why the certificate is refused: the errors of `chain`, or the reason why
///   no chain reaches an anchor. Other chains can have failed for other reasons.
///   Certificate 0 is the end entity. If any errors exist, is_valid will be false.
///
/// - **warnings**: What the validator did not check in `chain`, such as the purpose in a
///   critical extended key usage. Warnings do not affect is_valid but should be logged for
///   security monitoring.
///
/// # Security Usage
///
/// Applications MUST check `is_valid` before accepting a certificate:
///
/// ```no_run
/// # use usg_est_client::validation::ValidationResult;
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// # let result = ValidationResult {
/// #     is_valid: false,
/// #     chain: vec![],
/// #     errors: vec![],
/// #     warnings: vec![],
/// # };
/// if !result.is_valid {
///     // Log errors for security audit
///     for error in &result.errors {
///         eprintln!("Certificate validation failed: {}", error);
///     }
///     return Err("Certificate validation failed".into());
/// }
/// // Proceed with validated certificate chain
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct ValidationResult {
    /// Whether the certificate is valid.
    pub is_valid: bool,

    /// The certificate chain (from end entity to trust anchor), validated if `is_valid`.
    pub chain: Vec<Certificate>,

    /// Validation errors encountered.
    pub errors: Vec<String>,

    /// Validation warnings (non-fatal issues).
    pub warnings: Vec<String>,
}

/// Certificate path validator.
///
/// Implements certification path validation of RFC 5280 Section 6. The
/// [module documentation](self) lists the steps and what is not checked.
///
/// # Security Controls
///
/// **NIST SP 800-53 Rev 5:**
/// - IA-2 (Identification and Authentication) - Certificate-based authentication
/// - IA-5 (Authenticator Management) - Certificate lifecycle validation
/// - SC-23 (Session Authenticity) - Binding certificates to sessions
/// - SI-10 (Information Input Validation) - Certificate data validation
///
/// **Application Development STIG V5R3:**
/// - APSC-DV-003235 (CAT I) - RFC 5280 compliant path validation
/// - APSC-DV-000170 (CAT I) - FIPS-approved signature algorithms
/// - APSC-DV-000500 (CAT I) - Input validation of certificate structures
///
/// # Security Implementation
///
/// ## Trust Anchor Management (IA-2, IA-5)
///
/// - Trust anchors are the foundation of certificate validation
/// - Only certificates that chain to a trust anchor are accepted. The chain ends at
///   a certificate that is identical to a configured anchor, not merely at one with
///   the same name or key
/// - An anchor need not be self-signed: a configured intermediate CA ends the chain
/// - A certificate that is itself a configured anchor is valid as a chain of one: the
///   configuration vouches for it, so its signature is not checked
/// - The validity period, CA flag and key usage of the anchor are checked like those of
///   the other CAs in the chain
/// - The path length, name and policy constraints of the anchor bind the certificates
///   below it, which is stricter than RFC 5280 asks for. The anchor itself needs no
///   certificate policies, and its other extensions are not looked at
/// - Applications must protect trust anchor store from unauthorized modification
///
/// ## Chain Building (IA-2)
///
/// - Builds certification paths from end-entity to trust anchor
/// - Compares issuer and subject names without case and spaces for ASCII strings (RFC 5280
///   Section 7.1). Names with other characters must have the same encoding
/// - Tries every CA certificate with the issuer's name whose key verifies the signature,
///   the anchors before the intermediates that the caller passes. So a CA with a new key
///   (RFC 7030 Section 4.1.3) and cross-certificates are found
/// - Returns the first path that passes every check. A path that fails does not hide it
/// - Refuses a self-signed certificate that is not an anchor
/// - Uses a certificate at most once in a path, and stops after 100 signature checks
/// - Enforces maximum chain length to prevent DoS
///
/// ## Signature Verification (SC-13, APSC-DV-000170)
///
/// - Verifies the signature of every certificate below the anchor:
///   * RSA-PKCS#1 v1.5 with SHA-256/384/512 (keys of 1024 bits or more, with `fips`
///     2048 bits or more)
///   * ECDSA on P-256 or P-384 with SHA-256/384/512 (with `fips` only SHA-256 on
///     P-256 and SHA-384 on P-384)
/// - Rejects MD5 and SHA-1 signatures and RSA keys below the minimum above
/// - Validates signature algorithm matches key type
/// - Refuses a certificate whose outer signature algorithm differs from the signed one
///
/// ## Validity Period Checks (IA-5)
///
/// - Validates notBefore and notAfter times
/// - Uses system clock for current time reference
/// - Prevents use of expired or not-yet-valid certificates
/// - Can be disabled for testing (allow_expired config flag)
///
/// ## Name Constraints (SC-23, APSC-DV-003235)
///
/// - Checks every certificate below the CA that has them, except self-issued CAs, against
///   the constraints of each CA
/// - Compares DNS names, email addresses (also in the subject), URIs, directory names (also
///   the subject) and IP addresses
/// - Refuses a certificate with a name of another form, such as a UPN, only if a CA
///   constrains that form
/// - Refuses what it cannot decide: URIs without a host name, malformed names, and
///   wildcards that cover an excluded host
/// - Does not take the common name as a DNS name
///
/// ## Critical Extensions
///
/// - Refuses a certificate below the anchor with a critical extension other than
///   basicConstraints, keyUsage, subjectAltName, nameConstraints, certificatePolicies,
///   policyConstraints, policyMappings, inhibitAnyPolicy and extendedKeyUsage
/// - Warns about a critical extendedKeyUsage: the caller has to check the purpose
/// - Refuses a certificate with two extensions of one type
///
/// ## Policy Constraints (APSC-DV-003235)
///
/// - Processes the chain from the anchor to the end entity (RFC 5280 Section 6.1)
/// - Enforces requireExplicitPolicy: once it applies, the certificates below the anchor
///   must have a valid certificate policy in common
/// - Processes policyMappings, inhibitPolicyMapping and inhibitAnyPolicy
/// - Without requireExplicitPolicy in the chain, any policies or none are accepted. The
///   validator does not return the policies; a caller that needs a certain one checks the
///   end entity itself
/// - The policies that the anchor lists are no limit for the certificates below it
/// - Refuses malformed policy extensions
///
/// # Example
///
/// ```no_run
/// use usg_est_client::validation::{CertificateValidator, ValidationConfig};
/// # use usg_est_client::Certificate;
///
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// # let end_entity: Certificate = todo!();
/// # let intermediates: Vec<Certificate> = vec![];
/// # let trust_anchors: Vec<Certificate> = vec![];
/// // Create validator with trust anchors
/// let mut config = ValidationConfig::default();
/// config.enforce_name_constraints = true;
/// config.enforce_policy_constraints = true;
///
/// let validator = CertificateValidator::with_config(trust_anchors, config);
///
/// // Validate certificate chain
/// let result = validator.validate(&end_entity, &intermediates)?;
///
/// if !result.is_valid {
///     for error in &result.errors {
///         eprintln!("Validation error: {}", error);
///     }
///     return Err("Certificate validation failed".into());
/// }
///
/// println!("Certificate chain validated successfully");
/// # Ok(())
/// # }
/// ```
pub struct CertificateValidator {
    /// Trusted root CA certificates.
    trust_anchors: Vec<Certificate>,

    /// Validation configuration.
    config: ValidationConfig,
}

impl CertificateValidator {
    /// Create a new certificate validator with trusted root CAs.
    pub fn new(trust_anchors: Vec<Certificate>) -> Self {
        Self {
            trust_anchors,
            config: ValidationConfig::default(),
        }
    }

    /// Create a validator with custom configuration.
    pub fn with_config(trust_anchors: Vec<Certificate>, config: ValidationConfig) -> Self {
        Self {
            trust_anchors,
            config,
        }
    }

    /// Validate a certificate chain using RFC 5280 path validation algorithm.
    ///
    /// # Security Controls
    ///
    /// **NIST SP 800-53 Rev 5:**
    /// - IA-2: Identification and Authentication (certificate path validation)
    /// - SC-23: Session Authenticity (certificate binding to session)
    /// - SI-10: Information Input Validation (certificate data validation)
    ///
    /// **Application Development STIG V5R3:**
    /// - APSC-DV-003235 (CAT I): RFC 5280-compliant certification path validation
    /// - APSC-DV-000500 (CAT I): Input validation of certificate structure and fields
    ///
    /// # RFC 5280 Section 6 Implementation
    ///
    /// 1. **Search the Path** (Section 6.1)
    ///    - Start from the end-entity certificate
    ///    - Follow issuers by name and signature to a configured trust anchor, compared as
    ///      a whole certificate
    ///    - RSA-PKCS#1 v1.5 or ECDSA P-256/P-384 signatures, with the same algorithm inside
    ///      and outside of the certificate (Section 4.1.1.2)
    ///
    /// 2. **Check Each Certificate from the Anchor to the End Entity**
    ///    - Validity period (Section 6.1.3 (a))
    ///    - Names within the constraints of the CAs above (Section 6.1.3 (b), (c))
    ///    - Certificate policies (Sections 6.1.3 (d) to (f), 6.1.4 (a), (b), (h) to (j),
    ///      6.1.5 (a), (b), (g))
    ///    - CA flag, path length and keyCertSign (Section 6.1.4 (k) to (n)). A CA with a
    ///      pathLenConstraint over 255 is refused, because the decoder does not read it
    ///    - Critical extensions (Sections 6.1.4 (o), 6.1.5 (f))
    ///
    /// # Arguments
    ///
    /// * `end_entity` - The end-entity certificate to validate (subject of validation)
    /// * `intermediates` - Intermediate CA certificates for chain building
    ///
    /// # Returns
    ///
    /// A `ValidationResult` with:
    /// - `is_valid`: true if chain passes all validation checks
    /// - `chain`: certificate chain (end-entity to trust anchor), empty if there is none
    /// - `errors`: validation failures (empty if valid). Certificate 0 is the end entity
    /// - `warnings`: non-fatal issues
    ///
    /// # Errors
    ///
    /// None at present. A certificate that is refused is an `Ok` result with `is_valid` false
    /// and the reasons in `errors`: check `is_valid`.
    ///
    /// # Security Notes
    ///
    /// - One validation has a fixed amount of work, since the certificates can come from a
    ///   peer, and refuses what needs more. Some hundred intermediates, names and name
    ///   constraints are far below the limit. A path of more than about 1.7 MB is over it,
    ///   and so are more than about 8 MB of anchors and intermediates
    /// - Revocation, purpose and expected name are up to the caller
    pub fn validate(
        &self,
        end_entity: &Certificate,
        intermediates: &[Certificate],
    ) -> Result<ValidationResult> {
        debug!("Starting certificate path validation");
        Ok(PathSearch::new(self).run(end_entity, intermediates))
    }

    /// Check a chain from the end entity to a trust anchor whose signatures were verified.
    ///
    /// `work` is shared by all chains of one validation.
    fn check_chain(&self, chain: Vec<Certificate>, work: &mut Work) -> ValidationResult {
        let mut errors = Vec::new();
        let mut warnings = Vec::new();

        debug!("Checking a chain of {} certificates", chain.len());

        if chain.len() > self.config.max_chain_length {
            errors.push(format!(
                "Certificate chain too long ({} > {})",
                chain.len(),
                self.config.max_chain_length
            ));
        }
        self.check_path(&chain, work, &mut errors, &mut warnings);

        if self.config.check_revocation {
            warnings.push("Revocation checking not yet implemented".to_string());
        }

        ValidationResult {
            is_valid: errors.is_empty(),
            chain,
            errors,
            warnings,
        }
    }

    /// Check the certificates of a chain in one pass from the anchor to the end entity.
    ///
    /// `chain` starts with the end entity and has at most `max_chain_length` + 1
    /// certificates. The constraints of the anchor bind the certificates below it, but the
    /// anchor itself is checked against none (RFC 5280 §6.1 leaves both to the caller; for
    /// the constraints see RFC 5937).
    fn check_path(
        &self,
        chain: &[Certificate],
        work: &mut Work,
        errors: &mut Vec<String>,
        warnings: &mut Vec<String>,
    ) {
        let mut state = PathState::new(&self.config, chain.len(), work);

        for (i, cert) in chain.iter().enumerate().rev() {
            debug!("Validating certificate {} of {}", i, chain.len());

            if !self.config.allow_expired
                && let Err(e) = self.check_validity_period(cert)
            {
                errors.push(format!("Certificate {} invalid: {}", i, e));
            }

            // What the certificates above demand of this one
            let is_anchor = chain.len().checked_sub(1) == Some(i);
            if !is_anchor {
                match critical::check(cert, &self.config) {
                    Ok(found) => {
                        warnings.extend(found.iter().map(|w| format!("Certificate {} {}", i, w)));
                    }
                    Err(e) => errors.push(format!("Certificate {} extensions: {}", i, e)),
                }
                state.check(i, cert, errors);
            }

            // What this one, as a CA, demands of those below
            if i > 0 {
                let path_len = self.check_basic_constraints(cert).unwrap_or_else(|e| {
                    errors.push(format!("Certificate {} basic constraints: {}", i, e));
                    None
                });
                if let Err(e) = self.check_key_usage(cert) {
                    errors.push(format!("Certificate {} key usage: {}", i, e));
                }
                state.descend(i, cert, path_len, errors);
            }
        }
    }

    /// Check if a certificate is identical to a configured trust anchor.
    fn is_trusted_root(&self, cert: &Certificate) -> bool {
        self.trust_anchors.iter().any(|anchor| anchor == cert)
    }

    /// Check certificate validity period.
    fn check_validity_period(&self, cert: &Certificate) -> Result<()> {
        let now = SystemTime::now();
        let validity = &cert.tbs_certificate().validity();

        // Parse not_before time
        let not_before = Self::parse_time(&validity.not_before)?;
        if now < not_before {
            return Err(EstError::operational(format!(
                "Certificate not yet valid (not before: {:?})",
                not_before
            )));
        }

        // Parse not_after time
        let not_after = Self::parse_time(&validity.not_after)?;
        if now > not_after {
            return Err(EstError::operational(format!(
                "Certificate has expired (not after: {:?})",
                not_after
            )));
        }

        debug!("Certificate validity period check passed");
        Ok(())
    }

    /// Parse X.509 Time to SystemTime.
    fn parse_time(time: &x509_cert::time::Time) -> Result<SystemTime> {
        use der::DateTime;
        use std::time::Duration;
        use x509_cert::time::Time;

        let datetime: DateTime = match time {
            Time::UtcTime(utc) => (*utc).into(),
            Time::GeneralTime(general) => (*general).into(),
        };

        // Convert to SystemTime
        // DateTime is in format: YYYYMMDDhhmmssZ
        let year = datetime.year() as i64;
        let month = datetime.month() as u64;
        let day = datetime.day() as u64;
        let hour = datetime.hour() as u64;
        let minute = datetime.minutes() as u64;
        let second = datetime.seconds() as u64;

        // Calculate seconds since UNIX_EPOCH (1970-01-01)
        // This is a simplified calculation that doesn't account for leap years/seconds
        let mut days_since_epoch: i64 = 0;

        // Count years (accounting for leap years)
        for y in 1970..year {
            days_since_epoch += if Self::is_leap_year(y) { 366 } else { 365 };
        }

        // Count months in current year
        const DAYS_IN_MONTH: [u64; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
        for m in 1..month {
            days_since_epoch += DAYS_IN_MONTH[(m - 1) as usize] as i64;
            // Add leap day if February and leap year
            if m == 2 && Self::is_leap_year(year) {
                days_since_epoch += 1;
            }
        }

        // Add remaining days
        days_since_epoch += (day - 1) as i64;

        // Convert to seconds
        let seconds_since_epoch =
            days_since_epoch * 86400 + (hour * 3600 + minute * 60 + second) as i64;

        if seconds_since_epoch < 0 {
            return Err(EstError::operational(format!(
                "Invalid certificate time (before UNIX epoch): {}",
                seconds_since_epoch
            )));
        }

        Ok(SystemTime::UNIX_EPOCH + Duration::from_secs(seconds_since_epoch as u64))
    }

    /// Check if a year is a leap year.
    fn is_leap_year(year: i64) -> bool {
        (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
    }

    /// Check that a CA may sign certificates (RFC 5280 §4.2.1.3, §6.1.4 (n)).
    ///
    /// A CA without keyUsage is accepted: §6.1.4 (n) checks the extension only if it is
    /// present.
    fn check_key_usage(&self, cert: &Certificate) -> Result<()> {
        let usage = cert
            .tbs_certificate()
            .get_extension::<KeyUsage>()
            .map_err(|e| EstError::operational(format!("Failed to parse key usage: {}", e)))?;
        match usage {
            Some((_, usage)) if !usage.key_cert_sign() => Err(EstError::operational(
                "CA certificate has a key usage without keyCertSign",
            )),
            _ => Ok(()),
        }
    }

    /// Check basic constraints extension and return its pathLenConstraint.
    fn check_basic_constraints(&self, cert: &Certificate) -> Result<Option<u8>> {
        use der::Decode;
        use x509_cert::ext::pkix::BasicConstraints;

        // Look for basic constraints extension
        if let Some(extensions) = &cert.tbs_certificate().extensions() {
            for ext in extensions.iter() {
                // Basic Constraints OID: 2.5.29.19
                let basic_constraints_oid = const_oid::db::rfc5280::ID_CE_BASIC_CONSTRAINTS;

                if ext.extn_id == basic_constraints_oid {
                    // Parse the Basic Constraints extension
                    match BasicConstraints::from_der(ext.extn_value.as_bytes()) {
                        Ok(bc) => {
                            // Verify cA flag is true for CA certificates
                            if !bc.ca {
                                return Err(EstError::operational(
                                    "CA certificate has cA flag set to FALSE in Basic Constraints",
                                ));
                            }

                            debug!("CA certificate has valid Basic Constraints (cA=TRUE)");
                            return Ok(bc.path_len_constraint);
                        }
                        Err(e) => {
                            return Err(EstError::operational(format!(
                                "Failed to parse Basic Constraints extension: {}",
                                e
                            )));
                        }
                    }
                }
            }
        }

        // RFC 5280 Section 4.2.1.9: Basic Constraints extension MUST appear
        // in all CA certificates
        warn!("CA certificate missing Basic Constraints extension");
        Err(EstError::operational(
            "CA certificate missing required Basic Constraints extension",
        ))
    }

    /// Verify certificate digital signature.
    ///
    /// # Security Controls
    ///
    /// **NIST SP 800-53 Rev 5:**
    /// - SC-13: Cryptographic Protection (signature verification)
    /// - IA-2: Identification and Authentication (certificate authentication)
    ///
    /// **Application Development STIG V5R3:**
    /// - APSC-DV-000170 (CAT I): FIPS-approved signature algorithms
    /// - APSC-DV-003235 (CAT I): Certificate signature validation
    ///
    /// # Implementation
    ///
    /// Verifies the digital signature on a certificate using the issuer's public key.
    /// These algorithms are supported:
    ///
    /// **RSA Signatures** (FIPS 186-4):
    /// - RSA-PKCS#1 v1.5 with SHA-256/384/512
    /// - Keys of at least 1024 bits, or 2048 bits with `fips`
    ///
    /// **ECDSA Signatures** (FIPS 186-4):
    /// - P-256 and P-384 curves with the hash that the signature algorithm names:
    ///   SHA-256, SHA-384 or SHA-512
    /// - With `fips`: only P-256 with SHA-256 and P-384 with SHA-384
    /// - P-521 is not supported and returns an error
    ///
    /// # Algorithm Security
    ///
    /// - SHA-256/384/512 prevent collision attacks (FIPS 180-4)
    /// - RSA keys below 2048 bits are accepted without `fips` for old CAs only; they do
    ///   not meet NIST SP 800-131A
    /// - ECDSA ≥256 bits provide equivalent 128-bit security
    /// - The AWS-LC FIPS module does the check only with `fips`
    fn verify_signature(&self, cert: &Certificate, issuer: &Certificate) -> Result<()> {
        use der::Encode;

        // Get the signature algorithm from the certificate
        let sig_alg = cert.signature_algorithm();
        let sig_alg_oid = &sig_alg.oid;

        // RFC 5280 §4.1.1.2: the field outside the signature MUST equal the signed one,
        // parameters included.
        if sig_alg != cert.tbs_certificate().signature() {
            return Err(EstError::operational(
                "Signature algorithm of the certificate differs from the signed one",
            ));
        }

        // Get the issuer's public key
        let issuer_spki = &issuer.tbs_certificate().subject_public_key_info();
        let pub_key_alg = &issuer_spki.algorithm.oid;

        debug!(
            "Verifying signature with algorithm {:?} using key algorithm {:?}",
            sig_alg_oid, pub_key_alg
        );

        // Encode the TBSCertificate to get the data that was signed. This equals the
        // received bytes only if they were strict DER; otherwise the check fails.
        let tbs_bytes = cert.tbs_certificate().to_der().map_err(|e| {
            EstError::operational(format!("Failed to encode TBS certificate: {}", e))
        })?;

        // Get the signature bytes
        let signature = cert.signature().as_bytes().ok_or_else(|| {
            EstError::operational("Certificate signature has unused bits (not byte-aligned)")
        })?;

        // NIST 800-53: SC-13 (Cryptographic Protection)
        // STIG: APSC-DV-000170 (CAT I) - FIPS-approved algorithms only
        // Verify the signature using FIPS 140-2 approved algorithms (FIPS 186-4)
        //
        // Algorithm OIDs (from PKCS#1 and ANSI X9.62):
        // RSA with SHA-256: 1.2.840.113549.1.1.11 (FIPS 186-4)
        // RSA with SHA-384: 1.2.840.113549.1.1.12 (FIPS 186-4)
        // RSA with SHA-512: 1.2.840.113549.1.1.13 (FIPS 186-4)
        // ECDSA with SHA-256: 1.2.840.10045.4.3.2 (FIPS 186-4)
        // ECDSA with SHA-384: 1.2.840.10045.4.3.3 (FIPS 186-4)
        // ECDSA with SHA-512: 1.2.840.10045.4.3.4 (FIPS 186-4)

        const RSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
        const RSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12");
        const RSA_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13");
        const ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
        const ECDSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
        const ECDSA_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.4");

        // Perform cryptographic signature verification using FIPS-approved algorithms.
        // Under `fips`, verification runs inside the aws-lc-rs FIPS module; the
        // RustCrypto path is used otherwise.
        match *sig_alg_oid {
            RSA_SHA256 | RSA_SHA384 | RSA_SHA512 => {
                check_rsa_key(issuer_spki)?;
                #[cfg(feature = "fips")]
                self.verify_signature_fips(*sig_alg_oid, issuer_spki, &tbs_bytes, signature)?;
                #[cfg(not(feature = "fips"))]
                self.verify_rsa_signature(&tbs_bytes, signature, *sig_alg_oid, issuer_spki)?;
                debug!("RSA signature verified successfully");
                Ok(())
            }
            ECDSA_SHA256 | ECDSA_SHA384 | ECDSA_SHA512 => {
                #[cfg(feature = "fips")]
                self.verify_signature_fips(*sig_alg_oid, issuer_spki, &tbs_bytes, signature)?;
                #[cfg(not(feature = "fips"))]
                crate::ecdsa_verify::verify_ecdsa(
                    *sig_alg_oid,
                    issuer_spki,
                    &tbs_bytes,
                    signature,
                )?;
                debug!("ECDSA signature verified successfully");
                Ok(())
            }
            _ => {
                warn!("Unsupported signature algorithm: {:?}", sig_alg_oid);
                Err(EstError::operational(format!(
                    "Unsupported signature algorithm: {}",
                    sig_alg_oid
                )))
            }
        }
    }

    /// Verify a certificate signature inside the aws-lc-rs FIPS module.
    ///
    /// Used in place of the RustCrypto verifiers when built with `fips`, so
    /// the trust-decision path runs on FIPS-validated cryptography. The issuer's
    /// SPKI subjectPublicKey is exactly the key encoding aws-lc-rs expects (the
    /// SEC1 point for ECDSA, the PKCS#1 RSAPublicKey for RSA).
    #[cfg(feature = "fips")]
    fn verify_signature_fips(
        &self,
        alg_oid: ObjectIdentifier,
        issuer_spki: &spki::SubjectPublicKeyInfoOwned,
        tbs_bytes: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        use const_oid::db::rfc5912::{SECP_256_R_1, SECP_384_R_1};

        use aws_lc_rs::signature::{
            self, ECDSA_P256_SHA256_ASN1, ECDSA_P384_SHA384_ASN1, RSA_PKCS1_2048_8192_SHA256,
            RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512, UnparsedPublicKey,
        };

        const RSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
        const RSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12");
        const RSA_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13");
        const ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
        const ECDSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");

        let key_bytes = issuer_spki
            .subject_public_key
            .as_bytes()
            .ok_or_else(|| EstError::operational("Public key has unused bits"))?;

        let alg: &'static dyn signature::VerificationAlgorithm = match alg_oid {
            RSA_SHA256 => &RSA_PKCS1_2048_8192_SHA256,
            RSA_SHA384 => &RSA_PKCS1_2048_8192_SHA384,
            RSA_SHA512 => &RSA_PKCS1_2048_8192_SHA512,
            ECDSA_SHA256 => {
                check_curve(issuer_spki, SECP_256_R_1)?;
                &ECDSA_P256_SHA256_ASN1
            }
            ECDSA_SHA384 => {
                check_curve(issuer_spki, SECP_384_R_1)?;
                &ECDSA_P384_SHA384_ASN1
            }
            other => {
                return Err(EstError::operational(format!(
                    "Unsupported signature algorithm for FIPS verification: {}",
                    other
                )));
            }
        };

        UnparsedPublicKey::new(alg, key_bytes)
            .verify(tbs_bytes, signature)
            .map_err(|_| EstError::operational("FIPS signature verification failed"))
    }

    /// Verify RSA signature.
    #[cfg(not(feature = "fips"))]
    fn verify_rsa_signature(
        &self,
        tbs_bytes: &[u8],
        signature: &[u8],
        alg_oid: ObjectIdentifier,
        issuer_spki: &spki::SubjectPublicKeyInfoOwned,
    ) -> Result<()> {
        use rsa::pkcs1v15::{Signature as RsaSignature, VerifyingKey};
        use rsa::signature::Verifier;
        use sha2::{Sha256, Sha384, Sha512};

        const RSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
        const RSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12");
        const RSA_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13");

        // Parse the RSA public key from SPKI
        // Extract the public key bytes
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
                    "Unexpected RSA algorithm OID: {}",
                    alg_oid
                )));
            }
        }

        Ok(())
    }
}

/// An RSA signature needs a key of the type rsaEncryption. RFC 4055 §1.2: a key of the type
/// id-RSASSA-PSS is for PSS signatures only.
fn check_rsa_key(spki: &spki::SubjectPublicKeyInfoOwned) -> Result<()> {
    if spki.algorithm.oid == const_oid::db::rfc5912::RSA_ENCRYPTION {
        return Ok(());
    }
    Err(EstError::operational(format!(
        "RSA PKCS#1 v1.5 signature, but the key type is {}",
        spki.algorithm.oid
    )))
}

/// The FIPS module takes the curve from the algorithm, so the key has to name the same one.
#[cfg(feature = "fips")]
fn check_curve(spki: &spki::SubjectPublicKeyInfoOwned, expected: ObjectIdentifier) -> Result<()> {
    let curve = crate::ecdsa_verify::named_curve(spki)?;
    if curve == expected {
        return Ok(());
    }
    Err(EstError::operational(format!(
        "Unsupported elliptic curve {} for this ECDSA signature algorithm",
        curve
    )))
}

/// Helper function to extract common name from certificate subject.
///
/// # Security Controls
///
/// **NIST SP 800-53 Rev 5:** IA-2 (Identification and Authentication)
///
/// # Security Implementation
///
/// Extracts the Common Name (CN) attribute from the certificate subject
/// Distinguished Name. The CN is often used for display and logging purposes.
///
/// **Security Note**: For hostname validation, use Subject Alternative Names
/// (SANs) instead of CN. RFC 6125 deprecates use of CN for hostname validation.
/// This function should only be used for logging and display purposes.
///
/// # Returns
///
/// - `Some(String)`: The CN value if present in the subject DN
/// - `None`: If no CN attribute exists or CN value is not valid UTF-8
pub fn get_subject_cn(cert: &Certificate) -> Option<String> {
    use const_oid::db::rfc4519::CN;

    for atv in cert.tbs_certificate().subject().iter() {
        if atv.oid == CN
            && let Ok(s) = std::str::from_utf8(atv.value.value())
        {
            return Some(s.to_string());
        }
    }
    None
}

/// Helper function to check if a certificate is a CA certificate.
///
/// Parses the Basic Constraints extension and checks if the cA flag is TRUE.
///
/// # Security Controls
///
/// **NIST SP 800-53 Rev 5:** IA-2 (Identification and Authentication)
///
/// **Application Development STIG V5R3:** APSC-DV-003235 (CAT I)
///
/// # Security Implementation
///
/// Determines if a certificate is a Certificate Authority (CA) certificate by
/// examining the Basic Constraints extension (RFC 5280 Section 4.2.1.9).
///
/// Per RFC 5280:
/// - The cA boolean indicates whether the certified public key may be used to
///   verify certificate signatures
/// - If cA is FALSE, the certificate cannot be used to verify signatures on
///   other certificates
/// - CA certificates MUST include Basic Constraints extension with cA=TRUE
///
/// This function is used to:
/// - Validate that intermediate certificates in a chain have CA capabilities
/// - Prevent end-entity certificates from being used as CAs
/// - Enforce proper PKI hierarchy
///
/// # Returns
///
/// - `true`: Certificate has Basic Constraints with cA=TRUE
/// - `false`: Certificate lacks Basic Constraints or has cA=FALSE
///
/// # Security Note
///
/// This function returns false if:
/// - Basic Constraints extension is missing (end-entity certificate)
/// - Basic Constraints extension has cA=FALSE (end-entity certificate)
/// - Basic Constraints extension cannot be parsed (assume not a CA)
pub fn is_ca_certificate(cert: &Certificate) -> bool {
    use der::Decode;
    use x509_cert::ext::pkix::BasicConstraints;

    if let Some(extensions) = &cert.tbs_certificate().extensions() {
        for ext in extensions.iter() {
            let basic_constraints_oid = const_oid::db::rfc5280::ID_CE_BASIC_CONSTRAINTS;
            if ext.extn_id == basic_constraints_oid {
                // Parse Basic Constraints and check cA flag
                if let Ok(bc) = BasicConstraints::from_der(ext.extn_value.as_bytes()) {
                    return bc.ca;
                }
                // If parsing fails, assume not a CA
                return false;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use der::Encode;

    // NOTE: Test code uses unwrap() deliberately - test fixtures are known valid
    // and panics in tests provide clear failure messages. See ERROR-HANDLING-PATTERNS.md
    // Pattern 5 for justification.

    #[test]
    fn test_validation_config_default() {
        let config = ValidationConfig::default();
        assert_eq!(config.max_chain_length, 10);
        assert!(!config.check_revocation);
        assert!(config.enforce_name_constraints);
        assert!(config.enforce_policy_constraints);
        assert!(!config.allow_expired);
    }

    #[test]
    fn test_validation_result_structure() {
        let result = ValidationResult {
            is_valid: true,
            chain: vec![],
            errors: vec![],
            warnings: vec![],
        };

        assert!(result.is_valid);
        assert!(result.errors.is_empty());
        assert!(result.warnings.is_empty());
    }

    // NOTE: Test code uses unwrap() deliberately - test fixtures are known valid

    // -----------------------------------------------------------------------
    // Certificate-based tests using fixtures from tests/fixtures/certs/
    // -----------------------------------------------------------------------

    fn load_cert_from_pem(pem_bytes: &[u8]) -> Certificate {
        use der::Decode;
        let pem_str = std::str::from_utf8(pem_bytes).unwrap();
        let pem = pem_str
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect::<String>();
        use base64::Engine;
        let der_bytes = base64::engine::general_purpose::STANDARD
            .decode(&pem)
            .unwrap();
        Certificate::from_der(&der_bytes).unwrap()
    }

    fn ca_cert() -> Certificate {
        load_cert_from_pem(include_bytes!("../tests/fixtures/certs/ca.pem"))
    }

    fn client_cert() -> Certificate {
        load_cert_from_pem(include_bytes!("../tests/fixtures/certs/client.pem"))
    }

    fn server_cert() -> Certificate {
        load_cert_from_pem(include_bytes!("../tests/fixtures/certs/server.pem"))
    }

    fn testrfc7030_ca_cert() -> Certificate {
        load_cert_from_pem(include_bytes!("../tests/fixtures/certs/testrfc7030-ca.pem"))
    }

    // --- RSA key size ---

    /// Both certificates carry a valid self-signature, so only the key size
    /// decides. The FIPS module refuses everything under 2048 bits.
    #[test]
    fn test_verify_signature_refuses_small_rsa_key() {
        let validator = CertificateValidator::new(vec![]);
        let verify = |pem: &[u8]| {
            let cert = load_cert_from_pem(pem);
            validator.verify_signature(&cert, &cert)
        };

        let rsa1016 = verify(include_bytes!("../tests/fixtures/certs/ca-rsa1016.pem"));
        assert!(rsa1016.is_err());

        let rsa1024 = verify(include_bytes!("../tests/fixtures/certs/ca-rsa1024.pem"));
        assert_eq!(rsa1024.is_ok(), cfg!(not(feature = "fips")));
    }

    // --- Hash and key type of signatures ---

    /// All were made and checked with OpenSSL. The CA has an RSA key of 3072 bits.
    #[test]
    fn test_rsa_signature_with_every_hash() {
        let validator = CertificateValidator::new(vec![]);
        let ca = include_bytes!("../tests/fixtures/rsa_hashes/ca.pem");
        let ca = load_cert_from_pem(ca);
        for leaf in [
            &include_bytes!("../tests/fixtures/rsa_hashes/leaf-sha256.pem")[..],
            include_bytes!("../tests/fixtures/rsa_hashes/leaf-sha384.pem"),
            include_bytes!("../tests/fixtures/rsa_hashes/leaf-sha512.pem"),
        ] {
            let der = load_cert_from_pem(leaf).to_der().unwrap();
            let verify = |der: &[u8]| {
                let leaf = Certificate::from_der(der).unwrap();
                validator.verify_signature(&leaf, &ca)
            };
            verify(&der).unwrap();

            // The signature is the last field.
            let mut bad_signature = der.clone();
            *bad_signature.last_mut().unwrap() ^= 0x01;
            let err = verify(&bad_signature).unwrap_err().to_string();
            assert!(err.contains("verification failed"), "{err}");

            let serial = [0x02, 0x02, 0x10, 0x00];
            let at = der.windows(4).position(|w| w == serial).unwrap();
            let mut bad_serial = der.clone();
            bad_serial[at + 3] = 0x01;
            let err = verify(&bad_serial).unwrap_err().to_string();
            assert!(err.contains("verification failed"), "{err}");
        }
    }

    /// The key bytes stay the same and would verify the signature.
    #[test]
    fn test_key_type_has_to_fit_the_signature_algorithm() {
        let validator = CertificateValidator::new(vec![]);
        // The last byte of the key type: rsaEncryption becomes id-RSASSA-PSS, and
        // id-ecPublicKey a type that does not exist.
        for (kind, oid, other, other_oid) in [
            ("rsa", &RSA_KEY[..], 0x0a, "1.2.840.113549.1.1.10"),
            ("p256", &EC_KEY[..], 0x02, "1.2.840.10045.2.2"),
        ] {
            let ca = path_cert(kind, "ca");
            let leaf = path_cert(kind, "leaf-listed");
            validator.verify_signature(&leaf, &ca).unwrap();

            let mut der = ca.to_der().unwrap();
            let at = der.windows(oid.len()).position(|w| w == oid).unwrap();
            der[at + oid.len() - 1] = other;
            let ca = Certificate::from_der(&der).unwrap();
            let err = validator.verify_signature(&leaf, &ca).unwrap_err();
            let expected = format!("the key type is {other_oid}");
            assert!(err.to_string().contains(&expected), "{kind}: {err}");
        }
    }

    /// rsaEncryption and id-ecPublicKey in DER
    const RSA_KEY: [u8; 11] = [6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1];
    const EC_KEY: [u8; 9] = [6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1];

    // --- CertificateValidator construction ---

    #[test]
    fn test_validator_new_with_trust_anchors() {
        let ca = ca_cert();
        let validator = CertificateValidator::new(vec![ca.clone()]);
        assert_eq!(validator.trust_anchors.len(), 1);
        assert_eq!(validator.config.max_chain_length, 10);
    }

    #[test]
    fn test_validator_with_custom_config() {
        let ca = ca_cert();
        let config = ValidationConfig {
            max_chain_length: 5,
            check_revocation: true,
            enforce_name_constraints: false,
            enforce_policy_constraints: false,
            allow_expired: true,
        };
        let validator = CertificateValidator::with_config(vec![ca.clone()], config);
        assert_eq!(validator.config.max_chain_length, 5);
        assert!(validator.config.check_revocation);
        assert!(!validator.config.enforce_name_constraints);
        assert!(!validator.config.enforce_policy_constraints);
        assert!(validator.config.allow_expired);
    }

    // --- is_self_issued ---

    #[test]
    fn test_is_self_issued() {
        assert!(is_self_issued(&ca_cert()));
        assert!(!is_self_issued(&client_cert()));
        assert!(!is_self_issued(&server_cert()));
    }

    // --- is_trusted_root ---

    #[test]
    fn test_ca_is_trusted_root() {
        let ca = ca_cert();
        let validator = CertificateValidator::new(vec![ca.clone()]);
        assert!(validator.is_trusted_root(&ca));
    }

    #[test]
    fn test_untrusted_ca_is_not_trusted_root() {
        let ca = ca_cert();
        let rfc_ca = testrfc7030_ca_cert();
        let validator = CertificateValidator::new(vec![ca]);
        assert!(!validator.is_trusted_root(&rfc_ca));
    }

    #[test]
    fn test_client_cert_is_not_trusted_root() {
        let ca = ca_cert();
        let client = client_cert();
        let validator = CertificateValidator::new(vec![ca]);
        assert!(!validator.is_trusted_root(&client));
    }

    // --- validate (full chain validation) ---

    #[test]
    fn test_validate_client_chain_allow_expired() {
        let ca = ca_cert();
        let client = client_cert();
        let config = ValidationConfig {
            allow_expired: true,
            enforce_name_constraints: false,
            enforce_policy_constraints: false,
            ..ValidationConfig::default()
        };
        let validator = CertificateValidator::with_config(vec![ca.clone()], config);
        let result = validator.validate(&client, &[ca]).unwrap();
        assert!(result.is_valid, "errors: {:?}", result.errors);
        assert_eq!(result.chain.len(), 2);
    }

    #[test]
    fn test_validate_server_chain_allow_expired() {
        let ca = ca_cert();
        let server = server_cert();
        let config = ValidationConfig {
            allow_expired: true,
            enforce_name_constraints: false,
            enforce_policy_constraints: false,
            ..ValidationConfig::default()
        };
        let validator = CertificateValidator::with_config(vec![ca.clone()], config);
        let result = validator.validate(&server, &[ca]).unwrap();
        assert!(result.is_valid, "errors: {:?}", result.errors);
        assert_eq!(result.chain.len(), 2);
    }

    // --- ECDSA signatures ---

    /// CA, another CA with the same name but its own key, and one leaf for each
    /// hash (SHA-256, SHA-384, SHA-512). All were made and checked with OpenSSL.
    type EcdsaFixture = (&'static [u8], &'static [u8], [&'static [u8]; 3]);

    const ECDSA_P256: EcdsaFixture = (
        include_bytes!("../tests/fixtures/ecdsa/ca-p256.pem"),
        include_bytes!("../tests/fixtures/ecdsa/other-ca-p256.pem"),
        [
            include_bytes!("../tests/fixtures/ecdsa/leaf-p256-sha256.pem"),
            include_bytes!("../tests/fixtures/ecdsa/leaf-p256-sha384.pem"),
            include_bytes!("../tests/fixtures/ecdsa/leaf-p256-sha512.pem"),
        ],
    );
    const ECDSA_P384: EcdsaFixture = (
        include_bytes!("../tests/fixtures/ecdsa/ca-p384.pem"),
        include_bytes!("../tests/fixtures/ecdsa/other-ca-p384.pem"),
        [
            include_bytes!("../tests/fixtures/ecdsa/leaf-p384-sha256.pem"),
            include_bytes!("../tests/fixtures/ecdsa/leaf-p384-sha384.pem"),
            include_bytes!("../tests/fixtures/ecdsa/leaf-p384-sha512.pem"),
        ],
    );

    /// Validate `leaf` against one trusted CA, with the default checks.
    fn validate_against(ca: &[u8], leaf: &Certificate) -> ValidationResult {
        CertificateValidator::new(vec![load_cert_from_pem(ca)])
            .validate(leaf, &[])
            .unwrap()
    }

    #[test]
    fn test_validate_ecdsa_every_curve_and_hash() {
        // The position of the one hash that `verify_signature_fips` maps for the curve.
        // The limit is in our mapping: the module itself offers all six pairs.
        for ((ca, _, leaves), fips_hash) in [(ECDSA_P256, 0), (ECDSA_P384, 1)] {
            for (hash, leaf) in leaves.into_iter().enumerate() {
                let result = validate_against(ca, &load_cert_from_pem(leaf));
                let supported = cfg!(not(feature = "fips")) || hash == fips_hash;
                assert_eq!(result.is_valid, supported, "errors: {:?}", result.errors);
                // The pair is refused as such, before the key is used.
                let is_unsupported = result.errors.concat().contains("Unsupported");
                assert_eq!(is_unsupported, !supported, "errors: {:?}", result.errors);
            }
        }
    }

    #[test]
    fn test_validate_ecdsa_refuses_tampering_and_wrong_key() {
        for (ca, other_ca, leaves) in [ECDSA_P256, ECDSA_P384] {
            for leaf in leaves {
                let (_, der) = der::pem::decode_vec(leaf).unwrap();
                let refused = |ca: &[u8], der: &[u8]| {
                    let leaf = <Certificate as der::Decode>::from_der(der).unwrap();
                    let result = validate_against(ca, &leaf);
                    assert!(!result.is_valid);
                    assert_eq!(result.errors.len(), 1, "errors: {:?}", result.errors);
                    assert!(result.errors[0].contains("Signature verification failed"));
                };

                // The signature is the last field of the certificate.
                let mut bad_signature = der.clone();
                *bad_signature.last_mut().unwrap() ^= 0x01;
                refused(ca, &bad_signature);

                let mut bad_subject = der.clone();
                let at = der
                    .windows(16)
                    .position(|w| w == b"leaf.example.com")
                    .unwrap();
                bad_subject[at] = b'L';
                refused(ca, &bad_subject);

                refused(other_ca, &der);
            }
        }
    }

    #[test]
    fn test_validate_ecdsa_refuses_p521() {
        let leaf = load_cert_from_pem(include_bytes!(
            "../tests/fixtures/ecdsa/leaf-p521-sha512.pem"
        ));
        let result = validate_against(include_bytes!("../tests/fixtures/ecdsa/ca-p521.pem"), &leaf);
        assert!(!result.is_valid);
        assert!(
            result.errors[0].contains("Unsupported"),
            "errors: {:?}",
            result.errors
        );
    }

    // --- Trust anchors. See tests/fixtures/path: made with OpenSSL, valid from 2026
    // to 2126, except `ca-expired` (2020). ---

    fn path_cert(kind: &str, name: &str) -> Certificate {
        let root = env!("CARGO_MANIFEST_DIR");
        let path = format!("{root}/tests/fixtures/path/{kind}/{name}.pem");
        load_cert_from_pem(&std::fs::read(path).unwrap())
    }

    /// Validate with the default checks. All arguments are fixture names.
    fn validate_path(
        kind: &str,
        anchor: &str,
        intermediates: &[&str],
        end_entity: &str,
    ) -> ValidationResult {
        let intermediates: Vec<_> = intermediates.iter().map(|n| path_cert(kind, n)).collect();
        CertificateValidator::new(vec![path_cert(kind, anchor)])
            .validate(&path_cert(kind, end_entity), &intermediates)
            .unwrap()
    }

    #[test]
    fn test_validate_genuine_paths() {
        for kind in ["rsa", "p256"] {
            for (anchor, intermediates, end_entity, length) in [
                ("ca", &[][..], "leaf-listed", 2),
                ("ca", &["ca"][..], "leaf-listed", 2),
                ("ca", &["sub-ca"][..], "leaf-below-sub", 3),
                ("ca", &["sub-ca", "ca"][..], "leaf-below-sub", 3),
                // An intermediate CA as anchor ends the chain.
                ("sub-ca", &["ca"][..], "leaf-below-sub", 2),
                // A configured anchor is a chain of one.
                ("ca", &[][..], "ca", 1),
                ("leaf-listed", &[][..], "leaf-listed", 1),
            ] {
                let result = validate_path(kind, anchor, intermediates, end_entity);
                assert!(result.is_valid, "{kind} {end_entity}: {:?}", result.errors);
                assert_eq!(result.chain.len(), length);
                assert_eq!(result.chain.last(), Some(&path_cert(kind, anchor)));
            }
        }
    }

    #[test]
    fn test_validate_self_issued_certificate_must_be_the_anchor() {
        for kind in ["rsa", "p256"] {
            // All three have the key of the anchor, the last two its name as well.
            for end_entity in [
                "self-issued-anchor-key",
                "ca-copy-bad-signature",
                "ca-expired",
            ] {
                let result = validate_path(kind, "ca", &[], end_entity);
                assert!(!result.is_valid);
                assert!(
                    result.errors[0].contains("not a configured trust anchor"),
                    "{kind} {end_entity}: {:?}",
                    result.errors
                );
            }
        }
    }

    #[test]
    fn test_validate_uses_the_anchor_and_not_a_copy() {
        for kind in ["rsa", "p256"] {
            let copy = &["ca-copy-bad-signature"];

            let result = validate_path(kind, "ca", copy, "leaf-listed");
            assert!(result.is_valid, "errors: {:?}", result.errors);
            assert_eq!(result.chain[1], path_cert(kind, "ca"));

            // The validity period of the configured anchor counts.
            let result = validate_path(kind, "ca-expired", copy, "leaf-listed");
            assert!(!result.is_valid);
            assert_eq!(result.chain[1], path_cert(kind, "ca-expired"));

            // An anchor with another name does not make the copy an anchor.
            let result = validate_path(kind, "ca-other-name", copy, "leaf-listed");
            assert!(!result.is_valid);
        }
    }

    #[test]
    fn test_validate_untrusted_root_produces_error() {
        let ca = ca_cert();
        let client = client_cert();
        let rfc_ca = testrfc7030_ca_cert();
        // Trust only the RFC CA, but the client chains to the other CA
        let config = ValidationConfig {
            allow_expired: true,
            enforce_name_constraints: false,
            enforce_policy_constraints: false,
            ..ValidationConfig::default()
        };
        let validator = CertificateValidator::with_config(vec![rfc_ca], config);
        let result = validator.validate(&client, &[ca]);
        // Fails to build a chain, because the self-issued CA is not an anchor
        match result {
            Ok(vr) => {
                assert!(
                    !vr.is_valid || vr.errors.iter().any(|e| e.contains("not in trust store")),
                    "Expected validation failure for untrusted root"
                );
            }
            Err(_) => {
                // Chain build failure is also acceptable
            }
        }
    }

    #[test]
    fn test_validate_chain_too_long() {
        let ca = ca_cert();
        let client = client_cert();
        let config = ValidationConfig {
            max_chain_length: 1,
            allow_expired: true,
            enforce_name_constraints: false,
            enforce_policy_constraints: false,
            ..ValidationConfig::default()
        };
        let validator = CertificateValidator::with_config(vec![ca.clone()], config);
        let result = validator.validate(&client, &[ca]).unwrap();
        // Chain has 2 certs but max is 1, so should report error
        let has_chain_length_error = result
            .errors
            .iter()
            .any(|e| e.contains("chain too long") || e.contains("Certificate chain"));
        assert!(
            has_chain_length_error,
            "Expected chain too long error, got: {:?}",
            result.errors
        );
    }

    #[test]
    fn test_validate_revocation_warning() {
        let ca = ca_cert();
        let config = ValidationConfig {
            check_revocation: true,
            allow_expired: true,
            enforce_name_constraints: false,
            enforce_policy_constraints: false,
            ..ValidationConfig::default()
        };
        let validator = CertificateValidator::with_config(vec![ca.clone()], config);
        let result = validator.validate(&ca, &[]).unwrap();
        assert!(
            result.warnings.iter().any(|w| w.contains("Revocation")),
            "Expected revocation warning"
        );
    }

    // --- PathState ---

    /// A self-issued CA in the middle of a path. This tests the state alone, without the
    /// signatures.
    #[test]
    fn test_path_length_does_not_count_self_issued_cas() {
        let cert = |name: &str| {
            let root = env!("CARGO_MANIFEST_DIR");
            let path = format!("{root}/tests/fixtures/checks/p256/{name}.pem");
            load_cert_from_pem(&std::fs::read(path).unwrap())
        };
        let mut work = Work::with_units(0);
        let mut state = PathState::new(&ValidationConfig::default(), 4, &mut work);
        let mut errors = vec![];
        state.descend(3, &cert("path0"), Some(0), &mut errors);
        state.descend(2, &cert("path0-self"), None, &mut errors);
        assert!(errors.is_empty(), "{errors:?}");
        state.descend(1, &cert("path0-sub"), None, &mut errors);
        assert_eq!(errors.len(), 1);
        assert!(errors[0].starts_with("Certificate 1 exceeds the path length"));
    }

    // --- check_path ---

    /// Every certificate that decodes after a change of one byte goes through the checks,
    /// without the signature that would stop it before.
    #[test]
    fn test_check_path_does_not_panic_on_changed_certificates() {
        let root = env!("CARGO_MANIFEST_DIR");
        let read = |name: &str| {
            let path = format!("{root}/tests/fixtures/checks/p256/{name}.pem");
            let (_, der) = der::pem::decode_vec(&std::fs::read(path).unwrap()).unwrap();
            der
        };
        let decode = |der: &[u8]| <Certificate as der::Decode>::from_der(der);
        let validator = CertificateValidator::new(vec![]);
        let anchor = decode(&read("root")).unwrap();
        let mut checked = 0;
        for (ca, leaf) in [
            ("nc-dns", "nc-dns-in"),
            ("nc-email", "nc-email-in"),
            ("nc-uri", "nc-uri-in"),
            ("nc-dn", "nc-dn-in"),
            ("nc-ip", "nc-ip-in"),
            ("nc-upn", "nc-upn-with"),
            ("inhibit-map1-map", "plain-critical"),
            ("inhibit-any0", "plain-qualifier"),
        ] {
            let (ca, leaf) = (read(ca), read(leaf));
            let good = [&leaf, &ca].map(|der| decode(der).unwrap());
            for (changed, der) in [&leaf, &ca].into_iter().enumerate() {
                for (at, mask) in (0..der.len()).flat_map(|at| [0x01, 0x80, 0xff].map(|m| (at, m)))
                {
                    let mut der = der.clone();
                    der[at] ^= mask;
                    let Ok(cert) = decode(&der) else { continue };
                    let mut chain = good.to_vec();
                    chain[changed] = cert;
                    chain.push(anchor.clone());
                    let mut work = Work::new();
                    let (mut errors, mut warnings) = (vec![], vec![]);
                    validator.check_path(&chain, &mut work, &mut errors, &mut warnings);
                    checked += 1;
                }
            }
        }
        assert!(checked > 5000, "{checked}");
    }

    // --- check_basic_constraints ---

    #[test]
    fn test_check_basic_constraints_on_ca() {
        let ca = ca_cert();
        let validator = CertificateValidator::new(vec![]);
        // CA should have cA=TRUE
        let result = validator.check_basic_constraints(&ca);
        assert!(
            result.is_ok(),
            "CA cert should pass basic constraints check"
        );
    }

    #[test]
    fn test_check_basic_constraints_on_client() {
        let client = client_cert();
        let validator = CertificateValidator::new(vec![]);
        // Client (end-entity) should fail basic constraints check (no cA=TRUE)
        let result = validator.check_basic_constraints(&client);
        assert!(
            result.is_err(),
            "Client cert should fail basic constraints (not a CA)"
        );
    }

    // --- check_validity_period ---

    #[test]
    fn test_check_validity_period_valid_certs() {
        // Our test certs have notBefore=1975, notAfter=4096 so they should be valid now
        let ca = ca_cert();
        let validator = CertificateValidator::new(vec![]);
        let result = validator.check_validity_period(&ca);
        assert!(
            result.is_ok(),
            "CA cert with wide validity should pass: {:?}",
            result
        );
    }

    #[test]
    fn test_check_validity_period_client_valid() {
        let client = client_cert();
        let validator = CertificateValidator::new(vec![]);
        let result = validator.check_validity_period(&client);
        assert!(
            result.is_ok(),
            "Client cert with wide validity should pass: {:?}",
            result
        );
    }

    // --- get_subject_cn ---

    #[test]
    fn test_get_subject_cn_ca() {
        let ca = ca_cert();
        let cn = get_subject_cn(&ca);
        assert!(cn.is_some(), "CA cert should have a CN");
        assert_eq!(cn.unwrap(), "EST Test CA");
    }

    #[test]
    fn test_get_subject_cn_client() {
        let client = client_cert();
        let cn = get_subject_cn(&client);
        assert!(cn.is_some(), "Client cert should have a CN");
        assert_eq!(cn.unwrap(), "test-client.example.com");
    }

    #[test]
    fn test_get_subject_cn_server() {
        let server = server_cert();
        let cn = get_subject_cn(&server);
        assert!(cn.is_some(), "Server cert should have a CN");
        assert_eq!(cn.unwrap(), "est.example.com");
    }

    #[test]
    fn test_get_subject_cn_rfc7030_ca() {
        let rfc_ca = testrfc7030_ca_cert();
        let cn = get_subject_cn(&rfc_ca);
        assert!(cn.is_some());
        assert_eq!(cn.unwrap(), "estExampleCA");
    }

    // --- is_ca_certificate ---

    #[test]
    fn test_is_ca_certificate_true_for_ca() {
        let ca = ca_cert();
        assert!(is_ca_certificate(&ca));
    }

    #[test]
    fn test_is_ca_certificate_false_for_client() {
        let client = client_cert();
        assert!(!is_ca_certificate(&client));
    }

    #[test]
    fn test_is_ca_certificate_false_for_server() {
        let server = server_cert();
        assert!(!is_ca_certificate(&server));
    }

    #[test]
    fn test_is_ca_certificate_true_for_rfc7030_ca() {
        let rfc_ca = testrfc7030_ca_cert();
        assert!(is_ca_certificate(&rfc_ca));
    }
}
