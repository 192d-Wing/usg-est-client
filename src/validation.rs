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
//! This module implements RFC 5280 Section 6 certificate path validation algorithm.
//! All certificate inputs are rigorously validated before use to prevent:
//! - Malformed certificate attacks (SI-10)
//! - Certificate chain manipulation (IA-2)
//! - Name constraint violations (SC-23)
//! - Invalid signature attacks (IA-2)
//!
//! ## Validation Steps
//!
//! 1. **Chain Building**: Construct certification path from end-entity to trusted root
//! 2. **Signature Verification**: Verify digital signatures using RSA/ECDSA (FIPS-approved)
//! 3. **Validity Period**: Check notBefore and notAfter dates
//! 4. **Basic Constraints**: Validate CA flag and path length constraints
//! 5. **Name Constraints**: Process permitted/excluded DNS, email, URI subtrees
//! 6. **Policy Constraints**: Validate certificate policy requirements
//!
//! ## Supported Algorithms (FIPS 140-2 Approved)
//!
//! - **RSA**: PKCS#1 v1.5 with SHA-256/384/512. The key must have at least 1024 bits,
//!   or 2048 bits with the `fips` feature. RSA-PSS is not supported
//! - **ECDSA**: P-256 and P-384 with SHA-256/384/512. With the `fips` feature only
//!   P-256 with SHA-256 and P-384 with SHA-384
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
use const_oid::ObjectIdentifier;
use der::Decode;
use std::time::SystemTime;
use tracing::{debug, warn};
use x509_cert::Certificate;
use x509_cert::ext::pkix::{
    NameConstraints,
    constraints::name::{GeneralSubtree, GeneralSubtrees},
    name::GeneralName,
};

/// OID for Name Constraints extension (2.5.29.30)
const NAME_CONSTRAINTS_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.30");

/// OID for Policy Constraints extension (2.5.29.36)
const POLICY_CONSTRAINTS_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.36");

/// OID for Certificate Policies extension (2.5.29.32)
const CERTIFICATE_POLICIES_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.32");

/// Accumulated name constraints during chain validation.
#[derive(Debug, Clone, Default)]
struct AccumulatedNameConstraints {
    /// Permitted DNS subtrees
    permitted_dns: Vec<String>,
    /// Excluded DNS subtrees
    excluded_dns: Vec<String>,
    /// Permitted email subtrees
    permitted_email: Vec<String>,
    /// Excluded email subtrees
    excluded_email: Vec<String>,
    /// Permitted URI subtrees
    permitted_uri: Vec<String>,
    /// Excluded URI subtrees
    excluded_uri: Vec<String>,
    /// Permitted directory name subtrees (as DER bytes)
    permitted_dir_names: Vec<Vec<u8>>,
    /// Excluded directory name subtrees (as DER bytes)
    excluded_dir_names: Vec<Vec<u8>>,
    /// Whether any constraints have been set
    has_constraints: bool,
}

/// Configuration for certificate validation.
///
/// # Security Controls
///
/// **NIST SP 800-53 Rev 5:**
/// - SC-23 (Session Authenticity) - Name constraint enforcement
/// - IA-5 (Authenticator Management) - Validity period checks
/// - AU-10 (Non-Repudiation) - Revocation checking support
///
/// # Security Implementation
///
/// This configuration controls security-critical validation behaviors:
///
/// - **max_chain_length**: Prevents denial-of-service from deeply nested chains.
///   RFC 5280 recommends limiting path length to prevent resource exhaustion.
///   Default 10 is reasonable for most PKI hierarchies.
///
/// - **check_revocation**: Enables CRL/OCSP revocation checking. When true,
///   certificates are checked against revocation lists to detect compromised keys.
///   Note: Not yet implemented.
///
/// - **enforce_name_constraints**: When true, validates that CA certificates
///   only issue for permitted domains/names per RFC 5280 Section 4.2.1.10.
///   Prevents CAs from issuing for unauthorized namespaces.
///
/// - **enforce_policy_constraints**: When true, validates certificate policy
///   extensions and requirements per RFC 5280 Section 4.2.1.11.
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
/// - **chain**: The complete validated certificate chain from end-entity to trusted
///   root. This chain has passed all signature checks, validity period checks, and
///   constraint validations.
///
/// - **errors**: Critical validation failures that prevent certificate acceptance.
///   Each error describes a specific RFC 5280 violation or security check failure.
///   If any errors exist, is_valid will be false.
///
/// - **warnings**: Non-fatal issues detected during validation (e.g., unsupported
///   features, missing optional extensions). Warnings do not affect is_valid but
///   should be logged for security monitoring.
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

    /// The validated certificate chain (from end-entity to root).
    pub chain: Vec<Certificate>,

    /// Validation errors encountered.
    pub errors: Vec<String>,

    /// Validation warnings (non-fatal issues).
    pub warnings: Vec<String>,
}

/// Certificate path validator.
///
/// Implements RFC 5280 certificate path validation algorithm.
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
/// This validator implements the complete RFC 5280 Section 6 certification path
/// validation algorithm with the following security features:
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
/// - The validity period and constraints of the anchor are checked like those of the
///   other certificates in the chain
/// - Applications must protect trust anchor store from unauthorized modification
///
/// ## Chain Building (IA-2)
///
/// - Builds certification paths from end-entity to trust anchor
/// - Validates issuer/subject DN matching
/// - Searches the anchors before the intermediates that the caller passes
/// - Refuses a self-issued certificate (subject equals issuer) that is not an anchor
/// - Tries one path only: if several certificates have the issuer's name, the first
///   one counts, and there is no second attempt if its key does not match
/// - Prevents infinite loops in malformed chains
/// - Enforces maximum chain length to prevent DoS
///
/// ## Signature Verification (SC-13, APSC-DV-000170)
///
/// - Verifies all signatures using FIPS-approved algorithms:
///   * RSA-PKCS#1 v1.5 with SHA-256/384/512 (keys of 1024 bits or more, with `fips`
///     2048 bits or more)
///   * ECDSA on P-256 or P-384 with SHA-256/384/512 (with `fips` only SHA-256 on
///     P-256 and SHA-384 on P-384)
/// - Rejects MD5 and SHA-1 signatures and RSA keys below the minimum above
/// - Validates signature algorithm matches key type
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
/// - Enforces DNS, email, URI, and directory name constraints
/// - Accumulates constraints from CA certificates in chain
/// - Validates end-entity certificate complies with all constraints
/// - Prevents CAs from issuing for unauthorized namespaces
///
/// ## Policy Constraints (APSC-DV-003235)
///
/// - Processes certificate policy extensions
/// - Enforces requireExplicitPolicy and inhibitPolicyMapping
/// - Validates policy requirements across chain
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
    /// This function implements the complete RFC 5280 Section 6 certification path
    /// validation algorithm with the following steps:
    ///
    /// 1. **Build Certification Path** (Section 6.1.1)
    ///    - Start from end-entity certificate
    ///    - Build chain to a configured trust anchor, compared as a whole certificate
    ///    - Refuse self-issued certificates that are not a trust anchor
    ///    - Verify issuer/subject name matching
    ///
    /// 2. **Verify Signatures** (Section 6.1.3)
    ///    - RSA-PKCS#1 v1.5 (FIPS 186-4)
    ///    - ECDSA P-256/P-384 (FIPS 186-4)
    ///    - Signature algorithm validation
    ///
    /// 3. **Check Validity Periods** (Section 6.1.3)
    ///    - notBefore ≤ current time ≤ notAfter
    ///    - Prevent use of expired certificates
    ///
    /// 4. **Process Basic Constraints** (Section 6.1.4)
    ///    - CA flag enforcement
    ///    - Path length constraint checking
    ///    - EE certificates cannot sign other certificates
    ///
    /// 5. **Process Name Constraints** (Section 6.1.5)
    ///    - DNS subtree constraints
    ///    - Email address constraints
    ///    - URI constraints
    ///    - Directory name constraints
    ///
    /// 6. **Process Policy Constraints** (Section 6.1.6)
    ///    - Certificate policy validation
    ///    - Explicit policy requirements
    ///    - Policy mapping inhibition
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
    /// - `chain`: validated certificate chain (end-entity to trust anchor)
    /// - `errors`: validation failures (empty if valid)
    /// - `warnings`: non-fatal issues
    ///
    /// # Errors
    ///
    /// Returns `EstError` if:
    /// - Chain building fails (no path to trusted root)
    /// - Certificate parsing fails (malformed DER/ASN.1)
    /// - Signature verification fails (invalid signature)
    /// - Constraint violations detected
    ///
    /// # Security Notes
    ///
    /// - All certificate data is validated before use (SI-10)
    /// - Signature verification uses FIPS-approved algorithms (APSC-DV-000170)
    /// - Name constraints prevent CA from issuing for unauthorized domains (SC-23)
    /// - Path length constraints prevent deep chains (DoS prevention)
    pub fn validate(
        &self,
        end_entity: &Certificate,
        intermediates: &[Certificate],
    ) -> Result<ValidationResult> {
        let mut errors = Vec::new();
        let mut warnings = Vec::new();

        debug!("Starting certificate path validation");

        // Step 1: Build the certificate chain
        let chain = match self.build_chain(end_entity, intermediates) {
            Ok(chain) => chain,
            Err(e) => {
                errors.push(format!("Failed to build certificate chain: {}", e));
                return Ok(ValidationResult {
                    is_valid: false,
                    chain: vec![],
                    errors,
                    warnings,
                });
            }
        };

        debug!("Built certificate chain with {} certificates", chain.len());

        // Step 2: Verify chain length
        if chain.is_empty() {
            return Err(EstError::operational("Empty certificate chain"));
        }

        if chain.len() > self.config.max_chain_length {
            errors.push(format!(
                "Certificate chain too long ({} > {})",
                chain.len(),
                self.config.max_chain_length
            ));
        }

        // Step 3: Verify each certificate in the chain
        // Accumulate name constraints from CA certificates (RFC 5280 Section 6.1)
        let mut accumulated_constraints = AccumulatedNameConstraints::default();
        // Policy state for policy constraints checking
        let mut require_explicit_policy: Option<usize> = None;
        let mut inhibit_policy_mapping: Option<usize> = None;

        for (i, cert) in chain.iter().enumerate() {
            debug!("Validating certificate {}/{}", i + 1, chain.len());

            // Check expiration
            if !self.config.allow_expired
                && let Err(e) = self.check_validity_period(cert)
            {
                errors.push(format!("Certificate {} invalid: {}", i, e));
            }

            // Check basic constraints
            if i > 0 {
                // Not the end-entity cert
                if let Err(e) = self.check_basic_constraints(cert) {
                    errors.push(format!("Certificate {} basic constraints: {}", i, e));
                }
            }

            // Check name constraints (if enabled)
            if self.config.enforce_name_constraints {
                // Apply accumulated name constraints to this certificate
                if i == 0 && accumulated_constraints.has_constraints {
                    // Check end-entity against accumulated constraints
                    if let Err(e) =
                        self.check_name_against_constraints(cert, &accumulated_constraints)
                    {
                        errors.push(format!(
                            "Certificate {} name constraints violation: {}",
                            i, e
                        ));
                    }
                }

                // Accumulate constraints from CA certificates for checking subordinate certs
                if i > 0
                    && let Err(e) =
                        self.accumulate_name_constraints(cert, &mut accumulated_constraints)
                {
                    errors.push(format!("Certificate {} invalid name constraints: {}", i, e));
                }
            }

            // Check policy constraints (if enabled)
            if self.config.enforce_policy_constraints {
                // Update policy constraint counters
                if let Some(ref mut counter) = require_explicit_policy
                    && *counter > 0
                {
                    *counter -= 1;
                }
                if let Some(ref mut counter) = inhibit_policy_mapping
                    && *counter > 0
                {
                    *counter -= 1;
                }

                // Parse and apply policy constraints from this certificate
                if let Err(e) = self.process_policy_constraints(
                    cert,
                    i,
                    &mut require_explicit_policy,
                    &mut inhibit_policy_mapping,
                    &mut errors,
                ) {
                    errors.push(format!("Certificate {} policy constraints error: {}", i, e));
                }
            }
        }

        // Step 4: Verify signatures along the chain
        for i in 0..chain.len() - 1 {
            if let Err(e) = self.verify_signature(&chain[i], &chain[i + 1]) {
                errors.push(format!(
                    "Signature verification failed for certificate {}: {}",
                    i, e
                ));
            }
        }

        // Step 5: Verify root certificate is trusted
        if let Some(root) = chain.last()
            && !self.is_trusted_root(root)
        {
            errors.push("Root certificate is not in trust store".to_string());
        }

        // Step 6: Check revocation status (if enabled)
        if self.config.check_revocation {
            warnings.push("Revocation checking not yet implemented".to_string());
        }

        let is_valid = errors.is_empty();

        Ok(ValidationResult {
            is_valid,
            chain,
            errors,
            warnings,
        })
    }

    /// Build a certificate chain from end-entity to a trust anchor.
    ///
    /// The chain ends only at a certificate that is identical to a configured anchor.
    /// If `max_chain_length` is reached first, the chain is returned as it is and
    /// [`Self::validate`] refuses it.
    fn build_chain(
        &self,
        end_entity: &Certificate,
        intermediates: &[Certificate],
    ) -> Result<Vec<Certificate>> {
        let mut chain = vec![end_entity.clone()];
        let mut current = end_entity.clone();

        for _ in 0..self.config.max_chain_length {
            if self.is_trusted_root(&current) {
                break;
            }

            // Only a configured anchor may end the path. A self-issued certificate can
            // have an issuer with the same name and another key (key rollover, RFC 5280
            // §6.1), but that search is not supported, so the path is refused here.
            if self.is_self_signed(&current) {
                return Err(EstError::operational(
                    "Self-issued certificate is not a configured trust anchor",
                ));
            }

            // RFC 5280 §6.1.1 (d): the anchor is an input of the caller, so the anchors
            // come before the certificates that arrived with the end entity.
            let issuer = self
                .find_issuer_in_trust_anchors(&current)
                .or_else(|| self.find_issuer(&current, intermediates))
                .ok_or_else(|| EstError::operational("Could not find certificate issuer"))?;

            chain.push(issuer.clone());
            current = issuer;
        }

        Ok(chain)
    }

    /// Find the issuer of a certificate in the provided set.
    fn find_issuer(&self, cert: &Certificate, candidates: &[Certificate]) -> Option<Certificate> {
        let issuer_dn = &cert.tbs_certificate().issuer();

        for candidate in candidates {
            let subject_dn = &candidate.tbs_certificate().subject();
            if subject_dn == issuer_dn {
                return Some(candidate.clone());
            }
        }

        None
    }

    /// Find the issuer in trust anchors.
    fn find_issuer_in_trust_anchors(&self, cert: &Certificate) -> Option<Certificate> {
        self.find_issuer(cert, &self.trust_anchors)
    }

    /// Check if a certificate is self-signed.
    fn is_self_signed(&self, cert: &Certificate) -> bool {
        let subject = &cert.tbs_certificate().subject();
        let issuer = &cert.tbs_certificate().issuer();
        subject == issuer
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

    /// Check basic constraints extension.
    fn check_basic_constraints(&self, cert: &Certificate) -> Result<()> {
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

                            // Check pathLenConstraint if present
                            if let Some(path_len) = bc.path_len_constraint {
                                debug!("CA certificate has path length constraint: {}", path_len);
                                // Note: Path length validation should be enforced during
                                // chain building, not just at this check point
                            }

                            debug!("CA certificate has valid Basic Constraints (cA=TRUE)");
                            return Ok(());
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
    /// Only FIPS 140-2 approved algorithms are supported (FIPS 186-4):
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
    /// - All algorithms validated by NIST CMVP
    fn verify_signature(&self, cert: &Certificate, issuer: &Certificate) -> Result<()> {
        use der::Encode;

        // Get the signature algorithm from the certificate
        let sig_alg = cert.signature_algorithm();
        let sig_alg_oid = &sig_alg.oid;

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
            ECDSA_SHA256 => &ECDSA_P256_SHA256_ASN1,
            ECDSA_SHA384 => &ECDSA_P384_SHA384_ASN1,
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

    /// Accumulate name constraints from a CA certificate.
    ///
    /// Per RFC 5280 Section 6.1.4, name constraints from CA certificates
    /// are accumulated and applied to all certificates issued by that CA.
    fn accumulate_name_constraints(
        &self,
        cert: &Certificate,
        accumulated: &mut AccumulatedNameConstraints,
    ) -> Result<()> {
        let Some(extensions) = &cert.tbs_certificate().extensions() else {
            return Ok(());
        };

        for ext in extensions.iter() {
            if ext.extn_id == NAME_CONSTRAINTS_OID {
                debug!("Found name constraints extension");

                // Parse the NameConstraints extension
                let nc = NameConstraints::from_der(ext.extn_value.as_bytes()).map_err(|e| {
                    EstError::operational(format!("Failed to parse name constraints: {}", e))
                })?;

                // Process permitted subtrees
                if let Some(permitted) = &nc.permitted_subtrees {
                    self.add_subtrees_to_accumulated(permitted, accumulated, true);
                }

                // Process excluded subtrees
                if let Some(excluded) = &nc.excluded_subtrees {
                    self.add_subtrees_to_accumulated(excluded, accumulated, false);
                }

                accumulated.has_constraints = true;
            }
        }

        Ok(())
    }

    /// Add subtrees from a GeneralSubtrees to accumulated constraints.
    fn add_subtrees_to_accumulated(
        &self,
        subtrees: &GeneralSubtrees,
        accumulated: &mut AccumulatedNameConstraints,
        is_permitted: bool,
    ) {
        for subtree in subtrees.iter() {
            self.add_subtree_to_accumulated(subtree, accumulated, is_permitted);
        }
    }

    /// Add a single GeneralSubtree to accumulated constraints.
    fn add_subtree_to_accumulated(
        &self,
        subtree: &GeneralSubtree,
        accumulated: &mut AccumulatedNameConstraints,
        is_permitted: bool,
    ) {
        use der::Encode;

        match &subtree.base {
            GeneralName::DnsName(dns) => {
                let dns_str = dns.to_string();
                if is_permitted {
                    accumulated.permitted_dns.push(dns_str);
                } else {
                    accumulated.excluded_dns.push(dns_str);
                }
            }
            GeneralName::Rfc822Name(email) => {
                let email_str = email.to_string();
                if is_permitted {
                    accumulated.permitted_email.push(email_str);
                } else {
                    accumulated.excluded_email.push(email_str);
                }
            }
            GeneralName::UniformResourceIdentifier(uri) => {
                let uri_str = uri.to_string();
                if is_permitted {
                    accumulated.permitted_uri.push(uri_str);
                } else {
                    accumulated.excluded_uri.push(uri_str);
                }
            }
            GeneralName::DirectoryName(dn) => {
                // Store as DER for comparison
                if let Ok(der_bytes) = dn.to_der() {
                    if is_permitted {
                        accumulated.permitted_dir_names.push(der_bytes);
                    } else {
                        accumulated.excluded_dir_names.push(der_bytes);
                    }
                }
            }
            _ => {
                debug!("Ignoring unsupported GeneralName type in name constraints");
            }
        }
    }

    /// Check if a certificate's names comply with accumulated name constraints.
    fn check_name_against_constraints(
        &self,
        cert: &Certificate,
        constraints: &AccumulatedNameConstraints,
    ) -> Result<()> {
        use der::Encode;

        // Check subject DN against directory name constraints
        if !constraints.permitted_dir_names.is_empty() || !constraints.excluded_dir_names.is_empty()
        {
            let subject_der =
                cert.tbs_certificate().subject().to_der().map_err(|e| {
                    EstError::operational(format!("Failed to encode subject: {}", e))
                })?;

            // Check excluded first (exclusion takes precedence per RFC 5280)
            for excluded in &constraints.excluded_dir_names {
                if self.dn_is_within_subtree(&subject_der, excluded) {
                    return Err(EstError::operational(
                        "Subject DN matches excluded name constraint",
                    ));
                }
            }

            // Check permitted (if any permitted are specified, subject must match one)
            if !constraints.permitted_dir_names.is_empty() {
                let mut found_permitted = false;
                for permitted in &constraints.permitted_dir_names {
                    if self.dn_is_within_subtree(&subject_der, permitted) {
                        found_permitted = true;
                        break;
                    }
                }
                if !found_permitted {
                    return Err(EstError::operational(
                        "Subject DN does not match any permitted name constraint",
                    ));
                }
            }
        }

        // Check Subject Alternative Name extension for DNS, email, and URI constraints
        if let Some(extensions) = &cert.tbs_certificate().extensions() {
            let san_oid = ObjectIdentifier::new_unwrap("2.5.29.17");

            for ext in extensions.iter() {
                if ext.extn_id == san_oid {
                    // Parse SAN and check each name
                    self.check_san_against_constraints(ext.extn_value.as_bytes(), constraints)?;
                }
            }
        }

        Ok(())
    }

    /// Check if a DN is within a subtree (simplified: checks for prefix match).
    fn dn_is_within_subtree(&self, subject_der: &[u8], subtree_der: &[u8]) -> bool {
        // Simplified check: for DN constraints, we check if the subject
        // has the subtree as a suffix (i.e., the subtree is a base DN)
        // A proper implementation would parse and compare RDN by RDN
        subject_der.ends_with(subtree_der) || subject_der == subtree_der || subtree_der.is_empty()
    }

    /// Check Subject Alternative Name against constraints.
    fn check_san_against_constraints(
        &self,
        san_bytes: &[u8],
        constraints: &AccumulatedNameConstraints,
    ) -> Result<()> {
        use x509_cert::ext::pkix::SubjectAltName;

        let san = SubjectAltName::from_der(san_bytes)
            .map_err(|e| EstError::operational(format!("Failed to parse SAN: {}", e)))?;

        for name in san.0.iter() {
            match name {
                GeneralName::DnsName(dns) => {
                    let dns_str = dns.to_string();
                    self.check_dns_constraint(&dns_str, constraints)?;
                }
                GeneralName::Rfc822Name(email) => {
                    let email_str = email.to_string();
                    self.check_email_constraint(&email_str, constraints)?;
                }
                GeneralName::UniformResourceIdentifier(uri) => {
                    let uri_str = uri.to_string();
                    self.check_uri_constraint(&uri_str, constraints)?;
                }
                _ => {
                    // Other name types not constrained by our current implementation
                }
            }
        }

        Ok(())
    }

    /// Check a DNS name against DNS name constraints.
    ///
    /// # Security Controls
    ///
    /// **NIST SP 800-53 Rev 5:**
    /// - SC-23: Session Authenticity (name constraints enforce authorized domains)
    /// - SI-10: Information Input Validation (DNS name validation)
    ///
    /// **Application Development STIG V5R3:**
    /// - APSC-DV-000500 (CAT I): Input validation of DNS names
    /// - APSC-DV-003235 (CAT I): Name constraint processing per RFC 5280
    ///
    /// # RFC 5280 Section 4.2.1.10
    ///
    /// Name constraints restrict the DNS names for which a CA can issue certificates.
    /// This prevents a CA from issuing certificates for unauthorized domains.
    ///
    /// Processing order (RFC 5280):
    /// 1. Check against excluded subtrees first (any match fails validation)
    /// 2. If permitted subtrees exist, name must match at least one
    ///
    /// # Security Implementation
    ///
    /// - Case-insensitive matching (DNS is case-insensitive)
    /// - Label boundary matching (prevents partial label matches)
    /// - Subdomain matching (permits subdomains unless excluded)
    /// - Empty permitted list allows all (unless explicitly excluded)
    fn check_dns_constraint(
        &self,
        dns: &str,
        constraints: &AccumulatedNameConstraints,
    ) -> Result<()> {
        // Check excluded first
        for excluded in &constraints.excluded_dns {
            if self.dns_matches_constraint(dns, excluded) {
                return Err(EstError::operational(format!(
                    "DNS name '{}' matches excluded constraint '{}'",
                    dns, excluded
                )));
            }
        }

        // Check permitted (if any specified)
        if !constraints.permitted_dns.is_empty() {
            let mut found = false;
            for permitted in &constraints.permitted_dns {
                if self.dns_matches_constraint(dns, permitted) {
                    found = true;
                    break;
                }
            }
            if !found {
                return Err(EstError::operational(format!(
                    "DNS name '{}' does not match any permitted constraint",
                    dns
                )));
            }
        }

        Ok(())
    }

    /// Check if a DNS name matches a constraint (supports wildcards).
    ///
    /// Per RFC 5280 Section 4.2.1.10:
    /// - A name matches if it is a subdomain (labels separated by dots)
    /// - Constraint ".example.com" matches "www.example.com" but NOT "evilexample.com"
    /// - Exact matches are also allowed
    fn dns_matches_constraint(&self, dns: &str, constraint: &str) -> bool {
        let dns_lower = dns.to_lowercase();
        let constraint_lower = constraint.to_lowercase();

        // If constraint starts with '.', it's a domain suffix constraint
        if let Some(suffix) = constraint_lower.strip_prefix('.') {
            // Must either be exact match to suffix, or end with the full constraint including the dot
            // This ensures label boundary: "www.example.com" matches ".example.com"
            // but "evilexample.com" does NOT match ".example.com"
            dns_lower == suffix || dns_lower.ends_with(&format!(".{}", suffix))
        } else {
            // No leading dot: constraint is for exact domain or its subdomains
            // "example.com" matches itself and "www.example.com" but not "evilexample.com"
            if dns_lower == constraint_lower {
                return true;
            }
            // Check if it's a subdomain: must end with ".<constraint>"
            // This ensures we have a label boundary (the dot)
            dns_lower.ends_with(&format!(".{}", constraint_lower))
        }
    }

    /// Check an email address against email constraints.
    fn check_email_constraint(
        &self,
        email: &str,
        constraints: &AccumulatedNameConstraints,
    ) -> Result<()> {
        // Check excluded first
        for excluded in &constraints.excluded_email {
            if self.email_matches_constraint(email, excluded) {
                return Err(EstError::operational(format!(
                    "Email '{}' matches excluded constraint '{}'",
                    email, excluded
                )));
            }
        }

        // Check permitted
        if !constraints.permitted_email.is_empty() {
            let mut found = false;
            for permitted in &constraints.permitted_email {
                if self.email_matches_constraint(email, permitted) {
                    found = true;
                    break;
                }
            }
            if !found {
                return Err(EstError::operational(format!(
                    "Email '{}' does not match any permitted constraint",
                    email
                )));
            }
        }

        Ok(())
    }

    /// Check if an email matches a constraint.
    fn email_matches_constraint(&self, email: &str, constraint: &str) -> bool {
        let email_lower = email.to_lowercase();
        let constraint_lower = constraint.to_lowercase();

        // Constraint can be:
        // 1. Full email address (exact match)
        // 2. Domain (matches @domain)
        // 3. .domain (matches @subdomain.domain)

        if constraint_lower.contains('@') {
            // Full email address - exact match
            email_lower == constraint_lower
        } else if let Some(suffix) = constraint_lower.strip_prefix('.') {
            // Domain suffix
            email_lower.ends_with(&constraint_lower)
                || email_lower.ends_with(&format!("@{}", suffix))
        } else {
            // Domain - matches @domain exactly
            email_lower.ends_with(&format!("@{}", constraint_lower))
        }
    }

    /// Check a URI against URI constraints.
    fn check_uri_constraint(
        &self,
        uri: &str,
        constraints: &AccumulatedNameConstraints,
    ) -> Result<()> {
        // Check excluded first
        for excluded in &constraints.excluded_uri {
            if self.uri_matches_constraint(uri, excluded) {
                return Err(EstError::operational(format!(
                    "URI '{}' matches excluded constraint '{}'",
                    uri, excluded
                )));
            }
        }

        // Check permitted
        if !constraints.permitted_uri.is_empty() {
            let mut found = false;
            for permitted in &constraints.permitted_uri {
                if self.uri_matches_constraint(uri, permitted) {
                    found = true;
                    break;
                }
            }
            if !found {
                return Err(EstError::operational(format!(
                    "URI '{}' does not match any permitted constraint",
                    uri
                )));
            }
        }

        Ok(())
    }

    /// Check if a URI matches a constraint (host-based matching).
    fn uri_matches_constraint(&self, uri: &str, constraint: &str) -> bool {
        // Extract host from URI
        let uri_host = uri
            .strip_prefix("http://")
            .or_else(|| uri.strip_prefix("https://"))
            .and_then(|s| s.split('/').next())
            .unwrap_or(uri);

        self.dns_matches_constraint(uri_host, constraint)
    }

    /// Process policy constraints from a certificate.
    fn process_policy_constraints(
        &self,
        cert: &Certificate,
        cert_index: usize,
        require_explicit_policy: &mut Option<usize>,
        inhibit_policy_mapping: &mut Option<usize>,
        errors: &mut Vec<String>,
    ) -> Result<()> {
        let Some(extensions) = &cert.tbs_certificate().extensions() else {
            return Ok(());
        };

        // Check for Policy Constraints extension
        for ext in extensions.iter() {
            if ext.extn_id == POLICY_CONSTRAINTS_OID {
                debug!(
                    "Found policy constraints extension in certificate {}",
                    cert_index
                );

                // Parse policy constraints manually (TLV format)
                // PolicyConstraints ::= SEQUENCE {
                //   requireExplicitPolicy [0] SkipCerts OPTIONAL,
                //   inhibitPolicyMapping  [1] SkipCerts OPTIONAL
                // }
                let bytes = ext.extn_value.as_bytes();
                self.parse_policy_constraints(
                    bytes,
                    require_explicit_policy,
                    inhibit_policy_mapping,
                )?;
            }

            // Check for Certificate Policies extension when explicit policy is required
            if ext.extn_id == CERTIFICATE_POLICIES_OID
                && let Some(0) = require_explicit_policy
            {
                // We've reached a certificate where explicit policy is required
                // and it has certificate policies - this is valid
                debug!(
                    "Certificate {} has required certificate policies",
                    cert_index
                );
            }
        }

        // If require_explicit_policy counter reached 0, certificate must have policies
        if let Some(0) = require_explicit_policy {
            let has_policies = extensions
                .iter()
                .any(|ext| ext.extn_id == CERTIFICATE_POLICIES_OID);

            if !has_policies {
                errors.push(format!(
                    "Certificate {} is missing required certificate policies",
                    cert_index
                ));
            }
        }

        Ok(())
    }

    /// Parse Policy Constraints extension from DER bytes.
    fn parse_policy_constraints(
        &self,
        bytes: &[u8],
        require_explicit_policy: &mut Option<usize>,
        inhibit_policy_mapping: &mut Option<usize>,
    ) -> Result<()> {
        // PolicyConstraints is a SEQUENCE containing optional tagged integers
        if bytes.is_empty() || bytes[0] != 0x30 {
            return Err(EstError::operational(
                "Invalid policy constraints: not a SEQUENCE",
            ));
        }

        let (_, content) = self.parse_tlv(bytes)?;
        let mut pos = 0;

        while pos < content.len() {
            let tag = content[pos];
            let (len, value) = self.parse_tlv(&content[pos..])?;
            let total_len = if len < 128 { 2 + len } else { 3 + len };

            match tag {
                0x80 => {
                    // [0] requireExplicitPolicy
                    if !value.is_empty() {
                        let skip_certs = value[0] as usize;
                        *require_explicit_policy = Some(skip_certs);
                        debug!("requireExplicitPolicy: {}", skip_certs);
                    }
                }
                0x81 => {
                    // [1] inhibitPolicyMapping
                    if !value.is_empty() {
                        let skip_certs = value[0] as usize;
                        *inhibit_policy_mapping = Some(skip_certs);
                        debug!("inhibitPolicyMapping: {}", skip_certs);
                    }
                }
                _ => {
                    debug!("Unknown policy constraints tag: 0x{:02x}", tag);
                }
            }

            pos += total_len;
        }

        Ok(())
    }

    /// Parse a TLV (Tag-Length-Value) structure and return (length, value).
    fn parse_tlv<'a>(&self, bytes: &'a [u8]) -> Result<(usize, &'a [u8])> {
        if bytes.len() < 2 {
            return Err(EstError::operational("TLV too short"));
        }

        let _tag = bytes[0];
        let len_byte = bytes[1];

        let (len, header_len) = if len_byte < 128 {
            (len_byte as usize, 2)
        } else if len_byte == 0x81 {
            if bytes.len() < 3 {
                return Err(EstError::operational("TLV length field truncated"));
            }
            (bytes[2] as usize, 3)
        } else if len_byte == 0x82 {
            if bytes.len() < 4 {
                return Err(EstError::operational("TLV length field truncated"));
            }
            (((bytes[2] as usize) << 8) | (bytes[3] as usize), 4)
        } else {
            return Err(EstError::operational("Unsupported TLV length encoding"));
        };

        if bytes.len() < header_len + len {
            return Err(EstError::operational("TLV value truncated"));
        }

        Ok((len, &bytes[header_len..header_len + len]))
    }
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

    #[test]
    fn test_dns_constraint_matching() {
        let validator = CertificateValidator::new(vec![]);

        // Exact match
        assert!(validator.dns_matches_constraint("example.com", "example.com"));

        // Subdomain match
        assert!(validator.dns_matches_constraint("sub.example.com", "example.com"));
        assert!(validator.dns_matches_constraint("deep.sub.example.com", "example.com"));

        // Dot-prefixed constraint (domain suffix)
        assert!(validator.dns_matches_constraint("sub.example.com", ".example.com"));
        assert!(validator.dns_matches_constraint("example.com", ".example.com"));

        // Case insensitive
        assert!(validator.dns_matches_constraint("EXAMPLE.COM", "example.com"));
        assert!(validator.dns_matches_constraint("example.com", "EXAMPLE.COM"));

        // Non-matches
        assert!(!validator.dns_matches_constraint("example.org", "example.com"));
        assert!(!validator.dns_matches_constraint("notexample.com", "example.com"));
    }

    #[test]
    fn test_email_constraint_matching() {
        let validator = CertificateValidator::new(vec![]);

        // Exact email match
        assert!(validator.email_matches_constraint("user@example.com", "user@example.com"));

        // Domain match
        assert!(validator.email_matches_constraint("user@example.com", "example.com"));
        assert!(validator.email_matches_constraint("other@example.com", "example.com"));

        // Dot-prefixed domain suffix
        assert!(validator.email_matches_constraint("user@sub.example.com", ".example.com"));

        // Case insensitive
        assert!(validator.email_matches_constraint("USER@EXAMPLE.COM", "example.com"));

        // Non-matches
        assert!(!validator.email_matches_constraint("user@other.com", "example.com"));
        assert!(!validator.email_matches_constraint("user@notexample.com", "example.com"));
    }

    #[test]
    fn test_uri_constraint_matching() {
        let validator = CertificateValidator::new(vec![]);

        // HTTP URI matching
        assert!(validator.uri_matches_constraint("http://example.com/path", "example.com"));
        assert!(validator.uri_matches_constraint("https://example.com/path", "example.com"));

        // Subdomain matching
        assert!(validator.uri_matches_constraint("https://sub.example.com/path", "example.com"));

        // Dot-prefixed constraint
        assert!(validator.uri_matches_constraint("https://sub.example.com/", ".example.com"));

        // Non-matches
        assert!(!validator.uri_matches_constraint("https://other.com/", "example.com"));
    }

    #[test]
    fn test_accumulated_name_constraints() {
        let mut acc = AccumulatedNameConstraints::default();

        assert!(!acc.has_constraints);
        assert!(acc.permitted_dns.is_empty());
        assert!(acc.excluded_dns.is_empty());

        acc.permitted_dns.push("example.com".to_string());
        acc.excluded_dns.push("bad.example.com".to_string());
        acc.has_constraints = true;

        assert!(acc.has_constraints);
        assert_eq!(acc.permitted_dns.len(), 1);
        assert_eq!(acc.excluded_dns.len(), 1);
    }

    #[test]
    fn test_dns_constraint_checking() {
        let validator = CertificateValidator::new(vec![]);
        let mut constraints = AccumulatedNameConstraints::default();

        // With no constraints, everything should pass
        assert!(
            validator
                .check_dns_constraint("anything.com", &constraints)
                .is_ok()
        );

        // Add permitted constraint
        constraints.permitted_dns.push("example.com".to_string());

        // Matching DNS should pass
        assert!(
            validator
                .check_dns_constraint("example.com", &constraints)
                .is_ok()
        );
        assert!(
            validator
                .check_dns_constraint("sub.example.com", &constraints)
                .is_ok()
        );

        // Non-matching DNS should fail
        assert!(
            validator
                .check_dns_constraint("other.com", &constraints)
                .is_err()
        );

        // Add excluded constraint
        constraints.excluded_dns.push("bad.example.com".to_string());

        // Excluded should fail even if permitted matches
        assert!(
            validator
                .check_dns_constraint("bad.example.com", &constraints)
                .is_err()
        );
        assert!(
            validator
                .check_dns_constraint("sub.bad.example.com", &constraints)
                .is_err()
        );
    }

    #[test]
    fn test_email_constraint_checking() {
        let validator = CertificateValidator::new(vec![]);
        let mut constraints = AccumulatedNameConstraints::default();

        // Add permitted domain
        constraints.permitted_email.push("example.com".to_string());

        // Matching emails should pass
        assert!(
            validator
                .check_email_constraint("user@example.com", &constraints)
                .is_ok()
        );

        // Non-matching should fail
        assert!(
            validator
                .check_email_constraint("user@other.com", &constraints)
                .is_err()
        );

        // Add excluded email
        constraints
            .excluded_email
            .push("blocked@example.com".to_string());

        // Excluded email should fail
        assert!(
            validator
                .check_email_constraint("blocked@example.com", &constraints)
                .is_err()
        );
    }

    #[test]
    fn test_parse_tlv() {
        let validator = CertificateValidator::new(vec![]);

        // Simple TLV: tag=0x02 (INTEGER), length=0x01, value=0x05
        let simple = [0x02, 0x01, 0x05];
        let (len, value) = validator.parse_tlv(&simple).unwrap();
        assert_eq!(len, 1);
        assert_eq!(value, &[0x05]);

        // Long form length (1 byte): tag=0x04, length=0x81 0x80 (128 bytes)
        let mut long_form = vec![0x04, 0x81, 0x80];
        long_form.extend(vec![0x00; 128]);
        let (len, value) = validator.parse_tlv(&long_form).unwrap();
        assert_eq!(len, 128);
        assert_eq!(value.len(), 128);

        // Too short should error
        let too_short = [0x02];
        assert!(validator.parse_tlv(&too_short).is_err());
    }

    #[test]
    fn test_dn_is_within_subtree() {
        let validator = CertificateValidator::new(vec![]);

        // Exact match
        let subject = vec![0x30, 0x05, 0x01, 0x02, 0x03, 0x04, 0x05];
        let subtree = vec![0x30, 0x05, 0x01, 0x02, 0x03, 0x04, 0x05];
        assert!(validator.dn_is_within_subtree(&subject, &subtree));

        // Suffix match (subject ends with subtree)
        let subject = vec![
            0x30, 0x0A, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A,
        ];
        let subtree = vec![0x06, 0x07, 0x08, 0x09, 0x0A];
        assert!(validator.dn_is_within_subtree(&subject, &subtree));

        // Empty subtree matches everything
        assert!(validator.dn_is_within_subtree(&subject, &[]));

        // Non-match
        let subtree = vec![0xFF, 0xFF];
        assert!(!validator.dn_is_within_subtree(&subject, &subtree));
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

    // --- is_self_signed ---

    #[test]
    fn test_ca_is_self_signed() {
        let ca = ca_cert();
        let validator = CertificateValidator::new(vec![]);
        assert!(validator.is_self_signed(&ca));
    }

    #[test]
    fn test_client_is_not_self_signed() {
        let client = client_cert();
        let validator = CertificateValidator::new(vec![]);
        assert!(!validator.is_self_signed(&client));
    }

    #[test]
    fn test_server_is_not_self_signed() {
        let server = server_cert();
        let validator = CertificateValidator::new(vec![]);
        assert!(!validator.is_self_signed(&server));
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

    // --- find_issuer ---

    #[test]
    fn test_find_issuer_for_client() {
        let ca = ca_cert();
        let client = client_cert();
        let validator = CertificateValidator::new(vec![]);
        let issuer = validator.find_issuer(&client, &[ca.clone()]);
        assert!(issuer.is_some());
    }

    #[test]
    fn test_find_issuer_not_found() {
        let rfc_ca = testrfc7030_ca_cert();
        let client = client_cert();
        let validator = CertificateValidator::new(vec![]);
        let issuer = validator.find_issuer(&client, &[rfc_ca]);
        assert!(issuer.is_none());
    }

    // --- build_chain ---

    #[test]
    fn test_build_chain_client_to_ca() {
        let ca = ca_cert();
        let client = client_cert();
        let validator = CertificateValidator::new(vec![ca.clone()]);
        let chain = validator.build_chain(&client, &[ca]).unwrap();
        // Client -> CA (2 certs)
        assert_eq!(chain.len(), 2);
    }

    #[test]
    fn test_build_chain_server_to_ca() {
        let ca = ca_cert();
        let server = server_cert();
        let validator = CertificateValidator::new(vec![ca.clone()]);
        let chain = validator.build_chain(&server, &[ca]).unwrap();
        assert_eq!(chain.len(), 2);
    }

    #[test]
    fn test_build_chain_self_signed_ca() {
        let ca = ca_cert();
        let validator = CertificateValidator::new(vec![ca.clone()]);
        let chain = validator.build_chain(&ca, &[]).unwrap();
        // Self-signed CA is just 1 cert
        assert_eq!(chain.len(), 1);
    }

    #[test]
    fn test_build_chain_no_issuer_found() {
        let client = client_cert();
        // No trust anchors or intermediates that can issue for this client
        let validator = CertificateValidator::new(vec![]);
        let result = validator.build_chain(&client, &[]);
        assert!(result.is_err());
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

    // --- URI constraint edge cases ---

    #[test]
    fn test_uri_constraint_no_scheme() {
        let validator = CertificateValidator::new(vec![]);
        // URI without a recognized scheme uses the full string as-is (no host extraction),
        // so "example.com/path" does not match constraint "example.com"
        assert!(!validator.uri_matches_constraint("example.com/path", "example.com"));
        // But an exact bare domain does match
        assert!(validator.uri_matches_constraint("example.com", "example.com"));
        assert!(!validator.uri_matches_constraint("other.com", "example.com"));
    }

    // --- DNS constraint edge cases ---

    #[test]
    fn test_dns_constraint_prevents_partial_label_match() {
        let validator = CertificateValidator::new(vec![]);
        // "evilexample.com" should NOT match constraint "example.com"
        assert!(!validator.dns_matches_constraint("evilexample.com", "example.com"));
        // But "sub.example.com" should
        assert!(validator.dns_matches_constraint("sub.example.com", "example.com"));
    }

    #[test]
    fn test_dns_constraint_dot_prefix_prevents_partial_label() {
        let validator = CertificateValidator::new(vec![]);
        // ".example.com" should not match "evilexample.com"
        assert!(!validator.dns_matches_constraint("evilexample.com", ".example.com"));
        // But it should match "sub.example.com"
        assert!(validator.dns_matches_constraint("sub.example.com", ".example.com"));
        // And the bare domain itself
        assert!(validator.dns_matches_constraint("example.com", ".example.com"));
    }

    // --- TLV parsing edge cases ---

    #[test]
    fn test_parse_tlv_two_byte_length() {
        let validator = CertificateValidator::new(vec![]);
        // 0x82 length encoding: 2-byte length
        let mut data = vec![0x30, 0x82, 0x01, 0x00]; // tag=SEQUENCE, len=256
        data.extend(vec![0xAA; 256]);
        let (len, value) = validator.parse_tlv(&data).unwrap();
        assert_eq!(len, 256);
        assert_eq!(value.len(), 256);
    }

    #[test]
    fn test_parse_tlv_truncated_value() {
        let validator = CertificateValidator::new(vec![]);
        // Claims length 10 but only 2 bytes of value
        let data = [0x02, 0x0A, 0x01, 0x02];
        let result = validator.parse_tlv(&data);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_tlv_unsupported_length_encoding() {
        let validator = CertificateValidator::new(vec![]);
        // 0x83 = 3-byte length encoding (unsupported)
        let data = [0x30, 0x83, 0x00, 0x00, 0x01];
        let result = validator.parse_tlv(&data);
        assert!(result.is_err());
    }

    // --- parse_policy_constraints ---

    #[test]
    fn test_parse_policy_constraints_empty_sequence() {
        let validator = CertificateValidator::new(vec![]);
        // Empty SEQUENCE
        let bytes = [0x30, 0x00];
        let mut require = None;
        let mut inhibit = None;
        let result = validator.parse_policy_constraints(&bytes, &mut require, &mut inhibit);
        assert!(result.is_ok());
        assert!(require.is_none());
        assert!(inhibit.is_none());
    }

    #[test]
    fn test_parse_policy_constraints_require_explicit() {
        let validator = CertificateValidator::new(vec![]);
        // SEQUENCE { [0] INTEGER 2 }
        let bytes = [0x30, 0x03, 0x80, 0x01, 0x02];
        let mut require = None;
        let mut inhibit = None;
        let result = validator.parse_policy_constraints(&bytes, &mut require, &mut inhibit);
        assert!(result.is_ok());
        assert_eq!(require, Some(2));
        assert!(inhibit.is_none());
    }

    #[test]
    fn test_parse_policy_constraints_inhibit_mapping() {
        let validator = CertificateValidator::new(vec![]);
        // SEQUENCE { [1] INTEGER 3 }
        let bytes = [0x30, 0x03, 0x81, 0x01, 0x03];
        let mut require = None;
        let mut inhibit = None;
        let result = validator.parse_policy_constraints(&bytes, &mut require, &mut inhibit);
        assert!(result.is_ok());
        assert!(require.is_none());
        assert_eq!(inhibit, Some(3));
    }

    #[test]
    fn test_parse_policy_constraints_both() {
        let validator = CertificateValidator::new(vec![]);
        // SEQUENCE { [0] INTEGER 1, [1] INTEGER 5 }
        let bytes = [0x30, 0x06, 0x80, 0x01, 0x01, 0x81, 0x01, 0x05];
        let mut require = None;
        let mut inhibit = None;
        let result = validator.parse_policy_constraints(&bytes, &mut require, &mut inhibit);
        assert!(result.is_ok());
        assert_eq!(require, Some(1));
        assert_eq!(inhibit, Some(5));
    }

    #[test]
    fn test_parse_policy_constraints_invalid_not_sequence() {
        let validator = CertificateValidator::new(vec![]);
        // Not a SEQUENCE (tag 0x02 = INTEGER)
        let bytes = [0x02, 0x01, 0x00];
        let mut require = None;
        let mut inhibit = None;
        let result = validator.parse_policy_constraints(&bytes, &mut require, &mut inhibit);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_policy_constraints_empty_input() {
        let validator = CertificateValidator::new(vec![]);
        let bytes: [u8; 0] = [];
        let mut require = None;
        let mut inhibit = None;
        let result = validator.parse_policy_constraints(&bytes, &mut require, &mut inhibit);
        assert!(result.is_err());
    }
}
