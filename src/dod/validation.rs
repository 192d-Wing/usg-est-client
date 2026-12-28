// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 U.S. Federal Government (in countries where recognized)

//! DoD Certificate Chain Validation
//!
//! This module checks that a certificate chains to a DoD Root CA and carries the DoD
//! certificate policies that the caller requires.
//!
//! # Trust anchors
//!
//! The default anchors are the embedded DoD Root CAs 3, 4, 5 and 6, see
//! [`crate::dod::roots`]. Anchors that the caller supplies **replace** them. Without a
//! usable anchor no validator is created.
//!
//! # What is checked
//!
//! 1. The path, by [`CertificateValidator`]: the signature of every certificate below the
//!    anchor, the validity periods, and that each issuer is a CA certificate. The chain
//!    ends only at a certificate that is identical to an anchor. Its documentation
//!    describes the path rules, their limits and the supported algorithms.
//! 2. The minimum assurance level, the required policies and the required policy groups,
//!    if set, against the policies that count, see below.
//! 3. Revocation, if enabled, and only in `validate_async` (feature `revocation`).
//!    [`DodChainValidator::validate`] returns an error if revocation checking is enabled.
//!
//! A certificate without any DoD policy is accepted unless the options require one.
//!
//! What the path check accepts but could not decide is in [`ValidationResult::warnings`].
//! The caller has to look at them.
//!
//! # Which policies count
//!
//! A DoD policy of the end-entity certificate counts only if every CA certificate between
//! it and the trust anchor asserts the policy too (RFC 5280 Section 6.1.3 (d) and 6.1.5
//! (g)). anyPolicy in a CA certificate stands for every policy, unless a CA above it or the
//! trust anchor has the inhibitAnyPolicy extension. The policies of the trust anchor are not
//! looked at.
//!
//! Policy mapping is not supported: a policy that the policyMappings extension of such a CA
//! certificate names, on either side, does not count, whatever the CA certificates assert.
//! anyPolicy in the end-entity certificate is no DoD policy.
//!
//! Only one path is judged, the first valid one that [`CertificateValidator`] finds. If a CA
//! has several certificates with different policies, another path could satisfy a
//! requirement that this one does not. Then the certificate is refused, and the order of
//! the intermediates can decide. Pass only the CA certificate that is meant.
//!
//! # What is not checked
//!
//! - The strength of the key in the end-entity certificate. A weak key is not refused.
//! - What the key may be used for: compare the key usage and extended key usage extensions
//!   with the purpose.
//!
//! # Cryptographic library
//!
//! With the `fips` feature (Linux) the signatures are verified in the AWS-LC FIPS module.
//! Without it, on Windows too, RustCrypto verifies them, outside any FIPS module.
//!
//! # Example
//!
//! ## Basic Validation (Sync)
//!
//! ```no_run
//! use usg_est_client::dod::validation::DodChainValidator;
//! # use x509_cert::Certificate;
//!
//! # fn example(cert: &Certificate, intermediates: &[Certificate]) -> Result<(), Box<dyn std::error::Error>> {
//! let validator = DodChainValidator::new()?;
//!
//! // The issuing CA certificates; the root is embedded
//! validator.validate(cert, intermediates)?;
//! println!("Certificate chains to a DoD Root CA");
//! # Ok(())
//! # }
//! ```
//!
//! ## Validation with Revocation Checking (Async)
//!
//! ```no_run
//! # #[cfg(feature = "revocation")]
//! use usg_est_client::dod::validation::{DodChainValidator, ValidationOptions};
//! # #[cfg(feature = "revocation")]
//! use usg_est_client::revocation::{RevocationChecker, RevocationConfig};
//! # use x509_cert::Certificate;
//!
//! # #[cfg(feature = "revocation")]
//! # async fn example(cert: &Certificate, intermediates: &[Certificate]) -> Result<(), Box<dyn std::error::Error>> {
//! // Create validator with revocation checking enabled
//! let options = ValidationOptions::builder()
//!     .check_revocation(true)
//!     // Without this, a certificate whose status is unknown is accepted with a warning.
//!     .fail_on_unknown_revocation(true)
//!     .build();
//! let validator = DodChainValidator::with_options(options)?;
//!
//! // Create revocation checker. It reads CRLs; OCSP is not supported.
//! let revocation_config = RevocationConfig::builder()
//!     .enable_crl(true)
//!     .build();
//! let revocation_checker = RevocationChecker::new(revocation_config);
//!
//! // Validate with revocation checking (async)
//! validator.validate_async(cert, intermediates, Some(&revocation_checker)).await?;
//! println!("Certificate is valid and not revoked");
//! # Ok(())
//! # }
//! ```
//!
//! # References
//!
//! - [RFC 5280](https://tools.ietf.org/html/rfc5280) - X.509 PKI Certificate Validation
//! - [DoD PKI Interoperability](https://public.cyber.mil/pki-pke/)

use crate::dod::policies::{
    DodCertificatePolicy, DodPolicyGroup, MAX_ASSURANCE_LEVEL, certificate_policy_oids,
    extract_dod_policies, parse_dod_policy,
};
use crate::dod::roots::{load_dod_root_cas, load_root_cas_from_pem};
use crate::error::{EstError, Result};
use crate::validation::{CertificateValidator, ValidationConfig};
use const_oid::ObjectIdentifier;
use const_oid::db::rfc5280::{ANY_POLICY, ID_CE_INHIBIT_ANY_POLICY};
use std::collections::{BTreeSet, HashSet};
use x509_cert::Certificate;
use x509_cert::ext::pkix::PolicyMappings;

#[cfg(feature = "revocation")]
use crate::revocation::{RevocationChecker, RevocationStatus};
#[cfg(feature = "revocation")]
use tracing::{debug, warn};

/// Validation options for DoD certificate chain validation
#[derive(Debug, Clone)]
pub struct ValidationOptions {
    /// Check certificate revocation status
    pub check_revocation: bool,

    /// Fail validation if revocation status is unknown (strict mode)
    /// If false, an unknown status is accepted and adds a warning to
    /// [`ValidationResult::warnings`]. The status is also unknown if a certificate names no
    /// usable CRL, or if the CRL could not be fetched or was refused.
    pub fail_on_unknown_revocation: bool,

    /// Required minimum assurance level (0-2), see
    /// [`DodCertificatePolicy::assurance_level`]. A higher value is a configuration error.
    pub min_assurance_level: u8,

    /// Required certificate policies (if any), all of them, each as an exact match
    pub required_policies: Vec<DodCertificatePolicy>,

    /// Required policy groups (if any), all of them, each satisfied by any policy of the
    /// group
    pub required_policy_groups: Vec<DodPolicyGroup>,

    /// Allow expired certificates (for testing only)
    pub allow_expired: bool,

    /// Trust anchors to use instead of the embedded DoD Root CAs (if empty, the embedded
    /// ones are used)
    pub trust_anchors: Vec<Certificate>,
}

impl Default for ValidationOptions {
    fn default() -> Self {
        Self {
            check_revocation: false,           // Disabled by default (requires network)
            fail_on_unknown_revocation: false, // Soft-fail mode by default
            min_assurance_level: 0,            // No minimum by default
            required_policies: Vec::new(),
            required_policy_groups: Vec::new(),
            allow_expired: false,
            trust_anchors: Vec::new(),
        }
    }
}

impl ValidationOptions {
    /// Create a new builder for validation options
    pub fn builder() -> ValidationOptionsBuilder {
        ValidationOptionsBuilder::default()
    }
}

/// Builder for ValidationOptions
#[derive(Debug, Default)]
pub struct ValidationOptionsBuilder {
    check_revocation: bool,
    fail_on_unknown_revocation: bool,
    min_assurance_level: u8,
    required_policies: Vec<DodCertificatePolicy>,
    required_policy_groups: Vec<DodPolicyGroup>,
    allow_expired: bool,
    trust_anchors: Vec<Certificate>,
}

impl ValidationOptionsBuilder {
    /// Enable/disable revocation checking
    pub fn check_revocation(mut self, check: bool) -> Self {
        self.check_revocation = check;
        self
    }

    /// Fail validation if revocation status is unknown (strict mode)
    ///
    /// Without it, an unknown status only adds a warning to
    /// [`ValidationResult::warnings`]. The status is also unknown if a certificate names no
    /// usable CRL, or if the CRL could not be fetched or was refused.
    pub fn fail_on_unknown_revocation(mut self, fail: bool) -> Self {
        self.fail_on_unknown_revocation = fail;
        self
    }

    /// Set minimum assurance level (0-2)
    ///
    /// At least one policy that counts must have this level, see
    /// [`DodCertificatePolicy::assurance_level`] and the
    /// [module documentation](self#which-policies-count). Only one path is judged.
    /// [`DodChainValidator::with_options`] refuses a level above 2.
    pub fn min_assurance_level(mut self, level: u8) -> Self {
        self.min_assurance_level = level;
        self
    }

    /// Add a required certificate policy
    ///
    /// An exact match: `MediumHardware192` does not satisfy `MediumHardware112`. To accept
    /// every key strength, use [`Self::require_policy_group`]. The policy must be one that
    /// counts, see the [module documentation](self#which-policies-count). Only one path is
    /// judged.
    pub fn require_policy(mut self, policy: DodCertificatePolicy) -> Self {
        self.required_policies.push(policy);
        self
    }

    /// Add a required policy group
    ///
    /// Any policy of the group satisfies it, if it is one that counts, see the
    /// [module documentation](self#which-policies-count). Only one path is judged. If called
    /// more than once, every group is required.
    ///
    /// # Example
    ///
    /// ```
    /// use usg_est_client::dod::{DodChainValidator, DodPolicyGroup, ValidationOptions};
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let options = ValidationOptions::builder()
    ///     .require_policy_group(DodPolicyGroup::MediumHardware)
    ///     .build();
    /// let validator = DodChainValidator::with_options(options)?;
    /// # Ok(())
    /// # }
    /// # example().unwrap();
    /// ```
    pub fn require_policy_group(mut self, group: DodPolicyGroup) -> Self {
        self.required_policy_groups.push(group);
        self
    }

    /// Allow expired certificates (testing only)
    pub fn allow_expired(mut self, allow: bool) -> Self {
        self.allow_expired = allow;
        self
    }

    /// Add a custom trust anchor
    ///
    /// Custom anchors replace the embedded DoD Root CAs.
    pub fn add_trust_anchor(mut self, cert: Certificate) -> Self {
        self.trust_anchors.push(cert);
        self
    }

    /// Add the certificates of a PEM bundle as custom trust anchors
    ///
    /// Custom anchors replace the embedded DoD Root CAs. The bundle must come from a
    /// trusted source, and **every** certificate in it becomes a trust anchor: keep only
    /// the roots. A chain ends at the first anchor, so with an issuing CA in the bundle
    /// nobody checks whether that CA was revoked.
    ///
    /// The input is PEM with `CERTIFICATE` sections. [`load_root_cas_from_pem`] says how to
    /// convert the PKCS#7 files of the DoD.
    ///
    /// # Errors
    ///
    /// As [`load_root_cas_from_pem`]: for example an empty bundle or a malformed
    /// certificate.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use usg_est_client::dod::{DodChainValidator, ValidationOptions};
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let options = ValidationOptions::builder()
    ///     .trust_anchors_pem(&std::fs::read("dod-roots.pem")?)?
    ///     .build();
    /// let validator = DodChainValidator::with_options(options)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn trust_anchors_pem(mut self, pem_data: &[u8]) -> Result<Self> {
        self.trust_anchors.extend(load_root_cas_from_pem(pem_data)?);
        Ok(self)
    }

    /// Build the validation options
    pub fn build(self) -> ValidationOptions {
        ValidationOptions {
            check_revocation: self.check_revocation,
            fail_on_unknown_revocation: self.fail_on_unknown_revocation,
            min_assurance_level: self.min_assurance_level,
            required_policies: self.required_policies,
            required_policy_groups: self.required_policy_groups,
            allow_expired: self.allow_expired,
            trust_anchors: self.trust_anchors,
        }
    }
}

/// Result of certificate chain validation
#[derive(Debug, Clone)]
pub struct ValidationResult {
    /// Whether validation succeeded
    pub valid: bool,

    /// Chain from leaf certificate to root
    pub chain: Vec<Certificate>,

    /// Name of the trust anchor that ends the chain: the friendly name of an embedded root
    /// ("DoD Root CA 3"), or the subject of a custom anchor
    pub root_ca: Option<String>,

    /// DoD certificate policies of the end-entity certificate that count: every CA
    /// certificate below the trust anchor asserts them too, and none maps them
    pub policies: Vec<DodCertificatePolicy>,

    /// Validation warnings (non-fatal issues): limits of the path check, policies that do
    /// not count, and certificates whose revocation status is unknown
    pub warnings: Vec<String>,
}

impl ValidationResult {
    /// Check if the certificate has a specific policy
    pub fn has_policy(&self, policy: &DodCertificatePolicy) -> bool {
        self.policies.contains(policy)
    }

    /// Get the highest assurance level of the policies
    pub fn max_assurance_level(&self) -> u8 {
        self.policies
            .iter()
            .map(|p| p.assurance_level())
            .max()
            .unwrap_or(0)
    }
}

/// Trust anchor with the name that [`ValidationResult::root_ca`] reports
struct TrustAnchor {
    name: String,
    certificate: Certificate,
}

/// DoD certificate chain validator
///
/// The [module documentation](self) says what is checked.
pub struct DodChainValidator {
    /// Trust anchors: the embedded DoD Root CAs or those of the caller
    anchors: Vec<TrustAnchor>,

    /// Path validator with the same anchors
    path_validator: CertificateValidator,

    /// Validation options
    options: ValidationOptions,
}

impl DodChainValidator {
    /// Create a new validator with default options
    ///
    /// Loads embedded DoD Root CAs as trust anchors.
    pub fn new() -> Result<Self> {
        Self::with_options(ValidationOptions::default())
    }

    /// Create a new validator with custom options
    ///
    /// Trust anchors in the options replace the embedded DoD Root CAs.
    ///
    /// # Errors
    ///
    /// Returns an error if there is no usable trust anchor, or if the minimum assurance
    /// level is above 2, which no policy has.
    pub fn with_options(options: ValidationOptions) -> Result<Self> {
        if options.min_assurance_level > MAX_ASSURANCE_LEVEL {
            return Err(EstError::config(format!(
                "Minimum assurance level {} is above {}, the highest level of a DoD policy",
                options.min_assurance_level, MAX_ASSURANCE_LEVEL
            )));
        }

        let anchors: Vec<TrustAnchor> = if options.trust_anchors.is_empty() {
            load_dod_root_cas()?
                .into_iter()
                .map(|root| TrustAnchor {
                    name: root.name,
                    certificate: root.certificate,
                })
                .collect()
        } else {
            options
                .trust_anchors
                .iter()
                .map(|anchor| TrustAnchor {
                    name: format_dn(anchor.tbs_certificate().subject()),
                    certificate: anchor.clone(),
                })
                .collect()
        };

        if anchors.is_empty() {
            return Err(EstError::config("No trust anchor for DoD validation"));
        }

        let path_validator = CertificateValidator::with_config(
            anchors.iter().map(|a| a.certificate.clone()).collect(),
            ValidationConfig {
                allow_expired: options.allow_expired,
                ..Default::default()
            },
        );

        Ok(Self {
            anchors,
            path_validator,
            options,
        })
    }

    /// Validate a certificate chains to a DoD Root CA
    ///
    /// The required policies are judged on the first valid path only. If a CA has several
    /// certificates with different policies, the order of `intermediates` can decide, see
    /// the [module documentation](self#which-policies-count).
    ///
    /// # Arguments
    ///
    /// * `cert` - The end-entity certificate to validate
    /// * `intermediates` - Intermediate certificates in the chain. They are not trusted;
    ///   a root among them has no effect
    ///
    /// # Returns
    ///
    /// Returns `Ok(ValidationResult)` if validation succeeds, or an error
    /// describing why validation failed.
    ///
    /// # Errors
    ///
    /// Also returns an error if the options enable revocation checking, which needs
    /// `validate_async` (feature `revocation`).
    pub fn validate(
        &self,
        cert: &Certificate,
        intermediates: &[Certificate],
    ) -> Result<ValidationResult> {
        let mut result = self.check_path_and_policies(cert, intermediates)?;

        if self.options.check_revocation {
            self.check_revocation(&result.chain)?;
        }

        result.valid = true;
        Ok(result)
    }

    /// Validate a certificate chains to a DoD Root CA (async version with revocation checking)
    ///
    /// Makes the same checks as [`Self::validate`], and checks revocation if the options
    /// enable it, for every certificate below the trust anchor. Requires the `revocation`
    /// feature.
    ///
    /// If [`ValidationOptions::fail_on_unknown_revocation`] is false, a certificate with
    /// the status [`RevocationStatus::Unknown`] is accepted, and
    /// [`ValidationResult::warnings`] names its position in the chain. The checker reports
    /// this status also if a certificate names no usable CRL, or if the CRL could not be
    /// fetched or was refused, unless
    /// [`RevocationConfig::fail_on_unknown`](crate::revocation::RevocationConfig) is set:
    /// then it returns an error, and so does this function.
    ///
    /// OCSP is not supported: with
    /// [`RevocationConfig::enable_ocsp`](crate::revocation::RevocationConfig) every check is
    /// an error. The [`revocation`](crate::revocation) module describes the limits of the
    /// CRL checks and which servers it asks.
    ///
    /// # Arguments
    ///
    /// * `cert` - The end-entity certificate to validate
    /// * `intermediates` - Intermediate certificates in the chain
    /// * `revocation_checker` - Revocation checker for the CRLs; required if the options
    ///   enable revocation checking, otherwise not used
    ///
    /// # Returns
    ///
    /// Returns `Ok(ValidationResult)` if validation succeeds, or an error
    /// describing why validation failed.
    #[cfg(feature = "revocation")]
    pub async fn validate_async(
        &self,
        cert: &Certificate,
        intermediates: &[Certificate],
        revocation_checker: Option<&RevocationChecker>,
    ) -> Result<ValidationResult> {
        let mut result = self.check_path_and_policies(cert, intermediates)?;

        if self.options.check_revocation {
            let unknown = self
                .check_revocation_async(&result.chain, revocation_checker)
                .await?;
            result.warnings.extend(unknown);
        }

        result.valid = true;
        Ok(result)
    }

    /// Check everything except revocation. `valid` of the result is still false.
    fn check_path_and_policies(
        &self,
        cert: &Certificate,
        intermediates: &[Certificate],
    ) -> Result<ValidationResult> {
        // RFC 5280 §6.1: path validation with the signature of every link.
        let path = self.path_validator.validate(cert, intermediates)?;
        if !path.is_valid {
            return Err(EstError::CertificateValidation(path.errors.join("; ")));
        }
        let root_name = self.anchor_name(&path.chain)?;

        let mut warnings = path.warnings;
        if self.options.allow_expired {
            warnings.push("Certificate validity period not checked".to_string());
        }

        let policies = counting_policies(&path.chain)?;
        let counting: HashSet<_> = policies.iter().collect();
        for claimed in extract_dod_policies(cert) {
            if !counting.contains(&claimed) {
                warnings.push(format!(
                    "Certificate policy does not count, a CA certificate in the chain does not \
                     allow it: {}",
                    claimed
                ));
            }
        }
        self.check_policies(&policies)?;

        Ok(ValidationResult {
            valid: false,
            chain: path.chain,
            root_ca: Some(root_name),
            policies,
            warnings,
        })
    }

    /// Name of the trust anchor that is identical to the last certificate of the chain
    fn anchor_name(&self, chain: &[Certificate]) -> Result<String> {
        chain
            .last()
            .and_then(|last| self.anchors.iter().find(|a| a.certificate == *last))
            .map(|anchor| anchor.name.clone())
            .ok_or_else(|| {
                EstError::CertificateValidation(
                    "Certificate chain does not terminate at a trusted DoD Root CA".to_string(),
                )
            })
    }

    /// Check the policies that count against the options
    fn check_policies(&self, policies: &[DodCertificatePolicy]) -> Result<()> {
        // Check minimum assurance level
        let max_level = policies
            .iter()
            .map(|p| p.assurance_level())
            .max()
            .unwrap_or(0);

        if max_level < self.options.min_assurance_level {
            return Err(EstError::CertificateValidation(format!(
                "Certificate assurance level {} is below minimum {}",
                max_level, self.options.min_assurance_level
            )));
        }

        // Check required policies
        for required in &self.options.required_policies {
            if !policies.contains(required) {
                return Err(EstError::CertificateValidation(format!(
                    "Certificate missing required policy: {}",
                    required
                )));
            }
        }

        // Check required policy groups
        for required in &self.options.required_policy_groups {
            if !policies.iter().any(|p| p.group() == Some(*required)) {
                return Err(EstError::CertificateValidation(format!(
                    "Certificate missing required policy group: {}",
                    required
                )));
            }
        }

        Ok(())
    }

    /// Check revocation status for certificates in chain (sync version - limited)
    ///
    /// Note: The sync version cannot perform actual CRL checks (which are async).
    /// Use `validate_async()` with a RevocationChecker for proper revocation validation.
    /// This method returns an error if revocation checking is requested in sync context.
    fn check_revocation(&self, _chain: &[Certificate]) -> Result<()> {
        #[cfg(feature = "revocation")]
        {
            return Err(EstError::operational(
                "Revocation checking requires async context. Use validate_async() instead of validate()",
            ));
        }

        #[cfg(not(feature = "revocation"))]
        {
            return Err(EstError::operational(
                "Revocation checking requires the 'revocation' feature to be enabled",
            ));
        }
    }

    /// Check revocation status for certificates in chain (async version)
    ///
    /// Checks every certificate below the trust anchor with the CRLs that it names.
    /// Requires a RevocationChecker instance for performing the checks. An error of the
    /// checker is returned in soft-fail mode too.
    ///
    /// Returns a warning for each certificate whose status is unknown (soft-fail mode).
    #[cfg(feature = "revocation")]
    async fn check_revocation_async(
        &self,
        chain: &[Certificate],
        revocation_checker: Option<&RevocationChecker>,
    ) -> Result<Vec<String>> {
        let checker = revocation_checker.ok_or_else(|| {
            EstError::operational(
                "Revocation checking is enabled but no RevocationChecker provided",
            )
        })?;

        // Validate chain is not empty before loop
        if chain.is_empty() {
            return Err(EstError::operational("Empty certificate chain"));
        }

        let mut warnings = Vec::new();

        // The path validator limits the length of the chain.
        for (i, (cert, issuer)) in revocation_pairs(chain).enumerate() {
            debug!(
                "Checking revocation for certificate in chain at position {}",
                i
            );

            // Perform revocation check
            let result = checker.check_revocation(cert, issuer).await?;

            // Check the status
            match result.status {
                RevocationStatus::Revoked => {
                    return Err(EstError::CertificateValidation(format!(
                        "Certificate at position {} in chain is revoked",
                        i
                    )));
                }
                RevocationStatus::Valid => {
                    debug!("Certificate at position {} passed revocation check", i);
                }
                RevocationStatus::Unknown => {
                    // Log warnings
                    warn!(
                        "Could not determine revocation status for certificate at position {}",
                        i
                    );
                    if !result.errors.is_empty() {
                        warn!("Revocation check errors: {:?}", result.errors);
                    }

                    // Fail if strict mode is enabled
                    if self.options.fail_on_unknown_revocation {
                        return Err(EstError::CertificateValidation(format!(
                            "Certificate at position {} has unknown revocation status (strict mode enabled)",
                            i
                        )));
                    }
                    // Otherwise, tell the caller but continue (soft-fail mode)
                    warnings.push(format!(
                        "Revocation status of certificate at position {} in chain is unknown",
                        i
                    ));
                }
            }
        }

        Ok(warnings)
    }
}

/// DoD policies of the end entity that every CA certificate below the anchor allows
///
/// `chain` starts with the end entity and ends with the anchor. Of the anchor only
/// inhibitAnyPolicy matters, not its policies and mappings. A chain of one is an end entity
/// that is itself an anchor. The path validator limits the length of the chain.
fn counting_policies(chain: &[Certificate]) -> Result<Vec<DodCertificatePolicy>> {
    let (end_entity, cas, anchor) = match chain {
        [end_entity, cas @ .., anchor] => (end_entity, cas, anchor),
        [end_entity] => (end_entity, [].as_slice(), end_entity),
        [] => return Err(EstError::operational("Empty certificate chain")),
    };

    let mut policies = certificate_policy_oids(end_entity)?;
    // RFC 5937: like the path validator, apply the constraint of the anchor.
    let mut any_policy_allowed = !has_extension(anchor, ID_CE_INHIBIT_ANY_POLICY);
    // From the anchor down, because inhibitAnyPolicy is about the certificates below.
    for ca in cas.iter().rev() {
        // RFC 5280 §6.1.3 (d): what is not in each certificate is not valid for the path.
        let asserted = BTreeSet::from_iter(certificate_policy_oids(ca)?);
        let any_policy = any_policy_allowed && asserted.contains(&ANY_POLICY);
        // §6.1.4 (b): below this CA a mapped policy is no longer valid, and the policy that
        // replaces it means the mapped one. Mapping is not supported, so neither counts.
        let mapped = mapped_policies(ca)?;
        policies.retain(|oid| (any_policy || asserted.contains(oid)) && !mapped.contains(oid));

        // §6.1.4 (j). Stricter than the RFC: applies at once, whatever skipCerts says.
        any_policy_allowed &= !has_extension(ca, ID_CE_INHIBIT_ANY_POLICY);
    }

    Ok(policies.iter().filter_map(parse_dod_policy).collect())
}

/// Policies that the policyMappings extension of a CA certificate names, on either side
fn mapped_policies(ca: &Certificate) -> Result<BTreeSet<ObjectIdentifier>> {
    let mappings = ca
        .tbs_certificate()
        .get_extension::<PolicyMappings>()
        .map_err(|e| {
            EstError::CertificateParsing(format!("Failed to parse policy mappings: {}", e))
        })?;

    Ok(
        mappings.map_or_else(BTreeSet::new, |(_, PolicyMappings(mappings))| {
            mappings
                .iter()
                .flat_map(|m| [m.issuer_domain_policy, m.subject_domain_policy])
                .collect()
        }),
    )
}

/// Whether a certificate has the extension
fn has_extension(cert: &Certificate, oid: ObjectIdentifier) -> bool {
    cert.tbs_certificate()
        .extensions()
        .is_some_and(|extensions| extensions.iter().any(|e| e.extn_id == oid))
}

/// Certificates whose revocation status is checked, each with its issuer
///
/// All but the last one, which is the trust anchor. A self-issued certificate in between,
/// such as a re-keyed CA, is included.
#[cfg(feature = "revocation")]
fn revocation_pairs(chain: &[Certificate]) -> impl Iterator<Item = (&Certificate, &Certificate)> {
    chain.iter().zip(chain.iter().skip(1))
}

/// Format Distinguished Name for display
fn format_dn(name: &x509_cert::name::Name) -> String {
    let mut components = Vec::new();

    const CN: der::asn1::ObjectIdentifier = der::asn1::ObjectIdentifier::new_unwrap("2.5.4.3");
    const O: der::asn1::ObjectIdentifier = der::asn1::ObjectIdentifier::new_unwrap("2.5.4.10");
    const OU: der::asn1::ObjectIdentifier = der::asn1::ObjectIdentifier::new_unwrap("2.5.4.11");
    const C: der::asn1::ObjectIdentifier = der::asn1::ObjectIdentifier::new_unwrap("2.5.4.6");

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

    components.reverse();
    components.join(", ")
}

/// Validate a certificate against the embedded DoD Root CAs
///
/// Convenience function for [`DodChainValidator::validate`] with default options: it
/// requires no DoD policy. Look at the warnings in the result.
pub fn validate_dod_certificate(
    cert: &Certificate,
    intermediates: &[Certificate],
) -> Result<ValidationResult> {
    let validator = DodChainValidator::new()?;
    validator.validate(cert, intermediates)
}

/// Check if a certificate is a DoD certificate
///
/// Returns true if the certificate claims any DoD certificate policy. It reads the extension
/// only and verifies nothing: use [`validate_dod_certificate`] to decide on trust.
pub fn is_dod_certificate(cert: &Certificate) -> bool {
    !extract_dod_policies(cert).is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use const_oid::AssociatedOid;

    #[test]
    fn test_validation_options_default() {
        let options = ValidationOptions::default();
        assert!(!options.check_revocation);
        assert_eq!(options.min_assurance_level, 0);
        assert!(options.required_policies.is_empty());
        assert!(options.required_policy_groups.is_empty());
        assert!(!options.allow_expired);
    }

    #[test]
    fn test_validation_options_builder() {
        let options = ValidationOptions::builder()
            .check_revocation(true)
            .min_assurance_level(2)
            .require_policy(DodCertificatePolicy::MediumHardware112)
            .require_policy_group(DodPolicyGroup::MediumHardware)
            .allow_expired(true)
            .build();

        assert!(options.check_revocation);
        assert_eq!(options.min_assurance_level, 2);
        assert_eq!(options.required_policies.len(), 1);
        assert_eq!(
            options.required_policy_groups,
            [DodPolicyGroup::MediumHardware]
        );
        assert!(options.allow_expired);
    }

    #[test]
    fn test_validation_result_has_policy() {
        let result = ValidationResult {
            valid: true,
            chain: Vec::new(),
            root_ca: Some("DoD Root CA 5".to_string()),
            policies: vec![
                DodCertificatePolicy::MediumHardware112,
                DodCertificatePolicy::Admin,
            ],
            warnings: Vec::new(),
        };

        assert!(result.has_policy(&DodCertificatePolicy::MediumHardware112));
        assert!(result.has_policy(&DodCertificatePolicy::Admin));
        assert!(!result.has_policy(&DodCertificatePolicy::MediumHardware192));
    }

    #[test]
    fn test_validation_result_max_assurance() {
        let result = ValidationResult {
            valid: true,
            chain: Vec::new(),
            root_ca: None,
            policies: vec![
                DodCertificatePolicy::MediumNpe112,      // level 1
                DodCertificatePolicy::MediumHardware112, // level 2
            ],
            warnings: Vec::new(),
        };

        assert_eq!(result.max_assurance_level(), 2);
    }

    #[test]
    fn test_validator_new_uses_embedded_roots() {
        let validator = DodChainValidator::new().unwrap();
        let names: Vec<_> = validator.anchors.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "DoD Root CA 3",
                "DoD Root CA 4",
                "DoD Root CA 5",
                "DoD Root CA 6"
            ]
        );
    }

    // NOTE: Test code uses unwrap() deliberately - test fixtures are known valid

    fn load_test_cert(pem_bytes: &[u8]) -> Certificate {
        use der::Decode;
        use rustls_pki_types::CertificateDer;
        use rustls_pki_types::pem::PemObject;

        let cert_der = CertificateDer::pem_slice_iter(pem_bytes)
            .next()
            .unwrap()
            .unwrap();
        Certificate::from_der(cert_der.as_ref()).unwrap()
    }

    #[test]
    fn test_validation_options_builder_fail_on_unknown_revocation() {
        let options = ValidationOptions::builder()
            .fail_on_unknown_revocation(true)
            .build();
        assert!(options.fail_on_unknown_revocation);
    }

    #[test]
    fn test_validation_options_builder_add_trust_anchor() {
        let cert = load_test_cert(include_bytes!("../../tests/fixtures/certs/ca.pem"));
        let options = ValidationOptions::builder().add_trust_anchor(cert).build();
        assert_eq!(options.trust_anchors.len(), 1);
    }

    #[test]
    fn test_validation_result_max_assurance_empty() {
        let result = ValidationResult {
            valid: true,
            chain: Vec::new(),
            root_ca: None,
            policies: Vec::new(),
            warnings: Vec::new(),
        };
        assert_eq!(result.max_assurance_level(), 0);
    }

    #[test]
    fn test_format_dn_with_cert() {
        let ca = load_test_cert(include_bytes!("../../tests/fixtures/certs/ca.pem"));
        let dn = format_dn(ca.tbs_certificate().subject());
        assert!(dn.contains("CN="));
    }

    #[test]
    fn test_is_dod_certificate_false_for_test_cert() {
        let ca = load_test_cert(include_bytes!("../../tests/fixtures/certs/ca.pem"));
        assert!(!is_dod_certificate(&ca));
    }

    #[test]
    fn test_validator_refuses_self_signed_without_custom_anchors() {
        let ca = load_test_cert(include_bytes!("../../tests/fixtures/certs/ca.pem"));
        let options = ValidationOptions::builder().allow_expired(true).build();
        let validator = DodChainValidator::with_options(options).unwrap();
        assert_refused(validator.validate(&ca, &[]), NOT_AN_ANCHOR);
    }

    #[test]
    fn test_validator_validate_with_custom_trust_anchor() {
        let ca = load_test_cert(include_bytes!("../../tests/fixtures/certs/ca.pem"));
        let client = load_test_cert(include_bytes!("../../tests/fixtures/certs/client.pem"));

        let options = ValidationOptions::builder()
            .add_trust_anchor(ca.clone())
            .allow_expired(true)
            .build();
        let validator = DodChainValidator::with_options(options).unwrap();
        // With and without the anchor among the intermediates.
        for intermediates in [vec![], vec![ca]] {
            let result = validator.validate(&client, &intermediates).unwrap();
            assert!(result.valid);
            assert_eq!(result.chain.len(), 2);
            assert!(
                result
                    .warnings
                    .iter()
                    .any(|w| w.contains("validity period not checked"))
            );
        }
    }

    // -----------------------------------------------------------------------
    // Chains from tests/fixtures/dod/, described in generate.sh there
    // -----------------------------------------------------------------------

    const NOT_AN_ANCHOR: &str = "Self-issued certificate is not a configured trust anchor";
    const NO_ISSUER: &str = "Could not find certificate issuer";
    const EXPIRED: &str = "has expired";

    /// The certificates of one tree.
    struct Tree {
        root_pem: &'static [u8],
        root: Certificate,
        issuing: Certificate,
        leaf: Certificate,
        issuing_plain: Certificate,
        leaf_plain: Certificate,
        leaf_expired: Certificate,
        leaf_foreign_key: Certificate,
        self_signed: Certificate,
        root_copy: Certificate,
        issuing_plain_by_copy: Certificate,
        issuing_plain_tampered: Certificate,
    }

    macro_rules! tree {
        ($dir:literal) => {{
            macro_rules! pem {
                ($name:literal) => {
                    include_bytes!(concat!("../../tests/fixtures/dod/", $dir, "/", $name))
                };
            }
            Tree {
                root_pem: pem!("root.pem"),
                root: load_test_cert(pem!("root.pem")),
                issuing: load_test_cert(pem!("issuing.pem")),
                leaf: load_test_cert(pem!("leaf.pem")),
                issuing_plain: load_test_cert(pem!("issuing-plain.pem")),
                leaf_plain: load_test_cert(pem!("leaf-plain.pem")),
                leaf_expired: load_test_cert(pem!("leaf-expired.pem")),
                leaf_foreign_key: load_test_cert(pem!("leaf-foreign-key.pem")),
                self_signed: load_test_cert(pem!("self-signed.pem")),
                root_copy: load_test_cert(pem!("root-copy.pem")),
                issuing_plain_by_copy: load_test_cert(pem!("issuing-plain-by-copy.pem")),
                issuing_plain_tampered: load_test_cert(pem!("issuing-plain-tampered.pem")),
            }
        }};
    }

    /// RSA 2048 with SHA-256, and P-384 with SHA-384.
    fn trees() -> [Tree; 2] {
        [tree!("rsa2048"), tree!("p384")]
    }

    /// Validator whose only anchor is the root of the tree.
    fn validator_for(tree: &Tree) -> DodChainValidator {
        let options = ValidationOptions::builder()
            .add_trust_anchor(tree.root.clone())
            .build();
        DodChainValidator::with_options(options).unwrap()
    }

    /// The certificate was refused, and this is among the reasons.
    fn assert_refused(result: Result<ValidationResult>, reason: &str) {
        assert!(
            matches!(&result, Err(EstError::CertificateValidation(m)) if m.contains(reason)),
            "expected '{reason}', got {result:?}"
        );
    }

    /// The certificate was refused because the signature at `index` is wrong.
    fn assert_bad_signature(result: Result<ValidationResult>, index: usize) {
        let reason = format!("Signature verification failed for certificate {index}: ");
        assert_refused(result, &reason);
    }

    #[test]
    fn test_chain_accepted() {
        for tree in trees() {
            let result = validator_for(&tree)
                .validate(&tree.leaf_plain, std::slice::from_ref(&tree.issuing_plain))
                .unwrap();
            assert!(result.valid);
            assert_eq!(
                result.chain,
                [
                    tree.leaf_plain.clone(),
                    tree.issuing_plain.clone(),
                    tree.root.clone()
                ]
            );
            assert_eq!(
                result.root_ca,
                Some(format_dn(tree.root.tbs_certificate().subject()))
            );
            assert_eq!(result.policies, [DodCertificatePolicy::MediumNpe112]);
        }
    }

    #[test]
    fn test_chain_with_policy_constraints_accepted() {
        // Collects the failures, so that one tree does not hide the other.
        let failures: Vec<_> = trees()
            .iter()
            .filter_map(|tree| {
                validator_for(tree)
                    .validate(&tree.leaf, std::slice::from_ref(&tree.issuing))
                    .map(|result| assert_eq!(result.chain.len(), 3))
                    .err()
            })
            .collect();
        assert!(failures.is_empty(), "{failures:#?}");
    }

    /// Public issuing CAs of the DoD PKI and the embedded root above each of them.
    fn genuine_issuing_cas() -> [(Certificate, &'static str); 3] {
        [
            (
                load_test_cert(include_bytes!(
                    "../../tests/fixtures/dod/genuine/dod-sw-ca-75.pem"
                )),
                "DoD Root CA 3",
            ),
            (
                load_test_cert(include_bytes!(
                    "../../tests/fixtures/dod/genuine/dod-sw-ca-85.pem"
                )),
                "DoD Root CA 5",
            ),
            (
                load_test_cert(include_bytes!(
                    "../../tests/fixtures/dod/genuine/dod-id-ca-81.pem"
                )),
                "DoD Root CA 6",
            ),
        ]
    }

    #[test]
    fn test_genuine_issuing_cas_accepted() {
        // The issuing CAs expire from 2028 on.
        let options = ValidationOptions::builder().allow_expired(true).build();
        let validator = DodChainValidator::with_options(options).unwrap();
        let failures: Vec<_> = genuine_issuing_cas()
            .into_iter()
            .filter_map(|(issuing_ca, root)| {
                validator
                    .validate(&issuing_ca, &[])
                    .map(|result| {
                        assert_eq!(result.root_ca.as_deref(), Some(root));
                        assert_eq!(result.chain.len(), 2);
                    })
                    .err()
                    .map(|e| (root, e))
            })
            .collect();
        assert!(failures.is_empty(), "{failures:#?}");
    }

    #[test]
    fn test_custom_anchors_replace_embedded_roots() {
        for tree in trees() {
            let options = ValidationOptions::builder()
                .trust_anchors_pem(tree.root_pem)
                .unwrap()
                .allow_expired(true)
                .build();
            let validator = DodChainValidator::with_options(options).unwrap();
            assert_eq!(validator.anchors.len(), 1);

            validator
                .validate(&tree.leaf_plain, std::slice::from_ref(&tree.issuing_plain))
                .unwrap();
            for (issuing_ca, _) in genuine_issuing_cas() {
                assert_refused(validator.validate(&issuing_ca, &[]), NO_ISSUER);
            }
        }
    }

    #[test]
    fn test_trust_anchors_pem_empty_bundle_is_an_error() {
        // An empty list would mean the embedded roots.
        let result = ValidationOptions::builder().trust_anchors_pem(b"");
        assert!(matches!(result, Err(EstError::InvalidPem(_))));
    }

    #[test]
    fn test_other_root_refused() {
        for tree in trees() {
            // The root is no anchor of the default validator, also if it is passed along.
            assert_refused(
                validate_dod_certificate(
                    &tree.leaf_plain,
                    &[tree.issuing_plain.clone(), tree.root.clone()],
                ),
                NOT_AN_ANCHOR,
            );
            assert_refused(
                validate_dod_certificate(
                    &tree.leaf_plain,
                    std::slice::from_ref(&tree.issuing_plain),
                ),
                NO_ISSUER,
            );
        }
    }

    #[test]
    fn test_self_signed_refused() {
        for tree in trees() {
            let validator = validator_for(&tree);
            for intermediates in [
                vec![],
                vec![tree.root.clone()],
                vec![tree.self_signed.clone()],
            ] {
                assert_refused(
                    validator.validate(&tree.self_signed, &intermediates),
                    NOT_AN_ANCHOR,
                );
            }
            assert_refused(
                validate_dod_certificate(&tree.self_signed, &[]),
                NOT_AN_ANCHOR,
            );
        }
    }

    #[test]
    fn test_foreign_key_leaf_refused() {
        for tree in trees() {
            let validator = validator_for(&tree);
            for intermediates in [
                vec![tree.issuing_plain.clone()],
                vec![tree.issuing_plain.clone(), tree.root.clone()],
            ] {
                assert_bad_signature(
                    validator.validate(&tree.leaf_foreign_key, &intermediates),
                    0,
                );
            }
        }
    }

    #[test]
    fn test_copy_of_anchor_refused() {
        for tree in trees() {
            // Same name and serial number as the anchor, but not the same certificate.
            assert_eq!(
                tree.root_copy.tbs_certificate().serial_number(),
                tree.root.tbs_certificate().serial_number()
            );
            let validator = validator_for(&tree);
            assert_refused(validator.validate(&tree.root_copy, &[]), NOT_AN_ANCHOR);
            assert_bad_signature(
                validator.validate(
                    &tree.leaf_plain,
                    &[tree.issuing_plain_by_copy.clone(), tree.root_copy.clone()],
                ),
                1,
            );
        }
    }

    #[test]
    fn test_tampered_intermediate_refused() {
        for tree in trees() {
            assert_bad_signature(
                validator_for(&tree).validate(
                    &tree.leaf_plain,
                    std::slice::from_ref(&tree.issuing_plain_tampered),
                ),
                1,
            );
        }
    }

    #[test]
    fn test_expired_leaf() {
        for tree in trees() {
            let intermediates = [tree.issuing_plain.clone()];
            assert_refused(
                validator_for(&tree).validate(&tree.leaf_expired, &intermediates),
                EXPIRED,
            );

            // allow_expired turns off the dates, not the signatures.
            let options = ValidationOptions::builder()
                .add_trust_anchor(tree.root.clone())
                .allow_expired(true)
                .build();
            let validator = DodChainValidator::with_options(options).unwrap();
            validator
                .validate(&tree.leaf_expired, &intermediates)
                .unwrap();
            assert_bad_signature(
                validator.validate(&tree.leaf_foreign_key, &intermediates),
                0,
            );
        }
    }

    #[test]
    fn test_policy_options() {
        for tree in trees() {
            let intermediates = [tree.issuing_plain.clone()];
            let validate = |options: ValidationOptionsBuilder| {
                let options = options.add_trust_anchor(tree.root.clone()).build();
                DodChainValidator::with_options(options)
                    .unwrap()
                    .validate(&tree.leaf_plain, &intermediates)
            };

            validate(
                ValidationOptions::builder()
                    .min_assurance_level(1)
                    .require_policy(DodCertificatePolicy::MediumNpe112),
            )
            .unwrap();
            assert_refused(
                validate(ValidationOptions::builder().min_assurance_level(2)),
                "Certificate assurance level 1 is below minimum 2",
            );
            assert_refused(
                validate(
                    ValidationOptions::builder()
                        .require_policy(DodCertificatePolicy::MediumHardware112),
                ),
                &format!(
                    "Certificate missing required policy: {}",
                    DodCertificatePolicy::MediumHardware112
                ),
            );
        }
    }

    /// Validates a chain of tests/fixtures/dod/policies/, whose CAs require no explicit
    /// policy, so that only the rules of this module decide about the policies.
    fn validate_policies(
        name: &str,
        options: ValidationOptionsBuilder,
    ) -> Result<ValidationResult> {
        let read = |name: &str| {
            let root = env!("CARGO_MANIFEST_DIR");
            let path = format!("{root}/tests/fixtures/dod/policies/{name}.pem");
            load_root_cas_from_pem(&std::fs::read(path).unwrap()).unwrap()
        };
        let chain = read(name);
        // Each chain names only one of the roots.
        let options = ["root", "root-inhibits-any-policy"]
            .iter()
            .fold(options, |options, root| {
                options.add_trust_anchor(read(root).remove(0))
            })
            .build();
        DodChainValidator::with_options(options)?.validate(&chain[0], &chain[1..])
    }

    #[test]
    fn test_hardware_requirement() {
        // (chain, satisfies the Medium Hardware group, assurance level)
        for (name, hardware_group, level) in [
            // Medium-2048 is a software policy, and deprecated like 19.
            ("leaf-18", false, 0),
            ("leaf-19", false, 0),
            ("leaf-36", false, 1),
            ("leaf-39", false, 1),
            ("leaf-42", true, 2),
            ("leaf-43", true, 2),
            ("leaf-44", true, 2),
            // Admin has the requirements of Medium Hardware, but is no policy of the group.
            ("leaf-59", false, 2),
            ("leaf-none", false, 0),
            ("leaf-any", false, 0),
        ] {
            // The path itself is right in every case.
            let result = validate_policies(name, ValidationOptions::builder()).unwrap();
            assert_eq!(result.max_assurance_level(), level, "{name}");
            assert!(result.warnings.is_empty(), "{name}: {:?}", result.warnings);

            let required =
                ValidationOptions::builder().require_policy_group(DodPolicyGroup::MediumHardware);
            let result = validate_policies(name, required);
            if hardware_group {
                assert!(result.unwrap().valid, "{name}");
            } else {
                assert_refused(
                    result,
                    "Certificate missing required policy group: DoD Medium Hardware",
                );
            }

            for min_level in 0..=2 {
                let required = ValidationOptions::builder().min_assurance_level(min_level);
                let result = validate_policies(name, required);
                if min_level <= level {
                    assert!(result.unwrap().valid, "{name}");
                } else {
                    let reason =
                        format!("Certificate assurance level {level} is below minimum {min_level}");
                    assert_refused(result, &reason);
                }
            }
        }
    }

    #[test]
    fn test_required_policy_is_an_exact_match() {
        let require = |policy| ValidationOptions::builder().require_policy(policy);
        validate_policies("leaf-43", require(DodCertificatePolicy::MediumHardware128)).unwrap();
        for other in [
            DodCertificatePolicy::MediumHardware112,
            DodCertificatePolicy::MediumHardware192,
        ] {
            assert_refused(
                validate_policies("leaf-43", require(other)),
                "Certificate missing required policy: DoD Medium Hardware-",
            );
        }
    }

    #[test]
    fn test_warnings_of_the_path_check_are_passed_on() {
        let read = |name: &str| {
            let root = env!("CARGO_MANIFEST_DIR");
            let path = format!("{root}/tests/fixtures/checks/p256/{name}.pem");
            load_test_cert(&std::fs::read(path).unwrap())
        };
        let options = ValidationOptions::builder()
            .add_trust_anchor(read("root"))
            .build();
        let result = DodChainValidator::with_options(options)
            .unwrap()
            .validate(&read("plain-critical"), &[read("plain")])
            .unwrap();
        assert!(
            result
                .warnings
                .iter()
                .any(|w| w.contains("critical extended key usage")),
            "{:?}",
            result.warnings
        );
    }

    #[test]
    fn test_every_required_group_counts() {
        for name in ["leaf-36", "leaf-42"] {
            let options = ValidationOptions::builder()
                .require_policy_group(DodPolicyGroup::MediumNpe)
                .require_policy_group(DodPolicyGroup::MediumHardware);
            assert_refused(
                validate_policies(name, options),
                "Certificate missing required policy group",
            );
        }
    }

    #[test]
    fn test_policy_counts_only_if_every_ca_asserts_it() {
        use DodCertificatePolicy as P;

        const NOT_COUNTED: &str = "Certificate policy does not count";
        // (chain, policies that count, policies that do not)
        let cases: [(&str, &[P], &[P]); 9] = [
            (
                "exceeds-issuer",
                &[P::MediumNpe112],
                &[P::MediumHardware112],
            ),
            (
                "exceeds-upper-ca",
                &[P::MediumNpe112],
                &[P::MediumHardware112],
            ),
            ("issuer-without-policies", &[], &[P::MediumNpe112]),
            ("any-policy", &[P::MediumHardware112], &[]),
            ("any-policy-inhibited", &[], &[P::MediumHardware112]),
            // Both sides of the mapping, and .36, which no mapping names
            (
                "mapped",
                &[P::MediumNpe112],
                &[P::Medium112, P::MediumHardware112],
            ),
            (
                "mapped-by-upper-ca",
                &[P::MediumNpe112],
                &[P::Medium112, P::MediumHardware112],
            ),
            (
                "any-policy-mapped",
                &[P::MediumNpe112],
                &[P::Medium112, P::MediumHardware112],
            ),
            ("any-policy-root-inhibited", &[], &[P::MediumHardware112]),
        ];
        for (name, counting, not_counting) in cases {
            // Without a requirement the chain is accepted, with a warning.
            let result = validate_policies(name, ValidationOptions::builder()).unwrap();
            assert_eq!(result.policies, counting, "{name}");
            let warnings: Vec<_> = result
                .warnings
                .iter()
                .filter(|w| w.contains(NOT_COUNTED))
                .collect();
            assert_eq!(warnings.len(), not_counting.len(), "{name}");

            for policy in counting {
                let options = ValidationOptions::builder()
                    .require_policy(policy.clone())
                    .require_policy_group(policy.group().unwrap())
                    .min_assurance_level(policy.assurance_level());
                assert!(validate_policies(name, options).unwrap().valid, "{name}");
            }
            for (policy, warning) in not_counting.iter().zip(warnings) {
                assert!(warning.ends_with(&policy.to_string()), "{name}: {warning}");
                let options = ValidationOptions::builder().require_policy(policy.clone());
                assert_refused(
                    validate_policies(name, options),
                    &format!("Certificate missing required policy: {policy}"),
                );
                let group = policy.group().unwrap();
                let options = ValidationOptions::builder().require_policy_group(group);
                assert_refused(
                    validate_policies(name, options),
                    &format!("Certificate missing required policy group: {group}"),
                );
                // Another policy may have the level.
                let level = policy.assurance_level();
                if level > result.max_assurance_level() {
                    let options = ValidationOptions::builder().min_assurance_level(level);
                    assert_refused(validate_policies(name, options), "is below minimum");
                }
            }
        }
    }

    #[test]
    fn test_counting_policies_of_short_chains() {
        let tree = &trees()[0];
        // The end entity is itself the anchor.
        assert_eq!(
            counting_policies(std::slice::from_ref(&tree.leaf)).unwrap(),
            [DodCertificatePolicy::MediumNpe112]
        );
        // The root has no policies, which does not matter.
        assert_eq!(
            counting_policies(&[tree.issuing.clone(), tree.root.clone()]).unwrap(),
            [
                DodCertificatePolicy::MediumNpe112,
                DodCertificatePolicy::MediumHardware112
            ]
        );
        assert!(counting_policies(&[]).is_err());
    }

    #[test]
    fn test_undecodable_policy_mappings_are_an_error() {
        use der::{Decode, Encode};

        let mut chain = load_root_cas_from_pem(include_bytes!(
            "../../tests/fixtures/dod/policies/mapped.pem"
        ))
        .unwrap();
        let root = include_bytes!("../../tests/fixtures/dod/policies/root.pem");
        chain.push(load_test_cert(root));
        assert_eq!(counting_policies(&chain).unwrap().len(), 1);

        // The first OID of the mapping (after its extension ID and three headers) becomes
        // an INTEGER. The signature does not matter here.
        let mut der_bytes = chain[1].to_der().unwrap();
        let id = PolicyMappings::OID.to_der().unwrap();
        let start = der_bytes.windows(id.len()).position(|w| w == id).unwrap() + id.len();
        let tag = der_bytes[start..].iter().position(|b| *b == 0x06).unwrap();
        der_bytes[start + tag] = 0x02;
        chain[1] = Certificate::from_der(&der_bytes).unwrap();
        let err = counting_policies(&chain).unwrap_err();
        assert!(
            matches!(&err, EstError::CertificateParsing(m) if m.contains("policy mappings")),
            "{err}"
        );
    }

    #[test]
    fn test_policies_of_genuine_issuing_cas_count() {
        let options = ValidationOptions::builder()
            .allow_expired(true)
            .require_policy(DodCertificatePolicy::Admin)
            .require_policy_group(DodPolicyGroup::MediumNpe)
            .require_policy_group(DodPolicyGroup::MediumSoftware)
            .require_policy_group(DodPolicyGroup::MediumHardware)
            .min_assurance_level(2)
            .build();
        let validator = DodChainValidator::with_options(options).unwrap();
        for (issuing_ca, _) in genuine_issuing_cas() {
            let result = validator.validate(&issuing_ca, &[]).unwrap();
            assert_eq!(result.policies, extract_dod_policies(&issuing_ca));
        }
    }

    #[test]
    fn test_assurance_level_that_no_policy_has_is_refused() {
        for level in [3, u8::MAX] {
            let options = ValidationOptions::builder()
                .min_assurance_level(level)
                .build();
            let result = DodChainValidator::with_options(options).map(|_| ());
            assert!(
                matches!(&result, Err(EstError::Config(m)) if m.contains("above 2")),
                "{result:?}"
            );
        }
    }

    #[test]
    fn test_certificate_without_policy() {
        let ca = load_test_cert(include_bytes!("../../tests/fixtures/certs/ca.pem"));
        let client = load_test_cert(include_bytes!("../../tests/fixtures/certs/client.pem"));
        let validate = |options: ValidationOptionsBuilder| {
            DodChainValidator::with_options(options.add_trust_anchor(ca.clone()).build())
                .unwrap()
                .validate(&client, &[])
        };

        let result = validate(ValidationOptions::builder()).unwrap();
        assert!(result.policies.is_empty());
        assert_refused(
            validate(ValidationOptions::builder().min_assurance_level(1)),
            "Certificate assurance level 0 is below minimum 1",
        );
        assert_refused(
            validate(
                ValidationOptions::builder().require_policy(DodCertificatePolicy::MediumNpe112),
            ),
            "Certificate missing required policy",
        );
    }

    #[test]
    fn test_every_required_policy_counts() {
        for tree in trees() {
            for required in [
                [
                    DodCertificatePolicy::MediumNpe112,
                    DodCertificatePolicy::MediumHardware112,
                ],
                [
                    DodCertificatePolicy::MediumHardware112,
                    DodCertificatePolicy::MediumNpe112,
                ],
            ] {
                let mut options = ValidationOptions::builder().add_trust_anchor(tree.root.clone());
                for policy in required {
                    options = options.require_policy(policy);
                }
                let result = DodChainValidator::with_options(options.build())
                    .unwrap()
                    .validate(&tree.leaf_plain, std::slice::from_ref(&tree.issuing_plain));
                assert_refused(result, "Certificate missing required policy");
            }
        }
    }

    #[test]
    fn test_anchor_that_is_not_the_root() {
        for tree in trees() {
            // The leaf itself is the anchor: a chain of one.
            let options = ValidationOptions::builder()
                .add_trust_anchor(tree.leaf_plain.clone())
                .build();
            let validator = DodChainValidator::with_options(options).unwrap();
            let result = validator.validate(&tree.leaf_plain, &[]).unwrap();
            assert_eq!(result.chain, std::slice::from_ref(&tree.leaf_plain));
            // It vouches for no other certificate.
            let intermediates = [tree.issuing_plain.clone(), tree.root.clone()];
            assert_bad_signature(
                validator.validate(&tree.leaf_foreign_key, &intermediates),
                0,
            );

            // The issuing CA is the anchor: the chain ends there, not at the root.
            let options = ValidationOptions::builder()
                .add_trust_anchor(tree.issuing_plain.clone())
                .build();
            let validator = DodChainValidator::with_options(options).unwrap();
            let result = validator
                .validate(&tree.leaf_plain, &intermediates)
                .unwrap();
            assert_eq!(
                result.chain,
                [tree.leaf_plain.clone(), tree.issuing_plain.clone()]
            );
            assert_bad_signature(validator.validate(&tree.leaf_foreign_key, &[]), 0);
        }
    }

    #[test]
    fn test_root_ca_names_the_anchor_that_ends_the_chain() {
        let trees = trees();
        let options = trees
            .iter()
            .fold(ValidationOptions::builder(), |options, tree| {
                options.add_trust_anchor(tree.root.clone())
            })
            .build();
        let validator = DodChainValidator::with_options(options).unwrap();
        for tree in &trees {
            let result = validator
                .validate(&tree.leaf_plain, std::slice::from_ref(&tree.issuing_plain))
                .unwrap();
            assert_eq!(
                result.root_ca,
                Some(format_dn(tree.root.tbs_certificate().subject()))
            );
        }
    }

    #[test]
    fn test_anchor_is_preferred_to_its_copy() {
        for tree in trees() {
            for intermediates in [
                [tree.root_copy.clone(), tree.issuing_plain.clone()],
                [tree.issuing_plain.clone(), tree.root_copy.clone()],
            ] {
                let result = validator_for(&tree)
                    .validate(&tree.leaf_plain, &intermediates)
                    .unwrap();
                assert_eq!(result.chain.last(), Some(&tree.root));
            }
        }
    }

    #[test]
    fn test_embedded_root_is_no_anchor_beside_custom_ones() {
        let roots = load_dod_root_cas().unwrap();
        for tree in trees() {
            let options = ValidationOptions::builder()
                .add_trust_anchor(tree.root.clone())
                .allow_expired(true)
                .build();
            let validator = DodChainValidator::with_options(options).unwrap();
            for root in &roots {
                assert_refused(validator.validate(&root.certificate, &[]), NOT_AN_ANCHOR);
            }
            let all: Vec<_> = roots.iter().map(|r| r.certificate.clone()).collect();
            for (issuing_ca, _) in genuine_issuing_cas() {
                assert_refused(validator.validate(&issuing_ca, &all), NOT_AN_ANCHOR);
            }
        }
    }

    /// Known-answer test for the signatures only. Other reasons to refuse the genuine
    /// certificates are the subject of `test_genuine_issuing_cas_accepted`.
    #[test]
    fn test_genuine_signatures() {
        use der::{Decode, Encode};

        let options = ValidationOptions::builder().allow_expired(true).build();
        let validator = DodChainValidator::with_options(options).unwrap();
        for (issuing_ca, root) in genuine_issuing_cas() {
            if let Err(e) = validator.validate(&issuing_ca, &[]) {
                let message = e.to_string();
                for reason in ["Signature verification failed", NO_ISSUER, NOT_AN_ANCHOR] {
                    assert!(!message.contains(reason), "{root}: {message}");
                }
            }

            // One changed bit in the serial number.
            let mut der_bytes = issuing_ca.to_der().unwrap();
            let serial = issuing_ca.tbs_certificate().serial_number().as_bytes();
            let start = der_bytes
                .windows(serial.len())
                .position(|window| window == serial)
                .unwrap();
            der_bytes[start + serial.len() - 1] ^= 1;
            let changed = Certificate::from_der(&der_bytes).unwrap();
            assert_ne!(changed, issuing_ca);
            assert_bad_signature(validator.validate(&changed, &[]), 0);
        }
    }

    // P-256 with SHA-256, and the limits of the path: tests/fixtures/dod/p256/

    macro_rules! p256 {
        ($name:literal) => {
            load_root_cas_from_pem(include_bytes!(concat!(
                "../../tests/fixtures/dod/p256/",
                $name
            )))
            .unwrap()
        };
    }

    /// Validator whose only anchor is the P-256 root.
    fn p256_validator(allow_expired: bool) -> DodChainValidator {
        let options = ValidationOptions::builder()
            .add_trust_anchor(p256!("root.pem").remove(0))
            .allow_expired(allow_expired)
            .build();
        DodChainValidator::with_options(options).unwrap()
    }

    #[test]
    fn test_chain_length_limit() {
        let cas = p256!("cas.pem");
        assert_eq!(cas.len(), 9);
        let result = p256_validator(false)
            .validate(&p256!("leaf-10.pem")[0], &cas)
            .unwrap();
        assert_eq!(result.chain.len(), 10);

        // One more CA. Every signature is right.
        assert_refused(
            p256_validator(false).validate(&p256!("leaf-11.pem")[0], &cas),
            "Certificate chain too long (11 > 10)",
        );
    }

    #[test]
    fn test_loop_of_intermediates_refused() {
        assert_refused(
            p256_validator(false).validate(&p256!("leaf-loop.pem")[0], &p256!("loop-cas.pem")),
            "Certificate chain too long",
        );
    }

    #[test]
    fn test_issuer_without_ca_flag_refused() {
        let mut intermediates = p256!("cas.pem");
        intermediates.extend(p256!("leaf-10.pem"));
        assert_refused(
            p256_validator(false).validate(&p256!("leaf-below-leaf.pem")[0], &intermediates),
            "Certificate 1 basic constraints: ",
        );
    }

    #[test]
    fn test_expired_intermediate() {
        let leaf = p256!("leaf-below-expired.pem");
        let intermediates = p256!("issuing-expired.pem");
        assert_refused(
            p256_validator(false).validate(&leaf[0], &intermediates),
            EXPIRED,
        );
        p256_validator(true)
            .validate(&leaf[0], &intermediates)
            .unwrap();
    }

    /// Every result of `validate`, right or wrong, is also the result of `validate_async`.
    #[cfg(feature = "revocation")]
    #[tokio::test]
    async fn test_sync_and_async_agree() {
        for tree in trees() {
            let certificates = [
                &tree.root,
                &tree.issuing,
                &tree.leaf,
                &tree.issuing_plain,
                &tree.leaf_plain,
                &tree.leaf_expired,
                &tree.leaf_foreign_key,
                &tree.self_signed,
                &tree.root_copy,
                &tree.issuing_plain_by_copy,
                &tree.issuing_plain_tampered,
            ];
            let bundles = [
                vec![],
                vec![tree.issuing_plain.clone(), tree.issuing.clone()],
                vec![tree.issuing_plain_tampered.clone()],
                vec![tree.issuing_plain_by_copy.clone(), tree.root_copy.clone()],
            ];
            for options in [
                ValidationOptions::builder(),
                ValidationOptions::builder().allow_expired(true),
                ValidationOptions::builder().min_assurance_level(2),
                ValidationOptions::builder()
                    .require_policy(DodCertificatePolicy::MediumHardware112),
            ] {
                let options = options.add_trust_anchor(tree.root.clone()).build();
                let validator = DodChainValidator::with_options(options).unwrap();
                for certificate in certificates {
                    for bundle in &bundles {
                        let sync = validator.validate(certificate, bundle);
                        let asynchronous =
                            validator.validate_async(certificate, bundle, None).await;
                        assert_eq!(format!("{sync:?}"), format!("{asynchronous:?}"));
                    }
                }
            }
        }
    }

    #[test]
    fn test_sync_validation_with_revocation_is_an_error() {
        for tree in trees() {
            let options = ValidationOptions::builder()
                .add_trust_anchor(tree.root.clone())
                .check_revocation(true)
                .build();
            let result = DodChainValidator::with_options(options)
                .unwrap()
                .validate(&tree.leaf_plain, std::slice::from_ref(&tree.issuing_plain));
            assert!(
                matches!(&result, Err(EstError::NotSupported(m)) if m.contains("requires")),
                "{result:?}"
            );
        }
    }

    #[cfg(feature = "revocation")]
    #[tokio::test]
    async fn test_validate_async_makes_the_same_checks() {
        for tree in trees() {
            let validator = validator_for(&tree);
            let genuine = [tree.issuing_plain.clone()];
            let tampered = [tree.issuing_plain_tampered.clone()];
            let by_copy = [tree.issuing_plain_by_copy.clone(), tree.root_copy.clone()];

            let result = validator
                .validate_async(&tree.leaf_plain, &genuine, None)
                .await
                .unwrap();
            assert!(result.valid);
            assert_eq!(result.chain.len(), 3);

            let result = validator.validate_async(&tree.self_signed, &[], None).await;
            assert_refused(result, NOT_AN_ANCHOR);
            let result = validator.validate_async(&tree.root_copy, &[], None).await;
            assert_refused(result, NOT_AN_ANCHOR);
            let result = validator
                .validate_async(&tree.leaf_foreign_key, &genuine, None)
                .await;
            assert_bad_signature(result, 0);
            for intermediates in [tampered.as_slice(), by_copy.as_slice()] {
                let result = validator
                    .validate_async(&tree.leaf_plain, intermediates, None)
                    .await;
                assert_bad_signature(result, 1);
            }
        }
    }

    #[cfg(feature = "revocation")]
    #[tokio::test]
    async fn test_validate_async_needs_a_revocation_checker() {
        for tree in trees() {
            let options = ValidationOptions::builder()
                .add_trust_anchor(tree.root.clone())
                .check_revocation(true)
                .build();
            let validator = DodChainValidator::with_options(options).unwrap();
            let intermediates = [tree.issuing_plain.clone()];
            let result = validator
                .validate_async(&tree.leaf_plain, &intermediates, None)
                .await;
            assert!(
                matches!(&result, Err(EstError::NotSupported(m)) if m.contains("no RevocationChecker")),
                "{result:?}"
            );
        }
    }

    #[cfg(feature = "revocation")]
    #[test]
    fn test_revocation_pairs_are_all_but_the_anchor() {
        for tree in trees() {
            // root_copy stands for a re-keyed CA: self-issued, but not the anchor.
            let chain = [
                tree.leaf_plain.clone(),
                tree.issuing_plain.clone(),
                tree.root_copy.clone(),
                tree.root.clone(),
            ];
            let pairs: Vec<_> = revocation_pairs(&chain).collect();
            assert_eq!(
                pairs,
                [
                    (&chain[0], &chain[1]),
                    (&chain[1], &chain[2]),
                    (&chain[2], &chain[3]),
                ]
            );
            assert_eq!(revocation_pairs(&chain[3..]).count(), 0);
        }
    }

    /// Needs no network: the fixtures name no CRL, so their status is unknown.
    #[cfg(feature = "revocation")]
    #[tokio::test]
    async fn test_soft_mode_covers_only_the_unknown_status() {
        use crate::revocation::RevocationConfig;

        for tree in trees() {
            let intermediates = [tree.issuing_plain.clone()];
            // (checker fails on unknown, validator fails on unknown)
            for (checker_strict, validator_strict) in [(false, false), (false, true), (true, false)]
            {
                let checker = RevocationChecker::new(
                    RevocationConfig::builder()
                        .enable_crl(true)
                        .enable_ocsp(false)
                        .fail_on_unknown(checker_strict)
                        .build(),
                );
                let options = ValidationOptions::builder()
                    .add_trust_anchor(tree.root.clone())
                    .check_revocation(true)
                    .fail_on_unknown_revocation(validator_strict)
                    .build();
                let result = DodChainValidator::with_options(options)
                    .unwrap()
                    .validate_async(&tree.leaf_plain, &intermediates, Some(&checker))
                    .await;

                if validator_strict {
                    assert_refused(result, "unknown revocation status");
                } else if checker_strict {
                    // An error of the checker, which the soft mode does not cover.
                    assert!(
                        matches!(&result, Err(EstError::NotSupported(m)) if m.contains("could not be determined")),
                        "{result:?}"
                    );
                } else {
                    // Accepted, but the caller can see that nothing was established.
                    let result = result.unwrap();
                    assert!(result.valid);
                    for position in 0..2 {
                        let warning = format!(
                            "Revocation status of certificate at position {position} in chain is unknown"
                        );
                        assert!(result.warnings.contains(&warning), "{:?}", result.warnings);
                    }
                }
            }
        }
    }

    /// The path is not checked here: the port in the leaf is changed after signing.
    #[cfg(feature = "revocation")]
    #[tokio::test]
    async fn test_revoked_certificate_refused() {
        use crate::revocation::RevocationConfig;
        use der::Decode;
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers};

        for kind in ["rsa", "p256"] {
            let read = |name: &str| {
                let root = env!("CARGO_MANIFEST_DIR");
                std::fs::read(format!("{root}/tests/fixtures/partition/{kind}/{name}.pem")).unwrap()
            };
            let ca = load_test_cert(&read("ca"));
            for (crl, revoked) in [("full-listed", true), ("full-unlisted", false)] {
                let server = MockServer::start().await;
                Mock::given(matchers::method("GET"))
                    .respond_with(ResponseTemplate::new(200).set_body_bytes(read(crl)))
                    .expect(1)
                    .mount(&server)
                    .await;
                let (_, mut leaf) = der::pem::decode_vec(&read("leaf")).unwrap();
                let port = format!(":{:05}", server.address().port());
                while let Some(at) = leaf.windows(6).position(|w| w == b":99999") {
                    leaf[at..at + 6].copy_from_slice(port.as_bytes());
                }
                let chain = [Certificate::from_der(&leaf).unwrap(), ca.clone()];

                let checker = RevocationChecker::new(
                    RevocationConfig::builder()
                        .enable_crl(true)
                        .enable_ocsp(false)
                        .allowed_hosts(["127.0.0.1"])
                        .build(),
                );
                // Soft mode, which must not cover a revoked certificate.
                let options = ValidationOptions::builder()
                    .add_trust_anchor(ca.clone())
                    .check_revocation(true)
                    .build();
                let result = DodChainValidator::with_options(options)
                    .unwrap()
                    .check_revocation_async(&chain, Some(&checker))
                    .await;
                if revoked {
                    assert!(
                        matches!(&result, Err(EstError::CertificateValidation(m)) if m.contains("position 0 in chain is revoked")),
                        "{result:?}"
                    );
                } else {
                    assert!(result.unwrap().is_empty());
                }
                server.verify().await;
            }
        }
    }
}
