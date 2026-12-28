// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 U.S. Federal Government (in countries where recognized)

//! DoD Certificate Policies
//!
//! This module names the certificate policies of the DoD PKI and reads them from
//! certificates. Reading verifies nothing:
//! [`DodChainValidator`](crate::dod::DodChainValidator) decides which policies count.
//!
//! # Policy OIDs
//!
//! Source: DoD X.509 Certificate Policy, version 11 of 15 December 2025, section 1.2
//! (called "the CP" below). All OIDs are under the arc **2.16.840.1.101.2.1.11**. The
//! number at the end of a name is the security strength in bits.
//!
//! | Name in the CP | Last arc | Variant | Group | Level |
//! |----------------|----------|---------|-------|-------|
//! | `peerInterop` | 31 | `PeerInterop` | - | 0 |
//! | `mediumNPE-112`, `-128`, `-192` | 36, 37, 38 | `MediumNpe112`, `128`, `192` | Medium NPE | 1 |
//! | `medium-112`, `-128`, `-192` | 39, 40, 41 | `Medium112`, `128`, `192` | Medium Software | 1 |
//! | `mediumHardware-112`, `-128`, `-192` | 42, 43, 44 | `MediumHardware112`, `128`, `192` | Medium Hardware | 2 |
//! | `admin` | 59 | `Admin` | - | 2 |
//! | `internalNPE-112`, `-128`, `-192` | 60, 61, 62 | `InternalNpe112`, `128`, `192` | Internal NPE | 0 |
//!
//! NPE means non-person entity: a device or service.
//!
//! These are deprecated. They are recognised for display, and satisfy no group and no
//! assurance level:
//!
//! | Name in the CP | Last arc | Variant |
//! |----------------|----------|---------|
//! | `medium` | 5 | `LegacyMedium` |
//! | `mediumHardware` | 9 | `LegacyMediumHardware` |
//! | `PIV-Auth` | 10 | `LegacyPivAuth` |
//! | `mediumNPE` | 17 | `LegacyMediumNpe` |
//! | `medium-2048` | 18 | `LegacyMedium2048` |
//! | `mediumHardware-2048` | 19 | `LegacyMediumHardware2048` |
//! | `PIV-Auth-2048` | 20 | `LegacyPivAuth2048` |
//!
//! A policy does not say what a key may be used for. That is in the key usage and
//! extended key usage extensions of the certificate.
//!
//! # Example
//!
//! ```no_run
//! use usg_est_client::dod::{DodPolicyGroup, extract_dod_policies};
//! # use x509_cert::Certificate;
//!
//! # fn example(cert: &Certificate) {
//! for policy in extract_dod_policies(cert) {
//!     println!("The certificate claims: {policy}");
//!     if policy.group() == Some(DodPolicyGroup::MediumHardware) {
//!         println!("  a Medium Hardware policy");
//!     }
//! }
//! # }
//! ```
//!
//! # References
//!
//! - DoD X.509 Certificate Policy, version 11, published on the
//!   [DoD Cyber Exchange](https://public.cyber.mil/pki-pke/)
//! - [RFC 5280](https://tools.ietf.org/html/rfc5280) Section 4.2.1.4 - Certificate Policies

use crate::error::{EstError, Result};
use const_oid::ObjectIdentifier;
use x509_cert::Certificate;
use x509_cert::ext::pkix::CertificatePolicies;

/// DoD Certificate Policy arc (2.16.840.1.101.2.1.11)
pub const DOD_POLICY_ARC: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.2.1.11");

/// `peerInterop` (only in cross-certificates)
pub const DOD_PEER_INTEROP: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.2.1.11.31");

/// `mediumNPE-112`
pub const DOD_MEDIUM_NPE_112: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.2.1.11.36");

/// `mediumNPE-128`
pub const DOD_MEDIUM_NPE_128: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.2.1.11.37");

/// `mediumNPE-192`
pub const DOD_MEDIUM_NPE_192: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.2.1.11.38");

/// `medium-112`
pub const DOD_MEDIUM_112: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.2.1.11.39");

/// `medium-128`
pub const DOD_MEDIUM_128: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.2.1.11.40");

/// `medium-192`
pub const DOD_MEDIUM_192: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.2.1.11.41");

/// `mediumHardware-112`
pub const DOD_MEDIUM_HARDWARE_112: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.2.1.11.42");

/// `mediumHardware-128`
pub const DOD_MEDIUM_HARDWARE_128: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.2.1.11.43");

/// `mediumHardware-192`
pub const DOD_MEDIUM_HARDWARE_192: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.2.1.11.44");

/// `admin` (system administrators, with the requirements of Medium Hardware)
pub const DOD_ADMIN: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.2.1.11.59");

/// `internalNPE-112`
pub const DOD_INTERNAL_NPE_112: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.2.1.11.60");

/// `internalNPE-128`
pub const DOD_INTERNAL_NPE_128: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.2.1.11.61");

/// `internalNPE-192`
pub const DOD_INTERNAL_NPE_192: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.2.1.11.62");

/// `medium` (deprecated)
pub const DOD_LEGACY_MEDIUM: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.2.1.11.5");

/// `mediumHardware` (deprecated)
pub const DOD_LEGACY_MEDIUM_HARDWARE: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.2.1.11.9");

/// `PIV-Auth` (deprecated)
pub const DOD_LEGACY_PIV_AUTH: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.2.1.11.10");

/// `mediumNPE` (deprecated)
pub const DOD_LEGACY_MEDIUM_NPE: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.2.1.11.17");

/// `medium-2048` (deprecated)
pub const DOD_LEGACY_MEDIUM_2048: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.2.1.11.18");

/// `mediumHardware-2048` (deprecated)
pub const DOD_LEGACY_MEDIUM_HARDWARE_2048: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.2.1.11.19");

/// `PIV-Auth-2048` (deprecated)
pub const DOD_LEGACY_PIV_AUTH_2048: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.2.1.11.20");

/// DoD certificate policy
///
/// The [module documentation](self) lists the OIDs.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum DodCertificatePolicy {
    /// `peerInterop`, OID ...11.31 (only in cross-certificates)
    PeerInterop,

    /// `mediumNPE-112`, OID ...11.36
    MediumNpe112,

    /// `mediumNPE-128`, OID ...11.37
    MediumNpe128,

    /// `mediumNPE-192`, OID ...11.38
    MediumNpe192,

    /// `medium-112`, OID ...11.39
    Medium112,

    /// `medium-128`, OID ...11.40
    Medium128,

    /// `medium-192`, OID ...11.41
    Medium192,

    /// `mediumHardware-112`, OID ...11.42
    MediumHardware112,

    /// `mediumHardware-128`, OID ...11.43
    MediumHardware128,

    /// `mediumHardware-192`, OID ...11.44
    MediumHardware192,

    /// `admin`, OID ...11.59 (system administrators, with the requirements of Medium Hardware)
    Admin,

    /// `internalNPE-112`, OID ...11.60
    InternalNpe112,

    /// `internalNPE-128`, OID ...11.61
    InternalNpe128,

    /// `internalNPE-192`, OID ...11.62
    InternalNpe192,

    /// `medium`, OID ...11.5 (deprecated)
    LegacyMedium,

    /// `mediumHardware`, OID ...11.9 (deprecated)
    LegacyMediumHardware,

    /// `PIV-Auth`, OID ...11.10 (deprecated)
    LegacyPivAuth,

    /// `mediumNPE`, OID ...11.17 (deprecated)
    LegacyMediumNpe,

    /// `medium-2048`, OID ...11.18 (deprecated)
    LegacyMedium2048,

    /// `mediumHardware-2048`, OID ...11.19 (deprecated)
    LegacyMediumHardware2048,

    /// `PIV-Auth-2048`, OID ...11.20 (deprecated)
    LegacyPivAuth2048,

    /// Other policy under the DoD arc, with its OID
    Unknown(String),
}

/// Policies of the CP with the same requirements at different key strengths
///
/// CP section 1.2. A policy that is in no group, such as a deprecated one, satisfies no
/// required group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DodPolicyGroup {
    /// `medium-112`, `medium-128` and `medium-192`: key in software or hardware. No proof
    /// that the subject is a person, because devices and services may have them too
    MediumSoftware,

    /// `mediumHardware-112`, `mediumHardware-128` and `mediumHardware-192`: key in a
    /// hardware module, such as a CAC. Devices and services may have them too
    MediumHardware,

    /// `mediumNPE-112`, `mediumNPE-128` and `mediumNPE-192`: devices and services
    MediumNpe,

    /// `internalNPE-112`, `internalNPE-128` and `internalNPE-192`: devices and services
    /// below a separate root CA (CP section 1.2), to be trusted only within the DoD
    /// (section 1.4.1)
    InternalNpe,
}

impl std::fmt::Display for DodPolicyGroup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::MediumSoftware => "DoD Medium Software",
            Self::MediumHardware => "DoD Medium Hardware",
            Self::MediumNpe => "DoD Medium NPE",
            Self::InternalNpe => "DoD Internal NPE",
        })
    }
}

/// What this crate knows about one policy
struct PolicyEntry {
    policy: DodCertificatePolicy,
    oid: ObjectIdentifier,
    description: &'static str,
    group: Option<DodPolicyGroup>,
}

impl PolicyEntry {
    const fn new(
        policy: DodCertificatePolicy,
        oid: ObjectIdentifier,
        description: &'static str,
        group: Option<DodPolicyGroup>,
    ) -> Self {
        Self {
            policy,
            oid,
            description,
            group,
        }
    }
}

/// Every policy of CP section 1.2. The only place that connects OID, name and group.
static POLICIES: [PolicyEntry; 21] = [
    PolicyEntry::new(
        DodCertificatePolicy::PeerInterop,
        DOD_PEER_INTEROP,
        "DoD Peer Interoperability",
        None,
    ),
    PolicyEntry::new(
        DodCertificatePolicy::MediumNpe112,
        DOD_MEDIUM_NPE_112,
        "DoD Medium NPE-112",
        Some(DodPolicyGroup::MediumNpe),
    ),
    PolicyEntry::new(
        DodCertificatePolicy::MediumNpe128,
        DOD_MEDIUM_NPE_128,
        "DoD Medium NPE-128",
        Some(DodPolicyGroup::MediumNpe),
    ),
    PolicyEntry::new(
        DodCertificatePolicy::MediumNpe192,
        DOD_MEDIUM_NPE_192,
        "DoD Medium NPE-192",
        Some(DodPolicyGroup::MediumNpe),
    ),
    PolicyEntry::new(
        DodCertificatePolicy::Medium112,
        DOD_MEDIUM_112,
        "DoD Medium Software-112",
        Some(DodPolicyGroup::MediumSoftware),
    ),
    PolicyEntry::new(
        DodCertificatePolicy::Medium128,
        DOD_MEDIUM_128,
        "DoD Medium Software-128",
        Some(DodPolicyGroup::MediumSoftware),
    ),
    PolicyEntry::new(
        DodCertificatePolicy::Medium192,
        DOD_MEDIUM_192,
        "DoD Medium Software-192",
        Some(DodPolicyGroup::MediumSoftware),
    ),
    PolicyEntry::new(
        DodCertificatePolicy::MediumHardware112,
        DOD_MEDIUM_HARDWARE_112,
        "DoD Medium Hardware-112",
        Some(DodPolicyGroup::MediumHardware),
    ),
    PolicyEntry::new(
        DodCertificatePolicy::MediumHardware128,
        DOD_MEDIUM_HARDWARE_128,
        "DoD Medium Hardware-128",
        Some(DodPolicyGroup::MediumHardware),
    ),
    PolicyEntry::new(
        DodCertificatePolicy::MediumHardware192,
        DOD_MEDIUM_HARDWARE_192,
        "DoD Medium Hardware-192",
        Some(DodPolicyGroup::MediumHardware),
    ),
    PolicyEntry::new(DodCertificatePolicy::Admin, DOD_ADMIN, "DoD Admin", None),
    PolicyEntry::new(
        DodCertificatePolicy::InternalNpe112,
        DOD_INTERNAL_NPE_112,
        "DoD Internal NPE-112",
        Some(DodPolicyGroup::InternalNpe),
    ),
    PolicyEntry::new(
        DodCertificatePolicy::InternalNpe128,
        DOD_INTERNAL_NPE_128,
        "DoD Internal NPE-128",
        Some(DodPolicyGroup::InternalNpe),
    ),
    PolicyEntry::new(
        DodCertificatePolicy::InternalNpe192,
        DOD_INTERNAL_NPE_192,
        "DoD Internal NPE-192",
        Some(DodPolicyGroup::InternalNpe),
    ),
    PolicyEntry::new(
        DodCertificatePolicy::LegacyMedium,
        DOD_LEGACY_MEDIUM,
        "DoD Medium (deprecated)",
        None,
    ),
    PolicyEntry::new(
        DodCertificatePolicy::LegacyMediumHardware,
        DOD_LEGACY_MEDIUM_HARDWARE,
        "DoD Medium Hardware (deprecated)",
        None,
    ),
    PolicyEntry::new(
        DodCertificatePolicy::LegacyPivAuth,
        DOD_LEGACY_PIV_AUTH,
        "DoD PIV-Auth (deprecated)",
        None,
    ),
    PolicyEntry::new(
        DodCertificatePolicy::LegacyMediumNpe,
        DOD_LEGACY_MEDIUM_NPE,
        "DoD Medium NPE (deprecated)",
        None,
    ),
    PolicyEntry::new(
        DodCertificatePolicy::LegacyMedium2048,
        DOD_LEGACY_MEDIUM_2048,
        "DoD Medium-2048 (deprecated)",
        None,
    ),
    PolicyEntry::new(
        DodCertificatePolicy::LegacyMediumHardware2048,
        DOD_LEGACY_MEDIUM_HARDWARE_2048,
        "DoD Medium Hardware-2048 (deprecated)",
        None,
    ),
    PolicyEntry::new(
        DodCertificatePolicy::LegacyPivAuth2048,
        DOD_LEGACY_PIV_AUTH_2048,
        "DoD PIV-Auth-2048 (deprecated)",
        None,
    ),
];

impl DodCertificatePolicy {
    /// The table entry, `None` for [`Self::Unknown`]
    fn entry(&self) -> Option<&'static PolicyEntry> {
        POLICIES.iter().find(|entry| entry.policy == *self)
    }

    /// Get the OID for this policy, `None` for [`Self::Unknown`]
    pub fn oid(&self) -> Option<ObjectIdentifier> {
        self.entry().map(|entry| entry.oid)
    }

    /// Get the group of this policy
    ///
    /// `None` for `Admin`, `PeerInterop`, deprecated and unknown policies.
    ///
    /// # Example
    ///
    /// ```
    /// use usg_est_client::dod::{DodCertificatePolicy, DodPolicyGroup};
    ///
    /// assert_eq!(
    ///     DodCertificatePolicy::MediumHardware128.group(),
    ///     Some(DodPolicyGroup::MediumHardware)
    /// );
    /// assert_eq!(DodCertificatePolicy::LegacyMediumHardware2048.group(), None);
    /// ```
    pub fn group(&self) -> Option<DodPolicyGroup> {
        self.entry().and_then(|entry| entry.group)
    }

    /// Check if the CP requires the subscriber's key to be in a hardware module
    ///
    /// True for the Medium Hardware group (CP section 6.1.1, and section 6.2.1, Table 6-2)
    /// and for `Admin`, which has the same requirements (CP section 1.2). For the other
    /// policies hardware is allowed, but not required. The CP also requires hardware for code
    /// signing and content signing keys (section 6.2.1), which the policy does not show. It
    /// gives no requirements for deprecated policies, so the answer is false for them too.
    pub fn requires_hardware(&self) -> bool {
        *self == Self::Admin || self.group() == Some(DodPolicyGroup::MediumHardware)
    }

    /// Get the assurance level (0-2, higher is more secure)
    ///
    /// This is a scale of this crate, not of the CP:
    ///
    /// - 2: the Medium Hardware group and `Admin`
    /// - 1: the Medium Software and Medium NPE groups
    /// - 0: everything else, also Internal NPE, deprecated and unknown policies
    ///
    /// There is no higher level, because the CP has no high assurance policy.
    pub fn assurance_level(&self) -> u8 {
        if self.requires_hardware() {
            return MAX_ASSURANCE_LEVEL;
        }
        match self.group() {
            Some(DodPolicyGroup::MediumSoftware | DodPolicyGroup::MediumNpe) => 1,
            _ => 0,
        }
    }

    /// Get a human-readable description of this policy
    pub fn description(&self) -> &'static str {
        self.entry()
            .map_or("Unknown DoD Policy", |entry| entry.description)
    }
}

/// Highest value of [`DodCertificatePolicy::assurance_level`]
pub(crate) const MAX_ASSURANCE_LEVEL: u8 = 2;

impl std::fmt::Display for DodCertificatePolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unknown(oid) => write!(f, "{} ({})", self.description(), oid),
            _ => f.write_str(self.description()),
        }
    }
}

/// Parse a DoD policy from an OID
///
/// Returns `None` if the OID is not below the DoD policy arc.
pub fn parse_dod_policy(oid: &ObjectIdentifier) -> Option<DodCertificatePolicy> {
    // Compares whole arcs: 2.16.840.1.101.2.1.110 is not below the DoD arc.
    if !oid.starts_with(DOD_POLICY_ARC) || *oid == DOD_POLICY_ARC {
        return None;
    }

    Some(POLICIES.iter().find(|entry| entry.oid == *oid).map_or_else(
        || DodCertificatePolicy::Unknown(oid.to_string()),
        |entry| entry.policy.clone(),
    ))
}

/// Read the OIDs of the Certificate Policies extension, DoD policies or not
///
/// Empty without the extension. A malformed or repeated extension is an error.
pub(crate) fn certificate_policy_oids(cert: &Certificate) -> Result<Vec<ObjectIdentifier>> {
    // RFC 5280 §4.2.1.4
    let extension = cert
        .tbs_certificate()
        .get_extension::<CertificatePolicies>()
        .map_err(|e| EstError::CertificateParsing(format!("Failed to parse policies: {}", e)))?;

    Ok(
        extension.map_or_else(Vec::new, |(_, CertificatePolicies(policies))| {
            policies.iter().map(|p| p.policy_identifier).collect()
        }),
    )
}

/// Read the first DoD policy that a certificate claims
///
/// Reads the Certificate Policies extension (OID 2.5.29.32) and verifies nothing. Use
/// [`DodChainValidator`](crate::dod::DodChainValidator) to require a policy.
///
/// # Arguments
///
/// * `cert` - The certificate to read
///
/// # Returns
///
/// Returns the first DoD policy in the certificate, or an error if there is none or the
/// extension is malformed. The order has no meaning: [`extract_dod_policies`] returns all.
///
/// # Example
///
/// ```no_run
/// use usg_est_client::dod::validate_dod_policy;
/// # use x509_cert::Certificate;
///
/// # fn example(cert: &Certificate) -> Result<(), Box<dyn std::error::Error>> {
/// let policy = validate_dod_policy(cert)?;
/// println!("Certificate claims DoD policy: {}", policy);
/// # Ok(())
/// # }
/// ```
pub fn validate_dod_policy(cert: &Certificate) -> Result<DodCertificatePolicy> {
    certificate_policy_oids(cert)?
        .iter()
        .find_map(parse_dod_policy)
        .ok_or_else(|| {
            EstError::CertificateValidation(
                "No DoD certificate policy found in certificate".to_string(),
            )
        })
}

/// Extract all DoD policies that a certificate claims
///
/// Verifies nothing. A malformed extension counts as no policy.
pub fn extract_dod_policies(cert: &Certificate) -> Vec<DodCertificatePolicy> {
    certificate_policy_oids(cert)
        .map(|oids| oids.iter().filter_map(parse_dod_policy).collect())
        .unwrap_or_default()
}

/// Check if certificate has any DoD policy
///
/// Verifies nothing, as [`extract_dod_policies`].
pub fn has_dod_policy(cert: &Certificate) -> bool {
    !extract_dod_policies(cert).is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use DodCertificatePolicy as P;
    use DodPolicyGroup as G;

    // NOTE: Test code uses unwrap() deliberately - test fixtures are known valid

    /// Name and last arc in the CP, variant, group, needs hardware, level
    type CpEntry = (&'static str, u32, P, Option<G>, bool, u8);

    /// Copied from the CP, version 11, section 1.2, with the group (section 1.2), whether
    /// the key must be in hardware (sections 1.2, 6.1.1 and 6.2.1) and our level. Does not
    /// use the constants of this module.
    const CP: [CpEntry; 21] = [
        ("id-US-dod-peerInterop", 31, P::PeerInterop, None, false, 0),
        (
            "id-US-dod-mediumNPE-112",
            36,
            P::MediumNpe112,
            Some(G::MediumNpe),
            false,
            1,
        ),
        (
            "id-US-dod-mediumNPE-128",
            37,
            P::MediumNpe128,
            Some(G::MediumNpe),
            false,
            1,
        ),
        (
            "id-US-dod-mediumNPE-192",
            38,
            P::MediumNpe192,
            Some(G::MediumNpe),
            false,
            1,
        ),
        (
            "id-US-dod-medium-112",
            39,
            P::Medium112,
            Some(G::MediumSoftware),
            false,
            1,
        ),
        (
            "id-US-dod-medium-128",
            40,
            P::Medium128,
            Some(G::MediumSoftware),
            false,
            1,
        ),
        (
            "id-US-dod-medium-192",
            41,
            P::Medium192,
            Some(G::MediumSoftware),
            false,
            1,
        ),
        (
            "id-US-dod-mediumHardware-112",
            42,
            P::MediumHardware112,
            Some(G::MediumHardware),
            true,
            2,
        ),
        (
            "id-US-dod-mediumHardware-128",
            43,
            P::MediumHardware128,
            Some(G::MediumHardware),
            true,
            2,
        ),
        (
            "id-US-dod-mediumHardware-192",
            44,
            P::MediumHardware192,
            Some(G::MediumHardware),
            true,
            2,
        ),
        ("id-US-dod-admin", 59, P::Admin, None, true, 2),
        (
            "id-US-dod-internalNPE-112",
            60,
            P::InternalNpe112,
            Some(G::InternalNpe),
            false,
            0,
        ),
        (
            "id-US-dod-internalNPE-128",
            61,
            P::InternalNpe128,
            Some(G::InternalNpe),
            false,
            0,
        ),
        (
            "id-US-dod-internalNPE-192",
            62,
            P::InternalNpe192,
            Some(G::InternalNpe),
            false,
            0,
        ),
        ("id-US-dod-medium", 5, P::LegacyMedium, None, false, 0),
        (
            "id-US-dod-mediumHardware",
            9,
            P::LegacyMediumHardware,
            None,
            false,
            0,
        ),
        ("id-US-dod-PIV-Auth", 10, P::LegacyPivAuth, None, false, 0),
        (
            "Id-US-dod-mediumNPE",
            17,
            P::LegacyMediumNpe,
            None,
            false,
            0,
        ),
        (
            "id-US-dod-medium-2048",
            18,
            P::LegacyMedium2048,
            None,
            false,
            0,
        ),
        (
            "id-US-dod-mediumHardware-2048",
            19,
            P::LegacyMediumHardware2048,
            None,
            false,
            0,
        ),
        (
            "id-US-dod-PIV-Auth-2048",
            20,
            P::LegacyPivAuth2048,
            None,
            false,
            0,
        ),
    ];

    fn dod_oid(last_arc: u32) -> ObjectIdentifier {
        ObjectIdentifier::new(&format!("2.16.840.1.101.2.1.11.{last_arc}")).unwrap()
    }

    #[test]
    fn test_policies_match_the_certificate_policy() {
        assert_eq!(POLICIES.len(), CP.len());
        for (name, last_arc, policy, group, hardware, level) in CP {
            let oid = dod_oid(last_arc);
            assert_eq!(parse_dod_policy(&oid), Some(policy.clone()), "{name}");
            assert_eq!(policy.oid(), Some(oid), "{name}");
            assert_eq!(policy.group(), group, "{name}");
            assert_eq!(policy.requires_hardware(), hardware, "{name}");
            assert_eq!(policy.assurance_level(), level, "{name}");
        }
    }

    #[test]
    fn test_constants_match_the_certificate_policy() {
        for (constant, last_arc) in [
            (DOD_PEER_INTEROP, 31),
            (DOD_MEDIUM_NPE_112, 36),
            (DOD_MEDIUM_NPE_128, 37),
            (DOD_MEDIUM_NPE_192, 38),
            (DOD_MEDIUM_112, 39),
            (DOD_MEDIUM_128, 40),
            (DOD_MEDIUM_192, 41),
            (DOD_MEDIUM_HARDWARE_112, 42),
            (DOD_MEDIUM_HARDWARE_128, 43),
            (DOD_MEDIUM_HARDWARE_192, 44),
            (DOD_ADMIN, 59),
            (DOD_INTERNAL_NPE_112, 60),
            (DOD_INTERNAL_NPE_128, 61),
            (DOD_INTERNAL_NPE_192, 62),
            (DOD_LEGACY_MEDIUM, 5),
            (DOD_LEGACY_MEDIUM_HARDWARE, 9),
            (DOD_LEGACY_PIV_AUTH, 10),
            (DOD_LEGACY_MEDIUM_NPE, 17),
            (DOD_LEGACY_MEDIUM_2048, 18),
            (DOD_LEGACY_MEDIUM_HARDWARE_2048, 19),
            (DOD_LEGACY_PIV_AUTH_2048, 20),
        ] {
            assert_eq!(constant, dod_oid(last_arc));
        }
        assert_eq!(DOD_POLICY_ARC.to_string(), "2.16.840.1.101.2.1.11");
    }

    #[test]
    fn test_descriptions_match_the_names() {
        for (name, _, policy, ..) in CP {
            // "DoD Medium Hardware-112" and "id-US-dod-mediumHardware-112"
            let plain = |s: &str| s.to_lowercase().replace([' ', '-'], "");
            let expected = plain(name).replace("idusdod", "dod");
            let deprecated = format!("{policy:?}").starts_with("Legacy");
            let description = policy.description();
            assert_eq!(description.ends_with(" (deprecated)"), deprecated, "{name}");
            let short = plain(description.trim_end_matches(" (deprecated)"));
            match policy {
                P::PeerInterop => assert_eq!(description, "DoD Peer Interoperability"),
                // The CP calls this group Medium Software.
                P::Medium112 | P::Medium128 | P::Medium192 => {
                    assert_eq!(short.replace("software", ""), expected);
                }
                _ => assert_eq!(short, expected),
            }
            assert_eq!(policy.to_string(), description);
        }
    }

    #[test]
    fn test_no_policy_above_the_highest_level() {
        let levels = POLICIES.iter().map(|entry| entry.policy.assurance_level());
        assert_eq!(levels.max(), Some(MAX_ASSURANCE_LEVEL));
    }

    #[test]
    fn test_unknown_policies() {
        // Also policies of older CP versions: basic (2), FORTEZZA (4) and type1 (6).
        for last_arc in [0, 1, 2, 4, 6, 21, 35, 45, 58, 63, 99, 4242] {
            let oid = dod_oid(last_arc);
            let policy = parse_dod_policy(&oid).unwrap();
            assert_eq!(policy, P::Unknown(oid.to_string()));
            assert_eq!(policy.oid(), None);
            assert_eq!(policy.group(), None);
            assert_eq!(policy.assurance_level(), 0);
            assert!(!policy.requires_hardware());
            assert_eq!(policy.to_string(), format!("Unknown DoD Policy ({oid})"));
        }
        // An OID below a known policy is another policy.
        let oid = ObjectIdentifier::new_unwrap("2.16.840.1.101.2.1.11.42.1");
        assert_eq!(parse_dod_policy(&oid), Some(P::Unknown(oid.to_string())));
    }

    #[test]
    fn test_other_arcs_are_no_dod_policies() {
        for oid in [
            "1.2.3.4.5",
            "2.5.29.32.0",
            "2.16.840.1.101.2.1.11",
            "2.16.840.1.101.2.1.110",
            "2.16.840.1.101.2.1.110.42",
            "2.16.840.1.101.2.1.1.42",
            "2.16.840.1.101.2.1.1408.42",
            "2.16.840.1.101.3.2.1.3.13",
        ] {
            let oid = ObjectIdentifier::new_unwrap(oid);
            assert_eq!(parse_dod_policy(&oid), None, "{oid}");
        }
    }

    fn cert(pem: &[u8]) -> Certificate {
        use der::DecodePem;
        Certificate::from_pem(pem).unwrap()
    }

    #[test]
    fn test_policies_of_genuine_issuing_cas() {
        for (pem, last_arcs) in [
            (
                include_bytes!("../../tests/fixtures/dod/genuine/dod-sw-ca-75.pem").as_slice(),
                [36, 39, 42, 59].as_slice(),
            ),
            (
                include_bytes!("../../tests/fixtures/dod/genuine/dod-sw-ca-85.pem"),
                &[38, 41, 44, 59],
            ),
            (
                include_bytes!("../../tests/fixtures/dod/genuine/dod-id-ca-81.pem"),
                &[36, 37, 39, 40, 42, 43, 59],
            ),
        ] {
            let policies = extract_dod_policies(&cert(pem));
            let expected: Vec<_> = last_arcs
                .iter()
                .map(|last_arc| {
                    CP.iter()
                        .find(|entry| entry.1 == *last_arc)
                        .map(|entry| entry.2.clone())
                        .unwrap()
                })
                .collect();
            assert_eq!(policies, expected);
        }
    }

    #[test]
    fn test_certificates_without_dod_policy() {
        for pem in [
            include_bytes!("../../tests/fixtures/certs/ca.pem").as_slice(),
            include_bytes!("../../tests/fixtures/certs/client.pem"),
        ] {
            let cert = cert(pem);
            assert!(!has_dod_policy(&cert));
            assert!(extract_dod_policies(&cert).is_empty());
            let err = validate_dod_policy(&cert).unwrap_err();
            assert!(matches!(err, EstError::CertificateValidation(_)), "{err}");
        }
    }

    #[test]
    fn test_malformed_extension() {
        use der::{Decode, Encode};

        let genuine = include_bytes!("../../tests/fixtures/dod/genuine/dod-sw-ca-75.pem");
        let mut der_bytes = cert(genuine).to_der().unwrap();
        // The tag of the first policy OID, ...11.36: an INTEGER is no policy identifier.
        let oid = dod_oid(36).to_der().unwrap();
        let at = der_bytes
            .windows(oid.len())
            .position(|window| window == oid)
            .unwrap();
        der_bytes[at] = 0x02;
        let changed = Certificate::from_der(&der_bytes).unwrap();

        let err = validate_dod_policy(&changed).unwrap_err();
        assert!(matches!(err, EstError::CertificateParsing(_)), "{err}");
        assert!(certificate_policy_oids(&changed).is_err());
        assert!(extract_dod_policies(&changed).is_empty());
    }
}
