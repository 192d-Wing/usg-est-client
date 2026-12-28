// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 U.S. Federal Government (in countries where recognized)

//! Extensions of the certificates below the anchor (RFC 5280 §4.2, §6.1.4 (o), §6.1.5 (f)).
//!
//! A critical extension that this validator does not process makes the certificate
//! invalid, and so does a second extension of the same type. Extensions of the anchor are
//! not looked at here: the caller vouches for it.
//!
//! | Critical extension | Processed by |
//! |---|---|
//! | basicConstraints, keyUsage | `CertificateValidator`, for CAs. An end entity needs neither for its path |
//! | certificatePolicies, policyConstraints, policyMappings, inhibitAnyPolicy | `policy`, unless switched off |
//! | nameConstraints | `names`, unless switched off |
//! | subjectAltName | `names`. To compare it with the expected name is up to the caller |
//! | extendedKeyUsage | Nobody: the purpose is not known here, so there is a warning |
//!
//! If the caller switched off a check, its critical extensions give a warning.
//!
//! # Security Controls
//!
//! **NIST SP 800-53 Rev 5:**
//! - SI-10: Information Input Validation (extensions of certificates)

use super::{ValidationConfig, extension};
use crate::error::{EstError, Result};
use const_oid::db::rfc5280::{
    ID_CE_BASIC_CONSTRAINTS, ID_CE_CERTIFICATE_POLICIES, ID_CE_EXT_KEY_USAGE,
    ID_CE_INHIBIT_ANY_POLICY, ID_CE_KEY_USAGE, ID_CE_NAME_CONSTRAINTS, ID_CE_POLICY_CONSTRAINTS,
    ID_CE_POLICY_MAPPINGS, ID_CE_SUBJECT_ALT_NAME, ID_QT_CPS, ID_QT_UNOTICE,
};
use const_oid::{AssociatedOid, ObjectIdentifier};
use der::Decode;
use std::collections::BTreeSet;
use std::fmt::Display;
use x509_cert::Certificate;
use x509_cert::ext::pkix::constraints::{BasicConstraints, PolicyConstraints};
use x509_cert::ext::pkix::{
    CertificatePolicies, ExtendedKeyUsage, InhibitAnyPolicy, KeyUsage, NameConstraints,
    PolicyMappings, SubjectAltName,
};

/// Check the extensions of a certificate. Returns the warnings about it.
pub(super) fn check(cert: &Certificate, config: &ValidationConfig) -> Result<Vec<String>> {
    let mut seen = BTreeSet::new();
    let mut warnings = Vec::new();
    for ext in cert.tbs_certificate().extensions().into_iter().flatten() {
        // RFC 5280 §4.2: not more than one instance of an extension
        if !seen.insert(ext.extn_id) {
            return Err(EstError::operational(format!(
                "Extension {} occurs more than once",
                ext.extn_id
            )));
        }
        if ext.critical {
            warnings.extend(check_critical(cert, ext.extn_id, config)?);
        }
    }
    Ok(warnings)
}

/// Check that a critical extension is processed and can be decoded.
fn check_critical(
    cert: &Certificate,
    oid: ObjectIdentifier,
    config: &ValidationConfig,
) -> Result<Option<String>> {
    let skipped = match oid {
        ID_CE_NAME_CONSTRAINTS if !config.enforce_name_constraints => "name constraints",
        ID_CE_CERTIFICATE_POLICIES if !config.enforce_policy_constraints => "certificate policies",
        ID_CE_POLICY_CONSTRAINTS if !config.enforce_policy_constraints => "policy constraints",
        ID_CE_POLICY_MAPPINGS if !config.enforce_policy_constraints => "policy mappings",
        ID_CE_INHIBIT_ANY_POLICY if !config.enforce_policy_constraints => "inhibit any policy",
        _ => "",
    };
    if !skipped.is_empty() {
        return Ok(Some(format!(
            "has a critical {skipped} extension, but its check is switched off"
        )));
    }

    match oid {
        ID_CE_BASIC_CONSTRAINTS => decodes::<BasicConstraints>(cert, "basic constraints")?,
        ID_CE_KEY_USAGE => decodes::<KeyUsage>(cert, "key usage")?,
        ID_CE_SUBJECT_ALT_NAME => decodes::<SubjectAltName>(cert, "subject alternative name")?,
        ID_CE_NAME_CONSTRAINTS => decodes::<NameConstraints>(cert, "name constraints")?,
        ID_CE_CERTIFICATE_POLICIES => check_qualifiers(cert)?,
        ID_CE_POLICY_CONSTRAINTS => decodes::<PolicyConstraints>(cert, "policy constraints")?,
        ID_CE_POLICY_MAPPINGS => decodes::<PolicyMappings>(cert, "policy mappings")?,
        ID_CE_INHIBIT_ANY_POLICY => decodes::<InhibitAnyPolicy>(cert, "inhibit any policy")?,
        ID_CE_EXT_KEY_USAGE => {
            decodes::<ExtendedKeyUsage>(cert, "extended key usage")?;
            return Ok(Some(
                "has a critical extended key usage, which was not compared with a purpose"
                    .to_string(),
            ));
        }
        _ => {
            return Err(EstError::operational(format!(
                "Critical extension {} is not supported",
                oid
            )));
        }
    }
    Ok(None)
}

fn decodes<'a, T>(cert: &'a Certificate, name: &str) -> Result<()>
where
    T: Decode<'a, Error: Display> + AssociatedOid,
{
    extension::<T>(cert, name).map(|_| ())
}

/// RFC 5280 §4.2.1.4: in a critical extension, every policy qualifier has to be known.
fn check_qualifiers(cert: &Certificate) -> Result<()> {
    let policies = extension::<CertificatePolicies>(cert, "certificate policies")?;
    let unknown = policies
        .iter()
        .flat_map(|policies| &policies.0)
        .flat_map(|policy| policy.policy_qualifiers.iter().flatten())
        .map(|qualifier| qualifier.policy_qualifier_id)
        .find(|id| ![ID_QT_CPS, ID_QT_UNOTICE].contains(id));
    match unknown {
        None => Ok(()),
        Some(id) => Err(EstError::operational(format!(
            "Critical certificate policies have the unknown qualifier {}",
            id
        ))),
    }
}
