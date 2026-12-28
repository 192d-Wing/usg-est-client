// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 U.S. Federal Government (in countries where recognized)

//! Department of Defense (DoD) PKI Integration
//!
//! This module provides integration with the DoD Public Key Infrastructure (PKI),
//! including DoD Root CA trust anchors, certificate policy validation, and
//! CAC/PIV smart card support for DoD deployments.
//!
//! # Overview
//!
//! The DoD PKI is the primary PKI for U.S. Department of Defense organizations.
//! It provides identity certificates, encryption certificates, and digital
//! signature certificates to DoD personnel, systems, and services.
//!
//! ## DoD Root CAs
//!
//! These DoD Root CAs are embedded and are the default trust anchors of
//! [`DodChainValidator`]:
//!
//! - **DoD Root CA 3**: Valid until December 30, 2029
//! - **DoD Root CA 4**: Valid until July 25, 2032
//! - **DoD Root CA 5**: Valid until June 14, 2041
//! - **DoD Root CA 6**: Valid until January 24, 2053
//!
//! Trust anchors that the caller supplies replace them. The embedded roots are not used
//! for TLS: configure the trust of the EST server in [`crate::EstClientConfig`], as in the
//! example below.
//!
//! ## Chain Validation
//!
//! [`DodChainValidator`] verifies the signature of every certificate up to a trust anchor,
//! see [`validation`].
//!
//! ## Certificate Policies
//!
//! DoD certificates assert one or more certificate policy OIDs under the arc:
//! **2.16.840.1.101.2.1.11**
//!
//! [`policies`] lists them, from the DoD X.509 Certificate Policy, version 11. The groups in
//! use are Medium Software, Medium Hardware, Medium NPE and Internal NPE (devices and
//! services), see [`DodPolicyGroup`]. [`DodChainValidator`] can require a policy, a group or
//! an assurance level.
//!
//! ## CAC/PIV Smart Cards
//!
//! Common Access Cards (CAC) and Personal Identity Verification (PIV) cards
//! contain multiple certificates in separate slots:
//!
//! - **Slot 9A (PIV Authentication)**: System login, VPN, EST client auth
//! - **Slot 9C (Digital Signature)**: Document/email signing, CSR signing
//! - **Slot 9D (Key Management)**: Encryption/decryption
//! - **Slot 9E (Card Authentication)**: Physical access (no PIN required)
//!
//! # Example
//!
//! ```no_run
//! use usg_est_client::{EstClient, EstClientConfig};
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Load DoD Root CAs from a PEM file
//! let ca_pem = std::fs::read("dod_root_cas.pem")?;
//!
//! // Create EST client with DoD PKI trust anchors
//! let config = EstClientConfig::builder()
//!     .server_url("https://est.example.mil")?
//!     .trust_explicit(vec![ca_pem])
//!     .build()?;
//!
//! let client = EstClient::new(config).await?;
//! # Ok(())
//! # }
//! ```
//!
//! # References
//!
//! - [DoD PKI Management](https://crl.gds.disa.mil/)
//! - [DoD Cyber Exchange PKI](https://public.cyber.mil/pki-pke/)
//! - DoD X.509 Certificate Policy, version 11 (15 December 2025), on the DoD Cyber Exchange

#[cfg(feature = "dod-pki")]
pub mod roots;

#[cfg(feature = "dod-pki")]
pub mod policies;

#[cfg(all(feature = "dod-pki", feature = "pkcs11"))]
pub mod cac;

#[cfg(feature = "dod-pki")]
pub mod validation;

// Re-export commonly used types
#[cfg(feature = "dod-pki")]
pub use roots::{DodRootCa, load_dod_root_cas, load_root_cas_from_pem, validate_dod_chain};

#[cfg(feature = "dod-pki")]
pub use policies::{
    DOD_ADMIN, DOD_INTERNAL_NPE_112, DOD_INTERNAL_NPE_128, DOD_INTERNAL_NPE_192, DOD_LEGACY_MEDIUM,
    DOD_LEGACY_MEDIUM_2048, DOD_LEGACY_MEDIUM_HARDWARE, DOD_LEGACY_MEDIUM_HARDWARE_2048,
    DOD_LEGACY_MEDIUM_NPE, DOD_LEGACY_PIV_AUTH, DOD_LEGACY_PIV_AUTH_2048, DOD_MEDIUM_112,
    DOD_MEDIUM_128, DOD_MEDIUM_192, DOD_MEDIUM_HARDWARE_112, DOD_MEDIUM_HARDWARE_128,
    DOD_MEDIUM_HARDWARE_192, DOD_MEDIUM_NPE_112, DOD_MEDIUM_NPE_128, DOD_MEDIUM_NPE_192,
    DOD_PEER_INTEROP, DOD_POLICY_ARC, DodCertificatePolicy, DodPolicyGroup, extract_dod_policies,
    has_dod_policy, parse_dod_policy, validate_dod_policy,
};

#[cfg(all(feature = "dod-pki", feature = "pkcs11"))]
pub use cac::{
    CacCertificate, CacReader, PivSlot, enumerate_cac_certificates,
    enumerate_cac_certificates_with_middleware, find_est_certificate, list_readers,
};

#[cfg(feature = "dod-pki")]
pub use validation::{
    DodChainValidator, ValidationOptions, ValidationOptionsBuilder, ValidationResult,
    is_dod_certificate, validate_dod_certificate,
};
