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

//! Certificate Revocation Checking Example
//!
//! Checks one certificate against the CRLs that it names (RFC 5280). OCSP is not
//! supported.
//!
//! # Security Controls Demonstrated
//!
//! **NIST SP 800-53 Rev 5:**
//! - IA-5(2): Public Key-Based Authentication (revocation checking)
//!
//! **Application Development STIG V5R3:**
//! - APSC-DV-001740 (CAT II): Certificate Revocation Validation
//!
//! # Usage
//!
//! ```bash
//! cargo run --example check_revocation --features revocation -- cert.pem issuer.pem
//! ```
//!
//! The example does not validate the certificate. An application does that first, for
//! example with `CertificateValidator` (see the example `validate_chain`), because the
//! URLs and the issuer are only as trustworthy as the certificate.

use der::Decode;
use usg_est_client::Certificate;
use usg_est_client::revocation::{RevocationChecker, RevocationConfig, RevocationStatus};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Initialize logging
    tracing_subscriber::fmt::init();

    let mut args = std::env::args().skip(1);
    let (Some(cert), Some(issuer)) = (args.next(), args.next()) else {
        return Err("usage: check_revocation <certificate.pem> <issuer.pem>".into());
    };
    let cert = load_certificate(&cert)?;
    let issuer = load_certificate(&issuer)?;

    // The defaults are soft-fail: a certificate whose status cannot be determined has the
    // status `Unknown`. With `fail_on_unknown(true)` that is an error (hard-fail), which is
    // recommended where security comes first.
    let config = RevocationConfig::builder()
        .crl_cache_duration(std::time::Duration::from_secs(3600))
        .fail_on_unknown(false)
        .build();

    // Keep the checker: it holds the CRL cache.
    let checker = RevocationChecker::new(config);
    let result = checker.check_revocation(&cert, &issuer).await?;

    match result.status {
        RevocationStatus::Valid => println!("The certificate is not revoked"),
        RevocationStatus::Revoked => println!("The certificate is REVOKED"),
        RevocationStatus::Unknown => println!("The status is unknown. This is not a pass."),
    }
    for error in &result.errors {
        println!("  {error}");
    }

    if result.status.is_valid() {
        Ok(())
    } else {
        std::process::exit(1)
    }
}

fn load_certificate(path: &str) -> Result<Certificate, Box<dyn std::error::Error>> {
    let certs = usg_est_client::tls::parse_pem_certificates(&std::fs::read(path)?)?;
    let first = certs.first().ok_or("no certificate in the file")?;
    Ok(Certificate::from_der(first)?)
}
