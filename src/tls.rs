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

//! TLS configuration helpers for the EST client.
//!
//! # Security Controls
//!
//! **NIST SP 800-53 Rev 5:**
//! - SC-8: Transmission Confidentiality and Integrity
//! - IA-2: Identification and Authentication (Organizational Users)
//! - AC-17: Remote Access
//!
//! **Application Development STIG V5R3:**
//! - APSC-DV-000160 (CAT I): Authentication - cryptographically-based bidirectional authentication
//! - APSC-DV-000170 (CAT I): Cryptographic Protection - FIPS-validated cryptography
//! - APSC-DV-002440 (CAT I): Session Management - session authenticity mechanisms
//!
//! # Overview
//!
//! This module provides functions for building TLS configurations
//! compatible with RFC 7030 requirements. All TLS communications enforce:
//! - Minimum TLS 1.3 (RFC 7030 Section 3.3.1, NIST SP 800-52 Rev 2 compliance)
//! - Strong cipher suites (ECDHE-ECDSA, ECDHE-RSA)
//! - Mutual TLS authentication when configured
//! - Certificate validation with trusted root anchors
//! - Channel binding support (RFC 7030 Section 3.5)

use std::sync::Arc;

use reqwest::redirect::{Action, Attempt, Policy};
use rustls::ClientConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use url::Url;

use crate::config::{ClientIdentity, EstClientConfig, TrustAnchors};
use crate::error::{EstError, Result};

/// Redirects of one request, as many as reqwest allows by default.
pub(crate) const MAX_REDIRECTS: usize = 10;

/// Enough for `https://`, the longest DNS name and a port.
const MAX_SHOWN_ORIGIN: usize = 300;

// ============================================================================
// SECURITY CONTROL: TLS Version Enforcement
// ----------------------------------------------------------------------------
// NIST SP 800-53 Rev 5: SC-8 (Transmission Confidentiality and Integrity)
// STIG: APSC-DV-000170 (CAT I) - Cryptographic Protection
// RFC 7030: Section 3.3.1 - TLS Requirements
// ----------------------------------------------------------------------------
// RFC 7030 Section 3.3.1 states: "TLS 1.1 [RFC4346] (or a later version) MUST be used"
// We enforce TLS 1.3 as the minimum per current NIST SP 800-52 Rev 2 guidance.
// TLS 1.2 is deprecated for new implementations; TLS 1.3 provides:
//
// - Simplified handshake (1-RTT, 0-RTT resumption)
// - Removal of legacy cipher suites (CBC, RC4, SHA-1, static RSA)
// - Mandatory perfect forward secrecy (ECDHE only)
// - Encrypted handshake messages (hides certificate from passive observers)
// - Protection against downgrade attacks
// - FIPS 140-2/140-3 compliance when using approved algorithms
// ============================================================================

/// Build a reqwest Client with the appropriate TLS configuration.
///
/// # Security Controls
///
/// **NIST SP 800-53 Rev 5:**
/// - SC-8: Transmission Confidentiality and Integrity (TLS 1.2+ enforcement)
/// - IA-2: Identification and Authentication (Mutual TLS support)
/// - AC-17: Remote Access (Secure protocol enforcement)
///
/// **Application Development STIG V5R3:**
/// - APSC-DV-000160 (CAT I): Cryptographically-based bidirectional authentication via mutual TLS
/// - APSC-DV-000170 (CAT I): FIPS-validated cryptography for transport protection
/// - APSC-DV-002440 (CAT I): Session authenticity via TLS and certificate validation
///
/// # Implementation
///
/// This function configures a reqwest HTTP client with:
/// 1. **TLS 1.3 minimum version** (RFC 7030 Section 3.3.1, SC-8, NIST SP 800-52 Rev 2)
/// 2. **Certificate validation** against trusted roots (IA-2, APSC-DV-003235)
/// 3. **Mutual TLS authentication** when client certificate configured (IA-2, APSC-DV-000160)
/// 4. **Hostname verification** enabled by default (SC-8)
/// 5. **Strong cipher suites** (rustls default policy, APSC-DV-000170)
///
/// # Channel Binding
///
/// When `channel_binding` is enabled in the config, this function prepares
/// the TLS configuration to support channel binding operations (RFC 7030 Section 3.5).
/// The actual channel binding value extraction must be done per-connection.
///
/// # Server URL and Redirects
///
/// Unless the trust anchors are [`TrustAnchors::InsecureAcceptAny`], the server URL has to be
/// `https`, and the client follows redirects within the same origin (scheme, host and port)
/// only, at most 10 per request. A redirect to another origin is an error, and nothing is
/// sent to its target.
///
/// # Arguments
///
/// * `config` - EST client configuration including TLS settings
///
/// # Returns
///
/// Configured reqwest::Client ready for secure EST communications
///
/// # Errors
///
/// Returns `EstError::Tls` if:
/// - CA certificate parsing fails
/// - Client certificate/key parsing fails
/// - HTTP client builder fails
///
/// Returns `EstError::Config` if the server URL is not `https`, except with
/// [`TrustAnchors::InsecureAcceptAny`], and for [`TrustAnchors::Bootstrap`]: only
/// [`EstClient::new`](crate::EstClient::new) can verify the fingerprints first.
pub fn build_http_client(config: &EstClientConfig) -> Result<reqwest::Client> {
    build_client(config, &config.trust_anchors)
}

/// Build the client of [`build_http_client`], but with these trust anchors instead of those
/// in `config`. After a bootstrap they are the accepted certificates.
pub(crate) fn build_client(
    config: &EstClientConfig,
    trust_anchors: &TrustAnchors,
) -> Result<reqwest::Client> {
    // Fail closed: when built for FIPS, ensure the FIPS-validated rustls provider
    // is installed as the process default *before* reqwest builds its TLS config,
    // so the HTTPS transport cannot silently fall back to non-validated crypto.
    #[cfg(feature = "fips")]
    crate::fips_tls::install_fips_provider()?;

    // PEM identity and a token-backed resolver are mutually exclusive.
    if config.client_identity.is_some() && config.client_cert_resolver.is_some() {
        return Err(EstError::tls(
            "client_identity (PEM) and client_cert_resolver (PKCS#11) are mutually exclusive"
                .to_string(),
        ));
    }

    let redirects = match trust_anchors {
        TrustAnchors::WebPki | TrustAnchors::Explicit(_) => {
            require_https(&config.server_url)?;
            same_origin_redirects()
        }
        TrustAnchors::Bootstrap(_) => return Err(bootstrap_not_established()),
        TrustAnchors::InsecureAcceptAny => Policy::default(),
    };

    // Token-backed client identity (e.g. a TPM/HSM key): the private key cannot
    // be handed to reqwest as a PEM `Identity`, so build a complete rustls
    // `ClientConfig` (trust anchors + client-cert resolver, TLS 1.3) and hand it
    // to reqwest preconfigured. This path owns all TLS configuration.
    let builder = if let Some(resolver) = &config.client_cert_resolver {
        let tls = build_rustls_client_config(trust_anchors, Some(resolver.clone()))?;
        // reqwest wraps the argument in `Some(..)` internally and downcasts to
        // `Option<rustls::ClientConfig>`, so pass the owned config directly.
        reqwest::Client::builder().tls_backend_preconfigured(tls)
    } else {
        pem_client_builder(config, trust_anchors)?
    };

    // reqwest handles HTTP Basic auth per request, so the request methods add it.
    apply_default_headers(builder, config)
        .timeout(config.timeout)
        .redirect(redirects)
        .build()
        .map_err(|e| EstError::tls(format!("Failed to build HTTP client: {}", e)))
}

/// Start a client whose TLS comes from reqwest, with the PEM identity if there is one.
fn pem_client_builder(
    config: &EstClientConfig,
    trust_anchors: &TrustAnchors,
) -> Result<reqwest::ClientBuilder> {
    // TLS 1.3 minimum
    let mut builder = hardened_client_builder()?;

    // Configure TLS based on trust anchors
    match trust_anchors {
        // Use built-in roots provided by the rustls backend
        TrustAnchors::WebPki => {}
        TrustAnchors::Explicit(ca_certs) => {
            let mut certs = Vec::with_capacity(ca_certs.len());
            for ca_pem in ca_certs {
                let cert = reqwest::Certificate::from_pem(ca_pem)
                    .map_err(|e| EstError::tls(format!("Failed to parse CA certificate: {}", e)))?;
                certs.push(cert);
            }
            builder = builder.tls_certs_only(certs);
        }
        TrustAnchors::Bootstrap(_) => return Err(bootstrap_not_established()),
        TrustAnchors::InsecureAcceptAny => {
            builder = builder
                .tls_certs_only(Vec::new())
                .danger_accept_invalid_certs(true);
        }
    }

    // NIST 800-53: IA-2 (Identification and Authentication)
    // STIG: APSC-DV-000160 (CAT I) - Bidirectional Authentication
    // RFC 7030: Section 3.3.2 - Client Authentication
    // Configure mutual TLS with client certificate for bidirectional authentication
    if let Some(ref identity) = config.client_identity {
        let identity = build_reqwest_identity(identity)?;
        builder = builder.identity(identity);
    }
    Ok(builder)
}

/// The error for bootstrap mode where nothing can verify the fingerprints.
fn bootstrap_not_established() -> EstError {
    EstError::config(
        "Bootstrap mode has no trust anchors before the fingerprint check. Use EstClient::new, \
         which runs it, or configure explicit trust anchors.",
    )
}

/// Refuse a server URL without TLS. The error does not show the URL: it can hold a password.
///
/// # Security Controls
///
/// **NIST SP 800-53 Rev 5:**
/// - SC-8: Transmission Confidentiality and Integrity
pub(crate) fn require_https(url: &Url) -> Result<()> {
    // RFC 7030 §3.3: HTTPS MUST be used.
    if url.scheme() != "https" {
        return Err(EstError::config("The EST server URL must use https"));
    }
    Ok(())
}

/// Follow redirects within the same origin only.
///
/// RFC 7030 §3.2.1 asks for the input of the user before a request other than GET or HEAD goes
/// to another origin. This client also refuses such a redirect for a GET, which the RFC
/// leaves open. The error and the log name the target, so that the user can configure it.
pub(crate) fn same_origin_redirects() -> Policy {
    Policy::custom(check_same_origin)
}

fn check_same_origin(attempt: Attempt<'_>) -> Action {
    // `previous` starts with the first URL, which was no redirect.
    if attempt.previous().len() > MAX_REDIRECTS {
        return attempt.error(format!("more than {MAX_REDIRECTS} redirects"));
    }
    let same_origin = attempt
        .previous()
        .last()
        .is_some_and(|url| url.origin() == attempt.url().origin());
    if !same_origin {
        let target = shown_origin(attempt.url());
        tracing::warn!("Refused a redirect to another origin: {}", target);
        return attempt.error(format!("redirect to another origin: {target}"));
    }
    attempt.follow()
}

/// Scheme, host and port of a URL that a server sent, for the log. Only visible ASCII
/// characters, and at most [`MAX_SHOWN_ORIGIN`].
fn shown_origin(url: &Url) -> String {
    let origin = url.origin().ascii_serialization();
    let visible = origin.chars().filter(char::is_ascii_graphic);
    visible.take(MAX_SHOWN_ORIGIN).collect()
}

/// Start a reqwest client that offers TLS 1.3 only. Every client of this crate starts here,
/// except the one with a `client_cert_resolver`, whose TLS comes from
/// [`build_rustls_client_config`]. The caller sets the timeout.
///
/// # Security Controls
///
/// **NIST SP 800-53 Rev 5:**
/// - SC-8: Transmission Confidentiality and Integrity (TLS 1.3 minimum)
///
/// # Errors
///
/// With the `fips` feature, returns an error if the process-default rustls provider is not
/// in FIPS mode.
pub(crate) fn hardened_client_builder() -> Result<reqwest::ClientBuilder> {
    // Fail closed: reqwest takes the process-default provider.
    #[cfg(feature = "fips")]
    crate::fips_tls::install_fips_provider()?;

    // NIST 800-53: SC-8 (Transmission Confidentiality and Integrity)
    // STIG: APSC-DV-000170 (CAT I) - Cryptographic Protection
    // RFC 7030: Section 3.3.1 compliance
    // NIST SP 800-52 Rev 2: TLS 1.3 required for new implementations
    // Enforce TLS 1.3 minimum (TLS 1.2 and earlier are deprecated)
    Ok(reqwest::Client::builder()
        .tls_backend_rustls()
        .min_tls_version(reqwest::tls::Version::TLS_1_3))
}

/// Read a response body of at most `max_size` bytes. `what` names it in the error.
pub(crate) async fn read_body(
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

/// Build a reqwest Identity from PEM-encoded certificate and key.
fn build_reqwest_identity(identity: &ClientIdentity) -> Result<reqwest::Identity> {
    // Combine cert and key into a single PEM buffer for reqwest
    let mut pem_data = identity.cert_pem.clone();
    pem_data.extend_from_slice(b"\n");
    pem_data.extend_from_slice(&identity.key_pem);

    reqwest::Identity::from_pem(&pem_data)
        .map_err(|e| EstError::tls(format!("Failed to create client identity: {}", e)))
}

/// Apply the configured additional HTTP headers to a reqwest builder.
fn apply_default_headers(
    builder: reqwest::ClientBuilder,
    config: &EstClientConfig,
) -> reqwest::ClientBuilder {
    let mut headers = reqwest::header::HeaderMap::new();
    for (name, value) in &config.additional_headers {
        if let (Ok(name), Ok(value)) = (
            reqwest::header::HeaderName::try_from(name.as_str()),
            reqwest::header::HeaderValue::try_from(value.as_str()),
        ) {
            headers.insert(name, value);
        }
    }
    builder.default_headers(headers)
}

/// The process-default rustls crypto provider, or aws-lc-rs if none is installed.
///
/// Unlike `ClientConfig::builder()` this does not panic when no default can be
/// chosen from the crate features, and it installs nothing process-wide.
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
}

/// Start a rustls client configuration that offers TLS 1.3 only.
///
/// Returns an error if the crypto provider has no TLS 1.3 cipher suite.
fn tls13_config_builder() -> Result<rustls::ConfigBuilder<ClientConfig, rustls::WantsVerifier>> {
    ClientConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| EstError::tls(format!("Crypto provider does not support TLS 1.3: {}", e)))
}

/// Build an owned rustls `ClientConfig` (TLS 1.3 only) for the preconfigured-TLS
/// transport path: the given trust anchors, plus either a token-backed
/// client-certificate `resolver` or no client authentication.
///
/// Used when the client's private key cannot be exported to PEM (PKCS#11/TPM),
/// so reqwest's PEM `Identity` path is unavailable.
fn build_rustls_client_config(
    trust_anchors: &TrustAnchors,
    resolver: Option<Arc<dyn rustls::client::ResolvesClientCert>>,
) -> Result<ClientConfig> {
    // Fail closed: require the FIPS provider before building (`crypto_provider`
    // takes the process default).
    #[cfg(feature = "fips")]
    crate::fips_tls::install_fips_provider()?;

    // This preconfigured-rustls path performs full server-certificate
    // verification; unlike the reqwest path it has no `danger_accept_invalid_certs`
    // escape hatch for Insecure trust, so reject that combination fail-closed
    // rather than silently build an empty-root config that rejects every server.
    // `build_root_store` refuses Bootstrap.
    if matches!(trust_anchors, TrustAnchors::InsecureAcceptAny) {
        return Err(EstError::tls(
            "token-backed client identity requires explicit or WebPKI trust anchors".to_string(),
        ));
    }

    let root_store = build_root_store(trust_anchors)?;

    // SC-8 / NIST SP 800-52r2: TLS 1.3 only (parity with the reqwest path's
    // `min_tls_version(TLS_1_3)`).
    let builder = tls13_config_builder()?.with_root_certificates(root_store);

    let mut tls_config = match resolver {
        Some(resolver) => builder.with_client_cert_resolver(resolver),
        None => builder.with_no_client_auth(),
    };

    // EST is an HTTP/1.1 protocol. The reqwest-native path sets ALPN for us, but
    // the preconfigured path does not, so advertise http/1.1 explicitly.
    tls_config.alpn_protocols = vec![b"http/1.1".to_vec()];

    Ok(tls_config)
}

/// Build a rustls ClientConfig for advanced TLS operations.
///
/// This is used when we need more control over TLS, such as for
/// channel binding or certificate fingerprinting.
///
/// The configuration offers TLS 1.3 only, like the client itself: a server that
/// supports nothing newer than TLS 1.2 is refused in the handshake. It uses the
/// process-default rustls crypto provider, or aws-lc-rs if none is installed.
///
/// # Errors
///
/// Returns an error if a trust anchor or the client identity cannot be used, or
/// if the crypto provider does not support TLS 1.3. [`TrustAnchors::Bootstrap`] is
/// always an error: only [`EstClient::new`](crate::EstClient::new) can verify the
/// fingerprints first.
pub fn build_rustls_config(config: &EstClientConfig) -> Result<Arc<ClientConfig>> {
    // Fail closed: install + require the FIPS provider before building the config
    // (`crypto_provider` takes the process default).
    #[cfg(feature = "fips")]
    crate::fips_tls::install_fips_provider()?;

    let root_store = build_root_store(&config.trust_anchors)?;

    // SC-8 / NIST SP 800-52r2: TLS 1.3 only, as on the client's own paths.
    let builder = tls13_config_builder()?.with_root_certificates(root_store);

    let tls_config = if let Some(ref identity) = config.client_identity {
        let (certs, key) = parse_client_identity(identity)?;
        builder
            .with_client_auth_cert(certs, key)
            .map_err(|e| EstError::tls(format!("Failed to configure client auth: {}", e)))?
    } else {
        builder.with_no_client_auth()
    };

    Ok(Arc::new(tls_config))
}

/// Build a rustls RootCertStore from trust anchor configuration.
fn build_root_store(trust_anchors: &TrustAnchors) -> Result<rustls::RootCertStore> {
    let mut root_store = rustls::RootCertStore::empty();

    match trust_anchors {
        TrustAnchors::WebPki => {
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        TrustAnchors::Explicit(ca_certs) => {
            for ca_pem in ca_certs {
                let certs = parse_pem_certificates(ca_pem)?;
                for cert in certs {
                    root_store
                        .add(cert)
                        .map_err(|e| EstError::tls(format!("Failed to add CA cert: {}", e)))?;
                }
            }
        }
        TrustAnchors::Bootstrap(_) => return Err(bootstrap_not_established()),
        TrustAnchors::InsecureAcceptAny => {
            // Empty root store - verification is handled differently
        }
    }

    Ok(root_store)
}

/// Parse PEM-encoded certificates.
///
/// # Security
///
/// This function logs warnings for any invalid certificates found in the PEM data
/// to help detect potential issues with certificate chains.
pub fn parse_pem_certificates(pem_data: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    use tracing::warn;

    let mut certs = Vec::new();
    let mut cert_count = 0;
    let mut error_count = 0;

    for result in CertificateDer::pem_slice_iter(pem_data) {
        cert_count += 1;
        match result {
            Ok(cert) => certs.push(cert),
            Err(e) => {
                error_count += 1;
                warn!(
                    certificate_index = cert_count,
                    error = %e,
                    "Failed to parse certificate from PEM data"
                );
            }
        }
    }

    if error_count > 0 {
        warn!(
            valid_certificates = certs.len(),
            invalid_certificates = error_count,
            "Some certificates in PEM data could not be parsed"
        );
    }

    if certs.is_empty() {
        return Err(EstError::invalid_pem(
            "No valid certificates found in PEM data",
        ));
    }

    Ok(certs)
}

/// Parse a PEM-encoded private key.
pub fn parse_pem_private_key(pem_data: &[u8]) -> Result<PrivateKeyDer<'static>> {
    // Try to parse as PKCS#8, PKCS#1, or SEC1 format
    PrivateKeyDer::from_pem_slice(pem_data)
        .map_err(|e| EstError::invalid_pem(format!("Failed to parse private key PEM: {}", e)))
}

/// Parse client identity from PEM data.
fn parse_client_identity(
    identity: &ClientIdentity,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let certs = parse_pem_certificates(&identity.cert_pem)?;
    let key = parse_pem_private_key(&identity.key_pem)?;
    Ok((certs, key))
}

/// Generate a channel binding value for use in EST enrollment.
///
/// # Security Controls
///
/// **NIST SP 800-53 Rev 5:**
/// - IA-2: Identification and Authentication (channel binding strengthens authentication)
/// - SC-23: Session Authenticity (cryptographic binding of TLS session to application auth)
///
/// **Application Development STIG V5R3:**
/// - APSC-DV-002440 (CAT I): Session Management - channel binding prevents session hijacking
///
/// # RFC 7030 Section 3.5 - Channel Binding
///
/// Channel binding provides cryptographic linkage between the TLS session and
/// the application-level authentication. This prevents man-in-the-middle attacks
/// where an attacker intercepts HTTP Basic authentication credentials or attempts
/// session hijacking.
///
/// ## Implementation Note
///
/// For TLS 1.3, RFC 9266 recommends using TLS Exporters instead of tls-unique.
/// The exporter uses the label "EXPORTER-Channel-Binding" to derive a channel
/// binding value from the TLS session's master secret.
///
/// Since `reqwest` abstracts away direct TLS connection access, we provide
/// two approaches for channel binding:
///
/// 1. **CSR Generation Time**: Include a random challenge value during CSR
///    generation, then use that same value in the HTTP Authentication header.
///    This provides proof that the entity creating the CSR is the same as the
///    one making the enrollment request.
///
/// 2. **Future Enhancement**: Custom TLS connector that captures the channel
///    binding value during handshake and makes it available to the client.
///
/// # Arguments
///
/// * `session_data` - TLS session-specific data (e.g., random challenge,
///   exported keying material, or tls-unique value)
///
/// # Returns
///
/// Base64-encoded channel binding value suitable for inclusion in CSR
/// challengePassword attribute or HTTP headers.
pub fn compute_channel_binding(session_data: &[u8]) -> String {
    use base64::prelude::*;
    BASE64_STANDARD.encode(session_data)
}

/// Generate a cryptographically secure random challenge for channel binding.
///
/// # Security Controls
///
/// **NIST SP 800-53 Rev 5:**
/// - IA-5: Authenticator Management (cryptographically secure random generation)
/// - SC-13: Cryptographic Protection (FIPS-approved CSPRNG)
///
/// **Application Development STIG V5R3:**
/// - APSC-DV-000170 (CAT I): Cryptographic Protection - uses OS CSPRNG
///
/// # Overview
///
/// When direct TLS channel binding extraction is not available, we can use
/// a random challenge generated at enrollment time as a channel binding
/// alternative. The same challenge is included in both:
/// 1. The CSR challengePassword attribute
/// 2. The HTTP Authorization header or custom header
///
/// The EST server can then verify that the entity creating the CSR is the
/// same as the one making the enrollment request.
///
/// # Security Implementation
///
/// Uses P-256 ECDSA scalar generation which internally uses OsRng, the operating
/// system's cryptographically secure random number generator. This provides:
/// - Proper cryptographic randomness suitable for security-critical operations
/// - FIPS 140-2 compliance when OS CSPRNG is FIPS-validated
/// - Protection against prediction or brute-force attacks
/// - 256 bits of entropy (32 bytes)
///
/// # Returns
///
/// 32 bytes of cryptographically secure random data
pub fn generate_channel_binding_challenge() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("OS RNG failed");
    bytes
}

/// A server that shows what a client offers.
#[cfg(test)]
pub(crate) mod test_server {
    /// RFC 8446 §4.2.1: supported_versions (43), 3 bytes, one version, 0x0304.
    pub(crate) const ONLY_TLS13: [u8; 7] = [0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04];

    /// Call `request` with the port of a server on 127.0.0.1 that hangs up after the
    /// ClientHello, and return that.
    pub(crate) async fn client_hello(request: impl AsyncFnOnce(u16)) -> Vec<u8> {
        use std::io::Read;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut header = [0u8; 5];
            stream.read_exact(&mut header).unwrap();
            let mut record = vec![0; usize::from(u16::from_be_bytes([header[3], header[4]]))];
            stream.read_exact(&mut record).unwrap();
            record
        });
        request(port).await;
        server.join().unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // NOTE: Test code uses unwrap() deliberately - test fixtures are known valid
    // and panics in tests provide clear failure messages. See ERROR-HANDLING-PATTERNS.md
    // Pattern 5 for justification.

    // Test PEM certificate (self-signed, for testing only)
    const TEST_CERT_PEM: &[u8] = b"-----BEGIN CERTIFICATE-----
MIIBkTCB+wIJAKHBfpegGZk6MAoGCCqGSM49BAMCMBQxEjAQBgNVBAMMCWxvY2Fs
aG9zdDAeFw0yNDAxMDEwMDAwMDBaFw0yNTAxMDEwMDAwMDBaMBQxEjAQBgNVBAMM
CWxvY2FsaG9zdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABHpCKhniVsMP7mq5
RFBmRFU3FWLG37xCBsFGbofKbCb3BQDBgbM+cLzvU1K/W+XU0j9KNLRKzpPOZhZT
0ey8LZqjUzBRMB0GA1UdDgQWBBQn6H4PvSHYznjDjZJPYKzLcl3Z3zAfBgNVHSME
GDAWgBQn6H4PvSHYznjDjZJPYKzLcl3Z3zAPBgNVHRMBAf8EBTADAQH/MAoGCCqG
SM49BAMCA0gAMEUCIQC9Yz5aKJh3VJSTXKQMl5BTIJWZb5a1Y5LVBxQrJdoYewIg
MfKu7DVxg+Q4IVsBsP7oVNRDX6qYIexKMPREQ8MzCHM=
-----END CERTIFICATE-----";

    const TEST_KEY_PEM: &[u8] = b"-----BEGIN EC PRIVATE KEY-----
MHQCAQEEILVq8H9rE4bJBqXKLm/a3XpNdrXqAR3xjNYq/8U1N4zQoAcGBSuBBAAK
oUQDQgAEekIqGeJWww/uarlEUGZEVTcVYsbfvEIGwUZuh8psJvcFAMGBsz5wvO9T
Ur9b5dTSP0o0tErOk85mFlPR7Lwtmg==
-----END EC PRIVATE KEY-----";

    #[test]
    fn test_parse_pem_certificates() {
        let certs = parse_pem_certificates(TEST_CERT_PEM).unwrap();
        assert_eq!(certs.len(), 1);
    }

    #[test]
    fn test_parse_pem_private_key() {
        let key = parse_pem_private_key(TEST_KEY_PEM).unwrap();
        assert!(matches!(key, PrivateKeyDer::Sec1(_)));
    }

    #[test]
    fn test_invalid_pem() {
        let result = parse_pem_certificates(b"not valid pem");
        assert!(result.is_err());
    }

    #[test]
    fn test_compute_channel_binding() {
        let session_data = b"test-tls-session-data-12345678";
        let binding = compute_channel_binding(session_data);

        // Should be base64 encoded
        assert!(!binding.is_empty());

        // Should be decodable
        use base64::prelude::*;
        let decoded = BASE64_STANDARD.decode(&binding).unwrap();
        assert_eq!(decoded, session_data);
    }

    #[test]
    fn test_generate_channel_binding_challenge() {
        let challenge1 = generate_channel_binding_challenge();
        let challenge2 = generate_channel_binding_challenge();

        // Should be 32 bytes
        assert_eq!(challenge1.len(), 32);
        assert_eq!(challenge2.len(), 32);

        // Should not be all zeros
        assert!(challenge1.iter().any(|&b| b != 0));
        assert!(challenge2.iter().any(|&b| b != 0));

        // Should be different (probabilistically)
        assert_ne!(challenge1, challenge2);
    }

    #[test]
    fn test_channel_binding_round_trip() {
        let challenge = generate_channel_binding_challenge();
        let encoded = compute_channel_binding(&challenge);

        // Decode and verify
        use base64::prelude::*;
        let decoded = BASE64_STANDARD.decode(&encoded).unwrap();
        assert_eq!(decoded.as_slice(), &challenge);
    }

    /// Minimal client-cert resolver stand-in (no token needed) for exercising the
    /// transport wiring around `client_cert_resolver`.
    #[derive(Debug)]
    struct StubResolver;
    impl rustls::client::ResolvesClientCert for StubResolver {
        fn resolve(
            &self,
            _root_hint_subjects: &[&[u8]],
            _sigschemes: &[rustls::SignatureScheme],
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            None
        }
        fn has_certs(&self) -> bool {
            false
        }
    }

    fn config_with(
        identity: Option<ClientIdentity>,
        resolver: Option<Arc<dyn rustls::client::ResolvesClientCert>>,
    ) -> EstClientConfig {
        EstClientConfig {
            client_identity: identity,
            client_cert_resolver: resolver,
            // WebPKI roots keep the preconfigured-rustls path independent of any
            // CA fixture (we're testing client-auth wiring, not server trust).
            trust_anchors: TrustAnchors::WebPki,
            ..EstClientConfig::default()
        }
    }

    /// A PEM identity and a token-backed resolver are mutually exclusive; the
    /// transport must refuse rather than silently pick one. (Returns before any
    /// crypto provider is needed.)
    #[test]
    fn build_http_client_rejects_both_identities() {
        let identity = ClientIdentity {
            cert_pem: TEST_CERT_PEM.to_vec(),
            key_pem: TEST_KEY_PEM.to_vec(),
        };
        let config = config_with(Some(identity), Some(Arc::new(StubResolver)));
        let err = build_http_client(&config).unwrap_err();
        assert!(err.to_string().contains("mutually exclusive"), "got: {err}");
    }

    /// A resolver-only config builds a client via the preconfigured-rustls path.
    #[test]
    fn build_http_client_accepts_resolver() {
        // No process-default provider is installed here: `crypto_provider` falls
        // back to aws-lc-rs.
        let config = config_with(None, Some(Arc::new(StubResolver)));
        assert!(build_http_client(&config).is_ok());
    }

    /// A token-backed resolver must refuse Insecure trust (the
    /// preconfigured-rustls path has no danger-accept escape hatch) rather than
    /// build a config that rejects every server.
    #[test]
    fn resolver_rejects_insecure_trust() {
        let mut config = config_with(None, Some(Arc::new(StubResolver)));
        config.trust_anchors = TrustAnchors::InsecureAcceptAny;
        let err = build_http_client(&config).unwrap_err();
        assert!(err.to_string().contains("explicit or WebPKI"), "got: {err}");
    }

    /// Only `EstClient::new` can run the fingerprint check, so nothing else gives a client
    /// or a TLS configuration for bootstrap mode.
    #[test]
    fn bootstrap_without_check_is_refused() {
        let mut config = EstClientConfig::builder()
            .server_url("https://est.example.com")
            .unwrap()
            .trust_bootstrap(|_| true)
            .build()
            .unwrap();
        for resolver in [false, true] {
            if resolver {
                config.client_cert_resolver = Some(Arc::new(StubResolver));
            }
            for err in [
                build_http_client(&config).unwrap_err(),
                build_rustls_config(&config).unwrap_err(),
            ] {
                assert!(err.to_string().contains("EstClient::new"), "got: {err}");
            }
        }
    }

    #[test]
    fn shown_origin_is_short_and_has_no_secret() {
        for (url, expected) in [
            (
                "https://user:hunter2@est.example.com:8443/a?b#c",
                "https://est.example.com:8443",
            ),
            ("http://EST.example.com:80/a%0Ab", "http://est.example.com"),
            ("https://[::1]:8443/", "https://[::1]:8443"),
            (
                "https://b\u{fc}cher.example.com/",
                "https://xn--bcher-kva.example.com",
            ),
            ("data:hunter2", "null"),
        ] {
            assert_eq!(shown_origin(&Url::parse(url).unwrap()), expected);
        }
        let long = format!("https://{}.example.com/", "a.".repeat(5000) + "a");
        let url = Url::parse(&long).unwrap();
        assert_eq!(shown_origin(&url).len(), MAX_SHOWN_ORIGIN);
    }

    /// The URL is checked however it was set, and only the insecure mode for tests skips it.
    #[test]
    fn http_server_url_is_refused() {
        let ca = include_bytes!("../tests/fixtures/certs/ca.pem").to_vec();
        let mut config = config_with(None, None);
        config.server_url = Url::parse("http://user:hunter2@est.example.com").unwrap();
        for resolver in [false, true] {
            if resolver {
                config.client_cert_resolver = Some(Arc::new(StubResolver));
            }
            for anchors in [
                TrustAnchors::WebPki,
                TrustAnchors::Explicit(vec![ca.clone()]),
            ] {
                config.trust_anchors = anchors;
                let err = build_http_client(&config).unwrap_err();
                assert!(matches!(&err, EstError::Config(_)), "got: {err:?}");
                assert!(!err.to_string().contains("hunter2"), "got: {err}");
            }
        }
        config.client_cert_resolver = None;
        config.trust_anchors = TrustAnchors::InsecureAcceptAny;
        assert!(build_http_client(&config).is_ok());
    }

    /// The ClientHello of `build_rustls_config` offers TLS 1.3 and nothing older,
    /// for both kinds of trust anchor.
    #[test]
    fn build_rustls_config_offers_only_tls13() {
        let ca = include_bytes!("../tests/fixtures/certs/ca.pem").to_vec();
        for trust_anchors in [TrustAnchors::WebPki, TrustAnchors::Explicit(vec![ca])] {
            let config = EstClientConfig {
                trust_anchors,
                ..EstClientConfig::default()
            };
            let tls = build_rustls_config(&config).unwrap();
            let name = rustls::pki_types::ServerName::try_from("est.example.com").unwrap();
            let mut conn = rustls::ClientConnection::new(tls, name).unwrap();
            let mut hello = Vec::new();
            conn.write_tls(&mut hello).unwrap();

            // RFC 8446 §4.2.1: supported_versions (43), 3 bytes, one version, 0x0304.
            let only_tls13 = [0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04];
            assert!(hello.windows(only_tls13.len()).any(|w| w == only_tls13));
        }
    }
    /// The ClientHello of `hardened_client_builder` offers TLS 1.3 and nothing older.
    #[tokio::test]
    async fn hardened_client_offers_only_tls13() {
        use super::test_server::{ONLY_TLS13, client_hello};

        let hello = client_hello(async |port| {
            let client = hardened_client_builder().unwrap().build().unwrap();
            let request = client.get(format!("https://127.0.0.1:{port}/"));
            assert!(request.send().await.is_err());
        });
        let hello = hello.await;
        assert!(hello.windows(ONLY_TLS13.len()).any(|w| w == ONLY_TLS13));
    }

    /// The same for the client that sends CSRs and credentials, for every kind of trust and
    /// with a client key in a token.
    #[tokio::test]
    async fn build_http_client_offers_only_tls13() {
        use super::test_server::{ONLY_TLS13, client_hello};

        let ca = include_bytes!("../tests/fixtures/certs/ca.pem").to_vec();
        let explicit = || TrustAnchors::Explicit(vec![ca.clone()]);
        for (trust_anchors, resolver) in [
            (TrustAnchors::WebPki, false),
            (explicit(), false),
            (TrustAnchors::InsecureAcceptAny, false),
            (explicit(), true),
        ] {
            let what = format!("{trust_anchors:?} {resolver}");
            let mut config = config_with(None, None);
            if resolver {
                config.client_cert_resolver = Some(Arc::new(StubResolver));
            }
            config.trust_anchors = trust_anchors;
            let hello = client_hello(async |port| {
                let client = build_http_client(&config).unwrap();
                let request = client.get(format!("https://127.0.0.1:{port}/"));
                assert!(request.send().await.is_err());
            });
            let hello = hello.await;
            assert!(
                hello.windows(ONLY_TLS13.len()).any(|w| w == ONLY_TLS13),
                "{what}"
            );
        }
    }
}
