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

//! Bootstrap/TOFU (Trust On First Use) mode for EST clients.
//!
//! This module provides utilities for bootstrapping EST clients when
//! the CA certificate is not known in advance. Per RFC 7030 Section 4.1.1,
//! the client can fetch CA certificates without prior trust and then
//! verify them out-of-band (e.g., by comparing fingerprints).
//!
//! [`BootstrapClient`] only fetches the certificates. An [`EstClient`](crate::EstClient) with
//! [`TrustAnchors::Bootstrap`](crate::TrustAnchors::Bootstrap) also verifies them and then
//! uses the accepted ones.

use reqwest::redirect::{Action, Attempt, Policy};
use std::time::Duration;
use url::Url;
use x509_cert::Certificate;

use crate::error::{EstError, Result};
use crate::tls::{MAX_REDIRECTS, hardened_client_builder, read_body, require_https};
use crate::types::{CaCertificates, operations, parse_certs_only};

pub(crate) mod trust;

/// Time for the whole request, the same as the default of `EstClientConfig`.
const TIMEOUT: Duration = Duration::from_secs(30);

/// Largest response body that is read, in bytes. The server is not verified.
const MAX_BODY_SIZE: usize = 1024 * 1024;

/// Bootstrap client for initial CA certificate discovery.
///
/// This client fetches CA certificates from an EST server without
/// verifying the server's TLS certificate. The fetched certificates
/// should be verified out-of-band before use.
///
/// # Security Warning
///
/// This mode disables TLS server verification and should only be used
/// for initial bootstrapping. The received certificates MUST be verified
/// using out-of-band methods (e.g., fingerprint comparison) before being
/// trusted.
///
/// # Example
///
/// ```no_run
/// use usg_est_client::bootstrap::BootstrapClient;
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let client = BootstrapClient::new("https://est.example.com")?;
///
/// let (certs, fingerprints) = client.fetch_ca_certs().await?;
///
/// // Display fingerprints for out-of-band verification
/// for (cert, fp) in certs.iter().zip(fingerprints.iter()) {
///     println!("Certificate: {}", BootstrapClient::get_subject_cn(cert).unwrap_or_default());
///     println!("Fingerprint: {}", BootstrapClient::format_fingerprint(fp));
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct BootstrapClient {
    /// EST server URL.
    server_url: Url,

    /// Optional CA label.
    ca_label: Option<String>,
}

impl BootstrapClient {
    /// Create a new bootstrap client.
    ///
    /// # Errors
    ///
    /// Returns an error if `server_url` is no URL, if its scheme is not `https`, or if it has
    /// a user name or password: the server is not verified, so it must not receive them.
    pub fn new(server_url: impl AsRef<str>) -> Result<Self> {
        let url = parse_server_url(server_url.as_ref())?;
        Ok(Self {
            server_url: url,
            ca_label: None,
        })
    }

    /// Create a new bootstrap client with a CA label.
    ///
    /// # Errors
    ///
    /// The same as for [`Self::new`].
    pub fn with_ca_label(server_url: impl AsRef<str>, ca_label: impl Into<String>) -> Result<Self> {
        let url = parse_server_url(server_url.as_ref())?;
        Ok(Self {
            server_url: url,
            ca_label: Some(ca_label.into()),
        })
    }

    /// Fetch CA certificates without TLS verification.
    ///
    /// Returns the certificates and their SHA-256 fingerprints.
    ///
    /// # Security Warning
    ///
    /// The returned certificates are NOT verified. You MUST verify them
    /// using out-of-band methods before trusting them.
    ///
    /// # Errors
    ///
    /// Returns an error if the server does not support TLS 1.3, redirects to a scheme other
    /// than `https` or more than 10 times, does not finish its response within 30 seconds,
    /// sends more than 1 MiB, or answers with an error, or if its response holds no valid
    /// list of certificates. With the `fips` feature, also if the TLS provider of this
    /// process is not in FIPS mode.
    pub async fn fetch_ca_certs(&self) -> Result<(CaCertificates, Vec<[u8; 32]>)> {
        self.fetch_within(TIMEOUT).await
    }

    async fn fetch_within(&self, timeout: Duration) -> Result<(CaCertificates, Vec<[u8; 32]>)> {
        let url = self.build_url(operations::CACERTS);
        tracing::warn!(
            "Fetching CA certificates in bootstrap mode (no TLS verification): {}",
            url
        );

        let response = request_unverified(url, timeout, Policy::custom(check_redirect)).await?;

        if !response.status().is_success() {
            let status = response.status();
            let message = match read_body(response, MAX_BODY_SIZE, "Error message").await {
                Ok(body) => String::from_utf8_lossy(&body).into_owned(),
                Err(e) => e.to_string(),
            };
            return Err(EstError::server_error(status.as_u16(), message));
        }

        let body = read_body(response, MAX_BODY_SIZE, "CA certificates").await?;
        let certs = parse_certs_only(&body)?;

        // Compute fingerprints
        let fingerprints = certs
            .iter()
            .map(Self::compute_fingerprint)
            .collect::<Result<Vec<_>>>()?;

        Ok((CaCertificates::new(certs), fingerprints))
    }

    /// Build the URL for an EST operation.
    fn build_url(&self, operation: &str) -> Url {
        let mut url = self.server_url.clone();

        let path = if let Some(ref label) = self.ca_label {
            format!("/.well-known/est/{}/{}", label, operation)
        } else {
            format!("/.well-known/est/{}", operation)
        };

        url.set_path(&path);
        url
    }

    /// Compute the SHA-256 fingerprint of a certificate.
    pub fn compute_fingerprint(cert: &Certificate) -> Result<[u8; 32]> {
        use der::Encode;

        let der = cert
            .to_der()
            .map_err(|e| EstError::certificate_parsing(format!("Failed to encode cert: {}", e)))?;

        Ok(crate::fips_crypto::sha256(&der))
    }

    /// Format a fingerprint as a colon-separated hex string.
    ///
    /// Example output: "AB:CD:EF:01:23:45:..."
    pub fn format_fingerprint(fp: &[u8; 32]) -> String {
        fp.iter()
            .map(|b| format!("{:02X}", b))
            .collect::<Vec<_>>()
            .join(":")
    }

    /// Parse a fingerprint from a colon-separated hex string.
    pub fn parse_fingerprint(s: &str) -> Result<[u8; 32]> {
        let bytes: Vec<u8> = s
            .split(':')
            .map(|hex| {
                u8::from_str_radix(hex.trim(), 16)
                    .map_err(|_| EstError::bootstrap_verification("Invalid fingerprint format"))
            })
            .collect::<Result<Vec<_>>>()?;

        if bytes.len() != 32 {
            return Err(EstError::bootstrap_verification(
                "Fingerprint must be 32 bytes (SHA-256)",
            ));
        }

        let mut fp = [0u8; 32];
        fp.copy_from_slice(&bytes);
        Ok(fp)
    }

    /// Verify a certificate against an expected fingerprint.
    pub fn verify_fingerprint(cert: &Certificate, expected: &[u8; 32]) -> Result<bool> {
        let actual = Self::compute_fingerprint(cert)?;
        Ok(&actual == expected)
    }

    /// Get the common name from a certificate's subject.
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

    /// Interactive verification helper.
    ///
    /// This provides a callback-based verification flow where the caller
    /// can prompt the user to verify fingerprints.
    pub async fn fetch_and_verify<F>(&self, verify_callback: F) -> Result<CaCertificates>
    where
        F: Fn(&Certificate, &[u8; 32]) -> bool,
    {
        let (certs, fingerprints) = self.fetch_ca_certs().await?;

        for (cert, fp) in certs.iter().zip(fingerprints.iter()) {
            if !verify_callback(cert, fp) {
                return Err(EstError::bootstrap_verification(format!(
                    "Fingerprint verification failed for: {}",
                    Self::get_subject_cn(cert).unwrap_or_else(|| "unknown".to_string())
                )));
            }
        }

        Ok(certs)
    }
}

/// Send a GET request to a server that is not verified. The client is new, so nothing of the
/// configuration goes along: no credentials, no client certificate and no headers. Its
/// connections and TLS sessions are not used again.
async fn request_unverified(
    url: Url,
    timeout: Duration,
    redirects: Policy,
) -> Result<reqwest::Response> {
    // Build client with TLS verification disabled
    let client = hardened_client_builder()?
        .timeout(timeout)
        .redirect(redirects)
        .danger_accept_invalid_certs(true)
        .build()
        .map_err(|e| EstError::tls(format!("Failed to build bootstrap client: {}", e)))?;

    Ok(client.get(url).send().await?)
}

/// Parse and check the URL of the server.
fn parse_server_url(text: &str) -> Result<Url> {
    let url = Url::parse(text)?;
    check_server_url(&url)?;
    Ok(url)
}

/// Accept an `https` URL without a user name or password. The errors show nothing of the URL.
fn check_server_url(url: &Url) -> Result<()> {
    if !url.username().is_empty() || url.password().is_some() {
        return Err(EstError::config(
            "The bootstrap server URL has a user name or password, but the server is not verified",
        ));
    }
    require_https(url)
}

/// Follow a redirect to another `https` URL.
fn check_redirect(attempt: Attempt<'_>) -> Action {
    // `previous` starts with the first URL, which was no redirect.
    if attempt.previous().len() > MAX_REDIRECTS {
        return attempt.error(format!("more than {MAX_REDIRECTS} redirects"));
    }
    if attempt.url().scheme() != "https" {
        return attempt.error("redirect to a scheme other than https");
    }
    attempt.follow()
}

/// Verify a list of certificates against expected fingerprints.
pub fn verify_all_fingerprints(certs: &CaCertificates, expected: &[[u8; 32]]) -> Result<bool> {
    if certs.len() != expected.len() {
        return Ok(false);
    }

    for (cert, exp_fp) in certs.iter().zip(expected.iter()) {
        if !BootstrapClient::verify_fingerprint(cert, exp_fp)? {
            return Ok(false);
        }
    }

    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // NOTE: Test code uses unwrap() deliberately - test fixtures are known valid
    // and panics in tests provide clear failure messages. See ERROR-HANDLING-PATTERNS.md
    // Pattern 5 for justification.

    #[test]
    fn test_format_fingerprint() {
        let fp = [0xABu8; 32];
        let formatted = BootstrapClient::format_fingerprint(&fp);
        assert!(formatted.starts_with("AB:AB:AB"));
        assert_eq!(formatted.len(), 95); // 32 * 2 + 31 colons
    }

    #[test]
    fn test_parse_fingerprint() {
        let s = "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:\
                 AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89";
        let fp = BootstrapClient::parse_fingerprint(s).unwrap();
        assert_eq!(fp[0], 0xAB);
        assert_eq!(fp[1], 0xCD);
    }

    #[test]
    fn test_parse_fingerprint_invalid() {
        // Too short
        let result = BootstrapClient::parse_fingerprint("AB:CD");
        assert!(result.is_err());

        // Invalid hex
        let result = BootstrapClient::parse_fingerprint("ZZ:ZZ:ZZ");
        assert!(result.is_err());
    }

    const NOT_FOUND: &str =
        "HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 5\r\n\r\nreply";

    /// Serve this response on each HTTPS connection with this TLS version. The certificate is
    /// for another host and from an unknown CA, which bootstrap mode accepts.
    fn https_server(
        version: &'static rustls::SupportedProtocolVersion,
        response: impl Into<String>,
    ) -> String {
        counting_server(version, response).0
    }

    /// The same, with the number of requests.
    fn counting_server(
        version: &'static rustls::SupportedProtocolVersion,
        response: impl Into<String>,
    ) -> (String, Arc<AtomicUsize>) {
        let response = response.into();
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
        use std::io::{Read, Write};

        let cert = include_bytes!("../tests/fixtures/certs/server.pem");
        let key = include_bytes!("../tests/fixtures/certs/server-key.pem");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[version])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from_pem_slice(cert).unwrap()],
                PrivateKeyDer::from_pem_slice(key).unwrap(),
            )
            .unwrap();
        let config = Arc::new(config);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        let requests = Arc::new(AtomicUsize::new(0));
        let counter = requests.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let connection = rustls::ServerConnection::new(config.clone()).unwrap();
                let mut tls = rustls::StreamOwned::new(connection, stream.unwrap());
                // Fails if the client refuses the handshake.
                if tls.read(&mut [0u8; 1024]).is_ok() {
                    counter.fetch_add(1, Ordering::SeqCst);
                    let _ = tls.write_all(response.as_bytes());
                    let _ = tls.flush();
                    let _ = tls.read(&mut [0u8; 1]);
                }
            }
        });
        (url, requests)
    }

    #[tokio::test]
    async fn test_server_without_tls13_is_refused() {
        let fetch = async |version| {
            let client = BootstrapClient::new(https_server(version, NOT_FOUND)).unwrap();
            client.fetch_ca_certs().await.unwrap_err()
        };
        // The answer arrived.
        let err = fetch(&rustls::version::TLS13).await;
        assert!(
            matches!(&err, EstError::ServerError { status: 404, .. }),
            "{err:?}"
        );
        let err = fetch(&rustls::version::TLS12).await;
        assert!(matches!(&err, EstError::Http(_)), "{err:?}");
    }

    #[tokio::test]
    async fn test_redirect_from_https_to_http_is_refused() {
        use std::error::Error;
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::any};

        let redirect_to = |target: &str| {
            let head = "HTTP/1.1 302 Found\r\nConnection: close\r\nContent-Length: 0\r\nLocation: ";
            https_server(&rustls::version::TLS13, format!("{head}{target}\r\n\r\n"))
        };
        let http = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(404))
            .mount(&http)
            .await;
        let client = BootstrapClient::new(redirect_to(&http.uri())).unwrap();
        let err = client.fetch_ca_certs().await.unwrap_err();
        let cause = match &err {
            EstError::Http(e) => e.source().map(ToString::to_string),
            _ => None,
        };
        assert!(
            cause.is_some_and(|c| c.contains("other than https")),
            "{err:?}"
        );
        assert!(http.received_requests().await.unwrap().is_empty());

        // From https to https on another port
        let https = https_server(&rustls::version::TLS13, NOT_FOUND);
        let client = BootstrapClient::new(redirect_to(&https)).unwrap();
        let err = client.fetch_ca_certs().await.unwrap_err();
        assert!(
            matches!(&err, EstError::ServerError { status: 404, .. }),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn test_number_of_redirects() {
        let (url, requests) = counting_server(
            &rustls::version::TLS13,
            "HTTP/1.1 302 Found\r\nConnection: close\r\nContent-Length: 0\r\n\
             Location: /again\r\n\r\n",
        );
        let client = BootstrapClient::new(url).unwrap();
        assert!(client.fetch_ca_certs().await.is_err());
        assert_eq!(requests.load(Ordering::SeqCst), MAX_REDIRECTS + 1);
    }

    /// No client is made, so there is no request.
    #[test]
    fn test_other_schemes_are_refused() {
        for scheme in ["http", "HTTP", "ftp", "ws", "file"] {
            let url = format!("{scheme}://est.example.com/");
            for client in [
                BootstrapClient::new(&url),
                BootstrapClient::with_ca_label(&url, "label"),
            ] {
                let err = client.unwrap_err();
                assert!(matches!(&err, EstError::Config(_)), "{err:?}");
                assert!(!err.to_string().contains("example"), "{err}");
            }
        }
    }

    /// No client is made, so there is no request and nothing to log.
    #[test]
    fn test_url_with_a_password_is_refused() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        for user in [
            "operator:hunter2",
            "operator",
            ":hunter2",
            "oper%61tor:hunter2",
        ] {
            for scheme in ["http", "https"] {
                let url = format!("{scheme}://{user}@{address}");
                for client in [
                    BootstrapClient::new(&url),
                    BootstrapClient::with_ca_label(&url, "label"),
                ] {
                    let err = client.unwrap_err();
                    let shown = format!("{err} {err:?}");
                    assert!(shown.contains("user name or password"), "{shown}");
                    for secret in ["hunter2", "oper", "@"] {
                        assert!(!shown.contains(secret), "{shown}");
                    }
                }
            }
        }
        let none = listener.accept().unwrap_err();
        assert_eq!(none.kind(), std::io::ErrorKind::WouldBlock);
    }

    #[tokio::test]
    async fn test_body_limit() {
        for status in ["200 OK", "500 Internal Server Error"] {
            for (size, too_large) in [(MAX_BODY_SIZE, false), (MAX_BODY_SIZE + 1, true)] {
                let url = https_server(
                    &rustls::version::TLS13,
                    format!(
                        "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {size}\r\n\r\n{}",
                        "x".repeat(size)
                    ),
                );
                let client = BootstrapClient::new(url).unwrap();
                let err = client.fetch_ca_certs().await.unwrap_err();
                let server_error = matches!(&err, EstError::ServerError { status: 500, .. });
                assert_eq!(server_error, status.starts_with("500"), "{err:?}");
                assert_eq!(err.to_string().contains("too large"), too_large);
            }
        }
    }

    /// A server that accepts the connection and sends nothing.
    #[tokio::test]
    async fn test_silent_server_times_out() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        let client = BootstrapClient::new(url).unwrap();
        let timeout = std::time::Duration::from_millis(200);
        let err = client.fetch_within(timeout).await.unwrap_err();
        assert!(
            matches!(&err, EstError::Http(e) if e.is_timeout()),
            "{err:?}"
        );
    }

    #[test]
    fn test_url_building() {
        let client = BootstrapClient::new("https://est.example.com").unwrap();
        let url = client.build_url("cacerts");
        assert_eq!(
            url.as_str(),
            "https://est.example.com/.well-known/est/cacerts"
        );

        let client_with_label =
            BootstrapClient::with_ca_label("https://est.example.com", "myca").unwrap();
        let url = client_with_label.build_url("cacerts");
        assert_eq!(
            url.as_str(),
            "https://est.example.com/.well-known/est/myca/cacerts"
        );
    }
}
