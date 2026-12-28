// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 U.S. Federal Government (in countries where recognized)

//! The bootstrap of `EstClient`: from an unverified `/cacerts` response to trust anchors.
//!
//! The request carries nothing secret. Only certificates that the fingerprint callback accepts
//! become trust anchors, and the caller builds a new client with them.
//!
//! # Security Controls
//!
//! **NIST SP 800-53 Rev 5:**
//! - IA-5(2): Public Key-Based Authentication (which trust anchors are accepted)
//! - SC-23: Session Authenticity (nothing else uses the unverified connection)
//! - SI-10: Information Input Validation (size, number and content of the certificates)

use der::Encode;
use der::pem::{LineEnding, encode_string};
use reqwest::StatusCode;
use rustls::pki_types::CertificateDer;
use std::time::{Instant, SystemTime};
use url::Url;
use x509_cert::Certificate;
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage};

use super::{BootstrapClient, MAX_BODY_SIZE, check_server_url, request_unverified};
use crate::config::{BootstrapConfig, EstClientConfig, TrustAnchors};
use crate::error::{EstError, Result};
use crate::tls::{read_body, same_origin_redirects};
use crate::types::{operations, parse_certs_only_at_most};

/// Most certificates in one response, those in other formats than X.509 included. Each one can
/// be a question to a person.
const MAX_CERTIFICATES: usize = 32;

/// The variables from which reqwest takes the proxy for an `https` URL.
const PROXY_VARIABLES: [&str; 4] = ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"];

/// A certificate that can be a trust anchor, if its fingerprint is accepted.
struct Candidate {
    fingerprint: [u8; 32],
    pem: Vec<u8>,
}

/// Fetch the CA certificates from the unverified server, ask the callback, and return the
/// accepted ones as [`TrustAnchors::Explicit`].
///
/// # Errors
///
/// Returns an error if the window has ended, the server URL or the proxy would expose a
/// password, the request fails, or no usable certificate is accepted.
pub(crate) async fn establish_trust(
    config: &EstClientConfig,
    bootstrap: &BootstrapConfig,
) -> Result<TrustAnchors> {
    check_window(bootstrap)?;
    check_bootstrap_url(&config.server_url)?;
    // reqwest skips a value that is not Unicode too.
    check_proxy(|name| std::env::var(name).ok())?;

    let certs = fetch(config).await?;
    let candidates = usable_candidates(&certs, SystemTime::now())?;
    let fingerprints = candidates.iter().map(|c| c.fingerprint).collect();
    let answers = ask(bootstrap, fingerprints).await?;

    // RFC 7030 §4.1.1: only what was authorized out of band is trusted. The other
    // certificates of the response are not used at all.
    let mut accepted = Vec::new();
    for (candidate, answer) in candidates.into_iter().zip(answers) {
        let fingerprint = BootstrapClient::format_fingerprint(&candidate.fingerprint);
        if answer {
            tracing::info!(%fingerprint, "Bootstrap: CA certificate accepted");
            accepted.push(candidate.pem);
        } else {
            tracing::warn!(%fingerprint, "Bootstrap: CA certificate refused");
        }
    }
    if accepted.is_empty() {
        return Err(EstError::bootstrap_verification(
            "No fingerprint of the CA certificates was accepted",
        ));
    }
    Ok(TrustAnchors::Explicit(accepted))
}

/// The URL check of `BootstrapClient`, and no query: the server is not verified.
fn check_bootstrap_url(url: &Url) -> Result<()> {
    check_server_url(url)?;
    if url.query().is_some() {
        return Err(EstError::config(
            "The bootstrap server URL has a query, but the server is not verified",
        ));
    }
    Ok(())
}

/// Refuse an `https` proxy with a password. While the server is not verified, the certificate
/// of the proxy is not verified either. The error does not show the value.
fn check_proxy(variable: impl Fn(&str) -> Option<String>) -> Result<()> {
    for name in PROXY_VARIABLES {
        let value = variable(name).unwrap_or_default().to_ascii_lowercase();
        if value.starts_with("https://") && value.contains('@') {
            return Err(EstError::config(format!(
                "{name} is an https proxy with a user name or password, which bootstrap mode \
                 cannot protect"
            )));
        }
    }
    Ok(())
}

fn check_window(bootstrap: &BootstrapConfig) -> Result<()> {
    if Instant::now() >= bootstrap.expires_at {
        return Err(window_ended());
    }
    Ok(())
}

fn window_ended() -> EstError {
    EstError::bootstrap_verification(
        "The bootstrap window has ended. Reconfigure with explicit trust anchors.",
    )
}

/// Fetch `/cacerts` over a connection of its own, which is closed at the end.
async fn fetch(config: &EstClientConfig) -> Result<Vec<Certificate>> {
    let url = config.build_url(operations::CACERTS);
    tracing::warn!(
        "Fetching CA certificates in bootstrap mode (no TLS verification): {}",
        url
    );
    let response = request_unverified(url, config.timeout, same_origin_redirects()).await?;

    // RFC 7030 §4.1.3: any code but 200 is an error. §4.1.1: no answer to an HTTP
    // authentication request. The text of the unverified server is left out.
    let status = response.status();
    if status != StatusCode::OK {
        return Err(EstError::server_error(
            status.as_u16(),
            "no CA certificates in bootstrap mode",
        ));
    }
    let body = read_body(response, MAX_BODY_SIZE, "CA certificates").await?;
    parse_certs_only_at_most(&body, MAX_CERTIFICATES)
}

/// The certificates that can be trust anchors at this time. The others are skipped, because a
/// server may still list an expired one.
fn usable_candidates(certs: &[Certificate], now: SystemTime) -> Result<Vec<Candidate>> {
    let mut candidates = Vec::new();
    // At most `MAX_CERTIFICATES`
    for cert in certs {
        // The fingerprint covers exactly the bytes that become the trust anchor.
        let der = cert.to_der()?;
        let fingerprint = crate::fips_crypto::sha256(&der);
        if let Err(reason) = check_usable(cert, &der, now) {
            tracing::warn!(
                fingerprint = %BootstrapClient::format_fingerprint(&fingerprint),
                %reason,
                "Bootstrap: certificate skipped"
            );
            continue;
        }
        let pem = encode_string("CERTIFICATE", LineEnding::LF, &der)
            .map_err(|e| EstError::certificate_parsing(format!("Failed to encode PEM: {e}")))?;
        candidates.push(Candidate {
            fingerprint,
            pem: pem.into_bytes(),
        });
    }
    if candidates.is_empty() {
        return Err(EstError::bootstrap_verification(
            "The response has no currently valid CA certificate",
        ));
    }
    Ok(candidates)
}

/// Whether this is a valid CA certificate at this time. rustls checks neither the validity
/// nor the extensions of a trust anchor.
fn check_usable(cert: &Certificate, der: &[u8], now: SystemTime) -> Result<()> {
    let unusable = |reason: &str| Err(EstError::certificate_parsing(reason));
    let tbs = cert.tbs_certificate();

    // RFC 5280 §4.2.1.9
    let constraints = tbs.get_extension::<BasicConstraints>()?;
    if !constraints.is_some_and(|(_, constraints)| constraints.ca) {
        return unusable("not a CA certificate");
    }
    // RFC 5280 §4.2.1.3
    let usage = tbs.get_extension::<KeyUsage>()?;
    if usage.is_some_and(|(_, usage)| !usage.key_cert_sign()) {
        return unusable("the key usage does not allow signing certificates");
    }
    let validity = tbs.validity();
    if now < validity.not_before.to_system_time() || now > validity.not_after.to_system_time() {
        return unusable("expired or not yet valid");
    }
    rustls::RootCertStore::empty()
        .add(CertificateDer::from(der))
        .map_err(|e| EstError::certificate_parsing(format!("not usable as trust anchor: {e}")))
}

/// Ask the callback about each fingerprint, off the async threads: it may ask a person. The
/// wait ends with the bootstrap window, and so do the questions.
async fn ask(bootstrap: &BootstrapConfig, fingerprints: Vec<[u8; 32]>) -> Result<Vec<bool>> {
    let bootstrap = bootstrap.clone();
    let expires_at = bootstrap.expires_at;
    let answers = tokio::task::spawn_blocking(move || {
        fingerprints
            .iter()
            .map(|fingerprint| {
                check_window(&bootstrap)?;
                Ok((bootstrap.verify_fingerprint)(fingerprint))
            })
            .collect::<Result<Vec<bool>>>()
    });
    let answers = tokio::time::timeout_at(expires_at.into(), answers)
        .await
        .map_err(|_| window_ended())?
        .map_err(|e| callback_failed(&e))??;
    // An answer that was ready when the window ended is too late as well.
    if Instant::now() >= expires_at {
        return Err(window_ended());
    }
    Ok(answers)
}

/// The error for a callback without an answer. It leaves out the text of a panic, which
/// `JoinError` would show: that is the application's.
fn callback_failed(error: &tokio::task::JoinError) -> EstError {
    EstError::bootstrap_verification(if error.is_panic() {
        "The fingerprint callback panicked"
    } else {
        "The fingerprint callback was cancelled"
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use der::DecodePem;
    use std::sync::Arc;
    use std::time::Duration;

    // NOTE: Test code uses unwrap() deliberately - test fixtures are known valid
    // and panics in tests provide clear failure messages. See ERROR-HANDLING-PATTERNS.md
    // Pattern 5 for justification.

    const CA: &[u8] = include_bytes!("../../tests/fixtures/certs/ca.pem");
    const SERVER: &[u8] = include_bytes!("../../tests/fixtures/certs/server.pem");

    fn bootstrap(
        window: Duration,
        verify: impl Fn(&[u8; 32]) -> bool + Send + Sync + 'static,
    ) -> BootstrapConfig {
        BootstrapConfig {
            verify_fingerprint: Arc::new(verify),
            expires_at: Instant::now() + window,
        }
    }

    #[test]
    fn url_with_anything_for_a_verified_server_is_refused() {
        let check = |url| check_bootstrap_url(&Url::parse(url).unwrap());
        assert!(check("https://est.example.com:8443").is_ok());
        for url in [
            "http://est.example.com",
            "https://user:hunter2@est.example.com",
            "https://user@est.example.com",
            "https://est.example.com/?token=hunter2",
        ] {
            let err = check(url).unwrap_err();
            assert!(matches!(&err, EstError::Config(_)), "{err:?}");
            assert!(!err.to_string().contains("hunter2"), "{err}");
        }
    }

    #[test]
    fn https_proxy_with_password_is_refused() {
        for name in PROXY_VARIABLES {
            let check =
                |value: &str| check_proxy(|variable| (variable == name).then(|| value.to_string()));
            for value in ["https://user:hunter2@proxy:8080", "HTTPS://user@proxy"] {
                let err = check(value).unwrap_err().to_string();
                assert!(err.contains(name), "{err}");
                assert!(!err.contains("hunter2") && !err.contains("user@"), "{err}");
            }
            for value in ["", "https://proxy:8080", "http://user:hunter2@proxy:8080"] {
                assert!(check(value).is_ok(), "{value}");
            }
        }
    }

    /// `openssl x509 -in tests/fixtures/certs/ca.pem -noout -fingerprint -sha256`
    #[test]
    fn only_a_valid_ca_certificate_is_a_candidate() {
        let ca = Certificate::from_pem(CA).unwrap();
        let server = Certificate::from_pem(SERVER).unwrap();
        let now = SystemTime::now();

        let candidates = usable_candidates(&[server.clone(), ca.clone()], now).unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(
            BootstrapClient::format_fingerprint(&candidates[0].fingerprint),
            "EB:89:7F:0B:F4:8A:E7:1B:00:91:3A:67:4D:86:E2:15:\
             D0:35:23:54:B4:8B:D8:A2:37:88:57:D4:14:EE:D9:3C"
        );
        assert_eq!(Certificate::from_pem(&candidates[0].pem).unwrap(), ca);

        // From 1975 to 4096
        let year = Duration::from_secs(365 * 24 * 60 * 60);
        for (cert, now) in [
            (server, now),
            (ca.clone(), SystemTime::UNIX_EPOCH),
            (ca, now + year * 3000),
        ] {
            assert!(usable_candidates(&[cert], now).is_err());
        }
        assert!(usable_candidates(&[], now).is_err());
    }

    /// A person who takes a second to answer. The callback is synchronous.
    fn slow_yes(_: &[u8; 32]) -> bool {
        std::thread::sleep(Duration::from_secs(1));
        true
    }

    #[tokio::test]
    async fn answers_count_only_within_the_window() {
        let minute = Duration::from_secs(60);
        let fingerprints = vec![[1; 32], [2; 32]];
        let config = bootstrap(minute, |fp| fp[0] == 2);
        let answers = ask(&config, fingerprints.clone()).await.unwrap();
        assert_eq!(answers, [false, true]);

        // Ready at once, but too late
        let config = bootstrap(Duration::ZERO, |_| true);
        assert!(check_window(&config).is_err());
        let err = ask(&config, fingerprints.clone()).await.unwrap_err();
        assert!(err.to_string().contains("window has ended"), "{err}");

        // Not ready
        let config = bootstrap(Duration::from_millis(100), slow_yes);
        let start = Instant::now();
        let err = ask(&config, fingerprints).await.unwrap_err();
        assert!(err.to_string().contains("window has ended"), "{err}");
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn panic_of_the_callback_is_an_error_without_its_text() {
        let config = bootstrap(Duration::from_secs(60), |_| panic!("hunter2"));
        let err = ask(&config, vec![[1; 32]]).await.unwrap_err();
        assert!(matches!(&err, EstError::BootstrapVerification(_)));
        assert!(err.to_string().contains("panicked"), "{err}");
        assert!(!format!("{err} {err:?}").contains("hunter2"));

        let task = tokio::spawn(std::future::pending::<()>());
        task.abort();
        let err = callback_failed(&task.await.unwrap_err());
        assert!(err.to_string().contains("cancelled"), "{err}");
    }

    #[tokio::test]
    async fn no_question_after_the_window() {
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (release, answer) = std::sync::mpsc::channel::<()>();
        let (counter, answer) = (asked.clone(), std::sync::Mutex::new(answer));
        let config = bootstrap(Duration::from_millis(500), move |_| {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            answer.lock().unwrap().recv().is_ok()
        });
        let answers = ask(&config, vec![[1; 32]; 3]);
        let answers = tokio::time::timeout(Duration::from_secs(10), answers).await;
        assert!(answers.expect("still waiting").is_err());
        drop(config);

        // The first answer comes now. The task drops the callback when it ends.
        release.send(()).unwrap();
        drop(release);
        let start = Instant::now();
        while Arc::strong_count(&asked) > 1 {
            assert!(start.elapsed() < Duration::from_secs(10), "still asking");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}
