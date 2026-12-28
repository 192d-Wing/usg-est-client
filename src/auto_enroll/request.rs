// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 U.S. Federal Government (in countries where recognized)

//! What the Windows service requests, and when. Nothing here needs Windows, so the tests run on
//! every platform.

use super::config::{AutoEnrollConfig, ExtendedKeyUsage, KeyUsage, RenewalConfig, SanConfig};
use crate::EnrollmentResultV2;
use crate::client::EstClient;
use crate::csr::HsmCsrBuilder;
use crate::error::{EstError, Result};
use crate::hsm::{KeyHandle, KeyProvider};
use const_oid::AssociatedOid;
use der::Decode;
use std::time::{Duration, SystemTime};
use x509_cert::Certificate;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{BasicConstraints, SubjectAltName};

/// What to do about the certificate of this machine.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Step {
    /// There is no certificate, or it has expired.
    Enroll,
    /// The certificate is due, and renewal is enabled.
    Renew,
    Nothing,
}

pub(super) fn next_step(
    current: Option<&Certificate>,
    renewal: &RenewalConfig,
    now: SystemTime,
) -> Step {
    let Some(current) = current else {
        tracing::info!("No existing certificate found, enrollment needed");
        return Step::Enroll;
    };
    let left = match expiry(current).duration_since(now) {
        Ok(left) if !left.is_zero() => left,
        _ => {
            tracing::warn!("Certificate has expired, enrollment needed");
            return Step::Enroll;
        }
    };
    let days = left.as_secs() / 86_400;
    let threshold = renewal.threshold_days;
    if left > threshold_of(renewal) {
        tracing::info!("Certificate is valid, expires in {days} days");
        return Step::Nothing;
    }
    tracing::info!("Certificate expires in {days} days (threshold: {threshold} days)");
    if renewal.enabled {
        Step::Renew
    } else {
        Step::Nothing
    }
}

fn expiry(certificate: &Certificate) -> SystemTime {
    let not_after = certificate.tbs_certificate().validity().not_after;
    SystemTime::UNIX_EPOCH + not_after.to_unix_duration()
}

fn threshold_of(renewal: &RenewalConfig) -> Duration {
    Duration::from_secs(u64::from(renewal.threshold_days) * 86_400)
}

/// A certificate in the store, and the container of its key.
pub(super) struct Stored<'a> {
    pub der: &'a [u8],
    pub key_container: Option<&'a str>,
}

/// The newest certificate that this service installed for this name, and that has not expired.
/// If all have expired, the newest of them.
///
/// The store can have other certificates for the same name, from ADCS for example, and the CA can
/// use another name than the request. So the key tells which ones are ours. A certificate without
/// a key is one whose installation was interrupted. A CA certificate is never ours: up to release
/// 2.2.0, the service connected its key to the first certificate of the response, whichever it was.
pub(super) fn current_certificate<'a>(
    store: impl Iterator<Item = Stored<'a>>,
    name: &str,
    now: SystemTime,
) -> Option<Certificate> {
    store
        .filter_map(|stored| {
            let made = key_time(stored.key_container?, name)?;
            let certificate = Certificate::from_der(stored.der).ok()?;
            if is_ca(&certificate) {
                return None;
            }
            let start = certificate.tbs_certificate().validity().not_before;
            // The clock of this machine can have been wrong when it made the key.
            let age = (start.to_unix_duration(), made);
            Some((expiry(&certificate) > now, age, certificate))
        })
        .max_by_key(|(is_valid, age, _)| (*is_valid, *age))
        .map(|(_, _, certificate)| certificate)
}

fn is_ca(certificate: &Certificate) -> bool {
    extension::<BasicConstraints>(certificate).is_some_and(|constraints| constraints.ca)
}

/// The label for a new key. `CngKeyProvider` makes the container name
/// `EST-<label>-<milliseconds>` from it.
pub(super) fn key_label(name: &str, is_renewal: bool) -> String {
    let renewal = if is_renewal { "renewal-" } else { "" };
    let time = time::OffsetDateTime::now_utc().unix_timestamp();
    format!("{name}-{renewal}{time}")
}

/// When the key in this container was made, if this service made it for this name.
fn key_time(container: &str, name: &str) -> Option<u64> {
    let label = container.strip_prefix("EST-")?;
    let (start, times) = label.split_at_checked(name.len())?;
    if !start.eq_ignore_ascii_case(name) {
        return None;
    }
    let times = times.strip_prefix('-')?;
    let (seconds, milliseconds) = times
        .strip_prefix("renewal-")
        .unwrap_or(times)
        .split_once('-')?;
    seconds.parse::<u64>().ok()?;
    milliseconds.parse().ok()
}

fn names(certificate: &Certificate) -> Vec<GeneralName> {
    extension::<SubjectAltName>(certificate).map_or_else(Vec::new, |names| names.0)
}

fn extension<T: AssociatedOid + for<'a> Decode<'a>>(certificate: &Certificate) -> Option<T> {
    let extensions = certificate.tbs_certificate().extensions();
    let mut extensions = extensions.into_iter().flatten();
    let extension = extensions.find(|extension| extension.extn_id == T::OID)?;
    T::from_der(extension.extn_value.as_bytes()).ok()
}

/// The certificate to renew, if the CA of this server issued it. Another CA, for example the
/// one before a migration, issued a certificate that this server cannot renew.
pub(super) async fn renewable(
    client: &EstClient,
    current: Certificate,
) -> Result<Option<Certificate>> {
    let authorities = client.get_ca_certs().await?;
    let issuer = current.tbs_certificate().issuer();
    let is_ours = authorities
        .certificates
        .iter()
        .any(|authority| authority.tbs_certificate().subject() == issuer);
    if !is_ours {
        tracing::warn!(
            "The issuer of the certificate, {issuer}, is not in the /cacerts response: \
             requesting a new certificate instead of a renewal"
        );
    }
    Ok(is_ours.then_some(current))
}

/// Request a certificate for this key: a renewal of `renewed` (RFC 7030 Section 4.2.2), or a new
/// one (Section 4.2.1).
///
/// Section 3.3.2 wants the client to use the renewed certificate in TLS, which this service
/// cannot do. A server can refuse the renewal for this reason. Then this requests a new
/// certificate, so that the machine is not left without one.
pub(super) async fn request_certificate<P: KeyProvider>(
    client: &EstClient,
    config: &AutoEnrollConfig,
    provider: &P,
    key: &KeyHandle,
    renewed: Option<&Certificate>,
) -> Result<Certificate> {
    if let Some(renewed) = renewed {
        warn_about_other_names(config, renewed);
        let request = certificate_request(config).renewal_of(renewed);
        let csr = request.build_with_provider(provider, key).await?;
        tracing::info!("Submitting re-enrollment request to EST server");
        match client.simple_reenroll_v2(&csr).await {
            Err(error) if is_refusal(&error) => tracing::warn!(
                "The EST server refused the renewal: {error}. Requesting a new certificate"
            ),
            result => return issued(config, result?),
        }
    }
    let request = certificate_request(config);
    let csr = request.build_with_provider(provider, key).await?;
    tracing::info!("Submitting enrollment request to EST server");
    issued(config, client.simple_enroll_v2(&csr).await?)
}

/// Whether the server does not let this client renew. RFC 7030 names no status for this, so it is
/// every client error except those that ask to try again later. Other errors can pass.
fn is_refusal(error: &EstError) -> bool {
    match error {
        EstError::AuthenticationRequired { .. } => true,
        EstError::ServerError { status, .. } => match status {
            408 | 425 | 429 => false,
            400..=499 | 501 => true,
            _ => false,
        },
        _ => false,
    }
}

/// The certificate in this result. The client has compared it with the key of the request.
fn issued(config: &AutoEnrollConfig, result: EnrollmentResultV2) -> Result<Certificate> {
    let certificate = match result {
        EnrollmentResultV2::Issued { certificate, .. } => *certificate,
        EnrollmentResultV2::Pending { retry_after } => {
            return Err(EstError::operational(format!(
                "The request is pending approval (retry after: {} seconds)",
                retry_after.as_secs()
            )));
        }
    };
    if is_ca(&certificate) {
        // current_certificate would not find it, so the next check would request another one.
        return Err(EstError::operational(
            "The server issued a CA certificate. It is not installed",
        ));
    }
    match expiry(&certificate).duration_since(SystemTime::now()) {
        Ok(left) if !left.is_zero() => {
            if left <= threshold_of(&config.renewal) {
                tracing::warn!(
                    "The new certificate is due for renewal already: reduce \
                     renewal.threshold_days, or the service requests one every hour"
                );
            }
            Ok(certificate)
        }
        _ => Err(EstError::operational(
            "The server issued a certificate that has expired. It is not installed",
        )),
    }
}

/// A renewal keeps the names of the certificate, so other names in the configuration would go
/// unnoticed.
fn warn_about_other_names(config: &AutoEnrollConfig, renewed: &Certificate) {
    if let Some(ref san) = config.certificate.san
        && !has_names(san, &names(renewed))
    {
        tracing::warn!(
            "certificate.san differs from the names of the current certificate. This service \
             keeps those of the certificate in a renewal"
        );
    }
}

/// Whether the configuration has the same names as the certificate.
fn has_names(san: &SanConfig, current: &[GeneralName]) -> bool {
    let count = san.dns.len() + san.ip.len() + san.email.len() + san.uri.len();
    count == current.len()
        && current.iter().all(|name| match name {
            GeneralName::DnsName(name) => san
                .dns
                .iter()
                .any(|dns| dns.eq_ignore_ascii_case(name.as_str())),
            GeneralName::IpAddress(name) => san.ip.iter().any(|ip| match ip {
                std::net::IpAddr::V4(ip) => ip.octets() == name.as_bytes(),
                std::net::IpAddr::V6(ip) => ip.octets() == name.as_bytes(),
            }),
            GeneralName::Rfc822Name(name) => san.email.iter().any(|email| email == name.as_str()),
            GeneralName::UniformResourceIdentifier(name) => {
                san.uri.iter().any(|uri| uri == name.as_str())
            }
            _ => false,
        })
}

/// The request that the `[certificate]` section describes.
fn certificate_request(config: &AutoEnrollConfig) -> HsmCsrBuilder {
    let certificate = &config.certificate;
    let mut builder = HsmCsrBuilder::new().common_name(&certificate.common_name);
    if let Some(ref organization) = certificate.organization {
        builder = builder.organization(organization);
    }
    if let Some(ref unit) = certificate.organizational_unit {
        builder = builder.organizational_unit(unit);
    }
    if let Some(ref country) = certificate.country {
        builder = builder.country(country);
    }
    if let Some(ref state) = certificate.state {
        builder = builder.state(state);
    }
    if let Some(ref locality) = certificate.locality {
        builder = builder.locality(locality);
    }
    if let Some(ref san) = certificate.san {
        builder = san.dns.iter().fold(builder, HsmCsrBuilder::san_dns);
        builder = san.ip.iter().copied().fold(builder, HsmCsrBuilder::san_ip);
        builder = san.email.iter().fold(builder, HsmCsrBuilder::san_email);
        builder = san.uri.iter().fold(builder, HsmCsrBuilder::san_uri);
    }
    if let Some(ref extensions) = certificate.extensions {
        for usage in &extensions.key_usage {
            builder = match usage {
                KeyUsage::DigitalSignature => builder.key_usage_digital_signature(),
                KeyUsage::KeyEncipherment => builder.key_usage_key_encipherment(),
                KeyUsage::KeyAgreement => builder.key_usage_key_agreement(),
                _ => builder, // refused by AutoEnrollConfig::validate
            };
        }
        for usage in &extensions.extended_key_usage {
            builder = match usage {
                ExtendedKeyUsage::ClientAuth => builder.extended_key_usage_client_auth(),
                ExtendedKeyUsage::ServerAuth => builder.extended_key_usage_server_auth(),
                _ => builder, // refused by AutoEnrollConfig::validate
            };
        }
    }
    builder
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::EstClientConfig;
    use crate::hsm::{KeyAlgorithm, SoftwareKeyProvider};
    use base64::prelude::*;
    use der::Encode;
    use rcgen::{CertificateParams, DnType, Issuer, KeyPair};
    use wiremock::matchers::path;
    use wiremock::{Mock, MockServer, ResponseTemplate};
    use x509_cert::request::CertReq;

    const DAY: Duration = Duration::from_secs(86_400);

    fn authority(name: &str) -> (Certificate, Issuer<'static, KeyPair>) {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, name);
        let certificate = params.self_signed(&key).unwrap();
        let certificate = Certificate::from_der(certificate.der()).unwrap();
        (certificate, Issuer::new(params, key))
    }

    /// A certificate that ends in this number of days, and an hour.
    fn issue(issuer: &Issuer<'static, KeyPair>, cn: &str, dns: &[&str], days: u32) -> Vec<u8> {
        issue_with(issuer, cn, dns, days, |_| ())
    }

    /// The same after `change`.
    fn issue_with(
        issuer: &Issuer<'static, KeyPair>,
        cn: &str,
        dns: &[&str],
        days: u32,
        change: impl FnOnce(&mut CertificateParams),
    ) -> Vec<u8> {
        let dns: Vec<String> = dns.iter().map(ToString::to_string).collect();
        let mut params = CertificateParams::new(dns).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, cn);
        // Something that the configuration does not have
        let name = &mut params.distinguished_name;
        name.push(DnType::OrganizationName, "Added, by the CA");
        params.not_after = (SystemTime::now() + DAY * days + Duration::from_secs(3600)).into();
        change(&mut params);
        let key = KeyPair::generate().unwrap();
        params.signed_by(&key, issuer).unwrap().der().to_vec()
    }

    fn config(url: &str) -> AutoEnrollConfig {
        AutoEnrollConfig::from_toml(&format!(
            "[server]\nurl = '{url}'\n[trust]\nmode = 'webpki'\n[certificate]\n\
             common_name = 'pc1.example.com'\n[certificate.san]\ndns = ['new.example.com']\n\
             [certificate.extensions]\nkey_usage = ['digital_signature']\n"
        ))
        .unwrap()
    }

    #[test]
    fn step_follows_the_expiry_and_the_settings() {
        let (_, issuer) = authority("CA");
        let der = issue(&issuer, "pc1.example.com", &[], 30);
        let certificate = Certificate::from_der(&der).unwrap();
        let end = expiry(&certificate);
        let mut renewal = config("https://est.example.com").renewal;
        renewal.threshold_days = 30;
        let step = |renewal: &RenewalConfig, now| next_step(Some(&certificate), renewal, now);

        assert_eq!(next_step(None, &renewal, end), Step::Enroll);
        assert_eq!(step(&renewal, end), Step::Enroll);
        assert_eq!(step(&renewal, end + DAY), Step::Enroll);
        assert_eq!(step(&renewal, end - DAY), Step::Renew);
        assert_eq!(step(&renewal, end - DAY * 30), Step::Renew);
        assert_eq!(step(&renewal, end - DAY * 31), Step::Nothing);
        renewal.enabled = false;
        assert_eq!(step(&renewal, end - DAY), Step::Nothing);
        assert_eq!(step(&renewal, end), Step::Enroll);
    }

    #[test]
    fn current_certificate_is_the_newest_with_a_key_of_the_service() {
        let (_, issuer) = authority("CA");
        let old = issue(&issuer, "pc1.example.com", &[], 60);
        // The CA may shorten the lifetime and change the name.
        let new = issue(&issuer, "Workstation 7", &[], 5);
        let expired = issue(&issuer, "pc1.example.com", &[], 1);
        let other = issue(&issuer, "pc1.example.com", &["pc1.example.com"], 3650);
        let now = SystemTime::now() + DAY * 2;
        let find = |store: &[(&Vec<u8>, Option<&str>)]| {
            let store = store.iter().map(|(der, key_container)| Stored {
                der,
                key_container: *key_container,
            });
            current_certificate(store, "pc1.example.com", now)
                .map(|certificate| certificate.to_der().unwrap())
        };
        let first = Some("EST-pc1.example.com-1700000000-1700000000001");
        let second = Some("EST-PC1.example.com-renewal-1700000005-1700000005001");
        let third = Some("EST-pc1.example.com-renewal-1700000009-1700000009001");

        assert_eq!(find(&[(&old, first), (&new, second)]), Some(new.clone()));
        assert_eq!(find(&[(&new, second), (&old, first)]), Some(new.clone()));
        // One that has expired does not hide a valid one.
        assert_eq!(find(&[(&new, second), (&expired, third)]), Some(new));
        assert_eq!(find(&[(&expired, third)]), Some(expired));

        // A key that was made while the clock was ahead does not make a certificate newer.
        let later = issue_with(&issuer, "pc1.example.com", &[], 60, |params| {
            params.not_before = SystemTime::now().into();
        });
        assert_eq!(find(&[(&later, first), (&old, third)]), Some(later));
        // The CA certificate, connected to the key by an earlier release
        let ca = issue_with(&issuer, "CA", &[], 3650, |params| {
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        });
        assert_eq!(find(&[(&ca, third)]), None);
        assert_eq!(find(&[(&ca, third), (&old, first)]), Some(old));
        for container in [
            None,
            Some("te-Machine-1700000000"),
            Some("EST-pc1.example.com"),
            Some("EST-pc1.example.com-x-1700000000001"),
            Some("EST-pc1.example.com.other.org-1700000000-1700000000001"),
            Some("EST-pc11example.com-1700000000-1700000000001"),
            Some("EST-pc1.example.co\u{e9}-1700000000-1700000000001"),
        ] {
            assert_eq!(find(&[(&other, container)]), None, "{container:?}");
        }
        assert_eq!(find(&[(&b"broken".to_vec(), first)]), None);
    }

    /// `CngKeyProvider` makes the container name from the label. This is its format.
    #[test]
    fn key_label_is_recognized() {
        for is_renewal in [false, true] {
            let label = key_label("PC1", is_renewal);
            assert_eq!(key_time(&format!("EST-{label}-42"), "pc1"), Some(42));
            #[cfg(windows)]
            {
                use crate::windows::cng::CngKeyProvider;
                let container = CngKeyProvider::generate_container_name(Some(&label));
                assert!(key_time(&container, "pc1").is_some(), "{container}");
            }
        }
    }

    #[test]
    fn names_are_compared_in_both_directions() {
        let (_, issuer) = authority("CA");
        let compare = |names_in_certificate: &[&str]| {
            let der = issue(&issuer, "pc1", names_in_certificate, 5);
            let certificate = Certificate::from_der(&der).unwrap();
            let config = config("https://est.example.com");
            has_names(&config.certificate.san.unwrap(), &names(&certificate))
        };
        assert!(compare(&["new.example.com"]));
        assert!(!compare(&["old.example.com"]));
        assert!(!compare(&["new.example.com", "old.example.com"]));
        assert!(!compare(&[]));
    }

    /// The last request that the server got on this path.
    async fn last_request(server: &MockServer, operation: &str) -> CertReq {
        let requests = server.received_requests().await.unwrap();
        let request = requests.last().unwrap();
        assert!(request.url.path().ends_with(operation), "{}", request.url);
        let body: Vec<u8> = request.body.clone();
        let body: Vec<u8> = body
            .into_iter()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        CertReq::from_der(&BASE64_STANDARD.decode(body).unwrap()).unwrap()
    }

    fn certs_only(certificate: Certificate) -> String {
        let content = cms::content_info::ContentInfo::try_from(certificate).unwrap();
        BASE64_STANDARD.encode(content.to_der().unwrap())
    }

    /// A server with this CA that gives these answers.
    async fn server(ca: Certificate, enroll: (u16, String), reenroll: u16) -> MockServer {
        let server = MockServer::start().await;
        let answer = |status, body: String| {
            ResponseTemplate::new(status)
                .insert_header("Retry-After", "60")
                .set_body_string(body)
        };
        for (operation, answer) in [
            ("cacerts", answer(200, certs_only(ca))),
            ("simpleenroll", answer(enroll.0, enroll.1)),
            ("simplereenroll", answer(reenroll, String::new())),
        ] {
            Mock::given(path(format!("/.well-known/est/{operation}")))
                .respond_with(answer)
                .mount(&server)
                .await;
        }
        server
    }

    /// Request a certificate from this server for a new key.
    async fn request(server: &MockServer, renewed: Option<&Certificate>) -> Result<Certificate> {
        let provider = SoftwareKeyProvider::new();
        let key = provider
            .generate_key_pair(KeyAlgorithm::EcdsaP384, Some("key"))
            .await?;
        let config = config("https://est.example.com");
        request_certificate(&client(server).await, &config, &provider, &key, renewed).await
    }

    async fn client(server: &MockServer) -> EstClient {
        let builder = EstClientConfig::builder().server_url(server.uri()).unwrap();
        let config = builder.trust_any_insecure().build().unwrap();
        EstClient::new(config).await.unwrap()
    }

    fn contains(request: &CertReq, name: &[u8]) -> bool {
        let der = request.to_der().unwrap();
        der.windows(name.len()).any(|window| window == name)
    }

    #[tokio::test]
    async fn renewal_keeps_the_names_and_uses_simplereenroll() {
        let (ca, issuer) = authority("EST CA");
        let server = server(ca, (202, String::new()), 202).await;
        let der = issue(&issuer, "pc1.example.com", &["old.example.com"], 5);
        let current = Certificate::from_der(&der).unwrap();
        let error = request(&server, Some(&current)).await.unwrap_err();
        assert!(error.to_string().contains("pending"), "{error}");
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
        let request = last_request(&server, "/simplereenroll").await;
        assert_eq!(&request.info.subject, current.tbs_certificate().subject());
        assert!(contains(&request, b"old.example.com"));
        assert!(!contains(&request, b"new.example.com"));
        // id-ce-keyUsage, from the configuration
        assert!(contains(&request, &[6, 3, 0x55, 0x1d, 0x0f]));
    }

    #[tokio::test]
    async fn refused_renewal_becomes_an_enrollment() {
        let (ca, issuer) = authority("EST CA");
        let der = issue(&issuer, "pc1.example.com", &["old.example.com"], 5);
        let current = Certificate::from_der(&der).unwrap();
        for (status, is_refusal) in [
            (401, true),
            (403, true),
            (404, true),
            (501, true),
            (400, true),
            (422, true),
            (429, false),
            (500, false),
            (503, false),
        ] {
            let server = server(ca.clone(), (202, String::new()), status).await;
            assert!(request(&server, Some(&current)).await.is_err());
            let count = server.received_requests().await.unwrap().len();
            assert_eq!(count, if is_refusal { 2 } else { 1 }, "{status}");
            if is_refusal {
                let request = last_request(&server, "/simpleenroll").await;
                assert!(contains(&request, b"new.example.com"));
                assert!(!contains(&request, b"old.example.com"));
            }
        }
    }

    #[test]
    fn useless_certificates_are_refused() {
        let (_, issuer) = authority("CA");
        let config = config("https://est.example.com");
        let issued = |days, change: fn(&mut CertificateParams)| {
            let der = issue_with(&issuer, "pc1.example.com", &[], days, change);
            let result = EnrollmentResultV2::Issued {
                certificate: Box::new(Certificate::from_der(&der).unwrap()),
                intermediates: Vec::new(),
            };
            issued(&config, result).map_err(|e| e.to_string())
        };
        assert!(issued(90, |_| ()).is_ok());
        let ca = issued(90, |params| {
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        });
        assert!(ca.unwrap_err().contains("CA certificate"));
        let expired = issued(90, |params| {
            params.not_after = (SystemTime::now() - DAY).into();
        });
        assert!(expired.unwrap_err().contains("expired"));
    }

    /// A server that sends the CA certificate, or one for another key.
    #[tokio::test]
    async fn certificate_for_another_key_is_refused() {
        let (ca, issuer) = authority("EST CA");
        let der = issue(&issuer, "pc1.example.com", &["new.example.com"], 90);
        for wrong in [ca.clone(), Certificate::from_der(&der).unwrap()] {
            let server = server(ca.clone(), (200, certs_only(wrong)), 500).await;
            let error = request(&server, None).await.unwrap_err();
            assert!(!error.to_string().contains("pending"), "{error}");
        }
    }

    #[tokio::test]
    async fn certificate_of_another_ca_is_not_renewed() {
        let (ca, issuer) = authority("EST CA");
        let (_, other) = authority("Other CA");
        let server = server(ca, (202, String::new()), 202).await;
        let client = client(&server).await;
        for (issuer, is_renewable) in [(&issuer, true), (&other, false)] {
            let der = issue(issuer, "pc1.example.com", &[], 5);
            let current = Certificate::from_der(&der).unwrap();
            let renewed = renewable(&client, current).await.unwrap();
            assert_eq!(renewed.is_some(), is_renewable);
        }
    }
}
