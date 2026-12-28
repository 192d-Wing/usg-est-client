// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 U.S. Federal Government (in countries where recognized)

//! Which servers `EstClient` trusts, and what it sends before and after that is decided.

use super::est_tls_server::pki::{Ca, certs_only, pem};
use super::est_tls_server::{Connection, EstTlsServer, Identity, Reply, response};
use base64::prelude::*;
use rcgen::{CertificateParams, CustomExtension, IsCa, KeyUsagePurpose, date_time_ymd};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use usg_est_client::bootstrap::BootstrapClient;
use usg_est_client::{CmcRequest, EstClient, EstClientConfig, EstClientConfigBuilder, EstError};

const PASSWORD: &str = "hunter2";
const HEADER: (&str, &str) = ("X-Api-Key", "secret-header");
/// The bootstrap window where a test waits for its end. Long enough for a loaded machine to
/// get through the request.
const WINDOW: Duration = Duration::from_secs(2);
const PENDING: (&str, &str) = ("202 Accepted", "Retry-After: 60\r\n");
const REDIRECTS: [&str; 3] = [
    "302 Found",
    "307 Temporary Redirect",
    "308 Permanent Redirect",
];

/// A client key that stays in a token, for rustls.
#[derive(Debug)]
struct Token(Arc<rustls::sign::CertifiedKey>);

impl rustls::client::ResolvesClientCert for Token {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[rustls::SignatureScheme],
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.0.clone())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// A configuration with every kind of secret, and the client certificate it presents. Its key
/// is in a token or in PEM.
fn with_secrets(url: &str, token: bool) -> (EstClientConfigBuilder, Vec<u8>) {
    let client = Ca::new("Client CA").issue("client.example.com");
    let certificate = client.chain[0].to_vec();
    let builder = EstClientConfig::builder()
        .server_url(url)
        .unwrap()
        .http_auth("operator", PASSWORD)
        .add_header(HEADER.0, HEADER.1);
    let builder = if token {
        let key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&client.key).unwrap();
        let key = rustls::sign::CertifiedKey::new(client.chain.clone(), key);
        builder.client_identity_resolver(Arc::new(Token(Arc::new(key))))
    } else {
        builder.client_identity_pem(
            pem("CERTIFICATE", &certificate),
            pem("PRIVATE KEY", client.key.secret_der()),
        )
    };
    (builder, certificate)
}

/// A client with the secrets that bootstraps with this callback.
async fn bootstrap(
    server: &EstTlsServer,
    verify: impl Fn(&[u8; 32]) -> bool + Send + Sync + 'static,
) -> Result<EstClient, EstError> {
    let builder = with_secrets(&server.url(), false).0;
    EstClient::new(builder.trust_bootstrap(verify).build().unwrap()).await
}

/// A callback that accepts this CA only.
fn only(ca: &Ca) -> impl Fn(&[u8; 32]) -> bool + Send + Sync + 'static {
    let expected = ca.fingerprint();
    move |fingerprint| *fingerprint == expected
}

/// `/cacerts` with this list on the first connection, and `202 Accepted` on the others.
fn server(first: Arc<Identity>, later: Arc<Identity>, ca_certs: &[&Ca]) -> EstTlsServer {
    let ca_certs = certs_only(ca_certs);
    EstTlsServer::start(move |number| match number {
        0 => Reply {
            identity: first.clone(),
            response: response("200 OK", "", &ca_certs),
        },
        _ => Reply {
            identity: later.clone(),
            response: response(PENDING.0, PENDING.1, ""),
        },
    })
}

/// A server with one certificate and one response.
fn constant_server(identity: Arc<Identity>, response: Vec<u8>) -> EstTlsServer {
    EstTlsServer::start(move |_| Reply {
        identity: identity.clone(),
        response: response.clone(),
    })
}

/// A listener that no client may connect to.
struct Trap(TcpListener);

impl Trap {
    fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        Self(listener)
    }

    fn url(&self, scheme: &str) -> String {
        format!("{scheme}://{}", self.0.local_addr().unwrap())
    }

    fn assert_unused(&self) {
        let none = self.0.accept().unwrap_err();
        assert_eq!(none.kind(), std::io::ErrorKind::WouldBlock);
    }
}

fn csr() -> Vec<u8> {
    use rustls::pki_types::{CertificateSigningRequestDer, pem::PemObject};
    let csr = include_bytes!("../../fixtures/csr/ec-p256-sha256.pem");
    CertificateSigningRequestDer::from_pem_slice(csr)
        .unwrap()
        .to_vec()
}

/// Call each operation once: its name in the URL, whether it sends the CSR, and the result.
async fn every_operation(client: &EstClient) -> Vec<(&'static str, bool, Result<(), EstError>)> {
    let csr = csr();
    let cmc = CmcRequest::new(csr.clone());
    vec![
        ("cacerts", false, client.get_ca_certs().await.map(drop)),
        (
            "csrattrs",
            false,
            client.get_csr_attributes().await.map(drop),
        ),
        (
            "simpleenroll",
            true,
            client.simple_enroll(&csr).await.map(drop),
        ),
        (
            "simpleenroll",
            true,
            client.simple_enroll_v2(&csr).await.map(drop),
        ),
        (
            "simplereenroll",
            true,
            client.simple_reenroll(&csr).await.map(drop),
        ),
        (
            "simplereenroll",
            true,
            client.simple_reenroll_v2(&csr).await.map(drop),
        ),
        (
            "serverkeygen",
            true,
            client.server_keygen(&csr).await.map(drop),
        ),
        ("fullcmc", true, client.full_cmc(&cmc).await.map(drop)),
    ]
}

/// The first request has these headers only, and no client certificate.
fn assert_no_secret(bootstrap: &Connection) {
    assert_eq!(bootstrap.client_certificate, None);
    let lines: Vec<&str> = bootstrap.request.trim_end().lines().collect();
    assert_eq!(lines[0], "GET /.well-known/est/cacerts HTTP/1.1");
    let mut names: Vec<&str> = lines[1..]
        .iter()
        .map(|line| line.split(':').next().unwrap())
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["accept", "host"]);
}

/// A request with the CSR and all secrets of the configuration.
fn assert_all_secrets(connection: &Connection, certificate: &[u8]) {
    assert_eq!(connection.client_certificate.as_deref(), Some(certificate));
    let request = &connection.request;
    let basic = BASE64_STANDARD.encode(format!("operator:{PASSWORD}"));
    assert!(request.contains(&format!("Basic {basic}")), "{request}");
    assert!(request.contains(HEADER.1), "{request}");
    assert!(request.contains(&BASE64_STANDARD.encode(csr())));
}

/// The handshake failed at the certificate of the server, so nothing followed it.
fn assert_nothing_sent(connection: &Connection) {
    assert!(!connection.handshake);
    assert_eq!(connection.client_certificate, None);
    assert_eq!(connection.request, "");
}

fn assert_is_redirect(result: Result<impl Sized, EstError>, what: &str) {
    match result {
        Err(EstError::Http(e)) if e.is_redirect() => {}
        Err(e) => panic!("{what}: {e:?}"),
        Ok(_) => panic!("{what}: followed"),
    }
}

/// The secrets go over the verified connections, and not over the first one.
#[tokio::test]
async fn accepted_fingerprint_gives_a_verified_client() {
    for token in [false, true] {
        let (root, other) = (Ca::new("Root"), Ca::new("Other"));
        let identity = root.issue("127.0.0.1");
        let ca_certs = certs_only(&[&other, &root]);
        let attributes = include_str!("../../fixtures/pkcs7/csrattrs.b64");
        let server = EstTlsServer::start(move |number| Reply {
            identity: identity.clone(),
            response: match number {
                0 | 1 => response("200 OK", "", &ca_certs),
                2 => response("200 OK", "", attributes),
                3..=6 => response(PENDING.0, PENDING.1, ""),
                _ => response("404 Not Found", "", ""),
            },
        });
        let (builder, certificate) = with_secrets(&server.url(), token);
        let config = builder.trust_bootstrap(only(&root)).build().unwrap();

        let client = EstClient::new(config).await.unwrap();
        let results = every_operation(&client).await;

        let connections = server.connections();
        assert_eq!(connections.len(), 1 + results.len());
        assert_no_secret(&connections[0]);
        // A new TLS session. Later ones can resume the verified one.
        assert!(!connections[1].resumed);
        for (connection, (operation, sends_csr, result)) in connections[1..].iter().zip(&results) {
            match result {
                Ok(()) => {}
                Err(EstError::NotSupported { .. }) => {
                    assert!(["serverkeygen", "fullcmc"].contains(operation));
                }
                Err(e) => panic!("{operation}: {e:?}"),
            }
            let path = format!(" /.well-known/est/{operation} HTTP/1.1\r\n");
            assert!(connection.request.contains(&path), "{connection:?}");
            assert_eq!(connection.client_certificate.as_ref(), Some(&certificate));
            assert!(connection.request.contains(HEADER.1));
            if *sends_csr {
                assert_all_secrets(connection, &certificate);
            }
        }
    }
}

#[tokio::test]
async fn refused_fingerprint_ends_the_bootstrap() {
    let root = Ca::new("Root");
    let identity = root.issue("127.0.0.1");
    let server = server(identity.clone(), identity, &[&root]);
    let err = bootstrap(&server, only(&Ca::new("Root")))
        .await
        .unwrap_err();
    assert!(
        matches!(&err, EstError::BootstrapVerification(_)),
        "{err:?}"
    );
    assert_eq!(server.connections().len(), 1);
}

/// An attacker can relay the genuine list, but has no certificate from an accepted CA. One
/// from a CA that was in the list and refused does not help either.
#[tokio::test]
async fn server_without_accepted_certificate_gets_nothing() {
    let (root, refused) = (Ca::new("Root"), Ca::new("Refused"));
    let expired = |params: &mut CertificateParams| params.not_after = date_time_ymd(2020, 1, 1);
    for later in [
        refused.issue("127.0.0.1"),
        Ca::new("Root").issue("127.0.0.1"),
        root.issue("est.example.com"),
        Arc::new(root.issue_with(&["127.0.0.1"], expired)),
    ] {
        for token in [false, true] {
            let first = root.issue("127.0.0.1");
            let server = server(first, later.clone(), &[&root, &refused]);
            let builder = with_secrets(&server.url(), token).0;
            let config = builder.trust_bootstrap(only(&root)).build().unwrap();

            let client = EstClient::new(config).await.unwrap();
            let results = every_operation(&client).await;
            for (operation, _, result) in &results {
                let err = result.as_ref().unwrap_err();
                assert!(matches!(err, EstError::Http(_)), "{operation}: {err:?}");
                let shown = format!("{err} {err:?}");
                assert!(!shown.contains(PASSWORD) && !shown.contains(HEADER.1));
            }

            let connections = server.connections();
            assert_eq!(connections.len(), 1 + results.len());
            connections[1..].iter().for_each(assert_nothing_sent);
        }
    }
}

/// One accepted certificate is enough: the root if the server sends the intermediate, or the
/// issuing CA itself.
#[tokio::test]
async fn root_or_issuing_ca_can_be_accepted() {
    let root = Ca::new("Root");
    let issuing = root.intermediate("Issuing");
    for (accepted, sends_intermediate, works) in [
        (&root, true, true),
        (&root, false, false),
        (&issuing, true, true),
        (&issuing, false, true),
    ] {
        let mut identity = issuing.issue_with(&["127.0.0.1"], |_| ());
        if sends_intermediate {
            identity.chain.push(issuing.certificate.clone());
        }
        let identity = Arc::new(identity);
        let server = server(identity.clone(), identity, &[&root, &issuing]);
        let client = bootstrap(&server, only(accepted)).await.unwrap();
        assert_eq!(client.simple_enroll(&csr()).await.is_ok(), works);
        assert_eq!(server.connections().len(), 2);
    }
}

/// The callback is asked only about certificates that can be trust anchors.
#[tokio::test]
async fn unusable_certificate_is_never_accepted() {
    let good = Ca::new("Good");
    let unusable = [
        Ca::with("No constraints", |params| params.is_ca = IsCa::NoCa),
        Ca::with("Not a CA", |params| params.is_ca = IsCa::ExplicitNoCa),
        Ca::with("CRLs only", |params| {
            params.key_usages = vec![KeyUsagePurpose::CrlSign];
        }),
        Ca::with("Expired", |params| {
            params.not_after = date_time_ymd(2020, 1, 1);
        }),
        Ca::with("Not yet valid", |params| {
            params.not_before = date_time_ymd(4000, 1, 1);
        }),
        // RFC 5280 §4.2: an extension must not occur twice. Here the name constraints do.
        Ca::with("Repeated extension", |params| {
            let extension = CustomExtension::from_oid_content(&[2, 5, 29, 30], vec![0x30, 0]);
            params.custom_extensions = vec![extension.clone(), extension];
        }),
    ];
    let many = [&good; 33];
    let mut cases: Vec<(Vec<&Ca>, usize)> = vec![
        (vec![], 0),
        (many.to_vec(), 0),
        (many[1..].to_vec(), 32),
        (unusable.iter().chain([&good]).collect(), 1),
    ];
    cases.extend(unusable.iter().map(|ca| (vec![ca], 0)));

    for (ca_certs, questions) in cases {
        let identity = good.issue("127.0.0.1");
        let server = server(identity.clone(), identity, &ca_certs);
        let (asked, expected) = (Arc::new(AtomicUsize::new(0)), good.fingerprint());
        let counter = asked.clone();
        let result = bootstrap(&server, move |fingerprint| {
            assert_eq!(*fingerprint, expected);
            counter.fetch_add(1, Ordering::SeqCst);
            true
        })
        .await;
        assert_eq!(asked.load(Ordering::SeqCst), questions);
        match result {
            Ok(client) => {
                assert_ne!(questions, 0);
                assert!(client.simple_enroll(&csr()).await.is_ok());
            }
            Err(_) => assert_eq!(questions, 0),
        }
        assert_eq!(server.connections().len(), 1 + questions.min(1));
    }
}

/// Only a complete `200 OK` counts, and there is no answer to a request for a password.
#[tokio::test]
async fn other_response_ends_the_bootstrap() {
    let root = Ca::new("Root");
    let list = certs_only(&[&root]);
    let challenge = "WWW-Authenticate: Basic realm=\"attacker\"\r\n";
    let too_long = "x".repeat(1024 * 1024 + 1);
    let without_length = format!("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{too_long}");
    for (reply, expected) in [
        (response("401 Unauthorized", challenge, &list), "401"),
        (response("201 Created", "", &list), "201"),
        (response(PENDING.0, PENDING.1, &list), "202"),
        (response("500 attacker", "", "attacker"), "500"),
        (response("200 OK", "", &too_long), "too large"),
        (without_length.into_bytes(), "too large"),
        (response("200 OK", "", &list[..list.len() / 2]), ""),
    ] {
        let server = constant_server(root.issue("127.0.0.1"), reply);
        let err = bootstrap(&server, |_| panic!("asked")).await.unwrap_err();
        let shown = format!("{err} {err:?}");
        assert!(shown.contains(expected), "{shown}");
        assert!(!shown.contains("attacker"), "{shown}");
        let connections = server.connections();
        assert_eq!(connections.len(), 1);
        assert_no_secret(&connections[0]);
    }

    // No response at all
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("https://{}", silent.local_addr().unwrap());
    let builder = with_secrets(&url, false).0.trust_bootstrap(|_| true);
    let config = builder.timeout(Duration::from_millis(200)).build();
    let err = EstClient::new(config.unwrap()).await.unwrap_err();
    assert!(matches!(&err, EstError::Http(e) if e.is_timeout()));
}

/// A redirect of the bootstrap request, and of a CSR with explicit trust anchors, to another
/// port, host or scheme, directly or after one within the origin.
#[tokio::test]
async fn redirect_to_another_origin_is_refused() {
    let root = Ca::new("Root");
    let identity = Arc::new(root.issue_with(&["127.0.0.1", "localhost"], |_| ()));
    for status in REDIRECTS {
        for target in ["http", "https", "scheme", "host", "second"] {
            let what = format!("{status} {target}");
            let trap = Trap::new();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let location = match target {
                "http" => trap.url("http"),
                // The server itself, which would log one more connection
                "scheme" => format!("http://127.0.0.1:{port}"),
                "host" => format!("https://localhost:{port}"),
                _ => trap.url("https"),
            };
            let origin = location.clone();
            let within = usize::from(target == "second");
            let shown = identity.clone();
            let server = EstTlsServer::start_on(listener, move |number| Reply {
                identity: shown.clone(),
                response: if within == 1 && number % 2 == 0 {
                    response(status, "Location: /again\r\n", "")
                } else {
                    let url = format!("{location}/hidden?hidden");
                    response(status, &format!("Location: {url}\r\n"), "")
                },
            });

            let result = bootstrap(&server, |_| true).await;
            let shown = format!("{result:?}");
            assert!(
                shown.contains(&format!("another origin: {origin}\"")),
                "{shown}"
            );
            assert!(!shown.contains("hidden"), "{shown}");
            assert_is_redirect(result, &what);
            assert_eq!(server.connections().len(), 1 + within, "{what}");

            for token in [false, true] {
                let builder = with_secrets(&server.url(), token).0;
                let config = builder.trust_explicit(vec![root.pem()]).build().unwrap();
                let client = EstClient::new(config).await.unwrap();
                assert_is_redirect(client.simple_enroll(&csr()).await, &what);
            }
            assert_eq!(server.connections().len(), 3 * (1 + within), "{what}");
            trap.assert_unused();
        }
    }
}

/// The client that comes out of a bootstrap, after a good `/cacerts`.
#[tokio::test]
async fn redirect_after_the_bootstrap_stays_within_the_origin() {
    let root = Ca::new("Root");
    let ca_certs = certs_only(&[&root]);
    for status in REDIRECTS {
        for token in [false, true] {
            let trap = Trap::new();
            let identity = root.issue("127.0.0.1");
            let (list, location) = (ca_certs.clone(), trap.url("https"));
            let server = EstTlsServer::start(move |number| Reply {
                identity: identity.clone(),
                response: match number {
                    0 => response("200 OK", "", &list),
                    1 => response(status, &format!("Location: {location}/\r\n"), ""),
                    2 => response(status, "Location: /again\r\n", ""),
                    _ => response(PENDING.0, PENDING.1, ""),
                },
            });
            let (builder, certificate) = with_secrets(&server.url(), token);
            let config = builder.trust_bootstrap(only(&root)).build().unwrap();
            let client = EstClient::new(config).await.unwrap();

            assert_is_redirect(client.simple_enroll(&csr()).await, status);
            trap.assert_unused();
            assert!(client.simple_enroll(&csr()).await.unwrap().is_pending());

            let connections = server.connections();
            assert_eq!(connections.len(), 4);
            assert!(connections[3].request.contains(" /again HTTP/1.1"));
            // A client turns a POST into a GET for 302 only
            if status.starts_with("302") {
                assert!(connections[3].request.starts_with("GET "));
            } else {
                assert_all_secrets(&connections[3], &certificate);
            }
        }
    }
}

#[tokio::test]
async fn redirect_within_the_origin_is_followed_ten_times() {
    let root = Ca::new("Root");
    let ca_certs = certs_only(&[&root]);
    for (redirects, followed) in [(10, true), (11, false)] {
        for kind in ["bootstrap", "pem", "token"] {
            let (identity, ca_certs) = (root.issue("127.0.0.1"), ca_certs.clone());
            let server = EstTlsServer::start(move |number| Reply {
                identity: identity.clone(),
                response: if number < redirects {
                    response(REDIRECTS[1], "Location: /again\r\n", "")
                } else {
                    response("200 OK", "", &ca_certs)
                },
            });
            let result = if kind == "bootstrap" {
                bootstrap(&server, only(&root)).await.map(drop)
            } else {
                let builder = with_secrets(&server.url(), kind == "token").0;
                let config = builder.trust_explicit(vec![root.pem()]).build().unwrap();
                let client = EstClient::new(config).await.unwrap();
                client.get_ca_certs().await.map(drop)
            };
            assert_eq!(result.is_ok(), followed, "{kind}: {result:?}");
            let connections = server.connections();
            assert_eq!(connections.len(), 11, "{kind}");
            if kind == "bootstrap" {
                for connection in &connections {
                    assert_eq!(connection.client_certificate, None);
                    assert!(!connection.request.contains(HEADER.1));
                }
            }
        }
    }
}

/// No test server has a certificate from a public CA, so this looks at the settings of the
/// client. Reqwest shows its redirect policy unless it is the default one.
#[test]
fn webpki_client_has_its_own_redirect_policy() {
    for token in [false, true] {
        let builder = with_secrets("https://est.example.com", token).0;
        let config = builder.trust_webpki_roots().build().unwrap();
        let client = usg_est_client::tls::build_http_client(&config).unwrap();
        let shown = format!("{client:?}");
        assert!(shown.contains("redirect_policy"), "{token}");
        assert!(shown.contains("Custom"), "{token}");
    }
}

/// The insecure mode for tests keeps `http` and all redirects.
#[tokio::test]
async fn insecure_mode_uses_http_and_follows_redirects() {
    use wiremock::{Mock, MockServer, ResponseTemplate, matchers::any};

    let (first, second) = (MockServer::start().await, MockServer::start().await);
    let answer = async |server: &MockServer, response| {
        Mock::given(any())
            .respond_with(response)
            .mount(server)
            .await;
    };
    let redirect = ResponseTemplate::new(307).insert_header("Location", second.uri().as_str());
    answer(&first, redirect).await;
    answer(&second, ResponseTemplate::new(202)).await;

    let builder = EstClientConfig::builder().server_url(first.uri()).unwrap();
    let config = builder.trust_any_insecure().build().unwrap();
    let client = EstClient::new(config).await.unwrap();
    assert!(client.simple_enroll(&csr()).await.unwrap().is_pending());
    assert_eq!(second.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn http_server_url_is_refused_before_a_connection() {
    let trap = Trap::new();
    let http = || url::Url::parse(&trap.url("http")).unwrap();
    for token in [false, true] {
        for set_url in ["text", "parsed", "field"] {
            for mode in ["webpki", "explicit", "bootstrap"] {
                let builder = with_secrets("https://127.0.0.1", token).0;
                let builder = match set_url {
                    "text" => builder.server_url(http()).unwrap(),
                    "parsed" => builder.server_url_parsed(http()),
                    _ => builder,
                };
                let mut config = match mode {
                    "webpki" => builder.trust_webpki_roots(),
                    "explicit" => builder.trust_explicit(vec![Ca::new("Root").pem()]),
                    _ => builder.trust_bootstrap(|_| true),
                }
                .build()
                .unwrap();
                config.server_url = http();
                let err = EstClient::new(config).await.unwrap_err();
                let shown = err.to_string();
                assert!(matches!(&err, EstError::Config(_)), "{err:?}");
                assert!(shown.contains("https"), "{mode} {set_url}: {shown}");
            }
        }
    }
    trap.assert_unused();
}

/// Parts of the URL that are for a verified server only.
#[tokio::test]
async fn bootstrap_url_with_a_secret_is_refused_before_a_connection() {
    let trap = Trap::new();
    let address = trap.url("https").replace("https://", "");
    for url in [
        format!("https://operator:{PASSWORD}@{address}"),
        format!("https://{PASSWORD}@{address}"),
        format!("https://{address}/?token={PASSWORD}"),
    ] {
        let builder = EstClientConfig::builder().server_url(url).unwrap();
        let config = builder.trust_bootstrap(|_| true).build().unwrap();
        let err = EstClient::new(config).await.unwrap_err();
        assert!(matches!(&err, EstError::Config(_)), "{err:?}");
        assert!(!format!("{err} {err:?}").contains(PASSWORD), "{err}");
    }
    trap.assert_unused();
}

#[tokio::test]
async fn bootstrap_client_uses_https_only() {
    let trap = Trap::new();
    for url in [trap.url("http"), trap.url("HTTP")] {
        assert!(BootstrapClient::new(&url).is_err());
        assert!(BootstrapClient::with_ca_label(&url, "label").is_err());
    }
    let root = Ca::new("Root");
    let location = format!("Location: {}/\r\n", trap.url("http"));
    for status in ["301 Moved Permanently", "303 See Other"]
        .iter()
        .chain(&REDIRECTS)
    {
        let server = constant_server(root.issue("127.0.0.1"), response(status, &location, ""));
        let client = BootstrapClient::new(server.url()).unwrap();
        assert_is_redirect(client.fetch_ca_certs().await, status);
        assert_eq!(server.connections().len(), 1);
    }
    trap.assert_unused();
}

#[tokio::test]
async fn ended_window_opens_no_connection() {
    let trap = Trap::new();
    let builder = with_secrets(&trap.url("https"), false).0;
    let builder = builder.trust_bootstrap_with_ttl(|_| true, Duration::ZERO);
    let err = EstClient::new(builder.build().unwrap()).await.unwrap_err();
    assert!(err.to_string().contains("window has ended"), "{err}");
    trap.assert_unused();
}

/// Blocks this thread on purpose: a slow server, a slow answer, or a busy client.
fn block_until(end: Instant) {
    std::thread::sleep(end.saturating_duration_since(Instant::now()));
}

/// The server, or the person who is asked, takes longer than the window.
#[tokio::test]
async fn late_response_or_answer_is_refused() {
    let root = Ca::new("Root");
    let list = certs_only(&[&root]);
    for slow_server in [true, false] {
        let (identity, list) = (root.issue("127.0.0.1"), list.clone());
        let server = EstTlsServer::start(move |_| {
            if slow_server {
                block_until(Instant::now() + WINDOW + Duration::from_millis(200));
            }
            Reply {
                identity: identity.clone(),
                response: response("200 OK", "", &list),
            }
        });
        let asked = Arc::new(AtomicUsize::new(0));
        // Without an answer until the end of the test
        let (_release, answer) = std::sync::mpsc::channel::<()>();
        let (counter, answer) = (asked.clone(), Mutex::new(answer));
        let verify = move |_: &[u8; 32]| {
            counter.fetch_add(1, Ordering::SeqCst);
            slow_server || answer.lock().unwrap().recv().is_err()
        };
        let builder = with_secrets(&server.url(), false).0;
        let builder = builder.trust_bootstrap_with_ttl(verify, WINDOW);
        let client = EstClient::new(builder.build().unwrap());
        let result = tokio::time::timeout(WINDOW * 5, client).await;
        let err = result.expect("still waiting").unwrap_err();
        assert!(err.to_string().contains("window has ended"), "{err}");
        assert!(slow_server || asked.load(Ordering::SeqCst) == 1);
        assert_eq!(server.connections().len(), 1);
    }
}

/// The answer is there when the client looks at it, but the window has ended before.
#[tokio::test]
async fn answer_that_is_read_after_the_window_is_refused() {
    let root = Ca::new("Root");
    let identity = root.issue("127.0.0.1");
    let server = server(identity.clone(), identity, &[&root]);
    let end = Instant::now() + WINDOW + Duration::from_millis(100);
    let asked = Arc::new(tokio::sync::Notify::new());
    let answer = asked.clone();
    let verify = move |_: &[u8; 32]| {
        answer.notify_one();
        block_until(end);
        true
    };
    let builder = with_secrets(&server.url(), false).0;
    let builder = builder.trust_bootstrap_with_ttl(verify, WINDOW - Duration::from_millis(500));
    let client = EstClient::new(builder.build().unwrap());
    // Both run on this thread, so the client looks at nothing until long after the answer
    let block = async {
        asked.notified().await;
        block_until(end + Duration::from_millis(500));
    };
    let both = async { tokio::join!(client, block) };
    let result = tokio::time::timeout(WINDOW * 5, both).await;
    let err = result.expect("not asked").0.unwrap_err();
    assert!(err.to_string().contains("window has ended"), "{err}");
}

#[tokio::test]
async fn client_works_after_the_window() {
    let root = Ca::new("Root");
    let identity = root.issue("127.0.0.1");
    let server = server(identity.clone(), identity, &[&root]);
    let (builder, certificate) = with_secrets(&server.url(), false);
    let builder = builder.trust_bootstrap_with_ttl(only(&root), WINDOW);
    let client = EstClient::new(builder.build().unwrap()).await.unwrap();
    tokio::time::sleep(WINDOW).await;
    assert!(client.simple_enroll(&csr()).await.unwrap().is_pending());
    assert_all_secrets(&server.connections()[1], &certificate);
}

#[tokio::test]
async fn panic_in_the_callback_ends_the_bootstrap() {
    let root = Ca::new("Root");
    let identity = root.issue("127.0.0.1");
    let server = server(identity.clone(), identity, &[&root]);
    let err = bootstrap(&server, |_| panic!("{PASSWORD}"))
        .await
        .unwrap_err();
    assert!(matches!(&err, EstError::BootstrapVerification(_)));
    assert!(!format!("{err} {err:?}").contains(PASSWORD));
    assert_eq!(server.connections().len(), 1);
}

/// `trust.mode = "bootstrap"` in a configuration file.
#[cfg(feature = "auto-enroll")]
mod configuration_file {
    use super::*;
    use std::path::PathBuf;
    use usg_est_client::auto_enroll::ConfigLoader;

    fn write(directory: &tempfile::TempDir, url: &str, fingerprint: &str) -> PathBuf {
        let password = directory.path().join("password");
        std::fs::write(&password, PASSWORD).unwrap();
        let path = directory.path().join("config.toml");
        let text = format!(
            "[server]\nurl = '{url}'\n\
             [trust]\nmode = 'bootstrap'\nbootstrap_fingerprint = '{fingerprint}'\n\
             [authentication]\nmethod = 'http_basic'\nusername = 'operator'\n\
             password_source = 'file:{}'\n\
             [certificate]\ncommon_name = 'device.example.com'\n",
            password.display()
        );
        std::fs::write(&path, text).unwrap();
        path
    }

    /// `/cacerts` twice, and then `202 Accepted`.
    fn enroll_server(root: &Ca) -> EstTlsServer {
        let (identity, ca_certs) = (root.issue("127.0.0.1"), certs_only(&[root]));
        EstTlsServer::start(move |number| Reply {
            identity: identity.clone(),
            response: match number {
                0 | 1 => response("200 OK", "", &ca_certs),
                _ => response(PENDING.0, PENDING.1, ""),
            },
        })
    }

    #[tokio::test]
    async fn fingerprint_decides() {
        let root = Ca::new("Root");
        let directory = tempfile::tempdir().unwrap();
        let colons = BootstrapClient::format_fingerprint(&root.fingerprint());
        let digits = colons.replace(':', "");
        let wrong = BootstrapClient::format_fingerprint(&Ca::new("Root").fingerprint());
        for (fingerprint, accepted) in [
            (format!("sha256:{colons}"), true),
            (format!("SHA256:{}", digits.to_lowercase()), true),
            (colons.to_lowercase(), true),
            (digits, true),
            (format!("sha256:{wrong}"), false),
        ] {
            let server = enroll_server(&root);
            let path = write(&directory, &server.url(), &fingerprint);
            let config = ConfigLoader::new().with_path(path).load().unwrap();
            let result = EstClient::new(config.to_est_client_config().unwrap()).await;
            let Ok(client) = result else {
                assert!(!accepted, "{fingerprint}");
                assert_eq!(server.connections().len(), 1);
                continue;
            };
            assert!(accepted, "{fingerprint}");
            client.get_ca_certs().await.unwrap();
            assert!(client.simple_enroll(&csr()).await.unwrap().is_pending());
            let connections = server.connections();
            assert_no_secret(&connections[0]);
            let basic = BASE64_STANDARD.encode(format!("operator:{PASSWORD}"));
            assert!(connections[2].request.contains(&basic));
        }
    }

    /// The same with the `est-enroll` program.
    #[cfg(all(feature = "cli", unix))]
    #[test]
    fn est_enroll_checks_the_fingerprint() {
        let run = |arguments: &[&str]| {
            let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_est-enroll"));
            for name in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
                command.env_remove(name);
            }
            command.args(arguments).output().unwrap()
        };
        let (root, other) = (Ca::new("Root"), Ca::new("Other"));
        let directory = tempfile::tempdir().unwrap();
        for (configured, accepted) in [(&root, true), (&other, false)] {
            let server = enroll_server(&root);
            let fingerprint = BootstrapClient::format_fingerprint(&configured.fingerprint());
            let path = write(&directory, &server.url(), &format!("sha256:{fingerprint}"));
            let name = if accepted { "accepted" } else { "refused" };
            let key = directory.path().join(format!("{name}.key"));
            let output = run(&[
                "--config",
                path.to_str().unwrap(),
                "enroll",
                "--key-file",
                key.to_str().unwrap(),
                "--cert-file",
                key.with_extension("pem").to_str().unwrap(),
            ]);
            assert_eq!(output.status.success(), accepted, "{output:?}");
            let connections = server.connections();
            assert_eq!(connections.len(), if accepted { 3 } else { 1 });
            assert_no_secret(&connections[0]);
            if accepted {
                assert!(connections[2].request.contains("Basic "));
                assert!(connections[2].request.contains("/simpleenroll "));
            }
            let shown = format!("{output:?}");
            assert!(!shown.contains(PASSWORD), "{shown}");
        }

        let trap = Trap::new();
        let output = run(&["--server", &trap.url("http"), "ca-info"]);
        assert!(!output.status.success(), "{output:?}");
        trap.assert_unused();
    }
}
