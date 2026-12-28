// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 U.S. Federal Government (in countries where recognized)

//! Bootstrap mode with a proxy or root certificates from the environment, and what it logs.
//!
//! This is a program of its own with one test, because the environment and the log belong to
//! the process.

#![cfg(feature = "csr-gen")]

#[allow(dead_code)]
#[path = "integration/tls/est_tls_server.rs"]
mod est_tls_server;

use base64::prelude::*;
use est_tls_server::pki::{Ca, certs_only};
use est_tls_server::{EstTlsServer, Reply, response};
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use usg_est_client::bootstrap::BootstrapClient;
use usg_est_client::{EstClient, EstClientConfig, EstError};

const VARIABLES: [&str; 4] = ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"];

/// Everything that is logged.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Write for Log {
    fn write(&mut self, text: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(text);
        Ok(text.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Set this variable, and no proxy but the one in it.
fn set_variable(variable: &str, value: &str) {
    // SAFETY: the only test of this program calls this while no other thread uses the
    // environment: the servers do not, and the client runs on the thread of the test.
    unsafe {
        for name in VARIABLES.iter().chain(&["NO_PROXY", "no_proxy"]) {
            std::env::remove_var(name);
        }
        std::env::set_var(variable, value);
    }
}

/// An HTTP proxy that makes tunnels, and the requests it got.
fn start_proxy() -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let log = requests.clone();
    std::thread::spawn(move || {
        for client in listener.incoming() {
            let mut client = client.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                client.read_exact(&mut byte).unwrap();
                head.push(byte[0]);
            }
            let head = String::from_utf8(head).unwrap();
            let target = head.split(' ').nth(1).unwrap().to_string();
            log.lock().unwrap().push(head);
            let server = TcpStream::connect(target).unwrap();
            client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
            for (mut from, mut to) in [
                (client.try_clone().unwrap(), server.try_clone().unwrap()),
                (server, client),
            ] {
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut from, &mut to);
                    let _ = to.shutdown(Shutdown::Write);
                });
            }
        }
    });
    (address, requests)
}

/// `SSL_CERT_FILE` replaces the roots of the system on Linux. A server with a certificate from
/// there is verified in WebPKI mode, but not with other anchors or after a bootstrap.
#[cfg(target_os = "linux")]
async fn system_root_is_for_webpki_only() {
    let (system, other) = (Ca::new("System"), Ca::new("Other"));
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), system.pem()).unwrap();
    set_variable("SSL_CERT_FILE", file.path().to_str().unwrap());

    let trap = TcpListener::bind("127.0.0.1:0").unwrap();
    trap.set_nonblocking(true).unwrap();
    let other_origin = format!("Location: https://{}/\r\n", trap.local_addr().unwrap());
    for mode in ["webpki", "explicit", "bootstrap"] {
        let (identity, ca_certs) = (system.issue("127.0.0.1"), certs_only(&[&other]));
        let redirect = response("307 Temporary Redirect", &other_origin, "");
        let first = usize::from(mode == "bootstrap");
        let server = EstTlsServer::start(move |number| Reply {
            identity: identity.clone(),
            response: if number < first {
                response("200 OK", "", &ca_certs)
            } else if number == 0 {
                response("202 Accepted", "Retry-After: 60\r\n", "")
            } else {
                redirect.clone()
            },
        });
        let builder = EstClientConfig::builder()
            .server_url(server.url())
            .unwrap()
            .http_auth("operator", "hunter2");
        let builder = match mode {
            "webpki" => builder.trust_webpki_roots(),
            "explicit" => builder.trust_explicit(vec![other.pem()]),
            _ => builder.trust_bootstrap(|_| true),
        };
        let client = EstClient::new(builder.build().unwrap()).await.unwrap();
        let result = client.simple_enroll(b"request").await;
        let connections = server.connections();
        assert_eq!(connections.len(), 1 + first, "{mode}");
        if mode == "webpki" {
            assert!(result.unwrap().is_pending());
            assert!(connections[0].request.contains("Basic "));
            let err = client.simple_enroll(b"request").await.unwrap_err();
            assert!(matches!(&err, EstError::Http(e) if e.is_redirect()));
            assert_eq!(trap.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
        } else {
            assert!(matches!(result, Err(EstError::Http(_))), "{mode}");
            assert!(!connections[first].handshake, "{mode}");
        }
    }
}

#[test]
fn proxy_and_log_never_get_a_secret_of_the_configuration() {
    let log = Log::default();
    let writer = log.clone();
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .init();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (root, other) = (Ca::new("Root"), Ca::new("Other"));
    let (identity, ca_certs) = (root.issue("127.0.0.1"), certs_only(&[&root, &other]));
    let server = EstTlsServer::start(move |number| Reply {
        identity: identity.clone(),
        response: if number % 2 == 0 {
            response("200 OK", "", &ca_certs)
        } else {
            response("202 Accepted", "Retry-After: 60\r\n", "")
        },
    });
    let bootstrap = || {
        let expected = root.fingerprint();
        let config = EstClientConfig::builder()
            .server_url(server.url())
            .unwrap()
            .http_auth("operator", "hunter2")
            .add_header("X-Api-Key", "secret-header")
            .trust_bootstrap(move |fingerprint| *fingerprint == expected)
            .build()
            .unwrap();
        runtime.block_on(EstClient::new(config))
    };

    // The password of an https proxy: no connection to it or to the server
    let trap = TcpListener::bind("127.0.0.1:0").unwrap();
    trap.set_nonblocking(true).unwrap();
    let address = trap.local_addr().unwrap();
    for variable in VARIABLES {
        set_variable(variable, &format!("https://user:hunter2@{address}"));
        let err = bootstrap().unwrap_err();
        assert!(matches!(&err, EstError::Config(_)), "{err:?}");
        assert!(!format!("{err} {err:?}").contains("hunter2"), "{err}");
    }
    assert_eq!(trap.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
    assert!(server.connections().is_empty());

    // An http proxy sees two tunnels, one for each connection
    for variable in VARIABLES {
        let (address, requests) = start_proxy();
        set_variable(variable, &format!("http://{address}"));
        let before = server.connections().len();
        let client = bootstrap().unwrap();
        let enrolled = runtime.block_on(client.simple_enroll(b"request"));
        assert!(enrolled.unwrap().is_pending());

        let connections = &server.connections()[before..];
        assert_eq!(connections.len(), 2);
        assert!(!connections[0].request.contains("secret-header"));
        assert!(connections[1].request.contains("secret-header"));
        assert!(connections[1].request.contains("Basic "));
        let requests = requests.lock().unwrap().clone();
        assert_eq!(requests.len(), 2);
        for request in requests {
            assert!(request.starts_with("CONNECT 127.0.0.1:"), "{request}");
            let request = request.to_ascii_lowercase();
            assert!(!request.contains("secret-header") && !request.contains("authorization"));
        }
    }

    // The log names the target of a refused redirect, but not the rest of its URL
    let identity = root.issue("127.0.0.1");
    let location = "Location: https://hunter2@est.example.com:8443/secret-header?hunter2\r\n";
    let redirecting = EstTlsServer::start(move |_| Reply {
        identity: identity.clone(),
        response: response("302 Found", location, ""),
    });
    let config = EstClientConfig::builder()
        .server_url(redirecting.url())
        .unwrap()
        .trust_bootstrap(|_| true)
        .build()
        .unwrap();
    let err = runtime.block_on(EstClient::new(config)).unwrap_err();
    assert!(format!("{err:?}").contains("https://est.example.com:8443"));

    #[cfg(target_os = "linux")]
    runtime.block_on(system_root_is_for_webpki_only());

    let log = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    for (ca, answer) in [(&root, "accepted"), (&other, "refused")] {
        let fingerprint = BootstrapClient::format_fingerprint(&ca.fingerprint());
        let line = log.lines().find(|line| line.contains(&fingerprint));
        assert!(line.is_some_and(|line| line.contains(answer)), "{log}");
    }
    let refused = "Refused a redirect to another origin: https://est.example.com:8443\n";
    assert_eq!(log.matches(refused).count(), 1, "{log}");
    let basic = BASE64_STANDARD.encode("operator:hunter2");
    for secret in ["hunter2", &basic, "secret-header"] {
        assert!(!log.contains(secret), "{log}");
    }
}
