// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 U.S. Federal Government (in countries where recognized)

//! What the `est-enroll` program requests, and what it saves.

use super::est_tls_server::pki::{Ca, certs_only, certs_only_der};
use super::est_tls_server::{EstTlsServer, response};
use base64::prelude::*;
use rcgen::{KeyPair, PublicKeyData};
use std::path::PathBuf;
use std::process::Output;
use std::sync::{Arc, Mutex};
use x509_cert::Certificate;
use x509_cert::der::{Decode, Encode};

const EXTENSIONS: &str = "[certificate.san]\ndns = ['device.example.com']\nip = ['10.0.0.1']\n\
                          email = ['admin@example.com']\nuri = ['https://example.com/1']\n\
                          [certificate.extensions]\nkey_usage = ['digital_signature']\n\
                          extended_key_usage = ['client_auth']\n";

/// What the server does with a request for a certificate.
#[derive(Clone, Copy)]
enum Policy {
    /// Issue a certificate for this number of days.
    Issue(u64),
    Pending,
    Refuse,
    /// Issue a certificate for another key.
    OtherKey,
    /// Issue a certificate that has expired.
    Expired,
}

struct Setup {
    directory: tempfile::TempDir,
    server: EstTlsServer,
    policy: Arc<Mutex<Policy>>,
    root: Arc<Ca>,
}

impl Setup {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let root = Arc::new(Ca::new("Root"));
        let policy = Arc::new(Mutex::new(Policy::Issue(90)));
        let (ca, current) = (root.clone(), policy.clone());
        let server = EstTlsServer::answer(
            root.issue("127.0.0.1"),
            Arc::new(move |request| {
                let (head, body) = request.split_once("\r\n\r\n").unwrap();
                if head.contains("/cacerts ") {
                    return response("200 OK", "", &certs_only(&[&ca]));
                }
                let body = body.split_whitespace().collect::<String>();
                let past = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
                let certificate = match *current.lock().unwrap() {
                    Policy::Issue(days) => ca.sign(&body, days),
                    Policy::Expired => ca.sign_until(&body, past),
                    Policy::OtherKey => ca.issue("device.example.com").chain[0].clone(),
                    Policy::Pending => {
                        return response("202 Accepted", "Retry-After: 60\r\n", "");
                    }
                    Policy::Refuse => return response("403 Forbidden", "", ""),
                };
                response(
                    "200 OK",
                    "",
                    &certs_only_der(&[&ca.certificate, &certificate]),
                )
            }),
        );
        let path = |name| directory.path().join(name);
        std::fs::write(path("ca.pem"), root.pem()).unwrap();
        let config = format!(
            "[server]\nurl = '{}'\n[trust]\nmode = 'explicit'\nca_bundle_path = '{}'\n\
             [certificate]\ncommon_name = 'device.example.com'\norganization = 'Example'\n\
             country = 'US'\n{EXTENSIONS}",
            server.url(),
            path("ca.pem").display()
        );
        std::fs::write(path("config.toml"), config).unwrap();
        Self {
            directory,
            server,
            policy,
            root,
        }
    }

    fn set(&self, policy: Policy) {
        *self.policy.lock().unwrap() = policy;
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }

    fn run(&self, arguments: &[&str]) -> Output {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_est-enroll"));
        for name in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
            command.env_remove(name);
        }
        let output = command
            .current_dir(self.directory.path())
            .args(["--config", "config.toml"])
            .args(arguments)
            .args(["--key-file", "key.pem", "--cert-file", "cert.pem"])
            .output()
            .unwrap();
        assert!(!format!("{output:?}").contains("PRIVATE KEY"));
        output
    }

    fn succeeds(&self, arguments: &[&str]) -> String {
        let output = self.run(arguments);
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    fn fails(&self, arguments: &[&str]) -> String {
        let output = self.run(arguments);
        assert!(!output.status.success(), "{output:?}");
        String::from_utf8(output.stderr).unwrap()
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.path(name)).unwrap()
    }

    /// The certificate and the key, after a check that they belong together.
    fn pair(&self) -> (Certificate, KeyPair) {
        let key = KeyPair::from_pem(&self.read("key.pem")).unwrap();
        let chain = Certificate::load_pem_chain(self.read("cert.pem").as_bytes()).unwrap();
        let info = chain[0].tbs_certificate().subject_public_key_info();
        assert_eq!(info.to_der().unwrap(), key.subject_public_key_info());
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[1].to_der().unwrap(), self.root.certificate.to_vec());
        for name in ["key.pem.new", "cert.pem.new"] {
            assert!(!self.path(name).exists(), "{name}");
        }
        (chain[0].clone(), key)
    }

    /// The last request: its path, and its content.
    fn last_request(&self) -> (String, x509_cert::request::CertReq) {
        let request = self.server.connections().pop().unwrap().request;
        let (head, body) = request.split_once("\r\n\r\n").unwrap();
        let body = body.split_whitespace().collect::<String>();
        let der = BASE64_STANDARD.decode(body).unwrap();
        let path = head.split(' ').nth(1).unwrap().to_string();
        (path, x509_cert::request::CertReq::from_der(&der).unwrap())
    }
}

#[test]
fn enroll_saves_a_matching_key_and_certificate() {
    let setup = Setup::new();
    setup.succeeds(&["enroll", "--san-ip", "10.0.0.7"]);
    setup.pair();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = std::fs::metadata(setup.path("key.pem")).unwrap().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    let (path, request) = setup.last_request();
    assert!(path.ends_with("/simpleenroll"), "{path}");
    let subject = request.info.subject.to_string();
    for part in ["CN=device.example.com", "O=Example", "C=US"] {
        assert!(subject.contains(part), "{subject}");
    }
    let der = request.to_der().unwrap();
    let has = |bytes: &[u8]| der.windows(bytes.len()).any(|window| window == bytes);
    // [7] and four octets: an IP address (RFC 5280 Section 4.2.1.6)
    assert!(has(&[0x87, 4, 10, 0, 0, 7]));
    assert!(!has(&[0x87, 4, 10, 0, 0, 1]));
    assert!(has(b"admin@example.com") && has(b"https://example.com/1"));
    // id-ce-keyUsage and id-kp-clientAuth
    assert!(has(&[6, 3, 0x55, 0x1d, 0x0f]));
    assert!(has(&[6, 8, 0x2b, 6, 1, 5, 5, 7, 3, 2]));
}

#[test]
fn enroll_replaces_files_only_with_force() {
    let setup = Setup::new();
    setup.succeeds(&["enroll"]);
    let old = (setup.read("key.pem"), setup.read("cert.pem"));
    let requests = setup.server.connections().len();

    assert!(setup.fails(&["enroll"]).contains("--force"));
    assert_eq!(setup.server.connections().len(), requests);
    assert_eq!(old, (setup.read("key.pem"), setup.read("cert.pem")));

    // A refused request leaves the old pair in place.
    setup.set(Policy::Refuse);
    setup.fails(&["enroll", "--force"]);
    assert_eq!(old, (setup.read("key.pem"), setup.read("cert.pem")));

    setup.set(Policy::Issue(90));
    setup.succeeds(&["enroll", "--force"]);
    setup.pair();
    assert_ne!(old.0, setup.read("key.pem"));
}

#[test]
fn pending_enrollment_continues_with_the_same_key() {
    let setup = Setup::new();
    setup.set(Policy::Pending);
    let output = setup.succeeds(&["enroll"]);
    assert!(output.contains("60 seconds"), "{output}");
    assert!(!setup.path("key.pem").exists() && !setup.path("cert.pem").exists());
    let saved = setup.read("key.pem.new");

    setup.set(Policy::Issue(90));
    setup.succeeds(&["enroll"]);
    setup.pair();
    assert_eq!(saved, setup.read("key.pem"));
}

#[test]
fn certificate_for_another_key_is_not_saved() {
    let setup = Setup::new();
    setup.set(Policy::OtherKey);
    setup.fails(&["enroll"]);
    for name in ["key.pem", "cert.pem", "cert.pem.new"] {
        assert!(!setup.path(name).exists(), "{name}");
    }
}

#[test]
fn renew_keeps_or_replaces_the_key() {
    let setup = Setup::new();
    setup.succeeds(&["enroll"]);
    let (first, key) = setup.pair();
    let requests = setup.server.connections().len();
    assert!(setup.succeeds(&["renew"]).contains("Not due"));
    assert_eq!(setup.server.connections().len(), requests);

    // The request follows the certificate, not the configuration. The CA of this test ignores
    // the subject of the request and issues its own.
    let config = setup.read("config.toml");
    let changed = config.replace("device.example.com", "other.example.com");
    std::fs::write(setup.path("config.toml"), changed).unwrap();

    // Due from 30 days before the end
    setup.set(Policy::Issue(10));
    setup.succeeds(&["renew", "--force"]);
    let (second, same_key) = setup.pair();
    assert_ne!(first, second);
    assert_eq!(key.serialize_der(), same_key.serialize_der());
    let (path, request) = setup.last_request();
    assert!(path.ends_with("/simplereenroll"), "{path}");
    assert_eq!(&request.info.subject, first.tbs_certificate().subject());
    let der = request.to_der().unwrap();
    let find = |name: &[u8]| der.windows(name.len()).any(|window| window == name);
    assert!(find(b"device.example.com") && !find(b"other.example.com"));

    setup.set(Policy::Issue(90));
    setup.succeeds(&["renew", "--new-key"]);
    let (third, new_key) = setup.pair();
    assert_ne!(second, third);
    assert_ne!(key.serialize_der(), new_key.serialize_der());
}

/// Interrupted between the two files: the next run repairs the pair.
#[test]
fn interrupted_run_is_finished() {
    let setup = Setup::new();
    setup.succeeds(&["enroll"]);
    let old = setup.read("cert.pem");
    setup.succeeds(&["enroll", "--force"]);
    let requests = setup.server.connections().len();
    std::fs::rename(setup.path("cert.pem"), setup.path("cert.pem.new")).unwrap();
    std::fs::write(setup.path("cert.pem"), old).unwrap();
    let output = setup.succeeds(&["renew"]);
    assert!(output.contains("interrupted"), "{output}");
    assert!(output.contains("Not due"), "{output}");
    let (_, key) = setup.pair();
    assert_eq!(setup.server.connections().len(), requests);

    // With --force, the key is replaced after the repair too.
    std::fs::rename(setup.path("cert.pem"), setup.path("cert.pem.new")).unwrap();
    let output = setup.succeeds(&["enroll", "--force"]);
    assert!(output.contains("interrupted"), "{output}");
    assert_ne!(key.serialize_der(), setup.pair().1.serialize_der());
}

#[test]
fn renew_needs_a_matching_pair() {
    let setup = Setup::new();
    setup.succeeds(&["enroll"]);
    let requests = setup.server.connections().len();
    // The CA first
    let chain = [setup.root.pem(), setup.read("cert.pem").into_bytes()].concat();
    std::fs::write(setup.path("cert.pem"), chain).unwrap();
    let error = setup.fails(&["renew", "--force"]);
    assert!(error.contains("not for the key"), "{error}");
    assert_eq!(setup.server.connections().len(), requests);
}

#[test]
fn expired_certificate_does_not_replace_a_working_one() {
    let setup = Setup::new();
    setup.succeeds(&["enroll"]);
    let old = setup.read("cert.pem");
    setup.set(Policy::Expired);
    let error = setup.fails(&["renew", "--force"]);
    assert!(error.contains("expired"), "{error}");
    assert_eq!(old, setup.read("cert.pem"));
    setup.pair();
}

#[test]
fn problems_are_found_before_the_request() {
    let setup = Setup::new();
    setup.fails(&["renew"]);
    setup.fails(&["enroll", "--san-ip", "10.0.0.300"]);
    std::fs::create_dir(setup.path("cert.pem")).unwrap();
    setup.fails(&["enroll", "--force"]);
    assert!(setup.server.connections().is_empty());
    assert!(!setup.path("key.pem.new").exists());
}
