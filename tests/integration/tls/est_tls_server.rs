// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 U.S. Federal Government (in countries where recognized)

//! An EST server with real TLS that records what each connection sends.

use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Limit for each wait, so that a failing test ends.
const LIMIT: Duration = Duration::from_secs(10);

type TlsStream = rustls::StreamOwned<rustls::ServerConnection, TcpStream>;

/// The certificate chain and key that the server shows on a connection.
pub struct Identity {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
}

/// What the server does on one connection: show this identity, and answer the one request
/// with this response.
pub struct Reply {
    pub identity: Arc<Identity>,
    pub response: Vec<u8>,
}

/// Makes the response from the request.
pub type Answer = Arc<dyn Fn(&str) -> Vec<u8> + Send + Sync>;

/// What the server saw on one connection.
#[derive(Clone, Debug, Default)]
pub struct Connection {
    /// Whether the client accepted the certificate of the server.
    pub handshake: bool,
    pub client_certificate: Option<Vec<u8>>,
    pub resumed: bool,
    /// Head and body of the request.
    pub request: String,
    finished: bool,
}

pub struct EstTlsServer {
    address: std::net::SocketAddr,
    connections: Arc<Mutex<Vec<Connection>>>,
}

impl EstTlsServer {
    /// Start a server on 127.0.0.1. `reply` gets the number of the connection, from 0.
    pub fn start(reply: impl Fn(usize) -> Reply + Send + 'static) -> Self {
        Self::start_on(TcpListener::bind("127.0.0.1:0").unwrap(), reply)
    }

    /// The same with this listener, for a reply that needs the port.
    pub fn start_on(
        listener: TcpListener,
        reply: impl Fn(usize) -> Reply + Send + 'static,
    ) -> Self {
        Self::run(listener, move |number| {
            let Reply { identity, response } = reply(number);
            (identity, Arc::new(move |_: &str| response.clone()))
        })
    }

    /// A server whose responses depend on the requests.
    #[cfg(all(feature = "cli", unix))]
    pub fn answer(identity: Arc<Identity>, answer: Answer) -> Self {
        Self::run(TcpListener::bind("127.0.0.1:0").unwrap(), move |_| {
            (identity.clone(), answer.clone())
        })
    }

    fn run(
        listener: TcpListener,
        reply: impl Fn(usize) -> (Arc<Identity>, Answer) + Send + 'static,
    ) -> Self {
        let address = listener.local_addr().unwrap();
        let connections = Arc::new(Mutex::new(Vec::new()));
        let log = connections.clone();
        // One session store for all connections, so that a client could resume a session.
        let sessions = rustls::server::ServerSessionMemoryCache::new(64);
        std::thread::spawn(move || {
            for (number, stream) in listener.incoming().enumerate() {
                log.lock().unwrap().push(Connection::default());
                let (identity, answer) = reply(number);
                let mut config = server_config(&identity);
                config.session_storage = sessions.clone();
                let log = log.clone();
                std::thread::spawn(move || {
                    let mut seen = Connection::default();
                    let stream = receive(stream.unwrap(), config, &mut seen);
                    seen.finished = true;
                    let request = seen.request.clone();
                    // Before the response, so that the client never has to wait for the log
                    log.lock().unwrap()[number] = seen;
                    if let Some(stream) = stream {
                        send(stream, &answer(&request));
                    }
                });
            }
        });
        Self {
            address,
            connections,
        }
    }

    pub fn url(&self) -> String {
        format!("https://{}", self.address)
    }

    /// The connections so far, when each one has sent its request or was refused.
    pub fn connections(&self) -> Vec<Connection> {
        let start = Instant::now();
        loop {
            let connections = self.connections.lock().unwrap().clone();
            if connections.iter().all(|c| c.finished) {
                return connections;
            }
            assert!(start.elapsed() < LIMIT, "no request: {connections:?}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

/// A response that closes the connection. `headers` are complete lines.
pub fn response(status: &str, headers: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n{headers}\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// Read the request of one connection. Returns the connection if the request is complete.
fn receive(
    mut stream: TcpStream,
    config: rustls::ServerConfig,
    seen: &mut Connection,
) -> Option<TlsStream> {
    stream.set_read_timeout(Some(LIMIT)).unwrap();
    stream.set_write_timeout(Some(LIMIT)).unwrap();
    let mut tls = rustls::ServerConnection::new(Arc::new(config)).unwrap();
    while tls.is_handshaking() {
        // Fails if the client refuses the certificate.
        if tls.complete_io(&mut stream).is_err() {
            return None;
        }
    }
    seen.handshake = true;
    seen.resumed = tls.handshake_kind() == Some(rustls::HandshakeKind::Resumed);
    seen.client_certificate = tls
        .peer_certificates()
        .and_then(|chain| chain.first())
        .map(|certificate| certificate.to_vec());

    let mut stream = rustls::StreamOwned::new(tls, stream);
    let mut request = Vec::new();
    let mut buffer = [0u8; 4096];
    while !is_complete(&request) {
        match stream.read(&mut buffer) {
            Ok(size) if size > 0 => request.extend_from_slice(&buffer[..size]),
            _ => break,
        }
    }
    seen.request = String::from_utf8_lossy(&request).into_owned();
    is_complete(&request).then_some(stream)
}

fn send(mut stream: TlsStream, response: &[u8]) {
    let _ = stream.write_all(response);
    stream.conn.send_close_notify();
    let _ = stream.flush();
    // Until the client closes
    let _ = stream.read(&mut [0u8; 1]);
}

/// Whether the head and as much body as its `Content-Length` says are there.
fn is_complete(request: &[u8]) -> bool {
    let text = String::from_utf8_lossy(request).to_ascii_lowercase();
    let Some((head, body)) = text.split_once("\r\n\r\n") else {
        return false;
    };
    let length = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))
        .map_or(0, |length| length.trim().parse().unwrap());
    body.len() >= length
}

fn server_config(identity: &Identity) -> rustls::ServerConfig {
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(Arc::new(AnyClient(provider)))
        .with_single_cert(identity.chain.clone(), identity.key.clone_key())
        .unwrap()
}

/// Asks every client for a certificate, and accepts any or none.
#[derive(Debug)]
struct AnyClient(Arc<rustls::crypto::CryptoProvider>);

impl ClientCertVerifier for AnyClient {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2".to_string()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.0.signature_verification_algorithms;
        rustls::crypto::verify_tls13_signature(message, cert, dss, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        let algorithms = &self.0.signature_verification_algorithms;
        algorithms.supported_schemes()
    }
}

/// Certificates that are made for one test.
#[cfg(feature = "csr-gen")]
pub mod pki {
    use super::Identity;
    use base64::prelude::*;
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use std::sync::Arc;

    pub struct Ca {
        pub certificate: CertificateDer<'static>,
        issuer: Issuer<'static, KeyPair>,
    }

    impl Ca {
        /// A self-signed CA with this common name.
        pub fn new(name: &str) -> Self {
            Self::with(name, |_| ())
        }

        /// The same, after `change`.
        pub fn with(name: &str, change: impl FnOnce(&mut CertificateParams)) -> Self {
            Self::make(name, change, None)
        }

        /// A CA below this one.
        pub fn intermediate(&self, name: &str) -> Self {
            Self::make(name, |_| (), Some(self))
        }

        fn make(
            name: &str,
            change: impl FnOnce(&mut CertificateParams),
            parent: Option<&Self>,
        ) -> Self {
            let key = KeyPair::generate().unwrap();
            let mut params = CertificateParams::default();
            params.distinguished_name.push(DnType::CommonName, name);
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            change(&mut params);
            let certificate = match parent {
                Some(parent) => params.signed_by(&key, &parent.issuer),
                None => params.self_signed(&key),
            };
            let certificate = certificate.unwrap().der().clone();
            let issuer = Issuer::new(params, key);
            Self {
                certificate,
                issuer,
            }
        }

        /// The CA of `tests/fixtures/certs`, which is also the one in `valid-cacerts.b64`.
        pub fn fixture() -> Self {
            use rustls::pki_types::pem::PemObject;
            let certificate = include_bytes!("../../fixtures/certs/ca.pem");
            let key = include_str!("../../fixtures/certs/ca-key.pem");
            let mut params = CertificateParams::default();
            let name = &mut params.distinguished_name;
            *name = rcgen::DistinguishedName::new();
            name.push(DnType::CommonName, "EST Test CA");
            name.push(DnType::OrganizationName, "EST Test Organization");
            name.push(DnType::CountryName, "US");
            Self {
                certificate: CertificateDer::from_pem_slice(certificate).unwrap(),
                issuer: Issuer::new(params, KeyPair::from_pem(key).unwrap()),
            }
        }

        /// A certificate for this host name or IP address, with its key.
        pub fn issue(&self, name: &str) -> Arc<Identity> {
            Arc::new(self.issue_with(&[name], |_| ()))
        }

        /// The same for several names, after `change`.
        pub fn issue_with(
            &self,
            names: &[&str],
            change: impl FnOnce(&mut CertificateParams),
        ) -> Identity {
            let key = KeyPair::generate().unwrap();
            let names: Vec<String> = names.iter().map(ToString::to_string).collect();
            let mut params = CertificateParams::new(names).unwrap();
            change(&mut params);
            let certificate = params.signed_by(&key, &self.issuer).unwrap();
            Identity {
                chain: vec![certificate.der().clone()],
                key: PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            }
        }

        /// A certificate for the ECDSA P-384 key of this request that ends after `days`.
        #[cfg(all(feature = "cli", unix))]
        pub fn sign(&self, request: &str, days: u64) -> CertificateDer<'static> {
            let duration = std::time::Duration::from_secs(86_400 * days + 3600);
            self.sign_until(request, std::time::SystemTime::now() + duration)
        }

        #[cfg(all(feature = "cli", unix))]
        pub fn sign_until(
            &self,
            request: &str,
            end: std::time::SystemTime,
        ) -> CertificateDer<'static> {
            use x509_cert::der::Decode;
            let der = BASE64_STANDARD.decode(request).unwrap();
            let request = x509_cert::request::CertReq::from_der(&der).unwrap();
            let key = request.info.public_key.subject_public_key.raw_bytes();
            let mut params = CertificateParams::new(vec!["device.example.com".into()]).unwrap();
            params.not_after = end.into();
            let certificate = params.signed_by(&P384(key.to_vec()), &self.issuer);
            certificate.unwrap().der().clone()
        }

        pub fn pem(&self) -> Vec<u8> {
            pem("CERTIFICATE", &self.certificate)
        }

        pub fn fingerprint(&self) -> [u8; 32] {
            use sha2::Digest;
            sha2::Sha256::digest(&self.certificate).into()
        }
    }

    /// The public key of a request.
    #[cfg(all(feature = "cli", unix))]
    struct P384(Vec<u8>);

    #[cfg(all(feature = "cli", unix))]
    impl rcgen::PublicKeyData for P384 {
        fn der_bytes(&self) -> &[u8] {
            &self.0
        }

        fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
            &rcgen::PKCS_ECDSA_P384_SHA384
        }
    }

    pub fn pem(label: &str, der: &[u8]) -> Vec<u8> {
        der::pem::encode_string(label, der::pem::LineEnding::LF, der)
            .unwrap()
            .into_bytes()
    }

    /// The Base64 body of a `/cacerts` response (RFC 7030 §4.1.3) with these certificates.
    pub fn certs_only(certificates: &[&Ca]) -> String {
        let certificates: Vec<_> = certificates.iter().map(|ca| &ca.certificate).collect();
        certs_only_der(&certificates)
    }

    /// The same for certificates that are not a [`Ca`].
    pub fn certs_only_der(certificates: &[&CertificateDer<'_>]) -> String {
        const SIGNED_DATA: [u8; 11] = [6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 2];
        const DATA: [u8; 13] = [0x30, 11, 6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 1];

        let certificates: Vec<u8> = certificates
            .iter()
            .flat_map(|certificate| certificate.to_vec())
            .collect();
        // version 1, no digest algorithms, certificates, no signers
        let signed_data = [
            &[2, 1, 1, 0x31, 0][..],
            &DATA,
            &tlv(0xa0, &certificates),
            &[0x31, 0],
        ];
        let signed_data = tlv(0xa0, &tlv(0x30, &signed_data.concat()));
        BASE64_STANDARD.encode(tlv(0x30, &[&SIGNED_DATA[..], &signed_data].concat()))
    }

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        use der::{Encode, Length};
        let length = Length::try_from(content.len()).unwrap().to_der().unwrap();
        [&[tag][..], &length, content].concat()
    }
}
