// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 U.S. Federal Government (in countries where recognized)

//! Download of CRLs.
//!
//! The URL comes from a certificate, so somebody else chooses where this machine sends a
//! request. The CRL needs no protection on the way, because it is signed; the rules here
//! keep the request away from servers that are not meant to be reached that way.
//!
//! | Rule | |
//! |---|---|
//! | URL | `http` or `https`, without a user name or password |
//! | Redirects | [`MAX_REDIRECTS`], each target under the same rules, not from `https` to `http` |
//! | Addresses | [`is_refused_address`], also for the addresses of a host name |
//! | Time | One limit for name resolution, redirects and body |
//!
//! With [`RevocationConfig::allowed_hosts`] the list replaces the rule for addresses.
//! Private addresses are allowed, because the CRL servers of internal PKIs have them.
//!
//! # Security Controls
//!
//! **NIST SP 800-53 Rev 5:**
//! - SI-10: Information Input Validation (URL of a CRL)
//! - SC-5: Denial-of-Service Protection (limited downloads)

use super::RevocationConfig;
use crate::error::{EstError, Result};
use crate::tls::{hardened_client_builder, read_body};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::redirect::{Action, Attempt, Policy};
use std::error::Error;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;
use url::{Host, Url};

/// Redirects of one download.
const MAX_REDIRECTS: usize = 3;

/// Causes of an error that are shown.
const MAX_CAUSES: usize = 8;

fn system_lookup(host: &str) -> std::io::Result<Vec<SocketAddr>> {
    // Port 0 is replaced by that of the URL.
    Ok((host, 0).to_socket_addrs()?.collect())
}

/// Which servers may be asked.
#[derive(Clone)]
struct ServerRules {
    /// Only these hosts, at any address
    allowed_hosts: Option<Vec<Host>>,
    /// Without such a list: an address that is allowed although [`is_refused_address`]
    /// refuses it. Always `None`, except for the server of a test.
    exempt: Option<IpAddr>,
}

impl ServerRules {
    fn new(allowed_hosts: Option<&[String]>) -> Result<Self> {
        let allowed_hosts = allowed_hosts
            .map(|hosts| hosts.iter().map(|host| parse_host(host)).collect())
            .transpose()?;
        Ok(Self {
            allowed_hosts,
            exempt: None,
        })
    }

    fn is_refused(&self, address: IpAddr) -> bool {
        self.exempt != Some(address) && is_refused_address(address)
    }

    /// Check a URL before a request, or return the reason against it.
    fn check_url(&self, url: &Url) -> std::result::Result<(), String> {
        if !matches!(url.scheme(), "http" | "https") {
            return Err(format!("scheme {} is not allowed", url.scheme()));
        }
        if has_user_info(url) {
            return Err("URL has a user name or password".to_string());
        }
        let host = url.host().ok_or("URL has no host")?.to_owned();

        if let Some(allowed) = &self.allowed_hosts {
            return if allowed.contains(&without_final_dot(host.clone())) {
                Ok(())
            } else {
                Err(format!("host {host} is not in allowed_hosts"))
            };
        }
        let refused = match &host {
            Host::Ipv4(ip) => self.is_refused(IpAddr::V4(*ip)),
            Host::Ipv6(ip) => self.is_refused(IpAddr::V6(*ip)),
            // RFC 6761 §6.3. Other names are checked by their addresses.
            Host::Domain(_) => match without_final_dot(host.clone()) {
                Host::Domain(name) => name == "localhost" || name.ends_with(".localhost"),
                _ => false,
            },
        };
        if refused {
            return Err(format!("host {host} is not allowed"));
        }
        Ok(())
    }

    /// Drop the addresses of a host name that are refused. An error if none is left.
    fn filter(&self, mut addresses: Vec<SocketAddr>) -> std::result::Result<Addrs, String> {
        if self.allowed_hosts.is_none() {
            let before = addresses.len();
            addresses.retain(|address| !self.is_refused(address.ip()));
            if addresses.is_empty() && before > 0 {
                return Err("host has only addresses that are not allowed".to_string());
            }
        }
        Ok(Box::new(addresses.into_iter()))
    }

    /// Check a redirect to `next`. `previous` starts with the first URL, which was no
    /// redirect.
    fn check_step(&self, previous: &[Url], next: &Url) -> std::result::Result<(), String> {
        if previous.len() > MAX_REDIRECTS {
            return Err(format!("more than {MAX_REDIRECTS} redirects"));
        }
        let from_https = previous.last().is_some_and(|url| url.scheme() == "https");
        if from_https && next.scheme() != "https" {
            return Err("redirect from https to another scheme".to_string());
        }
        self.check_url(next)
    }

    fn redirect(&self, attempt: Attempt<'_>) -> Action {
        match self.check_step(attempt.previous(), attempt.url()) {
            Ok(()) => attempt.follow(),
            Err(reason) => attempt.error(reason),
        }
    }
}

/// Parse an entry of `allowed_hosts`. An IPv6 address may have brackets as in a URL.
fn parse_host(host: &str) -> Result<Host> {
    if let Ok(ip) = host.parse::<Ipv6Addr>() {
        return Ok(Host::Ipv6(ip));
    }
    Host::parse(host)
        .map(without_final_dot)
        .map_err(|e| EstError::config(format!("Invalid host {host:?} in allowed_hosts: {e}")))
}

/// `example.com.` and `example.com` are the same host.
fn without_final_dot(host: Host) -> Host {
    match host {
        Host::Domain(name) => match name.strip_suffix('.') {
            Some(short) => Host::Domain(short.to_string()),
            None => Host::Domain(name),
        },
        address => address,
    }
}

fn has_user_info(url: &Url) -> bool {
    !url.username().is_empty() || url.password().is_some()
}

/// The URL for messages, without the user name and password.
pub(super) fn display_url(url: &Url) -> String {
    if has_user_info(url) {
        format!("{}://{}/...", url.scheme(), url.host_str().unwrap_or(""))
    } else {
        url.to_string()
    }
}

/// Addresses where a CRL server is not expected: this machine, the local link with the
/// metadata services of cloud providers, and addresses of more than one host.
fn is_refused_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_refused_v4(ip),
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_unicast_link_local()
                || embedded_v4(ip).is_some_and(is_refused_v4)
        }
    }
}

fn is_refused_v4(ip: Ipv4Addr) -> bool {
    // RFC 6890: 0.0.0.0/8 is "this host on this network".
    ip.octets().starts_with(&[0])
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
}

/// The IPv4 address in an IPv4-mapped or IPv4-compatible address (RFC 4291 §2.5.5), in one
/// of 6to4 (RFC 3056 §2), or in one of an address translator: with the prefix 64:ff9b::/96
/// (RFC 6052 §2.1) or a /96 of 64:ff9b:1::/48 (RFC 8215).
fn embedded_v4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    match ip.octets() {
        [0x20, 0x02, a, b, c, d, ..]
        | [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, a, b, c, d]
        | [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d]
        | [0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, a, b, c, d]
        | [0, 0x64, 0xff, 0x9b, 0, 1, _, _, _, _, _, _, a, b, c, d] => {
            Some(Ipv4Addr::new(a, b, c, d))
        }
        _ => None,
    }
}

/// Resolves host names for the client, and applies the rules to the addresses that the
/// client then connects to. So a name cannot pass a check and then change its address.
struct CheckedResolver<L> {
    rules: Arc<ServerRules>,
    /// [`system_lookup`], except in tests
    lookup: L,
}

impl<L> Resolve for CheckedResolver<L>
where
    L: Fn(&str) -> std::io::Result<Vec<SocketAddr>> + Clone + Send + Sync + 'static,
{
    fn resolve(&self, name: Name) -> Resolving {
        let rules = Arc::clone(&self.rules);
        let lookup = self.lookup.clone();
        Box::pin(async move {
            // One task for each connection. The caller stops waiting at its timeout.
            let addresses = tokio::task::spawn_blocking(move || lookup(name.as_str())).await??;
            Ok(rules.filter(addresses)?)
        })
    }
}

/// HTTP client for CRLs.
pub(super) struct CrlFetcher {
    client: reqwest::Client,
    rules: Arc<ServerRules>,
}

impl CrlFetcher {
    pub(super) fn new(config: &RevocationConfig) -> Result<Self> {
        let rules = ServerRules::new(config.allowed_hosts.as_deref())?;
        Self::with_rules(rules, config.ocsp_timeout, system_lookup)
    }

    fn with_rules<L>(rules: ServerRules, timeout: Duration, lookup: L) -> Result<Self>
    where
        L: Fn(&str) -> std::io::Result<Vec<SocketAddr>> + Clone + Send + Sync + 'static,
    {
        let rules = Arc::new(rules);
        let redirect_rules = Arc::clone(&rules);
        let client = hardened_client_builder()?
            .timeout(timeout)
            .redirect(Policy::custom(move |attempt| {
                redirect_rules.redirect(attempt)
            }))
            .dns_resolver(CheckedResolver {
                rules: Arc::clone(&rules),
                lookup,
            })
            .build()
            .map_err(|e| EstError::tls(format!("Failed to build HTTP client: {}", e)))?;
        Ok(Self { client, rules })
    }

    /// Download at most `max_size` bytes.
    pub(super) async fn fetch(&self, url: &Url, max_size: usize) -> Result<Vec<u8>> {
        let failed = |reason| EstError::protocol(format!("CRL download failed: {reason}"));

        self.rules.check_url(url).map_err(failed)?;
        let response = self.client.get(url.clone()).send().await;
        let response = response.map_err(|e| failed(causes(e)))?;
        if !response.status().is_success() {
            return Err(EstError::protocol(format!(
                "CRL download failed with status: {}",
                response.status()
            )));
        }
        read_body(response, max_size, "CRL")
            .await
            .map_err(|e| match e {
                EstError::Http(e) => failed(causes(e)),
                e => e,
            })
    }
}

/// The error with its causes, which `Display` leaves out. Without the URL: it can be the
/// target of a redirect, and contain a password.
fn causes(error: reqwest::Error) -> String {
    let error = error.without_url();
    let mut message = error.to_string();
    let causes = std::iter::successors(error.source(), |cause| (*cause).source());
    for cause in causes.take(MAX_CAUSES) {
        message.push_str(": ");
        message.push_str(&cause.to_string());
    }
    message
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::{Mock, MockServer, ResponseTemplate, matchers::path};

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn url(text: &str) -> Url {
        Url::parse(text).unwrap()
    }

    fn rules(allowed: Option<&[&str]>) -> ServerRules {
        let allowed: Option<Vec<_>> = allowed.map(|a| a.iter().map(|h| h.to_string()).collect());
        ServerRules::new(allowed.as_deref()).unwrap()
    }

    /// The default rules, but the server of the test on 127.0.0.1 is allowed.
    fn rules_with_test_server() -> ServerRules {
        ServerRules {
            allowed_hosts: None,
            exempt: Some(ip("127.0.0.1")),
        }
    }

    fn fetcher<L>(rules: ServerRules, lookup: L) -> CrlFetcher
    where
        L: Fn(&str) -> std::io::Result<Vec<SocketAddr>> + Clone + Send + Sync + 'static,
    {
        CrlFetcher::with_rules(rules, Duration::from_secs(10), lookup).unwrap()
    }

    /// A fetcher for which every host name has these addresses
    fn fetcher_at(rules: ServerRules, addresses: &[&str]) -> CrlFetcher {
        // The port of the URL counts, whatever the resolver says.
        let addresses: Vec<_> = addresses
            .iter()
            .map(|a| SocketAddr::new(ip(a), 53))
            .collect();
        fetcher(rules, move |_| Ok(addresses.clone()))
    }

    /// A server whose /start redirects to `target`, and whose /crl has a body.
    async fn redirect_server(target: &str) -> MockServer {
        let server = MockServer::start().await;
        let target = target.replace("{server}", &server.uri());
        let redirect = ResponseTemplate::new(302).insert_header("Location", target);
        let body = ResponseTemplate::new(200).set_body_bytes(b"crl");
        for (from, response) in [("/start", redirect), ("/crl", body)] {
            let mock = Mock::given(path(from)).respond_with(response);
            mock.mount(&server).await;
        }
        server
    }

    #[test]
    fn test_refused_addresses() {
        for address in [
            "127.0.0.1",
            "127.255.0.3",
            "0.0.0.0",
            "0.1.2.3",
            "169.254.169.254",
            "224.0.0.1",
            "239.1.1.1",
            "255.255.255.255",
            "::",
            "::1",
            "fe80::1",
            "febf::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::127.0.0.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::169.254.169.254",
            "64:ff9b:1:ffff:1:2:127.0.0.1",
            "2002:7f00:1::1",
            "2002:a9fe:a9fe:1::a00:1",
        ] {
            assert!(is_refused_address(ip(address)), "{address}");
        }
        for address in [
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "169.253.0.1",
            "198.51.100.7",
            "223.255.255.255",
            "fc00::1",
            "fd12:3456::1",
            "fec0::1",
            "2001:db8::1",
            "::ffff:10.0.0.1",
            "64:ff9b::198.51.100.7",
            "64:ff9b:1::10.0.0.1",
            // The IPv4 address of 6to4 is not at the end.
            "2002:a00:1::7f00:1",
            // Not one of the prefixes with an IPv4 address
            "2001:db8::7f00:1",
            "64:ff9b:2::7f00:1",
            "2003:7f00:1::1",
        ] {
            assert!(!is_refused_address(ip(address)), "{address}");
        }
    }

    #[test]
    fn test_urls_without_a_list() {
        let rules = rules(None);
        for text in [
            "http://10.1.2.3/ca.crl",
            "https://192.168.1.1:8443/ca.crl",
            "http://[fd00::1]/ca.crl",
            "http://crl.example.com/ca.crl?x=1",
            "http://localhost.example.com/",
        ] {
            assert_eq!(rules.check_url(&url(text)), Ok(()), "{text}");
        }
        for text in [
            "http://127.0.0.1/",
            "http://127.1/",
            "http://0x7f.1/",
            "http://0x7f000001/",
            "http://2130706433/",
            "http://0177.0.0.1/",
            "http://127.0.0.1./",
            "http://%31%32%37.0.0.1/",
            "http://0/",
            "http://0xa9fea9fe/",
            "http://169.254.169.254/latest/meta-data",
            "http://[::1]/",
            "http://[::ffff:169.254.169.254]/",
            "http://[::ffff:a9fe:a9fe]/",
            "http://[0:0:0:0:0:ffff:7f00:1]/",
            "http://[fe80::1]/",
            "http://localhost/",
            "http://LOCALHOST:8080/",
            "http://localhost./",
            "http://a.localhost/",
        ] {
            let reason = rules.check_url(&url(text)).unwrap_err();
            assert!(reason.contains("is not allowed"), "{text}: {reason}");
        }
        for text in [
            "ftp://10.1.2.3/",
            "file:///etc/passwd",
            "ldap://10.1.2.3/cn=ca",
        ] {
            let reason = rules.check_url(&url(text)).unwrap_err();
            assert!(reason.contains("scheme"), "{text}: {reason}");
        }
        for text in ["http://user@10.1.2.3/", "http://:secret@10.1.2.3/"] {
            let reason = rules.check_url(&url(text)).unwrap_err();
            assert!(reason.contains("user name"), "{text}: {reason}");
            assert!(!display_url(&url(text)).contains('@'));
        }
    }

    #[test]
    fn test_urls_with_a_list() {
        let rules = rules(Some(&["CRL.example.com.", "0x7f.1", "::1", "[fd00::1]"]));
        for text in [
            "http://crl.example.com/ca.crl",
            "https://CRL.EXAMPLE.COM.:8443/ca.crl",
            "http://127.0.0.1:8080/",
            "http://[::1]/",
            "http://[fd00::1]/",
        ] {
            assert_eq!(rules.check_url(&url(text)), Ok(()), "{text}");
        }
        for text in [
            "http://example.com/",
            "http://a.crl.example.com/",
            "http://crl.example.com.evil.example/",
            "http://127.0.0.2/",
            "http://[::ffff:127.0.0.1]/",
            "http://10.0.0.1/",
        ] {
            let reason = rules.check_url(&url(text)).unwrap_err();
            assert!(reason.contains("allowed_hosts"), "{text}: {reason}");
        }
        assert!(rules.check_url(&url("ftp://crl.example.com/")).is_err());
        assert!(
            rules
                .check_url(&url("http://a:b@crl.example.com/"))
                .is_err()
        );
    }

    #[test]
    fn test_redirect_steps() {
        let rules = rules(None);
        let http = url("http://crl.example.com/");
        let https = url("https://crl.example.com/");
        let check = |previous: &[&Url], next: &Url| {
            let previous: Vec<_> = previous.iter().map(|&url| url.clone()).collect();
            rules.check_step(&previous, next)
        };
        assert_eq!(check(&[&http], &http), Ok(()));
        assert_eq!(check(&[&http], &https), Ok(()));
        assert_eq!(check(&[&https], &https), Ok(()));
        assert_eq!(check(&[&http, &http, &http], &https), Ok(()));
        assert!(check(&[&https], &http).unwrap_err().contains("from https"));
        assert!(
            check(&[&http, &https], &http)
                .unwrap_err()
                .contains("from https")
        );
        let four = check(&[&http, &http, &http, &http], &http);
        assert!(four.unwrap_err().contains("more than 3"));
        assert!(check(&[&http], &url("http://[::1]/")).is_err());
    }

    #[tokio::test]
    async fn test_number_of_redirects() {
        for (redirects, accepted) in [(0, true), (3, true), (4, false)] {
            let server = MockServer::start().await;
            for n in 1..=redirects {
                let next = format!("/{}", n - 1);
                Mock::given(path(format!("/{n}")))
                    .respond_with(ResponseTemplate::new(301).insert_header("Location", next))
                    .mount(&server)
                    .await;
            }
            Mock::given(path("/0"))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(b"crl"))
                .mount(&server)
                .await;
            let first = url(&format!("{}/{redirects}", server.uri()));
            let fetcher = fetcher(rules_with_test_server(), system_lookup);
            let result = fetcher.fetch(&first, 100).await;
            let requests = server.received_requests().await.unwrap().len();
            if accepted {
                assert_eq!(result.unwrap(), b"crl");
                assert_eq!(requests, redirects + 1);
            } else {
                let err = result.unwrap_err().to_string();
                assert!(err.contains("more than 3 redirects"), "{err}");
                assert_eq!(requests, 4);
            }
        }
    }

    /// The first server may be asked, the target of its redirect may not.
    #[tokio::test]
    async fn test_redirect_targets() {
        // The name resolves, so that only the rules can refuse it.
        fn lookup(host: &str) -> std::io::Result<Vec<SocketAddr>> {
            assert_eq!(host, "metadata.example.com");
            Ok(vec![SocketAddr::new(ip("169.254.169.254"), 0)])
        }
        for (target, reason) in [
            ("http://169.254.169.254/latest/", "is not allowed"),
            ("http://[::ffff:169.254.169.254]/", "is not allowed"),
            ("http://0xa9fea9fe/", "is not allowed"),
            ("http://127.0.0.2/", "is not allowed"),
            ("http://0x7f.2/", "is not allowed"),
            ("http://[::1]/", "is not allowed"),
            ("//localhost/crl", "is not allowed"),
            (
                "http://metadata.example.com/",
                "only addresses that are not allowed",
            ),
            ("ftp://10.0.0.1/ca.crl", "scheme"),
            ("http://a:secret@10.0.0.1/", "user name or password"),
        ] {
            let server = redirect_server(target).await;
            let first = url(&format!("{}/start", server.uri()));
            let fetcher = fetcher(rules_with_test_server(), lookup);
            let err = fetcher.fetch(&first, 100).await.unwrap_err().to_string();
            assert!(err.contains(reason), "{target}: {err}");
            assert!(!err.contains("secret"), "{err}");
        }

        let server = redirect_server("{server}/crl").await;
        let first = url(&format!("{}/start", server.uri()));
        let fetcher = fetcher(rules_with_test_server(), lookup);
        assert_eq!(fetcher.fetch(&first, 100).await.unwrap(), b"crl");
    }

    #[tokio::test]
    async fn test_redirect_stays_in_the_list() {
        let other = redirect_server("/crl").await;
        let target = other.uri().replace("127.0.0.1", "localhost") + "/crl";
        let server = redirect_server(&target).await;
        let first = url(&format!("{}/start", server.uri()));
        // Each host needs an entry.
        let fetch = async |allowed: &[&str]| {
            let fetcher = fetcher_at(rules(Some(allowed)), &["127.0.0.1"]);
            fetcher.fetch(&first, 100).await
        };
        let err = fetch(&["127.0.0.1"]).await.unwrap_err().to_string();
        assert!(err.contains("not in allowed_hosts"), "{err}");
        assert!(other.received_requests().await.unwrap().is_empty());
        let both = fetch(&["127.0.0.1", "localhost"]).await;
        assert_eq!(both.unwrap(), b"crl");
    }

    /// The addresses of a name decide, at the moment of the connection.
    #[tokio::test]
    async fn test_resolved_addresses() {
        let server = redirect_server("/crl").await;
        let port = server.address().port();
        let target = url(&format!("http://crl.example.com:{port}/crl"));

        for addresses in [
            &["127.0.0.1"][..],
            &["::ffff:127.0.0.1"],
            &["::1", "169.254.1.1"],
        ] {
            let fetcher = fetcher_at(rules(None), addresses);
            let err = fetcher.fetch(&target, 100).await;
            let err = err.unwrap_err().to_string();
            assert!(err.contains("only addresses that are not allowed"), "{err}");
        }
        assert!(server.received_requests().await.unwrap().is_empty());

        // Of several addresses the refused ones are dropped, before the client sees them.
        let addresses = ["127.0.0.1", "10.0.0.1", "::1", "fd00::1"];
        let addresses: Vec<_> = addresses
            .iter()
            .map(|a| SocketAddr::new(ip(a), 0))
            .collect();
        let kept: Vec<_> = rules(None)
            .filter(addresses)
            .unwrap()
            .map(|a| a.ip())
            .collect();
        assert_eq!(kept, [ip("10.0.0.1"), ip("fd00::1")]);

        // Allowed by the test rules, and by a list
        for rules in [rules_with_test_server(), rules(Some(&["crl.example.com"]))] {
            let body = fetcher_at(rules, &["127.0.0.1"]).fetch(&target, 100).await;
            assert_eq!(body.unwrap(), b"crl");
        }

        let unknown = fetcher(rules(None), |_| Err(std::io::Error::other("no such host")));
        let err = unknown.fetch(&target, 100).await.unwrap_err().to_string();
        assert!(err.contains("no such host"), "{err}");
        let none = fetcher_at(rules(None), &[]);
        assert!(none.fetch(&target, 100).await.is_err());
    }

    /// One time limit for all steps: the server redirects at once and then says nothing.
    #[tokio::test]
    async fn test_time_limit_includes_redirects() {
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let server = redirect_server(&format!("http://{}/", silent.local_addr().unwrap())).await;
        let limit = Duration::from_millis(300);
        let fetcher =
            CrlFetcher::with_rules(rules_with_test_server(), limit, system_lookup).unwrap();
        let start = std::time::Instant::now();
        let first = url(&format!("{}/start", server.uri()));
        let err = fetcher.fetch(&first, 100).await.unwrap_err().to_string();
        assert!(err.contains("timed out"), "{err}");
        assert!(start.elapsed() < Duration::from_secs(5));
    }
}
