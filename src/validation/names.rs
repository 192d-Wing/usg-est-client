// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 U.S. Federal Government (in countries where recognized)

//! Name constraints of a certification path (RFC 5280 §4.2.1.10), from the anchor to the
//! end entity.
//!
//! The constraints of every CA are kept apart. A name must be in a permitted subtree of
//! each CA that permits names of its form, and in no excluded one.
//!
//! | Form | In the subtree |
//! |---|---|
//! | dNSName | The host and those below it. With a leading dot, which the RFC does not define, only those below. An empty constraint is every host |
//! | rfc822Name | The mailbox, the host, or with a leading dot the hosts below. Also compared with `emailAddress` in the subject |
//! | uniformResourceIdentifier | The host, or with a leading dot the hosts below |
//! | directoryName | Names that start with the base. Also compared with the subject |
//! | iPAddress | Addresses that equal the base under its mask |
//!
//! What cannot be decided is refused: a name of another form that a CA constrains, or of the
//! form of a constraint that has no meaning, a name that is malformed or has no host, and a
//! wildcard that covers an excluded host. The common
//! name is a directory name only: it is not compared with DNS constraints.
//!
//! Two rules for email addresses are stricter than the RFC on purpose: the address in the
//! subject is compared also if there are subject alternative names, and a mailbox that differs
//! from an excluded one only in the case of its local part is refused.
//!
//! # Security Controls
//!
//! **NIST SP 800-53 Rev 5:**
//! - IA-5(2): Public Key-Based Authentication (certification path validation)
//! - SI-10: Information Input Validation (names of certificates)

use super::extension;
use super::work::Work;
use crate::error::{EstError, Result};
use crate::name_match::{ComparableName, NameMatch};
use const_oid::ObjectIdentifier;
use const_oid::db::rfc3280::EMAIL_ADDRESS;
use der::asn1::Any;
use der::{Tag, Tagged};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use x509_cert::Certificate;
use x509_cert::ext::pkix::constraints::name::{GeneralSubtree, GeneralSubtrees};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{NameConstraints, SubjectAltName};
use x509_cert::name::Name;

/// Units of [`Work`] for one comparison, beside those for the bytes of name and base
const COST_OF_COMPARISON: usize = 32;

/// Units of [`Work`] for one label of a DNS name with a wildcard, which is compared label by
/// label
const COST_OF_LABEL: usize = 16;

/// Length of a host name in characters. RFC 1035 §2.3.4: 255 octets in the encoding of the
/// DNS, which are 253 characters without the final dot.
const MAX_HOST_LENGTH: usize = 253;

/// Length of a name in an error message in bytes
const MAX_SHOWN_LENGTH: usize = 200;

/// `id-on-SmtpUTF8Mailbox` (RFC 9598), an email address outside the rfc822Name form.
const SMTP_UTF8_MAILBOX: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.8.9");

/// The form of a name. Constraints apply to names of their own form only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Form {
    Dns,
    Email,
    Uri,
    Directory,
    IpAddress,
    /// otherName, by its type
    Other(ObjectIdentifier),
    RegisteredId,
    EdiParty,
}

/// A name of a certificate.
#[derive(Debug)]
struct CertName<'a> {
    form: Form,
    /// `None` if the name cannot be compared with a constraint.
    value: Option<Value>,
    source: Source<'a>,
}

/// Where a name is from, for error messages
#[derive(Debug)]
enum Source<'a> {
    Subject(&'a Name),
    Alternative(GeneralName),
    Text(String),
}

/// The part of a name that is compared. Hosts are in lower case.
#[derive(Debug)]
enum Value {
    /// Can contain wildcards
    Dns(String),
    Email {
        local: String,
        host: String,
    },
    UriHost(String),
    Directory(ComparableName),
    /// 4 or 16 bytes
    IpAddress(Vec<u8>),
}

/// The base of a subtree. Hosts are in lower case.
#[derive(Debug)]
enum Base {
    /// For DNS names, email addresses and URIs
    Host {
        host: String,
        leading_dot: bool,
    },
    Mailbox {
        local: String,
        host: String,
    },
    Directory(ComparableName),
    /// Both 4 or both 16 bytes
    Network {
        address: Vec<u8>,
        mask: Vec<u8>,
    },
    /// Names of this form are never compared.
    Undecidable,
}

#[derive(Debug)]
struct Subtree {
    form: Form,
    base: Base,
}

/// The constraints of one CA.
#[derive(Debug)]
struct CaConstraints {
    permitted: Vec<Subtree>,
    excluded: Vec<Subtree>,
    /// Units of work to compare an empty name with all of them
    cost: usize,
}

/// The constraints of the certificates processed so far.
#[derive(Debug)]
pub(super) struct NameState<'a> {
    /// At most one entry for each certificate of the path.
    cas: Vec<CaConstraints>,
    work: &'a mut Work,
}

impl<'a> NameState<'a> {
    pub(super) fn new(work: &'a mut Work) -> Self {
        Self {
            cas: Vec::new(),
            work,
        }
    }

    /// Check a certificate below the anchor against the certificates above it.
    pub(super) fn check(&mut self, cert: &Certificate, is_end_entity: bool) -> Result<()> {
        // RFC 5280 §6.1.3 (b), (c): the names of self-issued CAs are not checked.
        if self.cas.is_empty() || (!is_end_entity && super::is_self_issued(cert)) {
            return Ok(());
        }
        let names = certificate_names(cert)?;
        for ca in &self.cas {
            let subtrees = ca.permitted.len().saturating_add(ca.excluded.len());
            for name in &names {
                // Both numbers and both sizes come from the certificates.
                self.work
                    .charge(1, ca.cost)
                    .and_then(|()| self.work.charge(name.size(), subtrees))
                    .map_err(|_| EstError::operational("Too many names and name constraints"))?;
                ca.check(name)?;
            }
        }
        Ok(())
    }

    /// Take over the constraints of a CA for the certificates below it (§6.1.4 (g)).
    pub(super) fn descend(&mut self, ca: &Certificate) -> Result<()> {
        if let Some(constraints) = extension::<NameConstraints>(ca, "name constraints")? {
            let permitted = subtrees(constraints.permitted_subtrees)?;
            let excluded = subtrees(constraints.excluded_subtrees)?;
            let cost = permitted.iter().chain(&excluded).fold(0, |sum, subtree| {
                subtree
                    .base
                    .size()
                    .saturating_add(COST_OF_COMPARISON)
                    .saturating_add(sum)
            });
            self.cas.push(CaConstraints {
                permitted,
                excluded,
                cost,
            });
        }
        Ok(())
    }
}

impl CaConstraints {
    /// RFC 5280 §6.1.3 (b), (c) for one name
    fn check(&self, name: &CertName<'_>) -> Result<()> {
        let of_form = |subtree: &&Subtree| subtree.form == name.form;

        let mut permitted = self.permitted.iter().filter(of_form).peekable();
        if permitted.peek().is_some()
            && !permitted.any(|s| name.is_within(&s.base) == NameMatch::Equal)
        {
            return Err(EstError::operational(format!(
                "{:?} name {:?} is not in a permitted subtree",
                name.form,
                name.text()
            )));
        }

        let mut excluded = self.excluded.iter().filter(of_form);
        if excluded.any(|s| name.is_within(&s.base) != NameMatch::Different) {
            return Err(EstError::operational(format!(
                "{:?} name {:?} is in an excluded subtree",
                name.form,
                name.text()
            )));
        }
        Ok(())
    }
}

impl CertName<'_> {
    /// Units of work to compare the name with an empty base
    fn size(&self) -> usize {
        match &self.value {
            Some(Value::Dns(host)) if host.contains('*') => host
                .split('.')
                .count()
                .saturating_mul(COST_OF_LABEL)
                .saturating_add(host.len()),
            Some(Value::Dns(host) | Value::UriHost(host)) => host.len(),
            Some(Value::Email { local, host }) => local.len().saturating_add(host.len()),
            Some(Value::Directory(name)) => name.size(),
            Some(Value::IpAddress(ip)) => ip.len(),
            None => 0,
        }
    }

    fn text(&self) -> String {
        let name = match &self.source {
            Source::Subject(name) => return shortened(name),
            Source::Text(text) => return shortened(text),
            Source::Alternative(name) => name,
        };
        match name {
            GeneralName::DnsName(dns) => shortened(dns),
            GeneralName::Rfc822Name(email) => shortened(email),
            GeneralName::UniformResourceIdentifier(uri) => shortened(uri),
            GeneralName::DirectoryName(name) => shortened(name),
            GeneralName::IpAddress(ip) => match ip_address(ip.as_bytes()) {
                Some(ip) => ip.to_string(),
                None => shortened(format_args!("{:02x?}", ip.as_bytes())),
            },
            GeneralName::OtherName(_)
            | GeneralName::EdiPartyName(_)
            | GeneralName::RegisteredId(_) => String::new(),
        }
    }

    /// `Equal` if the name is in the subtree, `Undecided` if that is not certain.
    fn is_within(&self, base: &Base) -> NameMatch {
        match (&self.value, base) {
            (Some(Value::Dns(name)), Base::Host { host, leading_dot }) => {
                compare_dns(name, host, *leading_dot)
            }
            (
                Some(Value::Email { host: name, .. } | Value::UriHost(name)),
                Base::Host { host, leading_dot },
            ) => {
                let within = if *leading_dot {
                    is_below(name, host)
                } else {
                    name == host
                };
                decided(within)
            }
            (Some(Value::Email { local, host }), Base::Mailbox { local: l, host: h }) => {
                compare_mailboxes((local, host), (l, h))
            }
            (Some(Value::Directory(name)), Base::Directory(base)) => name.starts_with(base),
            (Some(Value::IpAddress(ip)), Base::Network { address, mask }) => decided(
                ip.len() == address.len()
                    && ip
                        .iter()
                        .zip(address)
                        .zip(mask)
                        .all(|((ip, address), mask)| ip & mask == address & mask),
            ),
            _ => NameMatch::Undecided,
        }
    }
}

impl Base {
    /// Bytes that a comparison reads at most
    fn size(&self) -> usize {
        match self {
            Self::Host { host, .. } => host.len(),
            Self::Mailbox { local, host } => local.len().saturating_add(host.len()),
            Self::Directory(name) => name.size(),
            Self::Network { address, mask } => address.len().saturating_add(mask.len()),
            Self::Undecidable => 0,
        }
    }
}

/// The first [`MAX_SHOWN_LENGTH`] bytes of a text.
#[derive(Default)]
struct Shown(String);

impl fmt::Write for Shown {
    /// An error ends the formatting, so that the rest costs nothing.
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let free = MAX_SHOWN_LENGTH.saturating_sub(self.0.len());
        let (shown, rest) = text.split_at(text.floor_char_boundary(free));
        self.0.push_str(shown);
        if rest.is_empty() {
            Ok(())
        } else {
            Err(fmt::Error)
        }
    }
}

/// A name for an error message. Long ones are cut, and end with three dots.
fn shortened(name: impl fmt::Display) -> String {
    let mut shown = Shown::default();
    if fmt::write(&mut shown, format_args!("{name}")).is_err() {
        shown.0.push_str("...");
    }
    shown.0
}

fn decided(within: bool) -> NameMatch {
    if within {
        NameMatch::Equal
    } else {
        NameMatch::Different
    }
}

/// Whether `name` has more labels than `host` and ends with it.
fn is_below(name: &str, host: &str) -> bool {
    name.strip_suffix(host)
        .is_some_and(|labels| labels.ends_with('.'))
}

fn compare_dns(name: &str, host: &str, leading_dot: bool) -> NameMatch {
    if host.is_empty() || is_below(name, host) || (name == host && !leading_dot) {
        return NameMatch::Equal;
    }
    // A leading dot leaves the host itself open.
    if !name.contains('*') {
        return if name == host {
            NameMatch::Undecided
        } else {
            NameMatch::Different
        };
    }
    // A wildcard stands for any one label, so it can cover the host or names below it.
    let covers = name.split('.').count() >= host.split('.').count()
        && name
            .rsplit('.')
            .zip(host.rsplit('.'))
            .all(|(name, host)| name == host || name.contains('*'));
    if covers {
        NameMatch::Undecided
    } else {
        NameMatch::Different
    }
}

/// Compare the address of a certificate with a mailbox, both as local part and host.
fn compare_mailboxes(name: (&str, &str), base: (&str, &str)) -> NameMatch {
    if name.1 != base.1 {
        NameMatch::Different
    } else if name.0 == base.0 {
        NameMatch::Equal
    } else if name.0.eq_ignore_ascii_case(base.0) || [name.0, base.0].concat().contains(['"', '\\'])
    {
        // RFC 5321 §2.4 leaves the case to the host, and a quoted local part can be equal
        // to one without quotes.
        NameMatch::Undecided
    } else {
        NameMatch::Different
    }
}

/// The subject, its email addresses and the subject alternative names.
fn certificate_names(cert: &Certificate) -> Result<Vec<CertName<'_>>> {
    let subject = cert.tbs_certificate().subject();
    let mut names = Vec::new();
    if !subject.is_empty() {
        names.push(CertName {
            form: Form::Directory,
            value: Some(Value::Directory(ComparableName::new(subject))),
            source: Source::Subject(subject),
        });
    }
    for attribute in subject.iter().filter(|a| a.oid == EMAIL_ADDRESS) {
        let address = ascii_text(&attribute.value);
        names.push(CertName {
            form: Form::Email,
            value: email_value(&address),
            source: Source::Text(address),
        });
    }
    if let Some(SubjectAltName(alternatives)) = extension(cert, "subject alternative name")? {
        for name in alternatives {
            let is_mailbox =
                matches!(&name, GeneralName::OtherName(o) if o.type_id == SMTP_UTF8_MAILBOX);
            if is_mailbox {
                names.push(CertName {
                    form: Form::Email,
                    value: None,
                    source: Source::Text("SmtpUTF8Mailbox".to_string()),
                });
            }
            names.push(CertName {
                form: form_of(&name),
                value: value_of(&name),
                source: Source::Alternative(name),
            });
        }
    }
    Ok(names)
}

/// The part of a name that is compared, or `None` if it cannot be compared.
fn value_of(name: &GeneralName) -> Option<Value> {
    match name {
        GeneralName::DnsName(dns) => host_name(dns.as_str(), true).map(Value::Dns),
        GeneralName::Rfc822Name(email) => email_value(email.as_str()),
        GeneralName::UniformResourceIdentifier(uri) => uri_host(uri.as_str()).map(Value::UriHost),
        GeneralName::DirectoryName(name) => Some(Value::Directory(ComparableName::new(name))),
        GeneralName::IpAddress(ip) => {
            ip_address(ip.as_bytes()).map(|_| Value::IpAddress(ip.as_bytes().to_vec()))
        }
        GeneralName::OtherName(_) | GeneralName::EdiPartyName(_) | GeneralName::RegisteredId(_) => {
            None
        }
    }
}

fn email_value(address: &str) -> Option<Value> {
    mailbox(address).map(|(local, host)| Value::Email { local, host })
}

/// The value of an ASCII string, or an empty string, which is no email address.
fn ascii_text(value: &Any) -> String {
    let is_string = matches!(
        value.tag(),
        Tag::Ia5String | Tag::Utf8String | Tag::PrintableString
    );
    match std::str::from_utf8(value.value()) {
        Ok(text) if is_string && text.is_ascii() => text.to_string(),
        _ => String::new(),
    }
}

fn form_of(name: &GeneralName) -> Form {
    match name {
        GeneralName::DnsName(_) => Form::Dns,
        GeneralName::Rfc822Name(_) => Form::Email,
        GeneralName::UniformResourceIdentifier(_) => Form::Uri,
        GeneralName::DirectoryName(_) => Form::Directory,
        GeneralName::IpAddress(_) => Form::IpAddress,
        GeneralName::OtherName(other) => Form::Other(other.type_id),
        GeneralName::RegisteredId(_) => Form::RegisteredId,
        GeneralName::EdiPartyName(_) => Form::EdiParty,
    }
}

/// Read a list of subtrees.
fn subtrees(subtrees: Option<GeneralSubtrees>) -> Result<Vec<Subtree>> {
    let Some(subtrees) = subtrees else {
        return Ok(Vec::new());
    };
    // SEQUENCE SIZE (1..MAX), which the decoder does not check
    if subtrees.is_empty() {
        return Err(EstError::operational("Name constraints list no subtree"));
    }
    subtrees.into_iter().map(subtree).collect()
}

fn subtree(subtree: GeneralSubtree) -> Result<Subtree> {
    // RFC 5280 §4.2.1.10: minimum MUST be zero, and maximum MUST be absent.
    if subtree.minimum != 0 || subtree.maximum.is_some() {
        return Err(EstError::operational(
            "Name constraints with a minimum or maximum are not supported",
        ));
    }
    Ok(Subtree {
        form: form_of(&subtree.base),
        // A base without a meaning, such as an empty email address, says nothing about names
        // of other forms. Those of its own form are refused.
        base: base_of(subtree.base).unwrap_or(Base::Undecidable),
    })
}

fn base_of(name: GeneralName) -> Option<Base> {
    match name {
        GeneralName::DnsName(dns) if dns.as_str().is_empty() => Some(Base::Host {
            host: String::new(),
            leading_dot: false,
        }),
        GeneralName::DnsName(dns) => host_base(dns.as_str()),
        GeneralName::Rfc822Name(email) if email.as_str().contains('@') => {
            mailbox(email.as_str()).map(|(local, host)| Base::Mailbox { local, host })
        }
        GeneralName::Rfc822Name(host) => host_base(host.as_str()),
        GeneralName::UniformResourceIdentifier(host) => host_base(host.as_str()),
        GeneralName::DirectoryName(name) => Some(Base::Directory(ComparableName::new(&name))),
        GeneralName::IpAddress(network) => network_base(network.as_bytes()),
        GeneralName::OtherName(_) | GeneralName::EdiPartyName(_) | GeneralName::RegisteredId(_) => {
            None
        }
    }
}

fn host_base(constraint: &str) -> Option<Base> {
    let host = constraint.strip_prefix('.');
    Some(Base::Host {
        leading_dot: host.is_some(),
        host: host_name(host.unwrap_or(constraint), false)?,
    })
}

/// Address and mask, both 4 or both 16 bytes. The mask has to be a prefix (RFC 4632).
fn network_base(bytes: &[u8]) -> Option<Base> {
    let half = match bytes.len() {
        8 => 4,
        32 => 16,
        _ => return None,
    };
    let (address, mask) = bytes.split_at_checked(half)?;
    let rest = mask.iter().position(|byte| *byte != 0xff);
    let mut rest = mask.iter().skip(rest.unwrap_or(half));
    let is_prefix = rest
        .next()
        .is_none_or(|byte| byte.count_ones() == byte.leading_ones())
        && rest.all(|byte| *byte == 0);
    is_prefix.then(|| Base::Network {
        address: address.to_vec(),
        mask: mask.to_vec(),
    })
}

/// An IPv4 address of 4 bytes or an IPv6 address of 16 bytes.
fn ip_address(bytes: &[u8]) -> Option<IpAddr> {
    let v4 = <[u8; 4]>::try_from(bytes).map(IpAddr::from).ok();
    v4.or_else(|| <[u8; 16]>::try_from(bytes).map(IpAddr::from).ok())
}

/// A host name in lower case, or `None` if it is not one. No trailing dot.
fn host_name(name: &str, wildcard: bool) -> Option<String> {
    if name.len() > MAX_HOST_LENGTH {
        return None;
    }
    let is_host = name.split('.').all(|label| {
        !label.is_empty()
            && label.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_') || (wildcard && b == b'*')
            })
    });
    is_host.then(|| name.to_ascii_lowercase())
}

/// Local part and host of an email address.
fn mailbox(address: &str) -> Option<(String, String)> {
    let (local, host) = address.rsplit_once('@')?;
    let is_local =
        !local.is_empty() && !local.contains('@') && local.bytes().all(|b| b.is_ascii_graphic());
    Some((
        is_local.then(|| local.to_string())?,
        host_name(host, false)?,
    ))
}

/// The host of a URI, or `None` if it has none or has an IP address, which RFC 5280
/// §4.2.1.10 says to refuse.
fn uri_host(uri: &str) -> Option<String> {
    // Parsers disagree about backslashes and drop control characters.
    if !uri.bytes().all(|b| b.is_ascii_graphic() && b != b'\\') {
        return None;
    }
    // The host of RFC 3986 comes first: the parser decodes labels of any length.
    let (scheme, rest) = uri.split_once("://")?;
    if scheme.contains(':') {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next()?;
    let host = host_name(host_port.split(':').next()?, false)?;

    // The URL standard has to agree on it.
    let parsed = url::Url::parse(uri).ok()?;
    let is_same = parsed.domain()?.eq_ignore_ascii_case(&host);
    (is_same && host.parse::<Ipv4Addr>().is_err()).then_some(host)
}

#[cfg(test)]
mod tests {
    use super::*;
    use der::DecodePem;

    // NOTE: Test code uses unwrap() deliberately - test fixtures are known valid.
    // Whole paths are tested in tests/validation_checks_test.rs.

    fn cert(name: &str) -> Certificate {
        let root = env!("CARGO_MANIFEST_DIR");
        let path = format!("{root}/tests/fixtures/checks/p256/{name}.pem");
        Certificate::from_pem(std::fs::read(path).unwrap()).unwrap()
    }

    /// The bytes of another string type can mean other characters.
    #[test]
    fn test_email_address_of_another_type_is_not_compared() {
        for (tag, is_compared) in [
            (Tag::Ia5String, true),
            (Tag::Utf8String, true),
            (Tag::TeletexString, false),
            (Tag::OctetString, false),
        ] {
            let value = Any::new(tag, b"ann@example.com".to_vec()).unwrap();
            let email = email_value(&ascii_text(&value));
            assert_eq!(email.is_some(), is_compared, "{tag}");
        }
    }

    #[test]
    fn test_compare_dns() {
        use NameMatch::{Different, Equal, Undecided};
        for (name, host, leading_dot, expected) in [
            ("example.com", "example.com", false, Equal),
            ("a.b.example.com", "example.com", false, Equal),
            ("badexample.com", "example.com", false, Different),
            ("com", "example.com", false, Different),
            ("a.example.com", "example.com", true, Equal),
            ("example.com", "example.com", true, Undecided),
            ("anything", "", false, Equal),
            // Wildcards
            ("*.example.com", "example.com", false, Equal),
            ("*.example.com", "a.example.com", false, Undecided),
            ("a*.example.com", "abc.example.com", false, Undecided),
            ("x.*.example.com", "a.example.com", false, Undecided),
            ("*.example.com", "b.a.example.com", false, Different),
            ("*.example.com", "a.example.org", false, Different),
        ] {
            assert_eq!(
                compare_dns(name, host, leading_dot),
                expected,
                "{name} {host}"
            );
        }
    }

    #[test]
    fn test_host_name() {
        assert_eq!(
            host_name("WWW.Example.com", false).unwrap(),
            "www.example.com"
        );
        assert_eq!(host_name("*.example.com", true).unwrap(), "*.example.com");
        for bad in [
            "",
            ".",
            "a..b",
            "example.com.",
            ".a",
            "a b",
            "*.a",
            "a/b",
            "\u{e9}",
        ] {
            assert_eq!(host_name(bad, false), None, "{bad}");
        }
    }

    #[test]
    fn test_mailbox() {
        assert_eq!(
            mailbox("Ann@Example.com").unwrap(),
            ("Ann".to_string(), "example.com".to_string())
        );
        for bad in ["", "ann", "@a", "ann@", "a@b@c", "a b@c", "ann@[192.0.2.1]"] {
            assert_eq!(mailbox(bad), None, "{bad}");
        }
        let undecided = compare_mailboxes(("\"ann\"", "a"), ("ann", "a"));
        assert_eq!(undecided, NameMatch::Undecided);
    }

    #[test]
    fn test_uri_host() {
        for (uri, host) in [
            ("https://Example.com/path", "example.com"),
            ("https://u:p@example.com:8443?q", "example.com"),
            ("ldap://DC1.example.com/cn=x", "dc1.example.com"),
        ] {
            assert_eq!(uri_host(uri).as_deref(), Some(host), "{uri}");
        }
        for bad in [
            "",
            "example.com",
            "urn:uuid:f81d4fae-7dec-11d0-a765-00a0c91e6bf6",
            "https:example.com",
            "https:///example.com",
            "https://192.0.2.1/",
            "https://0x7f.1/",
            "ldap://192.0.2.1/",
            "https://[2001:db8::1]/",
            "https://evil.example\\@example.com/",
            "https://exam\tple.com/",
            "https://ex%61mple.com/",
            "https://example.com./",
        ] {
            assert_eq!(uri_host(bad), None, "{bad}");
        }
    }

    /// `length` characters in labels of at most 63
    fn long_host(length: usize) -> String {
        let labels = format!("{}.", "a".repeat(63)).repeat(length.div_ceil(64));
        let (host, _) = labels.split_at(length);
        assert!(!host.ends_with('.'));
        host.to_string()
    }

    #[test]
    fn test_host_length_is_limited() {
        for (length, is_host) in [(253, true), (254, false)] {
            let host = long_host(length);
            let expected = is_host.then(|| host.clone());
            assert_eq!(host_name(&host, false), expected);
            assert_eq!(uri_host(&format!("https://{host}/")), expected);
            assert_eq!(mailbox(&format!("ann@{host}")).is_some(), is_host);
            assert_eq!(host_base(&format!(".{host}")).is_some(), is_host);
        }
        // Only the host counts.
        let uri = format!("https://{0}@example.com/{0}", "a".repeat(300));
        assert_eq!(uri_host(&uri).as_deref(), Some("example.com"));
    }

    /// The parser is not reached with another host than the one that was checked.
    #[test]
    fn test_scheme_of_a_uri_has_no_colon() {
        assert_eq!(uri_host("http:a/://a"), None);
        assert_eq!(uri_host("http://a/://b").as_deref(), Some("a"));
    }

    #[test]
    fn test_labels_of_wildcard_names_are_charged() {
        let size = |host: &str| {
            let name = GeneralName::DnsName(host.to_string().try_into().unwrap());
            CertName {
                form: Form::Dns,
                value: value_of(&name),
                source: Source::Alternative(name),
            }
            .size()
        };
        assert_eq!(size("a.a.example"), 11);
        assert_eq!(size("*.a.example"), 11 + 3 * COST_OF_LABEL);
    }

    #[test]
    fn test_shown_names_are_cut() {
        let text = |length| "a".repeat(length);
        assert_eq!(shortened(text(200)), text(200));
        assert_eq!(shortened(text(201)), text(200) + "...");
        // A character of two bytes at the limit, whole and in several parts
        assert_eq!(shortened(text(198) + "\u{e9}"), text(198) + "\u{e9}");
        assert_eq!(shortened(text(199) + "\u{e9}"), text(199) + "...");
        let parts = format_args!("{}{}{}", text(199), '\u{e9}', "b").to_string();
        assert_eq!(shortened(parts), text(199) + "...");
        let ip = shortened(format_args!("{:02x?}", [0; 1000]));
        assert_eq!(ip.len(), 203);
    }

    /// The rest of a long name is not formatted.
    #[test]
    fn test_formatting_ends_at_the_cut() {
        use std::cell::Cell;

        struct Parts<'a>(&'a Cell<usize>);
        impl fmt::Display for Parts<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                for _ in 0..1000 {
                    self.0.set(self.0.get() + 1);
                    f.write_str("0123456789")?;
                }
                Ok(())
            }
        }
        let count = Cell::new(0);
        assert_eq!(shortened(Parts(&count)).len(), 203);
        assert_eq!(count.get(), 21);
    }

    #[test]
    fn test_network_base() {
        let v4 = |mask: [u8; 4]| network_base(&[[192, 0, 2, 0], mask].concat()).is_some();
        for mask in [[0; 4], [255; 4], [255, 255, 254, 0], [128, 0, 0, 0]] {
            assert!(v4(mask), "{mask:?}");
        }
        for mask in [[255, 0, 255, 0], [0, 0, 0, 1], [255, 253, 0, 0]] {
            assert!(!v4(mask), "{mask:?}");
        }
        assert!(network_base(&[0; 32]).is_some());
        for length in [0, 4, 7, 16, 31, 33] {
            assert!(network_base(&vec![0; length]).is_none(), "{length}");
        }
    }

    /// A self-issued CA in the middle of a path. This tests the state alone, without the
    /// signatures.
    #[test]
    fn test_name_of_a_self_issued_ca_is_not_checked() {
        for (leaf, expected) in [("in", true), ("out", false)] {
            let mut work = Work::new();
            let mut state = NameState::new(&mut work);
            state.descend(&cert("nc-self")).unwrap();
            assert!(state.check(&cert("nc-self-new"), true).is_err());
            state.check(&cert("nc-self-new"), false).unwrap();
            let leaf = cert(&format!("nc-self-new-{leaf}"));
            assert_eq!(state.check(&leaf, true).is_ok(), expected);
        }
    }

    /// The work of these names below these constraints
    fn work_of(ca: &str, leaf: &str) -> usize {
        let mut work = Work::new();
        let mut state = NameState::new(&mut work);
        state.descend(&cert(ca)).unwrap();
        state.check(&cert(leaf), true).unwrap();
        work.used()
    }

    #[test]
    fn test_work_is_limited() {
        for (ca, leaf) in [("nc-dns", "nc-dns-in"), ("nc-dn", "nc-dn-in")] {
            let used = work_of(ca, leaf);
            for (units, expected) in [(used, true), (used - 1, false)] {
                let mut work = Work::with_units(units);
                let mut state = NameState::new(&mut work);
                state.descend(&cert(ca)).unwrap();
                let result = state.check(&cert(leaf), true);
                assert_eq!(result.is_ok(), expected, "{ca}: {result:?}");
            }
        }
    }
}
