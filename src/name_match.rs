// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 U.S. Federal Government (in countries where recognized)

//! Comparison of distinguished names (RFC 5280 §7.1).
//!
//! PrintableString, UTF8String and IA5String values of printable ASCII characters are
//! compared without case, and with spaces trimmed and collapsed. The full string
//! preparation of RFC 4518 is not done: every other pair of values is equal if type and
//! bytes are, and [`NameMatch::Undecided`] if not.
//!
//! Names are hostile input, so a [`ComparableName`] holds each value in its prepared form
//! and each RDN sorted. To make one takes about as long as to decode the name, and a
//! comparison is a walk over both names.

use const_oid::ObjectIdentifier;
use der::{Tag, Tagged};
use std::cmp::Ordering;
use x509_cert::attr::AttributeTypeAndValue;
use x509_cert::name::{Name, RelativeDistinguishedName};

/// Result of a comparison.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NameMatch {
    /// The names are equal.
    Equal,
    /// The names are different.
    Different,
    /// The names could be equal after a string preparation that this module does not do.
    /// The caller takes the side that refuses.
    Undecided,
}

/// Compare two names.
pub(crate) fn compare_names(a: &Name, b: &Name) -> NameMatch {
    ComparableName::new(a).compare(&ComparableName::new(b))
}

/// An RDN or an attribute counts as this many bytes in [`ComparableName::size`], beside the
/// value.
#[cfg(feature = "validation")]
const COST_OF_PART: usize = 32;

/// A name that is prepared for comparisons. `==` is the same as [`NameMatch::Equal`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct ComparableName(Vec<Rdn>);

/// The attributes of one RDN, sorted: they are a set, and their DER order depends on the
/// encoding of the values.
type Rdn = Vec<Attribute>;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Attribute {
    oid: ObjectIdentifier,
    value: Value,
}

/// `Text` sorts before `Other`; [`can_be_partners`] relies on it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Value {
    /// A string of printable ASCII characters: its words in lower case, with one space
    /// between them
    Text(Vec<u8>),
    /// Any other value, which is compared by type and bytes only
    Other(Tag, Vec<u8>),
}

impl ComparableName {
    pub(crate) fn new(name: &Name) -> Self {
        Self(name.iter_rdn().map(comparable_rdn).collect())
    }

    /// About the number of bytes that a comparison reads.
    #[cfg(feature = "validation")]
    pub(crate) fn size(&self) -> usize {
        self.0.iter().fold(0, |sum, rdn| {
            let rdn = rdn.iter().fold(COST_OF_PART, |sum, attribute| {
                let value = match &attribute.value {
                    Value::Text(bytes) | Value::Other(_, bytes) => bytes.len(),
                };
                sum.saturating_add(COST_OF_PART).saturating_add(value)
            });
            sum.saturating_add(rdn)
        })
    }

    fn compare(&self, other: &Self) -> NameMatch {
        if self.0.len() == other.0.len() {
            self.starts_with(other)
        } else {
            NameMatch::Different
        }
    }

    /// Compare the first RDNs of this name with `base`: `Equal` if it is `base` or below it
    /// (RFC 5280 §4.2.1.10).
    pub(crate) fn starts_with(&self, base: &Self) -> NameMatch {
        if self.0.len() < base.0.len() {
            return NameMatch::Different;
        }
        // One difference decides, then one undecided part does.
        let mut result = NameMatch::Equal;
        for (a, b) in self.0.iter().zip(&base.0) {
            match compare_rdns(a, b) {
                NameMatch::Equal => {}
                NameMatch::Different => return NameMatch::Different,
                NameMatch::Undecided => result = NameMatch::Undecided,
            }
        }
        result
    }
}

fn comparable_rdn(rdn: &RelativeDistinguishedName) -> Rdn {
    let mut attributes: Vec<_> = rdn.iter().map(Attribute::new).collect();
    attributes.sort_unstable();
    attributes
}

impl Attribute {
    fn new(attribute: &AttributeTypeAndValue) -> Self {
        let (tag, bytes) = (attribute.value.tag(), attribute.value.value());
        let is_string = matches!(tag, Tag::PrintableString | Tag::Utf8String | Tag::Ia5String);
        let value = if is_string && bytes.iter().all(|b| matches!(b, b' '..=b'~')) {
            Value::Text(words(bytes))
        } else {
            Value::Other(tag, bytes.to_vec())
        };
        Self {
            oid: attribute.oid,
            value,
        }
    }

    fn is_text(&self) -> bool {
        matches!(self.value, Value::Text(_))
    }
}

/// The words of a value in lower case, with one space between them
fn words(bytes: &[u8]) -> Vec<u8> {
    let mut words = Vec::with_capacity(bytes.len());
    for word in bytes.split(|b| *b == b' ').filter(|word| !word.is_empty()) {
        if !words.is_empty() {
            words.push(b' ');
        }
        words.extend(word.iter().map(u8::to_ascii_lowercase));
    }
    words
}

/// Compare two RDNs as sets.
fn compare_rdns(a: &[Attribute], b: &[Attribute]) -> NameMatch {
    if a == b {
        return NameMatch::Equal;
    }
    if a.len() != b.len() {
        return NameMatch::Different;
    }
    // Every attribute needs a partner of its own. Equal ones are partners already.
    let (only_a, only_b) = without_common(a, b);
    if only_a
        .iter()
        .all(|attribute| can_be_partners(attribute, &only_b))
    {
        NameMatch::Undecided
    } else {
        NameMatch::Different
    }
}

/// What is left of two sorted lists without the pairs of equal attributes
fn without_common<'a>(
    a: &'a [Attribute],
    b: &'a [Attribute],
) -> (Vec<&'a Attribute>, Vec<&'a Attribute>) {
    let (mut only_a, mut only_b) = (Vec::new(), Vec::new());
    let (mut a, mut b) = (a.iter().peekable(), b.iter().peekable());
    // Each turn takes at least one attribute.
    while let (Some(first_a), Some(first_b)) = (a.peek(), b.peek()) {
        let order = first_a.cmp(first_b);
        if order.is_le() {
            only_a.extend(a.next().filter(|_| order != Ordering::Equal));
        }
        if order.is_ge() {
            only_b.extend(b.next().filter(|_| order != Ordering::Equal));
        }
    }
    only_a.extend(a);
    only_b.extend(b);
    (only_a, only_b)
}

/// Whether an attribute could be equal to one of `others`, which are sorted and not the
/// same: that needs the same type, and a value that is not text on one side.
fn can_be_partners(attribute: &Attribute, others: &[&Attribute]) -> bool {
    let end = others.partition_point(|other| other.oid <= attribute.oid);
    // The last one of this type is no text if any of them is not.
    let last = end.checked_sub(1).and_then(|last| others.get(last));
    last.is_some_and(|other| {
        other.oid == attribute.oid && !(attribute.is_text() && other.is_text())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use NameMatch::{Different, Equal, Undecided};
    use der::DecodePem;
    use der::asn1::{Any, ObjectIdentifier};
    use x509_cert::Certificate;

    // NOTE: Test code uses unwrap() deliberately - test fixtures are known valid.

    /// The subject of a certificate made by tests/fixtures/checks/make.sh.
    fn name(file: &str) -> Name {
        let root = env!("CARGO_MANIFEST_DIR");
        let path = format!("{root}/tests/fixtures/checks/p256/dn-{file}.pem");
        let cert = Certificate::from_pem(std::fs::read(path).unwrap()).unwrap();
        cert.tbs_certificate().subject().clone()
    }

    fn starts_with(name: &Name, base: &Name) -> NameMatch {
        ComparableName::new(name).starts_with(&ComparableName::new(base))
    }

    fn assert_match(a: &str, b: &str, expected: NameMatch) {
        assert_eq!(compare_names(&name(a), &name(b)), expected, "{a} {b}");
        assert_eq!(compare_names(&name(b), &name(a)), expected, "{b} {a}");
    }

    #[test]
    fn test_equal_names() {
        assert_match("base", "base", Equal);
        assert_match("base", "printable", Equal);
        assert_match("base", "spacing", Equal);
        assert_match("printable", "spacing", Equal);
        assert_match("accent", "accent", Equal);
        assert_match("accent-bmp", "accent-bmp", Equal);
    }

    #[test]
    fn test_different_names() {
        assert_match("base", "other", Different);
        assert_match("printable", "other", Different);
        assert_match("base", "short", Different);
        assert_match("base", "order", Different);
        assert_match("base", "set", Different);
        assert_match("order", "accent", Different);
    }

    #[test]
    fn test_other_string_types_and_characters_are_undecided() {
        assert_match("accent", "accent-bmp", Undecided);
        assert_match("base", "accent", Undecided);
        assert_match("base", "accent-bmp", Undecided);
    }

    #[test]
    fn test_attributes_of_one_rdn_are_a_set() {
        let first = |file| {
            let name = name(file);
            let rdn = name.iter_rdn().next().unwrap();
            rdn.iter().next().unwrap().oid
        };
        assert_ne!(first("set"), first("set-spacing"));
        assert_match("set", "set-spacing", Equal);
        assert_match("set", "set-other", Different);
    }

    #[test]
    fn test_starts_with() {
        assert_eq!(starts_with(&name("spacing"), &name("short")), Equal);
        assert_eq!(starts_with(&name("base"), &name("printable")), Equal);
        assert_eq!(starts_with(&name("short"), &name("base")), Different);
        assert_eq!(starts_with(&name("order"), &name("short")), Different);
        assert_eq!(starts_with(&name("accent-bmp"), &name("base")), Undecided);
        let empty = Name::default();
        assert_eq!(starts_with(&name("base"), &empty), Equal);
        assert_eq!(compare_names(&name("base"), &empty), Different);
        assert_eq!(compare_names(&empty, &empty), Equal);
    }

    /// One RDN of UTF8String attributes 1.1, 1.2, ... with these values.
    fn rdn(values: &[&[u8]]) -> Rdn {
        let attributes = values.iter().enumerate().map(|(i, value)| {
            let arc = u32::try_from(i).unwrap() + 1;
            attribute(arc, Tag::Utf8String, value)
        });
        sorted_rdn(attributes.collect())
    }

    fn attribute(arc: u32, tag: Tag, value: &[u8]) -> AttributeTypeAndValue {
        AttributeTypeAndValue {
            oid: ObjectIdentifier::from_arcs([1, 1, arc]).unwrap(),
            value: Any::new(tag, value).unwrap(),
        }
    }

    fn sorted_rdn(attributes: Vec<AttributeTypeAndValue>) -> Rdn {
        comparable_rdn(&RelativeDistinguishedName::try_from(attributes).unwrap())
    }

    #[test]
    fn test_control_characters_are_undecided() {
        assert_eq!(compare_rdns(&rdn(&[b"a b"]), &rdn(&[b"a\tb"])), Undecided);
        assert_eq!(compare_rdns(&rdn(&[b"ab"]), &rdn(&[b"a\0b"])), Undecided);
    }

    #[test]
    fn test_words() {
        for (value, expected) in [
            (&b"  Two  Words "[..], &b"two words"[..]),
            (b"twowords", b"twowords"),
            (b"   ", b""),
            (b"", b""),
        ] {
            assert_eq!(words(value), expected);
        }
    }

    #[test]
    fn test_one_difference_decides_over_undecided_parts() {
        let a = rdn(&[b"\xc3\xa1", b"x"]);
        assert_eq!(compare_rdns(&a, &rdn(&[b"a", b"X"])), Undecided);
        assert_eq!(compare_rdns(&a, &rdn(&[b"a", b"y"])), Different);
    }

    /// The number of attributes in an RDN has no limit of its own.
    #[test]
    fn test_large_rdn_is_a_set() {
        for count in [1, 16, 17, 300] {
            let text = |value| vec![attribute(1, Tag::Utf8String, value); count];
            let a = sorted_rdn(text(b"a b"));
            assert_eq!(compare_rdns(&a, &sorted_rdn(text(b"A  B"))), Equal);
            assert_eq!(compare_rdns(&a, &sorted_rdn(text(b"a c"))), Different);
            let mut other = text(b"A B");
            other.pop();
            assert_eq!(compare_rdns(&a, &sorted_rdn(other.clone())), Different);
            other.push(attribute(1, Tag::BmpString, b"\0a"));
            assert_eq!(compare_rdns(&a, &sorted_rdn(other.clone())), Undecided);
            other.pop();
            other.push(attribute(2, Tag::BmpString, b"\0a"));
            assert_eq!(compare_rdns(&a, &sorted_rdn(other)), Different);
        }
    }
}
