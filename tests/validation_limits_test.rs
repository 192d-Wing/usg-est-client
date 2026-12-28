// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 U.S. Federal Government (in countries where recognized)

//! Limits and malformed CAs in `CertificateValidator`, through its public API.
//!
//! The certificates are made here, because OpenSSL does not issue most of them. All are
//! P-256 with SHA-256, which the `fips` build accepts as well. For certificates and verdicts
//! of OpenSSL see `validation_checks_test.rs`.

#![cfg(feature = "validation")]

use der::{Decode, Encode};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use usg_est_client::Certificate;
use usg_est_client::validation::{CertificateValidator, ValidationConfig, ValidationResult};

/// AlgorithmIdentifier of ecdsa-with-SHA256
const ECDSA_SHA256: [u8; 12] = [
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
];
/// SubjectPublicKeyInfo of a P-256 key, up to the point
const P256_SPKI: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
/// UTCTime
const FROM_2020: (u8, &str) = (0x17, "200101000000Z");
const TO_2049: (u8, &str) = (0x17, "491231235959Z");

/// Encode an element of at most 16 MiB.
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let [top, high, middle, low] = u32::try_from(content.len()).unwrap().to_be_bytes();
    assert_eq!(top, 0);
    let mut out = match (high, middle, low) {
        (0, 0, 0..=0x7f) => vec![tag, low],
        (0, 0, _) => vec![tag, 0x81, low],
        (0, _, _) => vec![tag, 0x82, middle, low],
        _ => vec![tag, 0x83, high, middle, low],
    };
    out.extend(content);
    out
}

/// An entity with the name CN=`name` and the private key `[key; 32]`
#[derive(Clone, Copy)]
struct Party {
    name: &'static str,
    key: u8,
}

impl Party {
    fn name_der(self) -> Vec<u8> {
        let value = tlv(0x0c, self.name.as_bytes());
        let attribute = tlv(
            0x30,
            &[&[0x06, 0x03, 0x55, 0x04, 0x03], &value[..]].concat(),
        );
        tlv(0x30, &tlv(0x31, &attribute))
    }

    fn signing_key(self) -> SigningKey {
        SigningKey::from_slice(&[self.key; 32]).unwrap()
    }
}

const ROOT: Party = Party {
    name: "Limits Root",
    key: 1,
};
const CA: Party = Party {
    name: "Limits CA",
    key: 2,
};
const LEAF: Party = Party {
    name: "leaf.example.com",
    key: 3,
};

/// The extension 2.5.29.`id` with this value
fn extension(id: u8, value: &[u8]) -> Vec<u8> {
    let value = tlv(0x04, value);
    tlv(0x30, &[&[0x06, 0x03, 0x55, 0x1d, id], &value[..]].concat())
}

/// basicConstraints with this value
fn basic_constraints(value: &[u8]) -> Vec<u8> {
    extension(0x13, value)
}

/// basicConstraints with CA:TRUE
fn is_ca() -> Vec<u8> {
    basic_constraints(&[0x30, 0x03, 0x01, 0x01, 0xff])
}

/// Issue a certificate with these extensions and this validity period.
fn issue_for(
    subject: Party,
    issuer: Party,
    extensions: &[Vec<u8>],
    [from, to]: [(u8, &str); 2],
) -> Certificate {
    let point = subject.signing_key().verifying_key().to_sec1_point(false);
    let validity = [from, to].map(|(tag, time)| tlv(tag, time.as_bytes()));
    let tbs = [
        tlv(0xa0, &[0x02, 0x01, 0x02]),
        // The serial number, positive
        vec![0x02, 0x01, (subject.key & 0x7f) | 0x01],
        ECDSA_SHA256.to_vec(),
        issuer.name_der(),
        tlv(0x30, &validity.concat()),
        subject.name_der(),
        [&P256_SPKI, point.as_bytes()].concat(),
        match extensions {
            [] => Vec::new(),
            some => tlv(0xa3, &tlv(0x30, &some.concat())),
        },
    ];
    let tbs = tlv(0x30, &tbs.concat());
    let signature: Signature = issuer.signing_key().sign(&tbs);
    let signature = [&[0], signature.to_der().as_bytes()].concat();
    let cert = [tbs, ECDSA_SHA256.to_vec(), tlv(0x03, &signature)];
    Certificate::from_der(&tlv(0x30, &cert.concat())).unwrap()
}

fn issue(subject: Party, issuer: Party, extensions: &[Vec<u8>]) -> Certificate {
    issue_for(subject, issuer, extensions, [FROM_2020, TO_2049])
}

fn validate(anchor: &Certificate, cas: &[Certificate], leaf: &Certificate) -> ValidationResult {
    CertificateValidator::new(vec![anchor.clone()])
        .validate(leaf, cas)
        .unwrap()
}

/// Validate a leaf below a CA with these extensions, with the CA as an intermediate and as
/// the anchor. Both have to give the same verdict, which is returned with the errors.
fn verdict_of_ca(extensions: &[Vec<u8>]) -> (bool, String) {
    let leaf = issue(LEAF, CA, &[]);
    let root = issue(ROOT, ROOT, &[is_ca()]);
    let ca = issue(CA, ROOT, extensions);
    let below_root = validate(&root, std::slice::from_ref(&ca), &leaf);
    let below_ca = validate(&ca, &[], &leaf);
    assert_eq!(below_root.is_valid, below_ca.is_valid);
    assert_eq!(below_root.chain.len(), 3);
    let errors = [below_root.errors, below_ca.errors].concat();
    (below_root.is_valid, errors.join("\n"))
}

/// RFC 5280 §6.1.4 (k)
#[test]
fn an_issuer_has_to_be_a_ca() {
    let (is_valid, errors) = verdict_of_ca(&[is_ca()]);
    assert!(is_valid, "{errors}");
    let (is_valid, errors) = verdict_of_ca(&[]);
    assert!(!is_valid && errors.contains("basic constraints"));

    for (value, what) in [
        (&[0x30, 0x00][..], "CA:FALSE"),
        (&[0x30, 0x03, 0x02, 0x01, 0x00], "pathlen without CA"),
        (&[0x05, 0x00], "NULL"),
        (&[], "empty value"),
        (&[0x30, 0x03, 0x01, 0x01, 0xff, 0x00], "data after the end"),
        (&[0x30, 0x04, 0x01, 0x01, 0xff], "cut off"),
    ] {
        let (is_valid, errors) = verdict_of_ca(&[basic_constraints(value)]);
        assert!(!is_valid, "{what}");
        assert!(errors.contains("basic constraints"), "{what}: {errors}");
    }
}

/// The type of the decoder ends at 255. A larger limit is refused, not cut to its last byte.
#[test]
fn path_length_is_read_in_full() {
    let path_len = |integer: &[u8]| {
        let integer = tlv(0x02, integer);
        let content = [&[0x01, 0x01, 0xff], &integer[..]].concat();
        verdict_of_ca(&[basic_constraints(&tlv(0x30, &content))])
    };
    for integer in [&[0x00][..], &[0x7f], &[0x00, 0x80], &[0x00, 0xff]] {
        let (is_valid, errors) = path_len(integer);
        assert!(is_valid, "{integer:?} {errors}");
    }
    for integer in [
        &[0x01, 0x00][..],
        &[0x01, 0x00, 0x00, 0x00, 0x00],
        &[0xff],
        &[0x00, 0x01],
        &[],
    ] {
        assert!(!path_len(integer).0, "{integer:?}");
    }
}

/// A row of CAs below the root, as long as `max_chain_length` allows and one longer
#[test]
fn chain_length_limit_is_exact() {
    let names = ["CA 1", "CA 2", "CA 3", "CA 4"];
    let mut issuer = ROOT;
    let mut cas = Vec::new();
    for (name, key) in names.into_iter().zip(10..) {
        let ca = Party { name, key };
        cas.push(issue(ca, issuer, &[is_ca()]));
        issuer = ca;
    }
    let leaf = issue(LEAF, issuer, &[]);
    let root = issue(ROOT, ROOT, &[is_ca()]);

    // The leaf, four CAs and the root
    for (max_chain_length, expected) in [(6, true), (5, false), (1, false), (0, false)] {
        let config = ValidationConfig {
            max_chain_length,
            ..ValidationConfig::default()
        };
        let result = CertificateValidator::with_config(vec![root.clone()], config)
            .validate(&leaf, &cas)
            .unwrap();
        assert_eq!(result.is_valid, expected, "{:?}", result.errors);
        let too_long = result.errors.iter().any(|e| e.contains("chain too long"));
        assert_eq!(too_long, !expected, "{:?}", result.errors);
    }
}

/// 100 signature checks: one for each CA with the right name and a wrong key, one for the
/// right CA, and one for the signature of that CA.
#[test]
fn signature_check_limit_is_exact() {
    let root = issue(ROOT, ROOT, &[is_ca()]);
    let leaf = issue(LEAF, CA, &[]);
    for (wrong, expected) in [(98, true), (99, false)] {
        let mut cas: Vec<_> = (0..wrong)
            .map(|n| issue(Party { key: 100 + n, ..CA }, ROOT, &[is_ca()]))
            .collect();
        cas.push(issue(CA, ROOT, &[is_ca()]));
        let result = validate(&root, &cas, &leaf);
        assert_eq!(result.is_valid, expected, "{wrong}: {:?}", result.errors);
        let stopped = result.errors.iter().any(|e| e.contains("100 signature"));
        assert_eq!(stopped, !expected, "{:?}", result.errors);
    }
}

/// RFC 5280 §4.1.2.5: 99991231235959Z stands for no end. The period counts for each
/// certificate of the path, the anchor included.
#[test]
fn validity_period_counts_for_every_certificate() {
    let no_end = (0x18, "99991231235959Z");
    let to_2021 = (0x17, "210101000000Z");
    let good = [FROM_2020, TO_2049];
    let endless = [FROM_2020, no_end];
    let verdict = |root, ca, leaf| {
        let root = issue_for(ROOT, ROOT, &[is_ca()], root);
        let ca = issue_for(CA, ROOT, &[is_ca()], ca);
        validate(&root, &[ca], &issue_for(LEAF, CA, &[], leaf))
    };
    let result = verdict(endless, endless, endless);
    assert!(result.is_valid, "{:?}", result.errors);
    // Over, and not begun
    for bad in [[FROM_2020, to_2021], [no_end, no_end]] {
        for (n, result) in [
            (0, verdict(good, good, bad)),
            (1, verdict(good, bad, good)),
            (2, verdict(bad, good, good)),
        ] {
            assert_eq!(result.errors.len(), 1, "{:?}", result.errors);
            let start = format!("Certificate {n} invalid: ");
            assert!(result.errors[0].starts_with(&start), "{:?}", result.errors);
        }
    }
}

/// Every byte of a leaf and a CA is signed or belongs to the signature, so no change of one
/// may be accepted. Nothing here may panic either.
#[test]
fn a_changed_byte_is_never_accepted() {
    let root = issue(ROOT, ROOT, &[is_ca()]);
    let ca = issue(CA, ROOT, &[is_ca()]);
    let leaf = issue(LEAF, CA, &[]);
    assert!(validate(&root, std::slice::from_ref(&ca), &leaf).is_valid);
    let changed = |cert: &Certificate| {
        let der = cert.to_der().unwrap();
        (0..der.len())
            .flat_map(|at| [0x01, 0x20, 0x80].map(|bit| (at, bit)))
            .filter_map(|(at, bit)| {
                let mut der = der.clone();
                der[at] ^= bit;
                Certificate::from_der(&der).ok()
            })
            .collect::<Vec<_>>()
    };
    let leaves = changed(&leaf);
    let cas = changed(&ca);
    assert!(leaves.len() > 100 && cas.len() > 100);
    for leaf in &leaves {
        assert!(!validate(&root, std::slice::from_ref(&ca), leaf).is_valid);
    }
    for ca in &cas {
        assert!(!validate(&root, std::slice::from_ref(ca), &leaf).is_valid);
    }
}

/// RFC 5280 §4.2.1.10: a subtree of IPv6 addresses holds no IPv4 address, also if the first
/// bytes are the same, and the reverse.
#[test]
fn ip_constraints_do_not_match_the_other_version() {
    // Address 10.1.0.0 or 0a01::, with a mask of 16 bits
    let network = |size: usize| {
        let mut bytes = vec![0; 2 * size];
        bytes[..2].copy_from_slice(&[0x0a, 0x01]);
        bytes[size..size + 2].copy_from_slice(&[0xff, 0xff]);
        bytes
    };
    let address = |size: usize| {
        let mut bytes = vec![0; size];
        bytes[..2].copy_from_slice(&[0x0a, 0x01]);
        bytes[size - 1] = 0x01;
        bytes
    };
    let root = issue(ROOT, ROOT, &[is_ca()]);
    for (constraint, name) in [(4, 4), (16, 16), (4, 16), (16, 4)] {
        for (list, inside_is_valid) in [(0xa0, true), (0xa1, false)] {
            let subtree = tlv(0x30, &tlv(0x87, &network(constraint)));
            let constraints = extension(0x1e, &tlv(0x30, &tlv(list, &subtree)));
            let ca = issue(CA, ROOT, &[is_ca(), constraints]);
            let names = extension(0x11, &tlv(0x30, &tlv(0x87, &address(name))));
            let result = validate(&root, &[ca], &issue(LEAF, CA, &[names]));
            // Outside a permitted subtree is refused, outside an excluded one is accepted.
            let expected = (constraint == name) == inside_is_valid;
            let what = format!("{constraint} {name} {list:#x} {:?}", result.errors);
            assert_eq!(result.is_valid, expected, "{what}");
        }
    }
}

/// RFC 5280 §4.2.1.5, §4.2.1.10: SEQUENCE SIZE (1..MAX), which the decoder does not check.
#[test]
fn empty_lists_in_a_ca_are_refused() {
    for (id, value, reason) in [
        (0x1e, &[0x30, 0x02, 0xa0, 0x00][..], "list no subtree"),
        (0x1e, &[0x30, 0x02, 0xa1, 0x00], "list no subtree"),
        (0x21, &[0x30, 0x00], "lists no mapping"),
        (0x20, &[0x30, 0x00], "lists no policy"),
    ] {
        let extensions = [is_ca(), extension(id, value)];
        let root = issue(ROOT, ROOT, &[is_ca()]);
        let ca = issue(CA, ROOT, &extensions);
        let result = validate(&root, &[ca], &issue(LEAF, CA, &[]));
        assert!(!result.is_valid, "{id:#x} {value:?}");
        let errors = result.errors.concat();
        assert!(errors.contains(reason), "{errors}");
    }
}

/// A critical extension of an end entity has to decode, also if only a CA would use it.
#[test]
fn malformed_critical_extensions_of_an_end_entity_are_refused() {
    let critical = |id: u8, value: &[u8]| {
        let value = tlv(0x04, value);
        let start = [0x06, 0x03, 0x55, 0x1d, id, 0x01, 0x01, 0xff];
        tlv(0x30, &[&start, &value[..]].concat())
    };
    let root = issue(ROOT, ROOT, &[is_ca()]);
    let validate_leaf = |extension| validate(&root, &[], &issue(LEAF, ROOT, &[extension])).is_valid;
    for (id, good) in [
        // subjectAltName with the DNS name "a"
        (0x11, &[0x30, 0x03, 0x82, 0x01, 0x61][..]),
        // basicConstraints
        (0x13, &[0x30, 0x00]),
        // nameConstraints, excluded: the DNS name "b"
        (
            0x1e,
            &[0x30, 0x07, 0xa1, 0x05, 0x30, 0x03, 0x82, 0x01, 0x62],
        ),
        // policyMappings from 1.2.3 to 1.2.4
        (
            0x21,
            &[
                0x30, 0x0a, 0x30, 0x08, 0x06, 0x02, 0x2a, 0x03, 0x06, 0x02, 0x2a, 0x04,
            ],
        ),
        // policyConstraints with requireExplicitPolicy:5
        (0x24, &[0x30, 0x03, 0x80, 0x01, 0x05]),
        // extendedKeyUsage with 1.2.3
        (0x25, &[0x30, 0x04, 0x06, 0x02, 0x2a, 0x03]),
        // inhibitAnyPolicy:0
        (0x36, &[0x02, 0x01, 0x00]),
    ] {
        assert!(validate_leaf(critical(id, good)), "{id:#x}");
        let cut_off = &good[..good.len() - 1];
        let longer = [good, &[0x00]].concat();
        for bad in [&[0x05, 0x00], cut_off, &longer, &[]] {
            assert!(!validate_leaf(critical(id, bad)), "{id:#x} {bad:?}");
        }
    }
}

/// nameConstraints with one list, permitted (0xa0) or excluded (0xa1), of these names
fn name_constraints(list: u8, names: &[Vec<u8>]) -> Vec<u8> {
    let subtrees: Vec<_> = names.iter().map(|name| tlv(0x30, name)).collect();
    extension(0x1e, &tlv(0x30, &tlv(list, &subtrees.concat())))
}

/// RFC 5280 §7.1: an RDN matches if all its attributes do, with their type. A string type
/// that is not compared is refused on both lists.
#[test]
fn directory_constraints_compare_type_and_number_of_attributes() {
    const CN: u8 = 0x03;
    const O: u8 = 0x0a;
    const UTF8: u8 = 0x0c;
    const TELETEX: u8 = 0x14;
    // A directoryName with one RDN
    let name = |attributes: &[(u8, u8, &str)]| {
        let mut rdn: Vec<_> = attributes
            .iter()
            .map(|(id, tag, text)| {
                let value = tlv(*tag, text.as_bytes());
                tlv(0x30, &[&[0x06, 0x03, 0x55, 0x04, *id], &value[..]].concat())
            })
            .collect();
        rdn.sort();
        tlv(0xa4, &tlv(0x30, &tlv(0x31, &rdn.concat())))
    };
    let one = name(&[(O, UTF8, "Unit")]);
    let other = name(&[(CN, UTF8, "Unit")]);
    let two = name(&[(O, UTF8, "Unit"), (CN, UTF8, "Unit")]);
    let root = issue(ROOT, ROOT, &[is_ca()]);
    // Verdicts for the base in the permitted and in the excluded list
    for (base, alternative, permitted, excluded) in [
        (&one, name(&[(O, UTF8, "unit")]), true, false),
        (&two, two.clone(), true, false),
        // Another type of attribute
        (&one, name(&[(CN, UTF8, "Unit")]), false, true),
        (&other, name(&[(O, TELETEX, "Unit")]), false, true),
        // Fewer and more attributes
        (&two, one.clone(), false, true),
        (&one, two.clone(), false, true),
        // The same text in a string type that is not compared
        (&one, name(&[(O, TELETEX, "Unit")]), false, false),
    ] {
        // The subject of the leaf is a directory name as well, so it is permitted here.
        let subject = tlv(0xa4, &LEAF.name_der());
        for (constraints, expected) in [
            (
                name_constraints(0xa0, &[base.clone(), subject.clone()]),
                permitted,
            ),
            (name_constraints(0xa1, std::slice::from_ref(base)), excluded),
        ] {
            let ca = issue(CA, ROOT, &[is_ca(), constraints]);
            let names = extension(0x11, &tlv(0x30, &alternative));
            let result = validate(&root, &[ca], &issue(LEAF, CA, &[names]));
            assert_eq!(result.is_valid, expected, "{:?}", result.errors);
        }
    }
}

fn dns_name(text: &str) -> Vec<u8> {
    tlv(0x82, text.as_bytes())
}

/// A directoryName with one RDN of 16 common names. Those of different `end` differ only at
/// the end of one value, so that a comparison has to read all of it.
fn wide_name(first_word: &str, end: usize) -> Vec<u8> {
    let mut rdn: Vec<_> = (0..16)
        .map(|n| {
            let end = if n == 0 { end } else { 0 };
            let value = tlv(0x0c, format!("{first_word} x y z {n:x}{end}").as_bytes());
            tlv(
                0x30,
                &[&[0x06, 0x03, 0x55, 0x04, 0x03], &value[..]].concat(),
            )
        })
        .collect();
    rdn.sort();
    tlv(0xa4, &tlv(0x30, &tlv(0x31, &rdn.concat())))
}

/// Validate a leaf with these names below a CA that excludes these subtrees.
fn verdict_of_names(names: &[Vec<u8>], excluded: &[Vec<u8>]) -> (bool, String) {
    let root = issue(ROOT, ROOT, &[is_ca()]);
    let ca = issue(CA, ROOT, &[is_ca(), name_constraints(0xa1, excluded)]);
    let leaf = issue(LEAF, CA, &[extension(0x11, &tlv(0x30, &names.concat()))]);
    let result = validate(&root, &[ca], &leaf);
    (result.is_valid, result.errors.join("\n"))
}

/// Names and constraints are limited by their number and by their length.
#[test]
fn work_for_name_constraints_is_limited() {
    let dns = |start: char, count: usize, length: usize| -> Vec<_> {
        let padding = "a.".repeat(length / 2);
        (0..count)
            .map(|n| dns_name(&format!("{start}{n}.{padding}com")))
            .collect()
    };
    let wide =
        |word: &str, range: std::ops::Range<usize>| range.map(|n| wide_name(word, n)).collect();
    let few: Vec<Vec<u8>> = wide("A", 0..100);
    let many: Vec<Vec<u8>> = wide("A", 0..250);
    for (names, excluded, expected) in [
        // Some hundred names and constraints are fine.
        (dns('n', 500, 20), dns('x', 500, 20), true),
        (dns('n', 1000, 20), dns('x', 100, 20), true),
        (wide("a", 100..200), few, true),
        // Many short ones, fewer long ones, and names with many attributes are not.
        (dns('n', 1500, 0), dns('x', 1500, 0), false),
        (dns('n', 400, 240), dns('x', 400, 240), false),
        (wide("a", 250..500), many, false),
    ] {
        let (is_valid, errors) = verdict_of_names(&names, &excluded);
        assert_eq!(is_valid, expected, "{errors}");
        let stopped = errors.contains("Too many names and name constraints");
        assert_eq!(stopped, !expected, "{errors}");
    }
}

/// RFC 5280 §4.2.1.10 gives no meaning to these constraints. Names of their form are refused,
/// and names of another form are not concerned.
#[test]
fn constraints_without_a_meaning_refuse_names_of_their_form() {
    const EMAIL: u8 = 0x81;
    const DNS: u8 = 0x82;
    const URI: u8 = 0x86;
    const IP: u8 = 0x87;
    let name_of = |form| match form {
        EMAIL => tlv(form, b"ann@example.org"),
        DNS => tlv(form, b"www.example.org"),
        URI => tlv(form, b"https://www.example.org/"),
        _ => tlv(form, &[192, 0, 2, 1]),
    };
    let root = issue(ROOT, ROOT, &[is_ca()]);
    for (form, constraint) in [
        (EMAIL, &b""[..]),
        (EMAIL, b"@example.com"),
        (EMAIL, b"."),
        (DNS, b"a b"),
        (URI, b""),
        (URI, b"https://example.com/"),
        (IP, &[10, 0, 0, 0]),
        // The mask is no prefix.
        (IP, &[10, 0, 0, 0, 255, 0, 255, 0]),
    ] {
        for list in [0xa0, 0xa1] {
            let constraints = name_constraints(list, &[tlv(form, constraint)]);
            let ca = issue(CA, ROOT, &[is_ca(), constraints]);
            for name in [EMAIL, DNS, URI, IP] {
                let names = extension(0x11, &tlv(0x30, &name_of(name)));
                let leaf = issue(LEAF, CA, &[names]);
                let result = validate(&root, std::slice::from_ref(&ca), &leaf);
                let what = format!("{form:#x} {constraint:?} {name:#x} {:?}", result.errors);
                assert_eq!(result.is_valid, name != form, "{what}");
            }
        }
    }
}

/// The number and the size of the intermediates are limited, whether they are used or not.
#[test]
fn work_for_intermediates_is_limited() {
    let root = issue(ROOT, ROOT, &[is_ca()]);
    let leaf = issue(LEAF, CA, &[]);
    let others = |count: usize, size: usize| {
        let padding = extension(0x7f, &vec![0; size]);
        let other = issue(Party { key: 9, ..ROOT }, CA, &[is_ca(), padding]);
        let der = other.to_der().unwrap();
        // The serial number and the signature need not fit.
        (0..count)
            .map(|n| {
                let mut der = der.clone();
                let end = der.len() - 2;
                der[end..].copy_from_slice(&u16::try_from(n).unwrap().to_be_bytes());
                Certificate::from_der(&der).unwrap()
            })
            .collect::<Vec<_>>()
    };
    for (count, size, expected) in [(500, 1500, true), (160, 60_000, false)] {
        let mut cas = others(count, size);
        cas.push(issue(CA, ROOT, &[is_ca()]));
        let result = validate(&root, &cas, &leaf);
        assert_eq!(result.is_valid, expected, "{:?}", result.errors);
        let stopped = result
            .errors
            .iter()
            .any(|e| e.contains("limit of its work"));
        assert_eq!(stopped, !expected, "{:?}", result.errors);
    }
}

/// All paths of one search share the limit for name comparisons.
#[test]
fn name_comparison_limit_is_shared_by_all_paths() {
    let names: Vec<_> = (0..1000)
        .map(|n| dns_name(&format!("n{n}.example.com")))
        .collect();
    let leaf = issue(LEAF, CA, &[extension(0x11, &tlv(0x30, &names.concat()))]);
    let root = issue(ROOT, ROOT, &[is_ca()]);
    // 700 subtrees, so each path takes more than half of the limit.
    let ca = |last: &str| {
        let mut subtrees: Vec<_> = (1..700)
            .map(|n| dns_name(&format!("x{n}.example.com")))
            .collect();
        subtrees.push(dns_name(last));
        issue(CA, ROOT, &[is_ca(), name_constraints(0xa1, &subtrees)])
    };
    // The first excludes the last name of the leaf, the second none.
    let (bad, good) = (ca("n999.example.com"), ca("x700.example.com"));
    let result = validate(&root, std::slice::from_ref(&good), &leaf);
    assert!(result.is_valid, "{:?}", result.errors);
    let result = validate(&root, &[good.clone(), bad.clone()], &leaf);
    assert!(result.is_valid, "{:?}", result.errors);
    // The limit is used up before the good path is through.
    assert!(!validate(&root, &[bad, good], &leaf).is_valid);
}
