// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 U.S. Federal Government (in countries where recognized)

//! RFC 5280 path checks of `CertificateValidator` through its public API.
//!
//! The certificates come from `tests/fixtures/checks/make.sh`, which describes them and
//! compares the verdicts with `openssl verify`. The script names the few cases in which the
//! crate is stricter. Policy cases with a CA as the anchor are ours alone: OpenSSL does not
//! apply the policy constraints of an anchor.

#![cfg(feature = "validation")]

use der::DecodePem;
use usg_est_client::Certificate;
use usg_est_client::validation::{CertificateValidator, ValidationConfig, ValidationResult};

const TREES: [&str; 2] = ["rsa", "p256"];
/// The policies of the anchor itself never matter, so both roots give the same verdict.
const ROOTS: [&str; 2] = ["root", "root-policies"];

fn cert(tree: &str, name: &str) -> Certificate {
    let root = env!("CARGO_MANIFEST_DIR");
    let path = format!("{root}/tests/fixtures/checks/{tree}/{name}.pem");
    Certificate::from_pem(std::fs::read(path).unwrap()).unwrap()
}

/// Validate a path given as fixture names, from the anchor to the end entity.
fn validate_with(config: ValidationConfig, tree: &str, path: &[&str]) -> ValidationResult {
    let certs: Vec<_> = path.iter().map(|name| cert(tree, name)).collect();
    let (anchor, below) = certs.split_first().unwrap();
    let (end_entity, intermediates) = below.split_last().unwrap();
    let result = CertificateValidator::with_config(vec![anchor.clone()], config)
        .validate(end_entity, intermediates)
        .unwrap();
    // There is no chain if no path leads to an anchor.
    if result.is_valid || !result.chain.is_empty() {
        assert_eq!(result.chain.len(), path.len(), "{tree} {path:?}");
    }
    result
}

/// Check every path and report all wrong verdicts together.
fn assert_verdicts(paths: &[Vec<&str>], expected: bool) {
    let mut wrong = Vec::new();
    for tree in TREES {
        for path in paths {
            let result = validate_with(ValidationConfig::default(), tree, path);
            if result.is_valid != expected {
                wrong.push(format!("{tree} {path:?}: {:?}", result.errors));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "expected is_valid = {expected}:\n{}",
        wrong.join("\n")
    );
}

/// Put each of the two roots above each path.
fn below_roots(paths: &[&[&'static str]]) -> Vec<Vec<&'static str>> {
    ROOTS
        .iter()
        .flat_map(|root| paths.iter().map(move |path| [&[*root], *path].concat()))
        .collect()
}

#[test]
fn explicit_policy_accepts_a_path_with_policies() {
    assert_verdicts(
        &below_roots(&[
            &["require0", "require0-leaf-policy"],
            &["skip1", "skip1-leaf-policy"],
            &["skip1", "skip1-sub", "skip1-sub-leaf-policy"],
            &["skip1", "skip1-larger", "skip1-larger-leaf-policy"],
        ]),
        true,
    );
}

#[test]
fn explicit_policy_refuses_a_leaf_without_policies() {
    for tree in TREES {
        let bare = cert(tree, "require0-leaf-bare");
        assert!(bare.tbs_certificate().extensions().is_none());
    }
    assert_verdicts(
        &below_roots(&[
            &["require0", "require0-leaf-none"],
            &["require0", "require0-leaf-bare"],
        ]),
        false,
    );
}

#[test]
fn explicit_policy_counts_the_certificates_to_skip() {
    assert_verdicts(
        &below_roots(&[
            &["skip2", "skip2-leaf-none"],
            &["skip256", "skip256-leaf-none"],
            &["plain", "plain-leaf-none"],
        ]),
        true,
    );
    // RFC 5280 §6.1.5 (a): the end entity lowers the counter as well.
    assert_verdicts(
        &below_roots(&[
            &["skip1", "skip1-leaf-none"],
            &["skip1", "skip1-sub", "skip1-sub-leaf-none"],
        ]),
        false,
    );
}

#[test]
fn explicit_policy_is_not_relaxed_by_a_larger_value_below() {
    assert_verdicts(
        &below_roots(&[&["skip1", "skip1-larger", "skip1-larger-leaf-none"]]),
        false,
    );
}

#[test]
fn explicit_policy_needs_policies_in_every_certificate_below_the_anchor() {
    assert_verdicts(
        &below_roots(&[&["plain", "plain-require0", "plain-require0-leaf-policy"]]),
        false,
    );
}

#[test]
fn explicit_policy_of_the_end_entity_applies_to_itself() {
    assert_verdicts(&below_roots(&[&["plain", "plain-leaf-own"]]), false);
}

#[test]
fn policy_constraints_of_the_anchor_bind_the_certificates_below() {
    assert_verdicts(
        &[
            vec!["require0", "require0-leaf-policy"],
            vec!["skip2", "skip2-leaf-none"],
            vec!["skip256", "skip256-leaf-none"],
            // The anchor has no policies itself. Only the certificates below need them.
            vec!["plain", "plain-require0", "plain-require0-leaf-policy"],
            vec!["plain-require0", "plain-require0-leaf-policy"],
        ],
        true,
    );
    assert_verdicts(
        &[
            vec!["require0", "require0-leaf-none"],
            vec!["require0", "require0-leaf-bare"],
            vec!["skip1", "skip1-leaf-none"],
            vec!["skip1", "skip1-sub", "skip1-sub-leaf-none"],
        ],
        false,
    );
}

#[test]
fn malformed_policy_extensions_are_refused() {
    let paths: [&[&str]; 3] = [
        &["bad-constraints", "bad-constraints-leaf-policy"],
        &["bad-policies", "bad-policies-leaf-policy"],
        &["empty-policies", "empty-policies-leaf-policy"],
    ];
    assert_verdicts(&below_roots(&paths), false);
    // The constraints are read from an anchor as well.
    assert_verdicts(&[paths[0].to_vec()], false);
}

#[test]
fn policy_errors_name_the_certificate_and_the_reason() {
    for (path, reason) in [
        (
            &["root", "require0", "require0-leaf-none"][..],
            "missing required certificate policies",
        ),
        (
            &[
                "root",
                "plain",
                "plain-require0",
                "plain-require0-leaf-policy",
            ],
            "the certificates above have no valid policy in common",
        ),
        (
            &["root", "require0", "require0-leaf-other"],
            "no certificate policy that the certificates above allow",
        ),
    ] {
        let errors = validate_with(ValidationConfig::default(), "p256", path).errors;
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].starts_with("Certificate 0 policy constraints: "));
        assert!(errors[0].ends_with(reason), "{errors:?}");
    }
}

#[test]
fn policies_are_not_checked_when_switched_off() {
    let config = ValidationConfig {
        enforce_policy_constraints: false,
        ..ValidationConfig::default()
    };
    for tree in TREES {
        let path = ["root", "require0", "require0-leaf-none"];
        let result = validate_with(config.clone(), tree, &path);
        assert!(result.is_valid, "errors: {:?}", result.errors);
    }
}

#[test]
fn name_constraints_accept_names_inside_the_permitted_subtrees() {
    assert_verdicts(&below_roots(&[&["names", "names-leaf-none"]]), true);
    assert_verdicts(&[vec!["names", "names-leaf-none"]], true);
}

#[test]
fn malformed_name_constraints_are_refused() {
    assert_verdicts(
        &below_roots(&[&["bad-names", "bad-names-leaf-none"]]),
        false,
    );
    assert_verdicts(&[vec!["bad-names", "bad-names-leaf-none"]], false);
}

#[test]
fn path_length_accepts_paths_within_the_limit() {
    assert_verdicts(
        &below_roots(&[
            &["path0", "path0-leaf-none"],
            &["path1", "path1-sub", "path1-sub-leaf-none"],
            // RFC 5280 §4.2.1.9: the last certificate does not count, even if it is a CA.
            &["path0", "path0-sub"],
        ]),
        true,
    );
    assert_verdicts(
        &[
            vec!["path0", "path0-leaf-none"],
            vec!["path0", "path0-sub"],
            vec!["path1", "path1-sub", "path1-sub-leaf-none"],
        ],
        true,
    );
}

#[test]
fn path_length_refuses_a_ca_beyond_the_limit() {
    let paths: [&[&str]; 2] = [
        &["path0", "path0-sub", "path0-sub-leaf-none"],
        // The larger limit of path1-sub does not replace the one above it.
        &[
            "path1",
            "path1-sub",
            "path1-sub-sub",
            "path1-sub-sub-leaf-none",
        ],
    ];
    assert_verdicts(&below_roots(&paths), false);
    // With the constrained CA as the anchor
    assert_verdicts(&paths.map(<[&str]>::to_vec), false);
}

#[test]
fn key_usage_of_a_ca_allows_certificate_signatures_if_present() {
    let accepted: [&[&str]; 1] = [&["no-keyusage", "no-keyusage-leaf-none"]];
    let refused: [&[&str]; 2] = [
        &["no-certsign", "no-certsign-leaf-none"],
        &["bad-keyusage", "bad-keyusage-leaf-none"],
    ];
    assert_verdicts(&below_roots(&accepted), true);
    assert_verdicts(&accepted.map(<[&str]>::to_vec), true);
    assert_verdicts(&below_roots(&refused), false);
    assert_verdicts(&refused.map(<[&str]>::to_vec), false);
}

#[test]
fn signature_algorithm_is_the_same_inside_and_outside() {
    assert_verdicts(&below_roots(&[&["plain", "plain-leaf-resigned"]]), true);
    let refused: [&[&str]; 2] = [
        &["plain", "plain-leaf-other-hash"],
        &["plain", "plain-leaf-other-null"],
    ];
    assert_verdicts(&below_roots(&refused), false);
    for path in refused {
        let errors = validate_with(ValidationConfig::default(), "rsa", path).errors;
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("differs from the signed one"));
    }
}

/// Check paths that are given without their root.
fn assert_policy_paths(accepted: &[&[&'static str]], refused: &[&[&'static str]]) {
    assert_verdicts(&below_roots(accepted), true);
    assert_verdicts(&below_roots(refused), false);
}

#[test]
fn policies_of_a_path_have_one_in_common() {
    assert_policy_paths(
        &[
            &["any", "any-leaf-policy"],
            &["any", "any-leaf-any"],
            &["require0", "require0-leaf-any"],
            &["both", "both-sub", "both-sub-leaf-other"],
            // Without requireExplicitPolicy there need not be a common policy.
            &["listed", "listed-leaf-policy"],
            &["listed", "listed-leaf-other"],
        ],
        &[
            &["require0", "require0-leaf-other"],
            &["any", "any-leaf-none"],
            &["both", "both-sub", "both-sub-leaf-policy"],
        ],
    );
}

#[test]
fn policy_mappings_replace_the_policy_of_the_issuer() {
    assert_policy_paths(
        &[
            &["map", "map-leaf-other"],
            &["map", "map-leaf-any"],
            &["any-map", "any-map-leaf-other"],
            &["map", "map-chain", "map-chain-leaf-policy"],
            &[
                "inhibit-map1",
                "inhibit-map1-map",
                "inhibit-map1-map-leaf-other",
            ],
        ],
        &[
            &["map", "map-leaf-policy"],
            &["map", "map-chain", "map-chain-leaf-other"],
            &[
                "inhibit-map1",
                "inhibit-map1-map",
                "inhibit-map1-map-leaf-policy",
            ],
        ],
    );
}

#[test]
fn inhibited_policy_mappings_remove_the_mapped_policy() {
    assert_policy_paths(
        &[],
        &[
            &[
                "inhibit-map0",
                "inhibit-map0-map",
                "inhibit-map0-map-leaf-policy",
            ],
            &[
                "inhibit-map0",
                "inhibit-map0-map",
                "inhibit-map0-map-leaf-other",
            ],
        ],
    );
}

#[test]
fn inhibited_any_policy_matches_nothing() {
    assert_policy_paths(
        &[
            &["inhibit-any0", "inhibit-any0-leaf-policy"],
            &["inhibit-any1", "inhibit-any1-leaf-any"],
            &[
                "inhibit-any1",
                "inhibit-any1-sub",
                "inhibit-any1-sub-leaf-policy",
            ],
        ],
        &[
            &["inhibit-any0", "inhibit-any0-leaf-any"],
            &[
                "inhibit-any1",
                "inhibit-any1-sub",
                "inhibit-any1-sub-leaf-any",
            ],
        ],
    );
}

#[test]
fn policy_mappings_do_not_use_any_policy() {
    assert_policy_paths(
        &[],
        &[
            &["map-to-any", "map-to-any-leaf-policy"],
            &["map-from-any", "map-from-any-leaf-policy"],
        ],
    );
}

#[test]
fn malformed_policy_mappings_and_inhibit_any_policy_are_refused() {
    let paths: [&[&str]; 2] = [
        &["bad-mappings", "bad-mappings-leaf-policy"],
        &["bad-inhibit-any", "bad-inhibit-any-leaf-policy"],
    ];
    assert_policy_paths(&[], &paths);
    assert_verdicts(&paths.map(<[&str]>::to_vec), false);
}

/// The constraints of an anchor bind, but the policies that it lists are no limit.
#[test]
fn policies_below_an_anchor_start_with_any_policy() {
    assert_verdicts(
        &[
            vec!["require0", "require0-leaf-other"],
            vec!["map", "map-leaf-policy"],
            vec!["map", "map-leaf-other"],
            vec!["inhibit-any0", "inhibit-any0-leaf-policy"],
        ],
        true,
    );
    assert_verdicts(
        &[
            vec!["inhibit-any0", "inhibit-any0-leaf-any"],
            vec![
                "inhibit-map0",
                "inhibit-map0-map",
                "inhibit-map0-map-leaf-policy",
            ],
            vec!["map-to-any", "map-to-any-leaf-policy"],
        ],
        false,
    );
}

/// Leaves `<ca>-<suffix>` below the last of `cas`, for each suffix.
fn leaves(cas: &[&str], suffixes: &[&str]) -> Vec<Vec<String>> {
    let ca = cas.last().unwrap();
    suffixes
        .iter()
        .map(|suffix| {
            let leaf = format!("{ca}-{suffix}");
            cas.iter()
                .map(|ca| (*ca).to_string())
                .chain([leaf])
                .collect()
        })
        .collect()
}

/// Check leaves below `cas`, with the roots and with the first CA as the anchor.
fn assert_name_verdicts(cas: &[&str], accepted: &[&str], refused: &[&str]) {
    for (suffixes, expected) in [(accepted, true), (refused, false)] {
        let paths = leaves(cas, suffixes);
        let mut all: Vec<Vec<&str>> = Vec::new();
        for path in &paths {
            let path: Vec<&str> = path.iter().map(String::as_str).collect();
            for root in ROOTS {
                all.push([&[root], path.as_slice()].concat());
            }
            all.push(path);
        }
        assert_verdicts(&all, expected);
    }
}

#[test]
fn dns_names_stay_within_the_constraints() {
    assert_name_verdicts(
        &["nc-dns"],
        &["in", "other-forms"],
        &["out", "second", "label", "excluded", "wildcard", "dot"],
    );
    assert_name_verdicts(&["nc-dot"], &["below"], &["domain"]);
    assert_name_verdicts(&["nc-no-dot"], &["other"], &["below", "domain"]);
    assert_name_verdicts(&["nc-no-dns"], &["none"], &["dns"]);
}

#[test]
fn names_satisfy_the_constraints_of_every_ca() {
    assert_name_verdicts(&["nc-dns", "nc-dns-sub"], &["both"], &["upper", "lower"]);
    // The name of the CA in between counts as well.
    assert_name_verdicts(&["nc-dn", "nc-dn-far"], &[], &["in"]);
}

#[test]
fn email_addresses_stay_within_the_constraints() {
    assert_name_verdicts(
        &["nc-email"],
        &["in", "subject"],
        &[
            "sub",
            "domain",
            "mailbox",
            "excluded",
            "excluded-case",
            "subject-out",
            "smtputf8",
        ],
    );
}

#[test]
fn uris_stay_within_the_constraints() {
    assert_name_verdicts(
        &["nc-uri"],
        &["in"],
        &["sub", "domain", "excluded", "user", "no-host", "address"],
    );
}

#[test]
fn directory_names_stay_within_the_constraints() {
    assert_name_verdicts(
        &["nc-dn"],
        &["in"],
        &["out", "order", "excluded", "san", "san-excluded"],
    );
}

#[test]
fn ip_addresses_stay_within_the_constraints() {
    assert_name_verdicts(&["nc-ip"], &["in"], &["out", "out6", "excluded"]);
    assert_name_verdicts(&["nc-ip-mask"], &[], &["in"]);
}

#[test]
fn constraints_of_other_forms_refuse_only_names_of_that_form() {
    assert_name_verdicts(&["nc-upn"], &["without"], &["with"]);
    assert_name_verdicts(&["nc-rid"], &["without"], &["with"]);
}

#[test]
fn name_constraints_with_minimum_or_maximum_are_refused() {
    assert_name_verdicts(&["nc-minimum"], &[], &["in"]);
    assert_name_verdicts(&["nc-maximum"], &[], &["in"]);
}

#[test]
fn name_constraints_are_not_checked_when_switched_off() {
    let config = ValidationConfig {
        enforce_name_constraints: false,
        ..ValidationConfig::default()
    };
    let result = validate_with(config, "p256", &["root", "nc-dns", "nc-dns-out"]);
    assert!(result.is_valid, "errors: {:?}", result.errors);
}

#[test]
fn processed_critical_extensions_are_accepted() {
    assert_verdicts(
        &below_roots(&[
            &["plain", "plain-critical"],
            &["plain", "plain-unknown"],
            // CAs as end entities, with constraints for certificates that are not there
            &["nc-dns"],
            &["map"],
            &["inhibit-any0"],
        ]),
        true,
    );
    let result = validate_with(
        ValidationConfig::default(),
        "p256",
        &["root", "plain", "plain-critical"],
    );
    assert_eq!(result.warnings.len(), 1, "{:?}", result.warnings);
    assert!(result.warnings[0].starts_with("Certificate 0 has a critical extended key usage"));
}

#[test]
fn unprocessed_critical_extensions_are_refused() {
    assert_verdicts(
        &below_roots(&[
            &["plain", "plain-unknown-critical"],
            &["plain", "plain-crl-critical"],
            &["critical-ca", "critical-ca-leaf-none"],
            &["plain", "plain-qualifier"],
            &["plain", "plain-bad-usage"],
        ]),
        false,
    );
    // The caller vouches for the anchor, so its other extensions do not count.
    assert_verdicts(&[vec!["critical-ca", "critical-ca-leaf-none"]], true);
}

#[test]
fn duplicate_extensions_are_refused() {
    assert_verdicts(&below_roots(&[&["plain", "plain-duplicate"]]), false);
}

/// Without the check, the validator does not process the extension. The caller asked for
/// that, so there is a warning and no error.
#[test]
fn critical_constraints_of_a_switched_off_check_are_a_warning() {
    let config = |names, policies| ValidationConfig {
        enforce_name_constraints: names,
        enforce_policy_constraints: policies,
        ..ValidationConfig::default()
    };
    for (path, text) in [
        (["root", "nc-dns", "nc-dns-out"], "name constraints"),
        (["root", "require0", "require0-leaf-none"], "policy"),
        (["root", "map-to-any", "map-to-any-leaf-policy"], "policy"),
    ] {
        let is_names = text == "name constraints";
        let result = validate_with(config(!is_names, is_names), "p256", &path);
        assert!(result.is_valid, "{path:?} {:?}", result.errors);
        assert_eq!(result.warnings.len(), 1, "{path:?} {:?}", result.warnings);
        assert!(result.warnings[0].starts_with("Certificate 1 "));
        assert!(result.warnings[0].contains(text), "{:?}", result.warnings);

        // The other switch does not matter, and there is no warning if the check is on.
        let result = validate_with(config(is_names, !is_names), "p256", &path);
        assert!(!result.is_valid, "{path:?}");
        assert!(result.warnings.is_empty(), "{:?}", result.warnings);
    }
    // Unknown critical extensions are refused either way.
    let path = ["root", "plain", "plain-unknown-critical"];
    assert!(!validate_with(config(false, false), "p256", &path).is_valid);
}

/// Validate `leaf` with these anchors and intermediates, given as fixture names.
fn search(tree: &str, anchors: &[&str], intermediates: &[&str], leaf: &str) -> ValidationResult {
    let certs = |names: &[&str]| names.iter().map(|n| cert(tree, n)).collect::<Vec<_>>();
    CertificateValidator::new(certs(anchors))
        .validate(&cert(tree, leaf), &certs(intermediates))
        .unwrap()
}

/// The list, started at each of its entries in turn.
fn rotations<'a>(names: &[&'a str]) -> Vec<Vec<&'a str>> {
    (0..names.len().max(1))
        .map(|n| {
            let mut rotated = names.to_vec();
            rotated.rotate_left(n);
            rotated
        })
        .collect()
}

/// Check that each order of anchors and intermediates gives the path `expected`, from the
/// CA above the leaf to the anchor, or no valid path.
fn assert_search(anchors: &[&str], intermediates: &[&str], leaf: &str, expected: Option<&[&str]>) {
    for tree in TREES {
        for anchors in rotations(anchors) {
            for intermediates in rotations(intermediates) {
                let result = search(tree, &anchors, &intermediates, leaf);
                let context = format!("{tree} {anchors:?} {intermediates:?}: {:?}", result.errors);
                match expected {
                    None => assert!(!result.is_valid, "{context}"),
                    Some(expected) => {
                        assert!(result.is_valid, "{context}");
                        // Nothing of a path that was tried before
                        assert!(result.errors.is_empty(), "{context}");
                        assert!(result.warnings.is_empty(), "{:?}", result.warnings);
                        let path = [&[leaf], expected].concat();
                        let path: Vec<_> = path.iter().map(|n| cert(tree, n)).collect();
                        assert!(result.chain == path, "{context}");
                    }
                }
            }
        }
    }
}

#[test]
fn a_new_key_of_the_anchor_is_found() {
    let with_old: &[&str] = &["roll-new-with-old", "roll-old"];
    let with_new: &[&str] = &["roll-old-with-new", "roll-new"];
    assert_search(
        &["roll-old"],
        &["roll-new-with-old"],
        "roll-new-leaf-none",
        Some(with_old),
    );
    assert_search(
        &["roll-new"],
        &["roll-old-with-new"],
        "roll-old-leaf-none",
        Some(with_new),
    );
    // RFC 7030 §4.1.3: a server sends all of them.
    let all = &[
        "roll-old",
        "roll-new",
        "roll-old-with-new",
        "roll-new-with-old",
    ];
    assert_search(&["roll-old"], all, "roll-new-leaf-none", Some(with_old));
    assert_search(&["roll-new"], all, "roll-old-leaf-none", Some(with_new));
}

#[test]
fn anchors_and_cas_of_one_name_are_told_apart_by_key() {
    let anchors = &["roll-old", "roll-new"];
    assert_search(anchors, &[], "roll-old-leaf-none", Some(&["roll-old"]));
    assert_search(anchors, &[], "roll-new-leaf-none", Some(&["roll-new"]));
    assert_search(
        &["rekey-old", "root"],
        &["rekey-new"],
        "rekey-new-leaf-none",
        Some(&["rekey-new", "root"]),
    );
}

#[test]
fn a_new_key_needs_the_signature_of_the_anchor() {
    assert_search(&["roll-old"], &[], "roll-new-leaf-none", None);
    assert_search(&["roll-old"], &["roll-new"], "roll-new-leaf-none", None);
    assert_search(&["roll-new"], &["roll-forged"], "roll-old-leaf-none", None);
    assert_search(&["rekey-old"], &["rekey-new"], "rekey-new-leaf-none", None);
}

#[test]
fn a_path_that_fails_does_not_hide_a_good_one() {
    let failing = [
        "cross-stranger",
        "cross-expired",
        "cross-names",
        "cross-policy",
        "cross-other-key",
    ];
    let leaf = "cross-leaf-none";
    let good: Option<&[&str]> = Some(&["cross", "root"]);
    for ca in failing {
        assert_search(&["root"], &[ca, "cross"], leaf, good);
        assert_search(&["root"], &[ca], leaf, None);
    }
    assert_search(&["root"], &failing, leaf, None);
    // The same with the failing CA as an anchor
    for ca in ["cross-expired", "cross-names", "cross-policy"] {
        assert_search(&[ca, "root"], &["cross"], leaf, good);
        assert_search(&[ca], &["cross"], leaf, None);
    }
    assert_search(
        &["root"],
        &[failing.as_slice(), &["cross"]].concat(),
        leaf,
        good,
    );
}

#[test]
fn a_refused_path_reports_its_own_errors() {
    for (ca, reason) in [
        ("cross-expired", "expired"),
        ("cross-names", "permitted subtree"),
        ("cross-policy", "missing required certificate policies"),
        (
            "cross-other-key",
            "Signature verification failed for certificate 0",
        ),
        ("cross-stranger", "Could not find certificate issuer"),
    ] {
        let result = search("p256", &["root"], &[ca], "cross-leaf-none");
        assert_eq!(result.errors.len(), 1, "{ca} {:?}", result.errors);
        assert!(
            result.errors[0].contains(reason),
            "{ca} {:?}",
            result.errors
        );
    }
}

#[test]
fn cas_that_issued_each_other_are_no_path() {
    assert_search(&["root"], &["loop-a", "loop-b"], "loop-a-leaf-none", None);
}

/// Self-issued CAs below the anchor: RFC 5280 §6.1.3 (b), (d) (2) and §6.1.4 (h), (l).
#[test]
fn self_issued_cas_are_not_counted() {
    assert_verdicts(
        &below_roots(&[
            &["path0", "path0-self", "path0-self-leaf-none"],
            &[
                "inhibit-any0",
                "inhibit-any0-self",
                "inhibit-any0-self-leaf-policy",
            ],
            &["nc-self", "nc-self-new", "nc-self-new-in"],
        ]),
        true,
    );
    assert_verdicts(
        &below_roots(&[
            &[
                "inhibit-any0",
                "inhibit-any0-self",
                "inhibit-any0-self-leaf-any",
            ],
            &["nc-self", "nc-self-new", "nc-self-new-out"],
        ]),
        false,
    );
}

#[test]
fn issuer_names_match_in_any_encoding() {
    for (anchor, leaf, expected) in [
        ("dn-base", "dn-base-leaf", true),
        ("dn-base", "dn-printable-leaf", true),
        ("dn-base", "dn-spacing-leaf", true),
        ("dn-set", "dn-set-spacing-leaf", true),
        ("dn-base", "dn-other-leaf", false),
        ("dn-base", "dn-short-leaf", false),
        ("dn-base", "dn-order-leaf", false),
        ("dn-set", "dn-set-other-leaf", false),
        // Undecided, so no match
        ("dn-accent", "dn-accent-bmp-leaf", false),
    ] {
        let result = search("p256", &[anchor], &[], leaf);
        assert_eq!(result.is_valid, expected, "{leaf} {:?}", result.errors);
    }
}

/// Copies of a CA with a changed signature. The leaf is right below each of them, so each
/// one takes two signature checks.
fn broken_copies(tree: &str, ca: &str, count: u8) -> Vec<Certificate> {
    use der::{Decode, Encode};
    let der = cert(tree, ca).to_der().unwrap();
    (1..=count)
        .map(|n| {
            let mut copy = der.clone();
            *copy.last_mut().unwrap() ^= n;
            Certificate::from_der(&copy).unwrap()
        })
        .collect()
}

#[test]
fn the_search_is_limited() {
    for tree in TREES {
        let validator = CertificateValidator::new(vec![cert(tree, "root")]);
        let leaf = cert(tree, "cross-leaf-none");
        let good = cert(tree, "cross");

        let mut few = broken_copies(tree, "cross", 20);
        few.push(good.clone());
        let result = validator.validate(&leaf, &few).unwrap();
        assert!(result.is_valid, "{tree}: {:?}", result.errors);

        let mut many = broken_copies(tree, "cross", 60);
        many.push(good.clone());
        let result = validator.validate(&leaf, &many).unwrap();
        assert!(!result.is_valid);
        assert!(result.chain.is_empty());
        let last = result.errors.last().unwrap();
        assert!(last.contains("100 signature checks"), "{:?}", result.errors);

        // The same certificate many times is one candidate.
        let mut same = vec![many[0].clone(); 200];
        same.push(good);
        let result = validator.validate(&leaf, &same).unwrap();
        assert!(result.is_valid, "{tree}: {:?}", result.errors);
    }
}
