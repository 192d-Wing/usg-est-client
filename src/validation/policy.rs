// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 U.S. Federal Government (in countries where recognized)

//! Policy state of a certification path (RFC 5280 §6.1), from the anchor to the end entity.
//!
//! An explicit policy is required once `requireExplicitPolicy` has counted down to zero.
//! It is met if the certificates below the anchor have a valid policy in common, after
//! `policyMappings`, `inhibitPolicyMapping` and `inhibitAnyPolicy`.
//!
//! The initial policy set of the caller is always "any policy". The policies that the
//! anchor lists are no limit, but its constraints are. Policy qualifiers are not read, and
//! the resulting policies are not returned.
//!
//! With that initial set only one fact about the policy tree of the RFC matters: whether
//! its lowest level is empty. So the state is that level as a set, and there is no tree
//! that a hostile chain could make grow exponentially (RFC 9618).
//!
//! # Security Controls
//!
//! **NIST SP 800-53 Rev 5:**
//! - IA-5(2): Public Key-Based Authentication (certification path validation)

use super::extension;
use crate::error::{EstError, Result};
use const_oid::{ObjectIdentifier, db::rfc5280::ANY_POLICY};
use std::collections::BTreeSet;
use x509_cert::Certificate;
use x509_cert::ext::pkix::{
    CertificatePolicies, InhibitAnyPolicy, PolicyMappings, constraints::PolicyConstraints,
};

/// What the certificates processed so far demand of those below them.
#[derive(Debug)]
pub(super) struct PolicyState {
    /// RFC 5280 §6.1.2 (d): certificates to go until an explicit policy is required.
    explicit_policy: u32,
    /// §6.1.2 (e): certificates to go until anyPolicy matches nothing.
    inhibit_any_policy: u32,
    /// §6.1.2 (f): certificates to go until policies are no longer mapped.
    policy_mapping: u32,
    /// The policies that the next certificate can have. [`ANY_POLICY`] stands for all.
    /// Once empty, it stays so for the rest of the path. Each certificate adds at most the
    /// policies that it lists.
    valid: BTreeSet<ObjectIdentifier>,
}

impl PolicyState {
    /// Start a path of `chain_len` certificates, the anchor included.
    pub(super) fn new(chain_len: usize) -> Self {
        // One more than the certificates that can lower the counters, so that they reach
        // zero only because of an extension.
        let start = u32::try_from(chain_len)
            .unwrap_or(u32::MAX)
            .saturating_add(1);
        Self {
            explicit_policy: start,
            inhibit_any_policy: start,
            policy_mapping: start,
            valid: BTreeSet::from([ANY_POLICY]),
        }
    }

    /// Check a certificate below the anchor against the certificates above it.
    pub(super) fn check(&mut self, cert: &Certificate, is_end_entity: bool) -> Result<()> {
        let policies = certificate_policies(cert)?;
        let none_above = self.valid.is_empty();
        self.restrict_to(
            &policies,
            // RFC 5280 §6.1.3 (d) (2)
            self.inhibit_any_policy > 0 || (!is_end_entity && super::is_self_issued(cert)),
        );

        // RFC 5280 §6.1.5 (a), (b): the end entity lowers the counter as well. After
        // that, §6.1.5 (g) asks for the same as §6.1.3 (f), so one check does for both.
        if is_end_entity {
            self.explicit_policy = self.explicit_policy.saturating_sub(1);
            self.apply_constraints(cert)?;
        }

        // RFC 5280 §6.1.3 (f)
        if self.explicit_policy > 0 || !self.valid.is_empty() {
            return Ok(());
        }
        Err(EstError::operational(if policies.is_empty() {
            "missing required certificate policies"
        } else if none_above {
            "an explicit policy is required, but the certificates above have no valid policy \
             in common"
        } else {
            "an explicit policy is required, but the certificate has no certificate policy \
             that the certificates above allow"
        }))
    }

    /// Take over what a CA certificate demands of the certificates below it.
    pub(super) fn descend(&mut self, ca: &Certificate) -> Result<()> {
        // RFC 5280 §6.1.4 (a), (b): before the counters change
        self.apply_mappings(ca)?;

        // §6.1.4 (h): self-issued certificates do not count.
        if !super::is_self_issued(ca) {
            self.explicit_policy = self.explicit_policy.saturating_sub(1);
            self.policy_mapping = self.policy_mapping.saturating_sub(1);
            self.inhibit_any_policy = self.inhibit_any_policy.saturating_sub(1);
        }
        self.apply_constraints(ca)?;

        // §6.1.4 (j)
        if let Some(InhibitAnyPolicy(skip_certs)) = extension(ca, "inhibit any policy")? {
            self.inhibit_any_policy = self.inhibit_any_policy.min(skip_certs);
        }
        Ok(())
    }

    /// RFC 5280 §6.1.3 (d), (e): keep the valid policies that a certificate lists. If
    /// `any_allowed`, anyPolicy in the certificate keeps all of them.
    fn restrict_to(&mut self, policies: &[ObjectIdentifier], any_allowed: bool) {
        let any_above = self.valid.contains(&ANY_POLICY);
        let mut kept: BTreeSet<_> = policies
            .iter()
            .copied()
            .filter(|policy| *policy != ANY_POLICY)
            .filter(|policy| any_above || self.valid.contains(policy))
            .collect();
        if any_allowed && policies.contains(&ANY_POLICY) {
            kept.append(&mut self.valid);
        }
        self.valid = kept;
    }

    /// RFC 5280 §6.1.4 (a), (b): replace the policies of the issuer by those of the subject,
    /// or drop them if mapping is inhibited.
    fn apply_mappings(&mut self, ca: &Certificate) -> Result<()> {
        let Some(PolicyMappings(mappings)) = extension(ca, "policy mappings")? else {
            return Ok(());
        };
        // §4.2.1.5: SEQUENCE SIZE (1..MAX), which the decoder does not check
        if mappings.is_empty() {
            return Err(EstError::operational(
                "Policy mappings extension lists no mapping",
            ));
        }
        if mappings.iter().any(|mapping| {
            [mapping.issuer_domain_policy, mapping.subject_domain_policy].contains(&ANY_POLICY)
        }) {
            return Err(EstError::operational(
                "Policy mappings extension maps to or from anyPolicy",
            ));
        }

        let any_valid = self.valid.contains(&ANY_POLICY);
        let mapped: Vec<_> = mappings
            .iter()
            .filter(|_| self.policy_mapping > 0)
            .filter(|mapping| any_valid || self.valid.contains(&mapping.issuer_domain_policy))
            .map(|mapping| mapping.subject_domain_policy)
            .collect();
        for mapping in &mappings {
            self.valid.remove(&mapping.issuer_domain_policy);
        }
        self.valid.extend(mapped);
        Ok(())
    }

    /// RFC 5280 §6.1.4 (i): policyConstraints lower the counters, never raise them.
    fn apply_constraints(&mut self, cert: &Certificate) -> Result<()> {
        let Some(constraints) = extension::<PolicyConstraints>(cert, "policy constraints")? else {
            return Ok(());
        };
        if let Some(skip_certs) = constraints.require_explicit_policy {
            self.explicit_policy = self.explicit_policy.min(skip_certs);
        }
        if let Some(skip_certs) = constraints.inhibit_policy_mapping {
            self.policy_mapping = self.policy_mapping.min(skip_certs);
        }
        Ok(())
    }
}

/// The policies of a certificate, empty if it has no certificatePolicies extension.
fn certificate_policies(cert: &Certificate) -> Result<Vec<ObjectIdentifier>> {
    match extension(cert, "certificate policies")? {
        None => Ok(Vec::new()),
        // RFC 5280 §4.2.1.4: SEQUENCE SIZE (1..MAX), which the decoder does not check
        Some(CertificatePolicies(policies)) if policies.is_empty() => Err(EstError::operational(
            "Certificate policies extension lists no policy",
        )),
        Some(CertificatePolicies(policies)) => {
            Ok(policies.iter().map(|p| p.policy_identifier).collect())
        }
    }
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

    #[test]
    fn test_self_issued_ca_does_not_lower_the_counter() {
        let mut state = PolicyState::new(3);
        assert_eq!(state.explicit_policy, 4);
        state.descend(&cert("root")).unwrap();
        assert_eq!(state.explicit_policy, 4);
        state.descend(&cert("plain")).unwrap();
        assert_eq!(state.explicit_policy, 3);
    }

    #[test]
    fn test_constraints_only_lower_the_counter() {
        let mut state = PolicyState::new(400);
        for (ca, expected) in [
            ("skip256", 256),
            ("skip2", 2),
            ("skip1-larger", 1),
            ("plain", 0),
            ("skip256", 0),
        ] {
            state.descend(&cert(ca)).unwrap();
            assert_eq!(state.explicit_policy, expected, "{ca}");
        }
    }

    #[test]
    fn test_inhibit_any_policy_only_lowers_the_counter() {
        let mut state = PolicyState::new(400);
        for (ca, expected) in [
            ("inhibit-any1", 1),
            ("inhibit-any0", 0),
            ("inhibit-any1", 0),
        ] {
            state.descend(&cert(ca)).unwrap();
            assert_eq!(state.inhibit_any_policy, expected, "{ca}");
        }
    }

    #[test]
    fn test_inhibit_policy_mapping_only_lowers_the_counter() {
        let mut state = PolicyState::new(400);
        for (ca, expected) in [
            ("inhibit-map1", 1),
            ("inhibit-map0", 0),
            ("inhibit-map1", 0),
        ] {
            state.descend(&cert(ca)).unwrap();
            assert_eq!(state.policy_mapping, expected, "{ca}");
        }
    }

    /// A self-issued CA in the middle of a path. This tests the state alone, without the
    /// signatures.
    #[test]
    fn test_any_policy_of_a_self_issued_ca_is_not_inhibited() {
        for (leaf, expected) in [("policy", true), ("any", false)] {
            let mut state = PolicyState::new(4);
            for ca in ["inhibit-any0", "inhibit-any0-self"] {
                state.check(&cert(ca), false).unwrap();
                state.descend(&cert(ca)).unwrap();
            }
            let leaf = cert(&format!("inhibit-any0-self-leaf-{leaf}"));
            assert_eq!(state.check(&leaf, true).is_ok(), expected);
        }
    }

    #[test]
    fn test_counter_does_not_reach_zero_without_constraints() {
        // The longest case: no certificate is self-issued, the anchor included.
        let mut state = PolicyState::new(4);
        for _ in 0..3 {
            state.descend(&cert("plain")).unwrap();
        }
        state.check(&cert("plain-leaf-none"), true).unwrap();
        assert_eq!(state.explicit_policy, 1);
    }

    #[test]
    fn test_chain_length_is_not_truncated() {
        assert_eq!(PolicyState::new(usize::MAX).explicit_policy, u32::MAX);
    }
}
