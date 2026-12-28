// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 U.S. Federal Government (in countries where recognized)

//! Search for a path from the end entity to a trust anchor.
//!
//! Several CA certificates can have the issuer's name: after a change of the key (RFC 7030
//! §4.1.3 sends the old and the new one in both directions), or if other CAs certified the
//! same CA. So this is a depth-first search over all of them. Only a certificate whose key
//! verifies the signature below it is followed. The first path that ends at an anchor and
//! passes every check is the result; a path that fails has no influence on it.
//!
//! - The anchors come before the intermediates, both in the order of the caller.
//! - A path ends at the first anchor. Going on would only add checks to those that failed.
//! - A certificate is in a path at most once.
//! - A self-signed certificate that is no anchor is not followed: every path through it
//!   exists without it as well.
//!
//! # Security Controls
//!
//! **NIST SP 800-53 Rev 5:**
//! - IA-5(2): Public Key-Based Authentication (certification path validation)
//! - SC-5: Denial-of-Service Protection (limited search, see [`Work`])

use super::work::{LimitReached, Work, encoded_size};
use super::{CertificateValidator, ValidationResult, is_self_issued};
use crate::name_match::ComparableName;
use der::Encode;
use std::collections::{HashMap, HashSet};
use tracing::warn;
use x509_cert::Certificate;

const NOT_AN_ANCHOR: &str = "Failed to build certificate chain: Self-issued certificate is \
                             not a configured trust anchor";
const NO_ISSUER: &str = "Failed to build certificate chain: Could not find certificate issuer";
const LOOP: &str = "Certificate chain too long: its issuers form a loop";

// Units of work for one byte of a certificate, from measurements

/// To encode it, and prepare its subject for comparisons
const COST_IN_POOL: usize = 8;
/// To hash it, or read the key, and compare its subject with its issuer
const COST_OF_SIGNATURE: usize = 8;
/// To decode and check its extensions as a part of a complete path
const COST_IN_PATH: usize = 32;

/// A certificate and its length in DER.
#[derive(Clone, Copy)]
struct Measured<'a> {
    cert: &'a Certificate,
    size: usize,
}

/// A certificate of the path that is being tried.
struct Step<'a> {
    cert: Measured<'a>,
    /// Position in the pool. The end entity need not have one.
    position: Option<usize>,
    /// The index in [`PathSearch::same_subject`] of the candidates for its issuer
    candidates: Option<usize>,
    /// Position of the next candidate among them
    next: usize,
    has_issuer: bool,
    /// Why the first candidate was not followed
    reason: Option<String>,
}

impl Step<'_> {
    fn note(&mut self, reason: impl Into<String>) {
        self.reason.get_or_insert_with(|| reason.into());
    }

    /// Why the search ends at this certificate, if it found no issuer
    fn dead_end(self) -> Option<String> {
        if self.has_issuer {
            None
        } else if is_self_issued(self.cert.cert) {
            Some(NOT_AN_ANCHOR.to_string())
        } else {
            Some(self.reason.unwrap_or_else(|| NO_ISSUER.to_string()))
        }
    }
}

pub(super) struct PathSearch<'a> {
    validator: &'a CertificateValidator,
    /// Anchors, then intermediates, each certificate once
    pool: Vec<Measured<'a>>,
    anchors: usize,
    /// The positions in the pool of the certificates with the same subject. So the others
    /// cost nothing when an issuer is looked for.
    same_subject: Vec<Vec<usize>>,
    /// The index in `same_subject` for each subject
    subjects: HashMap<ComparableName, usize>,
    work: Work,
    /// The first path that reached an anchor
    first_failure: Option<ValidationResult>,
    /// Why the first path that did not reach one ends
    first_dead_end: Option<String>,
}

impl<'a> PathSearch<'a> {
    pub(super) fn new(validator: &'a CertificateValidator) -> Self {
        Self {
            validator,
            pool: Vec::new(),
            anchors: 0,
            same_subject: Vec::new(),
            subjects: HashMap::new(),
            work: Work::new(),
            first_failure: None,
            first_dead_end: None,
        }
    }

    /// Return the first valid path, or else a result that says why there is none.
    pub(super) fn run(
        mut self,
        end_entity: &'a Certificate,
        intermediates: &'a [Certificate],
    ) -> ValidationResult {
        match self.search(end_entity, intermediates) {
            Ok(Some(result)) => result,
            Ok(None) => self.failure(None),
            Err(limit) => self.failure(Some(limit)),
        }
    }

    /// `None` if no path is valid
    fn search(
        &mut self,
        end_entity: &'a Certificate,
        intermediates: &'a [Certificate],
    ) -> Result<Option<ValidationResult>, LimitReached> {
        let cert = Measured {
            cert: end_entity,
            size: encoded_size(end_entity),
        };
        if self.validator.is_trusted_root(end_entity) {
            return self.check_path(&[], cert).map(Some);
        }
        self.fill_pool(intermediates)?;
        if self.is_self_signed(cert)? {
            // A self-signed end entity is trusted only if it is an anchor itself, not if it
            // merely has the name and key of one.
            self.first_dead_end = Some(NOT_AN_ANCHOR.to_string());
            return Ok(None);
        }

        let position = self.pool.iter().position(|other| other.cert == end_entity);
        let mut path = vec![self.step(cert, position)];
        // Each turn either follows a certificate, which takes a signature check, or drops
        // one that was followed: at most 2 * MAX_SIGNATURE_CHECKS + 1 turns.
        while !path.is_empty() {
            match self.next_issuer(&mut path)? {
                Some((anchor, position)) if position < self.anchors => {
                    let result = self.check_path(&path, anchor)?;
                    if result.is_valid {
                        return Ok(Some(result));
                    }
                    self.first_failure.get_or_insert(result);
                }
                Some((issuer, position)) => path.push(self.step(issuer, Some(position))),
                None => {
                    let dead_end = path.pop().and_then(Step::dead_end);
                    self.first_dead_end = self.first_dead_end.take().or(dead_end);
                }
            }
        }
        Ok(None)
    }

    fn fill_pool(&mut self, intermediates: &'a [Certificate]) -> Result<(), LimitReached> {
        let mut seen = HashSet::new();
        for cert in &self.validator.trust_anchors {
            self.add_to_pool(cert, &mut seen)?;
        }
        self.anchors = self.pool.len();
        for cert in intermediates {
            self.add_to_pool(cert, &mut seen)?;
        }
        Ok(())
    }

    fn add_to_pool(
        &mut self,
        cert: &'a Certificate,
        seen: &mut HashSet<Vec<u8>>,
    ) -> Result<(), LimitReached> {
        // A certificate that was decoded can be encoded.
        let Ok(der) = cert.to_der() else {
            warn!("Left out a CA certificate that cannot be encoded");
            return Ok(());
        };
        let size = der.len();
        self.work.charge(size, COST_IN_POOL)?;
        if !seen.insert(der) {
            return Ok(());
        }

        let new = self.same_subject.len();
        let subject = ComparableName::new(cert.tbs_certificate().subject());
        let index = *self.subjects.entry(subject).or_insert(new);
        if index == new {
            self.same_subject.push(Vec::new());
        }
        if let Some(positions) = self.same_subject.get_mut(index) {
            positions.push(self.pool.len());
        }
        self.pool.push(Measured { cert, size });
        Ok(())
    }

    fn step(&self, cert: Measured<'a>, position: Option<usize>) -> Step<'a> {
        let issuer = ComparableName::new(cert.cert.tbs_certificate().issuer());
        Step {
            cert,
            position,
            candidates: self.subjects.get(&issuer).copied(),
            next: 0,
            has_issuer: false,
            reason: None,
        }
    }

    /// The next certificate that issued the last one of the path, with its position in the
    /// pool.
    fn next_issuer(
        &mut self,
        path: &mut [Step<'a>],
    ) -> Result<Option<(Measured<'a>, usize)>, LimitReached> {
        let (length, max) = (path.len(), self.validator.config.max_chain_length);
        let Some((current, below)) = path.split_last_mut() else {
            return Ok(None);
        };
        // One more than allowed is followed, for the error of a path that ends there.
        if length > max {
            current.note(format!("Certificate chain too long ({length} > {max})"));
            return Ok(None);
        }

        // Ends after the last candidate. Each one takes a signature check, or is in the path.
        while let Some((position, candidate)) = self.candidate(current) {
            current.next = current.next.saturating_add(1);
            let in_path = |step: &Step<'_>| step.position == Some(position);
            if in_path(current) || below.iter().any(in_path) {
                current.note(LOOP);
                continue;
            }
            if position >= self.anchors && self.is_self_signed(candidate)? {
                current.note(NOT_AN_ANCHOR);
                continue;
            }
            match self.verify_signature(current.cert, candidate)? {
                Ok(()) => {
                    current.has_issuer = true;
                    return Ok(Some((candidate, position)));
                }
                Err(e) => current.note(format!(
                    "Signature verification failed for certificate {}: {}",
                    below.len(),
                    e
                )),
            }
        }
        Ok(None)
    }

    fn candidate(&self, step: &Step<'_>) -> Option<(usize, Measured<'a>)> {
        let positions = self.same_subject.get(step.candidates?)?;
        let position = *positions.get(step.next)?;
        Some((position, *self.pool.get(position)?))
    }

    /// Whether the key of a certificate verifies its own signature
    fn is_self_signed(&mut self, cert: Measured<'_>) -> Result<bool, LimitReached> {
        if !is_self_issued(cert.cert) {
            return Ok(false);
        }
        Ok(self.verify_signature(cert, cert)?.is_ok())
    }

    /// The outer result is the limit, the inner one is that of the check.
    fn verify_signature(
        &mut self,
        cert: Measured<'_>,
        issuer: Measured<'_>,
    ) -> Result<crate::error::Result<()>, LimitReached> {
        self.work.count_signature_check()?;
        let size = cert.size.saturating_add(issuer.size);
        self.work.charge(size, COST_OF_SIGNATURE)?;
        Ok(self.validator.verify_signature(cert.cert, issuer.cert))
    }

    /// Check a complete path. Its errors and warnings start empty.
    fn check_path(
        &mut self,
        below: &[Step<'a>],
        anchor: Measured<'a>,
    ) -> Result<ValidationResult, LimitReached> {
        let chain = || below.iter().map(|step| step.cert).chain([anchor]);
        for cert in chain() {
            self.work.charge(cert.size, COST_IN_PATH)?;
        }
        let chain = chain().map(|cert| cert.cert.clone()).collect();
        Ok(self.validator.check_chain(chain, &mut self.work))
    }

    /// The result if no path is valid: the errors of the first complete path, or else why
    /// the first path ends, and why the search stopped early.
    fn failure(self, stopped: Option<LimitReached>) -> ValidationResult {
        let mut result = self.first_failure.unwrap_or_else(|| ValidationResult {
            is_valid: false,
            chain: Vec::new(),
            errors: self.first_dead_end.into_iter().collect(),
            warnings: Vec::new(),
        });
        result.errors.extend(stopped.map(|limit| limit.to_string()));
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use der::DecodePem;

    // NOTE: Test code uses unwrap() deliberately - test fixtures are known valid.
    // Verdicts are tested in tests/validation_checks_test.rs.

    fn cert(name: &str) -> Certificate {
        let root = env!("CARGO_MANIFEST_DIR");
        let path = format!("{root}/tests/fixtures/checks/p256/{name}.pem");
        Certificate::from_pem(std::fs::read(path).unwrap()).unwrap()
    }

    /// The result of a search with this much work, and the work that it took
    fn search(leaf: &str, pool: &[Certificate], work: Work) -> (ValidationResult, usize) {
        let validator = CertificateValidator::new(vec![cert("root")]);
        let leaf = cert(leaf);
        let mut search = PathSearch::new(&validator);
        let before = work.used();
        search.work = work;
        let found = search.search(&leaf, pool);
        let used = search.work.used() - before;
        let result = match found {
            Ok(Some(result)) => result,
            Ok(None) => search.failure(None),
            Err(limit) => search.failure(Some(limit)),
        };
        (result, used)
    }

    /// Certificates with the same names as `name`, and signatures that are wrong
    fn copies(name: &str, count: u8) -> Vec<Certificate> {
        let der = cert(name).to_der().unwrap();
        let copy = |n: u8| {
            let mut der = der.clone();
            *der.last_mut().unwrap() ^= n;
            der::Decode::from_der(&der).unwrap()
        };
        (1..=count).map(copy).collect()
    }

    #[test]
    fn test_work_is_limited() {
        let pool = [cert("cross-names"), cert("cross-policy"), cert("cross")];
        let (result, used) = search("cross-leaf-none", &pool, Work::new());
        assert!(result.is_valid, "{:?}", result.errors);
        let (result, _) = search("cross-leaf-none", &pool, Work::with_units(used));
        assert!(result.is_valid, "{:?}", result.errors);
        let (result, _) = search("cross-leaf-none", &pool, Work::with_units(used - 1));
        assert!(!result.is_valid);
        let last = result.errors.last().unwrap();
        assert!(last.contains("limit of its work"), "{last}");
    }

    /// A certificate with another subject costs the same whether the search looks for one
    /// issuer or for many.
    #[test]
    fn test_unrelated_certificates_are_not_compared() {
        let others = copies("names", 50);
        let size: usize = others.iter().map(encoded_size).sum();
        for dead_ends in [0, 40] {
            let pool = copies("cross", dead_ends);
            let (_, alone) = search("cross-leaf-none", &pool, Work::new());
            let pool = [pool, others.clone()].concat();
            let (_, used) = search("cross-leaf-none", &pool, Work::new());
            assert_eq!(used - alone, size * COST_IN_POOL, "{dead_ends}");
        }
    }

    /// Every path that is checked counts, with the size of all its certificates.
    #[test]
    fn test_every_path_is_charged() {
        let (one, two) = (cert("cross-names"), cert("cross-policy"));
        let work = |pool: &[Certificate]| {
            let (result, used) = search("cross-leaf-none", pool, Work::new());
            assert!(!result.is_valid && !result.chain.is_empty());
            used
        };
        let first = work(std::slice::from_ref(&one));
        let both = work(&[one, two.clone()]);
        let path: usize = [cert("root"), two, cert("cross-leaf-none")]
            .iter()
            .map(encoded_size)
            .sum();
        assert!(both - first >= path * COST_IN_PATH);
    }

    /// Every signature check counts, with the size of both certificates.
    #[test]
    fn test_every_signature_check_is_charged() {
        let pool = copies("cross", 2);
        let (_, one) = search("cross-leaf-none", &pool[..1], Work::new());
        let (_, two) = search("cross-leaf-none", &pool, Work::new());
        // The copy verifies the leaf, and then has no valid signature of the anchor itself.
        let (leaf, ca) = (
            encoded_size(&cert("cross-leaf-none")),
            encoded_size(&pool[1]),
        );
        let root = encoded_size(&cert("root"));
        let signatures = (leaf + ca) + (ca + root);
        let expected = ca * COST_IN_POOL + signatures * COST_OF_SIGNATURE;
        assert_eq!(two - one, expected);
    }

    /// The search does not go around in a loop up to the longest path.
    #[test]
    fn test_loop_ends_at_its_first_certificate() {
        let pool = [cert("loop-a"), cert("loop-b")];
        let (result, _) = search("loop-a-leaf-none", &pool, Work::new());
        assert_eq!(result.errors, [LOOP]);
    }
}
