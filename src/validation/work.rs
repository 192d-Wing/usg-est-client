// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 U.S. Federal Government (in countries where recognized)

//! The limits for one validation. The certificates can come from a peer, and a few of them
//! can ask for much work: the number of paths can grow exponentially, and every name is
//! compared with every name constraint.
//!
//! One unit of work stands for about one byte that is compared. What costs much more is
//! charged with a multiple, which comes from measurements, so units follow the time only
//! roughly. The charge comes before the work where the size is known before.
//!
//! # Security Controls
//!
//! **NIST SP 800-53 Rev 5:**
//! - SC-5: Denial-of-Service Protection (limited work for one validation)

use std::fmt;
use x509_cert::Certificate;

/// Signature checks of one validation.
const MAX_SIGNATURE_CHECKS: usize = 100;

/// Units of work of one validation. The slowest certificates that were found take about 0.2
/// seconds in a release build on a current computer. A path of four certificates of
/// 2 KB takes less than half a million. A leaf with 1000 host names below a CA with 500
/// constraints takes about 50 million.
pub(super) const MAX_WORK: usize = 64 * 1024 * 1024;

/// A limit of the validation is used up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LimitReached {
    SignatureChecks,
    Work,
}

impl fmt::Display for LimitReached {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Search for a certificate chain stopped ")?;
        match self {
            Self::SignatureChecks => write!(f, "after {MAX_SIGNATURE_CHECKS} signature checks"),
            Self::Work => f.write_str(
                "at the limit of its work: the certificates are too large or too many, or \
                 have too many names",
            ),
        }
    }
}

/// What is left for the rest of one validation.
#[derive(Debug)]
pub(super) struct Work {
    units: usize,
    signature_checks: usize,
}

impl Work {
    pub(super) fn new() -> Self {
        Self {
            units: MAX_WORK,
            signature_checks: MAX_SIGNATURE_CHECKS,
        }
    }

    /// Take `each` units `times` times. Once this fails, nothing is left.
    pub(super) fn charge(&mut self, each: usize, times: usize) -> Result<(), LimitReached> {
        let units = each.saturating_mul(times);
        let left = self.units.checked_sub(units);
        self.units = left.unwrap_or(0);
        left.map(|_| ()).ok_or(LimitReached::Work)
    }

    pub(super) fn count_signature_check(&mut self) -> Result<(), LimitReached> {
        let left = self.signature_checks.checked_sub(1);
        self.signature_checks = left.ok_or(LimitReached::SignatureChecks)?;
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn with_units(units: usize) -> Self {
        Self {
            units,
            ..Self::new()
        }
    }

    #[cfg(test)]
    pub(super) fn used(&self) -> usize {
        MAX_WORK.saturating_sub(self.units)
    }
}

/// The length of a certificate in DER, or the largest number if it cannot be encoded.
pub(super) fn encoded_size(cert: &Certificate) -> usize {
    use der::Encode;
    cert.encoded_len()
        .ok()
        .and_then(|length| usize::try_from(length).ok())
        .unwrap_or(usize::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_limits_are_exact() {
        let mut work = Work::with_units(10);
        assert_eq!(work.charge(3, 3), Ok(()));
        assert_eq!(work.charge(1, 1), Ok(()));
        assert_eq!(work.charge(0, 5), Ok(()));
        assert_eq!(work.charge(1, 1), Err(LimitReached::Work));

        let mut work = Work::new();
        for _ in 0..MAX_SIGNATURE_CHECKS {
            assert_eq!(work.count_signature_check(), Ok(()));
        }
        let end = work.count_signature_check();
        assert_eq!(end, Err(LimitReached::SignatureChecks));
    }

    /// Nothing smaller passes after a step that was too large, and nothing overflows.
    #[test]
    fn test_nothing_is_left_after_the_limit() {
        let mut work = Work::new();
        assert_eq!(work.charge(usize::MAX, 2), Err(LimitReached::Work));
        assert_eq!(work.charge(1, 1), Err(LimitReached::Work));

        // The product is a power of two that would wrap to zero.
        let half = 1 << (usize::BITS - 1);
        assert_eq!(Work::new().charge(half, 2), Err(LimitReached::Work));
    }
}
