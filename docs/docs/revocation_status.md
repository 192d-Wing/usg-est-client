# Certificate Revocation Implementation Status

This document describes the state of the CRL and OCSP support in `src/revocation.rs`. How to
use it is in the [revocation guide](revocation-guide.md).

## Executive Summary

- **CRL**: implemented for CRLs that the issuer of the certificate signed itself, with the
  [limits](#crl-limits) below.
- **OCSP**: not complete. A check ends as `Unknown`. Do not rely on it; use CRLs.

## Implementation Status

### CRL (Certificate Revocation List)

**Core Functionality:**

- CRL Distribution Points extension parsing (RFC 5280 OID 2.5.29.31)
- HTTP/HTTPS download with a timeout and a size limit of 64 MiB, counted while reading
- DER and PEM format
- Signature verification with the issuer's public key
- Checks of issuer name, `cRLSign`, dates and critical extensions before every use, from the
  network and from the cache
- Certificate serial number lookup
- Cache with two limits: `crl_cache_duration` and the `nextUpdate` of the CRL. An entry
  answers only for the issuer key that verified it. The oldest entry is removed first when
  `crl_cache_max_entries` is reached

**Supported signature algorithms:**

| Key | Hash | Notes |
| --- | --- | --- |
| RSA PKCS#1 v1.5 | SHA-256, SHA-384, SHA-512 | At least 1024 bits; at least 2048 bits with the `fips` feature |
| ECDSA P-256, P-384 | SHA-256, SHA-384, SHA-512 | All six combinations |

Every other algorithm is an error, RSA-PSS, Ed25519 and P-521 included. With the `fips`
feature the signature check runs in the AWS-LC FIPS module, otherwise in RustCrypto.

**API:**

```rust
let checker = RevocationChecker::new(RevocationConfig::default());
let result = checker.check_revocation(&cert, &issuer).await?;

match result.status {
    RevocationStatus::Valid => { /* a complete, current CRL does not list the certificate */ }
    RevocationStatus::Revoked => { /* certificate is revoked */ }
    RevocationStatus::Unknown => { /* no usable CRL answered for the certificate */ }
}
```

**Configuration Options:**

- `enable_crl`: Enable/disable CRL checking
- `crl_cache_duration`: How long to cache CRLs
- `crl_cache_max_entries`: Maximum number of cached CRLs
- `ocsp_timeout`: Timeout of OCSP requests, and also of CRL downloads (default 10 seconds)
- `fail_on_unknown`: Error instead of `Unknown` (default: off)

### CRL Limits

| CRL | Result |
| --- | --- |
| Partitioned (issuing distribution point) | A listed certificate is `Revoked`. For an unlisted one the next distribution point is tried; if none answers, `Unknown`, never `Valid` (RFC 5280 Section 5.2.5) |
| Delta CRL | Refused |
| Indirect CRL | Refused |
| Another critical extension, in the list or in an entry | Refused |
| No `nextUpdate`, expired, or not yet valid | Refused. No clock tolerance is applied |
| Issuer name differs from the issuer of the certificate | Refused. The names must be encoded identically |
| Issuer has a key usage extension without `cRLSign` | Refused |
| Larger than 64 MiB | Refused |
| Entry with the reason `removeFromCRL` for this certificate | Neither `Revoked` nor `Valid`; the next distribution point is tried |

A refused CRL is not used: the next distribution point is tried, and if none is left the
status is `Unknown`, or an error with `fail_on_unknown`. The reason is written to the log at
level `warn`.

### OCSP (Online Certificate Status Protocol)

**What exists:**

- Authority Information Access extension parsing and responder URL extraction
- Request encoding and HTTP POST
- A response limit of 100 KiB; malformed or truncated responses are errors
- Integration with the `RevocationChecker` API

**What is missing:** the processing of responses is not complete.

**Current behavior:** the check ends as `Unknown`. The result then depends on the CRL check
and on `fail_on_unknown`.

## Deployment Guidance

### Recommended Configuration

```rust
use usg_est_client::revocation::{RevocationChecker, RevocationConfig};
use std::time::Duration;

let config = RevocationConfig::builder()
    .enable_crl(true)
    .enable_ocsp(false)         // Not complete
    .crl_cache_duration(Duration::from_secs(3600))  // 1 hour
    .crl_cache_max_entries(20)  // Suits the number of CAs in use
    .fail_on_unknown(true)      // See below
    .build();

let checker = RevocationChecker::new(config);
```

**`fail_on_unknown`:** it is off by default, so a certificate whose status cannot be
determined passes unless your code handles `Unknown`.

- Turn it on if each CA in use publishes a complete CRL that this library can use.
- If a CA publishes only partitioned CRLs, it refuses every certificate that is not revoked.
  Then leave it off, still refuse `Revoked`, and decide in your code what `Unknown` means.

### Operation

- Log and alert on `Unknown`: an unreachable or refused CRL looks the same in the result.
- Keep the system clock correct.
- Raise `ocsp_timeout` if a large CRL does not arrive within 10 seconds.
- **Memory:** the cache limit counts entries, not bytes. With 64 MiB for each CRL, the
  default of 100 entries allows 6.4 GB of encoded CRLs in the worst case, and parsed CRLs
  take several times that (an estimate, not measured). Set a smaller number if memory is short.

## Testing Status

Unit tests in `src/revocation.rs`, with CRLs made by OpenSSL and a local HTTP server:

| Test | Covers |
| --- | --- |
| `test_crl_ecdsa_every_curve_and_hash`, `test_crl_ecdsa_refuses_tampering_and_wrong_key` | ECDSA signatures |
| `test_crl_signature_refuses_rsa_key_under_1024_bits` | RSA minimum |
| `test_good_crl_gives_a_status_and_is_cached`, `test_cache_answers_only_for_its_issuer_and_while_current` | Answers and cache |
| `test_crl_refused_after_valid_signature`, `test_crl_date_limits` | Refused CRLs |
| `test_partitioned_crl_answers`, `test_partitioned_crl_continues_with_next_distribution_point` | Partitioned CRLs |
| `test_download_refuses_crl_over_the_limit` | Size limit |

Not tested: CRLs of public CAs over the network.

## Future Enhancements

- Complete OCSP support
- Delta and indirect CRLs
- Report the reason why a CRL was refused in the result, not only in the log
