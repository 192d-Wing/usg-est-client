# Certificate Revocation Implementation Status

This document describes the state of the revocation checks in `src/revocation.rs`. How to
use them is in the [revocation guide](revocation-guide.md).

## Executive Summary

- **CRL**: implemented for CRLs that the issuer of the certificate signed itself, with the
  [limits](#crl-limits) below.
- **OCSP**: not supported. With `enable_ocsp(true)` every check is an error. Use CRLs.

## Implementation Status

### CRL (Certificate Revocation List)

**Core Functionality:**

- CRL Distribution Points extension parsing (RFC 5280 OID 2.5.29.31)
- HTTP/HTTPS download with a timeout and a size limit of 64 MiB, counted while reading, and with
  limits for the number of URLs, the redirects and the servers (see
  [Download Limits](revocation-guide.md#download-limits))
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
- `ocsp_timeout`: Timeout for each CRL download, redirects included (default 10 seconds). The name is
  historical
- `fail_on_unknown`: Error instead of `Unknown` (default: off)
- `allowed_hosts`: The only hosts that CRLs are downloaded from (default: no list, but no loopback
  or link-local address)
- `enable_ocsp`: Not supported (default: off). With `true` every check is an error

### CRL Limits

| CRL | Result |
| --- | --- |
| Partitioned (issuing distribution point) | A listed certificate is `Revoked`. For an unlisted one the next distribution point is tried; if none answers, `Unknown`, never `Valid` (RFC 5280 Section 5.2.5) |
| Delta CRL | Refused |
| From a distribution point with `reasons` | The same as for a partitioned CRL |
| Indirect CRL | Refused |
| For attribute certificates only | Refused |
| Another critical extension, in the list or in an entry | Refused |
| No `nextUpdate`, expired, or not yet valid | Refused. No clock tolerance is applied |
| Issuer name differs from the issuer of the certificate | Refused. ASCII names match without regard to case, spaces and string type, other names only byte for byte |
| Signature algorithm outside the signed part differs from the one inside | Refused |
| Issuer has a key usage extension without `cRLSign` | Refused |
| Larger than 64 MiB | Refused |
| Entry with the reason `removeFromCRL` for this certificate | Neither `Revoked` nor `Valid`; the next distribution point is tried |

A refused CRL is not used: the next distribution point is tried, and if none is left the
status is `Unknown`, or an error with `fail_on_unknown`. The reasons are in
`RevocationCheckResult::errors` and in the text of that error.

### OCSP (Online Certificate Status Protocol)

Not supported. The library sends no OCSP request. `enable_ocsp` is off by default, and with `true`
`check_revocation` returns an error. A certificate that names only an OCSP responder has the
status `Unknown`.

## Deployment Guidance

### Recommended Configuration

```rust
use usg_est_client::revocation::{RevocationChecker, RevocationConfig};
use std::time::Duration;

let config = RevocationConfig::builder()
    .enable_crl(true)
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

- Validate a certificate before you check its revocation: the checker does not do that.
- Log `result.errors` and alert on `Unknown`: an unreachable and a refused CRL have the same status.
- Set `allowed_hosts` if the machine must not reach other servers in its network.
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
| `test_number_of_urls_is_limited`, `test_number_of_redirects`, `test_time_limit_includes_redirects` | Number of URLs, redirects, timeout |
| `test_refused_addresses`, `test_resolved_addresses`, `test_redirect_targets`, `test_servers_on_this_machine_need_the_list`, `test_invalid_allowed_host_is_an_error` | Refused addresses and `allowed_hosts` |
| `test_https_crl_server_needs_tls13` | TLS 1.3 |
| `test_reasons_for_each_distribution_point`, `test_reasons_without_a_download` | Reasons in the result and in the error |
| `test_crl_for_other_kinds_of_certificates`, `test_distribution_point_for_some_reasons_cannot_give_valid` | Attribute certificates, distribution points with `reasons` |
| `test_crl_issuer_name_in_another_encoding`, `test_crl_signature_algorithm_is_the_same_inside_and_outside`, `test_crl_key_type_has_to_fit_the_signature_algorithm` | Issuer name, signature algorithm, key type |
| `test_no_ocsp_request` | `enable_ocsp` is an error |

Some of these tests are in `src/revocation/fetch.rs`. Not tested: CRLs of public CAs over the network,
and an HTTP proxy.

## Future Enhancements

- OCSP support
- Delta and indirect CRLs
