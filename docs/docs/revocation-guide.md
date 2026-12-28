# Certificate Revocation Guide

This comprehensive guide covers certificate revocation checking using the `usg-est-client` library's revocation subsystem.

## Table of Contents

1. [Overview](#overview)
2. [Quick Start](#quick-start)
3. [Architecture](#architecture)
4. [CRL (Certificate Revocation Lists)](#crl-certificate-revocation-lists)
5. [OCSP](#ocsp)
6. [Configuration](#configuration)
7. [Integration Patterns](#integration-patterns)
8. [Performance Optimization](#performance-optimization)
9. [Error Handling](#error-handling)
10. [Best Practices](#best-practices)
11. [Troubleshooting](#troubleshooting)
12. [API Reference](#api-reference)

---

## Overview

Certificate revocation is the mechanism by which certificates can be invalidated before their natural expiration date. This is critical for security when:

- A private key is compromised
- A certificate is issued in error
- An entity's privileges change
- A CA is compromised

The `usg-est-client` library checks CRLs. OCSP is **not supported** (see [Implementation Status](revocation_status.md)).

**Validate the certificate first**, for example with `CertificateValidator`. `RevocationChecker` verifies neither the certificate nor its issuer: it takes the CRL URLs from the certificate, and the key that has to sign the CRL from the issuer.

The check runs only where your code calls it. The TLS connections of the library, `EstClient` and `est-enroll` do not check revocation, and `ValidationConfig::check_revocation` only adds a warning.

### CRL (Certificate Revocation Lists)

- **Type**: Periodically updated list of revoked certificates
- **Distribution**: Downloaded via HTTP/HTTPS from distribution points
- **Caching**: Local caching with configurable TTL
- **Signature Verification**: RSA PKCS#1 v1.5 and ECDSA (P-256, P-384) with SHA-256/384/512
- **Limits**: See [CRL Limits](#crl-limits) and [Download Limits](#download-limits)
- **Best For**: Environments with predictable network access, batch processing

### Checking Order

1. The CRL URLs, in the order of the certificate. The first CRL with an answer ends the check
2. If no CRL has an answer: `Unknown`, or an error with `fail_on_unknown`

---

## Quick Start

### Basic Usage

```rust
use usg_est_client::revocation::{RevocationChecker, RevocationConfig};
use std::time::Duration;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Configure revocation checker
    let config = RevocationConfig::builder()
        .enable_crl(true)
        .crl_cache_duration(Duration::from_secs(3600))  // 1 hour
        .build();

    let checker = RevocationChecker::new(config);

    // Load certificates
    let cert = load_certificate("end_entity.pem")?;
    let issuer = load_certificate("ca.pem")?;

    // Check revocation status
    let result = checker.check_revocation(&cert, &issuer).await?;

    match result.status {
        RevocationStatus::Valid => println!("Certificate is valid"),
        RevocationStatus::Revoked => println!("Certificate is REVOKED!"),
        RevocationStatus::Unknown => println!("Status unknown: {}", result.errors.join("; ")),
    }

    Ok(())
}
```

### Enable Revocation Feature

Add to your `Cargo.toml`:

```toml
[dependencies]
usg-est-client = { version = "2.2", features = ["revocation"] }
```

---

## Architecture

### Component Overview

```
┌─────────────────────────────────────────────────────┐
│              RevocationChecker                       │
│  ┌───────────────────────────────────────────────┐ │
│  │         check_revocation(cert, issuer)         │ │
│  └───────────────────┬───────────────────────────┘ │
│                      │                               │
│            ┌─────────▼────────┐                      │
│            │ CRL Cache        │                      │
│            │ CRL Download     │                      │
│            │ CRL Parse        │                      │
│            │ CRL Verify       │                      │
│            │ Serial Lookup    │                      │
│            └──────────────────┘                      │
└─────────────────────────────────────────────────────┘
```

### Key Components

1. **RevocationChecker**: Main entry point for revocation checking
2. **RevocationConfig**: Configuration for revocation behavior
3. **CRL Checker**: Downloads, caches, and validates CRLs

### Data Flow

```
Certificate → Extract CRL URLs → Cache or Download → Verify Signature
            → Check Issuer, Dates, Extensions → Lookup Serial → Status
                                                             ↓
                          (not listed on a partitioned CRL, or CRL refused) → Next URL
```

---

## CRL (Certificate Revocation Lists)

### How CRL Works

1. **Certificate includes CRL Distribution Point** extension (OID 2.5.29.31)
2. Library extracts CRL URLs from the certificate
3. Downloads CRL via HTTP/HTTPS, within the [download limits](#download-limits)
4. Verifies CRL signature using issuer's public key
5. Checks issuer name, `cRLSign`, `thisUpdate`, `nextUpdate` and critical extensions
6. Looks up certificate serial number in the revocation list
7. Caches CRL for future checks. Step 5 is repeated each time the cached CRL is used
8. Returns the status, or tries the next distribution point if the CRL gives no answer

### CRL Limits

| CRL | Result |
|-----|--------|
| Complete, current, from the issuer of the certificate | Listed: `Revoked`. Not listed: `Valid` |
| Partitioned (has an issuing distribution point) | Listed: `Revoked`. Not listed: next distribution point, else `Unknown`. Never `Valid` |
| From a distribution point with `reasons` | The same as for a partitioned CRL |
| Delta CRL or indirect CRL | Refused |
| For attribute certificates only | Refused |
| No `nextUpdate`, expired, or not yet valid | Refused. No clock tolerance is applied |
| Unknown critical extension, in the list or in an entry | Refused |
| Issuer name differs from that in the certificate | Refused. ASCII names match without regard to case, spaces and string type. Names with other characters are compared byte for byte |
| Issuer has a key usage extension without `cRLSign` | Refused |
| Signature algorithm outside the signed part differs from the one inside | Refused |
| Larger than 64 MiB | Refused |
| Entry with the reason `removeFromCRL` for this certificate | Neither `Revoked` nor `Valid` from this CRL |

After a refused CRL the next distribution point is tried. If none is left the status is
`Unknown`, or an error with `fail_on_unknown`. `result.errors` has the reason for each
distribution point without an answer, also if a later one has an answer. The error of
`fail_on_unknown` contains these reasons.

### Download Limits

The issuer of a certificate chooses its CRL URLs. So for each certificate:

| Limit | Value |
|-------|-------|
| Different `http` and `https` URLs that are tried | 8. More are left out, which is in `result.errors`. Other schemes, such as `ldap`, are skipped |
| Redirects for each URL | 3, and none from `https` to `http` |
| Time for each URL, with redirects and the whole body | `ocsp_timeout`, 10 seconds by default |
| Size of a CRL | 64 MiB |
| TLS of `https` servers | TLS 1.3. Plain `http` works, because CRLs are signed |
| URL with a user name or password | Refused |
| Loopback, link-local, multicast, broadcast and unspecified addresses, and host names that have only such addresses | Refused |
| **Private addresses** (RFC 1918, `fc00::/7`) | **Allowed**, because internal PKIs use them |

`allowed_hosts` replaces the rule for addresses with a list. Then CRLs come only from these hosts, at
any address:

```rust
let config = RevocationConfig::builder()
    .allowed_hosts(["crl.example.mil", "10.0.0.5"])
    .build();
```

- An entry is a host name or an IP address, without scheme and port. Redirects need an entry for
  each host. An empty list refuses every download.
- Set a list to use a CRL server on the same machine, or to keep downloads away from other servers
  in a private network.
- An entry that is no host makes every check with CRLs an error, also without `fail_on_unknown`.
- **HTTP proxy.** If the environment sets a proxy, the proxy resolves the host names, so only
  addresses that are written in a URL are checked. A list is the better protection there. Without a
  list, set a proxy on this machine by its address, not as `localhost`.

**Partitioned CRLs.** Some CAs, public ones among them, split their CRL into parts and mark
each part with an issuing distribution point. The library does not work out which
certificates a part covers. It therefore reports a listed certificate as `Revoked`, and does
not take an unlisted one as valid (RFC 5280 Section 5.2.5). To see whether a CRL is
partitioned:

```bash
openssl crl -in crl.der -inform DER -noout -text | grep -A3 "Issuing Distribution Point"
```

### CRL Structure

```
CertificateList ::= SEQUENCE {
    tbsCertList          TBSCertList,        -- "To Be Signed" CRL
    signatureAlgorithm   AlgorithmIdentifier,
    signatureValue       BIT STRING
}

TBSCertList ::= SEQUENCE {
    version              Version OPTIONAL,
    signature            AlgorithmIdentifier,
    issuer               Name,
    thisUpdate           Time,
    nextUpdate           Time OPTIONAL,
    revokedCertificates  SEQUENCE OF SEQUENCE {
        userCertificate    CertificateSerialNumber,
        revocationDate     Time,
        crlEntryExtensions Extensions OPTIONAL
    } OPTIONAL
}
```

### CRL Signature Verification

The library verifies the signature of every CRL before it is used:

#### Supported Algorithms

| Algorithm | Hash Functions | Status |
|-----------|---------------|---------|
| RSA PKCS#1 v1.5, 1024 bits or more (2048 with `fips`) | SHA-256, SHA-384, SHA-512 | ✅ Supported |
| ECDSA on P-256 or P-384 | SHA-256, SHA-384, SHA-512 | ✅ Supported |
| RSA PSS | SHA-256, SHA-384, SHA-512 | ⚠️ Not yet supported |
| Ed25519 | N/A | ⚠️ Not yet supported |

#### Verification Process

```rust
// Internal implementation (simplified)
fn verify_crl_signature(crl: &CertificateList, issuer: &Certificate) -> Result<()> {
    // 1. The issuer's public key
    let spki = issuer.tbs_certificate().subject_public_key_info();

    // 2. The algorithm outside the signed part must be the signed one
    if crl.signature_algorithm != crl.tbs_cert_list.signature {
        return Err(/* algorithms differ */);
    }

    // 3. Encode TBSCertList to DER: these are the signed bytes
    let tbs_der = crl.tbs_cert_list.to_der()?;

    // 4. The OID names the hash. An RSA key must have the type rsaEncryption, and an ECDSA
    //    key names the curve
    match crl.signature_algorithm.oid {
        RSA_SHA256 | RSA_SHA384 | RSA_SHA512 => verify_rsa(&tbs_der, &crl.signature, spki),
        ECDSA_SHA256 | ECDSA_SHA384 | ECDSA_SHA512 => verify_ecdsa(&tbs_der, &crl.signature, spki),
        _ => Err(/* unsupported algorithm */),
    }
}
```

### CRL Caching

Efficient caching is critical for CRL performance:

```rust
let config = RevocationConfig::builder()
    .crl_cache_duration(Duration::from_secs(3600))  // TTL: 1 hour
    .crl_cache_max_entries(100)                     // Max cached CRLs
    .build();
```

**Cache Behavior**:

- CRLs are cached by URL (distribution point). An entry answers only for the issuer key that verified it
- Cache entries expire based on `crl_cache_duration`
- Cache also respects CRL's `nextUpdate` field (whichever is sooner)
- Partitioned CRLs are cached like others
- The oldest entry is removed when `crl_cache_max_entries` is reached
- The limit counts entries, not bytes: with up to 64 MiB for each CRL, the default of 100 allows 6.4 GB of encoded CRLs in the worst case, and more once parsed
- Thread-safe with async locking

**Manual Cache Management**:

```rust
// Clear entire cache
checker.clear_cache().await;
```

### CRL Configuration

```rust
RevocationConfig::builder()
    .enable_crl(true)
    .crl_cache_duration(Duration::from_secs(3600))
    .crl_cache_max_entries(100)
    .ocsp_timeout(Duration::from_secs(30))  // Timeout for each CRL download
    .build()
```

---

## OCSP

OCSP (RFC 6960) is **not supported**, and the library sends no OCSP request.

- `enable_ocsp` is false by default. With `true` every check returns an error, before any request.
  Remove `enable_ocsp(true)` from code that was written for an earlier version.
- A certificate that names only an OCSP responder has the status `Unknown`.
- `ocsp_checked` is always false, and `ocsp_status` always `None`.
- `ocsp_timeout` keeps its name, and is the timeout for each CRL download.

---

## Configuration

### RevocationConfig Options

```rust
pub struct RevocationConfig {
    // CRL settings
    pub enable_crl: bool,
    pub crl_cache_duration: Duration,
    pub crl_cache_max_entries: usize,

    pub ocsp_timeout: Duration,  // Timeout for each CRL download; the name is historical
    pub allowed_hosts: Option<Vec<String>>,  // The only CRL servers, or None

    // Not supported: with true every check is an error
    pub enable_ocsp: bool,

    // Policy settings
    pub fail_on_unknown: bool,  // Hard-fail vs soft-fail
}
```

### Builder Pattern

```rust
let config = RevocationConfig::builder()
    // CRL settings
    .enable_crl(true)
    .crl_cache_duration(Duration::from_secs(3600))
    .crl_cache_max_entries(100)
    .ocsp_timeout(Duration::from_secs(10))  // Timeout for each CRL download

    // Policy
    .fail_on_unknown(false)  // Soft-fail mode (default)

    .build();
```

### Policy Decisions

#### Hard-Fail vs Soft-Fail

**Hard-Fail** (`fail_on_unknown = true`):

- Rejects certificates if revocation status cannot be determined
- Also rejects them if the CRL server is down or its CRL is refused
- Suits CAs that publish a complete CRL. **If a CA publishes only partitioned CRLs, every
  certificate that is not revoked is rejected**, because its status stays `Unknown`

```rust
let config = RevocationConfig::builder()
    .fail_on_unknown(true)
    .build();

// If revocation check fails, returns error
match checker.check_revocation(&cert, &issuer).await {
    Ok(result) => {
        // Status is definitively Valid or Revoked
    },
    Err(e) => {
        // Could not determine status - treat as security failure
    }
}
```

**Soft-Fail** (`fail_on_unknown = false`):

- Returns `Unknown` if revocation status cannot be determined. Your code decides what that
  means; code that only looks for `Revoked` accepts the certificate
- Better availability, and the only usable mode with CAs that publish only partitioned CRLs
- `result.errors` says why there is no answer. Refused CRLs and failed downloads are also logged at
  level `warn`

```rust
let config = RevocationConfig::builder()
    .fail_on_unknown(false)
    .build();

// An error here means that the configuration cannot be used
let result = checker.check_revocation(&cert, &issuer).await?;
match result.status {
    RevocationStatus::Unknown => {
        // Log warning but allow certificate
        warn!("Could not determine revocation status: {}", result.errors.join("; "));
    },
    _ => {}
}
```

#### Check Order

The CRL URLs are tried in the order of the certificate. The order cannot be configured.

---

## Integration Patterns

### Pattern 1: DoD PKI with Revocation

Needs the features `dod-pki` and `revocation`.

```rust
use usg_est_client::dod::{DodChainValidator, ValidationOptions};
use usg_est_client::revocation::{RevocationChecker, RevocationConfig};

async fn validate_dod_cert(cert: &Certificate, intermediates: &[Certificate]) -> Result<()> {
    // Configure revocation checking
    let revocation_config = RevocationConfig::builder()
        .enable_crl(true)
        .build();

    let revocation_checker = RevocationChecker::new(revocation_config);

    // Configure DoD validator. DoD Root CA 3 to 6 are embedded.
    let options = ValidationOptions::builder()
        .check_revocation(true)
        .fail_on_unknown_revocation(true)  // false: only a warning in the result
        .build();

    let validator = DodChainValidator::with_options(options)?;

    // Validate with revocation. An error if any check fails.
    let result = validator
        .validate_async(cert, intermediates, Some(&revocation_checker))
        .await?;

    for warning in &result.warnings {
        warn!("DoD chain validation: {}", warning);
    }

    Ok(())
}
```

The checker asks for the CRL of every certificate below the trust anchor. In the worst case, if
no server answers, the downloads take about 12 minutes with the defaults: 9 certificates, 8 CRL
addresses each, 10 seconds per download. A lower `ocsp_timeout` shortens each download. What the
validator checks, and which policies count, is in the
[security guide](security.md#example-4-dod-pki-validation-with-revocation).

### Pattern 2: Batch Certificate Validation

```rust
async fn validate_certificate_batch(
    certificates: Vec<(Certificate, Certificate)>
) -> Vec<Result<RevocationStatus>> {
    let config = RevocationConfig::builder()
        .enable_crl(true)
        .crl_cache_duration(Duration::from_secs(3600))
        .build();

    let checker = RevocationChecker::new(config);

    let mut results = Vec::new();

    for (cert, issuer) in certificates {
        let result = checker.check_revocation(&cert, &issuer).await;
        results.push(result.map(|r| r.status));
    }

    results
}
```

### Pattern 3: Periodic Monitoring

```rust
use tokio::time::{interval, Duration};

async fn monitor_certificate_revocation(
    cert: Certificate,
    issuer: Certificate,
) {
    let config = RevocationConfig::builder()
        .enable_crl(true)
        .build();

    let checker = RevocationChecker::new(config);
    let mut check_interval = interval(Duration::from_hours(1));

    loop {
        check_interval.tick().await;

        match checker.check_revocation(&cert, &issuer).await {
            Ok(result) if result.status == RevocationStatus::Revoked => {
                error!("Certificate has been REVOKED!");
                // Trigger alert, disable service, etc.
                break;
            },
            Ok(result) => {
                info!("Certificate status: {:?}", result.status);
            },
            Err(e) => {
                warn!("Revocation check failed: {}", e);
            }
        }
    }
}
```

### Pattern 4: Decide About Unknown

```rust
/// Hard-fail for CAs with a complete CRL, a decision of your own for the others.
async fn is_acceptable(
    checker: &RevocationChecker,  // fail_on_unknown(false)
    cert: &Certificate,
    issuer: &Certificate,
    issuer_has_complete_crl: bool,
) -> Result<bool> {
    match checker.check_revocation(cert, issuer).await?.status {
        RevocationStatus::Valid => Ok(true),
        RevocationStatus::Revoked => Ok(false),
        RevocationStatus::Unknown => {
            warn!("Revocation status unknown");
            Ok(!issuer_has_complete_crl)
        }
    }
}
```

---

## Performance Optimization

### CRL Optimization

1. **Cache Tuning**:

```rust
// Longer cache for stable CAs
.crl_cache_duration(Duration::from_secs(7200))  // 2 hours

// Larger cache for many CAs
.crl_cache_max_entries(500)
```

2. **Parallel Checks**:

```rust
use futures::future::join_all;

async fn check_multiple_parallel(
    certs: Vec<(Certificate, Certificate)>
) -> Vec<Result<RevocationStatus>> {
    let checker = Arc::new(RevocationChecker::new(config));

    let futures = certs.into_iter().map(|(cert, issuer)| {
        let checker = Arc::clone(&checker);
        async move {
            checker.check_revocation(&cert, &issuer)
                .await
                .map(|r| r.status)
        }
    });

    join_all(futures).await
}
```

3. **Pre-warm Cache**:

```rust
// Pre-download common CRLs
async fn prewarm_crl_cache(checker: &RevocationChecker) {
    let common_certs = load_common_certificates();

    for (cert, issuer) in common_certs {
        let _ = checker.check_revocation(&cert, &issuer).await;
    }
}
```

---

## Error Handling

### Results and Errors

`check_revocation` returns an error

- with `fail_on_unknown(true)`, if the status could not be determined. The error has the reasons
- if `enable_ocsp` is set, because OCSP is not supported
- if CRLs are enabled and cannot be downloaded at all: an entry of `allowed_hosts` is no host, or,
  with the `fips` feature, the TLS provider of the process is not in FIPS mode

Otherwise a failed or refused CRL ends as `Unknown`, and `result.errors` has the reasons. It is never
empty if the status is `Unknown`.

```rust
match checker.check_revocation(&cert, &issuer).await {
    Ok(result) => match result.status {
        RevocationStatus::Valid => info!("Certificate is not revoked"),
        RevocationStatus::Revoked => {
            error!("Certificate is REVOKED!");
            return Err(EstError::operational("Certificate revoked"));
        }
        RevocationStatus::Unknown => {
            warn!("Revocation status unknown: {}", result.errors.join("; "));
            // Decide based on policy
        }
    },
    Err(e) => {
        error!("Revocation status could not be determined: {}", e);
        return Err(e);
    }
}
```

### Retry Logic

```rust
async fn check_with_retry(
    cert: &Certificate,
    issuer: &Certificate,
    max_retries: u32,
) -> Result<RevocationStatus> {
    let checker = RevocationChecker::new(config);

    for attempt in 0..max_retries {
        match checker.check_revocation(cert, issuer).await {
            Ok(result) => return Ok(result.status),
            Err(e) if e.is_retryable() => {
                warn!("Retry {} of {}: {}", attempt + 1, max_retries, e);
                tokio::time::sleep(Duration::from_secs(2u64.pow(attempt))).await;
            },
            Err(e) => return Err(e),
        }
    }

    Err(EstError::Operational("Max retries exceeded".into()))
}
```

---

## Best Practices

### Security Best Practices

1. **Always Verify Signatures**:

   The library does this automatically for CRLs. The certificate and its issuer are for you to
   validate, before the revocation check.

2. **Know Your CRLs**:

   Check whether each CA publishes a complete CRL, a partitioned one, or both, before you turn on
   `fail_on_unknown`. CRLs are signed, so plain HTTP distribution points are normal.

3. **Implement Timeouts**:

```rust
.ocsp_timeout(Duration::from_secs(30))  // Each CRL download; a certificate can have up to 8
```

4. **Monitor Revocation Failures**:

```rust
if let Err(e) = checker.check_revocation(&cert, &issuer).await {
    metrics.increment("revocation_check_failures");
    log_security_event("revocation_check_failed", &e);
}
```

5. **Hard-Fail for High-Security Environments**:

```rust
let config = RevocationConfig::builder()
    .fail_on_unknown(true)  // Reject unknown status
    .build();
```

   This needs CAs with a complete CRL, see [Hard-Fail vs Soft-Fail](#hard-fail-vs-soft-fail).

### Performance Best Practices

1. **Cache Aggressively**:

```rust
.crl_cache_duration(Duration::from_secs(3600))
```

2. **Parallelize Batch Checks**:

   Use `join_all` or similar for concurrent checking.

3. **Pre-warm Critical CRLs**:

   Download and cache CRLs for frequently validated certificates.

### Operational Best Practices

1. **Monitor Metrics**:

```rust
metrics.increment("revocation_checks_total");
metrics.increment(format!("revocation_status_{}", status));
metrics.gauge("revocation_check_duration_ms", duration.as_millis());
```

2. **Alert on Anomalies**:
   - Sudden increase in revoked certificates
   - High failure rate
   - Slow response times

3. **Regular Testing**:
   - Test with known-revoked certificates
   - Simulate CRL unavailability
   - Verify fallback logic

4. **Documentation**:
   - Document your revocation policy
   - Document escalation procedures for revoked certificates
   - Document fallback behavior

---

## Troubleshooting

### Common Issues

#### Issue: "Certificate revocation status could not be determined"

**Symptoms**: An error with `fail_on_unknown(true)`, or status `Unknown` without it

**Solutions**:

1. Read the reasons in the error text or in `result.errors`, for example `CRL has expired` or
   `CRL has no nextUpdate`.
2. `partitioned, and does not list the certificate`: the CA publishes partitioned CRLs, and an
   unlisted certificate stays `Unknown`. Turn `fail_on_unknown` off and handle `Unknown` in your
   code.
3. `CRL is not yet valid` or `CRL has expired`: check the system clock.
4. `host ... is not allowed` or `host has only addresses that are not allowed`: the CRL server has a
   loopback or link-local address. Name it in `allowed_hosts` if that is intended.
5. A TLS error from an `https` server: the server needs TLS 1.3.
6. Raise `ocsp_timeout` if a large CRL does not arrive in time.

#### Issue: "OCSP is not supported, and enable_ocsp is set"

**Solution**: Remove `enable_ocsp(true)` from the configuration. The library checks CRLs only.

#### Issue: "CRL signature verification failed"

**Symptoms**: Error message about invalid CRL signature

**Solutions**:

1. Verify issuer certificate is correct:

```bash
openssl crl -in crl.der -inform DER -noout -issuer
```

2. Check CRL signature algorithm is supported:

```bash
openssl crl -in crl.der -inform DER -noout -text | grep "Signature Algorithm"
```

3. Ensure you're using the correct issuer certificate (not end-entity).

#### Issue: "Certificate serial number not found in CRL"

**Symptoms**: Status is `Valid` or `Unknown` when it should be `Revoked`

**Solutions**:

1. Check if CRL is current:

```bash
openssl crl -in crl.der -inform DER -noout -nextupdate
```

2. Download latest CRL:

```rust
checker.clear_cache().await;  // Force re-download
```

3. Verify certificate serial number:

```bash
openssl x509 -in cert.pem -noout -serial
```

#### Issue: "Memory usage growing with CRL cache"

**Symptoms**: High memory consumption over time

**Solutions**:

1. Limit cache size:

```rust
.crl_cache_max_entries(50)  // Reduce from default
```

2. Reduce cache duration:

```rust
.crl_cache_duration(Duration::from_secs(1800))  // 30 minutes
```

3. Periodically clear cache:

```rust
tokio::spawn(async move {
    let mut interval = tokio::time::interval(Duration::from_hours(6));
    loop {
        interval.tick().await;
        checker.clear_cache().await;
    }
});
```

### Debug Logging

Enable debug logging to troubleshoot issues:

```rust
use tracing_subscriber;

tracing_subscriber::fmt()
    .with_max_level(tracing::Level::DEBUG)
    .init();
```

Look for these log messages:

```
DEBUG Performing CRL check
DEBUG Fetching CRL from http://crl.example.com/ca.crl
DEBUG CRL ECDSA signature verified successfully
WARN  Failed to download/check CRL from http://crl.example.com/ca.crl: ...
INFO  CRL check result: Valid
```

---

## API Reference

### RevocationChecker

```rust
pub struct RevocationChecker {
    config: RevocationConfig,
    // ... internal fields
}

impl RevocationChecker {
    pub fn new(config: RevocationConfig) -> Self;

    pub async fn check_revocation(
        &self,
        cert: &Certificate,
        issuer: &Certificate,
    ) -> Result<RevocationCheckResult>;

    pub async fn clear_cache(&self);
}
```

### RevocationConfig

```rust
pub struct RevocationConfig {
    pub enable_crl: bool,
    pub enable_ocsp: bool,       // Not supported: true is an error
    pub crl_cache_duration: Duration,
    pub crl_cache_max_entries: usize,
    pub ocsp_timeout: Duration,  // Timeout for each CRL download
    pub fail_on_unknown: bool,   // Off by default
    pub allowed_hosts: Option<Vec<String>>,
}

impl RevocationConfig {
    pub fn builder() -> RevocationConfigBuilder;
}
```

### RevocationCheckResult

```rust
pub struct RevocationCheckResult {
    pub status: RevocationStatus,
    pub crl_checked: bool,
    pub ocsp_checked: bool,                     // Always false
    pub crl_status: Option<RevocationStatus>,
    pub ocsp_status: Option<RevocationStatus>,  // Always None
    pub errors: Vec<String>,                    // Why distribution points gave no answer
}
```

### RevocationStatus

```rust
pub enum RevocationStatus {
    Valid,    // A complete, current CRL does not list the certificate
    Revoked,  // Certificate is revoked
    Unknown,  // Status could not be determined
}
```

---

## Appendix

### RFC References

- [RFC 5280](https://datatracker.ietf.org/doc/html/rfc5280) - X.509 PKI Certificate and CRL Profile
- [RFC 6960](https://datatracker.ietf.org/doc/html/rfc6960) - Online Certificate Status Protocol (OCSP), not supported

### Glossary

- **CRL**: Certificate Revocation List
- **OCSP**: Online Certificate Status Protocol
- **DER**: Distinguished Encoding Rules (binary ASN.1 encoding)
- **PEM**: Privacy-Enhanced Mail (base64-encoded DER)
- **ASN.1**: Abstract Syntax Notation One (data structure language)
- **TTL**: Time To Live (cache duration)
- **SPKI**: Subject Public Key Info
- **OID**: Object Identifier

### Related Documentation

- [Security Considerations](security.md) - Full security guide including revocation
- [DoD PKI Integration](dod-pki.md) - DoD-specific revocation requirements
- [API Reference (docs.rs)](https://docs.rs/usg-est-client) - Complete API documentation
- [Examples](examples.md) - Additional code examples

---

**Last Updated**: 2026-12-28
**Revocation Implementation**: CRL with the [limits](#crl-limits) above; OCSP not supported
