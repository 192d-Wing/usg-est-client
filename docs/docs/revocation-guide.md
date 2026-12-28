# Certificate Revocation Guide

This comprehensive guide covers certificate revocation checking using the `usg-est-client` library's revocation subsystem.

## Table of Contents

1. [Overview](#overview)
2. [Quick Start](#quick-start)
3. [Architecture](#architecture)
4. [CRL (Certificate Revocation Lists)](#crl-certificate-revocation-lists)
5. [OCSP (Online Certificate Status Protocol)](#ocsp-online-certificate-status-protocol)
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

The `usg-est-client` library checks CRLs. Its OCSP support is **not complete**: an OCSP check ends as `Unknown`, so use CRLs (see [Implementation Status](revocation_status.md)).

### CRL (Certificate Revocation Lists)

- **Type**: Periodically updated list of revoked certificates
- **Distribution**: Downloaded via HTTP/HTTPS from distribution points
- **Caching**: Local caching with configurable TTL
- **Signature Verification**: RSA PKCS#1 v1.5 and ECDSA (P-256, P-384) with SHA-256/384/512
- **Limits**: See [CRL Limits](#crl-limits)
- **Best For**: Environments with predictable network access, batch processing

### OCSP (Online Certificate Status Protocol)

- **Type**: Real-time certificate status queries
- **Protocol**: RFC 6960
- **State**: Not complete in this library. Checks end as `Unknown`

### Checking Order

1. CRL, if enabled. `Revoked` ends the check
2. OCSP, if enabled. At present it adds nothing to the result
3. If the status is still unknown: `Unknown`, or an error with `fail_on_unknown`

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
        .enable_ocsp(false)  // Not complete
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
        RevocationStatus::Unknown => println!("Status unknown"),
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
│         ┌────────────┴────────────┐                 │
│         │                         │                 │
│    ┌────▼─────┐           ┌──────▼────┐           │
│    │   OCSP   │           │    CRL    │           │
│    │  Checker │           │  Checker  │           │
│    └────┬─────┘           └──────┬────┘           │
│         │                         │                 │
│    ┌────▼─────────────┐     ┌────▼─────────────┐ │
│    │ OCSP Request     │     │ CRL Download     │ │
│    │ OCSP Response    │     │ CRL Parse        │ │
│    │ Status Extract   │     │ CRL Verify       │ │
│    └──────────────────┘     │ Serial Lookup    │ │
│                              └──────────────────┘ │
└─────────────────────────────────────────────────────┘
```

### Key Components

1. **RevocationChecker**: Main entry point for revocation checking
2. **RevocationConfig**: Configuration for revocation behavior
3. **CRL Checker**: Downloads, caches, and validates CRLs
4. **OCSP Checker**: Builds requests and parses OCSP responses
5. **SimpleDerParser**: Custom ASN.1/DER parser for OCSP responses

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
3. Downloads CRL via HTTP/HTTPS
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
| Delta CRL or indirect CRL | Refused |
| No `nextUpdate`, expired, or not yet valid | Refused. No clock tolerance is applied |
| Unknown critical extension, in the list or in an entry | Refused |
| Issuer name not encoded exactly as in the certificate | Refused |
| Larger than 64 MiB | Refused |
| Entry with the reason `removeFromCRL` for this certificate | Neither `Revoked` nor `Valid` from this CRL |

After a refused CRL the next distribution point is tried. If none is left the status is
`Unknown`, or an error with `fail_on_unknown`. The reason is written to the log at level
`warn`; it is not in the result.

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

    // 2. Encode TBSCertList to DER: these are the signed bytes
    let tbs_der = crl.tbs_cert_list.to_der()?;

    // 3. The OID names the hash, and for ECDSA the key names the curve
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
    .ocsp_timeout(Duration::from_secs(30))  // Also the timeout of CRL downloads
    .build()
```

---

## OCSP (Online Certificate Status Protocol)

> **State:** OCSP support is not complete. A check ends as `Unknown`, also when the responder
> answers "good" or "revoked". This chapter describes the protocol and the existing parts.
> Use CRLs to decide about a certificate, and set `.enable_ocsp(false)`.

### How OCSP Works

1. **Certificate includes Authority Information Access** extension (OID 1.3.6.1.5.5.7.1.1)
2. Library extracts OCSP responder URL
3. Builds OCSP request with certificate identifier (CertID)
4. Sends HTTP POST to OCSP responder
5. Reads at most 100 KiB of the response; malformed or truncated responses are errors
6. Not complete: the certificate status of the response. The result is `Unknown`

### OCSP Request Structure

```rust
OCSPRequest ::= SEQUENCE {
    tbsRequest      TBSRequest,
    optionalSignature   [0] EXPLICIT Signature OPTIONAL
}

TBSRequest ::= SEQUENCE {
    version         [0] EXPLICIT Version DEFAULT v1,
    requestorName   [1] EXPLICIT GeneralName OPTIONAL,
    requestList     SEQUENCE OF Request
}

Request ::= SEQUENCE {
    reqCert         CertID
}

CertID ::= SEQUENCE {
    hashAlgorithm       AlgorithmIdentifier,  -- SHA-256
    issuerNameHash      OCTET STRING,          -- Hash of issuer DN
    issuerKeyHash       OCTET STRING,          -- Hash of issuer public key
    serialNumber        CertificateSerialNumber
}
```

### OCSP Response Parsing

OCSP responses have **5+ levels of nested ASN.1 structures**:

```
OCSPResponse
  └─ ResponseBytes
      └─ BasicOCSPResponse
          └─ ResponseData
              └─ SingleResponse
                  └─ CertStatus [0] [1] [2]
```

The library uses a **custom SimpleDerParser** for these structures:

```rust
// Simplified example
struct SimpleDerParser<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SimpleDerParser<'a> {
    fn expect_sequence(&mut self) -> Result<usize> {
        self.expect_tag(0x30)?;  // SEQUENCE tag
        self.read_length()
    }

    fn read_enumerated(&mut self) -> Result<u8> {
        self.expect_tag(0x0A)?;  // ENUMERATED tag
        let len = self.read_length()?;
        self.read_byte()
    }

    fn expect_context_constructed(&mut self, num: u8) -> Result<usize> {
        let tag = 0xA0 | num;  // Context-specific constructed
        self.expect_tag(tag)?;
        self.read_length()
    }
}
```

### OCSP Status Mapping

Context-specific tags indicate certificate status:

| Tag | Status | Meaning |
|-----|--------|---------|
| `[0]` | good | Certificate is valid (not revoked) |
| `[1]` | revoked | Certificate is revoked |
| `[2]` | unknown | Status cannot be determined |

### OCSP Response Codes

The library handles the RFC 6960 response status codes as follows. In `check_revocation` each error ends as `Unknown`:

| Code | Status | Handling |
|------|--------|----------|
| 0 | successful | Not complete, ends as `Unknown` |
| 1 | malformedRequest | Return error |
| 2 | internalError | Return error |
| 3 | tryLater | Return Unknown (soft-fail) |
| 5 | sigRequired | Return error |
| 6 | unauthorized | Return error |

### OCSP Configuration

```rust
RevocationConfig::builder()
    .enable_ocsp(true)
    .ocsp_timeout(Duration::from_secs(10))  // Request timeout
    .build()
```

---

## Configuration

### RevocationConfig Options

```rust
pub struct RevocationConfig {
    // CRL settings
    pub enable_crl: bool,
    pub crl_cache_duration: Duration,
    pub crl_cache_max_entries: usize,

    // OCSP settings
    pub enable_ocsp: bool,
    pub ocsp_timeout: Duration,  // Also the timeout of CRL downloads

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

    // OCSP settings
    .enable_ocsp(false)  // Not complete
    .ocsp_timeout(Duration::from_secs(10))  // Also the timeout of CRL downloads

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
- Refused CRLs and failed downloads are logged at level `warn`

```rust
let config = RevocationConfig::builder()
    .fail_on_unknown(false)
    .build();

// Always returns Ok with status
let result = checker.check_revocation(&cert, &issuer).await?;
match result.status {
    RevocationStatus::Unknown => {
        // Log warning but allow certificate
        warn!("Could not determine revocation status");
    },
    _ => {}
}
```

#### Check Order

CRLs are checked first, then OCSP if it is enabled. The order cannot be configured.

---

## Integration Patterns

### Pattern 1: DoD PKI with Revocation

```rust
use usg_est_client::dod::{DodPkiValidator, DodValidationOptions};
use usg_est_client::revocation::{RevocationChecker, RevocationConfig};

async fn validate_dod_cert(cert: &Certificate) -> Result<()> {
    // Load DoD root CAs
    let dod_roots = load_dod_root_certificates()?;

    // Configure revocation checking
    let revocation_config = RevocationConfig::builder()
        .enable_crl(true)
        .enable_ocsp(true)
        .fail_on_unknown(false)  // Soft-fail for availability
        .build();

    let revocation_checker = RevocationChecker::new(revocation_config);

    // Configure DoD validator
    let options = DodValidationOptions {
        check_revocation: true,
        ..Default::default()
    };

    let validator = DodPkiValidator::new(dod_roots, options);

    // Validate with revocation
    let intermediates = load_intermediate_certificates()?;
    let result = validator
        .validate_async(cert, &intermediates, Some(&revocation_checker))
        .await?;

    if !result.valid {
        return Err(EstError::CertificateValidation(
            "Certificate validation failed".into()
        ));
    }

    Ok(())
}
```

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
        .enable_ocsp(false)  // Not complete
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

### OCSP

OCSP support is not complete. `.enable_ocsp(false)` saves a request that cannot give an answer.

---

## Error Handling

### Results and Errors

`check_revocation` returns an error only with `fail_on_unknown(true)`, when the status could
not be determined. Otherwise a failed or refused CRL ends as `Unknown`. Why a CRL was refused
is in the log, not in `result.errors`.

```rust
match checker.check_revocation(&cert, &issuer).await {
    Ok(result) => match result.status {
        RevocationStatus::Valid => info!("Certificate is not revoked"),
        RevocationStatus::Revoked => {
            error!("Certificate is REVOKED!");
            return Err(EstError::operational("Certificate revoked"));
        }
        RevocationStatus::Unknown => {
            warn!("Revocation status unknown");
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

   The library does this automatically for CRLs. Do not rely on OCSP results: that support is
   not complete.

2. **Know Your CRLs**:

   Check whether each CA publishes a complete CRL, a partitioned one, or both, before you turn on
   `fail_on_unknown`. CRLs are signed, so plain HTTP distribution points are normal.

3. **Implement Timeouts**:

```rust
.ocsp_timeout(Duration::from_secs(30))  // OCSP requests and CRL downloads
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
   - Simulate OCSP/CRL unavailability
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

1. Look for `Failed to download/check CRL` in the log (level `warn`). It gives the reason,
   for example `CRL has expired` or `CRL has no nextUpdate`.
2. If nothing was refused, look for `Partitioned CRL` (level `debug`). The CA then publishes
   partitioned CRLs, and an unlisted certificate stays `Unknown`. Turn `fail_on_unknown` off
   and handle `Unknown` in your code.
3. Check the system clock for `CRL is not yet valid` and `CRL has expired`.
4. Raise `ocsp_timeout` if a large CRL does not arrive in time.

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
DEBUG Downloading CRL from: http://crl.example.com/ca.crl
DEBUG CRL ECDSA signature verified successfully
DEBUG Partitioned CRL from http://crl.example.com/part1.crl does not list the certificate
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
    pub enable_ocsp: bool,
    pub crl_cache_duration: Duration,
    pub crl_cache_max_entries: usize,
    pub ocsp_timeout: Duration,  // Also the timeout of CRL downloads
    pub fail_on_unknown: bool,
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
    pub ocsp_checked: bool,
    pub crl_status: Option<RevocationStatus>,
    pub ocsp_status: Option<RevocationStatus>,
    pub errors: Vec<String>,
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
- [RFC 6960](https://datatracker.ietf.org/doc/html/rfc6960) - Online Certificate Status Protocol (OCSP)
- [RFC 6961](https://datatracker.ietf.org/doc/html/rfc6961) - TLS Multiple Certificate Status Request Extension (OCSP Stapling)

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

**Last Updated**: 2026-12-27
**Revocation Implementation**: CRL with the [limits](#crl-limits) above; OCSP not complete
