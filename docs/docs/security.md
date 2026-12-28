# Security Considerations

This document outlines security considerations when using the EST client library.

## Overview

EST (Enrollment over Secure Transport) is designed to provide secure certificate enrollment. However, proper configuration and usage are essential to maintain security.

---

## TLS Requirements

### TLS Version

RFC 7030 requires TLS 1.1 or later. `EstClient` and `build_rustls_config()` are stricter
and offer TLS 1.3 only. An EST server that supports nothing newer than TLS 1.2 is refused
in the handshake, and no setting allows an older version.

### Certificate Validation

**Always validate the EST server's certificate in production:**

✅ **Secure:**
```rust
// Use WebPKI roots
let config = EstClientConfig::builder()
    .server_url("https://est.example.com")?
    .build()?;

// Or explicit trust anchors
let ca_cert = std::fs::read("ca.pem")?;
let config = EstClientConfig::builder()
    .server_url("https://est.example.com")?
    .trust_explicit(vec![ca_cert])
    .build()?;
```

❌ **Insecure:**
```rust
// NEVER use in production!
let config = EstClientConfig::builder()
    .server_url("https://est.example.com")?
    .trust_any_insecure()
    .build()?;
```

### Hostname Verification

The library automatically verifies that the server's certificate matches the hostname in the URL. This prevents man-in-the-middle attacks.

---

## Authentication

### TLS Client Certificate Authentication

**Preferred method** for EST re-enrollment:

```rust
let config = EstClientConfig::builder()
    .server_url("https://est.example.com")?
    .client_identity(ClientIdentity::new(cert_pem, key_pem))
    .build()?;
```

**Security considerations:**
- Protects private key in transit (only certificate is sent)
- Provides mutual authentication
- Required for re-enrollment operations

**Private Key Protection:**
```rust
// ✅ Load from secure storage with proper permissions
let key_pem = std::fs::read("/etc/pki/private/key.pem")?;

// ❌ Don't hardcode private keys
const KEY: &str = "-----BEGIN PRIVATE KEY-----...";  // BAD!
```

### HTTP Basic Authentication

**Use with caution:**

```rust
let config = EstClientConfig::builder()
    .server_url("https://est.example.com")?
    .http_auth(HttpAuth {
        username: "user".to_string(),
        password: "password".to_string(),
    })
    .build()?;
```

**Security considerations:**
- Credentials are base64-encoded (not encrypted)
- Only secure when used over TLS
- Avoid hardcoding credentials
- Use environment variables or secure credential stores

**Better approach:**
```rust
use std::env;

let username = env::var("EST_USERNAME")?;
let password = env::var("EST_PASSWORD")?;

let config = EstClientConfig::builder()
    .server_url("https://est.example.com")?
    .http_auth(HttpAuth { username, password })
    .build()?;
```

---

## Bootstrap Mode Security

Bootstrap mode (TOFU - Trust On First Use) requires special care:

### The Bootstrap Problem

Initial enrollment has a chicken-and-egg problem:
- Need certificate to authenticate
- Need to authenticate to get certificate

### Secure Bootstrap Process

**1. Fetch CA certificates (unverified):**
```rust
let bootstrap = BootstrapClient::new("https://est.example.com")?;
let (ca_certs, fingerprints) = bootstrap.fetch_ca_certs().await?;
```

**2. Verify fingerprints out-of-band:**
```rust
// Display fingerprints
for (i, fp) in fingerprints.iter().enumerate() {
    println!("CA {} fingerprint: {}",
        i + 1,
        BootstrapClient::format_fingerprint(fp)
    );
}

// User MUST verify these through alternate channel:
// - Phone call to administrator
// - Pre-configured fingerprint from manufacturer
// - Secure provisioning system
// - Physical label on device/documentation
```

**3. Only proceed after verification:**
```rust
// After out-of-band verification
let config = EstClientConfig::builder()
    .server_url("https://est.example.com")?
    .trust_explicit(ca_certs.to_pem_vec()?)
    .build()?;
```

### Bootstrap Threats

**Man-in-the-Middle Attack:**
- Attacker intercepts bootstrap request
- Returns their own CA certificate
- Can issue fraudulent certificates

**Mitigation:**
- Always verify fingerprints out-of-band
- Use multiple verification methods when possible
- Consider pre-provisioning CA certificates

**Bootstrap Authentication:**
```rust
// Even during bootstrap, use authentication if available
let bootstrap_config = EstClientConfig::builder()
    .server_url("https://est.example.com")?
    .trust_any_insecure()  // Only during bootstrap
    .http_auth(HttpAuth {
        username: device_id,
        password: device_secret,
    })
    .build()?;
```

---

## Private Key Management

### Client-Generated Keys (Recommended)

Generate keys locally and never transmit private keys:

```rust
let (csr_der, key_pair) = CsrBuilder::new()
    .common_name("device.example.com")
    .build()?;

// Private key never leaves the device
let private_key_pem = key_pair.serialize_pem();
```

The default is an ECDSA P-384 key and a SHA-384 signature, also for the keys that
`RenewalScheduler` and `est-enroll` make. Pass your own key pair with `with_key_pair()` if
your CA needs another key type.

**Benefits:**
- Private key never transmitted over network
- Better security posture
- Compliance with security policies

### Server-Generated Keys

Use with caution:

```rust
let response = client.server_keygen(&csr_der).await?;
// Private key transmitted from server to client!
```

**Security considerations:**
- Private key is transmitted over TLS
- Depends on TLS security
- May not meet compliance requirements
- Only use when necessary (e.g., HSM scenarios)

**If you must use server keygen:**
```rust
// Check if key is encrypted
if response.key_encrypted {
    // Better, but still requires decryption key management
    let decrypted = decrypt_private_key(
        &response.private_key,
        &decryption_key
    )?;
}

// Store immediately with proper protection
secure_store_private_key(&response.private_key)?;
```

### Key Storage

**File Permissions:**
```bash
# Linux/Unix
chmod 600 /path/to/private-key.pem
chown appuser:appgroup /path/to/private-key.pem

# Verify
ls -l /path/to/private-key.pem
# Should show: -rw------- 1 appuser appgroup
```

**Secure Storage Options:**
- Hardware Security Modules (HSM)
- Trusted Platform Modules (TPM)
- System keychains (macOS Keychain, Windows DPAPI)
- Encrypted filesystems
- Secret management systems (HashiCorp Vault, etc.)

**Avoid:**
- World-readable permissions
- Storing in version control
- Including in container images
- Hardcoding in source code

### PKCS#11 HSM Integration

The library provides PKCS#11 support for hardware-backed key storage through the `pkcs11` feature:

```rust
use usg_est_client::hsm::pkcs11::Pkcs11KeyProvider;
use usg_est_client::hsm::{KeyProvider, KeyAlgorithm};

// Initialize PKCS#11 provider
let provider = Pkcs11KeyProvider::new(
    "/usr/lib/softhsm/libsofthsm2.so",  // PKCS#11 library path
    None,                                // Use first available slot
    "1234",                              // PIN
)?;

// Generate key in HSM
let key_handle = provider
    .generate_key_pair(KeyAlgorithm::EcdsaP256, Some("device-key"))
    .await?;

// Private key never leaves the HSM
```

#### PKCS#11 Security Benefits

✅ **Hardware Security Boundary:**

- Private keys generated and stored within HSM
- Keys marked as non-extractable (CKA_EXTRACTABLE=false)
- Private key operations performed inside secure boundary
- Protection against memory dumps and debugging attacks

✅ **Persistent Storage:**

- Keys persist across application restarts
- Token-based storage (CKA_TOKEN=true)
- Keys survive process termination

✅ **Standards-Based:**

- Industry-standard PKCS#11 (Cryptoki) interface
- Works with multiple HSM vendors
- Portable across different hardware

#### PKCS#11 Security Considerations

**PIN/Password Protection:**

```rust
// ❌ Don't hardcode PINs
let provider = Pkcs11KeyProvider::new(lib, None, "1234")?;  // BAD!

// ✅ Use environment variables or secure credential stores
use std::env;
let pin = env::var("HSM_PIN")?;
let provider = Pkcs11KeyProvider::new(lib, None, &pin)?;
```

**Token Security:**

- Physical security for hardware tokens required
- Protect against unauthorized physical access
- Consider tamper-evident seals for data center HSMs
- Remote attestation for cloud HSMs

**Session Management:**

- Sessions automatically logged out on provider drop
- Avoid long-lived sessions where possible
- Monitor for session hijacking attempts

**Slot Selection:**

```rust
// Verify you're using the correct slot
let provider = Pkcs11KeyProvider::new(
    lib_path,
    Some(0),  // Specify exact slot ID
    &pin,
)?;

let info = provider.provider_info();
println!("Using token: {}", info.name);
```

#### Supported PKCS#11 Implementations

**Tested With:**

- **SoftHSM 2.x**: Software HSM for development/testing
- **YubiHSM 2**: Hardware HSM for production
- **AWS CloudHSM**: Cloud-based HSM service

**Library Paths:**

| Implementation | Typical Library Path |
|---------------|---------------------|
| SoftHSM (Linux) | `/usr/lib/softhsm/libsofthsm2.so` |
| SoftHSM (macOS) | `/usr/local/lib/softhsm/libsofthsm2.so` |
| YubiHSM | `/usr/lib/yubihsm_pkcs11.so` |
| AWS CloudHSM | `/opt/cloudhsm/lib/libcloudhsm_pkcs11.so` |

#### PKCS#11 Best Practices

✅ **Key Generation:**

```rust
// Generate keys directly in HSM (never import)
let handle = provider
    .generate_key_pair(
        KeyAlgorithm::EcdsaP256,
        Some("device-key-2025"),  // Descriptive label
    )
    .await?;
```

✅ **Key Lifecycle:**

```rust
// Find existing keys
if let Some(handle) = provider.find_key("device-key").await? {
    // Reuse existing key
} else {
    // Generate new key
    provider.generate_key_pair(algorithm, Some("device-key")).await?
}

// Delete keys when no longer needed
provider.delete_key(&handle).await?;
```

✅ **Monitoring:**

- Log all HSM operations
- Monitor for excessive failed PIN attempts
- Alert on unexpected key generation/deletion
- Track session creation/destruction

❌ **Avoid:**

- Importing externally-generated keys when possible
- Using default PINs (e.g., "0000", "1234")
- Storing PINs in source code or config files
- Allowing unlimited PIN retry attempts

#### PKCS#11 Limitations

Current implementation limitations:

- CSR generation requires manual PKCS#10 construction with HSM keys
- Signing operations return raw signatures (caller must format for CSR)
- No support for key wrapping/unwrapping
- No support for encryption/decryption operations
- Limited to signing and key generation

For production HSM-based CSR generation, you'll need to:

1. Get public key from HSM: `provider.public_key(&handle)`
2. Build PKCS#10 CertificationRequestInfo structure manually
3. Hash the request info
4. Sign hash using: `provider.sign(&handle, &hash)`
5. Encode complete CSR in DER format

#### PKCS#11 Testing

**SoftHSM Setup for Testing:**

```bash
# Install SoftHSM
# Ubuntu/Debian:
sudo apt-get install softhsm2

# macOS:
brew install softhsm

# Initialize token
softhsm2-util --init-token --slot 0 --label "TestToken" --so-pin 0000 --pin 1234

# Verify
softhsm2-util --show-slots
```

**Test Key Generation:**

```rust
#[tokio::test]
async fn test_hsm_key_generation() {
    let provider = Pkcs11KeyProvider::new(
        "/usr/lib/softhsm/libsofthsm2.so",
        Some(0),
        "1234",
    ).unwrap();

    let handle = provider
        .generate_key_pair(KeyAlgorithm::EcdsaP256, Some("test-key"))
        .await
        .unwrap();

    // Verify key is non-extractable
    assert!(!handle.metadata().extractable);
}
```

#### PKCS#11 Security Checklist

Before deploying PKCS#11 HSM integration:

- [ ] HSM library path validated and secured
- [ ] PIN stored securely (not hardcoded)
- [ ] Correct slot/token selected
- [ ] Keys marked as non-extractable (CKA_EXTRACTABLE=false)
- [ ] Keys marked as sensitive (CKA_SENSITIVE=true)
- [ ] Key labels follow naming convention
- [ ] Session logout on provider drop verified
- [ ] Physical security for hardware HSM ensured
- [ ] Monitoring and logging configured
- [ ] PIN retry limits enforced
- [ ] Regular token firmware updates applied
- [ ] Backup/recovery procedures documented

#### References

- [PKCS#11 v2.40 Specification](http://docs.oasis-open.org/pkcs11/pkcs11-base/v2.40/pkcs11-base-v2.40.html)
- [OASIS PKCS#11 Technical Committee](https://www.oasis-open.org/committees/tc_home.php?wg_abbrev=pkcs11)
- [SoftHSM Documentation](https://www.opendnssec.org/softhsm/)

---

## Certificate Path Validation (RFC 5280)

The `validation` feature provides comprehensive RFC 5280 certificate path validation for issued certificates, including name constraints, policy constraints, and signature verification.

### Enabling Validation

```rust
use usg_est_client::{EstClientConfig, CertificateValidationConfig};
use x509_cert::Certificate;

// Load trust anchor certificates
let trust_anchors: Vec<Certificate> = load_ca_certificates()?;

// Create validation configuration
let validation_config = CertificateValidationConfig::new(trust_anchors)
    .max_chain_length(5)
    .disable_name_constraints();  // Optional: relax name constraint checking

// Configure EST client with validation
let config = EstClientConfig::builder()
    .server_url("https://est.example.com")?
    .validation_config(validation_config)
    .build()?;

let client = EstClient::new(config).await?;

// Certificate validation is now automatic on enrollment
let response = client.simple_enroll(&csr_der).await?;
// If validation fails, this returns an error
```

### Standalone Validation

For manual certificate chain validation:

```rust
use usg_est_client::validation::{CertificateValidator, ValidationConfig};

// Create validator
let config = ValidationConfig {
    max_chain_length: 10,
    check_revocation: false,
    enforce_name_constraints: true,
    enforce_policy_constraints: true,
    allow_expired: false,
};

let validator = CertificateValidator::with_config(trust_anchors, config);

// Validate a certificate
let result = validator.validate(&end_entity_cert, &intermediates)?;

if result.is_valid {
    println!("Certificate chain valid");
    println!("Chain length: {}", result.chain.len());
} else {
    for error in &result.errors {
        eprintln!("Validation error: {}", error);
    }
}
```

### Name Constraints (RFC 5280 Section 4.2.1.10)

Name constraints restrict the namespace within which all subject names in subsequent certificates must be located.

**Supported Name Types:**

| Type | Example Constraint | Matches |
|------|-------------------|---------|
| DNS | `.example.com` | `sub.example.com`, `deep.sub.example.com` |
| DNS | `example.com` | `example.com`, `sub.example.com` |
| Email | `example.com` | `user@example.com` |
| Email | `.example.com` | `user@sub.example.com` |
| URI | `.example.com` | `https://sub.example.com/` |
| Directory Name | DER bytes | Subtree matching |

**How It Works:**

1. Name constraints are accumulated from CA certificates
2. Both permitted and excluded subtrees are tracked
3. Exclusions take precedence over permissions (RFC 5280)
4. End-entity subjects and SANs are checked against constraints

**Example: CA with Name Constraints**

```text
CA Certificate with nameConstraints:
  Permitted DNS: .example.com
  Excluded DNS:  .bad.example.com

Valid end-entity:     server.example.com      ✅
Valid end-entity:     deep.sub.example.com    ✅
Invalid end-entity:   server.otherdomain.com  ❌
Invalid end-entity:   server.bad.example.com  ❌
```

### Policy Constraints (RFC 5280 Section 4.2.1.11)

Policy constraints limit the certification path validation based on certificate policies.

**Constraint Types:**

1. **requireExplicitPolicy**: After N certificates, explicit policy required
2. **inhibitPolicyMapping**: After N certificates, policy mapping prohibited

```rust
// Policy constraints are checked automatically when enabled
let config = ValidationConfig {
    enforce_policy_constraints: true,
    ..Default::default()
};
```

### Signature Verification

The validation module verifies certificate signatures in the chain:

**Supported Algorithms:**

| Algorithm | OID |
|-----------|-----|
| RSA with SHA-256 | 1.2.840.113549.1.1.11 |
| RSA with SHA-384 | 1.2.840.113549.1.1.12 |
| RSA with SHA-512 | 1.2.840.113549.1.1.13 |
| ECDSA with SHA-256 | 1.2.840.10045.4.3.2 |
| ECDSA with SHA-384 | 1.2.840.10045.4.3.3 |
| ECDSA with SHA-512 | 1.2.840.10045.4.3.4 |

- RSA means PKCS#1 v1.5. The key needs at least 1024 bits, or 2048 bits with the `fips`
  feature. RSA-PSS is not supported.
- ECDSA works on P-256 and P-384 with each of the three hashes. With the `fips` feature only
  P-256 with SHA-256 and P-384 with SHA-384 are accepted.
- Every other algorithm, curve or key type is an error.

### Trust Anchors

A chain ends only at a certificate that is **identical** to a configured trust anchor. The
same name or the same key is not enough.

- Anchors are searched before the intermediates that you pass to `validate()`.
- An anchor need not be self-signed: a configured intermediate CA ends the chain.
- A self-issued certificate (subject equals issuer) that is not an anchor is refused.

This matters when a CA renews its certificate:

| Change at the CA | What to configure |
|------------------|-------------------|
| The root is issued again with the same key | Certificates below it still validate through the old anchor until that expires. The new root certificate itself is accepted only once it is an anchor. Replace the anchor |
| The root gets a new key under the same name | Replace the anchor when the certificates in use come from the new key. Key rollover certificates (RFC 5280 Section 6.1) are not followed |
| A sub-CA that is configured as an anchor gets a new key under the same name | Replace the anchor. The old one is found first, and the chain is refused even if the new sub-CA certificate is among the intermediates |

Only one path is tried: if several certificates have the issuer's name, the first one counts.
With two anchors of the same name, only the first is used, so do not keep the old and the new
one in the same validator.

### Validation Benefits

✅ **Security:**
- Ensures issued certificates chain to trusted roots
- Validates certificate not expired
- Enforces CA name constraints
- Prevents certificate spoofing

✅ **Early Detection:**
- Catches misconfigured CAs
- Detects certificate template issues
- Identifies policy violations

✅ **Compliance:**
- Implements RFC 5280 path validation algorithm
- Supports enterprise PKI constraints
- Enables trust hierarchy enforcement

### Testing with Validation

For testing, you may need to disable some checks:

```rust
let test_config = CertificateValidationConfig::new(trust_anchors)
    .allow_expired()                  // For testing with expired certs
    .disable_name_constraints()       // If test certs lack constraints
    .disable_policy_constraints();    // If test certs lack policies
```

### Validation Example

Run the validation example:

```bash
cargo run --example validate_chain --features validation
```

---

## Certificate Validation

### Validate Issued Certificates

Always verify certificates received from the server:

```rust
match client.simple_enroll(&csr_der).await? {
    EnrollmentResponse::Issued { certificate } => {
        // Verify certificate properties

        // 1. Check expiration
        let not_after = certificate.tbs_certificate.validity.not_after;
        // Verify not_after is reasonable

        // 2. Check subject matches CSR
        let subject = &certificate.tbs_certificate.subject;
        // Verify subject matches what you requested

        // 3. Verify signature chain
        // Use x509-cert or openssl to validate chain

        // Only then save and use the certificate
        save_certificate(&certificate)?;
    }
    _ => {}
}
```

### Certificate Renewal Timing

Renew certificates before expiration:

```rust
use time::OffsetDateTime;

fn should_renew(cert: &Certificate) -> bool {
    let not_after = cert.tbs_certificate.validity.not_after.to_unix_duration();
    let now = OffsetDateTime::now_utc().unix_timestamp();

    // Renew if less than 30 days remaining
    let days_remaining = (not_after - now) / 86400;
    days_remaining < 30
}
```

---

## Input Validation

### URL Validation

The library validates URLs, but be aware:

```rust
// ✅ HTTPS is enforced for security
let config = EstClientConfig::builder()
    .server_url("https://est.example.com")?
    .build()?;

// ⚠️ HTTP is allowed but insecure
let config = EstClientConfig::builder()
    .server_url("http://est.example.com")?  // No TLS!
    .build()?;
```

**Always use HTTPS in production.**

### CSR Validation

Validate CSR contents before submission:

```rust
use pkcs10::CertificationRequest;
use der::Decode;

// Parse and validate CSR
let csr = CertificationRequest::from_der(&csr_der)?;

// Check subject
let subject = &csr.info.subject;
// Verify it contains expected fields

// Check public key
let public_key = &csr.info.public_key;
// Verify key type and size meet requirements
```

---

## Error Handling

### Don't Expose Sensitive Information

```rust
// ❌ Bad: Exposes internal details
match client.simple_enroll(&csr_der).await {
    Err(e) => {
        println!("Error: {:?}", e);  // May expose sensitive info
    }
    _ => {}
}

// ✅ Good: Generic error message
match client.simple_enroll(&csr_der).await {
    Err(e) => {
        eprintln!("Enrollment failed");
        log::error!("Enrollment error: {}", e);  // Log to secure location
    }
    _ => {}
}
```

### Timing Attacks

Be aware of timing differences:

```rust
// Constant-time comparison for sensitive values
use subtle::ConstantTimeEq;

fn verify_fingerprint(received: &[u8], expected: &[u8]) -> bool {
    received.ct_eq(expected).into()
}
```

---

## Logging and Monitoring

### Secure Logging

```rust
use tracing::{info, warn, error};

// ✅ Log non-sensitive information
info!("Starting enrollment for device {}", device_id);

// ❌ Don't log sensitive data
// error!("Auth failed with password: {}", password);  // BAD!

// ✅ Log sanitized information
warn!("Authentication failed for user: {}", username);
```

### What to Log

**Safe to log:**
- Operation types (enroll, reenroll, etc.)
- Success/failure status
- Device identifiers
- Timestamps
- Error types (not details)

**Never log:**
- Private keys
- Passwords
- Authentication tokens
- Full error details (may contain sensitive data)

### Monitoring

Monitor for security events:
- Repeated authentication failures
- Unusual enrollment patterns
- Certificate validation failures
- TLS errors

---

## Compliance Considerations

### FIPS 140-2

For FIPS compliance, additional configuration may be needed:
- Use FIPS-validated cryptographic modules
- Consider using OpenSSL FIPS module instead of rustls
- Verify all algorithms meet FIPS requirements

### Common Criteria

For Common Criteria evaluation:
- Document all cryptographic operations
- Ensure audit logging meets requirements
- Implement proper key management
- Follow vendor-specific guidelines

---

## Certificate Revocation

Certificate revocation is essential for invalidating certificates before their natural expiration date. This library checks CRLs (Certificate Revocation Lists). Its OCSP (Online Certificate Status Protocol) support is not complete: an OCSP check ends as `Unknown`. The full description is in the [revocation guide](revocation-guide.md).

### Revocation Overview

The `revocation` feature provides a unified API for checking certificate revocation status:

```rust
use usg_est_client::revocation::{RevocationChecker, RevocationConfig};

// Create revocation checker
let config = RevocationConfig::builder()
    .enable_crl(true)
    .enable_ocsp(false)  // Not complete
    .crl_cache_duration(Duration::from_secs(3600))
    .build();

let checker = RevocationChecker::new(config);

// Check certificate status
let result = checker.check_revocation(&cert, &issuer).await?;

if result.is_revoked() {
    // Certificate has been revoked
}
```

### Usage Examples

#### Example 1: Basic CRL Checking

```rust
use usg_est_client::revocation::{RevocationChecker, RevocationConfig, RevocationStatus};
use std::time::Duration;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Configure for CRL-only checking
    let config = RevocationConfig::builder()
        .enable_crl(true)
        .enable_ocsp(false)
        .crl_cache_duration(Duration::from_secs(3600))  // 1 hour cache
        .build();

    let checker = RevocationChecker::new(config);

    // Load certificate and issuer
    let cert = load_certificate("end_entity.pem")?;
    let issuer = load_certificate("ca.pem")?;

    // Check revocation status
    match checker.check_revocation(&cert, &issuer).await? {
        result if result.status == RevocationStatus::Valid => {
            println!("Certificate is valid (not revoked)");
        }
        result if result.status == RevocationStatus::Revoked => {
            println!("Certificate is REVOKED!");
        }
        result if result.status == RevocationStatus::Unknown => {
            println!("Revocation status unknown (CRL unavailable, refused or partitioned)");
        }
        _ => {}
    }

    Ok(())
}
```

#### Example 2: OCSP

OCSP-only checking is not useful at present, because the check ends as `Unknown`. Use CRLs.

#### Example 3: CRL and OCSP Together

With both enabled, CRLs are checked first and OCSP second. OCSP adds nothing to the result
until its support is complete, so `.enable_ocsp(false)` only saves a request.

#### Example 4: DoD PKI Validation with Revocation

```rust
use usg_est_client::dod::{DodPkiValidator, DodValidationOptions};
use usg_est_client::revocation::{RevocationChecker, RevocationConfig};
use std::time::Duration;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Load DoD CA certificates
    let dod_roots = load_dod_root_certificates()?;

    // Configure revocation checking
    let revocation_config = RevocationConfig::builder()
        .enable_crl(true)
        .enable_ocsp(true)
        .crl_cache_duration(Duration::from_secs(3600))
        .ocsp_timeout(Duration::from_secs(10))
        .fail_on_unknown(false)  // Soft-fail for availability
        .build();

    let revocation_checker = RevocationChecker::new(revocation_config);

    // Configure DoD validator with revocation checking
    let options = DodValidationOptions {
        check_revocation: true,
        ..Default::default()
    };

    let validator = DodPkiValidator::new(dod_roots, options);

    // Load certificate chain to validate
    let cert = load_certificate("dod_end_entity.pem")?;
    let intermediates = load_intermediate_certificates()?;

    // Validate with revocation checking
    let result = validator
        .validate_async(&cert, &intermediates, Some(&revocation_checker))
        .await?;

    if result.valid {
        println!("DoD certificate validated successfully!");
        println!("Chain length: {}", result.chain.len());
    } else {
        println!("Validation failed");
        for error in &result.errors {
            eprintln!("  - {}", error);
        }
    }

    Ok(())
}
```

#### Example 5: High-Security Hard-Fail Mode

```rust
use usg_est_client::revocation::{RevocationChecker, RevocationConfig};
use std::time::Duration;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Hard-fail configuration: reject certificates if status unknown
    let config = RevocationConfig::builder()
        .enable_crl(true)
        .enable_ocsp(false)      // Not complete
        .fail_on_unknown(true)   // Reject if revocation status cannot be determined
        .ocsp_timeout(Duration::from_secs(5))
        .crl_cache_duration(Duration::from_secs(1800))
        .build();

    let checker = RevocationChecker::new(config);

    let cert = load_certificate("end_entity.pem")?;
    let issuer = load_certificate("ca.pem")?;

    // In hard-fail mode, this will return error if status is unknown
    match checker.check_revocation(&cert, &issuer).await {
        Ok(result) => {
            // Certificate is either Valid or explicitly Revoked
            println!("Definitive status: {:?}", result.status);
        }
        Err(e) => {
            // Could not determine status - treat as security failure
            eprintln!("Revocation check failed (hard-fail): {}", e);
            return Err(e.into());
        }
    }

    Ok(())
}
```

#### Example 6: Custom Cache Management

```rust
use usg_est_client::revocation::{RevocationChecker, RevocationConfig};
use std::time::Duration;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = RevocationConfig::builder()
        .enable_crl(true)
        .crl_cache_duration(Duration::from_secs(3600))
        .crl_cache_max_entries(100)  // Limit cache size
        .build();

    let checker = RevocationChecker::new(config);

    // Perform multiple checks - CRLs are cached
    for cert_path in &["cert1.pem", "cert2.pem", "cert3.pem"] {
        let cert = load_certificate(cert_path)?;
        let issuer = load_certificate("ca.pem")?;

        let result = checker.check_revocation(&cert, &issuer).await?;
        println!("{}: {:?}", cert_path, result.status);
    }

    // Manually clear cache if needed (e.g., after detecting stale CRL)
    checker.clear_cache().await;

    println!("CRL cache cleared");

    Ok(())
}

fn load_certificate(path: &str) -> Result<x509_cert::Certificate, Box<dyn std::error::Error>> {
    // Implementation details...
    todo!()
}

fn load_intermediate_certificates() -> Result<Vec<x509_cert::Certificate>, Box<dyn std::error::Error>> {
    // Implementation details...
    todo!()
}

fn load_dod_root_certificates() -> Result<Vec<x509_cert::Certificate>, Box<dyn std::error::Error>> {
    // Implementation details...
    todo!()
}
```

### CRL (Certificate Revocation Lists)

#### How CRL Works

1. CA publishes a signed list of revoked certificates
2. Client downloads CRL from distribution points, at most 64 MiB
3. Client verifies the signature, issuer name, dates and critical extensions
4. Client checks if certificate serial number is in the list
5. CRL is cached locally for efficiency, and step 3 is repeated for issuer name, dates and
   extensions each time the cached CRL is used

#### CRL Distribution Points

CRLs are referenced in certificates via the CRL Distribution Points extension (OID 2.5.29.31).
The library reads the URLs from the certificate and tries them in order.

#### CRL Caching

CRLs are cached to minimize network traffic:

```rust
let config = RevocationConfig::builder()
    .crl_cache_duration(Duration::from_secs(3600))  // 1 hour
    .crl_cache_max_entries(100)                     // Max cache size
    .build();
```

**Cache Strategy:**

- CRLs are cached by URL, and answer only for the issuer key that verified them
- Cache entries expire based on `crl_cache_duration`
- Cache is also checked against CRL's `nextUpdate` field
- Manual cache clear: `checker.clear_cache().await`

#### What Is Checked

The library checks each CRL before use and refuses it if one of these fails: signature of the
issuer, issuer name, `cRLSign` in the key usage of the issuer, `thisUpdate`, `nextUpdate`
(which must be present), and unknown critical extensions. Keep the system clock correct: no
tolerance is applied.

#### CRL Limitations

- **Partitioned CRLs**: a listed certificate is `Revoked`, an unlisted one is never `Valid`
  through such a CRL. If a CA publishes only partitioned CRLs, unlisted certificates stay
  `Unknown`
- **Not supported**: delta CRLs, indirect CRLs, CRLs without `nextUpdate`, CRLs over 64 MiB.
  They are refused and count as no answer
- **Freshness**: Only as current as the last download
- **Memory**: `crl_cache_max_entries` counts CRLs, not bytes. Set it to the number of CAs in use

See [CRL Limits](revocation-guide.md#crl-limits) for the full table.

### OCSP (Online Certificate Status Protocol)

OCSP support is not complete. The library builds a request, sends it and reads at most 100 KiB
of the response, but the check ends as `Unknown`, whatever the responder answers. Do not rely
on OCSP to detect a revoked certificate: use CRLs. `RevocationConfig` enables OCSP by default;
`.enable_ocsp(false)` avoids the request.

#### OCSP Stapling

OCSP Stapling (TLS Certificate Status Request extension) improves privacy and performance:

- Server caches OCSP response
- Server includes ("staples") response in TLS handshake
- Client doesn't need to contact OCSP responder
- Reduces latency and improves privacy

**Note:** OCSP Stapling is handled at the TLS layer and is transparent to the EST client.

### Revocation Strategy

#### Hard-Fail vs Soft-Fail

**Hard-Fail (Strict):**

```rust
let config = RevocationConfig::builder()
    .fail_on_unknown(true)  // Reject if status cannot be determined
    .build();
```

- Pros: No certificate passes without an answer
- Cons: Blocks valid certificates if the CRL is unavailable or refused, and **every unrevoked
  certificate of a CA that publishes only partitioned CRLs**

**Soft-Fail (Permissive):**

```rust
let config = RevocationConfig::builder()
    .fail_on_unknown(false)  // Allow if status cannot be determined
    .build();
```

- Pros: Better availability, and usable with partitioned CRLs
- Cons: Revoked certificates may be accepted if the CRL is unavailable or refused. Your code
  has to handle `Unknown`

#### Recommended Strategy

If every CA in use publishes a complete CRL that is within the limits above:

```rust
let config = RevocationConfig::builder()
    .enable_crl(true)
    .enable_ocsp(false)      // Not complete
    .fail_on_unknown(true)   // Hard-fail: reject unknown status
    .crl_cache_duration(Duration::from_secs(3600))
    .build();
```

If a CA publishes only partitioned CRLs, use `.fail_on_unknown(false)`, refuse `Revoked`, and
log and alert on `Unknown`.

**Checking Order:** CRL first, then OCSP if enabled, then `Unknown` or an error, depending on
`fail_on_unknown`.

Monitor revocation check failures and have fallback procedures for legitimate outages.

### Implementation Status

CRL checking is implemented for RSA and ECDSA signatures, with the limits above. OCSP is not
complete. Details and the tests are in [Revocation Implementation Status](revocation_status.md).

### Monitoring and Alerting

Track these metrics for revocation checking:

```rust
// Example metrics to track
metrics.increment("revocation_checks_total");
metrics.increment(format!("revocation_status_{}", status));  // good/revoked/unknown
metrics.increment("revocation_crl_cache_hits");
metrics.increment("revocation_crl_cache_misses");
metrics.increment("revocation_ocsp_timeouts");
metrics.gauge("revocation_check_duration_ms", duration.as_millis() as f64);
```

**Recommended Alerts:**

- Revocation check failure rate > 5%
- OCSP timeout rate > 10%
- CRL cache miss rate > 80% (may indicate cache issues)
- Revoked certificate detected (critical alert)

### Testing Revocation

#### Test with Revoked Certificates

```rust
#[tokio::test]
async fn test_revoked_certificate_detected() {
    let checker = RevocationChecker::new(RevocationConfig::default());

    // Use a known-revoked test certificate
    let cert = load_test_cert("revoked.pem");
    let issuer = load_test_cert("ca.pem");

    let result = checker.check_revocation(&cert, &issuer).await.unwrap();
    assert!(result.is_revoked());
}
```

#### Mock OCSP Responder

For testing, use a local OCSP responder or wiremock:

```rust
use wiremock::{MockServer, Mock, ResponseTemplate};

#[tokio::test]
async fn test_ocsp_revoked_response() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200)
            .set_body_bytes(create_ocsp_revoked_response()))
        .mount(&mock_server)
        .await;

    // Test with mock OCSP responder
}
```

### Security Checklist for Revocation

Before enabling revocation checking in production:

- [ ] Type of CRL known for each CA: complete or partitioned
- [ ] OCSP not relied on
- [ ] Timeouts configured appropriately
- [ ] Hard-fail vs soft-fail policy decided
- [ ] Monitoring and alerting configured
- [ ] CRL cache size limits enforced
- [ ] `Unknown` handled in the calling code
- [ ] Fallback strategy documented
- [ ] Regular testing with revoked certificates

### RFC References

- [RFC 5280](https://datatracker.ietf.org/doc/html/rfc5280) - X.509 PKI Certificate and CRL Profile (Section 5: CRLs)
- [RFC 6960](https://datatracker.ietf.org/doc/html/rfc6960) - Online Certificate Status Protocol (OCSP)
- [RFC 6961](https://datatracker.ietf.org/doc/html/rfc6961) - TLS Multiple Certificate Status Request Extension (OCSP Stapling)

---

## Security Checklist

Before deploying to production:

- [ ] EST server supports TLS 1.3
- [ ] Server certificate validation enabled
- [ ] No use of `trust_any_insecure()`
- [ ] Appropriate authentication method configured
- [ ] Private keys stored securely with proper permissions
- [ ] Credentials not hardcoded
- [ ] Bootstrap fingerprints verified out-of-band
- [ ] Certificate validation implemented
- [ ] Proper error handling (no sensitive info exposure)
- [ ] Secure logging configured
- [ ] Security monitoring in place
- [ ] Renewal automation configured
- [ ] Incident response plan documented

---

## Reporting Security Issues

If you discover a security vulnerability in this library:

1. **Do not** open a public GitHub issue
2. Email security details to the maintainers
3. Include:
   - Description of vulnerability
   - Steps to reproduce
   - Potential impact
   - Suggested fix (if any)

---

## Additional Resources

- [RFC 7030 - EST Protocol](https://datatracker.ietf.org/doc/html/rfc7030)
- [RFC 8446 - TLS 1.3](https://datatracker.ietf.org/doc/html/rfc8446)
- [OWASP Transport Layer Protection](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html)
- [NIST Guidelines on Certificate Management](https://csrc.nist.gov/publications/detail/sp/800-57-part-1/rev-5/final)
