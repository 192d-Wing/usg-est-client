# Security Considerations

This document outlines security considerations when using the EST client library.

## Overview

EST (Enrollment over Secure Transport) is designed to provide secure certificate enrollment. However, proper configuration and usage are essential to maintain security.

---

## TLS Requirements

### TLS Version

RFC 7030 requires TLS 1.1 or later. `EstClient` and `build_rustls_config()` are stricter
and offer TLS 1.3 only. An EST server that supports nothing newer than TLS 1.2 is refused
in the handshake, and no setting allows an older version. The same holds for `BootstrapClient`
and for CRL downloads from `https` servers.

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
- Some servers require it for re-enrollment (RFC 7030 Section 3.3.2). The Windows service does not
  use the enrolled certificate for this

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
use x509_cert::der::{EncodePem, pem::LineEnding};

// `verified` has the fingerprints that you compared. Trust no other certificate.
let mut anchors = Vec::new();
for (cert, fp) in ca_certs.iter().zip(&fingerprints) {
    if verified.contains(fp) {
        anchors.push(cert.to_pem(LineEnding::LF)?.into_bytes());
    }
}

let config = EstClientConfig::builder()
    .server_url("https://est.example.com")?
    .trust_explicit(anchors)
    .build()?;
```

If you have the fingerprint before you start, use `trust_bootstrap` instead: `EstClient::new` then does all
three steps. See [Bootstrap Mode](configuration.md#bootstrap-mode) for its limits.

### Limits of `BootstrapClient`

`BootstrapClient` verifies no server certificate; the fingerprints decide. It returns an error if

- the server URL is not an `https` URL
- the server does not support TLS 1.3
- the whole response takes longer than 30 seconds, or is larger than 1 MiB
- the server redirects to anything but an `https` URL, or more than 10 times
- the server URL has a user name or password
- with the `fips` feature, the TLS provider of the process is not in FIPS mode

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
// 32 bytes, from another source than the EST server
let expected = BootstrapClient::parse_fingerprint(&std::env::var("EST_CA_FINGERPRINT")?)?;

let config = EstClientConfig::builder()
    .server_url("https://est.example.com")?
    .trust_bootstrap(move |fingerprint| *fingerprint == expected)
    .http_auth(device_id, device_secret)
    .build()?;
```

`EstClient::new` fetches and checks the CA certificates without the credentials. They are sent only to a server
that is verified against an accepted certificate. Do not use `trust_any_insecure()` for the bootstrap: it sends the
credentials to a server that nobody verified.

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

The `validation` feature validates certificate chains by the rules of RFC 5280 Section 6: signatures, validity dates, path length, key usage of CAs, critical extensions, name constraints and policies. What it does not check, and its limits, are listed [below](#what-is-not-checked).

### Enabling Validation

```rust
use usg_est_client::{EstClientConfig, CertificateValidationConfig};
use x509_cert::Certificate;

// Load trust anchor certificates
let trust_anchors: Vec<Certificate> = load_ca_certificates()?;

// Create validation configuration
let validation_config = CertificateValidationConfig::new(trust_anchors)
    .max_chain_length(5);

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

- The check applies to `simple_enroll()`, `simple_reenroll()` and their `_v2` forms, not to
  `server_keygen()` and `full_cmc()`. Without `validation_config` nothing is validated.
- `EstClient` passes **no intermediate certificates** to the validator, not even those that the
  server sends. Configure the CA that issues your certificates as a trust anchor. For the
  same reason `EstClient` does not follow a key rollover, see [Trust Anchors](#trust-anchors).
- `EstClient` writes the warnings of the validator to the log at level `warn`.

### Standalone Validation

For manual certificate chain validation:

```rust
use usg_est_client::validation::{CertificateValidator, ValidationConfig};

// Create validator
let config = ValidationConfig {
    max_chain_length: 10,
    check_revocation: false,  // `true` checks nothing, it only adds a warning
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

`validate()` returns `Ok` also for a certificate that it refuses. Always check `is_valid`, and log
`warnings`.

### What Is Not Checked

- **Revocation.** `ValidationConfig::check_revocation` only adds a warning, and the result stays
  valid. Use the [`revocation` feature](#certificate-revocation), after the chain is validated.
- **Purpose.** The extended key usage is not compared with a purpose. If the extension is
  critical there is a warning; if it is not, there is none. Check the purpose yourself.
- **Expected name.** Whether the subject alternative name is the one that you asked for.
- **Certain policies.** You cannot require a policy, and the valid policies are not returned.

### Validation Limits

One validation has a fixed amount of work, because the certificates can come from a peer. What
needs more is refused, never accepted:

| Limit | Value |
|-------|-------|
| Certificates in a chain, end entity and anchor included | `max_chain_length`, 10 by default |
| Signature checks in one validation | 100 |
| Work for reading certificates and comparing names | Fixed budget. A chain of more than about 1.7 MB is over it, and so are more than about 8 MB of anchors and intermediates, or a certificate with 1000 names below 700 name constraints |

**Only `max_chain_length` can be changed; no setting raises the other two.** The error says which
limit was reached. Some hundred intermediates, names and name constraints are far below them.

### Path Length, Key Usage and Critical Extensions

- Every CA in the chain, the anchor included, needs basic constraints with the CA flag. If it
  has a key usage extension, that must include `keyCertSign`.
- `pathLenConstraint` limits the number of CAs below a CA. Self-issued CAs do not count. A value
  over 255 is refused.
- A certificate below the anchor is refused if it has two extensions of the same type, or a
  critical extension that the validator does not process. It processes basic constraints, key
  usage, subject alternative name, name constraints, certificate policies, policy constraints,
  policy mappings and inhibit anyPolicy. A critical extended key usage gives a warning.
  Everything else that is critical is refused, for example critical CRL distribution points.
- With `enforce_name_constraints` or `enforce_policy_constraints` switched off, the critical
  extensions of that check give a warning.

### Name Constraints (RFC 5280 Section 4.2.1.10)

Name constraints restrict the names in all certificates below a CA.

**Compared Names:**

| Type | Example Constraint | Matches |
|------|-------------------|---------|
| DNS | `example.com` | `example.com`, `sub.example.com` |
| DNS | `.example.com` | `sub.example.com`, `deep.sub.example.com`, not `example.com` |
| Email | `user@example.com` | That mailbox only |
| Email | `example.com` | `user@example.com`, not `user@sub.example.com` |
| Email | `.example.com` | `user@sub.example.com`, not `user@example.com` |
| URI | `example.com` | `https://example.com/`, not `https://sub.example.com/` |
| URI | `.example.com` | `https://sub.example.com/`, not `https://example.com/` |
| Directory name | `O=Example, C=US` | Names that start with these parts, from the country down |
| IP address | `10.1.0.0/16` | IPv4 or IPv6 addresses in the range |

**How It Works:**

1. The constraints of each CA, the anchor included, apply to every certificate below it.
   Self-issued CAs are left out, the end entity never
2. A name must be in a permitted subtree of **every** CA that permits names of its type, and in no
   excluded subtree
3. The subject counts as a directory name, and an email address in it as an email address. The
   common name is not compared with DNS constraints
4. What cannot be decided is refused: a URI without a host name, a malformed name, a wildcard that
   can cover an excluded host, or a host over 253 characters. An excluded `.example.com` also
   refuses `example.com` as a DNS name
5. A constraint for another type, such as a user principal name (UPN), refuses the certificates
   that have a name of this type, and no others

**Example: CA with Name Constraints**

```text
CA Certificate with nameConstraints:
  Permitted DNS: .example.com
  Excluded DNS:  .bad.example.com

Valid end-entity:     server.example.com      ✅
Valid end-entity:     deep.sub.example.com    ✅
Invalid end-entity:   example.com             ❌
Invalid end-entity:   server.otherdomain.com  ❌
Invalid end-entity:   server.bad.example.com  ❌
```

### Policy Constraints (RFC 5280 Section 4.2.1.11)

The chain is processed from the anchor to the end entity.

**Processed Extensions:**

1. **requireExplicitPolicy**: After N certificates, an explicit policy is required. Then the
   certificates below the anchor must have a valid policy in common
2. **inhibitPolicyMapping**: After N certificates, policies are no longer mapped
3. **policyMappings**: A policy of the CA is replaced by the one that it is mapped to
4. **inhibitAnyPolicy**: After N certificates, `anyPolicy` matches nothing

**What to know:**

- If no certificate in the chain requires an explicit policy, any policies or none are accepted.
- The **constraints** of a trust anchor bind the certificates below it. The **policies** that the
  anchor lists are no limit for them. In `EstClient` the issuing CA is always the anchor, so
  the policies of a certificate are not compared with those of its CA. If you need a certain
  policy, check the end entity yourself.
- A malformed or empty policy extension is refused.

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

- RSA means PKCS#1 v1.5 with a key of the type `rsaEncryption`. The key needs at least 1024 bits,
  or 2048 bits with the `fips` feature. RSA-PSS is not supported.
- ECDSA works on P-256 and P-384 with each of the three hashes. With the `fips` feature only
  P-256 with SHA-256 and P-384 with SHA-384 are accepted.
- Every other algorithm, curve or key type is an error.
- The signature algorithm outside the signed part must equal the one inside, parameters included.

### Trust Anchors

A chain ends only at a certificate that is **identical** to a configured trust anchor. The
same name or the same key is not enough.

- Every CA certificate with the issuer's name is tried if its key verifies the signature, the
  anchors before the intermediates that you pass to `validate()`. The first chain that passes
  every check is the result.
- An anchor need not be self-signed: a configured intermediate CA ends the chain.
- A self-signed certificate that is not an anchor is refused.
- Issuer names match without regard to case, spaces and string type if they are ASCII. **Names with
  other characters are compared byte for byte**, without the string preparation of RFC 5280
  Section 7.1. If a CA encodes such a name in two ways, no chain is found.

This matters when a CA renews its certificate:

| Change at the CA | What to configure |
|------------------|-------------------|
| The root is issued again with the same key | Certificates below it still validate through the old anchor until that expires. The new root certificate itself is accepted only once it is an anchor. Replace the anchor |
| The root gets a new key under the same name | Add the new root as an anchor; the old and the new one can be in the same validator. Or keep the old anchor and pass the new key, signed with the old one, as an intermediate (RFC 7030 Section 4.1.3, `NewWithOld`) |
| A sub-CA that is configured as an anchor gets a new key under the same name | Add the new certificate as an anchor. Or configure the root as the anchor and pass the sub-CA certificates as intermediates |

`CertificateValidator` uses the certificates that you pass as intermediates. **`EstClient` passes
none**: after a change of the key, add the new CA certificate to the anchors in its
`validation_config`.

### Validation Benefits

✅ **Security:**
- Refuses certificates that do not chain to a trust anchor
- Validates certificate not expired
- Enforces CA name constraints

✅ **Early Detection:**
- Catches misconfigured CAs
- Detects certificate template issues
- Identifies policy violations

✅ **Compliance:**
- Follows RFC 5280 Section 6, within the [limits](#validation-limits) above
- Supports enterprise PKI constraints
- Enables trust hierarchy enforcement

### Testing with Validation

For testing, you may need to disable some checks:

```rust
let test_config = CertificateValidationConfig::new(trust_anchors)
    .allow_expired()                  // For testing with expired certs
    .disable_name_constraints()       // If test certs violate the constraints of their CA
    .disable_policy_constraints();    // If test certs lack a required policy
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
// ✅ HTTPS
let config = EstClientConfig::builder()
    .server_url("https://est.example.com")?
    .build()?;

// ❌ HTTP: the builder accepts the URL, but EstClient::new returns an error
let config = EstClientConfig::builder()
    .server_url("http://est.example.com")?
    .build()?;
assert!(EstClient::new(config).await.is_err());
```

With `trust_any_insecure()`, which is for tests only, `EstClient` accepts `http` URLs.

`EstClient` follows redirects within the same origin (scheme, host and port) only, except with
`trust_any_insecure()`. See [Server URL](configuration.md#server-url-required).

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

Certificate revocation is essential for invalidating certificates before their natural expiration date. This library checks CRLs (Certificate Revocation Lists). OCSP (Online Certificate Status Protocol) is not supported. The full description is in the [revocation guide](revocation-guide.md).

**The check runs only where your code calls it.** The TLS connections of `EstClient` and `BootstrapClient` do not check whether the server certificate is revoked, `EstClient` does not check issued certificates, and `est-enroll` has no revocation check. Validate a certificate before you check its revocation: `RevocationChecker` verifies neither the certificate nor its issuer.

### Revocation Overview

The `revocation` feature provides a unified API for checking certificate revocation status:

```rust
use usg_est_client::revocation::{RevocationChecker, RevocationConfig};

// Create revocation checker
let config = RevocationConfig::builder()
    .enable_crl(true)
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
            // Unavailable, refused or partitioned CRLs: the reasons are in the result
            println!("Revocation status unknown: {}", result.errors.join("; "));
        }
        _ => {}
    }

    Ok(())
}
```

#### Example 2: OCSP

OCSP is not supported. With `.enable_ocsp(true)` every check is an error. Use CRLs.

#### Example 3: Allowed CRL Servers

```rust
// CRLs are downloaded from these hosts only. Redirects need an entry for each host.
let config = RevocationConfig::builder()
    .allowed_hosts(["crl.example.mil", "10.0.0.5"])
    .build();
```

#### Example 4: DoD PKI Validation with Revocation

Needs the features `dod-pki` and `revocation`.

```rust
use usg_est_client::dod::{DodChainValidator, DodPolicyGroup, ValidationOptions};
use usg_est_client::revocation::{RevocationChecker, RevocationConfig};
use std::time::Duration;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Configure revocation checking. Only CRLs are read, OCSP is not supported.
    let revocation_config = RevocationConfig::builder()
        .enable_crl(true)
        .crl_cache_duration(Duration::from_secs(3600))
        .ocsp_timeout(Duration::from_secs(5))  // Limit for each CRL download
        .build();

    let revocation_checker = RevocationChecker::new(revocation_config);

    // DoD Root CA 3 to 6 are embedded and are the default trust anchors
    let options = ValidationOptions::builder()
        .require_policy_group(DodPolicyGroup::MediumNpe)  // A device certificate
        .check_revocation(true)
        .fail_on_unknown_revocation(true)  // Otherwise only a warning in the result
        .build();

    let validator = DodChainValidator::with_options(options)?;

    // Load the certificate and the issuing CAs. A root among them has no effect.
    let cert = load_certificate("dod_end_entity.pem")?;
    let intermediates = load_intermediate_certificates()?;

    // An error if any check fails
    let result = validator
        .validate_async(&cert, &intermediates, Some(&revocation_checker))
        .await?;

    println!("Chain of {} certificates ends at {:?}", result.chain.len(), result.root_ca);
    for warning in &result.warnings {
        eprintln!("  Warning: {}", warning);
    }

    Ok(())
}
```

**What is checked:**

- The signature of every certificate below the trust anchor, and the
  [path rules](#certificate-path-validation-rfc-5280) of the `validation` feature, which
  `dod-pki` enables. The chain ends only at a certificate that is identical to a trust anchor.
- Trust anchors are the embedded DoD Root CAs 3, 4, 5 and 6. Roots that you supply with
  `trust_anchors_pem()` or `add_trust_anchor()` **replace** them. Every certificate in a PEM
  bundle becomes a trust anchor, so keep only the roots in it.
- Policies, only if you require them with `require_policy()`, `require_policy_group()` or
  `min_assurance_level()`. The names follow the DoD X.509 Certificate Policy, version 11. The
  levels 0 to 2 are a scale of this library.
- Revocation, only in `validate_async()` and only if `check_revocation` is set.

**Which policies count:** a policy of the end-entity certificate counts only if every CA
certificate between it and the trust anchor asserts it too, or asserts anyPolicy and no
inhibitAnyPolicy extension above forbids that. Policy mapping is not supported: a policy that
such a CA names in a policy mapping, on either side, does not count. This is stricter than
RFC 5280, so a certificate that another validator accepts for a policy can be refused here.

**Not checked:** the strength of the key in the end-entity certificate, and whether its key
usage and extended key usage fit your purpose.

**How long it can take:** `validate_async()` asks for the CRLs of up to 9 certificates (a chain
has at most 10, and the trust anchor is not checked) and tries up to 8 CRL addresses for each.
Each download has 10 seconds by default, with name lookup, redirects and body. So the downloads
can take about 12 minutes in the worst case, if no server answers. `ocsp_timeout` in
`RevocationConfig` is the limit for one CRL download, in spite of its name, and lowers this
time in proportion. If it is too short for a large CRL, the status is unknown.

Your application has to call the validator. `EstClient` and the auto-enrollment service do not
use it, and the configuration file has no setting for it.

#### Example 5: High-Security Hard-Fail Mode

```rust
use usg_est_client::revocation::{RevocationChecker, RevocationConfig};
use std::time::Duration;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Hard-fail configuration: reject certificates if status unknown
    let config = RevocationConfig::builder()
        .enable_crl(true)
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
The library reads the URLs from the certificate and tries them in order, at most 8 different ones.
Somebody else chooses these URLs, so there are limits for the servers and redirects: see
[Download Limits](revocation-guide.md#download-limits).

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
issuer, the same signature algorithm inside and outside the signed part, issuer name, `cRLSign` in
the key usage of the issuer, `thisUpdate`, `nextUpdate` (which must be present), and unknown
critical extensions. Keep the system clock correct: no tolerance is applied.

#### CRL Limitations

- **Partitioned CRLs**: a listed certificate is `Revoked`, an unlisted one is never `Valid`
  through such a CRL. If a CA publishes only partitioned CRLs, unlisted certificates stay
  `Unknown`. The same holds for a CRL from a distribution point that is for some reasons only
- **Not supported**: delta CRLs, indirect CRLs, CRLs for attribute certificates only, CRLs without
  `nextUpdate`, CRLs over 64 MiB. They are refused and count as no answer
- **Servers**: an `https` CRL server needs TLS 1.3. Loopback and link-local addresses are refused,
  private ones are allowed. `allowed_hosts` limits the servers to a list
- **Freshness**: Only as current as the last download
- **Memory**: `crl_cache_max_entries` counts CRLs, not bytes. Set it to the number of CAs in use

See [CRL Limits](revocation-guide.md#crl-limits) for the full table.

### OCSP (Online Certificate Status Protocol)

OCSP is not supported, and the library sends no OCSP request. `RevocationConfig::enable_ocsp` is
off by default; with `true` every check returns an error. A certificate that names only an OCSP
responder has the status `Unknown`.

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
    .fail_on_unknown(true)   // Hard-fail: reject unknown status
    .crl_cache_duration(Duration::from_secs(3600))
    .build();
```

If a CA publishes only partitioned CRLs, use `.fail_on_unknown(false)`, refuse `Revoked`, and
log and alert on `Unknown`. `fail_on_unknown` is off by default.

**Checking Order:** The CRL URLs in the order of the certificate. If none gives an answer, `Unknown`
or an error, depending on `fail_on_unknown`.

Monitor revocation check failures and have fallback procedures for legitimate outages.

### Implementation Status

CRL checking is implemented for RSA and ECDSA signatures, with the limits above. OCSP is not
supported. Details and the tests are in [Revocation Implementation Status](revocation_status.md).

### Monitoring and Alerting

Track these metrics for revocation checking:

```rust
// Example metrics to track
metrics.increment("revocation_checks_total");
metrics.increment(format!("revocation_status_{}", status));  // good/revoked/unknown
metrics.increment("revocation_crl_cache_hits");
metrics.increment("revocation_crl_cache_misses");
metrics.increment("revocation_crl_timeouts");
metrics.gauge("revocation_check_duration_ms", duration.as_millis() as f64);
```

**Recommended Alerts:**

- Revocation check failure rate > 5%
- CRL download failure rate > 10%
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

#### Mock CRL Server

A CRL server on the same machine is refused by default. For a test with a local server, for example
wiremock, allow its address:

```rust
let config = RevocationConfig::builder()
    .allowed_hosts(["127.0.0.1"])
    .build();
```

### Security Checklist for Revocation

Before enabling revocation checking in production:

- [ ] Type of CRL known for each CA: complete or partitioned
- [ ] No CA in use that offers OCSP only
- [ ] CRL servers reachable within the [download limits](revocation-guide.md#download-limits), or `allowed_hosts` set
- [ ] Timeouts configured appropriately
- [ ] Hard-fail vs soft-fail policy decided
- [ ] Monitoring and alerting configured
- [ ] CRL cache size limits enforced
- [ ] `Unknown` handled in the calling code
- [ ] Fallback strategy documented
- [ ] Regular testing with revoked certificates

### RFC References

- [RFC 5280](https://datatracker.ietf.org/doc/html/rfc5280) - X.509 PKI Certificate and CRL Profile (Section 5: CRLs)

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
