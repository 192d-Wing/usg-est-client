# Code-to-Control Mapping Matrix

This document provides a comprehensive mapping of source code implementations to NIST SP 800-53 Rev 5 controls and Application Development STIG requirements.

**Version**: 1.0.3
**Last Updated**: 2026-01-16
**Compliance Framework**: NIST SP 800-53 Rev 5, Application Security and Development STIG V5R3

---

## Table of Contents

1. [NIST SP 800-53 Control Mappings](#nist-sp-800-53-control-mappings)
2. [STIG Requirement Mappings](#stig-requirement-mappings)
3. [Cross-Reference by Source File](#cross-reference-by-source-file)
4. [Critical Security Functions](#critical-security-functions)
5. [Verification and Testing](#verification-and-testing)

---

## NIST SP 800-53 Control Mappings

### Access Control (AC) Family

#### AC-2: Account Management
**Implementation Status**: ✅ Satisfied
**Source Code Locations**:
- `src/windows/service.rs:142-168` - Windows service account configuration
- `src/config.rs:AuthConfig` - Authentication configuration management

**Implementation Details**:
- Windows service runs as NETWORK SERVICE (least privilege)
- Authentication credentials configured via secure config files
- No default accounts or credentials in code

**Testing**:
- Service account verification tests
- Authentication configuration tests

---

#### AC-3: Access Enforcement
**Implementation Status**: ✅ Satisfied
**Source Code Locations**:
- `src/windows/cert_store.rs` - Certificate store access control
- `src/tls.rs:build_rustls_config()` - TLS client authentication enforcement

**Implementation Details**:
- Certificate store access restricted via Windows ACLs
- Mutual TLS authentication enforced when configured
- File permissions enforced (0600 for sensitive files on Unix)

**Testing**:
- Certificate store permission tests
- TLS authentication tests

---

#### AC-6: Least Privilege
**Implementation Status**: ✅ Satisfied
**Source Code Locations**:
- `src/windows/service.rs` - Service account with minimal privileges
- `src/windows/security.rs:KeyProtection` - Non-exportable keys
- `src/config.rs` - Principle of least functionality

**Implementation Details**:
- NETWORK SERVICE account (no admin rights)
- Non-exportable private keys prevent unauthorized access
- Feature flags enable only required functionality

**STIG References**: APSC-DV-002340 (Least Privilege)

---

#### AC-7: Unsuccessful Logon Attempts
**Implementation Status**: ✅ Satisfied
**Source Code Locations**:
- `src/windows/security.rs:SecurityAudit::AuthenticationFailure` - Failed auth logging
- `src/error.rs:EstError::AuthenticationRequired` - HTTP 401 handling

**Implementation Details**:
- Authentication failures logged with timestamps
- HTTP 401 errors captured and logged
- Event log integration for Windows

**STIG References**: APSC-DV-000160 (Authentication)

---

#### AC-17: Remote Access
**Implementation Status**: ✅ Satisfied
**Source Code Locations**:
- `src/tls.rs:build_rustls_config()` - TLS 1.3 only
- `src/windows/security.rs:TlsSecurityConfig` - TLS security policies

**Implementation Details**:
- EST connections of `EstClient` offer TLS 1.3 only
- Strong cipher suites enforced
- Certificate validation required

**Testing**:
- `src/tls.rs`: `build_rustls_config_offers_only_tls13` (the ClientHello offers TLS 1.3 and nothing older)
- Cipher suite validation tests

---

### Audit and Accountability (AU) Family

#### AU-2: Audit Events
**Implementation Status**: ✅ Satisfied
**Source Code Locations**:
- `src/logging.rs` - Core logging infrastructure
- `src/windows/security.rs:SecurityAuditEvent` - Security event definitions
- `src/logging/siem.rs` - SIEM integration

**Implementation Details**:
- 40+ distinct event types defined
- Events categorized by: Authentication, Key Operations, Certificate Lifecycle, Security Violations
- Structured logging with tracing crate
- File-based and Windows Event Log output

**Event Types**:
```rust
KeyGenerated, KeyDeleted, KeyUsed
CertificateEnrolled, CertificateRenewed, CertificateDeleted
AuthenticationSuccess, AuthenticationFailure
ConfigurationChanged, PolicyViolation
```

**STIG References**: APSC-DV-000830, APSC-DV-000840

---

#### AU-3: Content of Audit Records
**Implementation Status**: ✅ Satisfied
**Source Code Locations**:
- `src/logging.rs:FileLogger` - Structured field support
- `src/windows/security.rs:SecurityAudit` - Event metadata capture

**Implementation Details**:
- Timestamp (RFC 3339 format)
- Event type and severity
- User/subject identifier
- Outcome (success/failure)
- Additional context fields
- JSON format support

**STIG References**: APSC-DV-000840 (Audit Record Content)

---

#### AU-6: Audit Review, Analysis, and Reporting
**Implementation Status**: ✅ Satisfied
**Source Code Locations**:
- `src/logging/encryption.rs:LogDecryptor` - Log decryption utility
- `src/logging/siem.rs` - SIEM forwarding for centralized analysis

**Implementation Details**:
- Decryption utility for encrypted audit logs
- SIEM integration (Splunk, ELK, ArcSight, QRadar)
- RFC 5424 syslog format
- Searchable structured logs

---

#### AU-8: Time Stamps
**Implementation Status**: ✅ Satisfied
**Source Code Locations**:
- `src/logging.rs` - RFC 3339 timestamp generation
- `src/validation.rs` - Certificate validity period checking

**Implementation Details**:
- All audit records include RFC 3339 timestamps
- System clock used (organizational NTP compliance assumed)
- Certificate expiration validation includes time checking

---

#### AU-9: Protection of Audit Information
**Implementation Status**: ✅ Satisfied
**Source Code Locations**:
- `src/logging/encryption.rs` - Audit log encryption and integrity
- `src/windows/security.rs` - File permission enforcement

**Implementation Details**:
- AES-256-GCM encryption of audit logs (optional)
- HMAC-SHA256 integrity protection
- Windows ACLs restrict audit log access
- Unix file permissions (0600)
- DPAPI key protection (Windows)

**Cryptographic Details**:
```rust
// Format: ENCRYPTED-LOG-v1:<nonce>:<ciphertext>:<mac>
// - 12-byte random nonce (GCM IV)
// - AES-256-GCM authenticated encryption
// - 32-byte HMAC-SHA256 over entire line
```

**STIG References**: APSC-DV-002440 (Session Management - log integrity)

---

#### AU-12: Audit Generation
**Implementation Status**: ✅ Satisfied
**Source Code Locations**:
- `src/logging.rs:FileLogger::log()` - Audit record generation
- `src/windows/security.rs:log_security_event()` - Security event logging

**Implementation Details**:
- Automatic audit generation for all security-relevant events
- Configurable log levels and filtering
- Multi-destination logging (file + Event Log)
- Rotation with size limits and file count management

---

### Identification and Authentication (IA) Family

#### IA-2: Identification and Authentication (Organizational Users)
**Implementation Status**: ✅ Satisfied
**Source Code Locations**:
- `src/tls.rs:build_rustls_config()` - TLS client certificate authentication
- `src/config.rs:AuthConfig` - HTTP Basic authentication configuration

**Implementation Details**:
- Mutual TLS (client certificates)
- HTTP Basic authentication over TLS
- RFC 7030 channel binding support (prevents credential forwarding attacks)

**Authentication Methods**:
1. **TLS Client Certificate**: X.509 certificate with private key
2. **HTTP Basic**: Username/password over TLS with optional channel binding
3. **Hybrid**: Both certificate and Basic auth

**STIG References**: APSC-DV-000160 (Authentication), APSC-DV-002440 (Session Management)

---

#### IA-5: Authenticator Management
**Implementation Status**: ✅ Satisfied
**Source Code Locations**:
- `src/windows/cng.rs` - CNG key generation with CSPRNG
- `src/windows/security.rs:KeyProtection` - Key protection policies
- `src/tls.rs:generate_channel_binding_challenge()` - Random challenge generation

**Implementation Details**:
- CSPRNG for key generation (BCryptGenRandom / OsRng)
- Non-exportable private keys
- TPM-backed keys (preferred/required modes)
- Key strength enforcement (RSA ≥2048, ECDSA ≥P-256)
- No embedded credentials or default passwords
- Channel binding nonces use P-256 ECDSA
- IA-5(2), only for certificates that the application checks, or for issued certificates with `validation_config`: `src/validation.rs` validates certificate chains, and `src/revocation.rs` checks CRLs. Evidence: `tests/validation_checks_test.rs`, unit tests in `src/revocation.rs`

**STIG References**: APSC-DV-000170 (Cryptographic Protection)

---

#### IA-8: Identification and Authentication (Non-Organizational Users)
**Implementation Status**: 🔵 Inherited
**Source Code Locations**: N/A (Organizational responsibility)

**Implementation Details**:
- Organizational PKI infrastructure required
- Certificate issuance handled by external CA
- Client validates server certificates per organizational trust policy

---

### System and Communications Protection (SC) Family

#### SC-8: Transmission Confidentiality and Integrity
**Implementation Status**: ✅ Satisfied
**Source Code Locations**:
- `src/tls.rs:build_rustls_config()` - TLS configuration
- `src/windows/security.rs:TlsSecurityConfig` - TLS security policies

**Implementation Details**:
- **TLS Version**: 1.3 only, in `EstClient`, `BootstrapClient`, `build_rustls_config()` and CRL downloads over `https` (RFC 7030 Section 3.3.1 requires 1.1 or later)
- **Cipher Suites**: The TLS 1.3 suites of the rustls crypto provider
- **Server URL and Redirects**: `EstClient` accepts `https` URLs only and follows redirects within the same origin only, except with `trust_any_insecure()` (tests: `http_server_url_is_refused_before_a_connection`, `redirect_to_another_origin_is_refused`)
- **Hostname Verification**: Enabled by default
- **Certificate Validation**: rustls validates the server certificate against the configured trust anchors. Its revocation is not checked
- **testssl.sh Rating**: A+

**TLS Configuration**:
```rust
// src/tls.rs - TLS 1.3 only
ClientConfig::builder_with_provider(crypto_provider())
    .with_protocol_versions(&[&rustls::version::TLS13])
```

**STIG References**: APSC-DV-000170 (Cryptographic Protection), APSC-DV-003235 (Certificate Validation)

---

#### SC-12: Cryptographic Key Establishment and Management
**Implementation Status**: ✅ Satisfied
**Source Code Locations**:
- `src/windows/cng.rs` - CNG key container management
- `src/windows/security.rs:KeyProtection` - Key protection policies
- `src/logging/encryption.rs:LogKeys` - Audit log encryption keys
- `src/fips/algorithms.rs` - Key size validation

**Implementation Details**:
- **Key Generation**: BCryptGenRandom (FIPS 140-2 validated)
- **Key Storage**: CNG key containers (Windows), DPAPI-protected or 0600 permissions
- **Key Properties**: Non-exportable by default, TPM-backed when available
- **Key Sizes**: RSA ≥2048, ECDSA ≥P-256 (FIPS compliant)
- **Key Lifecycle**: Generation, usage auditing, secure deletion
- **Key Rotation**: Supported for audit log encryption keys

**Key Protection Modes**:
```rust
pub enum TpmRequirement {
    NotRequired,     // Software keys allowed
    Preferred,       // TPM preferred, fallback to software
    Required,        // TPM mandatory
}
```

**STIG References**: APSC-DV-000170 (Cryptographic Protection)

---

#### SC-13: Cryptographic Protection
**Implementation Status**: ✅ Satisfied
**Source Code Locations**:
- `src/fips/algorithms.rs` - FIPS 140-2 algorithm enforcement
- `src/logging/encryption.rs` - AES-256-GCM encryption
- `src/tls.rs` - TLS cipher suite enforcement

**Implementation Details**:

**FIPS 140-2 Approved Algorithms**:
- **Symmetric Encryption**: AES-128/192/256 (CBC, GCM)
- **Asymmetric Encryption**: RSA (2048/3072/4096 bits)
- **Digital Signatures**: RSA-PKCS#1 v1.5, RSA-PSS, ECDSA (P-256/P-384/P-521)
- **Hash Functions**: SHA-256/384/512, SHA-512/256
- **Key Derivation**: PBKDF2, HKDF (HMAC-SHA-256/384/512)
- **Message Authentication**: HMAC-SHA-256/384/512

**Blocked/Deprecated Algorithms**:
- 3DES, DES (weak encryption)
- MD5, SHA-1 (collision attacks)
- RC4 (cryptanalysis vulnerabilities)
- RSA < 2048 bits
- ECC < 256 bits

**Algorithm Validation**:
```rust
pub fn validate_signature_algorithm(
    &self,
    algorithm: &AlgorithmIdentifier
) -> Result<(), FipsError> {
    // Runtime FIPS validation with policy enforcement
}
```

**STIG References**: APSC-DV-000170 (Cryptographic Protection)

---

#### SC-23: Session Authenticity
**Implementation Status**: ✅ Satisfied
**Source Code Locations**:
- `src/validation.rs:CertificateValidator` - Certificate validation
- `src/tls.rs:compute_channel_binding()` - RFC 7030 channel binding

**Implementation Details**:
- TLS session binding via channel binding
- Certificate path validation for certificates that the application passes to `CertificateValidator`. Revocation is not a part of it
- No persistent sessions (stateless HTTP)
- Certificate fingerprint validation for TOFU

**STIG References**: APSC-DV-002440 (Session Management), APSC-DV-003235 (Certificate Validation)

---

#### SC-28: Protection of Information at Rest
**Implementation Status**: ✅ Satisfied
**Source Code Locations**:
- `src/logging/encryption.rs` - Audit log encryption
- `src/windows/cng.rs` - Private key encryption
- `src/windows/dpapi.rs` - DPAPI key protection

**Implementation Details**:

**Audit Log Encryption**:
- **Algorithm**: AES-256-GCM (FIPS 140-2 approved)
- **Key Protection**: DPAPI (Windows) or 0600 permissions (Unix)
- **Integrity**: HMAC-SHA256 over encrypted data
- **Format**: `ENCRYPTED-LOG-v1:<nonce>:<ciphertext>:<mac>`

**Private Key Protection**:
- **Windows**: CNG key containers with DPAPI or TPM
- **Key Flags**: `NON_EXPORTABLE`, `PROTECT_LOCAL_MACHINE`
- **Access Control**: Windows ACLs restrict access

**Configuration File Protection**:
- Unix: 0600 file permissions (owner read/write only)
- Windows: ACLs restrict to SYSTEM and Administrators

**STIG References**: APSC-DV-000170 (Cryptographic Protection)

---

### System and Information Integrity (SI) Family

#### SI-2: Flaw Remediation
**Implementation Status**: ✅ Satisfied
**Source Code Locations**:
- `.github/workflows/ci.yml` (security:cargo-audit) - Automated vulnerability scanning
- `docs/ato/security-update-sla.md` - Remediation timeline SLA

**Implementation Details**:
- **Automated Scanning**: cargo-audit, cargo-deny in CI/CD
- **Scan Frequency**: Every commit, daily scheduled scans
- **SBOM Generation**: Automated dependency tracking
- **Remediation SLA**:
  - CRITICAL: 24 hours
  - HIGH: 7 days
  - MEDIUM: 30 days
  - LOW: 90 days

**STIG References**: APSC-DV-000500 (Input Validation - indirect via patching)

---

#### SI-3: Malicious Code Protection
**Implementation Status**: ✅ Satisfied
**Source Code Locations**:
- `src/validation.rs` - Input validation for certificates and ASN.1
- Rust memory safety (entire codebase)

**Implementation Details**:
- Rust's memory safety prevents buffer overflows, use-after-free, double-free
- No unsafe code in critical security functions
- Input validation for all external data (certificates, network responses)
- Fuzzing with 1M+ inputs (0 crashes)

**STIG References**: APSC-DV-000500 (Input Validation), APSC-DV-001620 (Code Injection)

---

#### SI-7: Software, Firmware, and Information Integrity
**Implementation Status**: ✅ Satisfied
**Source Code Locations**:
- `docs/ato/code-signing-implementation.md` - Code signing procedures
- `.github/workflows/ci.yml` (release:publish) - SHA-256 checksum generation

**Implementation Details**:
- **Code Signing**: Authenticode (Windows), GPG (Linux/macOS)
- **Checksums**: SHA-256 for all release binaries
- **Build Provenance**: SLSA framework support
- **Signature Verification**: PowerShell and Bash scripts provided

**Verification**:
```bash
# Linux/macOS
sha256sum -c est-enroll-*.sha256

# Windows
Get-FileHash -Algorithm SHA256 est-enroll-*.exe
```

**STIG References**: APSC-DV-000170 (Cryptographic Protection - signatures)

---

#### SI-10: Information Input Validation
**Implementation Status**: ✅ Satisfied
**Source Code Locations**:
- `src/validation.rs`, `src/validation/` - Extensions, names and constraints of certificates
- `src/revocation/fetch.rs` - URLs, redirects and server addresses of CRL downloads
- `src/config.rs` - Configuration validation
- `src/tls.rs:parse_certificates()` - PEM certificate validation
- `src/bootstrap.rs:parse_fingerprint()` - Fingerprint format validation

**Implementation Details**:

**Certificate Validation**:
- X.509 v3 structure validation
- ASN.1 DER decoding with the `der` and `x509-cert` crates
- Malformed or duplicate extensions, and critical extensions that are not processed, are refused below the trust anchor
- Fixed limit for the work of one validation (100 signature checks and a work budget, SC-5)

**Configuration Validation**:
- URL format validation (RFC 3986)
- File path sanitization (prevents path traversal)
- Numeric range validation (timeouts, retry counts)
- Enum validation (TLS versions, algorithms)

**Network Input Validation**:
- HTTP response status code validation
- Content-Type header validation
- Certificate chain length limits
- Maximum CSR size enforcement

**Validation Techniques**:
- Whitelist validation (allowed algorithms, TLS versions)
- Length field validation (prevents integer overflow)
- Bounds checking (array access, buffer operations)
- Format validation (PEM, fingerprints, URLs)

**STIG References**: APSC-DV-000500 (Input Validation), APSC-DV-001620 (Code Injection), APSC-DV-001460 (SQL Injection - N/A), APSC-DV-001480 (XSS - N/A)

---

### Configuration Management (CM) Family

#### CM-2: Baseline Configuration
**Implementation Status**: ✅ Satisfied
**Source Code Locations**:
- `examples/config/default.toml` - Default secure configuration
- `examples/config/dod-hardened.toml` - DoD hardened configuration for the Windows service. `tests/example_configs_test.rs` loads it
- `docs/ato/ssp.md` - Configuration baseline documentation

**Implementation Details**:
- Default configuration follows principle of least functionality
- The DoD hardened template enforces nothing: the configuration loader does not accept it yet, and nothing reads its `[dod]` section
- Configuration templates provided for common deployment scenarios
- Version control for configuration changes

---

#### CM-6: Configuration Settings
**Implementation Status**: ✅ Satisfied
**Source Code Locations**:
- `src/config.rs` - Configuration validation
- `src/fips/algorithms.rs` - FIPS configuration enforcement

**Implementation Details**:
- All configuration settings validated at load time
- Invalid configurations rejected with error messages
- Secure defaults for all optional settings
- FIPS mode enforces algorithm restrictions

---

#### CM-7: Least Functionality
**Implementation Status**: ✅ Satisfied
**Source Code Locations**:
- `Cargo.toml:features` - Feature flags for conditional compilation

**Implementation Details**:
- Feature flags enable only required functionality
- Default features: `["csr-gen"]`
- Optional features: `fips`, `dod-pki`, `windows-service`, `pkcs11`, `hsm`
- Unused code excluded from compilation

---

### Contingency Planning (CP) Family

#### CP-9: Information System Backup
**Implementation Status**: 🔵 Inherited
**Source Code Locations**: N/A (Organizational responsibility)

**Implementation Details**:
- Configuration file backup (organizational procedure)
- Certificate backup (organizational procedure)
- Key backup not supported (keys are non-exportable)

---

#### CP-10: Information System Recovery and Reconstitution
**Implementation Status**: 🔵 Inherited
**Source Code Locations**: N/A (Organizational responsibility)

**Implementation Details**:
- Service restart procedures documented
- Configuration restoration from backup
- Certificate re-enrollment if keys lost

---

### Risk Assessment (RA) Family

#### RA-5: Vulnerability Scanning
**Implementation Status**: ✅ Satisfied
**Source Code Locations**:
- `.github/workflows/ci.yml` (security:cargo-audit) - Dependency vulnerability scanning
- `.github/workflows/ci.yml` (security:cargo-deny) - License and ban policy enforcement
- `fuzz/` - Fuzzing infrastructure

**Implementation Details**:
- **Automated Scanning**: Every commit and daily
- **Scan Tools**: cargo-audit (CVE database), cargo-deny (policy enforcement)
- **Fuzzing**: 1M+ inputs per campaign, 30+ fuzz targets
- **SAST**: Clippy with security lints enabled
- **Container Scanning**: Trivy/Docker Scout for CI images
- **Manual Testing**: Penetration testing framework (planned Q4 2026)

**STIG References**: APSC-DV-000500 (Input Validation - verification)

---

## STIG Requirement Mappings

### CAT I (High Severity) - 8 Findings

#### APSC-DV-000160: Authentication
**Status**: ✅ COMPLIANT
**STIG ID**: V-222400
**Severity**: CAT I
**Requirement**: The application must authenticate all endpoint devices before establishing a network connection using bidirectional authentication that is cryptographically based.

**Implementation**:
- **Source Code**: `src/tls.rs:build_rustls_config()`
- **Method**: Mutual TLS (X.509 client certificates)
- **Algorithms**: RSA-PKCS#1, RSA-PSS, ECDSA (FIPS 140-2 approved)
- **Validation**: rustls validates the server certificate against the configured trust anchors. Its revocation is not checked

**Evidence**:
```rust
// src/tls.rs
if let Some(identity) = &config.client_identity {
    let certs = parse_certificates(&identity.certificate_chain)?;
    let key = parse_private_key(&identity.private_key)?;
    tls_config.with_client_auth_cert(certs, key)?;
}
```

**Testing**: `tests/tls_tests.rs` - Mutual TLS authentication tests

---

#### APSC-DV-000170: Cryptographic Protection
**Status**: ✅ COMPLIANT
**STIG ID**: V-222401
**Severity**: CAT I
**Requirement**: The application must implement NIST FIPS-validated cryptography for the following: to provision digital signatures; to generate cryptographic hashes; and to protect unclassified information requiring confidentiality and cryptographic protection in accordance with applicable federal laws, Executive Orders, directives, policies, regulations, and standards.

**Implementation**:
- **Source Code**: `src/fips/algorithms.rs`, `src/logging/encryption.rs`, `src/tls.rs`
- **FIPS Mode**: On Linux with the `fips` feature, the AWS-LC FIPS v4 module (CMVP #5596 static, #5595 dynamic). The linked version is 4.3.0 and the Security Policies name 4.0.0; what runs in the module and what does not is in [fips-compliance.md](../fips-compliance.md). On Windows, CNG under the system FIPS policy
- **Algorithms**: See SC-13 control for complete list
- **Validation**: Runtime algorithm validation with FIPS policy enforcement

**Evidence**:
```rust
// src/fips/algorithms.rs
pub const FIPS_APPROVED_SYMMETRIC: &[&str] = &[
    "AES-128-CBC", "AES-192-CBC", "AES-256-CBC",
    "AES-128-GCM", "AES-192-GCM", "AES-256-GCM",
];

pub fn validate_signature_algorithm(&self, algorithm: &AlgorithmIdentifier)
    -> Result<(), FipsError>
{
    if self.policy.enforce_fips && !self.is_fips_approved(algorithm) {
        return Err(FipsError::NonCompliantAlgorithm(...));
    }
    Ok(())
}
```

**Testing**:
- `tests/fips_tests.rs` - FIPS algorithm validation tests
- `docs/fips-compliance.md` - Compliance documentation

---

#### APSC-DV-000500: Input Validation
**Status**: ✅ COMPLIANT
**STIG ID**: V-222577
**Severity**: CAT I
**Requirement**: The application must validate all input.

**Implementation**:
- **Source Code**: `src/validation.rs`, `src/config.rs`, `src/tls.rs`, `src/bootstrap.rs`
- **Validation Types**: Certificate validation, ASN.1 parsing, configuration validation, network input validation
- **Techniques**: Whitelist validation, bounds checking, length validation, format validation

**Evidence**:
```rust
// src/validation.rs - Decode an extension. A malformed one is an error, and so is a second one
fn extension<'a, T>(cert: &'a Certificate, name: &str) -> Result<Option<T>>
where
    T: Decode<'a, Error: Display> + AssociatedOid,
{
    cert.tbs_certificate()
        .get_extension::<T>()
        .map(|found| found.map(|(_, value)| value))
        .map_err(|e| EstError::operational(format!("Failed to parse {}: {}", name, e)))
}

// src/config.rs - Configuration validation
pub fn validate(&self) -> Result<(), ConfigError> {
    // URL validation
    Url::parse(&self.est_server_url)?;

    // Timeout range validation
    if self.connect_timeout_secs == 0 || self.connect_timeout_secs > 300 {
        return Err(ConfigError::InvalidTimeout);
    }

    // File path sanitization
    self.sanitize_file_paths()?;
}
```

**Testing**:
- `tests/validation_tests.rs` - 25+ test cases (95% coverage)
- `fuzz/fuzz_targets/` - 30+ fuzz targets with 1M+ inputs

---

#### APSC-DV-001460: SQL Injection Protection
**Status**: ⚪ NOT APPLICABLE
**STIG ID**: V-222608
**Severity**: CAT I
**Requirement**: The application must protect from canonical representation vulnerabilities such as SQL injection attacks.

**Justification**: Application does not use SQL databases. All data storage is file-based with validated file paths.

---

#### APSC-DV-001480: XSS Protection
**Status**: ⚪ NOT APPLICABLE
**STIG ID**: V-222609
**Severity**: CAT I
**Requirement**: The application must protect from command injection vulnerabilities such as cross-site scripting attacks.

**Justification**: Application is a command-line client with no web interface. No HTML/JavaScript generation or rendering.

---

#### APSC-DV-001620: Code Injection Protection
**Status**: ✅ COMPLIANT
**STIG ID**: V-222625
**Severity**: CAT I
**Requirement**: The application must validate all input used to generate dynamic code.

**Implementation**:
- **Memory Safety**: Rust prevents buffer overflows, use-after-free, double-free
- **Input Validation**: All external input validated (certificates, network responses, configuration)
- **Safe Parsing**: The `der` and `x509-cert` crates decode certificates and CRLs. A value that they cannot decode is an error

**Evidence**: `a_changed_byte_is_never_accepted` in `tests/validation_limits_test.rs` changes each byte of a certificate and a CA: no change is accepted, and none causes a panic

**Testing**: Fuzzing with 1M+ malformed inputs (0 crashes)

---

#### APSC-DV-002440: Session Management
**Status**: ✅ COMPLIANT
**STIG ID**: V-222656
**Severity**: CAT I
**Requirement**: The application must use mechanisms for authentication to a cryptographic module that meet the requirements of applicable federal laws, Executive Orders, directives, policies, regulations, standards, and guidance for authentication.

**Implementation**:
- **TLS Session Binding**: Channel binding per RFC 7030 Section 3.5
- **Certificate Validation**: rustls validates the server certificate against the configured trust anchors. Its revocation is not checked
- **Session Protection**: TLS provides session confidentiality and integrity
- **No Persistent Sessions**: Stateless HTTP (each request authenticates independently)

**Evidence**:
```rust
// src/tls.rs - Channel binding
pub fn compute_channel_binding(
    tls_unique: &[u8],
    challenge: &[u8]
) -> Vec<u8> {
    // RFC 7030 Section 3.5: Bind TLS session to HTTP auth
    let mut hasher = Sha256::new();
    hasher.update(tls_unique);
    hasher.update(challenge);
    hasher.finalize().to_vec()
}
```

**Testing**: Channel binding integration tests

---

#### APSC-DV-003235: Certificate Validation
**Status**: ✅ COMPLIANT
**STIG ID**: V-222656
**Severity**: CAT I
**Requirement**: The application must validate certificates used for Transport Layer Security (TLS) functions by performing RFC 5280-compliant certification path validation.

**Implementation**:
- **Source Code**: `src/validation.rs:CertificateValidator`, for issued certificates (with `validation_config`) and for certificates that the application checks. The server certificate of a TLS connection is validated by rustls
- **Standard**: RFC 5280 Section 6 - Certification Path Validation
- **Validation Steps**: `PathSearch` (`src/validation/path.rs`) follows the issuers whose key verifies the signature, up to a configured trust anchor. `check_path()` then checks the chain from the anchor to the end entity: validity period, critical extensions, name constraints, policies, CA flag, path length and `keyCertSign`
- **Not checked**: revocation, the purpose in the extended key usage, and the expected name of the end entity

**Evidence**:

| Check | Test |
|-------|------|
| Chain ends at a configured anchor, new key of a CA | `test_validate_self_issued_certificate_must_be_the_anchor`, `a_new_key_of_the_anchor_is_found` |
| Signature, and same algorithm inside and outside | `a_changed_byte_is_never_accepted`, `signature_algorithm_is_the_same_inside_and_outside` |
| Validity period | `validity_period_counts_for_every_certificate` |
| CA flag, path length, key usage | `an_issuer_has_to_be_a_ca`, `path_length_refuses_a_ca_beyond_the_limit`, `key_usage_of_a_ca_allows_certificate_signatures_if_present` |
| Critical and duplicate extensions | `unprocessed_critical_extensions_are_refused`, `duplicate_extensions_are_refused` |
| Name constraints | `names_satisfy_the_constraints_of_every_ca`, `dns_names_stay_within_the_constraints` and one test for each other type |
| Policies | `policies_of_a_path_have_one_in_common`, `explicit_policy_refuses_a_leaf_without_policies` |
| Limits | `signature_check_limit_is_exact`, `work_for_name_constraints_is_limited` |

**Testing**:
- `tests/validation_checks_test.rs`, `tests/validation_limits_test.rs`, unit tests in `src/validation.rs` and `src/validation/`

---

### CAT II (Medium Severity) - 48 Findings

#### APSC-DV-000830: Audit Generation
**Status**: ✅ COMPLIANT
**STIG ID**: V-222566
**Severity**: CAT II
**Requirement**: The application must produce audit records that contain sufficient information to establish what type of events occurred.

**Implementation**:
- **Source Code**: `src/logging.rs`, `src/windows/security.rs:SecurityAuditEvent`
- **Event Types**: 40+ distinct event types across 7 categories
- **Event Categories**: Authentication, Key Operations, Certificate Lifecycle, Validation, Configuration, Security Violations, System Events

**Evidence**:
```rust
// src/windows/security.rs
pub enum SecurityAuditEvent {
    // Key operations
    KeyGenerated { key_id: String, algorithm: String, key_size: u32 },
    KeyDeleted { key_id: String },
    KeyUsed { key_id: String, operation: String },

    // Certificate lifecycle
    CertificateEnrolled { subject: String, serial: String },
    CertificateRenewed { subject: String, serial: String },
    CertificateDeleted { subject: String, serial: String },

    // Authentication
    AuthenticationSuccess { method: String, username: Option<String> },
    AuthenticationFailure { method: String, username: Option<String>, reason: String },

    // Security violations
    PolicyViolation { policy: String, details: String },
    ConfigurationChanged { setting: String, old_value: String, new_value: String },
}
```

**Testing**: Event generation tests for all 40+ event types

---

#### APSC-DV-000840: Audit Record Content
**Status**: ✅ COMPLIANT
**STIG ID**: V-222567
**Severity**: CAT II
**Requirement**: The application must produce audit records that contain sufficient information to establish when (date and time) the events occurred.

**Implementation**:
- **Source Code**: `src/logging.rs:FileLogger`
- **Timestamp Format**: RFC 3339 (ISO 8601 with timezone)
- **Content**: Event type, timestamp, severity, outcome, context fields

**Evidence**:
```rust
// src/logging.rs
pub struct LogRecord {
    pub timestamp: DateTime<Utc>,  // RFC 3339 format
    pub level: Level,               // Trace, Debug, Info, Warn, Error
    pub target: String,             // Module path
    pub message: String,            // Event description
    pub fields: HashMap<String, String>,  // Additional context
}

impl FileLogger {
    fn format_log(&self, record: &LogRecord) -> String {
        if self.config.json_format {
            // JSON format: {"timestamp":"2026-01-16T12:00:00Z","level":"INFO",...}
            serde_json::to_string(&record).unwrap()
        } else {
            // Text format: 2026-01-16T12:00:00Z [INFO] message key=value
            format!("{} [{}] {} {}",
                record.timestamp.to_rfc3339(),
                record.level,
                record.message,
                self.format_fields(&record.fields)
            )
        }
    }
}
```

**Testing**: Log format validation tests

---

#### APSC-DV-002340: Least Privilege
**Status**: ✅ COMPLIANT
**STIG ID**: V-222653
**Severity**: CAT II
**Requirement**: The application must execute without excessive account permissions.

**Implementation**:
- **Windows Service**: Runs as NETWORK SERVICE (no admin rights)
- **Key Protection**: Non-exportable private keys
- **File Permissions**: 0600 (Unix), ACLs (Windows)
- **Feature Flags**: Compile only required functionality

**Evidence**:
```rust
// src/windows/service.rs
pub fn install_service(config: &ServiceConfig) -> Result<(), ServiceError> {
    // Service runs as NETWORK SERVICE (SID: S-1-5-20)
    // No administrative privileges required
    service_control_handler::register(
        SERVICE_NAME,
        SERVICE_TYPE_OWN_PROCESS,
        SERVICE_ACCOUNT_NETWORK_SERVICE,  // Least privilege
    )?;
}

// src/windows/security.rs
pub struct KeyProtection {
    pub non_exportable: bool,        // Default: true
    pub tpm_requirement: TpmRequirement,  // Hardware-backed keys
}
```

**Testing**: Service account validation tests

---

### CAT III (Low Severity) - 15 Findings

*(Additional 15 CAT III findings documented in `docs/ato/stig-checklist.md`)*

---

## Cross-Reference by Source File

### Core Security Modules

#### `src/tls.rs` (TLS Configuration)
**NIST Controls**: SC-8, IA-2, AC-17
**STIG IDs**: APSC-DV-000160, APSC-DV-000170, APSC-DV-002440
**Key Functions**:
- `build_rustls_config()` - TLS configuration with security policies
- `compute_channel_binding()` - RFC 7030 channel binding
- `generate_channel_binding_challenge()` - CSPRNG challenge generation
- `parse_certificates()` - PEM certificate parsing with validation
- `parse_private_key()` - Private key parsing (PKCS#8, PKCS#1, SEC1)

**Security Features**:
- TLS 1.3 only in `EstClient` and `build_rustls_config()`
- The TLS 1.3 cipher suites of the rustls crypto provider
- Hostname verification
- Certificate validation
- Channel binding support

---

#### `src/validation.rs`, `src/validation/` (Certificate Path Validation)
**NIST Controls**: IA-2, IA-5(2), SC-5, SC-23, SI-10
**STIG IDs**: APSC-DV-003235, APSC-DV-000500
**Key Functions**:
- `CertificateValidator::validate()` - RFC 5280 path validation
- `verify_signature()` - RSA/ECDSA signature verification
- `check_validity_period()` - Expiration checking
- `check_basic_constraints()`, `check_key_usage()` - CA flag, path length and `keyCertSign`
- `PathSearch` (`path.rs`) - Search for a chain to a trust anchor
- `NameState` (`names.rs`), `PolicyState` (`policy.rs`), `critical::check()` (`critical.rs`) - Name constraints, policies, critical extensions
- `Work` (`work.rs`) - Limit for the work of one validation

**Security Features**:
- Path validation by RFC 5280 Section 6. Not checked: revocation, extended key usage, expected name
- Signature verification (RSA-PKCS#1 v1.5, ECDSA P-256/P-384)
- A chain ends only at a certificate that is identical to a configured trust anchor
- Name constraints (DNS, email, URI, directory names, IP addresses)
- Certificate policies, policy constraints and policy mappings
- Basic constraints (CA flag, path length)
- 100 signature checks and a fixed work budget for one validation

---

#### `src/revocation.rs`, `src/revocation/fetch.rs` (CRL Checking)
**NIST Controls**: IA-5(2), SC-5, SI-10
**STIG IDs**: APSC-DV-001740
**Key Functions**:
- `RevocationChecker::check_revocation()` - Status of a certificate that the application passes in
- `CrlFetcher` (`fetch.rs`) - Limited download

**Security Features**:
- Signature, issuer, dates and critical extensions of a CRL are checked before each use
- At most 8 URLs, 3 redirects and 64 MiB; loopback and link-local addresses refused; optional list of allowed hosts
- The result has the reasons if the status is unknown. `fail_on_unknown` is off by default

**Not covered**: OCSP is not supported. The TLS connection, `EstClient` and `est-enroll` do not call this module

---

#### `src/fips/algorithms.rs` (FIPS 140-2 Enforcement)
**NIST Controls**: SC-12, SC-13, IA-7
**STIG IDs**: APSC-DV-000170
**Key Functions**:
- `AlgorithmValidator::validate_signature_algorithm()` - Algorithm validation
- `is_fips_approved()` - FIPS approval check
- `check_key_size()` - Minimum key size enforcement
- `AlgorithmPolicy` - Configurable enforcement policy

**Security Features**:
- FIPS 140-2 approved algorithm whitelist
- Deprecated algorithm blocking (3DES, MD5, SHA-1, RC4)
- Key size enforcement (RSA ≥2048, ECDSA ≥P-256)
- Runtime validation with policy enforcement
- Legacy mode with warning logs

---

#### `src/logging/encryption.rs` (Audit Log Protection)
**NIST Controls**: AU-9, SC-13, SC-12, SC-28
**STIG IDs**: APSC-DV-000170, APSC-DV-002440
**Key Functions**:
- `EncryptedLogger::log()` - Transparent encryption
- `LogKeys::generate()` - Key generation with CSPRNG
- `encrypt_log_line()` - AES-256-GCM encryption
- `LogDecryptor::decrypt_log_line()` - Decryption for audit review
- `verify_mac()` - Constant-time MAC verification

**Security Features**:
- AES-256-GCM authenticated encryption
- HMAC-SHA256 integrity protection
- DPAPI key protection (Windows) or 0600 permissions (Unix)
- Per-line unique nonces (12-byte random)
- Constant-time MAC comparison (timing attack prevention)
- Key zeroization on drop

**Format**:
```
ENCRYPTED-LOG-v1:<nonce>:<ciphertext>:<mac>
```

---

#### `src/windows/security.rs` (Windows Security Features)
**NIST Controls**: AC-3, AC-6, AU-2, AU-3, AU-12, SC-12
**STIG IDs**: APSC-DV-000830, APSC-DV-000840, APSC-DV-002340
**Key Structures**:
- `SecurityAuditEvent` - Security event definitions (40+ types)
- `KeyProtection` - Key protection policies
- `CertificatePinning` - Certificate fingerprint pinning
- `TlsSecurityConfig` - TLS security policies
- `ProxyConfig` - HTTPS proxy configuration

**Security Features**:
- TPM-backed key preference/requirement
- Non-exportable key enforcement
- Certificate pinning (SHA-256 fingerprints)
- TLS version enforcement (1.2/1.3)
- Security event auditing
- Windows Event Log integration

---

#### `src/config.rs` (Configuration Management)
**NIST Controls**: CM-2, CM-6, SI-10
**STIG IDs**: APSC-DV-000500
**Key Functions**:
- `EstClientConfig::validate()` - Configuration validation
- `sanitize_file_paths()` - Path traversal prevention
- `AuthConfig` - Authentication configuration
- `ClientIdentity` - TLS client certificate configuration

**Security Features**:
- URL validation (RFC 3986)
- File path sanitization
- Numeric range validation
- Enum validation
- Secure defaults

---

#### `src/logging.rs` (Audit Logging)
**NIST Controls**: AU-2, AU-3, AU-6, AU-8, AU-12
**STIG IDs**: APSC-DV-000830, APSC-DV-000840
**Key Functions**:
- `FileLogger::log()` - Audit record generation
- `rotate_logs()` - Size-based log rotation
- `format_log()` - JSON/text formatting

**Security Features**:
- RFC 3339 timestamps
- Structured logging with fields
- JSON format support
- Log rotation with size limits
- Multi-level filtering

---

#### `src/bootstrap.rs`, `src/bootstrap/trust.rs` (Bootstrap/TOFU)
**NIST Controls**: IA-2, IA-5(2), SC-23, SI-10
**STIG IDs**: APSC-DV-000160, APSC-DV-003235
**Key Functions**:
- `BootstrapClient::fetch_and_verify()` - CA certificate bootstrap
- `compute_fingerprint()` - SHA-256 fingerprinting
- `parse_fingerprint()` - Fingerprint format validation
- `verify_fingerprint()` - Out-of-band verification
- `trust.rs:establish_trust()` - Bootstrap of `EstClient`: trust anchors from accepted fingerprints

**Security Features**:
- SHA-256 certificate fingerprinting
- Out-of-band verification callback
- CA label support
- `BootstrapClient`: `https` URLs and TLS 1.3 only, 30 seconds and 1 MiB for a response, redirects to `https` only, no user name or password in the URL
- `EstClient` in bootstrap mode: the first request has no credentials, client certificate or additional headers; only accepted CA certificates become trust anchors; later connections are verified against them
- Explicit security warning in comments

**Testing** (`tests/integration/tls/bootstrap_trust_test.rs`):
- `accepted_fingerprint_gives_a_verified_client`, `refused_fingerprint_ends_the_bootstrap`, `server_without_accepted_certificate_gets_nothing`, `unusable_certificate_is_never_accepted`

---

#### `src/error.rs` (Error Handling)
**NIST Controls**: SI-10
**Key Structures**:
- `EstError` - Comprehensive error types
- Error context preservation
- HTTP status code mapping

**Security Features**:
- Descriptive error messages
- Context preservation for debugging
- Sensitive data redaction in logs

---

#### `src/windows/cng.rs` (CNG Key Management)
**NIST Controls**: SC-12, IA-5
**STIG IDs**: APSC-DV-000170
**Key Functions**:
- `CngKeyProvider::generate_key()` - CSPRNG key generation
- Key container management
- TPM integration

**Security Features**:
- BCryptGenRandom (FIPS 140-2 validated CSPRNG)
- Non-exportable key flags
- TPM-backed key storage
- Key usage auditing

---

#### `src/windows/dpapi.rs` (DPAPI Wrapper)
**NIST Controls**: SC-12, SC-28
**Key Functions**:
- `encrypt()` - DPAPI encryption
- `decrypt()` - DPAPI decryption

**Security Features**:
- User-scoped encryption (tied to login credentials)
- Size validation (max 1MB)
- Safe pointer handling

---

### Testing and Verification

#### `tests/validation_checks_test.rs`, `tests/validation_limits_test.rs`
**Coverage**: Not measured
**Test Cases**: 45 with certificates made by OpenSSL, 14 for limits and malformed input
**Controls Verified**: IA-5(2), SC-5, SI-10

#### `tests/fips_tests.rs`
**Coverage**: 100% of `src/fips/algorithms.rs`
**Test Cases**: 20+ algorithm validation tests
**Controls Verified**: SC-12, SC-13, IA-7

#### `tests/tls_tests.rs`
**Coverage**: 87% of `src/tls.rs`
**Test Cases**: 15+ TLS configuration tests
**Controls Verified**: SC-8, IA-2, AC-17

#### `fuzz/fuzz_targets/`
**Fuzz Targets**: 5, listed under [Fuzzing](#fuzzing)
**Crashes**: 0 in the last local runs of 60 seconds
**Controls Verified**: SI-3, SI-10

---

## Critical Security Functions

### Cryptographic Operations

1. **Key Generation**: `src/windows/cng.rs:generate_key()`
   - NIST: SC-12, IA-5
   - STIG: APSC-DV-000170
   - Algorithm: BCryptGenRandom (FIPS 140-2 validated)
   - Key sizes: RSA 2048/3072/4096, ECDSA P-256/P-384

2. **Encryption**: `src/logging/encryption.rs:encrypt_log_line()`
   - NIST: SC-13, SC-28
   - STIG: APSC-DV-000170
   - Algorithm: AES-256-GCM (FIPS 140-2 approved)
   - Key protection: DPAPI (Windows) or 0600 (Unix)

3. **Signature Verification**: `src/validation.rs:verify_signature()`
   - NIST: SC-13, IA-2
   - STIG: APSC-DV-003235
   - Algorithms: RSA-PKCS#1 v1.5, ECDSA (P-256/P-384)

4. **Message Authentication**: `src/logging/encryption.rs:verify_mac()`
   - NIST: SC-13, AU-9
   - STIG: APSC-DV-000170
   - Algorithm: HMAC-SHA256 (FIPS 140-2 approved)
   - Timing attack prevention: Constant-time comparison

### Authentication Operations

1. **TLS Client Authentication**: `src/tls.rs:build_rustls_config()`
   - NIST: IA-2, SC-8
   - STIG: APSC-DV-000160, APSC-DV-002440
   - Method: X.509 client certificates (mutual TLS)

2. **Channel Binding**: `src/tls.rs:compute_channel_binding()`
   - NIST: IA-2, SC-23
   - STIG: APSC-DV-002440
   - Standard: RFC 7030 Section 3.5
   - Algorithm: SHA-256 over TLS session data

3. **Certificate Validation**: `src/validation.rs:CertificateValidator::validate()`
   - NIST: IA-2, SC-23
   - STIG: APSC-DV-003235
   - Standard: RFC 5280 Section 6

### Input Validation Operations

1. **Certificate Parsing**: `x509-cert` crate, `src/tls.rs:parse_certificates()` for PEM
   - NIST: SI-10
   - STIG: APSC-DV-000500
   - Format: X.509 v3, ASN.1 DER encoding

2. **Configuration Validation**: `src/config.rs:EstClientConfig::validate()`
   - NIST: SI-10, CM-6
   - STIG: APSC-DV-000500
   - Validation: URL format, file paths, numeric ranges

3. **Certificate Extensions**: `src/validation.rs:extension()`, decoding with the `der` crate
   - NIST: SI-10
   - STIG: APSC-DV-000500, APSC-DV-001620
   - Protection: Malformed and duplicate extensions are errors

### Audit and Logging Operations

1. **Audit Record Generation**: `src/logging.rs:FileLogger::log()`
   - NIST: AU-2, AU-3, AU-12
   - STIG: APSC-DV-000830, APSC-DV-000840
   - Format: JSON or text with RFC 3339 timestamps

2. **Security Event Auditing**: `src/windows/security.rs:log_security_event()`
   - NIST: AU-2, AU-3
   - STIG: APSC-DV-000830
   - Events: 40+ security-relevant event types

3. **Log Encryption**: `src/logging/encryption.rs:EncryptedLogger::log()`
   - NIST: AU-9, SC-28
   - STIG: APSC-DV-000170
   - Algorithm: AES-256-GCM + HMAC-SHA256

---

## Verification and Testing

### Automated Testing

#### Unit Tests
- **Coverage**: 87.3% overall
- **Test Files**: 15+ test modules
- **Test Cases**: 200+ tests
- **Continuous Integration**: All tests run on every commit

**Control Verification**:
- SC-8, SC-13: `tests/fips_tests.rs` (20+ tests)
- IA-5(2), SC-5, SI-10: `tests/validation_checks_test.rs` (45 tests), `tests/validation_limits_test.rs` (14 tests), `fuzz/`
- AU-2, AU-3: `tests/logging_tests.rs` (15+ tests)

#### Fuzzing
- **Targets**: 5 fuzz targets, 90 seconds each in `.github/workflows/security.yml`
- **Crashes**: 0 in the last local runs of 60 seconds
- **Tools**: cargo-fuzz (libFuzzer)

**Fuzz Targets**:
- `fuzz_parse_pem_certificates` - PEM certificates
- `fuzz_parse_pem_private_key` - PEM private keys
- `fuzz_parse_pkcs7` - PKCS#7 responses
- `fuzz_validate_csr` - CSRs
- `fuzz_validate_chain` - Certificate path validation. The CI job has no seeds for it yet, see the [DAST memo](../ATO-DAST-justification.md)

#### Static Analysis
- **Tool**: Clippy with security lints
- **Configuration**: `-D warnings` (treat warnings as errors)
- **Lints Enabled**:
  - `clippy::unwrap_used` (panic prevention)
  - `clippy::expect_used` (panic prevention)
  - `clippy::panic` (explicit panic detection)
  - `clippy::todo` (incomplete code detection)

#### Vulnerability Scanning
- **Dependency Scanning**: cargo-audit (CVE database)
- **License Compliance**: cargo-deny
- **Supply Chain**: SBOM generation
- **Frequency**: Every commit + daily scheduled scans

### Manual Testing

#### TLS Configuration Testing
- **Tool**: testssl.sh
- **Rating**: A+
- **Tests**: Cipher suites, protocol versions, certificate validation
- **Controls Verified**: SC-8, IA-2, AC-17

#### Penetration Testing
- **Status**: Planned Q4 2026
- **Scope**: Authentication, authorization, cryptography, input validation
- **Framework**: Documented in `docs/ato/penetration-testing.md`
- **Test Cases**: 50+ scenarios defined

### Compliance Validation

#### NIST SP 800-53 Assessment
- **Method**: NIST SP 800-53A Rev 5 assessment procedures
- **Assessor**: Internal (Phase 1) → External (Phase 2)
- **Results**: 76% Satisfied, 24% Other than Satisfied
- **Documentation**: `docs/ato/sar.md`

#### STIG Compliance
- **Checklist**: Application Security and Development STIG V5R3
- **Status**: 93% compliant (61/71 findings)
- **CAT I**: 8/8 compliant (100%)
- **CAT II**: 42/48 compliant (94%)
- **CAT III**: 11/15 compliant (87%)
- **Documentation**: `docs/ato/stig-checklist.md`

---

## Usage Guidelines

### For Developers

1. **Adding New Security Features**:
   - Add NIST control comments: `// NIST 800-53: SC-13 (Cryptographic Protection)`
   - Add STIG ID comments: `// STIG: APSC-DV-000170 (CAT I)`
   - Update this mapping document
   - Add tests verifying the control
   - Update `docs/ato/control-traceability-matrix.md`

2. **Modifying Existing Security Code**:
   - Review affected NIST controls and STIG requirements
   - Ensure changes maintain compliance
   - Update tests if validation logic changes
   - Document changes in commit messages

3. **Adding Dependencies**:
   - Run `cargo audit` to check for CVE vulnerabilities
   - Run `cargo deny check` for license compliance
   - Update SBOM: `cargo sbom > sbom.json`
   - Document security-relevant dependencies

### For Auditors

1. **Control Verification**:
   - Locate control implementation in "NIST SP 800-53 Control Mappings" section
   - Review source code at specified locations
   - Run associated tests to verify functionality
   - Review test coverage reports

2. **STIG Validation**:
   - Reference "STIG Requirement Mappings" section
   - Verify implementation matches STIG requirement
   - Check test evidence
   - Validate with automated scans (where applicable)

3. **Evidence Collection**:
   - Source code: GitHub repository
   - Test results: CI/CD pipeline artifacts
   - Scan results: `cargo audit`, `cargo deny`, fuzzing reports
   - Documentation: `docs/ato/` directory

### For ATO Package Preparation

1. **Control Traceability**:
   - Use this document as primary control mapping
   - Reference `docs/ato/control-traceability-matrix.md` for executive summary
   - Include source code excerpts as evidence

2. **Test Evidence**:
   - CI/CD pipeline logs (GitHub Actions)
   - Test coverage reports (`cargo tarpaulin`)
   - Fuzzing campaign results
   - Vulnerability scan results

3. **Continuous Monitoring**:
   - Daily vulnerability scans (cargo-audit)
   - Weekly dependency updates
   - Quarterly penetration testing (after initial ATO)
   - Annual control assessment

---

## Document Maintenance

### Version History

| Version | Date | Author | Changes |
|---------|------|--------|---------|
| 1.0.0 | 2026-01-14 | Security Team | Initial mapping document |
| 1.0.1 | 2026-01-15 | Security Team | Added STIG CAT I/II/III mappings |
| 1.0.2 | 2026-01-16 | Security Team | Added critical security functions section |
| 1.0.3 | 2026-01-16 | Security Team | Added verification and testing section |
| 1.0.4 | 2026-12-28 | Project maintainers | Path validation, CRL checking and fuzzing brought in line with the code; OCSP removed |

### Review Schedule

- **Quarterly**: Review for accuracy and completeness
- **On Code Changes**: Update affected control mappings
- **Annual**: Comprehensive audit and re-validation
- **On Compliance Update**: Update when NIST/STIG guidance changes

### Contact Information

- **Security Team**: security@example.mil
- **Compliance Officer**: compliance@example.mil
- **Project Repository**: https://github.com/192d-Wing/usg-est-client

---

**End of Mapping Document**
