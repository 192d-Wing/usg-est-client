# Windows Auto-Enrollment Guide

This guide explains how to configure automated machine certificate enrollment using EST (RFC 7030) as a replacement for Microsoft Active Directory Certificate Services (ADCS) auto-enrollment.

## Table of Contents

1. [Overview](#overview)
2. [Configuration File Format](#configuration-file-format)
3. [Variable Expansion](#variable-expansion)
4. [Configuration Sections](#configuration-sections)
5. [Deployment Scenarios](#deployment-scenarios)
6. [Windows Integration](#windows-integration)
7. [Security Considerations](#security-considerations)
8. [Troubleshooting](#troubleshooting)

## Overview

The EST auto-enrollment system provides a modern, standards-based alternative to ADCS auto-enrollment:

- **Standards-Based**: Uses RFC 7030 (EST) instead of proprietary protocols
- **Cross-Platform**: Works on Windows, Linux, and macOS
- **Flexible Authentication**: Supports HTTP Basic, client certificates, and Windows Credential Manager
- **Automatic Renewal**: Background service monitors and renews certificates before expiration
- **Hardware Integration**: Supports Windows CNG, TPM, and PKCS#11 HSMs

### Comparison with ADCS Auto-Enrollment

| Feature | ADCS Auto-Enrollment | EST Auto-Enrollment |
|---------|---------------------|---------------------|
| Protocol | Proprietary (MS-WCCE) | RFC 7030 (EST) |
| Platform | Windows only | Cross-platform |
| Domain Required | Yes (Active Directory) | No |
| Certificate Stores | Windows Store only | Windows Store or PEM files |
| Key Storage | CNG, CSP | Software, CNG, TPM, PKCS#11 |
| Authentication | Kerberos, NTLM | HTTP Basic, Client Cert |
| Server Software | Windows Server + ADCS | Any EST server |

## Configuration File Format

Configuration files use TOML format with support for variable expansion. The file is typically located at:

- **Windows**: `C:\ProgramData\Department of War\EST\config.toml`
- **Linux**: `/etc/est/config.toml`
- **macOS**: `/etc/est/config.toml`

You can also override the location using the `EST_CONFIG_PATH` environment variable.

### Minimal Configuration

```toml
[server]
url = "https://est.example.com"

[certificate]
common_name = "${COMPUTERNAME}.${USERDNSDOMAIN}"
```

### IDE Support

All example configuration files include a JSON schema reference for IDE autocompletion:

```toml
# yaml-language-server: $schema=../../schema/est-config.schema.json
```

This enables IntelliSense, validation, and inline documentation in VS Code, IntelliJ, and other modern editors.

## Variable Expansion

Configuration values support variable expansion using `${VARIABLE_NAME}` syntax. This allows machine-specific values to be computed at runtime.

### Supported Variables

| Variable | Description | Example (Windows) | Example (Unix) |
|----------|-------------|-------------------|----------------|
| `${COMPUTERNAME}` | Computer/hostname | `DESKTOP-ABC123` | `webserver` |
| `${USERDNSDOMAIN}` | DNS domain suffix | `corp.contoso.com` | `example.com` |
| `${USERDOMAIN}` | NetBIOS domain | `CORP` | N/A |
| `${USERNAME}` | Current username | `jsmith` | `jsmith` |
| `${HOME}` | Home directory | `C:\Users\jsmith` | `/home/jsmith` |
| `${USERPROFILE}` | User profile dir | `C:\Users\jsmith` | `/home/jsmith` |
| `${PROGRAMDATA}` | Program data dir | `C:\ProgramData` | `/var/lib` |
| `${LOCALAPPDATA}` | Local app data | `C:\Users\...\AppData\Local` | `~/.local/share` |
| `${TEMP}` | Temp directory | `C:\Users\...\AppData\Local\Temp` | `/tmp` |

### Custom Variables

Any environment variable can be referenced. If the variable is not found, it is left unchanged:

```toml
[certificate]
# Uses environment variable MY_CUSTOM_CN if set
common_name = "${MY_CUSTOM_CN}"
```

`${VARIABLE_NAME:default}` gives a value to use if the variable is not set. The default ends
at the first `}`:

```toml
[server]
url = "${EST_SERVER_URL:https://est.example.com}"
```

### Examples

```toml
# Machine certificate CN with domain
common_name = "${COMPUTERNAME}.${USERDNSDOMAIN}"
# Result: DESKTOP-ABC123.corp.contoso.com

# Machine account username (Active Directory style)
username = "${COMPUTERNAME}$"
# Result: DESKTOP-ABC123$

# Subject Alternative Names
dns = ["${COMPUTERNAME}.${USERDNSDOMAIN}", "${COMPUTERNAME}"]
# Result: ["DESKTOP-ABC123.corp.contoso.com", "DESKTOP-ABC123"]
```

## Configuration Sections

### [server]

EST server connection settings.

```toml
[server]
# EST server URL (required, must be HTTPS)
url = "https://est.example.com"

# Optional CA label for multi-CA deployments
# When set, URLs become: /.well-known/est/{ca_label}/{operation}
ca_label = "machines"

# Request timeout in seconds (default: 60)
timeout_seconds = 60
```

### [trust]

Server certificate trust verification.

```toml
[trust]
# Trust mode: "webpki", "explicit", "bootstrap", or "insecure"
mode = "explicit"

# Path to CA certificate bundle (PEM format)
# Required when mode is "explicit"
ca_bundle_path = "C:\\ProgramData\\Department of War\\EST\\ca-bundle.pem"

# Expected CA fingerprint for bootstrap mode
# Format: SHA-256 hash with optional colons
bootstrap_fingerprint = "sha256:AB:CD:EF:01:23:45:67:89:..."
```

**Trust Modes:**

- **`webpki`**: Use Mozilla's root CA store (default, suitable for public CAs)
- **`explicit`**: Use specific CA certificates from `ca_bundle_path` (recommended for enterprise)
- **`bootstrap`**: Trust-On-First-Use with fingerprint verification (initial setup only)
- **`insecure`**: Accept any certificate (TESTING ONLY, never use in production)

### [authentication]

Authentication credentials for EST server.

```toml
[authentication]
# Authentication method: "none", "http_basic" or "client_cert"
method = "http_basic"

# --- HTTP Basic Authentication ---
username = "${COMPUTERNAME}$"
password_source = "env:EST_PASSWORD"

# --- Client Certificate Authentication (PEM files) ---
# method = "client_cert"
# cert_path = "C:\\ProgramData\\Department of War\\EST\\client.pem"
# key_path = "C:\\ProgramData\\Department of War\\EST\\client.key"
```

The service uses the same method for the first enrollment and for each renewal.

**Authentication Methods:**

- **`none`**: No authentication (rarely used, only for open enrollment)
- **`http_basic`**: Username/password in Authorization header
- **`client_cert`**: TLS client certificate (mutual TLS)

**Password Sources:**

- **`env:VARIABLE_NAME`**: Read from environment variable
- **`file:/path/to/file`**: Read from file (first line, trimmed)
- **`credential_manager`**: Windows Credential Manager (Windows only), with the server URL
  as target. **`credential_manager:TARGET`** uses another target

### [certificate]

Certificate request configuration (subject, SANs, extensions).

```toml
[certificate]
# Subject Distinguished Name fields
common_name = "${COMPUTERNAME}.${USERDNSDOMAIN}"  # Required
organization = "Example Corporation"
organizational_unit = "IT Department"
country = "US"  # ISO 3166-1 alpha-2 code
state = "Virginia"
locality = "Arlington"

[certificate.san]
# Subject Alternative Names
dns = [
    "${COMPUTERNAME}.${USERDNSDOMAIN}",
    "${COMPUTERNAME}",
    "alias.example.com"
]
ip = ["192.168.1.100", "10.0.1.100"]

[certificate.key]
# Key algorithm: "ecdsa-p256", "ecdsa-p384", "rsa-2048", "rsa-3072", "rsa-4096"
# Used by the Windows service only: est-enroll ignores it and makes ECDSA P-384 keys.
algorithm = "ecdsa-p256"

[certificate.extensions]
# Key usage flags
key_usage = ["digital_signature", "key_encipherment"]

# Extended key usage
extended_key_usage = ["client_auth", "server_auth"]
```

**Key Algorithms:**

- **`ecdsa-p256`**: ECDSA with P-256 curve (default of this setting, fast, small keys)
- **`ecdsa-p384`**: ECDSA with P-384 curve (higher security)
- **`rsa-2048`**: RSA 2048-bit (legacy compatibility)
- **`rsa-3072`**: RSA 3072-bit (balanced)
- **`rsa-4096`**: RSA 4096-bit (maximum security, slower)

Only the Windows service uses this setting. `est-enroll` ignores it and makes ECDSA P-384
keys, so a CA that allows only P-256 refuses its requests.

**Key Storage:** the service always makes keys in Windows CNG that cannot be exported. To
keep them in the TPM, set `storage.cng_provider`.

**Key Usage:** `digital_signature`, `key_encipherment` and `key_agreement`

**Extended Key Usage:** `client_auth` and `server_auth`

Other usages are refused, because the service cannot request them. Set them in the profile
of the CA.

### [renewal]

Automatic certificate renewal settings.

```toml
[renewal]
# Enable automatic renewal
enabled = true

# Days before expiration to trigger renewal
threshold_days = 30
```

**Renewal Logic:**

1. The service checks the certificate every hour
2. If the certificate expires within `threshold_days`, renewal is triggered
3. If renewal fails, the service logs the error and tries again at the next check

### [storage]

Certificate and key storage configuration.

```toml
[storage]
windows_store = "LocalMachine\\My"
friendly_name = "EST Machine Certificate"

# CNG provider for the private key. This one keeps it in the TPM.
# cng_provider = "Microsoft Platform Crypto Provider"
```

**Windows Certificate Stores:**

- `LocalMachine\My`: Computer certificate store (recommended for machine certs)
- `LocalMachine\Root`: Trusted root CAs
- `CurrentUser\My`: User certificate store
- `LocalMachine\TrustedPublisher`: Trusted publishers

### [logging] and [service]

You can leave these sections out. The service logs to the Windows Event Log and to stderr,
at the level `info`. Set its start type, account and dependencies when you install it.
Other values are refused: see
[Settings That Are Refused](config-reference.md#settings-that-are-refused).

## Deployment Scenarios

### Scenario 1: Domain Workstations

Replace ADCS auto-enrollment for Windows domain workstations.

**Requirements:**

- Machine certificates with domain FQDN
- Windows certificate store integration
- Automatic renewal
- Windows Event Log monitoring

**Configuration:** See [workstation.toml](../examples/config/workstation.toml)

**Key Features:**

- Uses `${COMPUTERNAME}$` as username (machine account style)
- Stores certificate in `LocalMachine\My` with friendly name
- Enables Windows Event Log for centralized monitoring
- Auto-renewal 45 days before expiration

### Scenario 2: Web Servers

TLS certificates for web servers with multiple DNS names.

**Requirements:**

- Multiple Subject Alternative Names (SANs)
- RSA 2048 for broad compatibility
- TPM key protection (if available)
- Longer renewal threshold to avoid service disruption

**Configuration:** See [server.toml](../examples/config/server.toml)

**Key Features:**

- Multiple DNS SANs including wildcards
- Specific IP addresses for direct access
- TPM-backed keys
- 60-day renewal threshold (earlier than workstations)

### Scenario 3: Kiosks and Embedded Devices

Minimal configuration for resource-constrained devices.

**Requirements:**

- Simple certificate with hostname only
- No Windows-specific features

**Configuration:** See [kiosk.toml](../examples/config/kiosk.toml)

**Key Features:**

- Uses webpki trust (simpler deployment)
- Software key provider (no HSM required)
- Renewal 14 days before the certificate expires

### Scenario 4: Initial Bootstrap

First-time enrollment when CA certificate is unknown.

```toml
[server]
url = "https://est.newdeployment.com"

[trust]
# Bootstrap mode - TOFU with fingerprint verification
mode = "bootstrap"
bootstrap_fingerprint = "sha256:AB:CD:EF:01:23:45:67:89:..."

[authentication]
method = "http_basic"
username = "bootstrap-account"
password_source = "env:BOOTSTRAP_PASSWORD"

[certificate]
common_name = "${COMPUTERNAME}.newdeployment.com"
```

**Important:** After successful bootstrap, switch to `explicit` trust mode with the retrieved CA certificate. Never use `bootstrap` mode in production long-term.

Only the CA certificate with this fingerprint is trusted, and the TLS certificate of the EST server has to come from it.
When the CA gets a new key, enrollment and renewal with the old fingerprint fail as soon as the server has a
certificate from the new key, unless the server also sends the linking certificate (NewWithOld) in the TLS handshake.
Use `explicit` with both CA certificates in the bundle during such a change. See
[Bootstrap Mode](configuration.md#bootstrap-mode) for the servers that bootstrap mode refuses.

## Windows Integration

### Windows Certificate Store

When `storage.windows_store` is configured, certificates are stored in the Windows certificate store instead of PEM files.

**Benefits:**

- Native Windows integration (IIS, RDP, etc. can use the certificate)
- Private key protected by Windows DPAPI
- Certificate UI visible in MMC (certlm.msc)
- Support for friendly names and certificate properties

**Implementation Status:** Phase 11.2 (planned)

### Windows CNG (Cryptography Next Generation)

The Windows service stores private keys using Windows CNG.

**Benefits:**

- Hardware-backed key storage (if TPM available)
- Non-exportable keys (cannot be copied)
- Integration with Windows security policies
- Audit logging of key operations

**Implementation Status:** Phase 11.2 (planned)

### Trusted Platform Module (TPM)

With `storage.cng_provider = "Microsoft Platform Crypto Provider"`, private keys are stored
in the TPM.

**Benefits:**

- Hardware root of trust
- Keys never leave the TPM chip
- Resistance to software attacks

**Requirements:**

- TPM 2.0 chip
- Windows 10/11

**Implementation Status:** Phase 11.2 (planned)

### Windows Service

The enrollment client runs as a Windows Service for automatic background operation.

**Service Name:** `ESTAutoEnroll`

**Service Features:**

- Automatic startup on boot
- Runs as LocalSystem (or configured account)
- Monitors certificate expiration in background
- Integrates with Windows Event Log
- Supports service dependencies (e.g., wait for network)

**Implementation Status:** Phase 11.3 (planned)

### Windows Event Log

The service writes events to the Windows Event Log.

**Event Sources:**

- **Information**: Successful enrollment, renewal
- **Warning**: Approaching expiration, retry attempts
- **Error**: Enrollment failures, configuration errors

**Event IDs** (planned):

- 1000: Enrollment started
- 1001: Enrollment successful
- 1002: Enrollment failed
- 2000: Renewal started
- 2001: Renewal successful
- 2002: Renewal failed
- 3000: Configuration loaded
- 3001: Configuration error

**Implementation Status:** Phase 11.4 (planned)

## Auto-Enrollment Service Implementation

The EST Auto-Enrollment Windows Service (`est-autoenroll-service`) provides automated certificate lifecycle management with full enrollment and renewal workflows. This section documents the implementation details completed in Phase 12.

### Service Architecture

The service runs as a Windows background service (or console application for debugging) and performs the following operations:

1. **Startup**: Loads configuration from TOML file
2. **Initial Check**: Verifies if a valid certificate exists
3. **Enrollment**: If no certificate or expired, performs initial enrollment
4. **Monitoring Loop**: Periodically checks certificate expiration
5. **Renewal**: Automatically renews certificates before expiration
6. **Graceful Shutdown**: Stops cleanly on service stop command

### Enrollment Workflow Implementation

The [`perform_enrollment()`](../../src/auto_enroll/enrollment.rs) function implements the complete EST enrollment workflow:

#### Step 1: Machine Identity Retrieval

```rust
let identity = MachineIdentity::current()?;
```

- Retrieves Windows computer name using `GetComputerNameExW` API
- Extracts DNS domain information from Windows domain membership
- Generates suggested CN format: `COMPUTERNAME.domain.local`

#### Step 2: CSR Construction

Builds a PKCS#10 Certificate Signing Request with full configuration support:

```rust
let mut csr_builder = usg_est_client::csr::CsrBuilder::new()
    .common_name(cn)
    .organization(org)
    .organizational_unit(ou)
    .country(country)
    .state(state)
    .locality(locality);
```

**Supported Fields:**
- **Subject DN**: CN, O, OU, C, ST, L (all optional except CN)
- **Subject Alternative Names**: DNS names, IP addresses, email addresses, URIs
- **Key Usage**: Digital Signature, Key Encipherment, Key Agreement
- **Extended Key Usage**: Client Auth, Server Auth, Code Signing, Email Protection

#### Step 3: Key Pair Generation

```rust
let (csr_der, key_pair) = csr_builder.build()?;
```

- Generates RSA key pair (default: 2048-bit) using FIPS-compliant `ring` library
- Private key kept in memory during enrollment process
- Returns both CSR (DER-encoded) and key pair for later storage

#### Step 4: EST Client Creation and Enrollment

```rust
let est_config = config.to_est_client_config()?;
let client = usg_est_client::EstClient::new(est_config).await?;
let response = client.simple_enroll_v2(&csr_der).await?;
```

- Creates EST client with configured server URL and credentials
- Supports HTTP Basic Auth or TLS client certificate authentication
- Sends CSR via HTTPS POST to `/simpleenroll` endpoint (RFC 7030 §4.2.1)
- Handles both immediate issuance and pending responses

#### Step 5: Response Handling

```rust
let cert_der = match response {
    EnrollmentResultV2::Issued { certificate, .. } => certificate,
    EnrollmentResultV2::Pending { retry_after } => {
        tracing::warn!("Enrollment is pending, retry after: {:?}", retry_after);
        return Err(EstError::operational("Enrollment pending, manual approval required"));
    }
};
```

- **Issued**: Certificate is ready, proceed to import
- **Pending**: Server defers decision, requires manual approval or retry

#### Step 6: Certificate Import

```rust
let store = CertStore::open_path(store_path)?;
let thumbprint = store.import_certificate(&cert_der, friendly_name)?;
```

- Imports certificate to Windows Certificate Store (default: `LocalMachine\My`)
- Sets friendly name for easy identification in Certificate Manager
- Returns SHA-1 thumbprint for reference
- Certificate is now available to Windows applications (IIS, RDP, etc.)

#### Step 7: Private Key Storage

The private key stays in the CNG key container in which it was made. The service associates
the container with the imported certificate and never writes the key to a file.

### Renewal Workflow Implementation

The [`perform_renewal()`](../../src/auto_enroll/enrollment.rs) function implements the complete EST renewal workflow:

#### Step 1: Certificate Retrieval

The service looks in the configured store for the certificates that it installed for
`certificate.common_name`. It recognizes them by the name of their key container. Of those that
have not expired, it takes the newest. It ignores other certificates, for example from ADCS, also
if they have the same name.

#### Step 2: Check of the Issuer

If the `/cacerts` response of the EST server does not include the issuer of the certificate, the
service assumes that the server cannot renew it. It logs a warning and requests a new certificate
through `/simpleenroll`, with the names in the configuration.

#### Step 3: New CSR Generation

- Uses a new key
- Copies the subject and the subject alternative names from the existing certificate, as RFC 7030
  Section 4.2.2 requires
- Takes the key algorithm, key usages and extended key usages from the configuration

If you change the names in `[certificate]`, a renewal keeps the old ones. The service logs a warning
if `certificate.san` differs from the names of the certificate. To request a certificate with the
new names, delete all certificates that the service installed on this machine: it enrolls at its
next check.

#### Step 4: EST Re-enrollment

```rust
let response = client.simple_reenroll_v2(&csr_der).await?;
```

- Uses `/simplereenroll` endpoint instead of `/simpleenroll` (RFC 7030 §4.2.2)
- Authenticates with the method in `[authentication]`, as at enrollment
- RFC 7030 Section 3.3.2 wants the client to show the current certificate in TLS. The service does
  not do this yet, and some servers refuse the renewal for this reason. After a refusal (a
  4xx status other than 408, 425 and 429, or 501), the service logs a warning and requests a new
  certificate through `/simpleenroll`, with the names in the configuration. With wrong
  credentials, this makes two failed logins in each check
- After another error, the service tries the renewal again at its next check
- A certificate that has expired is not renewed: the service enrolls again through
  `/simpleenroll`
- Server may apply different validation rules for re-enrollment vs initial enrollment

#### Step 5: Response Processing

```rust
let new_cert_der = match response {
    EnrollmentResultV2::Issued { certificate, .. } => certificate,
    EnrollmentResultV2::Pending { retry_after } => {
        tracing::warn!("Renewal is pending, retry after: {:?}", retry_after);
        return Err(EstError::operational("Renewal pending, manual approval required"));
    }
};
```

Same response handling as enrollment (Issued or Pending)

#### Step 6: New Certificate Import

```rust
let thumbprint = store.import_certificate(&new_cert_der, friendly_name)?;
tracing::info!("Renewed certificate imported: {}", thumbprint);
```

- Imports renewed certificate to same store location
- Maintains same friendly name for consistency
- New certificate replaces old certificate as current identity

#### Step 7: New Key Storage

The new key stays in its own CNG key container, as at enrollment.

### Renewal Triggers

The service uses threshold-based renewal:

```rust
let threshold_days = config.renewal
    .as_ref()
    .and_then(|r| r.threshold_days)
    .unwrap_or(30);

if days_until_expiration <= threshold_days {
    perform_renewal(config).await?;
}
```

**Configurable Settings:**
- `renewal.threshold_days`: Days before expiration to trigger renewal (default: 30)
- The service checks every hour

**Example**: With `threshold_days = 30`, a certificate expiring on Feb 15 will be renewed starting on Jan 16.

### Error Handling and Retry Logic

The service implements comprehensive error handling:

**Network Errors:**
```rust
EstError::network("Failed to connect to EST server")
```
- TLS handshake failures
- DNS resolution failures
- Connection timeouts

**Authentication Errors:**
```rust
EstError::authentication("401 Unauthorized")
```
- Invalid HTTP Basic credentials
- Expired or invalid client certificate
- EST server authorization policy rejection

**Operational Errors:**
```rust
EstError::operational("Certificate store access denied")
```
- Windows Certificate Store access denied
- Disk write failures for key storage
- Certificate parsing errors

**Pending Enrollment:**
```rust
EstError::operational("Enrollment pending, manual approval required")
```
- EST server deferred enrollment decision
- The next check sends a new request with a new key, so an approval by hand has no effect
- Manual approval may be required on server side

### Example Service Configuration

Complete example for auto-enrollment service:

```toml
[server]
url = "https://est.example.mil"

[trust]
mode = "explicit"
ca_bundle_path = "C:\\ProgramData\\Department of War\\EST\\ca-bundle.pem"

[authentication]
method = "http_basic"
username = "enrollment-user"
password_source = "credential_manager:est-enrollment"

[certificate]
common_name = "${COMPUTERNAME}.${USERDNSDOMAIN}"

[certificate.san]
dns = ["${COMPUTERNAME}.${USERDNSDOMAIN}", "${COMPUTERNAME}"]

[certificate.key]
algorithm = "ecdsa-p384"

[certificate.extensions]
key_usage = ["digital_signature"]
extended_key_usage = ["client_auth", "server_auth"]

[renewal]
threshold_days = 30

[storage]
windows_store = "LocalMachine\\My"
friendly_name = "EST Auto-Enrolled Certificate"
```

### Running the Service

**Console Mode (for debugging):**
```powershell
est-autoenroll-service --console --config C:\ProgramData\Department of War\EST\config.toml
```

**Service Mode (production):**
```powershell
# Install service
sc.exe create ESTAutoEnroll binPath= "C:\Program Files\EST\est-autoenroll-service.exe"

# Start service
sc.exe start ESTAutoEnroll
```

**Logging:**
- Console mode: Logs to stdout with colored output
- Service mode: Logs to the Windows Event Log and to stderr

### Current Limitations

1. **Settings**: some settings are refused, because the service does not carry them out. See
   [Settings That Are Refused](config-reference.md#settings-that-are-refused).

2. **Pending requests**: if the CA approves requests by hand, the service does not get the
   certificate. Each check sends a new request with a new key.

3. **Short certificates**: if a new certificate is valid for less than `renewal.threshold_days`, the
   service logs a warning and requests another one every hour. Reduce `threshold_days`.

4. **Old certificates**: the service leaves the old certificate in the store after a renewal.

### Implementation Status

✅ **Completed (Phase 12.0):**
- Full enrollment workflow with machine identity integration
- Full renewal workflow with re-enrollment support
- CSR building with all configuration options
- Certificate import to Windows Certificate Store
- Private keys in Windows CNG key containers
- Windows Event Log
- Configuration file support

⏳ **Planned (Future Phases):**
- Certificate archival implementation (Phase 11.2)
- Windows Service installation/management (Phase 11.3)
- Retry with exponential backoff (Phase 11.3)

## Security Considerations

### Protecting Credentials

**HTTP Basic Authentication:**

1. **Never hardcode passwords** in configuration files
2. Use `password_source = "env:VARIABLE"` and set via Group Policy or deployment script
3. Or use `password_source = "credential_manager"` for Windows Credential Manager
4. Restrict file permissions on config file (administrators only)

**Client Certificate Authentication:**

1. Use Windows certificate store with private key marked non-exportable
2. Or use TPM-backed keys that cannot be extracted
3. Protect PEM key files with strict ACLs (SYSTEM and Administrators only)

### Trust Anchor Protection

**Explicit Trust:**

1. Distribute CA certificate bundle via Group Policy or deployment automation
2. Store in protected location (e.g., `C:\ProgramData\EST\ca-bundle.pem`)
3. Set ACL to read-only for SYSTEM and Administrators
4. Verify integrity with file hash or signature

**Bootstrap Mode:**

1. **Only use for initial setup**, never in production
2. Always verify fingerprint from trusted out-of-band source
3. After bootstrap, switch to explicit trust mode
4. Delete bootstrap configuration after migration

### Network Security

1. **Always use HTTPS** (RFC 7030 requirement)
2. Consider network segmentation (EST server on management VLAN)
3. Use firewall rules to restrict EST client network access

### Key Protection

**Minimum Requirements:**

- Set `storage.cng_provider = "Microsoft Platform Crypto Provider"` to keep keys in the TPM
- Never log or display private keys
- Rotate keys on renewal (default behavior)

**Defense in Depth:**

- Combine client cert auth + HTTP Basic for two-factor enrollment
- Use short certificate lifetimes (e.g., 90 days) for frequent rotation
- Enable audit logging for key operations
- Monitor for anomalous enrollment activity

## Troubleshooting

### Configuration Validation

Run the enrollment client with `config validate` to check for errors:

```powershell
# Windows
est-enroll.exe config validate

# Linux
est-enroll config validate
```

**Common Validation Errors:**

- `server.url is required`: Missing or empty server URL
- `server.url must be HTTPS`: URL uses http:// instead of https://
- `username is required when method is http_basic`: Missing HTTP Basic credentials
- `password_source is required`: Missing password source for HTTP Basic auth

### Variable Expansion Issues

Run the service in a console, where it logs at the level `debug`:

```powershell
est-autoenroll-service --console --config <file>
```

Look for log entries like:

```
Expanded common_name: DESKTOP-ABC123.corp.contoso.com
```

**Common Issues:**

- `${USERDNSDOMAIN}` is empty: Machine not joined to domain, or domain suffix not set
- `${COMPUTERNAME}` contains unexpected value: Check `COMPUTERNAME` environment variable

### Connection Failures

**Symptoms:**

- Error: "Failed to connect to EST server"
- Error: "SSL/TLS handshake failed"

**Troubleshooting:**

1. Verify EST server URL is correct and accessible:

   ```powershell
   curl https://est.example.com/.well-known/est/cacerts
   ```

2. Check trust anchor configuration:

   ```powershell
   # Verify CA bundle file exists and is valid
   openssl x509 -in C:\ProgramData\EST\ca-bundle.pem -text -noout
   ```

3. Test TLS connection:

   ```powershell
   # Windows
   Test-NetConnection -ComputerName est.example.com -Port 443
   ```

4. Check firewall and proxy settings

### Authentication Failures

**Symptoms:**

- Error: "401 Unauthorized"
- Error: "Failed to authenticate with EST server"

**Troubleshooting:**

**For HTTP Basic:**

1. Verify credentials are correct:

   ```powershell
   # Check environment variable is set
   echo $env:EST_PASSWORD
   ```

2. Test credentials manually:

   ```powershell
   $cred = Get-Credential
   Invoke-WebRequest -Uri https://est.example.com/.well-known/est/cacerts -Credential $cred
   ```

**For Client Certificate:**

1. Verify certificate exists in store or file:

   ```powershell
   # Windows Store
   Get-ChildItem Cert:\LocalMachine\My

   # PEM file
   openssl x509 -in client.pem -text -noout
   ```

2. Check certificate is not expired:

   ```powershell
   openssl x509 -in client.pem -noout -dates
   ```

3. Verify private key matches certificate:

   ```powershell
   # Extract public key from cert and key, compare
   openssl x509 -in client.pem -pubkey -noout > cert-pub.pem
   openssl pkey -in client.key -pubout > key-pub.pem
   diff cert-pub.pem key-pub.pem
   ```

### Enrollment Errors

**Error: "CSR generation failed"**

- Check certificate configuration (common_name, organization, etc.)
- Verify key algorithm is supported
- If using HSM: ensure key provider is accessible

**Error: "Server returned 202 Accepted"**

- Enrollment is pending manual approval on server
- The service does not support this: let the CA issue without an approval by hand
- Contact EST server administrator

**Error: "Certificate parsing failed"**

- Server returned invalid response
- Enable debug logging to see raw response
- Check EST server configuration

### Renewal Issues

**Certificate Not Renewing:**

1. Check renewal is enabled:

   ```toml
   [renewal]
   enabled = true
   ```

2. Verify certificate is within renewal threshold:

   ```powershell
   # Check expiration date
   openssl x509 -in machine.pem -noout -dates

   # Calculate days until expiration
   # (Compare with threshold_days in config)
   ```

3. Check renewal service is running:

   ```powershell
   # Windows
   Get-Service ESTAutoEnroll

   # Linux
   systemctl status est-enrollment
   ```

4. Review logs for renewal attempts and errors

**Renewal Fails with 401:**

- The service sends the credentials of `[authentication]` for a renewal too
- Check that the password, or the certificate in `cert_path`, is still valid
- Check that the EST server accepts this method for re-enrollment

### Performance Issues

**High CPU/Memory Usage:**

- Check for certificate store corruption (Windows)

**Slow Enrollment:**

- Increase `server.timeout_seconds`
- Check network latency to EST server
- If using HSM: hardware crypto operations may be slow (expected)

### Log Analysis

**Enable Debug Logging:**

```powershell
est-autoenroll-service --console --config <file>
```

**Key Log Events:**

- `Loading configuration from: ...` - Config file location
- `Expanded variable: ...` - Variable expansion results
- `Connecting to EST server: ...` - Connection attempts
- `HTTP status: ...` - Server responses
- `Enrollment successful` - Successful enrollment
- `Renewal triggered` - Renewal started
- `Certificate expires in X days` - Expiration monitoring

## Additional Resources

- [RFC 7030 - Enrollment over Secure Transport (EST)](https://tools.ietf.org/html/rfc7030)
- [Example Configuration Files](../examples/config/)
- [JSON Schema](../schema/est-config.schema.json)
- [API Documentation](../README.md)
- [Development Roadmap](../ROADMAP.md)

## Getting Help

For issues and questions:

1. Check [Troubleshooting](#troubleshooting) section above
2. Review example configurations in `examples/config/`
3. Enable debug logging and review logs
4. Open an issue on GitHub with:
   - Configuration file (redact sensitive values)
   - Relevant log entries
   - Error messages
   - Platform and version information
