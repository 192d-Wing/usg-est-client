# Configuration File Reference

This document provides a complete reference for EST client configuration files in TOML format.

## Table of Contents

1. [Overview](#overview)
2. [File Locations](#file-locations)
3. [Which Program Uses What](#which-program-uses-what)
4. [Complete Configuration Schema](#complete-configuration-schema)
5. [Settings That Are Refused](#settings-that-are-refused)
6. [Section Reference](#section-reference)
7. [Variable Expansion](#variable-expansion)
8. [Validation Rules](#validation-rules)
9. [Examples by Use Case](#examples-by-use-case)

## Overview

EST client configuration uses TOML format with support for:

- Environment variable expansion (`${VARIABLE}`)
- Cross-platform path handling
- Schema validation with JSON Schema
- Hierarchical configuration with sensible defaults

### Minimal Required Configuration

```toml
[server]
url = "https://est.example.com"

[certificate]
common_name = "device.example.com"
```

### IDE Support

Add this line at the top of configuration files for IDE autocompletion:

```toml
# yaml-language-server: $schema=../../schema/est-config.schema.json
```

## File Locations

### Default Search Paths

| Platform | Path |
|----------|------|
| Windows | `C:\ProgramData\Department of War\EST\config.toml` |
| Linux | `/etc/est/config.toml` |
| macOS | `/etc/est/config.toml` |

### Override with Environment Variable

```bash
# Windows
set EST_CONFIG_PATH=C:\custom\path\config.toml

# Linux/macOS
export EST_CONFIG_PATH=/custom/path/config.toml
```

### Command Line Override

```bash
est-enroll --config /path/to/config.toml config validate
```

## Which Program Uses What

| Section | Windows service | `est-enroll` |
|---------|-----------------|--------------|
| `[server]`, `[trust]`, `[authentication]` | Yes | Yes |
| `[certificate]`, with `san` and `extensions` | Yes. A renewal keeps the subject and names of the current certificate | For `enroll`. `renew` asks for the subject, names and usages of the current certificate |
| `[certificate.key]` | Yes | No: it makes ECDSA P-384 keys |
| `[renewal]` | Yes | `threshold_days` only |
| `[storage]` | Yes | No: see the options below |

### Files of est-enroll

`enroll` and `renew` work on Linux and macOS. On Windows, use the service, which keeps the keys
in the key store.

```bash
# Get a certificate for a new key
est-enroll enroll --key-file /etc/est/machine.key --cert-file /etc/est/machine.pem

# Renew it if it is due. With --new-key, also replace the key
est-enroll renew --key-file /etc/est/machine.key --cert-file /etc/est/machine.pem --new-key
```

- `enroll` replaces existing files only with `--force`. `renew` does nothing before
  `threshold_days`, except with `--force`.
- The certificate file has the certificate first, and then the others that the server sent.
- The key file is not encrypted. Only its owner can read a key file that `est-enroll` makes.
- A new key is saved as `<key file>.new` before the request. If the request is pending or fails,
  the old files stay as they are, and the same command uses the saved key again. If a run is
  interrupted while it replaces the files, the next one finishes that.
- `est-enroll` uses the names `<key file>.new`, `<key file>.lock` and `<certificate file>.new`
  for itself. Do not keep other files there. The lock file stays.
- If a file is a symbolic link, the link is replaced, not its target.
- `renew` authenticates with the method in `[authentication]`. To use the certificate itself, set
  `method = "client_cert"` with these two files.

## Complete Configuration Schema

```toml
# =============================================================================
# EST Client Configuration Reference
# =============================================================================

# -----------------------------------------------------------------------------
# Server Configuration
# -----------------------------------------------------------------------------
[server]
# EST server URL (required, must be HTTPS)
url = "https://est.example.com"

# CA label for multi-CA deployments. Changes the paths from
# /.well-known/est/{operation} to /.well-known/est/{ca_label}/{operation}
# ca_label = "machines"

# Request timeout in seconds (default: 60)
timeout_seconds = 60

# -----------------------------------------------------------------------------
# Trust Anchor Configuration
# -----------------------------------------------------------------------------
[trust]
# Trust mode: "webpki" (default), "explicit", "bootstrap", "insecure" (TESTING ONLY)
mode = "webpki"

# CA certificate bundle (PEM format), required when mode = "explicit"
# ca_bundle_path = "/etc/est/ca-bundle.pem"

# Expected CA fingerprint, required when mode = "bootstrap"
# SHA-256, 64 hex digits, with or without colons between the bytes. "sha256:" in front is optional.
# bootstrap_fingerprint = "sha256:..."

# -----------------------------------------------------------------------------
# Authentication Configuration
# -----------------------------------------------------------------------------
[authentication]
# Authentication method: "none" (default), "http_basic", "client_cert"
method = "http_basic"

# HTTP Basic Authentication
username = "${COMPUTERNAME}$"
# Password source: "env:VARIABLE", "file:/path", "credential_manager", "credential_manager:TARGET"
password_source = "env:EST_PASSWORD"

# Client Certificate Authentication (PEM files)
# cert_path = "/etc/est/client.pem"
# key_path = "/etc/est/client.key"

# -----------------------------------------------------------------------------
# Certificate Request Configuration
# -----------------------------------------------------------------------------
[certificate]
# Subject Distinguished Name (common_name is required)
common_name = "host.example.com"
organization = "Example Corporation"
organizational_unit = "IT Department"
country = "US"         # ISO 3166-1 alpha-2 code
state = "Virginia"
locality = "Arlington"

# Subject Alternative Names
[certificate.san]
dns = ["host.example.com"]
ip = ["192.168.1.100"]
email = ["admin@example.com"]
uri = ["https://example.com/"]

# Key Configuration (Windows service only: est-enroll makes ECDSA P-384 keys)
[certificate.key]
# Algorithm: "ecdsa-p256" (default), "ecdsa-p384", "rsa-2048", "rsa-3072", "rsa-4096"
algorithm = "ecdsa-p384"

# Certificate Extensions
[certificate.extensions]
# "digital_signature", "key_encipherment", "key_agreement"
key_usage = ["digital_signature"]
# "client_auth", "server_auth"
extended_key_usage = ["client_auth"]

# -----------------------------------------------------------------------------
# Renewal Configuration (Windows service only)
# -----------------------------------------------------------------------------
[renewal]
enabled = true

# Days before expiration to trigger renewal. The service checks every hour.
threshold_days = 30

# -----------------------------------------------------------------------------
# Storage Configuration (Windows service only)
# -----------------------------------------------------------------------------
[storage]
windows_store = "LocalMachine\\My"
friendly_name = "EST Machine Certificate"

# CNG provider for the private key. This one keeps it in the TPM.
# cng_provider = "Microsoft Platform Crypto Provider"
```

## Settings That Are Refused

The loader refuses a setting that it does not know. It also refuses these settings and
values, because neither the Windows service nor `est-enroll` carries them out. Releases
before 3.0.0 ignored them without a message.

| Refused | Instead |
|---------|---------|
| `server.channel_binding = true` | Remove it: the request has no channel binding value |
| `trust.ca_bundle_path` without `mode = "explicit"`, `trust.bootstrap_fingerprint` without `mode = "bootstrap"` | Set the mode |
| `authentication.method = "auto"` | `"http_basic"`, `"client_cert"` or `"none"` |
| `authentication.cert_store`, `authentication.cert_thumbprint` | `cert_path` and `key_path` |
| `username`, `password_source`, `cert_path` or `key_path` with a `method` that does not use them | Set the method, or remove them |
| `certificate.san.include_ip = true` | List the addresses in `certificate.san.ip` |
| `certificate.key.provider = "tpm"` | `storage.cng_provider = "Microsoft Platform Crypto Provider"` |
| `certificate.key.provider = "pkcs11"`, `certificate.key.attestation = true` | Remove it. A program that uses the library can use PKCS#11 keys |
| `certificate.key.non_exportable = false` | Remove it: the service never makes exportable keys |
| `key_usage` other than `digital_signature`, `key_encipherment`, `key_agreement` | Remove it, and set the usage in the CA profile |
| `extended_key_usage` other than `client_auth`, `server_auth` | Remove it, and set the usage in the CA profile |
| `renewal.check_interval_hours` other than 1, `max_retries`, `retry_delay_minutes` | Remove it: the service checks, and tries again, every hour |
| `storage.cert_path`, `key_path`, `chain_path`, `archive_old = true` | Remove it: the service uses `windows_store`, and `est-enroll` has the options `--cert-file` and `--key-file` |
| `logging.level` other than `"info"`, `windows_event_log = false`, `path`, `json_format = true`, `max_size_mb`, `max_files` | Remove it: the service logs to the Windows Event Log and to stderr |
| `service.start_type` other than `"automatic"`, `run_as`, `dependencies`, `health_check_port` | Set the start type, account and dependencies when you install the service |

## Section Reference

### [server]

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `url` | string | Yes | - | EST server URL (must be HTTPS) |
| `ca_label` | string | No | "" | CA label for multi-CA servers |
| `timeout_seconds` | integer | No | 60 | HTTP request timeout |

### [trust]

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `mode` | string | No | "webpki" | Trust mode |
| `ca_bundle_path` | string | Conditional | - | Required if mode="explicit" |
| `bootstrap_fingerprint` | string | Conditional | - | Required if mode="bootstrap". SHA-256 fingerprint of one CA certificate: 64 hex digits, colons and the prefix `sha256:` optional. Only this certificate is trusted, see [Bootstrap Mode](configuration.md#bootstrap-mode) |

**Trust Modes:**

| Mode | Security | Use Case |
|------|----------|----------|
| `webpki` | High | Public EST servers with public CA |
| `explicit` | High | Enterprise CAs, private PKI |
| `bootstrap` | Medium | Initial setup only, requires fingerprint |
| `insecure` | None | Testing only, never production |

### [authentication]

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `method` | string | No | "none" | Authentication method |
| `username` | string | Conditional | - | HTTP Basic username |
| `password_source` | string | Conditional | - | Password location |
| `cert_path` | string | Conditional | - | PEM certificate file, required for `client_cert` |
| `key_path` | string | Conditional | - | PEM private key file, required for `client_cert` |

**Password Sources:**

| Format | Example | Description |
|--------|---------|-------------|
| `env:VAR` | `env:EST_PASSWORD` | Read from environment variable |
| `file:/path` | `file:/etc/est/password` | Read the file, without spaces around it |
| `credential_manager` | `credential_manager` | Windows Credential Manager, with the server URL as target |
| `credential_manager:TARGET` | `credential_manager:est` | Windows Credential Manager, with this target |

### [certificate]

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `common_name` | string | Yes | - | Certificate CN |
| `organization` | string | No | - | O field |
| `organizational_unit` | string | No | - | OU field |
| `country` | string | No | - | C field (2-letter ISO code) |
| `state` | string | No | - | ST field |
| `locality` | string | No | - | L field |

### [certificate.san]

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `dns` | string[] | No | [] | DNS Subject Alternative Names |
| `ip` | string[] | No | [] | IP Subject Alternative Names |
| `email` | string[] | No | [] | Email Subject Alternative Names |
| `uri` | string[] | No | [] | URI Subject Alternative Names |

### [certificate.key]

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `algorithm` | string | No | "ecdsa-p256" | Key algorithm for the keys of the Windows service. `est-enroll` ignores it and makes ECDSA P-384 keys |
| `provider` | string | No | "software" | `software` or `cng`. Both mean Windows CNG: `storage.cng_provider` selects the provider |
| `non_exportable` | boolean | No | true | Only `true`: the service never makes exportable keys |

**Key Algorithms:**

| Algorithm | Key Size | Performance | Security |
|-----------|----------|-------------|----------|
| `ecdsa-p256` | 256-bit | Fast | High |
| `ecdsa-p384` | 384-bit | Medium | Very High |
| `rsa-2048` | 2048-bit | Slow | Medium |
| `rsa-3072` | 3072-bit | Slower | High |
| `rsa-4096` | 4096-bit | Slowest | Very High |

### [certificate.extensions]

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `key_usage` | string[] | No | [] | Key usage flags |
| `extended_key_usage` | string[] | No | [] | Extended key usages |

**Key Usage Values:**

- `digital_signature`
- `key_encipherment`
- `key_agreement`

**Extended Key Usage Values:**

| Short Name | OID |
|------------|-----|
| `server_auth` | 1.3.6.1.5.5.7.3.1 |
| `client_auth` | 1.3.6.1.5.5.7.3.2 |

### [renewal]

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `enabled` | boolean | No | true | Enable auto-renewal. With `false`, the service still requests a certificate if there is none or it has expired |
| `threshold_days` | integer | No | 30 | Days before expiry to renew |
| `check_interval_hours` | integer | No | 1 | Only 1: the service checks every hour |

The service renews through `/simplereenroll`, with the subject and names of the current
certificate. If the EST server refuses this, the service requests a new certificate. See
[Renewal Workflow](windows-enrollment.md#renewal-workflow-implementation).

### [storage]

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `windows_store` | string | No | - | Windows cert store path |
| `friendly_name` | string | No | - | Certificate friendly name |
| `cng_provider` | string | No | "Microsoft Software Key Storage Provider" | CNG provider for the private key. "Microsoft Platform Crypto Provider" is the TPM |

### [logging] and [service]

These sections are accepted only with the values that the Windows service has anyway:
`logging.level = "info"`, `logging.windows_event_log = true` and
`service.start_type = "automatic"`. You can leave them out.

## Variable Expansion

### Supported Variables

| Variable | Windows | Linux/macOS |
|----------|---------|-------------|
| `${COMPUTERNAME}` | Computer name | hostname |
| `${USERDNSDOMAIN}` | DNS domain | /etc/resolv.conf |
| `${USERDOMAIN}` | NetBIOS domain | - |
| `${USERNAME}` | Current user | Current user |
| `${HOME}` | `USERPROFILE` | `$HOME` |
| `${PROGRAMDATA}` | `ProgramData` | `/var/lib` |
| `${TEMP}` | Temp directory | `/tmp` |

### Expansion Examples

```toml
[certificate]
# Expands to: DESKTOP-ABC123.corp.contoso.com
common_name = "${COMPUTERNAME}.${USERDNSDOMAIN}"

[certificate.san]
# Expands to: ["DESKTOP-ABC123.corp.contoso.com", "DESKTOP-ABC123"]
dns = ["${COMPUTERNAME}.${USERDNSDOMAIN}", "${COMPUTERNAME}"]

[authentication]
# Machine account style username
username = "${COMPUTERNAME}$"
```

### Custom Environment Variables

Any environment variable can be referenced:

```toml
[certificate]
organization = "${MY_ORG_NAME}"

[authentication]
username = "${DEVICE_ID}"
```

`${NAME:default}` gives a value to use if the variable is not set. The default ends at the
first `}`:

```toml
[server]
url = "${EST_SERVER_URL:https://est.example.com}"
```

## Validation Rules

### URL Validation

- Must be a valid URL format
- Must use HTTPS
- Port is optional (defaults to 443)

### Certificate Validation

- `common_name` is required
- SAN names must be ASCII: write international domain names in the form `xn--...`
- Only the listed key algorithms, key usages and extended key usages are accepted

### Renewal Validation

- `threshold_days` must be positive

## Examples by Use Case

### Domain Workstation

```toml
[server]
url = "https://est.corp.contoso.com"

[trust]
mode = "explicit"
ca_bundle_path = "C:\\ProgramData\\EST\\ca-bundle.pem"

[authentication]
method = "http_basic"
username = "${COMPUTERNAME}$"
password_source = "env:EST_PASSWORD"

[certificate]
common_name = "${COMPUTERNAME}.${USERDNSDOMAIN}"
organization = "Contoso Corporation"
organizational_unit = "Workstations"

[certificate.san]
dns = ["${COMPUTERNAME}.${USERDNSDOMAIN}", "${COMPUTERNAME}"]

[certificate.key]
algorithm = "ecdsa-p256"

[certificate.extensions]
key_usage = ["digital_signature", "key_encipherment"]
extended_key_usage = ["client_auth"]

[renewal]
enabled = true
threshold_days = 45

[storage]
windows_store = "LocalMachine\\My"
friendly_name = "Domain Workstation Certificate"
```

### Web Server

```toml
[server]
url = "https://est.example.com"
ca_label = "servers"

[trust]
mode = "explicit"
ca_bundle_path = "C:\\ProgramData\\EST\\ca-bundle.pem"

[authentication]
method = "client_cert"
cert_path = "C:\\ProgramData\\EST\\client.pem"
key_path = "C:\\ProgramData\\EST\\client.key"

[certificate]
common_name = "www.example.com"
organization = "Example Corp"
country = "US"

[certificate.san]
dns = ["www.example.com", "example.com", "*.example.com"]
ip = ["203.0.113.50"]

[certificate.key]
algorithm = "rsa-2048"

[certificate.extensions]
key_usage = ["digital_signature", "key_encipherment"]
extended_key_usage = ["server_auth"]

[renewal]
enabled = true
threshold_days = 60

[storage]
windows_store = "LocalMachine\\My"
```

### Key in the TPM

```toml
[server]
url = "https://est.secure.example.com"

[trust]
mode = "explicit"
ca_bundle_path = "C:\\ProgramData\\EST\\ca-bundle.pem"

[authentication]
method = "http_basic"
username = "${COMPUTERNAME}$"
password_source = "credential_manager"

[certificate]
common_name = "secure-server.example.com"

[certificate.key]
algorithm = "ecdsa-p256"

[storage]
windows_store = "LocalMachine\\My"
cng_provider = "Microsoft Platform Crypto Provider"
```

## Related Documentation

- [Windows Enrollment Guide](windows-enrollment.md) - Complete Windows setup
- [Configuration Guide](configuration.md) - API configuration options
- [Security Considerations](security.md) - Security best practices
- [Troubleshooting](troubleshooting.md) - Common issues and solutions
