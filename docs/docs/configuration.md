# Configuration Guide

This guide covers all configuration options for the EST client.

## EstClientConfig

The `EstClientConfig` struct configures the EST client. Use the builder pattern to construct it:

```rust
use usg_est_client::EstClientConfig;

let config = EstClientConfig::builder()
    .server_url("https://est.example.com")?
    .build()?;
```

## Configuration Options

### Server URL (Required)

Specify the EST server URL:

```rust
let config = EstClientConfig::builder()
    .server_url("https://est.example.com")?
    .build()?;
```

**Notes:**

- Must be a valid HTTPS URL. `EstClient::new` returns an error for an `http` URL, except with
  `trust_any_insecure()`, which is for tests only
- Port can be specified: `https://est.example.com:8443`
- Path components are ignored (EST uses well-known URIs)

**Redirects:** The client follows at most 10 redirects for each request, and only within the same
origin (scheme, host and port). A redirect to another origin is an error, and nothing is sent to its
target. The log names the origin of the target, so that you can configure it as the server URL if it
is the right one. A redirected enrollment request keeps its CSR with status 307 or 308 only: with 301,
302 or 303 it becomes a GET request without the CSR. With `trust_any_insecure()`, the client follows
redirects to any server.

### CA Label (Optional)

For multi-CA EST servers, specify which CA to use:

```rust
let config = EstClientConfig::builder()
    .server_url("https://est.example.com")?
    .ca_label("engineering")
    .build()?;
```

This changes the EST endpoints from:
```text
/.well-known/est/cacerts
```
to:
```text
/.well-known/est/engineering/cacerts
```

### Request Timeout

Set the timeout for HTTP requests (default: 30 seconds):

```rust
use std::time::Duration;

let config = EstClientConfig::builder()
    .server_url("https://est.example.com")?
    .timeout(Duration::from_secs(60))
    .build()?;
```

---

## Authentication

EST servers typically require authentication. The library supports two methods:

### TLS Client Certificate Authentication

Use an existing certificate to authenticate:

```rust
use usg_est_client::ClientIdentity;

let cert_pem = std::fs::read("client-cert.pem")?;
let key_pem = std::fs::read("client-key.pem")?;

let config = EstClientConfig::builder()
    .server_url("https://est.example.com")?
    .client_identity(ClientIdentity::new(cert_pem, key_pem))
    .build()?;
```

**ClientIdentity Format:**

- Certificate: PEM-encoded X.509 certificate (may include chain)
- Private key: PEM-encoded private key (PKCS#8 or traditional format)

**Multiple Certificates (Chain):**

```rust
// Certificate file can contain multiple PEM certificates
let cert_pem = r#"
-----BEGIN CERTIFICATE-----
... client certificate ...
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
... intermediate CA ...
-----END CERTIFICATE-----
"#;
```

### HTTP Basic Authentication

Use username and password (fallback when TLS client certificates aren't available):

```rust
use usg_est_client::HttpAuth;

let config = EstClientConfig::builder()
    .server_url("https://est.example.com")?
    .http_auth(HttpAuth {
        username: "device001".to_string(),
        password: "secret".to_string(),
    })
    .build()?;
```

**Security Note:** HTTP Basic auth credentials are base64-encoded (not encrypted). Only use over TLS.

### Combined Authentication

Both methods can be combined (some servers may require both):

```rust
let config = EstClientConfig::builder()
    .server_url("https://est.example.com")?
    .client_identity(ClientIdentity::new(cert_pem, key_pem))
    .http_auth(HttpAuth {
        username: "user".to_string(),
        password: "pass".to_string(),
    })
    .build()?;
```

---

## Trust Anchors

Configure how the client validates the EST server's TLS certificate.

### WebPKI Roots (Default)

Use Mozilla's root certificate store (via `webpki-roots`):

```rust
let config = EstClientConfig::builder()
    .server_url("https://est.example.com")?
    .build()?;
```

This is suitable for:

- Public EST servers with publicly-trusted certificates
- Testing with public CAs
- Production when the EST server uses a well-known CA

### Explicit Trust Anchors

Provide specific CA certificates to trust:

```rust
let ca_cert_pem = std::fs::read("est-server-ca.pem")?;

let config = EstClientConfig::builder()
    .server_url("https://est.example.com")?
    .trust_explicit(vec![ca_cert_pem])
    .build()?;
```

**Multiple CA Certificates:**

```rust
let ca1 = std::fs::read("ca1.pem")?;
let ca2 = std::fs::read("ca2.pem")?;

let config = EstClientConfig::builder()
    .server_url("https://est.example.com")?
    .trust_explicit(vec![ca1, ca2])
    .build()?;
```

This is suitable for:

- Private/internal CAs
- Self-signed EST server certificates
- Explicit trust requirements

### Trust Any (Insecure - Testing Only)

Disable certificate verification (INSECURE - for testing only):

```rust
let config = EstClientConfig::builder()
    .server_url("https://est.example.com")?
    .trust_any_insecure()  // ⚠️ DANGEROUS - testing only!
    .build()?;
```

**WARNING:** This disables all TLS certificate validation. The client then also accepts `http` server
URLs and follows redirects to other servers. Never use in production!

### Bootstrap Mode

For the first enrollment of a device that has no CA certificate yet. You need the SHA-256 fingerprint
of a CA certificate from another source than the EST server, for example from the operator of the CA:

```rust
use usg_est_client::bootstrap::BootstrapClient;

// 32 bytes as hex, with colons: "AB:CD:EF:..."
let expected = BootstrapClient::parse_fingerprint(&std::env::var("EST_CA_FINGERPRINT")?)?;

let config = EstClientConfig::builder()
    .server_url("https://est.example.com")?
    .trust_bootstrap(move |fingerprint| *fingerprint == expected)
    .build()?;

let client = EstClient::new(config).await?;
```

`EstClient::new` runs the bootstrap (RFC 7030 Section 4.1.1):

1. It fetches `/cacerts` over TLS, without verifying the server. This request has no credentials, no
   client certificate and none of the additional headers.
2. It calls the callback with the fingerprint of each currently valid CA certificate in the response.
3. The accepted certificates become the only trust anchors of the client. At least one is needed. The
   other certificates of the response are not used.

The client uses new connections for everything else, and verifies the server on each of them against the
accepted certificates, host name included. If a step fails, `new` returns an error and nothing else is
sent.

**Window:** The bootstrap, with the answers of the callback, has to finish within 24 hours after the call
of `trust_bootstrap`. Use `trust_bootstrap_with_ttl` for another time. A client that was created in time
keeps working after that. The trust anchors are in memory only, so each new client fetches the
certificates and asks the callback again. For permanent use, store the CA certificate and configure it with
`trust_explicit`.

**Root or issuing CA:** Either fingerprint works. If only the root CA is accepted, the server has to send
its intermediate certificates in the TLS handshake. If the issuing CA is accepted, it does not.

**New CA key:** A fingerprint belongs to one certificate. After a CA key rollover, the new CA certificate has
another fingerprint. A client that accepts only the old one can create no verified connection to a server
whose certificate comes from the new CA key, unless the server sends the certificate that links the new key
to the old one (NewWithOld) in the TLS handshake. The one in `/cacerts` is not used for this. During a
rollover, accept both fingerprints in the callback, or use `trust_explicit` with both CA certificates. The
configuration file of `est-enroll` has room for one fingerprint.

**Encoding:** The fingerprint covers the certificate as this library encodes it. For a CA certificate that is
not strict DER, it differs from the one that other tools show, so comparing with that one refuses the certificate.

**Restrictions in the CA certificate:** To be offered to the callback, a certificate has to be a CA in its basic
constraints, allow certificate signing if it has a key usage, and be valid at that time. Later connections use only
the name, the key and the name constraints of an accepted certificate. Its end of validity, path length, extended key
usage and unknown critical extensions limit nothing.

**Limits:** `new` also returns an error if

- the server URL has a user name, a password or a query
- the response takes longer than the request timeout, is larger than 1 MiB, or has any status but 200
- the response has more than 32 certificates, those in other formats included, or more than 32 CRLs
- the server redirects to another origin, or more than 10 times
- `HTTPS_PROXY` or `ALL_PROXY` (or the lower-case name) is an `https` proxy with a user name or password. Proxies
  from other sources are not checked, for example from the system settings if your application enables the
  `system-proxy` feature of `reqwest`

**Servers that do not work with bootstrap mode:** Some servers conform to RFC 7030 and are refused:

| Server | What to do |
|--------|------------|
| Its TLS certificate comes from another CA than the accepted one, for example a public CA | Trust the CA of the TLS certificate with `trust_explicit`, or use the WebPKI roots |
| It is authorized by `id-kp-cmcRA`, and its certificate has another host name | Use a URL with a name from the certificate |
| Its certificate has an extended key usage without `serverAuth` | New server certificate |
| It needs a client certificate or HTTP authentication for `/cacerts` | Use `trust_explicit` |
| It redirects `/cacerts` to another origin | Configure the URL of the target |
| It has more than 32 certificates in `/cacerts` | Use `trust_explicit` |

A server certificate that has its host name in the common name only, without a subject alternative name, is
refused too, and so is a CA certificate without basic constraints, such as a version 1 certificate.

To look at the certificates before you decide, fetch them with `BootstrapClient`, see
[Secure Bootstrap Process](security.md#secure-bootstrap-process).

---

## TLS Configuration

### TLS Version

`EstClient` and `build_rustls_config()` offer TLS 1.3 only. RFC 7030 allows TLS 1.1 or
later, but a server that supports nothing newer than TLS 1.2 is refused in the
handshake. There is no setting that allows an older version. The same holds for
`BootstrapClient` and for CRL downloads from `https` servers.

### Cipher Suites

The library uses rustls with secure defaults. Cipher suites are automatically selected based on:

- Server preferences
- Security best practices

---

## Advanced Configuration

### Custom Verification Callbacks

In [bootstrap mode](#bootstrap-mode), the callback decides which CA certificates the client trusts. It gets the
SHA-256 fingerprint as `&[u8; 32]` and returns `true` to accept the certificate:

```rust
use std::time::Duration;
use usg_est_client::bootstrap::BootstrapClient;
use usg_est_client::{EstClient, EstClientConfig};

// Two CA certificates, for example during a CA key rollover
let accepted = [
    BootstrapClient::parse_fingerprint(&std::env::var("EST_CA_FINGERPRINT")?)?,
    BootstrapClient::parse_fingerprint(&std::env::var("EST_NEW_CA_FINGERPRINT")?)?,
];

let config = EstClientConfig::builder()
    .server_url("https://est.example.com")?
    .trust_bootstrap_with_ttl(
        move |fingerprint| accepted.contains(fingerprint),
        Duration::from_secs(10 * 60),
    )
    .build()?;

let client = EstClient::new(config).await?;
```

- Compare the fingerprint with one from another source than the EST server. A callback that always returns
  `true` trusts whoever answers.
- The callback runs on a blocking thread of the tokio runtime, so it may ask a person. If the window ends first,
  `new` returns an error, and no further fingerprint is asked about.
- A callback that has not returned keeps its thread, and dropping the tokio runtime waits for it. With
  `#[tokio::main]`, the program does not exit until then. Give a callback that can block a time limit of its own.
- If the callback panics, `new` returns an error.

### Channel Binding

Mark that the CSR has a channel binding value (RFC 7030 Section 3.5):

```rust
let config = EstClientConfig::builder()
    .server_url("https://est.example.com")?
    .enable_channel_binding()
    .build()?;
```

This setting only writes a reminder to the debug log. It adds nothing to the CSR: your program
must put the value in the challenge-password attribute.

---

## Environment-Specific Configurations

### Development/Testing

```rust
let config = EstClientConfig::builder()
    .server_url("https://localhost:8443")?
    .trust_any_insecure()  // For self-signed certs
    .http_auth(HttpAuth {
        username: "test".to_string(),
        password: "test".to_string(),
    })
    .timeout(Duration::from_secs(10))
    .build()?;
```

### Production with Internal CA

```rust
let ca_cert = include_bytes!("../certs/internal-ca.pem");

let config = EstClientConfig::builder()
    .server_url("https://est.internal.company.com")?
    .trust_explicit(vec![ca_cert.to_vec()])
    .timeout(Duration::from_secs(30))
    .build()?;
```

### Production with Client Certificate

```rust
let cert_pem = std::fs::read("/etc/pki/client-cert.pem")?;
let key_pem = std::fs::read("/etc/pki/client-key.pem")?;

let config = EstClientConfig::builder()
    .server_url("https://est.company.com")?
    .client_identity(ClientIdentity::new(cert_pem, key_pem))
    .timeout(Duration::from_secs(45))
    .build()?;
```

### IoT Device Bootstrap

```rust
// The SHA-256 fingerprint of the CA certificate, 32 bytes from the manufacturer
let expected_fp: [u8; 32] = *include_bytes!("../fingerprint.bin");

let config = EstClientConfig::builder()
    .server_url("https://est.iot.company.com")?
    .trust_bootstrap(move |fingerprint| *fingerprint == expected_fp)
    .http_auth(device_id, device_secret)
    .build()?;

// Verifies the CA first. The password goes to a verified server only.
let client = EstClient::new(config).await?;
```

---

## Configuration Validation

The builder validates configuration:

```rust
// Invalid URL
let result = EstClientConfig::builder()
    .server_url("not-a-url");
assert!(result.is_err());

// Non-HTTPS URL: the builder accepts it, but EstClient::new returns an error
let config = EstClientConfig::builder()
    .server_url("http://est.example.com")?
    .build()?;
assert!(EstClient::new(config).await.is_err());

// Missing server URL
let result = EstClientConfig::builder()
    .build();
assert!(result.is_err());
```

---

## Configuration Examples

### Minimal Configuration

```rust
let config = EstClientConfig::builder()
    .server_url("https://est.example.com")?
    .build()?;
```

### Complete Configuration

```rust
use usg_est_client::{EstClientConfig, ClientIdentity, HttpAuth};
use std::time::Duration;

let cert_pem = std::fs::read("client.pem")?;
let key_pem = std::fs::read("key.pem")?;
let ca_pem = std::fs::read("ca.pem")?;

let config = EstClientConfig::builder()
    .server_url("https://est.example.com:8443")?
    .ca_label("production")
    .client_identity(ClientIdentity::new(cert_pem, key_pem))
    .http_auth(HttpAuth {
        username: "device001".to_string(),
        password: "secret".to_string(),
    })
    .trust_explicit(vec![ca_pem])
    .timeout(Duration::from_secs(60))
    .enable_channel_binding()
    .build()?;

let client = EstClient::new(config).await?;
```

---

## Hardware Security Module (HSM) Integration

The library supports using keys stored in Hardware Security Modules for enhanced security.
HSM integration is feature-gated behind the `hsm` feature flag.

### Key Provider Abstraction

All HSM operations use the `KeyProvider` trait, which abstracts key storage:

```rust
use usg_est_client::hsm::{KeyProvider, KeyAlgorithm, KeyHandle};

// KeyProvider trait provides:
// - generate_key_pair(): Create a new key pair
// - public_key(): Get public key (SPKI format)
// - sign(): Sign data (for PKCS#11 providers)
// - list_keys(): List all keys
// - find_key(): Find key by label
// - delete_key(): Delete a key
```

### Software Key Provider (Development/Testing)

For development and testing, use the `SoftwareKeyProvider`:

```rust
use usg_est_client::hsm::{KeyProvider, KeyAlgorithm, SoftwareKeyProvider};

// Create provider
let provider = SoftwareKeyProvider::new();

// Generate a key
let key_handle = provider
    .generate_key_pair(KeyAlgorithm::EcdsaP256, Some("my-device-key"))
    .await?;

// Get public key
let public_key = provider.public_key(&key_handle).await?;

// List all keys
let keys = provider.list_keys().await?;
```

**Security Warning:** SoftwareKeyProvider stores keys in memory. Use only for:

- Development and testing
- Non-production environments
- Environments where HSM hardware is unavailable

### PKCS#11 Key Provider (Production)

For production environments, use the `Pkcs11KeyProvider`:

```rust
use usg_est_client::hsm::{KeyProvider, KeyAlgorithm};
use usg_est_client::hsm::pkcs11::Pkcs11KeyProvider;

// Connect to HSM
let provider = Pkcs11KeyProvider::new(
    "/usr/lib/softhsm/libsofthsm2.so",  // PKCS#11 library path
    None,                                 // Slot ID (None = auto-select)
    "MyTokenPIN",                         // User PIN
)?;

// Generate key in HSM
let key_handle = provider
    .generate_key_pair(KeyAlgorithm::EcdsaP256, Some("device-key"))
    .await?;
```

**Supported HSMs:**

- SoftHSM (testing)
- YubiHSM
- AWS CloudHSM
- Thales Luna
- Any PKCS#11 compliant device

### HSM-Backed CSR Generation

Generate CSRs using HSM-stored keys:

```rust
use usg_est_client::csr::{HsmCsrBuilder, generate_csr_with_software_key};
use usg_est_client::hsm::{KeyProvider, KeyAlgorithm, SoftwareKeyProvider};

// Option 1: Using SoftwareKeyProvider (optimized path)
let provider = SoftwareKeyProvider::new();
let key_handle = provider
    .generate_key_pair(KeyAlgorithm::EcdsaP256, Some("device-key"))
    .await?;

let csr_der = HsmCsrBuilder::new()
    .common_name("device.example.com")
    .organization("Example Corp")
    .san_dns("device.example.com")
    .key_usage_digital_signature()
    .extended_key_usage_client_auth()
    .build_with_software_provider(&provider, &key_handle)?;

// Option 2: Using convenience function
let csr_der = generate_csr_with_software_key(
    &provider,
    &key_handle,
    "device.example.com",
    Some("Example Corp"),
)?;
```

### Supported Key Algorithms

```rust
use usg_est_client::hsm::KeyAlgorithm;

// ECDSA P-256 (recommended for most use cases)
KeyAlgorithm::EcdsaP256

// ECDSA P-384 (higher security)
KeyAlgorithm::EcdsaP384

// RSA with various key sizes
KeyAlgorithm::Rsa { bits: 2048 }  // Minimum for production
KeyAlgorithm::Rsa { bits: 3072 }  // Recommended
KeyAlgorithm::Rsa { bits: 4096 }  // Maximum security
```

### Key Metadata

Keys include metadata for identification:

```rust
use usg_est_client::hsm::KeyMetadata;

let handle = provider.generate_key_pair(
    KeyAlgorithm::EcdsaP256,
    Some("labeled-key"),
).await?;

// Access metadata
let metadata = handle.metadata();
println!("Label: {:?}", metadata.label);
println!("Can sign: {}", metadata.can_sign);
println!("Extractable: {}", metadata.extractable);
```

### Complete HSM Enrollment Example

```rust
use usg_est_client::{EstClient, EstClientConfig};
use usg_est_client::csr::HsmCsrBuilder;
use usg_est_client::hsm::{KeyProvider, KeyAlgorithm, SoftwareKeyProvider};

async fn enroll_with_hsm() -> Result<(), Box<dyn std::error::Error>> {
    // Create key provider
    let provider = SoftwareKeyProvider::new();

    // Generate key
    let key_handle = provider
        .generate_key_pair(KeyAlgorithm::EcdsaP256, Some("device-001"))
        .await?;

    // Build CSR
    let csr_der = HsmCsrBuilder::new()
        .common_name("device-001.example.com")
        .organization("Example Corp")
        .san_dns("device-001.example.com")
        .key_usage_digital_signature()
        .key_usage_key_encipherment()
        .extended_key_usage_client_auth()
        .build_with_software_provider(&provider, &key_handle)?;

    // Configure EST client
    let config = EstClientConfig::builder()
        .server_url("https://est.example.com")?
        .build()?;

    let client = EstClient::new(config).await?;

    // Enroll
    let response = client.simple_enroll(&csr_der).await?;

    // The key remains secure in the provider
    // Certificate is now issued for the HSM-stored key

    Ok(())
}
```

---

## Next Steps

- Review [Security Considerations](security.md)
- Explore [EST Operations](operations.md)
- See [Examples](examples.md) for complete workflows
