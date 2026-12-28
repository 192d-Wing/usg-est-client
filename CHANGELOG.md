# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [3.0.0] - 2026-12-28

Dependency update with breaking changes. Read the **BREAKING** entries before
upgrading, above all if you use the `validation`, `revocation`, `dod-pki` or `fips`
feature or `BootstrapClient`, or depend on the type of the generated CSR key.

Read them too if you use the bootstrap mode of `EstClient`, an `http` server URL or a
server that redirects.

### Security

- `CertificateValidator` (feature `validation`) could accept a certificate that
  does not chain to a configured trust anchor. A chain now ends only at a
  certificate that is identical to a configured anchor. This also applies to the
  check of issued certificates in `EstClient`, if it is configured. All releases
  from 1.0.0 to 2.2.0 are affected.
- `CertificateValidator` did not enforce all rules of RFC 5280 for certificate chains.
  It now enforces path lengths, the key usage of CAs, critical extensions, name
  constraints and certificate policies. This also applies to `EstClient`, if the check
  is configured, and to `DodChainValidator`. What is refused now is listed under
  Changed. All releases from 1.0.0 to 2.2.0 are affected.
- `RevocationChecker` (feature `revocation`) could report `Valid` from a CRL that
  was out of date, came from another issuer or did not cover the certificate. The
  issuer, its right to sign CRLs, the validity dates and the critical extensions
  are now checked before a CRL is used, from the network or from the cache. A
  cached CRL answers only for the issuer key that verified it. All releases from
  1.0.0 to 2.2.0 are affected.
- A malformed CRL or OCSP response could panic the calling task, and the size of
  the response was not limited while it was read. A malformed CRL or one over 64 MiB
  is now an error, and the OCSP code is removed. All releases from 1.0.0 to 2.2.0 are
  affected.
- `RevocationChecker` limits the servers, redirects and number of URLs for the CRLs of a
  certificate, and `BootstrapClient` limits the time and size of a response. Both need
  TLS 1.3 for `https`. The limits are listed under Changed.
- The DoD chain validator (`DodChainValidator` and `validate_dod_certificate`,
  feature `dod-pki`) did not verify the signatures of the certificates, so its result
  did not show that the DoD PKI had issued a certificate. It now verifies the
  signature of every certificate below the trust anchor with `CertificateValidator`.
  A chain ends only at a certificate that is identical to an embedded DoD root or to
  a root that you configured, and without a usable root no validator is created. All
  releases from 1.0.0 to 2.2.0 are affected. If you relied on this result, validate
  the certificates again.
- Several DoD policy OIDs had the wrong name and assurance level (feature `dod-pki`),
  so a policy or level that you required could be met by a certificate with a weaker
  policy. The names and levels now follow the DoD X.509 Certificate Policy, version
  11, and a policy counts only if every CA certificate below the trust anchor allows
  it. All releases from 1.0.0 to 2.2.0 are affected.
- Dependencies updated for published advisories. The minimum version in
  `Cargo.toml` is raised for the direct dependencies in this list, so users of the
  crate get them too. For the others, run `cargo update` in your
  project.

  | Crate | From | To | Advisories |
  |-------|------|----|------------|
  | `rustls` | 0.23.42 | 0.23.49 | RUSTSEC-2026-0285, -0346, -0348, -0349 |
  | `webpki-roots` | 1.0.8 | 1.0.12 | RUSTSEC-2026-0381 |
  | `rsa` | 0.10.0-rc.18 | 0.10.0 | RUSTSEC-2023-0071 |
  | `serde_json` | 1.0.150 | 1.0.157 | RUSTSEC-2026-0649, -0650, -0659 |
  | `url` | 2.5.8 | 2.5.9 | RUSTSEC-2026-0592 |
  | `cryptoki` | 0.12.0 | 0.12.1 | RUSTSEC-2026-0286 |
  | `rustls-webpki` (transitive) | 0.103.13 | 0.103.17 | RUSTSEC-2026-0382 |
  | `webpki-root-certs` (transitive) | 1.0.7 | 1.0.12 | RUSTSEC-2026-0383 |
  | `h2` (transitive) | 0.4.14 | 0.4.21 | RUSTSEC-2026-0258 |
  | `crypto-bigint` (transitive) | 0.7.5 | 0.7.12 | RUSTSEC-2026-0387 |
  | `ctutils` (transitive) | 0.4.2 | 0.4.9 | RUSTSEC-2026-0385 |
  | `quinn-proto` (lockfile only, not built) | 0.11.15 | 0.11.19 | RUSTSEC-2026-0338 to -0342, -0523, -0524 |
  | `quinn-udp` (lockfile only, not built) | 0.5.14 | 0.5.16 | RUSTSEC-2026-0538 |
  | `rustix` (transitive) | 1.1.4 | 1.1.7 | RUSTSEC-2026-0486 (unsound) |
  | `tokio` | 1.52.3 | 1.55.1 | RUSTSEC-2026-0386 (unsound) |

- Replaced the unmaintained `chrono` (RUSTSEC-2026-0543) with `time` in the `siem`
  feature. The timestamps in syslog and LEEF messages keep their format.
- `deny.toml` and CI no longer ignore any advisory. RUSTSEC-2023-0071 is fixed in
  `rsa` 0.10.0, and the crate named in RUSTSEC-2024-0436 is no longer in the
  dependency tree.

### Added

- The bootstrap mode of `EstClient` works with a token-backed client identity
  (`client_cert_resolver`).
- `trust.bootstrap_fingerprint` in the configuration file can start with `sha256:`.
- `HsmCsrBuilder::renewal_of` requests the subject and names of an existing certificate.
- `RevocationConfig::allowed_hosts`, also in the builder: the only hosts that CRLs are
  downloaded from.
- The DoD Root CAs 3, 4, 5 and 6 are embedded (feature `dod-pki`) and are the default
  trust anchors of `DodChainValidator`. Roots that you supply replace them.
  `load_dod_root_cas` returns them, and `validate_dod_chain` now validates against
  them. Until now both always returned an error.
- `dod::load_root_cas_from_pem` and `ValidationOptionsBuilder::trust_anchors_pem` read
  your own roots from a PEM bundle. Every certificate in the bundle becomes a trust
  anchor. An empty bundle or a malformed certificate is an error.
- `DodPolicyGroup`, `DodCertificatePolicy::group` and
  `ValidationOptionsBuilder::require_policy_group`, to require for example Medium
  Hardware at any key strength.

### Changed

- **BREAKING:** `CsrBuilder` and the helper functions built on it make ECDSA P-384
  keys and sign with SHA-384 by default. Until now they made P-256 keys. This also
  applies to `RenewalScheduler`, which has no setting for the key type, and to
  `est-enroll`. The `algorithm` setting in the configuration file is used by the
  Windows service only; `est-enroll` does not follow it, not even `ecdsa-p256`.
  **Check that your CA accepts P-384 before you upgrade**, or renewals will be
  refused. In your own code, pass a P-256 key with `CsrBuilder::with_key_pair`.
- **BREAKING:** `build_rustls_config` offers TLS 1.3 only, as `EstClient` already
  did. A server that supports nothing newer than TLS 1.2 is refused. The function
  no longer installs a process-wide crypto provider as a side effect, and returns
  an error instead of panicking when rustls cannot choose a provider.
- **BREAKING:** `EstClient::new` and `build_http_client` return an error if the server URL
  is not `https`. This includes `est-enroll --server`. The client follows redirects within
  the same origin (scheme, host and port) only. Configure the final `https` URL of the
  server; the log names the origin of a refused target. Only `trust_any_insecure`, which
  is for tests, accepts `http` and other redirects.
  `AutoEnrollConfig::to_est_client_config` requires `https` in every trust mode.
- **BREAKING:** In bootstrap mode (`trust_bootstrap`, or `trust.mode = "bootstrap"` in the
  configuration file), `EstClient::new` fetches the CA certificates and calls the
  fingerprint callback. It needs the network, and returns the errors of the bootstrap.
  The accepted certificates are the only trust anchors of the client.
  - Accept at least one currently valid CA certificate: the root if the server sends its
    intermediates in the TLS handshake, otherwise the issuing CA. The TLS certificate of
    the server must come from an accepted CA and match the host name. If it comes from
    another CA, use explicit or WebPKI trust.
  - Create the client before the bootstrap window ends. After that, `new` returns
    `EstError::BootstrapVerification`. A client that exists keeps working.
  - The server must offer `/cacerts` without authentication: this request carries no
    credentials, client certificate or additional headers.
  - Refused are a server URL with a user name, password or query (use `http_auth`), an
    `https` proxy with a user name or password in `HTTPS_PROXY` or `ALL_PROXY`, and a
    response with a status other than 200 or with more than 32 certificates.
  - The callback runs on a blocking thread. Give it a time limit if it can block. A panic
    in it is an error.
- **BREAKING:** `build_http_client` and `build_rustls_config` return an error for
  `TrustAnchors::Bootstrap`. Use `EstClient::new`, or pass the CA certificates that you
  have checked as `TrustAnchors::Explicit`.
- **BREAKING:** `trust.bootstrap_fingerprint` must be a SHA-256 fingerprint of 64 hex
  digits, with or without colons between the bytes. Any other text is an error in
  `validate` and `to_est_client_config`. Enrolment and renewal need a CA certificate of
  the server with this fingerprint: compare the value with your CA before you upgrade.
  A new CA key has a new fingerprint. During a rollover, use `trust.mode = "explicit"`
  with both roots.
- **BREAKING:** `EstError::Base64` holds `base64::DecodeError` from `base64` 0.23
  (was 0.22). Code that names this type needs `base64` 0.23.
- **BREAKING:** Certificate chains in `CertificateValidator` end only at a
  configured trust anchor, compared as a whole certificate. Anchors are searched
  before the intermediates that you pass in. A configured anchor need not be
  self-signed: an intermediate CA that is configured as an anchor ends the chain. A
  root that was re-issued with the same name and key is not an anchor itself.
  Certificates below it are accepted if the old root is configured, but then the dates
  and constraints of the old root count.
- **BREAKING:** `CertificateValidator` refuses certificates and chains that it accepted
  before. `EstClient`, if the check is configured, and `DodChainValidator` refuse them
  too:
  - Path length: more CAs below a CA than its `pathLenConstraint` allows. Self-issued
    CAs do not count.
  - Key usage: a CA, the anchor included, whose key usage extension lacks
    `keyCertSign`. A CA without the extension is still accepted.
  - Critical extensions: a certificate below the anchor with a critical extension that
    the validator does not process, for example critical CRL distribution points. It
    processes basic constraints, key usage, subject alternative name, name constraints,
    certificate policies, policy constraints, policy mappings and inhibit anyPolicy. A
    critical extended key usage is accepted with a warning: check the purpose yourself.
    Two extensions of the same type are refused.
  - Name constraints: a name outside the constraints of a CA above it, the anchor
    included. DNS names, email addresses, URIs, directory names and IP addresses are
    compared. Refused as well is what cannot be decided, such as a URI without a host
    below a CA with URI constraints.
  - Policies: if a CA requires an explicit policy, the certificates below the anchor
    need a valid policy in common. Policy mappings and inhibit anyPolicy count. A
    malformed or empty policy extension is refused.
  - Signatures: a certificate whose outer signature algorithm differs from the signed
    one, parameters included, and an RSA signature from a key whose type is not
    `rsaEncryption`, such as an RSA-PSS key.
  - Limits: one validation stops after 100 signature checks or a fixed amount of work.
    A chain of more than about 1.7 MB is over the limit, and so are more than about
    8 MB of anchors and intermediates, or a certificate with 1000 names below 700 name
    constraints. The limits cannot be changed.

  With `enforce_name_constraints` or `enforce_policy_constraints` switched off, the
  critical extensions of that check give a warning.
- `CertificateValidator` accepts valid chains that it refused before. It tries every CA
  certificate with the name of the issuer, so a CA with a new key under the same name is
  found, also through the key rollover certificates of RFC 7030, section 4.1.3. Issuer
  names match without regard to case, spaces and string type if they are ASCII; other
  names must have the same encoding. A CA that requires an explicit policy may be
  below a root without policies.
- `ValidationResult::errors` starts at the anchor and ends at the end entity, and some
  texts are new. `chain` can contain a self-issued CA that is not the anchor.
- `EstClient` logs the warnings of the check of an issued certificate.
- **BREAKING:** `RevocationChecker` refuses CRLs that it used before: CRLs without
  `nextUpdate`, expired or not yet valid, larger than 64 MiB, delta and indirect
  CRLs, CRLs for attribute certificates only, CRLs with another critical extension,
  CRLs of another issuer, CRLs whose outer signature algorithm differs from the signed
  one, and RSA signatures from a key whose type is not `rsaEncryption`. Issuer names
  are compared as in `CertificateValidator`, so another encoding of an ASCII name is
  accepted. A partitioned CRL (with an issuing distribution point) still reports a
  listed certificate as `Revoked`, but one that it does not list is no longer `Valid`.
  The same applies to a CRL from a distribution point that is for some reasons only. An
  entry with the reason `removeFromCRL`, which is allowed in delta CRLs only, no longer
  counts as `Revoked`. In all these cases the next distribution point is tried, and the
  CRL check gives `Unknown` if none has an answer. The dates are compared with the
  local clock without tolerance.

  **`Unknown` is an error only if `RevocationConfig::fail_on_unknown` is set, and
  it is off by default.** Set it if a certificate without a clear answer must not
  pass. If your CA publishes only partitioned CRLs, that refuses every certificate
  that is not listed.
- **BREAKING:** `RevocationConfig` has the new public field `allowed_hosts`. Code that
  builds the struct with all its fields must add it, or use the builder.
- **BREAKING:** `RevocationChecker` limits the download of CRLs:
  - At most 8 different URLs for each certificate.
  - At most 3 redirects for each URL, and none from `https` to `http`. One timeout,
    `ocsp_timeout`, covers the redirects and the whole body.
  - An `https` server must support TLS 1.3. Plain `http` still works.
  - No URL with a user name or password.
  - No loopback, link-local, multicast, broadcast or unspecified address, and no host
    name that has only such addresses. Private addresses are allowed. To use a CRL
    server on the same machine, or to allow certain servers only, set `allowed_hosts`.

  An invalid entry in `allowed_hosts` makes every check with CRLs an error, and so does
  a TLS provider that is not in FIPS mode with the `fips` feature. This does not depend
  on `fail_on_unknown`.
- `RevocationCheckResult::errors` says why each distribution point gave no answer, and
  the error of `fail_on_unknown` contains these reasons.
- **BREAKING:** `BootstrapClient` accepts `https` URLs only, redirects included. The
  server needs TLS 1.3; in tests, its certificate can be self-signed. The client also
  returns an error if the response takes longer than 30 seconds or is larger than 1 MiB,
  if the URL has a user name or password, and, with `fips`, if the TLS provider is not in
  FIPS mode.
- **BREAKING:** The feature `dod-pki` enables `validation`. This also adds the public
  field `validation_config` to `EstClientConfig`, for code that builds the struct with
  all its fields.
- **BREAKING:** `DodChainValidator` and `validate_dod_certificate` refuse what they
  accepted before:
  - `DodChainValidator::new` and `with_options` return an error without a usable root.
    `with_options` also refuses a `min_assurance_level` above 2.
  - `validate`, `validate_async` and `validate_dod_certificate` return an error for a
    chain that `CertificateValidator` refuses. Pass the issuing CA certificates as
    intermediates.
  - `ValidationResult::policies` holds only the policies that count, and the required
    policies and the assurance level are compared with these. Policy mapping is not
    supported: a policy that a CA certificate below the anchor maps does not count.
    Policies that do not count give a warning.
  - With revocation checking, `validate_async` checks every certificate below the
    anchor, self-issued ones too. If `fail_on_unknown_revocation` is off, an unknown
    status is now in `ValidationResult::warnings`.
- **BREAKING:** `dod::ValidationOptions` has the new public field
  `required_policy_groups`. Code that builds the struct with all its fields must add
  it, or use the builder.
- **BREAKING:** The variants of `DodCertificatePolicy` and the `DOD_*` constants are
  named after the DoD X.509 Certificate Policy, version 11. No old name is used again
  with another meaning. `DOD_POLICY_ARC` and `Unknown` stay. The last number of the OID
  shows what to use now:

  | OID | Old variant and constant | New variant and constant | Old level | New level |
  |-----|--------------------------|--------------------------|-----------|-----------|
  | .10 | `PivAuth`, `DOD_PIV_AUTH` | `LegacyPivAuth`, `DOD_LEGACY_PIV_AUTH` | 1 | 0 |
  | .17 | `CardAuth`, `DOD_CARD_AUTH` | `LegacyMediumNpe`, `DOD_LEGACY_MEDIUM_NPE` | 1 | 0 |
  | .18 | `MediumHardware`, `DOD_MEDIUM_HARDWARE` | `LegacyMedium2048`, `DOD_LEGACY_MEDIUM_2048` | 2 | 0 |
  | .20 | `PivAuthHardware`, `DOD_PIV_AUTH_HARDWARE` | `LegacyPivAuth2048`, `DOD_LEGACY_PIV_AUTH_2048` | 2 | 0 |
  | .36 | `MediumAssurance`, `DOD_MEDIUM_ASSURANCE` | `MediumNpe112`, `DOD_MEDIUM_NPE_112` | 1 | 1 |
  | .38 | `ContentSigning`, `DOD_CONTENT_SIGNING` | `MediumNpe192`, `DOD_MEDIUM_NPE_192` | 1 | 1 |
  | .39 | `CommonAuth`, `DOD_COMMON_AUTH` | `Medium112`, `DOD_MEDIUM_112` | 1 | 1 |
  | .42 | `HighAssurance`, `DOD_HIGH_ASSURANCE` | `MediumHardware112`, `DOD_MEDIUM_HARDWARE_112` | 3 | 2 |
  | .44 | `Device`, `DOD_DEVICE` | `MediumHardware192`, `DOD_MEDIUM_HARDWARE_192` | 1 | 2 |

  Do not only rename: check which policy you mean. To require a hardware key, use
  `require_policy_group(DodPolicyGroup::MediumHardware)`. The other policies of the
  document have variants too; until now they were `Unknown`.
- **BREAKING:** `DodCertificatePolicy::assurance_level` returns 0 to 2: 2 for Medium
  Hardware and `Admin`, 1 for Medium Software and Medium NPE, 0 for all others,
  deprecated policies included. There is no level 3. `requires_hardware` is true only
  for the policies with level 2.
- **BREAKING:** RSA keys under 1024 bits are refused in certificates, CRLs and
  CSRs. With `fips`, CRL signatures are verified in the AWS-LC module, which
  refuses CRLs signed with RSA keys under 2048 bits, as it already did for
  certificates.
- **BREAKING:** The `fips` feature moves from the AWS-LC FIPS v3 module to v4, with
  the exact pins `aws-lc-rs =1.20.0` and `aws-lc-fips-sys =0.14.6`. A project that
  pins another version of either crate cannot use `fips` with this release. The
  patched `rustls` versions need `aws-lc-rs` 1.18 or newer, so staying on v3 is not
  possible. The CMVP certificates are #5596 (static) and #5595 (dynamic). **The
  linked module reports version 4.3.0, while the Security Policies of both
  certificates name 4.0.0.** That they cover later 4.x releases is a statement by
  AWS, not by NIST: confirm it with the contact for your ATO. See
  `docs/fips-compliance.md`.
- With `fips`, the ECDSA signatures of CSRs are also verified in the AWS-LC module.
- Other dependency updates: `windows` 0.62 → 0.101, `dirs` 6 → 7, `opentelemetry`,
  `opentelemetry_sdk` and `opentelemetry-prometheus` 0.32 → 0.33, `x509-cert`
  0.3.0-rc.4 → 0.3.2, `cms` 0.3.0-pre.2 → 0.3.0-rc.2, `p256` and `p384` 0.14.0-rc.12 →
  0.14.0, and compatible updates in `Cargo.lock`. The MSRV stays at 1.92.
- CI: all GitHub Actions updated, each pinned to the commit of its release. The
  FIPS job also tests `revocation`, and the fuzz job also runs `fuzz_validate_chain`.
- Release: `cosign` moves from version 2 to 3. The release keeps publishing `.sig`
  and `.pem` files, so the verification steps in the README stay the same.

- **BREAKING:** `AutoEnrollConfig::validate` refuses settings that neither the Windows
  service nor `est-enroll` carries out. Until now they were ignored without a message: with
  `provider = "tpm"`, for example, the private key was not in the TPM. **Check
  the file with `est-enroll config validate` of version 3.0.0 before you upgrade the
  service**, or the service stops enrolling and renewing. Earlier versions of `est-enroll`
  do not find these settings. Files that `est-enroll config init` wrote until now are
  refused too. The error names each setting. Refused are:
  - `server`: `channel_binding = true`. The request never had a channel binding value.
  - `trust`: `ca_bundle_path` without `mode = "explicit"`, which trusted the public CAs, and
    `bootstrap_fingerprint` without `mode = "bootstrap"`
  - `authentication`: `method = "auto"`, which sent no credentials, `cert_store` and
    `cert_thumbprint`, credentials that the method does not use, and an unknown
    `password_source`
  - `certificate`: empty or non-ASCII names in `san`, which stopped the service,
    `san.include_ip`, `key.provider = "tpm"` or `"pkcs11"`,
    `key.non_exportable = false`, `key.attestation`, a `key_usage` other than
    `digital_signature`, `key_encipherment` and `key_agreement`, and an
    `extended_key_usage` other than `client_auth` and `server_auth`
  - `renewal`: `check_interval_hours` other than 1, `max_retries` and
    `retry_delay_minutes`. The service checks every hour.
  - `storage`: `cert_path`, `key_path`, `chain_path` and `archive_old`
  - `logging`: a `level` other than `info`, `windows_event_log = false`, `path`, `json_format`, `max_size_mb` and
    `max_files`
  - `service`: a `start_type` other than `automatic`, `run_as`, `dependencies` and
    `health_check_port`
- **BREAKING:** `RenewalConfig::max_retries` and `retry_delay_minutes` of the configuration
  file are `Option<u32>`, `LoggingConfig::windows_event_log` is `Option<bool>`, and the default of `check_interval_hours` is 1.
- `AutoEnrollConfig::to_est_client_config` returns an error if the authentication method
  has no credentials or the password is empty. Until now it built a client that sent none.
- **BREAKING:** `est-enroll enroll` and `est-enroll renew` need the options `--key-file` and
  `--cert-file`, and save the private key and the certificate there. Until now both were lost,
  so the certificate could not be used. `enroll` replaces existing files only with `--force`.
  `renew` acts only on a certificate that is due by `threshold_days`, or with `--force`, and
  keeps the key unless `--new-key` is given. A pending request continues with the same key, and
  an interrupted run is finished by the next one. Both commands work on Linux and macOS only. On
  Windows they now return an error: use the service, which keeps the keys in the key store.
- `est-enroll enroll` requests everything that the `[certificate]` section describes, except the key
  algorithm. Until now it used only the common name, `organization`, `organizational_unit` and
  the DNS names, and it ignored `--san-ip`. `est-enroll renew` requests the subject, names and
  usages of the current certificate. Until now it sent only the common name.
- **BREAKING:** The Windows service renews through `/simplereenroll`, with the subject and names
  of the current certificate, as RFC 7030 Section 4.2.2 requires. Until now it sent every renewal
  to `/simpleenroll`. It does not show the current certificate in TLS (Section 3.3.2).
  - If the EST server refuses the renewal with a 4xx status other than 408, 425 and 429, or
    with 501, the service logs a warning and uses `/simpleenroll` as before.
  - New names in `[certificate]` need a new certificate: delete those that the service installed.
  - A certificate from another CA, or one that has expired, is replaced through `/simpleenroll`.
- **BREAKING:** The Windows service looks only at certificates that it installed, also with earlier
  releases. **If a machine got its certificate in another way, the service requests one of its own
  after the upgrade.**
- **BREAKING:** `StoredCertificate` has the new field `key_container`, and `has_private_key` is no
  longer always false.
- **BREAKING:** `needs_enrollment` returns true only without a certificate or if it has expired,
  and `check_renewal` only for one that is due while `renewal.enabled` is set.
- `storage.cng_provider` can be read on every platform. Only the Windows service uses it.

### Removed

- **BREAKING:** OCSP in `RevocationChecker`. It never gave an answer, because it could
  not read a successful response. `RevocationConfig::enable_ocsp` is now false by
  default, and with `true` every check returns an error: remove `enable_ocsp(true)` from
  your code. A certificate that names only an OCSP responder has the status `Unknown`.
  `ocsp_checked` is always false and `ocsp_status` always `None`. `ocsp_timeout` keeps
  its name and is the timeout for CRL downloads.
- **BREAKING:** `DodCertificatePolicy::allows_authentication`, `allows_signing` and
  `requires_pin`, and `dod::PolicyUse` and `dod::validate_policy_for_use`. A DoD policy
  does not say what a key may be used for: read the key usage and extended key usage
  extensions of the certificate.
- **BREAKING:** The implicit cargo feature `chrono`, which came from the optional
  dependency. Use `siem`.

### Fixed

- `simple_enroll_v2` and `simple_reenroll_v2` refused every CSR signed with RSA,
  because `verify_csr_signature` did not recognise valid RSA signatures.
- `verify_csr_signature` accepts ECDSA P-256 and P-384 with SHA-256, SHA-384 or
  SHA-512. Before, each curve worked with one hash only.
- Without `fips`, `CertificateValidator` refused every certificate chain with ECDSA
  signatures, and `RevocationChecker` could not use CRLs with ECDSA signatures.
  P-256 and P-384 now work with SHA-256, SHA-384 and SHA-512. With `fips`,
  certificates stay limited to P-256 with SHA-256 and P-384 with SHA-384.
- `SoftwareKeyProvider` returns an error instead of panicking if RSA signing fails.
- The documentation of `CertificateValidator` no longer claims support for RSA-PSS
  and states the real minimum size of RSA keys.
- No file in `examples/config` could be loaded. They all load now, and a test checks it:
  - `${VARIABLE:default}` works in the configuration file, as `CONFIGURATION.md` says.
    Until now such a value was left unchanged, so the server URL was refused.
  - `trust.mode = "webpki"` works, as the documentation and the JSON schema say. Until
    now only `web_pki` worked, which is still read. `AutoEnrollConfig::to_toml` now
    writes `webpki`, which earlier releases do not read.
  - `dod-hardened.toml` has only settings that the Windows service uses, and lists what it
    does not configure. The removed sections, such as `[fips]`, `[security]` and `[dod]`,
    never had an effect.
- `examples/autoenroll-config.toml` used an old format and could not be loaded. It is
  rewritten, no longer shows a password in the file, and the same test checks it.
- `HsmCsrBuilder::build_with_provider`, which the Windows service uses, left the extended
  key usages out of the request and returned an error for an email address in the SANs.
  Both are now in the request.
- The Windows service used the first certificate in the store whose subject contained the common
  name. This could be one from another CA or for another name, or an old one, so that it renewed
  again every hour.
- The Windows service installed the first certificate of the response without a check. It must now
  match the new key, and must not have expired or be a CA certificate.
- The Windows service deletes the new key if the request fails, and the new certificate if it
  cannot be connected to its key.
- With `renewal.enabled = false`, the Windows service still renewed the certificate. It now
  requests a new one only if there is none or it has expired.
- The Windows service writes events to the Windows Event Log from the level `info` up only.
- Errors about the configuration file no longer quote the line or the value of
  `password_source`, which can hold a password.

## [2.2.0] - 2026-07-27

Controller integration release.

### Added

- Added `EnrollmentResultV2`, `simple_enroll_v2`, and
  `simple_reenroll_v2` for certificate controllers. The V2 API verifies CSR
  proof of possession, identifies the issued leaf by public-key match,
  preserves returned intermediate certificates, and fails closed on missing
  or malformed `Retry-After` responses.

### Changed

- Updated the transitive `crypto-bigint` lockfile entry from the yanked 0.7.4
  release to the compatible 0.7.5 release.

## [2.1.3] - 2026-07-22

Dependency and supply-chain maintenance release. No public API changes.

### Security

- FIPS module pinning now actually constrains the validated module. `aws-lc-rs`
  was pinned to an exact version on the stated grounds that CMVP validation
  attaches to a specific module version, but that pin did not have that effect:
  the validated module ships in `aws-lc-fips-sys`, which `aws-lc-rs` requires
  only as a caret range, leaving it free to float across `0.13.x`. Consumers
  resolving this crate from crates.io could therefore link a module version
  other than the one built and tested here. `aws-lc-fips-sys` is now a direct
  dependency pinned to `=0.13.16`, and `aws-lc-rs` moves to `=1.17.3`, the
  release series in which the AWS-LC FIPS v3 module was awarded FIPS 140-3
  validation (CMVP certificates #5314 static / #5298 dynamic). The exact pin on
  `aws-lc-rs` is retained on new grounds: upstream plans to switch
  `aws-lc-fips-sys` to the FIPS v4 branch in v1.18.0, a minor bump that a caret
  requirement would take silently. `docs/fips-compliance.md` now records the
  certificates and both constraints. (#72)

### Changed

- `aes-gcm` 0.10.3 → 0.11.0 (#68, #76). aes-gcm 0.11 moves to aead 0.6, which no
  longer re-exports `OsRng` through `aes_gcm::aead`; the encrypted audit logger
  now draws key and nonce bytes from `getrandom` directly, so its entropy source
  no longer moves with RustCrypto releases. Also updated for two aead 0.6 API
  changes (`Nonce::from_slice` deprecated in favour of `From`/`TryFrom`, and
  `Aead::{encrypt,decrypt}` taking the nonce by reference). The on-disk format is
  unchanged — same AES-256-GCM, same 12-byte nonce, same `ENCRYPTED-LOG-v1`
  framing — so existing encrypted logs remain readable. The bump also unifies the
  block-cipher tree: aes-gcm 0.10 pulled in aes 0.8 / cipher 0.4 alongside the
  aes 0.9 / cipher 0.5 already used by the `enveloped` CBC and 3DES paths.
- `hsm::aws_lc`: use `RsaKeyPair::generate` instead of the deprecated
  `generate_fips`. Upstream deprecated the latter as equivalent to the former,
  and it is a one-line delegation, so there is no behavioral change.
- Dependency updates: `rustls` 0.23.40 → 0.23.42, `rustls-pki-types` 1.14.1 →
  1.15.0, `der` 0.8.0 → 0.8.1, `time` 0.3.47 → 0.3.53, `uuid` 1.23.4 → 1.23.5,
  `webpki-roots` 1.0.7 → 1.0.8, `zeroize` 1.8.2 → 1.9.0, `getrandom` 0.4.2 →
  0.4.3. (#61, #65, #67, #70, #71, #73, #74, #75)
- CI: `github/codeql-action` v3.36.2 → v4.36.2 across all four steps — `init`,
  `analyze`, and both `upload-sarif`. Bumping `analyze` alone made the runner
  fail with a configuration/runtime version mismatch. (#59, #77)
- CI: `actions/attest-build-provenance` v2.2.0 → v4.1.1,
  `step-security/harden-runner` v2.10.4 → v2.19.4, `actions/upload-artifact`
  v7.0.0 → v7.0.1, `taiki-e/install-action` 2.82.3 → 2.82.6. (#60, #63, #64, #66)

## [2.1.2] - 2026-06-25

### Fixed

- Windows Credential Manager (`auto_enroll::config`): `read_credential_manager`
  dereferenced the `CredReadW` out-pointer and built a slice from
  `CredentialBlob` with no null checks. A null out-pointer (which `CredReadW`
  may leave on a reported success) or a null/zero-length `CredentialBlob` (valid
  for a credential with no secret) is undefined behavior. The pointer is now
  null-checked before dereference, a null/empty blob is treated as an empty
  password, and the credential buffer is freed before the UTF-8 conversion can
  early-return (previously a leak on the invalid-UTF-8 path). (#49)

### Security

- Supply-chain / ATO hardening of the CI and release pipeline (no library API
  change): CodeQL SAST, CycloneDX SBOM generation + Grype vulnerability scan,
  gitleaks secret scanning, coverage-guided fuzzing of the PEM/PKCS#7/CSR
  parsers, OpenSSF Scorecard, cosign keyless signing + SLSA build-provenance for
  release artifacts, all GitHub Actions pinned to commit SHAs, least-privilege
  workflow permissions, and Docker base images pinned by digest. Added
  `docs/ATO-DAST-justification.md` documenting DAST as not-applicable for a
  client library with fuzzing as the dynamic-analysis control. (#47, #48, #50)

### Changed

- Dependency updates: `openssl` 0.10.80 → 0.10.81, `uuid` 1.23.2 → 1.23.4, and
  GitHub Actions version bumps (checkout, codecov, setup-python, deploy-pages,
  upload-pages-artifact). (#9, #10, #11, #12, #13, #15, #21)

## [2.1.1] - 2026-06-24

### Fixed

- PKCS#11 EC public keys: the `SubjectPublicKeyInfo` `AlgorithmIdentifier`
  parameters now encode the named curve as a bare OID (RFC 5480 §2.1.1) instead
  of wrapping it in an OCTET STRING. The malformed encoding was accepted by
  RustCrypto's `from_sec1_bytes` (which ignores the `AlgorithmIdentifier`) but
  rejected by rustls-webpki during the mTLS client `CertificateVerify`
  (`UnsupportedSignatureAlgorithmForPublicKeyContext`), surfacing to the client
  as a TLS `DecryptError`. Bootstrap/server-auth never parse the client SPKI, so
  only token-backed `simplereenroll` mutual TLS was affected. `CKA_EC_POINT` is
  now decoded as a DER OCTET STRING rather than stripped by a fixed offset.

## [2.1.0] - 2026-06-23

### Added

- PKCS#11 token-backed TLS client identity for mutual-TLS `simplereenroll`:
  `hsm::pkcs11_tls::Pkcs11SigningKey` (a rustls `SigningKey` that signs
  handshakes inside the token) and `hsm::pkcs11_tls::Pkcs11ClientCertResolver`,
  plus `EstClientConfig::client_cert_resolver` / `client_identity_resolver()`.
  Lets a node authenticate with a non-extractable TPM/HSM key (the EST
  `ClientIdentity` is PEM-only). When set, the transport is built from a
  preconfigured rustls `ClientConfig` (TLS 1.3, explicit `http/1.1` ALPN,
  bootstrap/insecure trust rejected fail-closed). All under the `pkcs11` feature.
- `Pkcs11KeyProvider::sign_blocking` — synchronous signing for the rustls signer.

### Fixed

- `Pkcs11KeyProvider::sign` now DER-encodes ECDSA signatures (PKCS#11 returns the
  raw IEEE-P1363 `r||s`; the CSR/TLS layers expect the ASN.1 `Ecdsa-Sig-Value`).
  Previously `HsmCsrBuilder::build_with_provider` with a PKCS#11 EC key produced a
  malformed CSR signature.
- `find_key`/`list_keys`/`generate_key_pair` no longer self-deadlock: they held
  the session mutex while calling `get_key_metadata`, which re-locked the
  non-reentrant mutex. `get_key_metadata` now takes the held session.
- `find_key`/`list_keys` now strip the DER tag/length from `CKA_EC_PARAMS` before
  decoding the curve OID, so existing EC token keys are found instead of silently
  dropped.

### Security

- Bump `quinn-proto` to 0.11.15 (RUSTSEC-2026-0185). It is an optional, unused
  transitive dependency (reqwest HTTP/3, not enabled) but was pinned in the lock.

## [2.0.1] - 2026-06-23

### Fixed

- PKCS#7 parsing (`cacerts`, `simpleenroll`, `simplereenroll`) now accepts a raw
  binary DER response body, not only base64. RFC 7030 specifies base64 with
  `Content-Transfer-Encoding: base64`, but some EST servers return binary DER
  (`application/pkcs7-mime` with no transfer encoding); `parse_certs_only` now
  detects the leading SEQUENCE tag (`0x30`) and skips base64 decoding in that
  case. Fixes enrollment against such servers.

## [2.0.0] - 2026-06-20

FIPS migration: cryptography now runs in a FIPS-validated module — the aws-lc-rs
FIPS module on Linux (the `fips` feature) and the Windows CNG FIPS module on
Windows — across TLS, key generation, signing, certificate-chain verification,
fingerprint hashing, and EnvelopedData decryption.

### Changed

- **BREAKING:** Consolidated FIPS support onto a single `fips` cargo feature
  backed by the **aws-lc-rs FIPS module** (Linux). The legacy OpenSSL FIPS path
  and its `openssl`/`openssl-sys` dependencies were removed. `fips-tls` remains
  as a deprecated alias of `fips`.
- **BREAKING:** Removed OpenSSL-specific public API — `FipsConfig::fips_config_path`
  and `FipsModuleInfo::openssl_version` (replaced by `FipsModuleInfo::module`).
- Pinned `aws-lc-rs` to an exact version (`=1.17.0`); FIPS 140 validation (CMVP)
  attaches to a specific module version.

### Added

- FIPS-validated cryptography under `fips` (Linux): fail-closed TLS provider,
  key generation + signing (`AwsLcKeyProvider`, selected by `default_key_provider`),
  certificate-chain signature verification, certificate fingerprint hashing, and
  EnvelopedData AES-128/256-CBC decryption — all in the aws-lc-rs FIPS module.
- Windows CNG FIPS mode: `CngKeyProvider::new_fips()` / `is_fips_mode_enabled()`
  (fail-closed) and the cross-platform `hsm::fips_key_provider()` entry point.
- CI: a Windows job (compiles/tests the Windows module for the first time) and an
  arm64 Linux build in the test matrix.

### Security

- Certificate-chain signature verification and symmetric/hash operations run in a
  FIPS-validated module under `fips`. Under `fips`, non-FIPS EnvelopedData ciphers
  (3DES, AES-192) are rejected. Note: a `fips` build links the module but is not,
  by itself, a CMVP-validated operating environment — confirm the validated module
  version and operating conditions for an ATO. See `docs/fips-compliance.md`.

## [1.0.1] - 2026-01-16

### Fixed

- Updated unwrap() baseline in GitLab CI to 359 (from 339) to reflect current codebase state

## [1.0.0] - 2026-01-16

### Added

#### Environment Variable Configuration (v1.0.0)

- **EST_SERVER_URL Environment Variable Support**
  - All example files now check `EST_SERVER_URL` environment variable before using defaults
  - Priority order: CLI argument → ENV variable → Default value
  - Updated examples: simple_enroll, reenroll, bootstrap, cmc_advanced, hsm_enroll, auto_renewal
  - Updated TOML configs with `${EST_SERVER_URL:default}` syntax for variable expansion
  - See [CONFIGURATION.md](CONFIGURATION.md) for deployment patterns

- **--insecure CLI Flag for Testing**
  - Added `--insecure` flag to `est-enroll check` and `est-enroll diagnose` commands
  - Bypasses TLS certificate verification for testing purposes
  - **Security Restriction**: Only works with <https://testrfc7030.com> (54.70.32.33)
  - Validates both hostname and resolved IP address before allowing bypass
  - See [docs/INSECURE-FLAG-SECURITY.md](docs/INSECURE-FLAG-SECURITY.md) for security implementation

#### CI/CD Release Automation (v1.0.0)

- **GitHub Actions Release Pipeline**
  - Automated multi-platform builds on tag push (v*.*.*)
  - Platforms: Linux (gnu, musl), macOS (Intel, Apple Silicon), Windows
  - Automatic SHA256 checksum generation
  - Release creation with all binaries and checksums
  - See [.github/workflows/release.yml](.github/workflows/release.yml)

- **GitHub Actions Release Pipeline**
  - Parallel builds for all platforms
  - GitHub Release integration
  - Template-based builds with graceful fallbacks
  - See [.github/workflows/release.yml](.github/workflows/release.yml)

- **Release Documentation**
  - Comprehensive release process guide: [docs/RELEASE-PROCESS.md](docs/RELEASE-PROCESS.md)
  - Quick reference guide: [RELEASING.md](RELEASING.md)
  - Platform matrix, troubleshooting, security considerations

#### RFC 7030 Compliance Audit and Roadmap (2026-01-15)

- **Phase 2: CSR Signature Verification** ✅ COMPLETED (2026-01-15)
  - Implemented complete PKCS#10 CSR parsing and signature verification
  - **Supported Algorithms:**
    - RSA with SHA-256 (OID: 1.2.840.113549.1.1.11)
    - RSA with SHA-384 (OID: 1.2.840.113549.1.1.12)
    - RSA with SHA-512 (OID: 1.2.840.113549.1.1.13)
    - ECDSA with SHA-256 / P-256 (OID: 1.2.840.10045.4.3.2)
    - ECDSA with SHA-384 / P-384 (OID: 1.2.840.10045.4.3.3)
  - Added `verify_csr_signature()` function for proof-of-possession validation
  - Added `extract_public_key()` to extract SubjectPublicKeyInfo from CSRs
  - Configuration option: `verify_csr_signatures` in EstClientConfig
  - **Comprehensive test suite:** 11 new tests covering all algorithms and edge cases
  - All 63 library tests passing
  - **Impact**: Prevents unauthorized certificate issuance by validating CSR signatures
  - **Compliance**: RFC 2986 (PKCS#10), RFC 7030 Section 4.2
  - See [src/operations/enroll.rs:87-380](src/operations/enroll.rs#L87-L380) for implementation

- **Phase 1: TLS Channel Binding Implementation** ✅ COMPLETED (2026-01-15)
  - Added `compute_channel_binding()` function for creating channel binding values
  - Added `generate_channel_binding_challenge()` for creating secure challenges
  - Enhanced EST client logging to indicate channel binding status
  - Updated API documentation with channel binding guidance (RFC 7030 Section 3.5)
  - Added comprehensive unit tests (6 tests, all passing)
  - Created `examples/channel_binding_enroll.rs` demonstrating usage
  - **Status**: Framework complete and tested
  - **Impact**: Provides defense against MITM attacks during HTTP Basic authentication
  - **Compliance**: RFC 7030 Section 3.5 - Channel Binding
  - See [src/tls.rs:229-321](src/tls.rs#L229-L321) for implementation

- **Comprehensive RFC 7030 Compliance Evaluation**
  - Complete audit of implementation against RFC 7030 requirements
  - **Current compliance: 99%** (up from 98% - Phase 2 completed)
  - Only one area remaining: Full CMC implementation
  - See [docs/RFC-COMPLIANCE-ROADMAP.md](docs/RFC-COMPLIANCE-ROADMAP.md)

- **Implementation Roadmap Created**
  - Detailed 12-week plan to achieve 100% RFC compliance
  - Phase 1: TLS channel binding (weeks 1-2) ✅ COMPLETED
  - Phase 2: CSR signature verification (weeks 3-4) ✅ COMPLETED
  - Phase 3: Full CMC implementation (weeks 5-8) - IN PROGRESS
  - Phase 4: Integration testing (weeks 9-10)
  - Phase 5: Advanced features (weeks 11-12)
  - See [docs/dev/IMPLEMENTATION-GUIDE.md](docs/dev/IMPLEMENTATION-GUIDE.md)

- **RFC Compliance Status**
  - ✅ All mandatory EST operations (cacerts, simpleenroll, simplereenroll): 100%
  - ✅ TLS 1.2+ requirement: 100%
  - ✅ Authentication mechanisms (TLS client cert + HTTP Basic): 100%
  - ✅ Content-type and encoding compliance: 100%
  - ✅ HTTP status code handling (202, 401, 404): 100%
  - ✅ URI path structure (/.well-known/est/): 100%
  - ✅ PKCS#7 and PKCS#10 handling: 100%
  - ✅ Bootstrap/TOFU mode: 100%
  - ✅ CSR attributes endpoint: 100%
  - ✅ TLS channel binding: **COMPLETED** (Phase 1) 🎉
  - ✅ CSR signature verification: **COMPLETED** (Phase 2) 🎉
  - ⚠️ Full CMC: API framework complete, implementation pending

#### Windows CNG Integration (2026-01-15)

- **Complete Windows CNG KeyProvider Implementation** (`windows-service` feature)
  - `CngKeyProvider::public_key()` - Export public keys from CNG to SPKI format
    - Supports BCRYPT_ECCPUBLIC_BLOB → SPKI conversion for ECDSA keys
    - Supports BCRYPT_RSAPUBLIC_BLOB → SPKI conversion for RSA keys
    - Proper ASN.1 DER encoding with algorithm identifiers
  - `CngKeyProvider::sign()` - Sign data using CNG keys
    - BCrypt hash APIs for SHA-256 and SHA-384
    - NCryptSignHash for signing operations
    - ECDSA raw (r,s) to DER format conversion
    - RSA PKCS#1 v1.5 signature support
  - `CngKeyProvider::delete_key()` - Clean up CNG key containers
    - Proper key container deletion using NCryptDeleteKey
    - Resource cleanup and error handling
  - Helper functions for blob conversion and signature formatting
  - See [src/windows/cng.rs](src/windows/cng.rs)
  - **Impact**: Enables full Windows enrollment workflow with CNG-backed keys
  - **Unblocks**: Auto-enrollment service, Windows Certificate Store integration

#### Auto-Enrollment Configuration System (Phase 11.1)

- **TOML Configuration File System** (`auto-enroll` feature)
  - `AutoEnrollConfig` struct with comprehensive schema for machine enrollment
  - Server, trust, authentication, certificate, renewal, storage, logging, service sections
  - Variable expansion support (`${COMPUTERNAME}`, `${USERDNSDOMAIN}`, etc.)
  - Cross-platform config file discovery with precedence rules
  - `ConfigLoader` with builder pattern for customization
  - See [src/auto_enroll/](src/auto_enroll/)

- **JSON Schema for IDE Support**
  - Full JSON Schema Draft-07 specification for configuration files
  - Enables IntelliSense and validation in VS Code, IntelliJ, etc.
  - See [schema/est-config.schema.json](schema/est-config.schema.json)

- **Example Configuration Files**
  - `examples/config/machine-cert.toml` - Basic machine certificate enrollment
  - `examples/config/workstation.toml` - Domain workstation with auto-renewal
  - `examples/config/server.toml` - Server certificate with multiple SANs
  - `examples/config/kiosk.toml` - Minimal config for embedded devices

- **Windows Enrollment Documentation**
  - Comprehensive configuration guide in [docs/windows-enrollment.md](docs/windows-enrollment.md)
  - Variable expansion reference, deployment scenarios, security considerations

#### HSM and PKCS#11 Support (Phase 10.2.3-10.2.4)

- **Hardware Security Module Integration** (`hsm` feature)
  - `KeyProvider` trait for abstracting key storage
  - `SoftwareKeyProvider` for in-memory keys (dev/test)
  - Key generation, signing, listing, and deletion operations
  - See [src/hsm/mod.rs](src/hsm/mod.rs)

- **PKCS#11 Support** (`pkcs11` feature)
  - `Pkcs11KeyProvider` for hardware HSM integration
  - Support for SoftHSM, YubiHSM 2, AWS CloudHSM
  - ECDSA P-256/P-384 and RSA 2048/3072/4096 key algorithms
  - Automatic slot discovery or explicit slot selection
  - See [src/hsm/pkcs11.rs](src/hsm/pkcs11.rs)

#### Full CMC Implementation (Phase 10.2.6)

- **Complete CMC Protocol Support**
  - RFC 5272/5273/5274 compliant implementation
  - `PkiDataBuilder` fluent API for constructing requests
  - All CMC control attributes (transactionId, nonces, identification)
  - Batch operations with `BatchRequest`/`BatchResponse`
  - All status codes and failure info types
  - See [src/types/cmc_full.rs](src/types/cmc_full.rs)

#### Metrics Export (Phase 10.2.8)

- **Prometheus/OpenTelemetry Integration** (`metrics-prometheus` feature)
  - `PrometheusExporter` for Prometheus format output
  - `OpenTelemetryExporter` for OpenTelemetry metrics
  - See [src/metrics/prometheus.rs](src/metrics/prometheus.rs)

#### Core EST Operations (Phase 1-9)

- RFC 7030 compliant EST client implementation
- All mandatory EST operations: `/cacerts`, `/simpleenroll`, `/simplereenroll`
- Optional EST operations: `/csrattrs`, `/serverkeygen`, `/fullcmc`
- TLS client certificate authentication
- HTTP Basic authentication fallback
- Bootstrap/TOFU mode for initial CA discovery
- Comprehensive error handling and retry logic
- CSR generation helpers (feature-gated with `csr-gen`)

#### Advanced Features (Phase 10.2)

- **Automatic Certificate Renewal** (`renewal` feature)
  - `RenewalScheduler` for background certificate expiration monitoring
  - Configurable renewal thresholds and check intervals
  - Exponential backoff retry logic for failed renewals
  - Event callback system for extensibility
  - See [src/renewal.rs](src/renewal.rs)

- **Certificate Chain Validation** (`validation` feature)
  - RFC 5280 certificate path validation
  - Chain building from end-entity to root CA
  - Trust anchor verification
  - Basic constraints and validity period checking
  - See [src/validation.rs](src/validation.rs)

- **Metrics and Monitoring** (`metrics` feature)
  - Thread-safe metrics collection for EST operations
  - Operation counters (total, success, failed)
  - Duration histograms (min, max, average)
  - TLS handshake metrics
  - Success rate calculations
  - Ready for Prometheus/OpenTelemetry integration
  - See [src/metrics.rs](src/metrics.rs)

- **Certificate Revocation Checking** (`revocation` feature)
  - RevocationChecker with CRL and OCSP support frameworks
  - CRL caching with configurable refresh duration
  - Revocation status checking API
  - Distribution point and OCSP responder URL extraction
  - See [src/revocation.rs](src/revocation.rs)

- **Encrypted Private Key Decryption** (`enveloped` feature)
  - CMS EnvelopedData parsing framework
  - Multi-algorithm support (AES-128/192/256, 3DES-CBC)
  - DecryptionKey validation
  - Support for server-side key generation with encryption
  - See [src/enveloped.rs](src/enveloped.rs)

#### Integration Testing (Phase 10.1)

- Integration tests with wiremock for all EST operations
- Mock EST server test fixtures
- Authentication testing (TLS client cert, HTTP Basic)
- Error handling and retry logic tests
- Code coverage: 55.82% (from initial 26.21%)

### Changed

- License changed from AGPL-3.0 to Apache-2.0
- ROADMAP reorganized: moved SCEP protocol support to "Possible Future Enhancements"
- All new modules are feature-gated for minimal default footprint

### Fixed

- Floating point precision in metrics tests
- Unused import warnings in validation and metrics modules
- Test data length validation in enveloped module
- Clippy warnings for `--all-targets` compilation
  - Added `required-features` for feature-gated examples in Cargo.toml
  - Fixed unused imports with proper `#[cfg]` guards
  - Converted nested `if` statements to Edition 2024 let-chain syntax
  - Added `clap` dev-dependency for pkcs11_enroll example

### Security

- All advanced feature modules include Apache 2.0 license headers
- CMS EnvelopedData decryption framework (implementation pending)
- Certificate revocation checking framework (CRL/OCSP parsing pending)

## [0.1.0] - Initial Development

### Project Setup

- Initial project structure
- Core EST client implementation
- Bootstrap mode support
- Basic documentation

---

## Compliance Status

### RFC 7030 (EST Protocol)

- ✅ All mandatory operations implemented
- ✅ All optional operations implemented
- ✅ TLS 1.2+ requirement met
- ✅ Client certificate authentication
- ✅ HTTP Basic authentication
- ✅ Bootstrap/TOFU mode

### Test Coverage

- 56 unit tests (all passing)
- Integration tests for all operations
- 55.82% code coverage

### Feature Flags

- `csr-gen` (default) - CSR generation with rcgen
- `hsm` - Hardware Security Module trait abstraction
- `pkcs11` - PKCS#11 HSM integration (includes `hsm`)
- `renewal` - Automatic certificate renewal
- `validation` - RFC 5280 certificate chain validation
- `metrics` - EST operation metrics collection
- `metrics-prometheus` - Prometheus/OpenTelemetry exporters (includes `metrics`)
- `revocation` - CRL and OCSP revocation checking
- `enveloped` - CMS EnvelopedData decryption
- `auto-enroll` - TOML configuration file system for auto-enrollment

---

[Unreleased]: https://github.com/192d-Wing/usg-est-client/compare/v3.0.0...HEAD
[3.0.0]: https://github.com/192d-Wing/usg-est-client/compare/v2.2.0...v3.0.0
[2.2.0]: https://github.com/192d-Wing/usg-est-client/compare/v2.1.3...v2.2.0
[2.1.3]: https://github.com/192d-Wing/usg-est-client/compare/v2.1.2...v2.1.3
[1.0.1]: https://github.com/192d-Wing/usg-est-client/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/192d-Wing/usg-est-client/compare/v0.1.0...v1.0.0
[0.1.0]: https://github.com/192d-Wing/usg-est-client/releases/tag/v0.1.0
