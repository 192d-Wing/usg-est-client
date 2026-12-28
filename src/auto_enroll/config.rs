// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 U.S. Federal Government (in countries where recognized)

//! Auto-enrollment configuration structures.
//!
//! This module defines the TOML configuration schema for machine certificate
//! auto-enrollment, designed to replace Windows ADCS auto-enrollment.

use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use crate::error::EstError;
use crate::{EstClientConfig, EstClientConfigBuilder};

use super::expand::expand_variables;

/// Complete auto-enrollment configuration.
///
/// This struct represents the full TOML configuration file structure
/// for automated machine certificate enrollment.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoEnrollConfig {
    /// EST server configuration.
    pub server: ServerConfig,

    /// TLS trust configuration.
    #[serde(default)]
    pub trust: TrustConfig,

    /// Authentication configuration.
    #[serde(default)]
    pub authentication: AuthenticationConfig,

    /// Certificate subject and extensions configuration.
    pub certificate: CertificateConfig,

    /// Automatic renewal configuration.
    #[serde(default)]
    pub renewal: RenewalConfig,

    /// Certificate storage configuration.
    #[serde(default)]
    pub storage: StorageConfig,

    /// Logging configuration.
    #[serde(default)]
    pub logging: LoggingConfig,

    /// Windows Service configuration.
    #[serde(default)]
    pub service: ServiceConfig,
}

impl AutoEnrollConfig {
    /// Parse configuration from a TOML string.
    ///
    /// # Errors
    ///
    /// Returns an error if the TOML is invalid or missing required fields.
    pub fn from_toml(toml_str: &str) -> Result<Self, EstError> {
        toml::from_str(toml_str).map_err(|e| {
            // The full error quotes the line, which can hold a misplaced password
            // (NIST SP 800-53 Rev 5: SI-11).
            let line = e
                .span()
                .and_then(|span| toml_str.get(..span.start))
                .map_or(1, |before| before.matches('\n').count() + 1);
            EstError::config(format!(
                "Invalid TOML: line {line}: {}",
                without_value(e.message())
            ))
        })
    }

    /// Serialize configuration to a TOML string.
    pub fn to_toml(&self) -> Result<String, EstError> {
        toml::to_string_pretty(self).map_err(|e| EstError::config(format!("TOML serialize: {e}")))
    }

    /// Expand all variable references in the configuration.
    ///
    /// Variables like `${COMPUTERNAME}` and `${USERDNSDOMAIN}` are replaced
    /// with their actual values from the environment.
    pub fn expand_variables(&mut self) -> Result<(), EstError> {
        // Expand server section
        self.server.url = expand_variables(&self.server.url)?;
        if let Some(ref mut label) = self.server.ca_label {
            *label = expand_variables(label)?;
        }

        // Expand trust section
        if let Some(ref mut path) = self.trust.ca_bundle_path {
            let expanded = expand_variables(&path.to_string_lossy())?;
            *path = PathBuf::from(expanded);
        }

        // Expand authentication section
        if let Some(ref mut username) = self.authentication.username {
            *username = expand_variables(username)?;
        }

        // Expand certificate section
        self.certificate.common_name = expand_variables(&self.certificate.common_name)?;
        if let Some(ref mut org) = self.certificate.organization {
            *org = expand_variables(org)?;
        }
        if let Some(ref mut ou) = self.certificate.organizational_unit {
            *ou = expand_variables(ou)?;
        }
        if let Some(ref mut san) = self.certificate.san {
            san.dns = san
                .dns
                .iter()
                .map(|s| expand_variables(s))
                .collect::<Result<Vec<_>, _>>()?;
        }

        // Expand storage section
        if let Some(ref mut store) = self.storage.windows_store {
            *store = expand_variables(store)?;
        }
        if let Some(ref mut path) = self.storage.cert_path {
            let expanded = expand_variables(&path.to_string_lossy())?;
            *path = PathBuf::from(expanded);
        }

        // Expand logging section
        if let Some(ref mut path) = self.logging.path {
            let expanded = expand_variables(&path.to_string_lossy())?;
            *path = PathBuf::from(expanded);
        }

        Ok(())
    }

    /// Validate the configuration for completeness and consistency.
    ///
    /// A setting that nothing in this crate carries out is an error too.
    ///
    /// # Errors
    ///
    /// Returns an error describing any validation failures.
    pub fn validate(&self) -> Result<(), EstError> {
        let mut errors = Vec::new();

        // Validate server URL
        if self.server.url.is_empty() {
            errors.push("server.url is required".to_string());
        } else if !self.server.url.starts_with("https://") {
            errors.push("server.url must use HTTPS".to_string());
        }

        self.validate_trust(&mut errors);

        // Validate authentication
        match self.authentication.method {
            AuthMethod::HttpBasic => {
                if self.authentication.username.is_none() {
                    errors.push(
                        "authentication.username is required for http_basic method".to_string(),
                    );
                }
                if self.authentication.password_source.is_none() {
                    errors.push(
                        "authentication.password_source is required for http_basic method"
                            .to_string(),
                    );
                }
            }
            AuthMethod::ClientCert => {
                let has_files = self.authentication.cert_path.is_some()
                    && self.authentication.key_path.is_some();
                if !has_files {
                    errors.push(
                        "authentication.cert_path and key_path are required for client_cert method"
                            .to_string(),
                    );
                }
            }
            AuthMethod::Auto | AuthMethod::None => {}
        }

        // Validate certificate configuration
        if self.certificate.common_name.is_empty() {
            errors.push("certificate.common_name is required".to_string());
        }

        // Validate renewal configuration
        if self.renewal.enabled {
            if self.renewal.threshold_days == 0 {
                errors
                    .push("renewal.threshold_days must be > 0 when renewal is enabled".to_string());
            }
        }

        self.refuse_unsupported(&mut errors);

        if errors.is_empty() {
            Ok(())
        } else {
            Err(EstError::config(format!(
                "Configuration validation failed:\n  - {}",
                errors.join("\n  - ")
            )))
        }
    }

    /// Refuse every setting that neither the Windows service nor `est-enroll` carries out.
    /// Ignoring one would hide that, for example, a key is not in the TPM
    /// (NIST SP 800-53 Rev 5: CM-6).
    fn refuse_unsupported(&self, errors: &mut Vec<String>) {
        refuse(
            errors,
            self.server.channel_binding == Some(true),
            "server.channel_binding",
            "remove it: the certificate request has no channel binding value",
        );
        self.refuse_unused_trust(errors);
        self.refuse_unsupported_authentication(errors);
        self.refuse_unsupported_certificate(errors);
        self.refuse_unsupported_renewal_and_storage(errors);
        self.refuse_unsupported_logging_and_service(errors);
    }

    /// With `ca_bundle_path` but without `mode = "explicit"`, public CAs would be trusted.
    fn refuse_unused_trust(&self, errors: &mut Vec<String>) {
        let trust = &self.trust;
        refuse(
            errors,
            trust.ca_bundle_path.is_some() && trust.mode != TrustMode::Explicit,
            "trust.ca_bundle_path in this trust.mode",
            "set trust.mode = \"explicit\" or remove it",
        );
        refuse(
            errors,
            trust.bootstrap_fingerprint.is_some() && trust.mode != TrustMode::Bootstrap,
            "trust.bootstrap_fingerprint in this trust.mode",
            "set trust.mode = \"bootstrap\" or remove it",
        );
    }

    fn refuse_unsupported_authentication(&self, errors: &mut Vec<String>) {
        let auth = &self.authentication;
        refuse(
            errors,
            auth.method != AuthMethod::HttpBasic
                && (auth.username.is_some() || auth.password_source.is_some()),
            "authentication.username or password_source with this method",
            "set authentication.method = \"http_basic\" or remove them",
        );
        refuse(
            errors,
            auth.method != AuthMethod::ClientCert
                && (auth.cert_path.is_some() || auth.key_path.is_some()),
            "authentication.cert_path or key_path with this method",
            "set authentication.method = \"client_cert\" or remove them",
        );
        refuse(
            errors,
            auth.password_source
                .as_deref()
                .is_some_and(|source| !is_password_source(source)),
            // Without the value: it can be a password.
            "this value of authentication.password_source",
            "use \"env:NAME\", \"file:PATH\", \"credential_manager\" or \
             \"credential_manager:TARGET\"",
        );
        refuse(
            errors,
            auth.method == AuthMethod::Auto,
            "authentication.method = \"auto\"",
            "set \"http_basic\", \"client_cert\" or \"none\"",
        );
        refuse(
            errors,
            auth.cert_store.is_some(),
            "authentication.cert_store",
            "use cert_path and key_path",
        );
        refuse(
            errors,
            auth.cert_thumbprint.is_some(),
            "authentication.cert_thumbprint",
            "use cert_path and key_path",
        );
    }

    fn refuse_unsupported_certificate(&self, errors: &mut Vec<String>) {
        if let Some(ref san) = self.certificate.san {
            refuse(
                errors,
                san.include_ip,
                "certificate.san.include_ip",
                "list the addresses in certificate.san.ip",
            );
            let mut names = san.dns.iter().chain(&san.email).chain(&san.uri);
            refuse(
                errors,
                // RFC 5280 Section 4.2.1.6: these names are IA5String.
                names.any(|name| name.is_empty() || !name.is_ascii()),
                "an empty or non-ASCII name in certificate.san",
                "write international domain names in the form xn--...",
            );
        }
        if let Some(ref key) = self.certificate.key {
            refuse(
                errors,
                key.provider == KeyProvider::Tpm,
                "certificate.key.provider = \"tpm\"",
                "on Windows, set storage.cng_provider = \"Microsoft Platform Crypto Provider\"",
            );
            refuse(
                errors,
                key.provider == KeyProvider::Pkcs11,
                "certificate.key.provider = \"pkcs11\"",
                "remove it",
            );
            refuse(
                errors,
                !key.non_exportable,
                "certificate.key.non_exportable = false",
                "remove it: the service never makes exportable keys",
            );
            refuse(
                errors,
                key.attestation,
                "certificate.key.attestation",
                "remove it",
            );
        }
        if let Some(ref extensions) = self.certificate.extensions {
            refuse(
                errors,
                !extensions.key_usage.iter().all(|u| u.is_supported()),
                "a value in certificate.extensions.key_usage",
                "use only digital_signature, key_encipherment and key_agreement",
            );
            refuse(
                errors,
                !extensions
                    .extended_key_usage
                    .iter()
                    .all(|u| u.is_supported()),
                "a value in certificate.extensions.extended_key_usage",
                "use only client_auth and server_auth",
            );
        }
    }

    fn refuse_unsupported_renewal_and_storage(&self, errors: &mut Vec<String>) {
        let hourly = "remove it: the service checks, and tries again, every hour";
        let renewal = &self.renewal;
        refuse(
            errors,
            renewal.check_interval_hours != 1,
            "renewal.check_interval_hours other than 1",
            hourly,
        );
        refuse(
            errors,
            renewal.max_retries.is_some(),
            "renewal.max_retries",
            hourly,
        );
        refuse(
            errors,
            renewal.retry_delay_minutes.is_some(),
            "renewal.retry_delay_minutes",
            hourly,
        );

        let storage = &self.storage;
        let store = "remove it: the service uses storage.windows_store, and est-enroll has the \
                     options --cert-file and --key-file";
        refuse(
            errors,
            storage.cert_path.is_some(),
            "storage.cert_path",
            store,
        );
        #[allow(deprecated)]
        let has_key_path = storage.key_path.is_some();
        refuse(errors, has_key_path, "storage.key_path", store);
        refuse(
            errors,
            storage.chain_path.is_some(),
            "storage.chain_path",
            store,
        );
        refuse(
            errors,
            storage.archive_old,
            "storage.archive_old",
            "remove it: the old certificate stays in the store",
        );
    }

    fn refuse_unsupported_logging_and_service(&self, errors: &mut Vec<String>) {
        let logging = &self.logging;
        let fixed = "remove it: the service logs to the Windows Event Log and to stderr";
        refuse(
            errors,
            logging.level != "info",
            "logging.level other than \"info\"",
            fixed,
        );
        refuse(errors, logging.path.is_some(), "logging.path", fixed);
        refuse(
            errors,
            logging.windows_event_log == Some(false),
            "logging.windows_event_log = false",
            fixed,
        );
        refuse(errors, logging.json_format, "logging.json_format", fixed);
        refuse(
            errors,
            logging.max_size_mb.is_some(),
            "logging.max_size_mb",
            fixed,
        );
        refuse(
            errors,
            logging.max_files.is_some(),
            "logging.max_files",
            fixed,
        );

        let service = &self.service;
        let installer = "remove it: set this when you install the service";
        refuse(
            errors,
            // `ServiceConfig::default()` leaves the start type empty.
            !matches!(service.start_type.as_str(), "" | "automatic"),
            "service.start_type other than \"automatic\"",
            installer,
        );
        refuse(
            errors,
            service.run_as.is_some(),
            "service.run_as",
            installer,
        );
        refuse(
            errors,
            !service.dependencies.is_empty(),
            "service.dependencies",
            installer,
        );
        refuse(
            errors,
            service.health_check_port.is_some(),
            "service.health_check_port",
            "remove it",
        );
    }

    /// Validate trust configuration.
    fn validate_trust(&self, errors: &mut Vec<String>) {
        match self.trust.mode {
            TrustMode::Explicit => {
                if self.trust.ca_bundle_path.is_none() {
                    errors.push(
                        "trust.ca_bundle_path is required when trust.mode is 'explicit'"
                            .to_string(),
                    );
                }
            }
            TrustMode::Bootstrap => {
                if let Some(ref fingerprint) = self.trust.bootstrap_fingerprint {
                    if let Err(e) = parse_bootstrap_fingerprint(fingerprint) {
                        errors.push(e.to_string());
                    }
                } else {
                    errors.push(
                        "trust.bootstrap_fingerprint is required when trust.mode is 'bootstrap'"
                            .to_string(),
                    );
                }
            }
            TrustMode::WebPki | TrustMode::Insecure => {}
        }
    }

    /// Convert to an EST client configuration.
    ///
    /// This creates an `EstClientConfig` that can be used with `EstClient::new()`.
    ///
    /// # Errors
    ///
    /// Returns an error if the configuration cannot be converted (e.g., invalid URL), or if the
    /// server URL is not `https`.
    pub fn to_est_client_config(&self) -> Result<EstClientConfig, EstError> {
        let mut builder = EstClientConfigBuilder::new();

        // Set server URL. HTTPS is required here too: a caller can skip `validate`.
        let url = url::Url::parse(&self.server.url)
            .map_err(|e| EstError::config(format!("Invalid server URL: {e}")))?;
        crate::tls::require_https(&url)?;
        builder = builder
            .server_url(&url)
            .map_err(|e| EstError::config(format!("Invalid server URL: {e}")))?;

        // Set CA label if present
        if let Some(ref label) = self.server.ca_label {
            builder = builder.ca_label(label);
        }

        // Set timeout
        builder = builder.timeout(Duration::from_secs(self.server.timeout_seconds));

        builder = self.set_trust_anchors(builder)?;

        builder = self.set_authentication(builder)?;

        // Enable channel binding if configured
        if self.server.channel_binding.unwrap_or(false) {
            builder = builder.enable_channel_binding();
        }

        builder
            .build()
            .map_err(|e| EstError::config(format!("Failed to build config: {e}")))
    }

    /// Set the credentials. A method that would send none is an error here too: a caller can
    /// skip `validate`.
    fn set_authentication(
        &self,
        builder: EstClientConfigBuilder,
    ) -> Result<EstClientConfigBuilder, EstError> {
        let auth = &self.authentication;
        match auth.method {
            AuthMethod::HttpBasic => {
                let username = auth
                    .username
                    .clone()
                    .ok_or_else(|| EstError::config("authentication.username is required"))?;
                let password = self.resolve_password()?;
                if password.is_empty() {
                    return Err(EstError::config("The password is empty"));
                }
                Ok(builder.http_auth(username, password))
            }
            AuthMethod::ClientCert => {
                let (Some(cert_path), Some(key_path)) = (&auth.cert_path, &auth.key_path) else {
                    return Err(EstError::config(
                        "authentication.cert_path and key_path are required for client_cert",
                    ));
                };
                let cert_pem =
                    std::fs::read(cert_path).map_err(|e| EstError::config(format!("{e}")))?;
                let key_pem =
                    std::fs::read(key_path).map_err(|e| EstError::config(format!("{e}")))?;
                Ok(builder.client_identity_pem(cert_pem, key_pem))
            }
            AuthMethod::Auto => Err(EstError::config(
                "authentication.method = \"auto\" is not supported",
            )),
            AuthMethod::None => Ok(builder),
        }
    }

    /// Set trust anchors.
    fn set_trust_anchors(
        &self,
        builder: EstClientConfigBuilder,
    ) -> Result<EstClientConfigBuilder, EstError> {
        Ok(match self.trust.mode {
            TrustMode::WebPki => builder.trust_webpki_roots(),
            TrustMode::Explicit => {
                if let Some(ref path) = self.trust.ca_bundle_path {
                    let ca_pem =
                        std::fs::read(path).map_err(|e| EstError::config(format!("{e}")))?;
                    builder.trust_explicit(vec![ca_pem])
                } else {
                    return Err(EstError::config(
                        "ca_bundle_path required for explicit trust",
                    ));
                }
            }
            TrustMode::Bootstrap => {
                let expected_fp = self
                    .trust
                    .bootstrap_fingerprint
                    .as_deref()
                    .ok_or_else(|| EstError::config("bootstrap_fingerprint required"))?;
                let expected_fp =
                    parse_bootstrap_fingerprint(expected_fp).map_err(EstError::config)?;
                builder.trust_bootstrap(move |fp: &[u8; 32]| *fp == expected_fp)
            }
            TrustMode::Insecure => builder.trust_any_insecure(),
        })
    }

    /// Resolve the password from the configured source.
    ///
    /// Supported password sources:
    /// - `env:VAR_NAME` - Read from environment variable
    /// - `credential_manager` - Read from Windows Credential Manager (Windows only)
    /// - `credential_manager:target` - Read from Windows Credential Manager with specific target name
    /// - `file:/path/to/file` - Read from file (trimmed)
    fn resolve_password(&self) -> Result<String, EstError> {
        let source = self
            .authentication
            .password_source
            .as_ref()
            .ok_or_else(|| EstError::config("password_source not configured"))?;

        if let Some(var_name) = source.strip_prefix("env:") {
            std::env::var(var_name)
                .map_err(|_| EstError::config(format!("Environment variable {var_name} not set")))
        } else if source == "credential_manager" {
            // Use EST server URL as the credential target name
            let target_name = &self.server.url;
            self.read_credential_manager(target_name)
        } else if let Some(target) = source.strip_prefix("credential_manager:") {
            // Use explicit target name
            self.read_credential_manager(target)
        } else if let Some(path) = source.strip_prefix("file:") {
            std::fs::read_to_string(path)
                .map(|s| s.trim().to_string())
                .map_err(|e| EstError::config(format!("Failed to read password file: {e}")))
        } else {
            // Without the value: it can be a password.
            Err(EstError::config("Unknown authentication.password_source"))
        }
    }

    /// Read password from Windows Credential Manager.
    ///
    /// This uses the Windows CredRead API to retrieve a stored credential.
    /// The credential is identified by the target name (typically the server URL).
    #[cfg(all(windows, feature = "windows"))]
    fn read_credential_manager(&self, target_name: &str) -> Result<String, EstError> {
        use windows::Win32::Foundation::ERROR_NOT_FOUND;
        use windows::Win32::Security::Credentials::{
            CRED_TYPE_GENERIC, CREDENTIALW, CredFree, CredReadW,
        };
        use windows::core::PCWSTR;

        tracing::debug!(
            "Reading credential from Windows Credential Manager: {}",
            target_name
        );

        // Convert target name to wide string
        let target_wide: Vec<u16> = target_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        unsafe {
            let mut pcredential: *mut CREDENTIALW = std::ptr::null_mut();

            // Call CredReadW to retrieve the credential
            let result = CredReadW(
                PCWSTR::from_raw(target_wide.as_ptr()),
                CRED_TYPE_GENERIC,
                None, // flags (reserved)
                &mut pcredential,
            );

            if result.is_err() {
                let error = result.unwrap_err();
                if error.code() == ERROR_NOT_FOUND.to_hresult() {
                    return Err(EstError::config(format!(
                        "Credential not found in Windows Credential Manager: {}",
                        target_name
                    )));
                }
                return Err(EstError::config(format!(
                    "Failed to read from Windows Credential Manager: {}",
                    error
                )));
            }

            // CredReadW reports success but may not populate the out-pointer;
            // guard against a null pointer before dereferencing (UB otherwise).
            if pcredential.is_null() {
                return Err(EstError::config(format!(
                    "Windows Credential Manager returned no credential data: {}",
                    target_name
                )));
            }

            let credential = &*pcredential;

            // Copy the password bytes out before freeing. `from_raw_parts`
            // requires a non-null, aligned pointer even for zero length, so a
            // null or empty blob must be treated as an empty password rather
            // than passed to `from_raw_parts`.
            let password_result =
                if credential.CredentialBlob.is_null() || credential.CredentialBlobSize == 0 {
                    Ok(String::new())
                } else {
                    let password_bytes = std::slice::from_raw_parts(
                        credential.CredentialBlob,
                        credential.CredentialBlobSize as usize,
                    );
                    // Password is stored as UTF-8 bytes.
                    String::from_utf8(password_bytes.to_vec())
                        .map_err(|_| EstError::config("Invalid UTF-8 in credential password"))
                };

            // Free the credential memory before returning, so the error path
            // (invalid UTF-8) does not leak the buffer allocated by CredReadW.
            CredFree(pcredential as *const _);

            let password = password_result?;

            tracing::debug!("Successfully read credential from Windows Credential Manager");
            Ok(password)
        }
    }

    /// Non-Windows stub for credential manager.
    #[cfg(not(all(windows, feature = "windows")))]
    fn read_credential_manager(&self, _target_name: &str) -> Result<String, EstError> {
        Err(EstError::config(
            "Windows Credential Manager is only available on Windows",
        ))
    }
}

/// Add an error for a setting that has no effect.
fn refuse(errors: &mut Vec<String>, is_set: bool, setting: &str, instead: &str) {
    if is_set {
        errors.push(format!("{setting} is not supported: {instead}"));
    }
}

/// Remove the value from a message of serde, such as "unknown variant `VALUE`, expected ...".
fn without_value(message: &str) -> String {
    for kind in ["invalid type", "invalid value", "unknown variant"] {
        if message.starts_with(kind) {
            // The last one, because the value can contain the same words.
            let expected = message.rfind(", expected ").map_or("", |i| &message[i..]);
            return format!("{kind}{expected}");
        }
    }
    message.to_string()
}

/// Whether `resolve_password` knows this source.
fn is_password_source(source: &str) -> bool {
    source == "credential_manager"
        || ["env:", "file:", "credential_manager:"]
            .iter()
            .any(|prefix| source.starts_with(prefix))
}

/// Parse a SHA-256 fingerprint: 64 hex digits, with or without colons between the bytes, and
/// an optional `sha256:` prefix (NIST SP 800-53 Rev 5: SI-10).
fn parse_bootstrap_fingerprint(text: &str) -> Result<[u8; 32], &'static str> {
    const INVALID: &str = "trust.bootstrap_fingerprint must be 64 hex digits, with or without \
                           colons between the bytes, and may start with 'sha256:'";

    let digits = match text.split_at_checked("sha256:".len()) {
        Some((prefix, rest)) if prefix.eq_ignore_ascii_case("sha256:") => rest,
        _ => text,
    };
    if digits.contains(':') && digits.split(':').any(|byte| byte.len() != 2) {
        return Err(INVALID);
    }
    let digits = digits.replace(':', "");
    // `from_str_radix` alone would accept a sign.
    if digits.len() != 64 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(INVALID);
    }
    let mut fingerprint = [0u8; 32];
    for (byte, pair) in fingerprint.iter_mut().zip(digits.as_bytes().chunks(2)) {
        let pair = std::str::from_utf8(pair).map_err(|_| INVALID)?;
        *byte = u8::from_str_radix(pair, 16).map_err(|_| INVALID)?;
    }
    Ok(fingerprint)
}

/// EST server configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// EST server URL (must be HTTPS).
    pub url: String,

    /// Optional CA label for multi-CA deployments.
    #[serde(default)]
    pub ca_label: Option<String>,

    /// Request timeout in seconds.
    #[serde(default = "default_timeout")]
    pub timeout_seconds: u64,

    /// Enable TLS channel binding (RFC 7030 Section 3.5).
    #[serde(default)]
    pub channel_binding: Option<bool>,
}

fn default_timeout() -> u64 {
    60
}

/// TLS trust configuration.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct TrustConfig {
    /// Trust verification mode.
    #[serde(default)]
    pub mode: TrustMode,

    /// Path to CA certificate bundle (PEM format).
    /// Required when mode is "explicit".
    #[serde(default)]
    pub ca_bundle_path: Option<PathBuf>,

    /// Expected CA certificate fingerprint (SHA-256) for bootstrap mode.
    /// Format: "sha256:AB:CD:EF:..." or just the 64 hex digits.
    #[serde(default)]
    pub bootstrap_fingerprint: Option<String>,
}

/// Trust verification mode.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TrustMode {
    /// Use the Mozilla root CA certificates.
    ///
    /// The name in the file is `webpki`. `web_pki`, the only name that releases before
    /// 3.0.0 read, still works.
    #[default]
    #[serde(rename = "webpki", alias = "web_pki")]
    WebPki,

    /// Use explicit CA certificates from a file.
    Explicit,

    /// Bootstrap mode (TOFU) with fingerprint verification.
    Bootstrap,

    /// Accept any certificate (INSECURE - testing only).
    Insecure,
}

/// Authentication configuration.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct AuthenticationConfig {
    /// Authentication method.
    #[serde(default)]
    pub method: AuthMethod,

    /// Username for HTTP Basic authentication.
    /// Supports variable expansion (e.g., "${COMPUTERNAME}").
    #[serde(default)]
    pub username: Option<String>,

    /// Password source for HTTP Basic authentication.
    /// Values: "credential_manager", "env:VAR_NAME", "file:/path/to/file"
    #[serde(default)]
    pub password_source: Option<String>,

    /// Windows certificate store for client certificate auth.
    /// Format: "StoreLocation\\StoreName" (e.g., "LocalMachine\\My").
    #[serde(default)]
    pub cert_store: Option<String>,

    /// Certificate thumbprint to use from the store.
    /// Use "auto" to select based on subject or issuer.
    #[serde(default)]
    pub cert_thumbprint: Option<String>,

    /// Path to client certificate file (PEM format).
    #[serde(default)]
    pub cert_path: Option<PathBuf>,

    /// Path to client private key file (PEM format).
    #[serde(default)]
    pub key_path: Option<PathBuf>,
}

/// Authentication method.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    /// No authentication (server allows anonymous enrollment).
    #[default]
    None,

    /// HTTP Basic authentication.
    HttpBasic,

    /// TLS client certificate authentication.
    ClientCert,

    /// Automatic: use client cert if available, fall back to HTTP Basic.
    Auto,
}

/// Certificate configuration (subject, SANs, extensions).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertificateConfig {
    /// Common Name (CN) for the certificate subject.
    /// Supports variable expansion.
    pub common_name: String,

    /// Organization (O) for the certificate subject.
    #[serde(default)]
    pub organization: Option<String>,

    /// Organizational Unit (OU) for the certificate subject.
    #[serde(default)]
    pub organizational_unit: Option<String>,

    /// Country (C) for the certificate subject.
    #[serde(default)]
    pub country: Option<String>,

    /// State/Province (ST) for the certificate subject.
    #[serde(default)]
    pub state: Option<String>,

    /// Locality (L) for the certificate subject.
    #[serde(default)]
    pub locality: Option<String>,

    /// Subject Alternative Names configuration.
    #[serde(default)]
    pub san: Option<SanConfig>,

    /// Key generation configuration.
    #[serde(default)]
    pub key: Option<KeyConfig>,

    /// Certificate extensions configuration.
    #[serde(default)]
    pub extensions: Option<ExtensionsConfig>,
}

/// Subject Alternative Names configuration.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct SanConfig {
    /// DNS names to include as SANs.
    /// Supports variable expansion.
    #[serde(default)]
    pub dns: Vec<String>,

    /// IP addresses to include as SANs.
    #[serde(default)]
    pub ip: Vec<IpAddr>,

    /// Email addresses to include as SANs.
    #[serde(default)]
    pub email: Vec<String>,

    /// URIs to include as SANs.
    #[serde(default)]
    pub uri: Vec<String>,

    /// Automatically include detected IP addresses.
    #[serde(default)]
    pub include_ip: bool,
}

/// Key generation configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyConfig {
    /// Key algorithm for the keys that the Windows auto-enrollment service makes.
    ///
    /// `est-enroll` ignores this setting and makes ECDSA P-384 keys.
    #[serde(default)]
    pub algorithm: KeyAlgorithm,

    /// Key storage provider.
    #[serde(default)]
    pub provider: KeyProvider,

    /// Mark private key as non-exportable (Windows CNG).
    #[serde(default = "default_true")]
    pub non_exportable: bool,

    /// Enable TPM key attestation.
    #[serde(default)]
    pub attestation: bool,
}

impl Default for KeyConfig {
    fn default() -> Self {
        Self {
            algorithm: KeyAlgorithm::default(),
            provider: KeyProvider::default(),
            non_exportable: true,
            attestation: false,
        }
    }
}

fn default_true() -> bool {
    true
}

/// Supported key algorithms.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum KeyAlgorithm {
    /// ECDSA with P-256 curve (default of this setting).
    #[default]
    #[serde(rename = "ecdsa-p256")]
    EcdsaP256,

    /// ECDSA with P-384 curve.
    #[serde(rename = "ecdsa-p384")]
    EcdsaP384,

    /// RSA 2048-bit.
    #[serde(rename = "rsa-2048")]
    Rsa2048,

    /// RSA 3072-bit.
    #[serde(rename = "rsa-3072")]
    Rsa3072,

    /// RSA 4096-bit.
    #[serde(rename = "rsa-4096")]
    Rsa4096,
}

/// Key storage provider.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum KeyProvider {
    /// Software key storage (in-memory or file-based).
    #[default]
    Software,

    /// Windows CNG (Cryptography Next Generation).
    Cng,

    /// TPM 2.0 via platform crypto provider.
    Tpm,

    /// PKCS#11 hardware security module.
    Pkcs11,
}

/// Certificate extensions configuration.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ExtensionsConfig {
    /// Key usage flags.
    #[serde(default)]
    pub key_usage: Vec<KeyUsage>,

    /// Extended key usage OIDs.
    #[serde(default)]
    pub extended_key_usage: Vec<ExtendedKeyUsage>,
}

/// Key usage flags.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum KeyUsage {
    /// Digital signature.
    DigitalSignature,

    /// Non-repudiation / content commitment.
    NonRepudiation,

    /// Key encipherment.
    KeyEncipherment,

    /// Data encipherment.
    DataEncipherment,

    /// Key agreement.
    KeyAgreement,

    /// Certificate signing.
    KeyCertSign,

    /// CRL signing.
    CrlSign,

    /// Encipher only (with key agreement).
    EncipherOnly,

    /// Decipher only (with key agreement).
    DecipherOnly,
}

impl KeyUsage {
    /// Whether the Windows service can ask for this usage.
    fn is_supported(self) -> bool {
        matches!(
            self,
            Self::DigitalSignature | Self::KeyEncipherment | Self::KeyAgreement
        )
    }
}

/// Extended key usage purposes.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExtendedKeyUsage {
    /// TLS server authentication.
    ServerAuth,

    /// TLS client authentication.
    ClientAuth,

    /// Code signing.
    CodeSigning,

    /// Email protection (S/MIME).
    EmailProtection,

    /// Timestamping.
    TimeStamping,

    /// OCSP signing.
    OcspSigning,

    /// Smart card logon (Windows).
    SmartCardLogon,
}

impl ExtendedKeyUsage {
    /// Whether the Windows service can ask for this usage.
    fn is_supported(self) -> bool {
        matches!(self, Self::ClientAuth | Self::ServerAuth)
    }
}

/// Renewal configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenewalConfig {
    /// Enable automatic renewal.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Days before expiration to trigger renewal.
    #[serde(default = "default_threshold_days")]
    pub threshold_days: u32,

    /// Hours between expiration checks. The service checks every hour, so
    /// [`AutoEnrollConfig::validate`] refuses other values.
    #[serde(default = "default_check_interval")]
    pub check_interval_hours: u32,

    /// Maximum retry attempts for failed renewals. Not supported: refused by
    /// [`AutoEnrollConfig::validate`].
    #[serde(default)]
    pub max_retries: Option<u32>,

    /// Minutes between retry attempts. Not supported: refused by
    /// [`AutoEnrollConfig::validate`].
    #[serde(default)]
    pub retry_delay_minutes: Option<u32>,
}

impl Default for RenewalConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            threshold_days: 30,
            check_interval_hours: 1,
            max_retries: None,
            retry_delay_minutes: None,
        }
    }
}

fn default_threshold_days() -> u32 {
    30
}

fn default_check_interval() -> u32 {
    1
}

/// Certificate storage configuration.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    /// Windows certificate store location.
    /// Format: "StoreLocation\\StoreName" (e.g., "LocalMachine\\My").
    #[serde(default)]
    pub windows_store: Option<String>,

    /// Friendly name for the certificate in Windows store.
    #[serde(default)]
    pub friendly_name: Option<String>,

    /// CNG storage provider name. Only the Windows service uses it.
    /// Examples: "Microsoft Software Key Storage Provider" (default),
    ///           "Microsoft Platform Crypto Provider" (TPM),
    ///           "Microsoft Smart Card Key Storage Provider"
    #[serde(default)]
    pub cng_provider: Option<String>,

    /// Path to save certificate (PEM format).
    #[serde(default)]
    pub cert_path: Option<PathBuf>,

    /// Path to save private key (PEM format).
    /// DEPRECATED: Private keys are now stored in Windows CNG.
    /// [`AutoEnrollConfig::validate`] refuses it, and a future version will remove it.
    #[serde(default)]
    #[deprecated(
        since = "1.1.0",
        note = "Private keys are now stored in Windows CNG. AutoEnrollConfig::validate refuses this field."
    )]
    pub key_path: Option<PathBuf>,

    /// Path to save certificate chain (PEM format).
    #[serde(default)]
    pub chain_path: Option<PathBuf>,

    /// Archive old certificates instead of deleting.
    #[serde(default)]
    pub archive_old: bool,
}

/// Logging configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoggingConfig {
    /// Log level: "debug", "info", "warn", "error".
    #[serde(default = "default_log_level")]
    pub level: String,

    /// Log file path.
    #[serde(default)]
    pub path: Option<PathBuf>,

    /// Windows Event Log integration. The service always uses it, so
    /// [`AutoEnrollConfig::validate`] refuses `false`.
    #[serde(default)]
    pub windows_event_log: Option<bool>,

    /// Enable structured JSON logging.
    #[serde(default)]
    pub json_format: bool,

    /// Maximum log file size in MB before rotation.
    #[serde(default)]
    pub max_size_mb: Option<u32>,

    /// Number of rotated log files to keep.
    #[serde(default)]
    pub max_files: Option<u32>,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
            path: None,
            windows_event_log: None,
            json_format: false,
            max_size_mb: None,
            max_files: None,
        }
    }
}

fn default_log_level() -> String {
    "info".to_string()
}

/// Windows Service configuration.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ServiceConfig {
    /// Service start type: "automatic", "delayed", "manual", "disabled".
    #[serde(default = "default_start_type")]
    pub start_type: String,

    /// Service account: "LocalSystem", "NetworkService", or custom account.
    #[serde(default)]
    pub run_as: Option<String>,

    /// Service dependencies (other service names).
    #[serde(default)]
    pub dependencies: Vec<String>,

    /// Enable health check HTTP endpoint.
    #[serde(default)]
    pub health_check_port: Option<u16>,
}

fn default_start_type() -> String {
    "automatic".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    // NOTE: Test code uses unwrap() deliberately - test fixtures are known valid
    // and panics in tests provide clear failure messages. See ERROR-HANDLING-PATTERNS.md
    // Pattern 5 for justification.

    #[test]
    fn test_minimal_config_parsing() {
        let toml = r#"
[server]
url = "https://est.example.com"

[certificate]
common_name = "test.example.com"
"#;

        let config = AutoEnrollConfig::from_toml(toml).unwrap();
        assert_eq!(config.server.url, "https://est.example.com");
        assert_eq!(config.certificate.common_name, "test.example.com");
        assert_eq!(config.server.timeout_seconds, 60);
        assert!(config.renewal.enabled);
    }

    #[test]
    fn test_full_config_parsing() {
        let toml = r#"
[server]
url = "https://est.example.com"
ca_label = "machines"
timeout_seconds = 120

[trust]
mode = "explicit"
ca_bundle_path = "/path/to/ca.pem"

[authentication]
method = "http_basic"
username = "machine01"
password_source = "env:EST_PASSWORD"

[certificate]
common_name = "machine01.example.com"
organization = "Example Corp"
organizational_unit = "IT"
country = "US"

[certificate.san]
dns = ["machine01.example.com", "machine01"]

[certificate.key]
algorithm = "ecdsa-p256"
provider = "software"
non_exportable = true

[certificate.extensions]
key_usage = ["digital_signature", "key_encipherment"]
extended_key_usage = ["client_auth"]

[renewal]
enabled = true
threshold_days = 30
check_interval_hours = 1

[storage]
windows_store = "LocalMachine\\My"

[logging]
level = "info"
"#;

        let config = AutoEnrollConfig::from_toml(toml).unwrap();
        assert_eq!(config.server.ca_label, Some("machines".to_string()));
        assert_eq!(config.trust.mode, TrustMode::Explicit);
        assert_eq!(config.authentication.method, AuthMethod::HttpBasic);
        assert_eq!(
            config.certificate.key.as_ref().unwrap().algorithm,
            KeyAlgorithm::EcdsaP256
        );
        config.validate().unwrap();
    }

    #[test]
    fn test_validation_missing_url() {
        let toml = r#"
[server]
url = ""

[certificate]
common_name = "test"
"#;

        let config = AutoEnrollConfig::from_toml(toml).unwrap();
        let result = config.validate();
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("server.url is required")
        );
    }

    #[test]
    fn test_validation_http_basic_without_credentials() {
        let toml = r#"
[server]
url = "https://est.example.com"

[authentication]
method = "http_basic"

[certificate]
common_name = "test"
"#;

        let config = AutoEnrollConfig::from_toml(toml).unwrap();
        let result = config.validate();
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("username is required"));
    }

    #[test]
    fn test_key_algorithm_deserialization() {
        // Test that kebab-case works for deserialization
        let algo: KeyAlgorithm = serde_json::from_str("\"ecdsa-p256\"").unwrap();
        assert_eq!(algo, KeyAlgorithm::EcdsaP256);

        let algo: KeyAlgorithm = serde_json::from_str("\"rsa-2048\"").unwrap();
        assert_eq!(algo, KeyAlgorithm::Rsa2048);
    }

    // ===== Additional Phase 11.8 Tests =====

    #[test]
    fn test_invalid_toml_syntax() {
        let toml = r#"
[server
url = "https://est.example.com"
"#;

        let result = AutoEnrollConfig::from_toml(toml);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("Invalid TOML"));
    }

    #[test]
    fn test_unknown_field_rejected() {
        // deny_unknown_fields should reject unknown keys
        let toml = r#"
[server]
url = "https://est.example.com"
unknown_field = "value"

[certificate]
common_name = "test"
"#;

        let result = AutoEnrollConfig::from_toml(toml);
        assert!(result.is_err());
    }

    #[test]
    fn test_missing_required_section() {
        // Missing [certificate] section should fail
        let toml = r#"
[server]
url = "https://est.example.com"
"#;

        let result = AutoEnrollConfig::from_toml(toml);
        assert!(result.is_err());
    }

    #[test]
    fn test_validation_http_url_rejected() {
        let toml = r#"
[server]
url = "http://est.example.com"

[certificate]
common_name = "test"
"#;

        let config = AutoEnrollConfig::from_toml(toml).unwrap();
        let result = config.validate();
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("HTTPS"));
    }

    #[test]
    fn test_validation_explicit_trust_without_ca_bundle() {
        let toml = r#"
[server]
url = "https://est.example.com"

[trust]
mode = "explicit"

[certificate]
common_name = "test"
"#;

        let config = AutoEnrollConfig::from_toml(toml).unwrap();
        let result = config.validate();
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("ca_bundle_path"));
    }

    #[test]
    fn test_validation_bootstrap_trust_without_fingerprint() {
        let toml = r#"
[server]
url = "https://est.example.com"

[trust]
mode = "bootstrap"

[certificate]
common_name = "test"
"#;

        let config = AutoEnrollConfig::from_toml(toml).unwrap();
        let result = config.validate();
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("bootstrap_fingerprint")
        );
    }

    #[test]
    fn test_validation_client_cert_without_paths() {
        let toml = r#"
[server]
url = "https://est.example.com"

[authentication]
method = "client_cert"

[certificate]
common_name = "test"
"#;

        let config = AutoEnrollConfig::from_toml(toml).unwrap();
        let result = config.validate();
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("cert_path"));
        assert!(config.to_est_client_config().is_err());
    }

    #[test]
    fn test_validation_missing_common_name() {
        let toml = r#"
[server]
url = "https://est.example.com"

[certificate]
common_name = ""
"#;

        let config = AutoEnrollConfig::from_toml(toml).unwrap();
        let result = config.validate();
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("common_name"));
    }

    #[test]
    fn test_validation_renewal_zero_threshold() {
        let toml = r#"
[server]
url = "https://est.example.com"

[certificate]
common_name = "test"

[renewal]
enabled = true
threshold_days = 0
"#;

        let config = AutoEnrollConfig::from_toml(toml).unwrap();
        let result = config.validate();
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("threshold_days"));
    }

    #[test]
    fn test_validation_renewal_zero_check_interval() {
        let toml = r#"
[server]
url = "https://est.example.com"

[certificate]
common_name = "test"

[renewal]
enabled = true
threshold_days = 30
check_interval_hours = 0
"#;

        let config = AutoEnrollConfig::from_toml(toml).unwrap();
        let result = config.validate();
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("check_interval_hours")
        );
    }

    #[test]
    fn test_valid_config_with_webpki_trust() {
        let toml = r#"
[server]
url = "https://est.example.com"

[trust]
mode = "web_pki"

[certificate]
common_name = "test.example.com"
"#;

        let config = AutoEnrollConfig::from_toml(toml).unwrap();
        assert!(config.validate().is_ok());
        assert_eq!(config.trust.mode, TrustMode::WebPki);
    }

    #[test]
    fn test_valid_config_with_insecure_trust() {
        let toml = r#"
[server]
url = "https://est.example.com"

[trust]
mode = "insecure"

[certificate]
common_name = "test.example.com"
"#;

        let config = AutoEnrollConfig::from_toml(toml).unwrap();
        assert!(config.validate().is_ok());
        assert_eq!(config.trust.mode, TrustMode::Insecure);
    }

    #[test]
    fn test_all_key_algorithms() {
        for (algo_str, expected) in [
            ("ecdsa-p256", KeyAlgorithm::EcdsaP256),
            ("ecdsa-p384", KeyAlgorithm::EcdsaP384),
            ("rsa-2048", KeyAlgorithm::Rsa2048),
            ("rsa-3072", KeyAlgorithm::Rsa3072),
            ("rsa-4096", KeyAlgorithm::Rsa4096),
        ] {
            let algo: KeyAlgorithm = serde_json::from_str(&format!("\"{algo_str}\"")).unwrap();
            assert_eq!(algo, expected);
        }
    }

    #[test]
    fn test_all_key_providers() {
        for (provider_str, expected) in [
            ("software", KeyProvider::Software),
            ("cng", KeyProvider::Cng),
            ("tpm", KeyProvider::Tpm),
            ("pkcs11", KeyProvider::Pkcs11),
        ] {
            let provider: KeyProvider =
                serde_json::from_str(&format!("\"{provider_str}\"")).unwrap();
            assert_eq!(provider, expected);
        }
    }

    #[test]
    fn test_all_trust_modes() {
        for (mode_str, expected) in [
            ("webpki", TrustMode::WebPki),
            ("web_pki", TrustMode::WebPki),
            ("explicit", TrustMode::Explicit),
            ("bootstrap", TrustMode::Bootstrap),
            ("insecure", TrustMode::Insecure),
        ] {
            let mode: TrustMode = serde_json::from_str(&format!("\"{mode_str}\"")).unwrap();
            assert_eq!(mode, expected);
        }
    }

    #[test]
    fn test_all_auth_methods() {
        for (method_str, expected) in [
            ("none", AuthMethod::None),
            ("http_basic", AuthMethod::HttpBasic),
            ("client_cert", AuthMethod::ClientCert),
            ("auto", AuthMethod::Auto),
        ] {
            let method: AuthMethod = serde_json::from_str(&format!("\"{method_str}\"")).unwrap();
            assert_eq!(method, expected);
        }
    }

    #[test]
    fn test_key_usage_deserialization() {
        for usage_str in [
            "digital_signature",
            "non_repudiation",
            "key_encipherment",
            "data_encipherment",
            "key_agreement",
            "key_cert_sign",
            "crl_sign",
            "encipher_only",
            "decipher_only",
        ] {
            let result: Result<KeyUsage, _> = serde_json::from_str(&format!("\"{usage_str}\""));
            assert!(result.is_ok(), "Failed to parse KeyUsage: {usage_str}");
        }
    }

    #[test]
    fn test_extended_key_usage_deserialization() {
        for eku_str in [
            "server_auth",
            "client_auth",
            "code_signing",
            "email_protection",
            "time_stamping",
            "ocsp_signing",
            "smart_card_logon",
        ] {
            let result: Result<ExtendedKeyUsage, _> =
                serde_json::from_str(&format!("\"{eku_str}\""));
            assert!(
                result.is_ok(),
                "Failed to parse ExtendedKeyUsage: {eku_str}"
            );
        }
    }

    #[test]
    fn test_san_config_with_ip_addresses() {
        let toml = r#"
[server]
url = "https://est.example.com"

[certificate]
common_name = "test"

[certificate.san]
dns = ["test.example.com"]
ip = ["192.168.1.1", "10.0.0.1"]
include_ip = true
"#;

        let config = AutoEnrollConfig::from_toml(toml).unwrap();
        let san = config.certificate.san.unwrap();
        assert_eq!(san.dns.len(), 1);
        assert_eq!(san.ip.len(), 2);
        assert!(san.include_ip);
    }

    #[test]
    fn test_san_config_with_email_and_uri() {
        let toml = r#"
[server]
url = "https://est.example.com"

[certificate]
common_name = "test"

[certificate.san]
email = ["admin@example.com"]
uri = ["https://example.com/id"]
"#;

        let config = AutoEnrollConfig::from_toml(toml).unwrap();
        let san = config.certificate.san.unwrap();
        assert_eq!(san.email.len(), 1);
        assert_eq!(san.uri.len(), 1);
    }

    #[test]
    fn test_storage_config_all_fields() {
        let toml = r#"
[server]
url = "https://est.example.com"

[certificate]
common_name = "test"

[storage]
windows_store = "LocalMachine\\My"
friendly_name = "EST Certificate"
cert_path = "/etc/est/cert.pem"
key_path = "/etc/est/key.pem"
chain_path = "/etc/est/chain.pem"
archive_old = true
"#;

        let config = AutoEnrollConfig::from_toml(toml).unwrap();
        assert_eq!(
            config.storage.windows_store,
            Some("LocalMachine\\My".to_string())
        );
        assert_eq!(
            config.storage.friendly_name,
            Some("EST Certificate".to_string())
        );
        assert!(config.storage.archive_old);
    }

    #[test]
    fn test_logging_config_all_fields() {
        let toml = r#"
[server]
url = "https://est.example.com"

[certificate]
common_name = "test"

[logging]
level = "debug"
path = "/var/log/est.log"
windows_event_log = true
json_format = true
max_size_mb = 10
max_files = 5
"#;

        let config = AutoEnrollConfig::from_toml(toml).unwrap();
        assert_eq!(config.logging.level, "debug");
        assert_eq!(config.logging.windows_event_log, Some(true));
        assert!(config.logging.json_format);
        assert_eq!(config.logging.max_size_mb, Some(10));
        assert_eq!(config.logging.max_files, Some(5));
    }

    #[test]
    fn test_service_config_all_fields() {
        let toml = r#"
[server]
url = "https://est.example.com"

[certificate]
common_name = "test"

[service]
start_type = "delayed"
run_as = "NetworkService"
dependencies = ["Tcpip", "Dnscache"]
health_check_port = 8080
"#;

        let config = AutoEnrollConfig::from_toml(toml).unwrap();
        assert_eq!(config.service.start_type, "delayed");
        assert_eq!(config.service.run_as, Some("NetworkService".to_string()));
        assert_eq!(config.service.dependencies.len(), 2);
        assert_eq!(config.service.health_check_port, Some(8080));
    }

    #[test]
    fn test_config_round_trip() {
        let toml = r#"
[server]
url = "https://est.example.com"
timeout_seconds = 120

[certificate]
common_name = "test.example.com"
organization = "Test Org"
"#;

        let config = AutoEnrollConfig::from_toml(toml).unwrap();
        let serialized = config.to_toml().unwrap();
        let reparsed = AutoEnrollConfig::from_toml(&serialized).unwrap();

        assert_eq!(config.server.url, reparsed.server.url);
        assert_eq!(
            config.server.timeout_seconds,
            reparsed.server.timeout_seconds
        );
        assert_eq!(
            config.certificate.common_name,
            reparsed.certificate.common_name
        );
        assert_eq!(
            config.certificate.organization,
            reparsed.certificate.organization
        );
    }

    #[test]
    fn test_default_values() {
        let toml = r#"
[server]
url = "https://est.example.com"

[certificate]
common_name = "test"
"#;

        let config = AutoEnrollConfig::from_toml(toml).unwrap();

        // Server defaults
        assert_eq!(config.server.timeout_seconds, 60);
        assert!(config.server.ca_label.is_none());
        assert!(config.server.channel_binding.is_none());

        // Trust defaults
        assert_eq!(config.trust.mode, TrustMode::WebPki);

        // Auth defaults
        assert_eq!(config.authentication.method, AuthMethod::None);

        // Renewal defaults
        assert!(config.renewal.enabled);
        assert_eq!(config.renewal.threshold_days, 30);
        assert_eq!(config.renewal.check_interval_hours, 1);
        assert_eq!(config.renewal.max_retries, None);
        assert_eq!(config.renewal.retry_delay_minutes, None);

        // Logging defaults
        assert_eq!(config.logging.level, "info");
        assert_eq!(config.logging.windows_event_log, None);
        assert!(!config.logging.json_format);

        // Service defaults (uses Default trait when section is missing)
        // The #[serde(default)] uses ServiceConfig::default() which has empty strings
        assert!(config.service.run_as.is_none());
        assert!(config.service.dependencies.is_empty());
    }

    #[test]
    fn test_service_section_defaults() {
        // When [service] section exists, serde defaults apply
        let toml = r#"
[server]
url = "https://est.example.com"

[certificate]
common_name = "test"

[service]
"#;

        let config = AutoEnrollConfig::from_toml(toml).unwrap();
        // With the section present, serde defaults for individual fields apply
        assert_eq!(config.service.start_type, "automatic");
    }

    #[test]
    fn test_key_config_defaults() {
        let key_config = KeyConfig::default();
        assert_eq!(key_config.algorithm, KeyAlgorithm::EcdsaP256);
        assert_eq!(key_config.provider, KeyProvider::Software);
        assert!(key_config.non_exportable);
        assert!(!key_config.attestation);
    }

    #[test]
    fn test_valid_config_with_http_basic_auth() {
        let toml = r#"
[server]
url = "https://est.example.com"

[authentication]
method = "http_basic"
username = "testuser"
password_source = "env:EST_PASSWORD"

[certificate]
common_name = "test"
"#;

        let config = AutoEnrollConfig::from_toml(toml).unwrap();
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_valid_config_with_client_cert_files() {
        let toml = r#"
[server]
url = "https://est.example.com"

[authentication]
method = "client_cert"
cert_path = "/path/to/cert.pem"
key_path = "/path/to/key.pem"

[certificate]
common_name = "test"
"#;

        let config = AutoEnrollConfig::from_toml(toml).unwrap();
        assert!(config.validate().is_ok());
    }

    /// A minimal valid configuration, with `extra` added to it.
    fn with_extra(extra: &str) -> AutoEnrollConfig {
        let toml = format!(
            "[server]\nurl = \"https://est.example.com\"\n\
             [certificate]\ncommon_name = \"test\"\n{extra}\n"
        );
        AutoEnrollConfig::from_toml(&toml).unwrap_or_else(|e| panic!("{extra}: {e}"))
    }

    #[test]
    fn test_settings_without_effect_are_refused() {
        for (section, setting) in [
            ("authentication", "method = \"auto\""),
            ("authentication", "cert_store = \"LocalMachine\\\\My\""),
            ("authentication", "cert_thumbprint = \"auto\""),
            ("certificate.san", "include_ip = true"),
            ("certificate.key", "provider = \"tpm\""),
            ("certificate.key", "provider = \"pkcs11\""),
            ("certificate.key", "non_exportable = false"),
            ("certificate.key", "attestation = true"),
            ("renewal", "check_interval_hours = 6"),
            ("renewal", "enabled = false\ncheck_interval_hours = 6"),
            ("renewal", "max_retries = 5"),
            ("renewal", "retry_delay_minutes = 30"),
            ("storage", "cert_path = \"/etc/est/cert.pem\""),
            ("storage", "key_path = \"/etc/est/key.pem\""),
            ("storage", "chain_path = \"/etc/est/chain.pem\""),
            ("storage", "archive_old = true"),
            ("logging", "level = \"debug\""),
            ("logging", "path = \"/var/log/est.log\""),
            ("logging", "windows_event_log = false"),
            ("logging", "json_format = true"),
            ("logging", "max_size_mb = 10"),
            ("logging", "max_files = 5"),
            ("service", "start_type = \"delayed\""),
            ("service", "run_as = \"NetworkService\""),
            ("service", "dependencies = [\"Tcpip\"]"),
            ("service", "health_check_port = 8080"),
        ] {
            let error = with_extra(&format!("[{section}]\n{setting}"))
                .validate()
                .expect_err(setting)
                .to_string();
            let name = setting.lines().last().unwrap().split(' ').next().unwrap();
            assert!(error.contains(&format!("{section}.{name}")), "{error}");
            assert!(error.contains("is not supported"), "{error}");
            // One error only, so the rest of the configuration is accepted.
            assert_eq!(error.matches("\n  - ").count(), 1, "{error}");
        }
    }

    #[test]
    fn test_unused_trust_and_credentials_are_refused() {
        let fingerprint = "0c".repeat(32);
        for (settings, name) in [
            // Without a mode, the public CAs would be trusted.
            ("[trust]\nca_bundle_path = \"ca.pem\"", "ca_bundle_path"),
            (
                &*format!("[trust]\nbootstrap_fingerprint = \"{fingerprint}\""),
                "bootstrap_fingerprint",
            ),
            ("[authentication]\nusername = \"user\"", "username"),
            (
                "[authentication]\npassword_source = \"env:X\"",
                "password_source",
            ),
            ("[authentication]\nkey_path = \"key.pem\"", "key_path"),
        ] {
            let error = with_extra(settings).validate().unwrap_err().to_string();
            assert!(error.contains(name), "{error}");
        }

        let mut binding = with_extra("");
        binding.server.channel_binding = Some(true);
        assert!(binding.validate().is_err());
        binding.server.channel_binding = Some(false);
        binding.validate().unwrap();
    }

    /// A password in the wrong place must not get into the log.
    #[test]
    fn test_errors_do_not_show_a_password() {
        let config = with_extra(
            "[authentication]\nmethod = \"http_basic\"\nusername = \"user\"\n\
             password_source = \"hunter2\"",
        );
        let toml = "[server]\nurl = \"https://est.example.com\"\n\
                    [authentication]\npassword = \"hunter2\"\n";
        let parse_error = AutoEnrollConfig::from_toml(toml).unwrap_err().to_string();
        assert!(parse_error.contains("line 4"), "{parse_error}");
        for error in [
            config.validate().unwrap_err().to_string(),
            config.to_est_client_config().unwrap_err().to_string(),
            parse_error,
        ] {
            assert!(error.contains("password"), "{error}");
            assert!(!error.contains("hunter2"), "{error}");
        }
    }

    #[test]
    fn test_type_errors_do_not_show_the_value() {
        for setting in [
            "password_source = 12345678",
            "method = \"12345678\"",
            "method = \"12345678, expected 12345678\"",
            "username = [\"12345678\"]",
        ] {
            let toml = format!("[authentication]\n{setting}\n");
            let error = AutoEnrollConfig::from_toml(&toml).unwrap_err().to_string();
            assert!(error.contains("line 2: "), "{error}");
            assert!(error.contains(", expected "), "{error}");
            assert!(!error.contains("12345678"), "{error}");
        }
    }

    /// The CSR builder panics on these names.
    #[test]
    fn test_san_names_must_be_ascii() {
        for san in [
            "dns = [\"m\u{fc}nchen.example\"]",
            "dns = [\"\"]",
            "email = [\"j\u{f6}rg@example.com\"]",
            "uri = [\"https://example.com/\u{e9}\"]",
        ] {
            let config = with_extra(&format!("[certificate.san]\n{san}"));
            assert!(config.validate().is_err(), "{san}");
        }
        with_extra("[certificate.san]\ndns = [\"xn--mnchen-3ya.example\"]")
            .validate()
            .unwrap();
    }

    #[test]
    fn test_usages_that_the_service_cannot_request_are_refused() {
        let check = |list: &str, usage: &str| {
            with_extra(&format!("[certificate.extensions]\n{list} = [\"{usage}\"]")).validate()
        };
        for usage in ["digital_signature", "key_encipherment", "key_agreement"] {
            check("key_usage", usage).unwrap();
        }
        for usage in [
            "non_repudiation",
            "data_encipherment",
            "key_cert_sign",
            "crl_sign",
            "encipher_only",
            "decipher_only",
        ] {
            assert!(check("key_usage", usage).is_err(), "{usage}");
        }
        for usage in ["client_auth", "server_auth"] {
            check("extended_key_usage", usage).unwrap();
        }
        for usage in [
            "code_signing",
            "email_protection",
            "time_stamping",
            "ocsp_signing",
            "smart_card_logon",
        ] {
            assert!(check("extended_key_usage", usage).is_err(), "{usage}");
        }
    }

    #[test]
    fn test_settings_that_state_the_behavior_are_accepted() {
        with_extra(
            "[certificate.san]\ninclude_ip = false\n\
             [certificate.key]\nprovider = \"cng\"\nnon_exportable = true\nattestation = false\n\
             [renewal]\ncheck_interval_hours = 1\n\
             [storage]\narchive_old = false\n\
             cng_provider = \"Microsoft Platform Crypto Provider\"\n\
             [logging]\nlevel = \"info\"\nwindows_event_log = true\njson_format = false\n\
             [service]\nstart_type = \"automatic\"",
        )
        .validate()
        .unwrap();
    }

    /// `to_est_client_config` never builds a client that silently sends no credentials.
    #[test]
    fn test_client_config_needs_the_credentials() {
        for authentication in [
            "method = \"auto\"",
            "method = \"http_basic\"",
            "method = \"http_basic\"\nusername = \"user\"",
            "method = \"http_basic\"\npassword_source = \"env:EST_PASSWORD\"",
            "method = \"client_cert\"",
            "method = \"client_cert\"\ncert_store = \"LocalMachine\\\\My\"",
        ] {
            let config = with_extra(&format!("[authentication]\n{authentication}"));
            assert!(config.to_est_client_config().is_err(), "{authentication}");
        }
        with_extra("[authentication]\nmethod = \"none\"")
            .to_est_client_config()
            .unwrap();
    }

    #[test]
    fn test_valid_config_with_explicit_trust() {
        let toml = r#"
[server]
url = "https://est.example.com"

[trust]
mode = "explicit"
ca_bundle_path = "/path/to/ca-bundle.pem"

[certificate]
common_name = "test"
"#;

        let config = AutoEnrollConfig::from_toml(toml).unwrap();
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_valid_config_with_bootstrap_trust() {
        let toml = r#"
[server]
url = "https://est.example.com"

[trust]
mode = "bootstrap"
bootstrap_fingerprint = "sha256:AB:CD:EF:12:34:56:78:90:AB:CD:EF:12:34:56:78:90:AB:CD:EF:12:34:56:78:90:AB:CD:EF:12:34:56:78:90"

[certificate]
common_name = "test"
"#;

        let config = AutoEnrollConfig::from_toml(toml).unwrap();
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_bootstrap_fingerprint_formats() {
        let mut expected = [0xAB; 32];
        expected[31] = 0x0C;
        let colons = format!("{}0C", "AB:".repeat(31));
        let plain = colons.replace(':', "");
        for digits in [&colons, &plain] {
            for prefix in ["", "sha256:", "SHA256:"] {
                for text in [format!("{prefix}{digits}"), digits.to_lowercase()] {
                    assert_eq!(parse_bootstrap_fingerprint(&text), Ok(expected), "{text}");
                }
            }
        }
        for text in [
            String::new(),
            "sha256:".to_string(),
            "sha256:AB:CD".to_string(),
            format!("sha1:{plain}"),
            format!("{plain}00"),
            format!("{colons}:"),
            format!("+A{}", &plain[2..]),
            format!("ABA:B{}", &colons[5..]),
            format!("sha256\u{e9}{plain}"),
            "\u{e9}".repeat(32),
        ] {
            assert!(parse_bootstrap_fingerprint(&text).is_err(), "{text}");
        }
    }

    /// `to_est_client_config` checks what `validate` checks, because a caller can skip that.
    #[test]
    fn test_client_config_refuses_http_and_bad_fingerprint() {
        let config = |url: &str, mode: &str, fingerprint: &str| {
            let toml = format!(
                "[server]\nurl = \"{url}\"\n[trust]\nmode = \"{mode}\"\n\
                 bootstrap_fingerprint = \"{fingerprint}\"\n\
                 [certificate]\ncommon_name = \"test\"\n"
            );
            AutoEnrollConfig::from_toml(&toml).unwrap()
        };
        let good = "0c".repeat(32);
        for mode in ["web_pki", "bootstrap", "insecure"] {
            let http = config("http://est.example.com", mode, &good).to_est_client_config();
            assert!(http.unwrap_err().to_string().contains("https"), "{mode}");
        }

        let malformed = config("https://est.example.com", "bootstrap", "sha256:0C");
        assert!(malformed.validate().is_err());
        assert!(malformed.to_est_client_config().is_err());

        let valid = config("https://est.example.com", "bootstrap", &good);
        assert!(valid.validate().is_ok());
        let crate::TrustAnchors::Bootstrap(bootstrap) =
            valid.to_est_client_config().unwrap().trust_anchors
        else {
            panic!("no bootstrap mode");
        };
        assert!((bootstrap.verify_fingerprint)(&[0x0C; 32]));
        assert!(!(bootstrap.verify_fingerprint)(&[0x0D; 32]));
    }

    #[test]
    fn test_resolve_password_env_var() {
        // SAFETY: This is a test, no other threads are accessing this variable
        unsafe {
            std::env::set_var("TEST_EST_PASSWORD_12345", "secret123");
        }

        let toml = r#"
[server]
url = "https://est.example.com"

[authentication]
method = "http_basic"
username = "testuser"
password_source = "env:TEST_EST_PASSWORD_12345"

[certificate]
common_name = "test"
"#;

        let config = AutoEnrollConfig::from_toml(toml).unwrap();
        let password = config.resolve_password().unwrap();
        assert_eq!(password, "secret123");

        unsafe {
            std::env::remove_var("TEST_EST_PASSWORD_12345");
        }
    }

    #[test]
    fn test_resolve_password_missing_env_var() {
        let toml = r#"
[server]
url = "https://est.example.com"

[authentication]
method = "http_basic"
username = "testuser"
password_source = "env:DEFINITELY_NOT_SET_XYZ987654"

[certificate]
common_name = "test"
"#;

        let config = AutoEnrollConfig::from_toml(toml).unwrap();
        let result = config.resolve_password();
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("not set"));
    }

    #[test]
    fn test_resolve_password_unknown_source() {
        let toml = r#"
[server]
url = "https://est.example.com"

[authentication]
method = "http_basic"
username = "testuser"
password_source = "unknown_source_type"

[certificate]
common_name = "test"
"#;

        let config = AutoEnrollConfig::from_toml(toml).unwrap();
        let result = config.resolve_password();
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("Unknown"));
    }

    #[test]
    fn test_validation_disabled_renewal_allows_zero_threshold() {
        let toml = r#"
[server]
url = "https://est.example.com"

[certificate]
common_name = "test"

[renewal]
enabled = false
threshold_days = 0
"#;

        let config = AutoEnrollConfig::from_toml(toml).unwrap();
        assert!(config.validate().is_ok());
    }
}
