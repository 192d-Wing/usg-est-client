// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 U.S. Federal Government (in countries where recognized)

//! Certificate enrollment and renewal operations.
//!
//! This module implements the enrollment and renewal workflows for
//! automatic certificate management via EST.

#[cfg(all(windows, feature = "windows"))]
use super::request::{
    Step, Stored, current_certificate, key_label, next_step, renewable, request_certificate,
};
#[cfg(all(windows, feature = "windows"))]
use crate::auto_enroll::config::AutoEnrollConfig;
#[cfg(all(windows, feature = "windows"))]
use crate::error::{EstError, Result};
#[cfg(all(windows, feature = "windows"))]
use crate::hsm::{KeyAlgorithm, KeyHandle, KeyProvider};
#[cfg(all(windows, feature = "windows"))]
use crate::windows::cng::CngKeyProvider;
#[cfg(all(windows, feature = "windows"))]
use crate::windows::{CertStore, MachineIdentity};
#[cfg(all(windows, feature = "windows"))]
use der::Encode;
#[cfg(all(windows, feature = "windows"))]
use x509_cert::Certificate;

/// The configured certificate store, and the certificate of this machine in it.
#[cfg(all(windows, feature = "windows"))]
fn open_store(config: &AutoEnrollConfig) -> Result<(CertStore, Option<Certificate>)> {
    let path = config.storage.windows_store.as_deref();
    let store = CertStore::open_path(path.unwrap_or("LocalMachine\\My"))?;
    let stored = store.list_certificates()?;
    let current = current_certificate(
        stored.iter().map(|stored| Stored {
            der: &stored.der_bytes,
            key_container: stored.key_container.as_deref(),
        }),
        &config.certificate.common_name,
        std::time::SystemTime::now(),
    );
    Ok((store, current))
}

#[cfg(all(windows, feature = "windows"))]
fn step(config: &AutoEnrollConfig) -> Result<Step> {
    let (_, current) = open_store(config)?;
    let now = std::time::SystemTime::now();
    Ok(next_step(current.as_ref(), &config.renewal, now))
}

/// Check if a new certificate is needed.
///
/// Returns `true` if the configured store has no certificate that this service installed for the
/// common name, or it has expired. For a certificate that is due, see [`check_renewal`].
#[cfg(all(windows, feature = "windows"))]
pub async fn needs_enrollment(config: &AutoEnrollConfig) -> Result<bool> {
    Ok(step(config)? == Step::Enroll)
}

/// Check if the existing certificate is to be renewed.
///
/// Returns `true` if it has not expired, is within the renewal threshold, and
/// `renewal.enabled` is set.
#[cfg(all(windows, feature = "windows"))]
pub async fn check_renewal(config: &AutoEnrollConfig) -> Result<bool> {
    Ok(step(config)? == Step::Renew)
}

/// Request a new certificate with `/simpleenroll`, for a new key and the subject and names in
/// the configuration.
///
/// The certificate goes to the Windows store, and the key stays in its CNG container.
#[cfg(all(windows, feature = "windows"))]
pub async fn perform_enrollment(config: &AutoEnrollConfig) -> Result<()> {
    obtain(config, false).await
}

/// Renew the existing certificate with `/simplereenroll`, for a new key and the subject and
/// names of the certificate (RFC 7030 Section 4.2.2).
///
/// If another CA than that of the EST server issued it, or the server refuses the renewal, this
/// requests a new certificate as [`perform_enrollment`] does.
#[cfg(all(windows, feature = "windows"))]
pub async fn perform_renewal(config: &AutoEnrollConfig) -> Result<()> {
    obtain(config, true).await
}

#[cfg(all(windows, feature = "windows"))]
async fn obtain(config: &AutoEnrollConfig, is_renewal: bool) -> Result<()> {
    // A caller can skip validation; a setting that is ignored would go unnoticed.
    config.validate()?;
    let identity = MachineIdentity::current()?;
    tracing::debug!("Machine: {}", identity.computer_name);

    let name = &config.certificate.common_name;
    let (store, current) = open_store(config)?;
    let client = crate::EstClient::new(config.to_est_client_config()?).await?;
    let renewed = if is_renewal {
        let current = current.ok_or_else(|| {
            EstError::operational(format!(
                "No existing certificate found for renewal (CN: {name})"
            ))
        })?;
        renewable(&client, current).await?
    } else {
        None
    };

    // Generate a new CNG key pair, for a renewal too
    let key_algorithm = map_key_algorithm(config);
    let provider_name = config.storage.cng_provider.as_deref();
    let provider_name = provider_name.unwrap_or(crate::windows::cng::providers::SOFTWARE);
    let provider = CngKeyProvider::with_provider(provider_name)?;
    tracing::info!(
        "Generating {} key pair in CNG provider: {}",
        key_algorithm.as_str(),
        provider_name
    );
    let label = key_label(name, is_renewal);
    let key = provider
        .generate_key_pair(key_algorithm, Some(&label))
        .await?;
    tracing::debug!("Generated CNG key pair with label: {}", label);

    let result = install(config, &client, &store, &provider, &key, renewed.as_ref()).await;
    if result.is_err()
        && let Err(e) = provider.delete_key(&key).await
    {
        tracing::warn!("Failed to delete the unused key {label}: {e}");
    }
    result
}

/// Request a certificate for this key and put it in the store with the key.
#[cfg(all(windows, feature = "windows"))]
async fn install(
    config: &AutoEnrollConfig,
    client: &crate::EstClient,
    store: &CertStore,
    provider: &CngKeyProvider,
    key: &KeyHandle,
    renewed: Option<&Certificate>,
) -> Result<()> {
    let certificate = request_certificate(client, config, provider, key, renewed).await?;
    tracing::info!("Certificate issued successfully");
    let certificate = certificate.to_der().map_err(|e| {
        EstError::operational(format!("Failed to encode issued certificate: {}", e))
    })?;
    let container_name = CngKeyProvider::get_container_name(key)?;
    let provider_name = CngKeyProvider::get_provider_name(key)?;

    let thumbprint =
        store.import_certificate(&certificate, config.storage.friendly_name.as_deref())?;
    tracing::info!(
        "Imported certificate to store with thumbprint: {}",
        thumbprint
    );
    if let Err(e) = store.associate_cng_key(&thumbprint, &container_name, &provider_name) {
        // Without its key, it is of no use to anyone.
        if !store.delete_certificate(&thumbprint).unwrap_or(false) {
            tracing::warn!("Failed to delete the certificate {thumbprint}, which has no key");
        }
        return Err(e);
    }
    tracing::info!(
        "Associated CNG key container '{}' with certificate",
        container_name
    );
    Ok(())
}

/// Map the configured certificate key algorithm to the CNG/HSM key algorithm.
///
/// Defaults to the config default (ECDSA P-256) when no key section is present.
#[cfg(all(windows, feature = "windows"))]
fn map_key_algorithm(config: &AutoEnrollConfig) -> KeyAlgorithm {
    use crate::auto_enroll::config::KeyAlgorithm as ConfigKeyAlgorithm;

    let configured = config
        .certificate
        .key
        .as_ref()
        .map(|k| k.algorithm)
        .unwrap_or_default();

    match configured {
        ConfigKeyAlgorithm::EcdsaP256 => KeyAlgorithm::EcdsaP256,
        ConfigKeyAlgorithm::EcdsaP384 => KeyAlgorithm::EcdsaP384,
        ConfigKeyAlgorithm::Rsa2048 => KeyAlgorithm::Rsa { bits: 2048 },
        ConfigKeyAlgorithm::Rsa3072 => KeyAlgorithm::Rsa { bits: 3072 },
        ConfigKeyAlgorithm::Rsa4096 => KeyAlgorithm::Rsa { bits: 4096 },
    }
}

// Non-Windows stubs - these return platform errors on non-Windows targets.
/// Check if certificate enrollment is needed (Windows only).
#[cfg(not(all(windows, feature = "windows")))]
pub async fn needs_enrollment(
    _config: &crate::auto_enroll::AutoEnrollConfig,
) -> crate::error::Result<bool> {
    Err(crate::error::EstError::platform(
        "Certificate enrollment requires Windows",
    ))
}

/// Perform certificate enrollment (Windows only).
#[cfg(not(all(windows, feature = "windows")))]
pub async fn perform_enrollment(
    _config: &crate::auto_enroll::AutoEnrollConfig,
) -> crate::error::Result<()> {
    Err(crate::error::EstError::platform(
        "Certificate enrollment requires Windows",
    ))
}

/// Check if certificate renewal is needed (Windows only).
#[cfg(not(all(windows, feature = "windows")))]
pub async fn check_renewal(
    _config: &crate::auto_enroll::AutoEnrollConfig,
) -> crate::error::Result<bool> {
    Err(crate::error::EstError::platform(
        "Certificate renewal requires Windows",
    ))
}

/// Perform certificate renewal (Windows only).
#[cfg(not(all(windows, feature = "windows")))]
pub async fn perform_renewal(
    _config: &crate::auto_enroll::AutoEnrollConfig,
) -> crate::error::Result<()> {
    Err(crate::error::EstError::platform(
        "Certificate renewal requires Windows",
    ))
}
