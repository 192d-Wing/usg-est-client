// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 U.S. Federal Government (in countries where recognized)

//! Every configuration file in `examples` must load the way `est-enroll` and the Windows service
//! load it: parsed without unknown settings, variables expanded, validated.

#![cfg(feature = "auto-enroll")]

use std::path::PathBuf;
use usg_est_client::auto_enroll::{
    AuthMethod, AutoEnrollConfig, ConfigLoader, ExtendedKeyUsage, KeyAlgorithm, KeyUsage, TrustMode,
};

fn examples() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples")
}

fn load(name: &str) -> AutoEnrollConfig {
    ConfigLoader::new()
        .with_path(examples().join(name))
        .load()
        .unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// The `.toml` files in `examples` and `examples/config`, relative to `examples`.
fn example_configs() -> Vec<String> {
    let mut names = Vec::new();
    for prefix in ["", "config/"] {
        for entry in std::fs::read_dir(examples().join(prefix)).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            if name.ends_with(".toml") {
                names.push(format!("{prefix}{name}"));
            }
        }
    }
    names.sort();
    names
}

#[test]
fn every_example_config_loads() {
    let names = example_configs();
    for expected in [
        "autoenroll-config.toml",
        "config/dod-hardened.toml",
        "config/kiosk.toml",
    ] {
        assert!(names.iter().any(|name| name == expected), "{names:?}");
    }
    for name in names {
        let config = load(&name);
        assert!(!config.server.url.contains("${"), "{name}");
        assert_ne!(config.trust.mode, TrustMode::Insecure, "{name}");
    }
}

#[test]
fn walk_through_config_keeps_its_settings() {
    let config = load("autoenroll-config.toml");

    assert_eq!(config.trust.mode, TrustMode::Explicit);
    assert_eq!(config.authentication.method, AuthMethod::HttpBasic);
    assert_eq!(
        config.authentication.password_source.as_deref(),
        Some("credential_manager:est-enrollment")
    );
    let key = config.certificate.key.unwrap();
    assert_eq!(key.algorithm, KeyAlgorithm::EcdsaP384);
    let san = config.certificate.san.unwrap();
    assert_eq!((san.dns.len(), san.ip.len()), (2, 1));
}

#[test]
fn hardened_config_keeps_its_settings() {
    let config = load("config/dod-hardened.toml");

    assert_eq!(config.trust.mode, TrustMode::Explicit);
    assert!(config.trust.ca_bundle_path.is_some());
    assert_eq!(config.authentication.method, AuthMethod::HttpBasic);
    assert_eq!(
        config.authentication.password_source.as_deref(),
        Some("env:EST_PASSWORD")
    );
    let key = config.certificate.key.unwrap();
    assert_eq!(key.algorithm, KeyAlgorithm::Rsa3072);
    let extensions = config.certificate.extensions.unwrap();
    assert_eq!(
        extensions.key_usage,
        [KeyUsage::DigitalSignature, KeyUsage::KeyEncipherment]
    );
    assert_eq!(
        extensions.extended_key_usage,
        [ExtendedKeyUsage::ClientAuth, ExtendedKeyUsage::ServerAuth]
    );
    assert_eq!(config.certificate.san.unwrap().dns.len(), 2);
    assert!(config.renewal.enabled);
    assert_eq!(config.renewal.threshold_days, 30);
    assert_eq!(
        config.storage.windows_store.as_deref(),
        Some("LocalMachine\\My")
    );
}

#[test]
fn kiosk_config_uses_the_mozilla_roots() {
    assert_eq!(load("config/kiosk.toml").trust.mode, TrustMode::WebPki);
}
