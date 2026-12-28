// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 U.S. Federal Government (in countries where recognized)

//! Every file in `examples/config` must load the way `est-enroll` and the Windows service
//! load it: parsed without unknown settings, variables expanded, validated.

#![cfg(feature = "auto-enroll")]

use std::path::PathBuf;
use usg_est_client::auto_enroll::{
    AuthMethod, AutoEnrollConfig, ConfigLoader, ExtendedKeyUsage, KeyAlgorithm, KeyUsage, TrustMode,
};

fn directory() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples/config")
}

fn load(name: &str) -> AutoEnrollConfig {
    ConfigLoader::new()
        .with_path(directory().join(name))
        .load()
        .unwrap_or_else(|e| panic!("{name}: {e}"))
}

#[test]
fn every_example_config_loads() {
    let mut names: Vec<String> = std::fs::read_dir(directory())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.ends_with(".toml"))
        .collect();
    names.sort();
    for expected in ["dod-hardened.toml", "kiosk.toml"] {
        assert!(names.iter().any(|name| name == expected), "{names:?}");
    }
    for name in names {
        let config = load(&name);
        assert!(!config.server.url.contains("${"), "{name}");
        assert_ne!(config.trust.mode, TrustMode::Insecure, "{name}");
    }
}

#[test]
fn hardened_config_keeps_its_settings() {
    let config = load("dod-hardened.toml");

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
    assert_eq!(load("kiosk.toml").trust.mode, TrustMode::WebPki);
}
