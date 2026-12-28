// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 U.S. Federal Government (in countries where recognized)

//! With `fips`, no TLS configuration is built on a provider that is not in FIPS mode.
//!
//! The rustls provider is set once for a process, so this test needs its own binary
//! and must stay the only test in it.

#![cfg(feature = "fips")]

use usg_est_client::EstClientConfig;
use usg_est_client::fips_tls::is_fips_active;
use usg_est_client::tls::{build_http_client, build_rustls_config};

#[test]
fn tls_is_refused_with_a_provider_that_is_not_fips() {
    // X25519 on its own is not a FIPS key exchange group, so the provider is not either.
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    assert!(!provider.fips());
    provider.install_default().unwrap();
    assert!(!is_fips_active());

    let config = EstClientConfig::builder()
        .server_url("https://est.example.com")
        .unwrap()
        .build()
        .unwrap();
    let err = build_rustls_config(&config).unwrap_err().to_string();
    assert!(err.contains("non-FIPS"), "got: {err}");
    let err = build_http_client(&config).unwrap_err().to_string();
    assert!(err.contains("non-FIPS"), "got: {err}");
}
