// Copyright 2024 Saorsa Labs Ltd.
//
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Licensed under either of the MIT license (LICENSE-MIT) or the Apache
// License, Version 2.0 (LICENSE-APACHE), at your option.

//! Tests for PQC CryptoProvider factory
//!
//! v2.0: Pure PQC - NO hybrid or classical algorithms.
//! These tests verify that the CryptoProvider factory correctly creates
//! providers that only use pure ML-KEM groups (0x0200, 0x0201, 0x0202).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use ant_quic::crypto::pqc::{
    PqcConfig, create_crypto_provider, is_pqc_group, validate_negotiated_group,
};

fn assert_provider_only_has_pure_ml_kem_groups(provider: &rustls::crypto::CryptoProvider) {
    assert!(
        !provider.kx_groups.is_empty(),
        "Provider should advertise PQC key exchange groups"
    );

    for group in provider.kx_groups.iter() {
        let group_code = u16::from(group.name());
        assert!(
            matches!(group_code, 0x0200..=0x0202),
            "Provider should only have pure ML-KEM groups, found {:?}",
            group.name()
        );
    }
}

/// Test that PQC provider can be created successfully
#[test]
fn test_pqc_provider_creation() {
    let config = PqcConfig::builder()
        .ml_kem(true)
        .ml_dsa(true)
        .build()
        .expect("Failed to build PqcConfig");

    let provider = create_crypto_provider(&config).expect("PQC provider creation should succeed");
    assert_provider_only_has_pure_ml_kem_groups(&provider);
}

/// Test that PQC algorithms cannot be disabled (v0.13.0+: PQC is mandatory)
#[test]
fn test_pqc_always_enabled() {
    // v0.13.0+: PqcConfig builder forces PQC algorithms to always be enabled.
    // Passing `false` is a no-op — PQC is mandatory for all connections.
    let result = PqcConfig::builder().ml_kem(false).ml_dsa(false).build();

    assert!(
        result.is_ok(),
        "PQC is mandatory in v0.13.0+ — builder should always succeed regardless of flags"
    );
}

/// Test X25519 validation (should always fail in v0.13.0+)
#[test]
fn test_validate_negotiated_group_x25519() {
    // v0.13.0+: X25519 should always fail - PQC is mandatory
    let result = validate_negotiated_group(rustls::NamedGroup::X25519);
    assert!(result.is_err(), "X25519 should be rejected in v0.13.0+");
}

/// Test SECP256R1 validation (should always fail in v0.13.0+)
#[test]
fn test_validate_negotiated_group_secp256r1() {
    // v0.13.0+: SECP256R1 should always fail - PQC is mandatory
    let result = validate_negotiated_group(rustls::NamedGroup::secp256r1);
    assert!(result.is_err(), "SECP256R1 should be rejected in v0.13.0+");
}

/// Test ML-KEM group validation (v0.2: pure ML-KEM groups only)
#[test]
fn test_validate_negotiated_group_ml_kem() {
    // Pure ML-KEM groups should be accepted
    let result = validate_negotiated_group(rustls::NamedGroup::Unknown(0x0200));
    assert!(result.is_ok(), "ML-KEM-512 (0x0200) should be accepted");

    let result = validate_negotiated_group(rustls::NamedGroup::Unknown(0x0201));
    assert!(result.is_ok(), "ML-KEM-768 (0x0201) should be accepted");

    let result = validate_negotiated_group(rustls::NamedGroup::Unknown(0x0202));
    assert!(result.is_ok(), "ML-KEM-1024 (0x0202) should be accepted");

    // Hybrid ML-KEM groups must be rejected by the pure-PQC contract.
    let result = validate_negotiated_group(rustls::NamedGroup::Unknown(0x11EC));
    assert!(
        result.is_err(),
        "X25519MLKEM768 should be rejected (hybrid)"
    );

    let result = validate_negotiated_group(rustls::NamedGroup::Unknown(0x11EB));
    assert!(
        result.is_err(),
        "SecP256r1MLKEM768 should be rejected (hybrid)"
    );

    let result = validate_negotiated_group(rustls::NamedGroup::Unknown(0x11ED));
    assert!(
        result.is_err(),
        "SecP384r1MLKEM1024 should be rejected (hybrid)"
    );
}

/// Test PQC group detection (v2.0: ONLY pure ML-KEM)
#[test]
fn test_is_pqc_group() {
    // Classical groups should return false
    assert!(!is_pqc_group(rustls::NamedGroup::X25519));
    assert!(!is_pqc_group(rustls::NamedGroup::secp256r1));
    assert!(!is_pqc_group(rustls::NamedGroup::secp384r1));

    // v0.2: Pure ML-KEM groups should return true (IANA code points)
    assert!(is_pqc_group(rustls::NamedGroup::Unknown(0x0200))); // ML-KEM-512
    assert!(is_pqc_group(rustls::NamedGroup::Unknown(0x0201))); // ML-KEM-768
    assert!(is_pqc_group(rustls::NamedGroup::Unknown(0x0202))); // ML-KEM-1024

    // Hybrid ML-KEM groups should return false.
    assert!(!is_pqc_group(rustls::NamedGroup::Unknown(0x11EC))); // X25519MLKEM768
    assert!(!is_pqc_group(rustls::NamedGroup::Unknown(0x11EB))); // SecP256r1MLKEM768
    assert!(!is_pqc_group(rustls::NamedGroup::Unknown(0x11ED))); // SecP384r1MLKEM1024
}

/// Test that provider only includes PQC groups
#[test]
fn test_provider_only_has_pqc_groups() {
    let config = PqcConfig::builder()
        .ml_kem(true)
        .build()
        .expect("Failed to build config");

    let provider = create_crypto_provider(&config).expect("PQC provider creation should succeed");
    assert_provider_only_has_pure_ml_kem_groups(&provider);
}

/// Test configured_provider_with_pqc function
#[test]
fn test_configured_provider_with_pqc() {
    use ant_quic::crypto::rustls::configured_provider_with_pqc;

    let provider = configured_provider_with_pqc(None).expect("default PQC provider");
    assert_provider_only_has_pure_ml_kem_groups(&provider);

    // With PQC config
    let config = PqcConfig::builder()
        .ml_kem(true)
        .ml_dsa(true)
        .build()
        .expect("Failed to build PqcConfig");

    let provider = configured_provider_with_pqc(Some(&config)).expect("configured PQC provider");
    assert_provider_only_has_pure_ml_kem_groups(&provider);
}

#[test]
fn configured_provider_with_pqc_fails_closed_on_invalid_config() {
    use ant_quic::crypto::rustls::configured_provider_with_pqc;

    let without_ml_kem = PqcConfig {
        ml_kem_enabled: false,
        ..PqcConfig::default()
    };
    assert!(configured_provider_with_pqc(Some(&without_ml_kem)).is_err());

    let without_any = PqcConfig {
        ml_kem_enabled: false,
        ml_dsa_enabled: false,
        ..PqcConfig::default()
    };
    assert!(configured_provider_with_pqc(Some(&without_any)).is_err());
}

/// Test validate_pqc_connection function (v0.2: ML-KEM required)
#[test]
fn test_validate_pqc_connection() {
    use ant_quic::crypto::rustls::validate_pqc_connection;

    // Classical groups without ML-KEM should be rejected
    let result = validate_pqc_connection(rustls::NamedGroup::X25519);
    assert!(result.is_err(), "X25519 should be rejected");

    // Pure PQC groups should be accepted
    let result = validate_pqc_connection(rustls::NamedGroup::Unknown(0x0200));
    assert!(result.is_ok(), "ML-KEM-512 should be accepted");

    let result = validate_pqc_connection(rustls::NamedGroup::Unknown(0x0201));
    assert!(result.is_ok(), "ML-KEM-768 should be accepted");

    let result = validate_pqc_connection(rustls::NamedGroup::Unknown(0x0202));
    assert!(result.is_ok(), "ML-KEM-1024 should be accepted");

    // Hybrid ML-KEM groups must be rejected by the pure-PQC contract.
    let result = validate_pqc_connection(rustls::NamedGroup::Unknown(0x11EC));
    assert!(
        result.is_err(),
        "X25519MLKEM768 should be rejected (hybrid)"
    );

    let result = validate_pqc_connection(rustls::NamedGroup::Unknown(0x11EB));
    assert!(
        result.is_err(),
        "SecP256r1MLKEM768 should be rejected (hybrid)"
    );

    let result = validate_pqc_connection(rustls::NamedGroup::Unknown(0x11ED));
    assert!(
        result.is_err(),
        "SecP384r1MLKEM1024 should be rejected (hybrid)"
    );
}
