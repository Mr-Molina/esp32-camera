//! Pure-Rust WPA/WPA2 Supplicant and 802.11i state machine for ESP32.
//!
//! Provides IEEE 802.11i / WPA2 Personal authentication, 4-way handshake,
//! EAPOL frame processing, and C ABI compatibility layer for the ESP32
//! WiFi driver.

#![cfg_attr(not(test), no_std)]
#![cfg_attr(
    all(target_arch = "xtensa", feature = "c-supplicant-ffi"),
    feature(asm_experimental_arch)
)]

pub mod authenticator;
#[deny(unsafe_code)]
pub mod crypto;
#[deny(unsafe_code)]
pub mod ft;
#[deny(unsafe_code)]
pub mod gcmp;
#[deny(unsafe_code)]
pub mod handshake;
pub mod hw_accel;
#[deny(unsafe_code)]
pub mod ie;
#[deny(unsafe_code)]
pub mod kdf;
#[cfg(feature = "legacy-crypto")]
#[deny(unsafe_code)]
pub mod legacy_cipher;
#[deny(unsafe_code)]
pub mod owe;
#[deny(unsafe_code)]
pub mod pmf;
#[deny(unsafe_code)]
pub mod sae;
#[cfg(feature = "wapi")]
#[deny(unsafe_code)]
pub mod wapi;
#[cfg(feature = "wps-dpp")]
#[deny(unsafe_code)]
pub mod wps_dpp;

#[cfg(feature = "c-supplicant-ffi")]
pub mod crypto_ffi;
#[cfg(feature = "c-supplicant-ffi")]
pub mod ffi;
#[cfg(feature = "c-supplicant-ffi")]
pub mod stubs;

#[cfg(feature = "c-supplicant-ffi")]
pub use ffi::link_wpa2;
