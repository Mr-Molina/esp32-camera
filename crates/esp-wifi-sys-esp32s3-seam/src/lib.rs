//! Seam crate patching `esp-wifi-sys-esp32s3` v0.3.0 with pure-Rust RF/clock,
//! regulatory, NVS, and `printf` shims from `esp32-cam-rf-clock` linking only
//! `libphy` (plus optional `libcoexist` / BTDM archives when feature-gated).

#![no_std]
#![cfg_attr(target_arch = "xtensa", feature(asm_experimental_arch))]
#![doc(html_logo_url = "https://avatars.githubusercontent.com/u/46717278")]
#![allow(unnecessary_transmutes)]

extern crate esp32_cam_rf_clock;

mod esp_now;
mod printf_shim;
mod upstream_bindings;

/// Optional FFI declarations for `libcoexist.a` when targeting Xtensa with the
/// `libcoexist` feature enabled.
#[cfg(all(target_arch = "xtensa", feature = "libcoexist"))]
pub mod coexist_ffi;

pub use self::esp_now::ZeroizingEspNowPeerInfo;
pub use self::printf_shim::force_rf_clock_link;
pub use self::upstream_bindings::c_types;
#[allow(unused_imports)]
pub(crate) use self::upstream_bindings::fmt;
pub use self::upstream_bindings::include;

/// Optional FFI declarations for `libcoexist.a` when targeting Xtensa with the
/// `libcoexist` feature enabled.
#[cfg(all(target_arch = "xtensa", feature = "libcoexist"))]
pub mod coexist_ffi {
    pub use crate::include::{
        coex_bt_request, coex_init, coex_pre_init, coex_preference_set, coex_wifi_request,
        esp_coex_adapter_register,
    };

    extern "C" {
        /// Initializes the binary coexistence core.
        ///
        /// # Safety
        /// - `esp_coex_adapter_register()` must have been called with a valid,
        ///   static `coex_adapter_funcs_t` table (otherwise `g_coa_funcs_p` is
        ///   null and dereferenced inside `libcoexist.a`).
        /// - `coex_pre_init()` must have succeeded prior to calling this
        ///   function.
        /// - Must be called once during single-threaded radio initialization
        ///   before any `coex_preference_set`, `coex_wifi_request`, or
        ///   `coex_bt_request` call. Not re-entrant.
        pub fn coex_core_init() -> i32;
    }
}

/// No-op `btdm_rf_bb_reg_init` shim when `libcoexist` is enabled without `btdm`
/// so standalone `libcoexist.a` links cleanly without pulling in BTDM archives.
#[cfg(all(target_arch = "xtensa", feature = "libcoexist", not(feature = "btdm")))]
#[no_mangle]
pub extern "C" fn btdm_rf_bb_reg_init() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rxctrl_rssi_and_noise_floor_sign_extend_8bit_dbm() {
        // JUSTIFICATION: Zero-initializes a C POD bitfield struct for testing.
        // SAFETY: `esp_wifi_rxctrl_t` is a C POD bitfield struct; all-zero bits are valid.
        let mut rx: include::esp_wifi_rxctrl_t = unsafe { core::mem::zeroed() };
        for val in [-128_i32, -95, -50, -1, 0, 1, 127] {
            rx.set_rssi(val);
            rx.set_noise_floor(val);
            assert_eq!(rx.rssi(), val, "esp_wifi_rxctrl_t::rssi mismatch for {val}");
            assert_eq!(
                rx.noise_floor(),
                val,
                "esp_wifi_rxctrl_t::noise_floor mismatch for {val}"
            );
        }

        // JUSTIFICATION: Zero-initializes a C POD bitfield struct for testing.
        // SAFETY: `wifi_pkt_rx_ctrl_t` is a C POD bitfield struct; all-zero bits are valid.
        let mut pkt: include::wifi_pkt_rx_ctrl_t = unsafe { core::mem::zeroed() };
        for val in [-128_i32, -95, -50, -1, 0, 1, 127] {
            pkt.set_rssi(val);
            pkt.set_noise_floor(val);
            assert_eq!(
                pkt.rssi(),
                val,
                "wifi_pkt_rx_ctrl_t::rssi mismatch for {val}"
            );
            assert_eq!(
                pkt.noise_floor(),
                val,
                "wifi_pkt_rx_ctrl_t::noise_floor mismatch for {val}"
            );
        }
    }
}
