//! Seam crate patching `esp-wifi-sys-esp32` v0.3.0 with pure-Rust RF/clock,
//! regulatory, NVS, and `printf` shims from `esp32-cam-rf-clock` linking only
//! `libphy`.

#![no_std]
#![doc(html_logo_url = "https://avatars.githubusercontent.com/u/46717278")]
#![allow(unnecessary_transmutes)]

extern crate esp32_cam_rf_clock;

mod printf_shim;
mod upstream_bindings;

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
        /// Must be called once during single-threaded radio initialization
        /// after `esp_coex_adapter_register()` has registered a valid
        /// `coex_adapter_funcs_t` table (so `g_coa_funcs_p` is non-null) and
        /// `coex_pre_init()` has succeeded, before any `coex_preference_set`,
        /// `coex_wifi_request`, or `coex_bt_request` call. Not re-entrant.
        pub fn coex_core_init() -> i32;
    }

    /// Registers the coexistence adapter function table and initializes
    /// `libcoexist` via `coex_pre_init()` and `coex_init()`.
    ///
    /// # Safety
    /// `funcs` must be a valid, non-null pointer to an initialized
    /// `coex_adapter_funcs_t` struct that remains valid for the lifetime of
    /// coexistence operation. Must be called once during single-threaded
    /// radio initialization.
    pub unsafe fn coex_init_checked(
        funcs: *mut crate::include::coex_adapter_funcs_t,
    ) -> Result<(), crate::include::esp_err_t> {
        if funcs.is_null() {
            return Err(-1);
        }
        // SAFETY: Caller guarantees `funcs` points to a valid, initialized
        // `coex_adapter_funcs_t` table with static/radio lifetime.
        let reg_err = unsafe { esp_coex_adapter_register(funcs) };
        if reg_err != 0 {
            return Err(reg_err);
        }
        // SAFETY: `esp_coex_adapter_register` succeeded; single-threaded init.
        let pre_err = unsafe { coex_pre_init() };
        if pre_err != 0 {
            return Err(pre_err);
        }
        // SAFETY: `esp_coex_adapter_register` and `coex_pre_init` succeeded.
        let init_err = unsafe { coex_init() };
        if init_err != 0 {
            return Err(init_err);
        }
        Ok(())
    }

    /// No-op shim for `btdm_rf_bb_reg_init` when `libcoexist` is enabled
    /// without `btdm` (which otherwise provides it via `libbtdm_app.a`).
    #[cfg(not(feature = "btdm"))]
    #[no_mangle]
    pub extern "C" fn btdm_rf_bb_reg_init() {}
}

/// Non-`Copy` wrapper around [`include::esp_now_peer_info_t`] that zeroizes the
/// 16-byte ESP-NOW Local Master Key (`lmk`) on drop via volatile writes.
#[repr(transparent)]
pub struct ZeroizingEspNowPeerInfo(include::esp_now_peer_info_t);

impl ZeroizingEspNowPeerInfo {
    /// Creates a zero-initialized [`ZeroizingEspNowPeerInfo`].
    #[must_use]
    pub fn zeroed() -> Self {
        // JUSTIFICATION: `esp_now_peer_info_t` is a C ABI POD struct without
        // a derived `Default` implementation.
        // SAFETY: All fields of `esp_now_peer_info_t` are integers, byte
        // arrays, booleans, or raw pointers for which the all-zero bit pattern
        // is valid.
        Self(unsafe { core::mem::zeroed() })
    }

    /// Wraps an existing [`include::esp_now_peer_info_t`] so its `lmk` key
    /// material is scrubbed when dropped.
    #[must_use]
    pub const fn new(inner: include::esp_now_peer_info_t) -> Self {
        Self(inner)
    }

    /// Returns a const C FFI pointer to the underlying peer info struct.
    #[must_use]
    pub const fn as_ptr(&self) -> *const include::esp_now_peer_info_t {
        &raw const self.0
    }

    /// Returns a mutable C FFI pointer to the underlying peer info struct.
    #[must_use]
    pub fn as_mut_ptr(&mut self) -> *mut include::esp_now_peer_info_t {
        &raw mut self.0
    }
}

impl AsRef<include::esp_now_peer_info_t> for ZeroizingEspNowPeerInfo {
    fn as_ref(&self) -> &include::esp_now_peer_info_t {
        &self.0
    }
}

impl AsMut<include::esp_now_peer_info_t> for ZeroizingEspNowPeerInfo {
    fn as_mut(&mut self) -> &mut include::esp_now_peer_info_t {
        &mut self.0
    }
}

impl Default for ZeroizingEspNowPeerInfo {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl Drop for ZeroizingEspNowPeerInfo {
    fn drop(&mut self) {
        for byte in &mut self.0.lmk {
            // JUSTIFICATION: Volatile zeroization prevents dead-store
            // elimination from leaving ESP-NOW LMK key material on the stack.
            // SAFETY: `byte` is a valid, aligned mutable reference to a `u8`
            // inside `self.0.lmk`.
            unsafe {
                core::ptr::write_volatile(byte, 0);
            }
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rxctrl_rssi_and_noise_floor_sign_extend_8bit_dbm() {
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

    #[test]
    fn zeroizing_esp_now_peer_info_scrubs_lmk_on_drop() {
        let mut slot = core::mem::MaybeUninit::new(ZeroizingEspNowPeerInfo::zeroed());
        // SAFETY: `slot` was initialized with `ZeroizingEspNowPeerInfo::zeroed()`.
        let peer_ref = unsafe { slot.assume_init_mut() };
        peer_ref.as_mut().lmk = [0xA5; 16];
        assert_eq!(peer_ref.as_ref().lmk, [0xA5; 16]);
        // SAFETY: `slot` is initialized and will not be dropped again.
        unsafe {
            core::ptr::drop_in_place(slot.as_mut_ptr());
        }
        // SAFETY: `ZeroizingEspNowPeerInfo` is `#[repr(transparent)]` over
        // `esp_now_peer_info_t`, which is plain POD bytes, and `drop_in_place`
        // wrote zeros to `lmk` without invalidating the storage.
        let scrubbed = unsafe { &*slot.as_ptr().cast::<include::esp_now_peer_info_t>() };
        assert_eq!(scrubbed.lmk, [0u8; 16], "lmk must be zeroized on drop");
    }
}
