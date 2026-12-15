//! Optional FFI declarations for `libcoexist.a` when targeting Xtensa with the
//! `libcoexist` feature enabled.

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

/// Registers `funcs`, runs `coex_pre_init()`, and initializes the binary
/// coexistence core via `coex_init()` in the required order so
/// `g_coa_funcs_p` is non-null.
///
/// # Safety
/// - `funcs` must be non-null (or `Err(-1)` is returned), point to a valid
///   `coex_adapter_funcs_t` table with valid function pointers and
///   magic/version fields expected by `libcoexist.a`, and remain valid for
///   the lifetime of coexistence usage.
/// - Must be called once during single-threaded radio initialization.
pub unsafe fn coex_init_checked(
    funcs: *mut crate::include::coex_adapter_funcs_t,
) -> Result<(), crate::include::esp_err_t> {
    if funcs.is_null() {
        return Err(-1);
    }
    // JUSTIFICATION: Delegates to ESP-IDF coexistence initialization C FFI in required order.
    // SAFETY: `funcs` is non-null and caller guarantees its callback table is valid.
    let reg = unsafe { esp_coex_adapter_register(funcs) };
    if reg != 0 {
        return Err(reg);
    }
    // JUSTIFICATION: Delegates to ESP-IDF coexistence pre-initialization C FFI.
    // SAFETY: Adapter table was registered above; single-threaded init guaranteed by caller.
    let pre = unsafe { coex_pre_init() };
    if pre != 0 {
        return Err(pre);
    }
    // JUSTIFICATION: Delegates to ESP-IDF coexistence initialization C FFI.
    // SAFETY: `esp_coex_adapter_register` and `coex_pre_init` both succeeded.
    let init = unsafe { coex_init() };
    if init != 0 {
        return Err(init);
    }
    Ok(())
}

/// No-op `btdm_rf_bb_reg_init` shim when `libcoexist` is enabled without
/// `btdm` so standalone `libcoexist.a` links cleanly without BTDM archives.
#[cfg(not(feature = "btdm"))]
#[no_mangle]
pub extern "C" fn btdm_rf_bb_reg_init() {}
