//! Optional FFI declarations for `libcoexist.a` when targeting Xtensa with the
//! `libcoexist` feature enabled.

use core::sync::atomic::{AtomicBool, Ordering};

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

static COEX_RMW_LOCK: AtomicBool = AtomicBool::new(false);
static COEX_INITIALIZED: AtomicBool = AtomicBool::new(false);

struct CoexLockGuard;

impl CoexLockGuard {
    fn try_acquire() -> Result<Self, crate::include::esp_err_t> {
        if COEX_RMW_LOCK
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return Err(-1);
        }
        Ok(Self)
    }
}

impl Drop for CoexLockGuard {
    fn drop(&mut self) {
        COEX_RMW_LOCK.store(false, Ordering::Release);
    }
}

/// Returns `true` after [`coex_init_checked`] has completed successfully.
#[must_use]
pub fn is_coex_initialized() -> bool {
    COEX_INITIALIZED.load(Ordering::Acquire)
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
    let _guard = CoexLockGuard::try_acquire()?;
    if COEX_INITIALIZED.load(Ordering::Acquire) {
        return Ok(());
    }
    // JUSTIFICATION: Delegates to ESP-IDF coexistence initialization C FFI in required order.
    // SAFETY: Caller guarantees `funcs` points to a valid, initialized
    // `coex_adapter_funcs_t` table with static/radio lifetime.
    let reg_err = unsafe { esp_coex_adapter_register(funcs) };
    if reg_err != 0 {
        return Err(reg_err);
    }
    // JUSTIFICATION: Delegates to ESP-IDF coexistence pre-initialization C FFI.
    // SAFETY: `esp_coex_adapter_register` succeeded; single-threaded init.
    let pre_err = unsafe { coex_pre_init() };
    if pre_err != 0 {
        return Err(pre_err);
    }
    // JUSTIFICATION: Delegates to ESP-IDF coexistence initialization C FFI.
    // SAFETY: `esp_coex_adapter_register` and `coex_pre_init` succeeded.
    let init_err = unsafe { coex_init() };
    if init_err != 0 {
        return Err(init_err);
    }
    COEX_INITIALIZED.store(true, Ordering::Release);
    Ok(())
}

/// Invokes [`coex_core_init`] under the coexistence lock after checking
/// that [`coex_init_checked`] has completed.
///
/// # Safety
/// Must only be called once during radio initialization after
/// `coex_init_checked()` succeeds.
pub unsafe fn coex_core_init_checked() -> Result<(), i32> {
    let _guard = CoexLockGuard::try_acquire()?;
    if !COEX_INITIALIZED.load(Ordering::Acquire) {
        return Err(-1);
    }
    // JUSTIFICATION: Delegates to ESP-IDF binary coexistence core init C FFI.
    // SAFETY: `COEX_INITIALIZED` is true and `_guard` serializes access.
    let err = unsafe { coex_core_init() };
    if err != 0 {
        return Err(err);
    }
    Ok(())
}

/// No-op shim for `btdm_rf_bb_reg_init` when `libcoexist` is enabled
/// without `btdm` (which otherwise provides it via `libbtdm_app.a`).
#[cfg(not(feature = "btdm"))]
#[no_mangle]
pub extern "C" fn btdm_rf_bb_reg_init() {}
