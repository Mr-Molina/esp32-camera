//! Linker anchor and `__esp_radio_printf` shim for `esp32-cam-rf-clock`.
//!
//! When the `sys-logs` feature is enabled, `libphy.a` / `libcoexist.a` may
//! invoke `__esp_radio_printf` from interrupt context or radio critical
//! sections; the installed `log` or `defmt` backend MUST therefore be
//! ISR-safe and non-blocking. If both `log` and `defmt` features are enabled
//! via Cargo feature unification, only `log` emits to avoid duplicate lines.

#[cfg(target_arch = "xtensa")]
use core::arch::global_asm;
#[cfg(any(target_arch = "xtensa", feature = "sys-logs", test))]
use core::ffi::c_char;
use core::sync::atomic::{AtomicBool, Ordering};

/// Set to `true` while SPI flash cache is disabled so IRAM-resident
/// `__esp_radio_printf` skips flash-backed `log`/`defmt` formatting.
static FLASH_CACHE_DISABLED: AtomicBool = AtomicBool::new(false);

/// Marks whether SPI flash cache is currently disabled.
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
pub fn set_flash_cache_disabled(disabled: bool) {
    FLASH_CACHE_DISABLED.store(disabled, Ordering::Release);
}

/// Returns `true` when SPI flash cache is marked disabled.
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
#[must_use]
pub fn is_flash_cache_disabled() -> bool {
    FLASH_CACHE_DISABLED.load(Ordering::Acquire)
}

/// Maximum number of bytes read from a C `tag` pointer in `__esp_radio_printf`.
#[cfg(any(test, all(target_arch = "xtensa", feature = "sys-logs")))]
const MAX_TAG_LEN: usize = 32;

/// Maximum number of bytes read from a C `msg` pointer in `__esp_radio_printf`.
#[cfg(any(test, all(target_arch = "xtensa", feature = "sys-logs")))]
const MAX_MSG_LEN: usize = 80;

/// Forces the linker to retain every codegen unit in `esp32-cam-rf-clock`.
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
#[must_use]
pub fn force_rf_clock_link() -> usize {
    esp32_cam_rf_clock::link_anchor()
        ^ esp32_cam_rf_clock::link_rtc_rf()
        ^ esp32_cam_rf_clock::link_printf_compat()
}

/// Reads at most `N` bytes from a NUL-terminated C string pointer into `buf`,
/// replacing invalid UTF-8 sequences and ASCII control bytes (`< 0x20` or
/// `0x7F`) with `'?'` without scanning unbounded memory or dropping the line.
///
/// # Safety
/// `ptr` must be non-null and point to readable memory up to the first `NUL`
/// byte or `N` bytes, whichever comes first.
#[cfg(any(test, all(target_arch = "xtensa", feature = "sys-logs")))]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
// JUSTIFICATION: Reads bounded C-string bytes from raw FFI pointers without unbounded scanning.
unsafe fn read_bounded_sanitized<const N: usize>(ptr: *const c_char, buf: &mut [u8; N]) -> &str {
    let mut raw = [0u8; N];
    let mut raw_len = 0usize;
    while raw_len < N {
        // JUSTIFICATION: Bounded read up to `N` bytes avoids unbounded `CStr::from_ptr` scans.
        // SAFETY: Caller guarantees `ptr` is non-null and readable up to NUL or `N` bytes.
        let byte = unsafe { ptr.add(raw_len).read() as u8 };
        if byte == 0 {
            break;
        }
        raw[raw_len] = byte;
        raw_len += 1;
    }

    let mut out_len = 0usize;
    let mut pos = 0usize;
    while pos < raw_len {
        match core::str::from_utf8(&raw[pos..raw_len]) {
            Ok(valid) => {
                out_len = push_sanitized_str(valid, buf, out_len);
                break;
            }
            Err(err) => {
                let valid_up_to = err.valid_up_to();
                if valid_up_to > 0 {
                    if let Ok(valid) = core::str::from_utf8(&raw[pos..pos + valid_up_to]) {
                        out_len = push_sanitized_str(valid, buf, out_len);
                    }
                }
                if out_len < N {
                    buf[out_len] = b'?';
                    out_len += 1;
                }
                pos += valid_up_to + err.error_len().unwrap_or(1);
            }
        }
    }

    core::str::from_utf8(&buf[..out_len]).unwrap_or("")
}

#[cfg(any(test, all(target_arch = "xtensa", feature = "sys-logs")))]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
fn push_sanitized_str<const N: usize>(s: &str, buf: &mut [u8; N], mut out_len: usize) -> usize {
    for ch in s.chars() {
        if ch.is_ascii() && (ch < ' ' || ch == '\x7f') {
            if out_len < N {
                buf[out_len] = b'?';
                out_len += 1;
            }
        } else {
            let needed = ch.len_utf8();
            if out_len + needed > N {
                break;
            }
            let _ = ch.encode_utf8(&mut buf[out_len..out_len + needed]);
            out_len += needed;
        }
    }
    out_len
}

/// Sanitizes `(tag, msg)` C-string pointers into stack buffers and invokes
/// `emit` unless SPI flash cache is disabled or either pointer is null.
///
/// # Safety
/// - When non-null, `tag` and `msg` must point to valid, NUL-terminated C
///   strings (or readable buffers of at least `MAX_TAG_LEN` / `MAX_MSG_LEN`
///   bytes) that remain immutable for the duration of the call.
#[cfg(any(test, all(target_arch = "xtensa", feature = "sys-logs")))]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
// JUSTIFICATION: Host-compiled shim body shared by `__esp_wifi_sys_esp32_printf_shim` and unit tests.
unsafe fn dispatch_printf_shim<F: FnOnce(&str, &str)>(
    tag: *const c_char,
    msg: *const c_char,
    emit: F,
) {
    if is_flash_cache_disabled() || tag.is_null() || msg.is_null() {
        return;
    }
    let mut tag_buf = [0u8; MAX_TAG_LEN];
    let mut msg_buf = [0u8; MAX_MSG_LEN];
    // JUSTIFICATION: ESP-IDF radio blobs and `rust_syslog` call the C ABI
    // `__esp_radio_printf` hook with raw C string pointers when `sys-logs` is
    // enabled.
    // SAFETY: Null pointers are rejected above, and `read_bounded_sanitized`
    // reads at most `MAX_TAG_LEN` / `MAX_MSG_LEN` bytes.
    let (tag_str, msg_str) = unsafe {
        (
            read_bounded_sanitized(tag, &mut tag_buf),
            read_bounded_sanitized(msg, &mut msg_buf),
        )
    };
    emit(tag_str, msg_str);
}

/// C ABI radio logging callback invoked by `esp32_cam_rf_clock::printf_compat::rust_syslog`.
///
/// # Safety
/// - When non-null, `tag` and `msg` must point to valid, NUL-terminated C
///   strings (or readable buffers of at least `MAX_TAG_LEN` / `MAX_MSG_LEN`
///   bytes) that remain immutable for the duration of the call.
/// - Because binary radio blobs (`libphy.a`, `libcoexist.a`) may call this
///   symbol from ISR context or radio critical sections, the active `log` or
///   `defmt` backend must be ISR-safe and non-blocking.
#[cfg(all(target_arch = "xtensa", feature = "sys-logs"))]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
#[no_mangle]
// JUSTIFICATION: C ABI entrypoint targeted by the weak `__esp_radio_printf`
// assembly trampoline when `sys-logs` is enabled.
unsafe extern "C" fn __esp_wifi_sys_esp32_printf_shim(tag: *const c_char, msg: *const c_char) {
    // JUSTIFICATION: Delegates C ABI pointer sanitization and log emission to
    // the host-compiled `dispatch_printf_shim` helper.
    // SAFETY: Caller upholds the C ABI pointer contract documented above.
    unsafe {
        dispatch_printf_shim(tag, msg, |tag_str, msg_str| {
            #[cfg(feature = "log")]
            ::log::info!("{} {}", tag_str, msg_str);
            #[cfg(all(feature = "defmt", not(feature = "log")))]
            ::defmt::info!("{} {}", tag_str, msg_str);
            #[cfg(not(any(feature = "log", feature = "defmt")))]
            let _ = (tag_str, msg_str);
        });
    }
}

/// No-op C ABI radio logging callback used when `sys-logs` is disabled.
///
/// # Safety
/// `_tag` and `_msg` are ignored; declared `unsafe extern "C" fn` to maintain
/// signature parity with the `sys-logs`-enabled implementation.
#[cfg(all(target_arch = "xtensa", not(feature = "sys-logs")))]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
#[no_mangle]
// JUSTIFICATION: C ABI no-op entrypoint targeted by the weak `__esp_radio_printf`
// assembly trampoline when `sys-logs` is disabled.
unsafe extern "C" fn __esp_wifi_sys_esp32_printf_shim(_tag: *const c_char, _msg: *const c_char) {}

// JUSTIFICATION: Emit a weak `__esp_radio_printf` trampoline in assembly so
// external radio crates (e.g., `esp-radio` under `btdm`) or sibling Xtensa
// seam crates can coexist without duplicate strong symbol collisions.
// SAFETY: Follows the Xtensa Call8 windowed ABI (`entry`/`retw.n`) and forwards
// `(tag, msg)` in `a2`/`a3` to the crate-scoped `__esp_wifi_sys_esp32_printf_shim`
// symbol in `.iram1.text`.
#[cfg(target_arch = "xtensa")]
global_asm!(
    r#".pushsection .iram1.text.__esp_radio_printf,"ax",@progbits"#,
    ".align 4",
    ".L__esp_radio_printf_target:",
    ".word __esp_wifi_sys_esp32_printf_shim",
    ".weak __esp_radio_printf",
    ".type __esp_radio_printf,@function",
    ".align 4",
    "__esp_radio_printf:",
    "entry a1, 32",
    "mov.n a10, a2",
    "mov.n a11, a3",
    "l32r a8, .L__esp_radio_printf_target",
    "callx8 a8",
    "retw.n",
    ".size __esp_radio_printf, .-__esp_radio_printf",
    ".popsection",
);

#[cfg(test)]
mod tests {
    use super::*;

    static FLASH_CACHE_TEST_LOCK: AtomicBool = AtomicBool::new(false);

    struct FlashCacheLockGuard;

    impl Drop for FlashCacheLockGuard {
        fn drop(&mut self) {
            set_flash_cache_disabled(false);
            FLASH_CACHE_TEST_LOCK.store(false, Ordering::Release);
        }
    }

    fn lock_flash_cache_test() -> FlashCacheLockGuard {
        while FLASH_CACHE_TEST_LOCK
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        set_flash_cache_disabled(false);
        FlashCacheLockGuard
    }

    #[test]
    fn force_rf_clock_link_combines_all_module_anchors() {
        let combined = force_rf_clock_link();
        let expected = esp32_cam_rf_clock::link_anchor()
            ^ esp32_cam_rf_clock::link_rtc_rf()
            ^ esp32_cam_rf_clock::link_printf_compat();
        assert_eq!(combined, expected);
    }

    #[test]
    fn read_bounded_sanitized_substitutes_invalid_utf8_and_control_bytes() {
        let raw: [u8; 10] = [b'p', b'h', b'y', 0x07, 0xff, b'o', b'k', 0x7f, b'!', 0];
        let mut out = [0u8; MAX_TAG_LEN];
        // JUSTIFICATION: Exercises bounded C-string sanitization against a test buffer.
        // SAFETY: `raw` is NUL-terminated within `MAX_TAG_LEN`.
        let s = unsafe { read_bounded_sanitized(raw.as_ptr().cast::<c_char>(), &mut out) };
        assert_eq!(s, "phy??ok?!");
    }

    #[test]
    fn read_bounded_sanitized_caps_unterminated_input() {
        let raw = [b'A'; MAX_MSG_LEN + 16];
        let mut tag_out = [0u8; MAX_TAG_LEN];
        // JUSTIFICATION: Exercises bounded C-string sanitization against an unterminated test buffer.
        // SAFETY: `raw` has at least `MAX_TAG_LEN` readable bytes.
        let tag = unsafe { read_bounded_sanitized(raw.as_ptr().cast::<c_char>(), &mut tag_out) };
        assert_eq!(tag.len(), MAX_TAG_LEN);
        assert!(tag.bytes().all(|b| b == b'A'));

        let mut msg_out = [0u8; MAX_MSG_LEN];
        // JUSTIFICATION: Exercises bounded C-string sanitization against an unterminated test buffer.
        // SAFETY: `raw` has at least `MAX_MSG_LEN` readable bytes.
        let msg = unsafe { read_bounded_sanitized(raw.as_ptr().cast::<c_char>(), &mut msg_out) };
        assert_eq!(msg.len(), MAX_MSG_LEN);
        assert!(msg.bytes().all(|b| b == b'A'));
    }

    #[test]
    fn flash_cache_disabled_flag_toggles() {
        let _guard = lock_flash_cache_test();
        set_flash_cache_disabled(false);
        assert!(!is_flash_cache_disabled());
        set_flash_cache_disabled(true);
        assert!(is_flash_cache_disabled());
        set_flash_cache_disabled(false);
        assert!(!is_flash_cache_disabled());
    }

    #[test]
    fn dispatch_printf_shim_ignores_null_pointers() {
        let _guard = lock_flash_cache_test();
        let valid = b"ok\0";
        let mut called = false;
        // JUSTIFICATION: Exercises null-pointer rejection in `dispatch_printf_shim`.
        // SAFETY: Non-null pointer is NUL-terminated; null pointers are rejected before dereference.
        unsafe {
            dispatch_printf_shim(
                core::ptr::null(),
                valid.as_ptr().cast::<c_char>(),
                |_, _| {
                    called = true;
                },
            );
            dispatch_printf_shim(
                valid.as_ptr().cast::<c_char>(),
                core::ptr::null(),
                |_, _| {
                    called = true;
                },
            );
            dispatch_printf_shim(core::ptr::null(), core::ptr::null(), |_, _| {
                called = true;
            });
        }
        assert!(!called);
    }

    #[test]
    fn dispatch_printf_shim_skips_when_flash_cache_disabled() {
        let _guard = lock_flash_cache_test();
        set_flash_cache_disabled(true);
        let tag = b"phy\0";
        let msg = b"ready\0";
        let mut called = false;
        // JUSTIFICATION: Exercises flash-cache-disabled early return in `dispatch_printf_shim`.
        // SAFETY: Both `tag` and `msg` are valid NUL-terminated test buffers.
        unsafe {
            dispatch_printf_shim(
                tag.as_ptr().cast::<c_char>(),
                msg.as_ptr().cast::<c_char>(),
                |_, _| {
                    called = true;
                },
            );
        }
        assert!(!called);
    }

    #[test]
    fn dispatch_printf_shim_sanitizes_non_utf8_and_oversized_inputs() {
        let _guard = lock_flash_cache_test();
        let tag: [u8; 8] = [b'w', b'i', 0xff, 0x01, b'f', b'i', 0x7f, 0];
        let msg = [b'X'; MAX_MSG_LEN + 24];
        let mut called = false;
        // JUSTIFICATION: Exercises bounded sanitization of non-UTF-8 and oversized inputs in `dispatch_printf_shim`.
        // SAFETY: `tag` is NUL-terminated within `MAX_TAG_LEN` and `msg` has more than `MAX_MSG_LEN` readable bytes.
        unsafe {
            dispatch_printf_shim(
                tag.as_ptr().cast::<c_char>(),
                msg.as_ptr().cast::<c_char>(),
                |tag_str, msg_str| {
                    called = true;
                    assert_eq!(tag_str, "wi??fi?");
                    assert_eq!(msg_str.len(), MAX_MSG_LEN);
                    assert!(msg_str.bytes().all(|b| b == b'X'));
                },
            );
        }
        assert!(called);
    }
}
