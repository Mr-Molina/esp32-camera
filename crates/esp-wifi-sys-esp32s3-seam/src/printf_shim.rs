//! Linker anchor and `__esp_radio_printf` shim for `esp32-cam-rf-clock`.
//!
//! When the `sys-logs` feature is enabled, `libphy.a` / `libcoexist.a` /
//! `libbtbb.a` may invoke `__esp_radio_printf` from interrupt context or radio
//! critical sections; the installed `log` or `defmt` backend MUST therefore be
//! ISR-safe and non-blocking. If both `log` and `defmt` features are enabled
//! via Cargo feature unification, only `log` emits to avoid duplicate lines.

#[cfg(any(test, target_arch = "xtensa"))]
use core::ffi::c_char;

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
            ch.encode_utf8(&mut buf[out_len..out_len + needed]);
            out_len += needed;
        }
    }
    out_len
}

/// C ABI radio logging callback invoked by `esp32_cam_rf_clock::printf_compat::rust_syslog`.
///
/// # Safety
/// - When non-null, `tag` and `msg` must point to valid, NUL-terminated C
///   strings (or readable buffers of at least `MAX_TAG_LEN` / `MAX_MSG_LEN`
///   bytes) that remain immutable for the duration of the call.
/// - Because binary radio blobs (`libphy.a`, `libcoexist.a`, `libbtbb.a`) may
///   call this symbol from ISR context or radio critical sections, the active
///   `log` or `defmt` backend must be ISR-safe and non-blocking.
#[cfg(all(target_arch = "xtensa", feature = "sys-logs"))]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
#[no_mangle]
unsafe extern "C" fn __esp_radio_printf(tag: *const c_char, msg: *const c_char) {
    let _ = core::hint::black_box(force_rf_clock_link());
    if tag.is_null() || msg.is_null() {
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
    #[cfg(feature = "log")]
    ::log::info!("{} {}", tag_str, msg_str);
    #[cfg(all(feature = "defmt", not(feature = "log")))]
    ::defmt::info!("{} {}", tag_str, msg_str);
    #[cfg(not(any(feature = "log", feature = "defmt")))]
    let _ = (tag_str, msg_str);
}

/// No-op C ABI radio logging callback used when `sys-logs` is disabled.
///
/// # Safety
/// `_tag` and `_msg` are ignored; declared `unsafe extern "C" fn` to maintain
/// signature parity with the `sys-logs`-enabled implementation.
#[cfg(all(target_arch = "xtensa", not(feature = "sys-logs")))]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
#[no_mangle]
unsafe extern "C" fn __esp_radio_printf(_tag: *const c_char, _msg: *const c_char) {
    let _ = core::hint::black_box(force_rf_clock_link());
}

#[cfg(test)]
mod tests {
    use super::*;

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
        // SAFETY: `raw` is NUL-terminated within `MAX_TAG_LEN`.
        let s = unsafe { read_bounded_sanitized(raw.as_ptr().cast::<c_char>(), &mut out) };
        assert_eq!(s, "phy??ok?!");
    }

    #[test]
    fn read_bounded_sanitized_caps_unterminated_input() {
        let raw = [b'A'; MAX_MSG_LEN + 16];
        let mut tag_out = [0u8; MAX_TAG_LEN];
        // SAFETY: `raw` has at least `MAX_TAG_LEN` readable bytes.
        let tag = unsafe { read_bounded_sanitized(raw.as_ptr().cast::<c_char>(), &mut tag_out) };
        assert_eq!(tag.len(), MAX_TAG_LEN);
        assert!(tag.bytes().all(|b| b == b'A'));

        let mut msg_out = [0u8; MAX_MSG_LEN];
        // SAFETY: `raw` has at least `MAX_MSG_LEN` readable bytes.
        let msg = unsafe { read_bounded_sanitized(raw.as_ptr().cast::<c_char>(), &mut msg_out) };
        assert_eq!(msg.len(), MAX_MSG_LEN);
        assert!(msg.bytes().all(|b| b == b'A'));
    }
}
