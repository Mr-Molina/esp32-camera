//! Zeroizing wrapper for ESP-NOW peer info structs containing LMK key material.

use crate::include;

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

    /// Initializes a [`ZeroizingEspNowPeerInfo`] in place inside `slot` without
    /// copying an intermediate `esp_now_peer_info_t` (and its `lmk` key) on
    /// the caller's stack.
    pub fn init_in_place(
        slot: &mut core::mem::MaybeUninit<Self>,
        init: impl FnOnce(&mut include::esp_now_peer_info_t),
    ) -> &mut Self {
        let ptr = slot.as_mut_ptr();
        // JUSTIFICATION: Zero-initializes `ZeroizingEspNowPeerInfo` in place
        // before passing `&mut esp_now_peer_info_t` to `init` to avoid `Copy` stack leaks.
        // SAFETY: `ptr` is valid for writes of `Self`, and all-zero bits are
        // valid for `esp_now_peer_info_t`.
        unsafe {
            core::ptr::write_bytes(ptr, 0, 1);
            init(&mut (*ptr).0);
            slot.assume_init_mut()
        }
    }

    /// Writes the 16-byte ESP-NOW Local Master Key (`lmk`) in place.
    pub fn set_lmk(&mut self, lmk: &[u8; 16]) {
        self.0.lmk.copy_from_slice(lmk);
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
    fn zeroizing_esp_now_peer_info_scrubs_lmk_on_drop() {
        let mut slot = core::mem::MaybeUninit::uninit();
        let peer_ref = ZeroizingEspNowPeerInfo::init_in_place(&mut slot, |peer| {
            peer.lmk = [0xA5; 16];
        });
        assert_eq!(peer_ref.as_ref().lmk, [0xA5; 16]);
        // JUSTIFICATION: Invokes `Drop` deterministically before inspecting storage bytes.
        // SAFETY: `slot` is initialized and will not be dropped again.
        unsafe {
            core::ptr::drop_in_place(slot.as_mut_ptr());
        }
        // JUSTIFICATION: Reads scrubbed POD bytes after `drop_in_place` to verify zeroization.
        // SAFETY: `ZeroizingEspNowPeerInfo` is `#[repr(transparent)]` over
        // `esp_now_peer_info_t`, which is plain POD bytes, and `drop_in_place`
        // wrote zeros to `lmk` without invalidating the storage.
        let scrubbed = unsafe { &*slot.as_ptr().cast::<include::esp_now_peer_info_t>() };
        assert_eq!(scrubbed.lmk, [0u8; 16], "lmk must be zeroized on drop");
    }
}
