//! Optional ESP32 `DPORT` hardware AES (`0x3FF0_1000`) and SHA (`0x3FF0_3000`)
//! accelerator hooks for PBKDF2, SAE, and EAP-TLS.
//!
//! On Xtensa targets, [`Esp32DportAccel`] programs the peripheral clock/reset
//! gates in `DPORT` and drives the memory-mapped AES-128 and SHA-1/SHA-256
//! engines. On host targets (or when no accelerator hook is registered), callers
//! automatically fall back to the pure-Rust implementations.
//!
//! # Classic ESP32 Data-Plane Note (Errata 3.10)
//!
//! The Classic ESP32 `0x3FF0_1000` AES accelerator has no DMA and processes one
//! 16-byte block per `DPORT` MMIO round-trip. Simultaneous `DPORT` reads on
//! Core 0 and `APB` reads on Core 1 (for example, I2S0 camera capture) are
//! subject to ESP32 Errata 3.10 unless synchronized. For Core 0 Wi-Fi 802.11i
//! CCMP data-plane frames, use the Wi-Fi LMAC inline hardware CCMP engine with
//! the constant-time pure-Rust Fixsliced [`crate::crypto::aes::Aes128Key2x`]
//! software fallback instead of per-block `DPORT` AES calls.

use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, Ordering};

/// Bounded iteration limit when acquiring hardware peripheral locks so an ISR
/// or stalled peer never deadlocks; callers fall back to software crypto.
const HW_LOCK_SPIN_LIMIT: u32 = 10_000;

/// Bounded iteration limit for hardware AES/SHA MMIO busy-wait loops so a
/// stalled peripheral clock never hangs a task or ISR.
#[cfg(target_arch = "xtensa")]
const HW_BUSY_TIMEOUT: u32 = 100_000;

/// Stack buffer wrapper that volatile-zeroizes its bytes on drop.
#[cfg(target_arch = "xtensa")]
struct ZeroizePad([u8; 64]);

#[cfg(target_arch = "xtensa")]
impl ZeroizePad {
    const fn new() -> Self {
        Self([0u8; 64])
    }
}

#[cfg(target_arch = "xtensa")]
impl Drop for ZeroizePad {
    fn drop(&mut self) {
        crate::crypto::hash::zeroize_bytes(&mut self.0);
    }
}

/// ISR-safe spinlock mutex serializing hardware MMIO and accelerator registry
/// access across tasks and Xtensa cores.
struct HwSpinMutex<T> {
    locked: AtomicBool,
    inner: UnsafeCell<T>,
}

// JUSTIFICATION: Exclusive access to `inner` is serialized by `locked` with
// Acquire/Release ordering; `T: Send` permits cross-thread mutable access.
// SAFETY: Only a single `HwSpinMutexGuard` can exist at any time.
unsafe impl<T: Send> Sync for HwSpinMutex<T> {}

// JUSTIFICATION: Transferring ownership of `HwSpinMutex<T>` is safe when `T: Send`.
// SAFETY: Exclusive ownership prevents concurrent access during move.
unsafe impl<T: Send> Send for HwSpinMutex<T> {}

struct HwSpinMutexGuard<'a, T> {
    mutex: &'a HwSpinMutex<T>,
    #[cfg(all(target_arch = "xtensa", feature = "c-supplicant-ffi"))]
    prev_ps: u32,
    _not_send: PhantomData<*const ()>,
}

impl<T> HwSpinMutex<T> {
    const fn new(val: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            inner: UnsafeCell::new(val),
        }
    }

    fn try_lock_bounded(&self, max_spins: u32) -> Option<HwSpinMutexGuard<'_, T>> {
        #[cfg(all(target_arch = "xtensa", feature = "c-supplicant-ffi"))]
        let prev_ps = {
            let ps: u32;
            // JUSTIFICATION: Mask local Xtensa interrupts before acquiring the
            // peripheral lock to prevent same-core ISR preemption deadlocks.
            // SAFETY: `rsil` reads PS and raises INTLEVEL to 15; restored on Drop
            // or bounded timeout before returning.
            unsafe {
                core::arch::asm!("rsil {0}, 15", out(reg) ps, options(nostack));
            }
            ps
        };

        let mut spins = 0u32;
        while self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            if spins >= max_spins {
                #[cfg(all(target_arch = "xtensa", feature = "c-supplicant-ffi"))]
                // JUSTIFICATION: Restore prior PS mask when lock acquisition times out.
                // SAFETY: `prev_ps` came directly from `rsil` on this core.
                unsafe {
                    core::arch::asm!("wsr.ps {0}", "rsync", in(reg) prev_ps, options(nostack));
                }
                return None;
            }
            spins += 1;
            #[cfg(test)]
            std::thread::yield_now();
            #[cfg(not(test))]
            core::hint::spin_loop();
        }

        Some(HwSpinMutexGuard {
            mutex: self,
            #[cfg(all(target_arch = "xtensa", feature = "c-supplicant-ffi"))]
            prev_ps,
            _not_send: PhantomData,
        })
    }

    fn lock(&self) -> HwSpinMutexGuard<'_, T> {
        loop {
            if let Some(guard) = self.try_lock_bounded(HW_LOCK_SPIN_LIMIT) {
                return guard;
            }
        }
    }
}

impl<T> Deref for HwSpinMutexGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        // JUSTIFICATION: Guard holds exclusive lock on HwSpinMutex.
        // SAFETY: `locked == true` with Acquire ordering ensures exclusive access.
        unsafe { &*self.mutex.inner.get() }
    }
}

impl<T> DerefMut for HwSpinMutexGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // JUSTIFICATION: Guard holds exclusive lock on HwSpinMutex.
        // SAFETY: `locked == true` with Acquire ordering ensures exclusive mut access.
        unsafe { &mut *self.mutex.inner.get() }
    }
}

impl<T> Drop for HwSpinMutexGuard<'_, T> {
    fn drop(&mut self) {
        self.mutex.locked.store(false, Ordering::Release);
        #[cfg(all(target_arch = "xtensa", feature = "c-supplicant-ffi"))]
        // JUSTIFICATION: Restore Xtensa processor status interrupt mask after lock release.
        // SAFETY: Guard is `!Send`, so `prev_ps` is always restored on the acquiring core.
        unsafe {
            core::arch::asm!("wsr.ps {0}", "rsync", in(reg) self.prev_ps, options(nostack));
        }
    }
}

#[cfg(target_arch = "xtensa")]
static DPORT_LOCK: HwSpinMutex<()> = HwSpinMutex::new(());
#[cfg(target_arch = "xtensa")]
static AES_LOCK: HwSpinMutex<()> = HwSpinMutex::new(());
#[cfg(target_arch = "xtensa")]
static SHA_LOCK: HwSpinMutex<()> = HwSpinMutex::new(());

/// ESP32 `DPORT` peripheral base address (`esp32` PAC / `soc/dport_reg.h`).
pub const DPORT_BASE: usize = 0x3FF0_0000;
/// `DPORT_PERI_CLK_EN_REG` (`0x3FF0_001C`; AES = bit 0, SHA = bit 1).
pub const DPORT_PERI_CLK_EN_REG: usize = DPORT_BASE + 0x001C;
/// `DPORT_PERI_RST_EN_REG` (`0x3FF0_0020`; AES = bit 0, SHA = bit 1).
pub const DPORT_PERI_RST_EN_REG: usize = DPORT_BASE + 0x0020;
/// `DPORT_PERI_EN_AES` clock/reset bit.
pub const DPORT_PERI_EN_AES: u32 = 1 << 0;
/// `DPORT_PERI_EN_SHA` clock/reset bit.
pub const DPORT_PERI_EN_SHA: u32 = 1 << 1;

/// ESP32 hardware AES engine base address (`0x3FF0_1000`, `esp32` PAC / `soc/aes_reg.h`).
pub const AES_BASE: usize = 0x3FF0_1000;
/// `AES_START_REG` (`0x3FF0_1000`; write `1` to start).
pub const AES_START_REG: usize = AES_BASE;
/// `AES_IDLE_REG` (`0x3FF0_1004`; `1` when idle).
pub const AES_IDLE_REG: usize = AES_BASE + 0x0004;
/// `AES_MODE_REG` (`0x3FF0_1008`; `0` = AES-128 encrypt, `4` = AES-128 decrypt).
pub const AES_MODE_REG: usize = AES_BASE + 0x0008;
/// `AES_KEY_0_REG` (`0x3FF0_1010..0x3FF0_102C`; 8 words, 4 words for AES-128).
pub const AES_KEY_0_REG: usize = AES_BASE + 0x0010;
/// `AES_TEXT_0_REG` (`0x3FF0_1030..0x3FF0_103C`; 4 words input/output block).
pub const AES_TEXT_0_REG: usize = AES_BASE + 0x0030;
/// `AES_ENDIAN_REG` (`0x3FF0_1040`; reset value `0` = LE word/byte order).
pub const AES_ENDIAN_REG: usize = AES_BASE + 0x0040;

/// ESP32 hardware SHA engine base address (`0x3FF0_3000`).
pub const SHA_BASE: usize = 0x3FF0_3000;
/// `SHA_TEXT_BASE` (16 words for a 64-byte message block).
pub const SHA_TEXT_BASE: usize = SHA_BASE;
/// `SHA1_START_REG`.
pub const SHA1_START_REG: usize = SHA_BASE + 0x0080;
/// `SHA1_CONTINUE_REG`.
pub const SHA1_CONTINUE_REG: usize = SHA_BASE + 0x0084;
/// `SHA1_LOAD_REG`.
pub const SHA1_LOAD_REG: usize = SHA_BASE + 0x0088;
/// `SHA1_BUSY_REG`.
pub const SHA1_BUSY_REG: usize = SHA_BASE + 0x008C;
/// `SHA256_START_REG`.
pub const SHA256_START_REG: usize = SHA_BASE + 0x0090;
/// `SHA256_CONTINUE_REG`.
pub const SHA256_CONTINUE_REG: usize = SHA_BASE + 0x0094;
/// `SHA256_LOAD_REG`.
pub const SHA256_LOAD_REG: usize = SHA_BASE + 0x0098;
/// `SHA256_BUSY_REG`.
pub const SHA256_BUSY_REG: usize = SHA_BASE + 0x009C;

/// Optional hardware crypto offload hooks for PBKDF2, SAE, and EAP-TLS.
///
/// Implementations return `true` when the operation was offloaded to hardware
/// and `false` when the caller should execute the pure-Rust software path.
pub trait HwCryptoAccel: Sync {
    /// Encrypts a single 16-byte block with AES-128.
    fn aes128_encrypt_block(
        &self,
        _key: &[u8; 16],
        _block: &[u8; 16],
        _out: &mut [u8; 16],
    ) -> bool {
        false
    }

    /// Computes a full SHA-1 digest over `data`, writing 20 bytes into `out`.
    fn sha1_digest(&self, _data: &[u8], _out: &mut [u8; 20]) -> bool {
        false
    }

    /// Computes a full SHA-256 digest over `data`, writing 32 bytes into `out`.
    fn sha256_digest(&self, _data: &[u8], _out: &mut [u8; 32]) -> bool {
        false
    }
}

/// Default ESP32 `DPORT` AES/SHA hardware accelerator backend.
pub struct Esp32DportAccel;

impl Esp32DportAccel {
    /// Creates a new ESP32 `DPORT` accelerator handle.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Enables the `DPORT` peripheral clock and releases reset for `mask`
    /// (`DPORT_PERI_EN_AES` / `DPORT_PERI_EN_SHA`) under `DPORT_LOCK`.
    #[cfg(target_arch = "xtensa")]
    #[inline]
    fn enable_dport_peri(mask: u32) -> bool {
        let Some(_dport_guard) = DPORT_LOCK.try_lock_bounded(HW_LOCK_SPIN_LIMIT) else {
            return false;
        };
        // JUSTIFICATION: Hardware DPORT peripheral clock/reset gating requires
        // direct volatile MMIO reads and writes on Classic ESP32.
        // SAFETY: `DPORT_PERI_CLK_EN_REG` (`0x3FF0_001C`) and
        // `DPORT_PERI_RST_EN_REG` (`0x3FF0_0020`) are PAC-verified ESP32 MMIO
        // registers serialized by `DPORT_LOCK`.
        unsafe {
            let clk = core::ptr::read_volatile(DPORT_PERI_CLK_EN_REG as *const u32);
            core::ptr::write_volatile(DPORT_PERI_CLK_EN_REG as *mut u32, clk | mask);
            let rst = core::ptr::read_volatile(DPORT_PERI_RST_EN_REG as *const u32);
            core::ptr::write_volatile(DPORT_PERI_RST_EN_REG as *mut u32, rst & !mask);
        }
        true
    }

    #[cfg(target_arch = "xtensa")]
    #[inline]
    fn wait_aes_idle() -> bool {
        let mut iter = 0u32;
        while iter < HW_BUSY_TIMEOUT {
            // JUSTIFICATION: Polling hardware AES completion requires volatile
            // MMIO access to `AES_IDLE_REG`.
            // SAFETY: `AES_IDLE_REG` (`0x3FF0_1004`) is a PAC-verified read-only
            // ESP32 MMIO status register accessed under `AES_LOCK`.
            if unsafe { core::ptr::read_volatile(AES_IDLE_REG as *const u32) } != 0 {
                return true;
            }
            core::hint::spin_loop();
            iter += 1;
        }
        false
    }

    #[cfg(target_arch = "xtensa")]
    #[inline]
    fn clear_aes_regs() {
        // JUSTIFICATION: Scrubbing key and text registers prevents secret key
        // material from persisting inside the ESP32 AES peripheral.
        // SAFETY: `AES_KEY_0_REG` (`0x3FF0_1010..0x3FF0_102C`, 8 words) and
        // `AES_TEXT_0_REG` (`0x3FF0_1030..0x3FF0_103C`, 4 words) are PAC-verified
        // MMIO registers cleared while holding `AES_LOCK`.
        unsafe {
            for i in 0..8 {
                core::ptr::write_volatile((AES_KEY_0_REG + i * 4) as *mut u32, 0);
            }
            for i in 0..4 {
                core::ptr::write_volatile((AES_TEXT_0_REG + i * 4) as *mut u32, 0);
            }
        }
    }

    #[cfg(target_arch = "xtensa")]
    #[inline]
    fn wait_sha_idle(busy_reg: usize) -> bool {
        let mut iter = 0u32;
        while iter < HW_BUSY_TIMEOUT {
            // SAFETY: `busy_reg` is `SHA1_BUSY_REG` or `SHA256_BUSY_REG` in ESP32 MMIO.
            if unsafe { core::ptr::read_volatile(busy_reg as *const u32) } == 0 {
                return true;
            }
            core::hint::spin_loop();
            iter += 1;
        }
        false
    }

    #[cfg(target_arch = "xtensa")]
    #[inline]
    fn clear_sha_regs() {
        // SAFETY: `SHA_TEXT_BASE` is a fixed 16-word ESP32 MMIO register array
        // cleared while holding `SHA_LOCK`.
        unsafe {
            for i in 0..16 {
                core::ptr::write_volatile((SHA_TEXT_BASE + i * 4) as *mut u32, 0);
            }
        }
    }
}

impl Default for Esp32DportAccel {
    fn default() -> Self {
        Self::new()
    }
}

impl HwCryptoAccel for Esp32DportAccel {
    #[cfg(target_arch = "xtensa")]
    fn aes128_encrypt_block(&self, key: &[u8; 16], block: &[u8; 16], out: &mut [u8; 16]) -> bool {
        let Some(_aes_guard) = AES_LOCK.try_lock_bounded(HW_LOCK_SPIN_LIMIT) else {
            return false;
        };
        if !Self::enable_dport_peri(DPORT_PERI_EN_AES) {
            return false;
        }
        // JUSTIFICATION: Driving the Classic ESP32 AES-128 block engine requires
        // volatile MMIO writes/reads across `AES_BASE..=AES_ENDIAN_REG`.
        // SAFETY: `AES_BASE` (`0x3FF0_1000..=0x3FF0_1040`) is the PAC-verified
        // ESP32 hardware AES MMIO block serialized by `AES_LOCK`; `key`, `block`,
        // and `out` are valid 16-byte arrays.
        unsafe {
            core::ptr::write_volatile(AES_MODE_REG as *mut u32, 0);
            core::ptr::write_volatile(AES_ENDIAN_REG as *mut u32, 0);
            for i in 0..4 {
                let kw = u32::from_le_bytes([
                    key[i * 4],
                    key[i * 4 + 1],
                    key[i * 4 + 2],
                    key[i * 4 + 3],
                ]);
                core::ptr::write_volatile((AES_KEY_0_REG + i * 4) as *mut u32, kw);
                let tw = u32::from_le_bytes([
                    block[i * 4],
                    block[i * 4 + 1],
                    block[i * 4 + 2],
                    block[i * 4 + 3],
                ]);
                core::ptr::write_volatile((AES_TEXT_0_REG + i * 4) as *mut u32, tw);
            }
            core::ptr::write_volatile(AES_START_REG as *mut u32, 1);
            if !Self::wait_aes_idle() {
                Self::clear_aes_regs();
                return false;
            }
            for i in 0..4 {
                let ow = core::ptr::read_volatile((AES_TEXT_0_REG + i * 4) as *const u32);
                out[i * 4..i * 4 + 4].copy_from_slice(&ow.to_le_bytes());
            }
        }
        Self::clear_aes_regs();
        true
    }

    #[cfg(target_arch = "xtensa")]
    fn sha1_digest(&self, data: &[u8], out: &mut [u8; 20]) -> bool {
        if data.is_empty() {
            return false;
        }
        let Some(_sha_guard) = SHA_LOCK.try_lock_bounded(HW_LOCK_SPIN_LIMIT) else {
            return false;
        };
        if !Self::enable_dport_peri(DPORT_PERI_EN_SHA) {
            return false;
        }
        let mut pad = ZeroizePad::new();
        let mut first = true;
        let mut offset = 0usize;
        while offset + 64 <= data.len() {
            if !Self::wait_sha_idle(SHA1_BUSY_REG) {
                Self::clear_sha_regs();
                return false;
            }
            // SAFETY: `SHA_BASE` (`0x3FF0_3000`) is the ESP32 hardware SHA
            // MMIO block serialized by `SHA_LOCK`; 16 words written per 64-byte block.
            unsafe {
                for i in 0..16 {
                    let b = offset + i * 4;
                    let w = u32::from_be_bytes([data[b], data[b + 1], data[b + 2], data[b + 3]]);
                    core::ptr::write_volatile((SHA_TEXT_BASE + i * 4) as *mut u32, w);
                }
                let ctrl = if first {
                    SHA1_START_REG
                } else {
                    SHA1_CONTINUE_REG
                };
                core::ptr::write_volatile(ctrl as *mut u32, 1);
            }
            first = false;
            offset += 64;
        }
        let rem = data.len() - offset;
        pad.0[..rem].copy_from_slice(&data[offset..]);
        pad.0[rem] = 0x80;
        let bit_len = (data.len() as u64) * 8;
        if rem >= 56 {
            if !Self::wait_sha_idle(SHA1_BUSY_REG) {
                Self::clear_sha_regs();
                return false;
            }
            // SAFETY: `SHA_BASE` is the ESP32 SHA MMIO block serialized by `SHA_LOCK`.
            unsafe {
                for i in 0..16 {
                    let w = u32::from_be_bytes([
                        pad.0[i * 4],
                        pad.0[i * 4 + 1],
                        pad.0[i * 4 + 2],
                        pad.0[i * 4 + 3],
                    ]);
                    core::ptr::write_volatile((SHA_TEXT_BASE + i * 4) as *mut u32, w);
                }
                let ctrl = if first {
                    SHA1_START_REG
                } else {
                    SHA1_CONTINUE_REG
                };
                core::ptr::write_volatile(ctrl as *mut u32, 1);
            }
            first = false;
            pad.0.fill(0);
        }
        pad.0[56..64].copy_from_slice(&bit_len.to_be_bytes());
        if !Self::wait_sha_idle(SHA1_BUSY_REG) {
            Self::clear_sha_regs();
            return false;
        }
        // SAFETY: `SHA_BASE` is the ESP32 SHA MMIO block serialized by `SHA_LOCK`.
        unsafe {
            for i in 0..16 {
                let w = u32::from_be_bytes([
                    pad.0[i * 4],
                    pad.0[i * 4 + 1],
                    pad.0[i * 4 + 2],
                    pad.0[i * 4 + 3],
                ]);
                core::ptr::write_volatile((SHA_TEXT_BASE + i * 4) as *mut u32, w);
            }
            let ctrl = if first {
                SHA1_START_REG
            } else {
                SHA1_CONTINUE_REG
            };
            core::ptr::write_volatile(ctrl as *mut u32, 1);
            if !Self::wait_sha_idle(SHA1_BUSY_REG) {
                Self::clear_sha_regs();
                return false;
            }
            core::ptr::write_volatile(SHA1_LOAD_REG as *mut u32, 1);
            if !Self::wait_sha_idle(SHA1_BUSY_REG) {
                Self::clear_sha_regs();
                return false;
            }
            for i in 0..5 {
                let w = core::ptr::read_volatile((SHA_TEXT_BASE + i * 4) as *const u32);
                out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
            }
        }
        Self::clear_sha_regs();
        true
    }

    #[cfg(target_arch = "xtensa")]
    fn sha256_digest(&self, data: &[u8], out: &mut [u8; 32]) -> bool {
        if data.is_empty() {
            return false;
        }
        let Some(_sha_guard) = SHA_LOCK.try_lock_bounded(HW_LOCK_SPIN_LIMIT) else {
            return false;
        };
        if !Self::enable_dport_peri(DPORT_PERI_EN_SHA) {
            return false;
        }
        let mut pad = ZeroizePad::new();
        let mut first = true;
        let mut offset = 0usize;
        while offset + 64 <= data.len() {
            if !Self::wait_sha_idle(SHA256_BUSY_REG) {
                Self::clear_sha_regs();
                return false;
            }
            // SAFETY: `SHA_BASE` (`0x3FF0_3000`) is the ESP32 hardware SHA
            // MMIO block serialized by `SHA_LOCK`; 16 words written per 64-byte block.
            unsafe {
                for i in 0..16 {
                    let b = offset + i * 4;
                    let w = u32::from_be_bytes([data[b], data[b + 1], data[b + 2], data[b + 3]]);
                    core::ptr::write_volatile((SHA_TEXT_BASE + i * 4) as *mut u32, w);
                }
                let ctrl = if first {
                    SHA256_START_REG
                } else {
                    SHA256_CONTINUE_REG
                };
                core::ptr::write_volatile(ctrl as *mut u32, 1);
            }
            first = false;
            offset += 64;
        }
        let rem = data.len() - offset;
        pad.0[..rem].copy_from_slice(&data[offset..]);
        pad.0[rem] = 0x80;
        let bit_len = (data.len() as u64) * 8;
        if rem >= 56 {
            if !Self::wait_sha_idle(SHA256_BUSY_REG) {
                Self::clear_sha_regs();
                return false;
            }
            // SAFETY: `SHA_BASE` is the ESP32 SHA MMIO block serialized by `SHA_LOCK`.
            unsafe {
                for i in 0..16 {
                    let w = u32::from_be_bytes([
                        pad.0[i * 4],
                        pad.0[i * 4 + 1],
                        pad.0[i * 4 + 2],
                        pad.0[i * 4 + 3],
                    ]);
                    core::ptr::write_volatile((SHA_TEXT_BASE + i * 4) as *mut u32, w);
                }
                let ctrl = if first {
                    SHA256_START_REG
                } else {
                    SHA256_CONTINUE_REG
                };
                core::ptr::write_volatile(ctrl as *mut u32, 1);
            }
            first = false;
            pad.0.fill(0);
        }
        pad.0[56..64].copy_from_slice(&bit_len.to_be_bytes());
        if !Self::wait_sha_idle(SHA256_BUSY_REG) {
            Self::clear_sha_regs();
            return false;
        }
        // SAFETY: `SHA_BASE` is the ESP32 SHA MMIO block serialized by `SHA_LOCK`.
        unsafe {
            for i in 0..16 {
                let w = u32::from_be_bytes([
                    pad.0[i * 4],
                    pad.0[i * 4 + 1],
                    pad.0[i * 4 + 2],
                    pad.0[i * 4 + 3],
                ]);
                core::ptr::write_volatile((SHA_TEXT_BASE + i * 4) as *mut u32, w);
            }
            let ctrl = if first {
                SHA256_START_REG
            } else {
                SHA256_CONTINUE_REG
            };
            core::ptr::write_volatile(ctrl as *mut u32, 1);
            if !Self::wait_sha_idle(SHA256_BUSY_REG) {
                Self::clear_sha_regs();
                return false;
            }
            core::ptr::write_volatile(SHA256_LOAD_REG as *mut u32, 1);
            if !Self::wait_sha_idle(SHA256_BUSY_REG) {
                Self::clear_sha_regs();
                return false;
            }
            for i in 0..8 {
                let w = core::ptr::read_volatile((SHA_TEXT_BASE + i * 4) as *const u32);
                out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
            }
        }
        Self::clear_sha_regs();
        true
    }
}

static DEFAULT_ACCEL: Esp32DportAccel = Esp32DportAccel::new();
static REGISTERED_ACCEL: HwSpinMutex<Option<&'static dyn HwCryptoAccel>> = HwSpinMutex::new(None);

/// Registers a `'static` hardware crypto accelerator hook.
pub fn register_hw_accel(accel: &'static dyn HwCryptoAccel) {
    let mut slot = REGISTERED_ACCEL.lock();
    *slot = Some(accel);
}

/// Clears any custom hardware crypto accelerator hook, restoring the default.
pub fn clear_hw_accel() {
    let mut slot = REGISTERED_ACCEL.lock();
    *slot = None;
}

fn active_accel() -> Option<&'static dyn HwCryptoAccel> {
    let slot = REGISTERED_ACCEL.try_lock_bounded(HW_LOCK_SPIN_LIMIT)?;
    Some((*slot).unwrap_or(&DEFAULT_ACCEL))
}

/// Attempts AES-128 block encryption via the active hardware hook, returning
/// `true` if offloaded or `false` if software fallback should be used.
#[must_use]
pub fn try_hw_aes128_encrypt_block(key: &[u8; 16], block: &[u8; 16], out: &mut [u8; 16]) -> bool {
    let Some(accel) = active_accel() else {
        return false;
    };
    accel.aes128_encrypt_block(key, block, out)
}

/// Attempts SHA-1 digest via the active hardware hook, returning
/// `true` if offloaded or `false` if software fallback should be used.
#[must_use]
pub fn try_hw_sha1_digest(data: &[u8], out: &mut [u8; 20]) -> bool {
    let Some(accel) = active_accel() else {
        return false;
    };
    accel.sha1_digest(data, out)
}

/// Attempts SHA-256 digest via the active hardware hook, returning
/// `true` if offloaded or `false` if software fallback should be used.
#[must_use]
pub fn try_hw_sha256_digest(data: &[u8], out: &mut [u8; 32]) -> bool {
    let Some(accel) = active_accel() else {
        return false;
    };
    accel.sha256_digest(data, out)
}

/// Dispatches AES-128 block encryption through `accel` when available, falling
/// back to pure-Rust [`crate::crypto::aes::Aes128Key`].
pub fn aes128_encrypt_block_with_accel(
    accel: &dyn HwCryptoAccel,
    key: &[u8; 16],
    block: &[u8; 16],
    out: &mut [u8; 16],
) {
    if !accel.aes128_encrypt_block(key, block, out) {
        let cipher = crate::crypto::aes::Aes128Key::new(key);
        cipher.encrypt_block(block, out);
    }
}

/// Dispatches SHA-256 digest through `accel` when available, falling back to
/// pure-Rust [`crate::crypto::hash::sha256`].
#[must_use]
pub fn sha256_with_accel(accel: &dyn HwCryptoAccel, data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    if !accel.sha256_digest(data, &mut out) {
        out = crate::crypto::hash::sha256(data);
    }
    out
}

/// Dispatches SHA-1 digest through `accel` when available, falling back to
/// pure-Rust [`crate::crypto::hash::sha1`].
#[must_use]
pub fn sha1_with_accel(accel: &dyn HwCryptoAccel, data: &[u8]) -> [u8; 20] {
    let mut out = [0u8; 20];
    if !accel.sha1_digest(data, &mut out) {
        out = crate::crypto::hash::sha1(data);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn test_dport_register_constants_and_host_fallback() {
        assert_eq!(DPORT_BASE, 0x3FF0_0000);
        assert_eq!(DPORT_PERI_CLK_EN_REG, 0x3FF0_001C);
        assert_eq!(DPORT_PERI_RST_EN_REG, 0x3FF0_0020);
        assert_eq!(DPORT_PERI_EN_AES, 1 << 0);
        assert_eq!(DPORT_PERI_EN_SHA, 1 << 1);

        assert_eq!(AES_BASE, 0x3FF0_1000);
        assert_eq!(AES_START_REG, 0x3FF0_1000);
        assert_eq!(AES_IDLE_REG, 0x3FF0_1004);
        assert_eq!(AES_MODE_REG, 0x3FF0_1008);
        assert_eq!(AES_KEY_0_REG, 0x3FF0_1010);
        assert_eq!(AES_TEXT_0_REG, 0x3FF0_1030);
        assert_eq!(AES_ENDIAN_REG, 0x3FF0_1040);

        assert_eq!(SHA_BASE, 0x3FF0_3000);
        assert_eq!(SHA_TEXT_BASE, 0x3FF0_3000);
        assert_eq!(SHA1_START_REG, 0x3FF0_3080);
        assert_eq!(SHA1_CONTINUE_REG, 0x3FF0_3084);
        assert_eq!(SHA1_LOAD_REG, 0x3FF0_3088);
        assert_eq!(SHA1_BUSY_REG, 0x3FF0_308C);
        assert_eq!(SHA256_START_REG, 0x3FF0_3090);
        assert_eq!(SHA256_CONTINUE_REG, 0x3FF0_3094);
        assert_eq!(SHA256_LOAD_REG, 0x3FF0_3098);
        assert_eq!(SHA256_BUSY_REG, 0x3FF0_309C);

        let accel = Esp32DportAccel::new();
        let key = [0x2Bu8; 16];
        let block = [0x11u8; 16];
        let mut out = [0u8; 16];
        // On host, Esp32DportAccel returns false and wrapper falls back to SW.
        assert!(!accel.aes128_encrypt_block(&key, &block, &mut out));
        aes128_encrypt_block_with_accel(&accel, &key, &block, &mut out);
        let mut sw_out = [0u8; 16];
        crate::crypto::aes::Aes128Key::new(&key).encrypt_block(&block, &mut sw_out);
        assert_eq!(out, sw_out);

        let digest = sha256_with_accel(&accel, b"esp32-hw-accel");
        assert_eq!(digest, crate::crypto::hash::sha256(b"esp32-hw-accel"));

        let sha1_dig = sha1_with_accel(&accel, b"esp32-hw-accel");
        assert_eq!(sha1_dig, crate::crypto::hash::sha1(b"esp32-hw-accel"));
    }

    #[test]
    fn test_custom_accel_hook_dispatch() {
        struct CountingMockAccel {
            aes_calls: AtomicUsize,
            sha256_calls: AtomicUsize,
        }
        impl HwCryptoAccel for CountingMockAccel {
            fn aes128_encrypt_block(
                &self,
                _key: &[u8; 16],
                _block: &[u8; 16],
                out: &mut [u8; 16],
            ) -> bool {
                let _ = self.aes_calls.fetch_add(1, Ordering::Relaxed);
                out.fill(0xA5);
                true
            }
            fn sha256_digest(&self, _data: &[u8], out: &mut [u8; 32]) -> bool {
                let _ = self.sha256_calls.fetch_add(1, Ordering::Relaxed);
                out.fill(0x5A);
                true
            }
        }

        let mock = CountingMockAccel {
            aes_calls: AtomicUsize::new(0),
            sha256_calls: AtomicUsize::new(0),
        };
        let mut out = [0u8; 16];
        aes128_encrypt_block_with_accel(&mock, &[0u8; 16], &[0u8; 16], &mut out);
        assert_eq!(out, [0xA5; 16]);
        assert_eq!(mock.aes_calls.load(Ordering::Relaxed), 1);

        let d = sha256_with_accel(&mock, b"sae-eap-tls");
        assert_eq!(d, [0x5A; 32]);
        assert_eq!(mock.sha256_calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn test_register_hw_accel_dispatches_all_ops_and_clear_restores_default() {
        struct GlobalMockAccel {
            aes_calls: AtomicUsize,
            sha1_calls: AtomicUsize,
            sha256_calls: AtomicUsize,
        }
        impl HwCryptoAccel for GlobalMockAccel {
            fn aes128_encrypt_block(
                &self,
                _key: &[u8; 16],
                _block: &[u8; 16],
                out: &mut [u8; 16],
            ) -> bool {
                let _ = self.aes_calls.fetch_add(1, Ordering::Relaxed);
                out.fill(0x3C);
                true
            }
            fn sha1_digest(&self, _data: &[u8], out: &mut [u8; 20]) -> bool {
                let _ = self.sha1_calls.fetch_add(1, Ordering::Relaxed);
                out.fill(0x7E);
                true
            }
            fn sha256_digest(&self, _data: &[u8], out: &mut [u8; 32]) -> bool {
                let _ = self.sha256_calls.fetch_add(1, Ordering::Relaxed);
                out.fill(0xC3);
                true
            }
        }

        static GLOBAL_MOCK: GlobalMockAccel = GlobalMockAccel {
            aes_calls: AtomicUsize::new(0),
            sha1_calls: AtomicUsize::new(0),
            sha256_calls: AtomicUsize::new(0),
        };

        register_hw_accel(&GLOBAL_MOCK);

        let mut aes_out = [0u8; 16];
        assert!(try_hw_aes128_encrypt_block(
            &[0u8; 16],
            &[0u8; 16],
            &mut aes_out
        ));
        assert_eq!(aes_out, [0x3C; 16]);
        assert_eq!(GLOBAL_MOCK.aes_calls.load(Ordering::Relaxed), 1);

        let mut sha1_out = [0u8; 20];
        assert!(try_hw_sha1_digest(b"abc", &mut sha1_out));
        assert_eq!(sha1_out, [0x7E; 20]);
        assert_eq!(GLOBAL_MOCK.sha1_calls.load(Ordering::Relaxed), 1);

        let mut sha256_out = [0u8; 32];
        assert!(try_hw_sha256_digest(b"abc", &mut sha256_out));
        assert_eq!(sha256_out, [0xC3; 32]);
        assert_eq!(GLOBAL_MOCK.sha256_calls.load(Ordering::Relaxed), 1);

        clear_hw_accel();
        assert!(!try_hw_aes128_encrypt_block(
            &[0u8; 16],
            &[0u8; 16],
            &mut aes_out
        ));
        assert!(!try_hw_sha1_digest(b"abc", &mut sha1_out));
        assert!(!try_hw_sha256_digest(b"abc", &mut sha256_out));
    }

    #[test]
    fn test_hw_spin_mutex_bounds_and_mutual_exclusion() {
        let mtx = HwSpinMutex::new(0usize);
        let guard = mtx.try_lock_bounded(10).expect("initial lock succeeds");
        assert!(mtx.try_lock_bounded(5).is_none());
        drop(guard);

        let mut guard2 = mtx.try_lock_bounded(10).expect("re-lock succeeds");
        *guard2 = 42;
        assert_eq!(*guard2, 42);
    }
}
