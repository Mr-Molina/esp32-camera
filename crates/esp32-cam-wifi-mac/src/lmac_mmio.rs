//! Low-level MAC (LMAC) MMIO driver, register sequencing, and bus abstraction.
//!
//! Provides the [`WifiMmioBus`] trait, [`HardwareWifiMmioBus`] for direct
//! Xtensa/ESP32 MMIO operations, [`MockWifiMmioBus`] for testing without
//! hardware, and [`LmacHal`] implementing reverse-engineered LMAC hardware
//! initialization, BSSID filtering, interrupt handling, conditioned hardware
//! RNG, and TX sequencing.

use crate::amsdu_frag::WifiProtocolMode;
use crate::dma_ring::DmaRingError;
use crate::dma_ring::WifiTxSlot;
use crate::regs;
use crate::regs::WifiPhyRate;
use crate::tx_adapt::TxAccess;
use core::fmt;
#[cfg(target_has_atomic = "32")]
use core::sync::atomic::AtomicBool;
use core::sync::atomic::Ordering;
#[cfg(not(target_has_atomic = "32"))]
use portable_atomic::AtomicBool;

/// Maximum permitted TX poll iterations in [`LmacHal::submit_and_poll_tx`].
pub const MAX_TX_POLLS: u32 = 1_000_000;

/// Maximum TX active drain poll iterations on abort/deinit (`2_000 * 1 us = 2 ms`).
#[cfg(not(miri))]
const MAX_TX_DRAIN_POLLS: u32 = 2_000;
/// Reduced poll bound exclusively under Miri (`cfg(miri)`, stays `> 300` for unit tests).
#[cfg(miri)]
const MAX_TX_DRAIN_POLLS: u32 = 320;

/// Maximum post-reset TX active drain poll iterations on abort/deinit (`1_000 * 1 us = 1 ms`).
#[cfg(not(miri))]
const MAX_POST_RESET_POLLS: u32 = 1_000;
/// Reduced poll bound exclusively under Miri (`cfg(miri)`, stays `> 50` for unit tests).
#[cfg(miri)]
const MAX_POST_RESET_POLLS: u32 = 64;

/// Maximum poll iterations waiting for `RX_CTRL_BIT_RELOAD` to self-clear.
#[cfg(not(miri))]
const MAX_RX_RELOAD_POLLS: u32 = 10_000;
/// Reduced poll bound exclusively under Miri (`cfg(miri)`).
#[cfg(miri)]
const MAX_RX_RELOAD_POLLS: u32 = 64;

/// Maximum poll iterations waiting for `RX_CTRL_BIT_RELOAD` while holding
/// `MMIO_RMW_LOCK` (matches `irq.rs::ISR_MAX_RX_RELOAD_POLLS`).
#[cfg(not(miri))]
const MAX_RX_RELOAD_POLLS_LOCKED: u32 = 256;
/// Reduced locked poll bound exclusively under Miri (`cfg(miri)`).
#[cfg(miri)]
const MAX_RX_RELOAD_POLLS_LOCKED: u32 = 64;

/// Maximum poll iterations in [`LmacHal::send_raw_80211_frame`].
#[cfg(not(miri))]
const RAW_TX_POLL_LIMIT: u32 = 50_000;
/// Reduced poll bound exclusively under Miri (`cfg(miri)`).
#[cfg(miri)]
const RAW_TX_POLL_LIMIT: u32 = 64;

/// Singleton acquisition guard for [`HardwareWifiMmioBus::take`].
static HW_BUS_TAKEN: AtomicBool = AtomicBool::new(false);

/// Errors returned by LMAC hardware operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LmacError {
    /// MAC reset timed out waiting for register 0x3D24 bit 0 ready signal.
    MacResetTimeout,
    /// Transmission payload length was zero or out of bounds (`1..=1600` for
    /// single MPDUs and chained A-MPDU `first_mpdu_len`, `1..=4088` for
    /// single-descriptor A-MPDU bursts, and `first_psdu_len + 1..=u16::MAX` for
    /// chained `total_ampdu_len`).
    InvalidPayloadLength,
    /// Hardware transmission error status was asserted.
    TxHardwareError,
    /// Hardware transmission completed but peer ACK was not received.
    TxAckFailed(u32),
    /// Transmission poll loop exceeded maximum iterations without completion.
    TxTimeout,
    /// TX slot or hardware transmitter is busy with an in-flight transmission.
    TxBusy,
    /// Hardware TX abort failed to drain `TX_ACTIVE == 0` even after pulsing
    /// the `MAC_INIT_REG_3C58` abort reset; DMA may still hold the TX buffer.
    TxDrainFailed,
    /// DMA descriptor address is null, misaligned, or outside ESP32 DRAM.
    InvalidDmaAddress,
    /// Requested poll limit is zero or exceeds [`MAX_TX_POLLS`].
    InvalidPollCount,
    /// Requested PHY rate is unconfirmed/unsupported (e.g., provisional SGI).
    UnsupportedRate,
    /// Hardware RNG was queried before RF/MAC entropy source initialization.
    RngNotReady,
    /// Hardware RNG failed stuck-at repetition health checks.
    RngHealthCheckFailed,
    /// eFuse factory MAC failed CRC-8 or unicast/non-zero validation.
    InvalidEfuseMac,
    /// Invalid parameter supplied to an LMAC operation (e.g., key slot or interface ID out of range).
    InvalidParam,
}

impl fmt::Display for LmacError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MacResetTimeout => f.write_str("MAC reset timed out waiting for 3D24 ready bit"),
            Self::InvalidPayloadLength => {
                f.write_str("invalid TX payload length (must be 1..=1600)")
            }
            Self::TxHardwareError => f.write_str("hardware error during transmission"),
            Self::TxAckFailed(status) => {
                write!(f, "transmission ACK failed with status code {status}")
            }
            Self::TxTimeout => f.write_str("transmission timed out waiting for completion"),
            Self::TxBusy => f.write_str("TX slot or hardware transmitter is busy"),
            Self::TxDrainFailed => {
                f.write_str("hardware TX remained active after abort and MAC reset pulse")
            }
            Self::InvalidDmaAddress => {
                f.write_str("invalid DMA descriptor address (alignment or DRAM window)")
            }
            Self::InvalidPollCount => {
                write!(f, "invalid TX poll count (must be 1..={MAX_TX_POLLS})")
            }
            Self::UnsupportedRate => {
                f.write_str("unsupported PHY transmission rate (provisional SGI disabled)")
            }
            Self::RngNotReady => f.write_str("hardware RNG queried before MAC/RF initialization"),
            Self::RngHealthCheckFailed => f.write_str("hardware RNG stuck-at health check failed"),
            Self::InvalidEfuseMac => {
                f.write_str("eFuse factory MAC failed CRC-8 or unicast validation")
            }
            Self::InvalidParam => f.write_str("invalid LMAC parameter"),
        }
    }
}

// DEVIATION R5-1: File-wide assertion ratio in lmac_mmio.rs is below 2.0 under S-5, and ensure_lmac is the assertion helper itself. Approved by Jose Molina on 2026-12-14.
fn ensure_lmac(condition: bool, error: LmacError) -> Result<(), LmacError> {
    if condition {
        Ok(())
    } else {
        Err(error)
    }
}

/// Hardware / software encryption mode programmed into `TX_PLCP1_REG[24:17]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxCrypto {
    /// Unprotected frame (crypto bits `24:17` cleared).
    None,
    /// Software-encrypted MPDU bypassing hardware TX CCMP engine (`0xC0 << 17`).
    SoftwareBypass,
    /// Hardware CCMP encryption using MAC key table slot (`0..25`).
    Hardware {
        /// Key table slot index (`0..25`).
        key_slot: u8,
    },
}

/// Parameters controlling PHY rate, NAV duration, ACK wait, and crypto mode
/// for [`LmacHal::submit_and_poll_tx_with_crypto`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxSubmitCfg {
    /// Target PHY transmission rate.
    pub rate: WifiPhyRate,
    /// 802.11 NAV duration in microseconds: SIFS plus the response frame
    /// ([`crate::rate_ctrl::response_duration_us`]), or 0 without a response.
    pub dur_us: u16,
    /// Whether hardware waits for an 802.11 ACK after transmission.
    pub wait_ack: bool,
    /// Hardware / software encryption mode programmed into `TX_PLCP1_REG[24:17]`.
    pub tx_crypto: TxCrypto,
}

/// Builds a validated `TX_PLCP1_REG` (`0x3FF7_4258`) configuration word.
///
/// Validates that `mpdu_len + 4` (802.11 FCS) fits in `TX_PLCP1_LEN_MASK`,
/// `key_slot < KEY_SLOT_COUNT` (`25`), and `interface_id <= 3`.
// DEVIATION R5-1: File-wide assertion ratio in lmac_mmio.rs is below 2.0 and S-5 forbids modifying untouched functions; build_tx_plcp1 validates mpdu_len, interface_id, and key_slot with Err returns. Approved by Jose Molina on 2026-12-14.
// DEVIATION R6-4: Public visibility retained to preserve esp32-cam-wifi-mac public crate API. Approved by Jose Molina on 2026-12-14.
pub fn build_tx_plcp1(
    mpdu_len: usize,
    rate: WifiPhyRate,
    tx_crypto: TxCrypto,
    interface_id: u8,
    bandwidth: bool,
) -> Result<u32, LmacError> {
    if mpdu_len == 0 {
        return Err(LmacError::InvalidPayloadLength);
    }
    let psdu_len = mpdu_len
        .checked_add(4)
        .filter(|&n| n <= regs::TX_PLCP1_LEN_MASK as usize)
        .ok_or(LmacError::InvalidPayloadLength)? as u32;

    if interface_id > 3 {
        return Err(LmacError::InvalidParam);
    }

    let crypto_bits = match tx_crypto {
        TxCrypto::None => 0,
        TxCrypto::SoftwareBypass => regs::TX_PLCP1_SW_CRYPTO_BYPASS_BITS,
        TxCrypto::Hardware { key_slot } => {
            if usize::from(key_slot) >= regs::KEY_SLOT_COUNT {
                return Err(LmacError::InvalidParam);
            }
            let crypto_vif_bits = (u32::from(interface_id) << regs::TX_PLCP1_CRYPTO_VIF_SHIFT)
                & regs::TX_PLCP1_CRYPTO_VIF_MASK;
            ((u32::from(key_slot) << regs::TX_PLCP1_KEY_SLOT_SHIFT) & regs::TX_PLCP1_KEY_SLOT_MASK)
                | crypto_vif_bits
        }
    };

    let rate_bits =
        (u32::from(rate.hw_code()) << regs::TX_PLCP1_RATE_SHIFT) & regs::TX_PLCP1_RATE_MASK;
    let ht_bit = if rate.is_ht() {
        regs::TX_PLCP1_IS_HT
    } else {
        0
    };
    let bw_bit = if bandwidth {
        regs::TX_PLCP1_BANDWIDTH_BIT
    } else {
        0
    };
    let iface_bits =
        (u32::from(interface_id) << regs::TX_PLCP1_INTERFACE_SHIFT) & regs::TX_PLCP1_INTERFACE_MASK;

    Ok((psdu_len & regs::TX_PLCP1_LEN_MASK)
        | rate_bits
        | crypto_bits
        | ht_bit
        | bw_bit
        | iface_bits)
}

/// Infers the legacy default [`TxCrypto`] mode from an MPDU's `FC[1]` Protected flag.
#[inline]
#[must_use]
pub(crate) const fn default_tx_crypto(mpdu: &[u8]) -> TxCrypto {
    if mpdu.len() >= 2 && (mpdu[1] & 0x40) != 0 {
        TxCrypto::SoftwareBypass
    } else {
        TxCrypto::None
    }
}

/// Espressif OUI (`18:FE:34`) for vendor-specific ESP-NOW Action frames (`GAP-20`).
pub const ESPNOW_OUI: [u8; 3] = [0x18, 0xFE, 0x34];

/// IEEE 802.11 Vendor-Specific Action frame category (`127`) (`GAP-20`).
pub const ACTION_CATEGORY_VENDOR_SPECIFIC: u8 = 127;

/// Builds an IEEE 802.11 Vendor-Specific Action frame carrying an ESP-NOW payload (`GAP-20`).
///
/// Writes a 24-byte 802.11 Management Action header (`FC = 0x00D0`, `Addr1 = peer`,
/// `Addr2 = src`, `Addr3 = FF:FF:FF:FF:FF:FF`), category `127`, Espressif OUI
/// `[0x18, 0xFE, 0x34]`, and `payload` into `out`, returning the total MPDU length.
pub fn build_espnow_action_frame(
    out: &mut [u8],
    peer: [u8; 6],
    src: [u8; 6],
    payload: &[u8],
    seq: u16,
) -> Result<usize, LmacError> {
    const HDR_LEN: usize = 24 + 1 + 3;
    let total_len = HDR_LEN
        .checked_add(payload.len())
        .filter(|&n| n <= 1600)
        .ok_or(LmacError::InvalidPayloadLength)?;
    if out.len() < total_len {
        return Err(LmacError::InvalidPayloadLength);
    }

    // Frame Control: Type=0 (Mgmt), Subtype=13 (Action) -> 0x00D0.
    out[0] = 0xD0;
    out[1] = 0x00;
    out[2] = 0x00;
    out[3] = 0x00;
    out[4..10].copy_from_slice(&peer);
    out[10..16].copy_from_slice(&src);
    out[16..22].copy_from_slice(&[0xFF; 6]);
    out[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());

    out[24] = ACTION_CATEGORY_VENDOR_SPECIFIC;
    out[25..28].copy_from_slice(&ESPNOW_OUI);
    out[28..total_len].copy_from_slice(payload);

    Ok(total_len)
}

/// Parses an IEEE 802.11 Vendor-Specific ESP-NOW Action frame MPDU (`GAP-20`).
///
/// Verifies Management Action frame control (`0xD0`, unprotected), category `127`,
/// and Espressif OUI `[0x18, 0xFE, 0x34]`, returning the trailing payload slice.
#[must_use]
pub fn parse_espnow_action_frame(mpdu: &[u8]) -> Option<&[u8]> {
    const HDR_LEN: usize = 24 + 1 + 3;
    if mpdu.len() < HDR_LEN {
        return None;
    }
    if mpdu[0] != 0xD0 || (mpdu[1] & 0x40) != 0 {
        return None;
    }
    if mpdu[24] != ACTION_CATEGORY_VENDOR_SPECIFIC {
        return None;
    }
    if mpdu[25..28] != ESPNOW_OUI {
        return None;
    }
    Some(&mpdu[HDR_LEN..])
}

/// Decoded status flags from MAC interrupt status register.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LmacIrqEvents {
    /// One or more RX DMA descriptors completed and frame is available.
    pub rx_ready: bool,
    /// Frame transmission completed.
    pub tx_done: bool,
    /// Transmission collision detected.
    pub tx_collision: bool,
    /// Transmission watchdog timeout occurred.
    pub tx_timeout: bool,
    /// Wi-Fi MAC panic watchdog interrupt asserted.
    pub panic_wdt: bool,
    /// Raw interrupt status bits not decoded/cleared by this driver.
    pub raw_unhandled: u32,
}

/// Result of a single non-blocking TX hardware status check via
/// [`LmacHal::poll_tx_once`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxPollStatus {
    /// Transmission is still pending in hardware (`TX_DONE == 0`, `TX_ERR == 0`).
    Pending,
    /// Transmission completed with ACK status `0`.
    Completed,
    /// Hardware TX timeout fired and TX DMA was aborted and drained cleanly.
    Timeout,
    /// Transmission failed with a typed LMAC error.
    Error(LmacError),
}

/// Abstract bus interface for reading and writing Wi-Fi MAC MMIO registers.
pub trait WifiMmioBus {
    /// Reads a 32-bit register from the given MMIO address.
    fn read_reg(&self, addr: u32) -> u32;

    /// Writes a 32-bit value to the given MMIO address.
    fn write_reg(&mut self, addr: u32, val: u32);

    /// Delays execution for approximately `us` microseconds.
    fn delay_us(&mut self, us: u32);

    /// Issues a hardware memory write barrier / fence.
    fn mem_barrier(&mut self);
}

/// Direct hardware MMIO bus implementation parameterized by silicon target `C`.
///
/// Intentionally neither `Copy`, `Clone`, nor `Default`, and enforces `C`'s
/// 4-byte aligned Wi-Fi/eFuse/clock MMIO allowlist on every register access so
/// safe Rust cannot dereference arbitrary addresses.
#[derive(Debug)]
pub struct HardwareWifiMmioBus<C: crate::hal::ChipLmacHal = crate::hal::Esp32Chip> {
    _chip: core::marker::PhantomData<C>,
}

impl HardwareWifiMmioBus<crate::hal::Esp32Chip> {
    /// Creates a new direct [`HardwareWifiMmioBus`] for [`Esp32Chip`](crate::hal::Esp32Chip)
    /// `const` static singleton placement; prefer [`Self::take`] at runtime.
    ///
    /// # Safety
    ///
    /// Caller MUST guarantee that at most one [`HardwareWifiMmioBus`] instance
    /// exists across the entire program (and never mix with [`Self::take`]),
    /// preventing aliased unsynchronized MMIO register access (`M-016`).
    // JUSTIFICATION: `const fn` static singleton construction cannot touch the
    // runtime `HW_BUS_TAKEN` atomic; `unsafe` enforces singleton uniqueness.
    #[allow(clippy::new_without_default)]
    #[inline]
    #[must_use]
    pub const unsafe fn new() -> Self {
        // JUSTIFICATION: Delegate to chip-parameterized singleton constructor.
        // SAFETY: Forwarded from caller's singleton uniqueness contract.
        unsafe { Self::new_for_chip() }
    }

    /// Acquires the singleton [`HardwareWifiMmioBus`] handle once at runtime.
    #[must_use]
    pub fn take() -> Option<Self> {
        Self::take_for_chip()
    }
}

impl<C: crate::hal::ChipLmacHal> HardwareWifiMmioBus<C> {
    /// Creates a new direct [`HardwareWifiMmioBus`] for chip backend `C` in
    /// `const` static singleton storage; prefer [`Self::take_for_chip`] at runtime.
    ///
    /// # Safety
    ///
    /// Caller MUST guarantee that at most one [`HardwareWifiMmioBus`] instance
    /// exists across the entire program (and never mix with [`Self::take_for_chip`]).
    #[inline]
    #[must_use]
    pub const unsafe fn new_for_chip() -> Self {
        Self {
            _chip: core::marker::PhantomData,
        }
    }

    /// Acquires the singleton [`HardwareWifiMmioBus`] handle for chip `C` once at runtime.
    #[must_use]
    pub fn take_for_chip() -> Option<Self> {
        HW_BUS_TAKEN
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|_| Self {
                _chip: core::marker::PhantomData,
            })
    }

    /// Returns `true` if `addr` is permitted for MMIO reads on chip `C`.
    #[inline]
    #[must_use]
    pub fn is_valid_read_addr(addr: u32) -> bool {
        C::is_valid_mmio_read_addr(addr)
    }

    /// Returns `true` if `addr` is permitted for MMIO writes on chip `C`.
    #[inline]
    #[must_use]
    pub fn is_valid_write_addr(addr: u32) -> bool {
        C::is_valid_mmio_write_addr(addr)
    }

    /// Returns the count of out-of-allowlist MMIO read attempts dropped by [`HardwareWifiMmioBus`].
    #[inline]
    #[must_use]
    pub fn rejected_read_count() -> u32 {
        REJECTED_MMIO_READS.load(Ordering::Relaxed)
    }

    /// Returns the count of out-of-allowlist MMIO write attempts dropped by [`HardwareWifiMmioBus`].
    #[inline]
    #[must_use]
    pub fn rejected_write_count() -> u32 {
        REJECTED_MMIO_WRITES.load(Ordering::Relaxed)
    }

    /// Returns the most recent out-of-allowlist MMIO read address dropped, or `0`.
    #[inline]
    #[must_use]
    pub fn last_rejected_read_addr() -> u32 {
        LAST_REJECTED_MMIO_READ_ADDR.load(Ordering::Relaxed)
    }

    /// Returns the most recent out-of-allowlist MMIO write address dropped, or `0`.
    #[inline]
    #[must_use]
    pub fn last_rejected_write_addr() -> u32 {
        LAST_REJECTED_MMIO_WRITE_ADDR.load(Ordering::Relaxed)
    }

    /// Resets the recorded out-of-allowlist MMIO diagnostic counters.
    #[inline]
    pub fn reset_rejected_mmio_stats() {
        REJECTED_MMIO_READS.store(0, Ordering::Relaxed);
        REJECTED_MMIO_WRITES.store(0, Ordering::Relaxed);
        LAST_REJECTED_MMIO_READ_ADDR.store(0, Ordering::Relaxed);
        LAST_REJECTED_MMIO_WRITE_ADDR.store(0, Ordering::Relaxed);
    }
}

static REJECTED_MMIO_READS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static REJECTED_MMIO_WRITES: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static LAST_REJECTED_MMIO_READ_ADDR: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);
static LAST_REJECTED_MMIO_WRITE_ADDR: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);

#[cfg(target_arch = "xtensa")]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
#[inline]
fn xtensa_read_ccount() -> u32 {
    let val: u32;
    // JUSTIFICATION: Reading Xtensa CCOUNT provides a non-elidable hardware
    // cycle counter for calibrated microsecond delays.
    // SAFETY: `rsr.ccount` only reads the processor cycle counter register.
    unsafe {
        core::arch::asm!(
            "rsr.ccount {0}",
            out(reg) val,
            options(nomem, nostack, preserves_flags)
        );
    }
    val
}

#[cfg(target_arch = "riscv32")]
#[inline]
fn riscv_read_mcycle() -> u32 {
    let val: u32;
    // JUSTIFICATION: Reading RISC-V `mcycle` CSR provides a monotonic hardware
    // cycle counter for calibrated microsecond delays.
    // SAFETY: `csrr` reads `mcycle` without memory or flag side effects.
    unsafe {
        core::arch::asm!(
            "csrr {0}, mcycle",
            out(reg) val,
            options(nomem, nostack, preserves_flags)
        );
    }
    val
}

impl<C: crate::hal::ChipLmacHal> WifiMmioBus for HardwareWifiMmioBus<C> {
    #[inline]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    fn read_reg(&self, addr: u32) -> u32 {
        if !C::is_valid_mmio_read_addr(addr) {
            let _ = REJECTED_MMIO_READS.fetch_add(1, Ordering::Relaxed);
            LAST_REJECTED_MMIO_READ_ADDR.store(addr, Ordering::Relaxed);
            return 0;
        }
        #[cfg(target_os = "none")]
        {
            #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
            {
                // JUSTIFICATION: Hardware MMIO register access needs volatile read.
                // SAFETY: `addr` passed `C::is_valid_mmio_read_addr` confirming
                // 4-byte alignment and membership in chip `C` Wi-Fi/eFuse/clock MMIO.
                unsafe { core::ptr::read_volatile(addr as *const u32) }
            }
            #[cfg(not(any(target_arch = "xtensa", target_arch = "riscv32")))]
            {
                compile_error!(
                    "HardwareWifiMmioBus requires xtensa or riscv32 on target_os = \"none\""
                );
            }
        }
        #[cfg(not(target_os = "none"))]
        {
            let _ = addr;
            0
        }
    }

    #[inline]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    fn write_reg(&mut self, addr: u32, val: u32) {
        if !C::is_valid_mmio_write_addr(addr) {
            let _ = REJECTED_MMIO_WRITES.fetch_add(1, Ordering::Relaxed);
            LAST_REJECTED_MMIO_WRITE_ADDR.store(addr, Ordering::Relaxed);
            return;
        }
        #[cfg(target_os = "none")]
        {
            #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
            {
                // JUSTIFICATION: Hardware MMIO register access needs volatile write.
                // SAFETY: `addr` passed `C::is_valid_mmio_write_addr` confirming
                // 4-byte alignment and membership in writable chip `C` Wi-Fi MMIO.
                unsafe { core::ptr::write_volatile(addr as *mut u32, val) }
            }
            #[cfg(not(any(target_arch = "xtensa", target_arch = "riscv32")))]
            {
                compile_error!(
                    "HardwareWifiMmioBus requires xtensa or riscv32 on target_os = \"none\""
                );
            }
        }
        #[cfg(not(target_os = "none"))]
        {
            let _ = (addr, val);
        }
    }

    #[inline]
    fn delay_us(&mut self, us: u32) {
        #[cfg(target_arch = "xtensa")]
        {
            const CYCLES_PER_US: u32 = 240;
            let mut remaining = us;
            while remaining > 0 {
                // Chunk to <= 1_000_000 us (< 2^31 cycles at 240 MHz) to avoid
                // u32 CCOUNT wraparound ambiguity.
                let chunk_us = remaining.min(1_000_000);
                let target_cycles = chunk_us.saturating_mul(CYCLES_PER_US);
                let start = xtensa_read_ccount();
                while xtensa_read_ccount().wrapping_sub(start) < target_cycles {
                    // Volatile CCOUNT read cannot be elided by LLVM.
                }
                remaining -= chunk_us;
            }
        }
        #[cfg(target_arch = "riscv32")]
        {
            const CYCLES_PER_US: u32 = 160;
            let mut remaining = us;
            while remaining > 0 {
                // Chunk to <= 1_000_000 us (< 2^31 cycles at 160 MHz) to avoid
                // u32 mcycle wraparound ambiguity without capping total delay.
                let chunk_us = remaining.min(1_000_000);
                let target_cycles = chunk_us.saturating_mul(CYCLES_PER_US);
                let start = riscv_read_mcycle();
                while riscv_read_mcycle().wrapping_sub(start) < target_cycles {
                    // Volatile mcycle read cannot be elided by LLVM.
                }
                remaining -= chunk_us;
            }
        }
        #[cfg(not(any(target_arch = "xtensa", target_arch = "riscv32")))]
        {
            let mut spins = us.min(1000).saturating_mul(16);
            while spins > 0 {
                spins = core::hint::black_box(spins - 1);
            }
        }
    }

    #[inline]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    fn mem_barrier(&mut self) {
        #[cfg(target_arch = "xtensa")]
        {
            // JUSTIFICATION: Xtensa bus ordering requires `memw` barrier.
            // SAFETY: `memw` drains write buffers and has no memory operand.
            unsafe {
                core::arch::asm!("memw", options(nostack, preserves_flags));
            }
        }
        #[cfg(target_arch = "riscv32")]
        {
            crate::hal::riscv_memory_fence();
        }
        #[cfg(not(any(target_arch = "xtensa", target_arch = "riscv32")))]
        {
            core::sync::atomic::fence(Ordering::SeqCst);
        }
    }
}

/// Mock MMIO bus for testing LMAC register sequences without hardware.
///
/// Stores up to 512 unique 32-bit register addresses and their values, enforces
/// MMIO alignment/allowlist parity, emulates W1C status clearing and
/// trigger-gated TX completion, and records barrier/delay telemetry.
/// Fully `#![no_std]`, zero heap allocation, and zero `unsafe`.
#[cfg(any(test, not(target_os = "none")))]
pub struct MockWifiMmioBus {
    regs: [(core::sync::atomic::AtomicU32, core::sync::atomic::AtomicU32); 512],
    count: core::sync::atomic::AtomicUsize,
    /// When `true`, `MAC_INIT_REG_3D24` returns bit 0 set once bit 1 is set.
    pub auto_init_3d24: bool,
    /// When `true`, reading `TX_DONE_STATUS_REG` returns bit 0 set while TX
    /// trigger bits (`TX_PLCP0_TRIGGER_BITS`) are asserted.
    pub auto_tx_done: bool,
    /// ACK status value returned in `TX_PMD_REG` bits [15:12] when
    /// `auto_tx_done` is true and TX was triggered.
    pub auto_tx_status: u32,
    /// When non-zero, reading `TX_ERR_STATUS_REG` returns these bits while
    /// `TX_PLCP0_TRIGGER_BITS` are asserted (simulating in-flight TX HW error).
    pub auto_tx_err: u32,
    /// When `true`, pulsing the `MAC_INIT_REG_3C58` TX abort reset bit
    /// (`2 << 16`) clears `MAC_CLK_RST_BIT_TX_ACTIVE` in `MAC_CLK_RST_REG`.
    pub auto_clear_tx_active_on_abort_reset: bool,
    /// Optional fixed value returned for every `WDEV_RND_REG` read to test
    /// stuck-at RNG health checks. When `None`, reads yield a varying sequence.
    pub stuck_rng: Option<u32>,
    /// Internal PRNG state for varying `WDEV_RND_REG` mock reads.
    rng_state: core::sync::atomic::AtomicU32,
    /// Count of write operations recorded by the mock bus.
    pub write_count: usize,
    /// Count of `RX_CTRL_BIT_RELOAD` pulses observed on `RX_CTRL_REG`.
    pub rx_ctrl_reload_count: usize,
    /// When `true`, `RX_CTRL_BIT_RELOAD` remains set after writes to simulate
    /// a wedged RX DMA controller that times out during reload polling.
    pub sticky_rx_ctrl_reload: bool,
    /// Last `TX_PLCP0_TRIG_REG` value written with trigger bits asserted.
    pub last_tx_plcp0_triggered: u32,
    /// Value of `HW_CRYPTO_DISABLE_START` observed when `TX_PLCP0_TRIG_REG` was triggered.
    pub crypto_ctrl_at_tx_trigger: u32,
    /// Count of `mem_barrier` calls recorded by the mock bus.
    pub barrier_count: usize,
    /// Total microseconds passed to `delay_us`.
    pub delay_us_total: u64,
}

#[cfg(any(test, not(target_os = "none")))]
impl Default for MockWifiMmioBus {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(any(test, not(target_os = "none")))]
impl Clone for MockWifiMmioBus {
    fn clone(&self) -> Self {
        let count = self
            .count
            .load(core::sync::atomic::Ordering::Acquire)
            .min(self.regs.len());
        let regs = [const {
            (
                core::sync::atomic::AtomicU32::new(0),
                core::sync::atomic::AtomicU32::new(0),
            )
        }; 512];
        for (idx, slot) in self.regs[..count].iter().enumerate() {
            regs[idx].0.store(
                slot.0.load(core::sync::atomic::Ordering::Acquire),
                core::sync::atomic::Ordering::Relaxed,
            );
            regs[idx].1.store(
                slot.1.load(core::sync::atomic::Ordering::Acquire),
                core::sync::atomic::Ordering::Relaxed,
            );
        }
        Self {
            regs,
            count: core::sync::atomic::AtomicUsize::new(count),
            auto_init_3d24: self.auto_init_3d24,
            auto_tx_done: self.auto_tx_done,
            auto_tx_status: self.auto_tx_status,
            auto_tx_err: self.auto_tx_err,
            auto_clear_tx_active_on_abort_reset: self.auto_clear_tx_active_on_abort_reset,
            stuck_rng: self.stuck_rng,
            rng_state: core::sync::atomic::AtomicU32::new(
                self.rng_state.load(core::sync::atomic::Ordering::Acquire),
            ),
            write_count: self.write_count,
            rx_ctrl_reload_count: self.rx_ctrl_reload_count,
            sticky_rx_ctrl_reload: self.sticky_rx_ctrl_reload,
            last_tx_plcp0_triggered: self.last_tx_plcp0_triggered,
            crypto_ctrl_at_tx_trigger: self.crypto_ctrl_at_tx_trigger,
            barrier_count: self.barrier_count,
            delay_us_total: self.delay_us_total,
        }
    }
}

#[cfg(any(test, not(target_os = "none")))]
impl MockWifiMmioBus {
    /// Creates an empty [`MockWifiMmioBus`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            regs: [const {
                (
                    core::sync::atomic::AtomicU32::new(0),
                    core::sync::atomic::AtomicU32::new(0),
                )
            }; 512],
            count: core::sync::atomic::AtomicUsize::new(0),
            auto_init_3d24: false,
            auto_tx_done: false,
            auto_tx_status: 0,
            auto_tx_err: 0,
            auto_clear_tx_active_on_abort_reset: false,
            stuck_rng: None,
            rng_state: core::sync::atomic::AtomicU32::new(0xA5A5_5A5A),
            write_count: 0,
            rx_ctrl_reload_count: 0,
            sticky_rx_ctrl_reload: false,
            last_tx_plcp0_triggered: 0,
            crypto_ctrl_at_tx_trigger: 0,
            barrier_count: 0,
            delay_us_total: 0,
        }
    }

    /// Returns the current value of the register at `addr`, or 0 if unwritten.
    #[must_use]
    pub fn reg(&self, addr: u32) -> u32 {
        let count = self
            .count
            .load(core::sync::atomic::Ordering::Acquire)
            .min(self.regs.len());
        for slot in &self.regs[..count] {
            if slot.0.load(core::sync::atomic::Ordering::Acquire) == addr {
                return slot.1.load(core::sync::atomic::Ordering::Acquire);
            }
        }
        0
    }

    /// Sets or updates the stored register value at `addr`.
    ///
    /// # Panics
    /// Panics if `addr` is misaligned, outside the ESP32 Wi-Fi/eFuse/DPORT
    /// MMIO allowlist, or if the 512-entry mock register table overflows.
    pub fn set_reg(&mut self, addr: u32, val: u32) {
        self.set_reg_sync(addr, val);
    }

    fn set_reg_sync(&self, addr: u32, val: u32) {
        assert!(
            crate::hal::is_valid_any_chip_mmio_read_addr(addr),
            "MockWifiMmioBus: invalid or misaligned MMIO address 0x{addr:08X}"
        );
        let count = self
            .count
            .load(core::sync::atomic::Ordering::Acquire)
            .min(self.regs.len());
        for slot in &self.regs[..count] {
            if slot.0.load(core::sync::atomic::Ordering::Acquire) == addr {
                slot.1.store(val, core::sync::atomic::Ordering::Release);
                return;
            }
        }
        let idx = self
            .count
            .fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        assert!(
            idx < self.regs.len(),
            "MockWifiMmioBus register capacity (512) exceeded"
        );
        self.regs[idx]
            .1
            .store(val, core::sync::atomic::Ordering::Release);
        self.regs[idx]
            .0
            .store(addr, core::sync::atomic::Ordering::Release);
    }

    #[inline]
    fn tx_triggered_slots(&self) -> u32 {
        let mut mask = 0u32;
        for slot in regs::HwTxSlot::ALL {
            if (self.reg(regs::tx_plcp0_trig_reg(slot)) & regs::TX_PLCP0_TRIGGER_BITS)
                == regs::TX_PLCP0_TRIGGER_BITS
            {
                mask |= regs::tx_done_slot_mask(slot);
            }
        }
        mask
    }

    #[inline]
    fn tx_triggered(&self) -> bool {
        self.tx_triggered_slots() != 0
    }

    /// Reads back a programmed multicast MAC filter slot (`0..2`, mapped to
    /// hardware `STA_MAC` slots `1..=2`) if enabled (`GAP-20`).
    #[must_use]
    pub fn multicast_filter_slot(&self, idx: usize) -> Option<[u8; 6]> {
        if idx >= regs::STA_MAC_SLOT_COUNT - 1 {
            return None;
        }
        let slot = idx + 1;
        let ctrl = self.reg(regs::sta_mac_mask_high_ctrl_reg(slot));
        if (ctrl & regs::STA_MAC_BIT_ENABLE) == 0 {
            return None;
        }
        let low = self.reg(regs::sta_mac_low_reg(slot)).to_le_bytes();
        let high = self.reg(regs::sta_mac_high_reg(slot)).to_le_bytes();
        Some([low[0], low[1], low[2], low[3], high[0], high[1]])
    }
}

#[cfg(any(test, not(target_os = "none")))]
impl WifiMmioBus for MockWifiMmioBus {
    /// Reads a mocked MMIO register value at `addr`.
    ///
    /// # Panics
    ///
    /// Panics if `addr` is misaligned or outside all supported chip MMIO read allowlists.
    fn read_reg(&self, addr: u32) -> u32 {
        assert!(
            crate::hal::is_valid_any_chip_mmio_read_addr(addr),
            "MockWifiMmioBus::read_reg: invalid MMIO address 0x{addr:08X}"
        );

        if addr == regs::WDEV_RND_REG {
            if let Some(fixed) = self.stuck_rng {
                return fixed;
            }
            let seeded = self.reg(regs::WDEV_RND_REG);
            let mut cur = self.rng_state.load(core::sync::atomic::Ordering::Acquire);
            let mut next = 0u32;
            for _ in 0..16 {
                let mut x = cur;
                if seeded != 0 && x == 0xA5A5_5A5A {
                    x = seeded;
                }
                // xorshift32 for non-stuck varying mock entropy words.
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                if x == 0 {
                    x = 0x6D2B_79F5;
                }
                next = x;
                match self.rng_state.compare_exchange_weak(
                    cur,
                    x,
                    core::sync::atomic::Ordering::AcqRel,
                    core::sync::atomic::Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(observed) => cur = observed,
                }
            }
            return next;
        }

        let mut val = self.reg(addr);
        if addr == regs::MAC_INIT_REG_3D24 && self.auto_init_3d24 && (val & 2) != 0 {
            val |= 1;
        }
        if addr == regs::TX_ERR_STATUS_REG && self.auto_tx_err != 0 && self.tx_triggered() {
            val |= self.auto_tx_err;
        }
        if addr == regs::TX_DONE_STATUS_REG && self.auto_tx_done {
            val |= self.tx_triggered_slots();
        }
        if self.auto_tx_done {
            for slot in regs::HwTxSlot::ALL {
                if addr == regs::tx_pmd_reg(slot)
                    && (self.tx_triggered_slots() & regs::tx_done_slot_mask(slot)) != 0
                {
                    val = (val & !0xF000) | ((self.auto_tx_status & 0x0F) << 12);
                    break;
                }
            }
        }
        val
    }

    /// Writes `val` to a mocked MMIO register at `addr` with W1C side effects.
    ///
    /// # Panics
    ///
    /// Panics if `addr` is misaligned, outside all supported chip MMIO write allowlists,
    /// or if the 512-entry mock register table overflows.
    fn write_reg(&mut self, addr: u32, val: u32) {
        assert!(
            crate::hal::is_valid_any_chip_mmio_write_addr(addr),
            "MockWifiMmioBus::write_reg: invalid/RO MMIO address 0x{addr:08X}"
        );
        self.write_count = self.write_count.saturating_add(1);
        self.set_reg(addr, val);

        for slot in regs::HwTxSlot::ALL {
            if addr == regs::tx_plcp0_trig_reg(slot)
                && (val & regs::TX_PLCP0_TRIGGER_BITS) == regs::TX_PLCP0_TRIGGER_BITS
            {
                self.last_tx_plcp0_triggered = val;
                self.crypto_ctrl_at_tx_trigger = self.reg(regs::HW_CRYPTO_DISABLE_START);
                break;
            }
        }

        // Emulate hardware W1C / self-clearing side effects on registers.
        if addr == regs::INT_CLEAR_REG {
            let cur = self.reg(regs::INT_STATUS_REG);
            self.set_reg(regs::INT_STATUS_REG, cur & !val);
        } else if addr == regs::TX_DONE_CLEAR_REG {
            let cur = self.reg(regs::TX_DONE_STATUS_REG);
            self.set_reg(regs::TX_DONE_STATUS_REG, cur & !val);
        } else if addr == regs::TX_ERR_CLEAR_REG {
            let cur = self.reg(regs::TX_ERR_STATUS_REG);
            self.set_reg(regs::TX_ERR_STATUS_REG, cur & !val);
        } else if addr == regs::MAC_INIT_REG_3C58
            && self.auto_clear_tx_active_on_abort_reset
            && (val & (2 << 16)) != 0
        {
            let cur = self.reg(regs::MAC_CLK_RST_REG);
            self.set_reg(
                regs::MAC_CLK_RST_REG,
                cur & !regs::MAC_CLK_RST_BIT_TX_ACTIVE,
            );
        } else if addr == regs::RX_CTRL_REG && (val & regs::RX_CTRL_BIT_RELOAD) != 0 {
            self.rx_ctrl_reload_count = self.rx_ctrl_reload_count.saturating_add(1);
            if !self.sticky_rx_ctrl_reload {
                self.set_reg(regs::RX_CTRL_REG, val & !regs::RX_CTRL_BIT_RELOAD);
            }
        }
    }

    fn delay_us(&mut self, us: u32) {
        self.delay_us_total = self.delay_us_total.saturating_add(u64::from(us));
    }

    fn mem_barrier(&mut self) {
        self.barrier_count = self.barrier_count.saturating_add(1);
    }
}

#[cfg(any(test, not(target_os = "none")))]
impl crate::irq::IsrMmioBus for MockWifiMmioBus {
    fn isr_read_reg(&self, addr: u32) -> u32 {
        self.reg(addr)
    }

    fn isr_write_reg(&self, addr: u32, val: u32) {
        self.set_reg_sync(addr, val);
        if addr == regs::INT_CLEAR_REG {
            let cur = self.reg(regs::INT_STATUS_REG);
            self.set_reg_sync(regs::INT_STATUS_REG, cur & !val);
        } else if addr == regs::TX_DONE_CLEAR_REG {
            let cur = self.reg(regs::TX_DONE_STATUS_REG);
            self.set_reg_sync(regs::TX_DONE_STATUS_REG, cur & !val);
        } else if addr == regs::TX_ERR_CLEAR_REG {
            let cur = self.reg(regs::TX_ERR_STATUS_REG);
            self.set_reg_sync(regs::TX_ERR_STATUS_REG, cur & !val);
        } else if addr == regs::RX_CTRL_REG && (val & regs::RX_CTRL_BIT_RELOAD) != 0 {
            self.set_reg_sync(regs::RX_CTRL_REG, val & !regs::RX_CTRL_BIT_RELOAD);
        }
    }

    fn isr_mem_barrier(&self) {}
}

/// Validates a DMA descriptor address for alignment and (on Xtensa) ESP32
/// internal DMA DRAM bounds (`0x3FFA_E000..=0x3FFF_FFFF`).
#[inline]
#[cfg_attr(not(target_os = "none"), allow(clippy::extra_unused_type_parameters))]
fn validate_dma_desc_addr<C: crate::hal::ChipLmacHal>(addr: u32) -> Result<(), LmacError> {
    if addr == 0 || (addr & 0x3) != 0 {
        return Err(LmacError::InvalidDmaAddress);
    }
    #[cfg(target_os = "none")]
    if !C::is_valid_dma_addr(addr) {
        return Err(LmacError::InvalidDmaAddress);
    }
    Ok(())
}

/// Computes ESP32 ROM `esp_rom_crc8` (reflected polynomial `0x8C`, init `0`)
/// over a 6-byte MAC address stored in eFuse Block 0.
#[must_use]
pub const fn efuse_mac_crc8(mac: &[u8; 6]) -> u8 {
    let mut crc = 0u8;
    let mut i = 0;
    while i < 6 {
        let mut b = mac[i];
        let mut bit = 0;
        while bit < 8 {
            if ((crc ^ b) & 1) != 0 {
                crc = (crc >> 1) ^ 0x8C;
            } else {
                crc >>= 1;
            }
            b >>= 1;
            bit += 1;
        }
        i += 1;
    }
    crc
}

/// FIPS 180-4 SHA-256 initial state constants used for RNG conditioning.
const SHA256_IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

/// FIPS 180-4 SHA-256 round constants.
const SHA256_K: [u32; 64] = [
    0x428A_2F98,
    0x7137_4491,
    0xB5C0_FBCF,
    0xE9B5_DBA5,
    0x3956_C25B,
    0x59F1_11F1,
    0x923F_82A4,
    0xAB1C_5ED5,
    0xD807_AA98,
    0x1283_5B01,
    0x2431_85BE,
    0x550C_7DC3,
    0x72BE_5D74,
    0x80DE_B1FE,
    0x9BDC_06A7,
    0xC19B_F174,
    0xE49B_69C1,
    0xEFBE_4786,
    0x0FC1_9DC6,
    0x240C_A1CC,
    0x2DE9_2C6F,
    0x4A74_84AA,
    0x5CB0_A9DC,
    0x76F9_88DA,
    0x983E_5152,
    0xA831_C66D,
    0xB003_27C8,
    0xBF59_7FC7,
    0xC6E0_0BF3,
    0xD5A7_9147,
    0x06CA_6351,
    0x1429_2967,
    0x27B7_0A85,
    0x2E1B_2138,
    0x4D2C_6DFC,
    0x5338_0D13,
    0x650A_7354,
    0x766A_0ABB,
    0x81C2_C92E,
    0x9272_2C85,
    0xA2BF_E8A1,
    0xA81A_664B,
    0xC24B_8B70,
    0xC76C_51A3,
    0xD192_E819,
    0xD699_0624,
    0xF40E_3585,
    0x106A_A070,
    0x19A4_C116,
    0x1E37_6C08,
    0x2748_774C,
    0x34B0_BCB5,
    0x391C_0CB3,
    0x4ED8_AA4A,
    0x5B9C_CA4F,
    0x682E_6FF3,
    0x748F_82EE,
    0x78A5_636F,
    0x84C8_7814,
    0x8CC7_0208,
    0x90BE_FFFA,
    0xA450_6CEB,
    0xBEF9_A3F7,
    0xC671_78F2,
];

/// Single-block SHA-256 compression conditioning raw hardware RNG samples into
/// the internal entropy pool.
fn sha256_compress_pool(state: &mut [u32; 8], input: &[u32; 16]) {
    let mut w = [0u32; 64];
    let mut i = 0;
    while i < 16 {
        w[i] = input[i];
        i += 1;
    }
    while i < 64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
        i += 1;
    }

    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];
    let mut f = state[5];
    let mut g = state[6];
    let mut h = state[7];

    let mut r = 0;
    while r < 64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[r])
            .wrapping_add(w[r]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
        r += 1;
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);

    let mut z = 0;
    while z < w.len() {
        // JUSTIFICATION: Prevent dead-store elimination from leaving the
        // 256-byte RNG SHA-256 message schedule on the stack.
        // SAFETY: `&mut w[z]` is a valid, aligned stack element.
        unsafe {
            core::ptr::write_volatile(&mut w[z], 0);
        }
        z += 1;
    }
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
}

/// Hardware virtual interface (VIF) identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum VifId {
    /// Station interface (VIF 0, BSSID filter slot 0).
    Sta = 0,
    /// SoftAP interface (VIF 1, BSSID filter slot 1).
    Ap = 1,
}

/// Maximum number of software-filtered multicast MAC groups (3..=16).
pub const MAX_SW_MULTICAST_GROUPS: usize = 16;

#[inline]
const fn fnv1a_mac(mac: &[u8; 6]) -> u32 {
    let mut hash: u32 = 0x811C_9DC5;
    let mut i = 0;
    while i < 6 {
        hash ^= mac[i] as u32;
        hash = hash.wrapping_mul(0x0100_0193);
        i += 1;
    }
    hash
}

/// 16-entry FNV-1a + exact MAC software filter table used when 3..=16 multicast
/// groups are registered (hardware slot 1 runs in multicast-accept policy).
#[derive(Debug, Clone, Copy)]
struct MulticastFilterTable {
    active: bool,
    hashes: [u32; MAX_SW_MULTICAST_GROUPS],
    addrs: [Option<[u8; 6]>; MAX_SW_MULTICAST_GROUPS],
    len: usize,
}

impl MulticastFilterTable {
    const fn new() -> Self {
        Self {
            active: false,
            hashes: [0u32; MAX_SW_MULTICAST_GROUPS],
            addrs: [None; MAX_SW_MULTICAST_GROUPS],
            len: 0,
        }
    }

    fn clear(&mut self) {
        self.active = false;
        self.hashes = [0u32; MAX_SW_MULTICAST_GROUPS];
        self.addrs = [None; MAX_SW_MULTICAST_GROUPS];
        self.len = 0;
    }

    fn set_groups(&mut self, groups: &[[u8; 6]]) -> Result<(), LmacError> {
        if groups.len() > MAX_SW_MULTICAST_GROUPS {
            return Err(LmacError::InvalidParam);
        }
        self.clear();
        self.active = true;
        for &mac in groups {
            let hash = fnv1a_mac(&mac);
            let mut slot = (hash as usize) % MAX_SW_MULTICAST_GROUPS;
            let mut probes = 0usize;
            while probes < MAX_SW_MULTICAST_GROUPS {
                match self.addrs[slot] {
                    Some(existing) if existing == mac => break,
                    Some(_) => {
                        slot = (slot + 1) % MAX_SW_MULTICAST_GROUPS;
                        probes += 1;
                    }
                    None => {
                        self.hashes[slot] = hash;
                        self.addrs[slot] = Some(mac);
                        self.len += 1;
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    #[inline]
    fn accepts(&self, dst: &[u8; 6]) -> bool {
        if !self.active || *dst == [0xFF; 6] {
            return true;
        }
        let hash = fnv1a_mac(dst);
        let mut slot = (hash as usize) % MAX_SW_MULTICAST_GROUPS;
        let mut probes = 0usize;
        while probes < MAX_SW_MULTICAST_GROUPS {
            match self.addrs[slot] {
                Some(entry) => {
                    if self.hashes[slot] == hash && entry == *dst {
                        return true;
                    }
                    slot = (slot + 1) % MAX_SW_MULTICAST_GROUPS;
                    probes += 1;
                }
                None => return false,
            }
        }
        false
    }
}

/// Hardware Abstraction Layer for the ESP32 Wi-Fi Low-Level MAC (LMAC).
pub struct LmacHal<
    C: crate::hal::ChipLmacHal = crate::hal::Esp32Chip,
    B: WifiMmioBus = HardwareWifiMmioBus<C>,
> {
    _chip: core::marker::PhantomData<C>,
    bus: B,
    mac_initialized: bool,
    vif0_crypto_ctrl: u32,
    vif1_crypto_ctrl: u32,
    rng_pool: [u32; 8],
    rng_counter: u64,
    last_raw_rng: u32,
    multicast_filter: MulticastFilterTable,
    ap_vif_active: bool,
    saved_multicast_groups: [[u8; 6]; MAX_SW_MULTICAST_GROUPS],
    saved_multicast_len: usize,
    tbtt_target_tsf_us: Option<u64>,
    ht40_enabled: bool,
    protocol_mode: WifiProtocolMode,
    last_tx_err_diag: Option<[u32; 8]>,
    last_tx_hw_fault_diag: Option<[u32; 8]>,
    tx_global_resets: u32,
}

impl<C: crate::hal::ChipLmacHal, B: WifiMmioBus> Drop for LmacHal<C, B> {
    fn drop(&mut self) {
        self.zeroize_rng_state();
    }
}

impl<B: WifiMmioBus> LmacHal<crate::hal::Esp32Chip, B> {
    /// Creates a new [`LmacHal`] for [`Esp32Chip`](crate::hal::Esp32Chip) wrapping `bus`.
    #[inline]
    pub const fn new(bus: B) -> Self {
        Self::new_for_chip(bus)
    }
}

impl<C: crate::hal::ChipLmacHal, B: WifiMmioBus> LmacHal<C, B> {
    /// Creates a new [`LmacHal`] for chip backend `C` wrapping the provided bus interface.
    #[inline]
    pub const fn new_for_chip(bus: B) -> Self {
        Self {
            _chip: core::marker::PhantomData,
            bus,
            mac_initialized: false,
            vif0_crypto_ctrl: 0x0003_0000,
            vif1_crypto_ctrl: 0x0003_0000,
            rng_pool: SHA256_IV,
            rng_counter: 0,
            last_raw_rng: 0,
            multicast_filter: MulticastFilterTable::new(),
            ap_vif_active: false,
            saved_multicast_groups: [[0u8; 6]; MAX_SW_MULTICAST_GROUPS],
            saved_multicast_len: 0,
            tbtt_target_tsf_us: None,
            ht40_enabled: false,
            protocol_mode: WifiProtocolMode::BGN,
            last_tx_err_diag: None,
            last_tx_hw_fault_diag: None,
            tx_global_resets: 0,
        }
    }

    /// Captures `[err_status, tx_pmd, tx_plcp0, tx_plcp1, int_status, coex_prio, coex_slot, coex_bt]`
    /// for live silicon TX fault diagnostics.
    #[must_use]
    pub fn snap_tx_diag_regs(&self, slot: regs::HwTxSlot) -> [u32; 8] {
        let coex_prio = if C::REG_MAP.coex_pta_prio != 0 {
            self.bus.read_reg(C::REG_MAP.coex_pta_prio)
        } else {
            0
        };
        let coex_slot = if C::REG_MAP.coex_pta_prio == regs::COEX_PTA_PRIO_REG {
            self.bus.read_reg(regs::COEX_PTA_SLOT_REG)
        } else {
            0
        };
        let coex_bt = if C::REG_MAP.coex_bt_pta != 0 {
            self.bus.read_reg(C::REG_MAP.coex_bt_pta)
        } else {
            0
        };
        let tx_err_status = if C::is_esp32_classic() {
            self.bus.read_reg(regs::TX_ERR_STATUS_REG)
        } else {
            0
        };
        [
            tx_err_status,
            self.bus.read_reg(C::REG_MAP.tx_pmd_slots[slot.index()]),
            self.bus
                .read_reg(C::REG_MAP.tx_plcp0_trig_slots[slot.index()]),
            self.bus.read_reg(C::REG_MAP.tx_plcp1_slots[slot.index()]),
            self.bus.read_reg(C::REG_MAP.int_status),
            coex_prio,
            coex_slot,
            coex_bt,
        ]
    }

    /// Returns and clears the most recent hardware TX error register snapshot.
    pub fn take_last_tx_err_diag(&mut self) -> Option<[u32; 8]> {
        self.last_tx_err_diag.take()
    }

    /// Returns and clears the most recent hardware TX fault (`TX_ERR_STATUS_REG`
    /// or `INT_TX_TIMEOUT`) register snapshot without being overwritten by
    /// routine `TxAckFailed` completions.
    pub fn take_last_tx_hw_fault_diag(&mut self) -> Option<[u32; 8]> {
        self.last_tx_hw_fault_diag.take()
    }

    /// Returns the monotonic count of `MAC_INIT_REG_3C58[17:16]` global TX reset
    /// fallbacks triggered when `TX_ACTIVE` stayed high past `MAX_TX_DRAIN_POLLS`.
    #[must_use]
    pub const fn tx_global_resets(&self) -> u32 {
        self.tx_global_resets
    }

    /// Restores a previously captured TX error diagnostic snapshot.
    pub(crate) fn set_last_tx_err_diag(&mut self, snap: [u32; 8]) {
        self.last_tx_err_diag = Some(snap);
    }

    /// Reads the hardware statistics counters of [`regs::MAC_STATS_REGS`].
    #[must_use]
    pub fn read_mac_stats(&self) -> [u32; regs::MAC_STATS_LEN] {
        if !C::is_esp32_classic() {
            return [0; regs::MAC_STATS_LEN];
        }
        regs::MAC_STATS_REGS.map(|reg| self.bus.read_reg(reg))
    }

    /// Reads the Classic ESP32 hardware BlockAck latch for `slot`, matching
    /// `libpp.a::hal_mac_tx_get_blockack` (`(tid, ssn, bitmap_lo, bitmap_hi)`).
    ///
    /// Performs a bounded double-read across the 3 registers so a concurrent
    /// BlockAck latch update cannot return a torn snapshot.
    #[must_use]
    pub fn read_tx_blockack(&self, slot: regs::HwTxSlot) -> (u8, u16, u32, u32) {
        if !C::is_esp32_classic() {
            return (0, 0, 0, 0);
        }
        const MAX_SNAPSHOT_RETRIES: usize = 4;
        let tid_ssn_reg = regs::tx_ba_tid_ssn_reg(slot);
        let bm_lo_reg = regs::tx_ba_bitmap_lo_reg(slot);
        let bm_hi_reg = regs::tx_ba_bitmap_hi_reg(slot);

        let mut tid_ssn = self.bus.read_reg(tid_ssn_reg);
        let mut bm_lo = self.bus.read_reg(bm_lo_reg);
        let mut bm_hi = self.bus.read_reg(bm_hi_reg);
        for _ in 0..MAX_SNAPSHOT_RETRIES {
            let tid_ssn2 = self.bus.read_reg(tid_ssn_reg);
            let bm_lo2 = self.bus.read_reg(bm_lo_reg);
            let bm_hi2 = self.bus.read_reg(bm_hi_reg);
            if tid_ssn2 == tid_ssn && bm_lo2 == bm_lo && bm_hi2 == bm_hi {
                break;
            }
            tid_ssn = tid_ssn2;
            bm_lo = bm_lo2;
            bm_hi = bm_hi2;
        }
        (
            ((tid_ssn >> 12) & 0x0F) as u8,
            (tid_ssn & 0x0FFF) as u16,
            bm_lo,
            bm_hi,
        )
    }

    /// Issues an MMIO memory barrier on the underlying Wi-Fi register bus.
    #[inline]
    pub(crate) fn mem_barrier(&mut self) {
        self.bus.mem_barrier();
    }

    /// Enables or disables 40 MHz (HT40) TX PLCP/HT-SIG bandwidth signaling.
    #[inline]
    pub fn set_ht40(&mut self, enable: bool) {
        self.ht40_enabled = enable;
    }

    /// Returns `true` if 40 MHz (HT40) TX bandwidth signaling is enabled.
    #[inline]
    #[must_use]
    pub const fn is_ht40(&self) -> bool {
        self.ht40_enabled
    }

    /// Configures the active IEEE 802.11 / Espressif protocol mode (`B | G | N | LR`).
    pub fn set_protocol_mode(&mut self, mode: WifiProtocolMode) {
        self.protocol_mode = mode;
        if mode.has_lr() {
            self.enable_low_rate();
        } else {
            self.disable_low_rate();
        }
    }

    /// Returns the active [`WifiProtocolMode`].
    #[inline]
    #[must_use]
    pub const fn protocol_mode(&self) -> WifiProtocolMode {
        self.protocol_mode
    }

    /// Returns `true` if `rate` is an active Espressif LR PHY rate (`0x18..=0x1F`).
    #[inline]
    #[must_use]
    pub const fn is_lr_rate_allowed(&self, rate: WifiPhyRate) -> bool {
        self.protocol_mode.has_lr() && WifiProtocolMode::is_lr_phy_rate_code(rate.hw_code())
    }

    /// Returns `true` if [`Self::init_mac`] succeeded and [`Self::deinit_mac`]
    /// has not been called.
    #[inline]
    #[must_use]
    pub const fn is_initialized(&self) -> bool {
        self.mac_initialized
    }

    /// Returns `true` if hardware CCMP RX decryption is enabled for STA VIF 0.
    #[inline]
    #[must_use]
    pub const fn is_sta_hw_crypto_enabled(&self) -> bool {
        self.vif0_crypto_ctrl != 0x0003_0000
    }

    /// Returns `true` if hardware CCMP RX decryption is enabled for `vif`.
    #[inline]
    #[must_use]
    pub const fn is_vif_hw_crypto_enabled(&self, vif: VifId) -> bool {
        match vif {
            VifId::Sta => self.vif0_crypto_ctrl != 0x0003_0000,
            VifId::Ap => self.vif1_crypto_ctrl != 0x0003_0000,
        }
    }

    /// Returns an immutable reference to the underlying bus.
    #[inline]
    pub const fn bus(&self) -> &B {
        &self.bus
    }

    /// Returns a mutable reference to the underlying bus.
    #[inline]
    pub fn bus_mut(&mut self) -> &mut B {
        &mut self.bus
    }

    fn zeroize_rng_state(&mut self) {
        let mut idx = 0;
        while idx < self.rng_pool.len() {
            // JUSTIFICATION: Volatile-scrub entropy pool words before drop/release.
            // SAFETY: `&mut self.rng_pool[idx]` is a valid, aligned field element.
            unsafe {
                core::ptr::write_volatile(&mut self.rng_pool[idx], 0);
            }
            idx += 1;
        }
        // JUSTIFICATION: Volatile-scrub last raw hardware RNG sample before drop/release.
        // SAFETY: `&mut self.last_raw_rng` is a valid, aligned field reference.
        unsafe {
            core::ptr::write_volatile(&mut self.last_raw_rng, 0);
        }
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
    }

    /// Consumes the HAL wrapper, scrubs internal RNG state, and returns the underlying bus.
    #[inline]
    pub fn into_bus(self) -> B {
        let mut this = core::mem::ManuallyDrop::new(self);
        this.zeroize_rng_state();
        // JUSTIFICATION: Move `bus` out of `ManuallyDrop<Self>` after scrubbing
        // RNG state; `this` will not be dropped afterwards.
        // SAFETY: `this.bus` is initialized and never accessed again.
        unsafe { core::ptr::read(&this.bus) }
    }

    /// Initializes MAC clocks, resets core logic, programs operational registers,
    /// clears crypto key slots, configures STA MAC address, arms RX DMA, and
    /// enables operational interrupts last.
    // DEVIATION R4-2: Hardware MAC register table initialization exceeds 60 lines with zero recursion. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R5-1: File-wide assertion ratio in lmac_mmio.rs is below 2.0 because S-5 forbids modifying untouched functions. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R6-4: Public visibility retained to preserve esp32-cam-wifi-mac public crate API. Approved by Jose Molina on 2026-12-14.
    pub fn init_mac(&mut self, sta_mac: [u8; 6], rx_ring_base_addr: u32) -> Result<(), LmacError> {
        if !C::is_esp32_classic() {
            return Err(LmacError::InvalidParam);
        }
        const HW_CRYPTO_INIT_WORDS: u32 = 6;
        const KEY_SLOT_WORDS: u32 = 10;

        // Validate RX DMA ring address before touching any hardware register.
        ensure_lmac(
            rx_ring_base_addr != 0 && (rx_ring_base_addr & 0x3) == 0,
            LmacError::InvalidDmaAddress,
        )?;
        validate_dma_desc_addr::<C>(rx_ring_base_addr)?;

        self.mac_initialized = false;
        self.vif0_crypto_ctrl = 0x0003_0000;
        self.vif1_crypto_ctrl = 0x0003_0000;
        self.multicast_filter.clear();
        self.tbtt_target_tsf_us = None;
        self.protocol_mode = WifiProtocolMode::BGN;

        // 1. hal_mac_init: un-gate MAC clocks (including bit 11 = 0x0800 from libpp.a::hal_mac_init).
        let r_clk = self.bus.read_reg(regs::MAC_CLK_RST_REG);
        self.bus.write_reg(
            regs::MAC_CLK_RST_REG,
            r_clk & !regs::MAC_CLK_RST_MASK_INIT_CLEAR,
        );
        self.bus.mem_barrier();

        // 2. hal_init: assert reset bit, wait for MAC ready bit
        let r3d24 = self.bus.read_reg(regs::MAC_INIT_REG_3D24);
        self.bus.write_reg(regs::MAC_INIT_REG_3D24, r3d24 | 2);
        self.bus.mem_barrier();

        // DEVIATION R8-8: Target-conditional poll bound selects hardware vs host spin limit. Approved by Jose Molina on 2026-12-14.
        #[cfg(target_arch = "xtensa")]
        const MAX_READY_POLLS: u32 = 1_000_000;
        // DEVIATION R8-8: Target-conditional poll bound selects hardware vs host spin limit. Approved by Jose Molina on 2026-12-14.
        #[cfg(not(target_arch = "xtensa"))]
        const MAX_READY_POLLS: u32 = 10_000;

        let mut ready = false;
        for _ in 0..MAX_READY_POLLS {
            if (self.bus.read_reg(regs::MAC_INIT_REG_3D24) & 1) != 0 {
                ready = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !ready {
            // M-165: Clear reset bit and re-gate MAC clocks on timeout.
            let r3d24_cur = self.bus.read_reg(regs::MAC_INIT_REG_3D24);
            self.bus.write_reg(regs::MAC_INIT_REG_3D24, r3d24_cur & !2);
            let clk_cur = self.bus.read_reg(regs::MAC_CLK_RST_REG);
            self.bus.write_reg(
                regs::MAC_CLK_RST_REG,
                clk_cur | regs::MAC_CLK_RST_MASK_UNGATE,
            );
            self.bus.mem_barrier();
        }
        ensure_lmac(ready, LmacError::MacResetTimeout)?;

        // Mask primary and secondary interrupt enable registers before setup.
        self.bus.write_reg(C::REG_MAP.int_enable, 0);
        self.bus.write_reg(C::REG_MAP.int_enable_sec, 0);
        self.bus.write_reg(C::REG_MAP.int_clear, 0xFFFF_FFFF);
        self.bus.mem_barrier();

        // 3. mac_txrx_init
        let r3c6c = self.bus.read_reg(regs::MAC_INIT_REG_3C6C);
        self.bus
            .write_reg(regs::MAC_INIT_REG_3C6C, r3c6c | 0x8080_2100);

        for pol_slot in 0..regs::RX_POLICY_SLOT_COUNT {
            let p_reg = C::REG_MAP.rx_policy_reg(pol_slot);
            let r_pol = self.bus.read_reg(p_reg);
            self.bus.write_reg(p_reg, (r_pol & !0x20) | 0x40);
        }

        let r3c74 = self.bus.read_reg(regs::MAC_INIT_REG_3C74);
        self.bus.write_reg(regs::MAC_INIT_REG_3C74, r3c74 | 8);

        let r30f8 = self.bus.read_reg(regs::MAC_RX_REG_30F8);
        self.bus.write_reg(regs::MAC_RX_REG_30F8, r30f8 & 0xFFFF);

        let r30fc = self.bus.read_reg(regs::MAC_RX_REG_30FC);
        self.bus.write_reg(regs::MAC_RX_REG_30FC, r30fc & 0xFFFF);

        let r3100 = self.bus.read_reg(regs::MAC_RX_REG_3100);
        self.bus.write_reg(regs::MAC_RX_REG_3100, r3100 & 0xFFFF);

        let r3104 = self.bus.read_reg(regs::MAC_RX_REG_3104);
        self.bus.write_reg(regs::MAC_RX_REG_3104, r3104 & 0xFFFF);

        let r30f8 = self.bus.read_reg(regs::MAC_RX_REG_30F8);
        self.bus
            .write_reg(regs::MAC_RX_REG_30F8, r30f8 | 0x0500_0000);

        let r30fc = self.bus.read_reg(regs::MAC_RX_REG_30FC);
        self.bus
            .write_reg(regs::MAC_RX_REG_30FC, r30fc | 0x0500_0000);

        let r310c = self.bus.read_reg(regs::MAC_RX_REG_310C);
        self.bus.write_reg(regs::MAC_RX_REG_310C, r310c & !0xF0);

        let r3114 = self.bus.read_reg(regs::MAC_RX_REG_3114);
        self.bus
            .write_reg(regs::MAC_RX_REG_3114, (r3114 & 0xF00F_FFFF) | 0x81B0_0000);

        let r3c78 = self.bus.read_reg(regs::MAC_INIT_REG_3C78);
        self.bus.write_reg(regs::MAC_INIT_REG_3C78, r3c78 | 3);

        let r3d78 = self.bus.read_reg(regs::MAC_INIT_REG_3D78);
        self.bus.write_reg(regs::MAC_INIT_REG_3D78, r3d78 & !0xF0);

        let r3c54 = self.bus.read_reg(regs::MAC_INIT_REG_3C54);
        self.bus
            .write_reg(regs::MAC_INIT_REG_3C54, (r3c54 & 0xFFFF_0000) | 0x0404);

        let r3c1c = self.bus.read_reg(regs::MAC_INIT_REG_3C1C);
        self.bus
            .write_reg(regs::MAC_INIT_REG_3C1C, (r3c1c & 0xFFFF_F000) | 0xC000_00F0);

        let r3c20 = self.bus.read_reg(regs::MAC_INIT_REG_3C20);
        self.bus
            .write_reg(regs::MAC_INIT_REG_3C20, (r3c20 & 0xFFFF_F000) | 0xF0);

        let r3c24 = self.bus.read_reg(regs::MAC_INIT_REG_3C24);
        self.bus
            .write_reg(regs::MAC_INIT_REG_3C24, (r3c24 & 0xFFFF_F000) | 0xF0);

        let r3cac = self.bus.read_reg(regs::MAC_INIT_REG_3CAC);
        self.bus
            .write_reg(regs::MAC_INIT_REG_3CAC, (r3cac & !0xF0) | 0x40);

        let r3c5c = self.bus.read_reg(regs::MAC_INIT_REG_3C5C);
        self.bus
            .write_reg(regs::MAC_INIT_REG_3C5C, r3c5c | 0xFFFF_0000);

        let r3c88 = self.bus.read_reg(regs::MAC_INIT_REG_3C88);
        self.bus
            .write_reg(regs::MAC_INIT_REG_3C88, r3c88 & 0xF0FF_FFFF);

        let r3288 = self.bus.read_reg(regs::MAC_RX_REG_3288);
        self.bus.write_reg(regs::MAC_RX_REG_3288, r3288 | 2);

        crate::phy_bridge::with_mmio_rmw_lock(|| {
            let r_rx_ctrl = self.bus.read_reg(C::REG_MAP.rx_ctrl);
            self.bus
                .write_reg(C::REG_MAP.rx_ctrl, r_rx_ctrl & 0x7FFF_FFFF);
            self.bus.mem_barrier();
        });

        for slot in 0..regs::RX_POLICY_SLOT_COUNT {
            let p_reg = C::REG_MAP.rx_policy_reg(slot);
            let val = self.bus.read_reg(p_reg);
            self.bus.write_reg(p_reg, (val | 5) & 0xFFFF_F6FF);
        }

        // RX SRAM window & ring
        self.bus.write_reg(regs::MAC_RX_REG_311C, 0x3FFA_E000);
        self.bus.write_reg(regs::MAC_RX_REG_3124, 0x3FFA_E000);
        self.bus.write_reg(regs::MAC_RX_REG_3118, 0x400A_0000);
        self.bus.write_reg(regs::MAC_RX_REG_3120, 0x400A_0000);
        self.bus
            .write_reg(C::REG_MAP.rx_base_dscr, rx_ring_base_addr);
        let _ = self.reload_rx_dma();

        let r3080 = self.bus.read_reg(regs::MAC_RX_REG_3080);
        self.bus
            .write_reg(regs::MAC_RX_REG_3080, r3080 & 0xDFFF_FF00);

        self.bus.write_reg(regs::MAC_RX_REG_314C, 0x3000);
        self.bus.write_reg(regs::MAC_RX_REG_3158, 0);
        self.bus.write_reg(regs::MAC_RX_REG_3164, 0x000C);

        let r3148 = self.bus.read_reg(regs::MAC_RX_REG_3148);
        self.bus.write_reg(regs::MAC_RX_REG_3148, r3148 | 0x0900);

        let r309c = self.bus.read_reg(regs::MAC_RX_REG_309C);
        self.bus
            .write_reg(regs::MAC_RX_REG_309C, r309c | 0x0800_0000);

        // 4. hal_mac_rate_autoack_init
        self.bus.write_reg(regs::AUTOACK_RATE_INIT_REGS[1], 0);
        self.bus.write_reg(regs::AUTOACK_RATE_INIT_REGS[0], 0);
        self.bus
            .write_reg(regs::AUTOACK_RATE_INIT_REGS[3], 0x0302_0100);
        self.bus
            .write_reg(regs::AUTOACK_RATE_INIT_REGS[2], 0x0706_0500);
        self.bus
            .write_reg(regs::AUTOACK_RATE_INIT_REGS[5], 0x0B0B_0B0B);
        self.bus
            .write_reg(regs::AUTOACK_RATE_INIT_REGS[4], 0x0B0B_0B0B);
        self.bus
            .write_reg(regs::AUTOACK_RATE_INIT_REGS[7], 0x090B_0B0B);
        self.bus
            .write_reg(regs::AUTOACK_RATE_INIT_REGS[6], 0x0909_0909);
        self.disable_low_rate();

        // 5. hal_attenna_init
        let r_plcp2 = self.bus.read_reg(C::REG_MAP.tx_plcp2);
        self.bus
            .write_reg(C::REG_MAP.tx_plcp2, (r_plcp2 & !0x1F) | 0x20);

        let r3284 = self.bus.read_reg(regs::MAC_RX_REG_3284);
        self.bus
            .write_reg(regs::MAC_RX_REG_3284, (r3284 & !0x07) | 0x20);

        // 6. hal_crypto_init (pure-Rust CCMP passthrough: 0x30000 bypass on
        // 0x3FF7_3800..=0x3FF7_3804; 0 on 0x3FF7_3808..=0x3FF7_3814)
        for crypto_idx in 0..HW_CRYPTO_INIT_WORDS {
            let crypto_addr = C::REG_MAP.hw_crypto_disable_start + crypto_idx * 4;
            let val = if crypto_idx <= 1 { 0x0003_0000 } else { 0 };
            self.bus.write_reg(crypto_addr, val);
        }

        for key_slot in 0..C::KEY_SLOT_COUNT {
            let slot_base = C::KEY_TABLE_BASE + u32::from(key_slot) * C::KEY_SLOT_STRIDE;
            for word_idx in 0..KEY_SLOT_WORDS {
                self.bus.write_reg(slot_base + word_idx * 4, 0);
            }
        }

        // 7. Clear BSSID filter slots 0..=2
        crate::phy_bridge::with_mmio_rmw_lock(|| {
            for bssid_idx in 0..regs::BSSID_FILTER_SLOT_COUNT {
                let ctrl = C::REG_MAP.bssid_mask_high_ctrl_reg(bssid_idx);
                let val = self.bus.read_reg(ctrl);
                self.bus.write_reg(ctrl, val & !regs::BSSID_BIT_ENABLE);
            }
        });

        // 8. Program STA MAC address in hardware slot 0 and clear slots 1..=2
        crate::phy_bridge::with_mmio_rmw_lock(|| {
            self.write_sta_mac_slot_locked(0, Some(sta_mac), 0xFFFF_FFFF, 0x0001_FFFF);
            for slot in 1..regs::STA_MAC_SLOT_COUNT {
                self.write_sta_mac_slot_locked(slot, None, 0, 0);
            }
        });

        // 9. Arm RX DMA BEFORE enabling operational interrupts (M-165).
        crate::phy_bridge::with_mmio_rmw_lock(|| {
            let r3c04 = self.bus.read_reg(regs::MAC_CTRL_REG_3C04);
            self.bus.write_reg(
                regs::MAC_CTRL_REG_3C04,
                r3c04 & !regs::MAC_CTRL_TRANSCEIVER_DISABLE_MASK,
            );
            self.bus.mem_barrier();

            let r309c_arm = self.bus.read_reg(regs::MAC_RX_REG_309C);
            self.bus
                .write_reg(regs::MAC_RX_REG_309C, (r309c_arm & !0xFF) | 2);

            let rx_ctrl_arm = self.bus.read_reg(C::REG_MAP.rx_ctrl);
            self.bus
                .write_reg(C::REG_MAP.rx_ctrl, rx_ctrl_arm | regs::RX_CTRL_BIT_ENABLE);
            self.bus.mem_barrier();
        });

        // Clear stale interrupts after RX DMA arming, then enable IRQs last.
        self.bus.write_reg(C::REG_MAP.int_clear, 0xFFFF_FFFF);
        self.bus.mem_barrier();
        // Dummy APB read commits INT_CLEAR_REG write before enabling interrupts; status value is unused.
        let _ = self.bus.read_reg(C::REG_MAP.int_status);
        self.bus
            .write_reg(C::REG_MAP.int_enable, regs::INT_ENABLE_OPERATIONAL);
        self.bus.mem_barrier();

        self.mac_initialized = true;
        self.ap_vif_active = false;
        self.saved_multicast_len = 0;
        Ok(())
    }

    /// Deinitializes Wi-Fi MAC cleanly: masks and clears interrupts, halts RX
    /// DMA and aborts pending TX triggers, drains active TX/RX DMA while clocks
    /// remain active, disables the transceiver, and gates MAC clocks last.
    ///
    /// Callers MUST mask the Wi-Fi MAC hardware interrupt (and ensure any
    /// in-flight ISR invocation on any core has completed) before calling
    /// `deinit_mac`.
    pub fn deinit_mac(&mut self) {
        // 1. Mask primary/secondary interrupts and clear pending latches.
        self.bus.write_reg(C::REG_MAP.int_enable, 0);
        self.bus.write_reg(C::REG_MAP.int_enable_sec, 0);
        self.bus.write_reg(C::REG_MAP.int_clear, 0xFFFF_FFFF);
        self.bus.mem_barrier();
        let _ = self.bus.read_reg(C::REG_MAP.int_status);

        // 2. Halt RX DMA and abort armed TX trigger while clocks stay active.
        crate::phy_bridge::with_mmio_rmw_lock(|| {
            let r_rx = self.bus.read_reg(C::REG_MAP.rx_ctrl);
            self.bus
                .write_reg(C::REG_MAP.rx_ctrl, r_rx & !regs::RX_CTRL_BIT_ENABLE);

            for slot in regs::HwTxSlot::ALL {
                let trig_reg = C::REG_MAP.tx_plcp0_trig_slots[slot.index()];
                let r_trig = self.bus.read_reg(trig_reg);
                self.bus
                    .write_reg(trig_reg, r_trig & !regs::TX_PLCP0_TRIGGER_BITS);
            }
            self.bus.mem_barrier();
        });

        if !C::is_esp32_classic() {
            self.mac_initialized = false;
            self.ap_vif_active = false;
            self.saved_multicast_len = 0;
            return;
        }

        // 3. Drain active TX/RX DMA before gating clocks.
        self.bus.delay_us(32);

        let mut busy = true;
        let mut poll = 0;
        while poll < MAX_TX_DRAIN_POLLS {
            let clk_stat = self.bus.read_reg(regs::MAC_CLK_RST_REG);
            if (clk_stat & regs::MAC_CLK_RST_BIT_TX_ACTIVE) == 0 {
                busy = false;
                break;
            }
            self.bus.delay_us(1);
            poll += 1;
        }

        if busy {
            // Pulse TX/MAC abort reset while clocks are still ungated.
            crate::phy_bridge::with_mmio_rmw_lock(|| {
                let r3c58 = self.bus.read_reg(regs::MAC_INIT_REG_3C58);
                self.bus
                    .write_reg(regs::MAC_INIT_REG_3C58, (r3c58 & !0x0003_0000) | (2 << 16));
                self.bus.mem_barrier();
            });
            self.bus.delay_us(5);
            crate::phy_bridge::with_mmio_rmw_lock(|| {
                let r3c58_clr = self.bus.read_reg(regs::MAC_INIT_REG_3C58);
                self.bus
                    .write_reg(regs::MAC_INIT_REG_3C58, r3c58_clr & !0x0003_0000);
                self.bus.mem_barrier();
            });
            for _ in 0..MAX_POST_RESET_POLLS {
                if (self.bus.read_reg(regs::MAC_CLK_RST_REG) & regs::MAC_CLK_RST_BIT_TX_ACTIVE) == 0
                {
                    break;
                }
                self.bus.delay_us(1);
            }
        }

        // 4. Clear any late-arrived TX/IRQ status bits across all hardware TX slots.
        let mut all_err_mask = 0u32;
        let mut all_done_mask = 0u32;
        for slot in regs::HwTxSlot::ALL {
            all_err_mask |= regs::tx_err_slot_mask(slot);
            all_done_mask |= regs::tx_done_slot_mask(slot);
        }
        crate::phy_bridge::with_mmio_rmw_lock(|| {
            let r_err_clr = self.bus.read_reg(regs::TX_ERR_CLEAR_REG);
            self.bus.write_reg(
                regs::TX_ERR_CLEAR_REG,
                (r_err_clr & 0xF800_F800) | all_err_mask,
            );
            self.bus.write_reg(regs::TX_DONE_CLEAR_REG, all_done_mask);
            self.bus.write_reg(C::REG_MAP.int_clear, 0xFFFF_FFFF);
            self.bus.mem_barrier();

            // 5. Disable transceiver.
            let r3c04 = self.bus.read_reg(regs::MAC_CTRL_REG_3C04);
            self.bus.write_reg(
                regs::MAC_CTRL_REG_3C04,
                r3c04 | regs::MAC_CTRL_TRANSCEIVER_DISABLE_MASK,
            );
            self.bus.mem_barrier();

            // 6. Gate MAC clocks LAST after DMA is quiescent.
            let r_clk = self.bus.read_reg(regs::MAC_CLK_RST_REG);
            self.bus
                .write_reg(regs::MAC_CLK_RST_REG, r_clk | regs::MAC_CLK_RST_MASK_UNGATE);
            self.bus.mem_barrier();
        });

        self.mac_initialized = false;
        self.ap_vif_active = false;
        self.saved_multicast_len = 0;
        self.vif0_crypto_ctrl = 0x0003_0000;
        self.vif1_crypto_ctrl = 0x0003_0000;
    }

    /// Configures RX policy for passive scanning (promiscuous BSSID bypass).
    ///
    /// Vendor `hal_mac_rx_set_policy` only toggles `0x110` in the policy
    /// register; bit 1 is never written and is preserved as found.
    pub fn set_scan_rx_policy(&mut self) {
        self.set_vif_bssid(VifId::Sta, None);

        crate::phy_bridge::with_mmio_rmw_lock(|| {
            let pol_reg = C::REG_MAP.rx_policy_base;
            let pol = self.bus.read_reg(pol_reg);
            self.bus
                .write_reg(pol_reg, pol | regs::RX_POLICY_PROMISC_BYPASS);
        });
    }

    /// Clears `RX_POLICY_PROMISC_BYPASS` after scanning when not operating in
    /// promiscuous sniffer or unassociated AP mode.
    pub(crate) fn clear_scan_rx_policy(&mut self) {
        crate::phy_bridge::with_mmio_rmw_lock(|| {
            let pol_reg = C::REG_MAP.rx_policy_base;
            let pol = self.bus.read_reg(pol_reg);
            self.bus
                .write_reg(pol_reg, pol & !regs::RX_POLICY_PROMISC_BYPASS);
        });
    }

    /// Programs or clears a single hardware `STA_MAC` slot (`0..3`).
    /// Caller must hold `crate::phy_bridge::with_mmio_rmw_lock`.
    fn write_sta_mac_slot_locked(
        &mut self,
        slot: usize,
        addr: Option<[u8; 6]>,
        mask_low: u32,
        ctrl_val: u32,
    ) {
        let ctrl_reg = C::REG_MAP.sta_mac_mask_high_ctrl_reg(slot);
        let ctrl = self.bus.read_reg(ctrl_reg);
        self.bus
            .write_reg(ctrl_reg, ctrl & !regs::STA_MAC_BIT_ENABLE);
        match addr {
            Some(mac) => {
                let low = u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]);
                let high_cur = self.bus.read_reg(C::REG_MAP.sta_mac_high_reg(slot));
                let high = (high_cur & 0xFFFF_0000) | u32::from(mac[4]) | (u32::from(mac[5]) << 8);
                self.bus.write_reg(C::REG_MAP.sta_mac_low_reg(slot), low);
                self.bus.write_reg(C::REG_MAP.sta_mac_high_reg(slot), high);
                self.bus
                    .write_reg(C::REG_MAP.sta_mac_mask_low_reg(slot), mask_low);
                self.bus.write_reg(ctrl_reg, ctrl_val);
            }
            None => {
                self.bus.write_reg(C::REG_MAP.sta_mac_low_reg(slot), 0);
                let high_cur = self.bus.read_reg(C::REG_MAP.sta_mac_high_reg(slot));
                self.bus
                    .write_reg(C::REG_MAP.sta_mac_high_reg(slot), high_cur & 0xFFFF_0000);
                self.bus.write_reg(C::REG_MAP.sta_mac_mask_low_reg(slot), 0);
                self.bus.write_reg(ctrl_reg, 0);
            }
        }
    }

    // DEVIATION R5-1: File-wide assertion ratio in lmac_mmio.rs is below 2.0 under S-5; helper enforces two ensure_lmac checks. Approved by Jose Molina on 2026-12-14.
    fn sync_ap_vif_mac_and_policy(
        &mut self,
        vif: VifId,
        bssid: Option<[u8; 6]>,
    ) -> Result<(), LmacError> {
        let slot = vif as usize;
        ensure_lmac(vif == VifId::Ap, LmacError::InvalidParam)?;
        ensure_lmac(slot < regs::STA_MAC_SLOT_COUNT, LmacError::InvalidParam)?;
        let was_active = self.ap_vif_active;
        self.ap_vif_active = bssid.is_some();
        self.write_sta_mac_slot_locked(slot, bssid, 0xFFFF_FFFF, 0x0001_FFFF);
        let pol_reg = C::REG_MAP.rx_policy_reg(slot);
        let pol = self.bus.read_reg(pol_reg);
        self.bus
            .write_reg(pol_reg, pol & !regs::RX_POLICY_PROMISC_BYPASS);
        if was_active != self.ap_vif_active && self.saved_multicast_len > 0 {
            let len = self.saved_multicast_len;
            let saved = self.saved_multicast_groups;
            let _ = self.set_multicast_groups_locked(&saved[..len]);
        }
        Ok(())
    }

    /// Sets or clears the hardware BSSID filter for `vif` (`slot 0` for
    /// [`VifId::Sta`], `slot 1` for [`VifId::Ap`]).
    ///
    /// When `bssid` is `Some`, programs the corresponding BSSID filter slot,
    /// enables `BSSID_BIT_ENABLE`, and clears `RX_POLICY_PROMISC_BYPASS` when
    /// programming `VifId::Sta`. For `VifId::Ap`, also programs or clears
    /// `STA_MAC` slot 1 and `RX_POLICY` slot 1 matching `wifi_set_rx_policy`.
    // DEVIATION R5-1: File-wide assertion ratio in lmac_mmio.rs is below 2.0 and non-Result public return type precludes ? assertions. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R6-4: Public visibility retained to preserve esp32-cam-wifi-mac public crate API. Approved by Jose Molina on 2026-12-14.
    pub fn set_vif_bssid(&mut self, vif: VifId, bssid: Option<[u8; 6]>) {
        crate::phy_bridge::with_mmio_rmw_lock(|| {
            let slot = vif as usize;
            let ctrl_reg = C::REG_MAP.bssid_mask_high_ctrl_reg(slot);
            let ctrl = self.bus.read_reg(ctrl_reg);
            self.bus.write_reg(ctrl_reg, ctrl & !regs::BSSID_BIT_ENABLE);

            match bssid {
                Some(addr) => {
                    let low = u32::from_le_bytes([addr[0], addr[1], addr[2], addr[3]]);
                    self.bus
                        .write_reg(C::REG_MAP.bssid_filter_low_reg(slot), low);

                    let high_set_cur = self.bus.read_reg(C::REG_MAP.bssid_filter_high_reg(slot));
                    let high_val = (high_set_cur & 0xFFFF_0000)
                        | u32::from(addr[4])
                        | (u32::from(addr[5]) << 8);
                    self.bus
                        .write_reg(C::REG_MAP.bssid_filter_high_reg(slot), high_val);

                    self.bus
                        .write_reg(C::REG_MAP.bssid_mask_low_reg(slot), 0xFFFF_FFFF);
                    self.bus.write_reg(ctrl_reg, 0x0001_FFFF);

                    if vif == VifId::Sta {
                        let pol_reg = C::REG_MAP.rx_policy_base;
                        let pol = self.bus.read_reg(pol_reg);
                        self.bus
                            .write_reg(pol_reg, pol & !regs::RX_POLICY_PROMISC_BYPASS);
                    }
                }
                None => {
                    self.bus.write_reg(C::REG_MAP.bssid_filter_low_reg(slot), 0);
                    let high_clr_cur = self.bus.read_reg(C::REG_MAP.bssid_filter_high_reg(slot));
                    self.bus.write_reg(
                        C::REG_MAP.bssid_filter_high_reg(slot),
                        high_clr_cur & 0xFFFF_0000,
                    );
                    self.bus.write_reg(C::REG_MAP.bssid_mask_low_reg(slot), 0);
                    self.bus.write_reg(ctrl_reg, 0);
                }
            }
            if vif == VifId::Ap {
                // Precondition vif == VifId::Ap guarantees slot 1 is within STA_MAC and RX_POLICY bounds.
                let _ = self.sync_ap_vif_mac_and_policy(vif, bssid);
            }
            self.bus.mem_barrier();
        });
    }

    /// Programs or tears down a hardware RX BlockAck scoreboard slot (`0..8`)
    /// matching `libpp.a` (`hal_agreement_add_rx_ba` / `hal_agreement_del_rx_ba`).
    // DEVIATION R5-1: File-wide assertion ratio in lmac_mmio.rs is below 2.0 because untouched functions cannot be modified under S-5. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R6-4: Public visibility retained to preserve esp32-cam-wifi-mac public crate API. Approved by Jose Molina on 2026-12-14.
    pub fn configure_hw_rx_ba_session(
        &mut self,
        slot: u8,
        ta: [u8; 6],
        tid: u8,
        ssn: u16,
        win_size: u8,
        enable: bool,
    ) -> Result<(), LmacError> {
        ensure_lmac(slot < regs::MAC_RX_BA_MAX_SLOTS, LmacError::InvalidParam)?;
        ensure_lmac(
            !enable || (tid < 16 && ssn < 4096 && win_size <= 64),
            LmacError::InvalidParam,
        )?;

        crate::phy_bridge::with_mmio_rmw_lock(|| {
            let off = u32::from(slot) * C::REG_MAP.rx_ba_slot_stride;
            let ctrl_reg = C::REG_MAP.rx_ba_ctrl_base - off;
            let bm_lo_reg = C::REG_MAP.rx_ba_bitmap_lo_base - off;
            let bm_hi_reg = C::REG_MAP.rx_ba_bitmap_hi_base - off;

            if enable {
                let ta_lo = u32::from_le_bytes([ta[0], ta[1], ta[2], ta[3]]);
                let ta_hi = u32::from(ta[4]) | (u32::from(ta[5]) << 8);
                let win_ssn = (u32::from(win_size & 0x7F) << 13) | u32::from(ssn & 0x0FFF);

                self.bus.write_reg(C::REG_MAP.rx_ba_ta_lo_base - off, ta_lo);
                self.bus
                    .write_reg(C::REG_MAP.rx_ba_ta_hi_vif_base - off, ta_hi);
                self.bus
                    .write_reg(C::REG_MAP.rx_ba_win_ssn_base - off, win_ssn);

                let ctrl_en_cur = self.bus.read_reg(ctrl_reg);
                self.bus.write_reg(ctrl_reg, ctrl_en_cur & 0x7FFF_FFFF);
                self.bus.write_reg(bm_lo_reg, 0);
                self.bus.write_reg(bm_hi_reg, 0);
                let ctrl_val = (u32::from(tid & 0x0F) << 12) | 0xC000_0005;
                self.bus.write_reg(ctrl_reg, ctrl_val);
            } else {
                let ctrl_dis_cur = self.bus.read_reg(ctrl_reg);
                self.bus.write_reg(ctrl_reg, ctrl_dis_cur & 0x7FFF_FFFF);
                self.bus.write_reg(bm_lo_reg, 0);
                self.bus.write_reg(bm_hi_reg, 0);
                let ctrl_flush_cur = self.bus.read_reg(ctrl_reg);
                self.bus.write_reg(ctrl_reg, ctrl_flush_cur | 0x8000_0000);
                self.bus.write_reg(ctrl_reg, 0);
            }
            self.bus.mem_barrier();
        });
        Ok(())
    }

    /// Sets the hardware BSSID filter address in slot 0 and enforces
    /// BSSID checking through the BSSID mask enable bit (bit 16 of
    /// `0x3FF7_3024`) and by clearing the promiscuous bypass (`0x110`).
    pub fn set_associated_bssid(&mut self, bssid: [u8; 6]) {
        self.set_vif_bssid(VifId::Sta, Some(bssid));
    }

    fn set_multicast_filter_locked(&mut self, addrs: &[[u8; 6]]) -> Result<(), LmacError> {
        let start_slot = if self.ap_vif_active { 2 } else { 1 };
        let max_slots = regs::STA_MAC_SLOT_COUNT - start_slot;
        if addrs.len() > max_slots {
            return Err(LmacError::InvalidParam);
        }
        for addr in addrs {
            if (addr[0] & 0x01) == 0 {
                return Err(LmacError::InvalidParam);
            }
        }

        let mut idx = 0usize;
        while idx < max_slots {
            let slot = start_slot + idx;
            let entry = addrs.get(idx).copied();
            self.write_sta_mac_slot_locked(slot, entry, 0xFFFF_FFFF, 0x0001_FFFF);
            idx += 1;
        }
        self.bus.mem_barrier();
        Ok(())
    }

    fn set_multicast_groups_locked(&mut self, groups: &[[u8; 6]]) -> Result<(), LmacError> {
        if groups.len() > MAX_SW_MULTICAST_GROUPS {
            return Err(LmacError::InvalidParam);
        }
        for addr in groups {
            if (addr[0] & 0x01) == 0 {
                return Err(LmacError::InvalidParam);
            }
        }
        self.saved_multicast_len = groups.len();
        self.saved_multicast_groups[..groups.len()].copy_from_slice(groups);

        let hw_slots = if self.ap_vif_active {
            1
        } else {
            regs::STA_MAC_SLOT_COUNT - 1
        };
        if groups.len() <= hw_slots {
            self.multicast_filter.clear();
            return self.set_multicast_filter_locked(groups);
        }

        let mcast_accept = Some([0x01, 0, 0, 0, 0, 0]);
        if self.ap_vif_active {
            // Slot 1 is reserved for VifId::Ap; route multicast-accept policy to slot 2.
            self.write_sta_mac_slot_locked(2, mcast_accept, 0x0000_0001, regs::STA_MAC_BIT_ENABLE);
        } else {
            // Program slot 1 with I/G multicast bit match (01:00:00:00:00:00 / mask 0x01)
            // and disable slot 2 so all multicast frames reach the software filter.
            self.write_sta_mac_slot_locked(1, mcast_accept, 0x0000_0001, regs::STA_MAC_BIT_ENABLE);
            self.write_sta_mac_slot_locked(2, None, 0, 0);
        }
        self.bus.mem_barrier();

        self.multicast_filter.set_groups(groups)
    }

    /// Programs hardware multicast MAC address filter slots (`STA_MAC` slots
    /// `1..=2` when SoftAP is inactive, or slot `2` only when SoftAP is active,
    /// leaving slot 0 for STA MAC and slot 1 for `VifId::Ap`) (`GAP-20`).
    ///
    /// Accepts up to `2` multicast MAC addresses when SoftAP is inactive, or `1`
    /// when SoftAP is active (I/G bit `addr[0] & 1 == 1`). Passing an empty
    /// slice disables all available multicast filter slots.
    pub fn set_multicast_filter(&mut self, addrs: &[[u8; 6]]) -> Result<(), LmacError> {
        crate::phy_bridge::with_mmio_rmw_lock(|| {
            self.set_multicast_filter_locked(addrs)?;
            self.multicast_filter.clear();
            self.saved_multicast_len = addrs.len();
            self.saved_multicast_groups[..addrs.len()].copy_from_slice(addrs);
            Ok(())
        })
    }

    /// Programs hybrid hardware + software multicast group filtering:
    /// - When SoftAP is inactive: `<= 2` groups use exact hardware `STA_MAC`
    ///   slots `1..=2`, and `3..=16` groups use slot 1 multicast-accept plus
    ///   the 16-entry FNV-1a software filter table.
    /// - When SoftAP is active (slot 1 reserved for `VifId::Ap`): `<= 1` group
    ///   uses exact hardware `STA_MAC` slot `2`, and `2..=16` groups use slot 2
    ///   multicast-accept plus the 16-entry FNV-1a software filter table.
    pub fn set_multicast_groups(&mut self, groups: &[[u8; 6]]) -> Result<(), LmacError> {
        crate::phy_bridge::with_mmio_rmw_lock(|| self.set_multicast_groups_locked(groups))
    }

    /// Returns `true` if `dst` is accepted by the active multicast filter.
    #[inline]
    #[must_use]
    pub fn accepts_multicast_dst(&self, dst: &[u8; 6]) -> bool {
        self.multicast_filter.accepts(dst)
    }

    /// Reads the 64-bit hardware STA TSF timer in microseconds via
    /// `TSF_LO_REG` / `TSF_HI_REG` (`hal_get_tsf_time`) with hi-lo-hi rollover protection.
    #[must_use]
    pub fn read_tsf_us(&self) -> u64 {
        let hi1 = self.bus.read_reg(C::REG_MAP.tsf_hi);
        let mut lo = self.bus.read_reg(C::REG_MAP.tsf_lo);
        let hi2 = self.bus.read_reg(C::REG_MAP.tsf_hi);
        if hi1 != hi2 {
            lo = self.bus.read_reg(C::REG_MAP.tsf_lo);
        }
        u64::from(lo) | (u64::from(hi2) << 32)
    }

    /// Arms the TBTT wakeup target timestamp in microseconds against the 64-bit TSF clock.
    pub fn arm_tbtt_timer_us(&mut self, target_tsf_us: u64) {
        self.tbtt_target_tsf_us = Some(target_tsf_us);
    }

    /// Returns the currently armed TBTT target timestamp in microseconds, if any.
    #[inline]
    #[must_use]
    pub const fn tbtt_target_tsf_us(&self) -> Option<u64> {
        self.tbtt_target_tsf_us
    }

    /// Returns `true` if an armed TBTT target timestamp has been reached by [`Self::read_tsf_us`].
    #[inline]
    #[must_use]
    pub fn is_tbtt_due(&self) -> bool {
        self.tbtt_target_tsf_us
            .is_some_and(|target| self.read_tsf_us() >= target)
    }

    /// Programs a hardware CCMP key into the partitioned MAC key table for `vif`:
    /// - [`VifId::Sta`]: GTK slots `0..=1`, PTK slot `4`.
    /// - [`VifId::Ap`]: GTK slots `2..=3`, PTK slots `5..=19`.
    // DEVIATION R5-1: File-wide assertion ratio in lmac_mmio.rs is below 2.0 and non-Result public return type precludes ? assertions. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R6-4: Public visibility retained to preserve esp32-cam-wifi-mac public crate API. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R7-10: Public signature returns () rather than Result on invalid slot and performs a safe no-op return before any MMIO write. Approved by Jose Molina on 2026-12-14.
    pub fn install_vif_ccmp_key(
        &mut self,
        vif: VifId,
        slot: u8,
        peer_mac: Option<[u8; 6]>,
        key_id: u8,
        key: &[u8; 16],
    ) {
        let valid_slot = match vif {
            VifId::Sta => matches!(slot, 0..=1 | 4),
            VifId::Ap => matches!(slot, 2..=3 | 5..=19),
        };
        if !valid_slot || slot >= C::KEY_SLOT_COUNT || key_id > 3 {
            return;
        }
        crate::phy_bridge::with_mmio_rmw_lock(|| {
            let addr = peer_mac.unwrap_or([0u8; 6]);
            let slot_base = C::KEY_TABLE_BASE + u32::from(slot) * C::KEY_SLOT_STRIDE;
            let word0 = u32::from_le_bytes([addr[0], addr[1], addr[2], addr[3]]);
            let mode_bits = if slot < 4 { 6u32 << 21 } else { 3u32 << 21 };
            let word1 = u32::from(u16::from_le_bytes([addr[4], addr[5]]))
                | (3u32 << 18)
                | mode_bits
                | ((vif as u32 & 0x03) << 24)
                | (u32::from(key_id & 0x03) << 30);

            self.bus.write_reg(slot_base, word0);
            self.bus.write_reg(slot_base + 4, word1);

            let slot_mask = self.bus.read_reg(C::REG_MAP.hw_crypto_disable_end);
            let next_mask = slot_mask | (1u32 << u32::from(slot));
            self.bus
                .write_reg(C::REG_MAP.hw_crypto_disable_end, next_mask);

            for w in 0..4usize {
                let base = w * 4;
                let kw = [key[base], key[base + 1], key[base + 2], key[base + 3]];
                self.bus
                    .write_reg(slot_base + 8 + (w as u32) * 4, u32::from_le_bytes(kw));
            }

            for z in 0..4u32 {
                self.bus.write_reg(slot_base + 24 + z * 4, 0);
            }

            let r3810_addr = C::REG_MAP.hw_crypto_disable_start + 0x10;
            let r3810 = self.bus.read_reg(r3810_addr);
            self.bus.write_reg(r3810_addr, r3810 & 0xFF00_00FF);

            let ctrl_addr = match vif {
                VifId::Sta => {
                    self.vif0_crypto_ctrl = 0x0003_0103;
                    C::REG_MAP.hw_crypto_disable_start
                }
                VifId::Ap => {
                    self.vif1_crypto_ctrl = 0x0003_0103;
                    C::REG_MAP.hw_crypto_disable_start + 4
                }
            };
            self.bus.write_reg(ctrl_addr, 0x0003_0103);
            self.bus.mem_barrier();
        });
    }

    /// Clears a single hardware CCMP key slot belonging to `vif`.
    pub fn clear_vif_ccmp_slot(&mut self, vif: VifId, slot: u8) {
        let valid_slot = match vif {
            VifId::Sta => matches!(slot, 0..=1 | 4),
            VifId::Ap => matches!(slot, 2..=3 | 5..=19),
        };
        if !valid_slot || slot >= C::KEY_SLOT_COUNT {
            return;
        }
        crate::phy_bridge::with_mmio_rmw_lock(|| {
            let slot_mask = self.bus.read_reg(C::REG_MAP.hw_crypto_disable_end);
            self.bus.write_reg(
                C::REG_MAP.hw_crypto_disable_end,
                slot_mask & !(1u32 << u32::from(slot)),
            );
            let slot_base = C::KEY_TABLE_BASE + u32::from(slot) * C::KEY_SLOT_STRIDE;
            let mut word_idx = 0u32;
            while word_idx < 10 {
                self.bus.write_reg(slot_base + word_idx * 4, 0);
                word_idx += 1;
            }
            self.bus.mem_barrier();
        });
    }

    /// Clears hardware CCMP key slots belonging to `vif`:
    /// - [`VifId::Sta`]: slots `0..=1` and `4`
    /// - [`VifId::Ap`]: slots `2..=3` and `5..=19`
    // DEVIATION R5-1: File-wide assertion ratio in lmac_mmio.rs is below 2.0 and non-Result public return type precludes ? assertions. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R6-4: Public visibility retained to preserve esp32-cam-wifi-mac public crate API. Approved by Jose Molina on 2026-12-14.
    pub fn clear_vif_keys(&mut self, vif: VifId) {
        crate::phy_bridge::with_mmio_rmw_lock(|| {
            let mask: u32 = match vif {
                VifId::Sta => {
                    self.vif0_crypto_ctrl = 0x0003_0000;
                    self.bus
                        .write_reg(C::REG_MAP.hw_crypto_disable_start, 0x0003_0000);
                    (1 << 0) | (1 << 1) | (1 << 4)
                }
                VifId::Ap => {
                    self.vif1_crypto_ctrl = 0x0003_0000;
                    self.bus
                        .write_reg(C::REG_MAP.hw_crypto_disable_start + 4, 0x0003_0000);
                    (1 << 2) | (1 << 3) | (((1u32 << 15) - 1) << 5)
                }
            };

            let slot_mask = self.bus.read_reg(C::REG_MAP.hw_crypto_disable_end);
            self.bus
                .write_reg(C::REG_MAP.hw_crypto_disable_end, slot_mask & !mask);

            for slot in 0..20u32 {
                if slot < u32::from(C::KEY_SLOT_COUNT) && (mask & (1u32 << slot)) != 0 {
                    let slot_base = C::KEY_TABLE_BASE + slot * C::KEY_SLOT_STRIDE;
                    for word_idx in 0..10u32 {
                        self.bus.write_reg(slot_base + word_idx * 4, 0);
                    }
                }
            }

            self.bus.mem_barrier();
        });
    }

    /// Programs a hardware CCMP key into MAC key table `slot` (`0..=1` for STA
    /// GTK, `4` for STA PTK) and enables STA VIF 0 hardware CCMP RX decryption.
    pub fn install_sta_ccmp_key(&mut self, slot: u8, key_idx: u8, bssid: [u8; 6], key: &[u8; 16]) {
        self.install_vif_ccmp_key(VifId::Sta, slot, Some(bssid), key_idx, key);
    }

    /// Clears STA VIF 0 hardware CCMP key slots (`0..=1` and `4`) without
    /// disturbing AP VIF 1 slots (`2..=3`, `5..=19`) and restores
    /// software-crypto passthrough (`0x0003_0000`).
    pub fn clear_sta_ccmp_keys(&mut self) {
        self.clear_vif_keys(VifId::Sta);
    }

    /// Reads and validates the factory MAC address from ESP32 eFuse Block 0,
    /// verifying the ROM CRC-8 byte (`EFUSE_BLK0_RDATA2_REG[23:16]`),
    /// non-zero/non-broadcast, and unicast bit (`mac[0] & 1 == 0`) (M-220).
    pub fn try_read_efuse_sta_mac(&self) -> Result<[u8; 6], LmacError> {
        if !C::is_esp32_classic() {
            return Err(LmacError::InvalidParam);
        }
        let w1 = self.bus.read_reg(regs::EFUSE_BLK0_RDATA1_REG);
        let w2 = self.bus.read_reg(regs::EFUSE_BLK0_RDATA2_REG);
        let mac = [
            (w2 >> 8) as u8,
            w2 as u8,
            (w1 >> 24) as u8,
            (w1 >> 16) as u8,
            (w1 >> 8) as u8,
            w1 as u8,
        ];
        let stored_crc = ((w2 >> 16) & 0xFF) as u8;
        let expected_crc = efuse_mac_crc8(&mac);
        if stored_crc != expected_crc {
            return Err(LmacError::InvalidEfuseMac);
        }
        if mac == [0u8; 6] || mac == [0xFFu8; 6] || (mac[0] & 0x01) != 0 {
            return Err(LmacError::InvalidEfuseMac);
        }
        Ok(mac)
    }

    /// Reads the validated factory MAC address from ESP32 eFuse Block 0,
    /// returning `[0; 6]` if eFuse CRC-8 or unicast validation fails.
    ///
    /// Prefer [`Self::try_read_efuse_sta_mac`] for explicit error handling.
    #[must_use]
    pub fn read_efuse_sta_mac(&self) -> [u8; 6] {
        self.try_read_efuse_sta_mac().unwrap_or_default()
    }

    /// Reads a conditioned 32-bit hardware random number from `WDEV_RND_REG`
    /// with active RF/MAC init gating, inter-read cycle spacing, stuck-at
    /// health check, and SHA-256 entropy pool conditioning (M-015).
    pub fn try_hw_random_u32(&mut self) -> Result<u32, LmacError> {
        if !C::is_esp32_classic() {
            return Err(LmacError::InvalidParam);
        }
        if !self.mac_initialized {
            return Err(LmacError::RngNotReady);
        }
        #[cfg(target_arch = "xtensa")]
        if !crate::phy_bridge::is_phy_session_active() {
            return Err(LmacError::RngNotReady);
        }

        // Sample 4 hardware RNG words with >= 2 us (>= 160 APB cycles)
        // inter-read spacing per ESP32 TRM requirements.
        let mut samples = [0u32; 4];
        let mut idx = 0;
        while idx < 4 {
            if idx > 0 {
                self.bus.delay_us(2);
            }
            samples[idx] = self.bus.read_reg(regs::WDEV_RND_REG);
            idx += 1;
        }

        // Stuck-at / repetition health check: reject if all 4 raw samples match.
        let all_equal =
            samples[0] == samples[1] && samples[1] == samples[2] && samples[2] == samples[3];
        if all_equal {
            return Err(LmacError::RngHealthCheckFailed);
        }

        let prev = self.last_raw_rng;
        self.last_raw_rng = samples[3];
        self.rng_counter = self.rng_counter.wrapping_add(1);

        let ctr_lo = self.rng_counter as u32;
        let ctr_hi = (self.rng_counter >> 32) as u32;
        let mut block = [
            samples[0],
            samples[1],
            samples[2],
            samples[3],
            ctr_lo,
            ctr_hi,
            prev,
            self.rng_pool[0] ^ samples[0],
            self.rng_pool[1] ^ samples[1],
            self.rng_pool[2] ^ samples[2],
            self.rng_pool[3] ^ samples[3],
            self.rng_pool[4] ^ ctr_lo,
            self.rng_pool[5] ^ ctr_hi,
            self.rng_pool[6] ^ 0x8000_0000,
            self.rng_pool[7],
            0x0000_0100,
        ];
        sha256_compress_pool(&mut self.rng_pool, &block);
        let mut z = 0;
        while z < block.len() {
            // JUSTIFICATION: Scrub conditioned RNG input block from stack.
            // SAFETY: `&mut block[z]` is a valid, aligned stack element.
            unsafe {
                core::ptr::write_volatile(&mut block[z], 0);
            }
            z += 1;
        }
        let mut s = 0;
        while s < samples.len() {
            // JUSTIFICATION: Scrub raw hardware RNG samples from stack.
            // SAFETY: `&mut samples[s]` is a valid, aligned stack element.
            unsafe {
                core::ptr::write_volatile(&mut samples[s], 0);
            }
            s += 1;
        }
        core::sync::atomic::compiler_fence(Ordering::SeqCst);

        Ok(self.rng_pool[0] ^ self.rng_pool[4])
    }

    /// Disables 802.11b low-rate transmissions in MAC rate control tables.
    pub fn disable_low_rate(&mut self) {
        if !C::is_esp32_classic() {
            return;
        }
        crate::phy_bridge::with_mmio_rmw_lock(|| {
            self.bus
                .write_reg(regs::AUTOACK_RATE_INIT_REGS[7], 0x090B_0B0B);
            self.bus
                .write_reg(regs::AUTOACK_RATE_INIT_REGS[6], 0x0909_0909);

            // M-167: Barrier across PeriBus1 (0x3FF7_*) -> PeriBus2 (0x6001_*).
            self.bus.mem_barrier();

            let r6860 = self.bus.read_reg(regs::MAC_LOW_RATE_DISABLE_REG_6860);
            self.bus
                .write_reg(regs::MAC_LOW_RATE_DISABLE_REG_6860, r6860 & 0xFFFF_F3FF);

            let r687c = self.bus.read_reg(regs::MAC_LOW_RATE_DISABLE_REG_687C);
            self.bus
                .write_reg(regs::MAC_LOW_RATE_DISABLE_REG_687C, r687c & 0xFFFF_F7FF);
            self.bus.mem_barrier();
        });
    }

    /// Enables 802.11b 1/2 Mbps CCK low-rate transmissions in MAC tables.
    pub fn enable_low_rate(&mut self) {
        if !C::is_esp32_classic() {
            return;
        }
        crate::phy_bridge::with_mmio_rmw_lock(|| {
            self.bus
                .write_reg(regs::AUTOACK_RATE_INIT_REGS[7], 0x0B0B_0B0B);
            self.bus
                .write_reg(regs::AUTOACK_RATE_INIT_REGS[6], 0x0B0B_0B0B);

            // M-167: Barrier across PeriBus1 (0x3FF7_*) -> PeriBus2 (0x6001_*).
            self.bus.mem_barrier();

            let r6860 = self.bus.read_reg(regs::MAC_LOW_RATE_DISABLE_REG_6860);
            self.bus
                .write_reg(regs::MAC_LOW_RATE_DISABLE_REG_6860, r6860 | 0x0000_0C00);

            let r687c = self.bus.read_reg(regs::MAC_LOW_RATE_DISABLE_REG_687C);
            self.bus
                .write_reg(regs::MAC_LOW_RATE_DISABLE_REG_687C, r687c | 0x0000_0800);
            self.bus.mem_barrier();
        });
    }

    /// Reads the interrupt status register, clears only handled asserted
    /// interrupts (W1C) followed by a memory barrier and APB read-back, and
    /// returns decoded [`LmacIrqEvents`] including any unhandled raw bits.
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    pub fn poll_and_clear_irqs(&mut self) -> LmacIrqEvents {
        let status = self.bus.read_reg(C::REG_MAP.int_status);
        let handled = status & regs::INT_HANDLED_MASK;
        let unhandled = status & !regs::INT_HANDLED_MASK;

        if handled != 0 {
            self.bus.write_reg(C::REG_MAP.int_clear, handled);
            self.bus.mem_barrier();
            // Dummy APB read-back ensures the W1C write commits before return.
            let _ = self.bus.read_reg(C::REG_MAP.int_status);
        }

        let latched_timeout = crate::irq::WIFI_IRQ_NOTIFY.take_tx_timeout();

        LmacIrqEvents {
            rx_ready: (status & regs::INT_RX_MASK) != 0,
            tx_done: (status & regs::INT_TX_DONE) != 0,
            tx_collision: (status & regs::INT_TX_COLL) != 0,
            tx_timeout: (status & regs::INT_TX_TIMEOUT) != 0 || latched_timeout,
            panic_wdt: (status & regs::INT_PANIC_WDT) != 0,
            raw_unhandled: unhandled,
        }
    }

    #[must_use]
    fn poll_rx_reload_cleared(&self, max_polls: u32) -> bool {
        let mut poll = 0;
        while poll < max_polls {
            if (self.bus.read_reg(C::REG_MAP.rx_ctrl) & regs::RX_CTRL_BIT_RELOAD) == 0 {
                return true;
            }
            core::hint::spin_loop();
            poll += 1;
        }
        false
    }

    /// Pulses `RX_CTRL_BIT_RELOAD` and bounded-polls while the caller holds
    /// `MMIO_RMW_LOCK`.
    #[must_use]
    fn pulse_rx_reload_locked(&mut self, max_polls: u32) -> bool {
        let r = self.bus.read_reg(C::REG_MAP.rx_ctrl);
        self.bus
            .write_reg(C::REG_MAP.rx_ctrl, r | regs::RX_CTRL_BIT_RELOAD);
        self.bus.mem_barrier();
        self.poll_rx_reload_cleared(max_polls)
    }

    /// Signals the RX DMA controller to reload descriptor ring pointers under
    /// the crate-wide MMIO RMW spinlock (M-166 / M-072) and bounded-polls until
    /// hardware auto-clears `RX_CTRL_BIT_RELOAD`.
    ///
    /// Returns `true` if `RX_CTRL_BIT_RELOAD` cleared before `MAX_RX_RELOAD_POLLS`,
    /// or `false` if the hardware poll timed out (wedged RX DMA).
    #[must_use]
    pub fn reload_rx_dma(&mut self) -> bool {
        crate::phy_bridge::with_mmio_rmw_lock(|| {
            let r = self.bus.read_reg(C::REG_MAP.rx_ctrl);
            self.bus
                .write_reg(C::REG_MAP.rx_ctrl, r | regs::RX_CTRL_BIT_RELOAD);
            self.bus.mem_barrier();
        });
        self.poll_rx_reload_cleared(MAX_RX_RELOAD_POLLS)
    }

    /// Reloads RX DMA and restarts `rx_base_dscr` from the first newly appended
    /// descriptor when hardware halted at a former null-terminated tail
    /// (`rx_next_dscr == 0x3FF0_0000`).
    ///
    /// Holds `MMIO_RMW_LOCK` across the entire reload, halted-tail inspection
    /// (`C::REG_MAP.rx_last_dscr`), re-verification, `rx_base_dscr` update, and
    /// follow-up reload to prevent TOCTOU races against `reload_rx_dma_iram` or
    /// hardware advancing out of the halted state.
    // DEVIATION R5-1: File-wide assertion ratio in lmac_mmio.rs is below 2.0 under S-5, and void reload helper cannot return Result. Approved by Jose Molina on 2026-12-14.
    #[inline(never)]
    pub(crate) fn reload_rx_dma_ring<const N: usize, const BUF_LEN: usize>(
        &mut self,
        ring: &crate::dma_ring::WifiRxRing<N, BUF_LEN>,
    ) {
        crate::phy_bridge::with_mmio_rmw_lock(|| {
            let _ = self.pulse_rx_reload_locked(MAX_RX_RELOAD_POLLS_LOCKED);
            if self.bus.read_reg(C::REG_MAP.rx_next_dscr) == 0x3FF0_0000 {
                let last = self.bus.read_reg(C::REG_MAP.rx_last_dscr);
                if let Some(restart) = ring.restart_addr_after_last_dscr(last) {
                    if self.bus.read_reg(C::REG_MAP.rx_next_dscr) == 0x3FF0_0000
                        && self.bus.read_reg(C::REG_MAP.rx_last_dscr) == last
                    {
                        self.bus.mem_barrier();
                        self.bus.write_reg(C::REG_MAP.rx_base_dscr, restart);
                        self.bus.mem_barrier();
                        let _ = self.pulse_rx_reload_locked(MAX_RX_RELOAD_POLLS_LOCKED);
                    }
                }
            }
        });
    }

    /// Returns `true` when the RX DMA has no next descriptor
    /// (`rx_next_dscr == 0x3FF0_0000`) and cannot store another frame.
    #[must_use]
    pub(crate) fn rx_dma_halted(&self) -> bool {
        self.bus.read_reg(C::REG_MAP.rx_next_dscr) == 0x3FF0_0000
    }

    /// Returns the raw hardware RX end-state byte from register 0x30A4.
    #[must_use]
    pub fn rx_end_state(&self) -> u8 {
        if !C::is_esp32_classic() {
            return 0;
        }
        (self.bus.read_reg(regs::MAC_RX_REG_30A4) & 0xFF) as u8
    }

    /// Checks whether the hardware TX engine is idle (`TX_ACTIVE == 0`) or
    /// MAC clocks are gated, running [`Self::abort_and_drain_tx`] if TX is
    /// still active, and returns `true` once TX DMA is confirmed quiescent.
    pub fn try_reclaim_tx_drain(&mut self) -> bool {
        if !C::is_esp32_classic() {
            return false;
        }
        let clk_stat = self.bus.read_reg(regs::MAC_CLK_RST_REG);
        if (clk_stat & regs::MAC_CLK_RST_MASK_UNGATE) == regs::MAC_CLK_RST_MASK_UNGATE {
            return true;
        }
        if (clk_stat & regs::MAC_CLK_RST_BIT_TX_ACTIVE) == 0 {
            return true;
        }
        self.abort_and_drain_tx()
    }

    /// Aborts TX `slot` trigger, drains `TX_ACTIVE == 0` (pulsing the
    /// `MAC_INIT_REG_3C58` abort reset if `TX_ACTIVE` remains high after
    /// `MAX_TX_DRAIN_POLLS`), re-verifies `TX_ACTIVE == 0`, clears any late
    /// slot completion/error latches, and returns `true` iff TX drained
    /// cleanly (`M-074`).
    // DEVIATION R5-1: File-wide assertion ratio in lmac_mmio.rs is below 2.0 under S-5, and bool drain helper cannot use ? assertions. Approved by Jose Molina on 2026-12-14.
    fn abort_and_drain_tx_slot(&mut self, slot: regs::HwTxSlot) -> bool {
        self.abort_and_drain_tx_slots(&[slot])
    }

    // DEVIATION R5-1: File-wide assertion ratio in lmac_mmio.rs is below 2.0 under S-5, and bool drain helper cannot use ? assertions. Approved by Jose Molina on 2026-12-14.
    fn abort_and_drain_tx_slots(&mut self, slots: &[regs::HwTxSlot]) -> bool {
        if !C::is_esp32_classic() {
            return false;
        }

        // Follow `libpp.a::lmacDisableTransmit` (`hal_mac_tx_set_cca(3)` -> 16 us
        // -> record/clear bit 30 `TX_PLCP0_VALID_BIT` -> unconditional
        // `hal_mac_tx_set_cca(0)` -> `hal_mac_txq_disable` `[31:30]` on valid slots)
        // before polling `TX_ACTIVE` and before any `MAC_INIT_REG_3C58[17:16]` fallback.
        crate::phy_bridge::with_mmio_rmw_lock(|| {
            let r3c58 = self.bus.read_reg(regs::MAC_INIT_REG_3C58);
            let cca_hold = regs::MAC_INIT_3C58_CCA_HOLD << regs::MAC_INIT_3C58_CCA_SHIFT;
            self.bus.write_reg(
                regs::MAC_INIT_REG_3C58,
                (r3c58 & !regs::MAC_INIT_3C58_CCA_MASK) | cca_hold,
            );
            self.bus.mem_barrier();
        });
        self.bus.delay_us(16);

        let mut valid_mask = 0u8;
        crate::phy_bridge::with_mmio_rmw_lock(|| {
            for &slot in slots {
                let trig_reg = C::REG_MAP.tx_plcp0_trig_slots[slot.index()];
                let r_trig = self.bus.read_reg(trig_reg);
                if (r_trig & regs::TX_PLCP0_VALID_BIT) != 0 {
                    valid_mask |= 1u8 << slot.index();
                }
                self.bus
                    .write_reg(trig_reg, r_trig & !regs::TX_PLCP0_VALID_BIT);
            }
            self.bus.mem_barrier();
        });

        crate::phy_bridge::with_mmio_rmw_lock(|| {
            let r3c58 = self.bus.read_reg(regs::MAC_INIT_REG_3C58);
            let cca_normal = regs::MAC_INIT_3C58_CCA_NORMAL << regs::MAC_INIT_3C58_CCA_SHIFT;
            self.bus.write_reg(
                regs::MAC_INIT_REG_3C58,
                (r3c58 & !regs::MAC_INIT_3C58_CCA_MASK) | cca_normal,
            );
            self.bus.mem_barrier();
            for &slot in slots {
                if (valid_mask & (1u8 << slot.index())) != 0 {
                    let trig_reg = C::REG_MAP.tx_plcp0_trig_slots[slot.index()];
                    let r_trig = self.bus.read_reg(trig_reg);
                    self.bus
                        .write_reg(trig_reg, r_trig & !regs::TX_PLCP0_TRIGGER_BITS);
                }
            }
            self.bus.mem_barrier();
        });

        let mut drained = false;
        for _ in 0..MAX_TX_DRAIN_POLLS {
            if (self.bus.read_reg(regs::MAC_CLK_RST_REG) & regs::MAC_CLK_RST_BIT_TX_ACTIVE) == 0 {
                drained = true;
                break;
            }
            self.bus.delay_us(1);
        }

        let escalated_global_reset = !drained;
        if escalated_global_reset {
            self.tx_global_resets = self.tx_global_resets.saturating_add(1);
            // Pulse TX/MAC abort reset (matching `deinit_mac`) and re-verify
            // `TX_ACTIVE == 0` in a short bounded loop before reporting drain success.
            crate::phy_bridge::with_mmio_rmw_lock(|| {
                let r3c58 = self.bus.read_reg(regs::MAC_INIT_REG_3C58);
                self.bus
                    .write_reg(regs::MAC_INIT_REG_3C58, (r3c58 & !0x0003_0000) | (2 << 16));
                self.bus.mem_barrier();
            });
            self.bus.delay_us(5);
            crate::phy_bridge::with_mmio_rmw_lock(|| {
                let r3c58_clr = self.bus.read_reg(regs::MAC_INIT_REG_3C58);
                self.bus
                    .write_reg(regs::MAC_INIT_REG_3C58, r3c58_clr & !0x0003_0000);
                self.bus.mem_barrier();
            });

            for _ in 0..MAX_POST_RESET_POLLS {
                if (self.bus.read_reg(regs::MAC_CLK_RST_REG) & regs::MAC_CLK_RST_BIT_TX_ACTIVE) == 0
                {
                    drained = true;
                    break;
                }
                self.bus.delay_us(1);
            }
        }

        // The global `MAC_INIT_REG_3C58` reset aborts every hardware TX slot, so
        // clear trigger bits, completion/error latches, and IRQ notifications for
        // `HwTxSlot::ALL` when escalated.
        let clear_slots: &[regs::HwTxSlot] = if escalated_global_reset {
            &regs::HwTxSlot::ALL
        } else {
            slots
        };
        crate::phy_bridge::with_mmio_rmw_lock(|| {
            if escalated_global_reset {
                for &slot in clear_slots {
                    let trig_reg = C::REG_MAP.tx_plcp0_trig_slots[slot.index()];
                    let r_trig = self.bus.read_reg(trig_reg);
                    self.bus
                        .write_reg(trig_reg, r_trig & !regs::TX_PLCP0_TRIGGER_BITS);
                }
            }
            let mut err_mask = 0u32;
            let mut done_mask = 0u32;
            for &slot in clear_slots {
                err_mask |= regs::tx_err_slot_mask(slot);
                done_mask |= regs::tx_done_slot_mask(slot);
            }
            let r_err_clr = self.bus.read_reg(regs::TX_ERR_CLEAR_REG);
            self.bus
                .write_reg(regs::TX_ERR_CLEAR_REG, (r_err_clr & 0xF800_F800) | err_mask);
            self.bus.write_reg(regs::TX_DONE_CLEAR_REG, done_mask);
            self.bus.mem_barrier();
            for &slot in clear_slots {
                let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_slot_done(slot);
            }
            let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_timeout();
        });
        drained
    }

    fn abort_and_drain_tx(&mut self) -> bool {
        self.abort_and_drain_tx_slots(&regs::HwTxSlot::ALL)
    }

    /// Programs WMM EDCA parameters (`AIFSN`, `CWmin`, `timeout`) for `slot`.
    /// Caller must hold `crate::phy_bridge::with_mmio_rmw_lock`.
    fn configure_edca_slot_locked(
        &mut self,
        slot: regs::HwTxSlot,
        params: regs::EdcaParams,
        timeout: u16,
    ) {
        let reg = C::REG_MAP.tx_timeout_edca_slots[slot.index()];
        let r_edca = self.bus.read_reg(reg);
        self.bus.write_reg(
            reg,
            (r_edca & 0xF000_0000) | params.encode_timeout_edca(timeout),
        );
    }

    /// Programs WMM EDCA parameters (`AIFSN`, `CWmin`, `timeout`) for `slot`.
    pub fn configure_edca_slot(
        &mut self,
        slot: regs::HwTxSlot,
        params: regs::EdcaParams,
        timeout: u16,
    ) {
        crate::phy_bridge::with_mmio_rmw_lock(|| {
            self.configure_edca_slot_locked(slot, params, timeout);
        });
    }

    /// Programs default IEEE 802.11 Table 9-137 WMM EDCA parameters across all 5
    /// hardware TX slots (`0..=4`) with the `512` TU (`0x200`) MSDU lifetime
    /// verified from `libpp.a::lmacSetTxFrame`.
    // DEVIATION R5-1: File-wide assertion ratio in lmac_mmio.rs is below 2.0 under S-5, and void public API cannot use ? assertions. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R6-4: Public visibility retained to preserve esp32-cam-wifi-mac public crate API. Approved by Jose Molina on 2026-12-14.
    pub fn configure_default_edca_slots(&mut self) {
        crate::phy_bridge::with_mmio_rmw_lock(|| {
            for slot in regs::HwTxSlot::ALL {
                self.configure_edca_slot_locked(slot, regs::EdcaParams::for_slot(slot), 512);
            }
            self.bus.mem_barrier();
        });
    }

    /// Programs TX DMA/PLCP registers and triggers hardware transmission without
    /// blocking or spinning for completion, defaulting to [`TxCrypto::SoftwareBypass`]
    /// when the MPDU `Protected` bit (`FC1 & 0x40`) is set or [`TxCrypto::None`] otherwise.
    ///
    /// Callers must poll [`Self::poll_tx_once`] (and [`Self::abort_tx_timeout`]
    /// if a software deadline expires) to reclaim ownership of the TX DMA slot.
    pub fn submit_tx_async(
        &mut self,
        desc_addr: u32,
        mpdu: &[u8],
        rate: WifiPhyRate,
        dur_us: u16,
        wait_ack: bool,
    ) -> Result<(), LmacError> {
        self.submit_tx_async_with_crypto(
            desc_addr,
            mpdu,
            rate,
            dur_us,
            wait_ack,
            default_tx_crypto(mpdu),
        )
    }

    /// Programs TX DMA/PLCP registers with explicit [`TxCrypto`] mode and triggers
    /// hardware transmission without blocking or spinning for completion.
    pub fn submit_tx_async_with_crypto(
        &mut self,
        desc_addr: u32,
        mpdu: &[u8],
        rate: WifiPhyRate,
        dur_us: u16,
        wait_ack: bool,
        tx_crypto: TxCrypto,
    ) -> Result<(), LmacError> {
        self.submit_tx_async_for_vif(
            desc_addr,
            mpdu,
            rate,
            dur_us,
            wait_ack,
            tx_crypto,
            VifId::Sta,
        )
    }

    /// Programs TX DMA/PLCP registers for a specific [`VifId`] (`vif as u8` as
    /// `interface_id` in `TX_PLCP1_REG`) on slot 0 (`HwTxSlot::AcVo`) and triggers
    /// hardware transmission.
    #[allow(clippy::too_many_arguments)]
    pub fn submit_tx_async_for_vif(
        &mut self,
        desc_addr: u32,
        mpdu: &[u8],
        rate: WifiPhyRate,
        dur_us: u16,
        wait_ack: bool,
        tx_crypto: TxCrypto,
        vif: VifId,
    ) -> Result<(), LmacError> {
        self.submit_tx_slot(
            regs::HwTxSlot::AcVo,
            desc_addr,
            mpdu.len(),
            rate,
            dur_us,
            wait_ack,
            tx_crypto,
            vif,
        )
    }

    /// Programs TX DMA/PLCP registers for `slot` (`0..=4`) and triggers
    /// hardware transmission without blocking or spinning for completion.
    #[allow(clippy::too_many_arguments)]
    pub fn submit_tx_slot(
        &mut self,
        slot: regs::HwTxSlot,
        desc_addr: u32,
        mpdu_len: usize,
        rate: WifiPhyRate,
        dur_us: u16,
        wait_ack: bool,
        tx_crypto: TxCrypto,
        vif: VifId,
    ) -> Result<(), LmacError> {
        self.submit_tx_slot_inner(
            slot, desc_addr, mpdu_len, rate, dur_us, wait_ack, tx_crypto, vif, false, None, None,
        )
    }

    /// Programs TX DMA/PLCP registers for an 802.11n A-MPDU burst on `slot`,
    /// setting `TX_HTSIG1_AGGREGATION` (`1 << 27` in `TX_HTSIG1_REG`,
    /// `0x3FF7_4260`) and triggering hardware transmission.
    ///
    /// Caps `ampdu_len` at [`crate::ampdu_tx::AMPDU_MAX_DMA_PAYLOAD`] (`4088` B)
    /// so `ampdu_len + 4` (trailing FCS) fits within `MAX_DMA_BUF_LEN` (`0xFFC`).
    /// See [`crate::ampdu_tx::AMPDU_TX_HW_CERTIFIED`] for the silicon checks
    /// still required before enabling A-MPDU TX by default.
    #[allow(clippy::too_many_arguments)]
    pub fn submit_ampdu_slot(
        &mut self,
        slot: regs::HwTxSlot,
        desc_addr: u32,
        ampdu_len: usize,
        rate: WifiPhyRate,
        dur_us: u16,
        tx_crypto: TxCrypto,
        vif: VifId,
    ) -> Result<(), LmacError> {
        if !rate.is_ht() {
            return Err(LmacError::InvalidParam);
        }
        self.submit_tx_slot_inner(
            slot, desc_addr, ampdu_len, rate, dur_us, true, tx_crypto, vif, true, None, None,
        )
    }

    /// Submits a Classic ESP32 chained `lldesc_t` A-MPDU burst matching
    /// `libpp.a::mac_tx_set_plcp1` and `mac_tx_set_htsig`:
    /// - `TX_PLCP1_REG[11:0]` = `first_mpdu_len + 4`
    /// - `TX_HTSIG1_REG[27]` = `1` (`TX_HTSIG1_AGGREGATION`)
    /// - `TX_HTSIG1_REG[23:8]` = `total_ampdu_len`
    /// - `TX_HTSIG2_REG[15:0]` = `first_mpdu_len + 4`
    /// - `TX_HTSIG2_REG[19:16]` = `0x9`
    #[allow(clippy::too_many_arguments)]
    pub fn submit_ampdu_chain_slot(
        &mut self,
        slot: regs::HwTxSlot,
        desc_addr: u32,
        first_mpdu_len: usize,
        total_ampdu_len: usize,
        rate: WifiPhyRate,
        dur_us: u16,
        tx_crypto: TxCrypto,
        vif: VifId,
    ) -> Result<(), LmacError> {
        self.submit_ampdu_chain_slot_with_access(
            slot,
            desc_addr,
            first_mpdu_len,
            total_ampdu_len,
            rate,
            dur_us,
            tx_crypto,
            vif,
            None,
        )
    }

    /// [`Self::submit_ampdu_chain_slot`] with explicit channel-access parameters.
    /// `None` selects the default EDCA parameters of `slot` without RTS.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn submit_ampdu_chain_slot_with_access(
        &mut self,
        slot: regs::HwTxSlot,
        desc_addr: u32,
        first_mpdu_len: usize,
        total_ampdu_len: usize,
        rate: WifiPhyRate,
        dur_us: u16,
        tx_crypto: TxCrypto,
        vif: VifId,
        access: Option<TxAccess>,
    ) -> Result<(), LmacError> {
        if !rate.is_ht() {
            return Err(LmacError::InvalidParam);
        }
        self.submit_tx_slot_inner(
            slot,
            desc_addr,
            first_mpdu_len,
            rate,
            dur_us,
            true,
            tx_crypto,
            vif,
            true,
            Some(total_ampdu_len),
            access,
        )
    }

    /// Submits one ACK-waiting STA MPDU on slot 0 with explicit channel-access
    /// parameters. `None` selects the default EDCA parameters of the slot.
    pub(crate) fn submit_sta_mpdu_with_access(
        &mut self,
        desc_addr: u32,
        mpdu_len: usize,
        rate: WifiPhyRate,
        dur_us: u16,
        tx_crypto: TxCrypto,
        access: Option<TxAccess>,
    ) -> Result<(), LmacError> {
        self.submit_tx_slot_inner(
            regs::HwTxSlot::AcVo,
            desc_addr,
            mpdu_len,
            rate,
            dur_us,
            true,
            tx_crypto,
            VifId::Sta,
            false,
            None,
            access,
        )
    }

    /// Programs TX registers for `slot` and asserts `TX_PLCP0_TRIGGER_BITS`.
    ///
    /// Returns [`LmacError::TxBusy`] if `TX_PLCP0_TRIGGER_BITS` is already armed
    /// on `slot`. Because `INT_TX_TIMEOUT` is a single shared latch across all
    /// hardware TX slots, callers relying on hardware timeout detection MUST
    /// keep at most one hardware TX slot in flight at a time; this routine skips
    /// clearing `INT_TX_TIMEOUT` while another slot remains armed.
    // DEVIATION R10-8: 10-parameter private slot helper preserves untouched public `submit_tx_slot` and `submit_ampdu_slot` callers under S-5. Approved by Jose Molina on 2026-12-14.
    #[allow(clippy::too_many_arguments)]
    // DEVIATION R4-2: Sequential single-slot LMAC PLCP/HT-SIG/trigger MMIO setup exceeds 60 lines with zero loops or recursion. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R5-1: File-wide assertion ratio in lmac_mmio.rs is below 2.0 because untouched non-Result methods cannot be altered under S-5. Approved by Jose Molina on 2026-12-14.
    fn submit_tx_slot_inner(
        &mut self,
        slot: regs::HwTxSlot,
        desc_addr: u32,
        mpdu_len: usize,
        rate: WifiPhyRate,
        dur_us: u16,
        wait_ack: bool,
        tx_crypto: TxCrypto,
        vif: VifId,
        is_ampdu: bool,
        chain_total_len: Option<usize>,
        access: Option<TxAccess>,
    ) -> Result<(), LmacError> {
        if !C::is_esp32_classic() {
            return Err(LmacError::InvalidParam);
        }
        let max_len = if is_ampdu && chain_total_len.is_none() {
            crate::ampdu_tx::AMPDU_MAX_DMA_PAYLOAD
        } else {
            1600
        };
        ensure_lmac(
            mpdu_len > 0 && mpdu_len <= max_len,
            LmacError::InvalidPayloadLength,
        )?;
        let first_psdu_len = mpdu_len
            .checked_add(4)
            .ok_or(LmacError::InvalidPayloadLength)?;
        let first_psdu_len_u16 =
            u16::try_from(first_psdu_len).map_err(|_| LmacError::InvalidPayloadLength)?;
        let validated_chain_total_len: Option<u16> = match chain_total_len {
            Some(total) => {
                if total <= first_psdu_len {
                    return Err(LmacError::InvalidPayloadLength);
                }
                Some(u16::try_from(total).map_err(|_| LmacError::InvalidPayloadLength)?)
            }
            None => None,
        };
        // M-073: Validate alignment and ESP32 internal DRAM bounds on Xtensa.
        validate_dma_desc_addr::<C>(desc_addr)?;
        let plcp1 = build_tx_plcp1(
            mpdu_len,
            rate,
            tx_crypto,
            vif as u8,
            self.ht40_enabled && rate.is_ht(),
        )?;

        crate::phy_bridge::with_mmio_rmw_lock(|| {
            let trig_reg = C::REG_MAP.tx_plcp0_trig_slots[slot.index()];
            if (self.bus.read_reg(trig_reg) & regs::TX_PLCP0_TRIGGER_BITS) != 0 {
                return Err(LmacError::TxBusy);
            }

            // 1. Program EDCA MSDU lifetime: 32 TU (32.768 ms) for single-MPDU
            // STA frames (`smoltcp_phy.rs` 40 ms `ASYNC_TX_ATTEMPT_TIMEOUT_MS`)
            // and 48 TU (49.152 ms) for STA A-MPDU bursts (below 62 ms
            // `ampdu_timeout_ms` floor), else 512 TU (`libpp.a::lmacSetTxFrame`).
            // Best Effort STA data shares hardware slot 0 with management frames, so
            // `access` carries its own AIFSN and current contention window. Hardware
            // has no `cw_max` or TXOP field; `tx_adapt::AcBackoff` applies `cw_max`.
            // Randomized backoff `edca.cw_min &= rnd` (`libpp.a::lmacTxFrame`)
            // relies on `EdcaParams::for_slot` returning `2^k - 1` bounds and reads
            // unconditioned `WDEV_RND_REG` (stuck-at-0 yields `cw_min = 0`).
            let mut edca = access.map_or(regs::EdcaParams::for_slot(slot), |a| a.edca);
            if C::REG_MAP.coex_pta_prio == regs::COEX_PTA_PRIO_REG {
                let rnd = (self.bus.read_reg(regs::WDEV_RND_REG) & 0xFFFF) as u16;
                edca.cw_min &= rnd;
            }
            let lifetime_tu = if matches!(vif, VifId::Sta) && wait_ack {
                if is_ampdu {
                    48
                } else {
                    32
                }
            } else {
                512
            };
            self.configure_edca_slot_locked(slot, edca, lifetime_tu);

            // 2. Program PLCP1 parameters.
            self.bus
                .write_reg(C::REG_MAP.tx_plcp1_slots[slot.index()], plcp1);

            // 3. Program PLCP2 antenna word directly matching `libpp.a::mac_tx_set_plcp2`.
            let plcp2_reg = C::REG_MAP.tx_plcp1_slots[slot.index()]
                + (C::REG_MAP.tx_plcp2 - C::REG_MAP.tx_plcp1_slots[0]);
            self.bus.write_reg(plcp2_reg, 0x20);

            // 4. Program transmission duration.
            self.bus.write_reg(
                C::REG_MAP.tx_duration_slots[slot.index()],
                (u32::from(dur_us) << 16) | u32::from(dur_us),
            );

            // 5. If 802.11n HT rate, program HT-SIG1 and HT-SIG2.
            if rate.is_ht() {
                let first_psdu_len_u32 = u32::from(first_psdu_len_u16);
                let agg_psdu_len = validated_chain_total_len.map_or(first_psdu_len_u32, u32::from);
                let sgi_htsig = if rate.is_sgi() {
                    regs::TX_HTSIG1_SHORT_GI
                } else {
                    0
                };
                let agg_htsig = if is_ampdu {
                    regs::TX_HTSIG1_AGGREGATION
                } else {
                    0
                };
                let cbw40_htsig = if self.ht40_enabled {
                    regs::TX_HTSIG1_CBW40
                } else {
                    0
                };
                let htsig1 = regs::TX_HTSIG1_FIXED
                    | agg_htsig
                    | cbw40_htsig
                    | sgi_htsig
                    | ((agg_psdu_len & 0xFFFF) << 8)
                    | u32::from(rate.hw_code() & 0x07);
                self.bus.write_reg(regs::tx_htsig1_reg(slot), htsig1);

                let htsig2_ctrl = if validated_chain_total_len.is_some() {
                    regs::TX_HTSIG2_AMPDU_CHAIN_CTRL
                } else {
                    regs::TX_HTSIG2_FIXED
                };
                let htsig2 = (first_psdu_len_u32 & 0xFFFF) | htsig2_ctrl;
                self.bus.write_reg(regs::tx_htsig2_reg(slot), htsig2);
            }

            // 6. Clear stale slot TX_ERR/TX_DONE before arming trigger (M-074);
            // avoid clearing shared `INT_TX_TIMEOUT` if another slot is armed.
            let err_mask = regs::tx_err_slot_mask(slot);
            let r_err_clr = self.bus.read_reg(regs::TX_ERR_CLEAR_REG);
            self.bus
                .write_reg(regs::TX_ERR_CLEAR_REG, (r_err_clr & 0xF800_F800) | err_mask);
            self.bus
                .write_reg(regs::TX_DONE_CLEAR_REG, regs::tx_done_slot_mask(slot));
            let other_slot_active = regs::HwTxSlot::ALL.iter().any(|&other| {
                other != slot
                    && (self
                        .bus
                        .read_reg(C::REG_MAP.tx_plcp0_trig_slots[other.index()])
                        & regs::TX_PLCP0_TRIGGER_BITS)
                        != 0
            });
            if !other_slot_active {
                self.bus
                    .write_reg(C::REG_MAP.int_clear, regs::INT_TX_TIMEOUT);
            }
            self.bus.mem_barrier();
            let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_slot_done(slot);
            if !other_slot_active {
                let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_timeout();
            }

            // 7. Build PLCP0 base command word.
            let mode = if rate.is_ht() {
                regs::TX_PLCP0_MODE_HT
            } else {
                regs::TX_PLCP0_MODE_LEGACY
            };
            let ack = if is_ampdu && wait_ack {
                regs::TX_PLCP0_WAIT_BA
            } else if wait_ack {
                regs::TX_PLCP0_WAIT_ACK
            } else {
                regs::TX_PLCP0_NO_ACK
            };
            let rts = if wait_ack && access.is_some_and(|a| a.rts) {
                regs::TX_PLCP0_RTS
            } else {
                0
            };
            let base = (desc_addr & 0x000F_FFFF) | mode | ack | rts;

            // Write descriptor base address, barrier, then assert trigger bits.
            self.bus.write_reg(trig_reg, base);
            self.bus.mem_barrier();
            self.bus
                .write_reg(trig_reg, base | regs::TX_PLCP0_TRIGGER_BITS);
            self.bus.mem_barrier();
            Ok(())
        })
    }

    /// Spins in IRAM while an 802.11n HT A-MPDU burst is on the air so SPI0
    /// Flash/PSRAM instruction fetches do not contend with Wi-Fi TX DMA.
    ///
    /// Returns `true` as soon as `slot` reports TX completion, timeout/collision
    /// error, or a latched hard-ISR notification, or when quiescing is skipped
    /// (`!C::is_esp32_classic()`, `max_wait_us == 0`, or `cpu_mhz == 0`).
    /// Returns `false` if the wait budget expires first.
    // DEVIATION R5-1: File-wide assertion ratio in lmac_mmio.rs is below 2.0 under S-5, and bool timeout indicator cannot use ? assertions. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R6-4: Public visibility retained for workspace benchmarks and telemetry tests. Approved by Jose Molina on 2026-12-14.
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.text")]
    #[inline(never)]
    #[must_use]
    pub fn quiesce_spi0_during_ht_burst(
        &self,
        slot: regs::HwTxSlot,
        max_wait_us: u32,
        cpu_mhz: u32,
    ) -> bool {
        if !C::is_esp32_classic() || max_wait_us == 0 || cpu_mhz == 0 {
            return true;
        }
        let done_mask = regs::tx_done_slot_mask(slot);
        let err_mask = regs::tx_timeout_slot_mask(slot) | regs::tx_coll_slot_mask(slot);
        #[cfg(target_arch = "xtensa")]
        {
            const MAX_QUIESCE_POLL_ITERS: u32 = 600_000;
            let budget_cycles = max_wait_us.saturating_mul(cpu_mhz);
            let start = xtensa_read_ccount();
            for _ in 0..MAX_QUIESCE_POLL_ITERS {
                // JUSTIFICATION: Direct volatile MMIO reads inside `.iram1.text` avoid
                // SPI0 Flash instruction fetches through bus/trait dispatch during HT TX.
                // SAFETY: `C::is_esp32_classic()` was checked above; `TX_DONE_STATUS_REG`
                // (`0x3FF7_3CC8`) and `TX_ERR_STATUS_REG` (`0x3FF7_3CC0`) are valid
                // 4-byte aligned ESP32 Wi-Fi MAC status registers.
                let (done, err) = unsafe {
                    let done = core::ptr::read_volatile(regs::TX_DONE_STATUS_REG as *const u32);
                    let err = core::ptr::read_volatile(regs::TX_ERR_STATUS_REG as *const u32);
                    (done, err)
                };
                if (done & done_mask) != 0
                    || (err & err_mask) != 0
                    || crate::irq::WIFI_IRQ_NOTIFY.is_tx_slot_done_or_timeout(slot)
                {
                    return true;
                }
                if xtensa_read_ccount().wrapping_sub(start) >= budget_cycles {
                    break;
                }
            }
            false
        }
        #[cfg(not(target_arch = "xtensa"))]
        {
            #[cfg(miri)]
            const HOST_MAX_QUIESCE_POLLS: u32 = 32;
            #[cfg(not(miri))]
            const HOST_MAX_QUIESCE_POLLS: u32 = 256;
            let max_polls = max_wait_us
                .saturating_mul(cpu_mhz)
                .div_ceil(240)
                .clamp(1, HOST_MAX_QUIESCE_POLLS);
            for poll in 0..HOST_MAX_QUIESCE_POLLS {
                if poll >= max_polls {
                    break;
                }
                if (self.bus.read_reg(regs::TX_DONE_STATUS_REG) & done_mask) != 0
                    || (self.bus.read_reg(regs::TX_ERR_STATUS_REG) & err_mask) != 0
                    || crate::irq::WIFI_IRQ_NOTIFY.is_tx_slot_done_or_timeout(slot)
                {
                    return true;
                }
            }
            false
        }
    }

    /// Performs a single non-blocking check of slot-0 hardware TX status.
    pub fn poll_tx_once(&mut self) -> TxPollStatus {
        self.poll_tx_slot_once(regs::HwTxSlot::AcVo)
    }

    /// Performs a single non-blocking check of hardware TX status for `slot` (`0..=4`).
    ///
    /// Note: `INT_TX_TIMEOUT` in `INT_STATUS_REG` is a shared global interrupt
    /// latch across hardware TX slots. Callers relying on hardware timeout
    /// detection MUST keep at most one hardware TX slot in flight at a time.
    // DEVIATION R5-1: File-wide assertion ratio in lmac_mmio.rs is below 2.0 and TxPollStatus return type precludes ? assertions. Approved by Jose Molina on 2026-12-14.
    // DEVIATION R6-4: Public visibility retained to preserve esp32-cam-wifi-mac public crate API. Approved by Jose Molina on 2026-12-14.
    pub fn poll_tx_slot_once(&mut self, slot: regs::HwTxSlot) -> TxPollStatus {
        if !C::is_esp32_classic() {
            return TxPollStatus::Error(LmacError::InvalidParam);
        }
        let (poll_status, need_drain) = crate::phy_bridge::with_mmio_rmw_lock(|| {
            let timeout_mask = regs::tx_timeout_slot_mask(slot);
            let coll_mask = regs::tx_coll_slot_mask(slot);
            let err_status = self.bus.read_reg(regs::TX_ERR_STATUS_REG);
            if (err_status & timeout_mask) != 0 {
                // `libpp.a::hal_mac_get_txq_state(1)` (`bits [26:16]`): `lmacProcessTxTimeout`.
                let mut snap = self.snap_tx_diag_regs(slot);
                snap[0] = err_status;
                self.last_tx_err_diag = Some(snap);
                self.last_tx_hw_fault_diag = Some(snap);
                // Match `libpp.a::hal_mac_clr_txq_state(1)`: clear only `[26:16]`.
                let r_err_clr = self.bus.read_reg(regs::TX_ERR_CLEAR_REG);
                self.bus.write_reg(
                    regs::TX_ERR_CLEAR_REG,
                    (r_err_clr & 0xF800_FFFF) | (err_status & timeout_mask),
                );
                let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_slot_done(slot);
                let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_timeout();
                return (TxPollStatus::Timeout, true);
            }
            if (err_status & coll_mask) != 0 {
                // `libpp.a::hal_mac_get_txq_state(0)` (`bits [10:0]`): `lmacProcessCollisions_task`.
                let mut snap = self.snap_tx_diag_regs(slot);
                snap[0] = err_status;
                self.last_tx_err_diag = Some(snap);
                self.last_tx_hw_fault_diag = Some(snap);
                // Match `libpp.a::hal_mac_clr_txq_state(0)`: clear only `[10:0]`.
                let r_err_clr = self.bus.read_reg(regs::TX_ERR_CLEAR_REG);
                self.bus.write_reg(
                    regs::TX_ERR_CLEAR_REG,
                    (r_err_clr & 0xFFFF_F800) | (err_status & coll_mask),
                );
                let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_slot_done(slot);
                let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_timeout();
                return (TxPollStatus::Error(LmacError::TxHardwareError), true);
            }

            let done_mask = regs::tx_done_slot_mask(slot);
            let done_status = self.bus.read_reg(regs::TX_DONE_STATUS_REG);
            if (done_status & done_mask) != 0 {
                let pmd = self.bus.read_reg(C::REG_MAP.tx_pmd_slots[slot.index()]);
                let status = (pmd >> 12) & 0x0F;
                if status != 0 {
                    self.last_tx_err_diag = Some(self.snap_tx_diag_regs(slot));
                }
                // Write only this slot's W1C bit (avoid clobbering other slots).
                self.bus.write_reg(regs::TX_DONE_CLEAR_REG, done_mask);
                self.bus
                    .write_reg(C::REG_MAP.tx_plcp0_trig_slots[slot.index()], 0);
                self.bus.mem_barrier();
                let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_slot_done(slot);
                if status == 0 {
                    return (TxPollStatus::Completed, false);
                }
                return (TxPollStatus::Error(LmacError::TxAckFailed(status)), false);
            }

            if let Some(status) = crate::irq::WIFI_IRQ_NOTIFY.take_tx_slot_done(slot) {
                if status != 0 {
                    self.last_tx_err_diag = Some(self.snap_tx_diag_regs(slot));
                }
                self.bus
                    .write_reg(C::REG_MAP.tx_plcp0_trig_slots[slot.index()], 0);
                self.bus.mem_barrier();
                if status == 0 {
                    return (TxPollStatus::Completed, false);
                }
                return (TxPollStatus::Error(LmacError::TxAckFailed(status)), false);
            }

            if (self.bus.read_reg(C::REG_MAP.int_status) & regs::INT_TX_TIMEOUT) != 0 {
                let snap = self.snap_tx_diag_regs(slot);
                self.last_tx_err_diag = Some(snap);
                self.last_tx_hw_fault_diag = Some(snap);
                self.bus
                    .write_reg(C::REG_MAP.int_clear, regs::INT_TX_TIMEOUT);
                let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_timeout();
                return (TxPollStatus::Timeout, true);
            }

            if crate::irq::WIFI_IRQ_NOTIFY.take_tx_timeout() {
                let snap = self.snap_tx_diag_regs(slot);
                self.last_tx_err_diag = Some(snap);
                self.last_tx_hw_fault_diag = Some(snap);
                return (TxPollStatus::Timeout, true);
            }

            (TxPollStatus::Pending, false)
        });

        if need_drain && !self.abort_and_drain_tx_slot(slot) {
            return TxPollStatus::Error(LmacError::TxDrainFailed);
        }
        poll_status
    }

    /// Aborts a timed-out in-flight transmission, drains `TX_ACTIVE == 0`,
    /// and returns [`LmacError::TxTimeout`] or [`LmacError::TxDrainFailed`].
    pub fn abort_tx_timeout(&mut self) -> LmacError {
        if !self.abort_and_drain_tx() {
            LmacError::TxDrainFailed
        } else {
            LmacError::TxTimeout
        }
    }

    /// Aborts a timed-out in-flight transmission on a single `slot`, drains
    /// `TX_ACTIVE == 0`, and returns [`LmacError::TxTimeout`] or
    /// [`LmacError::TxDrainFailed`].
    pub fn abort_tx_slot_timeout(&mut self, slot: regs::HwTxSlot) -> LmacError {
        if !self.abort_and_drain_tx_slot(slot) {
            LmacError::TxDrainFailed
        } else {
            LmacError::TxTimeout
        }
    }

    /// Submits a frame for transmission and polls until completion, error,
    /// or timeout, inferring [`TxCrypto`] from the MPDU `Protected` flag.
    pub fn submit_and_poll_tx(
        &mut self,
        desc_addr: u32,
        mpdu: &[u8],
        rate: WifiPhyRate,
        dur_us: u16,
        wait_ack: bool,
        max_polls: u32,
    ) -> Result<(), LmacError> {
        self.submit_and_poll_tx_with_crypto(
            desc_addr,
            mpdu,
            TxSubmitCfg {
                rate,
                dur_us,
                wait_ack,
                tx_crypto: default_tx_crypto(mpdu),
            },
            max_polls,
        )
    }

    /// Submits a frame for transmission with an explicit [`TxSubmitCfg`] and
    /// polls until completion, error, or timeout.
    pub fn submit_and_poll_tx_with_crypto(
        &mut self,
        desc_addr: u32,
        mpdu: &[u8],
        cfg: TxSubmitCfg,
        max_polls: u32,
    ) -> Result<(), LmacError> {
        self.submit_and_poll_tx_for_vif(desc_addr, mpdu, cfg, max_polls, VifId::Sta)
    }

    /// Submits a frame for transmission on a specific [`VifId`] (`vif as u8` as
    /// `interface_id` in `TX_PLCP1_REG`) and polls until completion, error, or timeout.
    pub fn submit_and_poll_tx_for_vif(
        &mut self,
        desc_addr: u32,
        mpdu: &[u8],
        cfg: TxSubmitCfg,
        max_polls: u32,
        vif: VifId,
    ) -> Result<(), LmacError> {
        if mpdu.is_empty() || mpdu.len() > 1600 {
            return Err(LmacError::InvalidPayloadLength);
        }
        // M-167: Reject 0 or unbounded poll counts before touching hardware.
        if max_polls == 0 || max_polls > MAX_TX_POLLS {
            return Err(LmacError::InvalidPollCount);
        }
        self.submit_tx_async_for_vif(
            desc_addr,
            mpdu,
            cfg.rate,
            cfg.dur_us,
            cfg.wait_ack,
            cfg.tx_crypto,
            vif,
        )?;

        let mut poll = 0;
        while poll < max_polls {
            match self.poll_tx_once() {
                TxPollStatus::Pending => {
                    self.bus.delay_us(1);
                    poll += 1;
                }
                TxPollStatus::Completed => return Ok(()),
                TxPollStatus::Timeout => return Err(LmacError::TxTimeout),
                TxPollStatus::Error(err) => return Err(err),
            }
        }

        let mut snap = self.snap_tx_diag_regs(regs::HwTxSlot::AcVo);
        snap[0] |= 0xDEAD_0000;
        self.last_tx_err_diag = Some(snap);
        Err(self.abort_tx_timeout())
    }

    /// Transmits a raw 802.11 MPDU using `slot`, polling hardware until
    /// completion, error, or timeout (`GAP-20`).
    pub fn send_raw_80211_frame(
        &mut self,
        slot: &mut WifiTxSlot<1600>,
        frame: &[u8],
        rate: WifiPhyRate,
        wait_ack: bool,
        now_ms: u64,
    ) -> Result<(), LmacError> {
        let _ = now_ms;
        if frame.is_empty() || frame.len() > 1600 {
            return Err(LmacError::InvalidPayloadLength);
        }

        // JUSTIFICATION: `send_raw_80211_frame` submits and polls synchronously
        // until completion or abort drain, so `slot` stays at a fixed address
        // for the entire duration of hardware TX DMA.
        // SAFETY: `slot` is exclusively borrowed for the synchronous TX cycle.
        let desc_addr = unsafe { slot.tx_prepare(frame) }.map_err(|err| match err {
            DmaRingError::TxBusy => LmacError::TxBusy,
            DmaRingError::BufferTooShort | DmaRingError::BufferTooLarge => {
                LmacError::InvalidPayloadLength
            }
            DmaRingError::InvalidAlignment | DmaRingError::InvalidDmaAddress => {
                LmacError::InvalidDmaAddress
            }
            _ => LmacError::InvalidParam,
        })?;

        let dur_us = if wait_ack {
            crate::rate_ctrl::response_duration_us(rate, false)
        } else {
            0
        };
        let res =
            self.submit_and_poll_tx(desc_addr, frame, rate, dur_us, wait_ack, RAW_TX_POLL_LIMIT);
        if matches!(res, Err(LmacError::TxDrainFailed)) {
            // Gate MAC clocks and halt DMA before releasing the borrow on
            // `slot` so hardware cannot access a dropped slot after abort failure.
            self.deinit_mac();
        }
        // JUSTIFICATION: LMAC confirmed TX finished, drained cleanly, or
        // `deinit_mac()` halted MAC DMA and gated MAC clocks.
        // SAFETY: Hardware TX DMA is quiescent (`TX_ACTIVE == 0` or clocks gated).
        unsafe {
            slot.mark_completed();
        }
        res
    }

    /// Programs hardware sniffer/promiscuous, FCS-error pass-through, and
    /// control-subtype filter registers (`hal_sniffer_enable`/`disable` and
    /// `hal_sniffer_rx_set_promis` from `libpp.a`).
    pub fn set_sniffer_mode(&mut self, enable: bool, fcs_fail: bool, ctrl_mask: u32) {
        crate::phy_bridge::with_mmio_rmw_lock(|| {
            let sniffer_val = self.bus.read_reg(C::REG_MAP.rx_sniffer_ctrl);
            let next_sniffer = if enable {
                (sniffer_val | regs::SNIFFER_CTRL_ENABLE_BIT | regs::SNIFFER_CTRL_SET_MASK)
                    & !regs::SNIFFER_CTRL_CLEAR_MASK
            } else {
                (sniffer_val & !(regs::SNIFFER_CTRL_ENABLE_BIT | regs::SNIFFER_CTRL_SET_MASK))
                    | regs::SNIFFER_CTRL_CLEAR_MASK
            };
            self.bus.write_reg(C::REG_MAP.rx_sniffer_ctrl, next_sniffer);

            let pol = self.bus.read_reg(C::REG_MAP.rx_policy_base);
            let next_pol = if enable {
                pol | regs::RX_POLICY_PROMISC_BYPASS
            } else {
                pol & !regs::RX_POLICY_PROMISC_BYPASS
            };
            self.bus.write_reg(C::REG_MAP.rx_policy_base, next_pol);

            let int_en = self.bus.read_reg(C::REG_MAP.int_enable);
            let next_int_en = if enable && fcs_fail {
                int_en | regs::SNIFFER_FCS_ERR_ENABLE_BIT
            } else {
                int_en & !regs::SNIFFER_FCS_ERR_ENABLE_BIT
            };
            self.bus.write_reg(C::REG_MAP.int_enable, next_int_en);

            if !C::is_esp32_classic() {
                self.bus.mem_barrier();
                return;
            }

            let r3104 = self.bus.read_reg(regs::MAC_RX_REG_3104) & 0xFFFF;
            self.bus.write_reg(
                regs::MAC_RX_REG_3104,
                if enable {
                    r3104 | ctrl_mask
                } else {
                    r3104 & !ctrl_mask
                },
            );

            let r30f8 = self.bus.read_reg(regs::MAC_RX_REG_30F8);
            self.bus.write_reg(
                regs::MAC_RX_REG_30F8,
                if enable {
                    r30f8 | ctrl_mask
                } else {
                    (r30f8 & !ctrl_mask) | 0x0500_0000
                },
            );

            let r30fc = self.bus.read_reg(regs::MAC_RX_REG_30FC);
            self.bus.write_reg(
                regs::MAC_RX_REG_30FC,
                if enable {
                    r30fc | ctrl_mask
                } else {
                    (r30fc & !ctrl_mask) | 0x0500_0000
                },
            );
            self.bus.mem_barrier();
        });
    }

    /// Enables or disables hardware CSI capture (`MAC_RX_REG_309C` bit 23 from
    /// `hal_mac_set_csi`) and optional 802.11 ACK CSI dump (`MAC_RX_REG_30F8`/
    /// `MAC_RX_REG_30FC` bit 29 from `ic_csi_set_config`).
    #[cfg(feature = "csi-ftm")]
    pub fn set_csi_enabled(&mut self, enable: bool, dump_ack: bool) {
        if !C::is_esp32_classic() {
            return;
        }
        crate::phy_bridge::with_mmio_rmw_lock(|| {
            let r309c = self.bus.read_reg(regs::MAC_RX_REG_309C);
            let next_309c = if enable {
                r309c | regs::MAC_RX_CSI_ENABLE_BIT
            } else {
                r309c & !regs::MAC_RX_CSI_ENABLE_BIT
            };
            self.bus.write_reg(regs::MAC_RX_REG_309C, next_309c);

            let r30f8 = self.bus.read_reg(regs::MAC_RX_REG_30F8);
            let next_30f8 = if enable && dump_ack {
                r30f8 | regs::MAC_RX_CSI_DUMP_ACK_BIT
            } else {
                r30f8 & !regs::MAC_RX_CSI_DUMP_ACK_BIT
            };
            self.bus.write_reg(regs::MAC_RX_REG_30F8, next_30f8);

            let r30fc = self.bus.read_reg(regs::MAC_RX_REG_30FC);
            let next_30fc = if enable && dump_ack {
                r30fc | regs::MAC_RX_CSI_DUMP_ACK_BIT
            } else {
                r30fc & !regs::MAC_RX_CSI_DUMP_ACK_BIT
            };
            self.bus.write_reg(regs::MAC_RX_REG_30FC, next_30fc);
            self.bus.mem_barrier();
        });
    }

    /// Latches the STA hardware TSF counter (`TSF_CTRL_REG`) and returns the
    /// timestamp scaled to picoseconds for FTM timing.
    #[cfg(feature = "csi-ftm")]
    pub fn latch_ftm_timestamp_ps(&mut self) -> u64 {
        let (lo, hi) = crate::phy_bridge::with_mmio_rmw_lock(|| {
            let ctrl = self.bus.read_reg(C::REG_MAP.tsf_ctrl);
            self.bus
                .write_reg(C::REG_MAP.tsf_ctrl, ctrl | regs::TSF_CTRL_LATCH_STA);
            self.bus.mem_barrier();
            (
                u64::from(self.bus.read_reg(C::REG_MAP.tsf_lo)),
                u64::from(self.bus.read_reg(C::REG_MAP.tsf_hi)),
            )
        });
        ((hi << 32) | lo).saturating_mul(1_000_000)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_init_mac_success() {
        let mut mock = MockWifiMmioBus::new();
        mock.auto_init_3d24 = true;
        mock.set_reg(regs::MAC_CTRL_REG_3C04, 0xFF);
        let mut hal = LmacHal::new(mock);

        let mac = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC];
        let ring_addr = 0x3FFE_0000;
        let res = hal.init_mac(mac, ring_addr);
        assert_eq!(res, Ok(()));
        assert!(hal.is_initialized());

        let bus = hal.bus();
        assert_eq!(bus.reg(regs::sta_mac_low_reg(0)), 0x7856_3412);
        assert_eq!(bus.reg(regs::sta_mac_high_reg(0)), 0xBC9A);
        assert_eq!(bus.reg(regs::sta_mac_mask_low_reg(0)), 0xFFFF_FFFF);
        assert_eq!(bus.reg(regs::sta_mac_mask_high_ctrl_reg(0)), 0x0001_FFFF);

        assert_eq!(bus.reg(regs::RX_BASE_DSCR_REG), ring_addr);
        assert!(bus.rx_ctrl_reload_count >= 1);
        assert_eq!(bus.reg(regs::RX_CTRL_REG) & regs::RX_CTRL_BIT_RELOAD, 0);
        assert_ne!(bus.reg(regs::RX_CTRL_REG) & regs::RX_CTRL_BIT_ENABLE, 0);
        assert_eq!(bus.reg(regs::INT_ENABLE_REG), regs::INT_ENABLE_OPERATIONAL);
        assert_eq!(bus.reg(regs::INT_ENABLE_SEC_REG), 0);
        assert_eq!(bus.reg(regs::MAC_CTRL_REG_3C04), 0x0F);

        assert_eq!(bus.reg(regs::HW_CRYPTO_DISABLE_START), 0x0003_0000);
        assert_eq!(bus.reg(regs::HW_CRYPTO_DISABLE_START + 4), 0x0003_0000);
        assert_eq!(bus.reg(regs::HW_CRYPTO_DISABLE_START + 8), 0);
        assert_eq!(bus.reg(regs::HW_CRYPTO_DISABLE_START + 12), 0);
        assert_eq!(bus.reg(regs::HW_CRYPTO_DISABLE_START + 16), 0);
        assert_eq!(bus.reg(regs::HW_CRYPTO_DISABLE_END), 0);
        assert_eq!(bus.reg(regs::KEY_TABLE_BASE_REG), 0);
        assert!(bus.barrier_count > 0);
    }

    #[test]
    fn test_init_mac_rejects_invalid_dma_addr_and_timeout_regated_clocks() {
        let mock = MockWifiMmioBus::new();
        let mut hal = LmacHal::new(mock);

        // M-073: null and unaligned RX ring addresses rejected pre-HW write.
        assert_eq!(
            hal.init_mac([0x02; 6], 0),
            Err(LmacError::InvalidDmaAddress)
        );
        assert_eq!(
            hal.init_mac([0x02; 6], 0x3FFE_0002),
            Err(LmacError::InvalidDmaAddress)
        );
        assert_eq!(hal.bus().write_count, 0);

        // M-165: timeout re-gates clocks and clears reset bit 1.
        let res = hal.init_mac([0x02; 6], 0x3FFE_0000);
        assert_eq!(res, Err(LmacError::MacResetTimeout));
        assert!(!hal.is_initialized());
        assert_eq!(hal.bus().reg(regs::MAC_INIT_REG_3D24) & 2, 0);
        assert_eq!(
            hal.bus().reg(regs::MAC_CLK_RST_REG) & regs::MAC_CLK_RST_MASK_UNGATE,
            regs::MAC_CLK_RST_MASK_UNGATE
        );
    }

    #[test]
    fn test_deinit_mac_sequence_drains_and_clears_irqs_before_gating() {
        let mut mock = MockWifiMmioBus::new();
        mock.set_reg(regs::MAC_CLK_RST_REG, 0);
        mock.set_reg(regs::INT_STATUS_REG, regs::INT_TX_DONE | regs::INT_RX_MASK);
        mock.set_reg(regs::RX_CTRL_REG, regs::RX_CTRL_BIT_ENABLE);
        mock.set_reg(regs::TX_PLCP0_TRIG_REG, regs::TX_PLCP0_TRIGGER_BITS);
        let mut hal = LmacHal::new(mock);

        hal.deinit_mac();
        assert!(!hal.is_initialized());
        assert_eq!(hal.bus().reg(regs::INT_ENABLE_REG), 0);
        assert_eq!(hal.bus().reg(regs::INT_ENABLE_SEC_REG), 0);
        assert_eq!(hal.bus().reg(regs::INT_STATUS_REG), 0);
        assert_eq!(
            hal.bus().reg(regs::RX_CTRL_REG) & regs::RX_CTRL_BIT_ENABLE,
            0
        );
        assert_eq!(
            hal.bus().reg(regs::TX_PLCP0_TRIG_REG) & regs::TX_PLCP0_TRIGGER_BITS,
            0
        );
        assert_eq!(
            hal.bus().reg(regs::MAC_CLK_RST_REG) & regs::MAC_CLK_RST_MASK_UNGATE,
            regs::MAC_CLK_RST_MASK_UNGATE
        );
        assert!(hal.bus().barrier_count >= 5);
        assert!(hal.bus().delay_us_total >= 32);
    }

    #[test]
    fn test_rx_policy_scan_vs_associated_bssid() {
        let mock = MockWifiMmioBus::new();
        let mut hal = LmacHal::new(mock);

        hal.set_scan_rx_policy();
        let scan_pol = hal.bus().reg(regs::RX_POLICY_BASE_REG);
        assert_eq!(scan_pol & regs::RX_POLICY_BIT_BSSID_CHECK, 0);
        assert_eq!(
            scan_pol & regs::RX_POLICY_PROMISC_BYPASS,
            regs::RX_POLICY_PROMISC_BYPASS
        );

        let bssid = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        hal.set_associated_bssid(bssid);
        let assoc_pol = hal.bus().reg(regs::RX_POLICY_BASE_REG);
        assert_eq!(assoc_pol & regs::RX_POLICY_BIT_BSSID_CHECK, 0);
        assert_eq!(assoc_pol & regs::RX_POLICY_PROMISC_BYPASS, 0);

        assert_eq!(hal.bus().reg(regs::bssid_filter_low_reg(0)), 0xDDCC_BBAA);
        assert_eq!(hal.bus().reg(regs::bssid_filter_high_reg(0)), 0xFFEE);
        assert_eq!(hal.bus().reg(regs::bssid_mask_low_reg(0)), 0xFFFF_FFFF);
        assert_eq!(
            hal.bus().reg(regs::bssid_mask_high_ctrl_reg(0)),
            0x0001_FFFF
        );
    }

    #[test]
    fn test_rx_policy_toggles_only_promisc_bypass_bits() {
        let mut mock = MockWifiMmioBus::new();
        mock.set_reg(regs::RX_POLICY_BASE_REG, 0x8000_0002);
        let mut hal = LmacHal::new(mock);

        hal.set_scan_rx_policy();
        assert_eq!(hal.bus().reg(regs::RX_POLICY_BASE_REG), 0x8000_0112);

        hal.set_associated_bssid([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        assert_eq!(hal.bus().reg(regs::RX_POLICY_BASE_REG), 0x8000_0002);
    }

    #[test]
    fn test_submit_and_poll_tx_ht_writes_vendor_htsig_words() {
        let mut mock = MockWifiMmioBus::new();
        mock.auto_tx_done = true;
        mock.auto_tx_status = 0;
        mock.set_reg(regs::TX_PLCP2_REG, 0xABCD_000F);
        let mut hal = LmacHal::new(mock);

        let res = hal.submit_and_poll_tx(
            0x3FFE_1000,
            &[0u8; 128],
            WifiPhyRate::Mcs7Lgi,
            40,
            true,
            100,
        );
        assert_eq!(res, Ok(()));

        let psdu_len = 132u32;
        assert_eq!(
            hal.bus().reg(regs::TX_HTSIG1_REG),
            0x0700_0000 | (psdu_len << 8) | 7
        );
        assert_eq!(hal.bus().reg(regs::TX_HTSIG2_REG), psdu_len | 0x0005_0000);
        // `libpp.a::mac_tx_set_plcp2` (`hal_mac_tx.o:0x73..0x8f`) writes `0x20` (`ant & 0x30`).
        assert_eq!(hal.bus().reg(regs::TX_PLCP2_REG), 0x20);
    }

    #[test]
    fn test_submit_and_poll_tx_rejects_provisional_sgi_rate() {
        let mut mock = MockWifiMmioBus::new();
        mock.auto_tx_done = true;
        mock.auto_tx_status = 0;
        let mut hal = LmacHal::new(mock);

        let plcp1 = build_tx_plcp1(128, WifiPhyRate::Mcs7Sgi, TxCrypto::None, 0, false)
            .expect("mcs7 sgi plcp1");
        assert_eq!(plcp1 & regs::TX_PLCP1_IS_HT, regs::TX_PLCP1_IS_HT);
        // SGI must NOT clobber TX_PLCP1_REG[24:17] crypto control bits; SGI is
        // signaled in TX_HTSIG1_REG via TX_HTSIG1_SHORT_GI instead.
        assert_eq!(plcp1 & (0xFF << 17), 0);

        let res = hal.submit_and_poll_tx(
            0x3FFE_1000,
            &[0u8; 128],
            WifiPhyRate::Mcs7Sgi,
            40,
            true,
            100,
        );
        assert!(res.is_ok());
        assert_eq!(hal.bus().read_reg(regs::TX_PLCP1_REG), plcp1);
        assert_ne!(
            hal.bus().read_reg(regs::TX_HTSIG1_REG) & regs::TX_HTSIG1_SHORT_GI,
            0
        );
    }

    #[test]
    fn test_submit_ampdu_slot_bounds_and_htsig_aggregation() {
        let mut mock = MockWifiMmioBus::new();
        mock.auto_tx_done = true;
        let mut hal = LmacHal::new(mock);

        // Non-HT rates must be rejected.
        assert_eq!(
            hal.submit_ampdu_slot(
                regs::HwTxSlot::AcBe,
                0x3FFE_1000,
                256,
                WifiPhyRate::Rate6m,
                40,
                TxCrypto::None,
                VifId::Sta,
            ),
            Err(LmacError::InvalidParam)
        );
        // Payloads above AMPDU_MAX_DMA_PAYLOAD (4088 B) must be rejected so +4 FCS <= 0xFFC.
        assert_eq!(
            hal.submit_ampdu_slot(
                regs::HwTxSlot::AcBe,
                0x3FFE_1000,
                crate::ampdu_tx::AMPDU_MAX_DMA_PAYLOAD + 1,
                WifiPhyRate::Mcs7Lgi,
                200,
                TxCrypto::None,
                VifId::Sta,
            ),
            Err(LmacError::InvalidPayloadLength)
        );
        // Exact maximum payload (4088 B) succeeds and asserts TX_HTSIG1_AGGREGATION.
        hal.submit_ampdu_slot(
            regs::HwTxSlot::AcBe,
            0x3FFE_1000,
            crate::ampdu_tx::AMPDU_MAX_DMA_PAYLOAD,
            WifiPhyRate::Mcs7Lgi,
            200,
            TxCrypto::None,
            VifId::Sta,
        )
        .expect("4088 B A-MPDU submit");
        let htsig1 = hal
            .bus()
            .read_reg(regs::tx_htsig1_reg(regs::HwTxSlot::AcBe));
        assert_ne!(htsig1 & regs::TX_HTSIG1_AGGREGATION, 0);
        assert_eq!((htsig1 >> 8) & 0xFFFF, 4092);
    }

    #[test]
    fn test_poll_and_clear_irqs_w1c_parity_and_unhandled_preservation() {
        let mut mock = MockWifiMmioBus::new();
        let unhandled_bit = 1u32 << 12;
        let test_status =
            regs::INT_RX_MASK | regs::INT_TX_DONE | regs::INT_PANIC_WDT | unhandled_bit;
        mock.set_reg(regs::INT_STATUS_REG, test_status);
        let mut hal = LmacHal::new(mock);

        let events = hal.poll_and_clear_irqs();
        assert!(events.rx_ready);
        assert!(events.tx_done);
        assert!(!events.tx_collision);
        assert!(!events.tx_timeout);
        assert!(events.panic_wdt);
        assert_eq!(events.raw_unhandled, unhandled_bit);

        // W1C cleared only handled bits; unhandled bit remains latched.
        let expected_cleared = regs::INT_RX_MASK | regs::INT_TX_DONE | regs::INT_PANIC_WDT;
        assert_eq!(hal.bus().reg(regs::INT_CLEAR_REG), expected_cleared);
        assert_eq!(hal.bus().reg(regs::INT_STATUS_REG), unhandled_bit);
        assert!(hal.bus().barrier_count >= 1);
    }

    #[test]
    fn test_efuse_mac_crc8_and_conditioned_rng_gating() {
        let mut mock = MockWifiMmioBus::new();
        mock.auto_init_3d24 = true;
        // Unicast MAC: [0xAA, 0xBB, 0x11, 0x22, 0x33, 0x44]
        let expected_mac = [0xAA, 0xBB, 0x11, 0x22, 0x33, 0x44];
        let crc = efuse_mac_crc8(&expected_mac);
        mock.set_reg(regs::EFUSE_BLK0_RDATA1_REG, 0x1122_3344);
        mock.set_reg(regs::EFUSE_BLK0_RDATA2_REG, (u32::from(crc) << 16) | 0xAABB);

        let mut hal = LmacHal::new(mock);
        assert_eq!(hal.try_read_efuse_sta_mac(), Ok(expected_mac));
        assert_eq!(hal.read_efuse_sta_mac(), expected_mac);

        // Corrupt CRC-8 rejected.
        hal.bus_mut().set_reg(
            regs::EFUSE_BLK0_RDATA2_REG,
            (u32::from(crc ^ 0xFF) << 16) | 0xAABB,
        );
        assert_eq!(
            hal.try_read_efuse_sta_mac(),
            Err(LmacError::InvalidEfuseMac)
        );
        assert_eq!(hal.read_efuse_sta_mac(), [0u8; 6]);

        // Multicast MAC rejected even with valid CRC-8.
        let mcast_mac = [0xAB, 0xBB, 0x11, 0x22, 0x33, 0x44];
        let mcast_crc = efuse_mac_crc8(&mcast_mac);
        hal.bus_mut().set_reg(
            regs::EFUSE_BLK0_RDATA2_REG,
            (u32::from(mcast_crc) << 16) | 0xABBB,
        );
        assert_eq!(
            hal.try_read_efuse_sta_mac(),
            Err(LmacError::InvalidEfuseMac)
        );

        // M-015: RNG gated until init_mac succeeds.
        assert_eq!(hal.try_hw_random_u32(), Err(LmacError::RngNotReady));

        assert_eq!(hal.init_mac(expected_mac, 0x3FFE_0000), Ok(()));
        let delay_before = hal.bus().delay_us_total;
        let r1 = hal.try_hw_random_u32();
        assert!(r1.is_ok());
        // Must enforce inter-read cycle spacing (3 delays of 2 us = 6 us).
        assert!(hal.bus().delay_us_total >= delay_before + 6);
        let r2 = hal.try_hw_random_u32();
        assert!(r2.is_ok());
        assert_ne!(r1, r2);

        // Stuck-at RNG detected and rejected.
        hal.bus_mut().stuck_rng = Some(0xDEAD_BEEF);
        assert_eq!(
            hal.try_hw_random_u32(),
            Err(LmacError::RngHealthCheckFailed)
        );
    }

    #[test]
    fn test_submit_and_poll_tx_success_and_stale_status_cleared() {
        let mut mock = MockWifiMmioBus::new();
        // Seed stale error/done latches: pre-trigger W1C must clear them.
        mock.set_reg(regs::TX_ERR_STATUS_REG, 1);
        mock.set_reg(regs::TX_DONE_STATUS_REG, 1);
        mock.set_reg(regs::TX_TIMEOUT_EDCA_REG, 0xA000_FFFF);
        mock.auto_tx_done = true;
        mock.auto_tx_status = 0;
        let mut hal = LmacHal::new(mock);

        let mpdu = [0u8; 128];
        let res = hal.submit_and_poll_tx(0x3FFE_1000, &mpdu, WifiPhyRate::Mcs7Lgi, 40, true, 100);
        assert_eq!(res, Ok(()));

        let bus = hal.bus();
        let expected_psdu_len = (mpdu.len() as u32).saturating_add(4);
        assert_eq!(
            bus.reg(regs::TX_PLCP1_REG) & 0xFFF,
            expected_psdu_len & 0xFFF
        );
        assert_eq!(
            bus.reg(regs::TX_PLCP1_REG) & regs::TX_PLCP1_BANDWIDTH_BIT,
            0
        );
        // Upper nibble 0xA preserved | AcVo AIFSN=2, backoff 0..=15, timeout=32 (0x20).
        let edca_reg = bus.reg(regs::TX_TIMEOUT_EDCA_REG);
        assert_eq!(edca_reg & 0xFF00_0FFF, 0xA200_0020);
        assert!(((edca_reg >> 12) & 0x03FF) <= 15);
        assert_eq!(bus.reg(regs::TX_PLCP0_TRIG_REG), 0);
        assert_eq!(
            (bus.reg(regs::TX_HTSIG1_REG) >> 8) & 0xFFFF,
            expected_psdu_len & 0xFFFF
        );
        assert_eq!(bus.reg(regs::TX_ERR_STATUS_REG), 0);
    }

    #[test]
    fn test_submit_ampdu_chain_programs_48tu_lifetime() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        let mut mock = MockWifiMmioBus::new();
        mock.set_reg(regs::TX_TIMEOUT_EDCA_REG, 0xA000_FFFF);
        let mut hal = LmacHal::new(mock);

        hal.submit_ampdu_chain_slot(
            regs::HwTxSlot::AcVo,
            0x3FFE_1000,
            1400,
            11_264,
            WifiPhyRate::Mcs7Lgi,
            1500,
            TxCrypto::None,
            VifId::Sta,
        )
        .expect("chained A-MPDU submit");

        // Upper nibble 0xA preserved | AcVo AIFSN=2, timeout=48 TU (0x030).
        let edca_reg = hal.bus().reg(regs::TX_TIMEOUT_EDCA_REG);
        assert_eq!(edca_reg & 0xFF00_0FFF, 0xA200_0030);
    }

    #[test]
    fn test_submit_and_poll_tx_ack_fail() {
        let mut mock = MockWifiMmioBus::new();
        mock.auto_tx_done = true;
        mock.auto_tx_status = 5;
        let mut hal = LmacHal::new(mock);

        let res = hal.submit_and_poll_tx(
            0x3FFE_1000,
            &[0u8; 128],
            WifiPhyRate::Rate11mS,
            40,
            true,
            100,
        );
        assert_eq!(res, Err(LmacError::TxAckFailed(5)));
    }

    #[test]
    fn test_submit_and_poll_tx_hw_error() {
        let mut mock = MockWifiMmioBus::new();
        mock.auto_tx_err = 1;
        let mut hal = LmacHal::new(mock);

        let res = hal.submit_and_poll_tx(
            0x3FFE_1000,
            &[0u8; 128],
            WifiPhyRate::Rate54m,
            40,
            true,
            100,
        );
        assert_eq!(res, Err(LmacError::TxHardwareError));
        assert_eq!(
            hal.bus().reg(regs::TX_PLCP0_TRIG_REG) & regs::TX_PLCP0_TRIGGER_BITS,
            0
        );
    }

    #[test]
    fn test_submit_and_poll_tx_timeout_aborts_and_drains() {
        // Case 1: TX_ACTIVE clears when MAC_INIT_REG_3C58 abort reset pulses.
        let mut mock = MockWifiMmioBus::new();
        mock.set_reg(regs::MAC_CLK_RST_REG, regs::MAC_CLK_RST_BIT_TX_ACTIVE);
        mock.auto_clear_tx_active_on_abort_reset = true;
        let mut hal = LmacHal::new(mock);

        let res = hal.submit_and_poll_tx(
            0x3FFE_1000,
            &[0u8; 128],
            WifiPhyRate::Rate1mL,
            40,
            false,
            10,
        );
        assert_eq!(res, Err(LmacError::TxTimeout));
        assert_eq!(
            hal.bus().reg(regs::TX_PLCP0_TRIG_REG) & regs::TX_PLCP0_TRIGGER_BITS,
            0
        );
        assert_eq!(
            hal.bus().reg(regs::MAC_CLK_RST_REG) & regs::MAC_CLK_RST_BIT_TX_ACTIVE,
            0
        );
        // 10 poll waits + 200 drain waits + 5 us abort reset pulse.
        assert!(hal.bus().delay_us_total >= 10 + u64::from(MAX_TX_DRAIN_POLLS) + 5);

        // Case 2: TX_ACTIVE stays stuck high even after abort reset -> TxDrainFailed.
        let mut stuck = MockWifiMmioBus::new();
        stuck.set_reg(regs::MAC_CLK_RST_REG, regs::MAC_CLK_RST_BIT_TX_ACTIVE);
        let mut hal_stuck = LmacHal::new(stuck);
        let res_stuck = hal_stuck.submit_and_poll_tx(
            0x3FFE_1000,
            &[0u8; 128],
            WifiPhyRate::Rate1mL,
            40,
            false,
            10,
        );
        assert_eq!(res_stuck, Err(LmacError::TxDrainFailed));
    }

    #[test]
    fn test_submit_and_poll_tx_broadcast_sets_no_ack_bits() {
        let mut mock = MockWifiMmioBus::new();
        mock.auto_tx_done = true;
        mock.auto_tx_status = 0;
        let mut hal = LmacHal::new(mock);

        let res =
            hal.submit_and_poll_tx(0x3FFE_1000, &[0u8; 64], WifiPhyRate::Rate1mL, 0, false, 100);
        assert_eq!(res, Ok(()));

        let plcp0 = hal.bus().last_tx_plcp0_triggered;
        assert_eq!(
            plcp0 & 0x0360_0000,
            regs::TX_PLCP0_NO_ACK | regs::TX_PLCP0_MODE_LEGACY
        );
        assert_eq!(regs::TX_PLCP0_NO_ACK, 0x0000_0000);
        assert_eq!(hal.bus().reg(regs::TX_PLCP0_TRIG_REG), 0);
    }

    #[test]
    fn test_submit_and_poll_tx_unicast_sets_wait_ack_bits() {
        let mut mock = MockWifiMmioBus::new();
        mock.auto_tx_done = true;
        mock.auto_tx_status = 0;
        let mut hal = LmacHal::new(mock);

        let res = hal.submit_and_poll_tx(
            0x3FFE_1000,
            &[0u8; 64],
            WifiPhyRate::Rate1mL,
            314,
            true,
            100,
        );
        assert_eq!(res, Ok(()));

        let plcp0 = hal.bus().last_tx_plcp0_triggered;
        assert_eq!(
            plcp0 & 0x0360_0000,
            regs::TX_PLCP0_WAIT_ACK | regs::TX_PLCP0_MODE_LEGACY
        );
        assert_eq!(hal.bus().reg(regs::TX_PLCP0_TRIG_REG), 0);
    }

    #[test]
    fn test_submit_and_poll_tx_validates_len_polls_and_dma_addr() {
        let mock = MockWifiMmioBus::new();
        let mut hal = LmacHal::new(mock);

        assert_eq!(
            hal.submit_and_poll_tx(0x3FFE_1000, &[], WifiPhyRate::Rate1mL, 0, false, 10),
            Err(LmacError::InvalidPayloadLength)
        );
        assert_eq!(
            hal.submit_and_poll_tx(
                0x3FFE_1000,
                &[0u8; 1601],
                WifiPhyRate::Rate1mL,
                0,
                false,
                10
            ),
            Err(LmacError::InvalidPayloadLength)
        );
        // M-167: max_polls == 0 and > MAX_TX_POLLS rejected.
        assert_eq!(
            hal.submit_and_poll_tx(0x3FFE_1000, &[0u8; 64], WifiPhyRate::Rate1mL, 0, false, 0),
            Err(LmacError::InvalidPollCount)
        );
        assert_eq!(
            hal.submit_and_poll_tx(
                0x3FFE_1000,
                &[0u8; 64],
                WifiPhyRate::Rate1mL,
                0,
                false,
                MAX_TX_POLLS + 1
            ),
            Err(LmacError::InvalidPollCount)
        );
        // M-073: null and misaligned descriptor addresses rejected.
        assert_eq!(
            hal.submit_and_poll_tx(0, &[0u8; 64], WifiPhyRate::Rate1mL, 0, false, 10),
            Err(LmacError::InvalidDmaAddress)
        );
        assert_eq!(
            hal.submit_and_poll_tx(0x3FFE_1002, &[0u8; 64], WifiPhyRate::Rate1mL, 0, false, 10),
            Err(LmacError::InvalidDmaAddress)
        );
        assert_eq!(hal.bus().write_count, 0);
    }

    #[test]
    fn test_init_mac_writes_3d24_reset_bit_before_ready_poll() {
        let mut mock = MockWifiMmioBus::new();
        mock.auto_init_3d24 = true;
        let mut hal = LmacHal::new(mock);

        let mac = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC];
        let ring_addr = 0x3FFE_0000;
        let res = hal.init_mac(mac, ring_addr);
        assert_eq!(res, Ok(()));
        assert_ne!(hal.bus().reg(regs::MAC_INIT_REG_3D24) & 2, 0);
    }

    #[test]
    fn test_tx_collision_and_timeout_error_bits() {
        // Slot 0 bit 16 (`state == 1`) is `libpp.a::lmacProcessTxTimeout`, not TxHardwareError.
        let mut mock = MockWifiMmioBus::new();
        mock.auto_tx_err = regs::tx_timeout_slot_mask(regs::HwTxSlot::AcVo);
        let mut hal = LmacHal::new(mock);

        let res = hal.submit_and_poll_tx(
            0x3FFE_1000,
            &[0u8; 128],
            WifiPhyRate::Rate54m,
            40,
            true,
            100,
        );
        assert_eq!(res, Err(LmacError::TxTimeout));
        assert_eq!(hal.bus().reg(regs::TX_ERR_CLEAR_REG) & (1 << 16), 1 << 16);
        let fault = hal
            .take_last_tx_hw_fault_diag()
            .expect("bit 16 timeout records hw_fault_diag");
        assert_eq!(fault[0], 1 << 16);

        // First W1C write on bit 16 clears only timeout halfword; bit 0 clears only collision halfword.
        struct FirstErrClrBus {
            inner: MockWifiMmioBus,
            first_clr: core::cell::Cell<Option<u32>>,
        }
        impl WifiMmioBus for FirstErrClrBus {
            fn read_reg(&self, addr: u32) -> u32 {
                self.inner.read_reg(addr)
            }
            fn write_reg(&mut self, addr: u32, val: u32) {
                if addr == regs::TX_ERR_CLEAR_REG && self.first_clr.get().is_none() {
                    self.first_clr.set(Some(val));
                }
                self.inner.write_reg(addr, val);
            }
            fn mem_barrier(&mut self) {
                self.inner.mem_barrier();
            }
            fn delay_us(&mut self, us: u32) {
                self.inner.delay_us(us);
            }
        }
        let slot = regs::HwTxSlot::AcVo;
        let mut bus_to = FirstErrClrBus {
            inner: MockWifiMmioBus::new(),
            first_clr: core::cell::Cell::new(None),
        };
        bus_to.inner.set_reg(
            regs::TX_ERR_STATUS_REG,
            regs::tx_coll_slot_mask(slot) | regs::tx_timeout_slot_mask(slot),
        );
        bus_to.inner.set_reg(regs::TX_ERR_CLEAR_REG, 0xA805_580A);
        let mut hal_to = LmacHal::new(bus_to);
        assert_eq!(hal_to.poll_tx_slot_once(slot), TxPollStatus::Timeout);
        assert_eq!(
            hal_to.bus().first_clr.get(),
            Some((0xA805_580A & 0xF800_FFFF) | regs::tx_timeout_slot_mask(slot))
        );

        let mut bus_col = FirstErrClrBus {
            inner: MockWifiMmioBus::new(),
            first_clr: core::cell::Cell::new(None),
        };
        bus_col
            .inner
            .set_reg(regs::TX_ERR_STATUS_REG, regs::tx_coll_slot_mask(slot));
        bus_col.inner.set_reg(regs::TX_ERR_CLEAR_REG, 0xA805_580A);
        let mut hal_col = LmacHal::new(bus_col);
        assert_eq!(
            hal_col.poll_tx_slot_once(slot),
            TxPollStatus::Error(LmacError::TxHardwareError)
        );
        assert_eq!(
            hal_col.bus().first_clr.get(),
            Some((0xA805_580A & 0xFFFF_F800) | regs::tx_coll_slot_mask(slot))
        );
    }

    #[test]
    fn test_hal_crypto_init_passthrough_registers() {
        let mut mock = MockWifiMmioBus::new();
        mock.auto_init_3d24 = true;
        let mut offset = 0u32;
        while offset <= 20 {
            mock.set_reg(regs::HW_CRYPTO_DISABLE_START + offset, 0xDEAD_BEEF);
            offset += 4;
        }
        let mut hal = LmacHal::new(mock);

        assert_eq!(hal.init_mac([0x02; 6], 0x3FFE_0000), Ok(()));

        let expected = [0x0003_0000u32, 0x0003_0000, 0, 0, 0, 0];
        for (idx, &exp) in expected.iter().enumerate() {
            let addr = regs::HW_CRYPTO_DISABLE_START + (idx as u32) * 4;
            assert_eq!(hal.bus().reg(addr), exp);
        }
    }

    #[test]
    fn test_install_and_clear_sta_ccmp_keys() {
        let mut mock = MockWifiMmioBus::new();
        mock.auto_init_3d24 = true;
        mock.set_reg(regs::HW_CRYPTO_DISABLE_START + 0x10, 0xA5FF_FF5A);
        let mut hal = LmacHal::new(mock);
        assert!(!hal.is_sta_hw_crypto_enabled());

        let bssid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        let ptk = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
            0x0F, 0x10,
        ];
        let gtk = [
            0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE,
            0xAF, 0xB0,
        ];

        // Install PTK in slot 4 (key_idx 0 -> mode_bits = 3 << 21).
        hal.install_sta_ccmp_key(4, 0, bssid, &ptk);
        assert!(hal.is_sta_hw_crypto_enabled());
        let ptk_base = regs::KEY_TABLE_BASE_REG + 4 * regs::KEY_SLOT_STRIDE;
        assert_eq!(hal.bus().reg(ptk_base), 0x4433_2211);
        assert_eq!(
            hal.bus().reg(ptk_base + 4),
            0x6655 | (3u32 << 18) | (3u32 << 21)
        );
        assert_eq!(hal.bus().reg(ptk_base + 8), 0x0403_0201);
        assert_eq!(hal.bus().reg(ptk_base + 12), 0x0807_0605);
        assert_eq!(hal.bus().reg(ptk_base + 16), 0x0C0B_0A09);
        assert_eq!(hal.bus().reg(ptk_base + 20), 0x100F_0E0D);
        for off in [24u32, 28, 32, 36] {
            assert_eq!(hal.bus().reg(ptk_base + off), 0);
        }
        assert_eq!(
            hal.bus().reg(regs::HW_CRYPTO_DISABLE_START + 0x10),
            0xA500_005A
        );
        assert_eq!(hal.bus().reg(regs::HW_CRYPTO_DISABLE_START), 0x0003_0103);
        assert_eq!(
            hal.bus().reg(regs::HW_CRYPTO_DISABLE_END) & (1 << 4),
            1 << 4
        );

        // Install GTK in slot 1 (key_idx 1 -> mode_bits = 6 << 21, key_id_bits = 1 << 30).
        hal.install_sta_ccmp_key(1, 1, bssid, &gtk);
        let gtk_base = regs::KEY_TABLE_BASE_REG + regs::KEY_SLOT_STRIDE;
        assert_eq!(hal.bus().reg(gtk_base), 0x4433_2211);
        assert_eq!(
            hal.bus().reg(gtk_base + 4),
            0x6655 | (3u32 << 18) | (6u32 << 21) | (1u32 << 30)
        );
        assert_eq!(hal.bus().reg(gtk_base + 8), 0xA4A3_A2A1);
        assert_eq!(
            hal.bus().reg(regs::HW_CRYPTO_DISABLE_END) & ((1 << 4) | (1 << 1)),
            (1 << 4) | (1 << 1)
        );

        // Out-of-range slot is safely ignored.
        let writes_before = hal.bus().write_count;
        hal.install_sta_ccmp_key(regs::KEY_SLOT_COUNT as u8, 0, bssid, &ptk);
        assert_eq!(hal.bus().write_count, writes_before);

        // Preserve unrelated upper slot mask bit when clearing STA slots 0..=4.
        hal.bus_mut()
            .set_reg(regs::HW_CRYPTO_DISABLE_END, (1 << 5) | (1 << 4) | (1 << 1));
        hal.clear_sta_ccmp_keys();
        assert!(!hal.is_sta_hw_crypto_enabled());
        assert_eq!(hal.bus().reg(regs::HW_CRYPTO_DISABLE_START), 0x0003_0000);
        assert_eq!(hal.bus().reg(regs::HW_CRYPTO_DISABLE_END), 1 << 5);
        for slot in 0..=4u32 {
            let base = regs::KEY_TABLE_BASE_REG + slot * regs::KEY_SLOT_STRIDE;
            for word_idx in 0..10u32 {
                assert_eq!(hal.bus().reg(base + word_idx * 4), 0);
            }
        }
    }

    #[test]
    fn test_submit_and_poll_tx_plcp1_sw_crypto_bypass_and_unchanged_crypto_ctrl() {
        let bssid = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let key = [0x55u8; 16];

        let mut protected_mpdu = [0u8; 64];
        protected_mpdu[0] = 0x08;
        protected_mpdu[1] = 0x41; // ToDS | Protected (0x40)

        let mut unprotected_mpdu = [0u8; 64];
        unprotected_mpdu[0] = 0x08;
        unprotected_mpdu[1] = 0x01; // ToDS only, Protected == 0

        // Case 1: Protected == 1 sets TX_PLCP1_REG[24:17] = 0xC0 << 17 (0x0180_0000)
        // and leaves HW_CRYPTO_DISABLE_START continuously at 0x0003_0103.
        let mut mock_ok = MockWifiMmioBus::new();
        mock_ok.auto_tx_done = true;
        mock_ok.auto_tx_status = 0;
        let mut hal_ok = LmacHal::new(mock_ok);
        hal_ok.install_sta_ccmp_key(4, 0, bssid, &key);
        assert_eq!(
            hal_ok.submit_and_poll_tx(
                0x3FFE_1000,
                &protected_mpdu,
                WifiPhyRate::Rate6m,
                40,
                true,
                100
            ),
            Ok(())
        );
        assert_eq!(
            hal_ok.bus().reg(regs::TX_PLCP1_REG) & 0x01FE_0000,
            0x0180_0000
        );
        assert_eq!(hal_ok.bus().crypto_ctrl_at_tx_trigger, 0x0003_0103);
        assert_eq!(hal_ok.bus().reg(regs::HW_CRYPTO_DISABLE_START), 0x0003_0103);

        // Case 2: Protected == 0 (both normal and 1-byte MPDU) leaves TX_PLCP1_REG[24:17] == 0.
        assert_eq!(
            hal_ok.submit_and_poll_tx(
                0x3FFE_1000,
                &unprotected_mpdu,
                WifiPhyRate::Rate6m,
                40,
                true,
                100
            ),
            Ok(())
        );
        assert_eq!(hal_ok.bus().reg(regs::TX_PLCP1_REG) & 0x01FE_0000, 0);
        assert_eq!(hal_ok.bus().crypto_ctrl_at_tx_trigger, 0x0003_0103);
        assert_eq!(hal_ok.bus().reg(regs::HW_CRYPTO_DISABLE_START), 0x0003_0103);

        assert_eq!(
            hal_ok.submit_and_poll_tx(0x3FFE_1000, &[0x40], WifiPhyRate::Rate6m, 40, false, 100),
            Ok(())
        );
        assert_eq!(hal_ok.bus().reg(regs::TX_PLCP1_REG) & 0x01FE_0000, 0);

        // Case 3: TxAckFailed keeps HW_CRYPTO_DISABLE_START at 0x0003_0103.
        let mut mock_ack_err = MockWifiMmioBus::new();
        mock_ack_err.auto_tx_done = true;
        mock_ack_err.auto_tx_status = 3;
        let mut hal_ack_err = LmacHal::new(mock_ack_err);
        hal_ack_err.install_sta_ccmp_key(4, 0, bssid, &key);
        assert_eq!(
            hal_ack_err.submit_and_poll_tx(
                0x3FFE_1000,
                &protected_mpdu,
                WifiPhyRate::Rate6m,
                40,
                true,
                100
            ),
            Err(LmacError::TxAckFailed(3))
        );
        assert_eq!(
            hal_ack_err.bus().reg(regs::TX_PLCP1_REG) & 0x01FE_0000,
            0x0180_0000
        );
        assert_eq!(hal_ack_err.bus().crypto_ctrl_at_tx_trigger, 0x0003_0103);
        assert_eq!(
            hal_ack_err.bus().reg(regs::HW_CRYPTO_DISABLE_START),
            0x0003_0103
        );

        // Case 4: TxHardwareError keeps HW_CRYPTO_DISABLE_START at 0x0003_0103.
        let mut mock_hw_err = MockWifiMmioBus::new();
        mock_hw_err.auto_tx_err = 1;
        let mut hal_hw_err = LmacHal::new(mock_hw_err);
        hal_hw_err.install_sta_ccmp_key(4, 0, bssid, &key);
        assert_eq!(
            hal_hw_err.submit_and_poll_tx(
                0x3FFE_1000,
                &protected_mpdu,
                WifiPhyRate::Rate6m,
                40,
                true,
                100
            ),
            Err(LmacError::TxHardwareError)
        );
        assert_eq!(
            hal_hw_err.bus().reg(regs::HW_CRYPTO_DISABLE_START),
            0x0003_0103
        );

        // Case 5: TxTimeout keeps HW_CRYPTO_DISABLE_START at 0x0003_0103.
        let mut mock_to = MockWifiMmioBus::new();
        mock_to.set_reg(regs::MAC_CLK_RST_REG, regs::MAC_CLK_RST_BIT_TX_ACTIVE);
        mock_to.auto_clear_tx_active_on_abort_reset = true;
        let mut hal_to = LmacHal::new(mock_to);
        hal_to.install_sta_ccmp_key(4, 0, bssid, &key);
        assert_eq!(
            hal_to.submit_and_poll_tx(
                0x3FFE_1000,
                &protected_mpdu,
                WifiPhyRate::Rate6m,
                40,
                false,
                5
            ),
            Err(LmacError::TxTimeout)
        );
        assert_eq!(hal_to.bus().reg(regs::HW_CRYPTO_DISABLE_START), 0x0003_0103);
    }

    #[test]
    fn test_reload_rx_dma_pulses_and_autoclears_reload_bit() {
        let mut mock = MockWifiMmioBus::new();
        mock.set_reg(regs::RX_CTRL_REG, regs::RX_CTRL_BIT_ENABLE);
        let mut hal = LmacHal::new(mock);

        assert!(hal.reload_rx_dma());
        assert_eq!(hal.bus().rx_ctrl_reload_count, 1);
        assert_eq!(hal.bus().reg(regs::RX_CTRL_REG), regs::RX_CTRL_BIT_ENABLE);
    }

    #[test]
    fn test_reload_rx_dma_returns_false_on_poll_timeout() {
        let mut mock = MockWifiMmioBus::new();
        mock.sticky_rx_ctrl_reload = true;
        mock.set_reg(regs::RX_CTRL_REG, regs::RX_CTRL_BIT_ENABLE);
        let mut hal = LmacHal::new(mock);

        assert!(!hal.reload_rx_dma());
        assert_eq!(hal.bus().rx_ctrl_reload_count, 1);
        assert_eq!(
            hal.bus().reg(regs::RX_CTRL_REG),
            regs::RX_CTRL_BIT_ENABLE | regs::RX_CTRL_BIT_RELOAD
        );
    }

    #[test]
    fn test_try_reclaim_tx_drain_states() {
        // 1. Idle TX_ACTIVE == 0 -> immediately true without pulsing abort reset.
        let mut mock_idle = MockWifiMmioBus::new();
        mock_idle.set_reg(regs::MAC_CLK_RST_REG, 0);
        let mut hal_idle = LmacHal::new(mock_idle);
        assert!(hal_idle.try_reclaim_tx_drain());
        assert_eq!(hal_idle.bus().write_count, 0);

        // 2. MAC clocks gated (even with TX_ACTIVE bit set) -> returns true without abort.
        let mut mock_gated = MockWifiMmioBus::new();
        mock_gated.set_reg(
            regs::MAC_CLK_RST_REG,
            regs::MAC_CLK_RST_MASK_UNGATE | regs::MAC_CLK_RST_BIT_TX_ACTIVE,
        );
        let mut hal_gated = LmacHal::new(mock_gated);
        assert!(hal_gated.try_reclaim_tx_drain());
        assert_eq!(hal_gated.bus().write_count, 0);

        // 3. TX_ACTIVE == 1 and abort reset clears it -> drains and returns true.
        let mut mock_drain = MockWifiMmioBus::new();
        mock_drain.set_reg(regs::MAC_CLK_RST_REG, regs::MAC_CLK_RST_BIT_TX_ACTIVE);
        mock_drain.auto_clear_tx_active_on_abort_reset = true;
        let mut hal_drain = LmacHal::new(mock_drain);
        assert!(hal_drain.try_reclaim_tx_drain());
        assert_eq!(
            hal_drain.bus().reg(regs::MAC_CLK_RST_REG) & regs::MAC_CLK_RST_BIT_TX_ACTIVE,
            0
        );

        // 4. TX_ACTIVE == 1 and stays stuck -> returns false.
        let mut mock_stuck = MockWifiMmioBus::new();
        mock_stuck.set_reg(regs::MAC_CLK_RST_REG, regs::MAC_CLK_RST_BIT_TX_ACTIVE);
        let mut hal_stuck = LmacHal::new(mock_stuck);
        assert!(!hal_stuck.try_reclaim_tx_drain());

        // 5. All TX slots have trigger bits and error/done latches cleared.
        let mut mock_all_slots = MockWifiMmioBus::new();
        mock_all_slots.set_reg(regs::MAC_CLK_RST_REG, regs::MAC_CLK_RST_BIT_TX_ACTIVE);
        mock_all_slots.auto_clear_tx_active_on_abort_reset = true;
        let mut expected_err_mask = 0u32;
        let mut expected_done_mask = 0u32;
        for slot in regs::HwTxSlot::ALL {
            let trig_reg = <crate::Esp32Chip as crate::hal::ChipLmacHal>::REG_MAP
                .tx_plcp0_trig_slots[slot.index()];
            mock_all_slots.set_reg(trig_reg, regs::TX_PLCP0_TRIGGER_BITS);
            expected_err_mask |= regs::tx_err_slot_mask(slot);
            expected_done_mask |= regs::tx_done_slot_mask(slot);
        }
        let mut hal_all_slots = LmacHal::new(mock_all_slots);
        assert!(hal_all_slots.try_reclaim_tx_drain());
        for slot in regs::HwTxSlot::ALL {
            let trig_reg = <crate::Esp32Chip as crate::hal::ChipLmacHal>::REG_MAP
                .tx_plcp0_trig_slots[slot.index()];
            assert_eq!(
                hal_all_slots.bus().reg(trig_reg) & regs::TX_PLCP0_TRIGGER_BITS,
                0
            );
        }
        assert_eq!(
            hal_all_slots.bus().reg(regs::TX_ERR_CLEAR_REG) & expected_err_mask,
            expected_err_mask
        );
        assert_eq!(
            hal_all_slots.bus().reg(regs::TX_DONE_CLEAR_REG) & expected_done_mask,
            expected_done_mask
        );
    }

    #[test]
    fn test_enable_low_rate_restores_11b_cck_bits_with_peribus_barrier() {
        let mut mock = MockWifiMmioBus::new();
        mock.auto_init_3d24 = true;
        let mut hal = LmacHal::new(mock);

        assert_eq!(hal.init_mac([0x02; 6], 0x3FFE_0000), Ok(()));
        assert_eq!(hal.bus().reg(regs::AUTOACK_RATE_INIT_REGS[7]), 0x090B_0B0B);

        let barriers_before = hal.bus().barrier_count;
        hal.enable_low_rate();
        assert!(hal.bus().barrier_count >= barriers_before + 2);
        assert_eq!(hal.bus().reg(regs::AUTOACK_RATE_INIT_REGS[7]), 0x0B0B_0B0B);
        assert_eq!(hal.bus().reg(regs::AUTOACK_RATE_INIT_REGS[6]), 0x0B0B_0B0B);
        assert_eq!(
            hal.bus().reg(regs::MAC_LOW_RATE_DISABLE_REG_6860) & 0x0000_0C00,
            0x0000_0C00
        );
        assert_eq!(
            hal.bus().reg(regs::MAC_LOW_RATE_DISABLE_REG_687C) & 0x0000_0800,
            0x0000_0800
        );
    }

    #[test]
    fn test_hardware_bus_rejects_disallowed_mmio_without_ub() {
        // JUSTIFICATION: Host test constructs a no-op HardwareWifiMmioBus to
        // verify allowlist gating without touching real MMIO.
        // SAFETY: Host build performs no raw pointer dereferences.
        let mut bus = unsafe { HardwareWifiMmioBus::new() };
        // Disallowed RAM/null/misaligned addresses safely return 0 / no-op.
        assert_eq!(bus.read_reg(0x0000_0000), 0);
        assert_eq!(bus.read_reg(0x3FFB_0000), 0);
        assert_eq!(bus.read_reg(regs::RX_CTRL_REG + 1), 0);
        bus.write_reg(0x0000_0000, 0x1234_5678);
        bus.write_reg(regs::WDEV_RND_REG, 0x1234_5678);
        bus.write_reg(regs::DPORT_WIFI_CLK_EN_REG, 0x1234_5678);
        bus.write_reg(regs::DPORT_CORE_RST_EN_REG, 0x1234_5678);
    }

    #[test]
    fn test_submit_tx_async_and_poll_tx_once_transitions() {
        let mut mock = MockWifiMmioBus::new();
        let mut hal = LmacHal::new(mock.clone());

        // Validation guards execute before touching MMIO.
        assert_eq!(
            hal.submit_tx_async(0x3FFE_1000, &[], WifiPhyRate::Rate6m, 40, true),
            Err(LmacError::InvalidPayloadLength)
        );
        assert_eq!(
            hal.submit_tx_async(0, &[0u8; 64], WifiPhyRate::Rate6m, 40, true),
            Err(LmacError::InvalidDmaAddress)
        );
        assert_eq!(hal.bus().write_count, 0);

        // Pending -> Completed without any delay_us spinning.
        assert_eq!(
            hal.submit_tx_async(0x3FFE_1000, &[0u8; 64], WifiPhyRate::Rate11mS, 40, true),
            Ok(())
        );
        assert_eq!(hal.bus().delay_us_total, 0);
        assert_eq!(hal.poll_tx_once(), TxPollStatus::Pending);
        assert_eq!(hal.bus().delay_us_total, 0);

        hal.bus_mut().auto_tx_done = true;
        hal.bus_mut().auto_tx_status = 0;
        assert_eq!(hal.poll_tx_once(), TxPollStatus::Completed);
        assert_eq!(hal.bus().reg(regs::TX_PLCP0_TRIG_REG), 0);

        // ACK failure status.
        hal.bus_mut().auto_tx_status = 4;
        assert_eq!(
            hal.submit_tx_async(0x3FFE_1000, &[0u8; 64], WifiPhyRate::Rate6m, 40, true),
            Ok(())
        );
        assert_eq!(
            hal.poll_tx_once(),
            TxPollStatus::Error(LmacError::TxAckFailed(4))
        );

        // Hardware error status.
        hal.bus_mut().auto_tx_done = false;
        hal.bus_mut().auto_tx_err = 1;
        assert_eq!(
            hal.submit_tx_async(0x3FFE_1000, &[0u8; 64], WifiPhyRate::Rate6m, 40, true),
            Ok(())
        );
        assert_eq!(
            hal.poll_tx_once(),
            TxPollStatus::Error(LmacError::TxHardwareError)
        );

        // INT_TX_TIMEOUT status aborts and drains cleanly -> TxPollStatus::Timeout.
        hal.bus_mut().auto_tx_err = 0;
        hal.bus_mut()
            .set_reg(regs::MAC_CLK_RST_REG, regs::MAC_CLK_RST_BIT_TX_ACTIVE);
        hal.bus_mut().auto_clear_tx_active_on_abort_reset = true;
        assert_eq!(
            hal.submit_tx_async(0x3FFE_1000, &[0u8; 64], WifiPhyRate::Rate6m, 40, true),
            Ok(())
        );
        hal.bus_mut()
            .set_reg(regs::INT_STATUS_REG, regs::INT_TX_TIMEOUT);
        assert_eq!(hal.poll_tx_once(), TxPollStatus::Timeout);
        assert_eq!(
            hal.bus().reg(regs::INT_STATUS_REG) & regs::INT_TX_TIMEOUT,
            0
        );
        assert_eq!(
            hal.bus().reg(regs::MAC_CLK_RST_REG) & regs::MAC_CLK_RST_BIT_TX_ACTIVE,
            0
        );

        // Stuck TX_ACTIVE on abort_tx_timeout -> LmacError::TxDrainFailed.
        mock.set_reg(regs::MAC_CLK_RST_REG, regs::MAC_CLK_RST_BIT_TX_ACTIVE);
        let mut stuck_hal = LmacHal::new(mock);
        assert_eq!(stuck_hal.abort_tx_timeout(), LmacError::TxDrainFailed);
    }

    #[test]
    fn test_plcp1_fields_match_reference_layout() {
        let mut mock = MockWifiMmioBus::new();
        mock.auto_tx_done = true;
        let mut hal = LmacHal::new(mock);

        let mpdu = [0u8; 100];
        assert_eq!(
            hal.submit_tx_async_with_crypto(
                0x3FFE_1000,
                &mpdu,
                WifiPhyRate::Rate11mS,
                40,
                true,
                TxCrypto::Hardware { key_slot: 4 },
            ),
            Ok(())
        );
        let expected = (104 & regs::TX_PLCP1_LEN_MASK)
            | ((0x07 << regs::TX_PLCP1_RATE_SHIFT) & regs::TX_PLCP1_RATE_MASK)
            | ((4 << regs::TX_PLCP1_KEY_SLOT_SHIFT) & regs::TX_PLCP1_KEY_SLOT_MASK);
        assert_eq!(expected, 0x0008_7068);
        assert_eq!(hal.bus().reg(regs::TX_PLCP1_REG), 0x0008_7068);
        assert_eq!(hal.poll_tx_once(), TxPollStatus::Completed);

        assert_eq!(
            hal.submit_and_poll_tx_with_crypto(
                0x3FFE_1000,
                &mpdu,
                TxSubmitCfg {
                    rate: WifiPhyRate::Rate11mS,
                    dur_us: 40,
                    wait_ack: true,
                    tx_crypto: TxCrypto::Hardware { key_slot: 4 },
                },
                100,
            ),
            Ok(())
        );
        assert_eq!(hal.bus().reg(regs::TX_PLCP1_REG), 0x0008_7068);

        // Key slot >= KEY_SLOT_COUNT (25) must fail cleanly without touching MMIO.
        let writes_before = hal.bus().write_count;
        assert_eq!(
            hal.submit_tx_async_with_crypto(
                0x3FFE_1000,
                &mpdu,
                WifiPhyRate::Rate11mS,
                40,
                true,
                TxCrypto::Hardware { key_slot: 25 },
            ),
            Err(LmacError::InvalidParam)
        );
        assert_eq!(hal.bus().write_count, writes_before);
    }

    #[test]
    fn test_plcp1_unprotected_frame_has_no_crypto_bits() {
        let mut mock = MockWifiMmioBus::new();
        mock.auto_tx_done = true;
        let mut hal = LmacHal::new(mock);

        let mut mgmt_mpdu = [0u8; 40];
        mgmt_mpdu[0] = 0xB0; // Auth
        mgmt_mpdu[1] = 0x00;
        assert_eq!(
            hal.submit_tx_async_with_crypto(
                0x3FFE_1000,
                &mgmt_mpdu,
                WifiPhyRate::Rate6m,
                40,
                true,
                TxCrypto::None,
            ),
            Ok(())
        );
        assert_eq!(hal.bus().reg(regs::TX_PLCP1_REG) & 0x01FE_0000, 0);
    }

    #[test]
    fn test_plcp1_bandwidth_bit_set_only_for_ht40_and_plcp2_clears_upper_bits() {
        let mut mock = MockWifiMmioBus::new();
        mock.auto_tx_done = true;
        mock.set_reg(regs::tx_plcp2_reg(regs::HwTxSlot::AcVo), 0xDEAD_BEEF);
        let mut hal = LmacHal::new(mock);
        let mpdu = [0u8; 64];

        // In default CBW20 mode (`ht40_enabled == false`), `libpp.a::mac_tx_set_plcp1`
        // (`hal_mac_tx.o:0x3f..0x4d`) leaves bit 28 (`TX_PLCP1_BANDWIDTH_BIT`) cleared
        // for all 20 MHz CCK, OFDM, and HT20 rates, and `mac_tx_set_plcp2` writes `0x20`.
        for rate in [
            WifiPhyRate::Rate1mL,
            WifiPhyRate::Rate11mL,
            WifiPhyRate::Rate11mS,
            WifiPhyRate::Rate6m,
            WifiPhyRate::Rate24m,
            WifiPhyRate::Rate54m,
            WifiPhyRate::Mcs0Lgi,
            WifiPhyRate::Mcs7Lgi,
            WifiPhyRate::Mcs7Sgi,
        ] {
            assert_eq!(
                hal.submit_tx_async(0x3FFE_1000, &mpdu, rate, 40, true),
                Ok(())
            );
            assert_eq!(
                hal.bus().reg(regs::TX_PLCP1_REG) & regs::TX_PLCP1_BANDWIDTH_BIT,
                0,
                "CBW20 rate {rate:?} must clear TX_PLCP1_BANDWIDTH_BIT"
            );
            assert_eq!(
                hal.bus().reg(regs::tx_plcp2_reg(regs::HwTxSlot::AcVo)),
                0x20,
                "mac_tx_set_plcp2 must write 0x20 without preserving stale upper bits"
            );
            assert_eq!(hal.poll_tx_once(), TxPollStatus::Completed);
        }

        // When HT40 is enabled (`CBW40`), bit 28 is set ONLY for 802.11n HT rates.
        hal.set_ht40(true);
        for rate in [
            WifiPhyRate::Mcs0Lgi,
            WifiPhyRate::Mcs7Lgi,
            WifiPhyRate::Mcs7Sgi,
        ] {
            assert_eq!(
                hal.submit_tx_async(0x3FFE_1000, &mpdu, rate, 40, true),
                Ok(())
            );
            assert_eq!(
                hal.bus().reg(regs::TX_PLCP1_REG) & regs::TX_PLCP1_BANDWIDTH_BIT,
                regs::TX_PLCP1_BANDWIDTH_BIT,
                "HT40 rate {rate:?} must set TX_PLCP1_BANDWIDTH_BIT"
            );
            assert_eq!(hal.poll_tx_once(), TxPollStatus::Completed);
        }
        for rate in [WifiPhyRate::Rate1mL, WifiPhyRate::Rate6m] {
            assert_eq!(
                hal.submit_tx_async(0x3FFE_1000, &mpdu, rate, 40, true),
                Ok(())
            );
            assert_eq!(
                hal.bus().reg(regs::TX_PLCP1_REG) & regs::TX_PLCP1_BANDWIDTH_BIT,
                0,
                "Legacy rate {rate:?} must clear TX_PLCP1_BANDWIDTH_BIT even when ht40_enabled"
            );
            assert_eq!(hal.poll_tx_once(), TxPollStatus::Completed);
        }
    }

    #[test]
    fn test_build_tx_plcp1_boundaries_and_modes() {
        assert_eq!(
            build_tx_plcp1(0, WifiPhyRate::Rate11mL, TxCrypto::None, 0, true),
            Err(LmacError::InvalidPayloadLength)
        );
        assert_eq!(
            build_tx_plcp1(4092, WifiPhyRate::Rate11mL, TxCrypto::None, 0, true),
            Err(LmacError::InvalidPayloadLength)
        );
        let max_word = build_tx_plcp1(4091, WifiPhyRate::Rate11mL, TxCrypto::None, 3, true)
            .expect("4091 + 4 = 4095 fits 12-bit PSDU length");
        assert_eq!(max_word & regs::TX_PLCP1_LEN_MASK, 0x0FFF);
        assert_eq!(
            (max_word & regs::TX_PLCP1_INTERFACE_MASK) >> regs::TX_PLCP1_INTERFACE_SHIFT,
            3
        );
        assert_eq!(
            build_tx_plcp1(64, WifiPhyRate::Rate11mL, TxCrypto::None, 4, true),
            Err(LmacError::InvalidParam)
        );

        let sw_word = build_tx_plcp1(64, WifiPhyRate::Rate6m, TxCrypto::SoftwareBypass, 0, false)
            .expect("sw bypass");
        assert_eq!(sw_word & 0x01FE_0000, regs::TX_PLCP1_SW_CRYPTO_BYPASS_BITS);
        assert_eq!(sw_word & regs::TX_PLCP1_BANDWIDTH_BIT, 0);

        let ht_word =
            build_tx_plcp1(64, WifiPhyRate::Mcs0Lgi, TxCrypto::None, 0, true).expect("ht mcs0");
        assert_eq!(ht_word & regs::TX_PLCP1_IS_HT, regs::TX_PLCP1_IS_HT);
        assert_eq!(
            ht_word & regs::TX_PLCP1_BANDWIDTH_BIT,
            regs::TX_PLCP1_BANDWIDTH_BIT
        );
    }

    #[test]
    fn test_set_multicast_filter_programs_and_clears_slots() {
        let mut hal = LmacHal::new(MockWifiMmioBus::new());
        let m1 = [0x01, 0x00, 0x5E, 0x00, 0x00, 0xFB];
        let m2 = [0x33, 0x33, 0x00, 0x00, 0x00, 0x01];

        assert_eq!(hal.set_multicast_filter(&[m1, m2]), Ok(()));
        assert_eq!(hal.bus().multicast_filter_slot(0), Some(m1));
        assert_eq!(hal.bus().multicast_filter_slot(1), Some(m2));
        assert_eq!(hal.bus().reg(regs::sta_mac_low_reg(1)), 0x005E_0001);
        assert_eq!(hal.bus().reg(regs::sta_mac_high_reg(1)), 0xFB00);
        assert_eq!(
            hal.bus().reg(regs::sta_mac_mask_high_ctrl_reg(1)) & regs::STA_MAC_BIT_ENABLE,
            regs::STA_MAC_BIT_ENABLE
        );

        // Clearing disables both slots.
        assert_eq!(hal.set_multicast_filter(&[]), Ok(()));
        assert_eq!(hal.bus().multicast_filter_slot(0), None);
        assert_eq!(hal.bus().multicast_filter_slot(1), None);

        // Rejects unicast addresses and > 2 addresses.
        let unicast = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        assert_eq!(
            hal.set_multicast_filter(&[unicast]),
            Err(LmacError::InvalidParam)
        );
        assert_eq!(
            hal.set_multicast_filter(&[m1, m2, m1]),
            Err(LmacError::InvalidParam)
        );
    }

    #[test]
    fn test_softap_reserves_sta_mac_slot1_and_routes_multicast_to_slot2() {
        let mut hal = LmacHal::new(MockWifiMmioBus::new());
        let ap_mac = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        let m1 = [0x01, 0x00, 0x5E, 0x00, 0x00, 0xFB];
        let m2 = [0x33, 0x33, 0x00, 0x00, 0x00, 0x01];
        let m3 = [0x01, 0x00, 0x5E, 0x7F, 0xFF, 0xFA];

        // 1. Activate SoftAP VIF (slot 1) first, then set 1 exact multicast group (slot 2).
        hal.set_vif_bssid(VifId::Ap, Some(ap_mac));
        assert_eq!(hal.set_multicast_groups(&[m1]), Ok(()));
        assert_eq!(hal.bus().multicast_filter_slot(0), Some(ap_mac));
        assert_eq!(hal.bus().multicast_filter_slot(1), Some(m1));
        assert_eq!(
            hal.set_multicast_filter(&[m1, m2]),
            Err(LmacError::InvalidParam)
        );

        // 2. Two groups while SoftAP is active must route multicast-accept to slot 2 + FNV-1a table.
        assert_eq!(hal.set_multicast_groups(&[m1, m2]), Ok(()));
        assert_eq!(hal.bus().multicast_filter_slot(0), Some(ap_mac));
        assert_eq!(hal.bus().reg(regs::sta_mac_low_reg(2)), 0x0000_0001);
        assert_eq!(hal.bus().reg(regs::sta_mac_mask_low_reg(2)), 0x0000_0001);
        assert_eq!(
            hal.bus().reg(regs::sta_mac_mask_high_ctrl_reg(2)) & regs::STA_MAC_BIT_ENABLE,
            regs::STA_MAC_BIT_ENABLE
        );
        assert!(hal.accepts_multicast_dst(&m1));
        assert!(hal.accepts_multicast_dst(&m2));
        assert!(!hal.accepts_multicast_dst(&m3));

        // 3. Deactivating SoftAP clears slot 1 and restores exact slots 1..=2.
        hal.set_vif_bssid(VifId::Ap, None);
        assert_eq!(hal.bus().multicast_filter_slot(0), Some(m1));
        assert_eq!(hal.bus().multicast_filter_slot(1), Some(m2));
    }

    #[test]
    fn test_set_multicast_filter_clears_stale_sw_multicast_table() {
        let mut hal = LmacHal::new(MockWifiMmioBus::new());
        let g1 = [0x01, 0x00, 0x5E, 0x00, 0x00, 0xFB];
        let g2 = [0x33, 0x33, 0x00, 0x00, 0x00, 0x01];
        let g3 = [0x01, 0x00, 0x5E, 0x7F, 0xFF, 0xFA];
        let g_new = [0x01, 0x00, 0x5E, 0x01, 0x02, 0x03];

        // Activate software FNV-1a table with 3 groups.
        assert_eq!(hal.set_multicast_groups(&[g1, g2, g3]), Ok(()));
        assert!(!hal.accepts_multicast_dst(&g_new));

        // Direct set_multicast_filter must clear stale software filter state.
        assert_eq!(hal.set_multicast_filter(&[g_new]), Ok(()));
        assert_eq!(hal.bus().multicast_filter_slot(0), Some(g_new));
        assert_eq!(hal.bus().multicast_filter_slot(1), None);
        assert!(hal.accepts_multicast_dst(&g_new));
    }

    #[test]
    fn test_set_multicast_filter_preserves_sta_mac_high_upper_bits() {
        let mut hal = LmacHal::new(MockWifiMmioBus::new());
        let m1 = [0x01, 0x00, 0x5E, 0x00, 0x00, 0xFB];
        let m2 = [0x33, 0x33, 0x00, 0x00, 0x00, 0x01];

        hal.bus_mut()
            .set_reg(regs::sta_mac_high_reg(1), 0xABCD_1234);
        hal.bus_mut()
            .set_reg(regs::sta_mac_high_reg(2), 0xDEAD_5678);

        assert_eq!(hal.set_multicast_filter(&[m1, m2]), Ok(()));
        assert_eq!(hal.bus().reg(regs::sta_mac_high_reg(1)), 0xABCD_FB00);
        assert_eq!(hal.bus().reg(regs::sta_mac_high_reg(2)), 0xDEAD_0100);

        assert_eq!(hal.set_multicast_filter(&[]), Ok(()));
        assert_eq!(hal.bus().reg(regs::sta_mac_high_reg(1)), 0xABCD_0000);
        assert_eq!(hal.bus().reg(regs::sta_mac_high_reg(2)), 0xDEAD_0000);
    }

    #[test]
    fn test_espnow_action_frame_roundtrip() {
        let peer = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let src = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC];
        let payload = b"espnow-hello";
        let mut buf = [0u8; 128];

        let len = build_espnow_action_frame(&mut buf, peer, src, payload, 42)
            .expect("valid espnow frame");
        assert_eq!(len, 28 + payload.len());
        assert_eq!(buf[0], 0xD0);
        assert_eq!(&buf[4..10], &peer);
        assert_eq!(&buf[10..16], &src);
        assert_eq!(buf[24], 127);
        assert_eq!(&buf[25..28], &[0x18, 0xFE, 0x34]);

        let parsed = parse_espnow_action_frame(&buf[..len]).expect("roundtrip parses");
        assert_eq!(parsed, payload);

        // Rejects non-zero 802.11 Protocol Version bits in mpdu[0].
        for ver in 1u8..=3 {
            let mut bad_ver = buf;
            bad_ver[0] = 0xD0 | ver;
            assert_eq!(parse_espnow_action_frame(&bad_ver[..len]), None);
        }

        // Rejects non-matching OUI, category, or truncated frame.
        let mut bad_oui = buf;
        bad_oui[25] = 0x00;
        assert_eq!(parse_espnow_action_frame(&bad_oui[..len]), None);
        assert_eq!(parse_espnow_action_frame(&buf[..27]), None);

        let mut small = [0u8; 16];
        assert_eq!(
            build_espnow_action_frame(&mut small, peer, src, payload, 1),
            Err(LmacError::InvalidPayloadLength)
        );
    }

    #[test]
    fn test_send_raw_80211_frame_tx_and_validation() {
        let mut mock = MockWifiMmioBus::new();
        mock.auto_tx_done = true;
        let mut hal = LmacHal::new(mock);
        let mut slot = WifiTxSlot::<1600>::new();

        let mut frame = [0u8; 64];
        let len = build_espnow_action_frame(
            &mut frame,
            [0xFF; 6],
            [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            b"ping",
            7,
        )
        .expect("espnow frame");

        assert_eq!(
            hal.send_raw_80211_frame(&mut slot, &frame[..len], WifiPhyRate::Rate6m, false, 1000),
            Ok(())
        );
        assert!(!slot.is_in_flight());
        assert_ne!(
            hal.bus().last_tx_plcp0_triggered & regs::TX_PLCP0_TRIGGER_BITS,
            0
        );

        // Empty frame rejected before DMA.
        assert_eq!(
            hal.send_raw_80211_frame(&mut slot, &[], WifiPhyRate::Rate6m, false, 1001),
            Err(LmacError::InvalidPayloadLength)
        );
    }

    #[test]
    fn test_multi_slot_concurrent_tx_and_chained_dma_descriptors() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        let mut mock = MockWifiMmioBus::new();
        mock.auto_tx_done = true;
        let mut hal = LmacHal::new(mock);

        let mut tx_ring = crate::dma_ring::WifiTxRing::<5, 2>::new();
        let hdr_be = [0x88u8; 24];
        let payload_be = [0xAAu8; 64];
        let hdr_vo = [0x88u8; 24];
        let payload_vo = [0xBBu8; 48];

        // Prepare 2-descriptor scatter-gather chains on AcBe (slot 2) and AcVo (slot 0).
        // SAFETY: `tx_ring` stays pinned on stack for the duration of this test.
        let desc_be =
            unsafe { tx_ring.prepare_chained(regs::HwTxSlot::AcBe, &hdr_be, &payload_be) }
                .expect("AcBe 2-desc chain");
        // SAFETY: `tx_ring` stays pinned on stack for the duration of this test.
        let desc_vo =
            unsafe { tx_ring.prepare_chained(regs::HwTxSlot::AcVo, &hdr_vo, &payload_vo) }
                .expect("AcVo 2-desc chain");

        let (be_d0, be_d1) = tx_ring.slot_descs(regs::HwTxSlot::AcBe);
        assert_ne!(be_d0.ctrl & crate::dma_ring::WifiTxDmaDesc::SOSF_BIT, 0);
        assert_eq!(be_d0.ctrl & crate::dma_ring::WifiTxDmaDesc::EOF_BIT, 0);
        assert_eq!(
            be_d0.next_desc,
            tx_ring.slot_desc_addrs(regs::HwTxSlot::AcBe).1
        );
        assert_eq!(be_d1.ctrl & crate::dma_ring::WifiTxDmaDesc::SOSF_BIT, 0);
        assert_ne!(be_d1.ctrl & crate::dma_ring::WifiTxDmaDesc::EOF_BIT, 0);
        assert_eq!(be_d1.next_desc, 0);

        let total_be = hdr_be.len() + payload_be.len();
        let total_vo = hdr_vo.len() + payload_vo.len();
        hal.submit_tx_slot(
            regs::HwTxSlot::AcBe,
            desc_be,
            total_be,
            WifiPhyRate::Rate24m,
            40,
            true,
            TxCrypto::None,
            VifId::Sta,
        )
        .expect("submit AcBe");
        hal.submit_tx_slot(
            regs::HwTxSlot::AcVo,
            desc_vo,
            total_vo,
            WifiPhyRate::Rate54m,
            30,
            true,
            TxCrypto::None,
            VifId::Sta,
        )
        .expect("submit AcVo");

        let done = hal.bus().read_reg(regs::TX_DONE_STATUS_REG);
        assert_eq!(
            done & (regs::tx_done_slot_mask(regs::HwTxSlot::AcVo)
                | regs::tx_done_slot_mask(regs::HwTxSlot::AcBe)),
            regs::tx_done_slot_mask(regs::HwTxSlot::AcVo)
                | regs::tx_done_slot_mask(regs::HwTxSlot::AcBe)
        );

        assert_eq!(
            hal.poll_tx_slot_once(regs::HwTxSlot::AcBe),
            TxPollStatus::Completed
        );
        // AcVo completion bit remains set until AcVo is polled/cleared.
        assert_eq!(
            hal.bus().read_reg(regs::TX_DONE_STATUS_REG)
                & regs::tx_done_slot_mask(regs::HwTxSlot::AcVo),
            regs::tx_done_slot_mask(regs::HwTxSlot::AcVo)
        );
        assert_eq!(
            hal.poll_tx_slot_once(regs::HwTxSlot::AcVo),
            TxPollStatus::Completed
        );
    }

    #[test]
    fn hal_esp32_golden_trace() {
        extern crate std;
        use core::cell::RefCell;
        use std::vec::Vec;

        use crate::hal::{ChipLmacHal, Esp32Chip};

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum MmioOp {
            Read(u32),
            Write(u32, u32),
        }

        struct TracingBus {
            inner: MockWifiMmioBus,
            ops: RefCell<Vec<MmioOp>>,
        }

        impl WifiMmioBus for TracingBus {
            fn read_reg(&self, addr: u32) -> u32 {
                self.ops.borrow_mut().push(MmioOp::Read(addr));
                self.inner.read_reg(addr)
            }

            fn write_reg(&mut self, addr: u32, val: u32) {
                self.ops.borrow_mut().push(MmioOp::Write(addr, val));
                self.inner.write_reg(addr, val);
            }

            fn delay_us(&mut self, us: u32) {
                self.inner.delay_us(us);
            }

            fn mem_barrier(&mut self) {
                self.inner.mem_barrier();
            }
        }

        // Compile-time parity checks for Esp32Chip against ESP32 silicon constants.
        const {
            assert!(Esp32Chip::MAC_BASE == 0x3FF7_3000);
            assert!(Esp32Chip::KEY_TABLE_BASE == regs::KEY_TABLE_BASE_REG);
            assert!(Esp32Chip::KEY_SLOT_COUNT as usize == regs::KEY_SLOT_COUNT);
            assert!(Esp32Chip::KEY_SLOT_STRIDE == regs::KEY_SLOT_STRIDE);
            assert!(Esp32Chip::REG_MAP.rx_ctrl == regs::RX_CTRL_REG);
            assert!(Esp32Chip::REG_MAP.rx_base_dscr == regs::RX_BASE_DSCR_REG);
            assert!(Esp32Chip::REG_MAP.tx_plcp0_trig_slots[0] == 0x3FF7_3D20);
            assert!(Esp32Chip::REG_MAP.tx_plcp0_trig_slots[2] == 0x3FF7_3D10);
            assert!(Esp32Chip::REG_MAP.tx_plcp0_trig_slots[4] == 0x3FF7_3D00);
            assert!(Esp32Chip::REG_MAP.int_enable == regs::INT_ENABLE_REG);
            assert!(Esp32Chip::REG_MAP.tsf_lo == regs::TSF_LO_REG);
            assert!(Esp32Chip::REG_MAP.tsf_hi == regs::TSF_HI_REG);
            assert!(Esp32Chip::REG_MAP.coex_wifi_ctrl == regs::COEX_WIFI_CTRL_REG);
        }

        let mut mock = MockWifiMmioBus::new();
        mock.auto_init_3d24 = true;
        mock.auto_tx_done = true;
        mock.set_reg(regs::TSF_LO_REG, 0x1122_3344);
        mock.set_reg(regs::TSF_HI_REG, 0x0000_0055);

        let mut hal: LmacHal<Esp32Chip, TracingBus> = LmacHal::new_for_chip(TracingBus {
            inner: mock,
            ops: RefCell::new(Vec::new()),
        });

        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let bssid = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        assert_eq!(hal.init_mac(sta_mac, 0x3FFE_0000), Ok(()));
        hal.set_vif_bssid(VifId::Sta, Some(bssid));
        hal.install_vif_ccmp_key(VifId::Sta, 4, Some(bssid), 0, &[0x5Au8; 16]);
        assert_eq!(hal.read_tsf_us(), 0x0000_0055_1122_3344);

        let ops = hal.bus().ops.borrow();
        // Verify key golden-trace landmarks match classic ESP32 MMIO addresses & order.
        assert_eq!(ops[0], MmioOp::Read(regs::MAC_CLK_RST_REG));
        assert!(ops.contains(&MmioOp::Write(regs::RX_BASE_DSCR_REG, 0x3FFE_0000)));
        assert!(ops.contains(&MmioOp::Write(regs::sta_mac_low_reg(0), 0x3322_1102)));
        assert!(ops.contains(&MmioOp::Write(
            regs::INT_ENABLE_REG,
            regs::INT_ENABLE_OPERATIONAL
        )));
        assert!(ops.contains(&MmioOp::Write(regs::bssid_filter_low_reg(0), 0xDDCC_BBAA)));
        assert!(ops.contains(&MmioOp::Write(
            regs::KEY_TABLE_BASE_REG + 4 * regs::KEY_SLOT_STRIDE + 8,
            0x5A5A_5A5A
        )));
        assert!(ops.contains(&MmioOp::Read(regs::TSF_LO_REG)));
        assert!(ops.contains(&MmioOp::Read(regs::TSF_HI_REG)));
    }

    #[test]
    fn test_build_tx_plcp1_sgi_preserves_crypto_field() {
        const CRYPTO_FIELD_MASK: u32 = 0xFF << 17;
        for mode in [
            TxCrypto::None,
            TxCrypto::SoftwareBypass,
            TxCrypto::Hardware { key_slot: 4 },
        ] {
            let lgi = build_tx_plcp1(128, WifiPhyRate::Mcs7Lgi, mode, 0, true).expect("lgi");
            let sgi = build_tx_plcp1(128, WifiPhyRate::Mcs7Sgi, mode, 0, true).expect("sgi");
            assert_eq!(
                lgi & CRYPTO_FIELD_MASK,
                sgi & CRYPTO_FIELD_MASK,
                "SGI must not alter TX_PLCP1_REG[24:17] crypto field for {mode:?}"
            );
        }
    }

    #[test]
    fn test_hardware_bus_chip_mmio_allowlist() {
        use crate::hal::Esp32C3Chip;
        use crate::hal::Esp32Chip;

        // ESP32 bus accepts classic ESP32 MAC base and rejects ESP32-C3 MAC base.
        assert!(HardwareWifiMmioBus::<Esp32Chip>::is_valid_read_addr(
            0x3FF7_3000
        ));
        assert!(HardwareWifiMmioBus::<Esp32Chip>::is_valid_write_addr(
            0x3FF7_3000
        ));
        assert!(!HardwareWifiMmioBus::<Esp32Chip>::is_valid_read_addr(
            0x6003_3000
        ));

        // ESP32-C3 bus accepts ESP32-C3 MAC base and rejects classic ESP32 MAC base.
        assert!(HardwareWifiMmioBus::<Esp32C3Chip>::is_valid_read_addr(
            0x6003_3000
        ));
        assert!(HardwareWifiMmioBus::<Esp32C3Chip>::is_valid_write_addr(
            0x6003_3000
        ));
        assert!(!HardwareWifiMmioBus::<Esp32C3Chip>::is_valid_read_addr(
            0x3FF7_3000
        ));
    }

    #[test]
    fn test_clear_sta_ccmp_keys_preserves_ap_gtk_slots_and_lr_toggle() {
        let mut hal = LmacHal::new(MockWifiMmioBus::new());
        let ap_bssid = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
        let sta_bssid = [0x02, 0x11, 0x22, 0x33, 0x44, 0x01];
        let ap_gtk = [0xA5u8; 16];
        let sta_ptk = [0x5Au8; 16];

        hal.install_vif_ccmp_key(VifId::Ap, 2, Some(ap_bssid), 1, &ap_gtk);
        hal.install_sta_ccmp_key(4, 0, sta_bssid, &sta_ptk);

        hal.clear_sta_ccmp_keys();

        // AP GTK slot 2 bit and key material must remain intact.
        assert_ne!(hal.bus().reg(regs::HW_CRYPTO_DISABLE_END) & (1 << 2), 0);
        let ap_slot_base = regs::KEY_TABLE_BASE_REG + 2 * regs::KEY_SLOT_STRIDE;
        assert_eq!(hal.bus().reg(ap_slot_base + 8), 0xA5A5_A5A5);

        // Clearing LR protocol mode must disable hardware low-rate bits.
        hal.set_protocol_mode(WifiProtocolMode::LR);
        assert_eq!(
            hal.bus().reg(regs::MAC_LOW_RATE_DISABLE_REG_6860) & 0x0000_0C00,
            0x0000_0C00
        );
        hal.set_protocol_mode(WifiProtocolMode::BGN);
        assert_eq!(
            hal.bus().reg(regs::MAC_LOW_RATE_DISABLE_REG_6860) & 0x0000_0C00,
            0
        );
    }

    #[test]
    fn test_build_tx_plcp1_and_key_table_encode_crypto_vif_for_sta_and_ap() {
        let sta_plcp1 = build_tx_plcp1(
            128,
            WifiPhyRate::Mcs4Lgi,
            TxCrypto::Hardware { key_slot: 4 },
            0,
            false,
        )
        .expect("sta vif0 plcp1");
        assert_eq!(sta_plcp1 & regs::TX_PLCP1_KEY_SLOT_MASK, 4 << 17);
        assert_eq!(sta_plcp1 & regs::TX_PLCP1_CRYPTO_VIF_MASK, 0);
        assert_eq!(sta_plcp1 & regs::TX_PLCP1_INTERFACE_MASK, 0);

        let ap_plcp1 = build_tx_plcp1(
            128,
            WifiPhyRate::Mcs4Lgi,
            TxCrypto::Hardware { key_slot: 5 },
            1,
            false,
        )
        .expect("ap vif1 plcp1");
        let ap_mask = regs::TX_PLCP1_KEY_SLOT_MASK
            | regs::TX_PLCP1_CRYPTO_VIF_MASK
            | regs::TX_PLCP1_INTERFACE_MASK;
        assert_eq!(ap_plcp1 & ap_mask, (5 << 17) | (1 << 23) | (1 << 30));

        let mut hal = LmacHal::new(MockWifiMmioBus::new());
        let peer = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let key = [0x42u8; 16];

        hal.install_vif_ccmp_key(VifId::Sta, 4, Some(peer), 0, &key);
        let sta_word1 = hal.bus().reg(regs::KEY_TABLE_BASE_REG + 4 * 40 + 4);
        assert_eq!((sta_word1 >> 24) & 0x03, 0);

        hal.install_vif_ccmp_key(VifId::Ap, 5, Some(peer), 0, &key);
        let ap_word1 = hal.bus().reg(regs::KEY_TABLE_BASE_REG + 5 * 40 + 4);
        assert_eq!((ap_word1 >> 24) & 0x03, 1);
    }

    #[test]
    fn test_poll_tx_slot_once_records_last_tx_err_diag_on_tx_ack_failed() {
        let mut bus = MockWifiMmioBus::new();
        bus.set_reg(
            regs::TX_DONE_STATUS_REG,
            regs::tx_done_slot_mask(regs::HwTxSlot::AcVo),
        );
        bus.set_reg(regs::TX_PMD_REG, 0x5053);
        let mut hal = LmacHal::new(bus);

        assert_eq!(
            hal.poll_tx_slot_once(regs::HwTxSlot::AcVo),
            TxPollStatus::Error(LmacError::TxAckFailed(5))
        );
        assert!(
            hal.take_last_tx_err_diag().is_some(),
            "TxAckFailed must snapshot TX error diagnostic registers"
        );
    }

    #[test]
    fn test_poll_tx_slot_once_hw_fault_diag_survives_tx_ack_failed() {
        let slot = regs::HwTxSlot::AcVo;
        let err_mask = regs::tx_err_slot_mask(slot);
        let done_mask = regs::tx_done_slot_mask(slot);
        let mut bus = MockWifiMmioBus::new();
        bus.set_reg(regs::TX_ERR_STATUS_REG, err_mask);
        bus.set_reg(regs::TX_PMD_REG, 0x0042);
        let mut hal = LmacHal::new(bus);

        assert_eq!(hal.poll_tx_slot_once(slot), TxPollStatus::Timeout);
        hal.bus_mut().set_reg(regs::TX_ERR_STATUS_REG, 0);
        hal.bus_mut().set_reg(regs::TX_DONE_STATUS_REG, done_mask);
        hal.bus_mut().set_reg(regs::TX_PMD_REG, 0x5053);
        assert_eq!(
            hal.poll_tx_slot_once(slot),
            TxPollStatus::Error(LmacError::TxAckFailed(5))
        );

        let err_diag = hal
            .take_last_tx_err_diag()
            .expect("TxAckFailed updates last_tx_err_diag");
        assert_eq!(err_diag[1], 0x5053);
        let fault = hal
            .take_last_tx_hw_fault_diag()
            .expect("TxAckFailed must not clobber last_tx_hw_fault_diag");
        assert_eq!(fault[0], err_mask);
        assert_eq!(fault[1], 0x0042);
        assert!(hal.take_last_tx_hw_fault_diag().is_none());

        hal.bus_mut().set_reg(regs::TX_DONE_STATUS_REG, 0);
        hal.bus_mut()
            .set_reg(regs::INT_STATUS_REG, regs::INT_TX_TIMEOUT);
        assert_eq!(hal.poll_tx_slot_once(slot), TxPollStatus::Timeout);
        let to_fault = hal
            .take_last_tx_hw_fault_diag()
            .expect("INT_TX_TIMEOUT records last_tx_hw_fault_diag");
        assert_ne!(to_fault[4] & regs::INT_TX_TIMEOUT, 0);
    }

    #[test]
    fn test_abort_and_drain_follows_lmac_disable_transmit_order_and_counter() {
        struct TraceBus {
            inner: MockWifiMmioBus,
            events: [(u32, u32); 8],
            event_len: usize,
            delays: [u32; 8],
            delay_len: usize,
        }
        impl TraceBus {
            fn new() -> Self {
                Self {
                    inner: MockWifiMmioBus::new(),
                    events: [(0, 0); 8],
                    event_len: 0,
                    delays: [0; 8],
                    delay_len: 0,
                }
            }
        }
        impl WifiMmioBus for TraceBus {
            fn read_reg(&self, addr: u32) -> u32 {
                self.inner.read_reg(addr)
            }
            fn write_reg(&mut self, addr: u32, val: u32) {
                if (addr == regs::MAC_INIT_REG_3C58
                    || addr == regs::tx_plcp0_trig_reg(regs::HwTxSlot::AcVo))
                    && self.event_len < self.events.len()
                {
                    self.events[self.event_len] = (addr, val);
                    self.event_len += 1;
                }
                self.inner.write_reg(addr, val);
            }
            fn mem_barrier(&mut self) {
                self.inner.mem_barrier();
            }
            fn delay_us(&mut self, us: u32) {
                if self.delay_len < self.delays.len() {
                    self.delays[self.delay_len] = us;
                    self.delay_len += 1;
                }
                self.inner.delay_us(us);
            }
        }

        let slot = regs::HwTxSlot::AcVo;
        let trig_reg = regs::tx_plcp0_trig_reg(slot);
        let init_3c58 = 0x0123_4567u32;
        let init_trig = regs::TX_PLCP0_TRIGGER_BITS | 0x000A_BCDE;

        // Case 1: valid slot stops cleanly without global reset fallback.
        let mut bus = TraceBus::new();
        bus.inner.set_reg(regs::MAC_INIT_REG_3C58, init_3c58);
        bus.inner.set_reg(trig_reg, init_trig);
        let mut hal = LmacHal::new(bus);
        assert!(hal.abort_and_drain_tx_slot(slot));
        assert_eq!(hal.tx_global_resets(), 0);
        assert_eq!(&hal.bus().delays[..hal.bus().delay_len], &[16]);
        assert_eq!(
            &hal.bus().events[..hal.bus().event_len],
            &[
                (
                    regs::MAC_INIT_REG_3C58,
                    (init_3c58 & !regs::MAC_INIT_3C58_CCA_MASK) | 0xC000_0000
                ),
                (trig_reg, init_trig & !regs::TX_PLCP0_VALID_BIT),
                (
                    regs::MAC_INIT_REG_3C58,
                    init_3c58 & !regs::MAC_INIT_3C58_CCA_MASK
                ),
                (trig_reg, init_trig & !regs::TX_PLCP0_TRIGGER_BITS),
            ]
        );

        // Case 2: invalid slot (bit 30 clear) still restores CCA mode 0 unconditionally.
        let mut bus_inv = TraceBus::new();
        bus_inv.inner.set_reg(regs::MAC_INIT_REG_3C58, init_3c58);
        bus_inv.inner.set_reg(trig_reg, 0x000A_BCDE);
        let mut hal_inv = LmacHal::new(bus_inv);
        assert!(hal_inv.abort_and_drain_tx_slot(slot));
        assert_eq!(hal_inv.tx_global_resets(), 0);
        assert_eq!(
            &hal_inv.bus().events[..hal_inv.bus().event_len],
            &[
                (
                    regs::MAC_INIT_REG_3C58,
                    (init_3c58 & !regs::MAC_INIT_3C58_CCA_MASK) | 0xC000_0000
                ),
                (trig_reg, 0x000A_BCDE),
                (
                    regs::MAC_INIT_REG_3C58,
                    init_3c58 & !regs::MAC_INIT_3C58_CCA_MASK
                ),
            ]
        );

        // Case 3: stuck TX_ACTIVE past MAX_TX_DRAIN_POLLS increments tx_global_resets.
        let mut bus_rst = MockWifiMmioBus::new();
        bus_rst.set_reg(regs::MAC_CLK_RST_REG, regs::MAC_CLK_RST_BIT_TX_ACTIVE);
        bus_rst.auto_clear_tx_active_on_abort_reset = true;
        bus_rst.set_reg(trig_reg, init_trig);
        let mut hal_rst = LmacHal::new(bus_rst);
        assert!(hal_rst.abort_and_drain_tx_slot(slot));
        assert_eq!(hal_rst.tx_global_resets(), 1);
    }

    #[test]
    fn test_reload_rx_dma_ring_restarts_rx_base_dscr_on_null_next_sentinel() {
        let mut ring = crate::dma_ring::WifiRxRing::<8, 1600>::new();
        // JUSTIFICATION: The test arms a real ring, and that call is `unsafe`.
        // SAFETY: Test-only ring that does not move after this call; no live
        // hardware RX DMA is active before drop.
        unsafe { ring.arm_ring() }.expect("arm_ring");

        let stride = core::mem::size_of::<crate::dma_ring::WifiRxDmaDesc>() as u32;
        let desc0_addr = ring.base_desc_addr();
        let desc1_addr = desc0_addr + stride;
        let desc7_addr = desc0_addr + 7 * stride;

        let mut bus = MockWifiMmioBus::new();
        bus.set_reg(regs::RX_NEXT_DSCR_REG, 0x3FF0_0000);
        bus.set_reg(regs::RX_LAST_DSCR_REG, desc7_addr);
        let mut hal = LmacHal::new(bus);

        // The tail holds an unread frame, so no free slot exists for a restart.
        ring.test_inject_hw_rx_frame(7, 32, &[0x08u8; 32]);
        hal.reload_rx_dma_ring(&ring);
        assert_eq!(
            hal.bus().reg(regs::RX_BASE_DSCR_REG),
            0,
            "Current null-terminated tail must not trigger spurious RX_BASE_DSCR_REG restart"
        );
        assert_eq!(
            hal.bus().rx_ctrl_reload_count,
            1,
            "Non-halted reload must pulse RX_CTRL_BIT_RELOAD once"
        );

        hal.bus_mut().set_reg(regs::RX_LAST_DSCR_REG, desc0_addr);
        hal.reload_rx_dma_ring(&ring);
        assert_eq!(
            hal.bus().reg(regs::RX_BASE_DSCR_REG),
            desc1_addr,
            "0x3FF0_0000 sentinel at former tail must restart RX_BASE_DSCR_REG at next linked descriptor"
        );
        assert_eq!(
            hal.bus().rx_ctrl_reload_count,
            3,
            "Halted-tail RX_BASE_DSCR_REG restart must pulse a follow-up RX_CTRL_BIT_RELOAD"
        );
    }

    #[test]
    fn test_reload_rx_dma_ring_holds_lock_uses_rx_last_dscr_and_guards_toctou() {
        use crate::hal::{ChipLmacHal, Esp32Chip};

        struct RaceProbeBus {
            inner: MockWifiMmioBus,
            all_ops_locked: core::cell::Cell<bool>,
            rx_last_reads: core::cell::Cell<usize>,
            flip_rx_next_to: Option<u32>,
            flip_rx_last_to: Option<u32>,
            override_rx_next: core::cell::Cell<Option<u32>>,
            override_rx_last: core::cell::Cell<Option<u32>>,
            flipped: core::cell::Cell<bool>,
        }

        impl RaceProbeBus {
            fn check_lock(&self) {
                if crate::phy_bridge::try_with_mmio_rmw_lock_isr(|| ()).is_some() {
                    self.all_ops_locked.set(false);
                }
            }
        }

        impl WifiMmioBus for RaceProbeBus {
            fn read_reg(&self, addr: u32) -> u32 {
                self.check_lock();
                if addr == Esp32Chip::REG_MAP.rx_next_dscr {
                    if let Some(v) = self.override_rx_next.get() {
                        return v;
                    }
                }
                if addr == Esp32Chip::REG_MAP.rx_last_dscr {
                    self.rx_last_reads.set(self.rx_last_reads.get() + 1);
                    let val = self
                        .override_rx_last
                        .get()
                        .unwrap_or_else(|| self.inner.read_reg(addr));
                    if !self.flipped.get() {
                        if let Some(next_val) = self.flip_rx_next_to {
                            self.override_rx_next.set(Some(next_val));
                            self.flipped.set(true);
                        } else if let Some(last_val) = self.flip_rx_last_to {
                            self.override_rx_last.set(Some(last_val));
                            self.flipped.set(true);
                        }
                    }
                    return val;
                }
                self.inner.read_reg(addr)
            }

            fn write_reg(&mut self, addr: u32, val: u32) {
                self.check_lock();
                self.inner.write_reg(addr, val);
            }

            fn delay_us(&mut self, us: u32) {
                self.inner.delay_us(us);
            }

            fn mem_barrier(&mut self) {
                self.inner.mem_barrier();
            }
        }

        let mut ring = crate::dma_ring::WifiRxRing::<8, 1600>::new();
        // JUSTIFICATION: The test arms a real ring, and that call is `unsafe`.
        // SAFETY: Test-only ring that does not move after this call; no live
        // hardware RX DMA is active before drop.
        unsafe { ring.arm_ring() }.expect("arm_ring");

        let stride = core::mem::size_of::<crate::dma_ring::WifiRxDmaDesc>() as u32;
        let desc0_addr = ring.base_desc_addr();
        let desc1_addr = desc0_addr + stride;
        let desc2_addr = desc0_addr + 2 * stride;

        // Scenario 1: `rx_next_dscr` leaves the halted sentinel after `rx_last_dscr` read.
        let mut inner = MockWifiMmioBus::new();
        inner.set_reg(Esp32Chip::REG_MAP.rx_next_dscr, 0x3FF0_0000);
        inner.set_reg(Esp32Chip::REG_MAP.rx_last_dscr, desc0_addr);
        let probe = RaceProbeBus {
            inner,
            all_ops_locked: core::cell::Cell::new(true),
            rx_last_reads: core::cell::Cell::new(0),
            flip_rx_next_to: Some(desc1_addr),
            flip_rx_last_to: None,
            override_rx_next: core::cell::Cell::new(None),
            override_rx_last: core::cell::Cell::new(None),
            flipped: core::cell::Cell::new(false),
        };
        let mut hal = LmacHal::new(probe);
        hal.reload_rx_dma_ring(&ring);

        assert!(
            hal.bus().all_ops_locked.get(),
            "All MMIO accesses in reload_rx_dma_ring must execute under MMIO_RMW_LOCK"
        );
        assert!(
            hal.bus().rx_last_reads.get() >= 1,
            "reload_rx_dma_ring must read C::REG_MAP.rx_last_dscr"
        );
        assert_eq!(
            hal.bus().inner.reg(Esp32Chip::REG_MAP.rx_base_dscr),
            0,
            "Must not overwrite rx_base_dscr when rx_next_dscr left 0x3FF0_0000 mid-check"
        );
        assert_eq!(hal.bus().inner.rx_ctrl_reload_count, 1);

        // Scenario 2: `rx_last_dscr` changes while `rx_next_dscr` stays at sentinel.
        let mut inner2 = MockWifiMmioBus::new();
        inner2.set_reg(Esp32Chip::REG_MAP.rx_next_dscr, 0x3FF0_0000);
        inner2.set_reg(Esp32Chip::REG_MAP.rx_last_dscr, desc0_addr);
        let probe2 = RaceProbeBus {
            inner: inner2,
            all_ops_locked: core::cell::Cell::new(true),
            rx_last_reads: core::cell::Cell::new(0),
            flip_rx_next_to: None,
            flip_rx_last_to: Some(desc2_addr),
            override_rx_next: core::cell::Cell::new(None),
            override_rx_last: core::cell::Cell::new(None),
            flipped: core::cell::Cell::new(false),
        };
        let mut hal2 = LmacHal::new(probe2);
        hal2.reload_rx_dma_ring(&ring);
        assert!(hal2.bus().all_ops_locked.get());
        assert_eq!(
            hal2.bus().inner.reg(Esp32Chip::REG_MAP.rx_base_dscr),
            0,
            "Must not overwrite rx_base_dscr when rx_last_dscr changed mid-check"
        );
        assert_eq!(hal2.bus().inner.rx_ctrl_reload_count, 1);
    }

    #[test]
    fn test_init_mac_clears_hal_mac_init_bit11_and_deinit_gates_17ff() {
        let mut bus = MockWifiMmioBus::new();
        bus.set_reg(regs::MAC_CLK_RST_REG, 0x0000_1FFF);
        bus.set_reg(regs::MAC_INIT_REG_3D24, 1);
        let mut hal = LmacHal::new(bus);

        assert_eq!(
            hal.init_mac([0x02, 0x11, 0x22, 0x33, 0x44, 0x55], 0x3FFE_0000),
            Ok(())
        );
        assert_eq!(
            hal.bus().reg(regs::MAC_CLK_RST_REG) & 0x0000_1FFF,
            0,
            "init_mac must clear bit 11 (0x0800) from libpp.a::hal_mac_init as well as 0x17FF"
        );

        hal.deinit_mac();
        assert_eq!(
            hal.bus().reg(regs::MAC_CLK_RST_REG) & regs::MAC_CLK_RST_MASK_UNGATE,
            regs::MAC_CLK_RST_MASK_UNGATE
        );
    }

    #[test]
    fn test_send_raw_80211_frame_gates_mac_clocks_on_tx_drain_failed() {
        let mut bus = MockWifiMmioBus::new();
        bus.set_reg(regs::MAC_CLK_RST_REG, regs::MAC_CLK_RST_BIT_TX_ACTIVE);
        let mut hal = LmacHal::new(bus);
        let mut slot = WifiTxSlot::<1600>::new();

        let mut frame = [0u8; 64];
        let len = build_espnow_action_frame(
            &mut frame,
            [0xFF; 6],
            [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            b"ping",
            7,
        )
        .expect("espnow frame");

        let res =
            hal.send_raw_80211_frame(&mut slot, &frame[..len], WifiPhyRate::Rate6m, false, 1000);
        assert_eq!(res, Err(LmacError::TxDrainFailed));
        assert!(!slot.is_in_flight());
        assert_eq!(
            hal.bus().reg(regs::MAC_CLK_RST_REG) & regs::MAC_CLK_RST_MASK_UNGATE,
            regs::MAC_CLK_RST_MASK_UNGATE,
            "send_raw_80211_frame must gate MAC clocks via deinit_mac() on TxDrainFailed"
        );
    }

    #[test]
    fn test_set_sniffer_mode_rmw_preserves_unrelated_bits() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        let reg_map = <crate::hal::Esp32Chip as crate::hal::ChipLmacHal>::REG_MAP;
        let mut bus = MockWifiMmioBus::new();
        let unrelated_sniffer = 0x0080_0000;
        let unrelated_pol = 0x0000_00F0;
        let unrelated_int = 0x0000_0003;
        bus.set_reg(
            reg_map.rx_sniffer_ctrl,
            unrelated_sniffer | regs::SNIFFER_CTRL_CLEAR_MASK,
        );
        bus.set_reg(reg_map.rx_policy_base, unrelated_pol);
        bus.set_reg(reg_map.int_enable, unrelated_int);
        bus.set_reg(regs::MAC_RX_REG_3104, 0x0000_0100);
        bus.set_reg(regs::MAC_RX_REG_30F8, 0x0000_0200);
        bus.set_reg(regs::MAC_RX_REG_30FC, 0x0000_0400);

        let mut hal = LmacHal::new(bus);
        hal.set_sniffer_mode(true, true, 0x000C);

        assert_eq!(
            hal.bus().reg(reg_map.rx_sniffer_ctrl),
            unrelated_sniffer | regs::SNIFFER_CTRL_ENABLE_BIT | regs::SNIFFER_CTRL_SET_MASK
        );
        assert_eq!(
            hal.bus().reg(reg_map.rx_policy_base),
            unrelated_pol | regs::RX_POLICY_PROMISC_BYPASS
        );
        assert_eq!(
            hal.bus().reg(reg_map.int_enable),
            unrelated_int | regs::SNIFFER_FCS_ERR_ENABLE_BIT
        );
        assert_eq!(hal.bus().reg(regs::MAC_RX_REG_3104), 0x0000_010C);
        assert_eq!(hal.bus().reg(regs::MAC_RX_REG_30F8), 0x0000_020C);
        assert_eq!(hal.bus().reg(regs::MAC_RX_REG_30FC), 0x0000_040C);

        hal.set_sniffer_mode(false, false, 0x000C);
        assert_eq!(hal.bus().reg(reg_map.int_enable), unrelated_int);
        assert_eq!(hal.bus().reg(regs::MAC_RX_REG_3104), 0x0000_0100);
        assert_eq!(hal.bus().reg(regs::MAC_RX_REG_30F8), 0x0500_0200);
        assert_eq!(hal.bus().reg(regs::MAC_RX_REG_30FC), 0x0500_0400);
    }

    #[cfg(feature = "csi-ftm")]
    #[test]
    fn test_set_csi_enabled_and_latch_ftm_timestamp_ps_rmw() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        let reg_map = <crate::hal::Esp32Chip as crate::hal::ChipLmacHal>::REG_MAP;
        let mut bus = MockWifiMmioBus::new();
        bus.set_reg(regs::MAC_RX_REG_309C, 0x0000_0055);
        bus.set_reg(regs::MAC_RX_REG_30F8, 0x0000_00AA);
        bus.set_reg(regs::MAC_RX_REG_30FC, 0x0000_00CC);
        bus.set_reg(reg_map.tsf_ctrl, 0x0000_0001);
        bus.set_reg(reg_map.tsf_lo, 42);
        bus.set_reg(reg_map.tsf_hi, 0);

        let mut hal = LmacHal::new(bus);
        hal.set_csi_enabled(true, true);
        assert_eq!(
            hal.bus().reg(regs::MAC_RX_REG_309C),
            0x0000_0055 | regs::MAC_RX_CSI_ENABLE_BIT
        );
        assert_eq!(
            hal.bus().reg(regs::MAC_RX_REG_30F8),
            0x0000_00AA | regs::MAC_RX_CSI_DUMP_ACK_BIT
        );
        assert_eq!(
            hal.bus().reg(regs::MAC_RX_REG_30FC),
            0x0000_00CC | regs::MAC_RX_CSI_DUMP_ACK_BIT
        );

        let ts_ps = hal.latch_ftm_timestamp_ps();
        assert_eq!(ts_ps, 42_000_000);
        assert_eq!(
            hal.bus().reg(reg_map.tsf_ctrl),
            0x0000_0001 | regs::TSF_CTRL_LATCH_STA
        );
    }

    #[test]
    fn test_submit_ampdu_chain_slot_validation_and_htsig_regs() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        let mut mock = MockWifiMmioBus::new();
        mock.auto_tx_done = true;
        let mut hal = LmacHal::new(mock);

        // Non-HT rates must be rejected.
        assert_eq!(
            hal.submit_ampdu_chain_slot(
                regs::HwTxSlot::AcVo,
                0x3FFE_1000,
                1400,
                11_264,
                WifiPhyRate::Rate54m,
                200,
                TxCrypto::None,
                VifId::Sta,
            ),
            Err(LmacError::InvalidParam)
        );
        // `first_mpdu_len` must be in 1..=1600.
        assert_eq!(
            hal.submit_ampdu_chain_slot(
                regs::HwTxSlot::AcVo,
                0x3FFE_1000,
                0,
                2000,
                WifiPhyRate::Mcs7Lgi,
                200,
                TxCrypto::None,
                VifId::Sta,
            ),
            Err(LmacError::InvalidPayloadLength)
        );
        assert_eq!(
            hal.submit_ampdu_chain_slot(
                regs::HwTxSlot::AcVo,
                0x3FFE_1000,
                1601,
                4096,
                WifiPhyRate::Mcs7Lgi,
                200,
                TxCrypto::None,
                VifId::Sta,
            ),
            Err(LmacError::InvalidPayloadLength)
        );
        // `total_ampdu_len` must be strictly greater than `first_mpdu_len + 4` and <= u16::MAX.
        for bad_total in [0usize, 1404usize, 0x1_0000usize] {
            assert_eq!(
                hal.submit_ampdu_chain_slot(
                    regs::HwTxSlot::AcVo,
                    0x3FFE_1000,
                    1400,
                    bad_total,
                    WifiPhyRate::Mcs7Lgi,
                    200,
                    TxCrypto::None,
                    VifId::Sta,
                ),
                Err(LmacError::InvalidPayloadLength),
                "bad total_ampdu_len={bad_total}"
            );
        }

        // Valid 8-subframe chain (> 4095 B, <= 12800 B) writes first_psdu_len to PLCP1 and
        // total_ampdu_len + TX_HTSIG2_AMPDU_CHAIN_CTRL to HT-SIG1/HT-SIG2.
        let first_mpdu_len = 1400usize;
        let first_psdu_len = (first_mpdu_len + 4) as u32;
        let total_ampdu_len = 11_264usize;
        hal.submit_ampdu_chain_slot(
            regs::HwTxSlot::AcVo,
            0x3FFE_1000,
            first_mpdu_len,
            total_ampdu_len,
            WifiPhyRate::Mcs7Lgi,
            1500,
            TxCrypto::None,
            VifId::Sta,
        )
        .expect("8-subframe chained A-MPDU submit");

        let plcp1 = hal.bus().read_reg(regs::tx_plcp1_reg(regs::HwTxSlot::AcVo));
        assert_eq!(plcp1 & regs::TX_PLCP1_LEN_MASK, first_psdu_len);

        let htsig1 = hal
            .bus()
            .read_reg(regs::tx_htsig1_reg(regs::HwTxSlot::AcVo));
        assert_eq!(
            htsig1,
            regs::TX_HTSIG1_FIXED
                | regs::TX_HTSIG1_AGGREGATION
                | ((total_ampdu_len as u32) << 8)
                | u32::from(WifiPhyRate::Mcs7Lgi.hw_code() & 0x07)
        );

        let htsig2 = hal
            .bus()
            .read_reg(regs::tx_htsig2_reg(regs::HwTxSlot::AcVo));
        assert_eq!(htsig2, first_psdu_len | regs::TX_HTSIG2_AMPDU_CHAIN_CTRL);
        assert_ne!(
            hal.bus().last_tx_plcp0_triggered & regs::TX_PLCP0_WAIT_BA,
            0
        );
    }

    #[test]
    fn test_access_parameters_select_edca_and_rts() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        let slot = regs::HwTxSlot::AcVo;
        let be = regs::EdcaParams::for_slot(regs::HwTxSlot::AcBe);
        for (access, aifsn, cw, rts) in [
            (None, 2, 3, 0),
            (
                Some(TxAccess {
                    edca: be,
                    rts: false,
                }),
                3,
                15,
                0,
            ),
            (
                Some(TxAccess {
                    edca: regs::EdcaParams { cw_min: 127, ..be },
                    rts: true,
                }),
                3,
                127,
                regs::TX_PLCP0_RTS,
            ),
        ] {
            let mut mock = MockWifiMmioBus::new();
            mock.auto_tx_done = true;
            mock.stuck_rng = Some(0xFFFF_FFFF);
            let mut hal = LmacHal::new(mock);
            hal.submit_ampdu_chain_slot_with_access(
                slot,
                0x3FFE_1000,
                1400,
                11_264,
                WifiPhyRate::Mcs7Lgi,
                48,
                TxCrypto::None,
                VifId::Sta,
                access,
            )
            .expect("submit");
            let edca = hal.bus().reg(regs::TX_TIMEOUT_EDCA_REG);
            assert_eq!((edca >> 24) & 0x0F, aifsn);
            assert_eq!((edca >> 12) & 0x03FF, cw);
            let plcp0 = hal.bus().last_tx_plcp0_triggered;
            assert_eq!(plcp0 & regs::TX_PLCP0_RTS, rts);
            assert_ne!(plcp0 & regs::TX_PLCP0_WAIT_BA, 0);
        }
    }

    #[test]
    fn test_submit_tx_slot_busy_guard_and_shared_timeout_preservation() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        let mut mock = MockWifiMmioBus::new();
        mock.set_reg(
            regs::tx_plcp0_trig_reg(regs::HwTxSlot::AcVo),
            0x000E_1000 | regs::TX_PLCP0_TRIGGER_BITS,
        );
        mock.set_reg(regs::tx_plcp1_reg(regs::HwTxSlot::AcVo), 0xDEAD_BEEF);
        mock.set_reg(regs::INT_STATUS_REG, regs::INT_TX_TIMEOUT);
        let mut hal = LmacHal::new(mock);

        // Armed slot must reject overwrite with TxBusy and leave slot registers intact.
        assert_eq!(
            hal.submit_tx_slot(
                regs::HwTxSlot::AcVo,
                0x3FFE_2000,
                64,
                WifiPhyRate::Mcs7Lgi,
                40,
                true,
                TxCrypto::None,
                VifId::Sta,
            ),
            Err(LmacError::TxBusy)
        );
        assert_eq!(
            hal.bus().reg(regs::tx_plcp1_reg(regs::HwTxSlot::AcVo)),
            0xDEAD_BEEF
        );

        // Submitting on another slot while AcVo is armed must preserve shared INT_TX_TIMEOUT.
        hal.submit_tx_slot(
            regs::HwTxSlot::AcBe,
            0x3FFE_2000,
            64,
            WifiPhyRate::Rate24m,
            40,
            true,
            TxCrypto::None,
            VifId::Sta,
        )
        .expect("AcBe submit while AcVo armed");
        assert_ne!(
            hal.bus().reg(regs::INT_STATUS_REG) & regs::INT_TX_TIMEOUT,
            0
        );

        // Once AcVo is cleared, submitting on AcBk clears stale INT_TX_TIMEOUT.
        hal.bus_mut()
            .set_reg(regs::tx_plcp0_trig_reg(regs::HwTxSlot::AcVo), 0);
        hal.bus_mut()
            .set_reg(regs::tx_plcp0_trig_reg(regs::HwTxSlot::AcBe), 0);
        hal.submit_tx_slot(
            regs::HwTxSlot::AcBk,
            0x3FFE_3000,
            64,
            WifiPhyRate::Rate24m,
            40,
            true,
            TxCrypto::None,
            VifId::Sta,
        )
        .expect("AcBk submit with no other slot armed");
        assert_eq!(
            hal.bus().reg(regs::INT_STATUS_REG) & regs::INT_TX_TIMEOUT,
            0
        );
    }

    #[test]
    fn test_abort_and_drain_tx_slots_non_classic_and_global_reset_clears_all() {
        let _guard = crate::phy_bridge::test_sync::lock_host_phy();

        // Non-classic chip must return false without mutating trigger registers.
        let c3_trig = <crate::hal::Esp32C3Chip as crate::hal::ChipLmacHal>::REG_MAP
            .tx_plcp0_trig_slots[regs::HwTxSlot::AcVo.index()];
        let mut c3_bus = MockWifiMmioBus::new();
        c3_bus.set_reg(c3_trig, regs::TX_PLCP0_TRIGGER_BITS);
        let mut c3_hal: LmacHal<crate::hal::Esp32C3Chip, MockWifiMmioBus> =
            LmacHal::new_for_chip(c3_bus);
        assert!(!c3_hal.abort_and_drain_tx_slot(regs::HwTxSlot::AcVo));
        assert_eq!(c3_hal.bus().reg(c3_trig), regs::TX_PLCP0_TRIGGER_BITS);

        // Escalating a single slot abort to global reset clears triggers and latches for ALL slots.
        let mut bus = MockWifiMmioBus::new();
        bus.set_reg(regs::MAC_CLK_RST_REG, regs::MAC_CLK_RST_BIT_TX_ACTIVE);
        bus.auto_clear_tx_active_on_abort_reset = true;
        bus.set_reg(
            regs::tx_plcp0_trig_reg(regs::HwTxSlot::AcVo),
            regs::TX_PLCP0_TRIGGER_BITS,
        );
        bus.set_reg(
            regs::tx_plcp0_trig_reg(regs::HwTxSlot::AcBe),
            regs::TX_PLCP0_TRIGGER_BITS,
        );
        bus.set_reg(
            regs::TX_DONE_STATUS_REG,
            regs::tx_done_slot_mask(regs::HwTxSlot::AcBe),
        );
        bus.set_reg(
            regs::TX_ERR_STATUS_REG,
            regs::tx_err_slot_mask(regs::HwTxSlot::AcBe),
        );
        let mut hal = LmacHal::new(bus);
        assert!(hal.abort_and_drain_tx_slot(regs::HwTxSlot::AcVo));
        assert_eq!(
            hal.bus().reg(regs::tx_plcp0_trig_reg(regs::HwTxSlot::AcBe))
                & regs::TX_PLCP0_TRIGGER_BITS,
            0
        );
        assert_eq!(
            hal.bus().reg(regs::TX_DONE_STATUS_REG) & regs::tx_done_slot_mask(regs::HwTxSlot::AcBe),
            0
        );
        assert_eq!(
            hal.bus().reg(regs::TX_ERR_STATUS_REG) & regs::tx_err_slot_mask(regs::HwTxSlot::AcBe),
            0
        );

        // Delayed post-reset TX_ACTIVE release succeeds within the bounded post-reset poll loop.
        struct DelayedResetBus {
            inner: MockWifiMmioBus,
            reset_released: bool,
            post_reset_reads: core::cell::Cell<u32>,
        }

        impl WifiMmioBus for DelayedResetBus {
            fn read_reg(&self, addr: u32) -> u32 {
                if addr == regs::MAC_CLK_RST_REG && self.reset_released {
                    let n = self.post_reset_reads.get() + 1;
                    self.post_reset_reads.set(n);
                    return if n < 3 {
                        regs::MAC_CLK_RST_BIT_TX_ACTIVE
                    } else {
                        0
                    };
                }
                self.inner.read_reg(addr)
            }

            fn write_reg(&mut self, addr: u32, val: u32) {
                if addr == regs::MAC_INIT_REG_3C58 && (val & 0x0003_0000) == 0 {
                    self.reset_released = true;
                }
                self.inner.write_reg(addr, val);
            }

            fn delay_us(&mut self, us: u32) {
                self.inner.delay_us(us);
            }

            fn mem_barrier(&mut self) {
                self.inner.mem_barrier();
            }
        }

        let mut delayed_inner = MockWifiMmioBus::new();
        delayed_inner.set_reg(regs::MAC_CLK_RST_REG, regs::MAC_CLK_RST_BIT_TX_ACTIVE);
        let mut delayed_hal = LmacHal::new(DelayedResetBus {
            inner: delayed_inner,
            reset_released: false,
            post_reset_reads: core::cell::Cell::new(0),
        });
        assert!(delayed_hal.abort_and_drain_tx_slot(regs::HwTxSlot::AcVo));
        assert_eq!(delayed_hal.bus().post_reset_reads.get(), 3);
    }

    #[test]
    fn test_read_mac_stats_reads_each_counter_and_writes_nothing() {
        let mut bus = MockWifiMmioBus::new();
        for (value, reg) in (100..).zip(regs::MAC_STATS_REGS) {
            bus.write_reg(reg, value);
        }
        let hal = LmacHal::new(bus);
        assert_eq!(
            hal.read_mac_stats(),
            core::array::from_fn(|i| 100 + i as u32)
        );
        assert_eq!(hal.read_mac_stats(), hal.read_mac_stats());
    }

    #[test]
    fn test_read_tx_blockack_retries_torn_snapshot() {
        use core::cell::Cell;

        struct TornBaBus {
            reads: Cell<usize>,
        }

        impl WifiMmioBus for TornBaBus {
            fn read_reg(&self, addr: u32) -> u32 {
                let n = self.reads.get();
                self.reads.set(n + 1);
                // First snapshot (reads 0..=2) is torn; reads 3..=8 return stable second snapshot.
                let tid_ssn_reg = regs::tx_ba_tid_ssn_reg(regs::HwTxSlot::AcVo);
                let bm_lo_reg = regs::tx_ba_bitmap_lo_reg(regs::HwTxSlot::AcVo);
                let bm_hi_reg = regs::tx_ba_bitmap_hi_reg(regs::HwTxSlot::AcVo);
                if n < 3 {
                    if addr == tid_ssn_reg {
                        0x0000_1010
                    } else if addr == bm_lo_reg {
                        0x0000_000F
                    } else if addr == bm_hi_reg {
                        0xAAAA_0000
                    } else {
                        0
                    }
                } else if addr == tid_ssn_reg {
                    0x0000_3042
                } else if addr == bm_lo_reg {
                    0x1234_5678
                } else if addr == bm_hi_reg {
                    0x9ABC_DEF0
                } else {
                    0
                }
            }

            fn write_reg(&mut self, _addr: u32, _val: u32) {}
            fn delay_us(&mut self, _us: u32) {}
            fn mem_barrier(&mut self) {}
        }

        let hal = LmacHal::new(TornBaBus {
            reads: Cell::new(0),
        });
        let ba = hal.read_tx_blockack(regs::HwTxSlot::AcVo);
        assert_eq!(ba, (0x3, 0x042, 0x1234_5678, 0x9ABC_DEF0));
        assert_eq!(hal.bus().reads.get(), 9);
    }

    #[test]
    fn test_abort_and_drain_clean_after_300_polls_without_global_reset() {
        struct DelayedDrainBus {
            inner: MockWifiMmioBus,
            clk_reads: core::cell::Cell<u32>,
            saw_reset_pulse: bool,
        }

        impl WifiMmioBus for DelayedDrainBus {
            fn read_reg(&self, addr: u32) -> u32 {
                if addr == regs::MAC_CLK_RST_REG {
                    let n = self.clk_reads.get() + 1;
                    self.clk_reads.set(n);
                    return if n <= 300 {
                        regs::MAC_CLK_RST_BIT_TX_ACTIVE
                    } else {
                        0
                    };
                }
                self.inner.read_reg(addr)
            }

            fn write_reg(&mut self, addr: u32, val: u32) {
                if addr == regs::MAC_INIT_REG_3C58 && (val & 0x0003_0000) == (2 << 16) {
                    self.saw_reset_pulse = true;
                }
                self.inner.write_reg(addr, val);
            }

            fn delay_us(&mut self, us: u32) {
                self.inner.delay_us(us);
            }

            fn mem_barrier(&mut self) {
                self.inner.mem_barrier();
            }
        }

        let mut hal = LmacHal::new(DelayedDrainBus {
            inner: MockWifiMmioBus::new(),
            clk_reads: core::cell::Cell::new(0),
            saw_reset_pulse: false,
        });
        assert!(hal.abort_and_drain_tx_slot(regs::HwTxSlot::AcVo));
        assert_eq!(hal.tx_global_resets(), 0);
        assert!(!hal.bus().saw_reset_pulse);
        assert_eq!(hal.bus().clk_reads.get(), 301);
        assert_eq!(hal.bus().inner.delay_us_total, 16 + 300);
    }

    #[test]
    fn test_post_reset_drain_succeeds_after_50_polls_without_drain_failed() {
        struct DelayedPostResetBus {
            inner: MockWifiMmioBus,
            saw_reset_assert: bool,
            reset_released: bool,
            post_reset_reads: core::cell::Cell<u32>,
        }

        impl WifiMmioBus for DelayedPostResetBus {
            fn read_reg(&self, addr: u32) -> u32 {
                if addr == regs::MAC_CLK_RST_REG && self.reset_released {
                    let n = self.post_reset_reads.get() + 1;
                    self.post_reset_reads.set(n);
                    return if n <= 50 {
                        regs::MAC_CLK_RST_BIT_TX_ACTIVE
                    } else {
                        0
                    };
                }
                self.inner.read_reg(addr)
            }

            fn write_reg(&mut self, addr: u32, val: u32) {
                if addr == regs::MAC_INIT_REG_3C58 {
                    if (val & 0x0003_0000) == (2 << 16) {
                        self.saw_reset_assert = true;
                    } else if self.saw_reset_assert && (val & 0x0003_0000) == 0 {
                        self.reset_released = true;
                    }
                }
                self.inner.write_reg(addr, val);
            }

            fn delay_us(&mut self, us: u32) {
                self.inner.delay_us(us);
            }

            fn mem_barrier(&mut self) {
                self.inner.mem_barrier();
            }
        }

        let mut inner = MockWifiMmioBus::new();
        inner.set_reg(regs::MAC_CLK_RST_REG, regs::MAC_CLK_RST_BIT_TX_ACTIVE);
        let mut hal = LmacHal::new(DelayedPostResetBus {
            inner,
            saw_reset_assert: false,
            reset_released: false,
            post_reset_reads: core::cell::Cell::new(0),
        });
        let res = hal.submit_and_poll_tx(
            0x3FFE_1000,
            &[0u8; 128],
            WifiPhyRate::Rate1mL,
            40,
            false,
            10,
        );
        assert_eq!(res, Err(LmacError::TxTimeout));
        assert_eq!(hal.tx_global_resets(), 1);
        assert_eq!(hal.bus().post_reset_reads.get(), 51);
    }

    #[test]
    fn test_deinit_mac_polls_tx_active_after_reset_before_gating() {
        struct DeinitResetOrderBus {
            inner: MockWifiMmioBus,
            saw_reset_assert: bool,
            reset_released: bool,
            post_reset_reads: core::cell::Cell<u32>,
            post_reset_zero_before_gate: core::cell::Cell<bool>,
            gated_after_release: bool,
        }

        impl WifiMmioBus for DeinitResetOrderBus {
            fn read_reg(&self, addr: u32) -> u32 {
                if addr == regs::MAC_CLK_RST_REG
                    && self.reset_released
                    && !self.post_reset_zero_before_gate.get()
                {
                    let n = self.post_reset_reads.get() + 1;
                    self.post_reset_reads.set(n);
                    if n <= 5 {
                        return regs::MAC_CLK_RST_BIT_TX_ACTIVE;
                    }
                    self.post_reset_zero_before_gate.set(true);
                    return 0;
                }
                self.inner.read_reg(addr)
            }

            fn write_reg(&mut self, addr: u32, val: u32) {
                if addr == regs::MAC_INIT_REG_3C58 {
                    if (val & 0x0003_0000) == (2 << 16) {
                        self.saw_reset_assert = true;
                    } else if self.saw_reset_assert && (val & 0x0003_0000) == 0 {
                        self.reset_released = true;
                    }
                } else if addr == regs::MAC_CTRL_REG_3C04
                    && (val & regs::MAC_CTRL_TRANSCEIVER_DISABLE_MASK) != 0
                {
                    assert!(
                        self.post_reset_zero_before_gate.get(),
                        "transceiver disabled before post-reset TX_ACTIVE cleared"
                    );
                } else if addr == regs::MAC_CLK_RST_REG
                    && (val & regs::MAC_CLK_RST_MASK_UNGATE) == regs::MAC_CLK_RST_MASK_UNGATE
                {
                    assert!(
                        self.post_reset_zero_before_gate.get(),
                        "MAC clocks gated before post-reset TX_ACTIVE cleared"
                    );
                    self.gated_after_release = true;
                }
                self.inner.write_reg(addr, val);
            }

            fn delay_us(&mut self, us: u32) {
                self.inner.delay_us(us);
            }

            fn mem_barrier(&mut self) {
                self.inner.mem_barrier();
            }
        }

        let mut inner = MockWifiMmioBus::new();
        inner.set_reg(regs::MAC_CLK_RST_REG, regs::MAC_CLK_RST_BIT_TX_ACTIVE);
        let mut hal = LmacHal::new(DeinitResetOrderBus {
            inner,
            saw_reset_assert: false,
            reset_released: false,
            post_reset_reads: core::cell::Cell::new(0),
            post_reset_zero_before_gate: core::cell::Cell::new(false),
            gated_after_release: false,
        });
        hal.deinit_mac();
        assert!(hal.bus().saw_reset_assert);
        assert!(hal.bus().reset_released);
        assert_eq!(hal.bus().post_reset_reads.get(), 6);
        assert!(hal.bus().gated_after_release);
    }

    #[test]
    fn quiesce_spi0_during_ht_burst_checks_hw_regs_and_irq_latch() {
        struct CountingBus {
            inner: MockWifiMmioBus,
            reads: core::cell::Cell<u32>,
        }

        impl WifiMmioBus for CountingBus {
            fn read_reg(&self, addr: u32) -> u32 {
                self.reads.set(self.reads.get().saturating_add(1));
                self.inner.read_reg(addr)
            }

            fn write_reg(&mut self, addr: u32, val: u32) {
                self.inner.write_reg(addr, val);
            }

            fn delay_us(&mut self, us: u32) {
                self.inner.delay_us(us);
            }

            fn mem_barrier(&mut self) {
                self.inner.mem_barrier();
            }
        }

        let _guard = crate::phy_bridge::test_sync::lock_host_phy();
        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_slot_done(regs::HwTxSlot::AcVo);
        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_timeout();

        let mut hal = LmacHal::new(CountingBus {
            inner: MockWifiMmioBus::new(),
            reads: core::cell::Cell::new(0),
        });

        // Zero wait budget or CPU MHz short-circuits immediately with zero bus reads.
        assert!(hal.quiesce_spi0_during_ht_burst(regs::HwTxSlot::AcVo, 0, 240));
        assert!(hal.quiesce_spi0_during_ht_burst(regs::HwTxSlot::AcVo, 2_350, 0));
        assert_eq!(hal.bus().reads.get(), 0);

        // All status sources zero -> times out and returns false.
        assert!(!hal.quiesce_spi0_during_ht_burst(regs::HwTxSlot::AcVo, 2_350, 240));
        assert!(hal.bus().reads.get() > 2);

        // Unrelated slot bits must not satisfy AcVo.
        hal.bus_mut().inner.set_reg(
            regs::TX_DONE_STATUS_REG,
            regs::tx_done_slot_mask(regs::HwTxSlot::AcBe),
        );
        hal.bus_mut().inner.set_reg(
            regs::TX_ERR_STATUS_REG,
            regs::tx_timeout_slot_mask(regs::HwTxSlot::AcBe)
                | regs::tx_coll_slot_mask(regs::HwTxSlot::AcBe),
        );
        assert!(!hal.quiesce_spi0_during_ht_burst(regs::HwTxSlot::AcVo, 2_350, 240));
        hal.bus_mut().inner.set_reg(regs::TX_DONE_STATUS_REG, 0);
        hal.bus_mut().inner.set_reg(regs::TX_ERR_STATUS_REG, 0);

        // TX_DONE_STATUS_REG slot bit -> immediate true on first poll.
        hal.bus().reads.set(0);
        hal.bus_mut().inner.set_reg(
            regs::TX_DONE_STATUS_REG,
            regs::tx_done_slot_mask(regs::HwTxSlot::AcVo),
        );
        assert!(hal.quiesce_spi0_during_ht_burst(regs::HwTxSlot::AcVo, 2_350, 240));
        assert_eq!(hal.bus().reads.get(), 1);
        hal.bus_mut().inner.set_reg(regs::TX_DONE_STATUS_REG, 0);

        // TX_ERR_STATUS_REG timeout bit -> immediate true on first poll.
        hal.bus().reads.set(0);
        hal.bus_mut().inner.set_reg(
            regs::TX_ERR_STATUS_REG,
            regs::tx_timeout_slot_mask(regs::HwTxSlot::AcVo),
        );
        assert!(hal.quiesce_spi0_during_ht_burst(regs::HwTxSlot::AcVo, 2_350, 240));
        assert_eq!(hal.bus().reads.get(), 2);

        // TX_ERR_STATUS_REG collision bit -> immediate true on first poll.
        hal.bus().reads.set(0);
        hal.bus_mut().inner.set_reg(
            regs::TX_ERR_STATUS_REG,
            regs::tx_coll_slot_mask(regs::HwTxSlot::AcVo),
        );
        assert!(hal.quiesce_spi0_during_ht_burst(regs::HwTxSlot::AcVo, 2_350, 240));
        assert_eq!(hal.bus().reads.get(), 2);
        hal.bus_mut().inner.set_reg(regs::TX_ERR_STATUS_REG, 0);

        // WIFI_IRQ_NOTIFY slot-done latch -> immediate true on first poll.
        hal.bus().reads.set(0);
        crate::irq::WIFI_IRQ_NOTIFY.latch_tx_slot_done(regs::HwTxSlot::AcVo, 0);
        assert!(hal.quiesce_spi0_during_ht_burst(regs::HwTxSlot::AcVo, 2_350, 240));
        assert_eq!(hal.bus().reads.get(), 2);
        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_slot_done(regs::HwTxSlot::AcVo);

        // WIFI_IRQ_NOTIFY global timeout latch -> immediate true on first poll.
        hal.bus().reads.set(0);
        crate::irq::WIFI_IRQ_NOTIFY.latch_tx_timeout();
        assert!(hal.quiesce_spi0_during_ht_burst(regs::HwTxSlot::AcVo, 2_350, 240));
        assert_eq!(hal.bus().reads.get(), 2);
        let _ = crate::irq::WIFI_IRQ_NOTIFY.take_tx_timeout();
    }
}
