//! Multi-silicon Hardware Abstraction Layer (HAL) for Espressif Wi-Fi LMACs.
//!
//! Defines the sealed [`ChipLmacHal`] trait and [`ChipRegOffsets`] table so
//! [`LmacHal`](crate::lmac_mmio::LmacHal) and
//! [`WifiController`](crate::controller::WifiController) parameterize over
//! silicon targets (`Esp32Chip`, and future S2/S3/C2/C3/C6 backends) with
//! zero runtime dispatch overhead.

use core::ops::RangeInclusive;

use crate::lmac_mmio::WifiMmioBus;

pub mod esp32;
pub mod esp32c2;
pub mod esp32c3;
pub mod esp32c6;
pub mod esp32s2;
pub mod esp32s3;

pub use esp32::Esp32Chip;
pub use esp32c2::Esp32C2Chip;
pub use esp32c3::Esp32C3Chip;
pub use esp32c6::Esp32C6Chip;
pub use esp32s2::Esp32S2Chip;
pub use esp32s3::Esp32S3Chip;

// Enforce mutually exclusive chip features on bare-metal (`target_os = "none"`)
// while allowing `--all-features` host test builds to compile all 6 backends.
#[cfg(all(
    target_os = "none",
    any(
        all(
            feature = "esp32",
            any(
                feature = "esp32s2",
                feature = "esp32s3",
                feature = "esp32c2",
                feature = "esp32c3",
                feature = "esp32c6"
            )
        ),
        all(
            feature = "esp32s2",
            any(
                feature = "esp32s3",
                feature = "esp32c2",
                feature = "esp32c3",
                feature = "esp32c6"
            )
        ),
        all(
            feature = "esp32s3",
            any(feature = "esp32c2", feature = "esp32c3", feature = "esp32c6")
        ),
        all(feature = "esp32c2", any(feature = "esp32c3", feature = "esp32c6")),
        all(feature = "esp32c3", feature = "esp32c6"),
    )
))]
compile_error!("Select at most one silicon chip feature (`esp32`, `esp32s2`, `esp32s3`, `esp32c2`, `esp32c3`, `esp32c6`) when building for target_os = \"none\".");

#[cfg(all(
    target_os = "none",
    not(any(
        feature = "esp32",
        feature = "esp32s2",
        feature = "esp32s3",
        feature = "esp32c2",
        feature = "esp32c3",
        feature = "esp32c6",
    ))
))]
compile_error!("Enable one silicon chip feature (`esp32`, `esp32s2`, `esp32s3`, `esp32c2`, `esp32c3`, `esp32c6`) when building for target_os = \"none\".");

/// Issues an architecture-appropriate RISC-V `fence iorw, iorw` + atomic barrier.
#[inline]
pub(crate) fn riscv_memory_fence() {
    #[cfg(target_arch = "riscv32")]
    {
        // JUSTIFICATION: RISC-V I/O and DMA ordering requires `fence iorw, iorw`.
        // SAFETY: `fence` only orders memory/MMIO operations and has no operands.
        unsafe {
            core::arch::asm!("fence iorw, iorw", options(nostack, preserves_flags));
        }
    }
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
}

/// Converts a 52-bit RISC-V `SYSTIMER` unit0 `(hi, lo)` pair into microseconds.
#[cfg(any(target_arch = "riscv32", test))]
#[inline]
#[must_use]
pub(crate) const fn systimer_ticks_to_us(hi: u32, lo: u32, ticks_per_us: u32) -> u64 {
    let divisor = if ticks_per_us == 0 {
        1
    } else {
        ticks_per_us as u64
    };
    let ticks = (((hi & 0x000F_FFFF) as u64) << 32) | (lo as u64);
    ticks / divisor
}

/// Interrupt-disabled guard for RISC-V `SYSTIMER` latch/read sequences.
#[cfg(target_arch = "riscv32")]
struct RiscvIrqGuard {
    prev_mstatus: u32,
}

#[cfg(target_arch = "riscv32")]
impl RiscvIrqGuard {
    #[inline]
    fn enter() -> Self {
        let prev_mstatus: u32;
        // JUSTIFICATION: Masking RISC-V machine interrupts (`mstatus.MIE`, bit 3)
        // keeps the `UNIT0_UPDATE` latch, validity poll, and `hi`/`lo` reads
        // atomic against ISR preemption.
        // SAFETY: `csrrci` atomically reads `mstatus` and clears `MIE` (mask `8`);
        // `Drop` restores `MIE` if it was previously set.
        unsafe {
            core::arch::asm!("csrrci {0}, mstatus, 8", out(reg) prev_mstatus, options(nostack));
        }
        Self { prev_mstatus }
    }
}

#[cfg(target_arch = "riscv32")]
impl Drop for RiscvIrqGuard {
    #[inline]
    fn drop(&mut self) {
        if (self.prev_mstatus & (1 << 3)) != 0 {
            // JUSTIFICATION: Restores `mstatus.MIE` only when it was set prior to
            // entering `RiscvIrqGuard`; omitting `nomem` prevents LLVM from
            // hoisting unmasking above the guarded SYSTIMER reads.
            // SAFETY: `self.prev_mstatus` was captured from `mstatus` on this
            // core and bit 3 (`MIE`) was set prior to `enter`.
            unsafe {
                core::arch::asm!("csrsi mstatus, 8", options(nostack));
            }
        }
    }
}

/// Reads a monotonic 52-bit microsecond timestamp from RISC-V `SYSTIMER` unit0
/// (`UNIT0_OP` latch + `UNIT0_VALUE_HI` / `UNIT0_VALUE_LO`) without falling back
/// to `mcycle` when `lo` wraps through `0`.
#[cfg(target_arch = "riscv32")]
#[inline]
#[must_use]
pub(crate) fn riscv_read_cycle_us(systimer_base: u32, ticks_per_us: u32) -> u64 {
    const UNIT0_OP_OFFSET: u32 = 0x04;
    const UNIT0_VALUE_HI_OFFSET: u32 = 0x40;
    const UNIT0_VALUE_LO_OFFSET: u32 = 0x44;
    const UNIT0_UPDATE_BIT: u32 = 1 << 30;
    const UNIT0_VALUE_VALID_BIT: u32 = 1 << 29;
    const MAX_SYSTIMER_SYNC_POLLS: u32 = 128;

    // Validate against known 4-byte aligned ESP32-C2/C3/C6 SYSTIMER base addresses.
    if !matches!(systimer_base, 0x6002_3000 | 0x6000_A000) || (systimer_base & 0x3) != 0 {
        return 0;
    }

    let op_reg = systimer_base.wrapping_add(UNIT0_OP_OFFSET) as *mut u32;
    let hi_reg = systimer_base.wrapping_add(UNIT0_VALUE_HI_OFFSET) as *const u32;
    let lo_reg = systimer_base.wrapping_add(UNIT0_VALUE_LO_OFFSET) as *const u32;

    let _irq_guard = RiscvIrqGuard::enter();

    // JUSTIFICATION: Triggering `UNIT0_UPDATE` latches a coherent 52-bit
    // snapshot into `UNIT0_VALUE_HI`/`UNIT0_VALUE_LO` on ESP32-C2/C3/C6.
    // SAFETY: `systimer_base` is validated above against known 4-byte aligned chip SYSTIMER bases.
    unsafe {
        core::ptr::write_volatile(op_reg, UNIT0_UPDATE_BIT);
    }
    let mut polls = 0u32;
    let mut valid = false;
    while polls < MAX_SYSTIMER_SYNC_POLLS {
        // JUSTIFICATION: Poll `UNIT0_VALUE_VALID_BIT` until the latched 52-bit
        // timestamp snapshot is coherent.
        // SAFETY: `op_reg` is validated above against known 4-byte aligned chip SYSTIMER bases.
        let op_val = unsafe { core::ptr::read_volatile(op_reg as *const u32) };
        if (op_val & UNIT0_VALUE_VALID_BIT) != 0 {
            valid = true;
            break;
        }
        core::hint::spin_loop();
        polls += 1;
    }
    if !valid {
        return 0;
    }
    // JUSTIFICATION: Read latched 52-bit `SYSTIMER` unit0 snapshot while
    // interrupts are masked by `RiscvIrqGuard`.
    // SAFETY: `hi_reg` and `lo_reg` are validated above against known 4-byte
    // aligned chip SYSTIMER bases.
    let (hi, lo) = unsafe {
        (
            core::ptr::read_volatile(hi_reg),
            core::ptr::read_volatile(lo_reg),
        )
    };
    systimer_ticks_to_us(hi, lo, ticks_per_us)
}

/// Reads a monotonic 52-bit microsecond timestamp from RISC-V `SYSTIMER` unit0
/// (host/non-RISC-V stub returning `0`).
#[cfg(not(target_arch = "riscv32"))]
#[inline]
#[must_use]
pub(crate) fn riscv_read_cycle_us(_systimer_base: u32, _ticks_per_us: u32) -> u64 {
    0
}

/// Validates 4-byte alignment and membership in a chip's MAC/TSF/clock MMIO windows.
#[inline]
#[must_use]
pub(crate) const fn is_valid_chip_mmio_addr(
    addr: u32,
    mac_start: u32,
    mac_end: u32,
    tsf_start: u32,
    tsf_end: u32,
    clk_start: u32,
    clk_end: u32,
) -> bool {
    (addr & 0x3) == 0
        && ((addr >= mac_start && addr <= mac_end)
            || (addr >= tsf_start && addr <= tsf_end)
            || (addr >= clk_start && addr <= clk_end))
}

/// Returns `true` if `addr` is a valid readable MMIO register on any supported
/// silicon target in host tests.
// DEVIATION R5-1: File-wide assertion ratio in hal/mod.rs is below 2.0 under S-5, and bool predicate cannot return Result. Approved by Jose Molina on 2026-12-14.
// DEVIATION R8-8: Gate host/test-only MockWifiMmioBus MMIO allowlist helper to match MockWifiMmioBus. Approved by Jose Molina on 2026-12-14.
#[cfg(any(test, not(target_os = "none")))]
#[inline]
#[must_use]
pub(crate) fn is_valid_any_chip_mmio_read_addr(addr: u32) -> bool {
    Esp32Chip::is_valid_mmio_read_addr(addr)
        || Esp32S2Chip::is_valid_mmio_read_addr(addr)
        || Esp32S3Chip::is_valid_mmio_read_addr(addr)
        || Esp32C2Chip::is_valid_mmio_read_addr(addr)
        || Esp32C3Chip::is_valid_mmio_read_addr(addr)
        || Esp32C6Chip::is_valid_mmio_read_addr(addr)
}

/// Returns `true` if `addr` is a valid writable MMIO register on any supported
/// silicon target in host tests.
// DEVIATION R5-1: File-wide assertion ratio in hal/mod.rs is below 2.0 under S-5, and bool predicate cannot return Result. Approved by Jose Molina on 2026-12-14.
// DEVIATION R8-8: Gate host/test-only MockWifiMmioBus MMIO allowlist helper to match MockWifiMmioBus. Approved by Jose Molina on 2026-12-14.
#[cfg(any(test, not(target_os = "none")))]
#[inline]
#[must_use]
pub(crate) fn is_valid_any_chip_mmio_write_addr(addr: u32) -> bool {
    Esp32Chip::is_valid_mmio_write_addr(addr)
        || Esp32S2Chip::is_valid_mmio_write_addr(addr)
        || Esp32S3Chip::is_valid_mmio_write_addr(addr)
        || Esp32C2Chip::is_valid_mmio_write_addr(addr)
        || Esp32C3Chip::is_valid_mmio_write_addr(addr)
        || Esp32C6Chip::is_valid_mmio_write_addr(addr)
}

mod private {
    pub trait Sealed {}
}

/// Register address table for a silicon target's Wi-Fi LMAC and PTA blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChipRegOffsets {
    /// Base address of BSSID filter address low registers (slots 0..=2).
    pub bssid_filter_base_low: u32,
    /// Base address of BSSID filter address high registers (slots 0..=2).
    pub bssid_filter_base_high: u32,
    /// Base address of BSSID filter mask low registers (slots 0..=2).
    pub bssid_mask_base_low: u32,
    /// Base address of BSSID filter mask high / control registers (slots 0..=2).
    pub bssid_mask_base_high_ctrl: u32,
    /// Stride between successive BSSID filter entries.
    pub bssid_filter_stride: u32,

    /// Base address of STA MAC filter address low registers (slots 0..=2).
    pub sta_mac_base_low: u32,
    /// Base address of STA MAC filter address high registers (slots 0..=2).
    pub sta_mac_base_high: u32,
    /// Base address of STA MAC filter mask low registers (slots 0..=2).
    pub sta_mac_mask_base_low: u32,
    /// Base address of STA MAC filter mask high / control registers (slots 0..=2).
    pub sta_mac_mask_base_high_ctrl: u32,
    /// Stride between successive STA MAC filter entries.
    pub sta_mac_stride: u32,

    /// RX DMA control register.
    pub rx_ctrl: u32,
    /// RX DMA base descriptor address register.
    pub rx_base_dscr: u32,
    /// RX DMA next descriptor address register.
    pub rx_next_dscr: u32,
    /// RX DMA last descriptor address register.
    pub rx_last_dscr: u32,
    /// Base address of RX policy registers (slots 0..=3).
    pub rx_policy_base: u32,
    /// Sniffer mode hardware control register.
    pub rx_sniffer_ctrl: u32,

    /// RX BlockAck scoreboard control register base (`base - slot * stride`).
    pub rx_ba_ctrl_base: u32,
    /// RX BlockAck TA upper 16 bits + VIF register base.
    pub rx_ba_ta_hi_vif_base: u32,
    /// RX BlockAck TA lower 32 bits register base.
    pub rx_ba_ta_lo_base: u32,
    /// RX BlockAck window size + SSN register base.
    pub rx_ba_win_ssn_base: u32,
    /// RX BlockAck scoreboard bitmap low word register base.
    pub rx_ba_bitmap_lo_base: u32,
    /// RX BlockAck scoreboard bitmap high word register base.
    pub rx_ba_bitmap_hi_base: u32,
    /// Stride between RX BlockAck scoreboard slots.
    pub rx_ba_slot_stride: u32,

    /// TX PLCP0 / trigger registers for hardware slots `0..=4`.
    pub tx_plcp0_trig_slots: [u32; 5],
    /// TX timeout / EDCA parameter registers for hardware slots `0..=4`.
    pub tx_timeout_edca_slots: [u32; 5],
    /// TX PLCP1 registers for hardware slots `0..=4`.
    pub tx_plcp1_slots: [u32; 5],
    /// TX duration registers for hardware slots `0..=4`.
    pub tx_duration_slots: [u32; 5],
    /// TX PMD / completion status registers for hardware slots `0..=4`.
    pub tx_pmd_slots: [u32; 5],
    /// TX PLCP2 / HT-SIG2 register.
    pub tx_plcp2: u32,

    /// Primary Wi-Fi MAC interrupt enable register.
    pub int_enable: u32,
    /// Secondary Wi-Fi MAC interrupt enable register.
    pub int_enable_sec: u32,
    /// Wi-Fi MAC interrupt status register.
    pub int_status: u32,
    /// Wi-Fi MAC interrupt clear (W1C) register.
    pub int_clear: u32,

    /// Hardware microsecond cycle timer register.
    pub mac_timer_us: u32,
    /// TSF control / latch register.
    pub tsf_ctrl: u32,
    /// TSF 64-bit counter low 32 bits register.
    pub tsf_lo: u32,
    /// TSF 64-bit counter high 32 bits register.
    pub tsf_hi: u32,

    /// Hardware PTA Wi-Fi coexistence control register.
    pub coex_wifi_ctrl: u32,
    /// Hardware PTA Wi-Fi coexistence status register.
    pub coex_wifi_status: u32,
    /// Hardware PTA priority / slot timing register.
    pub coex_pta_prio: u32,
    /// Hardware PTA BT/BLE coexistence register.
    pub coex_bt_pta: u32,

    /// Start address of hardware crypto bypass control registers.
    pub hw_crypto_disable_start: u32,
    /// End address of hardware crypto bypass control registers.
    pub hw_crypto_disable_end: u32,
}

impl ChipRegOffsets {
    /// Returns the STA MAC address low register for filter `slot`.
    #[inline]
    #[must_use]
    pub const fn sta_mac_low_reg(&self, slot: usize) -> u32 {
        self.sta_mac_base_low + (slot as u32) * self.sta_mac_stride
    }

    /// Returns the STA MAC address high register for filter `slot`.
    #[inline]
    #[must_use]
    pub const fn sta_mac_high_reg(&self, slot: usize) -> u32 {
        self.sta_mac_base_high + (slot as u32) * self.sta_mac_stride
    }

    /// Returns the STA MAC mask low register for filter `slot`.
    #[inline]
    #[must_use]
    pub const fn sta_mac_mask_low_reg(&self, slot: usize) -> u32 {
        self.sta_mac_mask_base_low + (slot as u32) * self.sta_mac_stride
    }

    /// Returns the STA MAC mask high / control register for filter `slot`.
    #[inline]
    #[must_use]
    pub const fn sta_mac_mask_high_ctrl_reg(&self, slot: usize) -> u32 {
        self.sta_mac_mask_base_high_ctrl + (slot as u32) * self.sta_mac_stride
    }

    /// Returns the BSSID filter address low register for `slot`.
    #[inline]
    #[must_use]
    pub const fn bssid_filter_low_reg(&self, slot: usize) -> u32 {
        self.bssid_filter_base_low + (slot as u32) * self.bssid_filter_stride
    }

    /// Returns the BSSID filter address high register for `slot`.
    #[inline]
    #[must_use]
    pub const fn bssid_filter_high_reg(&self, slot: usize) -> u32 {
        self.bssid_filter_base_high + (slot as u32) * self.bssid_filter_stride
    }

    /// Returns the BSSID filter mask low register for `slot`.
    #[inline]
    #[must_use]
    pub const fn bssid_mask_low_reg(&self, slot: usize) -> u32 {
        self.bssid_mask_base_low + (slot as u32) * self.bssid_filter_stride
    }

    /// Returns the BSSID filter mask high / control register for `slot`.
    #[inline]
    #[must_use]
    pub const fn bssid_mask_high_ctrl_reg(&self, slot: usize) -> u32 {
        self.bssid_mask_base_high_ctrl + (slot as u32) * self.bssid_filter_stride
    }

    /// Returns the RX policy register for `slot`.
    #[inline]
    #[must_use]
    pub const fn rx_policy_reg(&self, slot: usize) -> u32 {
        self.rx_policy_base + (slot as u32) * 4
    }
}

/// Sealed silicon-specific LMAC hardware abstraction trait.
pub trait ChipLmacHal: private::Sealed + Copy + Send + Sync + 'static {
    /// Human-readable silicon target name.
    const CHIP_NAME: &'static str;
    /// Base MMIO address of the Wi-Fi MAC peripheral.
    const MAC_BASE: u32;
    /// Base MMIO address of the hardware crypto key table.
    const KEY_TABLE_BASE: u32;
    /// Total number of hardware crypto key slots.
    const KEY_SLOT_COUNT: u8;
    /// Byte stride between hardware crypto key slots.
    const KEY_SLOT_STRIDE: u32;
    /// Inclusive internal DRAM address range valid for Wi-Fi DMA descriptors/buffers.
    const DMA_DRAM_RANGE: RangeInclusive<usize>;
    /// Complete register offset table for RX, TX slots 0..4, BSSID, STA_MAC, BA, TSF, and PTA.
    const REG_MAP: ChipRegOffsets;

    /// Enables Wi-Fi peripheral clocks and pulses the Wi-Fi MAC core reset.
    fn enable_wifi_clocks_and_reset<B: WifiMmioBus>(bus: &mut B);

    /// Reads a monotonic microsecond timestamp from the silicon cycle/timer source.
    fn read_cycle_us() -> u64;

    /// Issues an architecture-appropriate memory barrier for DMA and MMIO ordering.
    fn memory_fence();

    /// Returns `true` if `addr` is a 4-byte aligned readable MMIO register for this chip.
    #[must_use]
    fn is_valid_mmio_read_addr(addr: u32) -> bool;

    /// Returns `true` if `addr` is a 4-byte aligned writable MMIO register for this chip.
    #[must_use]
    fn is_valid_mmio_write_addr(addr: u32) -> bool;

    /// Returns `true` if `addr` is 4-byte aligned and inside [`Self::DMA_DRAM_RANGE`].
    #[inline]
    #[must_use]
    fn is_valid_dma_addr(addr: u32) -> bool {
        (addr & 0x3) == 0 && Self::DMA_DRAM_RANGE.contains(&(addr as usize))
    }

    /// Returns `true` if this silicon target uses the ESP32 classic LMAC register layout.
    #[inline]
    #[must_use]
    fn is_esp32_classic() -> bool {
        Self::CHIP_NAME.as_bytes() == b"esp32"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn systimer_52bit_conversion_handles_32bit_lo_wrap_monotonically() {
        // One tick before 32-bit lo wrap at 16 MHz.
        let before = systimer_ticks_to_us(0, u32::MAX, 16);
        // Exact 32-bit wrap: lo == 0, hi == 1 must advance monotonically past 268.4s.
        let at_wrap = systimer_ticks_to_us(1, 0, 16);
        let after = systimer_ticks_to_us(1, 16, 16);
        assert_eq!(before, 268_435_455);
        assert_eq!(at_wrap, 268_435_456);
        assert_eq!(after, 268_435_457);
        // Zero ticks returns 0 (never substitutes mcycle).
        assert_eq!(systimer_ticks_to_us(0, 0, 16), 0);
        // Upper bits beyond 52-bit counter are masked cleanly.
        assert_eq!(systimer_ticks_to_us(0xFFF0_0001, 0, 16), 268_435_456);
    }
}
