//! Memory Management Unit (MMU) mapping, RAM loading, and boot handoff.
//!
//! Provides `#![no_std]` zero-heap routines to load application RAM segments,
//! configure DPORT flash cache MMU pages, unmask cache isolation, and jump
//! to the verified application entry point.

// DEVIATION R5-1: 28672-byte flash limit prevents >= 2.0 ensure/fn.
// Approved by Jose Molina on 2026-12-12.

// JUSTIFICATION: Hardware Mask ROM and DPORT MMIO registers on Xtensa target
// require unsafe FFI and volatile pointer operations.

// DEVIATION R8-8: Target architecture cfg gate for bare-metal atomic singleton.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
use core::sync::atomic::AtomicBool;

use crate::image_verify::is_valid_rtc_wake_stub_addr;
use crate::image_verify::LoadableDigest;
use crate::image_verify::SegmentKind;
use crate::image_verify::VerifiedImage;
use crate::image_verify::MAX_SEGMENTS;
use crate::rom_boundary::AlignedBounce64;
use crate::rom_boundary::CacheControl;
use crate::rom_boundary::CpuId;
use crate::rom_boundary::FlashError;
use crate::rom_boundary::FlashIo;
use crate::soc::ArchKind;
use crate::soc::SocFamily;
use crate::soc::SocProfile;
use crate::soc::ACTIVE_SOC;

/// PRO CPU cache control register.
pub const DPORT_PRO_CACHE_CTRL_REG: u32 = 0x3FF0_0040;

/// PRO CPU cache control register 1 (contains flash cache mask bits).
pub const DPORT_PRO_CACHE_CTRL1_REG: u32 = 0x3FF0_0044;

/// APP CPU cache control register.
pub const DPORT_APP_CACHE_CTRL_REG: u32 = 0x3FF0_0058;

/// APP CPU cache control register 1 (contains flash cache mask bits).
pub const DPORT_APP_CACHE_CTRL1_REG: u32 = 0x3FF0_005C;

/// APP CPU cache MMU invalid access interrupt clear bit.
pub const DPORT_APP_CACHE_MMU_IA_CLR: u32 = 1 << 13;

/// Base address of PRO CPU Flash MMU page table.
pub const DPORT_PRO_FLASH_MMU_TABLE: u32 = 0x3FF1_0000;

/// Base address of APP CPU Flash MMU page table.
pub const DPORT_APP_FLASH_MMU_TABLE: u32 = 0x3FF1_2000;

/// `DPORT_{PRO,APP}_CACHE_MASK_IRAM0` (bit 0): cache window
/// `0x4000_0000..0x4040_0000`.
pub const DPORT_CACHE_MASK_IRAM0: u32 = 1 << 0;

/// `DPORT_{PRO,APP}_CACHE_MASK_IRAM1` (bit 1): cache window
/// `0x4040_0000..0x4080_0000`.
pub const DPORT_CACHE_MASK_IRAM1: u32 = 1 << 1;

/// `DPORT_{PRO,APP}_CACHE_MASK_IROM0` (bit 2): cache window
/// `0x4080_0000..0x40C0_0000`.
pub const DPORT_CACHE_MASK_IROM0: u32 = 1 << 2;

/// `DPORT_{PRO,APP}_CACHE_MASK_DRAM1` (bit 3): external RAM window
/// `0x3F80_0000..0x3FC0_0000` (PSRAM on WROVER modules).
pub const DPORT_CACHE_MASK_DRAM1: u32 = 1 << 3;

/// `DPORT_{PRO,APP}_CACHE_MASK_DROM0` (bit 4): flash data window
/// `0x3F40_0000..0x3F80_0000`.
pub const DPORT_CACHE_MASK_DROM0: u32 = 1 << 4;

/// Mask bits cleared in `DPORT_{PRO,APP}_CACHE_CTRL1_REG` at handoff (`0x1F`).
///
/// Bit meanings follow ESP-IDF `soc/dport_reg.h`: IRAM0 (0), IRAM1 (1),
/// IROM0 (2), DRAM1 (3), DROM0 (4). Bit 5 (`OPSDRAM`) is left untouched.
/// DRAM1 must be unmasked so applications see the external-RAM window in the
/// same state as an ESP-IDF handoff; earlier revisions left it masked (`0x17`).
pub const DPORT_CACHE_MASK_FLASH_BITS: u32 = DPORT_CACHE_MASK_IRAM0
    | DPORT_CACHE_MASK_IRAM1
    | DPORT_CACHE_MASK_IROM0
    | DPORT_CACHE_MASK_DRAM1
    | DPORT_CACHE_MASK_DROM0;

/// ESP32 ROM `RESET_REASON` value `DEEPSLEEP_RESET` returned by
/// `rtc_get_reset_reason(0)` after a deep-sleep wake.
pub const ROM_DEEPSLEEP_RESET: u32 = 5;

/// Returns `true` if a ROM `rtc_get_reset_reason(0)` value denotes a
/// deep-sleep wake, in which case RTC memory must be preserved.
#[inline]
#[must_use]
pub const fn is_deep_sleep_wake_reset(reason: u32) -> bool {
    reason == ROM_DEEPSLEEP_RESET
}

/// Length argument (`0x7FF` = `0x2000` bytes) for ROM `calc_rtc_memory_crc`.
pub const RTC_FAST_MEM_CRC_LEN: u32 = 0x7FF;

/// Outcome of evaluating an RTC deep-sleep wake stub before flash boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WakeStubDecision {
    /// Reset cause is not `DEEPSLEEP_RESET`; proceed with normal flash boot.
    NotDeepSleep,
    /// Validated deep-sleep wake stub entry address in RTC FAST/SLOW memory.
    ValidStub {
        /// Validated 4-byte-aligned wake stub entry address.
        entry_addr: u32,
    },
    /// Deep-sleep reset had an out-of-bounds, unaligned, or zero entry address.
    InvalidBounds {
        /// Rejected entry address read from `RTC_ENTRY_ADDR_REG`.
        entry_addr: u32,
    },
    /// Deep-sleep wake stub entry was in bounds, but the RTC fast CRC failed.
    CrcMismatch {
        /// CRC value stored in `RTC_MEMORY_CRC_REG`.
        stored_crc: u32,
        /// Freshly computed CRC of RTC fast memory.
        computed_crc: u32,
    },
}

/// Hardware/mock source for deep-sleep reset cause, wake stub entry, and CRC.
pub trait WakeStubSource {
    /// Reads the PRO CPU reset reason / state for deep-sleep wake detection.
    fn read_reset_state(&self) -> u32;
    /// Reads `RTC_ENTRY_ADDR_REG` (`STORE6`) for the active `SoC`.
    fn read_entry_addr(&self) -> u32;
    /// Reads `RTC_MEMORY_CRC_REG` (`STORE7`) for the active `SoC`.
    fn read_memory_crc(&self) -> u32;
    /// Computes the CRC32 of RTC fast memory.
    fn calc_rtc_fast_crc(&self) -> u32;
}

/// Returns the verified ESP-IDF v5.5 `(STORE6, STORE7)` wake-stub retention
/// MMIO register addresses `(RTC_ENTRY_ADDR_REG, RTC_MEMORY_CRC_REG)` for
/// `soc`, or `None` on `SoCs` without retained RTC RAM (`ESP32-C2`).
#[must_use]
pub const fn wake_stub_store_regs_for_soc(soc: &SocProfile) -> Option<(u32, u32)> {
    match soc.family {
        SocFamily::Esp32 => Some((0x3FF4_80B8, 0x3FF4_80BC)),
        SocFamily::Esp32S2 => Some((0x3F40_80C4, 0x3F40_80C8)),
        SocFamily::Esp32S3 => Some((0x6000_80C8, 0x6000_80CC)),
        SocFamily::Esp32C3 => Some((0x6000_80C0, 0x6000_80C4)),
        SocFamily::Esp32C5 | SocFamily::Esp32C6 | SocFamily::Esp32H2 => {
            Some((0x600B_1018, 0x600B_101C))
        }
        SocFamily::Esp32P4 => Some((0x5011_0044, 0x5011_0048)),
        SocFamily::Esp32C2 => None,
    }
}

/// Evaluates whether the bootloader should jump to an RTC deep-sleep wake stub.
///
/// Checks the PRO CPU reset reason for `DEEPSLEEP_RESET`, verifies the entry
/// address lies in executable RTC FAST IRAM or RTC SLOW memory, and compares
/// `RTC_MEMORY_CRC_REG` against the computed RTC fast memory CRC.
#[must_use]
pub fn evaluate_wake_stub<S: WakeStubSource>(src: &S) -> WakeStubDecision {
    if !crate::wdt::is_procpu_deepsleep_reset(src.read_reset_state()) {
        return WakeStubDecision::NotDeepSleep;
    }
    let entry_addr = src.read_entry_addr();
    if !is_valid_rtc_wake_stub_addr(entry_addr) {
        return WakeStubDecision::InvalidBounds { entry_addr };
    }
    let stored_crc = src.read_memory_crc();
    let computed_crc = src.calc_rtc_fast_crc();
    if stored_crc != computed_crc {
        return WakeStubDecision::CrcMismatch {
            stored_crc,
            computed_crc,
        };
    }
    WakeStubDecision::ValidStub { entry_addr }
}

/// Hardware wake-stub reader backed by Mask ROM reset reason and active `SoC`
/// RTC/LP `STORE6`/`STORE7` retention registers.
// DEVIATION R8-8: Target architecture cfg gate for hardware wake-stub reader.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
#[derive(Debug, Default, Clone, Copy)]
pub struct XtensaWakeStubSource;

// DEVIATION R8-8: Target architecture cfg gate for hardware WakeStubSource
// impl.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
impl WakeStubSource for XtensaWakeStubSource {
    fn read_reset_state(&self) -> u32 {
        crate::rom_boundary::rom_rtc_get_reset_reason(CpuId::Pro)
    }

    fn read_entry_addr(&self) -> u32 {
        let Some((store6_addr, _)) = wake_stub_store_regs_for_soc(&ACTIVE_SOC) else {
            return 0;
        };
        // DEVIATION R9-1: Volatile MMIO read of active SoC STORE6 register.
        // Approved by Jose Molina on 2026-12-13.
        // DEVIATION R9-2: Raw pointer cast to verified active SoC STORE6 MMIO
        // address. Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Read-only RTC/LP retention register for wake stub entry.
        // SAFETY: `store6_addr` comes from `wake_stub_store_regs_for_soc(&ACTIVE_SOC)`
        // and is a valid, 4-byte-aligned retention MMIO register on `ACTIVE_SOC`.
        unsafe { (store6_addr as *const u32).read_volatile() }
    }

    fn read_memory_crc(&self) -> u32 {
        let Some((_, store7_addr)) = wake_stub_store_regs_for_soc(&ACTIVE_SOC) else {
            return 0;
        };
        // DEVIATION R9-1: Volatile MMIO read of active SoC STORE7 register.
        // Approved by Jose Molina on 2026-12-13.
        // DEVIATION R9-2: Raw pointer cast to verified active SoC STORE7 MMIO
        // address. Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Read-only RTC/LP retention register for fast memory CRC.
        // SAFETY: `store7_addr` comes from `wake_stub_store_regs_for_soc(&ACTIVE_SOC)`
        // and is a valid, 4-byte-aligned retention MMIO register on `ACTIVE_SOC`.
        unsafe { (store7_addr as *const u32).read_volatile() }
    }

    fn calc_rtc_fast_crc(&self) -> u32 {
        crate::rom_boundary::rom_calc_rtc_memory_crc(0, RTC_FAST_MEM_CRC_LEN)
    }
}

/// Flash MMU page granularity in bytes for the active `SoC`.
pub const MMU_PAGE_SIZE: u32 = crate::soc::ACTIVE_SOC.mmu_page_size;

/// Maximum physical SPI flash span mapped via MMU for the active `SoC`.
pub const MAX_MMU_FLASH_BYTES: u64 = crate::soc::ACTIVE_SOC.max_xip_flash_bytes as u64;

/// MMU mapping plan calculated for a virtual memory segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MmuMappingPlan {
    /// 64 KiB page-aligned virtual address.
    pub vaddr_aligned: u32,
    /// 64 KiB page-aligned physical flash address.
    pub paddr_aligned: u32,
    /// Number of contiguous 64 KiB pages required.
    pub page_count: u32,
}

/// Errors occurring during RAM loading, MMU mapping, or boot jump preparation.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootJumpError {
    /// Flash I/O error occurred while copying segment to RAM.
    Flash(FlashError),
    /// MMU mapping failed via cache controller.
    MmuMapFailed,
    /// MMU mapping parameters overflow, break page parity, or exceed bounds.
    MmuMappingInvalid,
    /// RAM write destination fails alignment, overflow, or SRAM allowlist.
    InvalidRamWrite,
    /// Entry point address is zero or outside verified executable segments.
    InvalidEntryAddress,
    /// Bytes copied to RAM do not match the digest recorded at verification
    /// (flash changed between verification and load).
    IntegrityMismatch,
    /// Running silicon revision is outside the image's chip revision window.
    UnsupportedChipRevision,
}

impl From<FlashError> for BootJumpError {
    fn from(err: FlashError) -> Self {
        Self::Flash(err)
    }
}

/// Returns `true` if half-open byte intervals `[a_start, a_start + a_len)` and
/// `[b_start, b_start + b_len)` overlap, failing closed (`true`) on address
/// arithmetic overflow.
#[inline]
#[must_use]
pub const fn spans_overlap(a_start: usize, a_len: usize, b_start: usize, b_len: usize) -> bool {
    if a_len == 0 || b_len == 0 {
        return false;
    }
    let Some(a_end) = a_start.checked_add(a_len) else {
        return true;
    };
    let Some(b_end) = b_start.checked_add(b_len) else {
        return true;
    };
    a_start < b_end && b_start < a_end
}
const fn span_in_range(addr: u32, len: u32, range: (u32, u32)) -> bool {
    let Some(end) = addr.checked_add(len) else {
        return false;
    };
    addr >= range.0 && end <= range.1 && (len > 0 || addr < range.1)
}

const fn opt_span_in_range(addr: u32, len: u32, range: Option<(u32, u32)>) -> bool {
    match range {
        Some(bounds) => span_in_range(addr, len, bounds),
        None => false,
    }
}

const fn is_soc_ram_or_rtc_span(soc: &SocProfile, addr: u32, len: u32) -> bool {
    let in_rtc_dram = match soc.family {
        SocFamily::Esp32 => span_in_range(addr, len, (0x3FF8_0000, 0x3FF8_2000)),
        SocFamily::Esp32S2 => span_in_range(addr, len, (0x3FF9_E000, 0x3FFA_0000)),
        _ => false,
    };
    span_in_range(addr, len, soc.app_dram)
        || span_in_range(addr, len, soc.app_iram)
        || opt_span_in_range(addr, len, soc.rtc_fast_iram)
        || opt_span_in_range(addr, len, soc.rtc_slow_ram)
        || in_rtc_dram
}

/// Validates that the 4-byte-rounded word span covering `[addr, addr + len)`
/// lies strictly within `soc` allowlisted application SRAM or RTC memory.
#[inline]
#[must_use]
pub(crate) const fn is_valid_soc_ram_unaligned_span(soc: &SocProfile, addr: u32, len: u32) -> bool {
    if addr == 0 {
        return false;
    }
    let Some(end) = addr.checked_add(len) else {
        return false;
    };
    let word_start = addr & !3;
    let Some(word_end) = end.checked_add(3) else {
        return false;
    };
    let aligned_end = word_end & !3;
    let aligned_len = aligned_end.saturating_sub(word_start);
    is_soc_ram_or_rtc_span(soc, word_start, aligned_len)
}

/// Validates a destination RAM write span against 4-byte alignment,
/// non-null/non-wrap arithmetic, and `soc`'s application SRAM/RTC allowlist.
///
/// # Errors
/// Returns [`BootJumpError::InvalidRamWrite`] if `addr` or `len` is unaligned,
/// zero, wraps, or falls outside `soc` allowlisted RAM/RTC ranges.
#[inline]
pub const fn validate_ram_write_span_for_soc(
    soc: &SocProfile,
    addr: u32,
    len: usize,
) -> Result<(), BootJumpError> {
    if addr == 0 || (addr & 3) != 0 || (len & 3) != 0 || len > u32::MAX as usize {
        return Err(BootJumpError::InvalidRamWrite);
    }
    let [b0, b1, b2, b3, ..] = len.to_le_bytes();
    let len_u32 = u32::from_le_bytes([b0, b1, b2, b3]);
    if !is_soc_ram_or_rtc_span(soc, addr, len_u32) {
        return Err(BootJumpError::InvalidRamWrite);
    }
    Ok(())
}

/// Validates a destination RAM write span against 4-byte alignment,
/// non-null/non-wrap arithmetic, and the active `SoC` application SRAM/RTC
/// allowlist.
///
/// # Errors
/// Returns [`BootJumpError::InvalidRamWrite`] if `addr` or `len` is unaligned,
/// `addr` is zero, `len` exceeds `u32::MAX`, or the span falls outside
/// allowlisted application RAM or RTC memory.
#[inline]
pub const fn validate_ram_write_span(addr: u32, len: usize) -> Result<(), BootJumpError> {
    validate_ram_write_span_for_soc(&ACTIVE_SOC, addr, len)
}

const fn select_xip_window_hi(
    v_u64: u64,
    l_u64: u64,
    drom: (u32, u32),
    irom: (u32, u32),
) -> Option<u64> {
    if v_u64 >= drom.0 as u64
        && (v_u64 + l_u64) <= drom.1 as u64
        && (l_u64 > 0 || v_u64 < drom.1 as u64)
    {
        Some(drom.1 as u64)
    } else if v_u64 >= irom.0 as u64
        && (v_u64 + l_u64) <= irom.1 as u64
        && (l_u64 > 0 || v_u64 < irom.1 as u64)
    {
        Some(irom.1 as u64)
    } else {
        None
    }
}

#[derive(Clone, Copy)]
struct MmuGeometry {
    page_size: u32,
    flash_cap: u32,
    max_xip_bytes: u32,
    drom_window: (u32, u32),
    irom_window: (u32, u32),
}

const fn compute_mmu_mapping_with_windows(
    vaddr: u32,
    paddr: u32,
    len: u32,
    geom: MmuGeometry,
) -> Result<MmuMappingPlan, BootJumpError> {
    if !matches!(geom.page_size, 16_384 | 32_768 | 65_536) {
        return Err(BootJumpError::MmuMappingInvalid);
    }
    let page_mask = geom.page_size - 1;
    let offset_in_page = vaddr & page_mask;
    if offset_in_page != (paddr & page_mask) {
        return Err(BootJumpError::MmuMappingInvalid);
    }
    let (v_u64, p_u64, l_u64) = (vaddr as u64, paddr as u64, len as u64);
    let Some(region_hi) = select_xip_window_hi(v_u64, l_u64, geom.drom_window, geom.irom_window)
    else {
        return Err(BootJumpError::MmuMappingInvalid);
    };
    let limit = if geom.flash_cap < geom.max_xip_bytes {
        geom.flash_cap
    } else {
        geom.max_xip_bytes
    } as u64;
    if (p_u64 + l_u64) > limit || (len == 0 && p_u64 >= limit) {
        return Err(BootJumpError::MmuMappingInvalid);
    }
    let page_shift = geom.page_size.trailing_zeros();
    let pages = if len == 0 {
        0
    } else {
        (offset_in_page as u64 + l_u64 + page_mask as u64) >> page_shift
    };
    let (v_al, p_al, mapped) = (vaddr & !page_mask, paddr & !page_mask, pages << page_shift);
    if (v_al as u64) + mapped > region_hi
        || (p_al as u64) + mapped > limit
        || pages > u32::MAX as u64
    {
        return Err(BootJumpError::MmuMappingInvalid);
    }
    let [b0, b1, b2, b3, ..] = pages.to_le_bytes();
    Ok(MmuMappingPlan {
        vaddr_aligned: v_al,
        paddr_aligned: p_al,
        page_count: u32::from_le_bytes([b0, b1, b2, b3]),
    })
}

/// Computes aligned MMU mapping parameters using an explicit [`SocProfile`]'s
/// `drom0`/`irom0` virtual windows, `mmu_page_size` (`16`/`32`/`64 KiB`), and
/// `max_xip_flash_bytes`.
///
/// # Errors
/// Returns [`BootJumpError::MmuMappingInvalid`] if page size is unsupported,
/// intra-page offsets differ, virtual bounds fall outside `soc` DROM/IROM, or
/// physical bounds exceed `min(flash_cap, soc.max_xip_flash_bytes)`.
pub const fn compute_mmu_mapping_for_profile(
    soc: &SocProfile,
    flash_offset: u32,
    vaddr: u32,
    len: u32,
    flash_cap: u32,
) -> Result<MmuMappingPlan, BootJumpError> {
    compute_mmu_mapping_with_windows(
        vaddr,
        flash_offset,
        len,
        MmuGeometry {
            page_size: soc.mmu_page_size,
            flash_cap,
            max_xip_bytes: soc.max_xip_flash_bytes,
            drom_window: (soc.drom0_start, soc.drom0_end),
            irom_window: (soc.irom0_start, soc.irom0_end),
        },
    )
}

/// Computes aligned MMU mapping parameters for an explicit page size,
/// detected flash capacity, and XIP window limit using `ACTIVE_SOC` virtual
/// windows.
///
/// # Errors
/// Returns [`BootJumpError::MmuMappingInvalid`] if page size is unsupported,
/// intra-page offsets differ, virtual bounds fall outside DROM/IROM, or
/// physical bounds exceed `min(flash_cap, max_xip_bytes)`.
pub const fn compute_mmu_mapping_for_soc(
    vaddr: u32,
    paddr: u32,
    len: u32,
    page_size: u32,
    flash_cap: u32,
    max_xip_bytes: u32,
) -> Result<MmuMappingPlan, BootJumpError> {
    compute_mmu_mapping_with_windows(
        vaddr,
        paddr,
        len,
        MmuGeometry {
            page_size,
            flash_cap,
            max_xip_bytes,
            drom_window: (ACTIVE_SOC.drom0_start, ACTIVE_SOC.drom0_end),
            irom_window: (ACTIVE_SOC.irom0_start, ACTIVE_SOC.irom0_end),
        },
    )
}

/// Computes aligned MMU mapping parameters for a flash-mapped DROM or IROM
/// segment using `ACTIVE_SOC`.
///
/// # Errors
/// Returns [`BootJumpError::MmuMappingInvalid`] if intra-page offsets differ,
/// virtual bounds fall outside DROM/IROM, or flash bounds exceed `ACTIVE_SOC`.
pub const fn compute_mmu_mapping(
    flash_offset: u32,
    vaddr: u32,
    len: u32,
) -> Result<MmuMappingPlan, BootJumpError> {
    compute_mmu_mapping_for_profile(
        &ACTIVE_SOC,
        flash_offset,
        vaddr,
        len,
        ACTIVE_SOC.max_xip_flash_bytes,
    )
}

/// Abstraction for writing loaded segment bytes to destination RAM.
pub trait RamSink {
    /// Writes `bytes` to RAM destination address `addr`.
    ///
    /// # Errors
    ///
    /// Returns [`BootJumpError::InvalidRamWrite`] if `addr` or `bytes.len()`
    /// fails validation or overlaps the source slice.
    fn write_ram(&mut self, addr: u32, bytes: &[u8]) -> Result<(), BootJumpError>;

    /// Returns `true` if RTC memory must be preserved because this boot is a
    /// deep-sleep wake (ROM `rtc_get_reset_reason(0) == DEEPSLEEP_RESET`).
    ///
    /// RTC segments are loaded on every other reset, matching ESP-IDF. The
    /// default reports a cold boot.
    fn preserve_rtc_memory(&self) -> bool {
        false
    }

    /// Returns the running silicon's full chip revision
    /// (`major * 100 + minor`), or `None` if it cannot be determined, in which
    /// case only the static header checks of verification apply.
    fn chip_revision_full(&self) -> Option<u16> {
        None
    }
}

/// Abstraction for controlling DPORT flash cache isolation and MMU IA clear
/// registers.
pub trait CacheMaskControl {
    /// Sets or clears `DPORT_APP_CACHE_MMU_IA_CLR` around APP MMU reset.
    fn set_app_mmu_ia_clr(&mut self, enabled: bool);

    /// Unmasks flash cache bits in DPORT cache control registers.
    fn unmask_flash_cache(&mut self);
}

/// Minimum byte width of an Xtensa LX6 Windowed ABI `ENTRY` prologue
/// instruction (24-bit instruction).
const XTENSA_ENTRY_PROLOGUE_BYTES: u32 = 3;

/// Returns `true` if `entry` lies inside an executable IRAM or IROM window of
/// `soc` with architecture-appropriate alignment.
#[must_use]
pub const fn is_valid_executable_addr_for_soc(soc: &SocProfile, entry: u32) -> bool {
    if entry == 0 {
        return false;
    }
    if matches!(soc.arch, ArchKind::RiscV) && (entry & 1) != 0 {
        return false;
    }
    let in_ram_exec = entry >= soc.app_iram.0 && entry < soc.app_iram.1;
    let in_flash_irom = entry >= soc.irom0_start && entry < soc.irom0_end;
    in_ram_exec || in_flash_irom
}

fn verify_image_entry_for_load_for_soc(
    soc: &SocProfile,
    image: &VerifiedImage,
) -> Result<(), BootJumpError> {
    let entry = image.entry_addr();
    if !is_valid_executable_addr_for_soc(soc, entry) {
        return Err(BootJumpError::InvalidEntryAddress);
    }
    let min_prologue = match soc.arch {
        ArchKind::Xtensa => XTENSA_ENTRY_PROLOGUE_BYTES,
        ArchKind::RiscV => 2,
    };
    for seg in image.segments().iter().flatten() {
        let is_exec = match seg.kind() {
            SegmentKind::IromMap => true,
            SegmentKind::DromMap => {
                seg.load_addr() >= soc.irom0_start && seg.load_addr() < soc.irom0_end
            }
            SegmentKind::RamLoad => {
                seg.load_addr() >= soc.app_iram.0 && seg.load_addr() < soc.app_iram.1
            }
            SegmentKind::RtcSkip | SegmentKind::RtcLoad => false,
        };
        if !is_exec || seg.data_len() < min_prologue {
            continue;
        }
        if let Some(seg_end) = seg.load_addr().checked_add(seg.data_len()) {
            if entry >= seg.load_addr()
                && entry
                    .checked_add(min_prologue)
                    .is_some_and(|prologue_end| prologue_end <= seg_end)
            {
                return Ok(());
            }
        }
    }
    Err(BootJumpError::InvalidEntryAddress)
}

/// Resets PRO (and, strictly on dual-core `SoCs`, APP) Flash MMU tables to
/// invalid entries, bracketing APP MMU reset with `set_app_mmu_ia_clr`.
fn reset_mmu_tables<C: CacheControl, D: CacheMaskControl>(
    soc: &SocProfile,
    cache: &mut C,
    dport: &mut D,
) {
    cache.mmu_init(CpuId::Pro);
    if soc.is_dual_core {
        dport.set_app_mmu_ia_clr(true);
        cache.mmu_init(CpuId::App);
        dport.set_app_mmu_ia_clr(false);
    }
}

/// Pre-validates entry bounds, chip revision, RAM/RTC write spans, and builds
/// all DROM/IROM MMU mapping plans for `soc` before mutating hardware state.
fn prevalidate_and_plan_mmu<R: RamSink>(
    soc: &SocProfile,
    ram: &R,
    image: &VerifiedImage,
) -> Result<([Option<MmuMappingPlan>; MAX_SEGMENTS], usize), BootJumpError> {
    verify_image_entry_for_load_for_soc(soc, image)?;

    if let Some(rev) = ram.chip_revision_full() {
        if !image.supports_chip_revision(rev) {
            return Err(BootJumpError::UnsupportedChipRevision);
        }
    }

    let mut mmu_plans: [Option<MmuMappingPlan>; MAX_SEGMENTS] = [None; MAX_SEGMENTS];
    let mut plan_count: usize = 0;

    for seg in image.segments().iter().flatten() {
        match seg.kind() {
            SegmentKind::RamLoad | SegmentKind::RtcLoad => {
                validate_ram_write_span_for_soc(soc, seg.load_addr(), seg.data_len() as usize)?;
                let _flash_end = seg
                    .flash_offset()
                    .checked_add(seg.data_len())
                    .ok_or(BootJumpError::InvalidRamWrite)?;
            }
            SegmentKind::DromMap | SegmentKind::IromMap => {
                let plan = compute_mmu_mapping_for_profile(
                    soc,
                    seg.flash_offset(),
                    seg.load_addr(),
                    seg.data_len(),
                    soc.max_xip_flash_bytes,
                )?;
                if plan.page_count > 0 {
                    let Some(slot) = mmu_plans.get_mut(plan_count) else {
                        return Err(BootJumpError::MmuMappingInvalid);
                    };
                    *slot = Some(plan);
                    plan_count += 1;
                }
            }
            SegmentKind::RtcSkip => {}
        }
    }

    Ok((mmu_plans, plan_count))
}

/// 16,384 * 64 B = 1 MiB, strictly above all valid ESP32 SRAM/RTC spans.
const MAX_RAM_LOAD_CHUNKS: usize = 16_384;

/// Best-effort zero-scrub of every RAM/RTC span written before a failed load
/// or MMU programming step so unverified or partial bytes never remain resident
/// across candidate fallthrough.
fn scrub_written_spans<R: RamSink>(ram: &mut R, spans: &[(u32, u32)], count: usize) {
    let zeros = AlignedBounce64::new();
    for &(start, len) in spans.iter().take(count) {
        let mut remaining = len;
        let mut curr = start;
        for _ in 0..MAX_RAM_LOAD_CHUNKS {
            if remaining == 0 {
                break;
            }
            let chunk_len = core::cmp::min(remaining as usize, zeros.bytes.len());
            let Ok(chunk_u32) = u32::try_from(chunk_len) else {
                break;
            };
            if let Some(slice) = zeros.bytes.get(..chunk_len) {
                let _ = ram.write_ram(curr, slice);
            }
            remaining -= chunk_u32;
            if remaining > 0 {
                let Some(next) = curr.checked_add(chunk_u32) else {
                    break;
                };
                curr = next;
            }
        }
    }
}

struct SegmentWriteTracker<'a> {
    written_spans: &'a mut [(u32, u32); MAX_SEGMENTS],
    span_slot: Option<usize>,
}

/// Streams a single RAM or RTC segment from flash, updates `loaded_digest`,
/// and optionally writes chunks into `ram` while tracking `tracker.span_slot`.
fn load_segment_chunks<F: FlashIo, R: RamSink>(
    flash: &mut F,
    ram: &mut R,
    bounce: &mut AlignedBounce64,
    loaded_digest: &mut LoadableDigest,
    seg: &crate::image_verify::VerifiedSegment,
    write: bool,
    tracker: &mut SegmentWriteTracker<'_>,
) -> Result<(), BootJumpError> {
    let mut remaining = seg.data_len();
    let mut curr_flash = seg.flash_offset();
    let mut curr_dst = seg.load_addr();
    for _ in 0..MAX_RAM_LOAD_CHUNKS {
        if remaining == 0 {
            break;
        }
        let chunk_len = core::cmp::min(remaining as usize, bounce.bytes.len());
        let chunk_u32 = u32::try_from(chunk_len).map_err(|_| BootJumpError::InvalidRamWrite)?;
        let Some(buf) = bounce.bytes.get_mut(..chunk_len) else {
            return Err(BootJumpError::InvalidRamWrite);
        };
        flash.read(curr_flash, buf)?;
        loaded_digest.update(buf);
        if write {
            ram.write_ram(curr_dst, buf)?;
            if let Some(slot) = tracker.span_slot {
                let Some(entry) = tracker.written_spans.get_mut(slot) else {
                    return Err(BootJumpError::InvalidRamWrite);
                };
                entry.1 = entry
                    .1
                    .checked_add(chunk_u32)
                    .ok_or(BootJumpError::InvalidRamWrite)?;
            }
        }
        remaining -= chunk_u32;
        if remaining > 0 {
            curr_flash = curr_flash
                .checked_add(chunk_u32)
                .ok_or(BootJumpError::InvalidRamWrite)?;
            curr_dst = curr_dst
                .checked_add(chunk_u32)
                .ok_or(BootJumpError::InvalidRamWrite)?;
        }
    }
    crate::soc::ensure(remaining == 0, BootJumpError::InvalidRamWrite)?;
    Ok(())
}

#[inline]
fn stream_and_verify_ram_segments<F: FlashIo, R: RamSink>(
    flash: &mut F,
    ram: &mut R,
    image: &VerifiedImage,
    preserve_rtc: bool,
    written_spans: &mut [(u32, u32); MAX_SEGMENTS],
    written_count: &mut usize,
) -> Result<(), BootJumpError> {
    let mut bounce = AlignedBounce64::new();
    let mut loaded_digest = LoadableDigest::new();
    for seg in image.segments().iter().flatten() {
        let write = match seg.kind() {
            SegmentKind::RamLoad => true,
            SegmentKind::RtcLoad => !preserve_rtc,
            SegmentKind::DromMap | SegmentKind::IromMap | SegmentKind::RtcSkip => continue,
        };
        loaded_digest.begin_segment(seg.load_addr(), seg.data_len());
        let span_slot = if write && seg.data_len() > 0 {
            let slot = *written_count;
            let Some(entry) = written_spans.get_mut(slot) else {
                return Err(BootJumpError::InvalidRamWrite);
            };
            *entry = (seg.load_addr(), 0);
            *written_count += 1;
            Some(slot)
        } else {
            None
        };
        let mut tracker = SegmentWriteTracker {
            written_spans,
            span_slot,
        };
        load_segment_chunks(
            flash,
            ram,
            &mut bounce,
            &mut loaded_digest,
            seg,
            write,
            &mut tracker,
        )?;
    }
    crate::soc::ensure(
        image.is_fast_wake_skip_digest() || loaded_digest.finalize() == *image.loadable_digest(),
        BootJumpError::IntegrityMismatch,
    )
}

/// Copies RAM and (on non-deep-sleep boots) RTC segments from flash into RAM,
/// records every written span in `written_spans[..*written_count]`, and checks
/// the streamed [`LoadableDigest`] against `image`.
///
/// On any error after a write occurs, scrubs all recorded spans to zero before
/// returning `Err`.
fn load_ram_segments_and_verify<F: FlashIo, R: RamSink>(
    flash: &mut F,
    ram: &mut R,
    image: &VerifiedImage,
    preserve_rtc: bool,
    written_spans: &mut [(u32, u32); MAX_SEGMENTS],
    written_count: &mut usize,
) -> Result<(), BootJumpError> {
    *written_count = 0;
    crate::soc::ensure(
        written_spans.len() == MAX_SEGMENTS,
        BootJumpError::InvalidRamWrite,
    )?;
    let res = stream_and_verify_ram_segments(
        flash,
        ram,
        image,
        preserve_rtc,
        written_spans,
        written_count,
    );
    if let Err(err) = res {
        scrub_written_spans(ram, written_spans, *written_count);
        return Err(err);
    }
    Ok(())
}

/// Resets MMU tables and programs all planned flash mappings for `soc`.
///
/// Maps `CpuId::App` strictly when `soc.is_dual_core` is `true`; single-core
/// `SoCs` never touch `CpuId::App`. On failure, resets MMU tables before
/// returning [`BootJumpError::MmuMapFailed`].
fn program_mmu_plans<C: CacheControl, D: CacheMaskControl>(
    soc: &SocProfile,
    cache: &mut C,
    dport: &mut D,
    mmu_plans: &[Option<MmuMappingPlan>; MAX_SEGMENTS],
    plan_count: usize,
) -> Result<(), BootJumpError> {
    crate::soc::ensure(plan_count <= MAX_SEGMENTS, BootJumpError::MmuMappingInvalid)?;

    reset_mmu_tables(soc, cache, dport);

    for (idx, slot) in mmu_plans.iter().enumerate() {
        if idx >= plan_count {
            break;
        }
        if let Some(plan) = *slot {
            let pro_ok = cache.mmu_map_pages(
                CpuId::Pro,
                plan.vaddr_aligned,
                plan.paddr_aligned,
                plan.page_count,
            );
            let app_ok = if pro_ok && soc.is_dual_core {
                cache.mmu_map_pages(
                    CpuId::App,
                    plan.vaddr_aligned,
                    plan.paddr_aligned,
                    plan.page_count,
                )
            } else {
                pro_ok
            };
            if !pro_ok || !app_ok {
                reset_mmu_tables(soc, cache, dport);
                return Err(BootJumpError::MmuMapFailed);
            }
        }
    }

    Ok(())
}

/// Copies RAM segments to memory, configures MMU mappings for `soc`, and
/// unmasks the flash cache controller.
///
/// Gates all `CpuId::App` MMU reset, mapping, and cache flush operations
/// strictly on `soc.is_dual_core`.
///
/// # Errors
/// Returns [`BootJumpError`] if pre-validation, flash reads, RAM writes,
/// loadable digest verification, or MMU mapping fails.
pub fn load_ram_and_map_mmu_for_soc<
    F: FlashIo,
    C: CacheControl,
    R: RamSink,
    D: CacheMaskControl,
>(
    flash: &mut F,
    cache: &mut C,
    ram: &mut R,
    dport: &mut D,
    image: &VerifiedImage,
    soc: &SocProfile,
) -> Result<(), BootJumpError> {
    let (mmu_plans, plan_count) = prevalidate_and_plan_mmu(soc, ram, image)?;
    let preserve_rtc = ram.preserve_rtc_memory();

    cache.disable_and_flush();
    let mut written_spans = [(0u32, 0u32); MAX_SEGMENTS];
    let mut written_count = 0usize;
    load_ram_segments_and_verify(
        flash,
        ram,
        image,
        preserve_rtc,
        &mut written_spans,
        &mut written_count,
    )?;
    let mut scratch = crate::flash_mmap::BootMmapScratch::new();
    scratch.teardown(cache);

    if let Err(err) = program_mmu_plans(soc, cache, dport, &mmu_plans, plan_count) {
        scrub_written_spans(ram, &written_spans, written_count);
        return Err(err);
    }

    if soc.is_dual_core {
        cache.flush_cache(CpuId::App);
    }
    dport.unmask_flash_cache();
    cache.enable_cache(CpuId::Pro);
    cache.flush_uart0();

    // DEVIATION R8-8: Target architecture cfg gate for Xtensa instruction sync
    // barrier.
    // Approved by Jose Molina on 2026-12-12.
    #[cfg(target_arch = "xtensa")]
    xtensa_instruction_sync_barrier();
    // DEVIATION R8-8: Target architecture cfg gate for RISC-V instruction sync
    // barrier.
    // Approved by Jose Molina on 2026-12-12.
    #[cfg(target_arch = "riscv32")]
    riscv32_instruction_sync_barrier();

    Ok(())
}

/// Copies RAM segments to memory, configures MMU mappings for `ACTIVE_SOC`,
/// and unmasks the flash cache controller.
///
/// # Errors
/// Returns [`BootJumpError`] if pre-validation, flash reads, RAM writes,
/// loadable digest verification, or MMU mapping fails.
pub fn load_ram_and_map_mmu<F: FlashIo, C: CacheControl, R: RamSink, D: CacheMaskControl>(
    flash: &mut F,
    cache: &mut C,
    ram: &mut R,
    dport: &mut D,
    image: &VerifiedImage,
) -> Result<(), BootJumpError> {
    load_ram_and_map_mmu_for_soc(flash, cache, ram, dport, image, &ACTIVE_SOC)
}

/// Orders prior IRAM/MMU data stores ahead of subsequent instruction fetches
/// on Xtensa LX6/LX7 (`memw` + `isync`).
// DEVIATION R8-8: Target architecture cfg gate for Xtensa instruction sync
// barrier.
// Approved by Jose Molina on 2026-12-12.
#[cfg(target_arch = "xtensa")]
#[inline]
fn xtensa_instruction_sync_barrier() {
    // DEVIATION R9-1: Inline assembly barrier required for Xtensa
    // instruction/data sync.
    // Approved by Jose Molina on 2026-12-12.
    // JUSTIFICATION: Xtensa requires explicit `memw` + `isync` barriers so
    // 32-bit data-bus stores into IRAM0 and MMU/cache updates become visible
    // to subsequent instruction fetches.
    // SAFETY: `memw` and `isync` enforce architectural memory and instruction
    // fetch synchronization without touching registers, flags, or stack state.
    unsafe {
        core::arch::asm!("memw", "isync", options(nostack, preserves_flags));
    }
}

/// Orders prior IRAM/MMU data stores ahead of subsequent instruction fetches
/// on RISC-V (`fence rw, rw` + `fence.i`).
// DEVIATION R8-8: Target architecture cfg gate for RISC-V instruction sync
// barrier.
// Approved by Jose Molina on 2026-12-12.
#[cfg(target_arch = "riscv32")]
#[inline]
fn riscv32_instruction_sync_barrier() {
    // DEVIATION R9-1: Inline assembly barrier required for RISC-V
    // instruction/data sync.
    // Approved by Jose Molina on 2026-12-12.
    // JUSTIFICATION: RISC-V requires `fence rw, rw` and `fence.i` so data
    // stores to IRAM and MMU/cache registers are visible to instruction fetch.
    // SAFETY: Architectural fence instructions touch no GPRs, flags, or stack.
    unsafe {
        core::arch::asm!("fence rw, rw", "fence.i", options(nostack, preserves_flags));
    }
}

/// Writes up to `4 - lane_offset` bytes into the 32-bit little-endian word
/// at `word_ptr` using a single 32-bit volatile store (when all four lanes are
/// overwritten) or a 32-bit volatile read-modify-write.
///
/// Preserves unpatched byte lanes via a bitwise mask, returning the number
/// of bytes actually written.
///
/// # Errors
///
/// Returns [`BootJumpError::InvalidRamWrite`] if `word_ptr` overlaps `bytes`.
///
/// # Safety
///
/// - `word_ptr` must be 4-byte aligned and point to valid, writable 32-bit
///   memory.
/// - Unless `lane_offset == 0 && bytes.len() >= 4` (which overwrites all four
///   byte lanes without reading), the 32-bit word at `word_ptr` must also be
///   readable and initialized for the volatile read-modify-write.
/// - The 4-byte word at `word_ptr` must not overlap `bytes`.
/// - `lane_offset` should be strictly less than 4 (values `>= 4` return `0`
///   without accessing memory).
// DEVIATION R9-1: Volatile subword RAM write requires unsafe pointer access.
// Approved by Jose Molina on 2026-12-12.
// JUSTIFICATION: Subword write requires a single 32-bit volatile read and
// write (l32i + s32i) to prevent unaligned bus faults on Xtensa hardware.
// SAFETY: Caller guarantees `word_ptr` is 4-byte aligned, writable,
// non-overlapping with `bytes`, and readable/initialized whenever fewer than
// four lanes are overwritten.
pub(crate) unsafe fn write_partial_word_le(
    word_ptr: *mut u32,
    lane_offset: usize,
    bytes: &[u8],
) -> Result<usize, BootJumpError> {
    if lane_offset >= 4 || bytes.is_empty() {
        return Ok(0);
    }
    let dst_start = word_ptr as usize;
    crate::soc::ensure(
        dst_start != 0
            && (dst_start & 3) == 0
            && !spans_overlap(dst_start, 4, bytes.as_ptr() as usize, bytes.len()),
        BootJumpError::InvalidRamWrite,
    )?;
    let count = core::cmp::min(4 - lane_offset, bytes.len());
    crate::soc::ensure(count <= 4, BootJumpError::InvalidRamWrite)?;
    let mut mask = 0_u32;
    let mut patch = 0_u32;
    for (i, &b) in bytes.iter().take(count).enumerate() {
        let shift = (lane_offset + i) * 8;
        mask |= 0xFF_u32 << shift;
        patch |= u32::from(b) << shift;
    }
    if count == 4 {
        // DEVIATION R9-1: Volatile 32-bit store to aligned RAM word.
        // Approved by Jose Molina on 2026-12-12.
        // JUSTIFICATION: All four byte lanes are overwritten, so a single
        // 32-bit volatile store (s32i) avoids an unnecessary read while
        // preventing unaligned bus faults on Xtensa hardware.
        // SAFETY: Caller guarantees `word_ptr` is 4-byte aligned, writable,
        // and non-overlapping with `bytes`.
        unsafe {
            word_ptr.write_volatile(patch);
        }
    } else {
        // DEVIATION R9-1: Volatile 32-bit RMW on aligned RAM word.
        // Approved by Jose Molina on 2026-12-12.
        // JUSTIFICATION: Subword RMW requires 32-bit volatile read and write.
        // SAFETY: Caller guarantees `word_ptr` is 4-byte aligned, readable,
        // initialized, writable, and non-overlapping with `bytes`.
        unsafe {
            let prev = word_ptr.read_volatile();
            word_ptr.write_volatile((prev & !mask) | patch);
        }
    }
    Ok(count)
}

/// Writes arbitrary byte slices to 32-bit word-aligned memory using 32-bit
/// volatile stores and subword read-modify-write for trailing bytes.
///
/// # Errors
///
/// Returns [`BootJumpError::InvalidRamWrite`] if `dst_words` is unaligned or
/// overlaps `bytes`.
///
/// # Safety
///
/// - `dst_words` must be 4-byte aligned and point to valid, writable memory
///   of at least `bytes.len()` bytes (rounded up to a 4-byte multiple when
///   `bytes.len() % 4 != 0`).
/// - The destination word range `[dst_words, dst_words +
/// bytes.len().div_ceil(4))`
///   must not overlap `bytes`.
/// - When `bytes.len() % 4 != 0`, the partial trailing 32-bit destination
///   word must also be readable and initialized, because updating its written
///   byte lanes performs a 32-bit volatile read-modify-write.
// DEVIATION R9-1: Volatile word-aligned RAM write requires unsafe pointer
// access.
// Approved by Jose Molina on 2026-12-12.
// JUSTIFICATION: Hardware RAM writes require 32-bit aligned volatile store
// sequences to avoid unaligned bus faults on Xtensa architecture.
// SAFETY: Caller guarantees `dst_words` is 4-byte aligned, writable for the
// rounded-up 32-bit word span, non-overlapping with `bytes`, and that any
// trailing partial word is readable and initialized.
pub unsafe fn write_ram_words_32(dst_words: *mut u32, bytes: &[u8]) -> Result<(), BootJumpError> {
    if bytes.is_empty() {
        return Ok(());
    }
    let dst_start = dst_words as usize;
    let dst_bytes = bytes
        .len()
        .checked_add(3)
        .map(|v| v & !3)
        .ok_or(BootJumpError::InvalidRamWrite)?;
    crate::soc::ensure(
        dst_start != 0
            && (dst_start & 3) == 0
            && !spans_overlap(dst_start, dst_bytes, bytes.as_ptr() as usize, bytes.len()),
        BootJumpError::InvalidRamWrite,
    )?;
    let full_words = bytes.len() / 4;
    let (chunks, remainder) = bytes.as_chunks::<4>();
    for (i, &word_bytes) in chunks.iter().enumerate() {
        let val = u32::from_le_bytes(word_bytes);
        // DEVIATION R9-1: Volatile 32-bit store to destination RAM word.
        // Approved by Jose Molina on 2026-12-12.
        // JUSTIFICATION: Volatile 32-bit store (s32i) avoids bus fault.
        // SAFETY: Caller guarantees dst_words.add(i) is in-bounds and writable.
        unsafe {
            dst_words.add(i).write_volatile(val);
        }
    }
    if !remainder.is_empty() {
        // DEVIATION R9-1: Volatile subword tail RMW via write_partial_word_le.
        // Approved by Jose Molina on 2026-12-12.
        // JUSTIFICATION: Subword tail requires 32-bit volatile RMW.
        // SAFETY: Caller guarantees dst_words.add(full_words) is readable,
        // initialized, writable, and non-overlapping with `bytes`.
        let _ = unsafe { write_partial_word_le(dst_words.add(full_words), 0, remainder)? };
        // Tail byte count (< 4) is bounded by as_chunks::<4>().
    }
    Ok(())
}

/// Writes `bytes` to `addr` using strictly 32-bit aligned volatile word stores
/// and aligned read-modify-writes for any unaligned leading/trailing bytes so
/// Xtensa S2/S3 IRAM never traps on subword stores.
///
/// # Errors
/// Returns [`BootJumpError::InvalidRamWrite`] if `addr` is zero, overflows
/// `u32`, or overlaps `bytes`.
///
/// # Safety
/// Caller must guarantee that the rounded 4-byte-aligned word range covering
/// `[addr, addr + bytes.len())` points to valid, writable memory (and is
/// readable/initialized for any partial leading or trailing 32-bit word) and
/// does not overlap `bytes`.
// DEVIATION R9-1: Volatile aligned 32-bit RAM writer requires unsafe pointers.
// Approved by Jose Molina on 2026-12-13.
// DEVIATION R9-2: Raw pointer cast from verified SRAM address.
// Approved by Jose Molina on 2026-12-13.
// JUSTIFICATION: Xtensa S2/S3 IRAM traps on byte/halfword stores; all RAM
// loading must issue 32-bit aligned volatile stores and RMWs.
// SAFETY: Caller guarantees valid, writable, non-overlapping SRAM across the
// rounded 4-byte-aligned destination range.
pub(crate) unsafe fn write_ram_aligned_32(addr: u32, bytes: &[u8]) -> Result<(), BootJumpError> {
    if bytes.is_empty() {
        return Ok(());
    }
    let len_u32 = u32::try_from(bytes.len()).map_err(|_| BootJumpError::InvalidRamWrite)?;
    let end_addr = addr
        .checked_add(len_u32)
        .ok_or(BootJumpError::InvalidRamWrite)?;
    let aligned_start = (addr & !3) as usize;
    let aligned_end = end_addr
        .checked_add(3)
        .map(|v| v & !3)
        .ok_or(BootJumpError::InvalidRamWrite)? as usize;
    let aligned_len = aligned_end
        .checked_sub(aligned_start)
        .ok_or(BootJumpError::InvalidRamWrite)?;
    crate::soc::ensure(
        aligned_start != 0
            && !spans_overlap(
                aligned_start,
                aligned_len,
                bytes.as_ptr() as usize,
                bytes.len(),
            ),
        BootJumpError::InvalidRamWrite,
    )?;
    let lane = (addr & 3) as usize;
    let (next_addr, rest) = if lane != 0 {
        // DEVIATION R9-1: Volatile 32-bit RMW for unaligned leading bytes.
        // Approved by Jose Molina on 2026-12-13.
        // DEVIATION R9-2: Aligned word pointer cast for partial prefix RMW.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Unaligned prefix bytes require 32-bit aligned RMW.
        // SAFETY: Caller guarantees aligned word at `aligned_start` is
        // readable, initialized, writable, and non-overlapping with `bytes`.
        let wrote = unsafe { write_partial_word_le(aligned_start as *mut u32, lane, bytes)? };
        let wrote_u32 = u32::try_from(wrote).map_err(|_| BootJumpError::InvalidRamWrite)?;
        let rem = bytes.get(wrote..).ok_or(BootJumpError::InvalidRamWrite)?;
        let adv = addr
            .checked_add(wrote_u32)
            .ok_or(BootJumpError::InvalidRamWrite)?;
        (adv, rem)
    } else {
        (addr, bytes)
    };
    if !rest.is_empty() {
        // DEVIATION R9-1: Volatile 32-bit word writes for aligned body/tail.
        // Approved by Jose Molina on 2026-12-13.
        // DEVIATION R9-2: Aligned word pointer cast for 32-bit RAM writes.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: 32-bit volatile stores prevent Xtensa IRAM traps.
        // SAFETY: `next_addr` is 4-byte aligned and caller guarantees valid,
        // writable, non-overlapping SRAM across the aligned word range.
        unsafe {
            write_ram_words_32((next_addr as usize) as *mut u32, rest)?;
        }
    }
    Ok(())
}

// DEVIATION R8-8: Target architecture cfg gate for bare-metal RAM sink
// singleton.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
static XTENSA_RAM_SINK_TAKEN: AtomicBool = AtomicBool::new(false);

// DEVIATION R8-8: Target architecture cfg gate for bare-metal DPORT mask
// singleton.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
static XTENSA_DPORT_MASK_TAKEN: AtomicBool = AtomicBool::new(false);

/// RAM sink singleton for Xtensa target that writes verified bytes to SRAM.
// DEVIATION R8-8: Target architecture cfg gate for bare-metal XtensaRamSink
// struct.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
#[derive(Debug)]
pub struct XtensaRamSink {
    _private: (),
}

// DEVIATION R8-8: Target architecture cfg gate for bare-metal XtensaRamSink
// impl.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
impl XtensaRamSink {
    /// Claims exclusive ownership of the Xtensa RAM sink singleton.
    ///
    /// Returns `None` if the singleton has already been claimed.
    ///
    /// # Safety
    ///
    /// The caller must guarantee that bootloader code, stack, `.data`/`.bss`,
    /// and all live Rust references lie strictly outside the ESP32 application
    /// DRAM0/IRAM0 and RTC fast/slow memory ranges accepted by
    /// [`validate_ram_write_span`] (enforced by `linkall.x`, which confines the
    /// bootloader to `0x4007_8000..0x4008_0000` and
    /// `0x3FFF_0030..0x3FFF_7FF0`),
    /// and that APP CPU (Core 1) is held in reset so no concurrent core
    /// accesses those spans.
    #[must_use]
    // DEVIATION R9-1: Bare-metal RAM sink singleton acquisition requires unsafe
    // contract.
    // Approved by Jose Molina on 2026-12-12.
    pub unsafe fn take() -> Option<Self> {
        if crate::soc::claim_singleton(&XTENSA_RAM_SINK_TAKEN) {
            Some(Self { _private: () })
        } else {
            None
        }
    }
}

// DEVIATION R8-8: Target architecture cfg gate for bare-metal RamSink trait
// impl.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
impl RamSink for XtensaRamSink {
    fn write_ram(&mut self, addr: u32, bytes: &[u8]) -> Result<(), BootJumpError> {
        validate_ram_write_span(addr, bytes.len())?;
        if bytes.is_empty() {
            return Ok(());
        }
        crate::soc::ensure(
            !spans_overlap(
                addr as usize,
                bytes.len(),
                bytes.as_ptr() as usize,
                bytes.len(),
            ),
            BootJumpError::InvalidRamWrite,
        )?;
        let aligned_word = (addr as usize) as *mut u32;
        // DEVIATION R9-1: Volatile RAM segment write via write_ram_words_32.
        // Approved by Jose Molina on 2026-12-12.
        // JUSTIFICATION: Aligned segment payload writes require 32-bit
        // volatile store sequences on Xtensa SRAM and RTC memory.
        // SAFETY: `validate_ram_write_span` verified `addr != 0`, 4-byte
        // alignment of both `addr` and `bytes.len()`, no `u32` wrap, and
        // strict membership in allowlisted application DRAM0, IRAM0, or RTC
        // fast/slow memory spans; `spans_overlap` verified `[addr, addr + len)`
        // does not overlap `bytes`; and `unsafe fn XtensaRamSink::take`
        // established that bootloader code, stack, and live Rust references
        // lie strictly outside those spans with APP CPU held in reset.
        unsafe {
            write_ram_words_32(aligned_word, bytes)?;
        }
        Ok(())
    }

    fn preserve_rtc_memory(&self) -> bool {
        let reason = crate::rom_boundary::rom_rtc_get_reset_reason(CpuId::Pro);
        is_deep_sleep_wake_reset(reason)
    }

    fn chip_revision_full(&self) -> Option<u16> {
        const EFUSE_BLK0_RDATA3_REG: u32 = 0x3FF5_A00C;
        const EFUSE_BLK0_RDATA5_REG: u32 = 0x3FF5_A014;
        const APB_CTRL_DATE_REG: u32 = 0x3FF6_607C;
        // JUSTIFICATION: Chip revision lives in eFuse and APB_CTRL MMIO.
        // SAFETY: The three addresses are valid, 4-byte-aligned, read-only
        // (for this purpose) ESP32 MMIO registers; volatile reads have no
        // side effects.
        let (rdata3, rdata5, apb_date) = unsafe {
            (
                (EFUSE_BLK0_RDATA3_REG as *const u32).read_volatile(),
                (EFUSE_BLK0_RDATA5_REG as *const u32).read_volatile(),
                (APB_CTRL_DATE_REG as *const u32).read_volatile(),
            )
        };
        Some(crate::image_verify::decode_esp32_chip_revision_full(
            rdata3, rdata5, apb_date,
        ))
    }
}

/// DPORT cache mask controller singleton for Xtensa hardware.
// DEVIATION R8-8: Target architecture cfg gate for bare-metal XtensaDportMask
// struct.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
#[derive(Debug)]
pub struct XtensaDportMask {
    _private: (),
}

// DEVIATION R8-8: Target architecture cfg gate for bare-metal XtensaDportMask
// impl.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
impl XtensaDportMask {
    /// Claims exclusive ownership of the Xtensa DPORT mask singleton.
    ///
    /// Returns `None` if the singleton has already been claimed.
    #[must_use]
    pub fn take() -> Option<Self> {
        if crate::soc::claim_singleton(&XTENSA_DPORT_MASK_TAKEN) {
            Some(Self { _private: () })
        } else {
            None
        }
    }
}

// DEVIATION R8-8: Target architecture cfg gate for bare-metal CacheMaskControl
// impl.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
impl CacheMaskControl for XtensaDportMask {
    fn set_app_mmu_ia_clr(&mut self, enabled: bool) {
        // DEVIATION R9-1: Volatile MMIO RMW on DPORT_APP_CACHE_CTRL1_REG.
        // Approved by Jose Molina on 2026-12-12.
        // JUSTIFICATION: Toggling APP MMU invalid-access clear bit in DPORT
        // hardware MMIO register around `mmu_init(1)`.
        // SAFETY: `DPORT_APP_CACHE_CTRL1_REG` is a valid 4-byte-aligned
        // ESP32 MMIO register owned exclusively by this singleton.
        unsafe {
            let app_ctrl1 = DPORT_APP_CACHE_CTRL1_REG as *mut u32;
            let cur = app_ctrl1.read_volatile();
            let next = if enabled {
                cur | DPORT_APP_CACHE_MMU_IA_CLR
            } else {
                cur & !DPORT_APP_CACHE_MMU_IA_CLR
            };
            app_ctrl1.write_volatile(next);
        }
    }

    fn unmask_flash_cache(&mut self) {
        // DEVIATION R9-1: Volatile MMIO RMW on DPORT cache control registers.
        // Approved by Jose Molina on 2026-12-12.
        // JUSTIFICATION: Modifying hardware DPORT MMIO to unmask flash cache.
        // SAFETY: DPORT cache control register addresses are valid ESP32 MMIO
        // owned exclusively by this singleton.
        unsafe {
            let pro_reg = DPORT_PRO_CACHE_CTRL1_REG as *mut u32;
            let app_reg = DPORT_APP_CACHE_CTRL1_REG as *mut u32;
            pro_reg.write_volatile(pro_reg.read_volatile() & !DPORT_CACHE_MASK_FLASH_BITS);
            app_reg.write_volatile(app_reg.read_volatile() & !DPORT_CACHE_MASK_FLASH_BITS);
        }
    }
}

/// Xtensa `PS` handoff value: `PS.WOE = 1` (bit 18), `PS.UM = 1` (bit 5),
/// `PS.INTLEVEL = 0` (bits `3:0`, `ThreadMode` for `esp-hal`, while
/// `INTENABLE = 0` keeps all interrupts masked), with `PS.EXCM = 0`,
/// `PS.CALLINC = 0`, and `PS.OWB = 0`.
// DEVIATION R8-8: Target architecture cfg gate for Xtensa PS handoff constant.
// Approved by Jose Molina on 2026-12-12.
#[cfg(target_arch = "xtensa")]
const XTENSA_HANDOFF_PS: u32 = (1 << 18) | (1 << 5);

/// Hands off control to the application entry point after masking interrupts,
/// discarding all bootloader register-window frames in `WINDOWSTART`, setting
/// a clean Windowed ABI `PS`, and emitting `memw; isync; rsync` barriers.
///
/// # Safety
///
/// The entry address must point to a valid Xtensa Windowed ABI entry point
/// inside a verified executable segment whose RAM/MMU state has been prepared.
// DEVIATION R8-8: Target architecture cfg gate for bare-metal entry handoff.
// Approved by Jose Molina on 2026-12-12.
// JUSTIFICATION: Target handoff requires direct machine jump to entry point
// with architectural interrupt masking and register-window cleanup.
// SAFETY: Entry address is validated both during image verification and
// against `is_valid_executable_addr` immediately before branching.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
// DEVIATION R9-1: Bare-metal entry handoff requires unsafe diverging jump.
// Approved by Jose Molina on 2026-12-12.
pub unsafe fn jump_to_entry(entry_addr: u32) -> ! {
    if !is_valid_executable_addr_for_soc(&ACTIVE_SOC, entry_addr) {
        // DEVIATION R9-1: Fault reset steals TargetWdtMmio to halt on invalid
        // entry.
        // Approved by Jose Molina on 2026-12-12.
        // JUSTIFICATION: Diverging fault reset on invalid entry address.
        // SAFETY: Single-core boot CPU with interrupts masked; execution
        // diverges immediately inside `sw_reset_and_halt`.
        let mut wdt = unsafe { crate::soc::TargetWdtMmio::steal() };
        crate::wdt::sw_reset_and_halt(&mut wdt);
    }
    // DEVIATION R9-1: Bare-metal inline assembly jump to verified entry
    // address.
    // Approved by Jose Molina on 2026-12-12.
    // SAFETY: Caller and `is_valid_executable_addr` validated `entry_addr`.
    unsafe { jump_to_verified_addr_asm(entry_addr) }
}

/// Transfers control to a validated RTC deep-sleep wake stub.
///
/// # Safety
///
/// The entry address must point to a valid target-ABI wake stub inside RTC
/// FAST IRAM or RTC SLOW memory with a matching RTC memory CRC.
// DEVIATION R8-8: Target architecture cfg gate for bare-metal wake-stub
// handoff.
// Approved by Jose Molina on 2026-12-12.
// JUSTIFICATION: Target handoff requires direct machine jump to wake stub
// with architectural interrupt masking and pipeline synchronization.
// SAFETY: Entry address is validated against `is_valid_rtc_wake_stub_addr`
// immediately before branching.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
// DEVIATION R9-1: Bare-metal wake-stub handoff requires unsafe diverging jump.
// Approved by Jose Molina on 2026-12-12.
pub unsafe fn jump_to_wake_stub(entry_addr: u32) -> ! {
    if !is_valid_rtc_wake_stub_addr(entry_addr) {
        // DEVIATION R9-1: Fault reset steals TargetWdtMmio to halt on invalid
        // wake stub.
        // Approved by Jose Molina on 2026-12-12.
        // JUSTIFICATION: Diverging fault reset on invalid wake stub address.
        // SAFETY: Single-core boot CPU with interrupts masked; execution
        // diverges immediately inside `sw_reset_and_halt`.
        let mut wdt = unsafe { crate::soc::TargetWdtMmio::steal() };
        crate::wdt::sw_reset_and_halt(&mut wdt);
    }
    // DEVIATION R9-1: Bare-metal inline assembly jump to verified wake stub.
    // Approved by Jose Molina on 2026-12-12.
    // SAFETY: Caller and `is_valid_rtc_wake_stub_addr` validated `entry_addr`.
    unsafe { jump_to_verified_addr_asm(entry_addr) }
}

// DEVIATION R8-8: Target architecture cfg gate for Xtensa assembly handoff.
// Approved by Jose Molina on 2026-12-12.
// JUSTIFICATION: Direct Xtensa assembly handoff shared by `jump_to_entry` and
// `jump_to_wake_stub`.
// SAFETY: Callers validate `entry_addr` against the appropriate executable
// region before calling this function.
#[cfg(target_arch = "xtensa")]
// DEVIATION R9-1: Bare-metal Xtensa inline assembly jump helper.
// Approved by Jose Molina on 2026-12-12.
unsafe fn jump_to_verified_addr_asm(entry_addr: u32) -> ! {
    // DEVIATION R9-1: Inline assembly required for Xtensa window cleanup and jx
    // handoff.
    // Approved by Jose Molina on 2026-12-12.
    // JUSTIFICATION: Replacing a windowed `callx4` with a diverging inline
    // assembly handoff masks interrupts, clears `WINDOWSTART` to
    // `1 << WINDOWBASE` so no bootloader caller frame can ever spill into
    // `0x3FFF_5FF0..0x3FFF_7FF0`, clears `PS.EXCM`/`PS.CALLINC` with
    // `PS.WOE = 1`, zeroes `a0`, synchronizes instruction/data/SR pipelines,
    // and jumps directly via `jx`.
    // SAFETY: `entry_addr` is verified non-zero and inside an executable ESP32
    // memory region, caller guarantees valid Xtensa Windowed ABI code there,
    // operands are pinned to `a8`/`a9` (untouched by the setup instructions),
    // and `options(noreturn)` guarantees modified architectural registers are
    // never observed by compiled Rust code.
    unsafe {
        core::arch::asm!(
            "rsil a0, 15",
            "movi a0, 0",
            "wsr.intenable a0",
            "wsr.ps a9",
            "rsync",
            "rsr.windowbase a0",
            "ssl a0",
            "movi a0, 1",
            "sll a0, a0",
            "wsr.windowstart a0",
            "movi a0, 0",
            "memw",
            "isync",
            "rsync",
            "jx a8",
            in("a8") entry_addr as usize,
            in("a9") XTENSA_HANDOFF_PS,
            options(noreturn),
        );
    }
}

// DEVIATION R8-8: Target architecture cfg gate for RISC-V assembly handoff.
// Approved by Jose Molina on 2026-12-12.
// JUSTIFICATION: Direct RISC-V assembly handoff shared by `jump_to_entry` and
// `jump_to_wake_stub`.
// SAFETY: Callers validate `entry_addr` against the appropriate executable
// region before calling this function.
#[cfg(target_arch = "riscv32")]
// DEVIATION R9-1: Bare-metal RISC-V inline assembly jump helper.
// Approved by Jose Molina on 2026-12-12.
unsafe fn jump_to_verified_addr_asm(entry_addr: u32) -> ! {
    // DEVIATION R9-1: Inline assembly required for RISC-V interrupt disable and
    // jr handoff.
    // Approved by Jose Molina on 2026-12-12.
    // JUSTIFICATION: Diverging inline assembly handoff disables machine
    // interrupts (`mie` and `mstatus.MIE`), flushes data/instruction pipelines,
    // and branches to the verified entry address in `a0`.
    // SAFETY: `entry_addr` is verified non-zero and inside an executable SoC
    // memory region, and `options(noreturn)` guarantees modified registers are
    // never observed by compiled Rust code.
    unsafe {
        core::arch::asm!(
            "csrw mie, zero",
            "csrci mstatus, 8",
            "fence rw, rw",
            "fence.i",
            "jr a0",
            in("a0") entry_addr as usize,
            options(noreturn),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image_verify::test_support::build_test_image;
    use crate::image_verify::verify_app_image;
    use crate::image_verify::LoadableDigest;
    use crate::image_verify::VerifiedSegment;
    use crate::image_verify::MAX_SEGMENTS;
    use crate::image_verify::SOC_RTC_SLOW_LOW;
    use crate::rom_boundary::MockFlash;

    #[test]
    fn test_mmu_profile_parameterization_s3_c6_p4() {
        use crate::soc::ESP32C6_PROFILE;
        use crate::soc::ESP32P4_PROFILE;
        use crate::soc::ESP32S3_PROFILE;

        // 1. ESP32-S3: 64 MiB XIP, 64 KiB pages, dual-core maps PRO + APP.
        let s3_plan = compute_mmu_mapping_for_profile(
            &ESP32S3_PROFILE,
            0x0200_0000,
            0x4200_0000,
            0x0002_0000,
            64 * 1024 * 1024,
        )
        .expect("s3 64MiB IROM mapping");
        assert_eq!(s3_plan.vaddr_aligned, 0x4200_0000);
        assert_eq!(s3_plan.paddr_aligned, 0x0200_0000);
        assert_eq!(s3_plan.page_count, 2);
        let mut s3_cache = RecordingCache::default();
        let mut s3_mask = TestCacheMask::new();
        let mut s3_plans = [None; MAX_SEGMENTS];
        s3_plans[0] = Some(s3_plan);
        program_mmu_plans(&ESP32S3_PROFILE, &mut s3_cache, &mut s3_mask, &s3_plans, 1)
            .expect("s3 program");
        assert_eq!(s3_cache.mmu_init_count, 2);
        assert_eq!(s3_cache.map_calls, 2);
        assert_eq!(s3_cache.mapped_cpus[0], CpuId::Pro.as_u32());
        assert_eq!(s3_cache.mapped_cpus[1], CpuId::App.as_u32());
        assert_eq!(s3_mask.ia_clr_count, 2);

        // 2. ESP32-C6: 32 KiB pages, single-core -> ZERO CpuId::App calls!
        let c6_plan = compute_mmu_mapping_for_profile(
            &ESP32C6_PROFILE,
            0x0001_0000,
            0x4200_0000,
            0x0001_0000,
            16 * 1024 * 1024,
        )
        .expect("c6 32KiB mapping");
        assert_eq!(c6_plan.vaddr_aligned, 0x4200_0000);
        assert_eq!(c6_plan.paddr_aligned, 0x0001_0000);
        assert_eq!(c6_plan.page_count, 2);
        let mut c6_cache = RecordingCache::default();
        let mut c6_mask = TestCacheMask::new();
        let mut c6_plans = [None; MAX_SEGMENTS];
        c6_plans[0] = Some(c6_plan);
        program_mmu_plans(&ESP32C6_PROFILE, &mut c6_cache, &mut c6_mask, &c6_plans, 1)
            .expect("c6 program");
        assert_eq!(c6_cache.mmu_init_count, 1);
        assert_eq!(c6_cache.mmu_inits[0], CpuId::Pro.as_u32());
        assert_eq!(c6_cache.map_calls, 1);
        assert_eq!(c6_cache.mapped_cpus[0], CpuId::Pro.as_u32());
        assert_eq!(c6_mask.ia_clr_count, 0);

        // 3. ESP32-P4: 0x4000_0000 unified XIP, 64 KiB pages, dual-core.
        let p4_plan = compute_mmu_mapping_for_profile(
            &ESP32P4_PROFILE,
            0x0010_0000,
            0x4000_0000,
            0x0002_0000,
            64 * 1024 * 1024,
        )
        .expect("p4 unified XIP mapping");
        assert_eq!(p4_plan.vaddr_aligned, 0x4000_0000);
        assert_eq!(p4_plan.paddr_aligned, 0x0010_0000);
        assert_eq!(p4_plan.page_count, 2);
        let mut p4_cache = RecordingCache::default();
        let mut p4_mask = TestCacheMask::new();
        let mut p4_plans = [None; MAX_SEGMENTS];
        p4_plans[0] = Some(p4_plan);
        program_mmu_plans(&ESP32P4_PROFILE, &mut p4_cache, &mut p4_mask, &p4_plans, 1)
            .expect("p4 program");
        assert_eq!(p4_cache.mmu_init_count, 2);
        assert_eq!(p4_cache.map_calls, 2);
        assert_eq!(p4_cache.mapped_cpus[0], CpuId::Pro.as_u32());
        assert_eq!(p4_cache.mapped_cpus[1], CpuId::App.as_u32());
    }

    #[test]
    fn test_compute_mmu_mapping_aligned_and_unaligned() {
        // Aligned 64 KiB page
        let plan_aligned =
            compute_mmu_mapping(0x20000, 0x3F40_0000, 0x1_0000).expect("aligned mapping");
        assert_eq!(plan_aligned.vaddr_aligned, 0x3F40_0000);
        assert_eq!(plan_aligned.paddr_aligned, 0x20000);
        assert_eq!(plan_aligned.page_count, 1);

        // Unaligned by +0x20 bytes crossing page boundary
        let plan_unaligned =
            compute_mmu_mapping(0x20020, 0x3F40_0020, 0x1_0000).expect("unaligned mapping");
        assert_eq!(plan_unaligned.vaddr_aligned, 0x3F40_0000);
        assert_eq!(plan_unaligned.paddr_aligned, 0x20000);
        assert_eq!(plan_unaligned.page_count, 2);

        // Zero length
        let plan_zero = compute_mmu_mapping(0x20000, 0x3F40_0000, 0).expect("zero-length mapping");
        assert_eq!(plan_zero.page_count, 0);

        // Intra-page parity mismatch rejected
        assert_eq!(
            compute_mmu_mapping(0x20020, 0x3F40_0040, 0x1000),
            Err(BootJumpError::MmuMappingInvalid)
        );

        // u32 overflow rejected without wrapping
        assert_eq!(
            compute_mmu_mapping(0x20000, 0x3F40_0000, u32::MAX),
            Err(BootJumpError::MmuMappingInvalid)
        );

        // Exceeds DROM upper bound rejected
        assert_eq!(
            compute_mmu_mapping(0x20000, 0x3F7F_0000, 0x2_0000),
            Err(BootJumpError::MmuMappingInvalid)
        );

        // Exceeds 16 MiB flash bound rejected
        assert_eq!(
            compute_mmu_mapping(0xFF_0000, 0x3F40_0000, 0x2_0000),
            Err(BootJumpError::MmuMappingInvalid)
        );

        // Virtual address outside DROM/IROM rejected
        assert_eq!(
            compute_mmu_mapping(0x20000, 0x4008_0000, 0x1000),
            Err(BootJumpError::MmuMappingInvalid)
        );
    }

    #[test]
    fn test_validate_ram_write_span_hardening() {
        assert_eq!(validate_ram_write_span(0x4008_0000, 64), Ok(()));
        assert_eq!(validate_ram_write_span(0x3FFB_0000, 64), Ok(()));
        assert_eq!(validate_ram_write_span(0x4008_0000, 0), Ok(()));

        // Unaligned address or length
        assert_eq!(
            validate_ram_write_span(0x4008_0001, 64),
            Err(BootJumpError::InvalidRamWrite)
        );
        assert_eq!(
            validate_ram_write_span(0x4008_0000, 62),
            Err(BootJumpError::InvalidRamWrite)
        );

        // NULL / wrap-to-NULL
        assert_eq!(
            validate_ram_write_span(0, 4),
            Err(BootJumpError::InvalidRamWrite)
        );
        assert_eq!(
            validate_ram_write_span(0xFFFF_FFFC, 8),
            Err(BootJumpError::InvalidRamWrite)
        );

        // MMIO & bootloader SRAM rejected
        assert_eq!(
            validate_ram_write_span(0x3FF0_0040, 4),
            Err(BootJumpError::InvalidRamWrite)
        );
        assert_eq!(
            validate_ram_write_span(0x3FFF_0000, 4),
            Err(BootJumpError::InvalidRamWrite)
        );
        assert_eq!(
            validate_ram_write_span(0x4007_8000, 4),
            Err(BootJumpError::InvalidRamWrite)
        );

        // Zero-length spans must still enforce null, alignment, and allowlist
        // checks
        assert_eq!(validate_ram_write_span(0x3FFB_0000, 0), Ok(()));
        assert_eq!(validate_ram_write_span(SOC_RTC_SLOW_LOW, 0), Ok(()));
        assert_eq!(
            validate_ram_write_span(0, 0),
            Err(BootJumpError::InvalidRamWrite)
        );
        assert_eq!(
            validate_ram_write_span(0x4008_0001, 0),
            Err(BootJumpError::InvalidRamWrite)
        );
        assert_eq!(
            validate_ram_write_span(0x3FF0_0040, 0),
            Err(BootJumpError::InvalidRamWrite)
        );
        assert_eq!(
            validate_ram_write_span(0x3FFF_0000, 0),
            Err(BootJumpError::InvalidRamWrite)
        );
    }

    struct TestRamSink {
        written_bytes: [u8; 128],
        write_len: usize,
        last_addr: u32,
        write_addrs: [u32; 16],
        write_count: usize,
        deep_sleep_wake: bool,
        chip_rev: Option<u16>,
    }

    impl TestRamSink {
        fn new() -> Self {
            Self {
                written_bytes: [0u8; 128],
                write_len: 0,
                last_addr: 0,
                write_addrs: [0u32; 16],
                write_count: 0,
                deep_sleep_wake: false,
                chip_rev: None,
            }
        }

        fn wrote_to(&self, addr: u32) -> bool {
            self.write_addrs[..self.write_count].contains(&addr)
        }
    }

    impl RamSink for TestRamSink {
        fn write_ram(&mut self, addr: u32, bytes: &[u8]) -> Result<(), BootJumpError> {
            validate_ram_write_span(addr, bytes.len())?;
            self.last_addr = addr;
            if self.write_count < self.write_addrs.len() {
                self.write_addrs[self.write_count] = addr;
                self.write_count += 1;
            }
            for &b in bytes {
                if self.write_len < self.written_bytes.len() {
                    self.written_bytes[self.write_len] = b;
                    self.write_len += 1;
                }
            }
            Ok(())
        }

        fn preserve_rtc_memory(&self) -> bool {
            self.deep_sleep_wake
        }

        fn chip_revision_full(&self) -> Option<u16> {
            self.chip_rev
        }
    }

    /// Computes the expected loadable digest for hand-built test images.
    fn loadable_digest_of(segments: &[(u32, &[u8])]) -> [u8; 32] {
        let mut digest = LoadableDigest::new();
        for &(addr, payload) in segments {
            digest.begin_segment(addr, payload.len() as u32);
            digest.update(payload);
        }
        digest.finalize()
    }

    struct TestCacheMask {
        unmasked: bool,
        ia_clr_events: [bool; 8],
        ia_clr_count: usize,
    }

    impl TestCacheMask {
        const fn new() -> Self {
            Self {
                unmasked: false,
                ia_clr_events: [false; 8],
                ia_clr_count: 0,
            }
        }
    }

    impl CacheMaskControl for TestCacheMask {
        fn set_app_mmu_ia_clr(&mut self, enabled: bool) {
            if self.ia_clr_count < self.ia_clr_events.len() {
                self.ia_clr_events[self.ia_clr_count] = enabled;
                self.ia_clr_count += 1;
            }
        }

        fn unmask_flash_cache(&mut self) {
            self.unmasked = true;
        }
    }

    #[derive(Default)]
    struct RecordingCache {
        disabled_and_flushed: bool,
        mmu_inits: [u32; 4],
        mmu_init_count: usize,
        map_calls: usize,
        mapped_cpus: [u32; 4],
        mapped_vaddr: [u32; 4],
        mapped_paddr: [u32; 4],
        mapped_pages: [u32; 4],
        flushed_cpus: [u32; 4],
        flush_count: usize,
        enabled_cpu: Option<u32>,
        uart_flushed: bool,
    }

    impl CacheControl for RecordingCache {
        fn disable_and_flush(&mut self) {
            self.disabled_and_flushed = true;
        }

        fn mmu_init(&mut self, cpu: CpuId) {
            if self.mmu_init_count < self.mmu_inits.len() {
                self.mmu_inits[self.mmu_init_count] = cpu.as_u32();
                self.mmu_init_count += 1;
            }
        }

        fn mmu_map_pages(&mut self, cpu: CpuId, vaddr: u32, paddr: u32, page_count: u32) -> bool {
            if self.map_calls < self.mapped_cpus.len() {
                self.mapped_cpus[self.map_calls] = cpu.as_u32();
                self.mapped_vaddr[self.map_calls] = vaddr;
                self.mapped_paddr[self.map_calls] = paddr;
                self.mapped_pages[self.map_calls] = page_count;
            }
            self.map_calls += 1;
            true
        }

        fn flush_cache(&mut self, cpu: CpuId) {
            if self.flush_count < self.flushed_cpus.len() {
                self.flushed_cpus[self.flush_count] = cpu.as_u32();
                self.flush_count += 1;
            }
        }

        fn enable_cache(&mut self, cpu: CpuId) {
            self.enabled_cpu = Some(cpu.as_u32());
        }

        fn flush_uart0(&mut self) {
            self.uart_flushed = true;
        }

        fn delay_us(&mut self, _us: u32) {}
    }

    #[test]
    fn test_load_ram_and_map_mmu_full_sequence() {
        let mut flash = MockFlash::<2>::new();
        let ram_payload = [0x55u8; 64];
        flash
            .write_raw(0x100, &ram_payload)
            .expect("write_raw failed");

        let mut segments: [Option<VerifiedSegment>; MAX_SEGMENTS] = [None; MAX_SEGMENTS];
        segments[0] = Some(VerifiedSegment::new_for_test(
            0x100,
            0x4008_0000,
            64,
            SegmentKind::RamLoad,
        ));
        segments[1] = Some(VerifiedSegment::new_for_test(
            0x20020,
            0x3F40_0020,
            0x8000,
            SegmentKind::DromMap,
        ));

        let image = VerifiedImage::new_for_test(0x4008_0000, 2, segments, 0x30000)
            .with_loadable_digest_for_test(loadable_digest_of(&[(0x4008_0000, &ram_payload)]));

        let mut cache = RecordingCache::default();
        let mut ram = TestRamSink::new();
        let mut dport = TestCacheMask::new();

        load_ram_and_map_mmu(&mut flash, &mut cache, &mut ram, &mut dport, &image)
            .expect("load_ram_and_map_mmu should succeed");

        // Verify RAM loading
        assert_eq!(ram.write_len, 64);
        assert_eq!(&ram.written_bytes[..64], &ram_payload[..]);

        // Verify Cache flush, MMU init parity, APP IA clear, and MMU map
        assert!(cache.disabled_and_flushed);
        assert_eq!(cache.mmu_init_count, 3);
        assert_eq!(&cache.mmu_inits[..3], &[0, 0, 1]);
        assert_eq!(dport.ia_clr_count, 2);
        assert_eq!(&dport.ia_clr_events[..2], &[true, false]);
        assert_eq!(cache.map_calls, 2); // CPU 0 and CPU 1
        assert_eq!(&cache.mapped_cpus[..2], &[0, 1]);
        assert_eq!(cache.mapped_vaddr[0], 0x3F40_0000);
        assert_eq!(cache.mapped_paddr[0], 0x20000);
        assert_eq!(cache.mapped_pages[0], 1);
        assert_eq!(cache.mapped_vaddr[1], 0x3F40_0000);
        assert_eq!(cache.mapped_paddr[1], 0x20000);
        assert_eq!(cache.mapped_pages[1], 1);
        assert_eq!(cache.flush_count, 2);
        assert_eq!(cache.flushed_cpus[..2], [0, 1]);

        // Verify DPORT cache unmask and re-enable
        assert!(dport.unmasked);
        assert_eq!(cache.enabled_cpu, Some(0));
        assert!(cache.uart_flushed);
    }

    #[test]
    fn test_load_ram_prevalidates_before_mutating_state() {
        let mut flash = MockFlash::<2>::new();
        let ram_payload = [0x55u8; 64];
        flash.write_raw(0x100, &ram_payload).expect("write_raw");

        // Valid RAM segment paired with invalid MMU segment (parity mismatch)
        let mut segments: [Option<VerifiedSegment>; MAX_SEGMENTS] = [None; MAX_SEGMENTS];
        segments[0] = Some(VerifiedSegment::new_for_test(
            0x100,
            0x4008_0000,
            64,
            SegmentKind::RamLoad,
        ));
        segments[1] = Some(VerifiedSegment::new_for_test(
            0x20020,
            0x3F40_0040,
            0x8000,
            SegmentKind::DromMap,
        ));
        let image = VerifiedImage::new_for_test(0x4008_0000, 2, segments, 0x30000);

        let mut cache = RecordingCache::default();
        let mut ram = TestRamSink::new();
        let mut dport = TestCacheMask::new();

        let err = load_ram_and_map_mmu(&mut flash, &mut cache, &mut ram, &mut dport, &image)
            .expect_err("must reject invalid MMU plan before mutating RAM");
        assert_eq!(err, BootJumpError::MmuMappingInvalid);
        assert_eq!(ram.write_len, 0);
        assert!(!cache.disabled_and_flushed);
        assert!(!dport.unmasked);
    }

    #[test]
    fn test_load_ram_rejects_zero_entry_addr() {
        let mut flash = MockFlash::<2>::new();
        let mut segments: [Option<VerifiedSegment>; MAX_SEGMENTS] = [None; MAX_SEGMENTS];
        segments[0] = Some(VerifiedSegment::new_for_test(
            0x100,
            0x4008_0000,
            64,
            SegmentKind::RamLoad,
        ));
        let image = VerifiedImage::new_for_test(0, 1, segments, 0x200);

        let mut cache = RecordingCache::default();
        let mut ram = TestRamSink::new();
        let mut dport = TestCacheMask::new();

        let err = load_ram_and_map_mmu(&mut flash, &mut cache, &mut ram, &mut dport, &image)
            .expect_err("must reject zero entry address");
        assert_eq!(err, BootJumpError::InvalidEntryAddress);
        assert_eq!(ram.write_len, 0);
        assert!(!cache.disabled_and_flushed);
    }

    #[test]
    fn test_write_ram_words_32_short_8byte_iram_tail() {
        let mut mem = [0xDEAD_BEEFu32; 8];
        let payload: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
        // JUSTIFICATION: Test verifies 32-bit word-aligned RAM writing.
        // SAFETY: `mem` contains 8 u32 words (32 bytes), payload is 8 bytes.
        unsafe {
            write_ram_words_32(mem.as_mut_ptr(), &payload).expect("write_ram_words_32");
        }
        assert_eq!(mem[0], u32::from_le_bytes([1, 2, 3, 4]));
        assert_eq!(mem[1], u32::from_le_bytes([5, 6, 7, 8]));
        for &word in &mem[2..8] {
            assert_eq!(word, 0xDEAD_BEEF);
        }
    }

    #[test]
    fn test_write_ram_words_32_full_64_and_subword_rmw() {
        // 64-byte write (16 full 32-bit words).
        let mut mem_64 = [0xDEAD_BEEFu32; 20];
        let payload_64 = [0xA5u8; 64];
        // JUSTIFICATION: Test verifies 64-byte aligned volatile word writes.
        // SAFETY: `mem_64` has 20 words (80 bytes); payload is 64 bytes.
        unsafe {
            write_ram_words_32(mem_64.as_mut_ptr(), &payload_64).expect("write_ram_words_32");
        }
        for &word in &mem_64[..16] {
            assert_eq!(word, 0xA5A5_A5A5);
        }
        for &word in &mem_64[16..20] {
            assert_eq!(word, 0xDEAD_BEEF);
        }

        // 12-byte write (3 full 32-bit words).
        let mut mem_12 = [0xDEAD_BEEFu32; 4];
        let payload_12: [u8; 12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        // JUSTIFICATION: Test verifies 12-byte aligned volatile word writes.
        // SAFETY: `mem_12` has 4 words (16 bytes); payload is 12 bytes.
        unsafe {
            write_ram_words_32(mem_12.as_mut_ptr(), &payload_12).expect("write_ram_words_32");
        }
        assert_eq!(mem_12[0], u32::from_le_bytes([1, 2, 3, 4]));
        assert_eq!(mem_12[1], u32::from_le_bytes([5, 6, 7, 8]));
        assert_eq!(mem_12[2], u32::from_le_bytes([9, 10, 11, 12]));
        assert_eq!(mem_12[3], 0xDEAD_BEEF);

        // 10-byte write (2 full words + 2-byte tail RMW preserving upper 16
        // bits).
        let mut mem_10 = [0xDEAD_BEEFu32; 4];
        let payload_10: [u8; 10] = [1, 2, 3, 4, 5, 6, 7, 8, 0x34, 0x12];
        // JUSTIFICATION: Test verifies subword RMW preserving untouched lanes.
        // SAFETY: `mem_10` has 4 words (16 bytes); payload is 10 bytes.
        unsafe {
            write_ram_words_32(mem_10.as_mut_ptr(), &payload_10).expect("write_ram_words_32");
        }
        assert_eq!(mem_10[0], u32::from_le_bytes([1, 2, 3, 4]));
        assert_eq!(mem_10[1], u32::from_le_bytes([5, 6, 7, 8]));
        // Word 2: lower 16 bits are [0x34, 0x12], upper 16 bits preserved from
        // 0xDEAD_BEEF (0xDEAD).
        assert_eq!(mem_10[2], 0xDEAD_1234);
        assert_eq!(mem_10[3], 0xDEAD_BEEF);
    }

    #[test]
    fn test_load_ram_72_byte_segment_with_8_byte_tail() {
        let mut flash = MockFlash::<2>::new();
        let mut ram_payload = [0x55u8; 72];
        for (idx, b) in ram_payload.iter_mut().enumerate() {
            *b = (idx & 0xFF) as u8;
        }
        flash
            .write_raw(0x100, &ram_payload)
            .expect("write_raw failed");

        let mut segments: [Option<VerifiedSegment>; MAX_SEGMENTS] = [None; MAX_SEGMENTS];
        segments[0] = Some(VerifiedSegment::new_for_test(
            0x100,
            0x4008_0000,
            72,
            SegmentKind::RamLoad,
        ));

        let image = VerifiedImage::new_for_test(0x4008_0000, 1, segments, 0x30000)
            .with_loadable_digest_for_test(loadable_digest_of(&[(0x4008_0000, &ram_payload)]));

        let mut cache = RecordingCache::default();
        let mut ram = TestRamSink::new();
        let mut dport = TestCacheMask::new();

        load_ram_and_map_mmu(&mut flash, &mut cache, &mut ram, &mut dport, &image)
            .expect("load_ram_and_map_mmu should succeed");

        assert_eq!(ram.write_len, 72);
        assert_eq!(&ram.written_bytes[..72], &ram_payload[..]);
        assert_eq!(ram.last_addr, 0x4008_0040);
    }

    #[test]
    fn test_write_partial_word_le_unaligned_lanes() {
        // lane_offset = 1, 2 bytes into 0xDEAD_BEEF
        let mut word = 0xDEAD_BEEFu32;
        let slice1 = &[0x11, 0x22];
        let ptr1 = &mut word as *mut u32;
        // JUSTIFICATION: Test verifies subword RMW at lane offset 1.
        // SAFETY: Pointer is valid aligned stack allocation.
        let written = unsafe { write_partial_word_le(ptr1, 1, slice1) }.expect("partial word");
        assert_eq!(written, 2);
        // byte 0: 0xEF, byte 1: 0x11, byte 2: 0x22, byte 3: 0xDE -> 0xDE22_11EF
        assert_eq!(word, 0xDE22_11EF);

        // lane_offset = 2, 3 bytes (should cap at 2 bytes since 4 - 2 = 2)
        let mut word2 = 0xDEAD_BEEFu32;
        let slice2 = &[0x33, 0x44, 0x55];
        let ptr2 = &mut word2 as *mut u32;
        // JUSTIFICATION: Test verifies subword RMW with count truncation.
        // SAFETY: Pointer is valid aligned stack allocation.
        let written2 = unsafe { write_partial_word_le(ptr2, 2, slice2) }.expect("partial word");
        assert_eq!(written2, 2);
        // byte 0: 0xEF, byte 1: 0xBE, byte 2: 0x33, byte 3: 0x44 -> 0x4433_BEEF
        assert_eq!(word2, 0x4433_BEEF);

        // lane_offset = 3, 1 byte
        let mut word3 = 0xDEAD_BEEFu32;
        let slice3 = &[0x77];
        let ptr3 = &mut word3 as *mut u32;
        // JUSTIFICATION: Test verifies subword RMW at final byte lane.
        // SAFETY: Pointer is valid aligned stack allocation.
        let written3 = unsafe { write_partial_word_le(ptr3, 3, slice3) }.expect("partial word");
        assert_eq!(written3, 1);
        // byte 0: 0xEF, byte 1: 0xBE, byte 2: 0xAD, byte 3: 0x77 -> 0x77AD_BEEF
        assert_eq!(word3, 0x77AD_BEEF);

        // lane_offset >= 4 edge case: returns 0 and does not modify
        let mut word4 = 0xDEAD_BEEFu32;
        let slice4 = &[0x88];
        let ptr4 = &mut word4 as *mut u32;
        // JUSTIFICATION: Test verifies out-of-range lane offset safety.
        // SAFETY: Pointer is valid aligned stack allocation.
        let written4 = unsafe { write_partial_word_le(ptr4, 4, slice4) }.expect("partial word");
        assert_eq!(written4, 0);
        assert_eq!(word4, 0xDEAD_BEEF);
    }

    /// Verifies a freshly built image from `MockFlash`, returning both.
    fn verified_flash_image(segments: &[(u32, &[u8])]) -> (MockFlash<2>, VerifiedImage) {
        let (img, len) = build_test_image(0x4008_0000, true, segments);
        let mut flash = MockFlash::<2>::new();
        flash.write_raw(0, &img[..len]).expect("write image");
        let verified = verify_app_image(&mut flash, 0, 8192).expect("image verifies");
        (flash, verified)
    }

    #[test]
    fn test_verified_image_loads_exact_bytes() {
        let iram_payload: [u8; 64] = core::array::from_fn(|i| i as u8);
        let (mut flash, image) = verified_flash_image(&[(0x4008_0000, &iram_payload)]);

        let mut cache = RecordingCache::default();
        let mut ram = TestRamSink::new();
        let mut dport = TestCacheMask::new();
        load_ram_and_map_mmu(&mut flash, &mut cache, &mut ram, &mut dport, &image)
            .expect("unmodified image loads");
        assert_eq!(&ram.written_bytes[..64], &iram_payload[..]);
        assert!(dport.unmasked);
    }

    #[test]
    fn test_flash_change_between_verify_and_load_refuses_boot() {
        let iram_payload = [0x22u8; 64];
        let dram_payload = [0x33u8; 64];
        let (mut flash, image) =
            verified_flash_image(&[(0x4008_0000, &iram_payload), (0x3FFB_0000, &dram_payload)]);

        // Flip one byte of the DRAM segment payload after verification.
        let seg = image.segments()[1].expect("seg 1 present");
        assert_eq!(seg.kind(), SegmentKind::RamLoad);
        flash
            .write_raw(seg.flash_offset() + 17, &[0x34])
            .expect("tamper flash");

        let mut cache = RecordingCache::default();
        let mut ram = TestRamSink::new();
        let mut dport = TestCacheMask::new();
        let err = load_ram_and_map_mmu(&mut flash, &mut cache, &mut ram, &mut dport, &image)
            .expect_err("tampered RAM segment must refuse boot");
        assert_eq!(err, BootJumpError::IntegrityMismatch);
        // No MMU programming or cache unmask happens for a refused image.
        assert_eq!(cache.mmu_init_count, 0);
        assert_eq!(cache.map_calls, 0);
        assert!(!dport.unmasked);
        assert_eq!(cache.enabled_cpu, None);
    }

    #[test]
    fn test_rtc_segments_loaded_on_cold_boot() {
        let rtc_payload = [0x77u8; 32];
        let iram_payload = [0x22u8; 32];
        let (mut flash, image) = verified_flash_image(&[
            (SOC_RTC_SLOW_LOW, &rtc_payload),
            (0x4008_0000, &iram_payload),
        ]);

        let mut cache = RecordingCache::default();
        let mut ram = TestRamSink::new();
        let mut dport = TestCacheMask::new();
        load_ram_and_map_mmu(&mut flash, &mut cache, &mut ram, &mut dport, &image)
            .expect("cold boot loads RTC + RAM");
        assert!(ram.wrote_to(SOC_RTC_SLOW_LOW));
        assert!(ram.wrote_to(0x4008_0000));
        assert_eq!(ram.write_len, 64);
        assert_eq!(&ram.written_bytes[..32], &rtc_payload[..]);
    }

    #[test]
    fn test_rtc_segments_preserved_on_deep_sleep_wake() {
        let rtc_payload = [0x77u8; 32];
        let iram_payload = [0x22u8; 32];
        let (mut flash, image) = verified_flash_image(&[
            (SOC_RTC_SLOW_LOW, &rtc_payload),
            (0x4008_0000, &iram_payload),
        ]);

        let mut cache = RecordingCache::default();
        let mut ram = TestRamSink::new();
        ram.deep_sleep_wake = true;
        let mut dport = TestCacheMask::new();
        load_ram_and_map_mmu(&mut flash, &mut cache, &mut ram, &mut dport, &image)
            .expect("deep-sleep wake loads RAM only");
        assert!(!ram.wrote_to(SOC_RTC_SLOW_LOW));
        assert!(ram.wrote_to(0x4008_0000));
        assert_eq!(ram.write_len, 32);
        assert_eq!(&ram.written_bytes[..32], &iram_payload[..]);
    }

    #[test]
    fn test_deep_sleep_reset_reason_decoding() {
        assert!(is_deep_sleep_wake_reset(ROM_DEEPSLEEP_RESET));
        assert_eq!(ROM_DEEPSLEEP_RESET, 5);
        assert!(!is_deep_sleep_wake_reset(1)); // POWERON_RESET
        assert!(!is_deep_sleep_wake_reset(12)); // SW_CPU_RESET
        assert!(!is_deep_sleep_wake_reset(0));
    }

    #[test]
    fn test_chip_revision_outside_window_refused_before_mutation() {
        let iram_payload = [0x22u8; 64];
        let mut segments: [Option<VerifiedSegment>; MAX_SEGMENTS] = [None; MAX_SEGMENTS];
        segments[0] = Some(VerifiedSegment::new_for_test(
            0x100,
            0x4008_0000,
            64,
            SegmentKind::RamLoad,
        ));
        let image = VerifiedImage::new_for_test(0x4008_0000, 1, segments, 0x200)
            .with_loadable_digest_for_test(loadable_digest_of(&[(0x4008_0000, &iram_payload)]))
            .with_chip_rev_window_for_test(300, 399);
        let mut flash = MockFlash::<2>::new();
        flash.write_raw(0x100, &iram_payload).expect("write");

        let mut cache = RecordingCache::default();
        let mut ram = TestRamSink::new();
        ram.chip_rev = Some(100);
        let mut dport = TestCacheMask::new();
        let err = load_ram_and_map_mmu(&mut flash, &mut cache, &mut ram, &mut dport, &image)
            .expect_err("v1.0 silicon cannot run a v3.0+ image");
        assert_eq!(err, BootJumpError::UnsupportedChipRevision);
        assert_eq!(ram.write_len, 0);
        assert!(!cache.disabled_and_flushed);

        // Matching silicon loads.
        let mut cache = RecordingCache::default();
        let mut ram = TestRamSink::new();
        ram.chip_rev = Some(301);
        let mut dport = TestCacheMask::new();
        load_ram_and_map_mmu(&mut flash, &mut cache, &mut ram, &mut dport, &image)
            .expect("v3.1 silicon loads");
    }

    #[test]
    fn test_cache_unmask_bits_match_esp_idf() {
        // DPORT_{PRO,APP}_CACHE_MASK_IRAM0 (0) | IRAM1 (1) | IROM0 (2) |
        // DRAM1 (3) | DROM0 (4).
        assert_eq!(DPORT_CACHE_MASK_FLASH_BITS, 0x1F);
        assert_ne!(DPORT_CACHE_MASK_FLASH_BITS & DPORT_CACHE_MASK_DRAM1, 0);
    }

    #[test]
    fn test_validate_ram_write_span_accepts_rtc_windows() {
        assert_eq!(validate_ram_write_span(SOC_RTC_SLOW_LOW, 0x2000), Ok(()));
        assert_eq!(validate_ram_write_span(0x3FF8_0000, 0x100), Ok(()));
        assert_eq!(validate_ram_write_span(0x400C_0000, 0x100), Ok(()));
        assert_eq!(
            validate_ram_write_span(SOC_RTC_SLOW_LOW, 0x2004),
            Err(BootJumpError::InvalidRamWrite)
        );
        // ROM .data/.bss below the app DRAM window stays rejected.
        assert_eq!(
            validate_ram_write_span(0x3FFA_E270, 4),
            Err(BootJumpError::InvalidRamWrite)
        );
    }

    /// Stateful cache/MMU mock that tracks active PRO (0) and APP (1) MMU
    /// table entries and can inject a failure on a chosen `mmu_map_pages` call.
    struct FailingMmuCache {
        fail_on_call: usize,
        disabled_and_flushed: bool,
        mmu_inits: [u32; 8],
        mmu_init_count: usize,
        map_calls: usize,
        active_maps: [[Option<(u32, u32, u32)>; 8]; 2],
        active_map_counts: [usize; 2],
        flush_count: usize,
        enabled_cpu: Option<u32>,
        uart_flushed: bool,
    }

    impl FailingMmuCache {
        fn failing_at(fail_on_call: usize) -> Self {
            Self {
                fail_on_call,
                disabled_and_flushed: false,
                mmu_inits: [0; 8],
                mmu_init_count: 0,
                map_calls: 0,
                active_maps: [[None; 8]; 2],
                active_map_counts: [0; 2],
                flush_count: 0,
                enabled_cpu: None,
                uart_flushed: false,
            }
        }
    }

    impl CacheControl for FailingMmuCache {
        fn disable_and_flush(&mut self) {
            self.disabled_and_flushed = true;
        }

        fn mmu_init(&mut self, cpu: CpuId) {
            let cpu_u32 = cpu.as_u32();
            if self.mmu_init_count < self.mmu_inits.len() {
                self.mmu_inits[self.mmu_init_count] = cpu_u32;
                self.mmu_init_count += 1;
            }
            let idx = cpu_u32 as usize;
            self.active_maps[idx] = [None; 8];
            self.active_map_counts[idx] = 0;
        }

        fn mmu_map_pages(&mut self, cpu: CpuId, vaddr: u32, paddr: u32, page_count: u32) -> bool {
            let call_idx = self.map_calls;
            self.map_calls += 1;
            let idx = cpu.as_u32() as usize;
            let slot = self.active_map_counts[idx];
            if slot < self.active_maps[idx].len() {
                // Model partial hardware writes even when the failing call
                // returns false so tests verify rollback clears both CPUs.
                self.active_maps[idx][slot] = Some((vaddr, paddr, page_count));
                self.active_map_counts[idx] += 1;
            }
            call_idx != self.fail_on_call
        }

        fn flush_cache(&mut self, _cpu: CpuId) {
            self.flush_count += 1;
        }

        fn enable_cache(&mut self, cpu: CpuId) {
            self.enabled_cpu = Some(cpu.as_u32());
        }

        fn flush_uart0(&mut self) {
            self.uart_flushed = true;
        }

        fn delay_us(&mut self, _us: u32) {}
    }

    fn build_two_mmu_segment_image() -> (MockFlash<2>, VerifiedImage) {
        let mut flash = MockFlash::<2>::new();
        let ram_payload = [0x55u8; 64];
        flash
            .write_raw(0x100, &ram_payload)
            .expect("write_raw failed");

        let mut segments: [Option<VerifiedSegment>; MAX_SEGMENTS] = [None; MAX_SEGMENTS];
        segments[0] = Some(VerifiedSegment::new_for_test(
            0x100,
            0x4008_0000,
            64,
            SegmentKind::RamLoad,
        ));
        segments[1] = Some(VerifiedSegment::new_for_test(
            0x20000,
            0x3F40_0000,
            0x1_0000,
            SegmentKind::DromMap,
        ));
        segments[2] = Some(VerifiedSegment::new_for_test(
            0x30000,
            0x400D_0000,
            0x1_0000,
            SegmentKind::IromMap,
        ));

        let image = VerifiedImage::new_for_test(0x4008_0000, 3, segments, 0x40000)
            .with_loadable_digest_for_test(loadable_digest_of(&[(0x4008_0000, &ram_payload)]));
        (flash, image)
    }

    #[test]
    fn test_mmu_map_failure_resets_partial_and_asymmetric_mappings() {
        // Test every failure point across two mapped segments (PRO0, APP0,
        // PRO1, APP1):
        // call 0: seg0 PRO fails; call 1: seg0 APP fails (asymmetric PRO
        // mapped);
        // call 2: seg1 PRO fails (partial seg0 mapped on both);
        // call 3: seg1 APP fails (partial seg0 on both + asymmetric seg1 on
        // PRO).
        for fail_on_call in 0..4 {
            let (mut flash, image) = build_two_mmu_segment_image();
            let mut cache = FailingMmuCache::failing_at(fail_on_call);
            let mut ram = TestRamSink::new();
            let mut dport = TestCacheMask::new();

            let err = load_ram_and_map_mmu(&mut flash, &mut cache, &mut ram, &mut dport, &image)
                .expect_err("MMU map failure must return MmuMapFailed");

            assert_eq!(err, BootJumpError::MmuMapFailed);
            assert_eq!(cache.map_calls, fail_on_call + 1);
            // Both PRO and APP MMU tables must be reset to empty after
            // rollback.
            assert_eq!(cache.active_map_counts, [0, 0]);
            assert_eq!(cache.active_maps[0], [None; 8]);
            assert_eq!(cache.active_maps[1], [None; 8]);
            // Scratch teardown (0) + initial reset (0, 1) plus rollback reset (0, 1).
            assert_eq!(cache.mmu_init_count, 5);
            assert_eq!(&cache.mmu_inits[..5], &[0, 0, 1, 0, 1]);
            // APP MMU IA clear bracketed on both initial and rollback resets.
            assert_eq!(dport.ia_clr_count, 4);
            assert_eq!(&dport.ia_clr_events[..4], &[true, false, true, false]);
            // Cache remains masked and disabled; only teardown flushed PRO cache.
            assert!(!dport.unmasked);
            assert_eq!(cache.flush_count, 1);
            assert_eq!(cache.enabled_cpu, None);
            assert!(!cache.uart_flushed);
        }
    }

    #[test]
    fn test_verify_image_entry_rejects_final_two_bytes_of_segment() {
        let mut iram_segments: [Option<VerifiedSegment>; MAX_SEGMENTS] = [None; MAX_SEGMENTS];
        iram_segments[0] = Some(VerifiedSegment::new_for_test(
            0x100,
            0x4008_0000,
            64,
            SegmentKind::RamLoad,
        ));

        // Final 1 or 2 bytes cannot fit a 3-byte Xtensa Windowed ABI ENTRY
        // prologue.
        for bad_entry in [0x4008_003E, 0x4008_003F, 0x4008_0040] {
            let image = VerifiedImage::new_for_test(bad_entry, 1, iram_segments, 0x200);
            assert_eq!(
                verify_image_entry_for_load_for_soc(&ACTIVE_SOC, &image),
                Err(BootJumpError::InvalidEntryAddress)
            );
        }

        // At least 3 bytes remaining in IRAM0 is accepted.
        for good_entry in [0x4008_0000, 0x4008_003C, 0x4008_003D] {
            let image = VerifiedImage::new_for_test(good_entry, 1, iram_segments, 0x200);
            assert_eq!(
                verify_image_entry_for_load_for_soc(&ACTIVE_SOC, &image),
                Ok(())
            );
        }

        // Same boundary check for flash-mapped IROM segments.
        let mut irom_segments: [Option<VerifiedSegment>; MAX_SEGMENTS] = [None; MAX_SEGMENTS];
        irom_segments[0] = Some(VerifiedSegment::new_for_test(
            0x20000,
            0x400D_0000,
            64,
            SegmentKind::IromMap,
        ));
        let bad_irom = VerifiedImage::new_for_test(0x400D_003E, 1, irom_segments, 0x30000);
        assert_eq!(
            verify_image_entry_for_load_for_soc(&ACTIVE_SOC, &bad_irom),
            Err(BootJumpError::InvalidEntryAddress)
        );
        let good_irom = VerifiedImage::new_for_test(0x400D_003D, 1, irom_segments, 0x30000);
        assert_eq!(
            verify_image_entry_for_load_for_soc(&ACTIVE_SOC, &good_irom),
            Ok(())
        );
    }

    #[test]
    fn test_unified_xip_drom_classified_entry_accepted_in_mmu_jump_handoff() {
        use crate::soc::{
            ESP32C3_PROFILE, ESP32C5_PROFILE, ESP32C6_PROFILE, ESP32H2_PROFILE, ESP32P4_PROFILE,
            ESP32S3_PROFILE, ESP32_PROFILE,
        };

        for prof in [
            &ESP32C5_PROFILE,
            &ESP32C6_PROFILE,
            &ESP32H2_PROFILE,
            &ESP32P4_PROFILE,
        ] {
            let xip_addr = prof.irom0_start + 0x20;
            let mut segments: [Option<VerifiedSegment>; MAX_SEGMENTS] = [None; MAX_SEGMENTS];
            segments[0] = Some(VerifiedSegment::new_for_test(
                0x20,
                xip_addr,
                64,
                SegmentKind::DromMap,
            ));
            let image = VerifiedImage::new_for_test(xip_addr, 1, segments, 0x100)
                .with_loadable_digest_for_test(LoadableDigest::new().finalize());
            assert_eq!(verify_image_entry_for_load_for_soc(prof, &image), Ok(()));

            let mut flash = MockFlash::<2>::new();
            let mut cache = RecordingCache::default();
            let mut ram = TestRamSink::new();
            let mut dport = TestCacheMask::new();
            assert_eq!(
                load_ram_and_map_mmu_for_soc(
                    &mut flash, &mut cache, &mut ram, &mut dport, &image, prof,
                ),
                Ok(())
            );
            let expected_maps = if prof.is_dual_core { 2 } else { 1 };
            assert_eq!(cache.map_calls, expected_maps);
            assert_eq!(cache.mapped_vaddr[0], prof.irom0_start);
            assert_eq!(cache.mapped_paddr[0], 0);
            assert_eq!(cache.mapped_pages[0], 1);
            assert!(dport.unmasked);
        }

        // Split-bus SoCs must still reject DromMap entry points in mmu_jump.
        for prof in [&ESP32_PROFILE, &ESP32S3_PROFILE, &ESP32C3_PROFILE] {
            let drom_addr = prof.drom0_start + 0x20;
            let mut segments: [Option<VerifiedSegment>; MAX_SEGMENTS] = [None; MAX_SEGMENTS];
            segments[0] = Some(VerifiedSegment::new_for_test(
                0x20,
                drom_addr,
                64,
                SegmentKind::DromMap,
            ));
            let image = VerifiedImage::new_for_test(drom_addr, 1, segments, 0x100);
            assert_eq!(
                verify_image_entry_for_load_for_soc(prof, &image),
                Err(BootJumpError::InvalidEntryAddress)
            );
        }
    }

    #[test]
    fn test_write_partial_word_le_full_word_skips_read() {
        let mut uninit_word = core::mem::MaybeUninit::<u32>::uninit();
        let bytes = [0x11, 0x22, 0x33, 0x44];
        // JUSTIFICATION: Test verifies full-word lane_offset=0 write does not
        // read prior uninitialized contents.
        // SAFETY: `uninit_word` is 4-byte aligned, writable, non-overlapping
        // with `bytes`, and all 4 byte lanes are written.
        let written = unsafe { write_partial_word_le(uninit_word.as_mut_ptr(), 0, &bytes) };
        let written = written.expect("ok");
        assert_eq!(written, 4);
        // SAFETY: All 4 bytes of `uninit_word` were initialized by the store.
        let val = unsafe { uninit_word.assume_init() };
        assert_eq!(val, 0x4433_2211);
    }

    #[test]
    fn test_write_ram_words_32_rejects_overlap_in_debug() {
        let buf = [0xDEAD_BEEFu32; 2];
        // JUSTIFICATION: Test verifies non-overlap guard returns Err before
        // any write occurs.
        // SAFETY: `buf` is valid for 8 readable bytes; ensure returns Err
        // before any volatile write through `dst_ptr`.
        let res = unsafe {
            let bytes = core::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), 4);
            write_ram_words_32(buf.as_ptr().cast_mut(), bytes)
        };
        assert_eq!(res, Err(BootJumpError::InvalidRamWrite));
    }

    #[test]
    fn test_write_partial_word_le_rejects_overlap_in_debug() {
        let word = 0xDEAD_BEEFu32;
        // JUSTIFICATION: Test verifies non-overlap guard returns Err before
        // any RMW occurs.
        // SAFETY: `word` is valid for 4 readable bytes; ensure returns Err
        // before any volatile access through `word_ptr`.
        let res = unsafe {
            let bytes = core::slice::from_raw_parts((&word as *const u32).cast::<u8>(), 2);
            write_partial_word_le((&word as *const u32).cast_mut(), 0, bytes)
        };
        assert_eq!(res, Err(BootJumpError::InvalidRamWrite));
    }

    #[test]
    fn test_ram_writers_reject_null_low_addr_and_overflow() {
        let payload = [0xAA_u8, 0xBB];
        // SAFETY: Guard checks reject null/low/overflowing destinations before
        // any volatile memory access occurs.
        unsafe {
            assert_eq!(
                write_partial_word_le(core::ptr::null_mut(), 0, &payload),
                Err(BootJumpError::InvalidRamWrite)
            );
            assert_eq!(
                write_partial_word_le((!3_usize) as *mut u32, 0, &payload),
                Err(BootJumpError::InvalidRamWrite)
            );
            assert_eq!(
                write_ram_words_32(core::ptr::null_mut(), &payload),
                Err(BootJumpError::InvalidRamWrite)
            );
            assert_eq!(
                write_ram_words_32((!3_usize) as *mut u32, &payload),
                Err(BootJumpError::InvalidRamWrite)
            );
            for addr in 0..=3 {
                assert_eq!(
                    write_ram_aligned_32(addr, &payload),
                    Err(BootJumpError::InvalidRamWrite)
                );
            }
            assert_eq!(
                write_ram_aligned_32(0xFFFF_FFFC, &payload),
                Err(BootJumpError::InvalidRamWrite)
            );
        }
    }

    struct AddressableRamSink {
        ram_base: u32,
        ram: [u8; 256],
        rtc_base: u32,
        rtc: [u8; 64],
        preserve_rtc: bool,
        rtc_write_count: usize,
    }

    impl AddressableRamSink {
        fn new(ram_base: u32, rtc_base: u32, preserve_rtc: bool) -> Self {
            Self {
                ram_base,
                ram: [0xCC; 256],
                rtc_base,
                rtc: [0xDD; 64],
                preserve_rtc,
                rtc_write_count: 0,
            }
        }
    }

    impl RamSink for AddressableRamSink {
        fn write_ram(&mut self, addr: u32, bytes: &[u8]) -> Result<(), BootJumpError> {
            validate_ram_write_span(addr, bytes.len())?;
            if addr >= self.ram_base {
                let off = (addr - self.ram_base) as usize;
                if off + bytes.len() <= self.ram.len() {
                    self.ram[off..off + bytes.len()].copy_from_slice(bytes);
                    return Ok(());
                }
            }
            if addr >= self.rtc_base {
                let off = (addr - self.rtc_base) as usize;
                if off + bytes.len() <= self.rtc.len() {
                    self.rtc[off..off + bytes.len()].copy_from_slice(bytes);
                    self.rtc_write_count += 1;
                    return Ok(());
                }
            }
            Err(BootJumpError::InvalidRamWrite)
        }

        fn preserve_rtc_memory(&self) -> bool {
            self.preserve_rtc
        }
    }

    #[test]
    fn test_load_ram_scrubs_ram_and_rtc_on_integrity_mismatch_flash_err_and_mmu_fail() {
        const IRAM_ADDR: u32 = 0x4008_0000;
        const RTC_ADDR: u32 = SOC_RTC_SLOW_LOW;

        // 1. IntegrityMismatch scrubs both RAM and RTC spans written before
        // mismatch.
        let (mut flash, verified) =
            verified_flash_image(&[(IRAM_ADDR, &[0xA5u8; 64]), (RTC_ADDR, &[0x5Au8; 32])]);
        // Tamper one byte in the first RAM segment after verification.
        let ram_off = verified.segments()[0].expect("ram seg").flash_offset();
        flash.write_raw(ram_off, &[0xFF]).expect("tamper");
        let mut cache = RecordingCache::default();
        let mut ram = AddressableRamSink::new(IRAM_ADDR, RTC_ADDR, false);
        let mut dport = TestCacheMask::new();
        let err = load_ram_and_map_mmu(&mut flash, &mut cache, &mut ram, &mut dport, &verified)
            .expect_err("tampered payload must fail");
        assert_eq!(err, BootJumpError::IntegrityMismatch);
        assert!(
            ram.ram[..64].iter().all(|&b| b == 0),
            "RAM must be scrubbed"
        );
        assert!(
            ram.rtc[..32].iter().all(|&b| b == 0),
            "RTC must be scrubbed"
        );
        assert_eq!(ram.ram[64], 0xCC, "unwritten RAM canary untouched");
        assert_eq!(ram.rtc[32], 0xDD, "unwritten RTC canary untouched");

        // 2. Deep-sleep wake (preserve_rtc = true) never writes or scrubs RTC
        // on failure.
        let mut cache_ds = RecordingCache::default();
        let mut ram_ds = AddressableRamSink::new(IRAM_ADDR, RTC_ADDR, true);
        let mut dport_ds = TestCacheMask::new();
        let err_ds = load_ram_and_map_mmu(
            &mut flash,
            &mut cache_ds,
            &mut ram_ds,
            &mut dport_ds,
            &verified,
        )
        .expect_err("tampered payload must fail on deep sleep too");
        assert_eq!(err_ds, BootJumpError::IntegrityMismatch);
        assert!(ram_ds.ram[..64].iter().all(|&b| b == 0));
        assert_eq!(ram_ds.rtc_write_count, 0);
        assert!(ram_ds.rtc[..32].iter().all(|&b| b == 0xDD));

        // 3. Mid-load FlashError::ReadFailed scrubs already-written RAM bytes.
        struct MidFailFlash {
            inner: MockFlash<2>,
            reads_left: usize,
        }
        impl FlashIo for MidFailFlash {
            fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
                if self.reads_left == 0 {
                    return Err(FlashError::ReadFailed);
                }
                self.reads_left -= 1;
                self.inner.read(offset, buf)
            }
            fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
                self.inner.write(offset, data)
            }
            fn erase_sector(&mut self, sector: u32) -> Result<(), FlashError> {
                self.inner.erase_sector(sector)
            }
        }
        let (clean_flash, verified_two_chunks) =
            verified_flash_image(&[(IRAM_ADDR, &[0x77u8; 128])]);
        let mut mid_flash = MidFailFlash {
            inner: clean_flash,
            reads_left: 1,
        };
        let mut cache_mid = RecordingCache::default();
        let mut ram_mid = AddressableRamSink::new(IRAM_ADDR, RTC_ADDR, false);
        let mut dport_mid = TestCacheMask::new();
        let err_mid = load_ram_and_map_mmu(
            &mut mid_flash,
            &mut cache_mid,
            &mut ram_mid,
            &mut dport_mid,
            &verified_two_chunks,
        )
        .expect_err("mid-load read error");
        assert_eq!(err_mid, BootJumpError::Flash(FlashError::ReadFailed));
        assert!(ram_mid.ram[..64].iter().all(|&b| b == 0));
        assert_eq!(ram_mid.ram[64], 0xCC);

        // 4. MMU mapping failure scrubs previously loaded RAM bytes.
        let (mut mmu_flash, verified_mmu) =
            verified_flash_image(&[(IRAM_ADDR, &[0x33u8; 64]), (0x3F40_0068, &[0x44u8; 16])]);
        let mut failing_cache = FailingMmuCache::failing_at(0);
        let mut ram_mmu = AddressableRamSink::new(IRAM_ADDR, RTC_ADDR, false);
        let mut dport_mmu = TestCacheMask::new();
        let err_mmu = load_ram_and_map_mmu(
            &mut mmu_flash,
            &mut failing_cache,
            &mut ram_mmu,
            &mut dport_mmu,
            &verified_mmu,
        )
        .expect_err("mmu map failure");
        assert_eq!(err_mmu, BootJumpError::MmuMapFailed);
        assert!(ram_mmu.ram[..64].iter().all(|&b| b == 0));
        assert_eq!(ram_mmu.ram[64], 0xCC);
    }

    #[test]
    fn test_spans_overlap_detects_overlap_disjoint_and_overflow() {
        assert!(!spans_overlap(0x1000, 0, 0x1000, 16));
        assert!(!spans_overlap(0x1000, 16, 0x1010, 16));
        assert!(!spans_overlap(0x1010, 16, 0x1000, 16));
        assert!(spans_overlap(0x1000, 16, 0x100F, 4));
        assert!(spans_overlap(0x1004, 8, 0x1000, 16));
        assert!(spans_overlap(usize::MAX - 4, 8, 0x1000, 4));
        assert!(spans_overlap(0x1000, 4, usize::MAX - 4, 8));
    }

    #[test]
    fn test_jump_to_entry_uses_clean_asm_handoff_without_windowed_call() {
        let prod_src = include_str!("mmu_jump.rs")
            .split("#[cfg(test)]")
            .next()
            .expect("mmu_jump.rs must have production source");
        let jump_fn = prod_src
            .split("pub unsafe fn jump_to_entry(entry_addr: u32) -> !")
            .nth(1)
            .expect("jump_to_entry must exist");
        assert!(jump_fn.contains("rsil a0, 15"));
        assert!(jump_fn.contains("wsr.intenable a0"));
        assert!(jump_fn.contains("wsr.ps a9"));
        assert!(jump_fn.contains("wsr.windowstart a0"));
        assert!(jump_fn.contains("movi a0, 0"));
        assert!(jump_fn.contains("memw"));
        assert!(jump_fn.contains("isync"));
        assert!(jump_fn.contains("rsync"));
        assert!(jump_fn.contains("jx a8"));
        assert!(!jump_fn.contains("core::mem::transmute"));
        assert!(!prod_src.contains(concat!("#", "[allow(")));
    }

    struct MockWakeStubSource {
        reset_state: u32,
        entry_addr: u32,
        stored_crc: u32,
        computed_crc: u32,
    }

    impl WakeStubSource for MockWakeStubSource {
        fn read_reset_state(&self) -> u32 {
            self.reset_state
        }

        fn read_entry_addr(&self) -> u32 {
            self.entry_addr
        }

        fn read_memory_crc(&self) -> u32 {
            self.stored_crc
        }

        fn calc_rtc_fast_crc(&self) -> u32 {
            self.computed_crc
        }
    }

    #[test]
    fn test_rtc_wake_stub_addr_bounds() {
        assert!(is_valid_rtc_wake_stub_addr(0x400C_0000));
        assert!(is_valid_rtc_wake_stub_addr(0x400C_1FFC));
        assert!(is_valid_rtc_wake_stub_addr(0x5000_0000));
        assert!(is_valid_rtc_wake_stub_addr(0x5000_1FFC));

        assert!(!is_valid_rtc_wake_stub_addr(0));
        assert!(!is_valid_rtc_wake_stub_addr(0x400C_0002));
        assert!(!is_valid_rtc_wake_stub_addr(0x400C_2000));
        assert!(!is_valid_rtc_wake_stub_addr(0x5000_2000));
        assert!(!is_valid_rtc_wake_stub_addr(0x3FF8_0000));
        assert!(!is_valid_rtc_wake_stub_addr(0x4008_0000));
        assert!(!is_valid_rtc_wake_stub_addr(0x400D_0000));
    }

    #[test]
    fn test_evaluate_wake_stub_valid_corrupted_and_non_deepsleep() {
        let non_ds = MockWakeStubSource {
            reset_state: 1,
            entry_addr: 0x400C_0100,
            stored_crc: 0x1234_5678,
            computed_crc: 0x1234_5678,
        };
        assert_eq!(evaluate_wake_stub(&non_ds), WakeStubDecision::NotDeepSleep);

        let valid_fast = MockWakeStubSource {
            reset_state: ROM_DEEPSLEEP_RESET | (14 << 6),
            entry_addr: 0x400C_0100,
            stored_crc: 0xCAFE_BABE,
            computed_crc: 0xCAFE_BABE,
        };
        assert_eq!(
            evaluate_wake_stub(&valid_fast),
            WakeStubDecision::ValidStub {
                entry_addr: 0x400C_0100
            }
        );

        let valid_slow = MockWakeStubSource {
            reset_state: ROM_DEEPSLEEP_RESET,
            entry_addr: 0x5000_0400,
            stored_crc: 0xDEAD_BEEF,
            computed_crc: 0xDEAD_BEEF,
        };
        assert_eq!(
            evaluate_wake_stub(&valid_slow),
            WakeStubDecision::ValidStub {
                entry_addr: 0x5000_0400
            }
        );

        let bad_bounds = MockWakeStubSource {
            reset_state: ROM_DEEPSLEEP_RESET,
            entry_addr: 0x3FF8_0000,
            stored_crc: 0xDEAD_BEEF,
            computed_crc: 0xDEAD_BEEF,
        };
        assert_eq!(
            evaluate_wake_stub(&bad_bounds),
            WakeStubDecision::InvalidBounds {
                entry_addr: 0x3FF8_0000
            }
        );

        let bad_crc = MockWakeStubSource {
            reset_state: ROM_DEEPSLEEP_RESET,
            entry_addr: 0x400C_0100,
            stored_crc: 0x1111_2222,
            computed_crc: 0x3333_4444,
        };
        assert_eq!(
            evaluate_wake_stub(&bad_crc),
            WakeStubDecision::CrcMismatch {
                stored_crc: 0x1111_2222,
                computed_crc: 0x3333_4444
            }
        );
    }

    #[test]
    fn test_wake_stub_store_regs_for_all_nine_socs() {
        let expected: [(SocFamily, Option<(u32, u32)>); 9] = [
            (SocFamily::Esp32, Some((0x3FF4_80B8, 0x3FF4_80BC))),
            (SocFamily::Esp32S2, Some((0x3F40_80C4, 0x3F40_80C8))),
            (SocFamily::Esp32S3, Some((0x6000_80C8, 0x6000_80CC))),
            (SocFamily::Esp32C2, None),
            (SocFamily::Esp32C3, Some((0x6000_80C0, 0x6000_80C4))),
            (SocFamily::Esp32C5, Some((0x600B_1018, 0x600B_101C))),
            (SocFamily::Esp32C6, Some((0x600B_1018, 0x600B_101C))),
            (SocFamily::Esp32H2, Some((0x600B_1018, 0x600B_101C))),
            (SocFamily::Esp32P4, Some((0x5011_0044, 0x5011_0048))),
        ];
        for (family, want) in expected {
            let prof = crate::soc::profile_for(family);
            let got = wake_stub_store_regs_for_soc(prof);
            assert_eq!(got, want, "STORE6/STORE7 mismatch for {}", prof.name);
            if let Some((s6, s7)) = got {
                assert_eq!(s6 & 3, 0, "unaligned STORE6 on {}", prof.name);
                assert_eq!(s7, s6 + 4, "STORE7 must follow STORE6 on {}", prof.name);
                if family != SocFamily::Esp32 {
                    assert_ne!(s6, 0x3FF4_80B8, "ESP32 STORE6 leaked to {}", prof.name);
                    assert_ne!(s7, 0x3FF4_80BC, "ESP32 STORE7 leaked to {}", prof.name);
                }
            }
        }
    }

    #[test]
    fn test_compute_mmu_mapping_for_soc_full_capacity_and_page_sizes() {
        let drom_base = ACTIVE_SOC.drom0_start;
        let irom_base = ACTIVE_SOC.irom0_start;

        // 16 MiB flash: ota_1 at 0x0042_0000 (> 4 MiB) and 0x00F0_0000 succeed.
        let p_ota1 = compute_mmu_mapping_for_soc(
            drom_base,
            0x0042_0000,
            0x2_0000,
            65_536,
            16 * 1024 * 1024,
            16 * 1024 * 1024,
        )
        .expect("ota_1 above 4 MiB must map on 16 MiB flash");
        assert_eq!(p_ota1.vaddr_aligned, drom_base);
        assert_eq!(p_ota1.paddr_aligned, 0x0042_0000);
        assert_eq!(p_ota1.page_count, 2);

        let p_high = compute_mmu_mapping_for_soc(
            irom_base,
            0x00F0_0000,
            0x1_0000,
            65_536,
            16 * 1024 * 1024,
            16 * 1024 * 1024,
        )
        .expect("15 MiB offset must map on 16 MiB flash");
        assert_eq!(p_high.vaddr_aligned, irom_base);
        assert_eq!(p_high.page_count, 1);

        // S3/P4 64 MiB flash: 0x0200_0000 (32 MiB) succeeds.
        let p_s3 = compute_mmu_mapping_for_soc(
            drom_base,
            0x0200_0000,
            0x4_0000,
            65_536,
            64 * 1024 * 1024,
            64 * 1024 * 1024,
        )
        .expect("32 MiB offset must map on 64 MiB flash");
        assert_eq!(p_s3.page_count, 4);

        // Rejects offsets >= min(flash_cap, max_xip_bytes).
        assert_eq!(
            compute_mmu_mapping_for_soc(
                drom_base,
                0x0080_0000,
                0x1_0000,
                65_536,
                8 * 1024 * 1024,
                16 * 1024 * 1024,
            ),
            Err(BootJumpError::MmuMappingInvalid)
        );
        assert_eq!(
            compute_mmu_mapping_for_soc(
                drom_base,
                0x0100_0000,
                0x1_0000,
                65_536,
                32 * 1024 * 1024,
                16 * 1024 * 1024,
            ),
            Err(BootJumpError::MmuMappingInvalid)
        );

        // 16 KiB (C2) and 32 KiB (C6) page sizes.
        let p_16k = compute_mmu_mapping_for_soc(
            drom_base + 0x4000,
            0x0010_4000,
            0x8000,
            16_384,
            4 * 1024 * 1024,
            4 * 1024 * 1024,
        )
        .expect("16 KiB pages must map");
        assert_eq!(p_16k.page_count, 2);

        let p_32k = compute_mmu_mapping_for_soc(
            drom_base + 0x8000,
            0x0020_8000,
            0x1_0000,
            32_768,
            16 * 1024 * 1024,
            16 * 1024 * 1024,
        )
        .expect("32 KiB pages must map");
        assert_eq!(p_32k.page_count, 2);
    }

    #[test]
    fn test_compute_mmu_mapping_for_soc_uses_active_soc_windows() {
        let page_size = ACTIVE_SOC.mmu_page_size;
        let max_xip = ACTIVE_SOC.max_xip_flash_bytes;

        let drom_plan = compute_mmu_mapping_for_soc(
            ACTIVE_SOC.drom0_start,
            0x0001_0000,
            page_size,
            page_size,
            max_xip,
            max_xip,
        )
        .expect("ACTIVE_SOC.drom0_start must map");
        assert_eq!(
            Ok(drom_plan),
            compute_mmu_mapping_for_profile(
                &ACTIVE_SOC,
                0x0001_0000,
                ACTIVE_SOC.drom0_start,
                page_size,
                max_xip
            )
        );

        let irom_plan = compute_mmu_mapping_for_soc(
            ACTIVE_SOC.irom0_start,
            0x0002_0000,
            page_size,
            page_size,
            max_xip,
            max_xip,
        )
        .expect("ACTIVE_SOC.irom0_start must map");
        assert_eq!(
            Ok(irom_plan),
            compute_mmu_mapping_for_profile(
                &ACTIVE_SOC,
                0x0002_0000,
                ACTIVE_SOC.irom0_start,
                page_size,
                max_xip
            )
        );

        // Reject virtual addresses beyond ACTIVE_SOC DROM/IROM upper bounds or in DRAM.
        assert_eq!(
            compute_mmu_mapping_for_soc(
                ACTIVE_SOC.drom0_end,
                0x0001_0000,
                page_size,
                page_size,
                max_xip,
                max_xip,
            ),
            Err(BootJumpError::MmuMappingInvalid)
        );
        assert_eq!(
            compute_mmu_mapping_for_soc(
                ACTIVE_SOC.irom0_end,
                0x0001_0000,
                page_size,
                page_size,
                max_xip,
                max_xip,
            ),
            Err(BootJumpError::MmuMappingInvalid)
        );
        assert_eq!(
            compute_mmu_mapping_for_soc(
                ACTIVE_SOC.app_dram.0,
                0x0001_0000,
                page_size,
                page_size,
                max_xip,
                max_xip,
            ),
            Err(BootJumpError::MmuMappingInvalid)
        );
    }

    #[test]
    fn test_fast_wake_parse_then_load_ram_and_map_mmu_e2e() {
        let ram_payload = [0xA5u8; 64];
        let (img_bytes, img_len) = crate::image_verify::test_support::build_test_image(
            0x4008_0000,
            true,
            &[(0x4008_0000, &ram_payload)],
        );
        let mut flash = MockFlash::<4>::new();
        flash
            .write_raw(0, &img_bytes[..img_len])
            .expect("write_raw app image");
        let part = crate::partitions::PartitionSpan {
            offset: 0,
            size: 0x4000,
        };
        let fast_image = crate::image_verify::parse_app_image_for_fast_wake(&mut flash, part)
            .expect("fast wake parse must succeed");
        assert!(fast_image.is_fast_wake_skip_digest());
        assert_eq!(fast_image.loadable_digest(), &[0u8; 32]);

        let mut cache = RecordingCache::default();
        let mut ram = TestRamSink::new();
        let mut dport = TestCacheMask::new();
        load_ram_and_map_mmu(&mut flash, &mut cache, &mut ram, &mut dport, &fast_image)
            .expect("fast-wake image must load without IntegrityMismatch");
        assert_eq!(ram.write_len, 64);
        assert_eq!(&ram.written_bytes[..64], &ram_payload[..]);

        // Non-fast-wake image with zeroed loadable_digest MUST still fail closed.
        let mut normal_segments: [Option<VerifiedSegment>; MAX_SEGMENTS] = [None; MAX_SEGMENTS];
        normal_segments[0] = fast_image.segments()[0];
        let normal_zero_digest = VerifiedImage::new_for_test(
            fast_image.entry_addr(),
            1,
            normal_segments,
            fast_image.image_end_offset(),
        );
        assert!(!normal_zero_digest.is_fast_wake_skip_digest());
        assert_eq!(normal_zero_digest.loadable_digest(), &[0u8; 32]);

        let mut cache_bad = RecordingCache::default();
        let mut ram_bad = TestRamSink::new();
        let mut dport_bad = TestCacheMask::new();
        assert_eq!(
            load_ram_and_map_mmu(
                &mut flash,
                &mut cache_bad,
                &mut ram_bad,
                &mut dport_bad,
                &normal_zero_digest,
            ),
            Err(BootJumpError::IntegrityMismatch)
        );
    }

    #[test]
    fn test_xtensa_handoff_ps_enters_thread_mode_intlevel_zero_with_intenable_masked() {
        // esp-hal 1.2.x/1.3.x (`xtensa-lx-rt` `Reset`) never clears `PS.INTLEVEL`;
        // entering with `PS.INTLEVEL > XCHAL_EXCM_LEVEL (3)` escalates the first
        // Windowed ABI register-window overflow into a fatal `DoubleException`
        // reset loop (`rst:0x3 SW_RESET`). Interrupts must remain masked via
        // `wsr.intenable = 0` while `XTENSA_HANDOFF_PS` sets `PS.WOE | PS.UM`
        // (`0x0004_0020`, `PS.INTLEVEL = 0`).
        let prod_src = include_str!("mmu_jump.rs")
            .split("#[cfg(test)]")
            .next()
            .expect("mmu_jump.rs must contain production source before #[cfg(test)]");

        let ps_decl = prod_src
            .lines()
            .find(|line| line.trim_start().starts_with("const XTENSA_HANDOFF_PS:"))
            .expect("mmu_jump.rs must define const XTENSA_HANDOFF_PS");
        let rhs = ps_decl
            .split_once('=')
            .expect("XTENSA_HANDOFF_PS must have initializer")
            .1
            .trim()
            .trim_end_matches(';');
        assert_eq!(
            rhs, "(1 << 18) | (1 << 5)",
            "XTENSA_HANDOFF_PS must set PS.WOE | PS.UM with PS.INTLEVEL == 0 (got `{rhs}`)"
        );
        let handoff_ps: u32 = (1 << 18) | (1 << 5);
        assert_eq!(handoff_ps & 0x0F, 0, "PS.INTLEVEL must be 0 at app handoff");
        assert!(
            prod_src.contains("\"movi a0, 0\"") && prod_src.contains("\"wsr.intenable a0\""),
            "jump_to_verified_addr_asm must keep CPU interrupts masked via INTENABLE = 0"
        );
    }
}
