//! Bootloader memory region protection (MPU / PMP) for null-pointer and
//! unmapped-aperture trapping.

use crate::boot::BootError;
use crate::soc::{ensure, ArchKind, SocFamily, SocProfile};

/// Access attribute for a bootloader memory protection region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MpuRegionAttr {
    /// Trap all reads, writes, and instruction fetches.
    NoAccess,
    /// Permit reads/fetches only; trap writes.
    ReadOnly,
    /// Permit reads and writes.
    ReadWrite,
}

/// Static memory protection region descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MpuRegion {
    /// 4 KiB-aligned region base address.
    pub base: u32,
    /// 4 KiB-aligned region size in bytes (non-zero).
    pub size: u32,
    /// Access policy for the region.
    pub attr: MpuRegionAttr,
}

const fn max_u32(a: u32, b: u32) -> u32 {
    if a > b {
        a
    } else {
        b
    }
}

const fn unmapped_high_start(soc: &SocProfile) -> u32 {
    let mut start = match soc.family {
        // ESP32-P4 peripherals and LP SRAM occupy 0x5000_0000..0x5020_0000.
        SocFamily::Esp32P4 => 0x5020_0000,
        _ => 0x5000_0000,
    };
    if let Some((lo, hi)) = soc.rtc_fast_iram {
        if lo >= 0x5000_0000 && hi <= 0x6000_0000 {
            start = max_u32(start, hi);
        }
    }
    if let Some((lo, hi)) = soc.rtc_slow_ram {
        if lo >= 0x5000_0000 && hi <= 0x6000_0000 {
            start = max_u32(start, hi);
        }
    }
    start
}

const fn rom_region(soc: &SocProfile) -> MpuRegion {
    let (base, size) = match soc.family {
        SocFamily::Esp32P4 => (0x4FC0_0000, 0x0004_0000),
        SocFamily::Esp32S2 => (0x4000_0000, 0x0002_0000),
        SocFamily::Esp32 => (0x4000_0000, 0x0007_0000),
        _ => (0x4000_0000, 0x0008_0000),
    };
    MpuRegion {
        base,
        size,
        attr: MpuRegionAttr::ReadOnly,
    }
}

/// Derives the 3-entry bootloader memory protection table for `soc`,
/// matching its Mask ROM aperture and excluding active RTC/LP RAM and
/// peripheral MMIO windows from the unmapped `NoAccess` trap.
#[must_use]
pub const fn protect_regions_for_soc(soc: &SocProfile) -> [MpuRegion; 3] {
    let high_start = unmapped_high_start(soc);
    let high_size = 0x6000_0000u32.saturating_sub(high_start);
    [
        MpuRegion {
            base: 0x0000_0000,
            size: 0x0000_1000,
            attr: MpuRegionAttr::NoAccess,
        },
        rom_region(soc),
        MpuRegion {
            base: high_start,
            size: high_size,
            attr: MpuRegionAttr::NoAccess,
        },
    ]
}

/// Active-`SoC` bootloader protection table: null page, Mask ROM
/// read-only guard, and unmapped high-aperture trap excluding RTC/LP RAM
/// and peripheral MMIO windows.
pub const BOOTLOADER_PROTECT_REGIONS: [MpuRegion; 3] =
    protect_regions_for_soc(&crate::soc::ACTIVE_SOC);

/// Target TLB cache attribute operation for Xtensa 512 MiB region protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XtensaTlbKind {
    /// Write attribute `0xF` (illegal/fault) to both ITLB and DTLB.
    IllegalItlbDtlb,
    /// Write attribute `0x0` (cached RW, no allocate) to DTLB.
    ReadWriteDtlb,
}

/// Static Xtensa 512 MiB region descriptor matching ESP-IDF
/// `esp_cpu_configure_region_protection`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XtensaRegionEntry {
    /// 512 MiB region index (`0..=7`).
    pub region_id: u8,
    /// Virtual base address (`region_id * 0x2000_0000`).
    pub base_addr: u32,
    /// Xtensa TLB cache attribute (`0xF` illegal, `0x0` RW).
    pub attr_val: u32,
    /// Target TLB(s) programmed for this entry.
    pub tlb_kind: XtensaTlbKind,
}

/// Xtensa illegal cache attribute (`0xF` faults instruction/data accesses).
pub const XTENSA_ATTR_ILLEGAL: u32 = 0xF;

/// Xtensa read-write cache attribute (`0x0` cached, no allocate).
pub const XTENSA_ATTR_RW: u32 = 0x0;

/// ESP-IDF `esp_cpu_configure_region_protection` Xtensa 512 MiB region table:
/// regions `{0, 4, 5, 6, 7}` illegal in ITLB+DTLB and region `1` RW in DTLB.
pub const XTENSA_PROTECT_ENTRIES: [XtensaRegionEntry; 6] = [
    XtensaRegionEntry {
        region_id: 0,
        base_addr: 0x0000_0000,
        attr_val: XTENSA_ATTR_ILLEGAL,
        tlb_kind: XtensaTlbKind::IllegalItlbDtlb,
    },
    XtensaRegionEntry {
        region_id: 1,
        base_addr: 0x2000_0000,
        attr_val: XTENSA_ATTR_RW,
        tlb_kind: XtensaTlbKind::ReadWriteDtlb,
    },
    XtensaRegionEntry {
        region_id: 4,
        base_addr: 0x8000_0000,
        attr_val: XTENSA_ATTR_ILLEGAL,
        tlb_kind: XtensaTlbKind::IllegalItlbDtlb,
    },
    XtensaRegionEntry {
        region_id: 5,
        base_addr: 0xA000_0000,
        attr_val: XTENSA_ATTR_ILLEGAL,
        tlb_kind: XtensaTlbKind::IllegalItlbDtlb,
    },
    XtensaRegionEntry {
        region_id: 6,
        base_addr: 0xC000_0000,
        attr_val: XTENSA_ATTR_ILLEGAL,
        tlb_kind: XtensaTlbKind::IllegalItlbDtlb,
    },
    XtensaRegionEntry {
        region_id: 7,
        base_addr: 0xE000_0000,
        attr_val: XTENSA_ATTR_ILLEGAL,
        tlb_kind: XtensaTlbKind::IllegalItlbDtlb,
    },
];

/// RISC-V PMP read permission bit (`R`).
pub const PMP_R: u8 = 0x01;
/// RISC-V PMP write permission bit (`W`).
pub const PMP_W: u8 = 0x02;
/// RISC-V PMP execute permission bit (`X`).
pub const PMP_X: u8 = 0x04;
/// RISC-V PMP disabled address matching mode (`OFF`).
pub const PMP_OFF: u8 = 0x00;
/// RISC-V PMP Top-of-Range address matching mode (`TOR`).
pub const PMP_TOR: u8 = 0x08;
/// RISC-V PMP Naturally-Aligned Power-of-Two mode (`NAPOT`).
pub const PMP_NAPOT: u8 = 0x18;
/// RISC-V PMP lock bit (`L`, enforces entry permissions in M-mode and locks until reset).
pub const PMP_L: u8 = 0x80;

/// Bitmask covering all four `PMP_L` lock bits inside a 32-bit `pmpcfg` CSR.
const PMP_LOCK_WORD_MASK: u32 = 0x8080_8080;

/// Bitmask covering the `PMP_L` lock bits for entries `4..=6` inside `pmpcfg1`.
const PMP_CFG1_UNLOCKED_SLOTS_MASK: u32 = 0x0080_8080;

/// Pre-encoded 8-entry RISC-V PMP CSR register image (`pmpaddr0..7`,
/// `pmpcfg0..1`) with `PMP_L` set on invariant `NoAccess` trap entries and
/// remaining slots left unlocked (`PMP_L = 0`) for the application.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RiscvPmpPlan {
    /// Values written to `pmpaddr0` through `pmpaddr7`.
    pub pmpaddr: [u32; 8],
    /// Packed bytes `0..=3` written to `pmpcfg0`.
    pub pmpcfg0: u32,
    /// Packed bytes `4..=7` written to `pmpcfg1`.
    pub pmpcfg1: u32,
}

impl RiscvPmpPlan {
    /// Returns the number of configured PMP CSR slots (`8`).
    #[must_use]
    pub const fn entry_count(&self) -> usize {
        self.pmpaddr.len()
    }
}

/// Abstract hardware interface for programming MPU/PMP region traps.
pub trait MemProtectOps {
    /// Programs null-pointer and unmapped-region protection traps.
    ///
    /// # Errors
    /// Returns `BootError::HardwareInit` if region validation or programming
    /// fails.
    fn protect_null_and_unmapped_regions(&mut self) -> Result<(), BootError>;
}

/// Validates a static MPU/PMP region table for alignment and non-zero sizes.
///
/// # Errors
/// Returns `BootError::HardwareInit` if the table is empty, exceeds 8 entries,
/// or contains an unaligned/zero-sized region.
pub fn validate_region_table(regions: &[MpuRegion]) -> Result<(), BootError> {
    ensure(!regions.is_empty(), BootError::HardwareInit)?;
    ensure(regions.len() <= 8, BootError::HardwareInit)?;
    for region in regions.iter().take(8) {
        ensure(region.size > 0, BootError::HardwareInit)?;
        ensure(region.base.trailing_zeros() >= 12, BootError::HardwareInit)?;
        ensure(region.size.trailing_zeros() >= 12, BootError::HardwareInit)?;
    }
    Ok(())
}

/// Validates an Xtensa 512 MiB TLB region protection table.
///
/// # Errors
/// Returns `BootError::HardwareInit` if any region index, base address, or
/// cache attribute is out of bounds.
pub fn validate_xtensa_region_table(entries: &[XtensaRegionEntry]) -> Result<(), BootError> {
    ensure(!entries.is_empty(), BootError::HardwareInit)?;
    ensure(entries.len() <= 8, BootError::HardwareInit)?;
    for entry in entries.iter().take(8) {
        ensure(entry.region_id < 8, BootError::HardwareInit)?;
        let expected_base = u32::from(entry.region_id) << 29;
        ensure(entry.base_addr == expected_base, BootError::HardwareInit)?;
        ensure(entry.attr_val <= 0xF, BootError::HardwareInit)?;
    }
    Ok(())
}

/// Encodes a RISC-V `NAPOT` `pmpaddr` value for `[base, base + size)`.
///
/// # Errors
/// Returns `BootError::HardwareInit` if `size < 8`, `size` is not a power of
/// two, or `base` is not aligned to `size`.
pub fn pmp_napot_addr(base: u32, size: u32) -> Result<u32, BootError> {
    ensure(size >= 8, BootError::HardwareInit)?;
    ensure(size.is_power_of_two(), BootError::HardwareInit)?;
    ensure((base & (size - 1)) == 0, BootError::HardwareInit)?;
    let encoded = (base >> 2) | ((size >> 3) - 1);
    Ok(encoded)
}

/// Encodes a RISC-V `TOR` `pmpaddr` boundary (`addr >> 2`).
///
/// # Errors
/// Returns `BootError::HardwareInit` if `addr` is zero or not 4-byte aligned.
pub fn pmp_tor_addr(addr: u32) -> Result<u32, BootError> {
    ensure(addr > 0, BootError::HardwareInit)?;
    ensure(addr.trailing_zeros() >= 2, BootError::HardwareInit)?;
    Ok(addr >> 2)
}

fn align_up_4k(addr: u32) -> Result<u32, BootError> {
    ensure(addr > 0, BootError::HardwareInit)?;
    let sum = addr.checked_add(0xFFF).ok_or(BootError::HardwareInit)?;
    let aligned = sum & !0xFFF;
    ensure(aligned >= addr, BootError::HardwareInit)?;
    Ok(aligned)
}

fn pack_pmp_plan(pmpaddr: [u32; 8], cfg: [u8; 8]) -> Result<RiscvPmpPlan, BootError> {
    const PMP_PERM_MASK: u8 = PMP_R | PMP_W | PMP_X;
    let pmpcfg0 = u32::from_le_bytes([cfg[0], cfg[1], cfg[2], cfg[3]]);
    let pmpcfg1 = u32::from_le_bytes([cfg[4], cfg[5], cfg[6], cfg[7]]);
    // Entry 0 (null-page guard) must lock NoAccess; entries 1..=3 remain unlocked.
    ensure(
        (pmpcfg0 & PMP_LOCK_WORD_MASK) == u32::from(PMP_L),
        BootError::HardwareInit,
    )?;
    ensure((cfg[0] & PMP_PERM_MASK) == 0, BootError::HardwareInit)?;
    // Entries 4..=6 remain unlocked; if entry 7 is locked it must be NoAccess.
    ensure(
        (pmpcfg1 & PMP_CFG1_UNLOCKED_SLOTS_MASK) == 0,
        BootError::HardwareInit,
    )?;
    ensure(
        (cfg[7] & PMP_L) == 0 || (cfg[7] & PMP_PERM_MASK) == 0,
        BootError::HardwareInit,
    )?;
    Ok(RiscvPmpPlan {
        pmpaddr,
        pmpcfg0,
        pmpcfg1,
    })
}

fn build_split_sram_pmp_plan(soc: &SocProfile) -> Result<RiscvPmpPlan, BootError> {
    let drom_len = soc
        .drom0_end
        .checked_sub(soc.drom0_start)
        .ok_or(BootError::HardwareInit)?;
    let irom_len = soc
        .irom0_end
        .checked_sub(soc.irom0_start)
        .ok_or(BootError::HardwareInit)?;
    let iram_seg_end = soc
        .iram_seg_origin
        .checked_add(soc.iram_seg_len)
        .ok_or(BootError::HardwareInit)?;
    let dram_hi = align_up_4k(if soc.stack_top > soc.app_dram.1 {
        soc.stack_top
    } else {
        soc.app_dram.1
    })?;
    let iram_hi = align_up_4k(if iram_seg_end > soc.app_iram.1 {
        iram_seg_end
    } else {
        soc.app_iram.1
    })?;
    ensure(dram_hi > soc.app_dram.0, BootError::HardwareInit)?;
    ensure(iram_hi > soc.app_iram.0, BootError::HardwareInit)?;

    let pmpaddr = [
        pmp_napot_addr(0x0000_0000, 0x0000_1000)?,
        pmp_napot_addr(soc.drom0_start, drom_len)?,
        pmp_napot_addr(soc.irom0_start, irom_len)?,
        pmp_tor_addr(soc.app_dram.0)?,
        pmp_tor_addr(dram_hi)?,
        pmp_tor_addr(soc.app_iram.0)?,
        pmp_tor_addr(iram_hi)?,
        pmp_napot_addr(0x6000_0000, 0x0010_0000)?,
    ];
    let cfg = [
        PMP_L | PMP_NAPOT,
        PMP_NAPOT | PMP_R,
        PMP_NAPOT | PMP_R | PMP_X,
        PMP_OFF,
        PMP_TOR | PMP_R | PMP_W,
        PMP_OFF,
        PMP_TOR | PMP_R | PMP_W | PMP_X,
        PMP_NAPOT | PMP_R | PMP_W,
    ];
    pack_pmp_plan(pmpaddr, cfg)
}

fn build_unified_sram_pmp_plan(soc: &SocProfile) -> Result<RiscvPmpPlan, BootError> {
    let xip_len = soc
        .drom0_end
        .checked_sub(soc.drom0_start)
        .ok_or(BootError::HardwareInit)?;
    let (rom_base, rom_len, periph_base, periph_len) = match soc.family {
        SocFamily::Esp32P4 => (
            0x4FC0_0000u32,
            0x0004_0000u32,
            0x5000_0000u32,
            0x0020_0000u32,
        ),
        _ => (
            0x4000_0000u32,
            0x0008_0000u32,
            0x6000_0000u32,
            0x0010_0000u32,
        ),
    };
    let sram_hi = align_up_4k(if soc.stack_top > soc.app_iram.1 {
        soc.stack_top
    } else {
        soc.app_iram.1
    })?;
    let (lp_lo, lp_hi) = soc.rtc_fast_iram.ok_or(BootError::HardwareInit)?;
    let lp_len = lp_hi.checked_sub(lp_lo).ok_or(BootError::HardwareInit)?;
    ensure(sram_hi > soc.app_iram.0, BootError::HardwareInit)?;
    ensure(lp_len > 0, BootError::HardwareInit)?;

    let pmpaddr = [
        pmp_napot_addr(0x0000_0000, 0x0000_1000)?,
        pmp_napot_addr(soc.drom0_start, xip_len)?,
        pmp_napot_addr(rom_base, rom_len)?,
        pmp_tor_addr(soc.app_iram.0)?,
        pmp_tor_addr(sram_hi)?,
        pmp_napot_addr(lp_lo, lp_len)?,
        pmp_napot_addr(periph_base, periph_len)?,
        pmp_napot_addr(0x8000_0000, 0x8000_0000)?,
    ];
    let cfg = [
        PMP_L | PMP_NAPOT,
        PMP_NAPOT | PMP_R | PMP_X,
        PMP_NAPOT | PMP_R | PMP_X,
        PMP_OFF,
        PMP_TOR | PMP_R | PMP_W | PMP_X,
        PMP_NAPOT | PMP_R | PMP_W | PMP_X,
        PMP_NAPOT | PMP_R | PMP_W,
        PMP_L | PMP_NAPOT,
    ];
    pack_pmp_plan(pmpaddr, cfg)
}

/// Computes the 8-entry RISC-V PMP CSR configuration derived from `soc`,
/// locking invariant `NoAccess` trap entries (`PMP_L`) while leaving
/// remaining slots unlocked for the application.
///
/// # Errors
/// Returns `BootError::HardwareInit` if `soc` is not a RISC-V `SoC` or any
/// memory aperture fails alignment or range validation.
pub fn compute_riscv_pmp_plan(soc: &SocProfile) -> Result<RiscvPmpPlan, BootError> {
    ensure(soc.arch == ArchKind::RiscV, BootError::HardwareInit)?;
    ensure(soc.drom0_end > soc.drom0_start, BootError::HardwareInit)?;
    ensure(soc.irom0_end > soc.irom0_start, BootError::HardwareInit)?;
    ensure(soc.app_dram.1 > soc.app_dram.0, BootError::HardwareInit)?;
    ensure(soc.app_iram.1 > soc.app_iram.0, BootError::HardwareInit)?;
    if soc.app_dram == soc.app_iram {
        build_unified_sram_pmp_plan(soc)
    } else {
        build_split_sram_pmp_plan(soc)
    }
}

// DEVIATION R8-8: Xtensa TLB instructions require target_arch cfg gating.
// Approved by Jose Molina on 2026-12-13.
#[cfg(target_arch = "xtensa")]
fn apply_arch_region_protection() -> Result<usize, BootError> {
    validate_xtensa_region_table(&XTENSA_PROTECT_ENTRIES)?;
    ensure(
        XTENSA_PROTECT_ENTRIES[0].attr_val == XTENSA_ATTR_ILLEGAL,
        BootError::HardwareInit,
    )?;
    for entry in &XTENSA_PROTECT_ENTRIES {
        let attr = entry.attr_val;
        let addr = entry.base_addr;
        match entry.tlb_kind {
            XtensaTlbKind::IllegalItlbDtlb => {
                // DEVIATION R9-1: Xtensa TLB ops require inline asm.
                // Approved by Jose Molina on 2026-12-13.
                // JUSTIFICATION: No safe Rust API exists for WITLB/WDTLB.
                // SAFETY: Regions {0, 4, 5, 6, 7} are unmapped 512 MiB
                // apertures marked illegal (0xF).
                unsafe {
                    core::arch::asm!(
                        "witlb {attr}, {addr}",
                        "isync",
                        "wdtlb {attr}, {addr}",
                        "dsync",
                        attr = in(reg) attr,
                        addr = in(reg) addr,
                        options(nostack),
                    );
                }
            }
            XtensaTlbKind::ReadWriteDtlb => {
                // DEVIATION R9-1: Programming Xtensa DTLB requires inline assembly.
                // Approved by Jose Molina on 2026-12-13.
                // JUSTIFICATION: Xtensa WDTLB region protection has no safe Rust API.
                // SAFETY: Region 1 (0x2000_0000) is set RW (0x0) per
                // ESP-IDF bootloader protection.
                unsafe {
                    core::arch::asm!(
                        "wdtlb {attr}, {addr}",
                        "dsync",
                        attr = in(reg) attr,
                        addr = in(reg) addr,
                        options(nostack),
                    );
                }
            }
        }
    }
    Ok(XTENSA_PROTECT_ENTRIES.len())
}

// DEVIATION R8-8: RISC-V PMP CSR writes require target_arch cfg gating.
// Approved by Jose Molina on 2026-12-13.
#[cfg(target_arch = "riscv32")]
fn apply_arch_region_protection() -> Result<usize, BootError> {
    let plan = compute_riscv_pmp_plan(&crate::soc::ACTIVE_SOC)?;
    ensure(
        (plan.pmpcfg0 & PMP_LOCK_WORD_MASK) == u32::from(PMP_L),
        BootError::HardwareInit,
    )?;
    ensure(
        (plan.pmpcfg1 & PMP_CFG1_UNLOCKED_SLOTS_MASK) == 0,
        BootError::HardwareInit,
    )?;
    // DEVIATION R9-1: Programming RISC-V PMP CSRs requires inline assembly.
    // Approved by Jose Molina on 2026-12-13.
    // JUSTIFICATION: RISC-V PMP CSRs require csrw inline assembly.
    // SAFETY: Invariant NoAccess trap entries (null page and unmapped high
    // aperture on unified SRAM) set PMP_L while remaining slots stay unlocked
    // (PMP_L = 0) against ACTIVE_SOC bounds so bootloader RAM/ROM/MMIO remain
    // accessible.
    unsafe {
        core::arch::asm!(
            "csrw pmpaddr0, {a0}",
            "csrw pmpaddr1, {a1}",
            "csrw pmpaddr2, {a2}",
            "csrw pmpaddr3, {a3}",
            a0 = in(reg) plan.pmpaddr[0],
            a1 = in(reg) plan.pmpaddr[1],
            a2 = in(reg) plan.pmpaddr[2],
            a3 = in(reg) plan.pmpaddr[3],
            options(nostack),
        );
        core::arch::asm!(
            "csrw pmpaddr4, {a4}",
            "csrw pmpaddr5, {a5}",
            "csrw pmpaddr6, {a6}",
            "csrw pmpaddr7, {a7}",
            a4 = in(reg) plan.pmpaddr[4],
            a5 = in(reg) plan.pmpaddr[5],
            a6 = in(reg) plan.pmpaddr[6],
            a7 = in(reg) plan.pmpaddr[7],
            options(nostack),
        );
        core::arch::asm!(
            "csrw pmpcfg0, {c0}",
            "csrw pmpcfg1, {c1}",
            c0 = in(reg) plan.pmpcfg0,
            c1 = in(reg) plan.pmpcfg1,
            options(nostack),
        );
    }
    Ok(plan.entry_count())
}

// DEVIATION R8-8: Host fallback without target CSRs requires cfg gating.
// Approved by Jose Molina on 2026-12-13.
#[cfg(not(any(target_arch = "xtensa", target_arch = "riscv32")))]
fn apply_arch_region_protection() -> Result<usize, BootError> {
    validate_xtensa_region_table(&XTENSA_PROTECT_ENTRIES)?;
    ensure(
        BOOTLOADER_PROTECT_REGIONS[0].attr == MpuRegionAttr::NoAccess,
        BootError::HardwareInit,
    )?;
    Ok(BOOTLOADER_PROTECT_REGIONS.len())
}

/// Validates [`BOOTLOADER_PROTECT_REGIONS`] and applies region protection via
/// `ops`.
///
/// # Errors
/// Returns `BootError::HardwareInit` if validation or hardware programming
/// fails.
pub fn apply_region_protection<M: MemProtectOps>(ops: &mut M) -> Result<(), BootError> {
    validate_region_table(&BOOTLOADER_PROTECT_REGIONS)?;
    ops.protect_null_and_unmapped_regions()
}

/// Target-dispatching region-protection driver that programs Xtensa TLB or
/// RISC-V PMP hardware on bare-metal targets and validates tables on host.
#[derive(Debug, Default)]
pub struct StaticMemProtect {
    /// Count of applied protection regions.
    pub applied_count: usize,
}

impl MemProtectOps for StaticMemProtect {
    fn protect_null_and_unmapped_regions(&mut self) -> Result<(), BootError> {
        validate_region_table(&BOOTLOADER_PROTECT_REGIONS)?;
        let count = apply_arch_region_protection()?;
        ensure(count > 0, BootError::HardwareInit)?;
        self.applied_count = count;
        Ok(())
    }
}

/// Explicit bare-metal target region-protection driver backed by Xtensa
/// `witlb`/`wdtlb` or RISC-V `pmpaddr`/`pmpcfg` CSRs.
#[derive(Debug, Default)]
pub struct TargetMemProtect {
    /// Count of applied protection regions.
    pub applied_count: usize,
}

impl MemProtectOps for TargetMemProtect {
    fn protect_null_and_unmapped_regions(&mut self) -> Result<(), BootError> {
        validate_region_table(&BOOTLOADER_PROTECT_REGIONS)?;
        let count = apply_arch_region_protection()?;
        ensure(count > 0, BootError::HardwareInit)?;
        self.applied_count = count;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::soc::{
        ESP32C2_PROFILE, ESP32C3_PROFILE, ESP32C5_PROFILE, ESP32C6_PROFILE, ESP32H2_PROFILE,
        ESP32P4_PROFILE, ESP32S2_PROFILE, ESP32S3_PROFILE, ESP32_PROFILE,
    };

    #[test]
    fn test_region_table_validation_and_apply() {
        assert_eq!(validate_region_table(&BOOTLOADER_PROTECT_REGIONS), Ok(()));
        let bad_empty: [MpuRegion; 0] = [];
        assert_eq!(
            validate_region_table(&bad_empty),
            Err(BootError::HardwareInit)
        );
        let bad_align = [MpuRegion {
            base: 0x0000_0004,
            size: 0x1000,
            attr: MpuRegionAttr::NoAccess,
        }];
        assert_eq!(
            validate_region_table(&bad_align),
            Err(BootError::HardwareInit)
        );

        let mut ops = StaticMemProtect::default();
        assert_eq!(apply_region_protection(&mut ops), Ok(()));
        assert_eq!(ops.applied_count, 3);

        let mut target_ops = TargetMemProtect::default();
        assert_eq!(apply_region_protection(&mut target_ops), Ok(()));
        assert_eq!(target_ops.applied_count, 3);
    }

    fn ranges_overlap(a_start: u32, a_end: u32, b_start: u32, b_end: u32) -> bool {
        a_start < b_end && b_start < a_end
    }

    #[test]
    fn test_protect_regions_for_all_socs_exclude_rtc_periph_and_match_rom() {
        let all_socs = [
            &ESP32_PROFILE,
            &ESP32S2_PROFILE,
            &ESP32S3_PROFILE,
            &ESP32C2_PROFILE,
            &ESP32C3_PROFILE,
            &ESP32C5_PROFILE,
            &ESP32C6_PROFILE,
            &ESP32H2_PROFILE,
            &ESP32P4_PROFILE,
        ];
        for soc in all_socs {
            let regions = protect_regions_for_soc(soc);
            assert_eq!(validate_region_table(&regions), Ok(()), "soc {}", soc.name);
            assert_eq!(regions[0].base, 0x0000_0000);
            assert_eq!(regions[0].attr, MpuRegionAttr::NoAccess);

            let rom = regions[1];
            assert_eq!(rom.attr, MpuRegionAttr::ReadOnly, "soc {}", soc.name);
            let rom_end = rom.base + rom.size;
            assert!(
                soc.rom_ets_printf >= rom.base && soc.rom_ets_printf < rom_end,
                "soc {} rom_ets_printf outside ROM region",
                soc.name
            );
            assert!(
                !ranges_overlap(rom.base, rom_end, soc.drom0_start, soc.drom0_end),
                "soc {} ROM overlaps drom0",
                soc.name
            );
            assert!(
                !ranges_overlap(rom.base, rom_end, soc.app_iram.0, soc.app_iram.1),
                "soc {} ROM overlaps app_iram",
                soc.name
            );

            let high = regions[2];
            assert_eq!(high.attr, MpuRegionAttr::NoAccess, "soc {}", soc.name);
            let high_end = high.base + high.size;
            if let Some((lo, hi)) = soc.rtc_fast_iram {
                assert!(
                    !ranges_overlap(high.base, high_end, lo, hi),
                    "soc {} NoAccess overlaps rtc_fast_iram",
                    soc.name
                );
            }
            if let Some((lo, hi)) = soc.rtc_slow_ram {
                assert!(
                    !ranges_overlap(high.base, high_end, lo, hi),
                    "soc {} NoAccess overlaps rtc_slow_ram",
                    soc.name
                );
            }
            for periph in [
                soc.uart0_base,
                soc.uart1_base,
                soc.usb_jtag_base,
                soc.rng_data_reg,
                soc.spi0_base,
                soc.spi1_base,
                soc.gpio_base,
                soc.io_mux_base,
                soc.rtc_cntl_base,
                soc.timg0_base,
                soc.timg1_base,
                soc.efuse_base,
                soc.sha_base,
                soc.rsa_base,
                soc.ecc_base,
                soc.cache_mmu_base,
                soc.mmu_table_base,
                soc.sys_clk_base,
            ] {
                if periph != 0 {
                    assert!(
                        periph < high.base || periph >= high_end,
                        "soc {} NoAccess overlaps peripheral {:#x}",
                        soc.name,
                        periph
                    );
                }
            }
        }
        assert_eq!(
            BOOTLOADER_PROTECT_REGIONS,
            protect_regions_for_soc(&crate::soc::ACTIVE_SOC)
        );
    }

    #[test]
    fn test_xtensa_region_table_matches_esp_idf() {
        assert_eq!(
            validate_xtensa_region_table(&XTENSA_PROTECT_ENTRIES),
            Ok(())
        );
        assert_eq!(XTENSA_PROTECT_ENTRIES.len(), 6);
        let illegal_ids: [u8; 5] = [0, 4, 5, 6, 7];
        for id in illegal_ids {
            let found = XTENSA_PROTECT_ENTRIES
                .iter()
                .find(|entry| entry.region_id == id)
                .expect("missing illegal Xtensa region");
            assert_eq!(found.base_addr, u32::from(id) << 29);
            assert_eq!(found.attr_val, XTENSA_ATTR_ILLEGAL);
            assert_eq!(found.tlb_kind, XtensaTlbKind::IllegalItlbDtlb);
        }
        let rw = XTENSA_PROTECT_ENTRIES
            .iter()
            .find(|entry| entry.region_id == 1)
            .expect("missing RW Xtensa region 1");
        assert_eq!(rw.base_addr, 0x2000_0000);
        assert_eq!(rw.attr_val, XTENSA_ATTR_RW);
        assert_eq!(rw.tlb_kind, XtensaTlbKind::ReadWriteDtlb);
    }

    #[test]
    fn test_riscv_pmp_plan_for_all_riscv_socs() {
        let riscv_socs = [
            &ESP32C2_PROFILE,
            &ESP32C3_PROFILE,
            &ESP32C5_PROFILE,
            &ESP32C6_PROFILE,
            &ESP32H2_PROFILE,
            &ESP32P4_PROFILE,
        ];
        for soc in riscv_socs {
            let plan = compute_riscv_pmp_plan(soc).expect("RISC-V PMP plan must succeed");
            assert_eq!(plan.entry_count(), 8);
            // Entry 0 (null-page guard) must lock M-mode; entries 1..=6 stay unlocked.
            assert_eq!(
                plan.pmpcfg0 & PMP_LOCK_WORD_MASK,
                u32::from(PMP_L),
                "soc {}",
                soc.name
            );
            assert_eq!(
                plan.pmpcfg1 & PMP_CFG1_UNLOCKED_SLOTS_MASK,
                0,
                "soc {}",
                soc.name
            );
            // Entry 0 is always the locked 4 KiB null-page NoAccess NAPOT guard.
            assert_eq!(plan.pmpaddr[0], 0x01FF, "soc {}", soc.name);
            assert_eq!(
                (plan.pmpcfg0 & 0xFF) as u8,
                PMP_L | PMP_NAPOT,
                "soc {}",
                soc.name
            );
            // Entry 7 is locked NoAccess high-aperture trap on unified-SRAM SoCs.
            let cfg7 = ((plan.pmpcfg1 >> 24) & 0xFF) as u8;
            if soc.app_dram == soc.app_iram {
                assert_eq!(cfg7, PMP_L | PMP_NAPOT, "soc {}", soc.name);
                assert_eq!(plan.pmpaddr[7], 0x2FFF_FFFF, "soc {}", soc.name);
            } else {
                assert_eq!(cfg7, PMP_NAPOT | PMP_R | PMP_W, "soc {}", soc.name);
            }
            // Entry 4 is TOR top-of-range over SRAM with R|W (and X on unified SRAM).
            assert!(plan.pmpaddr[4] > plan.pmpaddr[3], "soc {}", soc.name);
            let cfg4 = (plan.pmpcfg1 & 0xFF) as u8;
            assert_eq!(cfg4 & 0x18, PMP_TOR, "soc {}", soc.name);
            assert_eq!(cfg4 & (PMP_R | PMP_W), PMP_R | PMP_W, "soc {}", soc.name);
        }

        // Xtensa SoCs are rejected by compute_riscv_pmp_plan.
        for xtensa_soc in [&ESP32_PROFILE, &ESP32S2_PROFILE, &ESP32S3_PROFILE] {
            assert_eq!(
                compute_riscv_pmp_plan(xtensa_soc),
                Err(BootError::HardwareInit)
            );
        }
    }

    #[test]
    fn test_pmp_napot_and_tor_encoding_validation() {
        assert_eq!(pmp_napot_addr(0x0000_0000, 0x1000), Ok(0x01FF));
        assert_eq!(pmp_napot_addr(0x6000_0000, 0x0010_0000), Ok(0x1801_FFFF));
        assert_eq!(pmp_napot_addr(0x8000_0000, 0x8000_0000), Ok(0x2FFF_FFFF));
        assert_eq!(pmp_napot_addr(0x1000, 0x3000), Err(BootError::HardwareInit));
        assert_eq!(pmp_napot_addr(0x0004, 0x1000), Err(BootError::HardwareInit));
        assert_eq!(pmp_tor_addr(0x4080_0000), Ok(0x1020_0000));
        assert_eq!(pmp_tor_addr(0x0000_0000), Err(BootError::HardwareInit));
        assert_eq!(pmp_tor_addr(0x4080_0002), Err(BootError::HardwareInit));
    }

    #[test]
    fn test_pack_pmp_plan_enforces_lock_invariants() {
        let addrs = [0x01FF, 0, 0, 0, 0, 0, 0, 0x2FFF_FFFF];
        let valid = [
            PMP_L | PMP_NAPOT,
            PMP_NAPOT | PMP_R,
            PMP_OFF,
            PMP_OFF,
            PMP_OFF,
            PMP_OFF,
            PMP_OFF,
            PMP_L | PMP_NAPOT,
        ];
        assert!(pack_pmp_plan(addrs, valid).is_ok());

        let mut unlocked_null = valid;
        unlocked_null[0] = PMP_NAPOT;
        assert_eq!(
            pack_pmp_plan(addrs, unlocked_null),
            Err(BootError::HardwareInit)
        );

        let mut permissive_locked_null = valid;
        permissive_locked_null[0] = PMP_L | PMP_NAPOT | PMP_R;
        assert_eq!(
            pack_pmp_plan(addrs, permissive_locked_null),
            Err(BootError::HardwareInit)
        );

        let mut locked_mid_slot = valid;
        locked_mid_slot[4] = PMP_L | PMP_TOR;
        assert_eq!(
            pack_pmp_plan(addrs, locked_mid_slot),
            Err(BootError::HardwareInit)
        );

        let mut permissive_locked_high = valid;
        permissive_locked_high[7] = PMP_L | PMP_NAPOT | PMP_R | PMP_W;
        assert_eq!(
            pack_pmp_plan(addrs, permissive_locked_high),
            Err(BootError::HardwareInit)
        );
    }
}
