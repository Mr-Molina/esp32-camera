//! Generation 2 hardware HAL backend (`S2`, `S3`, `C2`, `C3`).
//!
//! Covers `EXTMEM` cache/MMU, `RTC_CNTL` / `SWD`, `SPI_MEM` (`SPI0`/`SPI1`),
//! `GPIO`/`IO_MUX`, `SYSTEM_CORE_1_CONTROL` (strictly gated on `is_dual_core`),
//! and 32-bit aligned RAM loading.

use core::sync::atomic::AtomicBool;

use crate::clock_spi_psram::ClockMmio;
use crate::clock_spi_psram::ClockReadReg;
use crate::clock_spi_psram::ClockWriteReg;
use crate::gpio16::Gpio16ReadReg;
use crate::gpio16::Gpio16WriteReg;
use crate::gpio16::GpioMmio;
use crate::mmu_jump::is_valid_soc_ram_unaligned_span;
use crate::mmu_jump::write_ram_aligned_32;
use crate::mmu_jump::BootJumpError;
use crate::mmu_jump::CacheMaskControl;
use crate::mmu_jump::RamSink;
use crate::rom_boundary::encode_mmu_entry;
use crate::rom_boundary::mmu_layout_for_soc;
use crate::rom_boundary::mmu_slot_index_for_soc;
use crate::soc::ensure;
use crate::soc::HalGeneration;
use crate::soc::SocFamily;
use crate::soc::SocProfile;
use crate::soc::ACTIVE_SOC;
use crate::strap::StrapError;
use crate::strap::StrapPullMode;
use crate::wdt::WdtMmio;
use crate::wdt::WdtReg;

/// `RTC_CNTL_WDTWPROTECT_REG` unlock key.
pub const WDT_UNLOCK_KEY: u32 = 0x50D8_3AA1;
/// `RTC_CNTL_SWD_WPROTECT_REG` unlock key (`Gen2`).
pub const SWD_UNLOCK_KEY: u32 = 0x8F1D_312A;
/// `RTC_CNTL_SWD_AUTO_FEED_EN` bit (`BIT31`).
pub const SWD_AUTO_FEED_EN: u32 = 1 << 31;
/// `SPI_MEM_CS1_DIS` bit (`BIT1`) in `SPI_MEM_MISC_REG`.
pub const SPI_MEM_CS1_DIS: u32 = 1 << 1;
/// `SYSTEM_CORE_1_CONTROL_0_REG` (`ESP32-S3` dual-core only).
pub const S3_SYSTEM_CORE1_CTRL_0_REG: u32 = 0x600C_00A8;
/// `SYSTEM_CORE_1_CONTROL_1_REG` (`ESP32-S3` dual-core only).
pub const S3_SYSTEM_CORE1_CTRL_1_REG: u32 = 0x600C_00AC;
/// `GPIO_FUNC0_IN_SEL_CFG_REG` offset on `S2`/`S3`/`C2`/`C3`.
pub const GEN2_GPIO_FUNC0_IN_OFF: u32 = 0x0154;
/// `GPIO_FUNC0_OUT_SEL_CFG_REG` offset on `S2`/`S3`/`C2`/`C3`.
pub const GEN2_GPIO_FUNC0_OUT_OFF: u32 = 0x0554;
/// `SPIWP_IN_IDX` / `SPIWP_OUT_IDX` signal index on `S2`/`S3`/`C2`/`C3`.
pub const GEN2_SPIWP_SIG_IDX: u32 = 3;

struct Gen2RtcOffsets {
    store0: u32,
    sdio_conf: u32,
    dig_pwc: u32,
    dig_iso: u32,
    wdt_cfg0: u32,
    wdt_cfg1: u32,
    wdt_feed: u32,
    wdt_wprot: u32,
    swd_conf: u32,
    swd_wprot: u32,
    sw_cpu_stall: u32,
    dig_pad_hold: u32,
    brown_out: u32,
    fib_sel: u32,
    rtc_cntl_reg: u32,
}

const S2_RTC_OFF: Gen2RtcOffsets = Gen2RtcOffsets {
    store0: 0x0050,
    sdio_conf: 0x0078,
    dig_pwc: 0x008C,
    dig_iso: 0x0090,
    wdt_cfg0: 0x0094,
    wdt_cfg1: 0x0098,
    wdt_feed: 0x00A8,
    wdt_wprot: 0x00AC,
    swd_conf: 0x00B0,
    swd_wprot: 0x00B4,
    sw_cpu_stall: 0x00B8,
    dig_pad_hold: 0x00CC,
    brown_out: 0x00DC,
    fib_sel: 0x0114,
    rtc_cntl_reg: 0x0080,
};

const S3_RTC_OFF: Gen2RtcOffsets = Gen2RtcOffsets {
    store0: 0x0050,
    sdio_conf: 0x007C,
    dig_pwc: 0x0090,
    dig_iso: 0x0094,
    wdt_cfg0: 0x0098,
    wdt_cfg1: 0x009C,
    wdt_feed: 0x00AC,
    wdt_wprot: 0x00B0,
    swd_conf: 0x00B4,
    swd_wprot: 0x00B8,
    sw_cpu_stall: 0x00BC,
    dig_pad_hold: 0x00D4,
    brown_out: 0x00E4,
    fib_sel: 0x0118,
    rtc_cntl_reg: 0x0084,
};

const C2_RTC_OFF: Gen2RtcOffsets = Gen2RtcOffsets {
    store0: 0x004C,
    sdio_conf: 0,
    dig_pwc: 0x007C,
    dig_iso: 0x0080,
    wdt_cfg0: 0x0084,
    wdt_cfg1: 0x0088,
    wdt_feed: 0x0098,
    wdt_wprot: 0x009C,
    swd_conf: 0x00A0,
    swd_wprot: 0x00A4,
    sw_cpu_stall: 0x00A8,
    dig_pad_hold: 0x00BC,
    brown_out: 0x00CC,
    fib_sel: 0x00E0,
    rtc_cntl_reg: 0x0074,
};

const C3_RTC_OFF: Gen2RtcOffsets = Gen2RtcOffsets {
    store0: 0x0050,
    sdio_conf: 0,
    dig_pwc: 0x0084,
    dig_iso: 0x0088,
    wdt_cfg0: 0x0090,
    wdt_cfg1: 0x0094,
    wdt_feed: 0x00A4,
    wdt_wprot: 0x00A8,
    swd_conf: 0x00AC,
    swd_wprot: 0x00B0,
    sw_cpu_stall: 0x00B4,
    dig_pad_hold: 0x00C8,
    brown_out: 0x00D8,
    fib_sel: 0x00FC,
    rtc_cntl_reg: 0x007C,
};

fn gen2_rtc_offsets(family: SocFamily) -> Option<Gen2RtcOffsets> {
    if ensure(
        matches!(
            family,
            SocFamily::Esp32S2 | SocFamily::Esp32S3 | SocFamily::Esp32C2 | SocFamily::Esp32C3
        ),
        (),
    )
    .is_err()
        || ensure(GEN2_SPIWP_SIG_IDX == 3, ()).is_err()
    {
        return None;
    }
    match family {
        SocFamily::Esp32S2 => Some(S2_RTC_OFF),
        SocFamily::Esp32S3 => Some(S3_RTC_OFF),
        SocFamily::Esp32C2 => Some(C2_RTC_OFF),
        SocFamily::Esp32C3 => Some(C3_RTC_OFF),
        _ => None,
    }
}

fn validated_gen2_base(family: SocFamily, base: u32) -> Result<u32, &'static str> {
    ensure(base != 0, "zero gen2 mmio base")?;
    ensure(base.trailing_zeros() >= 2, "unaligned gen2 mmio base")?;
    let in_aperture = match family {
        SocFamily::Esp32S2 => {
            (0x3F40_0000..0x3F50_0000).contains(&base) || (0x6000_0000..0x6200_0000).contains(&base)
        }
        SocFamily::Esp32S3 | SocFamily::Esp32C2 | SocFamily::Esp32C3 => {
            (0x6000_0000..0x600D_0000).contains(&base)
        }
        _ => false,
    };
    ensure(in_aperture, "gen2 mmio base outside aperture")?;
    Ok(base)
}

fn in_mmio_window(base: u32, size: u32, addr: u32) -> bool {
    if base == 0 || size == 0 {
        return false;
    }
    let Some(end) = base.checked_add(size) else {
        return false;
    };
    addr >= base && addr < end
}

fn is_in_gen2_peripheral_windows(soc: &SocProfile, addr: u32) -> bool {
    const PERI_WINDOW: u32 = 0x1000;
    const EFUSE_WINDOW: u32 = 0x0800;
    let fixed_bases = [
        (soc.uart0_base, PERI_WINDOW),
        (soc.spi0_base, PERI_WINDOW),
        (soc.spi1_base, PERI_WINDOW),
        (soc.gpio_base, PERI_WINDOW),
        (soc.rtc_cntl_base, PERI_WINDOW),
        (soc.io_mux_base, PERI_WINDOW),
        (soc.timg0_base, PERI_WINDOW),
        (soc.timg1_base, PERI_WINDOW),
        (soc.efuse_base, EFUSE_WINDOW),
        (soc.sys_clk_base, PERI_WINDOW),
        (soc.cache_mmu_base, PERI_WINDOW),
    ];
    for (base, size) in fixed_bases {
        if base != 0
            && validated_gen2_base(soc.family, base).is_ok()
            && in_mmio_window(base, size, addr)
        {
            return true;
        }
    }
    let layout = mmu_layout_for_soc(soc.family);
    let Ok(mmu_table) = validated_gen2_mmu_table(soc, layout.entries) else {
        return false;
    };
    let Some(table_bytes) = layout.entries.checked_mul(4) else {
        return false;
    };
    in_mmio_window(mmu_table, table_bytes, addr)
}

fn validate_gen2_mmio_addr_for_soc(soc: &SocProfile, addr: u32) -> Result<(), &'static str> {
    ensure(
        soc.hal_gen == HalGeneration::Gen2Extmem
            && matches!(
                soc.family,
                SocFamily::Esp32S2 | SocFamily::Esp32S3 | SocFamily::Esp32C2 | SocFamily::Esp32C3
            ),
        "soc is not Gen2Extmem",
    )?;
    ensure(addr != 0, "null gen2 mmio address")?;
    ensure(addr.trailing_zeros() >= 2, "unaligned gen2 mmio address")?;
    ensure(
        validated_gen2_base(soc.family, addr).is_ok(),
        "gen2 mmio address outside aperture",
    )?;
    ensure(
        is_in_gen2_peripheral_windows(soc, addr),
        "gen2 mmio address outside peripheral allowlist",
    )?;
    Ok(())
}

fn validate_gen2_mmio_addr(addr: u32) -> Result<(), &'static str> {
    ensure(
        ACTIVE_SOC.hal_gen == HalGeneration::Gen2Extmem,
        "active soc is not Gen2Extmem",
    )?;
    ensure(addr != 0, "null gen2 mmio address")?;
    validate_gen2_mmio_addr_for_soc(&ACTIVE_SOC, addr)
}

fn validate_gen2_xip_vaddr(
    profile: &SocProfile,
    vaddr: u32,
    pages: u32,
) -> Result<(u32, u32, u32, u32), &'static str> {
    ensure(
        profile.hal_gen == HalGeneration::Gen2Extmem
            && matches!(
                profile.family,
                SocFamily::Esp32S2 | SocFamily::Esp32S3 | SocFamily::Esp32C2 | SocFamily::Esp32C3
            ),
        "unsupported gen2 mmu profile",
    )?;
    let page_size = profile.mmu_page_size;
    ensure(
        page_size != 0 && page_size.is_power_of_two() && pages > 0,
        "invalid mmu page parameters",
    )?;
    ensure(vaddr.is_multiple_of(page_size), "unaligned mmu vaddr")?;
    let span_bytes = pages.checked_mul(page_size).ok_or("mmu span overflow")?;
    let vaddr_end = vaddr.checked_add(span_bytes).ok_or("mmu vaddr overflow")?;
    let within_data_xip =
        profile.drom0_start != 0 && vaddr >= profile.drom0_start && vaddr_end <= profile.drom0_end;
    let within_inst_xip =
        profile.irom0_start != 0 && vaddr >= profile.irom0_start && vaddr_end <= profile.irom0_end;
    ensure(
        within_data_xip || within_inst_xip,
        "vaddr outside XIP window",
    )?;
    let layout = mmu_layout_for_soc(profile.family);
    let slot_base = mmu_slot_index_for_soc(profile, vaddr).ok_or("vaddr outside soc mmu slots")?;
    let slot_end = slot_base.checked_add(pages).ok_or("mmu slot overflow")?;
    ensure(slot_end <= layout.entries, "mmu slot exceeds table")?;
    Ok((span_bytes, slot_base, layout.entries, layout.valid_val_mask))
}

fn validate_gen2_flash_pages(
    profile: &SocProfile,
    paddr: u32,
    pages: u32,
    span_bytes: u32,
    valid_val_mask: u32,
) -> Result<u32, &'static str> {
    let page_size = profile.mmu_page_size;
    ensure(
        page_size != 0
            && page_size.is_power_of_two()
            && pages > 0
            && span_bytes > 0
            && valid_val_mask != 0,
        "invalid mmu flash parameters",
    )?;
    ensure(paddr.is_multiple_of(page_size), "unaligned mmu paddr")?;
    let paddr_end = paddr.checked_add(span_bytes).ok_or("mmu paddr overflow")?;
    ensure(
        profile.max_xip_flash_bytes != 0
            && profile.max_xip_flash_bytes.is_multiple_of(page_size)
            && paddr_end <= profile.max_xip_flash_bytes,
        "paddr exceeds max_xip_flash_bytes",
    )?;
    let phys_page = paddr / page_size;
    let max_flash_pages = profile.max_xip_flash_bytes / page_size;
    let phys_page_end = phys_page
        .checked_add(pages)
        .ok_or("mmu phys_page overflow")?;
    ensure(
        phys_page_end <= max_flash_pages,
        "phys_page exceeds max XIP flash pages",
    )?;
    let last_phys_page = phys_page_end
        .checked_sub(1)
        .ok_or("mmu phys_page underflow")?;
    ensure(
        (last_phys_page & !valid_val_mask) == 0,
        "phys_page exceeds hardware page mask",
    )?;
    Ok(phys_page)
}

fn validated_gen2_mmu_table(profile: &SocProfile, entries: u32) -> Result<u32, &'static str> {
    ensure(profile.cache_mmu_base != 0, "invalid cache_mmu_base")?;
    ensure(entries > 0, "invalid mmu table entries")?;
    let mmu_table = if profile.mmu_table_base != 0 {
        validated_gen2_base(profile.family, profile.mmu_table_base)?
    } else {
        checked_gen2_offset(profile.family, profile.cache_mmu_base, 0x1000)?
    };
    let last_off = entries
        .checked_sub(1)
        .and_then(|idx| idx.checked_mul(4))
        .ok_or("mmu table size overflow")?;
    let last_addr = checked_gen2_offset(profile.family, mmu_table, last_off)?;
    ensure(last_addr >= mmu_table, "mmu table address wrapped")?;
    Ok(mmu_table)
}

fn checked_gen2_offset(family: SocFamily, base: u32, offset: u32) -> Result<u32, &'static str> {
    let valid_base = validated_gen2_base(family, base)?;
    let addr = valid_base
        .checked_add(offset)
        .ok_or("gen2 mmio address overflow")?;
    ensure(
        addr != 0 && addr.trailing_zeros() >= 2,
        "unaligned gen2 mmio addr",
    )?;
    validated_gen2_base(family, addr)
}

/// Translates `reg` into a verified Generation 2 (`S2`/`S3`/`C2`/`C3`) MMIO
/// address, or `None` when the register does not exist on `soc`.
#[must_use]
pub fn wdt_reg_addr_for_soc(soc: &SocProfile, reg: WdtReg) -> Option<u32> {
    if ensure(soc.hal_gen == HalGeneration::Gen2Extmem, ()).is_err() {
        return None;
    }
    let off = gen2_rtc_offsets(soc.family)?;
    let rtc = validated_gen2_base(soc.family, soc.rtc_cntl_base).ok()?;
    let timg0 = validated_gen2_base(soc.family, soc.timg0_base).ok()?;
    let addr = match reg {
        WdtReg::DportAppCpuCtrlA if soc.family == SocFamily::Esp32S3 && soc.is_dual_core => {
            checked_gen2_offset(soc.family, soc.sys_clk_base, 0x00A8).ok()?
        }
        WdtReg::DportAppCpuCtrlB if soc.family == SocFamily::Esp32S3 && soc.is_dual_core => {
            checked_gen2_offset(soc.family, soc.sys_clk_base, 0x00AC).ok()?
        }
        WdtReg::RtcCntlOptions0 => rtc,
        WdtReg::RtcCntlStore0 => rtc.checked_add(off.store0)?,
        WdtReg::RtcCntlSdioConf if off.sdio_conf != 0 => rtc.checked_add(off.sdio_conf)?,
        WdtReg::RtcCntlDigPwc => rtc.checked_add(off.dig_pwc)?,
        WdtReg::RtcCntlDigIso => rtc.checked_add(off.dig_iso)?,
        WdtReg::RtcCntlWdtConfig0 => rtc.checked_add(off.wdt_cfg0)?,
        WdtReg::RtcCntlWdtConfig1 => rtc.checked_add(off.wdt_cfg1)?,
        WdtReg::RtcCntlWdtFeed => rtc.checked_add(off.wdt_feed)?,
        WdtReg::RtcCntlWdtWprotect => rtc.checked_add(off.wdt_wprot)?,
        WdtReg::RtcCntlSwdConf => rtc.checked_add(off.swd_conf)?,
        WdtReg::RtcCntlSwdWprotect => rtc.checked_add(off.swd_wprot)?,
        WdtReg::RtcCntlSwCpuStall => rtc.checked_add(off.sw_cpu_stall)?,
        WdtReg::RtcCntlBrownOut => rtc.checked_add(off.brown_out)?,
        WdtReg::RtcCntlFibSel => rtc.checked_add(off.fib_sel)?,
        WdtReg::Timg0WdtConfig0 => timg0.checked_add(0x0048)?,
        WdtReg::Timg0WdtWprotect => timg0.checked_add(0x0064)?,
        WdtReg::Timg1WdtConfig0 if soc.family != SocFamily::Esp32C2 => {
            checked_gen2_offset(soc.family, soc.timg1_base, 0x0048).ok()?
        }
        WdtReg::Timg1WdtWprotect if soc.family != SocFamily::Esp32C2 => {
            checked_gen2_offset(soc.family, soc.timg1_base, 0x0064).ok()?
        }
        WdtReg::DportAppCpuCtrlA
        | WdtReg::DportAppCpuCtrlB
        | WdtReg::RtcCntlSdioConf
        | WdtReg::Timg1WdtConfig0
        | WdtReg::Timg1WdtWprotect => return None,
    };
    validated_gen2_base(soc.family, addr).ok()
}

fn gen2_spi_iomux_addr(
    soc: &SocProfile,
    spi0_off: u32,
    spi1_off: u32,
    gpio_pin: u8,
) -> Option<u32> {
    if ensure(soc.hal_gen == HalGeneration::Gen2Extmem, ()).is_err()
        || ensure(gpio_pin <= gen2_max_gpio(soc.family), ()).is_err()
    {
        return None;
    }
    let spi0 = validated_gen2_base(soc.family, soc.spi0_base).ok()?;
    let spi1 = validated_gen2_base(soc.family, soc.spi1_base).ok()?;
    let io_mux = validated_gen2_base(soc.family, soc.io_mux_base).ok()?;
    let addr = if spi0_off != u32::MAX {
        spi0.checked_add(spi0_off)?
    } else if spi1_off != u32::MAX {
        spi1.checked_add(spi1_off)?
    } else {
        let pin_off = u32::from(gpio_pin).checked_mul(4)?;
        io_mux.checked_add(0x0004)?.checked_add(pin_off)?
    };
    validated_gen2_base(soc.family, addr).ok()
}

fn gen2_sys_clk_addrs(soc: &SocProfile) -> Option<(u32, u32)> {
    if ensure(soc.hal_gen == HalGeneration::Gen2Extmem, ()).is_err() {
        return None;
    }
    let base = validated_gen2_base(soc.family, soc.sys_clk_base).ok()?;
    let (clk_off, cpu_off) = match soc.family {
        SocFamily::Esp32S2 => (0x008C, 0x0018),
        SocFamily::Esp32S3 => (0x0060, 0x0010),
        SocFamily::Esp32C2 | SocFamily::Esp32C3 => (0x0058, 0x0008),
        _ => return None,
    };
    let clk_addr = validated_gen2_base(soc.family, base.checked_add(clk_off)?).ok()?;
    let cpu_addr = validated_gen2_base(soc.family, base.checked_add(cpu_off)?).ok()?;
    Some((clk_addr, cpu_addr))
}

/// Translates `reg` into a verified Generation 2 readable Clock/SPI/UART/eFuse
/// MMIO address, or `None` when not present on `soc`.
#[must_use]
pub fn clock_read_addr_for_soc(soc: &SocProfile, reg: ClockReadReg) -> Option<u32> {
    if ensure(soc.hal_gen == HalGeneration::Gen2Extmem, ()).is_err() {
        return None;
    }
    let uart0 = validated_gen2_base(soc.family, soc.uart0_base).ok()?;
    let efuse = validated_gen2_base(soc.family, soc.efuse_base).ok()?;
    let rtc = validated_gen2_base(soc.family, soc.rtc_cntl_base).ok()?;
    let timg0 = validated_gen2_base(soc.family, soc.timg0_base).ok()?;
    let (sysclk_conf, cpu_per_conf) = gen2_sys_clk_addrs(soc)?;
    let rtc_off = gen2_rtc_offsets(soc.family)?;
    let addr = match reg {
        ClockReadReg::EfuseBlk0Rdata3 if soc.family == SocFamily::Esp32C2 => {
            efuse.checked_add(0x0030)?
        }
        ClockReadReg::EfuseBlk0Rdata3 => efuse.checked_add(0x0038)?,
        ClockReadReg::EfuseBlk0Rdata5 if soc.family == SocFamily::Esp32C2 => {
            efuse.checked_add(0x0034)?
        }
        ClockReadReg::EfuseBlk0Rdata5 => efuse.checked_add(0x0040)?,
        ClockReadReg::RtcCntlClkConf => sysclk_conf,
        ClockReadReg::RtcCntl => rtc.checked_add(rtc_off.rtc_cntl_reg)?,
        ClockReadReg::Uart0Status => uart0.checked_add(0x001C)?,
        ClockReadReg::DportCpuPerConf => cpu_per_conf,
        ClockReadReg::Timg0RtcCaliCfg => timg0.checked_add(0x0068)?,
        ClockReadReg::Timg0RtcCaliCfg1 => timg0.checked_add(0x006C)?,
        ClockReadReg::Spi0Ctrl => gen2_spi_iomux_addr(soc, 0x08, u32::MAX, 0)?,
        ClockReadReg::Spi0Ctrl2 => gen2_spi_iomux_addr(soc, 0x10, u32::MAX, 0)?,
        ClockReadReg::Spi0Clock => gen2_spi_iomux_addr(soc, 0x14, u32::MAX, 0)?,
        ClockReadReg::Spi0User => gen2_spi_iomux_addr(soc, 0x18, u32::MAX, 0)?,
        ClockReadReg::Spi0User1 => gen2_spi_iomux_addr(soc, 0x1C, u32::MAX, 0)?,
        ClockReadReg::Spi1Cmd => gen2_spi_iomux_addr(soc, u32::MAX, 0x00, 0)?,
        ClockReadReg::Spi1Ctrl => gen2_spi_iomux_addr(soc, u32::MAX, 0x08, 0)?,
        ClockReadReg::Spi1Ctrl2 => gen2_spi_iomux_addr(soc, u32::MAX, 0x10, 0)?,
        ClockReadReg::Spi1Clock => gen2_spi_iomux_addr(soc, u32::MAX, 0x14, 0)?,
        ClockReadReg::Spi1User => gen2_spi_iomux_addr(soc, u32::MAX, 0x18, 0)?,
        ClockReadReg::Spi1User1 => gen2_spi_iomux_addr(soc, u32::MAX, 0x1C, 0)?,
        ClockReadReg::Spi1User2 => gen2_spi_iomux_addr(soc, u32::MAX, 0x20, 0)?,
        ClockReadReg::Spi1MosiDlen => gen2_spi_iomux_addr(soc, u32::MAX, 0x24, 0)?,
        ClockReadReg::Spi1MisoDlen => gen2_spi_iomux_addr(soc, u32::MAX, 0x28, 0)?,
        ClockReadReg::Spi1W0 => gen2_spi_iomux_addr(soc, u32::MAX, 0x58, 0)?,
        ClockReadReg::Spi1Ext2 => gen2_spi_iomux_addr(soc, u32::MAX, 0x54, 0)?,
        ClockReadReg::IoMuxGpio6 => gen2_spi_iomux_addr(soc, u32::MAX, u32::MAX, 6)?,
        ClockReadReg::IoMuxGpio7 => gen2_spi_iomux_addr(soc, u32::MAX, u32::MAX, 7)?,
        ClockReadReg::IoMuxGpio8 => gen2_spi_iomux_addr(soc, u32::MAX, u32::MAX, 8)?,
        ClockReadReg::IoMuxGpio9 => gen2_spi_iomux_addr(soc, u32::MAX, u32::MAX, 9)?,
        ClockReadReg::IoMuxGpio10 => gen2_spi_iomux_addr(soc, u32::MAX, u32::MAX, 10)?,
        ClockReadReg::IoMuxGpio11 => gen2_spi_iomux_addr(soc, u32::MAX, u32::MAX, 11)?,
    };
    validated_gen2_base(soc.family, addr).ok()
}

/// Translates `reg` into a verified Generation 2 writable Clock/SPI/UART
/// MMIO address, or `None` when not present on `soc`.
#[must_use]
pub fn clock_write_addr_for_soc(soc: &SocProfile, reg: ClockWriteReg) -> Option<u32> {
    if ensure(soc.hal_gen == HalGeneration::Gen2Extmem, ()).is_err() {
        return None;
    }
    let uart0 = validated_gen2_base(soc.family, soc.uart0_base).ok()?;
    let rtc = validated_gen2_base(soc.family, soc.rtc_cntl_base).ok()?;
    let timg0 = validated_gen2_base(soc.family, soc.timg0_base).ok()?;
    let (sysclk_conf, cpu_per_conf) = gen2_sys_clk_addrs(soc)?;
    let rtc_off = gen2_rtc_offsets(soc.family)?;
    let addr = match reg {
        ClockWriteReg::SysconXtalTickConf | ClockWriteReg::SysconPllTickConf => return None,
        ClockWriteReg::RtcCntlClkConf => sysclk_conf,
        ClockWriteReg::RtcCntl => rtc.checked_add(rtc_off.rtc_cntl_reg)?,
        ClockWriteReg::Uart0Clkdiv => uart0.checked_add(0x0014)?,
        ClockWriteReg::DportCpuPerConf => cpu_per_conf,
        ClockWriteReg::Timg0RtcCaliCfg => timg0.checked_add(0x0068)?,
        ClockWriteReg::Spi0Ctrl => gen2_spi_iomux_addr(soc, 0x08, u32::MAX, 0)?,
        ClockWriteReg::Spi0Ctrl2 => gen2_spi_iomux_addr(soc, 0x10, u32::MAX, 0)?,
        ClockWriteReg::Spi0Clock => gen2_spi_iomux_addr(soc, 0x14, u32::MAX, 0)?,
        ClockWriteReg::Spi0User => gen2_spi_iomux_addr(soc, 0x18, u32::MAX, 0)?,
        ClockWriteReg::Spi0User1 => gen2_spi_iomux_addr(soc, 0x1C, u32::MAX, 0)?,
        ClockWriteReg::Spi1Cmd => gen2_spi_iomux_addr(soc, u32::MAX, 0x00, 0)?,
        ClockWriteReg::Spi1Ctrl => gen2_spi_iomux_addr(soc, u32::MAX, 0x08, 0)?,
        ClockWriteReg::Spi1Ctrl2 => gen2_spi_iomux_addr(soc, u32::MAX, 0x10, 0)?,
        ClockWriteReg::Spi1Clock => gen2_spi_iomux_addr(soc, u32::MAX, 0x14, 0)?,
        ClockWriteReg::Spi1User => gen2_spi_iomux_addr(soc, u32::MAX, 0x18, 0)?,
        ClockWriteReg::Spi1User1 => gen2_spi_iomux_addr(soc, u32::MAX, 0x1C, 0)?,
        ClockWriteReg::Spi1User2 => gen2_spi_iomux_addr(soc, u32::MAX, 0x20, 0)?,
        ClockWriteReg::Spi1MosiDlen => gen2_spi_iomux_addr(soc, u32::MAX, 0x24, 0)?,
        ClockWriteReg::Spi1MisoDlen => gen2_spi_iomux_addr(soc, u32::MAX, 0x28, 0)?,
        ClockWriteReg::Spi1W0 => gen2_spi_iomux_addr(soc, u32::MAX, 0x58, 0)?,
        ClockWriteReg::IoMuxGpio6 => gen2_spi_iomux_addr(soc, u32::MAX, u32::MAX, 6)?,
        ClockWriteReg::IoMuxGpio7 => gen2_spi_iomux_addr(soc, u32::MAX, u32::MAX, 7)?,
        ClockWriteReg::IoMuxGpio8 => gen2_spi_iomux_addr(soc, u32::MAX, u32::MAX, 8)?,
        ClockWriteReg::IoMuxGpio9 => gen2_spi_iomux_addr(soc, u32::MAX, u32::MAX, 9)?,
        ClockWriteReg::IoMuxGpio10 => gen2_spi_iomux_addr(soc, u32::MAX, u32::MAX, 10)?,
        ClockWriteReg::IoMuxGpio11 => gen2_spi_iomux_addr(soc, u32::MAX, u32::MAX, 11)?,
    };
    validated_gen2_base(soc.family, addr).ok()
}

/// Returns the maximum valid GPIO number for a Generation 2 `SoC`.
#[must_use]
pub fn gen2_max_gpio(family: SocFamily) -> u8 {
    if ensure(
        matches!(
            family,
            SocFamily::Esp32S2 | SocFamily::Esp32S3 | SocFamily::Esp32C2 | SocFamily::Esp32C3
        ),
        (),
    )
    .is_err()
        || ensure(GEN2_GPIO_FUNC0_OUT_OFF == 0x0554, ()).is_err()
    {
        return 0;
    }
    match family {
        SocFamily::Esp32S2 => 46,
        SocFamily::Esp32S3 => 48,
        SocFamily::Esp32C2 => 20,
        SocFamily::Esp32C3 => 21,
        _ => 0,
    }
}

/// Translates `reg` into a verified Generation 2 readable GPIO/eFuse address.
#[must_use]
pub fn gpio_read_addr_for_soc(soc: &SocProfile, reg: Gpio16ReadReg) -> Option<u32> {
    if ensure(soc.hal_gen == HalGeneration::Gen2Extmem, ()).is_err()
        || ensure(soc.rtc_cntl_base != 0 && soc.efuse_base != 0, ()).is_err()
    {
        return None;
    }
    let off = gen2_rtc_offsets(soc.family)?;
    let addr = match reg {
        Gpio16ReadReg::RtcIoDigPadHold => soc.rtc_cntl_base + off.dig_pad_hold,
        Gpio16ReadReg::EfuseBlk0Rdata3 if soc.family == SocFamily::Esp32C2 => {
            soc.efuse_base + 0x0030
        }
        Gpio16ReadReg::EfuseBlk0Rdata3 => soc.efuse_base + 0x0038,
    };
    Some(addr)
}

/// Translates `reg` into a verified Generation 2 writable `GPIO`/`IO_MUX`
/// address.
#[must_use]
pub fn gpio_write_addr_for_soc(soc: &SocProfile, reg: Gpio16WriteReg) -> Option<u32> {
    if ensure(soc.hal_gen == HalGeneration::Gen2Extmem, ()).is_err()
        || ensure(soc.gpio_base != 0 && soc.io_mux_base != 0, ()).is_err()
    {
        return None;
    }
    let off = gen2_rtc_offsets(soc.family)?;
    let addr = match reg {
        Gpio16WriteReg::IoMuxGpio16 => soc.io_mux_base + 0x0004 + 16 * 4,
        Gpio16WriteReg::RtcIoDigPadHold => soc.rtc_cntl_base + off.dig_pad_hold,
        Gpio16WriteReg::GpioFunc16OutSelCfg => soc.gpio_base + GEN2_GPIO_FUNC0_OUT_OFF + 16 * 4,
    };
    Some(addr)
}

/// Returns `(io_mux_addr, func_in_addr, func_out_addr, sig_idx)` for routing
/// SPI flash `WP` on `pin` for a Generation 2 `SoC`.
#[must_use]
pub fn gpio_wp_addrs_for_soc(soc: &SocProfile, pin: u8) -> Option<(u32, u32, u32, u32)> {
    if ensure(soc.hal_gen == HalGeneration::Gen2Extmem, ()).is_err()
        || ensure(pin <= gen2_max_gpio(soc.family), ()).is_err()
    {
        return None;
    }
    let io_mux = soc.io_mux_base + 0x0004 + u32::from(pin) * 4;
    let func_in = soc.gpio_base + GEN2_GPIO_FUNC0_IN_OFF + GEN2_SPIWP_SIG_IDX * 4;
    let func_out = soc.gpio_base + GEN2_GPIO_FUNC0_OUT_OFF + u32::from(pin) * 4;
    Some((io_mux, func_in, func_out, GEN2_SPIWP_SIG_IDX))
}

/// Returns the `(reg_addr, clear_mask)` cache bus unmask operations for a
/// Generation 2 `SoC` (`S2`, `S3`, `C2`, `C3`).
///
/// # Errors
/// Returns an error if `soc` is not a valid Generation 2 profile.
pub fn gen2_unmask_ops(soc: &SocProfile) -> Result<[(u32, u32); 2], &'static str> {
    ensure(
        soc.hal_gen == HalGeneration::Gen2Extmem,
        "profile is not Gen2Extmem",
    )?;
    ensure(soc.cache_mmu_base != 0, "invalid cache_mmu_base")?;
    let base = soc.cache_mmu_base;
    let ops = match soc.family {
        SocFamily::Esp32S2 => [(base + 0x0004, 0x3F), (base + 0x0044, 0x3F)],
        SocFamily::Esp32S3 => [(base + 0x0004, 0x03), (base + 0x0014, 0x03)],
        SocFamily::Esp32C2 | SocFamily::Esp32C3 => [(base + 0x0004, 0x03), (0, 0)],
        _ => return Err("unsupported Gen2 family"),
    };
    Ok(ops)
}

/// Abstract 32-bit MMIO bus for `Gen2ExtmemHal`.
pub trait Gen2MmioBus {
    /// Reads a 32-bit MMIO register at `addr`.
    ///
    /// # Errors
    /// Returns an error if `addr` is invalid or outside the Generation 2
    /// peripheral MMIO allowlist.
    fn read_u32(&self, addr: u32) -> Result<u32, &'static str>;

    /// Writes `val` to a 32-bit MMIO register at `addr`.
    ///
    /// # Errors
    /// Returns an error if `addr` is invalid, read-only, or outside the
    /// Generation 2 peripheral MMIO allowlist.
    fn write_u32(&mut self, addr: u32, val: u32) -> Result<(), &'static str>;
}

/// Generation 2 (`EXTMEM`) hardware driver parameterized over [`Gen2MmioBus`].
pub struct Gen2ExtmemHal<B: Gen2MmioBus> {
    bus: B,
    profile: SocProfile,
}

impl<B: Gen2MmioBus> Gen2ExtmemHal<B> {
    /// Creates a new `Gen2ExtmemHal` driver for `profile`.
    ///
    /// # Errors
    /// Returns an error if `profile.hal_gen` is not [`HalGeneration::Gen2Extmem`],
    /// `profile.family` is not Generation 2, or `profile.cache_mmu_base` is
    /// outside the Generation 2 MMIO aperture.
    pub fn new(bus: B, profile: SocProfile) -> Result<Self, &'static str> {
        ensure(
            profile.hal_gen == HalGeneration::Gen2Extmem,
            "profile is not Gen2Extmem",
        )?;
        ensure(
            matches!(
                profile.family,
                SocFamily::Esp32S2 | SocFamily::Esp32S3 | SocFamily::Esp32C2 | SocFamily::Esp32C3
            ),
            "profile family is not Gen2",
        )?;
        ensure(profile.cache_mmu_base != 0, "invalid cache_mmu_base")?;
        // Only aperture validation is needed here; table validation happens per call.
        let _ = validated_gen2_base(profile.family, profile.cache_mmu_base)?;
        Ok(Self { bus, profile })
    }

    /// Consumes the driver and returns the underlying MMIO bus.
    #[must_use]
    pub fn into_bus(self) -> B {
        self.bus
    }

    /// Holds Core 1 in reset on dual-core `ESP32-S3`; no-op on single-core
    /// `ESP32-S2`, `ESP32-C2`, and `ESP32-C3`.
    ///
    /// # Errors
    /// Returns an error if `sys_clk_base`/`rtc_cntl_base` are invalid, a
    /// non-S3 profile claims dual-core, or a bus write fails.
    pub fn hold_secondary_core_in_reset(&mut self) -> Result<(), &'static str> {
        // Only aperture validation is needed before checking dual-core mode.
        let _ = validated_gen2_base(self.profile.family, self.profile.sys_clk_base)?;
        // Only aperture validation is needed before checking dual-core mode.
        let _ = validated_gen2_base(self.profile.family, self.profile.rtc_cntl_base)?;
        if !self.profile.is_dual_core {
            return Ok(());
        }
        ensure(
            self.profile.family == SocFamily::Esp32S3,
            "only ESP32-S3 is dual-core in Gen2",
        )?;
        self.bus.write_u32(S3_SYSTEM_CORE1_CTRL_0_REG, 0x1)?;
        self.bus.write_u32(S3_SYSTEM_CORE1_CTRL_1_REG, 0x0)?;
        Ok(())
    }

    /// Disables `RTC_WDT` and enables `SWD` auto-feed using verified per-SoC
    /// offsets.
    ///
    /// # Errors
    /// Returns an error if `rtc_cntl_base` is zero, the family is invalid, or
    /// a bus access fails.
    pub fn disable_watchdogs_and_feed_swd(&mut self) -> Result<(), &'static str> {
        ensure(self.profile.rtc_cntl_base != 0, "invalid rtc_cntl_base")?;
        ensure(WDT_UNLOCK_KEY != 0, "invalid wdt key")?;
        let wdt_cfg0 = wdt_reg_addr_for_soc(&self.profile, WdtReg::RtcCntlWdtConfig0)
            .ok_or("missing wdt_cfg0")?;
        let wdt_wprot = wdt_reg_addr_for_soc(&self.profile, WdtReg::RtcCntlWdtWprotect)
            .ok_or("missing wdt_wprot")?;
        let swd_conf = wdt_reg_addr_for_soc(&self.profile, WdtReg::RtcCntlSwdConf)
            .ok_or("missing swd_conf")?;
        let swd_wprot = wdt_reg_addr_for_soc(&self.profile, WdtReg::RtcCntlSwdWprotect)
            .ok_or("missing swd_wprot")?;
        self.bus.write_u32(wdt_wprot, WDT_UNLOCK_KEY)?;
        self.bus.write_u32(wdt_cfg0, 0)?;
        self.bus.write_u32(wdt_wprot, 0)?;
        self.bus.write_u32(swd_wprot, SWD_UNLOCK_KEY)?;
        let cur = self.bus.read_u32(swd_conf)?;
        self.bus.write_u32(swd_conf, cur | SWD_AUTO_FEED_EN)?;
        self.bus.write_u32(swd_wprot, 0)?;
        Ok(())
    }

    /// Sets `SPI_MEM_CS1_DIS` on `SPI0` to isolate external PSRAM CS1.
    ///
    /// # Errors
    /// Returns an error if `spi0_base` is invalid or a bus access fails.
    pub fn isolate_psram_cs(&mut self) -> Result<(), &'static str> {
        ensure(self.profile.spi0_base != 0, "invalid spi0_base")?;
        ensure(SPI_MEM_CS1_DIS != 0, "invalid cs1 mask")?;
        let misc_reg = checked_gen2_offset(self.profile.family, self.profile.spi0_base, 0x0034)?;
        let val = self.bus.read_u32(misc_reg)?;
        self.bus.write_u32(misc_reg, val | SPI_MEM_CS1_DIS)?;
        Ok(())
    }

    /// Unmasks Generation 2 `EXTMEM` instruction and data cache buses.
    ///
    /// # Errors
    /// Returns an error if `profile` is invalid or a bus access fails.
    pub fn unmask_flash_cache(&mut self) -> Result<(), &'static str> {
        ensure(self.profile.cache_mmu_base != 0, "invalid cache_mmu_base")?;
        let ops = gen2_unmask_ops(&self.profile)?;
        ensure(ops[0].0 != 0 && ops[0].1 != 0, "invalid unmask op")?;
        for (addr, mask) in ops {
            if addr != 0 {
                let cur = self.bus.read_u32(addr)?;
                self.bus.write_u32(addr, cur & !mask)?;
            }
        }
        Ok(())
    }

    /// Maps `pages` MMU entries in `EXTMEM` with per-SoC target/valid bits.
    ///
    /// # Errors
    /// Returns an error if `pages` is zero or exceeds the per-SoC MMU table
    /// capacity, if `vaddr` or `paddr` is unaligned or outside the `SoC` XIP/flash
    /// bounds, if a physical page exceeds the hardware page mask, if MMU
    /// address arithmetic overflows, or if a bus write fails.
    pub fn map_cache_window(
        &mut self,
        vaddr: u32,
        paddr: u32,
        pages: u32,
    ) -> Result<(), &'static str> {
        const MAX_GEN2_PAGES: u32 = 512;
        ensure(pages > 0 && pages <= MAX_GEN2_PAGES, "invalid mmu pages")?;
        let (span_bytes, slot_base, entries, valid_val_mask) =
            validate_gen2_xip_vaddr(&self.profile, vaddr, pages)?;
        let phys_page =
            validate_gen2_flash_pages(&self.profile, paddr, pages, span_bytes, valid_val_mask)?;
        let mmu_table = validated_gen2_mmu_table(&self.profile, entries)?;
        let mut mapped = 0u32;
        for idx in 0..MAX_GEN2_PAGES {
            if idx >= pages {
                break;
            }
            let slot_off = slot_base
                .checked_add(idx)
                .and_then(|slot| slot.checked_mul(4))
                .ok_or("mmu slot offset overflow")?;
            let entry_addr = checked_gen2_offset(self.profile.family, mmu_table, slot_off)?;
            let cur_page = phys_page.checked_add(idx).ok_or("mmu phys_page overflow")?;
            let entry_val = encode_mmu_entry(self.profile.family, cur_page)
                .map_err(|_| "phys_page exceeds hardware page mask")?;
            self.bus.write_u32(entry_addr, entry_val)?;
            mapped = idx.checked_add(1).ok_or("mmu page count overflow")?;
        }
        ensure(mapped == pages, "mmu window mapping incomplete")?;
        Ok(())
    }

    /// Writes a forensic breadcrumb to `RTC_CNTL_STORE0_REG`.
    ///
    /// # Errors
    /// Returns an error if `rtc_cntl_base` is zero, `code` is zero, or a bus
    /// write fails.
    pub fn write_breadcrumb(&mut self, code: u32) -> Result<(), &'static str> {
        ensure(self.profile.rtc_cntl_base != 0, "invalid rtc_cntl_base")?;
        ensure(code != 0, "breadcrumb code must be non-zero")?;
        let store0 =
            wdt_reg_addr_for_soc(&self.profile, WdtReg::RtcCntlStore0).ok_or("missing store0")?;
        ensure(store0.trailing_zeros() >= 2, "unaligned store0")?;
        self.bus.write_u32(store0, code)?;
        Ok(())
    }
}

#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
fn read_mmio_volatile(addr: u32) -> Result<u32, &'static str> {
    validate_gen2_mmio_addr(addr)?;
    // DEVIATION R9-1: Volatile MMIO read for bare-metal Gen2 HAL.
    // Approved by Jose Molina on 2026-12-13.
    // DEVIATION R9-2: Raw pointer cast to verified MMIO address.
    // Approved by Jose Molina on 2026-12-13.
    // JUSTIFICATION: Gen2 peripherals are memory-mapped at fixed addresses.
    // SAFETY: Bare-metal `xtensa`/`riscv32` target with `ACTIVE_SOC` verified
    // as `Gen2Extmem`, and `addr` verified non-zero, 4-byte aligned, and inside
    // the explicit Generation 2 peripheral MMIO allowlist.
    Ok(unsafe { core::ptr::read_volatile(addr as *const u32) })
}

#[cfg(not(any(target_arch = "xtensa", target_arch = "riscv32")))]
fn read_mmio_volatile(addr: u32) -> Result<u32, &'static str> {
    validate_gen2_mmio_addr(addr)?;
    Err("gen2 volatile mmio requires bare-metal target")
}

#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
fn write_mmio_volatile(addr: u32, val: u32) -> Result<(), &'static str> {
    validate_gen2_mmio_addr(addr)?;
    ensure(
        !(ACTIVE_SOC.family == SocFamily::Esp32S3 && addr == 0x600C_40E4),
        "read-only S3 EXTMEM_CACHE_ILG_INT_ST_REG",
    )?;
    // DEVIATION R9-1: Volatile MMIO write for bare-metal Gen2 HAL.
    // Approved by Jose Molina on 2026-12-13.
    // DEVIATION R9-2: Raw pointer cast to verified MMIO address.
    // Approved by Jose Molina on 2026-12-13.
    // JUSTIFICATION: Gen2 peripherals are memory-mapped at fixed addresses.
    // SAFETY: Bare-metal `xtensa`/`riscv32` target with `ACTIVE_SOC` verified
    // as `Gen2Extmem`, and `addr` verified non-zero, 4-byte aligned, and inside
    // the explicit Generation 2 writable peripheral MMIO allowlist.
    unsafe { core::ptr::write_volatile(addr as *mut u32, val) };
    Ok(())
}

#[cfg(not(any(target_arch = "xtensa", target_arch = "riscv32")))]
fn write_mmio_volatile(addr: u32, val: u32) -> Result<(), &'static str> {
    validate_gen2_mmio_addr(addr)?;
    ensure(
        !(ACTIVE_SOC.family == SocFamily::Esp32S3 && addr == 0x600C_40E4),
        "read-only S3 EXTMEM_CACHE_ILG_INT_ST_REG",
    )?;
    // Host targets cannot perform bare-metal MMIO writes.
    let _ = val;
    Err("gen2 volatile mmio requires bare-metal target")
}

/// Bare-metal volatile MMIO bus for `Gen2ExtmemHal`.
#[derive(Debug)]
struct Gen2VolatileBus {
    _private: (),
}

impl Gen2VolatileBus {
    const fn new() -> Self {
        Self { _private: () }
    }
}

impl Gen2MmioBus for Gen2VolatileBus {
    fn read_u32(&self, addr: u32) -> Result<u32, &'static str> {
        read_mmio_volatile(addr)
    }

    fn write_u32(&mut self, addr: u32, val: u32) -> Result<(), &'static str> {
        write_mmio_volatile(addr, val)
    }
}

static GEN2_WDT_CLAIMED: AtomicBool = AtomicBool::new(false);
// DEVIATION R8-8: Bare-metal singleton flags require target_arch cfg.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
static GEN2_CLK_CLAIMED: AtomicBool = AtomicBool::new(false);
// DEVIATION R8-8: Bare-metal singleton flags require target_arch cfg.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
static GEN2_GPIO_CLAIMED: AtomicBool = AtomicBool::new(false);
// DEVIATION R8-8: Bare-metal singleton flags require target_arch cfg.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
static GEN2_RAM_CLAIMED: AtomicBool = AtomicBool::new(false);
// DEVIATION R8-8: Bare-metal singleton flags require target_arch cfg.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
static GEN2_MASK_CLAIMED: AtomicBool = AtomicBool::new(false);

/// Generation 2 [`WdtMmio`] singleton.
pub struct Gen2WdtMmio {
    _private: (),
}

impl Gen2WdtMmio {
    /// Claims the singleton `Gen2WdtMmio` handle.
    // DEVIATION R8-8: Bare-metal singleton claim requires target_arch cfg.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    #[must_use]
    pub fn take() -> Option<Self> {
        if ensure(ACTIVE_SOC.hal_gen == HalGeneration::Gen2Extmem, ()).is_err()
            || ensure(ACTIVE_SOC.rtc_cntl_base != 0, ()).is_err()
        {
            return None;
        }
        if crate::soc::claim_singleton(&GEN2_WDT_CLAIMED) {
            Some(Self { _private: () })
        } else {
            None
        }
    }

    /// Steals `Gen2WdtMmio` for diverging fault/panic handlers.
    ///
    /// # Safety
    /// Caller must be on the single-core boot path about to reset.
    // DEVIATION R9-1: Fault-reset WDT steal requires unsafe.
    // Approved by Jose Molina on 2026-12-13.
    // JUSTIFICATION: Fault/panic reset path must record WDT breadcrumb.
    // SAFETY: Single-core diverging fault path with interrupts masked.
    #[must_use]
    pub unsafe fn steal() -> Self {
        let _ = &GEN2_WDT_CLAIMED;
        Self { _private: () }
    }
}

impl WdtMmio for Gen2WdtMmio {
    fn read_u32(&self, reg: WdtReg) -> u32 {
        let Some(addr) = wdt_reg_addr_for_soc(&ACTIVE_SOC, reg) else {
            return 0;
        };
        Gen2VolatileBus::new().read_u32(addr).unwrap_or(0)
    }

    fn write_u32(&mut self, reg: WdtReg, val: u32) {
        let Some(addr) = wdt_reg_addr_for_soc(&ACTIVE_SOC, reg) else {
            return;
        };
        // Trait signature is infallible; invalid target or aperture fails closed.
        let _ = Gen2VolatileBus::new().write_u32(addr, val);
    }
}

/// Generation 2 [`ClockMmio`] singleton.
pub struct Gen2ClockMmio {
    _private: (),
}

impl Gen2ClockMmio {
    /// Claims the singleton `Gen2ClockMmio` handle.
    ///
    /// # Safety
    /// Caller must be on the single-core boot path.
    // DEVIATION R8-8: Bare-metal singleton claim requires target_arch cfg.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    // DEVIATION R9-1: Singleton take signature matches XtensaClockMmio.
    // Approved by Jose Molina on 2026-12-13.
    // JUSTIFICATION: Matches `XtensaClockMmio::take` signature.
    // SAFETY: Caller runs single-core on PRO CPU with interrupts masked.
    #[must_use]
    pub unsafe fn take() -> Option<Self> {
        if ensure(ACTIVE_SOC.hal_gen == HalGeneration::Gen2Extmem, ()).is_err()
            || ensure(ACTIVE_SOC.spi1_base != 0, ()).is_err()
        {
            return None;
        }
        if crate::soc::claim_singleton(&GEN2_CLK_CLAIMED) {
            Some(Self { _private: () })
        } else {
            None
        }
    }
}

impl ClockMmio for Gen2ClockMmio {
    fn read_u32(&self, reg: ClockReadReg) -> u32 {
        let Some(addr) = clock_read_addr_for_soc(&ACTIVE_SOC, reg) else {
            return 0;
        };
        Gen2VolatileBus::new().read_u32(addr).unwrap_or(0)
    }

    fn write_u32(&mut self, reg: ClockWriteReg, val: u32) {
        let Some(addr) = clock_write_addr_for_soc(&ACTIVE_SOC, reg) else {
            return;
        };
        // Trait signature is infallible; invalid target or aperture fails closed.
        let _ = Gen2VolatileBus::new().write_u32(addr, val);
    }
}

/// Generation 2 [`GpioMmio`] singleton.
pub struct Gen2GpioMmio {
    _private: (),
}

impl Gen2GpioMmio {
    /// Claims the singleton `Gen2GpioMmio` handle.
    ///
    /// # Safety
    /// Caller must be on the single-core boot path.
    // DEVIATION R8-8: Bare-metal singleton claim requires target_arch cfg.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    // DEVIATION R9-1: Singleton take signature matches XtensaGpioMmio.
    // Approved by Jose Molina on 2026-12-13.
    // JUSTIFICATION: Matches `XtensaGpioMmio::take` signature.
    // SAFETY: Caller runs single-core on PRO CPU with interrupts masked.
    #[must_use]
    pub unsafe fn take() -> Option<Self> {
        if ensure(ACTIVE_SOC.hal_gen == HalGeneration::Gen2Extmem, ()).is_err()
            || ensure(ACTIVE_SOC.gpio_base != 0, ()).is_err()
        {
            return None;
        }
        if crate::soc::claim_singleton(&GEN2_GPIO_CLAIMED) {
            Some(Self { _private: () })
        } else {
            None
        }
    }
}

impl GpioMmio for Gen2GpioMmio {
    fn read_u32(&self, reg: Gpio16ReadReg) -> u32 {
        let Some(addr) = gpio_read_addr_for_soc(&ACTIVE_SOC, reg) else {
            return 0;
        };
        Gen2VolatileBus::new().read_u32(addr).unwrap_or(0)
    }

    fn write_u32(&mut self, reg: Gpio16WriteReg, val: u32) {
        let Some(addr) = gpio_write_addr_for_soc(&ACTIVE_SOC, reg) else {
            return;
        };
        // Trait signature is infallible; invalid target or aperture fails closed.
        let _ = Gen2VolatileBus::new().write_u32(addr, val);
    }

    fn set_gpio16_out_high(&mut self) {
        if ensure(ACTIVE_SOC.gpio_base != 0, ()).is_err()
            || ensure(ACTIVE_SOC.hal_gen == HalGeneration::Gen2Extmem, ()).is_err()
        {
            return;
        }
        let Some(addr) = ACTIVE_SOC.gpio_base.checked_add(0x0008) else {
            return;
        };
        // Trait signature is infallible; invalid target or aperture fails closed.
        let _ = Gen2VolatileBus::new().write_u32(addr, 1 << 16);
    }

    fn set_gpio16_output_enable(&mut self) {
        if ensure(ACTIVE_SOC.gpio_base != 0, ()).is_err()
            || ensure(ACTIVE_SOC.hal_gen == HalGeneration::Gen2Extmem, ()).is_err()
        {
            return;
        }
        let Some(addr) = ACTIVE_SOC.gpio_base.checked_add(0x0024) else {
            return;
        };
        // Trait signature is infallible; invalid target or aperture fails closed.
        let _ = Gen2VolatileBus::new().write_u32(addr, 1 << 16);
    }

    fn read_gpio_level(&mut self, pin: u8) -> Option<bool> {
        if ensure(pin <= gen2_max_gpio(ACTIVE_SOC.family), ()).is_err()
            || ensure(ACTIVE_SOC.gpio_base != 0, ()).is_err()
        {
            return None;
        }
        let (en_clr, in_reg, bit) = if pin < 32 {
            (
                ACTIVE_SOC.gpio_base.checked_add(0x0028)?,
                ACTIVE_SOC.gpio_base.checked_add(0x003C)?,
                1u32 << pin,
            )
        } else {
            (
                ACTIVE_SOC.gpio_base.checked_add(0x0034)?,
                ACTIVE_SOC.gpio_base.checked_add(0x0040)?,
                1u32 << (pin - 32),
            )
        };
        let mut bus = Gen2VolatileBus::new();
        bus.write_u32(en_clr, bit).ok()?;
        let val = bus.read_u32(in_reg).ok()?;
        Some((val & bit) != 0)
    }

    fn configure_strap_input(&mut self, pin: u8, pull: StrapPullMode) -> Result<(), StrapError> {
        ensure(
            pin <= gen2_max_gpio(ACTIVE_SOC.family),
            StrapError::InvalidPin,
        )?;
        ensure(
            ACTIVE_SOC.gpio_base != 0 && ACTIVE_SOC.io_mux_base != 0,
            StrapError::InvalidPin,
        )?;
        let pull_bit = match pull {
            StrapPullMode::PullUp => 1u32 << 8,
            StrapPullMode::PullDown => 1u32 << 7,
        };
        let cfg = (1u32 << 12) | (1u32 << 9) | pull_bit;
        let pin_off = u32::from(pin)
            .checked_mul(4)
            .ok_or(StrapError::InvalidPin)?;
        let mux_addr = ACTIVE_SOC
            .io_mux_base
            .checked_add(0x0004)
            .and_then(|base| base.checked_add(pin_off))
            .ok_or(StrapError::InvalidPin)?;
        let (en_clr, bit) = if pin < 32 {
            (
                ACTIVE_SOC
                    .gpio_base
                    .checked_add(0x0028)
                    .ok_or(StrapError::InvalidPin)?,
                1u32 << pin,
            )
        } else {
            (
                ACTIVE_SOC
                    .gpio_base
                    .checked_add(0x0034)
                    .ok_or(StrapError::InvalidPin)?,
                1u32 << (pin - 32),
            )
        };
        let mut bus = Gen2VolatileBus::new();
        bus.write_u32(en_clr, bit)
            .map_err(|_| StrapError::InvalidPin)?;
        bus.write_u32(mux_addr, cfg)
            .map_err(|_| StrapError::InvalidPin)?;
        Ok(())
    }

    fn configure_spi_wp_pin(&mut self, pin: u8) {
        let Some((io_mux, func_in, func_out, sig_idx)) = gpio_wp_addrs_for_soc(&ACTIVE_SOC, pin)
        else {
            return;
        };
        if ensure(io_mux != 0 && func_in != 0, ()).is_err() || ensure(func_out != 0, ()).is_err() {
            return;
        }
        let mut bus = Gen2VolatileBus::new();
        if bus.write_u32(io_mux, (1u32 << 12) | (1u32 << 9)).is_err() {
            return;
        }
        if bus
            .write_u32(func_in, (1u32 << 7) | u32::from(pin))
            .is_err()
        {
            return;
        }
        // Trait signature is infallible; invalid target or aperture fails closed.
        let _ = bus.write_u32(func_out, sig_idx);
    }
}

/// Generation 2 [`RamSink`] singleton using 32-bit aligned volatile stores.
pub struct Gen2RamSink {
    _private: (),
}

impl Gen2RamSink {
    /// Claims the singleton `Gen2RamSink` handle.
    ///
    /// # Safety
    /// Caller must have verified segment bounds against `ACTIVE_SOC`.
    // DEVIATION R8-8: Bare-metal singleton claim requires target_arch cfg.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    // DEVIATION R9-1: Singleton take signature matches XtensaRamSink.
    // Approved by Jose Molina on 2026-12-13.
    // JUSTIFICATION: Matches `XtensaRamSink::take` signature.
    // SAFETY: Caller runs single-core with bootloader SRAM excluded.
    #[must_use]
    pub unsafe fn take() -> Option<Self> {
        if ensure(ACTIVE_SOC.hal_gen == HalGeneration::Gen2Extmem, ()).is_err()
            || ensure(ACTIVE_SOC.app_iram.0 != 0, ()).is_err()
        {
            return None;
        }
        if crate::soc::claim_singleton(&GEN2_RAM_CLAIMED) {
            Some(Self { _private: () })
        } else {
            None
        }
    }
}

impl RamSink for Gen2RamSink {
    fn write_ram(&mut self, addr: u32, data: &[u8]) -> Result<(), BootJumpError> {
        const MAX_CHUNK: usize = 65_536;
        ensure(addr != 0, BootJumpError::InvalidRamWrite)?;
        ensure(data.len() <= MAX_CHUNK, BootJumpError::InvalidRamWrite)?;
        let len_u32 = u32::try_from(data.len()).map_err(|_| BootJumpError::InvalidRamWrite)?;
        ensure(
            is_valid_soc_ram_unaligned_span(&ACTIVE_SOC, addr, len_u32),
            BootJumpError::InvalidRamWrite,
        )?;
        // DEVIATION R9-1: 32-bit aligned volatile RAM writes for segment load.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Xtensa S2/S3 IRAM traps on byte stores; 32-bit aligned
        // writes and RMWs are required for safe segment loading.
        // SAFETY: `is_valid_soc_ram_unaligned_span` verified the rounded 32-bit
        // word range lies inside `ACTIVE_SOC` allowlisted SRAM/RTC memory, and
        // `write_ram_aligned_32` rejects overlap with `data`.
        unsafe { write_ram_aligned_32(addr, data) }
    }
}

/// Generation 2 [`CacheMaskControl`] singleton.
pub struct Gen2CacheMask {
    _private: (),
}

impl Gen2CacheMask {
    /// Claims the singleton `Gen2CacheMask` handle.
    // DEVIATION R8-8: Bare-metal singleton claim requires target_arch cfg.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    #[must_use]
    pub fn take() -> Option<Self> {
        if ensure(ACTIVE_SOC.hal_gen == HalGeneration::Gen2Extmem, ()).is_err()
            || ensure(ACTIVE_SOC.cache_mmu_base != 0, ()).is_err()
        {
            return None;
        }
        if crate::soc::claim_singleton(&GEN2_MASK_CLAIMED) {
            Some(Self { _private: () })
        } else {
            None
        }
    }
}

impl CacheMaskControl for Gen2CacheMask {
    fn set_app_mmu_ia_clr(&mut self, enabled: bool) {
        // ESP32-S3 shares a single unified `EXTMEM` MMU table (`0x600C_5000`)
        // across Core 0 and Core 1 with no ESP32 APP MMU IA-clear erratum, and
        // S2/C2/C3 are single-core. Never write `EXTMEM_BASE + 0x00E4`
        // (`0x600C_40E4` on S3 is read-only `EXTMEM_CACHE_ILG_INT_ST_REG`).
        let _ = enabled;
    }

    fn unmask_flash_cache(&mut self) {
        let Ok(ops) = gen2_unmask_ops(&ACTIVE_SOC) else {
            return;
        };
        if ensure(ops[0].0 != 0, ()).is_err()
            || ensure(ops[0].1 != 0, ()).is_err()
            || ensure(ops[0].0.trailing_zeros() >= 2, ()).is_err()
        {
            return;
        }
        let mut bus = Gen2VolatileBus::new();
        for (addr, mask) in ops {
            if addr != 0 {
                let Ok(cur) = bus.read_u32(addr) else {
                    return;
                };
                if bus.write_u32(addr, cur & !mask).is_err() {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::soc::ESP32C2_PROFILE;
    use crate::soc::ESP32C3_PROFILE;
    use crate::soc::ESP32C6_PROFILE;
    use crate::soc::ESP32P4_PROFILE;
    use crate::soc::ESP32S2_PROFILE;
    use crate::soc::ESP32S3_PROFILE;
    use crate::soc::ESP32_PROFILE;

    struct MockGen2Bus {
        writes: [(u32, u32); 32],
        count: usize,
    }

    impl MockGen2Bus {
        fn new() -> Self {
            Self {
                writes: [(0, 0); 32],
                count: 0,
            }
        }
    }

    impl Gen2MmioBus for MockGen2Bus {
        fn read_u32(&self, _addr: u32) -> Result<u32, &'static str> {
            Ok(0x3F)
        }

        fn write_u32(&mut self, addr: u32, val: u32) -> Result<(), &'static str> {
            if self.count < self.writes.len() {
                self.writes[self.count] = (addr, val);
                self.count += 1;
            }
            Ok(())
        }
    }

    fn assert_not_esp32_mmio(addr: u32) {
        assert!(
            !(0x3FF0_0000..0x3FF8_0000).contains(&addr),
            "ESP32 0x3FFx address leaked: {addr:#010X}"
        );
        assert_eq!(addr & 3, 0, "unaligned MMIO address {addr:#010X}");
    }

    #[test]
    fn gen2_single_core_never_touches_core1_while_s3_does() {
        for prof in [ESP32S2_PROFILE, ESP32C2_PROFILE, ESP32C3_PROFILE] {
            let mut hal = Gen2ExtmemHal::new(MockGen2Bus::new(), prof).expect("gen2");
            hal.hold_secondary_core_in_reset().expect("single core ok");
            hal.disable_watchdogs_and_feed_swd().expect("swd");
            hal.isolate_psram_cs().expect("cs1 dis");
            hal.unmask_flash_cache().expect("unmask");
            let bus = hal.into_bus();
            assert!(!bus.writes[..bus.count]
                .iter()
                .any(|&(a, _)| a == S3_SYSTEM_CORE1_CTRL_0_REG || a == S3_SYSTEM_CORE1_CTRL_1_REG));
            assert!(bus.writes[..bus.count]
                .iter()
                .any(|&(_, v)| v == WDT_UNLOCK_KEY));
            assert!(bus.writes[..bus.count]
                .iter()
                .any(|&(_, v)| v == SWD_UNLOCK_KEY));
            assert!(bus.writes[..bus.count]
                .iter()
                .any(|&(a, v)| a == prof.spi0_base + 0x0034 && (v & SPI_MEM_CS1_DIS) != 0));
        }

        let mut s3_hal = Gen2ExtmemHal::new(MockGen2Bus::new(), ESP32S3_PROFILE).expect("s3");
        s3_hal.hold_secondary_core_in_reset().expect("s3 core1");
        s3_hal.disable_watchdogs_and_feed_swd().expect("s3 swd");
        s3_hal.isolate_psram_cs().expect("s3 cs1 dis");
        s3_hal.unmask_flash_cache().expect("s3 unmask");
        let s3_bus = s3_hal.into_bus();
        assert!(s3_bus.writes[..s3_bus.count].contains(&(S3_SYSTEM_CORE1_CTRL_0_REG, 1)));
        // `0x600C_40E4` is read-only `EXTMEM_CACHE_ILG_INT_ST_REG` on ESP32-S3
        // and must never be written.
        assert!(!s3_bus.writes[..s3_bus.count]
            .iter()
            .any(|&(a, _)| a == 0x600C_40E4));
        let mut cache_mask = Gen2CacheMask { _private: () };
        cache_mask.set_app_mmu_ia_clr(true);
        cache_mask.set_app_mmu_ia_clr(false);
    }

    #[test]
    fn gen2_zero_esp32_leakage_and_distinct_wdt_registers() {
        for prof in [
            ESP32S2_PROFILE,
            ESP32S3_PROFILE,
            ESP32C2_PROFILE,
            ESP32C3_PROFILE,
        ] {
            let mut seen = [0u32; 20];
            let mut seen_len = 0usize;
            for reg in WdtReg::ALL {
                if let Some(addr) = wdt_reg_addr_for_soc(&prof, reg) {
                    assert_not_esp32_mmio(addr);
                    assert!(
                        !seen[..seen_len].contains(&addr),
                        "aliased WdtReg {reg:?} at {addr:#010X} on {}",
                        prof.name
                    );
                    seen[seen_len] = addr;
                    seen_len += 1;
                }
            }
            for reg in ClockReadReg::ALL {
                if let Some(addr) = clock_read_addr_for_soc(&prof, reg) {
                    assert_not_esp32_mmio(addr);
                }
            }
            for reg in ClockWriteReg::ALL {
                if let Some(addr) = clock_write_addr_for_soc(&prof, reg) {
                    assert_not_esp32_mmio(addr);
                }
            }
            for reg in Gpio16ReadReg::ALL {
                if let Some(addr) = gpio_read_addr_for_soc(&prof, reg) {
                    assert_not_esp32_mmio(addr);
                }
            }
            for reg in Gpio16WriteReg::ALL {
                if let Some(addr) = gpio_write_addr_for_soc(&prof, reg) {
                    assert_not_esp32_mmio(addr);
                }
            }
            let (io_mux, func_in, func_out, sig_idx) =
                gpio_wp_addrs_for_soc(&prof, 10).expect("wp pin 10");
            assert_not_esp32_mmio(io_mux);
            assert_not_esp32_mmio(func_in);
            assert_not_esp32_mmio(func_out);
            assert_eq!(sig_idx, 3);
            let ops = gen2_unmask_ops(&prof).expect("unmask ops");
            assert_not_esp32_mmio(ops[0].0);
            for (addr, _) in ops {
                assert_ne!(addr, 0x600C_40E4);
            }
        }

        // Exact ESP-IDF v5.5 §3A spot-checks:
        assert_eq!(
            wdt_reg_addr_for_soc(&ESP32C2_PROFILE, WdtReg::RtcCntlWdtConfig0),
            Some(0x6000_8084)
        );
        assert_eq!(
            wdt_reg_addr_for_soc(&ESP32C2_PROFILE, WdtReg::RtcCntlSwdWprotect),
            Some(0x6000_80A4)
        );
        assert_eq!(
            wdt_reg_addr_for_soc(&ESP32C2_PROFILE, WdtReg::Timg1WdtConfig0),
            None
        );
        assert_eq!(
            wdt_reg_addr_for_soc(&ESP32S3_PROFILE, WdtReg::RtcCntlSwdConf),
            Some(0x6000_80B4)
        );
        assert_eq!(
            clock_read_addr_for_soc(&ESP32S3_PROFILE, ClockReadReg::Spi1W0),
            Some(0x6000_2058)
        );
        assert_eq!(
            clock_read_addr_for_soc(&ESP32S2_PROFILE, ClockReadReg::RtcCntlClkConf),
            Some(0x3F4C_008C)
        );
    }

    #[test]
    fn gen2_translators_reject_zero_unaligned_overflow_and_invalid_bases() {
        let mut s3_zero_sysclk = ESP32S3_PROFILE;
        s3_zero_sysclk.sys_clk_base = 0;
        assert_eq!(
            wdt_reg_addr_for_soc(&s3_zero_sysclk, WdtReg::DportAppCpuCtrlA),
            None
        );
        assert_eq!(
            wdt_reg_addr_for_soc(&s3_zero_sysclk, WdtReg::DportAppCpuCtrlB),
            None
        );
        assert_eq!(
            clock_read_addr_for_soc(&s3_zero_sysclk, ClockReadReg::RtcCntlClkConf),
            None
        );
        assert_eq!(
            clock_write_addr_for_soc(&s3_zero_sysclk, ClockWriteReg::DportCpuPerConf),
            None
        );

        let mut s2_fake_dual = ESP32S2_PROFILE;
        s2_fake_dual.is_dual_core = true;
        assert_eq!(
            wdt_reg_addr_for_soc(&s2_fake_dual, WdtReg::DportAppCpuCtrlA),
            None
        );
        assert_eq!(
            wdt_reg_addr_for_soc(&s2_fake_dual, WdtReg::DportAppCpuCtrlB),
            None
        );

        let mut bad_rtc = ESP32S3_PROFILE;
        bad_rtc.rtc_cntl_base = 0;
        assert_eq!(
            clock_read_addr_for_soc(&bad_rtc, ClockReadReg::RtcCntl),
            None
        );
        assert_eq!(
            clock_write_addr_for_soc(&bad_rtc, ClockWriteReg::RtcCntl),
            None
        );

        let mut bad_timg = ESP32S3_PROFILE;
        bad_timg.timg0_base = 0;
        assert_eq!(
            clock_read_addr_for_soc(&bad_timg, ClockReadReg::Timg0RtcCaliCfg),
            None
        );
        assert_eq!(
            clock_read_addr_for_soc(&bad_timg, ClockReadReg::Timg0RtcCaliCfg1),
            None
        );
        assert_eq!(
            clock_write_addr_for_soc(&bad_timg, ClockWriteReg::Timg0RtcCaliCfg),
            None
        );

        let mut overflow_prof = ESP32S3_PROFILE;
        overflow_prof.sys_clk_base = u32::MAX - 4;
        assert_eq!(
            wdt_reg_addr_for_soc(&overflow_prof, WdtReg::DportAppCpuCtrlA),
            None
        );
        overflow_prof.rtc_cntl_base = u32::MAX - 4;
        assert_eq!(
            wdt_reg_addr_for_soc(&overflow_prof, WdtReg::RtcCntlStore0),
            None
        );
        overflow_prof.timg0_base = u32::MAX - 4;
        assert_eq!(
            clock_read_addr_for_soc(&overflow_prof, ClockReadReg::Timg0RtcCaliCfg),
            None
        );

        let mut unaligned_prof = ESP32S3_PROFILE;
        unaligned_prof.efuse_base = 0x6000_7002;
        assert_eq!(
            clock_read_addr_for_soc(&unaligned_prof, ClockReadReg::EfuseBlk0Rdata3),
            None
        );
        let mut bad_spi_prof = ESP32S3_PROFILE;
        bad_spi_prof.spi1_base = 0;
        assert_eq!(
            clock_read_addr_for_soc(&bad_spi_prof, ClockReadReg::Spi1Cmd),
            None
        );
        assert_eq!(
            clock_write_addr_for_soc(&bad_spi_prof, ClockWriteReg::Spi1Cmd),
            None
        );
    }

    #[test]
    fn gen2_spi_iomux_addr_enforces_gpio_bounds_and_checked_add() {
        assert!(gen2_spi_iomux_addr(&ESP32S2_PROFILE, u32::MAX, u32::MAX, 46).is_some());
        assert_eq!(
            gen2_spi_iomux_addr(&ESP32S2_PROFILE, u32::MAX, u32::MAX, 47),
            None
        );
        assert!(gen2_spi_iomux_addr(&ESP32S3_PROFILE, u32::MAX, u32::MAX, 48).is_some());
        assert_eq!(
            gen2_spi_iomux_addr(&ESP32S3_PROFILE, u32::MAX, u32::MAX, 49),
            None
        );
        assert!(gen2_spi_iomux_addr(&ESP32C2_PROFILE, u32::MAX, u32::MAX, 20).is_some());
        assert_eq!(
            gen2_spi_iomux_addr(&ESP32C2_PROFILE, u32::MAX, u32::MAX, 21),
            None
        );
        assert!(gen2_spi_iomux_addr(&ESP32C3_PROFILE, u32::MAX, u32::MAX, 21).is_some());
        assert_eq!(
            gen2_spi_iomux_addr(&ESP32C3_PROFILE, u32::MAX, u32::MAX, 22),
            None
        );
        assert_eq!(
            gen2_spi_iomux_addr(&ESP32S3_PROFILE, u32::MAX - 4, u32::MAX, 0),
            None
        );
        assert_eq!(
            gen2_spi_iomux_addr(&ESP32S3_PROFILE, u32::MAX, u32::MAX - 4, 0),
            None
        );

        let mut bad_iomux = ESP32S3_PROFILE;
        bad_iomux.io_mux_base = 0;
        assert_eq!(gen2_spi_iomux_addr(&bad_iomux, u32::MAX, u32::MAX, 6), None);
        bad_iomux.io_mux_base = 0x600F_FFFC;
        assert_eq!(
            gen2_spi_iomux_addr(&bad_iomux, u32::MAX, u32::MAX, 10),
            None
        );
    }

    struct RecordingGen2Bus<const N: usize> {
        writes: [(u32, u32); N],
        total: usize,
    }

    impl<const N: usize> RecordingGen2Bus<N> {
        fn new() -> Self {
            Self {
                writes: [(0, 0); N],
                total: 0,
            }
        }
    }

    impl<const N: usize> Gen2MmioBus for RecordingGen2Bus<N> {
        fn read_u32(&self, _addr: u32) -> Result<u32, &'static str> {
            Ok(0)
        }

        fn write_u32(&mut self, addr: u32, val: u32) -> Result<(), &'static str> {
            if self.total < N {
                self.writes[self.total] = (addr, val);
            }
            self.total += 1;
            Ok(())
        }
    }

    #[test]
    fn gen2_map_cache_window_maps_valid_per_soc_slots_and_entries() {
        let mut s2 = Gen2ExtmemHal::new(RecordingGen2Bus::<8>::new(), ESP32S2_PROFILE).expect("s2");
        s2.map_cache_window(0x3F00_0000, 0x0002_0000, 2)
            .expect("s2 drom0");
        s2.map_cache_window(0x4008_0000, 0x0000_0000, 2)
            .expect("s2 irom0");
        let s2_bus = s2.into_bus();
        assert_eq!(s2_bus.total, 4);
        assert_eq!(s2_bus.writes[0], (0x6180_1000 + 192 * 4, (1 << 15) | 2));
        assert_eq!(s2_bus.writes[1], (0x6180_1000 + 193 * 4, (1 << 15) | 3));
        assert_eq!(s2_bus.writes[2], (0x6180_1000 + 8 * 4, 1 << 15));
        assert_eq!(s2_bus.writes[3], (0x6180_1000 + 9 * 4, (1 << 15) | 1));

        let mut s3 = Gen2ExtmemHal::new(RecordingGen2Bus::<4>::new(), ESP32S3_PROFILE).expect("s3");
        s3.map_cache_window(0x4200_0000, 0x0000_0000, 512)
            .expect("s3 full 512");
        let s3_bus = s3.into_bus();
        assert_eq!(s3_bus.total, 512);
        assert_eq!(s3_bus.writes[0], (0x600C_5000, 0));
        assert_eq!(s3_bus.writes[1], (0x600C_5004, 1));

        let mut c2 = Gen2ExtmemHal::new(RecordingGen2Bus::<4>::new(), ESP32C2_PROFILE).expect("c2");
        c2.map_cache_window(0x3C00_0000, 0x0000_0000, 64)
            .expect("c2 full 64");
        let c2_bus = c2.into_bus();
        assert_eq!(c2_bus.total, 64);
        assert_eq!(c2_bus.writes[0], (0x600C_5000, 0));

        let mut c3 = Gen2ExtmemHal::new(RecordingGen2Bus::<4>::new(), ESP32C3_PROFILE).expect("c3");
        c3.map_cache_window(0x4200_0000, 0x0000_0000, 128)
            .expect("c3 full 128");
        let c3_bus = c3.into_bus();
        assert_eq!(c3_bus.total, 128);
        assert_eq!(c3_bus.writes[0], (0x600C_5000, 0));
    }

    #[test]
    fn gen2_map_cache_window_rejects_slot_xip_flash_mask_and_overflow_bounds() {
        for (prof, vaddr_last, over_pages, flash_limit) in [
            (ESP32C2_PROFILE, 0x3C3F_0000, 65, 4 * 1024 * 1024),
            (ESP32C3_PROFILE, 0x3C7F_0000, 129, 8 * 1024 * 1024),
            (ESP32S2_PROFILE, 0x3F3F_0000, 385, 16 * 1024 * 1024),
            (ESP32S3_PROFILE, 0x43FF_0000, 513, 64 * 1024 * 1024),
        ] {
            let mut hal = Gen2ExtmemHal::new(RecordingGen2Bus::<4>::new(), prof).expect("gen2");
            assert!(hal.map_cache_window(prof.drom0_start, 0, 0).is_err());
            assert!(hal
                .map_cache_window(prof.drom0_start, 0, over_pages)
                .is_err());
            assert!(hal.map_cache_window(vaddr_last, 0, 2).is_err());
            assert!(hal.map_cache_window(prof.drom0_start + 4, 0, 1).is_err());
            assert!(hal.map_cache_window(prof.drom0_start, 4, 1).is_err());
            assert!(hal
                .map_cache_window(prof.drom0_start, flash_limit, 1)
                .is_err());
            assert!(hal
                .map_cache_window(prof.drom0_start, flash_limit - prof.mmu_page_size, 2)
                .is_err());
            assert!(hal.map_cache_window(0x3F80_0000, 0, 1).is_err());
            assert!(hal.map_cache_window(0, 0, 1).is_err());
            assert_eq!(hal.into_bus().total, 0);
        }

        // Enlarged XIP/flash bounds must still fail per-SoC MMU slot count and valid_val_mask.
        let mut c2_wide = ESP32C2_PROFILE;
        c2_wide.drom0_end = 0x3C80_0000;
        c2_wide.max_xip_flash_bytes = 8 * 1024 * 1024;
        let mut c2_hal = Gen2ExtmemHal::new(RecordingGen2Bus::<4>::new(), c2_wide).expect("c2");
        assert!(c2_hal.map_cache_window(0x3C3F_0000, 0, 2).is_err());
        assert!(c2_hal
            .map_cache_window(0x3C00_0000, 0x0040_0000, 1)
            .is_err());
        assert_eq!(c2_hal.into_bus().total, 0);

        // Unaligned/overflowing table base or page size must be rejected cleanly.
        let mut bad_table = ESP32S3_PROFILE;
        bad_table.mmu_table_base = 0x600F_FFFC;
        let mut bad_hal = Gen2ExtmemHal::new(RecordingGen2Bus::<4>::new(), bad_table).expect("s3");
        assert!(bad_hal.map_cache_window(0x4200_0000, 0, 1).is_err());
        assert_eq!(bad_hal.into_bus().total, 0);

        let mut bad_page = ESP32S3_PROFILE;
        bad_page.mmu_page_size = 48_000;
        let mut bad_page_hal =
            Gen2ExtmemHal::new(RecordingGen2Bus::<4>::new(), bad_page).expect("s3");
        assert!(bad_page_hal.map_cache_window(0x4200_0000, 0, 1).is_err());
        assert_eq!(bad_page_hal.into_bus().total, 0);
    }

    #[test]
    fn gen2_mmio_allowlist_accepts_peripherals_and_rejects_arbitrary_addrs() {
        for prof in [
            ESP32S2_PROFILE,
            ESP32S3_PROFILE,
            ESP32C2_PROFILE,
            ESP32C3_PROFILE,
        ] {
            for reg in WdtReg::ALL {
                if let Some(addr) = wdt_reg_addr_for_soc(&prof, reg) {
                    assert!(validate_gen2_mmio_addr_for_soc(&prof, addr).is_ok());
                }
            }
            for reg in ClockReadReg::ALL {
                if let Some(addr) = clock_read_addr_for_soc(&prof, reg) {
                    assert!(validate_gen2_mmio_addr_for_soc(&prof, addr).is_ok());
                }
            }
            for reg in ClockWriteReg::ALL {
                if let Some(addr) = clock_write_addr_for_soc(&prof, reg) {
                    assert!(validate_gen2_mmio_addr_for_soc(&prof, addr).is_ok());
                }
            }
            for reg in Gpio16ReadReg::ALL {
                if let Some(addr) = gpio_read_addr_for_soc(&prof, reg) {
                    assert!(validate_gen2_mmio_addr_for_soc(&prof, addr).is_ok());
                }
            }
            for reg in Gpio16WriteReg::ALL {
                if let Some(addr) = gpio_write_addr_for_soc(&prof, reg) {
                    assert!(validate_gen2_mmio_addr_for_soc(&prof, addr).is_ok());
                }
            }
            let (io_mux, func_in, func_out, _) =
                gpio_wp_addrs_for_soc(&prof, 10).expect("wp pin 10");
            assert!(validate_gen2_mmio_addr_for_soc(&prof, io_mux).is_ok());
            assert!(validate_gen2_mmio_addr_for_soc(&prof, func_in).is_ok());
            assert!(validate_gen2_mmio_addr_for_soc(&prof, func_out).is_ok());
            let ops = gen2_unmask_ops(&prof).expect("unmask ops");
            assert!(validate_gen2_mmio_addr_for_soc(&prof, ops[0].0).is_ok());
            let layout = mmu_layout_for_soc(prof.family);
            assert!(validate_gen2_mmio_addr_for_soc(&prof, prof.mmu_table_base).is_ok());
            assert!(validate_gen2_mmio_addr_for_soc(
                &prof,
                prof.mmu_table_base + (layout.entries - 1) * 4
            )
            .is_ok());
            assert!(validate_gen2_mmio_addr_for_soc(
                &prof,
                prof.mmu_table_base + layout.entries * 4
            )
            .is_err());
            assert!(validate_gen2_mmio_addr_for_soc(&prof, 0).is_err());
            assert!(validate_gen2_mmio_addr_for_soc(&prof, prof.gpio_base + 1).is_err());
            assert!(validate_gen2_mmio_addr_for_soc(&prof, prof.app_dram.0).is_err());
            assert!(validate_gen2_mmio_addr_for_soc(&prof, prof.app_iram.0).is_err());
            assert!(validate_gen2_mmio_addr_for_soc(&prof, 0x3FF0_0000).is_err());
            assert!(validate_gen2_mmio_addr_for_soc(&prof, 0x6005_0000).is_err());
            assert!(validate_gen2_mmio_addr_for_soc(&prof, 0x600F_E000).is_err());
        }

        assert!(validate_gen2_mmio_addr_for_soc(&ESP32_PROFILE, 0x6000_8084).is_err());
        assert!(validate_gen2_mmio_addr_for_soc(&ESP32C6_PROFILE, 0x6000_8084).is_err());
        assert!(validate_gen2_mmio_addr_for_soc(&ESP32P4_PROFILE, 0x6000_8084).is_err());
        assert!(validate_gen2_mmio_addr(0).is_err());
        assert!(validate_gen2_mmio_addr(0x600F_E000).is_err());
    }

    #[test]
    fn gen2_volatile_bus_and_hal_enforce_target_and_profile_gates() {
        let mut bus = Gen2VolatileBus::new();
        assert!(bus.read_u32(0).is_err());
        assert!(bus.write_u32(0, 1).is_err());
        assert!(bus.read_u32(0x6000_8084).is_err());
        assert!(bus.write_u32(0x600C_40E4, 1).is_err());

        let mut bad_family = ESP32S3_PROFILE;
        bad_family.family = SocFamily::Esp32;
        assert!(Gen2ExtmemHal::new(RecordingGen2Bus::<4>::new(), bad_family).is_err());

        let mut bad_cache_base = ESP32S3_PROFILE;
        bad_cache_base.cache_mmu_base = 0x600F_E000;
        assert!(Gen2ExtmemHal::new(RecordingGen2Bus::<4>::new(), bad_cache_base).is_err());

        let mut fake_dual_s2 = ESP32S2_PROFILE;
        fake_dual_s2.is_dual_core = true;
        let mut fake_hal =
            Gen2ExtmemHal::new(RecordingGen2Bus::<4>::new(), fake_dual_s2).expect("s2");
        assert!(fake_hal.hold_secondary_core_in_reset().is_err());

        let mut bad_spi = ESP32S3_PROFILE;
        bad_spi.spi0_base = 0x600F_E000;
        let mut spi_hal = Gen2ExtmemHal::new(RecordingGen2Bus::<4>::new(), bad_spi).expect("s3");
        assert!(spi_hal.isolate_psram_cs().is_err());
    }
}
