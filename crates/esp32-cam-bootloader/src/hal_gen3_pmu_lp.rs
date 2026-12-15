//! Generation 3 hardware HAL backend (`ESP32-C5`, `ESP32-C6`, `ESP32-H2`).
//!
//! Covers `PCR` clocks, `PMU` + `LP_WDT` / `SWD`, `LP_AON_STORE0`
//! breadcrumbs, `SPI_MEM` (`SPI0`/`SPI1`), `GPIO`/`IO_MUX` (including `C5`
//! shifted offsets), `SPI_MEM_MMU` (`32`/`64 KiB` pages), and 32-bit aligned
//! RAM loading.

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
use crate::soc::ensure;
use crate::soc::HalGeneration;
use crate::soc::SocFamily;
use crate::soc::SocProfile;
use crate::soc::ACTIVE_SOC;
use crate::strap::StrapError;
use crate::strap::StrapPullMode;
use crate::wdt::WdtMmio;
use crate::wdt::WdtReg;

/// `LP_WDT_WPROTECT_REG` unlock key.
pub const WDT_UNLOCK_KEY: u32 = 0x50D8_3AA1;
/// `LP_WDT_SWD_WPROTECT_REG` unlock key (`Gen3`/`Gen4`).
pub const SWD_UNLOCK_KEY: u32 = 0x50D8_3AA1;
/// `LP_WDT_SWD_AUTO_FEED_EN` bit (`BIT18` in `LP_WDT_SWD_CONFIG_REG`).
pub const LP_SWD_AUTO_FEED_EN: u32 = 1 << 18;
/// `LP_AON_STORE0_REG` address (`DR_REG_LP_AON_BASE + 0x0000`).
pub const LP_AON_STORE0_ADDR: u32 = 0x600B_1000;
/// `LP_AON_SYS_CFG_REG` address (`DR_REG_LP_AON_BASE + 0x0034`).
pub const LP_AON_SYS_CFG_ADDR: u32 = 0x600B_1034;
/// `LP_ANA_BOD_MODE0_CNTL_REG` address (`DR_REG_LP_ANA_BASE + 0x0000`).
pub const LP_ANA_BOD_MODE0_CNTL_ADDR: u32 = 0x600B_2C00;
/// `LP_ANA_FIB_ENABLE_REG` address (`DR_REG_LP_ANA_BASE + 0x0008`).
pub const LP_ANA_FIB_ENABLE_ADDR: u32 = 0x600B_2C08;
/// `SPI_MEM_MMU_ITEM_CONTENT_REG` offset from `SPI0`.
pub const SPI_MEM_MMU_ITEM_CONTENT_OFF: u32 = 0x037C;
/// `SPI_MEM_MMU_ITEM_INDEX_REG` offset from `SPI0`.
pub const SPI_MEM_MMU_ITEM_INDEX_OFF: u32 = 0x0380;
/// `SPI_MEM_MMU_POWER_CTRL_REG` offset from `SPI0` (`0x6000_2384`).
pub const SPI_MEM_MMU_POWER_CTRL_OFF: u32 = 0x0384;

/// Translates `reg` into a verified Generation 3 (`C5`/`C6`/`H2`) MMIO
/// address, or `None` when not present on `soc`.
#[must_use]
pub fn wdt_reg_addr_for_soc(soc: &SocProfile, reg: WdtReg) -> Option<u32> {
    if ensure(soc.hal_gen == HalGeneration::Gen3PmuLp, ()).is_err()
        || ensure(soc.rtc_cntl_base != 0 && soc.timg0_base != 0, ()).is_err()
    {
        return None;
    }
    let lp_wdt = soc.rtc_cntl_base;
    let timg0 = soc.timg0_base;
    let is_h2 = soc.family == SocFamily::Esp32H2;
    let addr = match reg {
        WdtReg::RtcCntlOptions0 => LP_AON_SYS_CFG_ADDR,
        WdtReg::RtcCntlStore0 => LP_AON_STORE0_ADDR,
        WdtReg::RtcCntlBrownOut => LP_ANA_BOD_MODE0_CNTL_ADDR,
        WdtReg::RtcCntlFibSel => LP_ANA_FIB_ENABLE_ADDR,
        WdtReg::RtcCntlWdtConfig0 => lp_wdt,
        WdtReg::RtcCntlWdtConfig1 => lp_wdt + 0x0004,
        WdtReg::RtcCntlWdtFeed => lp_wdt + if is_h2 { 0x0018 } else { 0x0014 },
        WdtReg::RtcCntlWdtWprotect => lp_wdt + if is_h2 { 0x001C } else { 0x0018 },
        WdtReg::RtcCntlSwdConf => lp_wdt + if is_h2 { 0x0020 } else { 0x001C },
        WdtReg::RtcCntlSwdWprotect => lp_wdt + if is_h2 { 0x0024 } else { 0x0020 },
        WdtReg::Timg0WdtConfig0 => timg0 + 0x0048,
        WdtReg::Timg0WdtWprotect => timg0 + 0x0064,
        WdtReg::Timg1WdtConfig0 if soc.timg1_base != 0 => soc.timg1_base + 0x0048,
        WdtReg::Timg1WdtWprotect if soc.timg1_base != 0 => soc.timg1_base + 0x0064,
        WdtReg::DportAppCpuCtrlA
        | WdtReg::DportAppCpuCtrlB
        | WdtReg::RtcCntlSwCpuStall
        | WdtReg::RtcCntlDigPwc
        | WdtReg::RtcCntlDigIso
        | WdtReg::RtcCntlSdioConf
        | WdtReg::Timg1WdtConfig0
        | WdtReg::Timg1WdtWprotect => return None,
    };
    if ensure(addr != 0 && addr.trailing_zeros() >= 2, ()).is_err() {
        return None;
    }
    Some(addr)
}

fn validated_gen3_base(base: u32) -> Result<u32, &'static str> {
    ensure(base != 0, "zero gen3 mmio base")?;
    ensure(base.trailing_zeros() >= 2, "unaligned gen3 mmio base")?;
    ensure(
        (0x6000_0000..0x6010_0000).contains(&base),
        "gen3 mmio base outside aperture",
    )?;
    Ok(base)
}

fn gen3_spi_iomux_addr(
    soc: &SocProfile,
    spi0_off: u32,
    spi1_off: u32,
    gpio_pin: u8,
) -> Option<u32> {
    if ensure(soc.hal_gen == HalGeneration::Gen3PmuLp, ()).is_err() {
        return None;
    }
    let spi0 = validated_gen3_base(soc.spi0_base).ok()?;
    let spi1 = validated_gen3_base(soc.spi1_base).ok()?;
    let io_mux = validated_gen3_base(soc.io_mux_base).ok()?;
    let addr = if spi0_off != u32::MAX {
        spi0.checked_add(spi0_off)?
    } else if spi1_off != u32::MAX {
        spi1.checked_add(spi1_off)?
    } else {
        let pin_off = u32::from(gpio_pin).checked_mul(4)?;
        io_mux.checked_add(0x0004)?.checked_add(pin_off)?
    };
    validated_gen3_base(addr).ok()
}

fn gen3_pcr_clk_addrs(soc: &SocProfile) -> Option<(u32, u32)> {
    if ensure(soc.hal_gen == HalGeneration::Gen3PmuLp, ()).is_err() {
        return None;
    }
    let sys_clk = validated_gen3_base(soc.sys_clk_base).ok()?;
    let (sys_off, cpu_off) = match soc.family {
        SocFamily::Esp32C5 | SocFamily::Esp32C6 => (0x0110, 0x0118),
        SocFamily::Esp32H2 => (0x010C, 0x0114),
        _ => return None,
    };
    let pcr_sysclk = validated_gen3_base(sys_clk.checked_add(sys_off)?).ok()?;
    let pcr_cpu_freq = validated_gen3_base(sys_clk.checked_add(cpu_off)?).ok()?;
    Some((pcr_sysclk, pcr_cpu_freq))
}

/// Translates `reg` into a verified Generation 3 readable Clock/SPI/UART/eFuse
/// MMIO address, or `None` when not present on `soc`.
#[must_use]
pub fn clock_read_addr_for_soc(soc: &SocProfile, reg: ClockReadReg) -> Option<u32> {
    if ensure(soc.hal_gen == HalGeneration::Gen3PmuLp, ()).is_err() {
        return None;
    }
    let uart0 = validated_gen3_base(soc.uart0_base).ok()?;
    let efuse = validated_gen3_base(soc.efuse_base).ok()?;
    let timg0 = validated_gen3_base(soc.timg0_base).ok()?;
    let (pcr_sysclk, pcr_cpu_freq) = gen3_pcr_clk_addrs(soc)?;
    let addr = match reg {
        ClockReadReg::RtcCntl => return None,
        ClockReadReg::EfuseBlk0Rdata3 => efuse.checked_add(0x0038)?,
        ClockReadReg::EfuseBlk0Rdata5 => efuse.checked_add(0x0040)?,
        ClockReadReg::RtcCntlClkConf => pcr_sysclk,
        ClockReadReg::DportCpuPerConf => pcr_cpu_freq,
        ClockReadReg::Uart0Status => uart0.checked_add(0x001C)?,
        ClockReadReg::Timg0RtcCaliCfg => timg0.checked_add(0x0068)?,
        ClockReadReg::Timg0RtcCaliCfg1 => timg0.checked_add(0x006C)?,
        ClockReadReg::Spi0Ctrl => gen3_spi_iomux_addr(soc, 0x08, u32::MAX, 0)?,
        ClockReadReg::Spi0Ctrl2 => gen3_spi_iomux_addr(soc, 0x10, u32::MAX, 0)?,
        ClockReadReg::Spi0Clock => gen3_spi_iomux_addr(soc, 0x14, u32::MAX, 0)?,
        ClockReadReg::Spi0User => gen3_spi_iomux_addr(soc, 0x18, u32::MAX, 0)?,
        ClockReadReg::Spi0User1 => gen3_spi_iomux_addr(soc, 0x1C, u32::MAX, 0)?,
        ClockReadReg::Spi1Cmd => gen3_spi_iomux_addr(soc, u32::MAX, 0x00, 0)?,
        ClockReadReg::Spi1Ctrl => gen3_spi_iomux_addr(soc, u32::MAX, 0x08, 0)?,
        ClockReadReg::Spi1Ctrl2 => gen3_spi_iomux_addr(soc, u32::MAX, 0x10, 0)?,
        ClockReadReg::Spi1Clock => gen3_spi_iomux_addr(soc, u32::MAX, 0x14, 0)?,
        ClockReadReg::Spi1User => gen3_spi_iomux_addr(soc, u32::MAX, 0x18, 0)?,
        ClockReadReg::Spi1User1 => gen3_spi_iomux_addr(soc, u32::MAX, 0x1C, 0)?,
        ClockReadReg::Spi1User2 => gen3_spi_iomux_addr(soc, u32::MAX, 0x20, 0)?,
        ClockReadReg::Spi1MosiDlen => gen3_spi_iomux_addr(soc, u32::MAX, 0x24, 0)?,
        ClockReadReg::Spi1MisoDlen => gen3_spi_iomux_addr(soc, u32::MAX, 0x28, 0)?,
        ClockReadReg::Spi1W0 => gen3_spi_iomux_addr(soc, u32::MAX, 0x58, 0)?,
        ClockReadReg::Spi1Ext2 => gen3_spi_iomux_addr(soc, u32::MAX, 0x54, 0)?,
        ClockReadReg::IoMuxGpio6 => gen3_spi_iomux_addr(soc, u32::MAX, u32::MAX, 6)?,
        ClockReadReg::IoMuxGpio7 => gen3_spi_iomux_addr(soc, u32::MAX, u32::MAX, 7)?,
        ClockReadReg::IoMuxGpio8 => gen3_spi_iomux_addr(soc, u32::MAX, u32::MAX, 8)?,
        ClockReadReg::IoMuxGpio9 => gen3_spi_iomux_addr(soc, u32::MAX, u32::MAX, 9)?,
        ClockReadReg::IoMuxGpio10 => gen3_spi_iomux_addr(soc, u32::MAX, u32::MAX, 10)?,
        ClockReadReg::IoMuxGpio11 => gen3_spi_iomux_addr(soc, u32::MAX, u32::MAX, 11)?,
    };
    validated_gen3_base(addr).ok()
}

/// Translates `reg` into a verified Generation 3 writable Clock/SPI/UART
/// MMIO address, or `None` when not present on `soc`.
#[must_use]
pub fn clock_write_addr_for_soc(soc: &SocProfile, reg: ClockWriteReg) -> Option<u32> {
    if ensure(soc.hal_gen == HalGeneration::Gen3PmuLp, ()).is_err() {
        return None;
    }
    let uart0 = validated_gen3_base(soc.uart0_base).ok()?;
    let timg0 = validated_gen3_base(soc.timg0_base).ok()?;
    let (pcr_sysclk, pcr_cpu_freq) = gen3_pcr_clk_addrs(soc)?;
    let addr = match reg {
        ClockWriteReg::SysconXtalTickConf
        | ClockWriteReg::SysconPllTickConf
        | ClockWriteReg::RtcCntl => return None,
        ClockWriteReg::RtcCntlClkConf => pcr_sysclk,
        ClockWriteReg::DportCpuPerConf => pcr_cpu_freq,
        ClockWriteReg::Uart0Clkdiv => uart0.checked_add(0x0014)?,
        ClockWriteReg::Timg0RtcCaliCfg => timg0.checked_add(0x0068)?,
        ClockWriteReg::Spi0Ctrl => gen3_spi_iomux_addr(soc, 0x08, u32::MAX, 0)?,
        ClockWriteReg::Spi0Ctrl2 => gen3_spi_iomux_addr(soc, 0x10, u32::MAX, 0)?,
        ClockWriteReg::Spi0Clock => gen3_spi_iomux_addr(soc, 0x14, u32::MAX, 0)?,
        ClockWriteReg::Spi0User => gen3_spi_iomux_addr(soc, 0x18, u32::MAX, 0)?,
        ClockWriteReg::Spi0User1 => gen3_spi_iomux_addr(soc, 0x1C, u32::MAX, 0)?,
        ClockWriteReg::Spi1Cmd => gen3_spi_iomux_addr(soc, u32::MAX, 0x00, 0)?,
        ClockWriteReg::Spi1Ctrl => gen3_spi_iomux_addr(soc, u32::MAX, 0x08, 0)?,
        ClockWriteReg::Spi1Ctrl2 => gen3_spi_iomux_addr(soc, u32::MAX, 0x10, 0)?,
        ClockWriteReg::Spi1Clock => gen3_spi_iomux_addr(soc, u32::MAX, 0x14, 0)?,
        ClockWriteReg::Spi1User => gen3_spi_iomux_addr(soc, u32::MAX, 0x18, 0)?,
        ClockWriteReg::Spi1User1 => gen3_spi_iomux_addr(soc, u32::MAX, 0x1C, 0)?,
        ClockWriteReg::Spi1User2 => gen3_spi_iomux_addr(soc, u32::MAX, 0x20, 0)?,
        ClockWriteReg::Spi1MosiDlen => gen3_spi_iomux_addr(soc, u32::MAX, 0x24, 0)?,
        ClockWriteReg::Spi1MisoDlen => gen3_spi_iomux_addr(soc, u32::MAX, 0x28, 0)?,
        ClockWriteReg::Spi1W0 => gen3_spi_iomux_addr(soc, u32::MAX, 0x58, 0)?,
        ClockWriteReg::IoMuxGpio6 => gen3_spi_iomux_addr(soc, u32::MAX, u32::MAX, 6)?,
        ClockWriteReg::IoMuxGpio7 => gen3_spi_iomux_addr(soc, u32::MAX, u32::MAX, 7)?,
        ClockWriteReg::IoMuxGpio8 => gen3_spi_iomux_addr(soc, u32::MAX, u32::MAX, 8)?,
        ClockWriteReg::IoMuxGpio9 => gen3_spi_iomux_addr(soc, u32::MAX, u32::MAX, 9)?,
        ClockWriteReg::IoMuxGpio10 => gen3_spi_iomux_addr(soc, u32::MAX, u32::MAX, 10)?,
        ClockWriteReg::IoMuxGpio11 => gen3_spi_iomux_addr(soc, u32::MAX, u32::MAX, 11)?,
    };
    validated_gen3_base(addr).ok()
}

struct Gen3GpioLayout {
    enable_w1ts: u32,
    enable_w1tc: u32,
    in_reg: u32,
    func0_in: u32,
    func0_out: u32,
    wp_sig_idx: u32,
    max_gpio: u8,
}

fn gen3_gpio_layout(family: SocFamily) -> Option<Gen3GpioLayout> {
    if ensure(
        matches!(
            family,
            SocFamily::Esp32C5 | SocFamily::Esp32C6 | SocFamily::Esp32H2
        ),
        (),
    )
    .is_err()
        || ensure(LP_AON_STORE0_ADDR != 0, ()).is_err()
    {
        return None;
    }
    let layout = match family {
        SocFamily::Esp32C5 => Gen3GpioLayout {
            enable_w1ts: 0x0038,
            enable_w1tc: 0x003C,
            in_reg: 0x0064,
            func0_in: 0x02D4,
            func0_out: 0x0AD4,
            wp_sig_idx: 60,
            max_gpio: 28,
        },
        SocFamily::Esp32C6 => Gen3GpioLayout {
            enable_w1ts: 0x0024,
            enable_w1tc: 0x0028,
            in_reg: 0x003C,
            func0_in: 0x0154,
            func0_out: 0x0554,
            wp_sig_idx: 124,
            max_gpio: 30,
        },
        SocFamily::Esp32H2 => Gen3GpioLayout {
            enable_w1ts: 0x0024,
            enable_w1tc: 0x0028,
            in_reg: 0x003C,
            func0_in: 0x0154,
            func0_out: 0x0554,
            wp_sig_idx: 124,
            max_gpio: 27,
        },
        _ => return None,
    };
    Some(layout)
}

/// Translates `reg` into a verified Generation 3 readable GPIO/eFuse address.
#[must_use]
pub fn gpio_read_addr_for_soc(soc: &SocProfile, reg: Gpio16ReadReg) -> Option<u32> {
    if ensure(soc.hal_gen == HalGeneration::Gen3PmuLp, ()).is_err()
        || ensure(soc.efuse_base != 0, ()).is_err()
    {
        return None;
    }
    match reg {
        Gpio16ReadReg::RtcIoDigPadHold => None,
        Gpio16ReadReg::EfuseBlk0Rdata3 => Some(soc.efuse_base + 0x0038),
    }
}

/// Translates `reg` into a verified Generation 3 writable `GPIO`/`IO_MUX`
/// address.
#[must_use]
pub fn gpio_write_addr_for_soc(soc: &SocProfile, reg: Gpio16WriteReg) -> Option<u32> {
    if ensure(soc.hal_gen == HalGeneration::Gen3PmuLp, ()).is_err()
        || ensure(soc.gpio_base != 0 && soc.io_mux_base != 0, ()).is_err()
    {
        return None;
    }
    let layout = gen3_gpio_layout(soc.family)?;
    match reg {
        Gpio16WriteReg::RtcIoDigPadHold => None,
        Gpio16WriteReg::IoMuxGpio16 => Some(soc.io_mux_base + 0x0004 + 16 * 4),
        Gpio16WriteReg::GpioFunc16OutSelCfg => Some(soc.gpio_base + layout.func0_out + 16 * 4),
    }
}

/// Returns `(io_mux_addr, func_in_addr, func_out_addr, sig_idx)` for routing
/// SPI flash `WP` on `pin` for a Generation 3 `SoC` (`C5`/`C6`/`H2`).
#[must_use]
pub fn gpio_wp_addrs_for_soc(soc: &SocProfile, pin: u8) -> Option<(u32, u32, u32, u32)> {
    if ensure(soc.hal_gen == HalGeneration::Gen3PmuLp, ()).is_err()
        || ensure(soc.gpio_base != 0 && soc.io_mux_base != 0, ()).is_err()
    {
        return None;
    }
    let layout = gen3_gpio_layout(soc.family)?;
    if ensure(pin <= layout.max_gpio, ()).is_err() {
        return None;
    }
    let io_mux = soc.io_mux_base + 0x0004 + u32::from(pin) * 4;
    let func_in = soc.gpio_base + layout.func0_in + layout.wp_sig_idx * 4;
    let func_out = soc.gpio_base + layout.func0_out + u32::from(pin) * 4;
    Some((io_mux, func_in, func_out, layout.wp_sig_idx))
}

/// Returns `(mmu_pwr_ctrl_addr, extmem_l1_ctrl_addr)` for Generation 3 cache
/// and MMU bus unmasking (`0x6000_2384` and `0x600C_8000`).
///
/// # Errors
/// Returns an error if `soc` is not a valid Generation 3 profile.
pub fn gen3_unmask_ops(soc: &SocProfile) -> Result<(u32, u32), &'static str> {
    ensure(
        soc.hal_gen == HalGeneration::Gen3PmuLp,
        "profile is not Gen3PmuLp",
    )?;
    ensure(
        soc.spi0_base != 0 && soc.cache_mmu_base != 0,
        "invalid Gen3 cache/spi0 base",
    )?;
    Ok((
        soc.spi0_base + SPI_MEM_MMU_POWER_CTRL_OFF,
        soc.cache_mmu_base,
    ))
}

/// Abstract 32-bit MMIO bus for `Gen3PmuLpHal`.
pub trait Gen3MmioBus {
    /// Reads a 32-bit MMIO register at `addr`.
    fn read_u32(&self, addr: u32) -> u32;
    /// Writes `val` to a 32-bit MMIO register at `addr`.
    fn write_u32(&mut self, addr: u32, val: u32);
}

const MAX_GEN3_PAGES: u32 = 512;

struct Gen3MmuWindow {
    valid_bit: u32,
    slot_base: u32,
    phys_page: u32,
}

fn validated_gen3_mmu_window(
    profile: &SocProfile,
    vaddr: u32,
    paddr: u32,
    pages: u32,
) -> Result<Gen3MmuWindow, &'static str> {
    ensure(pages > 0 && pages <= MAX_GEN3_PAGES, "invalid mmu pages")?;
    let page_size = profile.mmu_page_size;
    ensure(page_size > 0, "invalid mmu_page_size")?;
    ensure(
        vaddr.is_multiple_of(page_size) && paddr.is_multiple_of(page_size),
        "unaligned mmu address",
    )?;
    let span = pages.checked_mul(page_size).ok_or("mmu vaddr overflow")?;
    let vaddr_end = vaddr.checked_add(span).ok_or("mmu vaddr end overflow")?;
    let fits_data_win = profile.drom0_start < profile.drom0_end
        && vaddr >= profile.drom0_start
        && vaddr_end <= profile.drom0_end;
    let fits_code_win = profile.irom0_start < profile.irom0_end
        && vaddr >= profile.irom0_start
        && vaddr_end <= profile.irom0_end;
    ensure(fits_data_win || fits_code_win, "vaddr outside xip window")?;
    let valid_bit = if profile.family == SocFamily::Esp32C5 {
        1u32 << 10
    } else {
        1u32 << 9
    };
    let slot_base = (vaddr / page_size) & 0x1FF;
    let slot_end = slot_base.checked_add(pages).ok_or("mmu slot overflow")?;
    ensure(slot_end <= MAX_GEN3_PAGES, "mmu slot index out of bounds")?;
    let phys_page = paddr / page_size;
    let max_phys_pages = profile.max_xip_flash_bytes / page_size;
    let phys_end = phys_page.checked_add(pages).ok_or("mmu phys overflow")?;
    ensure(
        phys_end <= valid_bit && phys_end <= max_phys_pages,
        "mmu phys page out of bounds",
    )?;
    Ok(Gen3MmuWindow {
        valid_bit,
        slot_base,
        phys_page,
    })
}

/// Generation 3 (`PCR` + `PMU` + `LP_WDT`) hardware driver.
pub struct Gen3PmuLpHal<B: Gen3MmioBus> {
    bus: B,
    profile: SocProfile,
}

impl<B: Gen3MmioBus> Gen3PmuLpHal<B> {
    /// Creates a new `Gen3PmuLpHal` driver for `profile`.
    ///
    /// # Errors
    /// Returns an error if `profile.hal_gen` is not [`HalGeneration::Gen3PmuLp`].
    pub fn new(bus: B, profile: SocProfile) -> Result<Self, &'static str> {
        ensure(
            profile.hal_gen == HalGeneration::Gen3PmuLp,
            "profile is not Gen3PmuLp",
        )?;
        ensure(!profile.is_dual_core, "Gen3PmuLp SoCs are single-core")?;
        Ok(Self { bus, profile })
    }

    /// Consumes the driver and returns the underlying MMIO bus.
    #[must_use]
    pub fn into_bus(self) -> B {
        self.bus
    }

    /// Disables `LP_WDT` and enables `SWD` auto-feed using per-SoC offsets
    /// (`C5`/`C6` vs `H2`).
    ///
    /// # Errors
    /// Returns an error if `rtc_cntl_base` is zero.
    pub fn disable_watchdogs_and_feed_swd(&mut self) -> Result<(), &'static str> {
        ensure(self.profile.rtc_cntl_base != 0, "invalid lp_wdt base")?;
        ensure(WDT_UNLOCK_KEY != 0, "invalid wdt key")?;
        let wdt_cfg0 = wdt_reg_addr_for_soc(&self.profile, WdtReg::RtcCntlWdtConfig0)
            .ok_or("missing lp_wdt cfg0")?;
        let wdt_wprot = wdt_reg_addr_for_soc(&self.profile, WdtReg::RtcCntlWdtWprotect)
            .ok_or("missing lp_wdt wprot")?;
        let swd_conf = wdt_reg_addr_for_soc(&self.profile, WdtReg::RtcCntlSwdConf)
            .ok_or("missing swd conf")?;
        let swd_wprot = wdt_reg_addr_for_soc(&self.profile, WdtReg::RtcCntlSwdWprotect)
            .ok_or("missing swd wprot")?;
        self.bus.write_u32(wdt_wprot, WDT_UNLOCK_KEY);
        self.bus.write_u32(wdt_cfg0, 0);
        self.bus.write_u32(wdt_wprot, 0);
        self.bus.write_u32(swd_wprot, SWD_UNLOCK_KEY);
        let cur = self.bus.read_u32(swd_conf);
        self.bus.write_u32(swd_conf, cur | LP_SWD_AUTO_FEED_EN);
        self.bus.write_u32(swd_wprot, 0);
        Ok(())
    }

    /// Powers on `SPI0` MMU memory and unmasks `EXTMEM` L1 cache buses.
    ///
    /// # Errors
    /// Returns an error if `profile` is invalid.
    pub fn unmask_flash_cache(&mut self) -> Result<(), &'static str> {
        let (pwr_reg, l1_ctrl) = gen3_unmask_ops(&self.profile)?;
        ensure(pwr_reg != 0 && l1_ctrl != 0, "invalid Gen3 unmask addrs")?;
        let pwr = self.bus.read_u32(pwr_reg);
        self.bus
            .write_u32(pwr_reg, (pwr & !(1 << 1)) | (1 << 0) | (1 << 2));
        let ctrl = self.bus.read_u32(l1_ctrl);
        self.bus.write_u32(l1_ctrl, ctrl & !0x03);
        Ok(())
    }

    /// Maps `pages` MMU entries via `SPI_MEM_MMU_ITEM_INDEX/CONTENT` using
    /// verified per-SoC valid bits (`C5`: `BIT10`, `C6`/`H2`: `BIT9`).
    ///
    /// # Errors
    /// Returns an error if `pages` is zero or exceeds `512`, `mmu_page_size` or
    /// `spi0_base` is invalid, addresses are unaligned or out of range, or the
    /// mapping loop fails to write all `pages` entries.
    pub fn map_cache_window(
        &mut self,
        vaddr: u32,
        paddr: u32,
        pages: u32,
    ) -> Result<(), &'static str> {
        ensure(self.profile.spi0_base != 0, "invalid spi0_base")?;
        let idx_reg = self
            .profile
            .spi0_base
            .checked_add(SPI_MEM_MMU_ITEM_INDEX_OFF)
            .ok_or("spi0 idx_reg overflow")?;
        let val_reg = self
            .profile
            .spi0_base
            .checked_add(SPI_MEM_MMU_ITEM_CONTENT_OFF)
            .ok_or("spi0 val_reg overflow")?;
        ensure(
            idx_reg.trailing_zeros() >= 2 && val_reg.trailing_zeros() >= 2,
            "unaligned spi0 mmu reg",
        )?;
        let win = validated_gen3_mmu_window(&self.profile, vaddr, paddr, pages)?;
        let mut mapped = 0u32;
        for idx in 0..MAX_GEN3_PAGES {
            if idx >= pages {
                break;
            }
            let slot = win.slot_base.checked_add(idx).ok_or("mmu slot overflow")?;
            let entry = win
                .phys_page
                .checked_add(idx)
                .ok_or("mmu phys page overflow")?;
            self.bus.write_u32(idx_reg, slot);
            self.bus.write_u32(val_reg, win.valid_bit | entry);
            mapped = mapped.checked_add(1).ok_or("mmu count overflow")?;
        }
        ensure(mapped == pages, "mmu window mapping incomplete")?;
        Ok(())
    }

    /// Writes a forensic breadcrumb to `LP_AON_STORE0_REG`.
    ///
    /// # Errors
    /// Returns an error if `code` is zero or `rtc_cntl_base` is zero.
    pub fn write_breadcrumb(&mut self, code: u32) -> Result<(), &'static str> {
        ensure(self.profile.rtc_cntl_base != 0, "invalid lp_wdt base")?;
        ensure(code != 0, "breadcrumb code must be non-zero")?;
        self.bus.write_u32(LP_AON_STORE0_ADDR, code);
        Ok(())
    }
}

fn validate_gen3_mmio_addr_for_soc(soc: &SocProfile, addr: u32) -> Result<u32, &'static str> {
    ensure(
        soc.hal_gen == HalGeneration::Gen3PmuLp,
        "active soc is not Gen3PmuLp",
    )?;
    ensure(addr != 0, "null gen3 mmio address")?;
    ensure(addr.trailing_zeros() >= 2, "unaligned gen3 mmio address")?;
    ensure(
        (0x6000_0000..0x6010_0000).contains(&addr),
        "gen3 mmio address outside aperture",
    )?;
    let windows = [
        (soc.uart0_base, 0x0400u32),
        (soc.spi0_base, 0x0400),
        (soc.spi1_base, 0x0400),
        (soc.timg0_base, 0x0400),
        (soc.timg1_base, 0x0400),
        (soc.io_mux_base, 0x0400),
        (soc.gpio_base, 0x1000),
        (soc.sys_clk_base, 0x0400),
        (soc.efuse_base, 0x0400),
        (soc.rtc_cntl_base, 0x0400),
        (soc.cache_mmu_base, 0x0400),
    ];
    let mut in_periph = false;
    for (base, size) in windows {
        if base == 0 || !(0x6000_0000..0x6010_0000).contains(&base) {
            continue;
        }
        let Some(end) = base.checked_add(size) else {
            continue;
        };
        if (base..end).contains(&addr) {
            in_periph = true;
            break;
        }
    }
    let in_fixed_lp = matches!(
        addr,
        LP_AON_STORE0_ADDR
            | LP_AON_SYS_CFG_ADDR
            | LP_ANA_BOD_MODE0_CNTL_ADDR
            | LP_ANA_FIB_ENABLE_ADDR
    );
    ensure(in_periph || in_fixed_lp, "disallowed gen3 mmio address")?;
    Ok(addr)
}

/// Bare-metal volatile MMIO bus for `Gen3PmuLpHal`.
struct Gen3VolatileBus {
    _private: (),
}

impl Gen3VolatileBus {
    const fn new() -> Self {
        Self { _private: () }
    }
}

impl Gen3MmioBus for Gen3VolatileBus {
    fn read_u32(&self, addr: u32) -> u32 {
        let Ok(valid_addr) = validate_gen3_mmio_addr_for_soc(&ACTIVE_SOC, addr) else {
            return 0;
        };
        // DEVIATION R9-1: Volatile MMIO read for bare-metal Gen3 HAL.
        // Approved by Jose Molina on 2026-12-13.
        // DEVIATION R9-2: Raw pointer cast to verified MMIO address.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Gen3 peripherals are memory-mapped at fixed addresses.
        // SAFETY: `Gen3VolatileBus` is module-private and
        // `validate_gen3_mmio_addr_for_soc` verified `ACTIVE_SOC` is Gen3 and
        // `valid_addr` is non-zero, 4-byte aligned, and inside the allowlist.
        unsafe { core::ptr::read_volatile(valid_addr as *const u32) }
    }

    fn write_u32(&mut self, addr: u32, val: u32) {
        let Ok(valid_addr) = validate_gen3_mmio_addr_for_soc(&ACTIVE_SOC, addr) else {
            return;
        };
        // DEVIATION R9-1: Volatile MMIO write for bare-metal Gen3 HAL.
        // Approved by Jose Molina on 2026-12-13.
        // DEVIATION R9-2: Raw pointer cast to verified MMIO address.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Gen3 peripherals are memory-mapped at fixed addresses.
        // SAFETY: `Gen3VolatileBus` is module-private and
        // `validate_gen3_mmio_addr_for_soc` verified `ACTIVE_SOC` is Gen3 and
        // `valid_addr` is non-zero, 4-byte aligned, and inside the allowlist.
        unsafe { core::ptr::write_volatile(valid_addr as *mut u32, val) }
    }
}

static GEN3_WDT_CLAIMED: AtomicBool = AtomicBool::new(false);
// DEVIATION R8-8: Bare-metal singleton flags require target_arch cfg.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
static GEN3_CLK_CLAIMED: AtomicBool = AtomicBool::new(false);
// DEVIATION R8-8: Bare-metal singleton flags require target_arch cfg.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
static GEN3_GPIO_CLAIMED: AtomicBool = AtomicBool::new(false);
// DEVIATION R8-8: Bare-metal singleton flags require target_arch cfg.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
static GEN3_RAM_CLAIMED: AtomicBool = AtomicBool::new(false);
// DEVIATION R8-8: Bare-metal singleton flags require target_arch cfg.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
static GEN3_MASK_CLAIMED: AtomicBool = AtomicBool::new(false);

/// Generation 3 [`WdtMmio`] singleton.
pub struct Gen3WdtMmio {
    _private: (),
}

impl Gen3WdtMmio {
    /// Claims the singleton `Gen3WdtMmio` handle.
    // DEVIATION R8-8: Bare-metal singleton claim requires target_arch cfg.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    #[must_use]
    pub fn take() -> Option<Self> {
        if ensure(ACTIVE_SOC.hal_gen == HalGeneration::Gen3PmuLp, ()).is_err()
            || ensure(ACTIVE_SOC.rtc_cntl_base != 0, ()).is_err()
        {
            return None;
        }
        if crate::soc::claim_singleton(&GEN3_WDT_CLAIMED) {
            Some(Self { _private: () })
        } else {
            None
        }
    }

    /// Steals `Gen3WdtMmio` for diverging fault/panic handlers.
    ///
    /// # Safety
    /// Caller must be on the single-core boot path about to reset.
    // DEVIATION R9-1: Fault-reset WDT steal requires unsafe.
    // Approved by Jose Molina on 2026-12-13.
    // JUSTIFICATION: Fault/panic reset path must record WDT breadcrumb.
    // SAFETY: Single-core diverging fault path with interrupts masked.
    #[must_use]
    pub unsafe fn steal() -> Self {
        let _ = &GEN3_WDT_CLAIMED;
        Self { _private: () }
    }
}

impl WdtMmio for Gen3WdtMmio {
    fn read_u32(&self, reg: WdtReg) -> u32 {
        let Some(addr) = wdt_reg_addr_for_soc(&ACTIVE_SOC, reg) else {
            return 0;
        };
        if ensure(addr != 0, ()).is_err() || ensure(addr.trailing_zeros() >= 2, ()).is_err() {
            return 0;
        }
        Gen3VolatileBus::new().read_u32(addr)
    }

    fn write_u32(&mut self, reg: WdtReg, val: u32) {
        let Some(addr) = wdt_reg_addr_for_soc(&ACTIVE_SOC, reg) else {
            return;
        };
        if ensure(addr != 0, ()).is_err() || ensure(addr.trailing_zeros() >= 2, ()).is_err() {
            return;
        }
        Gen3VolatileBus::new().write_u32(addr, val);
    }
}

/// Generation 3 [`ClockMmio`] singleton.
pub struct Gen3ClockMmio {
    _private: (),
}

impl Gen3ClockMmio {
    /// Claims the singleton `Gen3ClockMmio` handle.
    ///
    /// # Safety
    /// Caller must be on the single-core boot path.
    // DEVIATION R8-8: Bare-metal singleton claim requires target_arch cfg.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    // DEVIATION R9-1: Singleton take signature matches XtensaClockMmio.
    // Approved by Jose Molina on 2026-12-13.
    // JUSTIFICATION: Matches `XtensaClockMmio::take` signature.
    // SAFETY: Caller runs single-core with interrupts masked.
    #[must_use]
    pub unsafe fn take() -> Option<Self> {
        if ensure(ACTIVE_SOC.hal_gen == HalGeneration::Gen3PmuLp, ()).is_err()
            || ensure(ACTIVE_SOC.spi1_base != 0, ()).is_err()
        {
            return None;
        }
        if crate::soc::claim_singleton(&GEN3_CLK_CLAIMED) {
            Some(Self { _private: () })
        } else {
            None
        }
    }
}

impl ClockMmio for Gen3ClockMmio {
    fn read_u32(&self, reg: ClockReadReg) -> u32 {
        let Some(addr) = clock_read_addr_for_soc(&ACTIVE_SOC, reg) else {
            return 0;
        };
        if ensure(addr != 0, ()).is_err() || ensure(addr.trailing_zeros() >= 2, ()).is_err() {
            return 0;
        }
        Gen3VolatileBus::new().read_u32(addr)
    }

    fn write_u32(&mut self, reg: ClockWriteReg, val: u32) {
        let Some(addr) = clock_write_addr_for_soc(&ACTIVE_SOC, reg) else {
            return;
        };
        if ensure(addr != 0, ()).is_err() || ensure(addr.trailing_zeros() >= 2, ()).is_err() {
            return;
        }
        Gen3VolatileBus::new().write_u32(addr, val);
    }
}

/// Generation 3 [`GpioMmio`] singleton.
pub struct Gen3GpioMmio {
    _private: (),
}

impl Gen3GpioMmio {
    /// Claims the singleton `Gen3GpioMmio` handle.
    ///
    /// # Safety
    /// Caller must be on the single-core boot path.
    // DEVIATION R8-8: Bare-metal singleton claim requires target_arch cfg.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    // DEVIATION R9-1: Singleton take signature matches XtensaGpioMmio.
    // Approved by Jose Molina on 2026-12-13.
    // JUSTIFICATION: Matches `XtensaGpioMmio::take` signature.
    // SAFETY: Caller runs single-core with interrupts masked.
    #[must_use]
    pub unsafe fn take() -> Option<Self> {
        if ensure(ACTIVE_SOC.hal_gen == HalGeneration::Gen3PmuLp, ()).is_err()
            || ensure(ACTIVE_SOC.gpio_base != 0, ()).is_err()
        {
            return None;
        }
        if crate::soc::claim_singleton(&GEN3_GPIO_CLAIMED) {
            Some(Self { _private: () })
        } else {
            None
        }
    }
}

impl GpioMmio for Gen3GpioMmio {
    fn read_u32(&self, reg: Gpio16ReadReg) -> u32 {
        let Some(addr) = gpio_read_addr_for_soc(&ACTIVE_SOC, reg) else {
            return 0;
        };
        if ensure(addr != 0, ()).is_err() || ensure(addr.trailing_zeros() >= 2, ()).is_err() {
            return 0;
        }
        Gen3VolatileBus::new().read_u32(addr)
    }

    fn write_u32(&mut self, reg: Gpio16WriteReg, val: u32) {
        let Some(addr) = gpio_write_addr_for_soc(&ACTIVE_SOC, reg) else {
            return;
        };
        if ensure(addr != 0, ()).is_err() || ensure(addr.trailing_zeros() >= 2, ()).is_err() {
            return;
        }
        Gen3VolatileBus::new().write_u32(addr, val);
    }

    fn set_gpio16_out_high(&mut self) {
        if ensure(ACTIVE_SOC.gpio_base != 0, ()).is_err()
            || ensure(ACTIVE_SOC.hal_gen == HalGeneration::Gen3PmuLp, ()).is_err()
        {
            return;
        }
        Gen3VolatileBus::new().write_u32(ACTIVE_SOC.gpio_base + 0x0008, 1 << 16);
    }

    fn set_gpio16_output_enable(&mut self) {
        let Some(layout) = gen3_gpio_layout(ACTIVE_SOC.family) else {
            return;
        };
        if ensure(ACTIVE_SOC.gpio_base != 0, ()).is_err()
            || ensure(layout.enable_w1ts != 0, ()).is_err()
        {
            return;
        }
        Gen3VolatileBus::new().write_u32(ACTIVE_SOC.gpio_base + layout.enable_w1ts, 1 << 16);
    }

    fn read_gpio_level(&mut self, pin: u8) -> Option<bool> {
        let layout = gen3_gpio_layout(ACTIVE_SOC.family)?;
        if ensure(pin <= layout.max_gpio, ()).is_err()
            || ensure(ACTIVE_SOC.gpio_base != 0, ()).is_err()
        {
            return None;
        }
        let bit = 1u32 << pin;
        Gen2Compat::clear_and_sample(&ACTIVE_SOC, layout.enable_w1tc, layout.in_reg, bit)
    }

    fn configure_strap_input(&mut self, pin: u8, pull: StrapPullMode) -> Result<(), StrapError> {
        let layout = gen3_gpio_layout(ACTIVE_SOC.family).ok_or(StrapError::InvalidPin)?;
        ensure(pin <= layout.max_gpio, StrapError::InvalidPin)?;
        ensure(
            ACTIVE_SOC.gpio_base != 0 && ACTIVE_SOC.io_mux_base != 0,
            StrapError::InvalidPin,
        )?;
        let pull_bit = match pull {
            StrapPullMode::PullUp => 1u32 << 8,
            StrapPullMode::PullDown => 1u32 << 7,
        };
        let cfg = (1u32 << 12) | (1u32 << 9) | pull_bit;
        let mux_addr = ACTIVE_SOC.io_mux_base + 0x0004 + u32::from(pin) * 4;
        let mut bus = Gen3VolatileBus::new();
        bus.write_u32(ACTIVE_SOC.gpio_base + layout.enable_w1tc, 1u32 << pin);
        bus.write_u32(mux_addr, cfg);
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
        let mut bus = Gen3VolatileBus::new();
        bus.write_u32(io_mux, (1u32 << 12) | (1u32 << 9));
        bus.write_u32(func_in, (1u32 << 7) | u32::from(pin));
        bus.write_u32(func_out, sig_idx);
    }
}

struct Gen2Compat;

impl Gen2Compat {
    fn clear_and_sample(
        soc: &SocProfile,
        enable_w1tc_off: u32,
        in_reg_off: u32,
        bit: u32,
    ) -> Option<bool> {
        if ensure(soc.gpio_base != 0, ()).is_err() || ensure(bit != 0, ()).is_err() {
            return None;
        }
        let mut bus = Gen3VolatileBus::new();
        bus.write_u32(soc.gpio_base + enable_w1tc_off, bit);
        let sampled = bus.read_u32(soc.gpio_base + in_reg_off);
        Some((sampled & bit) != 0)
    }
}

/// Generation 3 [`RamSink`] singleton using 32-bit aligned volatile stores.
pub struct Gen3RamSink {
    _private: (),
}

impl Gen3RamSink {
    /// Claims the singleton `Gen3RamSink` handle.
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
        if ensure(ACTIVE_SOC.hal_gen == HalGeneration::Gen3PmuLp, ()).is_err()
            || ensure(ACTIVE_SOC.app_iram.0 != 0, ()).is_err()
        {
            return None;
        }
        if crate::soc::claim_singleton(&GEN3_RAM_CLAIMED) {
            Some(Self { _private: () })
        } else {
            None
        }
    }
}

impl RamSink for Gen3RamSink {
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
        // JUSTIFICATION: Uniform 32-bit aligned volatile writes guarantee
        // bus-safe SRAM segment loading across all SoC architectures.
        // SAFETY: `is_valid_soc_ram_unaligned_span` verified the rounded 32-bit
        // word range lies inside `ACTIVE_SOC` allowlisted SRAM/RTC memory, and
        // `write_ram_aligned_32` rejects overlap with `data`.
        unsafe { write_ram_aligned_32(addr, data) }
    }
}

/// Generation 3 [`CacheMaskControl`] singleton.
pub struct Gen3CacheMask {
    _private: (),
}

impl Gen3CacheMask {
    /// Claims the singleton `Gen3CacheMask` handle.
    // DEVIATION R8-8: Bare-metal singleton claim requires target_arch cfg.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    #[must_use]
    pub fn take() -> Option<Self> {
        if ensure(ACTIVE_SOC.hal_gen == HalGeneration::Gen3PmuLp, ()).is_err()
            || ensure(ACTIVE_SOC.cache_mmu_base != 0, ()).is_err()
        {
            return None;
        }
        if crate::soc::claim_singleton(&GEN3_MASK_CLAIMED) {
            Some(Self { _private: () })
        } else {
            None
        }
    }
}

impl CacheMaskControl for Gen3CacheMask {
    fn set_app_mmu_ia_clr(&mut self, _enabled: bool) {
        let _ = ensure(!ACTIVE_SOC.is_dual_core, ());
        let _ = ensure(ACTIVE_SOC.cache_mmu_base != 0, ());
    }

    fn unmask_flash_cache(&mut self) {
        let Ok((pwr_reg, l1_ctrl)) = gen3_unmask_ops(&ACTIVE_SOC) else {
            return;
        };
        if ensure(pwr_reg != 0, ()).is_err() || ensure(l1_ctrl != 0, ()).is_err() {
            return;
        }
        let mut bus = Gen3VolatileBus::new();
        let pwr = bus.read_u32(pwr_reg);
        bus.write_u32(pwr_reg, (pwr & !(1 << 1)) | (1 << 0) | (1 << 2));
        let ctrl = bus.read_u32(l1_ctrl);
        bus.write_u32(l1_ctrl, ctrl & !0x03);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::soc::ESP32C5_PROFILE;
    use crate::soc::ESP32C6_PROFILE;
    use crate::soc::ESP32H2_PROFILE;

    struct MockGen3Bus {
        writes: [(u32, u32); 32],
        count: usize,
    }

    impl MockGen3Bus {
        fn new() -> Self {
            Self {
                writes: [(0, 0); 32],
                count: 0,
            }
        }
    }

    impl Gen3MmioBus for MockGen3Bus {
        fn read_u32(&self, _addr: u32) -> u32 {
            0x03
        }

        fn write_u32(&mut self, addr: u32, val: u32) {
            if self.count < self.writes.len() {
                self.writes[self.count] = (addr, val);
                self.count += 1;
            }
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
    fn gen3_hal_disables_lp_wdt_feeds_swd_unmasks_and_maps_spi_mem_mmu() {
        for prof in [ESP32C5_PROFILE, ESP32C6_PROFILE, ESP32H2_PROFILE] {
            let mut hal = Gen3PmuLpHal::new(MockGen3Bus::new(), prof).expect("gen3");
            hal.disable_watchdogs_and_feed_swd().expect("lp_wdt");
            hal.unmask_flash_cache().expect("unmask");
            hal.map_cache_window(0x4200_0000, 0x0001_0000, 1)
                .expect("mmu");
            hal.write_breadcrumb(0xA55A_0001).expect("breadcrumb");
            let bus = hal.into_bus();
            let exp_wprot = wdt_reg_addr_for_soc(&prof, WdtReg::RtcCntlWdtWprotect).expect("wprot");
            let exp_swd = wdt_reg_addr_for_soc(&prof, WdtReg::RtcCntlSwdConf).expect("swd");
            assert!(bus.writes[..bus.count].contains(&(exp_wprot, WDT_UNLOCK_KEY)));
            assert!(bus.writes[..bus.count]
                .iter()
                .any(|&(a, v)| a == exp_swd && (v & LP_SWD_AUTO_FEED_EN) != 0));
            assert!(bus.writes[..bus.count].contains(&(LP_AON_STORE0_ADDR, 0xA55A_0001)));
            assert!(bus.writes[..bus.count]
                .iter()
                .any(|&(a, _)| a == prof.spi0_base + SPI_MEM_MMU_POWER_CTRL_OFF));
            assert!(bus.writes[..bus.count].contains(&(prof.cache_mmu_base, 0)));
            let expected_valid = if prof.family == SocFamily::Esp32C5 {
                1u32 << 10
            } else {
                1u32 << 9
            };
            assert!(bus.writes[..bus.count]
                .iter()
                .any(|&(a, v)| a == prof.spi0_base + SPI_MEM_MMU_ITEM_CONTENT_OFF
                    && (v & expected_valid) != 0));
        }
    }

    #[test]
    fn gen3_zero_esp32_leakage_distinct_wdt_and_c5_gpio_offsets() {
        for prof in [ESP32C5_PROFILE, ESP32C6_PROFILE, ESP32H2_PROFILE] {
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
                    assert!(
                        (0x6000_0000..0x6010_0000).contains(&addr),
                        "Gen3 read address outside aperture: {addr:#010X}"
                    );
                }
            }
            for reg in ClockWriteReg::ALL {
                if let Some(addr) = clock_write_addr_for_soc(&prof, reg) {
                    assert_not_esp32_mmio(addr);
                    assert!(
                        (0x6000_0000..0x6010_0000).contains(&addr),
                        "Gen3 write address outside aperture: {addr:#010X}"
                    );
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
            let (pwr, l1) = gen3_unmask_ops(&prof).expect("unmask");
            assert_eq!(pwr, 0x6000_2384);
            assert_eq!(l1, 0x600C_8000);
        }

        // Exact C5/C6 vs H2 LP_WDT & SWD offsets (esp_idf_v55_research.md §3A):
        assert_eq!(
            wdt_reg_addr_for_soc(&ESP32C5_PROFILE, WdtReg::RtcCntlSwdWprotect),
            Some(0x600B_1C20)
        );
        assert_eq!(
            wdt_reg_addr_for_soc(&ESP32C6_PROFILE, WdtReg::RtcCntlSwdWprotect),
            Some(0x600B_1C20)
        );
        assert_eq!(
            wdt_reg_addr_for_soc(&ESP32H2_PROFILE, WdtReg::RtcCntlWdtWprotect),
            Some(0x600B_1C1C)
        );
        assert_eq!(
            wdt_reg_addr_for_soc(&ESP32H2_PROFILE, WdtReg::RtcCntlSwdConf),
            Some(0x600B_1C20)
        );
        assert_eq!(
            wdt_reg_addr_for_soc(&ESP32H2_PROFILE, WdtReg::RtcCntlSwdWprotect),
            Some(0x600B_1C24)
        );

        // Exact C5 shifted GPIO offsets (periph_regs_v55.md §3B/3C):
        let (c5_mux, c5_in, c5_out, c5_sig) =
            gpio_wp_addrs_for_soc(&ESP32C5_PROFILE, 5).expect("c5 wp");
        assert_eq!(c5_mux, 0x6009_0000 + 0x04 + 5 * 4);
        assert_eq!(c5_in, 0x6009_1000 + 0x02D4 + 60 * 4);
        assert_eq!(c5_out, 0x6009_1000 + 0x0AD4 + 5 * 4);
        assert_eq!(c5_sig, 60);

        let (_, c6_in, c6_out, c6_sig) = gpio_wp_addrs_for_soc(&ESP32C6_PROFILE, 5).expect("c6 wp");
        assert_eq!(c6_in, 0x6009_1000 + 0x0154 + 124 * 4);
        assert_eq!(c6_out, 0x6009_1000 + 0x0554 + 5 * 4);
        assert_eq!(c6_sig, 124);
    }

    #[test]
    fn gen3_clock_addrs_reject_zero_timg0_unaligned_overflow_and_out_of_aperture() {
        let mut zero_timg0 = ESP32C6_PROFILE;
        zero_timg0.timg0_base = 0;
        assert_eq!(
            clock_read_addr_for_soc(&zero_timg0, ClockReadReg::Timg0RtcCaliCfg),
            None
        );
        assert_eq!(
            clock_read_addr_for_soc(&zero_timg0, ClockReadReg::Timg0RtcCaliCfg1),
            None
        );
        assert_eq!(
            clock_write_addr_for_soc(&zero_timg0, ClockWriteReg::Timg0RtcCaliCfg),
            None
        );
        assert_eq!(
            clock_read_addr_for_soc(&zero_timg0, ClockReadReg::Uart0Status),
            None
        );

        for bad_base in [
            0x3FF5_F000,
            0x5000_0000,
            0x6000_8002,
            0x600F_FFC0,
            0x6010_0000,
            u32::MAX - 4,
        ] {
            let mut bad_timg0 = ESP32C5_PROFILE;
            bad_timg0.timg0_base = bad_base;
            assert_eq!(
                clock_read_addr_for_soc(&bad_timg0, ClockReadReg::Timg0RtcCaliCfg),
                None
            );
            assert_eq!(
                clock_read_addr_for_soc(&bad_timg0, ClockReadReg::Timg0RtcCaliCfg1),
                None
            );
            assert_eq!(
                clock_write_addr_for_soc(&bad_timg0, ClockWriteReg::Timg0RtcCaliCfg),
                None
            );
        }

        let mut bad_uart = ESP32H2_PROFILE;
        bad_uart.uart0_base = 0x600F_FFF0;
        assert_eq!(
            clock_read_addr_for_soc(&bad_uart, ClockReadReg::Uart0Status),
            None
        );
        assert_eq!(
            clock_write_addr_for_soc(&bad_uart, ClockWriteReg::Uart0Clkdiv),
            None
        );

        let mut bad_spi0 = ESP32C6_PROFILE;
        bad_spi0.spi0_base = 0x600F_FFF8;
        assert_eq!(
            clock_read_addr_for_soc(&bad_spi0, ClockReadReg::Spi0Ctrl),
            None
        );
        assert_eq!(
            clock_write_addr_for_soc(&bad_spi0, ClockWriteReg::Spi0Ctrl),
            None
        );

        let mut bad_pcr = ESP32C5_PROFILE;
        bad_pcr.sys_clk_base = 0x600F_FF00;
        assert_eq!(
            clock_read_addr_for_soc(&bad_pcr, ClockReadReg::RtcCntlClkConf),
            None
        );
        assert_eq!(
            clock_write_addr_for_soc(&bad_pcr, ClockWriteReg::DportCpuPerConf),
            None
        );

        for prof in [ESP32C5_PROFILE, ESP32C6_PROFILE, ESP32H2_PROFILE] {
            assert_eq!(
                clock_read_addr_for_soc(&prof, ClockReadReg::Timg0RtcCaliCfg),
                Some(prof.timg0_base + 0x0068)
            );
            assert_eq!(
                clock_read_addr_for_soc(&prof, ClockReadReg::Timg0RtcCaliCfg1),
                Some(prof.timg0_base + 0x006C)
            );
            assert_eq!(
                clock_write_addr_for_soc(&prof, ClockWriteReg::Timg0RtcCaliCfg),
                Some(prof.timg0_base + 0x0068)
            );
        }
    }

    struct CountingGen3Bus {
        write_count: usize,
        last_idx: u32,
        last_val: u32,
    }

    impl CountingGen3Bus {
        fn new() -> Self {
            Self {
                write_count: 0,
                last_idx: 0,
                last_val: 0,
            }
        }
    }

    impl Gen3MmioBus for CountingGen3Bus {
        fn read_u32(&self, _addr: u32) -> u32 {
            0
        }

        fn write_u32(&mut self, addr: u32, val: u32) {
            self.write_count += 1;
            if addr.ends_with_idx_off() {
                self.last_idx = val;
            } else {
                self.last_val = val;
            }
        }
    }

    trait MmuAddrHelper {
        fn ends_with_idx_off(self) -> bool;
    }

    impl MmuAddrHelper for u32 {
        fn ends_with_idx_off(self) -> bool {
            (self & 0x0FFF) == SPI_MEM_MMU_ITEM_INDEX_OFF
        }
    }

    #[test]
    fn gen3_map_cache_window_rejects_invalid_page_size_spi0_vaddr_slot_and_phys_bounds() {
        let mut zero_page = ESP32C6_PROFILE;
        zero_page.mmu_page_size = 0;
        let mut hal_zero_page = Gen3PmuLpHal::new(MockGen3Bus::new(), zero_page).expect("gen3");
        assert!(hal_zero_page.map_cache_window(0, 0, 1).is_err());

        for bad_spi0 in [0, 0x6000_2002, u32::MAX - 0x100] {
            let mut bad_prof = ESP32C5_PROFILE;
            bad_prof.spi0_base = bad_spi0;
            let mut hal = Gen3PmuLpHal::new(MockGen3Bus::new(), bad_prof).expect("gen3");
            assert!(hal.map_cache_window(0x4200_0000, 0, 1).is_err());
        }

        for prof in [ESP32C5_PROFILE, ESP32C6_PROFILE, ESP32H2_PROFILE] {
            let mut hal = Gen3PmuLpHal::new(MockGen3Bus::new(), prof).expect("gen3");
            assert!(hal.map_cache_window(0x41FF_0000, 0, 1).is_err());
            assert!(hal.map_cache_window(prof.drom0_end, 0, 1).is_err());
            assert!(hal
                .map_cache_window(prof.drom0_end - prof.mmu_page_size, 0, 2)
                .is_err());
            assert!(hal
                .map_cache_window(prof.drom0_start + prof.mmu_page_size, 0, 512)
                .is_err());
            assert!(hal
                .map_cache_window(
                    prof.drom0_start,
                    prof.max_xip_flash_bytes - prof.mmu_page_size,
                    2
                )
                .is_err());
            assert!(hal
                .map_cache_window(prof.drom0_start, prof.max_xip_flash_bytes, 1)
                .is_err());
        }

        let mut c5_wide_flash = ESP32C5_PROFILE;
        c5_wide_flash.max_xip_flash_bytes = 128 * 1024 * 1024;
        let mut hal_c5_wide = Gen3PmuLpHal::new(MockGen3Bus::new(), c5_wide_flash).expect("c5");
        assert!(hal_c5_wide
            .map_cache_window(0x4200_0000, 1024 * c5_wide_flash.mmu_page_size, 1)
            .is_err());
        assert!(hal_c5_wide
            .map_cache_window(0x4200_0000, 1023 * c5_wide_flash.mmu_page_size, 2)
            .is_err());

        let mut c6_wide_flash = ESP32C6_PROFILE;
        c6_wide_flash.max_xip_flash_bytes = 32 * 1024 * 1024;
        let mut hal_c6_wide = Gen3PmuLpHal::new(MockGen3Bus::new(), c6_wide_flash).expect("c6");
        assert!(hal_c6_wide
            .map_cache_window(0x4200_0000, 512 * c6_wide_flash.mmu_page_size, 1)
            .is_err());
        assert!(hal_c6_wide
            .map_cache_window(0x4200_0000, 511 * c6_wide_flash.mmu_page_size, 2)
            .is_err());
    }

    #[test]
    fn gen3_map_cache_window_accepts_max_valid_boundaries() {
        let mut hal_c5 = Gen3PmuLpHal::new(CountingGen3Bus::new(), ESP32C5_PROFILE).expect("c5");
        hal_c5
            .map_cache_window(0x4200_0000, 0, 512)
            .expect("c5 512 pages");
        let bus_c5 = hal_c5.into_bus();
        assert_eq!(bus_c5.write_count, 1024);
        assert_eq!(bus_c5.last_idx, 511);
        assert_eq!(bus_c5.last_val, (1 << 10) | 511);

        let mut hal_c6 = Gen3PmuLpHal::new(CountingGen3Bus::new(), ESP32C6_PROFILE).expect("c6");
        hal_c6
            .map_cache_window(0x42FF_8000, 511 * 32_768, 1)
            .expect("c6 last page");
        let bus_c6 = hal_c6.into_bus();
        assert_eq!(bus_c6.write_count, 2);
        assert_eq!(bus_c6.last_idx, 511);
        assert_eq!(bus_c6.last_val, (1 << 9) | 511);

        let mut hal_h2 = Gen3PmuLpHal::new(CountingGen3Bus::new(), ESP32H2_PROFILE).expect("h2");
        hal_h2
            .map_cache_window(0x4200_0000, 0, 256)
            .expect("h2 256 pages");
        let bus_h2 = hal_h2.into_bus();
        assert_eq!(bus_h2.write_count, 512);
        assert_eq!(bus_h2.last_idx, 255);
        assert_eq!(bus_h2.last_val, (1 << 9) | 255);
    }

    #[test]
    fn gen3_mmio_allowlist_accepts_expected_and_rejects_arbitrary_addresses() {
        use crate::soc::ESP32C3_PROFILE;
        use crate::soc::ESP32P4_PROFILE;
        use crate::soc::ESP32S3_PROFILE;
        use crate::soc::ESP32_PROFILE;

        for prof in [ESP32C5_PROFILE, ESP32C6_PROFILE, ESP32H2_PROFILE] {
            for reg in WdtReg::ALL {
                if let Some(addr) = wdt_reg_addr_for_soc(&prof, reg) {
                    assert!(validate_gen3_mmio_addr_for_soc(&prof, addr).is_ok());
                }
            }
            for reg in ClockReadReg::ALL {
                if let Some(addr) = clock_read_addr_for_soc(&prof, reg) {
                    assert!(validate_gen3_mmio_addr_for_soc(&prof, addr).is_ok());
                }
            }
            for reg in ClockWriteReg::ALL {
                if let Some(addr) = clock_write_addr_for_soc(&prof, reg) {
                    assert!(validate_gen3_mmio_addr_for_soc(&prof, addr).is_ok());
                }
            }
            for reg in Gpio16ReadReg::ALL {
                if let Some(addr) = gpio_read_addr_for_soc(&prof, reg) {
                    assert!(validate_gen3_mmio_addr_for_soc(&prof, addr).is_ok());
                }
            }
            for reg in Gpio16WriteReg::ALL {
                if let Some(addr) = gpio_write_addr_for_soc(&prof, reg) {
                    assert!(validate_gen3_mmio_addr_for_soc(&prof, addr).is_ok());
                }
            }
            let (io_mux, func_in, func_out, _) = gpio_wp_addrs_for_soc(&prof, 5).expect("wp");
            assert!(validate_gen3_mmio_addr_for_soc(&prof, io_mux).is_ok());
            assert!(validate_gen3_mmio_addr_for_soc(&prof, func_in).is_ok());
            assert!(validate_gen3_mmio_addr_for_soc(&prof, func_out).is_ok());
            let (pwr, l1) = gen3_unmask_ops(&prof).expect("unmask");
            assert!(validate_gen3_mmio_addr_for_soc(&prof, pwr).is_ok());
            assert!(validate_gen3_mmio_addr_for_soc(&prof, l1).is_ok());

            let rejected = [
                0,
                prof.spi0_base + 1,
                prof.spi0_base + 2,
                LP_AON_STORE0_ADDR + 1,
                0x3FF4_8000,
                0x4080_0000,
                0x5000_0000,
                0x5FFF_FFFC,
                0x6000_4000,
                0x6008_0000,
                prof.spi0_base + 0x0400,
                prof.gpio_base + 0x1000,
                prof.rtc_cntl_base + 0x0400,
                LP_AON_STORE0_ADDR + 4,
                LP_ANA_BOD_MODE0_CNTL_ADDR + 4,
                0x6010_0000,
            ];
            for bad in rejected {
                assert!(
                    validate_gen3_mmio_addr_for_soc(&prof, bad).is_err(),
                    "expected {bad:#010X} to be rejected on {}",
                    prof.name
                );
            }
        }

        for non_gen3 in [
            ESP32_PROFILE,
            ESP32S3_PROFILE,
            ESP32C3_PROFILE,
            ESP32P4_PROFILE,
        ] {
            assert!(validate_gen3_mmio_addr_for_soc(&non_gen3, LP_AON_STORE0_ADDR).is_err());
        }

        if ACTIVE_SOC.hal_gen != HalGeneration::Gen3PmuLp {
            let mut bus = Gen3VolatileBus::new();
            assert_eq!(bus.read_u32(LP_AON_STORE0_ADDR), 0);
            bus.write_u32(LP_AON_STORE0_ADDR, 0xA55A_0001);
        }
    }
}
