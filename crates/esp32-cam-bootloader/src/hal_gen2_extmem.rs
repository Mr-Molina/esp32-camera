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

/// Translates `reg` into a verified Generation 2 (`S2`/`S3`/`C2`/`C3`) MMIO
/// address, or `None` when the register does not exist on `soc`.
#[must_use]
pub fn wdt_reg_addr_for_soc(soc: &SocProfile, reg: WdtReg) -> Option<u32> {
    if ensure(soc.hal_gen == HalGeneration::Gen2Extmem, ()).is_err()
        || ensure(soc.rtc_cntl_base != 0 && soc.timg0_base != 0, ()).is_err()
    {
        return None;
    }
    let off = gen2_rtc_offsets(soc.family)?;
    let rtc = soc.rtc_cntl_base;
    let timg0 = soc.timg0_base;
    let addr = match reg {
        WdtReg::DportAppCpuCtrlA if soc.is_dual_core => soc.sys_clk_base + 0x00A8,
        WdtReg::DportAppCpuCtrlB if soc.is_dual_core => soc.sys_clk_base + 0x00AC,
        WdtReg::RtcCntlOptions0 => rtc,
        WdtReg::RtcCntlStore0 => rtc + off.store0,
        WdtReg::RtcCntlSdioConf if off.sdio_conf != 0 => rtc + off.sdio_conf,
        WdtReg::RtcCntlDigPwc => rtc + off.dig_pwc,
        WdtReg::RtcCntlDigIso => rtc + off.dig_iso,
        WdtReg::RtcCntlWdtConfig0 => rtc + off.wdt_cfg0,
        WdtReg::RtcCntlWdtConfig1 => rtc + off.wdt_cfg1,
        WdtReg::RtcCntlWdtFeed => rtc + off.wdt_feed,
        WdtReg::RtcCntlWdtWprotect => rtc + off.wdt_wprot,
        WdtReg::RtcCntlSwdConf => rtc + off.swd_conf,
        WdtReg::RtcCntlSwdWprotect => rtc + off.swd_wprot,
        WdtReg::RtcCntlSwCpuStall => rtc + off.sw_cpu_stall,
        WdtReg::RtcCntlBrownOut => rtc + off.brown_out,
        WdtReg::RtcCntlFibSel => rtc + off.fib_sel,
        WdtReg::Timg0WdtConfig0 => timg0 + 0x0048,
        WdtReg::Timg0WdtWprotect => timg0 + 0x0064,
        WdtReg::Timg1WdtConfig0 if soc.timg1_base != 0 && soc.family != SocFamily::Esp32C2 => {
            soc.timg1_base + 0x0048
        }
        WdtReg::Timg1WdtWprotect if soc.timg1_base != 0 && soc.family != SocFamily::Esp32C2 => {
            soc.timg1_base + 0x0064
        }
        WdtReg::DportAppCpuCtrlA
        | WdtReg::DportAppCpuCtrlB
        | WdtReg::RtcCntlSdioConf
        | WdtReg::Timg1WdtConfig0
        | WdtReg::Timg1WdtWprotect => return None,
    };
    if ensure(addr != 0 && addr.trailing_zeros() >= 2, ()).is_err() {
        return None;
    }
    Some(addr)
}

fn gen2_spi_iomux_addr(
    soc: &SocProfile,
    spi0_off: u32,
    spi1_off: u32,
    gpio_pin: u8,
) -> Option<u32> {
    if ensure(soc.spi0_base != 0 && soc.spi1_base != 0, ()).is_err()
        || ensure(soc.io_mux_base != 0, ()).is_err()
    {
        return None;
    }
    let addr = if spi0_off != u32::MAX {
        soc.spi0_base + spi0_off
    } else if spi1_off != u32::MAX {
        soc.spi1_base + spi1_off
    } else {
        soc.io_mux_base + 0x0004 + u32::from(gpio_pin) * 4
    };
    Some(addr)
}

fn gen2_sys_clk_addrs(soc: &SocProfile) -> Option<(u32, u32)> {
    if ensure(soc.sys_clk_base != 0, ()).is_err()
        || ensure(soc.hal_gen == HalGeneration::Gen2Extmem, ()).is_err()
    {
        return None;
    }
    let pair = match soc.family {
        SocFamily::Esp32S2 => (soc.sys_clk_base + 0x008C, soc.sys_clk_base + 0x0018),
        SocFamily::Esp32S3 => (soc.sys_clk_base + 0x0060, soc.sys_clk_base + 0x0010),
        SocFamily::Esp32C2 | SocFamily::Esp32C3 => {
            (soc.sys_clk_base + 0x0058, soc.sys_clk_base + 0x0008)
        }
        _ => return None,
    };
    Some(pair)
}

/// Translates `reg` into a verified Generation 2 readable Clock/SPI/UART/eFuse
/// MMIO address, or `None` when not present on `soc`.
#[must_use]
pub fn clock_read_addr_for_soc(soc: &SocProfile, reg: ClockReadReg) -> Option<u32> {
    if ensure(soc.hal_gen == HalGeneration::Gen2Extmem, ()).is_err()
        || ensure(soc.uart0_base != 0 && soc.efuse_base != 0, ()).is_err()
    {
        return None;
    }
    let (sysclk_conf, cpu_per_conf) = gen2_sys_clk_addrs(soc)?;
    let rtc_off = gen2_rtc_offsets(soc.family)?;
    let addr = match reg {
        ClockReadReg::EfuseBlk0Rdata3 if soc.family == SocFamily::Esp32C2 => {
            soc.efuse_base + 0x0030
        }
        ClockReadReg::EfuseBlk0Rdata3 => soc.efuse_base + 0x0038,
        ClockReadReg::EfuseBlk0Rdata5 if soc.family == SocFamily::Esp32C2 => {
            soc.efuse_base + 0x0034
        }
        ClockReadReg::EfuseBlk0Rdata5 => soc.efuse_base + 0x0040,
        ClockReadReg::RtcCntlClkConf => sysclk_conf,
        ClockReadReg::RtcCntl => soc.rtc_cntl_base + rtc_off.rtc_cntl_reg,
        ClockReadReg::Uart0Status => soc.uart0_base + 0x001C,
        ClockReadReg::DportCpuPerConf => cpu_per_conf,
        ClockReadReg::Timg0RtcCaliCfg => soc.timg0_base + 0x0068,
        ClockReadReg::Timg0RtcCaliCfg1 => soc.timg0_base + 0x006C,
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
    if ensure(addr != 0 && addr.trailing_zeros() >= 2, ()).is_err() {
        return None;
    }
    Some(addr)
}

/// Translates `reg` into a verified Generation 2 writable Clock/SPI/UART
/// MMIO address, or `None` when not present on `soc`.
#[must_use]
pub fn clock_write_addr_for_soc(soc: &SocProfile, reg: ClockWriteReg) -> Option<u32> {
    if ensure(soc.hal_gen == HalGeneration::Gen2Extmem, ()).is_err()
        || ensure(soc.uart0_base != 0, ()).is_err()
    {
        return None;
    }
    let (sysclk_conf, cpu_per_conf) = gen2_sys_clk_addrs(soc)?;
    let rtc_off = gen2_rtc_offsets(soc.family)?;
    let addr = match reg {
        ClockWriteReg::SysconXtalTickConf | ClockWriteReg::SysconPllTickConf => return None,
        ClockWriteReg::RtcCntlClkConf => sysclk_conf,
        ClockWriteReg::RtcCntl => soc.rtc_cntl_base + rtc_off.rtc_cntl_reg,
        ClockWriteReg::Uart0Clkdiv => soc.uart0_base + 0x0014,
        ClockWriteReg::DportCpuPerConf => cpu_per_conf,
        ClockWriteReg::Timg0RtcCaliCfg => soc.timg0_base + 0x0068,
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
    if ensure(addr != 0 && addr.trailing_zeros() >= 2, ()).is_err() {
        return None;
    }
    Some(addr)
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
    fn read_u32(&self, addr: u32) -> u32;
    /// Writes `val` to a 32-bit MMIO register at `addr`.
    fn write_u32(&mut self, addr: u32, val: u32);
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
    /// Returns an error if `profile.hal_gen` is not [`HalGeneration::Gen2Extmem`].
    pub fn new(bus: B, profile: SocProfile) -> Result<Self, &'static str> {
        ensure(
            profile.hal_gen == HalGeneration::Gen2Extmem,
            "profile is not Gen2Extmem",
        )?;
        ensure(profile.cache_mmu_base != 0, "invalid cache_mmu_base")?;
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
    /// Returns an error if `sys_clk_base` is zero.
    pub fn hold_secondary_core_in_reset(&mut self) -> Result<(), &'static str> {
        ensure(self.profile.sys_clk_base != 0, "invalid sys_clk_base")?;
        ensure(self.profile.rtc_cntl_base != 0, "invalid rtc_cntl_base")?;
        if !self.profile.is_dual_core {
            return Ok(());
        }
        self.bus.write_u32(S3_SYSTEM_CORE1_CTRL_0_REG, 0x1);
        self.bus.write_u32(S3_SYSTEM_CORE1_CTRL_1_REG, 0x0);
        Ok(())
    }

    /// Disables `RTC_WDT` and enables `SWD` auto-feed using verified per-SoC
    /// offsets.
    ///
    /// # Errors
    /// Returns an error if `rtc_cntl_base` is zero or the family is invalid.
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
        self.bus.write_u32(wdt_wprot, WDT_UNLOCK_KEY);
        self.bus.write_u32(wdt_cfg0, 0);
        self.bus.write_u32(wdt_wprot, 0);
        self.bus.write_u32(swd_wprot, SWD_UNLOCK_KEY);
        let cur = self.bus.read_u32(swd_conf);
        self.bus.write_u32(swd_conf, cur | SWD_AUTO_FEED_EN);
        self.bus.write_u32(swd_wprot, 0);
        Ok(())
    }

    /// Sets `SPI_MEM_CS1_DIS` on `SPI0` to isolate external PSRAM CS1.
    ///
    /// # Errors
    /// Returns an error if `spi0_base` is zero.
    pub fn isolate_psram_cs(&mut self) -> Result<(), &'static str> {
        ensure(self.profile.spi0_base != 0, "invalid spi0_base")?;
        ensure(SPI_MEM_CS1_DIS != 0, "invalid cs1 mask")?;
        let misc_reg = self.profile.spi0_base + 0x0034;
        let val = self.bus.read_u32(misc_reg);
        self.bus.write_u32(misc_reg, val | SPI_MEM_CS1_DIS);
        Ok(())
    }

    /// Unmasks Generation 2 `EXTMEM` instruction and data cache buses.
    ///
    /// # Errors
    /// Returns an error if `profile` is invalid.
    pub fn unmask_flash_cache(&mut self) -> Result<(), &'static str> {
        ensure(self.profile.cache_mmu_base != 0, "invalid cache_mmu_base")?;
        let ops = gen2_unmask_ops(&self.profile)?;
        ensure(ops[0].0 != 0 && ops[0].1 != 0, "invalid unmask op")?;
        for (addr, mask) in ops {
            if addr != 0 {
                let cur = self.bus.read_u32(addr);
                self.bus.write_u32(addr, cur & !mask);
            }
        }
        Ok(())
    }

    /// Maps `pages` MMU entries in `EXTMEM` with per-SoC target/valid bits.
    ///
    /// # Errors
    /// Returns an error if `pages` is zero or exceeds `512`, or if addresses
    /// are not aligned to `mmu_page_size`.
    pub fn map_cache_window(
        &mut self,
        vaddr: u32,
        paddr: u32,
        pages: u32,
    ) -> Result<(), &'static str> {
        const MAX_GEN2_PAGES: u32 = 512;
        ensure(pages > 0 && pages <= MAX_GEN2_PAGES, "invalid mmu pages")?;
        ensure(self.profile.mmu_page_size != 0, "invalid mmu_page_size")?;
        ensure(self.profile.cache_mmu_base != 0, "invalid cache_mmu_base")?;
        ensure(
            vaddr.is_multiple_of(self.profile.mmu_page_size)
                && paddr.is_multiple_of(self.profile.mmu_page_size),
            "unaligned mmu address",
        )?;
        let mmu_table = if self.profile.mmu_table_base != 0 {
            self.profile.mmu_table_base
        } else {
            self.profile.cache_mmu_base + 0x1000
        };
        let flash_bit = if self.profile.family == SocFamily::Esp32S2 {
            1u32 << 15
        } else {
            0
        };
        let slot_base = (vaddr / self.profile.mmu_page_size) & 0x1FF;
        let phys_page = paddr / self.profile.mmu_page_size;
        for idx in 0..MAX_GEN2_PAGES {
            if idx >= pages {
                break;
            }
            self.bus.write_u32(
                mmu_table + (slot_base + idx) * 4,
                flash_bit | (phys_page + idx),
            );
        }
        Ok(())
    }

    /// Writes a forensic breadcrumb to `RTC_CNTL_STORE0_REG`.
    ///
    /// # Errors
    /// Returns an error if `rtc_cntl_base` is zero or `code` is zero.
    pub fn write_breadcrumb(&mut self, code: u32) -> Result<(), &'static str> {
        ensure(self.profile.rtc_cntl_base != 0, "invalid rtc_cntl_base")?;
        ensure(code != 0, "breadcrumb code must be non-zero")?;
        let store0 =
            wdt_reg_addr_for_soc(&self.profile, WdtReg::RtcCntlStore0).ok_or("missing store0")?;
        ensure(store0.trailing_zeros() >= 2, "unaligned store0")?;
        self.bus.write_u32(store0, code);
        Ok(())
    }
}

/// Bare-metal volatile MMIO bus for `Gen2ExtmemHal`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Gen2VolatileBus;

impl Gen2MmioBus for Gen2VolatileBus {
    fn read_u32(&self, addr: u32) -> u32 {
        if ensure(addr != 0, ()).is_err() || ensure(addr.trailing_zeros() >= 2, ()).is_err() {
            return 0;
        }
        // DEVIATION R9-1: Volatile MMIO read for bare-metal Gen2 HAL.
        // Approved by Jose Molina on 2026-12-13.
        // DEVIATION R9-2: Raw pointer cast to verified MMIO address.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Gen2 peripherals are memory-mapped at fixed addresses.
        // SAFETY: `addr` is non-zero and 4-byte aligned from `ACTIVE_SOC`.
        unsafe { core::ptr::read_volatile(addr as *const u32) }
    }

    fn write_u32(&mut self, addr: u32, val: u32) {
        if ensure(addr != 0, ()).is_err() || ensure(addr.trailing_zeros() >= 2, ()).is_err() {
            return;
        }
        // DEVIATION R9-1: Volatile MMIO write for bare-metal Gen2 HAL.
        // Approved by Jose Molina on 2026-12-13.
        // DEVIATION R9-2: Raw pointer cast to verified MMIO address.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Gen2 peripherals are memory-mapped at fixed addresses.
        // SAFETY: `addr` is non-zero and 4-byte aligned from `ACTIVE_SOC`.
        unsafe { core::ptr::write_volatile(addr as *mut u32, val) }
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
        if ensure(addr != 0, ()).is_err() || ensure(addr.trailing_zeros() >= 2, ()).is_err() {
            return 0;
        }
        Gen2VolatileBus.read_u32(addr)
    }

    fn write_u32(&mut self, reg: WdtReg, val: u32) {
        let Some(addr) = wdt_reg_addr_for_soc(&ACTIVE_SOC, reg) else {
            return;
        };
        if ensure(addr != 0, ()).is_err() || ensure(addr.trailing_zeros() >= 2, ()).is_err() {
            return;
        }
        Gen2VolatileBus.write_u32(addr, val);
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
        if ensure(addr != 0, ()).is_err() || ensure(addr.trailing_zeros() >= 2, ()).is_err() {
            return 0;
        }
        Gen2VolatileBus.read_u32(addr)
    }

    fn write_u32(&mut self, reg: ClockWriteReg, val: u32) {
        let Some(addr) = clock_write_addr_for_soc(&ACTIVE_SOC, reg) else {
            return;
        };
        if ensure(addr != 0, ()).is_err() || ensure(addr.trailing_zeros() >= 2, ()).is_err() {
            return;
        }
        Gen2VolatileBus.write_u32(addr, val);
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
        if ensure(addr != 0, ()).is_err() || ensure(addr.trailing_zeros() >= 2, ()).is_err() {
            return 0;
        }
        Gen2VolatileBus.read_u32(addr)
    }

    fn write_u32(&mut self, reg: Gpio16WriteReg, val: u32) {
        let Some(addr) = gpio_write_addr_for_soc(&ACTIVE_SOC, reg) else {
            return;
        };
        if ensure(addr != 0, ()).is_err() || ensure(addr.trailing_zeros() >= 2, ()).is_err() {
            return;
        }
        Gen2VolatileBus.write_u32(addr, val);
    }

    fn set_gpio16_out_high(&mut self) {
        if ensure(ACTIVE_SOC.gpio_base != 0, ()).is_err()
            || ensure(ACTIVE_SOC.hal_gen == HalGeneration::Gen2Extmem, ()).is_err()
        {
            return;
        }
        Gen2VolatileBus.write_u32(ACTIVE_SOC.gpio_base + 0x0008, 1 << 16);
    }

    fn set_gpio16_output_enable(&mut self) {
        if ensure(ACTIVE_SOC.gpio_base != 0, ()).is_err()
            || ensure(ACTIVE_SOC.hal_gen == HalGeneration::Gen2Extmem, ()).is_err()
        {
            return;
        }
        Gen2VolatileBus.write_u32(ACTIVE_SOC.gpio_base + 0x0024, 1 << 16);
    }

    fn read_gpio_level(&mut self, pin: u8) -> Option<bool> {
        if ensure(pin <= gen2_max_gpio(ACTIVE_SOC.family), ()).is_err()
            || ensure(ACTIVE_SOC.gpio_base != 0, ()).is_err()
        {
            return None;
        }
        let (en_clr, in_reg, bit) = if pin < 32 {
            (
                ACTIVE_SOC.gpio_base + 0x0028,
                ACTIVE_SOC.gpio_base + 0x003C,
                1u32 << pin,
            )
        } else {
            (
                ACTIVE_SOC.gpio_base + 0x0034,
                ACTIVE_SOC.gpio_base + 0x0040,
                1u32 << (pin - 32),
            )
        };
        Gen2VolatileBus.write_u32(en_clr, bit);
        Some((Gen2VolatileBus.read_u32(in_reg) & bit) != 0)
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
        let mux_addr = ACTIVE_SOC.io_mux_base + 0x0004 + u32::from(pin) * 4;
        let (en_clr, bit) = if pin < 32 {
            (ACTIVE_SOC.gpio_base + 0x0028, 1u32 << pin)
        } else {
            (ACTIVE_SOC.gpio_base + 0x0034, 1u32 << (pin - 32))
        };
        Gen2VolatileBus.write_u32(en_clr, bit);
        Gen2VolatileBus.write_u32(mux_addr, cfg);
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
        Gen2VolatileBus.write_u32(io_mux, (1u32 << 12) | (1u32 << 9));
        Gen2VolatileBus.write_u32(func_in, (1u32 << 7) | u32::from(pin));
        Gen2VolatileBus.write_u32(func_out, sig_idx);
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
        for (addr, mask) in ops {
            if addr != 0 {
                let cur = Gen2VolatileBus.read_u32(addr);
                Gen2VolatileBus.write_u32(addr, cur & !mask);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::soc::ESP32C2_PROFILE;
    use crate::soc::ESP32C3_PROFILE;
    use crate::soc::ESP32S2_PROFILE;
    use crate::soc::ESP32S3_PROFILE;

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
        fn read_u32(&self, _addr: u32) -> u32 {
            0x3F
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
}
