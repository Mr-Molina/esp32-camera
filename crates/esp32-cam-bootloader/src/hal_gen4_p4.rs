//! Generation 4 hardware HAL backend (`ESP32-P4`: dual-core HP + LP).
//!
//! Covers `HP_SYS_CLKRST` dual-core `HP_CORE1` reset hold, `LP_WDT` / `SWD`,
//! `SPI_MEM_C` (`SPI0`/`SPI1`), `GPIO`/`IO_MUX` (`FUNC0_OUT +0x558`),
//! `L1/L2 Cache MMU` (`0x5008_C384` + `0x3FF1_0000`), and 32-bit aligned RAM
//! loading.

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
use crate::soc::SocProfile;
use crate::soc::ACTIVE_SOC;
use crate::soc::ESP32P4_PROFILE;
use crate::strap::StrapError;
use crate::strap::StrapPullMode;
use crate::wdt::WdtMmio;
use crate::wdt::WdtReg;

/// `LP_WDT_WPROTECT_REG` and `LP_WDT_SWD_WPROTECT_REG` unlock key (`P4`).
pub const WDT_UNLOCK_KEY: u32 = 0x50D8_3AA1;
/// `LP_WDT_SWD_AUTO_FEED_EN` bit (`BIT18`).
pub const LP_SWD_AUTO_FEED_EN: u32 = 1 << 18;
/// `HP_SYS_CLKRST_SOC_CLK_CTRL0_REG` (`HP_CORE1` reset hold).
pub const P4_HP_CORE1_RESET_REG: u32 = 0x500E_6024;
/// `HP_SYS_CLKRST_SOC_CLK_CTRL1_REG` (`HP_CORE1` clock gate).
pub const P4_HP_CORE1_CLKGATE_REG: u32 = 0x500E_6028;
/// `LP_CLKRST_HP_CLK_CTRL_REG` (`HP_ROOT_CLK_SRC_SEL`).
pub const P4_LP_CLKRST_HP_CLK_CTRL_REG: u32 = 0x5011_1040;
/// `LP_SYSTEM_REG_LP_STORE0_REG` (`ESP32-P4` `DR_REG_LP_SYS_BASE + 0x2C`).
pub const P4_LP_AON_STORE0_ADDR: u32 = 0x5011_002C;
/// `LP_SYS_SYS_CTRL_REG` (`ESP32-P4` software system reset register).
pub const P4_LP_SYS_CTRL_ADDR: u32 = 0x5011_0008;
/// `LP_ANA_BOD_MODE0_CNTL_REG` (`ESP32-P4` brownout detector control).
pub const P4_LP_ANA_BOD_MODE0_ADDR: u32 = 0x5012_A000;
/// `LP_ANA_FIB_ENABLE_REG` (`ESP32-P4` analog glitch/FIB reset enable).
pub const P4_LP_ANA_FIB_ENABLE_ADDR: u32 = 0x5012_A008;
/// `SPI_MEM_CS1_DIS` bit (`BIT1`) in `SPI_MEM_MISC_REG`.
pub const SPI_MEM_CS1_DIS: u32 = 1 << 1;
/// `SPI_MEM_C_MMU_ITEM_CONTENT_REG` offset from `SPI0` (`0x5008_C37C`).
pub const P4_SPI0_MMU_CONTENT_OFF: u32 = 0x037C;
/// `SPI_MEM_C_MMU_ITEM_INDEX_REG` offset from `SPI0` (`0x5008_C380`).
pub const P4_SPI0_MMU_INDEX_OFF: u32 = 0x0380;
/// `SPI_MEM_C_MMU_POWER_CTRL_REG` offset from `SPI0` (`0x5008_C384`).
pub const P4_SPI0_MMU_POWER_CTRL_OFF: u32 = 0x0384;
/// `CACHE_L2_CACHE_CTRL_REG` offset from `CACHE_BASE` (`0x3FF1_0270`).
pub const P4_L2_CACHE_CTRL_OFF: u32 = 0x0270;
/// `CACHE_L2_CACHE_SHUT_DMA` (`BIT(4)`, `0x10`) in `CACHE_L2_CACHE_CTRL_REG`.
pub const P4_L2_CACHE_SHUT_DMA: u32 = 0x10;
/// `GPIO_FUNC0_OUT_SEL_CFG_REG` offset on `ESP32-P4` (`+0x558`).
pub const P4_GPIO_FUNC0_OUT_OFF: u32 = 0x0558;
/// Maximum GPIO pin index on `ESP32-P4`.
pub const P4_MAX_GPIO: u8 = 54;

/// Translates `reg` into a verified Generation 4 (`ESP32-P4`) MMIO address,
/// or `None` when not present on `soc`.
#[must_use]
pub fn wdt_reg_addr_for_soc(soc: &SocProfile, reg: WdtReg) -> Option<u32> {
    if ensure(soc.hal_gen == HalGeneration::Gen4P4, ()).is_err()
        || ensure(soc.rtc_cntl_base != 0 && soc.timg0_base != 0, ()).is_err()
    {
        return None;
    }
    let lp_wdt = soc.rtc_cntl_base;
    let timg0 = soc.timg0_base;
    let addr = match reg {
        WdtReg::DportAppCpuCtrlA => P4_HP_CORE1_RESET_REG,
        WdtReg::DportAppCpuCtrlB => P4_HP_CORE1_CLKGATE_REG,
        WdtReg::RtcCntlOptions0 => P4_LP_SYS_CTRL_ADDR,
        WdtReg::RtcCntlStore0 => P4_LP_AON_STORE0_ADDR,
        WdtReg::RtcCntlBrownOut => P4_LP_ANA_BOD_MODE0_ADDR,
        WdtReg::RtcCntlFibSel => P4_LP_ANA_FIB_ENABLE_ADDR,
        WdtReg::RtcCntlWdtConfig0 => lp_wdt,
        WdtReg::RtcCntlWdtConfig1 => lp_wdt + 0x0004,
        WdtReg::RtcCntlWdtFeed => lp_wdt + 0x0014,
        WdtReg::RtcCntlWdtWprotect => lp_wdt + 0x0018,
        WdtReg::RtcCntlSwdConf => lp_wdt + 0x001C,
        WdtReg::RtcCntlSwdWprotect => lp_wdt + 0x0020,
        WdtReg::Timg0WdtConfig0 => timg0 + 0x0048,
        WdtReg::Timg0WdtWprotect => timg0 + 0x0064,
        WdtReg::Timg1WdtConfig0 if soc.timg1_base != 0 => soc.timg1_base + 0x0048,
        WdtReg::Timg1WdtWprotect if soc.timg1_base != 0 => soc.timg1_base + 0x0064,
        WdtReg::RtcCntlSwCpuStall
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

fn gen4_spi_iomux_addr(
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

/// Translates `reg` into a verified Generation 4 (`ESP32-P4`) readable
/// Clock/SPI/UART/eFuse MMIO address, or `None` when not present.
#[must_use]
pub fn clock_read_addr_for_soc(soc: &SocProfile, reg: ClockReadReg) -> Option<u32> {
    if ensure(soc.hal_gen == HalGeneration::Gen4P4, ()).is_err()
        || ensure(soc.uart0_base != 0 && soc.efuse_base != 0, ()).is_err()
    {
        return None;
    }
    let addr = match reg {
        ClockReadReg::RtcCntl => return None,
        ClockReadReg::EfuseBlk0Rdata3 => soc.efuse_base + 0x0038,
        ClockReadReg::EfuseBlk0Rdata5 => soc.efuse_base + 0x0040,
        ClockReadReg::RtcCntlClkConf => P4_LP_CLKRST_HP_CLK_CTRL_REG,
        ClockReadReg::DportCpuPerConf => soc.sys_clk_base + 0x0004,
        ClockReadReg::Uart0Status => soc.uart0_base + 0x001C,
        ClockReadReg::Timg0RtcCaliCfg => soc.timg0_base + 0x0068,
        ClockReadReg::Timg0RtcCaliCfg1 => soc.timg0_base + 0x006C,
        ClockReadReg::Spi0Ctrl => gen4_spi_iomux_addr(soc, 0x08, u32::MAX, 0)?,
        ClockReadReg::Spi0Ctrl2 => gen4_spi_iomux_addr(soc, 0x10, u32::MAX, 0)?,
        ClockReadReg::Spi0Clock => gen4_spi_iomux_addr(soc, 0x14, u32::MAX, 0)?,
        ClockReadReg::Spi0User => gen4_spi_iomux_addr(soc, 0x18, u32::MAX, 0)?,
        ClockReadReg::Spi0User1 => gen4_spi_iomux_addr(soc, 0x1C, u32::MAX, 0)?,
        ClockReadReg::Spi1Cmd => gen4_spi_iomux_addr(soc, u32::MAX, 0x00, 0)?,
        ClockReadReg::Spi1Ctrl => gen4_spi_iomux_addr(soc, u32::MAX, 0x08, 0)?,
        ClockReadReg::Spi1Ctrl2 => gen4_spi_iomux_addr(soc, u32::MAX, 0x10, 0)?,
        ClockReadReg::Spi1Clock => gen4_spi_iomux_addr(soc, u32::MAX, 0x14, 0)?,
        ClockReadReg::Spi1User => gen4_spi_iomux_addr(soc, u32::MAX, 0x18, 0)?,
        ClockReadReg::Spi1User1 => gen4_spi_iomux_addr(soc, u32::MAX, 0x1C, 0)?,
        ClockReadReg::Spi1User2 => gen4_spi_iomux_addr(soc, u32::MAX, 0x20, 0)?,
        ClockReadReg::Spi1MosiDlen => gen4_spi_iomux_addr(soc, u32::MAX, 0x24, 0)?,
        ClockReadReg::Spi1MisoDlen => gen4_spi_iomux_addr(soc, u32::MAX, 0x28, 0)?,
        ClockReadReg::Spi1W0 => gen4_spi_iomux_addr(soc, u32::MAX, 0x58, 0)?,
        ClockReadReg::Spi1Ext2 => gen4_spi_iomux_addr(soc, u32::MAX, 0x54, 0)?,
        ClockReadReg::IoMuxGpio6 => gen4_spi_iomux_addr(soc, u32::MAX, u32::MAX, 6)?,
        ClockReadReg::IoMuxGpio7 => gen4_spi_iomux_addr(soc, u32::MAX, u32::MAX, 7)?,
        ClockReadReg::IoMuxGpio8 => gen4_spi_iomux_addr(soc, u32::MAX, u32::MAX, 8)?,
        ClockReadReg::IoMuxGpio9 => gen4_spi_iomux_addr(soc, u32::MAX, u32::MAX, 9)?,
        ClockReadReg::IoMuxGpio10 => gen4_spi_iomux_addr(soc, u32::MAX, u32::MAX, 10)?,
        ClockReadReg::IoMuxGpio11 => gen4_spi_iomux_addr(soc, u32::MAX, u32::MAX, 11)?,
    };
    if ensure(addr != 0 && addr.trailing_zeros() >= 2, ()).is_err() {
        return None;
    }
    Some(addr)
}

/// Translates `reg` into a verified Generation 4 (`ESP32-P4`) writable
/// Clock/SPI/UART MMIO address, or `None` when not present.
#[must_use]
pub fn clock_write_addr_for_soc(soc: &SocProfile, reg: ClockWriteReg) -> Option<u32> {
    if ensure(soc.hal_gen == HalGeneration::Gen4P4, ()).is_err()
        || ensure(soc.uart0_base != 0, ()).is_err()
    {
        return None;
    }
    let addr = match reg {
        ClockWriteReg::SysconXtalTickConf
        | ClockWriteReg::SysconPllTickConf
        | ClockWriteReg::RtcCntl => return None,
        ClockWriteReg::RtcCntlClkConf => P4_LP_CLKRST_HP_CLK_CTRL_REG,
        ClockWriteReg::DportCpuPerConf => soc.sys_clk_base + 0x0004,
        ClockWriteReg::Uart0Clkdiv => soc.uart0_base + 0x0014,
        ClockWriteReg::Timg0RtcCaliCfg => soc.timg0_base + 0x0068,
        ClockWriteReg::Spi0Ctrl => gen4_spi_iomux_addr(soc, 0x08, u32::MAX, 0)?,
        ClockWriteReg::Spi0Ctrl2 => gen4_spi_iomux_addr(soc, 0x10, u32::MAX, 0)?,
        ClockWriteReg::Spi0Clock => gen4_spi_iomux_addr(soc, 0x14, u32::MAX, 0)?,
        ClockWriteReg::Spi0User => gen4_spi_iomux_addr(soc, 0x18, u32::MAX, 0)?,
        ClockWriteReg::Spi0User1 => gen4_spi_iomux_addr(soc, 0x1C, u32::MAX, 0)?,
        ClockWriteReg::Spi1Cmd => gen4_spi_iomux_addr(soc, u32::MAX, 0x00, 0)?,
        ClockWriteReg::Spi1Ctrl => gen4_spi_iomux_addr(soc, u32::MAX, 0x08, 0)?,
        ClockWriteReg::Spi1Ctrl2 => gen4_spi_iomux_addr(soc, u32::MAX, 0x10, 0)?,
        ClockWriteReg::Spi1Clock => gen4_spi_iomux_addr(soc, u32::MAX, 0x14, 0)?,
        ClockWriteReg::Spi1User => gen4_spi_iomux_addr(soc, u32::MAX, 0x18, 0)?,
        ClockWriteReg::Spi1User1 => gen4_spi_iomux_addr(soc, u32::MAX, 0x1C, 0)?,
        ClockWriteReg::Spi1User2 => gen4_spi_iomux_addr(soc, u32::MAX, 0x20, 0)?,
        ClockWriteReg::Spi1MosiDlen => gen4_spi_iomux_addr(soc, u32::MAX, 0x24, 0)?,
        ClockWriteReg::Spi1MisoDlen => gen4_spi_iomux_addr(soc, u32::MAX, 0x28, 0)?,
        ClockWriteReg::Spi1W0 => gen4_spi_iomux_addr(soc, u32::MAX, 0x58, 0)?,
        ClockWriteReg::IoMuxGpio6 => gen4_spi_iomux_addr(soc, u32::MAX, u32::MAX, 6)?,
        ClockWriteReg::IoMuxGpio7 => gen4_spi_iomux_addr(soc, u32::MAX, u32::MAX, 7)?,
        ClockWriteReg::IoMuxGpio8 => gen4_spi_iomux_addr(soc, u32::MAX, u32::MAX, 8)?,
        ClockWriteReg::IoMuxGpio9 => gen4_spi_iomux_addr(soc, u32::MAX, u32::MAX, 9)?,
        ClockWriteReg::IoMuxGpio10 => gen4_spi_iomux_addr(soc, u32::MAX, u32::MAX, 10)?,
        ClockWriteReg::IoMuxGpio11 => gen4_spi_iomux_addr(soc, u32::MAX, u32::MAX, 11)?,
    };
    if ensure(addr != 0 && addr.trailing_zeros() >= 2, ()).is_err() {
        return None;
    }
    Some(addr)
}

/// Translates `reg` into a verified Generation 4 readable GPIO/eFuse address.
#[must_use]
pub fn gpio_read_addr_for_soc(soc: &SocProfile, reg: Gpio16ReadReg) -> Option<u32> {
    if ensure(soc.hal_gen == HalGeneration::Gen4P4, ()).is_err()
        || ensure(soc.efuse_base != 0, ()).is_err()
    {
        return None;
    }
    match reg {
        Gpio16ReadReg::RtcIoDigPadHold => None,
        Gpio16ReadReg::EfuseBlk0Rdata3 => Some(soc.efuse_base + 0x0038),
    }
}

/// Translates `reg` into a verified Generation 4 writable `GPIO`/`IO_MUX`
/// address.
#[must_use]
pub fn gpio_write_addr_for_soc(soc: &SocProfile, reg: Gpio16WriteReg) -> Option<u32> {
    if ensure(soc.hal_gen == HalGeneration::Gen4P4, ()).is_err()
        || ensure(soc.gpio_base != 0 && soc.io_mux_base != 0, ()).is_err()
    {
        return None;
    }
    match reg {
        Gpio16WriteReg::RtcIoDigPadHold => None,
        Gpio16WriteReg::IoMuxGpio16 => Some(soc.io_mux_base + 0x0004 + 16 * 4),
        Gpio16WriteReg::GpioFunc16OutSelCfg => Some(soc.gpio_base + P4_GPIO_FUNC0_OUT_OFF + 16 * 4),
    }
}

/// Returns `(io_mux_addr, func_out_addr)` for `pin` on `ESP32-P4`.
///
/// `ESP32-P4` MSPI uses dedicated `IOMUX_MSPI` pads (no GPIO-matrix
/// `SPIWP_IN_IDX`), so only pad `IO_MUX` input enable and `FUNC_OUT_SEL`
/// (`+0x558`) are returned for validation and pad configuration.
#[must_use]
pub fn gpio_wp_addrs_for_soc(soc: &SocProfile, pin: u8) -> Option<(u32, u32)> {
    if ensure(soc.hal_gen == HalGeneration::Gen4P4, ()).is_err()
        || ensure(
            pin <= P4_MAX_GPIO && soc.gpio_base != 0 && soc.io_mux_base != 0,
            (),
        )
        .is_err()
    {
        return None;
    }
    let io_mux = soc.io_mux_base + 0x0004 + u32::from(pin) * 4;
    let func_out = soc.gpio_base + P4_GPIO_FUNC0_OUT_OFF + u32::from(pin) * 4;
    Some((io_mux, func_out))
}

/// Returns `(spi0_mmu_pwr_ctrl, l1_icache_ctrl, l1_dcache_ctrl, l2_cache_ctrl)`
/// for `ESP32-P4` cache and MMU unmasking (`0x5008_C384`, `0x3FF1_0000`,
/// `0x3FF1_0004`, `0x3FF1_0270`).
///
/// # Errors
/// Returns an error if `soc` is not a valid Generation 4 profile.
pub fn gen4_unmask_ops(soc: &SocProfile) -> Result<(u32, u32, u32, u32), &'static str> {
    ensure(
        soc.hal_gen == HalGeneration::Gen4P4,
        "profile is not Gen4P4",
    )?;
    ensure(
        soc.spi0_base != 0 && soc.cache_mmu_base != 0,
        "invalid Gen4 cache/spi0 base",
    )?;
    ensure(
        P4_L2_CACHE_CTRL_OFF == 0x0270,
        "invalid Gen4 L2 cache ctrl offset",
    )?;
    Ok((
        soc.spi0_base + P4_SPI0_MMU_POWER_CTRL_OFF,
        soc.cache_mmu_base,
        soc.cache_mmu_base + 0x0004,
        soc.cache_mmu_base + P4_L2_CACHE_CTRL_OFF,
    ))
}

/// Abstract 32-bit MMIO bus for `Gen4P4Hal`.
pub trait Gen4MmioBus {
    /// Reads a 32-bit MMIO register at `addr`.
    fn read_u32(&self, addr: u32) -> u32;
    /// Writes `val` to a 32-bit MMIO register at `addr`.
    fn write_u32(&mut self, addr: u32, val: u32);
}

/// Generation 4 (`ESP32-P4`) hardware driver.
pub struct Gen4P4Hal<B: Gen4MmioBus> {
    bus: B,
    profile: SocProfile,
}

impl<B: Gen4MmioBus> Gen4P4Hal<B> {
    /// Creates a new `Gen4P4Hal` driver for `profile`.
    ///
    /// # Errors
    /// Returns an error if `profile.hal_gen` is not [`HalGeneration::Gen4P4`].
    pub fn new(bus: B, profile: SocProfile) -> Result<Self, &'static str> {
        ensure(
            profile.hal_gen == HalGeneration::Gen4P4,
            "profile is not Gen4P4",
        )?;
        ensure(profile.is_dual_core, "ESP32-P4 must be dual-core")?;
        Ok(Self { bus, profile })
    }

    /// Consumes the driver and returns the underlying MMIO bus.
    #[must_use]
    pub fn into_bus(self) -> B {
        self.bus
    }

    /// Holds `HP_CORE1` in reset via `HP_SYS_CLKRST`.
    ///
    /// # Errors
    /// Returns an error if `sys_clk_base` is zero or `is_dual_core` is false.
    pub fn hold_secondary_core_in_reset(&mut self) -> Result<(), &'static str> {
        ensure(self.profile.is_dual_core, "expected dual-core ESP32-P4")?;
        ensure(self.profile.sys_clk_base != 0, "invalid HP_SYS_CLKRST base")?;
        let val = self.bus.read_u32(P4_HP_CORE1_RESET_REG);
        self.bus.write_u32(P4_HP_CORE1_RESET_REG, val | 0x2);
        Ok(())
    }

    /// Disables `LP_WDT` and enables `SWD` auto-feed (`WPROTECT` at `+0x20`).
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
        self.bus.write_u32(swd_wprot, WDT_UNLOCK_KEY);
        let cur = self.bus.read_u32(swd_conf);
        self.bus.write_u32(swd_conf, cur | LP_SWD_AUTO_FEED_EN);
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

    /// Powers on `SPI0` MMU SRAM and unmasks `L1` and `L2` caches.
    ///
    /// # Errors
    /// Returns an error if `profile` is invalid.
    pub fn unmask_flash_cache(&mut self) -> Result<(), &'static str> {
        let (pwr_reg, icache_ctrl, dcache_ctrl, l2_ctrl) = gen4_unmask_ops(&self.profile)?;
        ensure(
            pwr_reg != 0 && icache_ctrl != 0,
            "invalid Gen4 unmask addrs",
        )?;
        ensure(
            dcache_ctrl != 0 && l2_ctrl != 0,
            "invalid Gen4 L1D/L2 unmask addrs",
        )?;
        let pwr = self.bus.read_u32(pwr_reg);
        self.bus
            .write_u32(pwr_reg, (pwr & !(1 << 1)) | (1 << 0) | (1 << 2));
        let ic = self.bus.read_u32(icache_ctrl);
        self.bus.write_u32(icache_ctrl, ic & !0x03);
        let dc = self.bus.read_u32(dcache_ctrl);
        self.bus.write_u32(dcache_ctrl, dc & !0x03);
        let l2 = self.bus.read_u32(l2_ctrl);
        self.bus.write_u32(l2_ctrl, l2 & !P4_L2_CACHE_SHUT_DMA);
        Ok(())
    }

    /// Maps `pages` Flash MMU entries in `ESP32-P4` (`VALID = BIT12`).
    ///
    /// # Errors
    /// Returns an error if `pages` is zero or exceeds `1024`, or if addresses
    /// are not aligned to `mmu_page_size`.
    pub fn map_cache_window(
        &mut self,
        vaddr: u32,
        paddr: u32,
        pages: u32,
    ) -> Result<(), &'static str> {
        const MAX_P4_PAGES: u32 = 1024;
        const P4_FLASH_VALID_BIT: u32 = 1 << 12;
        ensure(pages > 0 && pages <= MAX_P4_PAGES, "invalid mmu pages")?;
        ensure(
            self.profile.spi0_base != 0 && self.profile.mmu_page_size != 0,
            "invalid Gen4 spi0/page size",
        )?;
        ensure(
            vaddr.is_multiple_of(self.profile.mmu_page_size)
                && paddr.is_multiple_of(self.profile.mmu_page_size),
            "unaligned mmu address",
        )?;
        let idx_reg = self.profile.spi0_base + P4_SPI0_MMU_INDEX_OFF;
        let val_reg = self.profile.spi0_base + P4_SPI0_MMU_CONTENT_OFF;
        let slot_base = (vaddr / self.profile.mmu_page_size) & 0x3FF;
        let phys_page = paddr / self.profile.mmu_page_size;
        for idx in 0..MAX_P4_PAGES {
            if idx >= pages {
                break;
            }
            self.bus.write_u32(idx_reg, slot_base + idx);
            self.bus
                .write_u32(val_reg, P4_FLASH_VALID_BIT | (phys_page + idx));
        }
        Ok(())
    }

    /// Writes a forensic breadcrumb to `LP_SYSTEM_REG_LP_STORE0_REG`.
    ///
    /// # Errors
    /// Returns an error if `code` is zero or `rtc_cntl_base` is zero.
    pub fn write_breadcrumb(&mut self, code: u32) -> Result<(), &'static str> {
        ensure(self.profile.rtc_cntl_base != 0, "invalid lp_wdt base")?;
        ensure(code != 0, "breadcrumb code must be non-zero")?;
        self.bus.write_u32(P4_LP_AON_STORE0_ADDR, code);
        Ok(())
    }
}

/// Validates that [`ESP32P4_PROFILE`] matches Generation 4 invariants.
///
/// # Errors
/// Returns an error if `ESP32P4_PROFILE` fails validation.
pub fn validate_gen4_profile() -> Result<(), &'static str> {
    ensure(ESP32P4_PROFILE.is_dual_core, "esp32p4 must be dual core")?;
    ensure(
        ESP32P4_PROFILE.chip_id == 0x0012,
        "esp32p4 chip_id must be 0x0012",
    )?;
    ensure(
        ESP32P4_PROFILE.cache_mmu_base == 0x3FF1_0000,
        "esp32p4 cache_mmu_base must be 0x3FF1_0000",
    )?;
    Ok(())
}

/// Bare-metal volatile MMIO bus for `Gen4P4Hal`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Gen4VolatileBus;

impl Gen4MmioBus for Gen4VolatileBus {
    fn read_u32(&self, addr: u32) -> u32 {
        if ensure(addr != 0, ()).is_err() || ensure(addr.trailing_zeros() >= 2, ()).is_err() {
            return 0;
        }
        // DEVIATION R9-1: Volatile MMIO read for bare-metal Gen4 HAL.
        // Approved by Jose Molina on 2026-12-13.
        // DEVIATION R9-2: Raw pointer cast to verified MMIO address.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Gen4 peripherals are memory-mapped at fixed addresses.
        // SAFETY: `addr` is non-zero and 4-byte aligned from `ACTIVE_SOC`.
        unsafe { core::ptr::read_volatile(addr as *const u32) }
    }

    fn write_u32(&mut self, addr: u32, val: u32) {
        if ensure(addr != 0, ()).is_err() || ensure(addr.trailing_zeros() >= 2, ()).is_err() {
            return;
        }
        // DEVIATION R9-1: Volatile MMIO write for bare-metal Gen4 HAL.
        // Approved by Jose Molina on 2026-12-13.
        // DEVIATION R9-2: Raw pointer cast to verified MMIO address.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Gen4 peripherals are memory-mapped at fixed addresses.
        // SAFETY: `addr` is non-zero and 4-byte aligned from `ACTIVE_SOC`.
        unsafe { core::ptr::write_volatile(addr as *mut u32, val) }
    }
}

static GEN4_WDT_CLAIMED: AtomicBool = AtomicBool::new(false);
// DEVIATION R8-8: Bare-metal singleton flags require target_arch cfg.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
static GEN4_CLK_CLAIMED: AtomicBool = AtomicBool::new(false);
// DEVIATION R8-8: Bare-metal singleton flags require target_arch cfg.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
static GEN4_GPIO_CLAIMED: AtomicBool = AtomicBool::new(false);
// DEVIATION R8-8: Bare-metal singleton flags require target_arch cfg.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
static GEN4_RAM_CLAIMED: AtomicBool = AtomicBool::new(false);
// DEVIATION R8-8: Bare-metal singleton flags require target_arch cfg.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
static GEN4_MASK_CLAIMED: AtomicBool = AtomicBool::new(false);

/// Generation 4 [`WdtMmio`] singleton.
pub struct Gen4WdtMmio {
    _private: (),
}

impl Gen4WdtMmio {
    /// Claims the singleton `Gen4WdtMmio` handle.
    // DEVIATION R8-8: Bare-metal singleton claim requires target_arch cfg.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    #[must_use]
    pub fn take() -> Option<Self> {
        if ensure(ACTIVE_SOC.hal_gen == HalGeneration::Gen4P4, ()).is_err()
            || ensure(ACTIVE_SOC.rtc_cntl_base != 0, ()).is_err()
        {
            return None;
        }
        if crate::soc::claim_singleton(&GEN4_WDT_CLAIMED) {
            Some(Self { _private: () })
        } else {
            None
        }
    }

    /// Steals `Gen4WdtMmio` for diverging fault/panic handlers.
    ///
    /// # Safety
    /// Caller must be on the single-core boot path about to reset.
    // DEVIATION R9-1: Fault-reset WDT steal requires unsafe.
    // Approved by Jose Molina on 2026-12-13.
    // JUSTIFICATION: Fault/panic reset path must record WDT breadcrumb.
    // SAFETY: Single-core diverging fault path with interrupts masked.
    #[must_use]
    pub unsafe fn steal() -> Self {
        let _ = &GEN4_WDT_CLAIMED;
        Self { _private: () }
    }
}

impl WdtMmio for Gen4WdtMmio {
    fn read_u32(&self, reg: WdtReg) -> u32 {
        let Some(addr) = wdt_reg_addr_for_soc(&ACTIVE_SOC, reg) else {
            return 0;
        };
        if ensure(addr != 0, ()).is_err() || ensure(addr.trailing_zeros() >= 2, ()).is_err() {
            return 0;
        }
        Gen4VolatileBus.read_u32(addr)
    }

    fn write_u32(&mut self, reg: WdtReg, val: u32) {
        let Some(addr) = wdt_reg_addr_for_soc(&ACTIVE_SOC, reg) else {
            return;
        };
        if ensure(addr != 0, ()).is_err() || ensure(addr.trailing_zeros() >= 2, ()).is_err() {
            return;
        }
        Gen4VolatileBus.write_u32(addr, val);
    }
}

/// Generation 4 [`ClockMmio`] singleton.
pub struct Gen4ClockMmio {
    _private: (),
}

impl Gen4ClockMmio {
    /// Claims the singleton `Gen4ClockMmio` handle.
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
        if ensure(ACTIVE_SOC.hal_gen == HalGeneration::Gen4P4, ()).is_err()
            || ensure(ACTIVE_SOC.spi1_base != 0, ()).is_err()
        {
            return None;
        }
        if crate::soc::claim_singleton(&GEN4_CLK_CLAIMED) {
            Some(Self { _private: () })
        } else {
            None
        }
    }
}

impl ClockMmio for Gen4ClockMmio {
    fn read_u32(&self, reg: ClockReadReg) -> u32 {
        let Some(addr) = clock_read_addr_for_soc(&ACTIVE_SOC, reg) else {
            return 0;
        };
        if ensure(addr != 0, ()).is_err() || ensure(addr.trailing_zeros() >= 2, ()).is_err() {
            return 0;
        }
        Gen4VolatileBus.read_u32(addr)
    }

    fn write_u32(&mut self, reg: ClockWriteReg, val: u32) {
        let Some(addr) = clock_write_addr_for_soc(&ACTIVE_SOC, reg) else {
            return;
        };
        if ensure(addr != 0, ()).is_err() || ensure(addr.trailing_zeros() >= 2, ()).is_err() {
            return;
        }
        Gen4VolatileBus.write_u32(addr, val);
    }
}

/// Generation 4 [`GpioMmio`] singleton.
pub struct Gen4GpioMmio {
    _private: (),
}

impl Gen4GpioMmio {
    /// Claims the singleton `Gen4GpioMmio` handle.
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
        if ensure(ACTIVE_SOC.hal_gen == HalGeneration::Gen4P4, ()).is_err()
            || ensure(ACTIVE_SOC.gpio_base != 0, ()).is_err()
        {
            return None;
        }
        if crate::soc::claim_singleton(&GEN4_GPIO_CLAIMED) {
            Some(Self { _private: () })
        } else {
            None
        }
    }
}

impl GpioMmio for Gen4GpioMmio {
    fn read_u32(&self, reg: Gpio16ReadReg) -> u32 {
        let Some(addr) = gpio_read_addr_for_soc(&ACTIVE_SOC, reg) else {
            return 0;
        };
        if ensure(addr != 0, ()).is_err() || ensure(addr.trailing_zeros() >= 2, ()).is_err() {
            return 0;
        }
        Gen4VolatileBus.read_u32(addr)
    }

    fn write_u32(&mut self, reg: Gpio16WriteReg, val: u32) {
        let Some(addr) = gpio_write_addr_for_soc(&ACTIVE_SOC, reg) else {
            return;
        };
        if ensure(addr != 0, ()).is_err() || ensure(addr.trailing_zeros() >= 2, ()).is_err() {
            return;
        }
        Gen4VolatileBus.write_u32(addr, val);
    }

    fn set_gpio16_out_high(&mut self) {
        if ensure(ACTIVE_SOC.gpio_base != 0, ()).is_err()
            || ensure(ACTIVE_SOC.hal_gen == HalGeneration::Gen4P4, ()).is_err()
        {
            return;
        }
        Gen4VolatileBus.write_u32(ACTIVE_SOC.gpio_base + 0x0008, 1 << 16);
    }

    fn set_gpio16_output_enable(&mut self) {
        if ensure(ACTIVE_SOC.gpio_base != 0, ()).is_err()
            || ensure(ACTIVE_SOC.hal_gen == HalGeneration::Gen4P4, ()).is_err()
        {
            return;
        }
        Gen4VolatileBus.write_u32(ACTIVE_SOC.gpio_base + 0x0024, 1 << 16);
    }

    fn read_gpio_level(&mut self, pin: u8) -> Option<bool> {
        if ensure(pin <= P4_MAX_GPIO, ()).is_err() || ensure(ACTIVE_SOC.gpio_base != 0, ()).is_err()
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
        Gen4VolatileBus.write_u32(en_clr, bit);
        Some((Gen4VolatileBus.read_u32(in_reg) & bit) != 0)
    }

    fn configure_strap_input(&mut self, pin: u8, pull: StrapPullMode) -> Result<(), StrapError> {
        ensure(pin <= P4_MAX_GPIO, StrapError::InvalidPin)?;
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
        Gen4VolatileBus.write_u32(en_clr, bit);
        Gen4VolatileBus.write_u32(mux_addr, cfg);
        Ok(())
    }

    fn configure_spi_wp_pin(&mut self, pin: u8) {
        let Some((io_mux, func_out)) = gpio_wp_addrs_for_soc(&ACTIVE_SOC, pin) else {
            return;
        };
        if ensure(io_mux != 0, ()).is_err() || ensure(func_out != 0, ()).is_err() {
            return;
        }
        Gen4VolatileBus.write_u32(io_mux, (1u32 << 12) | (1u32 << 9));
        Gen4VolatileBus.write_u32(func_out, 0x0100);
    }
}

/// Generation 4 [`RamSink`] singleton using 32-bit aligned volatile stores.
pub struct Gen4RamSink {
    _private: (),
}

impl Gen4RamSink {
    /// Claims the singleton `Gen4RamSink` handle.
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
        if ensure(ACTIVE_SOC.hal_gen == HalGeneration::Gen4P4, ()).is_err()
            || ensure(ACTIVE_SOC.app_iram.0 != 0, ()).is_err()
        {
            return None;
        }
        if crate::soc::claim_singleton(&GEN4_RAM_CLAIMED) {
            Some(Self { _private: () })
        } else {
            None
        }
    }
}

impl RamSink for Gen4RamSink {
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

/// Generation 4 [`CacheMaskControl`] singleton.
pub struct Gen4CacheMask {
    _private: (),
}

impl Gen4CacheMask {
    /// Claims the singleton `Gen4CacheMask` handle.
    // DEVIATION R8-8: Bare-metal singleton claim requires target_arch cfg.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    #[must_use]
    pub fn take() -> Option<Self> {
        if ensure(ACTIVE_SOC.hal_gen == HalGeneration::Gen4P4, ()).is_err()
            || ensure(ACTIVE_SOC.cache_mmu_base != 0, ()).is_err()
        {
            return None;
        }
        if crate::soc::claim_singleton(&GEN4_MASK_CLAIMED) {
            Some(Self { _private: () })
        } else {
            None
        }
    }
}

impl CacheMaskControl for Gen4CacheMask {
    fn set_app_mmu_ia_clr(&mut self, enabled: bool) {
        // ESP32-P4 uses a unified Flash SPI0 MMU table (`0x5008_C37C`/`0x5008_C380`)
        // shared by both HP cores with no ESP32 APP MMU IA-clear erratum.
        // Never write `CACHE_BASE + 0x0160` (`CACHE_L1_CACHE_ACS_CNT_INT_RAW_REG`, RO).
        let _ = enabled;
    }

    fn unmask_flash_cache(&mut self) {
        let Ok((pwr_reg, icache_ctrl, dcache_ctrl, l2_ctrl)) = gen4_unmask_ops(&ACTIVE_SOC) else {
            return;
        };
        if ensure(pwr_reg != 0, ()).is_err()
            || ensure(icache_ctrl != 0, ()).is_err()
            || ensure(dcache_ctrl != 0, ()).is_err()
            || ensure(l2_ctrl != 0, ()).is_err()
        {
            return;
        }
        let pwr = Gen4VolatileBus.read_u32(pwr_reg);
        Gen4VolatileBus.write_u32(pwr_reg, (pwr & !(1 << 1)) | (1 << 0) | (1 << 2));
        let ic = Gen4VolatileBus.read_u32(icache_ctrl);
        Gen4VolatileBus.write_u32(icache_ctrl, ic & !0x03);
        let dc = Gen4VolatileBus.read_u32(dcache_ctrl);
        Gen4VolatileBus.write_u32(dcache_ctrl, dc & !0x03);
        let l2 = Gen4VolatileBus.read_u32(l2_ctrl);
        Gen4VolatileBus.write_u32(l2_ctrl, l2 & !P4_L2_CACHE_SHUT_DMA);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockGen4Bus {
        writes: [(u32, u32); 32],
        count: usize,
    }

    impl MockGen4Bus {
        fn new() -> Self {
            Self {
                writes: [(0, 0); 32],
                count: 0,
            }
        }
    }

    impl Gen4MmioBus for MockGen4Bus {
        fn read_u32(&self, addr: u32) -> u32 {
            if addr == 0x3FF1_0270 {
                0x13
            } else {
                0x03
            }
        }

        fn write_u32(&mut self, addr: u32, val: u32) {
            if self.count < self.writes.len() {
                self.writes[self.count] = (addr, val);
                self.count += 1;
            }
        }
    }

    fn assert_p4_non_esp32_addr(addr: u32) {
        assert!(
            !(0x3FF0_0000..0x3FF8_0000).contains(&addr),
            "unexpected 0x3FFx address on P4: {addr:#010X}"
        );
        assert_eq!(addr & 3, 0, "unaligned MMIO address {addr:#010X}");
    }

    #[test]
    fn gen4_hal_holds_hp_core1_disables_lp_wdt_unmasks_and_isolates_psram() {
        validate_gen4_profile().expect("p4 profile");
        let mut hal = Gen4P4Hal::new(MockGen4Bus::new(), ESP32P4_PROFILE).expect("gen4");
        hal.hold_secondary_core_in_reset().expect("hp1");
        hal.disable_watchdogs_and_feed_swd().expect("lp_wdt");
        hal.isolate_psram_cs().expect("cs1 dis");
        hal.unmask_flash_cache().expect("unmask");
        hal.map_cache_window(0x4000_0000, 0x0001_0000, 1)
            .expect("mmu");
        hal.write_breadcrumb(0xDEAD_BEEF).expect("breadcrumb");
        let bus = hal.into_bus();
        assert!(bus.writes[..bus.count].contains(&(P4_HP_CORE1_RESET_REG, 0x3)));
        assert!(bus.writes[..bus.count].contains(&(0x5011_6020, WDT_UNLOCK_KEY)));
        assert!(bus.writes[..bus.count].contains(&(0x5011_002C, 0xDEAD_BEEF)));
        assert!(!bus.writes[..bus.count]
            .iter()
            .any(|&(a, _)| a == 0x5011_0000));
        assert!(bus.writes[..bus.count]
            .iter()
            .any(|&(a, v)| a == ESP32P4_PROFILE.spi0_base + 0x0034 && (v & SPI_MEM_CS1_DIS) != 0));
        assert!(bus.writes[..bus.count].contains(&(0x3FF1_0000, 0)));
        assert!(bus.writes[..bus.count].contains(&(0x3FF1_0004, 0)));
        // `CACHE_L2_CACHE_CTRL_REG` clears only `BIT(4)` (`0x10`, `SHUT_DMA`),
        // preserving reserved bits `[1:0]` (`0x13 & !0x10 == 0x03`).
        assert!(bus.writes[..bus.count].contains(&(0x3FF1_0270, 0x03)));
        assert!(!bus.writes[..bus.count]
            .iter()
            .any(|&(a, _)| a == 0x3FF1_0160));
        assert!(bus.writes[..bus.count]
            .iter()
            .any(|&(a, v)| a == 0x5008_C37C && (v & (1 << 12)) != 0));
        // `Gen4CacheMask::set_app_mmu_ia_clr` must remain a pure no-op and never
        // touch read-only `CACHE_L1_CACHE_ACS_CNT_INT_RAW_REG` (`0x3FF1_0160`).
        let mut cache_mask = Gen4CacheMask { _private: () };
        cache_mask.set_app_mmu_ia_clr(true);
        cache_mask.set_app_mmu_ia_clr(false);
    }

    #[test]
    fn gen4_zero_esp32_leakage_and_distinct_wdt_registers() {
        let mut seen = [0u32; 20];
        let mut seen_len = 0usize;
        for reg in WdtReg::ALL {
            if let Some(addr) = wdt_reg_addr_for_soc(&ESP32P4_PROFILE, reg) {
                assert_p4_non_esp32_addr(addr);
                assert!(
                    !seen[..seen_len].contains(&addr),
                    "aliased WdtReg {reg:?} at {addr:#010X}"
                );
                seen[seen_len] = addr;
                seen_len += 1;
            }
        }
        for reg in ClockReadReg::ALL {
            if let Some(addr) = clock_read_addr_for_soc(&ESP32P4_PROFILE, reg) {
                assert_p4_non_esp32_addr(addr);
            }
        }
        for reg in ClockWriteReg::ALL {
            if let Some(addr) = clock_write_addr_for_soc(&ESP32P4_PROFILE, reg) {
                assert_p4_non_esp32_addr(addr);
            }
        }
        for reg in Gpio16ReadReg::ALL {
            if let Some(addr) = gpio_read_addr_for_soc(&ESP32P4_PROFILE, reg) {
                assert_p4_non_esp32_addr(addr);
            }
        }
        for reg in Gpio16WriteReg::ALL {
            if let Some(addr) = gpio_write_addr_for_soc(&ESP32P4_PROFILE, reg) {
                assert_p4_non_esp32_addr(addr);
            }
        }
        let (io_mux, func_out) = gpio_wp_addrs_for_soc(&ESP32P4_PROFILE, 16).expect("p4 gpio16");
        assert_eq!(io_mux, 0x500E_1000 + 0x04 + 16 * 4);
        assert_eq!(func_out, 0x500E_0000 + 0x0558 + 16 * 4);
        let (pwr, ic, dc, l2) = gen4_unmask_ops(&ESP32P4_PROFILE).expect("unmask");
        assert_eq!(pwr, 0x5008_C384);
        assert_eq!(ic, 0x3FF1_0000);
        assert_eq!(dc, 0x3FF1_0004);
        assert_eq!(l2, 0x3FF1_0270);
        assert_ne!(l2, 0x3FF1_0160);
        assert_eq!(P4_L2_CACHE_SHUT_DMA, 0x10);
        assert_eq!(P4_LP_AON_STORE0_ADDR, 0x5011_002C);
        assert_eq!(
            wdt_reg_addr_for_soc(&ESP32P4_PROFILE, WdtReg::RtcCntlStore0),
            Some(0x5011_002C)
        );
        assert_eq!(
            wdt_reg_addr_for_soc(&ESP32P4_PROFILE, WdtReg::RtcCntlSwdWprotect),
            Some(0x5011_6020)
        );
        assert_eq!(
            clock_read_addr_for_soc(&ESP32P4_PROFILE, ClockReadReg::RtcCntlClkConf),
            Some(0x5011_1040)
        );
        assert_eq!(
            clock_read_addr_for_soc(&ESP32P4_PROFILE, ClockReadReg::DportCpuPerConf),
            Some(0x500E_6004)
        );
        assert_eq!(
            clock_read_addr_for_soc(&ESP32P4_PROFILE, ClockReadReg::Spi1W0),
            Some(0x5008_D058)
        );
    }
}
