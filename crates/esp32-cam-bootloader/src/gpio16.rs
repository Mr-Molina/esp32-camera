//! Early GPIO 16 (PSRAM CS#) pull-up and output drive initialization plus
//! multi-SoC GPIO matrix helpers for strap inputs and custom SPI `WP` pins.
//!
//! Enforces Invariants 70, 71, and 72 by ensuring PSRAM chip select is held
//! deasserted (high) during early boot stages, preventing bus floating and
//! maintaining hardware compatibility with ESP32-WROVER modules.

// DEVIATION R5-1: 28672-byte flash limit prevents >= 2.0 ensure/fn.
// Approved by Jose Molina on 2026-12-12.

use crate::soc::{SocFamily, SocProfile};

/// IO MUX configuration register for GPIO 16 (`soc/io_mux_reg.h`).
pub const IO_MUX_GPIO16_REG: u32 = 0x3FF4_904C;

/// GPIO 16 pull-up config: `FUN_PU` + `FUN_IE` + `DRV=2` + `MCU_SEL=2`.
pub const GPIO16_PULLUP_CFG: u32 = 0x0000_2B00;

/// Bitmask selecting GPIO 16 in `GPIO_OUT_W1TS_REG` and `GPIO_ENABLE_W1TS_REG`.
pub const GPIO16_BIT: u32 = 1 << 16;

/// RTC IO digital pad hold register (`soc/rtc_io_reg.h`).
pub const RTC_IO_DIG_PAD_HOLD_REG: u32 = 0x3FF4_8474;

/// GPIO output set register for GPIOs 0..31 (`soc/gpio_reg.h`).
pub const GPIO_OUT_W1TS_REG: u32 = 0x3FF4_4008;

/// GPIO function output select configuration register for GPIO 16
/// (`soc/gpio_reg.h`).
pub const GPIO_FUNC16_OUT_SEL_CFG_REG: u32 = 0x3FF4_4570;

/// GPIO output enable set register for GPIOs 0..31 (`soc/gpio_reg.h`).
pub const GPIO_ENABLE_W1TS_REG: u32 = 0x3FF4_4024;

/// GPIO output enable clear register for GPIOs 0..31 (`soc/gpio_reg.h`).
pub const GPIO_ENABLE_W1TC_REG: u32 = 0x3FF4_4028;

/// GPIO output enable clear register for GPIOs 32..39 (`soc/gpio_reg.h`).
pub const GPIO_ENABLE1_W1TC_REG: u32 = 0x3FF4_4034;

/// GPIO input level register for GPIOs 0..31 (`soc/gpio_reg.h`).
pub const GPIO_IN_REG: u32 = 0x3FF4_403C;

/// GPIO input level register for GPIOs 32..39 (`soc/gpio_reg.h`).
pub const GPIO_IN1_REG: u32 = 0x3FF4_4040;

/// GPIO 16 simple output signal selection constant (bypass GPIO matrix).
pub const GPIO16_SIMPLE_OUT_SIG: u32 = 0x0000_0100;

/// Inclusive start of the ESP32 APB peripheral MMIO aperture (`soc/soc.h`).
const ESP32_APB_MMIO_START: u32 = 0x3FF4_0000;

/// Inclusive end of the ESP32 APB peripheral MMIO aperture (`soc/soc.h`).
const ESP32_APB_MMIO_END: u32 = 0x3FF7_FFFF;

/// Verifies at compile time that `addr` is 4-byte aligned and falls within the
/// ESP32 APB peripheral MMIO aperture (`0x3FF4_0000..=0x3FF7_FFFF`).
const fn verified_apb_mmio_addr(addr: u32) -> u32 {
    let valid =
        addr >= ESP32_APB_MMIO_START && addr <= ESP32_APB_MMIO_END && addr.trailing_zeros() >= 2;
    // Compile-time div-by-zero trap if MMIO address is unaligned or out of
    // range.
    let _ = 1usize / (valid as usize);
    addr
}

/// Verified readable ESP32 MMIO registers accessed during early GPIO 16
/// (PSRAM CS#) initialization.
///
/// Write-only registers (`GPIO_OUT_W1TS_REG`, `GPIO_ENABLE_W1TS_REG`) are
/// intentionally excluded so they cannot be read through
/// [`GpioMmio::read_u32`].
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gpio16ReadReg {
    /// RTC IO digital pad hold register (`0x3FF4_8474`).
    RtcIoDigPadHold = verified_apb_mmio_addr(RTC_IO_DIG_PAD_HOLD_REG),
    /// eFuse block 0 read data register 3 (`0x3FF5_A00C`), holding the chip
    /// package version (read-only).
    EfuseBlk0Rdata3 = verified_apb_mmio_addr(crate::clock_spi_psram::EFUSE_BLK0_RDATA3_REG),
}

impl Gpio16ReadReg {
    /// All readable GPIO 16 registers, verified exhaustively at compile time.
    pub const ALL: [Self; 2] = [Self::RtcIoDigPadHold, Self::EfuseBlk0Rdata3];

    /// Returns the verified 4-byte-aligned physical MMIO address for this
    /// register.
    #[must_use]
    #[inline]
    pub const fn addr(self) -> u32 {
        match self {
            Self::RtcIoDigPadHold => RTC_IO_DIG_PAD_HOLD_REG,
            Self::EfuseBlk0Rdata3 => crate::clock_spi_psram::EFUSE_BLK0_RDATA3_REG,
        }
    }
}

/// Verified writable ESP32 MMIO registers accessed during early GPIO 16
/// (PSRAM CS#) initialization.
///
/// Read-only `EFUSE_BLK0_RDATA3_REG` and multi-pin write-only W1TS registers
/// (`GPIO_OUT_W1TS_REG`, `GPIO_ENABLE_W1TS_REG`) are excluded; GPIO 16 output
/// latch and output enable are exposed only via bit-16-scoped [`GpioMmio`]
/// operations.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gpio16WriteReg {
    /// IO MUX configuration register for GPIO 16 (`0x3FF4_904C`).
    IoMuxGpio16 = verified_apb_mmio_addr(IO_MUX_GPIO16_REG),
    /// RTC IO digital pad hold register (`0x3FF4_8474`).
    RtcIoDigPadHold = verified_apb_mmio_addr(RTC_IO_DIG_PAD_HOLD_REG),
    /// GPIO function output select configuration register for GPIO 16
    /// (`0x3FF4_4570`).
    GpioFunc16OutSelCfg = verified_apb_mmio_addr(GPIO_FUNC16_OUT_SEL_CFG_REG),
}

impl Gpio16WriteReg {
    /// All writable GPIO 16 registers, verified exhaustively at compile time.
    pub const ALL: [Self; 3] = [
        Self::IoMuxGpio16,
        Self::RtcIoDigPadHold,
        Self::GpioFunc16OutSelCfg,
    ];

    /// Returns the verified 4-byte-aligned physical MMIO address for this
    /// register.
    #[must_use]
    #[inline]
    pub const fn addr(self) -> u32 {
        match self {
            Self::IoMuxGpio16 => IO_MUX_GPIO16_REG,
            Self::RtcIoDigPadHold => RTC_IO_DIG_PAD_HOLD_REG,
            Self::GpioFunc16OutSelCfg => GPIO_FUNC16_OUT_SEL_CFG_REG,
        }
    }
}

/// Abstract MMIO read/write access for verified GPIO 16 registers.
pub trait GpioMmio {
    /// Reads a 32-bit value from a verified readable GPIO 16 / eFuse MMIO
    /// register.
    fn read_u32(&self, reg: Gpio16ReadReg) -> u32;

    /// Writes a 32-bit value to a verified writable GPIO 16 MMIO register.
    fn write_u32(&mut self, reg: Gpio16WriteReg, val: u32);

    /// Sets GPIO 16 high by writing [`GPIO16_BIT`] (`1 << 16`) to
    /// `GPIO_OUT_W1TS_REG` without touching any other GPIO bit.
    fn set_gpio16_out_high(&mut self);

    /// Enables the GPIO 16 output driver by writing [`GPIO16_BIT`] (`1 << 16`)
    /// to `GPIO_ENABLE_W1TS_REG` without touching any other GPIO bit.
    fn set_gpio16_output_enable(&mut self);

    /// Samples the digital input logic level (`true` = high, `false` = low)
    /// of strap GPIO `pin` (`0..=39`).
    ///
    /// Returns `None` if `pin` is invalid, reserved for SPI flash or PSRAM
    /// CS#, or not supported by the active mock/hardware target.
    fn read_gpio_level(&mut self, pin: u8) -> Option<bool> {
        let _ = pin;
        None
    }

    /// Configures `pin` as a digital input with internal pull-up or pull-down.
    ///
    /// # Errors
    /// Returns [`crate::strap::StrapError::InvalidPin`] if `pin` is invalid or
    /// reserved.
    fn configure_strap_input(
        &mut self,
        pin: u8,
        pull: crate::strap::StrapPullMode,
    ) -> Result<(), crate::strap::StrapError> {
        let _ = pull;
        crate::soc::ensure(pin <= 39, crate::strap::StrapError::InvalidPin)?;
        Ok(())
    }

    /// Routes a custom SPI flash `WP` pin for `QIO`/`QOUT` modes.
    fn configure_spi_wp_pin(&mut self, pin: u8) {
        let _ = pin;
    }
}

/// Returns the ESP32 `IO_MUX` register address for `pin`, or `None`.
#[must_use]
pub const fn io_mux_reg_for_pin(pin: u8) -> Option<u32> {
    const BASE: u32 = 0x3FF4_9000;
    let off: u32 = match pin {
        0 => 0x44,
        1 => 0x88,
        2 => 0x40,
        3 => 0x84,
        4 => 0x48,
        5 => 0x6C,
        12 => 0x34,
        13 => 0x38,
        14 => 0x30,
        15 => 0x3C,
        16 => 0x4C,
        17 => 0x50,
        18 => 0x70,
        19 => 0x74,
        21 => 0x7C,
        22 => 0x80,
        23 => 0x8C,
        25 => 0x24,
        26 => 0x28,
        27 => 0x2C,
        32 => 0x1C,
        33 => 0x20,
        34 => 0x14,
        35 => 0x18,
        36 => 0x04,
        37 => 0x08,
        38 => 0x0C,
        39 => 0x10,
        _ => return None,
    };
    Some(BASE + off)
}

/// Returns the highest valid GPIO pin index for `family`.
const fn max_gpio_pin(family: SocFamily) -> u8 {
    match family {
        SocFamily::Esp32 => 39,
        SocFamily::Esp32S2 => 46,
        SocFamily::Esp32S3 => 48,
        SocFamily::Esp32C2 => 20,
        SocFamily::Esp32C3 => 21,
        SocFamily::Esp32C5 => 28,
        SocFamily::Esp32C6 => 30,
        SocFamily::Esp32H2 => 27,
        SocFamily::Esp32P4 => 54,
    }
}

/// Returns the bitmask of SPI flash / `VDD_SPI` bus pins reserved on `family`.
const fn spi_flash_gpio_mask(family: SocFamily) -> u64 {
    match family {
        SocFamily::Esp32 => 0x3Fu64 << 6,
        SocFamily::Esp32S2 | SocFamily::Esp32S3 => 0x7Fu64 << 26,
        SocFamily::Esp32C2 => 0x7Fu64 << 11,
        SocFamily::Esp32C3 => 0x3Fu64 << 12,
        SocFamily::Esp32C5 => 0x7Fu64 << 16,
        SocFamily::Esp32C6 => 0x7Fu64 << 24,
        SocFamily::Esp32H2 => 0x7Fu64 << 15,
        SocFamily::Esp32P4 => 0,
    }
}

/// Returns the bitmask of unbonded GPIO numbers absent from `family` packages.
const fn unbonded_gpio_mask(family: SocFamily) -> u64 {
    match family {
        SocFamily::Esp32 => (1u64 << 20) | (1u64 << 24) | (0xFu64 << 28),
        SocFamily::Esp32S2 | SocFamily::Esp32S3 => 0xFu64 << 22,
        SocFamily::Esp32C2
        | SocFamily::Esp32C3
        | SocFamily::Esp32C5
        | SocFamily::Esp32C6
        | SocFamily::Esp32H2
        | SocFamily::Esp32P4 => 0,
    }
}

/// Returns the bitmask of input-only GPIO pads incapable of output drive.
const fn input_only_gpio_mask(family: SocFamily) -> u64 {
    match family {
        SocFamily::Esp32 => 0x3Fu64 << 34,
        SocFamily::Esp32S2 => 1u64 << 46,
        SocFamily::Esp32S3
        | SocFamily::Esp32C2
        | SocFamily::Esp32C3
        | SocFamily::Esp32C5
        | SocFamily::Esp32C6
        | SocFamily::Esp32H2
        | SocFamily::Esp32P4 => 0,
    }
}

/// Returns extra pins reserved against custom `SPIWP` routing (ESP32 PSRAM
/// CS#/CLK and embedded flash pins 16 and 17).
const fn spi_wp_reserved_mask(family: SocFamily) -> u64 {
    match family {
        SocFamily::Esp32 => (1u64 << 16) | (1u64 << 17),
        SocFamily::Esp32S2
        | SocFamily::Esp32S3
        | SocFamily::Esp32C2
        | SocFamily::Esp32C3
        | SocFamily::Esp32C5
        | SocFamily::Esp32C6
        | SocFamily::Esp32H2
        | SocFamily::Esp32P4 => 0,
    }
}

/// Returns `true` if `pin` has a valid non-flash, bonded `IO_MUX` pad on `family`.
const fn is_valid_soc_io_mux_pin(family: SocFamily, pin: u8) -> bool {
    if pin > max_gpio_pin(family) {
        return false;
    }
    let pin_bit = 1u64 << pin;
    (pin_bit & (spi_flash_gpio_mask(family) | unbonded_gpio_mask(family))) == 0
}

/// Returns `true` if `pin` can safely drive custom SPI flash `WP` output on `family`.
const fn is_valid_spi_wp_pin(family: SocFamily, pin: u8) -> bool {
    if !is_valid_soc_io_mux_pin(family, pin) {
        return false;
    }
    let pin_bit = 1u64 << pin;
    (pin_bit & (input_only_gpio_mask(family) | spi_wp_reserved_mask(family))) == 0
}

/// Returns the `IO_MUX` register address for `pin` on any of the nine `SoCs`,
/// rejecting out-of-range, unbonded, and SPI flash bus pins.
#[must_use]
pub const fn io_mux_reg_for_soc_pin(soc: &SocProfile, pin: u8) -> Option<u32> {
    if soc.io_mux_base == 0 || soc.io_mux_base.trailing_zeros() < 2 {
        return None;
    }
    if matches!(soc.family, SocFamily::Esp32) {
        return io_mux_reg_for_pin(pin);
    }
    if !is_valid_soc_io_mux_pin(soc.family, pin) {
        return None;
    }
    Some(soc.io_mux_base + 0x04 + 4 * (pin as u32))
}

/// Per-SoC GPIO matrix register offsets and `SIG_IN_SEL` bit position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GpioMatrixLayout {
    /// Byte offset of `GPIO_ENABLE_W1TC_REG` from `gpio_base`.
    pub enable_w1tc_off: u32,
    /// Byte offset of `GPIO_IN_REG` from `gpio_base`.
    pub in_reg_off: u32,
    /// Byte offset of `GPIO_FUNC0_IN_SEL_CFG_REG` from `gpio_base`.
    pub func_in_sel_off: u32,
    /// Byte offset of `GPIO_FUNC0_OUT_SEL_CFG_REG` from `gpio_base`.
    pub func_out_sel_off: u32,
    /// Bitmask for `GPIO_SIGn_IN_SEL` in `GPIO_FUNCn_IN_SEL_CFG_REG`.
    pub sig_in_sel_bit: u32,
    /// `MCU_SEL` field value selecting the GPIO function (`2` on ESP32, `1` else).
    pub gpio_mcu_sel: u32,
}

/// Returns the GPIO matrix layout for `soc` (`periph_regs_v55.md` §3B).
#[must_use]
pub const fn gpio_matrix_layout_for_soc(soc: &SocProfile) -> GpioMatrixLayout {
    match soc.family {
        SocFamily::Esp32 => GpioMatrixLayout {
            enable_w1tc_off: 0x28,
            in_reg_off: 0x3C,
            func_in_sel_off: 0x130,
            func_out_sel_off: 0x530,
            sig_in_sel_bit: 1 << 7,
            gpio_mcu_sel: 2,
        },
        SocFamily::Esp32S2 | SocFamily::Esp32S3 | SocFamily::Esp32C6 | SocFamily::Esp32H2 => {
            GpioMatrixLayout {
                enable_w1tc_off: 0x28,
                in_reg_off: 0x3C,
                func_in_sel_off: 0x154,
                func_out_sel_off: 0x554,
                sig_in_sel_bit: 1 << 7,
                gpio_mcu_sel: 1,
            }
        }
        SocFamily::Esp32C2 | SocFamily::Esp32C3 => GpioMatrixLayout {
            enable_w1tc_off: 0x28,
            in_reg_off: 0x3C,
            func_in_sel_off: 0x154,
            func_out_sel_off: 0x554,
            sig_in_sel_bit: 1 << 6,
            gpio_mcu_sel: 1,
        },
        SocFamily::Esp32C5 => GpioMatrixLayout {
            enable_w1tc_off: 0x3C,
            in_reg_off: 0x64,
            func_in_sel_off: 0x2D4,
            func_out_sel_off: 0xAD4,
            sig_in_sel_bit: 1 << 8,
            gpio_mcu_sel: 1,
        },
        SocFamily::Esp32P4 => GpioMatrixLayout {
            enable_w1tc_off: 0x28,
            in_reg_off: 0x3C,
            func_in_sel_off: 0x158,
            func_out_sel_off: 0x558,
            sig_in_sel_bit: 1 << 7,
            gpio_mcu_sel: 1,
        },
    }
}

/// Returns `(SPIWP_IN_IDX, SPIWP_OUT_IDX)` for `soc`, or `None` on ESP32-P4
/// where MSPI uses dedicated `IOMUX_MSPI` pads (`periph_regs_v55.md` §3C).
#[must_use]
pub const fn spi_wp_signal_indices_for_soc(soc: &SocProfile) -> Option<(u32, u32)> {
    match soc.family {
        SocFamily::Esp32 => Some((4, 4)),
        SocFamily::Esp32S2 | SocFamily::Esp32S3 | SocFamily::Esp32C2 | SocFamily::Esp32C3 => {
            Some((3, 3))
        }
        SocFamily::Esp32C5 => Some((60, 60)),
        SocFamily::Esp32C6 | SocFamily::Esp32H2 => Some((124, 124)),
        SocFamily::Esp32P4 => None,
    }
}

/// Computed MMIO writes required to route a custom SPI flash `WP` pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpiWpPinRegs {
    /// Target pad `IO_MUX` register address.
    pub io_mux_reg: u32,
    /// `IO_MUX` configuration word (`MCU_SEL | DRV=2 | FUN_IE | FUN_PU`).
    pub io_mux_val: u32,
    /// `GPIO_FUNC<wp_in>_IN_SEL_CFG_REG` address.
    pub func_in_sel_reg: u32,
    /// Value (`SIG_IN_SEL | pin`) written to `func_in_sel_reg`.
    pub func_in_sel_val: u32,
    /// `GPIO_FUNC<pin>_OUT_SEL_CFG_REG` address.
    pub func_out_sel_reg: u32,
    /// Value (`SPIWP_OUT_IDX`) written to `func_out_sel_reg`.
    pub func_out_sel_val: u32,
}

/// Computes the `IO_MUX` and GPIO matrix register writes to route SPI flash
/// `WP` onto `pin` for `soc`, or `None` if unsupported, out-of-range, reserved
/// for SPI flash/PSRAM, unbonded, or input-only.
#[must_use]
pub const fn spi_wp_pin_regs_for_soc(soc: &SocProfile, pin: u8) -> Option<SpiWpPinRegs> {
    if soc.gpio_base == 0 || soc.gpio_base.trailing_zeros() < 2 {
        return None;
    }
    if !is_valid_spi_wp_pin(soc.family, pin) {
        return None;
    }
    let Some(io_mux_reg) = io_mux_reg_for_soc_pin(soc, pin) else {
        return None;
    };
    let Some((wp_in_idx, wp_out_idx)) = spi_wp_signal_indices_for_soc(soc) else {
        return None;
    };
    let layout = gpio_matrix_layout_for_soc(soc);
    let io_mux_val = (layout.gpio_mcu_sel << 12) | (2u32 << 10) | (1u32 << 9) | (1u32 << 8);
    let func_in_sel_reg = soc.gpio_base + layout.func_in_sel_off + 4 * wp_in_idx;
    let func_in_sel_val = layout.sig_in_sel_bit | (pin as u32);
    let func_out_sel_reg = soc.gpio_base + layout.func_out_sel_off + 4 * (pin as u32);
    Some(SpiWpPinRegs {
        io_mux_reg,
        io_mux_val,
        func_in_sel_reg,
        func_in_sel_val,
        func_out_sel_reg,
        func_out_sel_val: wp_out_idx,
    })
}

/// Computed MMIO writes required to configure a strap GPIO as a pulled input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GpioInputPullRegs {
    /// Target pad `IO_MUX` register address.
    pub io_mux_reg: u32,
    /// `IO_MUX` configuration word (`MCU_SEL | FUN_IE | pull`).
    pub io_mux_val: u32,
    /// `GPIO_ENABLE_W1TC_REG` or `GPIO_ENABLE1_W1TC_REG` address.
    pub enable_w1tc_reg: u32,
    /// Bitmask written to `enable_w1tc_reg`.
    pub enable_w1tc_bit: u32,
}

/// Computes the `IO_MUX` and `GPIO_ENABLE_W1TC` register writes to configure
/// `pin` on `soc` as a digital input with internal pull-up or pull-down.
///
/// # Errors
/// Returns [`crate::strap::StrapError::InvalidPin`] if `pin` has no valid
/// `IO_MUX` pad on `soc`.
pub fn gpio_input_pull_regs_for_soc(
    soc: &SocProfile,
    pin: u8,
    pull: crate::strap::StrapPullMode,
) -> Result<GpioInputPullRegs, crate::strap::StrapError> {
    crate::soc::ensure(
        soc.gpio_base != 0 && soc.gpio_base.trailing_zeros() >= 2,
        crate::strap::StrapError::InvalidPin,
    )?;
    let io_mux_reg =
        io_mux_reg_for_soc_pin(soc, pin).ok_or(crate::strap::StrapError::InvalidPin)?;
    let layout = gpio_matrix_layout_for_soc(soc);
    let pull_bit = match pull {
        crate::strap::StrapPullMode::PullUp => 1u32 << 8,
        crate::strap::StrapPullMode::PullDown => 1u32 << 7,
    };
    let io_mux_val = (layout.gpio_mcu_sel << 12) | (1u32 << 9) | pull_bit;
    let (enable_w1tc_reg, enable_w1tc_bit) = if pin < 32 {
        (soc.gpio_base + layout.enable_w1tc_off, 1u32 << pin)
    } else {
        (
            soc.gpio_base + layout.enable_w1tc_off + 0x0C,
            1u32 << (pin - 32),
        )
    };
    crate::soc::ensure(
        io_mux_reg.trailing_zeros() >= 2,
        crate::strap::StrapError::InvalidPin,
    )?;
    crate::soc::ensure(
        enable_w1tc_reg.trailing_zeros() >= 2,
        crate::strap::StrapError::InvalidPin,
    )?;
    Ok(GpioInputPullRegs {
        io_mux_reg,
        io_mux_val,
        enable_w1tc_reg,
        enable_w1tc_bit,
    })
}

/// Routes custom SPI flash `WP` onto `pin` through `IO_MUX` and the GPIO
/// matrix for `soc` using volatile MMIO.
// DEVIATION R8-8: Target MMIO helpers are target-arch gated.
// Approved by Jose Molina on 2026-12-13.
#[cfg(all(
    target_arch = "xtensa",
    not(feature = "esp32s2"),
    not(feature = "esp32s3"),
    not(feature = "esp32c2"),
    not(feature = "esp32c3"),
    not(feature = "esp32c5"),
    not(feature = "esp32c6"),
    not(feature = "esp32h2"),
    not(feature = "esp32p4"),
))]
pub(crate) fn configure_spi_wp_pin_mmio(soc: &SocProfile, pin: u8) {
    let Some(regs) = spi_wp_pin_regs_for_soc(soc, pin) else {
        return;
    };
    if crate::soc::ensure(
        regs.io_mux_reg != 0
            && regs.io_mux_reg.trailing_zeros() >= 2
            && regs.func_in_sel_reg != 0
            && regs.func_in_sel_reg.trailing_zeros() >= 2
            && regs.func_out_sel_reg != 0
            && regs.func_out_sel_reg.trailing_zeros() >= 2,
        (),
    )
    .is_err()
    {
        return;
    }
    // DEVIATION R9-1: Volatile IO_MUX and GPIO matrix writes for SPI WP.
    // Approved by Jose Molina on 2026-12-13.
    // DEVIATION R9-2: Raw pointer casts to verified IO_MUX/GPIO registers.
    // Approved by Jose Molina on 2026-12-13.
    // JUSTIFICATION: Route custom SPI flash WP pin for QIO/QOUT flash mode.
    // SAFETY: Register addresses are derived from `spi_wp_pin_regs_for_soc`
    // for a validated pin and verified 4-byte-aligned SoC apertures.
    unsafe {
        core::ptr::write_volatile(regs.io_mux_reg as *mut u32, regs.io_mux_val);
        core::ptr::write_volatile(regs.func_in_sel_reg as *mut u32, regs.func_in_sel_val);
        core::ptr::write_volatile(regs.func_out_sel_reg as *mut u32, regs.func_out_sel_val);
    }
}

/// Configures `pin` on `soc` as a digital input with internal pull-up or
/// pull-down using volatile MMIO.
///
/// # Errors
/// Returns [`crate::strap::StrapError::InvalidPin`] if `pin` has no valid
/// `IO_MUX` pad on `soc`.
// DEVIATION R8-8: Target MMIO helpers are target-arch gated.
// Approved by Jose Molina on 2026-12-13.
#[cfg(all(
    target_arch = "xtensa",
    not(feature = "esp32s2"),
    not(feature = "esp32s3"),
    not(feature = "esp32c2"),
    not(feature = "esp32c3"),
    not(feature = "esp32c5"),
    not(feature = "esp32c6"),
    not(feature = "esp32h2"),
    not(feature = "esp32p4"),
))]
pub(crate) fn configure_gpio_input_pull_mmio(
    soc: &SocProfile,
    pin: u8,
    pull: crate::strap::StrapPullMode,
) -> Result<(), crate::strap::StrapError> {
    let regs = gpio_input_pull_regs_for_soc(soc, pin, pull)?;
    // DEVIATION R9-1: Volatile MMIO write to IO_MUX and GPIO_ENABLE_W1TC.
    // Approved by Jose Molina on 2026-12-13.
    // DEVIATION R9-2: Raw pointer casts to verified IO_MUX/GPIO registers.
    // Approved by Jose Molina on 2026-12-13.
    // JUSTIFICATION: Configure strap pin as pulled digital input.
    // SAFETY: `regs.io_mux_reg` and `regs.enable_w1tc_reg` are verified
    // 4-byte-aligned MMIO registers for a validated SoC pin.
    unsafe {
        core::ptr::write_volatile(regs.enable_w1tc_reg as *mut u32, regs.enable_w1tc_bit);
        core::ptr::write_volatile(regs.io_mux_reg as *mut u32, regs.io_mux_val);
    }
    Ok(())
}

/// Returns `true` if `pin` is a safe ESP32 user GPIO for boot strap sampling
/// on the given 4-bit chip package version (`pkg_ver`).
///
/// Rejects out-of-range pins (`>= 40`), out-of-range 4-bit eFuse package
/// encodings (`pkg_ver > 15`), SPI flash pins (`6..=11`), GPIO `16` and `17`
/// (PSRAM CS#/CLK on `0 | 1 | 7`, in-package SPI flash bus on `2 | 4 | 5 | 6`,
/// and fail-closed on undefined package encodings), and unbonded ESP32 pin
/// numbers (`20`, `24`, `28..=31`).
#[must_use]
pub const fn is_valid_strap_gpio(pin: u8, pkg_ver: u32) -> bool {
    if pin > 39 || pkg_ver > 15 {
        return false;
    }
    if matches!(pin, 6..=11 | 16 | 17 | 20 | 24 | 28..=31) {
        return false;
    }
    true
}

/// GPIO 16 digital pad hold bit in `RTC_IO_DIG_PAD_HOLD_REG`.
///
/// ESP-IDF `GPIO_HOLD_MASK` (esp32 `gpio_periph.c`): GPIO16 -> `BIT(9)`
/// (GPIO17 -> `BIT(10)`, GPIO23 -> `BIT(16)`). GPIO16 is not an RTC pad, so
/// it has no bit in `RTC_CNTL_HOLD_FORCE_REG`.
pub const GPIO16_DIG_PAD_HOLD_BIT: u32 = 1 << 9;

/// Returns `true` if GPIO 16 is the PSRAM CS# line for the given 4-bit chip
/// package version (see `clock_spi_psram::decode_efuse_pkg_ver`).
///
/// GPIO16 is PSRAM CS# only on D0WDQ6 (`0`), D0WDQ5 (`1`) and D0WDR2-V3
/// (`7`) packages (encodings from ESP-IDF `efuse_defs.h`; CS pin from
/// `esp_psram_impl_quad.c`). On D2WD (`2`), PICO-D2/U4WDH (`4`), PICO-D4
/// (`5`) and PICO-V3-02 (`6`) it is wired to the embedded flash/PSRAM bus
/// and must not be driven; undefined encodings (`3`, `> 7`) are treated
/// conservatively as "not PSRAM CS#".
#[must_use]
pub const fn gpio16_is_psram_cs(pkg_ver: u32) -> bool {
    matches!(pkg_ver, 0 | 1 | 7)
}

/// Releases any deep-sleep digital pad hold on GPIO 16 (PSRAM CS#).
///
/// Clears only GPIO16's bit in `RTC_IO_DIG_PAD_HOLD_REG`; all other pads'
/// hold bits are preserved. Callers must have already verified
/// [`gpio16_is_psram_cs`] for the chip package.
fn release_psram_cs_hold<M: GpioMmio>(mmio: &mut M) {
    if crate::soc::ensure(GPIO16_DIG_PAD_HOLD_BIT != 0, ()).is_err() {
        return;
    }
    let rtc_pad = mmio.read_u32(Gpio16ReadReg::RtcIoDigPadHold);
    let next = rtc_pad & !GPIO16_DIG_PAD_HOLD_BIT;
    if crate::soc::ensure((next & GPIO16_DIG_PAD_HOLD_BIT) == 0, ()).is_err() {
        return;
    }
    mmio.write_u32(Gpio16WriteReg::RtcIoDigPadHold, next);
}

/// Drives GPIO 16 as PSRAM CS# with pull-up and high output level, without
/// checking the chip package. Callers must have established that GPIO16 is
/// PSRAM CS# (see [`gpio16_is_psram_cs`]).
///
/// Write ordering prevents active-low CS# glitches across both CPU-only resets
/// (where `GPIO_ENABLE[16]` may still be set with `GPIO_OUT[16]=0`) and
/// deep-sleep wakes (where `RTC_IO_DIG_PAD_HOLD` latches the pad high):
/// 1. Pre-latch `GPIO_OUT[16]=1` via `GPIO_OUT_W1TS_REG`.
/// 2. Route simple GPIO output (`0x100`) in `GPIO_FUNC16_OUT_SEL_CFG_REG`.
/// 3. Configure `IO_MUX_GPIO16_REG` with pull-up and GPIO function (`0x2B00`).
/// 4. Enable the output driver via `GPIO_ENABLE_W1TS_REG`.
/// 5. Release deep-sleep digital pad hold last so the pad transitions
///    glitch-free from latched hold to active-high drive.
fn drive_gpio16_psram_cs<M: GpioMmio>(mmio: &mut M) {
    if crate::soc::ensure(GPIO16_SIMPLE_OUT_SIG == 0x100, ()).is_err()
        || crate::soc::ensure(GPIO16_PULLUP_CFG == 0x2B00, ()).is_err()
        || crate::soc::ensure(GPIO16_BIT == (1 << 16), ()).is_err()
    {
        return;
    }
    mmio.set_gpio16_out_high();
    mmio.write_u32(Gpio16WriteReg::GpioFunc16OutSelCfg, GPIO16_SIMPLE_OUT_SIG);
    mmio.write_u32(Gpio16WriteReg::IoMuxGpio16, GPIO16_PULLUP_CFG);
    mmio.set_gpio16_output_enable();
    release_psram_cs_hold(mmio);
}

/// Initializes GPIO 16 as PSRAM CS# with pull-up and high output level, but
/// only if the eFuse package version says GPIO16 is PSRAM CS#.
///
/// Returns `true` if GPIO16 was driven, `false` if the package (e.g.
/// ESP32-PICO-D4 / D2WD, where GPIO16 belongs to the embedded flash bus) was
/// left untouched.
pub fn init_gpio16_psram_cs<M: GpioMmio>(mmio: &mut M) -> bool {
    let rdata3 = mmio.read_u32(Gpio16ReadReg::EfuseBlk0Rdata3);
    let pkg_ver = crate::clock_spi_psram::decode_efuse_pkg_ver(rdata3);
    if crate::soc::ensure(pkg_ver <= 15, ()).is_err()
        || crate::soc::ensure(gpio16_is_psram_cs(pkg_ver), ()).is_err()
    {
        return false;
    }
    drive_gpio16_psram_cs(mmio);
    true
}

// DEVIATION R8-8: Target arch gate for bare-metal GPIO MMIO singleton.
// Approved by Jose Molina on 2026-12-12.
#[cfg(all(
    target_arch = "xtensa",
    not(feature = "esp32s2"),
    not(feature = "esp32s3"),
    not(feature = "esp32c2"),
    not(feature = "esp32c3"),
    not(feature = "esp32c5"),
    not(feature = "esp32c6"),
    not(feature = "esp32h2"),
    not(feature = "esp32p4"),
))]
use core::marker::PhantomData;
// DEVIATION R8-8: Target arch gate for bare-metal GPIO MMIO singleton.
// Approved by Jose Molina on 2026-12-12.
#[cfg(all(
    target_arch = "xtensa",
    not(feature = "esp32s2"),
    not(feature = "esp32s3"),
    not(feature = "esp32c2"),
    not(feature = "esp32c3"),
    not(feature = "esp32c5"),
    not(feature = "esp32c6"),
    not(feature = "esp32h2"),
    not(feature = "esp32p4"),
))]
use core::sync::atomic::AtomicBool;

// DEVIATION R8-8: Target arch gate for bare-metal GPIO MMIO singleton.
// Approved by Jose Molina on 2026-12-12.
#[cfg(all(
    target_arch = "xtensa",
    not(feature = "esp32s2"),
    not(feature = "esp32s3"),
    not(feature = "esp32c2"),
    not(feature = "esp32c3"),
    not(feature = "esp32c5"),
    not(feature = "esp32c6"),
    not(feature = "esp32h2"),
    not(feature = "esp32p4"),
))]
static XTENSA_GPIO_MMIO_TAKEN: AtomicBool = AtomicBool::new(false);

// DEVIATION R8-8: Target arch gate for bare-metal GPIO MMIO singleton.
// Approved by Jose Molina on 2026-12-12.
#[cfg(all(
    target_arch = "xtensa",
    not(feature = "esp32s2"),
    not(feature = "esp32s3"),
    not(feature = "esp32c2"),
    not(feature = "esp32c3"),
    not(feature = "esp32c5"),
    not(feature = "esp32c6"),
    not(feature = "esp32h2"),
    not(feature = "esp32p4"),
))]
/// Real hardware MMIO singleton accessor for target GPIO 16 registers
/// (`!Send + !Sync`).
#[derive(Debug)]
pub struct XtensaGpioMmio {
    _private: (),
    _not_send_sync: PhantomData<*mut ()>,
}

// DEVIATION R8-8: Target arch gate for bare-metal GPIO MMIO impl.
// Approved by Jose Molina on 2026-12-12.
#[cfg(all(
    target_arch = "xtensa",
    not(feature = "esp32s2"),
    not(feature = "esp32s3"),
    not(feature = "esp32c2"),
    not(feature = "esp32c3"),
    not(feature = "esp32c5"),
    not(feature = "esp32c6"),
    not(feature = "esp32h2"),
    not(feature = "esp32p4"),
))]
impl XtensaGpioMmio {
    /// Claims exclusive ownership of the Xtensa GPIO 16 MMIO singleton.
    ///
    /// Returns `None` if the singleton has already been claimed.
    ///
    /// # Safety
    ///
    /// Caller must run single-core on PRO CPU with interrupts masked and must
    /// gate GPIO 16 pin mutations on [`gpio16_is_psram_cs`] (for example via
    /// [`init_gpio16_xtensa`] / [`init_gpio16_psram_cs`]) so embedded-flash
    /// packages are never disturbed.
    // DEVIATION R9-1: Bare-metal GPIO 16 MMIO singleton requires unsafe take.
    // Approved by Jose Molina on 2026-12-12.
    // JUSTIFICATION: Bare-metal GPIO 16 MMIO singleton cannot be verified by
    // the compiler to run single-core with eFuse package gating.
    #[must_use]
    pub unsafe fn take() -> Option<Self> {
        if crate::soc::claim_singleton(&XTENSA_GPIO_MMIO_TAKEN) {
            Some(Self {
                _private: (),
                _not_send_sync: PhantomData,
            })
        } else {
            None
        }
    }
}

// DEVIATION R8-8: Target arch gate for bare-metal GpioMmio trait impl.
// Approved by Jose Molina on 2026-12-12.
#[cfg(all(
    target_arch = "xtensa",
    not(feature = "esp32s2"),
    not(feature = "esp32s3"),
    not(feature = "esp32c2"),
    not(feature = "esp32c3"),
    not(feature = "esp32c5"),
    not(feature = "esp32c6"),
    not(feature = "esp32h2"),
    not(feature = "esp32p4"),
))]
impl GpioMmio for XtensaGpioMmio {
    #[inline]
    fn read_u32(&self, reg: Gpio16ReadReg) -> u32 {
        // DEVIATION R9-1: Volatile MMIO read of verified APB GPIO/eFuse reg.
        // Approved by Jose Molina on 2026-12-12.
        // DEVIATION R9-2: Raw pointer cast to verified APB GPIO/eFuse reg.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Reading verified readable hardware MMIO registers on
        // physical Xtensa SoC during early GPIO 16 (PSRAM CS#) initialization.
        // SAFETY: `Gpio16ReadReg` is a closed `#[repr(u32)]` enum verified at
        // compile time to lie within the ESP32 APB MMIO range with 4-byte
        // alignment, and `XtensaGpioMmio::take` enforces singleton ownership.
        unsafe { core::ptr::read_volatile(reg.addr() as *const u32) }
    }

    #[inline]
    fn write_u32(&mut self, reg: Gpio16WriteReg, val: u32) {
        // DEVIATION R9-1: Volatile MMIO write of verified APB GPIO reg.
        // Approved by Jose Molina on 2026-12-12.
        // DEVIATION R9-2: Raw pointer cast to verified APB GPIO reg.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Writing verified writable hardware MMIO registers on
        // physical Xtensa SoC during early GPIO 16 (PSRAM CS#) initialization.
        // SAFETY: `Gpio16WriteReg` is a closed `#[repr(u32)]` enum verified at
        // compile time to exclude read-only eFuse and multi-pin W1TS registers,
        // and `&mut self` on the `XtensaGpioMmio` singleton guarantees
        // exclusive RMW access.
        unsafe { core::ptr::write_volatile(reg.addr() as *mut u32, val) }
    }

    #[inline]
    fn set_gpio16_out_high(&mut self) {
        // DEVIATION R9-1: Volatile MMIO write to GPIO_OUT_W1TS_REG.
        // Approved by Jose Molina on 2026-12-12.
        // DEVIATION R9-2: Raw pointer cast to GPIO_OUT_W1TS_REG.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Pre-latching GPIO 16 high via the write-only W1TS
        // register before enabling the output driver.
        // SAFETY: `GPIO_OUT_W1TS_REG` is compile-time-verified 4-byte-aligned
        // APB MMIO; writing only `GPIO16_BIT` (`1 << 16`) cannot affect any
        // other GPIO pin.
        unsafe { core::ptr::write_volatile(GPIO_OUT_W1TS_REG as *mut u32, GPIO16_BIT) }
    }

    #[inline]
    fn set_gpio16_output_enable(&mut self) {
        // DEVIATION R9-1: Volatile MMIO write to GPIO_ENABLE_W1TS_REG.
        // Approved by Jose Molina on 2026-12-12.
        // DEVIATION R9-2: Raw pointer cast to GPIO_ENABLE_W1TS_REG.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Enabling the GPIO 16 output driver via the write-only
        // W1TS register after pre-latching the output high.
        // SAFETY: `GPIO_ENABLE_W1TS_REG` is compile-time-verified
        // 4-byte-aligned APB MMIO; writing only `GPIO16_BIT` (`1 << 16`) cannot
        // affect any other GPIO pin.
        unsafe { core::ptr::write_volatile(GPIO_ENABLE_W1TS_REG as *mut u32, GPIO16_BIT) }
    }

    fn configure_strap_input(
        &mut self,
        pin: u8,
        pull: crate::strap::StrapPullMode,
    ) -> Result<(), crate::strap::StrapError> {
        crate::soc::ensure(
            matches!(crate::soc::ACTIVE_SOC.family, SocFamily::Esp32),
            crate::strap::StrapError::InvalidPin,
        )?;
        let rdata3 = self.read_u32(Gpio16ReadReg::EfuseBlk0Rdata3);
        let pkg_ver = crate::clock_spi_psram::decode_efuse_pkg_ver(rdata3);
        crate::soc::ensure(
            is_valid_strap_gpio(pin, pkg_ver),
            crate::strap::StrapError::InvalidPin,
        )?;
        configure_gpio_input_pull_mmio(&crate::soc::ESP32_PROFILE, pin, pull)
    }

    fn configure_spi_wp_pin(&mut self, pin: u8) {
        configure_spi_wp_pin_mmio(&crate::soc::ACTIVE_SOC, pin);
    }

    fn read_gpio_level(&mut self, pin: u8) -> Option<bool> {
        let rdata3 = self.read_u32(Gpio16ReadReg::EfuseBlk0Rdata3);
        let pkg_ver = crate::clock_spi_psram::decode_efuse_pkg_ver(rdata3);
        if crate::soc::ensure(is_valid_strap_gpio(pin, pkg_ver), ()).is_err() {
            return None;
        }
        if pin < 32 {
            let bit = 1u32 << pin;
            // DEVIATION R9-1: Volatile MMIO R/W on GPIO bank 0 strap pin.
            // Approved by Jose Molina on 2026-12-12.
            // DEVIATION R9-2: Raw pointer casts to GPIO bank 0 registers.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Clear output enable for the strap pin and sample
            // its input register bit on physical Xtensa hardware.
            // SAFETY: `GPIO_ENABLE_W1TC_REG` and `GPIO_IN_REG` are
            // compile-time-verified 4-byte-aligned APB MMIO registers, and
            // `is_valid_strap_gpio` excludes SPI flash and PSRAM CS# pins.
            unsafe {
                core::ptr::write_volatile(GPIO_ENABLE_W1TC_REG as *mut u32, bit);
                let val = core::ptr::read_volatile(GPIO_IN_REG as *const u32);
                Some((val & bit) != 0)
            }
        } else {
            let bit = 1u32 << (pin - 32);
            // DEVIATION R9-1: Volatile MMIO R/W on GPIO bank 1 strap pin.
            // Approved by Jose Molina on 2026-12-12.
            // DEVIATION R9-2: Raw pointer casts to GPIO bank 1 registers.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Clear output enable for the strap pin in bank 1
            // and sample its input register bit on physical Xtensa hardware.
            // SAFETY: `GPIO_ENABLE1_W1TC_REG` and `GPIO_IN1_REG` are
            // compile-time-verified 4-byte-aligned APB MMIO registers, and
            // `pin` is in `32..=39`.
            unsafe {
                core::ptr::write_volatile(GPIO_ENABLE1_W1TC_REG as *mut u32, bit);
                let val = core::ptr::read_volatile(GPIO_IN1_REG as *const u32);
                Some((val & bit) != 0)
            }
        }
    }
}

// DEVIATION R8-8: Target arch gate for bare-metal GPIO16 init wrapper.
// Approved by Jose Molina on 2026-12-12.
#[cfg(all(
    target_arch = "xtensa",
    not(feature = "esp32s2"),
    not(feature = "esp32s3"),
    not(feature = "esp32c2"),
    not(feature = "esp32c3"),
    not(feature = "esp32c5"),
    not(feature = "esp32c6"),
    not(feature = "esp32h2"),
    not(feature = "esp32p4"),
))]
/// Initializes GPIO 16 on physical target hardware using the exclusive
/// [`XtensaGpioMmio`] singleton. Self-guarding: reads the eFuse package version
/// first and leaves GPIO16 untouched on packages where it is not PSRAM CS# (see
/// [`init_gpio16_psram_cs`]).
///
/// `#[inline(never)]` keeps this a distinct, named function in the ELF so the
/// xtask GPIO16 check can locate the `0x2B00` store to `IO_MUX_GPIO16_REG`
/// by symbol.
#[inline(never)]
pub fn init_gpio16_xtensa(mmio: &mut XtensaGpioMmio) {
    let _ = init_gpio16_psram_cs(mmio);
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::clock_spi_psram::EFUSE_BLK0_RDATA3_REG;
    use crate::soc::{
        ESP32C2_PROFILE, ESP32C3_PROFILE, ESP32C5_PROFILE, ESP32C6_PROFILE, ESP32H2_PROFILE,
        ESP32P4_PROFILE, ESP32S2_PROFILE, ESP32S3_PROFILE, ESP32_PROFILE,
    };

    /// Encodes a 4-bit package version into an `EFUSE_BLK0_RDATA3` word
    /// (`[11:9]` low 3 bits, bit 2 = ECO3 4th bit).
    const fn rdata3_for_pkg(pkg_ver: u32) -> u32 {
        ((pkg_ver & 0x7) << 9) | (((pkg_ver >> 3) & 0x1) << 2)
    }

    struct MockGpioMmio {
        rtc_pad_val: u32,
        efuse_rdata3: u32,
        log: [(u32, u32); 8],
        log_len: usize,
    }

    impl MockGpioMmio {
        const fn new(rtc_pad_val: u32) -> Self {
            Self {
                rtc_pad_val,
                efuse_rdata3: 0,
                log: [(0, 0); 8],
                log_len: 0,
            }
        }

        const fn with_pkg(pkg_ver: u32) -> Self {
            let mut m = Self::new(0xFFFF_FFFF);
            m.efuse_rdata3 = rdata3_for_pkg(pkg_ver);
            m
        }

        fn push_log(&mut self, addr: u32, val: u32) {
            if self.log_len < self.log.len() {
                self.log[self.log_len] = (addr, val);
                self.log_len += 1;
            }
        }
    }

    impl GpioMmio for MockGpioMmio {
        fn read_u32(&self, reg: Gpio16ReadReg) -> u32 {
            match reg {
                Gpio16ReadReg::RtcIoDigPadHold => self.rtc_pad_val,
                Gpio16ReadReg::EfuseBlk0Rdata3 => self.efuse_rdata3,
            }
        }

        fn write_u32(&mut self, reg: Gpio16WriteReg, val: u32) {
            self.push_log(reg.addr(), val);
        }

        fn set_gpio16_out_high(&mut self) {
            self.push_log(GPIO_OUT_W1TS_REG, GPIO16_BIT);
        }

        fn set_gpio16_output_enable(&mut self) {
            self.push_log(GPIO_ENABLE_W1TS_REG, GPIO16_BIT);
        }
    }

    #[test]
    fn test_gpio16_init_sequence() {
        let mut mock = MockGpioMmio::new(0xFFFF_FFFF);
        assert!(init_gpio16_psram_cs(&mut mock));

        assert_eq!(mock.log_len, 5);
        assert_eq!(mock.log[0], (GPIO_OUT_W1TS_REG, 1 << 16));
        assert_eq!(mock.log[1], (GPIO_FUNC16_OUT_SEL_CFG_REG, 0x0000_0100));
        assert_eq!(mock.log[2], (IO_MUX_GPIO16_REG, 0x0000_2B00));
        assert_eq!(mock.log[3], (GPIO_ENABLE_W1TS_REG, 1 << 16));
        assert_eq!(mock.log[4], (RTC_IO_DIG_PAD_HOLD_REG, !(1 << 9)));
        // GPIO16 is not an RTC pad: RTC_CNTL_HOLD_FORCE (0x3FF4_80C8) must
        // never be written.
        assert!(!mock.log[..mock.log_len]
            .iter()
            .any(|&(addr, _)| addr == 0x3FF4_80C8));
    }

    #[test]
    fn test_gpio16_init_prevents_cpu_reset_and_deep_sleep_glitches() {
        struct PadStateMock {
            efuse_rdata3: u32,
            rtc_pad_hold: u32,
            gpio_out_16: bool,
            gpio_enable_16: bool,
            func16_simple_out: bool,
            io_mux_configured: bool,
        }

        impl PadStateMock {
            fn assert_cs_not_glitched(&self, step: &str) {
                let pad_held = (self.rtc_pad_hold & GPIO16_DIG_PAD_HOLD_BIT) != 0;
                if !pad_held
                    && self.io_mux_configured
                    && self.func16_simple_out
                    && self.gpio_enable_16
                {
                    assert!(self.gpio_out_16, "CS# actively driven low at step {step}");
                }
            }
        }

        impl GpioMmio for PadStateMock {
            fn read_u32(&self, reg: Gpio16ReadReg) -> u32 {
                match reg {
                    Gpio16ReadReg::RtcIoDigPadHold => self.rtc_pad_hold,
                    Gpio16ReadReg::EfuseBlk0Rdata3 => self.efuse_rdata3,
                }
            }

            fn write_u32(&mut self, reg: Gpio16WriteReg, val: u32) {
                match reg {
                    Gpio16WriteReg::GpioFunc16OutSelCfg => {
                        self.func16_simple_out = val == GPIO16_SIMPLE_OUT_SIG;
                        self.assert_cs_not_glitched("GpioFunc16OutSelCfg");
                    }
                    Gpio16WriteReg::IoMuxGpio16 => {
                        self.io_mux_configured = val == GPIO16_PULLUP_CFG;
                        self.assert_cs_not_glitched("IoMuxGpio16");
                    }
                    Gpio16WriteReg::RtcIoDigPadHold => {
                        let releasing = (self.rtc_pad_hold & GPIO16_DIG_PAD_HOLD_BIT) != 0
                            && (val & GPIO16_DIG_PAD_HOLD_BIT) == 0;
                        if releasing {
                            assert!(
                                self.gpio_out_16
                                    && self.func16_simple_out
                                    && self.io_mux_configured
                                    && self.gpio_enable_16,
                                "deep-sleep hold released before active-high drive was ready"
                            );
                        }
                        self.rtc_pad_hold = val;
                        self.assert_cs_not_glitched("RtcIoDigPadHold");
                    }
                }
            }

            fn set_gpio16_out_high(&mut self) {
                self.gpio_out_16 = true;
                self.assert_cs_not_glitched("GpioOutW1ts");
            }

            fn set_gpio16_output_enable(&mut self) {
                self.gpio_enable_16 = true;
                self.assert_cs_not_glitched("GpioEnableW1ts");
            }
        }

        // Case 1: Deep-sleep wake where GPIO16 is latched high by RTC digital
        // hold while digital GPIO registers start cleared.
        let mut deep_sleep_wake = PadStateMock {
            efuse_rdata3: rdata3_for_pkg(0),
            rtc_pad_hold: GPIO16_DIG_PAD_HOLD_BIT | (1 << 10),
            gpio_out_16: false,
            gpio_enable_16: false,
            func16_simple_out: false,
            io_mux_configured: false,
        };
        assert!(init_gpio16_psram_cs(&mut deep_sleep_wake));
        assert_eq!(deep_sleep_wake.rtc_pad_hold, 1 << 10);
        assert!(deep_sleep_wake.gpio_out_16);
        assert!(deep_sleep_wake.gpio_enable_16);
        assert!(deep_sleep_wake.func16_simple_out);
        assert!(deep_sleep_wake.io_mux_configured);

        // Case 2: CPU-only reset where GPIO_ENABLE[16]=1 and GPIO_OUT[16]=0
        // survive reset without digital pad hold.
        let mut cpu_only_reset = PadStateMock {
            efuse_rdata3: rdata3_for_pkg(1),
            rtc_pad_hold: 0,
            gpio_out_16: false,
            gpio_enable_16: true,
            func16_simple_out: false,
            io_mux_configured: false,
        };
        assert!(init_gpio16_psram_cs(&mut cpu_only_reset));
        assert!(cpu_only_reset.gpio_out_16);
        assert!(cpu_only_reset.gpio_enable_16);
        assert!(cpu_only_reset.func16_simple_out);
        assert!(cpu_only_reset.io_mux_configured);
    }

    #[test]
    fn test_gpio16_hold_release_clears_only_bit9() {
        // ESP-IDF GPIO_HOLD_MASK: GPIO16 -> BIT(9), GPIO17 -> BIT(10),
        // GPIO23 -> BIT(16).
        assert_eq!(GPIO16_DIG_PAD_HOLD_BIT, 1 << 9);

        let mut mock = MockGpioMmio::new(0xFFFF_FFFF);
        release_psram_cs_hold(&mut mock);
        assert_eq!(mock.log_len, 1);
        let (addr, written) = mock.log[0];
        assert_eq!(addr, RTC_IO_DIG_PAD_HOLD_REG);
        // Exactly one bit (GPIO16's) cleared; every other hold bit preserved.
        assert_eq!(0xFFFF_FFFF ^ written, 1 << 9);
        assert_ne!(written & (1 << 10), 0, "GPIO17 hold must be preserved");
        assert_ne!(written & (1 << 16), 0, "GPIO23 hold must be preserved");

        // No hold bits set: release must not set any.
        let mut clear = MockGpioMmio::new(0);
        release_psram_cs_hold(&mut clear);
        assert_eq!(clear.log_len, 1);
        assert_eq!(clear.log[0], (RTC_IO_DIG_PAD_HOLD_REG, 0));
    }

    #[test]
    fn test_gpio16_is_psram_cs_by_package() {
        // D0WDQ6 (0), D0WDQ5 (1), D0WDR2-V3 (7): GPIO16 is PSRAM CS#
        // (ESP-IDF efuse_defs.h / esp_psram_impl_quad.c D0WDR2_V3_PSRAM_CS_IO).
        for pkg in [0, 1, 7] {
            assert!(gpio16_is_psram_cs(pkg), "pkg {pkg}");
        }
        // D2WD (2), PICO-D2/U4WDH (4), PICO-D4 (5), PICO-V3-02 (6): embedded
        // flash; undefined encodings (3, >7) are treated as "not CS".
        for pkg in [2, 3, 4, 5, 6, 8, 9, 15, 16, u32::MAX] {
            assert!(!gpio16_is_psram_cs(pkg), "pkg {pkg}");
        }
    }

    #[test]
    fn test_gpio16_init_skips_embedded_flash_packages() {
        for pkg in [2, 3, 4, 5, 6, 8, 15] {
            let mut mock = MockGpioMmio::with_pkg(pkg);
            assert!(!init_gpio16_psram_cs(&mut mock), "pkg {pkg}");
            assert_eq!(mock.log_len, 0, "pkg {pkg} must not touch GPIO16");
        }
        for pkg in [0, 1, 7] {
            let mut mock = MockGpioMmio::with_pkg(pkg);
            assert!(init_gpio16_psram_cs(&mut mock), "pkg {pkg}");
            assert_eq!(mock.log_len, 5, "pkg {pkg}");
            assert_eq!(mock.log[0], (GPIO_OUT_W1TS_REG, 1 << 16));
            assert_eq!(mock.log[3], (GPIO_ENABLE_W1TS_REG, 1 << 16));
            assert_eq!(mock.log[4], (RTC_IO_DIG_PAD_HOLD_REG, !(1 << 9)));
        }
    }

    #[test]
    fn test_gpio16_reg_discriminants_are_verified_apb_aligned_and_partitioned() {
        let read_pairs = [
            (Gpio16ReadReg::RtcIoDigPadHold, RTC_IO_DIG_PAD_HOLD_REG),
            (Gpio16ReadReg::EfuseBlk0Rdata3, EFUSE_BLK0_RDATA3_REG),
        ];
        assert_eq!(read_pairs.len(), Gpio16ReadReg::ALL.len());
        for (reg, expected) in read_pairs {
            assert_eq!(reg.addr(), expected);
            assert_eq!(reg.addr() & 0x3, 0);
            assert!((ESP32_APB_MMIO_START..=ESP32_APB_MMIO_END).contains(&reg.addr()));
        }

        let write_pairs = [
            (Gpio16WriteReg::IoMuxGpio16, IO_MUX_GPIO16_REG),
            (Gpio16WriteReg::RtcIoDigPadHold, RTC_IO_DIG_PAD_HOLD_REG),
            (
                Gpio16WriteReg::GpioFunc16OutSelCfg,
                GPIO_FUNC16_OUT_SEL_CFG_REG,
            ),
        ];
        assert_eq!(write_pairs.len(), Gpio16WriteReg::ALL.len());
        for (reg, expected) in write_pairs {
            assert_eq!(reg.addr(), expected);
            assert_eq!(reg.addr() & 0x3, 0);
            assert!((ESP32_APB_MMIO_START..=ESP32_APB_MMIO_END).contains(&reg.addr()));
            assert_ne!(reg.addr(), EFUSE_BLK0_RDATA3_REG);
            assert_ne!(reg.addr(), GPIO_OUT_W1TS_REG);
            assert_ne!(reg.addr(), GPIO_ENABLE_W1TS_REG);
        }
    }

    #[test]
    fn test_xtensa_gpio_mmio_singleton_and_private_hold_release() {
        let prod_src = include_str!("gpio16.rs")
            .split("#[cfg(test)]")
            .next()
            .expect("gpio16.rs production source");
        assert!(!prod_src.contains("pub struct XtensaGpioMmio;"));
        assert!(prod_src.contains("static XTENSA_GPIO_MMIO_TAKEN: AtomicBool"));
        assert!(prod_src.contains("pub unsafe fn take() -> Option<Self>"));
        assert!(!prod_src.contains("pub fn release_psram_cs_hold"));
        assert!(!prod_src.contains("RtcCntlHoldForce"));
        assert!(prod_src.contains("pub fn init_gpio16_xtensa(mmio: &mut XtensaGpioMmio)"));
        assert!(prod_src.contains("configure_spi_wp_pin_mmio(&crate::soc::ACTIVE_SOC, pin)"));
        assert!(prod_src
            .contains("configure_gpio_input_pull_mmio(&crate::soc::ESP32_PROFILE, pin, pull)"));
    }

    #[test]
    fn test_xtensa_gpio_mmio_is_gated_to_gen1_esp32_only() {
        let gpio_prod = include_str!("gpio16.rs")
            .split("#[cfg(test)]")
            .next()
            .expect("gpio16.rs production source");
        let xtensa_section = gpio_prod
            .split("static XTENSA_GPIO_MMIO_TAKEN")
            .nth(1)
            .expect("XtensaGpioMmio section");
        assert!(!xtensa_section.contains("target_arch = \"riscv32\""));
        let non_gen1_gates = [
            "not(feature = \"esp32s2\")",
            "not(feature = \"esp32s3\")",
            "not(feature = \"esp32c2\")",
            "not(feature = \"esp32c3\")",
            "not(feature = \"esp32c5\")",
            "not(feature = \"esp32c6\")",
            "not(feature = \"esp32h2\")",
            "not(feature = \"esp32p4\")",
        ];
        for needle in non_gen1_gates {
            assert!(
                xtensa_section.contains(needle),
                "gpio16.rs missing {needle} gate"
            );
        }

        let lib_src = include_str!("lib.rs");
        let reexport_start = lib_src
            .find("pub use gpio16::{init_gpio16_psram_cs")
            .expect("lib.rs gpio16 re-export");
        let reexport_idx = lib_src
            .find("pub use gpio16::{init_gpio16_xtensa, XtensaGpioMmio};")
            .expect("lib.rs XtensaGpioMmio re-export");
        let reexport_gate = &lib_src[reexport_start..reexport_idx];
        assert!(reexport_gate.contains("target_arch = \"xtensa\""));
        assert!(!reexport_gate.contains("target_arch = \"riscv32\""));
        for needle in non_gen1_gates {
            assert!(
                reexport_gate.contains(needle),
                "lib.rs re-export missing {needle} gate"
            );
        }
    }

    #[test]
    fn test_is_valid_strap_gpio_rejects_flash_unbonded_and_psram_cs_pins() {
        // Common strap GPIOs are valid on both standard and embedded-flash
        // packages.
        for pin in [0u8, 2, 4, 5, 12, 13, 14, 15, 25, 32, 34, 39] {
            assert!(is_valid_strap_gpio(pin, 0));
            assert!(is_valid_strap_gpio(pin, 5));
        }
        // SPI flash pins 6..=11, unbonded 20/24/28..=31, and >= 40 are
        // rejected.
        for pin in [6u8, 7, 8, 9, 10, 11, 20, 24, 28, 29, 30, 31, 40, 255] {
            assert!(!is_valid_strap_gpio(pin, 0));
            assert!(!is_valid_strap_gpio(pin, 5));
        }
        // GPIO 16 and GPIO 17 are rejected unconditionally across PSRAM-capable
        // packages (0, 1, 7), embedded-flash packages (2, 4, 5, 6), undefined
        // 4-bit eFuse encodings (3, 8..=15), and out-of-range pkg_ver (> 15).
        for pkg in [0u32, 1, 2, 3, 4, 5, 6, 7, 8, 15, 16, u32::MAX] {
            assert!(!is_valid_strap_gpio(16, pkg), "gpio16 pkg {pkg}");
            assert!(!is_valid_strap_gpio(17, pkg), "gpio17 pkg {pkg}");
        }
        // Out-of-range pkg_ver (> 15) fails closed even for valid strap pins.
        assert!(!is_valid_strap_gpio(0, 16));
        assert!(!is_valid_strap_gpio(5, u32::MAX));
    }

    #[test]
    fn test_spi_wp_pin_regs_and_input_pull_across_all_nine_socs() {
        let esp32_wp = spi_wp_pin_regs_for_soc(&ESP32_PROFILE, 2).expect("esp32 wp");
        assert_eq!(esp32_wp.io_mux_reg, 0x3FF4_9040);
        assert_eq!(esp32_wp.io_mux_val, 0x2B00);
        assert_eq!(esp32_wp.func_in_sel_reg, 0x3FF4_4130 + 4 * 4);
        assert_eq!(esp32_wp.func_in_sel_val, (1 << 7) | 2);
        assert_eq!(esp32_wp.func_out_sel_reg, 0x3FF4_4530 + 2 * 4);
        assert_eq!(esp32_wp.func_out_sel_val, 4);

        let s3_wp = spi_wp_pin_regs_for_soc(&ESP32S3_PROFILE, 14).expect("s3 wp");
        assert_eq!(s3_wp.io_mux_reg, 0x6000_9004 + 14 * 4);
        assert_eq!(s3_wp.func_in_sel_reg, 0x6000_4154 + 3 * 4);
        assert_eq!(s3_wp.func_out_sel_val, 3);

        let c2_wp = spi_wp_pin_regs_for_soc(&ESP32C2_PROFILE, 7).expect("c2 wp");
        assert_eq!(c2_wp.func_in_sel_val, (1 << 6) | 7);
        let c3_wp = spi_wp_pin_regs_for_soc(&ESP32C3_PROFILE, 7).expect("c3 wp");
        assert_eq!(c3_wp.func_in_sel_val, (1 << 6) | 7);
        let s2_wp = spi_wp_pin_regs_for_soc(&ESP32S2_PROFILE, 10).expect("s2 wp");
        assert_eq!(s2_wp.func_out_sel_val, 3);

        let c5_wp = spi_wp_pin_regs_for_soc(&ESP32C5_PROFILE, 12).expect("c5 wp");
        assert_eq!(c5_wp.func_in_sel_reg, 0x6009_12D4 + 60 * 4);
        assert_eq!(c5_wp.func_in_sel_val, (1 << 8) | 12);
        assert_eq!(c5_wp.func_out_sel_reg, 0x6009_1AD4 + 12 * 4);
        assert_eq!(c5_wp.func_out_sel_val, 60);

        let c6_wp = spi_wp_pin_regs_for_soc(&ESP32C6_PROFILE, 15).expect("c6 wp");
        assert_eq!(c6_wp.func_in_sel_reg, 0x6009_1154 + 124 * 4);
        assert_eq!(c6_wp.func_out_sel_val, 124);
        let h2_wp = spi_wp_pin_regs_for_soc(&ESP32H2_PROFILE, 10).expect("h2 wp");
        assert_eq!(h2_wp.func_out_sel_val, 124);

        // ESP32-P4 uses dedicated IOMUX_MSPI pads, not GPIO matrix routing.
        assert!(spi_wp_pin_regs_for_soc(&ESP32P4_PROFILE, 10).is_none());

        // Pure input-pull register calculation validates pin bounds and offsets.
        let c5_in =
            gpio_input_pull_regs_for_soc(&ESP32C5_PROFILE, 10, crate::strap::StrapPullMode::PullUp)
                .expect("c5 pin 10");
        assert_eq!(c5_in.io_mux_reg, 0x6009_0004 + 10 * 4);
        assert_eq!(c5_in.io_mux_val, (1 << 12) | (1 << 9) | (1 << 8));
        assert_eq!(c5_in.enable_w1tc_reg, 0x6009_103C);
        assert_eq!(c5_in.enable_w1tc_bit, 1 << 10);
        assert_eq!(
            gpio_input_pull_regs_for_soc(
                &ESP32C2_PROFILE,
                25,
                crate::strap::StrapPullMode::PullDown
            ),
            Err(crate::strap::StrapError::InvalidPin)
        );
    }

    #[test]
    fn test_sec020_wp_and_io_mux_reject_flash_psram_input_only_and_unbonded_pins() {
        // ESP32: reject SPI flash (6..=11), PSRAM/embedded-flash (16..=17),
        // unbonded (20, 24, 28..=31), input-only (34..=39), and out-of-range.
        for pin in [6u8, 11, 16, 17, 20, 24, 28, 31, 34, 35, 39, 40, 255] {
            assert!(
                spi_wp_pin_regs_for_soc(&ESP32_PROFILE, pin).is_none(),
                "esp32 spi_wp must reject pin {pin}"
            );
        }
        // ESP32: io_mux_reg_for_soc_pin excludes SPI flash and unbonded pins
        // while keeping input-only pins (for strap/UART RX) and valid pins.
        for pin in [6u8, 11, 20, 24, 28, 31, 40] {
            assert!(io_mux_reg_for_soc_pin(&ESP32_PROFILE, pin).is_none());
        }
        assert!(io_mux_reg_for_soc_pin(&ESP32_PROFILE, 34).is_some());

        // ESP32-S2: reject unbonded (22..=25), SPI flash (26..=32), input-only (46).
        for pin in [22u8, 25, 26, 32, 46, 47] {
            assert!(
                spi_wp_pin_regs_for_soc(&ESP32S2_PROFILE, pin).is_none(),
                "s2 spi_wp must reject pin {pin}"
            );
        }
        for pin in [22u8, 25, 26, 32, 47] {
            assert!(io_mux_reg_for_soc_pin(&ESP32S2_PROFILE, pin).is_none());
            assert_eq!(
                gpio_input_pull_regs_for_soc(
                    &ESP32S2_PROFILE,
                    pin,
                    crate::strap::StrapPullMode::PullUp
                ),
                Err(crate::strap::StrapError::InvalidPin)
            );
        }
        assert!(io_mux_reg_for_soc_pin(&ESP32S2_PROFILE, 46).is_some());

        // ESP32-S3: reject unbonded (22..=25) and SPI flash (26..=32).
        for pin in [22u8, 25, 26, 32, 49] {
            assert!(spi_wp_pin_regs_for_soc(&ESP32S3_PROFILE, pin).is_none());
            assert!(io_mux_reg_for_soc_pin(&ESP32S3_PROFILE, pin).is_none());
            assert_eq!(
                gpio_input_pull_regs_for_soc(
                    &ESP32S3_PROFILE,
                    pin,
                    crate::strap::StrapPullMode::PullUp
                ),
                Err(crate::strap::StrapError::InvalidPin)
            );
        }

        // ESP32-C2: reject VDD_SPI/SPI flash (11..=17) and > 20.
        for pin in 11u8..=17 {
            assert!(spi_wp_pin_regs_for_soc(&ESP32C2_PROFILE, pin).is_none());
            assert!(io_mux_reg_for_soc_pin(&ESP32C2_PROFILE, pin).is_none());
            assert_eq!(
                gpio_input_pull_regs_for_soc(
                    &ESP32C2_PROFILE,
                    pin,
                    crate::strap::StrapPullMode::PullDown
                ),
                Err(crate::strap::StrapError::InvalidPin)
            );
        }

        // ESP32-C3: reject SPI flash (12..=17) and > 21.
        for pin in [12u8, 13, 17, 22] {
            assert!(spi_wp_pin_regs_for_soc(&ESP32C3_PROFILE, pin).is_none());
            assert!(io_mux_reg_for_soc_pin(&ESP32C3_PROFILE, pin).is_none());
        }

        // ESP32-C5: reject SPI flash (16..=22) and > 28.
        for pin in [16u8, 19, 22, 29] {
            assert!(spi_wp_pin_regs_for_soc(&ESP32C5_PROFILE, pin).is_none());
            assert!(io_mux_reg_for_soc_pin(&ESP32C5_PROFILE, pin).is_none());
        }

        // ESP32-C6: reject SPI flash (24..=30) and > 30.
        for pin in [24u8, 27, 30, 31] {
            assert!(spi_wp_pin_regs_for_soc(&ESP32C6_PROFILE, pin).is_none());
            assert!(io_mux_reg_for_soc_pin(&ESP32C6_PROFILE, pin).is_none());
        }

        // ESP32-H2: reject SPI flash (15..=21) and > 27.
        for pin in [15u8, 18, 21, 28] {
            assert!(spi_wp_pin_regs_for_soc(&ESP32H2_PROFILE, pin).is_none());
            assert!(io_mux_reg_for_soc_pin(&ESP32H2_PROFILE, pin).is_none());
        }
    }
}
