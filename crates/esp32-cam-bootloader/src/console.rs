//! Six-level boot console, custom UART routing, and non-blocking USB-JTAG.

use crate::clock_spi_psram::{IO_MUX_FUN_DRV_SHIFT, IO_MUX_MCU_SEL_SHIFT};
use crate::gpio16::{gpio_matrix_layout_for_soc, io_mux_reg_for_soc_pin, GpioMatrixLayout};
use crate::soc::{ensure, SocFamily, SocProfile, ACTIVE_SOC};

/// Maximum empty-FIFO polls before USB-Serial-JTAG TX drops bytes.
pub const USB_JTAG_MAX_FIFO_POLLS: usize = 64;

/// Maximum byte slice length accepted by [`emit_console_bytes`].
pub const MAX_CONSOLE_WRITE_BYTES: usize = 256;

/// `UART_CLKDIV_REG` / `UART_CLKDIV_SYNC_REG` byte offset on all nine `SoCs`.
pub const UART_CLKDIV_OFFSET: u32 = 0x14;

/// `UART_ID_REG` byte offset on `ESP32-S3`, `ESP32-C2`, and `ESP32-C3`.
pub const UART_ID_REG_OFFSET: u32 = 0x80;

/// `UART_REG_UPDATE` (`BIT(31)`) inside `UART_ID_REG` on `S3`/`C2`/`C3`.
pub const UART_ID_REG_UPDATE_BIT: u32 = 1 << 31;

/// `UART_REG_UPDATE_REG` byte offset on `C5`/`C6`/`H2`/`P4`.
pub const UART_REG_UPDATE_OFFSET: u32 = 0x98;

/// `UART_REG_UPDATE` (`BIT(0)`) in `UART_REG_UPDATE_REG` (`C5`/`C6`/`H2`/`P4`).
pub const UART_REG_UPDATE_BIT: u32 = 1 << 0;

/// Maximum polls waiting for hardware to clear `UART_REG_UPDATE`.
pub const UART_REG_UPDATE_MAX_POLLS: usize = 1024;

/// `IO_MUX` `FUN_IE` input-enable bit (`BIT(9)`).
pub const IO_MUX_FUN_IE_BIT: u32 = 1 << 9;

/// `IO_MUX` `FUN_PU` internal pull-up bit (`BIT(8)`).
pub const IO_MUX_FUN_PU_BIT: u32 = 1 << 8;

/// `IO_MUX` default drive strength (`2` = ~20 mA).
pub const IO_MUX_DEFAULT_DRV: u32 = 2;

/// `USB_SERIAL_JTAG_EP1_REG` byte offset from `usb_jtag_base`.
pub const USB_JTAG_EP1_OFFSET: u32 = 0x00;

/// `USB_SERIAL_JTAG_EP1_CONF_REG` byte offset from `usb_jtag_base`.
pub const USB_JTAG_EP1_CONF_OFFSET: u32 = 0x04;

/// `USB_SERIAL_JTAG_WR_DONE` bit (`BIT(0)`) in `EP1_CONF_REG`.
pub const USB_JTAG_WR_DONE_BIT: u32 = 1 << 0;

/// `USB_SERIAL_JTAG_SERIAL_IN_EP_DATA_FREE` bit (`BIT(1)`) in `EP1_CONF_REG`.
pub const USB_JTAG_DATA_FREE_BIT: u32 = 1 << 1;

/// Whether the `profile-console-usb-jtag` compile-time feature is enabled.
// DEVIATION R8-8: Compile-time USB-JTAG console feature flag for IRAM
// budgeting. Approved by Jose Molina on 2026-12-13.
pub const USB_JTAG_CONSOLE_ENABLED: bool = cfg!(feature = "profile-console-usb-jtag");

/// Error returned by console routing or formatting helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleError {
    /// UART controller index is unsupported (`> 1`).
    InvalidUartNum,
    /// GPIO pin number exceeds the supported range (`> 48`).
    InvalidGpioPin,
    /// Baud rate is outside the supported range (`9_600..=5_000_000` and
    /// `clk_hz / baud <= 0x0FFF`).
    InvalidBaudRate,
    /// Console message exceeds [`MAX_CONSOLE_WRITE_BYTES`].
    MessageTooLong,
}

/// Six-level compile-time boot console verbosity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BootLogLevel {
    /// No console output (`log-none`).
    None = 0,
    /// Fatal/error messages only (`log-error`).
    Error = 1,
    /// Warnings and errors (`log-warn`).
    Warn = 2,
    /// Informational progress, warnings, and errors (`log-info`).
    Info = 3,
    /// Debug diagnostics and above (`log-debug`).
    Debug = 4,
    /// Verbose trace diagnostics and above (`log-verbose`).
    Verbose = 5,
}

/// Active compile-time boot log level selected via Cargo features.
// DEVIATION R8-8: Compile-time log-level selection for IRAM budgeting.
// Approved by Jose Molina on 2026-12-13.
pub const ACTIVE_BOOT_LOG_LEVEL: BootLogLevel = if cfg!(feature = "log-verbose") {
    BootLogLevel::Verbose
} else if cfg!(feature = "log-debug") {
    BootLogLevel::Debug
} else if cfg!(feature = "log-info") {
    BootLogLevel::Info
} else if cfg!(feature = "log-warn") {
    BootLogLevel::Warn
} else if cfg!(feature = "log-error") {
    BootLogLevel::Error
} else {
    BootLogLevel::None
};

/// Returns `true` when `msg_level` should be emitted under `configured`.
#[must_use]
#[inline]
pub const fn should_emit_log(configured: BootLogLevel, msg_level: BootLogLevel) -> bool {
    let cfg_rank = configured as u8;
    let msg_rank = msg_level as u8;
    cfg_rank > 0 && msg_rank > 0 && msg_rank <= cfg_rank
}

/// Per-SoC UART clock/reset, `IO_MUX`, divider sync, and GPIO matrix plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UartRoutePlan {
    /// Physical base address of UART0 or UART1.
    pub uart_base: u32,
    /// Encoded `UART_CLKDIV_REG` value (`(frag << 20) | int_div`).
    pub clkdiv_reg_val: u32,
    /// `UART_ID_REG` or `UART_REG_UPDATE_REG` address for divider sync.
    pub reg_update_reg: Option<u32>,
    /// Bitmask (`BIT(31)` or `BIT(0)`) to pulse in `reg_update_reg`.
    pub reg_update_bit: u32,
    /// Primary `UART1` peripheral/bus clock enable register, if `uart_num == 1`.
    pub periph_clk_reg: Option<u32>,
    /// Bitmask to set in `periph_clk_reg`.
    pub periph_clk_bit: u32,
    /// Secondary `UART1` clock enable register (`SCLK` or `SYS_CLK`), if needed.
    pub periph_aux_clk_reg: Option<u32>,
    /// Bitmask to set in `periph_aux_clk_reg`.
    pub periph_aux_clk_bit: u32,
    /// Tertiary `UART1` functional clock enable register (`P4`), if needed.
    pub periph_sclk_reg: Option<u32>,
    /// Bitmask to set in `periph_sclk_reg`.
    pub periph_sclk_bit: u32,
    /// `UART1` peripheral reset register, if `uart_num == 1`.
    pub periph_rst_reg: Option<u32>,
    /// Bitmask to clear in `periph_rst_reg` to release `UART1` reset.
    pub periph_rst_bit: u32,
    /// Physical `IO_MUX` register address for TX pad, if TX routed.
    pub tx_io_mux_reg: Option<u32>,
    /// `IO_MUX` value (`MCU_SEL = FUNC_GPIO | DRV=2`) for TX pad.
    pub tx_io_mux_val: u32,
    /// Physical `IO_MUX` register address for RX pad, if RX routed.
    pub rx_io_mux_reg: Option<u32>,
    /// `IO_MUX` value (`MCU_SEL = FUNC_GPIO | DRV=2 | FUN_IE | FUN_PU`) for RX.
    pub rx_io_mux_val: u32,
    /// Physical address of `GPIO_FUNC<tx>_OUT_SEL_CFG_REG`, if TX routed.
    pub tx_out_sel_reg: Option<u32>,
    /// Signal index to write into `tx_out_sel_reg`.
    pub tx_sig_idx: u32,
    /// Physical address of `GPIO_ENABLE_W1TS` / `GPIO_ENABLE1_W1TS` for TX.
    pub tx_enable_reg: Option<u32>,
    /// Bitmask for TX pin inside `tx_enable_reg`.
    pub tx_enable_bit: u32,
    /// Physical address of `GPIO_FUNC<rx_sig>_IN_SEL_CFG_REG`, if RX routed.
    pub rx_in_sel_reg: Option<u32>,
    /// Value (`SIG_IN_SEL | pin`) to write into `rx_in_sel_reg`.
    pub rx_in_sel_val: u32,
}

/// Returns the UART peripheral base address for `soc` and `uart_num` (`0`|`1`).
#[must_use]
pub const fn uart_base_for_soc(soc: &SocProfile, uart_num: u8) -> Option<u32> {
    match uart_num {
        0 => Some(soc.uart0_base),
        1 => Some(soc.uart1_base),
        _ => None,
    }
}

/// Returns the default bootloader UART input clock frequency in Hz for `soc`.
#[must_use]
pub const fn uart_clock_hz_for_soc(soc: &SocProfile) -> u32 {
    match soc.family {
        SocFamily::Esp32 | SocFamily::Esp32S2 | SocFamily::Esp32S3 | SocFamily::Esp32C3 => {
            80_000_000
        }
        SocFamily::Esp32C2 | SocFamily::Esp32C5 | SocFamily::Esp32C6 | SocFamily::Esp32P4 => {
            40_000_000
        }
        SocFamily::Esp32H2 => 32_000_000,
    }
}

/// Minimum UART baud rate supported by `soc` without exceeding the 12-bit
/// integer divider (`0x0FFF`) at [`uart_clock_hz_for_soc`].
#[must_use]
pub const fn min_uart_baud_for_soc(soc: &SocProfile) -> u32 {
    let clk_hz = uart_clock_hz_for_soc(soc);
    let min_for_div = (clk_hz / 0x1000) + 1;
    if min_for_div > 9_600 {
        min_for_div
    } else {
        9_600
    }
}

/// Computes the `UART_CLKDIV_REG` value (`(frag << 20) | int_div`).
///
/// # Errors
/// Returns [`ConsoleError::InvalidBaudRate`] if `baud` is outside
/// `9_600..=5_000_000`, `clk_hz < 1_000_000`, or the resulting integer divider
/// is `0` or exceeds `0x0FFF`.
pub fn compute_uart_clkdiv(clk_hz: u32, baud: u32) -> Result<u32, ConsoleError> {
    ensure(
        (9_600..=5_000_000).contains(&baud),
        ConsoleError::InvalidBaudRate,
    )?;
    ensure(clk_hz >= 1_000_000, ConsoleError::InvalidBaudRate)?;
    let int_div = clk_hz / baud;
    ensure(
        int_div > 0 && int_div <= 0x0FFF,
        ConsoleError::InvalidBaudRate,
    )?;
    let rem = clk_hz % baud;
    let frag = ((rem * 16) / baud) & 0xF;
    let reg_val = (frag << 20) | (int_div & 0x0FFF);
    ensure((reg_val & 0x0FFF) > 0, ConsoleError::InvalidBaudRate)?;
    Ok(reg_val)
}

struct Uart1ClkRst {
    clk_reg: Option<u32>,
    clk_bit: u32,
    aux_clk_reg: Option<u32>,
    aux_clk_bit: u32,
    sclk_reg: Option<u32>,
    sclk_bit: u32,
    rst_reg: Option<u32>,
    rst_bit: u32,
}

const fn uart1_clk_rst_none() -> Uart1ClkRst {
    Uart1ClkRst {
        clk_reg: None,
        clk_bit: 0,
        aux_clk_reg: None,
        aux_clk_bit: 0,
        sclk_reg: None,
        sclk_bit: 0,
        rst_reg: None,
        rst_bit: 0,
    }
}

fn uart1_clock_reset_for_soc(soc: &SocProfile, uart_num: u8) -> Result<Uart1ClkRst, ConsoleError> {
    ensure(uart_num <= 1, ConsoleError::InvalidUartNum)?;
    if uart_num == 0 {
        ensure(soc.uart0_base != 0, ConsoleError::InvalidUartNum)?;
        return Ok(uart1_clk_rst_none());
    }
    ensure(
        soc.sys_clk_base != 0 && soc.sys_clk_base.trailing_zeros() >= 2,
        ConsoleError::InvalidUartNum,
    )?;
    let base = soc.sys_clk_base;
    let plan = match soc.family {
        SocFamily::Esp32 => Uart1ClkRst {
            clk_reg: Some(base + 0x0C0),
            clk_bit: 1 << 5,
            rst_reg: Some(base + 0x0C4),
            rst_bit: 1 << 5,
            ..uart1_clk_rst_none()
        },
        SocFamily::Esp32S2 => Uart1ClkRst {
            clk_reg: Some(base + 0x040),
            clk_bit: 1 << 5,
            rst_reg: Some(base + 0x048),
            rst_bit: 1 << 5,
            ..uart1_clk_rst_none()
        },
        SocFamily::Esp32S3 => Uart1ClkRst {
            clk_reg: Some(base + 0x018),
            clk_bit: 1 << 5,
            rst_reg: Some(base + 0x020),
            rst_bit: 1 << 5,
            ..uart1_clk_rst_none()
        },
        SocFamily::Esp32C2 | SocFamily::Esp32C3 => Uart1ClkRst {
            clk_reg: Some(base + 0x010),
            clk_bit: 1 << 5,
            rst_reg: Some(base + 0x018),
            rst_bit: 1 << 5,
            ..uart1_clk_rst_none()
        },
        SocFamily::Esp32C5 | SocFamily::Esp32C6 | SocFamily::Esp32H2 => Uart1ClkRst {
            clk_reg: Some(base + 0x00C),
            clk_bit: 1 << 0,
            aux_clk_reg: Some(base + 0x010),
            aux_clk_bit: 1 << 22,
            sclk_reg: None,
            sclk_bit: 0,
            rst_reg: Some(base + 0x00C),
            rst_bit: 1 << 1,
        },
        SocFamily::Esp32P4 => Uart1ClkRst {
            clk_reg: Some(base + 0x01C),
            clk_bit: 1 << 8,
            aux_clk_reg: Some(base + 0x018),
            aux_clk_bit: 1 << 19,
            sclk_reg: Some(base + 0x06C),
            sclk_bit: 1 << 26,
            rst_reg: Some(base + 0x0C4),
            rst_bit: (1 << 14) | (1 << 9),
        },
    };
    Ok(plan)
}

const fn uart_reg_update_params(soc: &SocProfile, uart_base: u32) -> (Option<u32>, u32) {
    match soc.family {
        SocFamily::Esp32 | SocFamily::Esp32S2 => (None, 0),
        SocFamily::Esp32S3 | SocFamily::Esp32C2 | SocFamily::Esp32C3 => {
            (Some(uart_base + UART_ID_REG_OFFSET), UART_ID_REG_UPDATE_BIT)
        }
        SocFamily::Esp32C5 | SocFamily::Esp32C6 | SocFamily::Esp32H2 | SocFamily::Esp32P4 => (
            Some(uart_base + UART_REG_UPDATE_OFFSET),
            UART_REG_UPDATE_BIT,
        ),
    }
}

struct TxPinRoute {
    io_mux_reg: Option<u32>,
    io_mux_val: u32,
    out_sel_reg: Option<u32>,
    enable_reg: Option<u32>,
    enable_bit: u32,
}

fn plan_tx_pin_route(
    soc: &SocProfile,
    tx: Option<u8>,
    layout: GpioMatrixLayout,
    en_off: u32,
) -> Result<TxPinRoute, ConsoleError> {
    let Some(pin) = tx else {
        return Ok(TxPinRoute {
            io_mux_reg: None,
            io_mux_val: 0,
            out_sel_reg: None,
            enable_reg: None,
            enable_bit: 0,
        });
    };
    ensure(
        pin <= 48 && soc.io_mux_base != 0,
        ConsoleError::InvalidGpioPin,
    )?;
    let mux_reg = io_mux_reg_for_soc_pin(soc, pin).ok_or(ConsoleError::InvalidGpioPin)?;
    ensure(mux_reg.trailing_zeros() >= 2, ConsoleError::InvalidGpioPin)?;
    let mux_val = (layout.gpio_mcu_sel << IO_MUX_MCU_SEL_SHIFT)
        | (IO_MUX_DEFAULT_DRV << IO_MUX_FUN_DRV_SHIFT);
    let out_reg = soc.gpio_base + layout.func_out_sel_off + 4 * u32::from(pin);
    let (en_reg, bit) = if pin < 32 {
        (soc.gpio_base + en_off, 1u32 << pin)
    } else {
        (soc.gpio_base + en_off + 0x0C, 1u32 << (pin - 32))
    };
    Ok(TxPinRoute {
        io_mux_reg: Some(mux_reg),
        io_mux_val: mux_val,
        out_sel_reg: Some(out_reg),
        enable_reg: Some(en_reg),
        enable_bit: bit,
    })
}

fn plan_rx_pin_route(
    soc: &SocProfile,
    rx: Option<u8>,
    layout: GpioMatrixLayout,
    rx_sig: u32,
) -> Result<(Option<u32>, u32, Option<u32>, u32), ConsoleError> {
    let Some(pin) = rx else {
        return Ok((None, 0, None, 0));
    };
    ensure(
        pin <= 48 && soc.io_mux_base != 0,
        ConsoleError::InvalidGpioPin,
    )?;
    let mux_reg = io_mux_reg_for_soc_pin(soc, pin).ok_or(ConsoleError::InvalidGpioPin)?;
    ensure(mux_reg.trailing_zeros() >= 2, ConsoleError::InvalidGpioPin)?;
    let mux_val = (layout.gpio_mcu_sel << IO_MUX_MCU_SEL_SHIFT)
        | (IO_MUX_DEFAULT_DRV << IO_MUX_FUN_DRV_SHIFT)
        | IO_MUX_FUN_IE_BIT
        | IO_MUX_FUN_PU_BIT;
    let in_reg = soc.gpio_base + layout.func_in_sel_off + 4 * rx_sig;
    let in_val = layout.sig_in_sel_bit | u32::from(pin);
    Ok((Some(mux_reg), mux_val, Some(in_reg), in_val))
}

const fn uart_gpio_matrix_params(soc: &SocProfile, uart_num: u8) -> (u32, u32, u32) {
    // Returns (en_w1ts_off, tx_sig, rx_sig).
    let en_off = match soc.family {
        SocFamily::Esp32C5 => 0x38u32,
        _ => 0x24u32,
    };
    let (tx_sig, rx_sig) = match (soc.family, uart_num) {
        (SocFamily::Esp32 | SocFamily::Esp32S2, 0) => (14u32, 14u32),
        (SocFamily::Esp32 | SocFamily::Esp32S2, _) => (17, 17),
        (SocFamily::Esp32S3, 0) => (12, 12),
        (SocFamily::Esp32S3, _) => (15, 15),
        (
            SocFamily::Esp32C2
            | SocFamily::Esp32C3
            | SocFamily::Esp32C5
            | SocFamily::Esp32C6
            | SocFamily::Esp32H2,
            0,
        ) => (6, 6),
        (
            SocFamily::Esp32C2
            | SocFamily::Esp32C3
            | SocFamily::Esp32C5
            | SocFamily::Esp32C6
            | SocFamily::Esp32H2,
            _,
        ) => (9, 9),
        (SocFamily::Esp32P4, 0) => (10, 10),
        (SocFamily::Esp32P4, _) => (13, 13),
    };
    (en_off, tx_sig, rx_sig)
}

/// Computes the per-SoC register write plan for UART baud, clock/reset,
/// `IO_MUX`, and GPIO routing.
///
/// # Errors
/// Returns [`ConsoleError`] if `uart_num > 1`, any pin `> 48` or unsupported on
/// `soc`, or `baud` is outside `9_600..=5_000_000`.
pub fn plan_uart_route(
    soc: &SocProfile,
    uart_num: u8,
    tx: Option<u8>,
    rx: Option<u8>,
    baud: u32,
) -> Result<UartRoutePlan, ConsoleError> {
    let uart_base = uart_base_for_soc(soc, uart_num).ok_or(ConsoleError::InvalidUartNum)?;
    ensure(uart_base != 0, ConsoleError::InvalidUartNum)?;
    ensure(
        uart_base.trailing_zeros() >= 2,
        ConsoleError::InvalidUartNum,
    )?;
    ensure(
        soc.gpio_base != 0 && soc.io_mux_base != 0,
        ConsoleError::InvalidGpioPin,
    )?;
    ensure(
        tx.is_none_or(|p| p <= 48) && rx.is_none_or(|p| p <= 48),
        ConsoleError::InvalidGpioPin,
    )?;
    let clkdiv_reg_val = compute_uart_clkdiv(uart_clock_hz_for_soc(soc), baud)?;
    let clk_rst = uart1_clock_reset_for_soc(soc, uart_num)?;
    let (reg_update_reg, reg_update_bit) = uart_reg_update_params(soc, uart_base);
    let layout = gpio_matrix_layout_for_soc(soc);
    let (en_off, tx_sig, rx_sig) = uart_gpio_matrix_params(soc, uart_num);
    let tx_route = plan_tx_pin_route(soc, tx, layout, en_off)?;
    let (rx_io_mux_reg, rx_io_mux_val, rx_in_sel_reg, rx_in_sel_val) =
        plan_rx_pin_route(soc, rx, layout, rx_sig)?;
    Ok(UartRoutePlan {
        uart_base,
        clkdiv_reg_val,
        reg_update_reg,
        reg_update_bit,
        periph_clk_reg: clk_rst.clk_reg,
        periph_clk_bit: clk_rst.clk_bit,
        periph_aux_clk_reg: clk_rst.aux_clk_reg,
        periph_aux_clk_bit: clk_rst.aux_clk_bit,
        periph_sclk_reg: clk_rst.sclk_reg,
        periph_sclk_bit: clk_rst.sclk_bit,
        periph_rst_reg: clk_rst.rst_reg,
        periph_rst_bit: clk_rst.rst_bit,
        tx_io_mux_reg: tx_route.io_mux_reg,
        tx_io_mux_val: tx_route.io_mux_val,
        rx_io_mux_reg,
        rx_io_mux_val,
        tx_out_sel_reg: tx_route.out_sel_reg,
        tx_sig_idx: tx_sig,
        tx_enable_reg: tx_route.enable_reg,
        tx_enable_bit: tx_route.enable_bit,
        rx_in_sel_reg,
        rx_in_sel_val,
    })
}

/// Hardware or mock backend for UART pin routing and USB-Serial-JTAG TX.
pub trait ConsoleMmio {
    /// Routes UART `uart_num` TX/RX pins and configures `baud`.
    ///
    /// # Errors
    /// Returns [`ConsoleError`] if `uart_num`, `tx`/`rx` pins, or `baud` are
    /// unsupported on the active `SoC`.
    fn route_uart_pins(
        &mut self,
        uart_num: u8,
        tx: Option<u8>,
        rx: Option<u8>,
        baud: u32,
    ) -> Result<(), ConsoleError>;
    /// Writes `bytes` to USB-Serial-JTAG without blocking when host is absent.
    fn write_usb_jtag_nonblocking(&mut self, bytes: &[u8]);
}

/// Bare-metal UART and USB-Serial-JTAG MMIO console backend (no-op on host).
#[derive(Debug, Clone, Copy, Default)]
pub struct TargetConsoleMmio;

impl TargetConsoleMmio {
    /// Returns `true` when the USB-Serial-JTAG TX FIFO can accept a byte.
    #[must_use]
    pub fn usb_jtag_tx_ready(&self) -> bool {
        let base = ACTIVE_SOC.usb_jtag_base;
        if ensure(base != 0, ()).is_err() || ensure(base.trailing_zeros() >= 2, ()).is_err() {
            return false;
        }
        // DEVIATION R8-8: Bare-metal USB-JTAG MMIO read requires target_arch
        // cfg; host builds return false without dereferencing MMIO.
        // Approved by Jose Molina on 2026-12-13.
        #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
        {
            let conf_addr = base + USB_JTAG_EP1_CONF_OFFSET;
            // DEVIATION R9-1: Volatile USB-JTAG EP1_CONF read requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // DEVIATION R9-2: Raw pointer cast to USB_SERIAL_JTAG MMIO base.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Check USB-Serial-JTAG TX FIFO free flag.
            // SAFETY: `base` is verified non-zero 4-byte aligned MMIO from
            // `ACTIVE_SOC.usb_jtag_base`.
            let conf = unsafe { core::ptr::read_volatile(conf_addr as *const u32) };
            (conf & USB_JTAG_DATA_FREE_BIT) != 0
        }
        // DEVIATION R8-8: Host stub for USB-JTAG FIFO poll.
        // Approved by Jose Molina on 2026-12-13.
        #[cfg(not(any(target_arch = "xtensa", target_arch = "riscv32")))]
        {
            false
        }
    }

    /// Writes one byte to `USB_SERIAL_JTAG_EP1_REG` when supported on the `SoC`.
    pub fn usb_jtag_write_byte(&mut self, byte: u8) {
        let base = ACTIVE_SOC.usb_jtag_base;
        if ensure(base != 0, ()).is_err() || ensure(base.trailing_zeros() >= 2, ()).is_err() {
            return;
        }
        // DEVIATION R8-8: Bare-metal USB-JTAG MMIO write requires target_arch
        // cfg; host builds remain a safe no-op.
        // Approved by Jose Molina on 2026-12-13.
        #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
        {
            let ep1_addr = base + USB_JTAG_EP1_OFFSET;
            // DEVIATION R9-1: Volatile USB-JTAG EP1 write requires unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // DEVIATION R9-2: Raw pointer cast to USB_SERIAL_JTAG EP1 reg.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Push byte into USB-Serial-JTAG TX FIFO.
            // SAFETY: `ep1_addr` is verified non-zero 4-byte aligned MMIO from
            // `ACTIVE_SOC.usb_jtag_base`.
            unsafe { core::ptr::write_volatile(ep1_addr as *mut u32, u32::from(byte)) };
        }
        let _ = byte;
    }

    /// Commits queued USB-Serial-JTAG TX bytes by asserting `WR_DONE` (`BIT(0)`).
    pub fn usb_jtag_flush(&mut self) {
        let base = ACTIVE_SOC.usb_jtag_base;
        if ensure(base != 0, ()).is_ok() && ensure(base.trailing_zeros() >= 2, ()).is_ok() {
            // DEVIATION R8-8: Bare-metal USB-JTAG flush requires target_arch cfg;
            // host builds remain a safe no-op. Approved by Jose Molina on
            // 2026-12-13.
            #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
            {
                let conf_addr = base + USB_JTAG_EP1_CONF_OFFSET;
                // DEVIATION R9-1: Volatile USB-JTAG EP1_CONF write requires unsafe.
                // Approved by Jose Molina on 2026-12-13.
                // DEVIATION R9-2: Raw pointer cast to USB_SERIAL_JTAG EP1_CONF reg.
                // Approved by Jose Molina on 2026-12-13.
                // JUSTIFICATION: Trigger USB-Serial-JTAG TX packet flush.
                // SAFETY: `conf_addr` is verified non-zero 4-byte aligned MMIO.
                unsafe { core::ptr::write_volatile(conf_addr as *mut u32, USB_JTAG_WR_DONE_BIT) };
            }
        }
    }
}

impl ConsoleMmio for TargetConsoleMmio {
    fn route_uart_pins(
        &mut self,
        uart_num: u8,
        tx: Option<u8>,
        rx: Option<u8>,
        baud: u32,
    ) -> Result<(), ConsoleError> {
        let plan = plan_uart_route(&ACTIVE_SOC, uart_num, tx, rx, baud)?;
        // DEVIATION R8-8: Bare-metal UART/GPIO MMIO writes require target_arch
        // cfg; host builds remain a safe no-op. Approved by Jose Molina on
        // 2026-12-13.
        #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
        {
            let clkdiv_addr = plan.uart_base + UART_CLKDIV_OFFSET;
            let clk_ops = [
                (plan.periph_clk_reg, plan.periph_clk_bit),
                (plan.periph_aux_clk_reg, plan.periph_aux_clk_bit),
                (plan.periph_sclk_reg, plan.periph_sclk_bit),
            ];
            let reg_writes = [
                (plan.tx_out_sel_reg, plan.tx_sig_idx),
                (plan.tx_io_mux_reg, plan.tx_io_mux_val),
                (plan.tx_enable_reg, plan.tx_enable_bit),
                (plan.rx_io_mux_reg, plan.rx_io_mux_val),
                (plan.rx_in_sel_reg, plan.rx_in_sel_val),
                (Some(clkdiv_addr), plan.clkdiv_reg_val),
            ];
            // DEVIATION R9-1: Volatile UART/GPIO matrix writes require unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // DEVIATION R9-2: Raw pointer casts to verified UART/GPIO MMIO.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Un-gate UART1, configure IO_MUX/GPIO, and sync baud.
            // SAFETY: Addresses come from `plan_uart_route` on `ACTIVE_SOC`
            // with validated `uart_num` (`0..=1`) and `pin` (`0..=48`).
            unsafe {
                for (maybe_reg, bit) in clk_ops {
                    if let Some(reg) = maybe_reg {
                        let cur = core::ptr::read_volatile(reg as *const u32);
                        core::ptr::write_volatile(reg as *mut u32, cur | bit);
                    }
                }
                if let Some(rst_reg) = plan.periph_rst_reg {
                    let cur = core::ptr::read_volatile(rst_reg as *const u32);
                    core::ptr::write_volatile(rst_reg as *mut u32, cur & !plan.periph_rst_bit);
                }
                for (maybe_reg, val) in reg_writes {
                    if let Some(reg) = maybe_reg {
                        core::ptr::write_volatile(reg as *mut u32, val);
                    }
                }
                if let Some(upd_reg) = plan.reg_update_reg {
                    let cur = core::ptr::read_volatile(upd_reg as *const u32);
                    core::ptr::write_volatile(upd_reg as *mut u32, cur | plan.reg_update_bit);
                    for _ in 0..UART_REG_UPDATE_MAX_POLLS {
                        if (core::ptr::read_volatile(upd_reg as *const u32) & plan.reg_update_bit)
                            == 0
                        {
                            break;
                        }
                    }
                }
            }
        }
        let _ = plan;
        Ok(())
    }

    fn write_usb_jtag_nonblocking(&mut self, bytes: &[u8]) {
        if ensure(ACTIVE_SOC.usb_jtag_base != 0, ()).is_err()
            || ensure(!bytes.is_empty(), ()).is_err()
        {
            return;
        }
        let mut written = 0usize;
        for &byte in bytes.iter().take(MAX_CONSOLE_WRITE_BYTES) {
            let mut ready = false;
            for _ in 0..USB_JTAG_MAX_FIFO_POLLS {
                if self.usb_jtag_tx_ready() {
                    ready = true;
                    break;
                }
            }
            if !ready {
                break;
            }
            self.usb_jtag_write_byte(byte);
            written += 1;
        }
        if written > 0 {
            self.usb_jtag_flush();
        }
    }
}

/// Validates UART routing parameters against [`ACTIVE_SOC`] and [`plan_uart_route`]
/// before calling [`ConsoleMmio::route_uart_pins`].
///
/// # Errors
/// Returns [`ConsoleError`] if `uart_num > 1`, any GPIO pin is `> 48` or
/// unsupported on [`ACTIVE_SOC`], or `baud` is outside
/// [`min_uart_baud_for_soc`]`(&ACTIVE_SOC)..=5_000_000`.
pub fn configure_console_uart<C: ConsoleMmio>(
    console: &mut C,
    uart_num: u8,
    tx: Option<u8>,
    rx: Option<u8>,
    baud: u32,
) -> Result<(), ConsoleError> {
    let _plan = plan_uart_route(&ACTIVE_SOC, uart_num, tx, rx, baud)?;
    console.route_uart_pins(uart_num, tx, rx, baud)
}

/// Selects whether USB-Serial-JTAG mirroring is active during console writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsbJtagEmitMode {
    /// Do not forward console bytes to USB-Serial-JTAG.
    Disabled,
    /// Forward console bytes non-blockingly to USB-Serial-JTAG.
    Enabled,
}

/// Emits `data` (`<= 256` bytes) using the explicit USB-Serial-JTAG `mode`.
///
/// # Errors
/// Returns [`ConsoleError::MessageTooLong`] if `data.len() > 256`.
pub fn emit_console_bytes_with_mode<M: ConsoleMmio>(
    mmio: &mut M,
    data: &[u8],
    mode: UsbJtagEmitMode,
) -> Result<usize, ConsoleError> {
    ensure(
        data.len() <= MAX_CONSOLE_WRITE_BYTES,
        ConsoleError::MessageTooLong,
    )?;
    ensure(USB_JTAG_MAX_FIFO_POLLS > 0, ConsoleError::MessageTooLong)?;
    ensure(MAX_CONSOLE_WRITE_BYTES == 256, ConsoleError::MessageTooLong)?;
    if data.is_empty() {
        return Ok(0);
    }
    match mode {
        UsbJtagEmitMode::Enabled => {
            mmio.write_usb_jtag_nonblocking(data);
            Ok(data.len())
        }
        UsbJtagEmitMode::Disabled => Ok(0),
    }
}

/// Emits `data` (`<= 256` bytes) to the active console backend when
/// `profile-console-usb-jtag` is enabled.
///
/// # Errors
/// Returns [`ConsoleError::MessageTooLong`] if `data.len() > 256`.
pub fn emit_console_bytes<M: ConsoleMmio>(
    mmio: &mut M,
    data: &[u8],
) -> Result<usize, ConsoleError> {
    ensure(
        data.len() <= MAX_CONSOLE_WRITE_BYTES,
        ConsoleError::MessageTooLong,
    )?;
    ensure(USB_JTAG_MAX_FIFO_POLLS > 0, ConsoleError::MessageTooLong)?;
    ensure(MAX_CONSOLE_WRITE_BYTES == 256, ConsoleError::MessageTooLong)?;
    let mode = if USB_JTAG_CONSOLE_ENABLED {
        UsbJtagEmitMode::Enabled
    } else {
        UsbJtagEmitMode::Disabled
    };
    let count = emit_console_bytes_with_mode(mmio, data, mode)?;
    ensure(count <= data.len(), ConsoleError::MessageTooLong)?;
    Ok(count)
}

/// Formats `val` as `"0xXXXXXXXX"` into `out` without `core::fmt` overhead.
#[must_use]
pub fn fmt_hex_u32(val: u32, out: &mut [u8; 10]) -> &str {
    if ensure(out.len() == 10, ()).is_err() {
        return "0x00000000";
    }
    out[0] = b'0';
    out[1] = b'x';
    for idx in 0..8 {
        let shift = (7 - idx) * 4;
        let nibble = ((val >> shift) & 0xF) as u8;
        let ch = if nibble < 10 {
            b'0' + nibble
        } else {
            b'A' + (nibble - 10)
        };
        if let Some(slot) = out.get_mut(2 + idx) {
            *slot = ch;
        }
    }
    if ensure(out[0] == b'0' && out[1] == b'x', ()).is_err() {
        return "0x00000000";
    }
    core::str::from_utf8(out).unwrap_or("0x00000000")
}

/// Formats `val` as decimal ASCII into `out` without `core::fmt` overhead.
#[must_use]
pub fn fmt_dec_u32(mut val: u32, out: &mut [u8; 10]) -> &str {
    if ensure(out.len() == 10, ()).is_err() {
        return "0";
    }
    if val == 0 {
        out[9] = b'0';
        return core::str::from_utf8(&out[9..]).unwrap_or("0");
    }
    let mut pos = 10usize;
    for _ in 0..10 {
        if val == 0 || pos == 0 {
            break;
        }
        pos -= 1;
        let digit = (val % 10) as u8;
        if let Some(slot) = out.get_mut(pos) {
            *slot = b'0' + digit;
        }
        val /= 10;
    }
    if ensure(pos < 10, ()).is_err() {
        return "0";
    }
    let slice = out.get(pos..).unwrap_or(&[]);
    core::str::from_utf8(slice).unwrap_or("0")
}

/// Non-blocking USB-Serial-JTAG byte writer bounded by
/// [`USB_JTAG_MAX_FIFO_POLLS`] when the host is disconnected.
pub fn write_usb_jtag_bounded(
    bytes: &[u8],
    mut fifo_ready: impl FnMut() -> bool,
    mut push_byte: impl FnMut(u8),
) -> usize {
    if ensure(USB_JTAG_MAX_FIFO_POLLS > 0, ()).is_err() {
        return 0;
    }
    let mut written = 0usize;
    for &b in bytes.iter().take(MAX_CONSOLE_WRITE_BYTES) {
        let mut ready = false;
        for _ in 0..USB_JTAG_MAX_FIFO_POLLS {
            if fifo_ready() {
                ready = true;
                break;
            }
        }
        if !ready {
            break;
        }
        push_byte(b);
        written += 1;
    }
    if ensure(written <= MAX_CONSOLE_WRITE_BYTES, ()).is_err() {
        return MAX_CONSOLE_WRITE_BYTES;
    }
    written
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::soc::{
        ALL_SOC_PROFILES, ESP32C2_PROFILE, ESP32C3_PROFILE, ESP32C5_PROFILE, ESP32C6_PROFILE,
        ESP32H2_PROFILE, ESP32P4_PROFILE, ESP32S2_PROFILE, ESP32S3_PROFILE, ESP32_PROFILE,
    };

    struct MockConsole {
        routed: Option<(u8, Option<u8>, Option<u8>, u32)>,
        route_result: Result<(), ConsoleError>,
        fifo_polls: usize,
        fifo_ready: bool,
        usb_written: usize,
    }

    impl ConsoleMmio for MockConsole {
        fn route_uart_pins(
            &mut self,
            uart_num: u8,
            tx: Option<u8>,
            rx: Option<u8>,
            baud: u32,
        ) -> Result<(), ConsoleError> {
            self.route_result?;
            self.routed = Some((uart_num, tx, rx, baud));
            Ok(())
        }

        fn write_usb_jtag_nonblocking(&mut self, bytes: &[u8]) {
            let polls = &mut self.fifo_polls;
            let ready = self.fifo_ready;
            let mut count = 0usize;
            let n = write_usb_jtag_bounded(
                bytes,
                || {
                    *polls += 1;
                    ready
                },
                |_| count += 1,
            );
            self.usb_written += n;
        }
    }

    #[test]
    fn level_filtering_across_all_six_levels() {
        let all = [
            BootLogLevel::None,
            BootLogLevel::Error,
            BootLogLevel::Warn,
            BootLogLevel::Info,
            BootLogLevel::Debug,
            BootLogLevel::Verbose,
        ];
        for &msg in &all {
            assert!(!should_emit_log(BootLogLevel::None, msg));
        }
        assert!(should_emit_log(BootLogLevel::Error, BootLogLevel::Error));
        assert!(!should_emit_log(BootLogLevel::Error, BootLogLevel::Warn));
        assert!(should_emit_log(BootLogLevel::Warn, BootLogLevel::Error));
        assert!(should_emit_log(BootLogLevel::Warn, BootLogLevel::Warn));
        assert!(!should_emit_log(BootLogLevel::Warn, BootLogLevel::Info));
        assert!(should_emit_log(BootLogLevel::Info, BootLogLevel::Info));
        assert!(!should_emit_log(BootLogLevel::Info, BootLogLevel::Debug));
        assert!(should_emit_log(BootLogLevel::Debug, BootLogLevel::Debug));
        assert!(!should_emit_log(BootLogLevel::Debug, BootLogLevel::Verbose));
        for &msg in &all[1..] {
            assert!(should_emit_log(BootLogLevel::Verbose, msg));
        }
    }

    #[test]
    fn uart1_custom_gpio_routing_and_usb_jtag_disconnected_timeout() {
        let mut console = MockConsole {
            routed: None,
            route_result: Ok(()),
            fifo_polls: 0,
            fifo_ready: false,
            usb_written: 0,
        };
        configure_console_uart(&mut console, 1, Some(17), Some(18), 115_200)
            .expect("valid uart1 config");
        assert_eq!(console.routed, Some((1, Some(17), Some(18), 115_200)));

        assert_eq!(
            configure_console_uart(&mut console, 2, None, None, 115_200),
            Err(ConsoleError::InvalidUartNum)
        );

        console.write_usb_jtag_nonblocking(b"hello usb");
        assert_eq!(console.fifo_polls, USB_JTAG_MAX_FIFO_POLLS);
        assert_eq!(console.usb_written, 0);
    }

    #[test]
    fn per_soc_uart_and_usb_jtag_register_calculations() {
        let esp32_u1 =
            plan_uart_route(&ESP32_PROFILE, 1, Some(17), Some(18), 115_200).expect("esp32 u1");
        assert_eq!(esp32_u1.uart_base, 0x3FF5_0000);
        assert_eq!(esp32_u1.reg_update_reg, None);
        assert_eq!(esp32_u1.reg_update_bit, 0);
        assert_eq!(esp32_u1.periph_clk_reg, Some(0x3FF0_00C0));
        assert_eq!(esp32_u1.periph_clk_bit, 1 << 5);
        assert_eq!(esp32_u1.periph_rst_reg, Some(0x3FF0_00C4));
        assert_eq!(esp32_u1.periph_rst_bit, 1 << 5);
        assert_eq!(esp32_u1.tx_io_mux_reg, Some(0x3FF4_9050));
        assert_eq!(esp32_u1.tx_io_mux_val, (2 << 12) | (2 << 10));
        assert_eq!(esp32_u1.rx_io_mux_reg, Some(0x3FF4_9070));
        assert_eq!(
            esp32_u1.rx_io_mux_val,
            (2 << 12) | (2 << 10) | (1 << 9) | (1 << 8)
        );
        assert_eq!(esp32_u1.tx_sig_idx, 17);
        assert_eq!(esp32_u1.tx_out_sel_reg, Some(0x3FF4_4000 + 0x530 + 17 * 4));
        assert_eq!(esp32_u1.rx_in_sel_reg, Some(0x3FF4_4000 + 0x130 + 17 * 4));
        assert_eq!(esp32_u1.rx_in_sel_val, (1 << 7) | 18);

        let c5_u0 =
            plan_uart_route(&ESP32C5_PROFILE, 0, Some(11), Some(12), 115_200).expect("esp32c5 u0");
        assert_eq!(c5_u0.uart_base, 0x6000_0000);
        assert_eq!(c5_u0.reg_update_reg, Some(0x6000_0098));
        assert_eq!(c5_u0.reg_update_bit, 1 << 0);
        assert_eq!(c5_u0.periph_clk_reg, None);
        assert_eq!(c5_u0.periph_rst_reg, None);
        assert_eq!(c5_u0.tx_io_mux_reg, Some(0x6009_0004 + 11 * 4));
        assert_eq!(c5_u0.tx_io_mux_val, (1 << 12) | (2 << 10));
        assert_eq!(c5_u0.rx_io_mux_reg, Some(0x6009_0004 + 12 * 4));
        assert_eq!(
            c5_u0.rx_io_mux_val,
            (1 << 12) | (2 << 10) | (1 << 9) | (1 << 8)
        );
        assert_eq!(c5_u0.tx_sig_idx, 6);
        assert_eq!(c5_u0.tx_out_sel_reg, Some(0x6009_1000 + 0xAD4 + 11 * 4));
        assert_eq!(c5_u0.rx_in_sel_reg, Some(0x6009_1000 + 0x2D4 + 6 * 4));
        assert_eq!(c5_u0.rx_in_sel_val, (1 << 8) | 12);

        let p4_u1 =
            plan_uart_route(&ESP32P4_PROFILE, 1, Some(37), Some(38), 115_200).expect("esp32p4 u1");
        assert_eq!(p4_u1.uart_base, 0x500C_B000);
        assert_eq!(p4_u1.reg_update_reg, Some(0x500C_B098));
        assert_eq!(p4_u1.reg_update_bit, 1 << 0);
        assert_eq!(p4_u1.periph_clk_reg, Some(0x500E_601C));
        assert_eq!(p4_u1.periph_clk_bit, 1 << 8);
        assert_eq!(p4_u1.periph_aux_clk_reg, Some(0x500E_6018));
        assert_eq!(p4_u1.periph_aux_clk_bit, 1 << 19);
        assert_eq!(p4_u1.periph_sclk_reg, Some(0x500E_606C));
        assert_eq!(p4_u1.periph_sclk_bit, 1 << 26);
        assert_eq!(p4_u1.periph_rst_reg, Some(0x500E_60C4));
        assert_eq!(p4_u1.periph_rst_bit, (1 << 14) | (1 << 9));
        assert_eq!(p4_u1.tx_io_mux_reg, Some(0x500E_1004 + 37 * 4));
        assert_eq!(p4_u1.rx_io_mux_reg, Some(0x500E_1004 + 38 * 4));
        assert_eq!(p4_u1.tx_sig_idx, 13);
        assert_eq!(p4_u1.tx_out_sel_reg, Some(0x500E_0000 + 0x558 + 37 * 4));
        assert_eq!(p4_u1.tx_enable_reg, Some(0x500E_0000 + 0x30));
        assert_eq!(p4_u1.tx_enable_bit, 1 << 5);
        assert_eq!(p4_u1.rx_in_sel_reg, Some(0x500E_0000 + 0x158 + 13 * 4));

        assert_eq!(ESP32_PROFILE.usb_jtag_base, 0);
        assert_eq!(ESP32S2_PROFILE.usb_jtag_base, 0);
        assert_eq!(ESP32C2_PROFILE.usb_jtag_base, 0);
        assert_eq!(ESP32S3_PROFILE.usb_jtag_base, 0x6003_8000);
        assert_eq!(ESP32C3_PROFILE.usb_jtag_base, 0x6004_3000);
        assert_eq!(ESP32C5_PROFILE.usb_jtag_base, 0x6000_F000);
        assert_eq!(ESP32C6_PROFILE.usb_jtag_base, 0x6000_F000);
        assert_eq!(ESP32H2_PROFILE.usb_jtag_base, 0x6000_F000);
        assert_eq!(ESP32P4_PROFILE.usb_jtag_base, 0x500D_2000);
    }

    #[test]
    fn emit_console_bytes_honors_mode_and_length_bounds() {
        let mut console = MockConsole {
            routed: None,
            route_result: Ok(()),
            fifo_polls: 0,
            fifo_ready: true,
            usb_written: 0,
        };
        assert_eq!(
            emit_console_bytes_with_mode(&mut console, b"boot ok", UsbJtagEmitMode::Enabled),
            Ok(7)
        );
        assert_eq!(console.usb_written, 7);
        assert_eq!(
            emit_console_bytes_with_mode(&mut console, b"muted", UsbJtagEmitMode::Disabled),
            Ok(0)
        );
        assert_eq!(console.usb_written, 7);

        let too_long = [b'A'; MAX_CONSOLE_WRITE_BYTES + 1];
        assert_eq!(
            emit_console_bytes(&mut console, &too_long),
            Err(ConsoleError::MessageTooLong)
        );
        let expected_default = if USB_JTAG_CONSOLE_ENABLED { 4 } else { 0 };
        assert_eq!(
            emit_console_bytes(&mut console, b"test"),
            Ok(expected_default)
        );

        // Host TargetConsoleMmio stub is safe and non-panicking.
        let mut target = TargetConsoleMmio;
        assert_eq!(target.route_uart_pins(0, Some(1), Some(3), 115_200), Ok(()));
        target.write_usb_jtag_nonblocking(b"host-noop");
    }

    #[test]
    fn fmt_hex_u32_and_dec_u32_boundary_values() {
        let mut buf = [0u8; 10];
        assert_eq!(fmt_hex_u32(0, &mut buf), "0x00000000");
        assert_eq!(fmt_hex_u32(0xDEAD_BEEF, &mut buf), "0xDEADBEEF");
        assert_eq!(fmt_hex_u32(u32::MAX, &mut buf), "0xFFFFFFFF");

        assert_eq!(fmt_dec_u32(0, &mut buf), "0");
        assert_eq!(fmt_dec_u32(115_200, &mut buf), "115200");
        assert_eq!(fmt_dec_u32(u32::MAX, &mut buf), "4294967295");
    }

    #[test]
    fn uart1_clock_reset_reg_update_and_io_mux_across_all_nine_socs() {
        for soc in &ALL_SOC_PROFILES {
            let u0 = plan_uart_route(soc, 0, Some(4), Some(5), 115_200).expect("uart0 plan");
            assert_eq!(u0.periph_clk_reg, None, "{}", soc.name);
            assert_eq!(u0.periph_rst_reg, None, "{}", soc.name);

            let u1 = plan_uart_route(soc, 1, Some(4), Some(5), 115_200).expect("uart1 plan");
            assert!(u1.periph_clk_reg.is_some(), "{}", soc.name);
            assert_ne!(u1.periph_clk_bit, 0, "{}", soc.name);
            assert!(u1.periph_rst_reg.is_some(), "{}", soc.name);
            assert_ne!(u1.periph_rst_bit, 0, "{}", soc.name);
            assert!(u1.tx_io_mux_reg.is_some(), "{}", soc.name);
            assert!(u1.rx_io_mux_reg.is_some(), "{}", soc.name);
            assert_ne!(u1.rx_io_mux_val & IO_MUX_FUN_IE_BIT, 0, "{}", soc.name);
            assert_eq!(u1.tx_io_mux_val & IO_MUX_FUN_IE_BIT, 0, "{}", soc.name);

            match soc.family {
                SocFamily::Esp32 | SocFamily::Esp32S2 => {
                    assert_eq!(u1.reg_update_reg, None, "{}", soc.name);
                    assert_eq!(u1.reg_update_bit, 0, "{}", soc.name);
                }
                SocFamily::Esp32S3 | SocFamily::Esp32C2 | SocFamily::Esp32C3 => {
                    assert_eq!(
                        u1.reg_update_reg,
                        Some(soc.uart1_base + 0x80),
                        "{}",
                        soc.name
                    );
                    assert_eq!(u1.reg_update_bit, 1 << 31, "{}", soc.name);
                }
                SocFamily::Esp32C5
                | SocFamily::Esp32C6
                | SocFamily::Esp32H2
                | SocFamily::Esp32P4 => {
                    assert_eq!(
                        u1.reg_update_reg,
                        Some(soc.uart1_base + 0x98),
                        "{}",
                        soc.name
                    );
                    assert_eq!(u1.reg_update_bit, 1 << 0, "{}", soc.name);
                }
            }
        }

        let s2_u1 =
            plan_uart_route(&ESP32S2_PROFILE, 1, Some(17), Some(18), 115_200).expect("s2 u1");
        assert_eq!(s2_u1.periph_clk_reg, Some(0x3F4C_0040));
        assert_eq!(s2_u1.periph_clk_bit, 1 << 5);
        assert_eq!(s2_u1.periph_rst_reg, Some(0x3F4C_0048));
        assert_eq!(s2_u1.periph_rst_bit, 1 << 5);

        let s3_u1 =
            plan_uart_route(&ESP32S3_PROFILE, 1, Some(17), Some(18), 115_200).expect("s3 u1");
        assert_eq!(s3_u1.periph_clk_reg, Some(0x600C_0018));
        assert_eq!(s3_u1.periph_clk_bit, 1 << 5);
        assert_eq!(s3_u1.periph_rst_reg, Some(0x600C_0020));
        assert_eq!(s3_u1.periph_rst_bit, 1 << 5);
        assert_eq!(s3_u1.reg_update_reg, Some(0x6001_0080));
        assert_eq!(s3_u1.reg_update_bit, 1 << 31);

        let c3_u1 = plan_uart_route(&ESP32C3_PROFILE, 1, Some(4), Some(5), 115_200).expect("c3 u1");
        assert_eq!(c3_u1.periph_clk_reg, Some(0x600C_0010));
        assert_eq!(c3_u1.periph_clk_bit, 1 << 5);
        assert_eq!(c3_u1.periph_rst_reg, Some(0x600C_0018));
        assert_eq!(c3_u1.periph_rst_bit, 1 << 5);

        let c6_u1 = plan_uart_route(&ESP32C6_PROFILE, 1, Some(4), Some(5), 115_200).expect("c6 u1");
        assert_eq!(c6_u1.periph_clk_reg, Some(0x6009_600C));
        assert_eq!(c6_u1.periph_clk_bit, 1 << 0);
        assert_eq!(c6_u1.periph_aux_clk_reg, Some(0x6009_6010));
        assert_eq!(c6_u1.periph_aux_clk_bit, 1 << 22);
        assert_eq!(c6_u1.periph_rst_reg, Some(0x6009_600C));
        assert_eq!(c6_u1.periph_rst_bit, 1 << 1);

        assert_eq!(
            plan_uart_route(&ESP32_PROFILE, 0, Some(24), None, 115_200),
            Err(ConsoleError::InvalidGpioPin)
        );
        assert_eq!(
            plan_uart_route(&ESP32C2_PROFILE, 0, None, Some(25), 115_200),
            Err(ConsoleError::InvalidGpioPin)
        );
    }

    #[test]
    fn baud_rate_parity_and_route_uart_pins_error_propagation() {
        for soc in &ALL_SOC_PROFILES {
            let min_baud = min_uart_baud_for_soc(soc);
            assert!(
                plan_uart_route(soc, 0, Some(4), Some(5), min_baud).is_ok(),
                "{} min_baud={min_baud}",
                soc.name
            );
            assert_eq!(
                plan_uart_route(soc, 0, Some(4), Some(5), min_baud - 1),
                Err(ConsoleError::InvalidBaudRate),
                "{} below min_baud={min_baud}",
                soc.name
            );
        }

        assert_eq!(min_uart_baud_for_soc(&ESP32_PROFILE), 19_532);
        assert_eq!(min_uart_baud_for_soc(&ESP32C6_PROFILE), 9_766);
        assert_eq!(min_uart_baud_for_soc(&ESP32H2_PROFILE), 9_600);
        assert_eq!(
            plan_uart_route(&ESP32_PROFILE, 0, Some(1), Some(3), 19_200),
            Err(ConsoleError::InvalidBaudRate)
        );
        assert_eq!(
            plan_uart_route(&ESP32C6_PROFILE, 0, Some(4), Some(5), 9_600),
            Err(ConsoleError::InvalidBaudRate)
        );

        let min_active_baud = min_uart_baud_for_soc(&ACTIVE_SOC);
        let mut target = TargetConsoleMmio;
        assert_eq!(
            target.route_uart_pins(0, Some(4), Some(5), min_active_baud - 1),
            Err(ConsoleError::InvalidBaudRate)
        );
        assert_eq!(
            configure_console_uart(&mut target, 0, Some(4), Some(5), min_active_baud - 1),
            Err(ConsoleError::InvalidBaudRate)
        );

        let mut mock = MockConsole {
            routed: None,
            route_result: Ok(()),
            fifo_polls: 0,
            fifo_ready: false,
            usb_written: 0,
        };
        assert_eq!(
            configure_console_uart(&mut mock, 0, Some(4), Some(5), min_active_baud - 1),
            Err(ConsoleError::InvalidBaudRate)
        );
        assert_eq!(mock.routed, None);

        mock.route_result = Err(ConsoleError::InvalidBaudRate);
        assert_eq!(
            configure_console_uart(&mut mock, 0, Some(4), Some(5), 115_200),
            Err(ConsoleError::InvalidBaudRate)
        );
    }
}
