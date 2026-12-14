//! Six-level boot console, custom UART routing, and non-blocking USB-JTAG.

use crate::soc::{ensure, SocFamily, SocProfile, ACTIVE_SOC};

/// Maximum empty-FIFO polls before USB-Serial-JTAG TX drops bytes.
pub const USB_JTAG_MAX_FIFO_POLLS: usize = 64;

/// Maximum byte slice length accepted by [`emit_console_bytes`].
pub const MAX_CONSOLE_WRITE_BYTES: usize = 256;

/// `UART_CLKDIV_REG` / `UART_CLKDIV_SYNC_REG` byte offset on all nine `SoCs`.
pub const UART_CLKDIV_OFFSET: u32 = 0x14;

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
    /// Baud rate is outside `9_600..=5_000_000`.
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

/// Per-SoC UART pin routing register addresses and GPIO matrix signal indices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UartRoutePlan {
    /// Physical base address of UART0 or UART1.
    pub uart_base: u32,
    /// Encoded `UART_CLKDIV_REG` value (`(frag << 20) | int_div`).
    pub clkdiv_reg_val: u32,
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

/// Computes the `UART_CLKDIV_REG` value (`(frag << 20) | int_div`).
///
/// # Errors
/// Returns [`ConsoleError::InvalidBaudRate`] if `baud` is outside
/// `9_600..=5_000_000` or produces a zero integer divider.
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

const fn uart_gpio_matrix_params(soc: &SocProfile, uart_num: u8) -> (u32, u32, u32, u32, u32, u32) {
    // Returns (func_in_off, func_out_off, en_w1ts_off, sig_in_bit, tx_sig, rx_sig).
    let (in_off, out_off, en_off, sig_bit) = match soc.family {
        SocFamily::Esp32 => (0x130u32, 0x530u32, 0x24u32, 1u32 << 7),
        SocFamily::Esp32S2 | SocFamily::Esp32S3 | SocFamily::Esp32C6 | SocFamily::Esp32H2 => {
            (0x154, 0x554, 0x24, 1 << 7)
        }
        SocFamily::Esp32C2 | SocFamily::Esp32C3 => (0x154, 0x554, 0x24, 1 << 6),
        SocFamily::Esp32C5 => (0x2D4, 0xAD4, 0x38, 1 << 8),
        SocFamily::Esp32P4 => (0x158, 0x558, 0x24, 1 << 7),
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
    (in_off, out_off, en_off, sig_bit, tx_sig, rx_sig)
}

/// Computes the per-SoC register write plan for UART baud and GPIO routing.
///
/// # Errors
/// Returns [`ConsoleError`] if `uart_num > 1`, any pin `> 48`, or `baud` is
/// outside `9_600..=5_000_000`.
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
    ensure(soc.gpio_base != 0, ConsoleError::InvalidGpioPin)?;
    ensure(
        tx.is_none_or(|p| p <= 48) && rx.is_none_or(|p| p <= 48),
        ConsoleError::InvalidGpioPin,
    )?;
    let clkdiv_reg_val = compute_uart_clkdiv(uart_clock_hz_for_soc(soc), baud)?;
    let (in_off, out_off, en_off, sig_bit, tx_sig, rx_sig) = uart_gpio_matrix_params(soc, uart_num);
    let (tx_out_sel_reg, tx_enable_reg, tx_enable_bit) = match tx {
        Some(pin) => {
            let out_reg = soc.gpio_base + out_off + 4 * u32::from(pin);
            let (en_reg, bit) = if pin < 32 {
                (soc.gpio_base + en_off, 1u32 << pin)
            } else {
                (soc.gpio_base + en_off + 0x0C, 1u32 << (pin - 32))
            };
            (Some(out_reg), Some(en_reg), bit)
        }
        None => (None, None, 0),
    };
    let (rx_in_sel_reg, rx_in_sel_val) = match rx {
        Some(pin) => (
            Some(soc.gpio_base + in_off + 4 * rx_sig),
            sig_bit | u32::from(pin),
        ),
        None => (None, 0),
    };
    Ok(UartRoutePlan {
        uart_base,
        clkdiv_reg_val,
        tx_out_sel_reg,
        tx_sig_idx: tx_sig,
        tx_enable_reg,
        tx_enable_bit,
        rx_in_sel_reg,
        rx_in_sel_val,
    })
}

/// Hardware or mock backend for UART pin routing and USB-Serial-JTAG TX.
pub trait ConsoleMmio {
    /// Routes UART `uart_num` TX/RX pins and configures `baud`.
    fn route_uart_pins(&mut self, uart_num: u8, tx: Option<u8>, rx: Option<u8>, baud: u32);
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
    fn route_uart_pins(&mut self, uart_num: u8, tx: Option<u8>, rx: Option<u8>, baud: u32) {
        if ensure(uart_num <= 1, ()).is_err() || ensure(baud >= 9_600, ()).is_err() {
            return;
        }
        let Ok(plan) = plan_uart_route(&ACTIVE_SOC, uart_num, tx, rx, baud) else {
            return;
        };
        // DEVIATION R8-8: Bare-metal UART/GPIO MMIO writes require target_arch
        // cfg; host builds remain a safe no-op. Approved by Jose Molina on
        // 2026-12-13.
        #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
        {
            let clkdiv_addr = plan.uart_base + UART_CLKDIV_OFFSET;
            // DEVIATION R9-1: Volatile UART/GPIO matrix writes require unsafe.
            // Approved by Jose Molina on 2026-12-13.
            // DEVIATION R9-2: Raw pointer casts to verified UART/GPIO MMIO.
            // Approved by Jose Molina on 2026-12-13.
            // JUSTIFICATION: Apply UART baud divider and GPIO matrix routing.
            // SAFETY: Addresses come from `plan_uart_route` on `ACTIVE_SOC`
            // with validated `uart_num` (`0..=1`) and `pin` (`0..=48`).
            unsafe {
                core::ptr::write_volatile(clkdiv_addr as *mut u32, plan.clkdiv_reg_val);
                if let Some(tx_out_reg) = plan.tx_out_sel_reg {
                    core::ptr::write_volatile(tx_out_reg as *mut u32, plan.tx_sig_idx);
                }
                if let Some(tx_en_reg) = plan.tx_enable_reg {
                    core::ptr::write_volatile(tx_en_reg as *mut u32, plan.tx_enable_bit);
                }
                if let Some(rx_in_reg) = plan.rx_in_sel_reg {
                    core::ptr::write_volatile(rx_in_reg as *mut u32, plan.rx_in_sel_val);
                }
            }
        }
        let _ = plan;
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

/// Validates UART routing parameters before calling [`ConsoleMmio::route_uart_pins`].
///
/// # Errors
/// Returns [`ConsoleError`] if `uart_num > 1`, any GPIO pin `> 48`, or `baud`
/// is outside `9_600..=5_000_000`.
pub fn configure_console_uart<C: ConsoleMmio>(
    console: &mut C,
    uart_num: u8,
    tx: Option<u8>,
    rx: Option<u8>,
    baud: u32,
) -> Result<(), ConsoleError> {
    ensure(uart_num <= 1, ConsoleError::InvalidUartNum)?;
    ensure(
        tx.is_none_or(|p| p <= 48) && rx.is_none_or(|p| p <= 48),
        ConsoleError::InvalidGpioPin,
    )?;
    ensure(
        (9_600..=5_000_000).contains(&baud),
        ConsoleError::InvalidBaudRate,
    )?;
    console.route_uart_pins(uart_num, tx, rx, baud);
    Ok(())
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
        ESP32C2_PROFILE, ESP32C3_PROFILE, ESP32C5_PROFILE, ESP32C6_PROFILE, ESP32H2_PROFILE,
        ESP32P4_PROFILE, ESP32S2_PROFILE, ESP32S3_PROFILE, ESP32_PROFILE,
    };

    struct MockConsole {
        routed: Option<(u8, Option<u8>, Option<u8>, u32)>,
        fifo_polls: usize,
        fifo_ready: bool,
        usb_written: usize,
    }

    impl ConsoleMmio for MockConsole {
        fn route_uart_pins(&mut self, uart_num: u8, tx: Option<u8>, rx: Option<u8>, baud: u32) {
            self.routed = Some((uart_num, tx, rx, baud));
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
        assert_eq!(esp32_u1.tx_sig_idx, 17);
        assert_eq!(esp32_u1.tx_out_sel_reg, Some(0x3FF4_4000 + 0x530 + 17 * 4));
        assert_eq!(esp32_u1.rx_in_sel_reg, Some(0x3FF4_4000 + 0x130 + 17 * 4));
        assert_eq!(esp32_u1.rx_in_sel_val, (1 << 7) | 18);

        let c5_u0 =
            plan_uart_route(&ESP32C5_PROFILE, 0, Some(11), Some(12), 115_200).expect("esp32c5 u0");
        assert_eq!(c5_u0.uart_base, 0x6000_0000);
        assert_eq!(c5_u0.tx_sig_idx, 6);
        assert_eq!(c5_u0.tx_out_sel_reg, Some(0x6009_1000 + 0xAD4 + 11 * 4));
        assert_eq!(c5_u0.rx_in_sel_reg, Some(0x6009_1000 + 0x2D4 + 6 * 4));
        assert_eq!(c5_u0.rx_in_sel_val, (1 << 8) | 12);

        let p4_u1 =
            plan_uart_route(&ESP32P4_PROFILE, 1, Some(37), Some(38), 115_200).expect("esp32p4 u1");
        assert_eq!(p4_u1.uart_base, 0x500C_B000);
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
        target.route_uart_pins(0, Some(1), Some(3), 115_200);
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
}
