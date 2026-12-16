//! Vendor-specific SPI flash startup (XMC), SFDP (`0x5A`) / `1..=128 MiB`
//! capacity detection, 4-byte/Octal OPI addressing, and custom QIO `WP` pin
//! routing.

use crate::clock_spi_psram::{
    spi1_read_rdid_mmio, spi1_read_status_reg_mmio, spi1_user_cmd_mmio, ClockMmio, ClockReadReg,
    ClockWriteReg, SPI_CMD_ACTIVE_MASK, SPI_EXT2_ST_MASK, SPI_FREAD_DIO, SPI_FREAD_DUAL,
    SPI_FREAD_QIO, SPI_FREAD_QUAD, SPI_USR_BIT, SPI_USR_COMMAND_BIT, SPI_USR_DUMMY,
    SPI_USR_MISO_BIT, SPI_USR_MOSI_BIT,
};
use crate::gpio16::GpioMmio;
use crate::soc::{ensure, SocFamily, SocProfile};

/// SPI flash command to release from deep power-down (`0xAB`).
const CMD_RELEASE_DPD: u8 = 0xAB;

/// SPI flash command to read status register 1 (`0x05`).
const CMD_RDSR1: u8 = 0x05;

/// SPI flash standard 3-byte read opcode (`0x03`).
const CMD_READ_3B: u8 = 0x03;

/// SPI flash fast 3-byte read opcode (`0x0B`).
const CMD_FAST_READ_3B: u8 = 0x0B;

/// SPI flash QIO 3-byte read opcode (`0xEB`).
const CMD_QIO_3B: u8 = 0xEB;

/// SPI flash 4-byte standard read opcode (`0x13`).
pub const CMD_READ_4B: u8 = 0x13;

/// SPI flash 4-byte fast read opcode (`0x0C`).
pub const CMD_FAST_READ_4B: u8 = 0x0C;

/// SPI flash 4-byte Quad I/O read opcode (`0xEC`).
pub const CMD_QIO_4B: u8 = 0xEC;

/// Octal OPI Single Transfer Rate (`8S-8S-8S`) read primary opcode (`0xEC`,
/// paired with `0x13` bitwise-complement extension in OPI mode).
pub const CMD_OCTAL_OPI_STR_READ: u8 = 0xEC;

/// Octal OPI Double Transfer Rate (`8D-8D-8D`) read primary opcode (`0xEE`,
/// paired with `0x11` bitwise-complement extension in OPI mode).
pub const CMD_OCTAL_OPI_DTR_READ: u8 = 0xEE;

/// SPI flash command to enter 4-byte addressing mode (`0xB7`).
pub const CMD_ENTER_4B: u8 = 0xB7;

/// SPI flash command to exit 4-byte addressing mode (`0xE9`).
pub const CMD_EXIT_4B: u8 = 0xE9;

/// JEDEC Read SFDP command opcode (`0x5A`).
pub const CMD_RDSFDP: u8 = 0x5A;

/// Little-endian `"SFDP"` header signature (`0x5044_4653`).
pub const SFDP_SIGNATURE: u32 = 0x5044_4653;

/// Bounded SPI1 poll budget for vendor startup and capacity commands.
const VENDOR_SPI_POLLS: u32 = 10_000;

/// Maximum SFDP parameter headers scanned (`NPH + 1 <= 8`).
const MAX_SFDP_HEADERS: usize = 8;

/// Minimum supported SPI NOR flash density (`1 MiB`).
const MIN_FLASH_BYTES: u32 = 1 << 20;

/// Maximum supported SPI NOR flash density (`128 MiB`).
const MAX_FLASH_BYTES: u32 = 128 << 20;

/// 24-bit addressing ceiling (`16 MiB`).
const MAX_24BIT_FLASH_BYTES: u32 = 16 << 20;

/// Flash addressing width selected from detected capacity and bus mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlashAddrWidth {
    /// Standard 24-bit addressing (`1 MiB..=16 MiB`).
    Addr24Bit,
    /// 32-bit (4-byte) addressing (`32 MiB..=128 MiB`).
    Addr32Bit,
    /// Octal OPI 32-bit addressing (`ESP32-S3` / `ESP32-P4`).
    OctalOpi32Bit,
}

/// Bus read mode used to select 24-bit, 32-bit, or Octal OPI SPI flash read
/// opcodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlashReadBusMode {
    /// Standard 1-line SPI read (`0x03` / `0x13`).
    Standard,
    /// Fast 1-line SPI read (`0x0B` / `0x0C`).
    FastRead,
    /// Quad I/O read (`0xEB` / `0xEC`).
    QuadIo,
    /// Octal OPI Single Transfer Rate (`8S-8S-8S`) read (`0xEC` / `0x13`).
    OctalOpiStr,
    /// Octal OPI Double Transfer Rate (`8D-8D-8D`) read (`0xEE` / `0x11`).
    OctalOpiDtr,
}

/// Resolved SPI NOR or xSPI Octal OPI read command opcode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlashReadOpcode {
    /// Single-byte 1-line or Quad SPI read opcode.
    Spi8Bit(u8),
    /// 16-bit Octal OPI `(opcode, extension)` pair (e.g. `0xEC`/`0x13` or
    /// `0xEE`/`0x11`).
    Opi16Bit {
        /// Primary 8-bit command opcode.
        opcode: u8,
        /// Secondary 8-bit command extension (bitwise complement in OPI mode).
        extension: u8,
    },
}

/// Addressing width capabilities decoded from SFDP BFPT DWORD 1 bits `[18:17]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SfdpAddrBytes {
    /// 3-byte addressing only (`0b00`).
    ThreeByteOnly,
    /// 3-byte or 4-byte addressing (`0b01`, supports `CMD_ENTER_4B`).
    ThreeOrFourByte,
    /// 4-byte addressing only (`0b10`).
    FourByteOnly,
}

/// Decoded JEDEC SFDP (`0x5A`) flash discovery parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SfdpParams {
    /// SFDP major revision (JESD216 = `1`).
    pub major_rev: u8,
    /// SFDP minor revision.
    pub minor_rev: u8,
    /// Decoded flash density in bytes (`1 MiB..=128 MiB`).
    pub density_bytes: u32,
    /// Addressing capability decoded from BFPT DWORD 1 `[18:17]`.
    pub addr_bytes: SfdpAddrBytes,
    /// `true` when SFDP advertises xSPI Profile 1.0 / Octal OPI capability.
    pub supports_octal_opi: bool,
}

/// Result summary returned by [`init_flash_vendor_and_addressing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlashVendorInitSummary {
    /// Decoded 24-bit JEDEC RDID (`[mfg, mem_type, cap_exp]`).
    pub rdid: u32,
    /// Detected flash capacity in bytes (`1 MiB..=128 MiB`).
    pub capacity_bytes: u32,
    /// Selected flash addressing width (`24-bit`, `32-bit`, or `Octal OPI`).
    pub addr_width: FlashAddrWidth,
    /// `true` when XMC SDPD startup flow was executed.
    pub xmc_wakeup_applied: bool,
    /// `true` when JEDEC SFDP (`0x5A`) parameters were verified.
    pub sfdp_verified: bool,
}

/// Typed error returned by vendor flash startup and capacity detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlashVendorError {
    /// XMC (`XM25QHxxC`) SDPD wakeup/reset failed status verification.
    XmcStartupFailed,
    /// RDID returned all-zeros or all-ones.
    InvalidRdid,
    /// Capacity could not be decoded from RDID or SFDP/header fallback.
    UnsupportedCapacity,
    /// SFDP signature, header table, or BFPT payload is invalid or absent.
    InvalidSfdp,
    /// SPI1 command timed out.
    SpiTimeout,
    /// Flash addressing width and read bus mode combination is invalid.
    UnsupportedBusMode,
}

/// Returns `true` when JEDEC `mfg_id`, `chip_id`, and optional SFDP
/// manufacturer ID strictly identify an XMC (`XM25QHxxC`) flash device.
#[must_use]
pub fn is_xmc_chip_strict(mfg_id: u8, chip_id: u16, sfdp_mfg: Option<u8>) -> bool {
    if mfg_id != 0x20 {
        return false;
    }
    if let Some(sfdp) = sfdp_mfg {
        if sfdp != 0x20 {
            return false;
        }
    }
    let family = chip_id & 0xFF00;
    family == 0x4000 || family == 0x6000 || family == 0x7000
}

/// Returns `true` when a 24-bit JEDEC RDID identifies a known Octal OPI flash
/// family (`Macronix MX25LM/UM`, `GigaDevice GD25LX`, `ISSI IS25LX/WX`, or
/// `Winbond W35T`).
#[must_use]
pub const fn is_octal_opi_jedec(rdid: u32) -> bool {
    let mfg = ((rdid >> 16) & 0xFF) as u8;
    let mem_type = ((rdid >> 8) & 0xFF) as u8;
    match mfg {
        0xC2 => matches!(mem_type, 0x80 | 0x81 | 0x84 | 0x85),
        0xC8 => mem_type == 0x68,
        0x9D => matches!(mem_type, 0x5A | 0x5B),
        0xEF => mem_type == 0x5B,
        _ => false,
    }
}

/// Resolves the SPI NOR or Octal OPI read opcode matching `width` and
/// `bus_mode`.
///
/// # Errors
/// Returns [`FlashVendorError::UnsupportedBusMode`] when `width` and
/// `bus_mode` form an invalid combination (such as
/// [`FlashAddrWidth::OctalOpi32Bit`] paired with 1-line or Quad SPI bus
/// modes, or non-OPI widths paired with Octal OPI bus modes).
pub fn read_opcode_for_width(
    width: FlashAddrWidth,
    bus_mode: FlashReadBusMode,
) -> Result<FlashReadOpcode, FlashVendorError> {
    let is_octal_width = width == FlashAddrWidth::OctalOpi32Bit;
    let is_octal_bus = matches!(
        bus_mode,
        FlashReadBusMode::OctalOpiStr | FlashReadBusMode::OctalOpiDtr
    );
    ensure(
        !is_octal_width || is_octal_bus,
        FlashVendorError::UnsupportedBusMode,
    )?;
    ensure(
        is_octal_width || !is_octal_bus,
        FlashVendorError::UnsupportedBusMode,
    )?;
    match (width, bus_mode) {
        (FlashAddrWidth::Addr24Bit, FlashReadBusMode::Standard) => {
            Ok(FlashReadOpcode::Spi8Bit(CMD_READ_3B))
        }
        (FlashAddrWidth::Addr24Bit, FlashReadBusMode::FastRead) => {
            Ok(FlashReadOpcode::Spi8Bit(CMD_FAST_READ_3B))
        }
        (FlashAddrWidth::Addr24Bit, FlashReadBusMode::QuadIo) => {
            Ok(FlashReadOpcode::Spi8Bit(CMD_QIO_3B))
        }
        (FlashAddrWidth::Addr32Bit, FlashReadBusMode::Standard) => {
            Ok(FlashReadOpcode::Spi8Bit(CMD_READ_4B))
        }
        (FlashAddrWidth::Addr32Bit, FlashReadBusMode::FastRead) => {
            Ok(FlashReadOpcode::Spi8Bit(CMD_FAST_READ_4B))
        }
        (FlashAddrWidth::Addr32Bit, FlashReadBusMode::QuadIo) => {
            Ok(FlashReadOpcode::Spi8Bit(CMD_QIO_4B))
        }
        (FlashAddrWidth::OctalOpi32Bit, FlashReadBusMode::OctalOpiStr) => {
            Ok(FlashReadOpcode::Opi16Bit {
                opcode: CMD_OCTAL_OPI_STR_READ,
                extension: !CMD_OCTAL_OPI_STR_READ,
            })
        }
        (FlashAddrWidth::OctalOpi32Bit, FlashReadBusMode::OctalOpiDtr) => {
            Ok(FlashReadOpcode::Opi16Bit {
                opcode: CMD_OCTAL_OPI_DTR_READ,
                extension: !CMD_OCTAL_OPI_DTR_READ,
            })
        }
        _ => Err(FlashVendorError::UnsupportedBusMode),
    }
}

/// Executes XMC (`XM25QHxxC`) SDPD wakeup (`0xAB`) and verifies status
/// register 1 is readable and idle.
///
/// # Errors
/// Returns `FlashVendorError::XmcStartupFailed` if wakeup or status check
/// fails.
pub fn xmc_startup_flow<K: ClockMmio>(
    clk: &mut K,
    mut delay_us: impl FnMut(u32),
) -> Result<(), FlashVendorError> {
    let wake_ok = spi1_user_cmd_mmio(clk, CMD_RELEASE_DPD, 0, 0, 0, VENDOR_SPI_POLLS).is_ok();
    ensure(wake_ok, FlashVendorError::XmcStartupFailed)?;
    delay_us(30);
    let sr1 = spi1_read_status_reg_mmio(clk, CMD_RDSR1, VENDOR_SPI_POLLS)
        .map_err(|_| FlashVendorError::XmcStartupFailed)?;
    ensure(sr1 != 0xFF, FlashVendorError::XmcStartupFailed)?;
    ensure((sr1 & 0x01) == 0, FlashVendorError::XmcStartupFailed)?;
    Ok(())
}

/// Sends `CMD_ENTER_4B` (`0xB7`) to switch SPI flash into 4-byte addressing
/// mode.
///
/// # Errors
/// Returns [`FlashVendorError::SpiTimeout`] if SPI1 times out.
pub fn enter_4byte_addr_mode<K: ClockMmio>(clk: &mut K) -> Result<(), FlashVendorError> {
    let cmd_ok = spi1_user_cmd_mmio(clk, CMD_ENTER_4B, 0, 0, 0, VENDOR_SPI_POLLS).is_ok();
    ensure(cmd_ok, FlashVendorError::SpiTimeout)?;
    let sr1 = spi1_read_status_reg_mmio(clk, CMD_RDSR1, VENDOR_SPI_POLLS)
        .map_err(|_| FlashVendorError::SpiTimeout)?;
    ensure(sr1 != 0xFF, FlashVendorError::SpiTimeout)?;
    Ok(())
}

/// Sends `CMD_EXIT_4B` (`0xE9`) to return SPI flash to 3-byte addressing mode.
///
/// # Errors
/// Returns [`FlashVendorError::SpiTimeout`] if SPI1 times out.
pub fn exit_4byte_addr_mode<K: ClockMmio>(clk: &mut K) -> Result<(), FlashVendorError> {
    let cmd_ok = spi1_user_cmd_mmio(clk, CMD_EXIT_4B, 0, 0, 0, VENDOR_SPI_POLLS).is_ok();
    ensure(cmd_ok, FlashVendorError::SpiTimeout)?;
    let sr1 = spi1_read_status_reg_mmio(clk, CMD_RDSR1, VENDOR_SPI_POLLS)
        .map_err(|_| FlashVendorError::SpiTimeout)?;
    ensure(sr1 != 0xFF, FlashVendorError::SpiTimeout)?;
    Ok(())
}

#[inline(never)]
fn wait_spi1_vendor_idle<K: ClockMmio>(clk: &K) -> Result<(), FlashVendorError> {
    let mut idle = false;
    for _ in 0..VENDOR_SPI_POLLS {
        let cmd_busy = (clk.read_u32(ClockReadReg::Spi1Cmd) & SPI_CMD_ACTIVE_MASK) != 0;
        let fsm_busy = (clk.read_u32(ClockReadReg::Spi1Ext2) & SPI_EXT2_ST_MASK) != 0;
        if !cmd_busy && !fsm_busy {
            idle = true;
            break;
        }
    }
    ensure(idle, FlashVendorError::SpiTimeout)?;
    ensure(
        (clk.read_u32(ClockReadReg::Spi1Cmd) & SPI_CMD_ACTIVE_MASK) == 0,
        FlashVendorError::SpiTimeout,
    )?;
    Ok(())
}

#[inline(never)]
fn spi1_read_sfdp_u32<K: ClockMmio>(clk: &mut K, sfdp_addr: u32) -> Result<u32, FlashVendorError> {
    const SAVE_REGS: [(ClockReadReg, ClockWriteReg); 6] = [
        (ClockReadReg::Spi1Ctrl, ClockWriteReg::Spi1Ctrl),
        (ClockReadReg::Spi1User, ClockWriteReg::Spi1User),
        (ClockReadReg::Spi1User1, ClockWriteReg::Spi1User1),
        (ClockReadReg::Spi1User2, ClockWriteReg::Spi1User2),
        (ClockReadReg::Spi1MosiDlen, ClockWriteReg::Spi1MosiDlen),
        (ClockReadReg::Spi1MisoDlen, ClockWriteReg::Spi1MisoDlen),
    ];
    ensure(sfdp_addr <= 0x00FF_FFFF, FlashVendorError::InvalidSfdp)?;
    ensure(
        sfdp_addr.trailing_zeros() >= 2,
        FlashVendorError::InvalidSfdp,
    )?;
    wait_spi1_vendor_idle(clk)?;

    let mut saved = [0u32; 6];
    for (slot, &(rreg, _)) in saved.iter_mut().zip(SAVE_REGS.iter()) {
        *slot = clk.read_u32(rreg);
    }

    // 24-bit SFDP address shifted out MSB-first in low 3 bytes of W0, followed
    // by 8 dummy cycles and 32-bit MISO readback.
    let addr_be24 = sfdp_addr.swap_bytes() >> 8;
    let user_val = SPI_USR_COMMAND_BIT | SPI_USR_MOSI_BIT | SPI_USR_DUMMY | SPI_USR_MISO_BIT;

    let ctrl_clear_mask = SPI_FREAD_DUAL | SPI_FREAD_QUAD | SPI_FREAD_DIO | SPI_FREAD_QIO;
    clk.write_u32(ClockWriteReg::Spi1Ctrl, saved[0] & !ctrl_clear_mask);
    clk.write_u32(ClockWriteReg::Spi1User, user_val);
    clk.write_u32(ClockWriteReg::Spi1User1, 7);
    clk.write_u32(ClockWriteReg::Spi1User2, (7 << 28) | u32::from(CMD_RDSFDP));
    clk.write_u32(ClockWriteReg::Spi1MosiDlen, 23);
    clk.write_u32(ClockWriteReg::Spi1MisoDlen, 31);
    clk.write_u32(ClockWriteReg::Spi1W0, addr_be24);
    clk.write_u32(ClockWriteReg::Spi1Cmd, SPI_USR_BIT);

    wait_spi1_vendor_idle(clk)?;
    let rx = clk.read_u32(ClockReadReg::Spi1W0);
    for (&val, &(_, wreg)) in saved.iter().zip(SAVE_REGS.iter()) {
        clk.write_u32(wreg, val);
    }
    Ok(rx)
}

/// Decodes JEDEC SFDP BFPT DWORD 2 flash density into total bytes (`u64`),
/// supporting both `< 2 Gbit` (`(raw + 1) / 8`) and `>= 2 Gbit` (`2^(N - 3)`)
/// encodings.
///
/// # Errors
/// Returns [`FlashVendorError::UnsupportedCapacity`] if `dword2` is zero,
/// malformed, or has an out-of-range exponent.
pub fn decode_sfdp_density_u64(dword2: u32) -> Result<u64, FlashVendorError> {
    ensure(dword2 != 0, FlashVendorError::UnsupportedCapacity)?;
    ensure(dword2 != u32::MAX, FlashVendorError::UnsupportedCapacity)?;
    if (dword2 & 0x8000_0000) != 0 {
        let bit_exp = dword2 & 0x7FFF_FFFF;
        ensure(
            (31..=63).contains(&bit_exp),
            FlashVendorError::UnsupportedCapacity,
        )?;
        Ok(1u64 << (bit_exp - 3))
    } else {
        let bits = u64::from(dword2) + 1;
        ensure(
            bits.trailing_zeros() >= 3,
            FlashVendorError::UnsupportedCapacity,
        )?;
        Ok(bits >> 3)
    }
}

fn decode_sfdp_addr_bytes(bfpt_dword1: u32) -> Result<SfdpAddrBytes, FlashVendorError> {
    let field = (bfpt_dword1 >> 17) & 0x3;
    ensure(field <= 2, FlashVendorError::InvalidSfdp)?;
    ensure(bfpt_dword1 != 0, FlashVendorError::InvalidSfdp)?;
    match field {
        0 => Ok(SfdpAddrBytes::ThreeByteOnly),
        1 => Ok(SfdpAddrBytes::ThreeOrFourByte),
        _ => Ok(SfdpAddrBytes::FourByteOnly),
    }
}

/// Reads and validates JEDEC SFDP (`0x5A`) headers and Basic Flash Parameter
/// Table (BFPT) DWORD 1 and DWORD 2.
///
/// # Errors
/// Returns [`FlashVendorError::InvalidSfdp`],
/// [`FlashVendorError::UnsupportedCapacity`], or [`FlashVendorError::SpiTimeout`]
/// if SFDP is absent, malformed, or outside `1 MiB..=128 MiB`.
pub fn read_sfdp_params<K: ClockMmio>(clk: &mut K) -> Result<SfdpParams, FlashVendorError> {
    let sig = spi1_read_sfdp_u32(clk, 0x00)?;
    ensure(sig == SFDP_SIGNATURE, FlashVendorError::InvalidSfdp)?;

    let hdr_info = spi1_read_sfdp_u32(clk, 0x04)?;
    let minor_rev = (hdr_info & 0xFF) as u8;
    let major_rev = ((hdr_info >> 8) & 0xFF) as u8;
    let nph = ((hdr_info >> 16) & 0xFF) as u8;
    let access_proto = ((hdr_info >> 24) & 0xFF) as u8;
    ensure(major_rev == 1, FlashVendorError::InvalidSfdp)?;
    ensure(
        usize::from(nph) < MAX_SFDP_HEADERS,
        FlashVendorError::InvalidSfdp,
    )?;

    let mut bfpt_ptr: Option<u32> = None;
    let mut supports_octal_opi = matches!(access_proto, 0xFC..=0xFE);
    let mut headers_scanned = 0usize;
    for idx in 0..MAX_SFDP_HEADERS {
        if idx > usize::from(nph) {
            break;
        }
        headers_scanned += 1;
        let idx_u32 = u32::try_from(idx).map_err(|_| FlashVendorError::InvalidSfdp)?;
        let ph_addr = 0x08u32 + idx_u32 * 8;
        let ph0 = spi1_read_sfdp_u32(clk, ph_addr)?;
        let ph1 = spi1_read_sfdp_u32(clk, ph_addr + 4)?;
        let id_low = (ph0 & 0xFF) as u8;
        let tbl_major = ((ph0 >> 16) & 0xFF) as u8;
        let tbl_dwords = ((ph0 >> 24) & 0xFF) as u8;
        let id_high = ((ph1 >> 24) & 0xFF) as u8;
        if id_low == 0x00 && id_high == 0xFF && tbl_major == 1 && tbl_dwords >= 9 {
            bfpt_ptr = Some(ph1 & 0x00FF_FFFF);
        }
        if id_low == 0x05 && id_high == 0xFF {
            supports_octal_opi = true;
        }
    }
    ensure(
        headers_scanned == usize::from(nph) + 1,
        FlashVendorError::InvalidSfdp,
    )?;

    let ptr = bfpt_ptr.ok_or(FlashVendorError::InvalidSfdp)?;
    let min_bfpt_ptr = 0x08u32 + (u32::from(nph) + 1) * 8;
    ensure(
        ptr >= min_bfpt_ptr && ptr <= 0x00FF_FFF8,
        FlashVendorError::InvalidSfdp,
    )?;
    let bfpt_dw1 = spi1_read_sfdp_u32(clk, ptr)?;
    let bfpt_dw2 = spi1_read_sfdp_u32(clk, ptr + 4)?;
    let addr_bytes = decode_sfdp_addr_bytes(bfpt_dw1)?;
    ensure(
        (bfpt_dw2 & 0x8000_0000) == 0 && (bfpt_dw2 & 0x7) == 0x7,
        FlashVendorError::UnsupportedCapacity,
    )?;
    let density_bytes = (bfpt_dw2 >> 3) + 1;
    ensure(
        (MIN_FLASH_BYTES..=MAX_FLASH_BYTES).contains(&density_bytes),
        FlashVendorError::UnsupportedCapacity,
    )?;
    ensure(
        density_bytes.is_power_of_two(),
        FlashVendorError::UnsupportedCapacity,
    )?;
    Ok(SfdpParams {
        major_rev,
        minor_rev,
        density_bytes,
        addr_bytes,
        supports_octal_opi,
    })
}

/// Decodes flash capacity exponent (`0x14..=0x1B`) into `(bytes, width)`.
fn decode_capacity_exp(cap_exp: u8) -> Result<(u32, FlashAddrWidth), FlashVendorError> {
    ensure(cap_exp >= 0x14, FlashVendorError::UnsupportedCapacity)?;
    ensure(cap_exp <= 0x1B, FlashVendorError::UnsupportedCapacity)?;
    let bytes = 1u32 << cap_exp;
    ensure(
        bytes >= MIN_FLASH_BYTES,
        FlashVendorError::UnsupportedCapacity,
    )?;
    let width = if cap_exp >= 0x19 {
        FlashAddrWidth::Addr32Bit
    } else {
        FlashAddrWidth::Addr24Bit
    };
    Ok((bytes, width))
}

/// Resolves [`FlashAddrWidth`] from `soc`, `rdid`, capacity, and optional SFDP
/// parameters, enabling [`FlashAddrWidth::OctalOpi32Bit`] on `ESP32-S3` /
/// `ESP32-P4` when Octal OPI flash is detected.
///
/// # Errors
/// Returns [`FlashVendorError::UnsupportedCapacity`] if `capacity_bytes` is
/// outside `1 MiB..=128 MiB`.
#[inline]
pub fn select_addr_width_for_soc(
    soc: &SocProfile,
    rdid: u32,
    capacity_bytes: u32,
    sfdp: Option<&SfdpParams>,
) -> Result<FlashAddrWidth, FlashVendorError> {
    ensure(
        capacity_bytes >= MIN_FLASH_BYTES,
        FlashVendorError::UnsupportedCapacity,
    )?;
    ensure(
        capacity_bytes <= MAX_FLASH_BYTES,
        FlashVendorError::UnsupportedCapacity,
    )?;
    let soc_supports_octal = matches!(soc.family, SocFamily::Esp32S3 | SocFamily::Esp32P4);
    if soc_supports_octal
        && (is_octal_opi_jedec(rdid) || sfdp.is_some_and(|params| params.supports_octal_opi))
    {
        return Ok(FlashAddrWidth::OctalOpi32Bit);
    }
    let sfdp_4b_only = sfdp.is_some_and(|params| params.addr_bytes == SfdpAddrBytes::FourByteOnly);
    if capacity_bytes > MAX_24BIT_FLASH_BYTES || sfdp_4b_only {
        Ok(FlashAddrWidth::Addr32Bit)
    } else {
        Ok(FlashAddrWidth::Addr24Bit)
    }
}

#[inline]
fn resolve_capacity_and_width<K: ClockMmio>(
    clk: &mut K,
    rdid: u32,
    header_size_nibble: u8,
    soc: Option<&SocProfile>,
) -> Result<(u32, FlashAddrWidth, bool), FlashVendorError> {
    ensure(rdid != 0, FlashVendorError::InvalidRdid)?;
    ensure(rdid != 0x00FF_FFFF, FlashVendorError::InvalidRdid)?;
    let cap_byte = (rdid & 0xFF) as u8;
    let soc_supports_4byte =
        soc.is_none_or(|profile| profile.max_xip_flash_bytes > MAX_24BIT_FLASH_BYTES);
    let soc_supports_octal =
        soc.is_none_or(|profile| matches!(profile.family, SocFamily::Esp32S3 | SocFamily::Esp32P4));
    let need_sfdp =
        soc_supports_4byte && (soc_supports_octal || !(0x14..=0x18).contains(&cap_byte));
    let sfdp_ok = if need_sfdp {
        read_sfdp_params(clk).ok()
    } else {
        None
    };
    let bytes = if let Some(params) = sfdp_ok {
        params.density_bytes
    } else {
        let exp = if (0x14..=0x1B).contains(&cap_byte) {
            cap_byte
        } else {
            ensure(
                header_size_nibble <= 7,
                FlashVendorError::UnsupportedCapacity,
            )?;
            0x14 + header_size_nibble
        };
        decode_capacity_exp(exp)?.0
    };
    let width = if let Some(profile) = soc {
        select_addr_width_for_soc(profile, rdid, bytes, sfdp_ok.as_ref())?
    } else if is_octal_opi_jedec(rdid) || sfdp_ok.is_some_and(|params| params.supports_octal_opi) {
        FlashAddrWidth::OctalOpi32Bit
    } else if bytes > MAX_24BIT_FLASH_BYTES
        || sfdp_ok.is_some_and(|params| params.addr_bytes == SfdpAddrBytes::FourByteOnly)
    {
        FlashAddrWidth::Addr32Bit
    } else {
        FlashAddrWidth::Addr24Bit
    };
    Ok((bytes, width, sfdp_ok.is_some()))
}

/// Detects flash capacity in `1 MiB..=128 MiB` from JEDEC SFDP (`0x5A`) and
/// RDID with header fallback, entering 4-byte addressing when `> 16 MiB` or
/// Octal OPI.
///
/// # Errors
/// Returns `FlashVendorError` if SPI1 times out, RDID is invalid, or capacity
/// falls outside `1 MiB..=128 MiB`.
pub fn detect_flash_capacity_bytes<K: ClockMmio>(
    clk: &mut K,
    header_size_nibble: u8,
) -> Result<(u32, FlashAddrWidth), FlashVendorError> {
    let rdid =
        spi1_read_rdid_mmio(clk, VENDOR_SPI_POLLS).map_err(|_| FlashVendorError::InvalidRdid)?;
    let (bytes, width, _) = resolve_capacity_and_width(clk, rdid, header_size_nibble, None)?;
    ensure(
        bytes >= MIN_FLASH_BYTES,
        FlashVendorError::UnsupportedCapacity,
    )?;
    ensure(
        bytes <= MAX_FLASH_BYTES,
        FlashVendorError::UnsupportedCapacity,
    )?;
    if width != FlashAddrWidth::Addr24Bit {
        enter_4byte_addr_mode(clk)?;
    }
    Ok((bytes, width))
}

/// Configures a custom `WP` GPIO pin when `SPI0` is in `QIO` or `QOUT` mode.
pub fn configure_qio_wp_pin<G: GpioMmio, K: ClockMmio>(gpio: &mut G, clk: &K, header_wp_pin: u8) {
    let spi0_ctrl = clk.read_u32(ClockReadReg::Spi0Ctrl);
    let quad_active = (spi0_ctrl & (SPI_FREAD_QIO | SPI_FREAD_QUAD)) != 0;
    if quad_active && header_wp_pin <= 39 {
        gpio.configure_spi_wp_pin(header_wp_pin);
    }
}

/// Orchestrates vendor flash startup (XMC SDPD wakeup), SFDP (`0x5A`) / RDID
/// capacity and 4-byte / Octal OPI addressing setup, and custom QIO `WP` pin
/// routing.
///
/// # Errors
/// Returns [`FlashVendorError`] if RDID, XMC startup, capacity detection, or
/// 4-byte mode entry fails.
#[inline]
pub fn init_flash_vendor_and_addressing<G: GpioMmio, K: ClockMmio>(
    gpio: &mut G,
    clk: &mut K,
    soc: &SocProfile,
    header_size_nibble: u8,
    header_wp_pin: u8,
    delay_us: impl FnMut(u32),
) -> Result<FlashVendorInitSummary, FlashVendorError> {
    ensure(
        soc.max_xip_flash_bytes > 0,
        FlashVendorError::UnsupportedCapacity,
    )?;
    ensure(
        header_size_nibble <= 0x0F,
        FlashVendorError::UnsupportedCapacity,
    )?;
    let rdid =
        spi1_read_rdid_mmio(clk, VENDOR_SPI_POLLS).map_err(|_| FlashVendorError::InvalidRdid)?;
    let mfg_id = ((rdid >> 16) & 0xFF) as u8;
    let chip_id = (rdid & 0xFFFF) as u16;
    let xmc_wakeup_applied = is_xmc_chip_strict(mfg_id, chip_id, None);
    if xmc_wakeup_applied {
        xmc_startup_flow(clk, delay_us)?;
    }
    let (capacity_bytes, addr_width, sfdp_verified) =
        resolve_capacity_and_width(clk, rdid, header_size_nibble, Some(soc))?;
    if soc.max_xip_flash_bytes > MAX_24BIT_FLASH_BYTES && addr_width != FlashAddrWidth::Addr24Bit {
        enter_4byte_addr_mode(clk)?;
    }
    configure_qio_wp_pin(gpio, clk, header_wp_pin);
    Ok(FlashVendorInitSummary {
        rdid,
        capacity_bytes,
        addr_width,
        xmc_wakeup_applied,
        sfdp_verified,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock_spi_psram::{SPI1_CMD_REG, SPI1_EXT2_REG, SPI1_W0_REG};
    use crate::gpio16::{Gpio16ReadReg, Gpio16WriteReg};
    use crate::soc::{ESP32P4_PROFILE, ESP32S3_PROFILE, ESP32_PROFILE};
    use core::cell::Cell;

    struct VendorFlashMock {
        rdid_le: u32,
        sr1: u8,
        fail_wake: bool,
        last_cmd: Cell<u8>,
        last_w0_tx: Cell<u32>,
        en4b_sent: Cell<bool>,
        ex4b_sent: Cell<bool>,
        sfdp_table: [u32; 32],
        spi0_ctrl: u32,
        spi1_ctrl: u32,
        spi1_user: u32,
        spi1_user1: u32,
        spi1_user2: u32,
        spi1_mosi_dlen: u32,
        spi1_miso_dlen: u32,
        spi1_cmd_issued: Cell<bool>,
        spi1_ctrl_at_cmd: Cell<u32>,
        stuck_busy_after_cmd: bool,
    }

    impl VendorFlashMock {
        fn new(rdid_le: u32, sr1: u8) -> Self {
            Self {
                rdid_le,
                sr1,
                fail_wake: false,
                last_cmd: Cell::new(0),
                last_w0_tx: Cell::new(0),
                en4b_sent: Cell::new(false),
                ex4b_sent: Cell::new(false),
                sfdp_table: [0u32; 32],
                spi0_ctrl: 0,
                spi1_ctrl: 0,
                spi1_user: 0,
                spi1_user1: 0,
                spi1_user2: 0,
                spi1_mosi_dlen: 0,
                spi1_miso_dlen: 0,
                spi1_cmd_issued: Cell::new(false),
                spi1_ctrl_at_cmd: Cell::new(0),
                stuck_busy_after_cmd: false,
            }
        }

        fn install_sfdp(&mut self, bfpt_dw1: u32, bfpt_dw2: u32, octal_xspi_hdr: bool) {
            self.sfdp_table[0] = SFDP_SIGNATURE;
            // Major=1, Minor=6, NPH=0 or 1 (xSPI Profile 1.0), Access=0xFF.
            let nph = if octal_xspi_hdr { 1u32 } else { 0u32 };
            self.sfdp_table[1] = 0xFF00_0106 | (nph << 16);
            // Header 0: BFPT (id=0x00, rev 1.6, 16 dwords) at ptr=0x30.
            self.sfdp_table[2] = (16u32 << 24) | (1u32 << 16) | (6u32 << 8);
            self.sfdp_table[3] = (0xFFu32 << 24) | 0x30;
            if octal_xspi_hdr {
                // Parameter Header 1: xSPI Profile 1.0 (id_lsb=0x05, id_msb=0xFF).
                self.sfdp_table[4] = (5u32 << 24) | (1u32 << 16) | 0x05;
                self.sfdp_table[5] = (0xFFu32 << 24) | 0x70;
            }
            // BFPT at byte offset 0x30 (word index 12).
            self.sfdp_table[12] = bfpt_dw1;
            self.sfdp_table[13] = bfpt_dw2;
        }
    }

    impl ClockMmio for VendorFlashMock {
        fn read_u32(&self, reg: ClockReadReg) -> u32 {
            match reg.addr() {
                SPI1_CMD_REG => {
                    if self.stuck_busy_after_cmd && self.spi1_cmd_issued.get() {
                        SPI_CMD_ACTIVE_MASK
                    } else {
                        0
                    }
                }
                SPI1_EXT2_REG => {
                    if self.stuck_busy_after_cmd && self.spi1_cmd_issued.get() {
                        SPI_EXT2_ST_MASK
                    } else {
                        0
                    }
                }
                SPI1_W0_REG => match self.last_cmd.get() {
                    0x9F => self.rdid_le,
                    0x05 => u32::from(self.sr1),
                    CMD_RDSFDP => {
                        let raw = self.last_w0_tx.get();
                        let sfdp_addr =
                            ((raw & 0xFF) << 16) | (raw & 0xFF00) | ((raw >> 16) & 0xFF);
                        let word_idx = (sfdp_addr / 4) as usize;
                        self.sfdp_table.get(word_idx).copied().unwrap_or(0)
                    }
                    _ => 0,
                },
                addr if addr == ClockReadReg::Spi0Ctrl.addr() => self.spi0_ctrl,
                addr if addr == ClockReadReg::Spi1Ctrl.addr() => self.spi1_ctrl,
                addr if addr == ClockReadReg::Spi1User.addr() => self.spi1_user,
                addr if addr == ClockReadReg::Spi1User1.addr() => self.spi1_user1,
                addr if addr == ClockReadReg::Spi1User2.addr() => self.spi1_user2,
                addr if addr == ClockReadReg::Spi1MosiDlen.addr() => self.spi1_mosi_dlen,
                addr if addr == ClockReadReg::Spi1MisoDlen.addr() => self.spi1_miso_dlen,
                _ => 0,
            }
        }

        fn write_u32(&mut self, reg: ClockWriteReg, val: u32) {
            if reg == ClockWriteReg::Spi1User2 {
                let cmd = (val & 0xFF) as u8;
                self.last_cmd.set(cmd);
                if cmd == CMD_ENTER_4B {
                    self.en4b_sent.set(true);
                }
                if cmd == CMD_EXIT_4B {
                    self.ex4b_sent.set(true);
                }
                if cmd == CMD_RELEASE_DPD && self.fail_wake {
                    self.sr1 = 0xFF;
                }
            } else if reg == ClockWriteReg::Spi1W0 {
                self.last_w0_tx.set(val);
            } else if reg == ClockWriteReg::Spi1Ctrl {
                self.spi1_ctrl = val;
            } else if reg == ClockWriteReg::Spi1User {
                self.spi1_user = val;
            } else if reg == ClockWriteReg::Spi1User1 {
                self.spi1_user1 = val;
            } else if reg == ClockWriteReg::Spi1MosiDlen {
                self.spi1_mosi_dlen = val;
            } else if reg == ClockWriteReg::Spi1MisoDlen {
                self.spi1_miso_dlen = val;
            } else if reg == ClockWriteReg::Spi1Cmd {
                self.spi1_cmd_issued.set(true);
                self.spi1_ctrl_at_cmd.set(self.spi1_ctrl);
            }
        }
    }

    struct MockWpGpio {
        wp_pin: Option<u8>,
    }

    impl GpioMmio for MockWpGpio {
        fn read_u32(&self, _reg: Gpio16ReadReg) -> u32 {
            0
        }
        fn write_u32(&mut self, _reg: Gpio16WriteReg, _val: u32) {}
        fn set_gpio16_out_high(&mut self) {}
        fn set_gpio16_output_enable(&mut self) {}
        fn configure_spi_wp_pin(&mut self, pin: u8) {
            self.wp_pin = Some(pin);
        }
    }

    #[test]
    fn test_is_xmc_chip_strict() {
        assert!(is_xmc_chip_strict(0x20, 0x4016, Some(0x20)));
        assert!(is_xmc_chip_strict(0x20, 0x4017, None));
        assert!(is_xmc_chip_strict(0x20, 0x4018, Some(0x20)));
        assert!(!is_xmc_chip_strict(0x20, 0x4016, Some(0xEF)));
        assert!(!is_xmc_chip_strict(0xEF, 0x4016, Some(0x20)));
        assert!(!is_xmc_chip_strict(0x20, 0x2016, None));
    }

    #[test]
    fn test_xmc_startup_flow_success_and_sdpd_failure() {
        let mut ok_mock = VendorFlashMock::new(0x0016_4020, 0x00);
        let mut delay = 0u32;
        assert_eq!(xmc_startup_flow(&mut ok_mock, |us| delay += us), Ok(()));
        assert_eq!(delay, 30);

        let mut bad_mock = VendorFlashMock::new(0x0016_4020, 0x00);
        bad_mock.fail_wake = true;
        assert_eq!(
            xmc_startup_flow(&mut bad_mock, |_| {}),
            Err(FlashVendorError::XmcStartupFailed)
        );
    }

    #[test]
    fn test_detect_flash_capacity_1m_to_128m_and_fallback() {
        let mut m1 = VendorFlashMock::new(0x0014_40EF, 0);
        assert_eq!(
            detect_flash_capacity_bytes(&mut m1, 0),
            Ok((1 << 20, FlashAddrWidth::Addr24Bit))
        );
        let mut m2 = VendorFlashMock::new(0x0015_40EF, 0);
        assert_eq!(
            detect_flash_capacity_bytes(&mut m2, 1),
            Ok((2 << 20, FlashAddrWidth::Addr24Bit))
        );
        let mut m32 = VendorFlashMock::new(0x0019_40EF, 0);
        assert_eq!(
            detect_flash_capacity_bytes(&mut m32, 4),
            Ok((32 << 20, FlashAddrWidth::Addr32Bit))
        );
        assert!(m32.en4b_sent.get());
        let mut m64 = VendorFlashMock::new(0x001A_40EF, 0);
        assert_eq!(
            detect_flash_capacity_bytes(&mut m64, 5),
            Ok((64 << 20, FlashAddrWidth::Addr32Bit))
        );
        let mut m128 = VendorFlashMock::new(0x001B_40EF, 0);
        assert_eq!(
            detect_flash_capacity_bytes(&mut m128, 7),
            Ok((128 << 20, FlashAddrWidth::Addr32Bit))
        );
        assert!(m128.en4b_sent.get());

        // Non-standard RDID capacity byte falls back to header_size_nibble.
        let mut fallback = VendorFlashMock::new(0x00FF_40EF, 0);
        assert_eq!(
            detect_flash_capacity_bytes(&mut fallback, 3),
            Ok((8 << 20, FlashAddrWidth::Addr24Bit))
        );
    }

    #[test]
    fn test_sfdp_parsing_1m_to_128m_and_ge_2gbit_formula() {
        // 1 MiB (< 2 Gbit formula: (0x007F_FFFF + 1) / 8 = 1 MiB), 3-byte only.
        let mut m1 = VendorFlashMock::new(0x00FF_40EF, 0);
        m1.install_sfdp(0xE520_F1FF & !(0x3 << 17), 0x007F_FFFF, false);
        let p1 = read_sfdp_params(&mut m1).unwrap();
        assert_eq!(p1.density_bytes, 1 << 20);
        assert_eq!(p1.addr_bytes, SfdpAddrBytes::ThreeByteOnly);
        assert!(!p1.supports_octal_opi);

        // 128 MiB (1 Gbit = 0x3FFF_FFFF), 3-or-4-byte addressing (bits [18:17] = 0b01).
        let mut m128 = VendorFlashMock::new(0x00FF_40EF, 0);
        m128.install_sfdp((1 << 17) | 0xE5, 0x3FFF_FFFF, false);
        let p128 = read_sfdp_params(&mut m128).unwrap();
        assert_eq!(p128.density_bytes, 128 << 20);
        assert_eq!(p128.addr_bytes, SfdpAddrBytes::ThreeOrFourByte);
        assert_eq!(
            detect_flash_capacity_bytes(&mut m128, 0),
            Ok((128 << 20, FlashAddrWidth::Addr32Bit))
        );
        assert!(m128.en4b_sent.get());

        // >= 2 Gbit encoding (bit 31 set, N = 31 => 2^28 = 256 MiB; N = 32 => 512 MiB).
        assert_eq!(decode_sfdp_density_u64(0x8000_001F), Ok(256 << 20));
        assert_eq!(decode_sfdp_density_u64(0x8000_0020), Ok(512 << 20));
        let mut m256 = VendorFlashMock::new(0x00FF_40EF, 0);
        m256.install_sfdp((2 << 17) | 0xE5, 0x8000_001F, false);
        assert_eq!(
            read_sfdp_params(&mut m256),
            Err(FlashVendorError::UnsupportedCapacity)
        );
    }

    #[test]
    fn test_4byte_opcodes_exit_mode_and_octal_opi_detection() {
        assert_eq!(
            read_opcode_for_width(FlashAddrWidth::Addr24Bit, FlashReadBusMode::Standard),
            Ok(FlashReadOpcode::Spi8Bit(CMD_READ_3B))
        );
        assert_eq!(
            read_opcode_for_width(FlashAddrWidth::Addr24Bit, FlashReadBusMode::FastRead),
            Ok(FlashReadOpcode::Spi8Bit(CMD_FAST_READ_3B))
        );
        assert_eq!(
            read_opcode_for_width(FlashAddrWidth::Addr24Bit, FlashReadBusMode::QuadIo),
            Ok(FlashReadOpcode::Spi8Bit(0xEB))
        );
        assert_eq!(
            read_opcode_for_width(FlashAddrWidth::Addr32Bit, FlashReadBusMode::Standard),
            Ok(FlashReadOpcode::Spi8Bit(CMD_READ_4B))
        );
        assert_eq!(
            read_opcode_for_width(FlashAddrWidth::Addr32Bit, FlashReadBusMode::FastRead),
            Ok(FlashReadOpcode::Spi8Bit(CMD_FAST_READ_4B))
        );
        assert_eq!(
            read_opcode_for_width(FlashAddrWidth::Addr32Bit, FlashReadBusMode::QuadIo),
            Ok(FlashReadOpcode::Spi8Bit(CMD_QIO_4B))
        );
        assert_eq!(
            read_opcode_for_width(FlashAddrWidth::OctalOpi32Bit, FlashReadBusMode::OctalOpiStr),
            Ok(FlashReadOpcode::Opi16Bit {
                opcode: 0xEC,
                extension: 0x13,
            })
        );
        assert_eq!(
            read_opcode_for_width(FlashAddrWidth::OctalOpi32Bit, FlashReadBusMode::OctalOpiDtr),
            Ok(FlashReadOpcode::Opi16Bit {
                opcode: 0xEE,
                extension: 0x11,
            })
        );
        for invalid_bus in [
            FlashReadBusMode::Standard,
            FlashReadBusMode::FastRead,
            FlashReadBusMode::QuadIo,
        ] {
            assert_eq!(
                read_opcode_for_width(FlashAddrWidth::OctalOpi32Bit, invalid_bus),
                Err(FlashVendorError::UnsupportedBusMode)
            );
        }
        for non_opi_width in [FlashAddrWidth::Addr24Bit, FlashAddrWidth::Addr32Bit] {
            for opi_bus in [FlashReadBusMode::OctalOpiStr, FlashReadBusMode::OctalOpiDtr] {
                assert_eq!(
                    read_opcode_for_width(non_opi_width, opi_bus),
                    Err(FlashVendorError::UnsupportedBusMode)
                );
            }
        }

        // Macronix MX25UM 32 MiB Octal OPI (W0 LE: 0xC2/0x81/0x39, SFDP 32M).
        let mut octal_mock = VendorFlashMock::new(0x0039_81C2, 0);
        octal_mock.install_sfdp((1 << 17) | 0xE5, 0x0FFF_FFFF, true);
        octal_mock.spi0_ctrl = SPI_FREAD_QIO;
        let mut gpio = MockWpGpio { wp_pin: None };
        let summary = init_flash_vendor_and_addressing(
            &mut gpio,
            &mut octal_mock,
            &ESP32S3_PROFILE,
            4,
            19,
            |_| {},
        )
        .unwrap();
        assert_eq!(summary.capacity_bytes, 32 << 20);
        assert_eq!(summary.addr_width, FlashAddrWidth::OctalOpi32Bit);
        assert!(summary.sfdp_verified);
        assert!(!summary.xmc_wakeup_applied);
        assert!(octal_mock.en4b_sent.get());
        assert_eq!(gpio.wp_pin, Some(19));

        // ESP32-P4 selects OctalOpi32Bit; Gen1 ESP32 selects Addr32Bit.
        let p4_width = select_addr_width_for_soc(&ESP32P4_PROFILE, summary.rdid, 32 << 20, None);
        assert_eq!(p4_width, Ok(FlashAddrWidth::OctalOpi32Bit));
        let esp32_width = select_addr_width_for_soc(&ESP32_PROFILE, summary.rdid, 32 << 20, None);
        assert_eq!(esp32_width, Ok(FlashAddrWidth::Addr32Bit));

        // Exit 4-byte mode helper issues CMD_EXIT_4B (0xE9).
        assert_eq!(exit_4byte_addr_mode(&mut octal_mock), Ok(()));
        assert!(octal_mock.ex4b_sent.get());

        // Gen1 ESP32 (<= 16 MiB XIP) runs XMC wakeup, RDID capacity, and WP
        // routing without issuing SFDP or EN4B.
        let mut esp32_xmc = VendorFlashMock::new(0x0016_4020, 0);
        esp32_xmc.spi0_ctrl = SPI_FREAD_QIO;
        let mut esp32_gpio = MockWpGpio { wp_pin: None };
        let mut xmc_delay = 0u32;
        let esp32_summary = init_flash_vendor_and_addressing(
            &mut esp32_gpio,
            &mut esp32_xmc,
            &ESP32_PROFILE,
            2,
            21,
            |us| xmc_delay += us,
        )
        .unwrap();
        assert_eq!(esp32_summary.capacity_bytes, 4 << 20);
        assert_eq!(esp32_summary.addr_width, FlashAddrWidth::Addr24Bit);
        assert!(esp32_summary.xmc_wakeup_applied);
        assert!(!esp32_summary.sfdp_verified);
        assert!(!esp32_xmc.en4b_sent.get());
        assert_eq!(xmc_delay, 30);
        assert_eq!(esp32_gpio.wp_pin, Some(21));
    }

    #[test]
    fn test_configure_qio_wp_pin() {
        let mut gpio = MockWpGpio { wp_pin: None };
        let mut clk = VendorFlashMock::new(0x0016_40EF, 0);
        clk.spi0_ctrl = SPI_FREAD_QIO;
        configure_qio_wp_pin(&mut gpio, &clk, 21);
        assert_eq!(gpio.wp_pin, Some(21));

        let mut gpio_dio = MockWpGpio { wp_pin: None };
        clk.spi0_ctrl = 0;
        configure_qio_wp_pin(&mut gpio_dio, &clk, 21);
        assert_eq!(gpio_dio.wp_pin, None);
    }

    #[test]
    fn test_sfdp_preserves_spi1_ctrl_bits_and_skips_restore_on_timeout() {
        let preserved_bits = (1 << 21) | (1 << 19) | (1 << 18) | (1 << 13);
        let fread_bits = SPI_FREAD_DUAL | SPI_FREAD_QUAD | SPI_FREAD_DIO | SPI_FREAD_QIO;
        let initial_ctrl = preserved_bits | fread_bits;

        let mut ok_mock = VendorFlashMock::new(0x00FF_40EF, 0);
        ok_mock.install_sfdp((1 << 17) | 0xE5, 0x3FFF_FFFF, false);
        ok_mock.spi1_ctrl = initial_ctrl;

        assert_eq!(spi1_read_sfdp_u32(&mut ok_mock, 0x00), Ok(SFDP_SIGNATURE));
        assert_eq!(ok_mock.spi1_ctrl_at_cmd.get(), preserved_bits);
        assert_eq!(ok_mock.spi1_ctrl, initial_ctrl);

        let mut timeout_mock = VendorFlashMock::new(0x00FF_40EF, 0);
        timeout_mock.install_sfdp((1 << 17) | 0xE5, 0x3FFF_FFFF, false);
        timeout_mock.spi1_ctrl = initial_ctrl;
        timeout_mock.spi1_user = 0x1234_5678;
        timeout_mock.stuck_busy_after_cmd = true;

        assert_eq!(
            spi1_read_sfdp_u32(&mut timeout_mock, 0x00),
            Err(FlashVendorError::SpiTimeout)
        );
        assert_eq!(timeout_mock.spi1_ctrl, preserved_bits);
        assert_ne!(timeout_mock.spi1_user, 0x1234_5678);
    }

    #[test]
    fn test_sfdp_rejects_non_power_of_two_density_and_invalid_bfpt_ptr() {
        // Non-power-of-two density (1_048_577 bytes) is rejected.
        let mut unaligned = VendorFlashMock::new(0x00FF_40EF, 0);
        unaligned.install_sfdp((1 << 17) | 0xE5, 0x0080_0007, false);
        assert_eq!(
            read_sfdp_params(&mut unaligned),
            Err(FlashVendorError::UnsupportedCapacity)
        );

        // BFPT pointer overlapping SFDP header table (ptr = 0x08 < 0x10 for nph = 0) is rejected.
        let mut overlap = VendorFlashMock::new(0x00FF_40EF, 0);
        overlap.install_sfdp((1 << 17) | 0xE5, 0x007F_FFFF, false);
        overlap.sfdp_table[3] = (0xFFu32 << 24) | 0x08;
        assert_eq!(
            read_sfdp_params(&mut overlap),
            Err(FlashVendorError::InvalidSfdp)
        );

        // BFPT pointer without room for DWORD 2 (ptr = 0x00FF_FFFC > 0x00FF_FFF8) is rejected.
        let mut oob = VendorFlashMock::new(0x00FF_40EF, 0);
        oob.install_sfdp((1 << 17) | 0xE5, 0x007F_FFFF, false);
        oob.sfdp_table[3] = (0xFFu32 << 24) | 0x00FF_FFFC;
        assert_eq!(
            read_sfdp_params(&mut oob),
            Err(FlashVendorError::InvalidSfdp)
        );
    }
}
