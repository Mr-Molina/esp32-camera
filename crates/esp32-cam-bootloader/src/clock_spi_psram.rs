//! Clock, SPI flash, and PSRAM early hardware domain configuration.
//!
//! Enforces Invariants 70 and 72 by providing verified MMIO register
//! definitions and pure `#![no_std]` helper functions for clock ticks,
//! UART0 baud rate dividers, and Mask ROM SPI flash configuration.

// DEVIATION R5-1: 28672-byte flash limit prevents >= 2.0 ensure/fn.
// Approved by Jose Molina on 2026-12-12.

/// eFuse block 0 read data register 0 (`soc/efuse_reg.h`).
pub const EFUSE_BLK0_RDATA0_REG: u32 = 0x3FF5_A000;

/// eFuse block 0 read data register 3 (`soc/efuse_reg.h`).
pub const EFUSE_BLK0_RDATA3_REG: u32 = 0x3FF5_A00C;

/// eFuse block 0 read data register 5 (`soc/efuse_reg.h`).
pub const EFUSE_BLK0_RDATA5_REG: u32 = 0x3FF5_A014;

/// Shift of `EFUSE_RD_VOL_LEVEL_HP_INV` (`[23:22]`) in `EFUSE_BLK0_RDATA5_REG`.
pub const EFUSE_RD_VOL_LEVEL_HP_INV_SHIFT: u32 = 22;

/// Mask of `EFUSE_RD_VOL_LEVEL_HP_INV` (`[23:22]`) in `EFUSE_BLK0_RDATA5_REG`.
pub const EFUSE_RD_VOL_LEVEL_HP_INV_MASK: u32 = 0x3 << EFUSE_RD_VOL_LEVEL_HP_INV_SHIFT;

/// RTC CNTL clock configuration register (`soc/rtc_cntl_reg.h`).
pub const RTC_CNTL_CLK_CONF_REG: u32 = 0x3FF4_8070;

/// SYSCON XTAL tick configuration register (`soc/syscon_reg.h`).
pub const SYSCON_XTAL_TICK_CONF_REG: u32 = 0x3FF6_6004;

/// SYSCON PLL tick configuration register (`soc/syscon_reg.h`).
pub const SYSCON_PLL_TICK_CONF_REG: u32 = 0x3FF6_6008;

/// UART0 clock divider register (`soc/uart_reg.h`).
pub const UART0_CLKDIV_REG: u32 = 0x3FF4_0014;

/// UART0 status register (`soc/uart_reg.h`).
pub const UART0_STATUS_REG: u32 = 0x3FF4_001C;

/// Mask covering `UART_TXFIFO_CNT` (`[23:16]`) and `UART_ST_UTX_OUT`
/// (`[27:24]`) in `UART0_STATUS_REG`.
pub const UART0_TX_BUSY_MASK: u32 = 0x0FFF_0000;

/// Maximum poll iterations when draining UART0 TX before clock switches.
///
/// Draining a full 128-byte ESP32 UART0 TX FIFO at 115,200 baud (10 bits/byte)
/// requires ~11.1 ms. At 240 MHz CPU / 80 MHz APB (~50-100 ns per APB read),
/// 500,000 polls guarantees a worst-case wait exceeding 25 ms (> 15 ms margin)
/// while remaining strictly bounded.
const UART0_TX_DRAIN_MAX_POLLS: u32 = 500_000;

/// Maximum 8-bit divisor value supported by `SYSCON_*_TICK_CONF_REG[7:0]`.
pub const SYSCON_TICK_DIV_MAX: u32 = 0xFF;

/// SPI0 control register (`soc/spi_reg.h`).
pub const SPI0_CTRL_REG: u32 = 0x3FF4_3008;

/// SPI0 control register 2 (`soc/spi_reg.h`).
pub const SPI0_CTRL2_REG: u32 = 0x3FF4_3014;

/// SPI0 clock prescaler and timing register (`soc/spi_reg.h`).
pub const SPI0_CLOCK_REG: u32 = 0x3FF4_3018;

/// SPI0 user configuration register (`soc/spi_reg.h`).
pub const SPI0_USER_REG: u32 = 0x3FF4_301C;

/// SPI0 user configuration register 1 (`soc/spi_reg.h`).
pub const SPI0_USER1_REG: u32 = 0x3FF4_3020;

/// SPI1 user command register (`soc/spi_reg.h`).
pub const SPI1_CMD_REG: u32 = 0x3FF4_2000;

/// SPI1 control register (`soc/spi_reg.h`).
pub const SPI1_CTRL_REG: u32 = 0x3FF4_2008;

/// SPI1 control register 2 (`soc/spi_reg.h`).
pub const SPI1_CTRL2_REG: u32 = 0x3FF4_2014;

/// SPI1 clock prescaler and timing register (`soc/spi_reg.h`).
pub const SPI1_CLOCK_REG: u32 = 0x3FF4_2018;

/// SPI1 user configuration register 0 (`soc/spi_reg.h`).
pub const SPI1_USER_REG: u32 = 0x3FF4_201C;

/// SPI1 user configuration register 1 (`soc/spi_reg.h`).
pub const SPI1_USER1_REG: u32 = 0x3FF4_2020;

/// SPI1 user configuration register 2 (`soc/spi_reg.h`).
pub const SPI1_USER2_REG: u32 = 0x3FF4_2024;

/// SPI1 pin control register (`soc/spi_reg.h`).
pub const SPI1_PIN_REG: u32 = 0x3FF4_2034;

/// SPI1 external timing configuration register 2 (`soc/spi_reg.h`).
pub const SPI1_EXT2_REG: u32 = 0x3FF4_20F8;

/// DPORT CPU clock configuration register (`soc/dport_reg.h`).
pub const DPORT_CPU_PER_CONF_REG: u32 = 0x3FF0_003C;

/// TIMG0 RTC slow-clock calibration config 0 (`soc/timer_group_reg.h`).
pub const TIMG0_RTCCALICFG_REG: u32 = 0x3FF5_F068;

/// TIMG0 RTC slow-clock calibration result 1 (`soc/timer_group_reg.h`).
pub const TIMG0_RTCCALICFG1_REG: u32 = 0x3FF5_F06C;

/// RTC controller options 0 register (`soc/rtc_cntl_reg.h`).
pub const RTC_CNTL_OPTIONS0_REG: u32 = 0x3FF4_8000;

/// RTC controller control register (`soc/rtc_cntl_reg.h`).
pub const RTC_CNTL_REG: u32 = 0x3FF4_807C;

/// IO MUX configuration register for GPIO9 (`soc/io_mux_reg.h`).
pub const IO_MUX_GPIO9_REG: u32 = 0x3FF4_9054;

/// IO MUX configuration register for GPIO10 (`soc/io_mux_reg.h`).
pub const IO_MUX_GPIO10_REG: u32 = 0x3FF4_9058;

/// IO MUX configuration register for GPIO11 (`soc/io_mux_reg.h`).
pub const IO_MUX_GPIO11_REG: u32 = 0x3FF4_905C;

/// IO MUX configuration register for GPIO6 (`soc/io_mux_reg.h`).
pub const IO_MUX_GPIO6_REG: u32 = 0x3FF4_9060;

/// IO MUX configuration register for GPIO7 (`soc/io_mux_reg.h`).
pub const IO_MUX_GPIO7_REG: u32 = 0x3FF4_9064;

/// IO MUX configuration register for GPIO8 (`soc/io_mux_reg.h`).
pub const IO_MUX_GPIO8_REG: u32 = 0x3FF4_9068;

/// SPI1 MOSI bit length register (`soc/spi_reg.h`).
pub const SPI1_MOSI_DLEN_REG: u32 = 0x3FF4_2028;

/// SPI1 MISO bit length register (`soc/spi_reg.h`).
pub const SPI1_MISO_DLEN_REG: u32 = 0x3FF4_202C;

/// SPI1 buffer data register 0 (`soc/spi_reg.h`).
pub const SPI1_W0_REG: u32 = 0x3FF4_2080;

/// BBPLL power-down mask in `RTC_CNTL_OPTIONS0_REG`.
pub const RTC_OPTIONS0_BBPLL_PD_MASK: u32 = (1 << 18) | (1 << 10) | (1 << 8) | (1 << 6);

/// Shift offset for digital DBIAS in wake mode in `RTC_CNTL_REG`.
pub const RTC_DIG_DBIAS_WAK_SHIFT: u32 = 11;

/// Mask for digital DBIAS in wake mode in `RTC_CNTL_REG`.
pub const RTC_DIG_DBIAS_WAK_MASK: u32 = 0x7 << 11;

/// Digital voltage DBIAS setting for 1.25V operation.
pub const DIG_DBIAS_1V25: u32 = 7;

/// Shift offset for SOC clock selection in `RTC_CNTL_CLK_CONF_REG`.
pub const RTC_SOC_CLK_SEL_SHIFT: u32 = 27;

/// Mask for SOC clock selection in `RTC_CNTL_CLK_CONF_REG`.
pub const RTC_SOC_CLK_SEL_MASK: u32 = 0x3 << 27;

/// SOC clock source selection setting for XTAL in `RTC_CNTL_CLK_CONF_REG`.
pub const RTC_SOC_CLK_XTAL: u32 = 0;

/// SOC clock source selection setting for PLL in `RTC_CNTL_CLK_CONF_REG`.
pub const RTC_SOC_CLK_PLL: u32 = 1;

/// Mask for CPU period selection in `DPORT_CPU_PER_CONF_REG`.
pub const DPORT_CPUPERIOD_SEL_MASK: u32 = 0x3;

/// CPU period selection value for 80 MHz PLL operation.
pub const DPORT_CPUPERIOD_80M: u32 = 0;

/// CPU period selection value for 160 MHz PLL operation.
pub const DPORT_CPUPERIOD_160M: u32 = 1;

/// CPU period selection value for 240 MHz PLL operation.
pub const DPORT_CPUPERIOD_240M: u32 = 2;

/// eFuse `CHIP_CPU_FREQ_LOW` bit in `EFUSE_BLK0_RDATA3_REG`.
pub const EFUSE_RD_CHIP_CPU_FREQ_LOW: u32 = 1 << 12;

/// eFuse `CHIP_CPU_FREQ_RATED` bit in `EFUSE_BLK0_RDATA3_REG`.
pub const EFUSE_RD_CHIP_CPU_FREQ_RATED: u32 = 1 << 13;

/// Shift offset for MCU pin function selection in IO MUX registers.
pub const IO_MUX_MCU_SEL_SHIFT: u32 = 12;

/// Mask for MCU pin function selection in IO MUX registers.
pub const IO_MUX_MCU_SEL_MASK: u32 = 0x7 << 12;

/// Shift offset for pin drive strength selection in IO MUX registers.
pub const IO_MUX_FUN_DRV_SHIFT: u32 = 10;

/// Mask for pin drive strength selection in IO MUX registers.
pub const IO_MUX_FUN_DRV_MASK: u32 = 0x3 << 10;

/// User command execution trigger bit in `SPI1_CMD_REG`.
pub const SPI_USR_BIT: u32 = 1 << 18;

/// Mask covering all hardware-cleared command trigger bits `[31:18]` in
/// `SPI1_CMD_REG` (`soc/spi_reg.h`).
pub const SPI_CMD_ACTIVE_MASK: u32 = 0xFFFC_0000;

/// Mask covering the SPI finite-state machine status field `SPI_ST` (`[2:0]`)
/// in `SPI1_EXT2_REG` (`soc/spi_reg.h`); `0` denotes idle.
pub const SPI_EXT2_ST_MASK: u32 = 0x7;

/// Minimum supported flash capacity in bytes (`1 MiB`).
pub const MIN_FLASH_SIZE_BYTES: u32 = 1024 * 1024;

/// Maximum supported flash capacity in bytes (`128 MiB`).
pub const MAX_FLASH_SIZE_BYTES: u32 = 128 * 1024 * 1024;

/// Minimum supported JEDEC flash capacity exponent (`0x14` -> 1 MiB).
pub const JEDEC_MIN_CAP_EXP: u32 = 0x14;

/// Maximum supported JEDEC flash capacity exponent (`0x1B` -> 128 MiB).
pub const JEDEC_MAX_CAP_EXP: u32 = 0x1B;

/// Enable user command phase bit in `SPI1_USER_REG`.
pub const SPI_USR_COMMAND_BIT: u32 = 1 << 31;

/// Enable MOSI write phase bit in `SPI1_USER_REG`.
pub const SPI_USR_MOSI_BIT: u32 = 1 << 27;

/// Enable MISO read phase bit in `SPI1_USER_REG`.
pub const SPI_USR_MISO_BIT: u32 = 1 << 28;

/// Command configuration value for RDID operation in `SPI1_USER2_REG`.
pub const SPI_RDID_USER2_VAL: u32 = (7 << 28) | 0x9F;

/// Fast read mode bit in `SPI_CTRL_REG` (`soc/spi_reg.h`).
pub const SPI_FASTRD_MODE: u32 = 1 << 13;

/// Dual read mode bit in `SPI_CTRL_REG` (`soc/spi_reg.h`).
pub const SPI_FREAD_DUAL: u32 = 1 << 14;

/// Quad read mode bit in `SPI_CTRL_REG` (`soc/spi_reg.h`).
pub const SPI_FREAD_QUAD: u32 = 1 << 20;

/// Dual I/O read mode bit in `SPI_CTRL_REG` (`soc/spi_reg.h`).
pub const SPI_FREAD_DIO: u32 = 1 << 23;

/// Quad I/O read mode bit in `SPI_CTRL_REG` (`soc/spi_reg.h`).
pub const SPI_FREAD_QIO: u32 = 1 << 24;

/// CS setup timing enable bit in `SPI_USER_REG` (`soc/spi_reg.h`).
pub const SPI_CS_SETUP: u32 = 1 << 5;

/// CS hold timing enable bit in `SPI_USER_REG` (`soc/spi_reg.h`).
pub const SPI_CS_HOLD: u32 = 1 << 4;

/// Clock output edge bit in `SPI_USER_REG` (`soc/spi_reg.h`).
pub const SPI_CK_OUT_EDGE: u32 = 1 << 7;

/// User dummy phase enable bit in `SPI_USER_REG` (`soc/spi_reg.h`).
pub const SPI_USR_DUMMY: u32 = 1 << 29;

/// CS setup/hold time bitmask in `SPI_CTRL2_REG` (`soc/spi_reg.h`).
pub const SPI_SETUP_HOLD_TIME_MASK: u32 = 0x0000_00FF;

/// 1-cycle CS hold timing word in `SPI_CTRL2_REG` (`soc/spi_reg.h`).
pub const SPI_HOLD_TIME_1_CYCLE: u32 = 1 << 4;

/// Dummy cycle length bitmask in `SPI_USER1_REG` (`soc/spi_reg.h`).
pub const SPI_USR_DUMMY_CYCLELEN_MASK: u32 = 0x0000_00FF;

/// Address bit length shift offset in `SPI_USER1_REG` (`soc/spi_reg.h`).
pub const SPI_USR_ADDR_BITLEN_SHIFT: u32 = 26;

/// Address bit length bitmask in `SPI_USER1_REG` (`soc/spi_reg.h`).
pub const SPI_USR_ADDR_BITLEN_MASK: u32 = 0xFC00_0000;

/// Clock-equals-system-clock bypass bit (`SPI_CLK_EQU_SYSCLK`) in
/// `SPI{0,1}_CLOCK_REG` (`soc/spi_reg.h`).
pub const SPI_CLK_EQU_SYSCLK: u32 = 1 << 31;

/// QIO read mode address bit length for SPI0 (`esp32/rom/spi_flash.h`).
pub const SPI0_R_QIO_ADDR_BITSLEN: u32 = 31;

/// QIO read mode hardware dummy cycle length for SPI0
/// (`esp32/rom/spi_flash.h`).
pub const SPI0_R_QIO_DUMMY_CYCLELEN: u32 = 3;

/// QIO read mode address bit length for SPI1 (`esp32/rom/spi_flash.h`).
pub const SPI1_R_QIO_ADDR_BITSLEN: u32 = 31;

/// QIO read mode hardware dummy cycle length for SPI1
/// (`esp32/rom/spi_flash.h`).
pub const SPI1_R_QIO_DUMMY_CYCLELEN: u32 = 3;

/// Fast/QOUT/DOUT read mode address bit length for SPI0
/// (`esp32/rom/spi_flash.h`).
pub const SPI0_R_FAST_ADDR_BITSLEN: u32 = 23;

/// Fast/QOUT/DOUT read mode hardware dummy cycle length for SPI0
/// (`esp32/rom/spi_flash.h`).
pub const SPI0_R_FAST_DUMMY_CYCLELEN: u32 = 7;

/// Fast/QOUT/DOUT read mode address bit length for SPI1
/// (`esp32/rom/spi_flash.h`).
pub const SPI1_R_FAST_ADDR_BITSLEN: u32 = 23;

/// Fast/QOUT/DOUT read mode hardware dummy cycle length for SPI1
/// (`esp32/rom/spi_flash.h`).
pub const SPI1_R_FAST_DUMMY_CYCLELEN: u32 = 7;

/// DIO read mode address bit length for SPI0 (`esp32/rom/spi_flash.h`).
pub const SPI0_R_DIO_ADDR_BITSLEN: u32 = 27;

/// DIO read mode hardware dummy cycle length for SPI0
/// (`esp32/rom/spi_flash.h`).
pub const SPI0_R_DIO_DUMMY_CYCLELEN: u32 = 1;

/// DIO read mode address bit length for SPI1 (`esp32/rom/spi_flash.h`).
pub const SPI1_R_DIO_ADDR_BITSLEN: u32 = 27;

/// DIO read mode hardware dummy cycle length for SPI1
/// (`esp32/rom/spi_flash.h`).
pub const SPI1_R_DIO_DUMMY_CYCLELEN: u32 = 1;

/// Quad I/O (`QIO`) read mode discriminant in
/// `esp_rom_spiflash_read_mode_t` (`esp32/rom/spi_flash.h`).
pub const ESP_ROM_SPIFLASH_QIO_MODE: u32 = 0;

/// Quad Output (`QOUT`) read mode discriminant in
/// `esp_rom_spiflash_read_mode_t` (`esp32/rom/spi_flash.h`).
pub const ESP_ROM_SPIFLASH_QOUT_MODE: u32 = 1;

/// Dual I/O (`DIO`) read mode discriminant in `esp_rom_spiflash_read_mode_t`
/// (`esp32/rom/spi_flash.h`).
pub const ESP_ROM_SPIFLASH_DIO_MODE: u32 = 2;

/// Dual Output (`DOUT`) read mode discriminant in
/// `esp_rom_spiflash_read_mode_t` (`esp32/rom/spi_flash.h`).
pub const ESP_ROM_SPIFLASH_DOUT_MODE: u32 = 3;

/// Additional dummy length for 20 MHz SPI flash read (`esp32/rom/spi_flash.h`).
pub const ESP_ROM_SPIFLASH_DUMMY_LEN_PLUS_20M: u8 = 0;

/// Additional dummy length for 26.7 MHz SPI flash read
/// (`esp32/rom/spi_flash.h`).
pub const ESP_ROM_SPIFLASH_DUMMY_LEN_PLUS_26M: u8 = 0;

/// Additional dummy length for 40 MHz SPI flash read (`esp32/rom/spi_flash.h`).
pub const ESP_ROM_SPIFLASH_DUMMY_LEN_PLUS_40M: u8 = 1;

/// Additional dummy length for 80 MHz SPI flash read (`esp32/rom/spi_flash.h`).
pub const ESP_ROM_SPIFLASH_DUMMY_LEN_PLUS_80M: u8 = 2;

/// SPI NOR flash command: Write Enable (`WREN`).
pub const SPI_FLASH_CMD_WREN: u8 = 0x06;

/// SPI NOR flash command: Read Status Register 1 (`RDSR`).
pub const SPI_FLASH_CMD_RDSR: u8 = 0x05;

/// SPI NOR flash command: Write Status Register (`WRSR`).
pub const SPI_FLASH_CMD_WRSR: u8 = 0x01;

/// SPI NOR flash command: Read Status Register 2 (`RDSR2`).
pub const SPI_FLASH_CMD_RDSR2: u8 = 0x35;

/// SPI NOR flash command: Write Status Register 2 (`WRSR2`).
pub const SPI_FLASH_CMD_WRSR2: u8 = 0x31;

/// SPI NOR status register 1 Write-In-Progress bit (`WIP`).
pub const SPI_FLASH_SR_WIP_BIT: u8 = 0x01;

/// SPI NOR status register 1 Quad-Enable bit (bit 6, Macronix/ISSI).
pub const SPI_FLASH_SR1_QE_BIT: u8 = 0x40;

/// SPI NOR status register 2 Quad-Enable bit (bit 1 of SR2, Winbond/GD).
pub const SPI_FLASH_SR2_QE_BIT: u8 = 0x02;

/// Flash offset of the active `SoC` 2nd-stage bootloader `0xE9` image header.
pub const ESP_BOOTLOADER_FLASH_OFFSET: u32 = crate::soc::ACTIVE_SOC.bootloader_flash_offset;

/// Mask ROM SPI flash chip geometry and status definition
/// (`esp_rom_spiflash.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RomSpiflashChip {
    /// Low 32 bits of the flash JEDEC ID.
    pub device_id: u32,
    /// Total flash chip size in bytes.
    pub chip_size: u32,
    /// Erase block size in bytes.
    pub block_size: u32,
    /// Erase sector size in bytes.
    pub sector_size: u32,
    /// Write page size in bytes.
    pub page_size: u32,
    /// Status register read bitmask.
    pub status_mask: u32,
}

/// Typed error returned by SPI1 RDID probing and flash attachment routines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockSpiError {
    /// Caller supplied a zero poll budget.
    InvalidPollBound,
    /// SPI1 command trigger or FSM failed to report idle within the poll bound.
    SpiBusyTimeout,
    /// Decoded 24-bit JEDEC RDID failed validation.
    InvalidRdid,
    /// JEDEC capacity byte is outside the supported `1 MiB..=128 MiB` range.
    UnsupportedFlashSize,
    /// Mask ROM SPI flash helper returned a non-zero error status.
    RomSpiError,
    /// XTAL calibration did not finish within the bounded poll count.
    XtalCalibrationTimeout,
    /// Measured XTAL cycle count fell outside all supported frequency buckets.
    XtalOutOfRange,
    /// Requested CPU frequency is not supported by the target `SoC` PLL plan.
    UnsupportedCpuFreq,
}

/// Alias for clock subsystem errors.
pub type ClockError = ClockSpiError;

/// Supported external main crystal frequencies in MHz.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XtalFreqMhz {
    /// 24 MHz crystal (ESP32).
    Mhz24 = 24,
    /// 26 MHz crystal (ESP32 / ESP32-C2).
    Mhz26 = 26,
    /// 32 MHz crystal (ESP32-H2).
    Mhz32 = 32,
    /// 40 MHz crystal (standard across ESP32 family).
    Mhz40 = 40,
    /// 48 MHz crystal (ESP32-C5).
    Mhz48 = 48,
}

/// Supported ESP32 BBPLL VCO frequencies in MHz.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BbpllFreqMhz {
    /// 320 MHz BBPLL (used for 80/160 MHz CPU).
    Mhz320 = 320,
    /// 480 MHz BBPLL (used for 240 MHz CPU).
    Mhz480 = 480,
}

/// Encoded ESP32 `I2C_BBPLL` (`0x66`, host `4`) register values
/// (`periph_regs_v55.md` §4A).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Esp32BbpllConfig {
    /// `I2C_BBPLL_OC_LREF` (reg `2`): `(lref << 7) | (div10_8 << 4) | div_ref`.
    pub oc_lref: u8,
    /// `I2C_BBPLL_OC_DIV_7_0` (reg `3`): divider low byte.
    pub oc_div_7_0: u8,
    /// `I2C_BBPLL_OC_DCUR` (reg `5`): `(bw << 6) | dcur`.
    pub oc_dcur: u8,
    /// `I2C_BBPLL_ENDIV5` (reg `11`): VCO divider enable.
    pub endiv5: u8,
    /// `I2C_BBPLL_BBADC_DSMP` (reg `9`): ADC sampling configuration.
    pub bbadc_dsmp: u8,
}

/// Per-SoC CPU clock source and divider register encoding
/// (`periph_regs_v55.md` §4B).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocClockPlan {
    /// Bitmask of `SOC_CLK_SEL` field in the clock source register.
    pub clk_sel_mask: u32,
    /// Value shifted into `SOC_CLK_SEL` to select the target PLL source.
    pub clk_sel_val: u32,
    /// Bitmask of the CPU frequency / divider field.
    pub cpu_conf_mask: u32,
    /// Encoded CPU frequency / divider field value.
    pub cpu_conf_val: u32,
    /// Resulting APB frequency in MHz once switched to PLL.
    pub apb_mhz: u32,
}

/// Selects the target ESP32 BBPLL frequency (`320` or `480` MHz) for `cpu`.
///
/// # Errors
/// Returns [`ClockError::UnsupportedCpuFreq`] if `cpu` is not a valid ESP32
/// PLL CPU frequency (`80`, `160`, or `240` MHz).
pub const fn bbpll_freq_for_cpu(cpu: CpuFreqMhz) -> Result<BbpllFreqMhz, ClockError> {
    match cpu {
        CpuFreqMhz::Mhz80 | CpuFreqMhz::Mhz160 => Ok(BbpllFreqMhz::Mhz320),
        CpuFreqMhz::Mhz240 => Ok(BbpllFreqMhz::Mhz480),
        CpuFreqMhz::Mhz48
        | CpuFreqMhz::Mhz64
        | CpuFreqMhz::Mhz90
        | CpuFreqMhz::Mhz96
        | CpuFreqMhz::Mhz120
        | CpuFreqMhz::Mhz360
        | CpuFreqMhz::Mhz400 => Err(ClockError::UnsupportedCpuFreq),
    }
}

/// Computes the verified ESP32 `I2C_BBPLL` (`0x66`) register encoding for
/// `(pll, xtal)` (`40`/`26`/`24` MHz crystals), or `None` for non-ESP32 XTALs.
#[must_use]
pub const fn esp32_bbpll_config(pll: BbpllFreqMhz, xtal: XtalFreqMhz) -> Option<Esp32BbpllConfig> {
    let (endiv5, bbadc_dsmp) = match pll {
        BbpllFreqMhz::Mhz320 => (0x43, 0x84),
        BbpllFreqMhz::Mhz480 => (0xC3, 0x74),
    };
    let (div_ref, div7_0, div10_8, lref, dcur, bw): (u8, u8, u8, u8, u8, u8) = match (pll, xtal) {
        (BbpllFreqMhz::Mhz320, XtalFreqMhz::Mhz40) => (0, 32, 0, 0, 6, 3),
        (BbpllFreqMhz::Mhz320, XtalFreqMhz::Mhz26) => (12, 224, 4, 1, 0, 1),
        (BbpllFreqMhz::Mhz320, XtalFreqMhz::Mhz24) => (11, 224, 4, 1, 0, 1),
        (BbpllFreqMhz::Mhz480, XtalFreqMhz::Mhz40) => (0, 28, 0, 0, 6, 3),
        (BbpllFreqMhz::Mhz480, XtalFreqMhz::Mhz26) => (12, 144, 4, 1, 0, 1),
        (BbpllFreqMhz::Mhz480, XtalFreqMhz::Mhz24) => (11, 144, 4, 1, 0, 1),
        _ => return None,
    };
    Some(Esp32BbpllConfig {
        oc_lref: (lref << 7) | (div10_8 << 4) | div_ref,
        oc_div_7_0: div7_0,
        oc_dcur: (bw << 6) | dcur,
        endiv5,
        bbadc_dsmp,
    })
}

/// Returns the default maximum boot CPU frequency for `family`.
#[must_use]
pub const fn soc_max_cpu_freq(family: crate::soc::SocFamily) -> CpuFreqMhz {
    match family {
        crate::soc::SocFamily::Esp32
        | crate::soc::SocFamily::Esp32S2
        | crate::soc::SocFamily::Esp32S3
        | crate::soc::SocFamily::Esp32C5 => CpuFreqMhz::Mhz240,
        crate::soc::SocFamily::Esp32C3 | crate::soc::SocFamily::Esp32C6 => CpuFreqMhz::Mhz160,
        crate::soc::SocFamily::Esp32C2 => CpuFreqMhz::Mhz120,
        crate::soc::SocFamily::Esp32H2 => CpuFreqMhz::Mhz96,
        crate::soc::SocFamily::Esp32P4 => CpuFreqMhz::Mhz360,
    }
}

const fn gen12_cpu_clock_plan(
    family: crate::soc::SocFamily,
    cpu: CpuFreqMhz,
) -> Result<SocClockPlan, ClockError> {
    const SYSTEM_PLL_FREQ_SEL: u32 = 1 << 2;
    let (clk_sel_mask, clk_sel_val, cpu_conf_mask, cpu_conf_val, apb_mhz) = match (family, cpu) {
        (crate::soc::SocFamily::Esp32, CpuFreqMhz::Mhz80) => (
            RTC_SOC_CLK_SEL_MASK,
            RTC_SOC_CLK_PLL << RTC_SOC_CLK_SEL_SHIFT,
            DPORT_CPUPERIOD_SEL_MASK,
            DPORT_CPUPERIOD_80M,
            80,
        ),
        (crate::soc::SocFamily::Esp32, CpuFreqMhz::Mhz160) => (
            RTC_SOC_CLK_SEL_MASK,
            RTC_SOC_CLK_PLL << RTC_SOC_CLK_SEL_SHIFT,
            DPORT_CPUPERIOD_SEL_MASK,
            DPORT_CPUPERIOD_160M,
            80,
        ),
        (crate::soc::SocFamily::Esp32, CpuFreqMhz::Mhz240) => (
            RTC_SOC_CLK_SEL_MASK,
            RTC_SOC_CLK_PLL << RTC_SOC_CLK_SEL_SHIFT,
            DPORT_CPUPERIOD_SEL_MASK,
            DPORT_CPUPERIOD_240M,
            80,
        ),
        (
            crate::soc::SocFamily::Esp32S2
            | crate::soc::SocFamily::Esp32S3
            | crate::soc::SocFamily::Esp32C3,
            CpuFreqMhz::Mhz80,
        ) => (0x3 << 10, 1 << 10, 0x7, SYSTEM_PLL_FREQ_SEL, 80),
        (
            crate::soc::SocFamily::Esp32S2
            | crate::soc::SocFamily::Esp32S3
            | crate::soc::SocFamily::Esp32C3,
            CpuFreqMhz::Mhz160,
        ) => (0x3 << 10, 1 << 10, 0x7, 1 | SYSTEM_PLL_FREQ_SEL, 80),
        (crate::soc::SocFamily::Esp32S2 | crate::soc::SocFamily::Esp32S3, CpuFreqMhz::Mhz240) => {
            (0x3 << 10, 1 << 10, 0x7, 2 | SYSTEM_PLL_FREQ_SEL, 80)
        }
        (crate::soc::SocFamily::Esp32C2, CpuFreqMhz::Mhz80) => {
            (0x3 << 10, 1 << 10, 0x7, SYSTEM_PLL_FREQ_SEL, 40)
        }
        (crate::soc::SocFamily::Esp32C2, CpuFreqMhz::Mhz120) => {
            (0x3 << 10, 1 << 10, 0x7, 1 | SYSTEM_PLL_FREQ_SEL, 40)
        }
        _ => return Err(ClockError::UnsupportedCpuFreq),
    };
    Ok(SocClockPlan {
        clk_sel_mask,
        clk_sel_val,
        cpu_conf_mask,
        cpu_conf_val,
        apb_mhz,
    })
}

const fn gen34_cpu_clock_plan(
    family: crate::soc::SocFamily,
    cpu: CpuFreqMhz,
) -> Result<SocClockPlan, ClockError> {
    let (clk_sel_mask, clk_sel_val, cpu_conf_mask, cpu_conf_val, apb_mhz) = match (family, cpu) {
        (crate::soc::SocFamily::Esp32C5, CpuFreqMhz::Mhz80) => (0x3 << 16, 2 << 16, 0xFF, 1, 80),
        (crate::soc::SocFamily::Esp32C5, CpuFreqMhz::Mhz160) => (0x3 << 16, 2 << 16, 0xFF, 0, 80),
        (crate::soc::SocFamily::Esp32C5, CpuFreqMhz::Mhz240) => (0x3 << 16, 3 << 16, 0xFF, 0, 80),
        (crate::soc::SocFamily::Esp32C6, CpuFreqMhz::Mhz80) => {
            (0x3 << 16, 1 << 16, 0xFF << 8, 1 << 8, 80)
        }
        (crate::soc::SocFamily::Esp32C6, CpuFreqMhz::Mhz160) => {
            (0x3 << 16, 1 << 16, 0xFF << 8, 0, 80)
        }
        (crate::soc::SocFamily::Esp32H2, CpuFreqMhz::Mhz48) => (0x3 << 16, 1 << 16, 0xFF, 1, 32),
        (crate::soc::SocFamily::Esp32H2, CpuFreqMhz::Mhz96) => (0x3 << 16, 1 << 16, 0xFF, 0, 32),
        (crate::soc::SocFamily::Esp32P4, CpuFreqMhz::Mhz90) => (0x3, 1, 0xFF << 5, 3 << 5, 90),
        (crate::soc::SocFamily::Esp32P4, CpuFreqMhz::Mhz360) => (0x3, 1, 0xFF << 5, 0, 90),
        _ => return Err(ClockError::UnsupportedCpuFreq),
    };
    Ok(SocClockPlan {
        clk_sel_mask,
        clk_sel_val,
        cpu_conf_mask,
        cpu_conf_val,
        apb_mhz,
    })
}

/// Computes the verified per-SoC clock source and CPU divider encoding
/// (`periph_regs_v55.md` §4B) for `family` and `cpu`.
///
/// # Errors
/// Returns [`ClockError::UnsupportedCpuFreq`] if `cpu` is not a supported PLL
/// CPU frequency for `family`.
pub const fn soc_cpu_clock_plan(
    family: crate::soc::SocFamily,
    cpu: CpuFreqMhz,
) -> Result<SocClockPlan, ClockError> {
    match family {
        crate::soc::SocFamily::Esp32
        | crate::soc::SocFamily::Esp32S2
        | crate::soc::SocFamily::Esp32S3
        | crate::soc::SocFamily::Esp32C2
        | crate::soc::SocFamily::Esp32C3 => gen12_cpu_clock_plan(family, cpu),
        crate::soc::SocFamily::Esp32C5
        | crate::soc::SocFamily::Esp32C6
        | crate::soc::SocFamily::Esp32H2
        | crate::soc::SocFamily::Esp32P4 => gen34_cpu_clock_plan(family, cpu),
    }
}

/// Supported CPU target frequencies in MHz.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuFreqMhz {
    /// 48 MHz.
    Mhz48 = 48,
    /// 64 MHz.
    Mhz64 = 64,
    /// 80 MHz.
    Mhz80 = 80,
    /// 90 MHz.
    Mhz90 = 90,
    /// 96 MHz.
    Mhz96 = 96,
    /// 120 MHz.
    Mhz120 = 120,
    /// 160 MHz.
    Mhz160 = 160,
    /// 240 MHz.
    Mhz240 = 240,
    /// 360 MHz.
    Mhz360 = 360,
    /// 400 MHz.
    Mhz400 = 400,
}

/// Result of checking and optionally switching the SOC clock from PLL to XTAL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XtalSwitchResult {
    /// `true` if `RTC_SOC_CLK_SEL` was `RTC_SOC_CLK_PLL` and switched to XTAL.
    pub switched_from_pll: bool,
    /// `true` if UART0 TX drained within the bounded poll budget (or no switch
    /// was needed).
    pub uart_drained: bool,
}

/// Inclusive start of the ESP32 DPORT peripheral MMIO aperture (`soc/soc.h`).
const ESP32_DPORT_MMIO_START: u32 = 0x3FF0_0000;

/// Inclusive end of the ESP32 DPORT peripheral MMIO aperture (`soc/soc.h`).
const ESP32_DPORT_MMIO_END: u32 = 0x3FF0_0FFF;

/// Inclusive start of the ESP32 APB peripheral MMIO aperture (`soc/soc.h`).
const ESP32_APB_MMIO_START: u32 = 0x3FF4_0000;

/// Inclusive end of the ESP32 APB peripheral MMIO aperture (`soc/soc.h`).
const ESP32_APB_MMIO_END: u32 = 0x3FF7_FFFF;

/// Verifies at compile time that `addr` is 4-byte aligned and falls within the
/// ESP32 DPORT (`0x3FF0_0000..=0x3FF0_0FFF`) or APB
/// (`0x3FF4_0000..=0x3FF7_FFFF`) peripheral MMIO aperture.
const fn verified_clock_mmio_addr(addr: u32) -> u32 {
    let in_dport = addr >= ESP32_DPORT_MMIO_START && addr <= ESP32_DPORT_MMIO_END;
    let in_apb = addr >= ESP32_APB_MMIO_START && addr <= ESP32_APB_MMIO_END;
    let valid = (in_dport || in_apb) && addr.trailing_zeros() >= 2;
    // Compile-time division-by-zero trap if an unaligned or out-of-range MMIO
    // address is passed.
    let _ = 1usize / (valid as usize);
    addr
}

/// Verified readable ESP32 MMIO registers accessed by the Clock, UART0, and
/// SPI flash routines.
///
/// Cross-domain registers (`gpio16::*`, `wdt::RTC_CNTL_OPTIONS0_REG`) and
/// unused registers are excluded at compile time.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockReadReg {
    /// eFuse block 0 read data register 3 (`0x3FF5_A00C`, read-only).
    EfuseBlk0Rdata3 = verified_clock_mmio_addr(EFUSE_BLK0_RDATA3_REG),
    /// eFuse block 0 read data register 5 (`0x3FF5_A014`, read-only).
    EfuseBlk0Rdata5 = verified_clock_mmio_addr(EFUSE_BLK0_RDATA5_REG),
    /// RTC CNTL clock configuration register (`0x3FF4_8070`).
    RtcCntlClkConf = verified_clock_mmio_addr(RTC_CNTL_CLK_CONF_REG),
    /// RTC controller control register (`0x3FF4_807C`).
    RtcCntl = verified_clock_mmio_addr(RTC_CNTL_REG),
    /// UART0 status register (`0x3FF4_001C`, read-only).
    Uart0Status = verified_clock_mmio_addr(UART0_STATUS_REG),
    /// SPI0 control register (`0x3FF4_3008`).
    Spi0Ctrl = verified_clock_mmio_addr(SPI0_CTRL_REG),
    /// SPI0 control register 2 (`0x3FF4_3014`).
    Spi0Ctrl2 = verified_clock_mmio_addr(SPI0_CTRL2_REG),
    /// SPI0 clock prescaler register (`0x3FF4_3018`).
    Spi0Clock = verified_clock_mmio_addr(SPI0_CLOCK_REG),
    /// SPI0 user configuration register (`0x3FF4_301C`).
    Spi0User = verified_clock_mmio_addr(SPI0_USER_REG),
    /// SPI0 user configuration register 1 (`0x3FF4_3020`).
    Spi0User1 = verified_clock_mmio_addr(SPI0_USER1_REG),
    /// SPI1 user command register (`0x3FF4_2000`).
    Spi1Cmd = verified_clock_mmio_addr(SPI1_CMD_REG),
    /// SPI1 control register (`0x3FF4_2008`).
    Spi1Ctrl = verified_clock_mmio_addr(SPI1_CTRL_REG),
    /// SPI1 control register 2 (`0x3FF4_2014`).
    Spi1Ctrl2 = verified_clock_mmio_addr(SPI1_CTRL2_REG),
    /// SPI1 clock prescaler register (`0x3FF4_2018`).
    Spi1Clock = verified_clock_mmio_addr(SPI1_CLOCK_REG),
    /// SPI1 user configuration register 0 (`0x3FF4_201C`).
    Spi1User = verified_clock_mmio_addr(SPI1_USER_REG),
    /// SPI1 user configuration register 1 (`0x3FF4_2020`).
    Spi1User1 = verified_clock_mmio_addr(SPI1_USER1_REG),
    /// SPI1 user configuration register 2 (`0x3FF4_2024`).
    Spi1User2 = verified_clock_mmio_addr(SPI1_USER2_REG),
    /// SPI1 MOSI bit length register (`0x3FF4_2028`).
    Spi1MosiDlen = verified_clock_mmio_addr(SPI1_MOSI_DLEN_REG),
    /// SPI1 MISO bit length register (`0x3FF4_202C`).
    Spi1MisoDlen = verified_clock_mmio_addr(SPI1_MISO_DLEN_REG),
    /// SPI1 buffer data register 0 (`0x3FF4_2080`).
    Spi1W0 = verified_clock_mmio_addr(SPI1_W0_REG),
    /// SPI1 external timing/status register 2 (`0x3FF4_20F8`, read-only).
    Spi1Ext2 = verified_clock_mmio_addr(SPI1_EXT2_REG),
    /// DPORT CPU clock configuration register (`0x3FF0_003C`).
    DportCpuPerConf = verified_clock_mmio_addr(DPORT_CPU_PER_CONF_REG),
    /// IO MUX configuration register for GPIO6 (`0x3FF4_9060`).
    IoMuxGpio6 = verified_clock_mmio_addr(IO_MUX_GPIO6_REG),
    /// IO MUX configuration register for GPIO7 (`0x3FF4_9064`).
    IoMuxGpio7 = verified_clock_mmio_addr(IO_MUX_GPIO7_REG),
    /// IO MUX configuration register for GPIO8 (`0x3FF4_9068`).
    IoMuxGpio8 = verified_clock_mmio_addr(IO_MUX_GPIO8_REG),
    /// IO MUX configuration register for GPIO9 (`0x3FF4_9054`).
    IoMuxGpio9 = verified_clock_mmio_addr(IO_MUX_GPIO9_REG),
    /// IO MUX configuration register for GPIO10 (`0x3FF4_9058`).
    IoMuxGpio10 = verified_clock_mmio_addr(IO_MUX_GPIO10_REG),
    /// IO MUX configuration register for GPIO11 (`0x3FF4_905C`).
    IoMuxGpio11 = verified_clock_mmio_addr(IO_MUX_GPIO11_REG),
    /// TIMG0 RTC calibration config 0 (`0x3FF5_F068`).
    Timg0RtcCaliCfg = verified_clock_mmio_addr(TIMG0_RTCCALICFG_REG),
    /// TIMG0 RTC calibration result 1 (`0x3FF5_F06C`, read-only).
    Timg0RtcCaliCfg1 = verified_clock_mmio_addr(TIMG0_RTCCALICFG1_REG),
}

impl ClockReadReg {
    /// All readable Clock/SPI MMIO registers, verified exhaustively at compile
    /// time.
    pub const ALL: [Self; 30] = [
        Self::EfuseBlk0Rdata3,
        Self::EfuseBlk0Rdata5,
        Self::RtcCntlClkConf,
        Self::RtcCntl,
        Self::Uart0Status,
        Self::Spi0Ctrl,
        Self::Spi0Ctrl2,
        Self::Spi0Clock,
        Self::Spi0User,
        Self::Spi0User1,
        Self::Spi1Cmd,
        Self::Spi1Ctrl,
        Self::Spi1Ctrl2,
        Self::Spi1Clock,
        Self::Spi1User,
        Self::Spi1User1,
        Self::Spi1User2,
        Self::Spi1MosiDlen,
        Self::Spi1MisoDlen,
        Self::Spi1W0,
        Self::Spi1Ext2,
        Self::DportCpuPerConf,
        Self::IoMuxGpio6,
        Self::IoMuxGpio7,
        Self::IoMuxGpio8,
        Self::IoMuxGpio9,
        Self::IoMuxGpio10,
        Self::IoMuxGpio11,
        Self::Timg0RtcCaliCfg,
        Self::Timg0RtcCaliCfg1,
    ];

    /// Returns the verified 4-byte-aligned Gen1 ESP32 physical MMIO address
    /// for this register.
    #[must_use]
    #[inline]
    pub const fn esp32_addr(self) -> u32 {
        match self {
            Self::EfuseBlk0Rdata3 => EFUSE_BLK0_RDATA3_REG,
            Self::EfuseBlk0Rdata5 => EFUSE_BLK0_RDATA5_REG,
            Self::RtcCntlClkConf => RTC_CNTL_CLK_CONF_REG,
            Self::RtcCntl => RTC_CNTL_REG,
            Self::Uart0Status => UART0_STATUS_REG,
            Self::Spi0Ctrl => SPI0_CTRL_REG,
            Self::Spi0Ctrl2 => SPI0_CTRL2_REG,
            Self::Spi0Clock => SPI0_CLOCK_REG,
            Self::Spi0User => SPI0_USER_REG,
            Self::Spi0User1 => SPI0_USER1_REG,
            Self::Spi1Cmd => SPI1_CMD_REG,
            Self::Spi1Ctrl => SPI1_CTRL_REG,
            Self::Spi1Ctrl2 => SPI1_CTRL2_REG,
            Self::Spi1Clock => SPI1_CLOCK_REG,
            Self::Spi1User => SPI1_USER_REG,
            Self::Spi1User1 => SPI1_USER1_REG,
            Self::Spi1User2 => SPI1_USER2_REG,
            Self::Spi1MosiDlen => SPI1_MOSI_DLEN_REG,
            Self::Spi1MisoDlen => SPI1_MISO_DLEN_REG,
            Self::Spi1W0 => SPI1_W0_REG,
            Self::Spi1Ext2 => SPI1_EXT2_REG,
            Self::DportCpuPerConf => DPORT_CPU_PER_CONF_REG,
            Self::IoMuxGpio6 => IO_MUX_GPIO6_REG,
            Self::IoMuxGpio7 => IO_MUX_GPIO7_REG,
            Self::IoMuxGpio8 => IO_MUX_GPIO8_REG,
            Self::IoMuxGpio9 => IO_MUX_GPIO9_REG,
            Self::IoMuxGpio10 => IO_MUX_GPIO10_REG,
            Self::IoMuxGpio11 => IO_MUX_GPIO11_REG,
            Self::Timg0RtcCaliCfg => TIMG0_RTCCALICFG_REG,
            Self::Timg0RtcCaliCfg1 => TIMG0_RTCCALICFG1_REG,
        }
    }

    /// Resolves the verified 4-byte-aligned physical MMIO address for this
    /// register on `soc`, or `None` when the register does not exist on `soc`
    /// or `soc` is misconfigured.
    #[must_use]
    pub fn addr_for_soc(self, soc: &crate::soc::SocProfile) -> Option<u32> {
        let addr = match soc.hal_gen {
            crate::soc::HalGeneration::Gen1Esp32 => {
                if crate::soc::ensure(soc.family == crate::soc::SocFamily::Esp32, ()).is_err() {
                    return None;
                }
                self.esp32_addr()
            }
            crate::soc::HalGeneration::Gen2Extmem => {
                crate::hal_gen2_extmem::clock_read_addr_for_soc(soc, self)?
            }
            crate::soc::HalGeneration::Gen3PmuLp => {
                crate::hal_gen3_pmu_lp::clock_read_addr_for_soc(soc, self)?
            }
            crate::soc::HalGeneration::Gen4P4 => {
                crate::hal_gen4_p4::clock_read_addr_for_soc(soc, self)?
            }
        };
        if crate::soc::ensure(addr != 0 && addr.trailing_zeros() >= 2, ()).is_err() {
            return None;
        }
        Some(addr)
    }

    /// Returns the verified 4-byte-aligned physical MMIO address for this
    /// register on [`crate::soc::ACTIVE_SOC`], or `0` when the register is
    /// absent on the active `SoC`.
    #[must_use]
    #[inline]
    pub fn addr(self) -> u32 {
        self.addr_for_soc(&crate::soc::ACTIVE_SOC).unwrap_or(0)
    }
}

/// Verified writable ESP32 MMIO registers accessed by the Clock, UART0, and
/// SPI flash routines.
///
/// Read-only registers (`EFUSE_BLK0_RDATA3_REG`, `EFUSE_BLK0_RDATA5_REG`,
/// `UART0_STATUS_REG`, `SPI1_EXT2_REG`), cross-domain registers (`gpio16::*`,
/// `wdt::RTC_CNTL_OPTIONS0_REG`), and unused registers are excluded at compile
/// time.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockWriteReg {
    /// RTC CNTL clock configuration register (`0x3FF4_8070`).
    RtcCntlClkConf = verified_clock_mmio_addr(RTC_CNTL_CLK_CONF_REG),
    /// RTC controller control register (`0x3FF4_807C`).
    RtcCntl = verified_clock_mmio_addr(RTC_CNTL_REG),
    /// SYSCON XTAL tick configuration register (`0x3FF6_6004`).
    SysconXtalTickConf = verified_clock_mmio_addr(SYSCON_XTAL_TICK_CONF_REG),
    /// SYSCON PLL tick configuration register (`0x3FF6_6008`).
    SysconPllTickConf = verified_clock_mmio_addr(SYSCON_PLL_TICK_CONF_REG),
    /// UART0 clock divider register (`0x3FF4_0014`).
    Uart0Clkdiv = verified_clock_mmio_addr(UART0_CLKDIV_REG),
    /// SPI0 control register (`0x3FF4_3008`).
    Spi0Ctrl = verified_clock_mmio_addr(SPI0_CTRL_REG),
    /// SPI0 control register 2 (`0x3FF4_3014`).
    Spi0Ctrl2 = verified_clock_mmio_addr(SPI0_CTRL2_REG),
    /// SPI0 clock prescaler register (`0x3FF4_3018`).
    Spi0Clock = verified_clock_mmio_addr(SPI0_CLOCK_REG),
    /// SPI0 user configuration register (`0x3FF4_301C`).
    Spi0User = verified_clock_mmio_addr(SPI0_USER_REG),
    /// SPI0 user configuration register 1 (`0x3FF4_3020`).
    Spi0User1 = verified_clock_mmio_addr(SPI0_USER1_REG),
    /// SPI1 user command register (`0x3FF4_2000`).
    Spi1Cmd = verified_clock_mmio_addr(SPI1_CMD_REG),
    /// SPI1 control register (`0x3FF4_2008`).
    Spi1Ctrl = verified_clock_mmio_addr(SPI1_CTRL_REG),
    /// SPI1 control register 2 (`0x3FF4_2014`).
    Spi1Ctrl2 = verified_clock_mmio_addr(SPI1_CTRL2_REG),
    /// SPI1 clock prescaler register (`0x3FF4_2018`).
    Spi1Clock = verified_clock_mmio_addr(SPI1_CLOCK_REG),
    /// SPI1 user configuration register 0 (`0x3FF4_201C`).
    Spi1User = verified_clock_mmio_addr(SPI1_USER_REG),
    /// SPI1 user configuration register 1 (`0x3FF4_2020`).
    Spi1User1 = verified_clock_mmio_addr(SPI1_USER1_REG),
    /// SPI1 user configuration register 2 (`0x3FF4_2024`).
    Spi1User2 = verified_clock_mmio_addr(SPI1_USER2_REG),
    /// SPI1 MOSI bit length register (`0x3FF4_2028`).
    Spi1MosiDlen = verified_clock_mmio_addr(SPI1_MOSI_DLEN_REG),
    /// SPI1 MISO bit length register (`0x3FF4_202C`).
    Spi1MisoDlen = verified_clock_mmio_addr(SPI1_MISO_DLEN_REG),
    /// SPI1 buffer data register 0 (`0x3FF4_2080`).
    Spi1W0 = verified_clock_mmio_addr(SPI1_W0_REG),
    /// DPORT CPU clock configuration register (`0x3FF0_003C`).
    DportCpuPerConf = verified_clock_mmio_addr(DPORT_CPU_PER_CONF_REG),
    /// IO MUX configuration register for GPIO6 (`0x3FF4_9060`).
    IoMuxGpio6 = verified_clock_mmio_addr(IO_MUX_GPIO6_REG),
    /// IO MUX configuration register for GPIO7 (`0x3FF4_9064`).
    IoMuxGpio7 = verified_clock_mmio_addr(IO_MUX_GPIO7_REG),
    /// IO MUX configuration register for GPIO8 (`0x3FF4_9068`).
    IoMuxGpio8 = verified_clock_mmio_addr(IO_MUX_GPIO8_REG),
    /// IO MUX configuration register for GPIO9 (`0x3FF4_9054`).
    IoMuxGpio9 = verified_clock_mmio_addr(IO_MUX_GPIO9_REG),
    /// IO MUX configuration register for GPIO10 (`0x3FF4_9058`).
    IoMuxGpio10 = verified_clock_mmio_addr(IO_MUX_GPIO10_REG),
    /// IO MUX configuration register for GPIO11 (`0x3FF4_905C`).
    IoMuxGpio11 = verified_clock_mmio_addr(IO_MUX_GPIO11_REG),
    /// TIMG0 RTC calibration config 0 (`0x3FF5_F068`).
    Timg0RtcCaliCfg = verified_clock_mmio_addr(TIMG0_RTCCALICFG_REG),
}

impl ClockWriteReg {
    /// All writable Clock/SPI MMIO registers, verified exhaustively at compile
    /// time.
    pub const ALL: [Self; 28] = [
        Self::RtcCntlClkConf,
        Self::RtcCntl,
        Self::SysconXtalTickConf,
        Self::SysconPllTickConf,
        Self::Uart0Clkdiv,
        Self::Spi0Ctrl,
        Self::Spi0Ctrl2,
        Self::Spi0Clock,
        Self::Spi0User,
        Self::Spi0User1,
        Self::Spi1Cmd,
        Self::Spi1Ctrl,
        Self::Spi1Ctrl2,
        Self::Spi1Clock,
        Self::Spi1User,
        Self::Spi1User1,
        Self::Spi1User2,
        Self::Spi1MosiDlen,
        Self::Spi1MisoDlen,
        Self::Spi1W0,
        Self::DportCpuPerConf,
        Self::IoMuxGpio6,
        Self::IoMuxGpio7,
        Self::IoMuxGpio8,
        Self::IoMuxGpio9,
        Self::IoMuxGpio10,
        Self::IoMuxGpio11,
        Self::Timg0RtcCaliCfg,
    ];

    /// Returns the verified 4-byte-aligned Gen1 ESP32 physical MMIO address
    /// for this register.
    #[must_use]
    #[inline]
    pub const fn esp32_addr(self) -> u32 {
        match self {
            Self::RtcCntlClkConf => RTC_CNTL_CLK_CONF_REG,
            Self::RtcCntl => RTC_CNTL_REG,
            Self::SysconXtalTickConf => SYSCON_XTAL_TICK_CONF_REG,
            Self::SysconPllTickConf => SYSCON_PLL_TICK_CONF_REG,
            Self::Uart0Clkdiv => UART0_CLKDIV_REG,
            Self::Spi0Ctrl => SPI0_CTRL_REG,
            Self::Spi0Ctrl2 => SPI0_CTRL2_REG,
            Self::Spi0Clock => SPI0_CLOCK_REG,
            Self::Spi0User => SPI0_USER_REG,
            Self::Spi0User1 => SPI0_USER1_REG,
            Self::Spi1Cmd => SPI1_CMD_REG,
            Self::Spi1Ctrl => SPI1_CTRL_REG,
            Self::Spi1Ctrl2 => SPI1_CTRL2_REG,
            Self::Spi1Clock => SPI1_CLOCK_REG,
            Self::Spi1User => SPI1_USER_REG,
            Self::Spi1User1 => SPI1_USER1_REG,
            Self::Spi1User2 => SPI1_USER2_REG,
            Self::Spi1MosiDlen => SPI1_MOSI_DLEN_REG,
            Self::Spi1MisoDlen => SPI1_MISO_DLEN_REG,
            Self::Spi1W0 => SPI1_W0_REG,
            Self::DportCpuPerConf => DPORT_CPU_PER_CONF_REG,
            Self::IoMuxGpio6 => IO_MUX_GPIO6_REG,
            Self::IoMuxGpio7 => IO_MUX_GPIO7_REG,
            Self::IoMuxGpio8 => IO_MUX_GPIO8_REG,
            Self::IoMuxGpio9 => IO_MUX_GPIO9_REG,
            Self::IoMuxGpio10 => IO_MUX_GPIO10_REG,
            Self::IoMuxGpio11 => IO_MUX_GPIO11_REG,
            Self::Timg0RtcCaliCfg => TIMG0_RTCCALICFG_REG,
        }
    }

    /// Resolves the verified 4-byte-aligned physical MMIO address for this
    /// register on `soc`, or `None` when the register does not exist on `soc`
    /// or `soc` is misconfigured.
    #[must_use]
    pub fn addr_for_soc(self, soc: &crate::soc::SocProfile) -> Option<u32> {
        let addr = match soc.hal_gen {
            crate::soc::HalGeneration::Gen1Esp32 => {
                if crate::soc::ensure(soc.family == crate::soc::SocFamily::Esp32, ()).is_err() {
                    return None;
                }
                self.esp32_addr()
            }
            crate::soc::HalGeneration::Gen2Extmem => {
                crate::hal_gen2_extmem::clock_write_addr_for_soc(soc, self)?
            }
            crate::soc::HalGeneration::Gen3PmuLp => {
                crate::hal_gen3_pmu_lp::clock_write_addr_for_soc(soc, self)?
            }
            crate::soc::HalGeneration::Gen4P4 => {
                crate::hal_gen4_p4::clock_write_addr_for_soc(soc, self)?
            }
        };
        if crate::soc::ensure(addr != 0 && addr.trailing_zeros() >= 2, ()).is_err() {
            return None;
        }
        Some(addr)
    }

    /// Returns the verified 4-byte-aligned physical MMIO address for this
    /// register on [`crate::soc::ACTIVE_SOC`], or `0` when the register is
    /// absent on the active `SoC`.
    #[must_use]
    #[inline]
    pub fn addr(self) -> u32 {
        self.addr_for_soc(&crate::soc::ACTIVE_SOC).unwrap_or(0)
    }
}

/// Abstract MMIO read/write access for verified Clock and SPI registers.
pub trait ClockMmio {
    /// Reads a 32-bit value from a verified readable Clock/SPI MMIO register.
    fn read_u32(&self, reg: ClockReadReg) -> u32;

    /// Writes a 32-bit value to a verified writable Clock/SPI MMIO register.
    fn write_u32(&mut self, reg: ClockWriteReg, val: u32);
}

/// Computes the UART0 clock divider configuration word for 115,200 baud.
///
/// Returns a 32-bit value where bits `[19:0]` represent the integral divider
/// and bits `[23:20]` represent the 1/16th fractional divider.
#[must_use]
pub fn uart0_clkdiv_for_115200(apb_hz: u32) -> u32 {
    if apb_hz == 0 {
        return 0;
    }
    let int_part = apb_hz / 115_200;
    let rem = apb_hz % 115_200;
    let frac_part = (rem.saturating_mul(16)) / 115_200;
    (int_part & 0x000F_FFFF) | ((frac_part & 0x0F) << 20)
}

/// Polls `UART0_STATUS_REG` until the TX FIFO and transmitter FSM report idle.
///
/// Bounded to `UART0_TX_DRAIN_MAX_POLLS` iterations to avoid infinite hangs.
#[must_use]
pub fn drain_uart0_tx_mmio<M: ClockMmio>(mmio: &M) -> bool {
    let mut i = 0;
    while i < UART0_TX_DRAIN_MAX_POLLS {
        if (mmio.read_u32(ClockReadReg::Uart0Status) & UART0_TX_BUSY_MASK) == 0 {
            return true;
        }
        i += 1;
    }
    false
}

/// Returns `true` if a byte-swapped 24-bit JEDEC RDID value is valid.
///
/// Rejects all-zeros (`0`), all-ones (`0x00FF_FFFF`), and any value with
/// non-zero bits in upper byte `[31:24]`.
#[must_use]
pub const fn is_valid_rdid(rdid: u32) -> bool {
    rdid != 0 && rdid < 0x00FF_FFFF
}

/// Decodes flash chip size in bytes from a byte-swapped 24-bit JEDEC RDID
/// (`0x00MM_TTCC`).
///
/// Returns `Some(1u32 << cap_exp)` for supported SPI NOR capacities in
/// `1 MiB..=128 MiB` (`cap_exp` in `0x14..=0x1B`), and `None` for invalid
/// RDIDs, `< 1 MiB` chips, or `> 128 MiB` capacities.
#[must_use]
pub const fn decode_jedec_flash_size(rdid: u32) -> Option<u32> {
    if !is_valid_rdid(rdid) {
        return None;
    }
    let cap_exp = rdid & 0xFF;
    if cap_exp < JEDEC_MIN_CAP_EXP || cap_exp > JEDEC_MAX_CAP_EXP {
        return None;
    }
    let bytes = 1u32 << cap_exp;
    if bytes < MIN_FLASH_SIZE_BYTES || bytes > MAX_FLASH_SIZE_BYTES {
        return None;
    }
    Some(bytes)
}

/// Extracts the 4-bit ESP32 chip package version from `EFUSE_BLK0_RDATA3_REG`.
///
/// Combines `EFUSE_RD_CHIP_VER_PKG` (`[11:9]`) with the ECO3 4th bit
/// `EFUSE_RD_CHIP_VER_PKG_4BIT` (bit 2) folded into bit 3.
#[must_use]
pub const fn decode_efuse_pkg_ver(rdata3: u32) -> u32 {
    let low3 = (rdata3 >> 9) & 0x7;
    let bit3 = (rdata3 >> 2) & 0x1;
    low3 | (bit3 << 3)
}

/// Returns `true` if `pkg_ver` is a known external-flash ESP32 package
/// (D0WDQ6 `0`, D0WDQ5 `1`, or D0WDR2-V3 `7`), consistent with
/// [`crate::gpio16::gpio16_is_psram_cs`].
///
/// Embedded-flash packages (`2`, `4`, `5`, `6`) and reserved or unknown
/// encodings (`3`, `8..=15`) return `false` so flash pins are left untouched.
#[must_use]
pub const fn is_external_flash_pkg(pkg_ver: u32) -> bool {
    matches!(pkg_ver, 0 | 1 | 7)
}

/// Returns `true` if SPI flash signals traverse the ESP32 GPIO matrix rather
/// than direct `IO_MUX`.
///
/// - `spiconfig == 0` on known external-flash packages (`0 | 1 | 7`): `true`.
/// - `spiconfig == 0` on embedded-flash or unknown packages: `false`.
/// - `spiconfig == 1` (`HSPI` direct `IO_MUX`): `false`.
/// - `spiconfig > 1` (custom eFuse GPIO-matrix pin assignment): `true`.
#[must_use]
pub const fn flash_uses_gpio_matrix(spiconfig: u32, pkg_ver: u32) -> bool {
    if spiconfig == 0 {
        is_external_flash_pkg(pkg_ver)
    } else {
        spiconfig > 1
    }
}

/// Returns the additional dummy cycle length for 40 MHz SPI flash reads
/// (`ESP_ROM_SPIFLASH_DUMMY_LEN_PLUS_40M` when routed via the GPIO matrix,
/// `0` on direct `IO_MUX`).
#[must_use]
pub const fn flash_40m_dummy_len_plus(uses_gpio_matrix: bool) -> u8 {
    SpiFlashSpeed::Mhz40.dummy_len_plus(uses_gpio_matrix)
}

/// SPI flash read mode encoded in byte 2 of the ESP32 `0xE9` image header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SpiFlashMode {
    /// Quad I/O mode (`0x00`).
    Qio = 0,
    /// Quad Output mode (`0x01`).
    Qout = 1,
    /// Dual I/O mode (`0x02`).
    Dio = 2,
    /// Dual Output mode (`0x03`).
    Dout = 3,
}

impl SpiFlashMode {
    /// Parses `spi_mode` from byte 2 of an ESP32 `0xE9` image header.
    #[must_use]
    pub const fn from_header_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Qio),
            1 => Some(Self::Qout),
            2 => Some(Self::Dio),
            3 => Some(Self::Dout),
            _ => None,
        }
    }

    /// Returns the Mask ROM `esp_rom_spiflash_read_mode_t` discriminant.
    #[must_use]
    pub const fn rom_read_mode(self) -> u32 {
        match self {
            Self::Qio => ESP_ROM_SPIFLASH_QIO_MODE,
            Self::Qout => ESP_ROM_SPIFLASH_QOUT_MODE,
            Self::Dio => ESP_ROM_SPIFLASH_DIO_MODE,
            Self::Dout => ESP_ROM_SPIFLASH_DOUT_MODE,
        }
    }

    /// Returns `true` if this mode requires the flash Quad-Enable (`QE`) bit.
    #[must_use]
    pub const fn requires_qe(self) -> bool {
        matches!(self, Self::Qio | Self::Qout)
    }

    /// Returns the `SPI_CTRL_REG` bits to set for this read mode.
    #[must_use]
    pub const fn ctrl_set_mask(self) -> u32 {
        let mode_bit = match self {
            Self::Qio => SPI_FREAD_QIO,
            Self::Qout => SPI_FREAD_QUAD,
            Self::Dio => SPI_FREAD_DIO,
            Self::Dout => SPI_FREAD_DUAL,
        };
        SPI_FASTRD_MODE | mode_bit
    }

    /// Returns the `SPI0_USER1_REG` address bit-length (`bits - 1`).
    #[must_use]
    pub const fn spi0_addr_bitslen(self) -> u32 {
        match self {
            Self::Qio => SPI0_R_QIO_ADDR_BITSLEN,
            Self::Dio => SPI0_R_DIO_ADDR_BITSLEN,
            Self::Qout | Self::Dout => SPI0_R_FAST_ADDR_BITSLEN,
        }
    }

    /// Returns the base `SPI0_USER1_REG` dummy-cycle count (`cycles - 1`).
    #[must_use]
    pub const fn spi0_base_dummy_cycles(self) -> u32 {
        match self {
            Self::Qio => SPI0_R_QIO_DUMMY_CYCLELEN,
            Self::Dio => SPI0_R_DIO_DUMMY_CYCLELEN,
            Self::Qout | Self::Dout => SPI0_R_FAST_DUMMY_CYCLELEN,
        }
    }

    /// Returns the `SPI1_USER1_REG` address bit-length (`bits - 1`).
    #[must_use]
    pub const fn spi1_addr_bitslen(self) -> u32 {
        match self {
            Self::Qio => SPI1_R_QIO_ADDR_BITSLEN,
            Self::Dio => SPI1_R_DIO_ADDR_BITSLEN,
            Self::Qout | Self::Dout => SPI1_R_FAST_ADDR_BITSLEN,
        }
    }

    /// Returns the base `SPI1_USER1_REG` dummy-cycle count (`cycles - 1`).
    #[must_use]
    pub const fn spi1_base_dummy_cycles(self) -> u32 {
        match self {
            Self::Qio => SPI1_R_QIO_DUMMY_CYCLELEN,
            Self::Dio => SPI1_R_DIO_DUMMY_CYCLELEN,
            Self::Qout | Self::Dout => SPI1_R_FAST_DUMMY_CYCLELEN,
        }
    }
}

/// SPI flash clock speed encoded in byte 3 `[3:0]` of the `0xE9` header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SpiFlashSpeed {
    /// 40 MHz (`80 MHz / 2`, nibble `0x0`).
    Mhz40 = 0,
    /// 26.7 MHz (`80 MHz / 3`, nibble `0x1`).
    Mhz26 = 1,
    /// 20 MHz (`80 MHz / 4`, nibble `0x2`).
    Mhz20 = 2,
    /// 80 MHz (`80 MHz / 1`, nibble `0xF`).
    Mhz80 = 0xF,
}

impl SpiFlashSpeed {
    /// Parses `spi_speed` from the low nibble of byte 3 in an `0xE9` header.
    #[must_use]
    pub const fn from_header_nibble(nibble: u8) -> Option<Self> {
        match nibble & 0x0F {
            0 => Some(Self::Mhz40),
            1 => Some(Self::Mhz26),
            2 => Some(Self::Mhz20),
            0xF => Some(Self::Mhz80),
            _ => None,
        }
    }

    /// Returns the `esp_rom_spiflash_config_clk` divider (`80 MHz / freq_div`).
    #[must_use]
    pub const fn freq_div(self) -> u8 {
        match self {
            Self::Mhz80 => 1,
            Self::Mhz40 => 2,
            Self::Mhz26 => 3,
            Self::Mhz20 => 4,
        }
    }

    /// Returns the `SPI{0,1}_CLOCK_REG` word for this flash frequency.
    #[must_use]
    pub const fn clock_reg_val(self) -> u32 {
        match self {
            Self::Mhz80 => SPI_CLK_EQU_SYSCLK,
            Self::Mhz40 => (1 << 12) | 1,
            Self::Mhz26 => (2 << 12) | 2,
            Self::Mhz20 => (3 << 12) | (1 << 6) | 3,
        }
    }

    /// Returns the extra dummy cycles for `uses_gpio_matrix` at this speed.
    #[must_use]
    pub const fn dummy_len_plus(self, uses_gpio_matrix: bool) -> u8 {
        if !uses_gpio_matrix {
            return 0;
        }
        match self {
            Self::Mhz20 => ESP_ROM_SPIFLASH_DUMMY_LEN_PLUS_20M,
            Self::Mhz26 => ESP_ROM_SPIFLASH_DUMMY_LEN_PLUS_26M,
            Self::Mhz40 => ESP_ROM_SPIFLASH_DUMMY_LEN_PLUS_40M,
            Self::Mhz80 => ESP_ROM_SPIFLASH_DUMMY_LEN_PLUS_80M,
        }
    }
}

/// Flash read mode and clock speed parsed from an ESP32 `0xE9` image header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpiFlashHeaderConfig {
    /// Flash read mode (`QIO`, `QOUT`, `DIO`, `DOUT`).
    pub mode: SpiFlashMode,
    /// Flash clock speed (`20`, `26.7`, `40`, `80` MHz).
    pub speed: SpiFlashSpeed,
}

impl SpiFlashHeaderConfig {
    /// Safe fallback configuration (`40 MHz` `DIO`).
    pub const DEFAULT_40M_DIO: Self = Self {
        mode: SpiFlashMode::Dio,
        speed: SpiFlashSpeed::Mhz40,
    };

    /// Parses `spi_mode` and `spi_speed` from at least 4 bytes of a `0xE9`
    /// image header.
    #[must_use]
    pub fn from_e9_header(header: &[u8]) -> Option<Self> {
        if header.first().copied() != Some(0xE9) {
            return None;
        }
        let mode = SpiFlashMode::from_header_byte(*header.get(2)?)?;
        let speed = SpiFlashSpeed::from_header_nibble(*header.get(3)? & 0x0F)?;
        Some(Self { mode, speed })
    }
}

/// Vendor-specific Quad-Enable (`QE`) status-register write protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QeStatusScheme {
    /// Bit 1 of SR2 (`0x02`) written via 1-byte `WRSR2` (`0x31`).
    Sr2Bit1Wrsr2,
    /// Bit 1 of SR2 (`0x02`) written via 2-byte `WRSR` (`0x01`).
    Sr2Bit1Wrsr16,
    /// Bit 6 of SR1 (`0x40`) written via 1-byte `WRSR` (`0x01`, Macronix/ISSI).
    Sr1Bit6,
}

/// Selects the Quad-Enable (`QE`) status-register protocol from a byte-swapped
/// 24-bit JEDEC RDID (`0x00MM_TTCC`).
#[must_use]
pub const fn qe_scheme_for_jedec(device_id: u32) -> QeStatusScheme {
    let mfg_id = (device_id >> 16) & 0xFF;
    match mfg_id {
        0xC2 | 0x9D => QeStatusScheme::Sr1Bit6,
        0x1C => QeStatusScheme::Sr2Bit1Wrsr16,
        _ => QeStatusScheme::Sr2Bit1Wrsr2,
    }
}

/// Returns the 8-bit `SYSCON_*_TICK_CONF` `REF_TICK` divisor (`clk_mhz - 1`)
/// that derives a 1 MHz `REF_TICK` from a `clk_mhz` source clock, clamped to
/// `0..=0xFF` (`0` for `0`, `0xFF` for `> 256`).
#[must_use]
pub const fn ref_tick_divisor(clk_mhz: u32) -> u32 {
    match clk_mhz.checked_sub(1) {
        Some(div) if div > SYSCON_TICK_DIV_MAX => SYSCON_TICK_DIV_MAX,
        Some(div) => div,
        None => 0,
    }
}

/// Configures `REF_TICK` divisors and sets UART0 baud divider for 115,200 while
/// APB is still clocked from XTAL.
///
/// `xtal_mhz` is the XTAL (current APB) frequency; `pll_apb_mhz` is the APB
/// frequency once the CPU runs from PLL (80 MHz on ESP32), **not** the raw
/// PLL VCO frequency (320/480 MHz). E.g. `(40, 80)` writes divisors 39 / 79.
/// Skips writing `UART0_CLKDIV_REG` if the computed divider is `0`.
/// Returns `true` if UART0 TX drained before updating the clock registers.
pub fn configure_ticks<M: ClockMmio>(mmio: &mut M, xtal_mhz: u32, pll_apb_mhz: u32) -> bool {
    configure_ticks_apb(mmio, xtal_mhz, pll_apb_mhz, xtal_mhz)
}

/// Configures `REF_TICK` divisors and UART0 divider from APB frequency.
///
/// `pll_apb_mhz` is the APB frequency when clocked from PLL (80 MHz), used for
/// the PLL `REF_TICK` divisor; `apb_mhz` is the current APB frequency used for
/// the UART0 baud divider. Divisors are clamped and masked to bits `[7:0]`.
/// Skips writing `UART0_CLKDIV_REG` if the computed divider is `0`.
/// Returns `true` if UART0 TX drained before updating the clock registers.
pub fn configure_ticks_apb<M: ClockMmio>(
    mmio: &mut M,
    xtal_mhz: u32,
    pll_apb_mhz: u32,
    apb_mhz: u32,
) -> bool {
    let drained = drain_uart0_tx_mmio(mmio);
    mmio.write_u32(
        ClockWriteReg::SysconXtalTickConf,
        ref_tick_divisor(xtal_mhz) & SYSCON_TICK_DIV_MAX,
    );
    mmio.write_u32(
        ClockWriteReg::SysconPllTickConf,
        ref_tick_divisor(pll_apb_mhz) & SYSCON_TICK_DIV_MAX,
    );
    let uart_apb_hz = apb_mhz.saturating_mul(1_000_000);
    let clkdiv = uart0_clkdiv_for_115200(uart_apb_hz);
    if clkdiv != 0 {
        mmio.write_u32(ClockWriteReg::Uart0Clkdiv, clkdiv);
    }
    drained
}

/// Programs `SPI0_CLOCK_REG` and `SPI1_CLOCK_REG` for the selected flash speed.
pub fn configure_spi_flash_clock_mmio<M: ClockMmio>(mmio: &mut M, speed: SpiFlashSpeed) {
    let clk_val = speed.clock_reg_val();
    mmio.write_u32(ClockWriteReg::Spi0Clock, clk_val);
    mmio.write_u32(ClockWriteReg::Spi1Clock, clk_val);
}

/// Configures `SPI0` and `SPI1` read mode, address/dummy lengths, and CS hold
/// timing for `mode` and `speed` without altering `SPI*_CLOCK_REG`.
pub fn configure_spi_flash_mode_mmio<M: ClockMmio>(
    mmio: &mut M,
    mode: SpiFlashMode,
    speed: SpiFlashSpeed,
    uses_gpio_matrix: bool,
) {
    let ctrl_clear_mask = SPI_FREAD_QIO | SPI_FREAD_QUAD | SPI_FREAD_DIO | SPI_FREAD_DUAL;
    let ctrl_set_mask = mode.ctrl_set_mask();
    let user1_mask = SPI_USR_ADDR_BITLEN_MASK | SPI_USR_DUMMY_CYCLELEN_MASK;
    let dummy_plus = u32::from(speed.dummy_len_plus(uses_gpio_matrix));

    let spi0_ctrl = mmio.read_u32(ClockReadReg::Spi0Ctrl);
    let spi0_ctrl_next = (spi0_ctrl & !ctrl_clear_mask) | ctrl_set_mask;
    mmio.write_u32(ClockWriteReg::Spi0Ctrl, spi0_ctrl_next);

    let spi0_dummy = mode.spi0_base_dummy_cycles() + dummy_plus;
    let spi0_user1 = mmio.read_u32(ClockReadReg::Spi0User1);
    let spi0_user1_next = (spi0_user1 & !user1_mask)
        | (mode.spi0_addr_bitslen() << SPI_USR_ADDR_BITLEN_SHIFT)
        | spi0_dummy;
    mmio.write_u32(ClockWriteReg::Spi0User1, spi0_user1_next);

    let spi0_usr = mmio.read_u32(ClockReadReg::Spi0User);
    let spi0_usr_next = (spi0_usr & !SPI_CK_OUT_EDGE) | SPI_USR_DUMMY | SPI_CS_SETUP | SPI_CS_HOLD;
    mmio.write_u32(ClockWriteReg::Spi0User, spi0_usr_next);

    let spi0_ctrl2 = mmio.read_u32(ClockReadReg::Spi0Ctrl2);
    let spi0_c2_next = (spi0_ctrl2 & !SPI_SETUP_HOLD_TIME_MASK) | SPI_HOLD_TIME_1_CYCLE;
    mmio.write_u32(ClockWriteReg::Spi0Ctrl2, spi0_c2_next);

    let spi1_ctrl = mmio.read_u32(ClockReadReg::Spi1Ctrl);
    let spi1_ctrl_next = (spi1_ctrl & !ctrl_clear_mask) | ctrl_set_mask;
    mmio.write_u32(ClockWriteReg::Spi1Ctrl, spi1_ctrl_next);

    let spi1_dummy = mode.spi1_base_dummy_cycles() + dummy_plus;
    let spi1_user1 = mmio.read_u32(ClockReadReg::Spi1User1);
    let spi1_user1_next = (spi1_user1 & !user1_mask)
        | (mode.spi1_addr_bitslen() << SPI_USR_ADDR_BITLEN_SHIFT)
        | spi1_dummy;
    mmio.write_u32(ClockWriteReg::Spi1User1, spi1_user1_next);

    let spi1_usr = mmio.read_u32(ClockReadReg::Spi1User);
    let spi1_usr_next = (spi1_usr & !SPI_CK_OUT_EDGE) | SPI_USR_DUMMY | SPI_CS_SETUP | SPI_CS_HOLD;
    mmio.write_u32(ClockWriteReg::Spi1User, spi1_usr_next);

    let spi1_ctrl2 = mmio.read_u32(ClockReadReg::Spi1Ctrl2);
    let spi1_c2_next = (spi1_ctrl2 & !SPI_SETUP_HOLD_TIME_MASK) | SPI_HOLD_TIME_1_CYCLE;
    mmio.write_u32(ClockWriteReg::Spi1Ctrl2, spi1_c2_next);
}

/// Configures `SPI0` and `SPI1` clock prescalers, read mode, address/dummy
/// lengths, and CS timing from a parsed `0xE9` header config.
pub fn configure_spi_flash_mmio<M: ClockMmio>(
    mmio: &mut M,
    config: SpiFlashHeaderConfig,
    uses_gpio_matrix: bool,
) {
    configure_spi_flash_clock_mmio(mmio, config.speed);
    configure_spi_flash_mode_mmio(mmio, config.mode, config.speed, uses_gpio_matrix);
}

/// Configures both `SPI0` (cache) and `SPI1` (Mask ROM flash operations) MMIO
/// read mode, address/dummy lengths, and CS timing for 40 MHz DIO flash
/// operation without resetting flash pin attachments.
///
/// When `uses_gpio_matrix` is `true`, adds
/// `ESP_ROM_SPIFLASH_DUMMY_LEN_PLUS_40M`
/// (`+1` dummy cycle) to compensate for GPIO-matrix MISO routing delay; when
/// `false` (direct `IO_MUX` / embedded-flash packages), uses `0` extra dummy
/// cycles.
pub fn configure_spi_flash_40m_dio_mmio_with_routing<M: ClockMmio>(
    mmio: &mut M,
    uses_gpio_matrix: bool,
) {
    configure_spi_flash_mode_mmio(
        mmio,
        SpiFlashMode::Dio,
        SpiFlashSpeed::Mhz40,
        uses_gpio_matrix,
    );
}

/// Configures both `SPI0` and `SPI1` for 40 MHz DIO flash operation assuming
/// GPIO-matrix routing (`+1` extra dummy cycle).
///
/// For packages or `spiconfig` modes that use direct `IO_MUX`, call
/// [`configure_spi_flash_40m_dio_mmio_with_routing`] with `false`.
pub fn configure_spi_flash_40m_dio_mmio<M: ClockMmio>(mmio: &mut M) {
    configure_spi_flash_40m_dio_mmio_with_routing(mmio, true);
}

/// Swaps byte order of 24-bit raw RDID value read from flash.
#[must_use]
pub const fn swap_rdid_24bit(raw: u32) -> u32 {
    ((raw & 0xFF) << 16) | (raw & 0xFF00) | ((raw >> 16) & 0xFF)
}

/// Clears BBPLL power-down bits in `RTC_CNTL_OPTIONS0_REG` through
/// [`crate::wdt::WdtMmio`] so `RTC_CNTL_OPTIONS0_REG` stays single-owned by the
/// watchdog/RTC MMIO domain.
pub fn bbpll_clear_pd_mmio<W: crate::wdt::WdtMmio>(wdt: &mut W) {
    let val = wdt.read_u32(crate::wdt::WdtReg::RtcCntlOptions0);
    wdt.write_u32(
        crate::wdt::WdtReg::RtcCntlOptions0,
        val & !RTC_OPTIONS0_BBPLL_PD_MASK,
    );
}

/// Configures digital DBIAS voltage to 1.25V for BBPLL in RTC control register.
pub fn bbpll_set_dbias_1v25_mmio<M: ClockMmio>(mmio: &mut M) {
    let val = mmio.read_u32(ClockReadReg::RtcCntl);
    let next = (val & !RTC_DIG_DBIAS_WAK_MASK) | (DIG_DBIAS_1V25 << RTC_DIG_DBIAS_WAK_SHIFT);
    mmio.write_u32(ClockWriteReg::RtcCntl, next);
}

/// Computes the 240 MHz digital DBIAS from `EFUSE_BLK0_RDATA5_REG`.
///
/// Mirrors ESP-IDF `RTC_CNTL_DBIAS_HP_VOLT`:
/// `RTC_CNTL_DBIAS_1V25 - EFUSE_RD_VOL_LEVEL_HP_INV` (field `[23:22]`), so a
/// blank eFuse yields 1.25 V (`7`) and the result is always in `4..=7`.
#[must_use]
pub const fn dig_dbias_240m(rdata5: u32) -> u32 {
    let inv = (rdata5 & EFUSE_RD_VOL_LEVEL_HP_INV_MASK) >> EFUSE_RD_VOL_LEVEL_HP_INV_SHIFT;
    match DIG_DBIAS_1V25.checked_sub(inv) {
        Some(dbias) => dbias,
        None => DIG_DBIAS_1V25,
    }
}

/// Configures the wake-mode digital DBIAS for 240 MHz operation, applying the
/// eFuse `VOL_LEVEL_HP_INV` trim (see [`dig_dbias_240m`]).
pub fn bbpll_set_dbias_240m_mmio<M: ClockMmio>(mmio: &mut M) {
    let dbias = dig_dbias_240m(mmio.read_u32(ClockReadReg::EfuseBlk0Rdata5));
    let val = mmio.read_u32(ClockReadReg::RtcCntl);
    let next = (val & !RTC_DIG_DBIAS_WAK_MASK)
        | ((dbias << RTC_DIG_DBIAS_WAK_SHIFT) & RTC_DIG_DBIAS_WAK_MASK);
    mmio.write_u32(ClockWriteReg::RtcCntl, next);
}

/// Switches SOC clock source from PLL back to XTAL (`40 MHz`) if currently
/// running on PLL, preventing live CPU clock glitches before BBPLL I2C
/// reconfiguration.
///
/// Drains UART0 TX before mutating `RTC_CNTL_CLK_CONF_REG`, selects XTAL
/// (`0`), and updates the UART0 divider for 40 MHz APB.
#[must_use]
pub fn switch_cpu_to_xtal_if_pll_mmio<M: ClockMmio>(mmio: &mut M) -> XtalSwitchResult {
    let clk_conf = mmio.read_u32(ClockReadReg::RtcCntlClkConf);
    let current_sel = (clk_conf & RTC_SOC_CLK_SEL_MASK) >> RTC_SOC_CLK_SEL_SHIFT;
    if current_sel != RTC_SOC_CLK_PLL {
        return XtalSwitchResult {
            switched_from_pll: false,
            uart_drained: true,
        };
    }

    let drained_pre = drain_uart0_tx_mmio(mmio);
    let clk_conf_next =
        (clk_conf & !RTC_SOC_CLK_SEL_MASK) | (RTC_SOC_CLK_XTAL << RTC_SOC_CLK_SEL_SHIFT);
    mmio.write_u32(ClockWriteReg::RtcCntlClkConf, clk_conf_next);
    let drained_ticks = configure_ticks_apb(mmio, 40, 80, 40);

    XtalSwitchResult {
        switched_from_pll: true,
        uart_drained: drained_pre && drained_ticks,
    }
}

/// Switches CPU clock to 240 MHz PLL and updates APB tick divider.
///
/// Returns `true` if UART0 TX drained within the bounded poll budget before
/// updating clock and baud registers.
pub fn switch_cpu_240m_pll_mmio<M: ClockMmio>(mmio: &mut M) -> bool {
    let drained_pre = drain_uart0_tx_mmio(mmio);

    let dport = mmio.read_u32(ClockReadReg::DportCpuPerConf);
    let dport_next = (dport & !DPORT_CPUPERIOD_SEL_MASK) | DPORT_CPUPERIOD_240M;
    mmio.write_u32(ClockWriteReg::DportCpuPerConf, dport_next);

    let drained_ticks = configure_ticks_apb(mmio, 40, 80, 80);

    let clk_conf = mmio.read_u32(ClockReadReg::RtcCntlClkConf);
    let clk_conf_next =
        (clk_conf & !RTC_SOC_CLK_SEL_MASK) | (RTC_SOC_CLK_PLL << RTC_SOC_CLK_SEL_SHIFT);
    mmio.write_u32(ClockWriteReg::RtcCntlClkConf, clk_conf_next);

    drained_pre && drained_ticks
}

/// Runs TIMG0 RTC calibration over 100 slow-clock cycles and returns raw XTAL
/// cycles.
fn measure_xtal_cycles_100<K: ClockMmio>(clk: &mut K) -> Result<u32, ClockError> {
    const CAL_CYCLES: u32 = 100;
    const RTC_CALI_START: u32 = 1 << 31;
    const RTC_CALI_RDY: u32 = 1 << 15;
    const MAX_POLLS: u32 = 100_000;

    clk.write_u32(ClockWriteReg::Timg0RtcCaliCfg, CAL_CYCLES << 16);
    clk.write_u32(
        ClockWriteReg::Timg0RtcCaliCfg,
        (CAL_CYCLES << 16) | RTC_CALI_START,
    );
    let mut ready = false;
    for _ in 0..MAX_POLLS {
        if (clk.read_u32(ClockReadReg::Timg0RtcCaliCfg) & RTC_CALI_RDY) != 0 {
            ready = true;
            break;
        }
    }
    if !ready {
        return Err(ClockError::XtalCalibrationTimeout);
    }
    Ok(clk.read_u32(ClockReadReg::Timg0RtcCaliCfg1) >> 7)
}

/// Estimates external XTAL frequency (`24`, `26`, `32`, `40`, or `48` MHz)
/// with `±8%` RC oscillator tolerance.
///
/// # Errors
/// Returns `ClockError::XtalCalibrationTimeout` if TIMG0 calibration stalls, or
/// `ClockError::XtalOutOfRange` if the measured count fits no supported bucket.
pub fn estimate_xtal_mhz<K: ClockMmio>(clk: &mut K) -> Result<XtalFreqMhz, ClockError> {
    const BUCKETS: [(u32, u32, XtalFreqMhz); 5] = [
        (14_720, 15_945, XtalFreqMhz::Mhz24),
        (15_946, 18_720, XtalFreqMhz::Mhz26),
        (19_626, 23_040, XtalFreqMhz::Mhz32),
        (24_533, 28_800, XtalFreqMhz::Mhz40),
        (29_440, 34_560, XtalFreqMhz::Mhz48),
    ];
    let cycles = measure_xtal_cycles_100(clk)?;
    for (lo, hi, freq) in BUCKETS {
        if cycles >= lo && cycles <= hi {
            return Ok(freq);
        }
    }
    Err(ClockError::XtalOutOfRange)
}

/// Clamps `requested` CPU frequency to the `SoC` eFuse `CHIP_CPU_FREQ_RATED`
/// ceiling.
#[must_use]
pub fn clamp_target_cpu_freq<K: ClockMmio>(clk: &K, requested: CpuFreqMhz) -> CpuFreqMhz {
    let rdata3 = clk.read_u32(ClockReadReg::EfuseBlk0Rdata3);
    let rated = (rdata3 & EFUSE_RD_CHIP_CPU_FREQ_RATED) != 0;
    let low = (rdata3 & EFUSE_RD_CHIP_CPU_FREQ_LOW) != 0;
    let max_freq = if rated && low {
        CpuFreqMhz::Mhz160
    } else {
        CpuFreqMhz::Mhz240
    };
    if (requested as u32) <= (max_freq as u32) {
        requested
    } else {
        max_freq
    }
}

/// Calibrates the RTC slow clock frequency in Hz against `xtal`.
#[must_use]
pub fn calibrate_rtc_slow_clk_hz<K: ClockMmio>(clk: &mut K, xtal: XtalFreqMhz) -> u32 {
    const DEFAULT_SLOW_CLK_HZ: u32 = 150_000;
    let Ok(cycles) = measure_xtal_cycles_100(clk) else {
        return DEFAULT_SLOW_CLK_HZ;
    };
    if cycles == 0 {
        return DEFAULT_SLOW_CLK_HZ;
    }
    // 100 * xtal_mhz * 1_000_000 = 4 * (xtal_mhz * 25_000_000);
    // max quarter_num is 1_200_000_000 and cycles <= 0x01FF_FFFF so all
    // intermediates fit in u32 without pulling in u64_div_rem.
    let quarter_num = (xtal as u32).saturating_mul(25_000_000);
    let quot = quarter_num / cycles;
    let rem_x4 = (quarter_num % cycles).saturating_mul(4);
    quot.saturating_mul(4).saturating_add(rem_x4 / cycles)
}

fn rom_update_cpu_freq(mhz: u32) {
    // DEVIATION R8-8: Target architecture cfg gate for Mask ROM CPU freq helper.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    {
        // DEVIATION R9-1: Mask ROM FFI call ets_update_cpu_frequency_rom requires
        // unsafe.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Update Mask ROM CPU tick tracking across all nine SoCs.
        // SAFETY: `ets_update_cpu_frequency_rom` is provided on all 9 chips.
        unsafe {
            ets_update_cpu_frequency_rom(mhz);
        }
    }
    // DEVIATION R8-8: Host stub for Mask ROM CPU frequency tracking.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(not(any(target_arch = "xtensa", target_arch = "riscv32")))]
    {
        let _ = mhz;
    }
}

fn apply_esp32_bbpll_i2c(cfg: Esp32BbpllConfig) {
    for (reg, val) in [(0, 0x18), (1, 0x20), (4, 0x9A), (10, 0), (12, 0)] {
        crate::rom_boundary::rom_i2c_write_reg(0x66, 4, reg, val);
    }
    crate::rom_boundary::rom_ets_delay_us(3);
    for (reg, val) in [
        (11, cfg.endiv5),
        (9, cfg.bbadc_dsmp),
        (2, cfg.oc_lref),
        (3, cfg.oc_div_7_0),
        (5, cfg.oc_dcur),
    ] {
        crate::rom_boundary::rom_i2c_write_reg(0x66, 4, reg, val);
    }
    crate::rom_boundary::rom_ets_delay_us(160);
}

/// Configures XTAL estimation, eFuse-clamped multi-XTAL BBPLL and per-SoC CPU
/// clock registers (`periph_regs_v55.md` §4A/§4B), and RTC slow clock
/// calibration for `soc`.
///
/// # Errors
/// Returns `ClockError` if XTAL frequency estimation fails or the target CPU
/// frequency is unsupported for `soc`.
pub fn configure_system_clocks_for_soc<K: ClockMmio, W: crate::wdt::WdtMmio>(
    clk: &mut K,
    wdt: &mut W,
    soc: &crate::soc::SocProfile,
) -> Result<(XtalFreqMhz, CpuFreqMhz, u32), ClockError> {
    let xtal = estimate_xtal_mhz(clk)?;
    let max_cpu = soc_max_cpu_freq(soc.family);
    let cpu = if soc.family == crate::soc::SocFamily::Esp32 {
        clamp_target_cpu_freq(clk, max_cpu)
    } else {
        max_cpu
    };
    let plan = soc_cpu_clock_plan(soc.family, cpu)?;
    let xtal_switch = switch_cpu_to_xtal_if_pll_mmio(clk);
    if xtal_switch.switched_from_pll {
        rom_update_cpu_freq(xtal as u32);
    }
    if soc.family == crate::soc::SocFamily::Esp32 {
        bbpll_clear_pd_mmio(wdt);
        bbpll_set_dbias_240m_mmio(clk);
        let bbpll_cfg =
            esp32_bbpll_config(bbpll_freq_for_cpu(cpu)?, xtal).ok_or(ClockError::XtalOutOfRange)?;
        apply_esp32_bbpll_i2c(bbpll_cfg);
    }
    let cpu_conf = clk.read_u32(ClockReadReg::DportCpuPerConf);
    clk.write_u32(
        ClockWriteReg::DportCpuPerConf,
        (cpu_conf & !plan.cpu_conf_mask) | plan.cpu_conf_val,
    );
    let _ = configure_ticks_apb(clk, xtal as u32, plan.apb_mhz, plan.apb_mhz);
    let clk_conf = clk.read_u32(ClockReadReg::RtcCntlClkConf);
    clk.write_u32(
        ClockWriteReg::RtcCntlClkConf,
        (clk_conf & !plan.clk_sel_mask) | plan.clk_sel_val,
    );
    rom_update_cpu_freq(cpu as u32);
    crate::rom_boundary::rom_ets_delay_us(30);
    let slow_hz = calibrate_rtc_slow_clk_hz(clk, xtal);
    Ok((xtal, cpu, slow_hz))
}

/// Configures XTAL estimation, eFuse-clamped CPU PLL clock, and RTC slow clock
/// calibration for `ACTIVE_SOC`.
///
/// # Errors
/// Returns `ClockError` if XTAL frequency estimation fails.
pub fn configure_system_clocks<K: ClockMmio, W: crate::wdt::WdtMmio>(
    clk: &mut K,
    wdt: &mut W,
) -> Result<(XtalFreqMhz, CpuFreqMhz, u32), ClockError> {
    configure_system_clocks_for_soc(clk, wdt, &crate::soc::ACTIVE_SOC)
}

/// Configures IO MUX pin routing and drive strength for SPI flash interface.
pub fn configure_flash_iomux_mmio<M: ClockMmio>(mmio: &mut M) {
    for (read_reg, write_reg) in [
        (ClockReadReg::IoMuxGpio7, ClockWriteReg::IoMuxGpio7),
        (ClockReadReg::IoMuxGpio8, ClockWriteReg::IoMuxGpio8),
        (ClockReadReg::IoMuxGpio9, ClockWriteReg::IoMuxGpio9),
        (ClockReadReg::IoMuxGpio10, ClockWriteReg::IoMuxGpio10),
        (ClockReadReg::IoMuxGpio11, ClockWriteReg::IoMuxGpio11),
    ] {
        let val = mmio.read_u32(read_reg);
        let next = (val & !IO_MUX_MCU_SEL_MASK) | (2 << IO_MUX_MCU_SEL_SHIFT);
        mmio.write_u32(write_reg, next);
    }

    let val6 = mmio.read_u32(ClockReadReg::IoMuxGpio6);
    let mask6 = IO_MUX_MCU_SEL_MASK | IO_MUX_FUN_DRV_MASK;
    let next6 = (val6 & !mask6) | (1 << IO_MUX_MCU_SEL_SHIFT) | (2 << IO_MUX_FUN_DRV_SHIFT);
    mmio.write_u32(ClockWriteReg::IoMuxGpio6, next6);
}

/// Configures SPI1 registers to execute the RDID flash command.
pub fn spi1_setup_rdid_mmio<M: ClockMmio>(mmio: &mut M) {
    mmio.write_u32(ClockWriteReg::Spi1Ctrl, 0);
    mmio.write_u32(
        ClockWriteReg::Spi1User,
        SPI_USR_COMMAND_BIT | SPI_USR_MISO_BIT,
    );
    mmio.write_u32(ClockWriteReg::Spi1User1, 0);
    mmio.write_u32(ClockWriteReg::Spi1User2, SPI_RDID_USER2_VAL);
    mmio.write_u32(ClockWriteReg::Spi1MosiDlen, 0);
    mmio.write_u32(ClockWriteReg::Spi1MisoDlen, 23);
}

/// Polls `SPI1_CMD_REG` trigger bits `[31:18]` and `SPI1_EXT2_REG` FSM state
/// `[2:0]` until both report idle, bounded by `max_polls`.
#[must_use]
fn wait_spi1_idle_mmio<M: ClockMmio>(mmio: &M, max_polls: u32) -> bool {
    let mut i = 0;
    while i < max_polls {
        let cmd_idle = (mmio.read_u32(ClockReadReg::Spi1Cmd) & SPI_CMD_ACTIVE_MASK) == 0;
        let fsm_idle = (mmio.read_u32(ClockReadReg::Spi1Ext2) & SPI_EXT2_ST_MASK) == 0;
        if cmd_idle && fsm_idle {
            return true;
        }
        i += 1;
    }
    false
}

/// Executes a bounded SPI1 JEDEC RDID (`0x9F`) transfer, saving and restoring
/// `SPI1_CTRL`, `SPI1_USER*`, `SPI1_MOSI_DLEN`, and `SPI1_MISO_DLEN`.
///
/// # Errors
///
/// - [`ClockSpiError::InvalidPollBound`] if `max_polls == 0` (returns before
///   reading or mutating any SPI1 register).
/// - [`ClockSpiError::SpiBusyTimeout`] if SPI1 command triggers or FSM fail to
///   report idle before setup or after launching `SPI_USR_BIT`. On a
///   post-launch timeout, saved registers are deliberately **not** restored
///   while the hardware transfer is still pending, leaving SPI1 in the RDID
///   setup state written by [`spi1_setup_rdid_mmio`] with `SPI_USR_BIT` set.
/// - [`ClockSpiError::InvalidRdid`], after restoring saved registers, if the
///   decoded 24-bit JEDEC ID is invalid (`0`, `0x00FF_FFFF`, or upper bits
///   set).
#[inline(never)]
pub fn spi1_read_rdid_mmio<M: ClockMmio>(
    mmio: &mut M,
    max_polls: u32,
) -> Result<u32, ClockSpiError> {
    if max_polls == 0 {
        return Err(ClockSpiError::InvalidPollBound);
    }

    if !wait_spi1_idle_mmio(mmio, max_polls) {
        return Err(ClockSpiError::SpiBusyTimeout);
    }

    let saved_ctrl = mmio.read_u32(ClockReadReg::Spi1Ctrl);
    let saved_user = mmio.read_u32(ClockReadReg::Spi1User);
    let saved_user1 = mmio.read_u32(ClockReadReg::Spi1User1);
    let saved_user2 = mmio.read_u32(ClockReadReg::Spi1User2);
    let saved_mosi_dlen = mmio.read_u32(ClockReadReg::Spi1MosiDlen);
    let saved_miso_dlen = mmio.read_u32(ClockReadReg::Spi1MisoDlen);

    spi1_setup_rdid_mmio(mmio);
    mmio.write_u32(ClockWriteReg::Spi1W0, 0);
    // Write SPI_USR_BIT directly (no RMW) so stray hardware-cleared trigger
    // bits in SPI1_CMD_REG[31:19] can never be re-triggered.
    mmio.write_u32(ClockWriteReg::Spi1Cmd, SPI_USR_BIT);

    if !wait_spi1_idle_mmio(mmio, max_polls) {
        return Err(ClockSpiError::SpiBusyTimeout);
    }

    let rdid = swap_rdid_24bit(mmio.read_u32(ClockReadReg::Spi1W0));
    mmio.write_u32(ClockWriteReg::Spi1Ctrl, saved_ctrl);
    mmio.write_u32(ClockWriteReg::Spi1User, saved_user);
    mmio.write_u32(ClockWriteReg::Spi1User1, saved_user1);
    mmio.write_u32(ClockWriteReg::Spi1User2, saved_user2);
    mmio.write_u32(ClockWriteReg::Spi1MosiDlen, saved_mosi_dlen);
    mmio.write_u32(ClockWriteReg::Spi1MisoDlen, saved_miso_dlen);

    if !is_valid_rdid(rdid) {
        return Err(ClockSpiError::InvalidRdid);
    }
    Ok(rdid)
}

/// Executes a bounded 8-bit SPI1 user command with optional MOSI/MISO payload,
/// saving and restoring `SPI1_CTRL`, `SPI1_USER*`, and `SPI1_*_DLEN`.
#[inline(never)]
pub(crate) fn spi1_user_cmd_mmio<M: ClockMmio>(
    mmio: &mut M,
    cmd: u8,
    mosi_bits: u32,
    mosi_data: u32,
    miso_bits: u32,
    max_polls: u32,
) -> Result<u32, ClockSpiError> {
    if max_polls == 0 {
        return Err(ClockSpiError::InvalidPollBound);
    }
    if !wait_spi1_idle_mmio(mmio, max_polls) {
        return Err(ClockSpiError::SpiBusyTimeout);
    }

    let saved_ctrl = mmio.read_u32(ClockReadReg::Spi1Ctrl);
    let saved_user = mmio.read_u32(ClockReadReg::Spi1User);
    let saved_user1 = mmio.read_u32(ClockReadReg::Spi1User1);
    let saved_user2 = mmio.read_u32(ClockReadReg::Spi1User2);
    let saved_mosi_dlen = mmio.read_u32(ClockReadReg::Spi1MosiDlen);
    let saved_miso_dlen = mmio.read_u32(ClockReadReg::Spi1MisoDlen);

    let mut user_val = SPI_USR_COMMAND_BIT;
    if mosi_bits > 0 {
        user_val |= SPI_USR_MOSI_BIT;
    }
    if miso_bits > 0 {
        user_val |= SPI_USR_MISO_BIT;
    }

    mmio.write_u32(ClockWriteReg::Spi1Ctrl, 0);
    mmio.write_u32(ClockWriteReg::Spi1User, user_val);
    mmio.write_u32(ClockWriteReg::Spi1User1, 0);
    mmio.write_u32(ClockWriteReg::Spi1User2, (7 << 28) | u32::from(cmd));
    mmio.write_u32(ClockWriteReg::Spi1MosiDlen, mosi_bits.saturating_sub(1));
    mmio.write_u32(ClockWriteReg::Spi1MisoDlen, miso_bits.saturating_sub(1));
    mmio.write_u32(ClockWriteReg::Spi1W0, mosi_data);
    mmio.write_u32(ClockWriteReg::Spi1Cmd, SPI_USR_BIT);

    if !wait_spi1_idle_mmio(mmio, max_polls) {
        return Err(ClockSpiError::SpiBusyTimeout);
    }

    let rx = mmio.read_u32(ClockReadReg::Spi1W0);
    mmio.write_u32(ClockWriteReg::Spi1Ctrl, saved_ctrl);
    mmio.write_u32(ClockWriteReg::Spi1User, saved_user);
    mmio.write_u32(ClockWriteReg::Spi1User1, saved_user1);
    mmio.write_u32(ClockWriteReg::Spi1User2, saved_user2);
    mmio.write_u32(ClockWriteReg::Spi1MosiDlen, saved_mosi_dlen);
    mmio.write_u32(ClockWriteReg::Spi1MisoDlen, saved_miso_dlen);
    Ok(rx)
}

/// Reads an 8-bit flash status register using `cmd` (`0x05` or `0x35`).
///
/// # Errors
///
/// Returns [`ClockSpiError`] if `max_polls == 0` or SPI1 times out.
pub fn spi1_read_status_reg_mmio<M: ClockMmio>(
    mmio: &mut M,
    cmd: u8,
    max_polls: u32,
) -> Result<u8, ClockSpiError> {
    let raw = spi1_user_cmd_mmio(mmio, cmd, 0, 0, 8, max_polls)?;
    Ok((raw & 0xFF) as u8)
}

/// Builds the status-register write parameters for the given JEDEC `scheme`.
fn select_qe_status_op<M: ClockMmio>(
    mmio: &mut M,
    scheme: QeStatusScheme,
    max_polls: u32,
) -> Result<(bool, u8, u32, u32, u8, u8), ClockSpiError> {
    crate::soc::ensure(max_polls > 0, ClockSpiError::InvalidPollBound)?;
    let sr1 = spi1_read_status_reg_mmio(mmio, SPI_FLASH_CMD_RDSR, max_polls)?;
    let op = match scheme {
        QeStatusScheme::Sr1Bit6 => (
            (sr1 & SPI_FLASH_SR1_QE_BIT) != 0,
            SPI_FLASH_CMD_WRSR,
            8,
            u32::from(sr1 | SPI_FLASH_SR1_QE_BIT),
            SPI_FLASH_CMD_RDSR,
            SPI_FLASH_SR1_QE_BIT,
        ),
        QeStatusScheme::Sr2Bit1Wrsr2 => {
            let sr2 = spi1_read_status_reg_mmio(mmio, SPI_FLASH_CMD_RDSR2, max_polls)?;
            (
                (sr2 & SPI_FLASH_SR2_QE_BIT) != 0,
                SPI_FLASH_CMD_WRSR2,
                8,
                u32::from(sr2 | SPI_FLASH_SR2_QE_BIT),
                SPI_FLASH_CMD_RDSR2,
                SPI_FLASH_SR2_QE_BIT,
            )
        }
        QeStatusScheme::Sr2Bit1Wrsr16 => {
            let sr2 = spi1_read_status_reg_mmio(mmio, SPI_FLASH_CMD_RDSR2, max_polls)?;
            let word = u32::from(sr1) | (u32::from(sr2 | SPI_FLASH_SR2_QE_BIT) << 8);
            (
                (sr2 & SPI_FLASH_SR2_QE_BIT) != 0,
                SPI_FLASH_CMD_WRSR,
                16,
                word,
                SPI_FLASH_CMD_RDSR2,
                SPI_FLASH_SR2_QE_BIT,
            )
        }
    };
    Ok(op)
}

/// Polls `RDSR` until the flash `WIP` bit clears or `max_polls` expires.
fn poll_flash_wip_clear<M: ClockMmio>(mmio: &mut M, max_polls: u32) -> Result<(), ClockSpiError> {
    crate::soc::ensure(max_polls > 0, ClockSpiError::InvalidPollBound)?;
    for _ in 0..max_polls {
        let status = spi1_read_status_reg_mmio(mmio, SPI_FLASH_CMD_RDSR, max_polls)?;
        if (status & SPI_FLASH_SR_WIP_BIT) == 0 {
            return Ok(());
        }
    }
    Err(ClockSpiError::SpiBusyTimeout)
}

/// Returns `Ok(true)` if a status-register write was performed and verified, or
/// `Ok(false)` if `QE` was already set.
///
/// # Errors
///
/// Returns [`ClockSpiError::SpiBusyTimeout`] if SPI1 or flash `WIP` times out,
/// or [`ClockSpiError::RomSpiError`] if `QE` fails to read back as set.
pub fn enable_quad_flash_mmio<M: ClockMmio>(
    mmio: &mut M,
    device_id: u32,
    max_polls: u32,
) -> Result<bool, ClockSpiError> {
    crate::soc::ensure(max_polls > 0, ClockSpiError::InvalidPollBound)?;
    let scheme = qe_scheme_for_jedec(device_id);
    let (already_set, write_cmd, mosi_bits, mosi_data, verify_cmd, verify_bit) =
        select_qe_status_op(mmio, scheme, max_polls)?;
    if already_set {
        return Ok(false);
    }

    let _ = spi1_user_cmd_mmio(mmio, SPI_FLASH_CMD_WREN, 0, 0, 0, max_polls)?;
    let _ = spi1_user_cmd_mmio(mmio, write_cmd, mosi_bits, mosi_data, 0, max_polls)?;
    poll_flash_wip_clear(mmio, max_polls)?;

    let verified = spi1_read_status_reg_mmio(mmio, verify_cmd, max_polls)?;
    crate::soc::ensure((verified & verify_bit) != 0, ClockSpiError::RomSpiError)?;
    Ok(true)
}

// DEVIATION R8-8: Target architecture cfg gate for bare-metal ROM boundary
// imports.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
use crate::rom_boundary::{RomCache, RomFlash};
// DEVIATION R8-8: Target architecture cfg gate for bare-metal PhantomData
// import.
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
// DEVIATION R8-8: Target architecture cfg gate for bare-metal AtomicBool
// import.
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

// DEVIATION R8-8: Target architecture cfg gate for bare-metal clock MMIO
// singleton.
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
static XTENSA_CLOCK_MMIO_TAKEN: AtomicBool = AtomicBool::new(false);

// DEVIATION R8-8: Target architecture cfg gate for Mask ROM SPI/clock FFI
// declarations.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
// JUSTIFICATION: Mask ROM SPI flash, GPIO matrix, and CPU frequency symbols
// guaranteed across all nine ESP32-family targets require FFI linkage against
// fixed ROM addresses in `linkall.x`.
// SAFETY: Symbol addresses are emitted by `build.rs` for all nine chips;
// signatures match ESP-IDF `esp_rom_spiflash.h` and `rom/gpio.h`.
extern "C" {
    fn esp_rom_spiflash_config_param(
        device_id: u32,
        chip_size: u32,
        block_size: u32,
        sector_size: u32,
        page_size: u32,
        status_mask: u32,
    ) -> i32;
    fn esp_rom_spiflash_wait_idle(spi: *mut RomSpiflashChip) -> i32;
    fn ets_update_cpu_frequency_rom(ticks_per_us: u32);
    fn esp_rom_spiflash_read(src_addr: u32, dest: *mut u32, len: i32) -> i32;
    fn esp_rom_spiflash_config_readmode(mode: u32) -> i32;
    fn esp_rom_spiflash_config_clk(freqdiv: u8, spi: u8) -> i32;
    fn gpio_matrix_in(gpio: u32, signal_idx: u32, inv: bool);
    fn gpio_matrix_out(gpio: u32, signal_idx: u32, out_inv: bool, oen_inv: bool);
}

// DEVIATION R8-8: Target architecture cfg gate for bare-metal BBPLL 240MHz
// setup.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
/// Configures BBPLL to 240 MHz CPU frequency and 80 MHz APB bus clock using
/// the exclusive [`XtensaClockMmio`] and [`XtensaWdtMmio`] singletons.
///
/// If the SOC clock is already sourced from PLL (for example after a CPU-only
/// reset or repeated call), switches `RTC_SOC_CLK_SEL` back to 40 MHz XTAL
/// and updates Mask ROM frequency tracking before modifying BBPLL I2C
/// registers.
pub fn configure_bbpll_240m_apb_80m<C: ClockMmio, W: crate::wdt::WdtMmio>(
    mmio: &mut C,
    wdt: &mut W,
) {
    let xtal_switch = switch_cpu_to_xtal_if_pll_mmio(mmio);
    if xtal_switch.switched_from_pll {
        rom_update_cpu_freq(40);
    }
    bbpll_clear_pd_mmio(wdt);
    bbpll_set_dbias_240m_mmio(mmio);
    if let Some(cfg) = esp32_bbpll_config(BbpllFreqMhz::Mhz480, XtalFreqMhz::Mhz40) {
        apply_esp32_bbpll_i2c(cfg);
    }
    let _ = switch_cpu_240m_pll_mmio(mmio);
    rom_update_cpu_freq(240);
    crate::rom_boundary::rom_ets_delay_us(30);
}

/// Attaches SPI flash GPIO matrix pins on external-flash packages when
/// `spiconfig == 0` and returns whether GPIO matrix routing is active.
// DEVIATION R8-8: Target architecture cfg gate for bare-metal flash pin attach
// helper.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
// DEVIATION R9-1: Mask ROM GPIO matrix FFI calls require unsafe.
// Approved by Jose Molina on 2026-12-12.
// JUSTIFICATION: Mask ROM eFuse and GPIO matrix FFI requires unsafe calls.
// SAFETY: Caller holds exclusive `XtensaClockMmio` and `RomCache` lock.
unsafe fn attach_flash_gpio_routing<C: ClockMmio>(mmio: &mut C) -> bool {
    let spiconfig = crate::rom_boundary::rom_efuse_get_spiconfig();
    let pkg_ver = decode_efuse_pkg_ver(mmio.read_u32(ClockReadReg::EfuseBlk0Rdata3));
    let uses_gpio_matrix = flash_uses_gpio_matrix(spiconfig, pkg_ver);
    if spiconfig == 0 && is_external_flash_pkg(pkg_ver) {
        // DEVIATION R9-1: Mask ROM gpio_matrix_out/in FFI calls require unsafe.
        // Approved by Jose Molina on 2026-12-12.
        // JUSTIFICATION: Mask ROM GPIO matrix routing requires unsafe FFI.
        // SAFETY: Pin/signal pairs match ESP32 TRM SPI0/SPI1 GPIO matrix
        // routing.
        unsafe {
            gpio_matrix_out(11, 5, false, false);
            for (pin, sig) in [(7, 1), (8, 2), (10, 4), (9, 3)] {
                gpio_matrix_out(pin, sig, false, false);
                gpio_matrix_in(pin, sig, false);
            }
        }
        configure_flash_iomux_mmio(mmio);
    }
    uses_gpio_matrix
}

/// Probes JEDEC ID, decodes flash size, and reads the `0xE9` flash header at
/// safe 20 MHz SPI1 clock before switching to target speed.
// DEVIATION R8-8: Target architecture cfg gate for bare-metal flash probe
// helper.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
// DEVIATION R9-1: Mask ROM SPI flash FFI calls require unsafe.
// Approved by Jose Molina on 2026-12-12.
// JUSTIFICATION: Mask ROM SPI1 clock and read FFI requires unsafe calls.
// SAFETY: PRO cache is disabled and ROM SPI1 routines are exclusively
// borrowed.
unsafe fn probe_flash_id_and_header<C: ClockMmio>(
    mmio: &mut C,
) -> Result<(u32, u32, SpiFlashHeaderConfig), ClockSpiError> {
    // DEVIATION R9-1: Mask ROM esp_rom_spiflash_config_clk FFI call requires
    // unsafe.
    // Approved by Jose Molina on 2026-12-12.
    // JUSTIFICATION: Mask ROM SPI1 clock config requires unsafe FFI.
    // SAFETY: PRO cache is disabled; ROM SPI1 routines are exclusively
    // borrowed.
    let clk_rc = unsafe { esp_rom_spiflash_config_clk(4, 1) };
    crate::soc::ensure(clk_rc == 0, ClockSpiError::RomSpiError)?;
    let device_id = spi1_read_rdid_mmio(mmio, 100_000)?;
    let Some(chip_size) = decode_jedec_flash_size(device_id) else {
        return Err(ClockSpiError::UnsupportedFlashSize);
    };
    let mut hdr_word: u32 = 0;
    // DEVIATION R9-1: Mask ROM esp_rom_spiflash_read FFI call requires unsafe.
    // Approved by Jose Molina on 2026-12-12.
    // JUSTIFICATION: Mask ROM SPI1 header read requires unsafe FFI.
    // SAFETY: `hdr_word` is a valid 4-byte stack buffer at 20 MHz SPI1 clock.
    let read_rc = unsafe {
        esp_rom_spiflash_read(
            crate::soc::ACTIVE_SOC.bootloader_flash_offset,
            core::ptr::addr_of_mut!(hdr_word),
            4,
        )
    };
    let hdr_cfg = if read_rc == 0 {
        SpiFlashHeaderConfig::from_e9_header(&hdr_word.to_le_bytes())
            .unwrap_or(SpiFlashHeaderConfig::DEFAULT_40M_DIO)
    } else {
        SpiFlashHeaderConfig::DEFAULT_40M_DIO
    };
    Ok((device_id, chip_size, hdr_cfg))
}

/// Applies target flash clock, dummy cycles, read mode, and ROM chip geometry.
// DEVIATION R8-8: Target architecture cfg gate for bare-metal flash mode
// helper.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
// DEVIATION R9-1: Mask ROM SPI flash FFI and dummy global writes require
// unsafe.
// Approved by Jose Molina on 2026-12-12.
// JUSTIFICATION: Mask ROM SPI config and dummy global writes require unsafe.
// SAFETY: PRO cache is disabled; ROM globals and SPI0/SPI1 are exclusively
// borrowed.
unsafe fn apply_flash_mode_and_params<C: ClockMmio>(
    mmio: &mut C,
    chip_ptr: *mut RomSpiflashChip,
    device_id: u32,
    chip_size: u32,
    hdr_cfg: SpiFlashHeaderConfig,
    uses_gpio_matrix: bool,
) -> Result<(), ClockSpiError> {
    let freq_div = hdr_cfg.speed.freq_div();
    // DEVIATION R9-1: Mask ROM SPI clock/mode/param FFI calls and dummy writes
    // require unsafe.
    // Approved by Jose Molina on 2026-12-12.
    // JUSTIFICATION: Mask ROM SPI config and dummy global writes require
    // unsafe.
    // SAFETY: PRO cache is disabled; ROM globals and SPI0/SPI1 are exclusively
    // borrowed.
    unsafe {
        crate::soc::ensure(
            esp_rom_spiflash_config_clk(freq_div, 0) == 0,
            ClockSpiError::RomSpiError,
        )?;
        crate::soc::ensure(
            esp_rom_spiflash_config_clk(freq_div, 1) == 0,
            ClockSpiError::RomSpiError,
        )?;
        let dummy_plus = hdr_cfg.speed.dummy_len_plus(uses_gpio_matrix);
        crate::rom_boundary::rom_flashchip_set_dummy_len_plus(0, dummy_plus);
        crate::rom_boundary::rom_flashchip_set_dummy_len_plus(1, dummy_plus);
        crate::soc::ensure(
            esp_rom_spiflash_config_readmode(hdr_cfg.mode.rom_read_mode()) == 0,
            ClockSpiError::RomSpiError,
        )?;
        configure_spi_flash_mmio(mmio, hdr_cfg, uses_gpio_matrix);
        let param_ret =
            esp_rom_spiflash_config_param(device_id, chip_size, 64 * 1024, 4096, 256, 0xFFFF);
        crate::soc::ensure(param_ret == 0, ClockSpiError::RomSpiError)?;
        crate::soc::ensure(
            esp_rom_spiflash_wait_idle(chip_ptr) == 0,
            ClockSpiError::RomSpiError,
        )?;
    }
    Ok(())
}

// DEVIATION R8-8: Target architecture cfg gate for bare-metal flash attach
// entrypoint.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
/// Configures `SPI0` and `SPI1` for 40 MHz DIO SPI flash, parks GPIO16
/// (PSRAM CS#) high to prevent bus contention on packages where GPIO16 is
/// PSRAM CS# (see [`crate::gpio16::gpio16_is_psram_cs`]; left untouched on
/// embedded-flash PICO/D2WD packages), attaches GPIO matrix on known
/// external-flash packages when `spiconfig == 0`, probes JEDEC RDID at a safe
/// 20 MHz divider, and synchronizes the ROM flash chip descriptor using the
/// validated JEDEC capacity (`4 MiB..=16 MiB`).
///
/// Requires exclusive borrows of [`XtensaGpioMmio`], [`XtensaClockMmio`],
/// [`RomFlash`], and [`RomCache`] so Mask ROM flash/cache singletons and MMIO
/// ownership invariants are statically enforced across module boundaries.
///
/// # Errors
///
/// Returns [`ClockSpiError`] if any Mask ROM SPI configuration, RDID probe,
/// JEDEC capacity check, idle wait, or cache-lock acquisition fails. PRO cache
/// is disabled via [`RomCache`] before touching SPI0/SPI1 and flushed before
/// returning on every exit path.
pub fn attach_flash_4mb_dio<G: crate::gpio16::GpioMmio, C: ClockMmio>(
    gpio: &mut G,
    mmio: &mut C,
    _flash: &mut RomFlash,
    cache: &mut RomCache,
) -> Result<(), ClockSpiError> {
    if matches!(crate::soc::ACTIVE_SOC.family, crate::soc::SocFamily::Esp32) {
        crate::gpio16::init_gpio16_psram_cs(gpio);
    }
    cache
        .with_pro_cache_disabled(|| {
            // DEVIATION R9-1: Mask ROM SPI flash attach sequence requires
            // unsafe FFI calls.
            // Approved by Jose Molina on 2026-12-12.
            // JUSTIFICATION: 2nd-stage bootloader runs in IRAM/DRAM and
            // calibrates SPI flash for 40 MHz DIO mode and GPIO matrix routing.
            // SAFETY: Symbol addresses match fixed ESP32 Mask ROM exports;
            // `_flash: &mut RomFlash` and `cache.with_pro_cache_disabled`
            // enforce exclusive ownership of ROM flash state and disabled
            // cache.
            unsafe {
                let chip_ptr = crate::rom_boundary::rom_flashchip_ptr();
                crate::soc::ensure(!chip_ptr.is_null(), ClockSpiError::RomSpiError)?;
                crate::soc::ensure(
                    esp_rom_spiflash_wait_idle(chip_ptr) == 0,
                    ClockSpiError::RomSpiError,
                )?;
                let uses_gpio_matrix = attach_flash_gpio_routing(mmio);
                let (device_id, chip_size, hdr_cfg) = probe_flash_id_and_header(mmio)?;
                if hdr_cfg.mode.requires_qe() {
                    let _ = enable_quad_flash_mmio(mmio, device_id, 100_000)?;
                }
                apply_flash_mode_and_params(
                    mmio,
                    chip_ptr,
                    device_id,
                    chip_size,
                    hdr_cfg,
                    uses_gpio_matrix,
                )?;
            }
            Ok(())
        })
        .unwrap_or(Err(ClockSpiError::RomSpiError))
}

/// Returns `true` when `soc` is a Generation 1 `ESP32` `SoC` permitted to
/// claim [`XtensaClockMmio`].
#[must_use]
pub fn xtensa_clock_take_allowed(soc: &crate::soc::SocProfile) -> bool {
    crate::soc::ensure(
        soc.family == crate::soc::SocFamily::Esp32
            && soc.hal_gen == crate::soc::HalGeneration::Gen1Esp32,
        (),
    )
    .is_ok()
        && crate::soc::ensure(
            soc.sys_clk_base != 0
                && soc.rtc_cntl_base != 0
                && soc.spi0_base != 0
                && soc.spi1_base != 0,
            (),
        )
        .is_ok()
}

// DEVIATION R8-8: Target architecture cfg gate for bare-metal XtensaClockMmio
// struct.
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
/// Real hardware MMIO singleton accessor for Gen1 ESP32 Clock and SPI
/// registers (`!Send + !Sync`).
///
/// Register validity and read/write permissions are enforced statically by the
/// closed [`ClockReadReg`] and [`ClockWriteReg`] enums with zero runtime
/// `assert!` panic paths.
#[derive(Debug)]
pub struct XtensaClockMmio {
    _private: (),
    _not_send_sync: PhantomData<*mut ()>,
}

// DEVIATION R8-8: Target architecture cfg gate for bare-metal XtensaClockMmio
// impl.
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
impl XtensaClockMmio {
    /// Claims exclusive ownership of the Gen1 ESP32 Clock/SPI MMIO singleton.
    ///
    /// Returns `None` if `ACTIVE_SOC` is not Gen1 `ESP32` or if the singleton
    /// has already been claimed.
    ///
    /// # Safety
    ///
    /// Caller must execute on single-core PRO CPU from IRAM/DRAM (never XIP
    /// flash) with interrupts masked and APP CPU held in reset, must disable
    /// flash cache via [`RomCache`] before mutating `SPI0`/`SPI1` registers,
    /// and must only write valid ESP32 clock/DBIAS/SPI configurations (for
    /// example via [`configure_bbpll_240m_apb_80m`], [`attach_flash_4mb_dio`],
    /// and [`configure_ticks_apb`]).
    // JUSTIFICATION: Bare-metal MMIO singleton cannot be verified by the Rust
    // compiler to run single-core with flash cache disabled and valid clock/SPI
    // register state.
    #[must_use]
    // DEVIATION R9-1: Bare-metal Clock/SPI MMIO singleton acquisition requires
    // unsafe contract.
    // Approved by Jose Molina on 2026-12-12.
    pub unsafe fn take() -> Option<Self> {
        if crate::soc::ensure(xtensa_clock_take_allowed(&crate::soc::ACTIVE_SOC), ()).is_err() {
            return None;
        }
        if crate::soc::claim_singleton(&XTENSA_CLOCK_MMIO_TAKEN) {
            Some(Self {
                _private: (),
                _not_send_sync: PhantomData,
            })
        } else {
            None
        }
    }
}

// DEVIATION R8-8: Target architecture cfg gate for bare-metal ClockMmio trait
// impl.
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
impl ClockMmio for XtensaClockMmio {
    #[inline]
    fn read_u32(&self, reg: ClockReadReg) -> u32 {
        if crate::soc::ensure(
            crate::soc::ACTIVE_SOC.family == crate::soc::SocFamily::Esp32,
            (),
        )
        .is_err()
        {
            return 0;
        }
        let Some(addr) = reg.addr_for_soc(&crate::soc::ACTIVE_SOC) else {
            return 0;
        };
        // DEVIATION R9-1: Volatile MMIO read of verified ESP32 Clock/SPI
        // register.
        // Approved by Jose Molina on 2026-12-12.
        // JUSTIFICATION: Reading compile-time-verified ESP32 Clock/SPI MMIO
        // registers on physical Xtensa SoC without runtime panic paths.
        // SAFETY: `ClockReadReg::addr_for_soc` restricts access to Gen1
        // `ESP32` and resolves a verified 4-byte-aligned DPORT/APB MMIO
        // address, and `XtensaClockMmio::take` enforces singleton ownership.
        unsafe { core::ptr::read_volatile(addr as *const u32) }
    }

    #[inline]
    fn write_u32(&mut self, reg: ClockWriteReg, val: u32) {
        if crate::soc::ensure(
            crate::soc::ACTIVE_SOC.family == crate::soc::SocFamily::Esp32,
            (),
        )
        .is_err()
        {
            return;
        }
        let Some(addr) = reg.addr_for_soc(&crate::soc::ACTIVE_SOC) else {
            return;
        };
        // DEVIATION R9-1: Volatile MMIO write of verified ESP32 Clock/SPI
        // register.
        // Approved by Jose Molina on 2026-12-12.
        // JUSTIFICATION: Writing compile-time-verified writable ESP32
        // Clock/SPI MMIO registers on physical Xtensa SoC without runtime panic
        // paths.
        // SAFETY: `ClockWriteReg::addr_for_soc` restricts access to Gen1
        // `ESP32` and resolves a verified 4-byte-aligned writable DPORT/APB
        // MMIO address; `&mut self` on the `XtensaClockMmio` singleton enforces
        // exclusive RMW access and `XtensaClockMmio::take` discharges
        // bus/clock safety preconditions.
        unsafe { core::ptr::write_volatile(addr as *mut u32, val) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockClockMmio {
        regs: [(u32, u32); 32],
        regs_len: usize,
        log: [(u32, u32); 32],
        log_len: usize,
    }

    impl MockClockMmio {
        const fn new() -> Self {
            Self {
                regs: [(0, 0); 32],
                regs_len: 0,
                log: [(0, 0); 32],
                log_len: 0,
            }
        }

        fn seed(&mut self, addr: u32, val: u32) {
            for i in 0..self.regs_len {
                if self.regs[i].0 == addr {
                    self.regs[i].1 = val;
                    return;
                }
            }
            assert!(
                self.regs_len < self.regs.len(),
                "MockClockMmio register capacity ({}) exceeded",
                self.regs.len()
            );
            self.regs[self.regs_len] = (addr, val);
            self.regs_len += 1;
        }
        fn read_raw(&self, addr: u32) -> u32 {
            self.regs
                .iter()
                .take(self.regs_len)
                .find(|(reg, _)| *reg == addr)
                .map_or(0, |(_, val)| *val)
        }
    }

    impl ClockMmio for MockClockMmio {
        fn read_u32(&self, reg: ClockReadReg) -> u32 {
            self.read_raw(reg.addr())
        }

        fn write_u32(&mut self, reg: ClockWriteReg, val: u32) {
            let addr = reg.addr();
            self.seed(addr, val);
            assert!(
                self.log_len < self.log.len(),
                "MockClockMmio write log capacity ({}) exceeded",
                self.log.len()
            );
            self.log[self.log_len] = (addr, val);
            self.log_len += 1;
        }
    }

    struct MockWdtOptions0 {
        options0: u32,
    }

    impl crate::wdt::WdtMmio for MockWdtOptions0 {
        fn read_u32(&self, reg: crate::wdt::WdtReg) -> u32 {
            if reg == crate::wdt::WdtReg::RtcCntlOptions0 {
                self.options0
            } else {
                0
            }
        }

        fn write_u32(&mut self, reg: crate::wdt::WdtReg, val: u32) {
            assert_eq!(reg, crate::wdt::WdtReg::RtcCntlOptions0);
            self.options0 = val;
        }
    }

    #[test]
    fn test_uart0_clkdiv_arithmetic() {
        assert_eq!(uart0_clkdiv_for_115200(0), 0);

        // 40 MHz XTAL: 40_000_000 / 115_200 = 347 rem 25600; frac = 3
        let div_40m = uart0_clkdiv_for_115200(40_000_000);
        assert_eq!(div_40m & 0x000F_FFFF, 347);
        assert_eq!((div_40m >> 20) & 0x0F, 3);
        assert_eq!(div_40m, 347 | (3 << 20));

        // 80 MHz APB: 80_000_000 / 115_200 = 694 rem 51200; frac = 7
        let div_80m = uart0_clkdiv_for_115200(80_000_000);
        assert_eq!(div_80m & 0x000F_FFFF, 694);
        assert_eq!((div_80m >> 20) & 0x0F, 7);
        assert_eq!(div_80m, 694 | (7 << 20));
    }

    #[test]
    fn test_configure_ticks() {
        let mut mock = MockClockMmio::new();
        // 40 MHz XTAL, 80 MHz APB once on PLL: REF_TICK divisors 39 and 79.
        assert!(configure_ticks(&mut mock, 40, 80));

        assert_eq!(mock.log_len, 3);
        assert_eq!(mock.log[0], (SYSCON_XTAL_TICK_CONF_REG, 39));
        assert_eq!(mock.log[1], (SYSCON_PLL_TICK_CONF_REG, 79));
        assert_eq!(mock.log[2], (UART0_CLKDIV_REG, 347 | (3 << 20)));

        // Zero frequency skips writing UART0_CLKDIV_REG and clamps >256 to
        // 0xFF.
        let mut clamp_mock = MockClockMmio::new();
        clamp_mock.seed(UART0_CLKDIV_REG, 0x0012_3456);
        assert!(configure_ticks_apb(&mut clamp_mock, 320, 480, 0));
        assert_eq!(clamp_mock.log_len, 2);
        assert_eq!(clamp_mock.log[0], (SYSCON_XTAL_TICK_CONF_REG, 0xFF));
        assert_eq!(clamp_mock.log[1], (SYSCON_PLL_TICK_CONF_REG, 0xFF));
        assert_eq!(clamp_mock.read_raw(UART0_CLKDIV_REG), 0x0012_3456);
    }

    #[test]
    fn test_ref_tick_divisor() {
        assert_eq!(ref_tick_divisor(80), 79);
        assert_eq!(ref_tick_divisor(40), 39);
        assert_eq!(ref_tick_divisor(1), 0);
        assert_eq!(ref_tick_divisor(0), 0);
        assert_eq!(ref_tick_divisor(256), 255);
        assert_eq!(ref_tick_divisor(257), 255);
        assert_eq!(ref_tick_divisor(320), 255);
        assert_eq!(ref_tick_divisor(480), 255);
        assert_eq!(ref_tick_divisor(u32::MAX), 255);
    }

    #[test]
    fn test_rdid_validation_and_jedec_flash_size() {
        assert!(!is_valid_rdid(0));
        assert!(!is_valid_rdid(0x00FF_FFFF));
        assert!(!is_valid_rdid(0xFFFF_FFFF));
        assert!(!is_valid_rdid(0x0100_0000));
        assert!(!is_valid_rdid(0xFF00_0000));
        assert!(!is_valid_rdid(0x01EF_4016));
        assert!(is_valid_rdid(0x0000_0001));
        assert!(is_valid_rdid(0x00EF_4016));
        assert!(is_valid_rdid(0x00FF_FFFE));

        assert_eq!(decode_jedec_flash_size(0x00EF_4014), Some(1024 * 1024));
        assert_eq!(decode_jedec_flash_size(0x00EF_4015), Some(2 * 1024 * 1024));
        assert_eq!(decode_jedec_flash_size(0x00EF_4016), Some(4 * 1024 * 1024));
        assert_eq!(decode_jedec_flash_size(0x00EF_4017), Some(8 * 1024 * 1024));
        assert_eq!(decode_jedec_flash_size(0x00EF_4018), Some(16 * 1024 * 1024));
        assert_eq!(decode_jedec_flash_size(0x00EF_4019), Some(32 * 1024 * 1024));
        assert_eq!(decode_jedec_flash_size(0x00EF_401A), Some(64 * 1024 * 1024));
        assert_eq!(
            decode_jedec_flash_size(0x00EF_401B),
            Some(128 * 1024 * 1024)
        );
        // Reject < 1 MiB, > 128 MiB, and invalid RDIDs.
        assert_eq!(decode_jedec_flash_size(0x00EF_4013), None);
        assert_eq!(decode_jedec_flash_size(0x00EF_401C), None);
        assert_eq!(decode_jedec_flash_size(0), None);
        assert_eq!(decode_jedec_flash_size(0x00FF_FFFF), None);
        assert_eq!(decode_jedec_flash_size(0x01EF_4016), None);
    }

    #[test]
    fn test_flash_pkg_allowlist_and_dummy_cycle_routing() {
        for pkg in [0, 1, 7] {
            assert!(is_external_flash_pkg(pkg));
            assert!(flash_uses_gpio_matrix(0, pkg));
            assert!(!flash_uses_gpio_matrix(1, pkg));
            assert!(flash_uses_gpio_matrix(2, pkg));
        }
        // Embedded-flash (2, 4, 5, 6) and reserved/unknown (3, 8..=15) packages
        // must not reconfigure GPIO 6..11 or apply GPIO-matrix +1 dummy cycles
        // when spiconfig == 0.
        for pkg in [2, 3, 4, 5, 6, 8, 9, 15] {
            assert!(!is_external_flash_pkg(pkg));
            assert!(!flash_uses_gpio_matrix(0, pkg));
            assert!(!flash_uses_gpio_matrix(1, pkg));
            assert!(flash_uses_gpio_matrix(2, pkg));
        }

        assert_eq!(
            flash_40m_dummy_len_plus(true),
            ESP_ROM_SPIFLASH_DUMMY_LEN_PLUS_40M
        );
        assert_eq!(flash_40m_dummy_len_plus(false), 0);

        // Direct IO_MUX routing uses 0 extra dummy cycles
        // (SPIx_R_DIO_DUMMY_CYCLELEN = 1).
        let mut mock = MockClockMmio::new();
        configure_spi_flash_40m_dio_mmio_with_routing(&mut mock, false);
        assert_eq!(
            mock.read_u32(ClockReadReg::Spi0User1) & SPI_USR_DUMMY_CYCLELEN_MASK,
            SPI0_R_DIO_DUMMY_CYCLELEN
        );
        assert_eq!(
            mock.read_u32(ClockReadReg::Spi1User1) & SPI_USR_DUMMY_CYCLELEN_MASK,
            SPI1_R_DIO_DUMMY_CYCLELEN
        );
    }

    #[test]
    fn test_dig_dbias_240m_applies_efuse_vol_level_hp_inv() {
        assert_eq!(EFUSE_BLK0_RDATA5_REG, 0x3FF5_A014);
        assert_eq!(ClockReadReg::EfuseBlk0Rdata5.addr(), EFUSE_BLK0_RDATA5_REG);
        assert_eq!(EFUSE_RD_VOL_LEVEL_HP_INV_SHIFT, 22);
        assert_eq!(EFUSE_RD_VOL_LEVEL_HP_INV_MASK, 0x3 << 22);

        assert_eq!(dig_dbias_240m(0), DIG_DBIAS_1V25);
        assert_eq!(dig_dbias_240m(1 << 22), 6);
        assert_eq!(dig_dbias_240m(2 << 22), 5);
        assert_eq!(dig_dbias_240m(3 << 22), 4);
        // Bits outside [23:22] are ignored.
        assert_eq!(dig_dbias_240m(!(0x3 << 22)), DIG_DBIAS_1V25);
        assert_eq!(dig_dbias_240m(u32::MAX), 4);

        let mut mock = MockClockMmio::new();
        mock.seed(EFUSE_BLK0_RDATA5_REG, 2 << 22);
        mock.seed(RTC_CNTL_REG, 0x5678_0000 | RTC_DIG_DBIAS_WAK_MASK);
        bbpll_set_dbias_240m_mmio(&mut mock);
        assert_eq!(
            mock.read_u32(ClockReadReg::RtcCntl),
            0x5678_0000 | (5 << RTC_DIG_DBIAS_WAK_SHIFT)
        );
    }

    #[test]
    fn test_configure_spi_flash_40m_dio_mmio_sets_and_preserves_bits() {
        let mut mock = MockClockMmio::new();
        // Seed unrelated upper/lower bits plus conflicting QIO/QUAD/DUAL flags.
        mock.seed(
            SPI0_CTRL_REG,
            (1 << 26) | SPI_FREAD_QIO | SPI_FREAD_QUAD | SPI_FREAD_DUAL,
        );
        mock.seed(
            SPI1_CTRL_REG,
            (1 << 25) | SPI_FREAD_QIO | SPI_FREAD_QUAD | SPI_FREAD_DUAL,
        );
        mock.seed(SPI0_USER1_REG, (0x123 << 8) | (11 << 26) | 0x87);
        mock.seed(SPI0_USER_REG, (1 << 12) | SPI_CK_OUT_EDGE);
        mock.seed(SPI0_CTRL2_REG, 0xABCD_00FF);
        mock.seed(SPI1_USER1_REG, (0x456 << 8) | (15 << 26) | 0x42);
        mock.seed(SPI1_USER_REG, (1 << 31) | SPI_CK_OUT_EDGE);
        mock.seed(SPI1_CTRL2_REG, 0x5555_00FF);

        configure_spi_flash_40m_dio_mmio(&mut mock);

        assert_eq!(mock.log_len, 8);
        let spi0_ctrl = mock.read_u32(ClockReadReg::Spi0Ctrl);
        assert_eq!(spi0_ctrl, (1 << 26) | SPI_FASTRD_MODE | SPI_FREAD_DIO);
        assert_eq!(
            spi0_ctrl & (SPI_FASTRD_MODE | SPI_FREAD_DIO),
            SPI_FASTRD_MODE | SPI_FREAD_DIO
        );
        assert_eq!(
            spi0_ctrl & (SPI_FREAD_QIO | SPI_FREAD_QUAD | SPI_FREAD_DUAL),
            0
        );

        let spi0_user1 = mock.read_u32(ClockReadReg::Spi0User1);
        assert_eq!(
            spi0_user1 & SPI_USR_DUMMY_CYCLELEN_MASK,
            SPI0_R_DIO_DUMMY_CYCLELEN + u32::from(ESP_ROM_SPIFLASH_DUMMY_LEN_PLUS_40M)
        );
        assert_eq!(
            spi0_user1 >> SPI_USR_ADDR_BITLEN_SHIFT,
            SPI0_R_DIO_ADDR_BITSLEN
        );
        assert_eq!(
            spi0_user1,
            (0x123 << 8) | (SPI0_R_DIO_ADDR_BITSLEN << SPI_USR_ADDR_BITLEN_SHIFT) | 2
        );

        // Assert SPI0_USER_REG clears SPI_CK_OUT_EDGE and sets SPI_USR_DUMMY
        // along with CS timing.
        let spi0_user = mock.read_u32(ClockReadReg::Spi0User);
        assert_eq!(spi0_user & SPI_CK_OUT_EDGE, 0);
        assert!((spi0_user & SPI_USR_DUMMY) != 0);
        assert!((spi0_user & SPI_CS_SETUP) != 0);
        assert!((spi0_user & SPI_CS_HOLD) != 0);
        assert_eq!(
            spi0_user,
            (1 << 12) | SPI_USR_DUMMY | SPI_CS_SETUP | SPI_CS_HOLD
        );
        assert_eq!(mock.read_u32(ClockReadReg::Spi0Ctrl2), 0xABCD_0010);

        // Assert SPI1_CTRL_REG, SPI1_USER1_REG, SPI1_USER_REG, and
        // SPI1_CTRL2_REG are configured consistently for 40 MHz DIO mode.
        let spi1_ctrl = mock.read_u32(ClockReadReg::Spi1Ctrl);
        assert_eq!(spi1_ctrl, (1 << 25) | SPI_FASTRD_MODE | SPI_FREAD_DIO);
        assert_eq!(
            spi1_ctrl & (SPI_FASTRD_MODE | SPI_FREAD_DIO),
            SPI_FASTRD_MODE | SPI_FREAD_DIO
        );
        assert_eq!(
            spi1_ctrl & (SPI_FREAD_QIO | SPI_FREAD_QUAD | SPI_FREAD_DUAL),
            0
        );

        let spi1_user1 = mock.read_u32(ClockReadReg::Spi1User1);
        assert_eq!(
            spi1_user1 & SPI_USR_DUMMY_CYCLELEN_MASK,
            SPI1_R_DIO_DUMMY_CYCLELEN + u32::from(ESP_ROM_SPIFLASH_DUMMY_LEN_PLUS_40M)
        );
        assert_eq!(
            spi1_user1 >> SPI_USR_ADDR_BITLEN_SHIFT,
            SPI1_R_DIO_ADDR_BITSLEN
        );
        assert_eq!(
            spi1_user1,
            (0x456 << 8) | (SPI1_R_DIO_ADDR_BITSLEN << SPI_USR_ADDR_BITLEN_SHIFT) | 2
        );

        let spi1_user = mock.read_u32(ClockReadReg::Spi1User);
        assert_eq!(spi1_user & SPI_CK_OUT_EDGE, 0);
        assert!((spi1_user & SPI_USR_DUMMY) != 0);
        assert!((spi1_user & SPI_CS_SETUP) != 0);
        assert!((spi1_user & SPI_CS_HOLD) != 0);
        assert_eq!(
            spi1_user,
            (1 << 31) | SPI_USR_DUMMY | SPI_CS_SETUP | SPI_CS_HOLD
        );
        assert_eq!(mock.read_u32(ClockReadReg::Spi1Ctrl2), 0x5555_0010);
    }

    #[test]
    fn test_configure_spi_flash_40m_dio_converges_spi1_from_all_initial_read_modes() {
        assert_eq!(ESP_ROM_SPIFLASH_DIO_MODE, 2);

        let initial_modes = [
            0,                                // Slow Read
            SPI_FASTRD_MODE,                  // Fast Read
            SPI_FASTRD_MODE | SPI_FREAD_DUAL, // DOUT
            SPI_FASTRD_MODE | SPI_FREAD_QUAD, // QOUT
            SPI_FASTRD_MODE | SPI_FREAD_QIO,  // QIO
            SPI_FASTRD_MODE | SPI_FREAD_DIO,  // DIO
        ];

        for initial_mode in initial_modes {
            let mut mock = MockClockMmio::new();
            mock.seed(SPI0_CTRL_REG, initial_mode);
            mock.seed(SPI1_CTRL_REG, initial_mode);
            mock.seed(SPI0_USER1_REG, 0);
            mock.seed(SPI1_USER1_REG, 0);
            mock.seed(SPI0_USER_REG, SPI_CK_OUT_EDGE);
            mock.seed(SPI1_USER_REG, SPI_CK_OUT_EDGE);

            configure_spi_flash_40m_dio_mmio(&mut mock);

            assert_eq!(
                mock.read_u32(ClockReadReg::Spi1Ctrl),
                mock.read_u32(ClockReadReg::Spi0Ctrl),
                "SPI1_CTRL_REG must match SPI0_CTRL_REG from initial mode {initial_mode:#x}"
            );
            assert_eq!(
                mock.read_u32(ClockReadReg::Spi1Ctrl),
                SPI_FASTRD_MODE | SPI_FREAD_DIO
            );
            assert_eq!(
                mock.read_u32(ClockReadReg::Spi1User1),
                mock.read_u32(ClockReadReg::Spi0User1)
            );
            assert_eq!(
                mock.read_u32(ClockReadReg::Spi1User),
                mock.read_u32(ClockReadReg::Spi0User)
            );
            assert_eq!(
                mock.read_u32(ClockReadReg::Spi1Ctrl2),
                mock.read_u32(ClockReadReg::Spi0Ctrl2)
            );
        }
    }

    #[test]
    fn test_bbpll_iomux_and_rdid_helpers() {
        assert_eq!(swap_rdid_24bit(0x0016_40EF), 0x00EF_4016);

        let mut mock = MockClockMmio::new();
        configure_ticks_apb(&mut mock, 40, 80, 80);
        assert_eq!(mock.log_len, 3);
        assert_eq!(mock.log[0], (SYSCON_XTAL_TICK_CONF_REG, 39));
        assert_eq!(mock.log[1], (SYSCON_PLL_TICK_CONF_REG, 79));
        assert_eq!(mock.log[2], (UART0_CLKDIV_REG, 694 | (7 << 20)));

        let mut wdt_mock = MockWdtOptions0 {
            options0: 0x1230_0000 | RTC_OPTIONS0_BBPLL_PD_MASK,
        };
        bbpll_clear_pd_mmio(&mut wdt_mock);
        assert_eq!(wdt_mock.options0, 0x1230_0000);

        mock.seed(RTC_CNTL_REG, 0x5678_0000);
        bbpll_set_dbias_1v25_mmio(&mut mock);
        let expected_reg = 0x5678_0000 | (DIG_DBIAS_1V25 << RTC_DIG_DBIAS_WAK_SHIFT);
        assert_eq!(mock.read_u32(ClockReadReg::RtcCntl), expected_reg);

        mock.seed(DPORT_CPU_PER_CONF_REG, 0x9ABC_0000);
        mock.seed(RTC_CNTL_CLK_CONF_REG, 0xC6F0_0000 | RTC_SOC_CLK_SEL_MASK);
        switch_cpu_240m_pll_mmio(&mut mock);
        assert_eq!(
            mock.read_u32(ClockReadReg::DportCpuPerConf),
            0x9ABC_0000 | DPORT_CPUPERIOD_240M
        );
        let expected_clk_conf = 0xC6F0_0000 | (RTC_SOC_CLK_PLL << RTC_SOC_CLK_SEL_SHIFT);
        assert_eq!(
            mock.read_u32(ClockReadReg::RtcCntlClkConf),
            expected_clk_conf
        );

        for reg in [
            IO_MUX_GPIO7_REG,
            IO_MUX_GPIO8_REG,
            IO_MUX_GPIO9_REG,
            IO_MUX_GPIO10_REG,
            IO_MUX_GPIO11_REG,
        ] {
            mock.seed(reg, 0x1111_0000);
        }
        mock.seed(IO_MUX_GPIO6_REG, 0x2222_0000);
        configure_flash_iomux_mmio(&mut mock);

        for reg in [
            ClockReadReg::IoMuxGpio7,
            ClockReadReg::IoMuxGpio8,
            ClockReadReg::IoMuxGpio9,
            ClockReadReg::IoMuxGpio10,
            ClockReadReg::IoMuxGpio11,
        ] {
            assert_eq!(
                mock.read_u32(reg),
                0x1111_0000 | (2 << IO_MUX_MCU_SEL_SHIFT)
            );
        }
        assert_eq!(
            mock.read_u32(ClockReadReg::IoMuxGpio6),
            0x2222_0000 | (1 << IO_MUX_MCU_SEL_SHIFT) | (2 << IO_MUX_FUN_DRV_SHIFT)
        );

        mock.seed(SPI1_CTRL_REG, 0xFFFF_FFFF);
        mock.seed(SPI1_USER_REG, 0xFFFF_FFFF);
        mock.seed(SPI1_USER1_REG, 0xFFFF_FFFF);
        mock.seed(SPI1_USER2_REG, 0xFFFF_FFFF);
        mock.seed(SPI1_MOSI_DLEN_REG, 0xFFFF_FFFF);
        mock.seed(SPI1_MISO_DLEN_REG, 0xFFFF_FFFF);
        spi1_setup_rdid_mmio(&mut mock);

        assert_eq!(mock.read_u32(ClockReadReg::Spi1Ctrl), 0);
        assert_eq!(
            mock.read_u32(ClockReadReg::Spi1User),
            SPI_USR_COMMAND_BIT | SPI_USR_MISO_BIT
        );
        assert_eq!(mock.read_u32(ClockReadReg::Spi1User1), 0);
        assert_eq!(mock.read_u32(ClockReadReg::Spi1User2), SPI_RDID_USER2_VAL);
        assert_eq!(mock.read_u32(ClockReadReg::Spi1MosiDlen), 0);
        assert_eq!(mock.read_u32(ClockReadReg::Spi1MisoDlen), 23);
    }

    #[test]
    fn test_clock_reg_enums_singleton_and_eco3_pkg_ver() {
        for reg in ClockReadReg::ALL {
            let addr = reg.addr();
            assert_eq!(addr & 3, 0);
            assert!(
                (ESP32_DPORT_MMIO_START..=ESP32_DPORT_MMIO_END).contains(&addr)
                    || (ESP32_APB_MMIO_START..=ESP32_APB_MMIO_END).contains(&addr)
            );
            assert_ne!(addr, RTC_CNTL_OPTIONS0_REG);
            assert_ne!(addr, crate::gpio16::IO_MUX_GPIO16_REG);
        }
        for reg in ClockWriteReg::ALL {
            let addr = reg.addr();
            assert_eq!(addr & 3, 0);
            assert_ne!(addr, EFUSE_BLK0_RDATA3_REG);
            assert_ne!(addr, EFUSE_BLK0_RDATA5_REG);
            assert_ne!(addr, UART0_STATUS_REG);
            assert_ne!(addr, SPI1_EXT2_REG);
            assert_ne!(addr, RTC_CNTL_OPTIONS0_REG);
        }

        let prod_src = include_str!("clock_spi_psram.rs")
            .split("#[cfg(test)]")
            .next()
            .expect("clock_spi_psram.rs production source");
        assert!(!prod_src.contains("pub struct XtensaClockMmio;"));
        assert!(prod_src.contains("static XTENSA_CLOCK_MMIO_TAKEN: AtomicBool"));
        assert!(prod_src.contains("pub unsafe fn take() -> Option<Self>"));
        assert!(!prod_src.contains("is_allowed_clock_mmio_reg"));
        assert!(!prod_src.contains("Cache_Read_Disable_rom"));
        assert!(!prod_src.contains("Cache_Flush_rom"));
        assert!(prod_src.contains("cache.with_pro_cache_disabled"));

        // 4-bit ECO3 pkg_ver folds bit 2 into bit 3
        assert_eq!(decode_efuse_pkg_ver(0), 0);
        assert_eq!(decode_efuse_pkg_ver(0b101 << 9), 5);
        assert_eq!(decode_efuse_pkg_ver((0b010 << 9) | (1 << 2)), 0b1010);
        assert_eq!(decode_efuse_pkg_ver((0b111 << 9) | (1 << 2)), 15);
    }

    struct RdidMockMmio {
        inner: MockClockMmio,
        clear_cmd_on_write: bool,
        rdid_response: u32,
        uart_busy_polls_left: core::cell::Cell<u32>,
        spi_cmd_busy_polls_left: core::cell::Cell<u32>,
        spi_fsm_busy_polls_left: core::cell::Cell<u32>,
        last_raw_cmd_written: Option<u32>,
    }

    impl RdidMockMmio {
        fn new(clear_cmd_on_write: bool, rdid_response: u32) -> Self {
            Self {
                inner: MockClockMmio::new(),
                clear_cmd_on_write,
                rdid_response,
                uart_busy_polls_left: core::cell::Cell::new(0),
                spi_cmd_busy_polls_left: core::cell::Cell::new(0),
                spi_fsm_busy_polls_left: core::cell::Cell::new(0),
                last_raw_cmd_written: None,
            }
        }
    }

    impl ClockMmio for RdidMockMmio {
        fn read_u32(&self, reg: ClockReadReg) -> u32 {
            if reg == ClockReadReg::Uart0Status {
                let left = self.uart_busy_polls_left.get();
                if left > 0 {
                    self.uart_busy_polls_left.set(left - 1);
                    return 1 << 16; // TXFIFO_CNT = 1
                }
                return 0;
            }
            if reg == ClockReadReg::Spi1Cmd {
                let left = self.spi_cmd_busy_polls_left.get();
                if left > 0 {
                    self.spi_cmd_busy_polls_left.set(left - 1);
                    return self.inner.read_u32(reg) | (1 << 31);
                }
            }
            if reg == ClockReadReg::Spi1Ext2 {
                let left = self.spi_fsm_busy_polls_left.get();
                if left > 0 {
                    self.spi_fsm_busy_polls_left.set(left - 1);
                    return 0x5; // Non-zero SPI_ST FSM state
                }
            }
            self.inner.read_u32(reg)
        }

        fn write_u32(&mut self, reg: ClockWriteReg, val: u32) {
            if matches!(
                reg,
                ClockWriteReg::RtcCntlClkConf | ClockWriteReg::Uart0Clkdiv
            ) {
                assert_eq!(
                    self.uart_busy_polls_left.get(),
                    0,
                    "UART0 TX must be drained before writing register {reg:?}"
                );
            }
            if reg == ClockWriteReg::Spi1Cmd {
                self.last_raw_cmd_written = Some(val);
            }
            if reg == ClockWriteReg::Spi1Cmd && (val & SPI_USR_BIT) != 0 && self.clear_cmd_on_write
            {
                self.inner.write_u32(reg, val & !SPI_USR_BIT);
                self.inner.seed(SPI1_W0_REG, self.rdid_response);
            } else {
                self.inner.write_u32(reg, val);
            }
        }
    }

    #[test]
    fn test_spi1_rdid_restores_dlen_rejects_invalid_and_aborts_on_timeout() {
        // 1. Valid RDID succeeds, writes SPI_USR_BIT directly (no RMW), waits
        //    for initial CMD/FSM idle, and restores CTRL/USER*/MOSI/MISO_DLEN.
        let mut mock = RdidMockMmio::new(true, 0x0016_40EF);
        mock.inner.seed(SPI1_CTRL_REG, 0xAAAA_0001);
        mock.inner.seed(SPI1_USER_REG, 0xAAAA_0002);
        mock.inner.seed(SPI1_USER1_REG, 0xAAAA_0003);
        mock.inner.seed(SPI1_USER2_REG, 0xAAAA_0004);
        mock.inner.seed(SPI1_MOSI_DLEN_REG, 0x0000_0055);
        mock.inner.seed(SPI1_MISO_DLEN_REG, 0x0000_00AA);
        mock.inner.seed(SPI1_CMD_REG, 0x0000_005A);
        mock.spi_cmd_busy_polls_left.set(2);
        mock.spi_fsm_busy_polls_left.set(2);

        let rdid = spi1_read_rdid_mmio(&mut mock, 16).expect("valid rdid");
        assert_eq!(rdid, 0x00EF_4016);
        assert_eq!(mock.last_raw_cmd_written, Some(SPI_USR_BIT));
        assert_eq!(mock.spi_cmd_busy_polls_left.get(), 0);
        assert_eq!(mock.spi_fsm_busy_polls_left.get(), 0);
        assert_eq!(mock.inner.read_u32(ClockReadReg::Spi1Ctrl), 0xAAAA_0001);
        assert_eq!(mock.inner.read_u32(ClockReadReg::Spi1User), 0xAAAA_0002);
        assert_eq!(mock.inner.read_u32(ClockReadReg::Spi1User1), 0xAAAA_0003);
        assert_eq!(mock.inner.read_u32(ClockReadReg::Spi1User2), 0xAAAA_0004);
        assert_eq!(mock.inner.read_u32(ClockReadReg::Spi1MosiDlen), 0x0000_0055);
        assert_eq!(mock.inner.read_u32(ClockReadReg::Spi1MisoDlen), 0x0000_00AA);

        // 2. max_polls == 0 returns InvalidPollBound without touching SPI1.
        let mut zero_mock = RdidMockMmio::new(true, 0x0016_40EF);
        zero_mock.inner.seed(SPI1_CTRL_REG, 0xCAFE_BABE);
        assert_eq!(
            spi1_read_rdid_mmio(&mut zero_mock, 0),
            Err(ClockSpiError::InvalidPollBound)
        );
        assert_eq!(zero_mock.inner.log_len, 0);
        assert_eq!(
            zero_mock.inner.read_u32(ClockReadReg::Spi1Ctrl),
            0xCAFE_BABE
        );

        // 3. Busy SPI1_EXT2_REG FSM before setup returns SpiBusyTimeout without
        //    mutating any SPI1 register.
        let mut busy_fsm = RdidMockMmio::new(true, 0x0016_40EF);
        busy_fsm.inner.seed(SPI1_CTRL_REG, 0x1357_2468);
        busy_fsm.spi_fsm_busy_polls_left.set(100);
        assert_eq!(
            spi1_read_rdid_mmio(&mut busy_fsm, 4),
            Err(ClockSpiError::SpiBusyTimeout)
        );
        assert_eq!(busy_fsm.inner.log_len, 0);
        assert_eq!(busy_fsm.inner.read_u32(ClockReadReg::Spi1Ctrl), 0x1357_2468);

        // 4. Invalid RDID (0 and 0x00FF_FFFF) returns InvalidRdid after
        //    restoring saved registers.
        for bad_raw in [0x0000_0000, 0x00FF_FFFF] {
            let mut bad_mock = RdidMockMmio::new(true, bad_raw);
            bad_mock.inner.seed(SPI1_MOSI_DLEN_REG, 0x0000_0077);
            bad_mock.inner.seed(SPI1_MISO_DLEN_REG, 0x0000_0088);
            assert_eq!(
                spi1_read_rdid_mmio(&mut bad_mock, 16),
                Err(ClockSpiError::InvalidRdid)
            );
            assert_eq!(
                bad_mock.inner.read_u32(ClockReadReg::Spi1MosiDlen),
                0x0000_0077
            );
            assert_eq!(
                bad_mock.inner.read_u32(ClockReadReg::Spi1MisoDlen),
                0x0000_0088
            );
        }

        // 5. Post-launch timeout returns SpiBusyTimeout without mutating
        //    registers after SPI_USR.
        let mut timeout_mock = RdidMockMmio::new(false, 0x0016_40EF);
        timeout_mock.inner.seed(SPI1_CTRL_REG, 0x1234_5678);
        assert_eq!(
            spi1_read_rdid_mmio(&mut timeout_mock, 8),
            Err(ClockSpiError::SpiBusyTimeout)
        );
        // Last write must be SPI1_CMD_REG (no post-timeout register restores)
        assert_eq!(
            timeout_mock.inner.log[timeout_mock.inner.log_len - 1].0,
            SPI1_CMD_REG
        );
        assert_eq!(timeout_mock.last_raw_cmd_written, Some(SPI_USR_BIT));
        // As documented: on timeout SPI1 is left in the RDID setup state (the
        // still-pending transfer is not reconfigured under the hardware).
        assert_eq!(timeout_mock.inner.read_u32(ClockReadReg::Spi1Ctrl), 0);
        assert_eq!(
            timeout_mock.inner.read_u32(ClockReadReg::Spi1User2),
            SPI_RDID_USER2_VAL
        );
        assert_ne!(
            timeout_mock.inner.read_u32(ClockReadReg::Spi1Cmd) & SPI_USR_BIT,
            0
        );
    }

    #[test]
    fn test_switch_cpu_240m_drains_uart0_tx_before_clkdiv() {
        let mut mock = RdidMockMmio::new(true, 0);
        mock.uart_busy_polls_left.set(3);
        assert!(switch_cpu_240m_pll_mmio(&mut mock));
        assert_eq!(mock.uart_busy_polls_left.get(), 0);
        assert_eq!(mock.inner.read_raw(UART0_CLKDIV_REG), 694 | (7 << 20));
    }

    #[test]
    fn test_switch_cpu_to_xtal_if_pll_mmio() {
        // When already on XTAL, leaves registers untouched.
        let mut xtal_mock = RdidMockMmio::new(true, 0);
        xtal_mock.inner.seed(
            RTC_CNTL_CLK_CONF_REG,
            0x0200_0000 | (RTC_SOC_CLK_XTAL << RTC_SOC_CLK_SEL_SHIFT),
        );
        let res_noop = switch_cpu_to_xtal_if_pll_mmio(&mut xtal_mock);
        assert!(!res_noop.switched_from_pll);
        assert!(res_noop.uart_drained);
        assert_eq!(xtal_mock.inner.log_len, 0);

        // When on PLL, drains UART0 TX before switching to XTAL and sets 40 MHz
        // UART0 divider.
        let mut pll_mock = RdidMockMmio::new(true, 0);
        pll_mock.inner.seed(
            RTC_CNTL_CLK_CONF_REG,
            0x0200_0000 | (RTC_SOC_CLK_PLL << RTC_SOC_CLK_SEL_SHIFT),
        );
        pll_mock.uart_busy_polls_left.set(2);
        let res_switch = switch_cpu_to_xtal_if_pll_mmio(&mut pll_mock);
        assert!(res_switch.switched_from_pll);
        assert!(res_switch.uart_drained);
        assert_eq!(pll_mock.uart_busy_polls_left.get(), 0);
        assert_eq!(
            pll_mock.inner.read_u32(ClockReadReg::RtcCntlClkConf),
            0x0200_0000 | (RTC_SOC_CLK_XTAL << RTC_SOC_CLK_SEL_SHIFT)
        );
        assert_eq!(pll_mock.inner.read_raw(UART0_CLKDIV_REG), 347 | (3 << 20));
    }

    #[test]
    #[should_panic(expected = "MockClockMmio register capacity")]
    fn test_mock_clock_mmio_panics_on_register_overflow() {
        let mut mock = MockClockMmio::new();
        for i in 0..=32u32 {
            mock.seed(0x3FF4_0000 + i * 4, i);
        }
    }

    #[test]
    #[should_panic(expected = "MockClockMmio write log capacity")]
    fn test_mock_clock_mmio_panics_on_log_overflow() {
        let mut mock = MockClockMmio::new();
        for i in 0..=32u32 {
            mock.write_u32(ClockWriteReg::Uart0Clkdiv, i);
        }
    }

    #[test]
    fn test_parse_e9_spi_header_modes_and_speeds() {
        let qio_80 = [0xE9, 2, 0x00, 0x2F];
        assert_eq!(
            SpiFlashHeaderConfig::from_e9_header(&qio_80),
            Some(SpiFlashHeaderConfig {
                mode: SpiFlashMode::Qio,
                speed: SpiFlashSpeed::Mhz80,
            })
        );
        let qout_40 = [0xE9, 2, 0x01, 0x20];
        assert_eq!(
            SpiFlashHeaderConfig::from_e9_header(&qout_40),
            Some(SpiFlashHeaderConfig {
                mode: SpiFlashMode::Qout,
                speed: SpiFlashSpeed::Mhz40,
            })
        );
        let dio_26 = [0xE9, 2, 0x02, 0x11];
        assert_eq!(
            SpiFlashHeaderConfig::from_e9_header(&dio_26),
            Some(SpiFlashHeaderConfig {
                mode: SpiFlashMode::Dio,
                speed: SpiFlashSpeed::Mhz26,
            })
        );
        let dout_20 = [0xE9, 2, 0x03, 0x02];
        assert_eq!(
            SpiFlashHeaderConfig::from_e9_header(&dout_20),
            Some(SpiFlashHeaderConfig {
                mode: SpiFlashMode::Dout,
                speed: SpiFlashSpeed::Mhz20,
            })
        );

        assert_eq!(SpiFlashHeaderConfig::from_e9_header(&[0xEA, 2, 0, 0]), None);
        assert_eq!(SpiFlashHeaderConfig::from_e9_header(&[0xE9, 2, 9, 0]), None);
        assert_eq!(SpiFlashHeaderConfig::from_e9_header(&[0xE9, 2, 0, 7]), None);
        assert_eq!(SpiFlashHeaderConfig::from_e9_header(&[0xE9, 2, 0]), None);
    }

    #[test]
    fn test_configure_spi_flash_modes_speeds_and_dummy_cycles() {
        let cases = [
            (
                SpiFlashMode::Qio,
                SpiFlashSpeed::Mhz80,
                true,
                SPI_CLK_EQU_SYSCLK,
                SPI_FASTRD_MODE | SPI_FREAD_QIO,
                SPI0_R_QIO_ADDR_BITSLEN,
                SPI0_R_QIO_DUMMY_CYCLELEN + u32::from(ESP_ROM_SPIFLASH_DUMMY_LEN_PLUS_80M),
            ),
            (
                SpiFlashMode::Qio,
                SpiFlashSpeed::Mhz80,
                false,
                SPI_CLK_EQU_SYSCLK,
                SPI_FASTRD_MODE | SPI_FREAD_QIO,
                SPI0_R_QIO_ADDR_BITSLEN,
                SPI0_R_QIO_DUMMY_CYCLELEN,
            ),
            (
                SpiFlashMode::Qout,
                SpiFlashSpeed::Mhz80,
                true,
                SPI_CLK_EQU_SYSCLK,
                SPI_FASTRD_MODE | SPI_FREAD_QUAD,
                SPI0_R_FAST_ADDR_BITSLEN,
                SPI0_R_FAST_DUMMY_CYCLELEN + u32::from(ESP_ROM_SPIFLASH_DUMMY_LEN_PLUS_80M),
            ),
            (
                SpiFlashMode::Dout,
                SpiFlashSpeed::Mhz40,
                true,
                (1 << 12) | 1,
                SPI_FASTRD_MODE | SPI_FREAD_DUAL,
                SPI0_R_FAST_ADDR_BITSLEN,
                SPI0_R_FAST_DUMMY_CYCLELEN + u32::from(ESP_ROM_SPIFLASH_DUMMY_LEN_PLUS_40M),
            ),
            (
                SpiFlashMode::Dio,
                SpiFlashSpeed::Mhz40,
                false,
                (1 << 12) | 1,
                SPI_FASTRD_MODE | SPI_FREAD_DIO,
                SPI0_R_DIO_ADDR_BITSLEN,
                SPI0_R_DIO_DUMMY_CYCLELEN,
            ),
        ];

        for (mode, speed, gpio_matrix, exp_clk, exp_ctrl, exp_addr, exp_dummy) in cases {
            let mut mock = MockClockMmio::new();
            configure_spi_flash_mmio(&mut mock, SpiFlashHeaderConfig { mode, speed }, gpio_matrix);
            assert_eq!(mock.read_u32(ClockReadReg::Spi0Clock), exp_clk);
            assert_eq!(mock.read_u32(ClockReadReg::Spi1Clock), exp_clk);
            assert_eq!(mock.read_u32(ClockReadReg::Spi0Ctrl), exp_ctrl);
            assert_eq!(mock.read_u32(ClockReadReg::Spi1Ctrl), exp_ctrl);
            let exp_user1 = (exp_addr << SPI_USR_ADDR_BITLEN_SHIFT) | exp_dummy;
            assert_eq!(mock.read_u32(ClockReadReg::Spi0User1), exp_user1);
            assert_eq!(mock.read_u32(ClockReadReg::Spi1User1), exp_user1);
            assert_eq!(
                mock.read_u32(ClockReadReg::Spi0User),
                SPI_USR_DUMMY | SPI_CS_SETUP | SPI_CS_HOLD
            );
            assert_eq!(
                mock.read_u32(ClockReadReg::Spi0Ctrl2),
                SPI_HOLD_TIME_1_CYCLE
            );
        }
    }

    struct QeMockMmio {
        inner: MockClockMmio,
        sr1: core::cell::Cell<u8>,
        sr2: core::cell::Cell<u8>,
        wren: core::cell::Cell<bool>,
        write_count: core::cell::Cell<u32>,
        ignore_writes: bool,
    }

    impl QeMockMmio {
        fn new(sr1: u8, sr2: u8) -> Self {
            Self {
                inner: MockClockMmio::new(),
                sr1: core::cell::Cell::new(sr1),
                sr2: core::cell::Cell::new(sr2),
                wren: core::cell::Cell::new(false),
                write_count: core::cell::Cell::new(0),
                ignore_writes: false,
            }
        }
    }

    impl ClockMmio for QeMockMmio {
        fn read_u32(&self, reg: ClockReadReg) -> u32 {
            self.inner.read_u32(reg)
        }

        fn write_u32(&mut self, reg: ClockWriteReg, val: u32) {
            self.inner.seed(reg.addr(), val);
            if reg == ClockWriteReg::Spi1Cmd && (val & SPI_USR_BIT) != 0 {
                let cmd = (self.inner.read_u32(ClockReadReg::Spi1User2) & 0xFF) as u8;
                let w0 = self.inner.read_u32(ClockReadReg::Spi1W0);
                match cmd {
                    SPI_FLASH_CMD_RDSR => {
                        self.inner.seed(SPI1_W0_REG, u32::from(self.sr1.get()));
                    }
                    SPI_FLASH_CMD_RDSR2 => {
                        self.inner.seed(SPI1_W0_REG, u32::from(self.sr2.get()));
                    }
                    SPI_FLASH_CMD_WREN => {
                        self.wren.set(true);
                    }
                    SPI_FLASH_CMD_WRSR => {
                        if self.wren.replace(false) && !self.ignore_writes {
                            self.sr1.set((w0 & 0xFF) as u8);
                            if self.inner.read_u32(ClockReadReg::Spi1MosiDlen) >= 15 {
                                self.sr2.set(((w0 >> 8) & 0xFF) as u8);
                            }
                            self.write_count.set(self.write_count.get() + 1);
                        }
                    }
                    SPI_FLASH_CMD_WRSR2 if self.wren.replace(false) && !self.ignore_writes => {
                        self.sr2.set((w0 & 0xFF) as u8);
                        self.write_count.set(self.write_count.get() + 1);
                    }
                    _ => {}
                }
                self.inner.seed(SPI1_CMD_REG, 0);
            }
        }
    }

    #[test]
    fn test_enable_quad_flash_mmio_handles_sr2_sr1_and_already_enabled() {
        // Winbond (0xEF): writes SR2 bit 1 via WRSR2 (0x31).
        let mut wb = QeMockMmio::new(0x00, 0x00);
        assert_eq!(enable_quad_flash_mmio(&mut wb, 0x00EF_4016, 16), Ok(true));
        assert_eq!(wb.sr2.get(), SPI_FLASH_SR2_QE_BIT);
        assert_eq!(wb.write_count.get(), 1);

        // Already enabled skips WREN/WRSR2.
        assert_eq!(enable_quad_flash_mmio(&mut wb, 0x00EF_4016, 16), Ok(false));
        assert_eq!(wb.write_count.get(), 1);

        // Macronix (0xC2): writes SR1 bit 6 via WRSR (0x01).
        let mut mx = QeMockMmio::new(0x00, 0x00);
        assert_eq!(enable_quad_flash_mmio(&mut mx, 0x00C2_2016, 16), Ok(true));
        assert_eq!(mx.sr1.get(), SPI_FLASH_SR1_QE_BIT);
        assert_eq!(mx.write_count.get(), 1);

        // EON (0x1C): writes 16-bit SR1|SR2 via WRSR (0x01).
        let mut eon = QeMockMmio::new(0x04, 0x00);
        assert_eq!(enable_quad_flash_mmio(&mut eon, 0x001C_7016, 16), Ok(true));
        assert_eq!(eon.sr1.get(), 0x04);
        assert_eq!(eon.sr2.get(), SPI_FLASH_SR2_QE_BIT);

        // Readback failure returns RomSpiError.
        let mut bad = QeMockMmio::new(0x00, 0x00);
        bad.ignore_writes = true;
        assert_eq!(
            enable_quad_flash_mmio(&mut bad, 0x00EF_4016, 16),
            Err(ClockSpiError::RomSpiError)
        );
    }

    #[test]
    fn clock_reg_tables_and_mmio_bounds_are_valid() {
        const FORBIDDEN_CROSS_DOMAIN: [u32; 6] = [
            RTC_CNTL_OPTIONS0_REG,
            crate::gpio16::IO_MUX_GPIO16_REG,
            crate::gpio16::RTC_IO_DIG_PAD_HOLD_REG,
            crate::gpio16::GPIO_OUT_W1TS_REG,
            crate::gpio16::GPIO_FUNC16_OUT_SEL_CFG_REG,
            crate::gpio16::GPIO_ENABLE_W1TS_REG,
        ];
        const READ_ONLY_REGS: [u32; 4] = [
            EFUSE_BLK0_RDATA3_REG,
            EFUSE_BLK0_RDATA5_REG,
            UART0_STATUS_REG,
            SPI1_EXT2_REG,
        ];

        for reg in ClockReadReg::ALL {
            let addr = verified_clock_mmio_addr(reg.addr());
            assert_eq!(addr, reg as u32);
            for forbidden in FORBIDDEN_CROSS_DOMAIN {
                assert_ne!(addr, forbidden);
            }
        }

        for reg in ClockWriteReg::ALL {
            let addr = verified_clock_mmio_addr(reg.addr());
            assert_eq!(addr, reg as u32);
            for forbidden in FORBIDDEN_CROSS_DOMAIN {
                assert_ne!(addr, forbidden);
            }
            for ro_reg in READ_ONLY_REGS {
                assert_ne!(addr, ro_reg);
            }
        }
    }

    struct RtcCaliMock {
        inner: MockClockMmio,
        cycles: u32,
    }

    impl RtcCaliMock {
        fn new(cycles: u32) -> Self {
            let mut inner = MockClockMmio::new();
            inner.seed(ClockReadReg::Timg0RtcCaliCfg1.addr(), cycles << 7);
            Self { inner, cycles }
        }
    }

    impl ClockMmio for RtcCaliMock {
        fn read_u32(&self, reg: ClockReadReg) -> u32 {
            match reg {
                ClockReadReg::Timg0RtcCaliCfg => 1 << 15,
                ClockReadReg::Timg0RtcCaliCfg1 => self.cycles << 7,
                _ => self.inner.read_u32(reg),
            }
        }

        fn write_u32(&mut self, reg: ClockWriteReg, val: u32) {
            self.inner.write_u32(reg, val);
        }
    }

    #[test]
    fn test_estimate_xtal_mhz_buckets_and_tolerance() {
        // 150 kHz internal RC over 100 cycles:
        // 26 MHz -> 17_333, 32 MHz -> 21_333, 40 MHz -> 26_666, 48 MHz -> 32_000.
        let cases = [
            (17_333u32, XtalFreqMhz::Mhz26),
            (15_946, XtalFreqMhz::Mhz26), // -8%
            (18_720, XtalFreqMhz::Mhz26), // +8%
            (21_333, XtalFreqMhz::Mhz32),
            (19_626, XtalFreqMhz::Mhz32), // -8%
            (23_040, XtalFreqMhz::Mhz32), // +8%
            (26_666, XtalFreqMhz::Mhz40),
            (24_533, XtalFreqMhz::Mhz40), // -8%
            (28_800, XtalFreqMhz::Mhz40), // +8%
            (32_000, XtalFreqMhz::Mhz48),
            (29_440, XtalFreqMhz::Mhz48), // -8%
            (34_560, XtalFreqMhz::Mhz48), // +8%
        ];
        for (cycles, expected) in cases {
            let mut mock = RtcCaliMock::new(cycles);
            assert_eq!(estimate_xtal_mhz(&mut mock), Ok(expected));
        }

        // Out-of-range XTAL count fails closed.
        let mut bad = RtcCaliMock::new(5_000);
        assert_eq!(
            estimate_xtal_mhz(&mut bad),
            Err(ClockSpiError::XtalOutOfRange)
        );
    }

    #[test]
    fn test_clamp_target_cpu_freq_efuse_rating() {
        let mut mock = MockClockMmio::new();
        // Unrated (bit 13 = 0): keeps 240 MHz.
        mock.seed(ClockReadReg::EfuseBlk0Rdata3.addr(), 0);
        assert_eq!(
            clamp_target_cpu_freq(&mock, CpuFreqMhz::Mhz240),
            CpuFreqMhz::Mhz240
        );
        // Rated 160 MHz (bit 13 = 1, bit 12 = 1): clamps 240 -> 160 MHz.
        mock.seed(ClockReadReg::EfuseBlk0Rdata3.addr(), (1 << 13) | (1 << 12));
        assert_eq!(
            clamp_target_cpu_freq(&mock, CpuFreqMhz::Mhz240),
            CpuFreqMhz::Mhz160
        );
        assert_eq!(
            clamp_target_cpu_freq(&mock, CpuFreqMhz::Mhz80),
            CpuFreqMhz::Mhz80
        );
        // Rated 240 MHz (bit 13 = 1, bit 12 = 0): allows 240 MHz.
        mock.seed(ClockReadReg::EfuseBlk0Rdata3.addr(), 1 << 13);
        assert_eq!(
            clamp_target_cpu_freq(&mock, CpuFreqMhz::Mhz240),
            CpuFreqMhz::Mhz240
        );
    }

    #[test]
    fn test_uart0_clkdiv_and_calibrate_rtc_slow_clk() {
        for xtal_mhz in [26u32, 32, 40, 48] {
            let div = uart0_clkdiv_for_115200(xtal_mhz * 1_000_000);
            assert_ne!(div, 0);
        }
        let mut mock = RtcCaliMock::new(26_666);
        let slow_hz = calibrate_rtc_slow_clk_hz(&mut mock, XtalFreqMhz::Mhz40);
        assert!((149_000..=151_000).contains(&slow_hz));
    }

    #[test]
    fn test_esp32_bbpll_encoding_26mhz_40mhz_and_multi_soc_clocks() {
        // ESP-IDF v5.5 §4A exact BBPLL encodings:
        let pll480_40 =
            esp32_bbpll_config(BbpllFreqMhz::Mhz480, XtalFreqMhz::Mhz40).expect("480/40");
        assert_eq!(pll480_40.oc_lref, 0x00);
        assert_eq!(pll480_40.oc_div_7_0, 0x1C);
        assert_eq!(pll480_40.oc_dcur, 0xC6);
        assert_eq!(pll480_40.endiv5, 0xC3);
        assert_eq!(pll480_40.bbadc_dsmp, 0x74);

        let pll480_26 =
            esp32_bbpll_config(BbpllFreqMhz::Mhz480, XtalFreqMhz::Mhz26).expect("480/26");
        assert_eq!(pll480_26.oc_lref, 0xCC);
        assert_eq!(pll480_26.oc_div_7_0, 0x90);
        assert_eq!(pll480_26.oc_dcur, 0x40);
        assert_eq!(pll480_26.endiv5, 0xC3);
        assert_eq!(pll480_26.bbadc_dsmp, 0x74);

        let pll320_26 =
            esp32_bbpll_config(BbpllFreqMhz::Mhz320, XtalFreqMhz::Mhz26).expect("320/26");
        assert_eq!(pll320_26.oc_lref, 0xCC);
        assert_eq!(pll320_26.oc_div_7_0, 0xE0);
        assert_eq!(pll320_26.oc_dcur, 0x40);
        assert_eq!(pll320_26.endiv5, 0x43);
        assert_eq!(pll320_26.bbadc_dsmp, 0x84);

        let pll320_40 =
            esp32_bbpll_config(BbpllFreqMhz::Mhz320, XtalFreqMhz::Mhz40).expect("320/40");
        assert_eq!(pll320_40.oc_lref, 0x00);
        assert_eq!(pll320_40.oc_div_7_0, 0x20);
        assert_eq!(pll320_40.oc_dcur, 0xC6);

        let pll480_24 =
            esp32_bbpll_config(BbpllFreqMhz::Mhz480, XtalFreqMhz::Mhz24).expect("480/24");
        assert_eq!(pll480_24.oc_lref, 0xCB);
        assert_eq!(pll480_24.oc_div_7_0, 0x90);
        assert_eq!(
            esp32_bbpll_config(BbpllFreqMhz::Mhz480, XtalFreqMhz::Mhz48),
            None
        );

        // Multi-SoC §4B plans:
        let s3 = soc_cpu_clock_plan(crate::soc::SocFamily::Esp32S3, CpuFreqMhz::Mhz240)
            .expect("s3 240mhz plan");
        assert_eq!(s3.clk_sel_val, 1 << 10);
        assert_eq!(s3.cpu_conf_val, 2 | (1 << 2));

        let c5 = soc_cpu_clock_plan(crate::soc::SocFamily::Esp32C5, CpuFreqMhz::Mhz240)
            .expect("c5 240mhz plan");
        assert_eq!(c5.clk_sel_val, 3 << 16);
        assert_eq!(c5.cpu_conf_val, 0);

        let p4 = soc_cpu_clock_plan(crate::soc::SocFamily::Esp32P4, CpuFreqMhz::Mhz360)
            .expect("p4 360mhz plan");
        assert_eq!(p4.clk_sel_val, 1);
        assert_eq!(p4.cpu_conf_mask, 0xFF << 5);

        // End-to-end configure_system_clocks_for_soc (26 MHz ESP32, 48 MHz C5):
        let mut clk_esp32 = RtcCaliMock::new(17_333);
        let mut wdt_mock = MockWdtOptions0 {
            options0: RTC_OPTIONS0_BBPLL_PD_MASK,
        };
        let (xtal_32, cpu_32, _) = configure_system_clocks_for_soc(
            &mut clk_esp32,
            &mut wdt_mock,
            &crate::soc::ESP32_PROFILE,
        )
        .expect("esp32 26mhz");
        assert_eq!(xtal_32, XtalFreqMhz::Mhz26);
        assert_eq!(cpu_32, CpuFreqMhz::Mhz240);
        assert_eq!(wdt_mock.options0, 0);

        let mut clk_c5 = RtcCaliMock::new(32_000);
        let (xtal_c5, cpu_c5, _) = configure_system_clocks_for_soc(
            &mut clk_c5,
            &mut wdt_mock,
            &crate::soc::ESP32C5_PROFILE,
        )
        .expect("c5 48mhz");
        assert_eq!(xtal_c5, XtalFreqMhz::Mhz48);
        assert_eq!(cpu_c5, CpuFreqMhz::Mhz240);
        assert_eq!(
            clk_c5.inner.read_u32(ClockReadReg::RtcCntlClkConf) & (0x3 << 16),
            3 << 16
        );
    }

    #[test]
    fn test_relaxed_flash_capacity_1mib_32mib_128mib() {
        assert_eq!(MIN_FLASH_SIZE_BYTES, 1024 * 1024);
        assert_eq!(MAX_FLASH_SIZE_BYTES, 128 * 1024 * 1024);
        assert_eq!(decode_jedec_flash_size(0x00EF_4014), Some(1024 * 1024));
        assert_eq!(decode_jedec_flash_size(0x00EF_4019), Some(32 * 1024 * 1024));
        assert_eq!(
            decode_jedec_flash_size(0x00EF_401B),
            Some(128 * 1024 * 1024)
        );
        assert_eq!(decode_jedec_flash_size(0x00EF_4013), None);
        assert_eq!(decode_jedec_flash_size(0x00EF_401C), None);
    }

    #[test]
    fn test_bootloader_flash_offset_is_soc_aware() {
        assert_eq!(
            ESP_BOOTLOADER_FLASH_OFFSET,
            crate::soc::ACTIVE_SOC.bootloader_flash_offset
        );
        for prof in &crate::soc::ALL_SOC_PROFILES {
            let expected = match prof.family {
                crate::soc::SocFamily::Esp32 | crate::soc::SocFamily::Esp32S2 => 0x1000,
                crate::soc::SocFamily::Esp32S3
                | crate::soc::SocFamily::Esp32C2
                | crate::soc::SocFamily::Esp32C3
                | crate::soc::SocFamily::Esp32C6
                | crate::soc::SocFamily::Esp32H2 => 0x0000,
                crate::soc::SocFamily::Esp32C5 | crate::soc::SocFamily::Esp32P4 => 0x2000,
            };
            assert_eq!(
                prof.bootloader_flash_offset, expected,
                "unexpected bootloader_flash_offset for {}",
                prof.name
            );
        }
    }

    #[test]
    fn test_bbpll_freq_for_cpu_validates_esp32_frequencies() {
        assert_eq!(
            bbpll_freq_for_cpu(CpuFreqMhz::Mhz80),
            Ok(BbpllFreqMhz::Mhz320)
        );
        assert_eq!(
            bbpll_freq_for_cpu(CpuFreqMhz::Mhz160),
            Ok(BbpllFreqMhz::Mhz320)
        );
        assert_eq!(
            bbpll_freq_for_cpu(CpuFreqMhz::Mhz240),
            Ok(BbpllFreqMhz::Mhz480)
        );
        for unsupported in [
            CpuFreqMhz::Mhz48,
            CpuFreqMhz::Mhz64,
            CpuFreqMhz::Mhz90,
            CpuFreqMhz::Mhz96,
            CpuFreqMhz::Mhz120,
            CpuFreqMhz::Mhz360,
            CpuFreqMhz::Mhz400,
        ] {
            assert_eq!(
                bbpll_freq_for_cpu(unsupported),
                Err(ClockError::UnsupportedCpuFreq),
                "unexpected bbpll acceptance for {unsupported:?}"
            );
        }
    }

    #[test]
    fn test_soc_cpu_clock_plan_all_90_pairs_and_dividers() {
        use crate::soc::SocFamily;

        const ALL_FREQS: [CpuFreqMhz; 10] = [
            CpuFreqMhz::Mhz48,
            CpuFreqMhz::Mhz64,
            CpuFreqMhz::Mhz80,
            CpuFreqMhz::Mhz90,
            CpuFreqMhz::Mhz96,
            CpuFreqMhz::Mhz120,
            CpuFreqMhz::Mhz160,
            CpuFreqMhz::Mhz240,
            CpuFreqMhz::Mhz360,
            CpuFreqMhz::Mhz400,
        ];

        for prof in &crate::soc::ALL_SOC_PROFILES {
            let max_freq = soc_max_cpu_freq(prof.family);
            assert!(
                soc_cpu_clock_plan(prof.family, max_freq).is_ok(),
                "max freq {max_freq:?} must be valid for {}",
                prof.name
            );

            for freq in ALL_FREQS {
                let actual = soc_cpu_clock_plan(prof.family, freq);
                let expected: Result<(u32, u32, u32), ClockError> = match (prof.family, freq) {
                    (SocFamily::Esp32, CpuFreqMhz::Mhz80) => Ok((0x3, DPORT_CPUPERIOD_80M, 80)),
                    (SocFamily::Esp32, CpuFreqMhz::Mhz160) => Ok((0x3, DPORT_CPUPERIOD_160M, 80)),
                    (SocFamily::Esp32, CpuFreqMhz::Mhz240) => Ok((0x3, DPORT_CPUPERIOD_240M, 80)),
                    (SocFamily::Esp32S2 | SocFamily::Esp32S3, CpuFreqMhz::Mhz80) => {
                        Ok((0x7, 4, 80))
                    }
                    (SocFamily::Esp32S2 | SocFamily::Esp32S3, CpuFreqMhz::Mhz160) => {
                        Ok((0x7, 5, 80))
                    }
                    (SocFamily::Esp32S2 | SocFamily::Esp32S3, CpuFreqMhz::Mhz240) => {
                        Ok((0x7, 6, 80))
                    }
                    (SocFamily::Esp32C2, CpuFreqMhz::Mhz80) => Ok((0x7, 4, 40)),
                    (SocFamily::Esp32C2, CpuFreqMhz::Mhz120) => Ok((0x7, 5, 40)),
                    (SocFamily::Esp32C3, CpuFreqMhz::Mhz80) => Ok((0x7, 4, 80)),
                    (SocFamily::Esp32C3, CpuFreqMhz::Mhz160) => Ok((0x7, 5, 80)),
                    (SocFamily::Esp32C5, CpuFreqMhz::Mhz80) => Ok((0xFF, 1, 80)),
                    (SocFamily::Esp32C5, CpuFreqMhz::Mhz160) => Ok((0xFF, 0, 80)),
                    (SocFamily::Esp32C5, CpuFreqMhz::Mhz240) => Ok((0xFF, 0, 80)),
                    (SocFamily::Esp32C6, CpuFreqMhz::Mhz80) => Ok((0xFF << 8, 1 << 8, 80)),
                    (SocFamily::Esp32C6, CpuFreqMhz::Mhz160) => Ok((0xFF << 8, 0, 80)),
                    (SocFamily::Esp32H2, CpuFreqMhz::Mhz48) => Ok((0xFF, 1, 32)),
                    (SocFamily::Esp32H2, CpuFreqMhz::Mhz96) => Ok((0xFF, 0, 32)),
                    (SocFamily::Esp32P4, CpuFreqMhz::Mhz90) => Ok((0xFF << 5, 3 << 5, 90)),
                    (SocFamily::Esp32P4, CpuFreqMhz::Mhz360) => Ok((0xFF << 5, 0, 90)),
                    _ => Err(ClockError::UnsupportedCpuFreq),
                };
                match expected {
                    Ok((mask, conf_val, apb)) => {
                        let plan = actual.expect("expected valid clock plan");
                        assert_eq!(plan.cpu_conf_mask, mask, "{:?} {freq:?}", prof.family);
                        assert_eq!(plan.cpu_conf_val, conf_val, "{:?} {freq:?}", prof.family);
                        assert_eq!(plan.apb_mhz, apb, "{:?} {freq:?}", prof.family);
                    }
                    Err(err) => {
                        assert_eq!(actual, Err(err), "{:?} {freq:?}", prof.family);
                    }
                }
            }
        }

        // Verify C5 160 MHz vs 240 MHz PLL source selection:
        let c5_80 = soc_cpu_clock_plan(SocFamily::Esp32C5, CpuFreqMhz::Mhz80).expect("c5 80");
        let c5_160 = soc_cpu_clock_plan(SocFamily::Esp32C5, CpuFreqMhz::Mhz160).expect("c5 160");
        let c5_240 = soc_cpu_clock_plan(SocFamily::Esp32C5, CpuFreqMhz::Mhz240).expect("c5 240");
        assert_eq!(c5_80.clk_sel_val, 2 << 16);
        assert_eq!(c5_160.clk_sel_val, 2 << 16);
        assert_eq!(c5_240.clk_sel_val, 3 << 16);
    }

    #[test]
    fn test_clock_reg_addr_for_soc_dispatches_across_all_nine_socs() {
        use crate::soc::{
            HalGeneration, SocFamily, ALL_SOC_PROFILES, ESP32P4_PROFILE, ESP32S2_PROFILE,
            ESP32_PROFILE,
        };

        for reg in ClockReadReg::ALL {
            assert_eq!(reg.addr_for_soc(&ESP32_PROFILE), Some(reg.esp32_addr()));
            assert_eq!(reg.addr(), reg.esp32_addr());
        }
        for reg in ClockWriteReg::ALL {
            assert_eq!(reg.addr_for_soc(&ESP32_PROFILE), Some(reg.esp32_addr()));
            assert_eq!(reg.addr(), reg.esp32_addr());
        }

        for prof in &ALL_SOC_PROFILES {
            for reg in ClockReadReg::ALL {
                let resolved = reg.addr_for_soc(prof);
                let expected = match prof.hal_gen {
                    HalGeneration::Gen1Esp32 => Some(reg.esp32_addr()),
                    HalGeneration::Gen2Extmem => {
                        crate::hal_gen2_extmem::clock_read_addr_for_soc(prof, reg)
                    }
                    HalGeneration::Gen3PmuLp => {
                        crate::hal_gen3_pmu_lp::clock_read_addr_for_soc(prof, reg)
                    }
                    HalGeneration::Gen4P4 => crate::hal_gen4_p4::clock_read_addr_for_soc(prof, reg),
                };
                assert_eq!(resolved, expected, "{} read {:?}", prof.name, reg);
                if let Some(addr) = resolved {
                    assert_ne!(addr, 0);
                    assert_eq!(addr & 3, 0);
                    if prof.family != SocFamily::Esp32 {
                        assert_ne!(
                            addr,
                            reg.esp32_addr(),
                            "{} must not reuse Gen1 ESP32 address for {:?}",
                            prof.name,
                            reg
                        );
                    }
                }
            }

            for reg in ClockWriteReg::ALL {
                let resolved = reg.addr_for_soc(prof);
                let expected = match prof.hal_gen {
                    HalGeneration::Gen1Esp32 => Some(reg.esp32_addr()),
                    HalGeneration::Gen2Extmem => {
                        crate::hal_gen2_extmem::clock_write_addr_for_soc(prof, reg)
                    }
                    HalGeneration::Gen3PmuLp => {
                        crate::hal_gen3_pmu_lp::clock_write_addr_for_soc(prof, reg)
                    }
                    HalGeneration::Gen4P4 => {
                        crate::hal_gen4_p4::clock_write_addr_for_soc(prof, reg)
                    }
                };
                assert_eq!(resolved, expected, "{} write {:?}", prof.name, reg);
                if let Some(addr) = resolved {
                    assert_ne!(addr, 0);
                    assert_eq!(addr & 3, 0);
                    if prof.family != SocFamily::Esp32 {
                        assert_ne!(
                            addr,
                            reg.esp32_addr(),
                            "{} must not reuse Gen1 ESP32 address for {:?}",
                            prof.name,
                            reg
                        );
                    }
                }
            }
        }

        // Regression: ESP32-P4 DPORT_CPU_PER_CONF_REG must not alias ESP32 0x3FF0_003C
        // or P4 CACHE_BASE 0x3FF1_0000, and Gen1 SYSCON tick regs return None on P4.
        let p4_cpu = ClockReadReg::DportCpuPerConf
            .addr_for_soc(&ESP32P4_PROFILE)
            .expect("P4 CPU clock reg");
        assert_ne!(p4_cpu, DPORT_CPU_PER_CONF_REG);
        assert_ne!(p4_cpu, 0x3FF1_0000);
        assert_eq!(
            ClockWriteReg::SysconXtalTickConf.addr_for_soc(&ESP32P4_PROFILE),
            None
        );

        // Mismatched family/hal_gen fails closed.
        let mut mismatched = ESP32S2_PROFILE;
        mismatched.hal_gen = HalGeneration::Gen1Esp32;
        assert_eq!(
            ClockReadReg::DportCpuPerConf.addr_for_soc(&mismatched),
            None
        );
        assert_eq!(
            ClockWriteReg::DportCpuPerConf.addr_for_soc(&mismatched),
            None
        );
    }

    #[test]
    fn test_xtensa_clock_mmio_is_gated_to_gen1_esp32_only() {
        use crate::soc::{HalGeneration, SocFamily, ALL_SOC_PROFILES, ESP32_PROFILE};

        assert!(xtensa_clock_take_allowed(&ESP32_PROFILE));
        for prof in &ALL_SOC_PROFILES {
            if prof.family != SocFamily::Esp32 {
                assert!(
                    !xtensa_clock_take_allowed(prof),
                    "non-Gen1 SoC {} must not claim XtensaClockMmio",
                    prof.name
                );
            }
        }

        let mut bad_gen = ESP32_PROFILE;
        bad_gen.hal_gen = HalGeneration::Gen2Extmem;
        assert!(!xtensa_clock_take_allowed(&bad_gen));

        let mut zero_base = ESP32_PROFILE;
        zero_base.sys_clk_base = 0;
        assert!(!xtensa_clock_take_allowed(&zero_base));

        let prod_src = include_str!("clock_spi_psram.rs")
            .split("#[cfg(test)]")
            .next()
            .expect("clock_spi_psram.rs production source");
        let taken_idx = prod_src
            .find("static XTENSA_CLOCK_MMIO_TAKEN")
            .expect("XTENSA_CLOCK_MMIO_TAKEN");
        let taken_gate_start = prod_src[..taken_idx]
            .rfind("#[cfg(")
            .expect("XTENSA_CLOCK_MMIO_TAKEN cfg gate");
        let taken_gate = &prod_src[taken_gate_start..taken_idx];
        assert!(taken_gate.contains("target_arch = \"xtensa\""));
        assert!(!taken_gate.contains("target_arch = \"riscv32\""));

        let xtensa_section = prod_src
            .split("pub fn xtensa_clock_take_allowed")
            .nth(1)
            .expect("XtensaClockMmio section");
        assert!(!xtensa_section.contains("target_arch = \"riscv32\""));
        assert!(!xtensa_section.contains("reg.addr()"));
        assert!(xtensa_section.contains("addr_for_soc(&crate::soc::ACTIVE_SOC)"));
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
                taken_gate.contains(needle),
                "XTENSA_CLOCK_MMIO_TAKEN missing {needle} gate"
            );
            assert!(
                xtensa_section.contains(needle),
                "clock_spi_psram.rs missing {needle} gate"
            );
        }

        let lib_src = include_str!("lib.rs");
        let reexport_idx = lib_src
            .find("pub use clock_spi_psram::XtensaClockMmio;")
            .expect("lib.rs XtensaClockMmio re-export");
        let reexport_start = lib_src[..reexport_idx]
            .rfind("#[cfg(")
            .expect("lib.rs XtensaClockMmio cfg gate");
        let reexport_gate = &lib_src[reexport_start..reexport_idx];
        assert!(reexport_gate.contains("target_arch = \"xtensa\""));
        assert!(!reexport_gate.contains("target_arch = \"riscv32\""));
        for needle in non_gen1_gates {
            assert!(
                reexport_gate.contains(needle),
                "lib.rs XtensaClockMmio re-export missing {needle} gate"
            );
        }
    }
}
