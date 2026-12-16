//! Target `SoC` profiles and memory/peripheral parameterization.
//!
//! Each supported ESP32-family chip defines its SRAM bootloader link geometry,
//! peripheral register apertures, cache/MMU windows, and Mask ROM entrypoints
//! as compile-time constants so non-selected `SoCs` incur zero binary size
//! cost.

/// Evaluates a runtime invariant and returns `error` when `condition` is
/// `false`.
///
/// # Errors
/// Returns `error` when `condition` is `false`.
#[inline]
pub(crate) fn ensure<E>(condition: bool, error: E) -> Result<(), E> {
    if condition {
        Ok(())
    } else {
        Err(error)
    }
}

/// Supported ESP32-family `SoC` targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocFamily {
    /// Original dual-core Xtensa LX6 ESP32 (`xtensa-esp32-none-elf`).
    Esp32,
    /// Single-core Xtensa LX7 ESP32-S2 (`xtensa-esp32s2-none-elf`).
    Esp32S2,
    /// Dual-core Xtensa LX7 ESP32-S3 (`xtensa-esp32s3-none-elf`).
    Esp32S3,
    /// Single-core RISC-V RV32IMC ESP32-C2 (`riscv32imc-unknown-none-elf`).
    Esp32C2,
    /// Single-core RISC-V RV32IMC ESP32-C3 (`riscv32imc-unknown-none-elf`).
    Esp32C3,
    /// Single-core RISC-V RV32IMAC ESP32-C5 (`riscv32imac-unknown-none-elf`).
    Esp32C5,
    /// Single-core RISC-V RV32IMAC ESP32-C6 (`riscv32imac-unknown-none-elf`).
    Esp32C6,
    /// Single-core RISC-V RV32IMAC ESP32-H2 (`riscv32imac-unknown-none-elf`).
    Esp32H2,
    /// Dual-core RISC-V RV32IMAC ESP32-P4 (`riscv32imac-unknown-none-elf`).
    Esp32P4,
}

/// Hardware peripheral generation for `SoC` HAL driver dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HalGeneration {
    /// Original ESP32 (`DPORT` + `RTC_CNTL` + `GPIO16` WROVER CS#).
    Gen1Esp32,
    /// EXTMEM-generation `SoCs` (`ESP32-S2`, `ESP32-S3`, `ESP32-C2`, `ESP32-C3`).
    Gen2Extmem,
    /// PCR + PMU + `LP_WDT` generation `SoCs` (`ESP32-C5`, `ESP32-C6`, `ESP32-H2`).
    Gen3PmuLp,
    /// High-performance dual-core RISC-V generation (`ESP32-P4`).
    Gen4P4,
}

/// Instruction-set architecture for a target `SoC`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchKind {
    /// Tensilica Xtensa LX6/LX7 windowed-register target.
    Xtensa,
    /// 32-bit RISC-V (`rv32imc` / `rv32imac`) target.
    RiscV,
}

/// Compile-time hardware and Mask ROM layout for an ESP32-family `SoC`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocProfile {
    /// `SoC` family variant.
    pub family: SocFamily,
    /// CPU instruction-set architecture.
    pub arch: ArchKind,
    /// ESP-IDF `chip_id` header identifier.
    pub chip_id: u16,
    /// Hardware peripheral generation backend.
    pub hal_gen: HalGeneration,
    /// Second-stage bootloader SPI flash offset (`0x0`, `0x1000`, `0x2000`).
    pub bootloader_flash_offset: u32,
    /// `true` on dual-core `SoCs` (`ESP32`, `ESP32-S3`, `ESP32-P4`).
    pub is_dual_core: bool,
    /// `true` when this `SoC` retains RTC/LP SRAM across deep sleep.
    pub has_rtc_ram: bool,
    /// Application DRAM `(low, high)` bounds.
    pub app_dram: (u32, u32),
    /// Application IRAM `(low, high)` bounds.
    pub app_iram: (u32, u32),
    /// RTC FAST / LP IRAM `(low, high)` bounds, if present.
    pub rtc_fast_iram: Option<(u32, u32)>,
    /// RTC SLOW RAM `(low, high)` bounds, if present.
    pub rtc_slow_ram: Option<(u32, u32)>,
    /// Canonical lowercase chip identifier.
    pub name: &'static str,
    /// Rust compiler target triple.
    pub target_triple: &'static str,
    /// Bootloader IRAM segment origin.
    pub iram_seg_origin: u32,
    /// Bootloader IRAM segment length in bytes.
    pub iram_seg_len: u32,
    /// Bootloader DRAM segment origin.
    pub dram_seg_origin: u32,
    /// Bootloader DRAM segment length in bytes.
    pub dram_seg_len: u32,
    /// 16-byte aligned initial stack top address.
    pub stack_top: u32,
    /// UART0 peripheral base address.
    pub uart0_base: u32,
    /// UART1 peripheral base address.
    pub uart1_base: u32,
    /// `USB_SERIAL_JTAG` peripheral base address (`0` if absent).
    pub usb_jtag_base: u32,
    /// Hardware RNG data register address.
    pub rng_data_reg: u32,
    /// SPI0 flash cache controller base address.
    pub spi0_base: u32,
    /// SPI1 flash user-command controller base address.
    pub spi1_base: u32,
    /// GPIO matrix / pad controller base address.
    pub gpio_base: u32,
    /// `IO_MUX` pad controller base address.
    pub io_mux_base: u32,
    /// `RTC_CNTL` or `LP_WDT`/PMU watchdog controller base address.
    pub rtc_cntl_base: u32,
    /// TIMG0 timer/watchdog controller base address.
    pub timg0_base: u32,
    /// TIMG1 timer/watchdog controller base address (`0` if absent).
    pub timg1_base: u32,
    /// eFuse controller base address.
    pub efuse_base: u32,
    /// Hardware SHA accelerator base address.
    pub sha_base: u32,
    /// Hardware RSA bignum accelerator base address (`0` if absent).
    pub rsa_base: u32,
    /// Hardware ECC point-multiplication accelerator base address (`0` if absent).
    pub ecc_base: u32,
    /// Cache/MMU control base address (DPORT or EXTMEM).
    pub cache_mmu_base: u32,
    /// Direct MMU table or indirect `SPI_MEM_MMU_ITEM_CONTENT_REG` base address.
    pub mmu_table_base: u32,
    /// System/clock control base address (DPORT, SYSTEM, or PCR).
    pub sys_clk_base: u32,
    /// External flash DROM0 virtual window start.
    pub drom0_start: u32,
    /// External flash DROM0 virtual window exclusive end.
    pub drom0_end: u32,
    /// External flash IROM0 virtual window start.
    pub irom0_start: u32,
    /// External flash IROM0 virtual window exclusive end.
    pub irom0_end: u32,
    /// Mask ROM `ets_printf` entrypoint.
    pub rom_ets_printf: u32,
    /// Mask ROM `ets_delay_us` entrypoint.
    pub rom_ets_delay_us: u32,
    /// Mask ROM `uart_tx_flush` entrypoint.
    pub rom_uart_tx_flush: u32,
    /// Mask ROM `rtc_get_reset_reason` entrypoint.
    pub rom_rtc_get_reset_reason: u32,
    /// Mask ROM cache-disable entrypoint.
    pub rom_cache_disable: u32,
    /// Mask ROM cache-enable entrypoint.
    pub rom_cache_enable: u32,
    /// Mask ROM cache-invalidate entrypoint.
    pub rom_cache_invalidate: u32,
    /// Mask ROM `esp_rom_spiflash_read` entrypoint (`0` if ROM uses attach).
    pub rom_spiflash_read: u32,
    /// MMU page granularity in bytes (`16_384`, `32_768`, or `65_536`).
    pub mmu_page_size: u32,
    /// Maximum physical XIP flash span in bytes (`4 MiB..=64 MiB`).
    pub max_xip_flash_bytes: u32,
    /// Width of the eFuse `SECURE_VERSION` anti-rollback counter (`4`, `9`,
    /// `16`, or `32`).
    pub secure_version_bits: u8,
    /// Highest supported major silicon chip revision (`v2.x` or `v3.x`).
    pub max_major_chip_rev: u8,
}

/// Hardware profile for ESP32 (`xtensa-esp32-none-elf`).
pub const ESP32_PROFILE: SocProfile = SocProfile {
    family: SocFamily::Esp32,
    arch: ArchKind::Xtensa,
    chip_id: 0x0000,
    hal_gen: HalGeneration::Gen1Esp32,
    bootloader_flash_offset: 0x1000,
    is_dual_core: true,
    has_rtc_ram: true,
    app_dram: (0x3FFB_0000, 0x3FFF_0000),
    app_iram: (0x4008_0000, 0x400A_0000),
    rtc_fast_iram: Some((0x400C_0000, 0x400C_2000)),
    rtc_slow_ram: Some((0x5000_0000, 0x5000_2000)),
    name: "esp32",
    target_triple: "xtensa-esp32-none-elf",
    iram_seg_origin: 0x4007_8000,
    iram_seg_len: 0x8000,
    dram_seg_origin: 0x3FFF_0030,
    dram_seg_len: 0x5FC0,
    stack_top: 0x3FFF_7FF0,
    uart0_base: 0x3FF4_0000,
    uart1_base: 0x3FF5_0000,
    usb_jtag_base: 0,
    rng_data_reg: 0x6003_5144,
    spi0_base: 0x3FF4_3000,
    spi1_base: 0x3FF4_2000,
    gpio_base: 0x3FF4_4000,
    io_mux_base: 0x3FF4_9000,
    rtc_cntl_base: 0x3FF4_8000,
    timg0_base: 0x3FF5_F000,
    timg1_base: 0x3FF6_0000,
    efuse_base: 0x3FF5_A000,
    sha_base: 0x3FF0_3000,
    rsa_base: 0x3FF0_2000,
    ecc_base: 0,
    cache_mmu_base: 0x3FF0_0000,
    mmu_table_base: 0x3FF1_0000,
    sys_clk_base: 0x3FF0_0000,
    drom0_start: 0x3F40_0000,
    drom0_end: 0x3F80_0000,
    irom0_start: 0x400D_0000,
    irom0_end: 0x4040_0000,
    rom_ets_printf: 0x4000_7D54,
    rom_ets_delay_us: 0x4000_8534,
    rom_uart_tx_flush: 0x4000_9258,
    rom_rtc_get_reset_reason: 0x4000_81D4,
    rom_cache_disable: 0x4000_9AB8,
    rom_cache_enable: 0x4000_9A84,
    rom_cache_invalidate: 0x4000_9A14,
    rom_spiflash_read: 0x4006_2ED8,
    mmu_page_size: 65_536,
    max_xip_flash_bytes: 16 * 1024 * 1024,
    secure_version_bits: 32,
    max_major_chip_rev: 3,
};

/// Hardware profile for ESP32-S2 (`xtensa-esp32s2-none-elf`).
pub const ESP32S2_PROFILE: SocProfile = SocProfile {
    family: SocFamily::Esp32S2,
    arch: ArchKind::Xtensa,
    chip_id: 0x0002,
    hal_gen: HalGeneration::Gen2Extmem,
    bootloader_flash_offset: 0x1000,
    is_dual_core: false,
    has_rtc_ram: true,
    app_dram: (0x3FFB_0000, 0x3FFD_A000),
    app_iram: (0x4002_0000, 0x4004_A000),
    rtc_fast_iram: Some((0x4007_0000, 0x4007_2000)),
    rtc_slow_ram: Some((0x5000_0000, 0x5000_2000)),
    name: "esp32s2",
    target_triple: "xtensa-esp32s2-none-elf",
    iram_seg_origin: 0x4004_A000,
    iram_seg_len: 0xB000,
    dram_seg_origin: 0x3FFE_5000,
    dram_seg_len: 0x5B00,
    stack_top: 0x3FFE_CB00,
    uart0_base: 0x3F40_0000,
    uart1_base: 0x3F41_0000,
    usb_jtag_base: 0,
    rng_data_reg: 0x6003_5110,
    spi0_base: 0x3F40_3000,
    spi1_base: 0x3F40_2000,
    gpio_base: 0x3F40_4000,
    io_mux_base: 0x3F40_9000,
    rtc_cntl_base: 0x3F40_8000,
    timg0_base: 0x3F41_F000,
    timg1_base: 0x3F42_0000,
    efuse_base: 0x3F41_A000,
    sha_base: 0x6003_B000,
    rsa_base: 0x6003_C000,
    ecc_base: 0,
    cache_mmu_base: 0x6180_0000,
    mmu_table_base: 0x6180_1000,
    sys_clk_base: 0x3F4C_0000,
    drom0_start: 0x3F00_0000,
    drom0_end: 0x3F40_0000,
    irom0_start: 0x4008_0000,
    irom0_end: 0x4080_0000,
    rom_ets_printf: 0x4000_FEE0,
    rom_ets_delay_us: 0x4000_D888,
    rom_uart_tx_flush: 0x4001_2B40,
    rom_rtc_get_reset_reason: 0x4000_FF58,
    rom_cache_disable: 0x4001_8C2C,
    rom_cache_enable: 0x4001_8CF8,
    rom_cache_invalidate: 0x4001_8420,
    rom_spiflash_read: 0x4001_728C,
    mmu_page_size: 65_536,
    max_xip_flash_bytes: 16 * 1024 * 1024,
    secure_version_bits: 16,
    max_major_chip_rev: 2,
};

/// Hardware profile for ESP32-S3 (`xtensa-esp32s3-none-elf`).
pub const ESP32S3_PROFILE: SocProfile = SocProfile {
    family: SocFamily::Esp32S3,
    arch: ArchKind::Xtensa,
    chip_id: 0x0009,
    hal_gen: HalGeneration::Gen2Extmem,
    bootloader_flash_offset: 0x0000,
    is_dual_core: true,
    has_rtc_ram: true,
    app_dram: (0x3FC8_8000, 0x3FCD_8700),
    app_iram: (0x4037_8000, 0x403C_8700),
    rtc_fast_iram: Some((0x600F_E000, 0x6010_0000)),
    rtc_slow_ram: Some((0x5000_0000, 0x5000_2000)),
    name: "esp32s3",
    target_triple: "xtensa-esp32s3-none-elf",
    iram_seg_origin: 0x403C_8700,
    iram_seg_len: 0xA000,
    dram_seg_origin: 0x3FCE_2700,
    dram_seg_len: 0x5000,
    stack_top: 0x3FCE_9700,
    uart0_base: 0x6000_0000,
    uart1_base: 0x6001_0000,
    usb_jtag_base: 0x6003_8000,
    rng_data_reg: 0x6003_507C,
    spi0_base: 0x6000_3000,
    spi1_base: 0x6000_2000,
    gpio_base: 0x6000_4000,
    io_mux_base: 0x6000_9000,
    rtc_cntl_base: 0x6000_8000,
    timg0_base: 0x6001_F000,
    timg1_base: 0x6002_0000,
    efuse_base: 0x6000_7000,
    sha_base: 0x6003_B000,
    rsa_base: 0x6003_C000,
    ecc_base: 0,
    cache_mmu_base: 0x600C_4000,
    mmu_table_base: 0x600C_5000,
    sys_clk_base: 0x600C_0000,
    drom0_start: 0x3C00_0000,
    drom0_end: 0x3D00_0000,
    irom0_start: 0x4200_0000,
    irom0_end: 0x4400_0000,
    rom_ets_printf: 0x4000_05D0,
    rom_ets_delay_us: 0x4000_0600,
    rom_uart_tx_flush: 0x4000_0690,
    rom_rtc_get_reset_reason: 0x4000_057C,
    rom_cache_disable: 0x4000_186C,
    rom_cache_enable: 0x4000_1878,
    rom_cache_invalidate: 0x4000_16D4,
    rom_spiflash_read: 0x4000_0A20,
    mmu_page_size: 65_536,
    max_xip_flash_bytes: 64 * 1024 * 1024,
    secure_version_bits: 16,
    max_major_chip_rev: 3,
};

/// Hardware profile for ESP32-C2 (`riscv32imc-unknown-none-elf`).
pub const ESP32C2_PROFILE: SocProfile = SocProfile {
    family: SocFamily::Esp32C2,
    arch: ArchKind::RiscV,
    chip_id: 0x000C,
    hal_gen: HalGeneration::Gen2Extmem,
    bootloader_flash_offset: 0x0000,
    is_dual_core: false,
    has_rtc_ram: false,
    app_dram: (0x3FCA_0000, 0x3FCC_8370),
    app_iram: (0x4037_C000, 0x403A_8370),
    rtc_fast_iram: None,
    rtc_slow_ram: None,
    name: "esp32c2",
    target_triple: "riscv32imc-unknown-none-elf",
    iram_seg_origin: 0x403A_8370,
    iram_seg_len: 0x9800,
    dram_seg_origin: 0x3FCD_5B70,
    dram_seg_len: 0x5000,
    stack_top: 0x3FCD_CB70,
    uart0_base: 0x6000_0000,
    uart1_base: 0x6001_0000,
    usb_jtag_base: 0,
    rng_data_reg: 0x6002_60B0,
    spi0_base: 0x6000_3000,
    spi1_base: 0x6000_2000,
    gpio_base: 0x6000_4000,
    io_mux_base: 0x6000_9000,
    rtc_cntl_base: 0x6000_8000,
    timg0_base: 0x6001_F000,
    timg1_base: 0,
    efuse_base: 0x6000_8800,
    sha_base: 0x6003_B000,
    rsa_base: 0,
    ecc_base: 0x6003_E000,
    cache_mmu_base: 0x600C_4000,
    mmu_table_base: 0x600C_5000,
    sys_clk_base: 0x600C_0000,
    drom0_start: 0x3C00_0000,
    drom0_end: 0x3C40_0000,
    irom0_start: 0x4200_0000,
    irom0_end: 0x4240_0000,
    rom_ets_printf: 0x4000_0034,
    rom_ets_delay_us: 0x4000_0044,
    rom_uart_tx_flush: 0x4000_0070,
    rom_rtc_get_reset_reason: 0x4000_0018,
    rom_cache_disable: 0x4000_071C,
    rom_cache_enable: 0x4000_0720,
    rom_cache_invalidate: 0x4000_0710,
    rom_spiflash_read: 0x4000_013C,
    mmu_page_size: 65_536,
    max_xip_flash_bytes: 4 * 1024 * 1024,
    secure_version_bits: 4,
    max_major_chip_rev: 2,
};

/// Hardware profile for ESP32-C3 (`riscv32imc-unknown-none-elf`).
pub const ESP32C3_PROFILE: SocProfile = SocProfile {
    family: SocFamily::Esp32C3,
    arch: ArchKind::RiscV,
    chip_id: 0x0005,
    hal_gen: HalGeneration::Gen2Extmem,
    bootloader_flash_offset: 0x0000,
    is_dual_core: false,
    has_rtc_ram: true,
    app_dram: (0x3FC8_0000, 0x3FCC_BF10),
    app_iram: (0x4038_0000, 0x403C_BF10),
    rtc_fast_iram: Some((0x5000_0000, 0x5000_2000)),
    rtc_slow_ram: None,
    name: "esp32c3",
    target_triple: "riscv32imc-unknown-none-elf",
    iram_seg_origin: 0x403C_BF10,
    iram_seg_len: 0x9800,
    dram_seg_origin: 0x3FCD_5710,
    dram_seg_len: 0x5000,
    stack_top: 0x3FCD_C710,
    uart0_base: 0x6000_0000,
    uart1_base: 0x6001_0000,
    usb_jtag_base: 0x6004_3000,
    rng_data_reg: 0x6002_60B0,
    spi0_base: 0x6000_3000,
    spi1_base: 0x6000_2000,
    gpio_base: 0x6000_4000,
    io_mux_base: 0x6000_9000,
    rtc_cntl_base: 0x6000_8000,
    timg0_base: 0x6001_F000,
    timg1_base: 0x6002_0000,
    efuse_base: 0x6000_8800,
    sha_base: 0x6003_B000,
    rsa_base: 0x6003_C000,
    ecc_base: 0,
    cache_mmu_base: 0x600C_4000,
    mmu_table_base: 0x600C_5000,
    sys_clk_base: 0x600C_0000,
    drom0_start: 0x3C00_0000,
    drom0_end: 0x3C80_0000,
    irom0_start: 0x4200_0000,
    irom0_end: 0x4280_0000,
    rom_ets_printf: 0x4000_0040,
    rom_ets_delay_us: 0x4000_0050,
    rom_uart_tx_flush: 0x4000_0080,
    rom_rtc_get_reset_reason: 0x4000_0018,
    rom_cache_disable: 0x4000_051C,
    rom_cache_enable: 0x4000_0520,
    rom_cache_invalidate: 0x4000_04D8,
    rom_spiflash_read: 0x4000_0130,
    mmu_page_size: 65_536,
    max_xip_flash_bytes: 8 * 1024 * 1024,
    secure_version_bits: 16,
    max_major_chip_rev: 3,
};

/// Hardware profile for ESP32-C5 (`riscv32imac-unknown-none-elf`).
pub const ESP32C5_PROFILE: SocProfile = SocProfile {
    family: SocFamily::Esp32C5,
    arch: ArchKind::RiscV,
    chip_id: 0x0017,
    hal_gen: HalGeneration::Gen3PmuLp,
    bootloader_flash_offset: 0x2000,
    is_dual_core: false,
    has_rtc_ram: true,
    app_dram: (0x4080_0000, 0x4084_ABA0),
    app_iram: (0x4080_0000, 0x4084_ABA0),
    rtc_fast_iram: Some((0x5000_0000, 0x5000_4000)),
    rtc_slow_ram: None,
    name: "esp32c5",
    target_triple: "riscv32imac-unknown-none-elf",
    iram_seg_origin: 0x4084_ABA0,
    iram_seg_len: 0xAA00,
    dram_seg_origin: 0x4085_55A0,
    dram_seg_len: 0x5000,
    stack_top: 0x4085_C5A0,
    uart0_base: 0x6000_0000,
    uart1_base: 0x6000_1000,
    usb_jtag_base: 0x6000_F000,
    rng_data_reg: 0x600B_2828,
    spi0_base: 0x6000_2000,
    spi1_base: 0x6000_3000,
    gpio_base: 0x6009_1000,
    io_mux_base: 0x6009_0000,
    rtc_cntl_base: 0x600B_1C00,
    timg0_base: 0x6000_8000,
    timg1_base: 0x6000_9000,
    efuse_base: 0x600B_4800,
    sha_base: 0x6008_9000,
    rsa_base: 0x6008_A000,
    ecc_base: 0x6008_B000,
    cache_mmu_base: 0x600C_8000,
    mmu_table_base: 0x6000_237C,
    sys_clk_base: 0x6009_6000,
    drom0_start: 0x4200_0000,
    drom0_end: 0x4400_0000,
    irom0_start: 0x4200_0000,
    irom0_end: 0x4400_0000,
    rom_ets_printf: 0x4000_0024,
    rom_ets_delay_us: 0x4000_003C,
    rom_uart_tx_flush: 0x4000_0074,
    rom_rtc_get_reset_reason: 0x4000_0018,
    rom_cache_disable: 0x4000_06AC,
    rom_cache_enable: 0x4000_06B0,
    rom_cache_invalidate: 0x4000_0660,
    rom_spiflash_read: 0x4000_0160,
    mmu_page_size: 65_536,
    max_xip_flash_bytes: 32 * 1024 * 1024,
    secure_version_bits: 9,
    max_major_chip_rev: 2,
};

/// Hardware profile for ESP32-C6 (`riscv32imac-unknown-none-elf`).
pub const ESP32C6_PROFILE: SocProfile = SocProfile {
    family: SocFamily::Esp32C6,
    arch: ArchKind::RiscV,
    chip_id: 0x000D,
    hal_gen: HalGeneration::Gen3PmuLp,
    bootloader_flash_offset: 0x0000,
    is_dual_core: false,
    has_rtc_ram: true,
    app_dram: (0x4080_0000, 0x4086_B910),
    app_iram: (0x4080_0000, 0x4086_B910),
    rtc_fast_iram: Some((0x5000_0000, 0x5000_4000)),
    rtc_slow_ram: None,
    name: "esp32c6",
    target_triple: "riscv32imac-unknown-none-elf",
    iram_seg_origin: 0x4086_B910,
    iram_seg_len: 0x9D00,
    dram_seg_origin: 0x4087_5610,
    dram_seg_len: 0x5000,
    stack_top: 0x4087_C610,
    uart0_base: 0x6000_0000,
    uart1_base: 0x6000_1000,
    usb_jtag_base: 0x6000_F000,
    rng_data_reg: 0x600B_2808,
    spi0_base: 0x6000_2000,
    spi1_base: 0x6000_3000,
    gpio_base: 0x6009_1000,
    io_mux_base: 0x6009_0000,
    rtc_cntl_base: 0x600B_1C00,
    timg0_base: 0x6000_8000,
    timg1_base: 0x6000_9000,
    efuse_base: 0x600B_0800,
    sha_base: 0x6008_9000,
    rsa_base: 0x6008_A000,
    ecc_base: 0x6008_B000,
    cache_mmu_base: 0x600C_8000,
    mmu_table_base: 0x6000_237C,
    sys_clk_base: 0x6009_6000,
    drom0_start: 0x4200_0000,
    drom0_end: 0x4300_0000,
    irom0_start: 0x4200_0000,
    irom0_end: 0x4300_0000,
    rom_ets_printf: 0x4000_0028,
    rom_ets_delay_us: 0x4000_0040,
    rom_uart_tx_flush: 0x4000_0074,
    rom_rtc_get_reset_reason: 0x4000_0018,
    rom_cache_disable: 0x4000_0690,
    rom_cache_enable: 0x4000_0694,
    rom_cache_invalidate: 0x4000_064C,
    rom_spiflash_read: 0x4000_0150,
    mmu_page_size: 32_768,
    max_xip_flash_bytes: 16 * 1024 * 1024,
    secure_version_bits: 16,
    max_major_chip_rev: 2,
};

/// Hardware profile for ESP32-H2 (`riscv32imac-unknown-none-elf`).
pub const ESP32H2_PROFILE: SocProfile = SocProfile {
    family: SocFamily::Esp32H2,
    arch: ArchKind::RiscV,
    chip_id: 0x0010,
    hal_gen: HalGeneration::Gen3PmuLp,
    bootloader_flash_offset: 0x0000,
    is_dual_core: false,
    has_rtc_ram: true,
    app_dram: (0x4080_0000, 0x4083_D2D0),
    app_iram: (0x4080_0000, 0x4083_D2D0),
    rtc_fast_iram: Some((0x5000_0000, 0x5000_1000)),
    rtc_slow_ram: None,
    name: "esp32h2",
    target_triple: "riscv32imac-unknown-none-elf",
    iram_seg_origin: 0x4083_D2D0,
    iram_seg_len: 0x9D00,
    dram_seg_origin: 0x4084_6FD0,
    dram_seg_len: 0x5000,
    stack_top: 0x4084_DFD0,
    uart0_base: 0x6000_0000,
    uart1_base: 0x6000_1000,
    usb_jtag_base: 0x6000_F000,
    rng_data_reg: 0x600B_280C,
    spi0_base: 0x6000_2000,
    spi1_base: 0x6000_3000,
    gpio_base: 0x6009_1000,
    io_mux_base: 0x6009_0000,
    rtc_cntl_base: 0x600B_1C00,
    timg0_base: 0x6000_9000,
    timg1_base: 0x6000_A000,
    efuse_base: 0x600B_0800,
    sha_base: 0x6008_9000,
    rsa_base: 0x6008_A000,
    ecc_base: 0x6008_B000,
    cache_mmu_base: 0x600C_8000,
    mmu_table_base: 0x6000_237C,
    sys_clk_base: 0x6009_6000,
    drom0_start: 0x4200_0000,
    drom0_end: 0x4300_0000,
    irom0_start: 0x4200_0000,
    irom0_end: 0x4300_0000,
    rom_ets_printf: 0x4000_0028,
    rom_ets_delay_us: 0x4000_0040,
    rom_uart_tx_flush: 0x4000_0074,
    rom_rtc_get_reset_reason: 0x4000_0018,
    rom_cache_disable: 0x4000_0664,
    rom_cache_enable: 0x4000_0668,
    rom_cache_invalidate: 0x4000_0620,
    rom_spiflash_read: 0x4000_0148,
    mmu_page_size: 65_536,
    max_xip_flash_bytes: 16 * 1024 * 1024,
    secure_version_bits: 16,
    max_major_chip_rev: 2,
};

/// Hardware profile for ESP32-P4 (`riscv32imac-unknown-none-elf`).
pub const ESP32P4_PROFILE: SocProfile = SocProfile {
    family: SocFamily::Esp32P4,
    arch: ArchKind::RiscV,
    chip_id: 0x0012,
    hal_gen: HalGeneration::Gen4P4,
    bootloader_flash_offset: 0x2000,
    is_dual_core: true,
    has_rtc_ram: true,
    app_dram: (0x4FF0_0000, 0x4FFA_B2C0),
    app_iram: (0x4FF0_0000, 0x4FFA_B2C0),
    rtc_fast_iram: Some((0x5010_8000, 0x5011_0000)),
    rtc_slow_ram: None,
    name: "esp32p4",
    target_triple: "riscv32imac-unknown-none-elf",
    iram_seg_origin: 0x4FFA_B2C0,
    iram_seg_len: 0xAD00,
    dram_seg_origin: 0x4FFB_5FC0,
    dram_seg_len: 0x5000,
    stack_top: 0x4FFB_CFC0,
    uart0_base: 0x500C_A000,
    uart1_base: 0x500C_B000,
    usb_jtag_base: 0x500D_2000,
    rng_data_reg: 0x5011_01A4,
    spi0_base: 0x5008_C000,
    spi1_base: 0x5008_D000,
    gpio_base: 0x500E_0000,
    io_mux_base: 0x500E_1000,
    rtc_cntl_base: 0x5011_6000,
    timg0_base: 0x500C_2000,
    timg1_base: 0x500C_3000,
    efuse_base: 0x5012_D000,
    sha_base: 0x5009_1000,
    rsa_base: 0x5009_2000,
    ecc_base: 0x5009_3000,
    cache_mmu_base: 0x3FF1_0000,
    mmu_table_base: 0x5008_C37C,
    sys_clk_base: 0x500E_6000,
    drom0_start: 0x4000_0000,
    drom0_end: 0x4400_0000,
    irom0_start: 0x4000_0000,
    irom0_end: 0x4400_0000,
    rom_ets_printf: 0x4FC0_0024,
    rom_ets_delay_us: 0x4FC0_003C,
    rom_uart_tx_flush: 0x4FC0_0074,
    rom_rtc_get_reset_reason: 0x4FC0_0018,
    rom_cache_disable: 0x4FC0_04D0,
    rom_cache_enable: 0x4FC0_04D4,
    rom_cache_invalidate: 0x4FC0_0404,
    rom_spiflash_read: 0x4FC0_0158,
    mmu_page_size: 65_536,
    max_xip_flash_bytes: 64 * 1024 * 1024,
    secure_version_bits: 16,
    max_major_chip_rev: 3,
};

// DEVIATION R8-8: Mutually exclusive nine-SoC feature guard requires
// compile-time cfg gating. Approved by Jose Molina on 2026-12-13.
#[cfg(any(
    all(
        feature = "esp32",
        any(
            feature = "esp32s2",
            feature = "esp32s3",
            feature = "esp32c2",
            feature = "esp32c3",
            feature = "esp32c5",
            feature = "esp32c6",
            feature = "esp32h2",
            feature = "esp32p4"
        )
    ),
    all(
        feature = "esp32s2",
        any(
            feature = "esp32s3",
            feature = "esp32c2",
            feature = "esp32c3",
            feature = "esp32c5",
            feature = "esp32c6",
            feature = "esp32h2",
            feature = "esp32p4"
        )
    ),
    all(
        feature = "esp32s3",
        any(
            feature = "esp32c2",
            feature = "esp32c3",
            feature = "esp32c5",
            feature = "esp32c6",
            feature = "esp32h2",
            feature = "esp32p4"
        )
    ),
    all(
        feature = "esp32c2",
        any(
            feature = "esp32c3",
            feature = "esp32c5",
            feature = "esp32c6",
            feature = "esp32h2",
            feature = "esp32p4"
        )
    ),
    all(
        feature = "esp32c3",
        any(
            feature = "esp32c5",
            feature = "esp32c6",
            feature = "esp32h2",
            feature = "esp32p4"
        )
    ),
    all(
        feature = "esp32c5",
        any(feature = "esp32c6", feature = "esp32h2", feature = "esp32p4")
    ),
    all(feature = "esp32c6", any(feature = "esp32h2", feature = "esp32p4")),
    all(feature = "esp32h2", feature = "esp32p4"),
))]
compile_error!(
    "Select at most one SoC feature (esp32, esp32s2, esp32s3, esp32c2, esp32c3, esp32c5, \
     esp32c6, esp32h2, esp32p4)."
);

const fn select_explicit_soc_feature() -> Option<SocProfile> {
    // DEVIATION R8-8: SoC feature selection requires compile-time cfg gating.
    // Approved by Jose Molina on 2026-12-13.
    if cfg!(feature = "esp32") {
        Some(ESP32_PROFILE)
    } else if cfg!(feature = "esp32s2") {
        Some(ESP32S2_PROFILE)
    } else if cfg!(feature = "esp32s3") {
        Some(ESP32S3_PROFILE)
    } else if cfg!(feature = "esp32c2") {
        Some(ESP32C2_PROFILE)
    } else if cfg!(feature = "esp32c3") {
        Some(ESP32C3_PROFILE)
    } else if cfg!(feature = "esp32c5") {
        Some(ESP32C5_PROFILE)
    } else if cfg!(feature = "esp32c6") {
        Some(ESP32C6_PROFILE)
    } else if cfg!(feature = "esp32h2") {
        Some(ESP32H2_PROFILE)
    } else if cfg!(feature = "esp32p4") {
        Some(ESP32P4_PROFILE)
    } else {
        None
    }
}

const fn select_active_soc() -> SocProfile {
    if let Some(profile) = select_explicit_soc_feature() {
        return profile;
    }
    // DEVIATION R8-8: Default target-arch SoC fallback requires compile-time
    // cfg gating. Approved by Jose Molina on 2026-12-13.
    if cfg!(all(target_arch = "riscv32", target_feature = "a")) {
        ESP32C6_PROFILE
    } else if cfg!(target_arch = "riscv32") {
        ESP32C3_PROFILE
    } else {
        ESP32_PROFILE
    }
}

/// Active compile-time hardware profile for the current build target.
pub const ACTIVE_SOC: SocProfile = select_active_soc();

include!(concat!(env!("OUT_DIR"), "/active_hal.rs"));

const fn active_soc_matches_build_target(active: SocFamily, expected: Option<SocFamily>) -> bool {
    match expected {
        Some(target_family) => (active as u8) == (target_family as u8),
        None => true,
    }
}

const _: usize = 1 / if active_soc_matches_build_target(ACTIVE_SOC.family, BUILD_TARGET_SOC_FAMILY)
{
    1
} else {
    0
};

impl SocProfile {
    /// Returns the ESP-IDF `chip_id` header value for this `SoC`.
    #[must_use]
    pub const fn chip_id(&self) -> u16 {
        self.chip_id
    }

    /// Returns the SPI flash byte offset where the 2nd-stage bootloader resides.
    #[must_use]
    pub const fn bootloader_flash_offset(&self) -> u32 {
        self.bootloader_flash_offset
    }

    /// Returns `true` when this `SoC` retains RTC/LP SRAM across deep sleep.
    #[must_use]
    pub const fn has_rtc_ram(&self) -> bool {
        self.has_rtc_ram
    }
}

/// Returns the static profile for any supported `SocFamily`.
#[must_use]
pub const fn profile_for(family: SocFamily) -> &'static SocProfile {
    match family {
        SocFamily::Esp32 => &ESP32_PROFILE,
        SocFamily::Esp32S2 => &ESP32S2_PROFILE,
        SocFamily::Esp32S3 => &ESP32S3_PROFILE,
        SocFamily::Esp32C2 => &ESP32C2_PROFILE,
        SocFamily::Esp32C3 => &ESP32C3_PROFILE,
        SocFamily::Esp32C5 => &ESP32C5_PROFILE,
        SocFamily::Esp32C6 => &ESP32C6_PROFILE,
        SocFamily::Esp32H2 => &ESP32H2_PROFILE,
        SocFamily::Esp32P4 => &ESP32P4_PROFILE,
    }
}

/// All nine supported ESP32-family profiles in ESP-IDF v5.5 order.
pub const ALL_SOC_PROFILES: [SocProfile; 9] = [
    ESP32_PROFILE,
    ESP32S2_PROFILE,
    ESP32S3_PROFILE,
    ESP32C2_PROFILE,
    ESP32C3_PROFILE,
    ESP32C5_PROFILE,
    ESP32C6_PROFILE,
    ESP32H2_PROFILE,
    ESP32P4_PROFILE,
];

const fn ranges_disjoint(a: (u32, u32), b: (u32, u32)) -> bool {
    a.0 >= a.1 || b.0 >= b.1 || a.1 <= b.0 || b.1 <= a.0
}

fn validate_boot_ram_disjoint(
    profile: &SocProfile,
    code_seg: (u32, u32),
    data_seg: (u32, u32),
    stack_seg: (u32, u32),
) -> Result<(), &'static str> {
    ensure(
        ranges_disjoint(profile.app_dram, code_seg),
        "app_dram overlaps iram_seg",
    )?;
    ensure(
        ranges_disjoint(profile.app_dram, data_seg),
        "app_dram overlaps dram_seg",
    )?;
    ensure(
        ranges_disjoint(profile.app_dram, stack_seg),
        "app_dram overlaps stack",
    )?;
    ensure(
        ranges_disjoint(profile.app_iram, code_seg),
        "app_iram overlaps iram_seg",
    )?;
    ensure(
        ranges_disjoint(profile.app_iram, data_seg),
        "app_iram overlaps dram_seg",
    )?;
    ensure(
        ranges_disjoint(profile.app_iram, stack_seg),
        "app_iram overlaps stack",
    )?;
    Ok(())
}

struct SplitBusSramMap {
    dram_low: u32,
    dram_high: u32,
    iram_only_low: u32,
    iram_low: u32,
    iram_high: u32,
}

const fn split_bus_sram_map(family: SocFamily) -> Option<SplitBusSramMap> {
    match family {
        SocFamily::Esp32S2 => Some(SplitBusSramMap {
            dram_low: 0x3FFB_0000,
            dram_high: 0x4000_0000,
            iram_only_low: 0x4002_0000,
            iram_low: 0x4002_0000,
            iram_high: 0x4007_0000,
        }),
        SocFamily::Esp32S3 => Some(SplitBusSramMap {
            dram_low: 0x3FC8_8000,
            dram_high: 0x3FCF_0000,
            iram_only_low: 0x4037_8000,
            iram_low: 0x4037_8000,
            iram_high: 0x403E_0000,
        }),
        SocFamily::Esp32C2 => Some(SplitBusSramMap {
            dram_low: 0x3FCA_0000,
            dram_high: 0x3FCE_0000,
            iram_only_low: 0x4037_C000,
            iram_low: 0x4038_0000,
            iram_high: 0x403C_0000,
        }),
        SocFamily::Esp32C3 => Some(SplitBusSramMap {
            dram_low: 0x3FC8_0000,
            dram_high: 0x3FCE_0000,
            iram_only_low: 0x4038_0000,
            iram_low: 0x4038_0000,
            iram_high: 0x403E_0000,
        }),
        SocFamily::Esp32
        | SocFamily::Esp32C5
        | SocFamily::Esp32C6
        | SocFamily::Esp32H2
        | SocFamily::Esp32P4 => None,
    }
}

fn ensure_split_bus_phys_disjoint(
    app_phys: (u32, u32),
    code_phys: (u32, u32),
    data_phys: (u32, u32),
    stack_phys: (u32, u32),
    rom_phys: (u32, u32),
) -> Result<(), &'static str> {
    ensure(
        ranges_disjoint(app_phys, code_phys),
        "split-bus app window aliases iram_seg",
    )?;
    ensure(
        ranges_disjoint(app_phys, data_phys),
        "split-bus app window aliases dram_seg",
    )?;
    ensure(
        ranges_disjoint(app_phys, stack_phys),
        "split-bus app window aliases stack",
    )?;
    ensure(
        ranges_disjoint(app_phys, rom_phys),
        "split-bus app window aliases ROM RAM",
    )?;
    Ok(())
}

fn validate_split_bus_id_alias_disjoint(
    profile: &SocProfile,
    map: &SplitBusSramMap,
    code_seg: (u32, u32),
    data_seg: (u32, u32),
    stack_seg: (u32, u32),
) -> Result<(), &'static str> {
    ensure(
        profile.app_dram.0 >= map.dram_low && profile.app_dram.1 <= map.dram_high,
        "split-bus app_dram outside SRAM",
    )?;
    ensure(
        profile.app_iram.0 >= map.iram_only_low && profile.app_iram.1 <= map.iram_high,
        "split-bus app_iram outside SRAM",
    )?;
    ensure(
        code_seg.0 >= map.iram_low && code_seg.1 <= map.iram_high,
        "split-bus iram_seg outside SRAM",
    )?;
    ensure(
        data_seg.0 >= map.dram_low
            && data_seg.1 <= map.dram_high
            && stack_seg.0 >= map.dram_low
            && stack_seg.1 <= map.dram_high,
        "split-bus dram/stack outside SRAM",
    )?;

    let app_data_phys = (
        profile.app_dram.0 - map.dram_low,
        profile.app_dram.1 - map.dram_low,
    );
    let app_code_phys = if profile.app_iram.1 <= map.iram_low {
        (0, 0)
    } else {
        let aliased_start = profile.app_iram.0.max(map.iram_low);
        (
            aliased_start - map.iram_low,
            profile.app_iram.1 - map.iram_low,
        )
    };
    let code_phys = (code_seg.0 - map.iram_low, code_seg.1 - map.iram_low);
    let data_phys = (data_seg.0 - map.dram_low, data_seg.1 - map.dram_low);
    let stack_phys = (stack_seg.0 - map.dram_low, stack_seg.1 - map.dram_low);
    let rom_phys = (stack_seg.1 - map.dram_low, map.dram_high - map.dram_low);

    ensure(
        ranges_disjoint(code_phys, data_phys)
            && ranges_disjoint(code_phys, stack_phys)
            && ranges_disjoint(code_phys, rom_phys),
        "split-bus iram_seg aliases bootloader data or ROM RAM",
    )?;
    ensure_split_bus_phys_disjoint(app_data_phys, code_phys, data_phys, stack_phys, rom_phys)?;
    ensure_split_bus_phys_disjoint(app_code_phys, code_phys, data_phys, stack_phys, rom_phys)?;
    Ok(())
}

fn validate_soc_ram_windows(profile: &SocProfile) -> Result<(), &'static str> {
    const STACK_RESERVE_BYTES: u32 = 0x2000;
    ensure(profile.stack_top.is_multiple_of(16), "stack_top unaligned")?;
    ensure(profile.iram_seg_len >= 0x8000, "iram_seg_len too small")?;
    ensure(profile.dram_seg_len >= 0x5000, "dram_seg_len too small")?;
    let iram_end = profile
        .iram_seg_origin
        .checked_add(profile.iram_seg_len)
        .ok_or("iram_seg overflow")?;
    let dram_end = profile
        .dram_seg_origin
        .checked_add(profile.dram_seg_len)
        .ok_or("dram_seg overflow")?;
    let stack_bottom = profile
        .stack_top
        .checked_sub(STACK_RESERVE_BYTES)
        .ok_or("stack_top underflow")?;
    ensure(dram_end <= stack_bottom, "dram_seg overlaps stack")?;
    ensure(
        profile.app_dram.0 < profile.app_dram.1,
        "invalid app_dram window",
    )?;
    ensure(
        profile.app_iram.0 < profile.app_iram.1,
        "invalid app_iram window",
    )?;
    let code_seg = (profile.iram_seg_origin, iram_end);
    let data_seg = (profile.dram_seg_origin, dram_end);
    let stack_seg = (stack_bottom, profile.stack_top);
    validate_boot_ram_disjoint(profile, code_seg, data_seg, stack_seg)?;
    if let Some(sram_map) = split_bus_sram_map(profile.family) {
        validate_split_bus_id_alias_disjoint(profile, &sram_map, code_seg, data_seg, stack_seg)?;
    }
    Ok(())
}

fn validate_soc_identity(profile: &SocProfile) -> Result<(), &'static str> {
    let canonical = profile_for(profile.family);
    ensure(profile.arch == canonical.arch, "SoC arch mismatches family")?;
    ensure(
        profile.target_triple == canonical.target_triple,
        "SoC target_triple mismatches family",
    )?;
    ensure(
        profile.hal_gen == canonical.hal_gen,
        "SoC hal_gen mismatches family",
    )?;
    ensure(
        profile.bootloader_flash_offset == canonical.bootloader_flash_offset,
        "SoC bootloader_flash_offset mismatches family",
    )?;
    ensure(
        profile.chip_id == canonical.chip_id,
        "SoC chip_id mismatches family",
    )?;
    Ok(())
}

/// Validates runtime invariants of a [`SocProfile`].
///
/// # Errors
/// Returns a static diagnostic string if SRAM alignment, window bounds, or
/// peripheral base addresses violate invariants.
pub fn validate_soc_profile(profile: &SocProfile) -> Result<(), &'static str> {
    validate_soc_identity(profile)?;
    validate_soc_ram_windows(profile)?;
    ensure(
        profile.drom0_start < profile.drom0_end,
        "invalid drom0 window",
    )?;
    ensure(
        profile.irom0_start < profile.irom0_end,
        "invalid irom0 window",
    )?;
    ensure(profile.uart0_base != 0, "uart0_base is zero")?;
    ensure(profile.uart1_base != 0, "uart1_base is zero")?;
    ensure(profile.rng_data_reg != 0, "rng_data_reg is zero")?;
    ensure(profile.spi0_base != 0, "spi0_base is zero")?;
    ensure(profile.spi1_base != 0, "spi1_base is zero")?;
    ensure(profile.efuse_base != 0, "efuse_base is zero")?;
    ensure(profile.sha_base != 0, "sha_base is zero")?;
    ensure(profile.mmu_table_base != 0, "mmu_table_base is zero")?;
    ensure(profile.rom_spiflash_read != 0, "rom_spiflash_read is zero")?;
    ensure(
        profile.rom_cache_disable != profile.rom_cache_enable
            && profile.rom_cache_disable != profile.rom_cache_invalidate
            && profile.rom_cache_enable != profile.rom_cache_invalidate,
        "duplicate cache ROM entrypoint",
    )?;
    ensure(
        matches!(profile.secure_version_bits, 4 | 9 | 16 | 32),
        "invalid secure_version_bits",
    )?;
    ensure(
        (2..=3).contains(&profile.max_major_chip_rev),
        "invalid max_major_chip_rev",
    )?;
    Ok(())
}

/// Claims a single-core MMIO/ROM singleton flag without requiring hardware CAS
/// on `riscv32imc` targets.
// DEVIATION R8-8: Bare-metal singleton claiming requires target_arch cfg
// gating. Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
#[inline(never)]
pub(crate) fn claim_singleton(flag: &core::sync::atomic::AtomicBool) -> bool {
    use core::sync::atomic::Ordering;
    // DEVIATION R8-8: Atomic CAS availability depends on target_has_atomic cfg.
    // Approved by Jose Molina on 2026-12-12.
    #[cfg(target_has_atomic = "8")]
    {
        flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
    // DEVIATION R8-8: Non-CAS fallback for riscv32imc requires
    // target_has_atomic cfg. Approved by Jose Molina on 2026-12-12.
    #[cfg(not(target_has_atomic = "8"))]
    {
        if flag.load(Ordering::Acquire) {
            false
        } else {
            flag.store(true, Ordering::Release);
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        profile_for, ArchKind, SocFamily, ACTIVE_SOC, ALL_SOC_PROFILES, ESP32C2_PROFILE,
        ESP32C3_PROFILE, ESP32H2_PROFILE, ESP32P4_PROFILE, ESP32S2_PROFILE, ESP32S3_PROFILE,
        ESP32_PROFILE,
    };

    #[test]
    fn all_soc_profiles_have_aligned_non_overlapping_sram_geometry() {
        for prof in &ALL_SOC_PROFILES {
            assert_eq!(prof.stack_top % 16, 0, "{} stack_top", prof.name);
            assert!(prof.iram_seg_len >= 0x8000, "{} iram len", prof.name);
            assert!(prof.dram_seg_len >= 0x5000, "{} dram len", prof.name);
            assert_ne!(prof.uart0_base, 0, "{} uart0", prof.name);
            assert_ne!(prof.uart1_base, 0, "{} uart1", prof.name);
            assert_ne!(prof.rng_data_reg, 0, "{} rng", prof.name);
            assert_ne!(prof.sha_base, 0, "{} sha", prof.name);
            assert_ne!(prof.mmu_table_base, 0, "{} mmu_table", prof.name);
            assert_ne!(prof.rtc_cntl_base, 0, "{} rtc", prof.name);
            assert_ne!(prof.cache_mmu_base, 0, "{} cache/mmu", prof.name);
            assert_ne!(prof.rom_ets_printf, 0, "{} ets_printf", prof.name);
            assert_eq!(profile_for(prof.family), prof);
        }
    }

    #[test]
    fn riscv_and_xtensa_architectures_match_chip_families() {
        assert_eq!(profile_for(SocFamily::Esp32).arch, ArchKind::Xtensa);
        assert_eq!(profile_for(SocFamily::Esp32S2).arch, ArchKind::Xtensa);
        assert_eq!(profile_for(SocFamily::Esp32S3).arch, ArchKind::Xtensa);
        assert_eq!(profile_for(SocFamily::Esp32C3).arch, ArchKind::RiscV);
        assert_eq!(profile_for(SocFamily::Esp32C6).arch, ArchKind::RiscV);
        assert_eq!(ACTIVE_SOC, ESP32_PROFILE);
    }

    #[test]
    fn all_nine_soc_profiles_pass_validation_and_flash_budgets() {
        assert_eq!(ALL_SOC_PROFILES.len(), 9);
        for prof in &ALL_SOC_PROFILES {
            assert_eq!(
                super::validate_soc_profile(prof),
                Ok(()),
                "validate_soc_profile failed for {}",
                prof.name
            );
            let budget = 0x8000 - prof.bootloader_flash_offset();
            match prof.family {
                SocFamily::Esp32 | SocFamily::Esp32S2 => assert_eq!(budget, 28_672),
                SocFamily::Esp32S3
                | SocFamily::Esp32C2
                | SocFamily::Esp32C3
                | SocFamily::Esp32C6
                | SocFamily::Esp32H2 => assert_eq!(budget, 32_768),
                SocFamily::Esp32C5 | SocFamily::Esp32P4 => assert_eq!(budget, 24_576),
            }
        }
    }

    #[test]
    fn verified_esp_idf_v55_security_widths_revisions_and_fixes() {
        for prof in &ALL_SOC_PROFILES {
            let expected_bits = match prof.family {
                SocFamily::Esp32 => 32,
                SocFamily::Esp32C5 => 9,
                SocFamily::Esp32C2 => 4,
                SocFamily::Esp32S2
                | SocFamily::Esp32S3
                | SocFamily::Esp32C3
                | SocFamily::Esp32C6
                | SocFamily::Esp32H2
                | SocFamily::Esp32P4 => 16,
            };
            assert_eq!(
                prof.secure_version_bits, expected_bits,
                "{} secure_version_bits",
                prof.name
            );
            let expected_rev = match prof.family {
                SocFamily::Esp32 | SocFamily::Esp32S3 | SocFamily::Esp32C3 | SocFamily::Esp32P4 => {
                    3
                }
                SocFamily::Esp32S2
                | SocFamily::Esp32C2
                | SocFamily::Esp32C5
                | SocFamily::Esp32C6
                | SocFamily::Esp32H2 => 2,
            };
            assert_eq!(
                prof.max_major_chip_rev, expected_rev,
                "{} max_major_chip_rev",
                prof.name
            );
        }

        assert_eq!(ESP32H2_PROFILE.timg0_base, 0x6000_9000);
        assert_eq!(ESP32H2_PROFILE.timg1_base, 0x6000_A000);
        assert_eq!(ESP32C2_PROFILE.timg1_base, 0);
        assert_eq!(ESP32C2_PROFILE.rsa_base, 0);
        assert_eq!(ESP32C2_PROFILE.ecc_base, 0x6003_E000);
        assert_eq!(ESP32S2_PROFILE.drom0_end, 0x3F40_0000);
        assert_eq!(ESP32P4_PROFILE.rom_cache_disable, 0x4FC0_04D0);
        assert_eq!(ESP32P4_PROFILE.rom_cache_enable, 0x4FC0_04D4);
        assert_eq!(ESP32P4_PROFILE.rom_cache_invalidate, 0x4FC0_0404);
    }

    #[test]
    fn esp32s2_app_windows_exclude_bootloader_and_id_aliases() {
        assert_eq!(ESP32S2_PROFILE.app_dram, (0x3FFB_0000, 0x3FFD_A000));
        assert_eq!(ESP32S2_PROFILE.app_iram, (0x4002_0000, 0x4004_A000));
        assert_eq!(super::validate_soc_profile(&ESP32S2_PROFILE), Ok(()));

        // Direct overlap: app_iram reaches bootloader iram_seg.
        let mut bad_direct_iram = ESP32S2_PROFILE;
        bad_direct_iram.app_iram = (0x4002_0000, 0x4007_0000);
        assert_eq!(
            super::validate_soc_profile(&bad_direct_iram),
            Err("app_iram overlaps iram_seg")
        );

        // Direct overlap: app_dram reaches bootloader dram_seg on ESP32.
        let mut bad_direct_dram = ESP32_PROFILE;
        bad_direct_dram.app_dram = (0x3FFB_0000, 0x3FFF_1000);
        assert_eq!(
            super::validate_soc_profile(&bad_direct_dram),
            Err("app_dram overlaps dram_seg")
        );

        // Physical I/D alias: app_dram aliases bootloader iram_seg on D-bus.
        let mut bad_alias_dram = ESP32S2_PROFILE;
        bad_alias_dram.app_dram = (0x3FFB_0000, 0x3FFE_5000);
        assert_eq!(
            super::validate_soc_profile(&bad_alias_dram),
            Err("split-bus app window aliases iram_seg")
        );

        // Physical I/D alias: app_iram aliases bootloader dram_seg on I-bus.
        let mut bad_alias_iram_dram = ESP32S2_PROFILE;
        bad_alias_iram_dram.app_iram = (0x4005_5000, 0x4005_6000);
        assert_eq!(
            super::validate_soc_profile(&bad_alias_iram_dram),
            Err("split-bus app window aliases dram_seg")
        );

        // Physical I/D alias: app_iram aliases bootloader stack on I-bus.
        let mut bad_alias_iram_stack = ESP32S2_PROFILE;
        bad_alias_iram_stack.app_iram = (0x4005_AB00, 0x4005_CB00);
        assert_eq!(
            super::validate_soc_profile(&bad_alias_iram_stack),
            Err("split-bus app window aliases stack")
        );

        // Physical I/D alias: app_iram aliases Mask ROM RAM on I-bus.
        let mut bad_alias_iram_rom = ESP32S2_PROFILE;
        bad_alias_iram_rom.app_iram = (0x4005_CB00, 0x4007_0000);
        assert_eq!(
            super::validate_soc_profile(&bad_alias_iram_rom),
            Err("split-bus app window aliases ROM RAM")
        );

        // Mask ROM RAM direct overlap on D-bus.
        let mut bad_dram_rom = ESP32S2_PROFILE;
        bad_dram_rom.app_dram = (0x3FFE_CB00, 0x4000_0000);
        assert_eq!(
            super::validate_soc_profile(&bad_dram_rom),
            Err("split-bus app window aliases ROM RAM")
        );
    }

    #[test]
    fn gen2_split_bus_socs_exclude_bootloader_id_aliases() {
        assert_eq!(ESP32S3_PROFILE.app_dram, (0x3FC8_8000, 0x3FCD_8700));
        assert_eq!(ESP32C2_PROFILE.app_dram, (0x3FCA_0000, 0x3FCC_8370));
        assert_eq!(ESP32C3_PROFILE.app_dram, (0x3FC8_0000, 0x3FCC_BF10));

        // Regression: historical uncapped app_dram windows alias iram_seg.
        for (base, old_dram_end, one_past_cap) in [
            (ESP32S3_PROFILE, 0x3FCE_2700, 0x3FCD_8701),
            (ESP32C2_PROFILE, 0x3FCD_5B70, 0x3FCC_8371),
            (ESP32C3_PROFILE, 0x3FCD_5710, 0x3FCC_BF11),
        ] {
            let mut old_prof = base;
            old_prof.app_dram.1 = old_dram_end;
            assert_eq!(
                super::validate_soc_profile(&old_prof),
                Err("split-bus app window aliases iram_seg"),
                "{} old app_dram must be rejected",
                base.name
            );

            let mut off_by_one = base;
            off_by_one.app_dram.1 = one_past_cap;
            assert_eq!(
                super::validate_soc_profile(&off_by_one),
                Err("split-bus app window aliases iram_seg"),
                "{} 1-byte iram_seg alias must be rejected",
                base.name
            );
        }

        // Physical I-bus alias of bootloader dram_seg, stack, and ROM RAM.
        let mut s3_iram_aliases_dram = ESP32S3_PROFILE;
        s3_iram_aliases_dram.app_iram = (0x403D_2700, 0x403D_3700);
        assert_eq!(
            super::validate_soc_profile(&s3_iram_aliases_dram),
            Err("split-bus app window aliases dram_seg")
        );

        let mut c2_iram_aliases_stack = ESP32C2_PROFILE;
        c2_iram_aliases_stack.app_iram = (0x403B_AB70, 0x403B_CB70);
        assert_eq!(
            super::validate_soc_profile(&c2_iram_aliases_stack),
            Err("split-bus app window aliases stack")
        );

        let mut c3_iram_aliases_rom = ESP32C3_PROFILE;
        c3_iram_aliases_rom.app_iram = (0x403D_C710, 0x403E_0000);
        assert_eq!(
            super::validate_soc_profile(&c3_iram_aliases_rom),
            Err("split-bus app window aliases ROM RAM")
        );

        // C2 I-bus-only SRAM0 window has no DRAM alias and remains valid.
        let mut c2_sram0_only = ESP32C2_PROFILE;
        c2_sram0_only.app_iram = (0x4037_C000, 0x4038_0000);
        assert_eq!(super::validate_soc_profile(&c2_sram0_only), Ok(()));

        // Bootloader iram_seg itself must not alias dram_seg.
        let mut s3_boot_self_alias = ESP32S3_PROFILE;
        s3_boot_self_alias.iram_seg_len = 0xB000;
        assert_eq!(
            super::validate_soc_profile(&s3_boot_self_alias),
            Err("split-bus iram_seg aliases bootloader data or ROM RAM")
        );
    }

    #[test]
    fn active_soc_matches_build_target_and_identity_validation() {
        assert!(super::active_soc_matches_build_target(
            SocFamily::Esp32,
            None
        ));
        assert!(super::active_soc_matches_build_target(
            SocFamily::Esp32S3,
            Some(SocFamily::Esp32S3)
        ));
        assert!(!super::active_soc_matches_build_target(
            SocFamily::Esp32,
            Some(SocFamily::Esp32S3)
        ));
        assert!(!super::active_soc_matches_build_target(
            SocFamily::Esp32C3,
            Some(SocFamily::Esp32C6)
        ));

        let mut bad_arch = ESP32S3_PROFILE;
        bad_arch.arch = ArchKind::RiscV;
        assert_eq!(
            super::validate_soc_profile(&bad_arch),
            Err("SoC arch mismatches family")
        );

        let mut bad_triple = ESP32C3_PROFILE;
        bad_triple.target_triple = "riscv32imac-unknown-none-elf";
        assert_eq!(
            super::validate_soc_profile(&bad_triple),
            Err("SoC target_triple mismatches family")
        );

        let mut bad_hal = ESP32S3_PROFILE;
        bad_hal.hal_gen = super::HalGeneration::Gen1Esp32;
        assert_eq!(
            super::validate_soc_profile(&bad_hal),
            Err("SoC hal_gen mismatches family")
        );

        let mut bad_offset = ESP32S3_PROFILE;
        bad_offset.bootloader_flash_offset = 0x1000;
        assert_eq!(
            super::validate_soc_profile(&bad_offset),
            Err("SoC bootloader_flash_offset mismatches family")
        );

        let mut bad_chip = ESP32S3_PROFILE;
        bad_chip.chip_id = 0x0000;
        assert_eq!(
            super::validate_soc_profile(&bad_chip),
            Err("SoC chip_id mismatches family")
        );
    }
}
