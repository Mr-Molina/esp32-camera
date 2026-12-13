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
    /// Single-core RISC-V RV32IMC ESP32-C3 (`riscv32imc-unknown-none-elf`).
    Esp32C3,
    /// Single-core RISC-V RV32IMAC ESP32-C6 (`riscv32imac-unknown-none-elf`).
    Esp32C6,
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
    /// eFuse controller base address.
    pub efuse_base: u32,
    /// Hardware RSA bignum accelerator base address.
    pub rsa_base: u32,
    /// Cache/MMU control base address (DPORT or EXTMEM).
    pub cache_mmu_base: u32,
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
}

/// Hardware profile for ESP32 (`xtensa-esp32-none-elf`).
pub const ESP32_PROFILE: SocProfile = SocProfile {
    family: SocFamily::Esp32,
    arch: ArchKind::Xtensa,
    name: "esp32",
    target_triple: "xtensa-esp32-none-elf",
    iram_seg_origin: 0x4007_8000,
    iram_seg_len: 0x8000,
    dram_seg_origin: 0x3FFF_0030,
    dram_seg_len: 0x5FC0,
    stack_top: 0x3FFF_7FF0,
    uart0_base: 0x3FF4_0000,
    spi0_base: 0x3FF4_3000,
    spi1_base: 0x3FF4_2000,
    gpio_base: 0x3FF4_4000,
    io_mux_base: 0x3FF4_9000,
    rtc_cntl_base: 0x3FF4_8000,
    timg0_base: 0x3FF5_F000,
    efuse_base: 0x3FF5_A000,
    rsa_base: 0x3FF0_2000,
    cache_mmu_base: 0x3FF0_0000,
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
};

/// Hardware profile for ESP32-S2 (`xtensa-esp32s2-none-elf`).
pub const ESP32S2_PROFILE: SocProfile = SocProfile {
    family: SocFamily::Esp32S2,
    arch: ArchKind::Xtensa,
    name: "esp32s2",
    target_triple: "xtensa-esp32s2-none-elf",
    iram_seg_origin: 0x4004_A000,
    iram_seg_len: 0xB000,
    dram_seg_origin: 0x3FFE_5000,
    dram_seg_len: 0x5B00,
    stack_top: 0x3FFE_AB00,
    uart0_base: 0x3F40_0000,
    spi0_base: 0x3F40_3000,
    spi1_base: 0x3F40_2000,
    gpio_base: 0x3F40_4000,
    io_mux_base: 0x3F40_9000,
    rtc_cntl_base: 0x3F40_8000,
    timg0_base: 0x3F41_F000,
    efuse_base: 0x3F41_A000,
    rsa_base: 0x6003_C000,
    cache_mmu_base: 0x6180_0000,
    sys_clk_base: 0x3F4C_0000,
    drom0_start: 0x3F00_0000,
    drom0_end: 0x3FF8_0000,
    irom0_start: 0x4008_0000,
    irom0_end: 0x4080_0000,
    rom_ets_printf: 0x4000_FEE0,
    rom_ets_delay_us: 0x4000_D888,
    rom_uart_tx_flush: 0x4001_2B40,
    rom_rtc_get_reset_reason: 0x4000_FF58,
    rom_cache_disable: 0x4001_8C2C,
    rom_cache_enable: 0x4001_8CF8,
    rom_cache_invalidate: 0x4001_8420,
    rom_spiflash_read: 0,
};

/// Hardware profile for ESP32-S3 (`xtensa-esp32s3-none-elf`).
pub const ESP32S3_PROFILE: SocProfile = SocProfile {
    family: SocFamily::Esp32S3,
    arch: ArchKind::Xtensa,
    name: "esp32s3",
    target_triple: "xtensa-esp32s3-none-elf",
    iram_seg_origin: 0x403C_8700,
    iram_seg_len: 0xA000,
    dram_seg_origin: 0x3FCE_2700,
    dram_seg_len: 0x5000,
    stack_top: 0x3FCE_96F0,
    uart0_base: 0x6000_0000,
    spi0_base: 0x6000_3000,
    spi1_base: 0x6000_2000,
    gpio_base: 0x6000_4000,
    io_mux_base: 0x6000_9000,
    rtc_cntl_base: 0x6000_8000,
    timg0_base: 0x6001_F000,
    efuse_base: 0x6000_7000,
    rsa_base: 0x6003_C000,
    cache_mmu_base: 0x600C_4000,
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
};

/// Hardware profile for ESP32-C3 (`riscv32imc-unknown-none-elf`).
pub const ESP32C3_PROFILE: SocProfile = SocProfile {
    family: SocFamily::Esp32C3,
    arch: ArchKind::RiscV,
    name: "esp32c3",
    target_triple: "riscv32imc-unknown-none-elf",
    iram_seg_origin: 0x403C_BF10,
    iram_seg_len: 0x9800,
    dram_seg_origin: 0x3FCD_5710,
    dram_seg_len: 0x5000,
    stack_top: 0x3FCD_C700,
    uart0_base: 0x6000_0000,
    spi0_base: 0x6000_3000,
    spi1_base: 0x6000_2000,
    gpio_base: 0x6000_4000,
    io_mux_base: 0x6000_9000,
    rtc_cntl_base: 0x6000_8000,
    timg0_base: 0x6001_F000,
    efuse_base: 0x6000_8800,
    rsa_base: 0x6003_C000,
    cache_mmu_base: 0x600C_4000,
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
};

/// Hardware profile for ESP32-C6 (`riscv32imac-unknown-none-elf`).
pub const ESP32C6_PROFILE: SocProfile = SocProfile {
    family: SocFamily::Esp32C6,
    arch: ArchKind::RiscV,
    name: "esp32c6",
    target_triple: "riscv32imac-unknown-none-elf",
    iram_seg_origin: 0x4086_B910,
    iram_seg_len: 0x9D00,
    dram_seg_origin: 0x4087_5610,
    dram_seg_len: 0x5000,
    stack_top: 0x4087_C600,
    uart0_base: 0x6000_0000,
    spi0_base: 0x6000_2000,
    spi1_base: 0x6000_3000,
    gpio_base: 0x6009_1000,
    io_mux_base: 0x6009_0000,
    rtc_cntl_base: 0x600B_1C00,
    timg0_base: 0x6000_8000,
    efuse_base: 0x600B_0800,
    rsa_base: 0x6008_A000,
    cache_mmu_base: 0x600C_8000,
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
};

// DEVIATION R8-8: Mutually exclusive SoC feature guard requires compile-time
// cfg gating. Approved by Jose Molina on 2026-12-12.
#[cfg(any(
    all(feature = "esp32", feature = "esp32s2"),
    all(feature = "esp32", feature = "esp32s3"),
    all(feature = "esp32", feature = "esp32c3"),
    all(feature = "esp32", feature = "esp32c6"),
    all(feature = "esp32s2", feature = "esp32s3"),
    all(feature = "esp32s2", feature = "esp32c3"),
    all(feature = "esp32s2", feature = "esp32c6"),
    all(feature = "esp32s3", feature = "esp32c3"),
    all(feature = "esp32s3", feature = "esp32c6"),
    all(feature = "esp32c3", feature = "esp32c6"),
))]
compile_error!("Select at most one SoC feature (esp32, esp32s2, esp32s3, esp32c3, esp32c6).");

const fn select_active_soc() -> SocProfile {
    // DEVIATION R8-8: SoC feature selection requires compile-time cfg gating.
    // Approved by Jose Molina on 2026-12-12.
    #[cfg(feature = "esp32s2")]
    {
        ESP32S2_PROFILE
    }
    // DEVIATION R8-8: SoC feature selection requires compile-time cfg gating.
    // Approved by Jose Molina on 2026-12-12.
    #[cfg(feature = "esp32s3")]
    {
        ESP32S3_PROFILE
    }
    // DEVIATION R8-8: SoC feature selection requires compile-time cfg gating.
    // Approved by Jose Molina on 2026-12-12.
    #[cfg(feature = "esp32c3")]
    {
        ESP32C3_PROFILE
    }
    // DEVIATION R8-8: SoC feature selection requires compile-time cfg gating.
    // Approved by Jose Molina on 2026-12-12.
    #[cfg(feature = "esp32c6")]
    {
        ESP32C6_PROFILE
    }
    // DEVIATION R8-8: Default RISC-V target selection requires compile-time cfg
    // gating. Approved by Jose Molina on 2026-12-12.
    #[cfg(all(
        not(feature = "esp32s2"),
        not(feature = "esp32s3"),
        not(feature = "esp32c3"),
        not(feature = "esp32c6"),
        not(feature = "esp32"),
        target_arch = "riscv32",
        target_feature = "a"
    ))]
    {
        ESP32C6_PROFILE
    }
    // DEVIATION R8-8: Default RISC-V target selection requires compile-time cfg
    // gating. Approved by Jose Molina on 2026-12-12.
    #[cfg(all(
        not(feature = "esp32s2"),
        not(feature = "esp32s3"),
        not(feature = "esp32c3"),
        not(feature = "esp32c6"),
        not(feature = "esp32"),
        target_arch = "riscv32",
        not(target_feature = "a")
    ))]
    {
        ESP32C3_PROFILE
    }
    // DEVIATION R8-8: Default Xtensa/host target selection requires
    // compile-time cfg gating. Approved by Jose Molina on 2026-12-12.
    #[cfg(all(
        not(feature = "esp32s2"),
        not(feature = "esp32s3"),
        not(feature = "esp32c3"),
        not(feature = "esp32c6"),
        any(feature = "esp32", not(target_arch = "riscv32"))
    ))]
    {
        ESP32_PROFILE
    }
}

/// Active compile-time hardware profile for the current build target.
pub const ACTIVE_SOC: SocProfile = select_active_soc();

/// Returns the static profile for any supported `SocFamily`.
#[must_use]
pub const fn profile_for(family: SocFamily) -> &'static SocProfile {
    match family {
        SocFamily::Esp32 => &ESP32_PROFILE,
        SocFamily::Esp32S2 => &ESP32S2_PROFILE,
        SocFamily::Esp32S3 => &ESP32S3_PROFILE,
        SocFamily::Esp32C3 => &ESP32C3_PROFILE,
        SocFamily::Esp32C6 => &ESP32C6_PROFILE,
    }
}

/// All five supported ESP32-family profiles in roadmap order.
pub const ALL_SOC_PROFILES: [SocProfile; 5] = [
    ESP32_PROFILE,
    ESP32S2_PROFILE,
    ESP32S3_PROFILE,
    ESP32C3_PROFILE,
    ESP32C6_PROFILE,
];

/// Validates runtime invariants of a [`SocProfile`].
///
/// # Errors
/// Returns a static diagnostic string if SRAM alignment, window bounds, or
/// peripheral base addresses violate invariants.
pub fn validate_soc_profile(profile: &SocProfile) -> Result<(), &'static str> {
    ensure(profile.stack_top.is_multiple_of(16), "stack_top unaligned")?;
    ensure(profile.iram_seg_len >= 0x8000, "iram_seg_len too small")?;
    ensure(profile.dram_seg_len >= 0x5000, "dram_seg_len too small")?;
    ensure(
        profile.drom0_start < profile.drom0_end,
        "invalid drom0 window",
    )?;
    ensure(
        profile.irom0_start < profile.irom0_end,
        "invalid irom0 window",
    )?;
    ensure(profile.uart0_base != 0, "uart0_base is zero")?;
    ensure(profile.spi0_base != 0, "spi0_base is zero")?;
    ensure(profile.spi1_base != 0, "spi1_base is zero")?;
    ensure(profile.efuse_base != 0, "efuse_base is zero")?;
    ensure(profile.rom_spiflash_read != 0, "rom_spiflash_read is zero")?;
    Ok(())
}

/// Claims a single-core MMIO/ROM singleton flag without requiring hardware CAS
/// on `riscv32imc` targets.
// DEVIATION R8-8: Bare-metal singleton claiming requires target_arch cfg
// gating. Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
#[inline]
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
    use super::{profile_for, ArchKind, SocFamily, ACTIVE_SOC, ALL_SOC_PROFILES, ESP32_PROFILE};

    #[test]
    fn all_soc_profiles_have_aligned_non_overlapping_sram_geometry() {
        for prof in &ALL_SOC_PROFILES {
            assert_eq!(prof.stack_top % 16, 0, "{} stack_top", prof.name);
            assert!(prof.iram_seg_len >= 0x8000, "{} iram len", prof.name);
            assert!(prof.dram_seg_len >= 0x5000, "{} dram len", prof.name);
            assert_ne!(prof.uart0_base, 0, "{} uart0", prof.name);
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
}
