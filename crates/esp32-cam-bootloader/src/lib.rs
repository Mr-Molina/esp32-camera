//! Pure-Rust 2nd-stage bootloader for ESP32-WROVER.

#![no_std]
#![cfg_attr(target_arch = "xtensa", feature(asm_experimental_arch))]

pub mod boot;
pub mod clock_spi_psram;
pub mod config;
pub mod console;
pub mod ecdsa_curves;
pub mod efuse_ecc;
pub mod flash_enc;
pub mod flash_mmap;
pub mod flash_vendor;
pub mod gpio16;
#[cfg(any(
    not(any(target_arch = "xtensa", target_arch = "riscv32")),
    all(
        target_arch = "xtensa",
        not(feature = "esp32s2"),
        not(feature = "esp32s3"),
        not(feature = "esp32c2"),
        not(feature = "esp32c3"),
        not(feature = "esp32c5"),
        not(feature = "esp32c6"),
        not(feature = "esp32h2"),
        not(feature = "esp32p4"),
    )
))]
pub mod hal_gen1_esp32;
pub mod hal_gen2_extmem;
pub mod hal_gen3_pmu_lp;
pub mod hal_gen4_p4;
pub mod hw_crypto;
pub mod image_verify;
pub mod mem_protect;
pub mod mmu_jump;
pub mod otadata;
pub mod partitions;
pub mod rng;
pub mod rom_boundary;
pub mod rtc_retain;
pub mod secure_boot;
pub mod secure_boot_v1;
pub mod soc;
pub mod strap;
pub mod wdt;

pub use boot::{
    check_efuse_profile_compatibility, ensure_flash_encryption, prepare_boot_image,
    prepare_boot_image_with_config, prepare_boot_image_with_encryption,
    prepare_boot_image_with_hooks, prepare_boot_image_with_log, prepare_boot_image_with_security,
    BoardInitHooks, BootEncryptionPolicy, BootError, BootHw, BootLogSink, BootSecureConfig,
    BootSecurityCtx, BootStrapConfig, FlashEncryptionStatus, NoopBoardHooks, BOOT_FAIL_PANIC,
};
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
pub use boot::{run_bootloader, run_bootloader_with_hooks};
#[cfg(target_arch = "xtensa")]
pub use boot::{run_xtensa_boot, run_xtensa_boot_with_hooks};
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
pub use clock_spi_psram::XtensaClockMmio;
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
pub use clock_spi_psram::{attach_flash_4mb_dio, configure_bbpll_240m_apb_80m};
pub use clock_spi_psram::{
    bbpll_freq_for_cpu, calibrate_rtc_slow_clk_hz, clamp_target_cpu_freq, configure_system_clocks,
    configure_system_clocks_for_soc, configure_ticks, esp32_bbpll_config, estimate_xtal_mhz,
    soc_max_cpu_freq, uart0_clkdiv_for_115200, BbpllFreqMhz, ClockError, ClockMmio, ClockReadReg,
    ClockWriteReg, CpuFreqMhz, Esp32BbpllConfig, SocClockPlan, XtalFreqMhz,
};
pub use config::{
    encode_boot_cfg_note, BootCompileConfig, ConfigError, EraseOtaPolicy, FlashEncReleaseMode,
    Md5Policy, PinTriggerLevel, SkipValidatePolicy, ACTIVE_BOOT_CONFIG, ACTIVE_SBV1_PUBKEY,
    BOOT_CFG_NOTE_MAGIC, MAX_ERASE_LABELS,
};
pub use console::{
    configure_console_uart, emit_console_bytes, emit_console_bytes_with_mode, fmt_dec_u32,
    fmt_hex_u32, plan_uart_route, should_emit_log, write_usb_jtag_bounded, BootLogLevel,
    ConsoleError, ConsoleMmio, TargetConsoleMmio, UartRoutePlan, UsbJtagEmitMode,
    ACTIVE_BOOT_LOG_LEVEL, USB_JTAG_CONSOLE_ENABLED, USB_JTAG_MAX_FIFO_POLLS,
};
pub use ecdsa_curves::{SoftwareEcdsaP192, SoftwareEcdsaP384};
pub use efuse_ecc::{
    encode_efuse_esp32_3_4, encode_efuse_rs_44_32, next_spi_boot_crypt_cnt_bit, EfuseError,
    FlashCryptScheme,
};
pub use flash_enc::{
    apply_flash_encryption_lockouts, migrate_flash_encryption_idempotent,
    migrate_flash_encryption_idempotent_for_soc, EncJournalEntry, FlashEncMigrationParams,
    ENC_JOURNAL_INTENT_MAGIC, ENC_JOURNAL_MAGIC,
};
pub use flash_mmap::BootMmapScratch;
pub use flash_vendor::{
    configure_qio_wp_pin, detect_flash_capacity_bytes, enter_4byte_addr_mode, exit_4byte_addr_mode,
    init_flash_vendor_and_addressing, is_xmc_chip_strict, read_sfdp_params,
    select_addr_width_for_soc, xmc_startup_flow, FlashAddrWidth, FlashReadBusMode,
    FlashVendorError, FlashVendorInitSummary, SfdpAddrBytes, SfdpParams,
};
pub use gpio16::{init_gpio16_psram_cs, Gpio16ReadReg, Gpio16WriteReg, GpioMmio};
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
pub use gpio16::{init_gpio16_xtensa, XtensaGpioMmio};
pub use hw_crypto::{
    CryptoHwError, EccPointVerifier, EcdsaCurve, HwEcc, HwSha256, HwSha256Stream,
    Sha256Accelerator, ShaMmioOps, SoftwareSha256Accel, MAX_SHA_BUSY_POLLS,
};
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
pub use hw_crypto::{TargetHwSha256, TargetShaMmio};
pub use image_verify::{
    parse_app_image_for_fast_wake, verify_app_image, verify_app_image_for_soc, ImageLoadMode,
    ImageVerifyError, SegmentKind, VerifiedImage, VerifiedSegment,
};
pub use mem_protect::{
    apply_region_protection, compute_riscv_pmp_plan, validate_region_table,
    validate_xtensa_region_table, MemProtectOps, MpuRegion, MpuRegionAttr, RiscvPmpPlan,
    StaticMemProtect, TargetMemProtect, XtensaRegionEntry, XtensaTlbKind,
    BOOTLOADER_PROTECT_REGIONS, XTENSA_PROTECT_ENTRIES,
};
pub use mmu_jump::{
    compute_mmu_mapping, compute_mmu_mapping_for_soc, load_ram_and_map_mmu, BootJumpError,
    CacheMaskControl, MmuMappingPlan, RamSink,
};
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
pub use mmu_jump::{jump_to_entry, XtensaDportMask, XtensaRamSink};
pub use otadata::{
    commit_pending_verify_with_encryption, crc32_esp_ota, select_and_update_otadata,
    select_otadata, select_otadata_with_encryption, BootCandidate, OtaImgState, OtaSelectEntry,
    OtaSelectError, OtaSelection, MAX_BOOT_CANDIDATES,
};
pub use partitions::{
    encode_md5_entry, md5_digest, parse_partition_table, parse_partition_table_with_opts,
    verify_partition_table_v2_signature, verify_partition_table_v2_signature_at,
    DataPartitionEntry, Md5Hasher, PartitionError, PartitionLayout, PartitionParseOpts,
    PartitionSpan, MAX_DATA_PARTITIONS, MAX_ENCRYPTED_DATA_PARTITIONS, PART_FLAG_ENCRYPTED,
    PART_SUBTYPE_TEST,
};
pub use rng::{BootloaderRng, RngError, RngMmio, TargetRngMmio, MAX_RNG_BYTES};
pub use rom_boundary::{
    is_flash_encryption_enabled, min_writable_flash_offset, next_flash_crypt_cnt_bit,
    rom_ets_delay_us, rom_rtc_get_reset_reason, AlignedBounce64, AlignedSectorBuf, CacheControl,
    CpuId, EfuseControl, EfuseSecurityLockouts, FlashDecryptState, FlashError, FlashIo, NoopEfuse,
    RevokePolicy, SecureBootDigestSlot, SecureBootMode, FLASH_SECTOR_SIZE,
};
#[cfg(test)]
pub use rom_boundary::{MockCache, MockFlash};
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
pub use rom_boundary::{RomCache, RomFlash};
pub use rtc_retain::{
    can_skip_validate_for_deep_sleep, crc32_rtc_retain, rtc_retain_base_checked,
    rtc_retain_base_for_soc, update_rtc_retain_on_boot, validate_rtc_retain_record,
    validate_rtc_retain_window, NoopRtcRetain, RtcRetainError, RtcRetainIo, RtcRetainRecord,
    TargetRtcRetainIo, RESET_REASON_DEEPSLEEP, RESET_REASON_POWERON,
};
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
pub use secure_boot::RomRsa;
#[cfg(any(
    not(any(target_arch = "xtensa", target_arch = "riscv32")),
    feature = "profile-secboot-v1"
))]
pub use secure_boot::SoftwareEcdsaP256;
pub use secure_boot::{
    enable_secure_boot_v2_first_boot, enforce_anti_rollback, enforce_anti_rollback_with_bits,
    parse_v2_sig_block, read_app_secure_version, verify_image_secure_boot,
    verify_rsa3072_pss_sha256, verify_v1_signature, verify_v2_signature_block,
    verify_v2_signature_sector, verify_v2_signature_sector_slots, EcdsaP256Verifier,
    RejectEcdsaP256, Rsa3072PubKey, RsaModExp, SecureBootError, SecureBootImageParams,
    SecureBootV2Algo, SecureBootV2Block, SoftwareRsa,
};
pub use secure_boot_v1::{ensure_secure_boot_v1_provisioned, SecureBootV1IvDigest};
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
pub use soc::{
    TargetCache, TargetCacheMask, TargetClockMmio, TargetEfuse, TargetGpioMmio, TargetRamSink,
    TargetWdtMmio,
};
pub use strap::{
    check_long_hold_gpio, check_test_strap_hold, erase_factory_reset_partitions,
    pull_mode_for_level, sample_strap_override, sample_strap_override_with_levels,
    sample_strap_pin, StrapError, StrapHoldOutcome, StrapOverrideConfig, StrapPullMode,
};
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
pub use wdt::XtensaWdtMmio;
pub use wdt::{
    configure_all_watchdogs_and_glitch, configure_brownout_and_isolation, configure_vddsdio_boost,
    configure_watchdogs, configure_watchdogs_and_isolation, hold_app_cpu_in_reset,
    record_boot_stage, rtc_wdt_feed, sw_reset_and_halt, trigger_sw_reset, VddSdioMode, WdtMmio,
    WdtReg, BOOT_BREADCRUMB_REG,
};
