// DEVIATION R5-1: 28672-byte flash limit prevents >= 2.0 ensure/fn.
// Approved by Jose Molina on 2026-12-12.
//! Pure-Rust 2nd-stage bootloader orchestration for ESP32-WROVER.
//!
//! Coordinates early GPIO 16 PSRAM CS# pull-up, watchdog/isolation setup,
//! system tick configuration, partition table validation, OTADATA slot
//! selection and rollback, image verification, RAM loading, MMU mapping, and
//! final Xtensa entry handoff.
//!
//! # Boot breadcrumbs
//!
//! Progress and failures are recorded in [`BOOT_BREADCRUMB_REG`]
//! (`RTC_CNTL_STORE0`), which survives the software/watchdog reset, so the
//! last value written tells where the previous boot attempt stopped.
//!
//! Encoding (`u32`):
//!
//! | Bits    | Meaning
//! |
//! |---------|-----------------------------------------------------------------|
//! | `31:16` | Tag `0xB007` ([`BOOT_BREADCRUMB_TAG`])
//! |
//! | `15`    | `1` = failure code, `0` = progress ([`BOOT_BREADCRUMB_FAILURE`])
//! |
//! | `14`    | Non-fatal: an otadata erase/write failed
//! ([`BOOT_FLAG_OTADATA_WRITE_ERROR`]) |
//! | `13`    | Reserved, `0`
//! |
//! | `12:8`  | Candidate index for per-candidate failures
//! ([`BOOT_CANDIDATE_INDEX_MASK`]) |
//! | `7:0`   | Code
//! |
//!
//! | Value         | Constant                         | Meaning
//! |
//! |---------------|----------------------------------|------------------------------------------|
//! | `0xB007_0001` | [`BOOT_STAGE_EARLY_HW`]          | GPIO16, watchdogs,
//! isolation configured  |
//! | `0xB007_0002` | [`BOOT_STAGE_PARTITION_OK`]      | Partition table parsed
//! |
//! | `0xB007_0003` | [`BOOT_STAGE_OTADATA_OK`]        | otadata evaluated,
//! candidates ready      |
//! | `0xB007_0004` | [`BOOT_STAGE_IMAGE_LOADED`]      | Image verified, loaded
//! and mapped        |
//! | `0xB007_0005` | [`BOOT_STAGE_JUMP_ENTRY`]        | About to jump to the
//! application         |
//! | `0xB007_8001` | [`BOOT_FAIL_HW_INIT`]            | ROM handle/flash attach
//! init failed      |
//! | `0xB007_8002` | [`BOOT_FAIL_PARTITION_TABLE`]    | Partition table
//! read/validation failed   |
//! | `0xB007_8003` | [`BOOT_FAIL_OTADATA`]            | otadata read failed /
//! no candidate       |
//! | `0xB007_8n04` | [`BOOT_FAIL_VERIFY`]             | Candidate `n` failed
//! image verification  |
//! | `0xB007_8n05` | [`BOOT_FAIL_LOAD_MAP`]           | Candidate `n` failed
//! RAM load / MMU map  |
//! | `0xB007_8006` | [`BOOT_FAIL_NO_BOOTABLE_IMAGE`]  | Every candidate failed
//! |
//! | `0xB007_8007` | [`BOOT_FAIL_PANIC`]              | Bootloader panic
//! handler invoked         |
//!
//! `n` is the candidate's position in
//! [`crate::otadata::OtaSelection::candidates`] placed in
//! bits `12:8` (see [`candidate_breadcrumb`]). Per-candidate codes are
//! overwritten by the next candidate's progress or by
//! [`BOOT_FAIL_NO_BOOTABLE_IMAGE`]; they remain visible when the RTC watchdog
//! fires while a later candidate is being processed. Bit 14 is OR'd into
//! every breadcrumb recorded after it is first detected, e.g.
//! `0xB007_4004` = image loaded but otadata could not be updated.

use crate::clock_spi_psram::configure_ticks_apb;
use crate::clock_spi_psram::ClockMmio;
// DEVIATION R8-8: Bare-metal clock/SPI/PSRAM drivers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
use crate::clock_spi_psram::{attach_flash_4mb_dio, configure_bbpll_240m_apb_80m, XtensaClockMmio};
use crate::gpio16::init_gpio16_psram_cs;
use crate::gpio16::GpioMmio;
// DEVIATION R8-8: Bare-metal GPIO16 driver is target-arch gated. Approved by
// Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
use crate::gpio16::{init_gpio16_xtensa, XtensaGpioMmio};
use crate::image_verify::verify_app_image;
use crate::mmu_jump::evaluate_wake_stub;
use crate::mmu_jump::load_ram_and_map_mmu;
use crate::mmu_jump::BootJumpError;
use crate::mmu_jump::CacheMaskControl;
use crate::mmu_jump::RamSink;
use crate::mmu_jump::WakeStubDecision;
use crate::mmu_jump::WakeStubSource;
// DEVIATION R8-8: Bare-metal MMU/entry handoff symbols are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
use crate::mmu_jump::{
    jump_to_entry, jump_to_wake_stub, XtensaDportMask, XtensaRamSink, XtensaWakeStubSource,
};
use crate::otadata::commit_pending_verify_with_encryption;
use crate::otadata::select_otadata_with_encryption;
use crate::otadata::BootCandidate;
use crate::otadata::OtaSelectError;
use crate::otadata::OtaSelection;
use crate::partitions::parse_partition_table;
use crate::partitions::verify_partition_table_v2_signature;
use crate::partitions::PartitionError;
use crate::partitions::PartitionLayout;
use crate::partitions::PartitionSpan;
use crate::partitions::PARTITION_TABLE_OFFSET;
use crate::rom_boundary::is_flash_encryption_enabled;
use crate::rom_boundary::next_flash_crypt_cnt_bit;
use crate::rom_boundary::AlignedSectorBuf;
use crate::rom_boundary::CacheControl;
use crate::rom_boundary::EfuseControl;
use crate::rom_boundary::FlashError;
use crate::rom_boundary::FlashIo;
use crate::rom_boundary::NoopEfuse;
use crate::rom_boundary::SecureBootMode;
use crate::rom_boundary::BOOTLOADER_FLASH_OFFSET;
use crate::rom_boundary::BOOTLOADER_REGION_SIZE;
use crate::rom_boundary::EFUSE_FLASH_CRYPT_CONFIG_MAX;
// DEVIATION R8-8: Bare-metal Mask ROM wrappers are target-arch gated. Approved
// by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
use crate::rom_boundary::{RomCache, RomEfuse, RomFlash};
use crate::secure_boot::enforce_anti_rollback;
use crate::secure_boot::read_app_secure_version;
use crate::secure_boot::verify_image_secure_boot;
use crate::secure_boot::EcdsaP256Verifier;
use crate::secure_boot::RejectEcdsaP256;
// DEVIATION R8-8: Bare-metal hardware RSA driver is target-arch gated. Approved
// by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
use crate::secure_boot::RomRsa;
use crate::secure_boot::RsaModExp;
use crate::secure_boot::SecureBootImageParams;
use crate::secure_boot::SoftwareRsa;
use crate::secure_boot::ECDSA_P256_PUBKEY_BYTES;
use crate::wdt::configure_watchdogs_and_isolation;
use crate::wdt::record_boot_stage;
use crate::wdt::rtc_wdt_feed;
use crate::wdt::trigger_sw_reset;
use crate::wdt::WdtMmio;
use crate::wdt::WdtReg;
// DEVIATION R8-8: Bare-metal WDT/brownout MMIO helpers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
use crate::wdt::{configure_brownout_and_isolation, hold_app_cpu_in_reset, XtensaWdtMmio};

/// Breadcrumb recorded in `BOOT_BREADCRUMB_REG` (`RTC_CNTL_STORE0`) after early
/// hardware setup.
pub const BOOT_STAGE_EARLY_HW: u32 = 0xB007_0001;

/// Breadcrumb recorded after partition table parsing succeeds.
pub const BOOT_STAGE_PARTITION_OK: u32 = 0xB007_0002;

/// Breadcrumb recorded after OTADATA candidate selection succeeds.
pub const BOOT_STAGE_OTADATA_OK: u32 = 0xB007_0003;

/// Breadcrumb recorded after RAM loading and MMU mapping succeed.
pub const BOOT_STAGE_IMAGE_LOADED: u32 = 0xB007_0004;

/// Breadcrumb recorded immediately prior to jumping to application entry.
pub const BOOT_STAGE_JUMP_ENTRY: u32 = 0xB007_0005;

/// Tag in bits `31:16` of every boot breadcrumb.
pub const BOOT_BREADCRUMB_TAG: u32 = 0xB007_0000;

/// Bit 15: set on failure breadcrumbs, clear on progress breadcrumbs.
pub const BOOT_BREADCRUMB_FAILURE: u32 = 1 << 15;

/// Bit 14: an otadata erase/write failed during this boot's state
/// transitions (`OtaSelection::write_error` was set or deferred
/// `New -> PendingVerify` commit failed). OR'd into every later breadcrumb;
/// also set on [`BOOT_FAIL_OTADATA`] when the selection failed because such a
/// write failed and no bootable candidate remained.
pub const BOOT_FLAG_OTADATA_WRITE_ERROR: u32 = 1 << 14;

/// Bit position of the candidate index field in per-candidate failures.
pub const BOOT_CANDIDATE_INDEX_SHIFT: u32 = 8;

/// Bits `12:8`: candidate index field in per-candidate failures.
pub const BOOT_CANDIDATE_INDEX_MASK: u32 = 0x1F << BOOT_CANDIDATE_INDEX_SHIFT;

/// Failure: ROM handle acquisition or flash attach failed before
/// [`prepare_boot_image`] ran.
pub const BOOT_FAIL_HW_INIT: u32 = BOOT_BREADCRUMB_TAG | BOOT_BREADCRUMB_FAILURE | 0x01;

/// Failure: partition table read, magic or MD5 validation failed.
pub const BOOT_FAIL_PARTITION_TABLE: u32 = BOOT_BREADCRUMB_TAG | BOOT_BREADCRUMB_FAILURE | 0x02;

/// Failure: otadata could not be read or yielded no boot candidate.
pub const BOOT_FAIL_OTADATA: u32 = BOOT_BREADCRUMB_TAG | BOOT_BREADCRUMB_FAILURE | 0x03;

/// Per-candidate failure: image verification failed (index in bits `12:8`).
pub const BOOT_FAIL_VERIFY: u32 = BOOT_BREADCRUMB_TAG | BOOT_BREADCRUMB_FAILURE | 0x04;

/// Per-candidate failure: RAM load or MMU mapping failed (index in bits
/// `12:8`).
pub const BOOT_FAIL_LOAD_MAP: u32 = BOOT_BREADCRUMB_TAG | BOOT_BREADCRUMB_FAILURE | 0x05;

/// Failure: every boot candidate failed verification or loading.
pub const BOOT_FAIL_NO_BOOTABLE_IMAGE: u32 = BOOT_BREADCRUMB_TAG | BOOT_BREADCRUMB_FAILURE | 0x06;

/// Failure: bootloader panic handler was invoked before reset.
pub const BOOT_FAIL_PANIC: u32 = BOOT_BREADCRUMB_TAG | BOOT_BREADCRUMB_FAILURE | 0x07;

/// Failure: flash encryption eFuse setup or migration failed.
pub const BOOT_FAIL_FLASH_ENCRYPTION: u32 = BOOT_BREADCRUMB_TAG | BOOT_BREADCRUMB_FAILURE | 0x08;

/// Secure Boot or anti-rollback verification failed.
pub const BOOT_FAIL_SECURE_BOOT: u32 = BOOT_BREADCRUMB_TAG | BOOT_BREADCRUMB_FAILURE | 0x09;

/// Returns `code` with the candidate `index` placed in bits `12:8`.
///
/// Indices above `31` (never produced: at most
/// [`crate::otadata::MAX_BOOT_CANDIDATES`] candidates) saturate to `31`.
#[must_use]
pub const fn candidate_breadcrumb(code: u32, index: usize) -> u32 {
    let max = BOOT_CANDIDATE_INDEX_MASK >> BOOT_CANDIDATE_INDEX_SHIFT;
    let mut idx = 0u32;
    let mut rem = index;
    while rem > 0 && idx < max {
        idx += 1;
        rem -= 1;
    }
    (code & !BOOT_CANDIDATE_INDEX_MASK) | (idx << BOOT_CANDIDATE_INDEX_SHIFT)
}

/// Records [`BOOT_STAGE_JUMP_ENTRY`], preserving the
/// [`BOOT_FLAG_OTADATA_WRITE_ERROR`] flag from the breadcrumb currently in
/// [`crate::wdt::BOOT_BREADCRUMB_REG`] only when the register holds a valid
/// non-failure breadcrumb tagged with [`BOOT_BREADCRUMB_TAG`].
pub fn record_jump_entry_breadcrumb<W: WdtMmio>(wdt: &mut W) {
    let prev = wdt.read_u32(WdtReg::RtcCntlStore0);
    let flags =
        if (prev & 0xFFFF_0000) == BOOT_BREADCRUMB_TAG && (prev & BOOT_BREADCRUMB_FAILURE) == 0 {
            prev & BOOT_FLAG_OTADATA_WRITE_ERROR
        } else {
            0
        };
    record_boot_stage(wdt, BOOT_STAGE_JUMP_ENTRY | flags);
}

/// Total backoff delay in microseconds before triggering a fatal software
/// reset (`500 ms`), throttling persistent boot-failure reset storms.
pub const FATAL_RESET_BACKOFF_US: u32 = 500_000;

/// Per-step delay quantum in microseconds used by [`fatal_reset_with_backoff`].
const FATAL_RESET_BACKOFF_STEP_US: u32 = 50_000;

/// Bounded number of delay steps comprising [`FATAL_RESET_BACKOFF_US`].
const FATAL_RESET_BACKOFF_STEPS: u32 = FATAL_RESET_BACKOFF_US / FATAL_RESET_BACKOFF_STEP_US;

/// Waits for [`FATAL_RESET_BACKOFF_US`] using the caller-provided microsecond
/// delay function and then triggers a software reset via [`trigger_sw_reset`].
///
/// Accepting a delay callback keeps fatal-error throttling independent of the
/// `RomCache` singleton and testable on host targets.
pub fn fatal_reset_with_backoff<W, D>(wdt: &mut W, mut delay_us: D)
where
    W: WdtMmio,
    D: FnMut(u32),
{
    for _ in 0..FATAL_RESET_BACKOFF_STEPS {
        delay_us(FATAL_RESET_BACKOFF_STEP_US);
    }
    trigger_sw_reset(wdt);
}

/// Errors returned during 2nd-stage bootloader preparation.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootError {
    /// Partition table read, magic check, or MD5 verification failed.
    Partition(PartitionError),
    /// OTADATA evaluation or fallback selection failed.
    OtaSelect(OtaSelectError),
    /// No candidate partition passed image verification and MMU mapping.
    NoBootableImage,
    /// Flash contents changed between verification and RAM load (TOCTOU
    /// integrity fault); requires immediate reset instead of in-place fallback.
    IntegrityFault,
    /// Early clock or flash attach hardware initialization failed.
    HardwareInit,
    /// Flash encryption eFuse setup or sector migration failed.
    FlashEncryptionFailed,
    /// First-boot flash encryption finished; caller must reset into encrypted
    /// mode.
    FlashEncryptionRebootRequired,
    /// Secure Boot signature or anti-rollback verification failed.
    SecureBootFailed,
}

/// Secure Boot and anti-rollback enforcement configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootSecureConfig {
    /// Whether Secure Boot and anti-rollback checks are active.
    pub enabled: bool,
    /// Optional flash offset of the Secure Boot v2 partition table signature.
    pub partition_sig_offset: Option<u32>,
    /// Optional ECDSA P-256 public key (`Qx || Qy`) for Secure Boot v1.
    pub v1_pubkey: Option<[u8; ECDSA_P256_PUBKEY_BYTES]>,
    /// Whether to burn newer `SECURE_VERSION` bits into eFuse BLK3.
    pub burn_secure_version: bool,
}

impl BootSecureConfig {
    /// Disables Secure Boot and anti-rollback checks (legacy/unprovisioned).
    pub const DISABLED: Self = Self {
        enabled: false,
        partition_sig_offset: None,
        v1_pubkey: None,
        burn_secure_version: false,
    };

    /// Enforces Secure Boot mode and `SECURE_VERSION` from hardware eFuses.
    pub const FROM_EFUSE: Self = Self {
        enabled: true,
        partition_sig_offset: None,
        v1_pubkey: None,
        burn_secure_version: true,
    };
}

impl Default for BootSecureConfig {
    #[inline]
    fn default() -> Self {
        Self::DISABLED
    }
}

/// Mutable eFuse and cryptographic verifier handles for
/// [`prepare_boot_image_with_security`].
pub struct BootSecurityCtx<'a, E, RSA, V> {
    /// Hardware or mock eFuse controller.
    pub efuse: &'a mut E,
    /// RSA-3072 modular exponentiation backend.
    pub rsa: &'a mut RSA,
    /// ECDSA P-256 signature verification backend.
    pub ecdsa: &'a mut V,
    /// Secure Boot and anti-rollback policy.
    pub config: BootSecureConfig,
}

/// First-boot flash encryption policy when `FLASH_CRYPT_CNT` parity is even.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootEncryptionPolicy {
    /// Leave plaintext flash unencrypted when `FLASH_CRYPT_CNT` is even.
    Disabled,
    /// Encrypt flash in-place and burn `FLASH_CRYPT_CNT` when parity is even.
    EnforceFirstBoot,
}

/// Result of evaluating or migrating flash encryption state during boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlashEncryptionStatus {
    /// Flash encryption is disabled (`FLASH_CRYPT_CNT` even, policy disabled).
    Disabled,
    /// Flash encryption is already active (`FLASH_CRYPT_CNT` odd).
    AlreadyEncrypted,
    /// First-boot migration encrypted flash and burned `FLASH_CRYPT_CNT`.
    MigratedAndRebootRequired,
}

/// Compile-time UART0 boot log verbosity level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BootLogLevel {
    /// No UART0 boot log output (`log-none`).
    None = 0,
    /// Emit only fatal/error boot messages (`log-error`).
    Error = 1,
    /// Emit informational boot progress and error messages (`log-info`).
    Info = 2,
}

/// Active compile-time boot log level selected via Cargo features.
///
/// Precedence when multiple features are enabled (e.g. `--all-features`):
/// `log-info` > `log-error` > `log-none`.
pub const ACTIVE_BOOT_LOG_LEVEL: BootLogLevel = if cfg!(feature = "log-info") {
    BootLogLevel::Info
} else if cfg!(feature = "log-error") {
    BootLogLevel::Error
} else {
    BootLogLevel::None
};

/// Sink for compile-time gated UART0 boot-status messages.
pub trait BootLogSink {
    /// Emits a boot-status message line at the given `level`.
    fn log_boot(&mut self, level: BootLogLevel, msg: &str);
}

/// Zero-overhead no-op boot log sink for disabled logging or host calls.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopBootLog;

impl BootLogSink for NoopBootLog {
    #[inline(always)]
    fn log_boot(&mut self, _level: BootLogLevel, _msg: &str) {}
}

#[inline]
fn emit_boot_log<L: BootLogSink>(log: &mut L, level: BootLogLevel, msg: &str) {
    let enabled = matches!(
        (ACTIVE_BOOT_LOG_LEVEL, level),
        (BootLogLevel::Info, BootLogLevel::Info | BootLogLevel::Error)
            | (BootLogLevel::Error, BootLogLevel::Error)
    );
    if enabled {
        log.log_boot(level, msg);
    }
}

// DEVIATION R8-8: Mask ROM ets_printf FFI is target-arch and log-feature gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(all(
    any(target_arch = "xtensa", target_arch = "riscv32"),
    any(feature = "log-error", feature = "log-info")
))]
// JUSTIFICATION: Mask ROM UART0 formatted print emits boot status lines when
// `log-error` or `log-info` is enabled.
// SAFETY: Matches ESP32 Mask ROM `int ets_printf(const char *fmt, ...)` symbol
// provided by `linkall.x` (`0x40007d54`).
extern "C" {
    fn ets_printf(fmt: *const core::ffi::c_char, ...) -> i32;
}

// DEVIATION R8-8: Bare-metal ROM boot log sink is target-arch gated. Approved
// by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
struct RomBootLog;

// DEVIATION R8-8: Bare-metal ROM boot log sink is target-arch gated. Approved
// by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
impl BootLogSink for RomBootLog {
    fn log_boot(&mut self, _level: BootLogLevel, msg: &str) {
        // DEVIATION R8-8: UART logging is compile-time feature gated. Approved
        // by Jose Molina on 2026-12-12.
        #[cfg(any(feature = "log-error", feature = "log-info"))]
        {
            const FMT: &[u8] = b"%s\n\0";
            let mut buf = [0u8; 64];
            let src = msg.as_bytes();
            let max_copy = buf.len().saturating_sub(1);
            let len = src.len().min(max_copy);
            if let (Some(dst_slice), Some(src_slice)) = (buf.get_mut(..len), src.get(..len)) {
                dst_slice.copy_from_slice(src_slice);
            }
            if let Some(nul) = buf.get_mut(len) {
                *nul = 0;
            }
            // JUSTIFICATION: Emit compile-time gated boot status line over
            // UART0 via Mask ROM `ets_printf`.
            // SAFETY: `FMT` is a static NUL-terminated `"%s\n"` format string
            // and `buf` is a NUL-terminated stack byte array.
            // DEVIATION R9-1: Calling Mask ROM ets_printf requires unsafe FFI.
            // Approved by Jose Molina on 2026-12-12.
            unsafe {
                let _ = ets_printf(
                    FMT.as_ptr().cast::<core::ffi::c_char>(),
                    buf.as_ptr().cast::<core::ffi::c_char>(),
                );
            }
        }
        // DEVIATION R8-8: Silent no-op fallback when log features are disabled.
        // Approved by Jose Molina on 2026-12-12.
        #[cfg(not(any(feature = "log-error", feature = "log-info")))]
        {
            let _ = msg;
        }
    }
}

impl From<PartitionError> for BootError {
    #[inline]
    fn from(err: PartitionError) -> Self {
        Self::Partition(err)
    }
}

impl From<OtaSelectError> for BootError {
    #[inline]
    fn from(err: OtaSelectError) -> Self {
        Self::OtaSelect(err)
    }
}

/// Mutable hardware trait references required by
/// [`prepare_boot_image_with_log`].
pub struct BootHw<'a, G, W, K, F, C, R, D> {
    /// GPIO16 PSRAM CS# MMIO interface.
    pub gpio: &'a mut G,
    /// Watchdog and reset-breadcrumb MMIO interface.
    pub wdt: &'a mut W,
    /// Clock and UART0 baud MMIO interface.
    pub clk: &'a mut K,
    /// Mask ROM SPI flash I/O interface.
    pub flash: &'a mut F,
    /// Mask ROM flash cache and UART0 flush interface.
    pub cache: &'a mut C,
    /// Verified application RAM load sink.
    pub ram: &'a mut R,
    /// DPORT cache MMU mask interface.
    pub dport: &'a mut D,
}

/// Active-low GPIO strap configuration sampled before `select_otadata` to
/// force a `Factory` or `Test` application partition boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BootStrapConfig {
    /// Optional GPIO pin (`0..=39`) that forces a `Factory` boot when low.
    pub factory_gpio: Option<u8>,
    /// Optional GPIO pin (`0..=39`) that forces a `Test` boot when low.
    pub test_gpio: Option<u8>,
}

impl BootStrapConfig {
    /// Default configuration with both GPIO boot triggers disabled.
    pub const NONE: Self = Self {
        factory_gpio: None,
        test_gpio: None,
    };
}

/// Extension hooks for board-specific early initialization (such as PMIC
/// power rails or custom pin setup) without forking the bootloader.
pub trait BoardInitHooks {
    /// Runs before bootloader hardware initialization (`GPIO16`, watchdogs,
    /// clocks, and flash/partition setup).
    fn before_init(&mut self) {}

    /// Runs after bootloader hardware initialization and application image
    /// verification succeed, immediately before jumping to the application.
    fn after_init(&mut self) {}
}

/// Default zero-sized no-op implementation of [`BoardInitHooks`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NoopBoardHooks;

impl BoardInitHooks for NoopBoardHooks {}

fn sample_strap_override<G: GpioMmio>(
    gpio: &mut G,
    layout: &PartitionLayout,
    strap: BootStrapConfig,
) -> Option<(PartitionSpan, &'static str)> {
    if let (Some(pin), Some(test_span)) = (strap.test_gpio, layout.test) {
        if gpio.read_gpio_level(pin) == Some(false) {
            return Some((test_span, "I: boot: strap test"));
        }
    }
    if let (Some(pin), Some(factory_span)) = (strap.factory_gpio, layout.factory) {
        if gpio.read_gpio_level(pin) == Some(false) {
            return Some((factory_span, "I: boot: strap factory"));
        }
    }
    None
}

fn encrypt_span_in_place<F: FlashIo>(
    flash: &mut F,
    offset: u32,
    size: u32,
    boot_region: bool,
    skip_if_erased: bool,
    require_magic: Option<&[u8]>,
    sector_buf: &mut AlignedSectorBuf,
) -> Result<(), FlashError> {
    let sector_size = 4096u32;
    crate::soc::ensure(size > 0, FlashError::UnalignedLength)?;
    crate::soc::ensure(
        (offset & (sector_size - 1)) == 0,
        FlashError::UnalignedLength,
    )?;
    crate::soc::ensure((size & (sector_size - 1)) == 0, FlashError::UnalignedLength)?;
    let end = offset.checked_add(size).ok_or(FlashError::OutOfBounds)?;
    let mut cur = offset;
    let mut is_first = true;
    while cur < end {
        flash.read(cur, &mut sector_buf.bytes)?;
        if is_first {
            is_first = false;
            if let Some(magic) = require_magic {
                if sector_buf.bytes.get(..magic.len()) != Some(magic) {
                    return Ok(());
                }
            }
        }
        if skip_if_erased && sector_buf.bytes.iter().all(|&b| b == 0xFF) {
            cur = cur
                .checked_add(sector_size)
                .ok_or(FlashError::OutOfBounds)?;
            continue;
        }
        let sec_idx = cur / sector_size;
        if boot_region {
            flash.erase_sector_for_encryption(sec_idx)?;
            flash.write_encrypted_boot_region(cur, &sector_buf.bytes)?;
        } else {
            flash.erase_sector(sec_idx)?;
            flash.write_encrypted(cur, &sector_buf.bytes)?;
        }
        cur = cur
            .checked_add(sector_size)
            .ok_or(FlashError::OutOfBounds)?;
    }
    Ok(())
}

/// Checks `FLASH_CRYPT_CNT` and performs power-loss-safe first-boot in-place
/// flash encryption when `policy` is
/// [`BootEncryptionPolicy::EnforceFirstBoot`].
///
/// # Errors
///
/// Returns [`BootError::FlashEncryptionFailed`] if `FLASH_CRYPT_CNT` is
/// saturated (`0x7F`), eFuse burning fails, or sector encryption fails.
fn encrypt_app_and_data_spans<F: FlashIo, W: WdtMmio>(
    flash: &mut F,
    wdt: &mut W,
    layout: &PartitionLayout,
    sector_buf: &mut AlignedSectorBuf,
) -> Result<(), BootError> {
    let app_magic = [0xE9u8];
    for span in [layout.factory, layout.test].into_iter().flatten() {
        rtc_wdt_feed(wdt);
        encrypt_span_in_place(
            flash,
            span.offset,
            span.size,
            false,
            true,
            Some(&app_magic),
            sector_buf,
        )
        .map_err(|_| BootError::FlashEncryptionFailed)?;
    }
    for span in layout.ota_slots.iter().flatten() {
        rtc_wdt_feed(wdt);
        encrypt_span_in_place(
            flash,
            span.offset,
            span.size,
            false,
            true,
            Some(&app_magic),
            sector_buf,
        )
        .map_err(|_| BootError::FlashEncryptionFailed)?;
    }
    for span in layout
        .encrypted_data
        .iter()
        .take(usize::from(layout.encrypted_data_count))
        .flatten()
    {
        rtc_wdt_feed(wdt);
        encrypt_span_in_place(flash, span.offset, span.size, false, true, None, sector_buf)
            .map_err(|_| BootError::FlashEncryptionFailed)?;
    }
    if let Some(otadata) = layout.otadata {
        rtc_wdt_feed(wdt);
        encrypt_span_in_place(
            flash,
            otadata.offset,
            otadata.size,
            false,
            true,
            None,
            sector_buf,
        )
        .map_err(|_| BootError::FlashEncryptionFailed)?;
    }
    Ok(())
}

fn encrypt_system_regions<F: FlashIo, W: WdtMmio>(
    flash: &mut F,
    wdt: &mut W,
    sector_buf: &mut AlignedSectorBuf,
) -> Result<(), BootError> {
    let app_magic = [0xE9u8];
    let part_magic = [0xAAu8, 0x50u8];
    let sector_size = 4096u32;
    rtc_wdt_feed(wdt);
    encrypt_span_in_place(
        flash,
        PARTITION_TABLE_OFFSET,
        sector_size,
        true,
        false,
        Some(&part_magic),
        sector_buf,
    )
    .map_err(|_| BootError::FlashEncryptionFailed)?;
    rtc_wdt_feed(wdt);
    encrypt_span_in_place(
        flash,
        BOOTLOADER_FLASH_OFFSET,
        BOOTLOADER_REGION_SIZE,
        true,
        false,
        Some(&app_magic),
        sector_buf,
    )
    .map_err(|_| BootError::FlashEncryptionFailed)?;
    Ok(())
}

/// Ensures flash encryption is active according to `policy`, migrating
/// plaintext partitions in place when unencrypted.
///
/// # Errors
/// Returns [`BootError::FlashEncryptionFailed`] if eFuse or flash encryption
/// operations fail.
pub fn ensure_flash_encryption<F: FlashIo, E: EfuseControl, W: WdtMmio, L: BootLogSink>(
    flash: &mut F,
    efuse: &mut E,
    wdt: &mut W,
    log: &mut L,
    layout: &PartitionLayout,
    policy: BootEncryptionPolicy,
) -> Result<FlashEncryptionStatus, BootError> {
    let cnt = efuse.read_flash_crypt_cnt();
    if is_flash_encryption_enabled(cnt) {
        emit_boot_log(log, BootLogLevel::Info, "I: boot: flash enc on");
        return Ok(FlashEncryptionStatus::AlreadyEncrypted);
    }
    if matches!(policy, BootEncryptionPolicy::Disabled) {
        return Ok(FlashEncryptionStatus::Disabled);
    }
    let next_bit = next_flash_crypt_cnt_bit(cnt).ok_or(BootError::FlashEncryptionFailed)?;
    if efuse.read_flash_crypt_config() != EFUSE_FLASH_CRYPT_CONFIG_MAX {
        efuse
            .burn_flash_crypt_config(EFUSE_FLASH_CRYPT_CONFIG_MAX)
            .map_err(|_| BootError::FlashEncryptionFailed)?;
    }
    let mut sector_buf = AlignedSectorBuf::new();
    encrypt_app_and_data_spans(flash, wdt, layout, &mut sector_buf)?;
    encrypt_system_regions(flash, wdt, &mut sector_buf)?;
    efuse
        .burn_flash_crypt_cnt_bit(next_bit)
        .map_err(|_| BootError::FlashEncryptionFailed)?;
    emit_boot_log(log, BootLogLevel::Info, "I: boot: flash enc done");
    Ok(FlashEncryptionStatus::MigratedAndRebootRequired)
}

fn verify_candidate_security<F, E, RSA, V>(
    flash: &mut F,
    sec: &mut BootSecurityCtx<'_, E, RSA, V>,
    cand: &BootCandidate,
    verified: &crate::image_verify::VerifiedImage,
    sec_mode: SecureBootMode,
    sel_for_commit: Option<&OtaSelection>,
) -> Result<(), u32>
where
    F: FlashIo,
    E: EfuseControl,
    RSA: RsaModExp,
    V: EcdsaP256Verifier,
{
    if !sec.config.enabled {
        return Ok(());
    }
    let params = SecureBootImageParams {
        mode: sec_mode,
        v1_pubkey: sec.config.v1_pubkey.as_ref(),
        part_offset: cand.span.offset,
        image_end_offset: verified.image_end_offset(),
        image_sha256: verified.image_sha256(),
    };
    if verify_image_secure_boot(flash, sec.efuse, sec.rsa, sec.ecdsa, &params).is_err() {
        return Err(BOOT_FAIL_SECURE_BOOT);
    }
    if let Ok(Some(app_ver)) = read_app_secure_version(flash, cand.span.offset, cand.span.size) {
        let is_pending = sel_for_commit
            .and_then(|sel| sel.pending_verify_for(cand))
            .is_some();
        let burn = sec.config.burn_secure_version && !is_pending;
        enforce_anti_rollback(sec.efuse, app_ver, burn).map_err(|_| BOOT_FAIL_SECURE_BOOT)?;
    }
    Ok(())
}

enum CandidateStep {
    Boot(u32),
    Next(u32),
}

#[allow(clippy::too_many_arguments)]
fn load_and_commit_candidate<G, W, K, F, C, R, D, L>(
    hw: &mut BootHw<'_, G, W, K, F, C, R, D>,
    log: &mut L,
    cand: &BootCandidate,
    verified: &crate::image_verify::VerifiedImage,
    sel_for_commit: Option<&OtaSelection>,
    index: usize,
    flags: &mut u32,
    encrypted: bool,
) -> Result<CandidateStep, BootError>
where
    W: WdtMmio,
    F: FlashIo,
    C: CacheControl,
    R: RamSink,
    D: CacheMaskControl,
    L: BootLogSink,
{
    match load_ram_and_map_mmu(hw.flash, hw.cache, hw.ram, hw.dport, verified) {
        Ok(()) => {
            if let Some(commit) = sel_for_commit.and_then(|sel| sel.pending_verify_for(cand)) {
                if commit_pending_verify_with_encryption(hw.flash, &commit, encrypted).is_err() {
                    *flags |= BOOT_FLAG_OTADATA_WRITE_ERROR;
                }
            }
            record_boot_stage(hw.wdt, BOOT_STAGE_IMAGE_LOADED | *flags);
            emit_boot_log(log, BootLogLevel::Info, "I: boot: img ok");
            Ok(CandidateStep::Boot(verified.entry_addr()))
        }
        Err(BootJumpError::IntegrityMismatch) => {
            record_boot_stage(
                hw.wdt,
                candidate_breadcrumb(BOOT_FAIL_LOAD_MAP, index) | *flags,
            );
            emit_boot_log(log, BootLogLevel::Error, "E: boot: load");
            Err(BootError::IntegrityFault)
        }
        Err(_) => {
            emit_boot_log(log, BootLogLevel::Error, "E: boot: load");
            Ok(CandidateStep::Next(BOOT_FAIL_LOAD_MAP))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn try_boot_single_candidate<G, W, K, F, C, R, D, E, L, RSA, V>(
    hw: &mut BootHw<'_, G, W, K, F, C, R, D>,
    sec: &mut BootSecurityCtx<'_, E, RSA, V>,
    log: &mut L,
    cand: &BootCandidate,
    sec_mode: SecureBootMode,
    sel_for_commit: Option<&OtaSelection>,
    index: usize,
    flags: &mut u32,
    encrypted: bool,
) -> Result<CandidateStep, BootError>
where
    W: WdtMmio,
    F: FlashIo,
    C: CacheControl,
    R: RamSink,
    D: CacheMaskControl,
    E: EfuseControl,
    L: BootLogSink,
    RSA: RsaModExp,
    V: EcdsaP256Verifier,
{
    rtc_wdt_feed(hw.wdt);
    let Ok(verified) = verify_app_image(hw.flash, cand.span.offset, cand.span.size) else {
        emit_boot_log(log, BootLogLevel::Error, "E: boot: verify");
        return Ok(CandidateStep::Next(BOOT_FAIL_VERIFY));
    };
    if verify_candidate_security(hw.flash, sec, cand, &verified, sec_mode, sel_for_commit).is_err()
    {
        emit_boot_log(log, BootLogLevel::Error, "E: boot: sec");
        return Ok(CandidateStep::Next(BOOT_FAIL_SECURE_BOOT));
    }
    load_and_commit_candidate(
        hw,
        log,
        cand,
        &verified,
        sel_for_commit,
        index,
        flags,
        encrypted,
    )
}

fn boot_candidates<G, W, K, F, C, R, D, E, L, RSA, V>(
    hw: &mut BootHw<'_, G, W, K, F, C, R, D>,
    sec: &mut BootSecurityCtx<'_, E, RSA, V>,
    log: &mut L,
    candidates: &[Option<BootCandidate>],
    sel_for_commit: Option<&OtaSelection>,
    mut flags: u32,
    encrypted: bool,
) -> Result<u32, BootError>
where
    W: WdtMmio,
    F: FlashIo,
    C: CacheControl,
    R: RamSink,
    D: CacheMaskControl,
    E: EfuseControl,
    L: BootLogSink,
    RSA: RsaModExp,
    V: EcdsaP256Verifier,
{
    let sec_mode = if sec.config.enabled {
        sec.efuse.read_secure_boot_mode()
    } else {
        SecureBootMode::Disabled
    };
    for (index, slot) in candidates.iter().enumerate() {
        let Some(cand) = slot else {
            continue;
        };
        match try_boot_single_candidate(
            hw,
            sec,
            log,
            cand,
            sec_mode,
            sel_for_commit,
            index,
            &mut flags,
            encrypted,
        )? {
            CandidateStep::Boot(entry_addr) => return Ok(entry_addr),
            CandidateStep::Next(failure) => {
                record_boot_stage(hw.wdt, candidate_breadcrumb(failure, index) | flags);
            }
        }
    }
    record_boot_stage(hw.wdt, BOOT_FAIL_NO_BOOTABLE_IMAGE | flags);
    emit_boot_log(log, BootLogLevel::Error, "E: boot: no img");
    Err(BootError::NoBootableImage)
}

/// Orchestrates the 2nd-stage bootloader sequence and returns the verified
/// application entry point address.
///
/// # Errors
///
/// Returns [`BootError::Partition`] if the partition table is invalid,
/// [`BootError::OtaSelect`] if OTADATA yields no candidate slots, or
/// [`BootError::NoBootableImage`] if every candidate fails verification or
/// MMU mapping. Before returning an error, the matching `BOOT_FAIL_*`
/// breadcrumb (see the [module docs](self)) is recorded.
///
/// The RTC watchdog is fed before each candidate is verified. A candidate
/// that fails verification or loading is recorded in a breadcrumb and the
/// next candidate is tried; otadata is never rewritten for it (ESP-IDF
/// behaviour), so a transient flash error is retried on the next boot.
pub fn prepare_boot_image<G, W, K, F, C, R, D>(
    gpio: &mut G,
    wdt: &mut W,
    clk: &mut K,
    flash: &mut F,
    cache: &mut C,
    ram: &mut R,
    dport: &mut D,
) -> Result<u32, BootError>
where
    G: GpioMmio,
    W: WdtMmio,
    K: ClockMmio,
    F: FlashIo,
    C: CacheControl,
    R: RamSink,
    D: CacheMaskControl,
{
    // DEVIATION R8-8: Target-arch gated log sink selection. Approved by Jose
    // Molina on 2026-12-12.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    let mut log = RomBootLog;
    // DEVIATION R8-8: Host fallback log sink selection. Approved by Jose Molina
    // on 2026-12-12.
    #[cfg(not(any(target_arch = "xtensa", target_arch = "riscv32")))]
    let mut log = NoopBootLog;
    let mut hw = BootHw {
        gpio,
        wdt,
        clk,
        flash,
        cache,
        ram,
        dport,
    };
    prepare_boot_image_with_log(&mut hw, &mut log)
}

/// Orchestrates the 2nd-stage bootloader sequence with a custom [`BootLogSink`]
/// and returns the verified application entry point address.
///
/// # Errors
///
/// Same error contract as [`prepare_boot_image`].
pub fn prepare_boot_image_with_log<G, W, K, F, C, R, D, L>(
    hw: &mut BootHw<'_, G, W, K, F, C, R, D>,
    log: &mut L,
) -> Result<u32, BootError>
where
    G: GpioMmio,
    W: WdtMmio,
    K: ClockMmio,
    F: FlashIo,
    C: CacheControl,
    R: RamSink,
    D: CacheMaskControl,
    L: BootLogSink,
{
    prepare_boot_image_with_config(hw, log, BootStrapConfig::NONE)
}

/// Orchestrates the 2nd-stage bootloader sequence with a custom [`BootLogSink`]
/// and [`BootStrapConfig`], returning the verified application entry point.
///
/// # Errors
///
/// Same error contract as [`prepare_boot_image`].
pub fn prepare_boot_image_with_config<G, W, K, F, C, R, D, L>(
    hw: &mut BootHw<'_, G, W, K, F, C, R, D>,
    log: &mut L,
    strap: BootStrapConfig,
) -> Result<u32, BootError>
where
    G: GpioMmio,
    W: WdtMmio,
    K: ClockMmio,
    F: FlashIo,
    C: CacheControl,
    R: RamSink,
    D: CacheMaskControl,
    L: BootLogSink,
{
    prepare_boot_image_with_hooks(hw, log, strap, &mut NoopBoardHooks)
}

/// Orchestrates the 2nd-stage bootloader sequence with a custom
/// [`BootLogSink`], [`BootStrapConfig`], and [`BoardInitHooks`], returning the
/// verified application entry point.
///
/// # Errors
///
/// Same error contract as [`prepare_boot_image`].
pub fn prepare_boot_image_with_hooks<G, W, K, F, C, R, D, L, H>(
    hw: &mut BootHw<'_, G, W, K, F, C, R, D>,
    log: &mut L,
    strap: BootStrapConfig,
    hooks: &mut H,
) -> Result<u32, BootError>
where
    G: GpioMmio,
    W: WdtMmio,
    K: ClockMmio,
    F: FlashIo,
    C: CacheControl,
    R: RamSink,
    D: CacheMaskControl,
    L: BootLogSink,
    H: BoardInitHooks,
{
    prepare_boot_image_with_encryption(
        hw,
        &mut NoopEfuse,
        log,
        strap,
        BootEncryptionPolicy::Disabled,
        hooks,
    )
}

/// Orchestrates the 2nd-stage bootloader sequence with eFuse flash-encryption
/// checking/migration, returning the verified application entry point.
///
/// # Errors
///
/// Same error contract as [`prepare_boot_image`], plus
/// [`BootError::FlashEncryptionFailed`] and
/// [`BootError::FlashEncryptionRebootRequired`].
pub fn prepare_boot_image_with_encryption<G, W, K, F, C, R, D, E, L, H>(
    hw: &mut BootHw<'_, G, W, K, F, C, R, D>,
    efuse: &mut E,
    log: &mut L,
    strap: BootStrapConfig,
    enc_policy: BootEncryptionPolicy,
    hooks: &mut H,
) -> Result<u32, BootError>
where
    G: GpioMmio,
    W: WdtMmio,
    K: ClockMmio,
    F: FlashIo,
    C: CacheControl,
    R: RamSink,
    D: CacheMaskControl,
    E: EfuseControl,
    L: BootLogSink,
    H: BoardInitHooks,
{
    let mut rsa = SoftwareRsa;
    let mut ecdsa = RejectEcdsaP256;
    let mut sec = BootSecurityCtx {
        efuse,
        rsa: &mut rsa,
        ecdsa: &mut ecdsa,
        config: BootSecureConfig::DISABLED,
    };
    prepare_boot_image_with_security(hw, &mut sec, log, strap, enc_policy, hooks)
}

/// Orchestrates the 2nd-stage bootloader sequence with flash encryption,
/// Secure Boot v1/v2 verification, and `SECURE_VERSION` anti-rollback checks.
///
/// # Errors
///
/// Same error contract as [`prepare_boot_image_with_encryption`], plus
/// [`BootError::SecureBootFailed`] when partition table signature verification
/// fails.
fn init_early_boot_hw<G, W, K, F, C, R, D, L, H>(
    hw: &mut BootHw<'_, G, W, K, F, C, R, D>,
    log: &mut L,
    hooks: &mut H,
) where
    G: GpioMmio,
    W: WdtMmio,
    K: ClockMmio,
    L: BootLogSink,
    H: BoardInitHooks,
{
    hooks.before_init();
    let _ = init_gpio16_psram_cs(hw.gpio); // Diagnostic-only bool.
    configure_watchdogs_and_isolation(hw.wdt);
    record_boot_stage(hw.wdt, BOOT_STAGE_EARLY_HW);
    emit_boot_log(log, BootLogLevel::Info, "I: boot: early hw");
    let _ = configure_ticks_apb(hw.clk, 40, 80, 80); // Diagnostic-only bool.
}

fn verify_partition_sig_if_enabled<F, W, E, L, RSA, V>(
    flash: &mut F,
    wdt: &mut W,
    sec: &mut BootSecurityCtx<'_, E, RSA, V>,
    log: &mut L,
) -> Result<(), BootError>
where
    F: FlashIo,
    W: WdtMmio,
    E: EfuseControl,
    L: BootLogSink,
    RSA: RsaModExp,
    V: EcdsaP256Verifier,
{
    if sec.config.enabled {
        if let Some(part_sig_off) = sec.config.partition_sig_offset {
            if verify_partition_table_v2_signature(flash, sec.efuse, sec.rsa, part_sig_off).is_err()
            {
                record_boot_stage(wdt, BOOT_FAIL_SECURE_BOOT);
                emit_boot_log(log, BootLogLevel::Error, "E: boot: part sec");
                return Err(BootError::SecureBootFailed);
            }
        }
    }
    Ok(())
}

fn verify_partition_and_encryption<G, W, K, F, C, R, D, E, L, RSA, V>(
    hw: &mut BootHw<'_, G, W, K, F, C, R, D>,
    sec: &mut BootSecurityCtx<'_, E, RSA, V>,
    log: &mut L,
    enc_policy: BootEncryptionPolicy,
) -> Result<(PartitionLayout, bool), BootError>
where
    W: WdtMmio,
    F: FlashIo,
    E: EfuseControl,
    L: BootLogSink,
    RSA: RsaModExp,
    V: EcdsaP256Verifier,
{
    verify_partition_sig_if_enabled(hw.flash, hw.wdt, sec, log)?;
    let layout = match parse_partition_table(hw.flash) {
        Ok(layout) => layout,
        Err(err) => {
            record_boot_stage(hw.wdt, BOOT_FAIL_PARTITION_TABLE);
            emit_boot_log(log, BootLogLevel::Error, "E: boot: part");
            return Err(err.into());
        }
    };
    record_boot_stage(hw.wdt, BOOT_STAGE_PARTITION_OK);
    emit_boot_log(log, BootLogLevel::Info, "I: boot: part ok");
    let enc_status =
        match ensure_flash_encryption(hw.flash, sec.efuse, hw.wdt, log, &layout, enc_policy) {
            Ok(status) => status,
            Err(err) => {
                record_boot_stage(hw.wdt, BOOT_FAIL_FLASH_ENCRYPTION);
                emit_boot_log(log, BootLogLevel::Error, "E: boot: flash enc");
                return Err(err);
            }
        };
    crate::soc::ensure(
        !matches!(enc_status, FlashEncryptionStatus::MigratedAndRebootRequired),
        BootError::FlashEncryptionRebootRequired,
    )?;
    Ok((
        layout,
        matches!(enc_status, FlashEncryptionStatus::AlreadyEncrypted),
    ))
}

fn select_ota_with_breadcrumbs<F, W, L>(
    flash: &mut F,
    wdt: &mut W,
    log: &mut L,
    layout: &PartitionLayout,
    encrypted: bool,
) -> Result<(OtaSelection, u32), BootError>
where
    F: FlashIo,
    W: WdtMmio,
    L: BootLogSink,
{
    let sel = match select_otadata_with_encryption(flash, layout, encrypted) {
        Ok(sel) => sel,
        Err(err) => {
            let flags = if matches!(err, OtaSelectError::WriteFailed(_)) {
                BOOT_FLAG_OTADATA_WRITE_ERROR
            } else {
                0
            };
            record_boot_stage(wdt, BOOT_FAIL_OTADATA | flags);
            emit_boot_log(log, BootLogLevel::Error, "E: boot: ota");
            return Err(err.into());
        }
    };
    let flags = if sel.write_error.is_some() {
        BOOT_FLAG_OTADATA_WRITE_ERROR
    } else {
        0
    };
    record_boot_stage(wdt, BOOT_STAGE_OTADATA_OK | flags);
    emit_boot_log(log, BootLogLevel::Info, "I: boot: ota ok");
    Ok((sel, flags))
}

/// Orchestrates the 2nd-stage bootloader sequence with security and policy
/// configuration and returns the verified application entry point address.
///
/// # Errors
/// Returns [`BootError`] if partition verification, flash encryption, OTADATA
/// selection, or candidate verification/loading fails.
pub fn prepare_boot_image_with_security<G, W, K, F, C, R, D, E, L, H, RSA, V>(
    hw: &mut BootHw<'_, G, W, K, F, C, R, D>,
    sec: &mut BootSecurityCtx<'_, E, RSA, V>,
    log: &mut L,
    strap: BootStrapConfig,
    enc_policy: BootEncryptionPolicy,
    hooks: &mut H,
) -> Result<u32, BootError>
where
    G: GpioMmio,
    W: WdtMmio,
    K: ClockMmio,
    F: FlashIo,
    C: CacheControl,
    R: RamSink,
    D: CacheMaskControl,
    E: EfuseControl,
    L: BootLogSink,
    H: BoardInitHooks,
    RSA: RsaModExp,
    V: EcdsaP256Verifier,
{
    init_early_boot_hw(hw, log, hooks);
    let (layout, encrypted) = verify_partition_and_encryption(hw, sec, log, enc_policy)?;
    if let Some((span, msg)) = sample_strap_override(hw.gpio, &layout, strap) {
        emit_boot_log(log, BootLogLevel::Info, msg);
        let forced = [Some(BootCandidate {
            is_ota: false,
            slot_index: 0,
            span,
        })];
        let entry_addr = boot_candidates(hw, sec, log, &forced, None, 0, encrypted)?;
        hooks.after_init();
        return Ok(entry_addr);
    }
    let (sel, flags) = select_ota_with_breadcrumbs(hw.flash, hw.wdt, log, &layout, encrypted)?;
    let entry_addr = boot_candidates(hw, sec, log, &sel.candidates, Some(&sel), flags, encrypted)?;
    hooks.after_init();
    Ok(entry_addr)
}

// DEVIATION R8-8: Mask ROM ets_delay_us FFI is target-arch gated. Approved by
// Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
// JUSTIFICATION: Mask ROM busy-wait delay throttles persistent fatal boot
// reset loops without requiring a `RomCache` singleton handle.
// SAFETY: Matches ESP32 Mask ROM `ets_delay_us(uint32_t us)` symbol provided
// by `linkall.x` (`0x40008534`).
extern "C" {
    fn ets_delay_us(us: u32);
}

// DEVIATION R8-8: Bare-metal fatal reset path is target-arch gated. Approved by
// Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
fn fatal_reset_xtensa(wdt: &mut XtensaWdtMmio) -> ! {
    fatal_reset_with_backoff(wdt, |us| {
        // JUSTIFICATION: Bounded Mask ROM delay throttles persistent fatal
        // boot-reset storms without requiring a `RomCache` handle.
        // SAFETY: ESP32 Mask ROM `ets_delay_us` accepts any `u32` microsecond
        // count and is linked at `0x40008534`.
        // DEVIATION R9-1: Calling Mask ROM ets_delay_us requires unsafe FFI.
        // Approved by Jose Molina on 2026-12-12.
        unsafe {
            ets_delay_us(us);
        }
    });
    loop {
        core::hint::spin_loop();
    }
}

/// Checks for a valid deep-sleep wake stub before normal flash boot.
///
/// Returns `Some(entry_addr)` when `DEEPSLEEP_RESET` is active and both the
/// RTC memory bounds and CRC match; logs an error and returns `None` to fall
/// back to flash boot if the stub is corrupted or out of bounds.
pub fn select_wake_stub_entry<S: WakeStubSource, L: BootLogSink>(
    src: &S,
    log: &mut L,
) -> Option<u32> {
    match evaluate_wake_stub(src) {
        WakeStubDecision::NotDeepSleep => None,
        WakeStubDecision::ValidStub { entry_addr } => {
            emit_boot_log(log, BootLogLevel::Info, "I: boot: wake stub");
            Some(entry_addr)
        }
        WakeStubDecision::InvalidBounds { .. } => {
            emit_boot_log(log, BootLogLevel::Error, "E: boot: wake stub bounds");
            None
        }
        WakeStubDecision::CrcMismatch { .. } => {
            emit_boot_log(log, BootLogLevel::Error, "E: boot: wake stub crc");
            None
        }
    }
}

/// Executes the full Xtensa hardware 2nd-stage boot sequence and jumps to the
/// verified application image, or triggers a software reset on error.
// DEVIATION R8-8: Xtensa entry wrapper is target-arch gated. Approved by Jose
// Molina on 2026-12-12.
#[cfg(target_arch = "xtensa")]
pub fn run_xtensa_boot() -> ! {
    run_bootloader_with_hooks(&mut NoopBoardHooks)
}

/// Executes the full Xtensa hardware 2nd-stage boot sequence with custom
/// [`BoardInitHooks`] and jumps to the verified application image, or triggers
/// a software reset on error.
// DEVIATION R8-8: Xtensa entry wrapper is target-arch gated. Approved by Jose
// Molina on 2026-12-12.
#[cfg(target_arch = "xtensa")]
#[inline]
pub fn run_xtensa_boot_with_hooks<H: BoardInitHooks>(hooks: &mut H) -> ! {
    run_bootloader_with_hooks(hooks)
}

/// Executes the full target hardware 2nd-stage boot sequence and jumps to the
/// verified application image, or triggers a software reset on error.
// DEVIATION R8-8: Bare-metal entry wrapper is target-arch gated. Approved by
// Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
pub fn run_bootloader() -> ! {
    run_bootloader_with_hooks(&mut NoopBoardHooks)
}

// DEVIATION R8-8: Bare-metal hardware singleton acquisition is target-arch
// gated. Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
type HardwareBundle = (
    XtensaGpioMmio,
    XtensaWdtMmio,
    XtensaClockMmio,
    RomFlash,
    RomCache,
    XtensaRamSink,
    XtensaDportMask,
);

// DEVIATION R8-8: Bare-metal hardware singleton acquisition is target-arch
// gated. Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
fn acquire_hardware_singletons() -> HardwareBundle {
    // DEVIATION R9-1: Taking GPIO16 MMIO singleton requires unsafe hardware
    // ownership claim. Approved by Jose Molina on 2026-12-12.
    // JUSTIFICATION: Park GPIO16 high before SPI/DPORT initialization.
    // SAFETY: Single-core PRO CPU with interrupts masked in `_start`.
    let mut gpio_opt = unsafe { XtensaGpioMmio::take() };
    if let Some(gpio) = gpio_opt.as_mut() {
        init_gpio16_xtensa(gpio);
    }
    let (mut wdt, wdt_ok) = match XtensaWdtMmio::take() {
        Some(wdt) => (wdt, true),
        None => (
            // DEVIATION R9-1: Stealing WDT MMIO on fault-reset path requires
            // unsafe hardware access. Approved by Jose Molina on 2026-12-12.
            // JUSTIFICATION: Fault-reset path needs WDT to record breadcrumb.
            // SAFETY: Single-core PRO CPU; immediately diverges on reset.
            unsafe { XtensaWdtMmio::steal() },
            false,
        ),
    };
    if wdt_ok {
        hold_app_cpu_in_reset(&mut wdt);
        configure_brownout_and_isolation(&mut wdt);
    }
    // DEVIATION R9-1: Taking Clock MMIO singleton requires unsafe hardware
    // ownership claim. Approved by Jose Molina on 2026-12-12.
    // JUSTIFICATION: Configure BBPLL and SPI flash clock dividers.
    // SAFETY: Single-core PRO CPU with APP CPU held in reset.
    let clk_opt = unsafe { XtensaClockMmio::take() };
    // DEVIATION R9-1: Taking RamSink singleton requires unsafe hardware
    // ownership claim. Approved by Jose Molina on 2026-12-12.
    // JUSTIFICATION: Load verified application RAM/RTC segments.
    // SAFETY: Bootloader link region is disjoint from app SRAM allowlist.
    let ram_opt = unsafe { XtensaRamSink::take() };
    let (true, Some(gpio), Some(clk), Some(flash), Some(cache), Some(ram), Some(dport)) = (
        wdt_ok,
        gpio_opt,
        clk_opt,
        RomFlash::take(),
        RomCache::take(),
        ram_opt,
        XtensaDportMask::take(),
    ) else {
        record_boot_stage(&mut wdt, BOOT_FAIL_HW_INIT);
        let mut log = RomBootLog;
        emit_boot_log(&mut log, BootLogLevel::Error, "E: boot: hw init");
        fatal_reset_xtensa(&mut wdt);
    };
    (gpio, wdt, clk, flash, cache, ram, dport)
}

/// Executes the full target hardware 2nd-stage boot sequence with custom
/// [`BoardInitHooks`] and jumps to the verified application image, or triggers
/// a software reset on error.
// DEVIATION R8-8: Bare-metal bootloader entry is target-arch gated. Approved by
// Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
pub fn run_bootloader_with_hooks<H: BoardInitHooks>(hooks: &mut H) -> ! {
    hooks.before_init();
    let (mut gpio, mut wdt, mut clk, mut flash, mut cache, mut ram, mut dport) =
        acquire_hardware_singletons();
    cache.flush_uart0();
    let wake_src = XtensaWakeStubSource;
    let mut wake_log = RomBootLog;
    if let Some(wake_entry) = select_wake_stub_entry(&wake_src, &mut wake_log) {
        if matches!(ACTIVE_BOOT_LOG_LEVEL, BootLogLevel::Info) {
            cache.flush_uart0();
        }
        // DEVIATION R9-1: Jumping to validated deep-sleep wake stub requires
        // unsafe entry handoff. Approved by Jose Molina on 2026-12-12.
        // JUSTIFICATION: Handoff to verified deep-sleep wake stub.
        // SAFETY: `select_wake_stub_entry` verified bounds and RTC CRC.
        unsafe { jump_to_wake_stub(wake_entry) }
    }
    configure_bbpll_240m_apb_80m(&mut clk, &mut wdt);
    let _ = configure_ticks_apb(&mut clk, 40, 80, 80); // Diagnostic-only bool; keep UART0 at 115200 after APB=80MHz.
    if attach_flash_4mb_dio(&mut gpio, &mut clk, &mut flash, &mut cache).is_err() {
        record_boot_stage(&mut wdt, BOOT_FAIL_HW_INIT);
        let mut log = RomBootLog;
        emit_boot_log(&mut log, BootLogLevel::Error, "E: boot: hw init");
        cache.flush_uart0();
        fatal_reset_xtensa(&mut wdt);
    }
    let (mut efuse, mut rsa, mut ecdsa, mut log) =
        (RomEfuse::new(), RomRsa, RejectEcdsaP256, RomBootLog);
    let mut hw = BootHw {
        gpio: &mut gpio,
        wdt: &mut wdt,
        clk: &mut clk,
        flash: &mut flash,
        cache: &mut cache,
        ram: &mut ram,
        dport: &mut dport,
    };
    let mut sec = BootSecurityCtx {
        efuse: &mut efuse,
        rsa: &mut rsa,
        ecdsa: &mut ecdsa,
        config: BootSecureConfig::FROM_EFUSE,
    };
    let Ok(entry_addr) = prepare_boot_image_with_security(
        &mut hw,
        &mut sec,
        &mut log,
        BootStrapConfig::NONE,
        BootEncryptionPolicy::Disabled,
        hooks,
    ) else {
        cache.flush_uart0();
        fatal_reset_xtensa(&mut wdt);
    };
    hooks.after_init();
    record_jump_entry_breadcrumb(&mut wdt);
    let mut log = RomBootLog;
    emit_boot_log(&mut log, BootLogLevel::Info, "I: boot: jump");
    if matches!(ACTIVE_BOOT_LOG_LEVEL, BootLogLevel::Info) {
        cache.flush_uart0();
    }
    // DEVIATION R9-1: Final bootloader handoff requires unsafe jump to verified
    // entry point. Approved by Jose Molina on 2026-12-12.
    // JUSTIFICATION: Direct machine jump to verified application entrypoint.
    // SAFETY: Image headers, SHA-256, RAM bounds, and MMU were verified.
    unsafe { jump_to_entry(entry_addr) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fatal_reset_backoff_steps_exact() {
        assert_eq!(
            FATAL_RESET_BACKOFF_STEPS * FATAL_RESET_BACKOFF_STEP_US,
            FATAL_RESET_BACKOFF_US
        );
    }
    use crate::clock_spi_psram::{ClockReadReg, ClockWriteReg};
    use crate::gpio16::{Gpio16ReadReg, Gpio16WriteReg};
    use crate::image_verify::Sha256;
    use crate::image_verify::ESP_CHECKSUM_MAGIC;
    use crate::image_verify::ESP_IMAGE_HEADER_MAGIC;
    use crate::mmu_jump::BootJumpError;
    use crate::otadata::OtaImgState;
    use crate::otadata::OtaSelectEntry;
    use crate::partitions::encode_md5_entry;
    use crate::partitions::PARTITION_MAGIC;
    use crate::partitions::PARTITION_TABLE_OFFSET;
    use crate::partitions::PART_SUBTYPE_DATA_OTA;
    use crate::partitions::PART_SUBTYPE_FACTORY;
    use crate::partitions::PART_SUBTYPE_OTA_MIN;
    use crate::partitions::PART_TYPE_APP;
    use crate::partitions::PART_TYPE_DATA;
    use crate::rom_boundary::validate_rom_read_bounds;
    use crate::rom_boundary::validate_rom_write_bounds;
    use crate::rom_boundary::AlignedBounce64;
    use crate::rom_boundary::FlashError;
    use crate::rom_boundary::MockCache;
    use crate::rom_boundary::FLASH_SECTOR_SIZE;
    use crate::rom_boundary::MIN_WRITABLE_FLASH_OFFSET;
    use crate::rom_boundary::MIN_WRITABLE_FLASH_SECTOR;
    use crate::wdt::WdtReg;
    use crate::wdt::RTC_CNTL_WDT_FEED;

    const OTADATA_OFFSET: u32 = 0x9000;
    const OTADATA_SIZE: u32 = 0x2000;
    const OTA0_OFFSET: u32 = 0x1_0000;
    const OTA0_SIZE: u32 = 0x1_0000;
    const OTA1_OFFSET: u32 = 0x2_0000;
    const OTA1_SIZE: u32 = 0x1_0000;

    #[repr(C, align(4))]
    struct AlignedTestImage {
        bytes: [u8; 512],
    }

    struct MockGpio {
        writes: usize,
        saw_pullup: bool,
        saw_enable: bool,
        strap_levels: [Option<bool>; 40],
    }

    impl MockGpio {
        const fn new() -> Self {
            Self {
                writes: 0,
                saw_pullup: false,
                saw_enable: false,
                strap_levels: [None; 40],
            }
        }
    }

    impl GpioMmio for MockGpio {
        fn read_u32(&self, _reg: Gpio16ReadReg) -> u32 {
            0
        }

        fn write_u32(&mut self, reg: Gpio16WriteReg, val: u32) {
            self.writes += 1;
            if reg == Gpio16WriteReg::IoMuxGpio16 && val == 0x2B00 {
                self.saw_pullup = true;
            }
        }

        fn set_gpio16_out_high(&mut self) {
            self.writes += 1;
        }

        fn set_gpio16_output_enable(&mut self) {
            self.writes += 1;
            self.saw_enable = true;
        }

        fn read_gpio_level(&mut self, pin: u8) -> Option<bool> {
            self.strap_levels.get(pin as usize).copied().flatten()
        }
    }

    struct MockWdt {
        last_stage: u32,
        writes: usize,
        /// Every value written to `BOOT_BREADCRUMB_REG`, in order.
        stages: [u32; 64],
        stages_len: usize,
        /// Number of RTC WDT feeds (writes of `RTC_CNTL_WDT_FEED`).
        feeds: usize,
        /// Number of feeds seen after `BOOT_STAGE_OTADATA_OK` was recorded.
        feeds_after_otadata: usize,
        /// Feeds-after-otadata count when each candidate-failure breadcrumb
        /// was recorded.
        feeds_at_candidate_failure: [usize; 17],
        candidate_failures: usize,
    }

    impl MockWdt {
        const fn new() -> Self {
            Self {
                last_stage: 0,
                writes: 0,
                stages: [0; 64],
                stages_len: 0,
                feeds: 0,
                feeds_after_otadata: 0,
                feeds_at_candidate_failure: [0; 17],
                candidate_failures: 0,
            }
        }

        fn stages(&self) -> &[u32] {
            &self.stages[..self.stages_len]
        }

        fn saw_otadata_ok(&self) -> bool {
            self.stages()
                .iter()
                .any(|&v| v & !BOOT_FLAG_OTADATA_WRITE_ERROR == BOOT_STAGE_OTADATA_OK)
        }
    }

    impl WdtMmio for MockWdt {
        fn read_u32(&self, reg: WdtReg) -> u32 {
            if reg == WdtReg::RtcCntlStore0 {
                self.last_stage
            } else {
                0
            }
        }

        fn write_u32(&mut self, reg: WdtReg, val: u32) {
            self.writes += 1;
            if reg == WdtReg::RtcCntlWdtFeed && val == RTC_CNTL_WDT_FEED {
                self.feeds += 1;
                if self.saw_otadata_ok() {
                    self.feeds_after_otadata += 1;
                }
            }
            if reg == WdtReg::RtcCntlStore0 {
                self.last_stage = val;
                if self.stages_len < self.stages.len() {
                    self.stages[self.stages_len] = val;
                    self.stages_len += 1;
                }
                let kind = val & !(BOOT_FLAG_OTADATA_WRITE_ERROR | BOOT_CANDIDATE_INDEX_MASK);
                if (kind == BOOT_FAIL_VERIFY || kind == BOOT_FAIL_LOAD_MAP)
                    && self.candidate_failures < self.feeds_at_candidate_failure.len()
                {
                    self.feeds_at_candidate_failure[self.candidate_failures] =
                        self.feeds_after_otadata;
                    self.candidate_failures += 1;
                }
            }
        }
    }

    struct MockClock {
        writes: usize,
    }

    impl MockClock {
        const fn new() -> Self {
            Self { writes: 0 }
        }
    }

    impl ClockMmio for MockClock {
        fn read_u32(&self, _reg: ClockReadReg) -> u32 {
            0
        }

        fn write_u32(&mut self, _reg: ClockWriteReg, _val: u32) {
            self.writes += 1;
        }
    }

    #[repr(C, align(4))]
    struct MockRamSink {
        data: [u8; 128],
        written_len: usize,
        last_addr: u32,
        fail: bool,
        chip_rev: Option<u16>,
    }

    impl MockRamSink {
        const fn new() -> Self {
            Self {
                data: [0u8; 128],
                written_len: 0,
                last_addr: 0,
                fail: false,
                chip_rev: None,
            }
        }
    }

    impl RamSink for MockRamSink {
        fn write_ram(&mut self, addr: u32, bytes: &[u8]) -> Result<(), BootJumpError> {
            if self.fail {
                return Err(BootJumpError::InvalidRamWrite);
            }
            self.last_addr = addr;
            for &b in bytes {
                if self.written_len < self.data.len() {
                    self.data[self.written_len] = b;
                    self.written_len += 1;
                }
            }
            Ok(())
        }

        fn chip_revision_full(&self) -> Option<u16> {
            self.chip_rev
        }
    }

    struct MockDportMask {
        unmasked: bool,
    }

    impl MockDportMask {
        const fn new() -> Self {
            Self { unmasked: false }
        }
    }

    impl CacheMaskControl for MockDportMask {
        fn set_app_mmu_ia_clr(&mut self, _enabled: bool) {}

        fn unmask_flash_cache(&mut self) {
            self.unmasked = true;
        }
    }

    fn make_part_entry(ptype: u8, subtype: u8, offset: u32, size: u32) -> [u8; 32] {
        let mut entry = [0xFFu8; 32];
        entry[0..2].copy_from_slice(&PARTITION_MAGIC.to_le_bytes());
        entry[2] = ptype;
        entry[3] = subtype;
        entry[4..8].copy_from_slice(&offset.to_le_bytes());
        entry[8..12].copy_from_slice(&size.to_le_bytes());
        entry
    }

    fn write_standard_partitions<const N: usize>(flash: &mut SparseFlash<N>) {
        let mut raw = [0xFFu8; 128];
        let e_otadata = make_part_entry(
            PART_TYPE_DATA,
            PART_SUBTYPE_DATA_OTA,
            OTADATA_OFFSET,
            OTADATA_SIZE,
        );
        let e_ota0 = make_part_entry(PART_TYPE_APP, PART_SUBTYPE_OTA_MIN, OTA0_OFFSET, OTA0_SIZE);
        let e_ota1 = make_part_entry(
            PART_TYPE_APP,
            PART_SUBTYPE_OTA_MIN + 1,
            OTA1_OFFSET,
            OTA1_SIZE,
        );
        raw[0..32].copy_from_slice(&e_otadata);
        raw[32..64].copy_from_slice(&e_ota0);
        raw[64..96].copy_from_slice(&e_ota1);
        let md5 = encode_md5_entry(&raw[..96]);
        raw[96..128].copy_from_slice(&md5);

        flash.write_raw(PARTITION_TABLE_OFFSET, &raw);
    }

    fn build_app_image(entry_addr: u32, ram_fill: u8) -> (AlignedTestImage, usize) {
        build_app_image_with_min_rev(entry_addr, ram_fill, 0)
    }

    fn build_app_image_with_min_rev(
        entry_addr: u32,
        ram_fill: u8,
        min_chip_rev_full: u16,
    ) -> (AlignedTestImage, usize) {
        let drom_payload = [0x11u8; 32];
        let ram_payload = [ram_fill; 32];
        let segments: [(u32, &[u8]); 2] =
            [(0x3F40_0020, &drom_payload), (entry_addr, &ram_payload)];

        let mut img = AlignedTestImage { bytes: [0u8; 512] };
        img.bytes[0] = ESP_IMAGE_HEADER_MAGIC;
        img.bytes[1] = segments.len() as u8;
        img.bytes[4..8].copy_from_slice(&entry_addr.to_le_bytes());
        img.bytes[15..17].copy_from_slice(&min_chip_rev_full.to_le_bytes());
        img.bytes[23] = 1;

        let mut sha = Sha256::new();
        sha.update(&img.bytes[..24]);
        let mut xor_chk = ESP_CHECKSUM_MAGIC;
        let mut cursor = 24;

        for &(load_addr, payload) in &segments {
            img.bytes[cursor..cursor + 4].copy_from_slice(&load_addr.to_le_bytes());
            img.bytes[cursor + 4..cursor + 8]
                .copy_from_slice(&(payload.len() as u32).to_le_bytes());
            sha.update(&img.bytes[cursor..cursor + 8]);
            cursor += 8;

            img.bytes[cursor..cursor + payload.len()].copy_from_slice(payload);
            for &b in payload {
                xor_chk ^= b;
            }
            sha.update(payload);
            cursor += payload.len();
        }

        let target_end = (cursor + 16) & !15;
        let pad_len = target_end - cursor;
        for b in &mut img.bytes[cursor..cursor + pad_len - 1] {
            *b = 0;
        }
        img.bytes[target_end - 1] = xor_chk;
        sha.update(&img.bytes[cursor..target_end]);
        cursor = target_end;

        let digest = sha.finalize();
        img.bytes[cursor..cursor + 32].copy_from_slice(&digest);
        cursor += 32;

        (img, cursor)
    }

    fn read_otadata_entry<F: FlashIo>(flash: &mut F, offset: u32) -> OtaSelectEntry {
        let mut bounce = AlignedBounce64::new();
        flash
            .read(offset, &mut bounce.bytes[..32])
            .expect("read otadata");
        let mut raw = [0u8; 32];
        raw.copy_from_slice(&bounce.bytes[..32]);
        OtaSelectEntry::from_bytes(raw)
    }

    #[test]
    fn valid_ota0_transitions_new_to_pending_verify_and_returns_entry() {
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);

        let entry0 = OtaSelectEntry::new(1, OtaImgState::New);
        flash.write_raw(OTADATA_OFFSET, &entry0.to_bytes());

        let (img0, len0) = build_app_image(0x4008_1000, 0xA1);
        let (img1, len1) = build_app_image(0x4008_2000, 0xB2);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        flash.write_raw(OTA1_OFFSET, &img1.bytes[..len1]);

        let mut gpio = MockGpio::new();
        let mut wdt = MockWdt::new();
        let mut clk = MockClock::new();
        let mut cache = MockCache::new();
        let mut ram = MockRamSink::new();
        let mut dport = MockDportMask::new();

        let entry = prepare_boot_image(
            &mut gpio, &mut wdt, &mut clk, &mut flash, &mut cache, &mut ram, &mut dport,
        )
        .expect("boot preparation succeeds");

        assert_eq!(entry, 0x4008_1000);
        assert!(gpio.saw_pullup && gpio.saw_enable);
        assert_eq!(clk.writes, 3);
        assert_eq!(wdt.last_stage, BOOT_STAGE_IMAGE_LOADED);
        assert!(dport.unmasked);
        assert_eq!(ram.written_len, 32);
        assert_eq!(&ram.data[..32], &[0xA1; 32]);

        let updated = read_otadata_entry(&mut flash, OTADATA_OFFSET);
        assert_eq!(updated.state(), OtaImgState::PendingVerify);
    }

    #[test]
    fn corrupt_ota0_falls_back_to_valid_ota1() {
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);

        let entry0 = OtaSelectEntry::new(1, OtaImgState::Valid);
        flash.write_raw(OTADATA_OFFSET, &entry0.to_bytes());

        let (mut img0, len0) = build_app_image(0x4008_1000, 0xA1);
        img0.bytes[40] ^= 0xFF; // corrupt segment payload
        let (img1, len1) = build_app_image(0x4008_2000, 0xB2);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        flash.write_raw(OTA1_OFFSET, &img1.bytes[..len1]);

        let mut gpio = MockGpio::new();
        let mut wdt = MockWdt::new();
        let mut clk = MockClock::new();
        let mut cache = MockCache::new();
        let mut ram = MockRamSink::new();
        let mut dport = MockDportMask::new();

        let entry = prepare_boot_image(
            &mut gpio, &mut wdt, &mut clk, &mut flash, &mut cache, &mut ram, &mut dport,
        )
        .expect("fallback to ota1 succeeds");

        assert_eq!(entry, 0x4008_2000);
        assert_eq!(ram.written_len, 32);
        assert_eq!(&ram.data[..32], &[0xB2; 32]);
        assert!(dport.unmasked);
    }

    #[test]
    fn pending_verify_rollback_aborts_ota0_and_selects_ota1() {
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);

        // seq=3 maps to ota_0 ((3-1)%2 = 0); seq=2 maps to ota_1 ((2-1)%2 = 1).
        let entry0 = OtaSelectEntry::new(3, OtaImgState::PendingVerify);
        let entry1 = OtaSelectEntry::new(2, OtaImgState::Valid);
        flash.write_raw(OTADATA_OFFSET, &entry0.to_bytes());
        flash.write_raw(OTADATA_OFFSET + 0x1000, &entry1.to_bytes());

        let (img0, len0) = build_app_image(0x4008_1000, 0xA1);
        let (img1, len1) = build_app_image(0x4008_2000, 0xB2);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        flash.write_raw(OTA1_OFFSET, &img1.bytes[..len1]);

        let mut gpio = MockGpio::new();
        let mut wdt = MockWdt::new();
        let mut clk = MockClock::new();
        let mut cache = MockCache::new();
        let mut ram = MockRamSink::new();
        let mut dport = MockDportMask::new();

        let entry = prepare_boot_image(
            &mut gpio, &mut wdt, &mut clk, &mut flash, &mut cache, &mut ram, &mut dport,
        )
        .expect("rollback selects ota1");

        assert_eq!(entry, 0x4008_2000);
        assert_eq!(&ram.data[..32], &[0xB2; 32]);

        let updated0 = read_otadata_entry(&mut flash, OTADATA_OFFSET);
        assert_eq!(updated0.state(), OtaImgState::Aborted);
    }

    #[test]
    fn all_candidates_corrupt_returns_no_bootable_image() {
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);

        let (mut img0, len0) = build_app_image(0x4008_1000, 0xA1);
        let (mut img1, len1) = build_app_image(0x4008_2000, 0xB2);
        img0.bytes[0] = 0x00;
        img1.bytes[0] = 0x00;
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        flash.write_raw(OTA1_OFFSET, &img1.bytes[..len1]);

        let mut gpio = MockGpio::new();
        let mut wdt = MockWdt::new();
        let mut clk = MockClock::new();
        let mut cache = MockCache::new();
        let mut ram = MockRamSink::new();
        let mut dport = MockDportMask::new();

        let err = prepare_boot_image(
            &mut gpio, &mut wdt, &mut clk, &mut flash, &mut cache, &mut ram, &mut dport,
        )
        .expect_err("no valid image must fail");

        assert_eq!(err, BootError::NoBootableImage);
    }

    const REALISTIC_OTADATA_OFFSET: u32 = 0x17000;
    const REALISTIC_OTA0_OFFSET: u32 = 0x20000;
    const REALISTIC_OTA1_OFFSET: u32 = 0x1D0000;

    const DEFAULT_SPARSE_FLASH_CHIP_SIZE: u32 = 4 * 1024 * 1024;

    #[repr(C, align(4))]
    struct SparseSector {
        sector: u32,
        data: [u8; FLASH_SECTOR_SIZE],
    }

    struct SparseFlash<const N: usize> {
        sectors: [SparseSector; N],
        count: usize,
        /// Configured flash chip capacity in bytes (mirrors
        /// `g_rom_flashchip.chip_size`).
        chip_size: u32,
        /// Successful `FlashIo::write` calls (offset of the last one).
        writes: usize,
        last_write_offset: u32,
        /// Successful `FlashIo::erase_sector` calls.
        erases: usize,
        /// Reads overlapping `[start, end)` fail with `ReadFailed`.
        fail_reads: Option<(u32, u32)>,
        /// Every write and erase fails.
        fail_writes: bool,
    }

    impl<const N: usize> SparseFlash<N> {
        fn new() -> Self {
            Self::with_chip_size(DEFAULT_SPARSE_FLASH_CHIP_SIZE)
        }

        fn with_chip_size(chip_size: u32) -> Self {
            const EMPTY: SparseSector = SparseSector {
                sector: u32::MAX,
                data: [0xFF; FLASH_SECTOR_SIZE],
            };
            Self {
                sectors: [EMPTY; N],
                count: 0,
                chip_size,
                writes: 0,
                last_write_offset: 0,
                erases: 0,
                fail_reads: None,
                fail_writes: false,
            }
        }

        fn get_or_create_sector(&mut self, sector: u32) -> &mut [u8; FLASH_SECTOR_SIZE] {
            for i in 0..self.count {
                if self.sectors[i].sector == sector {
                    return &mut self.sectors[i].data;
                }
            }
            assert!(self.count < N, "SparseFlash capacity exceeded");
            let idx = self.count;
            self.sectors[idx].sector = sector;
            self.sectors[idx].data = [0xFF; FLASH_SECTOR_SIZE];
            self.count += 1;
            &mut self.sectors[idx].data
        }

        fn find_sector(&self, sector: u32) -> Option<&[u8; FLASH_SECTOR_SIZE]> {
            self.sectors
                .iter()
                .take(self.count)
                .find(|s| s.sector == sector)
                .map(|s| &s.data)
        }

        fn write_raw(&mut self, offset: u32, data: &[u8]) {
            let len_u32 = u32::try_from(data.len()).expect("fixture write_raw length fits u32");
            let end = offset
                .checked_add(len_u32)
                .expect("fixture write_raw offset overflow");
            assert!(
                end <= self.chip_size,
                "fixture write_raw exceeds SparseFlash chip_size"
            );
            for (i, &b) in data.iter().enumerate() {
                let curr = (offset as usize)
                    .checked_add(i)
                    .expect("fixture write_raw index overflow");
                let sec = (curr / FLASH_SECTOR_SIZE) as u32;
                let sec_off = curr % FLASH_SECTOR_SIZE;
                let buf = self.get_or_create_sector(sec);
                buf[sec_off] = b;
            }
        }
    }

    impl<const N: usize> FlashIo for SparseFlash<N> {
        fn capacity_bytes(&self) -> u32 {
            self.chip_size
        }

        fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
            validate_rom_read_bounds(offset, buf.len(), self.chip_size)?;
            if let Some((start, end)) = self.fail_reads {
                let read_end = (offset as usize)
                    .checked_add(buf.len())
                    .ok_or(FlashError::OutOfBounds)?;
                if (offset as usize) < end as usize && read_end > start as usize {
                    return Err(FlashError::ReadFailed);
                }
            }
            for (i, b) in buf.iter_mut().enumerate() {
                let curr = (offset as usize)
                    .checked_add(i)
                    .ok_or(FlashError::OutOfBounds)?;
                let sec = (curr / FLASH_SECTOR_SIZE) as u32;
                let sec_off = curr % FLASH_SECTOR_SIZE;
                if let Some(s) = self.find_sector(sec) {
                    *b = s[sec_off];
                } else {
                    *b = 0xFF;
                }
            }
            Ok(())
        }

        fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
            validate_rom_write_bounds(offset, data.len(), self.chip_size)?;
            if self.fail_writes {
                return Err(FlashError::WriteFailed);
            }
            self.writes += 1;
            self.last_write_offset = offset;
            for (i, &b) in data.iter().enumerate() {
                let curr = (offset as usize)
                    .checked_add(i)
                    .ok_or(FlashError::OutOfBounds)?;
                let sec = (curr / FLASH_SECTOR_SIZE) as u32;
                let sec_off = curr % FLASH_SECTOR_SIZE;
                let buf = self.get_or_create_sector(sec);
                buf[sec_off] &= b;
            }
            Ok(())
        }

        fn write_encrypted(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
            self.write_encrypted_with_floor(
                offset,
                data,
                crate::rom_boundary::MIN_WRITABLE_FLASH_OFFSET,
            )
        }

        fn write_encrypted_boot_region(
            &mut self,
            offset: u32,
            data: &[u8],
        ) -> Result<(), FlashError> {
            self.write_encrypted_with_floor(offset, data, BOOTLOADER_FLASH_OFFSET)
        }

        fn erase_sector(&mut self, sector: u32) -> Result<(), FlashError> {
            self.erase_sector_with_floor(sector, crate::rom_boundary::MIN_WRITABLE_FLASH_SECTOR)
        }

        fn erase_sector_for_encryption(&mut self, sector: u32) -> Result<(), FlashError> {
            self.erase_sector_with_floor(sector, crate::rom_boundary::BOOTLOADER_FIRST_SECTOR)
        }
    }

    impl<const N: usize> SparseFlash<N> {
        fn write_encrypted_with_floor(
            &mut self,
            offset: u32,
            data: &[u8],
            min_offset: u32,
        ) -> Result<(), FlashError> {
            crate::rom_boundary::validate_rom_encrypted_write_bounds(
                offset,
                data.len(),
                self.chip_size,
                min_offset,
            )?;
            if self.fail_writes {
                return Err(FlashError::WriteFailed);
            }
            self.writes += 1;
            self.last_write_offset = offset;
            for (i, &b) in data.iter().enumerate() {
                let curr = (offset as usize)
                    .checked_add(i)
                    .ok_or(FlashError::OutOfBounds)?;
                let sec = (curr / FLASH_SECTOR_SIZE) as u32;
                let sec_off = curr % FLASH_SECTOR_SIZE;
                let key = 0xA5u8.wrapping_add(((curr >> 4) as u8).wrapping_mul(17));
                let buf = self.get_or_create_sector(sec);
                buf[sec_off] &= b ^ key;
            }
            Ok(())
        }

        fn erase_sector_with_floor(
            &mut self,
            sector: u32,
            min_sector: u32,
        ) -> Result<(), FlashError> {
            crate::rom_boundary::validate_rom_erase_sector_with_floor(
                sector,
                self.chip_size,
                min_sector,
            )?;
            if self.fail_writes {
                return Err(FlashError::EraseFailed);
            }
            self.erases += 1;
            let buf = self.get_or_create_sector(sector);
            buf.fill(0xFF);
            Ok(())
        }
    }

    fn write_realistic_5_entry_partitions<const N: usize>(flash: &mut SparseFlash<N>) {
        let mut raw = [0xFFu8; 192];
        let e_nvs = make_part_entry(PART_TYPE_DATA, 0x02, 0x11000, 0x6000);
        let e_otadata = make_part_entry(
            PART_TYPE_DATA,
            PART_SUBTYPE_DATA_OTA,
            REALISTIC_OTADATA_OFFSET,
            0x2000,
        );
        let e_phy = make_part_entry(PART_TYPE_DATA, 0x01, 0x19000, 0x1000);
        let e_ota0 = make_part_entry(
            PART_TYPE_APP,
            PART_SUBTYPE_OTA_MIN,
            REALISTIC_OTA0_OFFSET,
            0x1B0000,
        );
        let e_ota1 = make_part_entry(
            PART_TYPE_APP,
            PART_SUBTYPE_OTA_MIN + 1,
            REALISTIC_OTA1_OFFSET,
            0x1B0000,
        );
        raw[0..32].copy_from_slice(&e_nvs);
        raw[32..64].copy_from_slice(&e_otadata);
        raw[64..96].copy_from_slice(&e_phy);
        raw[96..128].copy_from_slice(&e_ota0);
        raw[128..160].copy_from_slice(&e_ota1);
        let md5 = encode_md5_entry(&raw[..160]);
        raw[160..192].copy_from_slice(&md5);

        flash.write_raw(PARTITION_TABLE_OFFSET, &raw);
    }

    #[test]
    fn realistic_5_entry_partition_table_lifecycle_and_rollback() {
        let mut flash = SparseFlash::<8>::new();
        write_realistic_5_entry_partitions(&mut flash);

        let (img0, len0) = build_app_image(0x4008_1000, 0xA1);
        let (img1, len1) = build_app_image(0x4008_2000, 0xB2);
        flash.write_raw(REALISTIC_OTA0_OFFSET, &img0.bytes[..len0]);
        flash.write_raw(REALISTIC_OTA1_OFFSET, &img1.bytes[..len1]);

        // Phase 1: Blank otadata falls back to ota_0
        let mut gpio = MockGpio::new();
        let mut wdt = MockWdt::new();
        let mut clk = MockClock::new();
        let mut cache = MockCache::new();
        let mut ram = MockRamSink::new();
        let mut dport = MockDportMask::new();

        let entry = prepare_boot_image(
            &mut gpio, &mut wdt, &mut clk, &mut flash, &mut cache, &mut ram, &mut dport,
        )
        .expect("blank otadata boot succeeds");

        assert_eq!(entry, 0x4008_1000);
        assert_eq!(&ram.data[..32], &[0xA1; 32]);
        assert_eq!(wdt.last_stage, BOOT_STAGE_IMAGE_LOADED);

        // Phase 2: seq=2 selects ota_1
        let entry_seq2 = OtaSelectEntry::new(2, OtaImgState::Valid);
        flash.write_raw(REALISTIC_OTADATA_OFFSET, &entry_seq2.to_bytes());

        let mut gpio = MockGpio::new();
        let mut wdt = MockWdt::new();
        let mut clk = MockClock::new();
        let mut cache = MockCache::new();
        let mut ram = MockRamSink::new();
        let mut dport = MockDportMask::new();

        let entry = prepare_boot_image(
            &mut gpio, &mut wdt, &mut clk, &mut flash, &mut cache, &mut ram, &mut dport,
        )
        .expect("seq=2 selects ota_1");

        assert_eq!(entry, 0x4008_2000);
        assert_eq!(&ram.data[..32], &[0xB2; 32]);

        // Phase 3: PendingVerify on seq=3 rolls back to ota_1, aborting ota_0
        // seq=3 -> ota_0 ((3-1)%2 = 0); seq=2 -> ota_1 ((2-1)%2 = 1).
        let entry_pv = OtaSelectEntry::new(3, OtaImgState::PendingVerify);
        let entry_prev = OtaSelectEntry::new(2, OtaImgState::Valid);
        flash.write_raw(REALISTIC_OTADATA_OFFSET, &entry_pv.to_bytes());
        flash.write_raw(REALISTIC_OTADATA_OFFSET + 0x1000, &entry_prev.to_bytes());

        let mut gpio = MockGpio::new();
        let mut wdt = MockWdt::new();
        let mut clk = MockClock::new();
        let mut cache = MockCache::new();
        let mut ram = MockRamSink::new();
        let mut dport = MockDportMask::new();

        let entry = prepare_boot_image(
            &mut gpio, &mut wdt, &mut clk, &mut flash, &mut cache, &mut ram, &mut dport,
        )
        .expect("pending_verify rollback selects ota_1");

        assert_eq!(entry, 0x4008_2000);
        assert_eq!(&ram.data[..32], &[0xB2; 32]);

        let updated0 = read_otadata_entry(&mut flash, REALISTIC_OTADATA_OFFSET);
        assert_eq!(updated0.state(), OtaImgState::Aborted);
    }

    const FACTORY_OFFSET: u32 = 0x3_0000;
    const FACTORY_SIZE: u32 = 0x1_0000;

    /// otadata + ota_0 + factory (single OTA slot).
    fn write_factory_partitions<const N: usize>(flash: &mut SparseFlash<N>) {
        let mut raw = [0xFFu8; 128];
        let e_otadata = make_part_entry(
            PART_TYPE_DATA,
            PART_SUBTYPE_DATA_OTA,
            OTADATA_OFFSET,
            OTADATA_SIZE,
        );
        let e_factory = make_part_entry(
            PART_TYPE_APP,
            PART_SUBTYPE_FACTORY,
            FACTORY_OFFSET,
            FACTORY_SIZE,
        );
        let e_ota0 = make_part_entry(PART_TYPE_APP, PART_SUBTYPE_OTA_MIN, OTA0_OFFSET, OTA0_SIZE);
        raw[0..32].copy_from_slice(&e_otadata);
        raw[32..64].copy_from_slice(&e_factory);
        raw[64..96].copy_from_slice(&e_ota0);
        let md5 = encode_md5_entry(&raw[..96]);
        raw[96..128].copy_from_slice(&md5);
        flash.write_raw(PARTITION_TABLE_OFFSET, &raw);
    }

    struct Mocks {
        gpio: MockGpio,
        wdt: MockWdt,
        clk: MockClock,
        cache: MockCache,
        ram: MockRamSink,
        dport: MockDportMask,
    }

    impl Mocks {
        fn new() -> Self {
            Self {
                gpio: MockGpio::new(),
                wdt: MockWdt::new(),
                clk: MockClock::new(),
                cache: MockCache::new(),
                ram: MockRamSink::new(),
                dport: MockDportMask::new(),
            }
        }

        fn boot<F: FlashIo>(&mut self, flash: &mut F) -> Result<u32, BootError> {
            prepare_boot_image(
                &mut self.gpio,
                &mut self.wdt,
                &mut self.clk,
                flash,
                &mut self.cache,
                &mut self.ram,
                &mut self.dport,
            )
        }
    }

    #[test]
    fn breadcrumb_codes_are_distinct_and_tagged() {
        let codes = [
            BOOT_STAGE_EARLY_HW,
            BOOT_STAGE_PARTITION_OK,
            BOOT_STAGE_OTADATA_OK,
            BOOT_STAGE_IMAGE_LOADED,
            BOOT_STAGE_JUMP_ENTRY,
            BOOT_FAIL_HW_INIT,
            BOOT_FAIL_PARTITION_TABLE,
            BOOT_FAIL_OTADATA,
            BOOT_FAIL_VERIFY,
            BOOT_FAIL_LOAD_MAP,
            BOOT_FAIL_NO_BOOTABLE_IMAGE,
        ];
        for (i, &a) in codes.iter().enumerate() {
            assert_eq!(a & 0xFFFF_0000, BOOT_BREADCRUMB_TAG, "{a:#x}");
            assert_eq!(a & BOOT_FLAG_OTADATA_WRITE_ERROR, 0, "{a:#x}");
            assert_eq!(a & BOOT_CANDIDATE_INDEX_MASK, 0, "{a:#x}");
            let is_fail = a & BOOT_BREADCRUMB_FAILURE != 0;
            assert_eq!(is_fail, i >= 5, "{a:#x}");
            for &b in &codes[i + 1..] {
                assert_ne!(a, b);
            }
        }
        // Progress codes keep their historical values.
        assert_eq!(BOOT_STAGE_EARLY_HW, 0xB007_0001);
        assert_eq!(BOOT_STAGE_JUMP_ENTRY, 0xB007_0005);
        assert_eq!(BOOT_FAIL_HW_INIT, 0xB007_8001);
        assert_eq!(BOOT_FAIL_PARTITION_TABLE, 0xB007_8002);
        assert_eq!(BOOT_FAIL_OTADATA, 0xB007_8003);
        assert_eq!(BOOT_FAIL_VERIFY, 0xB007_8004);
        assert_eq!(BOOT_FAIL_LOAD_MAP, 0xB007_8005);
        assert_eq!(BOOT_FAIL_NO_BOOTABLE_IMAGE, 0xB007_8006);
        assert_eq!(BOOT_FLAG_OTADATA_WRITE_ERROR, 0x4000);

        assert_eq!(candidate_breadcrumb(BOOT_FAIL_VERIFY, 0), 0xB007_8004);
        assert_eq!(candidate_breadcrumb(BOOT_FAIL_VERIFY, 3), 0xB007_8304);
        assert_eq!(candidate_breadcrumb(BOOT_FAIL_LOAD_MAP, 16), 0xB007_9005);
        // Out-of-range indices saturate inside the field.
        assert_eq!(
            candidate_breadcrumb(BOOT_FAIL_LOAD_MAP, usize::MAX),
            BOOT_FAIL_LOAD_MAP | BOOT_CANDIDATE_INDEX_MASK
        );
    }

    #[test]
    fn partition_table_error_records_partition_breadcrumb() {
        let mut flash = SparseFlash::<8>::new(); // blank: no partition table
        let mut m = Mocks::new();
        let err = m.boot(&mut flash).expect_err("blank flash must fail");
        assert!(matches!(err, BootError::Partition(_)));
        assert_eq!(m.wdt.last_stage, BOOT_FAIL_PARTITION_TABLE);
        assert_eq!(m.wdt.feeds_after_otadata, 0);
    }

    #[test]
    fn otadata_read_error_records_otadata_breadcrumb() {
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        flash.fail_reads = Some((OTADATA_OFFSET, OTADATA_OFFSET + OTADATA_SIZE));
        let mut m = Mocks::new();
        let err = m.boot(&mut flash).expect_err("otadata read failure");
        assert!(matches!(err, BootError::OtaSelect(_)));
        assert_eq!(m.wdt.last_stage, BOOT_FAIL_OTADATA);
        assert!(m.wdt.stages().contains(&BOOT_STAGE_PARTITION_OK));
    }

    #[test]
    fn no_bootable_image_records_per_candidate_and_final_breadcrumbs() {
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        let (mut img0, len0) = build_app_image(0x4008_1000, 0xA1);
        let (mut img1, len1) = build_app_image(0x4008_2000, 0xB2);
        img0.bytes[0] = 0x00;
        img1.bytes[0] = 0x00;
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        flash.write_raw(OTA1_OFFSET, &img1.bytes[..len1]);

        let mut m = Mocks::new();
        let err = m.boot(&mut flash).expect_err("no valid image");
        assert_eq!(err, BootError::NoBootableImage);
        assert_eq!(m.wdt.last_stage, BOOT_FAIL_NO_BOOTABLE_IMAGE);
        let stages = m.wdt.stages();
        assert!(stages.contains(&candidate_breadcrumb(BOOT_FAIL_VERIFY, 0)));
        assert!(stages.contains(&candidate_breadcrumb(BOOT_FAIL_VERIFY, 1)));
        // Blank otadata: nothing selected, nothing written.
        assert_eq!(flash.writes + flash.erases, 0);
    }

    #[test]
    fn load_failure_records_load_map_breadcrumb() {
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        let (img0, len0) = build_app_image(0x4008_1000, 0xA1);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);

        let mut m = Mocks::new();
        m.ram.fail = true;
        let err = m.boot(&mut flash).expect_err("load must fail");
        assert_eq!(err, BootError::NoBootableImage);
        let stages = m.wdt.stages();
        assert!(stages.contains(&candidate_breadcrumb(BOOT_FAIL_LOAD_MAP, 0)));
        assert!(stages.contains(&candidate_breadcrumb(BOOT_FAIL_VERIFY, 1)));
        assert_eq!(m.wdt.last_stage, BOOT_FAIL_NO_BOOTABLE_IMAGE);
    }

    #[test]
    fn wdt_fed_once_per_candidate_before_verification() {
        // Two candidates attempted (ota_0 corrupt, ota_1 boots).
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        let (mut img0, len0) = build_app_image(0x4008_1000, 0xA1);
        img0.bytes[40] ^= 0xFF;
        let (img1, len1) = build_app_image(0x4008_2000, 0xB2);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        flash.write_raw(OTA1_OFFSET, &img1.bytes[..len1]);

        let mut m = Mocks::new();
        assert_eq!(m.boot(&mut flash), Ok(0x4008_2000));
        assert_eq!(m.wdt.feeds_after_otadata, 2);
        // The first candidate's failure was recorded after exactly one feed,
        // i.e. the feed preceded its verification.
        assert_eq!(m.wdt.candidate_failures, 1);
        assert_eq!(m.wdt.feeds_at_candidate_failure[0], 1);

        // One candidate attempted.
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        let (img0, len0) = build_app_image(0x4008_1000, 0xA1);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        let mut m = Mocks::new();
        assert_eq!(m.boot(&mut flash), Ok(0x4008_1000));
        assert_eq!(m.wdt.feeds_after_otadata, 1);

        // Neither candidate bootable: both attempted, both fed.
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        let mut m = Mocks::new();
        assert_eq!(m.boot(&mut flash), Err(BootError::NoBootableImage));
        assert_eq!(m.wdt.feeds_after_otadata, 2);
        assert_eq!(&m.wdt.feeds_at_candidate_failure[..2], &[1, 2]);
    }

    #[test]
    fn selected_ota_slot_failing_falls_back_without_writing_otadata() {
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        // seq=1 Valid selects ota_0 from otadata sector 0.
        flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(1, OtaImgState::Valid).to_bytes(),
        );
        let (mut img0, len0) = build_app_image(0x4008_1000, 0xA1);
        img0.bytes[40] ^= 0xFF;
        let (img1, len1) = build_app_image(0x4008_2000, 0xB2);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        flash.write_raw(OTA1_OFFSET, &img1.bytes[..len1]);

        let mut m = Mocks::new();
        assert_eq!(m.boot(&mut flash), Ok(0x4008_2000));
        assert_eq!(&m.ram.data[..32], &[0xB2; 32]);

        let rec0 = read_otadata_entry(&mut flash, OTADATA_OFFSET);
        assert_eq!(rec0.ota_seq, 1);
        assert_eq!(rec0.state(), OtaImgState::Valid);
        assert_eq!(flash.erases, 0);
        // Sector 1 untouched (still erased).
        let rec1 = read_otadata_entry(&mut flash, OTADATA_OFFSET + 0x1000);
        assert_eq!(rec1.ota_seq, u32::MAX);
        assert_eq!(m.wdt.last_stage, BOOT_STAGE_IMAGE_LOADED);
    }

    #[test]
    fn failing_factory_never_writes_otadata() {
        // Blank otadata: factory is tried first, fails, ota_0 boots.
        let mut flash = SparseFlash::<8>::new();
        write_factory_partitions(&mut flash);
        let (mut fac, fac_len) = build_app_image(0x4008_3000, 0xC3);
        fac.bytes[40] ^= 0xFF;
        let (img0, len0) = build_app_image(0x4008_1000, 0xA1);
        flash.write_raw(FACTORY_OFFSET, &fac.bytes[..fac_len]);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);

        let mut m = Mocks::new();
        assert_eq!(m.boot(&mut flash), Ok(0x4008_1000));
        assert_eq!(flash.writes + flash.erases, 0);
        assert!(m
            .wdt
            .stages()
            .contains(&candidate_breadcrumb(BOOT_FAIL_VERIFY, 0)));

        // otadata selects ota_0 (slot 0, same slot_index as factory): both
        // ota_0 and factory fail, and neither failure rewrites otadata.
        let mut flash = SparseFlash::<8>::new();
        write_factory_partitions(&mut flash);
        flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(1, OtaImgState::Valid).to_bytes(),
        );
        let (mut img0, len0) = build_app_image(0x4008_1000, 0xA1);
        img0.bytes[40] ^= 0xFF;
        flash.write_raw(FACTORY_OFFSET, &fac.bytes[..fac_len]);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);

        let mut m = Mocks::new();
        assert_eq!(m.boot(&mut flash), Err(BootError::NoBootableImage));
        assert_eq!(flash.writes + flash.erases, 0);
        let rec0 = read_otadata_entry(&mut flash, OTADATA_OFFSET);
        assert_eq!(rec0.state(), OtaImgState::Valid);
        assert_eq!(m.wdt.feeds_after_otadata, 2);
    }

    #[test]
    fn otadata_write_error_sets_non_fatal_flag_on_breadcrumbs() {
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        // Deferred New -> PendingVerify commit needs a write after verify/load,
        // which fails; BOOT_STAGE_OTADATA_OK precedes that commit, while
        // BOOT_STAGE_IMAGE_LOADED and BOOT_STAGE_JUMP_ENTRY carry the flag.
        flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(1, OtaImgState::New).to_bytes(),
        );
        let (img0, len0) = build_app_image(0x4008_1000, 0xA1);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        flash.fail_writes = true;

        let mut m = Mocks::new();
        assert_eq!(m.boot(&mut flash), Ok(0x4008_1000));
        assert!(m.wdt.stages().contains(&BOOT_STAGE_OTADATA_OK));
        assert_eq!(
            m.wdt.last_stage,
            BOOT_STAGE_IMAGE_LOADED | BOOT_FLAG_OTADATA_WRITE_ERROR
        );

        // The flag survives into the jump-entry breadcrumb.
        record_jump_entry_breadcrumb(&mut m.wdt);
        assert_eq!(
            m.wdt.last_stage,
            BOOT_STAGE_JUMP_ENTRY | BOOT_FLAG_OTADATA_WRITE_ERROR
        );

        // When PendingVerify -> Aborted fails during select_otadata, the flag
        // is already set on BOOT_STAGE_OTADATA_OK and all later breadcrumbs.
        let mut flash_abort = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash_abort);
        flash_abort.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(2, OtaImgState::PendingVerify).to_bytes(),
        );
        flash_abort.write_raw(
            OTADATA_OFFSET + 0x1000,
            &OtaSelectEntry::new(1, OtaImgState::Valid).to_bytes(),
        );
        flash_abort.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        flash_abort.fail_writes = true;
        let mut m_abort = Mocks::new();
        assert_eq!(m_abort.boot(&mut flash_abort), Ok(0x4008_1000));
        assert!(m_abort
            .wdt
            .stages()
            .contains(&(BOOT_STAGE_OTADATA_OK | BOOT_FLAG_OTADATA_WRITE_ERROR)));
        assert_eq!(
            m_abort.wdt.last_stage,
            BOOT_STAGE_IMAGE_LOADED | BOOT_FLAG_OTADATA_WRITE_ERROR
        );

        // Without a write error the flag stays clear.
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        let mut m = Mocks::new();
        assert_eq!(m.boot(&mut flash), Ok(0x4008_1000));
        assert_eq!(m.wdt.last_stage, BOOT_STAGE_IMAGE_LOADED);
        record_jump_entry_breadcrumb(&mut m.wdt);
        assert_eq!(m.wdt.last_stage, BOOT_STAGE_JUMP_ENTRY);
    }

    #[test]
    fn failing_selected_slot_with_broken_writes_still_falls_back_unflagged() {
        // No otadata write is attempted on a candidate failure, so even a
        // flash that rejects all writes neither blocks the fallback nor sets
        // the non-fatal write-error flag.
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(1, OtaImgState::Valid).to_bytes(),
        );
        let (mut img0, len0) = build_app_image(0x4008_1000, 0xA1);
        img0.bytes[40] ^= 0xFF;
        let (img1, len1) = build_app_image(0x4008_2000, 0xB2);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        flash.write_raw(OTA1_OFFSET, &img1.bytes[..len1]);
        flash.fail_writes = true;

        let mut m = Mocks::new();
        assert_eq!(m.boot(&mut flash), Ok(0x4008_2000));
        assert!(m.wdt.stages().contains(&BOOT_STAGE_OTADATA_OK));
        assert!(m
            .wdt
            .stages()
            .contains(&candidate_breadcrumb(BOOT_FAIL_VERIFY, 0)));
        assert_eq!(m.wdt.last_stage, BOOT_STAGE_IMAGE_LOADED);
        let rec0 = read_otadata_entry(&mut flash, OTADATA_OFFSET);
        assert_eq!(rec0.state(), OtaImgState::Valid);
    }

    #[test]
    fn otadata_write_failure_leaving_no_candidate_sets_write_error_flag() {
        // Both records PendingVerify and no factory partition: rollback
        // excludes every slot. The abort writes fail, so the failure
        // breadcrumb must carry the otadata write-error flag.
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(2, OtaImgState::PendingVerify).to_bytes(),
        );
        flash.write_raw(
            OTADATA_OFFSET + 0x1000,
            &OtaSelectEntry::new(1, OtaImgState::PendingVerify).to_bytes(),
        );
        flash.fail_writes = true;

        let mut m = Mocks::new();
        assert!(matches!(
            m.boot(&mut flash),
            Err(BootError::OtaSelect(OtaSelectError::WriteFailed(
                FlashError::EraseFailed
            )))
        ));
        assert_eq!(
            m.wdt.last_stage,
            BOOT_FAIL_OTADATA | BOOT_FLAG_OTADATA_WRITE_ERROR
        );
    }

    /// Flash that fails exactly one read inside `[fail_at, fail_at + 0x100)`.
    struct FlakyFlash<'a, const N: usize> {
        inner: &'a mut SparseFlash<N>,
        fail_at: u32,
        armed: bool,
    }

    impl<const N: usize> FlashIo for FlakyFlash<'_, N> {
        fn capacity_bytes(&self) -> u32 {
            self.inner.capacity_bytes()
        }

        fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
            let in_window = offset >= self.fail_at
                && offset.checked_sub(self.fail_at).is_some_and(|d| d < 0x100);
            if self.armed && in_window {
                self.armed = false;
                return Err(FlashError::ReadFailed);
            }
            self.inner.read(offset, buf)
        }
        fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
            self.inner.write(offset, data)
        }
        fn erase_sector(&mut self, sector: u32) -> Result<(), FlashError> {
            self.inner.erase_sector(sector)
        }
    }

    /// Regression (adversarial review): a single transient flash read error
    /// while verifying the selected image must not persist anything to
    /// otadata. Like ESP-IDF, the bootloader retries on the next boot; it
    /// never invalidates a slot itself (rollback is PendingVerify -> Aborted).
    #[test]
    fn transient_read_error_does_not_invalidate_valid_image() {
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(1, OtaImgState::Valid).to_bytes(),
        );
        let (img0, len0) = build_app_image(0x4008_1000, 0xA1);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        // ota_1 left erased (never OTA'd yet).
        {
            let mut flaky = FlakyFlash {
                inner: &mut flash,
                fail_at: OTA0_OFFSET + 0x20,
                armed: true,
            };
            let mut m = Mocks::new();
            assert_eq!(m.boot(&mut flaky), Err(BootError::NoBootableImage));
        }
        // Fault gone: a healthy flash with an intact, valid ota_0.
        let rec0 = read_otadata_entry(&mut flash, OTADATA_OFFSET);
        assert_eq!(rec0.state(), OtaImgState::Valid);
        let mut m = Mocks::new();
        assert_eq!(m.boot(&mut flash), Ok(0x4008_1000));
    }

    #[test]
    fn new_candidate_transient_verify_error_preserves_new_and_boots_on_retry() {
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        // seq=1 -> ota_0 New; seq=2 is not present; ota_1 holds a valid
        // fallback.
        flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(1, OtaImgState::New).to_bytes(),
        );
        let (img0, len0) = build_app_image(0x4008_1000, 0xA1);
        let (img1, len1) = build_app_image(0x4008_2000, 0xB2);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        flash.write_raw(OTA1_OFFSET, &img1.bytes[..len1]);

        // Boot 1: single transient flash read error during verify_app_image on
        // ota_0.
        {
            let mut flaky = FlakyFlash {
                inner: &mut flash,
                fail_at: OTA0_OFFSET + 0x20,
                armed: true,
            };
            let mut m = Mocks::new();
            assert_eq!(m.boot(&mut flaky), Ok(0x4008_2000));
            assert_eq!(&m.ram.data[..32], &[0xB2; 32]);
        }

        // ota_0 never booted, so otadata must remain New with zero
        // erases/writes.
        assert_eq!(flash.erases, 0);
        assert_eq!(flash.writes, 0);
        assert_eq!(
            read_otadata_entry(&mut flash, OTADATA_OFFSET).state(),
            OtaImgState::New
        );

        // Boot 2: fault gone -> ota_0 verifies, loads, and transitions to
        // PendingVerify.
        let mut m = Mocks::new();
        assert_eq!(m.boot(&mut flash), Ok(0x4008_1000));
        assert_eq!(&m.ram.data[..32], &[0xA1; 32]);
        assert_eq!(flash.erases, 1);
        assert_eq!(
            read_otadata_entry(&mut flash, OTADATA_OFFSET).state(),
            OtaImgState::PendingVerify
        );
    }

    #[test]
    fn new_candidate_unsupported_chip_rev_falls_back_without_committing_pending_verify() {
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(1, OtaImgState::New).to_bytes(),
        );
        // ota_0 requires silicon rev 3.00; ota_1 runs on rev 1.00.
        let (img0, len0) = build_app_image_with_min_rev(0x4008_1000, 0xA1, 300);
        let (img1, len1) = build_app_image_with_min_rev(0x4008_2000, 0xB2, 0);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        flash.write_raw(OTA1_OFFSET, &img1.bytes[..len1]);

        let mut m = Mocks::new();
        m.ram.chip_rev = Some(100);
        assert_eq!(m.boot(&mut flash), Ok(0x4008_2000));
        assert!(m
            .wdt
            .stages()
            .contains(&candidate_breadcrumb(BOOT_FAIL_LOAD_MAP, 0)));
        assert_eq!(flash.erases, 0);
        assert_eq!(flash.writes, 0);
        assert_eq!(
            read_otadata_entry(&mut flash, OTADATA_OFFSET).state(),
            OtaImgState::New
        );
    }

    #[test]
    fn new_candidate_failing_factory_fallback_never_commits_ota_pending_verify() {
        let mut flash = SparseFlash::<8>::new();
        write_factory_partitions(&mut flash);
        flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(1, OtaImgState::New).to_bytes(),
        );
        let (mut img0, len0) = build_app_image(0x4008_1000, 0xA1);
        img0.bytes[40] ^= 0xFF; // corrupt ota_0
        let (fac, fac_len) = build_app_image(0x4008_3000, 0xC3);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        flash.write_raw(FACTORY_OFFSET, &fac.bytes[..fac_len]);

        // Factory also has slot_index == 0 (with is_ota == false), so it must
        // not trigger ota_0's PendingVerify commit.
        let mut m = Mocks::new();
        assert_eq!(m.boot(&mut flash), Ok(0x4008_3000));
        assert_eq!(flash.erases, 0);
        assert_eq!(flash.writes, 0);
        assert_eq!(
            read_otadata_entry(&mut flash, OTADATA_OFFSET).state(),
            OtaImgState::New
        );
    }

    #[test]
    fn pending_verify_rollback_to_new_alt_defers_commit_until_alt_verifies() {
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        // seq=2 -> ota_1 (PendingVerify, prior unconfirmed boot);
        // seq=1 -> ota_0 (New, alternate candidate).
        flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(2, OtaImgState::PendingVerify).to_bytes(),
        );
        flash.write_raw(
            OTADATA_OFFSET + 0x1000,
            &OtaSelectEntry::new(1, OtaImgState::New).to_bytes(),
        );
        let (img0, len0) = build_app_image(0x4008_1000, 0xA1);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);

        // Boot 1: ota_0 hits a transient read failure during verification.
        {
            let mut flaky = FlakyFlash {
                inner: &mut flash,
                fail_at: OTA0_OFFSET + 0x20,
                armed: true,
            };
            let mut m = Mocks::new();
            assert_eq!(m.boot(&mut flaky), Err(BootError::NoBootableImage));
        }

        // Prior unconfirmed boot (sector 0) is Aborted, while unbooted alt
        // (sector 1) remains New.
        assert_eq!(
            read_otadata_entry(&mut flash, OTADATA_OFFSET).state(),
            OtaImgState::Aborted
        );
        assert_eq!(
            read_otadata_entry(&mut flash, OTADATA_OFFSET + 0x1000).state(),
            OtaImgState::New
        );

        // Boot 2: fault gone -> ota_0 verifies, loads, and commits
        // PendingVerify.
        let mut m = Mocks::new();
        assert_eq!(m.boot(&mut flash), Ok(0x4008_1000));
        assert_eq!(
            read_otadata_entry(&mut flash, OTADATA_OFFSET + 0x1000).state(),
            OtaImgState::PendingVerify
        );
    }

    #[test]
    fn record_jump_entry_breadcrumb_requires_valid_non_failure_tag_for_bit14() {
        // Arbitrary untagged STORE0 values with bit 14 set must not leak into
        // BOOT_STAGE_JUMP_ENTRY.
        for raw_store0 in [0x0000_4000u32, 0xDEAD_4000, 0xFFFF_FFFF] {
            let mut wdt = MockWdt::new();
            wdt.last_stage = raw_store0;
            record_jump_entry_breadcrumb(&mut wdt);
            assert_eq!(wdt.last_stage, BOOT_STAGE_JUMP_ENTRY, "{raw_store0:#x}");
        }

        // A tagged failure breadcrumb carrying bit 14 from a previous boot
        // must not leak into a jump-entry breadcrumb.
        let mut wdt = MockWdt::new();
        wdt.last_stage = BOOT_FAIL_OTADATA | BOOT_FLAG_OTADATA_WRITE_ERROR;
        record_jump_entry_breadcrumb(&mut wdt);
        assert_eq!(wdt.last_stage, BOOT_STAGE_JUMP_ENTRY);

        // A valid non-failure tagged breadcrumb carrying bit 14 preserves it.
        let mut wdt = MockWdt::new();
        wdt.last_stage = BOOT_STAGE_IMAGE_LOADED | BOOT_FLAG_OTADATA_WRITE_ERROR;
        record_jump_entry_breadcrumb(&mut wdt);
        assert_eq!(
            wdt.last_stage,
            BOOT_STAGE_JUMP_ENTRY | BOOT_FLAG_OTADATA_WRITE_ERROR
        );
    }

    #[test]
    fn fatal_reset_with_backoff_delays_500ms_before_sw_reset() {
        use core::cell::Cell;

        struct ResetOrderWdt<'a> {
            options0: u32,
            reset_triggered: &'a Cell<bool>,
        }

        impl WdtMmio for ResetOrderWdt<'_> {
            fn read_u32(&self, reg: WdtReg) -> u32 {
                if reg == WdtReg::RtcCntlOptions0 {
                    self.options0
                } else {
                    0
                }
            }

            fn write_u32(&mut self, reg: WdtReg, val: u32) {
                if reg == WdtReg::RtcCntlOptions0 {
                    self.options0 = val;
                    if (val & (1 << 31)) != 0 {
                        self.reset_triggered.set(true);
                    }
                }
            }
        }

        let reset_triggered = Cell::new(false);
        let mut wdt = ResetOrderWdt {
            options0: 0x0000_005A,
            reset_triggered: &reset_triggered,
        };
        let mut delay_calls = 0u32;
        let mut total_us = 0u32;

        fatal_reset_with_backoff(&mut wdt, |us| {
            assert!(
                !reset_triggered.get(),
                "backoff delay must complete before trigger_sw_reset"
            );
            delay_calls += 1;
            total_us += us;
        });

        assert_eq!(delay_calls, FATAL_RESET_BACKOFF_STEPS);
        assert_eq!(total_us, FATAL_RESET_BACKOFF_US);
        assert_eq!(FATAL_RESET_BACKOFF_US, 500_000);
        assert!(reset_triggered.get());
        assert_eq!(wdt.options0, 0x0000_005A | (1 << 31));

        // Verify all three fatal paths in run_xtensa_boot route through
        // fatal_reset_xtensa instead of invoking trigger_sw_reset directly.
        let prod_src = include_str!("boot.rs")
            .split("#[cfg(test)]")
            .next()
            .expect("boot.rs must have production source before #[cfg(test)]");
        let xtensa_boot = prod_src
            .split("pub fn run_xtensa_boot() -> !")
            .nth(1)
            .expect("run_xtensa_boot must exist in boot.rs");
        assert_eq!(
            xtensa_boot.matches("fatal_reset_xtensa(&mut wdt)").count(),
            3,
            "all three fatal paths in run_xtensa_boot must use fatal_reset_xtensa"
        );
        assert!(
            !xtensa_boot.contains("trigger_sw_reset("),
            "run_xtensa_boot must not bypass fatal_reset_xtensa"
        );
    }

    #[test]
    fn sparse_flash_enforces_rom_alignment_bounds_and_protected_floor() {
        let mut flash = SparseFlash::<8>::with_chip_size(0x4_0000);

        // Fixture setup must not pollute FlashIo write counters.
        write_realistic_5_entry_partitions(&mut flash);
        assert_eq!(flash.writes, 0);
        assert_eq!(flash.last_write_offset, 0);

        // Protected bootloader / partition table floor (< 0x9000 / sector < 9).
        assert_eq!(
            flash.write(PARTITION_TABLE_OFFSET, &[0xAA; 4]),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            flash.write(MIN_WRITABLE_FLASH_OFFSET - 4, &[0xAA; 4]),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            flash.erase_sector(MIN_WRITABLE_FLASH_SECTOR - 1),
            Err(FlashError::OutOfBounds)
        );

        // 4-byte alignment checks on FlashIo::write.
        assert_eq!(
            flash.write(MIN_WRITABLE_FLASH_OFFSET + 1, &[0xAA; 4]),
            Err(FlashError::UnalignedLength)
        );
        assert_eq!(
            flash.write(MIN_WRITABLE_FLASH_OFFSET, &[0xAA; 3]),
            Err(FlashError::UnalignedLength)
        );

        // Out-of-bounds and overflow checks on read, write, and erase_sector.
        let mut buf = [0u8; 4];
        assert_eq!(flash.read(0x4_0000, &mut buf), Err(FlashError::OutOfBounds));
        assert_eq!(
            flash.read(u32::MAX - 1, &mut buf),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            flash.write(0x4_0000, &[0xAA; 4]),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            flash.write(u32::MAX - 3, &[0xAA; 8]),
            Err(FlashError::OutOfBounds)
        );
        assert_eq!(
            flash.erase_sector(0x4_0000 / (FLASH_SECTOR_SIZE as u32)),
            Err(FlashError::OutOfBounds)
        );

        // Valid aligned write and erase at MIN_WRITABLE_FLASH_OFFSET succeed.
        assert_eq!(flash.write(MIN_WRITABLE_FLASH_OFFSET, &[0x55; 4]), Ok(()));
        assert_eq!(flash.erase_sector(MIN_WRITABLE_FLASH_SECTOR), Ok(()));
    }

    #[test]
    fn integrity_mismatch_aborts_boot_instead_of_in_place_fallback() {
        // Flash returns intact bytes during verify_app_image, then mutates one
        // payload byte on the subsequent load_ram_and_map_mmu read (TOCTOU).
        struct TamperOnSecondReadFlash<'a, const N: usize> {
            inner: &'a mut SparseFlash<N>,
            target_offset: u32,
            hits: usize,
        }

        impl<const N: usize> FlashIo for TamperOnSecondReadFlash<'_, N> {
            fn capacity_bytes(&self) -> u32 {
                self.inner.capacity_bytes()
            }

            fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
                self.inner.read(offset, buf)?;
                let end = offset.saturating_add(buf.len() as u32);
                if self.target_offset >= offset && self.target_offset < end {
                    self.hits += 1;
                    if self.hits >= 2 {
                        let idx = (self.target_offset - offset) as usize;
                        buf[idx] ^= 0xFF;
                    }
                }
                Ok(())
            }

            fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
                self.inner.write(offset, data)
            }

            fn erase_sector(&mut self, sector: u32) -> Result<(), FlashError> {
                self.inner.erase_sector(sector)
            }
        }

        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(1, OtaImgState::Valid).to_bytes(),
        );
        let (img0, len0) = build_app_image(0x4008_1000, 0xA1);
        let (img1, len1) = build_app_image(0x4008_2000, 0xB2);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        flash.write_raw(OTA1_OFFSET, &img1.bytes[..len1]);

        // Segment 0 is DROM (32 B at +24+8), Segment 1 is RAM (32 B at
        // +24+8+32+8 = +72).
        let mut tamper_flash = TamperOnSecondReadFlash {
            inner: &mut flash,
            target_offset: OTA0_OFFSET + 72,
            hits: 0,
        };
        let mut m = Mocks::new();
        assert_eq!(m.boot(&mut tamper_flash), Err(BootError::IntegrityFault));
        assert_eq!(
            m.wdt.last_stage,
            candidate_breadcrumb(BOOT_FAIL_LOAD_MAP, 0)
        );
    }

    #[test]
    fn active_valid_corrupt_guards_pending_verify_and_new_alternate_slots() {
        fn write_two_ota_and_factory<const N: usize>(flash: &mut SparseFlash<N>) {
            let mut raw = [0xFFu8; 160];
            let e_otadata = make_part_entry(
                PART_TYPE_DATA,
                PART_SUBTYPE_DATA_OTA,
                OTADATA_OFFSET,
                OTADATA_SIZE,
            );
            let e_ota0 =
                make_part_entry(PART_TYPE_APP, PART_SUBTYPE_OTA_MIN, OTA0_OFFSET, OTA0_SIZE);
            let e_ota1 = make_part_entry(
                PART_TYPE_APP,
                PART_SUBTYPE_OTA_MIN + 1,
                OTA1_OFFSET,
                OTA1_SIZE,
            );
            let e_factory = make_part_entry(
                PART_TYPE_APP,
                PART_SUBTYPE_FACTORY,
                FACTORY_OFFSET,
                FACTORY_SIZE,
            );
            raw[0..32].copy_from_slice(&e_otadata);
            raw[32..64].copy_from_slice(&e_ota0);
            raw[64..96].copy_from_slice(&e_ota1);
            raw[96..128].copy_from_slice(&e_factory);
            let md5 = encode_md5_entry(&raw[..128]);
            raw[128..160].copy_from_slice(&md5);
            flash.write_raw(PARTITION_TABLE_OFFSET, &raw);
        }

        // Case 1: active slot 1 is Valid (corrupt image), alternate slot 0 is
        // PendingVerify. Boot must skip PendingVerify slot 0 and boot factory.
        let mut flash = SparseFlash::<8>::new();
        write_two_ota_and_factory(&mut flash);
        flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(2, OtaImgState::Valid).to_bytes(),
        );
        flash.write_raw(
            OTADATA_OFFSET + 0x1000,
            &OtaSelectEntry::new(1, OtaImgState::PendingVerify).to_bytes(),
        );
        let (mut bad1, len1) = build_app_image(0x4008_2000, 0xB2);
        bad1.bytes[40] ^= 0xFF;
        let (good0, len0) = build_app_image(0x4008_1000, 0xA1);
        let (good_factory, len_f) = build_app_image(0x4008_3000, 0xC3);
        flash.write_raw(OTA1_OFFSET, &bad1.bytes[..len1]);
        flash.write_raw(OTA0_OFFSET, &good0.bytes[..len0]);
        flash.write_raw(FACTORY_OFFSET, &good_factory.bytes[..len_f]);

        let mut m = Mocks::new();
        assert_eq!(m.boot(&mut flash), Ok(0x4008_3000));

        // Case 2: active slot 1 is Valid (corrupt image), alternate slot 0 is
        // New. Boot falls through to slot 0 and commits New -> PendingVerify.
        let mut flash2 = SparseFlash::<8>::new();
        write_two_ota_and_factory(&mut flash2);
        flash2.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(2, OtaImgState::Valid).to_bytes(),
        );
        flash2.write_raw(
            OTADATA_OFFSET + 0x1000,
            &OtaSelectEntry::new(1, OtaImgState::New).to_bytes(),
        );
        flash2.write_raw(OTA1_OFFSET, &bad1.bytes[..len1]);
        flash2.write_raw(OTA0_OFFSET, &good0.bytes[..len0]);
        flash2.write_raw(FACTORY_OFFSET, &good_factory.bytes[..len_f]);

        let mut m2 = Mocks::new();
        assert_eq!(m2.boot(&mut flash2), Ok(0x4008_1000));
        assert_eq!(
            read_otadata_entry(&mut flash2, OTADATA_OFFSET + 0x1000).state(),
            OtaImgState::PendingVerify
        );
    }

    #[test]
    fn otadata_non_erase_write_error_sets_flag_while_read_oob_does_not() {
        struct OobOnEraseFlash<'a, const N: usize> {
            inner: &'a mut SparseFlash<N>,
        }
        impl<const N: usize> FlashIo for OobOnEraseFlash<'_, N> {
            fn capacity_bytes(&self) -> u32 {
                self.inner.capacity_bytes()
            }
            fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
                self.inner.read(offset, buf)
            }
            fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
                self.inner.write(offset, data)
            }
            fn erase_sector(&mut self, _sector: u32) -> Result<(), FlashError> {
                Err(FlashError::OutOfBounds)
            }
        }

        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(2, OtaImgState::PendingVerify).to_bytes(),
        );
        flash.write_raw(
            OTADATA_OFFSET + 0x1000,
            &OtaSelectEntry::new(1, OtaImgState::PendingVerify).to_bytes(),
        );
        let mut oob_flash = OobOnEraseFlash { inner: &mut flash };
        let mut m = Mocks::new();
        assert_eq!(
            m.boot(&mut oob_flash),
            Err(BootError::OtaSelect(OtaSelectError::WriteFailed(
                FlashError::OutOfBounds
            )))
        );
        assert_eq!(
            m.wdt.last_stage,
            BOOT_FAIL_OTADATA | BOOT_FLAG_OTADATA_WRITE_ERROR
        );
    }

    #[test]
    fn run_xtensa_boot_holds_app_cpu_and_brownout_before_pll_and_flash() {
        assert_eq!(
            BOOT_FAIL_PANIC & 0xFFFF_0000,
            BOOT_BREADCRUMB_TAG,
            "BOOT_FAIL_PANIC must carry BOOT_BREADCRUMB_TAG"
        );
        assert_ne!(BOOT_FAIL_PANIC & BOOT_BREADCRUMB_FAILURE, 0);
        assert_ne!(BOOT_FAIL_PANIC, BOOT_FAIL_NO_BOOTABLE_IMAGE);

        let prod_src = include_str!("boot.rs")
            .split("#[cfg(test)]")
            .next()
            .expect("boot.rs production source");
        let xtensa_boot = prod_src
            .split("pub fn run_xtensa_boot() -> !")
            .nth(1)
            .expect("run_xtensa_boot must exist");
        let app_reset_pos = xtensa_boot
            .find("hold_app_cpu_in_reset(&mut wdt)")
            .expect("hold_app_cpu_in_reset must run in run_xtensa_boot");
        let brownout_pos = xtensa_boot
            .find("configure_brownout_and_isolation(&mut wdt)")
            .expect("configure_brownout_and_isolation must run in run_xtensa_boot");
        let gpio_take_pos = xtensa_boot
            .find("XtensaGpioMmio::take()")
            .expect("XtensaGpioMmio::take must exist");
        let clk_take_pos = xtensa_boot
            .find("XtensaClockMmio::take()")
            .expect("XtensaClockMmio::take must exist");
        let rom_flash_pos = xtensa_boot
            .find("RomFlash::take()")
            .expect("RomFlash::take must exist");
        let bbpll_pos = xtensa_boot
            .find("configure_bbpll_240m_apb_80m(&mut clk, &mut wdt)")
            .expect("configure_bbpll_240m_apb_80m must borrow clk and wdt");
        let attach_pos = xtensa_boot
            .find("attach_flash_4mb_dio(&mut gpio, &mut clk, &mut flash, &mut cache)")
            .expect("attach_flash_4mb_dio must borrow gpio, clk, flash, and cache");
        assert!(gpio_take_pos < app_reset_pos);
        assert!(app_reset_pos < clk_take_pos);
        assert!(app_reset_pos < rom_flash_pos);
        assert!(brownout_pos < bbpll_pos);
        assert!(bbpll_pos < attach_pos);
        assert!(!xtensa_boot.contains("XtensaGpioMmio;"));
        assert!(!xtensa_boot.contains("XtensaClockMmio;"));
    }

    struct CaptureBootLog {
        buf: [u8; 512],
        len: usize,
        count: usize,
        saw_error: bool,
        saw_info: bool,
    }

    impl CaptureBootLog {
        const fn new() -> Self {
            Self {
                buf: [0u8; 512],
                len: 0,
                count: 0,
                saw_error: false,
                saw_info: false,
            }
        }

        fn as_str(&self) -> &str {
            let slice = self.buf.get(..self.len).unwrap_or(&[]);
            core::str::from_utf8(slice).unwrap_or("")
        }
    }

    impl BootLogSink for CaptureBootLog {
        fn log_boot(&mut self, level: BootLogLevel, msg: &str) {
            self.count += 1;
            match level {
                BootLogLevel::None => {}
                BootLogLevel::Error => self.saw_error = true,
                BootLogLevel::Info => self.saw_info = true,
            }
            let bytes = msg.as_bytes();
            let avail = self.buf.len().saturating_sub(self.len);
            let copy_len = bytes.len().min(avail);
            if let (Some(dst), Some(src)) = (
                self.buf.get_mut(self.len..self.len + copy_len),
                bytes.get(..copy_len),
            ) {
                dst.copy_from_slice(src);
                self.len += copy_len;
            }
            if let Some(nl) = self.buf.get_mut(self.len) {
                *nl = b'\n';
                self.len += 1;
            }
        }
    }

    #[test]
    fn active_boot_log_level_matches_cargo_features() {
        let expected = if cfg!(feature = "log-info") {
            BootLogLevel::Info
        } else if cfg!(feature = "log-error") {
            BootLogLevel::Error
        } else {
            BootLogLevel::None
        };
        assert_eq!(ACTIVE_BOOT_LOG_LEVEL, expected);
    }

    #[test]
    fn boot_log_filters_success_path_by_compile_time_level() {
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        let (img, img_len) = build_app_image(0x4008_1000, 0xA5);
        flash.write_raw(OTA0_OFFSET, &img.bytes[..img_len]);
        flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(1, OtaImgState::Valid).to_bytes(),
        );

        let mut gpio = MockGpio::new();
        let mut wdt = MockWdt::new();
        let mut clk = MockClock::new();
        let mut cache = MockCache::new();
        let mut ram = MockRamSink::new();
        let mut dport = MockDportMask::new();
        let mut log = CaptureBootLog::new();
        let mut hw = BootHw {
            gpio: &mut gpio,
            wdt: &mut wdt,
            clk: &mut clk,
            flash: &mut flash,
            cache: &mut cache,
            ram: &mut ram,
            dport: &mut dport,
        };

        let entry =
            prepare_boot_image_with_log(&mut hw, &mut log).expect("valid boot must succeed");
        assert_eq!(entry, 0x4008_1000);

        match ACTIVE_BOOT_LOG_LEVEL {
            BootLogLevel::None | BootLogLevel::Error => {
                assert_eq!(log.count, 0);
                assert!(!log.saw_info);
                assert!(!log.saw_error);
            }
            BootLogLevel::Info => {
                assert_eq!(log.count, 4);
                assert!(log.saw_info);
                assert!(!log.saw_error);
                let out = log.as_str();
                assert!(out.contains("I: boot: early hw\n"), "{out}");
                assert!(out.contains("I: boot: part ok\n"), "{out}");
                assert!(out.contains("I: boot: ota ok\n"), "{out}");
                assert!(out.contains("I: boot: img ok\n"), "{out}");
            }
        }
    }

    #[test]
    fn boot_log_filters_error_path_by_compile_time_level() {
        let mut flash = SparseFlash::<4>::new();
        let mut gpio = MockGpio::new();
        let mut wdt = MockWdt::new();
        let mut clk = MockClock::new();
        let mut cache = MockCache::new();
        let mut ram = MockRamSink::new();
        let mut dport = MockDportMask::new();
        let mut log = CaptureBootLog::new();
        let mut hw = BootHw {
            gpio: &mut gpio,
            wdt: &mut wdt,
            clk: &mut clk,
            flash: &mut flash,
            cache: &mut cache,
            ram: &mut ram,
            dport: &mut dport,
        };

        let err = prepare_boot_image_with_log(&mut hw, &mut log)
            .expect_err("empty flash must fail partition parsing");
        assert!(matches!(err, BootError::Partition(_)));

        let out = log.as_str();
        match ACTIVE_BOOT_LOG_LEVEL {
            BootLogLevel::None => {
                assert_eq!(log.count, 0);
            }
            BootLogLevel::Error => {
                assert_eq!(log.count, 1);
                assert!(!log.saw_info);
                assert!(log.saw_error);
                assert_eq!(out, "E: boot: part\n");
            }
            BootLogLevel::Info => {
                assert_eq!(log.count, 2);
                assert!(log.saw_info);
                assert!(log.saw_error);
                assert_eq!(out, "I: boot: early hw\nE: boot: part\n");
            }
        }
    }

    fn write_partitions_with_factory_and_test(
        flash: &mut SparseFlash<10>,
        include_factory: bool,
        include_test: bool,
    ) {
        let mut table = [0xFFu8; 5 * 32];
        let mut count = 0usize;

        let otadata = make_part_entry(
            PART_TYPE_DATA,
            PART_SUBTYPE_DATA_OTA,
            OTADATA_OFFSET,
            OTADATA_SIZE,
        );
        table[count * 32..(count + 1) * 32].copy_from_slice(&otadata);
        count += 1;

        if include_factory {
            let factory = make_part_entry(PART_TYPE_APP, PART_SUBTYPE_FACTORY, 0x3_0000, 0x1_0000);
            table[count * 32..(count + 1) * 32].copy_from_slice(&factory);
            count += 1;
        }

        if include_test {
            let test = make_part_entry(
                PART_TYPE_APP,
                crate::partitions::PART_SUBTYPE_TEST,
                0x4_0000,
                0x1_0000,
            );
            table[count * 32..(count + 1) * 32].copy_from_slice(&test);
            count += 1;
        }

        let ota0 = make_part_entry(PART_TYPE_APP, PART_SUBTYPE_OTA_MIN, OTA0_OFFSET, OTA0_SIZE);
        table[count * 32..(count + 1) * 32].copy_from_slice(&ota0);
        count += 1;

        let md5 = encode_md5_entry(&table[..count * 32]);
        table[count * 32..(count + 1) * 32].copy_from_slice(&md5);
        count += 1;

        flash.write_raw(PARTITION_TABLE_OFFSET, &table[..count * 32]);
    }

    #[test]
    fn strap_gpio_low_forces_factory_or_test_before_otadata() {
        let mut flash = SparseFlash::<10>::new();
        write_partitions_with_factory_and_test(&mut flash, true, true);
        let (ota0_img, ota0_len) = build_app_image(0x4008_1000, 0x11);
        let (factory_img, factory_len) = build_app_image(0x4008_2000, 0x22);
        let (test_img, test_len) = build_app_image(0x4008_3000, 0x33);
        flash.write_raw(OTA0_OFFSET, &ota0_img.bytes[..ota0_len]);
        flash.write_raw(0x3_0000, &factory_img.bytes[..factory_len]);
        flash.write_raw(0x4_0000, &test_img.bytes[..test_len]);
        flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(1, OtaImgState::New).to_bytes(),
        );

        let strap = BootStrapConfig {
            factory_gpio: Some(0),
            test_gpio: Some(2),
        };

        // Both pins high -> normal OTADATA selection picks OTA0.
        let mut gpio = MockGpio::new();
        gpio.strap_levels[0] = Some(true);
        gpio.strap_levels[2] = Some(true);
        let mut wdt = MockWdt::new();
        let mut clk = MockClock::new();
        let mut cache = MockCache::new();
        let mut ram = MockRamSink::new();
        let mut dport = MockDportMask::new();
        let mut log = CaptureBootLog::new();
        let mut hw = BootHw {
            gpio: &mut gpio,
            wdt: &mut wdt,
            clk: &mut clk,
            flash: &mut flash,
            cache: &mut cache,
            ram: &mut ram,
            dport: &mut dport,
        };
        let entry = prepare_boot_image_with_config(&mut hw, &mut log, strap)
            .expect("high straps must boot OTA0");
        assert_eq!(entry, 0x4008_1000);

        // Factory strap low -> boots Factory without committing PendingVerify.
        let writes_before_factory = flash.writes;
        let mut gpio = MockGpio::new();
        gpio.strap_levels[0] = Some(false);
        gpio.strap_levels[2] = Some(true);
        let mut wdt = MockWdt::new();
        let mut clk = MockClock::new();
        let mut cache = MockCache::new();
        let mut ram = MockRamSink::new();
        let mut dport = MockDportMask::new();
        let mut log = CaptureBootLog::new();
        let mut hw = BootHw {
            gpio: &mut gpio,
            wdt: &mut wdt,
            clk: &mut clk,
            flash: &mut flash,
            cache: &mut cache,
            ram: &mut ram,
            dport: &mut dport,
        };
        let entry = prepare_boot_image_with_config(&mut hw, &mut log, strap)
            .expect("factory strap low must boot Factory");
        assert_eq!(entry, 0x4008_2000);
        assert_eq!(flash.writes, writes_before_factory);
        if matches!(ACTIVE_BOOT_LOG_LEVEL, BootLogLevel::Info) {
            assert!(log.as_str().contains("I: boot: strap factory\n"));
        }

        // Test strap low -> boots Test partition.
        let writes_before_test = flash.writes;
        let mut gpio = MockGpio::new();
        gpio.strap_levels[0] = Some(true);
        gpio.strap_levels[2] = Some(false);
        let mut wdt = MockWdt::new();
        let mut clk = MockClock::new();
        let mut cache = MockCache::new();
        let mut ram = MockRamSink::new();
        let mut dport = MockDportMask::new();
        let mut log = CaptureBootLog::new();
        let mut hw = BootHw {
            gpio: &mut gpio,
            wdt: &mut wdt,
            clk: &mut clk,
            flash: &mut flash,
            cache: &mut cache,
            ram: &mut ram,
            dport: &mut dport,
        };
        let entry = prepare_boot_image_with_config(&mut hw, &mut log, strap)
            .expect("test strap low must boot Test");
        assert_eq!(entry, 0x4008_3000);
        assert_eq!(flash.writes, writes_before_test);
        if matches!(ACTIVE_BOOT_LOG_LEVEL, BootLogLevel::Info) {
            assert!(log.as_str().contains("I: boot: strap test\n"));
        }
    }

    #[test]
    fn strap_gpio_low_falls_back_to_otadata_when_target_slot_missing() {
        let mut flash = SparseFlash::<10>::new();
        write_partitions_with_factory_and_test(&mut flash, false, false);
        let (ota0_img, ota0_len) = build_app_image(0x4008_1000, 0x44);
        flash.write_raw(OTA0_OFFSET, &ota0_img.bytes[..ota0_len]);
        flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(1, OtaImgState::Valid).to_bytes(),
        );

        let strap = BootStrapConfig {
            factory_gpio: Some(0),
            test_gpio: Some(2),
        };
        let mut gpio = MockGpio::new();
        gpio.strap_levels[0] = Some(false);
        gpio.strap_levels[2] = Some(false);
        let mut wdt = MockWdt::new();
        let mut clk = MockClock::new();
        let mut cache = MockCache::new();
        let mut ram = MockRamSink::new();
        let mut dport = MockDportMask::new();
        let mut log = CaptureBootLog::new();
        let mut hw = BootHw {
            gpio: &mut gpio,
            wdt: &mut wdt,
            clk: &mut clk,
            flash: &mut flash,
            cache: &mut cache,
            ram: &mut ram,
            dport: &mut dport,
        };
        let entry = prepare_boot_image_with_config(&mut hw, &mut log, strap)
            .expect("missing factory and test slots must fall back to OTA0");
        assert_eq!(entry, 0x4008_1000);
    }

    struct MockBootWakeSource {
        reset_state: u32,
        entry_addr: u32,
        stored_crc: u32,
        computed_crc: u32,
    }

    impl WakeStubSource for MockBootWakeSource {
        fn read_reset_state(&self) -> u32 {
            self.reset_state
        }

        fn read_entry_addr(&self) -> u32 {
            self.entry_addr
        }

        fn read_memory_crc(&self) -> u32 {
            self.stored_crc
        }

        fn calc_rtc_fast_crc(&self) -> u32 {
            self.computed_crc
        }
    }

    #[test]
    fn select_wake_stub_entry_handles_valid_corrupt_and_cold_boot() {
        let mut log = CaptureBootLog::new();
        let cold = MockBootWakeSource {
            reset_state: 1,
            entry_addr: 0x400C_0100,
            stored_crc: 0x1234_5678,
            computed_crc: 0x1234_5678,
        };
        assert_eq!(select_wake_stub_entry(&cold, &mut log), None);
        assert_eq!(log.count, 0);

        let valid = MockBootWakeSource {
            reset_state: crate::mmu_jump::ROM_DEEPSLEEP_RESET,
            entry_addr: 0x400C_0100,
            stored_crc: 0xA5A5_5A5A,
            computed_crc: 0xA5A5_5A5A,
        };
        assert_eq!(select_wake_stub_entry(&valid, &mut log), Some(0x400C_0100));
        if matches!(ACTIVE_BOOT_LOG_LEVEL, BootLogLevel::Info) {
            assert!(log.saw_info);
            assert!(log.as_str().contains("I: boot: wake stub"));
        }

        let mut err_log = CaptureBootLog::new();
        let bad_crc = MockBootWakeSource {
            reset_state: crate::mmu_jump::ROM_DEEPSLEEP_RESET,
            entry_addr: 0x400C_0100,
            stored_crc: 0x1111_2222,
            computed_crc: 0x3333_4444,
        };
        assert_eq!(select_wake_stub_entry(&bad_crc, &mut err_log), None);
        if !matches!(ACTIVE_BOOT_LOG_LEVEL, BootLogLevel::None) {
            assert!(err_log.saw_error);
            assert!(err_log.as_str().contains("E: boot: wake stub crc"));
        }

        let mut bounds_log = CaptureBootLog::new();
        let bad_bounds = MockBootWakeSource {
            reset_state: crate::mmu_jump::ROM_DEEPSLEEP_RESET,
            entry_addr: 0x3FF8_0000,
            stored_crc: 0xA5A5_5A5A,
            computed_crc: 0xA5A5_5A5A,
        };
        assert_eq!(select_wake_stub_entry(&bad_bounds, &mut bounds_log), None);
        if !matches!(ACTIVE_BOOT_LOG_LEVEL, BootLogLevel::None) {
            assert!(bounds_log.saw_error);
            assert!(bounds_log.as_str().contains("E: boot: wake stub bounds"));
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum HookEvent {
        Before,
        After,
    }

    struct RecordingHooks {
        events: [Option<HookEvent>; 4],
        len: usize,
    }

    impl RecordingHooks {
        const fn new() -> Self {
            Self {
                events: [None; 4],
                len: 0,
            }
        }

        fn push(&mut self, ev: HookEvent) {
            if let Some(slot) = self.events.get_mut(self.len) {
                *slot = Some(ev);
                self.len += 1;
            }
        }
    }

    impl BoardInitHooks for RecordingHooks {
        fn before_init(&mut self) {
            self.push(HookEvent::Before);
        }

        fn after_init(&mut self) {
            self.push(HookEvent::After);
        }
    }

    #[test]
    fn board_init_hooks_noop_is_zero_sized_and_invocation_order_is_enforced() {
        assert_eq!(core::mem::size_of::<NoopBoardHooks>(), 0);

        let mut flash = SparseFlash::<8>::new();
        write_realistic_5_entry_partitions(&mut flash);
        let (img0, len0) = build_app_image(0x4008_1000, 0xA1);
        flash.write_raw(REALISTIC_OTA0_OFFSET, &img0.bytes[..len0]);
        flash.write_raw(
            REALISTIC_OTADATA_OFFSET,
            &OtaSelectEntry::new(1, OtaImgState::Valid).to_bytes(),
        );

        let mut gpio = MockGpio::new();
        let mut wdt = MockWdt::new();
        let mut clk = MockClock::new();
        let mut cache = MockCache::new();
        let mut ram = MockRamSink::new();
        let mut dport = MockDportMask::new();
        let mut log = CaptureBootLog::new();
        let mut hooks = RecordingHooks::new();
        let mut hw = BootHw {
            gpio: &mut gpio,
            wdt: &mut wdt,
            clk: &mut clk,
            flash: &mut flash,
            cache: &mut cache,
            ram: &mut ram,
            dport: &mut dport,
        };
        let entry =
            prepare_boot_image_with_hooks(&mut hw, &mut log, BootStrapConfig::NONE, &mut hooks)
                .expect("valid image must boot with hooks");
        assert_eq!(entry, 0x4008_1000);
        assert_eq!(hooks.len, 2);
        assert_eq!(hooks.events[0], Some(HookEvent::Before));
        assert_eq!(hooks.events[1], Some(HookEvent::After));

        // Failure before jump must run `before_init` but skip `after_init`.
        let mut empty_flash = SparseFlash::<2>::with_chip_size(0x4_0000);
        let mut gpio = MockGpio::new();
        let mut wdt = MockWdt::new();
        let mut clk = MockClock::new();
        let mut cache = MockCache::new();
        let mut ram = MockRamSink::new();
        let mut dport = MockDportMask::new();
        let mut log = CaptureBootLog::new();
        let mut fail_hooks = RecordingHooks::new();
        let mut hw = BootHw {
            gpio: &mut gpio,
            wdt: &mut wdt,
            clk: &mut clk,
            flash: &mut empty_flash,
            cache: &mut cache,
            ram: &mut ram,
            dport: &mut dport,
        };
        assert!(prepare_boot_image_with_hooks(
            &mut hw,
            &mut log,
            BootStrapConfig::NONE,
            &mut fail_hooks,
        )
        .is_err());
        assert_eq!(fail_hooks.len, 1);
        assert_eq!(fail_hooks.events[0], Some(HookEvent::Before));
    }

    #[test]
    fn flash_crypt_cnt_parity_and_next_bit_progression() {
        use crate::rom_boundary::{is_flash_encryption_enabled, next_flash_crypt_cnt_bit};
        assert!(!is_flash_encryption_enabled(0x00));
        assert!(is_flash_encryption_enabled(0x01));
        assert!(!is_flash_encryption_enabled(0x03));
        assert!(is_flash_encryption_enabled(0x07));
        assert!(is_flash_encryption_enabled(0x7F));
        assert_eq!(next_flash_crypt_cnt_bit(0x00), Some(0x01));
        assert_eq!(next_flash_crypt_cnt_bit(0x01), Some(0x02));
        assert_eq!(next_flash_crypt_cnt_bit(0x03), Some(0x04));
        assert_eq!(next_flash_crypt_cnt_bit(0x7E), Some(0x01));
        assert_eq!(next_flash_crypt_cnt_bit(0x7F), None);
    }

    #[test]
    fn first_boot_flash_encryption_migrates_in_power_loss_safe_order() {
        use crate::rom_boundary::{MockEfuse, EFUSE_FLASH_CRYPT_CONFIG_MAX};
        let mut flash = SparseFlash::<32>::new();
        // Write plaintext bootloader header at 0x1000.
        flash.write_raw(BOOTLOADER_FLASH_OFFSET, &[0xE9, 0x01, 0x02, 0x10]);
        // Write partition table (with encrypted data partition) + factory app.
        let mut enc_data_entry = [0u8; 32];
        enc_data_entry[0..2].copy_from_slice(&0x50AAu16.to_le_bytes());
        enc_data_entry[2] = crate::partitions::PART_TYPE_DATA;
        enc_data_entry[3] = 0x02; // nvs
        enc_data_entry[4..8].copy_from_slice(&0x9000u32.to_le_bytes());
        enc_data_entry[8..12].copy_from_slice(&0x1000u32.to_le_bytes());
        enc_data_entry[28..32]
            .copy_from_slice(&crate::partitions::PART_FLAG_ENCRYPTED.to_le_bytes());

        let mut app_entry = [0u8; 32];
        app_entry[0..2].copy_from_slice(&0x50AAu16.to_le_bytes());
        app_entry[2] = crate::partitions::PART_TYPE_APP;
        app_entry[3] = crate::partitions::PART_SUBTYPE_FACTORY;
        app_entry[4..8].copy_from_slice(&0x1_0000u32.to_le_bytes());
        app_entry[8..12].copy_from_slice(&0x1_0000u32.to_le_bytes());

        let mut table = [0u8; 96];
        table[0..32].copy_from_slice(&enc_data_entry);
        table[32..64].copy_from_slice(&app_entry);
        let md5_entry = crate::partitions::encode_md5_entry(&table[..64]);
        table[64..96].copy_from_slice(&md5_entry);
        flash.write_raw(PARTITION_TABLE_OFFSET, &table);
        flash.write_raw(0x9000, &[0x11, 0x22, 0x33, 0x44]);
        flash.write_raw(0x1_0000, &[0xE9, 0x01, 0x02, 0x10]);

        let mut gpio = MockGpio::new();
        let mut wdt = MockWdt::new();
        let mut clk = MockClock::new();
        let mut cache = MockCache::new();
        let mut ram = MockRamSink::new();
        let mut dport = MockDportMask::new();
        let mut efuse = MockEfuse::new();
        let mut log = CaptureBootLog::new();
        let mut hooks = RecordingHooks::new();
        let mut hw = BootHw {
            gpio: &mut gpio,
            wdt: &mut wdt,
            clk: &mut clk,
            flash: &mut flash,
            cache: &mut cache,
            ram: &mut ram,
            dport: &mut dport,
        };

        let res = prepare_boot_image_with_encryption(
            &mut hw,
            &mut efuse,
            &mut log,
            BootStrapConfig::NONE,
            BootEncryptionPolicy::EnforceFirstBoot,
            &mut hooks,
        );
        assert_eq!(res, Err(BootError::FlashEncryptionRebootRequired));
        assert_eq!(efuse.flash_crypt_config, EFUSE_FLASH_CRYPT_CONFIG_MAX);
        assert_eq!(efuse.flash_crypt_cnt, 0x01);
        assert_eq!(efuse.burn_count, 2);

        // Verify bootloader, partition table, data, and app are no longer
        // plaintext on flash.
        let mut hdr = [0u8; 4];
        flash
            .read(BOOTLOADER_FLASH_OFFSET, &mut hdr)
            .expect("read bootloader header");
        assert_ne!(hdr[0], 0xE9);
        flash
            .read(PARTITION_TABLE_OFFSET, &mut hdr)
            .expect("read partition header");
        assert_ne!(&hdr[0..2], &[0xAA, 0x50]);
        flash.read(0x9000, &mut hdr).expect("read nvs header");
        assert_ne!(hdr, [0x11, 0x22, 0x33, 0x44]);
        flash.read(0x1_0000, &mut hdr).expect("read app header");
        assert_ne!(hdr[0], 0xE9);
    }

    #[test]
    fn interrupted_flash_encryption_resume_does_not_double_encrypt() {
        use crate::rom_boundary::MockEfuse;
        let mut flash = SparseFlash::<32>::new();
        flash.write_raw(BOOTLOADER_FLASH_OFFSET, &[0xE9, 0x01, 0x02, 0x10]);
        // Simulate a partition table + factory app where the app was already
        // encrypted before a power loss (non-0xE9 first byte).
        let mut app_entry = [0u8; 32];
        app_entry[0..2].copy_from_slice(&0x50AAu16.to_le_bytes());
        app_entry[2] = crate::partitions::PART_TYPE_APP;
        app_entry[3] = crate::partitions::PART_SUBTYPE_FACTORY;
        app_entry[4..8].copy_from_slice(&0x1_0000u32.to_le_bytes());
        app_entry[8..12].copy_from_slice(&0x1_0000u32.to_le_bytes());
        let md5_entry = crate::partitions::encode_md5_entry(&app_entry);
        flash.write_raw(PARTITION_TABLE_OFFSET, &app_entry);
        flash.write_raw(PARTITION_TABLE_OFFSET + 32, &md5_entry);
        let pre_encrypted_app = [0x4C, 0x99, 0x3A, 0x7F];
        flash.write_raw(0x1_0000, &pre_encrypted_app);

        let layout =
            crate::partitions::parse_partition_table(&mut flash).expect("parse partitions");
        let mut efuse = MockEfuse::new();
        let mut wdt = MockWdt::new();
        let mut log = CaptureBootLog::new();
        let status = ensure_flash_encryption(
            &mut flash,
            &mut efuse,
            &mut wdt,
            &mut log,
            &layout,
            BootEncryptionPolicy::EnforceFirstBoot,
        )
        .expect("resume migration");
        assert_eq!(status, FlashEncryptionStatus::MigratedAndRebootRequired);
        assert_eq!(efuse.flash_crypt_cnt, 0x01);

        // Pre-encrypted app bytes must be untouched (not double-encrypted).
        let mut app_hdr = [0u8; 4];
        flash.read(0x1_0000, &mut app_hdr).expect("read app header");
        assert_eq!(app_hdr, pre_encrypted_app);
    }

    #[test]
    fn already_encrypted_boot_uses_encrypted_otadata_writes() {
        use crate::rom_boundary::MockEfuse;
        let mut flash = SparseFlash::<8>::new();
        write_realistic_5_entry_partitions(&mut flash);
        let (ota0_img, ota0_len) = build_app_image(0x4008_1234, 0x11);
        flash.write_raw(REALISTIC_OTA0_OFFSET, &ota0_img.bytes[..ota0_len]);
        let ota0_new = crate::otadata::OtaSelectEntry::new(1, crate::otadata::OtaImgState::New);
        flash.write_raw(REALISTIC_OTADATA_OFFSET, &ota0_new.to_bytes());

        let mut gpio = MockGpio::new();
        let mut wdt = MockWdt::new();
        let mut clk = MockClock::new();
        let mut cache = MockCache::new();
        let mut ram = MockRamSink::new();
        let mut dport = MockDportMask::new();
        let mut efuse = MockEfuse::new();
        efuse.flash_crypt_cnt = 0x01;
        efuse.flash_crypt_config = 0x0F;
        let mut log = CaptureBootLog::new();
        let mut hooks = RecordingHooks::new();
        let mut hw = BootHw {
            gpio: &mut gpio,
            wdt: &mut wdt,
            clk: &mut clk,
            flash: &mut flash,
            cache: &mut cache,
            ram: &mut ram,
            dport: &mut dport,
        };

        let entry = prepare_boot_image_with_encryption(
            &mut hw,
            &mut efuse,
            &mut log,
            BootStrapConfig::NONE,
            BootEncryptionPolicy::EnforceFirstBoot,
            &mut hooks,
        )
        .expect("boot with active flash encryption");
        assert_eq!(entry, 0x4008_1234);
        assert_eq!(efuse.burn_count, 0);

        // Verify PendingVerify was written encrypted (first 4 bytes != seq 1
        // LE).
        let mut raw_ota = [0u8; 32];
        flash
            .read(REALISTIC_OTADATA_OFFSET, &mut raw_ota)
            .expect("read otadata");
        assert_ne!(raw_ota[0..4], 1u32.to_le_bytes());
    }
}
