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
//! | `0xB007_8n0A` | [`BOOT_FAIL_ROLLBACK_ARM`]       | Candidate `n` failed
//! rollback arming         |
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
use crate::clock_spi_psram::attach_flash_4mb_dio;
use crate::config::BootCompileConfig;
use crate::gpio16::init_gpio16_psram_cs;
use crate::gpio16::GpioMmio;
use crate::image_verify::verify_app_image_with_mode;
use crate::image_verify::ImageLoadMode;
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
use crate::mmu_jump::{jump_to_entry, jump_to_wake_stub, XtensaWakeStubSource};
use crate::otadata::commit_pending_verify;
use crate::otadata::commit_pending_verify_with_encryption;
use crate::otadata::select_otadata;
use crate::otadata::select_otadata_with_encryption;
use crate::otadata::BootCandidate;
use crate::otadata::OtaSelectError;
use crate::otadata::OtaSelection;
use crate::partitions::parse_partition_table_with_opts;
use crate::partitions::verify_partition_table_v2_signature_at;
use crate::partitions::PartitionError;
use crate::partitions::PartitionLayout;
use crate::partitions::PartitionParseOpts;
use crate::partitions::PartitionSpan;
use crate::partitions::PARTITION_TABLE_OFFSET;
use crate::rom_boundary::is_flash_encryption_enabled;
use crate::rom_boundary::rom_ets_delay_us;
use crate::rom_boundary::CacheControl;
use crate::rom_boundary::EfuseControl;
use crate::rom_boundary::FlashDecryptState;
use crate::rom_boundary::FlashIo;
use crate::rom_boundary::NoopEfuse;
use crate::rom_boundary::SecureBootMode;
use crate::rom_boundary::BOOTLOADER_FLASH_OFFSET;
// DEVIATION R8-8: Bare-metal Mask ROM wrappers are target-arch gated. Approved
// by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
use crate::rom_boundary::RomFlash;
use crate::rtc_retain::can_skip_validate_for_deep_sleep;
use crate::rtc_retain::update_rtc_retain_on_boot;
use crate::rtc_retain::NoopRtcRetain;
use crate::rtc_retain::RtcRetainIo;
use crate::rtc_retain::RESET_REASON_POWERON;
// DEVIATION R8-8: Bare-metal Target HAL aliases are target-arch gated.
// Approved by Jose Molina on 2026-12-13.
use crate::secure_boot::enforce_anti_rollback;
use crate::secure_boot::read_app_secure_version;
use crate::secure_boot::verify_image_secure_boot;
use crate::secure_boot::EcdsaP256Verifier;
use crate::secure_boot::RejectEcdsaP256;
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
use crate::soc::{
    TargetCache, TargetCacheMask, TargetClockMmio, TargetEfuse, TargetGpioMmio, TargetRamSink,
    TargetWdtMmio,
};
// DEVIATION R8-8: Bare-metal hardware RSA driver is target-arch and SBv2 gated.
// Approved by Jose Molina on 2026-12-13.
#[cfg(all(
    any(target_arch = "xtensa", target_arch = "riscv32"),
    feature = "profile-secboot-v2"
))]
use crate::secure_boot::RomRsa;
use crate::secure_boot::RsaModExp;
use crate::secure_boot::SecureBootImageParams;
use crate::secure_boot::SoftwareRsa;
use crate::secure_boot::ECDSA_P256_PUBKEY_BYTES;
use crate::wdt::record_boot_stage;
use crate::wdt::rtc_wdt_feed;
use crate::wdt::trigger_sw_reset;
use crate::wdt::WdtMmio;
use crate::wdt::WdtReg;
use crate::wdt::{
    configure_all_watchdogs_and_glitch, configure_vddsdio_boost, configure_watchdogs_and_isolation,
    RTC_SLOW_CLK_RC_HZ,
};
// DEVIATION R8-8: Bare-metal WDT/brownout MMIO helpers are target-arch gated.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
use crate::wdt::{configure_brownout_and_isolation, hold_app_cpu_in_reset};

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

/// Per-candidate failure: `New -> PendingVerify` rollback arm could not be
/// persisted (index in bits `12:8`).
pub const BOOT_FAIL_ROLLBACK_ARM: u32 = BOOT_BREADCRUMB_TAG | BOOT_BREADCRUMB_FAILURE | 0x0A;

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

pub use crate::console::{BootLogLevel, ACTIVE_BOOT_LOG_LEVEL};

/// Sink for compile-time gated UART0 boot-status messages.
pub trait BootLogSink {
    /// Emits a boot-status message line at the given `level`.
    fn log_boot(&mut self, level: BootLogLevel, msg: &str);

    /// Emits a NUL-terminated static boot-status line without stack copying on
    /// bare-metal targets.
    fn log_boot_cstr(&mut self, level: BootLogLevel, msg_nul: &'static [u8]) {
        let raw = match msg_nul.split_last() {
            Some((&0, prefix)) => prefix,
            _ => msg_nul,
        };
        if let Ok(text) = core::str::from_utf8(raw) {
            self.log_boot(level, text);
        }
    }
}

/// Zero-overhead no-op boot log sink for disabled logging or host calls.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopBootLog;

impl BootLogSink for NoopBootLog {
    #[inline]
    fn log_boot(&mut self, _level: BootLogLevel, _msg: &str) {}

    #[inline]
    fn log_boot_cstr(&mut self, _level: BootLogLevel, _msg_nul: &'static [u8]) {}
}

#[inline]
pub(crate) fn emit_boot_log<L: BootLogSink>(log: &mut L, level: BootLogLevel, msg: &str) {
    if crate::console::should_emit_log(ACTIVE_BOOT_LOG_LEVEL, level) {
        log.log_boot(level, msg);
    }
}

#[inline]
pub(crate) fn emit_boot_log_cstr<L: BootLogSink>(
    log: &mut L,
    level: BootLogLevel,
    msg_nul: &'static [u8],
) {
    if crate::console::should_emit_log(ACTIVE_BOOT_LOG_LEVEL, level) {
        log.log_boot_cstr(level, msg_nul);
    }
}

// DEVIATION R8-8: Mask ROM ets_printf FFI is target-arch and log-feature gated.
// Approved by Jose Molina on 2026-12-13.
#[cfg(all(
    any(target_arch = "xtensa", target_arch = "riscv32"),
    feature = "log-error"
))]
// JUSTIFICATION: Mask ROM UART0 formatted print emits boot status lines when
// any log feature (`log-error`..=`log-verbose`) is enabled.
// SAFETY: Matches ESP32-family Mask ROM `int ets_printf(const char *fmt, ...)`
// symbol provided by `linkall.x`.
extern "C" {
    fn ets_printf(fmt: *const core::ffi::c_char, ...) -> i32;
}

// DEVIATION R8-8: Bare-metal ROM boot log sink is target-arch gated. Approved
// by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
struct RomBootLog;

// DEVIATION R8-8: Bare-metal ROM boot log helper is target-arch and feature
// gated. Approved by Jose Molina on 2026-12-13.
#[cfg(all(
    any(target_arch = "xtensa", target_arch = "riscv32"),
    feature = "log-error"
))]
impl RomBootLog {
    #[inline(never)]
    fn emit_usb_jtag_line(raw: &[u8]) {
        if crate::console::USB_JTAG_CONSOLE_ENABLED {
            let mut usb = crate::console::TargetConsoleMmio;
            let _ = crate::console::emit_console_bytes(&mut usb, raw);
            let _ = crate::console::emit_console_bytes(&mut usb, b"\n");
        }
    }
}

// DEVIATION R8-8: Bare-metal ROM boot log sink is target-arch gated. Approved
// by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
impl BootLogSink for RomBootLog {
    #[inline(never)]
    fn log_boot_cstr(&mut self, _level: BootLogLevel, msg_nul: &'static [u8]) {
        // DEVIATION R8-8: UART/USB logging is compile-time feature gated.
        // Approved by Jose Molina on 2026-12-13.
        #[cfg(feature = "log-error")]
        {
            const FMT: &[u8] = b"%s\n\0";
            let Some((&0, raw)) = msg_nul.split_last() else {
                return;
            };
            // JUSTIFICATION: Emit compile-time gated NUL-terminated static boot
            // status line over UART0 via Mask ROM `ets_printf` without stack
            // copies.
            // SAFETY: `FMT` and `msg_nul` are verified NUL-terminated static
            // byte slices.
            // DEVIATION R9-1: Calling Mask ROM ets_printf requires unsafe FFI.
            // Approved by Jose Molina on 2026-12-13.
            unsafe {
                let _ = ets_printf(
                    FMT.as_ptr().cast::<core::ffi::c_char>(),
                    msg_nul.as_ptr().cast::<core::ffi::c_char>(),
                );
            }
            if crate::console::USB_JTAG_CONSOLE_ENABLED {
                Self::emit_usb_jtag_line(raw);
            }
        }
        // DEVIATION R8-8: Silent no-op fallback when log features are disabled.
        // Approved by Jose Molina on 2026-12-13.
        #[cfg(not(feature = "log-error"))]
        {
            let _ = msg_nul;
        }
    }

    #[inline(never)]
    fn log_boot(&mut self, _level: BootLogLevel, msg: &str) {
        // DEVIATION R8-8: UART/USB logging is compile-time feature gated.
        // Approved by Jose Molina on 2026-12-13.
        #[cfg(feature = "log-error")]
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
            // Approved by Jose Molina on 2026-12-13.
            unsafe {
                let _ = ets_printf(
                    FMT.as_ptr().cast::<core::ffi::c_char>(),
                    buf.as_ptr().cast::<core::ffi::c_char>(),
                );
            }
            if crate::console::USB_JTAG_CONSOLE_ENABLED {
                Self::emit_usb_jtag_line(src);
            }
        }
        // DEVIATION R8-8: Silent no-op fallback when log features are disabled.
        // Approved by Jose Molina on 2026-12-13.
        #[cfg(not(feature = "log-error"))]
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
    cfg: &BootCompileConfig,
) -> Option<(PartitionSpan, &'static str)> {
    if strap.test_gpio.is_none() && strap.factory_gpio.is_none() {
        return None;
    }
    let override_cfg = crate::strap::StrapOverrideConfig {
        factory_gpio: strap.factory_gpio,
        factory_level: cfg.factory_level,
        test_gpio: strap.test_gpio,
        test_level: cfg.test_level,
    };
    crate::strap::sample_strap_override_with_levels(gpio, layout, override_cfg)
}

/// Bootloader and partition-table flash offsets for first-boot flash
/// encryption checks and journaled migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlashEncRegionOffsets {
    /// Second-stage bootloader SPI flash byte offset (`0x0000`, `0x1000`, or
    /// `0x2000`).
    pub boot_offset: u32,
    /// Partition table SPI flash byte offset (`0x8000` default; first-boot
    /// migration requires at least `boot_offset + BOOTLOADER_REGION_SIZE + 0x2000`
    /// so two `4 KiB` journal sectors fit below `part_offset`).
    pub part_offset: u32,
}

impl FlashEncRegionOffsets {
    /// Default ESP32 flash offsets (`boot = 0x1000`, `part = 0x8000`).
    pub const DEFAULT_ESP32: Self = Self {
        boot_offset: BOOTLOADER_FLASH_OFFSET,
        part_offset: PARTITION_TABLE_OFFSET,
    };
}

/// Ensures flash encryption is active according to `policy` at custom
/// bootloader and partition-table `offsets`.
///
/// First-boot migration requires two reserved `4 KiB` journal sectors directly
/// below `offsets.part_offset` and delegates to
/// [`crate::flash_enc::migrate_flash_encryption_idempotent_for_soc`] so every
/// sector feeds the watchdog and stages plaintext through the crash-resumable
/// backup and journal sectors. Non-journaled in-place first-boot migration is
/// disallowed and fails closed.
///
/// # Errors
/// Returns [`BootError::FlashEncryptionFailed`] if `offsets.part_offset` does
/// not leave two reserved journal sectors below the partition table, or if
/// eFuse or flash encryption operations fail.
pub fn ensure_flash_encryption_at<F: FlashIo, E: EfuseControl, W: WdtMmio, L: BootLogSink>(
    flash: &mut F,
    efuse: &mut E,
    wdt: &mut W,
    log: &mut L,
    layout: &PartitionLayout,
    offsets: FlashEncRegionOffsets,
    policy: BootEncryptionPolicy,
) -> Result<FlashEncryptionStatus, BootError> {
    let cnt = efuse.read_flash_crypt_cnt();
    if is_flash_encryption_enabled(cnt) {
        emit_boot_log_cstr(log, BootLogLevel::Info, b"I: boot: flash enc on\0");
        return Ok(FlashEncryptionStatus::AlreadyEncrypted);
    }
    if matches!(policy, BootEncryptionPolicy::Disabled) {
        return Ok(FlashEncryptionStatus::Disabled);
    }
    let min_part_offset = crate::flash_enc::min_journal_part_offset(offsets.boot_offset);
    crate::soc::ensure(
        offsets.part_offset >= min_part_offset,
        BootError::FlashEncryptionFailed,
    )?;
    let mode = match crate::config::ACTIVE_BOOT_CONFIG.enc_release_mode {
        crate::config::FlashEncReleaseMode::Disabled => {
            crate::config::FlashEncReleaseMode::Development
        }
        configured => configured,
    };
    let params = crate::flash_enc::FlashEncMigrationParams {
        boot_offset: offsets.boot_offset,
        part_offset: offsets.part_offset,
        mode,
    };
    crate::flash_enc::migrate_flash_encryption_idempotent_for_soc(
        flash, efuse, wdt, log, layout, params,
    )
}

/// Ensures flash encryption is active according to `policy` at the default
/// ESP32 offsets (`boot = 0x1000`, `part = 0x8000`).
///
/// Because `0x8000` leaves no room for two reserved `4 KiB` journal sectors
/// below the partition table, first-boot migration while `FLASH_CRYPT_CNT` is
/// even fails closed with [`BootError::FlashEncryptionFailed`]. Callers
/// performing first-boot migration must place the partition table at or above
/// `boot_offset + BOOTLOADER_REGION_SIZE + 0x2000` and use
/// [`ensure_flash_encryption_at`] or
/// [`crate::flash_enc::migrate_flash_encryption_idempotent_for_soc`].
///
/// # Errors
/// Returns [`BootError::FlashEncryptionFailed`] if non-journaled first-boot
/// migration is requested, or if eFuse or flash encryption operations fail.
pub fn ensure_flash_encryption<F: FlashIo, E: EfuseControl, W: WdtMmio, L: BootLogSink>(
    flash: &mut F,
    efuse: &mut E,
    wdt: &mut W,
    log: &mut L,
    layout: &PartitionLayout,
    policy: BootEncryptionPolicy,
) -> Result<FlashEncryptionStatus, BootError> {
    ensure_flash_encryption_at(
        flash,
        efuse,
        wdt,
        log,
        layout,
        FlashEncRegionOffsets::DEFAULT_ESP32,
        policy,
    )
}

struct BootWakeCtx<'a, RT> {
    rtc: &'a mut RT,
    reset_reason: u32,
    skip_policy: crate::config::SkipValidatePolicy,
}

struct CandidateExecState<'a> {
    sec_mode: SecureBootMode,
    sel_for_commit: Option<&'a OtaSelection>,
    flags: u32,
    encrypted: bool,
}

#[derive(Clone, Copy)]
struct EarlyHwClocks {
    xtal_mhz: u32,
    apb_mhz: u32,
    slow_clk_hz: u32,
}

struct BootPlanOpts {
    strap: BootStrapConfig,
    enc_policy: BootEncryptionPolicy,
    part_opts: PartitionParseOpts,
    clocks: EarlyHwClocks,
}

impl EarlyHwClocks {
    const DEFAULT_ESP32: Self = Self {
        xtal_mhz: 40,
        apb_mhz: 80,
        slow_clk_hz: RTC_SLOW_CLK_RC_HZ,
    };
}

fn verify_candidate_signature<F, E, RSA, V, const PROFILE_MASK: u8>(
    flash: &mut F,
    sec: &mut BootSecurityCtx<'_, E, RSA, V>,
    cand: &BootCandidate,
    verified: &crate::image_verify::VerifiedImage,
    state: &CandidateExecState<'_>,
) -> Result<(), u32>
where
    F: FlashIo,
    E: EfuseControl,
    RSA: RsaModExp,
    V: EcdsaP256Verifier,
{
    if target_secboot_v2_enabled() && (PROFILE_MASK & PROFILE_SECBOOT_V2_BIT) != 0 {
        let params = SecureBootImageParams {
            mode: state.sec_mode,
            v1_pubkey: sec.config.v1_pubkey.as_ref(),
            part_offset: cand.span.offset,
            image_end_offset: verified.image_end_offset(),
            image_sha256: verified.image_sha256(),
        };
        return verify_image_secure_boot(flash, sec.efuse, sec.rsa, sec.ecdsa, &params)
            .map_err(|_| BOOT_FAIL_SECURE_BOOT);
    }
    if target_secboot_v1_enabled() && (PROFILE_MASK & PROFILE_SECBOOT_V1_BIT) != 0 {
        return match state.sec_mode {
            SecureBootMode::Disabled => Ok(()),
            SecureBootMode::V1 => {
                let esp32_v1 =
                    matches!(crate::soc::ACTIVE_SOC.family, crate::soc::SocFamily::Esp32)
                        && V::IS_SUPPORTED;
                crate::soc::ensure(esp32_v1, BOOT_FAIL_SECURE_BOOT)?;
                let pubkey = sec.config.v1_pubkey.as_ref().ok_or(BOOT_FAIL_SECURE_BOOT)?;
                let sig_offset =
                    crate::secure_boot::align_to_sig_sector(verified.image_end_offset())
                        .ok_or(BOOT_FAIL_SECURE_BOOT)?;
                crate::secure_boot::verify_v1_signature(
                    flash,
                    sec.ecdsa,
                    sig_offset,
                    pubkey,
                    verified.image_sha256(),
                )
                .map_err(|_| BOOT_FAIL_SECURE_BOOT)
            }
            SecureBootMode::V2 => Err(BOOT_FAIL_SECURE_BOOT),
        };
    }
    Ok(())
}

#[inline(never)]
fn verify_candidate_security<F, E, RSA, V, const PROFILE_MASK: u8>(
    flash: &mut F,
    sec: &mut BootSecurityCtx<'_, E, RSA, V>,
    cand: &BootCandidate,
    verified: &crate::image_verify::VerifiedImage,
    state: &CandidateExecState<'_>,
) -> Result<(), u32>
where
    F: FlashIo,
    E: EfuseControl,
    RSA: RsaModExp,
    V: EcdsaP256Verifier,
{
    if !target_secboot_enabled() || !sec.config.enabled {
        return Ok(());
    }
    verify_candidate_signature::<_, _, _, _, PROFILE_MASK>(flash, sec, cand, verified, state)?;
    let app_len = verified
        .image_end_offset()
        .saturating_sub(cand.span.offset)
        .min(cand.span.size);
    let app_ver = read_app_secure_version(flash, cand.span.offset, app_len)
        .map_err(|_| BOOT_FAIL_SECURE_BOOT)?
        .ok_or(BOOT_FAIL_SECURE_BOOT)?;
    let is_pending = state
        .sel_for_commit
        .and_then(|sel| sel.pending_verify_for(cand))
        .is_some();
    let burn = sec.config.burn_secure_version && !is_pending;
    enforce_anti_rollback(sec.efuse, app_ver, burn).map_err(|_| BOOT_FAIL_SECURE_BOOT)?;
    Ok(())
}

#[derive(Clone, Copy)]
struct UnarmedCandidate {
    entry_addr: u32,
    image_sha256: [u8; 32],
}

enum CandidateStep {
    Boot(u32),
    Next(u32),
    UnarmedNew(UnarmedCandidate),
}

#[inline(never)]
fn load_and_commit_candidate<G, W, K, F, C, R, D, L, const PROFILE_MASK: u8>(
    hw: &mut BootHw<'_, G, W, K, F, C, R, D>,
    log: &mut L,
    cand: &BootCandidate,
    verified: &crate::image_verify::VerifiedImage,
    state: &mut CandidateExecState<'_>,
    index: usize,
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
            if let Some(commit) = state
                .sel_for_commit
                .and_then(|sel| sel.pending_verify_for(cand))
            {
                let commit_res =
                    if target_flash_enc_enabled() && (PROFILE_MASK & PROFILE_FLASH_ENC_BIT) != 0 {
                        commit_pending_verify_with_encryption(hw.flash, &commit, state.encrypted)
                    } else {
                        commit_pending_verify(hw.flash, &commit)
                    };
                if commit_res.is_err() {
                    state.flags |= BOOT_FLAG_OTADATA_WRITE_ERROR;
                    emit_boot_log_cstr(log, BootLogLevel::Warn, b"W: boot: ota commit\0");
                    return Ok(CandidateStep::UnarmedNew(UnarmedCandidate {
                        entry_addr: verified.entry_addr(),
                        image_sha256: *verified.image_sha256(),
                    }));
                }
            }
            record_boot_stage(hw.wdt, BOOT_STAGE_IMAGE_LOADED | state.flags);
            emit_boot_log_cstr(log, BootLogLevel::Info, b"I: boot: img ok\0");
            Ok(CandidateStep::Boot(verified.entry_addr()))
        }
        Err(BootJumpError::IntegrityMismatch) => {
            record_boot_stage(
                hw.wdt,
                candidate_breadcrumb(BOOT_FAIL_LOAD_MAP, index) | state.flags,
            );
            emit_boot_log_cstr(log, BootLogLevel::Error, b"E: boot: load\0");
            Err(BootError::IntegrityFault)
        }
        Err(_) => {
            emit_boot_log_cstr(log, BootLogLevel::Error, b"E: boot: load\0");
            Ok(CandidateStep::Next(BOOT_FAIL_LOAD_MAP))
        }
    }
}

const PROFILE_FLASH_ENC_BIT: u8 = 1 << 0;
const PROFILE_SECBOOT_V1_BIT: u8 = 1 << 1;
const PROFILE_SECBOOT_V2_BIT: u8 = 1 << 2;
const PROFILE_FACTORY_RESET_BIT: u8 = 1 << 3;
const PROFILE_FAST_DEEPSLEEP_BIT: u8 = 1 << 4;
const ALL_PROFILES_COMPILED: u8 =
    PROFILE_FLASH_ENC_BIT | PROFILE_SECBOOT_V1_BIT | PROFILE_SECBOOT_V2_BIT;

const fn is_bare_metal_target() -> bool {
    // DEVIATION R8-8: Bare-metal profile gating preserves full host test coverage.
    // Approved by Jose Molina on 2026-12-13.
    cfg!(any(target_arch = "xtensa", target_arch = "riscv32"))
}

const fn target_fast_deepsleep_enabled() -> bool {
    // DEVIATION R8-8: Opt-in deep-sleep fast-wake profile gating for IRAM budget.
    // Approved by Jose Molina on 2026-12-13.
    !is_bare_metal_target() || cfg!(feature = "profile-fast-deepsleep")
}

const fn target_factory_reset_enabled() -> bool {
    // DEVIATION R8-8: Opt-in factory-reset/strap profile gating for IRAM budget.
    // Approved by Jose Molina on 2026-12-13.
    !is_bare_metal_target() || cfg!(feature = "profile-factory-reset")
}

const fn target_flash_enc_enabled() -> bool {
    // DEVIATION R8-8: Opt-in flash-enc migration profile gating for IRAM budget.
    // Approved by Jose Molina on 2026-12-13.
    !is_bare_metal_target() || cfg!(feature = "profile-flash-enc")
}

const fn target_secboot_v1_enabled() -> bool {
    // DEVIATION R8-8: Opt-in Secure Boot v1 profile gating for IRAM budget.
    // Approved by Jose Molina on 2026-12-13.
    !is_bare_metal_target() || cfg!(feature = "profile-secboot-v1")
}

const fn target_secboot_v2_enabled() -> bool {
    // DEVIATION R8-8: Opt-in Secure Boot v2 profile gating for IRAM budget.
    // Approved by Jose Molina on 2026-12-13.
    !is_bare_metal_target() || cfg!(feature = "profile-secboot-v2")
}

const fn target_secboot_enabled() -> bool {
    target_secboot_v1_enabled() || target_secboot_v2_enabled()
}

// DEVIATION R8-8: Bare-metal RNG requirement helper is target-arch gated.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
const fn target_rng_needed() -> bool {
    // DEVIATION R8-8: Gate hardware RNG enablement to crypto profiles on target.
    // Approved by Jose Molina on 2026-12-13.
    cfg!(any(
        feature = "profile-flash-enc",
        feature = "profile-secboot-v1",
        feature = "profile-secboot-v2"
    ))
}

// DEVIATION R8-8: Bare-metal custom UART routing check is target-arch gated.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
const fn custom_uart_configured() -> bool {
    let cfg = &crate::config::ACTIVE_BOOT_CONFIG;
    cfg.uart_num != 0
        || cfg.uart_tx_gpio.is_some()
        || cfg.uart_rx_gpio.is_some()
        || cfg.uart_baud != 115_200
}

const fn compiled_profile_mask() -> u8 {
    let mut mask = 0u8;
    // DEVIATION R8-8: Compile-time profile mask for IRAM slimming.
    // Approved by Jose Molina on 2026-12-13.
    if cfg!(feature = "profile-flash-enc") {
        mask |= PROFILE_FLASH_ENC_BIT;
    }
    // DEVIATION R8-8: Compile-time profile mask for IRAM slimming.
    // Approved by Jose Molina on 2026-12-13.
    if cfg!(feature = "profile-secboot-v1") {
        mask |= PROFILE_SECBOOT_V1_BIT;
    }
    // DEVIATION R8-8: Compile-time profile mask for IRAM slimming.
    // Approved by Jose Molina on 2026-12-13.
    if cfg!(feature = "profile-secboot-v2") {
        mask |= PROFILE_SECBOOT_V2_BIT;
    }
    // DEVIATION R8-8: Compile-time profile mask for IRAM slimming.
    // Approved by Jose Molina on 2026-12-13.
    if cfg!(feature = "profile-factory-reset") {
        mask |= PROFILE_FACTORY_RESET_BIT;
    }
    // DEVIATION R8-8: Compile-time profile mask for IRAM slimming.
    // Approved by Jose Molina on 2026-12-13.
    if cfg!(feature = "profile-fast-deepsleep") {
        mask |= PROFILE_FAST_DEEPSLEEP_BIT;
    }
    mask
}

/// Fails closed when hardware eFuses enable Flash Encryption or Secure Boot
/// without the matching compile-time `profile-*` feature.
///
/// # Errors
/// Returns [`BootError::FlashEncryptionFailed`] or [`BootError::SecureBootFailed`].
pub fn check_efuse_profile_compatibility<E: EfuseControl>(
    efuse: &mut E,
    cfg: &BootCompileConfig,
) -> Result<(), BootError> {
    let mask = compiled_profile_mask();
    let flash_enc_active = is_flash_encryption_enabled(efuse.read_flash_crypt_cnt());
    let sec_mode = efuse.read_secure_boot_mode();
    let flash_enc_ok = !flash_enc_active || (mask & PROFILE_FLASH_ENC_BIT) != 0;
    crate::soc::ensure(flash_enc_ok, BootError::FlashEncryptionFailed)?;
    let sec_ok = match sec_mode {
        SecureBootMode::Disabled => true,
        SecureBootMode::V1 => (mask & PROFILE_SECBOOT_V1_BIT) != 0,
        SecureBootMode::V2 => (mask & PROFILE_SECBOOT_V2_BIT) != 0,
    };
    crate::soc::ensure(sec_ok, BootError::SecureBootFailed)?;
    let _ = cfg;
    Ok(())
}

fn should_fast_wake_candidate<RT: RtcRetainIo>(
    wake: &BootWakeCtx<'_, RT>,
    sec_cfg: &BootSecureConfig,
    part_offset: u32,
) -> bool {
    if target_secboot_enabled() && sec_cfg.enabled {
        return false;
    }
    let policy = if is_bare_metal_target() {
        crate::config::ACTIVE_BOOT_CONFIG.skip_validate
    } else {
        wake.skip_policy
    };
    match policy {
        crate::config::SkipValidatePolicy::Never => false,
        crate::config::SkipValidatePolicy::Always => true,
        crate::config::SkipValidatePolicy::DeepSleep => {
            can_skip_validate_for_deep_sleep(wake.rtc, wake.reset_reason, part_offset) == Ok(true)
        }
        crate::config::SkipValidatePolicy::PowerOn => wake.reset_reason == RESET_REASON_POWERON,
    }
}

#[inline(never)]
fn verify_candidate_image<F, L, RT, const PROFILE_MASK: u8>(
    flash: &mut F,
    log: &mut L,
    wake: &BootWakeCtx<'_, RT>,
    sec_cfg: &BootSecureConfig,
    cand: &BootCandidate,
) -> Result<crate::image_verify::VerifiedImage, ()>
where
    F: FlashIo,
    L: BootLogSink,
    RT: RtcRetainIo,
{
    let fast_wake = target_fast_deepsleep_enabled()
        && (PROFILE_MASK & PROFILE_FAST_DEEPSLEEP_BIT) != 0
        && should_fast_wake_candidate(wake, sec_cfg, cand.span.offset);
    let mode = if fast_wake {
        emit_boot_log_cstr(log, BootLogLevel::Debug, b"D: boot: fast wake\0");
        ImageLoadMode::SkipHashVerify
    } else {
        ImageLoadMode::FullVerify
    };
    verify_app_image_with_mode(flash, cand.span, mode).map_err(|_| ())
}

fn try_boot_single_candidate<G, W, K, F, C, R, D, E, L, RSA, V, RT, const PROFILE_MASK: u8>(
    hw: &mut BootHw<'_, G, W, K, F, C, R, D>,
    sec: &mut BootSecurityCtx<'_, E, RSA, V>,
    log: &mut L,
    wake: &mut BootWakeCtx<'_, RT>,
    cand: &BootCandidate,
    state: &mut CandidateExecState<'_>,
    index: usize,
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
    RT: RtcRetainIo,
{
    rtc_wdt_feed(hw.wdt);
    emit_boot_log_cstr(log, BootLogLevel::Verbose, b"V: boot: try cand\0");
    let Ok(verified) =
        verify_candidate_image::<_, _, _, PROFILE_MASK>(hw.flash, log, wake, &sec.config, cand)
    else {
        emit_boot_log_cstr(log, BootLogLevel::Error, b"E: boot: verify\0");
        return Ok(CandidateStep::Next(BOOT_FAIL_VERIFY));
    };
    if target_secboot_enabled()
        && (PROFILE_MASK & (PROFILE_SECBOOT_V1_BIT | PROFILE_SECBOOT_V2_BIT)) != 0
        && verify_candidate_security::<_, _, _, _, PROFILE_MASK>(
            hw.flash, sec, cand, &verified, state,
        )
        .is_err()
    {
        emit_boot_log_cstr(log, BootLogLevel::Error, b"E: boot: sec\0");
        return Ok(CandidateStep::Next(BOOT_FAIL_SECURE_BOOT));
    }
    let step = load_and_commit_candidate::<_, _, _, _, _, _, _, _, PROFILE_MASK>(
        hw, log, cand, &verified, state, index,
    )?;
    if target_fast_deepsleep_enabled()
        && (PROFILE_MASK & PROFILE_FAST_DEEPSLEEP_BIT) != 0
        && matches!(step, CandidateStep::Boot(_))
        && wake.rtc.has_storage()
    {
        let policy = if is_bare_metal_target() {
            crate::config::ACTIVE_BOOT_CONFIG.skip_validate
        } else {
            wake.skip_policy
        };
        let _ = update_rtc_retain_on_boot(wake.rtc, wake.reset_reason, cand.span, policy);
    }
    Ok(step)
}

#[derive(Clone, Copy)]
enum UnarmedReloadMode {
    AlreadyLoaded,
    ReloadFromFlash,
}

#[derive(Clone, Copy)]
struct UnarmedSlot<'a> {
    cand: &'a BootCandidate,
    index: usize,
    first_pass: UnarmedCandidate,
    reload: UnarmedReloadMode,
}

impl<'a> UnarmedSlot<'a> {
    const fn new(cand: &'a BootCandidate, index: usize, first_pass: UnarmedCandidate) -> Self {
        Self {
            cand,
            index,
            first_pass,
            reload: UnarmedReloadMode::AlreadyLoaded,
        }
    }
}

fn resolve_sec_mode<E: EfuseControl, const PROFILE_MASK: u8>(
    efuse: &mut E,
    sec_cfg: &BootSecureConfig,
) -> SecureBootMode {
    if target_secboot_enabled()
        && (PROFILE_MASK & (PROFILE_SECBOOT_V1_BIT | PROFILE_SECBOOT_V2_BIT)) != 0
        && sec_cfg.enabled
    {
        efuse.read_secure_boot_mode()
    } else {
        SecureBootMode::Disabled
    }
}

#[inline(never)]
fn verify_unarmed_reload<W, F, E, L, RSA, V, RT, const PROFILE_MASK: u8>(
    flash: &mut F,
    wdt: &mut W,
    sec: &mut BootSecurityCtx<'_, E, RSA, V>,
    log: &mut L,
    wake: &BootWakeCtx<'_, RT>,
    saved: &UnarmedSlot<'_>,
    state: &CandidateExecState<'_>,
) -> Result<crate::image_verify::VerifiedImage, BootError>
where
    W: WdtMmio,
    F: FlashIo,
    E: EfuseControl,
    L: BootLogSink,
    RSA: RsaModExp,
    V: EcdsaP256Verifier,
    RT: RtcRetainIo,
{
    rtc_wdt_feed(wdt);
    let Ok(verified) =
        verify_candidate_image::<_, _, _, PROFILE_MASK>(flash, log, wake, &sec.config, saved.cand)
    else {
        record_boot_stage(wdt, BOOT_FAIL_NO_BOOTABLE_IMAGE | state.flags);
        emit_boot_log_cstr(log, BootLogLevel::Error, b"E: boot: no img\0");
        return Err(BootError::NoBootableImage);
    };
    if target_secboot_enabled()
        && (PROFILE_MASK & (PROFILE_SECBOOT_V1_BIT | PROFILE_SECBOOT_V2_BIT)) != 0
        && verify_candidate_security::<_, _, _, _, PROFILE_MASK>(
            flash, sec, saved.cand, &verified, state,
        )
        .is_err()
    {
        record_boot_stage(
            wdt,
            candidate_breadcrumb(BOOT_FAIL_SECURE_BOOT, saved.index) | state.flags,
        );
        emit_boot_log_cstr(log, BootLogLevel::Error, b"E: boot: sec\0");
        return Err(BootError::SecureBootFailed);
    }
    if verified.image_sha256() != &saved.first_pass.image_sha256
        || verified.entry_addr() != saved.first_pass.entry_addr
    {
        record_boot_stage(
            wdt,
            candidate_breadcrumb(BOOT_FAIL_VERIFY, saved.index) | state.flags,
        );
        emit_boot_log_cstr(log, BootLogLevel::Error, b"E: boot: verify\0");
        return Err(BootError::IntegrityFault);
    }
    Ok(verified)
}

#[inline(never)]
fn finish_unarmed_candidate<G, W, K, F, C, R, D, E, L, RSA, V, RT, const PROFILE_MASK: u8>(
    hw: &mut BootHw<'_, G, W, K, F, C, R, D>,
    sec: &mut BootSecurityCtx<'_, E, RSA, V>,
    log: &mut L,
    wake: &BootWakeCtx<'_, RT>,
    saved: &UnarmedSlot<'_>,
    state: &CandidateExecState<'_>,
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
    RT: RtcRetainIo,
{
    let entry_addr = match saved.reload {
        UnarmedReloadMode::AlreadyLoaded => saved.first_pass.entry_addr,
        UnarmedReloadMode::ReloadFromFlash => {
            let verified = verify_unarmed_reload::<_, _, _, _, _, _, _, PROFILE_MASK>(
                hw.flash, hw.wdt, sec, log, wake, saved, state,
            )?;
            match load_ram_and_map_mmu(hw.flash, hw.cache, hw.ram, hw.dport, &verified) {
                Ok(()) => verified.entry_addr(),
                Err(BootJumpError::IntegrityMismatch) => {
                    record_boot_stage(
                        hw.wdt,
                        candidate_breadcrumb(BOOT_FAIL_LOAD_MAP, saved.index) | state.flags,
                    );
                    emit_boot_log_cstr(log, BootLogLevel::Error, b"E: boot: load\0");
                    return Err(BootError::IntegrityFault);
                }
                Err(_) => {
                    record_boot_stage(hw.wdt, BOOT_FAIL_NO_BOOTABLE_IMAGE | state.flags);
                    emit_boot_log_cstr(log, BootLogLevel::Error, b"E: boot: no img\0");
                    return Err(BootError::NoBootableImage);
                }
            }
        }
    };
    record_boot_stage(hw.wdt, BOOT_STAGE_IMAGE_LOADED | state.flags);
    emit_boot_log_cstr(log, BootLogLevel::Info, b"I: boot: img ok\0");
    Ok(entry_addr)
}

fn boot_candidates<G, W, K, F, C, R, D, E, L, RSA, V, RT, const PROFILE_MASK: u8>(
    hw: &mut BootHw<'_, G, W, K, F, C, R, D>,
    sec: &mut BootSecurityCtx<'_, E, RSA, V>,
    log: &mut L,
    wake: &mut BootWakeCtx<'_, RT>,
    candidates: &[Option<BootCandidate>],
    state: &mut CandidateExecState<'_>,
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
    RT: RtcRetainIo,
{
    state.sec_mode = resolve_sec_mode::<_, PROFILE_MASK>(sec.efuse, &sec.config);
    let mut unarmed: Option<UnarmedSlot<'_>> = None;
    for (index, slot) in candidates.iter().enumerate() {
        let Some(cand) = slot else {
            continue;
        };
        if let Some(prev) = unarmed.as_mut() {
            prev.reload = UnarmedReloadMode::ReloadFromFlash;
        }
        match try_boot_single_candidate::<_, _, _, _, _, _, _, _, _, _, _, _, PROFILE_MASK>(
            hw, sec, log, wake, cand, state, index,
        )? {
            CandidateStep::Boot(entry_addr) => return Ok(entry_addr),
            CandidateStep::Next(failure) => {
                record_boot_stage(hw.wdt, candidate_breadcrumb(failure, index) | state.flags);
            }
            CandidateStep::UnarmedNew(first_pass) => {
                record_boot_stage(
                    hw.wdt,
                    candidate_breadcrumb(BOOT_FAIL_ROLLBACK_ARM, index) | state.flags,
                );
                if unarmed.is_none() {
                    unarmed = Some(UnarmedSlot::new(cand, index, first_pass));
                }
            }
        }
    }
    if let Some(saved) = unarmed {
        return finish_unarmed_candidate::<_, _, _, _, _, _, _, _, _, _, _, _, PROFILE_MASK>(
            hw, sec, log, wake, &saved, state,
        );
    }
    record_boot_stage(hw.wdt, BOOT_FAIL_NO_BOOTABLE_IMAGE | state.flags);
    emit_boot_log_cstr(log, BootLogLevel::Error, b"E: boot: no img\0");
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
#[inline(never)]
fn init_early_boot_hw<G, W, K, F, C, R, D, L>(
    hw: &mut BootHw<'_, G, W, K, F, C, R, D>,
    log: &mut L,
    clocks: EarlyHwClocks,
) where
    G: GpioMmio,
    W: WdtMmio,
    K: ClockMmio,
    L: BootLogSink,
{
    if matches!(crate::soc::ACTIVE_SOC.family, crate::soc::SocFamily::Esp32) {
        let _ = init_gpio16_psram_cs(hw.gpio); // Diagnostic-only bool.
    }
    let mut mem_protect = crate::mem_protect::TargetMemProtect::default();
    if crate::mem_protect::apply_region_protection(&mut mem_protect).is_ok() {
        emit_boot_log_cstr(log, BootLogLevel::Debug, b"D: boot: mpu ok\0");
    } else {
        emit_boot_log_cstr(log, BootLogLevel::Warn, b"W: boot: mpu\0");
    }
    configure_watchdogs_and_isolation(hw.wdt);
    let _ = configure_vddsdio_boost(hw.wdt, rom_ets_delay_us);
    configure_all_watchdogs_and_glitch(hw.wdt, clocks.slow_clk_hz);
    record_boot_stage(hw.wdt, BOOT_STAGE_EARLY_HW);
    emit_boot_log_cstr(log, BootLogLevel::Info, b"I: boot: early hw\0");
    let _ = configure_ticks_apb(hw.clk, clocks.xtal_mhz, clocks.apb_mhz, clocks.apb_mhz);
}

#[inline]
const fn effective_part_opts(part_opts: PartitionParseOpts) -> PartitionParseOpts {
    if is_bare_metal_target() {
        PartitionParseOpts {
            table_offset: crate::config::ACTIVE_BOOT_CONFIG.part_offset,
            md5_policy: crate::config::ACTIVE_BOOT_CONFIG.md5_policy,
            journal_sectors: crate::config::active_journal_sectors(),
        }
    } else {
        part_opts
    }
}

#[inline]
const fn effective_enc_policy(enc_policy: BootEncryptionPolicy) -> BootEncryptionPolicy {
    if is_bare_metal_target() {
        match crate::config::ACTIVE_BOOT_CONFIG.enc_release_mode {
            crate::config::FlashEncReleaseMode::Disabled => BootEncryptionPolicy::Disabled,
            crate::config::FlashEncReleaseMode::Development
            | crate::config::FlashEncReleaseMode::Release => BootEncryptionPolicy::EnforceFirstBoot,
        }
    } else {
        enc_policy
    }
}

#[inline]
fn verify_partition_sig_if_enabled<F, W, E, L, RSA, V>(
    flash: &mut F,
    wdt: &mut W,
    sec: &mut BootSecurityCtx<'_, E, RSA, V>,
    log: &mut L,
    part_offset: u32,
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
            if verify_partition_table_v2_signature_at(
                flash,
                sec.efuse,
                sec.rsa,
                part_offset,
                part_sig_off,
            )
            .is_err()
            {
                record_boot_stage(wdt, BOOT_FAIL_SECURE_BOOT);
                emit_boot_log_cstr(log, BootLogLevel::Error, b"E: boot: part sec\0");
                return Err(BootError::SecureBootFailed);
            }
        }
    }
    Ok(())
}

#[inline]
fn run_flash_encryption_step<F, E, W, L>(
    flash: &mut F,
    efuse: &mut E,
    wdt: &mut W,
    log: &mut L,
    layout: &PartitionLayout,
    part_offset: u32,
    enc_policy: BootEncryptionPolicy,
) -> Result<FlashEncryptionStatus, BootError>
where
    F: FlashIo,
    E: EfuseControl,
    W: WdtMmio,
    L: BootLogSink,
{
    let boot_offset = crate::soc::ACTIVE_SOC.bootloader_flash_offset;
    let effective_part_offset = if is_bare_metal_target() {
        crate::config::ACTIVE_BOOT_CONFIG.part_offset
    } else {
        part_offset
    };
    let effective_policy = effective_enc_policy(enc_policy);
    let offsets = FlashEncRegionOffsets {
        boot_offset,
        part_offset: effective_part_offset,
    };
    ensure_flash_encryption_at(flash, efuse, wdt, log, layout, offsets, effective_policy)
}

#[inline]
fn apply_flash_encryption_if_enabled<F, E, W, L>(
    flash: &mut F,
    efuse: &mut E,
    wdt: &mut W,
    log: &mut L,
    layout: &PartitionLayout,
    part_offset: u32,
    enc_policy: BootEncryptionPolicy,
) -> Result<bool, BootError>
where
    F: FlashIo,
    E: EfuseControl,
    W: WdtMmio,
    L: BootLogSink,
{
    let enc_status =
        run_flash_encryption_step(flash, efuse, wdt, log, layout, part_offset, enc_policy)
            .inspect_err(|_| {
                record_boot_stage(wdt, BOOT_FAIL_FLASH_ENCRYPTION);
                emit_boot_log_cstr(log, BootLogLevel::Error, b"E: boot: flash enc\0");
            })?;
    if matches!(
        enc_status,
        FlashEncryptionStatus::AlreadyEncrypted | FlashEncryptionStatus::MigratedAndRebootRequired
    ) {
        flash.set_hardware_decryption_active(FlashDecryptState::HardwareMmapDecrypt);
    }
    crate::soc::ensure(
        !matches!(enc_status, FlashEncryptionStatus::MigratedAndRebootRequired),
        BootError::FlashEncryptionRebootRequired,
    )?;
    Ok(matches!(
        enc_status,
        FlashEncryptionStatus::AlreadyEncrypted
    ))
}

#[inline(never)]
fn verify_partition_and_encryption<G, W, K, F, C, R, D, E, L, RSA, V, const PROFILE_MASK: u8>(
    hw: &mut BootHw<'_, G, W, K, F, C, R, D>,
    sec: &mut BootSecurityCtx<'_, E, RSA, V>,
    log: &mut L,
    enc_policy: BootEncryptionPolicy,
    part_opts: PartitionParseOpts,
) -> Result<(PartitionLayout, bool), BootError>
where
    W: WdtMmio,
    F: FlashIo,
    E: EfuseControl,
    L: BootLogSink,
    RSA: RsaModExp,
    V: EcdsaP256Verifier,
{
    let part_opts = effective_part_opts(part_opts);
    let enc_policy = effective_enc_policy(enc_policy);
    let pre_encrypted = if target_flash_enc_enabled() && (PROFILE_MASK & PROFILE_FLASH_ENC_BIT) != 0
    {
        let enc = is_flash_encryption_enabled(sec.efuse.read_flash_crypt_cnt());
        if enc {
            hw.flash
                .set_hardware_decryption_active(FlashDecryptState::HardwareMmapDecrypt);
        }
        enc
    } else {
        false
    };
    emit_boot_log_cstr(log, BootLogLevel::Verbose, b"V: boot: part parse\0");
    if target_secboot_v2_enabled() && (PROFILE_MASK & PROFILE_SECBOOT_V2_BIT) != 0 {
        verify_partition_sig_if_enabled(hw.flash, hw.wdt, sec, log, part_opts.table_offset)?;
    }
    let layout = parse_partition_table_with_opts(hw.flash, part_opts).map_err(|err| {
        record_boot_stage(hw.wdt, BOOT_FAIL_PARTITION_TABLE);
        emit_boot_log_cstr(log, BootLogLevel::Error, b"E: boot: part\0");
        BootError::from(err)
    })?;
    record_boot_stage(hw.wdt, BOOT_STAGE_PARTITION_OK);
    emit_boot_log_cstr(log, BootLogLevel::Info, b"I: boot: part ok\0");
    if !target_flash_enc_enabled() || (PROFILE_MASK & PROFILE_FLASH_ENC_BIT) == 0 {
        return Ok((layout, pre_encrypted));
    }
    let active_enc = apply_flash_encryption_if_enabled(
        hw.flash,
        sec.efuse,
        hw.wdt,
        log,
        &layout,
        part_opts.table_offset,
        enc_policy,
    )?;
    Ok((layout, active_enc))
}

#[inline(never)]
fn select_ota_with_breadcrumbs<F, W, L, const PROFILE_MASK: u8>(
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
    let sel_res = if target_flash_enc_enabled() && (PROFILE_MASK & PROFILE_FLASH_ENC_BIT) != 0 {
        select_otadata_with_encryption(flash, layout, encrypted)
    } else {
        select_otadata(flash, layout)
    };
    let sel = match sel_res {
        Ok(sel) => sel,
        Err(err) => {
            let flags = if matches!(err, OtaSelectError::WriteFailed(_)) {
                BOOT_FLAG_OTADATA_WRITE_ERROR
            } else {
                0
            };
            record_boot_stage(wdt, BOOT_FAIL_OTADATA | flags);
            emit_boot_log_cstr(log, BootLogLevel::Error, b"E: boot: ota\0");
            return Err(err.into());
        }
    };
    let flags = if sel.write_error.is_some() {
        BOOT_FLAG_OTADATA_WRITE_ERROR
    } else {
        0
    };
    record_boot_stage(wdt, BOOT_STAGE_OTADATA_OK | flags);
    emit_boot_log_cstr(log, BootLogLevel::Info, b"I: boot: ota ok\0");
    Ok((sel, flags))
}

fn apply_factory_reset_if_held<G: GpioMmio, W: WdtMmio, F: FlashIo>(
    gpio: &mut G,
    wdt: &mut W,
    flash: &mut F,
    layout: &PartitionLayout,
    cfg: &BootCompileConfig,
    mut delay_1ms: impl FnMut(),
) -> Result<Option<PartitionSpan>, BootError> {
    if let Some(pin) = cfg.factory_gpio {
        let outcome = crate::strap::check_long_hold_gpio(
            gpio,
            wdt,
            pin,
            cfg.factory_level,
            cfg.hold_time_sec,
            &mut delay_1ms,
        )
        .map_err(|_| BootError::HardwareInit)?;
        if matches!(outcome, crate::strap::StrapHoldOutcome::LongHold) {
            let count = usize::from(cfg.erase_label_count).min(crate::config::MAX_ERASE_LABELS);
            let labels = cfg.erase_labels.get(..count).unwrap_or(&[]);
            crate::strap::erase_factory_reset_partitions(
                flash,
                wdt,
                layout,
                cfg.erase_ota,
                labels,
            )?;
            return Ok(layout.factory);
        }
    }
    let test_outcome = crate::strap::check_test_strap_hold(gpio, wdt, cfg, &mut delay_1ms)
        .map_err(|_| BootError::HardwareInit)?;
    if matches!(test_outcome, crate::strap::StrapHoldOutcome::LongHold) {
        return Ok(layout.test);
    }
    Ok(None)
}

#[inline]
fn resolve_forced_boot_span<G, W, F, L, const PROFILE_MASK: u8>(
    gpio: &mut G,
    wdt: &mut W,
    flash: &mut F,
    log: &mut L,
    layout: &PartitionLayout,
    strap: BootStrapConfig,
) -> Result<Option<PartitionSpan>, BootError>
where
    G: GpioMmio,
    W: WdtMmio,
    F: FlashIo,
    L: BootLogSink,
{
    if !target_factory_reset_enabled() {
        let _ = (gpio, wdt, flash, log, layout, strap);
        return Ok(None);
    }
    let cfg = &crate::config::ACTIVE_BOOT_CONFIG;
    if (PROFILE_MASK & PROFILE_FACTORY_RESET_BIT) != 0 {
        if let Some(span) =
            apply_factory_reset_if_held(gpio, wdt, flash, layout, cfg, || rom_ets_delay_us(1_000))?
        {
            return Ok(Some(span));
        }
    }
    if let Some((span, msg)) = sample_strap_override(gpio, layout, strap, cfg) {
        emit_boot_log(log, BootLogLevel::Info, msg);
        return Ok(Some(span));
    }
    Ok(None)
}

type ResolvedBootCandidates = ([Option<BootCandidate>; 1], Option<OtaSelection>, u32);

#[inline]
fn resolve_boot_candidates<G, W, F, L, const PROFILE_MASK: u8>(
    gpio: &mut G,
    wdt: &mut W,
    flash: &mut F,
    log: &mut L,
    layout: &PartitionLayout,
    strap: BootStrapConfig,
    enc_state: FlashDecryptState,
) -> Result<ResolvedBootCandidates, BootError>
where
    G: GpioMmio,
    W: WdtMmio,
    F: FlashIo,
    L: BootLogSink,
{
    let mut forced_slot: [Option<BootCandidate>; 1] = [None];
    if let Some(span) =
        resolve_forced_boot_span::<_, _, _, _, PROFILE_MASK>(gpio, wdt, flash, log, layout, strap)?
    {
        forced_slot[0] = Some(BootCandidate {
            is_ota: false,
            slot_index: 0,
            span,
        });
        return Ok((forced_slot, None, 0));
    }
    let encrypted = matches!(enc_state, FlashDecryptState::HardwareMmapDecrypt);
    let (sel, flags) =
        select_ota_with_breadcrumbs::<_, _, _, PROFILE_MASK>(flash, wdt, log, layout, encrypted)?;
    Ok((forced_slot, Some(sel), flags))
}

#[inline(never)]
fn prepare_boot_image_inner<G, W, K, F, C, R, D, E, L, RSA, V, RT, const PROFILE_MASK: u8>(
    hw: &mut BootHw<'_, G, W, K, F, C, R, D>,
    sec: &mut BootSecurityCtx<'_, E, RSA, V>,
    log: &mut L,
    wake: &mut BootWakeCtx<'_, RT>,
    opts: &BootPlanOpts,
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
    RSA: RsaModExp,
    V: EcdsaP256Verifier,
    RT: RtcRetainIo,
{
    init_early_boot_hw(hw, log, opts.clocks);
    let part_opts = effective_part_opts(opts.part_opts);
    let enc_policy = effective_enc_policy(opts.enc_policy);
    let (layout, encrypted) =
        verify_partition_and_encryption::<_, _, _, _, _, _, _, _, _, _, _, PROFILE_MASK>(
            hw, sec, log, enc_policy, part_opts,
        )?;
    let enc_state = if encrypted {
        FlashDecryptState::HardwareMmapDecrypt
    } else {
        FlashDecryptState::PlaintextSpi1
    };
    let (forced_slot, ota_sel, flags) = resolve_boot_candidates::<_, _, _, _, PROFILE_MASK>(
        hw.gpio, hw.wdt, hw.flash, log, &layout, opts.strap, enc_state,
    )?;
    let candidates: &[Option<BootCandidate>] = match ota_sel.as_ref() {
        Some(sel) => &sel.candidates,
        None => &forced_slot,
    };
    let mut state = CandidateExecState {
        sec_mode: SecureBootMode::Disabled,
        sel_for_commit: ota_sel.as_ref(),
        flags,
        encrypted,
    };
    boot_candidates::<_, _, _, _, _, _, _, _, _, _, _, _, PROFILE_MASK>(
        hw, sec, log, wake, candidates, &mut state,
    )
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
    hooks.before_init();
    let mut rtc = NoopRtcRetain;
    let mut wake = BootWakeCtx {
        rtc: &mut rtc,
        reset_reason: RESET_REASON_POWERON,
        skip_policy: crate::config::ACTIVE_BOOT_CONFIG.skip_validate,
    };
    let opts = BootPlanOpts {
        strap,
        enc_policy,
        part_opts: PartitionParseOpts::default(),
        clocks: EarlyHwClocks::DEFAULT_ESP32,
    };
    let entry_addr =
        prepare_boot_image_inner::<_, _, _, _, _, _, _, _, _, _, _, _, ALL_PROFILES_COMPILED>(
            hw, sec, log, &mut wake, &opts,
        )?;
    hooks.after_init();
    Ok(entry_addr)
}

// DEVIATION R8-8: Bare-metal fatal reset path is target-arch gated. Approved by
// Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
fn fatal_reset_xtensa(wdt: &mut TargetWdtMmio) -> ! {
    fatal_reset_with_backoff(wdt, rom_ets_delay_us);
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
            emit_boot_log_cstr(log, BootLogLevel::Info, b"I: boot: wake stub\0");
            Some(entry_addr)
        }
        WakeStubDecision::InvalidBounds { .. } => {
            emit_boot_log_cstr(log, BootLogLevel::Error, b"E: boot: wake stub bounds\0");
            None
        }
        WakeStubDecision::CrcMismatch { .. } => {
            emit_boot_log_cstr(log, BootLogLevel::Error, b"E: boot: wake stub crc\0");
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
    TargetGpioMmio,
    TargetWdtMmio,
    TargetClockMmio,
    RomFlash,
    TargetCache,
    TargetRamSink,
    TargetCacheMask,
);

// DEVIATION R8-8: Bare-metal hardware singleton acquisition is target-arch
// gated. Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
fn acquire_hardware_singletons() -> HardwareBundle {
    // DEVIATION R9-1: Taking GPIO16 MMIO singleton requires unsafe hardware
    // ownership claim. Approved by Jose Molina on 2026-12-12.
    // JUSTIFICATION: Claim GPIO MMIO singleton before SPI/DPORT init.
    // SAFETY: Single-core PRO CPU with interrupts masked in `_start`.
    let gpio_opt = unsafe { TargetGpioMmio::take() };
    let (mut wdt, wdt_ok) = match TargetWdtMmio::take() {
        Some(wdt) => (wdt, true),
        None => (
            // DEVIATION R9-1: Stealing WDT MMIO on fault-reset path requires
            // unsafe hardware access. Approved by Jose Molina on 2026-12-12.
            // JUSTIFICATION: Fault-reset path needs WDT to record breadcrumb.
            // SAFETY: Single-core PRO CPU; immediately diverges on reset.
            unsafe { TargetWdtMmio::steal() },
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
    let clk_opt = unsafe { TargetClockMmio::take() };
    // DEVIATION R9-1: Taking RamSink singleton requires unsafe hardware
    // ownership claim. Approved by Jose Molina on 2026-12-12.
    // JUSTIFICATION: Load verified application RAM/RTC segments.
    // SAFETY: Bootloader link region is disjoint from app SRAM allowlist.
    let ram_opt = unsafe { TargetRamSink::take() };
    let (true, Some(gpio), Some(clk), Some(flash), Some(cache), Some(ram), Some(dport)) = (
        wdt_ok,
        gpio_opt,
        clk_opt,
        RomFlash::take(),
        TargetCache::take(),
        ram_opt,
        TargetCacheMask::take(),
    ) else {
        record_boot_stage(&mut wdt, BOOT_FAIL_HW_INIT);
        let mut log = RomBootLog;
        emit_boot_log_cstr(&mut log, BootLogLevel::Error, b"E: boot: hw init\0");
        fatal_reset_xtensa(&mut wdt);
    };
    (gpio, wdt, clk, flash, cache, ram, dport)
}

// DEVIATION R8-8: Bare-metal custom UART routing helper is target-arch gated.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
#[inline]
fn configure_target_custom_uart() {
    const CUSTOM_UART: bool = custom_uart_configured();
    if CUSTOM_UART {
        let cfg = &crate::config::ACTIVE_BOOT_CONFIG;
        let mut console = crate::console::TargetConsoleMmio;
        let _ = crate::console::configure_console_uart(
            &mut console,
            cfg.uart_num,
            cfg.uart_tx_gpio,
            cfg.uart_rx_gpio,
            cfg.uart_baud,
        );
    }
}

// DEVIATION R8-8: Bare-metal vendor flash init helper is target-arch gated.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
#[inline(never)]
fn init_target_flash_vendor(
    gpio: &mut TargetGpioMmio,
    clk: &mut TargetClockMmio,
    flash: &mut RomFlash,
    log: &mut RomBootLog,
) {
    if target_flash_enc_enabled()
        && is_flash_encryption_enabled(TargetEfuse::new().read_flash_crypt_cnt())
    {
        flash.set_hardware_decryption_active(FlashDecryptState::HardwareMmapDecrypt);
    }
    let mut hdr_slice = [0u8; 12];
    let (hdr_size_nib, hdr_wp_pin) = if flash
        .read(
            crate::soc::ACTIVE_SOC.bootloader_flash_offset,
            &mut hdr_slice,
        )
        .is_ok()
        && hdr_slice[0] == 0xE9
    {
        ((hdr_slice[3] >> 4) & 0x0F, hdr_slice[8])
    } else {
        (2u8, 0xEEu8)
    };
    if crate::flash_vendor::init_flash_vendor_and_addressing(
        gpio,
        clk,
        &crate::soc::ACTIVE_SOC,
        hdr_size_nib,
        hdr_wp_pin,
        rom_ets_delay_us,
    )
    .is_err()
    {
        emit_boot_log_cstr(log, BootLogLevel::Warn, b"W: boot: flash vendor\0");
    }
}

// DEVIATION R8-8: Bare-metal Secure Boot v1 provisioning helper is target-arch
// gated. Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
#[inline]
fn provision_sbv1_if_enabled(
    flash: &mut RomFlash,
    efuse: &mut TargetEfuse,
    rng: &mut crate::rng::BootloaderRng<'_, crate::rng::TargetRngMmio>,
    wdt: &mut TargetWdtMmio,
    log: &mut RomBootLog,
    cfg: &BootCompileConfig,
) -> Result<(), BootError> {
    // DEVIATION R8-8: Secure Boot v1 provisioning is feature-gated so non-v1
    // builds pay zero bytes. Approved by Jose Molina on 2026-12-13.
    #[cfg(feature = "profile-secboot-v1")]
    if matches!(crate::soc::ACTIVE_SOC.family, crate::soc::SocFamily::Esp32)
        && crate::config::ACTIVE_SBV1_PUBKEY.is_some()
    {
        let boot_len = cfg
            .part_offset
            .saturating_sub(BOOTLOADER_FLASH_OFFSET)
            .min(crate::rom_boundary::BOOTLOADER_REGION_SIZE);
        if crate::secure_boot_v1::ensure_secure_boot_v1_provisioned(
            flash, efuse, rng, wdt, boot_len,
        )
        .is_err()
        {
            record_boot_stage(wdt, BOOT_FAIL_SECURE_BOOT);
            emit_boot_log_cstr(log, BootLogLevel::Error, b"E: boot: sec\0");
            return Err(BootError::SecureBootFailed);
        }
    }
    let _ = (flash, efuse, rng, wdt, log, cfg);
    Ok(())
}

// DEVIATION R8-8: Bare-metal target policy builder is target-arch gated.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
#[inline]
fn build_target_entry_policies(
    cfg: &BootCompileConfig,
    clocks: EarlyHwClocks,
) -> (BootSecureConfig, BootPlanOpts) {
    let part_sig_off = if (compiled_profile_mask() & PROFILE_SECBOOT_V2_BIT) != 0 {
        Some(cfg.part_offset.saturating_add(0x1000))
    } else {
        None
    };
    let sec_cfg = BootSecureConfig {
        partition_sig_offset: part_sig_off,
        v1_pubkey: if target_secboot_v1_enabled() {
            crate::config::ACTIVE_SBV1_PUBKEY
        } else {
            None
        },
        ..BootSecureConfig::FROM_EFUSE
    };
    let strap = BootStrapConfig {
        factory_gpio: cfg.factory_gpio,
        test_gpio: cfg.test_gpio,
    };
    let enc_policy = match cfg.enc_release_mode {
        crate::config::FlashEncReleaseMode::Disabled => BootEncryptionPolicy::Disabled,
        crate::config::FlashEncReleaseMode::Development
        | crate::config::FlashEncReleaseMode::Release => BootEncryptionPolicy::EnforceFirstBoot,
    };
    let part_opts = PartitionParseOpts {
        table_offset: cfg.part_offset,
        md5_policy: cfg.md5_policy,
        journal_sectors: crate::config::active_journal_sectors(),
    };
    let opts = BootPlanOpts {
        strap,
        enc_policy,
        part_opts,
        clocks,
    };
    (sec_cfg, opts)
}

// DEVIATION R8-8: Bare-metal target hardware alias is target-arch gated.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
type TargetBootHw<'a> = BootHw<
    'a,
    TargetGpioMmio,
    TargetWdtMmio,
    TargetClockMmio,
    RomFlash,
    TargetCache,
    TargetRamSink,
    TargetCacheMask,
>;

// DEVIATION R8-8: Bare-metal eFuse profile check helper is target-arch gated.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
#[inline]
fn check_target_profile_or_log(
    efuse: &mut TargetEfuse,
    wdt: &mut TargetWdtMmio,
    log: &mut RomBootLog,
    cfg: &BootCompileConfig,
) -> Result<(), BootError> {
    if let Err(err) = check_efuse_profile_compatibility(efuse, cfg) {
        let code = match err {
            BootError::FlashEncryptionFailed => BOOT_FAIL_FLASH_ENCRYPTION,
            _ => BOOT_FAIL_SECURE_BOOT,
        };
        record_boot_stage(wdt, code);
        emit_boot_log_cstr(log, BootLogLevel::Error, b"E: boot: profile\0");
        return Err(err);
    }
    Ok(())
}

// DEVIATION R8-8: Bare-metal bootloader entry is target-arch gated. Approved by
// Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
#[inline(never)]
fn prepare_boot_image_for_entry(
    hw: &mut TargetBootHw<'_>,
    log: &mut RomBootLog,
    clocks: EarlyHwClocks,
) -> Result<u32, BootError> {
    const RNG_NEEDED: bool = target_rng_needed();
    const MASK: u8 = compiled_profile_mask();
    let cfg = &crate::config::ACTIVE_BOOT_CONFIG;
    if cfg
        .validate(crate::soc::ACTIVE_SOC.bootloader_flash_offset())
        .is_err()
    {
        record_boot_stage(hw.wdt, BOOT_FAIL_HW_INIT);
        return Err(BootError::HardwareInit);
    }
    let mut efuse = TargetEfuse::new();
    // DEVIATION R8-8: Hardware RSA backend is gated to profile-secboot-v2.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(feature = "profile-secboot-v2")]
    let mut rsa = RomRsa;
    // DEVIATION R8-8: Non-SBv2 builds use zero-sized SoftwareRsa placeholder.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(not(feature = "profile-secboot-v2"))]
    let mut rsa = SoftwareRsa;
    // DEVIATION R8-8: Secure Boot v1 ECDSA verifier is feature-gated to match
    // `secure_boot::SoftwareEcdsaP256`. Approved by Jose Molina on 2026-12-13.
    #[cfg(feature = "profile-secboot-v1")]
    let mut ecdsa = crate::secure_boot::SoftwareEcdsaP256;
    // DEVIATION R8-8: Non-SBv1 builds use zero-sized RejectEcdsaP256.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(not(feature = "profile-secboot-v1"))]
    let mut ecdsa = RejectEcdsaP256;
    check_target_profile_or_log(&mut efuse, hw.wdt, log, cfg)?;
    let mut rng_mmio = crate::rng::TargetRngMmio::new();
    let mut rng = if RNG_NEEDED {
        Some(crate::rng::BootloaderRng::enable(&mut rng_mmio))
    } else {
        None
    };
    if let Some(active_rng) = rng.as_mut() {
        provision_sbv1_if_enabled(hw.flash, &mut efuse, active_rng, hw.wdt, log, cfg)?;
    }
    let (sec_cfg, opts) = build_target_entry_policies(cfg, clocks);
    let mut sec = BootSecurityCtx {
        efuse: &mut efuse,
        rsa: &mut rsa,
        ecdsa: &mut ecdsa,
        config: sec_cfg,
    };
    // DEVIATION R8-8: Bare-metal RTC retain storage is fast-deepsleep gated.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(feature = "profile-fast-deepsleep")]
    let (mut rtc_io, reset_reason) = (
        crate::rtc_retain::TargetRtcRetainIo,
        crate::rom_boundary::rom_rtc_get_reset_reason(crate::rom_boundary::CpuId::Pro),
    );
    // DEVIATION R8-8: Non-fast-deepsleep builds use zero-sized NoopRtcRetain.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(not(feature = "profile-fast-deepsleep"))]
    let (mut rtc_io, reset_reason) = (NoopRtcRetain, RESET_REASON_POWERON);
    let mut wake = BootWakeCtx {
        rtc: &mut rtc_io,
        reset_reason,
        skip_policy: cfg.skip_validate,
    };
    let entry_res = prepare_boot_image_inner::<_, _, _, _, _, _, _, _, _, _, _, _, MASK>(
        hw, &mut sec, log, &mut wake, &opts,
    );
    drop(rng);
    entry_res
}

// DEVIATION R8-8: Bare-metal wake stub handoff is target-arch gated. Approved
// by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
#[inline]
fn try_jump_wake_stub(cache: &mut TargetCache, log: &mut RomBootLog) {
    let wake_src = XtensaWakeStubSource;
    if let Some(wake_entry) = select_wake_stub_entry(&wake_src, log) {
        if !matches!(ACTIVE_BOOT_LOG_LEVEL, BootLogLevel::None) {
            cache.flush_uart0();
        }
        // DEVIATION R9-1: Jumping to validated deep-sleep wake stub requires
        // unsafe entry handoff. Approved by Jose Molina on 2026-12-12.
        // JUSTIFICATION: Handoff to verified deep-sleep wake stub.
        // SAFETY: `select_wake_stub_entry` verified bounds and RTC CRC.
        unsafe { jump_to_wake_stub(wake_entry) }
    }
}

// DEVIATION R8-8: Bare-metal final entry handoff is target-arch gated.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
#[inline]
fn finish_target_jump(
    wdt: &mut TargetWdtMmio,
    cache: &mut TargetCache,
    log: &mut RomBootLog,
    entry_addr: u32,
) -> ! {
    record_jump_entry_breadcrumb(wdt);
    emit_boot_log_cstr(log, BootLogLevel::Info, b"I: boot: jump\0");
    if !matches!(ACTIVE_BOOT_LOG_LEVEL, BootLogLevel::None) {
        cache.flush_uart0();
    }
    // DEVIATION R9-1: Final bootloader handoff requires unsafe jump to verified
    // entry point. Approved by Jose Molina on 2026-12-12.
    // JUSTIFICATION: Direct machine jump to verified application entrypoint.
    // SAFETY: Image headers, SHA-256, RAM bounds, and MMU were verified.
    unsafe { jump_to_entry(entry_addr) }
}

/// Executes the full target hardware 2nd-stage boot sequence with custom
/// [`BoardInitHooks`] and jumps to the verified application image, or triggers
/// a software reset on error.
// DEVIATION R8-8: Bare-metal bootloader entry is target-arch gated. Approved by
// Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
pub fn run_bootloader_with_hooks<H: BoardInitHooks>(hooks: &mut H) -> ! {
    const APB_MHZ: u32 = crate::console::uart_clock_hz_for_soc(&crate::soc::ACTIVE_SOC) / 1_000_000;
    hooks.before_init();
    let (mut gpio, mut wdt, mut clk, mut flash, mut cache, mut ram, mut dport) =
        acquire_hardware_singletons();
    configure_target_custom_uart();
    cache.flush_uart0();
    let mut log = RomBootLog;
    try_jump_wake_stub(&mut cache, &mut log);
    let clocks = match crate::clock_spi_psram::configure_system_clocks(&mut clk, &mut wdt) {
        Ok((xtal, _cpu, slow_hz)) => {
            emit_boot_log_cstr(&mut log, BootLogLevel::Debug, b"D: boot: clk ok\0");
            EarlyHwClocks {
                xtal_mhz: xtal as u32,
                apb_mhz: APB_MHZ,
                slow_clk_hz: slow_hz,
            }
        }
        Err(_) => {
            emit_boot_log_cstr(&mut log, BootLogLevel::Warn, b"W: boot: clk fallback\0");
            EarlyHwClocks {
                xtal_mhz: 40,
                apb_mhz: 40,
                slow_clk_hz: RTC_SLOW_CLK_RC_HZ,
            }
        }
    };
    if attach_flash_4mb_dio(&mut gpio, &mut clk, &mut flash, &mut cache).is_err() {
        record_boot_stage(&mut wdt, BOOT_FAIL_HW_INIT);
        emit_boot_log_cstr(&mut log, BootLogLevel::Error, b"E: boot: hw init\0");
        cache.flush_uart0();
        fatal_reset_xtensa(&mut wdt);
    }
    init_target_flash_vendor(&mut gpio, &mut clk, &mut flash, &mut log);
    let mut hw = BootHw {
        gpio: &mut gpio,
        wdt: &mut wdt,
        clk: &mut clk,
        flash: &mut flash,
        cache: &mut cache,
        ram: &mut ram,
        dport: &mut dport,
    };
    let Ok(entry_addr) = prepare_boot_image_for_entry(&mut hw, &mut log, clocks) else {
        cache.flush_uart0();
        fatal_reset_xtensa(&mut wdt);
    };
    hooks.after_init();
    finish_target_jump(&mut wdt, &mut cache, &mut log, entry_addr)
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
        if matches!(crate::soc::ACTIVE_SOC.family, crate::soc::SocFamily::Esp32) {
            assert!(gpio.saw_pullup && gpio.saw_enable);
        } else {
            assert!(!gpio.saw_pullup);
        }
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

        fn write_journal_sector(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
            crate::rom_boundary::validate_rom_write_bounds_with_floor(
                offset,
                data.len(),
                self.chip_size,
                BOOTLOADER_FLASH_OFFSET,
                3,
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
            BOOT_FAIL_ROLLBACK_ARM,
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
            .find("TargetGpioMmio::take()")
            .expect("TargetGpioMmio::take must exist");
        let clk_take_pos = xtensa_boot
            .find("TargetClockMmio::take()")
            .expect("TargetClockMmio::take must exist");
        let rom_flash_pos = xtensa_boot
            .find("RomFlash::take()")
            .expect("RomFlash::take must exist");
        let bbpll_pos = xtensa_boot
            .find("configure_system_clocks(&mut clk, &mut wdt)")
            .expect("configure_system_clocks must borrow clk and wdt");
        let attach_pos = xtensa_boot
            .find("attach_flash_4mb_dio(&mut gpio, &mut clk, &mut flash, &mut cache)")
            .expect("attach_flash_4mb_dio must borrow gpio, clk, flash, and cache");
        assert!(gpio_take_pos < app_reset_pos);
        assert!(app_reset_pos < clk_take_pos);
        assert!(app_reset_pos < rom_flash_pos);
        assert!(brownout_pos < bbpll_pos);
        assert!(bbpll_pos < attach_pos);
        assert!(!xtensa_boot.contains("TargetGpioMmio;"));
        assert!(!xtensa_boot.contains("TargetClockMmio;"));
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
                BootLogLevel::None | BootLogLevel::Warn => {}
                BootLogLevel::Error => self.saw_error = true,
                BootLogLevel::Info | BootLogLevel::Debug | BootLogLevel::Verbose => {
                    self.saw_info = true;
                }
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
        let expected = if cfg!(feature = "log-verbose") {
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
            BootLogLevel::None | BootLogLevel::Error | BootLogLevel::Warn => {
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
            BootLogLevel::Debug => {
                assert_eq!(log.count, 5);
                assert!(log.saw_info);
                assert!(!log.saw_error);
                let out = log.as_str();
                assert!(out.contains("D: boot: mpu ok\n"), "{out}");
                assert!(out.contains("I: boot: img ok\n"), "{out}");
            }
            BootLogLevel::Verbose => {
                assert_eq!(log.count, 7);
                assert!(log.saw_info);
                assert!(!log.saw_error);
                let out = log.as_str();
                assert!(out.contains("V: boot: part parse\n"), "{out}");
                assert!(out.contains("V: boot: try cand\n"), "{out}");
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
            BootLogLevel::Error | BootLogLevel::Warn => {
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
            BootLogLevel::Debug => {
                assert_eq!(log.count, 3);
                assert!(log.saw_info);
                assert!(log.saw_error);
                assert_eq!(out, "D: boot: mpu ok\nI: boot: early hw\nE: boot: part\n");
            }
            BootLogLevel::Verbose => {
                assert_eq!(log.count, 4);
                assert!(log.saw_info);
                assert!(log.saw_error);
                assert_eq!(
                    out,
                    "D: boot: mpu ok\nI: boot: early hw\nV: boot: part parse\nE: boot: part\n"
                );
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
    #[cfg(not(miri))]
    fn first_boot_flash_encryption_migrates_in_power_loss_safe_order() {
        use crate::rom_boundary::{MockEfuse, EFUSE_FLASH_CRYPT_CONFIG_MAX};

        // Legacy 0x8000 partition table has no room for the two reserved
        // journal sectors below part_offset and must fail closed without
        // mutating flash or burning eFuses.
        let mut legacy_flash = SparseFlash::<32>::new();
        legacy_flash.write_raw(BOOTLOADER_FLASH_OFFSET, &[0xE9, 0x01, 0x02, 0x10]);
        let mut enc_data_entry = [0u8; 32];
        enc_data_entry[0..2].copy_from_slice(&0x50AAu16.to_le_bytes());
        enc_data_entry[2] = crate::partitions::PART_TYPE_DATA;
        enc_data_entry[3] = 0x02; // nvs
        enc_data_entry[4..8].copy_from_slice(&0xB000u32.to_le_bytes());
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
        legacy_flash.write_raw(PARTITION_TABLE_OFFSET, &table);
        legacy_flash.write_raw(0xB000, &[0x11, 0x22, 0x33, 0x44]);
        legacy_flash.write_raw(0x1_0000, &[0xE9, 0x01, 0x02, 0x10]);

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
            flash: &mut legacy_flash,
            cache: &mut cache,
            ram: &mut ram,
            dport: &mut dport,
        };
        let legacy_res = prepare_boot_image_with_encryption(
            &mut hw,
            &mut efuse,
            &mut log,
            BootStrapConfig::NONE,
            BootEncryptionPolicy::EnforceFirstBoot,
            &mut hooks,
        );
        assert_eq!(legacy_res, Err(BootError::FlashEncryptionFailed));
        assert_eq!(wdt.last_stage, BOOT_FAIL_FLASH_ENCRYPTION);
        assert_eq!(efuse.burn_count, 0);
        assert_eq!(efuse.flash_crypt_cnt, 0);
        let mut legacy_hdr = [0u8; 4];
        legacy_flash.read(0x1_0000, &mut legacy_hdr).unwrap();
        assert_eq!(legacy_hdr, [0xE9, 0x01, 0x02, 0x10]);

        // With part_offset = 0xA000 (reserving 0x8000 backup and 0x9000
        // journal), first-boot migration succeeds via journaled staging and
        // feeds the watchdog on every sector iteration.
        const JOURNALED_PART_OFFSET: u32 = 0xA000;
        let mut flash = SparseFlash::<32>::new();
        flash.write_raw(BOOTLOADER_FLASH_OFFSET, &[0xE9, 0x01, 0x02, 0x10]);
        flash.write_raw(JOURNALED_PART_OFFSET, &table);
        flash.write_raw(0xB000, &[0x11, 0x22, 0x33, 0x44]);
        flash.write_raw(0x1_0000, &[0xE9, 0x01, 0x02, 0x10]);

        let mut wdt2 = MockWdt::new();
        let mut efuse2 = MockEfuse::new();
        let mut rsa = crate::secure_boot::SoftwareRsa;
        let mut ecdsa = RejectEcdsaP256;
        let mut rtc = NoopRtcRetain;
        let mut wake = BootWakeCtx {
            rtc: &mut rtc,
            reset_reason: RESET_REASON_POWERON,
            skip_policy: crate::config::SkipValidatePolicy::Never,
        };
        let mut hw2 = BootHw {
            gpio: &mut gpio,
            wdt: &mut wdt2,
            clk: &mut clk,
            flash: &mut flash,
            cache: &mut cache,
            ram: &mut ram,
            dport: &mut dport,
        };
        let mut sec = BootSecurityCtx {
            efuse: &mut efuse2,
            rsa: &mut rsa,
            ecdsa: &mut ecdsa,
            config: BootSecureConfig::DISABLED,
        };
        let opts = BootPlanOpts {
            strap: BootStrapConfig::NONE,
            enc_policy: BootEncryptionPolicy::EnforceFirstBoot,
            part_opts: PartitionParseOpts {
                table_offset: JOURNALED_PART_OFFSET,
                ..PartitionParseOpts::default()
            },
            clocks: EarlyHwClocks::DEFAULT_ESP32,
        };
        let res =
            prepare_boot_image_inner::<_, _, _, _, _, _, _, _, _, _, _, _, ALL_PROFILES_COMPILED>(
                &mut hw2, &mut sec, &mut log, &mut wake, &opts,
            );
        assert_eq!(res, Err(BootError::FlashEncryptionRebootRequired));
        assert_eq!(efuse2.flash_crypt_config, EFUSE_FLASH_CRYPT_CONFIG_MAX);
        assert_eq!(efuse2.flash_crypt_cnt, 0x01);
        assert!(efuse2.burn_count >= 2);
        // 16 factory + 1 NVS + 1 part table + 7 boot = 25 sectors (fed per sector).
        assert!(
            wdt2.feeds >= 50,
            "expected per-sector WDT feeds >= 50, got {}",
            wdt2.feeds
        );

        // Verify bootloader, partition table, data, and app are no longer
        // plaintext on flash.
        let mut hdr = [0u8; 4];
        flash.read(BOOTLOADER_FLASH_OFFSET, &mut hdr).unwrap();
        assert_ne!(hdr[0], 0xE9);
        flash.read(JOURNALED_PART_OFFSET, &mut hdr).unwrap();
        assert_ne!(&hdr[0..2], &[0xAA, 0x50]);
        flash.read(0xB000, &mut hdr).unwrap();
        assert_ne!(hdr, [0x11, 0x22, 0x33, 0x44]);
        flash.read(0x1_0000, &mut hdr).unwrap();
        assert_ne!(hdr[0], 0xE9);
    }

    #[test]
    fn interrupted_flash_encryption_resume_does_not_double_encrypt() {
        use crate::rom_boundary::MockEfuse;
        const JOURNALED_PART_OFFSET: u32 = 0xA000;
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
        flash.write_raw(JOURNALED_PART_OFFSET, &app_entry);
        flash.write_raw(JOURNALED_PART_OFFSET + 32, &md5_entry);
        let pre_encrypted_app = [0x4C, 0x99, 0x3A, 0x7F];
        flash.write_raw(0x1_0000, &pre_encrypted_app);

        let opts = PartitionParseOpts {
            table_offset: JOURNALED_PART_OFFSET,
            ..PartitionParseOpts::default()
        };
        let layout = parse_partition_table_with_opts(&mut flash, opts).unwrap();
        let mut efuse = MockEfuse::new();
        let mut wdt = MockWdt::new();
        let mut log = CaptureBootLog::new();

        // Legacy 0x8000 default offset fails closed when unencrypted.
        let legacy_err = ensure_flash_encryption(
            &mut flash,
            &mut efuse,
            &mut wdt,
            &mut log,
            &layout,
            BootEncryptionPolicy::EnforceFirstBoot,
        )
        .unwrap_err();
        assert_eq!(legacy_err, BootError::FlashEncryptionFailed);
        assert_eq!(efuse.flash_crypt_cnt, 0);

        // Journaled offset succeeds without double-encrypting the app.
        let offsets = FlashEncRegionOffsets {
            boot_offset: BOOTLOADER_FLASH_OFFSET,
            part_offset: JOURNALED_PART_OFFSET,
        };
        let status = ensure_flash_encryption_at(
            &mut flash,
            &mut efuse,
            &mut wdt,
            &mut log,
            &layout,
            offsets,
            BootEncryptionPolicy::EnforceFirstBoot,
        )
        .expect("journaled resume migration");
        assert_eq!(status, FlashEncryptionStatus::MigratedAndRebootRequired);
        assert_eq!(efuse.flash_crypt_cnt, 0x01);

        // Pre-encrypted app bytes must be untouched (not double-encrypted).
        let mut app_hdr = [0u8; 4];
        flash.read(0x1_0000, &mut app_hdr).unwrap();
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
        flash.read(REALISTIC_OTADATA_OFFSET, &mut raw_ota).unwrap();
        assert_ne!(raw_ota[0..4], 1u32.to_le_bytes());
    }

    #[test]
    fn hook_lifecycle_runs_before_and_after_once() {
        struct CountingHooks {
            before: usize,
            after: usize,
        }
        impl BoardInitHooks for CountingHooks {
            fn before_init(&mut self) {
                self.before += 1;
            }
            fn after_init(&mut self) {
                self.after += 1;
            }
        }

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
        let mut efuse = crate::rom_boundary::MockEfuse::new();
        let mut rsa = crate::secure_boot::SoftwareRsa;
        let mut ecdsa = RejectEcdsaP256;
        let mut log = CaptureBootLog::new();
        let mut hooks = CountingHooks {
            before: 0,
            after: 0,
        };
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
            config: BootSecureConfig::DISABLED,
        };

        hooks.before_init();
        let mut rtc = NoopRtcRetain;
        let mut wake = BootWakeCtx {
            rtc: &mut rtc,
            reset_reason: RESET_REASON_POWERON,
            skip_policy: crate::config::SkipValidatePolicy::Never,
        };
        let opts = BootPlanOpts {
            strap: BootStrapConfig::NONE,
            enc_policy: BootEncryptionPolicy::Disabled,
            part_opts: PartitionParseOpts::default(),
            clocks: EarlyHwClocks::DEFAULT_ESP32,
        };
        let entry =
            prepare_boot_image_inner::<_, _, _, _, _, _, _, _, _, _, _, _, ALL_PROFILES_COMPILED>(
                &mut hw, &mut sec, &mut log, &mut wake, &opts,
            )
            .expect("inner boot succeeds");
        hooks.after_init();
        assert_eq!(entry, 0x4008_1234);
        assert_eq!(hooks.before, 1);
        assert_eq!(hooks.after, 1);

        hw.flash
            .write_raw(REALISTIC_OTADATA_OFFSET, &ota0_new.to_bytes());
        let mut hooks2 = CountingHooks {
            before: 0,
            after: 0,
        };
        let entry2 = prepare_boot_image_with_security(
            &mut hw,
            &mut sec,
            &mut log,
            BootStrapConfig::NONE,
            BootEncryptionPolicy::Disabled,
            &mut hooks2,
        )
        .expect("public wrapper succeeds");
        assert_eq!(entry2, 0x4008_1234);
        assert_eq!(hooks2.before, 1);
        assert_eq!(hooks2.after, 1);
    }

    #[test]
    fn hook_efuse_profile_compatibility_fails_closed() {
        let mut efuse = crate::rom_boundary::MockEfuse::new();
        assert_eq!(
            check_efuse_profile_compatibility(&mut efuse, &crate::config::ACTIVE_BOOT_CONFIG),
            Ok(())
        );

        efuse.flash_crypt_cnt = 0x01;
        assert_eq!(
            check_efuse_profile_compatibility(&mut efuse, &crate::config::ACTIVE_BOOT_CONFIG),
            Err(BootError::FlashEncryptionFailed)
        );

        efuse.flash_crypt_cnt = 0;
        efuse.secure_boot_mode = SecureBootMode::V1;
        assert_eq!(
            check_efuse_profile_compatibility(&mut efuse, &crate::config::ACTIVE_BOOT_CONFIG),
            Err(BootError::SecureBootFailed)
        );

        efuse.secure_boot_mode = SecureBootMode::V2;
        assert_eq!(
            check_efuse_profile_compatibility(&mut efuse, &crate::config::ACTIVE_BOOT_CONFIG),
            Err(BootError::SecureBootFailed)
        );
    }

    #[test]
    fn factory_reset_without_factory_slot_erases_data_and_boots_ota0() {
        let mut flash = SparseFlash::<8>::new();
        let mut table = [0xFFu8; 160];
        let mut ota = make_part_entry(
            PART_TYPE_DATA,
            PART_SUBTYPE_DATA_OTA,
            REALISTIC_OTADATA_OFFSET,
            0x2000,
        );
        ota[12..19].copy_from_slice(b"otadata");
        let mut nvs = make_part_entry(PART_TYPE_DATA, 0x02, 0xB000, 0x1000);
        nvs[12..28].fill(0);
        nvs[12..15].copy_from_slice(b"nvs");
        let ota0 = make_part_entry(
            PART_TYPE_APP,
            PART_SUBTYPE_OTA_MIN,
            REALISTIC_OTA0_OFFSET,
            0x1_0000,
        );
        let ota1 = make_part_entry(
            PART_TYPE_APP,
            PART_SUBTYPE_OTA_MIN + 1,
            REALISTIC_OTA1_OFFSET,
            0x1_0000,
        );
        table[0..32].copy_from_slice(&ota);
        table[32..64].copy_from_slice(&nvs);
        table[64..96].copy_from_slice(&ota0);
        table[96..128].copy_from_slice(&ota1);
        let md5 = encode_md5_entry(&table[..128]);
        table[128..160].copy_from_slice(&md5);
        flash.write_raw(PARTITION_TABLE_OFFSET, &table);

        // Point otadata to ota_1 (seq = 2) and seed NVS with non-0xFF bytes.
        let ota1_active = crate::otadata::OtaSelectEntry::new(2, OtaImgState::Valid);
        flash.write_raw(REALISTIC_OTADATA_OFFSET + 0x1000, &ota1_active.to_bytes());
        flash.write_raw(0xB000, &[0x55, 0xAA, 0x12, 0x34]);

        let (ota0_img, ota0_len) = build_app_image(0x4008_1234, 0x11);
        flash.write_raw(REALISTIC_OTA0_OFFSET, &ota0_img.bytes[..ota0_len]);
        let (ota1_img, ota1_len) = build_app_image(0x4008_2220, 0x22);
        flash.write_raw(REALISTIC_OTA1_OFFSET, &ota1_img.bytes[..ota1_len]);

        let mut gpio = MockGpio::new();
        gpio.strap_levels[0] = Some(false);
        let mut wdt = MockWdt::new();
        let mut clk = MockClock::new();
        let mut cache = MockCache::new();
        let mut ram = MockRamSink::new();
        let mut dport = MockDportMask::new();
        let mut efuse = crate::rom_boundary::MockEfuse::new();
        let mut rsa = crate::secure_boot::SoftwareRsa;
        let mut ecdsa = RejectEcdsaP256;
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
        let mut sec = BootSecurityCtx {
            efuse: &mut efuse,
            rsa: &mut rsa,
            ecdsa: &mut ecdsa,
            config: BootSecureConfig::DISABLED,
        };

        let mut cfg = crate::config::ACTIVE_BOOT_CONFIG;
        cfg.factory_gpio = Some(0);
        cfg.hold_time_sec = 1;
        cfg.erase_ota = crate::config::EraseOtaPolicy::EraseOtadata;
        cfg.erase_labels[0][..3].copy_from_slice(b"nvs");
        cfg.erase_label_count = 1;

        let layout = parse_partition_table_with_opts(hw.flash, PartitionParseOpts::default())
            .expect("parse OTA-only table");
        let forced = apply_factory_reset_if_held(hw.gpio, hw.wdt, hw.flash, &layout, &cfg, || {})
            .expect("factory reset succeeds");
        assert_eq!(forced, None);

        let mut nvs_check = [0u8; 4];
        hw.flash.read(0xB000, &mut nvs_check).unwrap();
        assert_eq!(nvs_check, [0xFF; 4]);

        let (sel, flags) = select_ota_with_breadcrumbs::<_, _, _, ALL_PROFILES_COMPILED>(
            hw.flash, hw.wdt, &mut log, &layout, false,
        )
        .expect("otadata erased selects ota_0");
        let mut rtc = NoopRtcRetain;
        let mut wake = BootWakeCtx {
            rtc: &mut rtc,
            reset_reason: RESET_REASON_POWERON,
            skip_policy: crate::config::SkipValidatePolicy::Never,
        };
        let mut state = CandidateExecState {
            sec_mode: SecureBootMode::Disabled,
            sel_for_commit: Some(&sel),
            flags,
            encrypted: false,
        };
        let entry = boot_candidates::<_, _, _, _, _, _, _, _, _, _, _, _, ALL_PROFILES_COMPILED>(
            &mut hw,
            &mut sec,
            &mut log,
            &mut wake,
            &sel.candidates,
            &mut state,
        )
        .expect("boots ota_0");
        assert_eq!(entry, 0x4008_1234);
    }

    #[test]
    fn fast_wake_parses_image_and_skips_sha256_when_rtc_retain_valid() {
        let mut flash = SparseFlash::<8>::new();
        let (ota0_img, ota0_len) = build_app_image(0x4008_1234, 0x11);
        flash.write_raw(REALISTIC_OTA0_OFFSET, &ota0_img.bytes[..ota0_len]);
        let part = PartitionSpan {
            offset: REALISTIC_OTA0_OFFSET,
            size: 0x10_0000,
        };
        let verified = crate::image_verify::parse_app_image_for_fast_wake(&mut flash, part)
            .expect("fast wake parse succeeds");
        assert_eq!(verified.entry_addr(), 0x4008_1234);
        assert_eq!(verified.image_sha256(), &[0u8; 32]);
    }

    #[test]
    fn encrypted_boot_enables_hw_decrypt_before_reading_partition_table() {
        use crate::rom_boundary::{FlashDecryptState, MockEfuse};

        struct RequireMmapDecryptFlash<'a, const N: usize> {
            inner: &'a mut SparseFlash<N>,
            decrypt_state: FlashDecryptState,
            read_in_plaintext: bool,
        }

        impl<const N: usize> FlashIo for RequireMmapDecryptFlash<'_, N> {
            fn capacity_bytes(&self) -> u32 {
                self.inner.capacity_bytes()
            }

            fn set_hardware_decryption_active(&mut self, state: FlashDecryptState) {
                self.decrypt_state = state;
            }

            fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
                if self.decrypt_state != FlashDecryptState::HardwareMmapDecrypt {
                    self.read_in_plaintext = true;
                    return Err(FlashError::ReadFailed);
                }
                self.inner.read(offset, buf)
            }

            fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
                self.inner.write(offset, data)
            }

            fn write_encrypted(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
                self.inner.write_encrypted(offset, data)
            }

            fn erase_sector(&mut self, sector: u32) -> Result<(), FlashError> {
                self.inner.erase_sector(sector)
            }
        }

        let mut backing = SparseFlash::<8>::new();
        write_realistic_5_entry_partitions(&mut backing);
        let (ota0_img, ota0_len) = build_app_image(0x4008_1234, 0x11);
        backing.write_raw(REALISTIC_OTA0_OFFSET, &ota0_img.bytes[..ota0_len]);
        backing.write_raw(
            REALISTIC_OTADATA_OFFSET,
            &OtaSelectEntry::new(1, OtaImgState::Valid).to_bytes(),
        );

        let mut enc_flash = RequireMmapDecryptFlash {
            inner: &mut backing,
            decrypt_state: FlashDecryptState::PlaintextSpi1,
            read_in_plaintext: false,
        };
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
            flash: &mut enc_flash,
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
        .expect("encrypted boot must enable HardwareMmapDecrypt before reading partition table");
        assert_eq!(entry, 0x4008_1234);
        assert_eq!(
            enc_flash.decrypt_state,
            FlashDecryptState::HardwareMmapDecrypt
        );
        assert!(!enc_flash.read_in_plaintext);
    }

    #[test]
    fn deep_sleep_fast_wake_requires_deepsleep_reset_and_valid_rtc_retain() {
        use crate::config::SkipValidatePolicy;
        use crate::rtc_retain::{
            RtcRetainIo, RtcRetainRecord, RESET_REASON_DEEPSLEEP, RESET_REASON_POWERON,
        };

        struct MockRtcRetain {
            rec: RtcRetainRecord,
            writes: usize,
        }

        impl RtcRetainIo for MockRtcRetain {
            fn has_storage(&self) -> bool {
                true
            }
            fn read_raw(&self) -> RtcRetainRecord {
                self.rec
            }
            fn write_raw(&mut self, rec: &RtcRetainRecord) {
                self.rec = *rec;
                self.writes += 1;
            }
        }

        const FAST_MASK: u8 = ALL_PROFILES_COMPILED | PROFILE_FAST_DEEPSLEEP_BIT;
        let part = PartitionSpan {
            offset: REALISTIC_OTA0_OFFSET,
            size: 0x10_0000,
        };
        let cand = BootCandidate {
            is_ota: true,
            slot_index: 0,
            span: part,
        };

        let mut valid_flash = SparseFlash::<8>::new();
        let (good_img, good_len) = build_app_image(0x4008_1234, 0x11);
        valid_flash.write_raw(REALISTIC_OTA0_OFFSET, &good_img.bytes[..good_len]);

        let mut bad_sha_flash = SparseFlash::<8>::new();
        let (mut bad_sha_img, bad_len) = build_app_image(0x4008_1234, 0x11);
        // Corrupt final SHA-256 digest byte; keep header and segments intact.
        bad_sha_img.bytes[bad_len - 1] ^= 0xFF;
        bad_sha_flash.write_raw(REALISTIC_OTA0_OFFSET, &bad_sha_img.bytes[..bad_len]);

        let mut rtc = MockRtcRetain {
            rec: RtcRetainRecord::ZERO,
            writes: 0,
        };
        let mut log = CaptureBootLog::new();

        // 1. Cold POWERON with DeepSleep policy must execute full SHA-256.
        let wake_cold = BootWakeCtx {
            rtc: &mut rtc,
            reset_reason: RESET_REASON_POWERON,
            skip_policy: SkipValidatePolicy::DeepSleep,
        };
        assert!(verify_candidate_image::<_, _, _, FAST_MASK>(
            &mut bad_sha_flash,
            &mut log,
            &wake_cold,
            &BootSecureConfig::DISABLED,
            &cand,
        )
        .is_err());

        let verified_cold = verify_candidate_image::<_, _, _, FAST_MASK>(
            &mut valid_flash,
            &mut log,
            &wake_cold,
            &BootSecureConfig::DISABLED,
            &cand,
        )
        .expect("valid image passes full SHA-256 on POWERON");
        assert_ne!(verified_cold.image_sha256(), &[0u8; 32]);

        // Record valid RTC retain entry upon successful cold boot.
        let _ = update_rtc_retain_on_boot(
            &mut rtc,
            RESET_REASON_POWERON,
            part,
            SkipValidatePolicy::DeepSleep,
        )
        .expect("rtc retain update succeeds");
        assert_eq!(rtc.rec.reboot_counter, 1);
        assert_eq!(rtc.rec.part_offset, REALISTIC_OTA0_OFFSET);

        // Even with a valid RTC record, another POWERON still runs SHA-256.
        let wake_cold_again = BootWakeCtx {
            rtc: &mut rtc,
            reset_reason: RESET_REASON_POWERON,
            skip_policy: SkipValidatePolicy::DeepSleep,
        };
        assert!(verify_candidate_image::<_, _, _, FAST_MASK>(
            &mut bad_sha_flash,
            &mut log,
            &wake_cold_again,
            &BootSecureConfig::DISABLED,
            &cand,
        )
        .is_err());

        // 2. DEEPSLEEP wake with matching CRC-valid RTC record skips SHA-256.
        let wake_deep = BootWakeCtx {
            rtc: &mut rtc,
            reset_reason: RESET_REASON_DEEPSLEEP,
            skip_policy: SkipValidatePolicy::DeepSleep,
        };
        let verified_fast = verify_candidate_image::<_, _, _, FAST_MASK>(
            &mut bad_sha_flash,
            &mut log,
            &wake_deep,
            &BootSecureConfig::DISABLED,
            &cand,
        )
        .expect("DEEPSLEEP with CRC-valid RtcRetainRecord skips SHA-256");
        assert_eq!(verified_fast.entry_addr(), 0x4008_1234);
        assert_eq!(verified_fast.image_sha256(), &[0u8; 32]);

        // Secure Boot enabled must NEVER skip SHA-256 even on DEEPSLEEP.
        assert!(verify_candidate_image::<_, _, _, FAST_MASK>(
            &mut bad_sha_flash,
            &mut log,
            &wake_deep,
            &BootSecureConfig::FROM_EFUSE,
            &cand,
        )
        .is_err());

        // 3. DEEPSLEEP wake with corrupted RTC CRC falls back to full SHA-256.
        rtc.rec.crc ^= 1;
        let wake_corrupt = BootWakeCtx {
            rtc: &mut rtc,
            reset_reason: RESET_REASON_DEEPSLEEP,
            skip_policy: SkipValidatePolicy::DeepSleep,
        };
        assert!(verify_candidate_image::<_, _, _, FAST_MASK>(
            &mut bad_sha_flash,
            &mut log,
            &wake_corrupt,
            &BootSecureConfig::DISABLED,
            &cand,
        )
        .is_err());
    }

    #[test]
    #[cfg(not(miri))]
    fn fallback_flash_encryption_handles_custom_offsets_and_test_partition() {
        use crate::rom_boundary::MockEfuse;
        let mut flash = SparseFlash::<16>::new();
        let boot_offset = 0x2000u32;
        let unreserved_part_offset = 0x9000u32;
        let part_offset = 0xB000u32;
        let test_offset = 0x2_0000u32;

        let boot_plain = [0xE9u8, 0x01, 0x02, 0x20];
        let untouched_0x1000 = [0xE9u8, 0xDE, 0xAD, 0xBE];
        flash.write_raw(0x1000, &untouched_0x1000);
        flash.write_raw(boot_offset, &boot_plain);

        let mut app_entry = [0u8; 32];
        app_entry[0] = 0xAA;
        app_entry[1] = 0x50;
        app_entry[2] = crate::partitions::PART_TYPE_APP;
        app_entry[3] = crate::partitions::PART_SUBTYPE_FACTORY;
        app_entry[4..8].copy_from_slice(&0x1_0000u32.to_le_bytes());
        app_entry[8..12].copy_from_slice(&0x1000u32.to_le_bytes());
        let md5_entry = crate::partitions::encode_md5_entry(&app_entry);
        flash.write_raw(part_offset, &app_entry);
        flash.write_raw(part_offset + 32, &md5_entry);

        let test_plain = [0xE9u8, 0x02, 0x02, 0x20];
        flash.write_raw(0x1_0000, &boot_plain);
        flash.write_raw(test_offset, &test_plain);

        let opts = PartitionParseOpts {
            table_offset: part_offset,
            ..PartitionParseOpts::default()
        };
        let mut layout =
            parse_partition_table_with_opts(&mut flash, opts).expect("parse custom table");
        layout.test = Some(PartitionSpan {
            offset: test_offset,
            size: 0x1000,
        });

        let mut efuse = MockEfuse::new();
        let mut wdt = MockWdt::new();
        let mut log = CaptureBootLog::new();

        // Offsets without two reserved journal sectors must fail closed.
        let unreserved = FlashEncRegionOffsets {
            boot_offset,
            part_offset: unreserved_part_offset,
        };
        let err = ensure_flash_encryption_at(
            &mut flash,
            &mut efuse,
            &mut wdt,
            &mut log,
            &layout,
            unreserved,
            BootEncryptionPolicy::EnforceFirstBoot,
        )
        .unwrap_err();
        assert_eq!(err, BootError::FlashEncryptionFailed);
        assert_eq!(efuse.flash_crypt_cnt, 0);

        let offsets = FlashEncRegionOffsets {
            boot_offset,
            part_offset,
        };
        let status = ensure_flash_encryption_at(
            &mut flash,
            &mut efuse,
            &mut wdt,
            &mut log,
            &layout,
            offsets,
            BootEncryptionPolicy::EnforceFirstBoot,
        )
        .expect("journaled custom offset encryption succeeds");
        assert_eq!(status, FlashEncryptionStatus::MigratedAndRebootRequired);
        assert_eq!(efuse.flash_crypt_cnt, 0x01);
        // 1 factory + 1 test + 1 part table + 7 boot = 10 sectors.
        assert!(
            wdt.feeds >= 20,
            "expected >= 20 WDT feeds, got {}",
            wdt.feeds
        );

        let mut boot_after = [0u8; 4];
        flash.read(boot_offset, &mut boot_after).unwrap();
        assert_ne!(boot_after, boot_plain);

        let mut part_after = [0u8; 4];
        flash.read(part_offset, &mut part_after).unwrap();
        assert_ne!(&part_after[..2], &[0xAA, 0x50]);

        let mut test_after = [0u8; 4];
        flash.read(test_offset, &mut test_after).unwrap();
        assert_ne!(test_after, test_plain);

        let mut sentinel_after = [0u8; 4];
        flash.read(0x1000, &mut sentinel_after).unwrap();
        assert_eq!(sentinel_after, untouched_0x1000);
    }

    #[test]
    fn unarmed_new_image_is_skipped_for_valid_alternate() {
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(2, OtaImgState::New).to_bytes(),
        );
        flash.write_raw(
            OTADATA_OFFSET + 0x1000,
            &OtaSelectEntry::new(1, OtaImgState::Valid).to_bytes(),
        );
        let (img0, len0) = build_app_image(0x4008_1000, 0xA1);
        let (img1, len1) = build_app_image(0x4008_2000, 0xB2);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        flash.write_raw(OTA1_OFFSET, &img1.bytes[..len1]);
        flash.fail_writes = true;

        // seq=2 -> ota_1 ((2-1)%2 = 1, New, fails arm);
        // seq=1 -> ota_0 ((1-1)%2 = 0, Valid).
        let mut m = Mocks::new();
        assert_eq!(m.boot(&mut flash), Ok(0x4008_1000));
        let stages = m.wdt.stages();
        assert!(stages.contains(
            &(candidate_breadcrumb(BOOT_FAIL_ROLLBACK_ARM, 0) | BOOT_FLAG_OTADATA_WRITE_ERROR)
        ));
        assert_eq!(
            m.wdt.last_stage,
            BOOT_STAGE_IMAGE_LOADED | BOOT_FLAG_OTADATA_WRITE_ERROR
        );
    }

    #[test]
    fn unarmed_new_ota0_prefers_factory() {
        let mut flash = SparseFlash::<8>::new();
        write_factory_partitions(&mut flash);
        flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(1, OtaImgState::New).to_bytes(),
        );
        let (img_fac, len_fac) = build_app_image(0x4008_0800, 0xF0);
        let (img0, len0) = build_app_image(0x4008_1000, 0xA1);
        flash.write_raw(FACTORY_OFFSET, &img_fac.bytes[..len_fac]);
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        flash.fail_writes = true;

        let mut m = Mocks::new();
        assert_eq!(m.boot(&mut flash), Ok(0x4008_0800));
        let stages = m.wdt.stages();
        assert!(stages.contains(
            &(candidate_breadcrumb(BOOT_FAIL_ROLLBACK_ARM, 0) | BOOT_FLAG_OTADATA_WRITE_ERROR)
        ));
        assert_eq!(
            m.wdt.last_stage,
            BOOT_STAGE_IMAGE_LOADED | BOOT_FLAG_OTADATA_WRITE_ERROR
        );
    }

    #[test]
    fn failed_arm_write_after_erase_restores_new_record() {
        struct FailFirstWriteAfterErase<'a> {
            inner: &'a mut SparseFlash<8>,
            fail_next_write: bool,
        }
        impl FlashIo for FailFirstWriteAfterErase<'_> {
            fn capacity_bytes(&self) -> u32 {
                self.inner.capacity_bytes()
            }
            fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
                self.inner.read(offset, buf)
            }
            fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
                if self.fail_next_write {
                    self.fail_next_write = false;
                    return Err(FlashError::WriteFailed);
                }
                self.inner.write(offset, data)
            }
            fn write_encrypted(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
                if self.fail_next_write {
                    self.fail_next_write = false;
                    return Err(FlashError::WriteFailed);
                }
                self.inner.write_encrypted(offset, data)
            }
            fn erase_sector(&mut self, sector: u32) -> Result<(), FlashError> {
                self.inner.erase_sector(sector)?;
                self.fail_next_write = true;
                Ok(())
            }
        }

        let mut raw_flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut raw_flash);
        raw_flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(1, OtaImgState::New).to_bytes(),
        );
        let (img0, len0) = build_app_image(0x4008_1000, 0xA1);
        raw_flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);

        let mut flash = FailFirstWriteAfterErase {
            inner: &mut raw_flash,
            fail_next_write: false,
        };
        let mut m = Mocks::new();
        assert_eq!(m.boot(&mut flash), Ok(0x4008_1000));
        assert_eq!(
            m.wdt.last_stage,
            BOOT_STAGE_IMAGE_LOADED | BOOT_FLAG_OTADATA_WRITE_ERROR
        );

        let mut restored = [0u8; 32];
        raw_flash.read(OTADATA_OFFSET, &mut restored).unwrap();
        let entry = OtaSelectEntry::from_bytes(restored);
        assert!(entry.is_valid());
        assert_eq!(entry.ota_seq, 1);
        assert_eq!(entry.state(), OtaImgState::New);
    }

    #[test]
    fn wdt_feed_immediately_precedes_each_candidates_first_read() {
        extern crate alloc;
        use alloc::rc::Rc;
        use alloc::vec::Vec;
        use core::cell::RefCell;

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum Ev {
            Feed,
            SlotRead(usize),
        }

        struct LogWdt {
            inner: MockWdt,
            log: Rc<RefCell<Vec<Ev>>>,
        }
        impl WdtMmio for LogWdt {
            fn read_u32(&self, reg: WdtReg) -> u32 {
                self.inner.read_u32(reg)
            }
            fn write_u32(&mut self, reg: WdtReg, val: u32) {
                if matches!(reg, WdtReg::RtcCntlWdtFeed) && (val & (1 << 31)) != 0 {
                    self.log.borrow_mut().push(Ev::Feed);
                }
                self.inner.write_u32(reg, val);
            }
        }

        struct LogFlash<'a> {
            inner: &'a mut SparseFlash<8>,
            log: Rc<RefCell<Vec<Ev>>>,
        }
        impl FlashIo for LogFlash<'_> {
            fn capacity_bytes(&self) -> u32 {
                self.inner.capacity_bytes()
            }
            fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
                if (OTA0_OFFSET..OTA0_OFFSET + OTA0_SIZE).contains(&offset) {
                    self.log.borrow_mut().push(Ev::SlotRead(0));
                } else if (OTA1_OFFSET..OTA1_OFFSET + OTA1_SIZE).contains(&offset) {
                    self.log.borrow_mut().push(Ev::SlotRead(1));
                }
                self.inner.read(offset, buf)
            }
            fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
                self.inner.write(offset, data)
            }
            fn write_encrypted(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
                self.inner.write_encrypted(offset, data)
            }
            fn erase_sector(&mut self, sector: u32) -> Result<(), FlashError> {
                self.inner.erase_sector(sector)
            }
        }

        let mut raw_flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut raw_flash);
        let (mut img0, len0) = build_app_image(0x4008_1000, 0xA1);
        img0.bytes[40] ^= 0xFF;
        let (img1, len1) = build_app_image(0x4008_2000, 0xB2);
        raw_flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        raw_flash.write_raw(OTA1_OFFSET, &img1.bytes[..len1]);

        let log = Rc::new(RefCell::new(Vec::new()));
        let mut gpio = MockGpio::new();
        let mut wdt = LogWdt {
            inner: MockWdt::new(),
            log: Rc::clone(&log),
        };
        let mut clk = MockClock::new();
        let mut flash = LogFlash {
            inner: &mut raw_flash,
            log: Rc::clone(&log),
        };
        let mut cache = MockCache::new();
        let mut ram = MockRamSink::new();
        let mut dport = MockDportMask::new();
        let entry = prepare_boot_image(
            &mut gpio, &mut wdt, &mut clk, &mut flash, &mut cache, &mut ram, &mut dport,
        )
        .expect("ota_1 boots");
        assert_eq!(entry, 0x4008_2000);

        let events = log.borrow();
        let first_read_0 = events
            .iter()
            .position(|e| *e == Ev::SlotRead(0))
            .expect("slot 0 read");
        assert!(first_read_0 > 0);
        assert_eq!(events[first_read_0 - 1], Ev::Feed);

        let first_read_1 = events
            .iter()
            .position(|e| *e == Ev::SlotRead(1))
            .expect("slot 1 read");
        assert!(first_read_1 > first_read_0);
        assert_eq!(events[first_read_1 - 1], Ev::Feed);
    }

    fn build_app_image_with_app_desc(
        entry_addr: u32,
        ram_fill: u8,
        secure_version: Option<u32>,
    ) -> (AlignedTestImage, usize) {
        let mut drom_payload = [0x11u8; 32];
        if let Some(ver) = secure_version {
            drom_payload[0..4]
                .copy_from_slice(&crate::secure_boot::ESP_APP_DESC_MAGIC.to_le_bytes());
            drom_payload[4..8].copy_from_slice(&ver.to_le_bytes());
        }
        let ram_payload = [ram_fill; 32];
        let segments: [(u32, &[u8]); 2] =
            [(0x3F40_0020, &drom_payload), (entry_addr, &ram_payload)];

        let mut img = AlignedTestImage { bytes: [0u8; 512] };
        img.bytes[0] = ESP_IMAGE_HEADER_MAGIC;
        img.bytes[1] = segments.len() as u8;
        img.bytes[4..8].copy_from_slice(&entry_addr.to_le_bytes());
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

    #[test]
    fn verify_candidate_security_fails_closed_on_read_error_and_missing_header() {
        struct FailAtOffsetFlash<'a> {
            inner: &'a mut SparseFlash<8>,
            fail_offset: u32,
        }
        impl FlashIo for FailAtOffsetFlash<'_> {
            fn capacity_bytes(&self) -> u32 {
                self.inner.capacity_bytes()
            }
            fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
                if offset == self.fail_offset {
                    return Err(FlashError::ReadFailed);
                }
                self.inner.read(offset, buf)
            }
            fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
                self.inner.write(offset, data)
            }
            fn write_encrypted(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
                self.inner.write_encrypted(offset, data)
            }
            fn erase_sector(&mut self, sector: u32) -> Result<(), FlashError> {
                self.inner.erase_sector(sector)
            }
        }

        let cand = BootCandidate {
            is_ota: true,
            slot_index: 0,
            span: PartitionSpan {
                offset: OTA0_OFFSET,
                size: OTA0_SIZE,
            },
        };
        let state = CandidateExecState {
            sec_mode: SecureBootMode::Disabled,
            sel_for_commit: None,
            flags: 0,
            encrypted: false,
        };

        // 1. Flash read error on esp_app_desc_t must fail closed.
        let mut flash = SparseFlash::<8>::new();
        let (img_v3, len_v3) = build_app_image_with_app_desc(0x4008_1000, 0xA1, Some(3));
        flash.write_raw(OTA0_OFFSET, &img_v3.bytes[..len_v3]);
        let verified_v3 =
            verify_app_image_with_mode(&mut flash, cand.span, ImageLoadMode::FullVerify)
                .expect("valid image with app desc");
        let mut efuse = crate::rom_boundary::MockEfuse::new();
        efuse.burn_secure_version(2).expect("burn v2");
        let mut rsa = SoftwareRsa;
        let mut ecdsa = RejectEcdsaP256;
        let mut sec = BootSecurityCtx {
            efuse: &mut efuse,
            rsa: &mut rsa,
            ecdsa: &mut ecdsa,
            config: BootSecureConfig::FROM_EFUSE,
        };
        let mut glitch_flash = FailAtOffsetFlash {
            inner: &mut flash,
            fail_offset: OTA0_OFFSET + crate::secure_boot::ESP_APP_DESC_OFFSET,
        };
        assert_eq!(
            verify_candidate_security::<_, _, _, _, ALL_PROFILES_COMPILED>(
                &mut glitch_flash,
                &mut sec,
                &cand,
                &verified_v3,
                &state,
            ),
            Err(BOOT_FAIL_SECURE_BOOT)
        );
        assert_eq!(sec.efuse.read_secure_version(), 2);

        // 2. Valid headerless image (missing ESP_APP_DESC_MAGIC) must fail closed
        //    both when eFuse SECURE_VERSION > 0 and when SECURE_VERSION == 0.
        let (img_no_desc, len_no_desc) = build_app_image_with_app_desc(0x4008_1000, 0xA1, None);
        flash.write_raw(OTA0_OFFSET, &img_no_desc.bytes[..len_no_desc]);
        let verified_no_desc =
            verify_app_image_with_mode(&mut flash, cand.span, ImageLoadMode::FullVerify)
                .expect("valid headerless image");
        assert_eq!(
            verify_candidate_security::<_, _, _, _, ALL_PROFILES_COMPILED>(
                &mut flash,
                &mut sec,
                &cand,
                &verified_no_desc,
                &state,
            ),
            Err(BOOT_FAIL_SECURE_BOOT)
        );

        let mut fresh_efuse = crate::rom_boundary::MockEfuse::new();
        let mut fresh_sec = BootSecurityCtx {
            efuse: &mut fresh_efuse,
            rsa: &mut rsa,
            ecdsa: &mut ecdsa,
            config: BootSecureConfig::FROM_EFUSE,
        };
        assert_eq!(
            verify_candidate_security::<_, _, _, _, ALL_PROFILES_COMPILED>(
                &mut flash,
                &mut fresh_sec,
                &cand,
                &verified_no_desc,
                &state,
            ),
            Err(BOOT_FAIL_SECURE_BOOT)
        );

        // 3. Undersized partition span (< 40 bytes) must fail closed.
        flash.write_raw(OTA0_OFFSET, &img_v3.bytes[..len_v3]);
        let short_cand = BootCandidate {
            is_ota: true,
            slot_index: 0,
            span: PartitionSpan {
                offset: OTA0_OFFSET,
                size: 39,
            },
        };
        assert_eq!(
            verify_candidate_security::<_, _, _, _, ALL_PROFILES_COMPILED>(
                &mut flash,
                &mut fresh_sec,
                &short_cand,
                &verified_v3,
                &state,
            ),
            Err(BOOT_FAIL_SECURE_BOOT)
        );

        // 4. Older secure_version fails closed; newer secure_version passes and burns.
        let (img_v1, len_v1) = build_app_image_with_app_desc(0x4008_1000, 0xA1, Some(1));
        flash.write_raw(OTA0_OFFSET, &img_v1.bytes[..len_v1]);
        let verified_v1 =
            verify_app_image_with_mode(&mut flash, cand.span, ImageLoadMode::FullVerify)
                .expect("valid v1 image");
        let mut sec_v2 = BootSecurityCtx {
            efuse: &mut efuse,
            rsa: &mut rsa,
            ecdsa: &mut ecdsa,
            config: BootSecureConfig::FROM_EFUSE,
        };
        assert_eq!(
            verify_candidate_security::<_, _, _, _, ALL_PROFILES_COMPILED>(
                &mut flash,
                &mut sec_v2,
                &cand,
                &verified_v1,
                &state,
            ),
            Err(BOOT_FAIL_SECURE_BOOT)
        );

        flash.write_raw(OTA0_OFFSET, &img_v3.bytes[..len_v3]);
        assert_eq!(
            verify_candidate_security::<_, _, _, _, ALL_PROFILES_COMPILED>(
                &mut flash,
                &mut sec_v2,
                &cand,
                &verified_v3,
                &state,
            ),
            Ok(())
        );
        assert_eq!(sec_v2.efuse.read_secure_version(), 3);
    }

    #[test]
    fn prepare_boot_image_with_security_rejects_headerless_ota0_and_boots_valid_ota1() {
        let mut flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut flash);
        let (img0, len0) = build_app_image_with_app_desc(0x4008_1000, 0xA1, None);
        let (img1, len1) = build_app_image_with_app_desc(0x4008_2000, 0xB2, Some(2));
        flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        flash.write_raw(OTA1_OFFSET, &img1.bytes[..len1]);

        let mut gpio = MockGpio::new();
        let mut wdt = MockWdt::new();
        let mut clk = MockClock::new();
        let mut cache = MockCache::new();
        let mut ram = MockRamSink::new();
        let mut dport = MockDportMask::new();
        let mut efuse = crate::rom_boundary::MockEfuse::new();
        efuse.burn_secure_version(2).expect("burn v2");
        let mut rsa = SoftwareRsa;
        let mut ecdsa = RejectEcdsaP256;
        let mut log = CaptureBootLog::new();
        let mut hooks = NoopBoardHooks;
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

        let entry = prepare_boot_image_with_security(
            &mut hw,
            &mut sec,
            &mut log,
            BootStrapConfig::NONE,
            BootEncryptionPolicy::Disabled,
            &mut hooks,
        )
        .expect("falls back from headerless ota_0 to valid ota_1");
        assert_eq!(entry, 0x4008_2000);
        assert!(wdt
            .stages()
            .contains(&candidate_breadcrumb(BOOT_FAIL_SECURE_BOOT, 0)));
    }

    struct CountingEcdsaV1 {
        calls: usize,
        accept_marker: u8,
    }

    impl EcdsaP256Verifier for CountingEcdsaV1 {
        fn verify_p256(
            &mut self,
            _pubkey: &[u8; ECDSA_P256_PUBKEY_BYTES],
            _digest: &[u8; 32],
            signature: &[u8; crate::secure_boot::ECDSA_P256_SIG_BYTES],
        ) -> Result<(), crate::secure_boot::SecureBootError> {
            self.calls += 1;
            if signature[0] == self.accept_marker {
                Ok(())
            } else {
                Err(crate::secure_boot::SecureBootError::SignatureInvalid)
            }
        }
    }

    fn write_v1_sig_block(flash: &mut SparseFlash<8>, image_end_offset: u32, marker: u8) {
        let sig_offset = crate::secure_boot::align_to_sig_sector(image_end_offset)
            .expect("aligned v1 signature sector");
        let mut block = [0u8; 68];
        block[4] = marker;
        flash.write_raw(sig_offset, &block);
    }

    #[test]
    fn unarmed_new_reload_feeds_wdt_and_rechecks_secure_boot() {
        extern crate alloc;
        use alloc::rc::Rc;
        use alloc::vec::Vec;
        use core::cell::RefCell;

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum Ev {
            Feed,
            SlotRead(usize),
        }

        struct TraceWdt {
            inner: MockWdt,
            events: Rc<RefCell<Vec<Ev>>>,
        }
        impl WdtMmio for TraceWdt {
            fn read_u32(&self, reg: WdtReg) -> u32 {
                self.inner.read_u32(reg)
            }
            fn write_u32(&mut self, reg: WdtReg, val: u32) {
                if matches!(reg, WdtReg::RtcCntlWdtFeed) && (val & (1 << 31)) != 0 {
                    self.events.borrow_mut().push(Ev::Feed);
                }
                self.inner.write_u32(reg, val);
            }
        }

        struct TraceFlash<'a> {
            inner: &'a mut SparseFlash<8>,
            events: Rc<RefCell<Vec<Ev>>>,
        }
        impl FlashIo for TraceFlash<'_> {
            fn capacity_bytes(&self) -> u32 {
                self.inner.capacity_bytes()
            }
            fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
                if (OTA0_OFFSET..OTA0_OFFSET + OTA0_SIZE).contains(&offset) {
                    self.events.borrow_mut().push(Ev::SlotRead(0));
                } else if (OTA1_OFFSET..OTA1_OFFSET + OTA1_SIZE).contains(&offset) {
                    self.events.borrow_mut().push(Ev::SlotRead(1));
                }
                self.inner.read(offset, buf)
            }
            fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
                self.inner.write(offset, data)
            }
            fn write_encrypted(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
                self.inner.write_encrypted(offset, data)
            }
            fn erase_sector(&mut self, sector: u32) -> Result<(), FlashError> {
                self.inner.erase_sector(sector)
            }
        }

        let mut raw_flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut raw_flash);
        raw_flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(1, OtaImgState::New).to_bytes(),
        );
        let (img0, len0) = build_app_image_with_app_desc(0x4008_1000, 0xA1, Some(3));
        raw_flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        write_v1_sig_block(&mut raw_flash, OTA0_OFFSET + len0 as u32, 0x5A);
        // ota_1 is left erased/invalid so boot_candidates tries it and reloads ota_0.
        raw_flash.fail_writes = true;

        let events = Rc::new(RefCell::new(Vec::new()));
        let mut gpio = MockGpio::new();
        let mut wdt = TraceWdt {
            inner: MockWdt::new(),
            events: Rc::clone(&events),
        };
        let mut clk = MockClock::new();
        let mut flash = TraceFlash {
            inner: &mut raw_flash,
            events: Rc::clone(&events),
        };
        let mut cache = MockCache::new();
        let mut ram = MockRamSink::new();
        let mut dport = MockDportMask::new();
        let mut efuse = crate::rom_boundary::MockEfuse::new();
        efuse.secure_boot_mode = SecureBootMode::V1;
        efuse.burn_secure_version(2).expect("burn v2");
        let mut rsa = SoftwareRsa;
        let mut ecdsa = CountingEcdsaV1 {
            calls: 0,
            accept_marker: 0x5A,
        };
        let mut log = CaptureBootLog::new();
        let mut hooks = NoopBoardHooks;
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
            config: BootSecureConfig {
                v1_pubkey: Some([0x11; ECDSA_P256_PUBKEY_BYTES]),
                ..BootSecureConfig::FROM_EFUSE
            },
        };

        let entry = prepare_boot_image_with_security(
            &mut hw,
            &mut sec,
            &mut log,
            BootStrapConfig::NONE,
            BootEncryptionPolicy::Disabled,
            &mut hooks,
        )
        .expect("unarmed ota_0 reloads and boots after ota_1 fails");
        assert_eq!(entry, 0x4008_1000);
        assert_eq!(ecdsa.calls, 2);
        // Unarmed New candidate must not burn SECURE_VERSION prematurely.
        assert_eq!(efuse.read_secure_version(), 2);

        let log_events = events.borrow();
        let slot1_pos = log_events
            .iter()
            .position(|e| *e == Ev::SlotRead(1))
            .expect("slot 1 attempted after unarmed ota_0");
        let reload_read_0 = log_events[slot1_pos + 1..]
            .iter()
            .position(|e| *e == Ev::SlotRead(0))
            .map(|p| slot1_pos + 1 + p)
            .expect("slot 0 reloaded after slot 1 failure");
        assert_eq!(log_events[reload_read_0 - 1], Ev::Feed);
    }

    #[test]
    fn unarmed_new_reload_rejects_swapped_downgraded_image_under_secure_boot() {
        struct SwapAfterSlot1Flash<'a> {
            inner: &'a mut SparseFlash<8>,
            replacement: &'a [u8],
            swapped: bool,
        }
        impl FlashIo for SwapAfterSlot1Flash<'_> {
            fn capacity_bytes(&self) -> u32 {
                self.inner.capacity_bytes()
            }
            fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
                if !self.swapped && (OTA1_OFFSET..OTA1_OFFSET + OTA1_SIZE).contains(&offset) {
                    self.swapped = true;
                    self.inner.write_raw(OTA0_OFFSET, self.replacement);
                }
                self.inner.read(offset, buf)
            }
            fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
                self.inner.write(offset, data)
            }
            fn write_encrypted(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
                self.inner.write_encrypted(offset, data)
            }
            fn erase_sector(&mut self, sector: u32) -> Result<(), FlashError> {
                self.inner.erase_sector(sector)
            }
        }

        let mut raw_flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut raw_flash);
        raw_flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(1, OtaImgState::New).to_bytes(),
        );
        let (img_good, len_good) = build_app_image_with_app_desc(0x4008_1000, 0xA1, Some(2));
        let (img_downgraded, len_downgraded) =
            build_app_image_with_app_desc(0x4008_1400, 0xC3, Some(1));
        raw_flash.write_raw(OTA0_OFFSET, &img_good.bytes[..len_good]);
        write_v1_sig_block(&mut raw_flash, OTA0_OFFSET + len_good as u32, 0x5A);
        raw_flash.fail_writes = true;

        let mut flash = SwapAfterSlot1Flash {
            inner: &mut raw_flash,
            replacement: &img_downgraded.bytes[..len_downgraded],
            swapped: false,
        };
        let mut gpio = MockGpio::new();
        let mut wdt = MockWdt::new();
        let mut clk = MockClock::new();
        let mut cache = MockCache::new();
        let mut ram = MockRamSink::new();
        let mut dport = MockDportMask::new();
        let mut efuse = crate::rom_boundary::MockEfuse::new();
        efuse.secure_boot_mode = SecureBootMode::V1;
        efuse.burn_secure_version(2).expect("burn v2");
        let mut rsa = SoftwareRsa;
        let mut ecdsa = CountingEcdsaV1 {
            calls: 0,
            accept_marker: 0x5A,
        };
        let mut log = CaptureBootLog::new();
        let mut hooks = NoopBoardHooks;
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
            config: BootSecureConfig {
                v1_pubkey: Some([0x22; ECDSA_P256_PUBKEY_BYTES]),
                ..BootSecureConfig::FROM_EFUSE
            },
        };

        let res = prepare_boot_image_with_security(
            &mut hw,
            &mut sec,
            &mut log,
            BootStrapConfig::NONE,
            BootEncryptionPolicy::Disabled,
            &mut hooks,
        );
        assert_eq!(res, Err(BootError::SecureBootFailed));
        assert_eq!(ecdsa.calls, 2);
        assert_eq!(
            wdt.last_stage,
            candidate_breadcrumb(BOOT_FAIL_SECURE_BOOT, 0) | BOOT_FLAG_OTADATA_WRITE_ERROR
        );
    }

    #[test]
    fn unarmed_new_reload_rejects_swapped_image_with_integrity_fault() {
        struct SwapAfterSlot1Flash<'a> {
            inner: &'a mut SparseFlash<8>,
            replacement: &'a [u8],
            swapped: bool,
        }
        impl FlashIo for SwapAfterSlot1Flash<'_> {
            fn capacity_bytes(&self) -> u32 {
                self.inner.capacity_bytes()
            }
            fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
                if !self.swapped && (OTA1_OFFSET..OTA1_OFFSET + OTA1_SIZE).contains(&offset) {
                    self.swapped = true;
                    self.inner.write_raw(OTA0_OFFSET, self.replacement);
                }
                self.inner.read(offset, buf)
            }
            fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
                self.inner.write(offset, data)
            }
            fn write_encrypted(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
                self.inner.write_encrypted(offset, data)
            }
            fn erase_sector(&mut self, sector: u32) -> Result<(), FlashError> {
                self.inner.erase_sector(sector)
            }
        }

        let mut raw_flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut raw_flash);
        raw_flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(1, OtaImgState::New).to_bytes(),
        );
        let (img_first, len_first) = build_app_image(0x4008_1000, 0xA1);
        let (img_swapped, len_swapped) = build_app_image(0x4008_1400, 0xD4);
        raw_flash.write_raw(OTA0_OFFSET, &img_first.bytes[..len_first]);
        raw_flash.fail_writes = true;

        let mut flash = SwapAfterSlot1Flash {
            inner: &mut raw_flash,
            replacement: &img_swapped.bytes[..len_swapped],
            swapped: false,
        };
        let mut m = Mocks::new();
        assert_eq!(m.boot(&mut flash), Err(BootError::IntegrityFault));
        assert_eq!(
            m.wdt.last_stage,
            candidate_breadcrumb(BOOT_FAIL_VERIFY, 0) | BOOT_FLAG_OTADATA_WRITE_ERROR
        );
    }

    #[test]
    fn unarmed_new_reload_propagates_integrity_mismatch_on_ram_load() {
        struct TamperReloadLoadFlash<'a> {
            inner: &'a mut SparseFlash<8>,
            target_offset: u32,
            saw_slot1: bool,
            reload_hits: usize,
        }
        impl FlashIo for TamperReloadLoadFlash<'_> {
            fn capacity_bytes(&self) -> u32 {
                self.inner.capacity_bytes()
            }
            fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
                if (OTA1_OFFSET..OTA1_OFFSET + OTA1_SIZE).contains(&offset) {
                    self.saw_slot1 = true;
                }
                self.inner.read(offset, buf)?;
                let end = offset.saturating_add(buf.len() as u32);
                if self.saw_slot1 && self.target_offset >= offset && self.target_offset < end {
                    self.reload_hits += 1;
                    if self.reload_hits >= 2 {
                        let idx = (self.target_offset - offset) as usize;
                        buf[idx] ^= 0xFF;
                    }
                }
                Ok(())
            }
            fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
                self.inner.write(offset, data)
            }
            fn write_encrypted(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
                self.inner.write_encrypted(offset, data)
            }
            fn erase_sector(&mut self, sector: u32) -> Result<(), FlashError> {
                self.inner.erase_sector(sector)
            }
        }

        let mut raw_flash = SparseFlash::<8>::new();
        write_standard_partitions(&mut raw_flash);
        raw_flash.write_raw(
            OTADATA_OFFSET,
            &OtaSelectEntry::new(1, OtaImgState::New).to_bytes(),
        );
        let (img0, len0) = build_app_image(0x4008_1000, 0xA1);
        raw_flash.write_raw(OTA0_OFFSET, &img0.bytes[..len0]);
        raw_flash.fail_writes = true;

        let mut flash = TamperReloadLoadFlash {
            inner: &mut raw_flash,
            target_offset: OTA0_OFFSET + 72,
            saw_slot1: false,
            reload_hits: 0,
        };
        let mut m = Mocks::new();
        assert_eq!(m.boot(&mut flash), Err(BootError::IntegrityFault));
        assert_eq!(
            m.wdt.last_stage,
            candidate_breadcrumb(BOOT_FAIL_LOAD_MAP, 0) | BOOT_FLAG_OTADATA_WRITE_ERROR
        );
    }
}
