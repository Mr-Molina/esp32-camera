//! Retained RTC/LP SRAM state for reboot counting and fast deep-sleep wake.

use crate::config::SkipValidatePolicy;
use crate::image_verify::ImageLoadMode;
use crate::otadata::crc32_le;
use crate::partitions::PartitionSpan;
use crate::soc::{ensure, SocFamily, SocProfile};

/// Reset reason value for `POWERON_RESET` across ESP32-family Mask ROMs.
pub const RESET_REASON_POWERON: u32 = 1;
/// Reset reason value for `DEEPSLEEP_RESET` across ESP32-family Mask ROMs.
pub const RESET_REASON_DEEPSLEEP: u32 = 5;

/// 8-byte aligned size in bytes of [`RtcRetainRecord`] (`32` bytes = `8` words).
pub const RTC_RETAIN_ALIGNED_SIZE: u32 = 32;

/// Number of 32-bit words stored in [`RtcRetainRecord`].
const RTC_RETAIN_WORDS: usize = 8;

/// ESP32-P4 LP RAM MSPI rev3 workaround offset (`0x100`).
const P4_REV3_MSPI_WORKAROUND_OFFSET: u32 = 0x100;

/// Maximum logical flash span accepted for retained partitions (`128 MiB`).
const MAX_RETAIN_FLASH_BYTES: u32 = 128 * 1024 * 1024;

/// Error returned when updating or validating `RtcRetainRecord`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtcRetainError {
    /// Partition span or offset is invalid (zero, unaligned, or overflows `u32`).
    InvalidPartition,
    /// Active `SoC` has no retained RTC/LP SRAM (`ESP32-C2`).
    Unsupported,
}

/// Binary-compatible ESP-IDF `rtc_retain_mem_t` layout stored in RTC/LP SRAM.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtcRetainRecord {
    /// Selected application partition flash offset.
    pub part_offset: u32,
    /// Selected application partition byte size.
    pub part_size: u32,
    /// Saturating warm/WDT/deep-sleep reboot counter (`1..=u16::MAX`).
    pub reboot_counter: u16,
    /// Boot flags reserved for ESP-IDF compatibility.
    pub flags: u16,
    /// User-defined custom retention payload.
    pub custom: [u8; 16],
    /// CRC32 over the preceding `28` bytes (`part_offset..=custom`).
    pub crc: u32,
}

impl RtcRetainRecord {
    /// Zeroed record constant.
    pub const ZERO: Self = Self {
        part_offset: 0,
        part_size: 0,
        reboot_counter: 0,
        flags: 0,
        custom: [0u8; 16],
        crc: 0,
    };
}

/// Hardware or mock backend for `RtcRetainRecord` storage.
pub trait RtcRetainIo {
    /// Returns `false` on `SoC`s without retained RTC/LP SRAM (`ESP32-C2`).
    fn has_storage(&self) -> bool;
    /// Reads the current `RtcRetainRecord`.
    fn read_raw(&self) -> RtcRetainRecord;
    /// Writes an updated `RtcRetainRecord`.
    fn write_raw(&mut self, rec: &RtcRetainRecord);
}

/// No-op `RtcRetainIo` implementation for `SoC`s without RTC RAM (`ESP32-C2`).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopRtcRetain;

impl RtcRetainIo for NoopRtcRetain {
    fn has_storage(&self) -> bool {
        false
    }

    fn read_raw(&self) -> RtcRetainRecord {
        RtcRetainRecord::ZERO
    }

    fn write_raw(&mut self, _rec: &RtcRetainRecord) {}
}

/// Returns the verified ESP-IDF v5.5 `bootloader_common_get_rtc_retain_mem()`
/// physical base address for `soc`, or `None` on `ESP32-C2`.
#[must_use]
pub const fn rtc_retain_base_for_soc(soc: &SocProfile) -> Option<u32> {
    match soc.family {
        SocFamily::Esp32 => Some(0x3FF8_2000 - RTC_RETAIN_ALIGNED_SIZE),
        SocFamily::Esp32S2 => Some(0x3FFA_0000 - RTC_RETAIN_ALIGNED_SIZE),
        SocFamily::Esp32S3 => Some(0x6010_0000 - RTC_RETAIN_ALIGNED_SIZE),
        SocFamily::Esp32C2 => None,
        SocFamily::Esp32C3 => Some(0x5000_2000 - RTC_RETAIN_ALIGNED_SIZE),
        SocFamily::Esp32C5 | SocFamily::Esp32C6 => Some(0x5000_4000 - RTC_RETAIN_ALIGNED_SIZE),
        SocFamily::Esp32H2 => Some(0x5000_1000 - RTC_RETAIN_ALIGNED_SIZE),
        SocFamily::Esp32P4 => Some(0x5010_8000 + P4_REV3_MSPI_WORKAROUND_OFFSET),
    }
}

/// Returns the validated RTC/LP SRAM retain base address for `soc`.
///
/// # Errors
/// Returns [`RtcRetainError::Unsupported`] on `ESP32-C2` or if alignment
/// invariants fail.
pub fn rtc_retain_base_checked(soc: &SocProfile) -> Result<u32, RtcRetainError> {
    ensure(soc.has_rtc_ram, RtcRetainError::Unsupported)?;
    let base = rtc_retain_base_for_soc(soc).ok_or(RtcRetainError::Unsupported)?;
    ensure(base != 0, RtcRetainError::Unsupported)?;
    ensure(base.trailing_zeros() >= 3, RtcRetainError::Unsupported)?;
    ensure(
        base.checked_add(RTC_RETAIN_ALIGNED_SIZE).is_some(),
        RtcRetainError::Unsupported,
    )?;
    Ok(base)
}

/// Validates that `base` matches the verified RTC/LP SRAM retain window for
/// `soc`.
///
/// # Errors
/// Returns [`RtcRetainError::Unsupported`] if `soc` lacks RTC RAM or `base`
/// does not match the verified 8-byte-aligned address.
pub fn validate_rtc_retain_window(soc: &SocProfile, base: u32) -> Result<(), RtcRetainError> {
    ensure(soc.has_rtc_ram, RtcRetainError::Unsupported)?;
    ensure(base != 0, RtcRetainError::Unsupported)?;
    ensure(base.trailing_zeros() >= 3, RtcRetainError::Unsupported)?;
    ensure(
        base.checked_add(RTC_RETAIN_ALIGNED_SIZE).is_some(),
        RtcRetainError::Unsupported,
    )?;
    ensure(
        rtc_retain_base_for_soc(soc) == Some(base),
        RtcRetainError::Unsupported,
    )?;
    Ok(())
}

/// Bare-metal volatile 32-bit RTC/LP SRAM driver mapped to
/// [`rtc_retain_base_for_soc`] on `xtensa` / `riscv32` targets and safely
/// disabled on host builds.
#[derive(Debug, Default, Clone, Copy)]
pub struct TargetRtcRetainIo;

impl RtcRetainIo for TargetRtcRetainIo {
    fn has_storage(&self) -> bool {
        // DEVIATION R8-8: Target RTC SRAM support is target-arch gated.
        // Approved by Jose Molina on 2026-12-13.
        #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
        {
            rtc_retain_base_for_soc(&crate::soc::ACTIVE_SOC).is_some()
        }
        // DEVIATION R8-8: Host builds must not dereference hardware RTC SRAM addresses.
        // Approved by Jose Molina on 2026-12-13.
        #[cfg(not(any(target_arch = "xtensa", target_arch = "riscv32")))]
        {
            false
        }
    }

    fn read_raw(&self) -> RtcRetainRecord {
        // DEVIATION R8-8: Volatile 32-bit RTC SRAM reads require target-arch gating.
        // Approved by Jose Molina on 2026-12-13.
        #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
        {
            let Some(base) = rtc_retain_base_for_soc(&crate::soc::ACTIVE_SOC) else {
                return RtcRetainRecord::ZERO;
            };
            let mut words = [0u32; RTC_RETAIN_WORDS];
            for (idx, slot) in words.iter_mut().enumerate() {
                let word_addr = base + (idx as u32) * 4;
                // DEVIATION R9-2: Verified RTC SRAM word address requires raw pointer cast.
                // Approved by Jose Molina on 2026-12-13.
                let ptr = word_addr as *const u32;
                // DEVIATION R9-1: Volatile 32-bit RTC SRAM read requires unsafe MMIO.
                // Approved by Jose Molina on 2026-12-13.
                // JUSTIFICATION: Retained RTC SRAM requires raw MMIO.
                // SAFETY: word_addr is 4-byte aligned in the verified
                // 32-byte ESP-IDF RTC retain window.
                *slot = unsafe { core::ptr::read_volatile(ptr) };
            }
            let mut custom = [0u8; 16];
            custom[0..4].copy_from_slice(&words[3].to_le_bytes());
            custom[4..8].copy_from_slice(&words[4].to_le_bytes());
            custom[8..12].copy_from_slice(&words[5].to_le_bytes());
            custom[12..16].copy_from_slice(&words[6].to_le_bytes());
            RtcRetainRecord {
                part_offset: words[0],
                part_size: words[1],
                reboot_counter: (words[2] & 0xFFFF) as u16,
                flags: ((words[2] >> 16) & 0xFFFF) as u16,
                custom,
                crc: words[7],
            }
        }
        // DEVIATION R8-8: Host builds return zeroed record without hardware MMIO.
        // Approved by Jose Molina on 2026-12-13.
        #[cfg(not(any(target_arch = "xtensa", target_arch = "riscv32")))]
        {
            RtcRetainRecord::ZERO
        }
    }

    fn write_raw(&mut self, rec: &RtcRetainRecord) {
        // DEVIATION R8-8: Volatile 32-bit RTC SRAM writes require target-arch gating.
        // Approved by Jose Molina on 2026-12-13.
        #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
        {
            let Some(base) = rtc_retain_base_for_soc(&crate::soc::ACTIVE_SOC) else {
                return;
            };
            let words = [
                rec.part_offset,
                rec.part_size,
                u32::from(rec.reboot_counter) | (u32::from(rec.flags) << 16),
                u32::from_le_bytes([rec.custom[0], rec.custom[1], rec.custom[2], rec.custom[3]]),
                u32::from_le_bytes([rec.custom[4], rec.custom[5], rec.custom[6], rec.custom[7]]),
                u32::from_le_bytes([rec.custom[8], rec.custom[9], rec.custom[10], rec.custom[11]]),
                u32::from_le_bytes([
                    rec.custom[12],
                    rec.custom[13],
                    rec.custom[14],
                    rec.custom[15],
                ]),
                rec.crc,
            ];
            for (idx, &word) in words.iter().enumerate() {
                let word_addr = base + (idx as u32) * 4;
                // DEVIATION R9-2: Verified RTC SRAM word address requires raw pointer cast.
                // Approved by Jose Molina on 2026-12-13.
                let ptr = word_addr as *mut u32;
                // DEVIATION R9-1: Volatile 32-bit RTC SRAM write requires unsafe MMIO.
                // Approved by Jose Molina on 2026-12-13.
                // JUSTIFICATION: Retained RTC SRAM requires raw MMIO.
                // SAFETY: word_addr is 4-byte aligned in the verified
                // 32-byte ESP-IDF RTC retain window.
                unsafe { core::ptr::write_volatile(ptr, word) };
            }
        }
        // DEVIATION R8-8: Host builds avoid hardware MMIO writes.
        // Approved by Jose Molina on 2026-12-13.
        #[cfg(not(any(target_arch = "xtensa", target_arch = "riscv32")))]
        {
            let _ = (rec, RTC_RETAIN_WORDS);
        }
    }
}

/// Computes the ESP-IDF `bootloader_common_get_rtc_retain_mem_crc()` CRC32
/// (`esp_rom_crc32_le(UINT32_MAX, ...)`) over the first 28 bytes of `rec`.
#[must_use]
pub fn crc32_rtc_retain(rec: &RtcRetainRecord) -> u32 {
    let mut buf = [0u8; 28];
    buf[0..4].copy_from_slice(&rec.part_offset.to_le_bytes());
    buf[4..8].copy_from_slice(&rec.part_size.to_le_bytes());
    buf[8..10].copy_from_slice(&rec.reboot_counter.to_le_bytes());
    buf[10..12].copy_from_slice(&rec.flags.to_le_bytes());
    buf[12..28].copy_from_slice(&rec.custom);
    crc32_le(0x0000_0000, &buf)
}

/// Validates geometry, reboot counter, and CRC32 integrity of `rec`.
///
/// # Errors
/// Returns [`RtcRetainError::InvalidPartition`] if any field or CRC check fails.
pub fn validate_rtc_retain_record(rec: &RtcRetainRecord) -> Result<(), RtcRetainError> {
    ensure(rec.part_offset > 0, RtcRetainError::InvalidPartition)?;
    ensure(
        rec.part_offset.trailing_zeros() >= 12,
        RtcRetainError::InvalidPartition,
    )?;
    ensure(rec.part_size > 0, RtcRetainError::InvalidPartition)?;
    ensure(
        rec.part_size <= MAX_RETAIN_FLASH_BYTES,
        RtcRetainError::InvalidPartition,
    )?;
    ensure(
        rec.part_offset.checked_add(rec.part_size).is_some(),
        RtcRetainError::InvalidPartition,
    )?;
    ensure(rec.reboot_counter > 0, RtcRetainError::InvalidPartition)?;
    ensure(
        rec.crc == crc32_rtc_retain(rec),
        RtcRetainError::InvalidPartition,
    )?;
    Ok(())
}

fn build_record(
    part: PartitionSpan,
    reboot_counter: u16,
    custom: [u8; 16],
) -> Result<RtcRetainRecord, RtcRetainError> {
    ensure(part.offset > 0, RtcRetainError::InvalidPartition)?;
    ensure(
        part.offset.trailing_zeros() >= 12,
        RtcRetainError::InvalidPartition,
    )?;
    ensure(part.size > 0, RtcRetainError::InvalidPartition)?;
    ensure(
        part.offset.checked_add(part.size).is_some(),
        RtcRetainError::InvalidPartition,
    )?;
    ensure(reboot_counter > 0, RtcRetainError::InvalidPartition)?;
    let mut rec = RtcRetainRecord {
        part_offset: part.offset,
        part_size: part.size,
        reboot_counter,
        flags: 0,
        custom,
        crc: 0,
    };
    rec.crc = crc32_rtc_retain(&rec);
    Ok(rec)
}

/// Returns `Ok(true)` only when waking from deep sleep with a CRC32-valid RTC
/// retain record whose recorded partition offset matches `selected_offset`.
///
/// # Errors
/// Returns [`RtcRetainError::InvalidPartition`] if `selected_offset` is zero,
/// unaligned to 4 KiB, or exceeds [`MAX_RETAIN_FLASH_BYTES`].
pub fn can_skip_validate_for_deep_sleep<R: RtcRetainIo>(
    io: &R,
    reset_reason: u32,
    selected_offset: u32,
) -> Result<bool, RtcRetainError> {
    ensure(selected_offset > 0, RtcRetainError::InvalidPartition)?;
    ensure(
        selected_offset.trailing_zeros() >= 12,
        RtcRetainError::InvalidPartition,
    )?;
    ensure(
        selected_offset < MAX_RETAIN_FLASH_BYTES,
        RtcRetainError::InvalidPartition,
    )?;
    if !io.has_storage() || reset_reason != RESET_REASON_DEEPSLEEP {
        return Ok(false);
    }
    let existing = io.read_raw();
    if validate_rtc_retain_record(&existing).is_err() {
        return Ok(false);
    }
    Ok(existing.part_offset == selected_offset)
}

/// Updates `RtcRetainRecord` for the current boot and returns whether full
/// flash SHA-256 verification may be skipped.
///
/// # Errors
/// Returns [`RtcRetainError::InvalidPartition`] if `part` has zero size, is
/// unaligned, or overflows `u32`.
pub fn update_rtc_retain_on_boot<R: RtcRetainIo>(
    io: &mut R,
    reset_reason: u32,
    part: PartitionSpan,
    skip_policy: SkipValidatePolicy,
) -> Result<ImageLoadMode, RtcRetainError> {
    ensure(part.offset > 0, RtcRetainError::InvalidPartition)?;
    ensure(
        part.offset.trailing_zeros() >= 12,
        RtcRetainError::InvalidPartition,
    )?;
    ensure(part.size > 0, RtcRetainError::InvalidPartition)?;
    ensure(
        part.size <= MAX_RETAIN_FLASH_BYTES,
        RtcRetainError::InvalidPartition,
    )?;
    ensure(
        part.offset.checked_add(part.size).is_some(),
        RtcRetainError::InvalidPartition,
    )?;
    if !io.has_storage() {
        return Ok(ImageLoadMode::FullVerify);
    }
    let (next_count, custom, skip) = if reset_reason == RESET_REASON_POWERON {
        (1u16, [0u8; 16], false)
    } else {
        let existing = io.read_raw();
        if existing.crc == crc32_rtc_retain(&existing) {
            let same_part = existing.part_offset == part.offset && existing.part_size == part.size;
            let do_skip = same_part
                && match skip_policy {
                    SkipValidatePolicy::Never => false,
                    SkipValidatePolicy::DeepSleep => reset_reason == RESET_REASON_DEEPSLEEP,
                    SkipValidatePolicy::PowerOn => reset_reason == RESET_REASON_POWERON,
                    SkipValidatePolicy::Always => true,
                };
            (
                existing.reboot_counter.saturating_add(1),
                existing.custom,
                do_skip,
            )
        } else {
            (1u16, [0u8; 16], false)
        }
    };
    let updated = build_record(part, next_count, custom)?;
    io.write_raw(&updated);
    Ok(if skip {
        ImageLoadMode::SkipHashVerify
    } else {
        ImageLoadMode::FullVerify
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::soc::{
        ESP32C2_PROFILE, ESP32C3_PROFILE, ESP32C5_PROFILE, ESP32C6_PROFILE, ESP32H2_PROFILE,
        ESP32P4_PROFILE, ESP32S2_PROFILE, ESP32S3_PROFILE, ESP32_PROFILE,
    };

    struct MockRtcRetain {
        supported: bool,
        rec: RtcRetainRecord,
        writes: usize,
    }

    impl MockRtcRetain {
        fn new(supported: bool) -> Self {
            Self {
                supported,
                rec: RtcRetainRecord::ZERO,
                writes: 0,
            }
        }
    }

    impl RtcRetainIo for MockRtcRetain {
        fn has_storage(&self) -> bool {
            self.supported
        }
        fn read_raw(&self) -> RtcRetainRecord {
            self.rec
        }
        fn write_raw(&mut self, rec: &RtcRetainRecord) {
            self.rec = *rec;
            self.writes += 1;
        }
    }

    #[test]
    fn rtc_retain_base_addresses_match_esp_idf_v55_for_all_socs() {
        assert_eq!(core::mem::size_of::<RtcRetainRecord>(), 32);
        assert_eq!(rtc_retain_base_for_soc(&ESP32_PROFILE), Some(0x3FF8_1FE0));
        assert_eq!(rtc_retain_base_for_soc(&ESP32S2_PROFILE), Some(0x3FF9_FFE0));
        assert_eq!(rtc_retain_base_for_soc(&ESP32S3_PROFILE), Some(0x600F_FFE0));
        assert_eq!(rtc_retain_base_for_soc(&ESP32C2_PROFILE), None);
        assert_eq!(rtc_retain_base_for_soc(&ESP32C3_PROFILE), Some(0x5000_1FE0));
        assert_eq!(rtc_retain_base_for_soc(&ESP32C5_PROFILE), Some(0x5000_3FE0));
        assert_eq!(rtc_retain_base_for_soc(&ESP32C6_PROFILE), Some(0x5000_3FE0));
        assert_eq!(rtc_retain_base_for_soc(&ESP32H2_PROFILE), Some(0x5000_0FE0));
        assert_eq!(rtc_retain_base_for_soc(&ESP32P4_PROFILE), Some(0x5010_8100));

        assert_eq!(
            rtc_retain_base_checked(&ESP32C2_PROFILE),
            Err(RtcRetainError::Unsupported)
        );
        assert_eq!(rtc_retain_base_checked(&ESP32_PROFILE), Ok(0x3FF8_1FE0));
        assert_eq!(
            validate_rtc_retain_window(&ESP32P4_PROFILE, 0x5010_8100),
            Ok(())
        );
        assert_eq!(
            validate_rtc_retain_window(&ESP32P4_PROFILE, 0x5010_8000),
            Err(RtcRetainError::Unsupported)
        );
    }

    #[test]
    fn can_skip_validate_for_deep_sleep_handles_cold_crc_mismatch_and_valid() {
        let part = PartitionSpan {
            offset: 0x1_0000,
            size: 0x10_0000,
        };
        let mut rtc = MockRtcRetain::new(true);
        rtc.rec = build_record(part, 1, [0u8; 16]).unwrap();

        // Cold boot (POWERON) must never skip validation.
        assert_eq!(
            can_skip_validate_for_deep_sleep(&rtc, RESET_REASON_POWERON, 0x1_0000),
            Ok(false)
        );
        // Valid deep-sleep wake matching selected_offset returns Ok(true).
        assert_eq!(
            can_skip_validate_for_deep_sleep(&rtc, RESET_REASON_DEEPSLEEP, 0x1_0000),
            Ok(true)
        );
        // Mismatched partition offset returns Ok(false).
        assert_eq!(
            can_skip_validate_for_deep_sleep(&rtc, RESET_REASON_DEEPSLEEP, 0x11_0000),
            Ok(false)
        );
        // Corrupted CRC returns Ok(false).
        rtc.rec.crc ^= 0x8000_0000;
        assert_eq!(
            can_skip_validate_for_deep_sleep(&rtc, RESET_REASON_DEEPSLEEP, 0x1_0000),
            Ok(false)
        );
        // Noop / C2 storage returns Ok(false).
        assert_eq!(
            can_skip_validate_for_deep_sleep(&NoopRtcRetain, RESET_REASON_DEEPSLEEP, 0x1_0000),
            Ok(false)
        );
        // Host TargetRtcRetainIo is safely disabled.
        let target_io = TargetRtcRetainIo;
        assert!(!target_io.has_storage());
        assert_eq!(
            can_skip_validate_for_deep_sleep(&target_io, RESET_REASON_DEEPSLEEP, 0x1_0000),
            Ok(false)
        );
    }

    #[test]
    fn poweron_clears_record_and_deep_sleep_skips_with_valid_crc() {
        let part = PartitionSpan {
            offset: 0x1_0000,
            size: 0x10_0000,
        };
        let mut rtc = MockRtcRetain::new(true);

        let mode0 = update_rtc_retain_on_boot(
            &mut rtc,
            RESET_REASON_POWERON,
            part,
            SkipValidatePolicy::DeepSleep,
        )
        .unwrap();
        assert_eq!(mode0, ImageLoadMode::FullVerify);
        assert_eq!(rtc.rec.reboot_counter, 1);

        let mode1 = update_rtc_retain_on_boot(
            &mut rtc,
            RESET_REASON_DEEPSLEEP,
            part,
            SkipValidatePolicy::DeepSleep,
        )
        .unwrap();
        assert_eq!(mode1, ImageLoadMode::SkipHashVerify);
        assert_eq!(rtc.rec.reboot_counter, 2);

        // Corrupt CRC -> falls back to FullVerify and resets reboot_counter to 1.
        rtc.rec.crc ^= 0x1;
        let mode2 = update_rtc_retain_on_boot(
            &mut rtc,
            RESET_REASON_DEEPSLEEP,
            part,
            SkipValidatePolicy::DeepSleep,
        )
        .unwrap();
        assert_eq!(mode2, ImageLoadMode::FullVerify);
        assert_eq!(rtc.rec.reboot_counter, 1);
    }

    #[test]
    fn no_rtc_ram_is_noop_and_reboot_counter_saturates_at_u16_max() {
        let part = PartitionSpan {
            offset: 0x1_0000,
            size: 0x10_0000,
        };
        let mut no_ram = MockRtcRetain::new(false);
        let mode = update_rtc_retain_on_boot(
            &mut no_ram,
            RESET_REASON_DEEPSLEEP,
            part,
            SkipValidatePolicy::DeepSleep,
        )
        .unwrap();
        assert_eq!(mode, ImageLoadMode::FullVerify);
        assert_eq!(no_ram.writes, 0);

        let mut rtc = MockRtcRetain::new(true);
        rtc.rec = build_record(part, u16::MAX, [0u8; 16]).unwrap();
        let mode_sat = update_rtc_retain_on_boot(
            &mut rtc,
            RESET_REASON_DEEPSLEEP,
            part,
            SkipValidatePolicy::DeepSleep,
        )
        .unwrap();
        assert_eq!(mode_sat, ImageLoadMode::SkipHashVerify);
        assert_eq!(rtc.rec.reboot_counter, u16::MAX);
    }

    #[test]
    fn crc32_rtc_retain_matches_esp_idf_known_answer_vectors() {
        // Verified against ESP-IDF `bootloader_common_get_rtc_retain_mem_crc()`
        // (`esp_rom_crc32_le(UINT32_MAX, buf, 28)`).
        assert_eq!(crc32_rtc_retain(&RtcRetainRecord::ZERO), 0xFFFF_FFFF);

        let rec1 = RtcRetainRecord {
            part_offset: 0x0001_0000,
            part_size: 0x0010_0000,
            reboot_counter: 1,
            flags: 0,
            custom: [0u8; 16],
            crc: 0,
        };
        assert_eq!(crc32_rtc_retain(&rec1), 0xD472_286F);

        let rec2 = RtcRetainRecord {
            part_offset: 0x0001_0000,
            part_size: 0x0010_0000,
            reboot_counter: 7,
            flags: 0x1234,
            custom: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
            crc: 0xDEAD_BEEF,
        };
        assert_eq!(crc32_rtc_retain(&rec2), 0x0E86_448A);
    }
}
