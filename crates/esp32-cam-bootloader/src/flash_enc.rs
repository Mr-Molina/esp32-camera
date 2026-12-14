//! Brownout-atomic Flash Encryption migration, two-phase `4 KiB` plaintext
//! backup + journal, and eFuse security lockouts.

use crate::boot::{emit_boot_log, BootError, BootLogLevel, BootLogSink, FlashEncryptionStatus};
use crate::config::FlashEncReleaseMode;
use crate::efuse_ecc::{next_crypt_cnt_bit_for_scheme, FlashCryptScheme};
use crate::otadata::crc32_le;
use crate::partitions::{PartitionLayout, PartitionSpan};
use crate::rom_boundary::{
    is_flash_encryption_enabled, AlignedSectorBuf, EfuseControl, EfuseSecurityLockouts, FlashError,
    FlashIo, BOOTLOADER_FLASH_OFFSET, BOOTLOADER_REGION_SIZE, EFUSE_FLASH_CRYPT_CONFIG_MAX,
    FLASH_SECTOR_SIZE, FLASH_SECTOR_SIZE_U32,
};
use crate::soc::ensure;
use crate::wdt::{rtc_wdt_feed, WdtMmio};

/// Maximum 2nd-stage bootloader flash offset (`ESP32-C5` / `ESP32-P4`).
const MAX_BOOTLOADER_FLASH_OFFSET: u32 = 0x2000;

/// Magic tag `"ENCJ"` stored in committed 16-byte encryption journal slots.
pub const ENC_JOURNAL_MAGIC: u32 = 0x454E_434A;

/// Magic tag `"ENCI"` stored in pre-erase intent journal slots while plaintext
/// is backed up in `part_offset - 0x2000`.
pub const ENC_JOURNAL_INTENT_MAGIC: u32 = 0x454E_4349;

/// Number of 16-byte journal slots in a single `4 KiB` flash sector.
pub const ENC_JOURNAL_SLOTS_PER_SECTOR: usize = FLASH_SECTOR_SIZE / 16;

/// Maximum sectors permitted per partition span (`4096 * 4 KiB = 16 MiB`).
const MAX_SECTORS_PER_SPAN: u32 = 4096;

/// Append-only `16`-byte journal slot stored in `part_offset - 0x1000`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncJournalEntry {
    /// Magic tag (`ENC_JOURNAL_MAGIC` commit or `ENC_JOURNAL_INTENT_MAGIC`).
    pub magic: u32,
    /// Base flash offset of the partition currently being migrated.
    pub part_offset: u32,
    /// Target sector index (for intent) or next 0-based sector index (for commit).
    pub next_sector_idx: u32,
    /// CRC-32 (`crc32_esp_ota`) over the first 12 bytes.
    pub crc: u32,
}

impl EncJournalEntry {
    /// Constructs a committed (`"ENCJ"`) checksummed journal entry.
    #[must_use]
    pub fn new(part_offset: u32, next_sector_idx: u32) -> Self {
        let mut raw = [0u8; 12];
        raw[0..4].copy_from_slice(&ENC_JOURNAL_MAGIC.to_le_bytes());
        raw[4..8].copy_from_slice(&part_offset.to_le_bytes());
        raw[8..12].copy_from_slice(&next_sector_idx.to_le_bytes());
        let crc = crc32_le(0xFFFF_FFFF, &raw);
        Self {
            magic: ENC_JOURNAL_MAGIC,
            part_offset,
            next_sector_idx,
            crc,
        }
    }

    /// Constructs a pre-erase intent (`"ENCI"`) checksummed journal entry.
    #[must_use]
    pub fn new_intent(part_offset: u32, target_sector_idx: u32) -> Self {
        let mut raw = [0u8; 12];
        raw[0..4].copy_from_slice(&ENC_JOURNAL_INTENT_MAGIC.to_le_bytes());
        raw[4..8].copy_from_slice(&part_offset.to_le_bytes());
        raw[8..12].copy_from_slice(&target_sector_idx.to_le_bytes());
        let crc = crc32_le(0xFFFF_FFFF, &raw);
        Self {
            magic: ENC_JOURNAL_INTENT_MAGIC,
            part_offset,
            next_sector_idx: target_sector_idx,
            crc,
        }
    }

    /// Returns `true` when this entry records an uncommitted pre-erase intent.
    #[must_use]
    pub const fn is_intent(&self) -> bool {
        self.magic == ENC_JOURNAL_INTENT_MAGIC
    }

    /// Serializes the entry into 16 little-endian bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&self.magic.to_le_bytes());
        out[4..8].copy_from_slice(&self.part_offset.to_le_bytes());
        out[8..12].copy_from_slice(&self.next_sector_idx.to_le_bytes());
        out[12..16].copy_from_slice(&self.crc.to_le_bytes());
        out
    }

    /// Parses and validates a 16-byte committed or intent journal slot.
    #[must_use]
    pub fn from_bytes(raw: &[u8; 16]) -> Option<Self> {
        let magic = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        if magic != ENC_JOURNAL_MAGIC && magic != ENC_JOURNAL_INTENT_MAGIC {
            return None;
        }
        let part_offset = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let next_sector_idx = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let crc = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
        if crc32_le(0xFFFF_FFFF, &raw[0..12]) != crc {
            return None;
        }
        Some(Self {
            magic,
            part_offset,
            next_sector_idx,
            crc,
        })
    }
}

/// `SoC`-aware flash layout and lockout parameters for first-boot encryption
/// migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlashEncMigrationParams {
    /// Second-stage bootloader flash offset (`0x0000`, `0x1000`, or `0x2000`).
    pub boot_offset: u32,
    /// Partition table flash offset (leaves two `4 KiB` journal sectors below it).
    pub part_offset: u32,
    /// Release or development eFuse lockout mode.
    pub mode: FlashEncReleaseMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegionWriteMode {
    BootRegion,
    AppOrDataRegion,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JournalRecordKind {
    Intent,
    Commit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ResumePoint {
    part_offset: u32,
    next_sector_idx: u32,
    pending_intent: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct JournalCursor {
    boot_offset: u32,
    backup_offset: u32,
    backup_sector: u32,
    journal_offset: u32,
    journal_sector: u32,
    next_slot: usize,
    past_resume: bool,
    resume: Option<ResumePoint>,
}

#[derive(Debug, Clone, Copy)]
struct EncryptSpanRequest<'a> {
    span: PartitionSpan,
    write_mode: RegionWriteMode,
    magic: Option<&'a [u8]>,
}

fn validate_migration_geometry(boot_offset: u32, part_offset: u32) -> Result<(), BootError> {
    ensure(
        boot_offset.is_multiple_of(FLASH_SECTOR_SIZE_U32),
        BootError::FlashEncryptionFailed,
    )?;
    ensure(
        boot_offset <= MAX_BOOTLOADER_FLASH_OFFSET,
        BootError::FlashEncryptionFailed,
    )?;
    ensure(
        part_offset.is_multiple_of(FLASH_SECTOR_SIZE_U32),
        BootError::FlashEncryptionFailed,
    )?;
    ensure(
        BOOTLOADER_REGION_SIZE.is_multiple_of(FLASH_SECTOR_SIZE_U32),
        BootError::FlashEncryptionFailed,
    )?;
    let min_part_offset = boot_offset + BOOTLOADER_REGION_SIZE + 2 * FLASH_SECTOR_SIZE_U32;
    ensure(
        part_offset >= min_part_offset,
        BootError::FlashEncryptionFailed,
    )?;
    Ok(())
}

fn load_journal_cursor<F: FlashIo>(
    flash: &mut F,
    boot_offset: u32,
    part_offset: u32,
    sector_buf: &mut AlignedSectorBuf,
) -> Result<JournalCursor, BootError> {
    validate_migration_geometry(boot_offset, part_offset)?;
    let journal_offset = part_offset - FLASH_SECTOR_SIZE_U32;
    let backup_offset = journal_offset - FLASH_SECTOR_SIZE_U32;
    let journal_sector = journal_offset / FLASH_SECTOR_SIZE_U32;
    let backup_sector = backup_offset / FLASH_SECTOR_SIZE_U32;
    ensure(
        journal_sector > backup_sector,
        BootError::FlashEncryptionFailed,
    )?;
    ensure(backup_sector >= 1, BootError::FlashEncryptionFailed)?;

    flash
        .read_raw_ciphertext(journal_offset, &mut sector_buf.bytes)
        .map_err(|_| BootError::FlashEncryptionFailed)?;

    let mut last_valid: Option<EncJournalEntry> = None;
    let mut next_slot = 0usize;
    for slot_idx in 0..ENC_JOURNAL_SLOTS_PER_SECTOR {
        let off = slot_idx * 16;
        let mut slot = [0u8; 16];
        let src = sector_buf
            .bytes
            .get(off..off + 16)
            .ok_or(BootError::FlashEncryptionFailed)?;
        slot.copy_from_slice(src);
        if slot.iter().all(|&b| b == 0xFF) {
            break;
        }
        if let Some(entry) = EncJournalEntry::from_bytes(&slot) {
            last_valid = Some(entry);
        }
        next_slot = slot_idx + 1;
    }

    let resume = last_valid.map(|entry| ResumePoint {
        part_offset: entry.part_offset,
        next_sector_idx: entry.next_sector_idx,
        pending_intent: entry.is_intent(),
    });
    Ok(JournalCursor {
        boot_offset,
        backup_offset,
        backup_sector,
        journal_offset,
        journal_sector,
        next_slot,
        past_resume: resume.is_none(),
        resume,
    })
}

fn append_journal_record<F: FlashIo>(
    flash: &mut F,
    cursor: &mut JournalCursor,
    kind: JournalRecordKind,
    part_offset: u32,
    sector_idx: u32,
) -> Result<(), BootError> {
    ensure(cursor.journal_sector >= 1, BootError::FlashEncryptionFailed)?;
    ensure(
        part_offset.is_multiple_of(FLASH_SECTOR_SIZE_U32),
        BootError::FlashEncryptionFailed,
    )?;
    let slots_needed = match kind {
        JournalRecordKind::Intent => 2,
        JournalRecordKind::Commit => 1,
    };
    if cursor.next_slot + slots_needed > ENC_JOURNAL_SLOTS_PER_SECTOR {
        flash
            .erase_sector_for_encryption(cursor.journal_sector)
            .map_err(|_| BootError::FlashEncryptionFailed)?;
        cursor.next_slot = 0;
    }
    let slot_u32 = u32::try_from(cursor.next_slot).map_err(|_| BootError::FlashEncryptionFailed)?;
    let slot_off = cursor.journal_offset + slot_u32 * 16;
    ensure(
        slot_off >= cursor.journal_offset,
        BootError::FlashEncryptionFailed,
    )?;
    let record = match kind {
        JournalRecordKind::Intent => EncJournalEntry::new_intent(part_offset, sector_idx),
        JournalRecordKind::Commit => EncJournalEntry::new(part_offset, sector_idx),
    };
    flash
        .write_journal_sector(slot_off, &record.to_bytes())
        .map_err(|_| BootError::FlashEncryptionFailed)?;
    cursor.next_slot += 1;
    Ok(())
}

fn write_encrypted_sector_payload<F: FlashIo>(
    flash: &mut F,
    sector_addr: u32,
    boot_offset: u32,
    write_mode: RegionWriteMode,
    sector_buf: &AlignedSectorBuf,
) -> Result<(), FlashError> {
    ensure(
        sector_addr.is_multiple_of(FLASH_SECTOR_SIZE_U32),
        FlashError::UnalignedLength,
    )?;
    ensure(sector_addr >= boot_offset, FlashError::OutOfBounds)?;
    ensure(
        sector_addr.checked_add(FLASH_SECTOR_SIZE_U32).is_some(),
        FlashError::OutOfBounds,
    )?;
    let sector_idx = sector_addr / FLASH_SECTOR_SIZE_U32;
    match write_mode {
        RegionWriteMode::BootRegion => {
            flash.erase_sector_for_encryption(sector_idx)?;
            flash.write_encrypted_boot_region(sector_addr, &sector_buf.bytes)
        }
        RegionWriteMode::AppOrDataRegion => {
            flash.erase_sector(sector_idx)?;
            flash.write_encrypted(sector_addr, &sector_buf.bytes)
        }
    }
}

#[derive(Clone, Copy)]
enum SectorPrepMode {
    FreshBackup,
    RecoverFromBackup,
}

fn prepare_sector_plaintext<F: FlashIo>(
    flash: &mut F,
    cursor: &mut JournalCursor,
    span_offset: u32,
    sec_idx: u32,
    prep_mode: SectorPrepMode,
    sector_buf: &mut AlignedSectorBuf,
) -> Result<(), BootError> {
    let target_addr = span_offset + sec_idx * FLASH_SECTOR_SIZE_U32;
    ensure(
        target_addr.is_multiple_of(FLASH_SECTOR_SIZE_U32),
        BootError::FlashEncryptionFailed,
    )?;
    ensure(
        target_addr >= cursor.boot_offset,
        BootError::FlashEncryptionFailed,
    )?;
    ensure(
        cursor.journal_sector > cursor.backup_sector,
        BootError::FlashEncryptionFailed,
    )?;
    if matches!(prep_mode, SectorPrepMode::RecoverFromBackup) {
        // Recover original plaintext from backup after mid-sector brownout.
        flash
            .read_raw_ciphertext(cursor.backup_offset, &mut sector_buf.bytes)
            .map_err(|_| BootError::FlashEncryptionFailed)?;
        return Ok(());
    }
    // Phase 1: back up plaintext and log intent before target erase.
    flash
        .read_raw_ciphertext(target_addr, &mut sector_buf.bytes)
        .map_err(|_| BootError::FlashEncryptionFailed)?;
    flash
        .erase_sector_for_encryption(cursor.backup_sector)
        .map_err(|_| BootError::FlashEncryptionFailed)?;
    flash
        .write_journal_sector(cursor.backup_offset, &sector_buf.bytes)
        .map_err(|_| BootError::FlashEncryptionFailed)?;
    append_journal_record(
        flash,
        cursor,
        JournalRecordKind::Intent,
        span_offset,
        sec_idx,
    )
}

fn encrypt_sector_atomic<F: FlashIo>(
    flash: &mut F,
    cursor: &mut JournalCursor,
    span_offset: u32,
    sec_idx: u32,
    write_mode: RegionWriteMode,
    sector_buf: &mut AlignedSectorBuf,
) -> Result<(), BootError> {
    let target_addr = span_offset + sec_idx * FLASH_SECTOR_SIZE_U32;
    ensure(
        target_addr.is_multiple_of(FLASH_SECTOR_SIZE_U32),
        BootError::FlashEncryptionFailed,
    )?;
    ensure(
        target_addr >= cursor.boot_offset,
        BootError::FlashEncryptionFailed,
    )?;
    ensure(
        cursor.journal_sector > cursor.backup_sector,
        BootError::FlashEncryptionFailed,
    )?;
    let prep_mode = if cursor.resume.is_some_and(|rp| {
        rp.pending_intent && rp.part_offset == span_offset && rp.next_sector_idx == sec_idx
    }) {
        SectorPrepMode::RecoverFromBackup
    } else {
        SectorPrepMode::FreshBackup
    };
    prepare_sector_plaintext(flash, cursor, span_offset, sec_idx, prep_mode, sector_buf)?;
    // Phase 2: erase target, write ciphertext, and commit journal slot.
    write_encrypted_sector_payload(
        flash,
        target_addr,
        cursor.boot_offset,
        write_mode,
        sector_buf,
    )
    .map_err(|_| BootError::FlashEncryptionFailed)?;
    append_journal_record(
        flash,
        cursor,
        JournalRecordKind::Commit,
        span_offset,
        sec_idx + 1,
    )?;
    if matches!(prep_mode, SectorPrepMode::RecoverFromBackup) {
        cursor.resume = None;
    }
    Ok(())
}

fn check_magic_plaintext<F: FlashIo>(
    flash: &mut F,
    offset: u32,
    min_boot_offset: u32,
    magic: Option<&[u8]>,
) -> Result<bool, BootError> {
    ensure(offset >= min_boot_offset, BootError::FlashEncryptionFailed)?;
    ensure(
        offset.is_multiple_of(FLASH_SECTOR_SIZE_U32),
        BootError::FlashEncryptionFailed,
    )?;
    let Some(expected) = magic else {
        return Ok(true);
    };
    ensure(
        expected.len() <= 16 && !expected.is_empty(),
        BootError::FlashEncryptionFailed,
    )?;
    let mut hdr = [0u8; 16];
    let slice = hdr
        .get_mut(..expected.len())
        .ok_or(BootError::FlashEncryptionFailed)?;
    flash
        .read_raw_ciphertext(offset, slice)
        .map_err(|_| BootError::FlashEncryptionFailed)?;
    Ok(slice == expected)
}

fn resolve_span_start_sector<F: FlashIo>(
    flash: &mut F,
    req: EncryptSpanRequest<'_>,
    cursor: &mut JournalCursor,
) -> Result<Option<u32>, BootError> {
    ensure(
        req.span.offset.is_multiple_of(FLASH_SECTOR_SIZE_U32),
        BootError::FlashEncryptionFailed,
    )?;
    ensure(
        req.span.offset >= cursor.boot_offset,
        BootError::FlashEncryptionFailed,
    )?;
    ensure(
        cursor.journal_sector > cursor.backup_sector,
        BootError::FlashEncryptionFailed,
    )?;
    let start_sector = if cursor.past_resume {
        0
    } else if let Some(rp) = cursor.resume {
        if req.span.offset == rp.part_offset {
            cursor.past_resume = true;
            rp.next_sector_idx
        } else {
            return Ok(None);
        }
    } else {
        cursor.past_resume = true;
        0
    };
    let recovering_first = start_sector == 0
        && cursor.resume.is_some_and(|rp| {
            rp.pending_intent && rp.part_offset == req.span.offset && rp.next_sector_idx == 0
        });
    if start_sector == 0
        && !recovering_first
        && !check_magic_plaintext(flash, req.span.offset, cursor.boot_offset, req.magic)?
    {
        return Ok(None);
    }
    Ok(Some(start_sector))
}

fn encrypt_span_with_cursor<F: FlashIo, W: WdtMmio>(
    flash: &mut F,
    wdt: &mut W,
    req: EncryptSpanRequest<'_>,
    cursor: &mut JournalCursor,
    sector_buf: &mut AlignedSectorBuf,
) -> Result<(), BootError> {
    ensure(
        req.span.offset.is_multiple_of(FLASH_SECTOR_SIZE_U32),
        BootError::FlashEncryptionFailed,
    )?;
    ensure(
        req.span.size.is_multiple_of(FLASH_SECTOR_SIZE_U32),
        BootError::FlashEncryptionFailed,
    )?;
    ensure(
        req.span.offset >= cursor.boot_offset,
        BootError::FlashEncryptionFailed,
    )?;
    let total_sectors = req.span.size / FLASH_SECTOR_SIZE_U32;
    ensure(
        total_sectors <= MAX_SECTORS_PER_SPAN,
        BootError::FlashEncryptionFailed,
    )?;
    let Some(start_sector) = resolve_span_start_sector(flash, req, cursor)? else {
        return Ok(());
    };
    for sec_idx in 0..MAX_SECTORS_PER_SPAN {
        if sec_idx >= total_sectors {
            break;
        }
        if sec_idx < start_sector {
            continue;
        }
        rtc_wdt_feed(wdt);
        encrypt_sector_atomic(
            flash,
            cursor,
            req.span.offset,
            sec_idx,
            req.write_mode,
            sector_buf,
        )?;
    }
    Ok(())
}

fn encrypt_boot_and_part_table<F: FlashIo, W: WdtMmio>(
    flash: &mut F,
    wdt: &mut W,
    part_offset: u32,
    cursor: &mut JournalCursor,
    sector_buf: &mut AlignedSectorBuf,
) -> Result<(), BootError> {
    ensure(
        part_offset.is_multiple_of(FLASH_SECTOR_SIZE_U32),
        BootError::FlashEncryptionFailed,
    )?;
    ensure(
        cursor.boot_offset < part_offset,
        BootError::FlashEncryptionFailed,
    )?;
    ensure(
        BOOTLOADER_REGION_SIZE.is_multiple_of(FLASH_SECTOR_SIZE_U32),
        BootError::FlashEncryptionFailed,
    )?;

    let part_req = EncryptSpanRequest {
        span: PartitionSpan {
            offset: part_offset,
            size: FLASH_SECTOR_SIZE_U32,
        },
        write_mode: RegionWriteMode::BootRegion,
        magic: Some(&[0xAA, 0x50]),
    };
    encrypt_span_with_cursor(flash, wdt, part_req, cursor, sector_buf)?;

    let boot_req = EncryptSpanRequest {
        span: PartitionSpan {
            offset: cursor.boot_offset,
            size: BOOTLOADER_REGION_SIZE,
        },
        write_mode: RegionWriteMode::BootRegion,
        magic: Some(&[0xE9]),
    };
    encrypt_span_with_cursor(flash, wdt, boot_req, cursor, sector_buf)?;
    Ok(())
}

fn encrypt_app_or_data_span<F: FlashIo, W: WdtMmio>(
    flash: &mut F,
    wdt: &mut W,
    span: PartitionSpan,
    magic: Option<&[u8]>,
    cursor: &mut JournalCursor,
    sector_buf: &mut AlignedSectorBuf,
) -> Result<(), BootError> {
    ensure(
        span.offset.is_multiple_of(FLASH_SECTOR_SIZE_U32),
        BootError::FlashEncryptionFailed,
    )?;
    ensure(
        span.size.is_multiple_of(FLASH_SECTOR_SIZE_U32),
        BootError::FlashEncryptionFailed,
    )?;
    ensure(
        span.offset >= cursor.boot_offset,
        BootError::FlashEncryptionFailed,
    )?;
    let req = EncryptSpanRequest {
        span,
        write_mode: RegionWriteMode::AppOrDataRegion,
        magic,
    };
    encrypt_span_with_cursor(flash, wdt, req, cursor, sector_buf)
}

fn encrypt_layout_partitions<F: FlashIo, W: WdtMmio>(
    flash: &mut F,
    wdt: &mut W,
    layout: &PartitionLayout,
    cursor: &mut JournalCursor,
    sector_buf: &mut AlignedSectorBuf,
) -> Result<(), BootError> {
    ensure(
        usize::from(layout.encrypted_data_count) <= layout.encrypted_data.len(),
        BootError::FlashEncryptionFailed,
    )?;
    ensure(cursor.journal_sector >= 1, BootError::FlashEncryptionFailed)?;
    ensure(
        cursor.backup_sector < cursor.journal_sector,
        BootError::FlashEncryptionFailed,
    )?;
    let app_magic = Some(&[0xE9u8][..]);
    for span in [layout.factory, layout.test].into_iter().flatten() {
        encrypt_app_or_data_span(flash, wdt, span, app_magic, cursor, sector_buf)?;
    }
    for span in layout.ota_slots.iter().flatten() {
        encrypt_app_or_data_span(flash, wdt, *span, app_magic, cursor, sector_buf)?;
    }
    for span in layout
        .encrypted_data
        .iter()
        .take(usize::from(layout.encrypted_data_count))
        .flatten()
    {
        encrypt_app_or_data_span(flash, wdt, *span, None, cursor, sector_buf)?;
    }
    if let Some(otadata) = layout.otadata {
        encrypt_app_or_data_span(flash, wdt, otadata, None, cursor, sector_buf)?;
    }
    Ok(())
}

fn prepare_efuse_for_migration<F: FlashIo, E: EfuseControl>(
    flash: &mut F,
    efuse: &mut E,
    cnt: u8,
) -> Result<u8, BootError> {
    ensure(
        !is_flash_encryption_enabled(cnt),
        BootError::FlashEncryptionFailed,
    )?;
    let scheme = efuse.flash_crypt_scheme();
    if matches!(scheme, FlashCryptScheme::KeyManagerXts) {
        efuse
            .deploy_key_manager_flash_key(flash)
            .map_err(|_| BootError::FlashEncryptionFailed)?;
    }
    ensure(
        efuse.has_valid_flash_encryption_key(),
        BootError::FlashEncryptionFailed,
    )?;
    let next_bit =
        next_crypt_cnt_bit_for_scheme(scheme, cnt).map_err(|_| BootError::FlashEncryptionFailed)?;
    ensure(next_bit != 0, BootError::FlashEncryptionFailed)?;
    if matches!(scheme, FlashCryptScheme::Esp32Aes256Cnt7)
        && efuse.read_flash_crypt_config() != EFUSE_FLASH_CRYPT_CONFIG_MAX
    {
        efuse
            .burn_flash_crypt_config(EFUSE_FLASH_CRYPT_CONFIG_MAX)
            .map_err(|_| BootError::FlashEncryptionFailed)?;
    }
    Ok(next_bit)
}

/// Performs brownout-atomic in-place flash encryption for any supported `SoC`
/// bootloader offset (`0x0000`, `0x1000`, or `0x2000`), encrypting factory,
/// test, OTA, encrypted-data, otadata, partition table, and bootloader regions
/// with pre-erase plaintext backup at `part_offset - 0x2000` and journal at
/// `part_offset - 0x1000`.
///
/// # Errors
/// Returns [`BootError::FlashEncryptionFailed`] if any geometry, flash, or
/// eFuse step fails.
pub fn migrate_flash_encryption_idempotent_for_soc<
    F: FlashIo,
    E: EfuseControl,
    W: WdtMmio,
    L: BootLogSink,
>(
    flash: &mut F,
    efuse: &mut E,
    wdt: &mut W,
    log: &mut L,
    layout: &PartitionLayout,
    params: FlashEncMigrationParams,
) -> Result<FlashEncryptionStatus, BootError> {
    let cnt = efuse.read_flash_crypt_cnt();
    if is_flash_encryption_enabled(cnt) {
        emit_boot_log(log, BootLogLevel::Info, "I: boot: flash enc on");
        return Ok(FlashEncryptionStatus::AlreadyEncrypted);
    }
    if matches!(params.mode, FlashEncReleaseMode::Disabled) {
        return Ok(FlashEncryptionStatus::Disabled);
    }
    validate_migration_geometry(params.boot_offset, params.part_offset)?;
    let next_bit = prepare_efuse_for_migration(flash, efuse, cnt)?;
    ensure(next_bit != 0, BootError::FlashEncryptionFailed)?;

    let mut sector_buf = AlignedSectorBuf::new();
    let mut cursor = load_journal_cursor(
        flash,
        params.boot_offset,
        params.part_offset,
        &mut sector_buf,
    )?;
    ensure(
        cursor.journal_sector > cursor.backup_sector,
        BootError::FlashEncryptionFailed,
    )?;
    encrypt_layout_partitions(flash, wdt, layout, &mut cursor, &mut sector_buf)?;
    encrypt_boot_and_part_table(flash, wdt, params.part_offset, &mut cursor, &mut sector_buf)?;

    flash
        .erase_sector_for_encryption(cursor.backup_sector)
        .map_err(|_| BootError::FlashEncryptionFailed)?;
    flash
        .erase_sector_for_encryption(cursor.journal_sector)
        .map_err(|_| BootError::FlashEncryptionFailed)?;
    efuse
        .burn_flash_crypt_cnt_bit(next_bit)
        .map_err(|_| BootError::FlashEncryptionFailed)?;
    apply_flash_encryption_lockouts(efuse, params.mode)?;
    emit_boot_log(log, BootLogLevel::Info, "I: boot: flash enc done");
    Ok(FlashEncryptionStatus::MigratedAndRebootRequired)
}

/// Performs brownout-idempotent in-place flash encryption using the default
/// ESP32 bootloader offset (`0x1000`), backing up each plaintext sector to
/// `part_offset - 0x2000` and logging slots to `part_offset - 0x1000`.
///
/// # Errors
/// Returns [`BootError::FlashEncryptionFailed`] if any flash or eFuse step
/// fails.
pub fn migrate_flash_encryption_idempotent<
    F: FlashIo,
    E: EfuseControl,
    W: WdtMmio,
    L: BootLogSink,
>(
    flash: &mut F,
    efuse: &mut E,
    wdt: &mut W,
    log: &mut L,
    layout: &PartitionLayout,
    part_offset: u32,
    mode: FlashEncReleaseMode,
) -> Result<FlashEncryptionStatus, BootError> {
    let params = FlashEncMigrationParams {
        boot_offset: BOOTLOADER_FLASH_OFFSET,
        part_offset,
        mode,
    };
    migrate_flash_encryption_idempotent_for_soc(flash, efuse, wdt, log, layout, params)
}

/// Applies Development or Release mode eFuse security lockouts.
///
/// In `Release` mode, `DIS_DOWNLOAD_MODE` / `DISABLE_DL_*` in `EFUSE_BLK0` are
/// burned strictly before `write_protect_flash_crypt_cnt` to avoid the ESP32
/// ECO3 shareable write-protect ordering hazard.
///
/// # Errors
/// Returns [`BootError::FlashEncryptionFailed`] if eFuse programming fails or
/// Flash Encryption is not active when applying lockouts.
pub fn apply_flash_encryption_lockouts<E: EfuseControl>(
    efuse: &mut E,
    mode: FlashEncReleaseMode,
) -> Result<(), BootError> {
    if matches!(mode, FlashEncReleaseMode::Disabled) {
        return Ok(());
    }
    ensure(
        is_flash_encryption_enabled(efuse.read_flash_crypt_cnt()),
        BootError::FlashEncryptionFailed,
    )?;
    let lockouts = match mode {
        FlashEncReleaseMode::Disabled => return Ok(()),
        FlashEncReleaseMode::Development => EfuseSecurityLockouts {
            bits: EfuseSecurityLockouts::DISABLE_DL_DECRYPT
                | EfuseSecurityLockouts::DISABLE_DL_CACHE
                | EfuseSecurityLockouts::ENABLE_SECURITY_DOWNLOAD,
        },
        FlashEncReleaseMode::Release => EfuseSecurityLockouts {
            bits: EfuseSecurityLockouts::DISABLE_DL_ENCRYPT
                | EfuseSecurityLockouts::DISABLE_DL_DECRYPT
                | EfuseSecurityLockouts::DISABLE_DL_CACHE
                | EfuseSecurityLockouts::DISABLE_JTAG
                | EfuseSecurityLockouts::DISABLE_ROM_DL_MODE
                | EfuseSecurityLockouts::SATURATE_CRYPT_CNT,
        },
    };
    efuse
        .burn_security_lockouts(lockouts)
        .map_err(|_| BootError::FlashEncryptionFailed)?;
    if matches!(mode, FlashEncReleaseMode::Release) {
        efuse
            .write_protect_flash_crypt_cnt()
            .map_err(|_| BootError::FlashEncryptionFailed)?;
    }
    ensure(
        is_flash_encryption_enabled(efuse.read_flash_crypt_cnt()),
        BootError::FlashEncryptionFailed,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boot::{BootLogLevel, BootLogSink, FlashEncryptionStatus};
    use crate::config::FlashEncReleaseMode;
    use crate::partitions::{
        parse_partition_table, PartitionError, PartitionLayout, PartitionSpan,
        MAX_ENCRYPTED_DATA_PARTITIONS, PARTITION_TABLE_MAX_BYTES,
    };
    use crate::rom_boundary::{
        EfuseControl, FlashError, FlashIo, MockEfuse, MockFlash, FLASH_SECTOR_SIZE,
    };
    use crate::wdt::{WdtMmio, WdtReg};

    struct NoopLog;
    impl BootLogSink for NoopLog {
        fn log_boot(&mut self, _level: BootLogLevel, _msg: &str) {}
    }

    struct NoopWdt;
    impl WdtMmio for NoopWdt {
        fn read_u32(&self, _reg: WdtReg) -> u32 {
            0
        }
        fn write_u32(&mut self, _reg: WdtReg, _val: u32) {}
    }

    struct FaultInjectFlash<const SLOTS: usize> {
        sectors: [[u8; FLASH_SECTOR_SIZE]; SLOTS],
        fail_after_encrypted_writes: Option<usize>,
        encrypted_write_count: usize,
        sector_encrypt_counts: [u32; SLOTS],
        boot_sector_encrypt_counts: [u32; SLOTS],
    }

    impl<const SLOTS: usize> FaultInjectFlash<SLOTS> {
        fn new(fail_after_encrypted_writes: Option<usize>) -> Self {
            Self {
                sectors: [[0xFFu8; FLASH_SECTOR_SIZE]; SLOTS],
                fail_after_encrypted_writes,
                encrypted_write_count: 0,
                sector_encrypt_counts: [0u32; SLOTS],
                boot_sector_encrypt_counts: [0u32; SLOTS],
            }
        }

        fn write_raw(&mut self, offset: u32, data: &[u8]) {
            let start = offset as usize;
            for (i, &b) in data.iter().enumerate() {
                let curr = start + i;
                self.sectors[curr / FLASH_SECTOR_SIZE][curr % FLASH_SECTOR_SIZE] = b;
            }
        }

        fn encrypt_byte(addr: usize, b: u8) -> u8 {
            b ^ ((addr.wrapping_mul(31) ^ 0xA5) as u8)
        }
    }

    impl<const SLOTS: usize> FlashIo for FaultInjectFlash<SLOTS> {
        fn capacity_bytes(&self) -> u32 {
            (SLOTS * FLASH_SECTOR_SIZE) as u32
        }
        fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
            self.read_raw_ciphertext(offset, buf)
        }
        fn read_raw_ciphertext(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
            let start = offset as usize;
            let total = SLOTS * FLASH_SECTOR_SIZE;
            if start + buf.len() > total {
                return Err(FlashError::OutOfBounds);
            }
            for (i, out) in buf.iter_mut().enumerate() {
                let curr = start + i;
                *out = self.sectors[curr / FLASH_SECTOR_SIZE][curr % FLASH_SECTOR_SIZE];
            }
            Ok(())
        }
        fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
            let start = offset as usize;
            let total = SLOTS * FLASH_SECTOR_SIZE;
            if start + data.len() > total {
                return Err(FlashError::OutOfBounds);
            }
            for (i, &b) in data.iter().enumerate() {
                let curr = start + i;
                self.sectors[curr / FLASH_SECTOR_SIZE][curr % FLASH_SECTOR_SIZE] &= b;
            }
            Ok(())
        }
        fn write_journal_sector(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
            self.write(offset, data)
        }
        fn write_encrypted(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
            if let Some(limit) = self.fail_after_encrypted_writes {
                if self.encrypted_write_count >= limit {
                    return Err(FlashError::WriteFailed);
                }
            }
            self.encrypted_write_count += 1;
            let start = offset as usize;
            let sector = start / FLASH_SECTOR_SIZE;
            if start.is_multiple_of(FLASH_SECTOR_SIZE) {
                self.sector_encrypt_counts[sector] += 1;
            }
            for (i, &b) in data.iter().enumerate() {
                let curr = start + i;
                self.sectors[curr / FLASH_SECTOR_SIZE][curr % FLASH_SECTOR_SIZE] &=
                    Self::encrypt_byte(curr, b);
            }
            Ok(())
        }
        fn write_encrypted_boot_region(
            &mut self,
            offset: u32,
            data: &[u8],
        ) -> Result<(), FlashError> {
            let start = offset as usize;
            let sector = start / FLASH_SECTOR_SIZE;
            if start.is_multiple_of(FLASH_SECTOR_SIZE) {
                self.boot_sector_encrypt_counts[sector] += 1;
            }
            for (i, &b) in data.iter().enumerate() {
                let curr = start + i;
                self.sectors[curr / FLASH_SECTOR_SIZE][curr % FLASH_SECTOR_SIZE] &=
                    Self::encrypt_byte(curr, b);
            }
            Ok(())
        }
        fn erase_sector(&mut self, sector: u32) -> Result<(), FlashError> {
            let idx = sector as usize;
            if idx >= SLOTS {
                return Err(FlashError::OutOfBounds);
            }
            self.sectors[idx].fill(0xFF);
            Ok(())
        }
        fn erase_sector_for_encryption(&mut self, sector: u32) -> Result<(), FlashError> {
            self.erase_sector(sector)
        }
    }

    #[test]
    fn brownout_mid_sector_recovers_plaintext_from_backup_without_data_loss() {
        const PART_OFFSET: u32 = 0xD000;
        const BACKUP_OFFSET: u32 = PART_OFFSET - 0x2000;
        const JOURNAL_OFFSET: u32 = PART_OFFSET - 0x1000;
        const FACTORY_OFFSET: u32 = 0x1_0000;
        const NVS_OFFSET: u32 = 0x1_2000;

        // Fail right after erase of NVS sector 3 (6th encrypted write fails).
        let mut flash = FaultInjectFlash::<64>::new(Some(5));
        flash.write_raw(0x1000, &[0xE9u8; 64]);
        flash.write_raw(PART_OFFSET, &[0xAAu8, 0x50]);
        flash.write_raw(FACTORY_OFFSET, &[0xE9u8; 64]);
        for s in 0..6u32 {
            let off = NVS_OFFSET + s * 0x1000;
            flash.write_raw(off, &[s as u8 + 1; 64]);
        }

        let mut layout = PartitionLayout::empty();
        layout.factory = Some(PartitionSpan {
            offset: FACTORY_OFFSET,
            size: 0x2000,
        });
        layout.encrypted_data[0] = Some(PartitionSpan {
            offset: NVS_OFFSET,
            size: 0x6000,
        });
        layout.encrypted_data_count = 1;

        let mut efuse = MockEfuse::new();
        let mut wdt = NoopWdt;
        let mut log = NoopLog;

        let err = migrate_flash_encryption_idempotent(
            &mut flash,
            &mut efuse,
            &mut wdt,
            &mut log,
            &layout,
            PART_OFFSET,
            FlashEncReleaseMode::Development,
        )
        .unwrap_err();
        assert_eq!(err, BootError::FlashEncryptionFailed);
        assert_eq!(efuse.read_flash_crypt_cnt(), 0);

        // Target sector 21 (NVS sec 3) was erased to 0xFF before brownout.
        assert!(flash.sectors[21].iter().all(|&b| b == 0xFF));
        // Backup sector still holds the intact plaintext `[4u8; 64]`.
        assert_eq!(
            &flash.sectors[(BACKUP_OFFSET / 0x1000) as usize][0..64],
            &[4u8; 64]
        );

        // Reboot and resume migration without fault injection.
        flash.fail_after_encrypted_writes = None;
        let status = migrate_flash_encryption_idempotent(
            &mut flash,
            &mut efuse,
            &mut wdt,
            &mut log,
            &layout,
            PART_OFFSET,
            FlashEncReleaseMode::Development,
        )
        .unwrap();
        assert_eq!(status, FlashEncryptionStatus::MigratedAndRebootRequired);

        // Every factory + NVS sector was encrypted exactly once.
        for (sec, &count) in flash
            .sector_encrypt_counts
            .iter()
            .enumerate()
            .take(24)
            .skip(16)
        {
            assert_eq!(count, 1, "sector {sec}");
        }

        // NVS sec 3 ciphertext must decrypt to original `[4u8; 64]`, not 0xFF.
        let mut decrypted_sec3 = [0u8; 64];
        let sec3_base = (NVS_OFFSET + 3 * 0x1000) as usize;
        for (i, dst) in decrypted_sec3.iter_mut().enumerate() {
            *dst = FaultInjectFlash::<64>::encrypt_byte(sec3_base + i, flash.sectors[21][i]);
        }
        assert_eq!(decrypted_sec3, [4u8; 64]);

        // Both backup and journal sectors are erased to 0xFF before burning eFuse.
        let mut journal_tail = [0u8; 64];
        flash
            .read_raw_ciphertext(JOURNAL_OFFSET, &mut journal_tail)
            .unwrap();
        assert!(journal_tail.iter().all(|&b| b == 0xFF));
        let mut backup_tail = [0u8; 64];
        flash
            .read_raw_ciphertext(BACKUP_OFFSET, &mut backup_tail)
            .unwrap();
        assert!(backup_tail.iter().all(|&b| b == 0xFF));
        assert!(crate::rom_boundary::is_flash_encryption_enabled(
            efuse.read_flash_crypt_cnt()
        ));
    }

    #[test]
    fn test_partition_and_soc_boot_offsets_0x0000_and_0x2000_are_encrypted() {
        for boot_offset in [0x0000u32, 0x2000u32] {
            let part_offset = 0xD000u32;
            let test_offset = 0x1_0000u32;
            let mut flash = FaultInjectFlash::<64>::new(None);
            flash.write_raw(boot_offset, &[0xE9u8; 64]);
            flash.write_raw(part_offset, &[0xAAu8, 0x50]);
            flash.write_raw(test_offset, &[0xE9u8; 64]);

            let mut layout = PartitionLayout::empty();
            layout.test = Some(PartitionSpan {
                offset: test_offset,
                size: 0x2000,
            });

            let mut efuse = MockEfuse::new();
            let mut wdt = NoopWdt;
            let mut log = NoopLog;
            let params = FlashEncMigrationParams {
                boot_offset,
                part_offset,
                mode: FlashEncReleaseMode::Development,
            };
            let status = migrate_flash_encryption_idempotent_for_soc(
                &mut flash, &mut efuse, &mut wdt, &mut log, &layout, params,
            )
            .unwrap();
            assert_eq!(status, FlashEncryptionStatus::MigratedAndRebootRequired);

            // Both sectors of layout.test were encrypted exactly once.
            assert_eq!(flash.sector_encrypt_counts[16], 1);
            assert_eq!(flash.sector_encrypt_counts[17], 1);
            // Partition table and all 7 bootloader sectors were encrypted.
            assert_eq!(
                flash.boot_sector_encrypt_counts[(part_offset / 0x1000) as usize],
                1
            );
            let boot_first = (boot_offset / 0x1000) as usize;
            for sec in boot_first..(boot_first + 7) {
                assert_eq!(
                    flash.boot_sector_encrypt_counts[sec], 1,
                    "boot_offset={boot_offset:#x} sec={sec}"
                );
            }
        }
    }

    fn build_part_table_with_encrypted_data(count: usize) -> [u8; PARTITION_TABLE_MAX_BYTES] {
        let mut table = [0xFFu8; PARTITION_TABLE_MAX_BYTES];
        let mut f_entry = [0u8; 32];
        f_entry[0..2].copy_from_slice(&[0xAA, 0x50]);
        f_entry[2] = 0x00;
        f_entry[3] = 0x00;
        f_entry[4..8].copy_from_slice(&0x1_0000u32.to_le_bytes());
        f_entry[8..12].copy_from_slice(&0x1_0000u32.to_le_bytes());
        table[0..32].copy_from_slice(&f_entry);

        for i in 0..count {
            let off = (i + 1) * 32;
            let mut d_entry = [0u8; 32];
            d_entry[0..2].copy_from_slice(&[0xAA, 0x50]);
            d_entry[2] = 0x01;
            d_entry[3] = 0x02;
            let p_off = 0x2_0000u32 + (i as u32) * 0x1000;
            d_entry[4..8].copy_from_slice(&p_off.to_le_bytes());
            d_entry[8..12].copy_from_slice(&0x1000u32.to_le_bytes());
            d_entry[28..32].copy_from_slice(&1u32.to_le_bytes());
            table[off..off + 32].copy_from_slice(&d_entry);
        }

        let md5_off = (count + 1) * 32;
        let md5 = crate::partitions::encode_md5_entry(&table[0..md5_off]);
        table[md5_off..md5_off + 32].copy_from_slice(&md5);
        table
    }

    #[test]
    fn partition_table_32_encrypted_data_succeeds_33_fails_closed() {
        assert_eq!(MAX_ENCRYPTED_DATA_PARTITIONS, 32);
        let mut flash32 = MockFlash::<16>::new();
        let table32 = build_part_table_with_encrypted_data(32);
        flash32.write_raw(0x8000, &table32).unwrap();
        let layout = parse_partition_table(&mut flash32).unwrap();
        assert_eq!(layout.encrypted_data_count, 32);

        let mut flash33 = MockFlash::<16>::new();
        let table33 = build_part_table_with_encrypted_data(33);
        flash33.write_raw(0x8000, &table33).unwrap();
        let err = parse_partition_table(&mut flash33).unwrap_err();
        assert_eq!(err, PartitionError::TooManyEncryptedPartitions);
    }

    #[test]
    fn development_lockouts_preserve_uart_download_and_release_orders_wp_last() {
        let mut dev_efuse = MockEfuse::new();
        dev_efuse.flash_crypt_cnt = 0x01;
        apply_flash_encryption_lockouts(&mut dev_efuse, FlashEncReleaseMode::Development).unwrap();
        assert!(dev_efuse
            .recorded_lockouts
            .contains(EfuseSecurityLockouts::DISABLE_DL_DECRYPT));
        assert!(dev_efuse
            .recorded_lockouts
            .contains(EfuseSecurityLockouts::DISABLE_DL_CACHE));
        assert!(!dev_efuse
            .recorded_lockouts
            .contains(EfuseSecurityLockouts::DISABLE_DL_ENCRYPT));
        assert!(!dev_efuse
            .recorded_lockouts
            .contains(EfuseSecurityLockouts::DISABLE_ROM_DL_MODE));
        assert!(!dev_efuse
            .recorded_lockouts
            .contains(EfuseSecurityLockouts::WRITE_PROTECT_CRYPT_CNT));
        assert_eq!(dev_efuse.read_flash_crypt_cnt(), 0x01);

        let mut rel_efuse = MockEfuse::new();
        rel_efuse.flash_crypt_cnt = 0x01;
        apply_flash_encryption_lockouts(&mut rel_efuse, FlashEncReleaseMode::Release).unwrap();
        assert!(rel_efuse
            .recorded_lockouts
            .contains(EfuseSecurityLockouts::DISABLE_DL_ENCRYPT));
        assert!(rel_efuse
            .recorded_lockouts
            .contains(EfuseSecurityLockouts::DISABLE_DL_DECRYPT));
        assert!(rel_efuse
            .recorded_lockouts
            .contains(EfuseSecurityLockouts::DISABLE_DL_CACHE));
        assert!(rel_efuse
            .recorded_lockouts
            .contains(EfuseSecurityLockouts::DISABLE_JTAG));
        assert!(rel_efuse
            .recorded_lockouts
            .contains(EfuseSecurityLockouts::DISABLE_ROM_DL_MODE));
        assert!(rel_efuse
            .recorded_lockouts
            .contains(EfuseSecurityLockouts::SATURATE_CRYPT_CNT));
        assert!(rel_efuse
            .recorded_lockouts
            .contains(EfuseSecurityLockouts::WRITE_PROTECT_CRYPT_CNT));
        assert_eq!(rel_efuse.read_flash_crypt_cnt(), 0x7F);
        assert!(rel_efuse.dl_lockouts_burned_seq < rel_efuse.wp_crypt_cnt_burned_seq);

        let mut xts_efuse = MockEfuse::new();
        xts_efuse.crypt_scheme = FlashCryptScheme::XtsAes128Cnt3;
        xts_efuse.flash_crypt_cnt = 0x01;
        apply_flash_encryption_lockouts(&mut xts_efuse, FlashEncReleaseMode::Release).unwrap();
        assert_eq!(xts_efuse.read_flash_crypt_cnt(), 0x07);
    }
}
