//! Brownout-atomic Flash Encryption migration, two-phase `4 KiB` plaintext
//! backup + journal, and eFuse security lockouts.

use crate::boot::{emit_boot_log, BootError, BootLogLevel, BootLogSink, FlashEncryptionStatus};
use crate::config::FlashEncReleaseMode;
use crate::efuse_ecc::{next_crypt_cnt_bit_for_scheme, FlashCryptScheme};
use crate::otadata::crc32_le;
use crate::partitions::{PartitionLayout, PartitionSpan};
use crate::rom_boundary::{
    is_flash_encryption_enabled, AlignedSectorBuf, EfuseControl, EfuseSecurityLockouts,
    FlashDecryptState, FlashError, FlashIo, BOOTLOADER_FLASH_OFFSET, BOOTLOADER_REGION_SIZE,
    EFUSE_FLASH_CRYPT_CONFIG_MAX, FLASH_SECTOR_SIZE, FLASH_SECTOR_SIZE_U32,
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

/// Magic tag `"ENCG"` stored in slot 0 of an active ping-pong journal sector
/// together with its monotonic generation counter.
const ENC_JOURNAL_GEN_MAGIC: u32 = 0x454E_4347;

/// Minimum slots required when starting an `Intent` record (`Intent` + `Commit`
/// plus one retry slot for a torn `Commit` write).
const INTENT_SLOTS_NEEDED: usize = 3;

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
    generation: u32,
    next_slot: usize,
    past_resume: bool,
    resume: Option<ResumePoint>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SectorJournalState {
    generation: u32,
    next_slot: usize,
    last_valid: EncJournalEntry,
}

#[derive(Debug, Clone, Copy)]
struct EncryptSpanRequest<'a> {
    span: PartitionSpan,
    write_mode: RegionWriteMode,
    magic: Option<&'a [u8]>,
}

/// Returns the minimum partition-table flash offset that reserves two `4 KiB`
/// crash-recovery sectors (`backup` + `journal`) directly below `part_offset`.
#[must_use]
pub(crate) const fn min_journal_part_offset(boot_offset: u32) -> u32 {
    boot_offset
        .saturating_add(BOOTLOADER_REGION_SIZE)
        .saturating_add(2 * FLASH_SECTOR_SIZE_U32)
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
    let min_part_offset = min_journal_part_offset(boot_offset);
    ensure(
        part_offset >= min_part_offset,
        BootError::FlashEncryptionFailed,
    )?;
    Ok(())
}

fn validate_cursor_sectors(cursor: &JournalCursor) -> Result<(), BootError> {
    ensure(cursor.journal_sector >= 1, BootError::FlashEncryptionFailed)?;
    ensure(cursor.backup_sector >= 1, BootError::FlashEncryptionFailed)?;
    ensure(
        cursor.journal_sector.abs_diff(cursor.backup_sector) == 1,
        BootError::FlashEncryptionFailed,
    )?;
    Ok(())
}

fn encode_journal_gen_header(generation: u32) -> Result<[u8; 16], BootError> {
    ensure(generation >= 1, BootError::FlashEncryptionFailed)?;
    let mut out = [0u8; 16];
    let head = out.get_mut(0..12).ok_or(BootError::FlashEncryptionFailed)?;
    let magic_bytes = ENC_JOURNAL_GEN_MAGIC.to_le_bytes();
    let gen_bytes = generation.to_le_bytes();
    head.get_mut(0..4)
        .ok_or(BootError::FlashEncryptionFailed)?
        .copy_from_slice(&magic_bytes);
    head.get_mut(4..8)
        .ok_or(BootError::FlashEncryptionFailed)?
        .copy_from_slice(&gen_bytes);
    head.get_mut(8..12)
        .ok_or(BootError::FlashEncryptionFailed)?
        .copy_from_slice(&0u32.to_le_bytes());
    let crc = crc32_le(0xFFFF_FFFF, head);
    out.get_mut(12..16)
        .ok_or(BootError::FlashEncryptionFailed)?
        .copy_from_slice(&crc.to_le_bytes());
    Ok(out)
}

fn decode_journal_gen_header(raw: &[u8; 16]) -> Option<u32> {
    let magic = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let generation = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    let reserved = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    let crc = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
    if magic != ENC_JOURNAL_GEN_MAGIC || generation == 0 || reserved != 0 {
        return None;
    }
    if crc32_le(0xFFFF_FFFF, &raw[0..12]) != crc {
        return None;
    }
    Some(generation)
}

fn scan_journal_sector_state<F: FlashIo>(
    flash: &mut F,
    sector_offset: u32,
    min_boot_offset: u32,
    sector_buf: &mut AlignedSectorBuf,
) -> Result<Option<SectorJournalState>, BootError> {
    ensure(
        sector_offset >= min_boot_offset,
        BootError::FlashEncryptionFailed,
    )?;
    ensure(
        sector_offset.is_multiple_of(FLASH_SECTOR_SIZE_U32),
        BootError::FlashEncryptionFailed,
    )?;
    flash
        .read_raw_ciphertext(sector_offset, &mut sector_buf.bytes)
        .map_err(|_| BootError::FlashEncryptionFailed)?;

    let mut hdr_raw = [0u8; 16];
    let hdr_src = sector_buf
        .bytes
        .get(0..16)
        .ok_or(BootError::FlashEncryptionFailed)?;
    hdr_raw.copy_from_slice(hdr_src);
    let Some(generation) = decode_journal_gen_header(&hdr_raw) else {
        return Ok(None);
    };

    let mut last_valid: Option<EncJournalEntry> = None;
    let mut next_slot = 1usize;
    ensure(generation >= 1, BootError::FlashEncryptionFailed)?;
    for slot_idx in 1..ENC_JOURNAL_SLOTS_PER_SECTOR {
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
    ensure(
        (1..=ENC_JOURNAL_SLOTS_PER_SECTOR).contains(&next_slot),
        BootError::FlashEncryptionFailed,
    )?;

    Ok(last_valid.map(|entry| SectorJournalState {
        generation,
        next_slot,
        last_valid: entry,
    }))
}

fn build_cursor_from_selected(
    boot_offset: u32,
    journal_offset: u32,
    backup_offset: u32,
    selected: Option<SectorJournalState>,
) -> Result<JournalCursor, BootError> {
    ensure(
        journal_offset.is_multiple_of(FLASH_SECTOR_SIZE_U32) && journal_offset >= boot_offset,
        BootError::FlashEncryptionFailed,
    )?;
    ensure(
        backup_offset.is_multiple_of(FLASH_SECTOR_SIZE_U32) && backup_offset >= boot_offset,
        BootError::FlashEncryptionFailed,
    )?;
    ensure(
        journal_offset != backup_offset,
        BootError::FlashEncryptionFailed,
    )?;
    let journal_sector = journal_offset / FLASH_SECTOR_SIZE_U32;
    let backup_sector = backup_offset / FLASH_SECTOR_SIZE_U32;
    let resume = selected.map(|st| ResumePoint {
        part_offset: st.last_valid.part_offset,
        next_sector_idx: st.last_valid.next_sector_idx,
        pending_intent: st.last_valid.is_intent(),
    });
    let cursor = JournalCursor {
        boot_offset,
        backup_offset,
        backup_sector,
        journal_offset,
        journal_sector,
        generation: selected.map_or(0, |st| st.generation),
        next_slot: selected.map_or(0, |st| st.next_slot),
        past_resume: resume.is_none(),
        resume,
    };
    validate_cursor_sectors(&cursor)?;
    Ok(cursor)
}

fn load_journal_cursor<F: FlashIo>(
    flash: &mut F,
    boot_offset: u32,
    part_offset: u32,
    sector_buf: &mut AlignedSectorBuf,
) -> Result<JournalCursor, BootError> {
    validate_migration_geometry(boot_offset, part_offset)?;
    let sector_b_offset = part_offset
        .checked_sub(FLASH_SECTOR_SIZE_U32)
        .ok_or(BootError::FlashEncryptionFailed)?;
    let sector_a_offset = sector_b_offset
        .checked_sub(FLASH_SECTOR_SIZE_U32)
        .ok_or(BootError::FlashEncryptionFailed)?;
    ensure(
        sector_b_offset > sector_a_offset,
        BootError::FlashEncryptionFailed,
    )?;
    ensure(
        sector_a_offset >= boot_offset,
        BootError::FlashEncryptionFailed,
    )?;

    let state_a = scan_journal_sector_state(flash, sector_a_offset, boot_offset, sector_buf)?;
    let state_b = scan_journal_sector_state(flash, sector_b_offset, boot_offset, sector_buf)?;

    match (state_a, state_b) {
        (None, None) => {
            build_cursor_from_selected(boot_offset, sector_b_offset, sector_a_offset, None)
        }
        (Some(a), None) => {
            build_cursor_from_selected(boot_offset, sector_a_offset, sector_b_offset, Some(a))
        }
        (None, Some(b)) => {
            build_cursor_from_selected(boot_offset, sector_b_offset, sector_a_offset, Some(b))
        }
        (Some(a), Some(b)) => {
            ensure(
                a.generation != b.generation,
                BootError::FlashEncryptionFailed,
            )?;
            if a.generation > b.generation {
                build_cursor_from_selected(boot_offset, sector_a_offset, sector_b_offset, Some(a))
            } else {
                build_cursor_from_selected(boot_offset, sector_b_offset, sector_a_offset, Some(b))
            }
        }
    }
}

fn rotate_journal_sector<F: FlashIo, W: WdtMmio>(
    flash: &mut F,
    wdt: &mut W,
    cursor: &mut JournalCursor,
    part_offset: u32,
    next_sector_idx: u32,
) -> Result<(), BootError> {
    validate_cursor_sectors(cursor)?;
    ensure(cursor.generation >= 1, BootError::FlashEncryptionFailed)?;
    ensure(cursor.next_slot >= 2, BootError::FlashEncryptionFailed)?;
    ensure(
        cursor.journal_offset != cursor.backup_offset,
        BootError::FlashEncryptionFailed,
    )?;
    ensure(
        part_offset.is_multiple_of(FLASH_SECTOR_SIZE_U32),
        BootError::FlashEncryptionFailed,
    )?;
    ensure(
        part_offset >= cursor.boot_offset,
        BootError::FlashEncryptionFailed,
    )?;

    let new_gen = cursor
        .generation
        .checked_add(1)
        .ok_or(BootError::FlashEncryptionFailed)?;
    let new_journal_sector = cursor.backup_sector;
    let new_journal_offset = cursor.backup_offset;
    let old_journal_sector = cursor.journal_sector;
    let old_journal_offset = cursor.journal_offset;

    rtc_wdt_feed(wdt);
    flash
        .erase_sector_for_encryption(new_journal_sector)
        .map_err(|_| BootError::FlashEncryptionFailed)?;
    let header_bytes = encode_journal_gen_header(new_gen)?;
    flash
        .write_journal_sector(new_journal_offset, &header_bytes)
        .map_err(|_| BootError::FlashEncryptionFailed)?;

    let checkpoint_off = new_journal_offset
        .checked_add(16)
        .ok_or(BootError::FlashEncryptionFailed)?;
    let checkpoint = EncJournalEntry::new(part_offset, next_sector_idx);
    flash
        .write_journal_sector(checkpoint_off, &checkpoint.to_bytes())
        .map_err(|_| BootError::FlashEncryptionFailed)?;

    rtc_wdt_feed(wdt);
    flash
        .erase_sector_for_encryption(old_journal_sector)
        .map_err(|_| BootError::FlashEncryptionFailed)?;

    cursor.backup_offset = old_journal_offset;
    cursor.backup_sector = old_journal_sector;
    cursor.journal_offset = new_journal_offset;
    cursor.journal_sector = new_journal_sector;
    cursor.generation = new_gen;
    cursor.next_slot = 2;
    Ok(())
}

fn ensure_journal_initialized<F: FlashIo, W: WdtMmio>(
    flash: &mut F,
    wdt: &mut W,
    cursor: &mut JournalCursor,
) -> Result<(), BootError> {
    validate_cursor_sectors(cursor)?;
    if cursor.generation >= 1 {
        return Ok(());
    }
    ensure(cursor.next_slot == 0, BootError::FlashEncryptionFailed)?;
    ensure(
        cursor.journal_offset.is_multiple_of(FLASH_SECTOR_SIZE_U32),
        BootError::FlashEncryptionFailed,
    )?;
    ensure(
        cursor.journal_offset >= cursor.boot_offset,
        BootError::FlashEncryptionFailed,
    )?;
    rtc_wdt_feed(wdt);
    flash
        .erase_sector_for_encryption(cursor.journal_sector)
        .map_err(|_| BootError::FlashEncryptionFailed)?;
    let header_bytes = encode_journal_gen_header(1)?;
    flash
        .write_journal_sector(cursor.journal_offset, &header_bytes)
        .map_err(|_| BootError::FlashEncryptionFailed)?;
    cursor.generation = 1;
    cursor.next_slot = 1;
    Ok(())
}

fn append_journal_record<F: FlashIo, W: WdtMmio>(
    flash: &mut F,
    wdt: &mut W,
    cursor: &mut JournalCursor,
    kind: JournalRecordKind,
    part_offset: u32,
    sector_idx: u32,
) -> Result<(), BootError> {
    validate_cursor_sectors(cursor)?;
    ensure(
        part_offset.is_multiple_of(FLASH_SECTOR_SIZE_U32),
        BootError::FlashEncryptionFailed,
    )?;
    ensure(
        part_offset >= cursor.boot_offset,
        BootError::FlashEncryptionFailed,
    )?;
    ensure(
        cursor.next_slot <= ENC_JOURNAL_SLOTS_PER_SECTOR,
        BootError::FlashEncryptionFailed,
    )?;
    ensure_journal_initialized(flash, wdt, cursor)?;
    ensure(cursor.generation >= 1, BootError::FlashEncryptionFailed)?;

    let slots_needed = match kind {
        JournalRecordKind::Intent => INTENT_SLOTS_NEEDED,
        JournalRecordKind::Commit => 1,
    };
    if cursor.next_slot + slots_needed > ENC_JOURNAL_SLOTS_PER_SECTOR {
        ensure(
            matches!(kind, JournalRecordKind::Commit),
            BootError::FlashEncryptionFailed,
        )?;
        return rotate_journal_sector(flash, wdt, cursor, part_offset, sector_idx);
    }

    let slot_u32 = u32::try_from(cursor.next_slot).map_err(|_| BootError::FlashEncryptionFailed)?;
    let slot_byte_off = slot_u32
        .checked_mul(16)
        .ok_or(BootError::FlashEncryptionFailed)?;
    let slot_off = cursor
        .journal_offset
        .checked_add(slot_byte_off)
        .ok_or(BootError::FlashEncryptionFailed)?;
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

fn checked_target_sector_addr(
    span_offset: u32,
    sec_idx: u32,
    min_boot_offset: u32,
) -> Result<u32, BootError> {
    let byte_off = sec_idx
        .checked_mul(FLASH_SECTOR_SIZE_U32)
        .ok_or(BootError::FlashEncryptionFailed)?;
    let target_addr = span_offset
        .checked_add(byte_off)
        .ok_or(BootError::FlashEncryptionFailed)?;
    ensure(
        target_addr.is_multiple_of(FLASH_SECTOR_SIZE_U32),
        BootError::FlashEncryptionFailed,
    )?;
    ensure(
        target_addr >= min_boot_offset,
        BootError::FlashEncryptionFailed,
    )?;
    Ok(target_addr)
}

fn prepare_sector_plaintext<F: FlashIo, W: WdtMmio>(
    flash: &mut F,
    wdt: &mut W,
    cursor: &mut JournalCursor,
    span_offset: u32,
    sec_idx: u32,
    prep_mode: SectorPrepMode,
    sector_buf: &mut AlignedSectorBuf,
) -> Result<(), BootError> {
    let target_addr = checked_target_sector_addr(span_offset, sec_idx, cursor.boot_offset)?;
    validate_cursor_sectors(cursor)?;
    ensure(
        span_offset.is_multiple_of(FLASH_SECTOR_SIZE_U32),
        BootError::FlashEncryptionFailed,
    )?;
    ensure(
        span_offset >= cursor.boot_offset,
        BootError::FlashEncryptionFailed,
    )?;
    ensure(
        cursor.journal_offset != cursor.backup_offset,
        BootError::FlashEncryptionFailed,
    )?;
    if matches!(prep_mode, SectorPrepMode::RecoverFromBackup) {
        // Recover original plaintext from backup after mid-sector brownout.
        flash
            .read_raw_ciphertext(cursor.backup_offset, &mut sector_buf.bytes)
            .map_err(|_| BootError::FlashEncryptionFailed)?;
        return Ok(());
    }
    if cursor.generation >= 1
        && cursor.next_slot + INTENT_SLOTS_NEEDED > ENC_JOURNAL_SLOTS_PER_SECTOR
    {
        rotate_journal_sector(flash, wdt, cursor, span_offset, sec_idx)?;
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
        wdt,
        cursor,
        JournalRecordKind::Intent,
        span_offset,
        sec_idx,
    )
}

fn commit_encrypted_sector<F: FlashIo, W: WdtMmio>(
    flash: &mut F,
    wdt: &mut W,
    cursor: &mut JournalCursor,
    span_offset: u32,
    sec_idx: u32,
    prep_mode: SectorPrepMode,
) -> Result<(), BootError> {
    validate_cursor_sectors(cursor)?;
    ensure(cursor.generation >= 1, BootError::FlashEncryptionFailed)?;
    ensure(
        span_offset.is_multiple_of(FLASH_SECTOR_SIZE_U32),
        BootError::FlashEncryptionFailed,
    )?;
    ensure(
        span_offset >= cursor.boot_offset,
        BootError::FlashEncryptionFailed,
    )?;
    let next_sec = sec_idx
        .checked_add(1)
        .ok_or(BootError::FlashEncryptionFailed)?;
    append_journal_record(
        flash,
        wdt,
        cursor,
        JournalRecordKind::Commit,
        span_offset,
        next_sec,
    )?;
    if matches!(prep_mode, SectorPrepMode::RecoverFromBackup) {
        cursor.resume = None;
    }
    if cursor.next_slot + INTENT_SLOTS_NEEDED > ENC_JOURNAL_SLOTS_PER_SECTOR {
        rotate_journal_sector(flash, wdt, cursor, span_offset, next_sec)?;
    }
    Ok(())
}

fn encrypt_sector_atomic<F: FlashIo, W: WdtMmio>(
    flash: &mut F,
    wdt: &mut W,
    cursor: &mut JournalCursor,
    span_offset: u32,
    sec_idx: u32,
    write_mode: RegionWriteMode,
    sector_buf: &mut AlignedSectorBuf,
) -> Result<(), BootError> {
    let target_addr = checked_target_sector_addr(span_offset, sec_idx, cursor.boot_offset)?;
    validate_cursor_sectors(cursor)?;
    ensure(
        span_offset.is_multiple_of(FLASH_SECTOR_SIZE_U32),
        BootError::FlashEncryptionFailed,
    )?;
    ensure(
        span_offset >= cursor.boot_offset,
        BootError::FlashEncryptionFailed,
    )?;
    let prep_mode = if cursor.resume.is_some_and(|rp| {
        rp.pending_intent && rp.part_offset == span_offset && rp.next_sector_idx == sec_idx
    }) {
        SectorPrepMode::RecoverFromBackup
    } else {
        SectorPrepMode::FreshBackup
    };
    prepare_sector_plaintext(
        flash,
        wdt,
        cursor,
        span_offset,
        sec_idx,
        prep_mode,
        sector_buf,
    )?;
    // Phase 2: feed watchdog, erase target, write ciphertext, and commit slot.
    rtc_wdt_feed(wdt);
    write_encrypted_sector_payload(
        flash,
        target_addr,
        cursor.boot_offset,
        write_mode,
        sector_buf,
    )
    .map_err(|_| BootError::FlashEncryptionFailed)?;
    commit_encrypted_sector(flash, wdt, cursor, span_offset, sec_idx, prep_mode)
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
    validate_cursor_sectors(cursor)?;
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
    ensure(
        start_sector <= total_sectors,
        BootError::FlashEncryptionFailed,
    )?;
    if cursor.resume.is_some_and(|rp| rp.pending_intent) {
        ensure(
            start_sector < total_sectors,
            BootError::FlashEncryptionFailed,
        )?;
    }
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
            wdt,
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
    validate_cursor_sectors(cursor)?;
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
    validate_cursor_sectors(&cursor)?;
    encrypt_layout_partitions(flash, wdt, layout, &mut cursor, &mut sector_buf)?;
    encrypt_boot_and_part_table(flash, wdt, params.part_offset, &mut cursor, &mut sector_buf)?;
    ensure(cursor.past_resume, BootError::FlashEncryptionFailed)?;
    ensure(
        cursor.resume.is_none_or(|rp| !rp.pending_intent),
        BootError::FlashEncryptionFailed,
    )?;

    rtc_wdt_feed(wdt);
    flash
        .erase_sector_for_encryption(cursor.backup_sector)
        .map_err(|_| BootError::FlashEncryptionFailed)?;
    rtc_wdt_feed(wdt);
    flash
        .erase_sector_for_encryption(cursor.journal_sector)
        .map_err(|_| BootError::FlashEncryptionFailed)?;
    efuse
        .burn_flash_crypt_cnt_bit(next_bit)
        .map_err(|_| BootError::FlashEncryptionFailed)?;
    flash.set_hardware_decryption_active(FlashDecryptState::HardwareMmapDecrypt);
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
            for (sec, &count) in flash
                .boot_sector_encrypt_counts
                .iter()
                .enumerate()
                .skip(boot_first)
                .take(7)
            {
                assert_eq!(count, 1, "boot_offset={boot_offset:#x} sec={sec}");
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

    #[test]
    fn journaled_migration_feeds_wdt_every_sector_and_rejects_unreserved_offsets() {
        struct CountingWdt {
            feeds: usize,
        }
        impl WdtMmio for CountingWdt {
            fn read_u32(&self, _reg: WdtReg) -> u32 {
                0
            }
            fn write_u32(&mut self, reg: WdtReg, val: u32) {
                if reg == WdtReg::RtcCntlWdtFeed && val == crate::wdt::RTC_CNTL_WDT_FEED {
                    self.feeds += 1;
                }
            }
        }

        // Reject every SoC boot offset when fewer than two journal sectors
        // exist below `part_offset`.
        let layout_empty = PartitionLayout::empty();
        for (boot_offset, part_offset) in [
            (0x0000u32, 0x8000u32),
            (0x1000u32, 0x8000u32),
            (0x1000u32, 0x9000u32),
            (0x2000u32, 0x9000u32),
            (0x2000u32, 0xA000u32),
        ] {
            let mut flash = FaultInjectFlash::<32>::new(None);
            let mut efuse = MockEfuse::new();
            let mut wdt = CountingWdt { feeds: 0 };
            let mut log = NoopLog;
            let params = FlashEncMigrationParams {
                boot_offset,
                part_offset,
                mode: FlashEncReleaseMode::Development,
            };
            let err = migrate_flash_encryption_idempotent_for_soc(
                &mut flash,
                &mut efuse,
                &mut wdt,
                &mut log,
                &layout_empty,
                params,
            )
            .unwrap_err();
            assert_eq!(err, BootError::FlashEncryptionFailed);
            assert_eq!(efuse.burn_count, 0);
            assert_eq!(flash.encrypted_write_count, 0);
        }

        // Verify per-sector WDT feeding across a 16-sector factory + 4-sector
        // NVS + 1-sector partition table + 7-sector bootloader migration.
        const PART_OFFSET: u32 = 0xA000;
        const FACTORY_OFFSET: u32 = 0x1_0000;
        const NVS_OFFSET: u32 = 0x2_0000;
        let mut flash = FaultInjectFlash::<64>::new(None);
        flash.write_raw(BOOTLOADER_FLASH_OFFSET, &[0xE9u8; 64]);
        flash.write_raw(PART_OFFSET, &[0xAAu8, 0x50]);
        flash.write_raw(FACTORY_OFFSET, &[0xE9u8; 64]);
        flash.write_raw(NVS_OFFSET, &[0x55u8; 64]);

        let mut layout = PartitionLayout::empty();
        layout.factory = Some(PartitionSpan {
            offset: FACTORY_OFFSET,
            size: 0x1_0000,
        });
        layout.encrypted_data[0] = Some(PartitionSpan {
            offset: NVS_OFFSET,
            size: 0x4000,
        });
        layout.encrypted_data_count = 1;

        let mut efuse = MockEfuse::new();
        let mut wdt = CountingWdt { feeds: 0 };
        let mut log = NoopLog;
        let params = FlashEncMigrationParams {
            boot_offset: BOOTLOADER_FLASH_OFFSET,
            part_offset: PART_OFFSET,
            mode: FlashEncReleaseMode::Development,
        };
        let status = migrate_flash_encryption_idempotent_for_soc(
            &mut flash, &mut efuse, &mut wdt, &mut log, &layout, params,
        )
        .unwrap();
        assert_eq!(status, FlashEncryptionStatus::MigratedAndRebootRequired);
        // 16 factory + 4 NVS + 1 partition table + 7 bootloader = 28 sectors,
        // each fed twice (before Phase 1 and Phase 2) plus 2 cleanup erases.
        assert!(
            wdt.feeds >= 58,
            "expected >= 58 WDT feeds, got {}",
            wdt.feeds
        );
    }

    const TEST_MAX_SECTORS: usize = 320;
    const TEST_HEAD_BYTES: usize = 64;
    const TEST_MAX_LOG: usize = 1024;

    struct PagedTestFlash {
        num_sectors: usize,
        journal_sectors: [[u8; FLASH_SECTOR_SIZE]; 2],
        data_heads: [[u8; TEST_HEAD_BYTES]; TEST_MAX_SECTORS],
        sector_encrypt_counts: [u32; TEST_MAX_SECTORS],
        boot_sector_encrypt_counts: [u32; TEST_MAX_SECTORS],
        journal_erase_calls: usize,
        journal_erase_history: [u32; TEST_MAX_LOG],
        journal_write_calls: usize,
        journal_write_history: [(u32, usize); TEST_MAX_LOG],
        encrypted_write_calls: usize,
        fail_on_journal_erase_call: Option<usize>,
        fail_on_journal_write_call: Option<(usize, bool)>,
        fail_on_encrypted_write_call: Option<usize>,
    }

    impl PagedTestFlash {
        fn new(num_sectors: usize) -> Self {
            assert!(num_sectors <= TEST_MAX_SECTORS);
            Self {
                num_sectors,
                journal_sectors: [[0xFFu8; FLASH_SECTOR_SIZE]; 2],
                data_heads: [[0xFFu8; TEST_HEAD_BYTES]; TEST_MAX_SECTORS],
                sector_encrypt_counts: [0u32; TEST_MAX_SECTORS],
                boot_sector_encrypt_counts: [0u32; TEST_MAX_SECTORS],
                journal_erase_calls: 0,
                journal_erase_history: [0u32; TEST_MAX_LOG],
                journal_write_calls: 0,
                journal_write_history: [(0u32, 0usize); TEST_MAX_LOG],
                encrypted_write_calls: 0,
                fail_on_journal_erase_call: None,
                fail_on_journal_write_call: None,
                fail_on_encrypted_write_call: None,
            }
        }

        fn clear_faults(&mut self) {
            self.fail_on_journal_erase_call = None;
            self.fail_on_journal_write_call = None;
            self.fail_on_encrypted_write_call = None;
        }

        fn write_raw(&mut self, offset: u32, data: &[u8]) {
            let start = offset as usize;
            for (i, &b) in data.iter().enumerate() {
                let curr = start + i;
                let sec = curr / FLASH_SECTOR_SIZE;
                let in_sec = curr % FLASH_SECTOR_SIZE;
                if sec == 8 || sec == 9 {
                    self.journal_sectors[sec - 8][in_sec] = b;
                } else if in_sec < TEST_HEAD_BYTES {
                    self.data_heads[sec][in_sec] = b;
                }
            }
        }

        fn encrypt_byte(addr: usize, b: u8) -> u8 {
            b ^ ((addr.wrapping_mul(31) ^ 0xA5) as u8)
        }

        fn seed_pattern_sectors(&mut self, base_offset: u32, sector_count: u32, first_byte: u8) {
            for s in 0..sector_count {
                let off = base_offset + s * FLASH_SECTOR_SIZE_U32;
                let mut page = [0u8; TEST_HEAD_BYTES];
                for (i, byte) in page.iter_mut().enumerate() {
                    *byte = ((s as usize).wrapping_mul(17).wrapping_add(i) & 0xFF) as u8;
                }
                page[0] = first_byte;
                page[1] = (s & 0xFF) as u8;
                page[2] = ((s >> 8) & 0xFF) as u8;
                self.write_raw(off, &page);
            }
        }

        fn verify_decrypted_pattern(
            &self,
            base_offset: u32,
            sector_count: u32,
            first_byte: u8,
            expect_boot_region: bool,
            rewritten_sector: Option<usize>,
        ) {
            for s in 0..sector_count {
                let sec = (base_offset as usize / FLASH_SECTOR_SIZE) + s as usize;
                let count = if expect_boot_region {
                    self.boot_sector_encrypt_counts[sec]
                } else {
                    self.sector_encrypt_counts[sec]
                };
                let expected_count = if rewritten_sector == Some(sec) { 2 } else { 1 };
                assert_eq!(count, expected_count, "sector {sec} encrypt count mismatch");
                let sec_base = sec * FLASH_SECTOR_SIZE;
                for (i, &head_byte) in self.data_heads[sec]
                    .iter()
                    .enumerate()
                    .take(TEST_HEAD_BYTES)
                {
                    let dec = Self::encrypt_byte(sec_base + i, head_byte);
                    let expected = match i {
                        0 => first_byte,
                        1 => (s & 0xFF) as u8,
                        2 => ((s >> 8) & 0xFF) as u8,
                        _ => ((s as usize).wrapping_mul(17).wrapping_add(i) & 0xFF) as u8,
                    };
                    assert_eq!(dec, expected, "sector {sec} byte {i} mismatch");
                }
            }
        }
    }

    impl FlashIo for PagedTestFlash {
        fn capacity_bytes(&self) -> u32 {
            (self.num_sectors * FLASH_SECTOR_SIZE) as u32
        }

        fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
            self.read_raw_ciphertext(offset, buf)
        }

        fn read_raw_ciphertext(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
            let start = offset as usize;
            let total = self.num_sectors * FLASH_SECTOR_SIZE;
            if start + buf.len() > total {
                return Err(FlashError::OutOfBounds);
            }
            for (i, out) in buf.iter_mut().enumerate() {
                let curr = start + i;
                let sec = curr / FLASH_SECTOR_SIZE;
                let in_sec = curr % FLASH_SECTOR_SIZE;
                *out = if sec == 8 || sec == 9 {
                    self.journal_sectors[sec - 8][in_sec]
                } else if in_sec < TEST_HEAD_BYTES {
                    self.data_heads[sec][in_sec]
                } else {
                    0xFF
                };
            }
            Ok(())
        }

        fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
            let start = offset as usize;
            let total = self.num_sectors * FLASH_SECTOR_SIZE;
            if start + data.len() > total {
                return Err(FlashError::OutOfBounds);
            }
            for (i, &b) in data.iter().enumerate() {
                let curr = start + i;
                let sec = curr / FLASH_SECTOR_SIZE;
                let in_sec = curr % FLASH_SECTOR_SIZE;
                if sec == 8 || sec == 9 {
                    self.journal_sectors[sec - 8][in_sec] &= b;
                } else if in_sec < TEST_HEAD_BYTES {
                    self.data_heads[sec][in_sec] &= b;
                }
            }
            Ok(())
        }

        fn write_journal_sector(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
            let call_idx = self.journal_write_calls;
            self.journal_write_calls += 1;
            if call_idx < TEST_MAX_LOG {
                self.journal_write_history[call_idx] = (offset, data.len());
            }
            if let Some((fail_idx, tear)) = self.fail_on_journal_write_call {
                if call_idx == fail_idx {
                    if tear && data.len() >= 8 {
                        self.write(offset, &data[0..4])?;
                    }
                    return Err(FlashError::WriteFailed);
                }
            }
            self.write(offset, data)
        }

        fn write_encrypted(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
            let call_idx = self.encrypted_write_calls;
            if let Some(fail_idx) = self.fail_on_encrypted_write_call {
                if call_idx >= fail_idx {
                    return Err(FlashError::WriteFailed);
                }
            }
            self.encrypted_write_calls += 1;
            let start = offset as usize;
            let sector = start / FLASH_SECTOR_SIZE;
            if start.is_multiple_of(FLASH_SECTOR_SIZE) {
                self.sector_encrypt_counts[sector] += 1;
            }
            for (i, &b) in data.iter().enumerate() {
                let curr = start + i;
                let sec = curr / FLASH_SECTOR_SIZE;
                let in_sec = curr % FLASH_SECTOR_SIZE;
                if in_sec < TEST_HEAD_BYTES {
                    self.data_heads[sec][in_sec] &= Self::encrypt_byte(curr, b);
                }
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
                let sec = curr / FLASH_SECTOR_SIZE;
                let in_sec = curr % FLASH_SECTOR_SIZE;
                if in_sec < TEST_HEAD_BYTES {
                    self.data_heads[sec][in_sec] &= Self::encrypt_byte(curr, b);
                }
            }
            Ok(())
        }

        fn erase_sector(&mut self, sector: u32) -> Result<(), FlashError> {
            let idx = sector as usize;
            if idx >= self.num_sectors {
                return Err(FlashError::OutOfBounds);
            }
            if idx == 8 || idx == 9 {
                self.journal_sectors[idx - 8].fill(0xFF);
            } else {
                self.data_heads[idx].fill(0xFF);
            }
            Ok(())
        }

        fn erase_sector_for_encryption(&mut self, sector: u32) -> Result<(), FlashError> {
            if sector == 8 || sector == 9 {
                let call_idx = self.journal_erase_calls;
                self.journal_erase_calls += 1;
                if call_idx < TEST_MAX_LOG {
                    self.journal_erase_history[call_idx] = sector;
                }
                if let Some(fail_idx) = self.fail_on_journal_erase_call {
                    if call_idx == fail_idx {
                        return Err(FlashError::EraseFailed);
                    }
                }
            }
            self.erase_sector(sector)
        }
    }

    fn setup_large_migration_flash(
        factory_sectors: u32,
    ) -> (PagedTestFlash, PartitionLayout, FlashEncMigrationParams) {
        const PART_OFFSET: u32 = 0xA000;
        const FACTORY_OFFSET: u32 = 0x1_0000;
        let data_offset = FACTORY_OFFSET + factory_sectors * FLASH_SECTOR_SIZE_U32;
        const DATA_SECTORS: u32 = 6;
        let otadata_offset = data_offset + DATA_SECTORS * FLASH_SECTOR_SIZE_U32;
        const OTADATA_SECTORS: u32 = 2;
        let total_sectors = (otadata_offset / FLASH_SECTOR_SIZE_U32) as usize + 8;

        let mut flash = PagedTestFlash::new(total_sectors);
        flash.seed_pattern_sectors(BOOTLOADER_FLASH_OFFSET, 7, 0xE9);
        flash.write_raw(PART_OFFSET, &[0xAAu8, 0x50]);
        flash.seed_pattern_sectors(FACTORY_OFFSET, factory_sectors, 0xE9);
        flash.seed_pattern_sectors(data_offset, DATA_SECTORS, 0x55);
        flash.seed_pattern_sectors(otadata_offset, OTADATA_SECTORS, 0x77);

        let mut layout = PartitionLayout::empty();
        layout.factory = Some(PartitionSpan {
            offset: FACTORY_OFFSET,
            size: factory_sectors * FLASH_SECTOR_SIZE_U32,
        });
        layout.encrypted_data[0] = Some(PartitionSpan {
            offset: data_offset,
            size: DATA_SECTORS * FLASH_SECTOR_SIZE_U32,
        });
        layout.encrypted_data_count = 1;
        layout.otadata = Some(PartitionSpan {
            offset: otadata_offset,
            size: OTADATA_SECTORS * FLASH_SECTOR_SIZE_U32,
        });

        let params = FlashEncMigrationParams {
            boot_offset: BOOTLOADER_FLASH_OFFSET,
            part_offset: PART_OFFSET,
            mode: FlashEncReleaseMode::Development,
        };
        (flash, layout, params)
    }

    #[test]
    #[cfg(not(miri))]
    fn multi_rotation_ping_pong_migration_over_260_sectors_encrypts_each_once() {
        let (mut flash, layout, params) = setup_large_migration_flash(260);
        let mut efuse = MockEfuse::new();
        let mut wdt = NoopWdt;
        let mut log = NoopLog;

        let status = migrate_flash_encryption_idempotent_for_soc(
            &mut flash, &mut efuse, &mut wdt, &mut log, &layout, params,
        )
        .unwrap();
        assert_eq!(status, FlashEncryptionStatus::MigratedAndRebootRequired);

        let factory = layout.factory.unwrap();
        let data = layout.encrypted_data[0].unwrap();
        let otadata = layout.otadata.unwrap();
        flash.verify_decrypted_pattern(factory.offset, 260, 0xE9, false, None);
        flash.verify_decrypted_pattern(data.offset, 6, 0x55, false, None);
        flash.verify_decrypted_pattern(otadata.offset, 2, 0x77, false, None);
        assert_eq!(flash.boot_sector_encrypt_counts[10], 1);
        for &count in flash.boot_sector_encrypt_counts.iter().skip(1).take(7) {
            assert_eq!(count, 1);
        }

        // Verify both reserved sectors (8 and 9) participated as journal sectors.
        let write_count = flash.journal_write_calls.min(TEST_MAX_LOG);
        let writes_to_8 = flash.journal_write_history[..write_count]
            .iter()
            .filter(|(off, len)| *len == 16 && *off >= 0x8000 && *off < 0x9000)
            .count();
        let writes_to_9 = flash.journal_write_history[..write_count]
            .iter()
            .filter(|(off, len)| *len == 16 && *off >= 0x9000 && *off < 0xA000)
            .count();
        assert!(writes_to_8 > 100, "expected ping-pong writes to sector 8");
        assert!(writes_to_9 > 100, "expected ping-pong writes to sector 9");
        assert!(flash.journal_sectors[0].iter().all(|&b| b == 0xFF));
        assert!(flash.journal_sectors[1].iter().all(|&b| b == 0xFF));
    }

    #[test]
    #[cfg(not(miri))]
    fn brownout_at_every_journal_rotation_boundary_resumes_without_data_loss() {
        // First capture the exact journal write and erase indices of the first
        // rotation (`gen 1 -> gen 2`), which occurs right after sector 126 commits.
        let (mut baseline_flash, layout, params) = setup_large_migration_flash(132);
        let mut efuse0 = MockEfuse::new();
        let mut wdt = NoopWdt;
        let mut log = NoopLog;
        migrate_flash_encryption_idempotent_for_soc(
            &mut baseline_flash,
            &mut efuse0,
            &mut wdt,
            &mut log,
            &layout,
            params,
        )
        .unwrap();

        let write_count = baseline_flash.journal_write_calls.min(TEST_MAX_LOG);
        let rot_hdr_write_idx = baseline_flash.journal_write_history[..write_count]
            .iter()
            .position(|(off, len)| *len == 16 && *off == 0x8000)
            .unwrap();
        let rot_ckpt_write_idx = rot_hdr_write_idx + 1;

        let erase_count = baseline_flash.journal_erase_calls.min(TEST_MAX_LOG);
        // Second erase of sector 8 (`new_journal_sector`) before rotation,
        // followed by post-checkpoint erase of sector 9 (`old_journal_sector`).
        let pre_rot_erase_idx = 128usize;
        let post_ckpt_erase_idx = 129usize;
        assert!(post_ckpt_erase_idx < erase_count);
        assert_eq!(baseline_flash.journal_erase_history[pre_rot_erase_idx], 8);
        assert_eq!(baseline_flash.journal_erase_history[post_ckpt_erase_idx], 9);

        enum FaultPoint {
            JournalErase(usize),
            JournalWrite(usize, bool),
        }

        let fault_points = [
            FaultPoint::JournalErase(pre_rot_erase_idx),
            FaultPoint::JournalWrite(rot_hdr_write_idx, false),
            FaultPoint::JournalWrite(rot_hdr_write_idx, true),
            FaultPoint::JournalWrite(rot_ckpt_write_idx, false),
            FaultPoint::JournalWrite(rot_ckpt_write_idx, true),
            FaultPoint::JournalErase(post_ckpt_erase_idx),
        ];

        for fault in fault_points {
            let (mut flash, case_layout, case_params) = setup_large_migration_flash(132);
            match fault {
                FaultPoint::JournalErase(idx) => flash.fail_on_journal_erase_call = Some(idx),
                FaultPoint::JournalWrite(idx, tear) => {
                    flash.fail_on_journal_write_call = Some((idx, tear));
                }
            }
            let mut efuse = MockEfuse::new();
            let err = migrate_flash_encryption_idempotent_for_soc(
                &mut flash,
                &mut efuse,
                &mut wdt,
                &mut log,
                &case_layout,
                case_params,
            )
            .unwrap_err();
            assert_eq!(err, BootError::FlashEncryptionFailed);
            assert_eq!(efuse.read_flash_crypt_cnt(), 0);

            flash.clear_faults();
            let status = migrate_flash_encryption_idempotent_for_soc(
                &mut flash,
                &mut efuse,
                &mut wdt,
                &mut log,
                &case_layout,
                case_params,
            )
            .unwrap();
            assert_eq!(status, FlashEncryptionStatus::MigratedAndRebootRequired);

            let factory = case_layout.factory.unwrap();
            let data = case_layout.encrypted_data[0].unwrap();
            let otadata = case_layout.otadata.unwrap();
            flash.verify_decrypted_pattern(factory.offset, 132, 0xE9, false, None);
            flash.verify_decrypted_pattern(data.offset, 6, 0x55, false, None);
            flash.verify_decrypted_pattern(otadata.offset, 2, 0x77, false, None);
        }
    }

    #[test]
    #[cfg(not(miri))]
    fn brownout_mid_sector_after_ping_pong_rotation_recovers_from_swapped_backup() {
        let (mut flash, layout, params) = setup_large_migration_flash(132);
        // Fail right after erasing factory sector 129 (post-rotation `gen = 2`,
        // where sector 9 at `0x9000` is the swapped backup and sector 8 is journal).
        flash.fail_on_encrypted_write_call = Some(129);
        let mut efuse = MockEfuse::new();
        let mut wdt = NoopWdt;
        let mut log = NoopLog;

        let err = migrate_flash_encryption_idempotent_for_soc(
            &mut flash, &mut efuse, &mut wdt, &mut log, &layout, params,
        )
        .unwrap_err();
        assert_eq!(err, BootError::FlashEncryptionFailed);

        // Target sector `0x1_0000 + 129 * 0x1000` (sector 145) is erased to 0xFF.
        assert!(flash.data_heads[145].iter().all(|&b| b == 0xFF));
        // Swapped backup sector 9 (`0x9000`) holds intact plaintext of sector 129.
        assert_eq!(flash.journal_sectors[1][0..3], [0xE9, 129, 0]);
        // Swapped journal sector 8 (`0x8000`) holds `ENCG` header at slot 0.
        assert_eq!(
            &flash.journal_sectors[0][0..4],
            &ENC_JOURNAL_GEN_MAGIC.to_le_bytes()
        );

        flash.clear_faults();
        let status = migrate_flash_encryption_idempotent_for_soc(
            &mut flash, &mut efuse, &mut wdt, &mut log, &layout, params,
        )
        .unwrap();
        assert_eq!(status, FlashEncryptionStatus::MigratedAndRebootRequired);

        let factory = layout.factory.unwrap();
        let data = layout.encrypted_data[0].unwrap();
        let otadata = layout.otadata.unwrap();
        flash.verify_decrypted_pattern(factory.offset, 132, 0xE9, false, None);
        flash.verify_decrypted_pattern(data.offset, 6, 0x55, false, None);
        flash.verify_decrypted_pattern(otadata.offset, 2, 0x77, false, None);
    }

    #[test]
    #[cfg(not(miri))]
    fn torn_commit_slot_at_sector_boundary_recovers_and_rotates_cleanly() {
        let (mut baseline_flash, layout, params) = setup_large_migration_flash(132);
        let mut efuse0 = MockEfuse::new();
        let mut wdt = NoopWdt;
        let mut log = NoopLog;
        migrate_flash_encryption_idempotent_for_soc(
            &mut baseline_flash,
            &mut efuse0,
            &mut wdt,
            &mut log,
            &layout,
            params,
        )
        .unwrap();

        let write_count = baseline_flash.journal_write_calls.min(TEST_MAX_LOG);
        let rot_hdr_write_idx = baseline_flash.journal_write_history[..write_count]
            .iter()
            .position(|(off, len)| *len == 16 && *off == 0x8000)
            .unwrap();
        let boundary_commit_write_idx = rot_hdr_write_idx - 1;

        let (mut flash, case_layout, case_params) = setup_large_migration_flash(132);
        flash.fail_on_journal_write_call = Some((boundary_commit_write_idx, true));
        let mut efuse = MockEfuse::new();

        let err = migrate_flash_encryption_idempotent_for_soc(
            &mut flash,
            &mut efuse,
            &mut wdt,
            &mut log,
            &case_layout,
            case_params,
        )
        .unwrap_err();
        assert_eq!(err, BootError::FlashEncryptionFailed);

        flash.clear_faults();
        let status = migrate_flash_encryption_idempotent_for_soc(
            &mut flash,
            &mut efuse,
            &mut wdt,
            &mut log,
            &case_layout,
            case_params,
        )
        .unwrap();
        assert_eq!(status, FlashEncryptionStatus::MigratedAndRebootRequired);

        let factory = case_layout.factory.unwrap();
        let data = case_layout.encrypted_data[0].unwrap();
        let otadata = case_layout.otadata.unwrap();
        // Sector 126 of factory (`0x1_0000 / 0x1000 + 126 = 142`) was erased and
        // re-encrypted from intact plaintext backup after its `Commit` tore.
        flash.verify_decrypted_pattern(factory.offset, 132, 0xE9, false, Some(142));
        flash.verify_decrypted_pattern(data.offset, 6, 0x55, false, None);
        flash.verify_decrypted_pattern(otadata.offset, 2, 0x77, false, None);
    }

    fn seed_single_journal_entry(
        flash: &mut FaultInjectFlash<64>,
        journal_offset: u32,
        entry: EncJournalEntry,
    ) {
        let hdr = encode_journal_gen_header(1).unwrap();
        flash.write_raw(journal_offset, &hdr);
        flash.write_raw(journal_offset + 16, &entry.to_bytes());
    }

    #[test]
    fn unmatched_journal_resume_point_fails_closed_without_burning_efuse() {
        const PART_OFFSET: u32 = 0xD000;
        const JOURNAL_OFFSET: u32 = PART_OFFSET - 0x1000;
        const FACTORY_OFFSET: u32 = 0x1_0000;

        let mut flash = FaultInjectFlash::<64>::new(None);
        flash.write_raw(BOOTLOADER_FLASH_OFFSET, &[0xE9u8; 64]);
        flash.write_raw(PART_OFFSET, &[0xAAu8, 0x50]);
        flash.write_raw(FACTORY_OFFSET, &[0xE9u8; 64]);
        seed_single_journal_entry(
            &mut flash,
            JOURNAL_OFFSET,
            EncJournalEntry::new(0x3_0000, 1),
        );

        let mut layout = PartitionLayout::empty();
        layout.factory = Some(PartitionSpan {
            offset: FACTORY_OFFSET,
            size: 0x2000,
        });

        let mut efuse = MockEfuse::new();
        let mut wdt = NoopWdt;
        let mut log = NoopLog;
        let params = FlashEncMigrationParams {
            boot_offset: BOOTLOADER_FLASH_OFFSET,
            part_offset: PART_OFFSET,
            mode: FlashEncReleaseMode::Release,
        };

        let err = migrate_flash_encryption_idempotent_for_soc(
            &mut flash, &mut efuse, &mut wdt, &mut log, &layout, params,
        )
        .unwrap_err();
        assert_eq!(err, BootError::FlashEncryptionFailed);
        assert_eq!(efuse.read_flash_crypt_cnt(), 0);
        assert_eq!(efuse.recorded_lockouts.bits, 0);
        assert_eq!(flash.encrypted_write_count, 0);
        assert!(flash.boot_sector_encrypt_counts.iter().all(|&c| c == 0));
        let mut hdr = [0u8; 4];
        flash.read_raw_ciphertext(JOURNAL_OFFSET, &mut hdr).unwrap();
        assert_eq!(hdr, ENC_JOURNAL_GEN_MAGIC.to_le_bytes());
    }

    #[test]
    fn out_of_bounds_journal_resume_point_fails_closed_without_burning_efuse() {
        const PART_OFFSET: u32 = 0xD000;
        const JOURNAL_OFFSET: u32 = PART_OFFSET - 0x1000;
        const FACTORY_OFFSET: u32 = 0x1_0000;
        const FACTORY_SECTORS: u32 = 2;

        let oob_entries = [
            EncJournalEntry::new(FACTORY_OFFSET, FACTORY_SECTORS + 1),
            EncJournalEntry::new_intent(FACTORY_OFFSET, FACTORY_SECTORS),
            EncJournalEntry::new_intent(FACTORY_OFFSET, FACTORY_SECTORS + 2),
        ];

        for entry in oob_entries {
            let mut flash = FaultInjectFlash::<64>::new(None);
            flash.write_raw(BOOTLOADER_FLASH_OFFSET, &[0xE9u8; 64]);
            flash.write_raw(PART_OFFSET, &[0xAAu8, 0x50]);
            flash.write_raw(FACTORY_OFFSET, &[0xE9u8; 64]);
            seed_single_journal_entry(&mut flash, JOURNAL_OFFSET, entry);

            let mut layout = PartitionLayout::empty();
            layout.factory = Some(PartitionSpan {
                offset: FACTORY_OFFSET,
                size: FACTORY_SECTORS * FLASH_SECTOR_SIZE_U32,
            });

            let mut efuse = MockEfuse::new();
            let mut wdt = NoopWdt;
            let mut log = NoopLog;
            let params = FlashEncMigrationParams {
                boot_offset: BOOTLOADER_FLASH_OFFSET,
                part_offset: PART_OFFSET,
                mode: FlashEncReleaseMode::Release,
            };

            let err = migrate_flash_encryption_idempotent_for_soc(
                &mut flash, &mut efuse, &mut wdt, &mut log, &layout, params,
            )
            .unwrap_err();
            assert_eq!(err, BootError::FlashEncryptionFailed);
            assert_eq!(efuse.read_flash_crypt_cnt(), 0);
            assert_eq!(efuse.recorded_lockouts.bits, 0);
            assert_eq!(flash.encrypted_write_count, 0);
            assert!(flash.boot_sector_encrypt_counts.iter().all(|&c| c == 0));
            let mut hdr = [0u8; 4];
            flash.read_raw_ciphertext(JOURNAL_OFFSET, &mut hdr).unwrap();
            assert_eq!(hdr, ENC_JOURNAL_GEN_MAGIC.to_le_bytes());
        }
    }

    #[test]
    fn commit_at_exact_span_end_resumes_next_span_and_completes() {
        const PART_OFFSET: u32 = 0xD000;
        const JOURNAL_OFFSET: u32 = PART_OFFSET - 0x1000;
        const FACTORY_OFFSET: u32 = 0x1_0000;
        const FACTORY_SECTORS: u32 = 2;

        let mut flash = FaultInjectFlash::<64>::new(None);
        flash.write_raw(BOOTLOADER_FLASH_OFFSET, &[0xE9u8; 64]);
        flash.write_raw(PART_OFFSET, &[0xAAu8, 0x50]);
        flash.write_raw(FACTORY_OFFSET, &[0xE9u8; 64]);
        seed_single_journal_entry(
            &mut flash,
            JOURNAL_OFFSET,
            EncJournalEntry::new(FACTORY_OFFSET, FACTORY_SECTORS),
        );

        let mut layout = PartitionLayout::empty();
        layout.factory = Some(PartitionSpan {
            offset: FACTORY_OFFSET,
            size: FACTORY_SECTORS * FLASH_SECTOR_SIZE_U32,
        });

        let mut efuse = MockEfuse::new();
        let mut wdt = NoopWdt;
        let mut log = NoopLog;
        let params = FlashEncMigrationParams {
            boot_offset: BOOTLOADER_FLASH_OFFSET,
            part_offset: PART_OFFSET,
            mode: FlashEncReleaseMode::Release,
        };

        let status = migrate_flash_encryption_idempotent_for_soc(
            &mut flash, &mut efuse, &mut wdt, &mut log, &layout, params,
        )
        .unwrap();
        assert_eq!(status, FlashEncryptionStatus::MigratedAndRebootRequired);
        assert_eq!(flash.encrypted_write_count, 0);
        assert_eq!(
            flash.boot_sector_encrypt_counts[(PART_OFFSET / 0x1000) as usize],
            1
        );
        assert!(crate::rom_boundary::is_flash_encryption_enabled(
            efuse.read_flash_crypt_cnt()
        ));
    }
}
