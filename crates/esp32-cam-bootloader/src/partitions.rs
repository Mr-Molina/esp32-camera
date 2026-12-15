// DEVIATION R5-1: 28672-byte flash limit prevents >= 2.0 ensure/fn.
// Approved by Jose Molina on 2026-12-12.
//! Partition table parser with RFC 1321 MD5 validation for ESP32.
//!
//! Parses the 2nd-stage bootloader partition table at flash offset `0x8000`,
//! verifies MD5 checksum trailers, and extracts application and data partition
//! layouts without dynamic memory allocation.
//!
//! # Compatibility notes
//!
//! * **MD5 trailer required.** Unlike the ESP-IDF bootloader, which verifies
//!   the `0xEBEB` MD5 entry only when present, this parser rejects tables
//!   without one ([`PartitionError::Md5Mismatch`]). Generate tables with the
//!   ESP-IDF default (MD5 enabled; do not pass `--disable-md5sum` to
//!   `gen_esp32part.py`). The digest detects corruption only; it is unkeyed
//!   and provides no authenticity.
//! * **Dynamic flash capacity.** Partition bounds are validated against
//!   [`FlashIo::capacity_bytes`] (capped to [`MAX_ROM_FLASH_SIZE`], 16 MiB),
//!   deriving physical flash size from `g_rom_flashchip.chip_size` on Xtensa
//!   instead of assuming a fixed 4 MiB module. [`FLASH_SIZE_BYTES`] remains
//!   the default 4 MiB capacity for minimal test doubles.
//! * **Uniqueness.** Only app partitions (factory, `ota_0..ota_15`, test, and
//!   any other app subtype) and the `otadata` data partition must be unique
//!   per `(type, subtype)`, as the bootloader selects them by subtype.
//!   Generic data subtypes (`nvs`, `phy`, `fat`, `spiffs`, custom types, ...)
//!   may repeat, as ESP-IDF allows.
//! * **App partition geometry.** App partition offsets must be 64 KiB aligned
//!   (MMU page). Sizes are not constrained here, matching older ESP-IDF
//!   tables (which could emit sub-sector app partitions): image verification
//!   bounds every read by the partition size, so an app partition too small
//!   for its image fails only that candidate, not the whole table.

use crate::rom_boundary::{
    AlignedBounce64, EfuseControl, FlashError, FlashIo, RevokePolicy, SecureBootMode,
    BOOTLOADER_REGION_SIZE, FLASH_SECTOR_SIZE_U32, MAX_ROM_FLASH_SIZE,
};
use crate::secure_boot::{
    verify_v2_signature_sector_for_span, verify_v2_signature_sector_slots_for_span, RsaModExp,
    SecureBootError, SECURE_BOOT_SIG_SECTOR_BYTES,
};

/// Flash offset of the primary partition table (`0x8000`).
pub const PARTITION_TABLE_OFFSET: u32 = 0x8000;

/// Maximum size of the partition table region (`0xC00` = 3072 bytes,
/// 96 entries max).
pub const PARTITION_TABLE_MAX_BYTES: usize = 0xC00;

/// Partition entry magic number (`0x50AA`, `[0xAA, 0x50]` little-endian).
pub const PARTITION_MAGIC: u16 = 0x50AA;

/// Partition MD5 trailer magic number (`0xEBEB`, `[0xEB, 0xEB]`).
pub const PARTITION_MD5_MAGIC: u16 = 0xEBEB;

/// Application partition type (`0x00`).
pub const PART_TYPE_APP: u8 = 0x00;

/// Data partition type (`0x01`).
pub const PART_TYPE_DATA: u8 = 0x01;

/// Factory application subtype (`0x00`).
pub const PART_SUBTYPE_FACTORY: u8 = 0x00;

/// Minimum OTA application subtype (`0x10`, `ota_0`).
pub const PART_SUBTYPE_OTA_MIN: u8 = 0x10;

/// Maximum OTA application subtype (`0x1F`, `ota_15`).
pub const PART_SUBTYPE_OTA_MAX: u8 = 0x1F;

/// Test application subtype (`0x20`).
pub const PART_SUBTYPE_TEST: u8 = 0x20;

/// OTA selection data subtype (`0x00`).
pub const PART_SUBTYPE_DATA_OTA: u8 = 0x00;

/// Partition table entry `flags` bit 0: partition contents are encrypted.
pub const PART_FLAG_ENCRYPTED: u32 = 1 << 0;

/// Maximum number of encrypted non-OTA data partitions tracked in layout.
pub const MAX_ENCRYPTED_DATA_PARTITIONS: usize = 32;

/// Total SPI flash capacity for ESP32-WROVER 4 MiB modules (`0x0040_0000`).
pub const FLASH_SIZE_BYTES: u32 = 4 * 1024 * 1024;

/// Minimum allowed flash offset for any partition entry (`0x9000`).
///
/// Protects the 2nd-stage bootloader (`0x1000`) and partition table (`0x8000`).
pub const MIN_PARTITION_OFFSET: u32 = 0x9000;

/// Required 64 KiB alignment for ESP32 MMU-mapped APP partitions (`0x10000`).
pub const APP_PARTITION_ALIGN: u32 = 0x1_0000;

/// Required 4 KiB sector alignment for `otadata` partitions (`0x1000`).
pub const OTADATA_PARTITION_ALIGN: u32 = 0x1000;

/// Minimum required size for dual-sector `otadata` partitions (`0x2000`).
pub const OTADATA_MIN_SIZE: u32 = 0x2000;

/// Maximum number of 32-byte entries in the partition table region.
const MAX_PARTITION_ENTRIES: usize = PARTITION_TABLE_MAX_BYTES / 32;

/// Maximum supported custom partition table flash offset (`0x20000`).
const MAX_PARTITION_TABLE_OFFSET: u32 = 0x2_0000;

/// Maximum number of reserved flash-encryption journal sectors below `table_offset`.
const MAX_JOURNAL_SECTORS: u8 = 2;

/// Returns `true` if at most one partition of this `(type, subtype)` may
/// exist: every app subtype and the `otadata` data subtype.
#[inline]
const fn requires_unique_subtype(ptype: u8, subtype: u8) -> bool {
    ptype == PART_TYPE_APP || (ptype == PART_TYPE_DATA && subtype == PART_SUBTYPE_DATA_OTA)
}

/// Errors encountered while reading and parsing partition tables.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartitionError {
    /// Flash I/O error occurred during read.
    Flash(FlashError),
    /// Partition table header or entry structure is invalid.
    InvalidTable,
    /// Partition table MD5 checksum verification failed.
    Md5Mismatch,
    /// Requested partition was not found.
    NotFound,
    /// More than [`MAX_ENCRYPTED_DATA_PARTITIONS`] encrypted data partitions.
    TooManyEncryptedPartitions,
}

impl core::fmt::Display for PartitionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Flash(err) => write!(f, "Flash I/O error: {err:?}"),
            Self::InvalidTable => write!(f, "Invalid partition table structure"),
            Self::Md5Mismatch => write!(f, "Partition table MD5 checksum mismatch"),
            Self::NotFound => write!(f, "Partition not found"),
            Self::TooManyEncryptedPartitions => {
                write!(f, "Too many encrypted data partitions (max 32)")
            }
        }
    }
}

impl From<FlashError> for PartitionError {
    #[inline]
    fn from(err: FlashError) -> Self {
        Self::Flash(err)
    }
}

/// Linear flash span defined by offset and size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartitionSpan {
    /// Starting byte address in SPI flash.
    pub offset: u32,
    /// Total length in bytes.
    pub size: u32,
}

/// Maximum number of data partitions tracked in [`PartitionLayout`].
pub const MAX_DATA_PARTITIONS: usize = 32;

/// Metadata for a `PART_TYPE_DATA` partition entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataPartitionEntry {
    /// Partition label bytes (NUL-padded ASCII, up to 16 bytes).
    pub label: [u8; 16],
    /// Partition subtype (`0x02` = NVS, `0x01` = PHY, etc.).
    pub subtype: u8,
    /// Flash span of the data partition.
    pub span: PartitionSpan,
    /// Whether `PART_FLAG_ENCRYPTED` is set.
    pub encrypted: bool,
}

impl DataPartitionEntry {
    const EMPTY: Self = Self {
        label: [0u8; 16],
        subtype: 0,
        span: PartitionSpan { offset: 0, size: 0 },
        encrypted: false,
    };
}

/// Options controlling partition table offset and MD5 validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartitionParseOpts {
    /// Flash byte offset of the partition table (`0x8000..=0x20000`).
    pub table_offset: u32,
    /// MD5 trailer policy (`Mandatory` or `Optional`).
    pub md5_policy: crate::config::Md5Policy,
    /// Reserved flash-encryption journal sectors below `table_offset`.
    pub journal_sectors: u8,
}

impl Default for PartitionParseOpts {
    fn default() -> Self {
        Self {
            table_offset: PARTITION_TABLE_OFFSET,
            md5_policy: crate::config::Md5Policy::Mandatory,
            journal_sectors: 0,
        }
    }
}

/// Parsed partition layout discovered in flash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartitionLayout {
    /// Optional OTA data sector pair (`otadata`).
    pub otadata: Option<PartitionSpan>,
    /// Optional factory application partition.
    pub factory: Option<PartitionSpan>,
    /// Optional test application partition (`subtype = 0x20`).
    pub test: Option<PartitionSpan>,
    /// Discovered OTA application slots (`ota_0` through `ota_15`).
    pub ota_slots: [Option<PartitionSpan>; 16],
    /// Total count of valid OTA slots present (`0..=16`).
    pub ota_count: u8,
    /// Encrypted non-OTA data partitions (`PART_FLAG_ENCRYPTED`).
    pub encrypted_data: [Option<PartitionSpan>; MAX_ENCRYPTED_DATA_PARTITIONS],
    /// Count of encrypted non-OTA data partitions (`0..=8`).
    pub encrypted_data_count: u8,
    /// All non-OTA data partitions discovered in the table.
    pub(crate) data_entries: [DataPartitionEntry; MAX_DATA_PARTITIONS],
    /// Count of valid entries in `data_entries`.
    pub(crate) data_count: u8,
}

impl PartitionLayout {
    /// Creates an empty [`PartitionLayout`] with no partitions registered.
    #[must_use]
    #[inline(never)]
    pub const fn empty() -> Self {
        Self {
            otadata: None,
            factory: None,
            test: None,
            ota_slots: [None; 16],
            ota_count: 0,
            encrypted_data: [None; MAX_ENCRYPTED_DATA_PARTITIONS],
            encrypted_data_count: 0,
            data_entries: [DataPartitionEntry::EMPTY; MAX_DATA_PARTITIONS],
            data_count: 0,
        }
    }

    /// Returns the discovered `PART_TYPE_DATA` entries.
    #[must_use]
    pub fn data_partitions(&self) -> &[DataPartitionEntry] {
        let len = usize::from(self.data_count).min(MAX_DATA_PARTITIONS);
        self.data_entries.get(..len).unwrap_or(&[])
    }
}

impl Default for PartitionLayout {
    fn default() -> Self {
        Self::empty()
    }
}

// RFC 1321 sine constants table K[0..63]
const MD5_K: [u32; 64] = [
    0xd76a_a478,
    0xe8c7_b756,
    0x2420_70db,
    0xc1bd_ceee,
    0xf57c_0faf,
    0x4787_c62a,
    0xa830_4613,
    0xfd46_9501,
    0x6980_98d8,
    0x8b44_f7af,
    0xffff_5bb1,
    0x895c_d7be,
    0x6b90_1122,
    0xfd98_7193,
    0xa679_438e,
    0x49b4_0821,
    0xf61e_2562,
    0xc040_b340,
    0x265e_5a51,
    0xe9b6_c7aa,
    0xd62f_105d,
    0x0244_1453,
    0xd8a1_e681,
    0xe7d3_fbc8,
    0x21e1_cde6,
    0xc337_07d6,
    0xf4d5_0d87,
    0x455a_14ed,
    0xa9e3_e905,
    0xfcef_a3f8,
    0x676f_02d9,
    0x8d2a_4c8a,
    0xfffa_3942,
    0x8771_f681,
    0x6d9d_6122,
    0xfde5_380c,
    0xa4be_ea44,
    0x4bde_cfa9,
    0xf6bb_4b60,
    0xbebf_bc70,
    0x289b_7ec6,
    0xeaa1_27fa,
    0xd4ef_3085,
    0x0488_1d05,
    0xd9d4_d039,
    0xe6db_99e5,
    0x1fa2_7cf8,
    0xc4ac_5665,
    0xf429_2244,
    0x432a_ff97,
    0xab94_23a7,
    0xfc93_a039,
    0x655b_59c3,
    0x8f0c_cc92,
    0xffef_f47d,
    0x8584_5dd1,
    0x6fa8_7e4f,
    0xfe2c_e6e0,
    0xa301_4314,
    0x4e08_11a1,
    0xf753_7e82,
    0xbd3a_f235,
    0x2ad7_d2bb,
    0xeb86_d391,
];

// RFC 1321 per-round shift amounts S[0..63]
const MD5_S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

/// Maximum 64-byte block iterations per [`Md5Hasher::update`] call (4 MiB).
const MAX_MD5_UPDATE_CHUNKS: usize = 65_536;

/// Stack-only RFC 1321 MD5 streaming state hasher.
#[derive(Debug, Clone)]
pub struct Md5Hasher {
    state: [u32; 4],
    byte_count: u64,
    buffer: [u8; 64],
    buf_len: usize,
}

impl Md5Hasher {
    /// Creates a new zero-allocation [`Md5Hasher`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476],
            byte_count: 0,
            buffer: [0u8; 64],
            buf_len: 0,
        }
    }

    /// Feeds a chunk of bytes into the hasher.
    pub fn update(&mut self, data: &[u8]) {
        let _ = self.try_update(data);
    }

    /// Feeds a chunk of bytes into the hasher, returning an error if `data`
    /// exceeds [`MAX_MD5_UPDATE_CHUNKS`] iterations or the buffer invariant is violated.
    fn try_update(&mut self, mut data: &[u8]) -> Result<(), PartitionError> {
        crate::soc::ensure(self.buf_len < 64, PartitionError::InvalidTable)?;
        for _ in 0..MAX_MD5_UPDATE_CHUNKS {
            if data.is_empty() {
                break;
            }
            let available = 64 - self.buf_len;
            let take = if data.len() < available {
                data.len()
            } else {
                available
            };
            if let (Some(dst), Some(src)) = (
                self.buffer.get_mut(self.buf_len..self.buf_len + take),
                data.get(..take),
            ) {
                dst.copy_from_slice(src);
            }
            self.buf_len += take;
            self.byte_count = self.byte_count.wrapping_add(take as u64);
            data = data.get(take..).unwrap_or(&[]);

            if self.buf_len == 64 {
                self.process_block();
                self.buf_len = 0;
            }
        }
        crate::soc::ensure(data.is_empty(), PartitionError::InvalidTable)?;
        Ok(())
    }

    /// Finalizes hashing and returns the 16-byte MD5 digest.
    #[must_use]
    pub fn finalize(mut self) -> [u8; 16] {
        let bit_len = self.byte_count.wrapping_mul(8);
        if let Some(slot) = self.buffer.get_mut(self.buf_len) {
            *slot = 0x80;
        }
        self.buf_len += 1;

        if self.buf_len > 56 {
            if let Some(tail) = self.buffer.get_mut(self.buf_len..64) {
                tail.fill(0);
            }
            self.process_block();
            self.buf_len = 0;
        }

        if let Some(tail) = self.buffer.get_mut(self.buf_len..56) {
            tail.fill(0);
        }

        if let Some(len_dst) = self.buffer.get_mut(56..64) {
            len_dst.copy_from_slice(&bit_len.to_le_bytes());
        }
        self.process_block();

        let mut out = [0u8; 16];
        for (dst, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.state.iter()) {
            *dst = word.to_le_bytes();
        }
        out
    }

    fn process_block(&mut self) {
        let mut words = [0u32; 16];
        for (word, chunk) in words.iter_mut().zip(self.buffer.as_chunks::<4>().0.iter()) {
            *word = u32::from_le_bytes(*chunk);
        }

        let mut acc_a = self.state[0];
        let mut acc_b = self.state[1];
        let mut acc_c = self.state[2];
        let mut acc_d = self.state[3];

        for (idx, (&k_val, &shift)) in MD5_K.iter().zip(MD5_S.iter()).enumerate() {
            let (func_val, word_idx) = if idx < 16 {
                ((acc_b & acc_c) | ((!acc_b) & acc_d), idx)
            } else if idx < 32 {
                ((acc_d & acc_b) | ((!acc_d) & acc_c), (5 * idx + 1) % 16)
            } else if idx < 48 {
                (acc_b ^ acc_c ^ acc_d, (3 * idx + 5) % 16)
            } else {
                (acc_c ^ (acc_b | (!acc_d)), (7 * idx) % 16)
            };

            let temp = acc_d;
            acc_d = acc_c;
            acc_c = acc_b;
            let msg_word = words.get(word_idx).copied().unwrap_or(0);
            let sum = acc_a
                .wrapping_add(func_val)
                .wrapping_add(k_val)
                .wrapping_add(msg_word);
            let rotated = sum.rotate_left(shift);
            acc_b = acc_b.wrapping_add(rotated);
            acc_a = temp;
        }

        self.state[0] = self.state[0].wrapping_add(acc_a);
        self.state[1] = self.state[1].wrapping_add(acc_b);
        self.state[2] = self.state[2].wrapping_add(acc_c);
        self.state[3] = self.state[3].wrapping_add(acc_d);
    }
}

impl Default for Md5Hasher {
    fn default() -> Self {
        Self::new()
    }
}

/// Computes the 16-byte RFC 1321 MD5 digest of `data` on the stack.
#[must_use]
pub fn md5_digest(data: &[u8]) -> [u8; 16] {
    let mut hasher = Md5Hasher::new();
    hasher.update(data);
    hasher.finalize()
}

/// Encodes an ESP-IDF partition table MD5 trailer entry.
///
/// Bytes `0..2` contain `0xEBEB`, bytes `2..16` contain `0xFF` padding,
/// and bytes `16..32` contain the MD5 digest over `entries_bytes`.
#[must_use]
pub fn encode_md5_entry(entries_bytes: &[u8]) -> [u8; 32] {
    let mut entry = [0xFFu8; 32];
    let magic = PARTITION_MD5_MAGIC.to_le_bytes();
    entry[0] = magic[0];
    entry[1] = magic[1];
    let digest = md5_digest(entries_bytes);
    if let Some(dst) = entry.get_mut(16..32) {
        dst.copy_from_slice(&digest);
    }
    entry
}

fn process_partition_entries<F: FlashIo>(
    flash: &mut F,
    flash_capacity: u32,
    table_offset: u32,
    layout: &mut PartitionLayout,
) -> Result<(bool, bool, usize), PartitionError> {
    crate::soc::ensure(
        flash_capacity > 0 && flash_capacity <= MAX_ROM_FLASH_SIZE,
        PartitionError::InvalidTable,
    )?;
    crate::soc::ensure(
        table_offset.is_multiple_of(FLASH_SECTOR_SIZE_U32)
            && table_offset >= PARTITION_TABLE_OFFSET,
        PartitionError::InvalidTable,
    )?;
    let mut bounce = AlignedBounce64::new();
    let mut md5 = Md5Hasher::new();
    let mut app_found = false;
    let mut md5_verified = false;
    let mut spans = [(0u32, 0u32); MAX_PARTITION_ENTRIES];
    let mut seen_types = [(0u8, 0u8); MAX_PARTITION_ENTRIES];
    let mut span_count = 0usize;
    let post_table_floor = table_offset
        .checked_add(FLASH_SECTOR_SIZE_U32)
        .ok_or(PartitionError::InvalidTable)?;
    let min_part_offset = post_table_floor.max(MIN_PARTITION_OFFSET);
    for idx in 0..MAX_PARTITION_ENTRIES {
        let entry_buf = read_partition_entry_at(flash, &mut bounce, table_offset, idx)?;
        if is_md5_trailer(entry_buf) {
            verify_md5_trailer(entry_buf, md5)?;
            md5_verified = true;
            break;
        }
        if is_end_of_table(entry_buf) {
            break;
        }
        let parsed = parse_partition_entry_with_floor(entry_buf, flash_capacity, min_part_offset)?;
        let label = extract_entry_label(entry_buf);
        md5.update(entry_buf);
        record_partition_span(
            &mut spans,
            &mut seen_types,
            &mut span_count,
            parsed.0,
            parsed.1,
            parsed.2,
        )?;
        assign_partition_slot(
            layout,
            parsed.0,
            parsed.1,
            parsed.3,
            parsed.2,
            label,
            &mut app_found,
        )?;
    }
    Ok((app_found, md5_verified, span_count))
}

/// Reads and parses the flash partition table starting at `0x8000`.
///
/// # Errors
/// Returns [`PartitionError::Flash`] on flash read failure,
/// [`PartitionError::Md5Mismatch`] if the MD5 trailer is invalid, or
/// [`PartitionError::InvalidTable`] if any entry or layout invariant fails.
pub fn parse_partition_table<F: FlashIo>(flash: &mut F) -> Result<PartitionLayout, PartitionError> {
    parse_partition_table_with_opts(flash, PartitionParseOpts::default())
}

fn min_table_offset_for(boot_offset: u32, journal_sectors: u8) -> Result<u32, PartitionError> {
    crate::soc::ensure(
        journal_sectors <= MAX_JOURNAL_SECTORS,
        PartitionError::InvalidTable,
    )?;
    let boot_end = if boot_offset < PARTITION_TABLE_OFFSET {
        PARTITION_TABLE_OFFSET
    } else {
        boot_offset
            .checked_add(BOOTLOADER_REGION_SIZE)
            .ok_or(PartitionError::InvalidTable)?
    };
    let journal_bytes = u32::from(journal_sectors)
        .checked_mul(FLASH_SECTOR_SIZE_U32)
        .ok_or(PartitionError::InvalidTable)?;
    let min_offset = boot_end
        .checked_add(journal_bytes)
        .ok_or(PartitionError::InvalidTable)?;
    crate::soc::ensure(
        min_offset <= MAX_PARTITION_TABLE_OFFSET,
        PartitionError::InvalidTable,
    )?;
    Ok(min_offset)
}

/// Reads and parses the flash partition table using custom [`PartitionParseOpts`].
///
/// # Errors
/// Returns [`PartitionError`] on invalid options, flash read failure, MD5
/// mismatch, or invalid entry/layout invariants.
pub fn parse_partition_table_with_opts<F: FlashIo>(
    flash: &mut F,
    opts: PartitionParseOpts,
) -> Result<PartitionLayout, PartitionError> {
    let min_table_offset = min_table_offset_for(
        crate::soc::ACTIVE_SOC.bootloader_flash_offset(),
        opts.journal_sectors,
    )?;
    crate::soc::ensure(
        opts.table_offset.is_multiple_of(FLASH_SECTOR_SIZE_U32)
            && opts.table_offset >= min_table_offset
            && opts.table_offset <= MAX_PARTITION_TABLE_OFFSET,
        PartitionError::InvalidTable,
    )?;
    let flash_capacity = flash.capacity_bytes();
    crate::soc::ensure(
        flash_capacity > 0 && flash_capacity <= MAX_ROM_FLASH_SIZE,
        PartitionError::InvalidTable,
    )?;
    let table_end = opts
        .table_offset
        .checked_add(FLASH_SECTOR_SIZE_U32)
        .ok_or(PartitionError::InvalidTable)?;
    crate::soc::ensure(table_end <= flash_capacity, PartitionError::InvalidTable)?;
    flash.set_write_floor(crate::rom_boundary::min_writable_flash_offset(
        opts.table_offset,
    ));
    let mut layout = PartitionLayout::empty();
    let (app_found, md5_verified, _span_count) =
        process_partition_entries(flash, flash_capacity, opts.table_offset, &mut layout)?;
    verify_partition_layout(&layout, app_found, md5_verified, opts.md5_policy)?;
    Ok(layout)
}

fn read_partition_entry_at<'a, F: FlashIo>(
    flash: &mut F,
    bounce: &'a mut AlignedBounce64,
    table_offset: u32,
    idx: usize,
) -> Result<&'a [u8], PartitionError> {
    let byte_offset = idx.checked_mul(32).ok_or(PartitionError::InvalidTable)?;
    let chunk_offset = u32::try_from(byte_offset).map_err(|_| PartitionError::InvalidTable)?;
    let read_addr = table_offset
        .checked_add(chunk_offset)
        .ok_or(PartitionError::InvalidTable)?;
    let entry_buf = bounce
        .bytes
        .get_mut(..32)
        .ok_or(PartitionError::InvalidTable)?;
    flash.read(read_addr, entry_buf)?;
    Ok(entry_buf)
}

fn is_md5_trailer(entry: &[u8]) -> bool {
    entry.first().copied() == Some(0xEB) && entry.get(1).copied() == Some(0xEB)
}

fn is_end_of_table(entry: &[u8]) -> bool {
    entry.first().copied() == Some(0xFF) && entry.get(1).copied() == Some(0xFF)
}

fn verify_md5_trailer(entry: &[u8], md5: Md5Hasher) -> Result<(), PartitionError> {
    crate::soc::ensure(
        entry.get(2..16) == Some(&[0xFFu8; 14][..]),
        PartitionError::InvalidTable,
    )?;
    let actual = md5.finalize();
    crate::soc::ensure(
        entry.get(16..32) == Some(&actual[..]),
        PartitionError::Md5Mismatch,
    )?;
    Ok(())
}

fn extract_entry_label(entry: &[u8]) -> [u8; 16] {
    let mut label = [0u8; 16];
    if let Some(src) = entry.get(12..28) {
        label.copy_from_slice(src);
    }
    label
}

fn parse_partition_entry_with_floor(
    entry: &[u8],
    flash_capacity: u32,
    min_offset: u32,
) -> Result<(u8, u8, PartitionSpan, u32), PartitionError> {
    let magic = read_le_u16(entry, 0..2)?;
    crate::soc::ensure(magic == PARTITION_MAGIC, PartitionError::InvalidTable)?;

    let ptype = entry.get(2).copied().ok_or(PartitionError::InvalidTable)?;
    let subtype = entry.get(3).copied().ok_or(PartitionError::InvalidTable)?;
    let offset = read_le_u32(entry, 4..8)?;
    let size = read_le_u32(entry, 8..12)?;
    let flags = read_le_u32(entry, 28..32)?;

    crate::soc::ensure(size > 0, PartitionError::InvalidTable)?;
    crate::soc::ensure(offset >= min_offset, PartitionError::InvalidTable)?;
    let end = offset
        .checked_add(size)
        .ok_or(PartitionError::InvalidTable)?;
    crate::soc::ensure(end <= flash_capacity, PartitionError::InvalidTable)?;

    if ptype == PART_TYPE_APP {
        crate::soc::ensure(
            (offset & (APP_PARTITION_ALIGN - 1)) == 0,
            PartitionError::InvalidTable,
        )?;
    }
    if ptype == PART_TYPE_DATA && subtype == PART_SUBTYPE_DATA_OTA {
        crate::soc::ensure(
            (offset & (OTADATA_PARTITION_ALIGN - 1)) == 0,
            PartitionError::InvalidTable,
        )?;
        crate::soc::ensure(size >= OTADATA_MIN_SIZE, PartitionError::InvalidTable)?;
    }

    Ok((ptype, subtype, PartitionSpan { offset, size }, flags))
}

fn read_le_u16(entry: &[u8], range: core::ops::Range<usize>) -> Result<u16, PartitionError> {
    let bytes = entry
        .get(range)
        .and_then(|slice| <[u8; 2]>::try_from(slice).ok())
        .ok_or(PartitionError::InvalidTable)?;
    Ok(u16::from_le_bytes(bytes))
}

fn read_le_u32(entry: &[u8], range: core::ops::Range<usize>) -> Result<u32, PartitionError> {
    let bytes = entry
        .get(range)
        .and_then(|slice| <[u8; 4]>::try_from(slice).ok())
        .ok_or(PartitionError::InvalidTable)?;
    Ok(u32::from_le_bytes(bytes))
}

fn record_partition_span(
    spans: &mut [(u32, u32); MAX_PARTITION_ENTRIES],
    seen_types: &mut [(u8, u8); MAX_PARTITION_ENTRIES],
    span_count: &mut usize,
    ptype: u8,
    subtype: u8,
    span: PartitionSpan,
) -> Result<(), PartitionError> {
    crate::soc::ensure(*span_count < spans.len(), PartitionError::InvalidTable)?;
    let end = span
        .offset
        .checked_add(span.size)
        .ok_or(PartitionError::InvalidTable)?;
    let unique = requires_unique_subtype(ptype, subtype);
    for (&prev_type, &(prev_start, prev_end)) in seen_types
        .iter()
        .take(*span_count)
        .zip(spans.iter().take(*span_count))
    {
        crate::soc::ensure(
            !unique || prev_type != (ptype, subtype),
            PartitionError::InvalidTable,
        )?;
        crate::soc::ensure(
            !(span.offset < prev_end && prev_start < end),
            PartitionError::InvalidTable,
        )?;
    }
    let span_slot = spans
        .get_mut(*span_count)
        .ok_or(PartitionError::InvalidTable)?;
    *span_slot = (span.offset, end);
    let type_slot = seen_types
        .get_mut(*span_count)
        .ok_or(PartitionError::InvalidTable)?;
    *type_slot = (ptype, subtype);
    *span_count += 1;
    Ok(())
}

fn assign_partition_slot(
    layout: &mut PartitionLayout,
    ptype: u8,
    subtype: u8,
    flags: u32,
    span: PartitionSpan,
    label: [u8; 16],
    app_found: &mut bool,
) -> Result<(), PartitionError> {
    if ptype == PART_TYPE_DATA {
        let data_idx = usize::from(layout.data_count);
        if let Some(slot) = layout.data_entries.get_mut(data_idx) {
            *slot = DataPartitionEntry {
                label,
                subtype,
                span,
                encrypted: (flags & PART_FLAG_ENCRYPTED) != 0,
            };
            layout.data_count += 1;
        }
    }
    if ptype == PART_TYPE_DATA && subtype == PART_SUBTYPE_DATA_OTA {
        layout.otadata = Some(span);
    } else if ptype == PART_TYPE_DATA && (flags & PART_FLAG_ENCRYPTED) != 0 {
        let idx = layout.encrypted_data_count as usize;
        let Some(enc_slot) = layout.encrypted_data.get_mut(idx) else {
            return Err(PartitionError::TooManyEncryptedPartitions);
        };
        *enc_slot = Some(span);
        layout.encrypted_data_count += 1;
    } else if ptype == PART_TYPE_APP && subtype == PART_SUBTYPE_FACTORY {
        layout.factory = Some(span);
        *app_found = true;
    } else if ptype == PART_TYPE_APP && subtype == PART_SUBTYPE_TEST {
        layout.test = Some(span);
        *app_found = true;
    } else if ptype == PART_TYPE_APP
        && (PART_SUBTYPE_OTA_MIN..=PART_SUBTYPE_OTA_MAX).contains(&subtype)
    {
        let slot = usize::from(subtype - PART_SUBTYPE_OTA_MIN);
        if let Some(ota_slot) = layout.ota_slots.get_mut(slot) {
            *ota_slot = Some(span);
            let next_count = u8::try_from(slot + 1).map_err(|_| PartitionError::InvalidTable)?;
            if next_count > layout.ota_count {
                layout.ota_count = next_count;
            }
            *app_found = true;
        }
    }
    Ok(())
}

fn verify_partition_layout(
    layout: &PartitionLayout,
    app_found: bool,
    md5_verified: bool,
    md5_policy: crate::config::Md5Policy,
) -> Result<(), PartitionError> {
    crate::soc::ensure(app_found, PartitionError::InvalidTable)?;
    let md5_ok = md5_verified || matches!(md5_policy, crate::config::Md5Policy::Optional);
    crate::soc::ensure(md5_ok, PartitionError::Md5Mismatch)?;
    crate::soc::ensure(
        usize::from(layout.ota_count) <= layout.ota_slots.len(),
        PartitionError::InvalidTable,
    )?;
    for slot_entry in layout.ota_slots.iter().take(usize::from(layout.ota_count)) {
        crate::soc::ensure(slot_entry.is_some(), PartitionError::InvalidTable)?;
    }
    Ok(())
}

/// Verifies a Secure Boot v2 signature sector for the 4 KiB partition table
/// stored at `part_offset`.
///
/// Hashes `4096` bytes starting at `part_offset` (SHA-256 or SHA-384 as
/// required by the signature block) and checks the signature block at
/// `sig_offset` against eFuse key digest slots when [`SecureBootMode::V2`] is
/// active.
///
/// # Errors
///
/// Returns [`SecureBootError`] if `part_offset` or `sig_offset` is not 4 KiB
/// aligned, reading flash fails, or signature verification fails.
pub fn verify_partition_table_v2_signature_at<F, E, R>(
    flash: &mut F,
    efuse: &mut E,
    rsa: &mut R,
    part_offset: u32,
    sig_offset: u32,
) -> Result<(), SecureBootError>
where
    F: FlashIo,
    E: EfuseControl,
    R: RsaModExp,
{
    crate::soc::ensure(
        part_offset.is_multiple_of(0x1000),
        SecureBootError::OutOfBounds,
    )?;
    crate::soc::ensure(
        sig_offset.is_multiple_of(0x1000),
        SecureBootError::OutOfBounds,
    )?;
    if efuse.read_secure_boot_mode() != SecureBootMode::V2 {
        return Ok(());
    }
    let span = (part_offset, SECURE_BOOT_SIG_SECTOR_BYTES);
    let slots = efuse.read_secure_boot_v2_slots();
    if slots.iter().any(|s| s.active) {
        verify_v2_signature_sector_slots_for_span(
            flash,
            efuse,
            rsa,
            span,
            sig_offset,
            RevokePolicy::Conservative,
        )
    } else {
        let mut key_digest = [0u8; 32];
        efuse.read_secure_boot_key_digest(&mut key_digest);
        verify_v2_signature_sector_for_span(flash, rsa, span, sig_offset, &key_digest)
    }
}

/// Verifies a Secure Boot v2 signature sector for the 4 KiB partition table at
/// [`PARTITION_TABLE_OFFSET`] (`0x8000`).
///
/// Delegates to [`verify_partition_table_v2_signature_at`] with
/// [`PARTITION_TABLE_OFFSET`].
///
/// # Errors
///
/// Returns [`SecureBootError`] if reading flash or signature verification
/// fails.
pub fn verify_partition_table_v2_signature<F, E, R>(
    flash: &mut F,
    efuse: &mut E,
    rsa: &mut R,
    sig_offset: u32,
) -> Result<(), SecureBootError>
where
    F: FlashIo,
    E: EfuseControl,
    R: RsaModExp,
{
    verify_partition_table_v2_signature_at(flash, efuse, rsa, PARTITION_TABLE_OFFSET, sig_offset)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rom_boundary::MockFlash;

    fn make_entry(ptype: u8, subtype: u8, offset: u32, size: u32) -> [u8; 32] {
        let mut entry = [0xFFu8; 32];
        let magic = PARTITION_MAGIC.to_le_bytes();
        entry[0] = magic[0];
        entry[1] = magic[1];
        entry[2] = ptype;
        entry[3] = subtype;
        let off_b = offset.to_le_bytes();
        entry[4] = off_b[0];
        entry[5] = off_b[1];
        entry[6] = off_b[2];
        entry[7] = off_b[3];
        let sz_b = size.to_le_bytes();
        entry[8] = sz_b[0];
        entry[9] = sz_b[1];
        entry[10] = sz_b[2];
        entry[11] = sz_b[3];
        entry
    }

    #[test]
    fn md5_standard_test_vectors() {
        assert_eq!(
            md5_digest(b""),
            [
                0xd4, 0x1d, 0x8c, 0xd9, 0x8f, 0x00, 0xb2, 0x04, 0xe9, 0x80, 0x09, 0x98, 0xec, 0xf8,
                0x42, 0x7e
            ]
        );
        assert_eq!(
            md5_digest(b"a"),
            [
                0x0c, 0xc1, 0x75, 0xb9, 0xc0, 0xf1, 0xb6, 0xa8, 0x31, 0xc3, 0x99, 0xe2, 0x69, 0x77,
                0x26, 0x61
            ]
        );
        assert_eq!(
            md5_digest(b"abc"),
            [
                0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0, 0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1,
                0x7f, 0x72
            ]
        );
        assert_eq!(
            md5_digest(b"message digest"),
            [
                0xf9, 0x6b, 0x69, 0x7d, 0x7c, 0xb7, 0x93, 0x8d, 0x52, 0x5a, 0x2f, 0x31, 0xaa, 0xf1,
                0x61, 0xd0
            ]
        );
    }

    #[test]
    fn parse_realistic_partition_table_with_md5() {
        let mut mock = MockFlash::<9>::new();
        let mut raw = [0xFFu8; 128];

        let e_otadata = make_entry(PART_TYPE_DATA, PART_SUBTYPE_DATA_OTA, 0x17000, 0x2000);
        let e_ota0 = make_entry(PART_TYPE_APP, PART_SUBTYPE_OTA_MIN, 0x20000, 0x1B0000);
        let e_ota1 = make_entry(PART_TYPE_APP, PART_SUBTYPE_OTA_MIN + 1, 0x1D0000, 0x1B0000);

        raw[0..32].copy_from_slice(&e_otadata);
        raw[32..64].copy_from_slice(&e_ota0);
        raw[64..96].copy_from_slice(&e_ota1);

        let trailer = encode_md5_entry(&raw[..96]);
        raw[96..128].copy_from_slice(&trailer);

        mock.write_raw(PARTITION_TABLE_OFFSET, &raw)
            .expect("flash write");

        let layout = parse_partition_table(&mut mock).expect("valid parse");
        assert_eq!(
            layout.otadata,
            Some(PartitionSpan {
                offset: 0x17000,
                size: 0x2000,
            })
        );
        assert_eq!(layout.ota_count, 2);
        assert_eq!(
            layout.ota_slots[0],
            Some(PartitionSpan {
                offset: 0x20000,
                size: 0x1B0000,
            })
        );
        assert_eq!(
            layout.ota_slots[1],
            Some(PartitionSpan {
                offset: 0x1D0000,
                size: 0x1B0000,
            })
        );
        assert_eq!(layout.factory, None);
    }

    #[test]
    fn corrupted_md5_returns_mismatch_error() {
        let mut mock = MockFlash::<9>::new();
        let mut raw = [0xFFu8; 128];

        let e_ota0 = make_entry(PART_TYPE_APP, PART_SUBTYPE_OTA_MIN, 0x20000, 0x1B0000);
        raw[0..32].copy_from_slice(&e_ota0);

        let mut trailer = encode_md5_entry(&raw[..32]);
        trailer[16] ^= 0xFF; // corrupt digest
        raw[32..64].copy_from_slice(&trailer);

        mock.write_raw(PARTITION_TABLE_OFFSET, &raw)
            .expect("flash write");
        let res = parse_partition_table(&mut mock);
        assert_eq!(res, Err(PartitionError::Md5Mismatch));
    }

    #[test]
    fn empty_table_returns_invalid_table() {
        let mut mock = MockFlash::<9>::new();
        let res = parse_partition_table(&mut mock);
        assert_eq!(res, Err(PartitionError::InvalidTable));
    }

    fn write_entries_with_md5(mock: &mut MockFlash<9>, entries: &[[u8; 32]]) {
        let mut raw = [0xFFu8; 256];
        let used = entries.len() * 32;
        for (idx, entry) in entries.iter().enumerate() {
            raw[idx * 32..(idx + 1) * 32].copy_from_slice(entry);
        }
        let trailer = encode_md5_entry(&raw[..used]);
        raw[used..used + 32].copy_from_slice(&trailer);
        mock.write_raw(PARTITION_TABLE_OFFSET, &raw[..used + 32])
            .expect("flash write");
    }

    #[test]
    fn missing_md5_trailer_is_rejected() {
        let mut mock = MockFlash::<9>::new();
        let e_ota0 = make_entry(PART_TYPE_APP, PART_SUBTYPE_OTA_MIN, 0x20000, 0x100000);
        mock.write_raw(PARTITION_TABLE_OFFSET, &e_ota0)
            .expect("flash write");
        assert_eq!(
            parse_partition_table(&mut mock),
            Err(PartitionError::Md5Mismatch)
        );
    }

    #[test]
    fn md5_trailer_with_non_ff_padding_is_rejected() {
        let mut mock = MockFlash::<9>::new();
        let mut raw = [0xFFu8; 64];
        let e_ota0 = make_entry(PART_TYPE_APP, PART_SUBTYPE_OTA_MIN, 0x20000, 0x100000);
        raw[0..32].copy_from_slice(&e_ota0);
        let mut trailer = encode_md5_entry(&raw[..32]);
        trailer[5] = 0x00; // corrupt 14-byte 0xFF padding
        raw[32..64].copy_from_slice(&trailer);
        mock.write_raw(PARTITION_TABLE_OFFSET, &raw)
            .expect("flash write");
        assert_eq!(
            parse_partition_table(&mut mock),
            Err(PartitionError::InvalidTable)
        );
    }

    #[test]
    fn rejects_zero_size_overflow_and_out_of_flash() {
        let mut mock = MockFlash::<9>::new();
        let zero = make_entry(PART_TYPE_APP, PART_SUBTYPE_OTA_MIN, 0x20000, 0);
        write_entries_with_md5(&mut mock, &[zero]);
        assert_eq!(
            parse_partition_table(&mut mock),
            Err(PartitionError::InvalidTable)
        );

        let mut mock = MockFlash::<9>::new();
        let wrap = make_entry(PART_TYPE_APP, PART_SUBTYPE_OTA_MIN, 0xFFFF_0000, 0x2_0000);
        write_entries_with_md5(&mut mock, &[wrap]);
        assert_eq!(
            parse_partition_table(&mut mock),
            Err(PartitionError::InvalidTable)
        );

        let mut mock = MockFlash::<9>::new();
        let oob = make_entry(PART_TYPE_APP, PART_SUBTYPE_OTA_MIN, 0x380000, 0x100000);
        write_entries_with_md5(&mut mock, &[oob]);
        assert_eq!(
            parse_partition_table(&mut mock),
            Err(PartitionError::InvalidTable)
        );
    }

    #[test]
    fn rejects_offset_below_0x9000_and_unaligned_app_or_otadata() {
        let mut mock = MockFlash::<9>::new();
        let below = make_entry(PART_TYPE_DATA, PART_SUBTYPE_DATA_OTA, 0x1000, 0x2000);
        let ota0 = make_entry(PART_TYPE_APP, PART_SUBTYPE_OTA_MIN, 0x20000, 0x100000);
        write_entries_with_md5(&mut mock, &[below, ota0]);
        assert_eq!(
            parse_partition_table(&mut mock),
            Err(PartitionError::InvalidTable)
        );

        let mut mock = MockFlash::<9>::new();
        let unaligned_app = make_entry(PART_TYPE_APP, PART_SUBTYPE_OTA_MIN, 0x18000, 0x100000);
        write_entries_with_md5(&mut mock, &[unaligned_app]);
        assert_eq!(
            parse_partition_table(&mut mock),
            Err(PartitionError::InvalidTable)
        );

        let mut mock = MockFlash::<9>::new();
        let unaligned_ota = make_entry(PART_TYPE_DATA, PART_SUBTYPE_DATA_OTA, 0x9800, 0x2000);
        write_entries_with_md5(&mut mock, &[unaligned_ota, ota0]);
        assert_eq!(
            parse_partition_table(&mut mock),
            Err(PartitionError::InvalidTable)
        );

        let mut mock = MockFlash::<9>::new();
        let small_ota = make_entry(PART_TYPE_DATA, PART_SUBTYPE_DATA_OTA, 0x9000, 0x1000);
        write_entries_with_md5(&mut mock, &[small_ota, ota0]);
        assert_eq!(
            parse_partition_table(&mut mock),
            Err(PartitionError::InvalidTable)
        );
    }

    #[test]
    fn rejects_duplicate_subtypes_overlapping_spans_and_sparse_ota_slots() {
        let mut mock = MockFlash::<9>::new();
        let ota0_a = make_entry(PART_TYPE_APP, PART_SUBTYPE_OTA_MIN, 0x20000, 0x100000);
        let ota0_b = make_entry(PART_TYPE_APP, PART_SUBTYPE_OTA_MIN, 0x120000, 0x100000);
        write_entries_with_md5(&mut mock, &[ota0_a, ota0_b]);
        assert_eq!(
            parse_partition_table(&mut mock),
            Err(PartitionError::InvalidTable)
        );

        let mut mock = MockFlash::<9>::new();
        let ota1_overlap = make_entry(PART_TYPE_APP, PART_SUBTYPE_OTA_MIN + 1, 0x100000, 0x100000);
        write_entries_with_md5(&mut mock, &[ota0_a, ota1_overlap]);
        assert_eq!(
            parse_partition_table(&mut mock),
            Err(PartitionError::InvalidTable)
        );

        let mut mock = MockFlash::<9>::new();
        let ota2_gap = make_entry(PART_TYPE_APP, PART_SUBTYPE_OTA_MIN + 2, 0x120000, 0x100000);
        write_entries_with_md5(&mut mock, &[ota0_a, ota2_gap]);
        assert_eq!(
            parse_partition_table(&mut mock),
            Err(PartitionError::InvalidTable)
        );
    }

    const PART_SUBTYPE_DATA_NVS: u8 = 0x02;
    const PART_SUBTYPE_DATA_FAT: u8 = 0x81;
    const PART_SUBTYPE_DATA_SPIFFS: u8 = 0x82;

    fn parse_entries(entries: &[[u8; 32]]) -> Result<PartitionLayout, PartitionError> {
        let mut mock = MockFlash::<9>::new();
        write_entries_with_md5(&mut mock, entries);
        parse_partition_table(&mut mock)
    }

    #[test]
    fn md5_known_answers_across_block_boundaries() {
        // Reference digests from Python hashlib.md5 over bytes((i*7+3) & 0xFF).
        let cases: [(usize, [u8; 16]); 5] = [
            (
                55,
                [
                    0x52, 0xc0, 0xe5, 0x74, 0xe1, 0x19, 0x8d, 0xe5, 0xfe, 0x3f, 0x8f, 0x11, 0x44,
                    0x0d, 0xcb, 0x1b,
                ],
            ),
            (
                56,
                [
                    0x46, 0xc9, 0x90, 0x7f, 0xc9, 0x08, 0xee, 0x68, 0xb1, 0xe7, 0xb8, 0xe7, 0x12,
                    0x86, 0xa5, 0x18,
                ],
            ),
            (
                63,
                [
                    0xa6, 0x2f, 0x6d, 0x59, 0xe8, 0x37, 0x86, 0x76, 0x93, 0xf0, 0x42, 0xf5, 0xb8,
                    0xf5, 0xa2, 0x36,
                ],
            ),
            (
                64,
                [
                    0x71, 0x60, 0xb8, 0xfb, 0x5e, 0x9e, 0x40, 0x23, 0xd5, 0x49, 0xc3, 0x97, 0x1f,
                    0xba, 0xee, 0xad,
                ],
            ),
            (
                65,
                [
                    0x70, 0xbd, 0x66, 0x2e, 0x7a, 0xef, 0xbd, 0xa8, 0x5a, 0x0f, 0x72, 0x44, 0x16,
                    0x7b, 0x78, 0x97,
                ],
            ),
        ];
        let mut data = [0u8; 65];
        for (i, byte) in data.iter_mut().enumerate() {
            *byte = ((i * 7 + 3) & 0xFF) as u8;
        }
        for (len, expected) in cases {
            assert_eq!(md5_digest(&data[..len]), expected, "len {len}");
            // Streaming in uneven chunks must match the one-shot digest.
            let mut hasher = Md5Hasher::new();
            hasher.update(&data[..len / 3]);
            hasher.update(&data[len / 3..len]);
            assert_eq!(hasher.finalize(), expected, "chunked len {len}");
        }
    }

    #[test]
    fn repeated_generic_data_subtypes_are_accepted() {
        let ota0 = make_entry(PART_TYPE_APP, PART_SUBTYPE_OTA_MIN, 0x20000, 0x100000);
        let spiffs_a = make_entry(PART_TYPE_DATA, PART_SUBTYPE_DATA_SPIFFS, 0x120000, 0x10000);
        let spiffs_b = make_entry(PART_TYPE_DATA, PART_SUBTYPE_DATA_SPIFFS, 0x130000, 0x10000);
        let fat_a = make_entry(PART_TYPE_DATA, PART_SUBTYPE_DATA_FAT, 0x140000, 0x10000);
        let fat_b = make_entry(PART_TYPE_DATA, PART_SUBTYPE_DATA_FAT, 0x150000, 0x10000);
        let nvs_a = make_entry(PART_TYPE_DATA, PART_SUBTYPE_DATA_NVS, 0x9000, 0x4000);
        let nvs_b = make_entry(PART_TYPE_DATA, PART_SUBTYPE_DATA_NVS, 0xD000, 0x3000);
        let layout = parse_entries(&[ota0, spiffs_a, spiffs_b])
            .expect("two spiffs data partitions are valid");
        assert_eq!(layout.ota_count, 1);
        let layout = parse_entries(&[nvs_a, nvs_b, ota0, spiffs_a, spiffs_b, fat_a, fat_b])
            .expect("duplicate generic data subtypes are valid");
        assert_eq!(layout.ota_count, 1);
        assert_eq!(layout.otadata, None);
        let custom_a = make_entry(0x40, 0x01, 0x160000, 0x1000);
        let custom_b = make_entry(0x40, 0x01, 0x161000, 0x1000);
        assert!(parse_entries(&[ota0, custom_a, custom_b]).is_ok());
    }

    #[test]
    fn duplicate_app_or_otadata_subtypes_are_rejected() {
        let ota0 = make_entry(PART_TYPE_APP, PART_SUBTYPE_OTA_MIN, 0x20000, 0x100000);
        let ota0_b = make_entry(PART_TYPE_APP, PART_SUBTYPE_OTA_MIN, 0x120000, 0x100000);
        let otadata_a = make_entry(PART_TYPE_DATA, PART_SUBTYPE_DATA_OTA, 0xD000, 0x2000);
        let otadata_b = make_entry(PART_TYPE_DATA, PART_SUBTYPE_DATA_OTA, 0xF000, 0x2000);
        let factory_a = make_entry(PART_TYPE_APP, PART_SUBTYPE_FACTORY, 0x220000, 0x10000);
        let factory_b = make_entry(PART_TYPE_APP, PART_SUBTYPE_FACTORY, 0x230000, 0x10000);
        let test_a = make_entry(PART_TYPE_APP, 0x20, 0x240000, 0x10000);
        let test_b = make_entry(PART_TYPE_APP, 0x20, 0x250000, 0x10000);

        assert_eq!(
            parse_entries(&[ota0, ota0_b]),
            Err(PartitionError::InvalidTable)
        );
        assert_eq!(
            parse_entries(&[otadata_a, otadata_b, ota0]),
            Err(PartitionError::InvalidTable)
        );
        assert_eq!(
            parse_entries(&[ota0, factory_a, factory_b]),
            Err(PartitionError::InvalidTable)
        );
        assert_eq!(
            parse_entries(&[ota0, test_a, test_b]),
            Err(PartitionError::InvalidTable)
        );
    }

    #[test]
    fn factory_only_and_factory_plus_ota_tables_parse() {
        let factory = make_entry(PART_TYPE_APP, PART_SUBTYPE_FACTORY, 0x10000, 0x100000);
        let layout = parse_entries(&[factory]).expect("factory-only table");
        assert_eq!(
            layout.factory,
            Some(PartitionSpan {
                offset: 0x10000,
                size: 0x100000,
            })
        );
        assert_eq!(layout.ota_count, 0);

        let otadata = make_entry(PART_TYPE_DATA, PART_SUBTYPE_DATA_OTA, 0xD000, 0x2000);
        let ota0 = make_entry(PART_TYPE_APP, PART_SUBTYPE_OTA_MIN, 0x110000, 0x100000);
        let ota1 = make_entry(PART_TYPE_APP, PART_SUBTYPE_OTA_MIN + 1, 0x210000, 0x100000);
        let layout = parse_entries(&[otadata, factory, ota0, ota1]).expect("factory + ota");
        assert!(layout.factory.is_some());
        assert!(layout.otadata.is_some());
        assert_eq!(layout.ota_count, 2);
    }

    #[test]
    fn small_app_partitions_do_not_reject_the_table() {
        // Older ESP-IDF releases could emit sub-sector app partitions (e.g. a
        // 0x800 factory). Image verification bounds every read by the
        // partition size, so the table (and its other apps) stays usable.
        for size in [1u32, 0x20, 0x800, 0xFFF, 0x1000] {
            let small = make_entry(PART_TYPE_APP, PART_SUBTYPE_FACTORY, 0x10000, size);
            let ota0 = make_entry(PART_TYPE_APP, PART_SUBTYPE_OTA_MIN, 0x20000, 0x100000);
            let layout = parse_entries(&[small, ota0]).expect("table accepted");
            assert_eq!(layout.factory.map(|f| f.size), Some(size));
            assert_eq!(layout.ota_count, 1);
        }
        // Small data partitions are unaffected.
        let ota0 = make_entry(PART_TYPE_APP, PART_SUBTYPE_OTA_MIN, 0x20000, 0x100000);
        let tiny_data = make_entry(PART_TYPE_DATA, PART_SUBTYPE_DATA_NVS, 0x9000, 0x20);
        assert!(parse_entries(&[tiny_data, ota0]).is_ok());
    }

    #[test]
    fn flash_window_boundaries_at_0x9000_and_4_mib() {
        let ota0 = make_entry(PART_TYPE_APP, PART_SUBTYPE_OTA_MIN, 0x20000, 0x100000);
        let at_min = make_entry(PART_TYPE_DATA, PART_SUBTYPE_DATA_NVS, 0x9000, 0x6000);
        assert!(parse_entries(&[at_min, ota0]).is_ok());

        let below_min = make_entry(PART_TYPE_DATA, PART_SUBTYPE_DATA_NVS, 0x8FFF, 0x10);
        assert_eq!(
            parse_entries(&[below_min, ota0]),
            Err(PartitionError::InvalidTable)
        );

        let to_end = make_entry(PART_TYPE_APP, PART_SUBTYPE_OTA_MIN + 1, 0x300000, 0x100000);
        let layout = parse_entries(&[ota0, to_end]).expect("ends exactly at 4 MiB");
        assert_eq!(
            layout.ota_slots[1].map(|s| s.offset + s.size),
            Some(FLASH_SIZE_BYTES)
        );

        let past_end = make_entry(PART_TYPE_DATA, PART_SUBTYPE_DATA_SPIFFS, 0x300000, 0x100001);
        assert_eq!(
            parse_entries(&[ota0, past_end]),
            Err(PartitionError::InvalidTable)
        );
    }

    fn full_table(md5_at_last: bool) -> MockFlash<9> {
        let mut raw = [0xFFu8; PARTITION_TABLE_MAX_BYTES];
        let entries = if md5_at_last {
            MAX_PARTITION_ENTRIES - 1
        } else {
            MAX_PARTITION_ENTRIES
        };
        let ota0 = make_entry(PART_TYPE_APP, PART_SUBTYPE_OTA_MIN, 0x10000, 0x10000);
        raw[0..32].copy_from_slice(&ota0);
        let mut idx = 1;
        while idx < entries {
            let offset = 0x100000 + (idx as u32) * 0x1000;
            let mut e = make_entry(PART_TYPE_DATA, PART_SUBTYPE_DATA_SPIFFS, offset, 0x1000);
            e[28..32].copy_from_slice(&0u32.to_le_bytes());
            raw[idx * 32..(idx + 1) * 32].copy_from_slice(&e);
            idx += 1;
        }
        if md5_at_last {
            let trailer = encode_md5_entry(&raw[..entries * 32]);
            raw[entries * 32..(entries + 1) * 32].copy_from_slice(&trailer);
        }
        let mut mock = MockFlash::<9>::new();
        mock.write_raw(PARTITION_TABLE_OFFSET, &raw)
            .expect("flash write");
        mock
    }

    #[test]
    fn full_96_entry_table_without_md5_is_rejected() {
        assert_eq!(MAX_PARTITION_ENTRIES, 96);
        let mut mock = full_table(false);
        assert_eq!(
            parse_partition_table(&mut mock),
            Err(PartitionError::Md5Mismatch)
        );
    }

    #[test]
    fn table_filling_region_with_md5_in_last_entry_parses() {
        let mut mock = full_table(true);
        let layout = parse_partition_table(&mut mock).expect("95 entries + MD5");
        assert_eq!(layout.ota_count, 1);
    }

    #[test]
    fn garbage_entry_or_md5_first_is_rejected() {
        let mut mock = MockFlash::<9>::new();
        let ota0 = make_entry(PART_TYPE_APP, PART_SUBTYPE_OTA_MIN, 0x20000, 0x100000);
        let mut garbage = ota0;
        garbage[0] = 0x12;
        garbage[1] = 0x34;
        write_entries_with_md5(&mut mock, &[ota0, garbage]);
        assert_eq!(
            parse_partition_table(&mut mock),
            Err(PartitionError::InvalidTable)
        );

        // MD5 trailer at index 0 (no app partitions) -> InvalidTable.
        let mut mock = MockFlash::<9>::new();
        write_entries_with_md5(&mut mock, &[]);
        assert_eq!(
            parse_partition_table(&mut mock),
            Err(PartitionError::InvalidTable)
        );
    }

    #[test]
    fn md5_byte_count_wraps_modulo_2_64_per_rfc1321() {
        // Exact u64::MAX -> 0 wrap on a single byte update.
        let mut h_zero = Md5Hasher::new();
        h_zero.byte_count = u64::MAX;
        h_zero.update(b"a");
        assert_eq!(h_zero.byte_count, 0);

        let mut h_zero_ref = Md5Hasher::new();
        h_zero_ref.update(b"a");
        h_zero_ref.byte_count = 0;

        let mut h_zero_sat = Md5Hasher::new();
        h_zero_sat.update(b"a");
        h_zero_sat.byte_count = u64::MAX;

        let zero_digest = h_zero.finalize();
        assert_eq!(zero_digest, h_zero_ref.finalize());
        assert_ne!(zero_digest, h_zero_sat.finalize());

        // Multi-chunk update wrapping across u64::MAX and a 64-byte block
        // boundary.
        let mut h_wrap = Md5Hasher::new();
        h_wrap.byte_count = u64::MAX - 31;
        h_wrap.update(&[0x42u8; 40]);
        assert_eq!(h_wrap.byte_count, 8);
        h_wrap.update(&[0x42u8; 30]);
        assert_eq!(h_wrap.byte_count, 38);

        let mut h_ref = Md5Hasher::new();
        h_ref.update(&[0x42u8; 70]);
        h_ref.byte_count = 38;

        let mut h_sat = Md5Hasher::new();
        h_sat.update(&[0x42u8; 70]);
        h_sat.byte_count = u64::MAX;

        let wrap_digest = h_wrap.finalize();
        assert_eq!(wrap_digest, h_ref.finalize());
        assert_ne!(wrap_digest, h_sat.finalize());
    }

    #[test]
    fn md5_try_update_enforces_r2_8_bounds() {
        let mut h_ok = Md5Hasher::new();
        assert_eq!(h_ok.try_update(b"abc"), Ok(()));
        assert_eq!(
            h_ok.finalize(),
            [
                0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0, 0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1,
                0x7f, 0x72,
            ]
        );

        let mut h_bad_buf = Md5Hasher::new();
        h_bad_buf.buf_len = 64;
        assert_eq!(
            h_bad_buf.try_update(b"a"),
            Err(PartitionError::InvalidTable)
        );
    }

    #[test]
    fn parse_partition_table_respects_dynamic_flash_capacity() {
        let mut raw = [0xFFu8; 64];
        let ota_3m = make_entry(PART_TYPE_APP, PART_SUBTYPE_OTA_MIN, 0x20_0000, 0x10_0000);
        raw[0..32].copy_from_slice(&ota_3m);
        let md5_3m = encode_md5_entry(&raw[..32]);
        raw[32..64].copy_from_slice(&md5_3m);

        // 2 MiB flash rejects a partition ending at 3 MiB.
        let mut flash_2m = MockFlash::<9>::with_capacity_bytes(2 * 1024 * 1024);
        flash_2m
            .write_raw(PARTITION_TABLE_OFFSET, &raw)
            .expect("write 2m");
        assert_eq!(
            parse_partition_table(&mut flash_2m),
            Err(PartitionError::InvalidTable)
        );

        // 8 MiB flash accepts a partition above 4 MiB (ending at 6 MiB).
        let mut raw_8m = [0xFFu8; 64];
        let ota_6m = make_entry(PART_TYPE_APP, PART_SUBTYPE_OTA_MIN, 0x50_0000, 0x10_0000);
        raw_8m[0..32].copy_from_slice(&ota_6m);
        let md5_8m = encode_md5_entry(&raw_8m[..32]);
        raw_8m[32..64].copy_from_slice(&md5_8m);
        let mut flash_8m = MockFlash::<9>::with_capacity_bytes(8 * 1024 * 1024);
        flash_8m
            .write_raw(PARTITION_TABLE_OFFSET, &raw_8m)
            .expect("write 8m");
        let layout = parse_partition_table(&mut flash_8m).expect("8 MiB partition valid");
        assert_eq!(layout.ota_slots[0].map(|s| s.offset), Some(0x50_0000));

        // Zero or >16 MiB flash capacity fails closed.
        for bad_cap in [0u32, MAX_ROM_FLASH_SIZE + 0x1000] {
            let mut bad_flash = MockFlash::<9>::with_capacity_bytes(bad_cap);
            bad_flash
                .write_raw(PARTITION_TABLE_OFFSET, &raw)
                .expect("write bad");
            assert_eq!(
                parse_partition_table(&mut bad_flash),
                Err(PartitionError::InvalidTable)
            );
        }
    }

    #[test]
    fn parse_partition_table_recognizes_unique_test_app_partition() {
        let mut raw = [0xFFu8; 96];
        let test_app = make_entry(PART_TYPE_APP, PART_SUBTYPE_TEST, 0x30_0000, 0x10_0000);
        let md5 = encode_md5_entry(&test_app);
        raw[0..32].copy_from_slice(&test_app);
        raw[32..64].copy_from_slice(&md5);

        let mut flash = MockFlash::<9>::with_capacity_bytes(FLASH_SIZE_BYTES);
        flash
            .write_raw(PARTITION_TABLE_OFFSET, &raw[..64])
            .expect("write test table");
        let layout = parse_partition_table(&mut flash).expect("test partition valid");
        assert_eq!(
            layout.test,
            Some(PartitionSpan {
                offset: 0x30_0000,
                size: 0x10_0000,
            })
        );
        assert_eq!(layout.factory, None);
        assert_eq!(layout.ota_count, 0);

        // Duplicate Test subtype must be rejected.
        let dup_test = make_entry(PART_TYPE_APP, PART_SUBTYPE_TEST, 0x20_0000, 0x10_0000);
        raw[32..64].copy_from_slice(&dup_test);
        let md5_dup = encode_md5_entry(&raw[..64]);
        raw[64..96].copy_from_slice(&md5_dup);
        flash
            .write_raw(PARTITION_TABLE_OFFSET, &raw)
            .expect("write dup test table");
        assert_eq!(
            parse_partition_table(&mut flash),
            Err(PartitionError::InvalidTable)
        );
    }

    #[test]
    fn parse_partition_table_with_opts_supports_raised_offsets_and_optional_md5() {
        let mut raw = [0xFFu8; 96];
        let mut nvs = make_entry(PART_TYPE_DATA, PART_SUBTYPE_DATA_NVS, 0x1_1000, 0x4000);
        nvs[12..15].copy_from_slice(b"nvs");
        let app = make_entry(PART_TYPE_APP, PART_SUBTYPE_FACTORY, 0x2_0000, 0x10_0000);
        raw[0..32].copy_from_slice(&nvs);
        raw[32..64].copy_from_slice(&app);

        let mut flash = MockFlash::<32>::with_capacity_bytes(FLASH_SIZE_BYTES);
        flash.write_raw(0xD000, &raw).expect("write at 0xD000");

        let mandatory_opts = PartitionParseOpts {
            table_offset: 0xD000,
            md5_policy: crate::config::Md5Policy::Mandatory,
            journal_sectors: 0,
        };
        assert_eq!(
            parse_partition_table_with_opts(&mut flash, mandatory_opts),
            Err(PartitionError::Md5Mismatch)
        );

        let optional_opts = PartitionParseOpts {
            table_offset: 0xD000,
            md5_policy: crate::config::Md5Policy::Optional,
            journal_sectors: 0,
        };
        let layout = parse_partition_table_with_opts(&mut flash, optional_opts)
            .expect("optional MD5 at 0xD000 succeeds");
        assert_eq!(layout.data_partitions().len(), 1);
        assert_eq!(&layout.data_partitions()[0].label[..3], b"nvs");
        assert_eq!(layout.factory.map(|s| s.offset), Some(0x2_0000));
    }

    #[test]
    fn verify_partition_table_v2_signature_at_custom_offset_hashes_part_offset() {
        let mut flash = MockFlash::<16>::new();
        let mut table = [0xFFu8; 64];
        let factory = make_entry(PART_TYPE_APP, PART_SUBTYPE_FACTORY, 0x2_0000, 0x10_0000);
        let md5 = encode_md5_entry(&factory);
        table[0..32].copy_from_slice(&factory);
        table[32..64].copy_from_slice(&md5);
        flash.write_raw(0xD000, &table).expect("write table 0xD000");

        // Build ESP-IDF v5.5 version 0x03 P-256 signature block over [0xD000..0xE000).
        let digest: [u8; 32] = [
            0xe3, 0x58, 0x31, 0xe3, 0xff, 0x3e, 0x27, 0x36, 0x86, 0xd0, 0x2c, 0x85, 0xa9, 0x99,
            0x3d, 0x1a, 0x40, 0x12, 0xd2, 0xd3, 0xd4, 0x86, 0xbe, 0xdc, 0x8a, 0x66, 0x9f, 0x08,
            0x9e, 0xcd, 0xe6, 0xba,
        ];
        let qx_be: [u8; 32] = [
            0x60, 0xfe, 0xd4, 0xba, 0x25, 0x5a, 0x9d, 0x31, 0xc9, 0x61, 0xeb, 0x74, 0xc6, 0x35,
            0x6d, 0x68, 0xc0, 0x49, 0xb8, 0x92, 0x3b, 0x61, 0xfa, 0x6c, 0xe6, 0x69, 0x62, 0x2e,
            0x60, 0xf2, 0x9f, 0xb6,
        ];
        let qy_be: [u8; 32] = [
            0x79, 0x03, 0xfe, 0x10, 0x08, 0xb8, 0xbc, 0x99, 0xa4, 0x1a, 0xe9, 0xe9, 0x56, 0x28,
            0xbc, 0x64, 0xf2, 0xf1, 0xb2, 0x0c, 0x2d, 0x7e, 0x9f, 0x51, 0x77, 0xa3, 0xc2, 0x94,
            0xd4, 0x46, 0x22, 0x99,
        ];
        let r_be: [u8; 32] = [
            0x55, 0x16, 0x60, 0x97, 0x0e, 0xa2, 0xe8, 0x53, 0x7f, 0x7d, 0x8a, 0xac, 0xb0, 0x79,
            0xcf, 0x0f, 0xad, 0x90, 0xb2, 0x57, 0x7d, 0x1d, 0xf4, 0xef, 0x74, 0xbd, 0x82, 0x19,
            0x22, 0x70, 0x85, 0x89,
        ];
        let s_be: [u8; 32] = [
            0x93, 0x4a, 0xb3, 0x6c, 0x25, 0xce, 0xde, 0xfc, 0x95, 0x51, 0xd2, 0x3b, 0xb0, 0xeb,
            0x04, 0xcf, 0x97, 0xd6, 0x9e, 0xfc, 0x0e, 0x07, 0xbd, 0xcf, 0x28, 0xe9, 0x77, 0xa7,
            0x69, 0x15, 0x70, 0x1c,
        ];
        let mut sig_blk = [0u8; crate::secure_boot::SECURE_BOOT_V2_SIG_BLOCK_BYTES];
        sig_blk[0] = crate::secure_boot::SECURE_BOOT_V2_MAGIC;
        sig_blk[1] = crate::secure_boot::SECURE_BOOT_V2_ECDSA_VERSION;
        sig_blk[2] = crate::secure_boot::SECURE_BOOT_V2_SHA256;
        sig_blk[4..36].copy_from_slice(&digest);
        sig_blk[36] = 2;
        sig_blk[37..69].copy_from_slice(&qx_be);
        sig_blk[37..69].reverse();
        sig_blk[69..101].copy_from_slice(&qy_be);
        sig_blk[69..101].reverse();
        sig_blk[101..133].copy_from_slice(&r_be);
        sig_blk[101..133].reverse();
        sig_blk[133..165].copy_from_slice(&s_be);
        sig_blk[133..165].reverse();
        let crc = crate::secure_boot::crc32_ieee(&sig_blk[..1196]).to_le_bytes();
        sig_blk[1196..1200].copy_from_slice(&crc);
        flash.write_raw(0xE000, &sig_blk).expect("write sig 0xE000");

        let mut sha = crate::image_verify::Sha256::new();
        sha.update(&sig_blk[36..101]);
        let mut efuse = crate::rom_boundary::MockEfuse::new();
        efuse.secure_boot_mode = SecureBootMode::V2;
        efuse.secure_boot_key_digest = sha.finalize();
        let mut rsa = crate::secure_boot::SoftwareRsa;

        assert_eq!(
            verify_partition_table_v2_signature_at(
                &mut flash, &mut efuse, &mut rsa, 0xD000, 0xE000
            ),
            Ok(())
        );
        // Legacy default 0x8000 offset must fail with DigestMismatch.
        assert_eq!(
            verify_partition_table_v2_signature(&mut flash, &mut efuse, &mut rsa, 0xE000),
            Err(SecureBootError::DigestMismatch)
        );
        // Flipping a byte inside [0xD000..0xE000) must fail with DigestMismatch.
        flash.write_raw(0xD010, &[0x00]).expect("tamper table");
        assert_eq!(
            verify_partition_table_v2_signature_at(
                &mut flash, &mut efuse, &mut rsa, 0xD000, 0xE000
            ),
            Err(SecureBootError::DigestMismatch)
        );
    }

    #[test]
    fn parse_partition_table_with_opts_enforces_bootloader_floor_journal_sectors_and_capacity() {
        let mut raw = [0xFFu8; 64];
        let app = make_entry(PART_TYPE_APP, PART_SUBTYPE_FACTORY, 0x2_0000, 0x10_0000);
        let md5 = encode_md5_entry(&app);
        raw[0..32].copy_from_slice(&app);
        raw[32..64].copy_from_slice(&md5);

        let mut flash = MockFlash::<32>::with_capacity_bytes(FLASH_SIZE_BYTES);
        for off in [0x2000u32, 0x3000, 0x4000, 0x7000, 0x8000, 0x9000, 0xA000] {
            flash.write_raw(off, &raw).expect("write table");
        }

        // Offsets in 0x2000..=0x7000 overlap the 2nd-stage bootloader and must fail.
        for bad_off in [0x2000u32, 0x3000, 0x4000, 0x7000, 0x8500, 0x2_1000] {
            let opts = PartitionParseOpts {
                table_offset: bad_off,
                md5_policy: crate::config::Md5Policy::Optional,
                journal_sectors: 0,
            };
            assert_eq!(
                parse_partition_table_with_opts(&mut flash, opts),
                Err(PartitionError::InvalidTable),
                "bad table_offset 0x{bad_off:X}"
            );
        }

        // journal_sectors > MAX_JOURNAL_SECTORS must be rejected.
        for bad_journal in [3u8, u8::MAX] {
            let opts = PartitionParseOpts {
                table_offset: 0xA000,
                md5_policy: crate::config::Md5Policy::Mandatory,
                journal_sectors: bad_journal,
            };
            assert_eq!(
                parse_partition_table_with_opts(&mut flash, opts),
                Err(PartitionError::InvalidTable)
            );
        }

        // journal_sectors = 1 requires table_offset >= 0x9000.
        assert_eq!(
            parse_partition_table_with_opts(
                &mut flash,
                PartitionParseOpts {
                    table_offset: 0x8000,
                    md5_policy: crate::config::Md5Policy::Mandatory,
                    journal_sectors: 1,
                },
            ),
            Err(PartitionError::InvalidTable)
        );
        assert!(parse_partition_table_with_opts(
            &mut flash,
            PartitionParseOpts {
                table_offset: 0x9000,
                md5_policy: crate::config::Md5Policy::Mandatory,
                journal_sectors: 1,
            },
        )
        .is_ok());

        // journal_sectors = 2 requires table_offset >= 0xA000.
        for too_low in [0x8000u32, 0x9000] {
            assert_eq!(
                parse_partition_table_with_opts(
                    &mut flash,
                    PartitionParseOpts {
                        table_offset: too_low,
                        md5_policy: crate::config::Md5Policy::Mandatory,
                        journal_sectors: 2,
                    },
                ),
                Err(PartitionError::InvalidTable)
            );
        }
        assert!(parse_partition_table_with_opts(
            &mut flash,
            PartitionParseOpts {
                table_offset: 0xA000,
                md5_policy: crate::config::Md5Policy::Mandatory,
                journal_sectors: 2,
            },
        )
        .is_ok());

        // Up-front table_offset + 0x1000 <= flash_capacity check.
        let mut tiny_flash = MockFlash::<16>::with_capacity_bytes(0xD000);
        tiny_flash.write_raw(0x8000, &raw).expect("write 0x8000");
        assert_eq!(
            parse_partition_table_with_opts(
                &mut tiny_flash,
                PartitionParseOpts {
                    table_offset: 0xD000,
                    md5_policy: crate::config::Md5Policy::Mandatory,
                    journal_sectors: 0,
                },
            ),
            Err(PartitionError::InvalidTable)
        );

        // min_part_offset clamps below MIN_PARTITION_OFFSET and below table_offset + 0x1000.
        let mut nvs_raw = [0xFFu8; 96];
        let bad_nvs = make_entry(PART_TYPE_DATA, PART_SUBTYPE_DATA_NVS, 0xD000, 0x1000);
        nvs_raw[0..32].copy_from_slice(&bad_nvs);
        nvs_raw[32..64].copy_from_slice(&app);
        let nvs_md5 = encode_md5_entry(&nvs_raw[..64]);
        nvs_raw[64..96].copy_from_slice(&nvs_md5);
        flash.write_raw(0xD000, &nvs_raw).expect("write nvs bad");
        assert_eq!(
            parse_partition_table_with_opts(
                &mut flash,
                PartitionParseOpts {
                    table_offset: 0xD000,
                    md5_policy: crate::config::Md5Policy::Mandatory,
                    journal_sectors: 0,
                },
            ),
            Err(PartitionError::InvalidTable)
        );

        // min_table_offset_for computes SoC-aware floors across boot offsets.
        assert_eq!(min_table_offset_for(0x0000, 0), Ok(0x8000));
        assert_eq!(min_table_offset_for(0x1000, 0), Ok(0x8000));
        assert_eq!(min_table_offset_for(0x2000, 0), Ok(0x8000));
        assert_eq!(min_table_offset_for(0x1000, 1), Ok(0x9000));
        assert_eq!(min_table_offset_for(0x1000, 2), Ok(0xA000));
        assert_eq!(
            min_table_offset_for(0x2_0000, 0),
            Err(PartitionError::InvalidTable)
        );
    }
}
