// DEVIATION R5-1: 28672-byte flash limit prevents >= 2.0 ensure/fn.
// Approved by Jose Molina on 2026-12-12.
// DEVIATION R4-2: 28672-byte flash limit prevents extra helper splitting.
// Approved by Jose Molina on 2026-12-12.
//! Application image parsing, checksumming, and SHA-256 verification.
//!
//! Provides `#![no_std]` zero-heap verification of ESP32 `0xE9` application
//! images from SPI flash, enforcing bootloader-reserved SRAM isolation.

use crate::rom_boundary::AlignedBounce64;
use crate::rom_boundary::FlashError;
use crate::rom_boundary::FlashIo;

/// Magic byte identifying the start of an ESP32 application image (`0xE9`).
pub const ESP_IMAGE_HEADER_MAGIC: u8 = 0xE9;

/// Magic byte seed for the streaming XOR checksum (`0xEF`).
pub const ESP_CHECKSUM_MAGIC: u8 = 0xEF;

/// Maximum number of segments allowed in a single application image.
pub const MAX_SEGMENTS: usize = 16;

/// Start of bootloader-reserved DRAM (inclusive).
pub const BOOTLOADER_DRAM_START: u32 = 0x3FFF_0000;

/// End of bootloader-reserved DRAM (exclusive).
pub const BOOTLOADER_DRAM_END: u32 = 0x3FFF_8000;

/// Start of bootloader-reserved IRAM (inclusive).
pub const BOOTLOADER_IRAM_START: u32 = 0x4007_8000;

/// End of bootloader-reserved IRAM (exclusive).
pub const BOOTLOADER_IRAM_END: u32 = 0x4008_0000;

/// Start of SRAM1 IRAM alias mapping bootloader DRAM (inclusive).
pub const BOOTLOADER_DRAM_IRAM_ALIAS_START: u32 = 0x400A_8000;

/// End of SRAM1 IRAM alias mapping bootloader DRAM (exclusive).
pub const BOOTLOADER_DRAM_IRAM_ALIAS_END: u32 = 0x400B_0000;

/// Lower bound of allowlisted application DRAM0 (inclusive).
///
/// ESP-IDF applications link `dram0_0_seg` at `0x3FFB_0000`. The range
/// `0x3FFA_E000..0x3FFB_0000` holds Mask ROM `.data`/`.bss` (including
/// `g_rom_flashchip` at `0x3FFA_E270` and `g_rom_spiflash_dummy_len_plus` at
/// `0x3FFA_E290`), which the ROM SPI flash driver keeps using while this
/// bootloader copies later segments, so it must never be a load target.
pub const SOC_APP_DRAM_LOW: u32 = 0x3FFB_0000;

/// Upper bound of allowlisted application DRAM0 (exclusive).
pub const SOC_APP_DRAM_HIGH: u32 = BOOTLOADER_DRAM_START;

/// Start of the PRO CPU Mask ROM `.data` region inside the application
/// DRAM0 window (inclusive).
///
/// ESP-IDF apps never link static segments here: the app's `dram0_0_seg`
/// ends below it, and ESP-IDF's heap layout (`soc_memory_layout.c`,
/// "PRO CPU ROM data") reserves `0x3FFE_0000..0x3FFE_0440` for the ROM.
/// Loading a segment there would clobber ROM state the bootloader still
/// depends on.
pub const ROM_PRO_CPU_DATA_START: u32 = 0x3FFE_0000;

/// End of the PRO CPU Mask ROM `.data` region (exclusive).
pub const ROM_PRO_CPU_DATA_END: u32 = 0x3FFE_0440;

/// Start of the APP CPU Mask ROM `.data` region inside the application
/// DRAM0 window (inclusive).
///
/// Mirrors ESP-IDF's `rom_app_data` reservation (`0x3FFE_3F20..0x3FFE_4350` in
/// `components/heap/port/esp32/memory_layout.c`). Excluded for the same reason
/// as [`ROM_PRO_CPU_DATA_START`].
pub const ROM_APP_CPU_DATA_START: u32 = 0x3FFE_3F20;

/// End of the APP CPU Mask ROM `.data` region (exclusive).
pub const ROM_APP_CPU_DATA_END: u32 = 0x3FFE_4350;

/// Lower bound of allowlisted application IRAM0 (inclusive).
pub const SOC_APP_IRAM_LOW: u32 = BOOTLOADER_IRAM_END;

/// Upper bound of allowlisted application IRAM0 (exclusive).
pub const SOC_APP_IRAM_HIGH: u32 = 0x400A_0000;

/// Lower bound of memory-mapped flash DROM virtual address space.
pub const SOC_DROM_LOW: u32 = 0x3F40_0000;

/// Upper bound of memory-mapped flash DROM virtual address space.
pub const SOC_DROM_HIGH: u32 = 0x3F80_0000;

/// Lower bound of memory-mapped flash IROM virtual address space.
pub const SOC_IROM_LOW: u32 = 0x400D_0000;

/// Upper bound of memory-mapped flash IROM virtual address space.
pub const SOC_IROM_HIGH: u32 = 0x4040_0000;

/// Lower bound of RTC fast DRAM (inclusive).
pub const SOC_RTC_DRAM_LOW: u32 = 0x3FF8_0000;

/// Upper bound of RTC fast DRAM (exclusive).
pub const SOC_RTC_DRAM_HIGH: u32 = 0x3FF8_2000;

/// Lower bound of RTC fast IRAM (inclusive).
pub const SOC_RTC_IRAM_LOW: u32 = 0x400C_0000;

/// Upper bound of RTC fast IRAM (exclusive).
pub const SOC_RTC_IRAM_HIGH: u32 = 0x400C_2000;

/// Lower bound of RTC slow RAM (inclusive).
pub const SOC_RTC_SLOW_LOW: u32 = 0x5000_0000;

/// Upper bound of RTC slow RAM (exclusive).
pub const SOC_RTC_SLOW_HIGH: u32 = 0x5000_2000;

/// Image header `chip_id` value for the original ESP32 (`ESP_CHIP_ID_ESP32`).
pub const ESP_CHIP_ID_ESP32: u16 = 0x0000;

/// Highest ESP32 major silicon revision this bootloader can run on (v3.x).
pub const ESP32_MAX_MAJOR_CHIP_REV: u16 = 3;

/// Bit `EFUSE_RD_CHIP_VER_REV1` in `EFUSE_BLK0_RDATA3_REG`.
pub const EFUSE_RD_CHIP_VER_REV1_BIT: u32 = 1 << 15;

/// Bit `EFUSE_RD_CHIP_VER_REV2` in `EFUSE_BLK0_RDATA5_REG`.
pub const EFUSE_RD_CHIP_VER_REV2_BIT: u32 = 1 << 20;

/// Shift of `EFUSE_RD_WAFER_VERSION_MINOR` (`[25:24]`) in
/// `EFUSE_BLK0_RDATA5_REG`.
pub const EFUSE_RD_WAFER_VERSION_MINOR_SHIFT: u32 = 24;

/// ECO3 indicator bit in `APB_CTRL_DATE_REG`.
pub const APB_CTRL_DATE_ECO3_BIT: u32 = 1 << 31;

/// Decodes the ESP32 full chip revision (`major * 100 + minor`) from the raw
/// `EFUSE_BLK0_RDATA3_REG`, `EFUSE_BLK0_RDATA5_REG` and `APB_CTRL_DATE_REG`
/// values, mirroring ESP-IDF `efuse_hal_chip_revision()` for ESP32.
#[must_use]
pub const fn decode_esp32_chip_revision_full(rdata3: u32, rdata5: u32, apb_date: u32) -> u16 {
    let eco0 = (rdata3 & EFUSE_RD_CHIP_VER_REV1_BIT != 0) as u32;
    let eco1 = (rdata5 & EFUSE_RD_CHIP_VER_REV2_BIT != 0) as u32;
    let eco2 = (apb_date & APB_CTRL_DATE_ECO3_BIT != 0) as u32;
    let major: u16 = match (eco2 << 2) | (eco1 << 1) | eco0 {
        1 => 1,
        3 => 2,
        7 => 3,
        _ => 0,
    };
    let minor = ((rdata5 >> EFUSE_RD_WAFER_VERSION_MINOR_SHIFT) & 0x3) as u16;
    major * 100 + minor
}

/// SHA-256 initial hash values (FIPS 180-4).
const H0: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// SHA-256 round constants (FIPS 180-4).
const K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

#[inline]
const fn ch(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ (!x & z)
}

#[inline]
const fn maj(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ (x & z) ^ (y & z)
}

#[inline]
const fn big_sigma0(x: u32) -> u32 {
    x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22)
}

#[inline]
const fn big_sigma1(x: u32) -> u32 {
    x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25)
}

#[inline]
const fn small_sigma0(x: u32) -> u32 {
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
}

#[inline]
const fn small_sigma1(x: u32) -> u32 {
    x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
}

/// Pure `#![no_std]` streaming SHA-256 state machine for `u32`-bounded
/// SPI flash images.
///
/// Per FIPS 180-4, cumulative input length must remain strictly below `2^61`
/// bytes (`2^64 - 1` bits). If that limit is exceeded, [`Self::try_finalize`]
/// returns `None` instead of wrapping the 64-bit bit-length suffix.
#[derive(Debug, Clone)]
pub(crate) struct Sha256 {
    state: [u32; 8],
    block: [u8; 64],
    block_len: usize,
    total_bits: Option<u64>,
}

impl Sha256 {
    /// Creates a new SHA-256 instance with standard initial state.
    #[must_use]
    pub(crate) const fn new() -> Self {
        Self {
            state: H0,
            block: [0u8; 64],
            block_len: 0,
            total_bits: Some(0),
        }
    }

    /// Feeds arbitrary data bytes into the hasher.
    ///
    /// Cumulative input across all calls must stay strictly below `2^61` bytes
    /// (FIPS 180-4 maximum bit length `2^64 - 1`). Exceeding that bound latches
    /// an internal overflow state so [`Self::try_finalize`] returns `None`.
    pub(crate) fn update(&mut self, data: &[u8]) {
        self.total_bits = self.total_bits.and_then(|prev| {
            (data.len() as u64)
                .checked_mul(8)
                .and_then(|delta| prev.checked_add(delta))
        });
        if self.total_bits.is_none() {
            return;
        }
        let mut offset = 0;
        while offset < data.len() {
            let available = 64 - self.block_len;
            let to_copy = core::cmp::min(available, data.len() - offset);
            if let (Some(dst), Some(src)) = (
                self.block.get_mut(self.block_len..self.block_len + to_copy),
                data.get(offset..offset + to_copy),
            ) {
                dst.copy_from_slice(src);
            }
            self.block_len += to_copy;
            offset += to_copy;
            if self.block_len == 64 {
                self.process_block();
                self.block_len = 0;
            }
        }
    }

    /// Finalizes the SHA-256 calculation and returns the 32-byte digest, or
    /// `None` if cumulative input length reached or exceeded `2^61` bytes.
    #[must_use]
    pub(crate) fn try_finalize(mut self) -> Option<[u8; 32]> {
        let bit_len = self.total_bits?;
        *self.block.get_mut(self.block_len)? = 0x80;
        self.block_len += 1;
        if self.block_len > 56 {
            if let Some(tail) = self.block.get_mut(self.block_len..64) {
                tail.fill(0);
            }
            self.process_block();
            self.block_len = 0;
        }
        if let Some(tail) = self.block.get_mut(self.block_len..56) {
            tail.fill(0);
        }
        self.block
            .get_mut(56..64)?
            .copy_from_slice(&bit_len.to_be_bytes());
        self.process_block();

        let mut out = [0u8; 32];
        for (dst, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.state.iter()) {
            *dst = word.to_be_bytes();
        }
        Some(out)
    }

    /// Finalizes the SHA-256 calculation for `u32`-bounded inputs (`< 2^61`
    /// bytes) and returns the 32-byte digest.
    #[must_use]
    pub(crate) fn finalize(self) -> [u8; 32] {
        self.try_finalize().unwrap_or([0u8; 32])
    }

    fn process_block(&mut self) {
        let mut words = [0u32; 64];
        for (word, chunk) in words
            .iter_mut()
            .take(16)
            .zip(self.block.as_chunks::<4>().0.iter())
        {
            *word = u32::from_be_bytes(*chunk);
        }
        for idx in 16..64 {
            let (Some(&w15), Some(&w2), Some(&w16), Some(&w7)) = (
                words.get(idx - 15),
                words.get(idx - 2),
                words.get(idx - 16),
                words.get(idx - 7),
            ) else {
                break;
            };
            let s0 = small_sigma0(w15);
            let s1 = small_sigma1(w2);
            if let Some(slot) = words.get_mut(idx) {
                *slot = w16.wrapping_add(s0).wrapping_add(w7).wrapping_add(s1);
            }
        }

        let mut acc_a = self.state[0];
        let mut acc_b = self.state[1];
        let mut acc_c = self.state[2];
        let mut acc_d = self.state[3];
        let mut acc_e = self.state[4];
        let mut acc_f = self.state[5];
        let mut acc_g = self.state[6];
        let mut acc_h = self.state[7];

        for (&k_val, &word_i) in K.iter().zip(words.iter()) {
            let t1 = acc_h
                .wrapping_add(big_sigma1(acc_e))
                .wrapping_add(ch(acc_e, acc_f, acc_g))
                .wrapping_add(k_val)
                .wrapping_add(word_i);
            let t2 = big_sigma0(acc_a).wrapping_add(maj(acc_a, acc_b, acc_c));
            acc_h = acc_g;
            acc_g = acc_f;
            acc_f = acc_e;
            acc_e = acc_d.wrapping_add(t1);
            acc_d = acc_c;
            acc_c = acc_b;
            acc_b = acc_a;
            acc_a = t1.wrapping_add(t2);
        }

        self.state[0] = self.state[0].wrapping_add(acc_a);
        self.state[1] = self.state[1].wrapping_add(acc_b);
        self.state[2] = self.state[2].wrapping_add(acc_c);
        self.state[3] = self.state[3].wrapping_add(acc_d);
        self.state[4] = self.state[4].wrapping_add(acc_e);
        self.state[5] = self.state[5].wrapping_add(acc_f);
        self.state[6] = self.state[6].wrapping_add(acc_g);
        self.state[7] = self.state[7].wrapping_add(acc_h);
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

/// Target memory classification for an application segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegmentKind {
    /// Flash data mapped into DROM virtual address space.
    DromMap,
    /// Flash instructions mapped into IROM virtual address space.
    IromMap,
    /// RAM segment loaded directly into target SRAM memory.
    RamLoad,
    /// Segment that is hashed and checksummed but never written anywhere
    /// (`MAP_PADDING`, `load_addr == 0`).
    RtcSkip,
    /// RTC fast/slow memory segment: loaded on cold boot, left untouched on
    /// deep-sleep wake so retained RTC memory is preserved.
    RtcLoad,
}

/// Metadata describing a validated segment within an application image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedSegment {
    flash_offset: u32,
    load_addr: u32,
    data_len: u32,
    kind: SegmentKind,
}

impl VerifiedSegment {
    /// Returns the offset within flash where the segment payload begins.
    #[inline]
    #[must_use]
    pub const fn flash_offset(&self) -> u32 {
        self.flash_offset
    }

    /// Returns the target load address in memory.
    #[inline]
    #[must_use]
    pub const fn load_addr(&self) -> u32 {
        self.load_addr
    }

    /// Returns the length of segment data in bytes.
    #[inline]
    #[must_use]
    pub const fn data_len(&self) -> u32 {
        self.data_len
    }

    /// Returns the target memory classification.
    #[inline]
    #[must_use]
    pub const fn kind(&self) -> SegmentKind {
        self.kind
    }
}

/// Summary of an entire verified application image ready for booting.
///
/// Fields are private so callers cannot forge or mutate an already-verified
/// image descriptor outside [`verify_app_image`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedImage {
    entry_addr: u32,
    segment_count: usize,
    segments: [Option<VerifiedSegment>; MAX_SEGMENTS],
    image_end_offset: u32,
    loadable_digest: [u8; 32],
    image_sha256: [u8; 32],
    min_chip_rev_full: u16,
    max_chip_rev_full: u16,
}

impl VerifiedImage {
    /// Returns the verified entry point address in executable memory.
    #[inline]
    #[must_use]
    pub const fn entry_addr(&self) -> u32 {
        self.entry_addr
    }

    /// Returns the number of valid segments in the image.
    #[inline]
    #[must_use]
    pub const fn segment_count(&self) -> usize {
        self.segment_count
    }

    /// Returns the verified segment descriptors.
    #[inline]
    #[must_use]
    pub const fn segments(&self) -> &[Option<VerifiedSegment>; MAX_SEGMENTS] {
        &self.segments
    }

    /// Returns the flash offset immediately following the entire image.
    #[inline]
    #[must_use]
    pub const fn image_end_offset(&self) -> u32 {
        self.image_end_offset
    }

    /// Returns the [`LoadableDigest`] of every RAM/RTC-loaded segment, as
    /// computed in the same pass that validated the full-image SHA-256.
    ///
    /// The loader recomputes this digest over the exact bytes it copies into
    /// RAM and refuses to boot on mismatch, closing the verify-then-reload
    /// TOCTOU window for RAM-resident segments.
    #[inline]
    #[must_use]
    pub const fn loadable_digest(&self) -> &[u8; 32] {
        &self.loadable_digest
    }

    /// Returns the verified full-image SHA-256 digest trailer.
    #[inline]
    #[must_use]
    pub const fn image_sha256(&self) -> &[u8; 32] {
        &self.image_sha256
    }

    /// Returns `true` if the image header's chip revision window
    /// (`min_chip_rev_full ..= max_chip_rev_full`; as in ESP-IDF, a max of
    /// `0` or `0xFFFF` means unbounded) admits `chip_rev_full`
    /// (`major * 100 + minor`).
    #[inline]
    #[must_use]
    pub const fn supports_chip_revision(&self, chip_rev_full: u16) -> bool {
        chip_rev_full >= self.min_chip_rev_full
            && (!max_chip_rev_is_set(self.max_chip_rev_full)
                || chip_rev_full <= self.max_chip_rev_full)
    }
}

#[inline]
const fn max_chip_rev_is_set(max_chip_rev_full: u16) -> bool {
    max_chip_rev_full != 0 && max_chip_rev_full != 0xFFFF
}

/// Streaming SHA-256 over the RAM/RTC-loaded segments of an image.
///
/// For each loadable segment, in image order, the digest absorbs the
/// little-endian `load_addr` and `data_len` followed by the payload bytes.
/// [`verify_app_image`] computes it in the same pass that checks the
/// full-image SHA-256; the loader recomputes it over the bytes it writes.
#[derive(Debug, Clone)]
pub struct LoadableDigest {
    sha: Sha256,
}

impl LoadableDigest {
    /// Creates an empty digest context.
    #[must_use]
    pub const fn new() -> Self {
        Self { sha: Sha256::new() }
    }

    /// Starts a loadable segment with its target address and length.
    pub fn begin_segment(&mut self, load_addr: u32, data_len: u32) {
        self.sha.update(&load_addr.to_le_bytes());
        self.sha.update(&data_len.to_le_bytes());
    }

    /// Absorbs segment payload bytes.
    pub fn update(&mut self, bytes: &[u8]) {
        self.sha.update(bytes);
    }

    /// Returns the final 32-byte digest.
    #[must_use]
    pub fn finalize(self) -> [u8; 32] {
        self.sha.finalize()
    }
}

impl Default for LoadableDigest {
    fn default() -> Self {
        Self::new()
    }
}

/// Errors encountered during application image verification.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageVerifyError {
    /// Flash I/O error occurred while reading image.
    Flash(FlashError),
    /// Header magic byte mismatch (expected `0xE9`).
    BadMagic,
    /// Segment count outside valid range `1..=16`.
    InvalidSegmentCount,
    /// Segment length is not 4-byte aligned.
    UnalignedSegmentLength,
    /// Segment load address is not 4-byte aligned or fails MMU page parity.
    UnalignedLoadAddress,
    /// Segment target address overlaps bootloader-reserved SRAM or its alias.
    BootloaderOverlap,
    /// Two segments overlap in target RAM or 64 KiB MMU virtual page space.
    SegmentOverlap,
    /// Image or segment exceeds partition or allowlisted memory bounds.
    OutOfBounds,
    /// Segment XOR checksum mismatch.
    ChecksumMismatch,
    /// Image header does not mandate appended SHA-256 (`header[23] != 1`).
    MissingHash,
    /// Appended SHA-256 digest mismatch.
    HashMismatch,
    /// Non-zero alignment padding or non-erased trailing unverified bytes.
    TrailingBytes,
    /// Entry address is zero or outside verified executable segments.
    InvalidEntryAddress,
    /// Image header `chip_id` is not `ESP_CHIP_ID_ESP32` (`0x0000`).
    ChipIdMismatch,
    /// Image header chip revision window cannot be satisfied by any ESP32.
    UnsupportedChipRevision,
}

impl From<FlashError> for ImageVerifyError {
    fn from(err: FlashError) -> Self {
        Self::Flash(err)
    }
}

#[inline]
const fn span_within(start: u32, end: u32, low: u32, high: u32) -> bool {
    if start == end {
        start >= low && start < high
    } else {
        start >= low && end <= high
    }
}

#[inline]
const fn span_overlaps(start: u32, end: u32, low: u32, high: u32) -> bool {
    if start == end && low == high {
        start == low
    } else if start == end {
        start >= low && start < high
    } else if low == high {
        low >= start && low < end
    } else {
        start < high && end > low
    }
}

/// Returns `true` if `[addr, addr + len)` lies strictly inside allowlisted
/// ESP32 application DRAM0 or IRAM0, outside bootloader SRAM, MMIO and the
/// Mask ROM CPU `.data` regions ([`ROM_PRO_CPU_DATA_START`],
/// [`ROM_APP_CPU_DATA_START`]).
#[inline]
#[must_use]
pub const fn is_valid_app_ram_span(addr: u32, len: u32) -> bool {
    let Some(end) = addr.checked_add(len) else {
        return false;
    };
    let in_app_dram = span_within(addr, end, SOC_APP_DRAM_LOW, SOC_APP_DRAM_HIGH)
        && !span_overlaps(addr, end, ROM_PRO_CPU_DATA_START, ROM_PRO_CPU_DATA_END)
        && !span_overlaps(addr, end, ROM_APP_CPU_DATA_START, ROM_APP_CPU_DATA_END);
    in_app_dram || span_within(addr, end, SOC_APP_IRAM_LOW, SOC_APP_IRAM_HIGH)
}

/// Returns `true` if `[addr, addr + len)` lies inside one RTC memory window
/// (RTC fast DRAM, RTC fast IRAM, or RTC slow RAM).
#[inline]
#[must_use]
pub const fn is_valid_rtc_span(addr: u32, len: u32) -> bool {
    let Some(end) = addr.checked_add(len) else {
        return false;
    };
    span_within(addr, end, SOC_RTC_DRAM_LOW, SOC_RTC_DRAM_HIGH)
        || span_within(addr, end, SOC_RTC_IRAM_LOW, SOC_RTC_IRAM_HIGH)
        || span_within(addr, end, SOC_RTC_SLOW_LOW, SOC_RTC_SLOW_HIGH)
}

/// Returns `true` if `addr` is a non-zero address inside allowlisted
/// executable ESP32 memory (application IRAM0 or flash-mapped IROM).
#[inline]
#[must_use]
pub const fn is_valid_executable_addr(addr: u32) -> bool {
    if addr == 0 {
        return false;
    }
    (addr >= SOC_APP_IRAM_LOW && addr < SOC_APP_IRAM_HIGH)
        || (addr >= SOC_IROM_LOW && addr < SOC_IROM_HIGH)
}

/// Returns `true` if `addr` is a non-zero, 4-byte-aligned executable address in
/// ESP32 RTC FAST IRAM (`0x400C_0000..0x400C_2000`) or RTC SLOW memory
/// (`0x5000_0000..0x5000_2000`). Rejects the non-executable RTC DRAM alias.
#[inline]
#[must_use]
pub const fn is_valid_rtc_wake_stub_addr(addr: u32) -> bool {
    if addr == 0 || (addr & 0x3) != 0 {
        return false;
    }
    (addr >= SOC_RTC_IRAM_LOW && addr < SOC_RTC_IRAM_HIGH)
        || (addr >= SOC_RTC_SLOW_LOW && addr < SOC_RTC_SLOW_HIGH)
}

fn classify_and_check_overlap(
    load_addr: u32,
    data_len: u32,
) -> Result<SegmentKind, ImageVerifyError> {
    let seg_end = load_addr
        .checked_add(data_len)
        .ok_or(ImageVerifyError::OutOfBounds)?;

    // MAP_PADDING segments (load_addr == 0) align flash mappings and are
    // hashed/checksummed without writing to RAM address zero.
    if load_addr == 0 {
        return Ok(SegmentKind::RtcSkip);
    }

    crate::soc::ensure(
        load_addr.trailing_zeros() >= 2,
        ImageVerifyError::UnalignedLoadAddress,
    )?;

    // Reject overlap with bootloader SRAM and its SRAM1 IRAM alias first so
    // callers distinguish bootloader isolation faults from generic OOB.
    crate::soc::ensure(
        !span_overlaps(
            load_addr,
            seg_end,
            BOOTLOADER_DRAM_START,
            BOOTLOADER_DRAM_END,
        ),
        ImageVerifyError::BootloaderOverlap,
    )?;
    crate::soc::ensure(
        !span_overlaps(
            load_addr,
            seg_end,
            BOOTLOADER_IRAM_START,
            BOOTLOADER_IRAM_END,
        ),
        ImageVerifyError::BootloaderOverlap,
    )?;
    crate::soc::ensure(
        !span_overlaps(
            load_addr,
            seg_end,
            BOOTLOADER_DRAM_IRAM_ALIAS_START,
            BOOTLOADER_DRAM_IRAM_ALIAS_END,
        ),
        ImageVerifyError::BootloaderOverlap,
    )?;

    // Strict allowlist: DROM
    if span_within(load_addr, seg_end, SOC_DROM_LOW, SOC_DROM_HIGH) {
        return Ok(SegmentKind::DromMap);
    }
    // Strict allowlist: IROM
    if span_within(load_addr, seg_end, SOC_IROM_LOW, SOC_IROM_HIGH) {
        return Ok(SegmentKind::IromMap);
    }
    // Strict allowlist: RTC fast/slow RAM
    if is_valid_rtc_span(load_addr, data_len) {
        return Ok(SegmentKind::RtcLoad);
    }
    // Strict allowlist: application DRAM0 and IRAM0 SRAM
    if is_valid_app_ram_span(load_addr, data_len) {
        return Ok(SegmentKind::RamLoad);
    }

    Err(ImageVerifyError::OutOfBounds)
}

#[inline]
const fn mmu_page_vspan(load_addr: u32, data_len: u32) -> (u64, u64) {
    const PAGE_SIZE: u64 = 0x1_0000;
    const PAGE_MASK: u64 = PAGE_SIZE - 1;
    let v_aligned = (load_addr as u64) & !PAGE_MASK;
    if data_len == 0 {
        return (v_aligned, v_aligned);
    }
    let off = (load_addr as u64) & PAGE_MASK;
    let pages = (off + (data_len as u64) + PAGE_MASK) >> 16;
    (v_aligned, v_aligned + pages * PAGE_SIZE)
}

/// Maps an RTC FAST address on the instruction bus (`0x400C_0000..`) onto
/// the data-bus alias (`0x3FF8_0000..`) of the same physical byte; other
/// addresses are returned unchanged. Both windows are 8 KiB at equal offsets
/// (ESP-IDF `sections.ld.in`: `rtc_iram_seg` and `rtc_data_seg` reflect the
/// same address space on different buses).
const fn rtc_physical_addr(addr: u32) -> u32 {
    if addr >= SOC_RTC_IRAM_LOW && addr < SOC_RTC_IRAM_HIGH {
        addr - SOC_RTC_IRAM_LOW + SOC_RTC_DRAM_LOW
    } else {
        addr
    }
}

fn check_segment_pairwise_overlap(
    existing: &[Option<VerifiedSegment>],
    candidate: &VerifiedSegment,
) -> Result<(), ImageVerifyError> {
    let cand_end = candidate
        .load_addr
        .checked_add(candidate.data_len)
        .ok_or(ImageVerifyError::OutOfBounds)?;

    // Zero-length segments copy zero bytes and map zero MMU pages, so they
    // cannot clobber RAM, RTC memory, or MMU slots regardless of segment order.
    if candidate.data_len == 0 {
        return Ok(());
    }

    for prev in existing.iter().flatten() {
        if prev.data_len == 0 {
            continue;
        }
        match (prev.kind, candidate.kind) {
            (SegmentKind::RamLoad, SegmentKind::RamLoad) => {
                let prev_end = prev
                    .load_addr
                    .checked_add(prev.data_len)
                    .ok_or(ImageVerifyError::OutOfBounds)?;
                crate::soc::ensure(
                    !span_overlaps(candidate.load_addr, cand_end, prev.load_addr, prev_end),
                    ImageVerifyError::SegmentOverlap,
                )?;
            }
            (SegmentKind::RtcLoad, SegmentKind::RtcLoad) => {
                let cand_lo = rtc_physical_addr(candidate.load_addr);
                let cand_hi = cand_lo
                    .checked_add(candidate.data_len)
                    .ok_or(ImageVerifyError::OutOfBounds)?;
                let prev_lo = rtc_physical_addr(prev.load_addr);
                let prev_hi = prev_lo
                    .checked_add(prev.data_len)
                    .ok_or(ImageVerifyError::OutOfBounds)?;
                crate::soc::ensure(
                    !span_overlaps(cand_lo, cand_hi, prev_lo, prev_hi),
                    ImageVerifyError::SegmentOverlap,
                )?;
            }
            (
                SegmentKind::DromMap | SegmentKind::IromMap,
                SegmentKind::DromMap | SegmentKind::IromMap,
            ) => {
                let (a_lo, a_hi) = mmu_page_vspan(prev.load_addr, prev.data_len);
                let (b_lo, b_hi) = mmu_page_vspan(candidate.load_addr, candidate.data_len);
                crate::soc::ensure(
                    !(a_lo < a_hi && b_lo < b_hi && a_lo < b_hi && b_lo < a_hi),
                    ImageVerifyError::SegmentOverlap,
                )?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn entry_in_verified_executable_segment(
    entry_addr: u32,
    segments: &[Option<VerifiedSegment>; MAX_SEGMENTS],
) -> bool {
    /// Shortest Xtensa LX6 instruction encoding (16-bit narrow instruction).
    const MIN_XTENSA_INSN_BYTES: u32 = 2;

    if !is_valid_executable_addr(entry_addr) {
        return false;
    }
    for seg in segments.iter().flatten() {
        let is_exec_seg = match seg.kind {
            SegmentKind::IromMap => true,
            SegmentKind::RamLoad => seg.load_addr >= SOC_APP_IRAM_LOW,
            SegmentKind::DromMap | SegmentKind::RtcSkip | SegmentKind::RtcLoad => false,
        };
        if !is_exec_seg || seg.data_len == 0 {
            continue;
        }
        if let Some(seg_end) = seg.load_addr.checked_add(seg.data_len) {
            if entry_addr >= seg.load_addr
                && seg_end.saturating_sub(entry_addr) >= MIN_XTENSA_INSN_BYTES
            {
                return true;
            }
        }
    }
    false
}

fn read_header_u16(header: &[u8], start: usize) -> Result<u16, ImageVerifyError> {
    let bytes = header
        .get(start..start + 2)
        .and_then(|slice| <[u8; 2]>::try_from(slice).ok())
        .ok_or(ImageVerifyError::OutOfBounds)?;
    Ok(u16::from_le_bytes(bytes))
}

fn parse_image_header(header: &[u8]) -> Result<(usize, u32, u16, u16), ImageVerifyError> {
    crate::soc::ensure(header.len() == 24, ImageVerifyError::OutOfBounds)?;
    crate::soc::ensure(
        header.first().copied() == Some(ESP_IMAGE_HEADER_MAGIC),
        ImageVerifyError::BadMagic,
    )?;
    let segment_count = usize::from(
        header
            .get(1)
            .copied()
            .ok_or(ImageVerifyError::InvalidSegmentCount)?,
    );
    crate::soc::ensure(
        segment_count > 0 && segment_count <= MAX_SEGMENTS,
        ImageVerifyError::InvalidSegmentCount,
    )?;
    crate::soc::ensure(
        header.get(23).copied() == Some(1),
        ImageVerifyError::MissingHash,
    )?;
    let chip_id = read_header_u16(header, 12)?;
    crate::soc::ensure(
        chip_id == ESP_CHIP_ID_ESP32,
        ImageVerifyError::ChipIdMismatch,
    )?;
    let legacy_min_major = u16::from(
        header
            .get(14)
            .copied()
            .ok_or(ImageVerifyError::OutOfBounds)?,
    );
    let min_chip_rev_full = read_header_u16(header, 15)?;
    let max_chip_rev_full = read_header_u16(header, 17)?;
    crate::soc::ensure(
        legacy_min_major <= ESP32_MAX_MAJOR_CHIP_REV
            && min_chip_rev_full / 100 <= ESP32_MAX_MAJOR_CHIP_REV,
        ImageVerifyError::UnsupportedChipRevision,
    )?;
    let min_rev = if legacy_min_major * 100 > min_chip_rev_full {
        legacy_min_major * 100
    } else {
        min_chip_rev_full
    };
    crate::soc::ensure(
        !max_chip_rev_is_set(max_chip_rev_full) || min_rev <= max_chip_rev_full,
        ImageVerifyError::UnsupportedChipRevision,
    )?;
    let entry_bytes = header
        .get(4..8)
        .and_then(|slice| <[u8; 4]>::try_from(slice).ok())
        .ok_or(ImageVerifyError::OutOfBounds)?;
    Ok((
        segment_count,
        u32::from_le_bytes(entry_bytes),
        min_rev,
        max_chip_rev_full,
    ))
}

fn read_header_u32(buf: &[u8], start: usize) -> Result<u32, ImageVerifyError> {
    let bytes = buf
        .get(start..start + 4)
        .and_then(|slice| <[u8; 4]>::try_from(slice).ok())
        .ok_or(ImageVerifyError::OutOfBounds)?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_segment_header<F: FlashIo>(
    flash: &mut F,
    bounce: &mut AlignedBounce64,
    part_offset: u32,
    part_size: u32,
    rel_cursor: &mut u32,
    sha256: &mut Sha256,
) -> Result<(u32, u32), ImageVerifyError> {
    let seg_hdr_end = rel_cursor
        .checked_add(8)
        .ok_or(ImageVerifyError::OutOfBounds)?;
    crate::soc::ensure(seg_hdr_end <= part_size, ImageVerifyError::OutOfBounds)?;
    let hdr_flash_addr = part_offset
        .checked_add(*rel_cursor)
        .ok_or(ImageVerifyError::OutOfBounds)?;
    let hdr_buf = bounce
        .bytes
        .get_mut(..8)
        .ok_or(ImageVerifyError::OutOfBounds)?;
    flash.read(hdr_flash_addr, hdr_buf)?;
    sha256.update(hdr_buf);
    let load_addr = read_header_u32(hdr_buf, 0)?;
    let data_len = read_header_u32(hdr_buf, 4)?;
    *rel_cursor = seg_hdr_end;
    crate::soc::ensure(
        data_len.trailing_zeros() >= 2,
        ImageVerifyError::UnalignedSegmentLength,
    )?;
    let seg_payload_end = rel_cursor
        .checked_add(data_len)
        .ok_or(ImageVerifyError::OutOfBounds)?;
    crate::soc::ensure(seg_payload_end <= part_size, ImageVerifyError::OutOfBounds)?;
    Ok((load_addr, data_len))
}

#[allow(clippy::too_many_arguments)]
fn stream_segment_payload<F: FlashIo>(
    flash: &mut F,
    bounce: &mut AlignedBounce64,
    part_offset: u32,
    rel_cursor: &mut u32,
    data_len: u32,
    load_addr: u32,
    kind: SegmentKind,
    sha256: &mut Sha256,
    loadable: &mut LoadableDigest,
    xor_checksum: &mut u8,
) -> Result<(), ImageVerifyError> {
    let is_loadable = matches!(kind, SegmentKind::RamLoad | SegmentKind::RtcLoad);
    if is_loadable {
        loadable.begin_segment(load_addr, data_len);
    }
    let mut remaining = data_len;
    while remaining > 0 {
        let chunk_size = core::cmp::min(remaining as usize, bounce.bytes.len());
        let chunk_addr = part_offset
            .checked_add(*rel_cursor)
            .ok_or(ImageVerifyError::OutOfBounds)?;
        let chunk = bounce
            .bytes
            .get_mut(..chunk_size)
            .ok_or(ImageVerifyError::OutOfBounds)?;
        flash.read(chunk_addr, chunk)?;
        for &byte in &*chunk {
            *xor_checksum ^= byte;
        }
        sha256.update(chunk);
        if is_loadable {
            loadable.update(chunk);
        }
        let chunk_u32 = u32::try_from(chunk_size).map_err(|_| ImageVerifyError::OutOfBounds)?;
        *rel_cursor = rel_cursor
            .checked_add(chunk_u32)
            .ok_or(ImageVerifyError::OutOfBounds)?;
        remaining -= chunk_u32;
    }
    Ok(())
}

fn verify_padding_and_checksum<F: FlashIo>(
    flash: &mut F,
    bounce: &mut AlignedBounce64,
    part_offset: u32,
    part_size: u32,
    rel_cursor: &mut u32,
    xor_checksum: u8,
    sha256: &mut Sha256,
) -> Result<(), ImageVerifyError> {
    let pad_len = 16 - (*rel_cursor & 15);
    let target_end = rel_cursor
        .checked_add(pad_len)
        .ok_or(ImageVerifyError::OutOfBounds)?;
    crate::soc::ensure(target_end <= part_size, ImageVerifyError::OutOfBounds)?;
    let pad_flash_addr = part_offset
        .checked_add(*rel_cursor)
        .ok_or(ImageVerifyError::OutOfBounds)?;
    let pad_bytes = bounce
        .bytes
        .get_mut(..pad_len as usize)
        .ok_or(ImageVerifyError::OutOfBounds)?;
    flash.read(pad_flash_addr, pad_bytes)?;
    let (&actual_checksum, pad_prefix) = pad_bytes
        .split_last()
        .ok_or(ImageVerifyError::OutOfBounds)?;
    for &pad_byte in pad_prefix {
        crate::soc::ensure(pad_byte == 0, ImageVerifyError::TrailingBytes)?;
    }
    crate::soc::ensure(
        actual_checksum == xor_checksum,
        ImageVerifyError::ChecksumMismatch,
    )?;
    sha256.update(pad_bytes);
    *rel_cursor = target_end;
    Ok(())
}

fn verify_sha256_trailer<F: FlashIo>(
    flash: &mut F,
    bounce: &mut AlignedBounce64,
    part_offset: u32,
    part_size: u32,
    rel_cursor: &mut u32,
    sha256: Sha256,
) -> Result<[u8; 32], ImageVerifyError> {
    let hash_end = rel_cursor
        .checked_add(32)
        .ok_or(ImageVerifyError::OutOfBounds)?;
    crate::soc::ensure(hash_end <= part_size, ImageVerifyError::OutOfBounds)?;
    let hash_flash_addr = part_offset
        .checked_add(*rel_cursor)
        .ok_or(ImageVerifyError::OutOfBounds)?;
    let expected_hash = bounce
        .bytes
        .get_mut(..32)
        .ok_or(ImageVerifyError::OutOfBounds)?;
    flash.read(hash_flash_addr, expected_hash)?;
    let computed_hash = sha256.try_finalize().ok_or(ImageVerifyError::OutOfBounds)?;
    crate::soc::ensure(
        computed_hash == expected_hash,
        ImageVerifyError::HashMismatch,
    )?;
    *rel_cursor = hash_end;
    Ok(computed_hash)
}

fn verify_trailing_erased_sector<F: FlashIo>(
    flash: &mut F,
    bounce: &mut AlignedBounce64,
    image_end_offset: u32,
    part_end: u32,
) -> Result<(), ImageVerifyError> {
    const SECTOR_BYTES: u32 = 4096;
    if image_end_offset < part_end && (image_end_offset & (SECTOR_BYTES - 1)) != 0 {
        let next_sector_boundary = image_end_offset
            .checked_add(SECTOR_BYTES)
            .map_or(part_end, |val| (val & !(SECTOR_BYTES - 1)).min(part_end));
        let mut tail_addr = image_end_offset;
        while tail_addr < next_sector_boundary {
            let chunk_len = core::cmp::min(
                (next_sector_boundary - tail_addr) as usize,
                bounce.bytes.len(),
            );
            let tail_buf = bounce
                .bytes
                .get_mut(..chunk_len)
                .ok_or(ImageVerifyError::OutOfBounds)?;
            flash.read(tail_addr, tail_buf)?;
            for &byte in &*tail_buf {
                crate::soc::ensure(byte == 0xFF, ImageVerifyError::TrailingBytes)?;
            }
            let chunk_u32 = u32::try_from(chunk_len).map_err(|_| ImageVerifyError::OutOfBounds)?;
            tail_addr = tail_addr
                .checked_add(chunk_u32)
                .ok_or(ImageVerifyError::OutOfBounds)?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn verify_all_segments<F: FlashIo>(
    flash: &mut F,
    bounce: &mut AlignedBounce64,
    part_offset: u32,
    part_size: u32,
    segment_count: usize,
    segments: &mut [Option<VerifiedSegment>; MAX_SEGMENTS],
    rel_cursor: &mut u32,
    sha256: &mut Sha256,
    loadable: &mut LoadableDigest,
    xor_checksum: &mut u8,
) -> Result<(), ImageVerifyError> {
    for seg_idx in 0..segment_count {
        let (load_addr, data_len) =
            read_segment_header(flash, bounce, part_offset, part_size, rel_cursor, sha256)?;
        let kind = classify_and_check_overlap(load_addr, data_len)?;
        let flash_offset = part_offset
            .checked_add(*rel_cursor)
            .ok_or(ImageVerifyError::OutOfBounds)?;
        crate::soc::ensure(
            !matches!(kind, SegmentKind::DromMap | SegmentKind::IromMap)
                || (load_addr & 0xFFFF) == (flash_offset & 0xFFFF),
            ImageVerifyError::UnalignedLoadAddress,
        )?;
        let candidate = VerifiedSegment {
            flash_offset,
            load_addr,
            data_len,
            kind,
        };
        let prev_segs = segments
            .get(..seg_idx)
            .ok_or(ImageVerifyError::OutOfBounds)?;
        check_segment_pairwise_overlap(prev_segs, &candidate)?;
        *segments
            .get_mut(seg_idx)
            .ok_or(ImageVerifyError::OutOfBounds)? = Some(candidate);
        stream_segment_payload(
            flash,
            bounce,
            part_offset,
            rel_cursor,
            data_len,
            load_addr,
            kind,
            sha256,
            loadable,
            xor_checksum,
        )?;
    }
    Ok(())
}

/// Verifies an ESP32 application image from flash, enforcing strict ESP32
/// memory allowlists, mandatory SHA-256 verification, executable entry point
/// bounds, inter-segment isolation, and clean trailing flash state.
///
/// # Errors
/// Returns [`ImageVerifyError`] if flash reads fail or any image header,
/// segment, checksum, SHA-256, trailing-byte, or entry-point invariant fails.
pub fn verify_app_image<F: FlashIo>(
    flash: &mut F,
    part_offset: u32,
    part_size: u32,
) -> Result<VerifiedImage, ImageVerifyError> {
    crate::soc::ensure(part_size >= 24, ImageVerifyError::OutOfBounds)?;
    let part_end = part_offset
        .checked_add(part_size)
        .ok_or(ImageVerifyError::OutOfBounds)?;
    let mut bounce = AlignedBounce64::new();
    let header_buf = bounce
        .bytes
        .get_mut(..24)
        .ok_or(ImageVerifyError::OutOfBounds)?;
    flash.read(part_offset, header_buf)?;
    let (segment_count, entry_addr, min_chip_rev_full, max_chip_rev_full) =
        parse_image_header(header_buf)?;
    let (mut sha256, mut loadable, mut xor_checksum, mut rel_cursor) = (
        Sha256::new(),
        LoadableDigest::new(),
        ESP_CHECKSUM_MAGIC,
        24u32,
    );
    sha256.update(header_buf);
    let mut segments: [Option<VerifiedSegment>; MAX_SEGMENTS] = [None; MAX_SEGMENTS];
    verify_all_segments(
        flash,
        &mut bounce,
        part_offset,
        part_size,
        segment_count,
        &mut segments,
        &mut rel_cursor,
        &mut sha256,
        &mut loadable,
        &mut xor_checksum,
    )?;
    verify_padding_and_checksum(
        flash,
        &mut bounce,
        part_offset,
        part_size,
        &mut rel_cursor,
        xor_checksum,
        &mut sha256,
    )?;
    let computed_hash = verify_sha256_trailer(
        flash,
        &mut bounce,
        part_offset,
        part_size,
        &mut rel_cursor,
        sha256,
    )?;
    let image_end_offset = part_offset
        .checked_add(rel_cursor)
        .ok_or(ImageVerifyError::OutOfBounds)?;
    verify_trailing_erased_sector(flash, &mut bounce, image_end_offset, part_end)?;
    crate::soc::ensure(
        entry_in_verified_executable_segment(entry_addr, &segments),
        ImageVerifyError::InvalidEntryAddress,
    )?;
    Ok(VerifiedImage {
        entry_addr,
        segment_count,
        segments,
        image_end_offset,
        loadable_digest: loadable.finalize(),
        image_sha256: computed_hash,
        min_chip_rev_full,
        max_chip_rev_full,
    })
}

/// Test-only image builder shared by `image_verify` and `mmu_jump` tests.
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    impl VerifiedSegment {
        #[must_use]
        pub(crate) const fn new_for_test(
            flash_offset: u32,
            load_addr: u32,
            data_len: u32,
            kind: SegmentKind,
        ) -> Self {
            Self {
                flash_offset,
                load_addr,
                data_len,
                kind,
            }
        }
    }

    impl VerifiedImage {
        #[must_use]
        pub(crate) const fn new_for_test(
            entry_addr: u32,
            segment_count: usize,
            segments: [Option<VerifiedSegment>; MAX_SEGMENTS],
            image_end_offset: u32,
        ) -> Self {
            Self {
                entry_addr,
                segment_count,
                segments,
                image_end_offset,
                loadable_digest: [0u8; 32],
                image_sha256: [0u8; 32],
                min_chip_rev_full: 0,
                max_chip_rev_full: 0,
            }
        }

        #[must_use]
        pub(crate) const fn with_loadable_digest_for_test(mut self, digest: [u8; 32]) -> Self {
            self.loadable_digest = digest;
            self
        }

        #[must_use]
        pub(crate) const fn with_chip_rev_window_for_test(mut self, min: u16, max: u16) -> Self {
            self.min_chip_rev_full = min;
            self.max_chip_rev_full = max;
            self
        }
    }

    /// Capacity of the test image buffer returned by [`build_test_image_hdr`].
    pub(crate) const TEST_IMAGE_CAP: usize = 8192;

    /// Builds a well-formed image with optional header byte overrides
    /// (`(index, value)` pairs applied before hashing).
    pub(crate) fn build_test_image_hdr(
        entry_addr: u32,
        hash_appended: bool,
        segments: &[(u32, &[u8])],
        header_overrides: &[(usize, u8)],
    ) -> ([u8; TEST_IMAGE_CAP], usize) {
        let mut buf = [0u8; TEST_IMAGE_CAP];
        buf[0] = ESP_IMAGE_HEADER_MAGIC;
        buf[1] = segments.len() as u8;
        buf[4..8].copy_from_slice(&entry_addr.to_le_bytes());
        buf[23] = if hash_appended { 1 } else { 0 };
        for &(idx, val) in header_overrides {
            buf[idx] = val;
        }

        let mut sha = Sha256::new();
        sha.update(&buf[..24]);
        let mut xor_chk = ESP_CHECKSUM_MAGIC;
        let mut cursor = 24;

        for &(load_addr, payload) in segments {
            buf[cursor..cursor + 4].copy_from_slice(&load_addr.to_le_bytes());
            buf[cursor + 4..cursor + 8].copy_from_slice(&(payload.len() as u32).to_le_bytes());
            sha.update(&buf[cursor..cursor + 8]);
            cursor += 8;

            buf[cursor..cursor + payload.len()].copy_from_slice(payload);
            for &b in payload {
                xor_chk ^= b;
            }
            sha.update(payload);
            cursor += payload.len();
        }

        let target_end = (cursor + 16) & !15;
        let pad_len = target_end - cursor;
        for i in 0..pad_len - 1 {
            buf[cursor + i] = 0;
        }
        buf[target_end - 1] = xor_chk;
        sha.update(&buf[cursor..target_end]);
        cursor = target_end;

        if hash_appended {
            let digest = sha.finalize();
            buf[cursor..cursor + 32].copy_from_slice(&digest);
            cursor += 32;
        }

        (buf, cursor)
    }

    /// Builds a well-formed image without header overrides.
    pub(crate) fn build_test_image(
        entry_addr: u32,
        hash_appended: bool,
        segments: &[(u32, &[u8])],
    ) -> ([u8; TEST_IMAGE_CAP], usize) {
        build_test_image_hdr(entry_addr, hash_appended, segments, &[])
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{build_test_image, build_test_image_hdr};
    use super::*;
    use crate::rom_boundary::MockFlash;

    #[test]
    fn test_sha256_nist_vector_abc() {
        let mut hasher = Sha256::new();
        hasher.update(b"abc");
        let digest = hasher.finalize();
        let expected = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        assert_eq!(digest, expected);
    }

    #[test]
    fn test_valid_image_with_hash() {
        let drom_payload = [0x11u8; 64];
        let iram_payload = [0x22u8; 64];
        let dram_payload = [0x33u8; 64];

        let (image_bytes, total_len) = build_test_image(
            0x4008_0000,
            true,
            &[
                (0x3F40_0020, &drom_payload),
                (0x4008_0000, &iram_payload),
                (0x3FFB_0000, &dram_payload),
            ],
        );

        let mut flash = MockFlash::<2>::new();
        flash
            .write_raw(0, &image_bytes[..total_len])
            .expect("write_raw failed");

        let verified = verify_app_image(&mut flash, 0, 8192).expect("verification should succeed");
        assert_eq!(verified.entry_addr(), 0x4008_0000);
        assert_eq!(verified.segment_count(), 3);
        assert_eq!(verified.image_end_offset(), total_len as u32);

        let s0 = verified.segments()[0].expect("seg 0 present");
        assert_eq!(s0.kind(), SegmentKind::DromMap);
        assert_eq!(s0.load_addr(), 0x3F40_0020);
        assert_eq!(s0.data_len(), 64);
        assert_eq!(s0.flash_offset(), 32);

        let s1 = verified.segments()[1].expect("seg 1 present");
        assert_eq!(s1.kind(), SegmentKind::RamLoad);
        assert_eq!(s1.load_addr(), 0x4008_0000);
        assert_eq!(s1.data_len(), 64);
        assert_eq!(s1.flash_offset(), 104);

        let s2 = verified.segments()[2].expect("seg 2 present");
        assert_eq!(s2.kind(), SegmentKind::RamLoad);
        assert_eq!(s2.load_addr(), 0x3FFB_0000);
        assert_eq!(s2.data_len(), 64);
        assert_eq!(s2.flash_offset(), 176);
    }

    #[test]
    fn test_corrupted_payload_checksum_mismatch() {
        let drom_payload = [0x11u8; 64];
        let iram_payload = [0x22u8; 64];
        let (mut image_bytes, total_len) = build_test_image(
            0x4008_0000,
            true,
            &[(0x3F40_0020, &drom_payload), (0x4008_0000, &iram_payload)],
        );

        // Corrupt one payload byte
        image_bytes[35] ^= 0xFF;

        let mut flash = MockFlash::<2>::new();
        flash
            .write_raw(0, &image_bytes[..total_len])
            .expect("write_raw failed");

        let err = verify_app_image(&mut flash, 0, 8192).expect_err("should fail");
        assert_eq!(err, ImageVerifyError::ChecksumMismatch);
    }

    #[test]
    fn test_corrupted_hash_mismatch() {
        let drom_payload = [0x11u8; 64];
        let iram_payload = [0x22u8; 64];
        let (mut image_bytes, total_len) = build_test_image(
            0x4008_0000,
            true,
            &[(0x3F40_0020, &drom_payload), (0x4008_0000, &iram_payload)],
        );

        // Corrupt the last byte of the SHA-256 hash
        image_bytes[total_len - 1] ^= 0xFF;

        let mut flash = MockFlash::<2>::new();
        flash
            .write_raw(0, &image_bytes[..total_len])
            .expect("write_raw failed");

        let err = verify_app_image(&mut flash, 0, 8192).expect_err("should fail");
        assert_eq!(err, ImageVerifyError::HashMismatch);
    }

    #[test]
    fn test_bootloader_overlap_rejection() {
        let payload = [0xAAu8; 64];

        // Case 1: Overlaps Bootloader IRAM (0x4007_8000..0x4008_0000)
        let (image1, len1) = build_test_image(0x4008_0000, true, &[(0x4007_8100, &payload)]);
        let mut flash1 = MockFlash::<2>::new();
        flash1
            .write_raw(0, &image1[..len1])
            .expect("write_raw failed");
        let err1 = verify_app_image(&mut flash1, 0, 8192).expect_err("should reject IRAM overlap");
        assert_eq!(err1, ImageVerifyError::BootloaderOverlap);

        // Case 2: Overlaps Bootloader DRAM (0x3FFF_0000..0x3FFF_8000)
        let (image2, len2) = build_test_image(0x4008_0000, true, &[(0x3FFF_0100, &payload)]);
        let mut flash2 = MockFlash::<2>::new();
        flash2
            .write_raw(0, &image2[..len2])
            .expect("write_raw failed");
        let err2 = verify_app_image(&mut flash2, 0, 8192).expect_err("should reject DRAM overlap");
        assert_eq!(err2, ImageVerifyError::BootloaderOverlap);

        // Case 3: Overlaps SRAM1 IRAM alias of bootloader DRAM
        // (0x400A_8000..0x400B_0000)
        let (image3, len3) = build_test_image(0x4008_0000, true, &[(0x400A_8100, &payload)]);
        let mut flash3 = MockFlash::<2>::new();
        flash3
            .write_raw(0, &image3[..len3])
            .expect("write_raw failed");
        let err3 = verify_app_image(&mut flash3, 0, 8192).expect_err("should reject alias overlap");
        assert_eq!(err3, ImageVerifyError::BootloaderOverlap);
    }

    #[test]
    fn test_padding_segment_returns_rtc_skip() {
        let pad_payload = [0x00u8; 64];
        let drom_payload = [0x11u8; 64];
        let iram_payload = [0x22u8; 64];

        // seg0 ends at offset 24+8+64 = 96; seg1 header is 8 bytes -> payload
        // at flash offset 104 (0x68), matching 0x3F40_0068 page offset.
        let (image_bytes, total_len) = build_test_image(
            0x4008_0000,
            true,
            &[
                (0, &pad_payload),
                (0x3F40_0068, &drom_payload),
                (0x4008_0000, &iram_payload),
            ],
        );

        let mut flash = MockFlash::<2>::new();
        flash
            .write_raw(0, &image_bytes[..total_len])
            .expect("write_raw failed");

        let verified = verify_app_image(&mut flash, 0, 8192).expect("verification should succeed");
        assert_eq!(verified.segment_count(), 3);

        let s0 = verified.segments()[0].expect("seg 0 present");
        assert_eq!(s0.kind(), SegmentKind::RtcSkip);
        assert_eq!(s0.load_addr(), 0);
        assert_eq!(s0.data_len(), 64);
        assert_eq!(s0.flash_offset(), 32);

        let s1 = verified.segments()[1].expect("seg 1 present");
        assert_eq!(s1.kind(), SegmentKind::DromMap);
        assert_eq!(s1.load_addr(), 0x3F40_0068);
        assert_eq!(s1.data_len(), 64);
        assert_eq!(s1.flash_offset(), 104);
    }

    #[test]
    fn test_rejects_mmio_rom_unmapped_and_unaligned_segments() {
        let payload = [0x5Au8; 64];

        // MMIO peripheral register space (DPORT 0x3FF0_0000)
        let (img_mmio, len_mmio) = build_test_image(0x4008_0000, true, &[(0x3FF0_0040, &payload)]);
        let mut flash = MockFlash::<2>::new();
        flash.write_raw(0, &img_mmio[..len_mmio]).expect("write");
        assert_eq!(
            verify_app_image(&mut flash, 0, 8192),
            Err(ImageVerifyError::OutOfBounds)
        );

        // Mask ROM space (0x4000_0000)
        let (img_rom, len_rom) = build_test_image(0x4008_0000, true, &[(0x4000_0100, &payload)]);
        let mut flash_rom = MockFlash::<2>::new();
        flash_rom.write_raw(0, &img_rom[..len_rom]).expect("write");
        assert_eq!(
            verify_app_image(&mut flash_rom, 0, 8192),
            Err(ImageVerifyError::OutOfBounds)
        );

        // ROM static stack/BSS space (0x3FFF_8000..0x4000_0000)
        let (img_stack, len_stack) =
            build_test_image(0x4008_0000, true, &[(0x3FFF_8100, &payload)]);
        let mut flash_stack = MockFlash::<2>::new();
        flash_stack
            .write_raw(0, &img_stack[..len_stack])
            .expect("write");
        assert_eq!(
            verify_app_image(&mut flash_stack, 0, 8192),
            Err(ImageVerifyError::OutOfBounds)
        );

        // Unaligned RAM load address
        let (img_unaligned, len_u) =
            build_test_image(0x4008_0000, true, &[(0x4008_0002, &payload)]);
        let mut flash_u = MockFlash::<2>::new();
        flash_u
            .write_raw(0, &img_unaligned[..len_u])
            .expect("write");
        assert_eq!(
            verify_app_image(&mut flash_u, 0, 8192),
            Err(ImageVerifyError::UnalignedLoadAddress)
        );
    }

    #[test]
    fn test_rejects_missing_sha256_and_trailing_unverified_bytes() {
        let iram_payload = [0x22u8; 64];

        // Case 1: header[23] == 0 (missing mandatory SHA-256)
        let (img_no_hash, len_nh) =
            build_test_image(0x4008_0000, false, &[(0x4008_0000, &iram_payload)]);
        let mut flash_nh = MockFlash::<2>::new();
        flash_nh
            .write_raw(0, &img_no_hash[..len_nh])
            .expect("write");
        assert_eq!(
            verify_app_image(&mut flash_nh, 0, 8192),
            Err(ImageVerifyError::MissingHash)
        );

        // Case 2: header[23] == 2 (non-boolean downgrade value)
        let (mut img_bad_flag, len_bf) =
            build_test_image(0x4008_0000, true, &[(0x4008_0000, &iram_payload)]);
        img_bad_flag[23] = 2;
        let mut flash_bf = MockFlash::<2>::new();
        flash_bf
            .write_raw(0, &img_bad_flag[..len_bf])
            .expect("write");
        assert_eq!(
            verify_app_image(&mut flash_bf, 0, 8192),
            Err(ImageVerifyError::MissingHash)
        );

        // Case 3: trailing non-0xFF byte appended after valid SHA-256 trailer
        let (img_valid, len_v) =
            build_test_image(0x4008_0000, true, &[(0x4008_0000, &iram_payload)]);
        let mut flash_tail = MockFlash::<2>::new();
        flash_tail.write_raw(0, &img_valid[..len_v]).expect("write");
        flash_tail
            .write_raw(len_v as u32, &[0xAA])
            .expect("write trailing byte");
        assert_eq!(
            verify_app_image(&mut flash_tail, 0, 8192),
            Err(ImageVerifyError::TrailingBytes)
        );
    }

    #[test]
    fn test_rejects_invalid_entry_addr_and_overlapping_segments() {
        let dram_payload = [0x33u8; 64];
        let iram_payload = [0x22u8; 64];

        // Case 1: entry_addr == 0
        let (img_zero, len_z) = build_test_image(0, true, &[(0x4008_0000, &iram_payload)]);
        let mut flash_z = MockFlash::<2>::new();
        flash_z.write_raw(0, &img_zero[..len_z]).expect("write");
        assert_eq!(
            verify_app_image(&mut flash_z, 0, 8192),
            Err(ImageVerifyError::InvalidEntryAddress)
        );

        // Case 2: entry_addr in DRAM (non-executable)
        let (img_dram, len_d) =
            build_test_image(0x3FFB_0000, true, &[(0x3FFB_0000, &dram_payload)]);
        let mut flash_d = MockFlash::<2>::new();
        flash_d.write_raw(0, &img_dram[..len_d]).expect("write");
        assert_eq!(
            verify_app_image(&mut flash_d, 0, 8192),
            Err(ImageVerifyError::InvalidEntryAddress)
        );

        // Case 3: entry_addr in IRAM range but outside loaded segment
        let (img_outside, len_o) =
            build_test_image(0x4008_1000, true, &[(0x4008_0000, &iram_payload)]);
        let mut flash_o = MockFlash::<2>::new();
        flash_o.write_raw(0, &img_outside[..len_o]).expect("write");
        assert_eq!(
            verify_app_image(&mut flash_o, 0, 8192),
            Err(ImageVerifyError::InvalidEntryAddress)
        );

        // Case 4: pairwise overlapping RamLoad segments
        let (img_ov, len_ov) = build_test_image(
            0x4008_0000,
            true,
            &[(0x4008_0000, &iram_payload), (0x4008_0020, &iram_payload)],
        );
        let mut flash_ov = MockFlash::<2>::new();
        flash_ov.write_raw(0, &img_ov[..len_ov]).expect("write");
        assert_eq!(
            verify_app_image(&mut flash_ov, 0, 8192),
            Err(ImageVerifyError::SegmentOverlap)
        );

        // Case 5: DROM segment violating 64 KiB intra-page parity
        let (img_par, len_par) = build_test_image(
            0x4008_0000,
            true,
            &[(0x3F40_0040, &dram_payload), (0x4008_0000, &iram_payload)],
        );
        let mut flash_par = MockFlash::<2>::new();
        flash_par.write_raw(0, &img_par[..len_par]).expect("write");
        assert_eq!(
            verify_app_image(&mut flash_par, 0, 8192),
            Err(ImageVerifyError::UnalignedLoadAddress)
        );
    }

    fn hex32(hex: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).expect("valid hex");
        }
        out
    }

    fn kat_pattern(len: usize, buf: &mut [u8; 1000]) -> &[u8] {
        for (i, b) in buf.iter_mut().enumerate().take(len) {
            *b = ((i * 31 + 7) & 0xFF) as u8;
        }
        &buf[..len]
    }

    /// Known-answer vectors precomputed with Python `hashlib.sha256` over
    /// `bytes((i * 31 + 7) & 0xFF for i in range(len))`.
    const SHA256_KATS: [(usize, &str); 7] = [
        (
            0,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            55,
            "8aa994584139d128848eeebc4e815639ba5ab6e6e39574195a63ac4f14f7c43b",
        ),
        (
            56,
            "ad574708f75c044c9b85de64cb568ee7711ff4f36448c6242f053ba8f6cc2b63",
        ),
        (
            63,
            "280ed3e8ff1df845b2e7dfe6ac6cee817bef20e783cc65abc41b818b4d2fe076",
        ),
        (
            64,
            "c6ab9724ade5b6a7a1edfffb12f3aa9181351355af8fd08c919952ad211339dd",
        ),
        (
            65,
            "788367c73c7ddf4c53f65e68cc0d943e6227ab55b0e78ba63ace822b1c6301c0",
        ),
        (
            1000,
            "5097e7d587352f5097062ae679f37bda5802d9f875aba14c8cb4d1a188ada179",
        ),
    ];

    #[test]
    fn test_sha256_padding_boundary_kats_one_shot() {
        let mut buf = [0u8; 1000];
        for &(len, hex) in &SHA256_KATS {
            let data = kat_pattern(len, &mut buf);
            let mut hasher = Sha256::new();
            hasher.update(data);
            assert_eq!(hasher.finalize(), hex32(hex), "one-shot len {len}");
        }
    }

    #[test]
    fn test_sha256_padding_boundary_kats_chunked() {
        let mut buf = [0u8; 1000];
        for &(len, hex) in &SHA256_KATS {
            let data = kat_pattern(len, &mut buf);
            for chunk in [1usize, 3, 13, 63, 64, 65] {
                let mut hasher = Sha256::new();
                for piece in data.chunks(chunk) {
                    hasher.update(piece);
                }
                // Empty updates must be no-ops.
                hasher.update(&[]);
                assert_eq!(hasher.finalize(), hex32(hex), "len {len} chunk {chunk}");
            }
        }
    }

    #[test]
    fn test_rejects_segment_count_zero_and_seventeen() {
        let iram_payload = [0x22u8; 64];
        for count in [0u8, 17u8] {
            let (img, len) = build_test_image_hdr(
                0x4008_0000,
                true,
                &[(0x4008_0000, &iram_payload)],
                &[(1, count)],
            );
            let mut flash = MockFlash::<2>::new();
            flash.write_raw(0, &img[..len]).expect("write");
            assert_eq!(
                verify_app_image(&mut flash, 0, 8192),
                Err(ImageVerifyError::InvalidSegmentCount),
                "segment count {count}"
            );
        }
    }

    #[test]
    fn test_app_dram_excludes_rom_cpu_data_regions() {
        assert_eq!(
            (ROM_PRO_CPU_DATA_START, ROM_PRO_CPU_DATA_END),
            (0x3FFE_0000, 0x3FFE_0440)
        );
        assert_eq!(
            (ROM_APP_CPU_DATA_START, ROM_APP_CPU_DATA_END),
            (0x3FFE_3F20, 0x3FFE_4350)
        );
        for (start, end) in [
            (ROM_PRO_CPU_DATA_START, ROM_PRO_CPU_DATA_END),
            (ROM_APP_CPU_DATA_START, ROM_APP_CPU_DATA_END),
        ] {
            // Adjacent below (ends exactly at region start): accepted.
            assert!(is_valid_app_ram_span(start - 0x40, 0x40), "{start:#x}");
            assert_eq!(
                classify_and_check_overlap(start - 0x40, 0x40),
                Ok(SegmentKind::RamLoad)
            );
            // Straddling the region start: rejected.
            assert!(!is_valid_app_ram_span(start - 0x40, 0x44), "{start:#x}");
            assert_eq!(
                classify_and_check_overlap(start - 0x40, 0x44),
                Err(ImageVerifyError::OutOfBounds)
            );
            // Fully inside, first and last word: rejected.
            assert!(!is_valid_app_ram_span(start, 4), "{start:#x}");
            assert!(!is_valid_app_ram_span(end - 4, 4), "{end:#x}");
            // Covering the whole region from below to above: rejected.
            assert!(!is_valid_app_ram_span(start - 4, end - start + 8));
            // Zero-length segment at a region address: rejected.
            assert!(!is_valid_app_ram_span(start, 0), "{start:#x}");
            // Straddling the region end: rejected.
            assert_eq!(
                classify_and_check_overlap(end - 4, 8),
                Err(ImageVerifyError::OutOfBounds)
            );
            // Adjacent above (starts exactly at region end): accepted.
            assert!(is_valid_app_ram_span(end, 0x40), "{end:#x}");
            assert_eq!(
                classify_and_check_overlap(end, 0x40),
                Ok(SegmentKind::RamLoad)
            );
        }
        // Space between the two regions stays usable.
        assert!(is_valid_app_ram_span(
            ROM_PRO_CPU_DATA_END,
            ROM_APP_CPU_DATA_START - ROM_PRO_CPU_DATA_END
        ));
        // Lower 224-byte APP CPU Mask ROM window (0x3FFE_3F20..0x3FFE_4000)
        // must be rejected both directly and through end-to-end verification.
        assert!(!is_valid_app_ram_span(0x3FFE_3F20, 0xE0));
        assert!(!is_valid_app_ram_span(0x3FFE_3FFC, 4));
        assert_eq!(
            classify_and_check_overlap(0x3FFE_3F20, 0xE0),
            Err(ImageVerifyError::OutOfBounds)
        );
        let dram_payload = [0x33u8; 64];
        let iram_payload = [0x22u8; 64];
        let (img, len) = build_test_image(
            0x4008_0000,
            true,
            &[(0x3FFE_3F20, &dram_payload), (0x4008_0000, &iram_payload)],
        );
        let mut flash = MockFlash::<2>::new();
        flash.write_raw(0, &img[..len]).expect("write");
        assert_eq!(
            verify_app_image(&mut flash, 0, 8192),
            Err(ImageVerifyError::OutOfBounds)
        );
    }

    #[test]
    fn test_app_dram_low_bound_excludes_rom_data() {
        // 0x3FFA_E000..0x3FFB_0000 holds Mask ROM .data/.bss, including
        // `g_rom_flashchip` (0x3FFA_E270) used by every later flash read.
        assert_eq!(SOC_APP_DRAM_LOW, 0x3FFB_0000);
        assert!(!is_valid_app_ram_span(0x3FFA_E000, 0x300));
        assert_eq!(
            classify_and_check_overlap(0x3FFA_E000, 0x300),
            Err(ImageVerifyError::OutOfBounds)
        );
        // A segment straddling the low bound is rejected too.
        assert_eq!(
            classify_and_check_overlap(0x3FFA_FFC0, 0x80),
            Err(ImageVerifyError::OutOfBounds)
        );

        // ESP-IDF app dram0 origin is accepted.
        assert!(is_valid_app_ram_span(0x3FFB_0000, 0x300));
        assert_eq!(
            classify_and_check_overlap(0x3FFB_0000, 0x300),
            Ok(SegmentKind::RamLoad)
        );

        // Ending exactly at bootloader DRAM start is accepted.
        assert!(is_valid_app_ram_span(0x3FFE_FFC0, 0x40));
        assert_eq!(
            classify_and_check_overlap(0x3FFE_FFC0, 0x40),
            Ok(SegmentKind::RamLoad)
        );

        // Crossing into bootloader DRAM is rejected.
        assert!(!is_valid_app_ram_span(0x3FFE_FFC0, 0x44));
        assert_eq!(
            classify_and_check_overlap(0x3FFE_FFC0, 0x44),
            Err(ImageVerifyError::BootloaderOverlap)
        );
    }

    #[test]
    fn test_full_image_dram_bounds_rom_data_and_bootloader_edge() {
        let payload = [0x5Au8; 64];
        let iram_payload = [0x22u8; 64];

        // Segment over `g_rom_flashchip` rejected end-to-end.
        let (img, len) = build_test_image(
            0x4008_0000,
            true,
            &[(0x3FFA_E260, &payload), (0x4008_0000, &iram_payload)],
        );
        let mut flash = MockFlash::<2>::new();
        flash.write_raw(0, &img[..len]).expect("write");
        assert_eq!(
            verify_app_image(&mut flash, 0, 8192),
            Err(ImageVerifyError::OutOfBounds)
        );

        // Segment ending exactly at 0x3FFF_0000 accepted end-to-end.
        let (img, len) = build_test_image(
            0x4008_0000,
            true,
            &[(0x3FFE_FFC0, &payload), (0x4008_0000, &iram_payload)],
        );
        let mut flash = MockFlash::<2>::new();
        flash.write_raw(0, &img[..len]).expect("write");
        let verified = verify_app_image(&mut flash, 0, 8192).expect("edge segment accepted");
        let s0 = verified.segments()[0].expect("seg 0 present");
        assert_eq!(s0.kind(), SegmentKind::RamLoad);
    }

    #[test]
    fn test_rtc_segments_classified_as_rtc_load_and_padding_stays_skip() {
        assert_eq!(
            classify_and_check_overlap(SOC_RTC_DRAM_LOW, 0x100),
            Ok(SegmentKind::RtcLoad)
        );
        assert_eq!(
            classify_and_check_overlap(SOC_RTC_IRAM_LOW, 0x100),
            Ok(SegmentKind::RtcLoad)
        );
        assert_eq!(
            classify_and_check_overlap(SOC_RTC_SLOW_LOW, 0x2000),
            Ok(SegmentKind::RtcLoad)
        );
        assert_eq!(
            classify_and_check_overlap(0, 0x100),
            Ok(SegmentKind::RtcSkip)
        );
        // Crossing the end of an RTC window is rejected.
        assert_eq!(
            classify_and_check_overlap(SOC_RTC_SLOW_HIGH - 0x40, 0x80),
            Err(ImageVerifyError::OutOfBounds)
        );
        assert!(is_valid_rtc_span(SOC_RTC_IRAM_LOW, 0x2000));
        assert!(!is_valid_rtc_span(SOC_RTC_IRAM_LOW, 0x2004));
        assert!(!is_valid_rtc_span(0x3FFB_0000, 4));
    }

    #[test]
    fn test_overlapping_rtc_segments_rejected() {
        let payload = [0x44u8; 64];
        let iram_payload = [0x22u8; 64];
        let (img, len) = build_test_image(
            0x4008_0000,
            true,
            &[
                (SOC_RTC_SLOW_LOW, &payload),
                (SOC_RTC_SLOW_LOW + 0x20, &payload),
                (0x4008_0000, &iram_payload),
            ],
        );
        let mut flash = MockFlash::<2>::new();
        flash.write_raw(0, &img[..len]).expect("write");
        assert_eq!(
            verify_app_image(&mut flash, 0, 8192),
            Err(ImageVerifyError::SegmentOverlap)
        );
    }

    #[test]
    fn test_rtc_fast_alias_overlap_rejected() {
        // 0x3FF8_0000 (DRAM bus) and 0x400C_0000 (IRAM bus) address the same
        // physical RTC FAST memory, so these two segments overlap.
        let data = [0x11u8; 64];
        let code = [0x55u8; 64];
        let iram_payload = [0x22u8; 64];
        let (img, len) = build_test_image(
            0x4008_0000,
            true,
            &[
                (SOC_RTC_DRAM_LOW, &data),
                (SOC_RTC_IRAM_LOW + 0x20, &code),
                (0x4008_0000, &iram_payload),
            ],
        );
        let mut flash = MockFlash::<2>::new();
        flash.write_raw(0, &img[..len]).expect("write");
        assert_eq!(
            verify_app_image(&mut flash, 0, 8192),
            Err(ImageVerifyError::SegmentOverlap)
        );

        // Physically adjacent spans through the two buses are accepted.
        let (img, len) = build_test_image(
            0x4008_0000,
            true,
            &[
                (SOC_RTC_DRAM_LOW, &data),
                (SOC_RTC_IRAM_LOW + 0x40, &code),
                (0x4008_0000, &iram_payload),
            ],
        );
        let mut flash = MockFlash::<2>::new();
        flash.write_raw(0, &img[..len]).expect("write");
        assert!(verify_app_image(&mut flash, 0, 8192).is_ok());
    }

    #[test]
    fn test_header_chip_id_must_be_esp32() {
        let iram_payload = [0x22u8; 64];
        // chip_id = 0x0002 (ESP32-S2) at header bytes 12..14.
        let (img, len) = build_test_image_hdr(
            0x4008_0000,
            true,
            &[(0x4008_0000, &iram_payload)],
            &[(12, 2)],
        );
        let mut flash = MockFlash::<2>::new();
        flash.write_raw(0, &img[..len]).expect("write");
        assert_eq!(
            verify_app_image(&mut flash, 0, 8192),
            Err(ImageVerifyError::ChipIdMismatch)
        );

        // High byte of chip_id also checked.
        let (img, len) = build_test_image_hdr(
            0x4008_0000,
            true,
            &[(0x4008_0000, &iram_payload)],
            &[(13, 1)],
        );
        let mut flash = MockFlash::<2>::new();
        flash.write_raw(0, &img[..len]).expect("write");
        assert_eq!(
            verify_app_image(&mut flash, 0, 8192),
            Err(ImageVerifyError::ChipIdMismatch)
        );
    }

    #[test]
    fn test_header_chip_revision_bounds() {
        let iram_payload = [0x22u8; 64];
        let seg: &[(u32, &[u8])] = &[(0x4008_0000, &iram_payload)];

        // min_chip_rev_full = 400 (v4.00): no ESP32 silicon can satisfy it.
        let [lo, hi] = 400u16.to_le_bytes();
        let (img, len) = build_test_image_hdr(0x4008_0000, true, seg, &[(15, lo), (16, hi)]);
        let mut flash = MockFlash::<2>::new();
        flash.write_raw(0, &img[..len]).expect("write");
        assert_eq!(
            verify_app_image(&mut flash, 0, 8192),
            Err(ImageVerifyError::UnsupportedChipRevision)
        );

        // Legacy min_chip_rev byte = 4 (major 4) likewise unsatisfiable.
        let (img, len) = build_test_image_hdr(0x4008_0000, true, seg, &[(14, 4)]);
        let mut flash = MockFlash::<2>::new();
        flash.write_raw(0, &img[..len]).expect("write");
        assert_eq!(
            verify_app_image(&mut flash, 0, 8192),
            Err(ImageVerifyError::UnsupportedChipRevision)
        );

        // min (300) > max (100), max set: empty window rejected.
        let [mlo, mhi] = 300u16.to_le_bytes();
        let [xlo, xhi] = 100u16.to_le_bytes();
        let (img, len) = build_test_image_hdr(
            0x4008_0000,
            true,
            seg,
            &[(15, mlo), (16, mhi), (17, xlo), (18, xhi)],
        );
        let mut flash = MockFlash::<2>::new();
        flash.write_raw(0, &img[..len]).expect("write");
        assert_eq!(
            verify_app_image(&mut flash, 0, 8192),
            Err(ImageVerifyError::UnsupportedChipRevision)
        );

        // min v3.0, max v3.99: accepted, runtime window recorded.
        let [xlo, xhi] = 399u16.to_le_bytes();
        let (img, len) = build_test_image_hdr(
            0x4008_0000,
            true,
            seg,
            &[(14, 3), (15, mlo), (16, mhi), (17, xlo), (18, xhi)],
        );
        let mut flash = MockFlash::<2>::new();
        flash.write_raw(0, &img[..len]).expect("write");
        let verified = verify_app_image(&mut flash, 0, 8192).expect("v3 image accepted");
        assert!(!verified.supports_chip_revision(100));
        assert!(!verified.supports_chip_revision(201));
        assert!(verified.supports_chip_revision(300));
        assert!(verified.supports_chip_revision(301));
        assert!(!verified.supports_chip_revision(400));

        // Unset max (0) places no upper bound.
        let (img, len) = build_test_image(0x4008_0000, true, seg);
        let mut flash = MockFlash::<2>::new();
        flash.write_raw(0, &img[..len]).expect("write");
        let verified = verify_app_image(&mut flash, 0, 8192).expect("legacy image accepted");
        assert!(verified.supports_chip_revision(0));
        assert!(verified.supports_chip_revision(301));

        // Unset max (0xFFFF) places no upper bound either.
        let (img, len) = build_test_image_hdr(0x4008_0000, true, seg, &[(17, 0xFF), (18, 0xFF)]);
        let mut flash = MockFlash::<2>::new();
        flash.write_raw(0, &img[..len]).expect("write");
        let verified = verify_app_image(&mut flash, 0, 8192).expect("0xFFFF max accepted");
        assert!(verified.supports_chip_revision(301));
    }

    #[test]
    fn test_decode_esp32_chip_revision_full() {
        const REV1: u32 = 1 << 15;
        const REV2: u32 = 1 << 20;
        const APB_BIT31: u32 = 1 << 31;
        assert_eq!(decode_esp32_chip_revision_full(0, 0, 0), 0);
        assert_eq!(decode_esp32_chip_revision_full(REV1, 0, 0), 100);
        assert_eq!(decode_esp32_chip_revision_full(REV1, REV2, 0), 200);
        assert_eq!(decode_esp32_chip_revision_full(REV1, REV2, APB_BIT31), 300);
        // v3.1: minor revision in EFUSE_BLK0_RDATA5[25:24].
        assert_eq!(
            decode_esp32_chip_revision_full(REV1, REV2 | (1 << 24), APB_BIT31),
            301
        );
        // Non-canonical ECO combination decodes to major 0 (ESP-IDF default).
        assert_eq!(decode_esp32_chip_revision_full(0, REV2, 0), 0);
    }

    #[test]
    fn test_trailer_ending_on_sector_boundary_ignores_next_sector() {
        // 24 (hdr) + 8 (seg hdr) + 4016 payload = 4048 -> pad to 4064,
        // + 32 SHA-256 = 4096: the trailer ends exactly on a 4 KiB boundary.
        let iram_payload = [0x22u8; 4016];
        let (img, len) = build_test_image(0x4008_0000, true, &[(0x4008_0000, &iram_payload)]);
        assert_eq!(len, 4096);
        let mut flash = MockFlash::<2>::new();
        flash.write_raw(0, &img[..len]).expect("write");
        // Unrelated data in the following sector (e.g. a signature block).
        flash
            .write_raw(4096, &[0xAA; 16])
            .expect("write next sector");
        let verified = verify_app_image(&mut flash, 0, 8192).expect("aligned trailer accepted");
        assert_eq!(verified.image_end_offset(), 4096);
    }

    #[test]
    fn test_span_overlaps_is_symmetric_for_empty_intervals() {
        let cases = [
            ((0x3FFB_0000, 0x3FFB_0000), (0x3FFB_0000, 0x3FFB_0100), true),
            ((0x3FFB_0004, 0x3FFB_0004), (0x3FFB_0000, 0x3FFB_0100), true),
            (
                (0x3FFB_0100, 0x3FFB_0100),
                (0x3FFB_0000, 0x3FFB_0100),
                false,
            ),
            ((0x3FFB_0000, 0x3FFB_0000), (0x3FFB_0000, 0x3FFB_0000), true),
            (
                (0x3FFB_0000, 0x3FFB_0000),
                (0x3FFB_0004, 0x3FFB_0004),
                false,
            ),
        ];
        for ((a0, a1), (b0, b1), expected) in cases {
            assert_eq!(span_overlaps(a0, a1, b0, b1), expected);
            assert_eq!(span_overlaps(b0, b1, a0, a1), expected);
        }
    }

    #[test]
    fn test_zero_length_segments_pairwise_overlap_is_symmetric() {
        let ram_non_empty =
            VerifiedSegment::new_for_test(32, 0x3FFB_0000, 0x100, SegmentKind::RamLoad);
        let ram_empty_start =
            VerifiedSegment::new_for_test(32, 0x3FFB_0000, 0, SegmentKind::RamLoad);
        let ram_empty_mid = VerifiedSegment::new_for_test(32, 0x3FFB_0004, 0, SegmentKind::RamLoad);

        assert_eq!(
            check_segment_pairwise_overlap(&[Some(ram_non_empty)], &ram_empty_start),
            Ok(())
        );
        assert_eq!(
            check_segment_pairwise_overlap(&[Some(ram_empty_start)], &ram_non_empty),
            Ok(())
        );
        assert_eq!(
            check_segment_pairwise_overlap(&[Some(ram_non_empty)], &ram_empty_mid),
            Ok(())
        );
        assert_eq!(
            check_segment_pairwise_overlap(&[Some(ram_empty_mid)], &ram_non_empty),
            Ok(())
        );

        let rtc_non_empty =
            VerifiedSegment::new_for_test(32, SOC_RTC_DRAM_LOW, 0x100, SegmentKind::RtcLoad);
        let rtc_empty_alias =
            VerifiedSegment::new_for_test(32, SOC_RTC_IRAM_LOW, 0, SegmentKind::RtcLoad);
        assert_eq!(
            check_segment_pairwise_overlap(&[Some(rtc_non_empty)], &rtc_empty_alias),
            Ok(())
        );
        assert_eq!(
            check_segment_pairwise_overlap(&[Some(rtc_empty_alias)], &rtc_non_empty),
            Ok(())
        );

        let drom_two_pages =
            VerifiedSegment::new_for_test(0, 0x3F40_0000, 0x2_0000, SegmentKind::DromMap);
        let drom_empty_p0 = VerifiedSegment::new_for_test(0, 0x3F40_0000, 0, SegmentKind::DromMap);
        let drom_empty_p1 = VerifiedSegment::new_for_test(0, 0x3F41_0000, 0, SegmentKind::DromMap);
        for empty in [drom_empty_p0, drom_empty_p1] {
            assert_eq!(
                check_segment_pairwise_overlap(&[Some(drom_two_pages)], &empty),
                Ok(())
            );
            assert_eq!(
                check_segment_pairwise_overlap(&[Some(empty)], &drom_two_pages),
                Ok(())
            );
        }
        // Non-empty DROM page conflict still fails symmetrically.
        let drom_p1 = VerifiedSegment::new_for_test(0, 0x3F41_0000, 0x100, SegmentKind::DromMap);
        assert_eq!(
            check_segment_pairwise_overlap(&[Some(drom_two_pages)], &drom_p1),
            Err(ImageVerifyError::SegmentOverlap)
        );
        assert_eq!(
            check_segment_pairwise_overlap(&[Some(drom_p1)], &drom_two_pages),
            Err(ImageVerifyError::SegmentOverlap)
        );
    }

    #[test]
    fn test_sha256_detects_bit_length_overflow() {
        let mut hasher = Sha256::new();
        hasher.total_bits = Some(u64::MAX - 8);
        hasher.update(&[0xAA, 0xBB]);
        assert!(hasher.try_finalize().is_none());
    }

    #[test]
    fn test_entry_addr_requires_at_least_two_bytes_inside_exec_segment() {
        let iram_payload = [0x22u8; 64];
        let seg_start = 0x4008_0000u32;
        let seg_end = seg_start + iram_payload.len() as u32;

        // entry_addr == seg_end - 1 leaves only 1 byte inside the segment:
        // rejected.
        let (img_bad, len_bad) = build_test_image(seg_end - 1, true, &[(seg_start, &iram_payload)]);
        let mut flash_bad = MockFlash::<2>::new();
        flash_bad.write_raw(0, &img_bad[..len_bad]).expect("write");
        assert_eq!(
            verify_app_image(&mut flash_bad, 0, 8192),
            Err(ImageVerifyError::InvalidEntryAddress)
        );

        // entry_addr == seg_end - 2 leaves a full 16-bit narrow Xtensa
        // instruction: accepted.
        let (img_ok, len_ok) = build_test_image(seg_end - 2, true, &[(seg_start, &iram_payload)]);
        let mut flash_ok = MockFlash::<2>::new();
        flash_ok.write_raw(0, &img_ok[..len_ok]).expect("write");
        let verified = verify_app_image(&mut flash_ok, 0, 8192).expect("seg_end - 2 accepted");
        assert_eq!(verified.entry_addr(), seg_end - 2);
    }

    #[test]
    fn test_verify_app_image_rejects_part_offset_plus_size_overflow_upfront() {
        struct PanicOnReadFlash;
        impl FlashIo for PanicOnReadFlash {
            fn read(&mut self, _offset: u32, _buf: &mut [u8]) -> Result<(), FlashError> {
                panic!("flash.read must not be called when part_offset + part_size overflows");
            }
            fn erase_sector(&mut self, _sector: u32) -> Result<(), FlashError> {
                Err(FlashError::OutOfBounds)
            }
            fn write(&mut self, _offset: u32, _data: &[u8]) -> Result<(), FlashError> {
                Err(FlashError::OutOfBounds)
            }
        }

        let mut flash = PanicOnReadFlash;
        assert_eq!(
            verify_app_image(&mut flash, u32::MAX - 16, 64),
            Err(ImageVerifyError::OutOfBounds)
        );
        assert_eq!(
            verify_app_image(&mut flash, u32::MAX - 64, 128),
            Err(ImageVerifyError::OutOfBounds)
        );
    }

    #[test]
    fn test_trailing_sector_check_uses_physical_flash_sector_boundary() {
        // Case 1: unaligned part_offset = 256, image length = 3840 -> physical
        // image_end_offset = 4096 (exact physical 4 KiB sector boundary).
        // 24 (hdr) + 8 (seg hdr) + 3760 (payload) = 3792 -> pad to 3808, + 32
        // SHA-256 = 3840.
        let payload_exact = [0x22u8; 3760];
        let (img_exact, len_exact) =
            build_test_image(0x4008_0000, true, &[(0x4008_0000, &payload_exact)]);
        assert_eq!(len_exact, 3840);
        let mut flash = MockFlash::<3>::new();
        flash
            .write_raw(256, &img_exact[..len_exact])
            .expect("write image");
        // Non-erased data at physical offset 4096 lies in the next sector and
        // must be allowed even though rel_cursor (3840) is not 4 KiB aligned.
        flash
            .write_raw(4096, &[0xAA; 16])
            .expect("write next physical sector");
        let verified =
            verify_app_image(&mut flash, 256, 8192).expect("physical sector boundary respected");
        assert_eq!(verified.image_end_offset(), 4096);

        // Case 2: unaligned part_offset = 256, image length = 4096 -> physical
        // image_end_offset = 4352 (inside physical sector 1: 4096..8192).
        // Non-erased bytes before physical offset 8192 must be rejected even
        // though rel_cursor (4096) is a multiple of 4096.
        let payload_rel_aligned = [0x22u8; 4016];
        let (img_rel, len_rel) =
            build_test_image(0x4008_0000, true, &[(0x4008_0000, &payload_rel_aligned)]);
        assert_eq!(len_rel, 4096);
        let mut flash_mid = MockFlash::<3>::new();
        flash_mid
            .write_raw(256, &img_rel[..len_rel])
            .expect("write image");
        flash_mid
            .write_raw(8191, &[0x55])
            .expect("write trailing byte inside physical sector 1");
        assert_eq!(
            verify_app_image(&mut flash_mid, 256, 8192),
            Err(ImageVerifyError::TrailingBytes)
        );

        // Same image with erased physical sector 1 tail and non-erased byte at
        // physical offset 8192 (start of physical sector 2) is accepted.
        let mut flash_ok = MockFlash::<3>::new();
        flash_ok
            .write_raw(256, &img_rel[..len_rel])
            .expect("write image");
        flash_ok
            .write_raw(8192, &[0x55])
            .expect("write byte in physical sector 2");
        let verified_ok =
            verify_app_image(&mut flash_ok, 256, 8192).expect("physical sector 2 ignored");
        assert_eq!(verified_ok.image_end_offset(), 4352);
    }
}
