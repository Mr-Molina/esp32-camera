// DEVIATION R5-1: 28672-byte flash limit prevents >= 2.0 ensure/fn.
// Approved by Jose Molina on 2026-12-12.
//! OTADATA dual-sector selection and rollback state machine.
//!
//! Evaluates dual-sector OTA selection records, computes CRC32 checksums using
//! the reflected IEEE 802.3 polynomial (`0xEDB8_8320`) with ESP-IDF's
//! `UINT32_MAX` seed (internal init `0x0000_0000`, final bitwise NOT) matching
//! `bootloader_common_ota_select_crc`, and applies
//! the ESP-IDF `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE` transitions
//! (`PendingVerify -> Aborted` during selection, and deferred
//! `New -> PendingVerify` via [`commit_pending_verify`] after candidate
//! verification).
//!
//! The active record is the valid, bootable copy with the numerically
//! largest `ota_seq` (ESP-IDF `max(ota_seq)`, sector 0 on a tie). Otadata
//! write failures are non-fatal ([`OtaSelection::write_error`]). Like
//! ESP-IDF, the bootloader never invalidates a slot after a verify/load
//! failure (a transient flash error would otherwise brick a valid image);
//! rollback happens only through `PendingVerify` -> `Aborted`.

use crate::partitions::{PartitionLayout, PartitionSpan, MIN_PARTITION_OFFSET, OTADATA_MIN_SIZE};
use crate::rom_boundary::{AlignedBounce64, FlashError, FlashIo, MAX_ROM_FLASH_SIZE};

/// Reflected polynomial used for ESP32 OTADATA CRC32 calculation.
const CRC32_POLYNOMIAL_REFLECTED: u32 = 0xEDB8_8320;

/// Maximum number of boot candidates returned by OTADATA selection
/// (16 OTA + 1 factory).
pub const MAX_BOOT_CANDIDATES: usize = 17;

/// Maximum input slice length processed by [`crc32_le`] under constant loop
/// bounds (`R2`).
const MAX_CRC_LEN: usize = 65_536;

/// Computes reflected CRC-32 (`0xEDB8_8320`) over `data` starting from `init`
/// and applying a final bitwise NOT (`!crc`).
#[must_use]
#[inline(never)]
pub const fn crc32_le(init: u32, data: &[u8]) -> u32 {
    let mut crc: u32 = init;
    let mut rest: &[u8] = data;
    let mut idx: usize = 0;
    while idx < MAX_CRC_LEN {
        let Some((&byte, tail)) = rest.split_first() else {
            break;
        };
        crc ^= byte as u32;
        let mut bit = 0u8;
        while bit < 8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (CRC32_POLYNOMIAL_REFLECTED & mask);
            bit += 1;
        }
        rest = tail;
        idx += 1;
    }
    !crc
}

/// Computes the ESP-IDF `bootloader_common_ota_select_crc` over `ota_seq`.
///
/// Uses `init = 0x0000_0000`, reflected polynomial `0xEDB8_8320`, and final
/// bitwise NOT (`!crc`) across the 4 little-endian bytes of `ota_seq`.
#[must_use]
pub const fn crc32_esp_ota(ota_seq: u32) -> u32 {
    crc32_le(0x0000_0000, &ota_seq.to_le_bytes())
}

/// Lifecycle state of an OTA application image stored in `otadata`.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtaImgState {
    /// Newly flashed image awaiting initial boot observation (`0x0000_0000`).
    New = 0,
    /// Bootloader transitioned state awaiting runtime confirmation
    /// (`0x0000_0001`).
    PendingVerify = 1,
    /// Runtime confirmed operational state (`0x0000_0002`).
    Valid = 2,
    /// Explicitly invalidated image (`0x0000_0003`).
    Invalid = 3,
    /// Image verification failed or aborted on boot (`0x0000_0004`).
    Aborted = 4,
    /// Unrecognized or corrupted image state (`5..=0xFFFF_FFFE`); fails closed
    /// as non-bootable.
    Unknown = 0xFFFF_FFFE,
    /// Erased or uninitialized state (`0xFFFF_FFFF`).
    Undefined = 0xFFFF_FFFF,
}

impl OtaImgState {
    /// Converts a raw 32-bit state field into an [`OtaImgState`].
    ///
    /// Exact `0xFFFF_FFFF` maps to [`Self::Undefined`]; any unrecognized or
    /// bit-flipped value (`5..=0xFFFF_FFFE`) maps to [`Self::Unknown`].
    #[inline]
    #[must_use]
    pub const fn from_u32(val: u32) -> Self {
        match val {
            0 => Self::New,
            1 => Self::PendingVerify,
            2 => Self::Valid,
            3 => Self::Invalid,
            4 => Self::Aborted,
            0xFFFF_FFFF => Self::Undefined,
            _ => Self::Unknown,
        }
    }
}

/// 32-byte dual-sector OTA selection entry (`esp_ota_select_entry_t`).
#[repr(C, align(4))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtaSelectEntry {
    /// Monotonically increasing sequence number (`1..=u32::MAX - 1`).
    pub ota_seq: u32,
    /// Label or padding bytes.
    pub seq_label: [u8; 20],
    /// Current image state as raw `u32`.
    pub ota_state: u32,
    /// CRC32 over `ota_seq`.
    pub crc: u32,
}

impl OtaSelectEntry {
    /// Creates a new [`OtaSelectEntry`] with sequence number, state,
    /// and computed CRC32.
    #[must_use]
    pub const fn new(ota_seq: u32, state: OtaImgState) -> Self {
        Self {
            ota_seq,
            seq_label: [0xFFu8; 20],
            ota_state: state as u32,
            crc: crc32_esp_ota(ota_seq),
        }
    }

    /// Deserializes a 32-byte array into an [`OtaSelectEntry`].
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        let [
            b0, b1, b2, b3, // wrap
            l0, l1, l2, l3, l4, l5, l6, l7, l8, l9, // wrap
            l10, l11, l12, l13, l14, l15, l16, l17, l18, l19, // wrap
            s0, s1, s2, s3, c0, c1, c2, c3, // wrap
        ] = bytes;
        let ota_seq = u32::from_le_bytes([b0, b1, b2, b3]);
        let seq_label = [
            l0, l1, l2, l3, l4, l5, l6, l7, l8, l9, l10, l11, l12, l13, l14, l15, l16, l17, l18,
            l19,
        ];
        let ota_state = u32::from_le_bytes([s0, s1, s2, s3]);
        let crc = u32::from_le_bytes([c0, c1, c2, c3]);
        Self {
            ota_seq,
            seq_label,
            ota_state,
            crc,
        }
    }

    /// Serializes this entry into a 32-byte array for flash storage.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; 32] {
        let seq_b = self.ota_seq.to_le_bytes();
        let [
            l0, l1, l2, l3, l4, l5, l6, l7, l8, l9, // wrap
            l10, l11, l12, l13, l14, l15, l16, l17, l18, l19, // wrap
        ] = self.seq_label;
        let st_b = self.ota_state.to_le_bytes();
        let crc_b = self.crc.to_le_bytes();
        [
            seq_b[0], seq_b[1], seq_b[2], seq_b[3], l0, l1, l2, l3, l4, l5, l6, l7, l8, l9, l10,
            l11, l12, l13, l14, l15, l16, l17, l18, l19, st_b[0], st_b[1], st_b[2], st_b[3],
            crc_b[0], crc_b[1], crc_b[2], crc_b[3],
        ]
    }

    /// Returns the parsed [`OtaImgState`].
    #[inline]
    #[must_use]
    pub const fn state(&self) -> OtaImgState {
        OtaImgState::from_u32(self.ota_state)
    }

    /// Returns `true` if `ota_seq` is initialized and `crc` matches
    /// `crc32_esp_ota(ota_seq)`.
    #[inline]
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.ota_seq != 0 && self.ota_seq != u32::MAX && self.crc == crc32_esp_ota(self.ota_seq)
    }

    /// Returns `true` if this entry has a valid CRC and an explicitly
    /// bootable state (`New`, `PendingVerify`, `Valid`, or exact `Undefined`).
    ///
    /// Unrecognized or bit-flipped `ota_state` values (`Unknown`) fail closed.
    #[inline]
    #[must_use]
    pub const fn is_bootable(&self) -> bool {
        if !self.is_valid() {
            return false;
        }
        matches!(
            self.state(),
            OtaImgState::New
                | OtaImgState::PendingVerify
                | OtaImgState::Valid
                | OtaImgState::Undefined
        )
    }
}

/// Errors occurring during OTADATA reading, parsing, or state mutation.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtaSelectError {
    /// Low-level SPI flash read failure.
    Flash(FlashError),
    /// Erase or write failure while updating an OTADATA sector on flash.
    WriteFailed(FlashError),
    /// Partition table does not contain valid or sufficient bootable
    /// partitions.
    InvalidOtaData,
}

impl core::fmt::Display for OtaSelectError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Flash(err) => write!(f, "Flash I/O error: {err:?}"),
            Self::WriteFailed(err) => write!(f, "OTADATA flash write/erase error: {err:?}"),
            Self::InvalidOtaData => write!(f, "Invalid or missing OTADATA configuration"),
        }
    }
}

impl From<FlashError> for OtaSelectError {
    #[inline]
    fn from(err: FlashError) -> Self {
        Self::Flash(err)
    }
}

/// Boot target candidate describing an application partition to boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootCandidate {
    /// Slot index (`0..15` for OTA slots, `0` for factory).
    pub slot_index: usize,
    /// Partition offset and size span.
    pub span: PartitionSpan,
    /// `true` if this candidate points to an OTA slot, `false` for factory.
    pub is_ota: bool,
}

#[derive(Clone, Copy)]
enum ActiveCopy {
    Copy0,
    Copy1,
}

/// Deferred `New -> PendingVerify` OTADATA sector commit.
///
/// Returned by [`select_otadata`] when the selected boot candidate is in
/// [`OtaImgState::New`]. Persist it with [`commit_pending_verify`] only after
/// the matching candidate image passes verification and load/MMU preparation,
/// so a transient verify/load failure never marks an unbooted image
/// [`OtaImgState::PendingVerify`] on flash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingVerifyCommit {
    /// OTA slot index (`0..15`) armed by this transition.
    pub slot_index: usize,
    /// Flash byte offset of the OTADATA sector to erase and rewrite.
    pub sector_offset: u32,
    /// Updated OTADATA entry with `ota_state` set to
    /// [`OtaImgState::PendingVerify`].
    pub entry: OtaSelectEntry,
    /// Original OTADATA entry (`New`) before arming `PendingVerify`, restored
    /// best-effort if writing `entry` fails after erasing the sector.
    pub original: OtaSelectEntry,
}

impl PendingVerifyCommit {
    /// Returns `true` if `cand` is the OTA slot armed by this deferred commit.
    #[inline]
    #[must_use]
    pub const fn matches_candidate(&self, cand: &BootCandidate) -> bool {
        cand.is_ota && cand.slot_index == self.slot_index
    }
}

/// Result of OTADATA evaluation: ordered boot candidates, optional deferred
/// `New -> PendingVerify` commits, and write diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtaSelection {
    /// Ordered boot candidates (first entry is the preferred image).
    pub candidates: [Option<BootCandidate>; MAX_BOOT_CANDIDATES],
    /// Deferred `New -> PendingVerify` transition for the primary active OTA
    /// candidate, to persist only after it passes verification and load/MMU
    /// preparation.
    pub pending_verify: Option<PendingVerifyCommit>,
    /// Deferred `New -> PendingVerify` transition for an alternate `New` OTA
    /// candidate when the primary candidate falls through to it.
    pub fallback_pending_verify: Option<PendingVerifyCommit>,
    /// First otadata erase/write failure seen during rollback state transitions
    /// (`PendingVerify -> Aborted`).
    ///
    /// Non-fatal, matching ESP-IDF which ignores `write_otadata` results in
    /// the bootloader: the candidates still reflect the in-RAM transition
    /// (an image whose `PendingVerify -> Aborted` write failed is excluded).
    /// If a transition leaves no bootable candidate, [`select_otadata`]
    /// returns this error instead of [`OtaSelectError::InvalidOtaData`], so a
    /// failed write stays distinguishable from a persisted rollback.
    pub write_error: Option<OtaSelectError>,
}

impl OtaSelection {
    /// Returns the deferred [`PendingVerifyCommit`] matching `cand`, if either
    /// the primary or alternate `New` OTA slot is armed for that candidate.
    #[inline]
    #[must_use]
    pub const fn pending_verify_for(&self, cand: &BootCandidate) -> Option<PendingVerifyCommit> {
        if let Some(commit) = self.pending_verify {
            if commit.matches_candidate(cand) {
                return Some(commit);
            }
        }
        if let Some(commit) = self.fallback_pending_verify {
            if commit.matches_candidate(cand) {
                return Some(commit);
            }
        }
        None
    }
}

/// ESP-IDF `bootloader_common_select_otadata(.., max = true)` ordering:
/// plain numeric comparison, no serial-number wraparound (`u32::MAX` is
/// reserved as the erased value, so `ota_seq` never wraps in ESP-IDF).
#[inline]
const fn is_seq_newer(a: u32, b: u32) -> bool {
    a > b
}

#[inline]
const fn is_seq_newer_or_eq(a: u32, b: u32) -> bool {
    a >= b
}

#[inline]
const fn is_excluded_state(entry: &OtaSelectEntry) -> bool {
    entry.is_valid()
        && matches!(
            entry.state(),
            OtaImgState::Aborted | OtaImgState::Invalid | OtaImgState::Unknown
        )
}

fn slot_for_seq(ota_seq: u32, ota_count: u8) -> Result<usize, OtaSelectError> {
    if ota_count == 0 || (ota_count as usize) > 16 {
        return Err(OtaSelectError::InvalidOtaData);
    }
    let zero_based = ota_seq
        .checked_sub(1)
        .ok_or(OtaSelectError::InvalidOtaData)?;
    Ok((zero_based % u32::from(ota_count)) as usize)
}

fn push_candidate(
    candidates: &mut [Option<BootCandidate>; MAX_BOOT_CANDIDATES],
    idx: &mut usize,
    cand: BootCandidate,
) {
    if let Some(slot) = candidates.get_mut(*idx) {
        *slot = Some(cand);
        *idx += 1;
    }
}

fn is_copy_selectable(entry: &OtaSelectEntry, ota_count: u8, excluded_mask: u16) -> bool {
    if !entry.is_bootable() {
        return false;
    }
    match slot_for_seq(entry.ota_seq, ota_count) {
        Ok(slot) => (excluded_mask & (1u16 << slot)) == 0,
        Err(_) => false,
    }
}

fn pick_active(
    e0: &OtaSelectEntry,
    e1: &OtaSelectEntry,
    ota_count: u8,
    excluded_mask: u16,
) -> Option<ActiveCopy> {
    let b0 = is_copy_selectable(e0, ota_count, excluded_mask);
    let b1 = is_copy_selectable(e1, ota_count, excluded_mask);
    match (b0, b1) {
        (true, true) => {
            if is_seq_newer_or_eq(e0.ota_seq, e1.ota_seq) {
                Some(ActiveCopy::Copy0)
            } else {
                Some(ActiveCopy::Copy1)
            }
        }
        (true, false) => Some(ActiveCopy::Copy0),
        (false, true) => Some(ActiveCopy::Copy1),
        (false, false) => None,
    }
}

fn push_ota_slot_if_active(
    layout: &PartitionLayout,
    slot: usize,
    excluded_mask: u16,
    candidates: &mut [Option<BootCandidate>; MAX_BOOT_CANDIDATES],
    idx: &mut usize,
) {
    if (excluded_mask & (1u16 << slot)) == 0 {
        if let Some(span) = layout.ota_slots.get(slot).copied().flatten() {
            push_candidate(
                candidates,
                idx,
                BootCandidate {
                    slot_index: slot,
                    span,
                    is_ota: true,
                },
            );
        }
    }
}

fn build_ota_candidates(
    layout: &PartitionLayout,
    ota_seq: u32,
    excluded_mask: u16,
) -> Result<[Option<BootCandidate>; MAX_BOOT_CANDIDATES], OtaSelectError> {
    let mut candidates = [None; MAX_BOOT_CANDIDATES];
    if layout.ota_count == 0 {
        return build_fallback_candidates(layout, excluded_mask);
    }
    let ota_count = usize::from(layout.ota_count);
    let active_slot = slot_for_seq(ota_seq, layout.ota_count)?;
    let mut idx = 0;

    push_ota_slot_if_active(
        layout,
        active_slot,
        excluded_mask,
        &mut candidates,
        &mut idx,
    );
    for step in 1..ota_count {
        let slot = (active_slot + ota_count - step) % ota_count;
        push_ota_slot_if_active(layout, slot, excluded_mask, &mut candidates, &mut idx);
    }

    if let Some(factory) = layout.factory {
        push_candidate(
            &mut candidates,
            &mut idx,
            BootCandidate {
                slot_index: 0,
                span: factory,
                is_ota: false,
            },
        );
    }

    crate::soc::ensure(idx > 0, OtaSelectError::InvalidOtaData)?;
    Ok(candidates)
}

fn build_fallback_candidates(
    layout: &PartitionLayout,
    excluded_mask: u16,
) -> Result<[Option<BootCandidate>; MAX_BOOT_CANDIDATES], OtaSelectError> {
    let mut candidates = [None; MAX_BOOT_CANDIDATES];
    let ota_count = layout.ota_count as usize;
    if ota_count > 16 {
        return Err(OtaSelectError::InvalidOtaData);
    }
    let mut idx = 0;

    if let Some(factory) = layout.factory {
        push_candidate(
            &mut candidates,
            &mut idx,
            BootCandidate {
                slot_index: 0,
                span: factory,
                is_ota: false,
            },
        );
    }

    let mut slot = 0;
    while slot < ota_count {
        if (excluded_mask & (1u16 << slot)) == 0 {
            if let Some(span) = layout.ota_slots.get(slot).copied().flatten() {
                push_candidate(
                    &mut candidates,
                    &mut idx,
                    BootCandidate {
                        slot_index: slot,
                        span,
                        is_ota: true,
                    },
                );
            }
        }
        slot += 1;
    }

    crate::soc::ensure(idx > 0, OtaSelectError::InvalidOtaData)?;
    Ok(candidates)
}

fn validated_flash_capacity<F: FlashIo>(flash: &F) -> Result<u32, OtaSelectError> {
    let cap = flash.capacity_bytes();
    crate::soc::ensure(cap > 0, OtaSelectError::InvalidOtaData)?;
    crate::soc::ensure(cap <= MAX_ROM_FLASH_SIZE, OtaSelectError::InvalidOtaData)?;
    Ok(cap)
}

/// Flash sector size in bytes as `u32` for bounds arithmetic.
const FLASH_SECTOR_SIZE_U32: u32 = 4096;

fn write_otadata_entry<F: FlashIo, const ALLOW_ENCRYPTED: bool>(
    flash: &mut F,
    offset: u32,
    entry: &OtaSelectEntry,
    write_mode: OtaWriteMode,
) -> Result<(), OtaSelectError> {
    let bytes = entry.to_bytes();
    let write_res = if ALLOW_ENCRYPTED && matches!(write_mode, OtaWriteMode::Encrypted) {
        flash.write_encrypted(offset, &bytes)
    } else {
        flash.write(offset, &bytes)
    };
    write_res.map_err(OtaSelectError::WriteFailed)?;
    let readback = read_entry(flash, offset).map_err(|err| match err {
        OtaSelectError::Flash(ferr) => OtaSelectError::WriteFailed(ferr),
        other => other,
    })?;
    if readback != *entry {
        return Err(OtaSelectError::WriteFailed(FlashError::WriteFailed));
    }
    Ok(())
}

fn write_otadata_sector<F: FlashIo, const ALLOW_ENCRYPTED: bool>(
    flash: &mut F,
    offset: u32,
    entry: &OtaSelectEntry,
    write_mode: OtaWriteMode,
) -> Result<(), OtaSelectError> {
    let sec_idx = offset / FLASH_SECTOR_SIZE_U32;
    flash
        .erase_sector(sec_idx)
        .map_err(OtaSelectError::WriteFailed)?;
    write_otadata_entry::<F, ALLOW_ENCRYPTED>(flash, offset, entry, write_mode)
}

/// Records a non-fatal otadata write result; returns `true` on success.
fn note_write(result: Result<(), OtaSelectError>, first_err: &mut Option<OtaSelectError>) -> bool {
    match result {
        Ok(()) => true,
        Err(err) => {
            if first_err.is_none() {
                *first_err = Some(err);
            }
            false
        }
    }
}

fn collect_excluded_mask(
    entry0: &OtaSelectEntry,
    entry1: &OtaSelectEntry,
    ota_count: u8,
) -> Result<u16, OtaSelectError> {
    let mut mask = 0u16;
    if ota_count == 0 {
        return Ok(0);
    }
    crate::soc::ensure(ota_count <= 16, OtaSelectError::InvalidOtaData)?;
    if is_excluded_state(entry0) {
        let s0 = slot_for_seq(entry0.ota_seq, ota_count)?;
        let superseded = entry1.is_bootable()
            && slot_for_seq(entry1.ota_seq, ota_count).ok() == Some(s0)
            && is_seq_newer(entry1.ota_seq, entry0.ota_seq);
        if !superseded {
            mask |= 1u16 << s0;
        }
    }
    if is_excluded_state(entry1) {
        let s1 = slot_for_seq(entry1.ota_seq, ota_count)?;
        let superseded = entry0.is_bootable()
            && slot_for_seq(entry0.ota_seq, ota_count).ok() == Some(s1)
            && is_seq_newer(entry0.ota_seq, entry1.ota_seq);
        if !superseded {
            mask |= 1u16 << s1;
        }
    }
    Ok(mask)
}

/// Validates the `otadata` span against `flash_capacity` and returns
/// `(sector0, sector1)` offsets.
fn otadata_sector_offsets(
    otadata: PartitionSpan,
    flash_capacity: u32,
) -> Result<(u32, u32), OtaSelectError> {
    let sector_size = FLASH_SECTOR_SIZE_U32;
    crate::soc::ensure(
        flash_capacity > 0 && flash_capacity <= MAX_ROM_FLASH_SIZE,
        OtaSelectError::InvalidOtaData,
    )?;
    crate::soc::ensure(
        otadata.size >= OTADATA_MIN_SIZE && otadata.offset >= MIN_PARTITION_OFFSET,
        OtaSelectError::InvalidOtaData,
    )?;
    crate::soc::ensure(
        (otadata.offset & (sector_size - 1)) == 0,
        OtaSelectError::InvalidOtaData,
    )?;
    let end = otadata
        .offset
        .checked_add(otadata.size)
        .ok_or(OtaSelectError::InvalidOtaData)?;
    crate::soc::ensure(end <= flash_capacity, OtaSelectError::InvalidOtaData)?;
    let sec1_offset = otadata
        .offset
        .checked_add(sector_size)
        .ok_or(OtaSelectError::InvalidOtaData)?;
    let sec1_end = sec1_offset
        .checked_add(sector_size)
        .ok_or(OtaSelectError::InvalidOtaData)?;
    crate::soc::ensure(sec1_end <= flash_capacity, OtaSelectError::InvalidOtaData)?;
    Ok((otadata.offset, sec1_offset))
}

fn read_entry<F: FlashIo>(flash: &mut F, offset: u32) -> Result<OtaSelectEntry, OtaSelectError> {
    let mut bounce = AlignedBounce64::new();
    let buf = bounce
        .bytes
        .get_mut(..32)
        .ok_or(OtaSelectError::InvalidOtaData)?;
    flash.read(offset, buf)?;
    let raw = <[u8; 32]>::try_from(&*buf).map_err(|_| OtaSelectError::InvalidOtaData)?;
    Ok(OtaSelectEntry::from_bytes(raw))
}

/// Evaluates dual-sector OTADATA, performs rollback state updates for prior
/// unconfirmed boots, and returns boot candidates, any deferred
/// `New -> PendingVerify` commits, and non-fatal write diagnostics.
///
/// Sector 0 resides at `otadata.offset`, and Sector 1 resides at
/// `otadata.offset + 0x1000`. Rejects `otadata` offsets below `0x9000`,
/// unaligned to 4 KiB, smaller than `0x2000`, or exceeding
/// [`FlashIo::capacity_bytes`] (capped to [`MAX_ROM_FLASH_SIZE`]).
///
/// Active record: the bootable copy with the numerically larger `ota_seq`
/// (sector 0 on a tie), as in ESP-IDF. Transitions
/// (`CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE` semantics):
///
/// * `New`: returns a deferred [`PendingVerifyCommit`] in
///   [`OtaSelection::pending_verify`] without modifying flash. The caller must
///   verify and prepare the candidate image before calling
///   [`commit_pending_verify`].
/// * `PendingVerify` -> `Aborted` (persisted immediately), exclude that slot,
///   then re-evaluate the alternate copy; an alternate `New` yields a deferred
///   [`PendingVerifyCommit`] (only when the abort persisted and the alternate
///   slot is not excluded), and an alternate `PendingVerify` is aborted too.
/// * When the active record is `New`, `Valid`, or `Undefined`, a non-superseded
///   alternate copy in `PendingVerify` is excluded from fallback candidates so
///   it can never boot a second time, and a non-superseded alternate copy in
///   `New` is armed via [`OtaSelection::fallback_pending_verify`] so falling
///   through to it still persists `New -> PendingVerify`.
///
/// Erase/write failures never abort the boot (ESP-IDF ignores them): the
/// first one is reported in [`OtaSelection::write_error`]. The in-RAM
/// exclusion of an image that should have been aborted always applies, so a
/// `PendingVerify` image is never booted a second time. When the abort of
/// the active record fails to persist, the alternate sector is left
/// untouched (and no deferred commit is emitted for it) so at least one intact
/// record survives a power loss.
///
/// Only otadata read failures and layouts with no bootable candidate are
/// returned as errors.
///
/// # Errors
/// Returns [`OtaSelectError`] on invalid otadata geometry, flash read failure,
/// or if no bootable candidate exists.
pub fn select_otadata<F: FlashIo>(
    flash: &mut F,
    layout: &PartitionLayout,
) -> Result<OtaSelection, OtaSelectError> {
    select_otadata_inner::<F, false>(flash, layout, OtaWriteMode::Plaintext)
}

fn evaluate_alt_candidate_state(
    layout: &PartitionLayout,
    active_entry: &OtaSelectEntry,
    active_slot: usize,
    alt_entry: &OtaSelectEntry,
    alt_offset: u32,
    excluded_mask: &mut u16,
) -> Result<Option<PendingVerifyCommit>, OtaSelectError> {
    let mut fallback_pv = None;
    if !matches!(active_entry.state(), OtaImgState::PendingVerify) && alt_entry.is_valid() {
        let alt_slot = slot_for_seq(alt_entry.ota_seq, layout.ota_count)?;
        if alt_slot != active_slot && (*excluded_mask & (1u16 << alt_slot)) == 0 {
            match alt_entry.state() {
                OtaImgState::PendingVerify => {
                    *excluded_mask |= 1u16 << alt_slot;
                }
                OtaImgState::New if layout.ota_slots.get(alt_slot).copied().flatten().is_some() => {
                    let mut alt_pv = *alt_entry;
                    alt_pv.ota_state = OtaImgState::PendingVerify as u32;
                    fallback_pv = Some(PendingVerifyCommit {
                        slot_index: alt_slot,
                        sector_offset: alt_offset,
                        entry: alt_pv,
                        original: *alt_entry,
                    });
                }
                _ => {}
            }
        }
    }
    Ok(fallback_pv)
}

#[derive(Clone, Copy)]
enum OtaWriteMode {
    Plaintext,
    Encrypted,
}

#[derive(Clone, Copy)]
struct ActiveOtaContext {
    active_entry: OtaSelectEntry,
    active_offset: u32,
    active_slot: usize,
    alt_entry: OtaSelectEntry,
    alt_offset: u32,
    write_mode: OtaWriteMode,
}

struct OtaSelectScratch {
    excluded_mask: u16,
    pending_verify: Option<PendingVerifyCommit>,
    write_error: Option<OtaSelectError>,
}

fn handle_pending_verify_active<F: FlashIo, const ALLOW_ENCRYPTED: bool>(
    flash: &mut F,
    layout: &PartitionLayout,
    ctx: &ActiveOtaContext,
    state: &mut OtaSelectScratch,
) -> Result<[Option<BootCandidate>; MAX_BOOT_CANDIDATES], OtaSelectError> {
    let mut aborted_entry = ctx.active_entry;
    aborted_entry.ota_state = OtaImgState::Aborted as u32;
    let abort_persisted = if !ctx.alt_entry.is_valid() {
        // Alternate sector is blank or corrupt: persist and verify `Aborted`
        // there before erasing the active `PendingVerify` sector so a power
        // cut cannot leave both sectors invalid.
        let staged = note_write(
            write_otadata_sector::<F, ALLOW_ENCRYPTED>(
                flash,
                ctx.alt_offset,
                &aborted_entry,
                ctx.write_mode,
            ),
            &mut state.write_error,
        );
        if staged {
            let _ = note_write(
                flash
                    .erase_sector(ctx.active_offset / FLASH_SECTOR_SIZE_U32)
                    .map_err(OtaSelectError::WriteFailed),
                &mut state.write_error,
            );
        }
        staged
    } else {
        note_write(
            write_otadata_sector::<F, ALLOW_ENCRYPTED>(
                flash,
                ctx.active_offset,
                &aborted_entry,
                ctx.write_mode,
            ),
            &mut state.write_error,
        )
    };
    state.excluded_mask |= 1u16 << ctx.active_slot;
    if !is_copy_selectable(&ctx.alt_entry, layout.ota_count, state.excluded_mask) {
        return build_fallback_candidates(layout, state.excluded_mask)
            .map_err(|err| state.write_error.unwrap_or(err));
    }
    match ctx.alt_entry.state() {
        OtaImgState::New => {
            if abort_persisted {
                state.pending_verify =
                    build_pending_verify_commit(layout, ctx.alt_entry, ctx.alt_offset)?;
            }
            build_ota_candidates(layout, ctx.alt_entry.ota_seq, state.excluded_mask)
                .map_err(|err| state.write_error.unwrap_or(err))
        }
        OtaImgState::PendingVerify => {
            let mut alt_aborted = ctx.alt_entry;
            alt_aborted.ota_state = OtaImgState::Aborted as u32;
            if abort_persisted {
                let _ = note_write(
                    write_otadata_sector::<F, ALLOW_ENCRYPTED>(
                        flash,
                        ctx.alt_offset,
                        &alt_aborted,
                        ctx.write_mode,
                    ),
                    &mut state.write_error,
                ); // Non-fatal write error already captured in write_error.
            }
            let alt_slot = slot_for_seq(ctx.alt_entry.ota_seq, layout.ota_count)?;
            state.excluded_mask |= 1u16 << alt_slot;
            build_fallback_candidates(layout, state.excluded_mask)
                .map_err(|err| state.write_error.unwrap_or(err))
        }
        OtaImgState::Valid | OtaImgState::Undefined => {
            build_ota_candidates(layout, ctx.alt_entry.ota_seq, state.excluded_mask)
                .map_err(|err| state.write_error.unwrap_or(err))
        }
        OtaImgState::Invalid | OtaImgState::Aborted | OtaImgState::Unknown => {
            build_fallback_candidates(layout, state.excluded_mask)
                .map_err(|err| state.write_error.unwrap_or(err))
        }
    }
}

fn build_pending_verify_commit(
    layout: &PartitionLayout,
    entry: OtaSelectEntry,
    sector_offset: u32,
) -> Result<Option<PendingVerifyCommit>, OtaSelectError> {
    let slot_index = slot_for_seq(entry.ota_seq, layout.ota_count)?;
    Ok(layout
        .ota_slots
        .get(slot_index)
        .copied()
        .flatten()
        .map(|_| {
            let mut pv_entry = entry;
            pv_entry.ota_state = OtaImgState::PendingVerify as u32;
            PendingVerifyCommit {
                slot_index,
                sector_offset,
                entry: pv_entry,
                original: entry,
            }
        }))
}

fn select_candidates_for_active<F: FlashIo, const ALLOW_ENCRYPTED: bool>(
    flash: &mut F,
    layout: &PartitionLayout,
    ctx: &ActiveOtaContext,
    state: &mut OtaSelectScratch,
) -> Result<[Option<BootCandidate>; MAX_BOOT_CANDIDATES], OtaSelectError> {
    match ctx.active_entry.state() {
        OtaImgState::PendingVerify => {
            handle_pending_verify_active::<F, ALLOW_ENCRYPTED>(flash, layout, ctx, state)
        }
        OtaImgState::New => {
            if (state.excluded_mask & (1u16 << ctx.active_slot)) == 0
                && layout
                    .ota_slots
                    .get(ctx.active_slot)
                    .copied()
                    .flatten()
                    .is_some()
            {
                let mut new_pv = ctx.active_entry;
                new_pv.ota_state = OtaImgState::PendingVerify as u32;
                state.pending_verify = Some(PendingVerifyCommit {
                    slot_index: ctx.active_slot,
                    sector_offset: ctx.active_offset,
                    entry: new_pv,
                    original: ctx.active_entry,
                });
            }
            build_ota_candidates(layout, ctx.active_entry.ota_seq, state.excluded_mask)
                .map_err(|err| state.write_error.unwrap_or(err))
        }
        OtaImgState::Valid | OtaImgState::Undefined => {
            build_ota_candidates(layout, ctx.active_entry.ota_seq, state.excluded_mask)
                .map_err(|err| state.write_error.unwrap_or(err))
        }
        OtaImgState::Invalid | OtaImgState::Aborted | OtaImgState::Unknown => {
            build_fallback_candidates(layout, state.excluded_mask)
                .map_err(|err| state.write_error.unwrap_or(err))
        }
    }
}

fn fallback_selection(
    layout: &PartitionLayout,
    excluded_mask: u16,
) -> Result<OtaSelection, OtaSelectError> {
    Ok(OtaSelection {
        candidates: build_fallback_candidates(layout, excluded_mask)?,
        pending_verify: None,
        fallback_pending_verify: None,
        write_error: None,
    })
}

type ActivePair = (OtaSelectEntry, u32, OtaSelectEntry, u32);

fn resolve_active_otadata_pair<F: FlashIo>(
    flash: &mut F,
    layout: &PartitionLayout,
    sec0_offset: u32,
    sec1_offset: u32,
    excluded_mask: &mut u16,
) -> Result<Option<ActivePair>, OtaSelectError> {
    let entry0 = read_entry(flash, sec0_offset)?;
    let entry1 = read_entry(flash, sec1_offset)?;
    *excluded_mask = collect_excluded_mask(&entry0, &entry1, layout.ota_count)?;
    Ok(
        match pick_active(&entry0, &entry1, layout.ota_count, *excluded_mask) {
            Some(ActiveCopy::Copy0) => Some((entry0, sec0_offset, entry1, sec1_offset)),
            Some(ActiveCopy::Copy1) => Some((entry1, sec1_offset, entry0, sec0_offset)),
            None => None,
        },
    )
}

fn select_otadata_inner<F: FlashIo, const ALLOW_ENCRYPTED: bool>(
    flash: &mut F,
    layout: &PartitionLayout,
    write_mode: OtaWriteMode,
) -> Result<OtaSelection, OtaSelectError> {
    let flash_capacity = validated_flash_capacity(flash)?;
    let Some(otadata) = layout.otadata else {
        return fallback_selection(layout, 0);
    };
    let (sec0_offset, sec1_offset) = otadata_sector_offsets(otadata, flash_capacity)?;
    if layout.ota_count == 0 {
        return fallback_selection(layout, 0);
    }
    let mut excluded_mask = 0u16;
    let Some((active_entry, active_offset, alt_entry, alt_offset)) =
        resolve_active_otadata_pair(flash, layout, sec0_offset, sec1_offset, &mut excluded_mask)?
    else {
        return fallback_selection(layout, excluded_mask);
    };
    let active_slot = slot_for_seq(active_entry.ota_seq, layout.ota_count)?;
    let fallback_pending_verify = evaluate_alt_candidate_state(
        layout,
        &active_entry,
        active_slot,
        &alt_entry,
        alt_offset,
        &mut excluded_mask,
    )?;
    let ctx = ActiveOtaContext {
        active_entry,
        active_offset,
        active_slot,
        alt_entry,
        alt_offset,
        write_mode,
    };
    let mut state = OtaSelectScratch {
        excluded_mask,
        pending_verify: None,
        write_error: None,
    };
    let candidates =
        select_candidates_for_active::<F, ALLOW_ENCRYPTED>(flash, layout, &ctx, &mut state)?;
    Ok(OtaSelection {
        candidates,
        pending_verify: state.pending_verify,
        fallback_pending_verify,
        write_error: state.write_error,
    })
}

/// Evaluates OTADATA like [`select_otadata`], using encrypted sector writes
/// when `encrypted` is `true`.
///
/// # Errors
/// Returns the same errors as [`select_otadata`].
pub fn select_otadata_with_encryption<F: FlashIo>(
    flash: &mut F,
    layout: &PartitionLayout,
    encrypted: bool,
) -> Result<OtaSelection, OtaSelectError> {
    let write_mode = if encrypted {
        OtaWriteMode::Encrypted
    } else {
        OtaWriteMode::Plaintext
    };
    select_otadata_inner::<F, true>(flash, layout, write_mode)
}

/// Persists a deferred `New -> PendingVerify` transition produced by
/// [`select_otadata`] to flash.
///
/// Must be called only after the matching candidate image passes verification
/// and load/MMU preparation, immediately before handing off execution.
///
/// # Errors
///
/// Returns [`OtaSelectError::InvalidOtaData`] if `commit` does not hold a
/// valid [`OtaImgState::PendingVerify`] entry, has an invalid slot index, or
/// targets an unaligned/out-of-bounds sector, or
/// [`OtaSelectError::WriteFailed`]
/// if erasing or writing flash fails.
pub fn commit_pending_verify<F: FlashIo>(
    flash: &mut F,
    commit: &PendingVerifyCommit,
) -> Result<(), OtaSelectError> {
    commit_pending_verify_inner::<F, false>(flash, commit, OtaWriteMode::Plaintext)
}

fn commit_pending_verify_inner<F: FlashIo, const ALLOW_ENCRYPTED: bool>(
    flash: &mut F,
    commit: &PendingVerifyCommit,
    write_mode: OtaWriteMode,
) -> Result<(), OtaSelectError> {
    let sector_size = FLASH_SECTOR_SIZE_U32;
    let flash_capacity = validated_flash_capacity(flash)?;
    crate::soc::ensure(commit.slot_index < 16, OtaSelectError::InvalidOtaData)?;
    crate::soc::ensure(commit.entry.is_valid(), OtaSelectError::InvalidOtaData)?;
    crate::soc::ensure(
        commit.entry.state() == OtaImgState::PendingVerify,
        OtaSelectError::InvalidOtaData,
    )?;
    crate::soc::ensure(
        commit.sector_offset >= MIN_PARTITION_OFFSET,
        OtaSelectError::InvalidOtaData,
    )?;
    crate::soc::ensure(
        (commit.sector_offset & (sector_size - 1)) == 0,
        OtaSelectError::InvalidOtaData,
    )?;
    let end = commit
        .sector_offset
        .checked_add(sector_size)
        .ok_or(OtaSelectError::InvalidOtaData)?;
    crate::soc::ensure(end <= flash_capacity, OtaSelectError::InvalidOtaData)?;
    let sec_idx = commit.sector_offset / sector_size;
    flash
        .erase_sector(sec_idx)
        .map_err(OtaSelectError::WriteFailed)?;
    match write_otadata_entry::<F, ALLOW_ENCRYPTED>(
        flash,
        commit.sector_offset,
        &commit.entry,
        write_mode,
    ) {
        Ok(()) => Ok(()),
        Err(err) => {
            if commit.original.is_valid() {
                // Skip erase only if the 32-byte slot is still raw `0xFF`;
                // otherwise erase torn 0-bits before restoring and verifying.
                let mut bounce = AlignedBounce64::new();
                let erased = bounce.bytes.get_mut(..32).is_some_and(|buf| {
                    flash.read_raw_ciphertext(commit.sector_offset, buf).is_ok()
                        && buf.iter().all(|&b| b == 0xFF)
                });
                if erased || flash.erase_sector(sec_idx).is_ok() {
                    let _ = write_otadata_entry::<F, ALLOW_ENCRYPTED>(
                        flash,
                        commit.sector_offset,
                        &commit.original,
                        write_mode,
                    );
                }
            }
            Err(err)
        }
    }
}

/// Commits a deferred `New -> PendingVerify` OTADATA transition, using
/// encrypted sector writes when `encrypted` is `true`.
///
/// # Errors
///
/// Returns the same errors as [`commit_pending_verify`].
pub fn commit_pending_verify_with_encryption<F: FlashIo>(
    flash: &mut F,
    commit: &PendingVerifyCommit,
    encrypted: bool,
) -> Result<(), OtaSelectError> {
    let write_mode = if encrypted {
        OtaWriteMode::Encrypted
    } else {
        OtaWriteMode::Plaintext
    };
    commit_pending_verify_inner::<F, true>(flash, commit, write_mode)
}

/// Evaluates OTADATA like [`select_otadata`], immediately commits any
/// deferred `New -> PendingVerify` transition, and returns only the ordered
/// boot candidates.
///
/// Prefer [`select_otadata`] followed by [`commit_pending_verify`] after
/// candidate image verification so a failed verification never persists
/// `PendingVerify` for an unbooted image.
///
/// Otadata erase/write failures are non-fatal and are not reported here;
/// use [`select_otadata`] and [`commit_pending_verify`] to observe them.
///
/// # Errors
/// Returns [`OtaSelectError`] on invalid otadata geometry, flash read failure,
/// or if no bootable candidate exists.
pub fn select_and_update_otadata<F: FlashIo>(
    flash: &mut F,
    layout: &PartitionLayout,
) -> Result<[Option<BootCandidate>; MAX_BOOT_CANDIDATES], OtaSelectError> {
    let sel = select_otadata(flash, layout)?;
    if let Some(commit) = sel.pending_verify {
        if let Err(_err) = commit_pending_verify(flash, &commit) {
            // Legacy API does not surface non-fatal otadata write errors;
            // callers that need diagnostics use `select_otadata` and
            // `commit_pending_verify` directly.
        }
    }
    Ok(sel.candidates)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rom_boundary::MockFlash;

    #[test]
    fn max_boot_candidates_at_least_17() {
        const { assert!(MAX_BOOT_CANDIDATES >= 17) };
    }

    #[test]
    fn crc32_esp_ota_matches_expected() {
        // Independent golden test vectors from ESP-IDF
        // `bootloader_common_ota_select_crc` (`esp_rom_crc32_le(UINT32_MAX,
        // &ota_seq, 4)`).
        assert_eq!(crc32_esp_ota(0), 0xFFFF_FFFF);
        assert_eq!(crc32_esp_ota(1), 0x4743_989A);
        assert_eq!(crc32_esp_ota(2), 0x55F6_3774);
        assert_eq!(crc32_esp_ota(3), 0xED4A_5011);
        assert_eq!(crc32_esp_ota(0x8000_0002), 0xB84E_B454);
        assert_eq!(crc32_esp_ota(u32::MAX - 1), 0x99F8_B879);
        assert_eq!(crc32_esp_ota(u32::MAX), 0x2144_DF1C);
    }

    const TEST_OTADATA_OFFSET: u32 = 0x9000;

    fn test_layout(factory: Option<PartitionSpan>) -> PartitionLayout {
        PartitionLayout {
            otadata: Some(PartitionSpan {
                offset: TEST_OTADATA_OFFSET,
                size: 0x2000,
            }),
            factory,
            test: None,
            ota_slots: {
                let mut s = [None; 16];
                s[0] = Some(PartitionSpan {
                    offset: 0x20000,
                    size: 0x100000,
                });
                s[1] = Some(PartitionSpan {
                    offset: 0x120000,
                    size: 0x100000,
                });
                s
            },
            ota_count: 2,
            ..PartitionLayout::empty()
        }
    }

    struct CountingFlash<const SLOTS: usize> {
        inner: MockFlash<SLOTS>,
        erases: usize,
    }

    impl<const SLOTS: usize> CountingFlash<SLOTS> {
        const fn new() -> Self {
            Self {
                inner: MockFlash::new(),
                erases: 0,
            }
        }
    }

    impl<const SLOTS: usize> FlashIo for CountingFlash<SLOTS> {
        fn capacity_bytes(&self) -> u32 {
            self.inner.capacity_bytes()
        }

        fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
            self.inner.read(offset, buf)
        }

        fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
            self.inner.write(offset, data)
        }

        fn erase_sector(&mut self, sector: u32) -> Result<(), FlashError> {
            self.erases += 1;
            self.inner.erase_sector(sector)
        }
    }

    #[test]
    fn empty_otadata_falls_back_to_ota_slots() {
        let mut mock = MockFlash::<12>::new();
        let layout = test_layout(None);

        let candidates = select_and_update_otadata(&mut mock, &layout).expect("select");
        assert_eq!(
            candidates[0],
            Some(BootCandidate {
                slot_index: 0,
                span: PartitionSpan {
                    offset: 0x20000,
                    size: 0x100000,
                },
                is_ota: true,
            })
        );
        assert_eq!(
            candidates[1],
            Some(BootCandidate {
                slot_index: 1,
                span: PartitionSpan {
                    offset: 0x120000,
                    size: 0x100000,
                },
                is_ota: true,
            })
        );
    }

    #[test]
    fn new_transitions_to_pending_verify_in_flash() {
        let mut mock = MockFlash::<12>::new();
        let entry0 = OtaSelectEntry::new(1, OtaImgState::New);
        mock.write_raw(TEST_OTADATA_OFFSET, &entry0.to_bytes())
            .expect("write entry");

        let layout = test_layout(None);

        let candidates = select_and_update_otadata(&mut mock, &layout).expect("select");
        assert_eq!(
            candidates[0],
            Some(BootCandidate {
                slot_index: 0,
                span: PartitionSpan {
                    offset: 0x20000,
                    size: 0x100000,
                },
                is_ota: true,
            })
        );

        // Verify flash state updated to PendingVerify
        let mut bounce = AlignedBounce64::new();
        mock.read(TEST_OTADATA_OFFSET, &mut bounce.bytes[..32])
            .expect("read");
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&bounce.bytes[..32]);
        let readback = OtaSelectEntry::from_bytes(bytes);
        assert_eq!(readback.state(), OtaImgState::PendingVerify);
    }

    #[test]
    fn pending_verify_aborts_and_falls_back_to_alt_copy() {
        let mut mock = MockFlash::<12>::new();
        let entry0 = OtaSelectEntry::new(2, OtaImgState::PendingVerify);
        let entry1 = OtaSelectEntry::new(1, OtaImgState::Valid);
        mock.write_raw(TEST_OTADATA_OFFSET, &entry0.to_bytes())
            .expect("write e0");
        mock.write_raw(TEST_OTADATA_OFFSET + 0x1000, &entry1.to_bytes())
            .expect("write e1");

        let layout = test_layout(None);

        let candidates = select_and_update_otadata(&mut mock, &layout).expect("select");
        // entry0 was slot 1 (seq 2 -> (2-1)%2 = 1); candidate 0 must be slot 0
        assert_eq!(
            candidates[0],
            Some(BootCandidate {
                slot_index: 0,
                span: PartitionSpan {
                    offset: 0x20000,
                    size: 0x100000,
                },
                is_ota: true,
            })
        );
        assert_eq!(candidates[1], None);

        // Verify Sector 0 is marked Aborted
        let mut bounce = AlignedBounce64::new();
        mock.read(TEST_OTADATA_OFFSET, &mut bounce.bytes[..32])
            .expect("read");
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&bounce.bytes[..32]);
        let readback = OtaSelectEntry::from_bytes(bytes);
        assert_eq!(readback.state(), OtaImgState::Aborted);
    }

    #[test]
    fn rejects_otadata_below_0x9000_unaligned_or_overflow_without_erasing() {
        for bad_span in [
            PartitionSpan {
                offset: 0x1000,
                size: 0x2000,
            },
            PartitionSpan {
                offset: 0x8000,
                size: 0x2000,
            },
            PartitionSpan {
                offset: 0x9800,
                size: 0x2000,
            },
            PartitionSpan {
                offset: 0x9000,
                size: 0x1000,
            },
            PartitionSpan {
                offset: 0xFFFF_F000,
                size: 0x2000,
            },
            PartitionSpan {
                offset: 0x3FF000,
                size: 0x2000,
            },
        ] {
            let mut flash = CountingFlash::<12>::new();
            let mut layout = test_layout(None);
            layout.otadata = Some(bad_span);
            assert_eq!(
                select_and_update_otadata(&mut flash, &layout),
                Err(OtaSelectError::InvalidOtaData)
            );
            assert_eq!(flash.erases, 0);
        }
    }

    #[test]
    fn active_slot_excluded_when_aborted_and_zero_candidates_errors() {
        let mut mock = MockFlash::<12>::new();
        // Both records map to slot 0: seq=3 (PendingVerify) aborts, seq=1
        // (Valid)
        // also maps to slot 0 and must not re-select the just-aborted slot 0.
        let e0 = OtaSelectEntry::new(3, OtaImgState::PendingVerify);
        let e1 = OtaSelectEntry::new(1, OtaImgState::Valid);
        mock.write_raw(TEST_OTADATA_OFFSET, &e0.to_bytes())
            .expect("write e0");
        mock.write_raw(TEST_OTADATA_OFFSET + 0x1000, &e1.to_bytes())
            .expect("write e1");

        let layout = test_layout(None);
        let cands = select_and_update_otadata(&mut mock, &layout).expect("fallback to slot 1");
        assert_eq!(cands[0].map(|c| c.slot_index), Some(1));
        assert_eq!(cands[1], None);

        // Single-slot layout with slot 0 aborted and no factory ->
        // InvalidOtaData
        let mut single_layout = test_layout(None);
        single_layout.ota_slots[1] = None;
        single_layout.ota_count = 1;
        let res = build_ota_candidates(&single_layout, 1, 1u16 << 0);
        assert_eq!(res, Err(OtaSelectError::InvalidOtaData));
    }

    #[test]
    fn both_pending_verify_aborts_and_excludes_both_slots() {
        let mut mock = MockFlash::<12>::new();
        let e0 = OtaSelectEntry::new(2, OtaImgState::PendingVerify);
        let e1 = OtaSelectEntry::new(1, OtaImgState::PendingVerify);
        mock.write_raw(TEST_OTADATA_OFFSET, &e0.to_bytes())
            .expect("write e0");
        mock.write_raw(TEST_OTADATA_OFFSET + 0x1000, &e1.to_bytes())
            .expect("write e1");

        let factory = PartitionSpan {
            offset: 0x10000,
            size: 0x10000,
        };
        let layout = test_layout(Some(factory));
        let cands = select_and_update_otadata(&mut mock, &layout).expect("factory fallback");
        assert_eq!(
            cands[0],
            Some(BootCandidate {
                slot_index: 0,
                span: factory,
                is_ota: false,
            })
        );
        assert_eq!(cands[1], None);

        // Without factory, zero bootable candidates -> InvalidOtaData
        mock.write_raw(TEST_OTADATA_OFFSET, &e0.to_bytes())
            .expect("write e0");
        mock.write_raw(TEST_OTADATA_OFFSET + 0x1000, &e1.to_bytes())
            .expect("write e1");
        let no_factory = test_layout(None);
        assert_eq!(
            select_and_update_otadata(&mut mock, &no_factory),
            Err(OtaSelectError::InvalidOtaData)
        );
    }

    #[test]
    fn both_aborted_and_valid_with_aborted_alt_preserve_exclusions() {
        // Case A: Both sectors Aborted -> neither OTA slot is returned
        let mut mock = MockFlash::<12>::new();
        let a0 = OtaSelectEntry::new(2, OtaImgState::Aborted);
        let a1 = OtaSelectEntry::new(1, OtaImgState::Aborted);
        mock.write_raw(TEST_OTADATA_OFFSET, &a0.to_bytes())
            .expect("write a0");
        mock.write_raw(TEST_OTADATA_OFFSET + 0x1000, &a1.to_bytes())
            .expect("write a1");
        assert_eq!(
            select_and_update_otadata(&mut mock, &test_layout(None)),
            Err(OtaSelectError::InvalidOtaData)
        );

        // Case B: Active Valid (slot 0), Alt Aborted (slot 1) -> slot 1
        // excluded
        let mut mock = MockFlash::<12>::new();
        let v0 = OtaSelectEntry::new(3, OtaImgState::Valid);
        let a1 = OtaSelectEntry::new(2, OtaImgState::Aborted);
        mock.write_raw(TEST_OTADATA_OFFSET, &v0.to_bytes())
            .expect("write v0");
        mock.write_raw(TEST_OTADATA_OFFSET + 0x1000, &a1.to_bytes())
            .expect("write a1");
        let cands = select_and_update_otadata(&mut mock, &test_layout(None)).expect("slot 0 only");
        assert_eq!(cands[0].map(|c| c.slot_index), Some(0));
        assert_eq!(cands[1], None);
    }

    #[test]
    fn pending_verify_with_new_alt_marks_alt_pending_verify() {
        let mut flash = CountingFlash::<12>::new();
        let e0 = OtaSelectEntry::new(2, OtaImgState::PendingVerify);
        let e1 = OtaSelectEntry::new(1, OtaImgState::New);
        flash
            .inner
            .write_raw(TEST_OTADATA_OFFSET, &e0.to_bytes())
            .expect("write e0");
        flash
            .inner
            .write_raw(TEST_OTADATA_OFFSET + 0x1000, &e1.to_bytes())
            .expect("write e1");

        let cands = select_and_update_otadata(&mut flash, &test_layout(None)).expect("select alt");
        // Aborted sector written first, then the New alt is armed as
        // PendingVerify (ESP-IDF CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE).
        assert_eq!(flash.erases, 2);
        assert_eq!(cands[0].map(|c| c.slot_index), Some(0));
        assert_eq!(cands[1], None);

        let mut bounce = AlignedBounce64::new();
        flash
            .read(TEST_OTADATA_OFFSET, &mut bounce.bytes[..32])
            .expect("read s0");
        let mut raw0 = [0u8; 32];
        raw0.copy_from_slice(&bounce.bytes[..32]);
        assert_eq!(
            OtaSelectEntry::from_bytes(raw0).state(),
            OtaImgState::Aborted
        );

        flash
            .read(TEST_OTADATA_OFFSET + 0x1000, &mut bounce.bytes[..32])
            .expect("read s1");
        let mut raw1 = [0u8; 32];
        raw1.copy_from_slice(&bounce.bytes[..32]);
        assert_eq!(
            OtaSelectEntry::from_bytes(raw1).state(),
            OtaImgState::PendingVerify
        );
    }

    #[test]
    fn pick_active_uses_plain_max_seq_like_esp_idf_and_slot_for_seq_checked() {
        // ESP-IDF selects MAX(ota_seq) with no wraparound semantics.
        let low = OtaSelectEntry::new(1, OtaImgState::Valid);
        let high = OtaSelectEntry::new(u32::MAX - 1, OtaImgState::Valid);
        assert!(matches!(
            pick_active(&low, &high, 2, 0),
            Some(ActiveCopy::Copy1)
        ));
        assert!(matches!(
            pick_active(&high, &low, 2, 0),
            Some(ActiveCopy::Copy0)
        ));
        assert_eq!(slot_for_seq(0, 2), Err(OtaSelectError::InvalidOtaData));
        assert_eq!(slot_for_seq(1, 0), Err(OtaSelectError::InvalidOtaData));
    }

    const TEST_SEC1_OFFSET: u32 = TEST_OTADATA_OFFSET + 0x1000;
    const TEST_SEC0_INDEX: u32 = TEST_OTADATA_OFFSET / 0x1000;
    const TEST_SEC1_INDEX: u32 = TEST_SEC1_OFFSET / 0x1000;

    /// Flash wrapper injecting erase or write failures on a chosen sector.
    ///
    /// A failed erase leaves the sector untouched. A failed write happens
    /// after a successful erase, leaving the sector blank (`0xFF`).
    struct FaultFlash<const SLOTS: usize> {
        inner: MockFlash<SLOTS>,
        fail_erase_sector: Option<u32>,
        fail_write_sector: Option<u32>,
        erased: [u32; 8],
        erase_count: usize,
    }

    impl<const SLOTS: usize> FaultFlash<SLOTS> {
        const fn new() -> Self {
            Self {
                inner: MockFlash::new(),
                fail_erase_sector: None,
                fail_write_sector: None,
                erased: [u32::MAX; 8],
                erase_count: 0,
            }
        }

        fn seed(&mut self, e0: &OtaSelectEntry, e1: &OtaSelectEntry) {
            self.inner
                .write_raw(TEST_OTADATA_OFFSET, &e0.to_bytes())
                .expect("seed e0");
            self.inner
                .write_raw(TEST_SEC1_OFFSET, &e1.to_bytes())
                .expect("seed e1");
        }

        fn erased_sector(&self, sector: u32) -> bool {
            self.erased[..self.erase_count].contains(&sector)
        }

        fn entry_at(&mut self, offset: u32) -> OtaSelectEntry {
            let mut raw = [0u8; 32];
            self.inner.read(offset, &mut raw).expect("read entry");
            OtaSelectEntry::from_bytes(raw)
        }
    }

    impl<const SLOTS: usize> FlashIo for FaultFlash<SLOTS> {
        fn capacity_bytes(&self) -> u32 {
            self.inner.capacity_bytes()
        }

        fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
            self.inner.read(offset, buf)
        }

        fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
            if self.fail_write_sector == Some(offset / 0x1000) {
                return Err(FlashError::WriteFailed);
            }
            self.inner.write(offset, data)
        }

        fn erase_sector(&mut self, sector: u32) -> Result<(), FlashError> {
            if self.erase_count < self.erased.len() {
                self.erased[self.erase_count] = sector;
                self.erase_count += 1;
            }
            if self.fail_erase_sector == Some(sector) {
                return Err(FlashError::EraseFailed);
            }
            self.inner.erase_sector(sector)
        }
    }

    const FACTORY: PartitionSpan = PartitionSpan {
        offset: 0x10000,
        size: 0x10000,
    };

    fn slots_of(
        cands: &[Option<BootCandidate>; MAX_BOOT_CANDIDATES],
    ) -> [Option<(usize, bool)>; 4] {
        let mut out = [None; 4];
        let mut i = 0;
        while i < 4 {
            out[i] = cands[i].map(|c| (c.slot_index, c.is_ota));
            i += 1;
        }
        out
    }

    #[test]
    fn crc32_esp_ota_known_answers_match_esp_idf_rom_crc32_le() {
        // esp_rom_crc32_le(UINT32_MAX, &ota_seq, 4) reference values.
        assert_eq!(crc32_esp_ota(1), 0x4743_989A);
        assert_eq!(crc32_esp_ota(2), 0x55F6_3774);
        assert_eq!(crc32_esp_ota(0x8000_0002), 0xB84E_B454);
    }

    #[test]
    fn seq_zero_and_all_ones_with_matching_crc_are_treated_as_blank() {
        let mut flash = FaultFlash::<12>::new();
        flash.seed(
            &OtaSelectEntry::new(0, OtaImgState::Valid),
            &OtaSelectEntry::new(u32::MAX, OtaImgState::Valid),
        );
        let sel = select_otadata(&mut flash, &test_layout(None)).expect("select");
        assert_eq!(
            slots_of(&sel.candidates),
            [Some((0, true)), Some((1, true)), None, None]
        );
        assert_eq!(sel.write_error, None);
        assert_eq!(flash.erase_count, 0);
    }

    #[test]
    fn equal_seqs_prefer_sector_zero_like_esp_idf() {
        let mut flash = FaultFlash::<12>::new();
        flash.seed(
            &OtaSelectEntry::new(2, OtaImgState::Valid),
            &OtaSelectEntry::new(2, OtaImgState::New),
        );
        let sel = select_otadata(&mut flash, &test_layout(None)).expect("select");
        assert_eq!(sel.candidates[0].map(|c| c.slot_index), Some(1));
        assert_eq!(
            flash.erase_count, 0,
            "Valid copy 0 wins; New copy 1 untouched"
        );
    }

    #[test]
    fn seq_selection_is_plain_max_for_1_vs_0x80000002() {
        let mut flash = FaultFlash::<12>::new();
        flash.seed(
            &OtaSelectEntry::new(1, OtaImgState::Valid),
            &OtaSelectEntry::new(0x8000_0002, OtaImgState::Valid),
        );
        let cands = select_and_update_otadata(&mut flash, &test_layout(None)).expect("select");
        // ESP-IDF: active = entry1, slot = (0x8000_0002 - 1) % 2 = 1
        assert_eq!(cands[0].map(|c| c.slot_index), Some(1));
    }

    #[test]
    fn new_to_pending_verify_erase_failure_still_boots_new_slot() {
        let mut flash = FaultFlash::<12>::new();
        flash.seed(
            &OtaSelectEntry::new(2, OtaImgState::New),
            &OtaSelectEntry::new(1, OtaImgState::Valid),
        );
        flash.fail_erase_sector = Some(TEST_SEC0_INDEX);
        let layout = test_layout(Some(FACTORY));
        let sel = select_otadata(&mut flash, &layout).expect("boot proceeds");
        assert_eq!(
            slots_of(&sel.candidates),
            [Some((1, true)), Some((0, true)), Some((0, false)), None]
        );
        // Selection defers New -> PendingVerify without touching flash.
        assert_eq!(sel.write_error, None);
        assert_eq!(flash.erase_count, 0);
        assert_eq!(
            flash.entry_at(TEST_OTADATA_OFFSET).state(),
            OtaImgState::New
        );
        let commit = sel.pending_verify.expect("deferred PendingVerify commit");
        assert_eq!(commit.slot_index, 1);
        assert_eq!(commit.sector_offset, TEST_OTADATA_OFFSET);
        assert_eq!(
            commit_pending_verify(&mut flash, &commit),
            Err(OtaSelectError::WriteFailed(FlashError::EraseFailed))
        );
        // Legacy API also proceeds instead of aborting the boot.
        let mut flash2 = FaultFlash::<12>::new();
        flash2.seed(
            &OtaSelectEntry::new(2, OtaImgState::New),
            &OtaSelectEntry::new(1, OtaImgState::Valid),
        );
        flash2.fail_erase_sector = Some(TEST_SEC0_INDEX);
        let cands = select_and_update_otadata(&mut flash2, &layout).expect("non-fatal");
        assert_eq!(cands[0].map(|c| c.slot_index), Some(1));
    }

    #[test]
    fn new_to_pending_verify_write_failure_still_boots_new_slot() {
        let mut flash = FaultFlash::<12>::new();
        flash.seed(
            &OtaSelectEntry::new(1, OtaImgState::New),
            &OtaSelectEntry::new(0xFFFF_FFFF, OtaImgState::Undefined),
        );
        flash.fail_write_sector = Some(TEST_SEC0_INDEX);
        let sel = select_otadata(&mut flash, &test_layout(None)).expect("boot proceeds");
        assert_eq!(sel.candidates[0].map(|c| c.slot_index), Some(0));
        assert_eq!(sel.write_error, None);
        assert_eq!(flash.erase_count, 0);
        let commit = sel.pending_verify.expect("deferred PendingVerify commit");
        assert_eq!(
            commit_pending_verify(&mut flash, &commit),
            Err(OtaSelectError::WriteFailed(FlashError::WriteFailed))
        );
        assert!(!flash.erased_sector(TEST_SEC1_INDEX));
    }

    #[test]
    fn pending_verify_abort_failure_never_boots_pending_image() {
        for (fail_erase, fail_write) in [(true, false), (false, true)] {
            let mut flash = FaultFlash::<12>::new();
            // seq 2 -> slot 1 PendingVerify, seq 1 -> slot 0 Valid
            flash.seed(
                &OtaSelectEntry::new(2, OtaImgState::PendingVerify),
                &OtaSelectEntry::new(1, OtaImgState::Valid),
            );
            if fail_erase {
                flash.fail_erase_sector = Some(TEST_SEC0_INDEX);
            }
            if fail_write {
                flash.fail_write_sector = Some(TEST_SEC0_INDEX);
            }
            let sel =
                select_otadata(&mut flash, &test_layout(Some(FACTORY))).expect("boot proceeds");
            assert!(sel.write_error.is_some());
            // Rollback target first, then factory; slot 1 (pending) never
            // listed.
            assert_eq!(
                slots_of(&sel.candidates),
                [Some((0, true)), Some((0, false)), None, None]
            );
            assert!(sel
                .candidates
                .iter()
                .flatten()
                .all(|c| !(c.is_ota && c.slot_index == 1)));
        }
    }

    #[test]
    fn pending_verify_abort_failure_with_new_alt_boots_alt_without_touching_alt_sector() {
        let mut flash = FaultFlash::<12>::new();
        flash.seed(
            &OtaSelectEntry::new(2, OtaImgState::PendingVerify),
            &OtaSelectEntry::new(1, OtaImgState::New),
        );
        flash.fail_erase_sector = Some(TEST_SEC0_INDEX);
        let sel = select_otadata(&mut flash, &test_layout(None)).expect("boot proceeds");
        assert_eq!(
            slots_of(&sel.candidates),
            [Some((0, true)), None, None, None]
        );
        assert_eq!(
            sel.write_error,
            Some(OtaSelectError::WriteFailed(FlashError::EraseFailed))
        );
        // The alternate copy is the only intact record: it must not be erased
        // or scheduled for deferred commit while the abort failed to persist.
        assert_eq!(sel.pending_verify, None);
        assert!(!flash.erased_sector(TEST_SEC1_INDEX));
        assert_eq!(flash.entry_at(TEST_SEC1_OFFSET).state(), OtaImgState::New);
    }

    #[test]
    fn pending_verify_abort_then_new_alt_write_failure_still_boots_alt() {
        let mut flash = FaultFlash::<12>::new();
        flash.seed(
            &OtaSelectEntry::new(2, OtaImgState::PendingVerify),
            &OtaSelectEntry::new(1, OtaImgState::New),
        );
        flash.fail_erase_sector = Some(TEST_SEC1_INDEX);
        let sel = select_otadata(&mut flash, &test_layout(None)).expect("boot proceeds");
        assert_eq!(
            slots_of(&sel.candidates),
            [Some((0, true)), None, None, None]
        );
        assert_eq!(sel.write_error, None);
        assert_eq!(
            flash.entry_at(TEST_OTADATA_OFFSET).state(),
            OtaImgState::Aborted
        );
        // Alt sector is untouched until commit_pending_verify runs.
        assert!(!flash.erased_sector(TEST_SEC1_INDEX));
        let commit = sel.pending_verify.expect("deferred alt commit");
        assert_eq!(commit.slot_index, 0);
        assert_eq!(commit.sector_offset, TEST_SEC1_OFFSET);
        assert_eq!(
            commit_pending_verify(&mut flash, &commit),
            Err(OtaSelectError::WriteFailed(FlashError::EraseFailed))
        );
    }

    #[test]
    fn pending_verify_abort_then_new_alt_is_selected_as_pending_verify() {
        let mut flash = FaultFlash::<12>::new();
        flash.seed(
            &OtaSelectEntry::new(4, OtaImgState::PendingVerify),
            &OtaSelectEntry::new(3, OtaImgState::New),
        );
        let sel = select_otadata(&mut flash, &test_layout(None)).expect("select");
        assert_eq!(sel.write_error, None);
        assert_eq!(
            slots_of(&sel.candidates),
            [Some((0, true)), None, None, None]
        );
        // Active sector was aborted; alt sector remains New until committed.
        assert_eq!(
            flash.entry_at(TEST_OTADATA_OFFSET).state(),
            OtaImgState::Aborted
        );
        assert_eq!(flash.entry_at(TEST_SEC1_OFFSET).state(), OtaImgState::New);
        let commit = sel.pending_verify.expect("deferred alt commit");
        assert_eq!(commit.slot_index, 0);
        assert_eq!(commit.sector_offset, TEST_SEC1_OFFSET);
        commit_pending_verify(&mut flash, &commit).expect("commit alt PendingVerify");
        assert_eq!(
            flash.entry_at(TEST_SEC1_OFFSET).state(),
            OtaImgState::PendingVerify
        );
    }

    #[test]
    fn commit_pending_verify_rejects_invalid_descriptors_without_erasing() {
        let mut flash = CountingFlash::<12>::new();
        let valid_pv = OtaSelectEntry::new(1, OtaImgState::PendingVerify);
        let wrong_state = OtaSelectEntry::new(1, OtaImgState::New);
        let mut bad_crc = valid_pv;
        bad_crc.crc ^= 1;

        for bad in [
            PendingVerifyCommit {
                slot_index: 16,
                sector_offset: TEST_OTADATA_OFFSET,
                entry: valid_pv,
                original: wrong_state,
            },
            PendingVerifyCommit {
                slot_index: 0,
                sector_offset: TEST_OTADATA_OFFSET,
                entry: wrong_state,
                original: wrong_state,
            },
            PendingVerifyCommit {
                slot_index: 0,
                sector_offset: TEST_OTADATA_OFFSET,
                entry: bad_crc,
                original: wrong_state,
            },
            PendingVerifyCommit {
                slot_index: 0,
                sector_offset: 0x8000,
                entry: valid_pv,
                original: wrong_state,
            },
            PendingVerifyCommit {
                slot_index: 0,
                sector_offset: TEST_OTADATA_OFFSET + 0x100,
                entry: valid_pv,
                original: wrong_state,
            },
        ] {
            assert_eq!(
                commit_pending_verify(&mut flash, &bad),
                Err(OtaSelectError::InvalidOtaData)
            );
        }
        assert_eq!(flash.erases, 0);
    }

    #[test]
    fn pending_verify_abort_with_same_slot_new_alt_skips_deferred_commit() {
        let mut flash = FaultFlash::<12>::new();
        // Both seq=3 and seq=1 map to slot 0 ((seq-1)%2 == 0).
        flash.seed(
            &OtaSelectEntry::new(3, OtaImgState::PendingVerify),
            &OtaSelectEntry::new(1, OtaImgState::New),
        );
        let sel = select_otadata(&mut flash, &test_layout(None)).expect("fallback to slot 1");
        assert_eq!(sel.pending_verify, None);
        assert_eq!(sel.candidates[0].map(|c| c.slot_index), Some(1));
        assert_eq!(sel.candidates[1], None);
        assert!(!flash.erased_sector(TEST_SEC1_INDEX));
    }

    #[test]
    fn write_error_surfaces_when_rollback_leaves_no_candidate() {
        // Both records PendingVerify and no factory: every slot is excluded.
        // The abort write fails, so the caller must see that flash error,
        // not a generic InvalidOtaData.
        let mut flash = FaultFlash::<12>::new();
        flash.seed(
            &OtaSelectEntry::new(2, OtaImgState::PendingVerify),
            &OtaSelectEntry::new(1, OtaImgState::PendingVerify),
        );
        flash.fail_erase_sector = Some(TEST_SEC0_INDEX);
        assert!(matches!(
            select_otadata(&mut flash, &test_layout(None)),
            Err(OtaSelectError::WriteFailed(FlashError::EraseFailed))
        ));

        // Without a write failure the same state still reports InvalidOtaData.
        let mut flash = FaultFlash::<12>::new();
        flash.seed(
            &OtaSelectEntry::new(2, OtaImgState::PendingVerify),
            &OtaSelectEntry::new(1, OtaImgState::PendingVerify),
        );
        assert_eq!(
            select_otadata(&mut flash, &test_layout(None)),
            Err(OtaSelectError::InvalidOtaData)
        );
    }

    #[test]
    fn both_pending_verify_with_abort_failures_fall_back_to_factory() {
        // First abort fails: alt must not be erased, both slots excluded.
        let mut flash = FaultFlash::<12>::new();
        flash.seed(
            &OtaSelectEntry::new(2, OtaImgState::PendingVerify),
            &OtaSelectEntry::new(1, OtaImgState::PendingVerify),
        );
        flash.fail_erase_sector = Some(TEST_SEC0_INDEX);
        let sel = select_otadata(&mut flash, &test_layout(Some(FACTORY))).expect("factory");
        assert_eq!(
            slots_of(&sel.candidates),
            [Some((0, false)), None, None, None]
        );
        assert!(sel.write_error.is_some());
        assert!(!flash.erased_sector(TEST_SEC1_INDEX));

        // Alt abort fails: still factory only.
        let mut flash = FaultFlash::<12>::new();
        flash.seed(
            &OtaSelectEntry::new(2, OtaImgState::PendingVerify),
            &OtaSelectEntry::new(1, OtaImgState::PendingVerify),
        );
        flash.fail_write_sector = Some(TEST_SEC1_INDEX);
        let sel = select_otadata(&mut flash, &test_layout(Some(FACTORY))).expect("factory");
        assert_eq!(
            slots_of(&sel.candidates),
            [Some((0, false)), None, None, None]
        );
        assert_eq!(
            sel.write_error,
            Some(OtaSelectError::WriteFailed(FlashError::WriteFailed))
        );
        assert_eq!(
            flash.entry_at(TEST_OTADATA_OFFSET).state(),
            OtaImgState::Aborted
        );
    }

    #[test]
    fn unrecognized_ota_state_fails_closed_and_excludes_slot() {
        // Exact 0xFFFF_FFFF remains Undefined and bootable for ESP-IDF parity.
        let undef = OtaSelectEntry::new(1, OtaImgState::Undefined);
        assert_eq!(undef.state(), OtaImgState::Undefined);
        assert!(undef.is_bootable());

        // Bit-flipped Invalid (3 -> 7), Aborted (4 -> 5/6), or torn values fail
        // closed.
        for raw_state in [5u32, 6, 7, 0x00FF_FFFF, 0x8000_0000, 0xFFFF_FFFE] {
            let mut corrupt = OtaSelectEntry::new(2, OtaImgState::Valid);
            corrupt.ota_state = raw_state;
            assert_eq!(corrupt.state(), OtaImgState::Unknown);
            assert!(corrupt.is_valid());
            assert!(!corrupt.is_bootable());

            let mut flash = FaultFlash::<12>::new();
            // Corrupt seq=2 (slot 1), valid seq=1 (slot 0): slot 1 must be
            // excluded.
            flash.seed(&corrupt, &OtaSelectEntry::new(1, OtaImgState::Valid));
            let sel = select_otadata(&mut flash, &test_layout(Some(FACTORY))).expect("select");
            assert_eq!(
                slots_of(&sel.candidates),
                [Some((0, true)), Some((0, false)), None, None]
            );
            assert_eq!(flash.erase_count, 0);
        }

        // A newer bootable entry for the same slot still supersedes an older
        // Unknown copy.
        let mut older_corrupt = OtaSelectEntry::new(1, OtaImgState::Valid);
        older_corrupt.ota_state = 7;
        let newer_valid = OtaSelectEntry::new(3, OtaImgState::Valid);
        let mut flash = FaultFlash::<12>::new();
        flash.seed(&older_corrupt, &newer_valid);
        let sel = select_otadata(&mut flash, &test_layout(None)).expect("select");
        assert_eq!(
            slots_of(&sel.candidates),
            [Some((0, true)), Some((1, true)), None, None]
        );
    }

    fn multi_slot_layout(ota_count: u8, factory: Option<PartitionSpan>) -> PartitionLayout {
        let mut ota_slots = [None; 16];
        let mut i = 0usize;
        while i < ota_count as usize {
            ota_slots[i] = Some(PartitionSpan {
                offset: 0x20000 + (i as u32) * 0x40000,
                size: 0x40000,
            });
            i += 1;
        }
        PartitionLayout {
            otadata: Some(PartitionSpan {
                offset: TEST_OTADATA_OFFSET,
                size: 0x2000,
            }),
            factory,
            test: None,
            ota_slots,
            ota_count,
            ..PartitionLayout::empty()
        }
    }

    #[test]
    fn three_and_four_slot_fallback_walks_reverse_chronological_order() {
        // 3 slots: ota_0=v1, ota_1=v2, ota_2=v3 (active) -> [ota_2, ota_1,
        // ota_0, factory]
        let layout3 = multi_slot_layout(3, Some(FACTORY));
        let cands = build_ota_candidates(&layout3, 3, 0).expect("3-slot active=2");
        assert_eq!(
            slots_of(&cands),
            [
                Some((2, true)),
                Some((1, true)),
                Some((0, true)),
                Some((0, false)),
            ]
        );

        // 3 slots wraparound: active_slot = 0 (seq=4) -> [ota_0, ota_2, ota_1,
        // factory]
        let cands = build_ota_candidates(&layout3, 4, 0).expect("3-slot active=0");
        assert_eq!(
            slots_of(&cands),
            [
                Some((0, true)),
                Some((2, true)),
                Some((1, true)),
                Some((0, false)),
            ]
        );

        // 3 slots with previous slot (ota_0) excluded: active_slot = 1 ->
        // [ota_1, ota_2, factory]
        let cands = build_ota_candidates(&layout3, 2, 1u16 << 0).expect("3-slot excluded");
        assert_eq!(
            slots_of(&cands),
            [Some((1, true)), Some((2, true)), Some((0, false)), None]
        );

        // 4 slots without factory: active_slot = 1 (seq=6) -> [ota_1, ota_0,
        // ota_3, ota_2]
        let layout4 = multi_slot_layout(4, None);
        let cands = build_ota_candidates(&layout4, 6, 0).expect("4-slot active=1");
        assert_eq!(
            slots_of(&cands),
            [
                Some((1, true)),
                Some((0, true)),
                Some((3, true)),
                Some((2, true)),
            ]
        );
    }

    #[test]
    fn older_bootable_copy_superseded_by_newer_aborted_same_slot_is_not_mutated() {
        // seq=1 (PendingVerify, slot 0) superseded by seq=3 (Aborted, slot 0)
        for older_state in [OtaImgState::PendingVerify, OtaImgState::New] {
            for newer_state in [OtaImgState::Aborted, OtaImgState::Invalid] {
                let mut flash = FaultFlash::<12>::new();
                flash.seed(
                    &OtaSelectEntry::new(1, older_state),
                    &OtaSelectEntry::new(3, newer_state),
                );
                let sel =
                    select_otadata(&mut flash, &test_layout(Some(FACTORY))).expect("fallback");
                assert_eq!(
                    slots_of(&sel.candidates),
                    [Some((0, false)), Some((1, true)), None, None]
                );
                assert_eq!(sel.pending_verify, None);
                assert_eq!(sel.write_error, None);
                assert_eq!(flash.erase_count, 0);
                assert_eq!(flash.entry_at(TEST_OTADATA_OFFSET).state(), older_state);
            }
        }

        // Opposite: newer seq=3 (New, slot 0) supersedes older seq=1 (Aborted,
        // slot 0).
        let mut flash = FaultFlash::<12>::new();
        flash.seed(
            &OtaSelectEntry::new(3, OtaImgState::New),
            &OtaSelectEntry::new(1, OtaImgState::Aborted),
        );
        let sel = select_otadata(&mut flash, &test_layout(None)).expect("newer wins");
        assert_eq!(
            slots_of(&sel.candidates),
            [Some((0, true)), Some((1, true)), None, None]
        );
        let commit = sel.pending_verify.expect("new slot 0 armed");
        assert_eq!(commit.slot_index, 0);
    }

    #[test]
    fn zero_ota_slots_short_circuits_without_erasing_otadata() {
        let mut flash = FaultFlash::<12>::new();
        flash.seed(
            &OtaSelectEntry::new(2, OtaImgState::PendingVerify),
            &OtaSelectEntry::new(1, OtaImgState::New),
        );
        flash.fail_erase_sector = Some(TEST_SEC0_INDEX);

        let layout = PartitionLayout {
            otadata: Some(PartitionSpan {
                offset: TEST_OTADATA_OFFSET,
                size: 0x2000,
            }),
            factory: Some(FACTORY),
            test: None,
            ota_slots: [None; 16],
            ota_count: 0,
            ..PartitionLayout::empty()
        };

        let sel = select_otadata(&mut flash, &layout).expect("factory fallback");
        assert_eq!(
            slots_of(&sel.candidates),
            [Some((0, false)), None, None, None]
        );
        assert_eq!(sel.pending_verify, None);
        assert_eq!(sel.write_error, None);
        assert_eq!(flash.erase_count, 0);
        assert_eq!(
            flash.entry_at(TEST_OTADATA_OFFSET).state(),
            OtaImgState::PendingVerify
        );

        // Invalid otadata bounds with ota_count == 0 still fail cleanly without
        // erases.
        let mut bad_layout = layout;
        bad_layout.otadata = Some(PartitionSpan {
            offset: 0x1000,
            size: 0x2000,
        });
        assert_eq!(
            select_otadata(&mut flash, &bad_layout),
            Err(OtaSelectError::InvalidOtaData)
        );
        assert_eq!(flash.erase_count, 0);
    }

    #[test]
    fn same_slot_new_alt_not_armed_for_single_slot_or_tied_seq() {
        // Case 1: Single OTA slot + factory (seq=2 PendingVerify, seq=1 New ->
        // both slot 0).
        let mut flash = FaultFlash::<12>::new();
        flash.seed(
            &OtaSelectEntry::new(2, OtaImgState::PendingVerify),
            &OtaSelectEntry::new(1, OtaImgState::New),
        );
        let single_layout = multi_slot_layout(1, Some(FACTORY));
        let sel1 = select_otadata(&mut flash, &single_layout).expect("boot 1 factory");
        assert_eq!(sel1.pending_verify, None);
        assert_eq!(
            slots_of(&sel1.candidates),
            [Some((0, false)), None, None, None]
        );
        assert_eq!(
            flash.entry_at(TEST_OTADATA_OFFSET).state(),
            OtaImgState::Aborted
        );
        assert!(!flash.erased_sector(TEST_SEC1_INDEX));
        assert_eq!(flash.entry_at(TEST_SEC1_OFFSET).state(), OtaImgState::New);

        // Next boot: aborted seq=2 dominates older seq=1 New -> zero erases,
        // factory only.
        let erases_after_boot1 = flash.erase_count;
        let sel2 = select_otadata(&mut flash, &single_layout).expect("boot 2 factory");
        assert_eq!(sel2.pending_verify, None);
        assert_eq!(
            slots_of(&sel2.candidates),
            [Some((0, false)), None, None, None]
        );
        assert_eq!(flash.erase_count, erases_after_boot1);

        // Case 2: Tied ota_seq on 2-slot layout (seq=2 PendingVerify, seq=2 New
        // -> both slot 1).
        let mut flash = FaultFlash::<12>::new();
        flash.seed(
            &OtaSelectEntry::new(2, OtaImgState::PendingVerify),
            &OtaSelectEntry::new(2, OtaImgState::New),
        );
        let layout2 = test_layout(None);
        let sel1 = select_otadata(&mut flash, &layout2).expect("boot 1 slot 0");
        assert_eq!(sel1.pending_verify, None);
        assert_eq!(
            slots_of(&sel1.candidates),
            [Some((0, true)), None, None, None]
        );
        assert!(!flash.erased_sector(TEST_SEC1_INDEX));

        // Next boot: tied Aborted copy 0 prevents copy 1 New from being
        // selected or armed.
        let erases_after_boot1 = flash.erase_count;
        let sel2 = select_otadata(&mut flash, &layout2).expect("boot 2 slot 0");
        assert_eq!(sel2.pending_verify, None);
        assert_eq!(
            slots_of(&sel2.candidates),
            [Some((0, true)), None, None, None]
        );
        assert_eq!(flash.erase_count, erases_after_boot1);
    }

    #[test]
    fn active_valid_excludes_pending_verify_alt_and_arms_new_alt_fallback() {
        // Active slot 1 Valid, alternate slot 0 PendingVerify -> slot 0
        // excluded.
        let mut flash = FaultFlash::<12>::new();
        flash.seed(
            &OtaSelectEntry::new(2, OtaImgState::Valid),
            &OtaSelectEntry::new(1, OtaImgState::PendingVerify),
        );
        let sel = select_otadata(&mut flash, &test_layout(Some(FACTORY))).expect("select");
        assert_eq!(
            slots_of(&sel.candidates),
            [Some((1, true)), Some((0, false)), None, None]
        );
        assert_eq!(sel.pending_verify, None);
        assert_eq!(sel.fallback_pending_verify, None);

        // Active slot 1 Valid, alternate slot 0 New -> slot 0 armed via
        // fallback_pending_verify.
        let mut flash2 = FaultFlash::<12>::new();
        flash2.seed(
            &OtaSelectEntry::new(2, OtaImgState::Valid),
            &OtaSelectEntry::new(1, OtaImgState::New),
        );
        let sel2 = select_otadata(&mut flash2, &test_layout(Some(FACTORY))).expect("select");
        assert_eq!(
            slots_of(&sel2.candidates),
            [Some((1, true)), Some((0, true)), Some((0, false)), None]
        );
        assert_eq!(sel2.pending_verify, None);
        let fb = sel2
            .fallback_pending_verify
            .expect("alt New must be armed for fallback");
        assert_eq!(fb.slot_index, 0);
        assert_eq!(fb.sector_offset, TEST_SEC1_OFFSET);
        assert_eq!(
            sel2.pending_verify_for(&sel2.candidates[1].expect("alt cand")),
            Some(fb)
        );
        assert_eq!(
            sel2.pending_verify_for(&sel2.candidates[0].expect("active cand")),
            None
        );
    }

    #[test]
    fn otadata_respects_dynamic_flash_capacity() {
        // 2 MiB flash rejects otadata above 2 MiB.
        let mut flash_2m = MockFlash::<12>::with_capacity_bytes(2 * 1024 * 1024);
        let mut layout = test_layout(Some(FACTORY));
        layout.otadata = Some(PartitionSpan {
            offset: 0x20_0000,
            size: 0x2000,
        });
        assert_eq!(
            select_otadata(&mut flash_2m, &layout),
            Err(OtaSelectError::InvalidOtaData)
        );

        // 8 MiB flash accepts otadata offset above 4 MiB in
        // otadata_sector_offsets.
        assert_eq!(
            otadata_sector_offsets(
                PartitionSpan {
                    offset: 0x50_0000,
                    size: 0x2000,
                },
                8 * 1024 * 1024
            ),
            Ok((0x50_0000, 0x50_1000))
        );
    }

    /// Flash wrapper that simulates silent write corruption or a one-shot
    /// torn write leaving cleared `0`-bits before returning `WriteFailed`.
    struct TornFlash<const SLOTS: usize> {
        inner: MockFlash<SLOTS>,
        corrupt_write_sector: Option<u32>,
        tear_once_sector: Option<u32>,
        fail_write_sector: Option<u32>,
        ops: [(bool, u32); 8],
        op_count: usize,
    }

    impl<const SLOTS: usize> TornFlash<SLOTS> {
        const fn new() -> Self {
            Self {
                inner: MockFlash::new(),
                corrupt_write_sector: None,
                tear_once_sector: None,
                fail_write_sector: None,
                ops: [(false, u32::MAX); 8],
                op_count: 0,
            }
        }

        fn seed(&mut self, e0: &OtaSelectEntry, e1: &OtaSelectEntry) {
            self.inner
                .write_raw(TEST_OTADATA_OFFSET, &e0.to_bytes())
                .expect("seed e0");
            self.inner
                .write_raw(TEST_SEC1_OFFSET, &e1.to_bytes())
                .expect("seed e1");
        }

        fn entry_at(&mut self, offset: u32) -> OtaSelectEntry {
            let mut raw = [0u8; 32];
            self.inner.read(offset, &mut raw).expect("read entry");
            OtaSelectEntry::from_bytes(raw)
        }
    }

    impl<const SLOTS: usize> FlashIo for TornFlash<SLOTS> {
        fn capacity_bytes(&self) -> u32 {
            self.inner.capacity_bytes()
        }

        fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), FlashError> {
            self.inner.read(offset, buf)
        }

        fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
            let sec = offset / 0x1000;
            if self.op_count < self.ops.len() {
                self.ops[self.op_count] = (false, sec);
                self.op_count += 1;
            }
            if self.fail_write_sector == Some(sec) {
                return Err(FlashError::WriteFailed);
            }
            if self.tear_once_sector == Some(sec) {
                self.tear_once_sector = None;
                // Simulate torn NOR 0-bits in `ota_seq` and `seq_label`.
                let torn = [0x00u8; 8];
                self.inner.write(offset, &torn)?;
                return Err(FlashError::WriteFailed);
            }
            if self.corrupt_write_sector == Some(sec) {
                let mut bad = [0u8; 32];
                let len = data.len().min(32);
                bad[..len].copy_from_slice(&data[..len]);
                bad[4] ^= 0xFF;
                return self.inner.write(offset, &bad[..len]);
            }
            self.inner.write(offset, data)
        }

        fn erase_sector(&mut self, sector: u32) -> Result<(), FlashError> {
            if self.op_count < self.ops.len() {
                self.ops[self.op_count] = (true, sector);
                self.op_count += 1;
            }
            self.inner.erase_sector(sector)
        }
    }

    #[test]
    fn write_otadata_sector_verifies_readback_before_touching_alt() {
        let mut flash = TornFlash::<12>::new();
        flash.seed(
            &OtaSelectEntry::new(2, OtaImgState::PendingVerify),
            &OtaSelectEntry::new(1, OtaImgState::New),
        );
        flash.corrupt_write_sector = Some(TEST_SEC0_INDEX);
        let sel = select_otadata(&mut flash, &test_layout(None)).expect("boot proceeds");
        assert!(sel.write_error.is_some());
        assert_eq!(sel.pending_verify, None);
        assert_eq!(flash.entry_at(TEST_SEC1_OFFSET).state(), OtaImgState::New);
    }

    #[test]
    fn commit_pending_verify_erases_torn_bits_before_restoring_original() {
        let mut flash = TornFlash::<12>::new();
        let orig = OtaSelectEntry::new(1, OtaImgState::New);
        let pv = OtaSelectEntry::new(1, OtaImgState::PendingVerify);
        flash.seed(
            &orig,
            &OtaSelectEntry::new(u32::MAX, OtaImgState::Undefined),
        );
        flash.tear_once_sector = Some(TEST_SEC0_INDEX);
        let commit = PendingVerifyCommit {
            slot_index: 0,
            sector_offset: TEST_OTADATA_OFFSET,
            entry: pv,
            original: orig,
        };
        assert_eq!(
            commit_pending_verify(&mut flash, &commit),
            Err(OtaSelectError::WriteFailed(FlashError::WriteFailed))
        );
        assert_eq!(flash.entry_at(TEST_OTADATA_OFFSET), orig);
    }

    #[test]
    fn pending_verify_abort_with_blank_alt_stages_alt_before_erasing_active() {
        // Success path: writes verified Aborted into blank sector 1 before
        // erasing sector 0.
        let mut flash = TornFlash::<12>::new();
        let pv = OtaSelectEntry::new(2, OtaImgState::PendingVerify);
        flash.seed(&pv, &OtaSelectEntry::new(u32::MAX, OtaImgState::Undefined));
        let sel = select_otadata(&mut flash, &test_layout(None)).expect("fallback to slot 0");
        assert_eq!(sel.write_error, None);
        assert_eq!(sel.candidates[0].map(|c| c.slot_index), Some(0));
        assert_eq!(
            flash.entry_at(TEST_SEC1_OFFSET),
            OtaSelectEntry::new(2, OtaImgState::Aborted)
        );
        assert_eq!(flash.entry_at(TEST_OTADATA_OFFSET).ota_seq, u32::MAX);
        assert_eq!(flash.ops[0], (true, TEST_SEC1_INDEX));
        assert_eq!(flash.ops[1], (false, TEST_SEC1_INDEX));
        assert_eq!(flash.ops[2], (true, TEST_SEC0_INDEX));

        // Failure path: if writing alt fails, active PendingVerify stays intact.
        let mut flash2 = TornFlash::<12>::new();
        flash2.seed(&pv, &OtaSelectEntry::new(u32::MAX, OtaImgState::Undefined));
        flash2.fail_write_sector = Some(TEST_SEC1_INDEX);
        let sel2 = select_otadata(&mut flash2, &test_layout(None)).expect("fallback to slot 0");
        assert!(sel2.write_error.is_some());
        assert_eq!(flash2.entry_at(TEST_OTADATA_OFFSET), pv);
    }
}
