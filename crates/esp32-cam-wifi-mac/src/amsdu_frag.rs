//! FragAttacks-safe A-MSDU deaggregation, 802.11 fragmentation/defragmentation,
//! retry duplicate cache, and Espressif Long Range (`WIFI_PROTOCOL_LR`) support.

use core::ops::BitAnd;
use core::ops::BitOr;
use core::ops::BitOrAssign;

/// Maximum reassembled MSDU payload length supported by [`FragReassembler`].
pub const MAX_REASSEMBLED_LEN: usize = 2048;

/// `libpp.a` Long Range (`WIFI_PROTOCOL_LR`) PHY rate codes (`0x18..=0x1F`).
pub const LR_PHY_RATE_CODES: [u8; 8] = [0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F];

/// Espressif OUI used in Vendor-Specific IEs (`18:FE:34`).
pub const ESPRESSIF_OUI: [u8; 3] = [0x18, 0xFE, 0x34];

/// Espressif LR Vendor IE type byte.
pub const ESPRESSIF_LR_IE_TYPE: u8 = 0x03;

/// LLC/SNAP header prefix (`AA:AA:03:00:00:00`) used to detect `CVE-2020-24588`.
const LLC_SNAP_PREFIX: [u8; 6] = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00];

/// Errors returned by A-MSDU deaggregation and Espressif LR IE helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmsduError {
    /// Subframe DA matched `AA:AA:03:00:00:00` (`CVE-2020-24588` FragAttacks).
    ForgedLlcSnapDa,
    /// Subframe length or padding is malformed.
    MalformedSubframe,
    /// Subframe payload does not begin with a valid LLC/SNAP header.
    InvalidLlcSnap,
    /// Provided output buffer is too small.
    BufferTooSmall,
}

/// Errors returned by 802.11 MPDU fragmentation and reassembly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FragError {
    /// Fragment number is out of order or missing preceding fragments.
    OutOfOrderFragment,
    /// CCMP Packet Number is not strictly `prev_pn + 1` (`CVE-2020-26139..26147`).
    NonConsecutivePn,
    /// CCMP Key ID changed across fragments (`CVE-2020-26147`).
    KeyIdMismatch,
    /// Protected and unprotected fragments were mixed in one MSDU (`CVE-2020-26142`).
    MixedProtection,
    /// Reassembled MSDU exceeds buffer capacity.
    BufferTooSmall,
    /// Fragmentation threshold is too small for header + payload.
    ThresholdTooSmall,
    /// Too many fragments (`> 16`).
    TooManyFragments,
    /// Malformed header or fragment.
    MalformedHeader,
}

/// IEEE 802.11 / Espressif protocol mode bitflags (`B | G | N | LR`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WifiProtocolMode(u8);

impl WifiProtocolMode {
    /// 802.11b.
    pub const B: Self = Self(1 << 0);
    /// 802.11g.
    pub const G: Self = Self(1 << 1);
    /// 802.11n.
    pub const N: Self = Self(1 << 2);
    /// Espressif Long Range (`WIFI_PROTOCOL_LR`).
    pub const LR: Self = Self(1 << 3);
    /// Standard 802.11b/g/n.
    pub const BGN: Self = Self(Self::B.0 | Self::G.0 | Self::N.0);
    /// All modes including LR.
    pub const ALL: Self = Self(Self::B.0 | Self::G.0 | Self::N.0 | Self::LR.0);

    /// Creates a [`WifiProtocolMode`] from raw bitflags, masking unknown bits.
    #[inline]
    #[must_use]
    pub const fn from_bits_truncate(bits: u8) -> Self {
        Self(bits & Self::ALL.0)
    }

    /// Returns the raw bitflags.
    #[inline]
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Returns `true` if all bits in `other` are set in `self`.
    #[inline]
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns `true` if `LR` is enabled.
    #[inline]
    #[must_use]
    pub const fn has_lr(self) -> bool {
        self.contains(Self::LR)
    }

    /// Returns `true` if `code` is a valid `libpp.a` LR PHY rate code (`0x18..=0x1F`).
    #[inline]
    #[must_use]
    pub const fn is_lr_phy_rate_code(code: u8) -> bool {
        matches!(code, 0x18..=0x1F)
    }
}

impl Default for WifiProtocolMode {
    fn default() -> Self {
        Self::BGN
    }
}

impl BitOr for WifiProtocolMode {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for WifiProtocolMode {
    #[inline]
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for WifiProtocolMode {
    type Output = Self;

    #[inline]
    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

/// Builds an Espressif LR Vendor-Specific IE (`Tag 221`) into `out`.
///
/// Format: `[0xDD, 0x05, 0x18, 0xFE, 0x34, 0x03, protocol_bits]`.
pub fn build_espressif_lr_ie(out: &mut [u8], mode: WifiProtocolMode) -> Result<usize, AmsduError> {
    if out.len() < 7 {
        return Err(AmsduError::BufferTooSmall);
    }
    out[0] = 221;
    out[1] = 5;
    out[2..5].copy_from_slice(&ESPRESSIF_OUI);
    out[5] = ESPRESSIF_LR_IE_TYPE;
    out[6] = mode.bits();
    Ok(7)
}

/// Parses an Espressif LR Vendor-Specific IE payload (after Tag 221 + Length).
#[must_use]
pub fn parse_espressif_lr_ie(ie_payload: &[u8]) -> Option<WifiProtocolMode> {
    if ie_payload.len() >= 5
        && ie_payload[0..3] == ESPRESSIF_OUI
        && ie_payload[3] == ESPRESSIF_LR_IE_TYPE
    {
        Some(WifiProtocolMode::from_bits_truncate(ie_payload[4]))
    } else {
        None
    }
}

/// Validates and deaggregates a decrypted 802.11 A-MSDU payload into Ethernet-II frames.
///
/// Enforces `CVE-2020-24588` by rejecting the entire A-MSDU before emitting any
/// frame if any subframe has `DA == AA:AA:03:00:00:00` or malformed framing.
pub fn deaggregate_amsdu<F>(amsdu_payload: &[u8], mut on_eth_frame: F) -> Result<usize, AmsduError>
where
    F: FnMut(&[u8]),
{
    if amsdu_payload.is_empty() {
        return Err(AmsduError::MalformedSubframe);
    }

    // Pass 1: validate all subframes atomically before emitting any Ethernet frame.
    let mut offset = 0usize;
    let mut count = 0usize;
    while offset < amsdu_payload.len() {
        if amsdu_payload.len() - offset < 14 {
            return Err(AmsduError::MalformedSubframe);
        }
        let da = &amsdu_payload[offset..offset + 6];
        if da == LLC_SNAP_PREFIX {
            return Err(AmsduError::ForgedLlcSnapDa);
        }
        let msdu_len = usize::from(u16::from_be_bytes([
            amsdu_payload[offset + 12],
            amsdu_payload[offset + 13],
        ]));
        if !(8..=1514).contains(&msdu_len) {
            return Err(AmsduError::MalformedSubframe);
        }
        let sub_end = offset
            .checked_add(14)
            .and_then(|v| v.checked_add(msdu_len))
            .ok_or(AmsduError::MalformedSubframe)?;
        if sub_end > amsdu_payload.len() {
            return Err(AmsduError::MalformedSubframe);
        }
        let msdu = &amsdu_payload[offset + 14..sub_end];
        if msdu[0..6] != LLC_SNAP_PREFIX {
            return Err(AmsduError::InvalidLlcSnap);
        }

        count += 1;
        if sub_end == amsdu_payload.len() {
            break;
        }
        let total_sub_len = 14 + msdu_len;
        let pad = (4 - (total_sub_len % 4)) % 4;
        let next_off = sub_end
            .checked_add(pad)
            .ok_or(AmsduError::MalformedSubframe)?;
        if next_off > amsdu_payload.len() {
            return Err(AmsduError::MalformedSubframe);
        }
        offset = next_off;
    }

    if count == 0 {
        return Err(AmsduError::MalformedSubframe);
    }

    // Pass 2: emit validated Ethernet-II frames.
    let mut eth_buf = [0u8; 1536];
    let mut offset = 0usize;
    while offset < amsdu_payload.len() {
        let da = &amsdu_payload[offset..offset + 6];
        let sa = &amsdu_payload[offset + 6..offset + 12];
        let msdu_len = usize::from(u16::from_be_bytes([
            amsdu_payload[offset + 12],
            amsdu_payload[offset + 13],
        ]));
        let sub_end = offset + 14 + msdu_len;
        let msdu = &amsdu_payload[offset + 14..sub_end];
        let payload_len = msdu_len - 8;
        let eth_len = 14 + payload_len;

        eth_buf[0..6].copy_from_slice(da);
        eth_buf[6..12].copy_from_slice(sa);
        eth_buf[12..14].copy_from_slice(&msdu[6..8]);
        eth_buf[14..eth_len].copy_from_slice(&msdu[8..]);
        on_eth_frame(&eth_buf[..eth_len]);

        if sub_end == amsdu_payload.len() {
            break;
        }
        let pad = (4 - ((14 + msdu_len) % 4)) % 4;
        offset = sub_end + pad;
    }

    Ok(count)
}

/// Fragments an 802.11 MPDU payload according to `mtu_frag_thresh`.
pub fn fragment_mpdu<F>(
    base_header: &[u8],
    payload: &[u8],
    mtu_frag_thresh: u16,
    mut on_frag: F,
) -> Result<usize, FragError>
where
    F: FnMut(&[u8]),
{
    let hdr_len = base_header.len();
    if !(24..=36).contains(&hdr_len) {
        return Err(FragError::MalformedHeader);
    }
    let thresh = usize::from(mtu_frag_thresh);
    if thresh <= hdr_len || thresh > 2346 {
        return Err(FragError::ThresholdTooSmall);
    }

    let max_chunk = thresh - hdr_len;
    let mut frag_buf = [0u8; 2346];

    if payload.len() <= max_chunk {
        let total = hdr_len + payload.len();
        frag_buf[..hdr_len].copy_from_slice(base_header);
        frag_buf[1] &= !0x04;
        frag_buf[22] &= 0xF0;
        frag_buf[hdr_len..total].copy_from_slice(payload);
        on_frag(&frag_buf[..total]);
        return Ok(1);
    }

    let chunk_size = if max_chunk >= 8 {
        max_chunk & !1
    } else {
        max_chunk
    };
    let frag_count = payload.len().div_ceil(chunk_size);
    if frag_count > 16 {
        return Err(FragError::TooManyFragments);
    }

    for frag_idx in 0..frag_count {
        let start = frag_idx * chunk_size;
        let end = (start + chunk_size).min(payload.len());
        let chunk = &payload[start..end];
        let total = hdr_len + chunk.len();
        let is_last = frag_idx + 1 == frag_count;

        frag_buf[..hdr_len].copy_from_slice(base_header);
        if is_last {
            frag_buf[1] &= !0x04;
        } else {
            frag_buf[1] |= 0x04;
        }
        frag_buf[22] = (frag_buf[22] & 0xF0) | ((frag_idx as u8) & 0x0F);
        frag_buf[hdr_len..total].copy_from_slice(chunk);
        on_frag(&frag_buf[..total]);
    }

    Ok(frag_count)
}

#[derive(Clone, Copy)]
struct FragSlot {
    active: bool,
    ta: [u8; 6],
    tid_or_nonqos: u8,
    seq: u16,
    expected_frag: u8,
    is_protected: bool,
    has_pn: bool,
    last_pn: u64,
    has_key_id: bool,
    key_id: u8,
    len: usize,
    buf: [u8; MAX_REASSEMBLED_LEN],
}

impl FragSlot {
    const fn empty() -> Self {
        Self {
            active: false,
            ta: [0u8; 6],
            tid_or_nonqos: 0,
            seq: 0,
            expected_frag: 0,
            is_protected: false,
            has_pn: false,
            last_pn: 0,
            has_key_id: false,
            key_id: 0,
            len: 0,
            buf: [0u8; MAX_REASSEMBLED_LEN],
        }
    }

    const fn last_pn(&self) -> Option<u64> {
        if self.has_pn {
            Some(self.last_pn)
        } else {
            None
        }
    }

    const fn key_id(&self) -> Option<u8> {
        if self.has_key_id {
            Some(self.key_id)
        } else {
            None
        }
    }

    fn set_pn(&mut self, pn: Option<u64>) {
        match pn {
            Some(v) => {
                self.has_pn = true;
                self.last_pn = v;
            }
            None => {
                self.has_pn = false;
                self.last_pn = 0;
            }
        }
    }

    fn set_key_id(&mut self, key_id: Option<u8>) {
        match key_id {
            Some(v) => {
                self.has_key_id = true;
                self.key_id = v;
            }
            None => {
                self.has_key_id = false;
                self.key_id = 0;
            }
        }
    }

    fn clear(&mut self) {
        self.active = false;
        self.len = 0;
        self.has_pn = false;
        self.last_pn = 0;
        self.has_key_id = false;
        self.key_id = 0;
    }
}

/// FragAttacks-safe 802.11 fragment reassembler (`CVE-2020-26139..26147`).
pub struct FragReassembler<const SLOTS: usize = 4> {
    slots: [FragSlot; SLOTS],
    next_evict: usize,
}

impl<const SLOTS: usize> Default for FragReassembler<SLOTS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const SLOTS: usize> FragReassembler<SLOTS> {
    /// Creates an empty fragment reassembler.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [FragSlot::empty(); SLOTS],
            next_evict: 0,
        }
    }

    /// Initializes a [`FragReassembler`] directly in `ptr` without placing a
    /// large temporary on the stack.
    ///
    /// # Safety
    /// `ptr` must be non-null, properly aligned, and valid for writes of `Self`.
    pub unsafe fn init_in_place(ptr: *mut Self) {
        // SAFETY: Caller guarantees `ptr` is valid for writes of `Self`. Every
        // field of `FragSlot` is initialized explicitly via typed pointer writes
        // and only the raw byte array `buf` is zeroed via `write_bytes`.
        unsafe {
            let slots_ptr = core::ptr::addr_of_mut!((*ptr).slots).cast::<FragSlot>();
            let mut i = 0;
            while i < SLOTS {
                let slot = slots_ptr.add(i);
                core::ptr::addr_of_mut!((*slot).active).write(false);
                core::ptr::addr_of_mut!((*slot).ta).write([0u8; 6]);
                core::ptr::addr_of_mut!((*slot).tid_or_nonqos).write(0);
                core::ptr::addr_of_mut!((*slot).seq).write(0);
                core::ptr::addr_of_mut!((*slot).expected_frag).write(0);
                core::ptr::addr_of_mut!((*slot).is_protected).write(false);
                core::ptr::addr_of_mut!((*slot).has_pn).write(false);
                core::ptr::addr_of_mut!((*slot).last_pn).write(0);
                core::ptr::addr_of_mut!((*slot).has_key_id).write(false);
                core::ptr::addr_of_mut!((*slot).key_id).write(0);
                core::ptr::addr_of_mut!((*slot).len).write(0);
                core::ptr::write_bytes(
                    core::ptr::addr_of_mut!((*slot).buf).cast::<u8>(),
                    0,
                    MAX_REASSEMBLED_LEN,
                );
                i += 1;
            }
            core::ptr::addr_of_mut!((*ptr).next_evict).write(0);
        }
    }

    /// Returns the number of currently active reassembly slots.
    #[must_use]
    pub fn active_slot_count(&self) -> usize {
        self.slots.iter().filter(|s| s.active).count()
    }

    /// Purges all active fragment slots (must be called on PTK/GTK rekey).
    pub fn on_rekey(&mut self) {
        for slot in &mut self.slots {
            slot.clear();
        }
    }

    /// Purges any active fragment slots belonging to `ta`.
    pub fn purge_peer(&mut self, ta: &[u8; 6]) {
        for slot in &mut self.slots {
            if slot.active && slot.ta == *ta {
                slot.clear();
            }
        }
    }

    fn find_slot(&self, ta: [u8; 6], tid_or_nonqos: u8, seq: u16) -> Option<usize> {
        self.slots.iter().position(|s| {
            s.active && s.ta == ta && s.tid_or_nonqos == tid_or_nonqos && s.seq == seq
        })
    }

    /// Inserts a fragment and returns `Ok(Some(total_len))` when reassembly completes.
    #[allow(clippy::too_many_arguments)]
    pub fn push_fragment(
        &mut self,
        ta: [u8; 6],
        tid_or_nonqos: u8,
        seq: u16,
        frag_num: u8,
        more_frag: bool,
        is_protected: bool,
        pn: Option<u64>,
        key_id: Option<u8>,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<Option<usize>, FragError> {
        if frag_num >= 16 {
            return Err(FragError::OutOfOrderFragment);
        }

        // Unfragmented MPDU fast path.
        if frag_num == 0 && !more_frag {
            if let Some(idx) = self.find_slot(ta, tid_or_nonqos, seq) {
                self.slots[idx].clear();
            }
            if out.len() < payload.len() {
                return Err(FragError::BufferTooSmall);
            }
            out[..payload.len()].copy_from_slice(payload);
            return Ok(Some(payload.len()));
        }

        if frag_num == 0 {
            if SLOTS == 0 {
                return Err(FragError::BufferTooSmall);
            }
            if payload.len() > MAX_REASSEMBLED_LEN {
                return Err(FragError::BufferTooSmall);
            }
            if is_protected && (pn.is_none() || key_id.is_none()) {
                return Err(FragError::MalformedHeader);
            }
            let slot_idx = if let Some(idx) = self.find_slot(ta, tid_or_nonqos, seq) {
                idx
            } else if let Some(idx) = self.slots.iter().position(|s| !s.active) {
                idx
            } else {
                let idx = self.next_evict % SLOTS;
                self.next_evict = (self.next_evict + 1) % SLOTS;
                idx
            };
            let slot = &mut self.slots[slot_idx];
            slot.active = true;
            slot.ta = ta;
            slot.tid_or_nonqos = tid_or_nonqos;
            slot.seq = seq;
            slot.expected_frag = 1;
            slot.is_protected = is_protected;
            slot.set_pn(pn);
            slot.set_key_id(key_id);
            slot.len = payload.len();
            slot.buf[..payload.len()].copy_from_slice(payload);
            return Ok(None);
        }

        let Some(slot_idx) = self.find_slot(ta, tid_or_nonqos, seq) else {
            return Err(FragError::OutOfOrderFragment);
        };
        let slot = &mut self.slots[slot_idx];

        if frag_num != slot.expected_frag {
            slot.clear();
            return Err(FragError::OutOfOrderFragment);
        }
        if is_protected != slot.is_protected {
            slot.clear();
            return Err(FragError::MixedProtection);
        }
        if is_protected {
            if key_id != slot.key_id() || key_id.is_none() {
                slot.clear();
                return Err(FragError::KeyIdMismatch);
            }
            match (slot.last_pn(), pn) {
                (Some(prev_pn), Some(cur_pn)) if prev_pn.checked_add(1) == Some(cur_pn) => {
                    slot.set_pn(Some(cur_pn));
                }
                _ => {
                    slot.clear();
                    return Err(FragError::NonConsecutivePn);
                }
            }
        }

        let new_len = match slot.len.checked_add(payload.len()) {
            Some(n) if n <= MAX_REASSEMBLED_LEN => n,
            _ => {
                slot.clear();
                return Err(FragError::BufferTooSmall);
            }
        };
        slot.buf[slot.len..new_len].copy_from_slice(payload);
        slot.len = new_len;

        if more_frag {
            if frag_num == 15 {
                slot.clear();
                return Err(FragError::TooManyFragments);
            }
            slot.expected_frag += 1;
            return Ok(None);
        }

        if out.len() < new_len {
            slot.clear();
            return Err(FragError::BufferTooSmall);
        }
        out[..new_len].copy_from_slice(&slot.buf[..new_len]);
        slot.clear();
        Ok(Some(new_len))
    }
}

#[derive(Clone, Copy)]
struct DupEntry {
    valid: bool,
    ta: [u8; 6],
    tid_or_nonqos: u8,
    seq_frag: u16,
}

impl DupEntry {
    const fn empty() -> Self {
        Self {
            valid: false,
            ta: [0u8; 6],
            tid_or_nonqos: 0,
            seq_frag: 0,
        }
    }
}

/// Per-`(TA, TID, Seq/Frag)` 802.11 retry duplicate cache.
pub struct DupCache<const ENTRIES: usize = 32> {
    entries: [DupEntry; ENTRIES],
    next_idx: usize,
}

impl<const ENTRIES: usize> Default for DupCache<ENTRIES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const ENTRIES: usize> DupCache<ENTRIES> {
    /// Creates an empty duplicate cache.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [DupEntry::empty(); ENTRIES],
            next_idx: 0,
        }
    }

    /// Clears all entries from the duplicate cache.
    pub fn clear(&mut self) {
        for entry in &mut self.entries {
            entry.valid = false;
        }
        self.next_idx = 0;
    }

    /// Removes all entries for transmitter `ta`.
    pub fn remove_peer(&mut self, ta: &[u8; 6]) {
        for entry in &mut self.entries {
            if entry.valid && entry.ta == *ta {
                entry.valid = false;
            }
        }
    }

    /// Checks whether a retried frame is a duplicate, inserting unseen tuples.
    ///
    /// Returns `true` if `is_retry` is `true` and `(ta, tid_or_nonqos, seq_frag)`
    /// was already seen (caller must drop the duplicate).
    pub fn check_and_insert(
        &mut self,
        ta: [u8; 6],
        tid_or_nonqos: u8,
        seq_frag: u16,
        is_retry: bool,
    ) -> bool {
        let seen = self.entries.iter().any(|e| {
            e.valid && e.ta == ta && e.tid_or_nonqos == tid_or_nonqos && e.seq_frag == seq_frag
        });
        if seen {
            return is_retry;
        }
        if ENTRIES > 0 {
            self.entries[self.next_idx] = DupEntry {
                valid: true,
                ta,
                tid_or_nonqos,
                seq_frag,
            };
            self.next_idx = (self.next_idx + 1) % ENTRIES;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_amsdu_subframe(
        da: [u8; 6],
        sa: [u8; 6],
        ethertype: [u8; 2],
        data: &[u8],
    ) -> [u8; 256] {
        let mut buf = [0u8; 256];
        let msdu_len = 8 + data.len();
        buf[0..6].copy_from_slice(&da);
        buf[6..12].copy_from_slice(&sa);
        buf[12..14].copy_from_slice(&(msdu_len as u16).to_be_bytes());
        buf[14..20].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]);
        buf[20..22].copy_from_slice(&ethertype);
        buf[22..22 + data.len()].copy_from_slice(data);
        buf
    }

    #[test]
    fn test_amsdu_deaggregation_valid_and_cve_2020_24588_forged_da() {
        let da1 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let sa1 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
        let p1 = b"hello1";
        let sub1_len = 14 + 8 + p1.len();
        let pad1 = (4 - (sub1_len % 4)) % 4;
        let sub1 = build_amsdu_subframe(da1, sa1, [0x08, 0x00], p1);

        let p2 = b"world22";
        let sub2_len = 14 + 8 + p2.len();
        let sub2 = build_amsdu_subframe(da1, sa1, [0x08, 0x06], p2);

        let mut amsdu = [0u8; 256];
        amsdu[..sub1_len].copy_from_slice(&sub1[..sub1_len]);
        let off2 = sub1_len + pad1;
        amsdu[off2..off2 + sub2_len].copy_from_slice(&sub2[..sub2_len]);
        let total = off2 + sub2_len;

        let mut count = 0usize;
        let res = deaggregate_amsdu(&amsdu[..total], |eth| {
            assert_eq!(&eth[0..6], &da1);
            assert_eq!(&eth[6..12], &sa1);
            count += 1;
        });
        assert_eq!(res, Ok(2));
        assert_eq!(count, 2);

        // CVE-2020-24588: DA == AA:AA:03:00:00:00 must be dropped completely.
        let forged_da = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00];
        let forged_sub = build_amsdu_subframe(forged_da, sa1, [0x08, 0x00], b"evil");
        let forged_len = 14 + 8 + 4;
        let mut forged_yielded = 0usize;
        let err = deaggregate_amsdu(&forged_sub[..forged_len], |_| {
            forged_yielded += 1;
        });
        assert_eq!(err, Err(AmsduError::ForgedLlcSnapDa));
        assert_eq!(forged_yielded, 0);
    }

    #[test]
    fn test_frag_init_in_place_pn_max_zero_slots_and_frag15_more_frag() {
        let ta = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let mut out = [0u8; 256];

        // init_in_place initializes all fields cleanly without Option zero-UB.
        let mut uninit = core::mem::MaybeUninit::<FragReassembler<2>>::uninit();
        // SAFETY: `uninit.as_mut_ptr()` is aligned and valid for writes of `FragReassembler<2>`.
        unsafe {
            FragReassembler::init_in_place(uninit.as_mut_ptr());
        }
        // SAFETY: `init_in_place` initialized all fields of `FragReassembler<2>`.
        let mut reasm = unsafe { uninit.assume_init() };
        assert_eq!(reasm.active_slot_count(), 0);

        // prev_pn == u64::MAX must reject wrapped PN 0 without overflow panic.
        assert_eq!(
            reasm.push_fragment(
                ta,
                0,
                1,
                0,
                true,
                true,
                Some(u64::MAX),
                Some(0),
                b"abcd",
                &mut out
            ),
            Ok(None)
        );
        assert_eq!(
            reasm.push_fragment(
                ta,
                0,
                1,
                1,
                false,
                true,
                Some(0),
                Some(0),
                b"efgh",
                &mut out
            ),
            Err(FragError::NonConsecutivePn)
        );
        assert_eq!(reasm.active_slot_count(), 0);

        // SLOTS == 0 must return BufferTooSmall instead of panicking with div-by-zero.
        let mut zero_slots = FragReassembler::<0>::new();
        assert_eq!(
            zero_slots.push_fragment(ta, 0, 2, 0, true, false, None, None, b"hi", &mut out),
            Err(FragError::BufferTooSmall)
        );

        // frag_num == 15 with more_frag == true must clear slot and return TooManyFragments.
        for f in 0u8..15 {
            assert_eq!(
                reasm.push_fragment(ta, 0, 3, f, true, false, None, None, b"x", &mut out),
                Ok(None)
            );
        }
        assert_eq!(
            reasm.push_fragment(ta, 0, 3, 15, true, false, None, None, b"x", &mut out),
            Err(FragError::TooManyFragments)
        );
        assert_eq!(reasm.active_slot_count(), 0);
    }

    #[test]
    fn test_frag_reassembler_valid_and_fragattacks_purges() {
        let ta = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60];
        let mut reasm = FragReassembler::<4>::new();
        let mut out = [0u8; 512];

        // Valid 3-fragment MPDU with strictly consecutive PN 5, 6, 7.
        assert_eq!(
            reasm.push_fragment(
                ta,
                0,
                42,
                0,
                true,
                true,
                Some(5),
                Some(0),
                b"aaaa",
                &mut out
            ),
            Ok(None)
        );
        assert_eq!(
            reasm.push_fragment(
                ta,
                0,
                42,
                1,
                true,
                true,
                Some(6),
                Some(0),
                b"bbbb",
                &mut out
            ),
            Ok(None)
        );
        let done = reasm.push_fragment(
            ta,
            0,
            42,
            2,
            false,
            true,
            Some(7),
            Some(0),
            b"cccc",
            &mut out,
        );
        assert_eq!(done, Ok(Some(12)));
        assert_eq!(&out[..12], b"aaaabbbbcccc");

        // Non-consecutive PN (5, 8) purges all fragments.
        assert_eq!(
            reasm.push_fragment(
                ta,
                0,
                43,
                0,
                true,
                true,
                Some(5),
                Some(0),
                b"1111",
                &mut out
            ),
            Ok(None)
        );
        assert_eq!(reasm.active_slot_count(), 1);
        assert_eq!(
            reasm.push_fragment(
                ta,
                0,
                43,
                1,
                false,
                true,
                Some(8),
                Some(0),
                b"2222",
                &mut out
            ),
            Err(FragError::NonConsecutivePn)
        );
        assert_eq!(reasm.active_slot_count(), 0);

        // Mixed Key IDs (0 -> 1) purges all fragments.
        assert_eq!(
            reasm.push_fragment(
                ta,
                0,
                44,
                0,
                true,
                true,
                Some(10),
                Some(0),
                b"xxxx",
                &mut out
            ),
            Ok(None)
        );
        assert_eq!(
            reasm.push_fragment(
                ta,
                0,
                44,
                1,
                false,
                true,
                Some(11),
                Some(1),
                b"yyyy",
                &mut out
            ),
            Err(FragError::KeyIdMismatch)
        );
        assert_eq!(reasm.active_slot_count(), 0);

        // Mid-reassembly key rotation purges all fragments.
        assert_eq!(
            reasm.push_fragment(
                ta,
                0,
                45,
                0,
                true,
                true,
                Some(20),
                Some(0),
                b"zzzz",
                &mut out
            ),
            Ok(None)
        );
        assert_eq!(reasm.active_slot_count(), 1);
        reasm.on_rekey();
        assert_eq!(reasm.active_slot_count(), 0);
        assert!(reasm
            .push_fragment(
                ta,
                0,
                45,
                1,
                false,
                true,
                Some(21),
                Some(0),
                b"wwww",
                &mut out
            )
            .is_err());
    }

    #[test]
    fn test_dup_cache_drops_retried_eapol_m1() {
        let mut cache = DupCache::<32>::new();
        let ap_ta = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01];
        let seq_frag = 100u16 << 4;

        // First EAPOL M1 (FC Retry = 0) is accepted.
        assert!(!cache.check_and_insert(ap_ta, 0xFF, seq_frag, false));
        // Duplicate retried EAPOL M1 (FC Retry = 1, same seq) is dropped.
        assert!(cache.check_and_insert(ap_ta, 0xFF, seq_frag, true));
        // Next sequence number (FC Retry = 0) is accepted.
        assert!(!cache.check_and_insert(ap_ta, 0xFF, 101u16 << 4, false));
    }

    #[test]
    fn test_fragment_mpdu_and_reassemble_roundtrip() {
        let mut hdr = [0u8; 24];
        hdr[0] = 0x08;
        hdr[1] = 0x02;
        hdr[22] = 0x50; // seq = 5

        let payload = [0x42u8; 100];
        let mut reasm = FragReassembler::<4>::new();
        let mut out = [0u8; 256];
        let mut frags = 0usize;
        let mut reassembled_len = None;

        let count = fragment_mpdu(&hdr, &payload, 64, |frag| {
            let more = (frag[1] & 0x04) != 0;
            let frag_num = frag[22] & 0x0F;
            let seq = u16::from_le_bytes([frag[22], frag[23]]) >> 4;
            frags += 1;
            reassembled_len = reasm
                .push_fragment(
                    [1; 6],
                    0xFF,
                    seq,
                    frag_num,
                    more,
                    false,
                    None,
                    None,
                    &frag[24..],
                    &mut out,
                )
                .expect("reassembly");
        })
        .expect("fragment_mpdu");

        assert_eq!(count, 3);
        assert_eq!(frags, 3);
        assert_eq!(reassembled_len, Some(100));
        assert_eq!(&out[..100], &payload);
    }

    #[test]
    fn test_wifi_protocol_mode_and_lr_ie() {
        let mode = WifiProtocolMode::B | WifiProtocolMode::LR;
        assert!(mode.contains(WifiProtocolMode::B));
        assert!(mode.has_lr());
        assert!(!mode.contains(WifiProtocolMode::N));
        assert!(WifiProtocolMode::is_lr_phy_rate_code(0x18));
        assert!(WifiProtocolMode::is_lr_phy_rate_code(0x1F));
        assert!(!WifiProtocolMode::is_lr_phy_rate_code(0x17));

        let mut ie = [0u8; 16];
        let len = build_espressif_lr_ie(&mut ie, mode).expect("build LR IE");
        assert_eq!(len, 7);
        assert_eq!(parse_espressif_lr_ie(&ie[2..len]), Some(mode));
    }
}
