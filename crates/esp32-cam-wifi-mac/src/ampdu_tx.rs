//! 802.11n TX A-MPDU subframe aggregation, ADDBA initiator, and BlockAck retry engine.

/// A-MPDU delimiter signature byte (IEEE 802.11-2020 Clause 9.7.3).
pub const AMPDU_DELIMITER_SIGNATURE: u8 = 0x4E;

/// Maximum MPDU size supported in a TX BlockAck window slot (`1600 - 8` B for
/// the 4 B hardware A-MPDU delimiter and 4 B trailing FCS in `AmpduChainPool`).
pub const TX_BA_MAX_MPDU: usize = 1592;

/// Maximum A-MPDU burst payload length fitting in a single Classic ESP32
/// `lldesc_t` DMA descriptor (`MAX_DMA_BUF_LEN - 4` FCS = `4092 - 4 = 4088` B).
pub const AMPDU_MAX_DMA_PAYLOAD: usize = crate::dma_ring::MAX_DMA_BUF_LEN - 4;

/// Whether Classic ESP32 A-MPDU TX hardware submission is certified on silicon.
///
/// Remains `false` (default-off behind `ampdu_tx_enabled`) until these
/// hardware behaviors are confirmed on 172.22.1.55 / `libpp.a`:
/// 1. Per-subframe FCS vs single trailing FCS when `TX_HTSIG1_AGGREGATION`
///    (`1 << 27` in `TX_HTSIG1_REG`, `0x3FF7_4260`) is asserted.
/// 2. `TX_PLCP1_REG[11:0]` (`0x3FF7_4258`) verified to take `first_mpdu_len + 4`
///    (matching `TX_HTSIG2_REG[15:0]`) while `TX_HTSIG1_REG[23:8]` carries total
///    aggregate PSDU length on chained bursts.
/// 3. Single-descriptor `0xFFC` (4092 B) vs chained `SOSF_BIT` scatter-gather
///    acceptance by Classic ESP32 Wi-Fi TX DMA.
/// 4. Compressed `BlockAck` RX timing against `TX_PLCP0_WAIT_ACK`, `TX_DONE`,
///    and `TX_ERR` status latches.
/// 5. HT Capabilities IE advertisement in Association Request (`frames_80211.rs`)
///    so APs accept `ADDBA Request`.
///
/// Protocol correctness is verified on ESP32-WROVER (`hw_delim_u32` +
/// `SOSF_BIT` + `AGG=1` + `TX_PLCP0_WAIT_BA` + advancing `TX_BA_*` SSN/bitmap,
/// `20/20` ping). Kept `false` until multi-subframe tuning beats the
/// single-MPDU baseline (`995.1 kbps` vs `624.1 kbps` at 2 subframes).
pub const AMPDU_TX_HW_CERTIFIED: bool = false;

/// Opt-in 4-byte-aligned single-descriptor A-MPDU TX DMA slot (`4092` B buffer
/// = `4088` B payload + `4` B trailing FCS, matching `MAX_DMA_BUF_LEN = 0xFFC`).
///
/// Not embedded in [`crate::dma_ring::WifiDmaBuffers`] so default firmware DRAM
/// overhead stays `0` B until A-MPDU TX is enabled and silicon-certified.
/// Callers on Xtensa must place this slot in internal DMA-capable SRAM
/// (`0x3FFA_E000..=0x3FFF_FFFF`), because `TxBaSession` lives in PSRAM when
/// `WifiController` is PSRAM-backed and cannot be DMA-chained directly.
pub type AmpduTxSlot = crate::dma_ring::WifiTxSlot<{ crate::dma_ring::MAX_DMA_BUF_LEN }>;

/// Multi-subframe internal-SRAM A-MPDU TX DMA descriptor pool.
pub type AmpduChainPool<const N: usize = 8> = crate::dma_ring::AmpduChainPool<N>;

/// Errors returned by [`TxBaSession`] and A-MPDU aggregation helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AmpduTxError {
    SessionInactive,
    WindowFull,
    MpduTooLarge,
    BufferTooSmall,
    InvalidSequence,
}

/// Computes the IEEE 802.11-2020 Clause 9.7.3 CRC-8 over the first 2 delimiter bytes.
///
/// Uses generator polynomial `D^8 + D^2 + D + 1` (`0xE0` reflected, LSB-first),
/// initial value `0xFF`, and final one's complement (`^ 0xFF`).
#[must_use]
pub const fn ampdu_delimiter_crc8(header: [u8; 2]) -> u8 {
    let mut crc = 0xFFu8;
    let mut byte_idx = 0usize;
    while byte_idx < 2 {
        let mut b = header[byte_idx];
        let mut bit = 0u8;
        while bit < 8 {
            if ((crc ^ b) & 1) != 0 {
                crc = (crc >> 1) ^ 0xE0;
            } else {
                crc >>= 1;
            }
            b >>= 1;
            bit += 1;
        }
        byte_idx += 1;
    }
    crc ^ 0xFF
}

/// Computes the IEEE 802.11 32-bit FCS CRC-32 (`0xEDB8_8320` reflected polynomial).
#[must_use]
pub fn ieee80211_fcs_crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    crc ^ 0xFFFF_FFFF
}

/// Builds a 4-byte IEEE 802.11-2020 Clause 9.7.3 A-MPDU subframe delimiter,
/// returning `None` if `mpdu_len > 0x0FFF`.
#[must_use]
pub const fn try_build_ampdu_delimiter(mpdu_len: usize) -> Option<[u8; 4]> {
    if mpdu_len > 0x0FFF {
        return None;
    }
    let len_field = (mpdu_len as u16) << 4;
    let header = len_field.to_le_bytes();
    let crc = ampdu_delimiter_crc8(header);
    Some([header[0], header[1], crc, AMPDU_DELIMITER_SIGNATURE])
}

/// Builds a 4-byte IEEE 802.11-2020 Clause 9.7.3 A-MPDU subframe delimiter.
///
/// Format:
/// - Bytes `[0..2]`: EOF/Reserved `[3:0] = 0` | MPDU Length `[15:4]` (little-endian)
/// - Byte `2`: CRC-8 over bytes `[0..2]`
/// - Byte `3`: Delimiter signature `0x4E`
///
/// Lengths above the 12-bit ceiling (`0x0FFF`) saturate to `0x0FFF` rather than
/// silently truncating to a zero-length null delimiter.
#[must_use]
pub const fn build_ampdu_delimiter(mpdu_len: usize) -> [u8; 4] {
    let clamped = if mpdu_len > 0x0FFF { 0x0FFF } else { mpdu_len };
    let len_field = (clamped as u16) << 4;
    let header = len_field.to_le_bytes();
    let crc = ampdu_delimiter_crc8(header);
    [header[0], header[1], crc, AMPDU_DELIMITER_SIGNATURE]
}

/// Returns the 4-byte-aligned A-MPDU subframe length for an MPDU of `mpdu_len`
/// bytes, or `None` if `mpdu_len > 0x0FFF`.
#[must_use]
pub const fn ampdu_subframe_padded_len_checked(mpdu_len: usize) -> Option<usize> {
    if mpdu_len > 0x0FFF {
        return None;
    }
    match mpdu_len.checked_add(7) {
        Some(v) => Some(v & !3),
        None => None,
    }
}

/// Returns the 4-byte-aligned A-MPDU subframe length for an MPDU of `mpdu_len` bytes,
/// saturating `mpdu_len` to the 12-bit delimiter limit (`0x0FFF`) to prevent overflow.
#[must_use]
pub const fn ampdu_subframe_padded_len(mpdu_len: usize) -> usize {
    let clamped = if mpdu_len > 0x0FFF { 0x0FFF } else { mpdu_len };
    (4 + clamped + 3) & !3
}

/// Pending MPDU held in a [`TxBaSession`] slot for aggregation or selective retry.
#[derive(Clone, Copy, Debug)]
struct TxBaPendingFrame {
    occupied: bool,
    seq: u16,
    len: u16,
    data: [u8; TX_BA_MAX_MPDU],
}

impl TxBaPendingFrame {
    const fn empty() -> Self {
        Self {
            occupied: false,
            seq: 0,
            len: 0,
            data: [0u8; TX_BA_MAX_MPDU],
        }
    }
}

/// Per-TID 802.11n TX BlockAck session and selective retry window.
pub struct TxBaSession<const WIN: usize = 8> {
    active: bool,
    pending_addba: bool,
    tid: u8,
    dialog_token: u8,
    win_start: u16,
    next_seq: u16,
    win_size: u8,
    occupied_mask: u64,
    slots: [TxBaPendingFrame; WIN],
}

impl<const WIN: usize> Default for TxBaSession<WIN> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const WIN: usize> TxBaSession<WIN> {
    const ASSERT_VALID_WIN: () = assert!(
        WIN >= 1 && WIN <= 64 && (4096 % WIN == 0),
        "TxBaSession WIN must be a power of two in 1..=64"
    );

    /// Creates an inactive [`TxBaSession`].
    #[must_use]
    pub const fn new() -> Self {
        let () = Self::ASSERT_VALID_WIN;
        Self {
            active: false,
            pending_addba: false,
            tid: 0,
            dialog_token: 0,
            win_start: 0,
            next_seq: 0,
            win_size: WIN as u8,
            occupied_mask: 0,
            slots: [TxBaPendingFrame::empty(); WIN],
        }
    }

    /// Initializes a [`TxBaSession`] directly in-place without stack temporaries.
    ///
    /// # Safety
    /// `ptr` must be non-null, properly aligned, and point to writable memory for `Self`.
    pub unsafe fn init_in_place(ptr: *mut Self) {
        let () = Self::ASSERT_VALID_WIN;
        let _ = |s: &Self| {
            let Self {
                active: _,
                pending_addba: _,
                tid: _,
                dialog_token: _,
                win_start: _,
                next_seq: _,
                win_size: _,
                occupied_mask: _,
                slots: _,
            } = s;
        };
        // JUSTIFICATION: Direct in-place field writes avoid large stack copies
        // when initializing `TxBaSession` inside `StaMacCore` / `ApMacCore`.
        // SAFETY: Caller guarantees `ptr` is valid for writes of `Self`.
        unsafe {
            core::ptr::addr_of_mut!((*ptr).active).write(false);
            core::ptr::addr_of_mut!((*ptr).pending_addba).write(false);
            core::ptr::addr_of_mut!((*ptr).tid).write(0);
            core::ptr::addr_of_mut!((*ptr).dialog_token).write(0);
            core::ptr::addr_of_mut!((*ptr).win_start).write(0);
            core::ptr::addr_of_mut!((*ptr).next_seq).write(0);
            core::ptr::addr_of_mut!((*ptr).win_size).write(WIN as u8);
            core::ptr::addr_of_mut!((*ptr).occupied_mask).write(0u64);
            let slots_ptr = core::ptr::addr_of_mut!((*ptr).slots).cast::<TxBaPendingFrame>();
            let mut i = 0;
            while i < WIN {
                let slot_ptr = slots_ptr.add(i);
                core::ptr::addr_of_mut!((*slot_ptr).occupied).write(false);
                core::ptr::addr_of_mut!((*slot_ptr).seq).write(0);
                core::ptr::addr_of_mut!((*slot_ptr).len).write(0);
                core::ptr::write_bytes(
                    core::ptr::addr_of_mut!((*slot_ptr).data).cast::<u8>(),
                    0,
                    TX_BA_MAX_MPDU,
                );
                i += 1;
            }
        }
    }

    fn clear_slots_in_place(&mut self) {
        let mut rem = self.occupied_mask;
        if rem == 0 {
            return;
        }
        self.occupied_mask = 0;
        if WIN <= 8 {
            for slot in &mut self.slots {
                slot.occupied = false;
            }
            return;
        }
        for _ in 0..WIN {
            if rem == 0 {
                break;
            }
            let idx = rem.trailing_zeros() as usize;
            rem &= rem - 1;
            if let Some(slot) = self.slots.get_mut(idx) {
                slot.occupied = false;
            }
        }
    }

    /// Starts an `ADDBA Request` negotiation for `tid`.
    pub fn start_negotiation(&mut self, tid: u8, dialog_token: u8, start_seq: u16) {
        let () = Self::ASSERT_VALID_WIN;
        let start12 = start_seq & 0x0FFF;
        self.active = false;
        self.pending_addba = true;
        self.tid = tid & 0x0F;
        self.dialog_token = dialog_token;
        self.win_start = start12;
        self.next_seq = start12;
        self.win_size = WIN as u8;
        self.clear_slots_in_place();
    }

    /// Processes an incoming `ADDBA Response` for the pending negotiation.
    ///
    /// Returns `true` if the session transitioned to active (`status == 0`).
    pub fn on_addba_resp(&mut self, dialog_token: u8, status: u16, ba_param_set: u16) -> bool {
        let () = Self::ASSERT_VALID_WIN;
        if !self.pending_addba || dialog_token != self.dialog_token {
            return false;
        }
        self.pending_addba = false;
        if status != 0 {
            self.active = false;
            return false;
        }
        let resp_tid = ((ba_param_set >> 2) & 0x0F) as u8;
        if resp_tid != self.tid {
            self.active = false;
            return false;
        }
        let peer_win = ((ba_param_set >> 6) & 0x03FF).clamp(1, WIN as u16) as u8;
        self.win_size = peer_win;
        self.active = true;
        true
    }

    /// Activates the TX BA session directly with `tid`, `start_seq`, and `win_size`.
    pub fn activate(&mut self, tid: u8, start_seq: u16, win_size: u8) {
        let () = Self::ASSERT_VALID_WIN;
        let start12 = start_seq & 0x0FFF;
        self.active = true;
        self.pending_addba = false;
        self.tid = tid & 0x0F;
        self.win_start = start12;
        self.next_seq = start12;
        self.win_size = win_size.clamp(1, WIN as u8);
        self.clear_slots_in_place();
    }

    /// Tears down the TX BA session (e.g. on `DELBA` or disconnect).
    pub fn stop(&mut self) {
        self.active = false;
        self.pending_addba = false;
        self.next_seq = self.win_start;
        self.clear_slots_in_place();
    }

    /// Returns whether the TX BA session is active.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    /// Returns whether an `ADDBA Request` is awaiting response.
    #[must_use]
    pub const fn is_pending(&self) -> bool {
        self.pending_addba
    }

    /// Returns the TID associated with this TX BA session.
    #[must_use]
    pub const fn tid(&self) -> u8 {
        self.tid
    }

    /// Returns the dialog token of the active or pending `ADDBA Request`.
    #[must_use]
    pub const fn dialog_token(&self) -> u8 {
        self.dialog_token
    }

    /// Returns the current window start sequence number (`SSN`).
    #[must_use]
    pub const fn win_start(&self) -> u16 {
        self.win_start
    }

    /// Returns the negotiated window size.
    #[must_use]
    pub const fn win_size(&self) -> u8 {
        self.win_size
    }

    /// Queues an MPDU with 12-bit sequence number `seq` into the TX BA window.
    pub fn queue_frame(&mut self, seq: u16, mpdu: &[u8]) -> Result<(), AmpduTxError> {
        let () = Self::ASSERT_VALID_WIN;
        if !self.active {
            return Err(AmpduTxError::SessionInactive);
        }
        if mpdu.len() > TX_BA_MAX_MPDU || mpdu.len() < 2 {
            return Err(AmpduTxError::MpduTooLarge);
        }
        let seq12 = seq & 0x0FFF;
        let offset = (seq12.wrapping_sub(self.win_start)) & 0x0FFF;
        if offset >= u16::from(self.win_size) {
            return Err(AmpduTxError::WindowFull);
        }
        let slot_idx = (seq12 as usize) % WIN;
        let slot = &mut self.slots[slot_idx];
        if slot.occupied {
            return Err(AmpduTxError::WindowFull);
        }
        slot.occupied = true;
        self.occupied_mask |= 1u64 << slot_idx;
        slot.seq = seq12;
        slot.len = mpdu.len() as u16;
        slot.data[..mpdu.len()].copy_from_slice(mpdu);

        let end_seq = (seq12.wrapping_add(1)) & 0x0FFF;
        let new_span = end_seq.wrapping_sub(self.win_start) & 0x0FFF;
        let cur_span = self.next_seq.wrapping_sub(self.win_start) & 0x0FFF;
        if new_span > cur_span {
            self.next_seq = end_seq;
        }
        Ok(())
    }

    /// Writes an MPDU directly into the `TxBaSession` slot for 12-bit `seq`
    /// via `build`, avoiding intermediate staging buffers.
    ///
    /// Leaves the slot unoccupied and `next_seq` unchanged if `build` returns
    /// an error or produces a length outside `2..=TX_BA_MAX_MPDU`.
    #[inline]
    pub fn queue_frame_with<F>(&mut self, seq: u16, build: F) -> Result<usize, AmpduTxError>
    where
        F: FnOnce(&mut [u8; TX_BA_MAX_MPDU]) -> Result<usize, crate::frames_80211::FrameError>,
    {
        match self.queue_frame_with_ret(seq, build, |buf, cb| (cb(buf), ())) {
            Ok((res, ())) => res,
            Err((err, _)) => Err(err),
        }
    }

    /// Encodes `eth_frame` as an inline hardware-CCMP STA QoS Data MPDU directly
    /// into the `TxBaSession` slot for `ccmp.0` (`(seq, tid, key_id, pn)`).
    ///
    /// # Errors
    ///
    /// Returns [`AmpduTxError`] if the session is inactive, the window slot is
    /// full, or the Ethernet frame exceeds [`TX_BA_MAX_MPDU`] / fails header validation.
    #[inline]
    pub fn queue_hw_ccmp_eth_frame(
        &mut self,
        eth_frame: &[u8],
        addrs: ([u8; 6], [u8; 6]),
        ccmp: (u16, u8, u8, u64),
    ) -> Result<usize, AmpduTxError> {
        let pre = crate::frames_80211::HW_CCMP_ETH_PRE_OFFSET;
        let end = pre
            .checked_add(eth_frame.len())
            .ok_or(AmpduTxError::BufferTooSmall)?;
        self.queue_frame_with(ccmp.0, |mpdu| {
            let dst = mpdu
                .get_mut(pre..end)
                .ok_or(crate::frames_80211::FrameError::BufferTooSmall)?;
            dst.copy_from_slice(eth_frame);
            crate::frames_80211::finalize_hw_ccmp_qos_mpdu_inplace(
                mpdu,
                eth_frame.len(),
                crate::frames_80211::HwCcmpQosParams {
                    bssid: addrs.0,
                    sta_mac: addrs.1,
                    seq: ccmp.0,
                    tid: ccmp.1,
                    key_id: ccmp.2,
                    pn: ccmp.3,
                },
            )
        })
    }

    /// Variant of [`Self::queue_frame_with`] that passes `arg` into `build` and
    /// returns `R` linearly even when `build` fails validation, returning
    /// `Err((err, arg))` only when the slot itself is ineligible (inactive, out
    /// of window, or occupied).
    #[inline]
    pub(crate) fn queue_frame_with_ret<A, R, F>(
        &mut self,
        seq: u16,
        arg: A,
        build: F,
    ) -> Result<(Result<usize, AmpduTxError>, R), (AmpduTxError, A)>
    where
        F: FnOnce(
            &mut [u8; TX_BA_MAX_MPDU],
            A,
        ) -> (Result<usize, crate::frames_80211::FrameError>, R),
    {
        let () = Self::ASSERT_VALID_WIN;
        if !self.active {
            return Err((AmpduTxError::SessionInactive, arg));
        }
        let seq12 = seq & 0x0FFF;
        let offset = (seq12.wrapping_sub(self.win_start)) & 0x0FFF;
        if offset >= u16::from(self.win_size) {
            return Err((AmpduTxError::WindowFull, arg));
        }
        let slot_idx = (seq12 as usize) % WIN;
        let slot = &mut self.slots[slot_idx];
        if slot.occupied {
            return Err((AmpduTxError::WindowFull, arg));
        }
        let (res, ret) = build(&mut slot.data, arg);
        let len = match res {
            Ok(l) => l,
            Err(crate::frames_80211::FrameError::BufferTooSmall) => {
                return Ok((Err(AmpduTxError::BufferTooSmall), ret));
            }
            // AmpduTxError has no dedicated payload/frame-format variant (kept non-breaking
            // to preserve exhaustive matches); reserve BufferTooSmall for capacity errors.
            Err(
                crate::frames_80211::FrameError::InvalidPayload
                | crate::frames_80211::FrameError::MalformedHeader
                | crate::frames_80211::FrameError::InvalidCrcOrMic
                | crate::frames_80211::FrameError::UnsupportedSubtype
                | crate::frames_80211::FrameError::CryptoError
                | crate::frames_80211::FrameError::MissingKey
                | crate::frames_80211::FrameError::UnencryptedPayloadRejected
                | crate::frames_80211::FrameError::InvalidPacketNumber
                | crate::frames_80211::FrameError::KeyIdMismatch,
            ) => return Ok((Err(AmpduTxError::MpduTooLarge), ret)),
        };
        if !(2..=TX_BA_MAX_MPDU).contains(&len) {
            return Ok((Err(AmpduTxError::MpduTooLarge), ret));
        }
        slot.occupied = true;
        self.occupied_mask |= 1u64 << slot_idx;
        slot.seq = seq12;
        slot.len = len as u16;

        let end_seq = (seq12.wrapping_add(1)) & 0x0FFF;
        let new_span = end_seq.wrapping_sub(self.win_start) & 0x0FFF;
        let cur_span = self.next_seq.wrapping_sub(self.win_start) & 0x0FFF;
        if new_span > cur_span {
            self.next_seq = end_seq;
        }
        Ok((Ok(len), ret))
    }

    /// Assembles all currently queued MPDUs into an A-MPDU in `out`.
    ///
    /// Returns `(total_bytes, subframe_count)`.
    pub fn build_ampdu(&self, out: &mut [u8]) -> Result<(usize, usize), AmpduTxError> {
        let () = Self::ASSERT_VALID_WIN;
        if !self.active {
            return Err(AmpduTxError::SessionInactive);
        }
        let mut pos = 0usize;
        let mut count = 0usize;
        for step in 0..u16::from(self.win_size) {
            let seq = (self.win_start.wrapping_add(step)) & 0x0FFF;
            let slot_idx = (seq as usize) % WIN;
            let frame = &self.slots[slot_idx];
            if frame.occupied {
                if frame.seq != seq {
                    continue;
                }
                let mpdu_len = frame.len as usize;
                let subframe_len = ampdu_subframe_padded_len_checked(mpdu_len)
                    .ok_or(AmpduTxError::MpduTooLarge)?;
                if pos.saturating_add(subframe_len) > out.len() {
                    return Err(AmpduTxError::BufferTooSmall);
                }
                let delim =
                    try_build_ampdu_delimiter(mpdu_len).ok_or(AmpduTxError::MpduTooLarge)?;
                out[pos..pos + 4].copy_from_slice(&delim);
                out[pos + 4..pos + 4 + mpdu_len].copy_from_slice(&frame.data[..mpdu_len]);
                for pad in &mut out[pos + 4 + mpdu_len..pos + subframe_len] {
                    *pad = 0;
                }
                pos += subframe_len;
                count += 1;
            }
        }
        Ok((pos, count))
    }

    /// Assembles a contiguous prefix of queued MPDUs starting at `win_start`
    /// that fits inside `out`, returning `(total_bytes, subframe_count)`.
    ///
    /// Stops at the first subframe that would exceed `out.len()` so remaining
    /// MPDUs stay queued for the next burst without introducing sequence gaps.
    /// Returns [`AmpduTxError::BufferTooSmall`] if the first queued subframe
    /// does not fit in `out`.
    pub fn build_ampdu_fitting(&self, out: &mut [u8]) -> Result<(usize, usize), AmpduTxError> {
        self.build_ampdu_fitting_with_fcs(out, false)
    }

    /// Assembles a contiguous prefix of queued MPDUs starting at `win_start`
    /// that fits inside `out`, optionally appending a 4-byte little-endian
    /// software IEEE 802.11 FCS CRC-32 to each subframe.
    ///
    /// Returns `(total_bytes, subframe_count)`.
    pub fn build_ampdu_fitting_with_fcs(
        &self,
        out: &mut [u8],
        append_sw_fcs: bool,
    ) -> Result<(usize, usize), AmpduTxError> {
        let () = Self::ASSERT_VALID_WIN;
        if !self.active {
            return Err(AmpduTxError::SessionInactive);
        }
        let mut pos = 0usize;
        let mut count = 0usize;
        for step in 0..u16::from(self.win_size) {
            let seq = (self.win_start.wrapping_add(step)) & 0x0FFF;
            let slot_idx = (seq as usize) % WIN;
            let frame = &self.slots[slot_idx];
            if frame.occupied {
                if frame.seq != seq {
                    continue;
                }
                let mpdu_len = frame.len as usize;
                let mpdu_wire_len = if append_sw_fcs {
                    mpdu_len.checked_add(4).ok_or(AmpduTxError::MpduTooLarge)?
                } else {
                    mpdu_len
                };
                let subframe_len = ampdu_subframe_padded_len_checked(mpdu_wire_len)
                    .ok_or(AmpduTxError::MpduTooLarge)?;
                if pos.saturating_add(subframe_len) > out.len() {
                    if count == 0 {
                        return Err(AmpduTxError::BufferTooSmall);
                    }
                    break;
                }
                let delim =
                    try_build_ampdu_delimiter(mpdu_wire_len).ok_or(AmpduTxError::MpduTooLarge)?;
                out[pos..pos + 4].copy_from_slice(&delim);
                out[pos + 4..pos + 4 + mpdu_len].copy_from_slice(&frame.data[..mpdu_len]);
                if append_sw_fcs {
                    let fcs = ieee80211_fcs_crc32(&frame.data[..mpdu_len]).to_le_bytes();
                    out[pos + 4 + mpdu_len..pos + 4 + mpdu_wire_len].copy_from_slice(&fcs);
                }
                for pad in &mut out[pos + 4 + mpdu_wire_len..pos + subframe_len] {
                    *pad = 0;
                }
                pos += subframe_len;
                count += 1;
            }
        }
        Ok((pos, count))
    }

    /// Assembles a contiguous prefix of queued MPDUs into an idle
    /// [`AmpduTxSlot`], capped at [`AMPDU_MAX_DMA_PAYLOAD`] (`4088` B) to
    /// reserve 4 trailing bytes for hardware FCS within `MAX_DMA_BUF_LEN`.
    pub fn build_ampdu_into_slot(
        &self,
        slot: &mut AmpduTxSlot,
    ) -> Result<(usize, usize), AmpduTxError> {
        self.build_ampdu_into_slot_with_fcs(slot, false)
    }

    /// Assembles a contiguous prefix of queued MPDUs into an idle
    /// [`AmpduTxSlot`], optionally appending per-subframe software CRC-32 FCS.
    pub fn build_ampdu_into_slot_with_fcs(
        &self,
        slot: &mut AmpduTxSlot,
        append_sw_fcs: bool,
    ) -> Result<(usize, usize), AmpduTxError> {
        let buf = slot
            .buffer_mut_slice()
            .ok_or(AmpduTxError::BufferTooSmall)?;
        let cap = buf.len().min(AMPDU_MAX_DMA_PAYLOAD);
        self.build_ampdu_fitting_with_fcs(&mut buf[..cap], append_sw_fcs)
    }

    /// Aligns `win_start` and `next_seq` to `next_seq & 0x0FFF` when the
    /// window has no pending unacknowledged frames.
    pub fn sync_window_start(&mut self, next_seq: u16) {
        if self.pending_count() == 0 {
            let seq12 = next_seq & 0x0FFF;
            self.win_start = seq12;
            self.next_seq = seq12;
        }
    }

    /// Clears all pending occupied slots and advances `win_start` to `next_seq`.
    pub fn clear_pending_and_advance(&mut self) {
        self.clear_slots_in_place();
        self.win_start = self.next_seq;
    }

    /// Returns `true` if `seq` falls inside the active TX BA window and its
    /// target slot is currently unoccupied.
    #[must_use]
    pub fn has_space_for(&self, seq: u16) -> bool {
        let () = Self::ASSERT_VALID_WIN;
        if !self.active {
            return false;
        }
        let seq12 = seq & 0x0FFF;
        let offset = (seq12.wrapping_sub(self.win_start)) & 0x0FFF;
        if offset >= u16::from(self.win_size) {
            return false;
        }
        !self.slots[(seq12 as usize) % WIN].occupied
    }

    /// Returns a 64-bit bitmap of currently occupied (unacknowledged) frames
    /// relative to [`Self::win_start`].
    #[must_use]
    pub fn pending_bitmap(&self) -> u64 {
        let () = Self::ASSERT_VALID_WIN;
        if !self.active || self.occupied_mask == 0 {
            return 0;
        }
        let mut bitmap = 0u64;
        for step in 0..u16::from(self.win_size) {
            let seq = (self.win_start.wrapping_add(step)) & 0x0FFF;
            let slot_idx = (seq as usize) % WIN;
            if ((self.occupied_mask >> slot_idx) & 1) == 0 {
                continue;
            }
            let frame = &self.slots[slot_idx];
            if frame.occupied && frame.seq == seq {
                bitmap |= 1u64 << step;
            }
        }
        bitmap
    }

    /// Processes a received compressed `BlockAck` bitmap starting at `start_seq`.
    ///
    /// Out-of-window future `start_seq` values beyond `next_seq` and stale
    /// values whose 64-bit bitmap cannot overlap `[win_start, next_seq)` are
    /// ignored without mutating slots or `win_start`. For an in-window
    /// `start_seq`, frames behind `start_seq` or acknowledged in `bitmap` are
    /// retired, and unacknowledged frames covered by the 64-bit bitmap have
    /// their IEEE 802.11 `FC Retry` bit (`0x08` in byte 1) set for selective
    /// retransmission. For a delayed overlapping `start_seq` behind
    /// `win_start`, only explicit bitmap acknowledgements apply and `FC Retry`
    /// is left unchanged. Returns the number of newly acknowledged frames.
    pub fn process_block_ack(&mut self, start_seq: u16, bitmap: u64) -> usize {
        let () = Self::ASSERT_VALID_WIN;
        if !self.active {
            return 0;
        }
        let start12 = start_seq & 0x0FFF;
        let ssn_fwd = start12.wrapping_sub(self.win_start) & 0x0FFF;
        let cur_span = self.next_seq.wrapping_sub(self.win_start) & 0x0FFF;
        let ssn_in_active_window = ssn_fwd <= cur_span;
        // Reject future out-of-window SSNs (cur_span + 1..=2047) and stale SSNs
        // whose 64-bit bitmap cannot overlap [win_start, next_seq) (2048..=4032).
        if !ssn_in_active_window && ssn_fwd < (4096 - 63) {
            return 0;
        }
        let mut acked = 0usize;
        let mut cleared = 0u64;
        if WIN <= 8 {
            if self.occupied_mask != 0 {
                for (idx, frame) in self.slots.iter_mut().enumerate() {
                    if frame.occupied {
                        let diff = (frame.seq.wrapping_sub(start12)) & 0x0FFF;
                        let retired_by_ssn = ssn_in_active_window && diff >= 2048;
                        let acked_by_bitmap = diff < 64 && ((bitmap >> diff) & 1) != 0;
                        if retired_by_ssn || acked_by_bitmap {
                            frame.occupied = false;
                            cleared |= 1u64 << idx;
                            acked += 1;
                        } else if ssn_in_active_window && diff < 64 && frame.len >= 2 {
                            frame.data[1] |= 0x08;
                        }
                    }
                }
            }
        } else {
            let mut rem = self.occupied_mask;
            for _ in 0..WIN {
                if rem == 0 {
                    break;
                }
                let idx = rem.trailing_zeros() as usize;
                rem &= rem - 1;
                let Some(frame) = self.slots.get_mut(idx) else {
                    break;
                };
                if frame.occupied {
                    let diff = (frame.seq.wrapping_sub(start12)) & 0x0FFF;
                    let retired_by_ssn = ssn_in_active_window && diff >= 2048;
                    let acked_by_bitmap = diff < 64 && ((bitmap >> diff) & 1) != 0;
                    if retired_by_ssn || acked_by_bitmap {
                        frame.occupied = false;
                        cleared |= 1u64 << idx;
                        acked += 1;
                    } else if ssn_in_active_window && diff < 64 && frame.len >= 2 {
                        frame.data[1] |= 0x08;
                    }
                }
            }
        }
        self.occupied_mask &= !cleared;
        // Advance win_start across retired leading slots without touching PSRAM.
        while self.win_start != self.next_seq {
            let slot_idx = (self.win_start as usize) % WIN;
            if ((self.occupied_mask >> slot_idx) & 1) == 0 {
                self.win_start = (self.win_start + 1) & 0x0FFF;
            } else {
                break;
            }
        }
        acked
    }

    /// Sets the IEEE 802.11 `FC Retry` bit (`0x08` in byte 1) on all
    /// currently occupied unacknowledged subframes.
    pub fn mark_pending_retry(&mut self) {
        let () = Self::ASSERT_VALID_WIN;
        if !self.active || self.occupied_mask == 0 {
            return;
        }
        if WIN <= 8 {
            for frame in &mut self.slots {
                if frame.occupied && frame.len >= 2 {
                    frame.data[1] |= 0x08;
                }
            }
            return;
        }
        let mut rem = self.occupied_mask;
        for _ in 0..WIN {
            if rem == 0 {
                break;
            }
            let idx = rem.trailing_zeros() as usize;
            rem &= rem - 1;
            let Some(frame) = self.slots.get_mut(idx) else {
                break;
            };
            if frame.occupied && frame.len >= 2 {
                frame.data[1] |= 0x08;
            }
        }
    }

    /// Writes the 802.11 Duration/ID field (bytes 2 and 3) of all currently
    /// occupied unacknowledged subframes. The CCMP AAD does not contain it.
    pub fn set_pending_duration(&mut self, dur_us: u16) {
        let () = Self::ASSERT_VALID_WIN;
        if !self.active || self.occupied_mask == 0 {
            return;
        }
        let dur_bytes = dur_us.to_le_bytes();
        if WIN <= 8 {
            for frame in &mut self.slots {
                if frame.occupied && frame.len >= 4 {
                    frame.data[2..4].copy_from_slice(&dur_bytes);
                }
            }
            return;
        }
        let mut rem = self.occupied_mask;
        for _ in 0..WIN {
            if rem == 0 {
                break;
            }
            let idx = rem.trailing_zeros() as usize;
            rem &= rem - 1;
            let Some(frame) = self.slots.get_mut(idx) else {
                break;
            };
            if frame.occupied && frame.len >= 4 {
                frame.data[2..4].copy_from_slice(&dur_bytes);
            }
        }
    }

    /// Copies the first occupied MPDU in `[win_start, win_start + win_size)`
    /// whose 12-bit sequence number is at or after `min_seq` (modulo 4096)
    /// directly into `out`, returning `Some((seq, len))`.
    pub fn copy_frame_from_seq(&self, min_seq: u16, out: &mut [u8]) -> Option<(u16, usize)> {
        let () = Self::ASSERT_VALID_WIN;
        if !self.active || self.occupied_mask == 0 {
            return None;
        }
        let min12 = min_seq & 0x0FFF;
        for step in 0..u16::from(self.win_size) {
            let seq = (self.win_start.wrapping_add(step)) & 0x0FFF;
            let slot_idx = (seq as usize) % WIN;
            if ((self.occupied_mask >> slot_idx) & 1) == 0 {
                continue;
            }
            let frame = &self.slots[slot_idx];
            if !frame.occupied || frame.seq != seq {
                continue;
            }
            let delta = (seq.wrapping_sub(min12)) & 0x0FFF;
            if delta < 2048 {
                let len = frame.len as usize;
                if out.len() < len {
                    return None;
                }
                out[..len].copy_from_slice(&frame.data[..len]);
                return Some((frame.seq, len));
            }
        }
        None
    }

    /// Copies the `index`-th unacknowledged MPDU (with `FC Retry = 1`) into `out`.
    ///
    /// Returns `Some((seq, len))` if an unacknowledged frame exists at `index`.
    pub fn next_retry_frame(&self, index: usize, out: &mut [u8]) -> Option<(u16, usize)> {
        let () = Self::ASSERT_VALID_WIN;
        if !self.active || self.occupied_mask == 0 {
            return None;
        }
        let mut seen = 0usize;
        for step in 0..u16::from(self.win_size) {
            let seq = (self.win_start.wrapping_add(step)) & 0x0FFF;
            let slot_idx = (seq as usize) % WIN;
            if ((self.occupied_mask >> slot_idx) & 1) == 0 {
                continue;
            }
            let frame = &self.slots[slot_idx];
            if frame.occupied {
                if frame.seq != seq {
                    continue;
                }
                if seen == index {
                    let len = frame.len as usize;
                    if out.len() < len {
                        return None;
                    }
                    out[..len].copy_from_slice(&frame.data[..len]);
                    return Some((frame.seq, len));
                }
                seen += 1;
            }
        }
        None
    }

    /// Returns the number of unacknowledged frames remaining in the window.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        if !self.active {
            return 0;
        }
        self.occupied_mask.count_ones() as usize
    }

    /// Copies up to `M` occupied subframe slices starting at `win_start` into `out`.
    ///
    /// Returns the number of populated slices.
    #[must_use]
    pub fn pending_slices_into<'a, const M: usize>(&'a self, out: &mut [&'a [u8]; M]) -> usize {
        let () = Self::ASSERT_VALID_WIN;
        if !self.active {
            return 0;
        }
        let mut count = 0usize;
        for step in 0..u16::from(self.win_size) {
            if count >= M {
                break;
            }
            let seq = (self.win_start.wrapping_add(step)) & 0x0FFF;
            let frame = &self.slots[(seq as usize) % WIN];
            if frame.occupied && frame.seq == seq {
                out[count] = &frame.data[..frame.len as usize];
                count += 1;
            }
        }
        count
    }

    /// Returns slices for the first two occupied subframes starting at `win_start`.
    #[must_use]
    pub fn first_two_pending_slices(&self) -> Option<(&[u8], &[u8])> {
        let () = Self::ASSERT_VALID_WIN;
        if !self.active {
            return None;
        }
        let mut first: Option<&[u8]> = None;
        for step in 0..u16::from(self.win_size) {
            let seq = (self.win_start.wrapping_add(step)) & 0x0FFF;
            let frame = &self.slots[(seq as usize) % WIN];
            if frame.occupied && frame.seq == seq {
                let slice = &frame.data[..frame.len as usize];
                if let Some(m0) = first {
                    return Some((m0, slice));
                }
                first = Some(slice);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_queue_frame_with_matches_hw_ccmp_tid_and_preserves_slot_on_err() {
        let mut session = TxBaSession::<8>::new();
        session.activate(0, 10, 8);

        // Failing builder leaves slot unoccupied and next_seq unchanged.
        let err = session.queue_frame_with(10, |buf| {
            buf[0] = 0xAA;
            Err(crate::frames_80211::FrameError::InvalidPayload)
        });
        assert_eq!(err, Err(AmpduTxError::MpduTooLarge));
        assert_eq!(session.pending_count(), 0);
        assert!(session.has_space_for(10));
        assert_eq!(session.next_seq, 10);

        let cap_err = session.queue_frame_with_ret(10, 7u8, |buf, tag| {
            buf[0] = 0xBB;
            (Err(crate::frames_80211::FrameError::BufferTooSmall), tag)
        });
        assert_eq!(cap_err, Ok((Err(AmpduTxError::BufferTooSmall), 7u8)));
        assert_eq!(session.pending_count(), 0);
        assert!(session.has_space_for(10));
        assert_eq!(session.next_seq, 10);

        // Length outside 2..=TX_BA_MAX_MPDU also leaves the slot unoccupied.
        let too_short = session.queue_frame_with(10, |_| Ok(1));
        assert_eq!(too_short, Err(AmpduTxError::MpduTooLarge));
        assert_eq!(session.pending_count(), 0);
        assert_eq!(session.next_seq, 10);

        let bssid = [0x02, 0xEC, 0xDA, 0xB7, 0xC8, 0xB4];
        let sta_mac = [0x24, 0x6F, 0x28, 0x11, 0x22, 0x33];
        let mut eth = [0u8; 180];
        eth[0..6].copy_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        eth[6..12].copy_from_slice(&sta_mac);
        eth[12..14].copy_from_slice(&[0x08, 0x00]);
        for (i, b) in eth[14..].iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(3);
        }
        let pn = 0x0102_0304_0506u64;
        let pre = crate::frames_80211::HW_CCMP_ETH_PRE_OFFSET;
        assert_eq!(pre, 28);

        let queued_len = session
            .queue_frame_with(10, |mpdu| {
                mpdu[pre..pre + eth.len()].copy_from_slice(&eth);
                crate::frames_80211::finalize_hw_ccmp_qos_mpdu_inplace(
                    mpdu,
                    eth.len(),
                    crate::frames_80211::HwCcmpQosParams {
                        bssid,
                        sta_mac,
                        seq: 10,
                        tid: 0,
                        key_id: 0,
                        pn,
                    },
                )
            })
            .expect("queue_frame_with");

        let mut expected = [0u8; TX_BA_MAX_MPDU];
        let expected_len = crate::frames_80211::eth_to_80211_data_hw_ccmp_tid(
            &mut expected,
            &eth,
            &bssid,
            &sta_mac,
            10,
            0,
            0,
            pn,
        )
        .expect("eth_to_80211_data_hw_ccmp_tid");
        assert_eq!(queued_len, expected_len);
        let mut slices = [&[][..]; 2];
        assert_eq!(session.pending_slices_into(&mut slices), 1);
        assert_eq!(slices[0], &expected[..expected_len]);
    }

    fn make_qos_data_mpdu(seq: u16, payload_byte: u8) -> [u8; 32] {
        let mut mpdu = [0u8; 32];
        // Frame Control: Data (type 2), QoS Data (subtype 8) -> 0x88, flags 0x01 (ToDS)
        mpdu[0] = 0x88;
        mpdu[1] = 0x01;
        // Sequence Control: (seq << 4)
        mpdu[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
        mpdu[24..].fill(payload_byte);
        mpdu
    }

    #[test]
    fn test_ampdu_delimiter_crc8_and_signature() {
        let delim = build_ampdu_delimiter(32);
        assert_eq!(delim[3], 0x4E);
        let len_decoded = (u16::from_le_bytes([delim[0], delim[1]]) >> 4) & 0x0FFF;
        assert_eq!(len_decoded, 32);
        assert_eq!(delim[2], ampdu_delimiter_crc8([delim[0], delim[1]]));
        // Zero-length delimiter CRC-8 (IEEE 802.11-2020 Clause 9.7.3: init 0xFF, poly 0xE0, xorout 0xFF)
        let zero_delim = build_ampdu_delimiter(0);
        assert_eq!(zero_delim[0], 0);
        assert_eq!(zero_delim[1], 0);
        assert_ne!(zero_delim[2], 0);
        assert_eq!(zero_delim[3], 0x4E);
    }

    #[test]
    fn test_ampdu_subframe_4byte_padding() {
        let mut session = TxBaSession::<8>::new();
        session.activate(0, 10, 8);
        let mpdu = [0x88u8; 33];
        session.queue_frame(10, &mpdu).expect("queue");
        let mut out = [0xAAu8; 64];
        let (total_len, count) = session.build_ampdu(&mut out).expect("build");
        assert_eq!(count, 1);
        // 4 (delimiter) + 33 (mpdu) + 3 (pad) = 40
        assert_eq!(total_len, 40);
        assert_eq!(out[3], 0x4E);
        assert_eq!(&out[37..40], &[0, 0, 0]);
    }

    #[test]
    fn test_tx_ampdu_aggregation_and_partial_ba_selective_retry() {
        let mut session = TxBaSession::<8>::new();
        session.activate(0, 20, 8);

        for seq in 20u16..=23 {
            let mpdu = make_qos_data_mpdu(seq, seq as u8);
            session.queue_frame(seq, &mpdu).expect("queue seq");
        }
        assert_eq!(session.pending_count(), 4);

        let mut ampdu = [0u8; 512];
        let (total_len, count) = session.build_ampdu(&mut ampdu).expect("build ampdu");
        assert_eq!(count, 4);
        // Each subframe: 4-byte delimiter + 32-byte MPDU = 36 bytes (already 4-byte aligned)
        assert_eq!(total_len, 4 * 36);
        for i in 0..4 {
            let off = i * 36;
            assert_eq!(ampdu[off + 3], 0x4E);
            assert_eq!(
                ampdu[off + 2],
                ampdu_delimiter_crc8([ampdu[off], ampdu[off + 1]])
            );
        }

        // Compressed BlockAck bitmap for Seq 20, 21, 23 (bit 0, 1, 3 -> 0b1011)
        let acked = session.process_block_ack(20, 0b1011);
        assert_eq!(acked, 3);
        assert_eq!(session.pending_count(), 1);

        let mut retry_buf = [0u8; 64];
        let (retry_seq, retry_len) = session
            .next_retry_frame(0, &mut retry_buf)
            .expect("Seq 22 must remain for retry");
        assert_eq!(retry_seq, 22);
        assert_eq!(retry_len, 32);
        // FC Retry bit (bit 3 of FC byte 1 = 0x08) must be set.
        assert_ne!(retry_buf[1] & 0x08, 0);
        assert!(session.next_retry_frame(1, &mut retry_buf).is_none());
    }

    #[test]
    fn test_addba_negotiation_lifecycle() {
        let mut session = TxBaSession::<8>::new();
        session.start_negotiation(0, 0x15, 42);
        assert!(session.is_pending());
        assert!(!session.is_active());
        // Wrong dialog token is ignored.
        assert!(!session.on_addba_resp(0x14, 0, 0x0202));
        // Status 0 activates with peer window size.
        assert!(session.on_addba_resp(0x15, 0, (4 << 6) | 0x0002));
        assert!(session.is_active());
        assert_eq!(session.win_size(), 4);
        assert_eq!(session.win_start(), 42);
    }

    #[test]
    fn test_process_block_ack_does_not_advance_past_unqueued_slots() {
        let mut session = TxBaSession::<8>::new();
        session.activate(0, 100, 8);

        // BlockAck on an empty window must not advance win_start.
        assert_eq!(session.process_block_ack(100, 0xFF), 0);
        assert_eq!(session.win_start(), 100);

        // Partial burst of 2 frames in WIN=8: win_start must stop at 102, not 108.
        session
            .queue_frame(100, &make_qos_data_mpdu(100, 1))
            .expect("queue 100");
        session
            .queue_frame(101, &make_qos_data_mpdu(101, 2))
            .expect("queue 101");
        assert_eq!(session.process_block_ack(100, 0b11), 2);
        assert_eq!(session.win_start(), 102);

        // Subsequent frame at seq 102 must queue without WindowFull.
        session
            .queue_frame(102, &make_qos_data_mpdu(102, 3))
            .expect("queue 102 after partial burst");
        assert_eq!(session.pending_count(), 1);
    }

    #[test]
    fn test_process_block_ack_retires_frames_behind_start_seq_including_wrap() {
        let mut session = TxBaSession::<8>::new();
        session.activate(0, 4094, 8);

        for seq in [4094u16, 4095, 0, 1] {
            session
                .queue_frame(seq, &make_qos_data_mpdu(seq, seq as u8))
                .expect("queue wrapped seq");
        }
        // Peer SSN advanced to 0, bitmap acks seq 1 (bit 1) while seq 0 (bit 0) is missing.
        // Frames 4094 and 4095 are strictly behind start_seq=0 and must be retired.
        let acked = session.process_block_ack(0, 0b10);
        assert_eq!(acked, 3);
        assert_eq!(session.win_start(), 0);
        assert_eq!(session.pending_count(), 1);

        let mut retry_buf = [0u8; 64];
        let (retry_seq, _) = session
            .next_retry_frame(0, &mut retry_buf)
            .expect("seq 0 must remain for retry");
        assert_eq!(retry_seq, 0);
    }

    #[test]
    fn test_ampdu_delimiter_and_padded_len_bounds() {
        assert!(try_build_ampdu_delimiter(4095).is_some());
        assert!(try_build_ampdu_delimiter(4096).is_none());
        assert_eq!(ampdu_subframe_padded_len_checked(4096), None);
        assert_eq!(ampdu_subframe_padded_len(usize::MAX), 4100);
        // Saturating delimiter does not wrap 4096 to a 0-length null delimiter.
        let sat = build_ampdu_delimiter(4096);
        let decoded = (u16::from_le_bytes([sat[0], sat[1]]) >> 4) & 0x0FFF;
        assert_eq!(decoded, 0x0FFF);
    }

    #[test]
    fn test_ampdu_tx_slot_alignment_bounds_and_fitting_aggregation() {
        const {
            assert!(AMPDU_MAX_DMA_PAYLOAD == 4088);
            assert!(core::mem::align_of::<AmpduTxSlot>() == 4);
            assert!(!AMPDU_TX_HW_CERTIFIED);
        }

        let mut slot = AmpduTxSlot::new();
        assert_eq!(slot.desc_addr() & 0x3, 0);

        let mut session = TxBaSession::<8>::new();
        session.activate(0, 100, 8);
        // 4 x 1200 B MPDUs = 4 x 1204 = 4816 B > 4088 B -> only first 3 (3612 B) fit.
        let mpdu = [0x88u8; 1200];
        for seq in 100u16..104 {
            assert!(session.has_space_for(seq));
            session.queue_frame(seq, &mpdu).expect("queue 1200B");
        }
        assert_eq!(session.pending_bitmap(), 0b1111);

        let (burst_len, burst_cnt) = session
            .build_ampdu_into_slot(&mut slot)
            .expect("fit prefix into AmpduTxSlot");
        assert_eq!(burst_cnt, 3);
        assert_eq!(burst_len, 3 * 1204);
        assert!(burst_len <= AMPDU_MAX_DMA_PAYLOAD);

        // Verify 4-byte delimiter alignment and signature on each packed subframe.
        let buf = slot.try_buffer_slice().expect("sw owned slot");
        for i in 0..3 {
            let off = i * 1204;
            assert_eq!(buf[off + 3], AMPDU_DELIMITER_SIGNATURE);
            assert_eq!(buf[off + 2], ampdu_delimiter_crc8([buf[off], buf[off + 1]]));
        }

        // First frame alone larger than tiny output buffer must fail with BufferTooSmall.
        let mut tiny = [0u8; 64];
        assert_eq!(
            session.build_ampdu_fitting(&mut tiny),
            Err(AmpduTxError::BufferTooSmall)
        );

        // Retiring the first 3 frames advances win_start to 103 and leaves seq 103 pending.
        let acked = session.process_block_ack(100, 0b0111);
        assert_eq!(acked, 3);
        assert_eq!(session.win_start(), 103);
        assert_eq!(session.pending_bitmap(), 0b1);

        // DELBA/stop clears active flag and pending bitmap.
        session.stop();
        assert!(!session.is_active());
        assert_eq!(session.pending_bitmap(), 0);
        assert!(!session.has_space_for(103));
        assert_eq!(
            session.build_ampdu_into_slot(&mut slot),
            Err(AmpduTxError::SessionInactive)
        );
    }

    #[test]
    fn test_tx_ba_pending_slices_into_and_mark_pending_retry() {
        let mut session = TxBaSession::<8>::new();
        session.activate(0, 50, 8);
        for seq in 50u16..55 {
            let mpdu = make_qos_data_mpdu(seq, seq as u8);
            session.queue_frame(seq, &mpdu).expect("queue");
        }
        {
            let mut out: [&[u8]; 8] = [&[]; 8];
            let cnt = session.pending_slices_into(&mut out);
            assert_eq!(cnt, 5);
            for (i, slice) in out[..cnt].iter().enumerate() {
                assert_eq!(slice[1] & 0x08, 0);
                assert_eq!(slice[24], (50 + i) as u8);
            }
        }
        session.mark_pending_retry();
        let mut out2: [&[u8]; 8] = [&[]; 8];
        let cnt2 = session.pending_slices_into(&mut out2);
        assert_eq!(cnt2, 5);
        for slice in &out2[..cnt2] {
            assert_eq!(slice[1] & 0x08, 0x08);
        }
    }

    #[test]
    fn test_process_block_ack_ignores_out_of_window_and_spoofed_start_seq() {
        let mut session = TxBaSession::<8>::new();
        session.activate(0, 50, 8);
        for seq in 50u16..54 {
            session
                .queue_frame(seq, &make_qos_data_mpdu(seq, seq as u8))
                .expect("queue");
        }

        // Future out-of-window SSNs (just past next_seq=54 up to +2047) and
        // non-overlapping stale SSNs (+2048 up to 4096 - 64) must not retire
        // pending frames, advance win_start, or set FC Retry.
        for spoofed in [55u16, 150, 2000, 2097, 2098, 4082] {
            assert_eq!(
                session.process_block_ack(spoofed, 0),
                0,
                "spoofed start_seq={spoofed}"
            );
            assert_eq!(session.win_start(), 50);
            assert_eq!(session.pending_count(), 4);
            let mut out: [&[u8]; 8] = [&[]; 8];
            let cnt = session.pending_slices_into(&mut out);
            assert_eq!(cnt, 4);
            for slice in &out[..cnt] {
                assert_eq!(
                    slice[1] & 0x08,
                    0,
                    "unexpected retry on start_seq={spoofed}"
                );
            }
        }

        // Exact cumulative advance (start_seq == next_seq == 54) still retires all.
        assert_eq!(session.process_block_ack(54, 0), 4);
        assert_eq!(session.win_start(), 54);
        assert_eq!(session.pending_count(), 0);
    }

    #[test]
    fn test_process_block_ack_out_of_window_across_wraparound() {
        let mut session = TxBaSession::<8>::new();
        session.activate(0, 4094, 8);
        for seq in [4094u16, 4095, 0, 1] {
            session
                .queue_frame(seq, &make_qos_data_mpdu(seq, seq as u8))
                .expect("queue wrapped");
        }

        // Future past next_seq=2, half-ring ambiguity (4094 + 2048 = 2046), and
        // non-overlapping stale behind win_start (4094 - 64 = 4030) are ignored.
        for spoofed in [3u16, 1000, 2046, 4030] {
            assert_eq!(
                session.process_block_ack(spoofed, 0),
                0,
                "spoofed wrapped start_seq={spoofed}"
            );
            assert_eq!(session.win_start(), 4094);
            assert_eq!(session.pending_count(), 4);
        }

        // Delayed overlapping BA strictly behind win_start does not set FC Retry.
        assert_eq!(session.process_block_ack(4092, 0b0011), 0);
        assert_eq!(session.win_start(), 4094);
        let mut out: [&[u8]; 8] = [&[]; 8];
        let cnt = session.pending_slices_into(&mut out);
        assert_eq!(cnt, 4);
        for slice in &out[..cnt] {
            assert_eq!(slice[1] & 0x08, 0);
        }

        // Legitimate wrapped partial advance retires 4094, 4095, and 1; retries 0.
        assert_eq!(session.process_block_ack(0, 0b10), 3);
        assert_eq!(session.win_start(), 0);
        assert_eq!(session.pending_count(), 1);
        let mut buf = [0u8; 64];
        let (seq, _) = session.next_retry_frame(0, &mut buf).expect("seq 0");
        assert_eq!(seq, 0);
        assert_eq!(buf[1] & 0x08, 0x08);
    }

    #[test]
    fn test_process_block_ack_delayed_and_beyond_bitmap_leave_fc_retry_clear() {
        let mut session = TxBaSession::<8>::new();
        session.activate(0, 50, 8);
        for seq in 50u16..54 {
            session
                .queue_frame(seq, &make_qos_data_mpdu(seq, seq as u8))
                .expect("queue");
        }

        // Delayed BA covering earlier retired 48, 49 leaves 50..=53 untouched.
        assert_eq!(session.process_block_ack(48, 0b0011), 0);
        assert_eq!(session.win_start(), 50);
        assert_eq!(session.pending_count(), 4);
        {
            let mut out: [&[u8]; 8] = [&[]; 8];
            let cnt = session.pending_slices_into(&mut out);
            for slice in &out[..cnt] {
                assert_eq!(slice[1] & 0x08, 0);
            }
        }

        // Delayed overlapping BA acknowledging seq 50 (bit 2) retires 50 without
        // setting FC Retry on unacknowledged newer frames 51..=53.
        assert_eq!(session.process_block_ack(48, 0b0100), 1);
        assert_eq!(session.win_start(), 51);
        assert_eq!(session.pending_count(), 3);
        let mut out2: [&[u8]; 8] = [&[]; 8];
        let cnt2 = session.pending_slices_into(&mut out2);
        assert_eq!(cnt2, 3);
        for slice in &out2[..cnt2] {
            assert_eq!(slice[1] & 0x08, 0);
        }

        // Boundary overlap (win_start - 63) retires bit 63 without touching diff >= 64.
        let mut wide = TxBaSession::<64>::new();
        wide.activate(0, 63, 64);
        wide.queue_frame(63, &make_qos_data_mpdu(63, 63))
            .expect("queue 63");
        wide.queue_frame(64, &make_qos_data_mpdu(64, 64))
            .expect("queue 64");
        assert_eq!(wide.process_block_ack(0, 1u64 << 63), 1);
        assert_eq!(wide.win_start(), 64);
        assert_eq!(wide.pending_count(), 1);
        let mut buf = [0u8; 64];
        let (seq, _) = wide.next_retry_frame(0, &mut buf).expect("seq 64");
        assert_eq!(seq, 64);
        assert_eq!(buf[1] & 0x08, 0);
    }

    #[test]
    fn test_pending_count_guards_inactive_session() {
        let mut session = TxBaSession::<8>::new();
        session.slots[0].occupied = true;
        session.occupied_mask |= 1;
        assert!(!session.is_active());
        assert_eq!(session.pending_count(), 0);
    }

    #[test]
    fn test_copy_frame_from_seq_and_init_in_place_occupied_mask() {
        let mut raw = core::mem::MaybeUninit::<TxBaSession<8>>::uninit();
        // JUSTIFICATION: Verifies `init_in_place` initializes `occupied_mask`
        // and every field cleanly under Miri.
        // SAFETY: `raw.as_mut_ptr()` is aligned and writable for `TxBaSession<8>`.
        let session = unsafe {
            TxBaSession::<8>::init_in_place(raw.as_mut_ptr());
            raw.assume_init_mut()
        };
        assert_eq!(session.pending_count(), 0);
        session.activate(0, 4094, 8);
        for &seq in &[4094u16, 4095, 1, 2] {
            session
                .queue_frame(seq, &make_qos_data_mpdu(seq, (seq & 0xFF) as u8))
                .expect("queue");
        }
        assert_eq!(session.pending_count(), 4);
        session.mark_pending_retry();
        session.set_pending_duration(0x0123);

        let mut out = [0u8; 64];
        assert_eq!(
            session.copy_frame_from_seq(4094, &mut out),
            Some((4094, 32))
        );
        assert_eq!(out[1] & 0x08, 0x08);
        assert_eq!(&out[2..4], &0x0123u16.to_le_bytes());
        assert_eq!(session.copy_frame_from_seq(0, &mut out), Some((1, 32)));
        assert_eq!(session.copy_frame_from_seq(2, &mut out), Some((2, 32)));
        assert_eq!(session.copy_frame_from_seq(3, &mut out), None);
        let mut tiny = [0u8; 8];
        assert_eq!(session.copy_frame_from_seq(4094, &mut tiny), None);

        assert_eq!(session.process_block_ack(4094, 0b0001), 1);
        assert_eq!(session.pending_count(), 3);
        session.clear_pending_and_advance();
        assert_eq!(session.pending_count(), 0);
        assert_eq!(session.copy_frame_from_seq(0, &mut out), None);
    }
}
