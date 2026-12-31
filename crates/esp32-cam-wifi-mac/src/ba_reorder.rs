//! 802.11n BlockAck RX reorder buffer and 64-PN sliding CCMP replay window.

/// Maximum Ethernet frame length buffered in an RX BlockAck reorder slot.
pub const BA_MAX_ETH_FRAME: usize = 1536;

/// Default maximum age (in milliseconds) before a stalled BA gap is flushed.
pub const BA_STALL_TIMEOUT_MS: u64 = 100;

/// Sliding 64-PN CCMP replay detection window for QoS / BlockAck RX.
///
/// Tracks the highest accepted 48-bit packet number (`max_pn`) and a 64-bit
/// bitmap of recently accepted PNs `[max_pn - 63 ..= max_pn]` where bit `0`
/// corresponds to `max_pn`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CcmpReplayWindow64 {
    max_pn: u64,
    bitmap: u64,
}

impl Default for CcmpReplayWindow64 {
    fn default() -> Self {
        Self::new()
    }
}

impl CcmpReplayWindow64 {
    /// Creates an empty replay window (no PNs accepted yet).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_pn: 0,
            bitmap: 0,
        }
    }

    /// Resets the replay window (for example, on key install or disconnect).
    pub fn reset(&mut self) {
        self.max_pn = 0;
        self.bitmap = 0;
    }

    /// Returns the highest accepted packet number, or `0` if none accepted.
    #[must_use]
    pub const fn max_pn(&self) -> u64 {
        self.max_pn
    }

    /// Checks whether `pn` is acceptable (not a replay and not older than
    /// `max_pn - 63`), and if so records it in the sliding window.
    pub fn check_and_accept(&mut self, pn: u64) -> bool {
        if pn == 0 {
            return false;
        }
        if self.bitmap == 0 && self.max_pn == 0 {
            self.max_pn = pn;
            self.bitmap = 1;
            return true;
        }
        if pn > self.max_pn {
            let shift = pn - self.max_pn;
            if shift >= 64 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.max_pn = pn;
            return true;
        }
        let diff = self.max_pn - pn;
        if diff >= 64 {
            return false;
        }
        let mask = 1u64 << diff;
        if (self.bitmap & mask) != 0 {
            return false;
        }
        self.bitmap |= mask;
        true
    }
}

/// Decapsulated Ethernet frame held in an [`RxBaSession`] reorder slot.
#[derive(Clone, Copy, Debug)]
pub struct BaBufferedFrame {
    pub seq: u16,
    pub len: u16,
    pub rx_ms: u64,
    pub data: [u8; BA_MAX_ETH_FRAME],
}

impl BaBufferedFrame {
    const ZEROED: Self = Self {
        seq: 0,
        len: 0,
        rx_ms: 0,
        data: [0u8; BA_MAX_ETH_FRAME],
    };

    #[inline]
    fn write_in_place(&mut self, seq: u16, rx_ms: u64, eth_frame: &[u8]) {
        self.seq = seq;
        self.len = eth_frame.len() as u16;
        self.rx_ms = rx_ms;
        self.data[..eth_frame.len()].copy_from_slice(eth_frame);
    }
}

/// Outcome of inserting an in-order or out-of-order frame into [`RxBaSession`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BaInsertResult {
    /// Frame is `win_start` (or session is inactive): deliver immediately.
    DeliverNow,
    /// Frame was buffered in the reorder window; caller must not deliver yet.
    Buffered,
    /// Frame was a duplicate or behind `win_start`; caller should drop it.
    DropDuplicate,
}

/// Per-TID 802.11n BlockAck RX reorder buffer.
pub struct RxBaSession<const WIN: usize = 8> {
    active: bool,
    tid: u8,
    win_start: u16,
    win_size: u8,
    flush_until: Option<u16>,
    slots_mask: u64,
    pending_beyond_mask: u64,
    pending_beyond: [BaBufferedFrame; WIN],
    slots: [BaBufferedFrame; WIN],
}

impl<const WIN: usize> Default for RxBaSession<WIN> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const WIN: usize> RxBaSession<WIN> {
    const ASSERT_VALID_WIN: () =
        assert!(WIN >= 1 && WIN <= 64, "RxBaSession WIN must be in 1..=64");

    const FULL_MASK: u64 = if WIN >= 64 {
        u64::MAX
    } else {
        (1u64 << WIN) - 1
    };

    /// Creates an inactive [`RxBaSession`].
    #[must_use]
    pub const fn new() -> Self {
        let () = Self::ASSERT_VALID_WIN;
        Self {
            active: false,
            tid: 0,
            win_start: 0,
            win_size: WIN as u8,
            flush_until: None,
            slots_mask: 0,
            pending_beyond_mask: 0,
            pending_beyond: [BaBufferedFrame::ZEROED; WIN],
            slots: [BaBufferedFrame::ZEROED; WIN],
        }
    }

    /// Returns `true` if a BlockAck RX session is currently active.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    /// Returns `true` if any out-of-order frames are buffered or a BAR/window
    /// flush is pending in this session.
    #[must_use]
    pub const fn has_buffered(&self) -> bool {
        self.slots_mask != 0 || self.pending_beyond_mask != 0 || self.flush_until.is_some()
    }

    /// Returns the negotiated TID.
    #[must_use]
    pub const fn tid(&self) -> u8 {
        self.tid
    }

    /// Returns the current window start sequence number (`0..4096`).
    #[must_use]
    pub const fn win_start(&self) -> u16 {
        self.win_start
    }

    /// Returns the negotiated window size.
    #[must_use]
    pub const fn win_size(&self) -> u8 {
        self.win_size
    }

    /// Starts or resets an RX BlockAck session from an `ADDBA Request`.
    pub fn start(&mut self, tid: u8, ssn: u16, win_size: u8) {
        let () = Self::ASSERT_VALID_WIN;
        self.clear_slots();
        self.active = true;
        self.tid = tid & 0x0F;
        self.win_start = ssn & 0x0FFF;
        let clamped = if win_size == 0 {
            WIN
        } else {
            usize::from(win_size).min(WIN)
        };
        self.win_size = clamped as u8;
        self.flush_until = None;
    }

    /// Tears down the RX BlockAck session (e.g. on `DELBA` or disconnect),
    /// scheduling any buffered frames to flush in sequence order.
    pub fn stop(&mut self) {
        if !self.active {
            return;
        }
        self.schedule_flush_all();
        self.active = false;
    }

    /// Immediately resets the session and discards all buffered frames.
    pub fn reset(&mut self) {
        let () = Self::ASSERT_VALID_WIN;
        self.clear_slots();
        self.active = false;
        self.tid = 0;
        self.win_start = 0;
        self.win_size = WIN as u8;
        self.flush_until = None;
    }

    #[inline]
    fn clear_slots(&mut self) {
        self.slots_mask = 0;
        self.pending_beyond_mask = 0;
    }

    #[inline]
    fn has_slot(&self, idx: usize) -> bool {
        (self.slots_mask & (1u64 << idx)) != 0
    }

    #[inline]
    fn has_pending_seq(&self, seq: u16) -> bool {
        let mut rem = self.pending_beyond_mask;
        while rem != 0 {
            let idx = rem.trailing_zeros() as usize;
            rem &= rem - 1;
            if self.pending_beyond[idx].seq == seq {
                return true;
            }
        }
        false
    }

    #[inline]
    fn has_pending_for_slot(&self, slot_idx: usize) -> bool {
        let mut rem = self.pending_beyond_mask;
        while rem != 0 {
            let idx = rem.trailing_zeros() as usize;
            rem &= rem - 1;
            if usize::from(self.pending_beyond[idx].seq) % WIN == slot_idx {
                return true;
            }
        }
        false
    }

    fn advance_flush_until(&mut self, target: u16) {
        let target = target & 0x0FFF;
        let target_diff = target.wrapping_sub(self.win_start) & 0x0FFF;
        if target_diff == 0 || target_diff >= 2048 {
            return;
        }
        let replace = match self.flush_until {
            None => true,
            Some(existing) => {
                let existing_diff = existing.wrapping_sub(self.win_start) & 0x0FFF;
                existing_diff >= 2048 || target_diff > existing_diff
            }
        };
        if replace {
            self.flush_until = Some(target);
        }
    }

    fn reconcile_flush_until(&mut self) {
        if let Some(target) = self.flush_until {
            let rem = target.wrapping_sub(self.win_start) & 0x0FFF;
            if rem == 0 || rem >= 2048 {
                self.flush_until = None;
                if self.pending_beyond_mask != 0 {
                    self.promote_pending_beyond();
                }
            }
        }
    }

    fn promote_pending_beyond(&mut self) {
        if self.pending_beyond_mask == 0 {
            return;
        }
        let win = u16::from(self.win_size.max(1));
        let mut rem = self.pending_beyond_mask;
        while rem != 0 {
            let i = rem.trailing_zeros() as usize;
            rem &= rem - 1;
            let p_seq = self.pending_beyond[i].seq;
            let diff = p_seq.wrapping_sub(self.win_start) & 0x0FFF;
            if diff >= 2048 {
                self.pending_beyond_mask &= !(1u64 << i);
                continue;
            }
            if diff < win {
                let idx = usize::from(p_seq) % WIN;
                if !self.has_slot(idx) {
                    let len = usize::from(self.pending_beyond[i].len).min(BA_MAX_ETH_FRAME);
                    self.slots[idx].seq = p_seq;
                    self.slots[idx].len = len as u16;
                    self.slots[idx].rx_ms = self.pending_beyond[i].rx_ms;
                    self.slots[idx].data[..len]
                        .copy_from_slice(&self.pending_beyond[i].data[..len]);
                    self.slots_mask |= 1u64 << idx;
                    self.pending_beyond_mask &= !(1u64 << i);
                } else if self.slots[idx].seq == p_seq {
                    self.pending_beyond_mask &= !(1u64 << i);
                }
            }
        }
    }

    fn schedule_flush_all(&mut self) {
        if !self.has_buffered() {
            return;
        }
        let mut furthest: Option<u16> = None;
        let mut update = |seq: u16, win_start: u16| {
            let diff = seq.wrapping_sub(win_start) & 0x0FFF;
            if diff < 2048 {
                let end = seq.wrapping_add(1) & 0x0FFF;
                let replace = match furthest {
                    None => true,
                    Some(prev) => {
                        let prev_diff = prev.wrapping_sub(win_start) & 0x0FFF;
                        diff >= prev_diff
                    }
                };
                if replace {
                    furthest = Some(end);
                }
            }
        };
        let win_start = self.win_start;
        let mut rem = self.slots_mask;
        while rem != 0 {
            let i = rem.trailing_zeros() as usize;
            rem &= rem - 1;
            update(self.slots[i].seq, win_start);
        }
        let mut p_rem = self.pending_beyond_mask;
        while p_rem != 0 {
            let i = p_rem.trailing_zeros() as usize;
            p_rem &= p_rem - 1;
            update(self.pending_beyond[i].seq, win_start);
        }
        if let Some(end) = furthest {
            self.advance_flush_until(end);
        }
    }

    /// Processes an incoming decrypted Ethernet frame for `(tid, seq)` at `now_ms`.
    pub fn insert_or_deliver(
        &mut self,
        tid: u8,
        seq: u16,
        eth_frame: &[u8],
        now_ms: u64,
    ) -> BaInsertResult {
        let () = Self::ASSERT_VALID_WIN;
        if !self.active || (tid & 0x0F) != self.tid {
            return BaInsertResult::DeliverNow;
        }
        let seq = seq & 0x0FFF;
        let diff = seq.wrapping_sub(self.win_start) & 0x0FFF;

        // Behind window start in 12-bit modular arithmetic.
        if diff >= 2048 {
            return BaInsertResult::DropDuplicate;
        }

        if diff == 0 {
            let idx = usize::from(self.win_start) % WIN;
            if self.has_slot(idx) && self.slots[idx].seq == self.win_start {
                self.slots_mask &= !(1u64 << idx);
            }
            self.win_start = (self.win_start + 1) & 0x0FFF;
            if self.pending_beyond_mask != 0
                && !self.has_slot(idx)
                && self.has_pending_for_slot(idx)
            {
                self.promote_pending_beyond();
            }
            if self.flush_until.is_some() {
                self.reconcile_flush_until();
            }
            return BaInsertResult::DeliverNow;
        }

        let win = u16::from(self.win_size.max(1));
        if diff < win {
            if let Some(target) = self.flush_until {
                let flush_diff = target.wrapping_sub(self.win_start) & 0x0FFF;
                if flush_diff < 2048 && diff < flush_diff {
                    return BaInsertResult::DropDuplicate;
                }
            }
            if eth_frame.len() > BA_MAX_ETH_FRAME {
                return BaInsertResult::DeliverNow;
            }
            let idx = usize::from(seq) % WIN;
            if self.has_slot(idx) {
                return BaInsertResult::DropDuplicate;
            }
            if self.pending_beyond_mask != 0 && self.has_pending_seq(seq) {
                return BaInsertResult::DropDuplicate;
            }
            self.slots[idx].write_in_place(seq, now_ms, eth_frame);
            self.slots_mask |= 1u64 << idx;
            return BaInsertResult::Buffered;
        }

        // Beyond window: advance window start so `seq` becomes the new upper edge
        // and flush any buffered frames that fall before the new `win_start`.
        let new_start = seq.wrapping_sub(win - 1) & 0x0FFF;
        let new_start_diff = new_start.wrapping_sub(self.win_start) & 0x0FFF;
        self.advance_flush_until(new_start);
        if eth_frame.len() <= BA_MAX_ETH_FRAME {
            if self.pending_beyond_mask != 0 && self.has_pending_seq(seq) {
                return BaInsertResult::DropDuplicate;
            }
            let idx = usize::from(seq) % WIN;
            if self.has_slot(idx) && self.slots[idx].seq == seq {
                return BaInsertResult::DropDuplicate;
            }
            // Do not overwrite an un-flushed buffered frame awaiting delivery at `idx`.
            let collides_with_pending_flush = self.has_slot(idx) && {
                let existing_diff = self.slots[idx].seq.wrapping_sub(self.win_start) & 0x0FFF;
                existing_diff < new_start_diff
            };
            if collides_with_pending_flush {
                let free = (!self.pending_beyond_mask) & Self::FULL_MASK;
                if free != 0 {
                    let free_idx = free.trailing_zeros() as usize;
                    self.pending_beyond[free_idx].write_in_place(seq, now_ms, eth_frame);
                    self.pending_beyond_mask |= 1u64 << free_idx;
                } else {
                    return BaInsertResult::DeliverNow;
                }
            } else {
                self.slots[idx].write_in_place(seq, now_ms, eth_frame);
                self.slots_mask |= 1u64 << idx;
            }
            BaInsertResult::Buffered
        } else {
            BaInsertResult::DeliverNow
        }
    }

    /// Advances `win_start` in response to a BlockAckReq (`BAR`) with `ssn`,
    /// scheduling any buffered frames behind `ssn` to be flushed in order.
    pub fn on_bar(&mut self, tid: u8, ssn: u16) {
        if !self.active || (tid & 0x0F) != self.tid {
            return;
        }
        let ssn = ssn & 0x0FFF;
        self.advance_flush_until(ssn);
    }

    /// Checks for buffered frames aged at least `max_age_ms` and schedules
    /// flushing past the aged gap(s) in exact sequence order.
    pub fn flush_aged(&mut self, now_ms: u64, max_age_ms: u64) {
        let () = Self::ASSERT_VALID_WIN;
        if !self.active || self.slots_mask == 0 {
            return;
        }
        let win = u16::from(self.win_size.max(1));
        let mut furthest_diff: Option<u16> = None;
        let mut furthest_end: u16 = 0;
        let mut rem = self.slots_mask;
        while rem != 0 {
            let idx = rem.trailing_zeros() as usize;
            rem &= rem - 1;
            let frame = &self.slots[idx];
            let diff = frame.seq.wrapping_sub(self.win_start) & 0x0FFF;
            if diff < win
                && usize::from(frame.seq) % WIN == idx
                && now_ms.saturating_sub(frame.rx_ms) >= max_age_ms
                && furthest_diff.is_none_or(|prev| diff >= prev)
            {
                furthest_diff = Some(diff);
                furthest_end = (frame.seq + 1) & 0x0FFF;
            }
        }
        if furthest_diff.is_some() {
            self.advance_flush_until(furthest_end);
        }
    }

    /// Pops the next ready Ethernet frame in exact sequence order into `eth_out`.
    pub fn pop_ready(&mut self, eth_out: &mut [u8]) -> Option<usize> {
        let () = Self::ASSERT_VALID_WIN;
        if self.slots_mask == 0 && self.flush_until.is_none() {
            return None;
        }
        while let Some(target) = self.flush_until {
            let rem = target.wrapping_sub(self.win_start) & 0x0FFF;
            if rem == 0 || rem >= 2048 {
                self.flush_until = None;
                if self.pending_beyond_mask != 0 {
                    self.promote_pending_beyond();
                }
                break;
            }
            let idx = usize::from(self.win_start) % WIN;
            if self.has_slot(idx) && self.slots[idx].seq == self.win_start {
                let len = usize::from(self.slots[idx].len);
                if eth_out.len() < len {
                    return None;
                }
                eth_out[..len].copy_from_slice(&self.slots[idx].data[..len]);
                self.slots_mask &= !(1u64 << idx);
                self.win_start = (self.win_start + 1) & 0x0FFF;
                if self.win_start == target {
                    self.flush_until = None;
                    if self.pending_beyond_mask != 0 {
                        self.promote_pending_beyond();
                    }
                } else if self.pending_beyond_mask != 0 && self.has_pending_for_slot(idx) {
                    self.promote_pending_beyond();
                }
                return Some(len);
            }
            self.win_start = (self.win_start + 1) & 0x0FFF;
        }

        let idx = usize::from(self.win_start) % WIN;
        if self.has_slot(idx) && self.slots[idx].seq == self.win_start {
            let len = usize::from(self.slots[idx].len);
            if eth_out.len() >= len {
                eth_out[..len].copy_from_slice(&self.slots[idx].data[..len]);
                self.slots_mask &= !(1u64 << idx);
                self.win_start = (self.win_start + 1) & 0x0FFF;
                return Some(len);
            }
            return None;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ba_reorder_and_ccmp_window64_review_focus_1() {
        let mut replay = CcmpReplayWindow64::new();
        let mut ba: RxBaSession<8> = RxBaSession::new();
        ba.start(0, 100, 8);

        let mut delivered = [0u16; 8];
        let mut d_cnt = 0usize;
        let mut out = [0u8; 64];

        // 1. Seq 100 (PN 10) -> passes replay, delivers immediately.
        assert!(replay.check_and_accept(10));
        let f100 = [0x64u8; 32];
        assert_eq!(
            ba.insert_or_deliver(0, 100, &f100, 10),
            BaInsertResult::DeliverNow
        );
        delivered[d_cnt] = 100;
        d_cnt += 1;

        // 2. Seq 102 (PN 12) -> passes replay, buffers (gap at 101).
        assert!(replay.check_and_accept(12));
        let f102 = [0x66u8; 32];
        assert_eq!(
            ba.insert_or_deliver(0, 102, &f102, 12),
            BaInsertResult::Buffered
        );
        assert_eq!(ba.pop_ready(&mut out), None);

        // 3. Retransmitted Seq 101 (PN 11) passes CcmpReplayWindow64;
        //    duplicate PN 11 fails.
        assert!(replay.check_and_accept(11));
        assert!(!replay.check_and_accept(11));
        let f101 = [0x65u8; 32];
        assert_eq!(
            ba.insert_or_deliver(0, 101, &f101, 14),
            BaInsertResult::DeliverNow
        );
        delivered[d_cnt] = 101;
        d_cnt += 1;
        while let Some(len) = ba.pop_ready(&mut out) {
            assert_eq!(len, 32);
            assert_eq!(out[0], 0x66);
            delivered[d_cnt] = 102;
            d_cnt += 1;
        }
        assert_eq!(&delivered[..d_cnt], &[100, 101, 102]);
        assert_eq!(ba.win_start(), 103);

        // 4. BAR(ssn = 104) advances window past gap 103 and flushes 104 if buffered;
        //    then 100 ms stall flushes aged gap 105 cleanly without flushing early.
        assert_eq!(BA_STALL_TIMEOUT_MS, 100);
        let f105 = [0x69u8; 32];
        assert_eq!(
            ba.insert_or_deliver(0, 105, &f105, 50),
            BaInsertResult::Buffered
        );
        ba.on_bar(0, 104);
        assert_eq!(ba.pop_ready(&mut out), None);
        assert_eq!(ba.win_start(), 104);

        ba.flush_aged(50 + BA_STALL_TIMEOUT_MS - 1, BA_STALL_TIMEOUT_MS);
        assert_eq!(ba.pop_ready(&mut out), None);
        ba.flush_aged(50 + BA_STALL_TIMEOUT_MS, BA_STALL_TIMEOUT_MS);
        let len = ba.pop_ready(&mut out).expect("100 ms stall flushes 105");
        assert_eq!(len, 32);
        assert_eq!(out[0], 0x69);
        assert_eq!(ba.win_start(), 106);

        ba.stop();
        assert!(!ba.is_active());
    }

    #[test]
    fn test_ba_beyond_window_preserves_pending_flush_and_order() {
        let mut ba: RxBaSession<8> = RxBaSession::new();
        ba.start(0, 100, 8);

        // Buffer seq 102 at slot 102 % 8 = 6.
        let f102 = [0xAAu8; 32];
        assert_eq!(
            ba.insert_or_deliver(0, 102, &f102, 10),
            BaInsertResult::Buffered
        );

        // Seq 110 arrives beyond window (diff = 10 >= 8). new_start = 103.
        // Slot 110 % 8 == 6 collides with pending seq 102.
        let f110 = [0xBBu8; 32];
        assert_eq!(
            ba.insert_or_deliver(0, 110, &f110, 20),
            BaInsertResult::Buffered
        );

        // Flushing to 103 must deliver 102 first and must NOT deliver 110 out of order.
        let mut out = [0u8; 64];
        assert_eq!(ba.pop_ready(&mut out), Some(32));
        assert_eq!(out[0], 0xAA);
        assert_eq!(ba.pop_ready(&mut out), None);
        assert_eq!(ba.win_start(), 103);

        // Filling 103..=109 delivers 110 in exact sequence order at the end.
        for s in 103u16..=109 {
            let f = [s as u8; 32];
            assert_eq!(
                ba.insert_or_deliver(0, s, &f, 30),
                BaInsertResult::DeliverNow
            );
        }
        assert_eq!(ba.pop_ready(&mut out), Some(32));
        assert_eq!(out[0], 0xBB);
        assert_eq!(ba.win_start(), 111);
    }

    #[test]
    fn test_ba_stale_flush_until_reconciles_without_wraparound() {
        let mut ba: RxBaSession<8> = RxBaSession::new();
        ba.start(0, 100, 8);
        ba.on_bar(0, 101);

        // Buffer seq 103 ahead of the BAR target.
        let f103 = [0xCCu8; 32];
        assert_eq!(
            ba.insert_or_deliver(0, 103, &f103, 10),
            BaInsertResult::Buffered
        );

        // Two in-order frames advance win_start to 102, past flush_until=101.
        assert_eq!(
            ba.insert_or_deliver(0, 100, &[0x10; 16], 11),
            BaInsertResult::DeliverNow
        );
        assert_eq!(
            ba.insert_or_deliver(0, 101, &[0x11; 16], 12),
            BaInsertResult::DeliverNow
        );
        assert_eq!(ba.win_start(), 102);

        // pop_ready must NOT spin 4095 times or wipe seq 103.
        let mut out = [0u8; 64];
        assert_eq!(ba.pop_ready(&mut out), None);
        assert_eq!(ba.win_start(), 102);

        // Now deliver 102 -> 103 pops intact.
        assert_eq!(
            ba.insert_or_deliver(0, 102, &[0x12; 16], 13),
            BaInsertResult::DeliverNow
        );
        assert_eq!(ba.pop_ready(&mut out), Some(32));
        assert_eq!(out[0], 0xCC);
        assert_eq!(ba.win_start(), 104);
    }

    #[test]
    fn test_ba_in_window_insert_does_not_overwrite_future_frame_during_pending_flush() {
        let mut ba: RxBaSession<8> = RxBaSession::new();
        ba.start(0, 100, 8);

        // Seq 110 arrives beyond window (diff = 10 >= 8);
        // new_start = 103, flush_until = Some(103).
        // Slot 110 % 8 == 6 is empty, so 110 is buffered at slot 6.
        let f110 = [0xDDu8; 32];
        assert_eq!(
            ba.insert_or_deliver(0, 110, &f110, 10),
            BaInsertResult::Buffered
        );

        // Late frame seq 102 (also maps to slot 102 % 8 == 6) is behind flush_until=103
        // and must be dropped rather than overwriting future buffered seq 110.
        let f102 = [0xEEu8; 32];
        assert_eq!(
            ba.insert_or_deliver(0, 102, &f102, 11),
            BaInsertResult::DropDuplicate
        );

        // Drain pending flush to advance win_start to 103.
        let mut out = [0u8; 64];
        assert_eq!(ba.pop_ready(&mut out), None);
        assert_eq!(ba.win_start(), 103);

        // Fill 103..=109; seq 110 must still be intact and pop in order.
        for s in 103u16..=109 {
            let f = [s as u8; 32];
            assert_eq!(
                ba.insert_or_deliver(0, s, &f, 20),
                BaInsertResult::DeliverNow
            );
        }
        assert_eq!(ba.pop_ready(&mut out), Some(32));
        assert_eq!(out[0], 0xDD);
        assert_eq!(ba.win_start(), 111);
    }

    #[test]
    fn test_ba_multiple_beyond_window_collisions_preserve_all_frames() {
        let mut ba: RxBaSession<8> = RxBaSession::new();
        ba.start(0, 100, 8);

        // Buffer seq 102 (slot 6) and seq 103 (slot 7).
        assert_eq!(
            ba.insert_or_deliver(0, 102, &[0xA2; 32], 10),
            BaInsertResult::Buffered
        );
        assert_eq!(
            ba.insert_or_deliver(0, 103, &[0xA3; 32], 11),
            BaInsertResult::Buffered
        );

        // Two beyond-window frames arrive before pop_ready():
        // seq 110 collides with slot 6 (102), seq 111 collides with slot 7 (103).
        assert_eq!(
            ba.insert_or_deliver(0, 110, &[0xB0; 32], 20),
            BaInsertResult::Buffered
        );
        assert_eq!(
            ba.insert_or_deliver(0, 111, &[0xB1; 32], 21),
            BaInsertResult::Buffered
        );

        let mut out = [0u8; 64];
        assert_eq!(ba.pop_ready(&mut out), Some(32));
        assert_eq!(out[0], 0xA2);
        assert_eq!(ba.pop_ready(&mut out), Some(32));
        assert_eq!(out[0], 0xA3);
        assert_eq!(ba.pop_ready(&mut out), None);
        assert_eq!(ba.win_start(), 104);

        for s in 104u16..=109 {
            assert_eq!(
                ba.insert_or_deliver(0, s, &[s as u8; 32], 30),
                BaInsertResult::DeliverNow
            );
        }
        assert_eq!(ba.pop_ready(&mut out), Some(32));
        assert_eq!(out[0], 0xB0);
        assert_eq!(ba.pop_ready(&mut out), Some(32));
        assert_eq!(out[0], 0xB1);
        assert_eq!(ba.win_start(), 112);
    }

    #[test]
    fn test_rx_ba_session_win64_full_mask_and_has_buffered() {
        let mut ba = RxBaSession::<64>::new();
        assert!(!ba.has_buffered());
        ba.start(0, 0, 64);
        assert!(!ba.has_buffered());

        // Buffer slot 63 (highest bit of u64 FULL_MASK).
        assert_eq!(
            ba.insert_or_deliver(0, 63, &[0x63u8; 40], 10),
            BaInsertResult::Buffered
        );
        assert!(ba.has_buffered());

        // Age flush across win_size = 64 releases slot 63 cleanly.
        ba.flush_aged(10 + BA_STALL_TIMEOUT_MS, BA_STALL_TIMEOUT_MS);
        let mut out = [0u8; 64];
        assert_eq!(ba.pop_ready(&mut out), Some(40));
        assert_eq!(out[0], 0x63);
        assert!(!ba.has_buffered());
        assert_eq!(ba.win_start(), 64);
    }

    #[test]
    fn test_ba_on_bar_on_empty_buffer_advances_win_start_and_drops_stale() {
        let mut ba: RxBaSession<8> = RxBaSession::new();
        ba.start(0, 100, 8);
        assert!(!ba.has_buffered());

        // BAR on an empty reorder buffer flags has_buffered() until pop_ready()
        // advances win_start (even with a zero-length output slice).
        ba.on_bar(0, 105);
        assert!(ba.has_buffered());
        assert_eq!(ba.pop_ready(&mut []), None);
        assert_eq!(ba.win_start(), 105);
        assert!(!ba.has_buffered());

        // Stale frame behind BAR SSN is dropped instead of delivered.
        assert_eq!(
            ba.insert_or_deliver(0, 100, &[0x11u8; 32], 10),
            BaInsertResult::DropDuplicate
        );
        // Stale backwards BAR does not regress win_start.
        ba.on_bar(0, 102);
        assert_eq!(ba.pop_ready(&mut []), None);
        assert_eq!(ba.win_start(), 105);
        assert!(!ba.has_buffered());

        // BAR with a buffered frame flushes the frame and advances to 110.
        assert_eq!(
            ba.insert_or_deliver(0, 107, &[0x22u8; 32], 11),
            BaInsertResult::Buffered
        );
        ba.on_bar(0, 110);
        assert!(ba.has_buffered());
        let mut out = [0u8; 64];
        assert_eq!(ba.pop_ready(&mut out), Some(32));
        assert_eq!(out[0], 0x22);
        assert!(ba.has_buffered());
        assert_eq!(ba.pop_ready(&mut out), None);
        assert!(!ba.has_buffered());
        assert_eq!(ba.win_start(), 110);
    }
}
