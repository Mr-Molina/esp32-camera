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

/// Outcome of inserting an in-order or out-of-order frame into [`RxBaSession`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BaInsertResult {
    /// Frame is `win_start` (or session is inactive): caller should deliver immediately.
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
    pending_beyond: [Option<BaBufferedFrame>; WIN],
    slots: [Option<BaBufferedFrame>; WIN],
}

impl<const WIN: usize> Default for RxBaSession<WIN> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const WIN: usize> RxBaSession<WIN> {
    const ASSERT_VALID_WIN: () =
        assert!(WIN >= 1 && WIN <= 64, "RxBaSession WIN must be in 1..=64");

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
            pending_beyond: [const { None }; WIN],
            slots: [const { None }; WIN],
        }
    }

    /// Returns `true` if a BlockAck RX session is currently active.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active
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
        self.pending_beyond = [const { None }; WIN];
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
        self.pending_beyond = [const { None }; WIN];
    }

    fn clear_slots(&mut self) {
        self.slots.fill(None);
        self.pending_beyond.fill(None);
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
                self.promote_pending_beyond();
            }
        }
    }

    fn promote_pending_beyond(&mut self) {
        let win = u16::from(self.win_size.max(1));
        for i in 0..WIN {
            let Some(pending) = self.pending_beyond[i] else {
                continue;
            };
            let diff = pending.seq.wrapping_sub(self.win_start) & 0x0FFF;
            if diff >= 2048 {
                self.pending_beyond[i] = None;
                continue;
            }
            if diff < win {
                let idx = usize::from(pending.seq) % WIN;
                if self.slots[idx].is_none() {
                    self.slots[idx] = self.pending_beyond[i].take();
                } else if self.slots[idx]
                    .as_ref()
                    .is_some_and(|f| f.seq == pending.seq)
                {
                    self.pending_beyond[i] = None;
                }
            }
        }
    }

    fn schedule_flush_all(&mut self) {
        let mut furthest: Option<u16> = None;
        for slot in self
            .slots
            .iter()
            .flatten()
            .chain(self.pending_beyond.iter().flatten())
        {
            let diff = slot.seq.wrapping_sub(self.win_start) & 0x0FFF;
            if diff < 2048 {
                let end = (slot.seq.wrapping_add(1)) & 0x0FFF;
                let replace = match furthest {
                    None => true,
                    Some(prev) => {
                        let prev_diff = prev.wrapping_sub(self.win_start) & 0x0FFF;
                        diff >= prev_diff
                    }
                };
                if replace {
                    furthest = Some(end);
                }
            }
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
            if self.slots[idx]
                .as_ref()
                .is_some_and(|f| f.seq == self.win_start)
            {
                self.slots[idx] = None;
            }
            self.win_start = (self.win_start + 1) & 0x0FFF;
            if self
                .pending_beyond
                .iter()
                .flatten()
                .any(|p| usize::from(p.seq) % WIN == idx)
                && self.slots[idx].is_none()
            {
                self.promote_pending_beyond();
            }
            self.reconcile_flush_until();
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
            if self.slots[idx].is_some() {
                return BaInsertResult::DropDuplicate;
            }
            if self.pending_beyond.iter().flatten().any(|p| p.seq == seq) {
                return BaInsertResult::DropDuplicate;
            }
            let mut data = [0u8; BA_MAX_ETH_FRAME];
            data[..eth_frame.len()].copy_from_slice(eth_frame);
            self.slots[idx] = Some(BaBufferedFrame {
                seq,
                len: eth_frame.len() as u16,
                rx_ms: now_ms,
                data,
            });
            return BaInsertResult::Buffered;
        }

        // Beyond window: advance window start so `seq` becomes the new upper edge
        // and flush any buffered frames that fall before the new `win_start`.
        let new_start = seq.wrapping_sub(win - 1) & 0x0FFF;
        let new_start_diff = new_start.wrapping_sub(self.win_start) & 0x0FFF;
        self.advance_flush_until(new_start);
        if eth_frame.len() <= BA_MAX_ETH_FRAME {
            if self.pending_beyond.iter().flatten().any(|p| p.seq == seq) {
                return BaInsertResult::DropDuplicate;
            }
            let idx = usize::from(seq) % WIN;
            if self.slots[idx].as_ref().is_some_and(|f| f.seq == seq) {
                return BaInsertResult::DropDuplicate;
            }
            let mut data = [0u8; BA_MAX_ETH_FRAME];
            data[..eth_frame.len()].copy_from_slice(eth_frame);
            let frame = BaBufferedFrame {
                seq,
                len: eth_frame.len() as u16,
                rx_ms: now_ms,
                data,
            };
            // Do not overwrite an un-flushed buffered frame awaiting delivery at `idx`.
            let collides_with_pending_flush = self.slots[idx].as_ref().is_some_and(|existing| {
                let existing_diff = existing.seq.wrapping_sub(self.win_start) & 0x0FFF;
                existing_diff < new_start_diff
            });
            if collides_with_pending_flush {
                if let Some(free_slot) = self.pending_beyond.iter_mut().find(|s| s.is_none()) {
                    *free_slot = Some(frame);
                } else {
                    return BaInsertResult::DeliverNow;
                }
            } else {
                self.slots[idx] = Some(frame);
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
        if !self.active {
            return;
        }
        let win = usize::from(self.win_size.max(1));
        let mut furthest_aged: Option<u16> = None;
        for offset in 0..win {
            let seq = (self.win_start + offset as u16) & 0x0FFF;
            let idx = usize::from(seq) % WIN;
            if let Some(frame) = &self.slots[idx] {
                if frame.seq == seq && now_ms.saturating_sub(frame.rx_ms) >= max_age_ms {
                    furthest_aged = Some((seq + 1) & 0x0FFF);
                }
            }
        }
        if let Some(end) = furthest_aged {
            self.advance_flush_until(end);
        }
    }

    /// Pops the next ready Ethernet frame in exact sequence order into `eth_out`.
    pub fn pop_ready(&mut self, eth_out: &mut [u8]) -> Option<usize> {
        let () = Self::ASSERT_VALID_WIN;
        while let Some(target) = self.flush_until {
            let rem = target.wrapping_sub(self.win_start) & 0x0FFF;
            if rem == 0 || rem >= 2048 {
                self.flush_until = None;
                self.promote_pending_beyond();
                break;
            }
            let idx = usize::from(self.win_start) % WIN;
            let slot_matches = self.slots[idx]
                .as_ref()
                .is_some_and(|f| f.seq == self.win_start);
            if slot_matches {
                if let Some(frame) = &self.slots[idx] {
                    let len = usize::from(frame.len);
                    if eth_out.len() < len {
                        return None;
                    }
                    eth_out[..len].copy_from_slice(&frame.data[..len]);
                    self.slots[idx] = None;
                    self.win_start = (self.win_start + 1) & 0x0FFF;
                    if self
                        .pending_beyond
                        .iter()
                        .flatten()
                        .any(|p| usize::from(p.seq) % WIN == idx)
                    {
                        self.promote_pending_beyond();
                    }
                    return Some(len);
                }
            }
            self.win_start = (self.win_start + 1) & 0x0FFF;
        }

        let idx = usize::from(self.win_start) % WIN;
        if let Some(frame) = &self.slots[idx] {
            if frame.seq == self.win_start {
                let len = usize::from(frame.len);
                if eth_out.len() >= len {
                    eth_out[..len].copy_from_slice(&frame.data[..len]);
                    self.slots[idx] = None;
                    self.win_start = (self.win_start + 1) & 0x0FFF;
                    return Some(len);
                }
                return None;
            }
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

        // 3. Retransmitted Seq 101 (PN 11) -> passes CcmpReplayWindow64; duplicate PN 11 fails!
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
        //    then 100 ms stall flushes aged gap 105 cleanly.
        let f105 = [0x69u8; 32];
        assert_eq!(
            ba.insert_or_deliver(0, 105, &f105, 50),
            BaInsertResult::Buffered
        );
        ba.on_bar(0, 104);
        assert_eq!(ba.pop_ready(&mut out), None);
        assert_eq!(ba.win_start(), 104);

        ba.flush_aged(150, BA_STALL_TIMEOUT_MS);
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

        // Seq 110 arrives beyond window (diff = 10 >= 8). new_start = 103, flush_until = Some(103).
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
}
