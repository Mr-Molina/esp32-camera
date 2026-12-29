//! Zero-copy frame source abstraction seam for `klipper-cam-fw` HTTP and MJPEG
//! servers.
//!
//! Bridges the existing [`TripleFrameBuffer`] and future zero-copy 4-slot PSRAM
//! handle pools (`zero_copy_pool`) behind one `#![no_std]`, zero-allocation
//! trait without changing Port 80 or Port 81 server loops.

#![forbid(unsafe_code)]

use crate::camera_role::FreshSnapshotWait;
use crate::frame_buffer::PinnedFrameSlot;
use crate::frame_buffer::TripleFrameBuffer;
use crate::zero_copy_pool::FrameCacheSync;
use crate::zero_copy_pool::FrameSlotPin;
use crate::zero_copy_pool::ZeroCopyFramePool;

/// Synthetic frame fallback pacing interval when camera DMA is unavailable.
pub const SYNTHETIC_STREAM_INTERVAL_MS: u64 = 200;

/// Error returned when a frame-source precondition fails.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameSourceError {
    /// Synthetic frame interval must be non-zero.
    InvalidInterval,
    /// Snapshot wait check returned a clock or sequence error.
    SnapshotWaitFailed,
    /// Backing [`ZeroCopyFramePool`] was not bound before constructing source.
    PoolUnbound,
    /// Fallback frame slice must be non-empty.
    EmptyFallbackFrame,
}

#[inline]
fn ensure(condition: bool, err: FrameSourceError) -> Result<(), FrameSourceError> {
    if condition {
        Ok(())
    } else {
        Err(err)
    }
}

/// Lightweight metadata describing a pinned zero-copy frame slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FramePinInfo {
    /// Backing slot index inside the pool.
    pub slot_index: u8,
    /// Valid JPEG payload byte length.
    pub len: usize,
    /// Monotonic frame sequence number recorded when published.
    pub frame_seq: u64,
}

/// Zero-copy frame buffer abstraction shared by Port 80 `/snapshot` and Port 81
/// `/stream` state machines.
///
/// Implementers guarantee that bytes referenced via [`FrameSource::slot_bytes`]
/// remain immutable until the matching pin is returned to
/// [`FrameSource::unpin_slot`].
pub trait FrameSource {
    /// Move-only pin handle guarding one frame slot against overwrite.
    type Pin;

    /// Returns the monotonic sequence number of the latest published frame.
    fn frame_seq(&self) -> u64;

    /// Returns the valid byte length of the active frame slot.
    fn active_len(&self) -> usize;

    /// Returns `true` when a newly published frame awaits promotion.
    fn has_new_ready(&self) -> bool;

    /// Promotes the newest ready slot to active when unpinned.
    fn promote_ready_to_active(&mut self) -> bool;

    /// Pins the active stream slot for Port 81 zero-copy TX.
    fn pin_active_slot(&mut self) -> Self::Pin;

    /// Pins the newest published slot for Port 80 `/snapshot` zero-copy TX.
    fn pin_latest_snapshot_slot(&mut self) -> Self::Pin;

    /// Borrows the immutable JPEG slice backing `pin`.
    fn slot_bytes<'s>(&'s self, pin: &'s Self::Pin) -> &'s [u8];

    /// Returns metadata for `pin`.
    fn pin_info(pin: &Self::Pin) -> FramePinInfo;

    /// Releases `pin` so the underlying slot can be recycled.
    fn unpin_slot(&mut self, pin: Self::Pin);

    /// Optional reset hook called while Core 1 is parked after `/control`
    /// sensor reconfiguration.
    #[inline]
    fn on_control_reset(&mut self) {}
}

impl FrameSource for TripleFrameBuffer<'_> {
    type Pin = PinnedFrameSlot;

    #[inline]
    fn frame_seq(&self) -> u64 {
        TripleFrameBuffer::frame_seq(self)
    }

    #[inline]
    fn active_len(&self) -> usize {
        TripleFrameBuffer::active_len(self)
    }

    #[inline]
    fn has_new_ready(&self) -> bool {
        TripleFrameBuffer::has_new_ready(self)
    }

    #[inline]
    fn promote_ready_to_active(&mut self) -> bool {
        TripleFrameBuffer::promote_ready_to_active(self)
    }

    #[inline]
    fn pin_active_slot(&mut self) -> Self::Pin {
        TripleFrameBuffer::pin_active_slot(self)
    }

    #[inline]
    fn pin_latest_snapshot_slot(&mut self) -> Self::Pin {
        TripleFrameBuffer::pin_latest_snapshot_slot(self)
    }

    #[inline]
    fn slot_bytes<'s>(&'s self, pin: &'s Self::Pin) -> &'s [u8] {
        TripleFrameBuffer::slot_bytes(self, pin)
    }

    #[inline]
    fn pin_info(pin: &Self::Pin) -> FramePinInfo {
        FramePinInfo {
            slot_index: pin.slot_index(),
            len: pin.len(),
            frame_seq: pin.frame_seq(),
        }
    }

    #[inline]
    fn unpin_slot(&mut self, pin: Self::Pin) {
        TripleFrameBuffer::unpin_slot(self, pin);
    }
}

/// Move-only pin returned by [`ZeroCopyPoolSource`]: either a live RAII
/// [`FrameSlotPin`] into PSRAM or the static boot fallback JFIF slice if all
/// ready slots were temporarily invalidated during `/control`.
#[must_use = "ZeroCopyPoolPin releases its PSRAM slot immediately if dropped"]
pub enum ZeroCopyPoolPin<'a, 'pool, S: FrameCacheSync> {
    /// Live pinned slot inside [`ZeroCopyFramePool`].
    Pool(FrameSlotPin<'a, 'pool, S>),
    /// Static synthetic fallback frame when no ready slot is published.
    Fallback {
        /// Immutable static JFIF slice.
        bytes: &'static [u8],
        /// Monotonic frame sequence observed before fallback.
        frame_seq: u64,
    },
}

/// Core 0 [`FrameSource`] adapter backed by a lock-free 4-slot
/// [`ZeroCopyFramePool`].
pub struct ZeroCopyPoolSource<'a, 'pool, S: FrameCacheSync> {
    pool: &'pool ZeroCopyFramePool<'a, S>,
    last_stream_seq: u32,
    last_seen_seq: u32,
    last_active_len: usize,
    fallback_frame: &'static [u8],
}

impl<'a, 'pool, S: FrameCacheSync> ZeroCopyPoolSource<'a, 'pool, S> {
    /// Wraps a bound [`ZeroCopyFramePool`] with a non-empty static fallback
    /// JFIF slice.
    ///
    /// # Errors
    ///
    /// Returns [`FrameSourceError::PoolUnbound`] if `pool` has not been bound,
    /// or [`FrameSourceError::EmptyFallbackFrame`] if `fallback_frame` is empty.
    pub fn new(
        pool: &'pool ZeroCopyFramePool<'a, S>,
        fallback_frame: &'static [u8],
    ) -> Result<Self, FrameSourceError> {
        ensure(pool.is_bound(), FrameSourceError::PoolUnbound)?;
        ensure(
            !fallback_frame.is_empty(),
            FrameSourceError::EmptyFallbackFrame,
        )?;
        let (last_seen_seq, last_active_len) = match pool.pin_latest() {
            Ok(pin) => (pin.frame_seq(), pin.len()),
            Err(_) => (pool.latest_seq(), fallback_frame.len()),
        };
        ensure(last_active_len > 0, FrameSourceError::EmptyFallbackFrame)?;
        Ok(Self {
            pool,
            last_stream_seq: 0,
            last_seen_seq,
            last_active_len,
            fallback_frame,
        })
    }

    /// Returns a shared reference to the underlying [`ZeroCopyFramePool`].
    #[inline]
    #[must_use]
    pub const fn pool(&self) -> &'pool ZeroCopyFramePool<'a, S> {
        self.pool
    }
}

impl<'a, 'pool, S: FrameCacheSync> FrameSource for ZeroCopyPoolSource<'a, 'pool, S> {
    type Pin = ZeroCopyPoolPin<'a, 'pool, S>;

    #[inline]
    fn frame_seq(&self) -> u64 {
        let seq = self.pool.latest_seq();
        if seq != 0 {
            u64::from(seq)
        } else {
            u64::from(self.last_seen_seq)
        }
    }

    #[inline]
    fn active_len(&self) -> usize {
        self.last_active_len
    }

    #[inline]
    fn has_new_ready(&self) -> bool {
        let seq = self.pool.latest_seq();
        seq != 0 && seq != self.last_stream_seq
    }

    #[inline]
    fn promote_ready_to_active(&mut self) -> bool {
        let seq = self.pool.latest_seq();
        if seq != 0 {
            self.last_seen_seq = seq;
        }
        seq != 0 && seq != self.last_stream_seq
    }

    #[inline]
    fn pin_active_slot(&mut self) -> Self::Pin {
        match self.pool.pin_latest() {
            Ok(pin) => {
                let seq = pin.frame_seq();
                self.last_stream_seq = seq;
                self.last_seen_seq = seq;
                self.last_active_len = pin.len();
                ZeroCopyPoolPin::Pool(pin)
            }
            Err(_) => ZeroCopyPoolPin::Fallback {
                bytes: self.fallback_frame,
                frame_seq: u64::from(self.last_seen_seq),
            },
        }
    }

    #[inline]
    fn pin_latest_snapshot_slot(&mut self) -> Self::Pin {
        match self.pool.pin_latest() {
            Ok(pin) => {
                self.last_seen_seq = pin.frame_seq();
                self.last_active_len = pin.len();
                ZeroCopyPoolPin::Pool(pin)
            }
            Err(_) => ZeroCopyPoolPin::Fallback {
                bytes: self.fallback_frame,
                frame_seq: u64::from(self.last_seen_seq),
            },
        }
    }

    #[inline]
    fn slot_bytes<'s>(&'s self, pin: &'s Self::Pin) -> &'s [u8] {
        match pin {
            ZeroCopyPoolPin::Pool(slot_pin) => slot_pin.as_slice(),
            ZeroCopyPoolPin::Fallback { bytes, .. } => bytes,
        }
    }

    #[inline]
    fn pin_info(pin: &Self::Pin) -> FramePinInfo {
        match pin {
            ZeroCopyPoolPin::Pool(slot_pin) => FramePinInfo {
                slot_index: slot_pin.slot_index() as u8,
                len: slot_pin.len(),
                frame_seq: u64::from(slot_pin.frame_seq()),
            },
            ZeroCopyPoolPin::Fallback { bytes, frame_seq } => FramePinInfo {
                slot_index: u8::MAX,
                len: bytes.len(),
                frame_seq: *frame_seq,
            },
        }
    }

    #[inline]
    fn unpin_slot(&mut self, pin: Self::Pin) {
        drop(pin);
    }

    #[inline]
    fn on_control_reset(&mut self) {
        self.last_stream_seq = 0;
    }
}

/// Advances `source` and checks whether a pending `TimelapseStill` fresh
/// snapshot wait has been satisfied.
///
/// # Errors
///
/// Returns [`FrameSourceError::SnapshotWaitFailed`] if `wait.is_satisfied`
/// rejects invalid timing arguments.
pub fn poll_fresh_snapshot_wait<F: FrameSource>(
    source: &mut F,
    wait: FreshSnapshotWait,
    now_ms: u64,
) -> Result<bool, FrameSourceError> {
    // Promoting a ready slot before reading `frame_seq` ensures any fresh
    // frame committed since the request arrived becomes visible immediately.
    let _ = source.promote_ready_to_active();
    let seq = source.frame_seq();
    let active_len = source.active_len();
    ensure(active_len > 0, FrameSourceError::SnapshotWaitFailed)?;
    let satisfied = wait
        .is_satisfied(seq, now_ms)
        .map_err(|_| FrameSourceError::SnapshotWaitFailed)?;
    ensure(seq > 0 || satisfied, FrameSourceError::SnapshotWaitFailed)?;
    Ok(satisfied)
}

/// Decides whether Port 81 should pin and transmit the next frame.
///
/// # Errors
///
/// Returns [`FrameSourceError::InvalidInterval`] if `synthetic_interval_ms` is
/// zero.
pub fn should_send_next_stream_frame<F: FrameSource>(
    source: &mut F,
    seq_before_capture: u64,
    ov2640_dma_ok: bool,
    now_ms: u64,
    last_send_ms: u64,
    synthetic_interval_ms: u64,
) -> Result<bool, FrameSourceError> {
    ensure(synthetic_interval_ms > 0, FrameSourceError::InvalidInterval)?;
    let promoted = source.promote_ready_to_active();
    let seq_now = source.frame_seq();
    ensure(
        source.active_len() > 0,
        FrameSourceError::SnapshotWaitFailed,
    )?;
    let got_fresh = promoted || seq_now != seq_before_capture;
    let synthetic_due =
        !ov2640_dma_ok && now_ms.saturating_sub(last_send_ms) >= synthetic_interval_ms;
    Ok(got_fresh || synthetic_due)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::camera_role::ControlSyncState;

    #[test]
    fn triple_frame_buffer_implements_frame_source_zero_copy_seam() {
        let mut a = [0u8; 64];
        let mut b = [0u8; 64];
        let mut c = [0u8; 64];
        let mut fb =
            TripleFrameBuffer::new(&mut a, &mut b, &mut c, b"\xFF\xD8init\xFF\xD9").expect("init");
        assert_eq!(FrameSource::frame_seq(&fb), 1);
        assert!(!FrameSource::has_new_ready(&fb));

        let pin = FrameSource::pin_active_slot(&mut fb);
        let info = TripleFrameBuffer::pin_info(&pin);
        assert_eq!(info.len, 8);
        assert_eq!(info.frame_seq, 1);
        assert_eq!(FrameSource::slot_bytes(&fb, &pin), b"\xFF\xD8init\xFF\xD9");
        FrameSource::unpin_slot(&mut fb, pin);

        fb.write_slot_mut()[..10].copy_from_slice(b"\xFF\xD8frame2\xFF\xD9");
        fb.commit_write_slot(10).expect("commit");
        assert!(FrameSource::has_new_ready(&fb));

        let wait = FreshSnapshotWait::arm(1, ControlSyncState::Clean, 100).expect("arm");
        assert!(poll_fresh_snapshot_wait(&mut fb, wait, 120).expect("poll"));

        let snap = FrameSource::pin_latest_snapshot_slot(&mut fb);
        assert_eq!(
            FrameSource::slot_bytes(&fb, &snap),
            b"\xFF\xD8frame2\xFF\xD9"
        );
        FrameSource::unpin_slot(&mut fb, snap);
    }

    #[test]
    fn stream_frame_selection_handles_fresh_and_synthetic_cadence() {
        let mut a = [0u8; 64];
        let mut b = [0u8; 64];
        let mut c = [0u8; 64];
        let mut fb =
            TripleFrameBuffer::new(&mut a, &mut b, &mut c, b"\xFF\xD8init\xFF\xD9").expect("init");

        assert_eq!(
            should_send_next_stream_frame(&mut fb, 1, true, 500, 100, 0),
            Err(FrameSourceError::InvalidInterval)
        );
        assert!(!should_send_next_stream_frame(
            &mut fb,
            1,
            true,
            500,
            100,
            SYNTHETIC_STREAM_INTERVAL_MS
        )
        .expect("no new dma frame"));
        assert!(should_send_next_stream_frame(
            &mut fb,
            1,
            false,
            300,
            100,
            SYNTHETIC_STREAM_INTERVAL_MS
        )
        .expect("synthetic frame due"));
        assert!(!should_send_next_stream_frame(
            &mut fb,
            1,
            false,
            299,
            100,
            SYNTHETIC_STREAM_INTERVAL_MS
        )
        .expect("synthetic frame not due"));

        fb.write_slot_mut()[..8].copy_from_slice(b"\xFF\xD8next\xFF\xD9");
        fb.commit_write_slot(8).expect("commit");
        assert!(should_send_next_stream_frame(
            &mut fb,
            1,
            true,
            120,
            100,
            SYNTHETIC_STREAM_INTERVAL_MS
        )
        .expect("fresh dma frame"));
    }

    #[repr(C, align(4))]
    struct AlignedSlot([u8; 64]);

    #[test]
    fn zero_copy_pool_source_supports_concurrent_pins_control_reset_and_fresh_wait() {
        use crate::http::SYNTHETIC_HD_JFIF_FRAME;
        use crate::zero_copy_pool::{AcquirePolicy, CoherentFenceCacheSync, ParkMode};

        let mut s0 = AlignedSlot([0u8; 64]);
        let mut s1 = AlignedSlot([0u8; 64]);
        let mut s2 = AlignedSlot([0u8; 64]);
        let mut s3 = AlignedSlot([0u8; 64]);

        let unbound = ZeroCopyFramePool::new_unbound(CoherentFenceCacheSync);
        assert!(matches!(
            ZeroCopyPoolSource::new(&unbound, &SYNTHETIC_HD_JFIF_FRAME),
            Err(FrameSourceError::PoolUnbound)
        ));

        let pool = ZeroCopyFramePool::new(
            [&mut s0.0, &mut s1.0, &mut s2.0, &mut s3.0],
            CoherentFenceCacheSync,
        )
        .expect("pool");
        assert!(matches!(
            ZeroCopyPoolSource::new(&pool, &[]),
            Err(FrameSourceError::EmptyFallbackFrame)
        ));

        let seq1 = pool.seed_frame(b"\xFF\xD8f1\xFF\xD9").expect("seed");
        assert_eq!(seq1, 1);

        let mut src = ZeroCopyPoolSource::new(&pool, &SYNTHETIC_HD_JFIF_FRAME).expect("source");
        assert_eq!(src.frame_seq(), 1);
        assert_eq!(src.active_len(), 6);
        assert!(src.has_new_ready());

        // Port 81 pins frame 1; Port 80 snapshot pins frame 1 concurrently.
        let p81_pin = src.pin_active_slot();
        assert!(!src.has_new_ready());
        let p80_pin = src.pin_latest_snapshot_slot();
        assert_eq!(src.slot_bytes(&p81_pin), b"\xFF\xD8f1\xFF\xD9");
        assert_eq!(src.slot_bytes(&p80_pin), b"\xFF\xD8f1\xFF\xD9");
        assert_eq!(pool.stats().active_pins, 2);

        // Producer publishes frame 2 into a distinct slot while both pins are live.
        let mut lease = pool
            .try_acquire_write(AcquirePolicy::PreserveLatest)
            .expect("lease 2");
        lease.as_mut_slice()[..8].copy_from_slice(b"\xFF\xD8f222\xFF\xD9");
        assert_eq!(lease.commit(8), Ok(2));

        // Port 80 fresh wait polling promotes without hiding frame 2 from Port 81.
        let wait = FreshSnapshotWait::arm(1, ControlSyncState::Clean, 100).expect("arm");
        assert!(poll_fresh_snapshot_wait(&mut src, wait, 110).expect("wait"));
        assert!(should_send_next_stream_frame(
            &mut src,
            2,
            true,
            120,
            100,
            SYNTHETIC_STREAM_INTERVAL_MS
        )
        .expect("p81 still sees frame 2"));

        src.unpin_slot(p80_pin);
        src.unpin_slot(p81_pin);
        assert_eq!(pool.stats().active_pins, 0);

        // `/control` invalidation preserves monotonic sequence for
        // `FreshSnapshotWait` and falls back to `SYNTHETIC_HD_JFIF_FRAME`.
        let park = pool.begin_park(ParkMode::InvalidateReady).expect("park");
        src.on_control_reset();
        park.resume().expect("resume");
        assert_eq!(src.frame_seq(), 2);
        let fb_pin = src.pin_latest_snapshot_slot();
        assert_eq!(src.slot_bytes(&fb_pin), &SYNTHETIC_HD_JFIF_FRAME);
        src.unpin_slot(fb_pin);
    }
}
