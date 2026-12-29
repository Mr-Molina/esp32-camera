//! Host & Miri integration test suite for `klipper_cam_fw::zero_copy_pool`.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Barrier, Mutex};
use std::thread;

use klipper_cam_fw::zero_copy_pool::{
    align_cache_span, AcquirePolicy, CoherentFenceCacheSync, FrameCacheSync, FramePoolError,
    NoopFrameCacheSync, ParkMode, SlotPhase, ZeroCopyFramePool, DEFAULT_CACHE_LINE_BYTES,
    MAX_SLOT_PINS, POOL_SLOTS, SLOT_ALIGNMENT,
};

#[repr(C, align(4))]
struct AlignedSlot<const N: usize>([u8; N]);

impl<const N: usize> AlignedSlot<N> {
    const fn new() -> Self {
        Self([0u8; N])
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SyncEvent {
    ProducerAcquire {
        slot: usize,
        addr: usize,
        cap: usize,
    },
    ProducerPublish {
        slot: usize,
        addr: usize,
        len: usize,
    },
    ConsumerAcquire {
        slot: usize,
        addr: usize,
        len: usize,
    },
    ConsumerRelease {
        slot: usize,
        addr: usize,
        len: usize,
    },
    QuiesceForFlash,
}

#[derive(Default)]
struct RecordingCacheSync {
    events: Mutex<Vec<SyncEvent>>,
    producer_publishes: AtomicUsize,
    consumer_acquires: AtomicUsize,
    consumer_releases: AtomicUsize,
    quiesces: AtomicUsize,
}

impl RecordingCacheSync {
    fn events(&self) -> Vec<SyncEvent> {
        self.events.lock().expect("lock events").clone()
    }
}

impl FrameCacheSync for RecordingCacheSync {
    fn on_producer_acquire(&self, slot_index: usize, buf_addr: usize, buf_cap: usize) {
        self.events
            .lock()
            .expect("lock events")
            .push(SyncEvent::ProducerAcquire {
                slot: slot_index,
                addr: buf_addr,
                cap: buf_cap,
            });
    }

    fn on_producer_publish(&self, slot_index: usize, buf_addr: usize, frame_len: usize) {
        self.producer_publishes.fetch_add(1, Ordering::AcqRel);
        self.events
            .lock()
            .expect("lock events")
            .push(SyncEvent::ProducerPublish {
                slot: slot_index,
                addr: buf_addr,
                len: frame_len,
            });
    }

    fn on_consumer_acquire(&self, slot_index: usize, buf_addr: usize, frame_len: usize) {
        self.consumer_acquires.fetch_add(1, Ordering::AcqRel);
        self.events
            .lock()
            .expect("lock events")
            .push(SyncEvent::ConsumerAcquire {
                slot: slot_index,
                addr: buf_addr,
                len: frame_len,
            });
    }

    fn on_consumer_release(&self, slot_index: usize, buf_addr: usize, frame_len: usize) {
        self.consumer_releases.fetch_add(1, Ordering::AcqRel);
        self.events
            .lock()
            .expect("lock events")
            .push(SyncEvent::ConsumerRelease {
                slot: slot_index,
                addr: buf_addr,
                len: frame_len,
            });
    }

    fn on_quiesce_for_flash(&self) {
        self.quiesces.fetch_add(1, Ordering::AcqRel);
        self.events
            .lock()
            .expect("lock events")
            .push(SyncEvent::QuiesceForFlash);
    }
}

fn fill_jpeg_pattern(dst: &mut [u8], tag: u8, len: usize) {
    assert!(len >= 4 && len <= dst.len());
    dst[0] = 0xFF;
    dst[1] = 0xD8;
    for byte in &mut dst[2..len - 2] {
        *byte = tag;
    }
    dst[len - 2] = 0xFF;
    dst[len - 1] = 0xD9;
}

fn assert_jpeg_pattern(slice: &[u8], expected_tag: u8, expected_len: usize) {
    assert_eq!(slice.len(), expected_len);
    assert_eq!(&slice[..2], &[0xFF, 0xD8]);
    assert_eq!(&slice[expected_len - 2..], &[0xFF, 0xD9]);
    for &b in &slice[2..expected_len - 2] {
        assert_eq!(b, expected_tag);
    }
}

#[test]
fn test_validation_rejects_empty_mismatched_and_misaligned_buffers() {
    let mut empty = [];
    let mut b1 = AlignedSlot::<64>::new();
    let mut b2 = AlignedSlot::<64>::new();
    let mut b3 = AlignedSlot::<64>::new();
    assert!(matches!(
        ZeroCopyFramePool::new(
            [
                &mut empty[..],
                b1.as_mut_slice(),
                b2.as_mut_slice(),
                b3.as_mut_slice(),
            ],
            NoopFrameCacheSync,
        ),
        Err(FramePoolError::InvalidSlotCapacity)
    ));

    let mut small = AlignedSlot::<32>::new();
    assert!(matches!(
        ZeroCopyFramePool::new(
            [
                small.as_mut_slice(),
                b1.as_mut_slice(),
                b2.as_mut_slice(),
                b3.as_mut_slice(),
            ],
            NoopFrameCacheSync,
        ),
        Err(FramePoolError::InvalidSlotCapacity)
    ));

    let mut unaligned_holder = AlignedSlot::<68>::new();
    let misaligned = &mut unaligned_holder.as_mut_slice()[1..65];
    assert!(matches!(
        ZeroCopyFramePool::new(
            [
                misaligned,
                b1.as_mut_slice(),
                b2.as_mut_slice(),
                b3.as_mut_slice(),
            ],
            NoopFrameCacheSync,
        ),
        Err(FramePoolError::MisalignedSlotBuffer)
    ));
}

#[test]
fn test_unbound_pool_late_bind_and_seed_frame() {
    let pool = ZeroCopyFramePool::new_unbound(CoherentFenceCacheSync);
    assert!(!pool.is_bound());
    assert_eq!(pool.slot_capacity(), 0);
    assert!(matches!(
        pool.try_acquire_write(AcquirePolicy::PreserveLatest),
        Err(FramePoolError::Unbound)
    ));
    assert!(matches!(pool.pin_latest(), Err(FramePoolError::Unbound)));

    let mut s0 = AlignedSlot::<128>::new();
    let mut s1 = AlignedSlot::<128>::new();
    let mut s2 = AlignedSlot::<128>::new();
    let mut s3 = AlignedSlot::<128>::new();

    pool.bind_slots([
        s0.as_mut_slice(),
        s1.as_mut_slice(),
        s2.as_mut_slice(),
        s3.as_mut_slice(),
    ])
    .expect("first bind succeeds");
    assert!(pool.is_bound());
    assert_eq!(pool.slot_capacity(), 128);

    // Second bind rejected cleanly.
    let mut e0 = AlignedSlot::<128>::new();
    let mut e1 = AlignedSlot::<128>::new();
    let mut e2 = AlignedSlot::<128>::new();
    let mut e3 = AlignedSlot::<128>::new();
    assert_eq!(
        pool.bind_slots([
            e0.as_mut_slice(),
            e1.as_mut_slice(),
            e2.as_mut_slice(),
            e3.as_mut_slice(),
        ]),
        Err(FramePoolError::AlreadyBound)
    );

    // Before seeding, pin_latest reports NoFrameReady.
    assert!(matches!(
        pool.pin_latest(),
        Err(FramePoolError::NoFrameReady)
    ));

    let seed = [0xFF, 0xD8, 0xAA, 0xBB, 0xFF, 0xD9];
    let seq = pool.seed_frame(&seed).expect("seed frame");
    assert_eq!(seq, 1);
    assert_eq!(pool.latest_seq(), 1);

    let pin = pool.pin_latest().expect("pin seeded frame");
    assert_eq!(pin.frame_seq(), 1);
    assert_eq!(pin.len(), seed.len());
    assert!(!pin.is_empty());
    assert_eq!(&*pin, &seed);
    drop(pin);

    let stats = pool.stats();
    assert_eq!(stats.active_pins, 0);
    assert_eq!(stats.pins_acquired, 1);
    assert_eq!(stats.pins_released, 1);
}

#[test]
fn test_concurrent_p80_p81_pins_and_core1_overwrite_of_unpinned_ready_slots() {
    let mut s0 = AlignedSlot::<256>::new();
    let mut s1 = AlignedSlot::<256>::new();
    let mut s2 = AlignedSlot::<256>::new();
    let mut s3 = AlignedSlot::<256>::new();

    let pool = ZeroCopyFramePool::new(
        [
            s0.as_mut_slice(),
            s1.as_mut_slice(),
            s2.as_mut_slice(),
            s3.as_mut_slice(),
        ],
        NoopFrameCacheSync,
    )
    .expect("create 4-slot pool");

    // Frame 1 committed into slot 0 -> Port 81 pins slot 0.
    {
        let mut w = pool
            .try_acquire_write(AcquirePolicy::PreserveLatest)
            .expect("write 1");
        assert_eq!(w.slot_index(), 0);
        fill_jpeg_pattern(w.as_mut_slice(), 0x11, 64);
        assert_eq!(w.commit(64), Ok(1));
    }
    let p81_pin = pool.pin_latest().expect("p81 pin frame 1");
    assert_eq!(p81_pin.slot_index(), 0);
    assert_eq!(p81_pin.frame_seq(), 1);
    assert_jpeg_pattern(p81_pin.as_slice(), 0x11, 64);

    // Frame 2 committed into slot 1 -> Port 80 pins slot 1 (distinct from P81!).
    {
        let mut w = pool
            .try_acquire_write(AcquirePolicy::PreserveLatest)
            .expect("write 2");
        assert_eq!(w.slot_index(), 1);
        fill_jpeg_pattern(w.as_mut_slice(), 0x22, 80);
        assert_eq!(w.commit(80), Ok(2));
    }
    let p80_pin = pool.pin_latest().expect("p80 pin frame 2");
    assert_eq!(p80_pin.slot_index(), 1);
    assert_eq!(p80_pin.frame_seq(), 2);
    assert_jpeg_pattern(p80_pin.as_slice(), 0x22, 80);

    // Also pin slot 1 a SECOND time (concurrent second Port 80 /snapshot client).
    let p80_pin_2 = pool.pin_latest().expect("second p80 pin on slot 1");
    assert_eq!(p80_pin_2.slot_index(), 1);
    assert_eq!(pool.slot_pin_count(1), Ok(2));

    // With P81 pinned on slot 0 and 2x P80 pinned on slot 1, Core 1 writes 8
    // consecutive frames, ping-ponging cleanly between slots 2 and 3 by
    // overwriting unpinned superseded READY slots while preserving `latest`.
    for i in 3u32..=10u32 {
        let mut w = pool
            .try_acquire_write(AcquirePolicy::PreserveLatest)
            .expect("Core 1 must never stall with 2 distinct pinned slots");
        assert_ne!(w.slot_index(), p81_pin.slot_index());
        assert_ne!(w.slot_index(), p80_pin.slot_index());
        let tag = (i as u8).wrapping_mul(7);
        let len = 48 + (i as usize) * 4;
        fill_jpeg_pattern(w.as_mut_slice(), tag, len);
        assert_eq!(w.commit(len), Ok(i));
    }

    // Both pinned frames remain bit-exact and untouched!
    assert_jpeg_pattern(p81_pin.as_slice(), 0x11, 64);
    assert_jpeg_pattern(p80_pin.as_slice(), 0x22, 80);
    assert_jpeg_pattern(p80_pin_2.as_slice(), 0x22, 80);
    assert_eq!(pool.latest_seq(), 10);

    let stats_mid = pool.stats();
    assert_eq!(stats_mid.active_pins, 3);
    assert!(
        stats_mid.ready_overwrites >= 6,
        "Core 1 must recycle unpinned ready slots (got {})",
        stats_mid.ready_overwrites
    );

    // Pin latest (frame 10) -> now 3 distinct slots (0, 1, 2/3) are pinned!
    let p80_pin_3 = pool.pin_latest().expect("pin frame 10");
    assert_eq!(p80_pin_3.frame_seq(), 10);
    assert_jpeg_pattern(p80_pin_3.as_slice(), 70, 88);

    // Core 1 can still write ONE more frame into the 4th unpinned slot.
    {
        let mut w = pool
            .try_acquire_write(AcquirePolicy::PreserveLatest)
            .expect("write into 4th unpinned slot");
        fill_jpeg_pattern(w.as_mut_slice(), 0xEE, 96);
        assert_eq!(w.commit(96), Ok(11));
    }

    // Now 3 distinct slots are pinned and the 4th is the active `latest`.
    // `PreserveLatest` refuses to evict `latest`, while `ReclaimLatestIfNeeded`
    // reclaims it cleanly.
    assert!(matches!(
        pool.try_acquire_write(AcquirePolicy::PreserveLatest),
        Err(FramePoolError::AllSlotsBusy)
    ));
    {
        let mut w = pool
            .try_acquire_write(AcquirePolicy::ReclaimLatestIfNeeded)
            .expect("reclaim unpinned latest when policy allows");
        assert_eq!(pool.latest_seq(), 0);
        fill_jpeg_pattern(w.as_mut_slice(), 0xDD, 100);
        assert_eq!(w.commit(100), Ok(12));
    }

    // Drop all pins -> zero pin leaks!
    drop(p81_pin);
    drop(p80_pin);
    drop(p80_pin_2);
    drop(p80_pin_3);

    let stats_end = pool.stats();
    assert_eq!(stats_end.active_pins, 0);
    assert_eq!(stats_end.pins_acquired, stats_end.pins_released);
    assert_eq!(stats_end.latest_seq, 12);
    assert_eq!(stats_end.acquire_busy, 1);
}

#[test]
fn test_cache_sync_hook_ordering_and_pin_if_newer() {
    let mut s0 = AlignedSlot::<128>::new();
    let mut s1 = AlignedSlot::<128>::new();
    let mut s2 = AlignedSlot::<128>::new();
    let mut s3 = AlignedSlot::<128>::new();
    let s0_addr = s0.as_mut_slice().as_ptr() as usize;

    let pool = ZeroCopyFramePool::new(
        [
            s0.as_mut_slice(),
            s1.as_mut_slice(),
            s2.as_mut_slice(),
            s3.as_mut_slice(),
        ],
        RecordingCacheSync::default(),
    )
    .expect("create pool");

    // Write & commit frame 1 in slot 0.
    {
        let mut w = pool
            .try_acquire_write(AcquirePolicy::PreserveLatest)
            .expect("acquire");
        assert_eq!(w.slot_index(), 0);
        fill_jpeg_pattern(w.as_mut_slice(), 0x42, 40);
        assert_eq!(w.commit(40), Ok(1));
    }

    // pin_if_newer(0) pins frame 1; pin_if_newer(1) returns Ok(None) WITHOUT
    // triggering a redundant ConsumerAcquire hook!
    let pin1 = pool
        .pin_if_newer(0)
        .expect("pin_if_newer ok")
        .expect("frame 1 is newer than 0");
    assert_eq!(pin1.frame_seq(), 1);
    assert_jpeg_pattern(pin1.as_slice(), 0x42, 40);

    let dup = pool.pin_if_newer(1).expect("pin_if_newer same seq");
    assert!(dup.is_none());

    drop(pin1);

    // Park for OTA flash -> QuiesceForFlash hook fires.
    let guard = pool
        .begin_park(ParkMode::PreserveFrames)
        .expect("park pool");
    guard.resume().expect("resume pool");

    let events = pool.cache_sync().events();
    assert_eq!(
        events,
        vec![
            SyncEvent::ProducerAcquire {
                slot: 0,
                addr: s0_addr,
                cap: 128,
            },
            SyncEvent::ProducerPublish {
                slot: 0,
                addr: s0_addr,
                len: 40,
            },
            SyncEvent::ConsumerAcquire {
                slot: 0,
                addr: s0_addr,
                len: 40,
            },
            SyncEvent::ConsumerRelease {
                slot: 0,
                addr: s0_addr,
                len: 40,
            },
            SyncEvent::QuiesceForFlash,
        ]
    );
}

#[test]
fn test_abort_drop_and_invalid_commit_never_leak_slots_or_writer_lock() {
    let mut s0 = AlignedSlot::<64>::new();
    let mut s1 = AlignedSlot::<64>::new();
    let mut s2 = AlignedSlot::<64>::new();
    let mut s3 = AlignedSlot::<64>::new();

    let pool = ZeroCopyFramePool::new(
        [
            s0.as_mut_slice(),
            s1.as_mut_slice(),
            s2.as_mut_slice(),
            s3.as_mut_slice(),
        ],
        NoopFrameCacheSync,
    )
    .expect("create pool");

    // Exclusive writer guard blocks second writer.
    let w1 = pool
        .try_acquire_write(AcquirePolicy::PreserveLatest)
        .expect("w1");
    assert!(pool.is_writer_active());
    assert!(matches!(
        pool.try_acquire_write(AcquirePolicy::PreserveLatest),
        Err(FramePoolError::WriterBusy)
    ));
    w1.abort();
    assert!(!pool.is_writer_active());
    assert_eq!(pool.slot_phase(0), Ok(SlotPhase::Free));

    // Invalid commit lengths (0 and > cap) reject and free slot on drop.
    let w2 = pool
        .try_acquire_write(AcquirePolicy::PreserveLatest)
        .expect("w2");
    assert_eq!(w2.commit(0), Err(FramePoolError::InvalidFrameLength));
    assert!(!pool.is_writer_active());

    let w3 = pool
        .try_acquire_write(AcquirePolicy::PreserveLatest)
        .expect("w3");
    assert_eq!(w3.commit(65), Err(FramePoolError::InvalidFrameLength));
    assert!(!pool.is_writer_active());

    let stats = pool.stats();
    assert_eq!(stats.frames_aborted, 3);
    assert_eq!(stats.frames_committed, 0);
    for idx in 0..POOL_SLOTS {
        assert_eq!(pool.slot_phase(idx), Ok(SlotPhase::Free));
        assert_eq!(pool.slot_pin_count(idx), Ok(0));
    }
}

#[test]
fn test_park_for_control_invalidates_ready_while_protecting_live_pins() {
    let mut s0 = AlignedSlot::<128>::new();
    let mut s1 = AlignedSlot::<128>::new();
    let mut s2 = AlignedSlot::<128>::new();
    let mut s3 = AlignedSlot::<128>::new();

    let pool = ZeroCopyFramePool::new(
        [
            s0.as_mut_slice(),
            s1.as_mut_slice(),
            s2.as_mut_slice(),
            s3.as_mut_slice(),
        ],
        RecordingCacheSync::default(),
    )
    .expect("create pool");

    // Publish frame 1 (slot 0) and pin it as an in-flight Port 81 stream.
    {
        let mut w = pool
            .try_acquire_write(AcquirePolicy::PreserveLatest)
            .expect("w1");
        fill_jpeg_pattern(w.as_mut_slice(), 0x55, 64);
        assert_eq!(w.commit(64), Ok(1));
    }
    let live_pin = pool.pin_latest().expect("live p81 pin");
    assert_eq!(live_pin.slot_index(), 0);

    // Publish frame 2 (slot 1), left unpinned as `latest`.
    {
        let mut w = pool
            .try_acquire_write(AcquirePolicy::PreserveLatest)
            .expect("w2");
        fill_jpeg_pattern(w.as_mut_slice(), 0x66, 72);
        assert_eq!(w.commit(72), Ok(2));
    }

    // Attempting `begin_park` while Core 1 still holds a write lease fails closed
    // with `WriterBusy` and does not strand the pool parked.
    {
        let active_writer = pool
            .try_acquire_write(AcquirePolicy::PreserveLatest)
            .expect("w3");
        assert!(matches!(
            pool.begin_park(ParkMode::InvalidateReady),
            Err(FramePoolError::WriterBusy)
        ));
        assert!(!pool.is_parked());
        active_writer.abort();
    }

    // Now Core 1 is parked: enter `ParkMode::InvalidateReady` for `/control`.
    let park_guard = pool
        .begin_park(ParkMode::InvalidateReady)
        .expect("park for /control");
    assert!(pool.is_parked());
    assert_eq!(pool.latest_seq(), 0);
    assert!(matches!(
        pool.try_acquire_write(AcquirePolicy::PreserveLatest),
        Err(FramePoolError::Parked)
    ));
    assert!(matches!(
        pool.pin_latest(),
        Err(FramePoolError::NoFrameReady)
    ));

    // Unpinned ready slot 1 became Free; pinned slot 0 became Stale (still readable!).
    assert_eq!(pool.slot_phase(1), Ok(SlotPhase::Free));
    assert_eq!(pool.slot_phase(0), Ok(SlotPhase::Stale));
    assert_eq!(pool.slot_pin_count(0), Ok(1));
    assert_jpeg_pattern(live_pin.as_slice(), 0x55, 64);

    // Dropping the live pin automatically transitions Stale -> Free!
    drop(live_pin);
    assert_eq!(pool.slot_phase(0), Ok(SlotPhase::Free));
    assert_eq!(pool.slot_pin_count(0), Ok(0));

    // Nested `begin_park` while a guard is live must return AlreadyParked.
    assert!(matches!(
        pool.begin_park(ParkMode::PreserveFrames),
        Err(FramePoolError::AlreadyParked)
    ));

    // Dropping/resuming `park_guard` allows Core 1 to resume publishing new frames.
    park_guard.resume().expect("resume");
    assert!(!pool.is_parked());

    // Two-phase park for OTA (`request_park` + `ParkMode::PreserveFrames`):
    // Core 1 sees `Parked` on commit and aborts cleanly, then Core 0 enters
    // `begin_park(PreserveFrames)`, keeping previously published frames intact
    // across drop-resume.
    {
        let mut w = pool
            .try_acquire_write(AcquirePolicy::PreserveLatest)
            .expect("pre-ota write");
        fill_jpeg_pattern(w.as_mut_slice(), 0x77, 90);
        assert_eq!(w.commit(90), Ok(3));
    }
    {
        let mut mid_frame = pool
            .try_acquire_write(AcquirePolicy::PreserveLatest)
            .expect("mid-frame lease before park");
        fill_jpeg_pattern(mid_frame.as_mut_slice(), 0x88, 64);
        pool.request_park();
        assert!(pool.is_parked());
        // Core 1 cannot commit while park is requested; lease aborts on error.
        assert_eq!(mid_frame.commit(64), Err(FramePoolError::Parked));
        assert!(!pool.is_writer_active());
    }
    {
        let _ota_guard = pool
            .begin_park(ParkMode::PreserveFrames)
            .expect("ota park after two-phase request_park");
        // Frame 3 remains readable during PreserveFrames park.
        let pin_ota = pool.pin_latest().expect("frame preserved across OTA park");
        assert_eq!(pin_ota.frame_seq(), 3);
        assert_jpeg_pattern(pin_ota.as_slice(), 0x77, 90);
        // `_ota_guard` drops here without calling `resume()`, auto-unparking.
    }
    assert!(!pool.is_parked());

    {
        let mut w = pool
            .try_acquire_write(AcquirePolicy::PreserveLatest)
            .expect("post-ota write");
        fill_jpeg_pattern(w.as_mut_slice(), 0x99, 96);
        assert_eq!(w.commit(96), Ok(4));
    }
    let fresh = pool.pin_latest().expect("fresh post-ota frame");
    assert_eq!(fresh.frame_seq(), 4);
    assert_eq!(fresh.len(), 96);
    assert!(!fresh.is_empty());
    assert_jpeg_pattern(fresh.as_slice(), 0x99, 96);
}

#[test]
fn test_pin_limit_and_align_cache_span() {
    let mut s0 = AlignedSlot::<64>::new();
    let mut s1 = AlignedSlot::<64>::new();
    let mut s2 = AlignedSlot::<64>::new();
    let mut s3 = AlignedSlot::<64>::new();
    let pool = ZeroCopyFramePool::new(
        [
            s0.as_mut_slice(),
            s1.as_mut_slice(),
            s2.as_mut_slice(),
            s3.as_mut_slice(),
        ],
        NoopFrameCacheSync,
    )
    .expect("pool");
    let _ = pool
        .seed_frame(&[0xFF, 0xD8, 0x01, 0xFF, 0xD9])
        .expect("seed");

    let mut pins = Vec::with_capacity(usize::from(MAX_SLOT_PINS));
    for _ in 0..MAX_SLOT_PINS {
        pins.push(pool.pin_latest().expect("pin within limit"));
    }
    assert_eq!(pool.slot_pin_count(0), Ok(MAX_SLOT_PINS));
    assert!(matches!(
        pool.pin_latest(),
        Err(FramePoolError::PinLimitReached)
    ));
    drop(pins);
    assert_eq!(pool.slot_pin_count(0), Ok(0));

    // Out-of-bounds slot index checks.
    assert_eq!(
        pool.slot_phase(POOL_SLOTS),
        Err(FramePoolError::InvalidSlotIndex)
    );
    assert_eq!(
        pool.slot_pin_count(POOL_SLOTS),
        Err(FramePoolError::InvalidSlotIndex)
    );

    // Cache-line alignment helper (32-byte classic ESP32 line size).
    assert_eq!(SLOT_ALIGNMENT, 4);
    assert_eq!(DEFAULT_CACHE_LINE_BYTES, 32);
    assert_eq!(
        align_cache_span(0x3F80_0005, 100, 32),
        Ok((0x3F80_0000, 128))
    );
    assert_eq!(align_cache_span(0x3F80_0020, 64, 32), Ok((0x3F80_0020, 64)));
    assert_eq!(
        align_cache_span(0x3F80_0000, 0, 32),
        Err(FramePoolError::InvalidFrameLength)
    );
    assert_eq!(
        align_cache_span(0x3F80_0000, 32, 30),
        Err(FramePoolError::InvalidFrameLength)
    );
    assert_eq!(
        align_cache_span(usize::MAX - 8, 32, 32),
        Err(FramePoolError::InvalidFrameLength)
    );
}

#[test]
fn test_multithreaded_miri_concurrent_producer_p81_and_p80_zero_ub() {
    // Runs under `cargo +nightly miri test` to prove strict Stacked/Tree Borrows
    // soundness and zero data races across concurrent Core 1 writes and
    // simultaneous Core 0 Port 81 + Port 80 pins.
    const TOTAL_FRAMES: u32 = 32;
    const SLOT_BYTES: usize = 256;

    let mut s0 = AlignedSlot::<SLOT_BYTES>::new();
    let mut s1 = AlignedSlot::<SLOT_BYTES>::new();
    let mut s2 = AlignedSlot::<SLOT_BYTES>::new();
    let mut s3 = AlignedSlot::<SLOT_BYTES>::new();

    let pool = ZeroCopyFramePool::new(
        [
            s0.as_mut_slice(),
            s1.as_mut_slice(),
            s2.as_mut_slice(),
            s3.as_mut_slice(),
        ],
        CoherentFenceCacheSync,
    )
    .expect("create pool");

    let producer_done = AtomicBool::new(false);
    let p81_reads = AtomicUsize::new(0);
    let p80_reads = AtomicUsize::new(0);

    thread::scope(|scope| {
        let producer = scope.spawn(|| {
            for frame_num in 1..=TOTAL_FRAMES {
                let mut lease = loop {
                    match pool.try_acquire_write(AcquirePolicy::PreserveLatest) {
                        Ok(l) => break l,
                        Err(FramePoolError::AllSlotsBusy) => thread::yield_now(),
                        Err(other) => panic!("unexpected acquire error: {other:?}"),
                    }
                };
                let len = 32 + ((frame_num as usize % 8) * 16);
                let tag = (frame_num & 0xFF) as u8;
                fill_jpeg_pattern(lease.as_mut_slice(), tag, len);
                // Store exact sequence in bytes 2..6 to verify cross-thread consistency.
                lease.as_mut_slice()[2..6].copy_from_slice(&frame_num.to_le_bytes());
                let seq = lease.commit(len).expect("commit frame");
                assert_eq!(seq, frame_num);
                if frame_num % 4 == 0 {
                    thread::yield_now();
                }
            }
            producer_done.store(true, Ordering::Release);
        });

        let p81_reader = scope.spawn(|| {
            let mut last_seq = 0u32;
            loop {
                if let Ok(Some(pin)) = pool.pin_if_newer(last_seq) {
                    let bytes = pin.as_slice();
                    let seq = pin.frame_seq();
                    assert!(seq > last_seq);
                    assert_eq!(&bytes[..2], &[0xFF, 0xD8]);
                    assert_eq!(&bytes[bytes.len() - 2..], &[0xFF, 0xD9]);
                    let embedded = u32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]);
                    assert_eq!(embedded, seq);
                    let expected_tag = (seq & 0xFF) as u8;
                    for &b in &bytes[6..bytes.len() - 2] {
                        assert_eq!(b, expected_tag);
                    }
                    last_seq = seq;
                    p81_reads.fetch_add(1, Ordering::Relaxed);
                    // Hold pin briefly across yield to overlap with Core 1 & P80.
                    thread::yield_now();
                    drop(pin);
                } else if producer_done.load(Ordering::Acquire) && pool.latest_seq() == last_seq {
                    break;
                } else {
                    thread::yield_now();
                }
            }
        });

        let p80_reader = scope.spawn(|| loop {
            if let Ok(pin) = pool.pin_latest() {
                let bytes = pin.as_slice();
                let seq = pin.frame_seq();
                assert_eq!(&bytes[..2], &[0xFF, 0xD8]);
                assert_eq!(&bytes[bytes.len() - 2..], &[0xFF, 0xD9]);
                let embedded = u32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]);
                assert_eq!(embedded, seq);
                let expected_tag = (seq & 0xFF) as u8;
                for &b in &bytes[6..bytes.len() - 2] {
                    assert_eq!(b, expected_tag);
                }
                p80_reads.fetch_add(1, Ordering::Relaxed);
                thread::yield_now();
                drop(pin);
            }
            if producer_done.load(Ordering::Acquire) && p80_reads.load(Ordering::Relaxed) >= 4 {
                break;
            }
            thread::yield_now();
        });

        producer.join().expect("producer join");
        p81_reader.join().expect("p81 join");
        p80_reader.join().expect("p80 join");
    });

    assert!(p81_reads.load(Ordering::Relaxed) >= 1);
    assert!(p80_reads.load(Ordering::Relaxed) >= 4);
    let stats = pool.stats();
    assert_eq!(stats.frames_committed, TOTAL_FRAMES);
    assert_eq!(stats.frames_aborted, 0);
    assert_eq!(stats.active_pins, 0);
    assert_eq!(stats.pins_acquired, stats.pins_released);
    assert_eq!(stats.latest_seq, TOTAL_FRAMES);
}

#[test]
fn test_multithreaded_miri_park_invalidate_with_live_readers_and_reclaim() {
    // Exercises two-phase Core 1 park + `ParkMode::InvalidateReady` while Core 0
    // holds a live pin on a stale slot, verifying zero UB and zero slot/pin leaks.
    let mut s0 = AlignedSlot::<128>::new();
    let mut s1 = AlignedSlot::<128>::new();
    let mut s2 = AlignedSlot::<128>::new();
    let mut s3 = AlignedSlot::<128>::new();

    let pool = ZeroCopyFramePool::new(
        [
            s0.as_mut_slice(),
            s1.as_mut_slice(),
            s2.as_mut_slice(),
            s3.as_mut_slice(),
        ],
        RecordingCacheSync::default(),
    )
    .expect("create pool");

    let stop_producer = AtomicBool::new(false);
    let producer_parked_ack = AtomicBool::new(false);
    let resume_producer = AtomicBool::new(false);

    thread::scope(|scope| {
        let producer = scope.spawn(|| {
            let mut next_tag = 1u8;
            while !stop_producer.load(Ordering::Acquire) {
                if pool.is_parked() {
                    producer_parked_ack.store(true, Ordering::Release);
                    while !resume_producer.load(Ordering::Acquire) {
                        thread::yield_now();
                    }
                    continue;
                }
                match pool.try_acquire_write(AcquirePolicy::ReclaimLatestIfNeeded) {
                    Ok(mut lease) => {
                        fill_jpeg_pattern(lease.as_mut_slice(), next_tag, 48);
                        match lease.commit(48) {
                            Ok(_) => {
                                next_tag = next_tag.wrapping_add(1).max(1);
                            }
                            Err(FramePoolError::Parked) => {}
                            Err(other) => panic!("unexpected commit error: {other:?}"),
                        }
                    }
                    Err(FramePoolError::Parked | FramePoolError::AllSlotsBusy) => {}
                    Err(other) => panic!("unexpected acquire error: {other:?}"),
                }
                thread::yield_now();
            }
        });

        // Wait until producer publishes at least one frame.
        let held_pin = loop {
            if let Ok(pin) = pool.pin_latest() {
                break pin;
            }
            thread::yield_now();
        };
        let held_slot = held_pin.slot_index();
        let held_tag = held_pin.as_slice()[2];

        // Request park, wait for producer ack, invalidate ready slots while pin is live.
        pool.request_park();
        while !producer_parked_ack.load(Ordering::Acquire) {
            thread::yield_now();
        }
        {
            let guard = pool
                .begin_park(ParkMode::InvalidateReady)
                .expect("park after producer ack");
            assert_eq!(pool.slot_phase(held_slot), Ok(SlotPhase::Stale));
            assert_jpeg_pattern(held_pin.as_slice(), held_tag, 48);
            drop(held_pin);
            assert_eq!(pool.slot_phase(held_slot), Ok(SlotPhase::Free));
            guard.resume().expect("resume");
        }
        resume_producer.store(true, Ordering::Release);

        // Wait for at least one fresh frame after resume, then stop producer.
        let post_pin = loop {
            if let Ok(pin) = pool.pin_latest() {
                break pin;
            }
            thread::yield_now();
        };
        assert_eq!(post_pin.len(), 48);
        assert_eq!(&post_pin.as_slice()[..2], &[0xFF, 0xD8]);
        drop(post_pin);

        stop_producer.store(true, Ordering::Release);
        producer.join().expect("producer join");
    });

    let stats = pool.stats();
    assert_eq!(stats.active_pins, 0);
    assert_eq!(stats.pins_acquired, stats.pins_released);
    assert_eq!(pool.cache_sync().quiesces.load(Ordering::Acquire), 1);
    assert!(pool.cache_sync().producer_publishes.load(Ordering::Acquire) >= 2);
}

#[test]
fn test_multithreaded_miri_write_vs_park_mutual_exclusion() {
    // Directly races `try_acquire_write` on Core 1 against `begin_park` on
    // Core 0 across two threads synchronized by a per-round barrier under Miri
    // and host multi-core Linux, proving `WriteSlotLease` and `PoolParkGuard`
    // never coexist.
    const ROUNDS: usize = 24;

    let mut s0 = AlignedSlot::<64>::new();
    let mut s1 = AlignedSlot::<64>::new();
    let mut s2 = AlignedSlot::<64>::new();
    let mut s3 = AlignedSlot::<64>::new();

    let pool = ZeroCopyFramePool::new(
        [
            s0.as_mut_slice(),
            s1.as_mut_slice(),
            s2.as_mut_slice(),
            s3.as_mut_slice(),
        ],
        CoherentFenceCacheSync,
    )
    .expect("create pool");

    let barrier = Barrier::new(2);
    let lease_held = AtomicBool::new(false);
    let park_held = AtomicBool::new(false);
    let writes_ok = AtomicUsize::new(0);
    let parks_ok = AtomicUsize::new(0);

    thread::scope(|scope| {
        let writer = scope.spawn(|| {
            for round in 0..ROUNDS {
                let _ = barrier.wait();
                loop {
                    match pool.try_acquire_write(AcquirePolicy::PreserveLatest) {
                        Ok(mut lease) => {
                            assert!(
                                !park_held.load(Ordering::Acquire),
                                "WriteSlotLease coexisted with PoolParkGuard"
                            );
                            lease_held.store(true, Ordering::Release);
                            fill_jpeg_pattern(lease.as_mut_slice(), (round as u8).max(1), 32);
                            thread::yield_now();
                            assert!(
                                !park_held.load(Ordering::Acquire),
                                "PoolParkGuard entered while WriteSlotLease was live"
                            );
                            lease_held.store(false, Ordering::Release);
                            let _ = lease.commit(32);
                            writes_ok.fetch_add(1, Ordering::Relaxed);
                            break;
                        }
                        Err(FramePoolError::Parked) => {
                            thread::yield_now();
                        }
                        Err(other) => panic!("unexpected acquire error: {other:?}"),
                    }
                }
            }
        });

        let parker = scope.spawn(|| {
            for round in 0..ROUNDS {
                let mode = if round % 2 == 0 {
                    ParkMode::PreserveFrames
                } else {
                    ParkMode::InvalidateReady
                };
                let _ = barrier.wait();
                loop {
                    match pool.begin_park(mode) {
                        Ok(guard) => {
                            assert!(
                                !lease_held.load(Ordering::Acquire),
                                "PoolParkGuard coexisted with WriteSlotLease"
                            );
                            assert!(!pool.is_writer_active());
                            park_held.store(true, Ordering::Release);
                            thread::yield_now();
                            assert!(
                                !lease_held.load(Ordering::Acquire),
                                "WriteSlotLease acquired while PoolParkGuard was live"
                            );
                            park_held.store(false, Ordering::Release);
                            guard.resume().expect("resume park guard");
                            parks_ok.fetch_add(1, Ordering::Relaxed);
                            break;
                        }
                        Err(FramePoolError::WriterBusy) => {
                            thread::yield_now();
                        }
                        Err(other) => panic!("unexpected park error: {other:?}"),
                    }
                }
            }
        });

        writer.join().expect("writer join");
        parker.join().expect("parker join");
    });

    assert_eq!(writes_ok.load(Ordering::Relaxed), ROUNDS);
    assert_eq!(parks_ok.load(Ordering::Relaxed), ROUNDS);
    assert!(!pool.is_parked());
    assert!(!pool.is_writer_active());
    let stats = pool.stats();
    assert_eq!(stats.active_pins, 0);
}
