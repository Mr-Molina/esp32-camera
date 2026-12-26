//! Lock-free Single-Producer Single-Consumer (SPSC) ring buffer for Core 1
//! JPEG chunk streaming.
//!
//! Provides bounded, non-blocking chunk queues between Core 0 / DMA frame
//! capture and Core 1 HTTP MJPEG streamer tasks.

// JUSTIFICATION: Lock-free SPSC inter-core queue requires UnsafeCell & Sync.
#![allow(unsafe_code)]

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

/// Maximum payload bytes carried by each chunk slot in the SPSC ring.
pub const JPEG_SPSC_CHUNK_BYTES: usize = 1024;

/// SPSC frame flag: Start-of-Frame (first chunk of a frame).
pub const SPSC_FLAG_SOF: u8 = 0x01;

/// SPSC frame flag: End-of-Frame (final chunk of a frame; may be folded onto
/// the final non-empty chunk, or combined with [`SPSC_FLAG_SOF`] on a
/// single-chunk frame).
pub const SPSC_FLAG_EOF: u8 = 0x02;

/// SPSC frame flag: Abort / drop indicator for an interrupted frame.
pub const SPSC_FLAG_ABORT: u8 = 0x04;

/// Slot storing a single chunk of JPEG stream data in the SPSC ring.
#[repr(C, align(4))]
pub struct JpegSpscSlot {
    /// Payload storage.
    pub data: [u8; JPEG_SPSC_CHUNK_BYTES],
    /// Valid payload length in `data`.
    pub len: u16,
    /// Frame boundary and status flags (`SOF`, `EOF`, `ABORT`).
    pub flags: u8,
    /// Explicit padding to maintain 4-byte boundary.
    pub pad: u8,
}

impl JpegSpscSlot {
    /// Zero-initialized constant instance placed in `.bss` (NOBITS).
    pub const ZERO: Self = Self {
        data: [0; JPEG_SPSC_CHUNK_BYTES],
        len: 0,
        flags: 0,
        pad: 0,
    };
}

/// RAII guard clearing the consumer active flag on scope exit or unwind.
struct ConsumerActiveGuard<'a>(&'a AtomicBool);

impl Drop for ConsumerActiveGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// RAII guard committing the batched consumer `tail` once and clearing
/// `consumer_active` on batch exit or unwind.
struct BatchConsumerGuard<'a> {
    tail_atomic: &'a AtomicUsize,
    consumer_active: &'a AtomicBool,
    tail: usize,
    consumed: bool,
}

impl Drop for BatchConsumerGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        if self.consumed {
            self.tail_atomic.store(self.tail, Ordering::Release);
        }
        self.consumer_active.store(false, Ordering::Release);
    }
}

/// Bounded lock-free SPSC ring buffer for inter-core JPEG streaming.
pub struct Core1JpegSpsc<const SLOTS: usize> {
    head: AtomicUsize,
    tail: AtomicUsize,
    consumer_active: AtomicBool,
    frames_pushed: AtomicU32,
    frames_dropped: AtomicU32,
    slots: [UnsafeCell<JpegSpscSlot>; SLOTS],
}

// JUSTIFICATION: Dual-core SPSC queue synchronizes via acquire/release atomics.
// SAFETY:
// 1. Alignment & Non-null: All internal slots are aligned to 4 bytes in array.
// 2. Memory layout & Bounds: Array length is fixed at `SLOTS`.
// 3. Provenance & Initialization: All slots zero-initialized at const creation.
// 4. Disjoint access & Aliasing: Producer only accesses slot `head`; consumer
//    only accesses slot `tail`. When `head == tail`, queue is empty.
// 5. Atomic synchronization: Head and tail updates use Release stores and
//    Acquire loads to ensure memory ordering between cores.
// 6. Panic freedom & no_std safety: Const assertions guarantee power-of-two.
unsafe impl<const SLOTS: usize> Sync for Core1JpegSpsc<SLOTS> {}

impl<const SLOTS: usize> Core1JpegSpsc<SLOTS> {
    /// Creates a new `Core1JpegSpsc` ring buffer.
    ///
    /// # Panics
    ///
    /// Panics at compile time if `SLOTS < 4` or `SLOTS` is not a power of two.
    #[must_use]
    pub const fn new() -> Self {
        assert!(
            SLOTS >= 4 && SLOTS.is_power_of_two(),
            "SLOTS must be a power of two >= 4"
        );
        Self {
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            consumer_active: AtomicBool::new(false),
            frames_pushed: AtomicU32::new(0),
            frames_dropped: AtomicU32::new(0),
            slots: [const { UnsafeCell::new(JpegSpscSlot::ZERO) }; SLOTS],
        }
    }

    /// Pushes a single chunk into the ring buffer.
    ///
    /// Returns `true` if successfully enqueued, or `false` if the chunk exceeds
    /// `JPEG_SPSC_CHUNK_BYTES` or the ring is full.
    ///
    /// # Safety
    ///
    /// Must only be called by the designated single producer thread / core.
    // JUSTIFICATION: Lock-free single-producer single-consumer ring queue.
    // SAFETY:
    // 1. Alignment & Non-null: `self.slots[head]` is an inline array element,
    //    guaranteed 4-byte aligned and non-null by `#[repr(C, align(4))]`.
    // 2. Memory layout & Bounds: `head < SLOTS` is guaranteed by `head & mask`,
    //    so the slice index never exceeds `SLOTS`.
    // 3. Provenance & Initialization: `self.slots` is initialized in `.bss` or
    //    via `JpegSpscSlot::ZERO` and remains valid for lifetime of `self`.
    // 4. Disjoint access & Aliasing: The producer exclusively accesses the slot
    //    at index `head` because `next_head != tail` ensures consumer is not
    //    reading `self.slots[head]`.
    // 5. Atomic synchronization: Producer writes slot data before updating
    //    `self.head` with `Ordering::Release`, synchronizing with consumer
    //    `Ordering::Acquire`.
    // 6. Panic freedom & no_std safety: Slicing is bounded by `chunk.len() <=
    //    JPEG_SPSC_CHUNK_BYTES`, preventing panics.
    pub unsafe fn push_chunk(&self, chunk: &[u8], flags: u8) -> bool {
        if chunk.len() > JPEG_SPSC_CHUNK_BYTES {
            return false;
        }
        let mask = SLOTS - 1;
        let head = self.head.load(Ordering::Relaxed);
        let next_head = (head + 1) & mask;
        if next_head == self.tail.load(Ordering::Acquire) {
            return false;
        }
        let slot_ptr = self.slots[head].get();
        let chunk_len = chunk.len();
        // JUSTIFICATION: Producer writes exclusively to slot at `head`.
        // SAFETY: `next_head != tail` guarantees consumer is not reading slot.
        unsafe {
            let slot = &mut *slot_ptr;
            slot.data[..chunk_len].copy_from_slice(chunk);
            slot.len = chunk_len as u16;
            slot.flags = flags;
        }
        self.head.store(next_head, Ordering::Release);
        true
    }

    /// Returns a clamped payload slice view and flags for the slot at `tail`.
    ///
    /// # Safety
    ///
    /// Caller must hold `consumer_active`, ensure `tail < SLOTS`, and ensure
    /// `tail != head` (so the producer cannot concurrently write `tail`).
    #[inline]
    unsafe fn slot_view(&self, tail: usize) -> (&[u8], u8) {
        let slot_ptr = self.slots[tail].get();
        // JUSTIFICATION: Consumer borrows immutable view of slot at `tail`.
        // SAFETY: `consumer_active` blocks re-entrancy and `tail != head`.
        let slot = unsafe { &*slot_ptr };
        let clamped_len = usize::from(slot.len).min(JPEG_SPSC_CHUNK_BYTES);
        (&slot.data[..clamped_len], slot.flags)
    }

    /// Pops the next available chunk and passes its slice and flags to `f`.
    ///
    /// Returns `Some(res)` if a chunk was consumed, or `None` if empty or if
    /// another consumer call is already active (non-reentrant guard).
    ///
    /// # Safety
    ///
    /// Must only be called by the designated single consumer thread / core,
    /// and `f` must not invoke consumer methods re-entrantly.
    // JUSTIFICATION: Lock-free single-producer single-consumer ring queue.
    // SAFETY:
    // 1. Alignment & Non-null: `self.slots[tail]` is an inline array element,
    //    guaranteed 4-byte aligned and non-null by `#[repr(C, align(4))]`.
    // 2. Memory layout & Bounds: `tail < SLOTS` is guaranteed by `tail & mask`,
    //    so the slice index never exceeds `SLOTS`.
    // 3. Provenance & Initialization: Slot data was committed by producer
    //    prior to `head` store with `Ordering::Release`.
    // 4. Disjoint access & Aliasing: `consumer_active` CAS blocks concurrent
    //    or re-entrant consumer calls (`pop_with` / `pop_batch_with` /
    //    `reset_consumer`), and producer cannot overwrite `tail` until `tail`
    //    advances.
    // 5. Atomic synchronization: Consumer checks `head` via `Ordering::Acquire`
    //    before acquiring `consumer_active` (zero CAS/barriers on empty polls),
    //    re-verifies `tail != head` under the guard, and stores `tail` with
    //    `Ordering::Release`.
    // 6. Panic freedom & no_std safety: `len` is clamped to chunk capacity.
    pub unsafe fn pop_with<R>(&self, f: impl FnOnce(&[u8], u8) -> R) -> Option<R> {
        if self.tail.load(Ordering::Relaxed) == self.head.load(Ordering::Acquire) {
            return None;
        }
        if self
            .consumer_active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return None;
        }
        let _active_guard = ConsumerActiveGuard(&self.consumer_active);

        let tail = self.tail.load(Ordering::Relaxed);
        if tail == self.head.load(Ordering::Acquire) {
            return None;
        }
        // JUSTIFICATION: Read validated slot payload under active consumer guard.
        // SAFETY: `consumer_active` is held, `tail < SLOTS`, and `tail != head`.
        let res = unsafe {
            let (data, flags) = self.slot_view(tail);
            f(data, flags)
        };
        let mask = SLOTS - 1;
        let next_tail = (tail + 1) & mask;
        self.tail.store(next_tail, Ordering::Release);
        Some(res)
    }

    /// Pops up to `max_chunks` available chunks in FIFO order, passing each
    /// chunk slice and flags to `f`, and returns the number of chunks popped.
    ///
    /// Acquires `consumer_active` at most once per non-empty batch and commits
    /// `tail` with `Ordering::Release` once at batch end. Returns `0` with zero
    /// CAS barriers when `max_chunks == 0` or the ring is empty, or if another
    /// consumer call is already active.
    ///
    /// # Safety
    ///
    /// Must only be called by the designated single consumer thread / core,
    /// and `f` must not invoke consumer methods re-entrantly.
    // JUSTIFICATION: Batched lock-free SPSC drain amortizes atomic barriers.
    // SAFETY:
    // 1. Alignment & Non-null: Every `self.slots[tail]` is inline and
    //    4-byte aligned via `#[repr(C, align(4))]`.
    // 2. Memory layout & Bounds: `tail` wraps with `& (SLOTS - 1)` for
    //    power-of-two `SLOTS`, keeping `tail < SLOTS`.
    // 3. Provenance & Initialization: Producer commits slots prior to `head`
    //    `Release` store; consumer observes them via `head` `Acquire` load.
    // 4. Disjoint access & Aliasing: `consumer_active` CAS blocks concurrent
    //    or re-entrant consumer calls; keeping `self.tail` unchanged during
    //    the batch guarantees producer cannot overwrite any slot in the batch.
    // 5. Atomic synchronization: Empty polls exit on `head == tail` (`Acquire`)
    //    without CAS; non-empty batches commit `tail` (`Release`) once via
    //    `BatchConsumerGuard` before clearing `consumer_active`.
    // 6. Panic freedom & no_std safety: `slot_view` clamps payload length.
    pub unsafe fn pop_batch_with<F>(&self, max_chunks: usize, mut f: F) -> usize
    where
        F: FnMut(&[u8], u8),
    {
        if max_chunks == 0 {
            return 0;
        }
        if self.tail.load(Ordering::Relaxed) == self.head.load(Ordering::Acquire) {
            return 0;
        }
        if self
            .consumer_active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return 0;
        }

        let initial_tail = self.tail.load(Ordering::Relaxed);
        let mut guard = BatchConsumerGuard {
            tail_atomic: &self.tail,
            consumer_active: &self.consumer_active,
            tail: initial_tail,
            consumed: false,
        };

        let mut head = self.head.load(Ordering::Acquire);
        let mask = SLOTS - 1;
        let mut count = 0usize;

        while count < max_chunks {
            if guard.tail == head {
                head = self.head.load(Ordering::Acquire);
                if guard.tail == head {
                    break;
                }
            }
            // JUSTIFICATION: Read validated slot payload under batch guard.
            // SAFETY: `consumer_active` is held, `guard.tail < SLOTS`, and
            // `guard.tail != head` with `head` loaded via `Ordering::Acquire`.
            unsafe {
                let (data, flags) = self.slot_view(guard.tail);
                f(data, flags);
            }
            guard.tail = (guard.tail + 1) & mask;
            guard.consumed = true;
            count += 1;
        }

        count
    }

    /// Resets the consumer index to match current head, discarding pending
    /// items.
    ///
    /// If a consumer call is already active on this ring (re-entrancy or
    /// concurrent caller), this is a safe no-op to prevent `UnsafeCell`
    /// aliasing UB or backward `tail` rewind (`M-017` / `C3-001`).
    ///
    /// # Safety
    ///
    /// Must only be called by the designated single consumer thread / core
    /// while no `pop_with` closure is borrowing a slot.
    // JUSTIFICATION: Fast drain of obsolete JPEG chunks on stream abort.
    // SAFETY:
    // 1. Preconditions: Sole consumer core invokes reset outside `pop_with`.
    // 2. Aliasing: `consumer_active` CAS prevents racing with `pop_with`.
    // 3. Synchronization: `head` Acquire load paired with `tail` Release store.
    pub unsafe fn reset_consumer(&self) {
        if self
            .consumer_active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let _active_guard = ConsumerActiveGuard(&self.consumer_active);
        let head = self.head.load(Ordering::Acquire);
        self.tail.store(head, Ordering::Release);
    }

    /// Increments the total count of successfully queued full frames.
    pub fn record_frame_pushed(&self) {
        self.frames_pushed.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the total count of dropped or aborted frames.
    pub fn record_frame_dropped(&self) {
        self.frames_dropped.fetch_add(1, Ordering::Relaxed);
    }

    /// Returns the total number of frames pushed.
    #[must_use]
    pub fn frames_pushed(&self) -> u32 {
        self.frames_pushed.load(Ordering::Relaxed)
    }

    /// Returns the total number of frames dropped.
    #[must_use]
    pub fn frames_dropped(&self) -> u32 {
        self.frames_dropped.load(Ordering::Relaxed)
    }

    /// Returns `true` if the ring has no pending chunks.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tail.load(Ordering::Acquire) == self.head.load(Ordering::Acquire)
    }

    /// Returns the number of chunks currently queued for Core 0 consumption.
    #[must_use]
    pub fn pending_chunks(&self) -> usize {
        let head = self.head.load(Ordering::Acquire);
        let tail = self.tail.load(Ordering::Acquire);
        head.wrapping_sub(tail) & (SLOTS - 1)
    }

    /// Returns the maximum chunk capacity of this ring (`SLOTS - 1`).
    #[must_use]
    pub const fn capacity(&self) -> usize {
        SLOTS - 1
    }
}

impl<const SLOTS: usize> Default for Core1JpegSpsc<SLOTS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const SLOTS: usize> core::fmt::Debug for Core1JpegSpsc<SLOTS> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Core1JpegSpsc")
            .field("head", &self.head.load(Ordering::Relaxed))
            .field("tail", &self.tail.load(Ordering::Relaxed))
            .field("frames_pushed", &self.frames_pushed.load(Ordering::Relaxed))
            .field(
                "frames_dropped",
                &self.frames_dropped.load(Ordering::Relaxed),
            )
            .field("capacity", &(SLOTS - 1))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    #[test]
    fn test_spsc_ring_wraparound_25_chunks() {
        let ring = Core1JpegSpsc::<8>::new();
        assert_eq!(ring.capacity(), 7);
        assert!(ring.is_empty());

        for i in 0..25u8 {
            let chunk = [i; 32];
            let flags = if i == 0 {
                SPSC_FLAG_SOF
            } else if i == 24 {
                SPSC_FLAG_EOF
            } else {
                0
            };
            // SAFETY: Single thread in test context acts as exclusive producer.
            let ok = unsafe { ring.push_chunk(&chunk, flags) };
            assert!(ok, "push should succeed for chunk {i}");

            // SAFETY: Single thread in test context acts as exclusive consumer.
            let popped = unsafe {
                ring.pop_with(|data, f| {
                    assert_eq!(data, &chunk[..]);
                    assert_eq!(f, flags);
                    data[0]
                })
            };
            assert_eq!(popped, Some(i));
        }
        assert!(ring.is_empty());
    }

    #[test]
    fn test_spsc_ring_full_backpressure_and_counters() {
        let ring = Core1JpegSpsc::<8>::new();
        let payload = [0x5A; 128];

        for i in 0..7 {
            // SAFETY: Single producer in test context.
            let ok = unsafe { ring.push_chunk(&payload, 0) };
            assert!(ok, "slot {i} should push");
        }
        assert!(!ring.is_empty());

        // Ring is full (capacity is 7 for SLOTS=8)
        // SAFETY: Single producer in test context.
        let pushed_overflow = unsafe { ring.push_chunk(&payload, 0) };
        assert!(!pushed_overflow, "ring should reject when full");

        ring.record_frame_dropped();
        assert_eq!(ring.frames_dropped(), 1);

        // SAFETY: Drain consumer
        for _ in 0..7 {
            // SAFETY: Single consumer in test context.
            let res = unsafe { ring.pop_with(|_data, _flags| ()) };
            assert!(res.is_some());
        }
        assert!(ring.is_empty());

        ring.record_frame_pushed();
        assert_eq!(ring.frames_pushed(), 1);
    }

    #[test]
    fn test_spsc_ring_abort_marker_and_reset_consumer() {
        let ring = Core1JpegSpsc::<8>::new();
        let empty_chunk: [u8; 0] = [];

        // SAFETY: Single producer pushes zero-length abort marker.
        let ok = unsafe { ring.push_chunk(&empty_chunk, SPSC_FLAG_ABORT) };
        assert!(ok);

        // SAFETY: Single consumer inspects abort marker.
        let seen_abort = unsafe {
            ring.pop_with(|data, flags| {
                assert_eq!(data.len(), 0);
                (flags & SPSC_FLAG_ABORT) != 0
            })
        };
        assert_eq!(seen_abort, Some(true));
        assert!(ring.is_empty());

        // Test reset_consumer
        for _ in 0..3 {
            // JUSTIFICATION: Single-threaded test producer push.
            // SAFETY: Single producer in test context.
            let _ = unsafe { ring.push_chunk(&[0x11; 16], 0) };
        }
        assert!(!ring.is_empty());
        // JUSTIFICATION: Single-threaded test consumer reset.
        // SAFETY: Single consumer outside `pop_with` in test context.
        unsafe {
            ring.reset_consumer();
        }
        assert!(ring.is_empty());
    }

    #[test]
    fn test_spsc_reentrant_reset_and_pop_blocked_during_pop_with() {
        let ring = Core1JpegSpsc::<8>::new();
        for i in 1..=3u8 {
            // JUSTIFICATION: Single-threaded test producer push.
            // SAFETY: Single producer in test context.
            assert!(unsafe { ring.push_chunk(&[i; 8], 0) });
        }

        // JUSTIFICATION: Verify re-entrant consumer calls cannot alias/rewind.
        // SAFETY: Single consumer in test context; re-entrant guard blocks
        // nested access cleanly without UB.
        let first = unsafe {
            ring.pop_with(|data, _| {
                // Re-entrant reset_consumer must be a no-op.
                ring.reset_consumer();
                // Re-entrant pop_with must return None.
                assert!(ring.pop_with(|_, _| 99u8).is_none());
                data[0]
            })
        };
        assert_eq!(first, Some(1));
        assert!(!ring.is_empty());

        // Remaining chunks 2 and 3 must still be intact in order.
        for expected in [2u8, 3u8] {
            // JUSTIFICATION: Single-threaded test consumer pop.
            // SAFETY: Single consumer in test context.
            let got = unsafe { ring.pop_with(|d, _| d[0]) };
            assert_eq!(got, Some(expected));
        }
        assert!(ring.is_empty());
    }

    #[test]
    fn test_spsc_empty_poll_leaves_consumer_inactive() {
        let ring = Core1JpegSpsc::<8>::new();
        assert!(ring.is_empty());

        // JUSTIFICATION: Single-threaded test consumer empty poll.
        // SAFETY: Single consumer in test context.
        let popped = unsafe { ring.pop_with(|_, _| 1u8) };
        assert_eq!(popped, None);
        assert!(!ring.consumer_active.load(Ordering::Relaxed));

        // JUSTIFICATION: Single-threaded test consumer empty batch poll.
        // SAFETY: Single consumer in test context.
        let batch_count = unsafe { ring.pop_batch_with(8, |_, _| {}) };
        assert_eq!(batch_count, 0);
        assert!(!ring.consumer_active.load(Ordering::Relaxed));
    }

    #[test]
    fn test_spsc_pop_batch_with_wraparound_limit_and_reentrancy() {
        let ring = Core1JpegSpsc::<8>::new();
        for i in 1..=5u8 {
            let flags = if i == 1 { SPSC_FLAG_SOF } else { 0 };
            // JUSTIFICATION: Single-threaded test producer push.
            // SAFETY: Single producer in test context.
            assert!(unsafe { ring.push_chunk(&[i; 12], flags) });
        }

        // max_chunks == 0 leaves everything untouched.
        // JUSTIFICATION: Single-threaded test consumer zero-max batch.
        // SAFETY: Single consumer in test context.
        let zero_popped = unsafe { ring.pop_batch_with(0, |_, _| panic!("must not run")) };
        assert_eq!(zero_popped, 0);

        let mut seen = [(0u8, 0usize, 0u8); 8];
        let mut seen_len = 0usize;
        // JUSTIFICATION: Single-threaded test consumer partial batch.
        // SAFETY: Single consumer in test context.
        let first_batch = unsafe {
            ring.pop_batch_with(3, |data, flags| {
                seen[seen_len] = (data[0], data.len(), flags);
                seen_len += 1;
            })
        };
        assert_eq!(first_batch, 3);
        assert_eq!(
            &seen[..seen_len],
            &[(1, 12, SPSC_FLAG_SOF), (2, 12, 0), (3, 12, 0)]
        );
        assert!(!ring.is_empty());

        // Push 4 more chunks (6..=9) wrapping around the 8-slot ring.
        for i in 6..=9u8 {
            let flags = if i == 9 { SPSC_FLAG_EOF } else { 0 };
            // JUSTIFICATION: Single-threaded test producer push.
            // SAFETY: Single producer in test context.
            assert!(unsafe { ring.push_chunk(&[i; 8], flags) });
        }

        seen_len = 0;
        // JUSTIFICATION: Single-threaded test consumer batch drain across wrap.
        // SAFETY: Single consumer in test context.
        let second_batch = unsafe {
            ring.pop_batch_with(16, |data, flags| {
                seen[seen_len] = (data[0], data.len(), flags);
                seen_len += 1;
                // Re-entrant consumer calls inside batch closure must be blocked.
                ring.reset_consumer();
                assert!(ring.pop_with(|_, _| 42u8).is_none());
                assert_eq!(ring.pop_batch_with(4, |_, _| {}), 0);
            })
        };
        assert_eq!(second_batch, 6);
        assert_eq!(
            &seen[..seen_len],
            &[
                (4, 12, 0),
                (5, 12, 0),
                (6, 8, 0),
                (7, 8, 0),
                (8, 8, 0),
                (9, 8, SPSC_FLAG_EOF),
            ]
        );
        assert!(ring.is_empty());
        assert!(!ring.consumer_active.load(Ordering::Relaxed));
    }

    #[test]
    fn test_spsc_push_chunk_oversized_and_folded_eof_boundary() {
        let ring = Core1JpegSpsc::<8>::new();

        // 1025-byte chunk (> JPEG_SPSC_CHUNK_BYTES) must be rejected without mutating ring.
        let oversized = [0xABu8; JPEG_SPSC_CHUNK_BYTES + 1];
        // JUSTIFICATION: Single-threaded boundary test for oversized chunk rejection.
        // SAFETY: Single producer in test context.
        assert!(!unsafe { ring.push_chunk(&oversized, SPSC_FLAG_SOF) });
        assert!(ring.is_empty());

        // Exact JPEG_SPSC_CHUNK_BYTES (1024 B) chunk with folded SOF|EOF must succeed.
        let exact = [0x5Cu8; JPEG_SPSC_CHUNK_BYTES];
        // JUSTIFICATION: Single-threaded boundary test for exact-capacity folded chunk.
        // SAFETY: Single producer in test context.
        assert!(unsafe { ring.push_chunk(&exact, SPSC_FLAG_SOF | SPSC_FLAG_EOF) });

        // JUSTIFICATION: Single-threaded consumer verifies folded SOF|EOF single-chunk frame.
        // SAFETY: Single consumer in test context.
        let popped = unsafe {
            ring.pop_with(|data, flags| {
                assert_eq!(data.len(), JPEG_SPSC_CHUNK_BYTES);
                assert_eq!(data, &exact[..]);
                assert_eq!(flags, SPSC_FLAG_SOF | SPSC_FLAG_EOF);
                true
            })
        };
        assert_eq!(popped, Some(true));
        assert!(ring.is_empty());
    }

    #[test]
    fn test_spsc_concurrent_64k_hd_multi_chunk_wraparound() {
        const HD_FRAME_BYTES: usize = 65_536;
        const CHUNK_COUNT: usize = HD_FRAME_BYTES / JPEG_SPSC_CHUNK_BYTES;
        const FRAMES: usize = 3;

        let ring = Core1JpegSpsc::<32>::new();
        let mut expected_frame = alloc::boxed::Box::new([0u8; HD_FRAME_BYTES]);
        for (idx, byte) in expected_frame.iter_mut().enumerate() {
            *byte = (idx.wrapping_mul(31) ^ (idx >> 8)) as u8;
        }
        expected_frame[0..2].copy_from_slice(&[0xFF, 0xD8]);
        expected_frame[HD_FRAME_BYTES - 2..HD_FRAME_BYTES].copy_from_slice(&[0xFF, 0xD9]);

        std::thread::scope(|scope| {
            let producer = scope.spawn(|| {
                for frame_idx in 0..FRAMES {
                    let tag = frame_idx as u8;
                    for chunk_idx in 0..CHUNK_COUNT {
                        let start = chunk_idx * JPEG_SPSC_CHUNK_BYTES;
                        let end = start + JPEG_SPSC_CHUNK_BYTES;
                        let mut chunk = [0u8; JPEG_SPSC_CHUNK_BYTES];
                        chunk.copy_from_slice(&expected_frame[start..end]);
                        if chunk_idx > 0 && chunk_idx + 1 < CHUNK_COUNT {
                            chunk[0] ^= tag;
                        }
                        let mut flags = 0u8;
                        if chunk_idx == 0 {
                            flags |= SPSC_FLAG_SOF;
                        }
                        if chunk_idx + 1 == CHUNK_COUNT {
                            flags |= SPSC_FLAG_EOF;
                        }
                        loop {
                            // JUSTIFICATION: Dedicated producer thread in scoped SPSC test.
                            // SAFETY: Only this thread calls `push_chunk` on `ring`.
                            if unsafe { ring.push_chunk(&chunk, flags) } {
                                break;
                            }
                            std::thread::yield_now();
                        }
                    }
                    ring.record_frame_pushed();
                }
            });

            let consumer = scope.spawn(|| {
                let mut assembled = alloc::boxed::Box::new([0u8; HD_FRAME_BYTES]);
                let mut write_len = 0usize;
                let mut in_frame = false;
                let mut completed_frames = 0usize;
                let mut empty_chunks = 0usize;

                while completed_frames < FRAMES {
                    // JUSTIFICATION: Dedicated consumer thread in scoped SPSC test.
                    // SAFETY: Only this thread calls `pop_batch_with` on `ring`.
                    let popped = unsafe {
                        ring.pop_batch_with(16, |chunk, flags| {
                            if chunk.is_empty() {
                                empty_chunks += 1;
                            }
                            if (flags & SPSC_FLAG_SOF) != 0 {
                                write_len = 0;
                                in_frame = true;
                            }
                            if in_frame && !chunk.is_empty() {
                                assembled[write_len..write_len + chunk.len()]
                                    .copy_from_slice(chunk);
                                write_len += chunk.len();
                            }
                            if (flags & SPSC_FLAG_EOF) != 0 && in_frame {
                                assert_eq!(write_len, HD_FRAME_BYTES);
                                assert!(
                                    !chunk.is_empty(),
                                    "EOF must be folded onto non-empty chunk"
                                );
                                let tag = completed_frames as u8;
                                assert_eq!(&assembled[..2], &[0xFF, 0xD8]);
                                assert_eq!(&assembled[HD_FRAME_BYTES - 2..], &[0xFF, 0xD9]);
                                for chunk_idx in 0..CHUNK_COUNT {
                                    let pos = chunk_idx * JPEG_SPSC_CHUNK_BYTES;
                                    if chunk_idx > 0 && chunk_idx + 1 < CHUNK_COUNT {
                                        assert_eq!(assembled[pos], expected_frame[pos] ^ tag);
                                        assert_eq!(
                                            &assembled[pos + 1..pos + JPEG_SPSC_CHUNK_BYTES],
                                            &expected_frame[pos + 1..pos + JPEG_SPSC_CHUNK_BYTES]
                                        );
                                    } else {
                                        assert_eq!(
                                            &assembled[pos..pos + JPEG_SPSC_CHUNK_BYTES],
                                            &expected_frame[pos..pos + JPEG_SPSC_CHUNK_BYTES]
                                        );
                                    }
                                }
                                completed_frames += 1;
                                in_frame = false;
                                write_len = 0;
                            }
                        })
                    };
                    if popped == 0 {
                        std::thread::yield_now();
                    }
                }
                assert_eq!(empty_chunks, 0);
            });

            producer.join().expect("producer thread completes");
            consumer.join().expect("consumer thread completes");
        });

        assert_eq!(ring.frames_pushed(), FRAMES as u32);
        assert!(ring.is_empty());
    }
}
