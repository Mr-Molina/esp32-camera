//! Lock-free, zero-heap `#![no_std]` 4-slot PSRAM frame handle pool for
//! dual-core ESP32 (`APP_CPU` producer / `PRO_CPU` consumer) MJPEG streaming.
//!
//! # Classic ESP32 (rev v3.0) Dual-Core PSRAM Cache-Coherency Audit
//!
//! Classic Xtensa LX6 ESP32 (rev v3.0) attaches 4 MiB external Quad-SPI PSRAM
//! at `0x3F80_0000..0x3FC0_0000` through two 32 KiB, 2-way set-associative,
//! 32-byte-line **write-back** caches (`POOL0` for `PRO_CPU` / Core 0 and
//! `POOL1` for `APP_CPU` / Core 1) sharing the `SPI0` bus arbiter with Flash:
//!
//! 1. **`PsramVaddrMode::Normal` (`DPORT_*_DRAM_HL=0`, `DRAM_SPLIT=0`) is NOT
//!    coherent across cores.** `POOL0` and `POOL1` cache identical virtual
//!    addresses independently. Classic ESP32 lacks per-address ROM write-back
//!    (`Cache_WriteBack_Addr` exists only on ESP32-S2/S3); ROM `Cache_Flush`
//!    discards dirty lines unless the full 32 KiB cache is evicted via 64 KiB
//!    of PSRAM reads (`esp_psram_extram_writeback_cache`). Because
//!    `FwWifiDriver` (~214 KiB) and smoltcp TCP rings (1,080 KiB) reside in
//!    PSRAM on Core 0, per-frame `Cache_Flush(0)` under `Normal` mode risks
//!    corrupting Core 0 PSRAM state or stalling `SPI0` by 128 KiB/frame.
//! 2. **`PsramVaddrMode::EvenOdd` (`DPORT_*_DRAM_SPLIT=1`, recommended) or
//!    `LowHigh` (`DPORT_*_DRAM_HL=1`) is hardware-coherent across cores.** In
//!    `EvenOdd`, `POOL0` caches all even 32-byte PSRAM lines and `POOL1`
//!    caches all odd 32-byte lines for *both* cores, so each line lives in at
//!    most one pool. Standard Xtensa `memw` (`Acquire`/`Release`) fences in
//!    [`CoherentFenceCacheSync`] guarantee full cross-core visibility with
//!    zero per-frame cache flush overhead.
//! 3. **Internal-SRAM `I2S0` DMA staging:** Classic ESP32 `I2S0` DMA cannot
//!    target external PSRAM directly (`0x3FFA_E000..=0x3FFF_FFFF` only).
//!    Core 1 still drains its 32 KiB internal-DRAM `I2S0` ring through its
//!    1 KiB unpack buffer, then copies JPEG bytes directly into its leased
//!    [`WriteSlotLease`] slot in PSRAM—eliminating the 32 KiB internal-DRAM
//!    `CORE1_SPSC` ring and all Core 0 SPSC-to-triple-buffer byte copies.
//! 4. **OTA Flash / `/control` pause safety (`Core1PauseGuard`):** Before
//!    `esp_storage::FlashStorage` disables Flash/PSRAM cache on Core 0,
//!    Core 0 parks Core 1 in IRAM (`Core1PauseGuard`) and calls
//!    [`ZeroCopyFramePool::begin_park`]. That verifies Core 1 holds no active
//!    [`WriteSlotLease`] and invokes [`FrameCacheSync::on_quiesce_for_flash`],
//!    where the Xtensa adapter invokes `esp_hal::psram::writeback_cache()` so
//!    no dirty PSRAM lines in `POOL0`/`POOL1` are lost during Flash ops.
//! 5. **4-slot PSRAM budget:** `4 * 384 KiB = 1,536 KiB` (`0 B` delta over the
//!    prior `3 * 512 KiB` `TripleFrameBuffer`, keeping live free PSRAM
//!    `>= 1,283,272 B` on 4 MiB ESP32-WROVER while reclaiming ~33 KiB of
//!    internal DRAM `.bss` from `CORE1_SPSC`).
//!
//! # Slot State Machine (`POOL_SLOTS = 4`)
//!
//! Four slots guarantee lock-free, zero-stall operation under simultaneous:
//! - 1 Core 1 (`APP_CPU`) active write slot ([`WriteSlotLease`]),
//! - 1 Core 0 Port 81 MJPEG stream pin ([`FrameSlotPin`]),
//! - 1 Core 0 Port 80 `/snapshot` pin ([`FrameSlotPin`]),
//! - 1 latest-ready unpinned slot awaiting the next reader.
//!
//! Each slot packs `(phase: 2 bits, pin_count: 6 bits, gen: 24 bits)` into one
//! native 32-bit `AtomicU32` (32-bit Xtensa safe; zero `AtomicU64`), making
//! ABA and write-vs-read aliasing impossible by construction.

// JUSTIFICATION: Dual-core lock-free zero-copy frame pool requires `UnsafeCell`
// and `NonNull<u8>` slice views synchronized by packed `AtomicU32` state words.
#![allow(unsafe_code)]

use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::ops::Deref;
use core::ptr::NonNull;
use core::sync::atomic::fence;
use core::sync::atomic::AtomicU32;
use core::sync::atomic::AtomicU8;
use core::sync::atomic::Ordering;

/// Fixed number of frame slots in [`ZeroCopyFramePool`]:
/// 1 Core 1 write slot + 1 Port 81 pin + 1 Port 80 pin + 1 latest-ready slot.
pub const POOL_SLOTS: usize = 4;

/// Minimum required byte alignment for each backing slot buffer (`#[repr(C, align(4))]`).
pub const SLOT_ALIGNMENT: usize = 4;

/// Classic ESP32 `POOL0`/`POOL1` PSRAM data-cache line width in bytes.
pub const DEFAULT_CACHE_LINE_BYTES: usize = 32;

/// Maximum concurrent reader pins supported on a single slot (6-bit refcount).
pub const MAX_SLOT_PINS: u8 = 63;

const MAX_CAS_ATTEMPTS: usize = 64;
const MAX_PIN_RELEASE_ATTEMPTS: usize = 128;

const LIFECYCLE_UNBOUND: u8 = 0;
const LIFECYCLE_BINDING: u8 = 1;
const LIFECYCLE_READY: u8 = 2;

const CTRL_WRITER_ACTIVE: u8 = 0x01;
const CTRL_PARK_REQUESTED: u8 = 0x02;
const CTRL_PARK_GUARD: u8 = 0x04;

const PHASE_MASK: u32 = 0x0000_0003;
const PIN_SHIFT: u32 = 2;
const PIN_MASK: u32 = 0x0000_003F;
const GEN_SHIFT: u32 = 8;
const GEN_MASK: u32 = 0x00FF_FFFF;

const LATEST_NONE_IDX: u32 = 0x0000_0007;
const LATEST_IDX_MASK: u32 = 0x0000_0007;
const LATEST_NONE_WORD: u32 = LATEST_NONE_IDX;

/// Error returned by [`ZeroCopyFramePool`] operations.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FramePoolError {
    /// Pool has not been bound to backing slot buffers yet.
    Unbound,
    /// Backing slot buffers were already bound once.
    AlreadyBound,
    /// Slot capacity is zero or slots have mismatched capacities.
    InvalidSlotCapacity,
    /// A slot buffer base address is not aligned to [`SLOT_ALIGNMENT`].
    MisalignedSlotBuffer,
    /// Two backing slot buffers overlap or wrap the address space.
    OverlappingSlotBuffers,
    /// Producer operations are disabled while the pool is parked.
    Parked,
    /// Another active [`WriteSlotLease`] is already held by Core 1.
    WriterBusy,
    /// No recyclable slot is available under the requested [`AcquirePolicy`].
    AllSlotsBusy,
    /// Frame byte length is zero or exceeds the slot capacity.
    InvalidFrameLength,
    /// No committed frame is currently published as latest.
    NoFrameReady,
    /// Target slot reached [`MAX_SLOT_PINS`] concurrent readers.
    PinLimitReached,
    /// Bounded CAS retry budget was exhausted under extreme contention.
    ContentionLimitExceeded,
    /// Slot index is outside `0..POOL_SLOTS`.
    InvalidSlotIndex,
    /// Pool is already parked by another [`PoolParkGuard`].
    AlreadyParked,
    /// Internal slot state invariant check failed (fail-closed).
    StateViolation,
}

/// Lifecycle phase of an individual frame slot.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotPhase {
    /// Slot contains no active frame and is immediately available for writing.
    Free = 0,
    /// Slot is exclusively owned by an active [`WriteSlotLease`] on Core 1.
    Writing = 1,
    /// Slot holds a committed frame readable by zero or more [`FrameSlotPin`]s.
    Ready = 2,
    /// Slot was invalidated while pinned; active readers may finish, no new
    /// pins are issued, and the last unpin returns it to [`SlotPhase::Free`].
    Stale = 3,
}

/// Slot selection policy for [`ZeroCopyFramePool::try_acquire_write`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AcquirePolicy {
    /// Prefer [`SlotPhase::Free`], then unpinned non-latest [`SlotPhase::Ready`].
    /// Never evicts the active `latest` frame if 3 distinct slots are pinned.
    #[default]
    PreserveLatest,
    /// Same preference order as [`Self::PreserveLatest`], plus allows evicting
    /// the unpinned `latest` slot (atomically clearing `latest`) when all 3
    /// other slots are pinned so Core 1 never stalls.
    ReclaimLatestIfNeeded,
}

/// Cache and frame-retention behavior for [`ZeroCopyFramePool::begin_park`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParkMode {
    /// Park Core 1 and run [`FrameCacheSync::on_quiesce_for_flash`] while
    /// keeping existing ready frames valid (used for OTA / NVS Flash ops).
    PreserveFrames,
    /// Park Core 1, clear `latest`, recycle unpinned ready slots to
    /// [`SlotPhase::Free`], mark pinned ready slots as [`SlotPhase::Stale`],
    /// and run [`FrameCacheSync::on_quiesce_for_flash`] (used for `/control`).
    InvalidateReady,
}

/// Point-in-time diagnostic counters and pin audit snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PoolStats {
    /// Total frames committed via [`WriteSlotLease::commit`].
    pub frames_committed: u32,
    /// Total write leases aborted or dropped uncommitted.
    pub frames_aborted: u32,
    /// Total unpinned [`SlotPhase::Ready`] slots recycled by Core 1.
    pub ready_overwrites: u32,
    /// Total [`FramePoolError::AllSlotsBusy`] rejections on acquire.
    pub acquire_busy: u32,
    /// Total reader pins issued.
    pub pins_acquired: u32,
    /// Total reader pins dropped.
    pub pins_released: u32,
    /// Sum of currently live reader pin refcounts across all 4 slots.
    pub active_pins: u32,
    /// Sequence number of the currently published latest frame (`0` if none).
    pub latest_seq: u32,
}

/// Explicit cache-coherency hook trait for dual-core PSRAM handoffs.
///
/// Methods take `&self` so Core 1 producer hooks and Core 0 consumer hooks can
/// run concurrently on disjoint slots without a mutex.
pub trait FrameCacheSync {
    /// Invoked on Core 1 after acquiring exclusive ownership of `slot_index`
    /// and before writing frame bytes into `[buf_addr, buf_addr + buf_cap)`.
    fn on_producer_acquire(&self, slot_index: usize, buf_addr: usize, buf_cap: usize);

    /// Invoked on Core 1 after writing `frame_len` bytes into `slot_index` and
    /// **before** the atomic `Release` publication of `READY` / `latest`.
    fn on_producer_publish(&self, slot_index: usize, buf_addr: usize, frame_len: usize);

    /// Invoked on Core 0 **after** the atomic `Acquire` pin CAS succeeds and
    /// before reading `[buf_addr, buf_addr + frame_len)`.
    fn on_consumer_acquire(&self, slot_index: usize, buf_addr: usize, frame_len: usize);

    /// Invoked on Core 0 before the atomic `Release` unpin of `slot_index`.
    fn on_consumer_release(&self, slot_index: usize, buf_addr: usize, frame_len: usize);

    /// Invoked on Core 0 while Core 1 is parked (`Core1PauseGuard`) prior to
    /// SPI NOR Flash cache disable (OTA / NVS) or after `/control` reset.
    fn on_quiesce_for_flash(&self);
}

/// No-op [`FrameCacheSync`] implementation for host tests or internal-DRAM use.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NoopFrameCacheSync;

impl FrameCacheSync for NoopFrameCacheSync {
    #[inline]
    fn on_producer_acquire(&self, _slot_index: usize, _buf_addr: usize, _buf_cap: usize) {}

    #[inline]
    fn on_producer_publish(&self, _slot_index: usize, _buf_addr: usize, _frame_len: usize) {}

    #[inline]
    fn on_consumer_acquire(&self, _slot_index: usize, _buf_addr: usize, _frame_len: usize) {}

    #[inline]
    fn on_consumer_release(&self, _slot_index: usize, _buf_addr: usize, _frame_len: usize) {}

    #[inline]
    fn on_quiesce_for_flash(&self) {}
}

/// Memory-fence [`FrameCacheSync`] for hardware-coherent ESP32 PSRAM modes
/// (`PsramVaddrMode::EvenOdd` or `PsramVaddrMode::LowHigh`).
///
/// Emits `Release`/`Acquire`/`SeqCst` barriers (`memw` on Xtensa) around
/// cross-core slot handoffs. For OTA Flash safety in `main.rs`, wrap this type
/// so `on_quiesce_for_flash` also invokes `esp_hal::psram::writeback_cache()`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CoherentFenceCacheSync;

impl FrameCacheSync for CoherentFenceCacheSync {
    #[inline]
    fn on_producer_acquire(&self, _slot_index: usize, _buf_addr: usize, _buf_cap: usize) {
        fence(Ordering::Acquire);
    }

    #[inline]
    fn on_producer_publish(&self, _slot_index: usize, _buf_addr: usize, _frame_len: usize) {
        fence(Ordering::Release);
    }

    #[inline]
    fn on_consumer_acquire(&self, _slot_index: usize, _buf_addr: usize, _frame_len: usize) {
        fence(Ordering::Acquire);
    }

    #[inline]
    fn on_consumer_release(&self, _slot_index: usize, _buf_addr: usize, _frame_len: usize) {
        fence(Ordering::Release);
    }

    #[inline]
    fn on_quiesce_for_flash(&self) {
        fence(Ordering::SeqCst);
    }
}

#[inline]
fn ensure(condition: bool, err: FramePoolError) -> Result<(), FramePoolError> {
    if condition {
        Ok(())
    } else {
        Err(err)
    }
}

/// Aligns `[addr, addr + len)` outward to `line_bytes` (power-of-two cache
/// line width) for target cache-sync adapters.
///
/// # Errors
///
/// Returns [`FramePoolError::InvalidFrameLength`] if `len == 0`,
/// `line_bytes == 0`, `line_bytes` is not a power of two, or arithmetic
/// overflows `usize`.
pub fn align_cache_span(
    addr: usize,
    len: usize,
    line_bytes: usize,
) -> Result<(usize, usize), FramePoolError> {
    ensure(len > 0, FramePoolError::InvalidFrameLength)?;
    ensure(
        line_bytes > 0 && line_bytes.is_power_of_two(),
        FramePoolError::InvalidFrameLength,
    )?;
    let mask = line_bytes - 1;
    let start = addr & !mask;
    let end = addr
        .checked_add(len)
        .ok_or(FramePoolError::InvalidFrameLength)?;
    let rounded_end = end
        .checked_add(mask)
        .ok_or(FramePoolError::InvalidFrameLength)?
        & !mask;
    let aligned_len = rounded_end
        .checked_sub(start)
        .ok_or(FramePoolError::InvalidFrameLength)?;
    ensure(
        aligned_len >= len && (aligned_len & mask) == 0,
        FramePoolError::InvalidFrameLength,
    )?;
    Ok((start, aligned_len))
}

#[inline]
const fn pack_slot_state(phase: SlotPhase, pin_count: u8, generation: u32) -> u32 {
    let phase_bits = (phase as u32) & PHASE_MASK;
    let pin_bits = ((pin_count as u32) & PIN_MASK) << PIN_SHIFT;
    let gen_bits = (generation & GEN_MASK) << GEN_SHIFT;
    phase_bits | pin_bits | gen_bits
}

#[inline]
const fn unpack_phase(word: u32) -> SlotPhase {
    match word & PHASE_MASK {
        0 => SlotPhase::Free,
        1 => SlotPhase::Writing,
        2 => SlotPhase::Ready,
        _ => SlotPhase::Stale,
    }
}

#[inline]
const fn unpack_pin_count(word: u32) -> u8 {
    ((word >> PIN_SHIFT) & PIN_MASK) as u8
}

#[inline]
const fn unpack_gen(word: u32) -> u32 {
    (word >> GEN_SHIFT) & GEN_MASK
}

#[inline]
const fn next_gen(generation: u32) -> u32 {
    let incremented = generation.wrapping_add(1) & GEN_MASK;
    if incremented == 0 {
        1
    } else {
        incremented
    }
}

#[inline]
const fn slot_index_to_u32(slot_index: usize) -> u32 {
    match slot_index {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => 3,
        _ => LATEST_NONE_IDX,
    }
}

#[inline]
const fn pack_latest(slot_index: usize, generation: u32) -> u32 {
    let idx_bits = slot_index_to_u32(slot_index) & LATEST_IDX_MASK;
    let gen_bits = (generation & GEN_MASK) << GEN_SHIFT;
    idx_bits | gen_bits
}

#[inline]
fn inc_counter(counter: &AtomicU32) {
    // R7-7: Monotonic diagnostic counter; previous count value is unneeded.
    let _ = counter.fetch_add(1, Ordering::Relaxed);
}

#[inline]
const fn unpack_latest(word: u32) -> Option<(usize, u32)> {
    let idx = (word & LATEST_IDX_MASK) as usize;
    if idx < POOL_SLOTS {
        Some((idx, (word >> GEN_SHIFT) & GEN_MASK))
    } else {
        None
    }
}

#[derive(Clone, Copy)]
struct SlotBacking {
    ptr: Option<NonNull<u8>>,
    cap: usize,
}

impl SlotBacking {
    const EMPTY: Self = Self { ptr: None, cap: 0 };
}

struct SlotMeta {
    state: AtomicU32,
    len: AtomicU32,
    seq: AtomicU32,
}

impl SlotMeta {
    const fn new() -> Self {
        Self {
            state: AtomicU32::new(pack_slot_state(SlotPhase::Free, 0, 1)),
            len: AtomicU32::new(0),
            seq: AtomicU32::new(0),
        }
    }
}

/// Validates and converts 4 disjoint backing slices into raw [`SlotBacking`]
/// descriptors while preserving Rust Strict Provenance.
fn validate_and_extract_backings(
    slots: [&mut [u8]; POOL_SLOTS],
) -> Result<([SlotBacking; POOL_SLOTS], usize), FramePoolError> {
    let expected_cap = slots[0].len();
    ensure(expected_cap > 0, FramePoolError::InvalidSlotCapacity)?;
    ensure(
        u32::try_from(expected_cap).is_ok(),
        FramePoolError::InvalidSlotCapacity,
    )?;

    let mut addrs = [0usize; POOL_SLOTS];
    let mut backings = [SlotBacking::EMPTY; POOL_SLOTS];

    for (idx, slice) in slots.into_iter().enumerate() {
        ensure(
            slice.len() == expected_cap,
            FramePoolError::InvalidSlotCapacity,
        )?;
        let raw_ptr = slice.as_mut_ptr();
        let addr = raw_ptr as usize;
        ensure(
            addr.is_multiple_of(SLOT_ALIGNMENT),
            FramePoolError::MisalignedSlotBuffer,
        )?;
        let end = addr
            .checked_add(expected_cap)
            .ok_or(FramePoolError::OverlappingSlotBuffers)?;
        ensure(end > addr, FramePoolError::OverlappingSlotBuffers)?;
        addrs[idx] = addr;
        backings[idx] = SlotBacking {
            ptr: NonNull::new(raw_ptr),
            cap: expected_cap,
        };
    }

    for i in 0..POOL_SLOTS {
        let end_i = addrs[i]
            .checked_add(expected_cap)
            .ok_or(FramePoolError::OverlappingSlotBuffers)?;
        for j in (i + 1)..POOL_SLOTS {
            let end_j = addrs[j]
                .checked_add(expected_cap)
                .ok_or(FramePoolError::OverlappingSlotBuffers)?;
            let disjoint = end_i <= addrs[j] || end_j <= addrs[i];
            ensure(disjoint, FramePoolError::OverlappingSlotBuffers)?;
        }
    }

    Ok((backings, expected_cap))
}

/// Lock-free, zero-heap `#![no_std]` 4-slot atomic PSRAM frame handle pool.
pub struct ZeroCopyFramePool<'a, S = CoherentFenceCacheSync> {
    lifecycle: AtomicU8,
    control: AtomicU8,
    latest: AtomicU32,
    seq_counter: AtomicU32,
    write_cursor: AtomicU32,
    frames_committed: AtomicU32,
    frames_aborted: AtomicU32,
    ready_overwrites: AtomicU32,
    acquire_busy: AtomicU32,
    pins_acquired: AtomicU32,
    pins_released: AtomicU32,
    slots: [SlotMeta; POOL_SLOTS],
    backings: UnsafeCell<[SlotBacking; POOL_SLOTS]>,
    slot_cap: AtomicU32,
    cache_sync: S,
    _lifetime: PhantomData<&'a mut [u8]>,
}

// JUSTIFICATION: `ZeroCopyFramePool` transfers disjoint backing slice ownership
// across cores using `AtomicU32` Acquire/Release state words.
// SAFETY:
// 1. Alignment & Non-null: Every `SlotBacking` is verified non-null and aligned
//    to `SLOT_ALIGNMENT` in `validate_and_extract_backings`.
// 2. Layout & Bounds: Exactly `POOL_SLOTS` equal-capacity disjoint slices.
// 3. Provenance & Lifetime: `PhantomData<&'a mut [u8]>` ties backing lifetime
//    to `'a`; raw pointers retain original slice provenance.
// 4. Aliasing: `SlotPhase::Writing` guarantees exclusive Core 1 access (`pin_count == 0`);
//    `SlotPhase::Ready`/`Stale` with `pin_count > 0` guarantees shared read-only access.
// 5. Synchronization: `lifecycle` (`Release`/`Acquire`) guards write-once binding;
//    per-slot `AtomicU32` `AcqRel` CAS orders all writes and reads.
// 6. Panic Safety: Zero panics; RAII guards release leases/pins on drop.
unsafe impl<S: Send> Send for ZeroCopyFramePool<'_, S> {}

// JUSTIFICATION: Concurrent `APP_CPU` producer and `PRO_CPU` consumers share
// `&ZeroCopyFramePool` safely through per-slot atomic state machine transitions.
// SAFETY:
// 1. Alignment & Non-null: Verified at `new`/`bind_slots` before `LIFECYCLE_READY`.
// 2. Layout & Bounds: All slot indices are validated `< POOL_SLOTS`; lengths `<= slot_cap`.
// 3. Provenance & Lifetime: `SlotBacking::ptr` is never mutated after `LIFECYCLE_READY`.
// 4. Aliasing: A slot transitions `Ready/Free -> Writing` only when `pin_count == 0`,
//    and `FrameSlotPin` only pins slots in `SlotPhase::Ready`, preventing mutable/shared overlap.
// 5. Synchronization: `AcqRel` CAS on `SlotMeta::state` creates a happens-before chain
//    between producer writes, cache-sync hooks, consumer reads, and subsequent recycles.
// 6. Panic Safety: No panics; all loops are statically bounded (`POOL_SLOTS`, `MAX_CAS_ATTEMPTS`).
unsafe impl<S: Sync> Sync for ZeroCopyFramePool<'_, S> {}

impl<'a, S: FrameCacheSync> ZeroCopyFramePool<'a, S> {
    /// Creates a new [`ZeroCopyFramePool`] immediately bound to 4 equal-length,
    /// 4-byte-aligned backing buffers (PSRAM slices on ESP32 or aligned mock
    /// arrays on host).
    ///
    /// # Errors
    ///
    /// Returns [`FramePoolError::InvalidSlotCapacity`],
    /// [`FramePoolError::MisalignedSlotBuffer`], or
    /// [`FramePoolError::OverlappingSlotBuffers`] if any backing buffer
    /// violates capacity, alignment, or non-overlap preconditions.
    pub fn new(slots: [&'a mut [u8]; POOL_SLOTS], cache_sync: S) -> Result<Self, FramePoolError> {
        let (backings, cap) = validate_and_extract_backings(slots)?;
        let cap_u32 = u32::try_from(cap).map_err(|_| FramePoolError::InvalidSlotCapacity)?;
        ensure(cap_u32 > 0, FramePoolError::InvalidSlotCapacity)?;
        ensure(
            backings[0].ptr.is_some(),
            FramePoolError::MisalignedSlotBuffer,
        )?;
        Ok(Self {
            lifecycle: AtomicU8::new(LIFECYCLE_READY),
            control: AtomicU8::new(0),
            latest: AtomicU32::new(LATEST_NONE_WORD),
            seq_counter: AtomicU32::new(0),
            write_cursor: AtomicU32::new(0),
            frames_committed: AtomicU32::new(0),
            frames_aborted: AtomicU32::new(0),
            ready_overwrites: AtomicU32::new(0),
            acquire_busy: AtomicU32::new(0),
            pins_acquired: AtomicU32::new(0),
            pins_released: AtomicU32::new(0),
            slots: [
                SlotMeta::new(),
                SlotMeta::new(),
                SlotMeta::new(),
                SlotMeta::new(),
            ],
            backings: UnsafeCell::new(backings),
            slot_cap: AtomicU32::new(cap_u32),
            cache_sync,
            _lifetime: PhantomData,
        })
    }

    /// Const-constructs an unbound [`ZeroCopyFramePool`] suitable for static
    /// `.bss` storage in bare-metal firmware, bound once at boot via
    /// [`Self::bind_slots`].
    #[must_use]
    pub const fn new_unbound(cache_sync: S) -> Self {
        Self {
            lifecycle: AtomicU8::new(LIFECYCLE_UNBOUND),
            control: AtomicU8::new(0),
            latest: AtomicU32::new(LATEST_NONE_WORD),
            seq_counter: AtomicU32::new(0),
            write_cursor: AtomicU32::new(0),
            frames_committed: AtomicU32::new(0),
            frames_aborted: AtomicU32::new(0),
            ready_overwrites: AtomicU32::new(0),
            acquire_busy: AtomicU32::new(0),
            pins_acquired: AtomicU32::new(0),
            pins_released: AtomicU32::new(0),
            slots: [
                SlotMeta::new(),
                SlotMeta::new(),
                SlotMeta::new(),
                SlotMeta::new(),
            ],
            backings: UnsafeCell::new([SlotBacking::EMPTY; POOL_SLOTS]),
            slot_cap: AtomicU32::new(0),
            cache_sync,
            _lifetime: PhantomData,
        }
    }

    /// Binds 4 backing buffers once at boot to an unbound pool created with
    /// [`Self::new_unbound`].
    ///
    /// # Errors
    ///
    /// Returns [`FramePoolError::AlreadyBound`] if already bound, or buffer
    /// validation errors if any slice is empty, unequal, misaligned, or
    /// overlapping.
    pub fn bind_slots(&self, slots: [&'a mut [u8]; POOL_SLOTS]) -> Result<(), FramePoolError> {
        let (backings, cap) = validate_and_extract_backings(slots)?;
        let cap_u32 = u32::try_from(cap).map_err(|_| FramePoolError::InvalidSlotCapacity)?;
        ensure(cap_u32 > 0, FramePoolError::InvalidSlotCapacity)?;
        let transitioned = self
            .lifecycle
            .compare_exchange(
                LIFECYCLE_UNBOUND,
                LIFECYCLE_BINDING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok();
        ensure(transitioned, FramePoolError::AlreadyBound)?;

        // JUSTIFICATION: Write-once initialization of `backings` under exclusive
        // `LIFECYCLE_BINDING` state before publishing `LIFECYCLE_READY`.
        // SAFETY:
        // 1. Preconditions: CAS transitioned `lifecycle` `UNBOUND -> BINDING` once.
        // 2. Alignment & Layout: `UnsafeCell<[SlotBacking; POOL_SLOTS]>` is aligned.
        // 3. Provenance & Lifetime: `backings` pointers live for `'a`.
        // 4. Aliasing: No reader or writer accesses `backings` until `LIFECYCLE_READY`.
        // 5. Synchronization: Followed immediately by `lifecycle.store(READY, Release)`.
        // 6. Panic Safety: Infallible array copy and atomic stores.
        unsafe {
            *self.backings.get() = backings;
        }
        self.slot_cap.store(cap_u32, Ordering::Release);
        self.lifecycle.store(LIFECYCLE_READY, Ordering::Release);
        ensure(self.is_bound(), FramePoolError::StateViolation)?;
        Ok(())
    }

    /// Seeds an initial frame (e.g., `SYNTHETIC_HD_JFIF_FRAME` at boot) using
    /// the standard write-lease and cache-sync publication path.
    ///
    /// # Errors
    ///
    /// Returns [`FramePoolError`] if the pool is unbound, parked, busy, or if
    /// `frame` is empty or exceeds slot capacity.
    pub fn seed_frame(&self, frame: &[u8]) -> Result<u32, FramePoolError> {
        ensure(self.is_bound(), FramePoolError::Unbound)?;
        ensure(!frame.is_empty(), FramePoolError::InvalidFrameLength)?;
        let mut lease = self.try_acquire_write(AcquirePolicy::PreserveLatest)?;
        ensure(
            frame.len() <= lease.capacity(),
            FramePoolError::InvalidFrameLength,
        )?;
        lease.as_mut_slice()[..frame.len()].copy_from_slice(frame);
        let seq = lease.commit(frame.len())?;
        ensure(seq > 0, FramePoolError::StateViolation)?;
        Ok(seq)
    }

    /// Acquires exclusive Core 1 write ownership of one recyclable slot.
    ///
    /// Preference order:
    /// 1. [`SlotPhase::Free`] slot (scanning round-robin from `write_cursor`).
    /// 2. Unpinned superseded [`SlotPhase::Ready`] slot (`slot_idx != latest`).
    /// 3. Under [`AcquirePolicy::ReclaimLatestIfNeeded`], the unpinned `latest`
    ///    slot (atomically clearing `latest` after claiming the slot).
    ///
    /// # Errors
    ///
    /// Returns [`FramePoolError::Unbound`], [`FramePoolError::Parked`],
    /// [`FramePoolError::WriterBusy`], or [`FramePoolError::AllSlotsBusy`].
    pub fn try_acquire_write(
        &self,
        policy: AcquirePolicy,
    ) -> Result<WriteSlotLease<'a, '_, S>, FramePoolError> {
        ensure(self.is_bound(), FramePoolError::Unbound)?;
        self.claim_writer_control()?;

        let start = (self.write_cursor.load(Ordering::Relaxed) as usize) % POOL_SLOTS;
        let selected = self.select_write_slot(start, policy);
        let Some((slot_idx, generation, overwrote_ready)) = selected else {
            inc_counter(&self.acquire_busy);
            self.clear_writer_control();
            return Err(FramePoolError::AllSlotsBusy);
        };

        let (buf_addr, buf_cap) = match self.slot_addr_and_cap(slot_idx) {
            Ok(pair) => pair,
            Err(err) => {
                self.abort_write_slot(slot_idx, generation);
                return Err(err);
            }
        };
        if overwrote_ready {
            inc_counter(&self.ready_overwrites);
        }
        self.cache_sync
            .on_producer_acquire(slot_idx, buf_addr, buf_cap);
        Ok(WriteSlotLease {
            pool: self,
            slot_idx,
            generation,
            cap: buf_cap,
            committed: false,
        })
    }

    /// Pins the latest published frame for zero-copy Core 0 reading (Port 80
    /// `/snapshot` or Port 81 `/stream`).
    ///
    /// Multiple readers (e.g., concurrent Port 80 + Port 81) may pin the same
    /// slot simultaneously via its 6-bit atomic refcount. Dropping the returned
    /// [`FrameSlotPin`] releases the pin automatically.
    ///
    /// # Errors
    ///
    /// Returns [`FramePoolError::Unbound`], [`FramePoolError::NoFrameReady`],
    /// [`FramePoolError::PinLimitReached`], or
    /// [`FramePoolError::ContentionLimitExceeded`].
    pub fn pin_latest(&self) -> Result<FrameSlotPin<'a, '_, S>, FramePoolError> {
        ensure(self.is_bound(), FramePoolError::Unbound)?;
        let slot_cap = self.slot_capacity();
        ensure(slot_cap > 0, FramePoolError::InvalidSlotCapacity)?;

        for _ in 0..MAX_CAS_ATTEMPTS {
            let latest_word = self.latest.load(Ordering::Acquire);
            let Some((slot_idx, expected_gen)) = unpack_latest(latest_word) else {
                return Err(FramePoolError::NoFrameReady);
            };
            if let Some(pin) = self.try_pin_slot(slot_idx, expected_gen, slot_cap)? {
                return Ok(pin);
            }
        }

        Err(FramePoolError::ContentionLimitExceeded)
    }

    /// Pins the latest published frame only if its monotonic sequence number
    /// differs from `last_seen_seq`.
    ///
    /// Returns `Ok(None)` when no frame is ready or when the latest frame has
    /// already been observed (`seq == last_seen_seq`), without invoking
    /// [`FrameCacheSync::on_consumer_acquire`].
    ///
    /// # Errors
    ///
    /// Returns [`FramePoolError::Unbound`], [`FramePoolError::PinLimitReached`],
    /// or [`FramePoolError::ContentionLimitExceeded`].
    pub fn pin_if_newer(
        &self,
        last_seen_seq: u32,
    ) -> Result<Option<FrameSlotPin<'a, '_, S>>, FramePoolError> {
        ensure(self.is_bound(), FramePoolError::Unbound)?;
        let slot_cap = self.slot_capacity();
        ensure(slot_cap > 0, FramePoolError::InvalidSlotCapacity)?;

        for _ in 0..MAX_CAS_ATTEMPTS {
            let latest_word = self.latest.load(Ordering::Acquire);
            let Some((slot_idx, expected_gen)) = unpack_latest(latest_word) else {
                return Ok(None);
            };
            let outcome =
                self.try_pin_slot_if_newer(slot_idx, expected_gen, slot_cap, last_seen_seq)?;
            match outcome {
                PinCheckOutcome::Pinned(pin) => return Ok(Some(pin)),
                PinCheckOutcome::NotNewer => return Ok(None),
                PinCheckOutcome::Retry => {}
            }
        }

        Err(FramePoolError::ContentionLimitExceeded)
    }

    /// Sets the `parked` flag ahead of `Core1PauseGuard` so Core 1 aborts any
    /// new write acquisition promptly.
    #[inline]
    pub fn request_park(&self) {
        // R7-7: Setting the park-request bit is idempotent; prior bits are unneeded.
        let _ = self.control.fetch_or(CTRL_PARK_REQUESTED, Ordering::AcqRel);
    }

    /// Enters a parked synchronization window (called on Core 0 after
    /// `Core1PauseGuard` confirms Core 1 is parked in IRAM).
    ///
    /// Verifies atomically on the single control word that Core 1 holds no
    /// active [`WriteSlotLease`], applies `mode` ([`ParkMode::PreserveFrames`]
    /// for OTA Flash writes or [`ParkMode::InvalidateReady`] for `/control`
    /// reconfigurations), and invokes [`FrameCacheSync::on_quiesce_for_flash`].
    ///
    /// # Errors
    ///
    /// Returns [`FramePoolError::Unbound`] if unbound,
    /// [`FramePoolError::AlreadyParked`] if another guard is active, or
    /// [`FramePoolError::WriterBusy`] if Core 1 still holds a write lease.
    pub fn begin_park(&self, mode: ParkMode) -> Result<PoolParkGuard<'a, '_, S>, FramePoolError> {
        ensure(self.is_bound(), FramePoolError::Unbound)?;
        let prev_park_requested = self.claim_park_guard_control()?;

        if matches!(mode, ParkMode::InvalidateReady) {
            if let Err(err) = self.invalidate_ready_slots() {
                let clear_mask = if prev_park_requested {
                    CTRL_PARK_GUARD
                } else {
                    CTRL_PARK_GUARD | CTRL_PARK_REQUESTED
                };
                // R7-7: Roll back park guard bits on invalidation error.
                let _ = self.control.fetch_and(!clear_mask, Ordering::AcqRel);
                return Err(err);
            }
        }
        self.cache_sync.on_quiesce_for_flash();
        ensure(self.is_parked(), FramePoolError::StateViolation)?;
        Ok(PoolParkGuard {
            pool: self,
            resumed: false,
        })
    }

    /// Returns `true` if backing buffers have been bound and the pool is ready.
    #[inline]
    #[must_use]
    pub fn is_bound(&self) -> bool {
        self.lifecycle.load(Ordering::Acquire) == LIFECYCLE_READY
    }

    /// Returns `true` while producer operations are parked.
    #[inline]
    #[must_use]
    pub fn is_parked(&self) -> bool {
        (self.control.load(Ordering::Acquire) & (CTRL_PARK_REQUESTED | CTRL_PARK_GUARD)) != 0
    }

    /// Returns `true` while Core 1 holds an active [`WriteSlotLease`].
    #[inline]
    #[must_use]
    pub fn is_writer_active(&self) -> bool {
        (self.control.load(Ordering::Acquire) & CTRL_WRITER_ACTIVE) != 0
    }

    /// Returns the uniform capacity in bytes of each backing slot (`0` if unbound).
    #[inline]
    #[must_use]
    pub fn slot_capacity(&self) -> usize {
        if !self.is_bound() {
            return 0;
        }
        self.slot_cap.load(Ordering::Acquire) as usize
    }

    /// Returns the sequence number of the latest published frame (`0` if none).
    #[must_use]
    pub fn latest_seq(&self) -> u32 {
        let latest_word = self.latest.load(Ordering::Acquire);
        let Some((slot_idx, expected_gen)) = unpack_latest(latest_word) else {
            return 0;
        };
        let state = self.slots[slot_idx].state.load(Ordering::Acquire);
        if unpack_phase(state) == SlotPhase::Ready && unpack_gen(state) == expected_gen {
            self.slots[slot_idx].seq.load(Ordering::Relaxed)
        } else {
            0
        }
    }

    /// Returns the current [`SlotPhase`] of `slot_index`.
    ///
    /// # Errors
    ///
    /// Returns [`FramePoolError::InvalidSlotIndex`] if `slot_index >= POOL_SLOTS`.
    pub fn slot_phase(&self, slot_index: usize) -> Result<SlotPhase, FramePoolError> {
        ensure(slot_index < POOL_SLOTS, FramePoolError::InvalidSlotIndex)?;
        let word = self.slots[slot_index].state.load(Ordering::Acquire);
        let phase = unpack_phase(word);
        ensure((phase as u8) <= 3, FramePoolError::StateViolation)?;
        Ok(phase)
    }

    /// Returns the active reader pin refcount of `slot_index`.
    ///
    /// # Errors
    ///
    /// Returns [`FramePoolError::InvalidSlotIndex`] if `slot_index >= POOL_SLOTS`.
    pub fn slot_pin_count(&self, slot_index: usize) -> Result<u8, FramePoolError> {
        ensure(slot_index < POOL_SLOTS, FramePoolError::InvalidSlotIndex)?;
        let word = self.slots[slot_index].state.load(Ordering::Acquire);
        let pins = unpack_pin_count(word);
        ensure(pins <= MAX_SLOT_PINS, FramePoolError::StateViolation)?;
        Ok(pins)
    }

    /// Returns a point-in-time snapshot of pool telemetry and active pin totals.
    #[must_use]
    pub fn stats(&self) -> PoolStats {
        let mut active_pins = 0u32;
        for slot in &self.slots {
            let pins = unpack_pin_count(slot.state.load(Ordering::Acquire));
            active_pins = active_pins.saturating_add(u32::from(pins));
        }
        PoolStats {
            frames_committed: self.frames_committed.load(Ordering::Relaxed),
            frames_aborted: self.frames_aborted.load(Ordering::Relaxed),
            ready_overwrites: self.ready_overwrites.load(Ordering::Relaxed),
            acquire_busy: self.acquire_busy.load(Ordering::Relaxed),
            pins_acquired: self.pins_acquired.load(Ordering::Relaxed),
            pins_released: self.pins_released.load(Ordering::Relaxed),
            active_pins,
            latest_seq: self.latest_seq(),
        }
    }

    /// Returns a shared reference to the pool's [`FrameCacheSync`] adapter.
    #[inline]
    #[must_use]
    pub const fn cache_sync(&self) -> &S {
        &self.cache_sync
    }

    fn select_write_slot(&self, start: usize, policy: AcquirePolicy) -> Option<(usize, u32, bool)> {
        // Pass 1: claim any FREE slot.
        for offset in 0..POOL_SLOTS {
            let idx = (start + offset) % POOL_SLOTS;
            if let Some(generation) = self.try_claim_slot(idx, SlotPhase::Free) {
                return Some((idx, generation, false));
            }
        }

        // Pass 2: recycle any unpinned superseded READY slot (`idx != latest`).
        let latest_word = self.latest.load(Ordering::Acquire);
        let latest_idx = unpack_latest(latest_word).map(|(idx, _)| idx);
        for offset in 0..POOL_SLOTS {
            let idx = (start + offset) % POOL_SLOTS;
            if latest_idx == Some(idx) {
                continue;
            }
            if let Some(generation) = self.try_claim_slot(idx, SlotPhase::Ready) {
                return Some((idx, generation, true));
            }
        }

        // Pass 3: optionally reclaim the unpinned `latest` slot.
        if matches!(policy, AcquirePolicy::ReclaimLatestIfNeeded) {
            if let Some((idx, expected_gen)) = unpack_latest(latest_word) {
                if let Some(new_gen) = self.try_claim_exact_ready(idx, expected_gen) {
                    // R7-7: Clearing `latest` is best-effort if already cleared by park.
                    let _ = self.latest.compare_exchange(
                        latest_word,
                        LATEST_NONE_WORD,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    );
                    return Some((idx, new_gen, true));
                }
            }
        }
        None
    }

    fn try_claim_slot(&self, slot_idx: usize, expected_phase: SlotPhase) -> Option<u32> {
        let slot = &self.slots[slot_idx];
        let cur = slot.state.load(Ordering::Acquire);
        if unpack_phase(cur) != expected_phase || unpack_pin_count(cur) != 0 {
            return None;
        }
        let gen_next = next_gen(unpack_gen(cur));
        let desired = pack_slot_state(SlotPhase::Writing, 0, gen_next);
        if slot
            .state
            .compare_exchange(cur, desired, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            Some(gen_next)
        } else {
            None
        }
    }

    fn try_claim_exact_ready(&self, slot_idx: usize, expected_gen: u32) -> Option<u32> {
        let slot = &self.slots[slot_idx];
        let expected = pack_slot_state(SlotPhase::Ready, 0, expected_gen);
        let gen_next = next_gen(expected_gen);
        let desired = pack_slot_state(SlotPhase::Writing, 0, gen_next);
        if slot
            .state
            .compare_exchange(expected, desired, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            Some(gen_next)
        } else {
            None
        }
    }

    fn claim_writer_control(&self) -> Result<(), FramePoolError> {
        for _ in 0..MAX_CAS_ATTEMPTS {
            let ctrl = self.control.load(Ordering::Acquire);
            ensure(
                (ctrl & (CTRL_PARK_REQUESTED | CTRL_PARK_GUARD)) == 0,
                FramePoolError::Parked,
            )?;
            ensure((ctrl & CTRL_WRITER_ACTIVE) == 0, FramePoolError::WriterBusy)?;
            if self
                .control
                .compare_exchange(
                    ctrl,
                    ctrl | CTRL_WRITER_ACTIVE,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                return Ok(());
            }
        }
        Err(FramePoolError::ContentionLimitExceeded)
    }

    #[inline]
    fn clear_writer_control(&self) {
        // R7-7: Clearing only `CTRL_WRITER_ACTIVE` preserves any concurrent park-request bit.
        let _ = self
            .control
            .fetch_and(!CTRL_WRITER_ACTIVE, Ordering::AcqRel);
    }

    fn claim_park_guard_control(&self) -> Result<bool, FramePoolError> {
        for _ in 0..MAX_CAS_ATTEMPTS {
            let ctrl = self.control.load(Ordering::Acquire);
            ensure((ctrl & CTRL_PARK_GUARD) == 0, FramePoolError::AlreadyParked)?;
            ensure((ctrl & CTRL_WRITER_ACTIVE) == 0, FramePoolError::WriterBusy)?;
            let desired = ctrl | CTRL_PARK_REQUESTED | CTRL_PARK_GUARD;
            if self
                .control
                .compare_exchange(ctrl, desired, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Ok((ctrl & CTRL_PARK_REQUESTED) != 0);
            }
        }
        Err(FramePoolError::ContentionLimitExceeded)
    }

    fn try_pin_slot(
        &self,
        slot_idx: usize,
        expected_gen: u32,
        slot_cap: usize,
    ) -> Result<Option<FrameSlotPin<'a, '_, S>>, FramePoolError> {
        ensure(slot_idx < POOL_SLOTS, FramePoolError::InvalidSlotIndex)?;
        let (buf_addr, _) = self.slot_addr_and_cap(slot_idx)?;
        let slot = &self.slots[slot_idx];
        let cur = slot.state.load(Ordering::Acquire);
        if unpack_phase(cur) != SlotPhase::Ready || unpack_gen(cur) != expected_gen {
            return Ok(None);
        }
        let pins = unpack_pin_count(cur);
        ensure(pins < MAX_SLOT_PINS, FramePoolError::PinLimitReached)?;
        let desired = pack_slot_state(SlotPhase::Ready, pins + 1, expected_gen);
        if slot
            .state
            .compare_exchange(cur, desired, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Ok(None);
        }
        let len = slot.len.load(Ordering::Relaxed) as usize;
        let seq = slot.seq.load(Ordering::Relaxed);
        if len == 0 || len > slot_cap {
            self.release_pin_raw(slot_idx, false);
            return Err(FramePoolError::StateViolation);
        }
        self.cache_sync.on_consumer_acquire(slot_idx, buf_addr, len);
        inc_counter(&self.pins_acquired);
        Ok(Some(FrameSlotPin {
            pool: self,
            slot_idx,
            len,
            seq,
        }))
    }

    fn try_pin_slot_if_newer(
        &self,
        slot_idx: usize,
        expected_gen: u32,
        slot_cap: usize,
        last_seen_seq: u32,
    ) -> Result<PinCheckOutcome<'a, '_, S>, FramePoolError> {
        ensure(slot_idx < POOL_SLOTS, FramePoolError::InvalidSlotIndex)?;
        let (buf_addr, _) = self.slot_addr_and_cap(slot_idx)?;
        let slot = &self.slots[slot_idx];
        let cur = slot.state.load(Ordering::Acquire);
        if unpack_phase(cur) != SlotPhase::Ready || unpack_gen(cur) != expected_gen {
            return Ok(PinCheckOutcome::Retry);
        }
        let pins = unpack_pin_count(cur);
        ensure(pins < MAX_SLOT_PINS, FramePoolError::PinLimitReached)?;
        let desired = pack_slot_state(SlotPhase::Ready, pins + 1, expected_gen);
        if slot
            .state
            .compare_exchange(cur, desired, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Ok(PinCheckOutcome::Retry);
        }
        let len = slot.len.load(Ordering::Relaxed) as usize;
        let seq = slot.seq.load(Ordering::Relaxed);
        if len == 0 || len > slot_cap {
            self.release_pin_raw(slot_idx, false);
            return Err(FramePoolError::StateViolation);
        }
        if seq == last_seen_seq {
            self.release_pin_raw(slot_idx, false);
            return Ok(PinCheckOutcome::NotNewer);
        }
        self.cache_sync.on_consumer_acquire(slot_idx, buf_addr, len);
        inc_counter(&self.pins_acquired);
        Ok(PinCheckOutcome::Pinned(FrameSlotPin {
            pool: self,
            slot_idx,
            len,
            seq,
        }))
    }

    fn invalidate_ready_slots(&self) -> Result<(), FramePoolError> {
        ensure(self.is_bound(), FramePoolError::Unbound)?;
        self.latest.store(LATEST_NONE_WORD, Ordering::Release);
        for slot in &self.slots {
            let mut transitioned = false;
            for _ in 0..MAX_CAS_ATTEMPTS {
                let cur = slot.state.load(Ordering::Acquire);
                let phase = unpack_phase(cur);
                if phase != SlotPhase::Ready {
                    transitioned = true;
                    break;
                }
                let pins = unpack_pin_count(cur);
                let target_phase = if pins == 0 {
                    SlotPhase::Free
                } else {
                    SlotPhase::Stale
                };
                let desired = pack_slot_state(target_phase, pins, unpack_gen(cur));
                if slot
                    .state
                    .compare_exchange(cur, desired, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    if pins == 0 {
                        slot.len.store(0, Ordering::Relaxed);
                        slot.seq.store(0, Ordering::Relaxed);
                    }
                    transitioned = true;
                    break;
                }
            }
            ensure(transitioned, FramePoolError::ContentionLimitExceeded)?;
        }
        Ok(())
    }

    fn commit_write_slot(
        &self,
        slot_idx: usize,
        generation: u32,
        frame_len: usize,
    ) -> Result<u32, FramePoolError> {
        ensure(slot_idx < POOL_SLOTS, FramePoolError::InvalidSlotIndex)?;
        let cap = self.slot_capacity();
        ensure(
            frame_len > 0 && frame_len <= cap,
            FramePoolError::InvalidFrameLength,
        )?;
        ensure(!self.is_parked(), FramePoolError::Parked)?;
        let len_u32 = u32::try_from(frame_len).map_err(|_| FramePoolError::InvalidFrameLength)?;
        let seq = self.next_seq();
        let slot = &self.slots[slot_idx];
        slot.len.store(len_u32, Ordering::Relaxed);
        slot.seq.store(seq, Ordering::Relaxed);

        let (buf_addr, _) = self.slot_addr_and_cap(slot_idx)?;
        self.cache_sync
            .on_producer_publish(slot_idx, buf_addr, frame_len);

        let expected = pack_slot_state(SlotPhase::Writing, 0, generation);
        let desired = pack_slot_state(SlotPhase::Ready, 0, generation);
        let published = slot
            .state
            .compare_exchange(expected, desired, Ordering::AcqRel, Ordering::Acquire)
            .is_ok();
        ensure(published, FramePoolError::StateViolation)?;

        self.latest
            .store(pack_latest(slot_idx, generation), Ordering::Release);
        self.write_cursor.store(
            slot_index_to_u32((slot_idx + 1) % POOL_SLOTS),
            Ordering::Relaxed,
        );
        inc_counter(&self.frames_committed);
        self.clear_writer_control();
        Ok(seq)
    }

    fn abort_write_slot(&self, slot_idx: usize, generation: u32) {
        if slot_idx < POOL_SLOTS {
            let slot = &self.slots[slot_idx];
            slot.len.store(0, Ordering::Relaxed);
            slot.seq.store(0, Ordering::Relaxed);
            let expected = pack_slot_state(SlotPhase::Writing, 0, generation);
            let desired = pack_slot_state(SlotPhase::Free, 0, generation);
            // R7-7: `WriteSlotLease` exclusively owns `(Writing, 0, generation)`; on abort
            // restoring `Free` is best-effort during `Drop`.
            let _ =
                slot.state
                    .compare_exchange(expected, desired, Ordering::AcqRel, Ordering::Acquire);
            inc_counter(&self.frames_aborted);
        }
        self.clear_writer_control();
    }

    fn release_pin_raw(&self, slot_idx: usize, count_release: bool) {
        if slot_idx >= POOL_SLOTS {
            return;
        }
        let slot = &self.slots[slot_idx];
        for _ in 0..MAX_PIN_RELEASE_ATTEMPTS {
            let cur = slot.state.load(Ordering::Acquire);
            let pins = unpack_pin_count(cur);
            if pins == 0 {
                return;
            }
            let next_pins = pins - 1;
            let phase = unpack_phase(cur);
            let next_phase = if phase == SlotPhase::Stale && next_pins == 0 {
                SlotPhase::Free
            } else {
                phase
            };
            let desired = pack_slot_state(next_phase, next_pins, unpack_gen(cur));
            if slot
                .state
                .compare_exchange(cur, desired, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                if count_release {
                    inc_counter(&self.pins_released);
                }
                return;
            }
        }
    }

    fn next_seq(&self) -> u32 {
        for _ in 0..2 {
            let prev = self.seq_counter.fetch_add(1, Ordering::Relaxed);
            let candidate = prev.wrapping_add(1);
            if candidate != 0 {
                return candidate;
            }
        }
        1
    }

    fn slot_backing(&self, slot_index: usize) -> Result<SlotBacking, FramePoolError> {
        ensure(self.is_bound(), FramePoolError::Unbound)?;
        ensure(slot_index < POOL_SLOTS, FramePoolError::InvalidSlotIndex)?;
        // JUSTIFICATION: Read write-once `SlotBacking` descriptor after
        // `LIFECYCLE_READY` Acquire synchronization.
        // SAFETY:
        // 1. Preconditions: `self.is_bound()` loaded `LIFECYCLE_READY` with `Acquire`,
        //    synchronizing-with `bind_slots` / `new`.
        // 2. Alignment & Layout: `slot_index < POOL_SLOTS` checked above.
        // 3. Provenance & Lifetime: `backings` is immutable after `LIFECYCLE_READY`.
        // 4. Aliasing: Read-only copy of `Copy` `SlotBacking` struct.
        // 5. Synchronization: Acquire-Release lifecycle barrier orders initialization.
        // 6. Panic Safety: Bounds verified before indexing.
        let backing = unsafe { (*self.backings.get())[slot_index] };
        ensure(
            backing.ptr.is_some() && backing.cap > 0,
            FramePoolError::StateViolation,
        )?;
        Ok(backing)
    }

    fn slot_addr_and_cap(&self, slot_index: usize) -> Result<(usize, usize), FramePoolError> {
        let backing = self.slot_backing(slot_index)?;
        let Some(ptr) = backing.ptr else {
            return Err(FramePoolError::StateViolation);
        };
        let addr = ptr.as_ptr() as usize;
        ensure(
            addr.is_multiple_of(SLOT_ALIGNMENT),
            FramePoolError::MisalignedSlotBuffer,
        )?;
        Ok((addr, backing.cap))
    }

    fn slot_ptr_and_cap(&self, slot_index: usize) -> Option<(NonNull<u8>, usize)> {
        if slot_index >= POOL_SLOTS || !self.is_bound() {
            return None;
        }
        // JUSTIFICATION: Read write-once `SlotBacking` descriptor after
        // `LIFECYCLE_READY` Acquire synchronization.
        // SAFETY:
        // 1. Preconditions: `self.is_bound()` loaded `LIFECYCLE_READY` with `Acquire`,
        //    synchronizing-with `bind_slots` / `new`.
        // 2. Alignment & Layout: `slot_index < POOL_SLOTS` checked above.
        // 3. Provenance & Lifetime: `backings` is immutable after `LIFECYCLE_READY`.
        // 4. Aliasing: Read-only copy of `Copy` `SlotBacking` struct.
        // 5. Synchronization: Acquire-Release lifecycle barrier orders initialization.
        // 6. Panic Safety: Bounds verified before indexing.
        let backing = unsafe { (*self.backings.get())[slot_index] };
        backing.ptr.map(|ptr| (ptr, backing.cap))
    }
}

enum PinCheckOutcome<'a, 'pool, S: FrameCacheSync> {
    Pinned(FrameSlotPin<'a, 'pool, S>),
    NotNewer,
    Retry,
}

/// RAII exclusive write lease held by Core 1 (`APP_CPU`) for one frame slot.
///
/// Dropping a [`WriteSlotLease`] without calling [`Self::commit`] aborts the
/// in-progress write and atomically returns the slot to [`SlotPhase::Free`].
#[must_use = "WriteSlotLease aborts and frees the slot immediately if dropped"]
pub struct WriteSlotLease<'a, 'pool, S: FrameCacheSync> {
    pool: &'pool ZeroCopyFramePool<'a, S>,
    slot_idx: usize,
    generation: u32,
    cap: usize,
    committed: bool,
}

impl<S: FrameCacheSync> WriteSlotLease<'_, '_, S> {
    /// Returns the leased slot index (`0..POOL_SLOTS`).
    #[inline]
    #[must_use]
    pub const fn slot_index(&self) -> usize {
        self.slot_idx
    }

    /// Returns the writable byte capacity of this slot.
    #[inline]
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.cap
    }

    /// Returns exclusive mutable access to the backing slot buffer.
    #[inline]
    #[must_use]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        let Some((ptr, backing_cap)) = self.pool.slot_ptr_and_cap(self.slot_idx) else {
            return &mut [];
        };
        let slice_len = self.cap.min(backing_cap);
        // JUSTIFICATION: Provide zero-copy mutable PSRAM slice to sole Core 1
        // `WriteSlotLease` holder on `self.slot_idx`.
        // SAFETY:
        // 1. Preconditions: `WriteSlotLease` exclusively owns `(SlotPhase::Writing,
        //    pin_count=0)` on `self.slot_idx` and borrows `&mut self`.
        // 2. Alignment & Layout: `ptr` is non-null, 4-byte aligned, spans `slice_len`.
        // 3. Provenance & Lifetime: `ptr` retains root write provenance from `&'a mut [u8]`;
        //    returned `&mut [u8]` lifetime is bounded by `&mut self` (ends before commit/drop).
        // 4. Aliasing: No reader can pin `self.slot_idx` while `SlotPhase::Writing`, and
        //    the `AcqRel` claim CAS synchronized-with all prior reader `AcqRel` unpins.
        // 5. Synchronization: Exclusive ownership enforced by `SlotMeta::state` CAS.
        // 6. Panic Safety: `slice_len <= backing_cap` guaranteed by `.min(...)`.
        unsafe { core::slice::from_raw_parts_mut(ptr.as_ptr(), slice_len) }
    }

    /// Runs [`FrameCacheSync::on_producer_publish`] and atomically publishes
    /// `frame_len` bytes as the new latest ready frame, returning its monotonic
    /// sequence number.
    ///
    /// On error (e.g., invalid length or concurrent park), the slot is aborted
    /// back to [`SlotPhase::Free`] automatically.
    ///
    /// # Errors
    ///
    /// Returns [`FramePoolError::InvalidFrameLength`],
    /// [`FramePoolError::Parked`], or [`FramePoolError::StateViolation`].
    pub fn commit(mut self, frame_len: usize) -> Result<u32, FramePoolError> {
        ensure(
            frame_len > 0 && frame_len <= self.cap,
            FramePoolError::InvalidFrameLength,
        )?;
        let res = self
            .pool
            .commit_write_slot(self.slot_idx, self.generation, frame_len);
        match res {
            Ok(seq) => {
                self.committed = true;
                ensure(seq > 0, FramePoolError::StateViolation)?;
                Ok(seq)
            }
            Err(err) => Err(err),
        }
    }

    /// Explicitly aborts the in-progress frame and frees the slot.
    #[inline]
    pub fn abort(self) {
        drop(self);
    }
}

impl<S: FrameCacheSync> Drop for WriteSlotLease<'_, '_, S> {
    fn drop(&mut self) {
        if !self.committed {
            self.pool.abort_write_slot(self.slot_idx, self.generation);
        }
    }
}

/// RAII zero-copy reader pin held by Core 0 (`PRO_CPU`) for Port 80 `/snapshot`
/// or Port 81 `/stream`.
///
/// While alive, the pinned slot cannot be recycled by Core 1. Dropping the pin
/// runs [`FrameCacheSync::on_consumer_release`] and atomically decrements the
/// slot refcount, preventing pin leaks by construction.
#[must_use = "FrameSlotPin unpins the frame slot immediately if dropped"]
pub struct FrameSlotPin<'a, 'pool, S: FrameCacheSync> {
    pool: &'pool ZeroCopyFramePool<'a, S>,
    slot_idx: usize,
    len: usize,
    seq: u32,
}

impl<S: FrameCacheSync> FrameSlotPin<'_, '_, S> {
    /// Returns the pinned slot index (`0..POOL_SLOTS`).
    #[inline]
    #[must_use]
    pub const fn slot_index(&self) -> usize {
        self.slot_idx
    }

    /// Returns the valid JPEG frame byte length.
    #[inline]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the pinned frame length is zero.
    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the monotonic sequence number recorded at frame commit.
    #[inline]
    #[must_use]
    pub const fn frame_seq(&self) -> u32 {
        self.seq
    }

    /// Returns a zero-copy immutable slice of the committed JPEG payload.
    #[inline]
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        let Some((ptr, backing_cap)) = self.pool.slot_ptr_and_cap(self.slot_idx) else {
            return &[];
        };
        let slice_len = self.len.min(backing_cap);
        // JUSTIFICATION: Provide zero-copy immutable PSRAM slice to a pinned
        // Core 0 reader (`FrameSlotPin`) on `self.slot_idx`.
        // SAFETY:
        // 1. Preconditions: Live `FrameSlotPin` holds `pin_count >= 1` on `self.slot_idx`.
        // 2. Alignment & Layout: `ptr` is non-null, 4-byte aligned, `slice_len <= backing_cap`.
        // 3. Provenance & Lifetime: `ptr` derives from `'a` backing slice; returned `&[u8]`
        //    lifetime is strictly bounded by `&self` (shorter than `Drop`).
        // 4. Aliasing: Producer cannot transition `self.slot_idx` to `SlotPhase::Writing`
        //    while `pin_count > 0`; multiple concurrent pins form shared `&[u8]`.
        // 5. Synchronization: Pin `AcqRel` CAS synchronized-with producer's `Release` publish.
        // 6. Panic Safety: Length is clamped via `.min(backing_cap)`.
        unsafe { core::slice::from_raw_parts(ptr.as_ptr(), slice_len) }
    }
}

impl<S: FrameCacheSync> Deref for FrameSlotPin<'_, '_, S> {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl<S: FrameCacheSync> Drop for FrameSlotPin<'_, '_, S> {
    fn drop(&mut self) {
        if let Ok((buf_addr, _)) = self.pool.slot_addr_and_cap(self.slot_idx) {
            self.pool
                .cache_sync
                .on_consumer_release(self.slot_idx, buf_addr, self.len);
        }
        self.pool.release_pin_raw(self.slot_idx, true);
    }
}

/// RAII park guard ensuring [`ZeroCopyFramePool`] always resumes Core 1 writes
/// when a `/control` update or OTA Flash section finishes.
#[must_use = "PoolParkGuard resumes Core 1 pool writes immediately if dropped"]
pub struct PoolParkGuard<'a, 'pool, S: FrameCacheSync> {
    pool: &'pool ZeroCopyFramePool<'a, S>,
    resumed: bool,
}

impl<S: FrameCacheSync> PoolParkGuard<'_, '_, S> {
    /// Explicitly clears the parked state so Core 1 can resume writing frames.
    ///
    /// # Errors
    ///
    /// Returns [`FramePoolError::StateViolation`] if the pool was not parked.
    pub fn resume(mut self) -> Result<(), FramePoolError> {
        ensure(!self.resumed, FramePoolError::StateViolation)?;
        let prev = self
            .pool
            .control
            .fetch_and(!(CTRL_PARK_REQUESTED | CTRL_PARK_GUARD), Ordering::AcqRel);
        self.resumed = true;
        ensure(
            (prev & CTRL_PARK_GUARD) != 0,
            FramePoolError::StateViolation,
        )?;
        Ok(())
    }
}

impl<S: FrameCacheSync> Drop for PoolParkGuard<'_, '_, S> {
    fn drop(&mut self) {
        if !self.resumed {
            // R7-7: Clearing park bits on drop guarantees the pool never remains parked.
            let _ = self
                .pool
                .control
                .fetch_and(!(CTRL_PARK_REQUESTED | CTRL_PARK_GUARD), Ordering::AcqRel);
            self.resumed = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(C, align(4))]
    struct AlignedBuf([u8; 64]);

    #[test]
    fn unit_seed_pin_park_and_quiesce_lifecycle() {
        let mut s0 = AlignedBuf([0u8; 64]);
        let mut s1 = AlignedBuf([0u8; 64]);
        let mut s2 = AlignedBuf([0u8; 64]);
        let mut s3 = AlignedBuf([0u8; 64]);
        let pool = ZeroCopyFramePool::new_unbound(CoherentFenceCacheSync);
        pool.bind_slots([&mut s0.0, &mut s1.0, &mut s2.0, &mut s3.0])
            .expect("bind");
        let seq1 = pool.seed_frame(b"\xFF\xD8seed\xFF\xD9").expect("seed");
        assert_eq!(seq1, 1);

        let pin = pool.pin_latest().expect("pin latest");
        assert_eq!(&*pin, b"\xFF\xD8seed\xFF\xD9");
        assert_eq!(pool.stats().active_pins, 1);

        let park = pool.begin_park(ParkMode::InvalidateReady).expect("park");
        assert_eq!(pool.latest_seq(), 0);
        assert_eq!(pool.slot_phase(pin.slot_index()), Ok(SlotPhase::Stale));
        park.resume().expect("resume");

        drop(pin);
        assert_eq!(pool.stats().active_pins, 0);
        assert_eq!(pool.slot_phase(0), Ok(SlotPhase::Free));
    }

    #[test]
    fn unit_pin_if_newer_and_cache_span_alignment() {
        let mut s0 = AlignedBuf([0u8; 64]);
        let mut s1 = AlignedBuf([0u8; 64]);
        let mut s2 = AlignedBuf([0u8; 64]);
        let mut s3 = AlignedBuf([0u8; 64]);
        let pool = ZeroCopyFramePool::new(
            [&mut s0.0, &mut s1.0, &mut s2.0, &mut s3.0],
            NoopFrameCacheSync,
        )
        .expect("new");
        let seq1 = pool.seed_frame(b"\xFF\xD8v1\xFF\xD9").expect("seed");
        assert!(pool.pin_if_newer(seq1).expect("check same").is_none());
        let mut lease = pool
            .try_acquire_write(AcquirePolicy::PreserveLatest)
            .expect("lease");
        lease.as_mut_slice()[..6].copy_from_slice(b"\xFF\xD8v2\xFF\xD9");
        let seq2 = lease.commit(6).expect("commit");
        assert_eq!(seq2, 2);
        let pin = pool
            .pin_if_newer(seq1)
            .expect("check newer")
            .expect("newer pin");
        assert_eq!(pin.frame_seq(), 2);
        assert_eq!(&*pin, b"\xFF\xD8v2\xFF\xD9");
        drop(pin);
        assert_eq!(align_cache_span(0x3F80_0005, 40, 32), Ok((0x3F80_0000, 64)));
    }
}
