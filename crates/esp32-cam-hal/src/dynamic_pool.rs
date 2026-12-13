//! Optional `alloc`-backed [`DynamicFramePool`] providing 16-byte aligned
//! heap frame buffers routed via [`FrameAllocator`] (`FbLocation::Psram` vs
//! `FbLocation::Dram`, matching `cam_dma_config`).

#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use esp32_cam_types::{CameraError, FbLocation, GrabMode, PixelFormat};

use crate::frame_pool::{FrameGuard, FrameMetadata, SLOT_FREE, SLOT_LEASED, SLOT_READY};

/// Required DMA/cache-line alignment in bytes for [`DynamicFramePool`] frame
/// buffers (`16` bytes).
pub const DYNAMIC_FRAME_ALIGN: usize = 16;

/// Maximum number of slots permitted in a [`DynamicFramePool`].
pub const MAX_DYNAMIC_SLOTS: usize = 16;

/// Maximum single-slot frame buffer payload size in bytes (`4 MiB`).
pub const MAX_DYNAMIC_SLOT_BYTES: usize = 4 * 1024 * 1024;

#[inline]
fn ensure_dyn(condition: bool, error: CameraError) -> Result<(), CameraError> {
    if condition {
        Ok(())
    } else {
        Err(error)
    }
}

/// Allocator hook routing frame buffer allocations by [`FbLocation`]
/// (`Psram` vs `Dram`).
pub trait FrameAllocator {
    /// Allocates a zero-initialized byte buffer of at least `bytes` length in
    /// the requested memory region.
    fn allocate(&mut self, bytes: usize, location: FbLocation) -> Result<Vec<u8>, CameraError>;
}

/// Default [`FrameAllocator`] backed by the active Rust global allocator.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct GlobalFrameAllocator;

impl FrameAllocator for GlobalFrameAllocator {
    fn allocate(&mut self, bytes: usize, _location: FbLocation) -> Result<Vec<u8>, CameraError> {
        let max_alloc = MAX_DYNAMIC_SLOT_BYTES + (DYNAMIC_FRAME_ALIGN - 1);
        ensure_dyn(bytes > 0, CameraError::InvalidArg)?;
        ensure_dyn(bytes <= max_alloc, CameraError::InvalidArg)?;
        // DEVIATION R3-2: DynamicFramePool allocates frame buffers once in new() under optional alloc feature. Approved by user on 2026-12-13.
        // DEVIATION R3-6: Vec-backed aligned storage is required for dynamic heap frame allocation under alloc feature. Approved by user on 2026-12-13.
        let mut buf = Vec::new();
        buf.try_reserve_exact(bytes)
            .map_err(|_| CameraError::NoMem)?;
        buf.resize(bytes, 0);
        ensure_dyn(buf.len() == bytes, CameraError::NoMem)?;
        Ok(buf)
    }
}

#[derive(Debug)]
struct DynamicSlot {
    // DEVIATION R3-6: Vec-backed aligned storage is required for dynamic heap frame allocation under alloc feature. Approved by user on 2026-12-13.
    storage: Vec<u8>,
    align_offset: usize,
    buf_cap: usize,
    meta: FrameMetadata,
    state: AtomicU8,
}

/// Dynamic heap-backed multi-slot frame pool with guaranteed 16-byte aligned
/// frame buffers (`#![forbid(unsafe_code)]`).
#[derive(Debug)]
pub struct DynamicFramePool {
    // DEVIATION R3-6: Vec-backed aligned storage is required for dynamic heap frame allocation under alloc feature. Approved by user on 2026-12-13.
    slots: Vec<DynamicSlot>,
    buf_cap: usize,
    grab_mode: GrabMode,
    location: FbLocation,
    next_seq: u64,
    write_cursor: AtomicUsize,
}

impl DynamicFramePool {
    /// Allocates `slot_count` 16-byte aligned frame slots of `buf_cap` bytes
    /// each once during initialization using `allocator`.
    pub fn new_with_allocator<A: FrameAllocator>(
        slot_count: usize,
        buf_cap: usize,
        grab_mode: GrabMode,
        location: FbLocation,
        allocator: &mut A,
    ) -> Result<Self, CameraError> {
        ensure_dyn(slot_count > 0, CameraError::InvalidArg)?;
        ensure_dyn(slot_count <= MAX_DYNAMIC_SLOTS, CameraError::InvalidArg)?;
        ensure_dyn(buf_cap > 0, CameraError::InvalidArg)?;
        ensure_dyn(buf_cap <= MAX_DYNAMIC_SLOT_BYTES, CameraError::InvalidArg)?;

        let alloc_len = buf_cap
            .checked_add(DYNAMIC_FRAME_ALIGN - 1)
            .ok_or(CameraError::Overflow)?;
        // DEVIATION R3-2: DynamicFramePool allocates frame buffers once in new() under optional alloc feature. Approved by user on 2026-12-13.
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(slot_count)
            .map_err(|_| CameraError::NoMem)?;

        for idx in 0..MAX_DYNAMIC_SLOTS {
            if idx >= slot_count {
                break;
            }
            let raw = allocator.allocate(alloc_len, location)?;
            ensure_dyn(raw.len() >= alloc_len, CameraError::NoMem)?;
            let addr = raw.as_ptr() as usize;
            let align_mask = DYNAMIC_FRAME_ALIGN - 1;
            let align_offset = (DYNAMIC_FRAME_ALIGN - (addr & align_mask)) & align_mask;
            let aligned_ptr = raw[align_offset..align_offset + buf_cap].as_ptr() as usize;
            ensure_dyn(
                aligned_ptr.is_multiple_of(DYNAMIC_FRAME_ALIGN),
                CameraError::HardwareError,
            )?;
            slots.push(DynamicSlot {
                storage: raw,
                align_offset,
                buf_cap,
                meta: FrameMetadata::default(),
                state: AtomicU8::new(SLOT_FREE),
            });
        }
        ensure_dyn(slots.len() == slot_count, CameraError::NoMem)?;

        Ok(Self {
            slots,
            buf_cap,
            grab_mode,
            location,
            next_seq: 1,
            write_cursor: AtomicUsize::new(0),
        })
    }

    /// Allocates `slot_count` 16-byte aligned frame slots using
    /// [`GlobalFrameAllocator`].
    pub fn new(
        slot_count: usize,
        buf_cap: usize,
        grab_mode: GrabMode,
        location: FbLocation,
    ) -> Result<Self, CameraError> {
        ensure_dyn(slot_count > 0, CameraError::InvalidArg)?;
        ensure_dyn(buf_cap > 0, CameraError::InvalidArg)?;
        let mut allocator = GlobalFrameAllocator;
        Self::new_with_allocator(slot_count, buf_cap, grab_mode, location, &mut allocator)
    }

    /// Returns the configured [`FbLocation`].
    #[inline]
    #[must_use]
    pub const fn location(&self) -> FbLocation {
        self.location
    }

    /// Returns the number of slots currently in [`SLOT_FREE`] state.
    #[must_use]
    pub fn free_count(&self) -> usize {
        let mut free = 0usize;
        for slot in self.slots.iter().take(MAX_DYNAMIC_SLOTS) {
            if slot.state.load(Ordering::Acquire) == SLOT_FREE {
                free += 1;
            }
        }
        free
    }

    /// Returns the number of completed frames currently waiting in
    /// [`SLOT_READY`] state.
    #[must_use]
    pub fn available_frames(&self) -> usize {
        let mut ready = 0usize;
        for slot in self.slots.iter().take(MAX_DYNAMIC_SLOTS) {
            if slot.state.load(Ordering::Acquire) == SLOT_READY {
                ready += 1;
            }
        }
        ready
    }

    /// Resets all slots back to [`SLOT_FREE`] and zeroes buffers.
    pub fn return_all(&mut self) {
        for slot in self.slots.iter_mut().take(MAX_DYNAMIC_SLOTS) {
            let start = slot.align_offset;
            let end = start.saturating_add(slot.buf_cap).min(slot.storage.len());
            slot.storage[start..end].fill(0);
            slot.meta.len = 0;
            slot.state.store(SLOT_FREE, Ordering::Release);
        }
    }

    fn select_write_slot(&self) -> Result<usize, CameraError> {
        let count = self.slots.len();
        ensure_dyn(count > 0, CameraError::NoMem)?;
        ensure_dyn(count <= MAX_DYNAMIC_SLOTS, CameraError::InvalidState)?;
        let start = self.write_cursor.load(Ordering::Relaxed) % count;

        for offset in 0..MAX_DYNAMIC_SLOTS {
            if offset >= count {
                break;
            }
            let idx = (start + offset) % count;
            if self.slots[idx].state.load(Ordering::Acquire) == SLOT_FREE {
                // Previous cursor value is unused; only the atomic round-robin advance matters.
                let _ = self.write_cursor.fetch_add(1, Ordering::Relaxed);
                return Ok(idx);
            }
        }

        ensure_dyn(self.grab_mode == GrabMode::Latest, CameraError::NoMem)?;
        let mut oldest: Option<(u64, usize)> = None;
        for offset in 0..MAX_DYNAMIC_SLOTS {
            if offset >= count {
                break;
            }
            let idx = (start + offset) % count;
            if self.slots[idx].state.load(Ordering::Acquire) == SLOT_READY {
                let seq = self.slots[idx].meta.sequence;
                match oldest {
                    None => oldest = Some((seq, idx)),
                    Some((best_seq, _)) if seq < best_seq => oldest = Some((seq, idx)),
                    _ => {}
                }
            }
        }
        let Some((_, chosen)) = oldest else {
            return Err(CameraError::NoMem);
        };
        ensure_dyn(chosen < count, CameraError::InvalidState)?;
        // Previous cursor value is unused; only the atomic round-robin advance matters.
        let _ = self.write_cursor.fetch_add(1, Ordering::Relaxed);
        Ok(chosen)
    }

    /// Pushes a complete frame payload into the pool according to `grab_mode`.
    pub fn push_frame(
        &mut self,
        payload: &[u8],
        width: u16,
        height: u16,
        format: PixelFormat,
        timestamp_us: u64,
    ) -> Result<usize, CameraError> {
        ensure_dyn(payload.len() <= self.buf_cap, CameraError::BufferTooSmall)?;
        ensure_dyn(!self.slots.is_empty(), CameraError::NoMem)?;
        ensure_dyn(
            self.slots.len() <= MAX_DYNAMIC_SLOTS,
            CameraError::InvalidState,
        )?;

        let idx = self.select_write_slot()?;
        ensure_dyn(idx < self.slots.len(), CameraError::InvalidState)?;

        let slot = &mut self.slots[idx];
        let start = slot.align_offset;
        let end = start
            .checked_add(slot.buf_cap)
            .ok_or(CameraError::Overflow)?;
        ensure_dyn(end <= slot.storage.len(), CameraError::InvalidState)?;

        let slice = &mut slot.storage[start..end];
        slice[..payload.len()].copy_from_slice(payload);
        slice[payload.len()..].fill(0);

        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        slot.meta = FrameMetadata {
            len: payload.len(),
            width,
            height,
            format,
            timestamp_us,
            sequence: seq,
        };
        slot.state.store(SLOT_READY, Ordering::Release);

        if self.grab_mode == GrabMode::Latest {
            for other_idx in 0..MAX_DYNAMIC_SLOTS {
                if other_idx >= self.slots.len() {
                    break;
                }
                if other_idx != idx
                    && self.slots[other_idx].state.load(Ordering::Acquire) == SLOT_READY
                {
                    let other = &mut self.slots[other_idx];
                    let o_start = other.align_offset;
                    let o_end = o_start
                        .saturating_add(other.buf_cap)
                        .min(other.storage.len());
                    other.storage[o_start..o_end].fill(0);
                    other.meta.len = 0;
                    other.state.store(SLOT_FREE, Ordering::Release);
                }
            }
        }
        Ok(idx)
    }

    fn select_ready_slot(&self) -> Result<usize, CameraError> {
        let count = self.slots.len();
        ensure_dyn(count > 0, CameraError::Timeout)?;
        ensure_dyn(count <= MAX_DYNAMIC_SLOTS, CameraError::InvalidState)?;

        let mut picked: Option<(u64, usize)> = None;
        for idx in 0..MAX_DYNAMIC_SLOTS {
            if idx >= count {
                break;
            }
            if self.slots[idx].state.load(Ordering::Acquire) == SLOT_READY {
                let seq = self.slots[idx].meta.sequence;
                let replace = match picked {
                    None => true,
                    Some((best_seq, _)) => match self.grab_mode {
                        GrabMode::WhenEmpty => seq < best_seq,
                        GrabMode::Latest => seq >= best_seq,
                    },
                };
                if replace {
                    picked = Some((seq, idx));
                }
            }
        }
        let Some((_, chosen)) = picked else {
            return Err(CameraError::Timeout);
        };
        ensure_dyn(chosen < count, CameraError::InvalidState)?;
        ensure_dyn(
            self.slots[chosen].meta.len <= self.buf_cap,
            CameraError::CorruptedFrame,
        )?;
        Ok(chosen)
    }

    /// Takes the next available [`SLOT_READY`] frame and returns an RAII
    /// [`FrameGuard`] whose backing slice is guaranteed 16-byte aligned.
    pub fn take(&mut self) -> Result<FrameGuard<'_>, CameraError> {
        ensure_dyn(!self.slots.is_empty(), CameraError::Timeout)?;
        ensure_dyn(
            self.slots.len() <= MAX_DYNAMIC_SLOTS,
            CameraError::InvalidState,
        )?;

        let idx = self.select_ready_slot()?;
        ensure_dyn(idx < self.slots.len(), CameraError::InvalidState)?;

        let slot = &mut self.slots[idx];
        let meta = slot.meta;
        let start = slot.align_offset;
        let end = start
            .checked_add(slot.buf_cap)
            .ok_or(CameraError::Overflow)?;
        ensure_dyn(end <= slot.storage.len(), CameraError::InvalidState)?;

        let data = &mut slot.storage[start..end];
        let aligned = (data.as_ptr() as usize).is_multiple_of(DYNAMIC_FRAME_ALIGN);
        ensure_dyn(aligned, CameraError::HardwareError)?;

        slot.state
            .compare_exchange(SLOT_READY, SLOT_LEASED, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| CameraError::Timeout)?;

        Ok(FrameGuard::from_parts(
            data,
            meta.len,
            meta,
            idx,
            &slot.state,
        ))
    }
}
