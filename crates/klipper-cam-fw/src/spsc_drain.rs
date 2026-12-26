//! Pure-Rust, host-testable Core 0 SPSC-to-triple-buffer frame assembler and
//! adaptive drain policy.
//!
//! Decouples chunk assembly into `write_idx` (`can_write_slot()`) from ready
//! slot publication (`can_commit_write()`), so pinned Port 80 `/snapshot`
//! readers on `ready_idx` never stall Core 1's SPSC ring into `RingFull`
//! aborts on large (`~59 KiB`) JPEG payloads.

#![forbid(unsafe_code)]

use crate::frame_buffer::TripleFrameBuffer;
use crate::spsc_ring::{JPEG_SPSC_CHUNK_BYTES, SPSC_FLAG_ABORT, SPSC_FLAG_EOF, SPSC_FLAG_SOF};

/// Maximum drain passes allowed when no Port 81 stream is active.
pub const SPSC_IDLE_MAX_PASSES: usize = 16;

/// Base drain passes while streaming when the SPSC ring is lightly loaded.
pub const SPSC_STREAM_LIGHT_PASSES: usize = 1;

/// Expanded drain passes while streaming when the ring is at least half full
/// or mid-frame, sufficient to drain an entire `~59 KiB` frame (`4 * 16 KiB`).
pub const SPSC_STREAM_HEAVY_PASSES: usize = 4;

const ALL_VALID_FLAGS: u8 = SPSC_FLAG_SOF | SPSC_FLAG_EOF | SPSC_FLAG_ABORT;

/// Error returned when an SPSC drain precondition or invariant is violated.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpscDrainError {
    /// Provided ring capacity is zero.
    InvalidRingCapacity,
    /// Reported pending chunk count exceeds ring capacity.
    PendingExceedsCapacity,
    /// Chunk payload exceeds [`JPEG_SPSC_CHUNK_BYTES`].
    ChunkTooLarge,
    /// Chunk flags contain undefined bits.
    InvalidFlags,
    /// Destination triple-buffer write slot has zero capacity.
    EmptyWriteSlot,
    /// Internal assembled length exceeded the destination slot bound.
    WriteLengthOutOfBounds,
}

/// Outcome of ingesting a single SPSC chunk.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkIngestOutcome {
    /// Chunk accumulated or ignored without completing a frame.
    Accumulated,
    /// Completed frame was committed immediately to `ready_idx`.
    Committed(usize),
    /// Completed frame is staged in `write_idx` awaiting `ready_idx` unpin.
    DeferredCommit(usize),
    /// Frame was aborted or overflowed the destination slot.
    Discarded,
}

fn ensure(condition: bool, err: SpscDrainError) -> Result<(), SpscDrainError> {
    if condition {
        Ok(())
    } else {
        Err(err)
    }
}

/// Computes the adaptive SPSC drain pass budget for the current loop tick.
///
/// # Errors
///
/// Returns [`SpscDrainError::InvalidRingCapacity`] if `ring_capacity == 0`, or
/// [`SpscDrainError::PendingExceedsCapacity`] if `pending_chunks > ring_capacity`.
pub fn drain_pass_budget(
    p81_active: bool,
    pending_chunks: usize,
    ring_capacity: usize,
    in_frame: bool,
) -> Result<usize, SpscDrainError> {
    ensure(ring_capacity > 0, SpscDrainError::InvalidRingCapacity)?;
    ensure(
        pending_chunks <= ring_capacity,
        SpscDrainError::PendingExceedsCapacity,
    )?;
    if !p81_active {
        return Ok(SPSC_IDLE_MAX_PASSES);
    }
    let half_ring = ring_capacity / 2;
    let passes = if in_frame || pending_chunks >= half_ring {
        SPSC_STREAM_HEAVY_PASSES
    } else {
        SPSC_STREAM_LIGHT_PASSES
    };
    ensure(passes >= 1, SpscDrainError::InvalidRingCapacity)?;
    ensure(
        passes <= SPSC_IDLE_MAX_PASSES,
        SpscDrainError::InvalidRingCapacity,
    )?;
    Ok(passes)
}

/// Stateful Core 0 assembler bridging `Core1JpegSpsc` chunks into a
/// [`TripleFrameBuffer`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SpscFrameAssembler {
    write_len: usize,
    in_frame: bool,
    pending_commit_len: Option<usize>,
    deferred_overwrites: u32,
}

impl SpscFrameAssembler {
    /// Creates an idle assembler with zero buffered bytes.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            write_len: 0,
            in_frame: false,
            pending_commit_len: None,
            deferred_overwrites: 0,
        }
    }

    /// Returns `true` while actively assembling an in-progress frame.
    #[must_use]
    pub const fn is_in_frame(&self) -> bool {
        self.in_frame
    }

    /// Returns `true` when a completed frame awaits `ready_idx` unpin.
    #[must_use]
    pub const fn has_pending_commit(&self) -> bool {
        self.pending_commit_len.is_some()
    }

    /// Returns the count of completed deferred frames overwritten because
    /// `ready_idx` remained pinned while newer Core 1 chunks arrived.
    #[must_use]
    pub const fn deferred_overwrites(&self) -> u32 {
        self.deferred_overwrites
    }

    /// Prepares the write slot before popping an SPSC batch.
    ///
    /// First commits any previously deferred complete frame once `ready_idx`
    /// unpins. If `ready_idx` is still pinned while the SPSC ring builds up
    /// pressure (`pending_chunks >= ring_capacity / 2`), drops the stale
    /// deferred frame so Core 1 never stalls into `RingFull` aborts.
    ///
    /// Returns `Ok(true)` when the caller may pop SPSC chunks into `write_idx`.
    ///
    /// # Errors
    ///
    /// Returns [`SpscDrainError`] if ring capacity invariants are violated.
    pub fn prepare_pass<'buf>(
        &mut self,
        triple_fb: &mut TripleFrameBuffer<'buf>,
        pending_chunks: usize,
        ring_capacity: usize,
        mut on_commit: impl FnMut(&mut TripleFrameBuffer<'buf>, usize),
    ) -> Result<bool, SpscDrainError> {
        ensure(ring_capacity > 0, SpscDrainError::InvalidRingCapacity)?;
        ensure(
            pending_chunks <= ring_capacity,
            SpscDrainError::PendingExceedsCapacity,
        )?;
        let slot_cap = triple_fb.write_slot_mut().len();
        ensure(slot_cap > 0, SpscDrainError::EmptyWriteSlot)?;

        if let Some(pending_len) = self.pending_commit_len {
            ensure(
                pending_len > 0 && pending_len <= slot_cap,
                SpscDrainError::WriteLengthOutOfBounds,
            )?;
            if triple_fb.can_commit_write() {
                self.pending_commit_len = None;
                on_commit(triple_fb, pending_len);
                ensure(
                    self.pending_commit_len.is_none(),
                    SpscDrainError::WriteLengthOutOfBounds,
                )?;
            } else if pending_chunks >= (ring_capacity / 2).max(1) {
                // Keep Core 1's SPSC ring draining rather than overflowing while
                // a slow snapshot reader holds `ready_idx` pinned.
                self.pending_commit_len = None;
                self.deferred_overwrites = self.deferred_overwrites.saturating_add(1);
            } else {
                return Ok(false);
            }
        }
        Ok(triple_fb.can_write_slot())
    }

    fn append_chunk_bytes(
        &mut self,
        triple_fb: &mut TripleFrameBuffer<'_>,
        chunk: &[u8],
    ) -> Result<bool, SpscDrainError> {
        ensure(
            chunk.len() <= JPEG_SPSC_CHUNK_BYTES,
            SpscDrainError::ChunkTooLarge,
        )?;
        if !triple_fb.can_write_slot() {
            self.in_frame = false;
            self.write_len = 0;
            return Ok(false);
        }
        let dst = triple_fb.write_slot_mut();
        let slot_cap = dst.len();
        ensure(slot_cap > 0, SpscDrainError::EmptyWriteSlot)?;
        ensure(
            self.write_len <= slot_cap,
            SpscDrainError::WriteLengthOutOfBounds,
        )?;
        let Some(end) = self.write_len.checked_add(chunk.len()) else {
            self.in_frame = false;
            self.write_len = 0;
            return Ok(false);
        };
        if end > slot_cap {
            self.in_frame = false;
            self.write_len = 0;
            return Ok(false);
        }
        ensure(
            end >= self.write_len,
            SpscDrainError::WriteLengthOutOfBounds,
        )?;
        dst[self.write_len..end].copy_from_slice(chunk);
        self.write_len = end;
        ensure(
            self.write_len <= slot_cap,
            SpscDrainError::WriteLengthOutOfBounds,
        )?;
        Ok(true)
    }

    /// Ingests one SPSC chunk into `triple_fb`'s write slot, committing at
    /// `SPSC_FLAG_EOF` immediately if `ready_idx` is unpinned or deferring
    /// publication until `ready_idx` unpins.
    ///
    /// # Errors
    ///
    /// Returns [`SpscDrainError`] if chunk size, flag bits, or write-slot
    /// bounds are invalid.
    pub fn ingest_chunk<'buf>(
        &mut self,
        triple_fb: &mut TripleFrameBuffer<'buf>,
        chunk: &[u8],
        flags: u8,
        mut on_commit: impl FnMut(&mut TripleFrameBuffer<'buf>, usize),
    ) -> Result<ChunkIngestOutcome, SpscDrainError> {
        ensure(
            chunk.len() <= JPEG_SPSC_CHUNK_BYTES,
            SpscDrainError::ChunkTooLarge,
        )?;
        ensure(
            (flags & !ALL_VALID_FLAGS) == 0,
            SpscDrainError::InvalidFlags,
        )?;
        let slot_cap = triple_fb.write_slot_mut().len();
        ensure(slot_cap > 0, SpscDrainError::EmptyWriteSlot)?;
        ensure(
            self.write_len <= slot_cap,
            SpscDrainError::WriteLengthOutOfBounds,
        )?;

        if (flags & SPSC_FLAG_ABORT) != 0 {
            self.write_len = 0;
            self.in_frame = false;
            if (flags & SPSC_FLAG_SOF) == 0 {
                return Ok(ChunkIngestOutcome::Discarded);
            }
        }
        if (flags & SPSC_FLAG_SOF) != 0 {
            self.write_len = 0;
            self.in_frame = true;
            if self.pending_commit_len.take().is_some() {
                self.deferred_overwrites = self.deferred_overwrites.saturating_add(1);
            }
        }
        if self.in_frame && !chunk.is_empty() && !self.append_chunk_bytes(triple_fb, chunk)? {
            return Ok(ChunkIngestOutcome::Discarded);
        }
        if (flags & SPSC_FLAG_EOF) != 0 && self.in_frame {
            self.in_frame = false;
            let written_len = self.write_len;
            self.write_len = 0;
            ensure(
                written_len <= slot_cap,
                SpscDrainError::WriteLengthOutOfBounds,
            )?;
            if written_len == 0 {
                return Ok(ChunkIngestOutcome::Discarded);
            }
            if triple_fb.can_commit_write() {
                on_commit(triple_fb, written_len);
                return Ok(ChunkIngestOutcome::Committed(written_len));
            }
            self.pending_commit_len = Some(written_len);
            return Ok(ChunkIngestOutcome::DeferredCommit(written_len));
        }
        Ok(ChunkIngestOutcome::Accumulated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assembles_while_ready_slot_pinned_and_commits_on_unpin() {
        let mut s0 = [0u8; 4096];
        let mut s1 = [0u8; 4096];
        let mut s2 = [0u8; 4096];
        let mut fb = TripleFrameBuffer::new(&mut s0, &mut s1, &mut s2, &[0xFF, 0xD8, 0xFF, 0xD9])
            .expect("triple fb");
        fb.write_slot_mut()[..4].copy_from_slice(&[0xFF, 0xD8, 0xFF, 0xD9]);
        let _ = fb.commit_write_slot(4).expect("seed");
        let pin = fb.pin_latest_snapshot_slot();
        assert!(!fb.can_commit_write());
        assert!(fb.can_write_slot());

        let mut asm = SpscFrameAssembler::new();
        assert!(!asm.has_pending_commit());
        let mut committed = 0usize;
        assert!(asm
            .prepare_pass(&mut fb, 10, 31, |t, n| {
                let _ = t.commit_write_slot(n);
                committed += 1;
            })
            .expect("prepare"));

        let c1 = [0xAAu8; 1024];
        let c2 = [0xBBu8; 512];
        assert_eq!(
            asm.ingest_chunk(&mut fb, &c1, SPSC_FLAG_SOF, |t, n| {
                let _ = t.commit_write_slot(n);
                committed += 1;
            })
            .expect("sof"),
            ChunkIngestOutcome::Accumulated
        );
        assert!(!asm.has_pending_commit());
        assert_eq!(
            asm.ingest_chunk(&mut fb, &c2, SPSC_FLAG_EOF, |t, n| {
                let _ = t.commit_write_slot(n);
                committed += 1;
            })
            .expect("eof"),
            ChunkIngestOutcome::DeferredCommit(1536)
        );
        assert!(asm.has_pending_commit());
        assert_eq!(committed, 0);

        fb.unpin_slot(pin);
        assert!(asm
            .prepare_pass(&mut fb, 0, 31, |t, n| {
                let _ = t.commit_write_slot(n);
                committed += 1;
            })
            .expect("commit after unpin"));
        assert!(!asm.has_pending_commit());
        assert_eq!(committed, 1);
        assert_eq!(fb.latest_snapshot_frame().len(), 1536);
    }

    #[test]
    fn adaptive_budget_scales_for_large_frames_and_rejects_bad_args() {
        assert_eq!(
            drain_pass_budget(false, 0, 31, false).expect("idle"),
            SPSC_IDLE_MAX_PASSES
        );
        assert_eq!(
            drain_pass_budget(true, 4, 31, false).expect("light"),
            SPSC_STREAM_LIGHT_PASSES
        );
        assert_eq!(
            drain_pass_budget(true, 16, 31, false).expect("heavy depth"),
            SPSC_STREAM_HEAVY_PASSES
        );
        assert_eq!(
            drain_pass_budget(true, 2, 31, true).expect("mid frame"),
            SPSC_STREAM_HEAVY_PASSES
        );
        assert_eq!(
            drain_pass_budget(true, 0, 0, false),
            Err(SpscDrainError::InvalidRingCapacity)
        );
        assert_eq!(
            drain_pass_budget(true, 32, 31, false),
            Err(SpscDrainError::PendingExceedsCapacity)
        );
    }
}
