//! PSRAM DMA cache coherency abstractions (`cam_drop_psram_cache` /
//! `esp_cache_msync` in `driver/cam_hal.c:103-113`).

use crate::xclk::{align_cache_region, DEFAULT_DCACHE_LINE_SIZE};

/// ESP32-S2 external PSRAM data aperture bounds (`esp32s2/include/soc/soc.h`).
pub const ESP32S2_EXTRAM_DATA_LOW: usize = 0x3F50_0000;
pub const ESP32S2_EXTRAM_DATA_HIGH: usize = 0x3FF8_0000;

/// ESP32-S3 external PSRAM data aperture bounds (`esp32s3/include/soc/soc.h`).
pub const ESP32S3_EXTRAM_DATA_LOW: usize = 0x3C00_0000;
pub const ESP32S3_EXTRAM_DATA_HIGH: usize = 0x3E00_0000;

/// Aligns `[addr, addr + len)` outward to `line_size` and validates that the
/// resulting span fits strictly within `[low, high)` and `u32` ROM arguments.
#[inline]
#[must_use]
pub fn validate_psram_cache_region(
    addr: usize,
    len: usize,
    line_size: usize,
    low: usize,
    high: usize,
) -> Option<(u32, u32)> {
    if len == 0 || low >= high {
        return None;
    }
    let (start, aligned_len) = align_cache_region(addr, len, line_size);
    if aligned_len == 0 || start < low {
        return None;
    }
    let end = start.checked_add(aligned_len)?;
    if end > high {
        return None;
    }
    let start_u32 = u32::try_from(start).ok()?;
    let len_u32 = u32::try_from(aligned_len).ok()?;
    Some((start_u32, len_u32))
}

/// Hardware or mock PSRAM data-cache synchronization interface.
pub trait CacheSync {
    /// Invalidates CPU data cache lines covering `[addr, addr + len)` before
    /// reading DMA-written PSRAM data.
    fn invalidate_region(&mut self, addr: usize, len: usize);

    /// Writes back dirty CPU data cache lines covering `[addr, addr + len)`
    /// before handing memory to DMA.
    fn writeback_region(&mut self, addr: usize, len: usize);
}

/// No-op [`CacheSync`] implementation for DRAM-only or host-test captures.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NoopCacheSync;

impl CacheSync for NoopCacheSync {
    #[inline]
    fn invalidate_region(&mut self, _addr: usize, _len: usize) {}

    #[inline]
    fn writeback_region(&mut self, _addr: usize, _len: usize) {}
}

/// Adapter that aligns every `(addr, len)` region outward to `line_size`
/// boundaries before delegating to `inner` (`cam_drop_psram_cache` parity).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlignedCacheSync<C> {
    inner: C,
    line_size: usize,
}

impl<C> AlignedCacheSync<C> {
    /// Creates an [`AlignedCacheSync`] wrapping `inner` with `line_size` bytes.
    ///
    /// Invalid (zero or non-power-of-two) line sizes fall back to
    /// [`DEFAULT_DCACHE_LINE_SIZE`] (`32`).
    #[inline]
    pub const fn new(inner: C, line_size: usize) -> Self {
        let normalized = if line_size == 0 || !line_size.is_power_of_two() {
            DEFAULT_DCACHE_LINE_SIZE
        } else {
            line_size
        };
        Self {
            inner,
            line_size: normalized,
        }
    }

    /// Returns a shared reference to the wrapped [`CacheSync`] implementation.
    #[inline]
    pub const fn inner(&self) -> &C {
        &self.inner
    }

    /// Returns a mutable reference to the wrapped [`CacheSync`] implementation.
    #[inline]
    pub fn inner_mut(&mut self) -> &mut C {
        &mut self.inner
    }

    /// Returns the normalized power-of-two cache line size in bytes.
    #[inline]
    pub const fn line_size(&self) -> usize {
        self.line_size
    }
}

impl<C: CacheSync> CacheSync for AlignedCacheSync<C> {
    #[inline]
    fn invalidate_region(&mut self, addr: usize, len: usize) {
        let (start, aligned_len) = align_cache_region(addr, len, self.line_size);
        if aligned_len > 0 {
            self.inner.invalidate_region(start, aligned_len);
        }
    }

    #[inline]
    fn writeback_region(&mut self, addr: usize, len: usize) {
        let (start, aligned_len) = align_cache_region(addr, len, self.line_size);
        if aligned_len > 0 {
            self.inner.writeback_region(start, aligned_len);
        }
    }
}

// DEVIATION R8-8: Target/chip feature #[cfg] isolates Xtensa S2/S3 ROM cache symbols. Approved by user on 2026-12-13.
#[cfg(all(target_arch = "xtensa", any(feature = "esp32s2", feature = "esp32s3")))]
pub mod rom_cache {
    use super::{validate_psram_cache_region, CacheSync};
    use crate::xclk::DEFAULT_DCACHE_LINE_SIZE;

    // DEVIATION R9-1: ESP32-S2/S3 ROM cache sync entry points require extern "C" FFI. Approved by user on 2026-12-13.
    extern "C" {
        fn Cache_Invalidate_Addr(addr: u32, size: u32) -> i32;
        fn Cache_WriteBack_Addr(addr: u32, size: u32) -> i32;
    }

    #[inline]
    const fn active_extram_bounds() -> (usize, usize) {
        // DEVIATION R8-8: Target chip feature selects authoritative SOC_EXTRAM_DATA bounds. Approved by user on 2026-12-13.
        #[cfg(feature = "esp32s3")]
        {
            (
                super::ESP32S3_EXTRAM_DATA_LOW,
                super::ESP32S3_EXTRAM_DATA_HIGH,
            )
        }
        // DEVIATION R8-8: Target chip feature selects authoritative SOC_EXTRAM_DATA bounds. Approved by user on 2026-12-13.
        #[cfg(all(feature = "esp32s2", not(feature = "esp32s3")))]
        {
            (
                super::ESP32S2_EXTRAM_DATA_LOW,
                super::ESP32S2_EXTRAM_DATA_HIGH,
            )
        }
    }

    /// Target ROM DCache synchronization adapter for ESP32-S2 / ESP32-S3 PSRAM.
    #[derive(Debug, Clone, Copy, Default)]
    pub struct RomCacheSync;

    impl CacheSync for RomCacheSync {
        #[inline]
        fn invalidate_region(&mut self, addr: usize, len: usize) {
            let (low, high) = active_extram_bounds();
            let Some((start, aligned_len)) =
                validate_psram_cache_region(addr, len, DEFAULT_DCACHE_LINE_SIZE, low, high)
            else {
                return;
            };
            // JUSTIFICATION: ESP32-S2/S3 external PSRAM cache invalidation is provided by ROM `Cache_Invalidate_Addr`.
            // SAFETY: `validate_psram_cache_region` enforces outward cache-line alignment and
            // strict containment within the active chip's `SOC_EXTRAM_DATA_LOW..HIGH` aperture.
            // R7-7: `CacheSync::invalidate_region` is infallible; aligned in-bounds ROM calls return `0`.
            let _ = unsafe { Cache_Invalidate_Addr(start, aligned_len) };
        }

        #[inline]
        fn writeback_region(&mut self, addr: usize, len: usize) {
            let (low, high) = active_extram_bounds();
            let Some((start, aligned_len)) =
                validate_psram_cache_region(addr, len, DEFAULT_DCACHE_LINE_SIZE, low, high)
            else {
                return;
            };
            // JUSTIFICATION: ESP32-S2/S3 external PSRAM cache writeback is provided by ROM `Cache_WriteBack_Addr`.
            // SAFETY: `validate_psram_cache_region` enforces outward cache-line alignment and
            // strict containment within the active chip's `SOC_EXTRAM_DATA_LOW..HIGH` aperture.
            // R7-7: `CacheSync::writeback_region` is infallible; aligned in-bounds ROM calls return `0`.
            let _ = unsafe { Cache_WriteBack_Addr(start, aligned_len) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Default)]
    struct RecordingCache {
        inv_calls: [(usize, usize); 4],
        inv_count: usize,
        wb_calls: [(usize, usize); 4],
        wb_count: usize,
    }

    impl CacheSync for RecordingCache {
        fn invalidate_region(&mut self, addr: usize, len: usize) {
            self.inv_calls[self.inv_count] = (addr, len);
            self.inv_count += 1;
        }

        fn writeback_region(&mut self, addr: usize, len: usize) {
            self.wb_calls[self.wb_count] = (addr, len);
            self.wb_count += 1;
        }
    }

    #[test]
    fn test_cache_sync_rounds_unaligned_psram_range_to_line_boundary() {
        let mut sync32 = AlignedCacheSync::new(RecordingCache::default(), 32);
        sync32.invalidate_region(0x3C00_0005, 100);
        sync32.writeback_region(0x3C00_0005, 100);
        assert_eq!(sync32.inner().inv_count, 1);
        assert_eq!(sync32.inner().inv_calls[0], (0x3C00_0000, 128));
        assert_eq!(sync32.inner().wb_count, 1);
        assert_eq!(sync32.inner().wb_calls[0], (0x3C00_0000, 128));

        let mut sync64 = AlignedCacheSync::new(RecordingCache::default(), 64);
        sync64.invalidate_region(0x3C00_0005, 100);
        sync64.writeback_region(0x3C00_0005, 100);
        assert_eq!(sync64.inner().inv_count, 1);
        assert_eq!(sync64.inner().inv_calls[0], (0x3C00_0000, 128));
        assert_eq!(sync64.inner().wb_count, 1);
        assert_eq!(sync64.inner().wb_calls[0], (0x3C00_0000, 128));

        // Zero-length sync does not invoke inner cache callbacks.
        sync64.invalidate_region(0x3C00_0005, 0);
        sync64.writeback_region(0x3C00_0005, 0);
        assert_eq!(sync64.inner().inv_count, 1);
        assert_eq!(sync64.inner().wb_count, 1);

        let mut noop = NoopCacheSync;
        noop.invalidate_region(0x3C00_0000, 64);
        noop.writeback_region(0x3C00_0000, 64);
    }

    #[test]
    fn test_validate_psram_cache_region_enforces_alignment_and_bounds() {
        assert_eq!(
            validate_psram_cache_region(
                0x3C00_0005,
                100,
                32,
                ESP32S3_EXTRAM_DATA_LOW,
                ESP32S3_EXTRAM_DATA_HIGH,
            ),
            Some((0x3C00_0000, 128))
        );
        assert_eq!(
            validate_psram_cache_region(
                0x3F50_0003,
                40,
                32,
                ESP32S2_EXTRAM_DATA_LOW,
                ESP32S2_EXTRAM_DATA_HIGH,
            ),
            Some((0x3F50_0000, 64))
        );
        // Reject zero length, below aperture, straddling upper bound, or overflow.
        assert_eq!(
            validate_psram_cache_region(
                0x3C00_0000,
                0,
                32,
                ESP32S3_EXTRAM_DATA_LOW,
                ESP32S3_EXTRAM_DATA_HIGH,
            ),
            None
        );
        assert_eq!(
            validate_psram_cache_region(
                0x3BFF_FFF0,
                64,
                32,
                ESP32S3_EXTRAM_DATA_LOW,
                ESP32S3_EXTRAM_DATA_HIGH,
            ),
            None
        );
        assert_eq!(
            validate_psram_cache_region(
                ESP32S3_EXTRAM_DATA_HIGH - 16,
                32,
                32,
                ESP32S3_EXTRAM_DATA_LOW,
                ESP32S3_EXTRAM_DATA_HIGH,
            ),
            None
        );
        assert_eq!(
            validate_psram_cache_region(
                usize::MAX - 8,
                32,
                32,
                ESP32S3_EXTRAM_DATA_LOW,
                ESP32S3_EXTRAM_DATA_HIGH,
            ),
            None
        );
    }
}
