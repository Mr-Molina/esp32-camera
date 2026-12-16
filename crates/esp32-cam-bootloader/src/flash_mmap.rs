//! SPI0 cache-mapped decrypted flash reader (`BootMmapScratch`).
//!
//! Reserves the top two MMU pages of `DROM0` during second-stage boot
//! verification to read Flash-Encryption-protected sectors through the
//! hardware SPI0 decryptor, then tears down the scratch mapping before
//! application MMU programming.

use crate::rom_boundary::mmu_layout_for_soc;
use crate::rom_boundary::CacheControl;
use crate::rom_boundary::CpuId;
use crate::rom_boundary::FlashError;
use crate::soc::ensure;
use crate::soc::SocProfile;
use crate::soc::ACTIVE_SOC;

/// Maximum number of scratch MMU read iterations (`4096 * 16 KiB = 64 MiB`).
const MAX_MMAP_READ_CHUNKS: usize = 4096;

/// Two-page `DROM0` scratch window for SPI0 hardware-decrypted flash reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootMmapScratch {
    drom0_start: u32,
    drom0_end: u32,
    vaddr_base: u32,
    page_size: u32,
    mapped: bool,
}

impl Default for BootMmapScratch {
    fn default() -> Self {
        Self::new()
    }
}

impl BootMmapScratch {
    /// Creates a new unmapped `BootMmapScratch` at the top of `DROM0` for
    /// `soc`, honoring the chip's MMU page size and entry table span.
    #[must_use]
    pub const fn for_soc(soc: &SocProfile) -> Self {
        let page_size = soc.mmu_page_size;
        let mmu_entries = mmu_layout_for_soc(soc.family).entries;
        let mmu_span = mmu_entries.saturating_mul(page_size);
        let hw_end = soc.drom0_start.saturating_add(mmu_span);
        let drom0_end = if hw_end < soc.drom0_end {
            hw_end
        } else {
            soc.drom0_end
        };
        let vaddr_base = drom0_end - 2 * page_size;
        Self {
            drom0_start: soc.drom0_start,
            drom0_end,
            vaddr_base,
            page_size,
            mapped: false,
        }
    }

    /// Creates a new unmapped `BootMmapScratch` at the top of `DROM0` for
    /// [`ACTIVE_SOC`].
    #[must_use]
    pub const fn new() -> Self {
        Self::for_soc(&ACTIVE_SOC)
    }

    /// Returns the base virtual address of the two-page `DROM0` scratch window.
    #[must_use]
    pub const fn vaddr_base(&self) -> u32 {
        self.vaddr_base
    }

    /// Returns the active MMU page granularity in bytes (`16`/`32`/`64 KiB`).
    #[must_use]
    pub const fn page_size(&self) -> u32 {
        self.page_size
    }

    /// Returns `true` when scratch pages are currently mapped in the PRO MMU.
    #[must_use]
    pub const fn is_mapped(&self) -> bool {
        self.mapped
    }

    /// Maps up to `page_size` bytes starting at physical flash `paddr` into
    /// the `DROM0` scratch window and returns the virtual address for `paddr`.
    ///
    /// # Errors
    /// Returns [`FlashError`] if parameters are invalid or MMU mapping fails.
    pub fn map_window<C: CacheControl>(
        &mut self,
        cache: &mut C,
        paddr: u32,
        len: usize,
    ) -> Result<u32, FlashError> {
        ensure(
            self.page_size > 0 && self.page_size.is_power_of_two(),
            FlashError::ReadFailed,
        )?;
        let scratch_end = self
            .vaddr_base
            .checked_add(self.page_size.saturating_mul(2))
            .ok_or(FlashError::OutOfBounds)?;
        ensure(
            self.vaddr_base >= self.drom0_start && scratch_end <= self.drom0_end,
            FlashError::OutOfBounds,
        )?;
        ensure(
            len > 0 && len <= self.page_size as usize,
            FlashError::OutOfBounds,
        )?;

        let page_mask = self.page_size - 1;
        let paddr_aligned = paddr & !page_mask;
        let in_page = paddr & page_mask;
        let len_u32 = u32::try_from(len).map_err(|_| FlashError::OutOfBounds)?;
        let _paddr_end = paddr.checked_add(len_u32).ok_or(FlashError::OutOfBounds)?;
        let span = in_page
            .checked_add(len_u32)
            .ok_or(FlashError::OutOfBounds)?;
        let page_count: u32 = if span > self.page_size { 2 } else { 1 };
        ensure(page_count == 1 || page_count == 2, FlashError::OutOfBounds)?;
        let mapped_span = page_count
            .checked_mul(self.page_size)
            .ok_or(FlashError::OutOfBounds)?;
        let _mapped_end = paddr_aligned
            .checked_add(mapped_span)
            .ok_or(FlashError::OutOfBounds)?;

        cache.disable_and_flush();
        let mapped_ok = cache.mmu_map_pages(CpuId::Pro, self.vaddr_base, paddr_aligned, page_count);
        if !mapped_ok {
            cache.mmu_init(CpuId::Pro);
            self.mapped = false;
            return Err(FlashError::ReadFailed);
        }
        self.mapped = true;
        ensure(self.mapped, FlashError::ReadFailed)?;
        cache.flush_cache(CpuId::Pro);
        cache.enable_cache(CpuId::Pro);

        Ok(self.vaddr_base + in_page)
    }

    /// Unmaps the `DROM0` scratch pages and flushes the PRO cache so stale
    /// bootloader MMU entries never leak into application XIP execution.
    pub fn teardown<C: CacheControl>(&mut self, cache: &mut C) {
        cache.disable_and_flush();
        cache.mmu_init(CpuId::Pro);
        cache.flush_cache(CpuId::Pro);
        self.mapped = false;
    }

    fn read_chunk<C: CacheControl, F>(
        &mut self,
        cache: &mut C,
        offset: u32,
        dst_all: &mut [u8],
        written: usize,
        read_window: &mut F,
    ) -> Result<usize, FlashError>
    where
        F: FnMut(u32, u32, &mut [u8]) -> Result<(), FlashError>,
    {
        ensure(
            self.page_size > 0 && self.page_size.is_power_of_two(),
            FlashError::ReadFailed,
        )?;
        ensure(written < dst_all.len(), FlashError::OutOfBounds)?;
        let remaining = dst_all.len() - written;
        let chunk_len = remaining.min(self.page_size as usize);
        let written_u32 = u32::try_from(written).map_err(|_| FlashError::OutOfBounds)?;
        let curr_off = offset
            .checked_add(written_u32)
            .ok_or(FlashError::OutOfBounds)?;
        let vaddr = self.map_window(cache, curr_off, chunk_len)?;
        let dst = dst_all
            .get_mut(written..written + chunk_len)
            .ok_or(FlashError::OutOfBounds)?;
        read_window(vaddr, curr_off, dst)?;
        Ok(chunk_len)
    }

    /// Reads `out.len()` bytes starting at `offset` through `map_window` using
    /// `read_window(vaddr, paddr, dst)`, tearing down the scratch mapping on
    /// completion or error.
    ///
    /// # Errors
    /// Returns [`FlashError`] on bounds overflow, mapping failure, or read
    /// failure.
    pub fn read_with_mapper<C: CacheControl, F>(
        &mut self,
        cache: &mut C,
        offset: u32,
        out: &mut [u8],
        mut read_window: F,
    ) -> Result<(), FlashError>
    where
        F: FnMut(u32, u32, &mut [u8]) -> Result<(), FlashError>,
    {
        ensure(
            self.page_size > 0 && self.page_size.is_power_of_two(),
            FlashError::ReadFailed,
        )?;
        ensure(
            self.vaddr_base >= self.drom0_start && self.vaddr_base < self.drom0_end,
            FlashError::OutOfBounds,
        )?;
        let total_u32 = u32::try_from(out.len()).map_err(|_| FlashError::OutOfBounds)?;
        ensure(
            offset.checked_add(total_u32).is_some(),
            FlashError::OutOfBounds,
        )?;

        if out.is_empty() {
            self.teardown(cache);
            ensure(!self.is_mapped(), FlashError::ReadFailed)?;
            return Ok(());
        }

        let mut written = 0usize;
        let mut loop_result = Ok(());
        for _ in 0..MAX_MMAP_READ_CHUNKS {
            if written >= out.len() {
                break;
            }
            match self.read_chunk(cache, offset, out, written, &mut read_window) {
                Ok(chunk_len) => written += chunk_len,
                Err(err) => {
                    loop_result = Err(err);
                    break;
                }
            }
        }

        self.teardown(cache);
        ensure(!self.is_mapped(), FlashError::ReadFailed)?;
        loop_result?;
        ensure(written == out.len(), FlashError::OutOfBounds)?;
        Ok(())
    }

    /// Reads `out.len()` hardware-decrypted bytes from `offset` via the `DROM0`
    /// scratch MMU window on target hardware.
    ///
    /// # Errors
    /// Returns [`FlashError`] on bounds overflow, mapping failure, or invalid
    /// `DROM0` window address.
    // DEVIATION R8-8: Target architecture cfg gate for hardware DROM0 reads.
    // Approved by Jose Molina on 2026-12-13.
    #[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
    pub fn read_decrypted<C: CacheControl>(
        &mut self,
        cache: &mut C,
        offset: u32,
        out: &mut [u8],
    ) -> Result<(), FlashError> {
        ensure(self.page_size > 0, FlashError::ReadFailed)?;
        ensure(u32::try_from(out.len()).is_ok(), FlashError::OutOfBounds)?;
        let drom_start = self.drom0_start;
        let drom_end = self.drom0_end;
        let psize = self.page_size;
        self.read_with_mapper(cache, offset, out, |vaddr, paddr, dst| {
            read_volatile_drom_window(vaddr, paddr, dst, drom_start, drom_end, psize)
        })
    }
}

// DEVIATION R8-8: Target architecture cfg gate for hardware DROM0 reads.
// Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
fn read_volatile_drom_window(
    vaddr: u32,
    _paddr: u32,
    dst: &mut [u8],
    drom0_start: u32,
    drom0_end: u32,
    page_size: u32,
) -> Result<(), FlashError> {
    let dst_len = u32::try_from(dst.len()).map_err(|_| FlashError::OutOfBounds)?;
    let end = vaddr.checked_add(dst_len).ok_or(FlashError::OutOfBounds)?;
    ensure(
        vaddr >= drom0_start && end <= drom0_end,
        FlashError::OutOfBounds,
    )?;
    ensure(dst.len() <= page_size as usize, FlashError::OutOfBounds)?;

    for (idx, byte) in dst.iter_mut().enumerate() {
        let addr = vaddr + idx as u32;
        // DEVIATION R9-1: Volatile read from mapped DROM0 scratch window
        // requires unsafe. Approved by Jose Molina on 2026-12-13.
        // DEVIATION R9-2: Raw pointer cast to DROM0 virtual address required
        // for volatile read. Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: Reading hardware-decrypted flash through SPI0 cache
        // requires a volatile load from the mapped DROM0 virtual window.
        // SAFETY: `vaddr..end` was mapped into `DROM0` by
        // `BootMmapScratch::map_window` and validated within
        // `[drom0_start, drom0_end]`.
        *byte = unsafe { core::ptr::read_volatile(addr as *const u8) };
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rom_boundary::{
        CacheControl, CpuId, FlashDecryptState, FlashIo, MockFlash, BOOTLOADER_FLASH_OFFSET,
    };
    use crate::soc::ACTIVE_SOC;

    #[test]
    fn mock_flash_diverges_raw_ciphertext_vs_hardware_mmap_decrypt() {
        let mut flash = MockFlash::<32>::new();
        let plain = [
            0xE9u8, 0x04, 0x02, 0x20, 0xAA, 0x50, 0x01, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x77, 0x88,
        ];
        flash
            .write_encrypted_boot_region(BOOTLOADER_FLASH_OFFSET, &plain)
            .unwrap();

        let mut raw = [0u8; 16];
        flash
            .read_raw_ciphertext(BOOTLOADER_FLASH_OFFSET, &mut raw)
            .unwrap();
        assert_ne!(raw, plain);

        flash.set_hardware_decryption_active(FlashDecryptState::HardwareMmapDecrypt);
        let mut decrypted = [0u8; 16];
        flash.read(BOOTLOADER_FLASH_OFFSET, &mut decrypted).unwrap();
        assert_eq!(decrypted, plain);

        let mut raw_after = [0u8; 16];
        flash
            .read_raw_ciphertext(BOOTLOADER_FLASH_OFFSET, &mut raw_after)
            .unwrap();
        assert_eq!(raw_after, raw);
    }

    #[test]
    fn boot_mmap_scratch_maps_cross_page_reads_and_tears_down() {
        struct RecordingCache {
            mapped_vaddr: u32,
            mapped_paddr: u32,
            mapped_pages: u32,
            mmu_init_calls: u32,
            flush_calls: u32,
            disable_calls: u32,
        }

        impl CacheControl for RecordingCache {
            fn disable_and_flush(&mut self) {
                self.disable_calls += 1;
            }
            fn mmu_init(&mut self, _cpu: CpuId) {
                self.mmu_init_calls += 1;
            }
            fn mmu_map_pages(
                &mut self,
                _cpu: CpuId,
                vaddr: u32,
                paddr: u32,
                page_count: u32,
            ) -> bool {
                self.mapped_vaddr = vaddr;
                self.mapped_paddr = paddr;
                self.mapped_pages = page_count;
                true
            }
            fn flush_cache(&mut self, _cpu: CpuId) {
                self.flush_calls += 1;
            }
            fn enable_cache(&mut self, _cpu: CpuId) {}
            fn flush_uart0(&mut self) {}
            fn delay_us(&mut self, _us: u32) {}
        }

        let mut cache = RecordingCache {
            mapped_vaddr: 0,
            mapped_paddr: 0,
            mapped_pages: 0,
            mmu_init_calls: 0,
            flush_calls: 0,
            disable_calls: 0,
        };
        let mut scratch = BootMmapScratch::new();
        let page_size = ACTIVE_SOC.mmu_page_size;
        assert_eq!(scratch.vaddr_base(), ACTIVE_SOC.drom0_end - 2 * page_size);

        let vaddr_base = scratch.vaddr_base();
        let offset = page_size - 8;
        let mut out = [0u8; 16];
        scratch
            .read_with_mapper(&mut cache, offset, &mut out, |vaddr, _paddr, dst| {
                assert!(vaddr >= vaddr_base);
                assert!(vaddr + dst.len() as u32 <= ACTIVE_SOC.drom0_end);
                for (i, b) in dst.iter_mut().enumerate() {
                    *b = (i as u8).wrapping_add(0x10);
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(cache.mapped_pages, 2);
        assert_eq!(cache.mapped_paddr, 0);
        assert_eq!(out[0], 0x10);
        assert_eq!(out[15], 0x1F);

        scratch.teardown(&mut cache);
        assert!(!scratch.is_mapped());
        assert!(cache.mmu_init_calls >= 1);
        assert!(cache.flush_calls >= 1);
    }

    #[test]
    fn boot_mmap_scratch_esp32c6_32kib_and_esp32p4_64kib() {
        use crate::rom_boundary::mmu_slot_index_for_soc;
        use crate::soc::{ALL_SOC_PROFILES, ESP32C6_PROFILE, ESP32P4_PROFILE};

        struct RecordingCache {
            mapped_vaddr: u32,
            mapped_paddr: u32,
            mapped_pages: u32,
        }

        impl CacheControl for RecordingCache {
            fn disable_and_flush(&mut self) {}
            fn mmu_init(&mut self, _cpu: CpuId) {}
            fn mmu_map_pages(
                &mut self,
                _cpu: CpuId,
                vaddr: u32,
                paddr: u32,
                page_count: u32,
            ) -> bool {
                self.mapped_vaddr = vaddr;
                self.mapped_paddr = paddr;
                self.mapped_pages = page_count;
                true
            }
            fn flush_cache(&mut self, _cpu: CpuId) {}
            fn enable_cache(&mut self, _cpu: CpuId) {}
            fn flush_uart0(&mut self) {}
            fn delay_us(&mut self, _us: u32) {}
        }

        // ESP32-C6: 32 KiB page size, DROM0 starts at 0x4200_0000
        // (256 MMU entries = 8 MiB).
        let mut c6 = BootMmapScratch::for_soc(&ESP32C6_PROFILE);
        assert_eq!(c6.page_size(), 32_768);
        assert_eq!(c6.vaddr_base(), 0x427F_0000);
        let mut c6_cache = RecordingCache {
            mapped_vaddr: 0,
            mapped_paddr: 0,
            mapped_pages: 0,
        };
        let mut c6_buf = [0u8; 16];
        c6.read_with_mapper(&mut c6_cache, 32_768 - 8, &mut c6_buf, |vaddr, _, dst| {
            assert_eq!(vaddr, 0x427F_0000 + (32_768 - 8));
            assert!(vaddr + dst.len() as u32 <= 0x4280_0000);
            dst.fill(0xC6);
            Ok(())
        })
        .unwrap();
        assert_eq!(c6_cache.mapped_vaddr, 0x427F_0000);
        assert_eq!(c6_cache.mapped_paddr, 0);
        assert_eq!(c6_cache.mapped_pages, 2);
        assert_eq!(c6_buf, [0xC6; 16]);

        c6.read_with_mapper(&mut c6_cache, 32_768 + 16, &mut c6_buf, |vaddr, _, dst| {
            assert_eq!(vaddr, 0x427F_0010);
            dst.fill(0x6C);
            Ok(())
        })
        .unwrap();
        assert_eq!(c6_cache.mapped_paddr, 32_768);
        assert_eq!(c6_cache.mapped_pages, 1);
        assert_eq!(c6_buf, [0x6C; 16]);

        // ESP32-P4: 64 KiB page size, DROM0 0x4000_0000..0x4400_0000 (1024 entries).
        let mut p4 = BootMmapScratch::for_soc(&ESP32P4_PROFILE);
        assert_eq!(p4.page_size(), 65_536);
        assert_eq!(p4.vaddr_base(), 0x43FE_0000);
        let mut p4_cache = RecordingCache {
            mapped_vaddr: 0,
            mapped_paddr: 0,
            mapped_pages: 0,
        };
        let mut p4_buf = [0u8; 16];
        p4.read_with_mapper(&mut p4_cache, 65_536 - 8, &mut p4_buf, |vaddr, _, dst| {
            assert_eq!(vaddr, 0x43FE_0000 + (65_536 - 8));
            assert!(vaddr + dst.len() as u32 <= 0x4400_0000);
            dst.fill(0xF4);
            Ok(())
        })
        .unwrap();
        assert_eq!(p4_cache.mapped_vaddr, 0x43FE_0000);
        assert_eq!(p4_cache.mapped_paddr, 0);
        assert_eq!(p4_cache.mapped_pages, 2);
        assert_eq!(p4_buf, [0xF4; 16]);

        for prof in &ALL_SOC_PROFILES {
            let scratch = BootMmapScratch::for_soc(prof);
            assert!(scratch.vaddr_base() >= prof.drom0_start);
            assert!(scratch.vaddr_base() + 2 * scratch.page_size() <= prof.drom0_end);
            assert!(mmu_slot_index_for_soc(prof, scratch.vaddr_base()).is_some());
        }
    }

    #[test]
    fn read_with_mapper_tears_down_on_read_window_and_map_window_errors() {
        struct FailingCache {
            fail_map_on_call: Option<u32>,
            map_calls: u32,
            mmu_init_calls: u32,
            flush_calls: u32,
            cache_enabled: bool,
            mapping_live: bool,
        }

        impl CacheControl for FailingCache {
            fn disable_and_flush(&mut self) {
                self.cache_enabled = false;
            }
            fn mmu_init(&mut self, _cpu: CpuId) {
                self.mmu_init_calls += 1;
                self.mapping_live = false;
            }
            fn mmu_map_pages(
                &mut self,
                _cpu: CpuId,
                _vaddr: u32,
                _paddr: u32,
                _page_count: u32,
            ) -> bool {
                self.map_calls += 1;
                if self.fail_map_on_call == Some(self.map_calls) {
                    return false;
                }
                self.mapping_live = true;
                true
            }
            fn flush_cache(&mut self, _cpu: CpuId) {
                self.flush_calls += 1;
            }
            fn enable_cache(&mut self, _cpu: CpuId) {
                self.cache_enabled = true;
            }
            fn flush_uart0(&mut self) {}
            fn delay_us(&mut self, _us: u32) {}
        }

        // 1. Failure inside read_window on second chunk must tear down MMU & disable cache.
        let mut cache = FailingCache {
            fail_map_on_call: None,
            map_calls: 0,
            mmu_init_calls: 0,
            flush_calls: 0,
            cache_enabled: false,
            mapping_live: false,
        };
        let mut scratch = BootMmapScratch::new();
        let page_size = scratch.page_size() as usize;
        let mut backing = [0u8; 65_552];
        let out = &mut backing[..page_size + 16];
        let mut chunk_idx = 0u32;
        let res = scratch.read_with_mapper(&mut cache, 0, out, |_vaddr, _paddr, dst| {
            chunk_idx += 1;
            if chunk_idx == 2 {
                return Err(FlashError::ReadFailed);
            }
            dst.fill(0xA5);
            Ok(())
        });
        assert_eq!(res, Err(FlashError::ReadFailed));
        assert!(!scratch.is_mapped());
        assert!(!cache.mapping_live);
        assert!(!cache.cache_enabled);
        assert_eq!(cache.mmu_init_calls, 1);
        assert!(cache.flush_calls >= 3);

        // 2. Failure in map_window on second chunk must clear prior mapping and tear down.
        let mut cache2 = FailingCache {
            fail_map_on_call: Some(2),
            map_calls: 0,
            mmu_init_calls: 0,
            flush_calls: 0,
            cache_enabled: false,
            mapping_live: false,
        };
        let mut scratch2 = BootMmapScratch::new();
        let out2 = &mut backing[..page_size + 16];
        let res2 = scratch2.read_with_mapper(&mut cache2, 0, out2, |_vaddr, _paddr, dst| {
            dst.fill(0x5A);
            Ok(())
        });
        assert_eq!(res2, Err(FlashError::ReadFailed));
        assert!(!scratch2.is_mapped());
        assert!(!cache2.mapping_live);
        assert!(!cache2.cache_enabled);
        assert!(cache2.mmu_init_calls >= 1);

        // 3. Direct map_window failure after a prior successful mapping must reset mapped & mmu_init.
        let mut cache3 = FailingCache {
            fail_map_on_call: Some(2),
            map_calls: 0,
            mmu_init_calls: 0,
            flush_calls: 0,
            cache_enabled: false,
            mapping_live: false,
        };
        let mut scratch3 = BootMmapScratch::new();
        assert!(scratch3.map_window(&mut cache3, 0, 16).is_ok());
        assert!(scratch3.is_mapped());
        assert!(cache3.mapping_live);
        assert!(cache3.cache_enabled);

        let err3 = scratch3.map_window(&mut cache3, 0, 16);
        assert_eq!(err3, Err(FlashError::ReadFailed));
        assert!(!scratch3.is_mapped());
        assert!(!cache3.mapping_live);
        assert!(!cache3.cache_enabled);
        assert_eq!(cache3.mmu_init_calls, 1);
    }

    #[test]
    fn map_window_rejects_paddr_and_mapped_span_overflow_before_cache_disable() {
        struct CountingCache {
            disable_calls: u32,
            map_calls: u32,
        }

        impl CacheControl for CountingCache {
            fn disable_and_flush(&mut self) {
                self.disable_calls += 1;
            }
            fn mmu_init(&mut self, _cpu: CpuId) {}
            fn mmu_map_pages(
                &mut self,
                _cpu: CpuId,
                _vaddr: u32,
                _paddr: u32,
                _page_count: u32,
            ) -> bool {
                self.map_calls += 1;
                true
            }
            fn flush_cache(&mut self, _cpu: CpuId) {}
            fn enable_cache(&mut self, _cpu: CpuId) {}
            fn flush_uart0(&mut self) {}
            fn delay_us(&mut self, _us: u32) {}
        }

        let mut cache = CountingCache {
            disable_calls: 0,
            map_calls: 0,
        };
        let mut scratch = BootMmapScratch::new();
        let page_size = scratch.page_size();

        // 1. Direct paddr + len overflow near u32::MAX.
        let err_direct = scratch.map_window(&mut cache, u32::MAX - 15, 32);
        assert_eq!(err_direct, Err(FlashError::OutOfBounds));
        assert_eq!(cache.disable_calls, 0);
        assert_eq!(cache.map_calls, 0);
        assert!(!scratch.is_mapped());

        // 2. paddr + len fits in u32, but aligned page span overflows u32.
        let top_page_aligned = u32::MAX - page_size + 1;
        let err_aligned = scratch.map_window(&mut cache, top_page_aligned, 16);
        assert_eq!(err_aligned, Err(FlashError::OutOfBounds));
        assert_eq!(cache.disable_calls, 0);
        assert_eq!(cache.map_calls, 0);
        assert!(!scratch.is_mapped());
    }
}
