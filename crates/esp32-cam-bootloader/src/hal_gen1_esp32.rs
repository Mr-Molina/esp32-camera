//! Generation 1 hardware HAL backend (`ESP32`: `DPORT`, `RTC_CNTL`, `GPIO16`).

use crate::soc::ensure;
use crate::soc::HalGeneration;
use crate::soc::SocProfile;
use crate::soc::ESP32_PROFILE;

/// `RTC_CNTL_WDTWPROTECT_REG` unlock key.
pub const WDT_UNLOCK_KEY: u32 = 0x50D8_3AA1;
/// `DPORT_APPCPU_CTRL_A_REG` (`ESP32`).
pub const DPORT_APPCPU_CTRL_A_REG: u32 = 0x3FF0_002C;
/// `DPORT_APPCPU_CTRL_B_REG` (`ESP32`).
pub const DPORT_APPCPU_CTRL_B_REG: u32 = 0x3FF0_0030;
/// `DPORT_PRO_CACHE_CTRL_REG` (`ESP32`).
pub const DPORT_PRO_CACHE_CTRL_REG: u32 = 0x3FF0_0040;
/// `DPORT_PRO_CACHE_CTRL1_REG` (`ESP32`).
pub const DPORT_PRO_CACHE_CTRL1_REG: u32 = 0x3FF0_0044;
/// `DPORT_APP_CACHE_CTRL_REG` (`ESP32`).
pub const DPORT_APP_CACHE_CTRL_REG: u32 = 0x3FF0_0058;
/// `DPORT_APP_CACHE_CTRL1_REG` (`ESP32`).
pub const DPORT_APP_CACHE_CTRL1_REG: u32 = 0x3FF0_005C;
/// `DPORT_PRO_CACHE_MASK_DROM0` (`BIT4`) plus `IRAM0`/`IRAM1`/`IROM0`/`DRAM1`.
pub const DPORT_CACHE_MASK_FLASH_BITS: u32 = 0x1F;
/// `DPORT_PRO_MMU_TABLE_BASE` (`ESP32`).
pub const DPORT_PRO_MMU_TABLE_BASE: u32 = 0x3FF1_0000;
/// `DPORT_APP_MMU_TABLE_BASE` (`ESP32`).
pub const DPORT_APP_MMU_TABLE_BASE: u32 = 0x3FF1_2000;
/// `RTC_CNTL_WDTCONFIG0_REG` (`ESP32`).
pub const RTC_CNTL_WDTCONFIG0_REG: u32 = 0x3FF4_808C;
/// `RTC_CNTL_WDTWPROTECT_REG` (`ESP32`).
pub const RTC_CNTL_WDTWPROTECT_REG: u32 = 0x3FF4_80A4;
/// `RTC_CNTL_STORE0_REG` (`ESP32`).
pub const RTC_CNTL_STORE0_REG: u32 = 0x3FF4_804C;
/// `GPIO_OUT_W1TS_REG` (`ESP32`).
pub const GPIO_OUT_W1TS_REG: u32 = 0x3FF4_4008;
/// `GPIO_ENABLE_W1TS_REG` (`ESP32`).
pub const GPIO_ENABLE_W1TS_REG: u32 = 0x3FF4_4024;

/// Abstract 32-bit MMIO bus for `Gen1Esp32Hal` testing and bare-metal access.
pub trait Gen1MmioBus {
    /// Reads a 32-bit MMIO register at `addr`.
    ///
    /// # Errors
    /// Returns an error if `addr` is not an allowlisted, readable,
    /// 4-byte-aligned ESP32 `DPORT`/`APB` MMIO address or if `ACTIVE_SOC` is
    /// not `Gen1Esp32`.
    fn read_u32(&self, addr: u32) -> Result<u32, &'static str>;

    /// Writes `val` to a 32-bit MMIO register at `addr`.
    ///
    /// # Errors
    /// Returns an error if `addr` is not an allowlisted, 4-byte-aligned ESP32
    /// `DPORT`/`APB` MMIO address or if `ACTIVE_SOC` is not `Gen1Esp32`.
    fn write_u32(&mut self, addr: u32, val: u32) -> Result<(), &'static str>;
}

/// Validates that `addr` is non-zero, 4-byte aligned, and inside the explicit
/// ESP32 `DPORT`/`APB` MMIO allowlist while `ACTIVE_SOC` targets `Gen1Esp32`.
///
/// # Errors
/// Returns an error if `ACTIVE_SOC` is not `Gen1Esp32` or if `addr` is null,
/// unaligned, or outside the explicit ESP32 `DPORT`/`APB` MMIO allowlist.
pub fn validate_gen1_mmio_addr(addr: u32) -> Result<(), &'static str> {
    const DPORT_MMU_TABLE_BYTES: u32 = 256 * 4;
    ensure(
        crate::soc::ACTIVE_SOC.hal_gen == HalGeneration::Gen1Esp32,
        "active soc is not Gen1Esp32",
    )?;
    ensure(addr != 0, "null gen1 mmio address")?;
    ensure(addr.trailing_zeros() >= 2, "unaligned gen1 mmio address")?;
    let in_pro_mmu = (DPORT_PRO_MMU_TABLE_BASE..DPORT_PRO_MMU_TABLE_BASE + DPORT_MMU_TABLE_BYTES)
        .contains(&addr);
    let in_app_mmu = (DPORT_APP_MMU_TABLE_BASE..DPORT_APP_MMU_TABLE_BASE + DPORT_MMU_TABLE_BYTES)
        .contains(&addr);
    let in_fixed_regs = matches!(
        addr,
        DPORT_APPCPU_CTRL_A_REG
            | DPORT_APPCPU_CTRL_B_REG
            | DPORT_PRO_CACHE_CTRL_REG
            | DPORT_PRO_CACHE_CTRL1_REG
            | DPORT_APP_CACHE_CTRL_REG
            | DPORT_APP_CACHE_CTRL1_REG
            | RTC_CNTL_WDTCONFIG0_REG
            | RTC_CNTL_WDTWPROTECT_REG
            | RTC_CNTL_STORE0_REG
            | GPIO_OUT_W1TS_REG
            | GPIO_ENABLE_W1TS_REG
    );
    ensure(
        in_pro_mmu || in_app_mmu || in_fixed_regs,
        "disallowed gen1 mmio address",
    )?;
    Ok(())
}

/// Bare-metal volatile MMIO bus singleton for `Gen1Esp32Hal`.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
#[derive(Debug)]
pub struct Gen1VolatileBus {
    _private: (),
}

#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
impl Gen1VolatileBus {
    /// Claims exclusive ownership of the `Gen1VolatileBus` singleton.
    ///
    /// # Errors
    /// Returns an error if `ACTIVE_SOC` does not target `Gen1Esp32` or if the
    /// singleton has already been claimed.
    pub fn take() -> Result<Self, &'static str> {
        static CLAIMED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
        ensure(
            crate::soc::ACTIVE_SOC.hal_gen == HalGeneration::Gen1Esp32,
            "Gen1VolatileBus requires Gen1Esp32 ACTIVE_SOC",
        )?;
        ensure(
            crate::soc::claim_singleton(&CLAIMED),
            "Gen1VolatileBus already claimed",
        )?;
        Ok(Self { _private: () })
    }
}

#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
impl Gen1MmioBus for Gen1VolatileBus {
    fn read_u32(&self, addr: u32) -> Result<u32, &'static str> {
        ensure(
            addr != GPIO_OUT_W1TS_REG && addr != GPIO_ENABLE_W1TS_REG,
            "write-only gen1 gpio register",
        )?;
        validate_gen1_mmio_addr(addr)?;
        // DEVIATION R9-1: Volatile MMIO read for bare-metal Gen1 HAL.
        // Approved by Jose Molina on 2026-12-13.
        // DEVIATION R9-2: Raw pointer cast to verified ESP32 MMIO address.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: ESP32 peripherals are memory-mapped at fixed MMIO addresses.
        // SAFETY: Bare-metal `xtensa`/`riscv32` target with `ACTIVE_SOC` verified
        // as `Gen1Esp32`, and `addr` verified non-zero, 4-byte aligned, and
        // inside the explicit ESP32 `DPORT`/`APB` readable MMIO allowlist.
        Ok(unsafe { core::ptr::read_volatile(addr as *const u32) })
    }

    fn write_u32(&mut self, addr: u32, val: u32) -> Result<(), &'static str> {
        validate_gen1_mmio_addr(addr)?;
        // DEVIATION R9-1: Volatile MMIO write for bare-metal Gen1 HAL.
        // Approved by Jose Molina on 2026-12-13.
        // DEVIATION R9-2: Raw pointer cast to verified ESP32 MMIO address.
        // Approved by Jose Molina on 2026-12-13.
        // JUSTIFICATION: ESP32 peripherals are memory-mapped at fixed MMIO addresses.
        // SAFETY: Bare-metal `xtensa`/`riscv32` target with `ACTIVE_SOC` verified
        // as `Gen1Esp32`, and `addr` verified non-zero, 4-byte aligned, and
        // inside the explicit ESP32 `DPORT`/`APB` MMIO allowlist.
        unsafe { core::ptr::write_volatile(addr as *mut u32, val) };
        Ok(())
    }
}

/// Maximum number of 64 KiB MMU table slots per ESP32 core.
const MAX_MMU_PAGES: u32 = 256;
/// Fixed ESP32 Generation 1 MMU page size in bytes (64 KiB).
const ESP32_MMU_PAGE_SIZE: u32 = 65_536;

/// Generation 1 (`ESP32`) hardware driver parameterized over [`Gen1MmioBus`].
pub struct Gen1Esp32Hal<B: Gen1MmioBus> {
    bus: B,
    profile: SocProfile,
}

impl<B: Gen1MmioBus> Gen1Esp32Hal<B> {
    /// Creates a new `Gen1Esp32Hal` driver for `profile`.
    ///
    /// # Errors
    /// Returns an error if `profile` is not dual-core ESP32 or has an invalid
    /// MMU page size.
    pub fn new(bus: B, profile: SocProfile) -> Result<Self, &'static str> {
        ensure(
            profile.hal_gen == HalGeneration::Gen1Esp32,
            "gen1 requires Gen1Esp32 profile",
        )?;
        ensure(profile.is_dual_core, "gen1 requires dual-core ESP32")?;
        ensure(profile.uart0_base != 0, "invalid uart0_base")?;
        ensure(profile.mmu_page_size != 0, "zero mmu_page_size")?;
        ensure(
            profile.mmu_page_size == ESP32_MMU_PAGE_SIZE,
            "gen1 requires 64 KiB mmu_page_size",
        )?;
        Ok(Self { bus, profile })
    }

    /// Consumes the driver and returns the underlying MMIO bus.
    #[must_use]
    pub fn into_bus(self) -> B {
        self.bus
    }

    /// Holds `APP_CPU` in reset and gates its clock.
    ///
    /// # Errors
    /// Returns an error if the profile is not dual-core.
    pub fn hold_secondary_core_in_reset(&mut self) -> Result<(), &'static str> {
        ensure(self.profile.is_dual_core, "expected dual-core profile")?;
        ensure(self.profile.sys_clk_base != 0, "invalid sys_clk_base")?;
        self.bus.write_u32(DPORT_APPCPU_CTRL_A_REG, 1)?;
        self.bus.write_u32(DPORT_APPCPU_CTRL_B_REG, 0)?;
        Ok(())
    }

    /// Unlocks and disables `RTC_WDT`.
    ///
    /// # Errors
    /// Returns an error if `rtc_cntl_base` is invalid.
    pub fn disable_watchdogs(&mut self) -> Result<(), &'static str> {
        ensure(self.profile.rtc_cntl_base != 0, "invalid rtc_cntl_base")?;
        ensure(WDT_UNLOCK_KEY != 0, "invalid wdt key")?;
        self.bus
            .write_u32(RTC_CNTL_WDTWPROTECT_REG, WDT_UNLOCK_KEY)?;
        self.bus.write_u32(RTC_CNTL_WDTCONFIG0_REG, 0)?;
        self.bus.write_u32(RTC_CNTL_WDTWPROTECT_REG, 0)?;
        Ok(())
    }

    /// Parks `GPIO16` high for WROVER PSRAM CS# isolation.
    ///
    /// # Errors
    /// Returns an error if `gpio_base` is invalid.
    pub fn isolate_psram_cs(&mut self) -> Result<(), &'static str> {
        ensure(self.profile.gpio_base != 0, "invalid gpio_base")?;
        ensure(self.profile.io_mux_base != 0, "invalid io_mux_base")?;
        self.bus.write_u32(GPIO_OUT_W1TS_REG, 1 << 16)?;
        self.bus.write_u32(GPIO_ENABLE_W1TS_REG, 1 << 16)?;
        Ok(())
    }

    /// Unmasks PRO and APP flash cache windows in `DPORT_*_CACHE_CTRL1_REG`.
    ///
    /// # Errors
    /// Returns an error if `cache_mmu_base` is invalid.
    pub fn unmask_flash_cache(&mut self) -> Result<(), &'static str> {
        ensure(self.profile.cache_mmu_base != 0, "invalid cache_mmu_base")?;
        ensure(DPORT_CACHE_MASK_FLASH_BITS == 0x1F, "invalid mask bits")?;
        let pro_val = self.bus.read_u32(DPORT_PRO_CACHE_CTRL1_REG)?;
        self.bus.write_u32(
            DPORT_PRO_CACHE_CTRL1_REG,
            pro_val & !DPORT_CACHE_MASK_FLASH_BITS,
        )?;
        let app_val = self.bus.read_u32(DPORT_APP_CACHE_CTRL1_REG)?;
        self.bus.write_u32(
            DPORT_APP_CACHE_CTRL1_REG,
            app_val & !DPORT_CACHE_MASK_FLASH_BITS,
        )?;
        Ok(())
    }

    fn resolve_vaddr_slot(
        &self,
        vaddr: u32,
        vaddr_end: u32,
        pages: u32,
    ) -> Result<u32, &'static str> {
        const DROM0_MAX_SLOTS: u32 = 64;
        const IROM0_MMU_VADDR_BASE: u32 = 0x4000_0000;
        const IROM0_SLOT_OFFSET: u32 = 64;

        let page_size = self.profile.mmu_page_size;
        let is_data_xip = self.profile.drom0_start < self.profile.drom0_end
            && vaddr >= self.profile.drom0_start
            && vaddr_end <= self.profile.drom0_end;
        let is_code_xip = self.profile.irom0_start >= IROM0_MMU_VADDR_BASE
            && self.profile.irom0_start < self.profile.irom0_end
            && vaddr >= self.profile.irom0_start
            && vaddr_end <= self.profile.irom0_end;
        ensure(
            is_data_xip || is_code_xip,
            "vaddr outside DROM0/IROM0 window",
        )?;

        if is_data_xip {
            let slot = (vaddr - self.profile.drom0_start) / page_size;
            ensure(
                slot < DROM0_MAX_SLOTS && slot + pages <= DROM0_MAX_SLOTS,
                "drom0 mmu window exceeds 64 slots",
            )?;
            return Ok(slot);
        }

        let slot = IROM0_SLOT_OFFSET + (vaddr - IROM0_MMU_VADDR_BASE) / page_size;
        ensure(
            slot < MAX_MMU_PAGES && slot + pages <= MAX_MMU_PAGES,
            "irom0 mmu window exceeds 256-slot table",
        )?;
        Ok(slot)
    }

    fn resolve_mmu_window(
        &self,
        vaddr: u32,
        paddr: u32,
        pages: u32,
    ) -> Result<(u32, u32), &'static str> {
        const MAX_XIP_FLASH_BYTES: u32 = MAX_MMU_PAGES * ESP32_MMU_PAGE_SIZE;

        let page_size = self.profile.mmu_page_size;
        ensure(page_size != 0, "zero mmu_page_size")?;
        ensure(page_size == ESP32_MMU_PAGE_SIZE, "invalid mmu_page_size")?;
        ensure(
            pages > 0 && pages <= MAX_MMU_PAGES,
            "invalid mmu page count",
        )?;
        ensure(
            vaddr.is_multiple_of(page_size) && paddr.is_multiple_of(page_size),
            "unaligned mmu address",
        )?;
        let window_bytes = pages
            .checked_mul(page_size)
            .ok_or("mmu window byte size overflow")?;
        let vaddr_end = vaddr
            .checked_add(window_bytes)
            .ok_or("mmu virtual address overflow")?;
        let paddr_end = paddr
            .checked_add(window_bytes)
            .ok_or("mmu physical address overflow")?;
        ensure(
            self.profile.max_xip_flash_bytes > 0
                && self.profile.max_xip_flash_bytes <= MAX_XIP_FLASH_BYTES,
            "invalid max_xip_flash_bytes",
        )?;
        ensure(
            paddr_end <= self.profile.max_xip_flash_bytes,
            "mmu physical window exceeds flash bounds",
        )?;
        let base_slot = self.resolve_vaddr_slot(vaddr, vaddr_end, pages)?;
        ensure(
            base_slot
                .checked_add(pages)
                .is_some_and(|end| end <= MAX_MMU_PAGES),
            "mmu window exceeds 256-slot table",
        )?;
        Ok((base_slot, paddr / page_size))
    }

    /// Maps `pages` MMU entries symmetrically on `PRO_CPU` and `APP_CPU`.
    ///
    /// # Errors
    /// Returns an error if `pages` is zero or exceeds `256`, `mmu_page_size`
    /// is invalid, `vaddr`/`paddr` are outside DROM0/IROM0 or flash bounds,
    /// or a bus write fails.
    pub fn map_cache_window(
        &mut self,
        vaddr: u32,
        paddr: u32,
        pages: u32,
    ) -> Result<(), &'static str> {
        ensure(
            pages > 0 && pages <= MAX_MMU_PAGES,
            "invalid mmu page count",
        )?;
        ensure(self.profile.mmu_page_size != 0, "zero mmu_page_size")?;
        ensure(
            self.profile.mmu_page_size == ESP32_MMU_PAGE_SIZE,
            "invalid mmu_page_size",
        )?;
        let (base_slot, phys_page) = self.resolve_mmu_window(vaddr, paddr, pages)?;
        let mut mapped = 0u32;
        for idx in 0..MAX_MMU_PAGES {
            if idx >= pages {
                break;
            }
            let slot_off = (base_slot + idx) * 4;
            let entry = phys_page + idx;
            self.bus
                .write_u32(DPORT_PRO_MMU_TABLE_BASE + slot_off, entry)?;
            self.bus
                .write_u32(DPORT_APP_MMU_TABLE_BASE + slot_off, entry)?;
            mapped += 1;
        }
        ensure(mapped == pages, "mmu mapping loop incomplete")?;
        Ok(())
    }

    /// Writes a forensic breadcrumb to `RTC_CNTL_STORE0_REG`.
    ///
    /// # Errors
    /// Returns an error if `rtc_cntl_base` is invalid.
    pub fn write_breadcrumb(&mut self, code: u32) -> Result<(), &'static str> {
        ensure(self.profile.rtc_cntl_base != 0, "invalid rtc_cntl_base")?;
        ensure(code != 0, "breadcrumb code must be non-zero")?;
        self.bus.write_u32(RTC_CNTL_STORE0_REG, code)?;
        Ok(())
    }
}

/// Validates that [`ESP32_PROFILE`] matches Generation 1 invariants.
///
/// # Errors
/// Returns an error if `ESP32_PROFILE` fails validation.
pub fn validate_gen1_profile() -> Result<(), &'static str> {
    ensure(ESP32_PROFILE.is_dual_core, "esp32 must be dual core")?;
    ensure(
        ESP32_PROFILE.chip_id == 0x0000,
        "esp32 chip_id must be 0x0000",
    )?;
    ensure(
        ESP32_PROFILE.hal_gen == HalGeneration::Gen1Esp32,
        "esp32 hal_gen must be Gen1Esp32",
    )?;
    Ok(())
}

// DEVIATION R8-8: Bare-metal Gen1 target aliases require xtensa/riscv32 cfg
// gating. Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
pub type Gen1WdtMmio = crate::wdt::XtensaWdtMmio;
// DEVIATION R8-8: Bare-metal Gen1 target aliases require xtensa/riscv32 cfg
// gating. Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
pub type Gen1ClockMmio = crate::clock_spi_psram::XtensaClockMmio;
// DEVIATION R8-8: Bare-metal Gen1 target aliases require xtensa/riscv32 cfg
// gating. Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
pub type Gen1GpioMmio = crate::gpio16::XtensaGpioMmio;
// DEVIATION R8-8: Bare-metal Gen1 target aliases require xtensa/riscv32 cfg
// gating. Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
pub type Gen1RamSink = crate::mmu_jump::XtensaRamSink;
// DEVIATION R8-8: Bare-metal Gen1 target aliases require xtensa/riscv32 cfg
// gating. Approved by Jose Molina on 2026-12-13.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
pub type Gen1CacheMask = crate::mmu_jump::XtensaDportMask;

#[cfg(test)]
mod tests {
    use super::*;

    struct MockGen1Bus {
        writes: [(u32, u32); 32],
        count: usize,
    }

    impl MockGen1Bus {
        fn new() -> Self {
            Self {
                writes: [(0, 0); 32],
                count: 0,
            }
        }
    }

    impl Gen1MmioBus for MockGen1Bus {
        fn read_u32(&self, addr: u32) -> Result<u32, &'static str> {
            validate_gen1_mmio_addr(addr)?;
            if addr == DPORT_PRO_CACHE_CTRL1_REG || addr == DPORT_APP_CACHE_CTRL1_REG {
                Ok(0x3F)
            } else {
                Ok(0)
            }
        }

        fn write_u32(&mut self, addr: u32, val: u32) -> Result<(), &'static str> {
            validate_gen1_mmio_addr(addr)?;
            if self.count < self.writes.len() {
                self.writes[self.count] = (addr, val);
                self.count += 1;
            }
            Ok(())
        }
    }

    #[test]
    fn gen1_mmio_allowlist_accepts_expected_and_rejects_arbitrary_addresses() {
        let valid_addrs = [
            DPORT_APPCPU_CTRL_A_REG,
            DPORT_APPCPU_CTRL_B_REG,
            DPORT_PRO_CACHE_CTRL_REG,
            DPORT_PRO_CACHE_CTRL1_REG,
            DPORT_APP_CACHE_CTRL_REG,
            DPORT_APP_CACHE_CTRL1_REG,
            DPORT_PRO_MMU_TABLE_BASE,
            DPORT_PRO_MMU_TABLE_BASE + 255 * 4,
            DPORT_APP_MMU_TABLE_BASE,
            DPORT_APP_MMU_TABLE_BASE + 255 * 4,
            RTC_CNTL_WDTCONFIG0_REG,
            RTC_CNTL_WDTWPROTECT_REG,
            RTC_CNTL_STORE0_REG,
            GPIO_OUT_W1TS_REG,
            GPIO_ENABLE_W1TS_REG,
        ];
        if crate::soc::ACTIVE_SOC.hal_gen == HalGeneration::Gen1Esp32 {
            for addr in valid_addrs {
                assert!(
                    validate_gen1_mmio_addr(addr).is_ok(),
                    "expected allowlisted addr {addr:#010X} to pass"
                );
            }
        } else {
            for addr in valid_addrs {
                assert!(validate_gen1_mmio_addr(addr).is_err());
            }
        }

        let invalid_addrs = [
            0,
            DPORT_APPCPU_CTRL_A_REG + 1,
            DPORT_APPCPU_CTRL_A_REG + 2,
            0x3FF0_0000,
            0x3FFB_0000,
            0x4000_0000,
            DPORT_PRO_MMU_TABLE_BASE - 4,
            DPORT_PRO_MMU_TABLE_BASE + 256 * 4,
            DPORT_PRO_MMU_TABLE_BASE + 1,
            DPORT_APP_MMU_TABLE_BASE - 4,
            DPORT_APP_MMU_TABLE_BASE + 256 * 4,
            DPORT_APP_MMU_TABLE_BASE + 2,
            RTC_CNTL_WDTCONFIG0_REG + 4,
        ];
        for addr in invalid_addrs {
            assert!(
                validate_gen1_mmio_addr(addr).is_err(),
                "expected non-allowlisted addr {addr:#010X} to fail"
            );
        }
    }

    #[test]
    fn gen1_hal_map_cache_window_rejects_mmu_table_overflow() {
        let mut hal = Gen1Esp32Hal::new(MockGen1Bus::new(), ESP32_PROFILE).expect("gen1 init");
        assert!(hal.map_cache_window(0x3F40_0000, 0x0001_0000, 0).is_err());
        assert!(hal.map_cache_window(0x3F40_0000, 0x0001_0000, 257).is_err());
        assert!(hal.map_cache_window(0x3FFF_0000, 0x0001_0000, 2).is_err());
        assert!(hal.map_cache_window(0x3F7F_0000, 0x0001_0000, 2).is_err());
        assert!(hal.map_cache_window(0x4000_0000, 0x0001_0000, 1).is_err());
        assert!(hal.map_cache_window(0x403F_0000, 0x0001_0000, 2).is_err());
        assert!(hal.map_cache_window(0x3F40_0000, 0x0100_0000, 1).is_err());
        assert!(hal.map_cache_window(0x3F40_0000, 0x00FF_0000, 2).is_err());
        assert!(hal.map_cache_window(0x3F40_0000, 0xFFFF_0000, 2).is_err());
    }

    #[test]
    fn gen1_hal_rejects_invalid_mmu_page_size() {
        let zero_page_profile = SocProfile {
            mmu_page_size: 0,
            ..ESP32_PROFILE
        };
        assert!(Gen1Esp32Hal::new(MockGen1Bus::new(), zero_page_profile).is_err());

        let small_page_profile = SocProfile {
            mmu_page_size: 32_768,
            ..ESP32_PROFILE
        };
        assert!(Gen1Esp32Hal::new(MockGen1Bus::new(), small_page_profile).is_err());

        let mut corrupted_hal = Gen1Esp32Hal::new(MockGen1Bus::new(), ESP32_PROFILE).expect("init");
        corrupted_hal.profile.mmu_page_size = 0;
        assert!(corrupted_hal.map_cache_window(0, 0, 1).is_err());
    }

    #[test]
    fn gen1_hal_maps_drom0_and_irom0_to_exact_esp32_slots() {
        let mut hal = Gen1Esp32Hal::new(MockGen1Bus::new(), ESP32_PROFILE).expect("gen1 init");
        hal.map_cache_window(0x3F40_0000, 0x0002_0000, 2)
            .expect("map drom0");
        hal.map_cache_window(0x400D_0000, 0x0005_0000, 2)
            .expect("map irom0");
        let bus = hal.into_bus();
        assert!(bus.writes[..bus.count].contains(&(DPORT_PRO_MMU_TABLE_BASE, 2)));
        assert!(bus.writes[..bus.count].contains(&(DPORT_APP_MMU_TABLE_BASE, 2)));
        assert!(bus.writes[..bus.count].contains(&(DPORT_PRO_MMU_TABLE_BASE + 4, 3)));
        assert!(bus.writes[..bus.count].contains(&(DPORT_APP_MMU_TABLE_BASE + 4, 3)));
        assert!(bus.writes[..bus.count].contains(&(DPORT_PRO_MMU_TABLE_BASE + 77 * 4, 5)));
        assert!(bus.writes[..bus.count].contains(&(DPORT_APP_MMU_TABLE_BASE + 77 * 4, 5)));
        assert!(bus.writes[..bus.count].contains(&(DPORT_PRO_MMU_TABLE_BASE + 78 * 4, 6)));
        assert!(bus.writes[..bus.count].contains(&(DPORT_APP_MMU_TABLE_BASE + 78 * 4, 6)));
    }

    #[test]
    fn gen1_hal_holds_app_cpu_unlocks_wdt_unmasks_cache_and_maps_both_cores() {
        validate_gen1_profile().expect("gen1 profile");
        let mut hal = Gen1Esp32Hal::new(MockGen1Bus::new(), ESP32_PROFILE).expect("gen1 init");
        hal.hold_secondary_core_in_reset().expect("hold app cpu");
        hal.disable_watchdogs().expect("disable wdt");
        hal.isolate_psram_cs().expect("gpio16");
        hal.unmask_flash_cache().expect("unmask");
        hal.map_cache_window(0x3F40_0000, 0x0001_0000, 1)
            .expect("map mmu");
        hal.write_breadcrumb(0xB007_0001).expect("breadcrumb");
        let bus = hal.into_bus();
        assert!(bus.writes[..bus.count].contains(&(DPORT_APPCPU_CTRL_A_REG, 1)));
        assert!(bus.writes[..bus.count].contains(&(RTC_CNTL_WDTWPROTECT_REG, WDT_UNLOCK_KEY)));
        assert!(bus.writes[..bus.count].contains(&(GPIO_OUT_W1TS_REG, 1 << 16)));
        assert!(bus.writes[..bus.count].contains(&(DPORT_PRO_CACHE_CTRL1_REG, 0x20)));
        assert!(bus.writes[..bus.count].contains(&(DPORT_APP_CACHE_CTRL1_REG, 0x20)));
        assert!(bus.writes[..bus.count].contains(&(RTC_CNTL_STORE0_REG, 0xB007_0001)));
        assert!(bus.writes[..bus.count].contains(&(DPORT_PRO_MMU_TABLE_BASE, 1)));
        assert!(bus.writes[..bus.count].contains(&(DPORT_APP_MMU_TABLE_BASE, 1)));
    }
}
