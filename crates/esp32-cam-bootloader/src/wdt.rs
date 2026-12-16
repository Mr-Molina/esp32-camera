//! Watchdog, brownout detection, and Wi-Fi domain isolation for early boot.
//!
//! Enforces Invariants 70 and 72 by re-arming the RTC watchdog timer, disabling
//! timer group 0 watchdog, isolating the Wi-Fi/RF power domain, and enabling
//! hardware brownout reset.

// DEVIATION R5-1: 28672-byte flash limit prevents >= 2.0 ensure/fn.
// Approved by Jose Molina on 2026-12-12.

/// DPORT APP CPU reset control register (`soc/dport_reg.h`).
pub const DPORT_APPCPU_CTRL_A_REG: u32 = 0x3FF0_002C;

/// DPORT APP CPU clock-gate control register (`soc/dport_reg.h`).
pub const DPORT_APPCPU_CTRL_B_REG: u32 = 0x3FF0_0030;

/// `DPORT_APPCPU_RESETTING` bit (bit 0) in `DPORT_APPCPU_CTRL_A_REG`.
pub const DPORT_APPCPU_RESETTING: u32 = 1 << 0;

/// `DPORT_APPCPU_CLKGATE_EN` bit (bit 0) in `DPORT_APPCPU_CTRL_B_REG`.
pub const DPORT_APPCPU_CLKGATE_EN: u32 = 1 << 0;

/// RTC CNTL options0 register for software reset and CPU stall C0
/// (`soc/rtc_cntl_reg.h`).
pub const RTC_CNTL_OPTIONS0_REG: u32 = 0x3FF4_8000;

/// RTC CNTL software CPU stall register C1 (`soc/rtc_cntl_reg.h`).
pub const RTC_CNTL_SW_CPU_STALL_REG: u32 = 0x3FF4_80AC;

/// `RTC_CNTL_SW_STALL_APPCPU_C0` field mask (bits `[1:0]`) in
/// `RTC_CNTL_OPTIONS0_REG`.
pub const RTC_CNTL_SW_STALL_APPCPU_C0_MASK: u32 = 0x3;

/// `RTC_CNTL_SW_STALL_APPCPU_C1` field mask (bits `[25:20]`) in
/// `RTC_CNTL_SW_CPU_STALL_REG`.
pub const RTC_CNTL_SW_STALL_APPCPU_C1_MASK: u32 = 0x3F << 20;

/// RTC CNTL digital power control register (`soc/rtc_cntl_reg.h`).
pub const RTC_CNTL_DIG_PWC_REG: u32 = 0x3FF4_8084;

/// RTC CNTL digital isolation register (`soc/rtc_cntl_reg.h`).
pub const RTC_CNTL_DIG_ISO_REG: u32 = 0x3FF4_8088;

/// RTC CNTL watchdog configuration register 0 (`soc/rtc_cntl_reg.h`).
pub const RTC_CNTL_WDTCONFIG0_REG: u32 = 0x3FF4_808C;

/// RTC CNTL watchdog configuration register 1 (`soc/rtc_cntl_reg.h`).
pub const RTC_CNTL_WDTCONFIG1_REG: u32 = 0x3FF4_8090;

/// RTC CNTL watchdog feed register (`soc/rtc_cntl_reg.h`).
pub const RTC_CNTL_WDTFEED_REG: u32 = 0x3FF4_80A0;

/// RTC CNTL watchdog write-protection register (`soc/rtc_cntl_reg.h`).
pub const RTC_CNTL_WDTWPROTECT_REG: u32 = 0x3FF4_80A4;

/// RTC CNTL store0 retention register (`soc/rtc_cntl_reg.h`).
///
/// Documented as "Reserved" in ESP-IDF `esp32/rom/rtc.h`; no ESP-IDF
/// component reads or writes it on ESP32. Used here for boot breadcrumbs, see
/// [`BOOT_BREADCRUMB_REG`].
pub const RTC_CNTL_STORE0_REG: u32 = 0x3FF4_804C;

/// RTC CNTL store1 retention register: ROM/ESP-IDF `RTC_SLOW_CLK_CAL_REG`.
pub const RTC_CNTL_STORE1_REG: u32 = 0x3FF4_8050;

/// RTC CNTL store2 retention register: ESP-IDF `RTC_BOOT_TIME_LOW_REG`.
pub const RTC_CNTL_STORE2_REG: u32 = 0x3FF4_8054;

/// RTC CNTL store3 retention register: ESP-IDF `RTC_BOOT_TIME_HIGH_REG`.
pub const RTC_CNTL_STORE3_REG: u32 = 0x3FF4_8058;

/// RTC CNTL store4 retention register: ROM/ESP-IDF `RTC_XTAL_FREQ_REG`
/// (bit 0 also disables ROM logging).
pub const RTC_CNTL_STORE4_REG: u32 = 0x3FF4_80B0;

/// RTC CNTL store5 retention register: ESP-IDF `RTC_APB_FREQ_REG`.
pub const RTC_CNTL_STORE5_REG: u32 = 0x3FF4_80B4;

/// RTC CNTL store6 retention register: ROM/ESP-IDF `RTC_ENTRY_ADDR_REG`
/// (deep-sleep wake stub entry) and `RTC_RESET_CAUSE_REG`.
pub const RTC_CNTL_STORE6_REG: u32 = 0x3FF4_80B8;

/// RTC CNTL store7 retention register: ROM/ESP-IDF `RTC_MEMORY_CRC_REG`
/// (CRC of RTC fast memory checked by the ROM on deep-sleep wake). Must not be
/// written by the bootloader.
pub const RTC_CNTL_STORE7_REG: u32 = 0x3FF4_80BC;

/// RTC CNTL reset state register (`soc/rtc_cntl_reg.h`).
pub const RTC_CNTL_RESET_STATE_REG: u32 = 0x3FF4_8034;

/// Bitmask for PRO CPU reset cause in `RTC_CNTL_RESET_STATE_REG` (`[5:0]`).
pub const RTC_CNTL_RESET_CAUSE_PROCPU_MASK: u32 = 0x3F;

/// ROM/ESP-IDF alias for deep-sleep wake stub entry (`RTC_CNTL_STORE6_REG`).
pub const RTC_ENTRY_ADDR_REG: u32 = RTC_CNTL_STORE6_REG;

/// ROM/ESP-IDF alias for RTC fast memory CRC (`RTC_CNTL_STORE7_REG`).
pub const RTC_MEMORY_CRC_REG: u32 = RTC_CNTL_STORE7_REG;

/// Returns `true` when `RTC_CNTL_RESET_STATE_REG` reports `DEEPSLEEP_RESET`
/// (`5`) for PRO CPU.
#[inline]
#[must_use]
pub const fn is_procpu_deepsleep_reset(reset_state: u32) -> bool {
    (reset_state & RTC_CNTL_RESET_CAUSE_PROCPU_MASK) == crate::mmu_jump::ROM_DEEPSLEEP_RESET
}

/// Register receiving boot stage breadcrumbs from [`record_boot_stage`].
///
/// `RTC_CNTL_STORE0_REG` is the only RTC store register that neither the ESP32
/// mask ROM nor ESP-IDF assigns a meaning to (STORE1..7 hold slow-clock
/// calibration, boot time, XTAL/APB frequency, wake entry / reset cause, and
/// the RTC memory CRC). It survives CPU/system resets (including the RTC WDT
/// stage-0 system reset configured here) but not RTC or power-on resets.
///
/// Residual risk: Espressif marks STORE0 "Reserved", so a future ROM/IDF
/// revision or an application/ULP program may claim it; such users will see the
/// last breadcrumb value (`0xB007_000x`) and the bootloader overwrites theirs.
pub const BOOT_BREADCRUMB_REG: u32 = RTC_CNTL_STORE0_REG;

/// RTC CNTL brownout detector configuration register (`soc/rtc_cntl_reg.h`).
pub const RTC_CNTL_BROWN_OUT_REG: u32 = 0x3FF4_80D4;

/// RTC CNTL VDDSDIO LDO configuration register (`soc/rtc_cntl_reg.h`).
pub const RTC_CNTL_SDIO_CONF_REG: u32 = 0x3FF4_8074;

/// `RTC_CNTL_SDIO_TIEH` bit (`0` = 1.8 V, `1` = 3.3 V) in `SDIO_CONF_REG`.
pub const RTC_CNTL_SDIO_TIEH: u32 = 1 << 23;

/// `RTC_CNTL_SDIO_FORCE` bit (`1` = eFuse/SW override) in `SDIO_CONF_REG`.
pub const RTC_CNTL_SDIO_FORCE: u32 = 1 << 22;

/// Combined `DREFH/DREFM/DREFL` mask (`[30:25]`) for 1.9 V VDDSDIO boost.
pub const RTC_CNTL_SDIO_DREF_MASK: u32 = 0x3F << 25;

/// Timer Group 1 WDT configuration register 0 (`soc/timer_group_reg.h`).
pub const TIMG1_WDTCONFIG0_REG: u32 = 0x3FF6_0048;

/// Timer Group 1 WDT write-protection register (`soc/timer_group_reg.h`).
pub const TIMG1_WDTWPROTECT_REG: u32 = 0x3FF6_0064;

/// Super-WDT configuration register (`soc/rtc_cntl_reg.h`).
pub const RTC_CNTL_SWD_CONF_REG: u32 = 0x3FF4_80D8;

/// Super-WDT write-protection register (`soc/rtc_cntl_reg.h`).
pub const RTC_CNTL_SWD_WPROTECT_REG: u32 = 0x3FF4_80DC;

/// Super-WDT write-protection unlock key (`Gen2`: `S2`/`S3`/`C2`/`C3`).
pub const RTC_CNTL_SWD_WKEY: u32 = 0x8F1D_312A;

/// Generation 2 (`S2`/`S3`/`C2`/`C3`) Super-WDT unlock key.
pub const GEN2_SWD_WKEY: u32 = 0x8F1D_312A;

/// Super-WDT auto-feed enable bit (`Gen2`: `BIT31`).
pub const RTC_CNTL_SWD_AUTO_FEED_EN: u32 = 1 << 31;

/// Generation 2 (`S2`/`S3`/`C2`/`C3`) Super-WDT auto-feed enable bit (`BIT31`).
pub const GEN2_SWD_AUTO_FEED_EN: u32 = 1 << 31;

/// Generation 2 (`S2`/`S3`/`C2`/`C3`) Super-WDT disable bit (`BIT30`).
pub const GEN2_SWD_DISABLE: u32 = 1 << 30;

/// Generation 1/2 (`ESP32`/`S2`/`S3`/`C2`/`C3`) `RWDT` flash-boot mode bit
/// (`BIT10`).
pub const GEN2_RWDT_FLASHBOOT_MOD_EN: u32 = 1 << 10;

/// Generation 3/4 (`C5`/`C6`/`H2`/`P4`) `LP_WDT` Super-WDT unlock key.
pub const LP_WDT_SWD_WKEY: u32 = 0x50D8_3AA1;

/// Generation 3/4 (`C5`/`C6`/`H2`/`P4`) `LP_WDT` Super-WDT auto-feed bit
/// (`BIT18`).
pub const LP_WDT_SWD_AUTO_FEED_EN: u32 = 1 << 18;

/// Generation 3/4 (`C5`/`C6`/`H2`/`P4`) `LP_WDT` Super-WDT disable bit
/// (`BIT30`).
pub const LP_WDT_SWD_DISABLE: u32 = 1 << 30;

/// Generation 3/4 (`C5`/`C6`/`H2`/`P4`) `LP_WDT` flash-boot mode bit (`BIT12`).
pub const LP_RWDT_FLASHBOOT_MOD_EN: u32 = 1 << 12;

/// Analog FIB / clock-glitch reset select register (`soc/rtc_cntl_reg.h`).
pub const RTC_CNTL_FIB_SEL_REG: u32 = 0x3FF4_80EC;

/// Analog clock-glitch reset enable bit in `RTC_CNTL_FIB_SEL_REG`.
pub const RTC_CNTL_ANA_CLK_GLITCH_RST_EN: u32 = 1 << 0;

/// Timer Group 0 watchdog configuration register 0 (`soc/timer_group_reg.h`).
pub const TIMG0_WDTCONFIG0_REG: u32 = 0x3FF5_F048;

/// Timer Group 0 watchdog write-protection register (`soc/timer_group_reg.h`).
pub const TIMG0_WDTWPROTECT_REG: u32 = 0x3FF5_F064;

/// Watchdog unlock write key (`0x50D8_3AA1`).
pub const RTC_WDT_WKEY: u32 = 0x50D8_3AA1;

/// Brownout configuration word enabling brownout reset, maximum threshold,
/// and RF power down.
pub const BROWN_OUT_BOOT_CFG: u32 =
    (1 << 30) | (7 << 27) | (1 << 26) | (0x3FF << 16) | (1 << 15) | (1 << 14);

/// `RTC_CNTL_WDT_FEED` bit in `RTC_CNTL_WDTFEED_REG`.
pub const RTC_CNTL_WDT_FEED: u32 = 1 << 31;

/// RTC WDT stage action: reset both CPU cores (`RTC_WDT_STG_SEL_RESET_CPU`).
pub const RTC_WDT_STG_SEL_RESET_CPU: u32 = 2;

/// RTC WDT stage action: reset the digital system, RTC domain retained
/// (`RTC_WDT_STG_SEL_RESET_SYSTEM`).
pub const RTC_WDT_STG_SEL_RESET_SYSTEM: u32 = 3;

/// RTC WDT stage action: reset the digital system and the RTC domain
/// (`RTC_WDT_STG_SEL_RESET_RTC`).
pub const RTC_WDT_STG_SEL_RESET_RTC: u32 = 4;

/// RTC WDT CPU/system reset pulse length encoding for 3.2 us
/// (ESP-IDF `WDT_RESET_SIG_LENGTH_3_2us`).
pub const RTC_WDT_RESET_LENGTH_3_2US: u32 = 7;

/// `RTC_CNTL_WDT_EN` bit of `RTC_CNTL_WDTCONFIG0_REG`.
const RTC_CNTL_WDT_EN: u32 = 1 << 31;
/// `RTC_CNTL_WDT_STG0` field shift (3 bits).
const RTC_CNTL_WDT_STG0_S: u32 = 28;
/// `RTC_CNTL_WDT_CPU_RESET_LENGTH` field shift (3 bits).
const RTC_CNTL_WDT_CPU_RESET_LENGTH_S: u32 = 14;
/// `RTC_CNTL_WDT_SYS_RESET_LENGTH` field shift (3 bits).
const RTC_CNTL_WDT_SYS_RESET_LENGTH_S: u32 = 11;
/// `RTC_CNTL_WDT_PROCPU_RESET_EN` bit.
const RTC_CNTL_WDT_PROCPU_RESET_EN: u32 = 1 << 9;
/// `RTC_CNTL_WDT_APPCPU_RESET_EN` bit.
const RTC_CNTL_WDT_APPCPU_RESET_EN: u32 = 1 << 8;
/// `RTC_CNTL_SW_SYS_RST` bit of `RTC_CNTL_OPTIONS0_REG`.
const RTC_CNTL_SW_SYS_RST: u32 = 1 << 31;

/// Bootloader RTC WDT timeout in milliseconds (ESP-IDF default
/// `CONFIG_BOOTLOADER_WDT_TIME_MS`).
pub const RTC_WDT_BOOT_TIMEOUT_MS: u32 = 9_000;

/// Nominal ESP32 RTC slow clock frequency (internal 150 kHz RC oscillator, the
/// reset-default `RTC_SLOW_FREQ_RTC` source; uncalibrated, so the effective
/// timeout varies with the oscillator tolerance).
pub const RTC_SLOW_CLK_RC_HZ: u32 = 150_000;

/// Converts a timeout in milliseconds into RTC WDT slow-clock ticks using
/// ceiling division (`ceil(ms * slow_clk_hz / 1000)`), ensuring positive
/// timeouts never silently truncate to 0 hardware ticks.
///
/// Returns `None` if `timeout_ms > 0` with `slow_clk_hz == 0`, or if the
/// result does not fit the 32-bit stage hold register.
#[inline]
#[must_use]
pub const fn rtc_wdt_timeout_ticks(timeout_ms: u32, slow_clk_hz: u32) -> Option<u32> {
    if timeout_ms > 0 && slow_clk_hz == 0 {
        return None;
    }
    let Some(product) = (timeout_ms as u64).checked_mul(slow_clk_hz as u64) else {
        return None;
    };
    let ticks = product.div_ceil(1000);
    if ticks > u32::MAX as u64 {
        None
    } else {
        let [b0, b1, b2, b3, ..] = ticks.to_le_bytes();
        Some(u32::from_le_bytes([b0, b1, b2, b3]))
    }
}

const RTC_WDT_BOOT_STG0_TICKS_OPT: Option<u32> =
    rtc_wdt_timeout_ticks(RTC_WDT_BOOT_TIMEOUT_MS, RTC_SLOW_CLK_RC_HZ);
const _: () = {
    let _ = [(); RTC_WDT_BOOT_STG0_TICKS_OPT.is_some() as usize - 1];
};

/// RTC WDT stage-0 hold value: [`RTC_WDT_BOOT_TIMEOUT_MS`] at
/// [`RTC_SLOW_CLK_RC_HZ`] (1,350,000 ticks, ~9 s).
pub const RTC_WDT_BOOT_STG0_TICKS: u32 = match RTC_WDT_BOOT_STG0_TICKS_OPT {
    Some(ticks) => ticks,
    None => 0,
};

/// RTC watchdog `WDTCONFIG0` word: enabled, stage 0 action = system reset
/// ([`RTC_WDT_STG_SEL_RESET_SYSTEM`], which keeps the RTC domain and therefore
/// the boot breadcrumb), stages 1..3 off, CPU and system reset pulse lengths
/// 3.2 us, PRO/APP CPU reset enabled, flash-boot mode off. The timeout is set
/// separately via `WDTCONFIG1` = [`RTC_WDT_BOOT_STG0_TICKS`] (~9 s).
pub const RTC_WDT_BOOT_CFG0: u32 = RTC_CNTL_WDT_EN
    | (RTC_WDT_STG_SEL_RESET_SYSTEM << RTC_CNTL_WDT_STG0_S)
    | (RTC_WDT_RESET_LENGTH_3_2US << RTC_CNTL_WDT_CPU_RESET_LENGTH_S)
    | (RTC_WDT_RESET_LENGTH_3_2US << RTC_CNTL_WDT_SYS_RESET_LENGTH_S)
    | RTC_CNTL_WDT_PROCPU_RESET_EN
    | RTC_CNTL_WDT_APPCPU_RESET_EN;

/// Generation 3/4 `LP_WDT_CONFIG0` word: enabled, stage 0 = system reset,
/// 3.2 us CPU/system reset pulse lengths (`[18:16]`/`[15:13]`), flash-boot
/// mode (`BIT12`) cleared, CPU reset enabled (`BIT11`/`BIT10`).
pub const LP_WDT_BOOT_CFG0: u32 = RTC_CNTL_WDT_EN
    | (RTC_WDT_STG_SEL_RESET_SYSTEM << RTC_CNTL_WDT_STG0_S)
    | (RTC_WDT_RESET_LENGTH_3_2US << 16)
    | (RTC_WDT_RESET_LENGTH_3_2US << 13)
    | (1 << 11)
    | (1 << 10);

/// Generation-specific Super-WDT and `RWDT`/`LP_WDT` configuration constants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwdGenParams {
    /// Write-protection unlock key for `SWD_WPROTECT`.
    pub wkey: u32,
    /// Auto-feed enable bit in `SWD_CONF`.
    pub auto_feed_en: u32,
    /// Super-WDT disable bit in `SWD_CONF`.
    pub disable_bit: u32,
    /// Flash-boot mode bit in `WDTCONFIG0`.
    pub rwdt_flashboot_bit: u32,
    /// Stage-0 boot configuration word for `WDTCONFIG0` with flash-boot clear.
    pub rwdt_boot_cfg0: u32,
}

/// Returns the Super-WDT and `RWDT`/`LP_WDT` parameters for `hal_gen`.
#[must_use]
pub const fn swd_params_for_gen(hal_gen: crate::soc::HalGeneration) -> SwdGenParams {
    match hal_gen {
        crate::soc::HalGeneration::Gen1Esp32 | crate::soc::HalGeneration::Gen2Extmem => {
            SwdGenParams {
                wkey: GEN2_SWD_WKEY,
                auto_feed_en: GEN2_SWD_AUTO_FEED_EN,
                disable_bit: GEN2_SWD_DISABLE,
                rwdt_flashboot_bit: GEN2_RWDT_FLASHBOOT_MOD_EN,
                rwdt_boot_cfg0: RTC_WDT_BOOT_CFG0,
            }
        }
        crate::soc::HalGeneration::Gen3PmuLp | crate::soc::HalGeneration::Gen4P4 => SwdGenParams {
            wkey: LP_WDT_SWD_WKEY,
            auto_feed_en: LP_WDT_SWD_AUTO_FEED_EN,
            disable_bit: LP_WDT_SWD_DISABLE,
            rwdt_flashboot_bit: LP_RWDT_FLASHBOOT_MOD_EN,
            rwdt_boot_cfg0: LP_WDT_BOOT_CFG0,
        },
    }
}

/// Verified 4-byte-aligned ESP32 MMIO registers accessed by the bootloader
/// watchdog, brownout, RF isolation, and APP CPU reset routines.
///
/// Explicitly excludes ROM/ESP-IDF-reserved `RTC_CNTL_STORE1..7`.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WdtReg {
    /// DPORT APP CPU reset control register (`0x3FF0_002C`).
    DportAppCpuCtrlA = DPORT_APPCPU_CTRL_A_REG,
    /// DPORT APP CPU clock-gate control register (`0x3FF0_0030`).
    DportAppCpuCtrlB = DPORT_APPCPU_CTRL_B_REG,
    /// RTC CNTL options0 register (`0x3FF4_8000`).
    RtcCntlOptions0 = RTC_CNTL_OPTIONS0_REG,
    /// RTC CNTL store0 retention register (`0x3FF4_804C`,
    /// [`BOOT_BREADCRUMB_REG`]).
    RtcCntlStore0 = RTC_CNTL_STORE0_REG,
    /// RTC CNTL digital power control register (`0x3FF4_8084`).
    RtcCntlDigPwc = RTC_CNTL_DIG_PWC_REG,
    /// RTC CNTL digital isolation register (`0x3FF4_8088`).
    RtcCntlDigIso = RTC_CNTL_DIG_ISO_REG,
    /// RTC CNTL watchdog configuration register 0 (`0x3FF4_808C`).
    RtcCntlWdtConfig0 = RTC_CNTL_WDTCONFIG0_REG,
    /// RTC CNTL watchdog configuration register 1 (`0x3FF4_8090`).
    RtcCntlWdtConfig1 = RTC_CNTL_WDTCONFIG1_REG,
    /// RTC CNTL watchdog feed register (`0x3FF4_80A0`).
    RtcCntlWdtFeed = RTC_CNTL_WDTFEED_REG,
    /// RTC CNTL watchdog write-protection register (`0x3FF4_80A4`).
    RtcCntlWdtWprotect = RTC_CNTL_WDTWPROTECT_REG,
    /// RTC CNTL software CPU stall register (`0x3FF4_80AC`).
    RtcCntlSwCpuStall = RTC_CNTL_SW_CPU_STALL_REG,
    /// RTC CNTL brownout detector configuration register (`0x3FF4_80D4`).
    RtcCntlBrownOut = RTC_CNTL_BROWN_OUT_REG,
    /// Timer Group 0 watchdog configuration register 0 (`0x3FF5_F048`).
    Timg0WdtConfig0 = TIMG0_WDTCONFIG0_REG,
    /// Timer Group 0 watchdog write-protection register (`0x3FF5_F064`).
    Timg0WdtWprotect = TIMG0_WDTWPROTECT_REG,
    /// RTC CNTL VDDSDIO configuration register (`0x3FF4_8074`).
    RtcCntlSdioConf = RTC_CNTL_SDIO_CONF_REG,
    /// Timer Group 1 watchdog configuration register 0 (`0x3FF6_0048`).
    Timg1WdtConfig0 = TIMG1_WDTCONFIG0_REG,
    /// Timer Group 1 watchdog write-protection register (`0x3FF6_0064`).
    Timg1WdtWprotect = TIMG1_WDTWPROTECT_REG,
    /// Super-WDT configuration register (`0x3FF4_80D8`).
    RtcCntlSwdConf = RTC_CNTL_SWD_CONF_REG,
    /// Super-WDT write-protection register (`0x3FF4_80DC`).
    RtcCntlSwdWprotect = RTC_CNTL_SWD_WPROTECT_REG,
    /// Analog FIB / clock-glitch reset register (`0x3FF4_80EC`).
    RtcCntlFibSel = RTC_CNTL_FIB_SEL_REG,
}

/// Resulting `VDDSDIO` LDO configuration mode from [`configure_vddsdio_boost`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VddSdioMode {
    /// Strap/eFuse selects 3.3 V (`SDIO_TIEH == 1`); left untouched.
    Tieh3v3,
    /// Strap selects 1.8 V; boosted to 1.9 V (`DREFH/M/L = 3`).
    Boost1v9,
    /// External/eFuse force override (`SDIO_FORCE == 1`); left untouched.
    ExternalOverride,
}

impl WdtReg {
    /// All twenty verified `WdtReg` variants for exhaustive HAL mapping checks.
    pub const ALL: [Self; 20] = [
        Self::DportAppCpuCtrlA,
        Self::DportAppCpuCtrlB,
        Self::RtcCntlOptions0,
        Self::RtcCntlStore0,
        Self::RtcCntlDigPwc,
        Self::RtcCntlDigIso,
        Self::RtcCntlWdtConfig0,
        Self::RtcCntlWdtConfig1,
        Self::RtcCntlWdtFeed,
        Self::RtcCntlWdtWprotect,
        Self::RtcCntlSwCpuStall,
        Self::RtcCntlBrownOut,
        Self::Timg0WdtConfig0,
        Self::Timg0WdtWprotect,
        Self::RtcCntlSdioConf,
        Self::Timg1WdtConfig0,
        Self::Timg1WdtWprotect,
        Self::RtcCntlSwdConf,
        Self::RtcCntlSwdWprotect,
        Self::RtcCntlFibSel,
    ];

    /// Returns the verified 4-byte-aligned physical MMIO address for this
    /// register.
    #[must_use]
    #[inline]
    pub const fn addr(self) -> u32 {
        self as u32
    }
}

/// Abstract MMIO read/write access for verified Watchdog, RTC, and APP CPU
/// reset registers.
pub trait WdtMmio {
    /// Reads a 32-bit value from the specified verified MMIO register.
    fn read_u32(&self, reg: WdtReg) -> u32;

    /// Writes a 32-bit value to the specified verified MMIO register.
    fn write_u32(&mut self, reg: WdtReg, val: u32);

    /// Returns the HAL generation implemented by this MMIO backend.
    #[must_use]
    fn hal_generation(&self) -> crate::soc::HalGeneration {
        crate::soc::ACTIVE_SOC.hal_gen
    }

    /// Executes Generation 4 (`ESP32-P4`) secondary-core reset and clock-gate
    /// isolation when supported by the backend.
    fn hold_secondary_core_gen4(&mut self) {}

    /// Executes Generation 4 (`ESP32-P4`) brownout configuration when
    /// supported by the backend.
    fn configure_brownout_gen4(&mut self) {}

    /// Executes Generation 4 (`ESP32-P4`) software system reset when supported
    /// by the backend.
    fn trigger_sw_reset_gen4(&mut self) {}
}

/// Holds APP CPU (Core 1) in reset, gates its clock, and clears any stale RTC
/// software stall bits using generation-specific registers for `hal_gen`.
pub fn hold_app_cpu_in_reset_for_gen<M: WdtMmio>(mmio: &mut M, hal_gen: crate::soc::HalGeneration) {
    if matches!(hal_gen, crate::soc::HalGeneration::Gen4P4) {
        mmio.hold_secondary_core_gen4();
        return;
    }
    mmio.write_u32(WdtReg::DportAppCpuCtrlA, DPORT_APPCPU_RESETTING);
    mmio.write_u32(WdtReg::DportAppCpuCtrlB, 0);

    let opt = mmio.read_u32(WdtReg::RtcCntlOptions0);
    mmio.write_u32(
        WdtReg::RtcCntlOptions0,
        opt & !RTC_CNTL_SW_STALL_APPCPU_C0_MASK,
    );

    let stall = mmio.read_u32(WdtReg::RtcCntlSwCpuStall);
    mmio.write_u32(
        WdtReg::RtcCntlSwCpuStall,
        stall & !RTC_CNTL_SW_STALL_APPCPU_C1_MASK,
    );
}

/// Holds APP CPU (Core 1) in reset, gates its clock, and clears any stale RTC
/// software stall bits to enforce single-core isolation before DPORT, SPI, or
/// shared-RAM mutations.
///
/// Direct writes to `DPORT_APPCPU_CTRL_A_REG` and `DPORT_APPCPU_CTRL_B_REG`
/// avoid any DPORT read while Core 1 could still be running (ESP32 ECO 3.10).
pub fn hold_app_cpu_in_reset<M: WdtMmio>(mmio: &mut M) {
    hold_app_cpu_in_reset_for_gen(mmio, mmio.hal_generation());
}

/// Isolates and powers down the Wi-Fi/RF modem domain and enables the hardware
/// brownout detector for `hal_gen`.
pub fn configure_brownout_and_isolation_for_gen<M: WdtMmio>(
    mmio: &mut M,
    hal_gen: crate::soc::HalGeneration,
) {
    if matches!(hal_gen, crate::soc::HalGeneration::Gen4P4) {
        mmio.configure_brownout_gen4();
        return;
    }
    let iso = mmio.read_u32(WdtReg::RtcCntlDigIso);
    mmio.write_u32(WdtReg::RtcCntlDigIso, (iso & !(1 << 29)) | (1 << 28));

    let pwc = mmio.read_u32(WdtReg::RtcCntlDigPwc);
    mmio.write_u32(WdtReg::RtcCntlDigPwc, (pwc & !(1 << 18)) | (1 << 17));

    mmio.write_u32(WdtReg::RtcCntlBrownOut, BROWN_OUT_BOOT_CFG);
}

/// Isolates and powers down the Wi-Fi/RF modem domain and enables the hardware
/// brownout detector.
///
/// Called in early boot before the 240 MHz BBPLL ramp and 40 MHz SPI flash
/// attach so peak early-boot current surges are protected against voltage
/// droop.
pub fn configure_brownout_and_isolation<M: WdtMmio>(mmio: &mut M) {
    configure_brownout_and_isolation_for_gen(mmio, mmio.hal_generation());
}

/// Disables Timer Group 0 MWDT and arms the RTC watchdog (~9 s stage-0 system
/// reset).
pub fn configure_watchdogs<M: WdtMmio>(mmio: &mut M) {
    // 1. Disable Timer Group 0 MWDT.
    mmio.write_u32(WdtReg::Timg0WdtWprotect, RTC_WDT_WKEY);
    mmio.write_u32(WdtReg::Timg0WdtConfig0, 0);
    mmio.write_u32(WdtReg::Timg0WdtWprotect, 0);

    // 2. Arm RTC Watchdog for ~9 second timeout (system reset on expiry).
    // Disable first and feed before enabling so a stale counter or stage from
    // ROM flash-boot or a prior CPU-only reset cannot trigger an immediate
    // reset between WDTCONFIG0 and WDTFEED.
    mmio.write_u32(WdtReg::RtcCntlWdtWprotect, RTC_WDT_WKEY);
    mmio.write_u32(WdtReg::RtcCntlWdtConfig0, 0);
    mmio.write_u32(WdtReg::RtcCntlWdtConfig1, RTC_WDT_BOOT_STG0_TICKS);
    mmio.write_u32(WdtReg::RtcCntlWdtFeed, RTC_CNTL_WDT_FEED);
    mmio.write_u32(WdtReg::RtcCntlWdtConfig0, RTC_WDT_BOOT_CFG0);
    mmio.write_u32(WdtReg::RtcCntlWdtFeed, RTC_CNTL_WDT_FEED);
    mmio.write_u32(WdtReg::RtcCntlWdtWprotect, 0);
}

/// Configures APP CPU reset isolation, watchdogs, Wi-Fi domain isolation, and
/// brownout detection for early boot.
pub fn configure_watchdogs_and_isolation<M: WdtMmio>(mmio: &mut M) {
    hold_app_cpu_in_reset(mmio);
    configure_watchdogs(mmio);
    configure_brownout_and_isolation(mmio);
}

/// Boosts `VDDSDIO` LDO to 1.9 V when strap/eFuse selects 1.8 V
/// (`SDIO_TIEH == 0`) and leaves `3.3 V` or force-override boards untouched.
pub fn configure_vddsdio_boost<W: WdtMmio>(
    wdt: &mut W,
    mut delay_us: impl FnMut(u32),
) -> VddSdioMode {
    let sdio = wdt.read_u32(WdtReg::RtcCntlSdioConf);
    if (sdio & RTC_CNTL_SDIO_FORCE) != 0 {
        return VddSdioMode::ExternalOverride;
    }
    if (sdio & RTC_CNTL_SDIO_TIEH) != 0 {
        return VddSdioMode::Tieh3v3;
    }
    let next = (sdio & !(RTC_CNTL_SDIO_DREF_MASK | RTC_CNTL_SDIO_TIEH)) | RTC_CNTL_SDIO_DREF_MASK;
    wdt.write_u32(WdtReg::RtcCntlSdioConf, next);
    delay_us(200);
    VddSdioMode::Boost1v9
}

/// Disables `MWDT0` and `MWDT1`, enables generation-specific `SWD` auto-feed
/// and analog clock-glitch reset, and arms `RTC_WDT`/`LP_WDT` stage 0 for
/// `9_000` ms using `slow_clk_hz` and `hal_gen`.
pub fn configure_all_watchdogs_and_glitch_for_gen<W: WdtMmio>(
    wdt: &mut W,
    slow_clk_hz: u32,
    hal_gen: crate::soc::HalGeneration,
) {
    let params = swd_params_for_gen(hal_gen);

    wdt.write_u32(WdtReg::Timg0WdtWprotect, RTC_WDT_WKEY);
    wdt.write_u32(WdtReg::Timg0WdtConfig0, 0);
    wdt.write_u32(WdtReg::Timg0WdtWprotect, 0);

    wdt.write_u32(WdtReg::Timg1WdtWprotect, RTC_WDT_WKEY);
    wdt.write_u32(WdtReg::Timg1WdtConfig0, 0);
    wdt.write_u32(WdtReg::Timg1WdtWprotect, 0);

    wdt.write_u32(WdtReg::RtcCntlSwdWprotect, params.wkey);
    let swd = wdt.read_u32(WdtReg::RtcCntlSwdConf);
    wdt.write_u32(WdtReg::RtcCntlSwdConf, swd | params.auto_feed_en);
    wdt.write_u32(WdtReg::RtcCntlSwdWprotect, 0);

    if !matches!(hal_gen, crate::soc::HalGeneration::Gen4P4) {
        let fib = wdt.read_u32(WdtReg::RtcCntlFibSel);
        wdt.write_u32(WdtReg::RtcCntlFibSel, fib | RTC_CNTL_ANA_CLK_GLITCH_RST_EN);
    }

    let ticks = rtc_wdt_timeout_ticks(RTC_WDT_BOOT_TIMEOUT_MS, slow_clk_hz)
        .unwrap_or(RTC_WDT_BOOT_STG0_TICKS);
    let cfg0 = params.rwdt_boot_cfg0 & !params.rwdt_flashboot_bit;
    wdt.write_u32(WdtReg::RtcCntlWdtWprotect, RTC_WDT_WKEY);
    wdt.write_u32(WdtReg::RtcCntlWdtConfig0, 0);
    wdt.write_u32(WdtReg::RtcCntlWdtConfig1, ticks);
    wdt.write_u32(WdtReg::RtcCntlWdtFeed, RTC_CNTL_WDT_FEED);
    wdt.write_u32(WdtReg::RtcCntlWdtConfig0, cfg0);
    wdt.write_u32(WdtReg::RtcCntlWdtFeed, RTC_CNTL_WDT_FEED);
    wdt.write_u32(WdtReg::RtcCntlWdtWprotect, 0);
}

/// Disables `MWDT0` and `MWDT1`, enables `SWD` auto-feed and analog
/// clock-glitch reset, and arms `RTC_WDT`/`LP_WDT` stage 0 for `9_000` ms
/// using `wdt.hal_generation()`.
pub fn configure_all_watchdogs_and_glitch<W: WdtMmio>(wdt: &mut W, slow_clk_hz: u32) {
    configure_all_watchdogs_and_glitch_for_gen(wdt, slow_clk_hz, wdt.hal_generation());
}

/// Feeds (restarts) the RTC watchdog stage-0 timer.
///
/// Unlocks the RTC WDT write protection, writes `RTC_CNTL_WDT_FEED`, and
/// relocks. Call between candidate image verifications so each candidate gets
/// a full [`RTC_WDT_BOOT_TIMEOUT_MS`] budget.
pub fn rtc_wdt_feed<M: WdtMmio>(mmio: &mut M) {
    mmio.write_u32(WdtReg::RtcCntlWdtWprotect, RTC_WDT_WKEY);
    mmio.write_u32(WdtReg::RtcCntlWdtFeed, RTC_CNTL_WDT_FEED);
    mmio.write_u32(WdtReg::RtcCntlWdtWprotect, 0);
}

/// Records a boot stage breadcrumb into [`BOOT_BREADCRUMB_REG`]
/// (`RTC_CNTL_STORE0_REG`).
pub fn record_boot_stage<M: WdtMmio>(mmio: &mut M, stage: u32) {
    if crate::soc::ensure(stage != 0, ()).is_err() {
        return;
    }
    mmio.write_u32(WdtReg::RtcCntlStore0, stage);
    let _ = crate::soc::ensure(mmio.read_u32(WdtReg::RtcCntlStore0) == stage, ());
    // Postcondition breadcrumb check.
}

/// Emits an immediate software system reset for `hal_gen`.
pub fn trigger_sw_reset_for_gen<M: WdtMmio>(mmio: &mut M, hal_gen: crate::soc::HalGeneration) {
    if matches!(hal_gen, crate::soc::HalGeneration::Gen4P4) {
        mmio.trigger_sw_reset_gen4();
        return;
    }
    let opt = mmio.read_u32(WdtReg::RtcCntlOptions0);
    mmio.write_u32(WdtReg::RtcCntlOptions0, opt | RTC_CNTL_SW_SYS_RST);
}

/// Emits an immediate software system reset via generation-appropriate MMIO.
///
/// This function returns `()` solely to support unit-testable MMIO register
/// emission. On hardware, software reset must synchronize into the slow-clock
/// domain, so callers **MUST** diverge immediately after calling this function,
/// or prefer [`sw_reset_and_halt`] to enforce halting automatically.
pub fn trigger_sw_reset<M: WdtMmio>(mmio: &mut M) {
    trigger_sw_reset_for_gen(mmio, mmio.hal_generation());
}

/// Triggers an immediate software system reset via `RTC_CNTL_OPTIONS0_REG` and
/// halts the CPU until the reset latches in the RTC slow-clock domain.
///
/// Prefer this diverging helper over [`trigger_sw_reset`] on hardware so
/// execution cannot fall through fatal boot paths during APB-to-RTC
/// clock-domain synchronization.
pub fn sw_reset_and_halt<M: WdtMmio>(mmio: &mut M) -> ! {
    trigger_sw_reset(mmio);
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    loop {
        core::hint::spin_loop();
    }
}

/// Validates and resolves the physical MMIO address for `reg` on Generation 1
/// or Generation 2 Xtensa `SoCs`, rejecting RISC-V and unsupported generations.
fn resolve_xtensa_wdt_addr(soc: &crate::soc::SocProfile, reg: WdtReg) -> Result<u32, &'static str> {
    crate::soc::ensure(
        soc.arch == crate::soc::ArchKind::Xtensa,
        "non-xtensa SoC cannot use XtensaWdtMmio",
    )?;
    crate::soc::ensure(
        soc.rtc_cntl_base != 0 && soc.timg0_base != 0,
        "missing WDT peripheral base",
    )?;
    let addr = match soc.hal_gen {
        crate::soc::HalGeneration::Gen1Esp32 => reg.addr(),
        crate::soc::HalGeneration::Gen2Extmem => {
            crate::hal_gen2_extmem::wdt_reg_addr_for_soc(soc, reg)
                .ok_or("unsupported Gen2 WdtReg")?
        }
        crate::soc::HalGeneration::Gen3PmuLp | crate::soc::HalGeneration::Gen4P4 => {
            return Err("unsupported HAL generation for XtensaWdtMmio");
        }
    };
    crate::soc::ensure(addr != 0, "null WDT MMIO address")?;
    crate::soc::ensure(addr.trailing_zeros() >= 2, "unaligned WDT MMIO address")?;
    Ok(addr)
}

/// Returns the verified 4-byte-aligned physical MMIO address for `reg` on
/// Generation 1/2 Xtensa `SoCs`, or `None` on RISC-V or unsupported
/// generations/registers.
#[must_use]
pub fn xtensa_wdt_reg_addr_for_soc(soc: &crate::soc::SocProfile, reg: WdtReg) -> Option<u32> {
    resolve_xtensa_wdt_addr(soc, reg).ok()
}

/// Returns `true` when `soc` is a Generation 1 or Generation 2 Xtensa `SoC`
/// permitted to claim [`XtensaWdtMmio`].
#[must_use]
pub fn xtensa_wdt_take_allowed(soc: &crate::soc::SocProfile) -> bool {
    resolve_xtensa_wdt_addr(soc, WdtReg::RtcCntlWdtConfig0).is_ok()
}

// DEVIATION R8-8: Target arch gate for bare-metal WDT MMIO singleton.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
use core::marker::PhantomData;
// DEVIATION R8-8: Target arch gate for bare-metal WDT MMIO singleton.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
use core::sync::atomic::AtomicBool;

// DEVIATION R8-8: Target arch gate for bare-metal WDT MMIO singleton.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
static XTENSA_WDT_MMIO_TAKEN: AtomicBool = AtomicBool::new(false);

// DEVIATION R8-8: Target arch gate for bare-metal WDT MMIO struct.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
/// Real hardware MMIO singleton accessor for Generation 1/2 Xtensa WDT, RTC,
/// and APP CPU reset registers (`!Send + !Sync`).
#[derive(Debug)]
pub struct XtensaWdtMmio {
    _private: (),
    _not_send_sync: PhantomData<*mut ()>,
}

// DEVIATION R8-8: Target arch gate for bare-metal WDT MMIO impl.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
impl XtensaWdtMmio {
    /// Claims exclusive ownership of the Xtensa WDT/RTC MMIO singleton on
    /// Generation 1/2 Xtensa `SoCs`.
    ///
    /// Returns `None` on RISC-V or unsupported generations, or if the singleton
    /// has already been claimed.
    #[must_use]
    pub fn take() -> Option<Self> {
        if !xtensa_wdt_take_allowed(&crate::soc::ACTIVE_SOC) {
            return None;
        }
        if crate::soc::claim_singleton(&XTENSA_WDT_MMIO_TAKEN) {
            Some(Self {
                _private: (),
                _not_send_sync: PhantomData,
            })
        } else {
            None
        }
    }

    /// Creates an unsynchronized handle to the WDT/RTC MMIO registers.
    ///
    /// # Safety
    ///
    /// Strictly for diverging panic/fault reset paths or non-reentrant
    /// single-core masked-interrupt WDT feed paths where no concurrent
    /// read-modify-write or `WDTWPROTECT` unlock sequence is active on another
    /// `XtensaWdtMmio` handle.
    // DEVIATION R9-1: Panic reset requires unsafe unsynchronized WDT handle.
    // Approved by Jose Molina on 2026-12-12.
    // JUSTIFICATION: Diverging panic/fault reset paths cannot return or borrow
    // the boot-time `XtensaWdtMmio` singleton through normal ownership.
    #[must_use]
    pub unsafe fn steal() -> Self {
        Self {
            _private: (),
            _not_send_sync: PhantomData,
        }
    }
}

// DEVIATION R8-8: Target arch gate for bare-metal WdtMmio trait impl.
// Approved by Jose Molina on 2026-12-12.
#[cfg(any(target_arch = "xtensa", target_arch = "riscv32"))]
impl WdtMmio for XtensaWdtMmio {
    #[inline]
    fn read_u32(&self, reg: WdtReg) -> u32 {
        let Some(addr) = xtensa_wdt_reg_addr_for_soc(&crate::soc::ACTIVE_SOC, reg) else {
            return 0;
        };
        // DEVIATION R9-1: Volatile MMIO read of verified WDT/RTC register.
        // Approved by Jose Molina on 2026-12-12.
        // JUSTIFICATION: Reading hardware MMIO registers on physical Xtensa
        // SoC.
        // SAFETY: `xtensa_wdt_reg_addr_for_soc` restricts access to Gen1/Gen2
        // Xtensa SoCs and resolves `WdtReg` to a verified non-null,
        // 4-byte-aligned physical MMIO address for `ACTIVE_SOC`.
        unsafe { core::ptr::read_volatile(addr as *const u32) }
    }

    #[inline]
    fn write_u32(&mut self, reg: WdtReg, val: u32) {
        let Some(addr) = xtensa_wdt_reg_addr_for_soc(&crate::soc::ACTIVE_SOC, reg) else {
            return;
        };
        // DEVIATION R9-1: Volatile MMIO write of verified WDT/RTC register.
        // Approved by Jose Molina on 2026-12-12.
        // JUSTIFICATION: Writing hardware MMIO registers on physical Xtensa
        // SoC.
        // SAFETY: `xtensa_wdt_reg_addr_for_soc` restricts access to Gen1/Gen2
        // Xtensa SoCs and resolves `WdtReg` to a verified non-null,
        // 4-byte-aligned physical MMIO address for `ACTIVE_SOC`.
        unsafe { core::ptr::write_volatile(addr as *mut u32, val) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ISO_UNRELATED_BITS: u32 = 0x8000_0055;
    const PWC_UNRELATED_BITS: u32 = 0x0010_00AA;
    const OPT_UNRELATED_BITS: u32 = 0x0000_0058;
    const STALL_UNRELATED_BITS: u32 = 0xC000_0015;

    struct MockWdtMmio {
        iso_val: u32,
        pwc_val: u32,
        opt_val: u32,
        stall_val: u32,
        sdio_conf: u32,
        log: [(WdtReg, u32); 32],
        log_len: usize,
    }

    impl MockWdtMmio {
        const fn new() -> Self {
            Self {
                iso_val: ISO_UNRELATED_BITS | (1 << 29), // WIFI_FORCE_NOISO initially set
                pwc_val: PWC_UNRELATED_BITS | (1 << 18), // WIFI_FORCE_PU initially set
                opt_val: OPT_UNRELATED_BITS | 0x2,       // stale APPCPU_C0 stall bits set
                stall_val: STALL_UNRELATED_BITS | (0x21 << 20), // stale APPCPU_C1 stall bits set
                sdio_conf: 0,
                log: [(WdtReg::RtcCntlStore0, 0); 32],
                log_len: 0,
            }
        }
    }

    impl WdtMmio for MockWdtMmio {
        fn read_u32(&self, reg: WdtReg) -> u32 {
            match reg {
                WdtReg::RtcCntlDigIso => self.iso_val,
                WdtReg::RtcCntlDigPwc => self.pwc_val,
                WdtReg::RtcCntlOptions0 => self.opt_val,
                WdtReg::RtcCntlSwCpuStall => self.stall_val,
                WdtReg::RtcCntlSdioConf => self.sdio_conf,
                _ => 0,
            }
        }

        fn write_u32(&mut self, reg: WdtReg, val: u32) {
            assert!(
                self.log_len < self.log.len(),
                "MockWdtMmio write log overflowed capacity ({})",
                self.log.len()
            );
            self.log[self.log_len] = (reg, val);
            self.log_len += 1;
        }

        fn hal_generation(&self) -> crate::soc::HalGeneration {
            crate::soc::HalGeneration::Gen1Esp32
        }
    }

    #[test]
    fn test_hold_app_cpu_in_reset_sequence() {
        let mut mock = MockWdtMmio::new();
        hold_app_cpu_in_reset(&mut mock);

        assert_eq!(mock.log_len, 4);
        assert_eq!(
            mock.log[0],
            (WdtReg::DportAppCpuCtrlA, DPORT_APPCPU_RESETTING)
        );
        assert_eq!(mock.log[1], (WdtReg::DportAppCpuCtrlB, 0));
        assert_eq!(mock.log[2], (WdtReg::RtcCntlOptions0, OPT_UNRELATED_BITS));
        assert_eq!(
            mock.log[3],
            (WdtReg::RtcCntlSwCpuStall, STALL_UNRELATED_BITS)
        );
    }

    #[test]
    fn test_configure_brownout_and_isolation_standalone() {
        let mut mock = MockWdtMmio::new();
        configure_brownout_and_isolation(&mut mock);

        assert_eq!(mock.log_len, 3);
        assert_eq!(
            mock.log[0],
            (WdtReg::RtcCntlDigIso, ISO_UNRELATED_BITS | (1 << 28))
        );
        assert_eq!(
            mock.log[1],
            (WdtReg::RtcCntlDigPwc, PWC_UNRELATED_BITS | (1 << 17))
        );
        assert_eq!(mock.log[2], (WdtReg::RtcCntlBrownOut, BROWN_OUT_BOOT_CFG));
    }

    #[test]
    fn test_wdt_and_isolation_flow() {
        let mut mock = MockWdtMmio::new();
        configure_watchdogs_and_isolation(&mut mock);

        // Verify APP CPU reset, clock gate, and stall cleanup run first.
        assert_eq!(
            mock.log[0],
            (WdtReg::DportAppCpuCtrlA, DPORT_APPCPU_RESETTING)
        );
        assert_eq!(mock.log[1], (WdtReg::DportAppCpuCtrlB, 0));
        assert_eq!(mock.log[2], (WdtReg::RtcCntlOptions0, OPT_UNRELATED_BITS));
        assert_eq!(
            mock.log[3],
            (WdtReg::RtcCntlSwCpuStall, STALL_UNRELATED_BITS)
        );

        // Verify MWDT unlock, disable, lock.
        assert_eq!(mock.log[4], (WdtReg::Timg0WdtWprotect, RTC_WDT_WKEY));
        assert_eq!(mock.log[5], (WdtReg::Timg0WdtConfig0, 0));
        assert_eq!(mock.log[6], (WdtReg::Timg0WdtWprotect, 0));

        // Verify RTC WDT arming sequence: unlock, disable, configure stage-0
        // timeout, feed stale counter/stage, enable, re-feed, and relock.
        assert_eq!(mock.log[7], (WdtReg::RtcCntlWdtWprotect, RTC_WDT_WKEY));
        assert_eq!(mock.log[8], (WdtReg::RtcCntlWdtConfig0, 0));
        assert_eq!(
            mock.log[9],
            (WdtReg::RtcCntlWdtConfig1, RTC_WDT_BOOT_STG0_TICKS)
        );
        assert_eq!(mock.log[10], (WdtReg::RtcCntlWdtFeed, RTC_CNTL_WDT_FEED));
        assert_eq!(mock.log[11], (WdtReg::RtcCntlWdtConfig0, RTC_WDT_BOOT_CFG0));
        assert_eq!(mock.log[12], (WdtReg::RtcCntlWdtFeed, RTC_CNTL_WDT_FEED));
        assert_eq!(mock.log[13], (WdtReg::RtcCntlWdtWprotect, 0));

        // Verify Wi-Fi isolation and power down preserve unrelated register
        // bits.
        assert_eq!(
            mock.log[14],
            (WdtReg::RtcCntlDigIso, ISO_UNRELATED_BITS | (1 << 28))
        );
        assert_eq!(
            mock.log[15],
            (WdtReg::RtcCntlDigPwc, PWC_UNRELATED_BITS | (1 << 17))
        );

        // Verify Brownout detector.
        assert_eq!(mock.log[16], (WdtReg::RtcCntlBrownOut, BROWN_OUT_BOOT_CFG));
        assert_eq!(mock.log_len, 17);
    }

    #[test]
    fn test_rtc_wdt_disables_and_feeds_before_enabling() {
        /// Stateful mock modeling an RTC WDT left running by ROM flash-boot or
        /// a prior CPU-only reset with a stale counter >= stage-0 hold ticks.
        struct StaleRtcWdtMock {
            unlocked: bool,
            cfg0: u32,
            stg0_hold: u32,
            counter: u32,
            stage: u8,
            spurious_reset: bool,
        }

        impl WdtMmio for StaleRtcWdtMock {
            fn read_u32(&self, _reg: WdtReg) -> u32 {
                0
            }

            fn write_u32(&mut self, reg: WdtReg, val: u32) {
                match reg {
                    WdtReg::RtcCntlWdtWprotect => {
                        self.unlocked = val == RTC_WDT_WKEY;
                    }
                    WdtReg::RtcCntlWdtConfig0 if self.unlocked => {
                        self.cfg0 = val;
                        let enabled = (val & RTC_CNTL_WDT_EN) != 0;
                        let stg0_action = (val >> RTC_CNTL_WDT_STG0_S) & 0x7;
                        if enabled
                            && stg0_action != 0
                            && (self.stage > 0 || self.counter >= self.stg0_hold)
                        {
                            self.spurious_reset = true;
                        }
                    }
                    WdtReg::RtcCntlWdtConfig1 if self.unlocked => {
                        self.stg0_hold = val;
                        let enabled = (self.cfg0 & (RTC_CNTL_WDT_EN | (1 << 10))) != 0;
                        if enabled && (self.stage > 0 || self.counter >= self.stg0_hold) {
                            self.spurious_reset = true;
                        }
                    }
                    WdtReg::RtcCntlWdtFeed if self.unlocked && (val & RTC_CNTL_WDT_FEED) != 0 => {
                        self.counter = 0;
                        self.stage = 0;
                    }
                    _ => {}
                }
            }
        }

        let mut mock = StaleRtcWdtMock {
            unlocked: false,
            cfg0: RTC_CNTL_WDT_EN | (1 << 10),
            stg0_hold: RTC_WDT_BOOT_STG0_TICKS.saturating_mul(2),
            counter: RTC_WDT_BOOT_STG0_TICKS,
            stage: 1,
            spurious_reset: false,
        };

        configure_watchdogs_and_isolation(&mut mock);

        assert!(!mock.spurious_reset);
        assert!(!mock.unlocked);
        assert_eq!(mock.cfg0, RTC_WDT_BOOT_CFG0);
        assert_eq!(mock.stg0_hold, RTC_WDT_BOOT_STG0_TICKS);
        assert_eq!(mock.counter, 0);
        assert_eq!(mock.stage, 0);
    }

    #[test]
    fn test_boot_stage_and_sw_reset() {
        let mut mock = MockWdtMmio::new();
        record_boot_stage(&mut mock, 0x42);
        assert_eq!(mock.log_len, 1);
        assert_eq!(mock.log[0], (WdtReg::RtcCntlStore0, 0x42));

        trigger_sw_reset(&mut mock);
        assert_eq!(mock.log_len, 2);
        assert_eq!(
            mock.log[1],
            (
                WdtReg::RtcCntlOptions0,
                OPT_UNRELATED_BITS | 0x2 | RTC_CNTL_SW_SYS_RST
            )
        );

        // Verify the diverging hardware reset helper has the expected `!`
        // signature.
        let _diverging_reset: fn(&mut MockWdtMmio) -> ! = sw_reset_and_halt::<MockWdtMmio>;
    }

    #[test]
    #[should_panic(expected = "MockWdtMmio write log overflowed capacity")]
    fn test_mock_wdt_mmio_panics_on_log_overflow() {
        let mut mock = MockWdtMmio::new();
        for i in 0..=mock.log.len() {
            mock.write_u32(WdtReg::RtcCntlStore0, i as u32);
        }
    }

    #[test]
    fn test_rtc_wdt_timeout_ticks_computation() {
        // 9000 ms at the 150 kHz RC slow clock = 1,350,000 ticks (~9 s).
        assert_eq!(rtc_wdt_timeout_ticks(9_000, 150_000), Some(1_350_000));
        assert_eq!(rtc_wdt_timeout_ticks(1_000, 32_768), Some(32_768));
        assert_eq!(rtc_wdt_timeout_ticks(0, 150_000), Some(0));
        assert_eq!(rtc_wdt_timeout_ticks(0, 0), Some(0));
        // Small positive timeouts round up via ceiling division instead of
        // silently collapsing to 0 hardware ticks.
        assert_eq!(rtc_wdt_timeout_ticks(1, 500), Some(1));
        assert_eq!(rtc_wdt_timeout_ticks(1, 1), Some(1));
        assert_eq!(rtc_wdt_timeout_ticks(1, 999), Some(1));
        assert_eq!(rtc_wdt_timeout_ticks(1, 1_000), Some(1));
        assert_eq!(rtc_wdt_timeout_ticks(1, 1_001), Some(2));
        assert_eq!(rtc_wdt_timeout_ticks(1, 32_768), Some(33));
        // Positive timeouts with a zero-frequency clock cannot yield a delay.
        assert_eq!(rtc_wdt_timeout_ticks(1, 0), None);
        assert_eq!(rtc_wdt_timeout_ticks(9_000, 0), None);
        // Results that do not fit the 32-bit stage-0 hold register are
        // rejected.
        assert_eq!(rtc_wdt_timeout_ticks(u32::MAX, 1_000), Some(u32::MAX));
        assert_eq!(rtc_wdt_timeout_ticks(u32::MAX, 1_001), None);
        assert_eq!(rtc_wdt_timeout_ticks(u32::MAX, u32::MAX), None);
        assert_eq!(RTC_WDT_BOOT_TIMEOUT_MS, 9_000);
        assert_eq!(RTC_SLOW_CLK_RC_HZ, 150_000);
        assert_eq!(RTC_WDT_BOOT_STG0_TICKS, 1_350_000);
        // The previous 0x0010_0000 hold value only gave ~7 s at 150 kHz.
        assert_ne!(RTC_WDT_BOOT_STG0_TICKS, 0x0010_0000);
    }

    #[test]
    fn test_rtc_wdt_config0_bit_layout() {
        assert_eq!(RTC_WDT_STG_SEL_RESET_CPU, 2);
        assert_eq!(RTC_WDT_STG_SEL_RESET_SYSTEM, 3);
        assert_eq!(RTC_WDT_STG_SEL_RESET_RTC, 4);
        assert_eq!(RTC_WDT_RESET_LENGTH_3_2US, 7);

        let cfg = RTC_WDT_BOOT_CFG0;
        // WDT_EN (bit 31).
        assert_eq!(cfg >> 31, 1);
        // STG0 action (bits 28..=30) = system reset.
        assert_eq!((cfg >> 28) & 0x7, RTC_WDT_STG_SEL_RESET_SYSTEM);
        // STG1..STG3 (bits 19..=27) disabled.
        assert_eq!((cfg >> 19) & 0x1FF, 0);
        // Edge/level interrupts (bits 17, 18) disabled.
        assert_eq!((cfg >> 17) & 0x3, 0);
        // CPU reset length (bits 14..=16) = 3.2 us.
        assert_eq!((cfg >> 14) & 0x7, RTC_WDT_RESET_LENGTH_3_2US);
        // System reset length (bits 11..=13) = 3.2 us.
        assert_eq!((cfg >> 11) & 0x7, RTC_WDT_RESET_LENGTH_3_2US);
        // Flash-boot mode (bit 10) off; PRO/APP CPU reset enable (bits 9, 8)
        // on.
        assert_eq!((cfg >> 10) & 0x1, 0);
        assert_eq!((cfg >> 9) & 0x1, 1);
        assert_eq!((cfg >> 8) & 0x1, 1);
        // Pause-in-sleep and reserved low bits clear.
        assert_eq!(cfg & 0xFF, 0);
        assert_eq!(cfg, 0xB001_FB00);
    }

    #[test]
    fn test_rtc_wdt_feed_sequence() {
        let mut mock = MockWdtMmio::new();
        rtc_wdt_feed(&mut mock);
        assert_eq!(mock.log_len, 3);
        assert_eq!(mock.log[0], (WdtReg::RtcCntlWdtWprotect, RTC_WDT_WKEY));
        assert_eq!(mock.log[1], (WdtReg::RtcCntlWdtFeed, RTC_CNTL_WDT_FEED));
        assert_eq!(mock.log[2], (WdtReg::RtcCntlWdtWprotect, 0));
    }

    #[test]
    fn test_breadcrumb_register_avoids_rom_and_idf_store_regs() {
        assert_eq!(RTC_CNTL_STORE0_REG, 0x3FF4_804C);
        assert_eq!(BOOT_BREADCRUMB_REG, RTC_CNTL_STORE0_REG);
        // STORE1..STORE7 carry ROM/ESP-IDF state (slow clock cal, boot time,
        // XTAL/APB freq, wake entry / reset cause, RTC memory CRC).
        for reserved in [
            RTC_CNTL_STORE1_REG,
            RTC_CNTL_STORE2_REG,
            RTC_CNTL_STORE3_REG,
            RTC_CNTL_STORE4_REG,
            RTC_CNTL_STORE5_REG,
            RTC_CNTL_STORE6_REG,
            RTC_CNTL_STORE7_REG,
        ] {
            assert_ne!(BOOT_BREADCRUMB_REG, reserved);
        }
    }

    #[test]
    fn test_wdt_reg_addresses_aligned_and_avoid_reserved_stores() {
        const ALL_REGS: [WdtReg; 14] = [
            WdtReg::DportAppCpuCtrlA,
            WdtReg::DportAppCpuCtrlB,
            WdtReg::RtcCntlOptions0,
            WdtReg::RtcCntlStore0,
            WdtReg::RtcCntlDigPwc,
            WdtReg::RtcCntlDigIso,
            WdtReg::RtcCntlWdtConfig0,
            WdtReg::RtcCntlWdtConfig1,
            WdtReg::RtcCntlWdtFeed,
            WdtReg::RtcCntlWdtWprotect,
            WdtReg::RtcCntlSwCpuStall,
            WdtReg::RtcCntlBrownOut,
            WdtReg::Timg0WdtConfig0,
            WdtReg::Timg0WdtWprotect,
        ];
        const RESERVED_STORES: [u32; 7] = [
            RTC_CNTL_STORE1_REG,
            RTC_CNTL_STORE2_REG,
            RTC_CNTL_STORE3_REG,
            RTC_CNTL_STORE4_REG,
            RTC_CNTL_STORE5_REG,
            RTC_CNTL_STORE6_REG,
            RTC_CNTL_STORE7_REG,
        ];
        assert!(RTC_WDT_BOOT_STG0_TICKS_OPT.is_some());
        for reg in ALL_REGS {
            let addr = reg.addr();
            assert!(addr != 0 && addr.trailing_zeros() >= 2);
            for res_addr in RESERVED_STORES {
                assert_ne!(addr, res_addr);
            }
        }
    }

    #[test]
    fn test_configure_vddsdio_boost_modes_and_delay() {
        // 1.8V strap (SDIO_TIEH == 0, SDIO_FORCE == 0) -> Boost1v9 + 200us delay.
        let mut mock = MockWdtMmio::new();
        mock.sdio_conf = 0x0000_0001;
        let mut waited_us = 0u32;
        let mode = configure_vddsdio_boost(&mut mock, |us| waited_us += us);
        assert_eq!(mode, VddSdioMode::Boost1v9);
        assert_eq!(waited_us, 200);
        assert_eq!(mock.log_len, 1);
        let (_, written) = mock.log[0];
        assert_eq!(written & RTC_CNTL_SDIO_DREF_MASK, RTC_CNTL_SDIO_DREF_MASK);
        assert_eq!(written & RTC_CNTL_SDIO_TIEH, 0);

        // 3.3V strap (SDIO_TIEH == 1) -> Tieh3v3, untouched.
        let mut mock33 = MockWdtMmio::new();
        mock33.sdio_conf = RTC_CNTL_SDIO_TIEH;
        let mut waited33 = 0u32;
        assert_eq!(
            configure_vddsdio_boost(&mut mock33, |us| waited33 += us),
            VddSdioMode::Tieh3v3
        );
        assert_eq!(waited33, 0);
        assert_eq!(mock33.log_len, 0);

        // External force override (SDIO_FORCE == 1) -> ExternalOverride, untouched.
        let mut mock_ext = MockWdtMmio::new();
        mock_ext.sdio_conf = RTC_CNTL_SDIO_FORCE;
        let mut waited_ext = 0u32;
        assert_eq!(
            configure_vddsdio_boost(&mut mock_ext, |us| waited_ext += us),
            VddSdioMode::ExternalOverride
        );
        assert_eq!(waited_ext, 0);
        assert_eq!(mock_ext.log_len, 0);
    }

    #[test]
    fn test_configure_all_watchdogs_and_glitch() {
        let mut mock = MockWdtMmio::new();
        configure_all_watchdogs_and_glitch(&mut mock, 160_000);
        let mut saw_timg1_disable = false;
        let mut saw_swd_autofeed = false;
        let mut saw_glitch_rst = false;
        let mut rtc_wdt_ticks = 0u32;
        for &(reg, val) in &mock.log[..mock.log_len] {
            if reg == WdtReg::Timg1WdtConfig0 && val == 0 {
                saw_timg1_disable = true;
            }
            if reg == WdtReg::RtcCntlSwdConf && (val & RTC_CNTL_SWD_AUTO_FEED_EN) != 0 {
                saw_swd_autofeed = true;
            }
            if reg == WdtReg::RtcCntlFibSel && (val & RTC_CNTL_ANA_CLK_GLITCH_RST_EN) != 0 {
                saw_glitch_rst = true;
            }
            if reg == WdtReg::RtcCntlWdtConfig1 {
                rtc_wdt_ticks = val;
            }
        }
        assert!(saw_timg1_disable);
        assert!(saw_swd_autofeed);
        assert!(saw_glitch_rst);
        // 9000 ms * 160_000 Hz / 1000 = 1_440_000 ticks
        assert_eq!(rtc_wdt_ticks, 1_440_000);
    }

    #[test]
    fn test_swd_keys_and_bits_by_hal_generation() {
        let g2 = swd_params_for_gen(crate::soc::HalGeneration::Gen2Extmem);
        assert_eq!(g2.wkey, 0x8F1D_312A);
        assert_eq!(g2.auto_feed_en, 1 << 31);
        assert_eq!(g2.disable_bit, 1 << 30);
        assert_eq!(g2.rwdt_flashboot_bit, 1 << 10);
        assert_eq!(g2.rwdt_boot_cfg0 & g2.rwdt_flashboot_bit, 0);

        for gen in [
            crate::soc::HalGeneration::Gen3PmuLp,
            crate::soc::HalGeneration::Gen4P4,
        ] {
            let lp = swd_params_for_gen(gen);
            assert_eq!(lp.wkey, 0x50D8_3AA1);
            assert_eq!(lp.auto_feed_en, 1 << 18);
            assert_eq!(lp.disable_bit, 1 << 30);
            assert_eq!(lp.rwdt_flashboot_bit, 1 << 12);
            assert_eq!(lp.rwdt_boot_cfg0 & lp.rwdt_flashboot_bit, 0);
        }

        let mut mock_gen2 = MockWdtMmio::new();
        configure_all_watchdogs_and_glitch_for_gen(
            &mut mock_gen2,
            150_000,
            crate::soc::HalGeneration::Gen2Extmem,
        );
        assert!(
            mock_gen2.log[..mock_gen2.log_len].contains(&(WdtReg::RtcCntlSwdWprotect, 0x8F1D_312A))
        );
        assert!(mock_gen2.log[..mock_gen2.log_len].contains(&(WdtReg::RtcCntlSwdConf, 1 << 31)));

        for gen in [
            crate::soc::HalGeneration::Gen3PmuLp,
            crate::soc::HalGeneration::Gen4P4,
        ] {
            let mut mock_lp = MockWdtMmio::new();
            configure_all_watchdogs_and_glitch_for_gen(&mut mock_lp, 150_000, gen);
            assert!(
                mock_lp.log[..mock_lp.log_len].contains(&(WdtReg::RtcCntlSwdWprotect, 0x50D8_3AA1))
            );
            assert!(mock_lp.log[..mock_lp.log_len].contains(&(WdtReg::RtcCntlSwdConf, 1 << 18)));
            assert!(!mock_lp.log[..mock_lp.log_len]
                .contains(&(WdtReg::RtcCntlSwdWprotect, 0x8F1D_312A)));
            assert!(mock_lp.log[..mock_lp.log_len]
                .contains(&(WdtReg::RtcCntlWdtConfig0, LP_WDT_BOOT_CFG0)));
            if gen == crate::soc::HalGeneration::Gen4P4 {
                assert!(!mock_lp.log[..mock_lp.log_len]
                    .iter()
                    .any(|&(reg, _)| reg == WdtReg::RtcCntlFibSel));
            }
        }
    }

    #[test]
    fn test_gen4_dispatches_natively_without_gen1_wdt_reg_writes() {
        struct MockGen4Wdt {
            core1_held: u32,
            brownout_configured: u32,
            sw_reset_triggered: u32,
            wdt_writes: [(WdtReg, u32); 32],
            wdt_len: usize,
        }

        impl MockGen4Wdt {
            const fn new() -> Self {
                Self {
                    core1_held: 0,
                    brownout_configured: 0,
                    sw_reset_triggered: 0,
                    wdt_writes: [(WdtReg::RtcCntlStore0, 0); 32],
                    wdt_len: 0,
                }
            }
        }

        impl WdtMmio for MockGen4Wdt {
            fn read_u32(&self, _reg: WdtReg) -> u32 {
                0
            }

            fn write_u32(&mut self, reg: WdtReg, val: u32) {
                assert!(self.wdt_len < self.wdt_writes.len());
                self.wdt_writes[self.wdt_len] = (reg, val);
                self.wdt_len += 1;
            }

            fn hal_generation(&self) -> crate::soc::HalGeneration {
                crate::soc::HalGeneration::Gen4P4
            }

            fn hold_secondary_core_gen4(&mut self) {
                self.core1_held += 1;
            }

            fn configure_brownout_gen4(&mut self) {
                self.brownout_configured += 1;
            }

            fn trigger_sw_reset_gen4(&mut self) {
                self.sw_reset_triggered += 1;
            }
        }

        let mut mock = MockGen4Wdt::new();
        configure_watchdogs_and_isolation(&mut mock);
        configure_all_watchdogs_and_glitch(&mut mock, 150_000);
        trigger_sw_reset(&mut mock);

        assert_eq!(mock.core1_held, 1);
        assert_eq!(mock.brownout_configured, 1);
        assert_eq!(mock.sw_reset_triggered, 1);

        let writes = &mock.wdt_writes[..mock.wdt_len];
        for forbidden in [
            WdtReg::DportAppCpuCtrlA,
            WdtReg::DportAppCpuCtrlB,
            WdtReg::RtcCntlOptions0,
            WdtReg::RtcCntlSwCpuStall,
            WdtReg::RtcCntlDigIso,
            WdtReg::RtcCntlDigPwc,
            WdtReg::RtcCntlBrownOut,
            WdtReg::RtcCntlFibSel,
        ] {
            assert!(
                !writes.iter().any(|&(r, _)| r == forbidden),
                "unexpected Gen1 WdtReg write on Gen4P4: {forbidden:?}"
            );
        }
    }

    #[test]
    fn test_xtensa_wdt_gates_riscv_and_translates_gen1_gen2() {
        assert!(xtensa_wdt_take_allowed(&crate::soc::ESP32_PROFILE));
        assert!(xtensa_wdt_take_allowed(&crate::soc::ESP32S2_PROFILE));
        assert!(xtensa_wdt_take_allowed(&crate::soc::ESP32S3_PROFILE));

        for reg in WdtReg::ALL {
            assert_eq!(
                xtensa_wdt_reg_addr_for_soc(&crate::soc::ESP32_PROFILE, reg),
                Some(reg.addr())
            );

            let s2_addr = xtensa_wdt_reg_addr_for_soc(&crate::soc::ESP32S2_PROFILE, reg);
            assert_eq!(
                s2_addr,
                crate::hal_gen2_extmem::wdt_reg_addr_for_soc(&crate::soc::ESP32S2_PROFILE, reg)
            );
            if let Some(addr) = s2_addr {
                assert_ne!(addr, reg.addr());
            }

            let s3_addr = xtensa_wdt_reg_addr_for_soc(&crate::soc::ESP32S3_PROFILE, reg);
            assert_eq!(
                s3_addr,
                crate::hal_gen2_extmem::wdt_reg_addr_for_soc(&crate::soc::ESP32S3_PROFILE, reg)
            );
            if let Some(addr) = s3_addr {
                assert_ne!(addr, reg.addr());
            }
        }

        let riscv_profiles = [
            &crate::soc::ESP32C2_PROFILE,
            &crate::soc::ESP32C3_PROFILE,
            &crate::soc::ESP32C5_PROFILE,
            &crate::soc::ESP32C6_PROFILE,
            &crate::soc::ESP32H2_PROFILE,
            &crate::soc::ESP32P4_PROFILE,
        ];
        for soc in riscv_profiles {
            assert!(
                !xtensa_wdt_take_allowed(soc),
                "RISC-V SoC {} must not claim XtensaWdtMmio",
                soc.name
            );
            for reg in WdtReg::ALL {
                assert_eq!(
                    xtensa_wdt_reg_addr_for_soc(soc, reg),
                    None,
                    "RISC-V SoC {} must not resolve WdtReg::{:?}",
                    soc.name,
                    reg
                );
            }
        }

        let mut bad_gen = crate::soc::ESP32_PROFILE;
        bad_gen.hal_gen = crate::soc::HalGeneration::Gen3PmuLp;
        assert!(!xtensa_wdt_take_allowed(&bad_gen));
        assert_eq!(
            xtensa_wdt_reg_addr_for_soc(&bad_gen, WdtReg::RtcCntlWdtConfig0),
            None
        );

        let mut zero_base = crate::soc::ESP32_PROFILE;
        zero_base.rtc_cntl_base = 0;
        assert!(!xtensa_wdt_take_allowed(&zero_base));
    }
}
