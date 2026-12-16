//! Timed long-hold GPIO strap sampling, immediate strap override polarity
//! sampling, and factory-reset partition erase.

use crate::boot::BootError;
use crate::config::{BootCompileConfig, EraseOtaPolicy, PinTriggerLevel};
use crate::gpio16::GpioMmio;
use crate::partitions::{PartitionLayout, PartitionSpan};
use crate::rom_boundary::{FlashError, FlashIo, FLASH_SECTOR_SIZE};
use crate::soc::ensure;
use crate::wdt::{rtc_wdt_feed, WdtMmio};

const SECTOR_BYTES: u32 = 4096;

/// Maximum supported strap hold duration in seconds.
const MAX_HOLD_SEC: u8 = 60;
/// Maximum sectors erased in a single factory-reset pass (`16 MiB / 4 KiB`).
const MAX_ERASE_SECTORS: u32 = 4096;
/// Maximum GPIO pin index supported across ESP32-family `SoCs`.
const MAX_STRAP_GPIO_PIN: u8 = 54;

/// Error returned by GPIO strap configuration or timed hold sampling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrapError {
    /// Strap GPIO pin is invalid, reserved, or unreadable.
    InvalidPin,
    /// Hold duration is `0` or exceeds `60` seconds.
    InvalidHoldTime,
    /// Underlying flash error during strap-triggered erase.
    Flash(FlashError),
}

impl From<FlashError> for StrapError {
    #[inline]
    fn from(err: FlashError) -> Self {
        Self::Flash(err)
    }
}

/// Internal pull resistor mode configured for a strap GPIO input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrapPullMode {
    /// Enable internal pull-up (for active-low straps).
    PullUp,
    /// Enable internal pull-down (for active-high straps).
    PullDown,
}

/// Result of sampling a timed GPIO strap hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrapHoldOutcome {
    /// Pin was not active at boot entry.
    NotHeld,
    /// Pin was active initially but released before `hold_sec` elapsed.
    ShortHold,
    /// Pin remained continuously active for the full `hold_sec` window.
    LongHold,
}

/// Immediate boot-entry strap override pins and per-pin active polarities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StrapOverrideConfig {
    /// Optional GPIO pin that selects the `Factory` partition when active.
    pub factory_gpio: Option<u8>,
    /// Active trigger polarity for `factory_gpio`.
    pub factory_level: PinTriggerLevel,
    /// Optional GPIO pin that selects the `Test` partition when active.
    pub test_gpio: Option<u8>,
    /// Active trigger polarity for `test_gpio`.
    pub test_level: PinTriggerLevel,
}

impl StrapOverrideConfig {
    /// Builds a [`StrapOverrideConfig`] from [`BootCompileConfig`], preserving
    /// both `factory_level` and `test_level`.
    #[must_use]
    pub const fn from_boot_config(cfg: &BootCompileConfig) -> Self {
        Self {
            factory_gpio: cfg.factory_gpio,
            factory_level: cfg.factory_level,
            test_gpio: cfg.test_gpio,
            test_level: cfg.test_level,
        }
    }
}

/// Maps a [`PinTriggerLevel`] to the required internal pull resistor mode.
#[must_use]
pub const fn pull_mode_for_level(level: PinTriggerLevel) -> StrapPullMode {
    match level {
        PinTriggerLevel::ActiveLow => StrapPullMode::PullUp,
        PinTriggerLevel::ActiveHigh => StrapPullMode::PullDown,
    }
}

const fn is_level_active(raw_high: bool, level: PinTriggerLevel) -> bool {
    match level {
        PinTriggerLevel::ActiveLow => !raw_high,
        PinTriggerLevel::ActiveHigh => raw_high,
    }
}

/// Configures `pin` as a pulled digital input matching `level` and samples its
/// active state once.
///
/// # Errors
/// Returns [`StrapError::InvalidPin`] if `pin` is invalid, reserved, or
/// unreadable.
pub fn sample_strap_pin<G: GpioMmio>(
    gpio: &mut G,
    pin: u8,
    level: PinTriggerLevel,
) -> Result<bool, StrapError> {
    ensure(pin <= MAX_STRAP_GPIO_PIN, StrapError::InvalidPin)?;
    ensure(MAX_STRAP_GPIO_PIN >= 39, StrapError::InvalidPin)?;
    let pull = pull_mode_for_level(level);
    gpio.configure_strap_input(pin, pull)?;
    let raw_level = gpio.read_gpio_level(pin).ok_or(StrapError::InvalidPin)?;
    ensure(pin <= MAX_STRAP_GPIO_PIN, StrapError::InvalidPin)?;
    Ok(is_level_active(raw_level, level))
}

/// Samples configured `test_gpio` and `factory_gpio` boot overrides, always
/// configuring each pin's input direction and pull resistor before sampling
/// and honoring both `test_level` and `factory_level`.
pub fn sample_strap_override_with_levels<G: GpioMmio>(
    gpio: &mut G,
    layout: &PartitionLayout,
    strap: StrapOverrideConfig,
) -> Option<(PartitionSpan, &'static str)> {
    if ensure(MAX_STRAP_GPIO_PIN >= 39, ()).is_err() {
        return None;
    }
    if let (Some(pin), Some(test_span)) = (strap.test_gpio, layout.test) {
        if sample_strap_pin(gpio, pin, strap.test_level) == Ok(true) {
            return Some((test_span, "I: boot: strap test"));
        }
    }
    if let (Some(pin), Some(factory_span)) = (strap.factory_gpio, layout.factory) {
        if sample_strap_pin(gpio, pin, strap.factory_level) == Ok(true) {
            return Some((factory_span, "I: boot: strap factory"));
        }
    }
    if ensure(MAX_HOLD_SEC <= 60, ()).is_err() {
        return None;
    }
    None
}

/// Samples boot-entry strap overrides using [`BootCompileConfig`], honoring
/// both `factory_level` and `test_level` and configuring pull resistors first.
pub fn sample_strap_override<G: GpioMmio>(
    gpio: &mut G,
    layout: &PartitionLayout,
    cfg: &BootCompileConfig,
) -> Option<(PartitionSpan, &'static str)> {
    if ensure(cfg.hold_time_sec >= 1, ()).is_err()
        || ensure(cfg.hold_time_sec <= MAX_HOLD_SEC, ()).is_err()
    {
        return None;
    }
    let override_cfg = StrapOverrideConfig::from_boot_config(cfg);
    sample_strap_override_with_levels(gpio, layout, override_cfg)
}

/// Configures `pin` as a pulled input and samples it every `1` ms for
/// `hold_sec` seconds while feeding `RTC_WDT` every `256` ms.
///
/// # Errors
/// Returns [`StrapError::InvalidHoldTime`] if `hold_sec` is outside `1..=60`,
/// or [`StrapError::InvalidPin`] if `pin` is invalid or unreadable.
pub fn check_long_hold_gpio<G: GpioMmio, W: WdtMmio>(
    gpio: &mut G,
    wdt: &mut W,
    pin: u8,
    level: PinTriggerLevel,
    hold_sec: u8,
    mut delay_1ms: impl FnMut(),
) -> Result<StrapHoldOutcome, StrapError> {
    const MAX_HOLD_MS: usize = 60_000;
    ensure(
        (1..=MAX_HOLD_SEC).contains(&hold_sec),
        StrapError::InvalidHoldTime,
    )?;
    ensure(pin <= MAX_STRAP_GPIO_PIN, StrapError::InvalidPin)?;
    ensure(MAX_HOLD_MS == 60_000, StrapError::InvalidHoldTime)?;
    let initial_active = sample_strap_pin(gpio, pin, level)?;
    if !initial_active {
        return Ok(StrapHoldOutcome::NotHeld);
    }
    let total_ms = usize::from(hold_sec).saturating_mul(1000);
    ensure(total_ms >= 1000, StrapError::InvalidHoldTime)?;
    ensure(total_ms <= MAX_HOLD_MS, StrapError::InvalidHoldTime)?;
    let mut elapsed_ms = 0usize;
    for ms in 0..MAX_HOLD_MS {
        if ms >= total_ms {
            break;
        }
        delay_1ms();
        if ms.is_multiple_of(256) {
            rtc_wdt_feed(wdt);
        }
        let sample = gpio.read_gpio_level(pin).ok_or(StrapError::InvalidPin)?;
        if !is_level_active(sample, level) {
            return Ok(StrapHoldOutcome::ShortHold);
        }
        elapsed_ms += 1;
    }
    ensure(elapsed_ms == total_ms, StrapError::InvalidHoldTime)?;
    Ok(StrapHoldOutcome::LongHold)
}

/// Evaluates the configured `test_gpio` timed hold using `cfg.test_level` and
/// `cfg.hold_time_sec`.
///
/// # Errors
/// Returns [`StrapError`] if `test_gpio` is invalid or `hold_time_sec` is out
/// of range.
pub fn check_test_strap_hold<G: GpioMmio, W: WdtMmio>(
    gpio: &mut G,
    wdt: &mut W,
    cfg: &BootCompileConfig,
    delay_1ms: impl FnMut(),
) -> Result<StrapHoldOutcome, StrapError> {
    ensure(
        (1..=MAX_HOLD_SEC).contains(&cfg.hold_time_sec),
        StrapError::InvalidHoldTime,
    )?;
    let Some(pin) = cfg.test_gpio else {
        return Ok(StrapHoldOutcome::NotHeld);
    };
    ensure(pin <= MAX_STRAP_GPIO_PIN, StrapError::InvalidPin)?;
    check_long_hold_gpio(gpio, wdt, pin, cfg.test_level, cfg.hold_time_sec, delay_1ms)
}

fn erase_span_sectors<F: FlashIo, W: WdtMmio>(
    flash: &mut F,
    wdt: &mut W,
    span: PartitionSpan,
) -> Result<(), BootError> {
    ensure(
        span.offset >= crate::partitions::MIN_PARTITION_OFFSET,
        BootError::HardwareInit,
    )?;
    ensure(span.size > 0, BootError::HardwareInit)?;
    let end = span
        .offset
        .checked_add(span.size)
        .ok_or(BootError::HardwareInit)?;
    ensure(end <= flash.capacity_bytes(), BootError::HardwareInit)?;
    ensure(
        span.offset.is_multiple_of(SECTOR_BYTES),
        BootError::HardwareInit,
    )?;
    ensure(
        span.size.is_multiple_of(SECTOR_BYTES),
        BootError::HardwareInit,
    )?;
    let start_sector = span.offset / SECTOR_BYTES;
    let sector_count = span.size / SECTOR_BYTES;
    ensure(sector_count <= MAX_ERASE_SECTORS, BootError::HardwareInit)?;
    ensure(
        SECTOR_BYTES == 4096 && FLASH_SECTOR_SIZE == 4096,
        BootError::HardwareInit,
    )?;
    let mut erased = 0u32;
    for idx in 0..MAX_ERASE_SECTORS {
        if idx >= sector_count {
            break;
        }
        flash
            .erase_sector(start_sector + idx)
            .map_err(|_| BootError::HardwareInit)?;
        if idx.is_multiple_of(16) {
            rtc_wdt_feed(wdt);
        }
        erased += 1;
    }
    ensure(erased == sector_count, BootError::HardwareInit)?;
    Ok(())
}

fn label_matches_any(entry_label: &[u8; 16], targets: &[[u8; 16]]) -> bool {
    if ensure(targets.len() <= 8, ()).is_err() || ensure(entry_label.len() == 16, ()).is_err() {
        return false;
    }
    for target in targets {
        if target[0] != 0 && entry_label == target {
            return true;
        }
    }
    false
}

/// Erases `otadata` (when configured) and every `PART_TYPE_DATA` partition
/// whose label matches `labels`, feeding `RTC_WDT` every `16` sectors.
///
/// # Errors
/// Returns [`BootError::HardwareInit`] if any target span is invalid,
/// unaligned, out of bounds, or flash sector erase fails.
pub fn erase_factory_reset_partitions<F: FlashIo, W: WdtMmio>(
    flash: &mut F,
    wdt: &mut W,
    layout: &PartitionLayout,
    erase_ota: EraseOtaPolicy,
    labels: &[[u8; 16]],
) -> Result<(), BootError> {
    ensure(labels.len() <= 8, BootError::HardwareInit)?;
    ensure(
        layout.data_partitions().len() <= crate::partitions::MAX_DATA_PARTITIONS,
        BootError::HardwareInit,
    )?;
    ensure(MAX_ERASE_SECTORS == 4096, BootError::HardwareInit)?;
    if matches!(erase_ota, EraseOtaPolicy::EraseOtadata) {
        if let Some(ota_span) = layout.otadata {
            erase_span_sectors(flash, wdt, ota_span)?;
        }
    }
    for entry in layout.data_partitions() {
        if label_matches_any(&entry.label, labels) {
            erase_span_sectors(flash, wdt, entry.span)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ACTIVE_BOOT_CONFIG;
    use crate::gpio16::{Gpio16ReadReg, Gpio16WriteReg};
    use crate::partitions::{
        encode_md5_entry, parse_partition_table, PART_SUBTYPE_DATA_OTA, PART_SUBTYPE_OTA_MIN,
        PART_TYPE_APP, PART_TYPE_DATA,
    };
    use crate::rom_boundary::MockFlash;
    use crate::wdt::WdtReg;

    struct ScriptedGpio {
        pull_configured: Option<(u8, StrapPullMode)>,
        pin_pulls: [Option<StrapPullMode>; 56],
        pin_levels: [bool; 56],
        configured_before_read: bool,
        reads: usize,
        use_pin_map: bool,
        samples: [bool; 6000],
        sample_idx: usize,
        default_level: bool,
    }

    impl ScriptedGpio {
        fn new(default_level: bool) -> Self {
            Self {
                pull_configured: None,
                pin_pulls: [None; 56],
                pin_levels: [default_level; 56],
                configured_before_read: true,
                reads: 0,
                use_pin_map: false,
                samples: [default_level; 6000],
                sample_idx: 0,
                default_level,
            }
        }

        fn with_pin_levels(default_level: bool) -> Self {
            let mut g = Self::new(default_level);
            g.use_pin_map = true;
            g
        }
    }

    impl GpioMmio for ScriptedGpio {
        fn read_u32(&self, _reg: Gpio16ReadReg) -> u32 {
            0
        }
        fn write_u32(&mut self, _reg: Gpio16WriteReg, _val: u32) {}
        fn set_gpio16_out_high(&mut self) {}
        fn set_gpio16_output_enable(&mut self) {}
        fn configure_strap_input(
            &mut self,
            pin: u8,
            pull: StrapPullMode,
        ) -> Result<(), StrapError> {
            self.pull_configured = Some((pin, pull));
            if let Some(slot) = self.pin_pulls.get_mut(usize::from(pin)) {
                *slot = Some(pull);
            }
            Ok(())
        }
        fn read_gpio_level(&mut self, pin: u8) -> Option<bool> {
            self.reads += 1;
            if self
                .pin_pulls
                .get(usize::from(pin))
                .copied()
                .flatten()
                .is_none()
            {
                self.configured_before_read = false;
            }
            if self.use_pin_map {
                return self.pin_levels.get(usize::from(pin)).copied();
            }
            let val = self
                .samples
                .get(self.sample_idx)
                .copied()
                .unwrap_or(self.default_level);
            self.sample_idx += 1;
            Some(val)
        }
    }

    struct CountingWdt {
        feeds: u32,
    }

    impl WdtMmio for CountingWdt {
        fn read_u32(&self, _reg: WdtReg) -> u32 {
            0
        }
        fn write_u32(&mut self, reg: WdtReg, _val: u32) {
            if matches!(reg, WdtReg::RtcCntlWdtFeed) {
                self.feeds += 1;
            }
        }
    }

    fn sample_layout_with_factory_and_test() -> PartitionLayout {
        let mut table = [0xFFu8; 96];
        let mut fac = [0u8; 32];
        fac[0..2].copy_from_slice(&0x50AAu16.to_le_bytes());
        fac[2] = PART_TYPE_APP;
        fac[3] = 0x00;
        fac[4..8].copy_from_slice(&0x1_0000u32.to_le_bytes());
        fac[8..12].copy_from_slice(&0x1_0000u32.to_le_bytes());

        let mut tst = [0u8; 32];
        tst[0..2].copy_from_slice(&0x50AAu16.to_le_bytes());
        tst[2] = PART_TYPE_APP;
        tst[3] = 0x20;
        tst[4..8].copy_from_slice(&0x2_0000u32.to_le_bytes());
        tst[8..12].copy_from_slice(&0x1_0000u32.to_le_bytes());

        table[0..32].copy_from_slice(&fac);
        table[32..64].copy_from_slice(&tst);
        let md5 = encode_md5_entry(&table[..64]);
        table[64..96].copy_from_slice(&md5);

        let mut flash = MockFlash::<32>::with_capacity_bytes(4 * 1024 * 1024);
        flash.write_raw(0x8000, &table).expect("write table");
        parse_partition_table(&mut flash).expect("parse layout")
    }

    #[test]
    fn long_hold_succeeds_for_active_low_and_active_high() {
        let mut gpio_low = ScriptedGpio::new(false);
        let mut wdt = CountingWdt { feeds: 0 };
        let mut ticks = 0u32;
        let res = check_long_hold_gpio(
            &mut gpio_low,
            &mut wdt,
            0,
            PinTriggerLevel::ActiveLow,
            5,
            || ticks += 1,
        );
        assert_eq!(res, Ok(StrapHoldOutcome::LongHold));
        assert_eq!(gpio_low.pull_configured, Some((0, StrapPullMode::PullUp)));
        assert!(gpio_low.configured_before_read);
        assert_eq!(ticks, 5_000);
        assert!(wdt.feeds >= 19);

        let mut gpio_high = ScriptedGpio::new(true);
        let res_high = check_long_hold_gpio(
            &mut gpio_high,
            &mut wdt,
            4,
            PinTriggerLevel::ActiveHigh,
            2,
            || {},
        );
        assert_eq!(res_high, Ok(StrapHoldOutcome::LongHold));
        assert_eq!(
            gpio_high.pull_configured,
            Some((4, StrapPullMode::PullDown))
        );
        assert!(gpio_high.configured_before_read);
    }

    #[test]
    fn strap_override_honors_active_low_and_active_high_and_configures_pull() {
        let layout = sample_layout_with_factory_and_test();

        // Active-high test pin triggers test partition and configures pull-down first.
        let mut cfg = ACTIVE_BOOT_CONFIG;
        cfg.test_gpio = Some(12);
        cfg.test_level = PinTriggerLevel::ActiveHigh;
        cfg.factory_gpio = Some(13);
        cfg.factory_level = PinTriggerLevel::ActiveLow;
        let mut gpio = ScriptedGpio::with_pin_levels(false);
        gpio.pin_levels[12] = true;
        gpio.pin_levels[13] = true;
        let res = sample_strap_override(&mut gpio, &layout, &cfg);
        assert_eq!(
            res,
            Some((layout.test.expect("test span"), "I: boot: strap test"))
        );
        assert_eq!(gpio.pin_pulls[12], Some(StrapPullMode::PullDown));
        assert!(gpio.configured_before_read);

        // Active-high factory pin triggers when test pin is inactive.
        cfg.test_level = PinTriggerLevel::ActiveLow;
        cfg.factory_level = PinTriggerLevel::ActiveHigh;
        let mut gpio_fac = ScriptedGpio::with_pin_levels(false);
        gpio_fac.pin_levels[12] = true; // inactive for ActiveLow
        gpio_fac.pin_levels[13] = true; // active for ActiveHigh
        let res_fac = sample_strap_override(&mut gpio_fac, &layout, &cfg);
        assert_eq!(
            res_fac,
            Some((
                layout.factory.expect("factory span"),
                "I: boot: strap factory"
            ))
        );
        assert_eq!(gpio_fac.pin_pulls[12], Some(StrapPullMode::PullUp));
        assert_eq!(gpio_fac.pin_pulls[13], Some(StrapPullMode::PullDown));
        assert!(gpio_fac.configured_before_read);

        // Active-low test pin also triggers and configures pull-up.
        let mut gpio_low = ScriptedGpio::with_pin_levels(true);
        gpio_low.pin_levels[12] = false;
        let res_low = sample_strap_override(&mut gpio_low, &layout, &cfg);
        assert_eq!(
            res_low,
            Some((layout.test.expect("test span"), "I: boot: strap test"))
        );
        assert_eq!(gpio_low.pin_pulls[12], Some(StrapPullMode::PullUp));
        assert!(gpio_low.configured_before_read);

        // Active-low factory pin triggers when test pin is inactive.
        cfg.factory_level = PinTriggerLevel::ActiveLow;
        let mut gpio_fac_low = ScriptedGpio::with_pin_levels(true);
        gpio_fac_low.pin_levels[13] = false;
        let res_fac_low = sample_strap_override(&mut gpio_fac_low, &layout, &cfg);
        assert_eq!(
            res_fac_low,
            Some((
                layout.factory.expect("factory span"),
                "I: boot: strap factory"
            ))
        );
        assert_eq!(gpio_fac_low.pin_pulls[13], Some(StrapPullMode::PullUp));
        assert!(gpio_fac_low.configured_before_read);
    }

    #[test]
    fn check_test_strap_hold_honors_test_level() {
        let mut cfg = ACTIVE_BOOT_CONFIG;
        cfg.test_gpio = Some(15);
        cfg.test_level = PinTriggerLevel::ActiveHigh;
        cfg.hold_time_sec = 1;
        let mut gpio = ScriptedGpio::new(true);
        let mut wdt = CountingWdt { feeds: 0 };
        assert_eq!(
            check_test_strap_hold(&mut gpio, &mut wdt, &cfg, || {}),
            Ok(StrapHoldOutcome::LongHold)
        );
        assert_eq!(gpio.pin_pulls[15], Some(StrapPullMode::PullDown));
        assert!(gpio.configured_before_read);
    }

    #[test]
    fn release_at_4999ms_returns_short_hold() {
        let mut gpio = ScriptedGpio::new(false);
        // Initial read at idx 0 -> false; 4,999th ms sample at idx 4999 -> true.
        gpio.samples[4999] = true;
        let mut wdt = CountingWdt { feeds: 0 };
        let res =
            check_long_hold_gpio(&mut gpio, &mut wdt, 0, PinTriggerLevel::ActiveLow, 5, || {});
        assert_eq!(res, Ok(StrapHoldOutcome::ShortHold));
    }

    #[test]
    fn erase_factory_reset_partitions_erases_otadata_nvs_and_phy() {
        let mut table = [0xFFu8; 160];
        let mut ota = [0u8; 32];
        ota[0..2].copy_from_slice(&0x50AAu16.to_le_bytes());
        ota[2] = PART_TYPE_DATA;
        ota[3] = PART_SUBTYPE_DATA_OTA;
        ota[4..8].copy_from_slice(&0x9000u32.to_le_bytes());
        ota[8..12].copy_from_slice(&0x2000u32.to_le_bytes());
        ota[12..19].copy_from_slice(b"otadata");

        let mut nvs = [0u8; 32];
        nvs[0..2].copy_from_slice(&0x50AAu16.to_le_bytes());
        nvs[2] = PART_TYPE_DATA;
        nvs[3] = 0x02;
        nvs[4..8].copy_from_slice(&0xB000u32.to_le_bytes());
        nvs[8..12].copy_from_slice(&0x2000u32.to_le_bytes());
        nvs[12..15].copy_from_slice(b"nvs");

        let mut phy = [0u8; 32];
        phy[0..2].copy_from_slice(&0x50AAu16.to_le_bytes());
        phy[2] = PART_TYPE_DATA;
        phy[3] = 0x01;
        phy[4..8].copy_from_slice(&0xD000u32.to_le_bytes());
        phy[8..12].copy_from_slice(&0x1000u32.to_le_bytes());
        phy[12..20].copy_from_slice(b"phy_init");

        let mut app = [0u8; 32];
        app[0..2].copy_from_slice(&0x50AAu16.to_le_bytes());
        app[2] = PART_TYPE_APP;
        app[3] = PART_SUBTYPE_OTA_MIN;
        app[4..8].copy_from_slice(&0x1_0000u32.to_le_bytes());
        app[8..12].copy_from_slice(&0x1_0000u32.to_le_bytes());

        table[0..32].copy_from_slice(&ota);
        table[32..64].copy_from_slice(&nvs);
        table[64..96].copy_from_slice(&phy);
        table[96..128].copy_from_slice(&app);
        let md5 = encode_md5_entry(&table[..128]);
        table[128..160].copy_from_slice(&md5);

        let mut flash = MockFlash::<32>::with_capacity_bytes(4 * 1024 * 1024);
        flash.write_raw(0x8000, &table).expect("write table");
        flash.write_raw(0x9000, &[0x11; 4]).expect("write ota");
        flash.write_raw(0xB000, &[0x22; 4]).expect("write nvs");
        flash.write_raw(0xD000, &[0x33; 4]).expect("write phy");

        let layout = parse_partition_table(&mut flash).expect("parse table");
        let mut wdt = CountingWdt { feeds: 0 };
        let mut nvs_lbl = [0u8; 16];
        nvs_lbl[..3].copy_from_slice(b"nvs");
        let mut phy_lbl = [0u8; 16];
        phy_lbl[..8].copy_from_slice(b"phy_init");

        erase_factory_reset_partitions(
            &mut flash,
            &mut wdt,
            &layout,
            EraseOtaPolicy::EraseOtadata,
            &[nvs_lbl, phy_lbl],
        )
        .expect("erase factory reset");

        let mut buf = [0u8; 4];
        flash.read(0x9000, &mut buf).expect("read ota");
        assert_eq!(buf, [0xFF; 4]);
        flash.read(0xB000, &mut buf).expect("read nvs");
        assert_eq!(buf, [0xFF; 4]);
        flash.read(0xD000, &mut buf).expect("read phy");
        assert_eq!(buf, [0xFF; 4]);
    }

    #[test]
    fn erase_factory_reset_rejects_protected_low_offset_and_preserves_flash() {
        let mut flash = MockFlash::<32>::with_capacity_bytes(128 * 1024);
        flash.write_raw(0x1000, &[0xAA; 4]).expect("write boot");
        flash.write_raw(0x8000, &[0xBB; 4]).expect("write table");
        let mut wdt = CountingWdt { feeds: 0 };

        let mut layout = PartitionLayout::empty();
        layout.otadata = Some(PartitionSpan {
            offset: 0x8000,
            size: 0x1000,
        });
        assert_eq!(
            erase_factory_reset_partitions(
                &mut flash,
                &mut wdt,
                &layout,
                EraseOtaPolicy::EraseOtadata,
                &[],
            ),
            Err(BootError::HardwareInit)
        );

        let mut nvs_lbl = [0u8; 16];
        nvs_lbl[..3].copy_from_slice(b"nvs");
        let mut data_layout = PartitionLayout::empty();
        data_layout.data_entries[0].label = nvs_lbl;
        data_layout.data_entries[0].span = PartitionSpan {
            offset: 0x1000,
            size: 0x1000,
        };
        data_layout.data_count = 1;
        assert_eq!(
            erase_factory_reset_partitions(
                &mut flash,
                &mut wdt,
                &data_layout,
                EraseOtaPolicy::KeepOtadata,
                &[nvs_lbl],
            ),
            Err(BootError::HardwareInit)
        );

        let mut buf = [0u8; 4];
        flash.read(0x1000, &mut buf).expect("read boot");
        assert_eq!(buf, [0xAA; 4]);
        flash.read(0x8000, &mut buf).expect("read table");
        assert_eq!(buf, [0xBB; 4]);
    }

    #[test]
    fn erase_factory_reset_rejects_zero_size_overflow_and_exceeding_capacity() {
        let mut flash = MockFlash::<32>::with_capacity_bytes(64 * 1024);
        flash.write_raw(0xF000, &[0x5A; 4]).expect("write tail");
        let mut wdt = CountingWdt { feeds: 0 };

        let mut layout = PartitionLayout::empty();
        layout.otadata = Some(PartitionSpan {
            offset: 0x9000,
            size: 0,
        });
        assert_eq!(
            erase_factory_reset_partitions(
                &mut flash,
                &mut wdt,
                &layout,
                EraseOtaPolicy::EraseOtadata,
                &[],
            ),
            Err(BootError::HardwareInit)
        );

        layout.otadata = Some(PartitionSpan {
            offset: 0x9000,
            size: u32::MAX,
        });
        assert_eq!(
            erase_factory_reset_partitions(
                &mut flash,
                &mut wdt,
                &layout,
                EraseOtaPolicy::EraseOtadata,
                &[],
            ),
            Err(BootError::HardwareInit)
        );

        layout.otadata = Some(PartitionSpan {
            offset: 0xF000,
            size: 0x2000,
        });
        assert_eq!(
            erase_factory_reset_partitions(
                &mut flash,
                &mut wdt,
                &layout,
                EraseOtaPolicy::EraseOtadata,
                &[],
            ),
            Err(BootError::HardwareInit)
        );

        let mut buf = [0u8; 4];
        flash.read(0xF000, &mut buf).expect("read tail");
        assert_eq!(buf, [0x5A; 4]);

        layout.otadata = Some(PartitionSpan {
            offset: 0xF000,
            size: 0x1000,
        });
        assert_eq!(
            erase_factory_reset_partitions(
                &mut flash,
                &mut wdt,
                &layout,
                EraseOtaPolicy::EraseOtadata,
                &[],
            ),
            Ok(())
        );
        flash.read(0xF000, &mut buf).expect("read erased tail");
        assert_eq!(buf, [0xFF; 4]);
    }
}
