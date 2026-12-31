//! IEEE 802.11 STA Modem Sleep (`PowerSaveMode::Minimum` / `Maximum`),
//! TSF-aligned TBTT wakeup scheduling, DTIM broadcast reception, `PS-Poll`
//! draining, and WMM-PS `U-APSD` trigger-frame support.

use crate::frames_80211::PowerSaveMode;
use crate::frames_80211::TimStatus;

/// Wakeup lead time before TBTT in microseconds (`2 ms`).
pub const TBTT_WAKE_MARGIN_US: u64 = 2_000;

/// Default beacon interval in Time Units (`1 TU = 1024 us`).
pub const DEFAULT_BEACON_INTERVAL_TU: u16 = 100;

/// Default active-traffic holdoff in milliseconds before entering Modem Sleep.
pub const DEFAULT_ACTIVE_TRAFFIC_HOLD_MS: u32 = 50;

/// Retry interval in milliseconds for unacknowledged `Null-Data (PM=1)` frames.
pub const SLEEP_ACK_RETRY_INTERVAL_MS: u64 = 50;

/// Maximum number of `Null-Data (PM=1)` retries before returning to `PmState::Awake`.
pub const MAX_SLEEP_ACK_RETRIES: u8 = 3;

/// Internal power-management transition state for [`ModemSleepScheduler`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PmState {
    /// Radio is awake in active CAM (`PM=0`) mode.
    Awake,
    /// `Null-Data (PM=1)` was transmitted; awaiting AP ACK before disabling RX.
    WaitingSleepAck,
    /// Radio RX is disabled (`phy_disable_rx`) until the armed TBTT wakeup alarm.
    Sleeping,
    /// Radio woke up `2 ms` before TBTT and is awaiting the AP Beacon / TIM.
    BeaconWait,
    /// Staying awake after a DTIM beacon to receive buffered multicast/broadcast frames.
    DtimBcastWait,
    /// Polling AP for buffered unicast frames using `PS-Poll` until `More Data == 0`.
    PsPollWait,
    /// Waiting for AP WMM-PS `U-APSD` service period delivery until `More Data == 0`.
    UapsdServicePeriod,
}

/// Action emitted by [`ModemSleepScheduler`] for `StaMacCore` / `WifiController` to execute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SleepAction {
    /// No power-save action required.
    None,
    /// Transmit `Null-Data` with the requested `PM` bit (`true` = sleep, `false` = wake).
    SendNullDataPm {
        /// Power Management bit (`true` for PM=1, `false` for PM=0).
        pm: bool,
    },
    /// Transmit a Control `PS-Poll` frame to retrieve one buffered unicast frame.
    SendPsPoll,
    /// Transmit a WMM QoS `Null-Data (PM=1)` trigger frame for `U-APSD` delivery.
    SendUapsdTrigger {
        /// Access Category / Traffic Identifier (`0..=7`).
        tid: u8,
    },
    /// Disable baseband RX (`phy_disable_rx`) and arm the TBTT wakeup timer.
    EnterSleep {
        /// Target TSF timestamp in microseconds (`2 ms` before the next wakeup TBTT).
        next_wake_tsf_us: u64,
    },
    /// Re-enable baseband RX (`phy_enable_rx`) on TBTT wakeup or TX activity.
    WakePhy,
}

/// Hardware-backed STA Modem Sleep scheduler (`PowerSaveMode::Minimum` / `Maximum`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModemSleepScheduler {
    mode: PowerSaveMode,
    rf_awake: bool,
    listen_interval: u16,
    dtim_period: u8,
    active_traffic_hold_ms: u32,
    beacon_interval_tu: u16,
    pm_state: PmState,
    last_activity_ms: u64,
    next_tbtt_tsf_us: u64,
    dtim_bcast_pending: bool,
    unicast_pending: bool,
    uapsd_ac_mask: u8,
    wake_with_pm0_on_burst: bool,
    pending_pm0_exit: bool,
    sleep_ack_sent_ms: u64,
    sleep_ack_retries: u8,
}

impl Default for ModemSleepScheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl ModemSleepScheduler {
    /// Creates a new [`ModemSleepScheduler`] in [`PowerSaveMode::None`] (awake).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            mode: PowerSaveMode::None,
            rf_awake: true,
            listen_interval: 1,
            dtim_period: 1,
            active_traffic_hold_ms: DEFAULT_ACTIVE_TRAFFIC_HOLD_MS,
            beacon_interval_tu: DEFAULT_BEACON_INTERVAL_TU,
            pm_state: PmState::Awake,
            last_activity_ms: 0,
            next_tbtt_tsf_us: 0,
            dtim_bcast_pending: false,
            unicast_pending: false,
            uapsd_ac_mask: 0,
            wake_with_pm0_on_burst: false,
            pending_pm0_exit: false,
            sleep_ack_sent_ms: 0,
            sleep_ack_retries: 0,
        }
    }

    /// Resets scheduler state on disconnection or interface reset while preserving mode config.
    pub fn reset_connection_state(&mut self) {
        self.rf_awake = true;
        self.dtim_period = 1;
        self.beacon_interval_tu = DEFAULT_BEACON_INTERVAL_TU;
        self.pm_state = PmState::Awake;
        self.last_activity_ms = 0;
        self.next_tbtt_tsf_us = 0;
        self.dtim_bcast_pending = false;
        self.unicast_pending = false;
        self.pending_pm0_exit = false;
        self.sleep_ack_sent_ms = 0;
        self.sleep_ack_retries = 0;
    }

    /// Sets the active [`PowerSaveMode`].
    ///
    /// When transitioning to [`PowerSaveMode::None`] while sleeping or in a PM=1
    /// state, `rf_awake` is preserved so the next [`Self::poll_tick`] (or
    /// [`Self::on_tx_wakeup`]) emits [`SleepAction::WakePhy`] and
    /// `Null-Data (PM=0)` before resuming active CAM mode.
    pub fn set_mode(&mut self, mode: PowerSaveMode) {
        let was_pm1 = self.pm_state != PmState::Awake;
        self.mode = mode;
        if mode == PowerSaveMode::None {
            self.dtim_bcast_pending = false;
            self.unicast_pending = false;
            self.sleep_ack_retries = 0;
            if was_pm1 {
                self.pending_pm0_exit = true;
            }
            if self.rf_awake && !was_pm1 {
                self.pm_state = PmState::Awake;
            }
        }
    }

    /// Returns the configured [`PowerSaveMode`].
    #[must_use]
    pub const fn mode(&self) -> PowerSaveMode {
        self.mode
    }

    /// Returns `true` when baseband RX is currently enabled.
    #[must_use]
    pub const fn is_rf_awake(&self) -> bool {
        self.rf_awake
    }

    /// Returns the current [`PmState`].
    #[must_use]
    pub const fn pm_state(&self) -> PmState {
        self.pm_state
    }

    /// Sets the STA listen interval in beacon intervals (used in `PowerSaveMode::Maximum`).
    pub fn set_listen_interval(&mut self, listen_interval: u16) {
        self.listen_interval = listen_interval.max(1);
    }

    /// Returns the configured listen interval in beacon intervals.
    #[must_use]
    pub const fn listen_interval(&self) -> u16 {
        self.listen_interval
    }

    /// Sets the active traffic holdoff in milliseconds before sleeping after TX/RX.
    pub fn set_active_traffic_hold_ms(&mut self, hold_ms: u32) {
        self.active_traffic_hold_ms = hold_ms;
    }

    /// Configures WMM-PS `U-APSD` enabled Access Categories bitmask
    /// (bit 0 = AC_VO / TID 6, bit 1 = AC_VI / TID 5, bit 2 = AC_BK / TID 1, bit 3 = AC_BE / TID 0).
    pub fn set_uapsd_ac_mask(&mut self, mask: u8) {
        self.uapsd_ac_mask = mask & 0x0F;
    }

    /// Returns the WMM-PS `U-APSD` AC bitmask.
    #[must_use]
    pub const fn uapsd_ac_mask(&self) -> u8 {
        self.uapsd_ac_mask
    }

    /// Configures whether a multi-frame unicast TIM indication wakes with `Null-Data (PM=0)`
    /// instead of looping `PS-Poll` frames.
    pub fn set_wake_with_pm0_on_burst(&mut self, enabled: bool) {
        self.wake_with_pm0_on_burst = enabled;
    }

    /// Records TX/RX activity timestamp in milliseconds.
    pub fn note_activity(&mut self, now_ms: u64) {
        self.last_activity_ms = now_ms;
    }

    /// Returns the highest-priority TID (`0..=7`) for `U-APSD` trigger frames, if enabled.
    #[must_use]
    pub const fn uapsd_trigger_tid(&self) -> Option<u8> {
        if (self.uapsd_ac_mask & 0x01) != 0 {
            Some(6) // AC_VO
        } else if (self.uapsd_ac_mask & 0x02) != 0 {
            Some(5) // AC_VI
        } else if (self.uapsd_ac_mask & 0x08) != 0 {
            Some(0) // AC_BE
        } else if (self.uapsd_ac_mask & 0x04) != 0 {
            Some(1) // AC_BK
        } else {
            None
        }
    }

    /// Computes the next wake TSF timestamp (`2 ms` before the target TBTT).
    #[must_use]
    pub fn compute_next_wake_tsf_us(&self, now_tsf_us: u64) -> u64 {
        let bi_us = u64::from(self.beacon_interval_tu.max(1)) * 1024;
        let step_beacons = match self.mode {
            PowerSaveMode::None | PowerSaveMode::Minimum => 1u64,
            PowerSaveMode::Maximum => {
                u64::from(self.listen_interval.max(u16::from(self.dtim_period.max(1))))
            }
        };
        let max_tbtt_ahead = bi_us.saturating_mul(16);
        let tbtt_valid = self.next_tbtt_tsf_us > now_tsf_us
            && self.next_tbtt_tsf_us != u64::MAX
            && self.next_tbtt_tsf_us.saturating_sub(now_tsf_us) <= max_tbtt_ahead;
        let target_tbtt = if tbtt_valid {
            let extra = step_beacons.saturating_sub(1).saturating_mul(bi_us);
            self.next_tbtt_tsf_us.saturating_add(extra)
        } else {
            now_tsf_us.saturating_add(step_beacons.saturating_mul(bi_us))
        };
        let wake = target_tbtt.saturating_sub(TBTT_WAKE_MARGIN_US);
        if wake <= now_tsf_us {
            let min_target = now_tsf_us
                .saturating_add(TBTT_WAKE_MARGIN_US)
                .saturating_add(1);
            let deficit = min_target.saturating_sub(target_tbtt);
            let extra_intervals = deficit.div_ceil(bi_us);
            let advanced_tbtt = target_tbtt.saturating_add(extra_intervals.saturating_mul(bi_us));
            advanced_tbtt
                .saturating_sub(TBTT_WAKE_MARGIN_US)
                .max(now_tsf_us)
        } else {
            wake
        }
    }

    /// Evaluates periodic tick transitions (entering sleep after holdoff, or waking on TBTT).
    pub fn poll_tick(&mut self, now_ms: u64, now_tsf_us: u64, tbtt_due: bool) -> SleepAction {
        let _ = now_tsf_us;
        if self.mode == PowerSaveMode::None {
            if !self.rf_awake {
                self.rf_awake = true;
                self.pm_state = PmState::Awake;
                return SleepAction::WakePhy;
            }
            if self.pending_pm0_exit {
                self.pending_pm0_exit = false;
                self.pm_state = PmState::Awake;
                return SleepAction::SendNullDataPm { pm: false };
            }
            return SleepAction::None;
        }

        match self.pm_state {
            PmState::Sleeping => {
                if tbtt_due {
                    self.rf_awake = true;
                    self.pm_state = PmState::BeaconWait;
                    return SleepAction::WakePhy;
                }
            }
            PmState::Awake => {
                let hold = u64::from(self.active_traffic_hold_ms);
                if now_ms.saturating_sub(self.last_activity_ms) >= hold {
                    self.pm_state = PmState::WaitingSleepAck;
                    self.sleep_ack_sent_ms = now_ms;
                    self.sleep_ack_retries = 0;
                    return SleepAction::SendNullDataPm { pm: true };
                }
            }
            PmState::WaitingSleepAck => {
                if now_ms.saturating_sub(self.sleep_ack_sent_ms) >= SLEEP_ACK_RETRY_INTERVAL_MS {
                    if self.sleep_ack_retries < MAX_SLEEP_ACK_RETRIES {
                        self.sleep_ack_retries += 1;
                        self.sleep_ack_sent_ms = now_ms;
                        return SleepAction::SendNullDataPm { pm: true };
                    }
                    self.pm_state = PmState::Awake;
                    self.sleep_ack_retries = 0;
                    self.last_activity_ms = now_ms;
                }
            }
            PmState::BeaconWait
            | PmState::DtimBcastWait
            | PmState::PsPollWait
            | PmState::UapsdServicePeriod => {}
        }
        SleepAction::None
    }

    /// Called after `Null-Data (PM=1)` is ACKed by the AP.
    pub fn on_null_data_pm1_acked(&mut self, now_tsf_us: u64) -> SleepAction {
        self.sleep_ack_retries = 0;
        if self.mode == PowerSaveMode::None {
            if !self.rf_awake {
                self.rf_awake = true;
                self.pm_state = PmState::Awake;
                return SleepAction::WakePhy;
            }
            if self.pending_pm0_exit {
                self.pending_pm0_exit = false;
                self.pm_state = PmState::Awake;
                return SleepAction::SendNullDataPm { pm: false };
            }
            self.pm_state = PmState::Awake;
            return SleepAction::None;
        }
        let next_wake_tsf_us = self.compute_next_wake_tsf_us(now_tsf_us);
        self.rf_awake = false;
        self.pm_state = PmState::Sleeping;
        SleepAction::EnterSleep { next_wake_tsf_us }
    }

    /// Called when an AP Beacon with a TIM IE is received.
    pub fn on_beacon_tim(
        &mut self,
        tim: TimStatus,
        beacon_tsf_us: u64,
        beacon_interval_tu: u16,
        now_ms: u64,
    ) -> SleepAction {
        self.dtim_period = tim.dtim_period.max(1);
        self.beacon_interval_tu = beacon_interval_tu.max(1);
        let bi_us = u64::from(self.beacon_interval_tu) * 1024;
        self.next_tbtt_tsf_us = beacon_tsf_us.checked_add(bi_us).unwrap_or(0);

        if self.mode == PowerSaveMode::None {
            return SleepAction::None;
        }

        // Only transition into sleep-drain states when already in a PM=1 wakeup/drain state.
        // If Awake (CAM PM=0), never transition into DtimBcastWait/PsPollWait/UapsdServicePeriod
        // or EnterSleep without an ACKed Null-Data(PM=1); if the AP nonetheless flags our AID
        // in TIM while Awake, issue a single PS-Poll while remaining Awake.
        if !matches!(
            self.pm_state,
            PmState::BeaconWait
                | PmState::DtimBcastWait
                | PmState::PsPollWait
                | PmState::UapsdServicePeriod
        ) {
            if self.pm_state == PmState::Awake && tim.unicast_buffered {
                self.last_activity_ms = now_ms;
                return SleepAction::SendPsPoll;
            }
            return SleepAction::None;
        }

        self.dtim_bcast_pending = tim.dtim_count == 0 && tim.bcast_buffered;
        self.unicast_pending = tim.unicast_buffered;

        if self.dtim_bcast_pending {
            self.pm_state = PmState::DtimBcastWait;
            self.last_activity_ms = now_ms;
            return SleepAction::None;
        }

        if self.unicast_pending {
            return self.request_unicast_delivery(now_ms);
        }

        let next_wake_tsf_us = self.compute_next_wake_tsf_us(beacon_tsf_us);
        self.rf_awake = false;
        self.pm_state = PmState::Sleeping;
        SleepAction::EnterSleep { next_wake_tsf_us }
    }

    fn request_unicast_delivery(&mut self, now_ms: u64) -> SleepAction {
        self.last_activity_ms = now_ms;
        if let Some(tid) = self.uapsd_trigger_tid() {
            self.pm_state = PmState::UapsdServicePeriod;
            SleepAction::SendUapsdTrigger { tid }
        } else if self.wake_with_pm0_on_burst {
            self.pm_state = PmState::Awake;
            self.rf_awake = true;
            SleepAction::SendNullDataPm { pm: false }
        } else {
            self.pm_state = PmState::PsPollWait;
            SleepAction::SendPsPoll
        }
    }

    /// Called when a Data frame is received from the associated AP.
    pub fn on_rx_data(
        &mut self,
        is_group: bool,
        more_data: bool,
        now_ms: u64,
        now_tsf_us: u64,
    ) -> SleepAction {
        self.last_activity_ms = now_ms;
        if self.mode == PowerSaveMode::None {
            return SleepAction::None;
        }

        if is_group {
            if !more_data {
                self.dtim_bcast_pending = false;
                if self.unicast_pending {
                    return self.request_unicast_delivery(now_ms);
                }
                if self.pm_state == PmState::DtimBcastWait {
                    let next_wake_tsf_us = self.compute_next_wake_tsf_us(now_tsf_us);
                    self.rf_awake = false;
                    self.pm_state = PmState::Sleeping;
                    return SleepAction::EnterSleep { next_wake_tsf_us };
                }
            }
            return SleepAction::None;
        }

        // Unicast data frame received.
        if more_data {
            if self.pm_state == PmState::PsPollWait {
                return SleepAction::SendPsPoll;
            }
            return SleepAction::None;
        }

        self.unicast_pending = false;
        if !self.dtim_bcast_pending
            && matches!(
                self.pm_state,
                PmState::PsPollWait | PmState::UapsdServicePeriod | PmState::BeaconWait
            )
        {
            let next_wake_tsf_us = self.compute_next_wake_tsf_us(now_tsf_us);
            self.rf_awake = false;
            self.pm_state = PmState::Sleeping;
            return SleepAction::EnterSleep { next_wake_tsf_us };
        }

        SleepAction::None
    }

    /// Called before transmitting an outgoing Ethernet frame so sleeping stations wake cleanly.
    pub fn on_tx_wakeup(&mut self, now_ms: u64) -> (bool, bool) {
        self.last_activity_ms = now_ms;
        self.sleep_ack_retries = 0;
        if self.mode == PowerSaveMode::None {
            let need_wake_phy = !self.rf_awake;
            let need_pm0 = self.pending_pm0_exit || self.pm_state != PmState::Awake;
            self.rf_awake = true;
            self.pm_state = PmState::Awake;
            self.pending_pm0_exit = false;
            return (need_wake_phy, need_pm0);
        }
        let need_wake_phy = !self.rf_awake;
        let need_pm0 = self.pending_pm0_exit || self.pm_state != PmState::Awake;
        self.rf_awake = true;
        self.pm_state = PmState::Awake;
        self.pending_pm0_exit = false;
        self.dtim_bcast_pending = false;
        self.unicast_pending = false;
        (need_wake_phy, need_pm0)
    }

    /// Re-latches `pending_pm0_exit` when transmitting a PM0 Null-Data wake
    /// frame fails so the next TX retries the wake notification.
    pub fn restore_pending_pm0_exit(&mut self) {
        self.pending_pm0_exit = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimum_sleep_lifecycle_and_tbtt_margin() {
        let mut sched = ModemSleepScheduler::new();
        sched.set_mode(PowerSaveMode::Minimum);
        assert_eq!(
            sched.poll_tick(100, 10_000, false),
            SleepAction::SendNullDataPm { pm: true }
        );
        assert_eq!(
            sched.on_null_data_pm1_acked(10_000),
            SleepAction::EnterSleep {
                next_wake_tsf_us: 10_000 + 102_400 - TBTT_WAKE_MARGIN_US
            }
        );
        assert!(!sched.is_rf_awake());
        assert_eq!(sched.poll_tick(150, 110_400, true), SleepAction::WakePhy);
        assert!(sched.is_rf_awake());
    }

    #[test]
    fn maximum_listen_interval_and_uapsd() {
        let mut sched = ModemSleepScheduler::new();
        sched.set_mode(PowerSaveMode::Maximum);
        sched.set_listen_interval(3);
        sched.set_uapsd_ac_mask(0x01);
        assert_eq!(
            sched.on_null_data_pm1_acked(0),
            SleepAction::EnterSleep {
                next_wake_tsf_us: 3 * 102_400 - TBTT_WAKE_MARGIN_US
            }
        );
        assert_eq!(sched.poll_tick(305, 305_200, true), SleepAction::WakePhy);
        let tim = TimStatus {
            dtim_count: 0,
            dtim_period: 3,
            bcast_buffered: false,
            unicast_buffered: true,
        };
        assert_eq!(
            sched.on_beacon_tim(tim, 307_200, 100, 307),
            SleepAction::SendUapsdTrigger { tid: 6 }
        );
        assert_eq!(
            sched.on_rx_data(false, false, 308, 308_000),
            SleepAction::EnterSleep {
                next_wake_tsf_us: 307_200 + 3 * 102_400 - TBTT_WAKE_MARGIN_US
            }
        );
    }

    #[test]
    fn set_mode_none_while_sleeping_emits_wake_phy_and_pm0() {
        let mut sched = ModemSleepScheduler::new();
        sched.set_mode(PowerSaveMode::Minimum);
        assert_eq!(
            sched.poll_tick(100, 10_000, false),
            SleepAction::SendNullDataPm { pm: true }
        );
        let _ = sched.on_null_data_pm1_acked(10_000);
        assert!(!sched.is_rf_awake());
        assert_eq!(sched.pm_state(), PmState::Sleeping);

        // Switching to PowerSaveMode::None must NOT silently clear rf_awake.
        sched.set_mode(PowerSaveMode::None);
        assert!(!sched.is_rf_awake());
        assert_eq!(sched.poll_tick(110, 12_000, false), SleepAction::WakePhy);
        assert!(sched.is_rf_awake());
        assert_eq!(
            sched.poll_tick(111, 13_000, false),
            SleepAction::SendNullDataPm { pm: false }
        );
        assert_eq!(sched.poll_tick(112, 14_000, false), SleepAction::None);

        // TX wakeup after set_mode(None) while sleeping must request both PHY wake and PM=0.
        sched.set_mode(PowerSaveMode::Minimum);
        let _ = sched.on_null_data_pm1_acked(20_000);
        sched.set_mode(PowerSaveMode::None);
        assert_eq!(sched.on_tx_wakeup(200), (true, true));
        assert_eq!(sched.on_tx_wakeup(201), (false, false));
    }

    #[test]
    fn awake_sta_ignores_beacon_tim_drain_and_compute_wake_never_in_past() {
        let mut sched = ModemSleepScheduler::new();
        sched.set_mode(PowerSaveMode::Minimum);
        assert_eq!(sched.pm_state(), PmState::Awake);

        let tim_bcast = TimStatus {
            dtim_count: 0,
            dtim_period: 1,
            bcast_buffered: true,
            unicast_buffered: false,
        };
        // While Awake, beacon TIM must NOT enter DtimBcastWait or trigger sleep without PM=1.
        assert_eq!(
            sched.on_beacon_tim(tim_bcast, 100_000, 1, 100),
            SleepAction::None
        );
        assert_eq!(sched.pm_state(), PmState::Awake);
        assert_eq!(
            sched.on_rx_data(true, false, 101, 100_500),
            SleepAction::None
        );
        assert_eq!(sched.pm_state(), PmState::Awake);

        // Even if TIM indicates unicast buffered while Awake, STA stays Awake and never sleeps
        // without Null-Data(PM=1).
        let tim_ucast = TimStatus {
            dtim_count: 0,
            dtim_period: 1,
            bcast_buffered: true,
            unicast_buffered: true,
        };
        assert_eq!(
            sched.on_beacon_tim(tim_ucast, 101_024, 1, 102),
            SleepAction::SendPsPoll
        );
        assert_eq!(sched.pm_state(), PmState::Awake);
        assert_eq!(
            sched.on_rx_data(false, false, 103, 101_500),
            SleepAction::None
        );
        assert!(sched.is_rf_awake());
        assert_eq!(sched.pm_state(), PmState::Awake);

        // With beacon_interval_tu == 1 (1024 us < 2000 us margin), wake time must still be > now.
        let wake = sched.compute_next_wake_tsf_us(101_500);
        assert!(wake > 101_500, "wake {wake} must be after now_tsf_us");

        // Beacon with TSF near u64::MAX must not saturate next_tbtt_tsf_us to u64::MAX.
        assert_eq!(
            sched.on_beacon_tim(tim_bcast, u64::MAX - 10, 100, 200),
            SleepAction::None
        );
        let wake2 = sched.compute_next_wake_tsf_us(50_000);
        assert!(wake2 > 50_000 && wake2 < 200_000);
    }

    #[test]
    fn waiting_sleep_ack_retries_and_recovers_to_awake() {
        let mut sched = ModemSleepScheduler::new();
        sched.set_mode(PowerSaveMode::Minimum);
        assert_eq!(
            sched.poll_tick(100, 0, false),
            SleepAction::SendNullDataPm { pm: true }
        );
        assert_eq!(sched.pm_state(), PmState::WaitingSleepAck);

        for i in 1..=u64::from(MAX_SLEEP_ACK_RETRIES) {
            assert_eq!(
                sched.poll_tick(100 + i * SLEEP_ACK_RETRY_INTERVAL_MS, 0, false),
                SleepAction::SendNullDataPm { pm: true }
            );
        }
        // Next timeout exhausts retries and returns to Awake.
        let end_ms = 100 + u64::from(MAX_SLEEP_ACK_RETRIES + 1) * SLEEP_ACK_RETRY_INTERVAL_MS;
        assert_eq!(sched.poll_tick(end_ms, 0, false), SleepAction::None);
        assert_eq!(sched.pm_state(), PmState::Awake);
    }

    #[test]
    fn restore_pending_pm0_exit_retries_wake_across_all_ps_modes() {
        for mode in [PowerSaveMode::None, PowerSaveMode::Minimum] {
            let mut sched = ModemSleepScheduler::new();
            sched.set_mode(mode);
            let _ = sched.on_tx_wakeup(100);
            sched.restore_pending_pm0_exit();
            let (_, first_pm0) = sched.on_tx_wakeup(110);
            assert!(
                first_pm0,
                "mode {mode:?} must emit PM0 wake after restore_pending_pm0_exit"
            );
            let (_, second_pm0) = sched.on_tx_wakeup(120);
            assert!(
                !second_pm0,
                "mode {mode:?} must clear pending_pm0_exit after retrying wake"
            );
        }
    }
}
