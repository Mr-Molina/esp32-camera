//! Pure `#![no_std]` Wi-Fi link supervision, ARP announcement cadence, DHCP
//! wait watchdog, and fallback capture scheduling state machines.
//!
//! Extracted from `main.rs` so Core 0 link-supervision timers and watchdogs
//! are deterministic, bounded, and host-testable without hardware dependencies.

#![forbid(unsafe_code)]

/// Home-channel gap between incremental single-channel roam scans (`50 ms`).
pub const ROAM_HOME_GAP_MS: u64 = 50;

/// Interval between hardware MAC statistics counter refreshes (`100 ms`).
pub const MAC_HW_STATS_INTERVAL_MS: u64 = 100;

/// Highest 2.4 GHz channel scanned during incremental roaming (`1..=11`).
pub const ROAM_MAX_CHANNEL: u8 = 11;

/// Per-channel dwell duration for incremental roam scans (`35 ms`).
pub const ROAM_SINGLE_CH_DWELL_MS: u64 = 35;

/// Disconnect watchdog reboot threshold (`90 s`).
pub const WIFI_DISCONNECT_WATCHDOG_MS: u64 = 90_000;

/// Minimum interval between Wi-Fi reconnect attempts (`5 s`).
pub const WIFI_RECONNECT_INTERVAL_MS: u64 = 5_000;

/// DHCP wait diagnostic print cadence (`5 s`).
pub const DHCP_WAIT_DIAG_INTERVAL_MS: u64 = 5_000;

/// DHCP wait watchdog reboot threshold (`90 s`).
pub const DHCP_WAIT_WATCHDOG_MS: u64 = 90_000;

/// Initial fast gratuitous ARP window after association (`3 s`).
pub const ARP_FAST_WINDOW_MS: u64 = 3_000;

/// Fast gratuitous ARP cadence right after association (`500 ms`).
pub const ARP_FAST_INTERVAL_MS: u64 = 500;

/// Steady-state gratuitous ARP cadence (`5 s`).
pub const ARP_STEADY_INTERVAL_MS: u64 = 5_000;

/// Minimum interval for `phy_run_tx_pwctrl_bg()` when TX is idle (`15 s`).
pub const PWCTRL_MIN_INTERVAL_MS: u64 = 15_000;

/// Hard maximum interval for `phy_run_tx_pwctrl_bg()` under TX load (`20 s`).
pub const PWCTRL_MAX_INTERVAL_MS: u64 = 20_000;

/// Rate-limit window for periodic `[AMPDU]` and `Heartbeat` logs (`30 s`).
pub const PERIODIC_LOG_INTERVAL_MS: u64 = 30_000;

/// Error returned when a Wi-Fi/ARP scheduling precondition is invalid.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WifiArpError {
    /// Configured timer threshold is zero or inverted.
    InvalidInterval,
}

#[inline]
fn ensure(condition: bool, err: WifiArpError) -> Result<(), WifiArpError> {
    if condition {
        Ok(())
    } else {
        Err(err)
    }
}

/// Decision for the Wi-Fi disconnected supervision branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WifiDisconnectAction {
    /// Keep waiting; neither reconnect cadence nor watchdog threshold elapsed.
    Wait,
    /// Issue a fresh `net_device.connect(...)` call while `StaState::Idle`.
    AttemptReconnect,
    /// Link remained down for `>= 90 s` outside OTA/reboot; quiesce and reset.
    WatchdogReboot,
}

/// Decision for the connected-without-DHCP-lease supervision branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DhcpWaitAction {
    /// Keep waiting for DHCP reply.
    Wait,
    /// Emit periodic `[DHCP-WAIT]` diagnostic snapshot.
    LogDiagnostics,
    /// No DHCP lease acquired within `90 s` outside OTA/reboot; reset.
    WatchdogReboot,
}

/// Single-core fallback capture scheduler (used only when Core 1 is inactive).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SingleCoreCaptureSchedule {
    pub now_ms: u64,
    pub last_capture_ms: u64,
    pub post_snapshot_refresh_at_ms: Option<u64>,
    pub any_fresh_snap_wait: bool,
    pub p80_actively_sending: bool,
    pub p81_stream_active: bool,
}

impl SingleCoreCaptureSchedule {
    /// Returns `true` when fallback Core 0 I2S0 capture should run on this
    /// tick.
    #[inline]
    #[must_use]
    pub fn is_capture_due(self) -> bool {
        if self.p81_stream_active || self.p80_actively_sending {
            return false;
        }
        let since_last_ms = self.now_ms.saturating_sub(self.last_capture_ms);
        let post_snap_due = self
            .post_snapshot_refresh_at_ms
            .is_some_and(|deadline| self.now_ms >= deadline)
            && since_last_ms >= 15;
        let fresh_snap_due = self.any_fresh_snap_wait && since_last_ms >= 15;
        let idle_refresh_due = since_last_ms >= 2_000;
        post_snap_due || fresh_snap_due || idle_refresh_due
    }
}

/// Computes whether a gratuitous ARP announcement is due.
///
/// # Errors
///
/// Returns [`WifiArpError::InvalidInterval`] if fast/steady intervals are zero
/// or inverted.
pub fn is_arp_announce_due(
    now_ms: u64,
    connect_ms: u64,
    last_arp_ms: u64,
    fast_interval_ms: u64,
    steady_interval_ms: u64,
) -> Result<bool, WifiArpError> {
    ensure(fast_interval_ms > 0, WifiArpError::InvalidInterval)?;
    ensure(
        steady_interval_ms >= fast_interval_ms,
        WifiArpError::InvalidInterval,
    )?;
    let interval_ms = if now_ms.saturating_sub(connect_ms) < ARP_FAST_WINDOW_MS {
        fast_interval_ms
    } else {
        steady_interval_ms
    };
    Ok(now_ms.saturating_sub(last_arp_ms) >= interval_ms)
}

/// Evaluates whether background PHY TX power control calibration is due.
///
/// # Errors
///
/// Returns [`WifiArpError::InvalidInterval`] if `min_ms == 0` or
/// `max_ms < min_ms`.
pub fn is_pwctrl_due(
    now_ms: u64,
    last_pwctrl_ms: u64,
    tx_in_flight: bool,
    min_ms: u64,
    max_ms: u64,
) -> Result<bool, WifiArpError> {
    ensure(min_ms > 0, WifiArpError::InvalidInterval)?;
    ensure(max_ms >= min_ms, WifiArpError::InvalidInterval)?;
    let elapsed = now_ms.saturating_sub(last_pwctrl_ms);
    Ok(elapsed >= min_ms && (!tx_in_flight || elapsed >= max_ms))
}

/// Inputs for evaluating Wi-Fi disconnect reconnect and watchdog actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WifiDisconnectCheck {
    pub now_ms: u64,
    pub last_connected_ms: u64,
    pub last_reconnect_ms: u64,
    pub ota_active: bool,
    pub reboot_scheduled: bool,
    pub sta_idle: bool,
    pub reconnect_interval_ms: u64,
    pub watchdog_ms: u64,
}

/// Inputs for evaluating DHCP wait diagnostic and watchdog actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DhcpWaitCheck {
    pub now_ms: u64,
    pub last_ip_acquired_ms: u64,
    pub last_diag_ms: u64,
    pub ota_active: bool,
    pub reboot_scheduled: bool,
    pub diag_interval_ms: u64,
    pub watchdog_ms: u64,
}

/// Evaluates reconnect and 90-second disconnect watchdog rules.
///
/// # Errors
///
/// Returns [`WifiArpError::InvalidInterval`] if `reconnect_interval_ms == 0`
/// or `watchdog_ms < reconnect_interval_ms`.
pub fn evaluate_wifi_disconnect(
    check: WifiDisconnectCheck,
) -> Result<WifiDisconnectAction, WifiArpError> {
    ensure(
        check.reconnect_interval_ms > 0,
        WifiArpError::InvalidInterval,
    )?;
    ensure(
        check.watchdog_ms >= check.reconnect_interval_ms,
        WifiArpError::InvalidInterval,
    )?;
    if check.now_ms.saturating_sub(check.last_connected_ms) >= check.watchdog_ms
        && !check.ota_active
        && !check.reboot_scheduled
    {
        return Ok(WifiDisconnectAction::WatchdogReboot);
    }
    if check.now_ms.saturating_sub(check.last_reconnect_ms) >= check.reconnect_interval_ms
        && check.sta_idle
    {
        return Ok(WifiDisconnectAction::AttemptReconnect);
    }
    Ok(WifiDisconnectAction::Wait)
}

/// Evaluates DHCP wait diagnostics and 90-second lease acquisition watchdog.
///
/// # Errors
///
/// Returns [`WifiArpError::InvalidInterval`] if `diag_interval_ms == 0` or
/// `watchdog_ms < diag_interval_ms`.
pub fn evaluate_dhcp_wait(check: DhcpWaitCheck) -> Result<DhcpWaitAction, WifiArpError> {
    ensure(check.diag_interval_ms > 0, WifiArpError::InvalidInterval)?;
    ensure(
        check.watchdog_ms >= check.diag_interval_ms,
        WifiArpError::InvalidInterval,
    )?;
    if check.now_ms.saturating_sub(check.last_ip_acquired_ms) >= check.watchdog_ms
        && !check.ota_active
        && !check.reboot_scheduled
    {
        return Ok(DhcpWaitAction::WatchdogReboot);
    }
    if check.now_ms.saturating_sub(check.last_diag_ms) >= check.diag_interval_ms {
        return Ok(DhcpWaitAction::LogDiagnostics);
    }
    Ok(DhcpWaitAction::Wait)
}

/// Evaluates rate-limited periodic logging gates (`[AMPDU]` and `Heartbeat`).
///
/// # Errors
///
/// Returns [`WifiArpError::InvalidInterval`] if `interval_ms == 0`.
pub fn is_periodic_log_due(
    force_first: bool,
    now_ms: u64,
    last_log_ms: u64,
    interval_ms: u64,
) -> Result<bool, WifiArpError> {
    ensure(interval_ms > 0, WifiArpError::InvalidInterval)?;
    let elapsed = now_ms.saturating_sub(last_log_ms);
    ensure(
        elapsed <= now_ms || last_log_ms == 0,
        WifiArpError::InvalidInterval,
    )?;
    Ok(force_first || elapsed >= interval_ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arp_announce_uses_fast_then_steady_interval() {
        assert_eq!(
            is_arp_announce_due(
                1_500,
                1_000,
                1_000,
                ARP_FAST_INTERVAL_MS,
                ARP_STEADY_INTERVAL_MS
            ),
            Ok(true)
        );
        assert_eq!(
            is_arp_announce_due(
                1_499,
                1_000,
                1_000,
                ARP_FAST_INTERVAL_MS,
                ARP_STEADY_INTERVAL_MS
            ),
            Ok(false)
        );
        assert_eq!(
            is_arp_announce_due(
                5_000,
                1_000,
                4_000,
                ARP_FAST_INTERVAL_MS,
                ARP_STEADY_INTERVAL_MS
            ),
            Ok(false)
        );
        assert_eq!(
            is_arp_announce_due(
                9_000,
                1_000,
                4_000,
                ARP_FAST_INTERVAL_MS,
                ARP_STEADY_INTERVAL_MS
            ),
            Ok(true)
        );
        assert_eq!(
            is_arp_announce_due(1_000, 1_000, 0, 5_000, 500),
            Err(WifiArpError::InvalidInterval)
        );
    }

    #[test]
    fn pwctrl_defers_while_tx_in_flight_until_hard_cap() {
        assert_eq!(
            is_pwctrl_due(
                16_000,
                1_000,
                false,
                PWCTRL_MIN_INTERVAL_MS,
                PWCTRL_MAX_INTERVAL_MS
            ),
            Ok(true)
        );
        assert_eq!(
            is_pwctrl_due(
                16_000,
                1_000,
                true,
                PWCTRL_MIN_INTERVAL_MS,
                PWCTRL_MAX_INTERVAL_MS
            ),
            Ok(false)
        );
        assert_eq!(
            is_pwctrl_due(
                21_000,
                1_000,
                true,
                PWCTRL_MIN_INTERVAL_MS,
                PWCTRL_MAX_INTERVAL_MS
            ),
            Ok(true)
        );
    }

    #[test]
    fn disconnect_and_dhcp_watchdogs_respect_ota_and_reboot_guards() {
        let base_disc = WifiDisconnectCheck {
            now_ms: 91_000,
            last_connected_ms: 1_000,
            last_reconnect_ms: 80_000,
            ota_active: false,
            reboot_scheduled: false,
            sta_idle: true,
            reconnect_interval_ms: WIFI_RECONNECT_INTERVAL_MS,
            watchdog_ms: WIFI_DISCONNECT_WATCHDOG_MS,
        };
        assert_eq!(
            evaluate_wifi_disconnect(base_disc),
            Ok(WifiDisconnectAction::WatchdogReboot)
        );
        assert_eq!(
            evaluate_wifi_disconnect(WifiDisconnectCheck {
                ota_active: true,
                ..base_disc
            }),
            Ok(WifiDisconnectAction::AttemptReconnect)
        );
        let base_dhcp = DhcpWaitCheck {
            now_ms: 91_000,
            last_ip_acquired_ms: 1_000,
            last_diag_ms: 85_000,
            ota_active: false,
            reboot_scheduled: false,
            diag_interval_ms: DHCP_WAIT_DIAG_INTERVAL_MS,
            watchdog_ms: DHCP_WAIT_WATCHDOG_MS,
        };
        assert_eq!(
            evaluate_dhcp_wait(base_dhcp),
            Ok(DhcpWaitAction::WatchdogReboot)
        );
        assert_eq!(
            evaluate_dhcp_wait(DhcpWaitCheck {
                now_ms: 6_000,
                last_diag_ms: 1_000,
                ..base_dhcp
            }),
            Ok(DhcpWaitAction::LogDiagnostics)
        );
    }
}
