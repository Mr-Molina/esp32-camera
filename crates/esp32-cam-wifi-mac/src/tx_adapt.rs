//! Environment-adaptive transmit access for Best Effort station traffic.
//!
//! Four mechanisms share this state. The first two are from `libpp.a`:
//!
//! - **Exponential backoff** ([`AcBackoff`]): `lmacProcessLongRetryFail` and
//!   `lmacProcessShortRetryFail` double the contention window after each
//!   failure and restore `CWmin` after a success.
//! - **RTS/CTS protection** ([`RtsPolicy`]): `lmacTxFrame` sends an RTS before an
//!   A-MPDU that is longer than the RTS threshold. A collision then costs one
//!   short RTS, not a full burst.
//! - **Measured selection**: RTS is pure overhead on a quiet channel, so the
//!   policy compares the delivered airtime of protected and direct bursts and
//!   uses the better one. It probes the other one at a fixed interval, so a
//!   changed environment changes the selection.
//! - **Burst rate** ([`BurstRatePolicy`]): the policy compares the delivered
//!   bytes per airtime of neighbor MCS rates. A loss that is equal at all
//!   rates (collisions) keeps the high rate, and a loss that grows with the
//!   rate (weak signal) selects a lower one.

use crate::rate_ctrl::HT_MCS_RATES;
use crate::regs::EdcaParams;
use crate::regs::WifiPhyRate;

/// `dot11RTSThreshold` of `libpp.a::lmacIsLongFrame`, in bytes.
pub const RTS_THRESHOLD_BYTES: usize = 2346;

/// `TX_PMD[15:12]` completion status for a failed RTS
/// (`lmacProcessTxComplete`).
pub const TX_STATUS_RTS_ERROR: u32 = 1;
/// `TX_PMD[15:12]` completion status for a missing CTS
/// (`lmacProcessTxComplete`).
pub const TX_STATUS_CTS_TIMEOUT: u32 = 2;

/// Channel-access parameters for one hardware transmission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxAccess {
    /// EDCA parameters. `cw_min` holds the current contention window.
    pub edca: EdcaParams,
    /// Hardware sends an RTS and waits for the CTS before the frame.
    pub rts: bool,
}

/// Contention-window growth for one access category.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AcBackoff {
    stage: u8,
}

impl AcBackoff {
    /// Largest window that growth can reach.
    ///
    /// `libpp.a` grows to `CWmax` (1023) with an MSDU lifetime of 512 TU or more.
    /// STA frames here have a lifetime of 32 TU, and a window of 1023 slots can
    /// use all of it on a busy channel.
    pub const MAX_GROWN_CW: u16 = 127;
    const MAX_STAGE: u8 = 10;

    /// Creates a backoff at `CWmin`.
    #[must_use]
    pub const fn new() -> Self {
        Self { stage: 0 }
    }

    /// Doubles the contention window for the next attempt.
    pub fn on_failure(&mut self) {
        self.stage = self.stage.saturating_add(1).min(Self::MAX_STAGE);
    }

    /// Restores `CWmin`.
    pub fn on_success(&mut self) {
        self.stage = 0;
    }

    /// Returns the current contention window (`2^k - 1`) for `params`.
    #[must_use]
    pub fn cw(&self, params: &EdcaParams) -> u16 {
        let cap = params.cw_max.min(Self::MAX_GROWN_CW).max(params.cw_min);
        let grown = ((u32::from(params.cw_min) + 1) << self.stage) - 1;
        u16::try_from(grown).unwrap_or(u16::MAX).min(cap)
    }

    /// Returns `params` with `cw_min` set to the current contention window.
    #[must_use]
    pub fn apply(&self, params: EdcaParams) -> EdcaParams {
        EdcaParams {
            cw_min: self.cw(&params),
            ..params
        }
    }
}

/// Delivered and spent airtime of one arm of [`RtsPolicy`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ArmScore {
    useful_us: u32,
    spent_us: u32,
    samples: u8,
}

impl ArmScore {
    const WINDOW: u8 = 32;

    const fn new() -> Self {
        Self {
            useful_us: 0,
            spent_us: 0,
            samples: 0,
        }
    }

    fn record(&mut self, useful_us: u32, spent_us: u32) {
        self.useful_us = self.useful_us.saturating_add(useful_us);
        self.spent_us = self.spent_us.saturating_add(spent_us);
        self.samples = self.samples.saturating_add(1);
        if self.samples >= Self::WINDOW {
            // Halve the history so that recent bursts dominate the score.
            self.useful_us /= 2;
            self.spent_us /= 2;
            self.samples /= 2;
        }
    }

    /// Returns `true` if both arms have `min_samples` and the score of `self` is
    /// more than `margin` percent better, so noise does not move the selection.
    fn beats(&self, other: &Self, min_samples: u8, margin: u8) -> bool {
        self.samples >= min_samples
            && other.samples >= min_samples
            && u64::from(self.useful_us) * u64::from(other.spent_us) * 100
                > u64::from(other.useful_us) * u64::from(self.spent_us) * (100 + u64::from(margin))
    }
}

/// Selects RTS/CTS protection from the measured airtime efficiency.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RtsPolicy {
    protected: ArmScore,
    direct: ArmScore,
    turn: u8,
    prefers_direct: bool,
    probe_credit_us: u32,
}

impl RtsPolicy {
    /// Samples that each arm needs before the policy compares them.
    const LEARN_SAMPLES: u8 = 8;
    /// Bursts between two probes of the arm that is not selected.
    const PROBE_INTERVAL: u8 = 16;
    /// Samples that each arm needs before widening the probe interval.
    const WIDEN_MIN_SAMPLES: u8 = 8;
    /// Advantage in percent required to widen the probe interval to `1 / 32`.
    const WIDEN_MARGIN_PCT: u8 = 25;
    /// Widened probe interval when the selected arm beats the other by `> 25%`.
    const PROBE_INTERVAL_BACKOFF: u8 = 32;
    /// Probes use at most `1 / PROBE_AIRTIME_DIV` of the airtime, so an arm that
    /// stalls hardware for tens of milliseconds is probed much less often.
    const PROBE_AIRTIME_DIV: u32 = 15;

    /// Creates a policy without history.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            protected: ArmScore::new(),
            direct: ArmScore::new(),
            turn: 0,
            prefers_direct: false,
            probe_credit_us: 0,
        }
    }

    /// Returns `true` when protected bursts deliver at least as much per airtime.
    #[must_use]
    pub const fn prefers_rts(&self) -> bool {
        !self.prefers_direct
    }

    /// Selects protection for the next burst of `total_len` bytes.
    pub fn select(&mut self, total_len: usize) -> bool {
        self.select_for_burst(total_len, false)
    }

    /// Selects protection for a burst of `total_len` bytes, protecting short
    /// retries with RTS when the learned policy already favors RTS.
    pub fn select_for_burst(&mut self, total_len: usize, is_retry: bool) -> bool {
        if total_len <= RTS_THRESHOLD_BYTES {
            return is_retry && self.prefers_rts();
        }
        if self.protected.samples < Self::LEARN_SAMPLES || self.direct.samples < Self::LEARN_SAMPLES
        {
            return self.protected.samples <= self.direct.samples;
        }
        let prefers_rts = self.prefers_rts();
        let winner_leads = if prefers_rts {
            self.protected.beats(
                &self.direct,
                Self::WIDEN_MIN_SAMPLES,
                Self::WIDEN_MARGIN_PCT,
            )
        } else {
            self.direct.beats(
                &self.protected,
                Self::WIDEN_MIN_SAMPLES,
                Self::WIDEN_MARGIN_PCT,
            )
        };
        let probe_interval = if winner_leads {
            Self::PROBE_INTERVAL_BACKOFF
        } else {
            Self::PROBE_INTERVAL
        };
        self.turn = self.turn.saturating_add(1);
        if self.turn < probe_interval {
            return prefers_rts;
        }
        let other = if prefers_rts {
            &self.direct
        } else {
            &self.protected
        };
        let probe_cost_us = other.spent_us / u32::from(other.samples.max(1));
        if self.probe_credit_us < probe_cost_us {
            return prefers_rts;
        }
        self.turn = 0;
        self.probe_credit_us = 0;
        !prefers_rts
    }

    fn record(&mut self, rts: bool, useful_us: u32, spent_us: u32) {
        self.probe_credit_us = self
            .probe_credit_us
            .saturating_add(spent_us / Self::PROBE_AIRTIME_DIV);
        if rts {
            self.protected.record(useful_us, spent_us);
        } else {
            self.direct.record(useful_us, spent_us);
        }
        self.prefers_direct = u64::from(self.protected.useful_us) * u64::from(self.direct.spent_us)
            < u64::from(self.direct.useful_us) * u64::from(self.protected.spent_us);
    }
}

/// Selects the MCS (and `MCS7 SGI` when `ht_sgi_20` is enabled) of A-MPDU
/// bursts from the measured goodput.
///
/// [`crate::rate_ctrl::RateController`] steps down on a loss percentage, which
/// is correct for weak signal and wrong for collisions. Bursts therefore have
/// their own selection, and the controller supplies only the start rate.
///
/// Stored as a struct-of-arrays (`88 B` vs `104 B` for Wave 11 `[ArmScore; 8]`)
/// so adding `MCS7 SGI` frees PSRAM relative to the Wave 11 floor.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BurstRatePolicy {
    /// Delivered bytes per arm (`0..=7` = `MCS0..=MCS7 LGI`, `8` = `MCS7 SGI`).
    useful: [u32; 9],
    spent: [u32; 9],
    samples: [u8; 9],
    mcs: Option<u8>,
    turn: u8,
    probe_up: bool,
    ht_sgi_20: bool,
    lost_in_row: u8,
    /// Consecutive successful probes above the selected rate.
    up_wins: u8,
}

const _: () = assert!(core::mem::size_of::<BurstRatePolicy>() == 88);

impl BurstRatePolicy {
    /// Virtual arm index above `MCS7 LGI` (`7`) representing `MCS7 SGI` (`72.2 Mbps`).
    const MCS7_SGI_ARM: u8 = 8;
    /// Windows between two probes of a neighbor rate.
    const PROBE_INTERVAL: u8 = 12;
    /// Samples that both rates need before the policy compares them.
    const MIN_SAMPLES: u8 = 8;
    /// Consecutive lost bursts (retries included) that step down without a
    /// comparison. A loss of 60 % reaches this in 0.03 % of all runs.
    const LOST_STEP_DOWN: u8 = 16;
    /// Consecutive successful probes that step up without a comparison, so the
    /// old failures of the higher rate do not delay the recovery.
    const WON_STEP_UP: u8 = 5;
    /// Advantage in percent that steps up.
    const UP_MARGIN: u8 = 5;
    /// Advantage in percent that steps down. Loss that does not depend on the
    /// rate always favors the higher rate, so a step down needs clear evidence.
    const DOWN_MARGIN: u8 = 20;

    /// Creates a policy without history.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            useful: [0; 9],
            spent: [0; 9],
            samples: [0; 9],
            mcs: None,
            turn: 0,
            probe_up: false,
            ht_sgi_20: false,
            lost_in_row: 0,
            up_wins: 0,
        }
    }

    #[inline]
    fn arm(&self, idx: usize) -> ArmScore {
        ArmScore {
            useful_us: self.useful.get(idx).copied().unwrap_or(0),
            spent_us: self.spent.get(idx).copied().unwrap_or(0),
            samples: self.samples.get(idx).copied().unwrap_or(0),
        }
    }

    #[inline]
    fn record_arm(&mut self, idx: usize, useful_us: u32, spent_us: u32) {
        let mut score = self.arm(idx);
        score.record(useful_us, spent_us);
        if let Some(u) = self.useful.get_mut(idx) {
            *u = score.useful_us;
        }
        if let Some(s) = self.spent.get_mut(idx) {
            *s = score.spent_us;
        }
        if let Some(n) = self.samples.get_mut(idx) {
            *n = score.samples;
        }
    }

    #[inline]
    fn clear_arm(&mut self, idx: usize) {
        if let Some(u) = self.useful.get_mut(idx) {
            *u = 0;
        }
        if let Some(s) = self.spent.get_mut(idx) {
            *s = 0;
        }
        if let Some(n) = self.samples.get_mut(idx) {
            *n = 0;
        }
    }

    /// Enables or disables `MCS7 SGI` (`72.2 Mbps`) as the top burst goodput arm.
    pub fn set_ht_sgi_20(&mut self, enabled: bool) {
        self.ht_sgi_20 = enabled;
        if !enabled && self.mcs == Some(Self::MCS7_SGI_ARM) {
            self.switch(Some(7));
        }
    }

    /// Returns `true` when `MCS7 SGI` (`72.2 Mbps`) burst selection is enabled.
    #[must_use]
    pub const fn ht_sgi_20(&self) -> bool {
        self.ht_sgi_20
    }

    /// Returns the selected MCS (`0..=7`), or `None` before the first burst.
    #[must_use]
    pub const fn mcs(&self) -> Option<u8> {
        match self.mcs {
            Some(m) if m > 7 => Some(7),
            other => other,
        }
    }

    /// Returns the selected arm (`0..=7` for `MCS0..=MCS7 LGI`, `8` for `MCS7 SGI`),
    /// or `None` before the first burst.
    #[must_use]
    pub const fn active_arm(&self) -> Option<u8> {
        self.mcs
    }

    #[inline]
    fn arm_to_rate(arm: u8) -> Option<WifiPhyRate> {
        if arm == Self::MCS7_SGI_ARM {
            Some(WifiPhyRate::Mcs7Sgi)
        } else {
            HT_MCS_RATES.get(usize::from(arm)).copied()
        }
    }

    #[inline]
    const fn rate_to_arm(rate: WifiPhyRate) -> u8 {
        if matches!(rate, WifiPhyRate::Mcs7Sgi) {
            Self::MCS7_SGI_ARM
        } else {
            rate.hw_code() & 0x07
        }
    }

    #[inline]
    const fn effective_mask(&self, mask: u8) -> u16 {
        let base = mask as u16;
        if self.ht_sgi_20 && (mask & (1 << 7)) != 0 {
            base | (1 << Self::MCS7_SGI_ARM)
        } else {
            base
        }
    }

    /// Returns the nearest arm above (`up`) or below `arm` that `eff_mask` permits.
    fn neighbor(arm: u8, up: bool, eff_mask: u16) -> Option<u8> {
        let permitted = |m: &u8| eff_mask & (1 << m) != 0;
        if up {
            (arm + 1..=Self::MCS7_SGI_ARM).find(permitted)
        } else {
            (0..arm).rev().find(permitted)
        }
    }

    /// Returns the selected rate without a probe, or `start` if there is none.
    #[must_use]
    pub fn best(&self, start: WifiPhyRate) -> WifiPhyRate {
        let gated_start = if !self.ht_sgi_20 && matches!(start, WifiPhyRate::Mcs7Sgi) {
            WifiPhyRate::Mcs7Lgi
        } else {
            start
        };
        self.mcs
            .and_then(|m| {
                let bounded = if !self.ht_sgi_20 && m == Self::MCS7_SGI_ARM {
                    7
                } else {
                    m
                };
                Self::arm_to_rate(bounded)
            })
            .unwrap_or(gated_start)
    }

    /// Selects the rate for the first burst of a window. `mask` holds the MCS
    /// rates of the AP. A `start` rate that is not HT is returned unchanged.
    pub fn select(&mut self, start: WifiPhyRate, mask: u8) -> WifiPhyRate {
        if !start.is_ht() || mask == 0 {
            return start;
        }
        let eff_mask = self.effective_mask(mask);
        let cur = match self.mcs {
            Some(m) if eff_mask & (1 << m) != 0 => m,
            _ => {
                let raw_arm = Self::rate_to_arm(start);
                let arm = if !self.ht_sgi_20 && raw_arm == Self::MCS7_SGI_ARM {
                    7
                } else {
                    raw_arm
                };
                self.mcs = Some(arm);
                return self.best(start);
            }
        };
        self.turn = self.turn.saturating_add(1);
        if self.turn >= Self::PROBE_INTERVAL {
            self.turn = 0;
            self.probe_up = !self.probe_up;
            let probe = if self.probe_up {
                // At the top arm (MCS7 SGI when enabled, else MCS7 LGI), once
                // the lower neighbor has >= 16 samples, skip impossible upward
                // probes so steady down-probes drop from 1/12 to 1/24.
                let down = Self::neighbor(cur, false, eff_mask);
                let down_matured = down.is_some_and(|m| self.samples[usize::from(m)] >= 16);
                Self::neighbor(cur, true, eff_mask)
                    .or_else(|| (!down_matured).then_some(down).flatten())
            } else {
                Self::neighbor(cur, false, eff_mask).or_else(|| Self::neighbor(cur, true, eff_mask))
            };
            if let Some(rate) = probe.and_then(Self::arm_to_rate) {
                return rate;
            }
        }
        self.best(start)
    }

    /// Records the delivered bytes and the airtime of a burst that was on the air.
    pub fn record(&mut self, rate: WifiPhyRate, delivered: u32, spent_us: u32, mask: u8) {
        let (Some(cur), true) = (self.mcs, rate.is_ht()) else {
            return;
        };
        let eff_mask = self.effective_mask(mask);
        let used = Self::rate_to_arm(rate);
        if used == Self::MCS7_SGI_ARM && !self.ht_sgi_20 {
            return;
        }
        if used > cur {
            self.up_wins = if delivered == 0 {
                0
            } else {
                // The channel can be better now: probe again in the next window.
                self.turn = Self::PROBE_INTERVAL - 1;
                self.probe_up = false;
                self.up_wins.saturating_add(1)
            };
            if self.up_wins >= Self::WON_STEP_UP {
                self.clear_arm(usize::from(used));
                self.record_arm(usize::from(used), delivered, spent_us);
                self.switch(Some(used));
                return;
            }
        }
        self.record_arm(usize::from(used), delivered, spent_us);
        if used == cur {
            self.lost_in_row = if delivered == 0 {
                self.lost_in_row.saturating_add(1)
            } else {
                0
            };
        }
        let down = Self::neighbor(cur, false, eff_mask);
        if self.lost_in_row >= Self::LOST_STEP_DOWN && down.is_some() {
            self.switch(down);
            return;
        }
        let up = Self::neighbor(cur, true, eff_mask);
        let better = [(up, Self::UP_MARGIN), (down, Self::DOWN_MARGIN)]
            .into_iter()
            .find_map(|(mcs, margin)| {
                mcs.filter(|&m| {
                    self.arm(usize::from(m)).beats(
                        &self.arm(usize::from(cur)),
                        Self::MIN_SAMPLES,
                        margin,
                    )
                })
            });
        if better.is_some() {
            self.switch(better);
        }
    }

    fn switch(&mut self, mcs: Option<u8>) {
        self.mcs = mcs;
        self.turn = 0;
        self.lost_in_row = 0;
        self.up_wins = 0;
    }
}

/// Terminal result of one A-MPDU burst.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BurstOutcome {
    /// The BlockAck acknowledged this number of subframes (at least one).
    Acked(usize),
    /// No CTS followed the RTS, so hardware did not send the burst.
    CtsTimeout,
    /// Hardware sent the burst and received no BlockAck.
    NoBlockAck,
    /// Hardware or software stopped the burst after this number of milliseconds.
    Stalled(u32),
}

/// Counters for `/status`. They only increase, and long bursts are longer than
/// [`RTS_THRESHOLD_BYTES`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TxAdaptStats {
    /// Protected bursts with a BlockAck.
    pub rts_ok: u32,
    /// Protected bursts that stopped at the RTS (collision or busy receiver).
    pub rts_no_cts: u32,
    /// Protected bursts that got a CTS and no BlockAck (channel loss).
    pub rts_no_ba: u32,
    /// Direct long bursts with a BlockAck.
    pub direct_ok: u32,
    /// Direct long bursts without a BlockAck.
    pub direct_no_ba: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Burst {
    rate: WifiPhyRate,
    len: u32,
    airtime_us: u32,
    subframes: u8,
    rts: bool,
    long: bool,
}

/// Adaptive transmit state of the station's Best Effort traffic.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TxAdapt {
    backoff: AcBackoff,
    policy: RtsPolicy,
    rate: BurstRatePolicy,
    ht_mask: u8,
    burst: Option<Burst>,
    cts_retries: u8,
    bssid: Option<[u8; 6]>,
    stats: TxAdaptStats,
}

impl TxAdapt {
    /// RTS attempts for one window before the normal burst-retry limit applies.
    pub const MAX_CTS_RETRIES: u8 = 16;
    /// AIFS, average `CWmin` backoff, SIFS, and BlockAck.
    const ACCESS_US: u32 = 160;
    /// RTS, CTS, and two SIFS at the 6 Mbit/s response rate.
    const RTS_CTS_US: u32 = 128;

    /// Creates the state for a new association.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            backoff: AcBackoff::new(),
            policy: RtsPolicy::new(),
            rate: BurstRatePolicy::new(),
            ht_mask: 0,
            burst: None,
            cts_retries: 0,
            bssid: None,
            stats: TxAdaptStats {
                rts_ok: 0,
                rts_no_cts: 0,
                rts_no_ba: 0,
                direct_ok: 0,
                direct_no_ba: 0,
            },
        }
    }

    /// Returns the counters.
    #[must_use]
    pub const fn stats(&self) -> TxAdaptStats {
        self.stats
    }

    /// Returns `true` when the policy selects protection for long bursts.
    #[must_use]
    pub fn prefers_rts(&self) -> bool {
        self.policy.prefers_rts()
    }

    /// Returns the current contention window for `params`.
    #[must_use]
    pub fn cw(&self, params: &EdcaParams) -> u16 {
        self.backoff.cw(params)
    }

    /// Returns the access parameters for a single MPDU.
    #[must_use]
    pub fn single_access(&self, params: EdcaParams) -> TxAccess {
        TxAccess {
            edca: self.backoff.apply(params),
            rts: false,
        }
    }

    /// Records the result of a single MPDU.
    pub fn on_single(&mut self, acked: bool) {
        if acked {
            self.backoff.on_success();
        } else {
            self.backoff.on_failure();
        }
    }

    /// Starts a new BlockAck window to `bssid`. A changed BSSID discards
    /// everything learned about the previous AP, but not the counters. A scan
    /// that returns to the same AP keeps the history.
    pub fn begin_window(&mut self, bssid: Option<[u8; 6]>) {
        if self.bssid != bssid {
            *self = Self {
                bssid,
                stats: self.stats,
                ..Self::new()
            };
        }
        self.cts_retries = 0;
    }

    /// Configures HT20 Short Guard Interval (`72.2 Mbps` `MCS7 SGI`) support for
    /// burst rate adaptation.
    pub fn set_ht_sgi_20(&mut self, enabled: bool) {
        self.rate.set_ht_sgi_20(enabled);
    }

    /// Returns `true` when `MCS7 SGI` (`72.2 Mbps`) burst selection is enabled.
    #[must_use]
    pub const fn ht_sgi_20(&self) -> bool {
        self.rate.ht_sgi_20()
    }

    /// Selects the rate for the first burst of a window. `ht_mask` holds the MCS
    /// rates of the AP, and `start` is the rate of the rate controller.
    pub fn select_rate(&mut self, start: WifiPhyRate, ht_mask: u8) -> WifiPhyRate {
        self.ht_mask = ht_mask;
        self.rate.select(start, ht_mask)
    }

    /// Returns the best known burst rate for a retry, or `start` without one.
    #[must_use]
    pub fn best_rate(&self, start: WifiPhyRate) -> WifiPhyRate {
        self.rate.best(start)
    }

    /// Returns the selected burst MCS, or `None` before the first burst.
    #[must_use]
    pub const fn burst_mcs(&self) -> Option<u8> {
        self.rate.mcs()
    }

    /// Starts a burst and returns its access parameters.
    pub fn begin_burst(
        &mut self,
        params: EdcaParams,
        rate: WifiPhyRate,
        total_len: usize,
        airtime_us: u16,
        subframes: u8,
    ) -> TxAccess {
        self.begin_burst_with_retry(params, rate, total_len, airtime_us, subframes, false)
    }

    /// Starts a burst (initial or retry) and returns its access parameters.
    pub fn begin_burst_with_retry(
        &mut self,
        params: EdcaParams,
        rate: WifiPhyRate,
        total_len: usize,
        airtime_us: u16,
        subframes: u8,
        is_retry: bool,
    ) -> TxAccess {
        let rts = self.policy.select_for_burst(total_len, is_retry);
        self.burst = Some(Burst {
            rate,
            len: u32::try_from(total_len).unwrap_or(u32::MAX),
            airtime_us: u32::from(airtime_us),
            subframes: subframes.max(1),
            rts,
            long: total_len > RTS_THRESHOLD_BYTES,
        });
        TxAccess {
            edca: self.backoff.apply(params),
            rts,
        }
    }

    /// Discards a burst that hardware did not accept.
    pub fn cancel_burst(&mut self) {
        self.burst = None;
    }

    /// Returns `true` if `status` (`TX_PMD[15:12]`) means that the current burst
    /// stopped at its RTS.
    #[must_use]
    pub fn is_cts_failure(&self, status: u32) -> bool {
        self.burst.is_some_and(|b| b.rts)
            && matches!(status, TX_STATUS_RTS_ERROR | TX_STATUS_CTS_TIMEOUT)
    }

    /// Records the result of the current burst.
    pub fn finish_burst(&mut self, outcome: BurstOutcome) {
        let Some(burst) = self.burst.take() else {
            return;
        };
        let overhead_us = Self::ACCESS_US + if burst.rts { Self::RTS_CTS_US } else { 0 };
        let subframes = u32::from(burst.subframes);
        let (useful_us, spent_us, delivered_opt) = match outcome {
            BurstOutcome::Acked(acked_raw) => {
                // Receiving a BlockAck proves channel access succeeded; keep
                // CWmin so retries do not push past hardware's 32 TU lifetime.
                self.backoff.on_success();
                self.cts_retries = 0;
                let spent = overhead_us + burst.airtime_us;
                let acked = u32::try_from(acked_raw).unwrap_or(u32::MAX);
                if acked >= subframes {
                    (burst.airtime_us, spent, Some(burst.len))
                } else {
                    let useful = if burst.long {
                        burst.airtime_us * acked / subframes
                    } else {
                        0
                    };
                    let delivered = burst.len.saturating_mul(acked) / subframes;
                    (useful, spent, Some(delivered))
                }
            }
            BurstOutcome::CtsTimeout => {
                self.backoff.on_failure();
                (0, overhead_us, None)
            }
            BurstOutcome::NoBlockAck => {
                self.backoff.on_failure();
                (0, overhead_us + burst.airtime_us, Some(0))
            }
            BurstOutcome::Stalled(ms) => (0, ms.saturating_mul(1000).max(overhead_us), None),
        };
        // A burst without a CTS and a stalled burst say nothing about the rate.
        if let Some(delivered) = delivered_opt {
            self.rate
                .record(burst.rate, delivered, spent_us, self.ht_mask);
        }
        if !burst.long {
            return;
        }
        self.policy.record(burst.rts, useful_us, spent_us);
        let counter = match (outcome, burst.rts) {
            (BurstOutcome::Acked(_), true) => &mut self.stats.rts_ok,
            (BurstOutcome::Acked(_), false) => &mut self.stats.direct_ok,
            (BurstOutcome::CtsTimeout, _) => &mut self.stats.rts_no_cts,
            (_, true) => &mut self.stats.rts_no_ba,
            (_, false) => &mut self.stats.direct_no_ba,
        };
        *counter = counter.saturating_add(1);
    }

    /// Uses one RTS retry of the current window. Returns `false` when none is left.
    pub fn take_cts_retry(&mut self) -> bool {
        if self.cts_retries >= Self::MAX_CTS_RETRIES {
            return false;
        }
        self.cts_retries += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::regs::HwTxSlot;

    const BE: EdcaParams = EdcaParams::for_slot(HwTxSlot::AcBe);
    const LONG: usize = 11_264;
    const AIRTIME: u16 = 1500;
    const MCS7: WifiPhyRate = WifiPhyRate::Mcs7Lgi;

    /// Runs `bursts` against a channel and returns the count of protected bursts.
    fn run(
        adapt: &mut TxAdapt,
        bursts: u32,
        mut channel: impl FnMut(u32, bool) -> BurstOutcome,
    ) -> u32 {
        let mut protected = 0;
        for i in 0..bursts {
            let access = adapt.begin_burst(BE, MCS7, LONG, AIRTIME, 8);
            protected += u32::from(access.rts);
            adapt.finish_burst(channel(i, access.rts));
        }
        protected
    }

    /// Returns `true` for about `percent` of the indexes, without a period that
    /// can lock to the policy's alternation or probe interval.
    fn hit(i: u32, percent: u32) -> bool {
        let mut x = i.wrapping_add(1).wrapping_mul(0x9E37_79B9);
        x ^= x >> 15;
        x = x.wrapping_mul(0x85EB_CA6B);
        (x >> 16) % 100 < percent
    }

    #[test]
    fn backoff_doubles_to_the_cap_and_success_restores_cw_min() {
        let mut b = AcBackoff::new();
        let mut seen = [0u16; 6];
        for cw in &mut seen {
            *cw = b.cw(&BE);
            assert!((*cw + 1).is_power_of_two());
            b.on_failure();
        }
        assert_eq!(seen, [15, 31, 63, 127, 127, 127]);
        b.on_success();
        assert_eq!(b.apply(BE), BE);
    }

    #[test]
    fn backoff_obeys_the_window_limits_of_the_ap() {
        let mut b = AcBackoff::new();
        for _ in 0..300 {
            b.on_failure();
        }
        let vo = EdcaParams::for_slot(HwTxSlot::AcVo);
        assert_eq!(b.cw(&vo), 7);
        let wide = EdcaParams {
            cw_min: 1023,
            cw_max: 1023,
            ..BE
        };
        assert_eq!(b.cw(&wide), 1023);
        let zero = EdcaParams {
            cw_min: 0,
            cw_max: 0,
            ..BE
        };
        assert_eq!(b.cw(&zero), 0);
    }

    #[test]
    fn short_bursts_never_use_rts_and_never_train_the_policy() {
        let mut a = TxAdapt::new();
        for _ in 0..100 {
            let access = a.begin_burst(BE, MCS7, RTS_THRESHOLD_BYTES, 300, 2);
            assert!(!access.rts);
            a.finish_burst(BurstOutcome::NoBlockAck);
        }
        assert_eq!(a.stats(), TxAdaptStats::default());
        assert_eq!(a.policy, RtsPolicy::new());
    }

    #[test]
    fn collisions_select_rts() {
        // Hidden station: 60 % of all channel accesses collide at their start.
        let mut a = TxAdapt::new();
        let channel = |i: u32, rts: bool| match (hit(i, 60), rts) {
            (true, true) => BurstOutcome::CtsTimeout,
            (true, false) => BurstOutcome::NoBlockAck,
            (false, _) => BurstOutcome::Acked(8),
        };
        let _ = run(&mut a, 64, channel);
        let protected = run(&mut a, 160, channel);
        assert!(a.prefers_rts());
        assert!((145..160).contains(&protected), "{protected}");
    }

    #[test]
    fn clean_channel_selects_direct() {
        let mut a = TxAdapt::new();
        let _ = run(&mut a, 64, |_, _| BurstOutcome::Acked(8));
        let protected = run(&mut a, 160, |_, _| BurstOutcome::Acked(8));
        assert!(!a.prefers_rts());
        assert!((8..=10).contains(&protected), "{protected}");
    }

    #[test]
    fn rts_that_never_gets_a_cts_or_stalls_selects_direct() {
        for (broken, max_probes) in [
            (BurstOutcome::CtsTimeout, 10),
            (BurstOutcome::Stalled(35), 2),
        ] {
            let mut a = TxAdapt::new();
            let channel = |i: u32, rts: bool| {
                if rts {
                    broken
                } else if hit(i, 50) {
                    BurstOutcome::Acked(8)
                } else {
                    BurstOutcome::NoBlockAck
                }
            };
            let _ = run(&mut a, 64, channel);
            let probes = run(&mut a, 640, channel);
            assert!(
                (1..=4 * max_probes).contains(&probes),
                "{broken:?}: {probes} probes"
            );
        }
    }

    #[test]
    fn policy_follows_a_changed_environment() {
        let mut a = TxAdapt::new();
        let _ = run(&mut a, 200, |_, _| BurstOutcome::Acked(8));
        assert!(!a.prefers_rts());
        let hidden = |i: u32, rts: bool| match (hit(i, 70), rts) {
            (true, true) => BurstOutcome::CtsTimeout,
            (true, false) => BurstOutcome::NoBlockAck,
            (false, _) => BurstOutcome::Acked(8),
        };
        let _ = run(&mut a, 600, hidden);
        assert!(a.prefers_rts());
        let _ = run(&mut a, 1600, |_, _| BurstOutcome::Acked(8));
        assert!(!a.prefers_rts());
    }

    #[test]
    fn cts_retry_budget_is_per_window() {
        let mut a = TxAdapt::new();
        for _ in 0..TxAdapt::MAX_CTS_RETRIES {
            assert!(a.take_cts_retry());
        }
        assert!(!a.take_cts_retry());
        a.begin_window(None);
        assert!(a.take_cts_retry());
    }

    #[test]
    fn cts_failure_needs_a_protected_burst() {
        let mut a = TxAdapt::new();
        assert!(!a.is_cts_failure(TX_STATUS_CTS_TIMEOUT));
        assert!(a.begin_burst(BE, MCS7, LONG, AIRTIME, 8).rts);
        assert!(a.is_cts_failure(TX_STATUS_CTS_TIMEOUT));
        assert!(a.is_cts_failure(TX_STATUS_RTS_ERROR));
        assert!(!a.is_cts_failure(5));
        a.finish_burst(BurstOutcome::NoBlockAck);
        assert!(!a.begin_burst(BE, MCS7, LONG, AIRTIME, 8).rts);
        assert!(!a.is_cts_failure(TX_STATUS_CTS_TIMEOUT));
    }

    #[test]
    fn new_ap_discards_the_history_and_keeps_the_counters() {
        let mut a = TxAdapt::new();
        a.begin_window(Some([1; 6]));
        let _ = run(&mut a, 20, |_, _| BurstOutcome::NoBlockAck);
        let stats = a.stats();
        assert_eq!(stats.rts_no_ba + stats.direct_no_ba, 20);
        assert_eq!(a.cw(&BE), AcBackoff::MAX_GROWN_CW);
        let learned = a;
        a.begin_window(Some([1; 6]));
        assert_eq!(a, learned);
        a.begin_window(Some([2; 6]));
        assert_eq!(a.stats(), stats);
        assert_eq!(a.cw(&BE), 15);
        assert_eq!(a.policy, RtsPolicy::new());
    }

    /// Runs `windows` of bursts, where `loss(mcs)` is the loss in percent, and
    /// returns how many of them used each MCS.
    fn run_rates(
        adapt: &mut TxAdapt,
        windows: u32,
        mask: u8,
        loss: impl Fn(u8) -> u32,
    ) -> [u32; 8] {
        let mut used = [0; 8];
        for i in 0..windows {
            let rate = adapt.select_rate(MCS7, mask);
            let mcs = rate.hw_code() & 0x07;
            used[usize::from(mcs)] += 1;
            let airtime = crate::rate_ctrl::estimate_tx_duration_us(LONG, rate);
            let _ = adapt.begin_burst(BE, rate, LONG, airtime, 8);
            adapt.finish_burst(if hit(i, loss(mcs)) {
                BurstOutcome::NoBlockAck
            } else {
                BurstOutcome::Acked(8)
            });
        }
        used
    }

    #[test]
    fn loss_that_does_not_depend_on_the_rate_keeps_the_high_rate() {
        // The live camera loses 43 % at MCS7 and 47 % at MCS0.
        for loss in [0, 10, 25, 40, 45, 50, 55, 57, 60] {
            let mut a = TxAdapt::new();
            let used = run_rates(&mut a, 2000, 0xFF, |_| loss);
            assert!(used[6] + used[7] > 1800, "{loss} %: {used:?}");
            assert_eq!(used[..4], [0; 4], "{loss} %");
        }
    }

    #[test]
    fn weak_signal_selects_the_rate_with_the_best_goodput_and_recovers() {
        let mut a = TxAdapt::new();
        let weak = |mcs: u8| match mcs {
            7 | 6 => 100,
            5 => 80,
            4 => 10,
            _ => 5,
        };
        let _ = run_rates(&mut a, 300, 0xFF, weak);
        assert_eq!(a.burst_mcs(), Some(4));
        let used = run_rates(&mut a, 600, 0xFF, weak);
        assert!(used[4] > 500, "{used:?}");
        // About 40 bursts per second: the recovery takes less than 5 seconds.
        let _ = run_rates(&mut a, 200, 0xFF, |_| 5);
        assert_eq!(a.burst_mcs(), Some(7));
    }

    #[test]
    fn goodput_stays_near_the_best_fixed_rate() {
        // Loss in percent for each MCS, from a strong to a weak signal.
        let channels: [[u32; 8]; 4] = [
            [5, 5, 5, 5, 5, 5, 10, 60],
            [5, 5, 5, 5, 10, 30, 70, 95],
            [5, 5, 10, 20, 60, 95, 100, 100],
            [45, 45, 45, 45, 45, 50, 60, 75],
        ];
        for loss in channels {
            let time = |mcs: usize| {
                u64::from(crate::rate_ctrl::estimate_tx_duration_us(
                    LONG,
                    HT_MCS_RATES[mcs],
                )) + u64::from(TxAdapt::ACCESS_US)
            };
            // Goodput in delivered bursts for each 10 seconds of airtime.
            let ideal = (0..8)
                .map(|m| u64::from(100 - loss[m]) * 100_000 / time(m))
                .max()
                .unwrap_or(0);
            let mut a = TxAdapt::new();
            let used = run_rates(&mut a, 3000, 0xFF, |m| loss[usize::from(m)]);
            let (mut good, mut spent) = (0, 0);
            for m in 0..8 {
                good += u64::from(used[m]) * u64::from(100 - loss[m]);
                spent += u64::from(used[m]) * time(m);
            }
            let real = good * 100_000 / spent;
            assert!(
                real * 100 >= ideal * 85,
                "{loss:?}: {real} of {ideal}, {used:?}"
            );
        }
    }

    #[test]
    fn dead_rate_steps_down_after_sixteen_bursts() {
        let mut a = TxAdapt::new();
        let used = run_rates(&mut a, 24, 0xFF, |mcs| if mcs == 7 { 100 } else { 0 });
        assert_eq!(used[7], 16, "{used:?}");
        assert_eq!(a.burst_mcs(), Some(6));
    }

    #[test]
    fn burst_rate_obeys_the_mask_and_leaves_legacy_rates_alone() {
        let mut a = TxAdapt::new();
        let legacy = WifiPhyRate::Rate24m;
        assert_eq!(a.select_rate(legacy, 0xFF), legacy);
        assert_eq!(a.select_rate(MCS7, 0), MCS7);
        assert_eq!(a.burst_mcs(), None);
        // MCS 7, 4, and 0 only.
        let used = run_rates(&mut a, 1000, 0x91, |mcs| u32::from(mcs) * 12);
        assert_eq!(used[1] + used[2] + used[3] + used[5] + used[6], 0);
        assert_eq!(a.burst_mcs(), Some(4), "{used:?}");
    }

    #[test]
    fn missing_cts_and_stalls_do_not_train_the_rate() {
        let mut a = TxAdapt::new();
        let _ = a.select_rate(MCS7, 0xFF);
        let learned = a.rate;
        let _ = run(&mut a, 100, |i, _| match i % 2 {
            0 => BurstOutcome::CtsTimeout,
            _ => BurstOutcome::Stalled(35),
        });
        assert_eq!(a.rate, learned);
    }

    #[test]
    fn short_retry_uses_rts_when_policy_prefers_rts() {
        let mut a = TxAdapt::new();
        let channel = |i: u32, rts: bool| match (hit(i, 60), rts) {
            (true, true) => BurstOutcome::CtsTimeout,
            (true, false) => BurstOutcome::NoBlockAck,
            (false, _) => BurstOutcome::Acked(8),
        };
        let _ = run(&mut a, 64, channel);
        assert!(a.prefers_rts());
        let first = a.begin_burst_with_retry(BE, MCS7, RTS_THRESHOLD_BYTES, 300, 2, false);
        assert!(!first.rts);
        a.finish_burst(BurstOutcome::NoBlockAck);
        let retry = a.begin_burst_with_retry(BE, MCS7, RTS_THRESHOLD_BYTES, 300, 2, true);
        assert!(retry.rts);
        a.finish_burst(BurstOutcome::Acked(2));
    }

    #[test]
    fn partial_ba_resets_backoff_because_channel_access_succeeded() {
        let mut a = TxAdapt::new();
        let _ = a.begin_burst(BE, MCS7, LONG, AIRTIME, 8);
        a.finish_burst(BurstOutcome::NoBlockAck);
        assert_eq!(a.cw(&BE), 31);
        let _ = a.begin_burst(BE, MCS7, LONG, AIRTIME, 8);
        a.finish_burst(BurstOutcome::Acked(2));
        assert_eq!(a.cw(&BE), 15);
    }

    #[test]
    fn mcs7_sgi_selection_fallback_and_won_step_up_five() {
        assert_eq!(BurstRatePolicy::WON_STEP_UP, 5);

        // Disabled by default: MCS7 SGI start clamps to MCS7 LGI and never probes SGI.
        let mut p_off = BurstRatePolicy::new();
        assert!(!p_off.ht_sgi_20());
        assert_eq!(
            p_off.select(WifiPhyRate::Mcs7Sgi, 0xFF),
            WifiPhyRate::Mcs7Lgi
        );
        for _ in 0..48 {
            let r = p_off.select(WifiPhyRate::Mcs7Lgi, 0xFF);
            assert_ne!(r, WifiPhyRate::Mcs7Sgi);
            p_off.record(r, LONG as u32, AIRTIME as u32, 0xFF);
        }

        // Enabled: probes MCS7 SGI and promotes after exactly WON_STEP_UP (5) winning probes.
        let mut p_on = BurstRatePolicy::new();
        p_on.set_ht_sgi_20(true);
        assert_eq!(
            p_on.select(WifiPhyRate::Mcs7Lgi, 0xFF),
            WifiPhyRate::Mcs7Lgi
        );
        p_on.record(WifiPhyRate::Mcs7Lgi, LONG as u32, 224, 0xFF);
        // First upward probe occurs at PROBE_INTERVAL (12) turns.
        let mut probed_sgi = false;
        for _ in 0..24 {
            let r = p_on.select(WifiPhyRate::Mcs7Lgi, 0xFF);
            if r == WifiPhyRate::Mcs7Sgi {
                probed_sgi = true;
                break;
            }
            p_on.record(r, LONG as u32, 224, 0xFF);
        }
        assert!(probed_sgi, "must probe Mcs7Sgi when ht_sgi_20 is enabled");
        // Wins 1..=4 stay at MCS7 LGI; Win 5 promotes to MCS7 SGI.
        for _ in 0..4 {
            p_on.record(WifiPhyRate::Mcs7Sgi, LONG as u32, 206, 0xFF);
            assert_eq!(p_on.best(WifiPhyRate::Mcs7Lgi), WifiPhyRate::Mcs7Lgi);
            assert_eq!(
                p_on.select(WifiPhyRate::Mcs7Lgi, 0xFF),
                WifiPhyRate::Mcs7Sgi
            );
        }
        p_on.record(WifiPhyRate::Mcs7Sgi, LONG as u32, 206, 0xFF);
        assert_eq!(p_on.best(WifiPhyRate::Mcs7Lgi), WifiPhyRate::Mcs7Sgi);
        assert_eq!(p_on.mcs(), Some(7));
        assert_eq!(p_on.active_arm(), Some(8));

        // 16 consecutive losses at MCS7 SGI fall back to MCS7 LGI cleanly.
        for _ in 0..16 {
            p_on.record(WifiPhyRate::Mcs7Sgi, 0, 206, 0xFF);
        }
        assert_eq!(p_on.best(WifiPhyRate::Mcs7Lgi), WifiPhyRate::Mcs7Lgi);
        assert_eq!(p_on.mcs(), Some(7));
        assert_eq!(p_on.active_arm(), Some(7));

        // Disabling ht_sgi_20 while on MCS7 SGI immediately clamps back to MCS7 LGI.
        p_on.set_ht_sgi_20(true);
        assert_eq!(
            p_on.select(WifiPhyRate::Mcs7Sgi, 0xFF),
            WifiPhyRate::Mcs7Lgi
        );
        for _ in 0..5 {
            p_on.record(WifiPhyRate::Mcs7Sgi, LONG as u32, 206, 0xFF);
        }
        assert_eq!(p_on.best(WifiPhyRate::Mcs7Lgi), WifiPhyRate::Mcs7Sgi);
        p_on.set_ht_sgi_20(false);
        assert_eq!(p_on.best(WifiPhyRate::Mcs7Lgi), WifiPhyRate::Mcs7Lgi);
    }

    #[test]
    fn rts_policy_widens_probe_interval_to_32_when_protected_beats_direct_by_25pct() {
        let mut policy = RtsPolicy::new();
        // Train both arms >= 8 samples with protected > 25% better than direct.
        for _ in 0..10 {
            policy.record(true, 1000, 1100);
            policy.record(false, 500, 1100);
        }
        assert!(policy.prefers_rts());
        assert!(policy.protected.beats(
            &policy.direct,
            RtsPolicy::WIDEN_MIN_SAMPLES,
            RtsPolicy::WIDEN_MARGIN_PCT,
        ));

        let mut direct_probes = 0u32;
        for _ in 0..32 {
            let rts = policy.select(LONG);
            if !rts {
                direct_probes += 1;
            }
            policy.record(rts, if rts { 1000 } else { 500 }, 1100);
        }
        assert_eq!(direct_probes, 1, "expected 1/32 direct probe cadence");
    }

    #[test]
    fn rts_policy_widens_probe_interval_symmetrically_when_direct_beats_protected() {
        let mut policy = RtsPolicy::new();
        // Train both arms >= WIDEN_MIN_SAMPLES with direct > WIDEN_MARGIN_PCT better.
        for _ in 0..10 {
            policy.record(false, 1000, 1100);
            policy.record(true, 500, 1100);
        }
        assert!(!policy.prefers_rts());
        assert!(policy.direct.beats(
            &policy.protected,
            RtsPolicy::WIDEN_MIN_SAMPLES,
            RtsPolicy::WIDEN_MARGIN_PCT,
        ));

        let mut rts_probes = 0u32;
        for _ in 0..32 {
            let rts = policy.select(LONG);
            if rts {
                rts_probes += 1;
            }
            policy.record(rts, if rts { 500 } else { 1000 }, 1100);
        }
        assert_eq!(rts_probes, 1, "expected 1/32 RTS probe cadence");
    }

    #[test]
    fn tx_adapt_wires_ht_sgi_20_and_reset_clears_it_on_bssid_change() {
        let mut a = TxAdapt::new();
        a.begin_window(Some([1; 6]));
        a.set_ht_sgi_20(true);
        assert!(a.ht_sgi_20());
        a.begin_window(Some([1; 6]));
        assert!(a.ht_sgi_20());
        a.begin_window(Some([2; 6]));
        assert!(!a.ht_sgi_20());
    }
}
