//! Multi-pass Wi-Fi access-point aggregation and roaming decisions.
//!
//! Pure, heap-free, host-testable logic. The firmware runs several active
//! scan passes, feeds every `(bssid, channel, rssi)` sample into an
//! [`ApTracker`], and picks the AP with the strongest *average* RSSI instead
//! of trusting a single sample. While associated, a [`WeakLinkTimer`] tracks
//! how long the link has stayed below [`ROAM_TRIGGER_RSSI_DBM`] or at a
//! collapsed TX rate ([`ROAM_TRIGGER_TX_RATE_MBPS_X2`]); [`roam_decision`] then
//! applies [`ROAM_HYSTERESIS_DB`] (or [`ROAM_DEGRADED_HYSTERESIS_DB`] for a
//! rate collapse) before switching.

#![forbid(unsafe_code)]

/// Number of active scan passes aggregated per AP selection (passes).
pub const SCAN_PASSES: u8 = 3;

/// Minimum active-scan dwell time per channel, in milliseconds.
pub const SCAN_ACTIVE_MIN_MS: u64 = 60;

/// Maximum active-scan dwell time per channel, in milliseconds.
pub const SCAN_ACTIVE_MAX_MS: u64 = 120;

/// RSSI below which the current link counts as weak, in dBm.
pub const ROAM_TRIGGER_RSSI_DBM: i8 = -72;

/// Continuous weak-link duration that triggers a roam scan, in milliseconds.
pub const ROAM_WEAK_DURATION_MS: u64 = 30_000;

/// Interval between link-quality (RSSI) checks, in milliseconds.
pub const ROAM_CHECK_INTERVAL_MS: u64 = 5_000;

/// Minimum spacing between two roam scans, in milliseconds.
pub const ROAM_MIN_SCAN_INTERVAL_MS: u64 = 120_000;

/// Upper bound of the roam scan backoff interval, in milliseconds.
///
/// Each roam scan that finds no better AP doubles the spacing to the next
/// scan, starting at [`ROAM_MIN_SCAN_INTERVAL_MS`], up to this cap
/// (15 minutes). See [`RoamBackoff`].
pub const ROAM_MAX_SCAN_INTERVAL_MS: u64 = 900_000;

/// Required RSSI advantage of a new AP over the current one, in dB.
pub const ROAM_HYSTERESIS_DB: i8 = 8;

/// Recovery hysteresis added to weak-link threshold when resetting timer,
/// in dB.
pub const ROAM_RECOVERY_HYSTERESIS_DB: i8 = 2;

/// TX rate (in 0.5 Mbps units) at or below which a link counts as degraded
/// (13.0 Mbps, covering MCS0 6.5 Mbps and MCS1 13.0 Mbps).
pub const ROAM_TRIGGER_TX_RATE_MBPS_X2: u16 = 26;

/// TX rate (in 0.5 Mbps units) required to clear a rate-degraded link state
/// (19.5 Mbps, providing symmetric recovery hysteresis).
pub const ROAM_RECOVERY_TX_RATE_MBPS_X2: u16 = 39;

/// Required RSSI advantage when roaming due to sustained TX-rate collapse,
/// in dB. Smaller than [`ROAM_HYSTERESIS_DB`] so a `-57 dBm` healthy AP beats
/// a `-64 dBm` AP stuck at `6.5 Mbps`.
pub const ROAM_DEGRADED_HYSTERESIS_DB: i8 = 4;

/// RSSI at or above which an active MJPEG stream blocks a weak-signal roam
/// scan, in dBm. A sustained TX-rate collapse overrides this guard.
///
/// A roam scan costs one short gap for each channel. A link below this value
/// costs more: at -75 dBm the stream ran at 448 kbps with gaps of 1.1 s, and
/// at 2.4 Mbps on another AP of the same network.
pub const ROAM_STREAM_GUARD_RSSI_DBM: i8 = -74;

/// Data frames that must go out between two link checks before the TX rate
/// counts as a measurement (frames).
///
/// The rate controller moves only when frames are sent, so on an idle link it
/// keeps the last value. The threshold matches the 24 frames that the rate
/// controller needs for one upward probe.
pub const ROAM_MIN_RATE_SAMPLE_FRAMES: u32 = 24;

/// RSSI penalty per missed scan pass relative to the highest hit count, in dB.
pub const MISSED_PASS_PENALTY_DB: i8 = 3;

/// Maximum number of distinct BSSIDs tracked at once (entries).
pub const MAX_AP_CANDIDATES: usize = 16;

/// Aggregated scan statistics for a single BSSID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApCandidate {
    bssid: [u8; 6],
    channel: u8,
    rssi_sum: i32,
    rssi_max: i8,
    hits: u8,
}

impl ApCandidate {
    /// Placeholder used to initialise unused tracker slots.
    const EMPTY: Self = Self {
        bssid: [0; 6],
        channel: 0,
        rssi_sum: 0,
        rssi_max: i8::MIN,
        hits: 0,
    };

    /// Creates a candidate from its first sample.
    const fn first_sample(bssid: [u8; 6], channel: u8, rssi: i8) -> Self {
        Self {
            bssid,
            channel,
            rssi_sum: rssi as i32,
            rssi_max: rssi,
            hits: 1,
        }
    }

    /// Folds one more sample into the aggregate.
    fn add_sample(&mut self, channel: u8, rssi: i8) {
        self.channel = channel;
        if rssi > self.rssi_max {
            self.rssi_max = rssi;
        }
        // When hit count saturates, halve to allow ongoing adaptation.
        if self.hits == u8::MAX {
            self.hits = 128;
            self.rssi_sum /= 2;
        }
        self.hits = self.hits.saturating_add(1);
        self.rssi_sum = self.rssi_sum.saturating_add(i32::from(rssi));
    }

    /// Ranking key: effective RSSI, then average RSSI, then hit count, then
    /// peak RSSI.
    #[must_use]
    fn rank(&self, max_hits: u8) -> (i8, i8, u8, i8) {
        (
            self.effective_rssi(max_hits),
            self.rssi_avg(),
            self.hits,
            self.rssi_max,
        )
    }

    /// Effective RSSI in dBm after applying [`MISSED_PASS_PENALTY_DB`] for
    /// each missed pass relative to `max_hits`.
    ///
    /// Returns `i8::MIN` for a candidate without samples.
    #[must_use]
    pub fn effective_rssi(&self, max_hits: u8) -> i8 {
        if self.hits == 0 {
            return i8::MIN;
        }
        let missed = i16::from(max_hits.saturating_sub(self.hits));
        let penalty = i16::from(MISSED_PASS_PENALTY_DB).saturating_mul(missed);
        let eff = i16::from(self.rssi_avg())
            .saturating_sub(penalty)
            .clamp(i16::from(i8::MIN), i16::from(i8::MAX));
        i8::try_from(eff).unwrap_or(i8::MIN)
    }

    /// BSSID (AP MAC address).
    #[must_use]
    pub const fn bssid(&self) -> [u8; 6] {
        self.bssid
    }

    /// Primary channel of the most recent sample.
    #[must_use]
    pub const fn channel(&self) -> u8 {
        self.channel
    }

    /// Mean RSSI in dBm, rounded half away from zero.
    ///
    /// Returns `i8::MIN` for a candidate without samples.
    #[must_use]
    pub fn rssi_avg(&self) -> i8 {
        let hits = i32::from(self.hits);
        if hits == 0 {
            return i8::MIN;
        }
        let bias = if self.rssi_sum < 0 { -hits } else { hits };
        let doubled = self.rssi_sum.saturating_mul(2).saturating_add(bias);
        let avg = doubled
            .checked_div(hits.saturating_mul(2))
            .unwrap_or(i32::from(i8::MIN));
        i8::try_from(avg).unwrap_or(if avg < 0 { i8::MIN } else { i8::MAX })
    }

    /// Strongest single RSSI sample, in dBm.
    #[must_use]
    pub const fn rssi_max(&self) -> i8 {
        self.rssi_max
    }

    /// Number of scan samples aggregated (saturates at `u8::MAX`).
    #[must_use]
    pub const fn hits(&self) -> u8 {
        self.hits
    }
}

/// Fixed-capacity aggregator of scan results across multiple passes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApTracker {
    entries: [ApCandidate; MAX_AP_CANDIDATES],
    len: usize,
}

impl Default for ApTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl ApTracker {
    /// Creates an empty tracker.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [ApCandidate::EMPTY; MAX_AP_CANDIDATES],
            len: 0,
        }
    }

    /// Records one scan sample.
    ///
    /// Updates the entry for `bssid` if present, otherwise inserts it. When
    /// the table is full the weakest entry is replaced only if the new
    /// candidate outranks that entry.
    pub fn record(&mut self, bssid: [u8; 6], channel: u8, rssi: i8) {
        let Some(active) = self.entries.get_mut(..self.len) else {
            return;
        };
        for entry in active.iter_mut() {
            if entry.bssid == bssid {
                entry.add_sample(channel, rssi);
                return;
            }
        }
        let fresh = ApCandidate::first_sample(bssid, channel, rssi);
        if let Some(slot) = self.entries.get_mut(self.len) {
            *slot = fresh;
            self.len = self.len.saturating_add(1);
            return;
        }
        let max_hits = self.max_hits();
        let Some(weakest_idx) = self.weakest_index() else {
            return;
        };
        let Some(weakest) = self.entries.get_mut(weakest_idx) else {
            return;
        };
        if fresh.rank(max_hits) > weakest.rank(max_hits) {
            *weakest = fresh;
        }
    }

    /// Highest hit count among all recorded candidates (`0` when empty).
    #[must_use]
    pub fn max_hits(&self) -> u8 {
        let mut max = 0_u8;
        for entry in self.candidates() {
            if entry.hits > max {
                max = entry.hits;
            }
        }
        max
    }

    /// Index of the lowest-ranked active entry.
    #[must_use]
    fn weakest_index(&self) -> Option<usize> {
        let max_hits = self.max_hits();
        let mut weakest: Option<(usize, (i8, i8, u8, i8))> = None;
        for (idx, entry) in self.candidates().iter().enumerate() {
            let rank = entry.rank(max_hits);
            let is_weaker = match weakest {
                Some((_, best_rank)) => rank < best_rank,
                None => true,
            };
            if is_weaker {
                weakest = Some((idx, rank));
            }
        }
        weakest.map(|(idx, _)| idx)
    }

    /// Strongest candidate: highest effective RSSI, ties broken by average
    /// RSSI, then by more hits, then by higher peak RSSI.
    #[must_use]
    pub fn best(&self) -> Option<ApCandidate> {
        self.best_filtered(None)
    }

    /// Strongest candidate whose BSSID matches `pinned_bssid` if set,
    /// otherwise falls back to [`Self::best`].
    #[must_use]
    pub fn best_pinned(&self, pinned_bssid: Option<[u8; 6]>) -> Option<ApCandidate> {
        if let Some(pinned) = pinned_bssid {
            self.candidates()
                .iter()
                .copied()
                .find(|c| c.bssid == pinned)
        } else {
            self.best()
        }
    }

    /// Strongest candidate whose BSSID differs from `bssid`.
    #[must_use]
    pub fn best_excluding(&self, bssid: [u8; 6]) -> Option<ApCandidate> {
        self.best_filtered(Some(bssid))
    }

    /// Shared ranking loop for [`Self::best`] and [`Self::best_excluding`].
    #[must_use]
    fn best_filtered(&self, excluded: Option<[u8; 6]>) -> Option<ApCandidate> {
        let max_hits = self.max_hits();
        let mut best: Option<ApCandidate> = None;
        for entry in self.candidates() {
            if excluded == Some(entry.bssid) {
                continue;
            }
            let is_better = match best {
                Some(current) => entry.rank(max_hits) > current.rank(max_hits),
                None => true,
            };
            if is_better {
                best = Some(*entry);
            }
        }
        best
    }

    /// All recorded candidates, in insertion order.
    #[must_use]
    pub fn candidates(&self) -> &[ApCandidate] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Number of recorded candidates.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when no candidate has been recorded.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Forgets all recorded candidates.
    pub fn clear(&mut self) {
        self.entries = [ApCandidate::EMPTY; MAX_AP_CANDIDATES];
        self.len = 0;
    }
}

/// One TX-rate reading for [`WeakLinkTimer::update_link_health`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxRateSample {
    /// Active data TX rate, in 0.5 Mbps units (`0` when unknown).
    pub mbps_x2: u16,
    /// Highest data TX rate that the AP supports, in 0.5 Mbps units.
    pub max_mbps_x2: u16,
    /// Data frames handled since boot, delivered or failed (cumulative).
    pub frames_total: u32,
}

/// Result of [`WeakLinkTimer::update_link_health`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LinkHealth {
    /// Longer of the RSSI and TX-rate weak durations, in milliseconds.
    pub weak_ms: u64,
    /// `true` when a TX-rate collapse is the longer condition or has itself
    /// lasted [`ROAM_WEAK_DURATION_MS`].
    pub rate_degraded: bool,
    /// `true` when measured traffic has held at least
    /// [`ROAM_RECOVERY_TX_RATE_MBPS_X2`] for [`ROAM_WEAK_DURATION_MS`].
    pub rate_recovered: bool,
}

/// Measures how long the link RSSI has continuously stayed below a threshold,
/// or how long TX rate has stayed collapsed below
/// [`ROAM_TRIGGER_TX_RATE_MBPS_X2`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WeakLinkTimer {
    weak_since_ms: Option<u64>,
    rate_degraded_since_ms: Option<u64>,
    rate_ok_since_ms: Option<u64>,
    last_frames_total: u32,
}

impl WeakLinkTimer {
    /// Creates a timer in the "link strong" state.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            weak_since_ms: None,
            rate_degraded_since_ms: None,
            rate_ok_since_ms: None,
            last_frames_total: 0,
        }
    }

    /// Feeds an RSSI sample taken at `now_ms` (monotonic milliseconds).
    ///
    /// Returns the continuous weak duration in milliseconds: `0` when
    /// `rssi >= threshold_dbm` (which also resets the timer) or on the first
    /// weak sample.
    pub fn update(&mut self, now_ms: u64, rssi: i8, threshold_dbm: i8) -> u64 {
        self.update_with_hysteresis(now_ms, rssi, threshold_dbm, 0)
    }

    /// Feeds an RSSI sample taken at `now_ms` (monotonic milliseconds) with
    /// recovery hysteresis.
    ///
    /// Once the link has been declared weak, it must recover to at least
    /// `threshold_dbm + hysteresis_db` dBm to reset the timer. While strong,
    /// dropping below `threshold_dbm` triggers the weak state.
    pub fn update_with_hysteresis(
        &mut self,
        now_ms: u64,
        rssi: i8,
        threshold_dbm: i8,
        hysteresis_db: i8,
    ) -> u64 {
        let recovery_threshold = threshold_dbm.saturating_add(hysteresis_db);
        let clear_threshold = if self.weak_since_ms.is_some() {
            recovery_threshold
        } else {
            threshold_dbm
        };
        if rssi >= clear_threshold {
            self.weak_since_ms = None;
            return 0;
        }
        let since = *self.weak_since_ms.get_or_insert(now_ms);
        now_ms.saturating_sub(since)
    }

    /// Evaluates both RSSI weakness and severe TX-rate collapse.
    ///
    /// The rate is a measurement only if at least
    /// [`ROAM_MIN_RATE_SAMPLE_FRAMES`] frames went out since the last call.
    /// Without that traffic both rate periods end, because the rate controller
    /// only repeats its last value.
    ///
    /// A measured rate `<=` [`ROAM_TRIGGER_TX_RATE_MBPS_X2`] starts the
    /// collapse period, and a rate `>=` [`ROAM_RECOVERY_TX_RATE_MBPS_X2`] ends
    /// it. An AP that cannot reach the recovery rate has no collapse period.
    pub fn update_link_health(
        &mut self,
        now_ms: u64,
        rssi: i8,
        rssi_threshold_dbm: i8,
        rssi_hysteresis_db: i8,
        tx: TxRateSample,
    ) -> LinkHealth {
        let rssi_weak_ms =
            self.update_with_hysteresis(now_ms, rssi, rssi_threshold_dbm, rssi_hysteresis_db);
        let frames = tx.frames_total.saturating_sub(self.last_frames_total);
        self.last_frames_total = tx.frames_total;
        let rate_measured = tx.mbps_x2 > 0 && frames >= ROAM_MIN_RATE_SAMPLE_FRAMES;

        let rate_ok_ms = if rate_measured && tx.mbps_x2 >= ROAM_RECOVERY_TX_RATE_MBPS_X2 {
            now_ms.saturating_sub(*self.rate_ok_since_ms.get_or_insert(now_ms))
        } else {
            self.rate_ok_since_ms = None;
            0
        };
        let weak_limit = if self.rate_degraded_since_ms.is_some() {
            ROAM_RECOVERY_TX_RATE_MBPS_X2 - 1
        } else {
            ROAM_TRIGGER_TX_RATE_MBPS_X2
        };
        let rate_weak = rate_measured
            && tx.max_mbps_x2 >= ROAM_RECOVERY_TX_RATE_MBPS_X2
            && tx.mbps_x2 <= weak_limit;
        let rate_weak_ms = if rate_weak {
            let since = *self.rate_degraded_since_ms.get_or_insert(now_ms);
            now_ms.saturating_sub(since)
        } else {
            self.rate_degraded_since_ms = None;
            0
        };
        let rate_degraded = rate_weak_ms > 0
            && (rate_weak_ms >= rssi_weak_ms || rate_weak_ms >= ROAM_WEAK_DURATION_MS);
        LinkHealth {
            weak_ms: rate_weak_ms.max(rssi_weak_ms),
            rate_degraded,
            rate_recovered: rate_ok_ms >= ROAM_WEAK_DURATION_MS,
        }
    }

    /// Returns the timer to the "link strong" state.
    ///
    /// The frame count stays, so that frames from before the reset do not
    /// count as new traffic.
    pub fn reset(&mut self) {
        self.weak_since_ms = None;
        self.rate_degraded_since_ms = None;
        self.rate_ok_since_ms = None;
    }
}

/// Condition that started a roam scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoamTrigger {
    /// The RSSI stayed below [`ROAM_TRIGGER_RSSI_DBM`].
    WeakSignal,
    /// The TX rate stayed collapsed ([`ROAM_TRIGGER_TX_RATE_MBPS_X2`]).
    RateCollapse,
}

impl RoamTrigger {
    /// RSSI advantage that another AP needs for this trigger, in dB.
    #[must_use]
    pub const fn hysteresis_db(self) -> i8 {
        match self {
            Self::WeakSignal => ROAM_HYSTERESIS_DB,
            Self::RateCollapse => ROAM_DEGRADED_HYSTERESIS_DB,
        }
    }
}

/// Firmware state that can hold back a roam scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoamGate {
    /// The [`RoamBackoff`] spacing since the last scan has passed.
    pub interval_elapsed: bool,
    /// An MJPEG stream client is connected.
    pub stream_active: bool,
    /// An OTA upload is in progress.
    pub ota_active: bool,
    /// Smoothed RSSI of the current AP, in dBm.
    pub rssi: i8,
}

/// Decides whether a roam scan starts now, and for which reason.
///
/// An OTA upload blocks every scan: a roam stops the main loop for seconds and
/// can end the upload.
#[must_use]
pub const fn roam_scan_trigger(health: &LinkHealth, gate: &RoamGate) -> Option<RoamTrigger> {
    if health.weak_ms < ROAM_WEAK_DURATION_MS || !gate.interval_elapsed || gate.ota_active {
        return None;
    }
    if health.rate_degraded {
        return Some(RoamTrigger::RateCollapse);
    }
    if gate.stream_active && gate.rssi >= ROAM_STREAM_GUARD_RSSI_DBM {
        return None;
    }
    Some(RoamTrigger::WeakSignal)
}

/// Builds the tracker for a roam decision from single-pass scan results.
///
/// The current AP counts once, with its smoothed `current_rssi`. A scan sample
/// of the same AP is ignored: a second hit would cost every other AP
/// [`MISSED_PASS_PENALTY_DB`].
#[must_use]
pub fn roam_tracker(
    current_bssid: [u8; 6],
    current_channel: u8,
    current_rssi: i8,
    scanned: impl IntoIterator<Item = ([u8; 6], u8, i8)>,
) -> ApTracker {
    let mut tracker = ApTracker::new();
    for (bssid, channel, rssi) in scanned {
        if bssid != current_bssid {
            tracker.record(bssid, channel, rssi);
        }
    }
    tracker.record(current_bssid, current_channel, current_rssi);
    tracker
}

/// Exponential backoff for the spacing between roam scans.
///
/// Starts at [`ROAM_MIN_SCAN_INTERVAL_MS`], doubles after every scan that
/// finds no better AP, and saturates at [`ROAM_MAX_SCAN_INTERVAL_MS`]. This
/// bounds the main-loop stall caused by scans when the best reachable AP
/// stays below [`ROAM_TRIGGER_RSSI_DBM`].
///
/// A roam for a TX-rate collapse also doubles the interval. The interval then
/// stays until the rate recovers, so that a congested band cannot move the
/// camera back and forth between two APs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoamBackoff {
    interval_ms: u64,
    awaiting_rate_recovery: bool,
}

impl RoamBackoff {
    /// Creates a backoff at the minimum interval
    /// ([`ROAM_MIN_SCAN_INTERVAL_MS`]).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            interval_ms: ROAM_MIN_SCAN_INTERVAL_MS,
            awaiting_rate_recovery: false,
        }
    }

    /// Returns the required spacing before the next roam scan, in
    /// milliseconds.
    #[must_use]
    pub const fn interval_ms(&self) -> u64 {
        self.interval_ms
    }

    /// Doubles the interval after a scan found no better AP, capped at
    /// [`ROAM_MAX_SCAN_INTERVAL_MS`].
    pub fn on_no_better_ap(&mut self) {
        self.interval_ms = self
            .interval_ms
            .saturating_mul(2)
            .min(ROAM_MAX_SCAN_INTERVAL_MS);
    }

    /// Records the result of a roam attempt that `trigger` started.
    pub fn on_roam_result(&mut self, trigger: RoamTrigger, associated: bool) {
        match (trigger, associated) {
            (RoamTrigger::RateCollapse, _) => {
                self.on_no_better_ap();
                self.awaiting_rate_recovery = true;
            }
            (RoamTrigger::WeakSignal, true) => self.on_associated(),
            (RoamTrigger::WeakSignal, false) => self.on_no_better_ap(),
        }
    }

    /// Records a fresh (re)association, which restores the minimum interval
    /// unless a rate-collapse roam still waits for the rate to recover.
    pub fn on_associated(&mut self) {
        if !self.awaiting_rate_recovery {
            self.reset();
        }
    }

    /// Feeds the newest link state. A recovered TX rate ends the wait after a
    /// rate-collapse roam and restores the minimum interval.
    pub fn on_link_health(&mut self, health: &LinkHealth) {
        if self.awaiting_rate_recovery && health.rate_recovered {
            self.reset();
        }
    }

    /// Returns the interval to [`ROAM_MIN_SCAN_INTERVAL_MS`].
    pub fn reset(&mut self) {
        self.interval_ms = ROAM_MIN_SCAN_INTERVAL_MS;
        self.awaiting_rate_recovery = false;
    }
}

impl Default for RoamBackoff {
    fn default() -> Self {
        Self::new()
    }
}

/// Fixed-point 1/16 dBm 4-sample EWMA RSSI filter with symmetric rounding.
///
/// Avoids integer truncation toward zero (`x / 4`), which sticks permanently on
/// 1 dB downward steps for negative dBm values (for example `-75 -> -76 dBm`).
/// Returns `(next_state_x16, rounded_dbm)`.
#[must_use]
pub const fn smooth_rssi_ewma_x16(prev_x16: Option<i16>, sample_dbm: i8) -> (i16, i8) {
    let clamped_sample = if sample_dbm > 0 {
        0
    } else if sample_dbm < -127 {
        -127
    } else {
        sample_dbm
    };
    let sample_x16 = (clamped_sample as i16) * 16;
    let next_x16 = match prev_x16 {
        Some(prev) => {
            let sum = (prev as i32) * 3 + (sample_x16 as i32);
            let rounded = if sum >= 0 {
                (sum + 2) / 4
            } else {
                (sum - 2) / 4
            };
            rounded as i16
        }
        None => sample_x16,
    };
    let dbm_i32 = if next_x16 >= 0 {
        (next_x16 as i32 + 8) / 16
    } else {
        (next_x16 as i32 - 8) / 16
    };
    let clamped = if dbm_i32 < -127 {
        -127
    } else if dbm_i32 > 0 {
        0
    } else {
        dbm_i32
    };
    (next_x16, clamped as i8)
}

/// Outcome of [`roam_decision`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoamDecision {
    /// Keep the current association.
    Stay,
    /// Re-associate with the contained candidate.
    Roam(ApCandidate),
}

/// Decides whether to roam away from `current_bssid`.
///
/// Roams only if the best *other* BSSID has an effective RSSI of at least
/// `current_rssi + hysteresis_db` dBm. The sum is computed in `i16` with
/// saturating arithmetic, so the boundary stays exact at the `i8` edges
/// (e.g. `127 + 8` is never clamped back to `127`).
#[must_use]
pub fn roam_decision(
    current_bssid: [u8; 6],
    current_rssi: i8,
    tracker: &ApTracker,
    hysteresis_db: i8,
) -> RoamDecision {
    let required = i16::from(current_rssi).saturating_add(i16::from(hysteresis_db));
    let max_hits = tracker.max_hits();
    match tracker.best_excluding(current_bssid) {
        Some(candidate) if i16::from(candidate.effective_rssi(max_hits)) >= required => {
            RoamDecision::Roam(candidate)
        }
        _ => RoamDecision::Stay,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AP_A: [u8; 6] = [0xAA, 0, 0, 0, 0, 1];
    const AP_B: [u8; 6] = [0xBB, 0, 0, 0, 0, 2];
    const AP_C: [u8; 6] = [0xCC, 0, 0, 0, 0, 3];

    /// TX sample of a busy HT link (100 frames per check interval).
    fn busy(now_ms: u64, mbps_x2: u16) -> TxRateSample {
        let checks = u32::try_from(now_ms / ROAM_CHECK_INTERVAL_MS).expect("test time fits");
        TxRateSample {
            mbps_x2,
            max_mbps_x2: 130,
            frames_total: (checks + 1) * 100,
        }
    }

    fn feed(timer: &mut WeakLinkTimer, now_ms: u64, rssi: i8, tx: TxRateSample) -> LinkHealth {
        timer.update_link_health(
            now_ms,
            rssi,
            ROAM_TRIGGER_RSSI_DBM,
            ROAM_RECOVERY_HYSTERESIS_DB,
            tx,
        )
    }

    /// `(weak_ms, rate_degraded)` of a busy HT link.
    fn link_pair(timer: &mut WeakLinkTimer, now_ms: u64, rssi: i8, rate: u16) -> (u64, bool) {
        let health = feed(timer, now_ms, rssi, busy(now_ms, rate));
        (health.weak_ms, health.rate_degraded)
    }

    fn bssid_n(n: u8) -> [u8; 6] {
        [0x10, 0, 0, 0, 0, n]
    }

    #[test]
    fn tunables_match_spec() {
        assert_eq!(SCAN_PASSES, 3);
        assert_eq!(SCAN_ACTIVE_MIN_MS, 60);
        assert_eq!(SCAN_ACTIVE_MAX_MS, 120);
        assert_eq!(ROAM_TRIGGER_RSSI_DBM, -72);
        assert_eq!(ROAM_WEAK_DURATION_MS, 30_000);
        assert_eq!(ROAM_CHECK_INTERVAL_MS, 5_000);
        assert_eq!(ROAM_MIN_SCAN_INTERVAL_MS, 120_000);
        assert_eq!(ROAM_HYSTERESIS_DB, 8);
        assert_eq!(ROAM_RECOVERY_HYSTERESIS_DB, 2);
        assert_eq!(ROAM_TRIGGER_TX_RATE_MBPS_X2, 26);
        assert_eq!(ROAM_RECOVERY_TX_RATE_MBPS_X2, 39);
        assert_eq!(ROAM_DEGRADED_HYSTERESIS_DB, 4);
        assert_eq!(MAX_AP_CANDIDATES, 16);
    }

    #[test]
    fn degraded_rate_roam_simulation_p2() {
        // Scenario 1: Stuck on Living Room (-64 dBm, 6.5 Mbps) while Basement is -57 dBm (+7 dB).
        let mut timer = WeakLinkTimer::new();
        let mut backoff = RoamBackoff::new();
        let mut last_scan: Option<u64> = None;
        let mut scans = 0u32;
        let mut roamed = false;
        let mut tracker = ApTracker::new();
        tracker.record(AP_A, 11, -64);
        tracker.record(AP_B, 1, -57);
        for tick in 0..100u64 {
            let now = tick * ROAM_CHECK_INTERVAL_MS;
            let (weak_ms, rate_deg) = link_pair(&mut timer, now, -64, 13);
            let allowed = last_scan.is_none_or(|t| now.saturating_sub(t) >= backoff.interval_ms());
            if weak_ms >= ROAM_WEAK_DURATION_MS && allowed {
                scans += 1;
                last_scan = Some(now);
                let hyst = if rate_deg {
                    ROAM_DEGRADED_HYSTERESIS_DB
                } else {
                    ROAM_HYSTERESIS_DB
                };
                if let RoamDecision::Roam(target) = roam_decision(AP_A, -64, &tracker, hyst) {
                    assert_eq!(target.bssid(), AP_B);
                    assert_eq!(target.channel(), 1);
                    roamed = true;
                    backoff.reset();
                    timer.reset();
                    break;
                }
                backoff.on_no_better_ap();
                timer.reset();
            }
        }
        assert!(roamed, "must escape AP stuck at 6.5 Mbps");
        assert_eq!(scans, 1);

        // Scenario 2: 20 s transient 6.5 Mbps burst followed by recovery to 39 Mbps -> no roam.
        let mut t2 = WeakLinkTimer::new();
        for tick in 0..120u64 {
            let now = tick * ROAM_CHECK_INTERVAL_MS;
            let rate = if (10..15).contains(&tick) {
                13
            } else if tick == 15 {
                39 // 19.5 Mbps recovery threshold clears timer
            } else if (16..20).contains(&tick) {
                32 // mid-band after recovery stays healthy
            } else {
                130
            };
            let (weak_ms, _) = link_pair(&mut t2, now, -57, rate);
            assert!(weak_ms < ROAM_WEAK_DURATION_MS);
        }

        // Scenario 3: Oscillation in hysteresis band [26..38] does not prematurely clear.
        let mut t3 = WeakLinkTimer::new();
        let (w0, d0) = link_pair(&mut t3, 0, -60, 26);
        assert_eq!((w0, d0), (0, false));
        for step in 1..=6u64 {
            let rate = if step % 2 == 0 { 26 } else { 38 };
            let (w, d) = link_pair(&mut t3, step * ROAM_CHECK_INTERVAL_MS, -60, rate);
            assert_eq!(w, step * ROAM_CHECK_INTERVAL_MS);
            assert!(d);
        }
        // Recovery at 39 resets cleanly.
        assert_eq!(link_pair(&mut t3, 35_000, -60, 39), (0, false));

        // Scenario 4: No better AP -> backoff caps at 900 s (no roam storm over 1 hour / 720 ticks).
        let mut t4 = WeakLinkTimer::new();
        let mut b4 = RoamBackoff::new();
        let mut last4: Option<u64> = None;
        let mut scans4 = 0u32;
        let mut single = ApTracker::new();
        single.record(AP_A, 11, -64);
        single.record(AP_B, 1, -61); // only +3 dB < +4 dB -> Stay (anti-ping-pong)
        for tick in 0..720u64 {
            let now = tick * ROAM_CHECK_INTERVAL_MS;
            let (weak_ms, rate_deg) = link_pair(&mut t4, now, -64, 13);
            let allowed = last4.is_none_or(|t| now.saturating_sub(t) >= b4.interval_ms());
            if weak_ms >= ROAM_WEAK_DURATION_MS && allowed {
                scans4 += 1;
                last4 = Some(now);
                let hyst = if rate_deg {
                    ROAM_DEGRADED_HYSTERESIS_DB
                } else {
                    ROAM_HYSTERESIS_DB
                };
                assert_eq!(roam_decision(AP_A, -64, &single, hyst), RoamDecision::Stay);
                b4.on_no_better_ap();
                t4.reset();
            }
        }
        assert_eq!(b4.interval_ms(), ROAM_MAX_SCAN_INTERVAL_MS);
        assert!(
            scans4 <= 6,
            "expected <= 6 backed-off scans/hr, got {scans4}"
        );

        // Scenario 5: Healthy Basement (-57 dBm, 65 Mbps) and uninitialized rate=0 -> zero scans.
        let mut t5 = WeakLinkTimer::new();
        for tick in 0..500u64 {
            let rate = if tick % 25 == 0 { 0 } else { 130 };
            assert_eq!(
                link_pair(&mut t5, tick * ROAM_CHECK_INTERVAL_MS, -57, rate),
                (0, false)
            );
        }
    }

    #[test]
    fn sustained_rate_collapse_is_reported_when_rssi_went_weak_first() {
        // RSSI turns weak at t=0 and the TX rate collapses at t=20 s. The older
        // RSSI timer must not hide a rate collapse that is itself sustained,
        // otherwise an active stream blocks the roam (`main.rs`) forever.
        let mut timer = WeakLinkTimer::new();
        let mut feed = |now_ms: u64, rate: u16| link_pair(&mut timer, now_ms, -74, rate);
        assert_eq!(feed(0, 130), (0, false));
        assert_eq!(feed(20_000, 13), (20_000, false));
        // RSSI alone qualifies; the rate collapse is still only 25 s old.
        assert_eq!(feed(45_000, 13), (45_000, false));
        // Both conditions are now sustained for ROAM_WEAK_DURATION_MS.
        assert_eq!(feed(50_000, 13), (50_000, true));
        assert_eq!(feed(3_600_000, 13), (3_600_000, true));
        // Rate recovery drops back to the RSSI-only trigger.
        assert_eq!(feed(3_605_000, 39), (3_605_000, false));
    }

    #[test]
    fn current_ap_counts_once_so_the_roam_margin_is_exact() {
        // The scan also hears the current AP. A second hit for that AP would
        // cost every other AP one missed-pass penalty (3 dB).
        for hyst in [ROAM_DEGRADED_HYSTERESIS_DB, ROAM_HYSTERESIS_DB] {
            for (advantage, roams) in [(hyst, true), (hyst - 1, false)] {
                let scanned = [(AP_A, 11, -66), (AP_B, 1, -64 + advantage)];
                let tracker = roam_tracker(AP_A, 11, -64, scanned);
                assert_eq!(tracker.len(), 2);
                assert_eq!(tracker.max_hits(), 1);
                assert_eq!(
                    matches!(
                        roam_decision(AP_A, -64, &tracker, hyst),
                        RoamDecision::Roam(target) if target.bssid() == AP_B
                    ),
                    roams,
                    "hyst={hyst} advantage={advantage}"
                );
            }
        }
    }

    #[test]
    fn stale_rate_on_an_idle_link_is_not_a_collapse() {
        let mut timer = WeakLinkTimer::new();
        // A stream ends while the rate is low, then one ARP goes out per check.
        for tick in 0..720_u32 {
            let now = u64::from(tick) * ROAM_CHECK_INTERVAL_MS;
            let health = feed(
                &mut timer,
                now,
                -60,
                TxRateSample {
                    mbps_x2: 13,
                    max_mbps_x2: 130,
                    frames_total: 5_000 + tick,
                },
            );
            assert!(!health.rate_degraded, "tick {tick}");
            assert_eq!(health.weak_ms, 0, "tick {tick}");
        }
    }

    #[test]
    fn rate_needs_a_minimum_frame_count_and_survives_a_timer_reset() {
        let sample = |frames_total| TxRateSample {
            mbps_x2: 13,
            max_mbps_x2: 130,
            frames_total,
        };
        let mut timer = WeakLinkTimer::new();
        feed(&mut timer, 0, -60, sample(1_000));
        // Exactly the minimum counts as a measurement.
        let health = feed(&mut timer, 5_000, -60, sample(1_024));
        assert_eq!((health.weak_ms, health.rate_degraded), (5_000, true));
        // One frame fewer does not, and it ends the collapse period.
        let health = feed(&mut timer, 10_000, -60, sample(1_047));
        assert_eq!((health.weak_ms, health.rate_degraded), (0, false));
        // `reset` keeps the frame count, so old frames are not new traffic.
        timer.reset();
        feed(&mut timer, 15_000, -60, sample(1_050));
        let health = feed(&mut timer, 20_000, -60, sample(1_080));
        assert_eq!(health.weak_ms, 0);
        // A counter that starts again at zero must not wrap.
        let health = feed(&mut timer, 25_000, -60, sample(0));
        assert_eq!(health.weak_ms, 0);
    }

    #[test]
    fn slow_only_ap_is_never_rate_degraded() {
        // 11 Mbps (22) is the best an 802.11b AP can do, so it is no collapse.
        let mut timer = WeakLinkTimer::new();
        for tick in 0..100_u64 {
            let now = tick * ROAM_CHECK_INTERVAL_MS;
            let tx = TxRateSample {
                max_mbps_x2: 22,
                ..busy(now, 22)
            };
            let health = feed(&mut timer, now, -60, tx);
            assert_eq!(health, LinkHealth::default(), "tick {tick}");
        }
        // The RSSI trigger still works on such an AP.
        for (now, weak_ms) in [(500_000, 0), (530_000, 30_000)] {
            let tx = TxRateSample {
                max_mbps_x2: 22,
                ..busy(now, 22)
            };
            let health = feed(&mut timer, now, -80, tx);
            assert_eq!((health.weak_ms, health.rate_degraded), (weak_ms, false));
        }
    }

    #[test]
    fn ota_upload_blocks_every_roam_scan() {
        let gate = RoamGate {
            interval_elapsed: true,
            stream_active: false,
            ota_active: false,
            rssi: -80,
        };
        for rate_degraded in [false, true] {
            let health = LinkHealth {
                weak_ms: ROAM_WEAK_DURATION_MS,
                rate_degraded,
                rate_recovered: false,
            };
            assert!(roam_scan_trigger(&health, &gate).is_some());
            let ota = RoamGate {
                ota_active: true,
                ..gate
            };
            assert_eq!(roam_scan_trigger(&health, &ota), None);
        }
    }

    #[test]
    fn roam_scan_trigger_obeys_duration_interval_and_stream_guard() {
        let weak = LinkHealth {
            weak_ms: ROAM_WEAK_DURATION_MS,
            rate_degraded: false,
            rate_recovered: false,
        };
        let slow = LinkHealth {
            rate_degraded: true,
            ..weak
        };
        let gate = RoamGate {
            interval_elapsed: true,
            stream_active: true,
            ota_active: false,
            rssi: ROAM_STREAM_GUARD_RSSI_DBM,
        };
        assert_eq!(roam_scan_trigger(&weak, &gate), None);
        assert_eq!(
            roam_scan_trigger(&slow, &gate),
            Some(RoamTrigger::RateCollapse)
        );
        // Silicon: at -75 dBm the stream ran at 448 kbps, and at 2.4 Mbps on
        // another AP. A connected viewer must not hold the camera there.
        let weaker = RoamGate { rssi: -75, ..gate };
        assert_eq!(
            roam_scan_trigger(&weak, &weaker),
            Some(RoamTrigger::WeakSignal)
        );
        let early = RoamGate {
            interval_elapsed: false,
            ..weaker
        };
        assert_eq!(roam_scan_trigger(&slow, &early), None);
        let short = LinkHealth {
            weak_ms: ROAM_WEAK_DURATION_MS - 1,
            ..slow
        };
        assert_eq!(roam_scan_trigger(&short, &weaker), None);
        assert_eq!(RoamTrigger::WeakSignal.hysteresis_db(), 8);
        assert_eq!(RoamTrigger::RateCollapse.hysteresis_db(), 4);
    }

    #[test]
    fn rate_roams_on_a_congested_band_back_off() {
        // Both APs are strong, but the rate collapses on each of them. With a
        // stream client connected, each roam interrupts the video.
        let mut timer = WeakLinkTimer::new();
        let mut backoff = RoamBackoff::new();
        let mut last_scan: Option<u64> = None;
        let mut roams = 0_u32;
        for tick in 0..720_u64 {
            let now = tick * ROAM_CHECK_INTERVAL_MS;
            let health = feed(&mut timer, now, -60, busy(now, 13));
            backoff.on_link_health(&health);
            let gate = RoamGate {
                interval_elapsed: last_scan.is_none_or(|t| now - t >= backoff.interval_ms()),
                stream_active: true,
                ota_active: false,
                rssi: -60,
            };
            if let Some(trigger) = roam_scan_trigger(&health, &gate) {
                last_scan = Some(now);
                roams += 1;
                // Every second roam fails; the reconnect path then associates.
                backoff.on_roam_result(trigger, roams % 2 == 1);
                backoff.on_associated();
                timer.reset();
            }
        }
        assert_eq!(backoff.interval_ms(), ROAM_MAX_SCAN_INTERVAL_MS);
        assert!(roams <= 6, "expected <= 6 roams per hour, got {roams}");
    }

    #[test]
    fn rate_recovery_after_a_roam_restores_the_backoff() {
        let mut timer = WeakLinkTimer::new();
        let mut backoff = RoamBackoff::new();
        backoff.on_roam_result(RoamTrigger::RateCollapse, true);
        assert_eq!(backoff.interval_ms(), 240_000);

        // The fresh link starts fast; 25 s of that is no proof of recovery.
        for tick in 0..6_u64 {
            let now = tick * ROAM_CHECK_INTERVAL_MS;
            backoff.on_link_health(&feed(&mut timer, now, -60, busy(now, 78)));
        }
        assert_eq!(backoff.interval_ms(), 240_000);
        backoff.on_link_health(&feed(&mut timer, 30_000, -60, busy(30_000, 78)));
        assert_eq!(backoff.interval_ms(), ROAM_MIN_SCAN_INTERVAL_MS);

        // An idle link with a good last rate proves nothing.
        backoff.on_roam_result(RoamTrigger::RateCollapse, true);
        let idle = busy(30_000, 78);
        for tick in 7..100_u64 {
            let now = tick * ROAM_CHECK_INTERVAL_MS;
            backoff.on_link_health(&feed(&mut timer, now, -60, idle));
        }
        assert_eq!(backoff.interval_ms(), 240_000);
    }

    #[test]
    fn weak_signal_roam_keeps_the_short_backoff() {
        let mut backoff = RoamBackoff::new();
        backoff.on_no_better_ap();
        backoff.on_roam_result(RoamTrigger::WeakSignal, true);
        assert_eq!(backoff.interval_ms(), ROAM_MIN_SCAN_INTERVAL_MS);
        backoff.on_roam_result(RoamTrigger::WeakSignal, false);
        assert_eq!(backoff.interval_ms(), 240_000);
        backoff.on_associated();
        assert_eq!(backoff.interval_ms(), ROAM_MIN_SCAN_INTERVAL_MS);
    }

    #[test]
    fn empty_tracker_has_no_best() {
        let tracker = ApTracker::new();
        assert!(tracker.is_empty());
        assert_eq!(tracker.best(), None);
        assert_eq!(tracker.best_excluding(AP_A), None);
        assert!(tracker.candidates().is_empty());
    }

    #[test]
    fn three_pass_aggregation_missed_pass_still_wins() {
        let mut tracker = ApTracker::new();
        // Pass 1
        tracker.record(AP_A, 1, -70);
        tracker.record(AP_B, 6, -60);
        // Pass 2: B missed, A has a lucky spike above B's average.
        tracker.record(AP_A, 1, -58);
        // Pass 3
        tracker.record(AP_A, 1, -72);
        tracker.record(AP_B, 6, -62);

        let a = tracker.candidates()[0];
        assert_eq!(a.hits(), 3);
        assert_eq!(a.rssi_avg(), -67);
        assert_eq!(a.rssi_max(), -58);

        let best = tracker.best().expect("tracker has entries");
        assert_eq!(best.bssid(), AP_B);
        assert_eq!(best.channel(), 6);
        assert_eq!(best.hits(), 2);
        assert_eq!(best.rssi_avg(), -61);
        assert_eq!(tracker.len(), 2);
    }

    #[test]
    fn flaky_single_hit_loses_to_consistent_three_hit_candidate() {
        let mut tracker = ApTracker::new();
        // Flaky candidate: 1/3 hit at -63 dBm (avg = -63, eff = -69)
        tracker.record(AP_A, 1, -63);
        // Consistent candidate: 3/3 hits at -62, -66, -67 dBm (avg = -65, eff = -65)
        tracker.record(AP_B, 6, -62);
        tracker.record(AP_B, 6, -66);
        tracker.record(AP_B, 6, -67);

        assert_eq!(tracker.max_hits(), 3);
        let flaky = tracker.candidates()[0];
        let consistent = tracker.candidates()[1];
        assert_eq!(flaky.hits(), 1);
        assert_eq!(flaky.rssi_avg(), -63);
        assert_eq!(flaky.effective_rssi(tracker.max_hits()), -69);
        assert_eq!(consistent.hits(), 3);
        assert_eq!(consistent.rssi_avg(), -65);
        assert_eq!(consistent.effective_rssi(tracker.max_hits()), -65);

        let best = tracker.best().expect("tracker has entries");
        assert_eq!(best.bssid(), AP_B);
    }

    #[test]
    fn rssi_avg_rounds_half_away_from_zero() {
        let mut tracker = ApTracker::new();
        tracker.record(AP_A, 1, -60);
        tracker.record(AP_A, 1, -61);
        assert_eq!(tracker.candidates()[0].rssi_avg(), -61);

        tracker.record(AP_B, 1, -60);
        tracker.record(AP_B, 1, -60);
        tracker.record(AP_B, 1, -61);
        // -181 / 3 = -60.33 -> -60
        assert_eq!(tracker.candidates()[1].rssi_avg(), -60);
    }

    #[test]
    fn channel_tracks_latest_sample() {
        let mut tracker = ApTracker::new();
        tracker.record(AP_A, 1, -60);
        tracker.record(AP_A, 11, -60);
        assert_eq!(tracker.candidates()[0].channel(), 11);
    }

    #[test]
    fn tie_break_prefers_more_hits() {
        let mut tracker = ApTracker::new();
        tracker.record(AP_A, 1, -60);
        tracker.record(AP_B, 6, -60);
        tracker.record(AP_B, 6, -60);
        assert_eq!(tracker.best().map(|c| c.bssid()), Some(AP_B));
    }

    #[test]
    fn tie_break_then_prefers_higher_max() {
        let mut tracker = ApTracker::new();
        tracker.record(AP_A, 1, -60);
        tracker.record(AP_A, 1, -60);
        tracker.record(AP_B, 6, -55);
        tracker.record(AP_B, 6, -65);
        assert_eq!(tracker.best().map(|c| c.bssid()), Some(AP_B));
    }

    #[test]
    fn full_table_replaces_weakest_only_when_stronger() {
        let mut tracker = ApTracker::new();
        for i in 0..16_u8 {
            tracker.record(bssid_n(i), 1, -50 - i as i8);
        }
        assert_eq!(tracker.len(), MAX_AP_CANDIDATES);

        // Weaker than the weakest (-65): ignored.
        tracker.record(AP_A, 3, -66);
        assert_eq!(tracker.len(), MAX_AP_CANDIDATES);
        assert!(tracker.candidates().iter().all(|c| c.bssid() != AP_A));

        // Equal to the weakest: ignored.
        tracker.record(AP_A, 3, -65);
        assert!(tracker.candidates().iter().all(|c| c.bssid() != AP_A));

        // Stronger than the weakest: replaces bssid_n(15).
        tracker.record(AP_A, 3, -60);
        assert_eq!(tracker.len(), MAX_AP_CANDIDATES);
        assert!(tracker.candidates().iter().any(|c| c.bssid() == AP_A));
        assert!(tracker
            .candidates()
            .iter()
            .all(|c| c.bssid() != bssid_n(15)));

        // Existing BSSIDs still update in place when full.
        tracker.record(bssid_n(0), 1, -50);
        let first = tracker.candidates()[0];
        assert_eq!(first.bssid(), bssid_n(0));
        assert_eq!(first.hits(), 2);
    }

    #[test]
    fn best_excluding_skips_current_bssid() {
        let mut tracker = ApTracker::new();
        tracker.record(AP_A, 1, -40);
        tracker.record(AP_B, 6, -70);
        tracker.record(AP_C, 11, -60);
        assert_eq!(tracker.best().map(|c| c.bssid()), Some(AP_A));
        assert_eq!(tracker.best_excluding(AP_A).map(|c| c.bssid()), Some(AP_C));
        assert_eq!(tracker.best_excluding(AP_B).map(|c| c.bssid()), Some(AP_A));

        let mut single = ApTracker::new();
        single.record(AP_A, 1, -40);
        assert_eq!(single.best_excluding(AP_A), None);
    }

    #[test]
    fn clear_empties_tracker() {
        let mut tracker = ApTracker::new();
        tracker.record(AP_A, 1, -40);
        tracker.clear();
        assert!(tracker.is_empty());
        assert_eq!(tracker.best(), None);
        assert_eq!(tracker, ApTracker::default());
    }

    #[test]
    fn weak_timer_accumulates_and_resets() {
        let mut timer = WeakLinkTimer::new();
        assert_eq!(timer.update(0, -77, ROAM_TRIGGER_RSSI_DBM), 0);
        assert_eq!(timer.update(10_000, -77, ROAM_TRIGGER_RSSI_DBM), 10_000);
        assert_eq!(timer.update(30_000, -85, ROAM_TRIGGER_RSSI_DBM), 30_000);
        // Exactly at threshold counts as strong and resets.
        assert_eq!(timer.update(31_000, -72, ROAM_TRIGGER_RSSI_DBM), 0);
        assert_eq!(timer.update(32_000, -77, ROAM_TRIGGER_RSSI_DBM), 0);
        assert_eq!(timer.update(39_000, -77, ROAM_TRIGGER_RSSI_DBM), 7_000);
        timer.reset();
        assert_eq!(timer.update(40_000, -77, ROAM_TRIGGER_RSSI_DBM), 0);
        assert_eq!(timer.update(45_000, -77, ROAM_TRIGGER_RSSI_DBM), 5_000);
    }

    #[test]
    fn weak_timer_clock_going_backwards_saturates() {
        let mut timer = WeakLinkTimer::new();
        assert_eq!(timer.update(5_000, -90, -72), 0);
        assert_eq!(timer.update(1_000, -90, -72), 0);
    }

    #[test]
    fn hysteresis_boundary_exact_plus_8_roams_plus_7_stays() {
        let mut roam = ApTracker::new();
        roam.record(AP_A, 1, -70);
        roam.record(AP_B, 6, -62);
        assert_eq!(
            roam_decision(AP_A, -70, &roam, ROAM_HYSTERESIS_DB),
            RoamDecision::Roam(roam.candidates()[1])
        );

        let mut stay = ApTracker::new();
        stay.record(AP_A, 1, -70);
        stay.record(AP_B, 6, -63);
        assert_eq!(
            roam_decision(AP_A, -70, &stay, ROAM_HYSTERESIS_DB),
            RoamDecision::Stay
        );
    }

    #[test]
    fn roam_never_targets_current_bssid() {
        let mut tracker = ApTracker::new();
        tracker.record(AP_A, 1, -30);
        assert_eq!(
            roam_decision(AP_A, -90, &tracker, ROAM_HYSTERESIS_DB),
            RoamDecision::Stay
        );
        assert_eq!(
            roam_decision(AP_A, -90, &ApTracker::new(), ROAM_HYSTERESIS_DB),
            RoamDecision::Stay
        );
    }

    #[test]
    fn i8_saturation_edges() {
        let mut tracker = ApTracker::new();
        tracker.record(AP_A, 1, i8::MIN);
        tracker.record(AP_A, 1, i8::MIN);
        tracker.record(AP_B, 1, i8::MAX);
        tracker.record(AP_B, 1, i8::MAX);
        assert_eq!(tracker.candidates()[0].rssi_avg(), i8::MIN);
        assert_eq!(tracker.candidates()[1].rssi_avg(), i8::MAX);

        // 127 + 8 must not clamp to 127: an equal-strength AP never wins.
        assert_eq!(
            roam_decision(AP_A, i8::MAX, &tracker, 8),
            RoamDecision::Stay
        );
        // Extreme hysteresis on top of the max stays.
        assert_eq!(
            roam_decision(AP_A, i8::MAX, &tracker, i8::MAX),
            RoamDecision::Stay
        );
        // From the floor, +8 -> -120 boundary.
        let mut floor = ApTracker::new();
        floor.record(AP_A, 1, i8::MIN);
        floor.record(AP_B, 1, -120);
        assert!(matches!(
            roam_decision(AP_A, i8::MIN, &floor, 8),
            RoamDecision::Roam(_)
        ));
        let mut below = ApTracker::new();
        below.record(AP_B, 1, -121);
        assert_eq!(roam_decision(AP_A, i8::MIN, &below, 8), RoamDecision::Stay);
        // Most negative hysteresis from the floor roams to anything.
        assert!(matches!(
            roam_decision(AP_A, i8::MIN, &floor, i8::MIN),
            RoamDecision::Roam(_)
        ));
    }

    #[test]
    fn mixed_sign_average_and_hit_saturation() {
        let mut tracker = ApTracker::new();
        for _ in 0..300 {
            tracker.record(AP_A, 1, -60);
        }
        let a = tracker.candidates()[0];
        assert_eq!(a.hits(), 173);
        assert_eq!(a.rssi_avg(), -60);

        tracker.record(AP_B, 1, 3);
        tracker.record(AP_B, 1, 2);
        // 2.5 -> 3
        assert_eq!(tracker.candidates()[1].rssi_avg(), 3);
    }

    #[test]
    fn test_weak_timer_with_hysteresis() {
        let mut timer = WeakLinkTimer::new();
        // -77 is below -72 -> weak starts
        assert_eq!(
            timer.update_with_hysteresis(
                0,
                -77,
                ROAM_TRIGGER_RSSI_DBM,
                ROAM_RECOVERY_HYSTERESIS_DB
            ),
            0
        );
        assert_eq!(
            timer.update_with_hysteresis(
                10_000,
                -77,
                ROAM_TRIGGER_RSSI_DBM,
                ROAM_RECOVERY_HYSTERESIS_DB
            ),
            10_000
        );
        // -71 is above threshold (-72) but below recovery threshold
        // (-72 + 2 = -70) -> remains weak
        assert_eq!(
            timer.update_with_hysteresis(
                20_000,
                -71,
                ROAM_TRIGGER_RSSI_DBM,
                ROAM_RECOVERY_HYSTERESIS_DB
            ),
            20_000
        );
        // -70 reaches recovery threshold -> resets
        assert_eq!(
            timer.update_with_hysteresis(
                30_000,
                -70,
                ROAM_TRIGGER_RSSI_DBM,
                ROAM_RECOVERY_HYSTERESIS_DB
            ),
            0
        );
    }

    #[test]
    fn test_best_pinned() {
        let mut tracker = ApTracker::new();
        tracker.record(AP_A, 1, -40);
        tracker.record(AP_B, 6, -70);
        // Pin to AP_B returns AP_B even though AP_A has better RSSI
        assert_eq!(
            tracker.best_pinned(Some(AP_B)).map(|c| c.bssid()),
            Some(AP_B)
        );
        // Pin to non-existent AP_C returns None
        assert_eq!(tracker.best_pinned(Some(AP_C)), None);
        // Pin None falls back to best (AP_A)
        assert_eq!(tracker.best_pinned(None).map(|c| c.bssid()), Some(AP_A));
    }

    #[test]
    fn roam_backoff_doubles_to_cap_and_resets() {
        assert_eq!(ROAM_MAX_SCAN_INTERVAL_MS, 900_000);
        let mut backoff = RoamBackoff::new();
        assert_eq!(backoff, RoamBackoff::default());
        assert_eq!(backoff.interval_ms(), 120_000);
        backoff.on_no_better_ap();
        assert_eq!(backoff.interval_ms(), 240_000);
        backoff.on_no_better_ap();
        assert_eq!(backoff.interval_ms(), 480_000);
        backoff.on_no_better_ap();
        assert_eq!(backoff.interval_ms(), 900_000);
        for _ in 0..100 {
            backoff.on_no_better_ap();
        }
        assert_eq!(backoff.interval_ms(), ROAM_MAX_SCAN_INTERVAL_MS);
        backoff.reset();
        assert_eq!(backoff.interval_ms(), ROAM_MIN_SCAN_INTERVAL_MS);
    }
}
