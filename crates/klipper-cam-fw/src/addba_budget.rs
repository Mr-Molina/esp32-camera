//! Attempt budget for TX BlockAck (A-MPDU) negotiation with the current AP.
//!
//! Pure, heap-free, host-testable logic. The main loop asks the AP for a TX
//! BlockAck session with an ADDBA Request. Without the session, the stream runs
//! at about 60 % of its rate, so a lost answer gets a quick retry. The spacing
//! then doubles, but the requests never end unless the AP refuses. A roam scan
//! stops the BlockAck session on each channel, so those losses must not use up
//! the budget.

#![forbid(unsafe_code)]

/// Spacing between the first two ADDBA Requests, in milliseconds.
pub const ADDBA_RETRY_MIN_MS: u64 = 500;

/// Largest spacing between two ADDBA Requests, in milliseconds. A session that
/// lives this long restores the short spacing.
pub const ADDBA_RETRY_MAX_MS: u64 = 60_000;

/// Short retry spacing when an ADDBA Request could not be queued
/// (`sent == false`) due to transient TX backpressure, in milliseconds.
pub const ADDBA_UNSENT_RETRY_MS: u64 = 50;

/// Maximum consecutive fast unsent retries before falling back to
/// [`ADDBA_RETRY_MIN_MS`] so non-HT APs do not poll at 20 Hz.
const MAX_FAST_UNSENT_RETRIES: u8 = 3;

/// Tracks ADDBA Requests and refusals for one association.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddbaBudget {
    attempts: u8,
    refused: bool,
    unsent_streak: u8,
    last_try_ms: u64,
}

impl Default for AddbaBudget {
    fn default() -> Self {
        Self::new()
    }
}

impl AddbaBudget {
    /// Creates a full budget.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            attempts: 0,
            refused: false,
            unsent_streak: 0,
            last_try_ms: 0,
        }
    }

    /// Feeds the newest ADDBA Response status of the current association.
    ///
    /// A nonzero status after an attempt is a refusal, and stops further
    /// attempts until [`Self::reset`].
    pub fn observe_status(&mut self, status: Option<u16>) {
        if self.attempts > 0 && matches!(status, Some(st) if st != 0) {
            self.refused = true;
        }
    }

    /// Returns `true` when an ADDBA Request may go out now.
    ///
    /// During a roam scan the next channel change would end the negotiation,
    /// so no request goes out.
    #[must_use]
    pub const fn may_negotiate(&self, now_ms: u64, ba_active: bool, scan_active: bool) -> bool {
        !ba_active
            && !scan_active
            && !self.refused
            && now_ms.saturating_sub(self.last_try_ms) >= self.retry_ms()
    }

    /// Spacing after the last request: 500 ms, then doubled for each request,
    /// or [`ADDBA_UNSENT_RETRY_MS`] for transient unsent tries.
    const fn retry_ms(&self) -> u64 {
        if self.unsent_streak > 0 {
            if self.unsent_streak <= MAX_FAST_UNSENT_RETRIES {
                return ADDBA_UNSENT_RETRY_MS;
            }
            return ADDBA_RETRY_MIN_MS;
        }
        // 500 ms << 7 is above the cap already.
        let doublings = match self.attempts {
            0 => 0,
            n if n > 8 => 7,
            n => n - 1,
        };
        let ms = ADDBA_RETRY_MIN_MS << doublings;
        if ms > ADDBA_RETRY_MAX_MS {
            ADDBA_RETRY_MAX_MS
        } else {
            ms
        }
    }

    /// Feeds the session state. A session that has lived for
    /// [`ADDBA_RETRY_MAX_MS`] restores the short spacing for its next loss.
    pub fn observe_session(&mut self, now_ms: u64, ba_active: bool) {
        if ba_active && now_ms.saturating_sub(self.last_try_ms) >= ADDBA_RETRY_MAX_MS {
            self.attempts = 0;
        }
    }

    /// Records a try at `now_ms`. Only a request that went out (`sent`) makes
    /// the spacing longer; transient unsent tries use
    /// [`ADDBA_UNSENT_RETRY_MS`].
    pub fn record_try(&mut self, now_ms: u64, sent: bool) {
        self.last_try_ms = now_ms;
        if sent {
            self.unsent_streak = 0;
            self.attempts = self.attempts.saturating_add(1);
        } else {
            self.unsent_streak = self.unsent_streak.saturating_add(1);
        }
    }

    /// Records the end of a roam scan on the same AP.
    ///
    /// The scan stopped the BlockAck session, so the attempts start again. A
    /// refusal by this AP stays.
    pub fn on_scan_end(&mut self) {
        self.attempts = 0;
    }

    /// Restores the full budget for a new association.
    pub fn reset(&mut self) {
        *self = Self::new();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Times of the requests in the first `end_ms` when each answer is lost.
    fn lost_answer_tries(end_ms: u64) -> alloc::vec::Vec<u64> {
        let mut budget = AddbaBudget::new();
        let mut tries = alloc::vec::Vec::new();
        for now in (ADDBA_RETRY_MIN_MS..end_ms).step_by(100) {
            if budget.may_negotiate(now, false, false) {
                budget.record_try(now, true);
                tries.push(now);
            }
        }
        tries
    }

    #[test]
    fn a_lost_answer_costs_half_a_second() {
        // Silicon: 2 of 6 starts lost the first exchange and streamed without
        // bursts (1.6 instead of 2.5 Mbps) for 5 s.
        let tries = lost_answer_tries(10_000);
        assert_eq!(tries[1] - tries[0], ADDBA_RETRY_MIN_MS);
        assert!(tries[3] - tries[0] <= 3_500, "{tries:?}");
    }

    #[test]
    fn lost_answers_never_end_the_requests() {
        let tries = lost_answer_tries(3_600_000);
        let last = tries[tries.len() - 1];
        assert!(3_600_000 - last <= ADDBA_RETRY_MAX_MS, "last try at {last}");
        assert!(tries.len() <= 70, "{} requests in one hour", tries.len());
    }

    #[test]
    fn a_refusal_stops_until_a_new_association() {
        let mut budget = AddbaBudget::new();
        // A status without an attempt belongs to an older association.
        budget.observe_status(Some(37));
        assert!(budget.may_negotiate(5_000, false, false));
        assert!(!budget.may_negotiate(5_000, true, false));
        // A request that did not go out does not make a status valid.
        budget.record_try(5_000, false);
        budget.observe_status(Some(37));
        assert!(budget.may_negotiate(10_000, false, false));
        budget.record_try(10_000, true);
        budget.observe_status(Some(0));
        budget.observe_status(None);
        assert!(budget.may_negotiate(20_000, false, false));
        budget.observe_status(Some(37));
        assert!(!budget.may_negotiate(3_600_000, false, false));
        budget.reset();
        assert!(budget.may_negotiate(3_600_000, false, false));
    }

    #[test]
    fn a_stable_session_restores_the_fast_retry() {
        let mut budget = AddbaBudget::new();
        let mut now = 0;
        for _ in 0..12 {
            now += ADDBA_RETRY_MAX_MS;
            budget.record_try(now, true);
        }
        // An AP that ends the session at once keeps the long spacing.
        budget.observe_session(now + 1_000, true);
        assert!(!budget.may_negotiate(now + 2_000, false, false));
        // After a stable session, one DELBA costs only a short time.
        now += ADDBA_RETRY_MAX_MS;
        budget.observe_session(now, false);
        assert_eq!(budget.attempts, 12);
        budget.observe_session(now, true);
        budget.record_try(now, true);
        assert!(budget.may_negotiate(now + ADDBA_RETRY_MIN_MS, false, false));
    }

    #[test]
    fn roam_scans_do_not_use_up_the_budget() {
        let mut budget = AddbaBudget::new();
        let mut now = 0;
        for scan in 0..20 {
            now += 120_000;
            // The scan stops the session, and a request during it is lost.
            assert!(!budget.may_negotiate(now, false, true), "scan {scan}");
            budget.on_scan_end();
            now += 2_000;
            assert!(budget.may_negotiate(now, false, false), "scan {scan}");
            budget.record_try(now, true);
        }
    }

    #[test]
    fn a_refusal_outlasts_a_scan_on_the_same_ap() {
        let mut budget = AddbaBudget::new();
        budget.record_try(5_000, true);
        budget.observe_status(Some(37));
        budget.on_scan_end();
        assert!(!budget.may_negotiate(600_000, false, false));
    }

    #[test]
    fn unsent_retries_stay_fast_then_cap_at_min_interval() {
        let mut budget = AddbaBudget::new();
        let mut now = ADDBA_RETRY_MIN_MS;
        for step in [500u64, 1_000, 2_000, 4_000] {
            assert!(budget.may_negotiate(now, false, false));
            budget.record_try(now, true);
            now += step;
        }
        // First 3 unsent tries retry after 50 ms instead of 4000 ms.
        for _ in 0..MAX_FAST_UNSENT_RETRIES {
            budget.record_try(now, false);
            assert!(!budget.may_negotiate(now + ADDBA_UNSENT_RETRY_MS - 1, false, false));
            assert!(budget.may_negotiate(now + ADDBA_UNSENT_RETRY_MS, false, false));
            now += ADDBA_UNSENT_RETRY_MS;
        }
        // Persistent unsent errors fall back to ADDBA_RETRY_MIN_MS (2 Hz).
        budget.record_try(now, false);
        assert!(!budget.may_negotiate(now + ADDBA_UNSENT_RETRY_MS, false, false));
        assert!(budget.may_negotiate(now + ADDBA_RETRY_MIN_MS, false, false));
    }
}
