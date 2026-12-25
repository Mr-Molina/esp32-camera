//! Attempt budget for TX BlockAck (A-MPDU) negotiation with the current AP.
//!
//! Pure, heap-free, host-testable logic. The main loop asks the AP for a TX
//! BlockAck session with an ADDBA Request, and stops after a few attempts or
//! after a refusal. A roam scan stops the BlockAck session on each channel, so
//! those losses must not use up the budget.

#![forbid(unsafe_code)]

/// ADDBA Requests sent before the firmware stops asking (attempts).
pub const ADDBA_MAX_ATTEMPTS: u8 = 5;

/// Minimum spacing between two ADDBA Requests, in milliseconds.
pub const ADDBA_RETRY_INTERVAL_MS: u64 = 5_000;

/// Tracks ADDBA Requests and refusals for one association.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AddbaBudget {
    attempts: u8,
    refused: bool,
    last_try_ms: u64,
}

impl AddbaBudget {
    /// Creates a full budget.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            attempts: 0,
            refused: false,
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
            && self.attempts < ADDBA_MAX_ATTEMPTS
            && now_ms.saturating_sub(self.last_try_ms) >= ADDBA_RETRY_INTERVAL_MS
    }

    /// Records a try at `now_ms`. Only a request that went out (`sent`) uses
    /// the budget.
    pub fn record_try(&mut self, now_ms: u64, sent: bool) {
        self.last_try_ms = now_ms;
        if sent {
            self.attempts = self.attempts.saturating_add(1);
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

    #[test]
    fn stops_after_the_maximum_or_a_refusal() {
        let mut budget = AddbaBudget::new();
        // A status without an attempt belongs to an older association.
        budget.observe_status(Some(37));
        let mut now = ADDBA_RETRY_INTERVAL_MS;
        for _ in 0..ADDBA_MAX_ATTEMPTS {
            assert!(budget.may_negotiate(now, false, false));
            assert!(!budget.may_negotiate(now, true, false));
            budget.record_try(now, true);
            assert!(!budget.may_negotiate(now + ADDBA_RETRY_INTERVAL_MS - 1, false, false));
            now += ADDBA_RETRY_INTERVAL_MS;
        }
        assert!(!budget.may_negotiate(now, false, false));

        budget.reset();
        budget.record_try(now, false);
        budget.observe_status(Some(37));
        now += ADDBA_RETRY_INTERVAL_MS;
        assert!(budget.may_negotiate(now, false, false));
        budget.record_try(now, true);
        budget.observe_status(Some(0));
        budget.observe_status(None);
        now += ADDBA_RETRY_INTERVAL_MS;
        assert!(budget.may_negotiate(now, false, false));
        budget.observe_status(Some(37));
        assert!(!budget.may_negotiate(now, false, false));
        budget.reset();
        assert!(budget.may_negotiate(now, false, false));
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
}
