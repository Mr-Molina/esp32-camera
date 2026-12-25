//! DHCP client retry policy.
//!
//! Pure, heap-free, host-testable logic. The smoltcp defaults (10 s for a
//! DISCOVER, 5 s for a REQUEST) keep the camera offline for 10 s after one
//! lost frame. This policy retries quickly at first, and slowly later.

#![forbid(unsafe_code)]

/// Spacing of the first DISCOVER frames, in milliseconds.
pub const DHCP_FAST_DISCOVER_MS: u64 = 2_000;

/// Spacing of the first REQUEST frames, in milliseconds.
pub const DHCP_FAST_REQUEST_MS: u64 = 1_000;

/// Spacing of the later DISCOVER frames, in milliseconds.
pub const DHCP_SLOW_DISCOVER_MS: u64 = 10_000;

/// Spacing of the later REQUEST frames, in milliseconds.
pub const DHCP_SLOW_REQUEST_MS: u64 = 5_000;

/// Time without a lease after which the slow spacing applies, in milliseconds.
///
/// Each DISCOVER has a new transaction ID, so an OFFER that comes after the
/// next DISCOVER is lost. A server that needs longer than
/// [`DHCP_FAST_DISCOVER_MS`] for its address test can only answer later on.
pub const DHCP_FAST_PHASE_MS: u64 = 12_000;

/// Returns the `(DISCOVER, REQUEST)` spacing in milliseconds for a client that
/// has waited `waited_ms` for a lease.
#[must_use]
pub const fn dhcp_retry_ms(waited_ms: u64) -> (u64, u64) {
    if waited_ms < DHCP_FAST_PHASE_MS {
        (DHCP_FAST_DISCOVER_MS, DHCP_FAST_REQUEST_MS)
    } else {
        (DHCP_SLOW_DISCOVER_MS, DHCP_SLOW_REQUEST_MS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_lost_discovers_cost_less_than_one_slow_retry() {
        let (discover, request) = dhcp_retry_ms(0);
        assert!(3 * discover < DHCP_SLOW_DISCOVER_MS);
        assert!(request < discover);
    }

    #[test]
    fn a_slow_server_gets_the_long_wait_after_the_fast_phase() {
        assert_eq!(dhcp_retry_ms(DHCP_FAST_PHASE_MS - 1), (2_000, 1_000));
        assert_eq!(dhcp_retry_ms(DHCP_FAST_PHASE_MS), (10_000, 5_000));
        assert_eq!(dhcp_retry_ms(u64::MAX), (10_000, 5_000));
    }
}
