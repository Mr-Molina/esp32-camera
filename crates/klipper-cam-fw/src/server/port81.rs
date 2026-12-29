//! Pure `#![no_std]` Port 81 MJPEG stream pool state machine.
//!
//! Extracted from `main.rs` so stream owner stall detection, frame-to-frame
//! pipelining/coalescing, and non-owner listener reaping are host-testable
//! with zero heap allocation and zero static `.bss` growth.

#![forbid(unsafe_code)]

use crate::server::net_poll::P81_PIPELINE_LOW_WATER_BYTES;

/// Number of concurrent Port 81 TCP listener sockets.
pub const PORT81_SOCKET_COUNT: usize = 3;

/// Stall abort timeout for an active Port 81 MJPEG stream owner (`10 s`).
pub const P81_TX_STALL_TIMEOUT_MS: u64 = 10_000;

/// Idle reap timeout for non-owner Port 81 connections (`3 s`).
pub const P81_IDLE_REAP_TIMEOUT_MS: u64 = 3_000;

/// Graceful FIN close wait deadline on Port 81 (`2 s`).
pub const P81_CLOSE_GRACE_MS: u64 = 2_000;

/// Error returned when a Port 81 state-machine precondition fails.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Port81Error {
    /// Transmit offset exceeds total transmit length.
    InvalidTxOffset,
    /// Socket index exceeds [`PORT81_SOCKET_COUNT`].
    InvalidSocketIndex,
}

#[inline]
fn ensure(condition: bool, err: Port81Error) -> Result<(), Port81Error> {
    if condition {
        Ok(())
    } else {
        Err(err)
    }
}

/// Per-socket listener state for Port 81.
///
/// Matches the locked Wave 11 static DRAM layout (`0 B` `.data`/`.bss` delta).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Port81WorkerState {
    pub req_len: usize,
    pub closing: bool,
    pub close_deadline_ms: u64,
    pub req_started_ms: u64,
    pub conn_active_ms: u64,
}

impl Port81WorkerState {
    /// Const zero-initialized worker state for static `Core0TakeCell` storage.
    pub const EMPTY: Self = Self {
        req_len: 0,
        closing: false,
        close_deadline_ms: 0,
        req_started_ms: 0,
        conn_active_ms: 0,
    };

    /// Marks this Port 81 listener socket as closing with a 2-second grace
    /// deadline.
    #[inline]
    pub fn enter_closing(&mut self, now_ms: u64) {
        self.closing = true;
        self.close_deadline_ms = now_ms.saturating_add(P81_CLOSE_GRACE_MS);
    }
}

/// Active Port 81 MJPEG stream transfer progress tracked on Core 0.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Port81StreamProgress {
    pub owner: Option<usize>,
    pub last_tx_progress_ms: u64,
    pub last_send_queue: usize,
    pub hdr_len: usize,
    pub tx_off: usize,
    pub tx_len: usize,
    pub last_send_ms: u64,
}

impl Port81StreamProgress {
    /// Creates an idle stream state seeded with `connect_ms`.
    #[inline]
    #[must_use]
    pub const fn new(connect_ms: u64) -> Self {
        Self {
            owner: None,
            last_tx_progress_ms: 0,
            last_send_queue: 0,
            hdr_len: 0,
            tx_off: 0,
            tx_len: 0,
            last_send_ms: connect_ms.saturating_sub(250),
        }
    }

    /// Returns `true` while a frame is mid-transfer or pinned.
    #[inline]
    #[must_use]
    pub const fn is_mid_frame(&self, has_pin: bool) -> bool {
        self.owner.is_some() && (self.tx_off < self.tx_len || has_pin)
    }

    /// Clears active stream owner and frame progress fields.
    #[inline]
    pub fn clear_owner(&mut self) {
        self.owner = None;
        self.hdr_len = 0;
        self.tx_off = 0;
        self.tx_len = 0;
        self.last_send_queue = 0;
    }

    /// Arms a new multipart MJPEG frame transfer (`hdr_len + jpeg_len`).
    #[inline]
    pub fn arm_frame(&mut self, hdr_len: usize, jpeg_len: usize) {
        self.hdr_len = hdr_len;
        self.tx_len = hdr_len.saturating_add(jpeg_len);
        self.tx_off = 0;
    }
}

/// Snapshot of the active Port 81 owner's socket health on the current tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Port81OwnerSnapshot {
    pub is_open: bool,
    pub is_active: bool,
    pub may_send: bool,
    pub stream_enabled: bool,
    pub in_closing_or_closed_state: bool,
    pub in_clean_closed_state: bool,
    pub send_queue: usize,
    pub now_ms: u64,
}

/// Health verdict for the active Port 81 stream owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Port81OwnerHealth {
    /// Stream owner is healthy and may continue transmitting frames.
    Healthy,
    /// Peer closed cleanly (`TimeWait | Closed`); recycle silently and clear.
    DisconnectRecycle,
    /// Peer stalled, role disabled streaming, or socket failed; abort and clear.
    DisconnectAbort,
}

/// Updates progress timestamps and classifies active Port 81 stream health.
///
/// # Errors
///
/// Returns [`Port81Error::InvalidTxOffset`] if `progress.tx_off > progress.tx_len`,
/// or [`Port81Error::InvalidSocketIndex`] if `owner >= PORT81_SOCKET_COUNT`.
pub fn evaluate_p81_owner_health(
    progress: &mut Port81StreamProgress,
    snap: Port81OwnerSnapshot,
) -> Result<Port81OwnerHealth, Port81Error> {
    ensure(
        progress.tx_off <= progress.tx_len,
        Port81Error::InvalidTxOffset,
    )?;
    if let Some(owner) = progress.owner {
        ensure(owner < PORT81_SOCKET_COUNT, Port81Error::InvalidSocketIndex)?;
    }

    if snap.send_queue < progress.last_send_queue
        || (progress.tx_off == progress.tx_len && snap.send_queue == 0)
    {
        progress.last_send_queue = snap.send_queue;
        progress.last_tx_progress_ms = snap.now_ms;
    }

    let tx_stalled = (progress.tx_off < progress.tx_len || snap.send_queue > 0)
        && snap.now_ms.saturating_sub(progress.last_tx_progress_ms) >= P81_TX_STALL_TIMEOUT_MS;
    let disconnected = !snap.is_open
        || !snap.is_active
        || !snap.may_send
        || !snap.stream_enabled
        || snap.in_closing_or_closed_state
        || tx_stalled;

    if disconnected {
        if snap.in_clean_closed_state {
            Ok(Port81OwnerHealth::DisconnectRecycle)
        } else {
            Ok(Port81OwnerHealth::DisconnectAbort)
        }
    } else {
        Ok(Port81OwnerHealth::Healthy)
    }
}

/// Returns `true` when the active Port 81 stream can immediately coalesce the
/// next ready JPEG frame into the TCP send buffer without an intermediate poll.
///
/// # Errors
///
/// Returns [`Port81Error::InvalidTxOffset`] if `low_water_bytes == 0`.
pub fn can_coalesce_next_p81_frame(
    all_enqueued: bool,
    has_new_ready: bool,
    can_send: bool,
    send_queue: usize,
    low_water_bytes: usize,
) -> Result<bool, Port81Error> {
    ensure(low_water_bytes > 0, Port81Error::InvalidTxOffset)?;
    ensure(
        low_water_bytes <= P81_PIPELINE_LOW_WATER_BYTES * 2,
        Port81Error::InvalidTxOffset,
    )?;
    Ok(all_enqueued && has_new_ready && can_send && send_queue <= low_water_bytes)
}

/// Returns `true` when a non-owner Port 81 socket has exceeded its idle reap
/// timeout or closed its RX half without a valid stream request.
///
/// # Errors
///
/// Returns [`Port81Error::InvalidSocketIndex`] if `idle_limit_ms == 0`.
pub fn should_reap_p81_idle(
    conn_active_ms: u64,
    now_ms: u64,
    close_wait_empty: bool,
    idle_limit_ms: u64,
) -> Result<bool, Port81Error> {
    ensure(idle_limit_ms > 0, Port81Error::InvalidSocketIndex)?;
    let idle_ms = now_ms.saturating_sub(conn_active_ms);
    ensure(
        idle_ms <= now_ms || conn_active_ms == 0,
        Port81Error::InvalidSocketIndex,
    )?;
    Ok((conn_active_ms > 0 && idle_ms > idle_limit_ms) || close_wait_empty)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_health_detects_stall_and_clean_disconnect() {
        let mut progress = Port81StreamProgress::new(1_000);
        progress.owner = Some(0);
        progress.arm_frame(64, 10_000);
        progress.last_tx_progress_ms = 1_000;
        progress.last_send_queue = 4_096;

        let healthy = Port81OwnerSnapshot {
            is_open: true,
            is_active: true,
            may_send: true,
            stream_enabled: true,
            in_closing_or_closed_state: false,
            in_clean_closed_state: false,
            send_queue: 2_048,
            now_ms: 5_000,
        };
        assert_eq!(
            evaluate_p81_owner_health(&mut progress, healthy),
            Ok(Port81OwnerHealth::Healthy)
        );
        assert_eq!(progress.last_tx_progress_ms, 5_000);

        let stalled = Port81OwnerSnapshot {
            now_ms: 15_000,
            ..healthy
        };
        assert_eq!(
            evaluate_p81_owner_health(&mut progress, stalled),
            Ok(Port81OwnerHealth::DisconnectAbort)
        );

        let clean_close = Port81OwnerSnapshot {
            in_closing_or_closed_state: true,
            in_clean_closed_state: true,
            now_ms: 5_500,
            ..healthy
        };
        assert_eq!(
            evaluate_p81_owner_health(&mut progress, clean_close),
            Ok(Port81OwnerHealth::DisconnectRecycle)
        );
    }

    #[test]
    fn coalesce_and_idle_reap_respect_thresholds() {
        assert_eq!(
            can_coalesce_next_p81_frame(true, true, true, 1024, P81_PIPELINE_LOW_WATER_BYTES),
            Ok(true)
        );
        assert_eq!(
            can_coalesce_next_p81_frame(
                true,
                true,
                true,
                P81_PIPELINE_LOW_WATER_BYTES + 1,
                P81_PIPELINE_LOW_WATER_BYTES
            ),
            Ok(false)
        );
        assert_eq!(
            should_reap_p81_idle(1_000, 4_001, false, P81_IDLE_REAP_TIMEOUT_MS),
            Ok(true)
        );
        assert_eq!(
            should_reap_p81_idle(1_000, 4_000, false, P81_IDLE_REAP_TIMEOUT_MS),
            Ok(false)
        );
        assert_eq!(
            should_reap_p81_idle(0, 1_000, true, P81_IDLE_REAP_TIMEOUT_MS),
            Ok(true)
        );
    }
}
