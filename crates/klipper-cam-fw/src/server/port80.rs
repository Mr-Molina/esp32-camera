//! Pure `#![no_std]` Port 80 HTTP control, snapshot, and OTA socket state
//! machine plus HTTP/1.1 Keep-Alive integration seam.
//!
//! Extracted from `main.rs` so Port 80 lifecycle transitions, wall-clock
//! slowloris guards, idle-reap rules, and future `Keep-Alive` policies
//! (`fw-http-ka`) execute and test identically on host and Xtensa with zero
//! heap allocation and zero static `.bss` growth.

#![forbid(unsafe_code)]

use crate::camera_role::FreshSnapshotWait;
use crate::http::KeepAliveConnState;
use crate::http::KeepAliveContext as HttpKeepAliveContext;
use crate::http::KeepAliveIdleAction;
use crate::http::Port80KeepAlivePolicy as HttpKeepAlivePolicy;
use crate::http::ResponseConnection;
use crate::http::PORT80_KEEP_ALIVE_DEFAULT_IDLE_TIMEOUT_MS;
use crate::ota::ESP_IMAGE_HEADER_LEN;

/// Number of concurrent Port 80 TCP listener sockets.
pub const PORT80_SOCKET_COUNT: usize = 6;

/// Sliding TX idle timeout for Port 80 responses (`M-082` / `C3-016`).
pub const P80_TX_IDLE_TIMEOUT_MS: u64 = 4_000;

/// Hard wall-clock cap for Port 80 TX responses (`M-082` / `C3-016`).
pub const P80_TX_MAX_WALL_MS: u64 = 15_000;

/// Sliding RX idle timeout for streaming `POST /update` uploads.
pub const P80_OTA_RX_IDLE_TIMEOUT_MS: u64 = 30_000;

/// Hard wall-clock cap for streaming `POST /update` uploads.
pub const P80_OTA_RX_MAX_WALL_MS: u64 = 120_000;

/// Idle connection reap deadline on Port 80 (`3,000 ms`) for close-only mode.
pub const P80_IDLE_REAP_TIMEOUT_MS: u64 = 3_000;

/// Bounded HTTP/1.1 Keep-Alive idle timeout on Port 80 (`5,000 ms`).
pub const P80_KEEPALIVE_IDLE_TIMEOUT_MS: u64 = PORT80_KEEP_ALIVE_DEFAULT_IDLE_TIMEOUT_MS;

/// Graceful TCP FIN close wait deadline on Port 80 (`2,000 ms`).
pub const P80_CLOSE_GRACE_MS: u64 = 2_000;

/// Maximum wait before forcing reboot after OTA commit (`M-082`).
pub const OTA_REBOOT_FORCE_TIMEOUT_MS: u64 = 5_000;

/// Maximum bounded HTTP/1.1 Keep-Alive requests permitted per connection.
pub const P80_MAX_KEEPALIVE_REQUESTS: u16 = 64;

/// Error returned when a Port 80 state-machine precondition is violated.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Port80Error {
    /// Pipelined buffer compaction received `consumed > total_len` or
    /// `total_len > buf.len()`.
    InvalidBufferBounds,
    /// Socket count or active count exceeds [`PORT80_SOCKET_COUNT`].
    InvalidSocketCount,
    /// Transmit offset exceeds total transmit length.
    InvalidTxOffset,
}

#[inline]
fn ensure(condition: bool, err: Port80Error) -> Result<(), Port80Error> {
    if condition {
        Ok(())
    } else {
        Err(err)
    }
}

/// Per-socket worker state for the Port 80 listener pool.
///
/// Layout matches the locked Wave 11 static DRAM budget (`0 B` `.data`/`.bss`
/// growth).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Port80WorkerState {
    pub req_len: usize,
    pub tx_off: usize,
    pub tx_len: usize,
    pub closing: bool,
    pub close_deadline_ms: u64,
    pub tx_started_ms: u64,
    pub ota_streaming: bool,
    pub ota_expected_len: usize,
    pub ota_total_received: usize,
    pub ota_stage_off: usize,
    pub ota_stage_len: usize,
    pub req_started_ms: u64,
    pub ota_rx_started_ms: u64,
    pub conn_active_ms: u64,
    pub last_send_queue: usize,
    pub is_snapshot: bool,
    pub snap_hdr_len: usize,
    pub fresh_snap_wait: Option<FreshSnapshotWait>,
    pub fresh_snap_conn: Option<ResponseConnection>,
    pub keep_alive: KeepAliveConnState,
}

impl Port80WorkerState {
    /// Const zero-initialized worker state for static `Core0TakeCell` storage.
    pub const EMPTY: Self = Self {
        req_len: 0,
        tx_off: 0,
        tx_len: 0,
        closing: false,
        close_deadline_ms: 0,
        tx_started_ms: 0,
        ota_streaming: false,
        ota_expected_len: 0,
        ota_total_received: 0,
        ota_stage_off: 0,
        ota_stage_len: 0,
        req_started_ms: 0,
        ota_rx_started_ms: 0,
        conn_active_ms: 0,
        last_send_queue: 0,
        is_snapshot: false,
        snap_hdr_len: 0,
        fresh_snap_wait: None,
        fresh_snap_conn: None,
        keep_alive: KeepAliveConnState::EMPTY,
    };

    /// Arms a standard non-snapshot TX transfer and clears `req_len`.
    #[inline]
    pub fn arm_tx(&mut self, resp_len: usize, now_ms: u64) {
        self.req_len = 0;
        self.arm_tx_keep_alive(resp_len, now_ms);
    }

    /// Arms a non-snapshot TX transfer while preserving any compacted pipelined
    /// request bytes already in `req_len`.
    #[inline]
    pub fn arm_tx_keep_alive(&mut self, resp_len: usize, now_ms: u64) {
        self.tx_len = resp_len;
        self.tx_off = 0;
        self.tx_started_ms = now_ms;
        self.close_deadline_ms = now_ms.saturating_add(P80_TX_IDLE_TIMEOUT_MS);
    }

    /// Arms a zero-copy snapshot TX (`hdr_len + jpeg_len`) and clears `req_len`.
    #[inline]
    pub fn arm_snapshot_tx(&mut self, hdr_len: usize, jpeg_len: usize, now_ms: u64) {
        self.is_snapshot = true;
        self.snap_hdr_len = hdr_len;
        self.arm_tx(hdr_len.saturating_add(jpeg_len), now_ms);
    }

    /// Arms a zero-copy snapshot TX transfer while preserving compacted pipelined
    /// request bytes in `req_len`.
    #[inline]
    pub fn arm_snapshot_tx_keep_alive(&mut self, hdr_len: usize, jpeg_len: usize, now_ms: u64) {
        self.is_snapshot = true;
        self.snap_hdr_len = hdr_len;
        self.arm_tx_keep_alive(hdr_len.saturating_add(jpeg_len), now_ms);
    }

    /// Marks the socket as actively closing with a bounded FIN grace deadline.
    #[inline]
    pub fn enter_closing(&mut self, now_ms: u64) {
        self.closing = true;
        self.close_deadline_ms = now_ms.saturating_add(P80_CLOSE_GRACE_MS);
    }

    /// Resets per-request fields while keeping the TCP connection alive for
    /// the next pipelined or keep-alive request (`fw-http-ka` seam).
    #[inline]
    pub fn reset_for_keep_alive(&mut self, leftover_req_len: usize, now_ms: u64) {
        self.req_len = leftover_req_len;
        self.tx_off = 0;
        self.tx_len = 0;
        self.closing = false;
        self.close_deadline_ms = 0;
        self.tx_started_ms = 0;
        self.req_started_ms = if leftover_req_len > 0 { now_ms } else { 0 };
        self.conn_active_ms = now_ms;
        self.is_snapshot = false;
        self.snap_hdr_len = 0;
        self.fresh_snap_wait = None;
        self.fresh_snap_conn = None;
    }
}

/// Decision returned by a [`Port80KeepAlivePolicy`] after a response finishes
/// enqueueing on Port 80.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Port80PostTxAction {
    /// Initiate graceful TCP close (`FIN`) immediately or on drain completion.
    CloseConnection,
    /// Keep the TCP socket open for another HTTP/1.1 request up to
    /// `idle_timeout_ms`.
    KeepAlive { idle_timeout_ms: u64 },
}

/// Context passed to [`Port80KeepAlivePolicy`] to choose Keep-Alive vs. Close.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeepAliveContext {
    /// Whether the parsed HTTP request requested persistent connection reuse.
    pub client_wants_keep_alive: bool,
    /// HTTP status code written to the response buffer.
    pub status_code: u16,
    /// Whether this request is an OTA `/update` upload.
    pub is_ota: bool,
    /// Whether a firmware reboot is already scheduled.
    pub reboot_scheduled: bool,
    /// Whether a `/control` hardware update awaits Core 1 pause.
    pub pending_control_update: bool,
    /// Number of currently active Port 80 sockets (`0..=PORT80_SOCKET_COUNT`).
    pub active_p80_sockets: usize,
    /// Number of requests already served on this TCP connection.
    pub requests_served: u16,
}

/// Integration seam for bounded HTTP/1.1 `Keep-Alive` policies (`fw-http-ka`).
pub trait Port80KeepAlivePolicy {
    /// Decides whether the Port 80 worker should close or reuse the socket
    /// after completing a response.
    fn post_tx_action(&self, ctx: KeepAliveContext) -> Port80PostTxAction;

    /// Returns `true` when an idle keep-alive socket should be preempted due
    /// to idle timeout or listener-pool saturation.
    fn should_preempt_idle(&self, active_p80_sockets: usize, idle_ms: u64) -> bool;
}

/// Default Wave 11 connection-close policy preserving single-shot TCP `FIN`
/// piggybacking with zero overhead until a Keep-Alive policy is installed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CloseOnlyKeepAlivePolicy;

impl Port80KeepAlivePolicy for CloseOnlyKeepAlivePolicy {
    #[inline]
    fn post_tx_action(&self, _ctx: KeepAliveContext) -> Port80PostTxAction {
        Port80PostTxAction::CloseConnection
    }

    #[inline]
    fn should_preempt_idle(&self, _active_p80_sockets: usize, idle_ms: u64) -> bool {
        idle_ms > P80_IDLE_REAP_TIMEOUT_MS
    }
}

impl Port80KeepAlivePolicy for HttpKeepAlivePolicy {
    #[inline]
    fn post_tx_action(&self, ctx: KeepAliveContext) -> Port80PostTxAction {
        let active_u8 = ctx.active_p80_sockets.min(usize::from(u8::MAX)) as u8;
        let allow_ka = self.is_enabled()
            && ctx.client_wants_keep_alive
            && (200..=299).contains(&ctx.status_code)
            && !ctx.is_ota
            && !ctx.reboot_scheduled
            && !ctx.pending_control_update
            && !self.is_saturated(active_u8)
            && ctx.requests_served < self.max_requests();
        if allow_ka {
            Port80PostTxAction::KeepAlive {
                idle_timeout_ms: self.idle_timeout_ms(),
            }
        } else {
            Port80PostTxAction::CloseConnection
        }
    }

    #[inline]
    fn should_preempt_idle(&self, active_p80_sockets: usize, idle_ms: u64) -> bool {
        let active_u8 = active_p80_sockets.min(usize::from(u8::MAX)) as u8;
        idle_ms >= self.idle_timeout_ms() || self.is_saturated(active_u8)
    }
}

/// Idle/preemption disposition for a Port 80 HTTP/1.1 Keep-Alive socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Port80IdleDisposition {
    /// Keep the socket open waiting for incoming bytes or the next request.
    Wait,
    /// Initiate graceful TCP `FIN` close (idle keep-alive expiry, saturation
    /// preemption, or peer `CloseWait` after serving `>= 1` requests).
    GracefulClose,
    /// Abort the socket immediately (slowloris probe, OTA header timeout, or
    /// empty half-closed probe before serving any request).
    AbortAndReset,
}

/// Idle-reaper eligibility input for a Port 80 socket (`M-018`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct P80IdleReapState {
    pub aborted_early: bool,
    pub ota_streaming: bool,
    pub tx_len: usize,
    pub closing: bool,
    pub fresh_snap_wait: Option<FreshSnapshotWait>,
}

impl P80IdleReapState {
    /// Returns `true` when the socket is idle and eligible for reap checks.
    #[inline]
    #[must_use]
    pub const fn can_reap_idle_or_half_closed(self) -> bool {
        !self.aborted_early
            && !self.ota_streaming
            && self.tx_len == 0
            && !self.closing
            && self.fresh_snap_wait.is_none()
    }
}

/// Outcome of polling a Port 80 socket currently in `st.closing == true`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Port80CloseStep {
    /// Continue waiting passively for peer `FIN`/`ACK`.
    Wait,
    /// Socket is in `FinWait1 | Closing | LastAck`; drive `poll_net_burst`.
    DrainActiveFin,
    /// Socket reached `TimeWait | Closed`; recycle silently and reset state.
    RecycleClean,
    /// Socket inactive or grace deadline expired; abort and reset state.
    AbortAndReset,
}

/// Returns `true` if a Port 80 TX response has exceeded either its sliding
/// idle deadline or the hard total wall-clock cap (`M-082` / `C3-016`).
#[inline]
#[must_use]
pub const fn p80_tx_deadline_exceeded(
    now_ms: u64,
    tx_started_ms: u64,
    close_deadline_ms: u64,
) -> bool {
    let idle_expired = close_deadline_ms > 0 && now_ms >= close_deadline_ms;
    let wall_expired =
        tx_started_ms > 0 && now_ms.saturating_sub(tx_started_ms) >= P80_TX_MAX_WALL_MS;
    idle_expired || wall_expired
}

/// Returns `true` if an OTA upload RX stream has exceeded either its sliding
/// idle timeout or the hard total wall-clock cap (`M-082` / `C3-016`).
#[inline]
#[must_use]
pub const fn p80_ota_rx_expired(now_ms: u64, last_rx_ms: u64, ota_started_ms: u64) -> bool {
    let idle_expired =
        last_rx_ms > 0 && now_ms.saturating_sub(last_rx_ms) > P80_OTA_RX_IDLE_TIMEOUT_MS;
    let wall_expired =
        ota_started_ms > 0 && now_ms.saturating_sub(ota_started_ms) >= P80_OTA_RX_MAX_WALL_MS;
    idle_expired || wall_expired
}

/// Returns `true` when parsed `POST /update` HTTP headers leave less than
/// [`ESP_IMAGE_HEADER_LEN`] (`24`) bytes in `hdr_buf_cap` (`LOGIC-004-R1`).
#[inline]
#[must_use]
pub const fn ota_headers_exceed_headroom(hdr_bytes: usize, hdr_buf_cap: usize) -> bool {
    hdr_bytes.saturating_add(ESP_IMAGE_HEADER_LEN) > hdr_buf_cap
}

/// Evaluates the next state transition for a closing Port 80 socket.
///
/// # Errors
///
/// Returns [`Port80Error::InvalidSocketCount`] if `close_deadline_ms == 0`
/// while `is_active` and not cleanly closed.
pub fn evaluate_p80_closing(
    is_active: bool,
    finished_cleanly: bool,
    active_fin_drain: bool,
    now_ms: u64,
    close_deadline_ms: u64,
) -> Result<Port80CloseStep, Port80Error> {
    ensure(
        !(finished_cleanly && active_fin_drain),
        Port80Error::InvalidSocketCount,
    )?;
    if !is_active || finished_cleanly || now_ms >= close_deadline_ms {
        let step = if finished_cleanly {
            Port80CloseStep::RecycleClean
        } else {
            Port80CloseStep::AbortAndReset
        };
        ensure(
            matches!(
                step,
                Port80CloseStep::RecycleClean | Port80CloseStep::AbortAndReset
            ),
            Port80Error::InvalidSocketCount,
        )?;
        return Ok(step);
    }
    ensure(close_deadline_ms > now_ms, Port80Error::InvalidSocketCount)?;
    if active_fin_drain {
        Ok(Port80CloseStep::DrainActiveFin)
    } else {
        Ok(Port80CloseStep::Wait)
    }
}

/// Decides whether single-shot TCP `FIN` piggyback close should fire right
/// after enqueueing a non-snapshot Port 80 response.
///
/// # Errors
///
/// Returns [`Port80Error::InvalidTxOffset`] if `tx_off > tx_len` or
/// [`Port80Error::InvalidSocketCount`] if `active_p80_sockets > PORT80_SOCKET_COUNT`.
pub fn should_close_p80_after_enqueue(
    policy: &impl Port80KeepAlivePolicy,
    ctx: KeepAliveContext,
    tx_off: usize,
    tx_len: usize,
) -> Result<bool, Port80Error> {
    ensure(tx_off <= tx_len, Port80Error::InvalidTxOffset)?;
    ensure(
        ctx.active_p80_sockets <= PORT80_SOCKET_COUNT,
        Port80Error::InvalidSocketCount,
    )?;
    if tx_off < tx_len || ctx.pending_control_update || ctx.reboot_scheduled {
        return Ok(false);
    }
    Ok(matches!(
        policy.post_tx_action(ctx),
        Port80PostTxAction::CloseConnection
    ))
}

/// Decides whether an idle or half-closed Port 80 socket should be reaped.
///
/// # Errors
///
/// Returns [`Port80Error::InvalidSocketCount`] if `active_p80_sockets` exceeds
/// [`PORT80_SOCKET_COUNT`].
pub fn should_reap_p80_idle(
    policy: &impl Port80KeepAlivePolicy,
    reap: P80IdleReapState,
    st: &Port80WorkerState,
    now_ms: u64,
    close_wait_empty: bool,
    active_p80_sockets: usize,
) -> Result<bool, Port80Error> {
    ensure(
        active_p80_sockets <= PORT80_SOCKET_COUNT,
        Port80Error::InvalidSocketCount,
    )?;
    ensure(
        st.tx_off <= st.tx_len || st.tx_len == 0,
        Port80Error::InvalidTxOffset,
    )?;
    if !reap.can_reap_idle_or_half_closed() {
        return Ok(false);
    }
    let idle_expired = st.ota_rx_started_ms == 0
        && st.conn_active_ms > 0
        && policy.should_preempt_idle(active_p80_sockets, now_ms.saturating_sub(st.conn_active_ms));
    let ota_hdr_expired = st.ota_rx_started_ms > 0
        && p80_ota_rx_expired(now_ms, st.req_started_ms, st.ota_rx_started_ms);
    Ok(idle_expired || ota_hdr_expired || close_wait_empty)
}

/// Evaluates bounded HTTP/1.1 Keep-Alive idle expiry, saturation preemption,
/// OTA header timeout, and peer half-close handling on an idle Port 80 socket.
///
/// # Errors
///
/// Returns [`Port80Error::InvalidSocketCount`] if `ka_ctx.active_p80_sockets`
/// exceeds [`PORT80_SOCKET_COUNT`], or [`Port80Error::InvalidTxOffset`] if
/// `st.tx_off > st.tx_len` while `st.tx_len > 0`.
pub fn evaluate_p80_keep_alive_idle(
    reap: P80IdleReapState,
    st: &Port80WorkerState,
    ka_ctx: HttpKeepAliveContext,
    close_wait_empty: bool,
) -> Result<Port80IdleDisposition, Port80Error> {
    ensure(
        usize::from(ka_ctx.active_p80_sockets) <= PORT80_SOCKET_COUNT,
        Port80Error::InvalidSocketCount,
    )?;
    ensure(
        st.tx_off <= st.tx_len || st.tx_len == 0,
        Port80Error::InvalidTxOffset,
    )?;
    if !reap.can_reap_idle_or_half_closed() {
        return Ok(Port80IdleDisposition::Wait);
    }
    if st.ota_rx_started_ms > 0 {
        let expired = p80_ota_rx_expired(ka_ctx.now_ms, st.req_started_ms, st.ota_rx_started_ms);
        return Ok(if expired {
            Port80IdleDisposition::AbortAndReset
        } else {
            Port80IdleDisposition::Wait
        });
    }
    if close_wait_empty {
        return Ok(if st.keep_alive.requests_served() > 0 {
            Port80IdleDisposition::GracefulClose
        } else {
            Port80IdleDisposition::AbortAndReset
        });
    }
    match st.keep_alive.poll_idle(ka_ctx, st.req_len) {
        Ok(KeepAliveIdleAction::Wait) => Ok(Port80IdleDisposition::Wait),
        Ok(KeepAliveIdleAction::PreemptClose) => Ok(Port80IdleDisposition::GracefulClose),
        Ok(KeepAliveIdleAction::TimeoutClose) => Ok(if st.keep_alive.requests_served() > 0 {
            Port80IdleDisposition::GracefulClose
        } else {
            Port80IdleDisposition::AbortAndReset
        }),
        Err(_) => Ok(Port80IdleDisposition::AbortAndReset),
    }
}

/// Compacts leftover pipelined request bytes to offset `0` in-place.
///
/// # Errors
///
/// Returns [`Port80Error::InvalidBufferBounds`] if `consumed > total_len` or
/// `total_len > buf.len()`.
pub fn compact_pipelined_rx(
    buf: &mut [u8],
    consumed: usize,
    total_len: usize,
) -> Result<usize, Port80Error> {
    ensure(total_len <= buf.len(), Port80Error::InvalidBufferBounds)?;
    ensure(consumed <= total_len, Port80Error::InvalidBufferBounds)?;
    let remaining = total_len - consumed;
    if remaining > 0 && consumed > 0 {
        buf.copy_within(consumed..total_len, 0);
    }
    Ok(remaining)
}

/// Returns `true` when scheduled OTA/provisioning reboot should execute.
///
/// # Errors
///
/// Returns [`Port80Error::InvalidSocketCount`] if `force_timeout_ms == 0`.
pub fn should_execute_scheduled_reboot(
    all_flushed: bool,
    now_ms: u64,
    scheduled_at_ms: u64,
    force_timeout_ms: u64,
) -> Result<bool, Port80Error> {
    ensure(force_timeout_ms > 0, Port80Error::InvalidSocketCount)?;
    let elapsed = now_ms.saturating_sub(scheduled_at_ms);
    let force_expired = elapsed >= force_timeout_ms;
    ensure(
        elapsed <= now_ms || scheduled_at_ms == 0,
        Port80Error::InvalidSocketCount,
    )?;
    Ok(all_flushed || force_expired)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::camera_role::ControlSyncState;

    #[test]
    fn close_only_policy_triggers_single_shot_fin_and_respects_control_gate() {
        let policy = CloseOnlyKeepAlivePolicy;
        let ctx = KeepAliveContext {
            client_wants_keep_alive: true,
            status_code: 200,
            is_ota: false,
            reboot_scheduled: false,
            pending_control_update: false,
            active_p80_sockets: 1,
            requests_served: 1,
        };
        assert_eq!(
            should_close_p80_after_enqueue(&policy, ctx, 512, 512),
            Ok(true)
        );
        assert_eq!(
            should_close_p80_after_enqueue(&policy, ctx, 256, 512),
            Ok(false)
        );
        assert_eq!(
            should_close_p80_after_enqueue(
                &policy,
                KeepAliveContext {
                    pending_control_update: true,
                    ..ctx
                },
                512,
                512,
            ),
            Ok(false)
        );
        assert_eq!(
            should_close_p80_after_enqueue(&policy, ctx, 513, 512),
            Err(Port80Error::InvalidTxOffset)
        );
    }

    #[test]
    fn closing_state_machine_handles_rfc9293_drain_and_recycle() {
        assert_eq!(
            evaluate_p80_closing(true, false, true, 1_000, 3_000),
            Ok(Port80CloseStep::DrainActiveFin)
        );
        assert_eq!(
            evaluate_p80_closing(true, true, false, 1_000, 3_000),
            Ok(Port80CloseStep::RecycleClean)
        );
        assert_eq!(
            evaluate_p80_closing(true, false, false, 3_000, 3_000),
            Ok(Port80CloseStep::AbortAndReset)
        );
        assert_eq!(
            evaluate_p80_closing(true, false, false, 1_000, 3_000),
            Ok(Port80CloseStep::Wait)
        );
    }

    #[test]
    fn pipelined_rx_compaction_shifts_tail_and_rejects_bad_bounds() {
        let mut buf = *b"GET /a HTTP/1.1\r\n\r\nGET /b HTTP/1.1\r\n\r\n";
        let len = buf.len();
        let rem = compact_pipelined_rx(&mut buf, 19, len).expect("compact");
        assert_eq!(&buf[..rem], b"GET /b HTTP/1.1\r\n\r\n");
        assert_eq!(
            compact_pipelined_rx(&mut buf, 20, 10),
            Err(Port80Error::InvalidBufferBounds)
        );
    }

    #[test]
    fn idle_reap_respects_fresh_snapshot_wait_and_timeouts() {
        let policy = CloseOnlyKeepAlivePolicy;
        let wait = FreshSnapshotWait::arm(3, ControlSyncState::Clean, 1_000).expect("wait");
        let mut st = Port80WorkerState::EMPTY;
        st.conn_active_ms = 1_000;
        let reap = P80IdleReapState {
            aborted_early: false,
            ota_streaming: false,
            tx_len: 0,
            closing: false,
            fresh_snap_wait: Some(wait),
        };
        assert_eq!(
            should_reap_p80_idle(&policy, reap, &st, 5_000, true, 1),
            Ok(false)
        );
        let reap_open = P80IdleReapState {
            fresh_snap_wait: None,
            ..reap
        };
        assert_eq!(
            should_reap_p80_idle(&policy, reap_open, &st, 4_001, false, 1),
            Ok(true)
        );
    }

    #[test]
    fn scheduled_reboot_gate_honors_flush_and_force_timeout() {
        assert_eq!(
            should_execute_scheduled_reboot(true, 1_100, 1_000, OTA_REBOOT_FORCE_TIMEOUT_MS),
            Ok(true)
        );
        assert_eq!(
            should_execute_scheduled_reboot(false, 5_999, 1_000, OTA_REBOOT_FORCE_TIMEOUT_MS),
            Ok(false)
        );
        assert_eq!(
            should_execute_scheduled_reboot(false, 6_000, 1_000, OTA_REBOOT_FORCE_TIMEOUT_MS),
            Ok(true)
        );
        assert_eq!(
            should_execute_scheduled_reboot(false, 6_000, 1_000, 0),
            Err(Port80Error::InvalidSocketCount)
        );
    }

    #[test]
    fn http_keep_alive_policy_wiring_and_idle_disposition() {
        let policy = HttpKeepAlivePolicy::DEFAULT;
        assert_eq!(policy.idle_timeout_ms(), 5_000);
        assert_eq!(policy.max_requests(), 64);

        let ka_ctx = KeepAliveContext {
            client_wants_keep_alive: true,
            status_code: 200,
            is_ota: false,
            reboot_scheduled: false,
            pending_control_update: false,
            active_p80_sockets: 2,
            requests_served: 1,
        };
        assert_eq!(
            should_close_p80_after_enqueue(&policy, ka_ctx, 512, 512),
            Ok(false)
        );
        assert_eq!(
            should_close_p80_after_enqueue(
                &policy,
                KeepAliveContext {
                    client_wants_keep_alive: false,
                    ..ka_ctx
                },
                512,
                512
            ),
            Ok(true)
        );
        assert_eq!(
            should_close_p80_after_enqueue(
                &policy,
                KeepAliveContext {
                    active_p80_sockets: 4,
                    ..ka_ctx
                },
                512,
                512
            ),
            Ok(true)
        );

        let mut st = Port80WorkerState::EMPTY;
        st.keep_alive.on_accept(1_000);
        let reap = P80IdleReapState {
            aborted_early: false,
            ota_streaming: false,
            tx_len: 0,
            closing: false,
            fresh_snap_wait: None,
        };
        assert_eq!(
            evaluate_p80_keep_alive_idle(
                reap,
                &st,
                HttpKeepAliveContext::new(policy, 1, 5_999),
                false
            ),
            Ok(Port80IdleDisposition::Wait)
        );
        assert_eq!(
            evaluate_p80_keep_alive_idle(
                reap,
                &st,
                HttpKeepAliveContext::new(policy, 1, 6_000),
                false
            ),
            Ok(Port80IdleDisposition::AbortAndReset)
        );

        let _ = st
            .keep_alive
            .commit_response(
                200,
                ResponseConnection::KeepAlive {
                    timeout_secs: 5,
                    max_remaining: 63,
                },
                false,
                1_100,
            )
            .expect("commit");
        let _ = st.keep_alive.on_response_flushed(1_200).expect("flush");
        assert_eq!(
            evaluate_p80_keep_alive_idle(
                reap,
                &st,
                HttpKeepAliveContext::new(policy, 2, 1_500),
                true
            ),
            Ok(Port80IdleDisposition::GracefulClose)
        );
        assert_eq!(
            evaluate_p80_keep_alive_idle(
                reap,
                &st,
                HttpKeepAliveContext::new(policy, 4, 1_500),
                false
            ),
            Ok(Port80IdleDisposition::GracefulClose)
        );
        assert_eq!(
            evaluate_p80_keep_alive_idle(
                reap,
                &st,
                HttpKeepAliveContext::new(policy, 2, 6_200),
                false
            ),
            Ok(Port80IdleDisposition::GracefulClose)
        );
    }
}
