//! Pure `#![no_std]` TCP sliding-window enqueue planner and network burst
//! pacing state machine.
//!
//! Extracted from `main.rs` so Port 80, Port 81, and `poll_net_burst` share
//! host-testable, zero-allocation framing and backpressure logic.

#![forbid(unsafe_code)]

/// Maximum TCP MSS segment size used for sliding-window pacing.
pub const TCP_MSS_BYTES: usize = 1426;

/// Maximum unacknowledged TCP segments allowed in flight per socket.
pub const TCP_BATCH_SEGMENTS: usize = 64;

/// Maximum unacknowledged bytes allowed in a TCP send buffer (`91,264 B`).
pub const TCP_MAX_INFLIGHT_BYTES: usize = TCP_BATCH_SEGMENTS * TCP_MSS_BYTES;

/// Maximum bytes copied from PSRAM into a TCP send buffer per enqueue call
/// (`8 * 1460 B` LAN MSS = one full 8-subframe A-MPDU burst).
pub const TCP_ENQUEUE_CHUNK_BYTES: usize = 8 * 1460;

/// Minimum idle gap (`ms`) since the previous Port 80 snapshot start for a
/// concurrent snapshot during active Port 81 streaming to be treated as
/// sporadic background traffic (e.g., Klipper timelapse / Phase 2).
pub const P80_SPORADIC_SNAP_IDLE_MS: u64 = 500;

/// Single-burst in-flight and per-tick cap (`8 * 1460 B = 11,680 B`, one full
/// 8-subframe A-MPDU burst) applied to sporadic background Port 80 snapshots
/// while Port 81 streams live video.
pub const P80_SPORADIC_SNAP_INFLIGHT_BYTES: usize = 8 * 1460;

/// Single-burst chunk (`8 * 1460 B = 11,680 B`) granted per round-robin turn
/// when Port 80 and Port 81 transmit concurrently.
pub const P80_P81_FAIR_BURST_BYTES: usize = 8 * 1460;

/// Sustained Port 80 chunk (`16 * 1460 B = 23,360 B`, two 8-subframe A-MPDU
/// bursts) granted per Port 80 round-robin turn when sustained Port 80
/// saturation (`!p80_sporadic`) competes against active Port 81 video.
pub const P80_SUSTAINED_FAIR_BURST_BYTES: usize = 2 * P80_P81_FAIR_BURST_BYTES;

/// Per-pass Core 0 superloop cycle ceiling (`38 ms` at `240 MHz` =
/// `9,120,000` cycles) beyond which post-housekeeping `poll_net_burst` and
/// `step_p81_owner_hot` defer `< 2 us` to the immediate next `loop_t0` pass.
pub const SUPERLOOP_BURST_BUDGET_CYCLES: u32 = 38 * 240_000;

/// Fresh-tick cycle window (`2 ms` at `240 MHz` = `480,000` cycles) required
/// before executing one-time deferred rollback flash housekeeping so its
/// latency never stacks onto a pre-housekeeping TX burst pass.
pub const SUPERLOOP_FRESH_HOUSEKEEPING_CYCLES: u32 = 2 * 240_000;

/// Maximum yield window (`ms`) that a sporadic Port 80 snapshot defers its
/// next burst while Port 81 actively transmits a video frame (starvation cap).
pub const P80_SPORADIC_YIELD_MAX_MS: u64 = 80;

/// Port 81 low-water pipeline threshold (`24 * TCP_MSS_BYTES`) for coalescing
/// back-to-back MJPEG frames without stalling TCP.
pub const P81_PIPELINE_LOW_WATER_BYTES: usize = 24 * TCP_MSS_BYTES;

/// Maximum `iface.poll` iterations per `poll_net_burst` call.
pub const POLL_NET_BURST_MAX_ITERS: u8 = 16;

/// Maximum zero-copy header/payload enqueue sub-steps per call.
pub const ZERO_COPY_ENQUEUE_MAX_STEPS: u8 = 4;

/// WMM TX queue depth threshold at which `poll_net_burst` yields for TX reap.
pub const WMM_TX_BACKPRESSURE_DEPTH: usize = 8;

/// Error returned when a net-poll planning precondition fails.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetPollError {
    /// Provided `send_queue` exceeds `send_capacity`.
    QueueExceedsCapacity,
    /// Provided offset exceeds the logical transfer length.
    OffsetOutOfBounds,
    /// Provided iteration budget is zero.
    ZeroIterationBudget,
    /// Provided in-flight cap is zero or exceeds [`TCP_MAX_INFLIGHT_BYTES`].
    InvalidInflightCap,
}

#[inline]
fn ensure(condition: bool, err: NetPollError) -> Result<(), NetPollError> {
    if condition {
        Ok(())
    } else {
        Err(err)
    }
}

/// Byte sub-range `[start..end)` to pass to `TcpSocket::send_slice`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpSliceRange {
    /// Inclusive start byte offset.
    pub start: usize,
    /// Exclusive end byte offset.
    pub end: usize,
}

/// Zero-copy slice selection between response header and frame payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZeroCopySegment {
    /// Slice into the HTTP/MJPEG header buffer.
    Header(TcpSliceRange),
    /// Slice into the pinned PSRAM frame payload buffer.
    Payload(TcpSliceRange),
}

/// Snapshot of smoltcp and Wi-Fi driver queues after one `iface.poll` pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetBurstSample {
    /// Whether `iface.poll` made progress (`PollResult::SocketStateChanged`).
    pub iface_had_work: bool,
    /// Whether `iface.poll_delay` returned `Some(Duration::ZERO)`.
    pub poll_delay_zero: bool,
    /// Pending Ethernet RX frames buffered in the Wi-Fi driver.
    pub rx_queue_len: usize,
    /// Whether the Wi-Fi driver can accept another TX frame.
    pub can_accept_tx: bool,
    /// Whether an A-MPDU or single-MPDU TX burst is currently in flight.
    pub tx_in_flight: bool,
    /// Pending frames staged in the WMM TX queue.
    pub wmm_tx_queue_len: usize,
}

/// Control decision for the `poll_net_burst` loop after one iteration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetBurstStep {
    /// Continue polling smoltcp on the next bounded iteration.
    Continue,
    /// All sockets and queues are idle; stop and flush any staged burst.
    IdleDone,
    /// TX backpressure reached with empty RX; re-poll Wi-Fi device and recheck.
    BackpressureRepoll,
}

/// Computes the next contiguous byte slice to enqueue into a TCP socket using
/// the Wave 11 sliding-window cap.
///
/// # Errors
///
/// Returns [`NetPollError::QueueExceedsCapacity`] if `send_queue > send_cap`
/// or [`NetPollError::OffsetOutOfBounds`] if `tx_off > tx_len`.
pub fn plan_tcp_window_chunk(
    tx_off: usize,
    tx_len: usize,
    buf_len: usize,
    send_queue: usize,
    send_cap: usize,
    can_send: bool,
) -> Result<Option<TcpSliceRange>, NetPollError> {
    ensure(send_queue <= send_cap, NetPollError::QueueExceedsCapacity)?;
    ensure(tx_off <= tx_len, NetPollError::OffsetOutOfBounds)?;
    let limit = tx_len.min(buf_len);
    if tx_off >= limit || !can_send {
        return Ok(None);
    }
    let avail = send_cap.saturating_sub(send_queue);
    let max_send = TCP_MAX_INFLIGHT_BYTES
        .saturating_sub(send_queue)
        .min(avail)
        .min(TCP_ENQUEUE_CHUNK_BYTES);
    if max_send == 0 {
        return Ok(None);
    }
    let chunk_end = tx_off.saturating_add(max_send).min(limit);
    if chunk_end > tx_off {
        Ok(Some(TcpSliceRange {
            start: tx_off,
            end: chunk_end,
        }))
    } else {
        Ok(None)
    }
}

/// Computes one sub-step of zero-copy header + PSRAM payload TCP enqueueing
/// using the full [`TCP_MAX_INFLIGHT_BYTES`] sliding window.
///
/// # Errors
///
/// Returns [`NetPollError::QueueExceedsCapacity`] if `send_queue > send_cap`
/// or [`NetPollError::OffsetOutOfBounds`] if `tx_off > hdr_len + payload_len`.
pub fn plan_hdr_payload_step(
    tx_off: usize,
    hdr_len: usize,
    payload_len: usize,
    send_queue: usize,
    send_cap: usize,
    chunk_rem: usize,
    can_send: bool,
) -> Result<Option<ZeroCopySegment>, NetPollError> {
    let total_len = hdr_len.saturating_add(payload_len);
    ensure(send_queue <= send_cap, NetPollError::QueueExceedsCapacity)?;
    ensure(tx_off <= total_len, NetPollError::OffsetOutOfBounds)?;
    if tx_off >= total_len || chunk_rem == 0 || !can_send {
        return Ok(None);
    }
    let avail = send_cap.saturating_sub(send_queue);
    let budget = TCP_MAX_INFLIGHT_BYTES
        .saturating_sub(send_queue)
        .min(avail)
        .min(chunk_rem);
    if budget == 0 {
        return Ok(None);
    }
    if tx_off < hdr_len {
        let end = tx_off.saturating_add(budget).min(hdr_len);
        Ok(Some(ZeroCopySegment::Header(TcpSliceRange {
            start: tx_off,
            end,
        })))
    } else {
        let payload_off = tx_off - hdr_len;
        let end = payload_off.saturating_add(budget).min(payload_len);
        Ok(Some(ZeroCopySegment::Payload(TcpSliceRange {
            start: payload_off,
            end,
        })))
    }
}

/// Computes one sub-step of zero-copy header + PSRAM payload TCP enqueueing
/// bounded by an explicit `max_inflight_bytes` cap
/// (`1..=TCP_MAX_INFLIGHT_BYTES`).
///
/// # Errors
///
/// Returns [`NetPollError::QueueExceedsCapacity`] if `send_queue > send_cap`,
/// [`NetPollError::OffsetOutOfBounds`] if `tx_off > hdr_len + payload_len`, or
/// [`NetPollError::InvalidInflightCap`] if `max_inflight_bytes` is zero or
/// exceeds [`TCP_MAX_INFLIGHT_BYTES`].
#[inline(always)]
#[allow(clippy::too_many_arguments)]
pub fn plan_hdr_payload_step_with_inflight(
    tx_off: usize,
    hdr_len: usize,
    payload_len: usize,
    send_queue: usize,
    send_cap: usize,
    max_inflight_bytes: usize,
    chunk_rem: usize,
    can_send: bool,
) -> Result<Option<ZeroCopySegment>, NetPollError> {
    let total_len = hdr_len.saturating_add(payload_len);
    ensure(send_queue <= send_cap, NetPollError::QueueExceedsCapacity)?;
    ensure(tx_off <= total_len, NetPollError::OffsetOutOfBounds)?;
    ensure(
        max_inflight_bytes > 0 && max_inflight_bytes <= TCP_MAX_INFLIGHT_BYTES,
        NetPollError::InvalidInflightCap,
    )?;
    if tx_off >= total_len || chunk_rem == 0 || !can_send {
        return Ok(None);
    }
    let avail = send_cap.saturating_sub(send_queue);
    let budget = max_inflight_bytes
        .saturating_sub(send_queue)
        .min(avail)
        .min(chunk_rem);
    if budget == 0 {
        return Ok(None);
    }
    if tx_off < hdr_len {
        let end = tx_off.saturating_add(budget).min(hdr_len);
        Ok(Some(ZeroCopySegment::Header(TcpSliceRange {
            start: tx_off,
            end,
        })))
    } else {
        let payload_off = tx_off - hdr_len;
        let end = payload_off.saturating_add(budget).min(payload_len);
        Ok(Some(ZeroCopySegment::Payload(TcpSliceRange {
            start: payload_off,
            end,
        })))
    }
}

/// Returns `true` when a Port 80 `/snapshot` arrives after at least
/// [`P80_SPORADIC_SNAP_IDLE_MS`] (`500 ms`) of snapshot inactivity while
/// Port 81 actively streams live video.
#[inline(always)]
#[must_use]
pub const fn is_p80_snapshot_sporadic(
    p81_streaming: bool,
    last_snap_activity_ms: u64,
    now_ms: u64,
) -> bool {
    p81_streaming
        && (last_snap_activity_ms == 0
            || now_ms.saturating_sub(last_snap_activity_ms) >= P80_SPORADIC_SNAP_IDLE_MS)
}

/// Selects `(max_inflight_bytes, chunk_bytes)` for a Port 80 `/snapshot` TX.
///
/// Caps sporadic snapshots to one full `8 * 1460 B` (`11,680 B`) 8-subframe
/// A-MPDU burst in flight when Port 81 streams live video and the snapshot
/// arrives after `>= P80_SPORADIC_SNAP_IDLE_MS` of snapshot idle (protecting
/// video cadence without half-burst A-MPDU tails). Uses the full `91,264 B`
/// in-flight window for sustained snapshot bursts (`< 500 ms` apart) or
/// whenever Port 81 is idle.
#[inline(always)]
#[must_use]
pub const fn select_p80_snapshot_pacing(
    p81_streaming: bool,
    last_snap_start_ms: u64,
    now_ms: u64,
) -> (usize, usize) {
    if is_p80_snapshot_sporadic(p81_streaming, last_snap_start_ms, now_ms) {
        (
            P80_SPORADIC_SNAP_INFLIGHT_BYTES,
            P80_SPORADIC_SNAP_INFLIGHT_BYTES,
        )
    } else {
        (TCP_MAX_INFLIGHT_BYTES, TCP_ENQUEUE_CHUNK_BYTES)
    }
}

/// Socket owner for the next fair `8 * 1460 B` (`11,680 B`) burst during
/// concurrent Port 80 snapshot and Port 81 stream transmission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BurstTurn {
    /// Port 81 live MJPEG stream takes the next burst.
    #[default]
    Port81,
    /// Port 80 snapshot takes the next burst.
    Port80,
}

/// Fair round-robin enqueue plan passed into
/// [`plan_hdr_payload_step_with_inflight`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FairBurstPlan {
    /// Socket granted the next `11,680 B` burst.
    pub turn: BurstTurn,
    /// In-flight ceiling to pass as `max_inflight_bytes`.
    pub max_inflight_bytes: usize,
    /// Per-turn enqueue chunk cap to pass as `chunk_rem`.
    pub chunk_bytes: usize,
}

/// Selects the next fair round-robin burst between Port 80 and Port 81 so
/// neither socket stalls the other.
///
/// When both sockets have pending bytes, ownership alternates relative to
/// `last_turn`. Sporadic Port 80 snapshots keep the single-burst
/// [`P80_SPORADIC_SNAP_INFLIGHT_BYTES`] (`11,680 B`) in-flight and chunk cap,
/// while sustained Port 80 (`!p80_sporadic`) receives
/// [`P80_SUSTAINED_FAIR_BURST_BYTES`] (`23,360 B`) per turn against Port 81's
/// [`P80_P81_FAIR_BURST_BYTES`] (`11,680 B`). Returns `None` when both sockets
/// are idle.
#[inline(always)]
#[must_use]
pub const fn select_fair_p80_p81_burst(
    last_turn: BurstTurn,
    p80_pending: bool,
    p81_pending: bool,
    p80_sporadic: bool,
) -> Option<FairBurstPlan> {
    let p80_inflight = if p80_sporadic {
        P80_SPORADIC_SNAP_INFLIGHT_BYTES
    } else {
        TCP_MAX_INFLIGHT_BYTES
    };
    let turn = match (p80_pending, p81_pending) {
        (false, false) => return None,
        (true, false) => BurstTurn::Port80,
        (false, true) => BurstTurn::Port81,
        (true, true) => match last_turn {
            BurstTurn::Port81 => BurstTurn::Port80,
            BurstTurn::Port80 => BurstTurn::Port81,
        },
    };
    let (max_inflight_bytes, chunk_bytes) = match turn {
        BurstTurn::Port80 => {
            let chunk = if p81_pending && !p80_sporadic {
                P80_SUSTAINED_FAIR_BURST_BYTES
            } else {
                P80_P81_FAIR_BURST_BYTES
            };
            (p80_inflight, chunk)
        }
        BurstTurn::Port81 => (TCP_MAX_INFLIGHT_BYTES, P80_P81_FAIR_BURST_BYTES),
    };
    Some(FairBurstPlan {
        turn,
        max_inflight_bytes,
        chunk_bytes,
    })
}

/// Returns `true` when a sporadic Port 80 snapshot should yield its next
/// `8 * 1460 B` burst so an active Port 81 video frame finishes uncontended.
///
/// Bounded by [`P80_SPORADIC_YIELD_MAX_MS`] (`80 ms`) from `tx_started_ms` so
/// sporadic snapshots never starve even under back-to-back Port 81 traffic.
#[inline(always)]
#[must_use]
pub const fn should_yield_sporadic_p80_to_p81(
    p81_tx_busy: bool,
    tx_started_ms: u64,
    now_ms: u64,
) -> bool {
    p81_tx_busy && now_ms.saturating_sub(tx_started_ms) < P80_SPORADIC_YIELD_MAX_MS
}

/// Returns `true` when a Port 80 socket is a sporadic snapshot actively
/// yielding to Port 81 so `p80_enqueue_pending` excludes it and avoids a
/// mutual yield deadlock with [`select_fair_p80_p81_burst`].
#[inline]
#[must_use]
pub const fn p80_sporadic_snapshot_is_yielding(
    is_snapshot: bool,
    sporadic: bool,
    p81_tx_busy: bool,
    tx_started_ms: u64,
    now_ms: u64,
) -> bool {
    is_snapshot && sporadic && should_yield_sporadic_p80_to_p81(p81_tx_busy, tx_started_ms, now_ms)
}

/// Returns `true` when the current Core 0 `loop_t0` pass still has cycle
/// budget (`< 38 ms` at `240 MHz`) to execute post-housekeeping network
/// bursts without pushing `max_loop_latency_ms` above the Wave 11 ceiling.
#[inline(always)]
#[must_use]
pub const fn superloop_tick_has_burst_budget(elapsed_cycles: u32) -> bool {
    elapsed_cycles < SUPERLOOP_BURST_BUDGET_CYCLES
}

/// Returns `true` when the current Core 0 `loop_t0` pass is still within its
/// initial `< 2 ms` window so one-time deferred rollback flash housekeeping
/// never stacks onto a pre-housekeeping TX burst pass.
#[inline(always)]
#[must_use]
pub const fn superloop_tick_is_fresh_for_housekeeping(elapsed_cycles: u32) -> bool {
    elapsed_cycles < SUPERLOOP_FRESH_HOUSEKEEPING_CYCLES
}

/// Evaluates whether a `poll_net_burst` pass should continue, stop idle, or
/// re-poll the Wi-Fi device under WMM TX backpressure.
///
/// # Errors
///
/// Returns [`NetPollError::ZeroIterationBudget`] if `max_iters == 0`.
pub fn classify_net_burst_step(
    sample: NetBurstSample,
    max_iters: u8,
) -> Result<NetBurstStep, NetPollError> {
    ensure(max_iters > 0, NetPollError::ZeroIterationBudget)?;
    ensure(
        max_iters <= POLL_NET_BURST_MAX_ITERS,
        NetPollError::ZeroIterationBudget,
    )?;
    let idle_no_work = !sample.iface_had_work && sample.rx_queue_len == 0 && sample.can_accept_tx;
    if idle_no_work || !sample.poll_delay_zero {
        return Ok(NetBurstStep::IdleDone);
    }
    if is_tx_backpressured(
        sample.rx_queue_len,
        sample.can_accept_tx,
        sample.tx_in_flight,
        sample.wmm_tx_queue_len,
    ) {
        return Ok(NetBurstStep::BackpressureRepoll);
    }
    Ok(NetBurstStep::Continue)
}

/// Returns `true` when RX is empty and the Wi-Fi WMM TX queue is full enough
/// to warrant reaping hardware TX completions before pushing more segments.
#[inline]
#[must_use]
pub const fn is_tx_backpressured(
    rx_queue_len: usize,
    can_accept_tx: bool,
    tx_in_flight: bool,
    wmm_tx_queue_len: usize,
) -> bool {
    rx_queue_len == 0
        && (!can_accept_tx || (tx_in_flight && wmm_tx_queue_len >= WMM_TX_BACKPRESSURE_DEPTH))
}

/// Returns `true` when `poll_net_burst` should flush the staged WMM TX burst
/// at the end of the burst loop.
#[inline]
#[must_use]
pub const fn should_flush_tx_burst(
    all_idle: bool,
    tx_in_flight: bool,
    wmm_tx_queue_len: usize,
) -> bool {
    all_idle || (!tx_in_flight && wmm_tx_queue_len > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_window_chunk_respects_inflight_and_chunk_caps() {
        let range = plan_tcp_window_chunk(0, 65_536, 65_536, 0, 128_000, true)
            .expect("valid")
            .expect("some");
        assert_eq!(range.start, 0);
        assert_eq!(range.end, TCP_ENQUEUE_CHUNK_BYTES);

        let capped = plan_tcp_window_chunk(
            0,
            65_536,
            65_536,
            TCP_MAX_INFLIGHT_BYTES - 1024,
            128_000,
            true,
        )
        .expect("valid")
        .expect("some");
        assert_eq!(capped.end - capped.start, 1024);

        assert_eq!(
            plan_tcp_window_chunk(0, 100, 100, 101, 100, true),
            Err(NetPollError::QueueExceedsCapacity)
        );
        assert_eq!(
            plan_tcp_window_chunk(101, 100, 100, 0, 100, true),
            Err(NetPollError::OffsetOutOfBounds)
        );
    }

    #[test]
    fn hdr_payload_step_transitions_cleanly_from_header_to_payload() {
        let seg1 = plan_hdr_payload_step(0, 120, 20_000, 0, 65_536, TCP_ENQUEUE_CHUNK_BYTES, true)
            .expect("valid");
        assert_eq!(
            seg1,
            Some(ZeroCopySegment::Header(TcpSliceRange {
                start: 0,
                end: 120
            }))
        );

        let seg2 = plan_hdr_payload_step(
            120,
            120,
            20_000,
            120,
            65_536,
            TCP_ENQUEUE_CHUNK_BYTES - 120,
            true,
        )
        .expect("valid");
        assert_eq!(
            seg2,
            Some(ZeroCopySegment::Payload(TcpSliceRange {
                start: 0,
                end: TCP_ENQUEUE_CHUNK_BYTES - 120,
            }))
        );

        let done = plan_hdr_payload_step(20_120, 120, 20_000, 0, 65_536, 1024, true).expect("done");
        assert_eq!(done, None);
    }

    #[test]
    fn sporadic_snapshot_pacing_throttles_only_isolated_snapshots_during_p81_stream() {
        const _: () = assert!(P80_SPORADIC_SNAP_INFLIGHT_BYTES <= TCP_MAX_INFLIGHT_BYTES);
        assert_eq!(P80_SPORADIC_SNAP_INFLIGHT_BYTES, 11_680);

        let full = (TCP_MAX_INFLIGHT_BYTES, TCP_ENQUEUE_CHUNK_BYTES);
        let gentle = (
            P80_SPORADIC_SNAP_INFLIGHT_BYTES,
            P80_SPORADIC_SNAP_INFLIGHT_BYTES,
        );

        // Stream idle: always full unthrottled bursts.
        assert_eq!(select_p80_snapshot_pacing(false, 0, 1_000), full);
        assert_eq!(select_p80_snapshot_pacing(false, 1_000, 2_000), full);
        assert_eq!(select_p80_snapshot_pacing(false, 1_000, 1_100), full);

        // Active stream, sporadic (>= 500 ms gap): single 8*1460 B burst.
        assert_eq!(select_p80_snapshot_pacing(true, 0, 100), gentle);
        assert_eq!(
            select_p80_snapshot_pacing(true, 1_000, 1_000 + P80_SPORADIC_SNAP_IDLE_MS),
            gentle
        );
        assert_eq!(select_p80_snapshot_pacing(true, 1_000, 3_500), gentle);

        // Active stream, sustained snapshots (< 500 ms gap): full unthrottled bursts.
        assert_eq!(select_p80_snapshot_pacing(true, 1_000, 1_000), full);
        assert_eq!(select_p80_snapshot_pacing(true, 1_000, 1_100), full);
        assert_eq!(
            select_p80_snapshot_pacing(true, 1_000, 1_000 + P80_SPORADIC_SNAP_IDLE_MS - 1),
            full
        );

        // Saturating subtraction safety if clock moves backwards.
        assert_eq!(select_p80_snapshot_pacing(true, 5_000, 4_000), full);

        // Single-burst cap enforces 11,680 B max in-flight cleanly.
        let step = plan_hdr_payload_step_with_inflight(
            160,
            160,
            27_500,
            160,
            98_304,
            P80_SPORADIC_SNAP_INFLIGHT_BYTES,
            P80_SPORADIC_SNAP_INFLIGHT_BYTES,
            true,
        )
        .expect("gentle step");
        assert_eq!(
            step,
            Some(ZeroCopySegment::Payload(TcpSliceRange {
                start: 0,
                end: P80_SPORADIC_SNAP_INFLIGHT_BYTES - 160,
            }))
        );

        // Invalid inflight cap validation remains intact.
        assert_eq!(
            plan_hdr_payload_step_with_inflight(
                0,
                160,
                27_500,
                0,
                98_304,
                0,
                TCP_ENQUEUE_CHUNK_BYTES,
                true
            ),
            Err(NetPollError::InvalidInflightCap)
        );
        assert_eq!(
            plan_hdr_payload_step_with_inflight(
                0,
                160,
                27_500,
                0,
                98_304,
                TCP_MAX_INFLIGHT_BYTES + 1,
                TCP_ENQUEUE_CHUNK_BYTES,
                true
            ),
            Err(NetPollError::InvalidInflightCap)
        );
    }

    #[test]
    fn sporadic_frame_gap_tdm_yields_only_while_p81_busy_within_cap() {
        const _: () = assert!(P80_SPORADIC_YIELD_MAX_MS > 0);
        const _: () = assert!(P80_SPORADIC_YIELD_MAX_MS < P80_SPORADIC_SNAP_IDLE_MS);
        assert_eq!(P80_SPORADIC_YIELD_MAX_MS, 80);

        // Idle Port 81: never yield regardless of elapsed time.
        assert!(!should_yield_sporadic_p80_to_p81(false, 1_000, 1_000));
        assert!(!should_yield_sporadic_p80_to_p81(false, 1_000, 1_040));
        assert!(!should_yield_sporadic_p80_to_p81(false, 1_000, 2_000));

        // Busy Port 81 within 80 ms cap: yield so video frame finishes first.
        assert!(should_yield_sporadic_p80_to_p81(true, 1_000, 1_000));
        assert!(should_yield_sporadic_p80_to_p81(true, 1_000, 1_079));

        // Busy Port 81 at or beyond 80 ms cap: stop yielding (no starvation).
        assert!(!should_yield_sporadic_p80_to_p81(true, 1_000, 1_080));
        assert!(!should_yield_sporadic_p80_to_p81(true, 1_000, 1_500));

        // Clock rewind saturates elapsed to 0 (< 80 ms): yields safely.
        assert!(should_yield_sporadic_p80_to_p81(true, 5_000, 4_000));
    }

    #[test]
    fn burst_step_classifies_idle_backpressure_and_continue() {
        let idle = NetBurstSample {
            iface_had_work: false,
            poll_delay_zero: true,
            rx_queue_len: 0,
            can_accept_tx: true,
            tx_in_flight: false,
            wmm_tx_queue_len: 0,
        };
        assert_eq!(
            classify_net_burst_step(idle, POLL_NET_BURST_MAX_ITERS),
            Ok(NetBurstStep::IdleDone)
        );

        let bp = NetBurstSample {
            iface_had_work: true,
            poll_delay_zero: true,
            rx_queue_len: 0,
            can_accept_tx: true,
            tx_in_flight: true,
            wmm_tx_queue_len: WMM_TX_BACKPRESSURE_DEPTH,
        };
        assert_eq!(
            classify_net_burst_step(bp, POLL_NET_BURST_MAX_ITERS),
            Ok(NetBurstStep::BackpressureRepoll)
        );

        let active_rx = NetBurstSample {
            rx_queue_len: 1,
            ..bp
        };
        assert_eq!(
            classify_net_burst_step(active_rx, POLL_NET_BURST_MAX_ITERS),
            Ok(NetBurstStep::Continue)
        );

        let non_zero_delay = NetBurstSample {
            iface_had_work: false,
            poll_delay_zero: false,
            rx_queue_len: 2,
            can_accept_tx: true,
            tx_in_flight: false,
            wmm_tx_queue_len: 0,
        };
        assert_eq!(
            classify_net_burst_step(non_zero_delay, POLL_NET_BURST_MAX_ITERS),
            Ok(NetBurstStep::IdleDone)
        );

        assert_eq!(
            classify_net_burst_step(idle, 0),
            Err(NetPollError::ZeroIterationBudget)
        );
        assert!(should_flush_tx_burst(true, true, 0));
        assert!(should_flush_tx_burst(false, false, 1));
        assert!(!should_flush_tx_burst(false, true, 4));
    }

    #[test]
    fn ack_wait_idle_enqueue_peer_never_starves_active_peer() {
        assert_eq!(TCP_BATCH_SEGMENTS, 64);
        assert_eq!(TCP_MAX_INFLIGHT_BYTES, 91_264);
        assert_eq!(P80_P81_FAIR_BURST_BYTES, 11_680);

        // When both sockets have pending data, ownership alternates cleanly.
        let mut last = BurstTurn::Port81;
        for (expected, expected_chunk) in [
            (BurstTurn::Port80, P80_SUSTAINED_FAIR_BURST_BYTES),
            (BurstTurn::Port81, P80_P81_FAIR_BURST_BYTES),
            (BurstTurn::Port80, P80_SUSTAINED_FAIR_BURST_BYTES),
            (BurstTurn::Port81, P80_P81_FAIR_BURST_BYTES),
        ] {
            let plan = select_fair_p80_p81_burst(last, true, true, false);
            assert_eq!(
                plan,
                Some(FairBurstPlan {
                    turn: expected,
                    max_inflight_bytes: TCP_MAX_INFLIGHT_BYTES,
                    chunk_bytes: expected_chunk,
                })
            );
            last = expected;
        }

        // Idle-enqueue Port 80 (waiting on TCP ACKs) never starves active Port 81.
        for _ in 0..9 {
            let plan = select_fair_p80_p81_burst(BurstTurn::Port81, false, true, false);
            assert_eq!(
                plan,
                Some(FairBurstPlan {
                    turn: BurstTurn::Port81,
                    max_inflight_bytes: TCP_MAX_INFLIGHT_BYTES,
                    chunk_bytes: P80_P81_FAIR_BURST_BYTES,
                })
            );
        }

        // Symmetrically, idle-enqueue Port 81 never starves active Port 80.
        for _ in 0..9 {
            let plan = select_fair_p80_p81_burst(BurstTurn::Port80, true, false, false);
            assert_eq!(
                plan,
                Some(FairBurstPlan {
                    turn: BurstTurn::Port80,
                    max_inflight_bytes: TCP_MAX_INFLIGHT_BYTES,
                    chunk_bytes: P80_P81_FAIR_BURST_BYTES,
                })
            );
        }
    }

    #[test]
    fn sporadic_p80_yield_clears_p80_pending_so_p81_never_deadlocks() {
        assert_eq!(TCP_MAX_INFLIGHT_BYTES, 91_264);
        let tx_pending_and_can_send = true;

        // (a) Active 80 ms sporadic snapshot yield masks Port 80 out of p80_enqueue_pending
        // so Port 81 immediately wins the fair-burst decision with zero mutual deadlock.
        let yielding_a = p80_sporadic_snapshot_is_yielding(true, true, true, 1_000, 1_020);
        let p80_pending_a = tx_pending_and_can_send && !yielding_a;
        assert!(yielding_a);
        assert!(!p80_pending_a);
        assert_eq!(
            select_fair_p80_p81_burst(BurstTurn::Port81, p80_pending_a, true, false),
            Some(FairBurstPlan {
                turn: BurstTurn::Port81,
                max_inflight_bytes: TCP_MAX_INFLIGHT_BYTES,
                chunk_bytes: 11_680,
            })
        );

        // (b) Once the 80 ms yield expires, sporadic Port 80 is pending again and gets its 11,680 B burst.
        let yielding_b = p80_sporadic_snapshot_is_yielding(true, true, true, 1_000, 1_080);
        let p80_pending_b = tx_pending_and_can_send && !yielding_b;
        assert!(!yielding_b);
        assert!(p80_pending_b);
        assert_eq!(
            select_fair_p80_p81_burst(BurstTurn::Port81, p80_pending_b, true, true),
            Some(FairBurstPlan {
                turn: BurstTurn::Port80,
                max_inflight_bytes: P80_SPORADIC_SNAP_INFLIGHT_BYTES,
                chunk_bytes: 11_680,
            })
        );

        // (c) Sustained snapshots (sporadic == false), non-snapshot control responses
        // (is_snapshot == false), and idle Port 81 are never masked out of p80_enqueue_pending.
        assert!(!p80_sporadic_snapshot_is_yielding(
            true, false, true, 1_000, 1_020
        ));
        assert!(!p80_sporadic_snapshot_is_yielding(
            false, true, true, 1_000, 1_020
        ));
        assert!(!p80_sporadic_snapshot_is_yielding(
            true, true, false, 1_000, 1_020
        ));
    }

    #[test]
    fn superloop_tick_budget_defers_extra_bursts_after_55ms_housekeeping() {
        assert_eq!(SUPERLOOP_BURST_BUDGET_CYCLES, 38 * 240_000);
        assert!(superloop_tick_has_burst_budget(0));
        assert!(superloop_tick_has_burst_budget(20 * 240_000));
        assert!(superloop_tick_has_burst_budget(38 * 240_000 - 1));
        assert!(!superloop_tick_has_burst_budget(38 * 240_000));
        assert!(!superloop_tick_has_burst_budget(55 * 240_000));
        assert!(!superloop_tick_has_burst_budget(u32::MAX));

        assert!(superloop_tick_is_fresh_for_housekeeping(0));
        assert!(superloop_tick_is_fresh_for_housekeeping(2 * 240_000 - 1));
        assert!(!superloop_tick_is_fresh_for_housekeeping(2 * 240_000));
        assert!(!superloop_tick_is_fresh_for_housekeeping(10 * 240_000));
    }

    #[test]
    fn completion_timestamped_snapshot_pacing_flips_back_to_back_54kb_snapshots_to_sustained() {
        // Snapshot #1 starts at t=1_000 after >500 ms idle -> sporadic (11,680 B).
        let mut last_snap_activity_ms = 0u64;
        assert!(is_p80_snapshot_sporadic(true, last_snap_activity_ms, 1_000));
        last_snap_activity_ms = 1_000;
        // Without completion timestamping, t=1_815 - 1_000 == 815 >= 500 would
        // falsely classify Snapshot #2 as sporadic.
        assert!(is_p80_snapshot_sporadic(true, last_snap_activity_ms, 1_815));

        // Snapshot #1 transmits 54 KB over 800 ms and records completion at t=1_800.
        last_snap_activity_ms = 1_800;

        // Phase 3 back-to-back Snapshot #2 arrives 15 ms later (t=1_815):
        // completion-to-start gap is 15 ms (< 500 ms) -> sustained (false, 91,264 B)!
        assert!(!is_p80_snapshot_sporadic(
            true,
            last_snap_activity_ms,
            1_815
        ));
        assert_eq!(
            select_p80_snapshot_pacing(true, last_snap_activity_ms, 1_815),
            (TCP_MAX_INFLIGHT_BYTES, TCP_ENQUEUE_CHUNK_BYTES)
        );
        last_snap_activity_ms = 2_050; // Snapshot #2 completes

        // Phase 2 periodic loader sleeps ~1,440 ms after completion (t=3_490):
        // completion-to-start gap is 1,440 ms (>= 500 ms) -> sporadic (true, 11,680 B)!
        assert!(is_p80_snapshot_sporadic(true, last_snap_activity_ms, 3_490));
        assert_eq!(
            select_p80_snapshot_pacing(true, last_snap_activity_ms, 3_490),
            (
                P80_SPORADIC_SNAP_INFLIGHT_BYTES,
                P80_SPORADIC_SNAP_INFLIGHT_BYTES
            )
        );
    }

    #[test]
    fn sustained_p80_gets_2x_quantum_and_immediate_initial_burst_without_touching_phase2() {
        // 1. Sustained concurrent saturation (p80_pending && p81_pending && !sporadic):
        // Port 80 gets 2 * 11,680 = 23,360 B (2 A-MPDUs for /snapshot + /status),
        // while Port 81 keeps 11,680 B.
        assert_eq!(
            select_fair_p80_p81_burst(BurstTurn::Port81, true, true, false),
            Some(FairBurstPlan {
                turn: BurstTurn::Port80,
                max_inflight_bytes: TCP_MAX_INFLIGHT_BYTES,
                chunk_bytes: 2 * P80_P81_FAIR_BURST_BYTES,
            })
        );
        assert_eq!(
            select_fair_p80_p81_burst(BurstTurn::Port80, true, true, false),
            Some(FairBurstPlan {
                turn: BurstTurn::Port81,
                max_inflight_bytes: TCP_MAX_INFLIGHT_BYTES,
                chunk_bytes: P80_P81_FAIR_BURST_BYTES,
            })
        );

        // 2. Sporadic Phase 2 concurrent snapshot keeps gentle 11,680 B inflight + chunk.
        assert_eq!(
            select_fair_p80_p81_burst(BurstTurn::Port81, true, true, true),
            Some(FairBurstPlan {
                turn: BurstTurn::Port80,
                max_inflight_bytes: P80_SPORADIC_SNAP_INFLIGHT_BYTES,
                chunk_bytes: P80_P81_FAIR_BURST_BYTES,
            })
        );

        // 3. Initial HTTP parse enqueue (`sporadic && p81_tx_busy` peer mask):
        // When `!sporadic`, even if `last_turn == Port80` and `p81_tx_busy == true`,
        // initial parse unconditionally grants `11,680 B` on `BurstTurn::Port80`.
        for last_turn in [BurstTurn::Port80, BurstTurn::Port81] {
            let sporadic = false;
            let p81_tx_busy = true;
            assert_eq!(
                select_fair_p80_p81_burst(last_turn, true, sporadic && p81_tx_busy, sporadic),
                Some(FairBurstPlan {
                    turn: BurstTurn::Port80,
                    max_inflight_bytes: TCP_MAX_INFLIGHT_BYTES,
                    chunk_bytes: P80_P81_FAIR_BURST_BYTES,
                })
            );
        }

        // 4. Phase 2 vs Phase 3 `/status` activity spacing:
        // Phase 2 sleeps 700 ms (>= 500 ms) between `/status` and `/snapshot` -> sporadic.
        // Phase 3 polls `/status` pre-start and every 80 ms (< 500 ms) -> sustained from Snapshot #1.
        let status_done_ms = 5_000u64;
        assert!(is_p80_snapshot_sporadic(
            true,
            status_done_ms,
            status_done_ms + 700
        ));
        assert!(!is_p80_snapshot_sporadic(
            true,
            status_done_ms,
            status_done_ms + 80
        ));
    }
}
