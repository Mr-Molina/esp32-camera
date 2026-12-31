//! Pure `#![no_std]` TCP sliding-window enqueue planner and network burst
//! pacing state machine.
//!
//! Extracted from `main.rs` so Port 80, Port 81, and `poll_net_burst` share
//! host-testable, zero-allocation framing and backpressure logic.

#![forbid(unsafe_code)]

/// Burst-budget pacing unit (`1460 B`) for standard no-option IPv4/TCP headers
/// (`1500 - 20 - 20`, not an MTU clamp).
pub const TCP_MSS_BYTES: usize = 1460;

/// Maximum unacknowledged TCP segments allowed in flight per socket.
pub const TCP_BATCH_SEGMENTS: usize = 24;

/// Maximum unacknowledged bytes allowed in a TCP send buffer (`35_040 B`,
/// `24 * 1460`, down from `91_264 B`), sized near the 32 KiB `POOL0` DCache to
/// bound socket window footprint during concurrent streaming (L-8).
pub const TCP_MAX_INFLIGHT_BYTES: usize = TCP_BATCH_SEGMENTS * TCP_MSS_BYTES;

/// Maximum bytes copied from PSRAM into a TCP send buffer per enqueue call
/// (`8 * TCP_MSS_BYTES = 11,680 B`, one full 8-subframe A-MPDU burst).
pub const TCP_ENQUEUE_CHUNK_BYTES: usize = 8 * TCP_MSS_BYTES;

const _: () = assert!(TCP_MAX_INFLIGHT_BYTES == 24 * TCP_MSS_BYTES);
const _: () = assert!(TCP_ENQUEUE_CHUNK_BYTES <= TCP_MAX_INFLIGHT_BYTES);

/// Minimum idle gap (`ms`) since the previous Port 80 snapshot start for a
/// concurrent snapshot during active Port 81 streaming to be treated as
/// sporadic background traffic (e.g., Klipper timelapse / Phase 2).
pub const P80_SPORADIC_SNAP_IDLE_MS: u64 = 500;

/// Single-burst in-flight and per-tick cap (`8 * TCP_MSS_BYTES = 11,680 B`,
/// one full 8-subframe A-MPDU burst) applied to sporadic background Port 80
/// snapshots while Port 81 streams live video.
pub const P80_SPORADIC_SNAP_INFLIGHT_BYTES: usize = 8 * TCP_MSS_BYTES;

/// Fair round-robin burst quantum (`8 * TCP_MSS_BYTES = 11,680 B`) shared by
/// Port 80 and Port 81 when both sockets have pending payload.
pub const P80_P81_FAIR_BURST_BYTES: usize = 8 * TCP_MSS_BYTES;

/// Hybrid sporadic yield window (`ms`). Sporadic Port 80 snapshots yield to
/// an active Port 81 stream frame for up to `80 ms` before falling back to
/// [`select_fair_p80_p81_burst`] fair round-robin burst interleaving.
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
/// the Wave 13E cache-warm sliding-window cap (`35,040 B`).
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

/// Selects `(max_inflight_bytes, chunk_bytes)` for a Port 80 `/snapshot` TX.
///
/// Caps sporadic snapshots to one full `8 * 1460 B` (`11,680 B`) 8-subframe
/// A-MPDU burst in flight when Port 81 streams live video and the snapshot
/// arrives after `>= P80_SPORADIC_SNAP_IDLE_MS` of snapshot idle (protecting
/// video cadence without half-burst A-MPDU tails). Uses the full `35,040 B`
/// in-flight window for sustained snapshot bursts (`< 500 ms` apart) or
/// whenever Port 81 is idle.
#[inline(always)]
#[must_use]
pub const fn select_p80_snapshot_pacing(
    p81_streaming: bool,
    last_snap_start_ms: u64,
    now_ms: u64,
) -> (usize, usize) {
    if p81_streaming
        && (last_snap_start_ms == 0
            || now_ms.saturating_sub(last_snap_start_ms) >= P80_SPORADIC_SNAP_IDLE_MS)
    {
        (
            P80_SPORADIC_SNAP_INFLIGHT_BYTES,
            P80_SPORADIC_SNAP_INFLIGHT_BYTES,
        )
    } else {
        (TCP_MAX_INFLIGHT_BYTES, TCP_ENQUEUE_CHUNK_BYTES)
    }
}

/// Socket owner for the next fair `8 * TCP_MSS_BYTES` (`11,680 B`) burst
/// during concurrent Port 80 snapshot and Port 81 stream transmission.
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

/// Selects the next fair `11,680 B` (`8 * 1460 B`) round-robin burst between
/// Port 80 and Port 81 so neither socket stalls the other.
///
/// When both sockets have pending bytes, ownership alternates relative to
/// `last_turn`. Sporadic Port 80 snapshots keep the single-burst
/// [`P80_SPORADIC_SNAP_INFLIGHT_BYTES`] (`11,680 B`) in-flight cap, while
/// sustained Port 80 and Port 81 share the cache-warm
/// [`TCP_MAX_INFLIGHT_BYTES`] (`35,040 B`) window. Returns `None` when both
/// sockets are idle.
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
    let max_inflight_bytes = match turn {
        BurstTurn::Port80 => p80_inflight,
        BurstTurn::Port81 => TCP_MAX_INFLIGHT_BYTES,
    };
    Some(FairBurstPlan {
        turn,
        max_inflight_bytes,
        chunk_bytes: P80_P81_FAIR_BURST_BYTES,
    })
}

/// Returns `true` when a sporadic Port 80 snapshot should defer enqueueing
/// while Port 81 is actively transmitting a stream frame, bounded to
/// [`P80_SPORADIC_YIELD_MAX_MS`] (`80 ms`) from `tx_started_ms`.
///
/// Sustained Port 80 snapshots bypass this guard and interleave directly via
/// [`select_fair_p80_p81_burst`].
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
        assert_eq!(TCP_MSS_BYTES, 1460);
        assert_eq!(TCP_BATCH_SEGMENTS, 24);
        assert_eq!(TCP_MAX_INFLIGHT_BYTES, 35_040);
        assert_eq!(TCP_ENQUEUE_CHUNK_BYTES, 11_680);
        assert_eq!(P80_P81_FAIR_BURST_BYTES, 11_680);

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
    fn fair_p80_p81_round_robin_replaces_80ms_sporadic_stall() {
        const _: () = assert!(P80_P81_FAIR_BURST_BYTES == 8 * 1460);
        const _: () = assert!(P80_SPORADIC_YIELD_MAX_MS == 80);
        const _: () = assert!(P80_P81_FAIR_BURST_BYTES <= TCP_MAX_INFLIGHT_BYTES);

        // Hybrid 80 ms sporadic yield boundary during active Port 81 TX.
        assert!(!should_yield_sporadic_p80_to_p81(false, 1_000, 1_000));
        assert!(should_yield_sporadic_p80_to_p81(true, 1_000, 1_000));
        assert!(should_yield_sporadic_p80_to_p81(true, 1_000, 1_079));
        assert!(!should_yield_sporadic_p80_to_p81(true, 1_000, 1_080));
        assert!(should_yield_sporadic_p80_to_p81(true, 5_000, 4_000));

        // Idle when neither socket has pending bytes.
        assert_eq!(
            select_fair_p80_p81_burst(BurstTurn::Port81, false, false, true),
            None
        );

        // Single active socket runs uncontended with 11,680 B burst chunk.
        assert_eq!(
            select_fair_p80_p81_burst(BurstTurn::Port81, true, false, false),
            Some(FairBurstPlan {
                turn: BurstTurn::Port80,
                max_inflight_bytes: TCP_MAX_INFLIGHT_BYTES,
                chunk_bytes: P80_P81_FAIR_BURST_BYTES,
            })
        );
        assert_eq!(
            select_fair_p80_p81_burst(BurstTurn::Port80, false, true, true),
            Some(FairBurstPlan {
                turn: BurstTurn::Port81,
                max_inflight_bytes: TCP_MAX_INFLIGHT_BYTES,
                chunk_bytes: P80_P81_FAIR_BURST_BYTES,
            })
        );

        // Concurrent Port 80 + Port 81 alternate cleanly in 11,680 B steps.
        let mut last = BurstTurn::Port81;
        let mut p80_off = 0usize;
        let mut p81_off = 0usize;
        let mut p80_turns = 0usize;
        let mut p81_turns = 0usize;
        let total = 28_000usize;
        for _ in 0..8 {
            let p80_pending = p80_off < total;
            let p81_pending = p81_off < total;
            let Some(plan) = select_fair_p80_p81_burst(last, p80_pending, p81_pending, true) else {
                break;
            };
            last = plan.turn;
            let step = plan_hdr_payload_step_with_inflight(
                match plan.turn {
                    BurstTurn::Port80 => p80_off,
                    BurstTurn::Port81 => p81_off,
                },
                0,
                total,
                0,
                TCP_MAX_INFLIGHT_BYTES,
                plan.max_inflight_bytes,
                plan.chunk_bytes,
                true,
            )
            .expect("valid plan")
            .expect("non-empty segment");
            let sent = match step {
                ZeroCopySegment::Header(r) | ZeroCopySegment::Payload(r) => r.end - r.start,
            };
            assert!(sent <= P80_P81_FAIR_BURST_BYTES);
            match plan.turn {
                BurstTurn::Port80 => {
                    assert_eq!(plan.max_inflight_bytes, P80_SPORADIC_SNAP_INFLIGHT_BYTES);
                    p80_off += sent;
                    p80_turns += 1;
                }
                BurstTurn::Port81 => {
                    assert_eq!(plan.max_inflight_bytes, TCP_MAX_INFLIGHT_BYTES);
                    p81_off += sent;
                    p81_turns += 1;
                }
            }
        }
        assert_eq!(p80_off, total);
        assert_eq!(p81_off, total);
        assert_eq!(p80_turns, 3);
        assert_eq!(p81_turns, 3);
    }

    #[test]
    fn ack_wait_idle_enqueue_peer_never_starves_active_peer() {
        // When both sockets have pending data, ownership alternates cleanly.
        let mut last = BurstTurn::Port81;
        for expected in [
            BurstTurn::Port80,
            BurstTurn::Port81,
            BurstTurn::Port80,
            BurstTurn::Port81,
        ] {
            let plan = select_fair_p80_p81_burst(last, true, true, false);
            assert_eq!(
                plan,
                Some(FairBurstPlan {
                    turn: expected,
                    max_inflight_bytes: TCP_MAX_INFLIGHT_BYTES,
                    chunk_bytes: P80_P81_FAIR_BURST_BYTES,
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
    fn sporadic_p80_yields_up_to_80ms_during_active_p81_while_sustained_interleaves() {
        assert_eq!(P80_SPORADIC_YIELD_MAX_MS, 80);
        assert!(should_yield_sporadic_p80_to_p81(true, 1_000, 1_000));
        assert!(should_yield_sporadic_p80_to_p81(true, 1_000, 1_079));
        assert!(!should_yield_sporadic_p80_to_p81(true, 1_000, 1_080));
        assert!(!should_yield_sporadic_p80_to_p81(false, 1_000, 1_010));
        assert!(should_yield_sporadic_p80_to_p81(true, 5_000, 4_000));
        assert_eq!(
            select_fair_p80_p81_burst(BurstTurn::Port81, true, true, false),
            Some(FairBurstPlan {
                turn: BurstTurn::Port80,
                max_inflight_bytes: TCP_MAX_INFLIGHT_BYTES,
                chunk_bytes: 11_680,
            })
        );
    }

    #[test]
    fn sporadic_p80_yield_clears_p80_pending_so_p81_never_deadlocks() {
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

        // (b) Once the 80 ms yield expires, Port 80 is pending again and alternates fairly.
        let yielding_b = p80_sporadic_snapshot_is_yielding(true, true, true, 1_000, 1_080);
        let p80_pending_b = tx_pending_and_can_send && !yielding_b;
        assert!(!yielding_b);
        assert!(p80_pending_b);
        assert_eq!(
            select_fair_p80_p81_burst(BurstTurn::Port81, p80_pending_b, true, false),
            Some(FairBurstPlan {
                turn: BurstTurn::Port80,
                max_inflight_bytes: TCP_MAX_INFLIGHT_BYTES,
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
}
