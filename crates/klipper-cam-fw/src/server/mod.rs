//! Modularized Core 0 server state-machine modules and integration seams.
//!
//! Splits Port 80 control/OTA, Port 81 MJPEG streaming, Wi-Fi/ARP link
//! supervision, net-poll pacing, and zero-copy frame-pool traits into
//! host-testable `#![no_std]` leaf modules.

#![forbid(unsafe_code)]

pub mod frame_source;
pub mod net_poll;
pub mod port80;
pub mod port81;
pub mod wifi_arp;

pub use frame_source::{
    poll_fresh_snapshot_wait, should_send_next_stream_frame, FramePinInfo, FrameSource,
    FrameSourceError, ZeroCopyPoolPin, ZeroCopyPoolSource, SYNTHETIC_STREAM_INTERVAL_MS,
};
pub use net_poll::{
    classify_net_burst_step, is_p80_snapshot_sporadic, is_tx_backpressured,
    p80_sporadic_snapshot_is_yielding, plan_hdr_payload_step, plan_hdr_payload_step_with_inflight,
    plan_tcp_window_chunk, select_fair_p80_p81_burst, select_p80_snapshot_pacing,
    should_flush_tx_burst, should_yield_sporadic_p80_to_p81, superloop_tick_has_burst_budget,
    superloop_tick_is_fresh_for_housekeeping, BurstTurn, FairBurstPlan, NetBurstSample,
    NetBurstStep, NetPollError, TcpSliceRange, ZeroCopySegment, P80_P81_FAIR_BURST_BYTES,
    P80_SPORADIC_SNAP_IDLE_MS, P80_SPORADIC_SNAP_INFLIGHT_BYTES, P80_SPORADIC_YIELD_MAX_MS,
    P81_PIPELINE_LOW_WATER_BYTES, POLL_NET_BURST_MAX_ITERS, SUPERLOOP_BURST_BUDGET_CYCLES,
    SUPERLOOP_FRESH_HOUSEKEEPING_CYCLES, TCP_BATCH_SEGMENTS, TCP_ENQUEUE_CHUNK_BYTES,
    TCP_MAX_INFLIGHT_BYTES, TCP_MSS_BYTES, WMM_TX_BACKPRESSURE_DEPTH, ZERO_COPY_ENQUEUE_MAX_STEPS,
};
pub use port80::{
    compact_pipelined_rx, evaluate_p80_closing, evaluate_p80_keep_alive_idle,
    ota_headers_exceed_headroom, p80_ota_rx_expired, p80_tx_deadline_exceeded,
    should_close_p80_after_enqueue, should_execute_scheduled_reboot, should_reap_p80_idle,
    CloseOnlyKeepAlivePolicy, KeepAliveContext, P80IdleReapState, Port80CloseStep, Port80Error,
    Port80IdleDisposition, Port80KeepAlivePolicy, Port80PostTxAction, Port80WorkerState,
    OTA_REBOOT_FORCE_TIMEOUT_MS, P80_CLOSE_GRACE_MS, P80_IDLE_REAP_TIMEOUT_MS,
    P80_KEEPALIVE_IDLE_TIMEOUT_MS, P80_MAX_KEEPALIVE_REQUESTS, P80_OTA_RX_IDLE_TIMEOUT_MS,
    P80_OTA_RX_MAX_WALL_MS, P80_TX_IDLE_TIMEOUT_MS, P80_TX_MAX_WALL_MS, PORT80_SOCKET_COUNT,
};
pub use port81::{
    can_coalesce_next_p81_frame, evaluate_p81_owner_health, should_reap_p81_idle,
    Port81OwnerHealth, Port81OwnerSnapshot, Port81StreamProgress, Port81WorkerState,
    P81_CLOSE_GRACE_MS, P81_IDLE_REAP_TIMEOUT_MS, P81_TX_STALL_TIMEOUT_MS, PORT81_SOCKET_COUNT,
};
pub use wifi_arp::{
    evaluate_dhcp_wait, evaluate_wifi_disconnect, is_arp_announce_due, is_periodic_log_due,
    is_pwctrl_due, DhcpWaitAction, DhcpWaitCheck, SingleCoreCaptureSchedule, WifiArpError,
    WifiDisconnectAction, WifiDisconnectCheck, ARP_FAST_INTERVAL_MS, ARP_FAST_WINDOW_MS,
    ARP_STEADY_INTERVAL_MS, DHCP_WAIT_DIAG_INTERVAL_MS, DHCP_WAIT_WATCHDOG_MS,
    MAC_HW_STATS_INTERVAL_MS, PERIODIC_LOG_INTERVAL_MS, PWCTRL_MAX_INTERVAL_MS,
    PWCTRL_MIN_INTERVAL_MS, ROAM_HOME_GAP_MS, ROAM_MAX_CHANNEL, ROAM_SINGLE_CH_DWELL_MS,
    WIFI_DISCONNECT_WATCHDOG_MS, WIFI_RECONNECT_INTERVAL_MS,
};
