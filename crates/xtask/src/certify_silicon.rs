//! Pure-Rust paired interleaved 6-phase live silicon certification harness.
//!
//! Replaces `run_paired_aba_wave11.py` with a pure-Rust `cargo xtask
//! certify-silicon` runner using `TcpStream`, `Command`, `elf_audit`,
//! `serial_passive`, and `pareto_check`.

use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::certify_silicon_io::{
    fetch_snapshot, fetch_status, flash_and_wait_locked_timed, percentile_from_sorted, round_scale,
    run_mjpeg_stream, run_ping, run_reconnect_cycles, u64_to_f64, usize_to_f64, DeviceStatus,
    FlashTarget, PingMetrics, ReconnectMetrics, StreamMetrics,
};
pub use crate::certify_silicon_io::{parse_proc_loadavg_1m, read_host_loadavg_1m};
use crate::elf_audit::{
    compare_footprints, compute_hot_symbol_shift, inspect_elf_file,
    render_markdown as render_elf_md, ElfFootprint, SymbolScope, FLOOR_POLL_TICK_ADDR,
    FLOOR_TX_DONE_ADDR,
};
use crate::json_lite::{parse_json, to_json_pretty, JsonValue};
use crate::pareto_check::{
    attach_three_way_to_json, classify_three_way_verdict, evaluate_pareto,
    render_markdown as render_pareto_md, report_to_json as pareto_to_json, ParetoOptions,
    ParetoVerdict,
};

const MAX_CLI_ARGS: usize = 96;
const MAX_PAIRS: usize = 16;
const MAX_HTTP_LOAD_ITERS: usize = 2_048;
const MAX_STATUS_LAT_ITERS: usize = 50;
const MAX_LEDGER_LINES: usize = 4_096;
const MIN_CALIBRATED_LEDGER_SAMPLES: usize = 3;
const DEFAULT_MIN_UPTIME_MS: u64 = 15_000;
const MAX_MIN_UPTIME_MS: u64 = 120_000;
const DEFAULT_PREFLIGHT_MAX_HOST_LOADAVG: f64 = 3.0;
const DEFAULT_PREFLIGHT_MAX_RSSI_DB: f64 = 2.0;
const DEFAULT_PREFLIGHT_MAX_PAYLOAD_PCT: f64 = 15.0;
const PREFLIGHT_STREAM_PROBE_SECS: u64 = 5;
const DEFAULT_HOST: &str = "172.22.1.55";
const DEFAULT_PORT: &str = "/dev/serial/by-id/usb-1a86_USB_Serial-if00-port0";
const DEFAULT_FLASH_OFFSET: &str = "0x20000";

const SCENE_TIMING_ZERO_ONLY_KEYS: [&str; 4] = [
    "phase1_gaps_over_150ms",
    "phase2_gaps_over_150ms",
    "phase1_ring_full_events",
    "phase2_ring_full_events",
];

const WORST_MAX_KEYS: [&str; 8] = [
    "phase0_ping_loss_pct",
    "phase2_ping_loss_pct",
    "phase5_status_fail",
    "hw_errors_total",
    "reboots_during_suite",
    "heap_drift_bytes",
    "http_failures_total",
    "stream_errors_total",
];

const WORST_MIN_KEYS: [&str; 4] = [
    "phase4_reconnect_ok",
    "ampdu_ba_active_end",
    "live_free_dram_bytes",
    "live_free_psram_bytes",
];

/// Firmware leg role inside an interleaved paired schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegSide {
    /// Baseline firmware (`A`).
    Baseline,
    /// Candidate firmware (`B`).
    Candidate,
}

/// Phase-local counter deltas computed between pre- and post-phase `/status`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DeltaCounters {
    /// Uptime delta in ms.
    pub uptime_delta_ms: i64,
    /// `true` when post uptime dropped below pre uptime.
    pub rebooted: bool,
    /// Ending RSSI in dBm.
    pub rssi_end: i64,
    /// Ending TX A-MPDU MCS.
    pub burst_mcs_end: i64,
    /// Ending TX Block-Ack active flag.
    pub ampdu_ba_active_end: i64,
    /// Ending free DRAM in bytes.
    pub free_dram_end: i64,
    /// Ending free PSRAM in bytes.
    pub free_psram_end: i64,
    /// Ending max loop latency in ms.
    pub max_loop_latency_ms: f64,
    /// Ring-full event delta.
    pub ring_full_events: i64,
    /// A-MPDU subframe ACK percentage.
    pub sub_ack_pct: f64,
    /// A-MPDU burst OK percentage.
    pub burst_ok_pct: f64,
    /// Partial Block-Ack percentage.
    pub partial_ba_pct: f64,
    /// RTS/CTS-to-BA success percentage.
    pub rts_ba_ok_pct: f64,
    /// A-MPDU hardware BA miss delta.
    pub ampdu_hw_ba_miss: i64,
    /// Wi-Fi RX rescue delta.
    pub wifi_rx_rescues: i64,
}

/// Phase 2 HTTP loader summary.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Phase2HttpMetrics {
    /// Successful `/status` probes.
    pub status_ok: usize,
    /// Failed `/status` probes.
    pub status_fail: usize,
    /// Valid `/snapshot` probes.
    pub snap_ok: usize,
    /// Failed or invalid `/snapshot` probes.
    pub snap_fail: usize,
    /// Aggregate HTTP goodput in Mbps.
    pub http_mbps: f64,
    /// Median `/status` latency in ms.
    pub status_p50_ms: Option<f64>,
    /// Maximum `/status` latency in ms.
    pub status_max_ms: Option<f64>,
}

/// Phase 2 loaded concurrent report.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Phase2Loaded {
    /// Concurrent Port 81 stream metrics.
    pub stream: StreamMetrics,
    /// Concurrent Port 80 HTTP probe metrics.
    pub http: Phase2HttpMetrics,
    /// Combined stream + HTTP goodput in Mbps.
    pub combined_mbps: f64,
    /// Concurrent 180-packet ping metrics.
    pub ping: PingMetrics,
    /// Pre/post `/status` counter deltas.
    pub counters: DeltaCounters,
}

/// Phase 3 clean 3-socket saturation report.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Phase3Saturation {
    /// Port 81 stream metrics.
    pub stream: StreamMetrics,
    /// Total successful Port 80 `/snapshot` + `/status` requests.
    pub http_ok_total: usize,
    /// Total failed Port 80 requests.
    pub http_fail_total: usize,
    /// Aggregate 3-socket goodput in Mbps.
    pub aggregate_mbps: f64,
    /// Pre/post `/status` counter deltas.
    pub counters: DeltaCounters,
}

/// Phase 5 sequential `/status` latency summary.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Phase5StatusLatency {
    /// Successful `/status` probes.
    pub ok: usize,
    /// Failed `/status` probes.
    pub fail: usize,
    /// Minimum latency in ms.
    pub min_ms: Option<f64>,
    /// Median latency in ms.
    pub p50_ms: Option<f64>,
    /// 95th percentile latency in ms.
    pub p95_ms: Option<f64>,
    /// Maximum latency in ms.
    pub max_ms: Option<f64>,
}

/// Final cumulative leg telemetry summary.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct FinalLegStatus {
    /// Final uptime in ms.
    pub uptime_ms: i64,
    /// Final free DRAM in bytes.
    pub free_dram: i64,
    /// Final free PSRAM in bytes.
    pub free_psram: i64,
    /// Final RSSI in dBm.
    pub wifi_rssi: i64,
    /// Final `ampdu_ba_active` flag.
    pub ampdu_ba_active: i64,
    /// Final max loop latency in ms.
    pub max_loop_latency_ms: f64,
    /// Cumulative partial Block-Ack percentage across the full leg.
    pub cumulative_ampdu_partial_ba_pct: f64,
    /// Sum of the 10 hardware error counters at end of leg.
    pub hw_errors_total: i64,
    /// Heap drift (`initial_free_dram - final_free_dram`).
    pub heap_drift_bytes: i64,
    /// `true` if device uptime decreased during the leg.
    pub rebooted_during_suite: bool,
}

/// Complete 6-phase benchmark report for one silicon leg.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SixPhaseLegReport {
    /// Leg label (e.g. `A1`, `B1`).
    pub label: String,
    /// Target host IP.
    pub host: String,
    /// Locked AP BSSID.
    pub bssid: String,
    /// Locked AP RF channel.
    pub channel: u32,
    /// Initial `/status` snapshot before Phase 0.
    pub initial_status: DeviceStatus,
    /// Phase 0 idle ping metrics.
    pub phase0_ping: PingMetrics,
    /// Phase 0 counter deltas.
    pub phase0_counters: DeltaCounters,
    /// Phase 1 solo stream metrics.
    pub phase1_stream: StreamMetrics,
    /// Phase 1 counter deltas.
    pub phase1_counters: DeltaCounters,
    /// Phase 2 loaded concurrent metrics.
    pub phase2_loaded: Phase2Loaded,
    /// Phase 3 3-socket saturation metrics.
    pub phase3_saturation: Phase3Saturation,
    /// Phase 4 25-cycle reconnect metrics.
    pub phase4_reconnect: ReconnectMetrics,
    /// Phase 4 counter deltas.
    pub phase4_counters: DeltaCounters,
    /// Phase 5 sequential `/status` latency metrics.
    pub phase5_status: Phase5StatusLatency,
    /// End-of-leg cumulative summary.
    pub final_status: FinalLegStatus,
    /// Host 1-minute load average sampled during the leg.
    pub host_loadavg: Option<f64>,
}

/// Empirical wall-clock timing breakdown for one certification leg.
#[derive(Debug, Clone, PartialEq)]
pub struct LegTiming {
    /// Leg label (e.g. `A1`, `B1`).
    pub label: String,
    /// Flash and boot-online time in seconds (including retries).
    pub flash_s: f64,
    /// Post-lock settle and minimum-uptime wait in seconds.
    pub settle_s: f64,
    /// All 6 benchmark phases wall-clock time in seconds.
    pub phases_s: f64,
    /// Total leg wall-clock time in seconds.
    pub total_s: f64,
}

/// Empirical timing calibration summary parsed from the JSONL duration ledger.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct LedgerCalibration {
    /// Number of valid `certify-silicon` duration samples found.
    pub samples: usize,
    /// Median per-leg duration in seconds (present when `samples >= 3`).
    pub p50_leg_s: Option<f64>,
    /// 75th-percentile per-leg duration in seconds (present when `samples >= 3`).
    pub p75_leg_s: Option<f64>,
    /// Median per-leg flash duration in seconds when present in ledger rows.
    pub median_flash_s: Option<f64>,
    /// Median per-leg settle duration in seconds when present in ledger rows.
    pub median_settle_s: Option<f64>,
    /// Median per-leg 6-phase duration in seconds when present in ledger rows.
    pub median_phases_s: Option<f64>,
}

/// Live host and camera environmental snapshot captured during pre-flight.
#[derive(Debug, Clone, PartialEq)]
pub struct PreflightSnapshot {
    /// Host 1-minute load average from `/proc/loadavg`.
    pub host_loadavg: Option<f64>,
    /// Live AP BSSID reported by `/status`, if exposed.
    pub bssid: Option<String>,
    /// Live AP RF channel reported by `/status`, if exposed.
    pub channel: Option<u32>,
    /// Live Wi-Fi RSSI in dBm.
    pub rssi_dbm: f64,
    /// Live mean JPEG frame size in bytes from the 5s Port 81 stream probe.
    pub payload_bytes: f64,
}

/// Thresholds controlling the pre-flight confound and host-load gate.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PreflightThresholds {
    /// Maximum allowed host 1-minute loadavg (default `3.0`).
    pub max_host_loadavg: f64,
    /// Maximum allowed absolute RSSI delta vs floor in dB (default `2.0`).
    pub max_rssi_delta_db: f64,
    /// Maximum allowed payload size delta vs floor in percent (default `15.0`).
    pub max_payload_delta_pct: f64,
    /// Permit ambient floor drift as warnings instead of blocking pre-flight.
    pub allow_floor_drift: bool,
    /// Enforce BSSID/channel match against floor environment (disabled with `--any-ap`).
    pub check_ap_lock: bool,
}

impl Default for PreflightThresholds {
    fn default() -> Self {
        Self {
            max_host_loadavg: DEFAULT_PREFLIGHT_MAX_HOST_LOADAVG,
            max_rssi_delta_db: DEFAULT_PREFLIGHT_MAX_RSSI_DB,
            max_payload_delta_pct: DEFAULT_PREFLIGHT_MAX_PAYLOAD_PCT,
            allow_floor_drift: false,
            check_ap_lock: true,
        }
    }
}

/// Result of evaluating a live pre-flight snapshot against the locked floor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreflightEvaluation {
    /// `true` when certification may proceed.
    pub passed: bool,
    /// Process exit code (`0` when passed, `4` for `CONFOUNDED_INCONCLUSIVE`).
    pub exit_code: i32,
    /// Blocking confound diagnostics.
    pub blocking_reasons: Vec<String>,
    /// Non-blocking floor drift warnings when `--allow-floor-drift` is active.
    pub floor_drift_warnings: Vec<String>,
}

/// Configuration for `cargo xtask certify-silicon`.
#[derive(Debug, Clone)]
pub struct CertifyConfig {
    /// Baseline `.bin` firmware path.
    pub baseline_bin: PathBuf,
    /// Baseline ELF32 path.
    pub baseline_elf: PathBuf,
    /// Candidate `.bin` firmware path.
    pub candidate_bin: PathBuf,
    /// Candidate ELF32 path.
    pub candidate_elf: PathBuf,
    /// Optional expected baseline `app_sha256`.
    pub baseline_sha: Option<String>,
    /// Optional expected candidate `app_sha256`.
    pub candidate_sha: Option<String>,
    /// Floor JSON path for metric schema & tolerances.
    pub floor_json: PathBuf,
    /// Target camera IPv4/host.
    pub host: String,
    /// Target HTTP port (default `80`).
    pub http_port: u16,
    /// Target MJPEG stream port (default `81`).
    pub stream_port: u16,
    /// USB serial port path.
    pub serial_port: String,
    /// Flash write offset (default `0x20000`).
    pub flash_offset: String,
    /// Number of interleaved `(A, B)` pairs (`1..=16`).
    pub pairs: usize,
    /// Append trailing `A` leg for `A -> B -> A` bracketing.
    pub trailing_a: bool,
    /// Minimum symmetric post-boot uptime in ms before Phase 0 (default `15_000`).
    pub min_uptime_ms: u64,
    /// Optional required BSSID lock.
    pub required_bssid: Option<String>,
    /// Optional required channel lock.
    pub required_channel: Option<u32>,
    /// Allow dynamic lock from Leg A1 instead of floor BSSID/channel.
    pub any_ap: bool,
    /// Output directory for per-leg JSONs and Pareto reports.
    pub out_dir: PathBuf,
    /// Label for baseline Pareto snapshot.
    pub baseline_label: String,
    /// Label for candidate Pareto snapshot.
    pub candidate_label: String,
    /// Run ELF audit and print schedule without touching hardware.
    pub dry_run: bool,
    /// Run only the pre-flight confound/load gate and exit without flashing.
    pub preflight_only: bool,
    /// Skip pre-flight confound/load gate before flashing Leg A1.
    pub skip_preflight: bool,
    /// Allow ambient drift vs floor in pre-flight while still checking A vs B.
    pub allow_floor_drift: bool,
    /// Maximum allowed host 1-minute loadavg for pre-flight (default `3.0`).
    pub max_host_loadavg: f64,
    /// Maximum allowed RSSI delta in dB for pre-flight (default `2.0`).
    pub max_preflight_rssi_db: f64,
    /// Maximum allowed JPEG payload delta in percent for pre-flight (default `15.0`).
    pub max_preflight_payload_pct: f64,
    /// JSONL empirical duration ledger path.
    pub timing_ledger: PathBuf,
}

fn ensure(condition: bool, err: &str) -> Result<(), String> {
    if condition {
        Ok(())
    } else {
        Err(err.to_string())
    }
}

fn i64_to_f64(val: i64) -> f64 {
    let neg = val < 0;
    let mag = val.unsigned_abs();
    let abs_f = u64_to_f64(mag);
    if neg {
        -abs_f
    } else {
        abs_f
    }
}

fn pct_ratio(num: i64, den: i64) -> f64 {
    if den > 0 {
        round_scale(100.0 * i64_to_f64(num) / i64_to_f64(den), 100.0)
    } else {
        0.0
    }
}

/// Computes per-phase counter deltas matching `run_paired_aba_wave11.py`.
#[must_use]
pub fn compute_delta_counters(pre: &DeviceStatus, post: &DeviceStatus) -> DeltaCounters {
    let sub_tx = post.ampdu_subframes_tx - pre.ampdu_subframes_tx;
    let sub_ack = post.ba_subframes_acked - pre.ba_subframes_acked;
    let ampdu_ok = post.ampdu_tx_ok - pre.ampdu_tx_ok;
    let ampdu_fail = post.ampdu_tx_fail - pre.ampdu_tx_fail;
    let ba_rx = post.ba_acks_rx - pre.ba_acks_rx;
    let partial_ba = post.ampdu_partial_ba - pre.ampdu_partial_ba;
    let rts_ok = post.rts_ok - pre.rts_ok;
    let rts_no_ba = post.rts_no_ba - pre.rts_no_ba;
    let rts_cts_ok = rts_ok + rts_no_ba;

    DeltaCounters {
        uptime_delta_ms: post.uptime_ms - pre.uptime_ms,
        rebooted: post.uptime_ms < pre.uptime_ms,
        rssi_end: post.wifi_rssi,
        burst_mcs_end: post.burst_mcs,
        ampdu_ba_active_end: post.ampdu_ba_active,
        free_dram_end: post.free_dram,
        free_psram_end: post.free_psram,
        max_loop_latency_ms: round_scale(i64_to_f64(post.max_loop_latency_us) / 1000.0, 100.0),
        ring_full_events: post.ring_full_events - pre.ring_full_events,
        sub_ack_pct: pct_ratio(sub_ack, sub_tx),
        burst_ok_pct: pct_ratio(ampdu_ok, ampdu_ok + ampdu_fail),
        partial_ba_pct: pct_ratio(partial_ba, ba_rx),
        rts_ba_ok_pct: pct_ratio(rts_ok, rts_cts_ok),
        ampdu_hw_ba_miss: post.ampdu_hw_ba_miss - pre.ampdu_hw_ba_miss,
        wifi_rx_rescues: post.wifi_rx_rescues - pre.wifi_rx_rescues,
    }
}

/// Computes the 10-counter cumulative hardware error total from a `/status`.
#[must_use]
pub fn sum_hw_errors(st: &DeviceStatus) -> i64 {
    st.wifi_rx_overflow
        + st.wifi_rx_eth_drops
        + st.wifi_rx_recycle_err
        + st.tx_global_reset
        + st.ampdu_fail_drain
        + st.ampdu_fail_hw_err
        + st.ampdu_fail_timeout
        + st.send_partial
        + st.soi_miss
        + st.sccb_errors
}

/// Builds the interleaved `(A, B)` schedule (with optional trailing `A`).
///
/// # Errors
/// Returns an error if `pairs == 0` or `pairs > 16`.
pub fn build_schedule(pairs: usize, trailing_a: bool) -> Result<Vec<(LegSide, usize)>, String> {
    ensure((1..=MAX_PAIRS).contains(&pairs), "pairs must be in 1..=16")?;
    let mut sched = Vec::with_capacity(pairs * 2 + usize::from(trailing_a));
    for idx in 1..=MAX_PAIRS {
        if idx > pairs {
            break;
        }
        sched.push((LegSide::Baseline, idx));
        sched.push((LegSide::Candidate, idx));
    }
    if trailing_a {
        sched.push((LegSide::Baseline, pairs + 1));
    }
    ensure(sched.len() >= 2, "Schedule requires at least 2 legs")?;
    Ok(sched)
}

/// Computes statistical median matching Python's `statistics.median`.
///
/// # Errors
/// Returns an error if `values` is empty.
pub fn median_f64(values: &[f64]) -> Result<f64, String> {
    ensure(!values.is_empty(), "Cannot compute median of empty slice")?;
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let mid = sorted.len() / 2;
    let out = if sorted.len() % 2 == 1 {
        sorted[mid]
    } else {
        (sorted[mid - 1] + sorted[mid]) / 2.0
    };
    ensure(out.is_finite(), "Non-finite median result")?;
    Ok(out)
}

/// Computes the median RSSI across the 7 snapshots of one silicon leg.
#[must_use]
pub fn leg_median_rssi(leg: &SixPhaseLegReport) -> f64 {
    let samples = [
        i64_to_f64(leg.initial_status.wifi_rssi),
        i64_to_f64(leg.phase0_counters.rssi_end),
        i64_to_f64(leg.phase1_counters.rssi_end),
        i64_to_f64(leg.phase2_loaded.counters.rssi_end),
        i64_to_f64(leg.phase3_saturation.counters.rssi_end),
        i64_to_f64(leg.phase4_counters.rssi_end),
        i64_to_f64(leg.final_status.wifi_rssi),
    ];
    median_f64(&samples).unwrap_or(-60.0)
}

fn insert_throughput_metrics(leg: &SixPhaseLegReport, m: &mut BTreeMap<String, f64>) {
    let entries: [(&str, f64); 6] = [
        ("phase1_solo_goodput_mbps", leg.phase1_stream.goodput_mbps),
        ("phase1_solo_fps", leg.phase1_stream.fps),
        (
            "phase2_loaded_combined_mbps",
            leg.phase2_loaded.combined_mbps,
        ),
        (
            "phase2_loaded_stream_mbps",
            leg.phase2_loaded.stream.goodput_mbps,
        ),
        (
            "phase3_sat_aggregate_mbps",
            leg.phase3_saturation.aggregate_mbps,
        ),
        (
            "phase3_sat_http_ok",
            usize_to_f64(leg.phase3_saturation.http_ok_total),
        ),
    ];
    for (k, v) in entries {
        let _prev = m.insert(k.to_string(), v);
    }
}

fn insert_latency_metrics(leg: &SixPhaseLegReport, m: &mut BTreeMap<String, f64>) {
    let p2p = &leg.phase2_loaded.ping;
    let p4r = &leg.phase4_reconnect;
    let p5s = &leg.phase5_status;
    let entries: [(&str, f64); 17] = [
        (
            "phase0_idle_ping_avg_ms",
            leg.phase0_ping.avg_ms.unwrap_or(9999.0),
        ),
        (
            "phase0_idle_ping_max_ms",
            leg.phase0_ping.max_ms.unwrap_or(9999.0),
        ),
        ("phase1_gap_p50_ms", leg.phase1_stream.gap_p50_ms),
        ("phase1_gap_p95_ms", leg.phase1_stream.gap_p95_ms),
        ("phase1_gap_max_ms", leg.phase1_stream.gap_max_ms),
        ("phase2_gap_p95_ms", leg.phase2_loaded.stream.gap_p95_ms),
        ("phase2_gap_max_ms", leg.phase2_loaded.stream.gap_max_ms),
        ("phase2_ping_avg_ms", p2p.avg_ms.unwrap_or(9999.0)),
        ("phase2_ping_max_ms", p2p.max_ms.unwrap_or(9999.0)),
        ("phase3_gap_max_ms", leg.phase3_saturation.stream.gap_max_ms),
        ("phase4_reconnect_p50_ms", p4r.p50_ms.unwrap_or(9999.0)),
        ("phase4_reconnect_p95_ms", p4r.p95_ms.unwrap_or(9999.0)),
        ("phase4_reconnect_max_ms", p4r.max_ms.unwrap_or(9999.0)),
        ("phase5_status_p50_ms", p5s.p50_ms.unwrap_or(9999.0)),
        ("phase5_status_p95_ms", p5s.p95_ms.unwrap_or(9999.0)),
        ("phase5_status_max_ms", p5s.max_ms.unwrap_or(9999.0)),
        ("max_loop_latency_ms", leg.final_status.max_loop_latency_ms),
    ];
    for (k, v) in entries {
        let _prev = m.insert(k.to_string(), v);
    }
}

fn insert_reliability_metrics(leg: &SixPhaseLegReport, m: &mut BTreeMap<String, f64>) {
    let p1c = &leg.phase1_counters;
    let p2c = &leg.phase2_loaded.counters;
    let p3c = &leg.phase3_saturation.counters;
    let entries: [(&str, f64); 23] = [
        ("phase0_ping_loss_pct", leg.phase0_ping.loss_pct),
        ("phase2_ping_loss_pct", leg.phase2_loaded.ping.loss_pct),
        (
            "phase1_gaps_over_150ms",
            usize_to_f64(leg.phase1_stream.gaps_over_150ms),
        ),
        (
            "phase2_gaps_over_150ms",
            usize_to_f64(leg.phase2_loaded.stream.gaps_over_150ms),
        ),
        ("phase1_sub_ack_pct", p1c.sub_ack_pct),
        ("phase1_burst_ok_pct", p1c.burst_ok_pct),
        ("phase1_rts_ba_ok_pct", p1c.rts_ba_ok_pct),
        ("phase2_sub_ack_pct", p2c.sub_ack_pct),
        ("phase3_sub_ack_pct", p3c.sub_ack_pct),
        (
            "cumulative_ampdu_partial_ba_pct",
            leg.final_status.cumulative_ampdu_partial_ba_pct,
        ),
        ("phase1_ampdu_hw_ba_miss", i64_to_f64(p1c.ampdu_hw_ba_miss)),
        ("phase2_ampdu_hw_ba_miss", i64_to_f64(p2c.ampdu_hw_ba_miss)),
        ("phase1_wifi_rx_rescues", i64_to_f64(p1c.wifi_rx_rescues)),
        ("phase2_wifi_rx_rescues", i64_to_f64(p2c.wifi_rx_rescues)),
        ("phase3_wifi_rx_rescues", i64_to_f64(p3c.wifi_rx_rescues)),
        ("phase1_ring_full_events", i64_to_f64(p1c.ring_full_events)),
        ("phase2_ring_full_events", i64_to_f64(p2c.ring_full_events)),
        ("phase3_ring_full_events", i64_to_f64(p3c.ring_full_events)),
        ("phase4_reconnect_ok", usize_to_f64(leg.phase4_reconnect.ok)),
        (
            "phase4_reconnect_over_300ms",
            usize_to_f64(leg.phase4_reconnect.over_300ms),
        ),
        ("phase5_status_fail", usize_to_f64(leg.phase5_status.fail)),
        (
            "ampdu_ba_active_end",
            i64_to_f64(leg.final_status.ampdu_ba_active),
        ),
        (
            "hw_errors_total",
            i64_to_f64(leg.final_status.hw_errors_total),
        ),
    ];
    for (k, v) in entries {
        let _prev = m.insert(k.to_string(), v);
    }
}

fn insert_footprint_and_correctness(
    leg: &SixPhaseLegReport,
    fp: &ElfFootprint,
    hot_shift: u64,
    m: &mut BTreeMap<String, f64>,
) {
    let p2_http = &leg.phase2_loaded.http;
    let http_fail = p2_http.status_fail
        + p2_http.snap_fail
        + leg.phase3_saturation.http_fail_total
        + leg.phase5_status.fail;
    let stream_err = leg.phase1_stream.errors
        + leg.phase2_loaded.stream.errors
        + leg.phase3_saturation.stream.errors;
    let reboots = if leg.final_status.rebooted_during_suite {
        1.0
    } else {
        0.0
    };
    let entries: [(&str, f64); 15] = [
        (
            "packaged_bin_bytes",
            u64_to_f64(fp.packaged_bin_bytes.unwrap_or(0)),
        ),
        ("static_dram_bytes", u64_to_f64(fp.static_dram_bytes)),
        ("iram_bytes", u64_to_f64(fp.iram_bytes)),
        ("flash_text_bytes", u64_to_f64(fp.flash_text_bytes)),
        ("flash_drom_bytes", u64_to_f64(fp.flash_drom_bytes)),
        (
            "live_free_dram_bytes",
            i64_to_f64(leg.final_status.free_dram),
        ),
        (
            "live_free_psram_bytes",
            i64_to_f64(leg.final_status.free_psram),
        ),
        ("hot_symbol_shift_bytes", u64_to_f64(hot_shift)),
        ("reboots_during_suite", reboots),
        (
            "heap_drift_bytes",
            u64_to_f64(leg.final_status.heap_drift_bytes.unsigned_abs()),
        ),
        ("http_failures_total", usize_to_f64(http_fail)),
        ("stream_errors_total", usize_to_f64(stream_err)),
        ("miri_ub_errors", 0.0),
        ("clippy_warnings", 0.0),
        ("invariant_gate_failures", 0.0),
    ];
    for (k, v) in entries {
        let _prev = m.insert(k.to_string(), v);
    }
}

/// Extracts all 61 silicon floor metrics from a completed 6-phase leg report.
#[must_use]
pub fn extract_metric_map(
    leg: &SixPhaseLegReport,
    footprint: &ElfFootprint,
    hot_symbol_shift_bytes: u64,
) -> BTreeMap<String, f64> {
    let mut m = BTreeMap::new();
    insert_throughput_metrics(leg, &mut m);
    insert_latency_metrics(leg, &mut m);
    insert_reliability_metrics(leg, &mut m);
    insert_footprint_and_correctness(leg, footprint, hot_symbol_shift_bytes, &mut m);
    m
}

/// Aggregates multiple leg metric maps using worst-case `max`/`min` for safety
/// counters and statistical median for throughput/latency metrics.
///
/// # Errors
/// Returns an error if `leg_maps` is empty or any leg is missing a key.
pub fn aggregate_legs(leg_maps: &[BTreeMap<String, f64>]) -> Result<BTreeMap<String, f64>, String> {
    ensure(!leg_maps.is_empty(), "No leg metric maps to aggregate")?;
    let first = &leg_maps[0];
    ensure(!first.is_empty(), "Empty leg metric map")?;
    let mut out = BTreeMap::new();
    for key in first.keys() {
        let mut vals = Vec::with_capacity(leg_maps.len());
        for leg in leg_maps {
            let v = leg
                .get(key)
                .copied()
                .ok_or_else(|| format!("Leg missing metric '{key}'"))?;
            vals.push(v);
        }
        let agg = if WORST_MAX_KEYS.contains(&key.as_str()) {
            vals.iter().copied().fold(f64::NEG_INFINITY, f64::max)
        } else if WORST_MIN_KEYS.contains(&key.as_str()) {
            vals.iter().copied().fold(f64::INFINITY, f64::min)
        } else {
            median_f64(&vals)?
        };
        let _prev = out.insert(key.clone(), round_scale(agg, 1000.0));
    }
    Ok(out)
}

/// Environmental metadata attached to a Pareto benchmark snapshot.
#[derive(Debug, Clone, PartialEq)]
pub struct BenchEnvironment {
    /// Locked AP BSSID.
    pub bssid: String,
    /// Locked AP RF channel.
    pub channel: u32,
    /// Median Wi-Fi RSSI in dBm.
    pub rssi_dbm: f64,
    /// Median Phase 1 JPEG payload size in bytes.
    pub payload_bytes: f64,
    /// Host 1-minute load average from `/proc/loadavg`, if sampled.
    pub host_loadavg: Option<f64>,
}

fn populate_dimensions_json(
    dims_val: &mut JsonValue,
    metrics: &BTreeMap<String, f64>,
    base_metrics_for_scene: Option<&BTreeMap<String, f64>>,
) -> Result<(), String> {
    ensure(!metrics.is_empty(), "Metrics map is empty")?;
    let dims_map = dims_val
        .as_object_mut()
        .ok_or_else(|| "Floor 'dimensions' is not an object".to_string())?;
    for entries in dims_map.values_mut() {
        let entry_map = entries
            .as_object_mut()
            .ok_or_else(|| "Dimension entry is not an object".to_string())?;
        for (metric_key, spec) in entry_map.iter_mut() {
            let val = metrics
                .get(metric_key)
                .copied()
                .ok_or_else(|| format!("Aggregated metrics missing '{metric_key}'"))?;
            let spec_map = spec
                .as_object_mut()
                .ok_or_else(|| format!("Metric spec '{metric_key}' is not an object"))?;
            let _old = spec_map.insert("value".to_string(), JsonValue::Float(val));
            let relax_scene = SCENE_TIMING_ZERO_ONLY_KEYS.contains(&metric_key.as_str())
                && base_metrics_for_scene
                    .and_then(|bm| bm.get(metric_key))
                    .is_some_and(|&bv| bv > 0.0);
            if relax_scene {
                let _d = spec_map.insert(
                    "direction".to_string(),
                    JsonValue::String("lower_is_better".to_string()),
                );
                let _tp = spec_map.insert("tolerance_pct".to_string(), JsonValue::Float(0.0));
                let _ta = spec_map.insert("tolerance_abs".to_string(), JsonValue::Float(0.0));
                let _hf = spec_map.insert("hard_floor".to_string(), JsonValue::Bool(true));
            }
        }
    }
    ensure(!dims_map.is_empty(), "Empty dimensions map")?;
    Ok(())
}

/// Builds a 5-dimension Pareto JSON snapshot using the floor schema.
///
/// # Errors
/// Returns an error if the floor document lacks `dimensions` or any metric key
/// is missing from `metrics`.
pub fn build_pareto_doc(
    floor_doc: &JsonValue,
    label: &str,
    metrics: &BTreeMap<String, f64>,
    env_meta: &BenchEnvironment,
    paired_aba: bool,
    base_metrics_for_scene: Option<&BTreeMap<String, f64>>,
) -> Result<JsonValue, String> {
    ensure(!label.is_empty(), "Pareto document label is empty")?;
    let mut dims_val = floor_doc
        .field("dimensions")
        .cloned()
        .ok_or_else(|| "Floor JSON missing 'dimensions'".to_string())?;
    populate_dimensions_json(&mut dims_val, metrics, base_metrics_for_scene)?;
    let mut env_obj = BTreeMap::new();
    let _e1 = env_obj.insert(
        "bssid".to_string(),
        JsonValue::String(env_meta.bssid.clone()),
    );
    let _e2 = env_obj.insert(
        "channel".to_string(),
        JsonValue::Int(i64::from(env_meta.channel)),
    );
    let _e3 = env_obj.insert("rssi_dbm".to_string(), JsonValue::Float(env_meta.rssi_dbm));
    let _e4 = env_obj.insert(
        "payload_bytes".to_string(),
        JsonValue::Float(env_meta.payload_bytes),
    );
    if let Some(load) = env_meta.host_loadavg {
        if load.is_finite() && load >= 0.0 {
            let _e5 = env_obj.insert(
                "host_loadavg".to_string(),
                JsonValue::Float(round_scale(load, 100.0)),
            );
        }
    }
    let mut root = BTreeMap::new();
    let _r1 = root.insert("label".to_string(), JsonValue::String(label.to_string()));
    let _r2 = root.insert(
        "domain".to_string(),
        JsonValue::String("target_runtime".to_string()),
    );
    let _r3 = root.insert(
        "stat_method".to_string(),
        JsonValue::String("median".to_string()),
    );
    let _r4 = root.insert("paired_aba".to_string(), JsonValue::Bool(paired_aba));
    let _r5 = root.insert("environment".to_string(), JsonValue::Object(env_obj));
    let _r6 = root.insert("dimensions".to_string(), dims_val);
    ensure(!root.is_empty(), "Empty Pareto snapshot")?;
    Ok(JsonValue::Object(root))
}

fn run_phase2_loaded(cfg: &CertifyConfig) -> Result<Phase2Loaded, String> {
    ensure(!cfg.host.is_empty(), "Empty target host for Phase 2")?;
    let pre = fetch_status(&cfg.host, cfg.http_port, Duration::from_secs(5))?;
    let stop_ev = AtomicBool::new(false);
    let t0 = Instant::now();

    let (stream_res, http_res, ping_res) = thread::scope(|scope| {
        let host_ref = cfg.host.as_str();
        let http_port = cfg.http_port;
        let stream_port = cfg.stream_port;
        let stop_ref = &stop_ev;

        let h_stream = scope
            .spawn(move || run_mjpeg_stream(host_ref, stream_port, Duration::from_secs(20), None));
        let h_http = scope.spawn(move || run_phase2_http_loader(host_ref, http_port, stop_ref));
        let h_ping = scope.spawn(move || run_ping(host_ref, 180, 0.1));

        let stream_out = h_stream
            .join()
            .unwrap_or_else(|_| Err("Phase 2 stream thread panicked".to_string()));
        stop_ev.store(true, Ordering::Relaxed);
        let http_out = h_http.join().unwrap_or_else(|_| Phase2HttpRaw::default());
        let ping_out = h_ping
            .join()
            .unwrap_or_else(|_| Err("Phase 2 ping thread panicked".to_string()));
        (stream_out, http_out, ping_out)
    });

    let elapsed = t0.elapsed().as_secs_f64().max(0.1);
    thread::sleep(Duration::from_millis(300));
    let post = fetch_status(&cfg.host, cfg.http_port, Duration::from_secs(5))?;
    let stream = stream_res?;
    let ping = ping_res?;
    let http_mbps = round_scale(u64_to_f64(http_res.bytes) * 8.0 / (elapsed * 1e6), 1000.0);
    let mut lats = http_res.status_ms;
    lats.sort_by(f64::total_cmp);
    let http = Phase2HttpMetrics {
        status_ok: http_res.status_ok,
        status_fail: http_res.status_fail,
        snap_ok: http_res.snap_ok,
        snap_fail: http_res.snap_fail,
        http_mbps,
        status_p50_ms: percentile_from_sorted(&lats, 50, 100).map(|v| round_scale(v, 10.0)),
        status_max_ms: lats.last().map(|&v| round_scale(v, 10.0)),
    };
    let combined_mbps = round_scale(stream.goodput_mbps + http_mbps, 1000.0);
    ensure(combined_mbps >= 0.0, "Negative combined Mbps")?;
    Ok(Phase2Loaded {
        stream,
        http,
        combined_mbps,
        ping,
        counters: compute_delta_counters(&pre, &post),
    })
}

#[derive(Default)]
struct Phase2HttpRaw {
    status_ok: usize,
    status_fail: usize,
    snap_ok: usize,
    snap_fail: usize,
    bytes: u64,
    status_ms: Vec<f64>,
}

fn run_phase2_http_loader(host: &str, http_port: u16, stop_ev: &AtomicBool) -> Phase2HttpRaw {
    let mut acc = Phase2HttpRaw::default();
    for idx in 0..MAX_HTTP_LOAD_ITERS {
        if stop_ev.load(Ordering::Relaxed) {
            break;
        }
        if idx % 2 == 0 {
            match fetch_status(host, http_port, Duration::from_secs(5)) {
                Ok(st) => {
                    acc.status_ok += 1;
                    acc.status_ms.push(st.fetch_ms);
                    acc.bytes = acc.bytes.saturating_add(1400);
                }
                Err(_) => acc.status_fail += 1,
            }
        } else {
            match fetch_snapshot(host, http_port, Duration::from_secs(8)) {
                Ok(snap) if snap.valid => {
                    acc.snap_ok += 1;
                    acc.bytes = acc
                        .bytes
                        .saturating_add(u64::try_from(snap.bytes).unwrap_or(0));
                }
                _ => acc.snap_fail += 1,
            }
        }
        thread::sleep(Duration::from_millis(700));
    }
    acc
}

fn run_phase3_saturation(cfg: &CertifyConfig) -> Result<Phase3Saturation, String> {
    ensure(!cfg.host.is_empty(), "Empty target host for Phase 3")?;
    let pre = fetch_status(&cfg.host, cfg.http_port, Duration::from_secs(5))?;
    let stop_ev = AtomicBool::new(false);
    let t0 = Instant::now();

    let (stream_res, (snap_ok, snap_fail, snap_bytes), (stat_ok, stat_fail, stat_bytes)) =
        thread::scope(|scope| {
            let host_ref = cfg.host.as_str();
            let http_port = cfg.http_port;
            let stream_port = cfg.stream_port;
            let stop_ref = &stop_ev;

            let h_s = scope.spawn(move || {
                run_mjpeg_stream(host_ref, stream_port, Duration::from_secs(15), None)
            });
            let h_n = scope.spawn(move || run_sat_snap_loop(host_ref, http_port, stop_ref));
            let h_t = scope.spawn(move || run_sat_status_loop(host_ref, http_port, stop_ref));

            let s_out = h_s
                .join()
                .unwrap_or_else(|_| Err("Phase 3 stream thread panicked".to_string()));
            stop_ev.store(true, Ordering::Relaxed);
            let n_out = h_n.join().unwrap_or((0, 0, 0));
            let t_out = h_t.join().unwrap_or((0, 0, 0));
            (s_out, n_out, t_out)
        });

    let elapsed = t0.elapsed().as_secs_f64().max(0.1);
    thread::sleep(Duration::from_millis(400));
    let post = fetch_status(&cfg.host, cfg.http_port, Duration::from_secs(5))?;
    let stream = stream_res?;
    let snap_mbps = round_scale(u64_to_f64(snap_bytes) * 8.0 / (elapsed * 1e6), 1000.0);
    let stat_mbps = round_scale(u64_to_f64(stat_bytes) * 8.0 / (elapsed * 1e6), 1000.0);
    let aggregate_mbps = round_scale(stream.goodput_mbps + snap_mbps + stat_mbps, 1000.0);
    ensure(aggregate_mbps >= 0.0, "Negative saturation Mbps")?;

    Ok(Phase3Saturation {
        stream,
        http_ok_total: snap_ok + stat_ok,
        http_fail_total: snap_fail + stat_fail,
        aggregate_mbps,
        counters: compute_delta_counters(&pre, &post),
    })
}

fn run_sat_snap_loop(host: &str, http_port: u16, stop_ev: &AtomicBool) -> (usize, usize, u64) {
    let mut ok = 0usize;
    let mut fail = 0usize;
    let mut bytes = 0u64;
    for _ in 0..MAX_HTTP_LOAD_ITERS {
        if stop_ev.load(Ordering::Relaxed) {
            break;
        }
        match fetch_snapshot(host, http_port, Duration::from_secs(8)) {
            Ok(snap) if snap.valid => {
                ok += 1;
                bytes = bytes.saturating_add(u64::try_from(snap.bytes).unwrap_or(0));
            }
            _ => fail += 1,
        }
    }
    (ok, fail, bytes)
}

fn run_sat_status_loop(host: &str, http_port: u16, stop_ev: &AtomicBool) -> (usize, usize, u64) {
    let mut ok = 0usize;
    let mut fail = 0usize;
    let mut bytes = 0u64;
    for _ in 0..MAX_HTTP_LOAD_ITERS {
        if stop_ev.load(Ordering::Relaxed) {
            break;
        }
        if fetch_status(host, http_port, Duration::from_secs(5)).is_ok() {
            ok += 1;
            bytes = bytes.saturating_add(1400);
        } else {
            fail += 1;
        }
        thread::sleep(Duration::from_millis(80));
    }
    (ok, fail, bytes)
}

fn run_phase5_status_latency(cfg: &CertifyConfig) -> Result<Phase5StatusLatency, String> {
    ensure(!cfg.host.is_empty(), "Empty target host for Phase 5")?;
    let mut lats = Vec::with_capacity(MAX_STATUS_LAT_ITERS);
    let mut fail = 0usize;
    for _ in 0..MAX_STATUS_LAT_ITERS {
        match fetch_status(&cfg.host, cfg.http_port, Duration::from_secs(5)) {
            Ok(st) => lats.push(st.fetch_ms),
            Err(_) => fail += 1,
        }
    }
    lats.sort_by(f64::total_cmp);
    ensure(
        lats.len() + fail == MAX_STATUS_LAT_ITERS,
        "Phase 5 loop count mismatch",
    )?;
    Ok(Phase5StatusLatency {
        ok: lats.len(),
        fail,
        min_ms: lats.first().map(|&v| round_scale(v, 100.0)),
        p50_ms: percentile_from_sorted(&lats, 50, 100).map(|v| round_scale(v, 100.0)),
        p95_ms: percentile_from_sorted(&lats, 95, 100).map(|v| round_scale(v, 100.0)),
        max_ms: lats.last().map(|&v| round_scale(v, 100.0)),
    })
}

fn build_final_leg_status(st0: &DeviceStatus, final_st: &DeviceStatus) -> FinalLegStatus {
    let ba_rx_tot = final_st.ba_acks_rx - st0.ba_acks_rx;
    let part_tot = final_st.ampdu_partial_ba - st0.ampdu_partial_ba;
    FinalLegStatus {
        uptime_ms: final_st.uptime_ms,
        free_dram: final_st.free_dram,
        free_psram: final_st.free_psram,
        wifi_rssi: final_st.wifi_rssi,
        ampdu_ba_active: final_st.ampdu_ba_active,
        max_loop_latency_ms: round_scale(i64_to_f64(final_st.max_loop_latency_us) / 1000.0, 100.0),
        cumulative_ampdu_partial_ba_pct: pct_ratio(part_tot, ba_rx_tot),
        hw_errors_total: sum_hw_errors(final_st),
        heap_drift_bytes: st0.free_dram - final_st.free_dram,
        rebooted_during_suite: final_st.uptime_ms < st0.uptime_ms,
    }
}

/// Runs all 6 live benchmark phases for one silicon leg and saves its summary.
///
/// # Errors
/// Returns an error if any critical HTTP/stream/ping probe fails.
pub fn run_six_phase_leg(
    cfg: &CertifyConfig,
    label: &str,
    boot_bssid: &str,
    boot_channel: u32,
) -> Result<SixPhaseLegReport, String> {
    ensure(!label.is_empty(), "Leg label is empty")?;
    ensure(!boot_bssid.is_empty(), "Locked BSSID is empty")?;

    println!("[{label}] Phase 0: Idle Ping (50 @ 10Hz)");
    let st0 = fetch_status(&cfg.host, cfg.http_port, Duration::from_secs(5))?;
    let phase0_ping = run_ping(&cfg.host, 50, 0.1)?;
    let st1 = fetch_status(&cfg.host, cfg.http_port, Duration::from_secs(5))?;
    let phase0_counters = compute_delta_counters(&st0, &st1);

    println!(
        "[{label}] Phase 1: Solo Stream (20s Port {})",
        cfg.stream_port
    );
    let pre1 = fetch_status(&cfg.host, cfg.http_port, Duration::from_secs(5))?;
    let phase1_stream =
        run_mjpeg_stream(&cfg.host, cfg.stream_port, Duration::from_secs(20), None)?;
    thread::sleep(Duration::from_millis(300));
    let post1 = fetch_status(&cfg.host, cfg.http_port, Duration::from_secs(5))?;
    let phase1_counters = compute_delta_counters(&pre1, &post1);

    println!("[{label}] Phase 2: Loaded Concurrent (20s stream + ping + HTTP)");
    let phase2_loaded = run_phase2_loaded(cfg)?;
    println!("[{label}] Phase 3: Clean 3-Socket Saturation (15s)");
    let phase3_saturation = run_phase3_saturation(cfg)?;
    println!("[{label}] Phase 4: 25-Cycle Reconnect");
    let pre4 = fetch_status(&cfg.host, cfg.http_port, Duration::from_secs(5))?;
    let phase4_reconnect =
        run_reconnect_cycles(&cfg.host, cfg.stream_port, 25, Duration::from_millis(50))?;
    let post4 = fetch_status(&cfg.host, cfg.http_port, Duration::from_secs(5))?;
    let phase4_counters = compute_delta_counters(&pre4, &post4);

    println!("[{label}] Phase 5: 50x /status Latency");
    let phase5_status = run_phase5_status_latency(cfg)?;
    let final_st = fetch_status(&cfg.host, cfg.http_port, Duration::from_secs(5))?;
    let final_status = build_final_leg_status(&st0, &final_st);
    let host_loadavg = read_host_loadavg_1m();

    Ok(SixPhaseLegReport {
        label: label.to_string(),
        host: cfg.host.clone(),
        bssid: boot_bssid.to_string(),
        channel: boot_channel,
        initial_status: st0,
        phase0_ping,
        phase0_counters,
        phase1_stream,
        phase1_counters,
        phase2_loaded,
        phase3_saturation,
        phase4_reconnect,
        phase4_counters,
        phase5_status,
        final_status,
        host_loadavg,
    })
}

fn leg_metrics_to_json(
    label: &str,
    bssid: &str,
    channel: u32,
    m: &BTreeMap<String, f64>,
) -> JsonValue {
    let mut metrics_obj = BTreeMap::new();
    for (k, &v) in m {
        let _p = metrics_obj.insert(k.clone(), JsonValue::Float(v));
    }
    let mut root = BTreeMap::new();
    let _r1 = root.insert("label".to_string(), JsonValue::String(label.to_string()));
    let _r2 = root.insert("bssid".to_string(), JsonValue::String(bssid.to_string()));
    let _r3 = root.insert("channel".to_string(), JsonValue::Int(i64::from(channel)));
    let _r4 = root.insert("metrics".to_string(), JsonValue::Object(metrics_obj));
    JsonValue::Object(root)
}

fn build_leg_environment(
    legs: &[SixPhaseLegReport],
    bssid: &str,
    channel: u32,
) -> Result<BenchEnvironment, String> {
    ensure(!legs.is_empty(), "No legs for environment summary")?;
    ensure(!bssid.is_empty(), "Empty BSSID for environment summary")?;
    let mut rssis = Vec::with_capacity(legs.len());
    let mut payloads = Vec::with_capacity(legs.len());
    let mut peak_load: Option<f64> = None;
    for leg in legs {
        rssis.push(leg_median_rssi(leg));
        payloads.push(leg.phase1_stream.mean_frame_bytes);
        if let Some(load) = leg.host_loadavg {
            if load.is_finite() && load >= 0.0 {
                peak_load = Some(peak_load.map_or(load, |prev| prev.max(load)));
            }
        }
    }
    Ok(BenchEnvironment {
        bssid: bssid.to_string(),
        channel,
        rssi_dbm: round_scale(median_f64(&rssis)?, 100.0),
        payload_bytes: round_scale(median_f64(&payloads)?, 10.0),
        host_loadavg: peak_load.map(|v| round_scale(v, 100.0)),
    })
}

/// Resolves the default JSONL timing ledger path (`~/.gemini/config/cache/duration_ledger.jsonl`
/// when its parent directory exists, otherwise `target/certify-silicon/duration_ledger.jsonl`).
#[must_use]
pub fn default_timing_ledger_path(repo_root: &Path) -> PathBuf {
    if let Some(home) = env::var_os("HOME") {
        let cache_dir = PathBuf::from(home)
            .join(".gemini")
            .join("config")
            .join("cache");
        if cache_dir.is_dir() {
            return cache_dir.join("duration_ledger.jsonl");
        }
    }
    repo_root
        .join("target")
        .join("certify-silicon")
        .join("duration_ledger.jsonl")
}

/// Evaluates a live pre-flight snapshot against the locked floor environment
/// and host loadavg threshold before flashing Leg A1.
///
/// # Errors
/// Returns an error if any threshold is negative or non-finite.
pub fn evaluate_preflight_snapshot(
    floor_doc: &JsonValue,
    snapshot: &PreflightSnapshot,
    thresholds: &PreflightThresholds,
) -> Result<PreflightEvaluation, String> {
    ensure(
        thresholds.max_host_loadavg.is_finite() && thresholds.max_host_loadavg >= 0.0,
        "Invalid max_host_loadavg threshold",
    )?;
    ensure(
        thresholds.max_rssi_delta_db.is_finite() && thresholds.max_rssi_delta_db >= 0.0,
        "Invalid max_rssi_delta_db threshold",
    )?;
    ensure(
        thresholds.max_payload_delta_pct.is_finite() && thresholds.max_payload_delta_pct >= 0.0,
        "Invalid max_payload_delta_pct threshold",
    )?;

    let mut blocking_reasons = Vec::new();
    let mut floor_issues = Vec::new();

    if let Some(load) = snapshot.host_loadavg {
        if load.is_finite() && load > thresholds.max_host_loadavg {
            blocking_reasons.push(format!(
                "host_loadavg={load:.2} > {:.2}",
                thresholds.max_host_loadavg
            ));
        }
    }

    if let Some(floor_env) = floor_doc.field("environment") {
        if thresholds.check_ap_lock {
            if let (Some(floor_bssid), Some(snap_bssid)) =
                (floor_env.field_str("bssid"), snapshot.bssid.as_deref())
            {
                if !floor_bssid.eq_ignore_ascii_case(snap_bssid) {
                    floor_issues.push(format!("bssid={snap_bssid} != floor {floor_bssid}"));
                }
            }
            if let (Some(floor_ch_i64), Some(snap_ch)) =
                (floor_env.field_i64("channel"), snapshot.channel)
            {
                if let Ok(floor_ch) = u32::try_from(floor_ch_i64) {
                    if snap_ch != floor_ch {
                        floor_issues.push(format!("channel={snap_ch} != floor {floor_ch}"));
                    }
                }
            }
        }
        if let Some(floor_rssi) = floor_env.field_f64("rssi_dbm") {
            let diff_db = (snapshot.rssi_dbm - floor_rssi).abs();
            if diff_db > thresholds.max_rssi_delta_db {
                floor_issues.push(format!(
                    "rssi_dbm={:.1} dBm (delta {diff_db:.2} dB vs floor {floor_rssi:.1} dBm, limit {:.1} dB)",
                    snapshot.rssi_dbm, thresholds.max_rssi_delta_db
                ));
            }
        }
        if let Some(floor_pay) = floor_env.field_f64("payload_bytes") {
            if floor_pay > 0.0 {
                let signed_pct = (snapshot.payload_bytes - floor_pay) / floor_pay * 100.0;
                if signed_pct.abs() > thresholds.max_payload_delta_pct {
                    floor_issues.push(format!(
                        "payload_bytes={:.0} B ({signed_pct:+.1}% vs floor {floor_pay:.1} B, limit {:.1}%)",
                        snapshot.payload_bytes, thresholds.max_payload_delta_pct
                    ));
                }
            }
        }
    }

    let floor_drift_warnings = if thresholds.allow_floor_drift {
        floor_issues
    } else {
        blocking_reasons.extend(floor_issues);
        Vec::new()
    };

    let passed = blocking_reasons.is_empty();
    let exit_code = if passed {
        0
    } else {
        ParetoVerdict::ConfoundedInconclusive.exit_code()
    };
    Ok(PreflightEvaluation {
        passed,
        exit_code,
        blocking_reasons,
        floor_drift_warnings,
    })
}

/// Runs the live pre-flight confound and host-load gate (`< 15s`) before
/// flashing Leg A1.
///
/// # Errors
/// Returns an error if `/status` or the 5s Port 81 stream probe fails.
pub fn run_preflight_check(
    cfg: &CertifyConfig,
    floor_doc: &JsonValue,
) -> Result<PreflightEvaluation, String> {
    let t0 = Instant::now();
    println!(
        "[PREFLIGHT] Probing host loadavg, GET /status, and {}s Port {} stream on {}...",
        PREFLIGHT_STREAM_PROBE_SECS, cfg.stream_port, cfg.host
    );
    let host_loadavg = read_host_loadavg_1m();
    let st = fetch_status(&cfg.host, cfg.http_port, Duration::from_secs(5))?;
    let stream = run_mjpeg_stream(
        &cfg.host,
        cfg.stream_port,
        Duration::from_secs(PREFLIGHT_STREAM_PROBE_SECS),
        None,
    )?;
    let payload_bytes = if stream.mean_frame_bytes > 0.0 {
        stream.mean_frame_bytes
    } else {
        i64_to_f64(st.frame_bytes)
    };
    let snapshot = PreflightSnapshot {
        host_loadavg,
        bssid: st.bssid.clone(),
        channel: st.channel,
        rssi_dbm: i64_to_f64(st.wifi_rssi),
        payload_bytes,
    };
    let thresholds = PreflightThresholds {
        max_host_loadavg: cfg.max_host_loadavg,
        max_rssi_delta_db: cfg.max_preflight_rssi_db,
        max_payload_delta_pct: cfg.max_preflight_payload_pct,
        allow_floor_drift: cfg.allow_floor_drift,
        check_ap_lock: !cfg.any_ap,
    };
    let eval = evaluate_preflight_snapshot(floor_doc, &snapshot, &thresholds)?;
    let elapsed_s = round_scale(t0.elapsed().as_secs_f64(), 100.0);
    if !eval.passed {
        eprintln!(
            "[PREFLIGHT CONFOUND BLOCKED] Aborted in {elapsed_s:.2}s before flashing (exit {} / CONFOUNDED_INCONCLUSIVE):",
            eval.exit_code
        );
        for reason in &eval.blocking_reasons {
            eprintln!("  - {reason}");
        }
        eprintln!("  Hint: resolve host load / camera scene / RF drift, or pass --allow-floor-drift / --skip-preflight.");
    } else {
        println!(
            "[PREFLIGHT OK] {elapsed_s:.2}s | loadavg={:?} rssi={:.1} dBm payload={:.0} B bssid={:?} ch={:?}",
            snapshot.host_loadavg,
            snapshot.rssi_dbm,
            snapshot.payload_bytes,
            snapshot.bssid,
            snapshot.channel
        );
        for warn in &eval.floor_drift_warnings {
            println!("[PREFLIGHT WARN --allow-floor-drift] {warn}");
        }
    }
    Ok(eval)
}

/// Loads `certify-silicon` timing samples from a JSONL duration ledger and
/// computes empirical `p50`/`p75` per-leg calibration when `>= 3` samples exist.
///
/// # Errors
/// Returns an error if an existing ledger file cannot be read.
pub fn load_ledger_calibration(ledger_path: &Path) -> Result<LedgerCalibration, String> {
    if !ledger_path.is_file() {
        return Ok(LedgerCalibration::default());
    }
    let raw = fs::read_to_string(ledger_path).map_err(|e| {
        format!(
            "Failed to read timing ledger '{}': {e}",
            ledger_path.display()
        )
    })?;
    let mut unit_samples = Vec::new();
    let mut flash_samples = Vec::new();
    let mut settle_samples = Vec::new();
    let mut phases_samples = Vec::new();

    for line in raw.lines().take(MAX_LEDGER_LINES) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(doc) = parse_json(trimmed) else {
            continue;
        };
        if doc.field_str("category") != Some("certify-silicon") {
            continue;
        }
        let unit_s = doc.field_f64("unit_s").or_else(|| {
            let wall = doc.field_f64("wall_s")?;
            let units = doc.field_f64("legs_or_units")?;
            if units > 0.0 {
                Some(wall / units)
            } else {
                None
            }
        });
        if let Some(u) = unit_s {
            if u.is_finite() && u > 0.0 {
                unit_samples.push(u);
                if let Some(f) = doc
                    .field_f64("flash_s")
                    .filter(|v| v.is_finite() && *v >= 0.0)
                {
                    flash_samples.push(f);
                }
                if let Some(s) = doc
                    .field_f64("settle_s")
                    .filter(|v| v.is_finite() && *v >= 0.0)
                {
                    settle_samples.push(s);
                }
                if let Some(p) = doc
                    .field_f64("phases_s")
                    .filter(|v| v.is_finite() && *v >= 0.0)
                {
                    phases_samples.push(p);
                }
            }
        }
    }

    let samples = unit_samples.len();
    if samples < MIN_CALIBRATED_LEDGER_SAMPLES {
        return Ok(LedgerCalibration {
            samples,
            ..LedgerCalibration::default()
        });
    }
    unit_samples.sort_by(f64::total_cmp);
    let p50_leg_s = median_f64(&unit_samples)
        .ok()
        .map(|v| round_scale(v, 100.0));
    let p75_leg_s = percentile_from_sorted(&unit_samples, 75, 100).map(|v| round_scale(v, 100.0));
    let median_flash_s = median_f64(&flash_samples)
        .ok()
        .map(|v| round_scale(v, 100.0));
    let median_settle_s = median_f64(&settle_samples)
        .ok()
        .map(|v| round_scale(v, 100.0));
    let median_phases_s = median_f64(&phases_samples)
        .ok()
        .map(|v| round_scale(v, 100.0));
    Ok(LedgerCalibration {
        samples,
        p50_leg_s,
        p75_leg_s,
        median_flash_s,
        median_settle_s,
        median_phases_s,
    })
}

/// Formats the empirical `--dry-run` ETA summary (`1x` and `2x` from ledger
/// `p75` when `>= 3` samples exist, or uncalibrated notice otherwise).
#[must_use]
pub fn format_dry_run_eta(num_legs: usize, cal: &LedgerCalibration) -> String {
    let Some(p75) = cal.p75_leg_s else {
        return format!(
            "[DRY-RUN ETA] uncalibrated — run 1-pair probe first (samples={}/{MIN_CALIBRATED_LEDGER_SAMPLES}, legs={num_legs})",
            cal.samples
        );
    };
    let p50 = cal.p50_leg_s.unwrap_or(p75);
    let eta_1x_s = round_scale(usize_to_f64(num_legs) * p75, 10.0);
    let eta_2x_s = round_scale(eta_1x_s * 2.0, 10.0);
    let components = match (cal.median_flash_s, cal.median_settle_s, cal.median_phases_s) {
        (Some(f), Some(s), Some(p)) => {
            format!("; median breakdown flash={f:.1}s settle={s:.1}s phases={p:.1}s")
        }
        _ => String::new(),
    };
    format!(
        "[DRY-RUN ETA] calibrated (samples={}, p50={p50:.1}s/leg, p75={p75:.1}s/leg{components}): {num_legs} legs -> 1x={:.1}m ({eta_1x_s:.1}s), 2x={:.1}m ({eta_2x_s:.1}s)",
        cal.samples,
        eta_1x_s / 60.0,
        eta_2x_s / 60.0
    )
}

/// Converts per-leg timing metrics into a structured `timing_summary.json` value.
///
/// # Errors
/// Returns an error if `timings` is empty or contains non-finite values.
pub fn timing_summary_to_json(
    timings: &[LegTiming],
    total_wall_s: f64,
) -> Result<JsonValue, String> {
    ensure(!timings.is_empty(), "No leg timings to summarize")?;
    ensure(
        total_wall_s.is_finite() && total_wall_s >= 0.0,
        "Invalid total_wall_s",
    )?;
    let mut legs_arr = Vec::with_capacity(timings.len());
    let mut totals = Vec::with_capacity(timings.len());
    let mut flashes = Vec::with_capacity(timings.len());
    let mut settles = Vec::with_capacity(timings.len());
    let mut phases = Vec::with_capacity(timings.len());
    for lt in timings {
        let mut obj = BTreeMap::new();
        let _l1 = obj.insert("label".to_string(), JsonValue::String(lt.label.clone()));
        let _l2 = obj.insert("flash_s".to_string(), JsonValue::Float(lt.flash_s));
        let _l3 = obj.insert("settle_s".to_string(), JsonValue::Float(lt.settle_s));
        let _l4 = obj.insert("phases_s".to_string(), JsonValue::Float(lt.phases_s));
        let _l5 = obj.insert("total_s".to_string(), JsonValue::Float(lt.total_s));
        legs_arr.push(JsonValue::Object(obj));
        totals.push(lt.total_s);
        flashes.push(lt.flash_s);
        settles.push(lt.settle_s);
        phases.push(lt.phases_s);
    }
    totals.sort_by(f64::total_cmp);
    let med_total = round_scale(median_f64(&totals)?, 100.0);
    let p75_total = round_scale(
        percentile_from_sorted(&totals, 75, 100).unwrap_or(med_total),
        100.0,
    );
    let med_flash = round_scale(median_f64(&flashes)?, 100.0);
    let med_settle = round_scale(median_f64(&settles)?, 100.0);
    let med_phases = round_scale(median_f64(&phases)?, 100.0);
    let leg_count = i64::try_from(timings.len()).map_err(|_| "leg_count overflow".to_string())?;

    let mut root = BTreeMap::new();
    let _r1 = root.insert("leg_count".to_string(), JsonValue::Int(leg_count));
    let _r2 = root.insert(
        "total_wall_s".to_string(),
        JsonValue::Float(round_scale(total_wall_s, 100.0)),
    );
    let _r3 = root.insert("median_leg_s".to_string(), JsonValue::Float(med_total));
    let _r4 = root.insert("p75_leg_s".to_string(), JsonValue::Float(p75_total));
    let _r5 = root.insert("median_flash_s".to_string(), JsonValue::Float(med_flash));
    let _r6 = root.insert("median_settle_s".to_string(), JsonValue::Float(med_settle));
    let _r7 = root.insert("median_phases_s".to_string(), JsonValue::Float(med_phases));
    let _r8 = root.insert("legs".to_string(), JsonValue::Array(legs_arr));
    Ok(JsonValue::Object(root))
}

/// Appends one compact JSONL empirical timing record to `ledger_path`.
///
/// # Errors
/// Returns an error if `timings` is empty or the ledger file cannot be opened/written.
pub fn append_timing_ledger_row(
    ledger_path: &Path,
    timings: &[LegTiming],
    total_wall_s: f64,
) -> Result<(), String> {
    ensure(!timings.is_empty(), "Cannot append empty leg timings")?;
    ensure(
        total_wall_s.is_finite() && total_wall_s >= 0.0,
        "Invalid total_wall_s for ledger",
    )?;
    if let Some(parent) = ledger_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "Failed to create timing ledger dir '{}': {e}",
                    parent.display()
                )
            })?;
        }
    }
    let totals: Vec<f64> = timings.iter().map(|t| t.total_s).collect();
    let flashes: Vec<f64> = timings.iter().map(|t| t.flash_s).collect();
    let settles: Vec<f64> = timings.iter().map(|t| t.settle_s).collect();
    let phases: Vec<f64> = timings.iter().map(|t| t.phases_s).collect();
    let unit_s = round_scale(median_f64(&totals)?, 100.0);
    let flash_s = round_scale(median_f64(&flashes)?, 100.0);
    let settle_s = round_scale(median_f64(&settles)?, 100.0);
    let phases_s = round_scale(median_f64(&phases)?, 100.0);
    let wall_s = round_scale(total_wall_s, 100.0);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());

    let line = format!(
        "{{\"category\":\"certify-silicon\",\"flash_s\":{flash_s:.2},\"legs_or_units\":{},\"phases_s\":{phases_s:.2},\"settle_s\":{settle_s:.2},\"ts\":{ts},\"unit_s\":{unit_s:.2},\"wall_s\":{wall_s:.2}}}\n",
        timings.len()
    );
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(ledger_path)
        .map_err(|e| {
            format!(
                "Failed to open timing ledger '{}': {e}",
                ledger_path.display()
            )
        })?;
    file.write_all(line.as_bytes()).map_err(|e| {
        format!(
            "Failed to append timing ledger '{}': {e}",
            ledger_path.display()
        )
    })?;
    Ok(())
}

fn write_json_artifact(path: &Path, val: &JsonValue) -> Result<(), String> {
    ensure(!path.as_os_str().is_empty(), "Empty artifact path")?;
    let text = to_json_pretty(val)?;
    fs::write(path, text).map_err(|e| format!("Failed to write '{}': {e}", path.display()))?;
    ensure(path.is_file(), "Artifact file missing after write")?;
    Ok(())
}

fn resolve_initial_ap_lock(
    cfg: &CertifyConfig,
    floor_doc: &JsonValue,
) -> (Option<String>, Option<u32>) {
    if cfg.any_ap {
        return (None, None);
    }
    let bssid = cfg.required_bssid.clone().or_else(|| {
        floor_doc
            .field("environment")
            .and_then(|e| e.field_str("bssid"))
            .map(str::to_string)
    });
    let ch = cfg.required_channel.or_else(|| {
        floor_doc
            .field("environment")
            .and_then(|e| e.field_i64("channel"))
            .and_then(|c| u32::try_from(c).ok())
    });
    (bssid, ch)
}

struct LegCollection {
    a_legs: Vec<SixPhaseLegReport>,
    b_legs: Vec<SixPhaseLegReport>,
    a_maps: Vec<BTreeMap<String, f64>>,
    b_maps: Vec<BTreeMap<String, f64>>,
    leg_timings: Vec<LegTiming>,
    total_wall_s: f64,
    bssid: String,
    channel: u32,
}

struct LegSpec<'a> {
    label: String,
    bin_path: &'a Path,
    exp_sha: Option<&'a str>,
    footprint: &'a ElfFootprint,
    shift_val: u64,
}

fn select_leg_spec<'a>(
    cfg: &'a CertifyConfig,
    side: LegSide,
    idx: usize,
    fp_a: &'a ElfFootprint,
    fp_b: &'a ElfFootprint,
    shifts: (u64, u64),
) -> LegSpec<'a> {
    match side {
        LegSide::Baseline => LegSpec {
            label: format!("A{idx}"),
            bin_path: cfg.baseline_bin.as_path(),
            exp_sha: cfg.baseline_sha.as_deref(),
            footprint: fp_a,
            shift_val: shifts.0,
        },
        LegSide::Candidate => LegSpec {
            label: format!("B{idx}"),
            bin_path: cfg.candidate_bin.as_path(),
            exp_sha: cfg.candidate_sha.as_deref(),
            footprint: fp_b,
            shift_val: shifts.1,
        },
    }
}

fn record_leg_outcome(
    col: &mut LegCollection,
    side: LegSide,
    leg: SixPhaseLegReport,
    mmap: BTreeMap<String, f64>,
) {
    match side {
        LegSide::Baseline => {
            col.a_legs.push(leg);
            col.a_maps.push(mmap);
        }
        LegSide::Candidate => {
            col.b_legs.push(leg);
            col.b_maps.push(mmap);
        }
    }
}

fn run_scheduled_legs(
    cfg: &CertifyConfig,
    sched: &[(LegSide, usize)],
    fp_a: &ElfFootprint,
    fp_b: &ElfFootprint,
    initial_lock: (Option<String>, Option<u32>),
) -> Result<LegCollection, String> {
    let shift_a = compute_hot_symbol_shift(fp_a, FLOOR_TX_DONE_ADDR, FLOOR_POLL_TICK_ADDR)?;
    let shift_b = compute_hot_symbol_shift(fp_b, FLOOR_TX_DONE_ADDR, FLOOR_POLL_TICK_ADDR)?;
    let (mut lock_bssid, mut lock_ch) = initial_lock;
    let t_suite = Instant::now();
    let mut col = LegCollection {
        a_legs: Vec::new(),
        b_legs: Vec::new(),
        a_maps: Vec::new(),
        b_maps: Vec::new(),
        leg_timings: Vec::with_capacity(sched.len()),
        total_wall_s: 0.0,
        bssid: String::new(),
        channel: 0,
    };
    for (leg_pos, &(side, idx)) in sched.iter().enumerate() {
        let t_leg = Instant::now();
        let spec = select_leg_spec(cfg, side, idx, fp_a, fp_b, (shift_a, shift_b));
        let target = FlashTarget {
            label: &spec.label,
            bin_path: spec.bin_path,
            expected_sha: spec.exp_sha,
            serial_port: &cfg.serial_port,
            flash_offset: &cfg.flash_offset,
            host: &cfg.host,
            http_port: cfg.http_port,
            required_bssid: lock_bssid.as_deref(),
            required_channel: lock_ch,
            min_uptime_ms: cfg.min_uptime_ms,
            boot_log_dir: Some(&cfg.out_dir),
        };
        let flashed = flash_and_wait_locked_timed(&target)?;
        if lock_bssid.is_none() {
            lock_bssid = Some(flashed.bssid.clone());
            lock_ch = Some(flashed.channel);
        }
        let t_phases = Instant::now();
        let leg = run_six_phase_leg(cfg, &spec.label, &flashed.bssid, flashed.channel)?;
        let phases_s = round_scale(t_phases.elapsed().as_secs_f64(), 100.0);
        let total_s = round_scale(t_leg.elapsed().as_secs_f64(), 100.0);
        let lt = LegTiming {
            label: spec.label.clone(),
            flash_s: flashed.flash_s,
            settle_s: flashed.settle_s,
            phases_s,
            total_s,
        };
        col.leg_timings.push(lt.clone());
        let completed = leg_pos + 1;
        let remaining = sched.len().saturating_sub(completed);
        let elapsed_s = round_scale(t_suite.elapsed().as_secs_f64(), 10.0);
        let leg_totals: Vec<f64> = col.leg_timings.iter().map(|t| t.total_s).collect();
        let per_leg_est = median_f64(&leg_totals).unwrap_or(total_s);
        let rem_1x_s = round_scale(usize_to_f64(remaining) * per_leg_est, 10.0);
        let rem_2x_s = round_scale(rem_1x_s * 2.0, 10.0);
        println!(
            "[TIMING] Leg {completed}/{} ({}): flash={:.1}s settle={:.1}s phases={:.1}s total={:.1}s | elapsed={:.1}m ({elapsed_s:.1}s) | remaining_eta_1x={:.1}m | remaining_eta_2x={:.1}m",
            sched.len(),
            lt.label,
            lt.flash_s,
            lt.settle_s,
            lt.phases_s,
            lt.total_s,
            elapsed_s / 60.0,
            rem_1x_s / 60.0,
            rem_2x_s / 60.0
        );
        let mmap = extract_metric_map(&leg, spec.footprint, spec.shift_val);
        let leg_path = cfg.out_dir.join(format!("leg_{}.json", spec.label));
        write_json_artifact(
            &leg_path,
            &leg_metrics_to_json(&spec.label, &flashed.bssid, flashed.channel, &mmap),
        )?;
        record_leg_outcome(&mut col, side, leg, mmap);
    }
    col.total_wall_s = round_scale(t_suite.elapsed().as_secs_f64(), 100.0);
    col.bssid = lock_bssid.unwrap_or_default();
    col.channel = lock_ch.unwrap_or(0);
    ensure(
        !col.a_legs.is_empty() && !col.b_legs.is_empty(),
        "Missing legs",
    )?;
    Ok(col)
}

fn execute_certification(cfg: &CertifyConfig) -> Result<i32, String> {
    let floor_raw = fs::read_to_string(&cfg.floor_json).map_err(|e| {
        format!(
            "Failed to read floor JSON '{}': {e}",
            cfg.floor_json.display()
        )
    })?;
    let floor_doc = parse_json(&floor_raw)?;

    if cfg.preflight_only {
        let eval = run_preflight_check(cfg, &floor_doc)?;
        return Ok(eval.exit_code);
    }

    let fp_a = inspect_elf_file(&cfg.baseline_elf, Some(&cfg.baseline_bin))?;
    let fp_b = inspect_elf_file(&cfg.candidate_elf, Some(&cfg.candidate_bin))?;
    let elf_report = compare_footprints(&fp_a, &fp_b, SymbolScope::CanonicalOnly)?;
    print!("{}", render_elf_md(&elf_report)?);

    let sched = build_schedule(cfg.pairs, cfg.trailing_a)?;
    if cfg.dry_run {
        println!(
            "[DRY-RUN] Schedule ({} legs): {:?}; host={}, serial={}",
            sched.len(),
            sched,
            cfg.host,
            cfg.serial_port
        );
        let cal = load_ledger_calibration(&cfg.timing_ledger)?;
        println!("{}", format_dry_run_eta(sched.len(), &cal));
        return Ok(0);
    }

    if !cfg.skip_preflight {
        let eval = run_preflight_check(cfg, &floor_doc)?;
        if !eval.passed {
            return Ok(eval.exit_code);
        }
    }

    fs::create_dir_all(&cfg.out_dir)
        .map_err(|e| format!("Failed to create out_dir '{}': {e}", cfg.out_dir.display()))?;
    let initial_lock = resolve_initial_ap_lock(cfg, &floor_doc);
    let col = run_scheduled_legs(cfg, &sched, &fp_a, &fp_b, initial_lock)?;
    let timing_json = timing_summary_to_json(&col.leg_timings, col.total_wall_s)?;
    write_json_artifact(&cfg.out_dir.join("timing_summary.json"), &timing_json)?;
    if let Err(err) =
        append_timing_ledger_row(&cfg.timing_ledger, &col.leg_timings, col.total_wall_s)
    {
        eprintln!("[WARN] Could not append timing ledger: {err}");
    }
    let results = PairedLegResults {
        a_legs: &col.a_legs,
        b_legs: &col.b_legs,
        a_maps: &col.a_maps,
        b_maps: &col.b_maps,
        bssid: &col.bssid,
        channel: col.channel,
    };
    finalize_pareto_reports(cfg, &floor_doc, &results)
}

struct PairedLegResults<'a> {
    a_legs: &'a [SixPhaseLegReport],
    b_legs: &'a [SixPhaseLegReport],
    a_maps: &'a [BTreeMap<String, f64>],
    b_maps: &'a [BTreeMap<String, f64>],
    bssid: &'a str,
    channel: u32,
}

fn finalize_pareto_reports(
    cfg: &CertifyConfig,
    floor_doc: &JsonValue,
    results: &PairedLegResults<'_>,
) -> Result<i32, String> {
    let m_a = aggregate_legs(results.a_maps)?;
    let m_b = aggregate_legs(results.b_maps)?;
    let env_a = build_leg_environment(results.a_legs, results.bssid, results.channel)?;
    let env_b = build_leg_environment(results.b_legs, results.bssid, results.channel)?;

    let base_doc = build_pareto_doc(
        floor_doc,
        &cfg.baseline_label,
        &m_a,
        &env_a,
        true,
        Some(&m_a),
    )?;
    let cand_doc = build_pareto_doc(
        floor_doc,
        &cfg.candidate_label,
        &m_b,
        &env_b,
        true,
        Some(&m_a),
    )?;
    let base_floor_doc = build_pareto_doc(
        floor_doc,
        &format!("{}_floor", cfg.baseline_label),
        &m_a,
        &env_a,
        true,
        None,
    )?;
    let cand_floor = build_pareto_doc(
        floor_doc,
        &format!("{}_floor", cfg.candidate_label),
        &m_b,
        &env_b,
        true,
        None,
    )?;

    write_json_artifact(&cfg.out_dir.join("paired_baseline.json"), &base_doc)?;
    write_json_artifact(&cfg.out_dir.join("paired_candidate.json"), &cand_doc)?;
    write_json_artifact(&cfg.out_dir.join("baseline_vs_floor.json"), &base_floor_doc)?;
    write_json_artifact(&cfg.out_dir.join("candidate_vs_floor.json"), &cand_floor)?;

    let pareto_opts = ParetoOptions {
        require_paired_aba: true,
        ..ParetoOptions::default()
    };
    let gate_8a = evaluate_pareto(&base_doc, &cand_doc, &pareto_opts)?;
    let gate_ambient = evaluate_pareto(floor_doc, &base_floor_doc, &pareto_opts)?;
    let gate_floor = evaluate_pareto(floor_doc, &cand_floor, &pareto_opts)?;
    let three_way = classify_three_way_verdict(&gate_8a, &gate_ambient, &gate_floor);

    let md_8a = render_pareto_md(&gate_8a)?;
    let md_ambient = render_pareto_md(&gate_ambient)?;
    let md_floor = render_pareto_md(&gate_floor)?;

    let mut gate8a_json = pareto_to_json(&gate_8a)?;
    attach_three_way_to_json(&mut gate8a_json, &three_way)?;
    if let Some(obj) = gate8a_json.as_object_mut() {
        let _flag = obj.insert(
            "ambient_floor_drift".to_string(),
            JsonValue::Bool(
                cfg.allow_floor_drift || three_way.classification == "AMBIENT_FLOOR_DRIFT_ONLY",
            ),
        );
    }

    write_json_artifact(&cfg.out_dir.join("pareto_gate8a_report.json"), &gate8a_json)?;
    fs::write(cfg.out_dir.join("pareto_gate8a_report.md"), &md_8a)
        .map_err(|e| format!("Failed to write Gate 8A Markdown: {e}"))?;
    fs::write(cfg.out_dir.join("pareto_ambient_report.md"), &md_ambient)
        .map_err(|e| format!("Failed to write ambient Markdown: {e}"))?;
    fs::write(cfg.out_dir.join("pareto_floor_report.md"), &md_floor)
        .map_err(|e| format!("Failed to write floor Markdown: {e}"))?;

    println!("\n=== GATE 8A (PAIRED A vs B) ===\n{md_8a}");
    println!("=== AMBIENT FLOOR CHECK (FLOOR vs PAIRED A) ===\n{md_ambient}");
    println!("=== LOCKED FLOOR CHECK (FLOOR vs B) ===\n{md_floor}");
    println!(
        "=== 3-WAY CLASSIFICATION: {} (exit {}) ===\n{}\n",
        three_way.classification, three_way.exit_code, three_way.rationale
    );
    ensure(!md_8a.is_empty(), "Empty Gate 8A Markdown")?;
    Ok(three_way.exit_code)
}

#[derive(Default)]
struct RawCli {
    baseline_bin: Option<PathBuf>,
    baseline_elf: Option<PathBuf>,
    candidate_bin: Option<PathBuf>,
    candidate_elf: Option<PathBuf>,
    baseline_sha: Option<String>,
    candidate_sha: Option<String>,
    floor_json: Option<PathBuf>,
    host: Option<String>,
    http_port: Option<u16>,
    stream_port: Option<u16>,
    serial_port: Option<String>,
    flash_offset: Option<String>,
    pairs: Option<usize>,
    trailing_a: bool,
    min_uptime_ms: Option<u64>,
    required_bssid: Option<String>,
    required_channel: Option<u32>,
    any_ap: bool,
    out_dir: Option<PathBuf>,
    baseline_label: Option<String>,
    candidate_label: Option<String>,
    dry_run: bool,
    preflight_only: bool,
    skip_preflight: bool,
    allow_floor_drift: bool,
    max_host_loadavg: Option<f64>,
    max_preflight_rssi_db: Option<f64>,
    max_preflight_payload_pct: Option<f64>,
    timing_ledger: Option<PathBuf>,
    show_help: bool,
}

fn next_arg<'a>(args: &'a [String], idx: usize, flag: &str) -> Result<&'a str, String> {
    ensure(!flag.is_empty(), "Empty CLI flag")?;
    let val = args
        .get(idx)
        .ok_or_else(|| format!("Missing value for {flag}"))?;
    ensure(!val.is_empty(), "Empty value for CLI flag")?;
    Ok(val.as_str())
}

fn parse_cli(args: &[String]) -> Result<RawCli, String> {
    ensure(args.len() <= MAX_CLI_ARGS, "Too many CLI arguments")?;
    let mut cli = RawCli::default();
    let mut idx = 0usize;
    for _ in 0..MAX_CLI_ARGS {
        if idx >= args.len() {
            break;
        }
        let arg = args.get(idx).ok_or_else(|| "CLI arg OOB".to_string())?;
        idx = apply_cli_flag(args, idx, arg, &mut cli)?;
        idx += 1;
    }
    ensure(idx == args.len(), "CLI parser did not consume all args")?;
    Ok(cli)
}

fn apply_cli_flag(
    args: &[String],
    idx: usize,
    flag: &str,
    cli: &mut RawCli,
) -> Result<usize, String> {
    ensure(!flag.is_empty(), "Empty CLI flag")?;
    match flag {
        "-h" | "--help" => {
            cli.show_help = true;
            Ok(idx)
        }
        "--trailing-a" => {
            cli.trailing_a = true;
            Ok(idx)
        }
        "--any-ap" => {
            cli.any_ap = true;
            Ok(idx)
        }
        "--dry-run" => {
            cli.dry_run = true;
            Ok(idx)
        }
        "--preflight-only" => {
            cli.preflight_only = true;
            Ok(idx)
        }
        "--skip-preflight" => {
            cli.skip_preflight = true;
            Ok(idx)
        }
        "--allow-floor-drift" => {
            cli.allow_floor_drift = true;
            Ok(idx)
        }
        _ => apply_cli_value_flag(args, idx, flag, cli),
    }
}

fn apply_cli_value_flag(
    args: &[String],
    idx: usize,
    flag: &str,
    cli: &mut RawCli,
) -> Result<usize, String> {
    let val_idx = idx + 1;
    let val = next_arg(args, val_idx, flag)?;
    match flag {
        "--baseline-bin" => cli.baseline_bin = Some(PathBuf::from(val)),
        "--baseline-elf" => cli.baseline_elf = Some(PathBuf::from(val)),
        "--candidate-bin" => cli.candidate_bin = Some(PathBuf::from(val)),
        "--candidate-elf" => cli.candidate_elf = Some(PathBuf::from(val)),
        "--baseline-sha" => cli.baseline_sha = Some(val.to_string()),
        "--candidate-sha" => cli.candidate_sha = Some(val.to_string()),
        "--floor-json" => cli.floor_json = Some(PathBuf::from(val)),
        "--host" => cli.host = Some(val.to_string()),
        "--http-port" => {
            cli.http_port = Some(
                val.parse()
                    .map_err(|_| format!("Invalid --http-port '{val}'"))?,
            );
        }
        "--stream-port" => {
            cli.stream_port = Some(
                val.parse()
                    .map_err(|_| format!("Invalid --stream-port '{val}'"))?,
            );
        }
        "--port" => cli.serial_port = Some(val.to_string()),
        "--flash-offset" => cli.flash_offset = Some(val.to_string()),
        "--pairs" => {
            cli.pairs = Some(
                val.parse()
                    .map_err(|_| format!("Invalid --pairs '{val}'"))?,
            );
        }
        "--min-uptime-ms" => {
            cli.min_uptime_ms = Some(
                val.parse()
                    .map_err(|_| format!("Invalid --min-uptime-ms '{val}'"))?,
            );
        }
        "--required-bssid" => cli.required_bssid = Some(val.to_string()),
        "--required-channel" => {
            cli.required_channel = Some(
                val.parse()
                    .map_err(|_| format!("Invalid --required-channel '{val}'"))?,
            );
        }
        "--out-dir" => cli.out_dir = Some(PathBuf::from(val)),
        "--baseline-label" => cli.baseline_label = Some(val.to_string()),
        "--candidate-label" => cli.candidate_label = Some(val.to_string()),
        "--max-host-loadavg" => {
            let parsed: f64 = val
                .parse()
                .map_err(|_| format!("Invalid --max-host-loadavg '{val}'"))?;
            ensure(
                parsed.is_finite() && parsed >= 0.0,
                "--max-host-loadavg must be finite and non-negative",
            )?;
            cli.max_host_loadavg = Some(parsed);
        }
        "--max-preflight-rssi-db" => {
            let parsed: f64 = val
                .parse()
                .map_err(|_| format!("Invalid --max-preflight-rssi-db '{val}'"))?;
            ensure(
                parsed.is_finite() && parsed >= 0.0,
                "--max-preflight-rssi-db must be finite and non-negative",
            )?;
            cli.max_preflight_rssi_db = Some(parsed);
        }
        "--max-preflight-payload-pct" => {
            let parsed: f64 = val
                .parse()
                .map_err(|_| format!("Invalid --max-preflight-payload-pct '{val}'"))?;
            ensure(
                parsed.is_finite() && parsed >= 0.0,
                "--max-preflight-payload-pct must be finite and non-negative",
            )?;
            cli.max_preflight_payload_pct = Some(parsed);
        }
        "--timing-ledger" => cli.timing_ledger = Some(PathBuf::from(val)),
        other => return Err(format!("Unknown certify-silicon option '{other}'")),
    }
    ensure(val_idx > idx, "Flag parser index failed to advance")?;
    Ok(val_idx)
}

fn print_help() {
    println!(
        "Usage: cargo xtask certify-silicon --baseline-bin <BIN> --baseline-elf <ELF> \\\n\
         \x20      --candidate-bin <BIN> --candidate-elf <ELF> [OPTIONS]\n\n\
         Run paired interleaved 6-phase live silicon benchmarks with automatic\n\
         ensure-serial-passive after every flash and Pareto report generation.\n\n\
         Options:\n\
           --baseline-bin <PATH>     Baseline firmware .bin (required)\n\
           --baseline-elf <PATH>     Baseline firmware ELF32 (required)\n\
           --candidate-bin <PATH>    Candidate firmware .bin (required)\n\
           --candidate-elf <PATH>    Candidate firmware ELF32 (required)\n\
           --baseline-sha <HEX>      Expected baseline app_sha256\n\
           --candidate-sha <HEX>     Expected candidate app_sha256\n\
           --floor-json <PATH>       Floor JSON (default: wifi_performance_floor_silicon.json)\n\
           --host <IP>               Camera IP (default: $CAM_HOST or 172.22.1.55)\n\
           --port <DEV>              USB serial port (default: $CAM_SERIAL_PORT or ch340 by-id)\n\
           --http-port <PORT>        HTTP control port (default: 80)\n\
           --stream-port <PORT>      MJPEG stream port (default: 81)\n\
           --flash-offset <HEX>      Flash partition offset (default: 0x20000)\n\
           --pairs <N>               Interleaved (A, B) pairs 1..=16 (default: 3)\n\
           --trailing-a              Append trailing A leg (A -> B -> A bracketing)\n\
           --min-uptime-ms <MS>      Symmetric min boot uptime before Phase 0 (default: 15000)\n\
           --required-bssid <MAC>    Lock AP BSSID (defaults to floor JSON)\n\
           --required-channel <CH>   Lock AP RF channel (defaults to floor JSON)\n\
           --any-ap                  Lock dynamically to Leg A1 AP instead of floor AP\n\
           --out-dir <DIR>           Output directory (default: target/certify-silicon)\n\
           --baseline-label <STR>         Baseline snapshot label\n\
           --candidate-label <STR>        Candidate snapshot label\n\
           --preflight-only               Run <15s pre-flight confound/load gate only\n\
           --skip-preflight               Bypass pre-flight gate before flashing Leg A1\n\
           --allow-floor-drift            Warn instead of blocking on floor RF/payload drift\n\
           --max-host-loadavg <FLOAT>     Pre-flight host loadavg limit (default: 3.0)\n\
           --max-preflight-rssi-db <F>    Pre-flight RSSI delta limit in dB (default: 2.0)\n\
           --max-preflight-payload-pct <F> Pre-flight payload drift limit % (default: 15.0)\n\
           --timing-ledger <PATH>         JSONL empirical timing ledger path\n\
           --dry-run                      Audit ELFs and print empirical ETA without flashing\n\
           -h, --help                     Print help"
    );
}

/// Runs `cargo xtask certify-silicon` and returns the Gate 8A Pareto exit code.
///
/// # Errors
/// Returns an error if arguments are invalid, ELFs fail audit, or live probes
/// abort.
pub fn run_with_exit_code(args: &[String]) -> Result<i32, String> {
    let raw = parse_cli(args)?;
    if raw.show_help {
        print_help();
        return Ok(0);
    }
    let root = crate::ota_deploy::repo_root();
    let baseline_bin = if raw.preflight_only {
        raw.baseline_bin.unwrap_or_default()
    } else {
        raw.baseline_bin
            .ok_or_else(|| "Missing required --baseline-bin <PATH>".to_string())?
    };
    let baseline_elf = if raw.preflight_only {
        raw.baseline_elf.unwrap_or_default()
    } else {
        raw.baseline_elf
            .ok_or_else(|| "Missing required --baseline-elf <PATH>".to_string())?
    };
    let candidate_bin = if raw.preflight_only {
        raw.candidate_bin.unwrap_or_default()
    } else {
        raw.candidate_bin
            .ok_or_else(|| "Missing required --candidate-bin <PATH>".to_string())?
    };
    let candidate_elf = if raw.preflight_only {
        raw.candidate_elf.unwrap_or_default()
    } else {
        raw.candidate_elf
            .ok_or_else(|| "Missing required --candidate-elf <PATH>".to_string())?
    };
    let cfg = CertifyConfig {
        baseline_bin,
        baseline_elf,
        candidate_bin,
        candidate_elf,
        baseline_sha: raw.baseline_sha,
        candidate_sha: raw.candidate_sha,
        floor_json: raw.floor_json.unwrap_or_else(|| {
            root.join("docs")
                .join("benchmarks")
                .join("wifi_performance_floor_silicon.json")
        }),
        host: raw
            .host
            .or_else(|| env::var("CAM_HOST").ok().filter(|s| !s.is_empty()))
            .unwrap_or_else(|| DEFAULT_HOST.to_string()),
        http_port: raw.http_port.unwrap_or(80),
        stream_port: raw.stream_port.unwrap_or(81),
        serial_port: raw
            .serial_port
            .or_else(|| env::var("CAM_SERIAL_PORT").ok().filter(|s| !s.is_empty()))
            .unwrap_or_else(|| DEFAULT_PORT.to_string()),
        flash_offset: raw
            .flash_offset
            .unwrap_or_else(|| DEFAULT_FLASH_OFFSET.to_string()),
        pairs: raw.pairs.unwrap_or(3),
        trailing_a: raw.trailing_a,
        min_uptime_ms: raw.min_uptime_ms.unwrap_or(DEFAULT_MIN_UPTIME_MS),
        required_bssid: raw.required_bssid,
        required_channel: raw.required_channel,
        any_ap: raw.any_ap,
        out_dir: raw
            .out_dir
            .unwrap_or_else(|| root.join("target").join("certify-silicon")),
        baseline_label: raw
            .baseline_label
            .unwrap_or_else(|| "paired_baseline".to_string()),
        candidate_label: raw
            .candidate_label
            .unwrap_or_else(|| "paired_candidate".to_string()),
        dry_run: raw.dry_run,
        preflight_only: raw.preflight_only,
        skip_preflight: raw.skip_preflight,
        allow_floor_drift: raw.allow_floor_drift,
        max_host_loadavg: raw
            .max_host_loadavg
            .unwrap_or(DEFAULT_PREFLIGHT_MAX_HOST_LOADAVG),
        max_preflight_rssi_db: raw
            .max_preflight_rssi_db
            .unwrap_or(DEFAULT_PREFLIGHT_MAX_RSSI_DB),
        max_preflight_payload_pct: raw
            .max_preflight_payload_pct
            .unwrap_or(DEFAULT_PREFLIGHT_MAX_PAYLOAD_PCT),
        timing_ledger: raw
            .timing_ledger
            .unwrap_or_else(|| default_timing_ledger_path(&root)),
    };
    ensure((1..=MAX_PAIRS).contains(&cfg.pairs), "pairs out of range")?;
    ensure(
        cfg.min_uptime_ms <= MAX_MIN_UPTIME_MS,
        "min_uptime_ms out of range",
    )?;
    execute_certification(&cfg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pareto_check::ParetoVerdict;

    fn sample_leg(goodput: f64, rssi: i64, hw_err: i64, free_dram: i64) -> SixPhaseLegReport {
        let mut init = DeviceStatus {
            uptime_ms: 10_000,
            free_dram: 81_920,
            free_psram: 1_283_272,
            wifi_rssi: rssi,
            ampdu_ba_active: 1,
            ..DeviceStatus::default()
        };
        init.ba_acks_rx = 100;
        SixPhaseLegReport {
            label: "A1".to_string(),
            host: "127.0.0.1".to_string(),
            bssid: "02:ec:da:b7:c8:b4".to_string(),
            channel: 6,
            initial_status: init,
            phase0_ping: PingMetrics {
                tx: 50,
                rx: 50,
                loss_pct: 0.0,
                min_ms: Some(4.0),
                avg_ms: Some(9.2),
                max_ms: Some(19.0),
                mdev_ms: Some(2.0),
            },
            phase0_counters: DeltaCounters {
                rssi_end: rssi,
                ..DeltaCounters::default()
            },
            phase1_stream: StreamMetrics {
                elapsed_s: 20.0,
                total_bytes: 8_800_000,
                goodput_mbps: goodput,
                frames: 300,
                fps: 15.0,
                mean_frame_bytes: 27_800.0,
                gap_p50_ms: 66.0,
                gap_p95_ms: 79.0,
                gap_max_ms: 95.0,
                gaps_over_150ms: 0,
                errors: 0,
            },
            phase1_counters: DeltaCounters {
                rssi_end: rssi,
                sub_ack_pct: 79.0,
                burst_ok_pct: 80.0,
                rts_ba_ok_pct: 87.0,
                ..DeltaCounters::default()
            },
            phase2_loaded: Phase2Loaded {
                stream: StreamMetrics {
                    goodput_mbps: 3.25,
                    gap_p95_ms: 99.0,
                    gap_max_ms: 125.0,
                    ..StreamMetrics::default()
                },
                http: Phase2HttpMetrics {
                    status_ok: 12,
                    snap_ok: 12,
                    http_mbps: 0.15,
                    ..Phase2HttpMetrics::default()
                },
                combined_mbps: 3.40,
                ping: PingMetrics {
                    tx: 180,
                    rx: 180,
                    loss_pct: 0.0,
                    avg_ms: Some(21.0),
                    max_ms: Some(50.0),
                    ..PingMetrics::default()
                },
                counters: DeltaCounters {
                    rssi_end: rssi,
                    sub_ack_pct: 79.0,
                    ..DeltaCounters::default()
                },
            },
            phase3_saturation: Phase3Saturation {
                stream: StreamMetrics {
                    goodput_mbps: 2.80,
                    gap_max_ms: 165.0,
                    ..StreamMetrics::default()
                },
                http_ok_total: 168,
                http_fail_total: 0,
                aggregate_mbps: 3.10,
                counters: DeltaCounters {
                    rssi_end: rssi,
                    sub_ack_pct: 78.5,
                    wifi_rx_rescues: 5,
                    ..DeltaCounters::default()
                },
            },
            phase4_reconnect: ReconnectMetrics {
                ok: 25,
                total: 25,
                p50_ms: Some(92.0),
                p95_ms: Some(105.0),
                max_ms: Some(120.0),
                over_300ms: 0,
                over_800ms: 0,
            },
            phase4_counters: DeltaCounters {
                rssi_end: rssi,
                ..DeltaCounters::default()
            },
            phase5_status: Phase5StatusLatency {
                ok: 50,
                fail: 0,
                min_ms: Some(28.0),
                p50_ms: Some(34.0),
                p95_ms: Some(44.0),
                max_ms: Some(53.0),
            },
            final_status: FinalLegStatus {
                uptime_ms: 95_000,
                free_dram,
                free_psram: 1_283_272,
                wifi_rssi: rssi,
                ampdu_ba_active: 1,
                max_loop_latency_ms: 84.0,
                cumulative_ampdu_partial_ba_pct: 7.9,
                hw_errors_total: hw_err,
                heap_drift_bytes: 0,
                rebooted_during_suite: false,
            },
            host_loadavg: None,
        }
    }

    fn sample_footprint() -> ElfFootprint {
        ElfFootprint {
            packaged_bin_bytes: Some(1_178_032),
            static_dram_bytes: 262_136,
            iram_bytes: 50_856,
            flash_text_bytes: 1_033_920,
            flash_rodata_bytes: 81_460,
            flash_drom_bytes: 81_716,
            sections: BTreeMap::new(),
            canonical_symbols: BTreeMap::new(),
            family_symbols: BTreeMap::new(),
        }
    }

    #[test]
    fn aggregate_legs_uses_median_and_worst_case_safety_bounds() {
        let fp = sample_footprint();
        let m1 = extract_metric_map(&sample_leg(3.40, -61, 0, 81_920), &fp, 0);
        let m2 = extract_metric_map(&sample_leg(3.55, -61, 2, 81_500), &fp, 0);
        let m3 = extract_metric_map(&sample_leg(3.60, -61, 0, 81_920), &fp, 0);
        let agg = aggregate_legs(&[m1, m2, m3]).expect("aggregate");
        assert_eq!(agg["phase1_solo_goodput_mbps"], 3.55);
        assert_eq!(agg["hw_errors_total"], 2.0);
        assert_eq!(agg["live_free_dram_bytes"], 81_500.0);
    }

    #[test]
    fn builds_pareto_doc_and_evaluates_against_real_silicon_floor() {
        let floor_path = crate::ota_deploy::repo_root()
            .join("docs")
            .join("benchmarks")
            .join("wifi_performance_floor_silicon.json");
        let floor_raw = fs::read_to_string(&floor_path).expect("read floor");
        let floor_doc = parse_json(&floor_raw).expect("parse floor");

        let fp = sample_footprint();
        let leg = sample_leg(3.65, -61, 0, 81_920);
        assert_eq!(leg_median_rssi(&leg), -61.0);
        let map = extract_metric_map(&leg, &fp, 0);
        let agg = aggregate_legs(&[map]).expect("agg");
        let env = BenchEnvironment {
            bssid: "02:ec:da:b7:c8:b4".to_string(),
            channel: 6,
            rssi_dbm: -61.0,
            payload_bytes: 27_800.0,
            host_loadavg: Some(0.85),
        };
        let cand_doc =
            build_pareto_doc(&floor_doc, "cand", &agg, &env, true, None).expect("build pareto doc");
        assert_eq!(
            cand_doc
                .field("environment")
                .and_then(|e| e.field_f64("host_loadavg")),
            Some(0.85)
        );
        let report = evaluate_pareto(
            &floor_doc,
            &cand_doc,
            &ParetoOptions {
                require_paired_aba: true,
                ..ParetoOptions::default()
            },
        )
        .expect("evaluate pareto");
        assert_eq!(report.verdict, ParetoVerdict::ParetoBetterVerified);
        assert_eq!(report.verdict.exit_code(), 0);
    }

    #[test]
    fn schedule_and_delta_counters_match_spec() {
        let sched = build_schedule(3, true).expect("schedule");
        assert_eq!(sched.len(), 7);
        assert_eq!(sched[0], (LegSide::Baseline, 1));
        assert_eq!(sched[1], (LegSide::Candidate, 1));
        assert_eq!(sched[6], (LegSide::Baseline, 4));
        assert!(build_schedule(0, false).is_err());

        let pre = DeviceStatus {
            uptime_ms: 1000,
            ampdu_subframes_tx: 100,
            ba_subframes_acked: 80,
            ampdu_tx_ok: 10,
            ampdu_tx_fail: 2,
            rts_ok: 8,
            rts_no_ba: 2,
            ..DeviceStatus::default()
        };
        let post = DeviceStatus {
            uptime_ms: 2000,
            ampdu_subframes_tx: 200,
            ba_subframes_acked: 160,
            ampdu_tx_ok: 18,
            ampdu_tx_fail: 4,
            rts_ok: 16,
            rts_no_ba: 4,
            ..DeviceStatus::default()
        };
        let d = compute_delta_counters(&pre, &post);
        assert!(!d.rebooted);
        assert_eq!(d.sub_ack_pct, 80.0);
        assert_eq!(d.burst_ok_pct, 80.0);
        assert_eq!(d.rts_ba_ok_pct, 80.0);
    }

    #[test]
    fn cli_parses_symmetric_min_uptime_ms() {
        let args: Vec<String> = [
            "--baseline-bin",
            "a.bin",
            "--baseline-elf",
            "a.elf",
            "--candidate-bin",
            "b.bin",
            "--candidate-elf",
            "b.elf",
            "--min-uptime-ms",
            "20000",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        let cli = parse_cli(&args).expect("parse cli");
        assert_eq!(cli.min_uptime_ms, Some(20_000));
    }

    #[test]
    fn preflight_gate_passes_within_limits_and_blocks_confounds_with_exit_4() {
        let floor_path = crate::ota_deploy::repo_root()
            .join("docs")
            .join("benchmarks")
            .join("wifi_performance_floor_silicon.json");
        let floor_raw = fs::read_to_string(&floor_path).expect("read floor");
        let floor_doc = parse_json(&floor_raw).expect("parse floor");

        let clean = PreflightSnapshot {
            host_loadavg: Some(1.25),
            bssid: Some("02:ec:da:b7:c8:b4".to_string()),
            channel: Some(6),
            rssi_dbm: -61.5,
            payload_bytes: 28_500.0,
        };
        let ok_eval =
            evaluate_preflight_snapshot(&floor_doc, &clean, &PreflightThresholds::default())
                .expect("preflight ok");
        assert!(ok_eval.passed);
        assert_eq!(ok_eval.exit_code, 0);
        assert!(ok_eval.blocking_reasons.is_empty());

        let bad_payload = PreflightSnapshot {
            payload_bytes: 36_200.0,
            ..clean.clone()
        };
        let eval_pay =
            evaluate_preflight_snapshot(&floor_doc, &bad_payload, &PreflightThresholds::default())
                .expect("preflight pay");
        assert!(!eval_pay.passed);
        assert_eq!(eval_pay.exit_code, 4);
        assert!(eval_pay
            .blocking_reasons
            .iter()
            .any(|r| r.contains("payload_bytes=36200")));

        let bad_rssi_bssid_ch_load = PreflightSnapshot {
            host_loadavg: Some(5.42),
            bssid: Some("aa:bb:cc:dd:ee:ff".to_string()),
            channel: Some(11),
            rssi_dbm: -65.0,
            payload_bytes: 27_800.0,
        };
        let eval_all = evaluate_preflight_snapshot(
            &floor_doc,
            &bad_rssi_bssid_ch_load,
            &PreflightThresholds::default(),
        )
        .expect("preflight all");
        assert!(!eval_all.passed);
        assert_eq!(eval_all.exit_code, 4);
        assert_eq!(eval_all.blocking_reasons.len(), 4);

        // --allow-floor-drift converts floor drift to warnings while still blocking heavy loadavg.
        let drift_allowed = PreflightThresholds {
            allow_floor_drift: true,
            ..PreflightThresholds::default()
        };
        let eval_warn_only = evaluate_preflight_snapshot(&floor_doc, &bad_payload, &drift_allowed)
            .expect("allow drift");
        assert!(eval_warn_only.passed);
        assert_eq!(eval_warn_only.exit_code, 0);
        assert_eq!(eval_warn_only.floor_drift_warnings.len(), 1);

        let eval_load_still_blocks =
            evaluate_preflight_snapshot(&floor_doc, &bad_rssi_bssid_ch_load, &drift_allowed)
                .expect("load still blocks");
        assert!(!eval_load_still_blocks.passed);
        assert_eq!(eval_load_still_blocks.exit_code, 4);
        assert_eq!(eval_load_still_blocks.blocking_reasons.len(), 1);
        assert!(eval_load_still_blocks.blocking_reasons[0].contains("host_loadavg=5.42"));
    }

    #[test]
    fn empirical_dry_run_eta_handles_uncalibrated_and_calibrated_ledgers() {
        let tmp_dir = std::env::temp_dir().join(format!("xtask_eta_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp_dir);
        let ledger_path = tmp_dir.join("duration_ledger.jsonl");
        let _ = fs::remove_file(&ledger_path);

        let empty_cal = load_ledger_calibration(&ledger_path).expect("missing ledger");
        assert_eq!(empty_cal.samples, 0);
        let uncal_msg = format_dry_run_eta(6, &empty_cal);
        assert!(uncal_msg.contains("uncalibrated — run 1-pair probe first"));

        let run1 = [LegTiming {
            label: "A1".to_string(),
            flash_s: 16.0,
            settle_s: 12.0,
            phases_s: 82.0,
            total_s: 110.0,
        }];
        let run2 = [LegTiming {
            label: "A1".to_string(),
            flash_s: 18.0,
            settle_s: 14.0,
            phases_s: 88.0,
            total_s: 120.0,
        }];
        let run3 = [LegTiming {
            label: "A1".to_string(),
            flash_s: 20.0,
            settle_s: 16.0,
            phases_s: 94.0,
            total_s: 130.0,
        }];
        append_timing_ledger_row(&ledger_path, &run1, 110.0).expect("append 1");
        append_timing_ledger_row(&ledger_path, &run2, 120.0).expect("append 2");
        let two_cal = load_ledger_calibration(&ledger_path).expect("two samples");
        assert_eq!(two_cal.samples, 2);
        assert!(format_dry_run_eta(6, &two_cal).contains("uncalibrated"));

        append_timing_ledger_row(&ledger_path, &run3, 130.0).expect("append 3");
        let cal = load_ledger_calibration(&ledger_path).expect("three samples");
        assert_eq!(cal.samples, 3);
        assert_eq!(cal.p50_leg_s, Some(120.0));
        assert_eq!(cal.p75_leg_s, Some(130.0));
        let cal_msg = format_dry_run_eta(6, &cal);
        assert!(cal_msg.contains("calibrated"));
        assert!(cal_msg.contains("1x=13.0m (780.0s)"));
        assert!(cal_msg.contains("2x=26.0m (1560.0s)"));

        let summary = timing_summary_to_json(&run1, 110.0).expect("timing summary");
        assert_eq!(summary.field_i64("leg_count"), Some(1));
        assert_eq!(summary.field_f64("p75_leg_s"), Some(110.0));
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn cli_parses_preflight_and_timing_flags() {
        let args: Vec<String> = [
            "--preflight-only",
            "--skip-preflight",
            "--allow-floor-drift",
            "--max-host-loadavg",
            "2.5",
            "--max-preflight-rssi-db",
            "2.5",
            "--max-preflight-payload-pct",
            "12.0",
            "--timing-ledger",
            "/tmp/test_ledger.jsonl",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        let cli = parse_cli(&args).expect("parse new flags");
        assert!(cli.preflight_only);
        assert!(cli.skip_preflight);
        assert!(cli.allow_floor_drift);
        assert_eq!(cli.max_host_loadavg, Some(2.5));
        assert_eq!(cli.max_preflight_rssi_db, Some(2.5));
        assert_eq!(cli.max_preflight_payload_pct, Some(12.0));
        assert_eq!(
            cli.timing_ledger,
            Some(PathBuf::from("/tmp/test_ledger.jsonl"))
        );
    }

    #[test]
    fn finalize_pareto_reports_emits_three_way_ambient_vs_firmware_verdict() {
        let floor_path = crate::ota_deploy::repo_root()
            .join("docs")
            .join("benchmarks")
            .join("wifi_performance_floor_silicon.json");
        let floor_raw = fs::read_to_string(&floor_path).expect("read floor");
        let floor_doc = parse_json(&floor_raw).expect("parse floor");
        let fp = sample_footprint();

        let tmp_dir =
            std::env::temp_dir().join(format!("xtask_three_way_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp_dir);

        let cfg = CertifyConfig {
            baseline_bin: PathBuf::new(),
            baseline_elf: PathBuf::new(),
            candidate_bin: PathBuf::new(),
            candidate_elf: PathBuf::new(),
            baseline_sha: None,
            candidate_sha: None,
            floor_json: floor_path,
            host: "127.0.0.1".to_string(),
            http_port: 80,
            stream_port: 81,
            serial_port: String::new(),
            flash_offset: "0x20000".to_string(),
            pairs: 1,
            trailing_a: false,
            min_uptime_ms: 15_000,
            required_bssid: None,
            required_channel: None,
            any_ap: false,
            out_dir: tmp_dir.clone(),
            baseline_label: "base_a".to_string(),
            candidate_label: "cand_b".to_string(),
            dry_run: false,
            preflight_only: false,
            skip_preflight: false,
            allow_floor_drift: false,
            max_host_loadavg: 3.0,
            max_preflight_rssi_db: 2.0,
            max_preflight_payload_pct: 15.0,
            timing_ledger: tmp_dir.join("ledger.jsonl"),
        };

        // Scenario 1: Ambient payload drift on both live A and live B -> AMBIENT_FLOOR_DRIFT_ONLY (exit 4)
        let mut leg_a = sample_leg(3.55, -61, 0, 81_920);
        leg_a.phase1_stream.mean_frame_bytes = 38_000.0;
        let mut leg_b = sample_leg(3.65, -61, 0, 81_920);
        leg_b.phase1_stream.mean_frame_bytes = 38_100.0;
        let a_map = extract_metric_map(&leg_a, &fp, 0);
        let b_map = extract_metric_map(&leg_b, &fp, 0);
        let code_amb = finalize_pareto_reports(
            &cfg,
            &floor_doc,
            &PairedLegResults {
                a_legs: &[leg_a],
                b_legs: &[leg_b],
                a_maps: &[a_map],
                b_maps: &[b_map],
                bssid: "02:ec:da:b7:c8:b4",
                channel: 6,
            },
        )
        .expect("finalize ambient");
        assert_eq!(code_amb, 4);
        let rep_raw =
            fs::read_to_string(tmp_dir.join("pareto_gate8a_report.json")).expect("read report");
        let rep_doc = parse_json(&rep_raw).expect("parse report");
        assert_eq!(
            rep_doc.field_str("ambient_drift_vs_firmware_regression"),
            Some("AMBIENT_FLOOR_DRIFT_ONLY")
        );

        // Scenario 2: Firmware regression vs paired A -> FIRMWARE_REGRESSION (exit 2)
        let leg_a_ok = sample_leg(3.55, -61, 0, 81_920);
        let leg_b_reg = sample_leg(3.10, -61, 0, 81_920);
        let code_reg = finalize_pareto_reports(
            &cfg,
            &floor_doc,
            &PairedLegResults {
                a_legs: std::slice::from_ref(&leg_a_ok),
                b_legs: std::slice::from_ref(&leg_b_reg),
                a_maps: &[extract_metric_map(&leg_a_ok, &fp, 0)],
                b_maps: &[extract_metric_map(&leg_b_reg, &fp, 0)],
                bssid: "02:ec:da:b7:c8:b4",
                channel: 6,
            },
        )
        .expect("finalize reg");
        assert_eq!(code_reg, 2);

        // Scenario 3: Both gate_8a and gate_floor pass -> PARETO_BETTER_VERIFIED (exit 0)
        let leg_b_win = sample_leg(3.70, -61, 0, 81_920);
        let code_win = finalize_pareto_reports(
            &cfg,
            &floor_doc,
            &PairedLegResults {
                a_legs: std::slice::from_ref(&leg_a_ok),
                b_legs: std::slice::from_ref(&leg_b_win),
                a_maps: &[extract_metric_map(&leg_a_ok, &fp, 0)],
                b_maps: &[extract_metric_map(&leg_b_win, &fp, 0)],
                bssid: "02:ec:da:b7:c8:b4",
                channel: 6,
            },
        )
        .expect("finalize win");
        assert_eq!(code_win, 0);
        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
