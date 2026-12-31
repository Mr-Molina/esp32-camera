//! Pure-Rust network, MJPEG stream, ping, serial boot log, and flash helpers
//! for `cargo xtask certify-silicon`.
//!
//! Uses only `std::net::TcpStream`, `std::process::Command`, and
//! `crate::serial_passive` with zero external crates and zero `unsafe` blocks.

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::json_lite::{parse_json, JsonValue};
use crate::serial_passive::{ensure_passive, RawSerial115200, SerialPassiveOptions};

const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_HTTP_READ_ITERS: usize = 4_096;
const MAX_STREAM_READ_ITERS: usize = 200_000;
const MAX_RECONNECT_READ_ITERS: usize = 4_096;
const MAX_FRAME_SEARCH_ITERS: usize = 1_024;
const MAX_BOOT_CAPTURE_ITERS: usize = 256;
const MAX_FLASH_ATTEMPTS: usize = 40;
const MAX_ONLINE_POLL_SECS: usize = 45;
const MAX_UPTIME_SETTLE_POLLS: usize = 120;
const MAX_MIN_UPTIME_MS: u64 = 120_000;
const MAX_STREAM_BUFFER_BYTES: usize = 512 * 1024;

/// Parsed telemetry snapshot from `GET /status`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DeviceStatus {
    /// Fetch round-trip time in milliseconds.
    pub fetch_ms: f64,
    /// Running `EspAppDesc` SHA-256 hex digest.
    pub app_sha256: String,
    /// Active OTA partition (`ota_0` / `ota_1`).
    pub active_partition: String,
    /// Configured camera role label.
    pub role: String,
    /// Active frame resolution string.
    pub framesize: String,
    /// Last JPEG frame size in bytes.
    pub frame_bytes: i64,
    /// Free internal DRAM in bytes.
    pub free_dram: i64,
    /// Free external PSRAM in bytes.
    pub free_psram: i64,
    /// Current Wi-Fi RSSI in dBm.
    pub wifi_rssi: i64,
    /// Monotonic uptime in milliseconds.
    pub uptime_ms: i64,
    /// Active TX A-MPDU MCS index.
    pub burst_mcs: i64,
    /// Whether TX Block-Ack is active (`0` or `1`).
    pub ampdu_ba_active: i64,
    /// Maximum Core 0 loop latency in microseconds.
    pub max_loop_latency_us: i64,
    /// Port 81 frames sent counter.
    pub p81_frames_sent: i64,
    /// Core 1 dropped frames counter.
    pub c1_dropped: i64,
    /// SPSC ring-full events counter.
    pub ring_full_events: i64,
    /// JPEG SOI miss counter.
    pub soi_miss: i64,
    /// DMA overflow aborts counter.
    pub overflow_aborts: i64,
    /// SCCB I2C errors counter.
    pub sccb_errors: i64,
    /// Partial send counter.
    pub send_partial: i64,
    /// A-MPDU subframes transmitted counter.
    pub ampdu_subframes_tx: i64,
    /// Block-Ack subframes acknowledged counter.
    pub ba_subframes_acked: i64,
    /// A-MPDU bursts OK counter.
    pub ampdu_tx_ok: i64,
    /// A-MPDU bursts failed counter.
    pub ampdu_tx_fail: i64,
    /// Block-Ack frames received counter.
    pub ba_acks_rx: i64,
    /// Partial Block-Ack events counter.
    pub ampdu_partial_ba: i64,
    /// RTS/CTS + BA success counter.
    pub rts_ok: i64,
    /// RTS no-CTS counter.
    pub rts_no_cts: i64,
    /// RTS no-BA counter.
    pub rts_no_ba: i64,
    /// A-MPDU HW BA miss counter.
    pub ampdu_hw_ba_miss: i64,
    /// A-MPDU timeout failure counter.
    pub ampdu_fail_timeout: i64,
    /// A-MPDU HW error failure counter.
    pub ampdu_fail_hw_err: i64,
    /// A-MPDU drain failure counter.
    pub ampdu_fail_drain: i64,
    /// Wi-Fi RX rescue counter.
    pub wifi_rx_rescues: i64,
    /// Wi-Fi RX overflow counter.
    pub wifi_rx_overflow: i64,
    /// Wi-Fi RX Ethernet drop counter.
    pub wifi_rx_eth_drops: i64,
    /// Wi-Fi RX recycle error counter.
    pub wifi_rx_recycle_err: i64,
    /// TX global reset counter.
    pub tx_global_reset: i64,
    /// Hardware OFDM RX frame counter.
    pub hw_ofdm: i64,
    /// Hardware CCK RX frame counter.
    pub hw_cck: i64,
    /// Hardware RX abort counter.
    pub hw_abort: i64,
    /// Core 0 net cycles counter.
    pub c0_net_cycles: i64,
    /// Core 0 Port 80 cycles counter.
    pub c0_p80_cycles: i64,
    /// Core 0 Port 81 cycles counter.
    pub c0_p81_cycles: i64,
    /// Core 0 SPSC cycles counter.
    pub c0_spsc_cycles: i64,
    /// Optional AP BSSID if exposed by firmware `/status`.
    pub bssid: Option<String>,
    /// Optional AP channel if exposed by firmware `/status`.
    pub channel: Option<u32>,
}

/// Result of one `GET /snapshot` probe.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SnapshotSample {
    /// Body length in bytes.
    pub bytes: usize,
    /// `true` when `bytes > 1000` with valid JPEG SOI/EOI markers.
    pub valid: bool,
    /// Elapsed round-trip time in milliseconds.
    pub elapsed_ms: f64,
}

/// Result of an MJPEG Port 81 `/stream` capture window.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct StreamMetrics {
    /// Actual duration in seconds.
    pub elapsed_s: f64,
    /// Total HTTP bytes read from stream.
    pub total_bytes: u64,
    /// Effective goodput in Mbps.
    pub goodput_mbps: f64,
    /// Complete JPEG frames received.
    pub frames: usize,
    /// Frames per second.
    pub fps: f64,
    /// Mean JPEG frame length in bytes.
    pub mean_frame_bytes: f64,
    /// Median inter-frame gap in ms.
    pub gap_p50_ms: f64,
    /// 95th percentile inter-frame gap in ms.
    pub gap_p95_ms: f64,
    /// Maximum inter-frame gap in ms.
    pub gap_max_ms: f64,
    /// Count of inter-frame gaps strictly above 150 ms.
    pub gaps_over_150ms: usize,
    /// Socket timeout or reset errors encountered.
    pub errors: usize,
}

/// Parsed summary of `ping -n -i <interval> -c <count> <host>`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PingMetrics {
    /// Transmitted ICMP echo requests.
    pub tx: u32,
    /// Received ICMP echo replies.
    pub rx: u32,
    /// Packet loss percentage.
    pub loss_pct: f64,
    /// Minimum RTT in ms.
    pub min_ms: Option<f64>,
    /// Average RTT in ms.
    pub avg_ms: Option<f64>,
    /// Maximum RTT in ms.
    pub max_ms: Option<f64>,
    /// Standard deviation RTT in ms.
    pub mdev_ms: Option<f64>,
}

/// Summary of Phase 4 Port 81 reconnect latency cycles.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ReconnectMetrics {
    /// Number of successful connect-to-first-frame cycles.
    pub ok: usize,
    /// Total reconnect attempts executed.
    pub total: usize,
    /// Median connect-to-first-frame latency in ms.
    pub p50_ms: Option<f64>,
    /// 95th percentile connect-to-first-frame latency in ms.
    pub p95_ms: Option<f64>,
    /// Maximum connect-to-first-frame latency in ms.
    pub max_ms: Option<f64>,
    /// Count of cycles slower than 300 ms.
    pub over_300ms: usize,
    /// Count of cycles slower than 800 ms.
    pub over_800ms: usize,
}

/// Parameters controlling firmware flashing and AP lock verification.
#[derive(Debug, Clone)]
pub struct FlashTarget<'a> {
    /// Human-readable leg label.
    pub label: &'a str,
    /// Path to packaged `.bin` image.
    pub bin_path: &'a Path,
    /// Expected `app_sha256` after boot, if checked.
    pub expected_sha: Option<&'a str>,
    /// Serial port path for `espflash` and passivity control.
    pub serial_port: &'a str,
    /// Flash partition offset string (e.g. `"0x20000"`).
    pub flash_offset: &'a str,
    /// Target camera IPv4/host address.
    pub host: &'a str,
    /// Target camera HTTP port (default `80`).
    pub http_port: u16,
    /// Required AP BSSID lock, if set.
    pub required_bssid: Option<&'a str>,
    /// Required AP RF channel lock, if set.
    pub required_channel: Option<u32>,
    /// Minimum symmetric post-boot uptime in ms enforced identically on both A
    /// and B legs before Phase 0 so OV2640 AEC converges before Phase 1.
    pub min_uptime_ms: u64,
    /// Optional output directory for persisting `boot_<label>.log` on timeout.
    pub boot_log_dir: Option<&'a Path>,
}

/// Outcome of flashing, AP locking, and post-boot uptime settling for one leg.
#[derive(Debug, Clone, PartialEq)]
pub struct FlashLockOutcome {
    /// Settled initial `/status` snapshot.
    pub status: DeviceStatus,
    /// Locked AP BSSID.
    pub bssid: String,
    /// Locked AP RF channel.
    pub channel: u32,
    /// Total elapsed flash and boot-online seconds (including retries).
    pub flash_s: f64,
    /// Post-lock settle and minimum-uptime wait seconds.
    pub settle_s: f64,
}

/// Parses the 1-minute load average from Linux `/proc/loadavg` contents.
#[must_use]
pub fn parse_proc_loadavg_1m(contents: &str) -> Option<f64> {
    let token = contents.split_whitespace().next()?;
    let val: f64 = token.parse().ok()?;
    if val.is_finite() && val >= 0.0 {
        Some(round_scale(val, 100.0))
    } else {
        None
    }
}

/// Reads the host 1-minute load average from `/proc/loadavg` on Linux.
#[must_use]
pub fn read_host_loadavg_1m() -> Option<f64> {
    let raw = std::fs::read_to_string("/proc/loadavg").ok()?;
    parse_proc_loadavg_1m(&raw)
}

fn ensure(condition: bool, err: &str) -> Result<(), String> {
    if condition {
        Ok(())
    } else {
        Err(err.to_string())
    }
}

/// Rounds `val` to the specified decimal scale (`10.0`, `100.0`, `1000.0`).
#[must_use]
pub fn round_scale(val: f64, scale: f64) -> f64 {
    let r = (val * scale).round() / scale;
    if r == 0.0 {
        0.0
    } else {
        r
    }
}

fn connect_tcp(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, String> {
    ensure(!host.is_empty(), "TCP target host is empty")?;
    ensure(port > 0, "TCP target port must be non-zero")?;
    let addrs = format!("{host}:{port}")
        .to_socket_addrs()
        .map_err(|e| format!("Resolve {host}:{port} failed: {e}"))?;
    let mut last_err = String::from("no resolved socket addresses");
    for addr in addrs.take(16) {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => {
                stream
                    .set_read_timeout(Some(timeout))
                    .map_err(|e| format!("set_read_timeout failed: {e}"))?;
                stream
                    .set_write_timeout(Some(timeout))
                    .map_err(|e| format!("set_write_timeout failed: {e}"))?;
                return Ok(stream);
            }
            Err(err) => last_err = err.to_string(),
        }
    }
    Err(format!("TCP connect to {host}:{port} failed: {last_err}"))
}

fn find_subslice(haystack: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if needle.is_empty() || start >= haystack.len() {
        return None;
    }
    let slice = haystack.get(start..)?;
    slice
        .windows(needle.len())
        .position(|win| win == needle)
        .map(|rel| start + rel)
}

fn parse_http_status_and_len(header_bytes: &[u8]) -> Result<(u16, Option<usize>, bool), String> {
    let text = std::str::from_utf8(header_bytes)
        .map_err(|e| format!("Non-UTF-8 HTTP response header: {e}"))?;
    let mut lines = text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "Empty HTTP response".to_string())?;
    let code_str = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| format!("Malformed HTTP status line '{status_line}'"))?;
    let status_code: u16 = code_str
        .parse()
        .map_err(|_| format!("Invalid HTTP status code '{code_str}'"))?;
    ensure(status_code >= 100, "HTTP status code below 100")?;

    let mut content_length = None;
    let mut is_chunked = false;
    for line in lines.take(128) {
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("content-length") {
            let parsed: usize = val
                .trim()
                .parse()
                .map_err(|_| format!("Invalid Content-Length '{}'", val.trim()))?;
            content_length = Some(parsed);
        } else if name.trim().eq_ignore_ascii_case("transfer-encoding")
            && val.to_ascii_lowercase().contains("chunked")
        {
            is_chunked = true;
        }
    }
    Ok((status_code, content_length, is_chunked))
}

fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    ensure(raw.len() <= MAX_HTTP_BODY_BYTES, "Chunked body too large")?;
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut done = false;
    for _ in 0..MAX_HTTP_READ_ITERS {
        let Some(crlf) = find_subslice(raw, b"\r\n", pos) else {
            break;
        };
        let size_slice = raw
            .get(pos..crlf)
            .ok_or_else(|| "Chunk size OOB".to_string())?;
        let size_str = std::str::from_utf8(size_slice)
            .map_err(|e| format!("Invalid chunk size UTF-8: {e}"))?;
        let hex_only = size_str.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_only, 16)
            .map_err(|_| format!("Invalid hex chunk size '{hex_only}'"))?;
        pos = crlf + 2;
        if chunk_len == 0 {
            done = true;
            break;
        }
        let end = pos
            .checked_add(chunk_len)
            .ok_or_else(|| "Chunk length overflow".to_string())?;
        ensure(end + 2 <= raw.len(), "Truncated HTTP chunk payload")?;
        ensure(
            out.len().saturating_add(chunk_len) <= MAX_HTTP_BODY_BYTES,
            "Decoded chunked body exceeds limit",
        )?;
        let chunk = raw
            .get(pos..end)
            .ok_or_else(|| "Chunk slice OOB".to_string())?;
        out.extend_from_slice(chunk);
        pos = end + 2;
    }
    ensure(done, "Incomplete HTTP chunked body")?;
    Ok(out)
}

/// Performs an HTTP/1.1 `GET` over raw `TcpStream` with bounded response cap.
///
/// # Errors
/// Returns an error if the TCP connection fails, status != 200, or body is
/// truncated.
pub fn http_get_raw(
    host: &str,
    port: u16,
    path: &str,
    timeout: Duration,
) -> Result<(u16, Vec<u8>, f64), String> {
    ensure(path.starts_with('/'), "HTTP path must start with '/'")?;
    let start = Instant::now();
    let mut stream = connect_tcp(host, port, timeout)?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("HTTP GET write failed: {e}"))?;

    let mut raw = Vec::with_capacity(4096);
    let mut chunk = [0u8; 8192];
    let mut header_end: Option<usize> = None;
    let mut expected_len: Option<usize> = None;
    for _ in 0..MAX_HTTP_READ_ITERS {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                ensure(
                    raw.len().saturating_add(n) <= MAX_HTTP_BODY_BYTES,
                    "HTTP response exceeds 4 MiB cap",
                )?;
                let slice = chunk.get(..n).ok_or_else(|| "Read slice OOB".to_string())?;
                raw.extend_from_slice(slice);
                if header_end.is_none() {
                    if let Some(pos) = find_subslice(&raw, b"\r\n\r\n", 0) {
                        let (_, clen, _) = parse_http_status_and_len(&raw[..pos])?;
                        header_end = Some(pos);
                        expected_len = clen;
                    }
                }
                if let (Some(hend), Some(clen)) = (header_end, expected_len) {
                    if raw.len() >= hend + 4 + clen {
                        break;
                    }
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(format!("HTTP GET read failed: {err}")),
        }
    }
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    let hend = header_end.ok_or_else(|| "HTTP response missing header terminator".to_string())?;
    let (status, clen, is_chunked) = parse_http_status_and_len(&raw[..hend])?;
    let body_raw = raw
        .get(hend + 4..)
        .ok_or_else(|| "HTTP body slice OOB".to_string())?;
    let body = if is_chunked {
        decode_chunked_body(body_raw)?
    } else if let Some(len) = clen {
        ensure(body_raw.len() >= len, "Truncated HTTP Content-Length body")?;
        body_raw[..len].to_vec()
    } else {
        body_raw.to_vec()
    };
    Ok((status, body, elapsed_ms))
}

fn json_i64_or_zero(doc: &JsonValue, key: &str) -> i64 {
    if let Some(v) = doc.field_i64(key) {
        return v;
    }
    if let Some(flag) = doc.field_bool(key) {
        return i64::from(flag);
    }
    0
}

fn populate_wifi_and_cycle_counters(doc: &JsonValue, st: &mut DeviceStatus) {
    st.ampdu_subframes_tx = json_i64_or_zero(doc, "ampdu_subframes_tx");
    st.ba_subframes_acked = json_i64_or_zero(doc, "ba_subframes_acked");
    st.ampdu_tx_ok = json_i64_or_zero(doc, "ampdu_tx_ok");
    st.ampdu_tx_fail = json_i64_or_zero(doc, "ampdu_tx_fail");
    st.ba_acks_rx = json_i64_or_zero(doc, "ba_acks_rx");
    st.ampdu_partial_ba = json_i64_or_zero(doc, "ampdu_partial_ba");
    st.rts_ok = json_i64_or_zero(doc, "rts_ok");
    st.rts_no_cts = json_i64_or_zero(doc, "rts_no_cts");
    st.rts_no_ba = json_i64_or_zero(doc, "rts_no_ba");
    st.ampdu_hw_ba_miss = json_i64_or_zero(doc, "ampdu_hw_ba_miss");
    st.ampdu_fail_timeout = json_i64_or_zero(doc, "ampdu_fail_timeout");
    st.ampdu_fail_hw_err = json_i64_or_zero(doc, "ampdu_fail_hw_err");
    st.ampdu_fail_drain = json_i64_or_zero(doc, "ampdu_fail_drain");
    st.wifi_rx_rescues = json_i64_or_zero(doc, "wifi_rx_rescues");
    st.wifi_rx_overflow = json_i64_or_zero(doc, "wifi_rx_overflow");
    st.wifi_rx_eth_drops = json_i64_or_zero(doc, "wifi_rx_eth_drops");
    st.wifi_rx_recycle_err = json_i64_or_zero(doc, "wifi_rx_recycle_err");
    st.tx_global_reset = json_i64_or_zero(doc, "tx_global_reset");
    st.hw_ofdm = json_i64_or_zero(doc, "hw_ofdm");
    st.hw_cck = json_i64_or_zero(doc, "hw_cck");
    st.hw_abort = json_i64_or_zero(doc, "hw_abort");
    st.c0_net_cycles = json_i64_or_zero(doc, "c0_net_cycles");
    st.c0_p80_cycles = json_i64_or_zero(doc, "c0_p80_cycles");
    st.c0_p81_cycles = json_i64_or_zero(doc, "c0_p81_cycles");
    st.c0_spsc_cycles = json_i64_or_zero(doc, "c0_spsc_cycles");
}

/// Parses a `/status` JSON payload into [`DeviceStatus`].
///
/// # Errors
/// Returns an error if the JSON payload is invalid or not an object.
pub fn parse_device_status(body: &str, fetch_ms: f64) -> Result<DeviceStatus, String> {
    ensure(!body.is_empty(), "Empty /status JSON body")?;
    let doc = parse_json(body)?;
    ensure(
        doc.as_object().is_some(),
        "/status payload is not a JSON object",
    )?;
    let bssid = doc
        .field_str("bssid")
        .or_else(|| doc.field_str("wifi_bssid"))
        .map(str::to_ascii_lowercase);
    let channel = doc
        .field_i64("channel")
        .or_else(|| doc.field_i64("wifi_channel"))
        .and_then(|c| u32::try_from(c).ok());

    let mut st = DeviceStatus {
        fetch_ms,
        app_sha256: doc.field_str("app_sha256").unwrap_or("").to_string(),
        active_partition: doc.field_str("active_partition").unwrap_or("").to_string(),
        role: doc.field_str("role").unwrap_or("").to_string(),
        framesize: doc.field_str("framesize").unwrap_or("").to_string(),
        frame_bytes: json_i64_or_zero(&doc, "frame_bytes"),
        free_dram: json_i64_or_zero(&doc, "free_dram"),
        free_psram: json_i64_or_zero(&doc, "free_psram"),
        wifi_rssi: json_i64_or_zero(&doc, "wifi_rssi"),
        uptime_ms: json_i64_or_zero(&doc, "uptime_ms"),
        burst_mcs: json_i64_or_zero(&doc, "burst_mcs"),
        ampdu_ba_active: json_i64_or_zero(&doc, "ampdu_ba_active"),
        max_loop_latency_us: json_i64_or_zero(&doc, "max_loop_latency_us"),
        p81_frames_sent: json_i64_or_zero(&doc, "p81_frames_sent"),
        c1_dropped: json_i64_or_zero(&doc, "c1_dropped"),
        ring_full_events: json_i64_or_zero(&doc, "ring_full_events"),
        soi_miss: json_i64_or_zero(&doc, "soi_miss"),
        overflow_aborts: json_i64_or_zero(&doc, "overflow_aborts"),
        sccb_errors: json_i64_or_zero(&doc, "sccb_errors"),
        send_partial: json_i64_or_zero(&doc, "send_partial"),
        bssid,
        channel,
        ..DeviceStatus::default()
    };
    populate_wifi_and_cycle_counters(&doc, &mut st);
    Ok(st)
}

/// Fetches and parses `GET /status` from the target camera.
///
/// # Errors
/// Returns an error if HTTP status != 200 or JSON parsing fails.
pub fn fetch_status(host: &str, port: u16, timeout: Duration) -> Result<DeviceStatus, String> {
    let (status, body, elapsed_ms) = http_get_raw(host, port, "/status", timeout)?;
    ensure(status == 200, "GET /status returned non-200 status")?;
    let text =
        std::str::from_utf8(&body).map_err(|e| format!("/status body invalid UTF-8: {e}"))?;
    parse_device_status(text, elapsed_ms)
}

/// Fetches `GET /snapshot` and verifies JPEG SOI/EOI markers.
///
/// # Errors
/// Returns an error if the TCP connection fails or HTTP status != 200.
pub fn fetch_snapshot(host: &str, port: u16, timeout: Duration) -> Result<SnapshotSample, String> {
    let (status, body, elapsed_ms) = http_get_raw(host, port, "/snapshot", timeout)?;
    ensure(status == 200, "GET /snapshot returned non-200 status")?;
    let valid =
        body.len() > 1000 && body.starts_with(&[0xFF, 0xD8]) && body.ends_with(&[0xFF, 0xD9]);
    ensure(elapsed_ms.is_finite(), "Non-finite snapshot latency")?;
    Ok(SnapshotSample {
        bytes: body.len(),
        valid,
        elapsed_ms,
    })
}

fn drain_jpeg_frames(
    buf: &mut Vec<u8>,
    has_soi: &mut bool,
    frame_sizes: &mut Vec<usize>,
    frame_times: &mut Vec<Instant>,
) -> Result<(), String> {
    ensure(
        buf.len() <= MAX_STREAM_BUFFER_BYTES * 2,
        "Stream buffer overflow",
    )?;
    let mut extracted = 0usize;
    for _ in 0..MAX_FRAME_SEARCH_ITERS {
        if !*has_soi {
            let Some(soi) = find_subslice(buf, &[0xFF, 0xD8], 0) else {
                if buf.len() > 4 {
                    let keep_from = buf.len() - 2;
                    let _drained = buf.drain(..keep_from);
                }
                break;
            };
            if soi > 0 {
                let _drained = buf.drain(..soi);
            }
            *has_soi = true;
        }
        let Some(eoi) = find_subslice(buf, &[0xFF, 0xD9], 2) else {
            break;
        };
        let frame_len = eoi + 2;
        frame_sizes.push(frame_len);
        frame_times.push(Instant::now());
        let _drained = buf.drain(..frame_len);
        *has_soi = false;
        extracted += 1;
    }
    ensure(
        extracted < MAX_FRAME_SEARCH_ITERS,
        "Frame loop bound exceeded",
    )?;
    Ok(())
}

fn compute_stream_metrics(
    elapsed_s: f64,
    total_bytes: u64,
    frame_sizes: &[usize],
    frame_times: &[Instant],
    errors: usize,
) -> StreamMetrics {
    let safe_elapsed = elapsed_s.max(0.001);
    let mut gaps_ms = Vec::with_capacity(frame_times.len().saturating_sub(1));
    for idx in 1..frame_times.len() {
        let dt = frame_times[idx]
            .saturating_duration_since(frame_times[idx - 1])
            .as_secs_f64()
            * 1000.0;
        gaps_ms.push(dt);
    }
    gaps_ms.sort_by(f64::total_cmp);
    let gaps_over_150ms = gaps_ms.iter().filter(|&&g| g > 150.0).count();
    let gap_p50 = percentile_from_sorted(&gaps_ms, 50, 100).unwrap_or(0.0);
    let gap_p95 = percentile_from_sorted(&gaps_ms, 95, 100).unwrap_or(0.0);
    let gap_max = gaps_ms.last().copied().unwrap_or(0.0);

    let sum_sizes: u64 = frame_sizes
        .iter()
        .map(|&s| u64::try_from(s).unwrap_or(0))
        .sum();
    let mean_bytes = if frame_sizes.is_empty() {
        0.0
    } else {
        u64_to_f64(sum_sizes) / usize_to_f64(frame_sizes.len())
    };
    let goodput_mbps = (u64_to_f64(total_bytes) * 8.0) / (safe_elapsed * 1_000_000.0);
    let fps = usize_to_f64(frame_sizes.len()) / safe_elapsed;

    StreamMetrics {
        elapsed_s: round_scale(safe_elapsed, 1000.0),
        total_bytes,
        goodput_mbps: round_scale(goodput_mbps, 1000.0),
        frames: frame_sizes.len(),
        fps: round_scale(fps, 100.0),
        mean_frame_bytes: round_scale(mean_bytes, 10.0),
        gap_p50_ms: round_scale(gap_p50, 10.0),
        gap_p95_ms: round_scale(gap_p95, 10.0),
        gap_max_ms: round_scale(gap_max, 10.0),
        gaps_over_150ms,
        errors,
    }
}

/// Converts `u64` to `f64` cleanly without pedantic cast lints.
#[must_use]
pub fn u64_to_f64(val: u64) -> f64 {
    let hi = f64::from(u32::try_from(val >> 32).unwrap_or(u32::MAX));
    let lo = f64::from(u32::try_from(val & 0xFFFF_FFFF).unwrap_or(u32::MAX));
    hi * 4_294_967_296.0 + lo
}

/// Converts `usize` to `f64` cleanly without pedantic cast lints.
#[must_use]
pub fn usize_to_f64(val: usize) -> f64 {
    u64_to_f64(u64::try_from(val).unwrap_or(u64::MAX))
}

/// Selects a percentile element from a pre-sorted non-empty slice matching
/// Python's `srt[int(len(srt) * num / den)]` indexing.
#[must_use]
pub fn percentile_from_sorted(sorted: &[f64], num: usize, den: usize) -> Option<f64> {
    if sorted.is_empty() || den == 0 {
        return None;
    }
    let idx = (sorted.len() * num / den).min(sorted.len() - 1);
    sorted.get(idx).copied()
}

fn read_mjpeg_loop(
    stream: &mut TcpStream,
    duration: Duration,
    stop_flag: Option<&AtomicBool>,
    t_start: Instant,
) -> Result<(u64, Vec<usize>, Vec<Instant>, usize), String> {
    let mut buf = Vec::with_capacity(65_536);
    let mut chunk = [0u8; 16_384];
    let mut header_done = false;
    let mut has_soi = false;
    let mut total_bytes = 0u64;
    let mut frame_sizes = Vec::new();
    let mut frame_times = Vec::new();
    let mut errors = 0usize;

    for _ in 0..MAX_STREAM_READ_ITERS {
        let stopped = stop_flag.is_some_and(|ev| ev.load(Ordering::Relaxed));
        if t_start.elapsed() >= duration || stopped {
            break;
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                total_bytes = total_bytes.saturating_add(u64::try_from(n).unwrap_or(0));
                if let Some(slice) = chunk.get(..n) {
                    buf.extend_from_slice(slice);
                }
                if !header_done {
                    if let Some(pos) = find_subslice(&buf, b"\r\n\r\n", 0) {
                        let _drained = buf.drain(..pos + 4);
                        header_done = true;
                    } else {
                        continue;
                    }
                }
                drain_jpeg_frames(&mut buf, &mut has_soi, &mut frame_sizes, &mut frame_times)?;
                if buf.len() > MAX_STREAM_BUFFER_BYTES {
                    buf.clear();
                    has_soi = false;
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(_) => {
                errors += 1;
                break;
            }
        }
    }
    ensure(
        frame_sizes.len() == frame_times.len(),
        "Frame metadata mismatch",
    )?;
    Ok((total_bytes, frame_sizes, frame_times, errors))
}

/// Streams MJPEG from Port 81 `/stream` for `duration` seconds.
///
/// # Errors
/// Returns an error if the initial TCP connection or HTTP request write fails.
pub fn run_mjpeg_stream(
    host: &str,
    stream_port: u16,
    duration: Duration,
    stop_flag: Option<&AtomicBool>,
) -> Result<StreamMetrics, String> {
    ensure(
        duration > Duration::ZERO,
        "Stream duration must be positive",
    )?;
    let mut stream = connect_tcp(host, stream_port, Duration::from_secs(5))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| format!("Stream read timeout failed: {e}"))?;
    let req =
        format!("GET /stream HTTP/1.1\r\nHost: {host}:{stream_port}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("Stream request write failed: {e}"))?;
    let t_start = Instant::now();
    let (total_bytes, frame_sizes, frame_times, errors) =
        read_mjpeg_loop(&mut stream, duration, stop_flag, t_start)?;
    Ok(compute_stream_metrics(
        t_start.elapsed().as_secs_f64(),
        total_bytes,
        &frame_sizes,
        &frame_times,
        errors,
    ))
}

fn single_reconnect_cycle(host: &str, stream_port: u16) -> Option<f64> {
    let t0 = Instant::now();
    let Ok(mut stream) = connect_tcp(host, stream_port, Duration::from_secs(4)) else {
        return None;
    };
    let req =
        format!("GET /stream HTTP/1.1\r\nHost: {host}:{stream_port}\r\nConnection: close\r\n\r\n");
    if stream.write_all(req.as_bytes()).is_err() {
        return None;
    }
    let mut buf = Vec::with_capacity(65_536);
    let mut chunk = [0u8; 16_384];
    for _ in 0..MAX_RECONNECT_READ_ITERS {
        if t0.elapsed() >= Duration::from_secs(4) {
            break;
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if let Some(slice) = chunk.get(..n) {
                    buf.extend_from_slice(slice);
                }
                if let Some(hdr) = find_subslice(&buf, b"\r\n\r\n", 0) {
                    if let Some(soi) = find_subslice(&buf, &[0xFF, 0xD8], hdr + 4) {
                        if find_subslice(&buf, &[0xFF, 0xD9], soi + 2).is_some() {
                            return Some(t0.elapsed().as_secs_f64() * 1000.0);
                        }
                    }
                }
                if buf.len() > MAX_STREAM_BUFFER_BYTES {
                    break;
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    None
}

/// Runs `cycles` consecutive connect-to-first-frame cycles against Port 81.
///
/// # Errors
/// Returns an error if `cycles` is zero or exceeds 256.
pub fn run_reconnect_cycles(
    host: &str,
    stream_port: u16,
    cycles: usize,
    inter_delay: Duration,
) -> Result<ReconnectMetrics, String> {
    const MAX_CYCLES: usize = 256;
    ensure(
        cycles > 0 && cycles <= MAX_CYCLES,
        "Invalid reconnect cycles",
    )?;
    ensure(!host.is_empty(), "Empty reconnect host")?;
    let mut latencies = Vec::with_capacity(cycles);
    for idx in 0..MAX_CYCLES {
        if idx >= cycles {
            break;
        }
        if let Some(ms) = single_reconnect_cycle(host, stream_port) {
            latencies.push(ms);
        }
        if !inter_delay.is_zero() {
            thread::sleep(inter_delay);
        }
    }
    latencies.sort_by(f64::total_cmp);
    let over_300ms = latencies.iter().filter(|&&x| x > 300.0).count();
    let over_800ms = latencies.iter().filter(|&&x| x > 800.0).count();
    Ok(ReconnectMetrics {
        ok: latencies.len(),
        total: cycles,
        p50_ms: percentile_from_sorted(&latencies, 50, 100).map(|v| round_scale(v, 10.0)),
        p95_ms: percentile_from_sorted(&latencies, 95, 100).map(|v| round_scale(v, 10.0)),
        max_ms: latencies.last().map(|&v| round_scale(v, 10.0)),
        over_300ms,
        over_800ms,
    })
}

/// Parses Linux `iputils-ping` summary stdout without regex dependencies.
#[must_use]
pub fn parse_ping_output(stdout: &str, expected_count: u32) -> PingMetrics {
    let mut metrics = PingMetrics {
        tx: expected_count,
        rx: 0,
        loss_pct: 100.0,
        min_ms: None,
        avg_ms: None,
        max_ms: None,
        mdev_ms: None,
    };
    for line in stdout.lines().take(512) {
        if line.contains("packets transmitted") && line.contains("packet loss") {
            let mut tx_val = None;
            let mut rx_val = None;
            let mut loss_val = None;
            for part in line.split(',').take(8) {
                let trimmed = part.trim();
                if trimmed.contains("packets transmitted") {
                    tx_val = trimmed
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse().ok());
                } else if trimmed.contains("received") {
                    rx_val = trimmed
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse().ok());
                } else if trimmed.contains("packet loss") {
                    loss_val = trimmed
                        .split('%')
                        .next()
                        .and_then(|s| s.split_whitespace().last())
                        .and_then(|s| s.parse().ok());
                }
            }
            if let (Some(tx), Some(rx), Some(loss)) = (tx_val, rx_val, loss_val) {
                metrics.tx = tx;
                metrics.rx = rx;
                metrics.loss_pct = loss;
            }
        } else if let Some((_, rhs)) = line.split_once("rtt min/avg/max/mdev =") {
            let stats_part = rhs.split_whitespace().next().unwrap_or("");
            let nums: Vec<f64> = stats_part
                .split('/')
                .take(4)
                .filter_map(|s| s.parse::<f64>().ok())
                .collect();
            if nums.len() == 4 {
                metrics.min_ms = Some(nums[0]);
                metrics.avg_ms = Some(nums[1]);
                metrics.max_ms = Some(nums[2]);
                metrics.mdev_ms = Some(nums[3]);
            }
        }
    }
    metrics
}

/// Runs `ping -n -i <interval_s> -c <count> <host>` via `Command`.
///
/// # Errors
/// Returns an error if spawning `ping` fails.
pub fn run_ping(host: &str, count: u32, interval_s: f64) -> Result<PingMetrics, String> {
    ensure(!host.is_empty(), "Ping host is empty")?;
    ensure(count > 0 && count <= 1000, "Ping count out of bounds")?;
    let out = Command::new("ping")
        .arg("-n")
        .arg("-i")
        .arg(format!("{interval_s:.2}"))
        .arg("-c")
        .arg(count.to_string())
        .arg(host)
        .output()
        .map_err(|e| format!("Failed to execute ping: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    Ok(parse_ping_output(&stdout, count))
}

fn is_mac_address(token: &str) -> bool {
    if token.len() != 17 {
        return false;
    }
    for (idx, byte) in token.as_bytes().iter().enumerate() {
        if idx % 3 == 2 {
            if *byte != b':' {
                return false;
            }
        } else if !byte.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// Parses AP BSSID and channel from captured ESP32 boot UART log lines.
#[must_use]
pub fn parse_boot_ap_log(text: &str) -> (Option<String>, Option<u32>) {
    let mut bssid = None;
    let mut channel = None;
    for line in text.lines().take(4096) {
        if line.contains("Strongest ") {
            if let Some((_, ch_tail)) = line.split_once("ch=") {
                let digits: String = ch_tail.chars().take_while(char::is_ascii_digit).collect();
                if let Ok(ch) = digits.parse::<u32>() {
                    channel = Some(ch);
                }
            }
            if let Some((_, mac_tail)) = line.split_once("bssid=") {
                let candidate = mac_tail.get(..17).unwrap_or("");
                if is_mac_address(candidate) {
                    bssid = Some(candidate.to_ascii_lowercase());
                }
            }
        }
        if let Some((_, tail)) = line.split_once("Connected to AP (channel ") {
            let digits: String = tail.chars().take_while(char::is_ascii_digit).collect();
            if let Ok(ch) = digits.parse::<u32>() {
                channel = Some(ch);
            }
        }
    }
    (bssid, channel)
}

/// Captured ESP32 boot UART output and parsed AP lock metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BootCapture {
    /// Parsed AP BSSID in lowercase hex, if observed.
    pub bssid: Option<String>,
    /// Parsed AP RF channel, if observed.
    pub channel: Option<u32>,
    /// Raw UTF-8-lossy UART transcript retained for timeout forensics.
    pub raw_log: String,
}

fn capture_boot_log_from<T: RomSerialTransport>(
    serial: &mut T,
    serial_port: &str,
    window: Duration,
    pulse_en_reset: bool,
) -> BootCapture {
    if let Err(err) = serial.set_dtr_rts(false, false) {
        eprintln!("[WARN] Failed to clear DTR/RTS on {serial_port}: {err}");
    }
    if pulse_en_reset {
        // Hold one open fd across the single EN reset pulse (`DTR=0, RTS=1`)
        // so Linux `ch341` `tty_port_open()` cannot glitch `EN`/`IO0` mid-boot.
        serial.sleep(Duration::from_millis(50));
        let _ = serial.flush_rx();
        if let Err(err) = serial.set_dtr_rts(false, true) {
            eprintln!("[WARN] Failed to assert EN reset on {serial_port}: {err}");
        }
        serial.sleep(Duration::from_millis(100));
        if let Err(err) = serial.set_dtr_rts(false, false) {
            eprintln!("[WARN] Failed to release EN reset on {serial_port}: {err}");
        }
    }
    let mut buf = Vec::with_capacity(16_384);
    let mut chunk = [0u8; 4096];
    let t0 = Instant::now();
    for _ in 0..MAX_BOOT_CAPTURE_ITERS {
        if t0.elapsed() >= window || buf.len() >= 131_072 {
            break;
        }
        match serial.read_timeout(&mut chunk, Duration::from_millis(200)) {
            Ok(0) => {}
            Ok(n) => {
                if let Some(slice) = chunk.get(..n) {
                    buf.extend_from_slice(slice);
                    if slice.contains(&b'\n') {
                        let text = String::from_utf8_lossy(&buf);
                        let (bssid, channel) = parse_boot_ap_log(&text);
                        if bssid.is_some() && channel.is_some() {
                            return BootCapture {
                                bssid,
                                channel,
                                raw_log: text.into_owned(),
                            };
                        }
                    }
                }
            }
            Err(err) => {
                eprintln!("[WARN] Boot UART read stopped on {serial_port}: {err}");
                break;
            }
        }
    }
    let raw_log = String::from_utf8_lossy(&buf).into_owned();
    let (bssid, channel) = parse_boot_ap_log(&raw_log);
    BootCapture {
        bssid,
        channel,
        raw_log,
    }
}

/// Captures ESP32 boot UART output for `window` over a single raw fd,
/// optionally driving one clean `EN` reset pulse after `--after no-reset`.
///
/// # Errors
/// Returns an error if the serial port cannot be opened or `window > 30s`.
pub fn capture_boot_ap_with_reset(
    serial_port: &str,
    window: Duration,
    pulse_en_reset: bool,
) -> Result<BootCapture, String> {
    ensure(!serial_port.is_empty(), "Serial port path is empty")?;
    ensure(window <= Duration::from_secs(30), "Boot window exceeds 30s")?;
    let mut serial = crate::serial_passive::RawSerial115200::open(serial_port)?;
    Ok(capture_boot_log_from(
        &mut serial,
        serial_port,
        window,
        pulse_en_reset,
    ))
}

/// Captures ESP32 boot UART output for `window` seconds without pulsing reset.
///
/// # Errors
/// Returns an error if the serial port cannot be opened.
pub fn capture_boot_ap_info(
    serial_port: &str,
    window: Duration,
) -> Result<(Option<String>, Option<u32>), String> {
    let cap = capture_boot_ap_with_reset(serial_port, window, false)?;
    Ok((cap.bssid, cap.channel))
}

fn sanitize_boot_log_label(label: &str) -> String {
    let mut safe = String::new();
    for ch in label.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            safe.push(ch);
        } else {
            safe.push('_');
        }
    }
    let trimmed = safe.trim_matches('_');
    if trimmed.is_empty() {
        "leg".to_string()
    } else {
        trimmed.to_string()
    }
}

fn persist_boot_log(dir: &Path, label: &str, raw_log: &str) -> Result<PathBuf, String> {
    fs::create_dir_all(dir)
        .map_err(|e| format!("Failed to create boot log dir {}: {e}", dir.display()))?;
    let filename = format!("boot_{}.log", sanitize_boot_log_label(label));
    let path = dir.join(filename);
    fs::write(&path, raw_log.as_bytes())
        .map_err(|e| format!("Failed to write boot log {}: {e}", path.display()))?;
    Ok(path)
}

fn ensure_serial_passive_no_http(serial_port: &str) -> Result<(), String> {
    ensure(!serial_port.is_empty(), "Serial port path is empty")?;
    let opts = SerialPassiveOptions {
        port: serial_port.to_string(),
        host: String::new(),
        status_url: String::new(),
        check_http: false,
        timeout: Duration::from_secs(3),
    };
    ensure_passive(&opts)
}

fn poll_device_online(
    host: &str,
    http_port: u16,
    expected_sha: Option<&str>,
) -> Option<DeviceStatus> {
    for _ in 0..MAX_ONLINE_POLL_SECS {
        if let Ok(st) = fetch_status(host, http_port, Duration::from_secs(2)) {
            let sha_ok = expected_sha.is_none_or(|exp| st.app_sha256 == exp);
            if sha_ok {
                return Some(st);
            }
        }
        thread::sleep(Duration::from_secs(1));
    }
    None
}

fn ap_lock_matches(
    required_bssid: Option<&str>,
    required_channel: Option<u32>,
    bssid: Option<&str>,
    ch: Option<u32>,
) -> bool {
    let bssid_ok = match (required_bssid, bssid) {
        (Some(req), Some(got)) => req.eq_ignore_ascii_case(got),
        (None, Some(_)) => true,
        _ => false,
    };
    let ch_ok = match (required_channel, ch) {
        (Some(req), Some(got)) => req == got,
        (None, Some(_)) => true,
        _ => false,
    };
    bssid_ok && ch_ok
}

const SLIP_END: u8 = 0xC0;
const SLIP_ESC: u8 = 0xDB;
const SLIP_ESC_END: u8 = 0xDC;
const SLIP_ESC_ESC: u8 = 0xDD;

const ROM_CMD_SYNC: u8 = 0x08;
const ROM_CMD_WRITE_REG: u8 = 0x09;
const ROM_CMD_READ_REG: u8 = 0x0A;

const MAX_SLIP_PACKET_BYTES: usize = 1_024;
const MAX_ROM_READ_ITERS: usize = 64;
const ROM_SYNC_ATTEMPTS: usize = 8;

// Authoritative ESP32 SPI0/SPI1/GPIO/IO_MUX MMIO addresses (Invariant 72).
const SPI0_PIN_REG: u32 = 0x3FF4_3034;
const SPI1_CMD_REG: u32 = 0x3FF4_2000;
const SPI1_ADDR_REG: u32 = 0x3FF4_2004;
const SPI1_CTRL_REG: u32 = 0x3FF4_2008;
const SPI1_CLOCK_REG: u32 = 0x3FF4_2018;
const SPI1_USER_REG: u32 = 0x3FF4_201C;
const SPI1_USER1_REG: u32 = 0x3FF4_2020;
const SPI1_USER2_REG: u32 = 0x3FF4_2024;
const SPI1_MOSI_DLEN_REG: u32 = 0x3FF4_2028;
const SPI1_MISO_DLEN_REG: u32 = 0x3FF4_202C;
const SPI1_PIN_REG: u32 = 0x3FF4_2034;
const SPI1_W0_REG: u32 = 0x3FF4_2080;

const GPIO_OUT_W1TS_REG: u32 = 0x3FF4_4008;
const GPIO_ENABLE_W1TS_REG: u32 = 0x3FF4_4024;
const GPIO_FUNC16_OUT_SEL_CFG_REG: u32 = 0x3FF4_4570;
const GPIO_FUNC17_OUT_SEL_CFG_REG: u32 = 0x3FF4_4574;
const IO_MUX_GPIO16_REG: u32 = 0x3FF4_904C;
const IO_MUX_GPIO17_REG: u32 = 0x3FF4_9050;

const SPICLK_OUT_IDX: u32 = 0;
const SPICS1_OUT_IDX: u32 = 6;
const SIG_GPIO_OUT_IDX: u32 = 0x100;
const SPI_USR: u32 = 1 << 18;
const SPI_FREAD_MODE_MASK: u32 = (1 << 14) | (1 << 20) | (1 << 23) | (1 << 24);
const SPI_WP_REG: u32 = 1 << 21;
const SPI_FREAD_QIO: u32 = 1 << 24;
const SPI_USR_QPI_MOSI: u32 = (1 << 27) | (1 << 15) | (1 << 5) | (1 << 4);
const SPI1_FALLBACK_CLOCK: u32 = 0x0000_1001;
const IO_MUX_GPIO16_PULLUP: u32 = 0x2B00;
const IO_MUX_GPIO17_DRIVE: u32 = 0x2800;

trait RomSerialTransport {
    fn set_dtr_rts(&mut self, dtr: bool, rts: bool) -> Result<(), String>;
    fn flush_rx(&mut self) -> Result<(), String>;
    fn write_all(&mut self, data: &[u8]) -> Result<(), String>;
    fn read_timeout(&mut self, buf: &mut [u8], timeout: Duration) -> Result<usize, String>;
    fn sleep(&self, dur: Duration) {
        thread::sleep(dur);
    }
}

impl RomSerialTransport for RawSerial115200 {
    fn set_dtr_rts(&mut self, dtr: bool, rts: bool) -> Result<(), String> {
        Self::set_dtr_rts(self, dtr, rts)
    }

    fn flush_rx(&mut self) -> Result<(), String> {
        Self::flush_rx(self)
    }

    fn write_all(&mut self, data: &[u8]) -> Result<(), String> {
        Self::write_all(self, data)
    }

    fn read_timeout(&mut self, buf: &mut [u8], timeout: Duration) -> Result<usize, String> {
        Self::read_timeout(self, buf, timeout)
    }
}

fn slip_encode(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len().saturating_add(8));
    out.push(SLIP_END);
    for &byte in payload {
        match byte {
            SLIP_ESC => {
                out.push(SLIP_ESC);
                out.push(SLIP_ESC_ESC);
            }
            SLIP_END => {
                out.push(SLIP_ESC);
                out.push(SLIP_ESC_END);
            }
            other => out.push(other),
        }
    }
    out.push(SLIP_END);
    out
}

#[derive(Default)]
struct SlipDecoder {
    in_pkt: bool,
    esc: bool,
    buf: Vec<u8>,
}

impl SlipDecoder {
    fn push_byte(&mut self, byte: u8) -> Option<Vec<u8>> {
        if byte == SLIP_END {
            if self.in_pkt && !self.buf.is_empty() {
                self.in_pkt = false;
                self.esc = false;
                return Some(std::mem::take(&mut self.buf));
            }
            self.in_pkt = true;
            self.esc = false;
            self.buf.clear();
            return None;
        }
        if !self.in_pkt {
            return None;
        }
        let decoded = if self.esc {
            self.esc = false;
            if byte == SLIP_ESC_END {
                SLIP_END
            } else {
                SLIP_ESC
            }
        } else if byte == SLIP_ESC {
            self.esc = true;
            return None;
        } else {
            byte
        };
        if self.buf.len() < MAX_SLIP_PACKET_BYTES {
            self.buf.push(decoded);
        } else {
            self.in_pkt = false;
            self.esc = false;
            self.buf.clear();
        }
        None
    }
}

fn rom_cmd<T: RomSerialTransport>(
    transport: &mut T,
    op: u8,
    data: &[u8],
    timeout: Duration,
) -> Result<Option<u32>, String> {
    let data_len = u16::try_from(data.len())
        .map_err(|_| "ROM command payload exceeds u16 length".to_string())?;
    let mut pkt = Vec::with_capacity(8usize.saturating_add(data.len()));
    pkt.push(0x00);
    pkt.push(op);
    pkt.extend_from_slice(&data_len.to_le_bytes());
    pkt.extend_from_slice(&0u32.to_le_bytes());
    pkt.extend_from_slice(data);
    let encoded = slip_encode(&pkt);
    transport.write_all(&encoded)?;

    let deadline = Instant::now() + timeout;
    let mut decoder = SlipDecoder::default();
    let mut chunk = [0u8; 512];
    for _ in 0..MAX_ROM_READ_ITERS {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let rem = deadline.saturating_duration_since(now);
        let wait = rem.min(Duration::from_millis(100));
        let n = transport.read_timeout(&mut chunk, wait)?;
        for &byte in &chunk[..n] {
            if let Some(resp) = decoder.push_byte(byte) {
                if resp.len() >= 8 && resp[0] == 0x01 && resp[1] == op {
                    let val = u32::from_le_bytes([resp[4], resp[5], resp[6], resp[7]]);
                    return Ok(Some(val));
                }
            }
        }
    }
    Ok(None)
}

fn rom_read_reg<T: RomSerialTransport>(transport: &mut T, addr: u32) -> Result<u32, String> {
    rom_cmd(
        transport,
        ROM_CMD_READ_REG,
        &addr.to_le_bytes(),
        Duration::from_millis(500),
    )?
    .ok_or_else(|| format!("ROM READ_REG 0x{addr:08x} timed out"))
}

fn rom_write_reg<T: RomSerialTransport>(
    transport: &mut T,
    addr: u32,
    val: u32,
) -> Result<(), String> {
    let mut payload = [0u8; 16];
    payload[0..4].copy_from_slice(&addr.to_le_bytes());
    payload[4..8].copy_from_slice(&val.to_le_bytes());
    payload[8..12].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    payload[12..16].copy_from_slice(&0u32.to_le_bytes());
    rom_cmd(
        transport,
        ROM_CMD_WRITE_REG,
        &payload,
        Duration::from_millis(500),
    )?
    .ok_or_else(|| format!("ROM WRITE_REG 0x{addr:08x}=0x{val:08x} timed out"))?;
    Ok(())
}

fn enter_rom_bootloader<T: RomSerialTransport>(transport: &mut T) -> Result<bool, String> {
    transport.set_dtr_rts(false, true)?;
    transport.sleep(Duration::from_millis(100));
    transport.set_dtr_rts(true, false)?;
    transport.sleep(Duration::from_millis(50));
    transport.set_dtr_rts(false, false)?;
    transport.sleep(Duration::from_millis(50));
    transport.flush_rx()?;

    let mut sync_payload = [0x55u8; 36];
    sync_payload[0] = 0x07;
    sync_payload[1] = 0x07;
    sync_payload[2] = 0x12;
    sync_payload[3] = 0x20;
    for _ in 0..ROM_SYNC_ATTEMPTS {
        if rom_cmd(
            transport,
            ROM_CMD_SYNC,
            &sync_payload,
            Duration::from_millis(250),
        )?
        .is_some()
        {
            transport.sleep(Duration::from_millis(50));
            transport.flush_rx()?;
            return Ok(true);
        }
    }
    Ok(false)
}

struct SavedSpiRegs {
    spi0_pin: u32,
    clock: u32,
    user: u32,
    user1: u32,
    user2: u32,
    mosi_dlen: u32,
    miso_dlen: u32,
    w0: u32,
    pin: u32,
    ctrl: u32,
    addr: u32,
}

fn save_spi_regs<T: RomSerialTransport>(transport: &mut T) -> Result<SavedSpiRegs, String> {
    Ok(SavedSpiRegs {
        spi0_pin: rom_read_reg(transport, SPI0_PIN_REG)?,
        clock: rom_read_reg(transport, SPI1_CLOCK_REG)?,
        user: rom_read_reg(transport, SPI1_USER_REG)?,
        user1: rom_read_reg(transport, SPI1_USER1_REG)?,
        user2: rom_read_reg(transport, SPI1_USER2_REG)?,
        mosi_dlen: rom_read_reg(transport, SPI1_MOSI_DLEN_REG)?,
        miso_dlen: rom_read_reg(transport, SPI1_MISO_DLEN_REG)?,
        w0: rom_read_reg(transport, SPI1_W0_REG)?,
        pin: rom_read_reg(transport, SPI1_PIN_REG)?,
        ctrl: rom_read_reg(transport, SPI1_CTRL_REG)?,
        addr: rom_read_reg(transport, SPI1_ADDR_REG)?,
    })
}

fn restore_spi_regs<T: RomSerialTransport>(
    transport: &mut T,
    saved: &SavedSpiRegs,
) -> Result<(), String> {
    rom_write_reg(transport, SPI1_CLOCK_REG, saved.clock)?;
    rom_write_reg(transport, SPI1_USER_REG, saved.user)?;
    rom_write_reg(transport, SPI1_USER1_REG, saved.user1)?;
    rom_write_reg(transport, SPI1_USER2_REG, saved.user2)?;
    rom_write_reg(transport, SPI1_MOSI_DLEN_REG, saved.mosi_dlen)?;
    rom_write_reg(transport, SPI1_MISO_DLEN_REG, saved.miso_dlen)?;
    rom_write_reg(transport, SPI1_W0_REG, saved.w0)?;
    rom_write_reg(transport, SPI1_PIN_REG, saved.pin)?;
    rom_write_reg(transport, SPI1_CTRL_REG, saved.ctrl)?;
    rom_write_reg(transport, SPI1_ADDR_REG, saved.addr)?;
    rom_write_reg(transport, SPI0_PIN_REG, saved.spi0_pin)?;
    Ok(())
}

fn recover_psram_qpi_exit_with_transport<T: RomSerialTransport>(
    transport: &mut T,
) -> Result<(), String> {
    let result = recover_psram_qpi_exit_inner(transport);
    let _ = transport.set_dtr_rts(false, false);
    result
}

fn recover_psram_qpi_exit_inner<T: RomSerialTransport>(transport: &mut T) -> Result<(), String> {
    if !enter_rom_bootloader(transport)? {
        return Err("Failed to sync with ESP32 ROM bootloader".to_string());
    }
    let saved = save_spi_regs(transport)?;
    if (saved.clock & (1 << 31)) != 0 {
        rom_write_reg(transport, SPI1_CLOCK_REG, SPI1_FALLBACK_CLOCK)?;
    }

    // Disable CS1 on SPI0 and route GPIO16->SPICS1, GPIO17->SPICLK.
    rom_write_reg(transport, SPI0_PIN_REG, saved.spi0_pin | (1 << 1))?;
    rom_write_reg(transport, GPIO_FUNC16_OUT_SEL_CFG_REG, SPICS1_OUT_IDX)?;
    rom_write_reg(transport, IO_MUX_GPIO16_REG, IO_MUX_GPIO16_PULLUP)?;
    rom_write_reg(transport, GPIO_FUNC17_OUT_SEL_CFG_REG, SPICLK_OUT_IDX)?;
    rom_write_reg(transport, IO_MUX_GPIO17_REG, IO_MUX_GPIO17_DRIVE)?;
    rom_write_reg(transport, GPIO_ENABLE_W1TS_REG, (1 << 16) | (1 << 17))?;

    // Select CS1 (bit 1 = 0) and disable CS0 (bit 0 = 1) on SPI1.
    rom_write_reg(transport, SPI1_PIN_REG, (saved.pin | 1) & !(1 << 1))?;

    // Send 0xF5 (Exit QPI) twice on SPI1 in 4-bit QPI mode.
    let qpi_ctrl = (saved.ctrl & !SPI_FREAD_MODE_MASK) | SPI_FREAD_QIO | SPI_WP_REG;
    for _ in 0..2 {
        rom_write_reg(transport, SPI1_CTRL_REG, qpi_ctrl)?;
        rom_write_reg(transport, SPI1_USER1_REG, 0)?;
        rom_write_reg(transport, SPI1_USER2_REG, 0)?;
        rom_write_reg(transport, SPI1_W0_REG, 0xF5)?;
        rom_write_reg(transport, SPI1_MOSI_DLEN_REG, 7)?;
        rom_write_reg(transport, SPI1_MISO_DLEN_REG, 0)?;
        rom_write_reg(transport, SPI1_USER_REG, SPI_USR_QPI_MOSI)?;
        rom_write_reg(transport, SPI1_CMD_REG, SPI_USR)?;
        transport.sleep(Duration::from_millis(10));
    }

    restore_spi_regs(transport, &saved)?;

    // Park PSRAM CS# (GPIO 16) HIGH safely before handing back to espflash.
    rom_write_reg(transport, GPIO_OUT_W1TS_REG, 1 << 16)?;
    rom_write_reg(transport, GPIO_FUNC16_OUT_SEL_CFG_REG, SIG_GPIO_OUT_IDX)?;
    rom_write_reg(transport, IO_MUX_GPIO16_REG, IO_MUX_GPIO16_PULLUP)?;
    rom_write_reg(transport, GPIO_ENABLE_W1TS_REG, 1 << 16)?;
    Ok(())
}

/// Exits ESP32-WROVER PSRAM 4-bit QPI mode (`0xF5`) via ROM `WRITE_REG` on
/// `SPI1` and parks `GPIO 16` HIGH to recover from `FlashID=0x00` or
/// `FlashDeflData` timeout errors before retrying `espflash`.
///
/// # Errors
/// Returns an error if the serial port cannot be opened or ROM sync/register
/// writes fail.
pub fn recover_psram_qpi_exit(serial_port: &str) -> Result<(), String> {
    let mut serial = RawSerial115200::open(serial_port)?;
    recover_psram_qpi_exit_with_transport(&mut serial)
}

fn parse_recover_qpi_args(args: &[String]) -> Result<Option<String>, String> {
    let mut port = std::env::var("CAM_SERIAL_PORT")
        .unwrap_or_else(|_| crate::serial_passive::DEFAULT_SERIAL_PORT.to_string());
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => return Ok(None),
            "--port" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err("Missing value for --port".to_string());
                };
                if val.is_empty() {
                    return Err("Value for --port must not be empty".to_string());
                }
                port = val.clone();
            }
            other => return Err(format!("Unknown argument '{other}'")),
        }
        i += 1;
    }
    Ok(Some(port))
}

/// CLI entrypoint for `cargo xtask recover-qpi`.
///
/// # Errors
/// Returns an error on invalid arguments or if ROM QPI-exit recovery fails.
pub fn run_recover_qpi(args: &[String]) -> Result<(), String> {
    let Some(port) = parse_recover_qpi_args(args)? else {
        println!(
            "Usage: cargo xtask recover-qpi [--port <path>]\n\n\
             Sends SPI1 0xF5 PSRAM QPI-exit twice via ROM bootloader and parks GPIO 16 HIGH.\n\
             Defaults to CAM_SERIAL_PORT or {}.",
            crate::serial_passive::DEFAULT_SERIAL_PORT
        );
        return Ok(());
    };
    recover_psram_qpi_exit(&port)?;
    println!("[OK] Sent SPI1 0xF5 PSRAM QPI-exit and parked GPIO 16 HIGH on {port}");
    Ok(())
}

fn espflash_write_args<'a>(
    serial_port: &'a str,
    flash_offset: &'a str,
    bin_str: &'a str,
) -> [&'a str; 9] {
    [
        "write-bin",
        "--port",
        serial_port,
        "--before",
        "default-reset",
        // Leave the chip in ROM bootloader so boot capture opens the port once
        // and drives one clean EN pulse without a Linux `ch341` mid-boot reopen.
        "--after",
        "no-reset",
        flash_offset,
        bin_str,
    ]
}

fn run_espflash_write(
    serial_port: &str,
    flash_offset: &str,
    bin_str: &str,
) -> Result<bool, String> {
    ensure(!serial_port.is_empty(), "Empty serial port")?;
    ensure(!bin_str.is_empty(), "Empty firmware path")?;
    let args = espflash_write_args(serial_port, flash_offset, bin_str);
    let status = Command::new("espflash")
        .args(args)
        .status()
        .map_err(|e| format!("Failed to spawn espflash: {e}"))?;
    Ok(status.success())
}

fn wait_for_min_uptime_with<F, S>(
    label: &str,
    min_uptime_ms: u64,
    mut fetch: F,
    mut sleep_fn: S,
) -> Result<DeviceStatus, String>
where
    F: FnMut() -> Result<DeviceStatus, String>,
    S: FnMut(Duration),
{
    ensure(!label.is_empty(), "Empty leg label for uptime settle")?;
    ensure(
        min_uptime_ms <= MAX_MIN_UPTIME_MS,
        "min_uptime_ms exceeds 120_000 ms bound",
    )?;
    let target_uptime =
        i64::try_from(min_uptime_ms).map_err(|_| "min_uptime_ms does not fit i64".to_string())?;
    let mut settled = fetch()?;
    for _ in 0..MAX_UPTIME_SETTLE_POLLS {
        if settled.uptime_ms >= target_uptime {
            break;
        }
        sleep_fn(Duration::from_secs(1));
        settled = fetch()?;
    }
    println!(
        "[{label}] Settled uptime_ms={} frame_bytes={}",
        settled.uptime_ms, settled.frame_bytes
    );
    Ok(settled)
}

trait FlashOps {
    fn ensure_passive(&mut self, serial_port: &str) -> Result<(), String>;
    fn espflash_write(
        &mut self,
        serial_port: &str,
        flash_offset: &str,
        bin_str: &str,
    ) -> Result<bool, String>;
    fn recover_qpi_exit(&mut self, serial_port: &str) -> Result<(), String>;
    fn capture_boot_ap(
        &mut self,
        serial_port: &str,
        window: Duration,
    ) -> Result<BootCapture, String>;
    fn poll_online(
        &mut self,
        host: &str,
        http_port: u16,
        expected_sha: Option<&str>,
    ) -> Option<DeviceStatus>;
    fn settle_uptime(
        &mut self,
        label: &str,
        min_uptime_ms: u64,
        host: &str,
        http_port: u16,
    ) -> Result<DeviceStatus, String>;
    fn sleep(&mut self, dur: Duration);
}

struct RealFlashOps;

impl FlashOps for RealFlashOps {
    fn ensure_passive(&mut self, serial_port: &str) -> Result<(), String> {
        ensure_serial_passive_no_http(serial_port)
    }

    fn espflash_write(
        &mut self,
        serial_port: &str,
        flash_offset: &str,
        bin_str: &str,
    ) -> Result<bool, String> {
        run_espflash_write(serial_port, flash_offset, bin_str)
    }

    fn recover_qpi_exit(&mut self, serial_port: &str) -> Result<(), String> {
        recover_psram_qpi_exit(serial_port)
    }

    fn capture_boot_ap(
        &mut self,
        serial_port: &str,
        window: Duration,
    ) -> Result<BootCapture, String> {
        capture_boot_ap_with_reset(serial_port, window, true)
    }

    fn poll_online(
        &mut self,
        host: &str,
        http_port: u16,
        expected_sha: Option<&str>,
    ) -> Option<DeviceStatus> {
        poll_device_online(host, http_port, expected_sha)
    }

    fn settle_uptime(
        &mut self,
        label: &str,
        min_uptime_ms: u64,
        host: &str,
        http_port: u16,
    ) -> Result<DeviceStatus, String> {
        wait_for_min_uptime_with(
            label,
            min_uptime_ms,
            || fetch_status(host, http_port, Duration::from_secs(5)),
            thread::sleep,
        )
    }

    fn sleep(&mut self, dur: Duration) {
        thread::sleep(dur);
    }
}

fn format_boot_timeout_error(target: &FlashTarget<'_>, raw_log: &str) -> String {
    let log_dir = target.boot_log_dir.or_else(|| target.bin_path.parent());
    let suffix = match log_dir {
        Some(dir) => match persist_boot_log(dir, target.label, raw_log) {
            Ok(path) => format!(
                " (boot log saved to {}, {} B)",
                path.display(),
                raw_log.len()
            ),
            Err(err) => format!(" (failed to save boot log: {err})"),
        },
        None => String::new(),
    };
    format!(
        "[{}] Did not come online within 45s; preserving hung-boot state without DTR/RTS reset{suffix}",
        target.label
    )
}

fn try_single_flash_and_lock_with<O: FlashOps>(
    target: &FlashTarget<'_>,
    bin_str: &str,
    attempt: usize,
    ops: &mut O,
) -> Result<Option<FlashLockOutcome>, String> {
    let t_flash = Instant::now();
    println!(
        "\n========== FLASHING {} (attempt {attempt}): {} ==========",
        target.label,
        target.bin_path.display()
    );
    // Keep serial passive before `espflash` takes over; never reopen
    // `/dev/ttyUSB0` after `capture_boot_ap` so Linux `ch341` cannot pulse DTR/RTS.
    if let Err(err) = ops.ensure_passive(target.serial_port) {
        eprintln!("[WARN] Pre-flash serial passive check failed: {err}");
    }
    if !ops.espflash_write(target.serial_port, target.flash_offset, bin_str)? {
        // Reactive recovery only on espflash failure (`FlashID=0x00` /
        // `FlashDeflData` timeout); clearly mark as MASKED_RETRY.
        println!(
            "[MASKED_RETRY] espflash failed on {}; running reactive SPI1 0xF5 PSRAM QPI-exit...",
            target.serial_port
        );
        match ops.recover_qpi_exit(target.serial_port) {
            Ok(()) => {
                println!("[MASKED_RETRY] Sent 0xF5 QPI-exit via SPI1 and parked GPIO 16 HIGH.")
            }
            Err(err) => println!("[WARN] SPI1 0xF5 PSRAM recovery failed: {err}"),
        }
        if let Err(err) = ops.ensure_passive(target.serial_port) {
            eprintln!("[WARN] Post-recovery serial passive check failed: {err}");
        }
        ops.sleep(Duration::from_secs(3));
        return Ok(None);
    }
    let capture = match ops.capture_boot_ap(target.serial_port, Duration::from_secs(16)) {
        Ok(info) => info,
        Err(err) => {
            eprintln!("[WARN] capture_boot_ap_with_reset failed: {err}");
            BootCapture::default()
        }
    };

    let Some(online) = ops.poll_online(target.host, target.http_port, target.expected_sha) else {
        // Preserve hung-boot state without reopening `/dev/ttyUSB0`; save UART log.
        return Err(format_boot_timeout_error(target, &capture.raw_log));
    };
    let bssid = capture.bssid.or_else(|| online.bssid.clone());
    let ch = capture.channel.or(online.channel);
    if ap_lock_matches(
        target.required_bssid,
        target.required_channel,
        bssid.as_deref(),
        ch,
    ) {
        if let (Some(locked_bssid), Some(locked_ch)) = (bssid.as_deref(), ch) {
            let flash_s = t_flash.elapsed().as_secs_f64();
            let t_settle = Instant::now();
            if attempt > 1 {
                ops.sleep(Duration::from_secs(20));
            }
            ops.sleep(Duration::from_secs(6));
            let settled = ops.settle_uptime(
                target.label,
                target.min_uptime_ms,
                target.host,
                target.http_port,
            )?;
            let settle_s = t_settle.elapsed().as_secs_f64();
            return Ok(Some(FlashLockOutcome {
                status: settled,
                bssid: locked_bssid.to_string(),
                channel: locked_ch,
                flash_s,
                settle_s,
            }));
        }
    }
    println!(
        "[{}] AP mismatch (got bssid={bssid:?} ch={ch:?}); retrying in 5s...",
        target.label
    );
    ops.sleep(Duration::from_secs(5));
    Ok(None)
}

fn try_single_flash_and_lock(
    target: &FlashTarget<'_>,
    bin_str: &str,
    attempt: usize,
) -> Result<Option<FlashLockOutcome>, String> {
    let mut ops = RealFlashOps;
    try_single_flash_and_lock_with(target, bin_str, attempt, &mut ops)
}

/// Flashes a firmware `.bin`, immediately enforces passive serial
/// (`ensure-serial-passive`), waits for `/status`, verifies AP BSSID + channel
/// lock, and returns empirical flash and settle timings.
///
/// # Errors
/// Returns an error if flashing fails or the device does not lock the required
/// AP within 40 attempts.
pub fn flash_and_wait_locked_timed(target: &FlashTarget<'_>) -> Result<FlashLockOutcome, String> {
    ensure(
        target.bin_path.is_file(),
        "Firmware .bin path does not exist",
    )?;
    ensure(!target.host.is_empty(), "Target camera host is empty")?;
    let bin_str = target
        .bin_path
        .to_str()
        .ok_or_else(|| "Non-UTF-8 firmware .bin path".to_string())?;

    let t_total = Instant::now();
    for attempt in 1..=MAX_FLASH_ATTEMPTS {
        if let Some(mut locked) = try_single_flash_and_lock(target, bin_str, attempt)? {
            let total_elapsed = t_total.elapsed().as_secs_f64();
            locked.flash_s = round_scale((total_elapsed - locked.settle_s).max(0.0), 100.0);
            locked.settle_s = round_scale(locked.settle_s, 100.0);
            return Ok(locked);
        }
    }
    Err(format!(
        "{} failed to lock required AP after {MAX_FLASH_ATTEMPTS} attempts",
        target.label
    ))
}

/// Flashes a firmware `.bin`, immediately enforces passive serial
/// (`ensure-serial-passive`), waits for `/status`, and verifies AP BSSID +
/// channel lock.
///
/// # Errors
/// Returns an error if flashing fails or the device does not lock the required
/// AP within 40 attempts.
pub fn flash_and_wait_locked(
    target: &FlashTarget<'_>,
) -> Result<(DeviceStatus, String, u32), String> {
    let outcome = flash_and_wait_locked_timed(target)?;
    Ok((outcome.status, outcome.bssid, outcome.channel))
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use super::*;

    #[test]
    fn parses_linux_ping_output() {
        let sample = "\
PING 172.22.1.55 (172.22.1.55) 56(84) bytes of data.\n\
--- 172.22.1.55 ping statistics ---\n\
50 packets transmitted, 50 received, 0% packet loss, time 4951ms\n\
rtt min/avg/max/mdev = 4.120/9.607/20.658/3.210 ms\n";
        let parsed = parse_ping_output(sample, 50);
        assert_eq!(parsed.tx, 50);
        assert_eq!(parsed.rx, 50);
        assert_eq!(parsed.loss_pct, 0.0);
        assert_eq!(parsed.avg_ms, Some(9.607));
        assert_eq!(parsed.max_ms, Some(20.658));
    }

    #[test]
    fn parses_boot_ap_log_bssid_and_channel() {
        let log = "\
Candidate bssid=aa:bb:cc:dd:ee:01 ch=1 rssi=-72\n\
Strongest AP selected ch=6 bssid=02:EC:DA:B7:C8:B4 rssi=-61\n\
Connected to AP (channel 6, RSSI -61 dBm)\n";
        let (bssid, ch) = parse_boot_ap_log(log);
        assert_eq!(bssid.as_deref(), Some("02:ec:da:b7:c8:b4"));
        assert_eq!(ch, Some(6));
    }

    #[test]
    fn loopback_status_snapshot_stream_and_reconnect_work() {
        let status_listener = TcpListener::bind("127.0.0.1:0").expect("bind status");
        let status_port = status_listener.local_addr().expect("addr").port();
        let status_srv = thread::spawn(move || {
            for _ in 0..2 {
                let (mut sock, _) = status_listener.accept().expect("accept");
                let mut req_buf = [0u8; 512];
                let n = sock.read(&mut req_buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                if req.starts_with("GET /status") {
                    let body = concat!(
                        r#"{"uptime_ms":5000,"free_dram":81920,"free_psram":1283272,"#,
                        r#""wifi_rssi":-61,"app_sha256":"abc123","active_partition":"ota_0","#,
                        r#""ampdu_ba_active":1}"#
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes());
                } else {
                    let mut jpg = vec![0xFF, 0xD8];
                    jpg.resize(1200, 0x42);
                    jpg.extend_from_slice(&[0xFF, 0xD9]);
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        jpg.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes());
                    let _ = sock.write_all(&jpg);
                }
            }
        });

        let st = fetch_status("127.0.0.1", status_port, Duration::from_secs(2)).expect("status");
        assert_eq!(st.free_dram, 81920);
        assert_eq!(st.wifi_rssi, -61);
        assert_eq!(st.ampdu_ba_active, 1);

        let snap = fetch_snapshot("127.0.0.1", status_port, Duration::from_secs(2)).expect("snap");
        assert!(snap.valid);
        assert_eq!(snap.bytes, 1202);
        status_srv.join().expect("join status srv");

        let stream_listener = TcpListener::bind("127.0.0.1:0").expect("bind stream");
        let stream_port = stream_listener.local_addr().expect("addr").port();
        let stream_srv = thread::spawn(move || {
            for _ in 0..3 {
                let (mut sock, _) = stream_listener.accept().expect("accept stream");
                let mut req_buf = [0u8; 512];
                let _ = sock.read(&mut req_buf);
                let _ = sock.write_all(
                    concat!(
                        "HTTP/1.1 200 OK\r\n",
                        "Content-Type: multipart/x-mixed-replace; boundary=f\r\n\r\n"
                    )
                    .as_bytes(),
                );
                let mut frame = Vec::new();
                frame.extend_from_slice(b"--f\r\nContent-Type: image/jpeg\r\n\r\n");
                frame.extend_from_slice(&[0xFF, 0xD8, 0x11, 0x22, 0x33, 0xFF, 0xD9, b'\r', b'\n']);
                for _ in 0..3 {
                    let _ = sock.write_all(&frame);
                }
            }
        });

        let sm = run_mjpeg_stream("127.0.0.1", stream_port, Duration::from_secs(2), None)
            .expect("stream");
        assert_eq!(sm.frames, 3);
        assert_eq!(sm.errors, 0);
        assert_eq!(sm.mean_frame_bytes, 7.0);

        let rec =
            run_reconnect_cycles("127.0.0.1", stream_port, 2, Duration::ZERO).expect("reconnect");
        assert_eq!(rec.ok, 2);
        assert_eq!(rec.total, 2);
        stream_srv.join().expect("join stream srv");
    }

    #[test]
    fn slip_encode_and_decoder_roundtrip_special_bytes() {
        let payload = [0x01u8, SLIP_END, 0x42, SLIP_ESC, 0xFF, SLIP_ESC_END];
        let encoded = slip_encode(&payload);
        assert_eq!(encoded.first(), Some(&SLIP_END));
        assert_eq!(encoded.last(), Some(&SLIP_END));
        let mut decoder = SlipDecoder::default();
        let mut decoded = None;
        for byte in encoded {
            if let Some(pkt) = decoder.push_byte(byte) {
                decoded = Some(pkt);
            }
        }
        assert_eq!(decoded.as_deref(), Some(payload.as_slice()));
    }

    #[derive(Default)]
    struct MockRomTransport {
        dtr_rts_log: Vec<(bool, bool)>,
        writes: Vec<(u32, u32)>,
        rx_queue: std::collections::VecDeque<u8>,
        sync_count: usize,
    }

    impl MockRomTransport {
        fn enqueue_reply(&mut self, op: u8, val: u32) {
            let mut resp = [0u8; 10];
            resp[0] = 0x01;
            resp[1] = op;
            resp[2..4].copy_from_slice(&2u16.to_le_bytes());
            resp[4..8].copy_from_slice(&val.to_le_bytes());
            for b in slip_encode(&resp) {
                self.rx_queue.push_back(b);
            }
        }
    }

    impl RomSerialTransport for MockRomTransport {
        fn set_dtr_rts(&mut self, dtr: bool, rts: bool) -> Result<(), String> {
            self.dtr_rts_log.push((dtr, rts));
            Ok(())
        }

        fn flush_rx(&mut self) -> Result<(), String> {
            self.rx_queue.clear();
            Ok(())
        }

        fn write_all(&mut self, data: &[u8]) -> Result<(), String> {
            let mut decoder = SlipDecoder::default();
            for &b in data {
                if let Some(pkt) = decoder.push_byte(b) {
                    assert!(pkt.len() >= 8);
                    let op = pkt[1];
                    match op {
                        ROM_CMD_SYNC => {
                            self.sync_count += 1;
                            self.enqueue_reply(ROM_CMD_SYNC, 0);
                        }
                        ROM_CMD_READ_REG => {
                            let addr = u32::from_le_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]);
                            let val = if addr == SPI1_CLOCK_REG {
                                1u32 << 31
                            } else {
                                0x0000_0003
                            };
                            self.enqueue_reply(ROM_CMD_READ_REG, val);
                        }
                        ROM_CMD_WRITE_REG => {
                            let addr = u32::from_le_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]);
                            let val = u32::from_le_bytes([pkt[12], pkt[13], pkt[14], pkt[15]]);
                            self.writes.push((addr, val));
                            self.enqueue_reply(ROM_CMD_WRITE_REG, 0);
                        }
                        other => panic!("unexpected ROM op 0x{other:02x}"),
                    }
                }
            }
            Ok(())
        }

        fn read_timeout(&mut self, buf: &mut [u8], _timeout: Duration) -> Result<usize, String> {
            let mut count = 0usize;
            while count < buf.len() {
                let Some(byte) = self.rx_queue.pop_front() else {
                    break;
                };
                buf[count] = byte;
                count += 1;
            }
            Ok(count)
        }

        fn sleep(&self, _dur: Duration) {}
    }

    #[test]
    fn recover_psram_qpi_exit_sends_0xf5_twice_and_parks_gpio16_high() {
        let mut mock = MockRomTransport::default();
        recover_psram_qpi_exit_with_transport(&mut mock).expect("qpi recovery");

        assert_eq!(mock.sync_count, 1);
        assert_eq!(mock.dtr_rts_log.first(), Some(&(false, true)));
        assert_eq!(mock.dtr_rts_log.last(), Some(&(false, false)));

        let f5_count = mock
            .writes
            .iter()
            .filter(|&&(addr, val)| addr == SPI1_W0_REG && val == 0xF5)
            .count();
        assert_eq!(f5_count, 2);

        let usr_count = mock
            .writes
            .iter()
            .filter(|&&(addr, val)| addr == SPI1_CMD_REG && val == SPI_USR)
            .count();
        assert_eq!(usr_count, 2);

        assert!(mock.writes.contains(&(SPI1_CLOCK_REG, SPI1_FALLBACK_CLOCK)));
        let tail = &mock.writes[mock.writes.len().saturating_sub(4)..];
        assert_eq!(
            tail,
            &[
                (GPIO_OUT_W1TS_REG, 1 << 16),
                (GPIO_FUNC16_OUT_SEL_CFG_REG, SIG_GPIO_OUT_IDX),
                (IO_MUX_GPIO16_REG, IO_MUX_GPIO16_PULLUP),
                (GPIO_ENABLE_W1TS_REG, 1 << 16),
            ]
        );
    }

    #[test]
    fn wait_for_min_uptime_waits_until_threshold_and_respects_zero() {
        let mut samples = [10_500_i64, 13_200_i64, 15_400_i64].into_iter();
        let mut sleeps = 0usize;
        let settled = wait_for_min_uptime_with(
            "B1",
            15_000,
            || {
                let uptime_ms = samples.next().unwrap_or(16_000);
                Ok(DeviceStatus {
                    uptime_ms,
                    frame_bytes: 26_500,
                    ..DeviceStatus::default()
                })
            },
            |_| sleeps += 1,
        )
        .expect("uptime settle");
        assert_eq!(sleeps, 2);
        assert_eq!(settled.uptime_ms, 15_400);

        let mut immediate_sleeps = 0usize;
        let immediate = wait_for_min_uptime_with(
            "A1",
            0,
            || {
                Ok(DeviceStatus {
                    uptime_ms: 8_000,
                    frame_bytes: 25_900,
                    ..DeviceStatus::default()
                })
            },
            |_| immediate_sleeps += 1,
        )
        .expect("zero min uptime");
        assert_eq!(immediate_sleeps, 0);
        assert_eq!(immediate.uptime_ms, 8_000);
    }

    #[test]
    fn parses_proc_loadavg_first_token_safely() {
        assert_eq!(
            parse_proc_loadavg_1m("1.42 0.98 0.77 2/512 12345\n"),
            Some(1.42)
        );
        assert_eq!(parse_proc_loadavg_1m("0.00 0.00 0.00 1/100 1"), Some(0.0));
        assert_eq!(parse_proc_loadavg_1m(""), None);
        assert_eq!(parse_proc_loadavg_1m("not_a_float 0.1 0.1"), None);
        assert_eq!(parse_proc_loadavg_1m("-1.5 0.1 0.1"), None);
        assert_eq!(parse_proc_loadavg_1m("NaN 0.1 0.1"), None);
    }

    struct MockFlashOps {
        espflash_ok: bool,
        boot_ap: (Option<String>, Option<u32>),
        online: Option<DeviceStatus>,
        passive_calls: usize,
        espflash_calls: usize,
        recover_calls: usize,
        capture_calls: usize,
        poll_calls: usize,
        settle_calls: usize,
        sleeps: Vec<Duration>,
    }

    impl FlashOps for MockFlashOps {
        fn ensure_passive(&mut self, _serial_port: &str) -> Result<(), String> {
            self.passive_calls += 1;
            Ok(())
        }

        fn espflash_write(
            &mut self,
            _serial_port: &str,
            _flash_offset: &str,
            _bin_str: &str,
        ) -> Result<bool, String> {
            self.espflash_calls += 1;
            Ok(self.espflash_ok)
        }

        fn recover_qpi_exit(&mut self, _serial_port: &str) -> Result<(), String> {
            self.recover_calls += 1;
            Ok(())
        }

        fn capture_boot_ap(
            &mut self,
            _serial_port: &str,
            _window: Duration,
        ) -> Result<BootCapture, String> {
            self.capture_calls += 1;
            Ok(BootCapture {
                bssid: self.boot_ap.0.clone(),
                channel: self.boot_ap.1,
                raw_log: "Strongest AP selected ch=6 bssid=02:ec:da:b7:c8:b4\n[TEST] boot trace\n"
                    .to_string(),
            })
        }

        fn poll_online(
            &mut self,
            _host: &str,
            _http_port: u16,
            _expected_sha: Option<&str>,
        ) -> Option<DeviceStatus> {
            self.poll_calls += 1;
            self.online.clone()
        }

        fn settle_uptime(
            &mut self,
            _label: &str,
            _min_uptime_ms: u64,
            _host: &str,
            _http_port: u16,
        ) -> Result<DeviceStatus, String> {
            self.settle_calls += 1;
            Ok(DeviceStatus {
                uptime_ms: 15_000,
                bssid: self.boot_ap.0.clone(),
                channel: self.boot_ap.1,
                ..DeviceStatus::default()
            })
        }

        fn sleep(&mut self, dur: Duration) {
            self.sleeps.push(dur);
        }
    }

    #[test]
    fn try_single_flash_never_calls_proactive_or_post_timeout_qpi_recovery() {
        let log_dir = std::env::temp_dir().join(format!("xtask_boot_log_{}", std::process::id()));
        let target = FlashTarget {
            label: "A1",
            bin_path: Path::new("/tmp/test-fw.bin"),
            expected_sha: Some("abc123"),
            serial_port: "/dev/ttyUSB0",
            flash_offset: "0x20000",
            host: "127.0.0.1",
            http_port: 80,
            required_bssid: Some("02:ec:da:b7:c8:b4"),
            required_channel: Some(6),
            min_uptime_ms: 15_000,
            boot_log_dir: Some(&log_dir),
        };

        // (a) Clean espflash pass runs recover_psram_qpi_exit 0 times.
        let mut clean_ops = MockFlashOps {
            espflash_ok: true,
            boot_ap: (Some("02:ec:da:b7:c8:b4".to_string()), Some(6)),
            online: Some(DeviceStatus {
                app_sha256: "abc123".to_string(),
                bssid: Some("02:ec:da:b7:c8:b4".to_string()),
                channel: Some(6),
                ..DeviceStatus::default()
            }),
            passive_calls: 0,
            espflash_calls: 0,
            recover_calls: 0,
            capture_calls: 0,
            poll_calls: 0,
            settle_calls: 0,
            sleeps: Vec::new(),
        };
        let clean_res =
            try_single_flash_and_lock_with(&target, "/tmp/test-fw.bin", 1, &mut clean_ops);
        assert!(matches!(clean_res, Ok(Some(_))));
        if let Ok(Some(outcome)) = clean_res {
            assert_eq!(outcome.bssid, "02:ec:da:b7:c8:b4");
            assert_eq!(outcome.channel, 6);
        }
        assert_eq!(clean_ops.recover_calls, 0);
        assert_eq!(clean_ops.espflash_calls, 1);
        assert_eq!(clean_ops.capture_calls, 1);
        assert_eq!(clean_ops.poll_calls, 1);
        assert_eq!(clean_ops.settle_calls, 1);
        assert_eq!(
            clean_ops.passive_calls, 1,
            "post-flash boot must not reopen /dev/ttyUSB0 via ensure_passive"
        );
        assert_eq!(clean_ops.sleeps, vec![Duration::from_secs(6)]);

        // (b) Failed espflash runs reactive recovery exactly 1 time (MASKED_RETRY).
        let mut retry_ops = MockFlashOps {
            espflash_ok: false,
            boot_ap: (None, None),
            online: None,
            passive_calls: 0,
            espflash_calls: 0,
            recover_calls: 0,
            capture_calls: 0,
            poll_calls: 0,
            settle_calls: 0,
            sleeps: Vec::new(),
        };
        let retry_res =
            try_single_flash_and_lock_with(&target, "/tmp/test-fw.bin", 1, &mut retry_ops);
        assert!(matches!(retry_res, Ok(None)));
        assert_eq!(retry_ops.recover_calls, 1);
        assert_eq!(retry_ops.espflash_calls, 1);
        assert_eq!(retry_ops.capture_calls, 0);
        assert_eq!(retry_ops.poll_calls, 0);
        assert_eq!(retry_ops.settle_calls, 0);
        assert_eq!(retry_ops.passive_calls, 2);
        assert_eq!(retry_ops.sleeps, vec![Duration::from_secs(3)]);

        // (c) Post-flash 45s poll timeout preserves hung-boot state with 0 recovery calls.
        let mut timeout_ops = MockFlashOps {
            espflash_ok: true,
            boot_ap: (Some("02:ec:da:b7:c8:b4".to_string()), Some(6)),
            online: None,
            passive_calls: 0,
            espflash_calls: 0,
            recover_calls: 0,
            capture_calls: 0,
            poll_calls: 0,
            settle_calls: 0,
            sleeps: Vec::new(),
        };
        let timeout_res =
            try_single_flash_and_lock_with(&target, "/tmp/test-fw.bin", 1, &mut timeout_ops);
        assert!(timeout_res.is_err());
        let saved_log = log_dir.join("boot_A1.log");
        if let Err(err) = timeout_res {
            assert!(
                err.contains("without DTR/RTS reset"),
                "unexpected timeout error: {err}"
            );
            assert!(err.contains("45s"), "unexpected timeout error: {err}");
            assert!(
                err.contains("boot_A1.log"),
                "timeout error must cite saved boot log: {err}"
            );
        }
        let persisted = fs::read_to_string(&saved_log).expect("boot_A1.log persisted");
        assert!(persisted.contains("[TEST] boot trace"));
        let _ = fs::remove_dir_all(&log_dir);
        assert_eq!(timeout_ops.recover_calls, 0);
        assert_eq!(timeout_ops.espflash_calls, 1);
        assert_eq!(timeout_ops.capture_calls, 1);
        assert_eq!(timeout_ops.poll_calls, 1);
        assert_eq!(timeout_ops.settle_calls, 0);
        assert_eq!(
            timeout_ops.passive_calls, 1,
            "post-flash timeout must not reopen /dev/ttyUSB0 via ensure_passive"
        );
        assert!(timeout_ops.sleeps.is_empty());
    }

    #[test]
    fn parse_boot_ap_log_handles_chunked_and_trailing_unterminated_lines() {
        // Chunked UART fragments with CRLF followed by a trailing line lacking '\n'.
        let chunks: [&[u8]; 4] = [
            b"Candidate bssid=aa:bb:cc:dd:ee:01 ch=1 rssi=-72\r\n",
            b"Strongest AP selected ch=",
            b"6 bssid=02:EC:DA:B7:",
            b"C8:B4 rssi=-61",
        ];
        let mut buf = Vec::new();
        for chunk in chunks {
            buf.extend_from_slice(chunk);
            if chunk.contains(&b'\n') {
                let text = String::from_utf8_lossy(&buf);
                assert_eq!(parse_boot_ap_log(&text), (None, None));
            }
        }
        let text = String::from_utf8_lossy(&buf);
        assert_eq!(
            parse_boot_ap_log(&text),
            (Some("02:ec:da:b7:c8:b4".to_string()), Some(6))
        );

        // Trailing unterminated Connected line overrides channel while preserving BSSID.
        let override_log = concat!(
            "Strongest AP selected ch=1 bssid=AA:BB:CC:DD:EE:01 rssi=-70\n",
            "Connected to AP (channel 11"
        );
        assert_eq!(
            parse_boot_ap_log(override_log),
            (Some("aa:bb:cc:dd:ee:01".to_string()), Some(11))
        );

        // Trailing unterminated truncated MAC retains channel and ignores partial BSSID.
        assert_eq!(
            parse_boot_ap_log("Strongest AP selected ch=6 bssid=02:EC:DA:B7"),
            (None, Some(6))
        );
    }

    #[test]
    fn espflash_write_args_uses_no_reset_for_single_open_boot_capture() {
        let args = espflash_write_args("/dev/ttyUSB0", "0x20000", "/tmp/fw.bin");
        assert_eq!(
            args,
            [
                "write-bin",
                "--port",
                "/dev/ttyUSB0",
                "--before",
                "default-reset",
                "--after",
                "no-reset",
                "0x20000",
                "/tmp/fw.bin",
            ]
        );
    }

    struct MockBootSerial {
        dtr_rts_log: Vec<(bool, bool)>,
        flushes: usize,
        sleeps: std::cell::RefCell<Vec<Duration>>,
        chunks: Vec<Vec<u8>>,
        idx: usize,
    }

    impl RomSerialTransport for MockBootSerial {
        fn set_dtr_rts(&mut self, dtr: bool, rts: bool) -> Result<(), String> {
            self.dtr_rts_log.push((dtr, rts));
            Ok(())
        }

        fn flush_rx(&mut self) -> Result<(), String> {
            self.flushes += 1;
            Ok(())
        }

        fn write_all(&mut self, _data: &[u8]) -> Result<(), String> {
            Ok(())
        }

        fn read_timeout(&mut self, buf: &mut [u8], _timeout: Duration) -> Result<usize, String> {
            let Some(chunk) = self.chunks.get(self.idx) else {
                return Ok(0);
            };
            self.idx += 1;
            let n = chunk.len().min(buf.len());
            if let (Some(dst), Some(src)) = (buf.get_mut(..n), chunk.get(..n)) {
                dst.copy_from_slice(src);
            }
            Ok(n)
        }

        fn sleep(&self, dur: Duration) {
            self.sleeps.borrow_mut().push(dur);
        }
    }

    #[test]
    fn capture_boot_log_from_pulses_en_once_and_preserves_raw_log() {
        let mut serial = MockBootSerial {
            dtr_rts_log: Vec::new(),
            flushes: 0,
            sleeps: std::cell::RefCell::new(Vec::new()),
            chunks: vec![
                b"[BOOT] PSRAM ok\n".to_vec(),
                b"Strongest AP selected ch=6 bssid=02:EC:DA:B7:C8:B4\n".to_vec(),
            ],
            idx: 0,
        };
        let cap = capture_boot_log_from(&mut serial, "/dev/ttyUSB0", Duration::from_secs(16), true);
        assert_eq!(
            serial.dtr_rts_log,
            vec![(false, false), (false, true), (false, false)]
        );
        assert_eq!(serial.flushes, 1);
        assert_eq!(
            *serial.sleeps.borrow(),
            vec![Duration::from_millis(50), Duration::from_millis(100)]
        );
        assert_eq!(cap.bssid.as_deref(), Some("02:ec:da:b7:c8:b4"));
        assert_eq!(cap.channel, Some(6));
        assert!(cap.raw_log.contains("[BOOT] PSRAM ok"));
    }

    #[test]
    fn persist_boot_log_sanitizes_label_and_writes_bytes() {
        let dir = std::env::temp_dir().join(format!("xtask_boot_sanitize_{}", std::process::id()));
        let path = persist_boot_log(&dir, "../B2/evil", "uart line\n").expect("persist log");
        assert_eq!(
            path.file_name().and_then(|n| n.to_str()),
            Some("boot_B2_evil.log")
        );
        assert_eq!(fs::read_to_string(&path).expect("read log"), "uart line\n");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_recover_qpi_args_handles_help_port_and_errors() {
        assert_eq!(parse_recover_qpi_args(&["--help".to_string()]), Ok(None));
        assert_eq!(parse_recover_qpi_args(&["-h".to_string()]), Ok(None));
        assert_eq!(
            parse_recover_qpi_args(&["--port".to_string(), "/dev/ttyUSB0".to_string()]),
            Ok(Some("/dev/ttyUSB0".to_string()))
        );
        assert!(parse_recover_qpi_args(&["--port".to_string()]).is_err());
        assert!(parse_recover_qpi_args(&["--port".to_string(), String::new()]).is_err());
        assert!(parse_recover_qpi_args(&["--unknown".to_string()]).is_err());
    }
}
